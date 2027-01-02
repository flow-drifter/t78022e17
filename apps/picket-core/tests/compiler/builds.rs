//! Bundle builds end to end (bundles.md §2–§5, §8; core.md §3–§4; storage.md §4; README §2
//! Restarts): budgets across a restart, head stability, warnings on
//! every changed key and on warninglist patterns, the overlay budget over IP and other bundles'
//! overlays, staged fresh builds, blobs of a build in progress, bounded steps that keep results
//! identical, feed retention pins and purged feeds.

use crate::common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::bundles::*;
use common::{Core, start_core};
use picket_core::compiler::keyset::SpillLimits;
use picket_core::scheduler::HeavyJob;
use reqwest::Method;
use serde_json::{Value, json};

pub(super) async fn core() -> Core {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    // Core's startup work goes on in the background, and the system bundles (allow-common,
    // lookup-exclude) can be built a second time after it. On a loaded machine that rebuild can
    // land in the middle of a test and publish a config the test didn't ask for, so the tests
    // start once startup has settled.
    common::settled(&c).await;
    c
}

/// Makes every version of `bundle` committed from now on (other than `except`) look 1 GiB large
/// in memory on an edge, in the commit's own transaction, so no render ever sees it small.
async fn inflate_from_now(c: &Core, bundle: &str, except: &str) {
    let sql = format!(
        "CREATE TRIGGER \"inflate_{bundle}\" AFTER INSERT ON bundle_versions
         WHEN NEW.bundle_id = '{bundle}' AND NEW.head_id <> '{except}'
         BEGIN UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 1073741824)
           WHERE bundle_id = NEW.bundle_id AND head_id = NEW.head_id; END"
    );
    c.state
        .db
        .write(move |db| {
            db.execute(&sql, [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Adds `bundle` to the default profile's block bundles.
async fn block_in_default(c: &Core, bundle: &str) {
    let (_, mut p) = get(c, "/profiles/default").await;
    let mut block: Vec<Value> = p["block"].as_array().cloned().unwrap_or_default();
    block.push(json!(bundle));
    p["block"] = Value::Array(block);
    let r = ui(c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

/// An edge registered with an overlay budget.
async fn edge_with_overlay(c: &Core, name: &str, overlay_mib: u32) -> common::edge::FakeEdge {
    let mut e = common::edge::FakeEdge::new(c, name);
    let out = picket_core::edges::add(
        &c.state.config,
        picket_core::config::model::EdgeDef {
            name: name.into(),
            key: e.fingerprint.clone(),
            settings: picket_core::config::model::EdgeSettings {
                overlay_budget_mib: overlay_mib,
                ..Default::default()
            },
            ..Default::default()
        },
        picket_core::config::Actor::cli(),
    )
    .await
    .unwrap();
    e.id = out.id;
    e
}

async fn q<T: rusqlite::types::FromSql + Send + 'static>(c: &Core, sql: &str) -> T {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get(0))?))
        .await
        .unwrap()
}

/// Budgets across a restart (review round 1, CP1; bundles.md §2 Budget; README §2 Restarts): a
/// restarted core restores what each edge was given before its first render, so an edge kept on
/// a bundle's older head stays on it, and a held config stays held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budgets_hold_across_a_restart() {
    let c = core().await;
    let edge = common::edge::FakeEdge::registered(&c, "e1").await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    let h1 = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    inflate_from_now(&c, "block-common", &h1).await;
    save(&c, "manual-block", "||blocked.example^\n||also.example^\n").await;
    let h2 = build(&c, "block-common").await.unwrap();
    assert_ne!(h1, h2);
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let named = |p: &picket_core::edges::publish::Publisher| {
        p.current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("block-common")
            .cloned()
    };
    assert_eq!(named(&c.state.edges.publisher).as_deref(), Some(h1.as_str()));
    // A restarted core: nothing in memory; restored from storage before its first render.
    let fresh = picket_core::edges::publish::Publisher::new(Duration::from_millis(1));
    assert_eq!(fresh.restore(&c.state).await.unwrap(), 1);
    fresh.render(&c.state, None).await.unwrap();
    assert_eq!(
        named(&fresh).as_deref(),
        Some(h1.as_str()),
        "the edge stays on block-common's older head"
    );
    // A bundle added to the edge's profile that doesn't fit holds the whole config.
    manual_feed(&c, "bigf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "big",
        json!({"id": "big", "name": "big", "feeds": [{"feed": "bigf"}]}),
    )
    .await;
    inflate_from_now(&c, "big", "").await;
    save(&c, "bigf", "||big.example^\n").await;
    build(&c, "big").await.unwrap();
    let held = c.state.edges.publisher.current(&edge.id).unwrap().id.clone();
    block_in_default(&c, "big").await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state.edges.publisher.current(&edge.id).unwrap().id,
        held,
        "held"
    );
    let fresh = picket_core::edges::publish::Publisher::new(Duration::from_millis(1));
    fresh.restore(&c.state).await.unwrap();
    fresh.render(&c.state, None).await.unwrap();
    let after = fresh.current(&edge.id).unwrap();
    assert_eq!(after.id, held, "still held after the restart");
    assert!(!after.manifest.bundles.contains_key("big"));
    assert_eq!(
        after.bytes,
        c.state.edges.publisher.current(&edge.id).unwrap().bytes,
        "the same bytes are served"
    );
}

/// A build that changes nothing gives the previous head back (review round 1, CP11; bundles.md
/// §2 Determinism): no new version for a forced build (the daily compaction) of a bundle without
/// a cold part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_that_changes_nothing_keeps_the_head() {
    let c = core().await;
    manual_feed(&c, "pf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "pb",
        json!({"id": "pb", "name": "pb", "feeds": [{"feed": "pf"}]}),
    )
    .await;
    save(&c, "pf", "||a.example^\n").await;
    let h1 = build(&c, "pb").await.unwrap();
    let versions = |c: &Core| {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT count(*) FROM bundle_versions WHERE bundle_id = 'pb'",
                        [],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    let before = versions(&c).await;
    for _ in 0..2 {
        c.state.compiler.request(
            &picket_core::compiler::BuildCx::of(&c.state),
            "pb",
            picket_core::compiler::Request {
                reasons: ["forced".to_string()].into(),
                force: true,
                ..Default::default()
            },
            picket_core::scheduler::Priority::P0,
        );
        common::idle(&c).await;
        assert_eq!(settle(&c, "pb").await.unwrap(), h1);
    }
    assert_eq!(versions(&c).await, before, "no new version");
}

/// Warnings on a block bundle whose build changes more keys than one step checks (review round
/// 1, CP10; bundles.md §3): every changed key is checked, a page per step; none is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warnings_cover_every_changed_key() {
    let c = core().await;
    save(&c, "manual-warn", "||yyy.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf4", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb4",
        json!({"id": "wb4", "name": "wb4", "feeds": [{"feed": "wf4"}]}),
    )
    .await;
    save(&c, "wf4", "||a.example^\n").await;
    build(&c, "wb4").await.unwrap();
    let mut text = String::new();
    for i in 0..52_000 {
        text.push_str(&format!("||k{i:05}.example^\n"));
    }
    text.push_str("||yyy.example^\n");
    save(&c, "wf4", &text).await;
    build(&c, "wb4").await.unwrap();
    let (_, w) = get(&c, "/bundles/wb4/safety-findings").await;
    let values: Vec<&str> = w["findings"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["value"].as_str())
        .collect();
    assert_eq!(values, vec!["yyy.example"], "{w}");
}

/// A warninglist update re-checks existing blocks (review round 1, CP9; bundles.md §3 When;
/// feeds.md §7): a warninglist pattern matches keys anywhere in the block bundle, and a subdomain
/// rule finds every block below its name, past one page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warninglist_patterns_and_deep_subdomains_recheck() {
    let c = core().await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    let mut text = String::from("||ads.mycompany.example^\n||other.example^\n");
    for i in 0..2500 {
        text.push_str(&format!("||n{i:04}.big.example^\n"));
    }
    save(&c, "wf", &text).await;
    build(&c, "wb").await.unwrap();
    // The warninglist changes after the blocks were built.
    save(&c, "manual-warn", "||*mycompany*^\n||big.example^\n").await;
    build(&c, "warn-common").await;
    let warned = |c: &Core| {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT count(*), coalesce(sum(value = 'ads.mycompany.example'), 0) FROM warnings
                         WHERE status = 'open' AND bundle_id = 'wb'",
                        [],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    wait("the re-check's warnings", || async {
        warned(&c).await == (2501, 1)
    })
    .await;
    // The warninglist entry goes: the re-check resolves them.
    save(&c, "manual-warn", "||big.example^\n").await;
    build(&c, "warn-common").await;
    wait("the resolve", || async { warned(&c).await == (2500, 0) }).await;
}

/// The overlay budget covers IP shards (review round 1, CP6): IP deltas that would pass an edge's
/// `overlay_budget_mib` become a rebuilt base instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ip_overlays_count_against_the_overlay_budget() {
    let c = core().await;
    let edge = edge_with_overlay(&c, "e1", 1).await;
    manual_feed(
        &c,
        "ipf",
        json!({"modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}}}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "ipb",
        json!({"id": "ipb", "name": "ipb", "feeds": [{"feed": "ipf"}]}),
    )
    .await;
    block_in_default(&c, "ipb").await;
    save(&c, "ipf", "||10.255.255.255^\n").await;
    let h1 = build(&c, "ipb").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("ipb"),
        Some(&h1)
    );
    // 69,999 disjoint runs in one IP shard: ~1.1 MB of overlay as a delta, at the 16 bytes an
    // edge holds per IPv4 run (#153 §5.1).
    let mut text = String::from("||10.255.255.255^\n");
    for i in 0..69_999u32 {
        let a = 0x0A00_0000u32 + 2 * i;
        text.push_str(&format!("||{}^\n", std::net::Ipv4Addr::from(a)));
    }
    save(&c, "ipf", &text).await;
    let h2 = build(&c, "ipb").await.unwrap();
    let (_, _, head) = load(&c, &h2);
    let v4 = head
        .ip_shards
        .iter()
        .find(|s| s.ip_shard.to_string() == "v4/10")
        .unwrap();
    assert!(v4.deltas.is_empty(), "a new base, not a delta: {v4:?}");
    let overlay: i64 = q(
        &c,
        "SELECT (SELECT coalesce(sum(overlay_bytes), 0) FROM bundle_ip_shards WHERE bundle_id = 'ipb')
              + (SELECT coalesce(sum(overlay_bytes), 0) FROM bundle_shards WHERE bundle_id = 'ipb')",
    )
    .await;
    assert!(overlay <= 1024 * 1024, "{overlay}");
    let (b, pages, _) = load(&c, &h2);
    assert_eq!(decide(&b, &pages, &Q::ip("10.0.0.2")), "block");
    assert_eq!(decide(&b, &pages, &Q::ip("10.0.0.3")), "none");
}

/// A base's age counts on the build's own clock, the one that stamps it (bundles.md §5: a base
/// older than `MAX_BASE_AGE_DAYS` is rebuilt). With the build time pinned well before the real
/// date, as these tests pin it, the next small change is still a delta: measured against the real
/// clock instead, every base turned old on a calendar date and was rebuilt on each build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bases_age_counts_on_the_builds_own_clock() {
    let c = core().await;
    let pinned = jiff::Timestamp::now()
        - jiff::SignedDuration::from_hours(24 * (picket_core::compiler::assemble::MAX_BASE_AGE_DAYS + 1));
    c.state
        .compiler
        .set_fixed_time(Some(picket_api::time::format_micros(&pinned)));
    manual_feed(&c, "fa", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ba",
        json!({"id": "ba", "name": "ba", "feeds": [{"feed": "fa"}]}),
    )
    .await;
    save(&c, "fa", "||ba.example^\n").await;
    build(&c, "ba").await.unwrap();
    save(&c, "fa", "||ba.example^\n||ba2.example^\n").await;
    let h = build(&c, "ba").await.unwrap();
    let (_, _, head) = load(&c, &h);
    assert!(
        !head.shards[0].deltas.is_empty(),
        "the change is a delta, not a rebuilt base"
    );
}

async fn ip_shard_meta(c: &Core, bundle: &str, shard: &str) -> (String, i64, i64) {
    let b = bundle.to_string();
    let s = shard.to_string();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT created_at, deltas, overlay_entries FROM bundle_ip_shards
                 WHERE bundle_id = ?1 AND ip_shard = ?2",
                rusqlite::params![b, s],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap()
}

async fn run_daily_compaction(c: &Core, bundle: &str) -> String {
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        bundle,
        picket_core::compiler::Request {
            reasons: ["daily compaction and re-rank".to_string()].into(),
            force: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P2,
    );
    common::idle(c).await;
    settle(c, bundle).await.unwrap()
}

/// Bases made while the clock ran ahead are made again once it is put right. While the clock can be the
/// one that is wrong, just after a step or when it isn't synchronised, none is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bases_dated_ahead_are_built_again() {
    let time = picket_core::clock::ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap());
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::settled(&c).await;
    time.step_wall(jiff::SignedDuration::from_hours(24 * 365));
    manual_feed(&c, "ahead", json!({})).await;
    save(&c, "ahead", "||ads.example^\n||192.0.2.7^\n").await;
    put_entity(
        &c,
        "bundles",
        "ah",
        json!({"id": "ah", "name": "ah", "feeds": [{"feed": "ahead"}]}),
    )
    .await;
    build(&c, "ah").await.unwrap();
    let years = async || -> Vec<String> {
        run_daily_compaction(&c, "ah").await;
        let read = |db: &mut rusqlite::Connection| {
            let sql = "SELECT substr(created_at, 1, 4) FROM bundle_shards WHERE bundle_id = 'ah'
                       UNION SELECT substr(created_at, 1, 4) FROM bundle_ip_shards WHERE bundle_id = 'ah'";
            let mut st = db.prepare(sql)?;
            let years = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            Ok::<_, anyhow::Error>(years)
        };
        c.state.db.write(read).await.unwrap()
    };
    assert_eq!(years().await, ["2031"]);
    time.step_wall(jiff::SignedDuration::from_hours(-24 * 365));
    assert_eq!(years().await, ["2031"], "the clock has just stepped");
    c.state.clock.pin(false);
    c.state.clock.wrong_after();
    time.advance(Duration::from_secs(3600));
    assert_eq!(years().await, ["2031"], "the clock isn't synchronised");
    c.state.clock.pin(true);
    assert_eq!(years().await, ["2030"]);
}

fn assert_ip_decisions(c: &Core, head_id: &str, expected: &[(&str, &str)]) {
    let (bundle, pages, _) = load(c, head_id);
    for &(ip, want) in expected {
        assert_eq!(decide(&bundle, &pages, &Q::ip(ip)), want, "decision for {ip}");
    }
}

/// Issue #128: IP shard bases age on the build's own clock, as domain shards do. Untouched old IP
/// shards with delta chains rebase on daily compaction with no feed edit, one after the other when
/// they are as old, a changed one rebases on edit, and younger shards keep their base and chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ip_shard_bases_rebuild_by_age_on_the_builds_own_clock() {
    use picket_bundle::ips::IpShardId;
    use picket_core::compiler::assemble::{AGED_DAYS, MAX_BASE_AGE_DAYS};

    let c = core().await;
    let base_ts = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * (MAX_BASE_AGE_DAYS + 60));
    let at_day =
        |days: i64| picket_api::time::format_micros(&(base_ts + jiff::SignedDuration::from_hours(24 * days)));
    let pin = |days: i64| {
        let ts = at_day(days);
        c.state.compiler.set_fixed_time(Some(ts.clone()));
        ts
    };

    // Creating the bundle can start its first build.
    let t0 = pin(0);
    manual_feed(&c, "ip-age", json!({"format": "plain"})).await;
    put_entity(
        &c,
        "bundles",
        "ip-age-b",
        json!({"id": "ip-age-b", "name": "ip-age-b", "feeds": [{"feed": "ip-age"}]}),
    )
    .await;

    // Day 0: create initial bases for v4/20 and v6 (our untouched-old shards).
    let mut rules = String::from("20.0.0.0/24\n2001:db8::/48\n");
    save(&c, "ip-age", &rules).await;
    let _ = build(&c, "ip-age-b").await.unwrap();

    // Day 1: append a delta to v4/20 and v6 (still well before real wall clock -> stays a delta).
    pin(1);
    rules.push_str("20.0.1.0/24\n2001:db8:1::/48\n");
    save(&c, "ip-age", &rules).await;
    let h_d1 = build(&c, "ip-age-b").await.unwrap();
    let (_, _, head_d1) = load(&c, &h_d1);
    assert_eq!(head_d1.ip_shard(IpShardId::V4(20)).unwrap().deltas.len(), 1);
    assert_eq!(head_d1.ip_shard(IpShardId::V6).unwrap().deltas.len(), 1);
    assert_eq!(ip_shard_meta(&c, "ip-age-b", "v4/20").await.0, t0);
    assert_eq!(ip_shard_meta(&c, "ip-age-b", "v6").await.0, t0);

    // Day 2 & 3: create v4/10 (our changed-old shard: old at day 27, still young at day 22).
    let t2 = pin(2);
    rules.push_str("10.0.0.0/24\n");
    save(&c, "ip-age", &rules).await;
    let _ = build(&c, "ip-age-b").await.unwrap();
    pin(3);
    rules.push_str("10.0.1.0/24\n");
    save(&c, "ip-age", &rules).await;
    let _ = build(&c, "ip-age-b").await.unwrap();

    // Day 12 & 13: create v4/30 (our untouched-young shard: young until the end).
    let t12 = pin(12);
    rules.push_str("30.0.0.0/24\n");
    save(&c, "ip-age", &rules).await;
    let _ = build(&c, "ip-age-b").await.unwrap();
    pin(13);
    rules.push_str("30.0.1.0/24\n");
    save(&c, "ip-age", &rules).await;
    let h_d13 = build(&c, "ip-age-b").await.unwrap();
    let (_, _, head_d13) = load(&c, &h_d13);
    let old_v20_before = head_d13.ip_shard(IpShardId::V4(20)).unwrap().clone();
    let old_v6_before = head_d13.ip_shard(IpShardId::V6).unwrap().clone();
    let old_v10_before = head_d13.ip_shard(IpShardId::V4(10)).unwrap().clone();
    let young_v30_before = head_d13.ip_shard(IpShardId::V4(30)).unwrap().clone();
    let v10_meta_before = ip_shard_meta(&c, "ip-age-b", "v4/10").await;
    let v30_meta_before = ip_shard_meta(&c, "ip-age-b", "v4/30").await;
    assert_eq!(old_v20_before.deltas.len(), 1);
    assert_eq!(old_v6_before.deltas.len(), 1);
    assert_eq!(old_v10_before.deltas.len(), 1);
    assert_eq!(young_v30_before.deltas.len(), 1);
    assert_eq!(v10_meta_before.0, t2);
    assert_eq!(v10_meta_before.1, 1);
    assert_eq!(v30_meta_before.0, t12);
    assert_eq!(v30_meta_before.1, 1);
    assert!(v30_meta_before.2 > 0);

    // Four address parts, so the oldest base may be 24 days old, the next one 19 and the third one 14.
    // Day 16: v4/10, the third one, is just that old.
    pin(AGED_DAYS - 8);
    let again = run_daily_compaction(&c, "ip-age-b").await;
    assert_eq!(again, h_d13, "exact age boundary keeps existing bases and chains");

    // Day 17: a daily compaction without a feed edit gives the oldest a new base, which is one of the
    // two of day 0. The other one, now the oldest, waits until v4/10 is over 19 days old, on day 22.
    // v4/10 and v4/30 keep theirs.
    let mut head_before = head_d13;
    let mut h_d22 = h_d13;
    for (day, id, name) in [
        (AGED_DAYS - 7, IpShardId::V4(20), "v4/20"),
        (AGED_DAYS - 2, IpShardId::V6, "v6"),
    ] {
        let at = pin(day);
        h_d22 = run_daily_compaction(&c, "ip-age-b").await;
        let (_, _, head) = load(&c, &h_d22);
        for r in &head_before.ip_shards {
            if r.ip_shard != id {
                assert_eq!(head.ip_shard(r.ip_shard).unwrap(), r, "day {day}");
            }
        }
        let (before, after) = (head_before.ip_shard(id).unwrap(), head.ip_shard(id).unwrap());
        assert!(
            after.deltas.is_empty(),
            "{name}: delta chain must clear on rebase"
        );
        assert_eq!(
            after.base_seq, after.seq,
            "{name}: base_seq matches seq after rebase"
        );
        assert_ne!(
            after.base, before.base,
            "{name}: new base folds former delta runs"
        );
        assert_eq!(after.checksum, before.checksum, "{name}: checksum preserved");
        assert_eq!(
            ip_shard_meta(&c, "ip-age-b", name).await,
            (at, 0, 0),
            "{name}: fresh base timestamp and cleared bookkeeping"
        );
        head_before = head;
    }
    let head_d22 = head_before;
    assert_eq!(ip_shard_meta(&c, "ip-age-b", "v4/10").await, v10_meta_before);
    assert_eq!(ip_shard_meta(&c, "ip-age-b", "v4/30").await, v30_meta_before);
    assert_eq!(
        runs_by_shard(canonical_bundle_state(&c, "ip-age-b", &h_d22).1),
        full_fold_ip_runs(&c, "ip-age-b").await,
        "daily compaction preserves complete IP coverage"
    );
    assert_ip_decisions(
        &c,
        &h_d22,
        &[
            ("20.0.0.1", "block"),
            ("20.0.1.1", "block"),
            ("20.0.2.1", "none"),
            ("2001:db8::1", "block"),
            ("2001:db8:1::1", "block"),
            ("2001:db8:2::1", "none"),
            ("30.0.0.1", "block"),
            ("30.0.1.1", "block"),
        ],
    );

    // Day 27: a small edit to v4/10 (25 days) rebases it instead of appending another delta;
    // untouched young v4/30 (15 days) keeps its base and chain, and the new v4/20 & v6 stay put.
    let v20_at_d22 = head_d22.ip_shard(IpShardId::V4(20)).unwrap().clone();
    let v6_at_d22 = head_d22.ip_shard(IpShardId::V6).unwrap().clone();
    let t27 = pin(AGED_DAYS + 3);
    rules.push_str("10.0.2.0/24\n");
    save(&c, "ip-age", &rules).await;
    let h_d27 = build(&c, "ip-age-b").await.unwrap();
    let (_, _, head_d27) = load(&c, &h_d27);

    let v10_after = head_d27.ip_shard(IpShardId::V4(10)).unwrap();
    assert!(
        v10_after.deltas.is_empty(),
        "changed old v4/10 must rebase, not append delta"
    );
    assert_eq!(v10_after.base_seq, v10_after.seq);
    assert_ne!(v10_after.base, old_v10_before.base);
    assert_eq!(ip_shard_meta(&c, "ip-age-b", "v4/10").await, (t27, 0, 0));

    assert_eq!(head_d27.ip_shard(IpShardId::V4(30)).unwrap(), &young_v30_before);
    assert_eq!(ip_shard_meta(&c, "ip-age-b", "v4/30").await, v30_meta_before);
    assert_eq!(head_d27.ip_shard(IpShardId::V4(20)).unwrap(), &v20_at_d22);
    assert_eq!(head_d27.ip_shard(IpShardId::V6).unwrap(), &v6_at_d22);
    assert_eq!(
        runs_by_shard(canonical_bundle_state(&c, "ip-age-b", &h_d27).1),
        full_fold_ip_runs(&c, "ip-age-b").await,
        "changed old IP shard rebase preserves complete IP coverage"
    );
    assert_ip_decisions(
        &c,
        &h_d27,
        &[
            ("10.0.0.1", "block"),
            ("10.0.1.1", "block"),
            ("10.0.2.1", "block"),
            ("10.0.3.1", "none"),
            ("20.0.1.1", "block"),
            ("30.0.1.1", "block"),
            ("2001:db8:1::1", "block"),
        ],
    );
}

/// The overlay budget weighs every overlay on the edge, largest first (review round 1, CP6;
/// bundles.md §5): another bundle's larger overlay is requested as its compaction build, and the
/// build in hand rebuilds its own shard so it never publishes past the budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_largest_overlay_on_the_edge_is_rebuilt_first() {
    let c = core().await;
    let edge = edge_with_overlay(&c, "e1", 1).await;
    for (f, b) in [("fa", "ba"), ("fb", "bb")] {
        manual_feed(&c, f, json!({})).await;
        put_entity(
            &c,
            "bundles",
            b,
            json!({"id": b, "name": b, "feeds": [{"feed": f}]}),
        )
        .await;
        block_in_default(&c, b).await;
        save(&c, f, &format!("||{b}.example^\n")).await;
        build(&c, b).await.unwrap();
    }
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    // ba: a 20,000-key delta (about 880 KB including keys) still fits the 1 MiB budget.
    let mut text = String::from("||ba.example^\n");
    for i in 0..20_000 {
        text.push_str(&format!("||a{i:05}.example^\n"));
    }
    save(&c, "fa", &text).await;
    let ha = build(&c, "ba").await.unwrap();
    let (loaded, _, head_a) = load(&c, &ha);
    let charged: i64 = q(
        &c,
        "SELECT sum(overlay_bytes) FROM bundle_shards WHERE bundle_id = 'ba'",
    )
    .await;
    assert_eq!(usize::try_from(charged).unwrap(), loaded.overlay_bytes());
    // The bundle budget counts what the edge holds, its overlays once.
    let (held, overlay) = (loaded.memory_usage() as u64, loaded.overlay_bytes() as u64);
    assert!(overlay > held / 2, "{overlay} of {held}");
    let version = ha.clone();
    c.state
        .db
        .read(move |db| {
            use picket_core::compiler::{budget, store};
            let sizes = store::head_sizes(db, &[("ba".into(), version.clone())])?;
            let heads = BTreeMap::from([("ba".to_string(), version)]);
            let budgets = |bundle| budget::Budgets {
                bundle,
                overlay,
                ..Default::default()
            };
            let resolve = |bundle| {
                let needed = ["ba".to_string()].into();
                budget::resolve(&budgets(bundle), &needed, &heads, None, &sizes, &BTreeMap::new())
            };
            let fits = resolve(held);
            assert_eq!((fits.total, fits.overlay), (held, overlay));
            assert_eq!(fits.heads, heads);
            assert!(resolve(held - 1).heads.is_empty());
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(!head_a.shards[0].deltas.is_empty(), "ba's change is a delta");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("ba"),
        Some(&ha)
    );
    // bb: a 5,000-key delta would pass the budget.
    let mut text = String::from("||bb.example^\n");
    for i in 0..5_000 {
        text.push_str(&format!("||b{i:05}.example^\n"));
    }
    save(&c, "fb", &text).await;
    let hb = build(&c, "bb").await.unwrap();
    let (_, _, head_b) = load(&c, &hb);
    assert!(head_b.shards[0].deltas.is_empty(), "bb rebuilt its base");
    // ba, the largest overlay, gets its compaction build (the edge publisher asks for it).
    common::wait::Signals::of(&c.state)
        .until("ba's compaction", || async {
            q::<i64>(
                &c,
                "SELECT coalesce(sum(overlay_bytes), 0) FROM bundle_shards WHERE bundle_id = 'ba'",
            )
            .await
                == 0
                && common::wait::is_idle(&c.state)
        })
        .await;
    let ha2 = build_row(&c, "ba").await.unwrap().1.unwrap();
    assert_ne!(ha2, ha);
    let (b, pages, _) = load(&c, &ha2);
    assert_eq!(decide(&b, &pages, &Q::name("a00042.example")), "block");
}

/// A fresh build stages its keys (review round 1, CP12; README §2 Restarts): until its commit,
/// readers see the bundle's previous keys, whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_build_stages_its_keys() {
    let c = core().await;
    manual_feed(&c, "sf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "sf"}]}),
    )
    .await;
    let mut text = String::new();
    for i in 0..25_000 {
        text.push_str(&format!("||s{i}.example^\n"));
    }
    save_only(&c, "sf", &text, &["sb"]).await;
    build(&c, "sb").await.unwrap();
    let before: Vec<(String, u64)> = c
        .state
        .keys
        .head_rows("sb")
        .unwrap()
        .into_iter()
        .map(|(k, _, v, _)| (k, v))
        .collect();
    // No usable previous head: the next build is fresh.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET head_id = NULL WHERE bundle_id = 'sb'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "sb");
    let mut saw_keys = false;
    while job.phase_name() != "commit" {
        assert_ne!(job.phase_name(), "done");
        job.step().await.unwrap();
        saw_keys |= job.phase_name() == "plan";
        let now = c.state.keys.head_rows("sb").unwrap().len();
        assert_eq!(now, before.len(), "readers see the previous keys whole");
    }
    assert!(saw_keys);
    let staged = c.state.keys.work_rows("sb", "bundle_build_fresh").unwrap();
    assert_eq!(staged as usize, before.len());
    job.step().await.unwrap();
    let after = c.state.keys.head_rows("sb").unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(
        c.state.keys.work_files(),
        0,
        "the staging rows go with the commit"
    );
}

/// Blobs of a build in progress (review round 1, CP13; storage.md §4): retention never collects
/// a blob a build between writing its files and its commit names, and a build that never commits
/// leaves no file without a row retention can collect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_of_a_build_in_progress_are_kept_and_its_leftovers_collected() {
    use picket_core::retention::RetentionHook;
    let c = core().await;
    manual_feed(&c, "gf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "gb",
        json!({"id": "gb", "name": "gb", "feeds": [{"feed": "gf"}]}),
    )
    .await;
    save(&c, "gf", "||a.example^\n").await;
    build(&c, "gb").await.unwrap();
    save(&c, "gf", "||a.example^\n||b.example^\n").await;
    // The feed run's own build.
    settle(&c, "gb").await;
    let age = |c: &Core| {
        let st = c.state.clone();
        async move {
            st.db
                .write(|db| {
                    // Every blob old, and no retained version naming any (a retired version's
                    // blobs that the new head reuses).
                    db.execute("UPDATE blobs SET created_at = '2000-01-01T00:00:00.000000Z'", [])?;
                    db.execute("DELETE FROM bundle_version_blobs", [])?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
    };
    let retention = |c: &Core| {
        let st = c.state.clone();
        async move {
            let hook = picket_core::compiler::retention::BundleRetention::of(&st);
            while hook
                .step(&picket_core::retention::RetentionCx::of(&st))
                .await
                .unwrap()
                == picket_core::scheduler::Step::More
            {}
        }
    };
    // A build stopped right before its commit while retention runs.
    retire(&c, "gb").await;
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "gb");
    while job.phase_name() != "commit" {
        assert_ne!(job.phase_name(), "done");
        job.step().await.unwrap();
    }
    age(&c).await;
    retention(&c).await;
    job.step().await.unwrap();
    drop(job);
    let head = build_row(&c, "gb").await.unwrap().1.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(
        decide(&b, &pages, &Q::name("b.example")),
        "block",
        "every named blob is there"
    );
    // A build that never commits (stopped before its commit, then a start empties its work
    // tables): its files have rows, which retention collects.
    retire(&c, "gb").await;
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "gb");
    while job.phase_name() != "commit" {
        assert_ne!(job.phase_name(), "done");
        job.step().await.unwrap();
    }
    drop(job);
    c.state
        .db
        .write(|db| {
            for t in picket_core::compiler::store::WORK_TABLES {
                db.execute(&format!("DELETE FROM {t}"), [])?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    age(&c).await;
    retention(&c).await;
    let all: std::collections::BTreeSet<String> = c
        .state
        .db
        .read(|db| {
            let mut st = db.prepare("SELECT blake3 FROM blobs")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<std::collections::BTreeSet<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap();
    let dir = c.dir.path().join("blobs");
    let mut files = 0;
    for fan in std::fs::read_dir(&dir).unwrap() {
        for f in std::fs::read_dir(fan.unwrap().path()).unwrap() {
            let name = f.unwrap().file_name().to_string_lossy().into_owned();
            files += 1;
            // A feed file is stored gzip under its text's id.
            let id = name.strip_suffix(".gz").unwrap_or(&name);
            assert!(all.contains(id), "a blob file without a row: {name}");
        }
    }
    assert!(files > 0);
}

/// An update that changes many shards registers their deltas together, not each in a transaction of its
/// own, and before their files are there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_deltas_of_many_shards_are_registered_together() {
    let c = core().await;
    // Only the builds the test asks for.
    let _held = c.state.feeds.dirty().suppress_dispatch();
    manual_feed(&c, "tf", json!({})).await;
    let def = json!({"id": "tb", "name": "tb", "feeds": [{"feed": "tf"}], "max_shard_keys": 4});
    put_entity(&c, "bundles", "tb", def).await;
    let text = |n: usize| {
        let names: String = (0..n).map(|i| format!("||n{i}.example^\n")).collect();
        names + "10.0.0.0/8\n"
    };
    save(&c, "tf", &text(60)).await;
    build(&c, "tb").await.unwrap();
    save_only(&c, "tf", &(text(90) + "11.0.0.0/8\n"), &["tb"]).await;
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "tb");
    // The blobs the build has marked, and whether each of its files has a row.
    let marked = || async {
        let dir = c.state.data_dir.clone();
        let read = c.state.db.read(move |db| {
            for fan in std::fs::read_dir(dir.join("blobs"))? {
                for f in std::fs::read_dir(fan?.path())? {
                    let name = f?.file_name().to_string_lossy().into_owned();
                    let id = name.strip_suffix(".gz").unwrap_or(&name);
                    assert!(
                        picket_core::blobs::info(db, id)?.is_some(),
                        "{id} has a file and no row"
                    );
                }
            }
            let sql = "SELECT count(*) FROM bundle_build_blobs WHERE bundle_id = 'tb'";
            Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?)
        });
        read.await.unwrap()
    };
    let mut counts = vec![0];
    while job.phase_name() != "commit" {
        assert_ne!(job.phase_name(), "done");
        job.step().await.unwrap();
        let n = marked().await;
        if counts.last() != Some(&n) {
            counts.push(n);
        }
    }
    job.step().await.unwrap();
    drop(job);
    let (_, _, head) = load(&c, &build_row(&c, "tb").await.unwrap().1.unwrap());
    let deltas = head.shards.iter().filter(|s| !s.deltas.is_empty()).count();
    assert!(deltas >= 4, "{deltas} shards got a delta");
    // The new bases of shards that split are written one by one.
    let seq = head.shards.iter().map(|s| s.seq).max();
    let bases = head.shards.iter().filter(|s| Some(s.base_seq) == seq).count();
    assert!(
        counts.len() <= bases + 3,
        "{deltas} deltas, {bases} bases: {counts:?}"
    );
}

/// Descendant expansion runs in bounded steps (review round 1, CP8; core.md §3) with the same
/// result: a new subdomain rule above 30,000 listed names prunes them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn descendant_expansion_is_bounded_per_step() {
    let c = core().await;
    manual_feed(&c, "ef", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "eb",
        json!({"id": "eb", "name": "eb", "feeds": [{"feed": "ef"}]}),
    )
    .await;
    let mut text = String::new();
    for i in 0..30_000 {
        text.push_str(&format!("||n{i:05}.big.example^\n"));
    }
    save(&c, "ef", &text).await;
    build(&c, "eb").await.unwrap();
    text.push_str("||big.example^\n");
    save_only(&c, "ef", &text, &["eb"]).await;
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "eb");
    assert_eq!(job.phase_name(), "setup");
    let mut steps = 0;
    let count = || async { c.state.keys.work_rows("eb", "bundle_build_keys").unwrap() };
    loop {
        let phase = job.phase_name();
        if phase == "done" {
            break;
        }
        let before = count().await;
        job.step().await.unwrap();
        if phase == "expand" {
            steps += 1;
            let added = count().await - before;
            assert!(
                added as usize <= picket_core::compiler::build::DESCENDANT_ROWS_PER_STEP,
                "{added}"
            );
        }
    }
    assert!(steps >= 2, "{steps} expand steps");
    let head = build_row(&c, "eb").await.unwrap().1.unwrap();
    let keys = c.state.keys.head_rows("eb").unwrap().len();
    assert_eq!(keys, 1, "every listed name below big.example is subsumed");
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("n12345.big.example")), "block");
}

fn decisions_of(c: &Core, head: &str, names: &[&str]) -> BTreeMap<String, String> {
    let (b, pages, _) = load(c, head);
    names
        .iter()
        .map(|n| (n.to_string(), decide(&b, &pages, &Q::name(n))))
        .collect()
}

/// urlfilter's exact filing runs in pages across steps (review round 1, CP8; rules.md §4): two
/// rewrites that can match one query decide as the reference does, in an incremental build and
/// in a build from scratch alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_rewrite_order_incremental_equals_fresh() {
    let c = core().await;
    c.state.compiler.set_order_rows(Some(7));
    manual_feed(&c, "rf", json!({})).await;
    manual_feed(&c, "rg", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "rb",
        json!({"id": "rb", "name": "rb", "feeds": [{"feed": "rf"}, {"feed": "rg"}]}),
    )
    .await;
    let mut f = String::new();
    for i in 0..40 {
        f.push_str(&format!("||pad{i}.example^\n"));
    }
    f.push_str(
        "||rw.example^$dnsrewrite=1.2.3.4\n||www.rw.example^$dnsrewrite=NOERROR;CNAME;target.example\n",
    );
    save(&c, "rf", &f).await;
    save(
        &c,
        "rg",
        "||rw.example^$dnsrewrite=NOERROR;CNAME;other.example\n*.rw.example^$dnsrewrite=5.6.7.8\n||x.example^\n",
    )
    .await;
    build(&c, "rb").await.unwrap();
    // Incremental: rules before the rewrites change.
    let mut f2 = String::from("||first.example^\n");
    f2.push_str(&f);
    save(&c, "rf", &f2).await;
    let inc = build(&c, "rb").await.unwrap();
    let names = [
        "rw.example",
        "www.rw.example",
        "a.rw.example",
        "x.example",
        "pad3.example",
    ];
    let reference = reference(&c, "rb").await;
    let mut want = BTreeMap::new();
    for n in names {
        want.insert(n.to_string(), decide_ref(&reference, &Q::name(n)));
    }
    assert_eq!(decisions_of(&c, &inc, &names), want, "incremental");
    let (_, st) = get(&c, "/bundles/rb/status").await;
    assert_eq!(st["stats"]["exact_rewrite_order"], true, "{st}");
    // From scratch.
    retire(&c, "rb").await;
    let fresh = build(&c, "rb").await.unwrap();
    assert_eq!(decisions_of(&c, &fresh, &names), want, "fresh");
}

/// Feed retention keeps the closed entries a bundle's next incremental build replays (review
/// round 1, CP14): a warn bundle publishes no version, so its last build's runs pin them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_builds_runs_pin_closed_entries() {
    use picket_core::retention::RetentionHook;
    let c = core().await;
    manual_feed(&c, "wf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ww",
        json!({"id": "ww", "name": "ww", "purpose": "reference", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    save(&c, "wf", "||a.example^\n||b.example^\n").await;
    build(&c, "ww").await;
    save(&c, "wf", "||a.example^\n").await;
    // The window passes before the warn bundle builds again.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_runs SET downloaded_at = '2000-01-01T00:00:00.000000Z', confirmed_at = NULL,
                   updated_at = '2000-01-01T00:00:00.000000Z'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    common::feeds::age_entries(&c, "wf", "2000-01-01T00:00:00.000000Z").await;
    let hook = picket_core::feeds::retention::FeedRetention::of(&c.state);
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    let closed = common::feeds::stored(&c, "wf")
        .iter()
        .filter(|r| r.key == "example.b" && !r.is_open())
        .count();
    assert_eq!(closed, 1, "the warn bundle's next build replays the removal");
}

/// A purged feed id (a feed deleted and created again) no longer gives its old keys to a bundle
/// naming it (review round 1, CP14), even before the new feed's first run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_purged_feed_leaves_the_bundle() {
    let c = core().await;
    manual_feed(&c, "pg", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "pgb",
        json!({"id": "pgb", "name": "pgb", "feeds": [{"feed": "pg"}]}),
    )
    .await;
    save(&c, "pg", "||old.example^\n").await;
    let h1 = build(&c, "pgb").await.unwrap();
    assert_eq!(decisions_of(&c, &h1, &["old.example"])["old.example"], "block");
    // The deletion's purge (as a delete and create of the same id in one change would leave it).
    let run: i64 = c
        .state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            // The deleted feed's file goes with it.
            tx.execute("DELETE FROM manual_files WHERE feed_id = 'pg'", [])?;
            picket_core::feeds::purge::schedule_in(&tx, jiff::Timestamp::now(), "pg")?;
            let run: i64 = tx.query_row("SELECT run_id FROM feed_purges WHERE feed_id = 'pg'", [], |r| {
                r.get(0)
            })?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(run)
        })
        .await
        .unwrap();
    let mut job = picket_core::feeds::purge::PurgeJob::new(c.state.clone(), "pg", run);
    while job.step().await.unwrap() == picket_core::scheduler::Step::More {}
    drop(job);
    wait("the bundle's build after the purge", || async {
        match build_row(&c, "pgb").await {
            Some((_, Some(h), runs)) => h != h1 && runs.get("pg").is_some_and(|r| *r >= run),
            _ => false,
        }
    })
    .await;
    let h2 = build_row(&c, "pgb").await.unwrap().1.unwrap();
    assert_eq!(decisions_of(&c, &h2, &["old.example"])["old.example"], "none");
}

/// #149: a rebuild of a member feed's damaged store ends what the bundle's last build can
/// replay from, so the next build compiles every key again and decides as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_builds_in_full_after_a_members_rebuild() {
    let c = core().await;
    manual_feed(&c, "df", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "db",
        json!({"id": "db", "name": "db", "feeds": [{"feed": "df"}]}),
    )
    .await;
    let list = |n: usize| (0..n).map(|i| format!("||n{i}.example^\n")).collect::<String>();
    save(&c, "df", &list(3000)).await;
    build(&c, "db").await.unwrap();
    save(&c, "df", &format!("{}||late.example^\n", list(2990))).await;
    let before = build(&c, "db").await.unwrap();
    let names = [
        "n5.example",
        "n1500.example",
        "n2995.example",
        "late.example",
        "other.example",
    ];
    let want = decisions_of(&c, &before, &names);
    assert_eq!(want["n5.example"], "block");
    assert_eq!(want["n2995.example"], want["other.example"]);
    let read_before = build_row(&c, "db").await.unwrap().2["df"];

    let reg = c.state.entries.registry().clone();
    let view = picket_core::feeds::testkit::view(&c.state, "df").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    let dir = view.dir;
    drop(view);
    reg.mark_damaged(dir, "a test");
    wait("the rebuild", || async { !reg.is_damaged(dir) }).await;

    let after = build(&c, "db").await.unwrap();
    let read_after = build_row(&c, "db").await.unwrap().2["df"];
    assert!(read_after > read_before, "the build read the rebuild's run");
    assert!(!c.state.entries.replayable("df", read_before));
    assert_eq!(decisions_of(&c, &after, &names), want);
    let keys = c.state.keys.head_rows("db").unwrap().len();
    assert_eq!(keys, 2991);
}

/// `n` generated block rules of the head-id oracle.
fn oracle_names(prefix: &str, range: std::ops::Range<usize>) -> String {
    range
        .map(|i| format!("||{prefix}{i}.oracle.example^\n"))
        .collect()
}

/// The head ids [`heads_are_those_the_table_store_gave`] expects, step by step.
const ORACLE_HEADS: &[(&str, &str)] = &[
    (
        "block 1",
        "9c1f242ad2844d9313973892b1cb846cc1014e1b09ca2eed9058924f6d1a5ab8",
    ),
    (
        "allow 1",
        "bd395f5c491c491f9769fdd1039fd180667f790ba5dd6488e1698be88fa112aa",
    ),
    (
        "block 2",
        "68f2fb0b468d967a04f66054a8b11216641aebd2c1202c7e95f988e9e91f3e1b",
    ),
    (
        "block 3",
        "3bf672fdf776ee8bb030260e09d4922e9b72281cb1c2bb30e7a135913907d2e0",
    ),
    (
        "block 4",
        "74b7d7d7598f67886694da3f5984097c629822ccffdb23eccc413c5866dabcf9",
    ),
    (
        "block 5",
        "f68269ef2753394e779f7a292c95691d0fbf6ccc62f434d355f329e8f4757a20",
    ),
    (
        "block 6",
        "e601be833590461c9fa1760998d2654ccaa1ac5d92a3b5085747ab0d4b419a9c",
    ),
    (
        "block 7",
        "ec5971b4d43ba1e09fe1ab41f74b0a41119c07e5a271e58de9d61f2b52f45e56",
    ),
    (
        "block 8",
        "beb27a804ccadc0116153f6012768ea9bd56d84bf6715da97d88bf4d64ecd36f",
    ),
    (
        "allow 8",
        "f486a6ba847f1fc2611c8e2839a2bc9bea66b8cef04d000ee4b5c957f69da188",
    ),
];

/// The oracle of the feeds' move onto the segment store (docs/decisions/0003-feed-storage.md,
/// Tests): the same saves and builds give reproducible head ids for the current format. A head id
/// covers the whole version: its manifests, shards, filters, pages and address runs are named
/// by their content, and it records the runs of its feeds. Commit 9d0f635 supplied the original
/// format-1 ids. The format-2 ids were regenerated with `PICKET_PRINT_HEADS=1` after the
/// head and manifest version changed in #229, the format-3 ids after #230 changed the head and
/// delta encoding, and the format-4 ids after the heads gained their `ram` and `scratch` hints
/// (#153 step 4a), and again after the `scratch` hints counted a chain's runs (the step 4a
/// review), and again for the serialized `purpose` field and definition hash (#246; the
/// stored-entry oracle keeps its original digests). The format-5 ids followed the heads'
/// `overrides`, `answers_digest` and `has_answers` and the rewrites' orders stored as ranks
/// (#153 step 5), and again after `overrides.bin`'s keys loaded as a sorted table, changing its
/// `ram` (the step 5 review). The format-6 ids followed codec 2 binary IP range deltas
/// (`PKTD\x02\x03`), and then compact flat-arena `RichSegment` / `PublicSuffixList` hints
/// (#67: `rich.json` and `overrides.bin` `ram`/`scratch` hints only; stored-entry digests and
/// non-rich heads unchanged). Recording the effective pattern budget in each head
/// changed all ten ids in #1697, with the stored entries unchanged. The format-7 ids followed
/// feed-local exceptions (docs/decisions/0310-feed-local-exceptions.md): a block bundle holds
/// exclusions instead of allows. The stored entries are unchanged. All ten changed again when the
/// default pattern budget, which each head records, became 224 MiB (#1716). The format-11 ids
/// followed the packed table of names (#2046). All ten changed with the numbers of the feed runs, which each
/// head records, when Picket's own lists made two more runs at the first start (#3049).
///
/// A head id does not hold the feeds' entries themselves, so those are compared as well
/// ([`ORACLE_ENTRIES`]): every entry the feeds have stored at the end, open or closed, is what
/// it was in `feed_entries`, and has the id the store gave it when this check was added. With
/// `PICKET_ORACLE_LINES=<path>` the compared lines are written there, to see what differs
/// when a digest does.
///
/// Every save is followed by a settled build, so the builds are the same ones every time: a
/// full build first, incremental ones after, and a full one again when a bundle's feeds change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_are_those_the_table_store_gave() {
    let c = core().await;
    manual_feed(&c, "o-ads", json!({})).await;
    manual_feed(&c, "o-hosts", json!({"format": "hosts"})).await;
    manual_feed(
        &c,
        "o-plain",
        json!({"format": "plain", "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "o-block",
        json!({"id": "o-block", "name": "o-block", "feeds": [{"feed": "o-ads"}, {"feed": "o-plain"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "o-allow",
        json!({"id": "o-allow", "name": "o-allow", "purpose": "allow", "feeds": [{"feed": "o-hosts"}]}),
    )
    .await;
    // The bundles' own first builds, of no names. The compiler asks for one again when it sees the
    // second bundle while the first one's build runs, and that one would take in only the first of
    // the files saved below (#2223).
    common::idle(&c).await;
    let mut got: Vec<(&str, String)> = Vec::new();

    // 1. First files: names, a subdomain under a listed name, an exception, options, a pattern,
    // a rewrite, addresses and ranges, a duplicate line, and a name two feeds list.
    let ads1 = format!(
        "! oracle\n||ads.example^\n||sub.ads.example^\n@@||ok.ads.example^\n||track.example^$important\n\
         ||rw.example^$dnsrewrite=1.2.3.4\n/^ads[0-9]+\\./\n||*.wild.example^\n||ads.example^\n\
         ||shared.example^\n||gone.example^\n{}",
        oracle_names("a", 0..1500)
    );
    save(&c, "o-ads", &ads1).await;
    save(
        &c,
        "o-plain",
        "shared.example\nplain1.example\nplain2.example\n10.2.0.0/16\n192.0.2.7\n2001:db8::/48\n",
    )
    .await;
    save(
        &c,
        "o-hosts",
        "0.0.0.0 h1.example\n0.0.0.0 h2.example h3.example\n127.0.0.1 localhost\n",
    )
    .await;
    got.push(("block 1", build(&c, "o-block").await.unwrap()));
    got.push(("allow 1", build(&c, "o-allow").await.unwrap()));

    // 2. An update of the adblock feed: rules added, removed, and one whose value changes.
    let ads2 = format!(
        "! oracle\n||ads.example^\n@@||ok.ads.example^\n||track.example^\n\
         ||rw.example^$dnsrewrite=1.2.3.5\n/^ads[0-9]+\\./\n||*.wild.example^\n\
         ||shared.example^\n||new.example^\n||deep.new.example^\n{}{}",
        oracle_names("a", 0..1400),
        oracle_names("b", 0..200)
    );
    save(&c, "o-ads", &ads2).await;
    got.push(("block 2", build(&c, "o-block").await.unwrap()));

    // 3. The aggregating feed drops names and a range (they stay) and lists new ones.
    save(
        &c,
        "o-plain",
        "plain2.example\nplain3.example\n10.2.0.0/16\n10.3.0.0/16\n",
    )
    .await;
    got.push(("block 3", build(&c, "o-block").await.unwrap()));

    // 4. The first file again.
    save(&c, "o-ads", &ads1).await;
    got.push(("block 4", build(&c, "o-block").await.unwrap()));

    // 5. Most of the names go.
    let ads5 = format!(
        "||ads.example^\n||shared.example^\n{}",
        oracle_names("a", 700..900)
    );
    save(&c, "o-ads", &ads5).await;
    got.push(("block 5", build(&c, "o-block").await.unwrap()));

    // 6. The bundle loses a feed: a full build.
    put_entity(
        &c,
        "bundles",
        "o-block",
        json!({"id": "o-block", "name": "o-block", "feeds": [{"feed": "o-ads"}]}),
    )
    .await;
    got.push(("block 6", build(&c, "o-block").await.unwrap()));

    // 7. And gets it back, with the hosts feed.
    put_entity(
        &c,
        "bundles",
        "o-block",
        json!({"id": "o-block", "name": "o-block",
               "feeds": [{"feed": "o-ads"}, {"feed": "o-plain"}, {"feed": "o-hosts"}]}),
    )
    .await;
    got.push(("block 7", build(&c, "o-block").await.unwrap()));

    // 8. The hosts feed changes: both bundles that read it.
    save(&c, "o-hosts", "0.0.0.0 h2.example\n0.0.0.0 h4.example\n").await;
    got.push(("block 8", build(&c, "o-block").await.unwrap()));
    got.push(("allow 8", build(&c, "o-allow").await.unwrap()));

    let entries = oracle_entries(&c);
    if std::env::var_os("PICKET_PRINT_HEADS").is_some() {
        for (step, head) in &got {
            println!("ORACLE    (\"{step}\", \"{head}\"),");
        }
        println!("ORACLE ENTRIES {entries:?}");
        return;
    }
    let want: Vec<(&str, String)> = ORACLE_HEADS.iter().map(|(s, h)| (*s, (*h).to_string())).collect();
    assert_eq!(got, want);
    assert_eq!(
        (entries.0, entries.1.as_str(), entries.2.as_str()),
        ORACLE_ENTRIES
    );
}

/// What the oracle's feeds have stored at its end ([`oracle_entries`]): how many entries, and
/// two digests of them.
///
/// The first is of the entries without their ids, sorted. The code before the move gave the
/// same on commit 9d0f635, read from `feed_entries`: every entry has the key, the kind, the
/// flags, the value, the line, the adding, closing and last-seen runs and the dropped mark it
/// had there.
///
/// The second is of the entries with their ids, by id. The ids are the store's own: it numbers
/// a run's new entries by rule type and first occurrence (0003, A feed run, step 5). The table
/// store numbered them in the order its chunked insert read the staging table, which was by
/// key inside a chunk, so the ids of the two differ inside a run. The digest was recorded on
/// the commit that added it; an id that changes from there on fails this test.
///
/// Both were regenerated when each rule of a hosts line with several names got a line of its own
/// as its raw text (#609): only the raw text of `h2.example` and `h3.example` changed.
/// The second again when `manual-allow` got a pre-loaded rule (#2516): each id is one higher.
/// Both when Picket's own lists came (#3049): each run's number is two higher, and nothing else changed.
const ORACLE_ENTRIES: (usize, &str, &str) = (1830, "2a28ece6349c4d87", "b27826341d6392de");

/// One line of [`oracle_entries`] after the feed and the id: what a stored entry is, its line,
/// its runs, and whether its source dropped it.
#[allow(clippy::too_many_arguments, reason = "the columns of one row")]
fn oracle_line(
    rule_type: &str,
    key: &str,
    kind: &str,
    flags: u64,
    value_json: &str,
    raw: &str,
    line_no: Option<u64>,
    first_run: u64,
    removed_run: Option<u64>,
    last_seen_run: u64,
    dropped: bool,
) -> String {
    let n = |v: Option<u64>| v.map_or(String::new(), |v| v.to_string());
    // An entry without a value has been stored as `{}` and as nothing.
    let value = if value_json == "{}" { "" } else { value_json };
    format!(
        "{rule_type}|{key}|{kind}|{flags}|{value}|{raw}|{}|{first_run}|{}|{last_seen_run}|{dropped}\n",
        n(line_no),
        n(removed_run)
    )
}

/// The FNV-1a digest of the oracle's lines.
fn oracle_digest(lines: &[String]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in lines.iter().flat_map(|l| l.bytes()) {
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Every entry the oracle's feeds have stored: their number, the digest of their lines
/// without the ids (sorted), and the digest of their lines with the ids (by feed and id).
fn oracle_entries(c: &Core) -> (usize, String, String) {
    let mut numbered = Vec::new();
    let mut unnumbered = Vec::new();
    for feed in ["o-ads", "o-hosts", "o-plain"] {
        for r in common::feeds::stored(c, feed) {
            let line = oracle_line(
                &r.rule_type,
                &r.key,
                &r.kind,
                u64::from(r.flags),
                &r.value_json,
                &r.raw,
                r.line_no,
                r.first_run,
                r.removed_run,
                r.last_seen_run,
                r.dropped_at.is_some(),
            );
            numbered.push(format!("{feed}|{}|{line}", r.id));
            unnumbered.push(format!("{feed}|{line}"));
        }
    }
    unnumbered.sort_unstable();
    if let Some(path) = std::env::var_os("PICKET_ORACLE_LINES") {
        std::fs::write(path, numbered.concat()).unwrap();
    }
    (
        numbered.len(),
        oracle_digest(&unnumbered),
        oracle_digest(&numbered),
    )
}

/// The edges' first render at start asks for a compaction build of a bundle over an edge's overlay
/// budget, and the start goes on while it runs. The build keeps the changes it has collected: here
/// one feed's new rule, while it reads the many of the next feed. They were saved before core
/// stopped and are in no build yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compaction_at_start_keeps_the_newest_rules() {
    let c = core().await;
    for feed in ["ca", "cz"] {
        manual_feed(&c, feed, json!({})).await;
        save(&c, feed, &format!("||{feed}.example^\n")).await;
    }
    put_entity(
        &c,
        "bundles",
        "cb",
        json!({"id": "cb", "name": "cb", "feeds": [{"feed": "ca"}, {"feed": "cz"}]}),
    )
    .await;
    block_in_default(&c, "cb").await;
    edge_with_overlay(&c, "e1", 1).await;
    build(&c, "cb").await.unwrap();
    save(&c, "ca", "||ca.example^\n||ca2.example^\n").await;
    build(&c, "cb").await.unwrap();
    // The builds the configuration changes ask for end first: one could take in the saves below.
    common::settled(&c).await;
    let head = build_row(&c, "cb").await.unwrap().1.unwrap();
    save_only(
        &c,
        "ca",
        "||ca.example^\n||ca2.example^\n||new.example^\n",
        &["cb"],
    )
    .await;
    let many: String = (0..60_000).map(|i| format!("||z{i:05}.example^\n")).collect();
    save_only(&c, "cz", &many, &["cb"]).await;
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    c.stop.cancel();
    drop(c);
    // An overlay past the edge's budget, without the tens of thousands of changes one takes.
    let db = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
    let big = 2 * 1024 * 1024;
    assert_eq!(
        db.execute(
            "UPDATE bundle_shards SET overlay_bytes = ?1 WHERE bundle_id = 'cb' AND deltas > 0",
            [big]
        )
        .unwrap(),
        1
    );
    db.execute(
        "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.overlay_bytes', ?1) WHERE head_id = ?2",
        rusqlite::params![big, head],
    )
    .unwrap();
    drop(db);

    let c = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    let asked: i64 = q(
        &c,
        "SELECT count(*) FROM bundle_versions
         WHERE bundle_id = 'cb' AND stats_json LIKE '%overlay budget of edge e1%'",
    )
    .await;
    assert!(asked >= 1, "the first render asked for a compaction build");
    let head = settle(&c, "cb").await.unwrap();
    let names = [
        "ca.example",
        "ca2.example",
        "new.example",
        "z00000.example",
        "z59999.example",
    ];
    let blocked: BTreeMap<String, String> = names.map(|n| (n.into(), "block".into())).into();
    assert_eq!(decisions_of(&c, &head, &names), blocked);
}

/// The head and the mode of `bundle`'s last build.
async fn last_build(c: &Core, bundle: &str) -> (String, String) {
    let head = build_row(c, bundle).await.unwrap().1.unwrap();
    let mode: String = q(
        c,
        &format!(
            "SELECT json_extract(stats_json, '$.mode') FROM bundle_versions
             WHERE bundle_id = '{bundle}' AND head_id = '{head}'"
        ),
    )
    .await;
    (head, mode)
}

/// A changed definition builds the same keys, values, tiers, address runs and answers over the
/// version before it as from nothing, also when its work files spill (#2219): one feed leaves, one
/// joins, then the names of a third move to the cold part. The build after it changes nothing and
/// keeps the version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_definition_builds_what_a_fresh_build_does() {
    for spill in [false, true] {
        let c = core().await;
        if spill {
            c.state.keys.set_spill_limits(SpillLimits {
                changed_bytes: 2048,
                ops_bytes: 2048,
                ip_runs: 4,
                ..Default::default()
            });
        }
        common::wait::park_analysis(&c).await;
        let _test_builds_only = c.state.feeds.dirty().suppress_dispatch();
        let names = |p: &str, r: std::ops::Range<usize>| -> String {
            r.map(|i| format!("||{p}{i}.def.example^\n||{p}-{i}.site{}.example^\n", i % 7))
                .collect()
        };
        let stay = format!(
            "{}||parent.example^\n||rw.example^$dnsrewrite=192.0.2.9\n@@||a3.def.example^\n||198.51.100.7^\n",
            names("a", 0..400)
        );
        let leave = format!("{}||parent.example^$client=192.0.2.1\n", names("b", 0..100));
        let join = format!("{}||sub.parent.example^\n||10.1.0.0/16^\n", names("c", 0..150));
        // Names of two feeds: some keep their key when one of them leaves.
        let shared = names("b", 50..120);
        for (feed, text) in [
            ("stay", stay),
            ("leave", leave),
            ("join", join),
            ("shared", shared),
        ] {
            manual_feed(&c, feed, json!({})).await;
            save(&c, feed, &text).await;
        }
        let def = |feeds: Value| json!({"id": "def", "name": "def", "feeds": feeds});
        let first = json!([{"feed": "stay"}, {"feed": "leave"}, {"feed": "shared"}]);
        put_entity(&c, "bundles", "def", def(first)).await;
        let old = build_tiered(&c, "def").await.unwrap();
        let old_keys: Vec<String> = key_names(&c, "def");

        let second = json!([{"feed": "stay"}, {"feed": "join"}, {"feed": "shared"}]);
        put_entity(&c, "bundles", "def", def(second)).await;
        let full = build_tiered(&c, "def").await.unwrap();
        assert_ne!(old, full);
        assert_eq!(last_build(&c, "def").await.1, "full");
        let new_keys = key_names(&c, "def");
        let count = |a: &[String], b: &[String]| {
            let b: std::collections::BTreeSet<&String> = b.iter().collect();
            a.iter().filter(|k| !b.contains(k)).count()
        };
        let stats: String = q(
            &c,
            &format!("SELECT stats_json FROM bundle_versions WHERE bundle_id = 'def' AND head_id = '{full}'"),
        )
        .await;
        let stats: Value = serde_json::from_str(&stats).unwrap();
        assert_eq!(stats["keys_added"], count(&new_keys, &old_keys));
        assert_eq!(stats["keys_deleted"], count(&old_keys, &new_keys));

        let third = json!([{"feed": "stay", "tier": "cold"}, {"feed": "join"}, {"feed": "shared"}]);
        put_entity(&c, "bundles", "def", def(third)).await;
        let full = build_tiered(&c, "def").await.unwrap();
        assert_eq!(last_build(&c, "def").await.1, "full");
        let over_the_old = canonical_bundle_state(&c, "def", &full);

        // Nothing changed: the build that compares every key again keeps the version.
        c.state
            .db
            .write(|db| {
                db.execute(
                    "UPDATE bundle_builds SET definition_hash = 'stale' WHERE bundle_id = 'def'",
                    [],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert_eq!(build(&c, "def").await.unwrap(), full);

        retire(&c, "def").await;
        let fresh = build_tiered(&c, "def").await.unwrap();
        assert_eq!(last_build(&c, "def").await.1, "fresh");
        assert_eq!(over_the_old, canonical_bundle_state(&c, "def", &fresh));
        assert!(
            over_the_old
                .0
                .iter()
                .any(|k| k.1 == picket_rules::compile::Part::Cold)
        );
    }
}

/// The keys of `bundle`'s version.
fn key_names(c: &Core, bundle: &str) -> Vec<String> {
    let rows = c.state.keys.head_rows(bundle).unwrap();
    rows.into_iter().map(|r| r.0).collect()
}

/// Interleaving (docs/decisions/0003-feed-storage.md, Tests): a fold of a member's store
/// between the steps of a build. The build keeps the segments it started with and the runs it
/// reads at, so it builds what an undisturbed build does; the next build reads the folded
/// store and ends at the same head too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fold_between_the_steps_of_a_build_changes_nothing() {
    use picket_core::feeds::{maintain, testkit};
    let list = |p: &str, n: usize| {
        (0..n)
            .map(|i| format!("||{p}{i}.fold.example^\n"))
            .collect::<String>()
    };
    let mut heads = Vec::new();
    for fold in [false, true] {
        let c = core().await;
        manual_feed(&c, "ff", json!({})).await;
        // Before the bundle, whose creation asks for a build: one that ran with the empty feed would make
        // the next build the second version, with another head.
        save(&c, "ff", &list("a", 3000)).await;
        put_entity(
            &c,
            "bundles",
            "fb",
            json!({"id": "fb", "name": "fb", "feeds": [{"feed": "ff"}]}),
        )
        .await;
        let first = build(&c, "fb").await.unwrap();
        // A thousand names leave and 1500 come: a delta past a quarter of the base, so a fold
        // is due.
        save_only(
            &c,
            "ff",
            &format!("{}{}", list("a", 2000), list("b", 1500)),
            &["fb"],
        )
        .await;
        let before = testkit::view(&c.state, "ff").unwrap();
        assert_eq!(before.segs.len(), 2);
        let mut job =
            picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "fb");
        // Past its setup the build has its snapshot; one step more and it is reading changes.
        while job.phase_name() == "setup" {
            job.step().await.unwrap();
        }
        job.step().await.unwrap();
        assert!(
            !["commit", "done"].contains(&job.phase_name()),
            "{}",
            job.phase_name()
        );
        if fold {
            while maintain::step_with(&picket_core::feeds::maintain::MaintainCx::of(&c.state), 500)
                .await
                .unwrap()
            {}
            let after = testkit::view(&c.state, "ff").unwrap();
            assert_eq!(after.segs.len(), 1, "the fold's base");
            assert!(!std::sync::Arc::ptr_eq(&after.segs[0], &before.segs[0]));
        }
        drop(before);
        while job.phase_name() != "done" {
            job.step().await.unwrap();
        }
        drop(job);
        let (second, mode) = last_build(&c, "fb").await;
        assert_eq!(mode, "incremental");
        assert_ne!(first, second);
        save(
            &c,
            "ff",
            &format!("{}{}||late.fold.example^\n", list("a", 1990), list("b", 1500)),
        )
        .await;
        let third = build(&c, "fb").await.unwrap();
        assert_ne!(second, third);
        heads.push((first, second, third));
    }
    assert_eq!(heads[0], heads[1], "undisturbed, then with the fold");
}

/// Interleaving (docs/decisions/0003-feed-storage.md, Tests): between the steps of a bundle's
/// full build, a run of its feed and the P0 delta build of another bundle over the same feed.
/// The full build goes on reading the run it started at, the delta build reads the new one,
/// and every head is the one the same work gives one job after the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delta_build_between_the_steps_of_a_full_build() {
    let list = |p: &str, n: usize| {
        (0..n)
            .map(|i| format!("||{p}{i}.step.example^\n"))
            .collect::<String>()
    };
    let second = format!("{}{}", list("a", 2900), list("b", 50));
    let mut heads = Vec::new();
    for interleaved in [false, true] {
        let c = core().await;
        manual_feed(&c, "pf", json!({})).await;
        for b in ["pd", "pr"] {
            put_entity(
                &c,
                "bundles",
                b,
                json!({"id": b, "name": b, "feeds": [{"feed": "pf"}]}),
            )
            .await;
        }
        save_only(&c, "pf", &list("a", 3000), &["pd", "pr"]).await;
        build(&c, "pd").await.unwrap();
        build(&c, "pr").await.unwrap();
        // As after a change of `pr`'s definition: its next build compiles every key again.
        c.state
            .db
            .write(|db| {
                db.execute(
                    "UPDATE bundle_builds SET definition_hash = 'stale' WHERE bundle_id = 'pr'",
                    [],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let mut job =
            picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "pr");
        while job.phase_name() == "setup" {
            job.step().await.unwrap();
        }
        assert_eq!(job.mode_name(), Some("full"));
        let delta = if interleaved {
            job.step().await.unwrap();
            assert!(
                !["commit", "done"].contains(&job.phase_name()),
                "{}",
                job.phase_name()
            );
            // The run marks its bundles within its job; `pr`'s build is the one in hand.
            save(&c, "pf", &second).await;
            c.state.feeds.dirty().take("pr");
            Some(build(&c, "pd").await.unwrap())
        } else {
            None
        };
        while job.phase_name() != "done" {
            job.step().await.unwrap();
        }
        drop(job);
        let full = last_build(&c, "pr").await.0;
        let delta = match delta {
            Some(d) => d,
            None => {
                save_only(&c, "pf", &second, &["pr"]).await;
                build(&c, "pd").await.unwrap()
            }
        };
        assert_eq!(last_build(&c, "pd").await.1, "incremental");
        let next = build(&c, "pr").await.unwrap();
        assert_ne!(full, next, "the full build read the run it started at");
        assert_eq!(
            build_row(&c, "pr").await.unwrap().2,
            build_row(&c, "pd").await.unwrap().2
        );
        heads.push((full, delta, next));
    }
    assert_eq!(heads[0], heads[1], "one after the other, then interleaved");
}

/// Builds `bundle` and drives its tiering to a fixed point ([`settle_tiered`]).
pub(super) async fn build_tiered(c: &Core, bundle: &str) -> Option<String> {
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        bundle,
        picket_core::compiler::Request {
            reasons: ["test".to_string()].into(),
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    settle_tiered(c, bundle).await
}

/// Waits for `bundle`'s build and then for the tiering around it to come to rest: the dry run a
/// proposed split needs is submitted and reported, and the build that applies the released split
/// has committed, so no later turn of core's own loops asks for another one.
///
/// A test that compares heads across runs needs this. A build applies the split its bundle's
/// builds last applied until the dry run of the proposal reports (bundles.md §2 Tiering), and the
/// release then asks for one more build. Whether that build lands before the test's next step or
/// between two of them decides how many deltas the head chains, and so the head id: both are
/// correct, but they differ, which made the forced-spill comparison below fail under load.
async fn settle_tiered(c: &Core, bundle: &str) -> Option<String> {
    assert!(
        !c.state.compiler.dry_runs_paused(),
        "with dry runs paused the tiering can't come to rest"
    );
    let mut head = None;
    for pass in 0..8 {
        // Rather than waiting for the analysis loop's minute: registers the dry runs due,
        // releases a reported one, and asks for the build that applies it. First, so `settle`
        // never waits for a split whose dry run nobody has submitted yet.
        picket_core::compiler::tier::submit_dry_runs(&picket_core::compiler::BuildCx::of(&c.state)).await;
        // The dry run itself runs on the heavy lane, and the build it releases on the compiler.
        common::idle(c).await;
        let next = settle(c, bundle).await;
        if pass > 0 && next == head {
            return head;
        }
        head = next;
    }
    panic!("bundle {bundle}: its tiering never came to rest");
}

fn staging_scratch_flags(staging: &std::path::Path) -> (bool, bool) {
    let mut saw_spill = false;
    let mut saw_ip_spill = false;
    for entry in std::fs::read_dir(staging).unwrap().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("keyset-scratch-ip") {
            saw_ip_spill = true;
        } else if name.starts_with("keyset-scratch") {
            saw_spill = true;
        }
    }
    (saw_spill, saw_ip_spill)
}

async fn step_manual_build_until_spill(c: &Core, bundle: &str, force_spills: bool) {
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), bundle);
    let mut saw_work = false;
    let mut saw_spill = false;
    let mut saw_ip_spill = false;
    for _ in 0..64 {
        let _ = job.step().await.unwrap();
        assert_ne!(
            job.phase_name(),
            "done",
            "expected manual BuildJob to remain active before interruption"
        );
        saw_work |= c.state.keys.work_files() > 0;
        let (sp, ip_sp) = staging_scratch_flags(&c.dir.path().join("staging"));
        saw_spill |= sp;
        saw_ip_spill |= ip_sp;
        if saw_work && (!force_spills || (saw_spill && saw_ip_spill)) {
            break;
        }
    }
    assert!(saw_work, "expected BuildJob to open BuildWork before drop");
    if force_spills {
        assert!(
            saw_spill,
            "expected forced-spill BuildJob to create key/op scratch files before drop"
        );
        assert!(
            saw_ip_spill,
            "expected forced-spill BuildJob to create keyset-scratch-ip files before drop"
        );
    }
}

/// Production `BuildJob` end-to-end with forced key/op/IP-run spills: exercises mixed rules
/// (`$badfilter`, `$dnsrewrite`, `$denyallow` entities, patterns, regex, host mappings, hyphen
/// ancestors across spill boundaries, IPv4 & IPv6 `::/0`, hot + cold tiers, duplicate feed
/// membership, non-edge warn bundles, cold drop, and cancelled-build cleanup), asserting byte-for-byte
/// identical head IDs and decisions against the default unspilled build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_build_job_with_forced_spills_matches_unspilled_across_mixed_rules() {
    let mut results = Vec::new();
    for force_spills in [false, true] {
        let c = core().await;
        if force_spills {
            c.state.keys.set_spill_limits(SpillLimits {
                changed_bytes: 512,
                ops_bytes: 512,
                ip_runs: 4,
                sort_bytes: 512,
            });
        }
        // Both passes have to make the same builds of m-edge in the same order: its head
        // records the chain of deltas that led to it, so a build more in one pass gives another
        // (equally correct) head. So every build here is one the test asks for. The feeds' dirty
        // set doesn't hand bundles to the compiler while this guard lives (its timers would
        // otherwise build m-edge 10 s after a save, wherever the test then is), and the analysis
        // loop doesn't submit dry runs (it would release a split at a time of its own).
        common::wait::park_analysis(&c).await;
        let _test_builds_only = c.state.feeds.dirty().suppress_dispatch();
        manual_feed(&c, "m-ads", json!({"format": "adblock"})).await;
        manual_feed(&c, "m-aux", json!({"format": "adblock"})).await;
        manual_feed(&c, "m-ips", json!({"format": "plain"})).await;
        manual_feed(&c, "m-hosts", json!({"format": "hosts"})).await;
        manual_feed(&c, "m-cold", json!({"format": "plain"})).await;
        put_entity(
            &c,
            "bundles",
            "m-edge",
            json!({
                "id": "m-edge",
                "name": "m-edge",
                "feeds": [
                    {"feed": "m-ads"},
                    {"feed": "m-aux"},
                    {"feed": "m-ips"},
                    {"feed": "m-hosts"},
                    {"feed": "m-cold", "tier": "cold"},
                ]
            }),
        )
        .await;
        // Reference bundle (no edge bundle: goes Warnings -> Commit directly).
        put_entity(
            &c,
            "bundles",
            "m-warn",
            json!({
                "id": "m-warn",
                "name": "m-warn",
                "purpose": "reference",
                "feeds": [{"feed": "m-ads"}]
            }),
        )
        .await;
        // The new definition builds m-edge and dry runs its first split on its own: both end
        // here, while the feeds are still empty, rather than in the middle of the saves below.
        settle_tiered(&c, "m-edge").await;

        let mut ads1 = String::from(
            "||a.example^\n\
             ||a-b.example^\n\
             ||sub.a.example^\n\
             @@||ok.a.example^\n\
             ||rw.example^$dnsrewrite=192.0.2.9\n\
             ||ent.example^$denyallow=good.*\n\
             ||bf.example^\n\
             ||*.pat.example^\n\
             /^rx[0-9]+\\.example$/\n\
             ||shared.example^\n",
        );
        for i in 0..250 {
            ads1.push_str(&format!("||h{i:04}.bulk.example^\n"));
        }
        save(&c, "m-ads", &ads1).await;
        save(&c, "m-aux", "||bf.example^$badfilter\n||shared.example^\n").await;
        // Disjoint IPv4/IPv6 ranges in a `plain` feed so `ipfold` yields > 4 runs and triggers
        // `IpRunsStage` spilling when `ip_runs` is 4.
        save(
            &c,
            "m-ips",
            "10.0.0.0/24\n10.0.2.0/24\n10.0.4.0/24\n10.0.6.0/24\n10.0.8.0/24\n192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n2001:db8::/48\n2001:db8:2::/48\n2001:db8:4::/48\n::/0\n",
        )
        .await;
        save(
            &c,
            "m-hosts",
            "0.0.0.0 h1.example\n0.0.0.0 h2.example\n127.0.0.1 h3.example\n",
        )
        .await;
        let cold1: String = (0..120).map(|i| format!("c{i:04}.cold.example\n")).collect();
        save(&c, "m-cold", &cold1).await;

        // 1. Fresh builds (edge + reference/non-edge).
        let h1 = build_tiered(&c, "m-edge").await.unwrap();
        // Verify the plain CIDR feed folded into > 4 disjoint runs in v4/10 (exceeding the
        // forced `ip_runs_limit = 4` spill threshold).
        let folded_ip_runs = c
            .state
            .db
            .read({
                let keys = c.state.keys.clone();
                move |db| {
                    use picket_core::compiler::keyset::KeySet;
                    let head = keys.head(db, "m-edge");
                    let v4_10 = head.ip_runs("v4/10".parse().unwrap())?.len();
                    let v6 = head.ip_runs("v6".parse().unwrap())?.len();
                    Ok::<_, anyhow::Error>(v4_10 + v6)
                }
            })
            .await
            .unwrap();
        assert!(
            folded_ip_runs > 4,
            "expected > 4 folded IP runs to exercise IP-run spilling, got {folded_ip_runs}"
        );
        assert!(
            build(&c, "m-warn").await.is_none(),
            "reference bundle publishes no edge head"
        );
        assert_eq!(c.state.keys.work_files(), 0);
        let staging_left: Vec<_> = std::fs::read_dir(c.dir.path().join("staging"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("keyset-scratch"))
            .collect();
        assert!(
            staging_left.is_empty(),
            "leftover scratch after fresh build: {staging_left:?}"
        );

        // 2. Incremental build: remove ancestor `a.example` (revealing `sub.a.example` while
        // keeping `a-b.example`), change rewrite, drop all cold entries.
        let mut ads2 = String::from(
            "||a-b.example^\n\
             ||sub.a.example^\n\
             @@||ok.a.example^\n\
             ||rw.example^$dnsrewrite=192.0.2.10\n\
             ||ent.example^$denyallow=good.*\n\
             ||bf.example^\n\
             ||*.pat.example^\n\
             /^rx[0-9]+\\.example$/\n\
             ||shared.example^\n",
        );
        for i in 10..260 {
            ads2.push_str(&format!("||h{i:04}.bulk.example^\n"));
        }
        save(&c, "m-ads", &ads2).await;
        save(&c, "m-cold", "").await;
        let h2 = build_tiered(&c, "m-edge").await.unwrap();
        assert!(build(&c, "m-warn").await.is_none());

        // 3. Full rebuild after definition change (removing cold feed).
        put_entity(
            &c,
            "bundles",
            "m-edge",
            json!({
                "id": "m-edge",
                "name": "m-edge",
                "feeds": [
                    {"feed": "m-ads"},
                    {"feed": "m-aux"},
                    {"feed": "m-ips"},
                    {"feed": "m-hosts"},
                ]
            }),
        )
        .await;
        let h3 = build_tiered(&c, "m-edge").await.unwrap();

        // 4. Interrupted mid-build recovery: suppress debounced auto-dispatch via `save_only` so
        //    the manual BuildJob owns the bundle guard, drive it until BuildWork (and spilled key,
        //    op, and IP-run scratch files under forced limits) exist on disk while still active,
        //    drop the job, then ask for the builds as a start does + settle (no manual `end_build`).
        let mut cancel_hosts = String::new();
        for i in 0..80 {
            cancel_hosts.push_str(&format!("0.0.0.0 cancel{i:03}.example\n"));
        }
        save_only(&c, "m-hosts", &cancel_hosts, &["m-edge"]).await;
        save_only(
            &c,
            "m-ips",
            "10.0.0.0/24\n10.0.2.0/24\n10.0.4.0/24\n10.0.6.0/24\n10.0.8.0/24\n10.0.10.0/24\n192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n2001:db8::/48\n2001:db8:2::/48\n2001:db8:4::/48\n::/0\n",
            &["m-edge"],
        )
        .await;
        step_manual_build_until_spill(&c, "m-edge", force_spills).await;
        let recovered =
            picket_core::compiler::derive_pending(&picket_core::compiler::BuildCx::of(&c.state), "start")
                .await
                .unwrap();
        assert!(recovered >= 1, "expected recover to schedule interrupted bundle");
        let h4 = settle_tiered(&c, "m-edge").await.unwrap();
        assert_eq!(c.state.keys.work_files(), 0);
        let staging_after: Vec<_> = std::fs::read_dir(c.dir.path().join("staging"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("keyset-scratch"))
            .collect();
        assert!(
            staging_after.is_empty(),
            "leftover scratch after recover: {staging_after:?}"
        );

        let decs = decisions_of(
            &c,
            &h3,
            &[
                "a.example",
                "a-b.example",
                "sub.a.example",
                "ok.a.example",
                "ent.example",
                "good.example",
                "bf.example",
                "rw.example",
                "h1.example",
                "h0050.bulk.example",
                "c0001.cold.example",
            ],
        );
        results.push((h1, h2, h3, h4, decs));
    }
    assert_eq!(
        results[0], results[1],
        "forced-spill production BuildJob must match unspilled build bit-for-bit"
    );
}

/// Canonical compiled state of a bundle: every `(key, part, flags, resolved rich rules, tier)`,
/// every `(ip shard, first, last, flags, resolved rich rules)`, and the published head's
/// `answers_digest`. Resolving `rich_idx` makes incremental and fresh builds directly comparable
/// even when append-only `rich.json` slot indices differ.
type CanonicalKey = (
    String,
    picket_rules::compile::Part,
    u16,
    Option<String>,
    Option<String>,
);
type CanonicalRun = (picket_bundle::ips::IpShardId, u128, u128, u16, Option<String>);

pub(super) fn canonical_bundle_state(
    c: &Core,
    bundle: &str,
    head_id: &str,
) -> (Vec<CanonicalKey>, Vec<CanonicalRun>, String) {
    use picket_bundle::compile::BlobSource;
    use picket_bundle::head::RICH;
    use picket_bundle::rich::RichSegment;
    use picket_bundle::value::Value as BundleValue;

    let blobs = DirBlobs(c.dir.path().to_path_buf());
    let (_, _, head) = load(c, head_id);
    let rich_id = head.segment(RICH).expect("rich segment");
    let rich = RichSegment::from_bytes(&blobs.blob(rich_id).expect("rich blob")).unwrap();
    let resolve_rich = |v: BundleValue| -> Option<String> {
        let idx = v.rich_idx()?;
        assert!(rich.has_set(idx), "unknown rich set index {idx}");
        let mut rules: Vec<String> = rich
            .set(idx)
            .iter()
            .map(|&r| {
                let rule = rich
                    .rule(r)
                    .unwrap_or_else(|| panic!("rich set {idx} references unknown rule {r}"));
                serde_json::to_string(&rule.to_rich_rule()).unwrap()
            })
            .collect();
        rules.sort();
        Some(serde_json::to_string(&rules).unwrap())
    };

    let rows: Vec<CanonicalKey> = c
        .state
        .keys
        .head_rows(bundle)
        .unwrap()
        .into_iter()
        .map(|(k, part, raw_v, tier)| {
            let v = BundleValue::from_stored(raw_v);
            (k, part, v.flags().bits(), resolve_rich(v), tier)
        })
        .collect();

    let view = c.state.keys.registry().view(bundle);
    let mut rw = view.all_runs().unwrap();
    let mut runs: Vec<CanonicalRun> = Vec::new();
    while let Some((shard, run)) = rw.pull().unwrap() {
        runs.push((
            shard,
            run.first,
            run.last,
            run.value.flags().bits(),
            resolve_rich(run.value),
        ));
    }

    (rows, runs, head.answers_digest)
}

/// Multi-feed incremental build scaling and full canonical parity (issue #28): 20 feeds × 3
/// segments (60 segments > old 16-slot FIFO SeekCache) with incremental edits across runs must
/// maintain high seek-cache hit ratio and match a fresh build on every key/part/value/tier, every
/// IP run, and `answers_digest`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_feed_incremental_build_scales_and_matches_fresh() {
    let c = core().await;
    let mut feed_entries = Vec::new();
    for i in 0..20usize {
        let fid = format!("mf{i:02}");
        manual_feed(&c, &fid, json!({})).await;
        feed_entries.push(json!({"feed": fid}));
    }
    put_entity(
        &c,
        "bundles",
        "incr20",
        json!({"id": "incr20", "name": "incr20", "feeds": feed_entries}),
    )
    .await;

    // Run 1: populate all 20 feeds (base segment each) and build `incr20`.
    let make_feed_text = |i: usize, rev: usize| -> String {
        let mut s = String::new();
        for k in 0..60usize {
            let host = format!("k{k:03}.feed{i:02}.example");
            if rev == 2 && k.is_multiple_of(15) {
                continue;
            }
            s.push_str(&format!("||{host}^\n"));
            if k.is_multiple_of(10) {
                s.push_str(&format!("||sub.{host}^\n"));
            }
        }
        // Shared names, hyphenated siblings, rewrite rules, exceptions, and IP rules across feeds.
        s.push_str(&format!("||shared{}.example^\n", i % 5));
        if i.is_multiple_of(4) {
            s.push_str(
                "||ads.example^\n||ads-click.example^\n||sub.ads.example^\n||sub.ads-click.example^\n",
            );
        }
        if i.is_multiple_of(5) {
            s.push_str(&format!(
                "||rw{i}.example^$dnsrewrite=192.0.2.{}\n",
                (i % 200) + 1
            ));
        }
        if i == 1 {
            s.push_str("@@||shared0.example^\n");
        }
        s.push_str(&format!("||10.0.{i}.{rev}^\n"));
        if rev >= 1 {
            for k in 0..10usize {
                s.push_str(&format!("||r1-{k:02}.feed{i:02}.example^\n"));
            }
        }
        if rev >= 2 {
            for k in 0..10usize {
                s.push_str(&format!("||r2-{k:02}.feed{i:02}.example^\n"));
            }
        }
        s
    };

    for i in 0..20usize {
        save(&c, &format!("mf{i:02}"), &make_feed_text(i, 0)).await;
    }
    let h0 = build(&c, "incr20").await.unwrap();

    // Run 2: delta segment 1 on all 20 feeds (40 segments total).
    for i in 0..20usize {
        save(&c, &format!("mf{i:02}"), &make_feed_text(i, 1)).await;
    }
    let h1 = build(&c, "incr20").await.unwrap();
    assert_ne!(h0, h1);

    // Run 3: delta segment 2 on all 20 feeds (60 segments total) — build incrementally and verify
    // per-reader seek-cache scaling across all 60 segments (isolated from concurrent test threads).
    for i in 0..20usize {
        save(&c, &format!("mf{i:02}"), &make_feed_text(i, 2)).await;
    }
    let h_incr = build(&c, "incr20").await.unwrap();
    assert_ne!(h1, h_incr);
    assert_eq!(last_build(&c, "incr20").await.1, "incremental");

    let pairs: Vec<(String, i64)> = (0..20usize)
        .map(|i| (format!("mf{i:02}"), picket_core::entries::HEAD))
        .collect();
    let pair_refs: Vec<(&str, i64)> = pairs.iter().map(|(f, r)| (f.as_str(), *r)).collect();
    let mut reader =
        picket_core::entries::seg::OrderedEntries::open(c.state.entries.registry().clone(), &pair_refs, true)
            .unwrap();
    let mut keys: Vec<String> = c
        .state
        .keys
        .head_rows("incr20")
        .unwrap()
        .into_iter()
        .map(|(k, _, _, _)| k)
        .collect();
    keys.sort();
    for k in &keys {
        reader
            .at_key(k, false, &mut |_, _| std::ops::ControlFlow::Continue(()))
            .unwrap();
    }
    assert!(
        reader.seek_hits() > reader.seek_misses(),
        "expected per-reader seek cache hits ({}) > misses ({}) across 60 segments",
        reader.seek_hits(),
        reader.seek_misses()
    );

    // Fresh build of a sibling bundle over the exact same 20 feeds at the final revision.
    put_entity(
        &c,
        "bundles",
        "fresh20",
        json!({"id": "fresh20", "name": "fresh20", "feeds": feed_entries}),
    )
    .await;
    let h_fresh = build(&c, "fresh20").await.unwrap();
    assert_eq!(last_build(&c, "fresh20").await.1, "fresh");

    let (incr_rows, incr_runs, incr_digest) = canonical_bundle_state(&c, "incr20", &h_incr);
    let (fresh_rows, fresh_runs, fresh_digest) = canonical_bundle_state(&c, "fresh20", &h_fresh);
    assert!(!incr_rows.is_empty());
    assert!(!incr_runs.is_empty());
    assert_eq!(
        incr_rows, fresh_rows,
        "every canonical key/part/value/tier must match fresh"
    );
    assert_eq!(incr_runs, fresh_runs, "every IP run must match fresh");
    assert_eq!(incr_digest, fresh_digest, "answers_digest must match fresh");
}

/// Removing a numeric wildcard ancestor (`||3.4^`, key `"4.3"`) incrementally must rediscover and
/// restore a previously subsumed IPv4 literal (`||1.2.3.4^`, `RuleType::Ip`, domain key `"4.3.2.1"`),
/// both when both feeds take default rule types and when the literal lives in an IP-only member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn numeric_wildcard_removal_restores_ipv4_literal_incrementally() {
    for split_ip_member in [false, true] {
        let c = core().await;
        manual_feed(&c, "num-wild", json!({})).await;
        manual_feed(&c, "num-lit", json!({})).await;
        let feeds_json = if split_ip_member {
            json!([
                {"feed": "num-wild", "rule_types": ["dns"]},
                {"feed": "num-lit", "rule_types": ["ip"]}
            ])
        } else {
            json!([
                {"feed": "num-wild"},
                {"feed": "num-lit"}
            ])
        };
        put_entity(
            &c,
            "bundles",
            "num-incr",
            json!({"id": "num-incr", "name": "num-incr", "feeds": feeds_json}),
        )
        .await;

        save(&c, "num-wild", "||3.4^\n||keep.example^\n").await;
        save(&c, "num-lit", "||1.2.3.4^\n").await;
        let h1 = build(&c, "num-incr").await.unwrap();
        let rows1 = c.state.keys.head_rows("num-incr").unwrap();
        assert!(
            rows1.iter().any(|r| r.0 == "4.3"),
            "split={split_ip_member}: expected numeric wildcard 4.3"
        );
        assert!(
            !rows1.iter().any(|r| r.0 == "4.3.2.1"),
            "split={split_ip_member}: 4.3.2.1 should be subsumed by 4.3 initially"
        );
        let (b1, p1, _) = load(&c, &h1);
        assert_eq!(decide(&b1, &p1, &Q::name("1.2.3.4")), "block");

        // Incrementally remove only `||3.4^` from `num-wild` (leaving `num-lit` untouched).
        save(&c, "num-wild", "||keep.example^\n").await;
        let h2 = build(&c, "num-incr").await.unwrap();
        assert_eq!(last_build(&c, "num-incr").await.1, "incremental");
        let rows2 = c.state.keys.head_rows("num-incr").unwrap();
        assert!(
            rows2.iter().any(|r| r.0 == "4.3.2.1"),
            "split={split_ip_member}: removing *.3.4 must restore IPv4 literal key 4.3.2.1 incrementally"
        );
        let (b2, p2, _) = load(&c, &h2);
        assert_eq!(decide(&b2, &p2, &Q::name("1.2.3.4")), "block");

        // Fresh sibling bundle must agree on every key, IP run, and `answers_digest`.
        put_entity(
            &c,
            "bundles",
            "num-fresh",
            json!({"id": "num-fresh", "name": "num-fresh", "feeds": feeds_json}),
        )
        .await;
        let hf = build(&c, "num-fresh").await.unwrap();
        assert_eq!(
            canonical_bundle_state(&c, "num-incr", &h2),
            canonical_bundle_state(&c, "num-fresh", &hf),
            "split={split_ip_member}: incremental must match fresh canonically"
        );
    }
}

/// `below_ordered` skips IP-only members and falls back to member-priority ordering at
/// `BELOW_PER_CANCELLER` so an earlier member's later-sorting descendant is never crowded out by
/// a later member's >1000 earlier-sorting descendants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn below_ordered_skips_ip_only_members_and_preserves_member_priority_at_cap() {
    let c = core().await;
    manual_feed(&c, "early-dns", json!({})).await;
    manual_feed(&c, "ip-only", json!({})).await;
    manual_feed(&c, "late-cancel", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "cap-cancel",
        json!({
            "id": "cap-cancel",
            "name": "cap-cancel",
            "purpose": "lookup_scope",
            "feeds": [
                {"feed": "early-dns", "rule_types": ["dns"]},
                {"feed": "ip-only", "rule_types": ["ip"]},
                {"feed": "late-cancel", "rule_types": ["dns"]}
            ]
        }),
    )
    .await;

    // Earlier member has a single later-sorting (`z-target`) descendant under `sub.example`.
    save(&c, "early-dns", "||z-target.sub.example^\n").await;
    // IP-only member contains DNS rules under `sub.example` that must NOT be compiled or scanned.
    save(&c, "ip-only", "||00-ignored.sub.example^\n||192.0.2.9^\n").await;
    // Later member has the subdomain canceller `@@||sub.example^` plus > BELOW_PER_CANCELLER
    // earlier-sorting descendants of its own (`a0000`..`a1049`).
    let mut late = String::from("@@||sub.example^\n");
    for i in 0..(picket_core::compiler::guard::BELOW_PER_CANCELLER + 50) {
        late.push_str(&format!("||a{i:04}.sub.example^\n"));
    }
    save(&c, "late-cancel", &late).await;
    build(&c, "cap-cancel").await.unwrap();

    // The cancelling rule listed for `late-cancel` must prove it cancels `early-dns`'s
    // `z-target.sub.example` even though `below` hit the cap.
    let (st, page) = get(&c, "/bundles/cap-cancel/cancellations?feed=late-cancel").await;
    assert_eq!(st, 200, "{page}");
    let items = page["items"].as_array().cloned().unwrap_or_default();
    assert_eq!(items.len(), 1, "expected 1 cancelling rule: {page}");
    let d = &items[0];
    assert_eq!(
        d["proven"], true,
        "member-priority fallback must prove cross-feed hit: {d}"
    );
    assert!(
        d["cancelled"].as_u64().unwrap_or(0) >= 1,
        "expected cancelled >= 1: {d}"
    );
    let sample = d["sample"].as_array().cloned().unwrap_or_default();
    assert!(
        sample.iter().any(|v| v
            .as_str()
            .is_some_and(|s| s.contains("z-target.sub.example") && s.contains("early-dns"))),
        "expected early-dns z-target in sample: {d}"
    );

    // Direct `below_ordered` vs `below` exact parity across 1, cap, and cap + 1 descendants
    // (including a numeric prefix with IP-only members so both paths match identically).
    manual_feed(&c, "num-dns", json!({})).await;
    manual_feed(&c, "num-ip-only", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "cap-parity",
        json!({
            "id": "cap-parity",
            "name": "cap-parity",
            "feeds": [
                {"feed": "num-dns", "rule_types": ["dns"]},
                {"feed": "num-ip-only", "rule_types": ["ip"]}
            ]
        }),
    )
    .await;
    let mut ip_text = String::new();
    for i in 0..20usize {
        ip_text.push_str(&format!("||10.0.{i}.4^\n"));
    }
    save(&c, "num-ip-only", &ip_text).await;
    for count in [1usize, 1000, 1001] {
        let mut dns_text = String::from("@@||3.4^\n");
        for i in 0..count {
            dns_text.push_str(&format!("||n{i:04}.3.4^\n"));
        }
        save(&c, "num-dns", &dns_text).await;
        build(&c, "cap-parity").await.unwrap();

        let entries = c.state.entries.clone();
        let (spec, runs) = {
            let m = c.state.config.model().await.unwrap();
            let b = m.bundles.get("cap-parity").unwrap();
            let spec = picket_core::compiler::spec::Spec::of(b, &m);
            let runs: std::collections::BTreeMap<String, i64> = spec
                .members
                .iter()
                .map(|m| (m.feed.clone(), picket_core::entries::HEAD))
                .collect();
            (spec, runs)
        };
        let (ord_orders, raw_orders) = c
            .state
            .db
            .read(move |db| {
                let view = picket_core::compiler::source::View::new(&entries, &spec, &runs)?;
                let mut ord = view.open_ordered()?;
                let mut bad_a = 0u64;
                let mut bad_b = 0u64;
                let limit = picket_core::compiler::guard::BELOW_PER_CANCELLER + 1;
                let a = view.below_ordered(db, &mut ord, "4.3", limit, &mut bad_a)?;
                let b = view.below(db, "4.3", limit, &mut bad_b)?;
                assert_eq!(bad_a, bad_b);
                let ao: Vec<_> = a.into_iter().map(|r| (r.feed, r.entry_id)).collect();
                let bo: Vec<_> = b.into_iter().map(|r| (r.feed, r.entry_id)).collect();
                Ok::<_, anyhow::Error>((ao, bo))
            })
            .await
            .unwrap();
        assert_eq!(
            ord_orders, raw_orders,
            "count={count}: below_ordered must match below row-for-row"
        );
        assert_eq!(ord_orders.len(), count.min(1001));
    }
}

/// Forcing `Phase::Keys`'s `ancestor_cache` to clear repeatedly (tiny cap) must preserve exact
/// subsumption pruning parity with a fresh build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ancestor_cache_clear_preserves_subsumption_parity() {
    let c = core().await;
    manual_feed(&c, "ac-f1", json!({})).await;
    manual_feed(&c, "ac-f2", json!({})).await;
    let feeds = json!([{"feed": "ac-f1"}, {"feed": "ac-f2"}]);
    put_entity(
        &c,
        "bundles",
        "ac-incr",
        json!({"id": "ac-incr", "name": "ac-incr", "feeds": feeds}),
    )
    .await;

    let mut f1_r1 = String::new();
    let mut f2_r1 = String::new();
    for i in 0..25usize {
        f1_r1.push_str(&format!("||p{i:02}.example^\n"));
        f2_r1.push_str(&format!("||a.p{i:02}.example^\n||b.a.p{i:02}.example^\n"));
    }
    save(&c, "ac-f1", &f1_r1).await;
    save(&c, "ac-f2", &f2_r1).await;
    // Tiny ancestor cache cap (3) forces repeated clears during fresh & incremental builds.
    c.state.compiler.set_ancestor_cache_cap(Some(3));
    let _ = build(&c, "ac-incr").await.unwrap();

    // Incrementally remove half the ancestors and add new ones, verifying exact parity after
    // repeated `ancestor_cache.clear()` cycles.
    let mut f1_r2 = String::new();
    for i in 0..25usize {
        if i.is_multiple_of(2) {
            f1_r2.push_str(&format!("||p{i:02}.example^\n"));
        } else {
            f1_r2.push_str(&format!("||p{i:02}.example^$important\n"));
        }
    }
    save(&c, "ac-f1", &f1_r2).await;
    let h_incr = build(&c, "ac-incr").await.unwrap();
    assert_eq!(last_build(&c, "ac-incr").await.1, "incremental");

    c.state.compiler.set_ancestor_cache_cap(None);
    put_entity(
        &c,
        "bundles",
        "ac-fresh",
        json!({"id": "ac-fresh", "name": "ac-fresh", "feeds": feeds}),
    )
    .await;
    let h_fresh = build(&c, "ac-fresh").await.unwrap();
    assert_eq!(
        canonical_bundle_state(&c, "ac-incr", &h_incr),
        canonical_bundle_state(&c, "ac-fresh", &h_fresh)
    );
}

/// Exercises `Phase::Expand` across >512 roots (`EXPAND_BATCH`) with hyphenated siblings across
/// steps AND `Phase::Cancellations` across >1000 cancellers (reusing `OrderedEntries`, cached
/// patterns, cached IP rules, and batched `raw_of` across chunks), verifying exact parity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expand_over_512_roots_hyphenated_and_multi_chunk_cancellers() {
    let c = core().await;
    manual_feed(&c, "mc-blocks", json!({})).await;
    manual_feed(&c, "mc-allows", json!({})).await;
    let feeds = json!([{"feed": "mc-blocks"}, {"feed": "mc-allows"}]);
    put_entity(
        &c,
        "bundles",
        "mc-incr",
        json!({"id": "mc-incr", "name": "mc-incr", "feeds": feeds}),
    )
    .await;

    let mut b1 = String::new();
    for i in 0..600usize {
        b1.push_str(&format!("||r{i:04}.example^\n||sub.r{i:04}.example^\n"));
        b1.push_str(&format!("||r{i:04}-alt.example^\n||sub.r{i:04}-alt.example^\n"));
    }
    b1.push_str("||192.0.2.10^\n||192.0.2.11^\n");
    save(&c, "mc-blocks", &b1).await;

    let mut a1 = String::from("@@||192.0.2.10^\n");
    for i in 0..1050usize {
        a1.push_str(&format!("@@||c{i:04}.cancel.example^\n"));
    }
    save(&c, "mc-allows", &a1).await;
    let _ = build(&c, "mc-incr").await.unwrap();

    // Remove all 600 base roots AND 600 hyphenated roots (> 512 Expand batch) while keeping their
    // subdomains, so Expand must rediscover every subdomain across multiple EXPAND_BATCH pages.
    let mut b2 = String::new();
    for i in 0..600usize {
        b2.push_str(&format!("||sub.r{i:04}.example^\n||sub.r{i:04}-alt.example^\n"));
    }
    b2.push_str("||192.0.2.10^\n||192.0.2.11^\n||c0005.cancel.example^\n||c1045.cancel.example^\n");
    save(&c, "mc-blocks", &b2).await;
    let h_incr = build(&c, "mc-incr").await.unwrap();
    assert_eq!(last_build(&c, "mc-incr").await.1, "incremental");

    put_entity(
        &c,
        "bundles",
        "mc-fresh",
        json!({"id": "mc-fresh", "name": "mc-fresh", "feeds": feeds}),
    )
    .await;
    let h_fresh = build(&c, "mc-fresh").await.unwrap();
    assert_eq!(
        canonical_bundle_state(&c, "mc-incr", &h_incr),
        canonical_bundle_state(&c, "mc-fresh", &h_fresh)
    );
}

/// Holding a persistent `OrderedEntries` reader while the feed store folds/replaces segments must
/// keep the pinned snapshot readable without errors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fold_while_ordered_entries_held_preserves_snapshot() {
    let c = core().await;
    manual_feed(&c, "fold-feed", json!({})).await;
    for rev in 0..4usize {
        let mut text = String::new();
        for i in 0..100usize {
            text.push_str(&format!("||h{i:03}-r{rev}.fold.example^\n"));
        }
        save(&c, "fold-feed", &text).await;
    }

    let (runs, _pin) = c.state.entries.registry().snapshot(["fold-feed"]);
    let snap_run = runs["fold-feed"];
    let mut reader = picket_core::entries::seg::OrderedEntries::open(
        c.state.entries.registry().clone(),
        &[("fold-feed", snap_run)],
        true,
    )
    .unwrap();
    let before = reader
        .keys_between("example.fold.", "example.fold/", 200)
        .unwrap();
    assert_eq!(before.len(), 100);
    let capture_ids = |rdr: &mut picket_core::entries::seg::OrderedEntries, keys: &[String]| {
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let mut ids = Vec::new();
            rdr.at_key(k, false, &mut |_, e| {
                ids.push((e.feed, e.id, e.first_run, e.removed_run));
                std::ops::ControlFlow::Continue(())
            })
            .unwrap();
            ids.sort();
            out.push((k.clone(), ids));
        }
        out
    };
    let expected = capture_ids(&mut reader, &before);
    assert!(expected.iter().all(|(_, ids)| ids.len() == 1));

    // Add more runs and trigger store maintenance/folding while `reader` and `_pin` are alive.
    for rev in 4..8usize {
        let mut text = String::new();
        for i in 0..100usize {
            text.push_str(&format!("||h{i:03}-r{rev}.fold.example^\n"));
        }
        save(&c, "fold-feed", &text).await;
    }
    while picket_core::feeds::maintain::step(&picket_core::feeds::maintain::MaintainCx::of(&c.state))
        .await
        .unwrap()
    {}

    // The held reader still sees the exact pinned snapshot per key cleanly.
    let actual = capture_ids(&mut reader, &before);
    assert_eq!(actual, expected, "pinned snapshot entries must match per key");
}

/// Complete IP range output of `picket_bundle::runs::fold_runs` over the bundle's current raw
/// rules, grouped by shard so it compares directly against a core build's stored IP runs.
async fn full_fold_ip_runs(
    c: &Core,
    bundle: &str,
) -> BTreeMap<picket_bundle::ips::IpShardId, Vec<CanonicalRun>> {
    use picket_bundle::compile::{CompileOptions, compile_rules};
    use picket_bundle::rich::{RichBuilder, RichSegment};
    use picket_bundle::runs::fold_runs;
    use picket_core::compiler::source::View;
    use picket_core::compiler::spec::{self, Spec};

    let model = c.state.config.model().await.unwrap();
    let def = model.bundles.get(bundle).unwrap().clone();
    let spec = Spec::of(&def, &model);
    let (action, isolated) = (spec.rules_action(), spec.isolates_feeds());
    let entries = c.state.entries.clone();
    let (rules, feeds): (Vec<_>, Vec<String>) = c
        .state
        .db
        .read(move |db| {
            let snap = spec::snapshot(&entries, &spec);
            let view = View::new(&entries, &spec, &snap.runs)?;
            Ok::<_, anyhow::Error>(rows_in_order(&view, db)?)
        })
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.rule, r.feed))
        .unzip();
    let feeds: Vec<&str> = feeds.iter().map(String::as_str).collect();
    let mut opts = CompileOptions::new(action, Some(picket_core::psl::rules_list()));
    opts.feeds = isolated.then_some(feeds.as_slice());
    let compiled = compile_rules(&rules, &opts);
    let ip_inputs: Vec<_> = compiled.ip_rules.into_iter().map(|(_, r)| r).collect();
    let mut rich_builder = RichBuilder::new();
    let folded = fold_runs(&ip_inputs, &mut rich_builder);
    let rich = RichSegment::from_bytes(&rich_builder.to_bytes().unwrap()).unwrap();
    let resolve_rich = |v: picket_bundle::value::Value| -> Option<String> {
        let idx = v.rich_idx()?;
        let mut items: Vec<String> = rich
            .set(idx)
            .iter()
            .map(|&r| serde_json::to_string(&rich.rule(r).unwrap().to_rich_rule()).unwrap())
            .collect();
        items.sort();
        Some(serde_json::to_string(&items).unwrap())
    };
    let mut by_shard: BTreeMap<picket_bundle::ips::IpShardId, Vec<CanonicalRun>> = BTreeMap::new();
    for (shard, shard_runs) in folded {
        let out = by_shard.entry(shard).or_default();
        for run in shard_runs {
            out.push((
                shard,
                run.first,
                run.last,
                run.value.flags().bits(),
                resolve_rich(run.value),
            ));
        }
    }
    by_shard
}

fn runs_by_shard(runs: Vec<CanonicalRun>) -> BTreeMap<picket_bundle::ips::IpShardId, Vec<CanonicalRun>> {
    let mut by_shard: BTreeMap<picket_bundle::ips::IpShardId, Vec<CanonicalRun>> = BTreeMap::new();
    for run in runs {
        by_shard.entry(run.0).or_default().push(run);
    }
    by_shard
}

/// Issue #137 (item 73): an encompassing IPv4/IPv6 CIDR clipped at a page horizon must preserve
/// coverage past the boundary even when subsequent staged range groups compile to zero rules
/// (standalone `$badfilter` and `$badfilter`-cancelled pairs), under both fresh and incremental
/// paged builds with tiny step/work budgets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paged_ip_fold_preserves_coverage_across_empty_compiled_groups() {
    let paged = core().await;
    let unpaged = core().await;
    paged.state.compiler.set_step_rows(Some(1));

    let cidrs = "\
10.0.0.0/8
20.0.0.0/7
2001:db8::/32
::/0
";
    let adblock_v1 = "\
||10.1.0.1^$badfilter
||10.2.0.1^
||10.2.0.1^$badfilter
||20.128.0.1^$badfilter
||21.0.0.1^
||21.0.0.1^$badfilter
@@||21.2.0.5^
||21.3.0.5^$dnstype=A
|https://[2001:db8::1]^$badfilter
|https://[2001:db8:1::1]^
|https://[2001:db8:1::1]^$badfilter
|https://[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]^$badfilter
";

    for c in [&paged, &unpaged] {
        manual_feed(c, "ip-cidrs", json!({"format": "plain"})).await;
        manual_feed(c, "ip-adblock", json!({})).await;
        save(c, "ip-cidrs", cidrs).await;
        save(c, "ip-adblock", adblock_v1).await;
        put_entity(
            c,
            "bundles",
            "ip-paged",
            json!({
                "id": "ip-paged",
                "name": "ip-paged",
                "feeds": [
                    {"feed": "ip-cidrs"},
                    {"feed": "ip-adblock"},
                ]
            }),
        )
        .await;
    }

    // 1. Fresh build under step_rows=1 vs default unpaged build.
    let h_unpaged_1 = build(&unpaged, "ip-paged").await.unwrap();
    let h_paged_1 = build(&paged, "ip-paged").await.unwrap();
    assert_eq!(
        h_paged_1, h_unpaged_1,
        "fresh paged build must match unpaged head"
    );

    let want_runs_1 = full_fold_ip_runs(&unpaged, "ip-paged").await;
    let (_, paged_runs_1, _) = canonical_bundle_state(&paged, "ip-paged", &h_paged_1);
    assert_eq!(
        runs_by_shard(paged_runs_1),
        want_runs_1,
        "fresh paged IP ranges must match full fold_runs"
    );

    // Probe decisions before, at, and past every clipped empty-group horizon.
    let (bundle_1, pages_1, _) = load(&paged, &h_paged_1);
    let ref_1 = reference(&paged, "ip-paged").await;
    for ip in [
        "10.0.0.1",
        "10.1.0.1",
        "10.2.0.1",
        "10.255.255.254",
        "20.0.0.1",
        "20.128.0.1",
        "20.255.255.254",
        "21.0.0.1",
        "21.2.0.5",
        "21.3.0.5",
        "21.255.255.254",
        "2001:db8::1",
        "2001:db8:1::1",
        "2001:db8:ffff::1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        let q = Q::ip(ip);
        assert_eq!(
            decide(&bundle_1, &pages_1, &q),
            decide_ref(&ref_1, &q),
            "fresh decision mismatch at {ip}"
        );
    }

    // 2. Incremental build: add more empty groups and a surviving exception inside the CIDRs,
    //    suppressing auto-dispatch on `paged` so we can drive `BuildJob` step by step and assert
    //    multi-page `ipfold` execution deterministically.
    let adblock_v2 = format!(
        "{adblock_v1}\
||10.3.0.1^$badfilter
@@||10.4.0.1^
|https://[2001:db8:2::1]^$badfilter
"
    );
    save(&unpaged, "ip-adblock", &adblock_v2).await;
    save_only(&paged, "ip-adblock", &adblock_v2, &["ip-paged"]).await;
    let h_unpaged_2 = build(&unpaged, "ip-paged").await.unwrap();
    let mut job = picket_core::compiler::build::BuildJob::new(
        picket_core::compiler::BuildCx::of(&paged.state),
        "ip-paged",
    );
    let mut ipfold_steps = 0usize;
    loop {
        let phase = job.phase_name();
        if phase == "done" {
            break;
        }
        if phase == "ipfold" {
            ipfold_steps += 1;
        }
        job.step().await.unwrap();
    }
    drop(job);
    let h_paged_2 = settle(&paged, "ip-paged").await.unwrap();
    assert!(
        ipfold_steps >= 10,
        "expected many ipfold steps under step_rows=1, got {ipfold_steps}"
    );
    assert_eq!(last_build(&paged, "ip-paged").await.1, "incremental");
    assert_eq!(
        h_paged_2, h_unpaged_2,
        "incremental paged build must match unpaged head"
    );

    let want_runs_2 = full_fold_ip_runs(&unpaged, "ip-paged").await;
    let (_, paged_runs_2, _) = canonical_bundle_state(&paged, "ip-paged", &h_paged_2);
    assert_eq!(
        runs_by_shard(paged_runs_2),
        want_runs_2,
        "incremental paged IP ranges must match full fold_runs"
    );

    let (bundle_2, pages_2, _) = load(&paged, &h_paged_2);
    let ref_2 = reference(&paged, "ip-paged").await;
    for ip in [
        "10.1.0.1",
        "10.3.0.1",
        "10.4.0.1",
        "10.255.255.254",
        "2001:db8:2::1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        let q = Q::ip(ip);
        assert_eq!(
            decide(&bundle_2, &pages_2, &q),
            decide_ref(&ref_2, &q),
            "incremental decision mismatch at {ip}"
        );
    }
}

/// A re-rank of unchanged feeds counts no changed key, though it looks at every key and finds the
/// listed names below them again, in memory or spilled: the cancellation scan and its warnings
/// then stand as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_rank_of_unchanged_feeds_counts_no_changed_key() {
    let c = core().await;
    c.state.keys.set_spill_limits(SpillLimits {
        changed_bytes: 512,
        ..SpillLimits::default()
    });
    manual_feed(&c, "rr", json!({"format": "hosts"})).await;
    let mut text = String::new();
    for i in 0..100 {
        text.push_str(&format!("0.0.0.0 p{i}.example\n0.0.0.0 c.p{i}.example\n"));
    }
    save(&c, "rr", &text).await;
    put_entity(
        &c,
        "bundles",
        "rrb",
        json!({"id": "rrb", "name": "rrb", "hot_max_mib": 1, "feeds": [{"feed": "rr", "tier": "auto"}]}),
    )
    .await;
    build(&c, "rrb").await.unwrap();
    assert_eq!(c.state.keys.head_rows("rrb").unwrap().len(), 200);
    common::idle(&c).await;

    let mut events = c.state.compiler.events();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "rrb",
        picket_core::compiler::Request {
            rerank: true,
            force: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    common::wait::next_build(&c, &mut events, "rrb").await;
    let stats: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT stats_json FROM bundle_builds WHERE bundle_id = 'rrb'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let stats: serde_json::Value = serde_json::from_str(&stats).unwrap();
    assert_eq!(stats["mode"], "incremental", "{stats}");
    assert_eq!(stats["changed_keys"], 0, "{stats}");
}

/// A head just within the size a reader accepts: an update that adds a delta would pass it, so one
/// long chain gets a new base instead, and the build after it starts from the head that leaves. The
/// chains are written into the stored version: updates would take weeks to grow them. So only the first
/// shard's chain and the new bases can be loaded, and those are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_at_its_size_limit_still_builds() {
    use picket_bundle::Head;
    use picket_bundle::head::{DeltaRef, IpShardRef, MAX_HEAD_BYTES};
    const SHARDS: u8 = 200;
    let c = core().await;
    manual_feed(&c, "hl", json!({"format": "plain"})).await;
    let list = |updates: u8, shards: u8| -> String {
        let of = |a: u8| (0..=updates).map(move |u| format!("{a}.0.{u}.0/25\n"));
        (1..=shards).flat_map(of).collect()
    };
    let first = list(1, SHARDS);
    save(&c, "hl", &list(0, SHARDS)).await;
    put_entity(
        &c,
        "bundles",
        "hlb",
        json!({"id": "hlb", "name": "hlb", "feeds": [{"feed": "hl"}]}),
    )
    .await;
    build(&c, "hlb").await.unwrap();
    save(&c, "hl", &first).await;
    let old = build(&c, "hlb").await.unwrap();
    common::settled(&c).await;

    // Every chain but the first shard's repeats its delta, until the head has no room for another.
    let mut head = load(&c, &old).2;
    let parts = head.ip_shards.len();
    assert!(parts > 150, "{parts} parts");
    let mut longer = (1..parts).cycle();
    while let left @ 200.. = MAX_HEAD_BYTES - head.to_bytes().len() {
        for i in longer.by_ref().take((left / 130).max(1)) {
            let r = &mut head.ip_shards[i];
            r.seq += 1;
            let d = r.deltas[0].clone();
            r.deltas.push(DeltaRef { seq: r.seq, ..d });
        }
    }
    let (bytes, new) = head.to_blob();
    picket_core::blobs::write_file(c.dir.path(), &bytes).unwrap();
    let chains: Vec<(String, i64)> = head
        .ip_shards
        .iter()
        .map(|r| (r.ip_shard.to_string(), r.deltas.len() as i64))
        .collect();
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            let now = "2026-01-01T00:00:00.000000Z";
            picket_core::blobs::register_named(&tx, &new, "bundle", bytes.len() as u64, now)?;
            for sql in [
                "UPDATE bundle_version_blobs SET blake3 = ?2 WHERE blake3 = ?1",
                "UPDATE bundle_versions SET head_id = ?2 WHERE head_id = ?1",
                "UPDATE bundle_builds SET head_id = ?2 WHERE head_id = ?1",
            ] {
                tx.execute(sql, [&old, &new])?;
            }
            for (shard, n) in &chains {
                tx.execute(
                    "UPDATE bundle_ip_shards SET deltas = ?1 WHERE bundle_id = 'hlb' AND ip_shard = ?2",
                    rusqlite::params![n, shard],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    for update in 2..=3 {
        save(&c, "hl", &format!("{first}{}", list(update, 1))).await;
        let id = build(&c, "hlb").await.unwrap();
        let blob = std::fs::read(picket_core::blobs::path(c.dir.path(), &id).unwrap()).unwrap();
        let next = Head::from_bytes(&blob).unwrap();
        assert_eq!(
            next.ip_shards[0].deltas.len(),
            usize::from(update),
            "a delta each"
        );
        // Some chains gave way, to bases of the same runs.
        assert!(next.ip_shards.iter().any(|r| r.deltas.is_empty()));
        assert_eq!(next.ip_shards.len(), parts);
        for (r, was) in next.ip_shards.iter().zip(&head.ip_shards).skip(1) {
            assert_eq!((r.ip_shard, r.checksum), (was.ip_shard, was.checksum));
        }
        // They load and block what they did.
        let mut loads = next.clone();
        let whole = |i: usize, r: &IpShardRef| i == 0 || r.deltas.is_empty();
        loads.ip_shards = (0..)
            .zip(next.ip_shards)
            .filter(|(i, r)| whole(*i, r))
            .map(|(_, r)| r)
            .collect();
        let pages = picket_bundle::page::MemPages::default();
        let source = DirBlobs(c.dir.path().to_path_buf());
        let b = picket_bundle::compile::load_bundle(
            &loads.to_bytes(),
            &source,
            Some(&pages),
            loads.pattern_budget,
        )
        .unwrap();
        assert!(loads.ip_shards.len() > 1);
        for r in &loads.ip_shards {
            let a = r.ip_shard.code();
            for (ip, want) in [
                ("0.0.1", true),
                ("0.1.127", true),
                ("0.0.128", false),
                ("9.0.1", false),
            ] {
                let ip = format!("{a}.{ip}");
                let got = decide(&b, &pages, &Q::ip(&ip)) == "block";
                assert_eq!(got, want, "{ip}");
            }
        }
    }
}
