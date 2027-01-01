//! A bundle expands at most eight `$denyallow` entities, and its build leaves out the rules that need
//! another. Everything that decides from the feeds' rules leaves out the same ones as the edge.

use picket_api::logs::BundleVersion;
use picket_core::compiler::source::View;
use picket_core::config::model::Tier;
use picket_core::logs::replay::{BundleAt, CandKey, ClientCtx, ReplayCaches, Value as Name, candidates};
use picket_rules::Outcome;
use picket_rules::compile::Part;
use serde_json::json;

use crate::common::bundles::*;
use crate::common::{Core, start_core};

/// Blocked while its entity is among the first eight; blocked at any time; past the cap as a key and
/// as a pattern; and past it through the condition of the `$badfilter` rule on it.
const NAMES: [&str; 5] = [
    "e8.example",
    "fits.example",
    "target.example",
    "pat1.example",
    "supp.com",
];

/// Rules that name `first` entities before the others need theirs.
fn rules(first: usize) -> String {
    let mut s: String = (1..=first)
        .map(|i| format!("||e{i}.example^$denyallow=x{i}.*\n"))
        .collect();
    s.push_str(
        "||fits.example^$denyallow=x1.*\n||target.example^$denyallow=ninth.*\n||pat*.example^$denyallow=ninth.*\n\
         ||supp.com^\n||supp.com^$denyallow=supp.*,badfilter\n",
    );
    s
}

/// What the published head `head` blocks, as an edge reads it.
fn edge(c: &Core, head: &str) -> Vec<bool> {
    let (b, pages, _) = load(c, head);
    let blocks = |n: &&str| decide(&b, &pages, &Q::name(n)) == "block";
    NAMES.iter().map(blocks).collect()
}

/// What replay finds version `head` of `eb` to block.
async fn replayed(c: &Core, head: &str) -> Vec<bool> {
    let caches = ReplayCaches::new(c.state.entries.clone());
    let versions = BundleVersion::Plain(picket_api::ids::short_id(head).to_string());
    c.state
        .db
        .read(move |db| {
            let at = BundleAt::resolve(&caches, db, "eb", &versions)?;
            assert!(at.unavailable().is_none(), "{:?}", at.unavailable());
            let client = ClientCtx {
                ip: None,
                names: Vec::new(),
                tags: Vec::new(),
                identity_known: true,
            };
            NAMES
                .iter()
                .map(|n| {
                    let value = Name::Name(n.split('.').map(|l| l.as_bytes().to_vec()).collect());
                    let key = CandKey {
                        versions: "one".into(),
                        value: value.clone(),
                        qtype: 1,
                        profile: String::new(),
                        bundle: "eb".into(),
                        retained: false,
                    };
                    let cands = candidates(db, &caches, &at, key)?;
                    Ok(client.eval(&cands, &value, 1).outcome == Outcome::Block)
                })
                .collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

async fn explained(c: &Core, head: &str) -> Vec<bool> {
    let mut out = Vec::new();
    for n in NAMES {
        let (st, v) = get(c, &format!("/bundles/eb/explain?name={n}&head={head}")).await;
        assert_eq!(st, 200, "{v}");
        out.push(v["outcome"] == "block");
    }
    out
}

/// Whether each name is in `bundle` for a lookup scope.
async fn in_scope(c: &Core, bundle: &'static str) -> Vec<bool> {
    let entries = c.state.entries.clone();
    let model = c.state.config.model().await.unwrap();
    c.state
        .db
        .read(move |db| {
            NAMES
                .iter()
                .map(|n| {
                    picket_core::lookups::scope::in_bundle(db, &entries, &model, bundle, n, true)
                        .map_err(anyhow::Error::from)
                })
                .collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

/// Whether reference bundle `er` warns about each name.
async fn warned(c: &Core) -> Vec<bool> {
    let model = c.state.config.model().await.unwrap();
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            let spec = picket_core::compiler::spec::Spec::of(&model.bundles["er"], &model);
            let m = picket_core::compiler::warn::Matcher::load(&entries, db, &spec)?;
            let hit = |n: &&str| {
                let key: Vec<&str> = n.rsplit('.').collect();
                Ok(m.matches_key(&key.join("."))?.is_some())
            };
            NAMES.iter().map(hit).collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_reader_leaves_out_the_rules_past_the_entity_cap() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "ef", json!({})).await;
    save(&c, "ef", &rules(8)).await;
    for (id, purpose) in [("eb", "block"), ("es", "lookup_scope"), ("er", "reference")] {
        let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": [{"feed": "ef"}]});
        put_entity(&c, "bundles", id, def).await;
    }
    let old = build(&c, "eb").await.unwrap();
    let mut versions = vec![(old, [true, true, false, false, false])];
    // With one entity fewer before it, the next one fits, and only the last doesn't.
    save(&c, "ef", &rules(7)).await;
    let new = build(&c, "eb").await.unwrap();
    versions.push((new.clone(), [false, true, true, true, false]));
    for (head, blocked) in &versions {
        assert_eq!(edge(&c, head), blocked, "edge");
        assert_eq!(replayed(&c, head).await, blocked, "replay");
        assert_eq!(explained(&c, head).await, blocked, "explain");
    }
    let (_, now) = versions.remove(1);
    assert_eq!(in_scope(&c, "eb").await, now);
    // A lookup scope that lost a rule can't decide: each name may be one that no lookup is to get.
    assert_eq!(in_scope(&c, "es").await, [true; 5]);
    save(&c, "ef", &rules(8)).await;
    // The warning checks take a name's rule without the `$badfilter` rules on it.
    assert_eq!(warned(&c).await[..4], [true, true, false, false]);
    assert_eq!(in_scope(&c, "es").await, [true; 5]);
    // One more name than fits, and nothing past the cap once it goes.
    save(&c, "ef", &rules(6)).await;
    let all = build(&c, "eb").await.unwrap();
    assert_eq!(edge(&c, &all), [false, true, true, true, true]);
    assert_eq!(replayed(&c, &all).await, [false, true, true, true, true]);
    assert_eq!(in_scope(&c, "es").await, [false, true, true, true, true]);
}

/// A rule with no pattern text, stored under an empty key, counts for the cap like any other: it
/// blocks every name its entity doesn't cover, or nothing when the entity doesn't fit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_without_a_pattern_counts_for_the_entity_cap() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "ef", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "eb",
        json!({"id": "eb", "name": "eb", "feeds": [{"feed": "ef"}]}),
    )
    .await;
    save(&c, "ef", "$denyallow=supp.*\n").await;
    let head = build(&c, "eb").await.unwrap();
    let blocked = [true, true, true, true, false];
    assert_eq!(edge(&c, &head), blocked);
    assert_eq!(replayed(&c, &head).await, blocked);
    // Eight entities before it, and it is the one that doesn't fit. It goes first: a line that stays
    // in the feed keeps its place.
    save(&c, "ef", "||other.example^\n").await;
    save(&c, "ef", &format!("{}$denyallow=supp.*\n", rules(8))).await;
    let head = build(&c, "eb").await.unwrap();
    let blocked = [true, true, false, false, false];
    assert_eq!(edge(&c, &head), blocked);
    assert_eq!(replayed(&c, &head).await, blocked);
}

/// A key's part follows the tiers of every feed that lists it, one whose rule is past the cap too:
/// replay places the key where the build did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_places_a_key_with_a_rule_past_the_cap_as_the_build_does() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "ef", json!({})).await;
    save(&c, "ef", &rules(8)).await;
    manual_feed(&c, "cold", json!({})).await;
    save(&c, "cold", "||target.example^\n||other.example^\n").await;
    let feeds = json!([{"feed": "ef", "tier": "hot"}, {"feed": "cold", "tier": "cold"}]);
    put_entity(
        &c,
        "bundles",
        "eb",
        json!({"id": "eb", "name": "eb", "feeds": feeds}),
    )
    .await;
    let head = build(&c, "eb").await.unwrap();
    let caches = std::sync::Arc::new(ReplayCaches::new(c.state.entries.clone()));
    for (key, part, tier) in [
        ("example.target", Part::Hot, Tier::Hot),
        ("example.other", Part::Cold, Tier::Cold),
    ] {
        let built = c.state.keys.head_rows("eb").unwrap();
        let built = built.iter().find(|r| r.0 == key).unwrap();
        assert_eq!(built.1, part, "{key}");
        let at = c
            .state
            .db
            .read({
                let (caches, head) = (caches.clone(), head.clone());
                let entries = c.state.entries.clone();
                move |db| {
                    let v = caches.version(db, "eb", &head)?;
                    let v = v.as_ref().as_ref().unwrap();
                    let rows = View::new(&entries, &v.spec, &v.runs)?.key_rules(db, key, &mut 0)?;
                    caches.placed(db, v, key, &rows)
                }
            })
            .await
            .unwrap();
        assert_eq!(at.0, tier, "{key}");
        assert!(
            at.1.flags.is_plain_block() && at.1.rich.is_empty(),
            "{key}: {:?}",
            at.1
        );
    }
}
