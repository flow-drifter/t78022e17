//! `rich.json` holds a limited number of rules with conditions. A list past it doesn't stop its bundle:
//! the build leaves out the rest in bundle order, and everything that decides from the feeds' rules
//! leaves out the same ones as the edge.

use std::fmt::Write;

use picket_api::logs::BundleVersion;
use picket_bundle::compile::{CompileOptions, compile_rules};
use picket_core::logs::replay::{BundleAt, CandKey, ClientCtx, ReplayCaches, Value as Name, candidates};
use picket_rules::Rule;
use serde_json::{Value, json};

use crate::common::Core;
use crate::common::bundles::*;

/// Sets a list whose feed may answer names and lose most of its rules at once.
async fn set(lists: &Lists, c: &Core, id: &str, text: &str) {
    lists
        .set_as(c, id, text, json!({"rule_policy": {"redirects": "keep"},
            "update_gates": {"max_change_ratio": 1.0, "max_parse_error_ratio": 1.0, "reject_drop_ratio": null}}))
        .await;
}

async fn bundle(c: &Core, feeds: &[&str]) {
    let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
    put_entity(
        c,
        "bundles",
        "rb",
        json!({"id": "rb", "name": "rb", "feeds": feeds}),
    )
    .await;
}

async fn replayed(c: &Core, head: &str, names: Vec<String>) -> Vec<String> {
    replayed_in(c, "rb", head, names).await
}

/// The outcomes replay finds for `names` at version `head` of `bundle`, `incomplete` where it can't tell.
pub(super) async fn replayed_in(
    c: &Core,
    bundle: &'static str,
    head: &str,
    names: Vec<String>,
) -> Vec<String> {
    let caches = ReplayCaches::new(c.state.entries.clone());
    let model = c.state.config.model().await.unwrap();
    let versions = BundleVersion::Plain(picket_api::ids::short_id(head).to_string());
    c.state
        .db
        .read(move |db| {
            let at = BundleAt::resolve(&caches, db, &model, bundle, &versions)?;
            assert!(at.unavailable().is_none(), "{:?}", at.unavailable());
            let client = ClientCtx {
                ip: None,
                names: Vec::new(),
                tags: Vec::new(),
                identity_known: true,
            };
            names
                .iter()
                .map(|n| {
                    let value = Name::Name(n.split('.').map(|l| l.as_bytes().to_vec()).collect());
                    let key = CandKey {
                        versions: "one".into(),
                        value: value.clone(),
                        qtype: 1,
                        profile: String::new(),
                        bundle: bundle.into(),
                        retained: false,
                    };
                    let cands = candidates(db, &caches, &at, key)?;
                    if cands.partial {
                        return Ok("incomplete".into());
                    }
                    Ok(outcome(&client.eval(&cands, &value, 1).outcome))
                })
                .collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

/// How version `head` was built.
async fn mode(c: &Core, head: &str) -> String {
    let head = head.to_string();
    c.state
        .db
        .read(move |db| {
            let sql = "SELECT json_extract(stats_json, '$.mode') FROM bundle_versions WHERE head_id = ?1";
            Ok::<_, anyhow::Error>(db.query_row(sql, [head], |r| r.get(0))?)
        })
        .await
        .unwrap()
}

/// `n` rewrites with 500 names in their conditions each, which fill `rich.json` as many small rules do.
fn rewrites(n: usize) -> String {
    let names: String = (0..500).map(|i| format!("|k{i}.aa")).collect();
    (0..n)
        .map(|i| {
            let ip = format!("10.0.{}.{}", i >> 8, i & 255);
            format!("||r{i}.example^$denyallow=z{i}.aa{names},dnsrewrite={ip}\n")
        })
        .collect()
}

/// The blocks of [`long_list`] with an exclusion each. The limit is reached among them.
const BLOCKS: usize = 4_000;

/// More rules than fit, and one of each other kind past the limit.
fn long_list() -> String {
    let mut s = rewrites(1_000);
    // A rewrite of an address counts once, though it compiles for its name and for its range.
    for i in 0..300 {
        writeln!(s, "|10.200.{}.{}^$dnsrewrite=10.0.0.1", i >> 8, i & 255).unwrap();
    }
    // An address blocked by its text carries the exception for the name of its last octets.
    for i in 0..300 {
        let last = format!("{}.{}.7", i >> 8, i & 255);
        writeln!(s, "||10.{last}^\n@@||{last}^|").unwrap();
    }
    for i in 0..BLOCKS {
        writeln!(s, "||n{i}.test^\n@@||ok.n{i}.test^").unwrap();
    }
    s.push_str(
        "||plain.example^\n||some.example^\n||some.example^$badfilter,dnstype=AAAA\n||pat*.example^$dnstype=A\n\
         ||192.0.2.7^$dnstype=A\n10.9.8.7 mapped.example\n||gone.example^\n@@||gone.example^\n",
    );
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_past_the_limit_leaves_the_bundle_building() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    set(&lists, &c, "big", &long_list()).await;
    set(
        &lists,
        &c,
        "other",
        "||second.example^\n||cond.example^$dnstype=A\n||late.example^\n@@|late.example^\n",
    )
    .await;
    bundle(&c, &["big", "other"]).await;
    let head = build(&c, "rb").await.unwrap();

    // The compile of the whole list by picket-bundle says what is left out.
    let (spec, rows) = reference_rows(&c, "rb").await;
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rows.iter().map(|r| r.feed.as_str()).collect();
    let mut opts = CompileOptions::new(spec.rules_action(), Some(picket_core::psl::rules_list()));
    opts.feeds = Some(&feeds);
    let compiled = compile_rules(&rules, &opts);
    let first = compiled
        .cuts
        .iter()
        .filter(|(_, cut)| cut.is_empty())
        .map(|(i, _)| *i)
        .min()
        .unwrap();
    let edge_of = rows[first].rule.name().unwrap().as_str().to_string();
    let n: usize = edge_of
        .strip_prefix('n')
        .and_then(|s| s.strip_suffix(".test"))
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..BLOCKS - 1).contains(&n), "{n}");
    let reference = reference(&c, "rb")
        .await
        .with_cuts(compiled.cuts.clone())
        .with_rules_left_out(compiled.past_rich.iter().copied());

    let expected = [
        ("r0.example".to_string(), "rewrite"),
        ("r999.example".into(), "rewrite"),
        ("n0.test".into(), "block"),
        ("ok.n0.test".into(), "none"),
        (format!("ok.n{}.test", n - 1), "none"),
        (format!("ok.n{n}.test"), "block"),
        ("ok.n3999.test".into(), "block"),
        ("plain.example".into(), "block"),
        ("some.example".into(), "none"),
        ("pat1.example".into(), "none"),
        ("mapped.example".into(), "none"),
        ("gone.example".into(), "none"),
        ("second.example".into(), "block"),
        ("late.example".into(), "none"),
        ("x.late.example".into(), "block"),
        ("cond.example".into(), "none"),
    ];
    let names: Vec<String> = expected.iter().map(|e| e.0.clone()).collect();
    let (b, pages, _) = load(&c, &head);
    let replay = replayed(&c, &head, names).await;
    for ((name, want), replay) in expected.iter().zip(replay) {
        let q = Q::name(name);
        let edge = decide(&b, &pages, &q);
        assert!(edge.starts_with(want), "{name}: {edge}");
        assert_eq!(edge, decide_ref(&reference, &q), "{name}");
        // An exception is said to have cancelled the block where it did.
        assert_eq!(replay.starts_with("block"), *want == "block", "{name}: {replay}");
        assert_eq!(
            replay.starts_with("rewrite"),
            *want == "rewrite",
            "{name}: {replay}"
        );
    }
    // It reads the whole bundle each time.
    for (name, blocks) in [
        (format!("ok.n{}.test", n - 1), false),
        (format!("ok.n{n}.test"), true),
        ("cond.example".into(), false),
    ] {
        let (st, v) = get(&c, &format!("/bundles/rb/explain?name={name}&head={head}")).await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["outcome"] == "block", blocks, "{name}: {v}");
    }
    let ip = Q::ip("192.0.2.7");
    assert_eq!(decide(&b, &pages, &ip), decide_ref(&reference, &ip));

    let alerts = open_alerts(&c, "bundle_guardrail", "rb").await;
    let alert = alerts
        .iter()
        .find(|a| a.dedupe_key.ends_with(":too_many_conditions"))
        .unwrap();
    let past = BLOCKS - n + 4;
    assert_eq!(alert.details["feeds"], json!({"big": past, "other": 1}));

    // So do the lookup scopes that include the bundle.
    let (entries, model) = (c.state.entries.clone(), c.state.config.model().await.unwrap());
    let held = [
        (format!("ok.n{}.test", n - 1), false),
        (format!("ok.n{n}.test"), true),
        ("cond.example".to_string(), false),
    ];
    c.state
        .db
        .read(move |db| {
            for (name, within) in &held {
                let got = picket_core::lookups::scope::in_bundle(db, &entries, &model, "rb", name, !within)?;
                assert_eq!(got, *within, "{name}");
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Another feed's new block goes out, as a change to the version before.
    lists
        .set(
            &c,
            "other",
            "||second.example^\n||cond.example^$dnstype=A\n||late.example^\n@@|late.example^\n||new.example^\n@@||ok.late.example^\n",
        )
        .await;
    let head = build(&c, "rb").await.unwrap();
    assert_eq!(mode(&c, &head).await, "incremental");
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("new.example")), "block");
    assert_eq!(decide(&b, &pages, &Q::name("ok.n0.test")), "none");
    // Its block of `late.example` would now carry an exclusion, and so keeps whole.
    assert_eq!(decide(&b, &pages, &Q::name("late.example")), "block");

    // Once the list is short again, nothing is left out.
    lists
        .set(
            &c,
            "big",
            "||n3999.test^\n@@||ok.n3999.test^\n10.9.8.7 mapped.example\n",
        )
        .await;
    let head = build(&c, "rb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    for (name, want) in [
        ("n3999.test", "block"),
        ("ok.n3999.test", "none"),
        ("cond.example", "block"),
        ("new.example", "block"),
        ("r0.example", "none"),
    ] {
        assert_eq!(decide(&b, &pages, &Q::name(name)), want, "{name}");
    }
    let alerts = open_alerts(&c, "bundle_guardrail", "rb").await;
    assert!(
        !alerts
            .iter()
            .any(|a| a.dedupe_key.ends_with(":too_many_conditions")),
        "{alerts:?}"
    );
}

/// Few conditions in very many combinations take room too, one for each: past it, core and the
/// reference compile leave out the same rules, and another feed's block is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn combinations_of_conditions_take_room() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let mut big = rewrites(1_000);
    for i in 0..15_000 {
        let (a, b) = (i / 120, i % 120);
        writeln!(
            big,
            "||c{i}.test^$denyallow=a{a}.aa\n||c{i}.test^$denyallow=b{b}.aa"
        )
        .unwrap();
    }
    set(&lists, &c, "big", &big).await;
    set(&lists, &c, "other", "||second.example^\n").await;
    bundle(&c, &["big", "other"]).await;
    let head = build(&c, "rb").await.unwrap();
    let (spec, rows) = reference_rows(&c, "rb").await;
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rows.iter().map(|r| r.feed.as_str()).collect();
    let mut opts = CompileOptions::new(spec.rules_action(), Some(picket_core::psl::rules_list()));
    opts.feeds = Some(&feeds);
    let compiled = compile_rules(&rules, &opts);
    let first = *compiled.past_rich.first().unwrap();
    let cut = (first - 1_000).div_ceil(2);
    assert!((1..14_000).contains(&cut), "{cut}");
    let (b, pages, _) = load(&c, &head);
    for (name, blocked) in [
        ("c0.test".to_string(), true),
        (format!("c{}.test", cut - 1), true),
        (format!("c{cut}.test"), false),
        ("c14999.test".into(), false),
        ("second.example".into(), true),
    ] {
        assert_eq!(decide(&b, &pages, &Q::name(&name)) == "block", blocked, "{name}");
    }
    let alerts = open_alerts(&c, "bundle_guardrail", "rb").await;
    let alert = alerts
        .iter()
        .find(|a| a.dedupe_key.ends_with(":too_many_conditions"))
        .unwrap();
    assert_eq!(alert.details["count"], compiled.past_rich.len());
}

/// A bundle holds 100,000 rules that name an entity. An exception that names one is none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_that_name_an_entity_past_the_limit_are_left_out() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let mut big = "@@||ok.example^$denyallow=supp.*\n".to_string();
    for i in 0..100_002 {
        writeln!(big, "||e{i}.test^$denyallow=supp.*").unwrap();
    }
    set(&lists, &c, "big", &big).await;
    set(&lists, &c, "other", "||second.example^\n").await;
    bundle(&c, &["big", "other"]).await;
    let head = build(&c, "rb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    for (name, blocked) in [
        ("e0.test", true),
        ("e99999.test", true),
        ("e100000.test", false),
        ("e100001.test", false),
        ("second.example", true),
    ] {
        assert_eq!(decide(&b, &pages, &Q::name(name)) == "block", blocked, "{name}");
    }
}

/// A rewrite added before the others gives each a new place in their order, so none of the previous
/// version's rules is used again. `rich.json` has no room for as many places twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_that_changes_most_rules_builds_afresh() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let mut big = String::new();
    for i in 0..52_000 {
        writeln!(big, "||r{i}.example^$dnsrewrite=10.0.{}.{}", i >> 8, i & 255).unwrap();
    }
    // Its feed comes first, so the list's own lines keep theirs.
    set(&lists, &c, "top", "||plain.example^\n").await;
    set(&lists, &c, "big", &big).await;
    bundle(&c, &["top", "big"]).await;
    build(&c, "rb").await.unwrap();
    let top = "||plain.example^\n||new.example^$dnsrewrite=10.9.9.9\n";
    set(&lists, &c, "top", top).await;
    let head = build(&c, "rb").await.unwrap();
    assert_eq!(mode(&c, &head).await, "fresh");
    let (b, pages, _) = load(&c, &head);
    for name in ["new.example", "r0.example", "r51999.example"] {
        let got = decide(&b, &pages, &Q::name(name));
        assert!(got.starts_with("rewrite"), "{name}: {got}");
    }
    assert!(open_alerts(&c, "bundle_build_failed", "rb").await.is_empty());
}

/// A block that is a rule only for its exclusions makes one more combination with each rule with
/// conditions at its name. Nothing is left out while the bundle can be written with them. Past that, core and
/// the reference compile leave out the same rules, also in an incremental build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn combinations_of_an_exclusion_and_a_condition_take_room() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    // Other rules that nearly fill `rich.json`, and `side` conditions at names below each of `side`
    // exceptions.
    let list = |side: usize| {
        let mut out = rewrites(1_015);
        for j in 0..side {
            writeln!(out, "@@||d{j}.test^|").unwrap();
        }
        for (a, d) in (0..side * side).map(|i| (i / side, i % side)) {
            writeln!(
                out,
                "||c{a}.d{d}.test^\n||c{a}.d{d}.test^$important,denyallow=a{a}.aa|test"
            )
            .unwrap();
        }
        out
    };
    let too_many = async || {
        let alerts = open_alerts(&c, "bundle_guardrail", "rb").await;
        alerts
            .into_iter()
            .find(|a| a.dedupe_key.ends_with(":too_many_conditions"))
    };
    const SIDE: usize = 320;
    const LAST: usize = SIDE * SIDE - 1;
    set(&lists, &c, "big", &list(SIDE)).await;
    set(&lists, &c, "other", "||second.example^\n").await;
    bundle(&c, &["big", "other"]).await;
    build(&c, "rb").await.unwrap();
    let (spec, rows) = reference_rows(&c, "rb").await;
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rows.iter().map(|r| r.feed.as_str()).collect();
    let mut opts = CompileOptions::new(spec.rules_action(), Some(picket_core::psl::rules_list()));
    opts.feeds = Some(&feeds);
    let compiled = compile_rules(&rules, &opts);
    let first = *compiled.past_rich.first().unwrap();
    let cut = (first - 1_015 - SIDE) / 2;
    assert!((1..LAST - 1).contains(&cut), "{cut}");
    let reference = reference(&c, "rb")
        .await
        .with_cuts(compiled.cuts.clone())
        .with_rules_left_out(compiled.past_rich.iter().copied());
    for edited in [false, true] {
        if edited {
            set(&lists, &c, "other", "||second.example^\n||new.example^\n").await;
        }
        let head = build(&c, "rb").await.unwrap();
        if edited {
            assert_eq!(mode(&c, &head).await, "incremental");
        }
        let (b, pages, _) = load(&c, &head);
        // Nothing blocks these until the plain block keeps whole.
        let at = |i: usize| format!("x.c{}.d{}.test", i / SIDE, i % SIDE);
        let expected = [
            (at(0), false),
            (at(cut - 1), false),
            (at(cut + 1), true),
            (at(LAST), true),
            ("second.example".into(), true),
            ("new.example".into(), edited),
        ];
        let names = expected.iter().map(|e| e.0.clone()).collect();
        let replay = replayed(&c, &head, names).await;
        for ((name, blocked), replay) in expected.iter().zip(replay) {
            let edge = decide(&b, &pages, &Q::name(name));
            // The reference is of the rules before the edit.
            if name != "new.example" {
                assert_eq!(edge, decide_ref(&reference, &Q::name(name)), "{name}");
            }
            assert_eq!(edge == "block", *blocked, "{name}");
            assert_eq!(replay == "block", *blocked, "{name}: {replay}");
        }
        let alert = too_many().await.unwrap();
        let whole = compiled.cuts.values().filter(|cut| cut.is_empty()).count();
        assert_eq!(alert.details["count"], compiled.past_rich.len() + whole);
    }
    set(&lists, &c, "big", &list(120)).await;
    let head = build(&c, "rb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("x.c119.d119.test")), "none");
    assert!(too_many().await.is_none());
}
