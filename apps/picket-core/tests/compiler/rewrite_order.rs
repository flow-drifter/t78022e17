//! Which of several matching `$dnsrewrite` rules answers depends on every network rule before them in
//! the bundle. Explain and replay read one value's rules only, and take the order from the published
//! `rich.json`; Explain says when it has none.

use std::fmt::Write as _;

use picket_api::logs::BundleVersion;
use picket_core::logs::replay::{BundleAt, CandKey, ClientCtx, ReplayCaches, Value as Logged, candidates};
use picket_rules::Outcome;
use serde_json::{Value, json};

use crate::common::bundles::*;
use crate::common::{Core, start_core};

/// Two rules for one name: which answers depends on the rules before them.
const PAIR: &str = "||abc.com^$dnsrewrite=NXDOMAIN\n||abc.com^$dnsrewrite=REFUSED\n";

fn question(value: &str) -> Q {
    match value.parse::<std::net::IpAddr>() {
        Ok(_) => Q::ip(value),
        Err(_) => Q::name(value),
    }
}

async fn block_bundle(c: &Core, id: &str, feeds: &[&str]) {
    for feed in feeds {
        manual_feed(c, feed, json!({})).await;
    }
    let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
    put_entity(c, "bundles", id, json!({"id": id, "name": id, "feeds": feeds})).await;
}

/// What an edge answers for each value.
fn edge(c: &Core, head: &str, values: &[&str]) -> Vec<String> {
    let (b, pages, _) = load(c, head);
    values.iter().map(|v| decide(&b, &pages, &question(v))).collect()
}

/// Explain's answer, and whether it says that it doesn't know which rewrite answers.
async fn explained(c: &Core, bundle: &str, value: &str, head: Option<&str>) -> (String, bool) {
    let head = head.map(|h| format!("&head={h}")).unwrap_or_default();
    let (st, e) = get(c, &format!("/bundles/{bundle}/explain?name={value}{head}")).await;
    assert_eq!(st, 200, "{e}");
    let text = match serde_json::from_value(e["outcome"].clone()).unwrap() {
        Outcome::Exception => outcome(&Outcome::None),
        o => outcome(&o),
    };
    (text, e["rewrite_order_unknown"].as_bool().unwrap())
}

/// Replay's answer for each value at version `head`, and whether its candidates are partial.
async fn replayed(c: &Core, bundle: &'static str, head: &str, values: &[&str]) -> Vec<(String, bool)> {
    let caches = ReplayCaches::new(c.state.entries.clone());
    let model = c.state.config.model().await.unwrap();
    let versions = BundleVersion::Plain(picket_api::ids::short_id(head).to_string());
    let values: Vec<String> = values.iter().map(ToString::to_string).collect();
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
            values
                .iter()
                .map(|v| {
                    let value = match v.parse() {
                        Ok(ip) => Logged::Ip(ip),
                        Err(_) => Logged::Name(v.split('.').map(|l| l.as_bytes().to_vec()).collect()),
                    };
                    let key = CandKey {
                        versions: "one".into(),
                        value: value.clone(),
                        qtype: 1,
                        profile: String::new(),
                        bundle: bundle.into(),
                        retained: false,
                    };
                    let cands = candidates(db, &caches, &at, key)?;
                    let all = client.eval(&cands, &value, 1).outcome;
                    // The same candidates in a matcher of their own.
                    let copy = cands.without(&caches, at.purpose().unwrap(), |_| false);
                    assert_eq!(client.eval(&copy, &value, 1).outcome, all, "{v}");
                    let text = match all {
                        Outcome::Exception => outcome(&Outcome::None),
                        o => outcome(&o),
                    };
                    Ok((text, cands.partial))
                })
                .collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

/// Explain and replay answer each value at `head` as an edge does, and are sure of it. `current`: the
/// head holds the feeds as they stand.
async fn check(c: &Core, bundle: &'static str, head: &str, values: &[&str], current: bool) {
    let want = edge(c, head, values);
    let replay = replayed(c, bundle, head, values).await;
    for ((value, want), replay) in values.iter().zip(want).zip(replay) {
        let want = (want, false);
        assert_eq!(replay, want, "{value} replayed");
        assert_eq!(
            explained(c, bundle, value, Some(head)).await,
            want,
            "{value} at the head"
        );
        if current {
            assert_eq!(explained(c, bundle, value, None).await, want, "{value} now");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_and_replay_order_rewrites_as_the_bundle_does() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    block_bundle(&c, "rb", &["first", "second"]).await;
    let values = ["abc.com", "www.abc.com", "1.2.3.4"];
    save(&c, "first", "||abc.co.uk^\n||1.2.3.5^\n").await;
    let pairs = format!("{PAIR}||1.2.3.4^$dnsrewrite=NXDOMAIN\n||1.2.3.4^$dnsrewrite=REFUSED\n");
    save(&c, "second", &pairs).await;
    let old = build(&c, "rb").await.unwrap();
    assert_eq!(edge(&c, &old, &values), ["rewrite rcode 5"; 3]);
    check(&c, "rb", &old, &values, true).await;

    // Without the rules before them the others answer, in an incremental build too.
    save(&c, "first", "||other.example^\n").await;
    let new = build(&c, "rb").await.unwrap();
    assert_eq!(edge(&c, &new, &values), ["rewrite rcode 3"; 3]);
    check(&c, "rb", &new, &values, true).await;
    check(&c, "rb", &old, &values, false).await;
}

/// A lookup scope holds a name whose first rewrite refuses it, not one rewritten to itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_scopes_rewrites_are_ordered_too() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "sf", json!({})).await;
    let def = json!({"id": "sb", "name": "sb", "purpose": "lookup_scope", "feeds": [{"feed": "sf"}]});
    put_entity(&c, "bundles", "sb", def).await;
    let rules = "||abc.co.uk^\n||abc.com^$dnsrewrite=abc.com\n||abc.com^$dnsrewrite=REFUSED\n";
    save(&c, "sf", rules).await;
    let head = build(&c, "sb").await.unwrap();
    assert_eq!(edge(&c, &head, &["abc.com"]), ["in-scope"]);
    check(&c, "sb", &head, &["abc.com"], true).await;
}

/// A build after a bundle's feeds are reordered can publish the version it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_orders_rewrites_after_the_feeds_are_reordered() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    block_bundle(&c, "ob", &["plain", "rewrites"]).await;
    save(&c, "plain", "||other.example^\n").await;
    save(&c, "rewrites", &format!("||abc.co.uk^\n{PAIR}")).await;
    let old = build(&c, "ob").await.unwrap();
    let feeds = json!([{"feed": "rewrites"}, {"feed": "plain"}]);
    put_entity(
        &c,
        "bundles",
        "ob",
        json!({"id": "ob", "name": "ob", "feeds": feeds}),
    )
    .await;
    let new = build(&c, "ob").await.unwrap();
    assert_eq!(new, old);
    check(&c, "ob", &new, &["abc.com"], true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_says_when_it_does_not_know_which_rewrite_answers() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    block_bundle(&c, "ub", &["uf"]).await;
    let rest = "||one.example^$dnsrewrite=REFUSED\n||block.example^\n\
                ||both.example^$dnsrewrite=192.0.2.1\n||both.example^$dnsrewrite=2001:db8::1\n\
                ||gone.example^$dnsrewrite=NXDOMAIN\n||gone.example^$dnsrewrite=REFUSED\n\
                ||gone.example^$dnsrewrite=REFUSED,badfilter\n\
                ||refused.example^$dnsrewrite=REFUSED\n||refused.example^$dnsrewrite=192.0.2.1\n\
                ||lifted.example^$dnsrewrite=REFUSED\n@@||lifted.example^$dnsrewrite=REFUSED\n";
    save(&c, "uf", &format!("||abc.co.uk^\n{PAIR}{rest}")).await;
    let unknown = async |names: &[&str]| {
        let mut out = Vec::new();
        for n in names {
            out.push(explained(&c, "ub", n, None).await.1);
        }
        out
    };
    // One rewrite, no rewrite, answers that merge, a code that answers before any record, and an
    // exception that cancels the only rewrite.
    let sure = [
        "one.example",
        "block.example",
        "both.example",
        "refused.example",
        "lifted.example",
    ];
    // Not built, built, and edited since.
    assert_eq!(unknown(&["abc.com"]).await, [true]);
    assert_eq!(unknown(&sure).await, [false; 5]);
    let head = build(&c, "ub").await.unwrap();
    check(
        &c,
        "ub",
        &head,
        &["abc.com", "gone.example", "both.example"],
        true,
    )
    .await;
    save(&c, "uf", &format!("{PAIR}{rest}")).await;
    assert_eq!(unknown(&["abc.com"]).await, [true]);
    assert_eq!(unknown(&sure).await, [false; 5]);
    check(&c, "ub", &head, &["abc.com"], false).await;

    // The version is kept, but not its `rich.json`.
    let id = load(&c, &head)
        .2
        .segment(picket_bundle::head::RICH)
        .unwrap()
        .to_string();
    std::fs::remove_file(picket_core::blobs::path(c.dir.path(), &id).unwrap()).unwrap();
    assert!(explained(&c, "ub", "abc.com", Some(&head)).await.1);
    assert!(!explained(&c, "ub", "one.example", Some(&head)).await.1);
    let partial: Vec<bool> = replayed(&c, "ub", &head, &["abc.com", "one.example", "both.example"])
        .await
        .into_iter()
        .map(|r| r.1)
        .collect();
    assert_eq!(partial, [true, false, false]);
}

/// Rewrites, exceptions to them and `$badfilter` rules at names, patterns and an address, among blocks
/// that share their slices, over incremental builds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_rewrites_are_ordered_as_the_bundle_does() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    block_bundle(&c, "mb", &["ma", "mb1"]).await;
    let mut seed = 7u64;
    let mut pick = |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        usize::try_from(seed >> 33).unwrap() % n
    };
    let targets = [
        "||abcdef.com^",
        "||www.abcdef.com^",
        "|abcdef.com^",
        "/abcd[e]f/",
        "*bcdef.co*",
        "||192.0.2.77^",
    ];
    let blocks = [
        "||abcde.example^",
        "||xabcdef.net^",
        "||192.0.2.7^",
        "||bcdef.example^",
        "||def.com.example^",
    ];
    let answers = ["NXDOMAIN", "REFUSED", "SERVFAIL", "192.0.2.9", "t.example"];
    for round in 0..6 {
        for feed in ["ma", "mb1"] {
            let mut text = format!("||round{round}.example^\n");
            for _ in 0..12 {
                let target = targets[pick(targets.len())];
                let answer = answers[pick(answers.len())];
                match pick(12) {
                    0 => writeln!(text, "@@{target}$dnsrewrite={answer}").unwrap(),
                    1 => writeln!(text, "{target}$dnsrewrite={answer},badfilter").unwrap(),
                    2 => writeln!(text, "{target}$dnsrewrite={answer},important").unwrap(),
                    3..=6 => writeln!(text, "{target}$dnsrewrite={answer}").unwrap(),
                    _ => writeln!(text, "{}", blocks[pick(blocks.len())]).unwrap(),
                }
            }
            save(&c, feed, &text).await;
        }
        let head = build(&c, "mb").await.unwrap();
        let values = ["abcdef.com", "www.abcdef.com", "xabcdef.com", "192.0.2.77"];
        check(&c, "mb", &head, &values, true).await;
    }
}
