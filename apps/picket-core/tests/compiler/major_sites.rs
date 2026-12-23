//! The warning that a feed of a block bundle blocks a major site: what counts as blocking one, and that
//! the alert follows edits, the bundle's feeds, its deletion and the switch, across a restart too.

use std::collections::BTreeMap;

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::bundles::*;
use crate::common::{self, Core, start_core};

/// The sites each feed is reported for in `bundle`, from the open alerts.
async fn sites(c: &Core, bundle: &str) -> BTreeMap<String, Vec<String>> {
    open_alerts(c, "bundle_guardrail", bundle)
        .await
        .into_iter()
        .filter(|a| a.details["warning"] == "major_site")
        .map(|a| {
            let names = a.details["sites"].as_array().unwrap();
            let names = names.iter().map(|s| s["name"].as_str().unwrap().to_string());
            (a.feed.unwrap(), names.collect())
        })
        .collect()
}

async fn check(c: &Core, bundle: &str, want: &[(&str, &[&str])]) {
    let want: BTreeMap<String, Vec<String>> = want
        .iter()
        .map(|(f, names)| ((*f).to_string(), names.iter().map(|n| (*n).to_string()).collect()))
        .collect();
    assert_eq!(sites(c, bundle).await, want);
}

fn def(id: &str, feeds: &[&str]) -> Value {
    let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
    json!({"id": id, "name": id, "purpose": "block", "feeds": feeds})
}

async fn switch(c: &Core, on: bool) {
    let r = ui(c, Method::PUT, "/settings")
        .json(&json!({"safety_checks": {"major_sites": on}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_query_would_get_decides() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    for (id, text) in [
        ("exact", "google.com\n||fonts.googleapis.com^\n"),
        ("wild", "||goo*le.com^\n/^bing\\./\n||*.gstatic.com^\n"),
        ("open", "||git*hub.com\n"),
        // Lifted, cancelled, answered, or for some devices or types alone.
        (
            "none",
            "||yahoo.com^\n@@||yahoo.com^\n||live.com^\n||live.com^$badfilter\n||x.com^$dnsrewrite=192.0.2.1\n\
             ||zoom.us^$client=192.0.2.9\n||slack.com^$dnstype=AAAA\n||ads.reddit.com^\n203.0.113.5 ebay.com\n",
        ),
        // An exception for one name below leaves nearly everything blocked, one with conditions the block.
        (
            "partly",
            "||cloudfront.net^\n@@||ok.cloudfront.net^\n||apple.com^\n@@||apple.com^$dnstype=A\n",
        ),
        // A name of its own is not below the delivery domain.
        ("itself", "gstatic.com\n"),
    ] {
        lists.set_as(&c, id, text, json!({"format": "adblock"})).await;
    }
    let feeds = ["exact", "wild", "open", "none", "partly", "itself"];
    put_entity(&c, "bundles", "b", def("b", &feeds)).await;
    settle(&c, "b").await.unwrap();
    check(
        &c,
        "b",
        &[
            ("exact", &["google.com", "fonts.googleapis.com"]),
            (
                "wild",
                &[
                    "google.com",
                    "www.google.com",
                    "accounts.google.com",
                    "*.gstatic.com",
                    "fonts.gstatic.com",
                    "play.google.com",
                    "android.clients.google.com",
                    "bing.com",
                ],
            ),
            ("open", &["github.com"]),
            ("partly", &["apple.com", "*.push.apple.com", "*.cloudfront.net"]),
        ],
    )
    .await;
    let alerts = open_alerts(&c, "bundle_guardrail", "b").await;
    let wild = alerts.iter().find(|a| a.feed.as_deref() == Some("wild")).unwrap();
    assert_eq!(
        wild.details["sites"][0],
        json!({"name": "google.com", "rule": "||goo*le.com^", "line": 1})
    );
    assert_eq!(
        wild.title,
        "Feed wild in bundle b blocks major sites: google.com, www.google.com, accounts.google.com and 5 more"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_alert_follows_the_rules_the_bundle_and_the_switch() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for f in ["one", "two"] {
        manual_feed(&c, f, json!({})).await;
    }
    save(&c, "one", "||plain.example^\n|goo*le.com^\n").await;
    save(&c, "two", "||discord.com^\n").await;
    put_entity(&c, "bundles", "b", def("b", &["one", "two"])).await;
    settle(&c, "b").await.unwrap();
    check(&c, "b", &[("one", &["google.com"]), ("two", &["discord.com"])]).await;

    // An edit of patterns alone. The alert stays one, and says what holds now.
    save(&c, "one", "||plain.example^\n|www.goo*le.com^\n").await;
    settle(&c, "b").await.unwrap();
    check(
        &c,
        "b",
        &[("one", &["www.google.com"]), ("two", &["discord.com"])],
    )
    .await;
    let alerts = open_alerts(&c, "bundle_guardrail", "b").await;
    let one = alerts.iter().find(|a| a.feed.as_deref() == Some("one")).unwrap();
    assert_eq!((one.count, one.details["count"].as_u64()), (1, Some(1)));
    save(&c, "one", "||plain.example^\n|goo*le.co^\n").await;
    settle(&c, "b").await.unwrap();
    check(&c, "b", &[("two", &["discord.com"])]).await;

    // Off resolves at once, on finds it again without a build, and both hold across a restart.
    let head = settle(&c, "b").await;
    switch(&c, false).await;
    common::idle(&c).await;
    check(&c, "b", &[]).await;
    save(&c, "one", "||plain.example^\n|goo*le.com^\n").await;
    let built = settle(&c, "b").await;
    assert_ne!(built, head);
    check(&c, "b", &[]).await;
    switch(&c, true).await;
    common::idle(&c).await;
    let both: [(&str, &[&str]); 2] = [("one", &["google.com"]), ("two", &["discord.com"])];
    check(&c, "b", &both).await;
    assert_eq!(settle(&c, "b").await, built, "no build for the switch");

    switch(&c, false).await;
    common::idle(&c).await;
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    common::set_settings(dir.path(), json!({"safety_checks": {"major_sites": true}}));
    let c = common::start_core_in(dir, init, picket_core::run::StartOptions::default()).await;
    common::idle(&c).await;
    check(&c, "b", &both).await;

    // A feed that leaves, and a deleted bundle.
    put_entity(&c, "bundles", "b", def("b", &["two"])).await;
    settle(&c, "b").await.unwrap();
    check(&c, "b", &[("two", &["discord.com"])]).await;
    let r = ui(&c, Method::DELETE, "/bundles/b")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait("the deleted bundle's alerts", || async {
        sites(&c, "b").await.is_empty()
    })
    .await;
}

/// The first rewrite answers, and one to the name itself is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrites_count_in_their_order() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let itself = "||duckduckgo.com^$dnsrewrite=duckduckgo.com\n";
    let refused = "||duckduckgo.c*m^$dnsrewrite=NXDOMAIN;;\n";
    let block = "||duckduckgo.com^\n";
    for (id, text) in [
        ("kept", [itself, refused, block].concat()),
        ("answered", [refused, itself, block].concat()),
    ] {
        manual_feed(&c, id, json!({})).await;
        save(&c, id, &text).await;
    }
    put_entity(&c, "bundles", "b", def("b", &["kept", "answered"])).await;
    settle(&c, "b").await.unwrap();
    check(&c, "b", &[("kept", &["duckduckgo.com"])]).await;
}

/// One feed's edit pushes the pattern of another feed out of the budget, and back in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pattern_past_the_budget_blocks_no_site() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for f in ["first", "last"] {
        manual_feed(&c, f, json!({})).await;
    }
    save(&c, "first", "||plain.example^\n").await;
    save(&c, "last", "|goo*le.com^\n").await;
    let mut b = def("b", &["first", "last"]);
    b["pattern_budget_mib"] = json!(2);
    put_entity(&c, "bundles", "b", b).await;
    settle(&c, "b").await.unwrap();
    let found: (&str, &[&str]) = ("last", &["google.com"]);
    check(&c, "b", &[found]).await;

    let many: String = (0..12).map(|i| format!("/(?:\\w|-){{900}}x{i}/\n")).collect();
    save(&c, "first", &many).await;
    settle(&c, "b").await.unwrap();
    check(&c, "b", &[]).await;
    save(&c, "first", "||plain.example^\n").await;
    settle(&c, "b").await.unwrap();
    check(&c, "b", &[found]).await;
}
