//! Browser lists end to end (build-and-test.md §5 "Browser lists"; bundles.md §8): a bundle list
//! and a profile's pruned and full lists written from feeds' `browser` rules, served under
//! `/lists/*` with ETag and gzip, `404` for a profile whose list is off, and the warnings.

use crate::common;

use common::bundles::*;
use common::{Core, client, start_core};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    start_core(Some(json!({"web": {"tls": "off"}}))).await
}

/// A manual feed keeping its `browser` rules.
async fn browser_feed(c: &Core, id: &str) {
    manual_feed(
        c,
        id,
        json!({"modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "browser": {"mode": "replace"}}}),
    )
    .await;
}

async fn fetch(c: &Core, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
    let mut r = client().get(format!("{}{path}", c.downloads("http")));
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.send().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundle_and_profile_lists() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    browser_feed(&c, "af").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "al",
        json!({"id": "al", "name": "al", "purpose": "allow", "feeds": [{"feed": "af"}]}),
    )
    .await;
    save(
        &c,
        "bf",
        "||tracker.example^\n||tracker.example/pixel.gif\n||tracker.example^$redirect-rule=noopjs\n||tracker.example^$popup\n\
         tracker.example##.banner\nother.example##.banner\n||good.example/ads.js\n||cdn.example/x.js\n||cdn.example/x.js\n",
    )
    .await;
    save(
        &c,
        "af",
        "||good.example/ads.js\nnews.example##.sponsored\n||video.example^$redirect=noopmp4-1s\n",
    )
    .await;
    build(&c, "bl").await;
    build(&c, "al").await;
    picket_core::lists::build_bundle_list(&c.state, "bl")
        .await
        .unwrap();
    picket_core::lists::build_bundle_list(&c.state, "al")
        .await
        .unwrap();
    // The bundle list: header, rules deduplicated, no DNS rule.
    let r = fetch(&c, "/lists/bl.txt", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let etag = r.headers()["etag"].to_str().unwrap().to_string();
    assert!(r.headers().contains_key("last-modified"));
    let text = r.text().await.unwrap();
    assert!(text.starts_with("! Title: Picket bl\n! Version: "), "{text}");
    assert!(text.contains("! Expires: 1 hours\n"));
    assert_eq!(text.matches("||cdn.example/x.js\n").count(), 1, "deduplicated");
    assert!(
        !text.lines().any(|l| l == "||tracker.example^"),
        "a dns rule isn't a browser rule"
    );
    // ETag and gzip.
    let r = fetch(&c, "/lists/bl.txt", &[("If-None-Match", &etag)]).await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    // The gzip copy, as it goes over the wire (no client-side decoding).
    let raw = reqwest::Client::builder().no_proxy().no_gzip().build().unwrap();
    let r = raw
        .get(format!("{}/lists/bl.txt", c.downloads("http")))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers().get("content-encoding").map(|v| v.to_str().unwrap()),
        Some("gzip")
    );
    let gz = r.bytes().await.unwrap();
    let mut body = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&gz[..]), &mut body).unwrap();
    assert_eq!(body, text, "the gzip copy holds the same list");
    // The allow bundle's list: exceptions; $redirect dropped.
    let text = fetch(&c, "/lists/al.txt", &[]).await.text().await.unwrap();
    assert!(text.contains("@@||good.example/ads.js\n"));
    assert!(text.contains("news.example#@#.sponsored\n"));
    assert!(!text.contains("video.example"));
    // Profile lists: automatic once a profile uses a bundle with browser rules.
    assert_eq!(
        fetch(&c, "/lists/profiles/default.txt", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["allow"] = json!(["al"]);
    p["block"] = json!(["bl"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let pruned = fetch(&c, "/lists/profiles/default.txt", &[])
        .await
        .text()
        .await
        .unwrap();
    let full = fetch(&c, "/lists/profiles/default-all.txt", &[])
        .await
        .text()
        .await
        .unwrap();
    assert!(pruned.starts_with("! Title: Picket profile default\n"));
    assert!(full.starts_with("! Title: Picket profile default (all)\n"));
    // The allow's exception first; the block it cancels exactly left out of both.
    assert!(full.contains("@@||good.example/ads.js\n") && !full.contains("\n||good.example/ads.js\n"));
    // DNS blocks tracker.example and its subdomains: the pruned list leaves out its network and
    // cosmetic rules, keeps the popup rule, and writes the $redirect-rule as $redirect.
    assert!(!pruned.contains("||tracker.example/pixel.gif"));
    assert!(!pruned.contains("tracker.example##.banner"));
    assert!(pruned.contains("||tracker.example^$popup\n"));
    assert!(pruned.contains("||tracker.example^$redirect=noopjs\n"));
    assert!(pruned.contains("other.example##.banner\n"));
    // The full list keeps them, the $redirect-rule as written.
    assert!(full.contains("||tracker.example/pixel.gif\n"));
    assert!(full.contains("||tracker.example^$redirect-rule=noopjs\n"));
    // The UI lists every served list with its counts.
    let (_, lists) = get(&c, "/browser-lists").await;
    let pruned_row = lists
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["url"] == "/lists/profiles/default.txt")
        .unwrap()
        .clone();
    assert!(
        pruned_row["stats"]["dns_blocked"].as_u64().unwrap() >= 2,
        "{pruned_row}"
    );
    assert_eq!(pruned_row["stats"]["cancelled"], 1);
    // Remove contributing browser bundles: 404, the files gone.
    p["allow"] = json!([]);
    p["block"] = json!([]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    assert_eq!(
        fetch(&c, "/lists/profiles/default.txt", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(&c, "/lists/profiles/default-all.txt", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(&c, "/lists/nope.txt", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(&c, "/lists/..%2Fcore.db", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
}

/// Browser list warnings (bundles.md §8): an exception of one feed exactly cancelling another
/// feed's rule in a bundle list raises one `bundle_guardrail`, resolved once the exception goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_list_warnings() {
    let c = core().await;
    browser_feed(&c, "w1").await;
    browser_feed(&c, "w2").await;
    put_entity(
        &c,
        "bundles",
        "wl",
        json!({"id": "wl", "name": "wl", "feeds": [{"feed": "w1"}, {"feed": "w2"}]}),
    )
    .await;
    save(&c, "w1", "||ads.example/banner.js\n").await;
    save(&c, "w2", "@@||ads.example/banner.js\n").await;
    build(&c, "wl").await;
    picket_core::lists::build_bundle_list(&c.state, "wl")
        .await
        .unwrap();
    let open = |c: &Core| {
        let st = c.state.clone();
        async move {
            st.alerts
                .list(
                    picket_core::alerts::AlertFilter {
                        kind: Some("bundle_guardrail".into()),
                        bundle: Some("wl".into()),
                        state: Some(picket_core::alerts::AlertState::Open),
                        ..Default::default()
                    },
                    None,
                    50,
                )
                .await
                .unwrap()
                .into_iter()
                .filter(|a| a.details["warning"] == "browser_between_feeds")
                .map(|a| a.details)
                .collect::<Vec<Value>>()
        }
    };
    let w = open(&c).await;
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0]["rule"], "@@||ads.example/banner.js");
    save(&c, "w2", "").await;
    build(&c, "wl").await;
    picket_core::lists::build_bundle_list(&c.state, "wl")
        .await
        .unwrap();
    assert!(open(&c).await.is_empty());
}

/// The served text of a list (empty while it isn't served).
/// Issue 80: browser rules with no restriction and a pattern under 3 characters (`$image`,
/// `*$third-party`, `$removeparam=utm_source`, `@@*$script`) are kept through ingest and reach the
/// browser list as written; the run counts them as a non-blocking notice with samples. A broad DNS
/// rule is still dropped as too wide, and a feed whose browser mode drops browser rules keeps none
/// (and notes none).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broad_browser_rules_reach_the_lists() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]}),
    )
    .await;
    let broad = [
        "$removeparam=utm_source",
        "$image,third-party",
        "*$third-party",
        "@@*$script",
    ];
    save(
        &c,
        "bf",
        &format!("{}\n||ok.example/ads.js\n*\n||dns.example^\n", broad.join("\n")),
    )
    .await;
    let parse = |feed: &str| {
        let f = feed.to_string();
        let state = c.state.clone();
        async move {
            let s: String = state
                .db
                .read(move |db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT parse_json FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
                        [f],
                        |r| r.get(0),
                    )?)
                })
                .await
                .unwrap();
            serde_json::from_str::<Value>(&s).unwrap()
        }
    };
    let p = parse("bf").await;
    assert_eq!(p["entries"]["browser"], 5, "{p}");
    assert_eq!(p["warnings"], json!({"TooWide": 1}), "only the DNS `*`: {p}");
    assert_eq!(
        p["notices"],
        json!({"BroadBrowser": 4, "UndelegatedTld": 1}),
        "{p}"
    );
    assert_eq!(p["notice_samples"][0]["text"], broad[0], "{p}");
    assert_eq!(p["notice_samples"][0]["line_no"], 1, "{p}");
    build(&c, "bl").await;
    picket_core::lists::build_bundle_list(&c.state, "bl")
        .await
        .unwrap();
    let text = served(&c, "/lists/bl.txt").await;
    for l in broad.iter().chain(&["||ok.example/ads.js"]) {
        assert!(text.lines().any(|x| x == *l), "{l} in the list: {text}");
    }
    assert!(!text.lines().any(|x| x == "*"), "{text}");
    // Browser rules dropped by the feed's mode: none kept, no notice.
    manual_feed(&c, "df", json!({})).await;
    save(&c, "df", &format!("{}\n||dns.example^\n", broad.join("\n"))).await;
    let p = parse("df").await;
    assert_eq!(p["notices"], json!({"UndelegatedTld": 1}), "{p}");
    assert_eq!(p["kept"], 1, "{p}");
    // Browser rules the rule policy drops (`browser_changes: drop` takes `$removeparam` and the
    // exception): no notice for them, the kept ones still noted.
    manual_feed(
        &c,
        "pf",
        json!({"modes": {"browser": {"mode": "replace"}}, "rule_policy": {"browser_changes": "drop"}}),
    )
    .await;
    save(&c, "pf", &format!("{}\n", broad.join("\n"))).await;
    let p = parse("pf").await;
    assert_eq!(p["notices"], json!({"BroadBrowser": 2}), "{p}");
    let texts: Vec<&str> = p["notice_samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["text"].as_str().unwrap())
        .collect();
    assert_eq!(texts, vec![broad[1], broad[2]], "{p}");
}

async fn served(c: &Core, path: &str) -> String {
    let r = fetch(c, path, &[]).await;
    if r.status() != StatusCode::OK {
        return String::new();
    }
    r.text().await.unwrap()
}

/// Sets the default profile's block bundles (with no allow bundle).
async fn profile_list(c: &Core, block: &[&str]) {
    let (_, mut p) = get(c, "/profiles/default").await;
    p["allow"] = json!([]);
    p["block"] = json!(block);
    let r = ui(c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

/// Rules anchored on an IP host stay in the pruned list (review round 1, CP3; bundles.md §8): a
/// browser never asks DNS for an address, whatever key the address folds into.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ip_host_rules_stay_in_the_pruned_list() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]}),
    )
    .await;
    save(
        &c,
        "bf",
        "||1.2.3.4^\n||1.2.3.4/ads.js\n1.2.3.4##.ad\n||blocked.example^\n||blocked.example/x.js\n",
    )
    .await;
    build(&c, "bl").await;
    profile_list(&c, &["bl"]).await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let pruned = served(&c, "/lists/profiles/default.txt").await;
    assert!(pruned.contains("||1.2.3.4/ads.js\n"), "{pruned}");
    assert!(pruned.contains("1.2.3.4##.ad\n"), "{pruned}");
    assert!(!pruned.contains("||blocked.example/x.js"), "{pruned}");
}

/// A name that DNS blocks as written, for a label IDNA refuses, covers its browser rules as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_blocked_as_written_covers_its_browser_rules() {
    const NAME: &str = "xn--2022kirazhesapavantajlari-1p5o.example.com";
    let c = core().await;
    let replace = json!({"mode": "replace"});
    let def = json!({"format_options": {"literal_punycode": true},
        "modes": {"dns": replace, "ip": replace, "browser": replace}});
    manual_feed(&c, "bf", def).await;
    let bundle = json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]});
    put_entity(&c, "bundles", "bl", bundle).await;
    let rules = format!("||{NAME}^\n||{NAME}/ads.js\n||open.example/ads.js\n");
    save(&c, "bf", &rules).await;
    build(&c, "bl").await;
    profile_list(&c, &["bl"]).await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let pruned = served(&c, "/lists/profiles/default.txt").await;
    assert!(pruned.contains("||open.example/ads.js\n"), "{pruned}");
    assert!(!pruned.contains(&format!("||{NAME}/ads.js")), "{pruned}");
}

/// A subdomain-only exception at the name lets subdomains resolve (review round 1, CP4; bundles.md
/// §8 DNS-blocked names): the name's scope isn't DNS-blocked, so its rules stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subdomain_exception_at_the_name_keeps_its_rules() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]}),
    )
    .await;
    save(
        &c,
        "bf",
        "||tracker.example^\n@@*.tracker.example^\n||tracker.example/pixel.gif\n||plain.example^\n||plain.example/x.gif\n",
    )
    .await;
    build(&c, "bl").await;
    profile_list(&c, &["bl"]).await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let pruned = served(&c, "/lists/profiles/default.txt").await;
    assert!(pruned.contains("||tracker.example/pixel.gif\n"), "{pruned}");
    assert!(!pruned.contains("||plain.example/x.gif"), "{pruned}");
}

/// An exception written as a wildcard keeps a profile's list whole. A `$badfilter` rule on an exception for a
/// name does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_exception_written_as_a_pattern_keeps_the_list_whole() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    let bundle = json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]});
    put_entity(&c, "bundles", "bl", bundle).await;
    for (rule, pruned) in [
        ("@@||ok.example^$badfilter", true),
        ("@@||ok*.other.example^", false),
    ] {
        let rules = format!("||plain.example^\n||plain.example/x.gif\n{rule}\n");
        save(&c, "bf", &rules).await;
        build(&c, "bl").await;
        profile_list(&c, &["bl"]).await;
        picket_core::lists::build_profile_lists(&c.state, "default")
            .await
            .unwrap();
        let list = served(&c, "/lists/profiles/default.txt").await;
        assert_eq!(!list.contains("||plain.example/x.gif"), pruned, "{rule}: {list}");
    }
}

/// Merge B review: while an allow bundle's key set is damaged, what it allows is unknown, so the
/// pruned list leaves out no rule on what DNS might not block: neither when a start found the
/// set damaged (it has no files, and every key would read as absent) nor when a read of it fails.
/// Once its full build made it whole, the list is pruned as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_key_set_prunes_nothing_from_a_profile_list() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    browser_feed(&c, "af").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "al",
        json!({"id": "al", "name": "al", "purpose": "allow", "feeds": [{"feed": "af"}]}),
    )
    .await;
    save(
        &c,
        "bf",
        "||allowed.example^\n||allowed.example/x.js\n||blocked.example^\n||blocked.example/y.js\n",
    )
    .await;
    save_only(&c, "af", "||allowed.example^\n", &["al"]).await;
    build(&c, "bl").await;
    build(&c, "al").await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["allow"] = json!(["al"]);
    p["block"] = json!(["bl"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let pruned = || async {
        picket_core::lists::build_profile_lists(&c.state, "default")
            .await
            .unwrap();
        served(&c, "/lists/profiles/default.txt").await
    };
    let whole = |text: &str| {
        assert!(
            text.contains("||allowed.example/x.js\n"),
            "DNS allows the name: {text}"
        );
        assert!(
            !text.contains("||blocked.example/y.js"),
            "DNS blocks the name: {text}"
        );
    };
    whole(&pruned().await);
    let reg = c.state.keys.registry().clone();
    let rows = c.state.keys.head_rows("al").unwrap();

    // A start found the set damaged: no files, and its full build fails for now.
    c.state.compiler.fail_next_build("al", "held by the test");
    let mut events = c.state.compiler.events();
    reg.install(
        reg.assemble("al", None, Vec::new(), None, None, Default::default())
            .unwrap(),
    );
    reg.mark_damaged("al", "a test found a file missing");
    let e = common::wait::next_build(&c, &mut events, "al").await;
    assert!(
        matches!(e, picket_core::compiler::BuildEvent::Failed { .. }),
        "{e:?}"
    );
    let text = pruned().await;
    assert!(text.contains("||allowed.example/x.js\n"), "no files: {text}");
    assert!(text.contains("||blocked.example/y.js\n"), "no files: {text}");

    // Its full build makes it whole.
    let mut events = c.state.compiler.events();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "al",
        picket_core::compiler::Request {
            force: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    let e = common::wait::next_build(&c, &mut events, "al").await;
    assert!(
        matches!(e, picket_core::compiler::BuildEvent::Built { .. }),
        "{e:?}"
    );
    assert!(!reg.is_damaged("al"));
    whole(&pruned().await);

    // A read of it fails: its key filter is damaged on disk, under a view that has not read it.
    let keys: Vec<(&str, u64)> = rows.iter().map(|r| (r.0.as_str(), r.2)).collect();
    c.state.keys.put_head("al", &keys).unwrap();
    let file = reg.view("al").keys[0].clone();
    let (off, len) = file.filter_part();
    let mut bytes = std::fs::read(file.path()).unwrap();
    bytes[usize::try_from(off + len / 2).unwrap()] ^= 0x5a;
    std::fs::write(file.path(), &bytes).unwrap();
    drop(file);
    c.state.compiler.fail_next_build("al", "held by the test");
    let mut events = c.state.compiler.events();
    let text = pruned().await;
    assert!(reg.is_damaged("al"), "the read marked the set");
    assert!(text.contains("||allowed.example/x.js\n"), "unreadable: {text}");
    assert!(text.contains("||blocked.example/y.js\n"), "unreadable: {text}");
    let e = common::wait::next_build(&c, &mut events, "al").await;
    assert!(
        matches!(e, picket_core::compiler::BuildEvent::Failed { .. }),
        "{e:?}"
    );
}

/// Lists follow their triggers (review round 1, CP2, CP15; bundles.md §8 Builds) with no direct
/// call: a feed run's browser rules reach the bundle list, turning a profile's list on writes it,
/// and a new exception pattern (only `patterns.bin` changes) rebuilds the pruned list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lists_follow_their_triggers() {
    let c = core().await;
    browser_feed(&c, "bf3").await;
    put_entity(
        &c,
        "bundles",
        "bl3",
        json!({"id": "bl3", "name": "bl3", "feeds": [{"feed": "bf3"}]}),
    )
    .await;
    save(&c, "bf3", "||blocked.example^\n||blocked.example/x.js\n").await;
    wait("the bundle list", || async {
        served(&c, "/lists/bl3.txt")
            .await
            .contains("||blocked.example/x.js\n")
    })
    .await;
    profile_list(&c, &["bl3"]).await;
    wait("the profile lists", || async {
        let full = served(&c, "/lists/profiles/default-all.txt").await;
        let pruned = served(&c, "/lists/profiles/default.txt").await;
        full.contains("||blocked.example/x.js\n") && pruned.starts_with("! Title") && !pruned.contains("x.js")
    })
    .await;
    // An exception: blocked.example resolves again, so the pruned list takes the rule back.
    save(
        &c,
        "bf3",
        "||blocked.example^\n||blocked.example/x.js\n@@||blocked.example^|\n",
    )
    .await;
    wait("the DNS-change rebuild", || async {
        served(&c, "/lists/profiles/default.txt")
            .await
            .contains("||blocked.example/x.js\n")
    })
    .await;
}

/// A member that stops giving `browser` rules leaves the profile's lists (review round 1, CP5;
/// bundles.md §8 Builds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_types_change_reaches_the_profile_lists() {
    let c = core().await;
    browser_feed(&c, "bf5").await;
    put_entity(
        &c,
        "bundles",
        "bl5",
        json!({"id": "bl5", "name": "bl5", "feeds": [{"feed": "bf5"}]}),
    )
    .await;
    save(
        &c,
        "bf5",
        "||ads.example/x.js\nexample.com##.ad\n||blocked.example^\n",
    )
    .await;
    build(&c, "bl5").await;
    profile_list(&c, &["bl5"]).await;
    wait("the profile list", || async {
        served(&c, "/lists/profiles/default-all.txt")
            .await
            .contains("example.com##.ad\n")
    })
    .await;
    put_entity(
        &c,
        "bundles",
        "bl5",
        json!({"id": "bl5", "name": "bl5", "feeds": [{"feed": "bf5", "rule_types": ["dns"]}]}),
    )
    .await;
    wait("the profile lists to go", || async {
        fetch(&c, "/lists/profiles/default-all.txt", &[]).await.status() == StatusCode::NOT_FOUND
            && fetch(&c, "/lists/profiles/default.txt", &[]).await.status() == StatusCode::NOT_FOUND
    })
    .await;
    wait("the bundle list to go", || async {
        fetch(&c, "/lists/bl5.txt", &[]).await.status() == StatusCode::NOT_FOUND
    })
    .await;
}

/// A Suricata feed (#308): the rules Picket can express become the bundle's name and address
/// rules, and `/lists/<bundle>.rules` serves every rule as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_rules_file() {
    let c = core().await;
    manual_feed(&c, "et", json!({"format": "suricata", "category": "security"})).await;
    manual_feed(&c, "ab", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "et"}, {"feed": "ab"}]}),
    )
    .await;
    let rules = "# ET-style header\n\
        alert dns $HOME_NET any -> any any (msg:\"ET MALWARE x\"; dns.query; content:\"bad.example\"; nocase; bsize:11; sid:1; rev:1;)\n\
        alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET MALWARE y\"; flow:established,to_server; tls.sni; dotprefix; content:\".c2.example\"; endswith; sid:2; rev:1;)\n\
        alert ip $HOME_NET any -> [192.0.2.7,198.51.100.0/24] any (msg:\"ET CNC z\"; threshold: type limit, track by_src, seconds 3600, count 1; sid:3; rev:1;)\n\
        alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET MALWARE w\"; http.uri; content:\"/gate.php\"; http.host; content:\"shared.example\"; sid:4; rev:1;)\n\
        #alert dns $HOME_NET any -> any any (msg:\"disabled\"; dns.query; content:\"off.example\"; bsize:11; sid:5; rev:1;)";
    save(&c, "et", rules).await;
    save(&c, "ab", "||adblock.example^\n").await;
    build(&c, "sb").await;
    let m = reference(&c, "sb").await;
    for (q, want) in [
        (Q::name("bad.example"), true),
        (Q::name("www.bad.example"), false),
        (Q::name("c2.example"), true),
        (Q::name("a.c2.example"), true),
        (Q::name("shared.example"), false),
        (Q::name("off.example"), false),
        (Q::ip("192.0.2.7"), true),
        (Q::ip("198.51.100.9"), true),
        (Q::ip("192.0.2.8"), false),
    ] {
        assert_eq!(decide_ref(&m, &q) != "none", want, "{q:?}");
    }
    let (_, st) = get(&c, "/bundles/sb/status").await;
    assert_eq!(st["rules_file"], "/lists/sb.rules");
    let r = fetch(&c, "/lists/sb.rules", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let etag = r.headers()["etag"].to_str().unwrap().to_string();
    let text = r.text().await.unwrap();
    assert!(text.starts_with("# picket feed: et\n"), "{text}");
    assert!(
        text.contains("sid:1; rev:1;") && text.contains("sid:2; rev:1;"),
        "{text}"
    );
    assert!(
        text.contains("sid:3; rev:1;") && text.contains("sid:4; rev:1;"),
        "{text}"
    );
    assert!(
        !text.contains("sid:5;"),
        "commented-out rules are not active: {text}"
    );
    let r = fetch(&c, "/lists/sb.rules", &[("If-None-Match", &etag)]).await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    // A new file is a new version.
    save(&c, "et", "alert dns any any -> any any (msg:\"v2\"; dns.query; content:\"v2.example\"; bsize:10; sid:9; rev:1;)\n").await;
    let r = fetch(&c, "/lists/sb.rules", &[("If-None-Match", &etag)]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.text().await.unwrap().contains("v2.example"));
    // Only the newest version's file is kept.
    let kept = || {
        std::fs::read_dir(c.state.data_dir.join("staging"))
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("feed-sb-")
            })
            .count()
    };
    assert_eq!(kept(), 1);
    // No Suricata feed, no file.
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "ab"}]}),
    )
    .await;
    assert_eq!(
        fetch(&c, "/lists/sb.rules", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(kept(), 0);
    assert_eq!(
        fetch(&c, "/lists/nope.rules", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let (_, st) = get(&c, "/bundles/sb/status").await;
    assert_eq!(st["rules_file"], Value::Null);
}

/// Clients that take no more than the start of a rules file hold nothing the rest of core needs:
/// with more of them than core has blocking threads (512), other downloads and the signed-in API
/// still answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_rules_downloads_leave_core_answering() {
    const PER_CONNECTION: usize = 128;
    let c = core().await;
    manual_feed(&c, "et", json!({"format": "suricata", "category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "et"}]}),
    )
    .await;
    // Well past the 64 KiB chunks and the queue a response could hide in.
    let pad = "x".repeat(900);
    let rules: String = (1..=1500)
        .map(|sid| {
            format!(
                "alert dns any any -> any any (msg:\"{pad}\"; dns.query; content:\"n{sid}.example\"; sid:{sid}; rev:1;)\n"
            )
        })
        .collect();
    save(&c, "et", &rules).await;

    let url = format!("{}/lists/sb.rules", c.downloads("http"));
    let deadline = std::time::Duration::from_secs(60);
    let stalled = tokio::time::timeout(deadline, async {
        let mut held = Vec::new();
        for _ in 0..5 {
            let slow = common::stalling_client();
            let all = (0..PER_CONNECTION).map(|_| slow.get(&url).send());
            held.extend(futures_util::future::try_join_all(all).await.unwrap());
        }
        held
    })
    .await
    .expect("every download starts");
    assert!(stalled.iter().all(|r| r.status() == StatusCode::OK));

    let (st, feeds) = get(&c, "/feeds").await;
    assert_eq!(st, StatusCode::OK, "{feeds}");
    let r = fetch(&c, "/lists/sb.rules", &[]).await;
    let want = format!("# picket feed: et\n{rules}");
    assert_eq!(r.headers()["content-length"], want.len().to_string().as_str());
    assert!(r.text().await.unwrap() == want, "the whole file");
    // One that starts reading again gets the whole file too, as it was when it asked.
    save(
        &c,
        "et",
        "alert dns any any -> any any (msg:\"v2\"; dns.query; content:\"v2.example\"; sid:9; rev:1;)\n",
    )
    .await;
    let r = stalled.into_iter().next().unwrap();
    assert!(r.text().await.unwrap() == want, "the whole file");
}

/// A list of many chunks arrives whole, plain and compressed, with its headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_list_is_streamed_whole() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]}),
    )
    .await;
    let rules: String = (0..5000).map(|n| format!("||n{n}.example/{n}.js\n")).collect();
    save(&c, "bf", &rules).await;
    build(&c, "bl").await;
    picket_core::lists::build_bundle_list(&c.state, "bl")
        .await
        .unwrap();
    let raw = reqwest::Client::builder().no_proxy().no_gzip().build().unwrap();
    let url = format!("{}/lists/bl.txt", c.downloads("http"));
    for (encoding, file) in [("identity", "bl.txt"), ("gzip", "bl.txt.gz")] {
        let r = raw
            .get(&url)
            .header("Accept-Encoding", encoding)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let on_disk = std::fs::read(c.state.data_dir.join("lists").join(file)).unwrap();
        let h = r.headers();
        assert_eq!(h["content-length"], on_disk.len().to_string().as_str());
        assert_eq!(h["content-type"], "text/plain; charset=utf-8");
        assert_eq!(h["vary"], "Accept-Encoding");
        assert_eq!(h["cache-control"], "no-cache");
        assert!(h.contains_key("etag") && h.contains_key("last-modified"));
        assert_eq!(h.contains_key("content-encoding"), encoding == "gzip");
        assert!(on_disk.len() > 3 * 4096, "several chunks");
        assert!(r.bytes().await.unwrap() == on_disk, "{file}");
    }
}

/// An IDS bundle (#316): `ids-common` serves its Suricata feeds' rules file but compiles nothing,
/// so no rule of it blocks, allows or reaches an edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ids_bundle_serves_rules_only() {
    let c = core().await;
    // As the alert-only preset's feeds: no DNS or IP rule kept.
    manual_feed(
        &c,
        "et",
        json!({"format": "suricata", "category": "security",
            "modes": {"dns": {"mode": "drop"}, "ip": {"mode": "drop"}}}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "ids-common",
        json!({"id": "ids-common", "name": "Common IDS rules", "purpose": "ids", "feeds": [{"feed": "et"}]}),
    )
    .await;
    let rules = "alert dns $HOME_NET any -> any any (msg:\"ET INFO x\"; dns.query; content:\"info.example\"; nocase; bsize:12; sid:1; rev:1;)";
    save(&c, "et", rules).await;
    build(&c, "ids-common").await;
    let (_, st) = get(&c, "/bundles/ids-common/status").await;
    assert_eq!(st["rules_file"], "/lists/ids-common.rules");
    assert_eq!(st["head"], Value::Null, "no edge bundle: {st}");
    assert_eq!(st["browser_list"], Value::Null);
    let r = fetch(&c, "/lists/ids-common.rules", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.text().await.unwrap(), format!("# picket feed: et\n{rules}\n"));
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListRow {
    blake3: String,
    written_at: String,
    version: String,
    stats_json: String,
    input_blake3: Option<String>,
}

async fn list_row(c: &Core, path: &str) -> Option<ListRow> {
    use rusqlite::OptionalExtension;
    let p = path.to_string();
    c.state
        .db
        .read(move |db| {
            db.query_row(
                "SELECT blake3, written_at, version, stats_json, input_blake3 FROM browser_lists WHERE path = ?1",
                [&p],
                |r| {
                    Ok(ListRow {
                        blake3: r.get(0)?,
                        written_at: r.get(1)?,
                        version: r.get(2)?,
                        stats_json: r.get(3)?,
                        input_blake3: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap()
}

async fn fetch_gzip_raw(c: &Core, path: &str) -> Vec<u8> {
    let raw = reqwest::Client::builder().no_proxy().no_gzip().build().unwrap();
    let r = raw
        .get(format!("{}{path}", c.downloads("http")))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers().get("content-encoding").and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    r.bytes().await.unwrap().to_vec()
}

async fn open_profile_warnings(c: &Core) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = c
        .state
        .alerts
        .list(
            picket_core::alerts::AlertFilter {
                kind: Some("bundle_guardrail".into()),
                state: Some(picket_core::alerts::AlertState::Open),
                ..Default::default()
            },
            None,
            100,
        )
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.details["profile"] == "default")
        .map(|a| {
            (
                a.details["warning"].as_str().unwrap_or("").to_string(),
                a.details["rule"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

fn non_comment_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.starts_with('!'))
        .map(str::to_string)
        .collect()
}

/// Issue #934: when only DNS coverage changes (adding DNS coverage, removing DNS coverage so a
/// previously pruned rule returns, or changing forward zones), the pruned profile list and its
/// warnings update while the full profile list (`<profile>-all.txt` and `.gz`) keeps its exact
/// bytes, ETag, `written_at`, `version`, and row metadata — matching a clean rebuild in parity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_only_changes_keep_full_profile_list_unchanged() {
    use std::time::Duration;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::settled(&c).await;

    browser_feed(&c, "bf").await;
    manual_feed(&c, "df", json!({})).await;
    browser_feed(&c, "af").await;
    put_entity(
        &c,
        "bundles",
        "bl",
        json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}, {"feed": "df"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "al",
        json!({"id": "al", "name": "al", "purpose": "allow", "feeds": [{"feed": "af"}]}),
    )
    .await;
    save(
        &c,
        "bf",
        "||tracker.example/pixel.gif\n||keep.example/ad.js\n||alw.example/ok.js\n",
    )
    .await;
    save(&c, "df", "||tracker.example^\n").await;
    save(&c, "af", "||alw.example/ok.js\n||defeated.example/x.js\n").await;
    build(&c, "bl").await;
    build(&c, "al").await;

    let (_, mut p) = get(&c, "/profiles/default").await;
    p["allow"] = json!(["al"]);
    p["block"] = json!(["bl"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();

    // Baseline snapshot of the full list.
    let r = fetch(&c, "/lists/profiles/default-all.txt", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let full_etag = r.headers()["etag"].to_str().unwrap().to_string();
    let full_lm = r.headers()["last-modified"].to_str().unwrap().to_string();
    let full_bytes = r.bytes().await.unwrap().to_vec();
    let full_gz = fetch_gzip_raw(&c, "/lists/profiles/default-all.txt").await;
    let full_row = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert!(full_row.input_blake3.is_some());

    let pruned1 = served(&c, "/lists/profiles/default.txt").await;
    assert!(!pruned1.contains("||tracker.example/pixel.gif"), "{pruned1}");
    assert!(pruned1.contains("||keep.example/ad.js\n"), "{pruned1}");
    assert!(open_profile_warnings(&c).await.is_empty());

    // 1. Add DNS coverage (and cause an allow_defeated warning) after advancing the clock 5 min:
    //    pruned list and warnings update, full list is untouched.
    time.advance(Duration::from_secs(300));
    save(
        &c,
        "df",
        "||tracker.example^\n||keep.example^\n||defeated.example^\n",
    )
    .await;
    build(&c, "bl").await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();

    let pruned2 = served(&c, "/lists/profiles/default.txt").await;
    assert!(!pruned2.contains("||keep.example/ad.js"), "{pruned2}");
    assert_eq!(
        open_profile_warnings(&c).await,
        vec![("browser_allow_defeated".into(), "||defeated.example/x.js".into())]
    );
    let r = fetch(
        &c,
        "/lists/profiles/default-all.txt",
        &[("If-None-Match", &full_etag)],
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    let r = fetch(&c, "/lists/profiles/default-all.txt", &[]).await;
    assert_eq!(r.headers()["etag"].to_str().unwrap(), full_etag);
    assert_eq!(r.headers()["last-modified"].to_str().unwrap(), full_lm);
    assert_eq!(r.bytes().await.unwrap().to_vec(), full_bytes);
    assert_eq!(
        fetch_gzip_raw(&c, "/lists/profiles/default-all.txt").await,
        full_gz
    );
    assert_eq!(
        list_row(&c, "lists/profiles/default-all.txt").await.unwrap(),
        full_row
    );

    // 2. Remove DNS coverage: previously pruned rules return and allow_defeated resolves,
    //    while the full list stays untouched.
    time.advance(Duration::from_secs(300));
    save(&c, "df", "").await;
    build(&c, "bl").await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();

    let pruned3 = served(&c, "/lists/profiles/default.txt").await;
    assert!(pruned3.contains("||tracker.example/pixel.gif\n"), "{pruned3}");
    assert!(pruned3.contains("||keep.example/ad.js\n"), "{pruned3}");
    assert!(open_profile_warnings(&c).await.is_empty());
    assert_eq!(
        list_row(&c, "lists/profiles/default-all.txt").await.unwrap(),
        full_row
    );

    // 3. Forward zone prevents pruning without touching the full list.
    time.advance(Duration::from_secs(300));
    save(&c, "df", "||tracker.example^\n||keep.example^\n").await;
    build(&c, "bl").await;
    put_entity(
        &c,
        "upstreams",
        "u-lan",
        json!({"id": "u-lan", "name": "u-lan", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "lan"}),
    )
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "g-lan",
        json!({"id": "g-lan", "name": "g-lan", "upstreams": ["u-lan"], "optimistic": false}),
    )
    .await;
    put_entity(
        &c,
        "forward-zones",
        "fz-tracker",
        json!({"id": "fz-tracker", "name": "fz-tracker", "zone": "tracker.example", "group": "g-lan"}),
    )
    .await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["forward_zones"] = json!(["fz-tracker"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();

    let pruned4 = served(&c, "/lists/profiles/default.txt").await;
    assert!(pruned4.contains("||tracker.example/pixel.gif\n"), "{pruned4}");
    assert!(!pruned4.contains("||keep.example/ad.js"), "{pruned4}");
    assert_eq!(
        list_row(&c, "lists/profiles/default-all.txt").await.unwrap(),
        full_row
    );

    // 4. Parity with a clean rebuild: wipe files and rows, rebuild, and compare lines, counts,
    //    and open alerts.
    let pruned_lines_before = non_comment_lines(&pruned4);
    let full_lines_before = non_comment_lines(&String::from_utf8(full_bytes.clone()).unwrap());
    let pruned_stats_before: Value = serde_json::from_str(
        &list_row(&c, "lists/profiles/default.txt")
            .await
            .unwrap()
            .stats_json,
    )
    .unwrap();
    let full_stats_before: Value = serde_json::from_str(&full_row.stats_json).unwrap();
    let alerts_before = open_profile_warnings(&c).await;

    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM browser_lists", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    for f in [
        "lists/profiles/default.txt",
        "lists/profiles/default.txt.gz",
        "lists/profiles/default-all.txt",
        "lists/profiles/default-all.txt.gz",
    ] {
        std::fs::remove_file(c.state.data_dir.join(f)).unwrap();
    }
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();

    let pruned_after = served(&c, "/lists/profiles/default.txt").await;
    let full_after = served(&c, "/lists/profiles/default-all.txt").await;
    assert_eq!(non_comment_lines(&pruned_after), pruned_lines_before);
    assert_eq!(non_comment_lines(&full_after), full_lines_before);
    assert_eq!(open_profile_warnings(&c).await, alerts_before);

    let pruned_stats_after: Value = serde_json::from_str(
        &list_row(&c, "lists/profiles/default.txt")
            .await
            .unwrap()
            .stats_json,
    )
    .unwrap();
    let full_stats_after: Value = serde_json::from_str(
        &list_row(&c, "lists/profiles/default-all.txt")
            .await
            .unwrap()
            .stats_json,
    )
    .unwrap();
    for k in ["rules", "cancelled", "dropped", "dns_blocked"] {
        assert_eq!(pruned_stats_after[k], pruned_stats_before[k], "pruned {k}");
    }
    for k in ["rules", "cancelled", "dropped"] {
        assert_eq!(full_stats_after[k], full_stats_before[k], "full {k}");
    }
}

/// Issue #934: browser edits coalesced with DNS edits, bundle membership changes, and any missing
/// or damaged full-list artifact (`.txt`, `.txt.gz`, or `browser_lists` row) rebuild both lists,
/// while `between_bundles` warnings remain open across DNS-only skips.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_or_membership_changes_and_damaged_full_list_rebuild_both() {
    use std::time::Duration;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::settled(&c).await;

    browser_feed(&c, "bf1").await;
    browser_feed(&c, "bf2").await;
    manual_feed(&c, "dns_only", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "b1",
        json!({"id": "b1", "name": "b1", "feeds": [{"feed": "bf1"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b2",
        json!({"id": "b2", "name": "b2", "feeds": [{"feed": "bf2"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "b_dns",
        json!({"id": "b_dns", "name": "b_dns", "feeds": [{"feed": "dns_only"}]}),
    )
    .await;
    save(&c, "bf1", "||ads.example/banner.js\n").await;
    save(&c, "bf2", "@@||ads.example/banner.js\n").await;
    save(&c, "dns_only", "||other.example^\n").await;
    build(&c, "b1").await;
    build(&c, "b2").await;
    build(&c, "b_dns").await;

    profile_list(&c, &["b1", "b2"]).await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();

    let row1 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_eq!(
        open_profile_warnings(&c).await,
        vec![(
            "browser_between_bundles".into(),
            "@@||ads.example/banner.js".into()
        )]
    );

    // DNS-only change keeps full list unchanged AND preserves between_bundles warning.
    time.advance(Duration::from_secs(300));
    save(&c, "bf1", "||ads.example/banner.js\n||onlydns.example^\n").await;
    build(&c, "b1").await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    assert_eq!(
        list_row(&c, "lists/profiles/default-all.txt").await.unwrap(),
        row1
    );
    assert_eq!(
        open_profile_warnings(&c).await,
        vec![(
            "browser_between_bundles".into(),
            "@@||ads.example/banner.js".into()
        )]
    );

    // Coalesced DNS + browser change rebuilds both lists.
    time.advance(Duration::from_secs(300));
    save(
        &c,
        "bf1",
        "||ads.example/banner.js\n||onlydns.example^\n||new.example^\n||new.example/x.js\n",
    )
    .await;
    build(&c, "b1").await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row2 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row2.blake3, row1.blake3);
    assert_ne!(row2.written_at, row1.written_at);
    assert!(
        served(&c, "/lists/profiles/default-all.txt")
            .await
            .contains("||new.example/x.js\n")
    );

    // Membership change (adding even a DNS-only bundle) rebuilds both lists.
    time.advance(Duration::from_secs(300));
    profile_list(&c, &["b1", "b2", "b_dns"]).await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row3 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row3.written_at, row2.written_at);
    assert_ne!(row3.input_blake3, row2.input_blake3);

    let full_txt = c.state.data_dir.join("lists/profiles/default-all.txt");
    let full_gz = c.state.data_dir.join("lists/profiles/default-all.txt.gz");

    // Recovery 1: missing `.gz` copy forces a full rewrite.
    time.advance(Duration::from_secs(300));
    std::fs::remove_file(&full_gz).unwrap();
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row4 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row4.written_at, row3.written_at);
    assert!(full_gz.try_exists().unwrap());

    // Recovery 2: corrupted `.gz` bytes force a full rewrite.
    time.advance(Duration::from_secs(300));
    std::fs::write(&full_gz, b"corrupted-gzip-bytes").unwrap();
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row5 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row5.written_at, row4.written_at);
    let gz_bytes = fetch_gzip_raw(&c, "/lists/profiles/default-all.txt").await;
    let mut decoded = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&gz_bytes[..]), &mut decoded).unwrap();
    assert!(decoded.contains("||new.example/x.js\n"));

    // Recovery 2b: trailing garbage appended after a valid gzip member forces a full rewrite.
    time.advance(Duration::from_secs(300));
    let mut polluted_gz = std::fs::read(&full_gz).unwrap();
    polluted_gz.extend_from_slice(b"trailing-garbage");
    std::fs::write(&full_gz, &polluted_gz).unwrap();
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row5b = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row5b.written_at, row5.written_at);
    let clean_gz = std::fs::read(&full_gz).unwrap();
    assert!(!clean_gz.ends_with(b"trailing-garbage"));

    // Recovery 3: tampered `.txt` bytes force a full rewrite.
    time.advance(Duration::from_secs(300));
    std::fs::write(&full_txt, b"! tampered\n").unwrap();
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row6 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row6.written_at, row5b.written_at);
    assert!(
        served(&c, "/lists/profiles/default-all.txt")
            .await
            .contains("||new.example/x.js\n")
    );

    // Recovery 4: missing `browser_lists` row forces a full rewrite.
    time.advance(Duration::from_secs(300));
    c.state
        .db
        .write(|db| {
            db.execute(
                "DELETE FROM browser_lists WHERE path = 'lists/profiles/default-all.txt'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let row7 = list_row(&c, "lists/profiles/default-all.txt").await.unwrap();
    assert_ne!(row7.written_at, row6.written_at);
}

fn unpack_tar_gz(bytes: &[u8]) -> std::collections::BTreeMap<String, String> {
    use std::io::Read as _;
    let mut gz = flate2::read::GzDecoder::new(bytes);
    let mut raw = Vec::new();
    gz.read_to_end(&mut raw).unwrap();
    assert_eq!(raw.len() % 512, 0, "tar stream must be 512-byte aligned");
    let mut out = std::collections::BTreeMap::new();
    let mut pos = 0usize;
    while pos + 512 <= raw.len() {
        let hdr = &raw[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        assert_eq!(&hdr[257..263], b"ustar\0", "expected POSIX USTAR magic");
        assert_eq!(hdr[156], b'0', "expected regular file entry");
        let want_sum = u64::from_str_radix(
            std::str::from_utf8(&hdr[148..156])
                .unwrap()
                .trim_matches(|c: char| c == '\0' || c == ' '),
            8,
        )
        .unwrap();
        let got_sum: u64 = hdr
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    u64::from(b' ')
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        assert_eq!(got_sum, want_sum, "USTAR header checksum mismatch");
        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end]).unwrap().to_string();
        let size = usize::from_str_radix(
            std::str::from_utf8(&hdr[124..136])
                .unwrap()
                .trim_matches(|c: char| c == '\0' || c == ' '),
            8,
        )
        .unwrap();
        let text = String::from_utf8(raw[pos..pos + size].to_vec()).unwrap();
        pos += size;
        let rem = size % 512;
        if rem != 0 {
            pos += 512 - rem;
        }
        out.insert(name, text);
    }
    out
}

fn decode_b64_lines(text: &str) -> Vec<String> {
    use base64::Engine as _;
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| String::from_utf8(base64::engine::general_purpose::STANDARD.decode(l).unwrap()).unwrap())
        .collect()
}

/// Issue #940: generated Suricata >= 8.0.7 dataset archives for opt-in block and allow bundles,
/// covering DNS/TLS/QUIC/HTTP datasets, same-bundle exception narrowing, rich omission, numeric
/// multi-shard IPv4 + IPv6 CIDR coalescing, allow flowbits, unchanged-archive preservation,
/// damaged keyset preservation, and SID block lifecycle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_generated_block_and_allow_rulesets() {
    use std::time::Duration;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::settled(&c).await;

    browser_feed(&c, "f-block").await;
    manual_feed(&c, "f-hosts", json!({"format": "hosts"})).await;
    manual_feed(&c, "f-ips", json!({"format": "plain"})).await;
    manual_feed(&c, "f-allow", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "sec-block",
        json!({
            "id": "sec-block",
            "name": "Security block",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "f-block"}, {"feed": "f-hosts"}, {"feed": "f-ips"}]
        }),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "sec-allow",
        json!({
            "id": "sec-allow",
            "name": "Security allow",
            "purpose": "allow",
            "suricata_rules": true,
            "feeds": [{"feed": "f-allow"}]
        }),
    )
    .await;

    save(&c, "f-hosts", "0.0.0.0 exact.example\n").await;
    save(
        &c,
        "f-block",
        "||malware.example^\n\
         *.subonly.example^\n\
         ||parent.example^\n\
         @@||good.parent.example^\n\
         ||evil.good.parent.example^$important\n\
         ||rewrite.example^$dnsrewrite=192.0.2.5\n\
         ||onlybrowser.example/ads.js\n\
         ||1.0.0.1^\n",
    )
    .await;
    save(
        &c,
        "f-ips",
        "2.0.0.1\n\
         10.0.0.1\n\
         192.0.2.0/30\n\
         192.0.2.4/30\n\
         2001:db8::/126\n",
    )
    .await;
    save(&c, "f-allow", "||trusted.example^\n||198.51.100.7^\n").await;

    build(&c, "sec-block").await;
    build(&c, "sec-allow").await;
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    picket_core::lists::build_suricata_rules(&c.state, "sec-allow")
        .await
        .unwrap();

    // Status API reports download path and typed stats.
    let (_, st_block) = get(&c, "/bundles/sec-block/status").await;
    assert_eq!(
        st_block["suricata_rules_file"],
        "/lists/sec-block.suricata.tar.gz"
    );
    assert_eq!(st_block["suricata_rules_stats"]["exact_domains"], 2);
    assert_eq!(st_block["suricata_rules_stats"]["subs_domains"], 2);
    assert_eq!(st_block["suricata_rules_stats"]["subs_only_domains"], 1);
    assert_eq!(st_block["suricata_rules_stats"]["narrowed_subtrees"], 1);
    assert_eq!(st_block["suricata_rules_stats"]["omitted_rich"], 1);
    assert_eq!(st_block["suricata_rules_stats"]["ipv4_cidrs"], 4);
    assert_eq!(st_block["suricata_rules_stats"]["ipv6_cidrs"], 1);
    let block_sid = st_block["suricata_rules_stats"]["base_sid"].as_u64().unwrap();

    let (_, st_allow) = get(&c, "/bundles/sec-allow/status").await;
    assert_eq!(
        st_allow["suricata_rules_file"],
        "/lists/sec-allow.suricata.tar.gz"
    );
    let allow_sid = st_allow["suricata_rules_stats"]["base_sid"].as_u64().unwrap();
    assert!(block_sid >= 1_000_000 && allow_sid >= 1_000_000);
    assert!(block_sid.abs_diff(allow_sid) >= 1_000);

    // Fetch & inspect block archive.
    let r = fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/gzip")
    );
    let etag1 = r.headers()["etag"].to_str().unwrap().to_string();
    let lm1 = r.headers()["last-modified"].to_str().unwrap().to_string();
    let bytes1 = r.bytes().await.unwrap().to_vec();
    let r304 = fetch(
        &c,
        "/lists/sec-block.suricata.tar.gz",
        &[("If-None-Match", &etag1)],
    )
    .await;
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);

    let files = unpack_tar_gz(&bytes1);
    assert_eq!(
        files.keys().cloned().collect::<Vec<_>>(),
        vec![
            "picket-sec-block-exact.lst",
            "picket-sec-block-subs-only.lst",
            "picket-sec-block-subs.lst",
            "picket-sec-block.rules",
        ]
    );
    assert_eq!(
        decode_b64_lines(&files["picket-sec-block-exact.lst"]),
        vec!["exact.example", "parent.example"]
    );
    assert_eq!(
        decode_b64_lines(&files["picket-sec-block-subs.lst"]),
        vec![".malware.example", ".evil.good.parent.example"]
    );
    assert_eq!(
        decode_b64_lines(&files["picket-sec-block-subs-only.lst"]),
        vec![".subonly.example"]
    );
    let rules = &files["picket-sec-block.rules"];
    assert!(rules.contains("requires: version >= 8.0.7;"), "{rules}");
    assert!(rules.contains("alert dns $HOME_NET any -> any any "), "{rules}");
    assert!(
        rules.contains("alert tls $HOME_NET any -> $EXTERNAL_NET any "),
        "{rules}"
    );
    assert!(rules.contains("dns.query; to_lowercase;"), "{rules}");
    assert!(rules.contains("tls.sni; to_lowercase;"), "{rules}");
    assert!(rules.contains("quic.sni; to_lowercase;"), "{rules}");
    assert!(rules.contains("http.host; dotprefix; dataset:isset,"), "{rules}");
    assert!(!rules.contains("http.host; to_lowercase;"), "{rules}");
    assert!(
        rules.contains(",match subdomain,load picket-sec-block-subs.lst"),
        "{rules}"
    );
    assert!(rules.contains("flowbits:isnotset,picket.allow.name;"), "{rules}");
    let ip_dedup = picket_core::lists::suricata::dataset_name("sec-block", "ip");
    assert!(
        rules.contains(&format!(
            "flowbits:isnotset,picket.allow.ip; flowbits:isnotset,{ip_dedup}; flowbits:set,{ip_dedup};"
        )),
        "{rules}"
    );
    assert!(
        rules.contains("alert ip $HOME_NET any <> [1.0.0.1,2.0.0.1,10.0.0.1,192.0.2.0/29] any"),
        "{rules}"
    );
    assert!(
        rules.contains("alert ip $HOME_NET any <> 2001:db8::/126 any"),
        "{rules}"
    );
    assert!(st_block["suricata_rules_stats"]["end_sid"].as_u64().unwrap() == block_sid + 999);
    assert!(!rules.contains("onlybrowser.example"), "{rules}");
    assert!(!rules.contains("rewrite.example"), "{rules}");

    // Fetch & inspect allow archive.
    let r = fetch(&c, "/lists/sec-allow.suricata.tar.gz", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let allow_files = unpack_tar_gz(&r.bytes().await.unwrap());
    assert_eq!(
        decode_b64_lines(&allow_files["picket-sec-allow-subs.lst"]),
        vec![".trusted.example"]
    );
    let allow_rules = &allow_files["picket-sec-allow.rules"];
    assert!(
        allow_rules.contains("flowbits:set,picket.allow.name; flowbits:noalert;"),
        "{allow_rules}"
    );
    assert!(
        allow_rules.contains("flowbits:set,picket.allow.ip; flowbits:noalert;"),
        "{allow_rules}"
    );
    assert!(
        allow_rules.contains("alert ip $HOME_NET any <> 198.51.100.7 any"),
        "{allow_rules}"
    );

    // Browser-only change preserves exact archive bytes, ETag, and Last-Modified.
    time.advance(Duration::from_secs(300));
    save(
        &c,
        "f-block",
        "||malware.example^\n\
         *.subonly.example^\n\
         ||parent.example^\n\
         @@||good.parent.example^\n\
         ||evil.good.parent.example^$important\n\
         ||rewrite.example^$dnsrewrite=192.0.2.5\n\
         ||onlybrowser.example/ads.js\n\
         ||anotherbrowser.example/pop.js\n\
         ||1.0.0.1^\n",
    )
    .await;
    build(&c, "sec-block").await;
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    let r = fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await;
    assert_eq!(r.headers()["etag"].to_str().unwrap(), etag1);
    assert_eq!(r.headers()["last-modified"].to_str().unwrap(), lm1);
    assert_eq!(r.bytes().await.unwrap().to_vec(), bytes1);

    // IP-only change updates the archive and ETag.
    time.advance(Duration::from_secs(300));
    save_only(
        &c,
        "f-ips",
        "2.0.0.1\n\
         10.0.0.1\n\
         192.0.2.0/30\n\
         192.0.2.4/30\n\
         203.0.113.5\n\
         2001:db8::/126\n",
        &["sec-block"],
    )
    .await;
    build(&c, "sec-block").await;
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    let r = fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await;
    let etag2 = r.headers()["etag"].to_str().unwrap().to_string();
    assert_ne!(etag2, etag1);
    let files2 = unpack_tar_gz(&r.bytes().await.unwrap());
    assert!(files2["picket-sec-block.rules"].contains("203.0.113.5"));

    // Damaged keyset preserves the previously published archive instead of replacing it.
    let reg = c.state.keys.registry().clone();
    c.state.compiler.fail_next_build("sec-block", "held by test");
    let mut events = c.state.compiler.events();
    reg.mark_damaged("sec-block", "test damage");
    let _ = common::wait::next_build(&c, &mut events, "sec-block").await;
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    let r = fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["etag"].to_str().unwrap(), etag2);

    // Clear damage with a clean build.
    let mut events = c.state.compiler.events();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "sec-block",
        picket_core::compiler::Request {
            force: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    let _ = common::wait::next_build(&c, &mut events, "sec-block").await;

    // Disabling `suricata_rules` immediately returns 404 (even before the cleanup job runs) and
    // retains the bundle's SID block.
    put_entity(
        &c,
        "bundles",
        "sec-block",
        json!({
            "id": "sec-block",
            "name": "Security block",
            "purpose": "block",
            "suricata_rules": false,
            "feeds": [{"feed": "f-block"}, {"feed": "f-hosts"}, {"feed": "f-ips"}]
        }),
    )
    .await;
    assert_eq!(
        fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(
            &c,
            "/lists/sec-block.suricata.tar.gz",
            &[("If-None-Match", &etag2)]
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    assert_eq!(
        fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let (_, st_off) = get(&c, "/bundles/sec-block/status").await;
    assert_eq!(st_off["suricata_rules_file"], Value::Null);
    assert_eq!(st_off["suricata_rules_stats"], Value::Null);

    // Re-enabling keeps the exact same SID block.
    put_entity(
        &c,
        "bundles",
        "sec-block",
        json!({
            "id": "sec-block",
            "name": "Security block",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "f-block"}, {"feed": "f-hosts"}, {"feed": "f-ips"}]
        }),
    )
    .await;
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    let (_, st_on) = get(&c, "/bundles/sec-block/status").await;
    assert_eq!(st_on["suricata_rules_stats"]["base_sid"], block_sid);

    // Changing a block bundle's purpose to `allow` immediately withholds the old block archive
    // and never generates an allowlist from a stale block head before the new build succeeds.
    c.state
        .compiler
        .fail_next_build("sec-block", "held before recompile");
    let mut events = c.state.compiler.events();
    put_entity(
        &c,
        "bundles",
        "sec-block",
        json!({
            "id": "sec-block",
            "name": "Security block",
            "purpose": "allow",
            "suricata_rules": true,
            "feeds": [{"feed": "f-block"}, {"feed": "f-hosts"}, {"feed": "f-ips"}]
        }),
    )
    .await;
    let _ = common::wait::next_build(&c, &mut events, "sec-block").await;
    assert_eq!(
        fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    picket_core::lists::build_suricata_rules(&c.state, "sec-block")
        .await
        .unwrap();
    assert_eq!(
        fetch(&c, "/lists/sec-block.suricata.tar.gz", &[]).await.status(),
        StatusCode::NOT_FOUND,
        "must not publish an allow archive from the stale block head"
    );

    // Removing all compiled feeds from an IP-only bundle transitions it to a headless empty
    // archive rather than retaining old IP runs.
    put_entity(
        &c,
        "bundles",
        "ip-only",
        json!({
            "id": "ip-only",
            "name": "IP only",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "f-ips"}]
        }),
    )
    .await;
    build(&c, "ip-only").await;
    picket_core::lists::build_suricata_rules(&c.state, "ip-only")
        .await
        .unwrap();
    let (_, st_ip1) = get(&c, "/bundles/ip-only/status").await;
    assert_eq!(st_ip1["suricata_rules_stats"]["ipv4_cidrs"], 4);

    put_entity(
        &c,
        "bundles",
        "ip-only",
        json!({
            "id": "ip-only",
            "name": "IP only",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": []
        }),
    )
    .await;
    build(&c, "ip-only").await;
    picket_core::lists::build_suricata_rules(&c.state, "ip-only")
        .await
        .unwrap();
    let (_, st_ip2) = get(&c, "/bundles/ip-only/status").await;
    assert_eq!(st_ip2["suricata_rules_stats"]["ipv4_cidrs"], 0);
    assert_eq!(st_ip2["suricata_rules_stats"]["ipv6_cidrs"], 0);
    assert_eq!(st_ip2["suricata_rules_stats"]["rules"], 0);

    // Deleting a bundle removes its archive and frees its SID block.
    let r = ui(&c, Method::DELETE, "/bundles/sec-allow").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    picket_core::lists::build_suricata_rules(&c.state, "sec-allow")
        .await
        .unwrap();
    assert_eq!(
        fetch(&c, "/lists/sec-allow.suricata.tar.gz", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let sid_left: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM suricata_sid_blocks WHERE bundle_id = 'sec-allow'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(sid_left, 0);

    // Unknown and traversal paths return 404.
    assert_eq!(
        fetch(&c, "/lists/nope.suricata.tar.gz", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(&c, "/lists/..%2Fcore.db.suricata.tar.gz", &[])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

/// Generated Suricata rulesets follow automatic triggers (no direct job call) and coexist cleanly
/// with raw `/lists/<bundle>.rules` passthrough on the same bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_rules_follow_triggers_and_coexist_with_raw_rules() {
    let c = core().await;
    manual_feed(
        &c,
        "et-raw",
        json!({"format": "suricata", "category": "security"}),
    )
    .await;
    manual_feed(&c, "ab-dom", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "mixed",
        json!({
            "id": "mixed",
            "name": "mixed",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "et-raw"}, {"feed": "ab-dom"}]
        }),
    )
    .await;
    let raw_rule = "alert dns $HOME_NET any -> any any (msg:\"ET test\"; dns.query; content:\"raw.example\"; bsize:11; sid:42; rev:1;)";
    save(&c, "et-raw", raw_rule).await;
    save(&c, "ab-dom", "||auto.example^\n").await;

    wait("generated Suricata ruleset archive", || async {
        let r = fetch(&c, "/lists/mixed.suricata.tar.gz", &[]).await;
        if r.status() != StatusCode::OK {
            return false;
        }
        let files = unpack_tar_gz(&r.bytes().await.unwrap());
        files
            .get("picket-mixed-subs.lst")
            .is_some_and(|s| decode_b64_lines(s).iter().any(|d| d == ".auto.example"))
    })
    .await;

    // Raw `/lists/mixed.rules` continues to stream verbatim.
    let r = fetch(&c, "/lists/mixed.rules", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.text().await.unwrap(),
        format!("# picket feed: et-raw\n{raw_rule}\n")
    );
}

/// Automatic profile browser lists keep both `<profile>.txt` and `<profile>-all.txt` even when
/// DNS prunes every browser rule, and exclude trial-only browser bundles from triggering lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profile_browser_list_all_pruned_and_trial_excluded() {
    let c = core().await;
    browser_feed(&c, "bf-trial").await;
    browser_feed(&c, "bf-pruned").await;
    put_entity(
        &c,
        "bundles",
        "bl-trial",
        json!({"id": "bl-trial", "name": "bl-trial", "feeds": [{"feed": "bf-trial"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "bl-pruned",
        json!({"id": "bl-pruned", "name": "bl-pruned", "feeds": [{"feed": "bf-pruned"}]}),
    )
    .await;
    save(&c, "bf-trial", "||trial-only.example/ad.js\n").await;
    save(&c, "bf-pruned", "||pruned.example^\n||pruned.example/ad.js\n").await;
    build(&c, "bl-trial").await;
    build(&c, "bl-pruned").await;

    // 1. Trial-only browser bundle does NOT publish a profile browser list.
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["allow"] = json!([]);
    p["block"] = json!([]);
    p["trial_bundles"] = json!(["bl-trial"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    assert_eq!(
        fetch(&c, "/lists/profiles/default.txt", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(&c, "/lists/profiles/default-all.txt", &[]).await.status(),
        StatusCode::NOT_FOUND
    );

    // 2. Non-trial browser bundle whose rule is completely pruned by DNS still publishes BOTH files.
    p["block"] = json!(["bl-pruned"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let pruned = fetch(&c, "/lists/profiles/default.txt", &[]).await;
    assert_eq!(pruned.status(), StatusCode::OK);
    let pruned_text = pruned.text().await.unwrap();
    assert!(
        !pruned_text.contains("||pruned.example/ad.js"),
        "DNS prunes the rule: {pruned_text}"
    );
    let full = fetch(&c, "/lists/profiles/default-all.txt", &[]).await;
    assert_eq!(full.status(), StatusCode::OK);
    assert!(full.text().await.unwrap().contains("||pruned.example/ad.js\n"));
}

/// Original Suricata signature lifecycle (`Replace`, `Aggregate` + `rev` update + `Drop`) and
/// atomic generated Suricata coverage API (`BundleStatus.suricata_rules_state`, server-side
/// filtering/pagination, empty cursor 400, and stale revision 410 `version_not_retained`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_original_signatures_modes_and_coverage_api() {
    let c = core().await;

    // 1. Original Suricata signature modes: Aggregate keeps earlier signatures and updates on higher rev.
    manual_feed(
        &c,
        "et-agg",
        json!({
            "format": "suricata",
            "category": "security",
            "modes": {
                "dns": {"mode": "drop"},
                "ip": {"mode": "drop"},
                "suricata": {"mode": "aggregate", "expire_after": "30d"}
            }
        }),
    )
    .await;
    manual_feed(
        &c,
        "et-drop",
        json!({
            "format": "suricata",
            "category": "security",
            "modes": {
                "dns": {"mode": "replace"},
                "ip": {"mode": "replace"},
                "suricata": {"mode": "drop"}
            }
        }),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "ids-agg",
        json!({
            "id": "ids-agg",
            "name": "IDS Agg",
            "purpose": "ids",
            "feeds": [{"feed": "et-agg"}]
        }),
    )
    .await;
    save(
        &c,
        "et-agg",
        "alert dns any any -> any any (msg:\"sig1 v1\"; dns.query; content:\"a.example\"; bsize:9; sid:101; rev:1;)\n\
         alert dns any any -> any any (msg:\"sig2 v1\"; dns.query; content:\"b.example\"; bsize:9; sid:102; rev:1;)\n",
    )
    .await;
    save(
        &c,
        "et-agg",
        "alert dns any any -> any any (msg:\"sig1 v2\"; dns.query; content:\"a.example\"; bsize:9; sid:101; rev:2;)\n",
    )
    .await;
    let r = fetch(&c, "/lists/ids-agg.rules", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let body = r.text().await.unwrap();
    assert!(body.contains("sig1 v2") && !body.contains("sig1 v1"), "{body}");
    assert!(
        body.contains("sig2 v1"),
        "aggregate retains non-expired sig2: {body}"
    );

    // Drop mode keeps extracted DNS/IP rules while dropping original Suricata signatures.
    put_entity(
        &c,
        "bundles",
        "drop-b",
        json!({"id": "drop-b", "name": "Drop B", "feeds": [{"feed": "et-drop"}]}),
    )
    .await;
    save(
        &c,
        "et-drop",
        "alert dns any any -> any any (msg:\"dropped\"; dns.query; content:\"drop.example\"; bsize:12; sid:201; rev:1;)\n",
    )
    .await;
    build(&c, "drop-b").await;
    assert_eq!(
        fetch(&c, "/lists/drop-b.rules", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let (_, drop_st) = get(&c, "/feeds/et-drop/status").await;
    assert_eq!(drop_st["totals"]["dns"], 1, "{drop_st}");
    assert_eq!(drop_st["original_signatures"], 0, "{drop_st}");

    // 2. Generated Suricata coverage API: omitted regex/wildcard + narrowed descendant exception.
    manual_feed(&c, "cov-f", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "cov-b",
        json!({
            "id": "cov-b",
            "name": "Coverage Bundle",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "cov-f"}]
        }),
    )
    .await;
    save(
        &c,
        "cov-f",
        "||parent.example^\n@@||ok.parent.example^\n/rx[0-9]+\\.example/\n||*wild*.example^\n",
    )
    .await;
    build(&c, "cov-b").await.unwrap();
    picket_core::lists::build_suricata_rules(&c.state, "cov-b")
        .await
        .unwrap();

    let (_, st) = get(&c, "/bundles/cov-b/status").await;
    assert_eq!(st["suricata_rules_state"]["status"], "ready", "{st}");
    let rev = st["suricata_rules_state"]["revision"]
        .as_str()
        .unwrap()
        .to_string();

    // First page with limit=1, then follow cursor.
    let (code, p1) = get(
        &c,
        &format!("/bundles/cov-b/suricata-coverage?limit=1&revision={rev}"),
    )
    .await;
    assert_eq!(code, 200, "{p1}");
    assert_eq!(p1["revision"], rev);
    assert!(p1["totals"]["total"].as_u64().unwrap() >= 3, "{p1}");
    assert_eq!(p1["items"].as_array().unwrap().len(), 1, "{p1}");
    let cursor = p1["next_cursor"].as_str().unwrap().to_string();
    let first_item_id = p1["items"][0]["id"].as_i64().unwrap();
    assert_eq!(first_item_id, 1, "ordinals start deterministically at 1: {p1}");

    // Identical rebuild keeps revision and ordinals stable so in-flight pagination never repeats.
    picket_core::lists::build_suricata_rules(&c.state, "cov-b")
        .await
        .unwrap();
    let (_, st_rebuilt) = get(&c, "/bundles/cov-b/status").await;
    assert_eq!(
        st_rebuilt["suricata_rules_state"]["revision"], rev,
        "identical rebuild must preserve coverage revision"
    );

    let (code, p2) = get(
        &c,
        &format!("/bundles/cov-b/suricata-coverage?limit=10&cursor={cursor}&revision={rev}"),
    )
    .await;
    assert_eq!(code, 200, "{p2}");
    let p2_items = p2["items"].as_array().unwrap();
    assert!(p2_items.len() >= 2, "{p2}");
    assert!(
        p2_items
            .iter()
            .all(|it| it["id"].as_i64().unwrap() > first_item_id),
        "page 2 after identical rebuild must strictly follow page 1 without repeats: {p2}"
    );

    // Filter by kind=narrowed and search query q=parent.example.
    let (code, narrowed) = get(
        &c,
        "/bundles/cov-b/suricata-coverage?kind=narrowed&q=parent.example",
    )
    .await;
    assert_eq!(code, 200, "{narrowed}");
    let nitems = narrowed["items"].as_array().unwrap();
    assert_eq!(nitems.len(), 1, "{narrowed}");
    assert_eq!(nitems[0]["feed_id"], "cov-f");
    assert!(nitems[0]["narrowing_exception"].is_string(), "{narrowed}");

    // Search matches displayed reason labels (full and partial) with accurate filtered_total.
    let (code, by_exact_label) = get(&c, "/bundles/cov-b/suricata-coverage?q=Exact%20only").await;
    assert_eq!(code, 200, "{by_exact_label}");
    assert_eq!(by_exact_label["totals"]["filtered_total"], 1, "{by_exact_label}");
    assert_eq!(
        by_exact_label["items"][0]["reason"], "descendant_exception",
        "{by_exact_label}"
    );
    let (code, by_wildcard_label) = get(&c, "/bundles/cov-b/suricata-coverage?q=Wildcard%20pattern").await;
    assert_eq!(code, 200, "{by_wildcard_label}");
    assert_eq!(
        by_wildcard_label["totals"]["filtered_total"], 1,
        "{by_wildcard_label}"
    );
    assert_eq!(
        by_wildcard_label["items"][0]["reason"], "wildcard_pattern",
        "{by_wildcard_label}"
    );
    let (code, by_partial_label) = get(&c, "/bundles/cov-b/suricata-coverage?q=exact").await;
    assert_eq!(code, 200, "{by_partial_label}");
    assert_eq!(
        by_partial_label["totals"]["filtered_total"], 1,
        "{by_partial_label}"
    );
    assert_eq!(
        by_partial_label["items"][0]["reason"], "descendant_exception",
        "{by_partial_label}"
    );

    // Empty cursor -> 400; stale revision -> 410 version_not_retained.
    let (code, _) = get(&c, "/bundles/cov-b/suricata-coverage?cursor=").await;
    assert_eq!(code, 400);
    let (code, gone) = get(&c, "/bundles/cov-b/suricata-coverage?revision=deadbeef").await;
    assert_eq!(code, 410, "{gone}");
    assert_eq!(gone["error"]["code"], "version_not_retained");

    // 3. Multiple unrelated overriding patterns attribute each omitted domain to the exact
    //    matching pattern rule and its source feed.
    manual_feed(&c, "ov-a", json!({})).await;
    manual_feed(&c, "ov-b", json!({})).await;
    save(&c, "ov-a", "||alpha.example^\n||*alpha*^$dnsrewrite=192.0.2.9\n").await;
    save(&c, "ov-b", "||beta.example^\n||*beta*^$dnsrewrite=192.0.2.9\n").await;
    put_entity(
        &c,
        "bundles",
        "ov-bundle",
        json!({
            "id": "ov-bundle",
            "name": "Override Attribution",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "ov-a"}, {"feed": "ov-b"}]
        }),
    )
    .await;
    build(&c, "ov-bundle").await.unwrap();
    picket_core::lists::build_suricata_rules(&c.state, "ov-bundle")
        .await
        .unwrap();
    let (code, ov_alpha) = get(
        &c,
        "/bundles/ov-bundle/suricata-coverage?reason=overridden_by_pattern&q=alpha.example",
    )
    .await;
    assert_eq!(code, 200, "{ov_alpha}");
    assert_eq!(ov_alpha["items"][0]["narrowing_feed_id"], "ov-a", "{ov_alpha}");
    assert_eq!(
        ov_alpha["items"][0]["narrowing_exception"], "||*alpha*^$dnsrewrite=192.0.2.9",
        "{ov_alpha}"
    );
    let (code, ov_beta) = get(
        &c,
        "/bundles/ov-bundle/suricata-coverage?reason=overridden_by_pattern&q=beta.example",
    )
    .await;
    assert_eq!(code, 200, "{ov_beta}");
    assert_eq!(ov_beta["items"][0]["narrowing_feed_id"], "ov-b", "{ov_beta}");
    assert_eq!(
        ov_beta["items"][0]["narrowing_exception"], "||*beta*^$dnsrewrite=192.0.2.9",
        "{ov_beta}"
    );

    // 4. Plain rule under a rich ancestor AND mixed rich+plain rules on the same key are both
    //    attributed in rich_domain coverage, descendant_exception reports full `*.<domain>` scope,
    //    $badfilter rules do not appear, and switching bundle purpose clears stale "ready" state.
    manual_feed(&c, "rich-ancestor-f", json!({})).await;
    manual_feed(&c, "rich-plain-f", json!({})).await;
    save(
        &c,
        "rich-ancestor-f",
        "||rich.example^$client=10.0.0.1\n||sub.rich.example^\n||mixed-rich.example^$client=10.0.0.3\n||cancelled.example^$client=10.0.0.2\n||cancelled.example^$client=10.0.0.2,badfilter\n||narrow-scope.example^\n@@||safe.narrow-scope.example^\n",
    )
    .await;
    save(&c, "rich-plain-f", "||mixed-rich.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "rich-ancestor-b",
        json!({
            "id": "rich-ancestor-b",
            "name": "Rich Ancestor",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "rich-ancestor-f"}, {"feed": "rich-plain-f"}]
        }),
    )
    .await;
    build(&c, "rich-ancestor-b").await.unwrap();
    picket_core::lists::build_suricata_rules(&c.state, "rich-ancestor-b")
        .await
        .unwrap();
    let (code, rich_cov) = get(
        &c,
        "/bundles/rich-ancestor-b/suricata-coverage?reason=rich_domain",
    )
    .await;
    assert_eq!(code, 200, "{rich_cov}");
    let rich_rules: Vec<&str> = rich_cov["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["rule"].as_str())
        .collect();
    assert!(
        rich_rules.contains(&"||sub.rich.example^"),
        "plain rule omitted under rich ancestor must appear in coverage: {rich_cov}"
    );
    assert!(
        rich_rules.contains(&"||mixed-rich.example^"),
        "plain rule on same key as a rich rule must also appear in coverage: {rich_cov}"
    );
    assert!(
        rich_rules.contains(&"||mixed-rich.example^$client=10.0.0.3"),
        "rich rule on mixed key must also appear in coverage: {rich_cov}"
    );
    assert!(
        !rich_rules.iter().any(|r| r.contains("cancelled.example")),
        "$badfilter-cancelled rule must not appear in coverage: {rich_cov}"
    );
    let (code, narrow_cov) = get(
        &c,
        "/bundles/rich-ancestor-b/suricata-coverage?reason=descendant_exception",
    )
    .await;
    assert_eq!(code, 200, "{narrow_cov}");
    assert_eq!(
        narrow_cov["items"][0]["affected_subdomains"], "*.narrow-scope.example",
        "descendant narrowing must report the full dropped wildcard scope: {narrow_cov}"
    );
    assert_eq!(
        narrow_cov["items"][0]["narrowing_exception"], "@@||safe.narrow-scope.example^",
        "descendant narrowing must identify the triggering exception separately: {narrow_cov}"
    );

    // Switching purpose block -> allow immediately clears stale "ready" state before rebuild.
    put_entity(
        &c,
        "bundles",
        "rich-ancestor-b",
        json!({
            "id": "rich-ancestor-b",
            "name": "Rich Ancestor",
            "purpose": "allow",
            "suricata_rules": true,
            "feeds": [{"feed": "rich-ancestor-f"}]
        }),
    )
    .await;
    let (_, switched_st) = get(&c, "/bundles/rich-ancestor-b/status").await;
    assert_eq!(
        switched_st["suricata_rules_state"]["status"], "pending",
        "switching bundle purpose must not report stale ready status: {switched_st}"
    );
    assert!(switched_st["suricata_rules_state"]["revision"].is_null());
}

/// A `$badfilter` rule that rewrites is in the bundle as a rewrite, so the Suricata coverage names it
/// where it omits it, as a name, a pattern or an address. One that only cancels is not listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_coverage_lists_badfilter_rules_that_rewrite() {
    let c = core().await;
    manual_feed(&c, "bf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "bf-b",
        json!({
            "id": "bf-b",
            "name": "bf-b",
            "purpose": "block",
            "suricata_rules": true,
            "feeds": [{"feed": "bf"}]
        }),
    )
    .await;
    save(
        &c,
        "bf",
        "||name.example^$badfilter,dnsrewrite=192.0.2.1\n\
         ||rw*.example^$badfilter,dnsrewrite=192.0.2.1\n\
         ||192.0.2.7^$badfilter,dnsrewrite=192.0.2.1\n\
         @@||192.0.2.8^$badfilter,dnsrewrite=192.0.2.1\n\
         @@||192.0.2.9^\n\
         ||name.example^$badfilter\n\
         ||rw*.example^$badfilter\n\
         ||192.0.2.7^$badfilter\n",
    )
    .await;
    build(&c, "bf-b").await.unwrap();
    picket_core::lists::build_suricata_rules(&c.state, "bf-b")
        .await
        .unwrap();
    let (code, cov) = get(&c, "/bundles/bf-b/suricata-coverage").await;
    assert_eq!(code, 200, "{cov}");
    let mut listed: Vec<[&str; 3]> = cov["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| ["reason", "feed_id", "rule"].map(|k| i[k].as_str().unwrap()))
        .collect();
    listed.sort_unstable();
    assert_eq!(
        listed,
        [
            [
                "rewrite_pattern",
                "bf",
                "||rw*.example^$badfilter,dnsrewrite=192.0.2.1"
            ],
            [
                "rich_domain",
                "bf",
                "@@||192.0.2.8^$badfilter,dnsrewrite=192.0.2.1"
            ],
            ["rich_domain", "bf", "||192.0.2.7^$badfilter,dnsrewrite=192.0.2.1"],
            [
                "rich_domain",
                "bf",
                "||name.example^$badfilter,dnsrewrite=192.0.2.1"
            ],
            ["rich_ip", "bf", "@@||192.0.2.8^$badfilter,dnsrewrite=192.0.2.1"],
            ["rich_ip", "bf", "||192.0.2.7^$badfilter,dnsrewrite=192.0.2.1"],
        ],
        "{cov}"
    );
}

/// Builds bundle `id` of `feeds` with its Suricata ruleset and returns what its coverage lists for
/// `reasons`, as (reason, feed, rule, the pattern named as the cause).
async fn covered(c: &Core, id: &str, purpose: &str, feeds: &[&str], reasons: &[&str]) -> Vec<[String; 4]> {
    let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
    put_entity(
        c,
        "bundles",
        id,
        json!({"id": id, "name": id, "purpose": purpose, "suricata_rules": true, "feeds": feeds}),
    )
    .await;
    build(c, id).await.unwrap();
    picket_core::lists::build_suricata_rules(&c.state, id)
        .await
        .unwrap();
    let mut out = Vec::new();
    for reason in reasons {
        let (code, cov) = get(
            c,
            &format!("/bundles/{id}/suricata-coverage?reason={reason}&limit=50"),
        )
        .await;
        assert_eq!(code, 200, "{cov}");
        out.extend(cov["items"].as_array().unwrap().iter().map(|i| {
            ["reason", "feed_id", "rule", "narrowing_exception"]
                .map(|k| i[k].as_str().unwrap_or_default().to_string())
        }));
    }
    out.sort_unstable();
    out
}

const ADDRESS_REASONS: [&str; 2] = ["ip_pattern_override", "rich_ip"];

/// An address rule that `$badfilter` cancels isn't in the bundle, so the Suricata coverage doesn't list
/// it. In a block bundle only the rule's own feed cancels it, in an allow bundle any feed. One cancelled
/// for some queries only is in the bundle as a rule with a condition.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_coverage_leaves_out_cancelled_address_rules() {
    let c = core().await;
    for f in ["ca-a", "ca-b"] {
        manual_feed(&c, f, json!({})).await;
    }
    save(
        &c,
        "ca-a",
        "||*192.0*^$client=10.0.0.1\n||*192.0*^$dnsrewrite=198.51.100.1\n||rw*.example^$dnsrewrite=198.51.100.1\n\
         ||192.0.2.1^\n\
         ||192.0.2.2^\n||192.0.2.2^$badfilter\n\
         ||192.0.2.3^\n\
         ||192.0.2.4^\n||192.0.2.4^$dnstype=A,badfilter\n\
         ||192.0.2.11^$client=10.0.0.1\n\
         ||192.0.2.12^$client=10.0.0.1\n||192.0.2.12^$client=10.0.0.1,badfilter\n\
         ||192.0.2.13^$client=10.0.0.1\n",
    )
    .await;
    save(
        &c,
        "ca-b",
        "||192.0.2.3^$badfilter\n||192.0.2.13^$client=10.0.0.1,badfilter\n",
    )
    .await;
    let rich = |rule: &str| ["rich_ip", "ca-a", rule, ""].map(String::from);
    let cause = "||*192.0*^$dnsrewrite=198.51.100.1";
    let pattern = |rule: &str| ["ip_pattern_override", "ca-a", rule, cause].map(String::from);
    assert_eq!(
        covered(&c, "ca-block", "block", &["ca-a", "ca-b"], &ADDRESS_REASONS).await,
        [
            pattern("||192.0.2.1^"),
            pattern("||192.0.2.3^"),
            rich("||192.0.2.11^$client=10.0.0.1"),
            rich("||192.0.2.13^$client=10.0.0.1"),
            rich("||192.0.2.4^"),
        ]
    );
    assert_eq!(
        covered(&c, "ca-allow", "allow", &["ca-a", "ca-b"], &ADDRESS_REASONS).await,
        [rich("||192.0.2.11^$client=10.0.0.1"), rich("||192.0.2.4^"),]
    );
}

/// The coverage reads a feed's address rules in pages of 10,000, by address. 9,999 rules before it put
/// a page's end between a rule and the `$badfilter` rule that cancels it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_coverage_leaves_out_an_address_rule_cancelled_on_another_page() {
    let c = core().await;
    manual_feed(&c, "pg", json!({})).await;
    let mut list: String = (0..9_999)
        .map(|i| format!("||10.0.{}.{}^\n", i / 250, i % 250))
        .collect();
    list.push_str(
        "||192.0.2.1^$client=10.0.0.1\n||192.0.2.1^$client=10.0.0.1,badfilter\n\
         ||192.0.2.2^$client=10.0.0.1\n",
    );
    save(&c, "pg", &list).await;
    assert_eq!(
        covered(&c, "pg-b", "block", &["pg"], &ADDRESS_REASONS).await,
        [["rich_ip", "pg", "||192.0.2.2^$client=10.0.0.1", ""].map(String::from)]
    );
}

/// A rule that names more `$denyallow` entities than a bundle holds isn't in it, so the Suricata
/// coverage doesn't list it, whether on a name, a pattern or an address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_coverage_leaves_out_rules_the_build_refuses() {
    let c = core().await;
    manual_feed(&c, "rf", json!({})).await;
    let entities = ["a", "b", "c", "d", "e", "f", "g", "h", "i"].map(|e| format!("{e}.*"));
    let refused = format!("$dnsrewrite=198.51.100.1,denyallow={}", entities.join("|"));
    let kept = "$dnsrewrite=198.51.100.1";
    save(
        &c,
        "rf",
        &format!(
            "||kept.example^{kept}\n||refused.example^{refused}\n\
             ||kept*.example^{kept}\n||refused*.example^{refused}\n\
             ||192.0.2.7^{kept}\n||192.0.2.8^{refused}\n"
        ),
    )
    .await;
    let listed = |reason: &str, name: &str| [reason, "rf", &format!("{name}{kept}"), ""].map(String::from);
    assert_eq!(
        covered(
            &c,
            "rf-b",
            "block",
            &["rf"],
            &["rewrite_pattern", "rich_domain", "rich_ip"]
        )
        .await,
        [
            listed("rewrite_pattern", "||kept*.example^"),
            listed("rich_domain", "||192.0.2.7^"),
            listed("rich_domain", "||kept.example^"),
            listed("rich_ip", "||192.0.2.7^"),
        ]
    );
}

/// An address that the ruleset omits for a rewrite on a numeric name names no pattern: not a rewrite that
/// doesn't match it, nor a block that does, which omits no address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_coverage_names_only_a_pattern_that_matches_the_address() {
    let c = core().await;
    manual_feed(&c, "nm", json!({})).await;
    save(
        &c,
        "nm",
        "||192.10.0.0^\n||10.0.0^$dnsrewrite=198.51.100.1\n||*192.10*^$client=10.0.0.1\n||rw*.example^$dnsrewrite=198.51.100.1\n",
    )
    .await;
    assert_eq!(
        covered(&c, "nm-b", "block", &["nm"], &ADDRESS_REASONS).await,
        [["ip_pattern_override", "nm", "||192.10.0.0^", ""].map(String::from)]
    );
}

/// `compiled_totals.browser_rules` drops immediately to 0 when a bundle no longer takes browser
/// rules, even before the debounced `browser_lists` cleanup removes its old row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_rules_total_is_gated_on_current_browser_list_eligibility() {
    let c = core().await;
    manual_feed(
        &c,
        "bf",
        json!({
            "format": "adblock",
            "modes": {
                "dns": {"mode": "replace"},
                "ip": {"mode": "replace"},
                "browser": {"mode": "replace"}
            }
        }),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "bb",
        json!({
            "id": "bb",
            "name": "Browser Bundle",
            "purpose": "block",
            "feeds": [{"feed": "bf"}]
        }),
    )
    .await;
    save(&c, "bf", "||blocked.example^\nexample.com##.ad\n").await;
    build(&c, "bb").await.unwrap();
    picket_core::lists::build_bundle_list(&c.state, "bb")
        .await
        .unwrap();

    let (_, st_before) = get(&c, "/bundles/bb/status").await;
    assert_eq!(st_before["browser_list"], "/lists/bb.txt", "{st_before}");
    assert_eq!(st_before["compiled_totals"]["browser_rules"], 1, "{st_before}");

    // Restrict the bundle member to DNS-only: browser_list becomes null and browser_rules must
    // drop to 0 immediately without waiting for the debounced browser_lists prune.
    put_entity(
        &c,
        "bundles",
        "bb",
        json!({
            "id": "bb",
            "name": "Browser Bundle",
            "purpose": "block",
            "feeds": [{"feed": "bf", "rule_types": ["dns"]}]
        }),
    )
    .await;
    let (_, st_after) = get(&c, "/bundles/bb/status").await;
    assert!(st_after["browser_list"].is_null(), "{st_after}");
    assert_eq!(
        st_after["compiled_totals"]["browser_rules"], 0,
        "stale browser_lists row must not report non-zero browser_rules when bundle drops browser rules: {st_after}"
    );
}

/// A browser list warning resolved by hand can be reopened while the list still has the
/// exception behind it; once the exception goes, nothing would resolve the warning again, so
/// reopening it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_list_warning_resolved_by_hand_is_not_reopened_once_it_clears() {
    let c = core().await;
    browser_feed(&c, "h1").await;
    browser_feed(&c, "h2").await;
    put_entity(
        &c,
        "bundles",
        "hl",
        json!({"id": "hl", "name": "hl", "feeds": [{"feed": "h1"}, {"feed": "h2"}]}),
    )
    .await;
    save(&c, "h1", "||ads.example/banner.js\n").await;
    save(&c, "h2", "@@||ads.example/banner.js\n").await;
    build(&c, "hl").await;
    picket_core::lists::build_bundle_list(&c.state, "hl")
        .await
        .unwrap();
    let found = c
        .state
        .alerts
        .list(
            picket_core::alerts::AlertFilter {
                kind: Some("bundle_guardrail".into()),
                bundle: Some("hl".into()),
                ..Default::default()
            },
            None,
            50,
        )
        .await
        .unwrap();
    let warnings: Vec<_> = found
        .iter()
        .filter(|a| a.details["warning"] == "browser_between_feeds")
        .collect();
    assert_eq!(warnings.len(), 1, "{found:?}");
    let id = warnings[0].id;
    let post = async |action: &str| {
        ui(&c, Method::POST, &format!("/alerts/{id}/{action}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
    };

    // The exception is still there: reopening stays possible.
    assert!(post("resolve").await.is_success());
    picket_core::lists::build_bundle_list(&c.state, "hl")
        .await
        .unwrap();
    let alert = c.state.alerts.get(id).await.unwrap().0;
    assert!(
        alert.state == picket_core::alerts::AlertState::Open || alert.resolved_by_hand,
        "not settled while its cause holds: {alert:?}"
    );
    assert_eq!(post("reopen").await, StatusCode::OK);

    // Resolved by hand, then the exception goes.
    assert!(post("resolve").await.is_success());
    save(&c, "h2", "").await;
    build(&c, "hl").await;
    picket_core::lists::build_bundle_list(&c.state, "hl")
        .await
        .unwrap();
    let (a, _, _) = c.state.alerts.get(id).await.unwrap();
    assert_eq!(a.state, picket_core::alerts::AlertState::Resolved, "{a:?}");
    assert!(!a.resolved_by_hand, "{a:?}");
    assert_eq!(post("reopen").await, StatusCode::CONFLICT);
}
