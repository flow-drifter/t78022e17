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

/// #2875: a list's title has the name of its bundle or profile, and follows a rename.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rename_renames_the_lists() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    let bundle = |name: &str| json!({"id": "bl", "name": name, "feeds": [{"feed": "bf"}]});
    put_entity(&c, "bundles", "bl", bundle("Ads")).await;
    save(&c, "bf", "||cdn.example/x.js\n").await;
    build(&c, "bl").await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["block"] = json!(["bl"]);
    p["name"] = json!("Home");
    put_entity(&c, "profiles", "default", p.clone()).await;
    picket_core::lists::build_bundle_list(&c.state, "bl")
        .await
        .unwrap();
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let titled = async |path: &str, title: &str| {
        wait(title, async || {
            let list = fetch(&c, path, &[]).await.text().await.unwrap();
            list.starts_with(&format!("! Title: {title}\n"))
        })
        .await;
    };
    titled("/lists/bl.txt", "Picket Ads").await;
    titled("/lists/profiles/default.txt", "Picket profile Home").await;
    titled("/lists/profiles/default-all.txt", "Picket profile Home (all)").await;

    put_entity(&c, "bundles", "bl", bundle("Adverts")).await;
    p["name"] = json!("House");
    put_entity(&c, "profiles", "default", p).await;
    titled("/lists/bl.txt", "Picket Adverts").await;
    titled("/lists/profiles/default.txt", "Picket profile House").await;
    titled("/lists/profiles/default-all.txt", "Picket profile House (all)").await;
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
    assert!(pruned.starts_with("! Title: Picket profile Default\n"));
    assert!(full.starts_with("! Title: Picket profile Default (all)\n"));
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

/// A warning about long rules shows the start of each, and still names the feed of every rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_rules_are_cut_in_browser_list_warnings() {
    let c = core().await;
    for feed in ["l1", "l2"] {
        browser_feed(&c, feed).await;
    }
    put_entity(
        &c,
        "bundles",
        "ll",
        json!({"id": "ll", "name": "ll", "feeds": [{"feed": "l1"}, {"feed": "l2"}]}),
    )
    .await;
    let long = format!("||ads.example/{}.js", "x".repeat(40_000));
    save(&c, "l1", &format!("{long}\n")).await;
    save(&c, "l2", &format!("@@{long}\n")).await;
    build(&c, "ll").await;
    picket_core::lists::build_bundle_list(&c.state, "ll")
        .await
        .unwrap();
    // The key is made from the whole rule.
    let id = picket_api::ids::object_id(format!("between_feeds|@@{long}|l2").as_bytes());
    let key = format!("bundle_guardrail:list:bundle/ll:{}", &id[..16]);
    let details = c.state.alerts.get_by_key(&key).await.unwrap().unwrap().details;
    assert_eq!(details["feed"], "l2", "{details}");
    assert_eq!(details["rule"], format!("@@{}…", &long[..510]));
    assert_eq!(details["detail"], json!([format!("{}… (l1)", &long[..512])]));
}

/// A list raises its first 100 warnings and one that says there are more, which comes and goes as
/// their number passes 100.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warnings_past_the_limit_are_one_alert() {
    let c = core().await;
    browser_feed(&c, "m1").await;
    browser_feed(&c, "m2").await;
    put_entity(
        &c,
        "bundles",
        "ml",
        json!({"id": "ml", "name": "ml", "feeds": [{"feed": "m1"}, {"feed": "m2"}]}),
    )
    .await;
    let rules = |n: usize, exception: &str| -> String {
        (0..n)
            .map(|i| format!("{exception}||ads{i}.example/banner.js\n"))
            .collect()
    };
    save(&c, "m1", &rules(103, "")).await;
    for (n, listed, more) in [(103, 100, 1), (100, 100, 0), (101, 100, 1), (0, 0, 0)] {
        save(&c, "m2", &rules(n, "@@")).await;
        build(&c, "ml").await;
        picket_core::lists::build_bundle_list(&c.state, "ml")
            .await
            .unwrap();
        let open = c
            .state
            .alerts
            .list(
                picket_core::alerts::AlertFilter {
                    kind: Some("bundle_guardrail".into()),
                    bundle: Some("ml".into()),
                    state: Some(picket_core::alerts::AlertState::Open),
                    ..Default::default()
                },
                None,
                200,
            )
            .await
            .unwrap();
        let count = |kind: &str| open.iter().filter(|a| a.details["warning"] == kind).count();
        assert_eq!(
            (count("browser_between_feeds"), count("browser_more_warnings")),
            (listed, more),
            "{n} exceptions"
        );
        let stats: Value =
            serde_json::from_str(&list_row(&c, "lists/ml.txt").await.unwrap().stats_json).unwrap();
        assert_eq!(stats["more_warnings"], n.saturating_sub(100), "{stats}");
    }
}

/// A rule that a browser's regular expressions would read as two lines isn't in the list, nor in
/// its count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_with_a_hidden_line_break_isnt_listed() {
    let c = core().await;
    browser_feed(&c, "hb").await;
    put_entity(
        &c,
        "bundles",
        "hb1",
        json!({"id": "hb1", "name": "hb1", "feeds": [{"feed": "hb"}]}),
    )
    .await;
    save(&c, "hb", "a.example##.ad\u{2028}!#if false\nb.example##.ad\n").await;
    build(&c, "hb1").await;
    picket_core::lists::build_bundle_list(&c.state, "hb1")
        .await
        .unwrap();
    let text = served(&c, "/lists/hb1.txt").await;
    let rules: Vec<&str> = text.lines().filter(|l| !l.starts_with("! ")).collect();
    assert_eq!(rules, ["b.example##.ad"]);
    let stats: Value =
        serde_json::from_str(&list_row(&c, "lists/hb1.txt").await.unwrap().stats_json).unwrap();
    assert_eq!(stats["rules"], 1, "{stats}");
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
    manual_feed(&c, "df", json!({"modes": {"browser": {"mode": "drop"}}})).await;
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

/// A name below that may resolve, by an exception, an allow bundle or a rule for some queries only, lets a page
/// load from it: the blocked name's browser rules stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_below_that_may_resolve_keeps_the_rules() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    browser_feed(&c, "af").await;
    let bundle = json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]});
    put_entity(&c, "bundles", "bl", bundle).await;
    let bundle = json!({"id": "al", "name": "al", "purpose": "allow", "feeds": [{"feed": "af"}]});
    put_entity(&c, "bundles", "al", bundle).await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["allow"] = json!(["al"]);
    p["block"] = json!(["bl"]);
    put_entity(&c, "profiles", "default", p).await;
    for (block, allow, stays) in [
        ("||else.example^", "||else.example^", false),
        ("@@||ok.tracker.example^", "||else.example^", true),
        ("||else.example^", "||ok.tracker.example^", true),
        ("||else.example^", "||ok.tracker.example^$dnstype=A", true),
    ] {
        let rules = "||tracker.example^\n||tracker.example/x.gif\n||plain.example^\n||plain.example/x.gif\n";
        save(&c, "bf", &format!("{rules}{block}\n")).await;
        save(&c, "af", &format!("{allow}\n")).await;
        build(&c, "bl").await;
        build(&c, "al").await;
        picket_core::lists::build_profile_lists(&c.state, "default")
            .await
            .unwrap();
        let list = served(&c, "/lists/profiles/default.txt").await;
        let has = |rule: &str| list.lines().any(|l| l == rule);
        assert_eq!(has("||tracker.example/x.gif"), stays, "{block} {allow}: {list}");
        assert!(!has("||plain.example/x.gif"), "{block} {allow}: {list}");
    }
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

/// An allow is called defeated by DNS only when the block is certain: not when an allow bundle's
/// pattern or conditional rule on a parent may let the name through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_is_defeated_only_by_a_certain_block() {
    let c = core().await;
    browser_feed(&c, "bf").await;
    browser_feed(&c, "af").await;
    let bundle = json!({"id": "bl", "name": "bl", "feeds": [{"feed": "bf"}]});
    put_entity(&c, "bundles", "bl", bundle).await;
    let bundle = json!({"id": "al", "name": "al", "purpose": "allow", "feeds": [{"feed": "af"}]});
    put_entity(&c, "bundles", "al", bundle).await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["allow"] = json!(["al"]);
    p["block"] = json!(["bl"]);
    let r = ui(&c, Method::PUT, "/profiles/default")
        .json(&p)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    save(&c, "bf", "||ads1.cdn.example^\n").await;
    build(&c, "bl").await;
    // The last case, with neither, shows that only those rules kept the others quiet.
    for (allow, defeated) in [
        ("||ads*.cdn.example^", false),
        ("||cdn.example^$dnstype=A", false),
        ("", true),
    ] {
        save(&c, "af", &format!("||ads1.cdn.example/x.js\n{allow}\n")).await;
        build(&c, "al").await;
        picket_core::lists::build_profile_lists(&c.state, "default")
            .await
            .unwrap();
        let want: Vec<(String, String)> = if defeated {
            vec![("browser_allow_defeated".into(), "||ads1.cdn.example/x.js".into())]
        } else {
            Vec::new()
        };
        assert_eq!(open_profile_warnings(&c).await, want, "{allow}");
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
    // Every rule as written, the disabled one as a comment; no other comment or name of the other feed.
    let served = rules
        .strip_prefix("# ET-style header\n")
        .unwrap()
        .replace("#alert", "# alert");
    assert_eq!(text, format!("# picket feed: et\n{served}\n"));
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
    // No Suricata feed: an empty file, so that a sensor drops the rules it has.
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "ab"}]}),
    )
    .await;
    let r = fetch(&c, "/lists/sb.rules", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.text().await.unwrap(), "# no signatures\n");
    assert_eq!(kept(), 1);
    assert_eq!(
        fetch(&c, "/lists/nope.rules", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    let (_, st) = get(&c, "/bundles/sb/status").await;
    assert_eq!(st["rules_file"], "/lists/sb.rules");
    // A bundle that is gone has none, nor does a new one with its id.
    let r = ui(&c, Method::DELETE, "/bundles/sb")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let gone = async || fetch(&c, "/lists/sb.rules", &[]).await.status() == StatusCode::NOT_FOUND;
    assert!(gone().await);
    assert_eq!(kept(), 0);
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "ab"}]}),
    )
    .await;
    assert!(gone().await);
    // A sensor that has the same copy already asks only for the checksum.
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "et"}]}),
    )
    .await;
    let sum = fetch(&c, "/lists/sb.rules.md5", &[]).await;
    assert_eq!(sum.status(), StatusCode::OK);
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": []}),
    )
    .await;
    assert_eq!(rules_text(&c, "sb").await, "# no signatures\n");
}

/// The text of a rules file, which its `.md5` names.
async fn rules_text(c: &Core, name: &str) -> String {
    // As `suricata-update` asks: first the checksum, then the file.
    let sum = fetch(c, &format!("/lists/{name}.rules.md5"), &[]).await;
    assert_eq!(sum.status(), StatusCode::OK, "{name}");
    let sum = sum.text().await.unwrap();
    let r = fetch(c, &format!("/lists/{name}.rules"), &[]).await;
    assert_eq!(r.status(), StatusCode::OK, "{name}");
    let text = r.text().await.unwrap();
    let digest = picket_core::modules::download::emerging_threats::md5::hex_digest(text.as_bytes());
    assert_eq!(sum.trim(), digest, "{name}");
    text
}

/// The file of all feeds has the signatures of each, whatever bundle it is in. Of equal SIDs the
/// higher revision wins, then the first feed, also where one of them is disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rules_file_of_all_feeds() {
    let c = core().await;
    let rule = |sid: u32, rev: u32, feed: &str| {
        format!("alert ip 192.0.2.{sid} any -> any any (msg:\"{feed}\"; sid:{sid}; rev:{rev};)")
    };
    for id in ["a", "b", "c"] {
        manual_feed(&c, id, json!({"format": "suricata", "category": "security"})).await;
    }
    for (id, feeds) in [
        ("one", json!([{"feed": "a"}])),
        ("two", json!([{"feed": "b"}, {"feed": "a"}])),
    ] {
        put_entity(&c, "bundles", id, json!({"id": id, "name": id, "feeds": feeds})).await;
    }
    for path in [
        "/lists/suricata/all.rules",
        "/lists/suricata/all.rules.md5",
        "/lists/one.rules.md5",
    ] {
        assert_eq!(
            fetch(&c, path, &[]).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let lines = |lines: &[String]| lines.join("\n") + "\n";
    save(
        &c,
        "a",
        &lines(&[rule(1, 1, "a"), format!("#{}", rule(2, 2, "a")), rule(3, 1, "a")]),
    )
    .await;
    save(
        &c,
        "b",
        &lines(&[format!("# {}", rule(1, 1, "b")), rule(2, 1, "b"), rule(3, 2, "b")]),
    )
    .await;
    save(&c, "c", &lines(&[format!("#{}", rule(4, 1, "c"))])).await;

    let all = rules_text(&c, "suricata/all").await;
    let (r1, r2, r3, r4) = (rule(1, 1, "a"), rule(2, 2, "a"), rule(3, 2, "b"), rule(4, 1, "c"));
    let want = format!("# picket feed: a\n{r1}\n# {r2}\n# picket feed: b\n{r3}\n# picket feed: c\n# {r4}\n");
    assert_eq!(all, want);
    // In `two` the first feed is `b`, whose rule 1 is disabled.
    let two = rules_text(&c, "two").await;
    let b1 = rule(1, 1, "b");
    assert_eq!(
        two,
        format!("# picket feed: b\n# {b1}\n{r3}\n# picket feed: a\n# {r2}\n")
    );
    let (_, st) = get(&c, "/bundles/two/status").await;
    assert_eq!(st["compiled_totals"]["suricata_signatures"], 1, "{st}");
    let (_, st) = get(&c, "/feeds/c/status").await;
    assert_eq!(st["original_signatures"], 0, "{st}");
    let (_, page) = get(&c, "/feeds/a/entries?rule_type=suricata").await;
    let disabled: Vec<_> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["disabled"])
        .collect();
    assert_eq!(disabled, [false, true, false]);

    // Deleted feeds take their signatures along; a feed set to Ignore too.
    for (id, feeds) in [("one", json!([])), ("two", json!([]))] {
        put_entity(&c, "bundles", id, json!({"id": id, "name": id, "feeds": feeds})).await;
    }
    for id in ["b", "c"] {
        let r = ui(&c, Method::DELETE, &format!("/feeds/{id}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    }
    let (ra, rb) = (rule(1, 1, "a"), rule(3, 1, "a"));
    let want = format!("# picket feed: a\n{ra}\n# {r2}\n{rb}\n");
    assert_eq!(rules_text(&c, "suricata/all").await, want);
    let def = json!({"format": "suricata", "category": "security", "modes": {"suricata": {"mode": "drop"}}});
    manual_feed(&c, "a", def).await;
    assert_eq!(rules_text(&c, "suricata/all").await, "# no signatures\n");
}

/// A rule that its publisher disables and enables again keeps its history, and blocks only while it
/// is enabled. One that left the file comes back as the file has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_that_is_disabled_and_enabled_again() {
    let c = core().await;
    let rule = "alert dns any any -> any any (msg:\"m\"; dns.query; content:\"bad.example\"; bsize:11; sid:1; rev:1;)";
    let other = "alert http any any -> any any (msg:\"o\"; http.uri; content:\"/o\"; sid:2; rev:1;)";
    let gates = json!({"max_change_ratio": 1.0, "min_change_allowance": 1000, "reject_drop_ratio": null});
    for mode in ["replace", "aggregate"] {
        let modes = json!({"dns": {"mode": "replace"}, "suricata": {"mode": mode}});
        let def =
            json!({"format": "suricata", "category": "security", "modes": modes, "update_gates": gates});
        manual_feed(&c, mode, def).await;
        put_entity(
            &c,
            "bundles",
            mode,
            json!({"id": mode, "name": mode, "feeds": [{"feed": mode}]}),
        )
        .await;
        let mut first_seen = Value::Null;
        // Whether the rule is enabled, disabled or gone, and the signatures the run adds and removes.
        for (line, state, added, removed) in [
            (rule.to_string(), "enabled", 2, 0),
            (format!("#{rule}"), "disabled", 0, 1),
            (rule.to_string(), "enabled", 1, 0),
            (format!("# {rule}"), "disabled", 0, 1),
            (String::new(), "gone", 0, 0),
            (rule.to_string(), "enabled", 1, 0),
        ] {
            save(&c, mode, &format!("{line}\n{other}\n")).await;
            let (_, runs) = get(&c, &format!("/feeds/{mode}/runs?limit=1")).await;
            let run = &runs["items"][0];
            assert_eq!(
                (&run["sig_added"], &run["sig_removed"]),
                (&json!(added), &json!(removed)),
                "{mode} {state}: {run}"
            );
            build(&c, mode).await;
            let blocked = decide_ref(&reference(&c, mode).await, &Q::name("bad.example")) != "none";
            assert_eq!(blocked, state == "enabled", "{mode} {state}");
            let text = rules_text(&c, mode).await;
            let kept = state != "gone" || mode == "aggregate";
            assert_eq!(
                text.contains(&format!("\n{rule}\n")),
                state == "enabled",
                "{mode} {state}: {text}"
            );
            assert_eq!(text.contains(rule), kept, "{mode} {state}: {text}");
            let (_, page) = get(&c, &format!("/feeds/{mode}/entries?rule_type=suricata")).await;
            let sig = &page["items"][0];
            if !kept {
                first_seen = Value::Null;
                continue;
            }
            assert_eq!(sig["dropped_at"].is_null(), state != "gone", "{mode}: {sig}");
            if first_seen.is_null() {
                first_seen = sig["first_seen_at"].clone();
            }
            assert_eq!(sig["first_seen_at"], first_seen, "{mode} {state}");
            let other_seen = &page["items"][1]["last_seen_at"];
            assert_eq!(
                &sig["last_seen_at"] == other_seen,
                state != "gone",
                "{mode} {state}: {page}"
            );
        }
    }
}

/// Clients that take no more than the start of a rules file hold nothing the rest of core needs:
/// with more of them than core has blocking threads (512), other downloads and the signed-in API
/// still answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_rules_downloads_leave_core_answering() {
    // As many as a connection may have at once.
    const PER_CONNECTION: usize = 32;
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
        for _ in 0..20 {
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

/// Anyone on the network may ask for a rules file: a name that doesn't exist takes no read of the
/// configuration, and a change of the bundle still shows at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_rules_file_costs_no_read_of_the_database() {
    let c = core().await;
    manual_feed(&c, "et", json!({"format": "suricata", "category": "security"})).await;
    let rule = "alert dns any any -> any any (msg:\"a\"; dns.query; content:\"a.example\"; sid:1; rev:1;)\n";
    save(&c, "et", rule).await;
    let bundle = |feeds: Value| json!({"id": "sb", "name": "sb", "feeds": feeds});
    put_entity(&c, "bundles", "sb", bundle(json!([{"feed": "et"}]))).await;
    common::settled(&c).await;
    let before = fetch(&c, "/lists/sb.rules", &[]).await;
    let etag = before.headers()["etag"].to_str().unwrap().to_string();
    assert!(before.text().await.unwrap().contains(rule));

    let readers = common::hold_readers(&c).await;
    let unknown = fetch(&c, "/lists/nope.rules", &[]);
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), unknown).await;
    assert_eq!(r.expect("no reader is needed").status(), StatusCode::NOT_FOUND);
    drop(readers);

    put_entity(&c, "bundles", "sb", bundle(json!([]))).await;
    let after = fetch(&c, "/lists/sb.rules", &[("If-None-Match", &etag)]).await;
    assert_eq!(after.status(), StatusCode::OK);
    assert_eq!(after.text().await.unwrap(), "# no signatures\n");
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
        json!({"id": "fz-tracker", "zone": "tracker.example", "group": "g-lan"}),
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

/// Original Suricata signature lifecycle (`Replace`, `Aggregate` + `rev` update + `Drop`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suricata_original_signatures_modes() {
    let c = core().await;

    // Aggregate keeps earlier signatures and updates on higher rev.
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
