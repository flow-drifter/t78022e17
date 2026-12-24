//! Lines that block a site in other words: hosts rows with any sinkhole address, `||host/`, names
//! with an invalid `xn--` label and `||name^$all`, from a download to the published bundle, through
//! parser replays, restarts, settings and exports.

use super::replays::{outdate, parser_replay, parser_status, put_bundle, replayed, start_again};
use super::*;
use common::bundles::{Q, decide, load, settle};
use picket_core::feeds::testkit;
use picket_rules::formats::PARSER_VERSION;

/// The bundle's decision for `name`, asked for A and for CNAME records. The edge asks the same of a
/// CNAME target.
async fn decisions(c: &Core, bundle: &str, name: &str) -> [String; 2] {
    let head = settle(c, bundle).await.unwrap();
    let (b, pages, _) = load(c, &head);
    [1, 5].map(|qtype| {
        let q = Q {
            qtype,
            ..Q::name(name)
        };
        decide(&b, &pages, &q)
    })
}

async fn check(c: &Core, bundle: &str, want: &[(&str, &str)]) {
    for (name, want) in want {
        assert_eq!(decisions(c, bundle, name).await, [*want; 2], "{name}");
    }
}

fn download(id: &str, format: &str) -> Value {
    json!({"id": id, "name": id, "provider": "http",
           "provider_config": {"url": format!("https://{HOST}/{id}.txt")}, "format": format,
           "modes": {"dns": {"mode": "aggregate"}, "browser": {"mode": "aggregate"}},
           "update_gates": {"max_change_ratio": 1.0, "min_change_allowance": 1000, "max_parse_error_ratio": 1.0}})
}

/// Imports `feed`'s export as the new manual feed `copy`.
async fn import_copy(c: &Core, feed: &str) {
    let export = client()
        .get(url(c, &format!("/feeds/{feed}/export")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let r = ui(c, Method::POST, "/feeds/import?id=copy")
        .header("content-type", "application/json")
        .body(export.bytes().await.unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    first_run(c, "copy").await;
}

async fn reingested(c: &Core, feed: &str, body: Value) {
    let before = runs(c, feed).await;
    update_feed(c, feed, body).await;
    wait_until("the settings re-ingest", || async {
        runs(c, feed).await > before && !c.state.feeds.is_busy(feed)
    })
    .await;
    let run = newest_run(c, feed).await;
    assert_eq!(
        (&run["kind"], &run["status"]),
        (&json!("reingest"), &json!("accepted")),
        "{run}"
    );
}

/// `$all` rules add no DNS block until the feed says so: not when they are downloaded, nor when a
/// new parser reads the unchanged file again. With `all_as_dns`, and `important_all_as_dns` for those
/// with `$important`, they block the name and everything
/// below it with their own priority, and the feed's own exceptions and cancellations still apply.
/// Without it again, nothing stays.
#[tokio::test(flavor = "multi_thread")]
async fn all_rules_block_in_dns_only_while_the_feed_says_so() {
    const LINES: &str = "||heroagigo.com^$all\n||cloudflare.com^$important,all\n||cloudflare.net^$all,important\n||cloudflare.org^$important,all\n||xhr-only.net^$xhr,important\n||cloudflare.net^$xhr,important\n||taken-back.com^$all\n||taken-back.com^$all,badfilter\n||path.com/ads$all\n@@||ok.heroagigo.com^\n@@||ok.cloudflare.net^\n||plain.example^\n";
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = LINES.into();
    let c = core_with(Some(&srv), None).await;
    let mut def = download("browser", "adblock");
    create_feed(&c, def.clone()).await;
    first_run(&c, "browser").await;
    put_bundle(&c, "stops", "block", &["browser"]).await;
    let off = [
        ("plain.example", "block"),
        ("heroagigo.com", "none"),
        ("www.heroagigo.com", "none"),
        ("cloudflare.com", "none"),
        ("cloudflare.net", "none"),
        ("cdn.cloudflare.net", "none"),
        ("www.cloudflare.org", "none"),
        ("ok.cloudflare.net", "none"),
        ("notcloudflare.net", "none"),
    ];
    check(&c, "stops", &off).await;
    let found = newest_run(&c, "browser").await["parse"]["all_rules"].clone();
    assert_eq!(
        found,
        json!({"names": 2, "important": 3, "samples": ["heroagigo.com", "taken-back.com"],
               "important_samples": ["cloudflare.com", "cloudflare.net", "cloudflare.org"]})
    );
    let browser = |c: &Core| -> Vec<String> {
        testkit::records(&c.state, "browser")
            .into_iter()
            .filter(|r| r.is_open() && r.rule_type == picket_rules::RuleType::Browser)
            .map(|r| r.raw)
            .collect()
    };
    let rules = browser(&c);
    assert_eq!(rules.len(), 9);

    outdate(&c, "browser", 2).await;
    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "browser").await;
    assert_eq!(
        (&run["status"], &run["added"]["dns"]),
        (&json!("accepted"), &json!(0))
    );
    check(&c, "stops", &off).await;

    def["format_options"] = json!({"all_as_dns": true});
    reingested(&c, "browser", def.clone()).await;
    let plain_all = [
        ("heroagigo.com", "block"),
        ("ok.heroagigo.com", "none"),
        ("cloudflare.com", "none"),
        ("cloudflare.net", "none"),
        ("cdn.cloudflare.net", "none"),
        ("cloudflare.org", "none"),
    ];
    check(&c, "stops", &plain_all).await;

    def["format_options"] = json!({"all_as_dns": true, "important_all_as_dns": true});
    reingested(&c, "browser", def.clone()).await;
    assert_eq!(browser(&c), rules, "the browser rules stay");
    check(
        &c,
        "stops",
        &[
            ("heroagigo.com", "block"),
            ("www.heroagigo.com", "block"),
            ("ok.heroagigo.com", "none"),
            ("cloudflare.com", "block"),
            ("www.cloudflare.com", "block"),
            ("cloudflare.net", "block"),
            ("cdn.cloudflare.net", "block"),
            ("ok.cloudflare.net", "block"),
            ("cloudflare.org", "block"),
            ("www.cloudflare.org", "block"),
            ("notcloudflare.net", "none"),
            ("cloudflare.net.example.com", "none"),
            ("xhr-only.net", "none"),
            ("taken-back.com", "none"),
            ("path.com", "none"),
            ("plain.example", "block"),
        ],
    )
    .await;

    def["format_options"] = json!({"all_as_dns": false});
    reingested(&c, "browser", def).await;
    assert_eq!(browser(&c), rules);
    check(&c, "stops", &off).await;
}

/// A name no IDN encodes to is skipped and counted until the feed takes those as written. Then it
/// blocks, and stays through a restart, a parser replay and an export into a new feed.
#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_punycode_name_blocks_as_written_on_request() {
    const NAME: &str = "xn--2022kirazhesapavantajlari-1p5o.ml";
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = format!("||{NAME}^\n||plain.example^\n");
    let c = core_with(Some(&srv), None).await;
    let mut def = download("literal", "adblock");
    create_feed(&c, def.clone()).await;
    first_run(&c, "literal").await;
    put_bundle(&c, "stops", "block", &["literal"]).await;
    let run = newest_run(&c, "literal").await;
    assert_eq!(
        (&run["parse"]["errors"], &run["parse"]["warnings"]),
        (&json!(0), &json!({"InvalidPunycode": 1}))
    );
    let child = format!("www.{NAME}");
    check(&c, "stops", &[(NAME, "none"), (&child, "none")]).await;

    def["format_options"] = json!({"literal_punycode": true});
    reingested(&c, "literal", def.clone()).await;
    let blocked = [(NAME, "block"), (child.as_str(), "block")];
    check(&c, "stops", &blocked).await;
    outdate(&c, "literal", 2).await;
    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "literal").await;
    assert_eq!(
        (&run["status"], &run["added"]["dns"], &run["removed"]["dns"]),
        (&json!("accepted"), &json!(0), &json!(0))
    );
    check(&c, "stops", &blocked).await;

    let export = visible(&c, "literal").await.1;
    assert_eq!(export["feed"]["format_options"]["literal_punycode"], true);
    import_copy(&c, "literal").await;
    assert_eq!(open_keys(&c, "copy"), open_keys(&c, "literal"));

    def["format_options"]["strict_hostnames"] = json!(true);
    reingested(&c, "literal", def).await;
    assert_eq!(open_keys(&c, "literal"), ["dns:example.plain"]);
}

/// A name with a label IDNA refuses, which a list blocks as written, can be allowed in one click: a
/// manual feed takes an exception for it as it is. It lets through that name and what is below it, no
/// other. A feed with strict hostnames refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_blocked_as_written_can_be_allowed() {
    const NAME: &str = "xn--2022kirazhesapavantajlari-1p5o.example.com";
    let c = core_with(None, None).await;
    let def = json!({"id": "mine", "name": "mine", "provider": "manual", "format": "adblock"});
    create_feed(&c, def.clone()).await;
    let mut strict = def;
    strict["id"] = json!("strict");
    strict["format_options"] = json!({"strict_hostnames": true});
    create_feed(&c, strict).await;
    put_bundle(&c, "lets", "allow", &["mine"]).await;
    let add = async |feed: &str| {
        let path = format!("/feeds/{feed}/file/lines?expect_action=allow&expect_rule_type=dns");
        let r = ui(&c, Method::POST, &path)
            .json(&json!({"lines": [format!("@@||{NAME}^")]}))
            .send()
            .await
            .unwrap();
        (r.status(), r.text().await.unwrap())
    };
    let (code, answer) = add("strict").await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let (code, answer) = add("mine").await;
    assert_eq!(code, StatusCode::OK, "{answer}");
    wait_until("the exception", || async { open_keys(&c, "mine").len() == 1 }).await;
    let child = format!("www.{NAME}");
    let names = [
        (NAME, "allowed"),
        (child.as_str(), "allowed"),
        ("example.com", "none"),
    ];
    check(&c, "lets", &names).await;
}

/// What a list lets through or keeps from lookups by such names waits for approval: an exception that
/// the parser before this one refused, in an allow bundle and in a block bundle, and a block that
/// turning the option on adds to a lookup exclusion.
#[tokio::test(flavor = "multi_thread")]
async fn names_taken_as_written_wait_where_they_let_more_through() {
    const NAME: &str = "xn--2022kirazhesapavantajlari-1p5o.example.com";
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = format!("@@||{NAME}^\n||example.com^\n||{NAME}^\n@@||kept.example^\n");
    let c = core_with(Some(&srv), None).await;
    let skipped = |on: bool| {
        let mut f = download("skipped", "adblock");
        f["format_options"] = json!({"literal_punycode": on});
        f
    };
    for (id, purpose) in [
        ("passed", "allow"),
        ("stopped", "block"),
        ("skipped", "lookup_scope"),
    ] {
        let def = if id == "skipped" {
            skipped(false)
        } else {
            download(id, "adblock")
        };
        create_feed(&c, def).await;
        first_run(&c, id).await;
        put_bundle(&c, &format!("b-{id}"), purpose, &[id]).await;
    }
    let lookup = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "scope": {"exclude_bundles": ["b-skipped"]}});
    common::bundles::put_entity(&c, "lookup-providers", "lp", lookup).await;
    common::settled(&c).await;
    let before = open_keys(&c, "skipped");
    update_feed(&c, "skipped", skipped(true)).await;
    let held = replayed(&c, "skipped").await;
    assert_eq!(
        (
            &held["status"],
            &held["gate"],
            &held["parse"]["replay"]["widened"]
        ),
        (&json!("held"), &json!("parser_scope"), &json!(1)),
        "{held}"
    );
    assert_eq!(open_keys(&c, "skipped"), before);

    // What the parser before this one had: no exception for the name.
    for id in ["passed", "stopped"] {
        let recs = testkit::records(&c.state, id)
            .into_iter()
            .filter(|r| !r.raw.starts_with("@@||xn--"))
            .collect();
        testkit::put(&c.state, id, None, recs).await.unwrap();
        outdate(&c, id, PARSER_VERSION - 1).await;
    }
    let c = start_again(c, Some(&srv), None).await;
    for id in ["passed", "stopped"] {
        let held = replayed(&c, id).await;
        assert_eq!(
            (
                &held["status"],
                &held["gate"],
                &held["parse"]["replay"]["widened"]
            ),
            (&json!("held"), &json!("parser_scope"), &json!(1)),
            "{id}: {held}"
        );
        let (code, answer) = parser_replay(&c, id, json!({"approve": held["id"]})).await;
        assert_eq!(code, StatusCode::OK, "{answer}");
        wait_until("the approved replay", || async {
            let taken = testkit::records(&c.state, id);
            taken.iter().any(|r| r.raw.starts_with("@@||xn--")) && !c.state.feeds.is_busy(id)
        })
        .await;
    }
}

/// Version 3 reads a hosts file that version 2 accepted: rows with other loopback addresses block,
/// the computer's own names go. In an allow bundle the rules it adds wait for approval. The export
/// of such a row blocks in a manual feed too, where the address itself would be the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_hosts_file_is_read_again_with_every_sinkhole() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = "127.0.0.1 localhost\n127.0.0.1 local\n0.0.0.0 0.0.0.0\n::1 v4and6.com ip6-loopback\n0 zero.example\n127.0.0.2 two.example\n0.0.0.0 millida.net/\n0.0.0.0 kept.example\n192.0.2.1 mapped.example\n".into();
    let c = core_with(Some(&srv), None).await;
    let keys = [
        "dns:com.v4and6",
        "dns:example.kept",
        "dns:example.two",
        "dns:example.zero",
        "dns:net.millida",
    ];
    for (id, purpose) in [("stopped", "block"), ("passed", "allow")] {
        create_feed(&c, download(id, "hosts")).await;
        first_run(&c, id).await;
        put_bundle(&c, &format!("b-{id}"), purpose, &[id]).await;
        assert_eq!(open_keys(&c, id), keys);
    }
    common::settled(&c).await;
    // What version 2 had: no rule for the other addresses, one for the computer's own name.
    for id in ["stopped", "passed"] {
        let recs = testkit::records(&c.state, id)
            .into_iter()
            .filter(|r| ["example.kept", "example.two"].contains(&r.key.as_str()))
            .map(|mut r| {
                if r.key == "example.two" {
                    r.key = "localhost".into();
                    r.raw = "127.0.0.1 localhost".into();
                }
                r
            })
            .collect();
        testkit::put(&c.state, id, None, recs).await.unwrap();
        outdate(&c, id, 2).await;
    }

    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(replayed(&c, "stopped").await["status"], "accepted");
    assert_eq!(open_keys(&c, "stopped"), keys);
    let held = replayed(&c, "passed").await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    assert_eq!(open_keys(&c, "passed"), ["dns:example.kept", "dns:localhost"]);
    let shown = parser_status(&c, "passed").await["replay"]["parse"]["replay"].clone();
    assert_eq!(shown["widened"], 4, "{shown}");
    let (code, body) = parser_replay(&c, "passed", json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    wait_until("the approved replay", || async {
        open_keys(&c, "passed") == keys && !c.state.feeds.is_busy("passed")
    })
    .await;

    let (_, export, file, _) = visible(&c, "stopped").await;
    let lines = raws(&export["entries"]);
    assert!(lines.contains(&"0.0.0.0 v4and6.com".to_string()), "{lines:?}");
    assert!(file.contains("\n0.0.0.0 two.example\n"), "{file}");
    import_copy(&c, "stopped").await;
    assert_eq!(open_keys(&c, "copy"), keys);
}
