//! Parser replays (docs/decisions/0300-parser-replay.md): a feed's accepted file read again, from
//! core's own copy, after core's parser changed. A test makes stored entries what an earlier
//! parser made of the same lines, marks their runs as another version's and starts core again.

use super::*;
use picket_core::feeds::testkit;
use picket_rules::formats::PARSER_VERSION;

type Row = testkit::Row;

/// Starts core again on what `c` stored.
pub(super) async fn start_again(
    c: Core,
    srv: Option<&TestServer>,
    time: Option<&picket_core::clock::ManualTime>,
) -> Core {
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv
                .map(picket_download::testkit::http_options)
                .unwrap_or_default(),
            time: time.cloned(),
            ..Default::default()
        },
    )
    .await
}

/// Another parser version read every run of `feed` so far.
pub(super) async fn outdate(c: &Core, feed: &str, version: i64) {
    exec(
        c,
        &format!("UPDATE feed_runs SET parser_version = {version} WHERE feed_id = '{feed}'"),
    )
    .await;
}

/// Makes `r` the text pattern `key`, to be found anywhere in a name.
fn loose(r: &mut picket_core::store::record::Rec, key: &str) {
    r.kind = picket_rules::Kind::Pattern;
    r.key = key.into();
    r.flags = picket_rules::Flags::B_EXACT.0;
    r.value_json = "{}".into();
}

/// Makes the entries of `feed` what an earlier parser made of the same lines: `*.exaapi.com` a
/// loose text pattern, and nothing of `once-ignored.example`.
async fn misread(c: &Core, feed: &str) {
    let recs = testkit::records(&c.state, feed)
        .into_iter()
        .filter(|r| r.raw != "once-ignored.example")
        .map(|mut r| {
            if r.raw == "*.exaapi.com" {
                loose(&mut r, "*.exaapi.com");
            }
            r
        })
        .collect();
    testkit::put(&c.state, feed, None, recs).await.unwrap();
}

pub(super) async fn replayed(c: &Core, feed: &str) -> Value {
    wait_until("the parser replay", || async {
        newest_run(c, feed).await["kind"] == "replay" && !c.state.feeds.is_busy(feed)
    })
    .await;
    newest_run(c, feed).await
}

fn open(c: &Core, feed: &str) -> std::collections::BTreeMap<String, Row> {
    let rows = common::feeds::stored(c, feed).into_iter().filter(Row::is_open);
    rows.map(|r| (format!("{}:{}", r.kind, r.key), r)).collect()
}

/// What of a row a replay carries over.
fn history(r: &Row) -> (String, u64, String, Option<String>) {
    (
        r.first_seen_at.clone(),
        r.last_seen_run,
        r.last_seen_at.clone(),
        r.dropped_at.clone(),
    )
}

async fn unreprocessed(c: &Core, feed: &str) -> i64 {
    q_i64(
        c,
        "SELECT unreprocessed_dns + unreprocessed_ip + unreprocessed_browser FROM feed_state WHERE feed_id = ?1",
        feed,
    )
    .await
}

fn aggregate(id: &str) -> Value {
    json!({"id": id, "name": id, "provider": "http",
           "provider_config": {"url": format!("https://{HOST}/{id}.txt")}, "format": "plain",
           "modes": {"dns": {"mode": "aggregate"}}, "update_gates": {"max_change_ratio": 1.0, "min_change_allowance": 1000}})
}

async fn merge(c: &Core, feed: &str, body: &'static str) {
    let before = runs(c, feed).await;
    let r = ui(c, Method::POST, &format!("/feeds/{feed}/import?mode=merge"))
        .header("content-type", "text/plain")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the import", || async {
        runs(c, feed).await > before && !c.state.feeds.is_busy(feed)
    })
    .await;
}

/// Monday lists `older`, Tuesday the loose `*.exaapi.com`, a line the parser ignored, and `same`;
/// an import lists `same` again and `imported`. Reading Tuesday's file again retires the loose
/// pattern and keeps everything else, with every date and listing as it was, and asks the source
/// nothing. A second start does nothing more, and a rollback reads the file again.
#[tokio::test(flavor = "multi_thread")]
async fn a_parser_change_corrects_what_the_accepted_file_stands_for() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "older.example\nsame.example\n".into();
    create_feed(&c, aggregate("ag")).await;
    first_run(&c, "ag").await;
    *body.lock().unwrap() = "*.exaapi.com\nonce-ignored.example\nsame.example\n".into();
    check_now(&c, "ag").await;
    let listing = newest_run(&c, "ag").await;
    merge(&c, "ag", "same.example\nimported.example\n").await;
    misread(&c, "ag").await;
    outdate(&c, "ag", PARSER_VERSION - 1).await;
    let before = open(&c, "ag");
    assert!(before.contains_key("pattern:*.exaapi.com"), "{before:?}");
    let asked = checks(&c, "ag").await;
    let status = get_json(&c, "/feeds/ag/status").await;

    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "ag").await;
    assert_eq!(run["status"], "accepted", "{run}");
    assert_eq!(run["parser_version"], PARSER_VERSION);
    assert_eq!(run["observed_run"], listing["id"]);
    for k in ["version", "updated_at", "downloaded_at", "confirmed_at", "blob"] {
        assert_eq!(run[k], listing[k], "{k} is the source run's");
    }
    assert!(run["replayed_at"].is_string());
    let after = open(&c, "ag");
    let keys: Vec<&str> = after.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "name:com.exaapi",
            "name:example.imported",
            "name:example.older",
            "name:example.once-ignored",
            "name:example.same"
        ]
    );
    for k in ["name:example.imported", "name:example.older", "name:example.same"] {
        assert_eq!(history(&after[k]), history(&before[k]), "{k}");
        assert_eq!(after[k].id, before[k].id, "{k}");
    }
    let corrected = &after["name:com.exaapi"];
    assert_eq!(history(corrected), history(&before["pattern:*.exaapi.com"]));
    let new = &after["name:example.once-ignored"];
    assert_eq!(new.last_seen_run, listing["id"].as_u64().unwrap());
    assert_eq!(
        new.first_seen_at, corrected.last_seen_at,
        "seen when the source listed it"
    );
    assert_eq!(unreprocessed(&c, "ag").await, 0);
    assert_eq!(checks(&c, "ag").await, asked, "the source was not asked");
    let now = get_json(&c, "/feeds/ag/status").await;
    assert_eq!(now["last_change"], listing["updated_at"]);
    for k in ["last_download", "last_ok", "pending_update"] {
        assert_eq!(now[k], status[k], "{k}");
    }

    let n = runs(&c, "ag").await;
    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(runs(&c, "ag").await, n, "a start repeats no finished replay");

    outdate(&c, "ag", PARSER_VERSION + 1).await;
    let c = start_again(c, Some(&srv), None).await;
    let back = replayed(&c, "ag").await;
    assert_eq!(
        back["observed_run"], listing["id"],
        "the listing, not the replay of it"
    );
    assert_eq!(
        (&back["added"]["dns"], &back["removed"]["dns"]),
        (&json!(0), &json!(0))
    );
    assert_eq!(open(&c, "ag"), after);
    // The next listing without the corrected rule drops it, last seen on Tuesday.
    *body.lock().unwrap() = "same.example\n".into();
    check_now(&c, "ag").await;
    let dropped = &open(&c, "ag")["name:com.exaapi"];
    assert_eq!(dropped.last_seen_run, listing["id"].as_u64().unwrap());
    assert!(dropped.dropped_at.is_some());
}

/// What parser version 1 made of `line` in an Adblock or Plain list, where version 2 makes another
/// rule of it: text to find anywhere, or a public suffix with everything below it.
fn as_version_1(line: &str) -> Option<(picket_rules::RuleType, picket_rules::Kind, picket_rules::Flags)> {
    use picket_rules::{Flags, Kind, RuleType};
    match line {
        "77.83.39.188" => Some((RuleType::Ip, Kind::Pattern, Flags::B_EXACT)),
        "-access-logs-1.net.daraz.com" => Some((RuleType::Dns, Kind::Pattern, Flags::B_EXACT)),
        "github.io" => Some((RuleType::Dns, Kind::Name, Flags::B_EXACT | Flags::B_SUBS)),
        _ => None,
    }
}

/// Version 2 reads a file that version 1 accepted, with the settings the feed has: text patterns of
/// a mixed list become the address and the name they were written for, a public suffix of a Plain
/// list no longer covers every site below it, and `//` lines are comments. Dates and listings stay,
/// and what the source does not list any more is corrected by its line.
#[tokio::test(flavor = "multi_thread")]
async fn version_2_corrects_what_version_1_accepted() {
    const LINES: &str =
        "77.83.39.188\n-access-logs-1.net.daraz.com\ngihub.com\ngithub.io\n||kept.example.com^\n";
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let feed = |id: &str, format: &str, domains_as: &str| {
        let mut f = aggregate(id);
        f["format"] = json!(format);
        f["format_options"] = json!({"domains_as": domains_as, "bare_ips": "keep"});
        f["modes"]["ip"] = json!({"mode": "aggregate"});
        f["update_gates"]["max_parse_error_ratio"] = json!(1.0);
        f
    };
    for f in [
        feed("mixed", "adblock", "exact"),
        feed("plain", "plain", "subdomains"),
    ] {
        let id = f["id"].as_str().unwrap().to_string();
        *body.lock().unwrap() = LINES.into();
        create_feed(&c, f).await;
        first_run(&c, &id).await;
        // The last file has the first two lines no more.
        *body.lock().unwrap() = format!("//{id} names\n{}", &LINES[LINES.find("gihub").unwrap()..]);
        check_now(&c, &id).await;
        testkit::edit(&c.state, &id, |r| {
            if let Some((rule_type, kind, flags)) = as_version_1(&r.raw) {
                r.rule_type = rule_type;
                r.kind = kind;
                r.flags = flags.0;
                if kind == picket_rules::Kind::Pattern {
                    r.key.clone_from(&r.raw);
                }
            }
        })
        .await
        .unwrap();
        outdate(&c, &id, 1).await;
    }
    let before = open(&c, "mixed");
    let asked = checks(&c, "mixed").await;

    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "mixed").await;
    assert_eq!(
        (&run["status"], &run["parser_version"]),
        (&json!("accepted"), &json!(PARSER_VERSION))
    );
    assert_eq!(checks(&c, "mixed").await, asked, "the source was not asked");
    let mixed = open(&c, "mixed");
    let keys: Vec<(&str, u16)> = mixed.iter().map(|(k, r)| (k.as_str(), r.flags)).collect();
    assert_eq!(
        keys,
        [
            ("ip_range:77.83.39.188", 1),
            ("name:com.daraz.net.-access-logs-1", 1),
            ("name:com.example.kept", 3),
            ("name:com.gihub", 1),
            ("name:io.github", 1),
        ]
    );
    for (now, was) in [
        ("ip_range:77.83.39.188", "pattern:77.83.39.188"),
        (
            "name:com.daraz.net.-access-logs-1",
            "pattern:-access-logs-1.net.daraz.com",
        ),
    ] {
        assert!(before[was].dropped_at.is_some(), "{was}");
        assert_eq!(history(&mixed[now]), history(&before[was]), "{now}");
    }
    replayed(&c, "plain").await;
    let plain = open(&c, "plain");
    assert_eq!(
        (plain["name:io.github"].flags, plain["name:com.gihub"].flags),
        (1, 3)
    );
}

/// Version 3 reads a file that version 2 accepted: the text patterns of a mixed list become the
/// hostnames they were written for, and a Plain list gains the globs and regexes that were errors,
/// each with the coverage the feed gives bare names. Dates and listings stay, a second start reads
/// nothing again, and what is stored decides as the file does.
#[tokio::test(flavor = "multi_thread")]
async fn version_3_corrects_what_version_2_accepted() {
    const LINES: &str =
        "ad*.bigmir.net\nad.*.tbn.ru\n*.exaapi.com\n(^|\\.)gvgmall\\.com$\nkept.example.com\n";
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for (id, format, domains_as) in [("mixed", "adblock", "exact"), ("names", "plain", "subdomains")] {
        let options = json!({"domains_as": domains_as});
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "manual", "format": format, "format_options": options}),
        )
        .await;
        save_and_run(&c, id, 1, LINES.into()).await;
        let run = newest_run(&c, id).await;
        assert_eq!(run["parse"]["errors"], 0, "{run}");
    }
    let adblock = |r: &mut picket_core::store::record::Rec| {
        if r.raw != "kept.example.com" {
            let key = r.raw.trim_end_matches('$').to_string();
            loose(r, &key);
        }
    };
    let mut mixed = testkit::records(&c.state, "mixed");
    mixed.iter_mut().for_each(adblock);
    testkit::put(&c.state, "mixed", None, mixed).await.unwrap();
    let mut names = testkit::records(&c.state, "names");
    names.retain(|r| r.raw == "kept.example.com" || r.raw.starts_with("*."));
    for r in names.iter_mut().filter(|r| r.raw.starts_with("*.")) {
        r.flags = picket_rules::Flags::B_SUBS.0;
    }
    testkit::put(&c.state, "names", None, names).await.unwrap();
    for f in ["mixed", "names"] {
        outdate(&c, f, 2).await;
    }
    let before = open(&c, "mixed");
    assert!(before.contains_key("pattern:ad*.bigmir.net"), "{before:?}");
    assert_eq!(open(&c, "names").len(), 2);

    let c = start_again(c, None, None).await;
    for f in ["mixed", "names"] {
        let run = replayed(&c, f).await;
        assert_eq!(
            (&run["status"], &run["parser_version"]),
            (&json!("accepted"), &json!(PARSER_VERSION)),
            "{run}"
        );
    }
    let keys =
        |f: &str| -> Vec<(String, u16)> { open(&c, f).into_iter().map(|(k, r)| (k, r.flags)).collect() };
    let want = |anchor: &str, below: u16, name: u16| {
        [
            ("name:com.exaapi".to_string(), below),
            ("name:com.example.kept".to_string(), name),
            ("name:com.gvgmall".to_string(), 3),
            (format!("regex:/{anchor}ad[^\\\\.]*\\.bigmir\\.net$/"), 1),
            (
                format!("regex:/{anchor}ad\\.[^\\\\.]+(\\.[^\\\\.]+)*\\.tbn\\.ru$/"),
                1,
            ),
        ]
    };
    assert_eq!(keys("mixed"), want("^", 2, 1));
    assert_eq!(keys("names"), want("(^|[^\\\\]\\.)", 3, 3));
    let after = open(&c, "mixed");
    assert_eq!(
        history(&after["regex:/^ad[^\\\\.]*\\.bigmir\\.net$/"]),
        history(&before["pattern:ad*.bigmir.net"])
    );
    let n = runs(&c, "mixed").await;
    let c = start_again(c, None, None).await;
    assert_eq!(runs(&c, "mixed").await, n);
    assert_eq!(open(&c, "mixed"), after);
}

/// A glob that an earlier parser could not read would allow more in an allow bundle, whether the
/// bundle had the feed before its first file or got it later, and skip more lookups in an
/// exclusion: it waits for approval, and the published versions stay. The same feed in a block
/// bundle does not wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_glob_that_lets_more_through_waits_for_approval() {
    const HELD: [(&str, &str); 3] = [("first", "early"), ("second", "late"), ("skipped", "skips")];
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let feeds = ["first", "second", "skipped", "blocked"];
    for f in feeds {
        let feed = json!({"id": f, "name": f, "provider": "manual", "format": "plain"});
        create_feed(&c, feed).await;
    }
    put_bundle(&c, "early", "allow", &["first"]).await;
    for f in feeds {
        save_and_run(&c, f, 1, "ad*.bigmir.net\nkept.example\n".into()).await;
        common::settled(&c).await;
        let mut recs = testkit::records(&c.state, f);
        recs.retain(|r| r.raw == "kept.example");
        testkit::put(&c.state, f, None, recs).await.unwrap();
        outdate(&c, f, 2).await;
    }
    // Every bundle is published without the glob: another member makes `early` build again.
    create_feed(
        &c,
        json!({"id": "other", "name": "other", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "other", 1, "other.example\n".into()).await;
    put_bundle(&c, "early", "allow", &["first", "other"]).await;
    put_bundle(&c, "late", "allow", &["second"]).await;
    put_bundle(&c, "stops", "block", &["blocked"]).await;
    let skips = json!({"id": "skips", "name": "Never looked up", "purpose": "lookup_scope",
                       "feeds": [{"feed": "skipped", "rule_types": ["dns"]}]});
    common::bundles::put_entity(&c, "bundles", "skips", skips).await;
    let lookup = json!({"id": "lp", "name": "lp", "module": "http_json", "recheck": {"enabled": false},
                        "config": {"url": "https://lookup.example/{domain}",
                                   "verdict": {"path": "$.risk", "block_if": ">= 7"}},
                        "scope": {"exclude_bundles": ["skips"]}});
    common::bundles::put_entity(&c, "lookup-providers", "lp", lookup).await;
    common::settled(&c).await;
    let sql = "SELECT count(*) FROM bundle_versions WHERE bundle_id = ?1";
    let mut published = Vec::new();
    for (_, bundle) in HELD {
        published.push(q_i64(&c, sql, bundle).await);
    }
    assert!(published.iter().all(|n| *n > 0), "{published:?}");

    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "blocked").await["status"], "accepted");
    for ((f, bundle), n) in HELD.into_iter().zip(published) {
        let held = replayed(&c, f).await;
        assert_eq!(
            (&held["status"], &held["gate"]),
            (&json!("held"), &json!("parser_scope")),
            "{held}"
        );
        let named = if bundle == "skips" {
            "Never looked up"
        } else {
            bundle
        };
        let reason = held["error"].as_str().unwrap();
        assert!(reason.ends_with(&format!("({named})")), "{held}");
        let sample = &held["parse"]["replay"]["widened_samples"][0];
        assert_eq!(sample["line"], "ad*.bigmir.net", "{held}");
        common::settled(&c).await;
        assert_eq!(open(&c, f).len(), 1, "the accepted entries stay");
        assert_eq!(q_i64(&c, sql, bundle).await, n, "{bundle}");
        let (code, body) = parser_replay(&c, f, json!({"approve": held["id"]})).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        wait_until("the approved replay", || async { open(&c, f).len() == 2 }).await;
        wait_until("the bundle's next version", || async {
            q_i64(&c, sql, bundle).await > n
        })
        .await;
    }
}

/// Version 5 lets a star that is a whole label stand for several labels, and reads `||host^` with a
/// `!--` note as that host: a block feed takes the corrected rules with the dates of the old ones
/// and the lines as written, an allow bundle's feed waits for approval.
#[tokio::test(flavor = "multi_thread")]
async fn version_5_corrects_what_version_4_accepted() {
    const OLD: &str = r"/^tags\.[^\\.]+\.greylabeldelivery\.com$/";
    const NEW: &str = r"regex:/^tags\.[^\\.]+(\.[^\\.]+)*\.greylabeldelivery\.com$/";
    const NOTED: &str = "||videoads.kakao.com^\t!-- Daum news in page video";
    const NAME: &str = "name:com.kakao.videoads";
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for f in ["allowed", "blocked"] {
        create_feed(
            &c,
            json!({"id": f, "name": f, "provider": "manual", "format": "adblock"}),
        )
        .await;
        save_and_run(&c, f, 1, format!("tags.*.greylabeldelivery.com\n{NOTED}\n")).await;
    }
    put_bundle(&c, "passes", "allow", &["allowed"]).await;
    put_bundle(&c, "stops", "block", &["blocked"]).await;
    common::settled(&c).await;
    for f in ["allowed", "blocked"] {
        let mut recs = testkit::records(&c.state, f);
        for r in &mut recs {
            if r.raw == NOTED {
                loose(r, NOTED);
            } else {
                r.key = OLD.into();
            }
        }
        testkit::put(&c.state, f, None, recs).await.unwrap();
        outdate(&c, f, 4).await;
    }
    let before = open(&c, "allowed");
    let old = open(&c, "blocked");

    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "blocked").await["status"], "accepted");
    let blocked = open(&c, "blocked");
    assert_eq!(blocked.keys().collect::<Vec<_>>(), [NAME, NEW]);
    assert_eq!(history(&blocked[NEW]), history(&old[&format!("regex:{OLD}")]));
    assert_eq!(
        history(&blocked[NAME]),
        history(&old[&format!("pattern:{NOTED}")])
    );
    let lines = testkit::records(&c.state, "blocked");
    assert!(
        lines.iter().any(|r| r.raw == NOTED && r.line_no == Some(2)),
        "the line as written, note included"
    );
    let held = replayed(&c, "allowed").await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    let widened = held["parse"]["replay"]["widened_samples"].as_array().unwrap();
    let mut lines: Vec<_> = widened.iter().map(|w| w["line"].as_str().unwrap()).collect();
    lines.sort_unstable();
    let noted = NOTED.replace('\t', r"\t");
    assert_eq!(lines, ["tags.*.greylabeldelivery.com", noted.as_str()], "{held}");
    assert_eq!(open(&c, "allowed"), before);
    let (code, body) = parser_replay(&c, "allowed", json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    wait_until("the approved replay", || async {
        let now = open(&c, "allowed");
        now.contains_key(NEW) && now.contains_key(NAME)
    })
    .await;
}

/// Text only a URL has goes to browsers, text a URL has too to both, and names, addresses and pages are
/// what they name: a block feed takes the corrected rules. In an allow bundle each lets something
/// through that the old reading didn't, in DNS or in the browser list, so it waits for approval.
#[tokio::test(flavor = "multi_thread")]
async fn version_10_corrects_what_version_9_accepted() {
    // The line, and what version 9 made of it: a DNS pattern, a browser rule or nothing.
    const LINES: [(&str, &str); 9] = [
        ("&ad=", "dns"),
        ("||r4.example.com^$document,ipaddress=/^(13\\.2)$/", ""),
        ("_728x60.", "dns"),
        ("||r9.example.com^$popup", "browser"),
        ("||r10.example.com", "dns"),
        ("://r11.", "dns"),
        ("[2001:db8::14]", ""),
        ("||[2001:db8::1]^", "dns"),
        ("|http://r15.example.com^", "browser"),
    ];
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let text: String = LINES.iter().map(|(l, _)| format!("{l}\n")).collect();
    for f in ["allowed", "blocked"] {
        create_feed(
            &c,
            json!({"id": f, "name": f, "provider": "manual", "format": "adblock",
                   "modes": {"browser": {"mode": "replace"}},
                   "format_options": {"all_as_dns": true}}),
        )
        .await;
        save_and_run(&c, f, 1, text.clone()).await;
    }
    put_bundle(&c, "stops", "block", &["blocked"]).await;
    let passes =
        json!({"id": "passes", "name": "passes", "purpose": "allow", "feeds": [{"feed": "allowed"}]});
    let r = ui(&c, Method::POST, "/bundles")
        .json(&passes)
        .send()
        .await
        .unwrap();
    let accept = common::accept_of(&r.json().await.unwrap());
    let r = ui(&c, Method::POST, &format!("/bundles?accept_subdomains={accept}"))
        .json(&passes)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    common::settled(&c).await;
    let new = open(&c, "blocked");
    for f in ["allowed", "blocked"] {
        let mut old = Vec::new();
        for mut r in testkit::records(&c.state, f) {
            let was = LINES.iter().find(|(l, _)| *l == r.raw).unwrap().1;
            let browser = r.rule_type == picket_rules::RuleType::Browser;
            if was == "dns"
                && old
                    .iter()
                    .all(|o: &picket_core::store::record::Rec| o.raw != r.raw)
            {
                r.rule_type = picket_rules::RuleType::Dns;
                r.addr = None;
                let line = r.raw.clone();
                loose(&mut r, &line);
                old.push(r);
            } else if was == "browser" && browser {
                old.push(r);
            }
        }
        testkit::put(&c.state, f, None, old).await.unwrap();
        outdate(&c, f, 9).await;
    }
    let before = open(&c, "allowed");

    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "blocked").await["status"], "accepted");
    assert_eq!(
        open(&c, "blocked").keys().collect::<Vec<_>>(),
        new.keys().collect::<Vec<_>>()
    );
    let held = replayed(&c, "allowed").await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    let widened = held["parse"]["replay"]["widened_samples"].as_array().unwrap();
    let mut lines: Vec<&str> = widened.iter().map(|w| w["line"].as_str().unwrap()).collect();
    lines.sort_unstable();
    let mut all: Vec<&str> = LINES.iter().map(|(l, _)| *l).collect();
    all.sort_unstable();
    assert_eq!(lines, all, "{held}");
    assert_eq!(open(&c, "allowed"), before);
}

/// Version 22 reads exceptions and `$badfilter` rules of addresses as what they name, notes in a list of
/// plain names, and every `|http://` form. Rules that only block are corrected at once, and what lifts a block
/// waits for approval. A feed whose rules stay the same is read again too, and its bundle keeps its version.
#[tokio::test(flavor = "multi_thread")]
async fn version_22_corrects_what_version_21_accepted() {
    const SAME: &str = "||same.example^\n192.0.2.9\nads.example # note\n";
    const BLOCKS: &str =
        "||kept.example^\n||tab.example^\t## note\nnoted.example ; note\n|http://r6.example.com/*\n";
    // What version 21 had of the last three: browser rules, and a cancellation of text.
    const LIFTS: &str = "2001:db8::/32\n203.0.113.7\n||x.example.com^\n\
                         @@[2001:db8::1]\n@@(^|\\.)ok\\.x\\.example\\.com$\n203.0.113.7$badfilter\n";
    let feeds = [("same", SAME), ("blocks", BLOCKS), ("lifts", LIFTS)];
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for (f, text) in feeds {
        create_feed(
            &c,
            json!({"id": f, "name": f, "provider": "manual", "format": "adblock"}),
        )
        .await;
        save_and_run(&c, f, 1, text.into()).await;
        put_bundle(&c, &format!("b-{f}"), "block", &[f]).await;
    }
    common::settled(&c).await;
    let new = feeds.map(|(f, _)| open(&c, f));
    for (f, _) in feeds {
        let mut recs = testkit::records(&c.state, f);
        recs.retain(|r| {
            let changed = r.raw.starts_with("@@") || f == "blocks" && r.raw != "||kept.example^";
            !changed || r.rule_type == picket_rules::RuleType::Browser
        });
        for r in recs.iter_mut().filter(|r| r.raw.ends_with("$badfilter")) {
            r.value_json = r#"{"pattern":"203.0.113.7","target":"pattern"}"#.into();
        }
        testkit::put(&c.state, f, None, recs).await.unwrap();
        outdate(&c, f, 21).await;
    }
    let old = open(&c, "lifts");
    let versions = "SELECT count(*) FROM bundle_versions WHERE bundle_id = ?1";
    let published = q_i64(&c, versions, "b-same").await;
    assert!(published > 0);

    let c = start_again(c, None, None).await;
    for (f, want) in [("same", &new[0]), ("blocks", &new[1])] {
        assert_eq!(replayed(&c, f).await["status"], "accepted", "{f}");
        assert_eq!(
            open(&c, f).keys().collect::<Vec<_>>(),
            want.keys().collect::<Vec<_>>()
        );
    }
    let held = replayed(&c, "lifts").await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    let widened = held["parse"]["replay"]["widened_samples"].as_array().unwrap();
    let mut lines: Vec<&str> = widened.iter().map(|w| w["line"].as_str().unwrap()).collect();
    lines.sort_unstable();
    let mut all: Vec<&str> = LIFTS.lines().skip(3).collect();
    all.sort_unstable();
    assert_eq!(lines, all, "{held}");
    common::settled(&c).await;
    assert_eq!(open(&c, "lifts"), old, "the accepted entries stay");
    assert_eq!(q_i64(&c, versions, "b-same").await, published);
    let (code, body) = parser_replay(&c, "lifts", json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    wait_until("the approved replay", || async {
        open(&c, "lifts").keys().eq(new[2].keys())
    })
    .await;
}

/// An entry of an ignore bundle ends the blocks of its name. Lines that version 22 reads as before ask
/// nothing. One that it reads as a name for the first time waits for approval, and the name stays blocked
/// until then. After it no start asks again.
#[tokio::test(flavor = "multi_thread")]
async fn an_ignore_list_that_ignores_more_waits_for_approval() {
    const SAME: &str = "||same.example^\nsaid.example  # Breaks a shop\n";
    const IGNORES: &str = "mine";
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = "r6.example.com\nnoted.example.com\nsame.example\nkept.example\n".into();
    let mut c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("ads", "exact")).await;
    first_run(&c, "ads").await;
    let outcome = async |c: &Core, name: &str| {
        let path = format!("/bundles/stops/explain?name={name}");
        get_json(c, &path).await["outcome"].as_str().unwrap().to_string()
    };

    create_feed(
        &c,
        json!({"id": IGNORES, "name": "Mine", "provider": "manual", "format": "adblock"}),
    )
    .await;
    save_and_run(&c, IGNORES, 1, SAME.into()).await;
    put_bundle(&c, "ignored", "ignore", &[IGNORES]).await;
    let stops =
        json!({"id": "stops", "name": "stops", "feeds": [{"feed": "ads"}], "ignore": {"bundle": "ignored"}});
    common::bundles::put_entity(&c, "bundles", "stops", stops).await;
    common::settled(&c).await;
    outdate(&c, IGNORES, 21).await;
    c = start_again(c, Some(&srv), None).await;
    assert_eq!(replayed(&c, IGNORES).await["status"], "accepted");
    assert_eq!(outcome(&c, "same.example").await, "none");

    let text =
        format!("{SAME}|http://r6.example.com/*\nnoted.example.com ; note\n||x.example^$third-party\n");
    save_and_run(&c, IGNORES, 3, text).await;
    let read = open(&c, IGNORES);
    let mut recs = testkit::records(&c.state, IGNORES);
    recs.retain(|r| !r.raw.starts_with("|http:") && !r.raw.starts_with("noted"));
    testkit::put(&c.state, IGNORES, None, recs).await.unwrap();
    outdate(&c, IGNORES, 21).await;
    // The bundle is built from what version 21 had.
    *body.lock().unwrap() += "more.example\n";
    common::feeds::check_now(&c, "ads").await;
    common::settled(&c).await;

    c = start_again(c, Some(&srv), None).await;
    let held = replayed(&c, IGNORES).await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    let replay = &held["parse"]["replay"];
    assert_eq!(replay["scope"]["ignores"], json!(["dns", "ip"]), "{held}");
    assert_eq!(replay["widened"], 2, "{held}");
    common::settled(&c).await;
    for name in ["r6.example.com", "noted.example.com"] {
        assert_eq!(outcome(&c, name).await, "block", "{name}");
    }
    let (code, body) = parser_replay(&c, IGNORES, json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    wait_until("the approved replay", || async {
        open(&c, IGNORES).keys().eq(read.keys()) && !c.state.feeds.is_busy(IGNORES)
    })
    .await;
    common::settled(&c).await;
    for name in ["r6.example.com", "noted.example.com", "same.example"] {
        assert_eq!(outcome(&c, name).await, "none", "{name}");
    }
    assert_eq!(outcome(&c, "kept.example").await, "block");

    let before = runs(&c, IGNORES).await;
    c = start_again(c, Some(&srv), None).await;
    common::settled(&c).await;
    assert_eq!(runs(&c, IGNORES).await, before);
    assert_eq!(newest_run(&c, IGNORES).await["status"], "accepted");
}

/// An entry saved while the reading of an ignore list waits for approval waits too. With the reading approved
/// it is judged by itself, and accepting it first ends the wait of the reading. Either way both are in force
/// after one click, and nothing waits or runs again.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_beside_a_held_reading_needs_no_click_of_its_own() {
    const LINE: &str = "|http://r6.example.com/*\n";
    for save_first in [false, true] {
        let mut c = core_with(None, None).await;
        create_feed(
            &c,
            json!({"id": "mine", "name": "Mine", "provider": "manual", "format": "adblock"}),
        )
        .await;
        save_and_run(&c, "mine", 1, format!("||said.example^\n{LINE}")).await;
        put_bundle(&c, "ignored", "ignore", &["mine"]).await;
        let mut recs = testkit::records(&c.state, "mine");
        recs.retain(|r| r.raw == "||said.example^");
        testkit::put(&c.state, "mine", None, recs).await.unwrap();
        outdate(&c, "mine", 21).await;
        c = start_again(c, None, None).await;
        let reading = replayed(&c, "mine").await;
        assert_eq!(reading["gate"], "parser_scope", "{reading}");

        let ran = runs(&c, "mine").await;
        let text = format!("||said.example^\n{LINE}||added.example^\n");
        save_and_run(&c, "mine", ran + 1, text).await;
        let save = newest_run(&c, "mine").await;
        assert_eq!(
            (&save["status"], &save["gate"]),
            (&json!("held"), &json!("parser_scope")),
            "{save}"
        );
        assert_eq!(open(&c, "mine").len(), 1);
        if save_first {
            let r = ui(
                &c,
                Method::POST,
                &format!("/feeds/mine/runs/{}/accept", save["id"]),
            )
            .json(&json!({"blob": save["blob"]}))
            .send()
            .await
            .unwrap();
            assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        } else {
            let (code, body) = parser_replay(&c, "mine", json!({"approve": reading["id"]})).await;
            assert_eq!(code, StatusCode::OK, "{body}");
        }
        let settled = async |c: &Core| {
            let waits = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'held'";
            open(c, "mine").len() == 3 && q_i64(c, waits, "mine").await == 0 && !c.state.feeds.is_busy("mine")
        };
        wait_until("both in force", || settled(&c)).await;
        if !save_first {
            let save = newest_run(&c, "mine").await;
            assert_eq!(save["resolution"]["by"], "replay", "{save}");
        }
        common::settled(&c).await;
        let status = get_json(&c, "/feeds/mine/status").await;
        assert_eq!(status["pending_update"], Value::Null, "{status}");
        let ran = runs(&c, "mine").await;
        c = start_again(c, None, None).await;
        common::settled(&c).await;
        assert!(settled(&c).await);
        assert_eq!(runs(&c, "mine").await, ran, "save first: {save_first}");
    }
}

/// A download that waited beside the reading of its feed is judged once the reading is approved. One that an
/// admin discarded meanwhile stays so.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_beside_a_held_reading_is_judged_after_it() {
    let (srv, body) = list_server().await;
    let mut c = core_with(Some(&srv), None).await;
    let list = format!("{}ad*.bigmir.net\n", names("n", 50));
    *body.lock().unwrap() = list.clone();
    for f in ["kept", "dropped"] {
        create_feed(&c, feed_def(f, "exact")).await;
        first_run(&c, f).await;
        let mut recs = testkit::records(&c.state, f);
        recs.retain(|r| r.raw != "ad*.bigmir.net");
        testkit::put(&c.state, f, None, recs).await.unwrap();
        outdate(&c, f, 21).await;
    }
    put_bundle(&c, "passes", "allow", &["kept", "dropped"]).await;
    c = start_again(c, Some(&srv), None).await;
    *body.lock().unwrap() = format!("{list}new.example\n");
    for (f, entries) in [("kept", 52), ("dropped", 51)] {
        let reading = replayed(&c, f).await;
        assert_eq!(reading["gate"], "parser_scope", "{reading}");
        check_now(&c, f).await;
        let held = || async {
            let run = newest_run(&c, f).await;
            run["kind"] == "download" && run["status"] == "held" && !c.state.feeds.is_busy(f)
        };
        wait_until("the download to wait", held).await;
        let download = newest_run(&c, f).await;
        assert_eq!(download["gate"], "parser_scope", "{download}");
        if f == "dropped" {
            let path = format!("/feeds/{f}/runs/{}/discard", download["id"]);
            let r = ui(&c, Method::POST, &path).send().await.unwrap();
            assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        }
        let (code, body) = parser_replay(&c, f, json!({"approve": reading["id"]})).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        wait_until("the approved reading, and what waited beside it", || async {
            open(&c, f).len() == entries && !c.state.feeds.is_busy(f)
        })
        .await;
        common::settled(&c).await;
        assert_eq!(open(&c, f).len(), entries, "{f}");
    }
}

/// An entry the file no longer has is corrected only by a line that is one rule. One that is two is
/// kept as it is and counted.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_whose_line_is_two_rules_now_is_kept_and_counted() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let mut def = aggregate("old");
    def["format"] = json!("adblock");
    *body.lock().unwrap() = "_728x60.\nplain.example\n".into();
    create_feed(&c, def).await;
    first_run(&c, "old").await;
    *body.lock().unwrap() = "plain.example\n".into();
    check_now(&c, "old").await;
    let recs = testkit::records(&c.state, "old")
        .into_iter()
        .filter(|r| r.rule_type == picket_rules::RuleType::Dns)
        .map(|mut r| {
            if r.raw == "_728x60." {
                loose(&mut r, "728x60");
            }
            r
        })
        .collect();
    testkit::put(&c.state, "old", None, recs).await.unwrap();
    outdate(&c, "old", 9).await;
    let before = open(&c, "old");

    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(replayed(&c, "old").await["status"], "accepted");
    let after = open(&c, "old");
    assert_eq!(after["pattern:728x60"], before["pattern:728x60"]);
    assert_eq!(unreprocessed(&c, "old").await, 1);
}

/// An entry outside the file is corrected by its own line when that line can tell, with its
/// dropped mark, and counted when it cannot. The same goes for a feed of imports alone.
#[tokio::test(flavor = "multi_thread")]
async fn entries_outside_the_file_are_checked_by_their_lines() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "*.exaapi.com\nplain.example\n".into();
    create_feed(&c, aggregate("old")).await;
    first_run(&c, "old").await;
    *body.lock().unwrap() = "plain.example\n".into();
    check_now(&c, "old").await;
    misread(&c, "old").await;
    outdate(&c, "old", 0).await;
    let before = open(&c, "old");
    let loose = &before["pattern:*.exaapi.com"];
    assert!(loose.dropped_at.is_some());

    // A feed whose source never answered has its imports only.
    let mut seeded = aggregate("seeded");
    seeded["provider_config"]["url"] = json!("https://nowhere.example/list.txt");
    seeded["modes"]["dns"]["expire_after"] = json!("1h");
    create_feed(&c, seeded).await;
    merge(&c, "seeded", "*.exaapi.com\n").await;
    merge(&c, "seeded", "*.exaapi.com\nlater.example\n").await;
    misread(&c, "seeded").await;
    outdate(&c, "seeded", 0).await;
    merge(&c, "seeded", "last.example\n").await;
    let uncertified =
        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND kind = 'import' AND parser_version IS NULL";
    assert_eq!(
        q_i64(&c, uncertified, "seeded").await,
        1,
        "an import does not certify what was there before it, for either version"
    );

    let c = start_again(c, Some(&srv), None).await;
    replayed(&c, "old").await;
    let after = open(&c, "old");
    assert!(!after.contains_key("pattern:*.exaapi.com"));
    assert_eq!(history(&after["name:com.exaapi"]), history(loose));
    assert_eq!(unreprocessed(&c, "old").await, 0);

    // The second import listed the loose pattern again, by a line that is not kept.
    let run = replayed(&c, "seeded").await;
    assert_eq!(
        (&run["status"], &run["observed_run"]),
        (&json!("accepted"), &Value::Null)
    );
    let keys: Vec<String> = open(&c, "seeded").into_keys().collect();
    assert_eq!(
        keys,
        ["name:example.last", "name:example.later", "pattern:*.exaapi.com"]
    );
    assert_eq!(unreprocessed(&c, "seeded").await, 1);
    let n = runs(&c, "seeded").await;
    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(
        runs(&c, "seeded").await,
        n,
        "what no line can tell is not asked again"
    );
    merge(&c, "seeded", "more.example\n").await;
    assert_eq!(
        unreprocessed(&c, "seeded").await,
        1,
        "an import checks nothing older"
    );
    // The count goes with its entry, whatever else the feed keeps.
    testkit::edit(&c.state, "seeded", |r| {
        if r.kind == picket_rules::Kind::Pattern {
            r.dropped = Some(picket_core::store::record::RunRef { id: 1, at: 1 });
        }
    })
    .await
    .unwrap();
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("the sweep", || async {
        open(&c, "seeded").len() == 3 && !c.state.feeds.is_busy("seeded")
    })
    .await;
    assert_eq!(unreprocessed(&c, "seeded").await, 0);
}

/// Reading every rule with other flags is 100 % of removals and additions: the change ratio does
/// not judge it, and a download it holds still waits, for its own admin.
#[tokio::test(flavor = "multi_thread")]
async fn a_flag_change_is_applied_beside_a_held_download() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("f", "subdomains")).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(held["status"], "held");
    testkit::edit(&c.state, "f", |r| r.flags = 1).await.unwrap();
    outdate(&c, "f", 0).await;

    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "f").await;
    assert_eq!(run["status"], "accepted", "{run}");
    assert_eq!(
        (&run["added"]["dns"], &run["removed"]["dns"]),
        (&json!(50), &json!(50))
    );
    assert!(
        open(&c, "f")
            .values()
            .all(|r| r.flags == 3 && r.key.starts_with("example.a"))
    );
    let waiting = get_json(&c, "/feeds/f/status").await["pending_update"].clone();
    assert_eq!(
        (&waiting["run"], &waiting["status"]),
        (&held["id"], &json!("held"))
    );
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("open"));
    let r = ui(&c, Method::POST, &format!("/feeds/f/runs/{}/accept", held["id"]))
        .json(&json!({"blob": held["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the held download", || async {
        open(&c, "f").values().all(|r| r.key.starts_with("example.b")) && !c.state.feeds.is_busy("f")
    })
    .await;
}

/// A replay that loses most of a type is rejected, once: not again at the next start, only after
/// the gate that rejected it changes. The accepted entries stay meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_replay_waits_for_a_relevant_change() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("f", "exact");
    def["update_gates"] = json!({"reject_drop_ratio": 0.5, "reject_drop_min_entries": 10});
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, def.clone()).await;
    first_run(&c, "f").await;
    // The file as a parser reads it that makes nothing of most of its lines.
    let short = store_blob(&c, "f", names("a", 5).as_bytes()).await;
    exec(
        &c,
        &format!("UPDATE feed_runs SET blob = '{short}' WHERE feed_id = 'f'"),
    )
    .await;
    outdate(&c, "f", 0).await;

    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "f").await;
    assert_eq!(
        (&run["status"], &run["gate"]),
        (&json!("rejected"), &json!("drop")),
        "{run}"
    );
    assert_eq!(open(&c, "f").len(), 50);
    let n = runs(&c, "f").await;
    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(runs(&c, "f").await, n, "a start does not repeat a known failure");
    assert_eq!(
        get_json(&c, "/feeds/f/status").await["pending_update"],
        Value::Null
    );

    def["update_gates"] = json!({"reject_drop_ratio": null});
    update_feed(&c, "f", def).await;
    wait_until("the replay under the new gates", || async {
        open(&c, "f").len() == 5 && !c.state.feeds.is_busy("f")
    })
    .await;
    assert_eq!(newest_run(&c, "f").await["kind"], "replay");
}

/// Without the accepted file nothing older stands in for it: the replay says so and waits until a
/// check brings the same content back.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_file_is_reported_until_a_check_restores_it() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "first.example\n".into();
    create_feed(&c, aggregate("f")).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = "*.exaapi.com\n".into();
    check_now(&c, "f").await;
    let blob = newest_run(&c, "f").await["blob"].as_str().unwrap().to_string();
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let before = open(&c, "f");
    let path = picket_core::blobs::path(&c.state.data_dir, &blob).unwrap();
    for p in [path.with_extension("gz"), path] {
        std::fs::remove_file(p).ok();
    }

    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "f").await;
    assert_eq!(
        (&run["status"], &run["gate"]),
        (&json!("rejected"), &json!("source_missing")),
        "{run}"
    );
    assert_eq!(open(&c, "f"), before);
    let n = runs(&c, "f").await;
    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(runs(&c, "f").await, n);

    // Without its last state the check downloads the file again and compares its bytes.
    exec(&c, "UPDATE feed_state SET last_json = NULL WHERE feed_id = 'f'").await;
    check_now(&c, "f").await;
    wait_until("the replay of the restored file", || async {
        open(&c, "f").contains_key("name:com.exaapi") && !c.state.feeds.is_busy("f")
    })
    .await;
}

/// Monday's loose pattern is what Tuesday's `.exaapi.com` is now too: one rule, listed on Tuesday,
/// and it counts as the file's for the entry gate. The next download is still judged against what
/// the provider served, not against what a replay counted with an import.
#[tokio::test(flavor = "multi_thread")]
async fn a_correction_that_meets_a_file_rule_is_one_rule() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let mut def = aggregate("f");
    *body.lock().unwrap() = "*.exaapi.com\n".into();
    create_feed(&c, def.clone()).await;
    first_run(&c, "f").await;
    misread(&c, "f").await;
    *body.lock().unwrap() = ".exaapi.com\n".into();
    check_now(&c, "f").await;
    let listing = newest_run(&c, "f").await["id"].as_u64().unwrap();
    merge(
        &c,
        "f",
        "i0.example\ni1.example\ni2.example\ni3.example\ni4.example\ni5.example\n",
    )
    .await;
    outdate(&c, "f", 0).await;
    let c = start_again(c, Some(&srv), None).await;
    let run = replayed(&c, "f").await;
    assert_eq!(run["status"], "accepted", "{run}");
    let rows = open(&c, "f");
    assert_eq!(rows.len(), 7, "{rows:?}");
    let one = &rows["name:com.exaapi"];
    assert_eq!((one.last_seen_run, &one.dropped_at), (listing, &None));

    def["update_gates"] = json!({"max_change_ratio": 1.0, "min_change_allowance": 1});
    update_feed(&c, "f", def).await;
    *body.lock().unwrap() = names("b", 4);
    check_now(&c, "f").await;
    assert_eq!(
        newest_run(&c, "f").await["status"],
        "held",
        "four changes to a listing of two"
    );
}

/// Feeds that have only imports keep what no file says again: a warninglist its type, a Suricata
/// feed its signatures.
#[tokio::test(flavor = "multi_thread")]
async fn a_replay_without_a_file_keeps_what_the_imports_said() {
    let c = core_with(None, None).await;
    let seeded = |id: &str, format: &str| {
        let mut def = aggregate(id);
        def["format"] = json!(format);
        def["provider_config"]["url"] = json!("https://nowhere.example/list.txt");
        def["modes"] = json!({"dns": {"mode": "aggregate"}, "ip": {"mode": "aggregate"}});
        def
    };
    create_feed(&c, seeded("misp", "misp-warninglist")).await;
    merge(&c, "misp", r#"{"name":"n","type":"string","list":["a.example"]}"#).await;
    assert_eq!(newest_run(&c, "misp").await["parse"]["misp_type"], "string");
    let mut ids = seeded("ids", "suricata");
    ids["modes"]["suricata"] = json!({"mode": "aggregate"});
    create_feed(&c, ids).await;
    let rule = r#"alert dns any any -> any any (msg:"x"; dns.query; content:"b.example"; nocase; endswith; sid:1; rev:1;)"#;
    merge(&c, "ids", rule).await;
    let sigs = "SELECT count(*) FROM feed_suricata_signatures WHERE feed_id = ?1";
    assert_eq!(q_i64(&c, sigs, "ids").await, 1);
    for f in ["misp", "ids"] {
        outdate(&c, f, 0).await;
    }
    let c = start_again(c, None, None).await;
    let misp = replayed(&c, "misp").await;
    assert_eq!(misp["status"], "accepted", "{misp}");
    assert_eq!(misp["parse"]["misp_type"], "string");
    let ids = replayed(&c, "ids").await;
    assert_eq!(ids["status"], "accepted", "{ids}");
    assert_eq!(q_i64(&c, sigs, "ids").await, 1);
}

/// A new download applied before any replay could be: it only drops the loose pattern, so it does
/// not certify the feed, and the replay that follows it corrects the pattern by its line.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_that_leaves_old_entries_is_replayed() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "*.exaapi.com\nfirst.example\n".into();
    create_feed(&c, aggregate("f")).await;
    first_run(&c, "f").await;
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    *body.lock().unwrap() = "second.example\n".into();
    check_now(&c, "f").await;
    let run = replayed(&c, "f").await;
    assert_eq!(run["status"], "accepted", "{run}");
    let kinds: Vec<String> = run_list(&c, "f").await.into_iter().map(|r| r.2).collect();
    assert_eq!(kinds, ["download", "download", "replay"]);
    let uncertified = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND parser_version IS NULL";
    assert_eq!(
        q_i64(&c, uncertified, "f").await,
        1,
        "neither version read all of it"
    );
    let rows = open(&c, "f");
    let keys: Vec<&str> = rows.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["name:com.exaapi", "name:example.first", "name:example.second"]
    );
    assert!(rows["name:com.exaapi"].dropped_at.is_some());
    assert_eq!(unreprocessed(&c, "f").await, 0);
    let n = runs(&c, "f").await;
    *body.lock().unwrap() = "third.example\n".into();
    check_now(&c, "f").await;
    assert_eq!(runs(&c, "f").await, n + 1, "a certified feed needs no replay");
}

/// Settings edited while the parser changed too: one run reads the file with both, whatever the
/// format edit does to the entries of an aggregating feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_edit_and_a_parser_change_are_one_run() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 20);
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    outdate(&c, "f", 0).await;
    let n = runs(&c, "f").await;
    update_feed(&c, "f", feed_def("f", "subdomains")).await;
    let run = replayed(&c, "f").await;
    assert_eq!(run["status"], "accepted", "{run}");
    assert!(open(&c, "f").values().all(|r| r.flags == 3));
    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(runs(&c, "f").await, n + 1);
}

/// A stop right before a replay's last transaction leaves nothing of it; the next start runs it.
/// An edit there makes it start over with the new settings.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_replay_starts_over() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "*.exaapi.com\n".into();
    create_feed(&c, aggregate("f")).await;
    first_run(&c, "f").await;
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let n = runs(&c, "f").await;
    let job = || {
        let guard = picket_core::feeds::JobGuard::new(c.state.clone(), "f");
        let work = picket_core::feeds::ingest::Work::Replay { approve: None };
        picket_core::feeds::ingest::IngestJob::new(c.state.clone(), "f", work, guard)
    };
    let mut stale = job();
    step_to_final(&mut stale).await;
    exec(
        &c,
        "UPDATE feed_state SET source_gen = source_gen + 1 WHERE feed_id = 'f'",
    )
    .await;
    assert_eq!(stale.step().await.unwrap(), Step::Done);
    assert_eq!(runs(&c, "f").await, n, "set up for another source");
    drop(stale);
    replayed(&c, "f").await;

    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let mut stopped = job();
    step_to_final(&mut stopped).await;
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let again = common::start_core_in(
        dir,
        c.init.clone(),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            ..Default::default()
        },
    )
    .await;
    drop(stopped);
    wait_until("the replay the stop interrupted", || async {
        runs(&again, "f").await == n + 2 && !again.state.feeds.is_busy("f")
    })
    .await;
    let run = newest_run(&again, "f").await;
    assert_eq!(
        (&run["kind"], &run["status"]),
        (&json!("replay"), &json!("accepted")),
        "{run}"
    );
    let keys: Vec<String> = open(&again, "f").into_keys().collect();
    assert_eq!(keys, ["name:com.exaapi"]);
}

/// On a manual clock: a replay moves no expiry clock, and a corrected dropped entry expires when
/// the superseded one would have.
#[tokio::test(flavor = "multi_thread")]
async fn a_replay_moves_no_expiry() {
    let hour = Duration::from_secs(3600);
    let time = picket_core::clock::ManualTime::starting_at(Timestamp::now());
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    create_feed(
        &c,
        json!({"id": "ex", "name": "EX", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate", "expire_after": "3h"}}}),
    )
    .await;
    save_and_run(&c, "ex", 1, "*.exaapi.com\nkept.example\n".into()).await;
    time.advance(hour);
    save_and_run(&c, "ex", 2, "kept.example\n".into()).await;
    misread(&c, "ex").await;
    outdate(&c, "ex", 0).await;
    time.advance(2 * hour);
    let c = start_again(c, None, Some(&time)).await;
    replayed(&c, "ex").await;
    assert!(open(&c, "ex")["name:com.exaapi"].dropped_at.is_some());
    let n = runs(&c, "ex").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("a sweep too early", || async { !c.state.feeds.is_busy("ex") }).await;
    assert_eq!(runs(&c, "ex").await, n, "dropped two hours ago");
    time.advance(hour + Duration::from_secs(60));
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("the sweep", || async {
        open(&c, "ex").len() == 1 && !c.state.feeds.is_busy("ex")
    })
    .await;
    assert!(open(&c, "ex").contains_key("name:example.kept"));
}

/// A store damaged before the replay is rebuilt first. The rebuild reads no listing with the new
/// parser and certifies nothing; the replay after it does.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuilt_store_is_replayed_after_it() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "jd", "name": "JD", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    save_and_run(&c, "jd", 1, format!("*.exaapi.com\n{}", names("a", 4000))).await;
    misread(&c, "jd").await;
    outdate(&c, "jd", 0).await;
    let path = testkit::view(&c.state, "jd").unwrap().segs[0]
        .path()
        .to_path_buf();
    common::feeds::damage_file(&path);

    let c = start_again(c, None, None).await;
    let run = replayed(&c, "jd").await;
    assert_eq!(run["status"], "accepted", "{run}");
    let kinds: Vec<String> = run_list(&c, "jd").await.into_iter().map(|r| r.2).collect();
    assert_eq!(kinds, ["save", "rebuild", "replay"]);
    let rebuild = get_json(&c, "/feeds/jd/runs?limit=2").await["items"][1].clone();
    assert_eq!(
        (&rebuild["added"]["dns"], &rebuild["removed"]["dns"]),
        (&json!(0), &json!(0)),
        "no file was read before the replay's gates: {rebuild}"
    );
    assert_eq!(
        q_i64(
            &c,
            "SELECT parser_version FROM feed_runs WHERE feed_id = ?1 AND kind = 'rebuild'",
            "jd"
        )
        .await,
        0
    );
    let rows = open(&c, "jd");
    assert_eq!(rows.len(), 4001);
    assert!(rows.contains_key("name:com.exaapi"));
}

/// Two feeds of a bundle are read again while the compiler changed too: the bundle builds once,
/// from both.
#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_builds_once_after_its_feeds_settle() {
    use common::bundles::{build_row, put_entity};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for f in ["one", "two"] {
        create_feed(
            &c,
            json!({"id": f, "name": f, "provider": "manual", "format": "plain"}),
        )
        .await;
        save_and_run(&c, f, 1, format!("*.exaapi.com\n{f}.example\n")).await;
    }
    put_entity(
        &c,
        "bundles",
        "b",
        json!({"id": "b", "name": "B", "feeds": [{"feed": "one"}, {"feed": "two"}]}),
    )
    .await;
    common::settled(&c).await;
    for f in ["one", "two"] {
        misread(&c, f).await;
        outdate(&c, f, 0).await;
    }
    exec(
        &c,
        "UPDATE bundle_builds SET definition_hash = 'another compiler' WHERE bundle_id = 'b'",
    )
    .await;
    let attempts = "SELECT attempt FROM bundle_builds WHERE bundle_id = ?1";
    let before = q_i64(&c, attempts, "b").await;

    let c = start_again(c, None, None).await;
    let (one, two) = (replayed(&c, "one").await, replayed(&c, "two").await);
    c.state.feeds.dirty().flush();
    common::settled(&c).await;
    assert_eq!(q_i64(&c, attempts, "b").await, before + 1);
    let (status, _, read) = build_row(&c, "b").await.unwrap();
    assert_eq!(status, "ok");
    assert_eq!(
        (Some(read["one"]), Some(read["two"])),
        (one["id"].as_i64(), two["id"].as_i64())
    );
}

pub(super) async fn put_bundle(c: &Core, id: &str, purpose: &str, feeds: &[&str]) {
    let members: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
    let body = json!({"id": id, "name": id, "purpose": purpose, "feeds": members});
    common::bundles::put_entity(c, "bundles", id, body).await;
}

pub(super) async fn parser_replay(c: &Core, feed: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, &format!("/feeds/{feed}/parser-replay"))
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap())
}

pub(super) async fn parser_status(c: &Core, feed: &str) -> Value {
    get_json(c, &format!("/feeds/{feed}/status")).await["parser"].clone()
}

/// A feed in an allow bundle whose file gives a rule more with the new parser keeps its entries
/// until an admin approves the change; a feed in a block bundle beside it is read again at once.
/// A start asks nothing twice, and an approval of a replay that no longer waits is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_replay_that_allows_more_waits_for_approval() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for f in ["allowed", "blocked"] {
        create_feed(
            &c,
            json!({"id": f, "name": f, "provider": "manual", "format": "plain"}),
        )
        .await;
        save_and_run(&c, f, 1, "once-ignored.example\nkept.example\n".into()).await;
    }
    put_bundle(&c, "passes", "allow", &["allowed"]).await;
    put_bundle(&c, "stops", "block", &["blocked"]).await;
    common::settled(&c).await;
    for f in ["allowed", "blocked"] {
        misread(&c, f).await;
        outdate(&c, f, 0).await;
    }
    let before = open(&c, "allowed");

    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "blocked").await["status"], "accepted");
    assert_eq!(parser_status(&c, "blocked").await, Value::Null);
    let held = replayed(&c, "allowed").await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    assert_eq!(
        (&held["added"]["dns"], &held["removed"]["dns"]),
        (&json!(1), &json!(0))
    );
    assert_eq!(open(&c, "allowed"), before);
    let status = parser_status(&c, "allowed").await;
    assert_eq!(
        (&status["state"], &status["replay"]["id"]),
        (&json!("held"), &held["id"])
    );
    let changes = &status["replay"]["parse"]["replay"];
    assert_eq!(changes["widened"], 1, "{changes}");
    assert_eq!(
        changes["scope"],
        json!({"allows": ["browser", "dns", "ip"], "blocks": [], "excludes": [], "bundles": ["passes"]})
    );
    assert_eq!(
        changes["widened_samples"],
        json!([{"rule_type": "dns", "line": "once-ignored.example", "value": "once-ignored.example", "matches": "name"}])
    );
    let of = |id: &'static str| get_json(&c, id);
    assert_eq!(
        of("/bundles/passes/status").await["earlier_parser_feeds"],
        json!(["allowed"])
    );
    assert_eq!(
        of("/bundles/stops/status").await["earlier_parser_feeds"],
        Value::Null
    );
    assert_eq!(
        alert_state(&c, "feed_parser_replay:allowed").await.as_deref(),
        Some("open")
    );
    assert_eq!(alert_state(&c, "feed_held:allowed").await, None);

    let n = runs(&c, "allowed").await;
    let c = start_again(c, None, None).await;
    assert_eq!(runs(&c, "allowed").await, n, "a start judges it no second time");
    let other = held["id"].as_i64().unwrap() - 1;
    let (code, body) = parser_replay(&c, "allowed", json!({"approve": other})).await;
    assert_eq!(
        (code, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("not_waiting")),
        "{body}"
    );
    let (code, body) = parser_replay(&c, "allowed", json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    wait_until("the approved replay", || async {
        open(&c, "allowed").len() == 2 && !c.state.feeds.is_busy("allowed")
    })
    .await;
    let run = newest_run(&c, "allowed").await;
    assert_eq!(
        (&run["kind"], &run["status"]),
        (&json!("replay"), &json!("accepted")),
        "{run}"
    );
    assert_eq!(parser_status(&c, "allowed").await, Value::Null);
    assert_eq!(
        alert_state(&c, "feed_parser_replay:allowed").await.as_deref(),
        Some("resolved")
    );
    let was = get_json(&c, "/feeds/allowed/runs?limit=2").await["items"][1].clone();
    assert_eq!(
        (&was["id"], &was["resolution"]["how"]),
        (&held["id"], &json!("accepted")),
        "{was}"
    );
    for again in [json!({"approve": held["id"]}), json!({})] {
        let (code, _) = parser_replay(&c, "allowed", again).await;
        assert_eq!(code, StatusCode::CONFLICT, "nothing waits any more");
    }
}

/// An edit of how a feed is read is one more change of what its bundles let through: in an allow
/// bundle or a lookup exclusion the wider rules wait for approval while the entries stay, and a
/// narrower reading or a feed that only blocks is read at once. A download made meanwhile waits too.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_edit_that_allows_more_waits_for_approval() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let def = |id: &str, domains_as: &str| {
        let mut f = feed_def(id, domains_as);
        f["update_gates"] =
            json!({"max_change_ratio": 1.0, "min_change_allowance": 1000, "confirm_after": "1s"});
        f
    };
    *body.lock().unwrap() = "one.example.com\ntwo.example.com\ngithub.io\n".into();
    for f in ["allowed", "blocked"] {
        create_feed(&c, def(f, "exact")).await;
        first_run(&c, f).await;
    }
    put_bundle(&c, "passes", "allow", &["allowed"]).await;
    put_bundle(&c, "stops", "block", &["blocked"]).await;
    common::settled(&c).await;
    let before = open(&c, "allowed");

    for f in ["allowed", "blocked"] {
        update_feed(&c, f, def(f, "subdomains")).await;
    }
    wait_until("the feed that only blocks", || async {
        open(&c, "blocked")["name:com.example.one"].flags == 3 && !c.state.feeds.is_busy("blocked")
    })
    .await;
    assert_eq!(newest_run(&c, "blocked").await["kind"], "reingest");
    let held = replayed(&c, "allowed").await;
    assert_eq!(
        (&held["status"], &held["gate"]),
        (&json!("held"), &json!("parser_scope")),
        "{held}"
    );
    assert!(held["error"].as_str().unwrap().contains("settings"), "{held}");
    assert_eq!(open(&c, "allowed"), before);
    let status = parser_status(&c, "allowed").await;
    assert_eq!(
        (&status["state"], &status["settings"]),
        (&json!("held"), &json!(true))
    );
    let changes = &status["replay"]["parse"]["replay"];
    assert_eq!(
        (&changes["widened"], &changes["scope"]["bundles"]),
        (&json!(2), &json!(["passes"]))
    );
    assert_eq!(changes["widened_samples"][0]["matches"], "name_and_subdomains");

    // Neither a start nor a download gets past it.
    let c = start_again(c, Some(&srv), None).await;
    let n = runs(&c, "allowed").await;
    *body.lock().unwrap() = "one.example.com\ntwo.example.com\nthree.example.com\n".into();
    check_now(&c, "allowed").await;
    let download = newest_run(&c, "allowed").await;
    assert_eq!(
        (&download["kind"], &download["status"], &download["gate"]),
        (&json!("download"), &json!("held"), &json!("parser_scope")),
        "{download}"
    );
    assert_eq!(runs(&c, "allowed").await, n + 1);
    age_hold(&c, "allowed").await;
    check_now(&c, "allowed").await;
    assert_eq!(newest_run(&c, "allowed").await["id"], download["id"]);
    assert_eq!(open(&c, "allowed"), before);

    let (code, answer) = parser_replay(&c, "allowed", json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{answer}");
    // The download that waited beside it follows by itself.
    wait_until("the approved edit, and the download", || async {
        let now = open(&c, "allowed");
        now.contains_key("name:com.example.three") && !c.state.feeds.is_busy("allowed")
    })
    .await;
    let now = open(&c, "allowed");
    assert!(now.len() == 3 && now.values().all(|r| r.flags == 3), "{now:?}");
    // The provider's activity has it when it was applied, not when the file came.
    exec(
        &c,
        "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z' WHERE feed_id = 'allowed'",
    )
    .await;
    let provider = get_json(&c, "/feeds/allowed").await["provider"].clone();
    let now = jiff::Timestamp::now();
    let at = |t| picket_api::time::format_secs(&t).replace(':', "%3A");
    let (from, to) = (
        now - jiff::SignedDuration::from_hours(1),
        now + jiff::SignedDuration::from_secs(5),
    );
    let path = format!(
        "/feed-providers/{}/activity?from={}&to={}",
        provider.as_str().unwrap(),
        at(from),
        at(to)
    );
    let activity = get_json(&c, &path).await;
    let applied = activity["updates"].as_array().unwrap().iter();
    assert_eq!(applied.map(|b| b["accepted"].as_u64().unwrap()).sum::<u64>(), 1);
    assert_eq!(parser_status(&c, "allowed").await, Value::Null);
    assert_eq!(
        alert_state(&c, "feed_parser_replay:allowed").await.as_deref(),
        Some("resolved")
    );

    update_feed(&c, "allowed", def("allowed", "exact")).await;
    wait_until("the narrower reading", || async {
        open(&c, "allowed").values().all(|r| r.flags == 1) && !c.state.feeds.is_busy("allowed")
    })
    .await;
}

/// A re-read for a settings edit that starts and then fails is stored and tried again: after a
/// minute, then with longer waits. However often it fails it is one run and one alert, which end when
/// the edit is applied or taken back.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_settings_edit_is_tried_again() {
    let (srv, body) = list_server().await;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    let def = |id: &str, domains_as: &str| {
        let mut f = aggregate(id);
        f["format_options"] = json!({"domains_as": domains_as});
        f
    };
    // Core's database refuses to store the run that is applied.
    let fails = async |why: &str| {
        exec(
            &c,
            &format!(
                "DROP TRIGGER IF EXISTS refuse_run;
                 CREATE TRIGGER refuse_run BEFORE INSERT ON feed_runs
                 WHEN NEW.kind = 'reingest' AND NEW.status = 'accepted'
                 BEGIN SELECT RAISE(ABORT, '{why}'); END;"
            ),
        )
        .await;
    };
    let failed = async |f: &str, why: &str| {
        wait_until("the failed run", || async {
            let run = newest_run(&c, f).await;
            run["error"].as_str().is_some_and(|e| e.contains(why)) && !c.state.feeds.is_busy(f)
        })
        .await;
        newest_run(&c, f).await
    };
    let alert = |f: &str| format!("feed_parser_replay:{f}");
    let raised = async |f: &str| c.state.alerts.get_by_key(&alert(f)).await.unwrap().unwrap().count;
    *body.lock().unwrap() = "one.example.com\n".into();
    for f in ["applied", "back"] {
        create_feed(&c, def(f, "exact")).await;
        first_run(&c, f).await;
    }
    let before = open(&c, "applied");
    fails("first failure").await;
    for f in ["applied", "back"] {
        update_feed(&c, f, def(f, "subdomains")).await;
        let run = failed(f, "first failure").await;
        assert_eq!(
            (&run["kind"], &run["status"], &run["gate"], &run["gate_kind"]),
            (
                &json!("reingest"),
                &json!("rejected"),
                &json!("replay_failed"),
                &json!("outcome")
            ),
            "{run}"
        );
        assert_eq!(alert_state(&c, &alert(f)).await.as_deref(), Some("open"));
        let status = parser_status(&c, f).await;
        assert_eq!(
            (&status["state"], &status["settings"], &status["replay"]["id"]),
            (&json!("rejected"), &json!(true), &run["id"])
        );
    }
    assert_eq!(open(&c, "applied"), before);

    let taken_back = async || {
        update_feed(&c, "back", def("back", "exact")).await;
        wait_until("the alert of the edit taken back", || async {
            alert_state(&c, &alert("back")).await.as_deref() == Some("resolved")
        })
        .await;
    };
    taken_back().await;
    // The same edit made again is another one, with its own run and alert.
    let earlier = newest_run(&c, "back").await["id"].clone();
    fails("failure of the new edit").await;
    update_feed(&c, "back", def("back", "subdomains")).await;
    assert_ne!(failed("back", "failure of the new edit").await["id"], earlier);
    assert_eq!(alert_state(&c, &alert("back")).await.as_deref(), Some("open"));
    taken_back().await;

    let first = newest_run(&c, "applied").await["id"].clone();
    for (wait, why) in [(60, "second failure"), (120, "third failure")] {
        fails(why).await;
        time.advance(std::time::Duration::from_secs(wait));
        assert_eq!(failed("applied", why).await["id"], first);
        assert_eq!(raised("applied").await, 1);
    }
    exec(&c, "DROP TRIGGER refuse_run").await;
    time.advance(std::time::Duration::from_secs(240));
    wait_until("the edit", || async {
        open(&c, "applied")["name:com.example.one"].flags == 3 && !c.state.feeds.is_busy("applied")
    })
    .await;
    assert_eq!(
        alert_state(&c, &alert("applied")).await.as_deref(),
        Some("resolved")
    );
    merge(&c, "applied", "imported.example.com\n").await;
    assert_eq!(
        (
            runs(&c, "back").await,
            open(&c, "back")["name:com.example.one"].flags
        ),
        (3, 1)
    );
}

/// Once no bundle needs a settings edit approved, its held replay is over, also when the run that
/// then reads the file fails: a held one would start that run again with every configuration change.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_settings_edit_ends_the_wait_for_approval() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "one.example.com\n".into();
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    common::settled(&c).await;
    update_feed(&c, "f", feed_def("f", "subdomains")).await;
    assert_eq!(replayed(&c, "f").await["status"], "held");
    exec(
        &c,
        "CREATE TRIGGER refuse_run BEFORE INSERT ON feed_runs
         WHEN NEW.kind = 'reingest' AND NEW.status = 'accepted'
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )
    .await;
    put_bundle(&c, "passes", "allow", &[]).await;
    wait_until("the failed run", || async {
        newest_run(&c, "f").await["gate"] == "replay_failed" && !c.state.feeds.is_busy("f")
    })
    .await;
    let held = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'held'";
    assert_eq!(q_i64(&c, held, "f").await, 0);
}

/// A stored file that cannot be read fails every time, so an edit that needs it is rejected, as a
/// parser replay is. Its alert ends when the edit is taken back.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_edit_whose_file_cannot_be_read_is_rejected() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "one.example.com\n".into();
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    let blob = newest_run(&c, "f").await["blob"].as_str().unwrap().to_string();
    let gz = picket_core::blobs::path(&c.state.data_dir, &blob)
        .unwrap()
        .with_extension("gz");
    assert!(gz.exists());
    std::fs::write(&gz, b"not gzip").unwrap();
    update_feed(&c, "f", feed_def("f", "subdomains")).await;
    wait_until("the rejected edit", || async {
        runs(&c, "f").await == 2 && !c.state.feeds.is_busy("f")
    })
    .await;
    let run = newest_run(&c, "f").await;
    assert_eq!(
        (&run["kind"], &run["status"], &run["gate"]),
        (
            &json!("reingest"),
            &json!("rejected"),
            &json!("source_unreadable")
        ),
        "{run}"
    );
    assert_eq!(open(&c, "f")["name:com.example.one"].flags, 1);
    let alert = "feed_parser_replay:f";
    assert_eq!(alert_state(&c, alert).await.as_deref(), Some("open"));
    assert_eq!(alert_state(&c, "feed_held:f").await, None);
    update_feed(&c, "f", feed_def("f", "exact")).await;
    wait_until("the alert to end", || async {
        alert_state(&c, alert).await.as_deref() == Some("resolved")
    })
    .await;
}

/// While an edit of how a feed is read waits, an import is refused and told why: the edit's own run,
/// or taking the edit back, would close what it added. Taking the edit back loses nothing, and after
/// each way the wait can end an import is taken and stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_is_refused_while_a_settings_edit_waits() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let def = |id: &str, domains_as: &str| {
        let mut f = aggregate(id);
        f["format_options"] = json!({"domains_as": domains_as});
        f
    };
    let feeds = ["back", "approved", "accepted"];
    let names = |f: &str| open(&c, f).into_keys().collect::<Vec<_>>();
    *body.lock().unwrap() = "old.example.com\none.example.com\n".into();
    for f in feeds {
        create_feed(&c, def(f, "exact")).await;
        first_run(&c, f).await;
    }
    *body.lock().unwrap() = "one.example.com\n".into();
    for f in feeds {
        check_now(&c, f).await;
    }
    put_bundle(&c, "passes", "allow", &feeds).await;
    common::settled(&c).await;
    for f in feeds {
        update_feed(&c, f, def(f, "subdomains")).await;
        assert_eq!(replayed(&c, f).await["status"], "held");
        let (before, n) = (open(&c, f), runs(&c, f).await);
        let r = ui(&c, Method::POST, &format!("/feeds/{f}/import?mode=merge"))
            .header("content-type", "text/plain")
            .body("imported.example.com\n")
            .send()
            .await
            .unwrap();
        let (st, v) = (r.status(), r.json::<Value>().await.unwrap());
        assert_eq!(
            (st, &v["error"]["code"]),
            (StatusCode::CONFLICT, &json!("edit_waits")),
            "{v}"
        );
        let why = v["error"]["message"].as_str().unwrap();
        assert!(
            why.contains("approve the change") && why.contains("take it back"),
            "{why}"
        );
        assert_eq!((open(&c, f), runs(&c, f).await), (before, n));
    }

    update_feed(&c, "back", def("back", "exact")).await;
    let run = parser_status(&c, "approved").await["replay"]["id"].clone();
    let (code, answer) = parser_replay(&c, "approved", json!({"approve": run})).await;
    assert_eq!(code, StatusCode::OK, "{answer}");
    *body.lock().unwrap() = "one.example.com\nnext.example.com\n".into();
    check_now(&c, "accepted").await;
    let download = newest_run(&c, "accepted").await;
    assert_eq!(
        (&download["kind"], &download["status"]),
        (&json!("download"), &json!("held"))
    );
    let path = format!("/feeds/accepted/runs/{}/accept", download["id"]);
    let r = ui(&c, Method::POST, &path)
        .json(&json!({"blob": download["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    for (f, kept) in [
        ("back", &["name:com.example.old", "name:com.example.one"][..]),
        ("approved", &["name:com.example.one"]),
        ("accepted", &["name:com.example.next", "name:com.example.one"]),
    ] {
        wait_until("the wait to end", || async {
            parser_status(&c, f).await.is_null() && !c.state.feeds.is_busy(f)
        })
        .await;
        assert_eq!(names(f), kept, "{f}");
        merge(&c, f, "imported.example.com\n").await;
        check_now(&c, f).await;
        assert!(names(f).contains(&"name:com.example.imported".to_string()), "{f}");
    }
    assert!(names("back").contains(&"name:com.example.old".to_string()));
}

/// A feed of imports alone keeps them as they were read, whatever its settings say since: what
/// they cover is what an allow bundle would get.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_is_asked_about_as_its_entries_were_read() {
    let c = core_with(None, None).await;
    let def = |domains_as: &str| {
        let mut f = aggregate("seeded");
        f["format_options"] = json!({"domains_as": domains_as, "bare_ips": "keep"});
        f
    };
    create_feed(&c, def("subdomains")).await;
    merge(&c, "seeded", "one.example.com\n").await;
    update_feed(&c, "seeded", def("exact")).await;
    assert_eq!(open(&c, "seeded")["name:com.example.one"].flags, 3);
    let body = json!({"id": "passes", "name": "passes", "purpose": "allow", "feeds": [{"feed": "seeded"}]});
    // The second import is read exactly; the first one's entry stays as it was.
    for sample in ["one.example.com", "two.example.com"] {
        let r = ui(&c, Method::POST, "/bundles").json(&body).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["error"]["code"], "subdomains_review", "{v}");
        assert_eq!(
            v["error"]["details"]["feeds"][0]["names"]["samples"],
            json!([sample])
        );
        merge(&c, "seeded", "two.example.com\n").await;
    }
    assert_eq!(open(&c, "seeded")["name:com.example.one"].flags, 3);
    assert_eq!(open(&c, "seeded")["name:com.example.two"].flags, 1);

    // It has no file that an edit could read again and show, so the edit itself is asked about.
    let own = |domains_as: &str| {
        let mut f = aggregate("own");
        f["format_options"] = json!({"domains_as": domains_as, "bare_ips": "keep"});
        f
    };
    create_feed(&c, own("exact")).await;
    merge(&c, "own", "one.example.com\n").await;
    put_bundle(&c, "passes", "allow", &["own"]).await;
    let mut edit = get_json(&c, "/feeds/own").await;
    edit["format_options"]["domains_as"] = json!("subdomains");
    let r = ui(&c, Method::PUT, "/feeds/own")
        .json(&edit)
        .send()
        .await
        .unwrap();
    let (st, v) = (r.status(), r.json::<Value>().await.unwrap());
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("subdomains_review")),
        "{v}"
    );
}

/// An edit that no bundle needs a review of is no replay, but the feed says so too when the file
/// can't be read with it, until it is tried again with success or taken back.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_settings_edit_shows_where_no_approval_applies() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "||one.example^\n".into();
    let def = |format: &str, errors: f64| {
        let mut f = aggregate("f");
        f["format"] = json!(format);
        f["update_gates"] = json!({"max_parse_error_ratio": errors, "min_entries": 0});
        f
    };
    create_feed(&c, def("adblock", 0.0)).await;
    first_run(&c, "f").await;
    assert_eq!(parser_status(&c, "f").await, Value::Null);
    let failed = async |n: i64, kind: &str| {
        wait_until("the failed run", || async {
            runs(&c, "f").await == n && !c.state.feeds.is_busy("f")
        })
        .await;
        let status = parser_status(&c, "f").await;
        assert_eq!(
            (&status["state"], &status["settings"]),
            (&json!("rejected"), &json!(true)),
            "{status}"
        );
        let run = newest_run(&c, "f").await;
        assert_eq!(status["replay"]["id"], run["id"], "{status}");
        assert_eq!(
            (&run["kind"], &run["gate"]),
            (&json!(kind), &json!("parse_errors"))
        );
    };
    let again = async || {
        let (code, answer) = parser_replay(&c, "f", json!({})).await;
        assert_eq!(code, StatusCode::OK, "{answer}");
    };
    update_feed(&c, "f", def("plain", 0.0)).await;
    failed(2, "reingest").await;
    // The bundles decide which run tries it again, not whether it shows.
    put_bundle(&c, "passes", "allow", &["f"]).await;
    failed(2, "reingest").await;
    again().await;
    failed(3, "replay").await;
    put_bundle(&c, "passes", "allow", &[]).await;
    failed(3, "replay").await;
    // It is never "current" on the way: the answer says that it is being read again.
    let (code, answer) = parser_replay(&c, "f", json!({})).await;
    assert_eq!(
        (code, &answer["settings"]),
        (StatusCode::OK, &json!(true)),
        "{answer}"
    );
    failed(4, "reingest").await;

    update_feed(&c, "f", def("adblock", 0.0)).await;
    // The save answers before the feeds have taken the edit over.
    wait_until("the failure to end", || async {
        parser_status(&c, "f").await.is_null()
    })
    .await;
    let (code, answer) = parser_replay(&c, "f", json!({})).await;
    assert_eq!(code, StatusCode::CONFLICT, "nothing failed any more: {answer}");
}

/// While an edit that drops a rule type has failed, the feed still has the entries its file left, so
/// what uses them still counts, also after an import that was read with the new settings.
#[tokio::test(flavor = "multi_thread")]
async fn a_type_whose_removal_failed_still_counts_as_used() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "one.example.com\n".into();
    create_feed(&c, aggregate("f")).await;
    first_run(&c, "f").await;
    let blocks = json!({"id": "names", "name": "names", "purpose": "block",
        "feeds": [{"feed": "f", "rule_types": ["dns"]}]});
    common::bundles::put_entity(&c, "bundles", "names", blocks).await;
    let kids = json!({"id": "kids", "name": "Kids", "block": ["names"]});
    common::bundles::put_entity(&c, "profiles", "kids", kids).await;
    common::settled(&c).await;

    let blob = newest_run(&c, "f").await["blob"].as_str().unwrap().to_string();
    let path = picket_core::blobs::path(&c.state.data_dir, &blob).unwrap();
    std::fs::remove_file(path.with_extension("gz")).unwrap();
    let mut dropped = aggregate("f");
    dropped["modes"]["dns"] = json!({"mode": "drop"});
    update_feed(&c, "f", dropped).await;
    wait_until("the failed edit", || async {
        newest_run(&c, "f").await["gate"] == "source_missing" && !c.state.feeds.is_busy("f")
    })
    .await;
    let uses = json!([{"profile": "kids", "bundles": ["names"]}]);
    assert_eq!(get_json(&c, "/feeds/f/uses").await["blocks"], uses);
    merge(&c, "f", "192.0.2.7\n").await;
    assert_eq!(newest_run(&c, "f").await["kind"], "import");
    assert!(open(&c, "f").contains_key("name:com.example.one"));
    assert_eq!(get_json(&c, "/feeds/f/uses").await["blocks"], uses);
}

/// Every option that lets a list's lines match more waits for approval where that lets more
/// through, in an allow bundle and in a lookup exclusion, and so do the globs a wider reading widens.
/// Addresses are not looked up, so keeping them changes no exclusion.
#[tokio::test(flavor = "multi_thread")]
async fn every_option_that_widens_a_read_waits_in_both_roles() {
    // Few enough errors for the first file to be accepted.
    let strict = format!("ab--cd.example.com\n{}", names("kept", 500));
    let cases = [
        (
            "all",
            "adblock",
            "||all.example^$all\n||kept.example^\n",
            json!({"all_as_dns": false}),
            json!({"all_as_dns": true}),
        ),
        (
            "important",
            "adblock",
            "||all.example^$important,all\n||kept.example^\n",
            json!({}),
            json!({"important_all_as_dns": true}),
        ),
        (
            "puny",
            "adblock",
            "||xn--2022kirazhesapavantajlari-1p5o.ml^\n||kept.example^\n",
            json!({}),
            json!({"literal_punycode": true}),
        ),
        (
            "strict",
            "plain",
            strict.as_str(),
            json!({"strict_hostnames": true}),
            json!({"strict_hostnames": false}),
        ),
        (
            "ips",
            "plain",
            "192.0.2.7\nkept.example\n",
            json!({"bare_ips": "ignore"}),
            json!({"bare_ips": "keep"}),
        ),
        (
            "glob",
            "plain",
            "ad*.bigmir.net\n",
            json!({"domains_as": "exact"}),
            json!({"domains_as": "subdomains"}),
        ),
        (
            "below",
            "plain",
            "*.exaapi.com\n",
            json!({"domains_as": "exact"}),
            json!({"domains_as": "subdomains"}),
        ),
    ];
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let def = |id: &str, format: &str, options: &Value| json!({"id": id, "name": id, "provider": "manual", "format": format, "format_options": options});
    let id = |case: &str, role: &str| format!("{case}-{role}");
    for role in ["allow", "skip"] {
        for (case, format, text, before, _) in &cases {
            let f = id(case, role);
            create_feed(&c, def(&f, format, before)).await;
            save_and_run(&c, &f, 1, (*text).into()).await;
            assert_eq!(newest_run(&c, &f).await["status"], "accepted", "{f}");
        }
        let feeds: Vec<String> = cases.iter().map(|k| id(k.0, role)).collect();
        let feeds: Vec<&str> = feeds.iter().map(String::as_str).collect();
        let purpose = if role == "allow" { "allow" } else { "block" };
        put_bundle(&c, role, purpose, &feeds).await;
    }
    let lookup = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "scope": {"exclude_bundles": ["skip"]}});
    common::bundles::put_entity(&c, "lookup-providers", "lp", lookup).await;
    common::settled(&c).await;
    for role in ["allow", "skip"] {
        for (case, format, _, _, after) in &cases {
            let f = id(case, role);
            let entries = open(&c, &f);
            update_feed(&c, &f, def(&f, format, after)).await;
            if (*case, role) == ("ips", "skip") {
                wait_until("the kept address", || async {
                    open(&c, &f).len() > entries.len()
                })
                .await;
                continue;
            }
            wait_until("its run", || async {
                runs(&c, &f).await > 1 && !c.state.feeds.is_busy(&f)
            })
            .await;
            let held = newest_run(&c, &f).await;
            assert_eq!(
                (
                    &held["status"],
                    &held["gate"],
                    &held["parse"]["replay"]["widened"]
                ),
                (&json!("held"), &json!("parser_scope"), &json!(1)),
                "{f} {held}"
            );
            assert_eq!(open(&c, &f), entries, "{f}");
        }
    }
}

/// Address rules that match names as well (`||192.0.2.1` also `192.0.2.1.example.org`) count in a
/// lookup exclusion like names: keeping them waits for approval. A plain address matches no name.
#[tokio::test(flavor = "multi_thread")]
async fn address_rules_that_match_names_wait_in_a_lookup_exclusion() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let def = |ip: &str| {
        let mut f = aggregate("f");
        f["format"] = json!("adblock");
        f["modes"]["ip"] = json!({"mode": ip});
        f
    };
    *body.lock().unwrap() = "||192.0.2.1\n||192.0.2.2^\n192.0.2.3\n||kept.example^\n".into();
    create_feed(&c, def("drop")).await;
    first_run(&c, "f").await;
    put_bundle(&c, "skip", "block", &["f"]).await;
    let lookup = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "scope": {"exclude_bundles": ["skip"]}});
    common::bundles::put_entity(&c, "lookup-providers", "lp", lookup).await;
    common::settled(&c).await;
    let before = open(&c, "f");
    update_feed(&c, "f", def("replace")).await;
    let held = replayed(&c, "f").await;
    let changes = &held["parse"]["replay"];
    assert_eq!(
        (&held["status"], &held["gate"], &changes["widened"]),
        (&json!("held"), &json!("parser_scope"), &json!(2)),
        "{held}"
    );
    assert_eq!(changes["scope"]["excludes"], json!(["dns", "ip"]));
    assert_eq!(open(&c, "f"), before);
    let (code, answer) = parser_replay(&c, "f", json!({"approve": held["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{answer}");
    wait_until("the approved edit", || async {
        open(&c, "f").len() == before.len() + 3 && !c.state.feeds.is_busy("f")
    })
    .await;
}

/// A feed whose `$all` rules block in DNS too is asked about where it joins what lets through,
/// whether the option or the attachment comes last; without the option nothing is asked.
#[tokio::test(flavor = "multi_thread")]
async fn all_rules_in_dns_join_what_lets_through_only_when_accepted() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let def = |id: &str, on: bool| json!({"id": id, "name": id, "provider": "manual", "format": "adblock", "format_options": {"all_as_dns": on}});
    for (f, on) in [("on", true), ("off", false), ("unread", false)] {
        create_feed(&c, def(f, on)).await;
        if f != "unread" {
            let text = "||all.example^$all\n||own.example^\n@@||cdn.example^$important,all\n";
            save_and_run(&c, f, 1, text.into()).await;
        }
    }
    let put = async |path: &str, body: &Value| {
        let mut body = body.clone();
        // A manual feed's own provider, which only its creation names.
        body.as_object_mut().unwrap().remove("provider");
        let r = ui(&c, Method::PUT, path).json(&body).send().await.unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let bundle = |id: &str, purpose: &str, feeds: &[&str]| {
        let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
        json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds})
    };
    let lookup = |excluded: &[&str]| {
        json!({"id": "lp", "name": "lp", "module": "http_json",
            "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "scope": {"exclude_bundles": excluded}})
    };
    put_bundle(&c, "passes", "allow", &["off", "unread"]).await;
    put_bundle(&c, "skips", "block", &[]).await;
    put_bundle(&c, "later", "block", &["on"]).await;
    common::bundles::put_entity(&c, "lookup-providers", "lp", lookup(&["skips"])).await;

    let asked = [
        (
            "/bundles/passes",
            bundle("passes", "allow", &["off", "unread", "on"]),
        ),
        ("/bundles/skips", bundle("skips", "block", &["on"])),
        ("/lookup-providers/lp", lookup(&["skips", "later"])),
    ];
    let mut accepts = Vec::new();
    for (path, body) in &asked {
        let (st, v) = put(path, body).await;
        accepts.push(common::accept_of(&v));
        assert_eq!(
            (st, &v["error"]["code"]),
            (StatusCode::CONFLICT, &json!("subdomains_review")),
            "{v}"
        );
        let feed = &v["error"]["details"]["feeds"][0];
        assert_eq!(
            (&feed["feed"], &feed["options"]),
            (&json!("on"), &json!(["all_as_dns"])),
            "{v}"
        );
        assert_eq!(
            (&feed["names"], &feed["all_rules"]["samples"]),
            (&Value::Null, &json!(["all.example"])),
            "{v}"
        );
        let all = &feed["all_rules"];
        assert_eq!(
            (&all["important_exceptions"], &all["important_exception_samples"]),
            (&json!(1), &json!(["cdn.example"])),
            "{v}"
        );
    }
    for ((path, body), accept) in asked.iter().zip(&accepts) {
        let (st, v) = put(&format!("{path}?accept_subdomains={accept}"), body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
    }
    // The option last: one with entries waits as a run (`every_option_that_widens_…`), one without
    // is asked about at the save.
    let (st, v) = put("/feeds/unread", &def("unread", true)).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("subdomains_review")),
        "{v}"
    );
    let accept = common::accept_of(&v);
    let (st, v) = put(
        &format!("/feeds/unread?accept_subdomains={accept}"),
        &def("unread", true),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    update_feed(&c, "off", def("off", true)).await;
    assert_eq!(replayed(&c, "off").await["status"], "held");
}

/// A feed added again with a deleted feed's id is judged by itself, not by that feed's entries.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_added_again_is_not_asked_about_for_the_deleted_one() {
    let (srv, _body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("again", "subdomains")).await;
    first_run(&c, "again").await;
    put_bundle(&c, "passes", "allow", &[]).await;
    let feed = get_json(&c, "/feeds/again").await;
    let swap = json!({"remove": ["again"], "add": [{"file": feed["file"], "format": "plain", "bundles": ["passes"],
                      "feed": {"format_options": {"domains_as": "exact"}}}]});
    let path = format!(
        "/feed-providers/{}/files/apply",
        feed["provider"].as_str().unwrap()
    );
    let r = ui(&c, Method::POST, &path).json(&swap).send().await.unwrap();
    let (st, v) = (r.status(), r.json::<Value>().await.unwrap());
    assert_eq!((st, &v["added"]), (StatusCode::OK, &json!(["again"])), "{v}");
}

/// A held download waits for an admin only while the edit that held it still stands: taken back,
/// the download is judged again as any other.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_download_is_judged_again_once_the_edit_is_taken_back() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "one.example.com\n".into();
    create_feed(&c, feed_def("allowed", "exact")).await;
    first_run(&c, "allowed").await;
    put_bundle(&c, "passes", "allow", &["allowed"]).await;
    common::settled(&c).await;
    update_feed(&c, "allowed", feed_def("allowed", "subdomains")).await;
    assert_eq!(replayed(&c, "allowed").await["status"], "held");
    *body.lock().unwrap() = "one.example.com\ntwo.example.com\n".into();
    check_now(&c, "allowed").await;
    let next = async || get_json(&c, "/feeds/allowed/status").await["pending_update"]["next"]["kind"].clone();
    assert_eq!(next().await, "none");
    update_feed(&c, "allowed", feed_def("allowed", "exact")).await;
    wait_until("the held download", || async { open(&c, "allowed").len() == 2 }).await;
    assert!(open(&c, "allowed").values().all(|r| r.flags == 1));
    assert_eq!(next().await, Value::Null);
}

/// What an edit waits for ends with the bundle that needed it, and with the edit taken back.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_settings_edit_ends_with_its_reason() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let def = |id: &str, domains_as: &str| {
        json!({"id": id, "name": id, "provider": "manual", "format": "plain",
               "format_options": {"domains_as": domains_as}})
    };
    for f in ["leaves", "returns"] {
        create_feed(&c, def(f, "exact")).await;
        save_and_run(&c, f, 1, "one.example.com\n".into()).await;
    }
    put_bundle(&c, "passes", "allow", &["leaves", "returns"]).await;
    common::settled(&c).await;
    for f in ["leaves", "returns"] {
        update_feed(&c, f, def(f, "subdomains")).await;
        assert_eq!(replayed(&c, f).await["status"], "held");
    }
    update_feed(&c, "returns", def("returns", "exact")).await;
    put_bundle(&c, "passes", "allow", &["returns"]).await;
    wait_until("the edit without the bundle", || async {
        open(&c, "leaves")["name:com.example.one"].flags == 3 && !c.state.feeds.is_busy("leaves")
    })
    .await;
    for f in ["leaves", "returns"] {
        wait_until("nothing waits", || async {
            alert_state(&c, &format!("feed_parser_replay:{f}"))
                .await
                .as_deref()
                == Some("resolved")
                && parser_status(&c, f).await.is_null()
        })
        .await;
    }
    assert_eq!(open(&c, "returns")["name:com.example.one"].flags, 1);
}

/// Going back to the parser that read the entries ends a wait for approval, and its alert.
#[tokio::test(flavor = "multi_thread")]
async fn a_rollback_ends_a_wait_for_approval() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "f", "name": "F", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "f", 1, "once-ignored.example\nkept.example\n".into()).await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    common::settled(&c).await;
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "f").await["status"], "held");
    exec(
        &c,
        &format!("UPDATE feed_runs SET parser_version = {PARSER_VERSION} WHERE status = 'accepted'"),
    )
    .await;
    let c = start_again(c, None, None).await;
    assert_eq!(
        alert_state(&c, "feed_parser_replay:f").await.as_deref(),
        Some("resolved")
    );
    let run = newest_run(&c, "f").await;
    assert_eq!(
        (&run["status"], &run["gate"]),
        (&json!("rejected"), &json!("superseded")),
        "{run}"
    );
    assert_eq!(parser_status(&c, "f").await, Value::Null);
    assert_eq!(open(&c, "f").len(), 1);
}

/// Accepting a download held for its size is no approval of what a new parser lets through: it is
/// held again for that, with the changes, and then accepted.
#[tokio::test(flavor = "multi_thread")]
async fn accepting_a_large_download_approves_no_parser_change() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    common::settled(&c).await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(held["gate"], "change_ratio");
    outdate(&c, "f", 0).await;
    let c = start_again(c, Some(&srv), None).await;
    // The replay of the same lines changes nothing and is applied: the feed must look outdated
    // still when the admin accepts.
    replayed(&c, "f").await;
    outdate(&c, "f", 0).await;
    let accept = |run: Value| {
        let sent = ui(&c, Method::POST, &format!("/feeds/f/runs/{run}/accept"))
            .json(&json!({"blob": held["blob"]}))
            .send();
        let c = &c;
        async move {
            let status = sent.await.unwrap().status();
            wait_until("the accept", || async { !c.state.feeds.is_busy("f") }).await;
            status
        }
    };
    assert_eq!(accept(held["id"].clone()).await, StatusCode::OK);
    let waiting = get_json(&c, "/feeds/f/status").await["pending_update"].clone();
    assert_eq!(waiting["gate"], "parser_scope", "{waiting}");
    assert_ne!(waiting["run"], held["id"]);
    assert_eq!(
        accept(held["id"].clone()).await,
        StatusCode::CONFLICT,
        "the same request again approves nothing it has not seen"
    );
    assert_eq!(waiting["parse"]["replay"]["widened"], 50);
    assert!(open(&c, "f").values().all(|r| r.key.starts_with("example.a")));
    assert_eq!(accept(waiting["run"].clone()).await, StatusCode::OK);
    assert!(open(&c, "f").values().all(|r| r.key.starts_with("example.b")));
}

/// The hold follows the bundles: taking the feed out of the allow bundle ends its need, and a
/// narrower rule of the same name never needs one.
#[tokio::test(flavor = "multi_thread")]
async fn a_hold_ends_with_the_bundle_that_needs_it() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for f in ["wider", "narrower"] {
        create_feed(
            &c,
            json!({"id": f, "name": f, "provider": "manual", "format": "plain"}),
        )
        .await;
    }
    save_and_run(&c, "wider", 1, "once-ignored.example\nkept.example\n".into()).await;
    save_and_run(&c, "narrower", 1, "a.example\n".into()).await;
    put_bundle(&c, "passes", "allow", &["wider", "narrower"]).await;
    common::settled(&c).await;
    misread(&c, "wider").await;
    testkit::edit(&c.state, "narrower", |r| r.flags = 3)
        .await
        .unwrap();
    for f in ["wider", "narrower"] {
        outdate(&c, f, 0).await;
    }
    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "wider").await["status"], "held");
    assert_eq!(replayed(&c, "narrower").await["status"], "accepted");
    assert!(open(&c, "narrower").values().all(|r| r.flags == 1));
    put_bundle(&c, "passes", "allow", &["narrower"]).await;
    wait_until("the replay without the bundle", || async {
        open(&c, "wider").len() == 2 && !c.state.feeds.is_busy("wider")
    })
    .await;
    let was = run_list(&c, "wider").await;
    let ended: Vec<&str> = was.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(ended, ["accepted", "rejected", "accepted"], "{was:?}");
}

/// While a replay waits, a download is read by the new parser too: one that allows more waits for
/// an admin as well, however long its source keeps serving it, and accepting it settles both.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_cannot_pass_a_waiting_approval() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("f", "exact");
    def["update_gates"] =
        json!({"max_change_ratio": 1.0, "min_change_allowance": 1000, "confirm_after": "1s"});
    *body.lock().unwrap() = "once-ignored.example\nkept.example\n".into();
    create_feed(&c, def).await;
    first_run(&c, "f").await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    common::settled(&c).await;
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let c = start_again(c, Some(&srv), None).await;
    let replay = replayed(&c, "f").await;
    assert_eq!(replay["status"], "held");

    *body.lock().unwrap() = "once-ignored.example\nkept.example\nnew.example\n".into();
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(
        (&held["kind"], &held["status"], &held["gate"]),
        (&json!("download"), &json!("held"), &json!("parser_scope")),
        "{held}"
    );
    let waiting = get_json(&c, "/feeds/f/status").await["pending_update"].clone();
    assert_eq!(
        (&waiting["run"], &waiting["next"]["kind"]),
        (&held["id"], &json!("none"))
    );
    age_hold(&c, "f").await;
    check_now(&c, "f").await;
    assert_eq!(newest_run(&c, "f").await["id"], held["id"], "no wait confirms it");
    assert_eq!(open(&c, "f").len(), 1);
    let r = ui(&c, Method::POST, &format!("/feeds/f/runs/{}/accept", held["id"]))
        .json(&json!({"blob": held["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the accepted download", || async {
        open(&c, "f").len() == 3 && !c.state.feeds.is_busy("f")
    })
    .await;
    assert_eq!(parser_status(&c, "f").await, Value::Null);
    assert_eq!(
        alert_state(&c, "feed_parser_replay:f").await.as_deref(),
        Some("resolved")
    );
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("resolved"));
}

/// An approval is for what the feed was used for when the download was judged. A second allow bundle
/// that took it since is asked about first.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_download_is_not_accepted_for_a_bundle_it_was_not_judged_for() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("f", "exact");
    def["update_gates"] =
        json!({"max_change_ratio": 1.0, "min_change_allowance": 1000, "confirm_after": "1s"});
    *body.lock().unwrap() = "once-ignored.example\nkept.example\n".into();
    create_feed(&c, def).await;
    first_run(&c, "f").await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    common::settled(&c).await;
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let c = start_again(c, Some(&srv), None).await;
    assert_eq!(replayed(&c, "f").await["status"], "held");
    *body.lock().unwrap() = "once-ignored.example\nkept.example\nnew.example\n".into();
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(held["gate"], "parser_scope", "{held}");

    put_bundle(&c, "too", "allow", &["f"]).await;
    let accept = async |run: &Value| {
        let sent = ui(&c, Method::POST, &format!("/feeds/f/runs/{run}/accept"))
            .json(&json!({"blob": held["blob"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(sent.status(), StatusCode::OK);
        wait_until("the accept", || async { !c.state.feeds.is_busy("f") }).await;
    };
    accept(&held["id"]).await;
    let waiting = get_json(&c, "/feeds/f/status").await["pending_update"].clone();
    assert_eq!(
        (&waiting["gate"], &waiting["parse"]["replay"]["scope"]["bundles"]),
        (&json!("parser_scope"), &json!(["passes", "too"])),
        "{waiting}"
    );
    assert_ne!(waiting["run"], held["id"]);
    assert_eq!(open(&c, "f").len(), 1);
    accept(&waiting["run"]).await;
    assert_eq!(open(&c, "f").len(), 3);
}

/// Manual feed `f` whose replay was rejected as its file was missing. The file is back since.
async fn rejected_replay() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "f", "name": "F", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "f", 1, "*.exaapi.com\n".into()).await;
    let blob = newest_run(&c, "f").await["blob"].as_str().unwrap().to_string();
    misread(&c, "f").await;
    let (code, _) = parser_replay(&c, "f", json!({})).await;
    assert_eq!(code, StatusCode::CONFLICT, "nothing was rejected");
    outdate(&c, "f", 0).await;
    let path = picket_core::blobs::path(&c.state.data_dir, &blob).unwrap();
    let stored = [path.with_extension("gz"), path]
        .into_iter()
        .find(|p| p.exists())
        .unwrap();
    let aside = stored.with_extension("aside");
    std::fs::rename(&stored, &aside).unwrap();
    let name = stored.strip_prefix(c.dir.path()).unwrap().to_path_buf();
    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "f").await["gate"], "source_missing");
    assert_eq!(parser_status(&c, "f").await["state"], "rejected");
    assert_eq!(
        alert_state(&c, "feed_parser_replay:f").await.as_deref(),
        Some("open")
    );
    let back = c.dir.path().join(name);
    std::fs::rename(back.with_extension("aside"), &back).unwrap();
    c
}

/// Waits for the replay of `f` that was asked for after a rejected one ([`rejected_replay`]).
async fn tried_again(c: &Core) {
    wait_until("the replay asked for", || async {
        open(c, "f").contains_key("name:com.exaapi") && !c.state.feeds.is_busy("f")
    })
    .await;
    assert_eq!(
        alert_state(c, "feed_parser_replay:f").await.as_deref(),
        Some("resolved")
    );
}

/// An admin tries a rejected replay again once its reason is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_replay_is_tried_again_on_request() {
    let c = rejected_replay().await;
    let (code, body) = parser_replay(&c, "f", json!({})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    tried_again(&c).await;
    let (code, _) = parser_replay(&c, "f", json!({})).await;
    assert_eq!(code, StatusCode::CONFLICT, "what failed before is settled");
}

/// So it is when the admin's client goes away while the database notes it, once.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_replay_is_tried_again_though_the_client_goes_away() {
    let c = rejected_replay().await;
    let request = ui(&c, Method::POST, "/feeds/f/parser-replay").json(&json!({}));
    common::gone_in_write(
        &c,
        "CREATE TRIGGER noted BEFORE UPDATE OF gate ON feed_runs WHEN NEW.gate = 'superseded'
         BEGIN SELECT happened(); END",
        request,
    )
    .await;
    tried_again(&c).await;
    common::settled(&c).await;
    let was = run_list(&c, "f").await;
    let ended: Vec<&str> = was.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(ended, ["accepted", "rejected", "accepted"], "{was:?}");
}

/// An import while a replay waits changes what the approval would do, so the replay is judged
/// again, and only the new one can be approved.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_renews_a_wait_for_approval() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = "once-ignored.example\nkept.example\n".into();
    create_feed(&c, aggregate("f")).await;
    first_run(&c, "f").await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    common::settled(&c).await;
    misread(&c, "f").await;
    outdate(&c, "f", 0).await;
    let c = start_again(c, Some(&srv), None).await;
    let first = replayed(&c, "f").await;
    assert_eq!(first["status"], "held");
    merge(&c, "f", "imported.example\n").await;
    wait_until("the replay judged again", || async {
        let run = newest_run(&c, "f").await;
        run["kind"] == "replay" && run["id"] != first["id"] && !c.state.feeds.is_busy("f")
    })
    .await;
    let second = newest_run(&c, "f").await;
    assert_eq!(second["status"], "held");
    let (code, _) = parser_replay(&c, "f", json!({"approve": first["id"]})).await;
    assert_eq!(code, StatusCode::CONFLICT);
    let (code, body) = parser_replay(&c, "f", json!({"approve": second["id"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    wait_until("the approved replay", || async {
        open(&c, "f").len() == 3 && !c.state.feeds.is_busy("f")
    })
    .await;
}

/// A rebuild gives nothing back from a file only another parser has read: what the current one
/// makes of it was never judged.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_reads_no_unjudged_file() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "ag", "name": "AG", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    save_and_run(&c, "ag", 1, "once-ignored.example\nmonday.example\n".into()).await;
    misread(&c, "ag").await;
    save_and_run(&c, "ag", 2, "tuesday.example\n".into()).await;
    outdate(&c, "ag", 0).await;
    let c = start_again(c, None, None).await;
    assert_eq!(replayed(&c, "ag").await["status"], "accepted");
    let before = open(&c, "ag");
    assert_eq!(before.len(), 2);
    let dir = testkit::view(&c.state, "ag").unwrap().dir;
    assert!(c.state.entries.registry().mark_damaged(dir, "a test damaged it"));
    wait_until("the rebuild", || async {
        newest_run(&c, "ag").await["kind"] == "rebuild" && !c.state.feeds.is_busy("ag")
    })
    .await;
    assert_eq!(open(&c, "ag"), before);
    let run = newest_run(&c, "ag").await;
    assert_eq!(run["parse"]["rebuild"]["downloads_skipped"], 1, "{run}");
}
