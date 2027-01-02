//! Feed providers and their feeds end to end (build-and-test.md §5 rows "Download modules",
//! "Feed providers and their feeds"): a running core with the `github` and `http` modules
//! pointed at local fakes.

use crate::common;

use common::feeds::{check_provider, checks, ui, wait_until};
use common::github::{self, commit};
use common::{Core, FileSave, client};
use jiff::Timestamp;
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core_with(srv: Option<&TestServer>, patch: Option<Value>) -> Core {
    let mut p = json!({"web": {"tls": "off"}});
    if let Some(extra) = patch
        && let (Some(a), Some(b)) = (p.as_object_mut(), extra.as_object())
    {
        for (k, v) in b {
            a.insert(k.clone(), v.clone());
        }
    }
    common::start_core_with(
        Some(p),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv
                .map(picket_download::testkit::http_options)
                .unwrap_or_default(),
            ..Default::default()
        },
    )
    .await
}

async fn get_json(c: &Core, path: &str) -> Value {
    let r = client()
        .get(common::feeds::url(c, path))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{path}");
    r.json().await.unwrap()
}

async fn post(c: &Core, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn put(c: &Core, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, Method::PUT, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn q_i64(c: &Core, sql: &str, arg: &str) -> i64 {
    let (s, a) = (sql.to_string(), arg.to_string());
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [a], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn runs(c: &Core, feed: &str) -> i64 {
    q_i64(c, "SELECT count(*) FROM feed_runs WHERE feed_id = ?1", feed).await
}

async fn alert_state(c: &Core, key: &str) -> Option<String> {
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| {
        serde_json::to_value(a.state)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    })
}

fn feed_ids(c: &Core) -> Vec<String> {
    let mut v: Vec<String> = c
        .state
        .feeds
        .provider_feeds("hz")
        .into_iter()
        .map(|f| f.id)
        .collect();
    v.sort();
    v
}

/// Waits until the provider is free and its feeds' runs are stored. After a check that added a feed, wait
/// for that feed's run first: the check that downloads it starts a little later.
async fn settle(c: &Core, provider: &str) {
    wait_until("the provider to settle", || async {
        !c.state.feeds.is_checking(provider)
            && c.state
                .feeds
                .provider_feeds(provider)
                .iter()
                .all(|f| !c.state.feeds.is_busy(&f.id))
    })
    .await;
}

/// Deleting a feed excludes its file by its exact name, which neither the limit on patterns nor
/// their length refuses: with 256 patterns in `exclude`, and for a 600-byte path holding `*`, one
/// feed at a time and in one edit of the provider's files. The next check adds none of them again,
/// and a sibling that the path would match as a pattern keeps its feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_is_deleted_whatever_exclude_holds_and_however_long_its_path() {
    let (srv, repo) = github::fake().await;
    let long = |n: u32| format!("lists/{}/{n}*.txt", vec!["d".repeat(99); 6].join("/"));
    let sibling = long(1).replace('*', "x");
    let files = [
        "lists/a.txt".to_owned(),
        "lists/b.txt".to_owned(),
        long(1),
        long(2),
        sibling.clone(),
    ];
    let tree: Vec<(&str, &str)> = files.iter().map(|f| (f.as_str(), "||a.example^\n")).collect();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &tree);
        r.commits = vec![commit("2026-01-01T00:00:00Z", false)];
    }
    let c = core_with(Some(&srv), None).await;
    let mut exclude: Vec<String> = (0..256).map(|i| format!("old/{i}-*.txt")).collect();
    exclude.extend((0..300).map(|i| format!("old/{i}.txt")));
    let provider = |exclude: &[String]| {
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "lists/**", "feed": {"format": "adblock"}}], "exclude": exclude})
    };
    // One pattern more is refused, naming `exclude`; exact names don't count.
    let mut over = exclude.clone();
    over.push("one/more/*".into());
    let (st, v) = post(&c, "/feed-providers", provider(&over)).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let issue = &v["error"]["issues"][0];
    assert_eq!(
        (&issue["field"], &issue["code"]),
        (&json!("exclude"), &json!("too_many"))
    );
    let (st, v) = post(&c, "/feed-providers", provider(&exclude)).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the listing's feeds", || async {
        feed_ids(&c).len() == files.len()
    })
    .await;
    settle(&c, "hz").await;
    let feed_of = |file: &str| {
        let feeds = c.state.feeds.provider_feeds("hz");
        feeds
            .into_iter()
            .find(|f| f.file.as_deref() == Some(file))
            .unwrap()
            .id
    };

    for file in ["lists/a.txt".to_owned(), long(1)] {
        let r = ui(&c, Method::DELETE, &format!("/feeds/{}", feed_of(&file)))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        let st = r.status();
        assert_eq!(st, StatusCode::OK, "{file}: {}", r.text().await.unwrap());
    }
    let (st, v) = post(
        &c,
        "/feed-providers/hz/files/apply",
        json!({"remove": [feed_of("lists/b.txt"), feed_of(&long(2))]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // Stored as exact names: each `*` of a path is escaped.
    exclude.extend([
        "lists/a.txt".into(),
        long(1).replace('*', "\\*"),
        "lists/b.txt".into(),
    ]);
    exclude.push(long(2).replace('*', "\\*"));
    assert_eq!(
        get_json(&c, "/feed-providers/hz").await["exclude"],
        json!(exclude)
    );

    // The next check, of a new head with one more file, adds only that one.
    {
        let mut r = repo.lock().unwrap();
        let mut tree = tree.clone();
        tree.push(("lists/new.txt", "||new.example^\n"));
        r.set(2, &tree);
    }
    settle(&c, "hz").await;
    check_provider(&c, "hz").await;
    wait_until("the new file's feed", || async {
        feed_ids(&c).contains(&"hz-lists-new".to_string())
    })
    .await;
    settle(&c, "hz").await;
    let mut left: Vec<String> = c
        .state
        .feeds
        .provider_feeds("hz")
        .into_iter()
        .filter_map(|f| f.file)
        .collect();
    left.sort();
    assert_eq!(left, [sibling, "lists/new.txt".into()]);
}

/// feeds.md §1: a provider whose `files` holds globs lists on its first check (with no feed
/// yet); each selected file becomes an enabled feed in no bundle, named after its file, with
/// the entry's settings, checked and ingested, raising `feed_added` until it joins a bundle or is
/// disabled; `exclude` keeps files out; the cap skips the rest in one alert; a deleted provider
/// feed doesn't come back. providers.md §2: a head move changing one file downloads only it.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_review_cap_exclude_and_a_head_move() {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    let t = |h: i64| picket_api::time::format_secs(&(now - jiff::SignedDuration::from_hours(h)));
    {
        let mut r = repo.lock().unwrap();
        r.set(
            1,
            &[
                ("adblock/tif.txt", "||a.example^\n"),
                ("adblock/pro.txt", "||p.example^\n"),
                ("adblock/pro-onlydomains.txt", "p.example\n"),
                ("adblock/light.txt", "||l.example^\n"),
                ("hosts/tif.txt", "0.0.0.0 a.example\n"),
            ],
        );
        r.commits = vec![commit(&t(1), false)];
    }
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 2}}))).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "adblock/*.txt", "feed": {"format": "adblock", "category": "security"}}],
               "exclude": ["adblock/*-onlydomains.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert!(v.get("feeds_added").is_none(), "globs wait for a listing: {v}");
    // The first check lists; two feeds (the cap), the third file skipped in one alert.
    wait_until("the listing's feeds", || async { feed_ids(&c).len() == 2 }).await;
    assert_eq!(feed_ids(&c), vec!["hz-adblock-light", "hz-adblock-pro"]);
    let f = get_json(&c, "/feeds/hz-adblock-pro").await;
    assert_eq!(
        (f["name"].as_str(), f["file"].as_str(), f["category"].as_str()),
        (Some("adblock/pro.txt"), Some("adblock/pro.txt"), Some("security"))
    );
    assert_eq!(f["enabled"], true);
    wait_until("the new feeds' alerts", || async {
        alert_state(&c, "feed_added:hz-adblock-pro").await.as_deref() == Some("open")
            && alert_state(&c, "feed_added:provider:hz").await.as_deref() == Some("open")
    })
    .await;
    let cap = c
        .state
        .alerts
        .get_by_key("feed_added:provider:hz")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        cap.details["skipped"],
        json!(["adblock/tif.txt"]),
        "{}",
        cap.details
    );
    let review = get_json(&c, "/feed-providers-review").await;
    assert_eq!(review.as_array().unwrap().len(), 2, "{review}");
    // The new feeds are checked and ingested at once, without waiting out the provider's
    // `min_interval` (2 min) after the listing that added them: well within `wait_until`'s minute.
    wait_until("the new feeds' runs", || async {
        runs(&c, "hz-adblock-pro").await >= 1 && runs(&c, "hz-adblock-light").await >= 1
    })
    .await;
    settle(&c, "hz").await;
    // Joining a bundle resolves feed_added; so does disabling.
    let mut b = get_json(&c, "/bundles/block-common").await;
    b["feeds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"feed": "hz-adblock-pro"}));
    let (st, v) = put(&c, "/bundles/block-common", b).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let mut light = get_json(&c, "/feeds/hz-adblock-light").await;
    light["enabled"] = json!(false);
    let (st, v) = put(&c, "/feeds/hz-adblock-light", light).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("feed_added resolved", || async {
        alert_state(&c, "feed_added:hz-adblock-pro").await.as_deref() == Some("resolved")
            && alert_state(&c, "feed_added:hz-adblock-light").await.as_deref() == Some("resolved")
    })
    .await;
    // Raising the cap adds the skipped file at the next listing; the cap alert resolves.
    let (st, v) = put(&c, "/settings", json!({"feeds": {"max_per_provider": 50}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    {
        let mut r = repo.lock().unwrap();
        let files: Vec<(String, String)> = r.trees[&github::head(1)]
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect();
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        r.set(2, &refs);
    }
    let pro_checks = checks(&c, "hz-adblock-pro").await;
    check_provider(&c, "hz").await;
    wait_until("the third feed", || async { feed_ids(&c).len() == 3 }).await;
    wait_until("the cap alert to resolve", || async {
        alert_state(&c, "feed_added:provider:hz").await.as_deref() == Some("resolved")
    })
    .await;
    // The new feed's first download follows at once; the existing feed, checked by the listing
    // check, keeps its `min_interval` and isn't checked again by that follow-up (#135).
    wait_until("the new feed's run", || async {
        runs(&c, "hz-adblock-tif").await >= 1
    })
    .await;
    settle(&c, "hz").await;
    assert_eq!(
        checks(&c, "hz-adblock-pro").await,
        pro_checks + 1,
        "the existing feed is checked once, by the listing check"
    );
    // A deleted provider feed's file goes to exclude and doesn't come back.
    let r = ui(&c, Method::DELETE, "/feeds/hz-adblock-tif")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let p = get_json(&c, "/feed-providers/hz").await;
    assert_eq!(
        p["exclude"],
        json!(["adblock/*-onlydomains.txt", "adblock/tif.txt"])
    );
    wait_until("the deletion to reach the runtime", || async {
        feed_ids(&c).len() == 2
    })
    .await;
    // A head move that changes only pro.txt: one new run for it, none for light.
    let (pro0, light0) = (
        runs(&c, "hz-adblock-pro").await,
        runs(&c, "hz-adblock-light").await,
    );
    let mut light = get_json(&c, "/feeds/hz-adblock-light").await;
    light["enabled"] = json!(true);
    put(&c, "/feeds/hz-adblock-light", light).await;
    {
        let mut r = repo.lock().unwrap();
        r.set(
            3,
            &[
                ("adblock/tif.txt", "||a.example^\n"),
                ("adblock/pro.txt", "||p.example^\n||q.example^\n"),
                ("adblock/pro-onlydomains.txt", "p.example\n"),
                ("adblock/light.txt", "||l.example^\n"),
                ("hosts/tif.txt", "0.0.0.0 a.example\n"),
            ],
        );
        r.commits = vec![commit(&t(0), false)];
    }
    srv.clear();
    settle(&c, "hz").await;
    check_provider(&c, "hz").await;
    wait_until("pro's new run", || async {
        runs(&c, "hz-adblock-pro").await == pro0 + 1
    })
    .await;
    settle(&c, "hz").await;
    assert_eq!(runs(&c, "hz-adblock-light").await, light0, "light didn't change");
    assert!(
        !feed_ids(&c).contains(&"hz-adblock-tif".to_string()),
        "an excluded file never comes back"
    );
    assert_eq!(
        repo.lock().unwrap().downloads(&srv.seen()),
        ["adblock/pro.txt"],
        "only the changed file is downloaded"
    );
    assert_eq!(
        srv.seen()
            .iter()
            .filter(|s| !picket_git::testkit::asked(&s.body).is_some())
            .count(),
        1,
        "one ls-refs per check"
    );
    // The provider's listing: each listed file with its feed or none.
    let files = get_json(&c, "/feed-providers/hz/listing").await;
    let row = |f: &str| {
        files["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["file"] == f)
            .cloned()
            .unwrap()
    };
    assert_eq!(row("adblock/pro.txt")["feed"], "hz-adblock-pro");
    assert_eq!(row("adblock/tif.txt")["selected"], false, "excluded");
    assert_eq!(row("hosts/tif.txt")["feed"], Value::Null);
    for (status, want) in [
        ("feed", vec!["adblock/light.txt", "adblock/pro.txt"]),
        ("excluded", vec!["adblock/pro-onlydomains.txt", "adblock/tif.txt"]),
        ("available", vec!["hosts/tif.txt"]),
    ] {
        assert_eq!(files_of(&c, "hz", status).await, want, "{status}");
    }
    // Add as feed: hosts/tif.txt joins files and becomes a feed at once (the listing has it).
    let (st, v) = post(
        &c,
        "/feed-providers/hz/files",
        json!({"file": "hosts/tif.txt", "feed": {"format": "hosts"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["feeds_added"], json!(["hz-hosts-tif"]));
}

/// A project too large for a listing: the file named in full gets its feed, and the alert for the
/// pattern stays, as nothing says which files it selects.
#[tokio::test(flavor = "multi_thread")]
async fn a_named_file_in_a_project_too_large_for_a_listing() {
    let files = [("l1.txt", "a.example\n"), ("l2.txt", "b.example\n")];
    let mut project = common::gitlab::GitLab::new("some/lists", &files);
    project.bloated = true;
    let fake = std::sync::Arc::new(std::sync::Mutex::new(project));
    let srv = TestServer::start(&["gitlab.com"], common::gitlab::handler(&fake)).await;
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "big", "name": "Big", "module": "gitlab", "config": {"project": "some/lists"},
               "files": [{"match": "l2.txt", "feed": {"format": "plain"}},
                         {"match": "**/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the named file's feed", || async {
        c.state.feeds.provider_feeds("big").len() == 1 && !c.state.feeds.is_checking("big")
    })
    .await;
    assert_eq!(get_json(&c, "/feeds/big-l2").await["file"], "l2.txt");
    let alert = alert_state(&c, "feed_provider_listing_incomplete:big").await;
    assert_eq!(alert.as_deref(), Some("open"));
}

/// A repository with too many files and folders gives no listing and
/// raises `feed_provider_listing_incomplete` for a provider whose `files` holds globs, resolved
/// once a listing finishes; a provider with globs and no enabled feed keeps listing hourly.
#[tokio::test(flavor = "multi_thread")]
async fn an_unfinished_listing_raises_listing_incomplete_until_one_finishes() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("lists/a.txt", "a.example\n")]);
        r.too_large = true;
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "big", "name": "Big", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "**/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("listing_incomplete", || async {
        alert_state(&c, "feed_provider_listing_incomplete:big")
            .await
            .as_deref()
            == Some("open")
    })
    .await;
    wait_until("the provider to be free", || async {
        !c.state.feeds.is_checking("big")
    })
    .await;
    assert!(
        c.state.feeds.provider_feeds("big").is_empty(),
        "no listing, no feeds"
    );
    let next = c.state.feeds.next_due("big").unwrap();
    assert!(
        next <= Timestamp::now() + jiff::SignedDuration::from_hours(1),
        "globs keep listing at least hourly: {next}"
    );
    let ps = get_json(&c, "/feed-providers/big/status").await;
    assert_eq!(ps["listing_incomplete"], true);
    // The files at a commit never change, so a check at the same head doesn't ask for them
    // again, and the alert stays open.
    let pchecks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1",
            "big",
        )
        .await
    };
    let before = pchecks().await;
    srv.clear();
    check_provider(&c, "big").await;
    wait_until("the check at the same head", || async {
        pchecks().await > before && !c.state.feeds.is_checking("big")
    })
    .await;
    let lists = srv.seen().iter().filter(|s| github::lists(s)).count();
    assert_eq!(lists, 0, "not asked again at the same head");
    assert_eq!(
        alert_state(&c, "feed_provider_listing_incomplete:big")
            .await
            .as_deref(),
        Some("open")
    );
    // Resolved by hand, it stays so while no listing finishes.
    let incomplete = async || {
        let alert = c
            .state
            .alerts
            .get_by_key("feed_provider_listing_incomplete:big")
            .await;
        alert.unwrap().unwrap()
    };
    let checked = async || {
        let before = pchecks().await;
        check_provider(&c, "big").await;
        wait_until("another check", || async {
            pchecks().await > before && !c.state.feeds.is_checking("big")
        })
        .await;
    };
    let open = incomplete().await;
    c.state.alerts.resolve_id(open.id).await.unwrap();
    checked().await;
    assert!(incomplete().await.resolved_by_hand);
    c.state.alerts.reopen_id(open.id).await.unwrap();
    // While it is open, it gives the last check's reason, without a new occurrence.
    let mut earlier = picket_core::alerts::RaiseSpec::new(
        &open.kind,
        open.severity,
        "feed_provider_listing_incomplete:big",
        open.title.clone(),
        json!({"reason": "another error"}),
    );
    earlier.feed_provider_id.clone_from(&open.feed_provider);
    let earlier = c.state.alerts.raise(earlier).await.unwrap();
    checked().await;
    let now = incomplete().await;
    assert_eq!((&now.details, now.count), (&open.details, earlier.count));
    // A new head within the limits: the next listing finishes and resolves it.
    {
        let mut r = repo.lock().unwrap();
        r.set(
            2,
            &[(
                "lists/a.txt",
                "a.example
",
            )],
        );
        r.too_large = false;
    }
    check_provider(&c, "big").await;
    wait_until("the listing", || async {
        alert_state(&c, "feed_provider_listing_incomplete:big")
            .await
            .as_deref()
            == Some("resolved")
    })
    .await;
    wait_until("the feed", || async {
        !c.state.feeds.provider_feeds("big").is_empty()
    })
    .await;
    assert_eq!(c.state.feeds.provider_feeds("big")[0].id, "big-lists-a");
}

/// Issue 84: adding a GitHub URL whose feed exists returns that feed (`existing`) and changes
/// nothing: not the provider's `files` (its template, with the settings given or the default
/// `adblock` one), not its `exclude`, no literal entry beside a glob that selects the file, not
/// the feed. Every URL form of the same branch and file finds it; a new file, a deleted feed's
/// file and another branch are added as before.
#[tokio::test(flavor = "multi_thread")]
async fn adding_an_existing_github_feed_by_url_changes_nothing() {
    let (srv, repo) = github::fake().await;
    repo.lock().unwrap().set(
        1,
        &[
            ("a.txt", "a.example\n"),
            ("lists/b.txt", "0.0.0.0 b.example\n"),
            ("x.txt", "x.example\n"),
            ("y.txt", "y.example\n"),
        ],
    );
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "or", "name": "o/r", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "a.txt", "feed": {"format": "plain", "format_options": {"bare_ips": "keep"}}},
                         {"match": "lists/*.txt", "feed": {"format": "hosts"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    check_provider(&c, "or").await;
    wait_until("the provider's feeds", || async {
        c.state.feeds.provider_feeds("or").len() == 2
    })
    .await;
    let feed_of = |file: &str| {
        c.state
            .feeds
            .provider_feeds("or")
            .into_iter()
            .find(|f| f.file.as_deref() == Some(file))
            .map(|f| f.id)
            .unwrap()
    };
    let (a, b) = (feed_of("a.txt"), feed_of("lists/b.txt"));
    let provider = get_json(&c, "/feed-providers/or").await;
    let feed_a = get_json(&c, &format!("/feeds/{a}")).await;
    for (url, feed) in [
        ("https://raw.githubusercontent.com/o/r/main/a.txt", None),
        (
            "https://raw.githubusercontent.com/o/r/main/a.txt",
            Some(json!({"format": "adblock"})),
        ),
        (
            "https://github.com/o/r/blob/main/a.txt",
            Some(json!({"format": "hosts"})),
        ),
        ("https://cdn.jsdelivr.net/gh/o/r@latest/a.txt", None),
        ("https://raw.githubusercontent.com/o/r/main/lists/b.txt", None),
        (
            "https://raw.githubusercontent.com/O/R/main/lists/b.txt",
            Some(json!({"format": "plain"})),
        ),
    ] {
        let mut body = json!({ "url": url });
        if let Some(f) = &feed {
            body["feed"] = f.clone();
        }
        let (st, v) = post(&c, "/feed-providers-add-url", body).await;
        assert_eq!(st, StatusCode::OK, "{url}: {v}");
        let want = if url.ends_with("a.txt") { &a } else { &b };
        assert_eq!(
            (
                v["provider"].as_str(),
                v["created_provider"].as_bool(),
                v["existing"].as_bool(),
                v["feed"].as_str()
            ),
            (Some("or"), Some(false), Some(true), Some(want.as_str())),
            "{url} {feed:?}: {v}"
        );
        assert!(
            v["outcome"]["feeds_added"].as_array().is_none_or(Vec::is_empty),
            "{v}"
        );
        let now = get_json(&c, "/feed-providers/or").await;
        for k in ["files", "exclude", "config"] {
            assert_eq!(now[k], provider[k], "{url} {feed:?}: {k}");
        }
        let now = get_json(&c, &format!("/feeds/{a}")).await;
        for k in ["format", "format_options", "modes", "rule_policy", "enabled"] {
            assert_eq!(now[k], feed_a[k], "{url} {feed:?}: {k}");
        }
    }
    // A jsDelivr URL still says what its cache does.
    let (_, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://cdn.jsdelivr.net/gh/o/r@latest/a.txt"}),
    )
    .await;
    assert_eq!(
        (v["existing"].as_bool(), v["feed"].as_str()),
        (Some(true), Some(a.as_str())),
        "{v}"
    );
    assert!(
        v["notice"].as_str().is_some_and(|n| n.contains("12 hours")),
        "{v}"
    );
    // A file the provider doesn't select yet: added, with the settings given.
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://raw.githubusercontent.com/o/r/main/x.txt", "feed": {"format": "plain"}}),
    )
    .await;
    assert_eq!(
        (st, v["existing"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{v}"
    );
    let p = get_json(&c, "/feed-providers/or").await;
    assert!(
        p["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["match"] == "x.txt" && f["feed"]["format"] == "plain"),
        "{p}"
    );
    // A deleted feed's file comes back when its URL is added again.
    let r = ui(&c, Method::DELETE, &format!("/feeds/{a}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        get_json(&c, "/feed-providers/or").await["exclude"],
        json!(["a.txt"])
    );
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://raw.githubusercontent.com/o/r/main/a.txt", "feed": {"format": "plain"}}),
    )
    .await;
    assert_eq!(
        (st, v["existing"].as_bool()),
        (StatusCode::OK, Some(false)),
        "{v}"
    );
    assert_eq!(get_json(&c, "/feed-providers/or").await["exclude"], json!([]));
    // A second provider of the repository and branch (an overlap, warned about) with the file:
    // its feed is returned, and neither provider's selection changes.
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "or2", "name": "o/r again", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "y.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    check_provider(&c, "or2").await;
    wait_until("the second provider's feed", || async {
        c.state.feeds.provider_feeds("or2").len() == 1
    })
    .await;
    let y = c.state.feeds.provider_feeds("or2")[0].id.clone();
    let (or_before, or2_before) = (
        get_json(&c, "/feed-providers/or").await,
        get_json(&c, "/feed-providers/or2").await,
    );
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://raw.githubusercontent.com/o/r/main/y.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        (
            v["provider"].as_str(),
            v["existing"].as_bool(),
            v["feed"].as_str()
        ),
        (Some("or2"), Some(true), Some(y.as_str())),
        "{v}"
    );
    assert_eq!(
        get_json(&c, "/feed-providers/or").await["files"],
        or_before["files"]
    );
    assert_eq!(
        get_json(&c, "/feed-providers/or2").await["files"],
        or2_before["files"]
    );
    // Another branch is another provider.
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://raw.githubusercontent.com/o/r/dev/a.txt"}),
    )
    .await;
    assert_eq!(
        (st, v["created_provider"].as_bool(), v["existing"].as_bool()),
        (StatusCode::OK, Some(true), Some(false)),
        "{v}"
    );
    // An exact feed on an explicit branch needs no default-branch discovery, even when
    // another provider of this repository uses a different proxy.
    let (st, _) = post(
        &c,
        "/proxies",
        json!({"id":"offline","name":"Offline","address":"127.0.0.1:1"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mut pinned = or2_before;
    pinned["config"]["branch"] = json!("main");
    pinned["proxy"] = json!("offline");
    pinned["enabled"] = json!(false);
    assert!(
        ui(&c, Method::PUT, "/feed-providers/or2")
            .json(&pinned)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let (st, result) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url":"https://raw.githubusercontent.com/o/r/main/y.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{result}");
    assert_eq!(result["feed"], y);
    assert_eq!(result["existing"], true);
}

/// A second provider changes the route decision while the response to ls-refs is in flight.
#[tokio::test(flavor = "multi_thread")]
async fn github_add_by_url_rechecks_routes_before_attaching_or_creating_a_provider() {
    let (srv, repo) = github::fake().await;
    let release = tokio_util::sync::CancellationToken::new();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("x.txt", "example.com")]);
        r.refs_release = Some(release.clone());
    }
    let c = core_with(Some(&srv), None).await;
    let original = json!({"id":"first","name":"First","enabled":false,"module":"github","config":{"owner":"o","repo":"r"}});
    assert_eq!(
        post(&c, "/feed-providers", original.clone()).await.0,
        StatusCode::CREATED
    );
    let (status, result) = post(
        &c,
        "/proxies",
        json!({"id":"other","name":"Other","address":"127.0.0.1:1"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let add = |branch: &str| {
        post(
            &c,
            "/feed-providers-add-url",
            json!({
                "url":format!("https://raw.githubusercontent.com/o/r/{branch}/x.txt"), "provider":"new-branch"
            }),
        )
    };
    let edit = async {
        wait_until("both branch discovery requests", || async {
            srv.seen()
                .iter()
                .filter(|request| request.host == "github.com")
                .count()
                == 2
        })
        .await;
        let mut other = original;
        other["id"] = json!("second");
        other["proxy"] = json!("other");
        let (status, result) = post(&c, "/feed-providers", other).await;
        assert_eq!(status, StatusCode::CREATED, "{result}");
        release.cancel();
    };
    let (existing_branch, new_branch, ()) = tokio::join!(add("main"), add("dev"), edit);
    for (status, result) in [existing_branch, new_branch] {
        assert_eq!(status, StatusCode::CONFLICT, "{result}");
        assert!(result["error"]["message"].as_str().unwrap().contains("Retry"));
    }
    assert_eq!(get_json(&c, "/feed-providers/first").await["files"], json!([]));
    assert_eq!(get_json(&c, "/feed-providers/second").await["files"], json!([]));
    assert_eq!(
        ui(&c, Method::GET, "/feed-providers/new-branch")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let (status, result) = add("main").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{result}");
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("different outbound routes")
    );
    assert_eq!(
        srv.seen()
            .iter()
            .filter(|request| request.host == "github.com")
            .count(),
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_github_discovery_routes_return_conflicts_before_following_a_redirect() {
    use std::time::Duration;

    let deadline = Duration::from_secs(15);
    let redirect = tokio_util::sync::CancellationToken::new();
    let release = redirect.clone();
    let entered = tokio_util::sync::CancellationToken::new();
    let received = entered.clone();
    let srv = TestServer::start(&["github.com"], move |req| {
        if req.path.ends_with("/git-upload-pack") {
            received.cancel();
            Reply::status(307)
                .header("location", "/redirected")
                .held(&release)
        } else {
            Reply::status(503)
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let proxy = json!({"id":"relay","name":"Relay","address":"127.0.0.1:1"});
    assert_eq!(post(&c, "/proxies", proxy).await.0, StatusCode::CREATED);
    let mut provider = json!({"id":"repo","name":"Repo","module":"github","proxy":"relay","enabled":false,"config":{"owner":"o","repo":"r"}});
    assert_eq!(
        post(&c, "/feed-providers", provider.clone()).await.0,
        StatusCode::CREATED
    );
    let add = || {
        post(
            &c,
            "/feed-providers-add-url",
            json!({"url":"https://raw.githubusercontent.com/o/r/main/x.txt"}),
        )
    };
    provider["proxy"] = Value::Null;
    assert_eq!(
        put(&c, "/feed-providers/repo", provider.clone()).await.0,
        StatusCode::OK
    );
    let change_before_redirect = async {
        tokio::time::timeout(deadline, entered.cancelled()).await.unwrap();
        provider["proxy"] = json!("relay");
        assert_eq!(put(&c, "/feed-providers/repo", provider).await.0, StatusCode::OK);
        redirect.cancel();
    };
    let ((status, result), ()) = tokio::join!(add(), change_before_redirect);
    assert_eq!(status, StatusCode::CONFLICT, "{result}");
    assert_eq!(result["error"]["code"], "conflict");
    // A stable but unavailable proxy is an upstream failure.
    let (status, result) = add().await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{result}");
    assert_eq!(result["error"]["code"], "upstream");
    assert_eq!(srv.seen().len(), 1);
    assert_eq!(get_json(&c, "/feed-providers/repo").await["files"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn github_add_by_url_binds_discovery_and_save_to_the_same_direct_resolver() {
    let (srv, repo) = github::fake().await;
    repo.lock().unwrap().set(1, &[("x.txt", "example.com")]);
    let c = core_with(Some(&srv), None).await;
    let provider = json!({
        "id": "repo", "name": "Repo", "enabled": false, "module": "github",
        "config": {"owner": "o", "repo": "r"}
    });
    assert_eq!(post(&c, "/feed-providers", provider).await.0, StatusCode::CREATED);
    let add = || {
        post(
            &c,
            "/feed-providers-add-url",
            json!({"url": "https://raw.githubusercontent.com/o/r/main/x.txt"}),
        )
    };
    // Core's resolver names a shared upstream group (#11).
    let (status, result) = post(
        &c,
        "/upstreams",
        json!({"id": "tmp-dot", "name": "tmp", "protocol": "dot",
        "ip": "127.0.0.1", "port": 853, "tls_host": "resolver.example", "operator": "test"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let (status, result) = post(
        &c,
        "/upstream-groups",
        json!({"id": "tmp", "name": "tmp", "upstreams": ["tmp-dot"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let (status, result) = put(&c, "/settings", json!({"resolver": {"group": "tmp"}})).await;
    assert_eq!(status, StatusCode::OK, "{result}");

    // Restore system DNS while its reply is in flight.
    let release = tokio_util::sync::CancellationToken::new();
    repo.lock().unwrap().refs_release = Some(release.clone());
    let restore = async {
        wait_until("branch discovery through the prepared client", || async {
            srv.seen().iter().any(|r| r.host == "github.com")
        })
        .await;
        let (status, result) = put(&c, "/settings", json!({"resolver": "system"})).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        release.cancel();
    };
    let ((status, result), ()) = tokio::join!(add(), restore);
    assert_eq!(status, StatusCode::CONFLICT, "{result}");
    assert_eq!(get_json(&c, "/feed-providers/repo").await["files"], json!([]));

    let (status, result) = add().await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["provider"], "repo");
    assert_eq!(
        get_json(&c, "/feed-providers/repo").await["files"][0]["match"],
        "x.txt"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn github_add_by_url_preserves_the_repository_proxy_for_a_new_branch() {
    let (srv, _) = github::fake().await;
    let c = core_with(Some(&srv), None).await;
    let (status, result) = post(
        &c,
        "/proxies",
        json!({"id":"repo-proxy","name":"Repository proxy","address":"127.0.0.1:1"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let mut pinned = json!({
        "id":"main", "name":"Main", "enabled":false, "module":"github", "proxy":"repo-proxy",
        "config":{"owner":"o","repo":"r","branch":"main"}
    });
    assert_eq!(
        post(&c, "/feed-providers", pinned.clone()).await.0,
        StatusCode::CREATED
    );
    let add = |branch: &str| {
        post(
            &c,
            "/feed-providers-add-url",
            json!({
                "url":format!("https://raw.githubusercontent.com/o/r/{branch}/x.txt"), "provider":branch
            }),
        )
    };
    let (status, result) = add("staging").await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        get_json(&c, "/feed-providers/staging").await["proxy"],
        "repo-proxy"
    );
    pinned["id"] = json!("other");
    pinned["proxy"] = Value::Null;
    assert_eq!(post(&c, "/feed-providers", pinned).await.0, StatusCode::CREATED);
    for branch in ["main", "dev"] {
        let (status, result) = add(branch).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{result}");
        assert!(
            result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("different outbound routes")
        );
    }
    assert_eq!(
        ui(&c, Method::GET, "/feed-providers/dev")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

/// providers.md §3 "Adding a feed by URL": a raw.githubusercontent.com URL on the default branch
/// maps onto the provider that follows it (the default branch resolved with ls-refs); another
/// branch gets a new provider; any other https URL goes to the http provider of that URL
/// (matched with its scheme and host lowercase and no default port), else a new one; a URL
/// that has its feed returns it, saying so.
#[tokio::test(flavor = "multi_thread")]
async fn adding_feeds_by_url() {
    let (srv, repo) = github::fake().await;
    repo.lock()
        .unwrap()
        .set(1, &[("a.txt", "a.example\n"), ("b.txt", "b.example\n")]);
    let c = core_with(Some(&srv), None).await;
    let (st, _) = post(
        &c,
        "/feed-providers",
        json!({"id": "or", "name": "o/r", "enabled": false, "module": "github", "config": {"owner": "o", "repo": "r"}}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://raw.githubusercontent.com/o/r/main/a.txt", "feed": {"format": "plain"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        (
            v["provider"].as_str(),
            v["created_provider"].as_bool(),
            v["file"].as_str()
        ),
        (Some("or"), Some(false), Some("a.txt"))
    );
    let p = get_json(&c, "/feed-providers/or").await;
    assert_eq!(p["files"][0]["match"], "a.txt");
    // README §2 Secrets: a URL's user name or password is refused, not dropped.
    for url in [
        "https://user:pw@a.example/lists/x.txt",
        "https://user@raw.githubusercontent.com/o/r/main/a.txt",
    ] {
        let (st, v) = post(&c, "/feed-providers-add-url", json!({ "url": url })).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{url}: {v}");
        assert!(v.to_string().contains("use a header with a secret"), "{url}: {v}");
    }
    // jsDelivr @latest: the default branch, and the UI says so.
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://cdn.jsdelivr.net/gh/o/r@latest/b.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["provider"], "or");
    assert!(v["notice"].as_str().unwrap().contains("12 hours"));
    // Another branch: a new provider following it.
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://raw.githubusercontent.com/o/r/dev/a.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["created_provider"], true);
    let np = get_json(
        &c,
        &format!("/feed-providers/{}", v["provider"].as_str().unwrap()),
    )
    .await;
    assert_eq!(np["config"]["branch"], "dev");
    assert!(
        v["outcome"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "overlap"),
        "{v}"
    );
    // http (providers.md §3): the provider whose url is the URL (scheme and host lowercase, no
    // default port, otherwise exact, the query too), else a new one; its feed has its id.
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "l1", "name": "L1", "enabled": false, "module": "http",
               "config": {"url": "https://lists.example/sub/x/list.txt?v=1"},
               "files": [{"match": "response", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(
        (st, &v["feeds_added"]),
        (StatusCode::CREATED, &json!(["l1"])),
        "{v}"
    );
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "HTTPS://Lists.Example:443/sub/x/list.txt?v=1", "feed": {"format": "plain"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        (
            v["provider"].as_str(),
            v["feed"].as_str(),
            v["created_provider"].as_bool(),
            v["file"].as_str()
        ),
        (Some("l1"), Some("l1"), Some(false), Some("response")),
        "the same URL: its feed, no duplicate: {v}"
    );
    assert_eq!(v["outcome"].get("feeds_added"), None, "{v}");
    assert_eq!(v["existing"], true, "it says the URL had its feed: {v}");
    // An older release's literal credential never comes back in the reply (masked as every
    // entity the UI API returns).
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_providers SET config_json = ?1 WHERE id = 'l1'",
                [r#"{"url": "https://lists.example/sub/x/list.txt?v=1", "headers": {"Authorization": "Bearer LEAKED-1"}}"#],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://lists.example/sub/x/list.txt?v=1"}),
    )
    .await;
    assert_eq!((st, v["existing"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
    assert!(!v.to_string().contains("LEAKED"), "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://lists.example/sub/x/list.txt?v=2"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["created_provider"], true, "another query is another URL: {v}");
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://other.example/dir/list.txt", "feed": {"format": "plain"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        (v["provider"].as_str(), v["feed"].as_str()),
        (Some("other-example-list-txt"), Some("other-example-list-txt")),
        "{v}"
    );
    let np = get_json(&c, "/feed-providers/other-example-list-txt").await;
    assert_eq!(np["config"]["url"], "https://other.example/dir/list.txt");
    assert_eq!(np["name"], "list.txt (other.example)");
    assert_eq!(
        get_json(&c, "/feeds/other-example-list-txt").await["name"],
        "list.txt (other.example)",
        "the feed's default name is the provider's"
    );
    // A deleted feed's URL added again: the feed comes back, on the same provider, with the
    // settings chosen now.
    let r = ui(&c, Method::DELETE, "/feeds/other-example-list-txt")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://other.example/dir/list.txt", "feed": {"format": "hosts"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        (
            v["provider"].as_str(),
            v["feed"].as_str(),
            v["created_provider"].as_bool(),
            v["existing"].as_bool()
        ),
        (
            Some("other-example-list-txt"),
            Some("other-example-list-txt"),
            Some(false),
            Some(false)
        ),
        "{v}"
    );
    assert_eq!(
        get_json(&c, "/feeds/other-example-list-txt").await["format"],
        "hosts"
    );
    // A derived id another feed has is skipped: the provider and its feed share the next free
    // one.
    let (st, v) = post(
        &c,
        "/feeds",
        json!({"id": "x-example-a-txt", "name": "Mine", "format": "plain"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://x.example/a.txt", "feed": {"format": "adblock"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        (v["provider"].as_str(), v["feed"].as_str()),
        (Some("x-example-a-txt-2"), Some("x-example-a-txt-2")),
        "{v}"
    );
    // A provider created under that feed's id by hand is refused (`id_taken`).
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "x-example-a-txt", "name": "X", "module": "http", "config": {"url": "https://x.example/b.txt"}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("id_taken"), "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://x.example/a#top"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("fragment"),
        "{v}"
    );
    let (st, _) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://o.github.io/list.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "<owner>.github.io is an http file");
    let (st, _) = post(
        &c,
        "/feed-providers-add-url",
        json!({"url": "https://cdn.jsdelivr.net/gh/o/r@1.0/a.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "tags are never followed");
}

/// feeds.md §3, feed-scheduling.md §4 and §8: a provider pointed at another repository starts a
/// new model epoch for each feed: `last` cleared, `seen_blake3` and the staleness reference
/// dropped, an open `feed_stale` resolved (retargeted), the next check a first check.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_pointed_elsewhere_starts_new_epochs() {
    // The new location answers once the test has read the state the retarget left: the retarget
    // starts its first check at once, and a check that finished first would record what it saw.
    let mirror = tokio_util::sync::CancellationToken::new();
    let release = mirror.clone();
    let srv = TestServer::start(&["lists.example", "mirror.example"], move |s: &Seen| {
        if s.host == "mirror.example" {
            Reply {
                body: ReplyBody::Gated {
                    chunk: "a.example\n".into(),
                    release: release.clone(),
                },
                ..Reply::ok("")
            }
        } else {
            Reply::ok("a.example\n")
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "p", "name": "P", "module": "http", "config": {"url": "https://lists.example/a.txt"},
               "files": [{"match": "response", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the first run", || async {
        runs(&c, "p").await >= 1 && !c.state.feeds.is_busy("p")
    })
    .await;
    let epoch0: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT epoch_at FROM feed_state WHERE feed_id = 'p'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    // A staleness reference and an open feed_stale, as an earlier epoch left them.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_state SET stale_ref_json = '{}' WHERE feed_id = 'p'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    c.state
        .alerts
        .raise(
            picket_core::alerts::RaiseSpec::new(
                "feed_stale",
                picket_core::alerts::Severity::Warning,
                "feed_stale:p",
                "stale",
                json!({}),
            )
            .feed("p"),
        )
        .await
        .unwrap();
    // A header edit doesn't point elsewhere: the epoch stays.
    settle(&c, "p").await;
    let before_header_checks = common::feeds::checks(&c, "p").await;
    let (st, v) = put(
        &c,
        "/feed-providers/p",
        json!({"name": "P", "module": "http", "config": {"url": "https://lists.example/a.txt", "headers": {"Accept": "text/plain"}},
               "files": [{"match": "response", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        q_i64(
            &c,
            "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND stale_ref_json IS NOT NULL",
            "p"
        )
        .await,
        1
    );
    // The header edit starts its own asynchronous check. Wait for that edit to reach
    // the runtime and finish before testing a separate retarget; a short sleep does
    // not establish either condition on a loaded runner.
    wait_until("the header edit to reach the runtime", || async {
        common::feeds::checks(&c, "p").await > before_header_checks
            && c.state
                .feeds
                .provider_def("p")
                .is_some_and(|p| p.config["headers"]["Accept"] == "text/plain")
    })
    .await;
    settle(&c, "p").await;
    // Another url points elsewhere. Keep its epoch timestamp distinct: the edit stamps it with
    // the system clock, once that has moved past the first epoch.
    let epoch0_at: Timestamp = epoch0.parse().unwrap();
    common::wait::poll("the wall clock to pass the first epoch", || async move {
        Timestamp::now() > epoch0_at
    })
    .await;
    let (st, v) = put(
        &c,
        "/feed-providers/p",
        json!({"name": "P", "module": "http", "config": {"url": "https://mirror.example/a.txt"},
               "files": [{"match": "response", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (epoch1, seen, sref, last): (String, Option<String>, Option<String>, Option<String>) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT epoch_at, seen_blake3, stale_ref_json, last_json FROM feed_state WHERE feed_id = 'p'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .await
        .unwrap();
    assert!(epoch1 > epoch0, "{epoch0} → {epoch1}");
    assert_eq!((seen, sref), (None, None));
    let _ = last;
    mirror.cancel();
    wait_until("feed_stale resolved as retargeted", || async {
        alert_state(&c, "feed_stale:p").await.as_deref() == Some("resolved")
    })
    .await;
    // The next check, a first check, downloads from the new location.
    wait_until("the mirror's download", || async {
        srv.seen().iter().any(|s| s.host == "mirror.example")
    })
    .await;
}

/// core.md §9: a provider's whole check failing raises `feed_provider_down` and no `feed_down`
/// for its feeds; a provider can't be deleted while it has feeds; deleting them first works.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_failing_as_a_whole_and_deletion_order() {
    let srv = TestServer::start(
        &["github.com", "api.github.com", "raw.githubusercontent.com"],
        |_s: &Seen| Reply::status(500),
    )
    .await;
    let c = core_with(
        Some(&srv),
        Some(json!({"alerts": {"delays": {"feed_provider_down": "0s", "feed_down": "0s"}}})),
    )
    .await;
    let (st, _) = post(
        &c,
        "/feed-providers",
        json!({"id": "gh", "name": "GH", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "a.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    wait_until("feed_provider_down", || async {
        alert_state(&c, "feed_provider_down:gh").await.as_deref() == Some("open")
    })
    .await;
    let pc = get_json(&c, "/feed-providers/gh/checks").await;
    assert_eq!(pc["items"][0]["ok"], false);
    assert!(pc["items"][0]["error"].as_str().unwrap().contains("500"), "{pc}");
    // A provider with no feed can be deleted.
    let r = ui(&c, Method::DELETE, "/feed-providers/gh")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the alert to resolve", || async {
        alert_state(&c, "feed_provider_down:gh").await.as_deref() == Some("resolved")
    })
    .await;
    // An http provider with a feed can't be deleted until the feed is.
    let (st, _) = post(
        &c,
        "/feed-providers",
        json!({"id": "h", "name": "H", "enabled": false, "module": "http", "config": {"url": "https://lists.example/a.txt"},
               "files": [{"match": "response", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let r = ui(&c, Method::DELETE, "/feed-providers/h")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = ui(&c, Method::DELETE, "/feeds/h")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = ui(&c, Method::DELETE, "/feed-providers/h")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

/// MISP 401/403 refusal reasons reach the `feed_provider_down` operational alert, refresh in place
/// when the failure reason changes (e.g. IP allowlist vs expired key), and never expose the API key.
#[tokio::test(flavor = "multi_thread")]
async fn misp_refusal_reason_reaches_and_updates_provider_down_alert() {
    const MISP_HOST: &str = "misp.example";
    const SECRET_VALUE: &str = "misp-ops-alert-secret-key-482910";
    let body = std::sync::Arc::new(std::sync::Mutex::new(
        json!({"message": "It is not possible to use this Auth key from your IP address"}).to_string(),
    ));
    let body_srv = body.clone();
    let srv = TestServer::start(&[MISP_HOST], move |_s: &Seen| Reply {
        status: 403,
        ..Reply::ok(body_srv.lock().unwrap().clone()).header("content-type", "application/json")
    })
    .await;
    let c = core_with(
        Some(&srv),
        Some(json!({"alerts": {"delays": {"feed_provider_down": "0s", "feed_down": "0s"}}})),
    )
    .await;
    let r = ui(&c, Method::PUT, "/secrets/mispkey")
        .json(&json!({"value": SECRET_VALUE}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let (st, _) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "misp",
            "name": "MISP",
            "module": "misp",
            "config": {
                "url": format!("https://{MISP_HOST}"),
                "headers": {"Authorization": "${secret:mispkey}"}
            },
            "files": []
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    wait_until("feed_provider_down", || async {
        alert_state(&c, "feed_provider_down:misp").await.as_deref() == Some("open")
            && !c.state.feeds.is_checking("misp")
    })
    .await;
    let a = c
        .state
        .alerts
        .get_by_key("feed_provider_down:misp")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        a.details["last_error"],
        "the MISP server refused the request (HTTP 403): It is not possible to use this Auth key from your IP address",
        "{}",
        a.details
    );
    assert_eq!(a.count, 1);

    // While the alert stays open, a different refusal reason (even one repeating the key) refreshes
    // the alert's `last_error` in place without revealing the secret.
    *body.lock().unwrap() =
        json!({"message": format!("Authentication failed for key {SECRET_VALUE}")}).to_string();
    common::feeds::check_provider(&c, "misp").await;
    wait_until("refreshed last_error on feed_provider_down", || async {
        c.state
            .alerts
            .get_by_key("feed_provider_down:misp")
            .await
            .ok()
            .flatten()
            .and_then(|a| a.details["last_error"].as_str().map(str::to_owned))
            .is_some_and(|e| e.contains("Authentication failed for key"))
    })
    .await;
    let a = c
        .state
        .alerts
        .get_by_key("feed_provider_down:misp")
        .await
        .unwrap()
        .unwrap();
    let err = a.details["last_error"].as_str().unwrap();
    assert!(
        err.contains("Authentication failed for key ${secret:mispkey}"),
        "{err}"
    );
    assert!(!err.contains("misp-ops-alert-secret"), "{err}");
    assert_eq!(a.count, 1, "refreshed in place without repeating the alert");
}

/// When `/events/index` succeeds and one MISP event refuses with 403 while another succeeds,
/// `feed_down` carries MISP's refusal message and refreshes in place when that reason changes.
#[tokio::test(flavor = "multi_thread")]
async fn misp_single_event_refusal_reaches_and_updates_feed_down_alert() {
    const MISP_HOST: &str = "misp.example";
    const GOOD_UUID: &str = "11111111-1111-4111-8111-111111111111";
    const DENIED_UUID: &str = "22222222-2222-4222-8222-222222222222";
    let index = json!([
        {"id": "1", "uuid": GOOD_UUID, "info": "Open event", "timestamp": "1700000000", "published": true},
        {"id": "2", "uuid": DENIED_UUID, "info": "Restricted event", "timestamp": "1700000000", "published": true},
    ])
    .to_string();
    let good_event = json!({
        "Event": {
            "uuid": GOOD_UUID,
            "timestamp": "1700000000",
            "Attribute": [{"type": "domain", "to_ids": true, "value": "bad.example", "timestamp": "1700000000"}]
        }
    })
    .to_string();
    let denial = std::sync::Arc::new(std::sync::Mutex::new(
        json!({"message": "It is not possible to use this Auth key from your IP address"}).to_string(),
    ));
    let denial_srv = denial.clone();
    let srv = TestServer::start(&[MISP_HOST], move |s: &Seen| match s.path.as_str() {
        "/events/index" => Reply::ok(index.clone()).header("content-type", "application/json"),
        p if p == format!("/events/view/{GOOD_UUID}") => {
            Reply::ok(good_event.clone()).header("content-type", "application/json")
        }
        p if p == format!("/events/view/{DENIED_UUID}") => Reply {
            status: 403,
            ..Reply::ok(denial_srv.lock().unwrap().clone()).header("content-type", "application/json")
        },
        _ => Reply::status(404),
    })
    .await;
    let c = core_with(
        Some(&srv),
        Some(json!({"alerts": {"delays": {"feed_provider_down": "0s", "feed_down": "0s"}}})),
    )
    .await;
    let (st, _) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "misp",
            "name": "MISP",
            "module": "misp",
            "config": {"url": format!("https://{MISP_HOST}")},
            "files": [{"match": "*", "feed": {"format": "plain"}}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    wait_until("both feeds created from listing", || async {
        c.state.feeds.provider_feeds("misp").len() == 2 && !c.state.feeds.is_checking("misp")
    })
    .await;
    let provider_feeds = c.state.feeds.provider_feeds("misp");
    let good_feed_id = provider_feeds
        .iter()
        .find(|f| f.file.as_deref() == Some("Open event"))
        .unwrap()
        .id
        .clone();
    let denied_feed_id = provider_feeds
        .iter()
        .find(|f| f.file.as_deref() == Some("Restricted event"))
        .unwrap()
        .id
        .clone();
    let feed_down_key = format!("feed_down:{denied_feed_id}");

    // Wait for the automatic first check after listing to ingest the good feed and raise feed_down
    // on the refused one; both feeds must be idle before the follow-up check so the good feed is
    // included rather than skipped as busy.
    wait_until("good feed ingested and feed_down open", || async {
        runs(&c, &good_feed_id).await >= 1
            && alert_state(&c, &feed_down_key).await.as_deref() == Some("open")
            && !c.state.feeds.is_checking("misp")
            && !c.state.feeds.is_busy(&good_feed_id)
            && !c.state.feeds.is_busy(&denied_feed_id)
    })
    .await;
    assert_eq!(alert_state(&c, "feed_provider_down:misp").await, None);
    let a = c.state.alerts.get_by_key(&feed_down_key).await.unwrap().unwrap();
    assert_eq!(
        a.details["last_error"],
        "the MISP server refused the request (HTTP 403): It is not possible to use this Auth key from your IP address",
        "{}",
        a.details
    );
    assert_eq!(a.count, 1);

    *denial.lock().unwrap() = json!({"message": "Event access revoked"}).to_string();
    common::feeds::check_provider(&c, "misp").await;
    wait_until("feed_down refreshed", || async {
        c.state
            .alerts
            .get_by_key(&feed_down_key)
            .await
            .ok()
            .flatten()
            .and_then(|a| a.details["last_error"].as_str().map(str::to_owned))
            .is_some_and(|e| e.contains("Event access revoked"))
    })
    .await;
    assert_eq!(alert_state(&c, "feed_provider_down:misp").await, None);
    let a = c.state.alerts.get_by_key(&feed_down_key).await.unwrap().unwrap();
    assert_eq!(
        a.details["last_error"],
        "the MISP server refused the request (HTTP 403): Event access revoked"
    );
    assert_eq!(a.count, 1, "refreshed in place without repeating the alert");
}

/// FP3 (providers.md §2 Listing, feeds.md §3 "Editing a feed provider"): `files` edited while a
/// check lists for the old selection: the check stores neither its provider state nor its listing, so
/// the next check lists for the new selection and adds its feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_files_edit_during_a_check_lists_for_the_new_selection() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("lists/a.txt", "a.example\n")]);
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "w", "name": "W", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "lists/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the first listing's feed and its run", || async {
        runs(&c, "w-lists-a").await == 1
    })
    .await;
    settle(&c, "w").await;
    // A head move makes the next check list; its answer is slow.
    {
        let mut r = repo.lock().unwrap();
        r.set(
            2,
            &[
                ("lists/a.txt", "a.example\n"),
                ("lists/c.txt", "c.example\n"),
                ("other/b.txt", "b.example\n"),
            ],
        );
        r.slow_trees = Some(std::time::Duration::from_secs(2));
    }
    srv.clear();
    check_provider(&c, "w").await;
    wait_until("the listing in flight", || async {
        srv.seen().iter().any(github::lists)
    })
    .await;
    // The selection broadens while it runs.
    let mut p = get_json(&c, "/feed-providers/w").await;
    p["files"] = json!([{"match": "**/*.txt", "feed": {"format": "plain"}}]);
    let (st, v) = put(&c, "/feed-providers/w", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    repo.lock().unwrap().slow_trees = None;
    wait_until("the check in flight to end", || async {
        !c.state.feeds.is_checking("w")
    })
    .await;
    settle(&c, "w").await;
    check_provider(&c, "w").await;
    wait_until("the new selection's feed", || async {
        c.state.feeds.def("w-other-b").is_some()
    })
    .await;
}

/// Q6 (feeds.md §3: editing `files` or `exclude` applies them at once; providers.md §2): after a
/// repository over a limit (no listing, its head not read again for a while), a selection
/// edit resets the provider's state, so the next check lists at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_selection_edit_after_a_failed_walk_lists_again_at_once() {
    let (srv, repo) = github::fake().await;
    {
        let files: Vec<(String, String)> = (0..60)
            .map(|n| (format!("dir{n}/a.txt"), "a.example\n".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let mut r = repo.lock().unwrap();
        r.set(1, &refs);
        r.too_large = true;
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "w", "name": "W", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "**/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the failed walk", || async {
        alert_state(&c, "feed_provider_listing_incomplete:w")
            .await
            .as_deref()
            == Some("open")
            && !c.state.feeds.is_checking("w")
    })
    .await;
    repo.lock().unwrap().too_large = false;
    let mut p = get_json(&c, "/feed-providers/w").await;
    p["files"] = json!([{"match": "dir0/*.txt", "feed": {"format": "plain"}}]);
    let (st, v) = put(&c, "/feed-providers/w", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("the edit", || async {
        c.state
            .feeds
            .provider_def("w")
            .is_some_and(|p| p.files[0].pattern == "dir0/*.txt")
    })
    .await;
    // The edit makes the provider due at once; min_interval holds it back, which the test skips.
    c.state.feeds.clear_last_check("w");
    wait_until("the feed of the new selection", || async {
        c.state.feeds.def("w-dir0-a").is_some()
    })
    .await;
    wait_until("listing_incomplete resolved", || async {
        alert_state(&c, "feed_provider_listing_incomplete:w")
            .await
            .as_deref()
            == Some("resolved")
    })
    .await;
}

/// A repository over a limit raises `feed_provider_listing_incomplete` also while a selected file
/// of the stored listing has a detected format but no feed, here past the provider's cap.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_past_the_cap_does_not_hide_an_unfinished_listing() {
    const KEY: &str = "feed_provider_listing_incomplete:w";
    const FILES: &[(&str, &str)] = &[
        ("a.txt", "||a.example^\n||b.example^\n||c.example^\n"),
        ("b.txt", "||d.example^\n||e.example^\n||f.example^\n"),
    ];
    let (srv, repo) = github::fake().await;
    repo.lock().unwrap().set(1, FILES);
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 1}}))).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "w", "name": "W", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "**/*.txt"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the feed under the cap", || async {
        c.state.feeds.provider_feeds("w").len() == 1
    })
    .await;
    settle(&c, "w").await;
    let detected = async || {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_file_formats WHERE provider_id = ?1 AND outcome = 'detected'",
            "w",
        )
        .await
    };
    let check = async || {
        let checks = async || {
            q_i64(
                &c,
                "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1",
                "w",
            )
            .await
        };
        let before = checks().await;
        check_provider(&c, "w").await;
        wait_until("the check", || async { checks().await > before }).await;
        settle(&c, "w").await;
    };
    // The next check probes the file past the cap: a format, no feed.
    check().await;
    assert_eq!(detected().await, 2);
    assert_eq!(c.state.feeds.provider_feeds("w").len(), 1);
    // Nor does a further check change the configuration.
    let generation = *c.state.config.subscribe().borrow();
    check().await;
    assert_eq!(*c.state.config.subscribe().borrow(), generation);
    {
        let mut r = repo.lock().unwrap();
        r.set(2, FILES);
        r.too_large = true;
    }
    srv.clear();
    check().await;
    assert!(srv.seen().iter().any(github::lists));
    assert_eq!(alert_state(&c, KEY).await.as_deref(), Some("open"));
    // The stored listing's selection is applied again, for the feed there is room for now: no listing
    // finished.
    let (st, v) = put(&c, "/settings", json!({"feeds": {"max_per_provider": 2}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    check().await;
    assert_eq!(c.state.feeds.provider_feeds("w").len(), 2);
    assert_eq!(alert_state(&c, KEY).await.as_deref(), Some("open"));
    {
        let mut r = repo.lock().unwrap();
        r.set(3, FILES);
        r.too_large = false;
    }
    check().await;
    assert_eq!(alert_state(&c, KEY).await.as_deref(), Some("resolved"));
}

/// Z2 (feeds.md §3: `files` and `exclude` edits apply at once; providers.md §2): a provider
/// keeps an older head's whole listing while the new head is over a limit (its retry
/// delay running). A selection edit then ends that delay, so the next check reads the new head
/// for the new selection instead of applying it to the obsolete listing.
#[tokio::test(flavor = "multi_thread")]
async fn a_selection_edit_retries_a_failed_walk_despite_an_older_whole_listing() {
    let (srv, repo) = github::fake().await;
    repo.lock().unwrap().set(1, &[("dir0/a.txt", "old.example\n")]);
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "w", "name": "W", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "**/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the first whole listing and its feed's run", || async {
        runs(&c, "w-dir0-a").await == 1
    })
    .await;
    settle(&c, "w").await;
    {
        let files: Vec<(String, String)> = (0..60)
            .map(|n| (format!("dir{n}/a.txt"), "new.example\n".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let mut r = repo.lock().unwrap();
        r.set(2, &refs);
        r.too_large = true;
    }
    check_provider(&c, "w").await;
    wait_until("the failed walk at the new head", || async {
        alert_state(&c, "feed_provider_listing_incomplete:w")
            .await
            .as_deref()
            == Some("open")
            && !c.state.feeds.is_checking("w")
    })
    .await;
    repo.lock().unwrap().too_large = false;
    let mut p = get_json(&c, "/feed-providers/w").await;
    p["files"] = json!([{"match": "dir59/*.txt", "feed": {"format": "plain"}}]);
    let (st, v) = put(&c, "/feed-providers/w", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("the edit", || async {
        c.state
            .feeds
            .provider_def("w")
            .is_some_and(|p| p.files[0].pattern == "dir59/*.txt")
    })
    .await;
    check_provider(&c, "w").await;
    settle(&c, "w").await;
    assert!(
        c.state.feeds.def("w-dir59-a").is_some(),
        "the new selection was applied to the obsolete listing: the new head wasn't read"
    );
}

/// A provider's listing (core.md §12 Feed providers page) with S3 ListObjectsV2 semantics over the
/// stored flat listing, paged (api.md §7): `prefix` + `delimiter=/` gives the files directly under
/// the prefix and the common prefixes (with file and feed counts, nested and root files alike),
/// merged in key order and both counting toward `limit` (100 by default, 1 to 500, else `400`);
/// a prefix nothing is under is empty. A walk inside a big folder across a new listing repeats
/// and skips no entry listed throughout. `q` searches the paths under `prefix`, paged the same
/// way. Bad cursors, delimiters, prefixes and searches are `400`.
#[tokio::test(flavor = "multi_thread")]
async fn a_providers_listing_lists_like_s3_and_pages_through_listing_changes() {
    let (srv, repo) = github::fake().await;
    let big = |i: u32| format!("big/f{i:03}.txt");
    let set = |n: u32, files: &[String]| {
        let body: Vec<(&str, &str)> = files.iter().map(|f| (f.as_str(), "a.example\n")).collect();
        repo.lock().unwrap().set(n, &body);
    };
    let mut first: Vec<String> = [
        "README.md",
        "hosts.txt",
        "adblock/pro.txt",
        "adblock/tif.txt",
        "adblock/sub/deep.txt",
    ]
    .map(String::from)
    .to_vec();
    first.extend((0..105).map(big));
    set(1, &first);
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "pg", "name": "Paged", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "adblock/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let listed = |n: u64| {
        let c = &c;
        async move {
            let s = get_json(c, "/feed-providers/pg/status").await;
            s["listing"]["files"].as_u64() == Some(n) && !c.state.feeds.is_checking("pg")
        }
    };
    wait_until("the first listing", || listed(110)).await;
    let get = |path: String| {
        let c = &c;
        async move {
            let r = ui(c, Method::GET, &format!("/feed-providers/pg/listing{path}"))
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<Value>().await.unwrap())
        }
    };
    let files = |page: &Value| -> Vec<String> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap().to_string())
            .collect()
    };
    let prefixes = |page: &Value| -> Vec<String> {
        page["prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["prefix"].as_str().unwrap().to_string())
            .collect()
    };

    // The root: files and folders, the folders with their counts at any depth.
    let (st, root) = get("?delimiter=/".into()).await;
    assert_eq!(st, StatusCode::OK, "{root}");
    assert_eq!(files(&root), ["README.md", "hosts.txt"]);
    assert_eq!(
        root["prefixes"],
        json!([
            {"prefix": "adblock/", "files": 3, "feeds": 2},
            {"prefix": "big/", "files": 105, "feeds": 0},
        ])
    );
    assert_eq!(root["next_cursor"], Value::Null);
    assert_eq!(root["listing"], json!({"files": 110, "whole": true}));
    // Prefixes and files merge in key order and both count toward the limit.
    let (_, r1) = get("?delimiter=/&limit=2".into()).await;
    assert_eq!(r1["total"], 4);
    assert_eq!(
        (files(&r1), prefixes(&r1)),
        (vec!["README.md".into()], vec!["adblock/".into()])
    );
    let cur = r1["next_cursor"].as_str().unwrap();
    let (_, r2) = get(format!("?delimiter=/&limit=2&cursor={cur}")).await;
    assert_eq!(r2["total"], 4);
    assert_eq!(
        (files(&r2), prefixes(&r2)),
        (vec!["hosts.txt".into()], vec!["big/".into()])
    );
    assert_eq!(r2["next_cursor"], Value::Null);
    let item_summary = |page: &Value| -> Vec<Value> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                json!({
                    "file": f["file"],
                    "selected": f["selected"],
                    "feed": f["feed"],
                    "no_feed": f["no_feed"],
                })
            })
            .collect()
    };
    // A folder, a nested one, a trailing-slash-less prefix, no delimiter, an unknown folder.
    let (_, ad) = get("?prefix=adblock/&delimiter=/".into()).await;
    assert_eq!(
        item_summary(&ad),
        vec![
            json!({"file": "adblock/pro.txt", "selected": true, "feed": "pg-adblock-pro", "no_feed": null}),
            json!({"file": "adblock/tif.txt", "selected": true, "feed": "pg-adblock-tif", "no_feed": null}),
        ]
    );
    assert_eq!(
        ad["prefixes"],
        json!([{"prefix": "adblock/sub/", "files": 1, "feeds": 0}])
    );
    let (_, sub) = get("?prefix=adblock/sub/&delimiter=/".into()).await;
    assert_eq!(
        item_summary(&sub),
        vec![json!({"file": "adblock/sub/deep.txt", "selected": false, "feed": null, "no_feed": null})]
    );
    assert_eq!(sub["prefixes"], json!([]));
    let (_, flat) = get("?prefix=adblock/".into()).await;
    assert_eq!(
        (files(&flat), prefixes(&flat).len()),
        (
            vec![
                "adblock/pro.txt".into(),
                "adblock/sub/deep.txt".into(),
                "adblock/tif.txt".into()
            ],
            0
        ),
        "no delimiter: every file under the prefix"
    );
    let (st, none) = get("?prefix=nope/&delimiter=/".into()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(none["total"], 0);
    assert_eq!(
        (none["items"].clone(), none["prefixes"].clone()),
        (json!([]), json!([]))
    );

    // 400s, the largest page, an unknown provider.
    // Each bad value alone, so the handler's own check refuses it (a repeated parameter is
    // refused before it runs); `limit=x` and `cursor=%FF` don't parse at all.
    for (bad, why) in [
        ("limit=0".to_string(), "limit: 1 to 500"),
        ("limit=501".into(), "limit: 1 to 500"),
        ("limit=x".into(), ""),
        ("cursor=!!".into(), "bad cursor"),
        ("cursor=%FF".into(), ""),
        ("delimiter=-".into(), "delimiter: only /"),
        (
            format!("prefix={}", "p".repeat(4097)),
            "prefix: at most 4096 bytes",
        ),
        (format!("q={}", "x".repeat(257)), "q: at most 256 characters"),
        ("status=new".into(), ""),
    ] {
        let (st, v) = get(format!("?{bad}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
        let msg = v["error"]["message"].as_str().unwrap_or_default();
        assert!(msg.contains(why), "{bad}: {v}");
    }
    let (st, v) = get("?prefix=adblock/&delimiter=".into()).await;
    assert_eq!(
        (st, files(&v).len(), prefixes(&v).len()),
        (StatusCode::OK, 3, 0),
        "an empty delimiter is none, as in S3: {v}"
    );
    let (st, v) = get("?prefix=big/&limit=500".into()).await;
    assert_eq!((st, files(&v).len()), (StatusCode::OK, 105), "{v}");
    let (st, v) = get(format!("?prefix={}&delimiter=/", "p".repeat(4096))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // The listing is read at `listing`; `files` (the selection setting's name) takes only
    // Add as feed's POST.
    let r = ui(&c, Method::GET, "/feed-providers/pg/files")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    let r = ui(&c, Method::GET, "/feed-providers/nope/listing")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Inside the big folder: 100 by default, then the rest.
    let (_, b1) = get("?prefix=big/&delimiter=/".into()).await;
    assert_eq!(files(&b1).len(), 100);
    let cur = b1["next_cursor"].as_str().unwrap();
    let (_, b2) = get(format!("?prefix=big/&delimiter=/&cursor={cur}")).await;
    assert_eq!(files(&b2), (100..105).map(big).collect::<Vec<_>>());
    assert_eq!(b2["next_cursor"], Value::Null);

    // A walk at 40: after the first page a new listing drops a file already returned (f010) and
    // one not reached yet (f050), and adds one before the cursor (big/a.txt), one just after it
    // (f0395) and a folder past it (big/new/), which a later page brings.
    let (_, w1) = get("?prefix=big/&delimiter=/&limit=40".into()).await;
    assert_eq!(files(&w1), (0..40).map(big).collect::<Vec<_>>());
    let mut cursor = w1["next_cursor"].as_str().unwrap().to_string();
    let mut second: Vec<String> = first
        .iter()
        .filter(|f| **f != big(10) && **f != big(50))
        .cloned()
        .collect();
    second.extend(["big/a.txt", "big/f0395.txt", "big/new/x.txt"].map(String::from));
    set(2, &second);
    check_provider(&c, "pg").await;
    wait_until("the new listing", || listed(111)).await;
    let (mut walked, mut walked_prefixes, mut pages) = (files(&w1), Vec::new(), 1);
    loop {
        let (st, page) = get(format!("?prefix=big/&delimiter=/&limit=40&cursor={cursor}")).await;
        assert_eq!(st, StatusCode::OK, "{page}");
        let (f, p) = (files(&page), prefixes(&page));
        assert!(!f.is_empty() || !p.is_empty(), "{page}");
        assert!(f.len() + p.len() <= 40, "{page}");
        walked.extend(f);
        walked_prefixes.extend(p);
        pages += 1;
        match page["next_cursor"].as_str() {
            Some(next) => cursor = next.to_string(),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    let mut want: Vec<String> = (0..40).map(big).collect();
    want.push("big/f0395.txt".into());
    want.extend((40..105).filter(|i| *i != 50).map(big));
    assert_eq!(
        walked, want,
        "each file listed throughout exactly once, in order; f050 went before it was reached"
    );
    assert_eq!(walked_prefixes, ["big/new/"]);
    let (_, root) = get("?delimiter=/".into()).await;
    assert_eq!(
        root["prefixes"][1],
        json!({"prefix": "big/", "files": 106, "feeds": 0})
    );

    // `q`: case-insensitive, under the prefix, files only, paged like the rest.
    let (_, v) = get("?q=readme".into()).await;
    assert_eq!(files(&v), ["README.md"]);
    let (_, v) = get("?q=DEEP&delimiter=/".into()).await;
    assert_eq!(
        (files(&v), prefixes(&v).len()),
        (vec!["adblock/sub/deep.txt".into()], 0),
        "no grouping"
    );
    let (_, v) = get("?q=txt&prefix=adblock/".into()).await;
    assert_eq!(v["total"], 3);
    assert_eq!(files(&v).len(), 3);
    let (_, s1) = get("?q=F1&limit=3".into()).await;
    assert_eq!(files(&s1), [big(100), big(101), big(102)]);
    let cur = s1["next_cursor"].as_str().unwrap();
    let (_, s2) = get(format!("?q=F1&limit=3&cursor={cur}")).await;
    assert_eq!(s2["total"], 5);
    assert_eq!(files(&s2), [big(103), big(104)]);
    assert_eq!(s2["next_cursor"], Value::Null);
    let (st, v) = get(format!("?q={}", "x".repeat(256))).await;
    assert_eq!((st, files(&v).len()), (StatusCode::OK, 0), "{v}");
    settle(&c, "pg").await;
}

/// No file name is empty (providers.md §3): a `files` entry `""` is refused for every module
/// (`empty_file`), as is Add as feed with `""`; an http provider's one file is `response`. The
/// stored-listing reader drops an empty path a row still holds. The search lowercases Unicode
/// on both sides.
#[tokio::test(flavor = "multi_thread")]
async fn no_file_name_is_empty_and_search_lowercases_unicode() {
    let c = core_with(None, None).await;
    let codes = |v: &Value| -> Vec<String> {
        v["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["code"].as_str().map(str::to_string))
            .collect()
    };
    for (module, config) in [
        ("http", json!({"url": "https://lists.example/a.txt"})),
        ("github", json!({"owner": "o", "repo": "r"})),
    ] {
        for blank in ["", " "] {
            let (st, v) = post(
                &c,
                "/feed-providers",
                json!({"id": "e", "name": "E", "module": module, "enabled": false, "config": config,
                       "files": [{"match": blank, "feed": {"format": "plain"}}]}),
            )
            .await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{module} {blank:?}: {v}");
            assert_eq!(codes(&v), ["empty_file"], "{module} {blank:?}: {v}");
        }
    }
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "e", "name": "E", "module": "http", "enabled": false,
               "config": {"url": "https://lists.example/a.txt"},
               "files": [{"match": "a.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(
        codes(&v),
        ["bad_file"],
        "an http provider's one file is response: {v}"
    );
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "dp", "name": "Declared", "module": "github", "enabled": false,
               "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "**/*.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/dp/files",
        json!({"file": "", "feed": {"format": "plain"}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(codes(&v), ["empty_file"], "{v}");
    // A stored listing holding an empty or blank path (written before the rule): never shown or
    // counted.
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT OR IGNORE INTO feed_provider_state(provider_id) VALUES ('dp')",
                [],
            )?;
            db.execute(
                "UPDATE feed_provider_state SET listing_json = ?1 WHERE provider_id = 'dp'",
                [r#"{"files": ["", "  ", "x.txt", "docs/École.txt"], "whole": true}"#],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let all = get_json(&c, "/feed-providers/dp/listing").await;
    let files: Vec<&str> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["docs/École.txt", "x.txt"], "{all}");
    assert_eq!(all["listing"], json!({"files": 2, "whole": true}));
    let status = get_json(&c, "/feed-providers/dp/status").await;
    assert_eq!(status["listing"]["files"], 2, "{status}");
    // `éCOLE` finds `École.txt`: each character lowercased, Unicode, on both sides.
    let found = get_json(&c, "/feed-providers/dp/listing?q=%C3%A9COLE").await;
    assert_eq!(found["items"][0]["file"], "docs/École.txt", "{found}");
    assert_eq!(found["items"].as_array().unwrap().len(), 1, "{found}");
}

/// No file name is blank: a fresh listing's blank path (a git tree may hold one) is no file:
/// `**` adds no feed for it, and the listing shows none.
#[tokio::test(flavor = "multi_thread")]
async fn a_listings_blank_path_is_no_file() {
    let (srv, repo) = github::fake().await;
    repo.lock()
        .unwrap()
        .set(1, &[(" ", "blank.example\n"), ("a.txt", "a.example\n")]);
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "bl", "name": "BL", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "**", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the listing's feed", || async {
        !c.state.feeds.provider_feeds("bl").is_empty() && !c.state.feeds.is_checking("bl")
    })
    .await;
    let files: Vec<Option<String>> = c
        .state
        .feeds
        .provider_feeds("bl")
        .into_iter()
        .map(|f| f.file)
        .collect();
    assert_eq!(files, [Some("a.txt".to_string())]);
    let listing = get_json(&c, "/feed-providers/bl/listing").await;
    assert_eq!(listing["items"].as_array().unwrap().len(), 1, "{listing}");
    assert_eq!(listing["listing"]["files"], 1, "{listing}");
}

/// Adds `n` disabled manual feeds straight to the configuration (filler toward the feed limit).
async fn fill_feeds(c: &Core, n: i64) {
    c.state
        .config
        .change(move |tx| {
            for i in 0..n {
                let f = picket_core::config::model::FeedDef {
                    id: format!("filler-{i}"),
                    name: format!("Filler {i}"),
                    enabled: false,
                    ..Default::default()
                };
                picket_core::config::store::write_feed(tx, &f)
                    .map_err(picket_core::error::CoreError::Other)?;
                picket_core::feeds::store::new_source_gen(tx, &f.id)
                    .map_err(|e| picket_core::error::CoreError::Other(e.into()))?;
            }
            Ok(())
        })
        .await
        .unwrap();
}

async fn feed_count(c: &Core) -> i64 {
    q_i64(c, "SELECT count(*) FROM feeds WHERE ?1 = ?1", "").await
}

/// #1440: more than a thousand new feeds waiting at once are all announced in one pass and all
/// listed for review.
#[tokio::test(flavor = "multi_thread")]
async fn every_waiting_new_feed_is_announced_and_listed_for_review() {
    const NEW: usize = 1_100;
    let c = core_with(None, None).await;
    fill_feeds(&c, NEW as i64).await;
    // The feeds' reload after the commit resolves a disabled feed's `feed_added`: let it finish.
    let generation = *c.state.config.subscribe().borrow();
    wait_until("the fillers' reload", || async {
        c.state.feeds.config_seen().get() >= generation
    })
    .await;
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_state SET added_pending = 1 WHERE feed_id LIKE 'filler-%'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::feeds::select::announce(&c.state).await;
    let review = get_json(&c, "/feed-providers-review").await;
    let listed = review
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["feed"].as_str().is_some_and(|f| f.starts_with("filler-")))
        .count();
    assert_eq!(listed, NEW);
    let waiting = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE added_pending = 1 AND ?1 = ?1",
        "",
    )
    .await;
    assert_eq!(waiting, 0);
}

/// #72: feeds core creates for selected files never take the configuration past its feed limit
/// (the one a restore enforces): not a fixed-file `http` provider's save, not a listing of many
/// files, with manual feeds and other providers taking the slots. The files skipped for lack of
/// room raise one deduplicated operational warning per provider, with the limit, the feeds in
/// use, how many were skipped and a bounded sample, distinct from the per-provider cap's; freed
/// room gives the skipped files their feeds and resolves it; the configuration exports and
/// restores.
#[tokio::test(flavor = "multi_thread")]
async fn auto_created_feeds_stay_within_the_feed_limit() {
    const LIMIT: i64 = 2048;
    let c = core_with(None, Some(json!({"feeds": {"max_per_provider": 50}}))).await;
    let have = feed_count(&c).await;
    // Two slots left.
    fill_feeds(&c, LIMIT - 2 - have).await;
    let http = |id: &str| {
        json!({"id": id, "name": id, "module": "http", "enabled": false,
               "config": {"url": format!("https://lists.example/{id}.txt")},
               "files": [{"match": "response", "feed": {"format": "adblock"}}]})
    };
    // Just below the limit: each fixed-file provider's save creates its feed.
    for id in ["a", "b"] {
        let (st, v) = post(&c, "/feed-providers", http(id)).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        assert_eq!(v["feeds_added"], json!([id]), "{v}");
    }
    assert_eq!(feed_count(&c).await, LIMIT);
    // At the limit: the provider is saved, its file gets no feed, and the save says why.
    let (st, v) = post(&c, "/feed-providers", http("c")).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert!(v.get("feeds_added").is_none(), "{v}");
    assert!(
        v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "feed_limit" && w["field"] == "files"),
        "{v}"
    );
    assert_eq!(feed_count(&c).await, LIMIT, "never past the limit");
    wait_until("the limit warning", || async {
        alert_state(&c, "feed_limit_reached:c").await.as_deref() == Some("open")
    })
    .await;
    let a = c
        .state
        .alerts
        .get_by_key("feed_limit_reached:c")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            serde_json::to_value(a.alert_type).unwrap(),
            serde_json::to_value(a.severity).unwrap(),
            a.kind.as_str(),
            a.feed_provider.as_deref()
        ),
        (
            json!("operational"),
            json!("warning"),
            "feed_limit_reached",
            Some("c")
        )
    );
    assert_eq!(
        (
            &a.details["limit"],
            &a.details["feeds"],
            &a.details["skipped"],
            &a.details["files"]
        ),
        (&json!(LIMIT), &json!(LIMIT), &json!(1), &json!(["response"])),
        "{}",
        a.details
    );
    assert!(
        a.details["guidance"]
            .as_str()
            .unwrap()
            .contains("Delete feeds you don't use")
    );
    // It isn't the per-provider cap's alert.
    assert_eq!(alert_state(&c, "feed_added:provider:c").await, None);
    // A provider that lists files: a listing of three files with one slot freed creates one
    // feed and skips two; repeated saves don't raise the warning again.
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "enabled": false,
               "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock", "category": "mixed"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_provider_state SET listing_json = ?1 WHERE provider_id = 'hz'",
                [r#"{"files": ["1.txt", "2.txt", "3.txt"], "whole": true}"#],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // Freeing a slot (a filler deleted) gives it to the provider skipped first, in id order: c.
    let r = ui(&c, Method::DELETE, "/feeds/filler-0")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    assert_eq!(feed_count(&c).await, LIMIT);
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feeds WHERE provider_id = ?1", "c").await,
        1,
        "freed room goes to the skipped file"
    );
    wait_until("c's warning to resolve", || async {
        alert_state(&c, "feed_limit_reached:c").await.as_deref() == Some("resolved")
    })
    .await;
    // The listing applied with no room: three files skipped.
    let hz = get_json(&c, "/feed-providers/hz").await;
    for _ in 0..2 {
        let (st, v) = put(&c, "/feed-providers/hz", hz.clone()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
    }
    assert_eq!(feed_count(&c).await, LIMIT);
    wait_until("hz's warning", || async {
        alert_state(&c, "feed_limit_reached:hz").await.as_deref() == Some("open")
    })
    .await;
    let a = c
        .state
        .alerts
        .get_by_key("feed_limit_reached:hz")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.count, 1, "repeated checks don't raise it again");
    assert_eq!(a.details["skipped"], json!(3), "{}", a.details);
    assert_eq!(a.details["files"], json!(["1.txt", "2.txt", "3.txt"]));
    // Two slots freed: two of the three files get feeds, the warning's details follow.
    for f in ["filler-1", "filler-2"] {
        let r = ui(&c, Method::DELETE, &format!("/feeds/{f}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    }
    assert_eq!(feed_count(&c).await, LIMIT);
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feeds WHERE provider_id = ?1", "hz").await,
        2
    );
    wait_until("hz's warning updated", || async {
        c.state
            .alerts
            .get_by_key("feed_limit_reached:hz")
            .await
            .unwrap()
            .is_some_and(|a| a.details["skipped"] == json!(1) && a.count == 1)
    })
    .await;
    assert_eq!(
        alert_state(&c, "feed_limit_reached:hz").await.as_deref(),
        Some("open")
    );
    let a = c
        .state
        .alerts
        .get_by_key("feed_limit_reached:hz")
        .await
        .unwrap()
        .unwrap();
    assert!(
        a.title.contains(": 1 selected files"),
        "the title follows: {}",
        a.title
    );
    // A manual feed at the limit is refused as before.
    let (st, v) = post(
        &c,
        "/feeds",
        json!({"id": "m", "name": "M", "format": "plain", "category": "mixed"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    // A fixed-file provider (it never lists) saved at the limit.
    let (st, v) = post(&c, "/feed-providers", http("d")).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("d's warning", || async {
        alert_state(&c, "feed_limit_reached:d").await.as_deref() == Some("open")
    })
    .await;
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feeds WHERE ?1 = ?1", "").await,
        LIMIT
    );
    // Room freed later still goes to d.
    let r = ui(&c, Method::DELETE, "/feeds/filler-3")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feeds WHERE provider_id = ?1", "d").await,
        1,
        "freed room goes to d"
    );
}

/// #72: the per-provider cap still applies on its own, under the feed limit: a provider past
/// `feeds.max_per_provider` skips its files into the cap's alert, not the limit's.
#[tokio::test(flavor = "multi_thread")]
async fn the_per_provider_cap_is_not_the_feed_limit() {
    let c = core_with(None, Some(json!({"feeds": {"max_per_provider": 1}}))).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "enabled": false,
               "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock", "category": "mixed"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_provider_state SET listing_json = ?1 WHERE provider_id = 'hz'",
                [r#"{"files": ["1.txt", "2.txt"], "whole": true}"#],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let hz = get_json(&c, "/feed-providers/hz").await;
    let (st, v) = put(&c, "/feed-providers/hz", hz).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "feed_cap"),
        "{v}"
    );
    assert!(
        !v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "feed_limit"),
        "{v}"
    );
    wait_until("the cap alert", || async {
        alert_state(&c, "feed_added:provider:hz").await.as_deref() == Some("open")
    })
    .await;
    assert_eq!(alert_state(&c, "feed_limit_reached:hz").await, None);
}

/// A provider that selects more files than it may have feeds: ignoring one, or removing a feed, adds
/// none and is taken. Adding one more isn't.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_over_its_cap_takes_edits_that_add_no_feed() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        let files = ["1.txt", "2.txt", "3.txt", "4.txt", "x.lst"];
        r.set(1, &files.map(|f| (f, "||a.example^\n")));
        r.commits = vec![commit("2026-01-01T00:00:00Z", false)];
    }
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 1}}))).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the one feed", || async { feed_ids(&c) == ["hz-1"] }).await;
    settle(&c, "hz").await;
    let apply = async |body: Value| post(&c, "/feed-providers/hz/files/apply", body).await;
    let (st, v) = apply(json!({"add": [{"file": "x.lst", "feed": {"format": "adblock"}}]})).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("provider_cap"), "{v}");
    let (st, v) = apply(json!({"ignore": ["4.txt"]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = apply(json!({"remove": ["hz-1"]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

/// A provider created again under a deleted one's id has none of its checks, and its activity shows
/// the time in between.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_created_again_starts_without_the_deleted_ones_checks() {
    let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    let def = json!({"id": "hz", "name": "HZ", "module": "http", "enabled": false,
                     "config": {"url": "https://lists.example/a.txt"}, "files": []});
    let (st, v) = post(&c, "/feed-providers", def.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let now = time.now();
    let at = |min: i64| picket_api::time::format_micros(&(now + jiff::SignedDuration::from_mins(min)));
    let t = at(-90);
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO feed_provider_checks(provider_id, t, cause, ok, error) VALUES ('hz', ?1, 'trigger', 0, 'old')",
                [t],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let r = ui(&c, Method::DELETE, "/feed-providers/hz")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, v) = post(&c, "/feed-providers", def).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let sql = "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1";
    assert_eq!(q_i64(&c, sql, "hz").await, 0);
    // The three changes, spread over the last hours.
    let times = [at(-180), at(-120), at(-60)];
    c.state
        .db
        .write(move |db| {
            let sql = "UPDATE config_changes SET at = ?1 WHERE id = (SELECT id FROM config_changes
                         WHERE entity = 'feed_provider' AND entity_id = 'hz' ORDER BY id LIMIT 1 OFFSET ?2)";
            for (i, t) in times.iter().enumerate() {
                db.execute(sql, (t, i64::try_from(i)?))?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let path = format!("/feed-providers/hz/activity?from={}&to={}", at(-240), at(0)).replace(':', "%3A");
    let a = get_json(&c, &path).await;
    let spans: Vec<_> = a["states"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        spans,
        ["not_created", "disabled", "not_created", "disabled"],
        "{a}"
    );
}

/// #194: a file added again without settings takes its module's defaults
/// (`alphamountain_threat_1000`'s `plain`, `http`'s `adblock`), and settings given without a
/// format keep the module's; a format the module doesn't write is refused, not replaced. The
/// modules listing says which formats each module's feeds may take.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_added_without_settings_takes_its_modules_defaults() {
    let c = core_with(None, None).await;
    let mods = get_json(&c, "/download-modules").await;
    let module = |id: &str| {
        mods.as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(module("alphamountain_threat_1000")["formats"], json!(["plain"]));
    assert_eq!(
        module("alphamountain_threat_1000")["default_feed"],
        json!({"format": "plain"})
    );
    assert_eq!(
        module("emerging_threats")["formats"],
        json!(["suricata", "plain"])
    );
    assert_eq!(
        module("emerging_threats")["default_feed"],
        json!({"format": "suricata"})
    );
    assert_eq!(
        module("http")["formats"],
        json!(["adblock", "hosts", "plain", "suricata", "misp-warninglist"])
    );
    // Their files' formats are detected.
    assert_eq!(module("http")["default_feed"], json!({}));
    assert_eq!(module("github")["default_feed"], json!({}));
    assert_eq!(module("misp")["formats"], json!(["plain"]));
    assert_eq!(
        module("misp")["default_feed"],
        json!({"format": "plain", "format_options": {"domains_as": "exact", "bare_ips": "keep"}})
    );

    let delete = |id: &'static str| {
        let c = &c;
        async move {
            let r = ui(c, Method::DELETE, &format!("/feeds/{id}"))
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
        }
    };
    let am = json!({"id": "am", "name": "am", "module": "alphamountain_threat_1000", "enabled": false, "config": {}});
    let (st, v) = post(&c, "/feed-providers", am).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert_eq!(get_json(&c, "/feeds/am").await["format"], "plain");
    // Deleting the feed excludes its file; adding the file again brings it back in the module's
    // format, with settings that give none too.
    let file = "community-threat-1000";
    for (settings, category) in [
        (json!({}), "mixed"),
        (json!({"category": "security"}), "security"),
    ] {
        delete("am").await;
        let body = json!({"file": file, "feed": settings});
        let (st, v) = post(&c, "/feed-providers/am/files", body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["feeds_added"], json!(["am"]), "{v}");
        let f = get_json(&c, "/feeds/am").await;
        assert_eq!(
            (f["format"].as_str(), f["category"].as_str()),
            (Some("plain"), Some(category)),
            "{f}"
        );
    }
    // An explicit format the module doesn't write is refused, and nothing changes.
    delete("am").await;
    let (st, v) = post(
        &c,
        "/feed-providers/am/files",
        json!({"file": file, "feed": {"format": "adblock"}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("format_not_supported"), "{v}");
    // A module that serves any list has no format of its own: the file has to show one.
    let hp = json!({"id": "hp", "name": "hp", "module": "http", "enabled": false,
                    "config": {"url": "https://lists.example/hp.txt"}});
    let (st, v) = post(&c, "/feed-providers", hp).await;
    assert_eq!((st, v.get("feeds_added")), (StatusCode::CREATED, None), "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/hp/files",
        json!({"file": "response", "feed": {"format": "hosts"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get_json(&c, "/feeds/hp").await["format"], "hosts");
}

async fn newest_run(c: &Core, feed: &str) -> Value {
    get_json(c, &format!("/feeds/{feed}/runs?limit=1")).await["items"][0].clone()
}

/// The bodies and formats of lists added by URL alone.
const DETECTED: [(&str, &str, &str, &str, &str); 5] = [
    (
        "names",
        "# Format: domains; version=1\n0-0-1.xyz\nx.0-0-1.xyz\ngithub.io\n77.83.39.188\n",
        "plain",
        "subdomains",
        "ignore",
    ),
    (
        "mixed",
        "//Format: AdGuard Home / AdGuard DNS blocklist\ngihub.com\n77.83.39.188\n||ads.example.com^\n\
         ||heroagigo.com^$all\n||cloudflare.com^$important,all\n||cloudflare.net^$important,all\n\
         ||cloudflare.org^$important,all\n||xn--2022kirazhesapavantajlari-1p5o.ml^\n",
        "adblock",
        "subdomains",
        "ignore",
    ),
    ("hosts", "0.0.0.0 ads.example.com\n", "hosts", "exact", ""),
    (
        "globs",
        "ad*.bigmir.net\nad.*.tbn.ru\n*.exaapi.com\n(^|\\.)gvgmall\\.com$\n",
        "plain",
        "subdomains",
        "ignore",
    ),
    (
        "ips",
        "192.0.2.1\n198.51.100.0/24\n",
        "plain",
        "subdomains",
        "keep",
    ),
];

/// A list added by its URL is read as what it is: the first check detects the format from the whole
/// file, the feed stores how it reads names and addresses, and the listing shows what was found.
#[tokio::test(flavor = "multi_thread")]
async fn a_url_without_a_format_is_detected_from_the_file() {
    let srv = TestServer::start(&["lists.example"], move |s: &Seen| {
        let body = DETECTED
            .iter()
            .find(|d| s.path == format!("/{}.txt", d.0))
            .map(|d| d.1);
        match (body, s.path.as_str()) {
            (Some(b), _) => Reply::ok(b),
            (None, "/unclear.txt") => Reply::ok("0.0.0.0 a.example.com\nb.example.com\n"),
            _ => Reply::status(404),
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    for id in DETECTED.map(|d| d.0).into_iter().chain(["unclear"]) {
        let (st, v) = post(
            &c,
            "/feed-providers-add-url",
            json!({"url": format!("https://lists.example/{id}.txt"), "provider": id}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        // The reply names the feed if its first check has added it by then.
        assert_eq!(v["provider"], id, "{v}");
        assert!(v["feed"].is_null() || v["feed"] == id, "{v}");
    }
    for (id, _, format, domains_as, bare_ips) in DETECTED {
        wait_until("the detected feed", || async {
            c.state.feeds.def(id).is_some() && !newest_run(&c, id).await.is_null()
        })
        .await;
        let v = get_json(&c, &format!("/feeds/{id}/resolved")).await;
        let mut options = json!({"domains_as": domains_as, "literal_punycode": true});
        if format == "adblock" {
            options["all_as_dns"] = json!(true);
            options["important_all_as_dns"] = json!(false);
        }
        if !bare_ips.is_empty() {
            options["bare_ips"] = json!(bare_ips);
        }
        assert_eq!(
            (&v["stored"]["format"], &v["stored"]["format_options"]),
            (&json!(format), &options),
            "{id}"
        );
    }
    let run = newest_run(&c, "names").await;
    assert_eq!(run["status"], "accepted", "{run}");
    assert_eq!(run["parse"]["warnings"], json!({"BareIp": 1}));
    assert_eq!(
        run["parse"]["bare_names"],
        json!({"names": 2, "suffixes": 1, "samples": ["0-0-1.xyz", "x.0-0-1.xyz"], "suffix_samples": ["github.io"]})
    );
    // The mixed list blocks four names in DNS. Its comment is no rule, and its `$important,all` rules
    // stay in browsers until someone turns them on.
    let run = newest_run(&c, "mixed").await;
    assert_eq!(run["status"], "accepted", "{run}");
    assert_eq!(
        (
            &run["added"]["dns"],
            &run["parse"]["entries"],
            &run["parse"]["warnings"]
        ),
        (
            &json!(4),
            &json!({"dns": 4, "ip": 0, "browser": 4}),
            &json!({"BareIp": 1})
        ),
        "{run}"
    );
    let open: Vec<String> = picket_core::feeds::testkit::records(&c.state, "mixed")
        .into_iter()
        .filter(|r| r.is_open())
        .map(|r| r.key)
        .collect();
    assert!(open.contains(&"com.heroagigo".to_string()), "{open:?}");
    assert!(!open.iter().any(|k| k.contains("cloudflare")), "{open:?}");
    let file = &get_json(&c, "/feed-providers/mixed/listing").await["items"][0];
    assert_eq!(
        file["previews"][0]["parse"]["all_rules"],
        json!({"names": 1, "important": 3, "samples": ["heroagigo.com"],
               "important_samples": ["cloudflare.com", "cloudflare.net", "cloudflare.org"]}),
        "{file}"
    );
    let file = &get_json(&c, "/feed-providers/names/listing").await["items"][0];
    assert_eq!(file["previews"][0]["format"], "plain", "{file}");
    assert_eq!(file["previews"][0]["parse"]["bare_ips"], 1, "{file}");

    // A format that is given is taken; what the first file shows decides on its addresses.
    for (id, path, bare_ips) in [("given-ips", "ips", "keep"), ("given-names", "names", "ignore")] {
        let url = format!("https://lists.example/{path}.txt?{id}");
        let body = json!({"url": url, "provider": id, "feed": {"format": "plain"}});
        let (st, v) = post(&c, "/feed-providers-add-url", body).await;
        assert_eq!((st, v["feed"].as_str()), (StatusCode::OK, Some(id)), "{v}");
        wait_until("the first run", || async {
            !newest_run(&c, id).await.is_null() && !c.state.feeds.is_busy(id)
        })
        .await;
        assert_eq!(newest_run(&c, id).await["status"], "accepted");
        let v = get_json(&c, &format!("/feeds/{id}/resolved")).await;
        assert_eq!(
            v["stored"]["format_options"],
            json!({"domains_as": "subdomains", "literal_punycode": true, "bare_ips": bare_ips}),
            "{id}"
        );
    }

    let globs = &get_json(&c, "/feed-providers/globs/listing").await["items"][0]["previews"][0];
    assert_eq!(
        (&globs["parse"]["errors"], &globs["parse"]["entries"]["dns"]),
        (&json!(0), &json!(4)),
        "{globs}"
    );
    assert_eq!(
        globs["parse"]["bare_names"]["samples"],
        json!(["ad*.bigmir.net", "ad.*.tbn.ru", "*.exaapi.com"])
    );

    wait_until("the probe", || async {
        get_json(&c, "/feed-providers/unclear/listing").await["items"][0]["detect_outcome"] == "ambiguous"
    })
    .await;
    let file = &get_json(&c, "/feed-providers/unclear/listing").await["items"][0];
    assert_eq!(file["detect_candidates"], json!(["adblock", "hosts", "plain"]));
    assert_eq!(file["previews"].as_array().unwrap().len(), 3, "{file}");
    assert!(c.state.feeds.def("unclear").is_none());

    // The check that detects the format gives the new feed the file it read, and no check is due soon
    // to read it again. The module's probe for `Range` support asks for the head alone.
    let downloads = |path: &str| {
        let seen = srv.seen();
        seen.iter()
            .filter(|s| s.path == path && s.query.is_none() && s.header("range").is_none())
            .count()
    };
    for id in DETECTED.map(|d| d.0).into_iter().chain(["unclear"]) {
        settle(&c, id).await;
        assert_eq!(downloads(&format!("/{id}.txt")), 1, "{id}");
        let checks = "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1";
        assert_eq!(q_i64(&c, checks, id).await, 1, "{id}");
        if id != "unclear" {
            assert_eq!(common::feeds::checks(&c, id).await, 1, "{id}");
        }
        let status = get_json(&c, &format!("/feed-providers/{id}/status")).await;
        let time = |k: &str| status[k].as_str().unwrap().parse::<Timestamp>().unwrap();
        let wait = time("next_check") - time("last_check");
        assert!(wait.as_secs() > 5 * 60, "{id}: {status}");
    }
    let staged = std::fs::read_dir(c.state.data_dir.join("staging")).map_or(0, Iterator::count);
    assert_eq!(staged, 0, "a list without a feed leaves no download behind");
}

/// The preview of a file reads it with the options its `files` entry sets, as the feed added from it
/// does. Once an edit of the entry changes them, the stored preview is no longer shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_preview_has_the_format_options_of_the_files_entry() {
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| {
        Reply::ok("||ads.example.com^$all\nplain.example.org\n")
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let options = json!({"all_as_dns": false, "domains_as": "exact"});
    let provider = json!({"id": "p", "name": "p", "module": "http",
                          "config": {"url": "https://lists.example/list.txt"},
                          "files": [{"match": "response", "feed": {"format_options": options}}]});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the feed", || async { c.state.feeds.def("p").is_some() }).await;
    settle(&c, "p").await;
    let previews =
        || async { get_json(&c, "/feed-providers/p/listing").await["items"][0]["previews"].clone() };
    let preview = previews().await[0].clone();
    let feed = get_json(&c, "/feeds/p/resolved").await;
    assert_eq!(feed["stored"]["format_options"]["all_as_dns"], false, "{feed}");
    assert_eq!(preview["format"], "adblock", "{preview}");
    for option in ["all_as_dns", "domains_as", "literal_punycode", "bare_ips"] {
        assert_eq!(
            preview["format_options"][option], feed["stored"]["format_options"][option],
            "{option}: {preview}"
        );
    }
    let run = newest_run(&c, "p").await;
    assert_eq!(preview["parse"]["entries"], run["parse"]["entries"]);

    let mut p = get_json(&c, "/feed-providers/p").await;
    p["files"][0]["feed"]["format_options"]["all_as_dns"] = json!(true);
    let (st, v) = put(&c, "/feed-providers/p", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(previews().await, json!([]));
}

/// A list that can't be read fails its provider's check and adds nothing; the check that reads it
/// adds its feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_url_that_fails_at_first_is_detected_once_it_answers() {
    let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let answers = up.clone();
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| {
        if answers.load(std::sync::atomic::Ordering::SeqCst) {
            Reply::ok("||ads.example.com^\n")
        } else {
            Reply::status(500)
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let body = json!({"url": "https://lists.example/late.txt", "provider": "late"});
    let (st, v) = post(&c, "/feed-providers-add-url", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("the failed check", || async {
        get_json(&c, "/feed-providers/late/status").await["failing_since"].is_string()
    })
    .await;
    settle(&c, "late").await;
    assert!(c.state.feeds.def("late").is_none());
    assert_eq!(
        srv.seen().len(),
        1,
        "the failing source isn't asked again at once"
    );
    let file = &get_json(&c, "/feed-providers/late/listing").await["items"][0];
    assert_eq!(file["detect_outcome"], "error", "{file}");

    up.store(true, std::sync::atomic::Ordering::SeqCst);
    srv.clear();
    check_provider(&c, "late").await;
    wait_until("the detected feed", || async {
        c.state.feeds.def("late").is_some() && !newest_run(&c, "late").await.is_null()
    })
    .await;
    settle(&c, "late").await;
    assert_eq!(newest_run(&c, "late").await["status"], "accepted");
    let seen = srv.seen();
    assert_eq!(seen.iter().filter(|s| s.header("range").is_none()).count(), 1);
    assert!(get_json(&c, "/feed-providers/late/status").await["failing_since"].is_null());
}

/// A damaged archive fails the check as a whole, and isn't downloaded again at once for its format.
#[tokio::test(flavor = "multi_thread")]
async fn a_url_of_a_damaged_archive_is_downloaded_once() {
    let mut damaged = picket_provider_sdk::testkit::gzip(b"||ads.example.com^\n");
    damaged.truncate(damaged.len() / 2);
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| Reply::ok(damaged.clone())).await;
    let c = core_with(Some(&srv), None).await;
    let body = json!({"url": "https://lists.example/list.gz", "provider": "gz"});
    let (st, v) = post(&c, "/feed-providers-add-url", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("the failed check", || async {
        get_json(&c, "/feed-providers/gz/status").await["failing_since"].is_string()
    })
    .await;
    settle(&c, "gz").await;
    assert_eq!(srv.seen().len(), 1);
}

/// A provider whose archive lists several files gets its state reset by an edit while it has no
/// feed. The next check reads `response` itself and adds the other file's feed too: both take the one
/// download.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_added_beside_the_file_a_check_read_takes_the_same_download() {
    use picket_provider_sdk::testkit::tar;
    let both = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let grown = both.clone();
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| {
        let other: (&[u8], u8, &[u8]) = (b"other.txt", 0, b"||other.example^\n");
        let response: (&[u8], u8, &[u8]) = (b"response", 0, b"||response.example^\n");
        if grown.load(std::sync::atomic::Ordering::SeqCst) {
            Reply::ok(tar(&[other, response]))
        } else {
            Reply::ok(tar(&[other]))
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let provider = json!({"id": "a", "name": "a", "module": "http",
                          "config": {"url": "https://lists.example/lists.tar"}});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the listing", || async {
        get_json(&c, "/feed-providers/a/status").await["listing"].is_object()
    })
    .await;
    settle(&c, "a").await;
    assert!(c.state.feeds.provider_feeds("a").is_empty());

    both.store(true, std::sync::atomic::Ordering::SeqCst);
    srv.clear();
    let mut p = get_json(&c, "/feed-providers/a").await;
    p["config"]["headers"] = json!({"Accept": "text/plain"});
    p["files"] = json!([{"match": "*"}]);
    let (st, v) = put(&c, "/feed-providers/a", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("a run of each feed", || async {
        let feeds = c.state.feeds.provider_feeds("a");
        let mut read = 0;
        for f in &feeds {
            read += usize::from(!newest_run(&c, &f.id).await.is_null());
        }
        feeds.len() == 2 && read == 2
    })
    .await;
    settle(&c, "a").await;
    assert_eq!(srv.seen().len(), 1);
}

/// The check that lists an archive gives the feeds it adds their files, whether their format is
/// given or detected: the archive is downloaded once when its provider is added, and once when it
/// changes and holds a new file.
#[tokio::test(flavor = "multi_thread")]
async fn an_archive_is_downloaded_once_for_the_feeds_its_listing_adds() {
    use picket_provider_sdk::testkit::tar;
    use std::sync::{Arc, Mutex};
    const A: (&[u8], u8, &[u8]) = (b"a.txt", 0, b"0.0.0.0 a.example\n");
    const B: (&[u8], u8, &[u8]) = (b"b.txt", 0, b"0.0.0.0 b.example\n");
    const C: (&[u8], u8, &[u8]) = (b"c.txt", 0, b"0.0.0.0 c.example\n");
    const EXCLUDED: (&[u8], u8, &[u8]) = (b"skip.txt", 0, b"0.0.0.0 skip.example\n");
    let archive = Arc::new(Mutex::new(("\"1\"", tar(&[A, B, EXCLUDED]))));
    let served = archive.clone();
    let srv = TestServer::start(&["lists.example"], move |s: &Seen| {
        let (etag, body) = served.lock().unwrap().clone();
        if s.header("if-none-match") == Some(etag) {
            Reply::status(304)
        } else {
            Reply::ok(body).header("etag", etag)
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let providers = [("given", json!({"format": "hosts"})), ("detected", json!({}))];
    let downloads = |id: &str, etag: &str| {
        let path = format!("/{id}.tar");
        let seen = srv.seen();
        let full = |s: &&Seen| s.path == path && s.header("if-none-match") != Some(etag);
        seen.iter().filter(full).count()
    };
    for (id, feed) in &providers {
        let provider = json!({"id": id, "name": id, "module": "http",
            "config": {"url": format!("https://lists.example/{id}.tar"), "archive": "tar"},
            "files": [{"match": "*.txt", "feed": feed}], "exclude": ["skip.txt"]});
        let (st, v) = post(&c, "/feed-providers", provider).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        wait_until("both feeds' runs", || async {
            runs(&c, &format!("{id}-a")).await == 1 && runs(&c, &format!("{id}-b")).await == 1
        })
        .await;
        settle(&c, id).await;
        assert_eq!(downloads(id, "\"1\""), 1, "{id}");
        // The validator covers the new feeds' files.
        check_provider(&c, id).await;
        settle(&c, id).await;
        assert_eq!((srv.seen().len(), downloads(id, "\"1\"")), (2, 1), "{id}");
        srv.clear();
    }
    *archive.lock().unwrap() = ("\"2\"", tar(&[A, B, C, EXCLUDED]));
    for (id, _) in &providers {
        check_provider(&c, id).await;
        wait_until("the new file's run", || async {
            runs(&c, &format!("{id}-c")).await == 1
        })
        .await;
        settle(&c, id).await;
        assert_eq!(downloads(id, "\"2\""), 1, "{id}");
        assert_eq!(runs(&c, &format!("{id}-a")).await, 1, "{id}: a.txt didn't change");
    }
    for (id, _) in &providers {
        let feeds = c.state.feeds.provider_feeds(id);
        let ids: Vec<&str> = feeds.iter().map(|f| f.id.as_str()).collect();
        let own = ["a", "b", "c"].map(|file| format!("{id}-{file}"));
        assert_eq!(ids, own, "the excluded file has no feed");
        // Each feed got its own file, not another's.
        for (feed, key) in own.iter().zip(["example.a", "example.b", "example.c"]) {
            let records = picket_core::feeds::testkit::records(&c.state, feed);
            let keys: Vec<&str> = records.iter().map(|r| r.key.as_str()).collect();
            assert_eq!(keys, [key], "{feed}");
        }
    }
    let staged = std::fs::read_dir(c.state.data_dir.join("staging")).map_or(0, Iterator::count);
    assert_eq!(staged, 0);
}

/// A file that showed no format and is due for another look doesn't take the place of a file nobody
/// has looked at yet, however few a check may look at.
#[tokio::test(flavor = "multi_thread")]
async fn an_archives_empty_file_does_not_keep_a_new_one_from_its_feed() {
    use picket_provider_sdk::testkit::tar;
    let archive = tar(&[
        (b"empty.txt", 0, b"# nothing yet\n"),
        (b"good.txt", 0, b"0.0.0.0 a.example\n"),
    ]);
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| Reply::ok(archive.clone())).await;
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 1}}))).await;
    let provider = json!({"id": "t", "name": "t", "module": "http",
        "config": {"url": "https://lists.example/lists.tar", "archive": "tar"}, "files": [{"match": "*.txt"}]});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let probed = "SELECT count(*) FROM feed_provider_file_formats WHERE provider_id = ?1";
    wait_until("the first file's probe", || async {
        q_i64(&c, probed, "t").await == 1
    })
    .await;
    settle(&c, "t").await;
    assert!(c.state.feeds.provider_feeds("t").is_empty());
    c.state
        .db
        .write(|c| {
            c.execute(
                "UPDATE feed_provider_file_formats SET probed_at = '2000-01-01T00:00:00.000000Z'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    check_provider(&c, "t").await;
    wait_until("the good file's run", || async { runs(&c, "t-good").await == 1 }).await;
    settle(&c, "t").await;
    assert_eq!(srv.seen().len(), 2, "one download for each check");
}

/// A repository's files whose format is detected are downloaded once: the feeds take what the
/// detection read, with their warm starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_repositorys_files_are_downloaded_once_when_their_format_is_detected() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(
            1,
            &[
                ("l/a.txt", "0.0.0.0 a.example\n"),
                ("l/b.txt", "0.0.0.0 b.example\n"),
            ],
        );
        let day_ago = Timestamp::now() - jiff::SignedDuration::from_hours(24); // flaky-ok: a date in the past, no wait on it
        r.commits = vec![commit(&picket_api::time::format_secs(&day_ago), false)];
    }
    let c = core_with(Some(&srv), None).await;
    let provider = json!({"id": "g", "name": "g", "module": "github", "config": {"owner": "o", "repo": "r"},
                          "files": [{"match": "l/*.txt"}]});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("both feeds' runs", || async {
        runs(&c, "g-l-a").await == 1 && runs(&c, "g-l-b").await == 1
    })
    .await;
    settle(&c, "g").await;
    let mut files = repo.lock().unwrap().downloads(&srv.seen());
    files.sort();
    assert_eq!(files, ["l/a.txt", "l/b.txt"]);
    for id in ["g-l-a", "g-l-b"] {
        let warm = "SELECT count(*) FROM feed_changes WHERE feed_id = ?1 AND origin = 'history'";
        assert_eq!(q_i64(&c, warm, id).await, 1, "{id}");
        assert_eq!(common::feeds::checks(&c, id).await, 1, "{id}");
    }
}

/// The paths of the first page of a provider's listing, narrowed to `status`.
async fn files_of(c: &Core, provider: &str, status: &str) -> Vec<String> {
    let page = get_json(c, &format!("/feed-providers/{provider}/listing?status={status}")).await;
    let items = page["items"].as_array().unwrap().iter();
    items.map(|f| f["file"].as_str().unwrap().to_owned()).collect()
}

/// A-8, A-41: a provider's discoveries are its feeds that are on, in no bundle and not kept,
/// stored per feed; a review keeps, adds to a bundle, disables or deletes each feed on its own
/// with a result per feed; the selected files without a feed are listed with why, in the
/// status, the listing and their own list.
#[tokio::test(flavor = "multi_thread")]
async fn discoveries_are_reviewed_and_skipped_files_say_why() {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    {
        let mut r = repo.lock().unwrap();
        r.set(
            1,
            &[
                ("a.txt", "||a.example^\n"),
                ("b.txt", "||b.example^\n"),
                ("c.txt", "||c.example^\n"),
                ("d.txt", "||d.example^\n"),
                ("e.txt", "||e.example^\n"),
            ],
        );
        r.commits = vec![commit(&picket_api::time::format_secs(&now), false)];
    }
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 4}}))).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the listing's feeds and feed_added alert", || async {
        feed_ids(&c).len() == 4 && alert_state(&c, "feed_added:hz-a").await.as_deref() == Some("open")
    })
    .await;
    let d = get_json(&c, "/feed-providers/hz/discoveries").await;
    assert_eq!(d["pending"].as_array().unwrap().len(), 4, "{d}");
    assert_eq!(d["pending"][0]["feed"], "hz-a");
    assert!(d["pending"][0]["discovered_at"].is_string(), "{d}");
    assert_eq!(d["pending"][0]["reopened"], false);
    assert_eq!(d["skipped"]["provider_cap"], 1, "{d}");
    assert_eq!(d["skipped"]["cap"], 4);
    assert_eq!(d["reviewed"], 0);
    let sk = get_json(&c, "/feed-providers/hz/skipped").await;
    assert_eq!(
        sk["items"],
        json!([{"file": "e.txt", "reason": "provider_cap"}]),
        "{sk}"
    );
    let status = get_json(&c, "/feed-providers/hz/status").await;
    assert_eq!(status["skipped"]["provider_cap"], 1, "{status}");
    let listing = get_json(&c, "/feed-providers/hz/listing").await;
    let e = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["file"] == "e.txt")
        .unwrap()
        .clone();
    assert_eq!(e["no_feed"], "provider_cap", "{listing}");
    let a = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["file"] == "a.txt")
        .unwrap()
        .clone();
    assert_eq!(a["no_feed"], Value::Null);
    // The listing narrowed to one of these, over all its pages.
    let feeds = ["a.txt", "b.txt", "c.txt", "d.txt"];
    assert_eq!(files_of(&c, "hz", "feed&limit=2").await, feeds[..2]);
    assert_eq!(files_of(&c, "hz", "pending_review").await, feeds);
    assert_eq!(files_of(&c, "hz", "skipped").await, ["e.txt"]);
    assert!(files_of(&c, "hz", "available").await.is_empty());
    let page = get_json(&c, "/feed-providers/hz/listing?status=feed&q=b&delimiter=/").await;
    assert_eq!(
        (page["total"].clone(), &page["items"][0]["file"]),
        (json!(1), &json!("b.txt"))
    );

    // One review, a result per feed; an unknown feed fails alone.
    let (st, v) = post(
        &c,
        "/feed-providers/hz/discoveries/review",
        json!({"feeds": ["hz-a", "nope"], "action": "keep"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        v["results"][0],
        json!({"feed": "hz-a", "ok": true, "code": null, "message": null, "details": null})
    );
    assert_eq!(
        (v["results"][1]["ok"].as_bool(), v["results"][1]["code"].as_str()),
        (Some(false), Some("not_found"))
    );
    assert_eq!(files_of(&c, "hz", "pending_review").await, feeds[1..]);
    let (st, v) = post(
        &c,
        "/feed-providers/hz/discoveries/review",
        json!({"feeds": ["hz-b"], "action": {"add_to_bundle": "block-common"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["results"][0]["ok"], true, "{v}");
    let b = get_json(&c, "/bundles/block-common").await;
    assert!(
        b["feeds"].as_array().unwrap().iter().any(|f| f["feed"] == "hz-b"),
        "{b}"
    );
    // Not while its stored settings can't be read: what they set would be lost.
    let intent = async |sql: &'static str| {
        c.state
            .db
            .write(move |db| Ok::<_, anyhow::Error>(db.execute_batch(sql)?))
            .await
            .unwrap();
        let disable = json!({"feeds": ["hz-c"], "action": "disable"});
        post(&c, "/feed-providers/hz/discoveries/review", disable).await.1
    };
    let v = intent(
        "CREATE TEMP TABLE held AS SELECT intent_json FROM feeds WHERE id = 'hz-c';
         UPDATE feeds SET intent_json = '{broken' WHERE id = 'hz-c'",
    )
    .await;
    assert_eq!(v["results"][0]["code"], "intent_unreadable", "{v}");
    let v = intent(
        "UPDATE feeds SET intent_json = (SELECT intent_json FROM held) WHERE id = 'hz-c'; DROP TABLE held",
    )
    .await;
    assert_eq!(v["results"][0]["ok"], true, "{v}");
    assert_eq!(get_json(&c, "/feeds/hz-c").await["enabled"], false);
    let (_, v) = post(
        &c,
        "/feed-providers/hz/discoveries/review",
        json!({"feeds": ["hz-d"], "action": "delete"}),
    )
    .await;
    assert_eq!(v["results"][0]["ok"], true, "{v}");
    // The next check gives the deleted feed's place to the file past the cap. Asked for during a check, it
    // would wait for `min_interval` after that.
    wait_until("the first check to end", || async {
        !c.state.feeds.is_checking("hz")
    })
    .await;
    check_provider(&c, "hz").await;
    wait_until("the feed of the skipped file", || async {
        feed_ids(&c).contains(&"hz-e".to_string())
    })
    .await;
    let pending = async || {
        let d = get_json(&c, "/feed-providers/hz/discoveries").await;
        let of = |p: &Value| (p["feed"].as_str().unwrap().to_string(), p["reopened"] == true);
        d["pending"]
            .as_array()
            .unwrap()
            .iter()
            .map(of)
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(
        pending().await,
        std::collections::BTreeMap::from([("hz-e".into(), false)])
    );
    wait_until("feed_added of the kept feed resolved", || async {
        alert_state(&c, "feed_added:hz-a").await.as_deref() == Some("resolved")
    })
    .await;
    // A feed reviewed another way that is on and in no bundle again waits once more.
    let mut f = get_json(&c, "/feeds/hz-c").await;
    f["enabled"] = json!(true);
    let (st, v) = put(&c, "/feeds/hz-c", f).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        pending().await,
        std::collections::BTreeMap::from([("hz-c".into(), true), ("hz-e".into(), false)])
    );
    let (st, _) = post(
        &c,
        "/feed-providers/hz/discoveries/review",
        json!({"feeds": [], "action": "keep"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// A review adds each feed to the bundle on its own: one that would let subdomains through in an
/// allow bundle is refused with what to accept, and what is accepted for it holds for no other feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_review_adds_a_feed_to_an_allow_bundle_only_when_accepted() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(
            1,
            &[
                ("also.txt", "also.example\n"),
                ("exact.txt", "exact.example\n"),
                ("wide.txt", "wide.example\n"),
            ],
        );
        r.commits = vec![commit("2026-01-01T00:00:00Z", false)];
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "also.txt", "feed": {"format": "plain"}},
                         {"match": "exact.txt", "feed": {"format": "plain", "format_options": {"domains_as": "exact"}}},
                         {"match": "wide.txt", "feed": {"format": "plain"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the listing's feeds", || async { feed_ids(&c).len() == 3 }).await;
    let review = async |feeds: Value, accept: Value| {
        post(
            &c,
            "/feed-providers/hz/discoveries/review",
            json!({"feeds": feeds, "action": {"add_to_bundle": "allow-common"}, "accept_subdomains": accept}),
        )
        .await
    };
    let (st, v) = review(json!(["hz-wide", "hz-exact", "hz-also"]), json!({})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["results"][1]["ok"], true, "{v}");
    let code = Some("subdomains_review");
    for (at, feed) in [(0_usize, "hz-wide"), (2, "hz-also")] {
        let r = &v["results"][at];
        assert_eq!(
            (r["ok"].as_bool(), r["code"].as_str()),
            (Some(false), code),
            "{v}"
        );
        let review = &r["details"];
        assert_eq!(
            (review["total"].as_u64(), review["feeds"][0]["feed"].as_str()),
            (Some(1), Some(feed)),
            "{v}"
        );
        assert_eq!(
            review["feeds"][0]["places"],
            json!([{"role": "allow", "bundle": "allow-common"}])
        );
    }
    let accept = v["results"][0]["details"]["accept"].clone();
    // What one feed was asked about accepts nothing for the other.
    let both = json!({"hz-wide": accept, "hz-also": accept});
    let (st, v) = review(json!(["hz-wide", "hz-also"]), both).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        v["results"][0],
        json!({"feed": "hz-wide", "ok": true, "code": null, "message": null, "details": null})
    );
    assert_eq!(v["results"][1]["code"], "subdomains_review", "{v}");
    let members = get_json(&c, "/bundles/allow-common").await["feeds"].clone();
    let has = |feed: &str| members.as_array().unwrap().iter().any(|f| f["feed"] == feed);
    assert!(has("hz-wide") && has("hz-exact") && !has("hz-also"), "{members}");
    let (st, v) = review(json!(["hz-also"]), json!({"hz-also": "true"})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "it names nothing: {v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn keeping_a_discovered_feed_before_announce_leaves_no_open_alert() {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("a.txt", "||a.example^\n")]);
        r.commits = vec![commit(&picket_api::time::format_secs(&now), false)];
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the discovered feed", || async {
        feed_ids(&c).iter().any(|id| id == "hz-a")
    })
    .await;
    // Simulate a review arriving while `added_pending` is still set (before `select::announce`).
    c.state
        .db
        .write(|conn| {
            conn.execute("DELETE FROM alerts WHERE dedupe_key = 'feed_added:hz-a'", [])?;
            conn.execute(
                "UPDATE feed_state SET added_pending = 1, reviewed_at = NULL, review_action = NULL WHERE feed_id = 'hz-a'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, v) = post(
        &c,
        "/feed-providers/hz/discoveries/review",
        json!({"feeds": ["hz-a"], "action": "keep"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    picket_core::feeds::select::announce(&c.state).await;
    assert_ne!(
        alert_state(&c, "feed_added:hz-a").await.as_deref(),
        Some("open"),
        "a feed already reviewed as keep must not end up with an open feed_added alert"
    );
}

/// Adds resolved alerts of `kind` until that kind (`kind_cap`) or the whole table (`total_cap`)
/// is at the alert engine's cap, so the next new alert counted against it is dropped.
async fn fill_alerts(c: &Core, kind: &'static str, kind_cap: bool) {
    let now = c.state.alerts.now_ts();
    c.state
        .db
        .write(move |db| {
            let have: i64 = if kind_cap {
                db.query_row("SELECT count(*) FROM alerts WHERE kind = ?1", [kind], |r| {
                    r.get(0)
                })?
            } else {
                db.query_row("SELECT count(*) FROM alerts", [], |r| r.get(0))?
            };
            let cap = if kind_cap {
                picket_core::alerts::MAX_PER_KIND
            } else {
                picket_core::alerts::MAX_TOTAL
            };
            db.execute(
                "WITH RECURSIVE i(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM i WHERE n < ?2)
                 INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, first_seen,
                     last_seen, count, state, resolved_at)
                 SELECT 'operational', 'info', ?1, 'filler:' || n, 'filler', '{}', ?3, ?3, 1, 'resolved', ?3
                 FROM i",
                rusqlite::params![kind, cap - have, now],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

async fn drop_filler_alerts(c: &Core) {
    c.state
        .db
        .write(|db| {
            db.execute("DELETE FROM alerts WHERE dedupe_key LIKE 'filler:%'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Waits until the feeds have reloaded the configuration as it is now (the reload announces new
/// feeds), and the provider is free.
async fn reloaded(c: &Core) {
    let generation = *c.state.config.subscribe().borrow();
    wait_until("the feeds' reload", || async {
        c.state.feeds.config_seen().get() >= generation
    })
    .await;
    settle(c, "hz").await;
}

async fn pending(c: &Core, feed: &str) -> bool {
    q_i64(c, "SELECT added_pending FROM feed_state WHERE feed_id = ?1", feed).await == 1
}

async fn listed_for_review(c: &Core) -> Vec<String> {
    let mut v: Vec<String> = get_json(c, "/feed-providers-review")
        .await
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["feed"].as_str().map(String::from))
        .collect();
    v.sort();
    v
}

async fn alert_count(c: &Core, key: &str) -> i64 {
    c.state.alerts.get_by_key(key).await.unwrap().unwrap().count
}

/// #1451: a new feed whose `feed_added` is dropped at the per-kind alert cap keeps waiting and
/// is announced, once, by the first pass with room; a pass at the cap counts one drop, not one
/// per waiting feed. A feed announced before stays as it was; one reviewed or deleted while
/// waiting is never announced, even when it is on and in no bundle again by then.
#[tokio::test(flavor = "multi_thread")]
async fn new_feed_dropped_at_the_kind_cap_is_announced_once_there_is_room() {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("a.txt", "||a.example^\n")]);
        r.commits = vec![commit(&picket_api::time::format_secs(&now), false)];
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the first feed's feed_added and run", || async {
        alert_state(&c, "feed_added:hz-a").await.as_deref() == Some("open") && runs(&c, "hz-a").await >= 1
    })
    .await;
    reloaded(&c).await;

    fill_alerts(&c, "feed_added", true).await;
    {
        let mut r = repo.lock().unwrap();
        r.set(
            2,
            &[
                ("a.txt", "||a.example^\n"),
                ("b.txt", "||b.example^\n"),
                ("c.txt", "||c.example^\n"),
                ("d.txt", "||d.example^\n"),
                ("e.txt", "||e.example^\n"),
            ],
        );
    }
    check_provider(&c, "hz").await;
    wait_until("the new feeds", || async { feed_ids(&c).len() == 5 }).await;
    reloaded(&c).await;
    for f in ["hz-b", "hz-c", "hz-d", "hz-e"] {
        assert!(pending(&c, f).await, "{f} waits for room");
        assert_eq!(alert_state(&c, &format!("feed_added:{f}")).await, None);
    }
    assert_eq!(listed_for_review(&c).await, ["hz-a"]);

    // A pass still at the cap: four feeds wait, one drop is counted.
    let dropped = c.state.alerts.dropped();
    picket_core::feeds::select::announce(&c.state).await;
    assert_eq!(c.state.alerts.dropped(), dropped + 1);
    assert!(pending(&c, "hz-b").await);

    // Reviewed and deleted while waiting; one disabled by its review is turned on again.
    for (feed, action) in [("hz-c", "keep"), ("hz-d", "delete"), ("hz-e", "disable")] {
        let (st, v) = post(
            &c,
            "/feed-providers/hz/discoveries/review",
            json!({"feeds": [feed], "action": action}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["results"][0]["ok"], true, "{v}");
    }
    let mut f = get_json(&c, "/feeds/hz-e").await;
    f["enabled"] = json!(true);
    let (st, v) = put(&c, "/feeds/hz-e", f).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    reloaded(&c).await;
    assert!(pending(&c, "hz-b").await);

    drop_filler_alerts(&c).await;
    let dropped = c.state.alerts.dropped();
    picket_core::feeds::select::announce(&c.state).await;
    assert_eq!(alert_state(&c, "feed_added:hz-b").await.as_deref(), Some("open"));
    assert!(!pending(&c, "hz-b").await);
    assert_eq!(alert_state(&c, "feed_added:hz-c").await, None);
    assert_eq!(alert_state(&c, "feed_added:hz-d").await, None);
    assert_eq!(alert_state(&c, "feed_added:hz-e").await, None);
    assert_eq!(listed_for_review(&c).await, ["hz-a", "hz-b"]);
    // Announced once: later passes raise nothing again.
    picket_core::feeds::select::announce(&c.state).await;
    assert_eq!(alert_count(&c, "feed_added:hz-a").await, 1);
    assert_eq!(alert_count(&c, "feed_added:hz-b").await, 1);
    assert_eq!(c.state.alerts.dropped(), dropped);
}

/// #1451: the same at the cap on all alerts.
#[tokio::test(flavor = "multi_thread")]
async fn new_feed_dropped_at_the_total_cap_is_announced_once_there_is_room() {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("a.txt", "||a.example^\n")]);
        r.commits = vec![commit(&picket_api::time::format_secs(&now), false)];
    }
    let c = core_with(Some(&srv), None).await;
    fill_alerts(&c, "filler", false).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the new feed", || async { feed_ids(&c).len() == 1 }).await;
    reloaded(&c).await;
    assert!(pending(&c, "hz-a").await);
    assert_eq!(alert_state(&c, "feed_added:hz-a").await, None);
    assert_eq!(listed_for_review(&c).await, Vec::<String>::new());

    drop_filler_alerts(&c).await;
    picket_core::feeds::select::announce(&c.state).await;
    assert!(!pending(&c, "hz-a").await);
    assert_eq!(listed_for_review(&c).await, ["hz-a"]);
    picket_core::feeds::select::announce(&c.state).await;
    assert_eq!(alert_count(&c, "feed_added:hz-a").await, 1);
}

/// A-14: a provider's activity counts its checks once per provider check and its feeds' updates
/// in buckets over the range, and shades the spans it was not created or off.
#[tokio::test(flavor = "multi_thread")]
async fn provider_activity_buckets_checks_updates_and_states() {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("a.txt", "||a.example^\n"), ("b.txt", "||b.example^\n")]);
        r.commits = vec![commit(&picket_api::time::format_secs(&now), false)];
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the feeds' runs", || async {
        runs(&c, "hz-a").await >= 1 && runs(&c, "hz-b").await >= 1
    })
    .await;
    settle(&c, "hz").await;
    let mut p = get_json(&c, "/feed-providers/hz").await;
    p["enabled"] = json!(false);
    let (st, v) = put(&c, "/feed-providers/hz", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let from = picket_api::time::format_micros(&(now - jiff::SignedDuration::from_hours(1)));
    let to = picket_api::time::format_micros(&(Timestamp::now() + jiff::SignedDuration::from_secs(5)));
    let enc = |s: &str| s.replace(':', "%3A").replace('+', "%2B");
    let a = get_json(
        &c,
        &format!("/feed-providers/hz/activity?from={}&to={}", enc(&from), enc(&to)),
    )
    .await;
    assert_eq!(a["range"]["step_s"], 60, "{a}");
    let sum = |k: &str, f: &str| {
        a[k].as_array()
            .unwrap()
            .iter()
            .map(|b| b[f].as_u64().unwrap())
            .sum::<u64>()
    };
    assert!(sum("checks", "ok") >= 1, "{a}");
    assert_eq!(sum("updates", "accepted"), 2, "one update per feed: {a}");
    assert_eq!(sum("updates", "added"), 2, "{a}");
    let states: Vec<&str> = a["states"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["state"].as_str())
        .collect();
    assert_eq!(states, vec!["not_created", "disabled"], "{a}");
    assert_eq!(a["feeds_at"], json!({"count": 2, "membership_complete": true}));
    // A pause of nearly the longest cooldown, from a check days before the range. The provider is
    // off: nothing else writes its checks. The pause ends early, at the next check that ran.
    let at = |h: i64| picket_api::time::format_micros(&(now + jiff::SignedDuration::from_hours(h)));
    let (began, error) = (at(-6 * 24), format!("rate limited until {}", at(12)));
    let next: String = c
        .state
        .db
        .write(move |db| {
            let next = db.query_row(
                "SELECT min(t) FROM feed_provider_checks WHERE provider_id = 'hz'",
                [],
                |r| r.get(0),
            )?;
            db.execute(
                "INSERT INTO feed_provider_checks(provider_id, t, cause, ok, error) VALUES ('hz', ?1, 'schedule', 0, ?2)",
                [began, error],
            )?;
            Ok::<_, anyhow::Error>(next)
        })
        .await
        .unwrap();
    let a = get_json(
        &c,
        &format!("/feed-providers/hz/activity?from={}&to={}", enc(&from), enc(&to)),
    )
    .await;
    let paused: Vec<&Value> = a["states"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["state"] == "paused")
        .collect();
    assert_eq!(
        paused,
        [&json!({"state": "paused", "reason": "rate_limited", "from": from, "to": next})],
        "{a}"
    );
    // A range that starts and ends within a second: exactly its checks, in buckets from its start.
    // The check before it is read for its pause only.
    let base = picket_core::logs::partition::hour_start(&now) - jiff::SignedDuration::from_hours(48);
    let at = |ms: i64| picket_api::time::format_micros(&(base + jiff::SignedDuration::from_millis(ms)));
    let rows: Vec<(String, i64, bool, Option<String>)> = vec![
        (
            at(200),
            1,
            false,
            Some(format!("rate limited until {}", at(40_000))),
        ),
        (at(500), 2, true, None),
        (at(60_499), 3, true, None),
        (at(60_500), 4, false, None),
        (at(300_200), 5, true, None),
        (at(300_500), 6, true, None),
    ];
    // Its feeds' runs, by what became of them. A list read again from its stored file is no update.
    let runs: Vec<(String, &str, &str)> = vec![
        (at(499), "held", "download"),
        (at(500), "held", "download"),
        (at(60_499), "accepted", "download"),
        (at(60_500), "rejected", "download"),
        (at(60_501), "rejected", "download"),
        (at(120_500), "accepted", "download"),
        (at(120_501), "accepted", "download"),
        (at(120_502), "accepted", "replay"),
        (at(300_499), "entries_expired", "expire"),
        (at(300_500), "held", "download"),
    ];
    c.state
        .db
        .write(move |db| {
            for (t, ms, ok, error) in rows {
                db.execute(
                    "INSERT INTO feed_provider_checks(provider_id, t, cause, duration_ms, ok, error) VALUES ('hz', ?1, 'schedule', ?2, ?3, ?4)",
                    rusqlite::params![t, ms, ok, error],
                )?;
            }
            for (t, status, kind) in runs {
                db.execute(
                    r#"INSERT INTO feed_runs(feed_id, downloaded_at, status, kind, added_json, removed_json)
                       VALUES ('hz-a', ?1, ?2, ?3, '{"dns": 5, "ip": 2}', '{"dns": 3}')"#,
                    rusqlite::params![t, status, kind],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let read = async |from: i64, to: i64| {
        let path = format!(
            "/feed-providers/hz/activity?from={}&to={}",
            enc(&at(from)),
            enc(&at(to))
        );
        let a = get_json(&c, &path).await;
        let buckets: Vec<(u64, u64, Option<u64>)> = a["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                (
                    b["ok"].as_u64().unwrap(),
                    b["failed"].as_u64().unwrap(),
                    b["ms_max"].as_u64(),
                )
            })
            .collect();
        (buckets, a)
    };
    let (buckets, a) = read(500, 300_500).await;
    assert_eq!(a["range"]["step_s"], 60, "{a}");
    assert_eq!(
        buckets,
        [
            (2, 0, Some(3)),
            (0, 1, Some(4)),
            (0, 0, None),
            (0, 0, None),
            (1, 0, Some(5))
        ],
        "{a}"
    );
    let of = |name: &str, fields: &[&str]| -> Vec<Vec<u64>> {
        let rows = a[name].as_array().unwrap();
        let row = |b: &Value| fields.iter().map(|f| b[f].as_u64().unwrap()).collect();
        rows.iter().map(row).collect()
    };
    let start = u64::try_from(base.as_second()).unwrap();
    let starts: Vec<Vec<u64>> = (0..5).map(|k| vec![start + 60 * k]).collect();
    assert_eq!(of("checks", &["t"]), starts, "{a}");
    assert_eq!(of("updates", &["t"]), starts, "{a}");
    let medians: Vec<Option<u64>> = a["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["ms_p50"].as_u64())
        .collect();
    assert_eq!(medians, [Some(2), Some(4), None, None, Some(5)], "{a}");
    assert_eq!(
        of(
            "updates",
            &["accepted", "held", "rejected", "expired", "added", "removed"]
        ),
        [
            [1, 1, 0, 0, 7, 3],
            [0, 0, 2, 0, 0, 0],
            [2, 0, 0, 0, 14, 6],
            [0; 6],
            [0, 0, 0, 1, 0, 0]
        ],
        "{a}"
    );
    // The part of a second past a whole step is a bucket of its own.
    let (buckets, a) = read(500, 300_501).await;
    assert_eq!(
        (buckets.len(), buckets.last()),
        (6, Some(&(1, 0, Some(6)))),
        "{a}"
    );
    // The pause from the check before the range ends at the next check: none is left in it, but
    // one that starts between the two is paused until then.
    let (buckets, a) = read(300, 60_300).await;
    assert_eq!(buckets, [(1, 0, Some(2))], "{a}");
    assert!(
        a["states"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["state"] == "paused" && s["from"] == at(300) && s["to"] == at(500)),
        "{a}"
    );
    // A range at the start of time, less than a day after the earliest timestamp.
    let path = "/feed-providers/hz/activity?from=-009999-01-02T02:00:00Z&to=-009999-01-03T00:00:00Z";
    let first = get_json(&c, path).await;
    assert_eq!(
        first["range"]["from"], "-009999-01-02T02:00:00.000000Z",
        "{first}"
    );
    let d = get_json(&c, "/feed-providers/hz/activity").await;
    assert_eq!(d["range"]["step_s"], 3600, "seven days by default");
    assert_eq!(d["checks"].as_array().unwrap().len(), 168);
}

#[tokio::test]
async fn adding_an_archive_file_keeps_the_implicit_response_feed() {
    let c = core_with(None, None).await;
    let mut provider = json!({"id":"lists","name":"Lists","enabled":false,"module":"http","config":{"url":"https://lists.example/data"},"files":[{"match":"response","feed":{"format":"adblock"}}]});
    let (status, value) = post(&c, "/feed-providers", provider.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_provider_state SET listing_json = ?1 WHERE provider_id = 'lists'",
                [r#"{"files":["a.txt","unused"],"whole":true}"#],
            )
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    let (status, value) = post(
        &c,
        "/feed-providers/lists/files",
        json!({"file":"a.txt","feed":{"format":"adblock"}}),
    )
    .await;
    assert!(status.is_success(), "{value}");
    let model = c.state.config.model().await.unwrap();
    assert_eq!(model.feeds["lists"].file.as_deref(), Some("response"));
    assert_eq!(model.feeds["lists-a"].file.as_deref(), Some("a.txt"));
    assert_eq!(model.feed_providers["lists"].files.len(), 2);

    // Changing to a configuration that cannot list requires removing extra archive feeds first,
    // then invalidates the catalogue immediately, even for a disabled provider.
    let del = ui(&c, Method::DELETE, "/feeds/lists-a").send().await.unwrap();
    assert!(del.status().is_success(), "{}", del.text().await.unwrap());
    provider["config"]["archive"] = json!("none");
    let r = ui(&c, Method::PUT, "/feed-providers/lists")
        .json(&provider)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let listing = get_json(&c, "/feed-providers/lists/listing").await;
    assert!(listing["listing"].is_null(), "{listing}");
    assert_eq!(listing["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_confirmed_singleton_clears_a_listing_after_a_same_url_edit() {
    let server = TestServer::start(&["lists.example"], |_| Reply::ok("||a.example^\n")).await;
    let c = core_with(Some(&server), None).await;
    let mut provider = json!({"id":"lists","name":"Lists","enabled":false,"module":"http","config":{"url":"https://lists.example/data"}});
    assert_eq!(
        post(&c, "/feed-providers", provider.clone()).await.0,
        StatusCode::CREATED
    );
    c.state.db.write(|db| db.execute(
        "UPDATE feed_provider_state SET listing_json = ?1, skipped_json = '[\"obsolete\"]' WHERE provider_id = 'lists'",
        [r#"{"files":["old"],"whole":true}"#],
    ).map_err(anyhow::Error::from)).await.unwrap();
    let mut changes = c.state.config.subscribe();
    provider["config"]["headers"] = json!({"Accept":"text/plain"});
    provider["enabled"] = json!(true);
    let (status, value) = put(&c, "/feed-providers/lists", provider).await;
    assert!(status.is_success(), "{value}");
    loop {
        let listing = get_json(&c, "/feed-providers/lists/listing").await;
        if listing["listing"].is_null() {
            break;
        }
        changes.changed().await.unwrap();
    }
    assert!(!server.seen().is_empty());
    assert_eq!(q_i64(&c, "SELECT skipped_json IS NULL AND capacity_skipped_json IS NULL FROM feed_provider_state WHERE provider_id = ?1", "lists").await, 1);
}

#[tokio::test]
async fn core_can_start_and_repair_a_legacy_provider_credential() {
    let (dir, init, _, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web":{"tls":"off"}}));
    {
        let mut db = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        let tx = db.transaction().unwrap();
        let def = serde_json::from_value(json!({"id":"legacy","name":"Legacy","enabled":false,"module":"http","config":{"url":"https://lists.example/data","headers":{"X-Key":"legacy-value"}}})).unwrap();
        picket_core::config::store::write_feed_provider(&tx, &Default::default(), &def).unwrap();
        tx.commit().unwrap();
    }
    let c = common::start_core_in(dir, init, Default::default()).await;
    assert!(
        c.state
            .config
            .issues()
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == "legacy" && i.code == "literal_credential")
    );
    let repaired = json!({"id":"legacy","name":"Legacy","enabled":false,"module":"http","config":{"url":"https://lists.example/data","headers":{"X-Key":"${secret:replacement}"}}});
    let (status, value) = put(&c, "/feed-providers/legacy", repaired).await;
    assert!(status.is_success(), "{value}");
}

#[tokio::test]
async fn a_listing_validator_rolls_back_if_the_selected_feed_cannot_be_created() {
    use picket_provider_sdk::testkit::tar;
    let body = tar(&[(b"new.txt", 0, b"||a.example^\n")]);
    let srv = TestServer::start(&["lists.example"], move |req| {
        if req.header("if-none-match").is_some() {
            Reply::status(304)
        } else {
            Reply::ok(body.clone()).header("etag", "\"v1\"")
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let failed = tokio_util::sync::CancellationToken::new();
    let signal = failed.clone();
    c.state.db.write(move |db| {
        db.create_scalar_function("member_insert_attempt", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8, move |_| {
            signal.cancel();
            Ok(0)
        })?;
        db.execute_batch("CREATE TEMP TRIGGER interrupt_listing BEFORE INSERT ON feeds
            WHEN NEW.provider_id = 'parts' BEGIN SELECT member_insert_attempt(); SELECT RAISE(ABORT, 'injected'); END;")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let (status, value) = post(
        &c,
        "/feed-providers",
        json!({"id":"parts","name":"Parts","module":"http",
        "config":{"url":"https://lists.example/data","archive":"tar"},"files":[{"match":"*.txt","feed":{"format":"adblock"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    failed.cancelled().await;
    // Queue behind the failed transaction on the same writer.
    c.state.db.write(|db| {
        let rolled_back: bool = db.query_row("SELECT state_json IS NULL AND listing_json IS NULL FROM feed_provider_state WHERE provider_id = 'parts'", [], |r| r.get(0))?;
        assert!(rolled_back);
        db.execute_batch("DROP TRIGGER interrupt_listing")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let mut changes = c.state.config.subscribe();
    check_provider(&c, "parts").await;
    loop {
        if c.state
            .config
            .model()
            .await
            .unwrap()
            .feeds
            .contains_key("parts-new")
        {
            break;
        }
        changes.changed().await.unwrap();
    }
    assert_eq!(q_i64(&c, "SELECT json_extract(state_json, '$.archive.etag') IS NOT NULL AND listing_json IS NOT NULL FROM feed_provider_state WHERE provider_id = ?1", "parts").await, 1);
}

/// A module may offer a fixed path before its first catalogue and select it by default glob.
#[tokio::test]
async fn adding_a_file_keeps_the_first_default_glob_that_selected_an_existing_feed() {
    use picket_download::{CheckError, Ctx, DownloadModule, FileCheck, ProviderCheck};
    struct GlobDefaults;
    #[async_trait::async_trait]
    impl DownloadModule for GlobDefaults {
        fn id(&self) -> &'static str {
            "glob_defaults"
        }
        fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
            Ok(picket_download::Normalized {
                config: cfg.clone(),
                notice: None,
            })
        }
        fn config_schema(&self) -> schemars::Schema {
            schemars::schema_for!(Value)
        }
        fn location(&self, _: &Value) -> String {
            "fixture".into()
        }
        fn lists_files(&self) -> bool {
            true
        }
        fn fixed_file(&self) -> Option<&'static str> {
            Some("rules/a.txt")
        }
        fn default_files(&self) -> Vec<(String, Value)> {
            vec![
                ("rules/*.txt".into(), json!({"format":"plain"})),
                ("rules/**".into(), json!({"format":"hosts"})),
            ]
        }
        async fn check(
            &self,
            _: &Ctx,
            _: &Value,
            _: Option<&Value>,
            _: &[FileCheck],
            _: &[String],
        ) -> Result<ProviderCheck, CheckError> {
            unreachable!("the provider is disabled")
        }
    }
    let mut opts = picket_core::run::StartOptions::default();
    std::sync::Arc::make_mut(&mut opts.modules.downloads)
        .register(std::sync::Arc::new(GlobDefaults))
        .unwrap();
    let c = common::start_core_with(Some(json!({"web":{"tls":"off"}})), opts).await;
    let (status, value) = post(
        &c,
        "/feed-providers",
        json!({"id":"lists","name":"Lists","module":"glob_defaults","enabled":false,"config":{}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let listing = get_json(&c, "/feed-providers/lists/listing?prefix=rules/").await;
    let items = listing["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{listing}");
    assert_eq!(items[0]["file"], "rules/a.txt");
    assert_eq!(items[0]["feed"], "lists");
    assert_eq!(items[0]["selected"], true);
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_provider_state SET listing_json = ?1 WHERE provider_id = 'lists'",
                [r#"{"files":["rules/a.txt","rules/b.txt"],"whole":true}"#],
            )
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    let (status, value) = post(
        &c,
        "/feed-providers/lists/files",
        json!({"file":"rules/b.txt","feed":{"format":"hosts"}}),
    )
    .await;
    assert!(status.is_success(), "{value}");
    let model = c.state.config.model().await.unwrap();
    let entries = &model.feed_providers["lists"].files;
    assert_eq!(
        entries.iter().map(|f| f.pattern.as_str()).collect::<Vec<_>>(),
        ["rules/b.txt", "rules/*.txt"]
    );
    assert_eq!(entries[1].feed, Some(json!({"format":"plain"})));
    assert_eq!(model.feeds["lists"].file.as_deref(), Some("rules/a.txt"));
    assert_eq!(model.feeds["lists-rules-b"].file.as_deref(), Some("rules/b.txt"));
    assert_eq!(model.feeds["lists-rules-b"].format.as_str(), "hosts");
}

#[tokio::test]
async fn discovered_feeds_have_a_first_check_queued_when_an_existing_file_fails() {
    use picket_core::feeds::{Cause, testkit::queued_check};
    let body = picket_provider_sdk::testkit::tar(&[
        (b"response", 0, b"||old.example^\n"),
        (b"new.txt", 0, b"||new.example^\n"),
    ]);
    let srv = TestServer::start(&["lists.example"], move |_| Reply::ok(body.clone())).await;
    let c = core_with(Some(&srv), None).await;
    let mut provider = json!({"id":"parts","name":"Parts","module":"http","enabled":false,
        "config":{"url":"https://lists.example/data"}});
    assert_eq!(
        post(&c, "/feed-providers", provider.clone()).await.0,
        StatusCode::CREATED
    );
    let (reported, mut attempted) = tokio::sync::mpsc::unbounded_channel();
    let feeds = c.state.feeds.clone();
    c.state.db.write(move |db| {
        db.execute("UPDATE feed_provider_state SET listing_json = ?1 WHERE provider_id = 'parts'",
            [r#"{"files":["response"],"whole":true}"#])?;
        db.create_scalar_function("observe_file_error", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8, move |_| {
            #[expect(clippy::let_underscore_must_use, reason = "test synchronization channel where peer may already have exited")]
            let _ = reported.send((feeds.def("parts-new").is_some(), queued_check(&feeds, "parts")));
            Ok(0)
        })?;
        db.execute_batch("CREATE TEMP TRIGGER fail_existing_file BEFORE INSERT ON feed_checks
            WHEN NEW.feed_id = 'parts' AND NEW.method = 'full' BEGIN SELECT observe_file_error(); SELECT RAISE(ABORT, 'injected'); END;")?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    provider["enabled"] = json!(true);
    provider["files"] = json!([{"match":"**","feed":{"format":"adblock"}}]);
    let (status, value) = put(&c, "/feed-providers/parts", provider).await;
    assert!(status.is_success(), "{value}");
    assert_eq!(attempted.recv().await, Some((true, Some(Cause::First))));
}

/// Deleting a provider resolves its alert about files past the feed cap, at once, and at the next
/// start when core stopped in between.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_providers_cap_alert_resolves() {
    const KEY: &str = "feed_added:provider:hz";
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("a.txt", "||a.example^\n"), ("b.txt", "||b.example^\n")]);
        r.commits = vec![commit("2026-01-01T00:00:00Z", false)];
    }
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 1}}))).await;
    let provider = |enabled: bool| {
        json!({"id": "hz", "name": "HZ", "enabled": enabled, "module": "github",
               "config": {"owner": "o", "repo": "r"}, "files": [{"match": "*.txt", "feed": {"format": "adblock"}}]})
    };
    let (st, v) = post(&c, "/feed-providers", provider(true)).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the cap alert", || async {
        alert_state(&c, KEY).await.as_deref() == Some("open")
    })
    .await;
    settle(&c, "hz").await;
    // Disabled, it lists no more, so no other file takes the deleted feed's place.
    let (st, v) = put(&c, "/feed-providers/hz", provider(false)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    for path in ["/feeds/hz-a", "/feed-providers/hz"] {
        if path == "/feed-providers/hz" {
            assert_eq!(alert_state(&c, KEY).await.as_deref(), Some("open"));
        }
        let r = ui(&c, Method::DELETE, path)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }
    wait_until("the cap alert to resolve", || async {
        alert_state(&c, KEY).await.as_deref() == Some("resolved")
    })
    .await;

    // Core stopped between the deletion and the resolve: the copy has the alert still open.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let changed = rusqlite::Connection::open(dir.path().join("core.db"))
        .unwrap()
        .execute(
            "UPDATE alerts SET state = 'open', resolved_at = NULL WHERE dedupe_key = ?1",
            [KEY],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let init = c.init.clone();
    drop(c);
    let c = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    wait_until("the cap alert to resolve after the restart", || async {
        alert_state(&c, KEY).await.as_deref() == Some("resolved")
    })
    .await;
}

/// Removing many feeds in one edit writes the provider's `exclude`, and the feeds of their bundle,
/// to the change journal once, not once per feed. A file really named `a*.txt` takes only its own `files`
/// entry with it, not the pattern `a*.txt`.
#[tokio::test(flavor = "multi_thread")]
async fn a_bulk_removal_journals_exclude_once_and_keeps_the_pattern() {
    let (srv, repo) = github::fake().await;
    let mut files: Vec<String> = (0..40).map(|i| format!("a{i:02}.txt")).collect();
    files.push("a*.txt".into());
    {
        let mut r = repo.lock().unwrap();
        let tree: Vec<(&str, &str)> = files.iter().map(|f| (f.as_str(), "||a.example^\n")).collect();
        r.set(1, &tree);
        r.commits = vec![commit("2026-01-01T00:00:00Z", false)];
    }
    let c = core_with(Some(&srv), None).await;
    let exclude: Vec<String> = (0..1000).map(|i| format!("old/{i:0>60}.txt")).collect();
    let patterns = json!([{"match": "a*.txt", "feed": {"format": "adblock"}},
                          {"match": "a\\*.txt", "feed": {"format": "adblock"}}]);
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": patterns, "exclude": exclude}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the listing's feeds", || async {
        feed_ids(&c).len() == files.len()
    })
    .await;
    settle(&c, "hz").await;
    let mut bundle = get_json(&c, "/bundles/block-common").await;
    let own = bundle["feeds"].clone();
    let members = bundle["feeds"].as_array_mut().unwrap();
    members.extend(feed_ids(&c).iter().map(|f| json!({"feed": f})));
    let (st, v) = put(&c, "/bundles/block-common", bundle).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let held = get_json(&c, "/bundles/block-common").await["feeds"].clone();
    let newest = q_i64(&c, "SELECT max(id) FROM config_changes WHERE entity <> ?1", "").await;

    let (st, v) = post(
        &c,
        "/feed-providers/hz/files/apply",
        json!({"remove": feed_ids(&c)}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let provider = get_json(&c, "/feed-providers/hz").await;
    assert_eq!(provider["files"], json!([patterns[0]]));
    let journaled = async |entity: &'static str, field: &str| {
        let rows: Vec<String> = c
            .state
            .db
            .read(move |db| {
                let mut st = db.prepare(
                    "SELECT diff_json FROM config_changes WHERE entity = ?1 AND id > ?2 ORDER BY id",
                )?;
                let rows = st
                    .query_map(rusqlite::params![entity, newest], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                Ok::<_, anyhow::Error>(rows)
            })
            .await
            .unwrap();
        let mut changes: Vec<Value> = rows
            .iter()
            .map(|r| serde_json::from_str::<Value>(r).unwrap()["changes"][field].clone())
            .filter(|x| !x.is_null())
            .collect();
        let bytes: usize = rows.iter().map(String::len).sum();
        assert_eq!(changes.len(), 1, "{entity}: {} rows, {bytes} bytes", rows.len());
        changes.remove(0)
    };
    let feeds = journaled("bundle", "feeds").await;
    assert_eq!((&feeds["before"], &feeds["after"]), (&held, &own));
    let excluded = journaled("feed_provider", "exclude").await;
    assert_eq!(excluded["before"], json!(exclude));
    assert_eq!(excluded["after"], provider["exclude"]);
    assert_eq!(
        provider["exclude"].as_array().unwrap().len(),
        exclude.len() + files.len()
    );
}

/// Adding a file really named `a*.txt` drops only its own `exclude` entry: the pattern `a*.txt`
/// stays, and keeps the file out like any other it matches. A bulk edit is refused for that, as it
/// is for the others, and changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn adding_a_file_named_like_a_pattern_keeps_the_exclude_pattern() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("a*.txt", "||a.example^\n"), ("a1.txt", "||b.example^\n")]);
        r.commits = vec![commit("2026-01-01T00:00:00Z", false)];
    }
    let c = core_with(Some(&srv), None).await;
    let add = json!({"file": "a*.txt", "feed": {"format": "adblock"}});
    let both = json!(["a*.txt", "a\\*.txt"]);
    for (id, path, body, status, exclude) in [
        (
            "one",
            "/feed-providers/one/files",
            add.clone(),
            StatusCode::OK,
            json!(["a*.txt"]),
        ),
        (
            "many",
            "/feed-providers/many/files/apply",
            json!({"add": [add]}),
            StatusCode::UNPROCESSABLE_ENTITY,
            both.clone(),
        ),
    ] {
        let (st, v) = post(
            &c,
            "/feed-providers",
            json!({"id": id, "name": id, "module": "github", "config": {"owner": "o", "repo": "r"},
                   "files": [{"match": "z.txt", "feed": {"format": "adblock"}}],
                   "exclude": both}),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        // Without a listing no file could be added, whatever `exclude` holds.
        wait_until("the listing", || async {
            let listing = get_json(&c, &format!("/feed-providers/{id}/listing")).await;
            let items = listing["items"].as_array().unwrap().clone();
            items.iter().any(|x| x["file"] == "a*.txt")
        })
        .await;
        settle(&c, id).await;
        let (st, v) = post(&c, path, body).await;
        assert_eq!(st, status, "{path}: {v}");
        let provider = get_json(&c, &format!("/feed-providers/{id}")).await;
        assert_eq!(provider["exclude"], exclude, "{path}");
    }
}

/// A list that would do nothing in DNS says so before and after it is added: one in a format Picket
/// doesn't read is refused by its name, and one without a DNS rule that isn't for browsers is pointed out.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_would_do_nothing_says_why() {
    let (srv, repo) = github::fake().await;
    repo.lock().unwrap().set(
        1,
        &[
            ("dnsmasq.conf", "local=/ads.example/\nlocal=/ads.test/\n"),
            ("zones.txt", "zone=/ads.example/\nzone=/ads.test/\n"),
            ("browser.txt", "##.ad\nexample.org###banner\n"),
        ],
    );
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "gh", "name": "GH", "module": "github", "config": {"owner": "o", "repo": "r"}}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    check_provider(&c, "gh").await;
    settle(&c, "gh").await;

    let files = ["dnsmasq.conf", "zones.txt", "browser.txt"];
    let (st, probes) = post(&c, "/feed-providers/gh/files/probe", json!({"files": files})).await;
    assert_eq!(st, StatusCode::OK, "{probes}");
    let probe = |file: &str| {
        let all = probes.as_array().unwrap();
        all.iter().find(|p| p["file"] == file).cloned().unwrap()
    };
    let dnsmasq = probe("dnsmasq.conf");
    assert_eq!(
        (&dnsmasq["outcome"], &dnsmasq["candidates"]),
        (&json!("unsupported"), &json!([]))
    );
    assert!(
        dnsmasq["error"].as_str().unwrap().contains("dnsmasq"),
        "{dnsmasq}"
    );
    let listing = get_json(&c, "/feed-providers/gh/listing").await;
    let stored = c.state.db.read(|c| {
        let sql = "SELECT failed_since IS NULL AND NOT over_limit FROM feed_provider_file_formats WHERE file = 'dnsmasq.conf'";
        Ok::<_, anyhow::Error>(c.query_row(sql, [], |r| r.get::<_, bool>(0))?)
    });
    assert!(stored.await.unwrap(), "it was read: no failure to alert about");
    let row = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["file"] == "dnsmasq.conf");
    assert_eq!(row.unwrap()["detect_error"], dnsmasq["error"], "{listing}");
    let parse = |file: &str| probe(file)["previews"][0]["parse"].clone();
    assert_eq!(parse("zones.txt")["nothing_for_dns"], true);
    assert!(parse("browser.txt")["nothing_for_dns"].is_null());

    // Added all the same, each in a block bundle.
    let add = files.map(|f| json!({"file": f, "format": "adblock", "bundles": ["block-common"]}));
    let (st, v) = post(&c, "/feed-providers/gh/files/apply", json!({"add": add})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let ids: std::collections::HashMap<String, String> = get_json(&c, "/feeds?limit=500").await["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["provider"] == "gh")
        .map(|f| {
            (
                f["file"].as_str().unwrap().into(),
                f["id"].as_str().unwrap().into(),
            )
        })
        .collect();
    for id in ids.values() {
        common::feeds::check_now(&c, id).await;
    }
    let run = newest_run(&c, &ids["dnsmasq.conf"]).await;
    assert_eq!(
        (&run["status"], &run["gate"]),
        (&json!("rejected"), &json!("format_mismatch")),
        "{run}"
    );
    assert!(run["error"].as_str().unwrap().contains("dnsmasq"), "{run}");
    let status = |file: &str| {
        let path = format!("/feeds/{}/status", ids[file]);
        let c = &c;
        async move { get_json(c, &path).await }
    };
    assert_eq!(status("zones.txt").await["nothing_for_dns"], true);
    assert_eq!(status("browser.txt").await["nothing_for_dns"], false);

    // A bundle that takes only its browser rules wants nothing else of it.
    let (_, mut bundle) = common::bundles::get(&c, "/bundles/block-common").await;
    for member in bundle["feeds"].as_array_mut().unwrap() {
        if member["feed"] == json!(ids["zones.txt"]) {
            member["rule_types"] = json!(["browser"]);
        }
    }
    bundle.as_object_mut().unwrap().remove("revision");
    common::bundles::put_entity(&c, "bundles", "block-common", bundle).await;
    assert_eq!(status("zones.txt").await["nothing_for_dns"], false);
}

/// A list that has its rules in other files names them, before it is added and on the feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_names_the_files_it_includes() {
    let (srv, repo) = github::fake().await;
    let list = "! Title: Parts\n!#include part-1.txt\n!#include part-2.txt\n||ads.example^\n";
    repo.lock().unwrap().set(1, &[("parts.txt", list)]);
    let c = core_with(Some(&srv), None).await;
    let provider =
        json!({"id": "gh", "name": "GH", "module": "github", "config": {"owner": "o", "repo": "r"}});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    check_provider(&c, "gh").await;
    settle(&c, "gh").await;
    let includes = json!({"files": 2, "names": ["part-1.txt", "part-2.txt"]});
    let (st, probes) = post(
        &c,
        "/feed-providers/gh/files/probe",
        json!({"files": ["parts.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{probes}");
    assert_eq!(
        probes[0]["previews"][0]["parse"]["includes"], includes,
        "{probes}"
    );

    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({"add": [{"file": "parts.txt"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["added"][0].as_str().unwrap().to_owned();
    common::feeds::check_now(&c, &id).await;
    let status = get_json(&c, &format!("/feeds/{id}/status")).await;
    assert_eq!(status["includes"], includes, "{status}");
}

/// A manual feed whose file is saved empty names no included files any more.
#[tokio::test(flavor = "multi_thread")]
async fn an_emptied_file_names_no_includes() {
    let c = core_with(None, None).await;
    common::feeds::create_feed(&c, json!({"id": "own", "name": "Own", "format": "adblock"})).await;
    let mut base = Value::Null;
    for (n, text, files) in [
        (1, "!#include part-1.txt\n||ads.example^\n", json!(1)),
        (2, "", json!(0)),
    ] {
        let r = ui(&c, Method::PUT, "/feeds/own/file")
            .base_version(&base)
            .header("content-type", "text/plain")
            .body(text)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        base = r.json::<Value>().await.unwrap()["version"].clone();
        wait_until("the run", || async {
            runs(&c, "own").await == n && !c.state.feeds.is_busy("own")
        })
        .await;
        let status = get_json(&c, "/feeds/own/status").await;
        assert_eq!(status["includes"]["files"], files, "{status}");
    }
}

/// The check of a new URL that reads a file no feed can have doesn't fetch it again for its format.
#[tokio::test(flavor = "multi_thread")]
async fn a_url_of_an_empty_file_is_downloaded_once() {
    let srv = TestServer::start(&["lists.example"], |_: &Seen| Reply::ok("# nothing yet\n")).await;
    let c = core_with(Some(&srv), None).await;
    let provider = json!({"id": "none", "name": "None", "module": "http",
                          "config": {"url": "https://lists.example/none.txt"},
                          "files": [{"match": "response"}]});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let probed = "SELECT count(*) FROM feed_provider_file_formats WHERE provider_id = ?1";
    wait_until("the probe", || async { q_i64(&c, probed, "none").await == 1 }).await;
    settle(&c, "none").await;
    // The start of the file, asked for apart, tells later checks whether it changed.
    let whole = srv.seen().iter().filter(|s| s.header("range").is_none()).count();
    assert_eq!(whole, 1);
}

/// A probe that a clock dated ahead holds no later one back: the file is tried once more, and then
/// waits as usual.
#[tokio::test(flavor = "multi_thread")]
async fn a_probe_dated_ahead_is_followed_by_one_more() {
    let (srv, repo) = github::fake().await;
    let set = |n: u32, text: &str| repo.lock().unwrap().set(n, &[("a.txt", text)]);
    set(1, "<!doctype html>\n<html><body>Not found</body></html>\n");
    let c = core_with(Some(&srv), None).await;
    let provider = json!({"id": "gh", "name": "GH", "module": "github", "config": {"owner": "o", "repo": "r"},
                          "files": [{"match": "*.txt"}]});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let probed =
        "SELECT count(*) FROM feed_provider_file_formats WHERE provider_id = ?1 AND probed_at < '2100'";
    wait_until("the probe", || async { q_i64(&c, probed, "gh").await == 1 }).await;
    settle(&c, "gh").await;
    let ahead = async || {
        c.state
            .db
            .write(|db| {
                db.execute(
                    "UPDATE feed_provider_file_formats SET probed_at = '2100-01-01T00:00:00.000000Z'",
                    [],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    };
    ahead().await;
    check_provider(&c, "gh").await;
    wait_until("one more probe", || async { q_i64(&c, probed, "gh").await == 1 }).await;
    settle(&c, "gh").await;

    set(2, "||ads.example^\n");
    check_provider(&c, "gh").await;
    settle(&c, "gh").await;
    assert!(c.state.feeds.def("gh-a").is_none(), "within the wait");
    ahead().await;
    check_provider(&c, "gh").await;
    wait_until("the feed", || async { c.state.feeds.def("gh-a").is_some() }).await;
}

/// Content-based format detection, atomic `files/apply` validation (ambiguous requires manual
/// choice, bundle compatibility enforced, single glob pattern limit), prospective pattern edits,
/// and confirmed-format guard rejecting incompatible later downloads without replacing active data.
#[tokio::test(flavor = "multi_thread")]
async fn provider_files_probe_and_atomic_apply_and_format_mismatch() {
    let (srv, repo) = github::fake().await;
    {
        let mut r = repo.lock().unwrap();
        r.set(
            1,
            &[
                ("lists/ab.txt", "||ad.example^\n||track.example^\n"),
                ("lists/hosts.txt", "0.0.0.0 bad1.example\n0.0.0.0 bad2.example\n"),
                ("lists/plain.txt", "198.51.100.0/24\n203.0.113.0/24\n"),
                (
                    "lists/ids.rules",
                    "alert dns any any -> any any (msg:\"ET test\"; dns.query; content:\"c2.example\"; bsize:10; sid:1001; rev:1;)\n",
                ),
                (
                    "lists/misp.json",
                    r#"{"name":"Common","type":"hostname","list":["good.example"]}"#,
                ),
                ("lists/empty.txt", "# just comments\n\n"),
                ("lists/ambig.txt", "plain1.example\n0.0.0.0 host1.example\n"),
            ],
        );
    }
    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "gh",
            "name": "GH",
            "module": "github",
            "config": {"owner": "o", "repo": "r"}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    check_provider(&c, "gh").await;
    settle(&c, "gh").await;

    // 1. Probe files for content-based detection across all formats + empty + ambiguous.
    let (st, probes) = post(
        &c,
        "/feed-providers/gh/files/probe",
        json!({
            "files": [
                "lists/ab.txt",
                "lists/hosts.txt",
                "lists/plain.txt",
                "lists/ids.rules",
                "lists/misp.json",
                "lists/empty.txt",
                "lists/ambig.txt"
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{probes}");
    let by_file = |name: &str| {
        probes
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["file"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing probe for {name}: {probes}"))
    };
    assert_eq!(by_file("lists/ab.txt")["detected_format"], "adblock");
    assert_eq!(by_file("lists/hosts.txt")["detected_format"], "hosts");
    assert_eq!(by_file("lists/plain.txt")["detected_format"], "plain");
    assert_eq!(by_file("lists/ids.rules")["detected_format"], "suricata");
    assert_eq!(by_file("lists/misp.json")["detected_format"], "misp-warninglist");
    assert_eq!(by_file("lists/empty.txt")["outcome"], "empty");
    assert!(by_file("lists/empty.txt")["detected_format"].is_null());
    assert_eq!(by_file("lists/ambig.txt")["outcome"], "ambiguous");

    // 2. Atomic validation refuses ambiguous file without explicit format (creates nothing).
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({
            "add": [
                {"file": "lists/hosts.txt", "bundles": ["block-common"]},
                {"file": "lists/ambig.txt", "bundles": ["block-common"]}
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        c.state.feeds.def("gh-lists-hosts").is_none(),
        "atomic apply must create nothing on failure"
    );

    // 3. Bundle compatibility: IDS bundle refuses non-Suricata; MISP refuses non-reference.
    let (st, v) = post(
        &c,
        "/bundles",
        json!({"id": "ids-only", "name": "IDS", "purpose": "ids", "feeds": []}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({"add": [{"file": "lists/ab.txt", "bundles": ["ids-only"]}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({"add": [{"file": "lists/misp.json", "bundles": ["block-common"]}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({"add": [{"file": "lists/ab.txt", "feed": {"update_gates": {"max_change_ratio": 2.0}}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    // 4. More than one inclusion glob pattern is refused (`too_many_globs`).
    let mut bad_p = get_json(&c, "/feed-providers/gh").await;
    bad_p["files"] = json!([
        {"match": "lists/*.txt", "feed": {"format": "plain"}},
        {"match": "lists/*.rules", "feed": {"format": "suricata"}}
    ]);
    let (st, v) = put(&c, "/feed-providers/gh", bad_p).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "too_many_globs"),
        "{v}"
    );

    // 5. Valid atomic apply: auto-detected hosts + Suricata into IDS + MISP into warn-common +
    //    explicit format for ambiguous file.
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({
            "add": [
                {"file": "lists/hosts.txt", "bundles": ["block-common"]},
                {"file": "lists/ids.rules", "bundles": ["ids-only"]},
                {"file": "lists/misp.json", "bundles": ["warn-common"]},
                {"file": "lists/ambig.txt", "format": "adblock", "bundles": ["block-common"]}
            ],
            "inclusion_pattern": "lists/*.txt"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let mut added: Vec<&str> = v["added"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    added.sort();
    assert_eq!(
        added,
        vec![
            "gh-lists-ab",
            "gh-lists-ambig",
            "gh-lists-hosts",
            "gh-lists-ids",
            "gh-lists-misp",
            "gh-lists-plain",
        ],
        "explicit adds + auto-detected glob matches (empty file skipped): {v}"
    );

    // 6. Prospective pattern change keeps existing feeds and bundle references intact.
    let mut p = get_json(&c, "/feed-providers/gh").await;
    p["files"] = json!([{"match": "other/*.txt"}]);
    let (st, v) = put(&c, "/feed-providers/gh", p).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    common::feeds::config_seen(&c).await;
    assert!(c.state.feeds.def("gh-lists-hosts").is_some());
    let bc = get_json(&c, "/bundles/block-common").await;
    assert!(
        bc["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "gh-lists-hosts"),
        "bundle reference must stay intact on prospective pattern edit: {bc}"
    );

    // 7. Confirm hosts feed on first download, then change remote file to Suricata rules:
    //    subsequent download is rejected with gate="format_mismatch" without replacing active data.
    common::feeds::check_now(&c, "gh-lists-hosts").await;
    wait_until("hosts feed first run applied", || async {
        let st = get_json(&c, "/feeds/gh-lists-hosts/status").await;
        st["totals"]["dns"].as_u64() == Some(2) && !c.state.feeds.is_busy("gh-lists-hosts")
    })
    .await;
    {
        let mut r = repo.lock().unwrap();
        r.set(
            2,
            &[(
                "lists/hosts.txt",
                "alert dns any any -> any any (msg:\"wrong\"; dns.query; content:\"wrong.example\"; bsize:13; sid:99; rev:1;)\n",
            )],
        );
    }
    common::feeds::check_now(&c, "gh-lists-hosts").await;
    wait_until("format_mismatch run recorded", || async {
        let runs = get_json(&c, "/feeds/gh-lists-hosts/runs?limit=1").await;
        runs["items"][0]["gate"] == "format_mismatch" && !c.state.feeds.is_busy("gh-lists-hosts")
    })
    .await;
    let st = get_json(&c, "/feeds/gh-lists-hosts/status").await;
    assert_eq!(
        st["totals"]["dns"], 2,
        "incompatible download must not replace active data: {st}"
    );

    // 7b. A permissive gate edit must NEVER re-evaluate and apply a rejected format_mismatch blob.
    let mut hosts_def = get_json(&c, "/feeds/gh-lists-hosts").await;
    hosts_def["update_gates"]["max_parse_error_ratio"] = json!(1.0);
    hosts_def["update_gates"]["min_entries"] = json!(0);
    let (st, v) = put(&c, "/feeds/gh-lists-hosts", hosts_def).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    common::feeds::config_seen(&c).await;
    wait_until("hosts feed idle after gate edit", || async {
        !c.state.feeds.is_busy("gh-lists-hosts")
    })
    .await;
    let st = get_json(&c, "/feeds/gh-lists-hosts/status").await;
    assert_eq!(
        st["totals"]["dns"], 2,
        "gate edit must not let a format_mismatch blob replace active data: {st}"
    );

    // 7c. An edit of the format itself ends the mismatch: the file is judged as the new format.
    let mut rules_def = get_json(&c, "/feeds/gh-lists-hosts").await;
    rules_def["format"] = json!("suricata");
    rules_def["format_options"] = json!({});
    rules_def["update_gates"]["min_change_allowance"] = json!(1000);
    rules_def["update_gates"]["reject_drop_ratio"] = Value::Null;
    let (st, v) = put(&c, "/feeds/gh-lists-hosts", rules_def).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("the file in its corrected format", || async {
        let runs = get_json(&c, "/feeds/gh-lists-hosts/runs?limit=1").await;
        let r = &runs["items"][0];
        r["status"] == "accepted" && r["resolution"]["by"] == "settings_changed"
    })
    .await;

    // 8. A valid MISP warninglist larger than 256 KiB detects cleanly and downloads without
    //    false format_mismatch rejections.
    let mut big_misp = String::from("{\"description\":\"Large MISP\",\"list\":[");
    let mut idx = 0usize;
    while big_misp.len() < picket_rules::detect::MAX_DETECT_BYTES + 24 * 1024 {
        if idx > 0 {
            big_misp.push(',');
        }
        big_misp.push_str(&format!("\"entry-{idx:06}.good.example\""));
        idx += 1;
    }
    big_misp.push_str("],\"name\":\"Large MISP\",\"type\":\"hostname\",\"version\":1}");
    {
        let mut r = repo.lock().unwrap();
        r.set(
            3,
            &[
                ("lists/big-misp.json", &big_misp),
                ("cap/a.txt", "||cap-a.example^\n"),
                ("cap/b.txt", "||cap-b.example^\n"),
                ("cap/c.txt", "||cap-c.example^\n"),
            ],
        );
    }
    check_provider(&c, "gh").await;
    settle(&c, "gh").await;
    let (st, probes) = post(
        &c,
        "/feed-providers/gh/files/probe",
        json!({"files": ["lists/big-misp.json", "cap/a.txt", "cap/b.txt", "cap/c.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{probes}");
    let big_probe = probes
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["file"] == "lists/big-misp.json")
        .unwrap();
    assert_eq!(
        big_probe["detected_format"], "misp-warninglist",
        "MISP warninglist >256 KiB must stream-detect cleanly: {big_probe}"
    );

    // 9. Batch apply capacity check accounts for glob-selected files + explicit additions together
    //    and rolls back atomically so a requested addition is never silently skipped.
    let (st, v) = put(&c, "/settings", json!({"feeds": {"max_per_provider": 7}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({
            "add": [{"file": "cap/c.txt", "bundles": ["block-common"]}],
            "inclusion_pattern": "cap/*.txt"
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "glob + explicit add exceeding max_per_provider must fail atomically: {v}"
    );
    for fid in ["gh-cap-a", "gh-cap-b", "gh-cap-c"] {
        assert_eq!(
            ui(&c, Method::GET, &format!("/feeds/{fid}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "no feed ({fid}) may be created when batch apply exceeds provider cap"
        );
    }

    // 10. Atomic swap at cap (`remove` + `add` at `max_per_provider`): must neither fail capacity
    //     nor resurrect the removed feed.
    let (st, v) = put(&c, "/settings", json!({"feeds": {"max_per_provider": 6}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = post(
        &c,
        "/feed-providers/gh/files/apply",
        json!({
            "remove": ["gh-lists-ab"],
            "add": [{"file": "cap/c.txt", "bundles": ["block-common"]}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "swap at cap should succeed: {v}");
    assert_eq!(
        ui(&c, Method::GET, "/feeds/gh-lists-ab")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "removed feed must stay deleted and not be resurrected: {v}"
    );
    assert_eq!(
        ui(&c, Method::GET, "/feeds/gh-cap-c")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK,
        "replacement feed must be created: {v}"
    );
}

/// Hostname-only MISP events with an untyped inclusion glob resolve cleanly to `plain` via the
/// module's declared format, retain attribute `first_seen` dates, skip empty/failed probes safely,
/// reject unsupported explicit formats, and survive reload without format mismatches.
#[tokio::test(flavor = "multi_thread")]
async fn misp_untyped_glob_detects_hostname_only_event_retains_first_seen_and_handles_empty_failed_probes() {
    const MISP_HOST: &str = "misp.example";
    const HOST_UUID: &str = "11111111-1111-4111-8111-111111111111";
    const EMPTY_UUID: &str = "22222222-2222-4222-8222-222222222222";
    const FAIL_UUID: &str = "33333333-3333-4333-8333-333333333333";

    let index = json!([
        {"id": "1", "uuid": HOST_UUID, "info": "Hostname Only", "timestamp": "1739600000", "published": true},
        {"id": "2", "uuid": EMPTY_UUID, "info": "Empty Event", "timestamp": "1739600000", "published": true},
        {"id": "3", "uuid": FAIL_UUID, "info": "Failing Event", "timestamp": "1739600000", "published": true},
    ])
    .to_string();
    let host_event = json!({
        "Event": {
            "uuid": HOST_UUID,
            "timestamp": "1739600000",
            "Attribute": [
                {
                    "type": "hostname",
                    "to_ids": true,
                    "value": "c2.host-only.example",
                    "first_seen": "2025-02-01T10:20:30Z",
                    "timestamp": "1739000000"
                },
                {
                    "type": "hostname",
                    "to_ids": true,
                    "value": "beacon.host-only.example",
                    "timestamp": "1739500000"
                }
            ]
        }
    })
    .to_string();
    let empty_event = json!({
        "Event": {
            "uuid": EMPTY_UUID,
            "timestamp": "1739600000",
            "Attribute": [
                {"type": "sha256", "to_ids": true, "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "timestamp": "1739500000"}
            ]
        }
    })
    .to_string();

    let srv = TestServer::start(&[MISP_HOST], move |s: &Seen| match s.path.as_str() {
        "/events/index" => Reply::ok(index.clone()).header("content-type", "application/json"),
        p if p == format!("/events/view/{HOST_UUID}") => {
            Reply::ok(host_event.clone()).header("content-type", "application/json")
        }
        p if p == format!("/events/view/{EMPTY_UUID}") => {
            Reply::ok(empty_event.clone()).header("content-type", "application/json")
        }
        p if p == format!("/events/view/{FAIL_UUID}") => Reply::status(500),
        _ => Reply::status(404),
    })
    .await;

    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "misp",
            "name": "MISP",
            "module": "misp",
            "config": {"url": format!("https://{MISP_HOST}")},
            "files": [{"match": "*"}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");

    // Initial check probes all matched events; only the hostname-only event resolves to Plain and
    // creates + ingests a feed, while empty and failed probes are skipped safely.
    wait_until("hostname-only MISP feed created and ingested", || async {
        let Some(feed) = c.state.feeds.def("misp-hostname-only") else {
            return false;
        };
        if feed.format != picket_core::config::model::FeedFormat::Plain {
            return false;
        }
        let st = get_json(&c, "/feeds/misp-hostname-only/status").await;
        st["totals"]["dns"].as_u64() == Some(2)
            && !c.state.feeds.is_checking("misp")
            && !c.state.feeds.is_busy("misp-hostname-only")
    })
    .await;

    let provider_feeds = c.state.feeds.provider_feeds("misp");
    assert_eq!(
        provider_feeds.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(),
        vec!["misp-hostname-only"],
        "empty and failing MISP events must not auto-create feeds"
    );

    // Verify attribute first-seen dates (explicit `first_seen` and fallback attribute `timestamp`)
    // are retained on the ingested entries.
    let entries = get_json(&c, "/feeds/misp-hostname-only/entries").await;
    let items = entries["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{entries}");
    let entry_by_raw = |raw: &str| {
        items
            .iter()
            .find(|e| e["raw"] == raw)
            .unwrap_or_else(|| panic!("missing entry {raw}: {entries}"))
    };
    let c2_seen = entry_by_raw("c2.host-only.example")["first_seen_at"]
        .as_str()
        .unwrap();
    assert!(
        c2_seen.starts_with("2025-02-01T10:20:30"),
        "expected explicit first_seen to be retained: {c2_seen}"
    );
    let beacon_expected = jiff::Timestamp::from_second(1_739_500_000).unwrap().to_string();
    let beacon_seen = entry_by_raw("beacon.host-only.example")["first_seen_at"]
        .as_str()
        .unwrap();
    assert!(
        beacon_seen.starts_with(beacon_expected.trim_end_matches('Z')),
        "expected attribute timestamp fallback to be retained: got {beacon_seen}, want prefix {beacon_expected}"
    );

    // Listing exposes persisted probe/confirmation state for all three events.
    let listing = get_json(&c, "/feed-providers/misp/listing").await;
    let row = |name: &str| {
        listing["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["file"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing listing row {name}: {listing}"))
    };
    assert_eq!(row("Hostname Only")["feed"], "misp-hostname-only");
    assert_eq!(row("Hostname Only")["detect_outcome"], "detected");
    assert_eq!(row("Hostname Only")["detected_format"], "plain");
    assert_eq!(row("Hostname Only")["confirmed_format"], "plain");
    assert!(row("Empty Event")["feed"].is_null());
    assert_eq!(row("Empty Event")["detect_outcome"], "empty");
    assert!(row("Empty Event")["detected_format"].is_null());
    assert!(row("Failing Event")["feed"].is_null());
    assert_eq!(row("Failing Event")["detect_outcome"], "error");
    assert!(row("Failing Event")["detected_format"].is_null());

    // Direct probe endpoint narrows hostname-only output to Plain and preserves empty/error safely.
    let (st, probes) = post(
        &c,
        "/feed-providers/misp/files/probe",
        json!({"files": ["Hostname Only", "Empty Event", "Failing Event"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{probes}");
    let probe_of = |name: &str| {
        probes
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["file"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(probe_of("Hostname Only")["outcome"], "detected");
    assert_eq!(probe_of("Hostname Only")["detected_format"], "plain");
    assert_eq!(probe_of("Hostname Only")["candidates"], json!(["plain"]));
    assert_eq!(probe_of("Empty Event")["outcome"], "empty");
    assert!(probe_of("Empty Event")["detected_format"].is_null());
    assert_eq!(probe_of("Failing Event")["outcome"], "error");
    assert!(probe_of("Failing Event")["detected_format"].is_null());

    // `files/apply` refuses untyped empty/failed probes and unsupported explicit formats, but
    // allows explicit `plain` selection.
    let (st, v) = post(
        &c,
        "/feed-providers/misp/files/apply",
        json!({"add": [{"file": "Empty Event"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["issues"][0]["code"], "format_required");

    let (st, v) = post(
        &c,
        "/feed-providers/misp/files/apply",
        json!({"add": [{"file": "Failing Event"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["issues"][0]["code"], "format_required");

    let (st, v) = post(
        &c,
        "/feed-providers/misp/files/apply",
        json!({"add": [{"file": "Empty Event", "format": "adblock"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["issues"][0]["code"], "format_not_supported");

    let (st, v) = post(
        &c,
        "/feed-providers/misp/files/apply",
        json!({"add": [{"file": "Empty Event", "format": "plain"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["added"], json!(["misp-empty-event"]));

    // Restarting Core on the persisted data directory and re-checking preserves state, retains
    // first-seen dates, does not trigger format_mismatch, and never creates the failing event.
    c.stop.cancel();
    let restart_dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), restart_dir.path());
    let init = c.init.clone();
    drop(c);
    let c = common::start_core_in(
        restart_dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            ..Default::default()
        },
    )
    .await;
    check_provider(&c, "misp").await;
    settle(&c, "misp").await;

    let mut feed_ids: Vec<String> = c
        .state
        .feeds
        .provider_feeds("misp")
        .into_iter()
        .map(|f| f.id)
        .collect();
    feed_ids.sort();
    assert_eq!(feed_ids, vec!["misp-empty-event", "misp-hostname-only"]);
    let runs_after = get_json(&c, "/feeds/misp-hostname-only/runs?limit=5").await;
    assert!(
        runs_after["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["gate"] != "format_mismatch"),
        "hostname-only MISP feed must stay compatible on reload/recheck: {runs_after}"
    );
    let listing_after = get_json(&c, "/feed-providers/misp/listing").await;
    let row_after = |name: &str| {
        listing_after["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["file"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(row_after("Hostname Only")["confirmed_format"], "plain");
    assert_eq!(row_after("Empty Event")["confirmed_format"], "plain");
    assert_eq!(row_after("Failing Event")["detect_outcome"], "error");
    assert!(row_after("Failing Event")["feed"].is_null());
}

#[tokio::test]
async fn duplicate_archive_probes_preserve_request_order_and_cached_format() {
    use picket_core::feeds::store::load_provider_file_formats;
    use picket_provider_sdk::testkit::tar;

    let archive = tar(&[
        (b"empty.txt", 0, b"# comment only\n"),
        (b"rules.txt", 0, b"||ad.example^\n||track.example^\n"),
    ]);
    let srv = TestServer::start(&["lists.example"], move |_| Reply::ok(archive.clone())).await;
    let c = core_with(Some(&srv), None).await;
    let (status, body) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "parts", "name": "Parts", "module": "http",
            "config": {"url": "https://lists.example/bundle.tar", "archive": "tar"}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, probes) = post(
        &c,
        "/feed-providers/parts/files/probe",
        json!({"files": ["rules.txt", "empty.txt", "rules.txt"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{probes}");
    assert_eq!(probes.as_array().unwrap().len(), 2, "{probes}");
    assert_eq!(probes[0]["file"], "rules.txt");
    assert_eq!(probes[0]["outcome"], "detected");
    assert_eq!(probes[0]["detected_format"], "adblock");
    assert_eq!(probes[1]["file"], "empty.txt");
    assert_eq!(probes[1]["outcome"], "empty");

    let cached = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(load_provider_file_formats(db, "parts")?))
        .await
        .unwrap();
    assert_eq!(cached["rules.txt"].outcome, "detected");
    assert_eq!(cached["rules.txt"].detected_format.as_deref(), Some("adblock"));
}

/// Multi-format HTTP sources (both single-file and tar archive) read bare names as Plain, leave a
/// file of several formats for the operator and handle empty or failed probes safely.
#[tokio::test(flavor = "multi_thread")]
async fn http_multi_format_sources_preserve_ambiguity_and_handle_empty_and_failed_probes() {
    use picket_provider_sdk::testkit::tar;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    const HTTP_HOST: &str = "lists.example";
    let archive = tar(&[
        (b"mixed.txt", 0, b"bare1.example\n0.0.0.0 host1.example\n"),
        (b"hosts.txt", 0, b"0.0.0.0 blocked.example\n"),
        (b"empty.txt", 0, b"# comment only\n\n"),
    ]);
    let limited = Arc::new(AtomicBool::new(false));
    let limit = limited.clone();
    let srv = TestServer::start(&[HTTP_HOST], move |s: &Seen| match s.path.as_str() {
        "/bare.txt" => Reply::ok("bare1.example\nbare2.example\n"),
        "/empty.txt" => Reply::ok("# just a comment\n"),
        "/fail.txt" => Reply::status(500),
        "/limited.txt" if limit.load(SeqCst) => Reply::status(429).header("retry-after", "600"),
        "/bundle.tar" => Reply::ok(archive.clone()),
        _ => Reply::status(404),
    })
    .await;

    let c = core_with(Some(&srv), None).await;

    // 1. Single-file HTTP sources: bare hostnames are Plain; empty and 500 stay empty/error.
    for (id, path) in [
        ("http-bare", "/bare.txt"),
        ("http-empty", "/empty.txt"),
        ("http-fail", "/fail.txt"),
    ] {
        let (st, v) = post(
            &c,
            "/feed-providers",
            json!({
                "id": id,
                "name": id,
                "module": "http",
                "config": {"url": format!("https://{HTTP_HOST}{path}")},
                "exclude": ["response"]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
    }

    let (st, bare_probe) = post(
        &c,
        "/feed-providers/http-bare/files/probe",
        json!({"files": ["response"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bare_probe}");
    assert_eq!(bare_probe[0]["outcome"], "detected");
    assert_eq!(bare_probe[0]["detected_format"], "plain");
    assert_eq!(bare_probe[0]["candidates"], json!(["plain", "adblock"]));

    let (st, empty_probe) = post(
        &c,
        "/feed-providers/http-empty/files/probe",
        json!({"files": ["response"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{empty_probe}");
    assert_eq!(empty_probe[0]["outcome"], "empty");
    assert!(empty_probe[0]["detected_format"].is_null());

    let (st, fail_probe) = post(
        &c,
        "/feed-providers/http-fail/files/probe",
        json!({"files": ["response"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fail_probe}");
    assert_eq!(fail_probe[0]["outcome"], "error");
    assert!(fail_probe[0]["detected_format"].is_null());

    // 2. Multi-file HTTP tar archive with untyped glob: hosts.txt auto-creates, mixed.txt stays
    //    ambiguous and skipped, empty.txt stays empty and skipped.
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "http-tar",
            "name": "HTTP Tar",
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/bundle.tar"), "archive": "tar"},
            "files": [{"match": "*.txt", "feed": {"format_options": {"domains_as": "exact", "all_as_dns": false}}}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");

    wait_until("http tar auto-creates only unambiguous hosts feed", || async {
        c.state.feeds.def("http-tar-hosts").is_some() && !c.state.feeds.is_checking("http-tar")
    })
    .await;
    assert_eq!(
        c.state
            .feeds
            .provider_feeds("http-tar")
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>(),
        vec!["http-tar-hosts"],
        "ambiguous mixed.txt and empty.txt must not auto-create feeds"
    );

    let (st, v) = post(
        &c,
        "/feed-providers/http-tar/files/apply",
        json!({"add": [{"file": "mixed.txt"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["issues"][0]["code"], "ambiguous_format");

    let (st, v) = post(
        &c,
        "/feed-providers/http-tar/files/apply",
        json!({"add": [{"file": "mixed.txt", "format": "adblock", "feed": {"format_options": {"bare_ips": "keep"}}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["added"], json!(["http-tar-mixed"]));
    // The entry's options hold beside the request's, before what a download starts with.
    let v = get_json(&c, "/feeds/http-tar-mixed/resolved").await;
    assert_eq!(
        v["stored"]["format_options"],
        json!({"domains_as": "exact", "bare_ips": "keep", "literal_punycode": true, "all_as_dns": false,
               "important_all_as_dns": false})
    );

    // 3. A rate limit met by a probe holds for the next one: the server isn't asked again.
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "http-limited", "name": "http-limited", "module": "http",
               "config": {"url": format!("https://{HTTP_HOST}/limited.txt")}, "exclude": ["response"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("the provider's own check", || async {
        srv.seen().iter().any(|s| s.path == "/limited.txt") && !c.state.feeds.is_checking("http-limited")
    })
    .await;
    srv.clear();
    limited.store(true, SeqCst);
    let probe = || {
        post(
            &c,
            "/feed-providers/http-limited/files/probe",
            json!({"files": ["response"]}),
        )
    };
    let (st, v) = probe().await;
    let error = v[0]["error"].as_str().unwrap_or_default();
    assert!(
        st == StatusCode::OK && error.starts_with("rate limited until"),
        "{st} {v}"
    );
    let (st, v) = probe().await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(srv.seen().iter().filter(|s| s.path == "/limited.txt").count(), 1);
}

/// A new download covers the subdomains of a list's names. Adding one straight to an allow bundle
/// is refused as a whole until the request accepts that, with exact names it asks nothing, and a
/// preset, which nobody is there to accept, stops and says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_feed_joins_what_lets_through_only_when_accepted() {
    let c = core_with(None, None).await;
    for id in ["wide", "narrow"] {
        let provider = json!({"id": id, "name": id, "module": "http", "enabled": false,
                              "config": {"url": format!("https://lists.example/{id}.txt")}});
        let (st, v) = post(&c, "/feed-providers", provider).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
    }
    let add = |extra: Value| {
        let mut file = json!({"file": "response", "format": "plain", "bundles": ["allow-common"]});
        file.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"add": [file]})
    };
    let mut bundle = json!({"id": "more", "name": "More", "purpose": "allow", "feeds": []});
    let (st, v) = post(&c, "/bundles", bundle.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    // One answer names every place of the request.
    let both = add(json!({"bundles": ["allow-common", "more"]}));
    let (st, v) = post(&c, "/feed-providers/wide/files/apply", both).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "subdomains_review", "{v}");
    let accept_both = v["error"]["details"]["accept"].clone();
    assert_eq!(
        v["error"]["details"],
        json!({"total": 1, "accept": accept_both, "feeds": [{"feed": "wide", "options": ["domains_as"], "names": null, "all_rules": null,
               "places": [{"role": "allow", "bundle": "allow-common"}, {"role": "allow", "bundle": "more"}]}]})
    );
    let model = c.state.config.model().await.unwrap();
    assert!(!model.feeds.contains_key("wide"), "nothing is added");
    // Accepting those places is not accepting others.
    let mut accepted = add(json!({}));
    accepted["accept_subdomains"] = accept_both;
    let (st, v) = post(&c, "/feed-providers/wide/files/apply", accepted.clone()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    accepted["accept_subdomains"] = json!(common::accept_of(&v));
    let (st, v) = post(&c, "/feed-providers/wide/files/apply", accepted).await;
    assert_eq!(
        (st, &v["bundles_updated"]),
        (StatusCode::OK, &json!(["allow-common"])),
        "{v}"
    );
    let exact = add(json!({"feed": {"format_options": {"domains_as": "exact"}}}));
    let (st, v) = post(&c, "/feed-providers/narrow/files/apply", exact).await;
    assert_eq!(
        (st, &v["bundles_updated"]),
        (StatusCode::OK, &json!(["allow-common"])),
        "{v}"
    );

    // The option goes with the others a save takes.
    bundle["feeds"] = json!([{"feed": "wide"}]);
    let revision = get_json(&c, "/bundles/more").await["revision"].clone();
    let path = format!(
        "/bundles/more?base_revision={}&review_broad=true",
        revision.as_str().unwrap()
    );
    let (st, v) = put(&c, &path, bundle.clone()).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("subdomains_review")),
        "{v}"
    );
    // Another feed of the same save covers subdomains by the time it is accepted: it is named too.
    let accept_one = common::accept_of(&v);
    let also = |domains_as: &str| json!({"id": "also", "name": "also", "format": "plain", "format_options": {"domains_as": domains_as}});
    let (st, v) = post(&c, "/feeds", also("exact")).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    bundle["feeds"] = json!([{"feed": "wide"}, {"feed": "also"}]);
    let (st, v) = put(&c, "/feeds/also", also("subdomains")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = put(
        &c,
        &format!("{path}&accept_subdomains={accept_one}"),
        bundle.clone(),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["details"]["total"]),
        (StatusCode::CONFLICT, &json!(2)),
        "{v}"
    );
    assert_eq!(
        get_json(&c, "/bundles/more").await["feeds"],
        json!([]),
        "nothing is attached"
    );
    let accept_two = common::accept_of(&v);
    let (st, v) = put(&c, &format!("{path}&accept_subdomains={accept_two}"), bundle).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let lookup = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "scope": {"include_bundles": [], "exclude_bundles": ["block-common"]}});
    let (st, v) = post(&c, "/lookup-providers", lookup.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let mut both = lookup;
    both["scope"]["exclude_bundles"] = json!(["block-common", "more-blocks"]);
    let blocks = json!({"id": "more-blocks", "name": "b", "purpose": "block", "feeds": [{"feed": "wide"}]});
    let (st, v) = post(&c, "/bundles", blocks).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let path = "/lookup-providers/lp?clear_cached_verdicts=true";
    let (st, v) = put(&c, path, both.clone()).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("subdomains_review")),
        "{v}"
    );
    let named = common::accept_of(&v);
    let (st, v) = put(&c, &format!("{path}&accept_subdomains=true"), both.clone()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "it names nothing: {v}");
    let (st, v) = put(&c, &format!("{path}&accept_subdomains={named}"), both).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = post(&c, "/feed-presets/alphamountain-threat-1000", json!({})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["pending"]["state"], "refused", "{v}");
    assert!(
        v["pending"]["detail"].as_str().unwrap().contains("subdomains"),
        "{v}"
    );
    let model = c.state.config.model().await.unwrap();
    let feed = &v["feeds"][0];
    assert!(model.feeds.contains_key(feed.as_str().unwrap()), "{v}");
    let members = &model.bundles["block-common"].feeds;
    assert!(members.iter().all(|m| *feed != m.feed.as_str()));
}

/// A request that removes a feed and adds one puts a new feed in the bundle, also when both get one
/// id, as `list.txt` and `list.csv` do, or the same file twice: it asks like any new feed. Adding a
/// file whose feed is there already asks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_that_replaces_another_under_its_id_is_asked_about() {
    use picket_provider_sdk::testkit::tar;

    let server = TestServer::start(&["lists.example"], |_req| {
        Reply::ok(tar(&[
            (b"list.txt", 0, b"one.example\n"),
            (b"list.csv", 0, b"two.example\n"),
        ]))
    })
    .await;
    let c = core_with(Some(&server), None).await;
    let provider = json!({"id": "p", "name": "p", "module": "http",
        "config": {"url": "https://lists.example/lists.tar", "archive": "tar"}});
    let (st, v) = post(&c, "/feed-providers", provider).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    check_provider(&c, "p").await;
    settle(&c, "p").await;
    let path = "/feed-providers/p/files/apply";
    let add = |file: &str| json!({"file": file, "format": "plain", "bundles": ["allow-common"]});
    let asked = async |mut body: Value| {
        let (st, v) = post(&c, path, body.clone()).await;
        assert_eq!(
            (st, &v["error"]["details"]["feeds"][0]["places"]),
            (
                StatusCode::CONFLICT,
                &json!([{"role": "allow", "bundle": "allow-common"}])
            ),
            "{v}"
        );
        let accept = common::accept_of(&v);
        body["accept_subdomains"] = json!(accept);
        let (st, v) = post(&c, path, body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["added"], json!(["p-list"]));
        accept
    };
    let accepted = asked(json!({"add": [add("list.txt")]})).await;
    let (st, v) = post(&c, path, json!({"add": [add("list.txt")]})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // What was accepted for the one file is not accepted for the other.
    let other = json!({"remove": ["p-list"], "add": [add("list.csv")], "accept_subdomains": accepted});
    let (st, v) = post(&c, path, other).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    for file in ["list.csv", "list.csv"] {
        asked(json!({"remove": ["p-list"], "add": [add(file)]})).await;
    }
    let model = c.state.config.model().await.unwrap();
    assert_eq!(model.feeds["p-list"].file.as_deref(), Some("list.csv"));
}

/// A first file with nothing in it says nothing about the addresses of the one that comes.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_first_file_leaves_the_choice_to_the_next() {
    use std::sync::{Arc, Mutex};

    let body = Arc::new(Mutex::new("# temporarily empty\n"));
    let serves = body.clone();
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| {
        Reply::ok(*serves.lock().unwrap())
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let add = json!({"url": "https://lists.example/ips.txt", "provider": "ips", "feed": {"format": "plain"}});
    let (st, v) = post(&c, "/feed-providers-add-url", add).await;
    assert_eq!((st, v["feed"].as_str()), (StatusCode::OK, Some("ips")), "{v}");
    wait_until("the empty run", || async {
        newest_run(&c, "ips").await["status"] == "rejected" && !c.state.feeds.is_busy("ips")
    })
    .await;
    let options = || async { get_json(&c, "/feeds/ips/resolved").await["stored"]["format_options"].clone() };
    assert_eq!(
        options().await,
        json!({"domains_as": "subdomains", "literal_punycode": true})
    );
    // An option that someone resets meanwhile stays unset.
    let def = json!({"id": "ips", "name": "ips", "format": "plain", "format_options": {"domains_as": "subdomains"}});
    let (st, v) = put(&c, "/feeds/ips", def).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    *body.lock().unwrap() = "192.0.2.1\n198.51.100.0/24\n";
    // The edit has the rejected file judged again first.
    common::feeds::check_now(&c, "ips").await;
    wait_until("the list", || async {
        newest_run(&c, "ips").await["status"] == "accepted" && !c.state.feeds.is_busy("ips")
    })
    .await;
    assert_eq!(
        options().await,
        json!({"domains_as": "subdomains", "bare_ips": "keep"})
    );
    assert_eq!(newest_run(&c, "ips").await["added"]["ip"], 2);
}

/// A probe by hand stores what it finds and adds no feed: the next check does.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_adds_the_feed_of_a_file_probed_before() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let up = Arc::new(AtomicBool::new(false));
    let serves = up.clone();
    let srv = TestServer::start(&["lists.example"], move |_: &Seen| {
        match serves.load(Ordering::Relaxed) {
            true => Reply::ok("||a.example.com^\n"),
            false => Reply::status(404),
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let provider = json!({"id": "p", "name": "p", "module": "http",
                          "config": {"url": "https://lists.example/list.txt"}});
    assert_eq!(post(&c, "/feed-providers", provider).await.0, StatusCode::CREATED);
    let outcome =
        || async { get_json(&c, "/feed-providers/p/listing").await["items"][0]["detect_outcome"].clone() };
    wait_until("the first check's probe", || async {
        outcome().await == "error" && !c.state.feeds.is_checking("p")
    })
    .await;
    up.store(true, Ordering::Relaxed);
    let (st, v) = post(
        &c,
        "/feed-providers/p/files/probe",
        json!({"files": ["response"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(outcome().await, "detected");
    assert!(c.state.feeds.def("p").is_none());
    check_provider(&c, "p").await;
    wait_until("the feed", || async { c.state.feeds.def("p").is_some() }).await;
}

/// Core exposes provider-specific `lists_files` capability on provider status:
/// - true at creation for listing modules and explicit HTTP `tar` (even before discovery);
/// - false for HTTP `auto` before archive discovery and for single-file sources (`archive: none`,
///   plain responses, standalone gzip, alphaMountain);
/// - flips true for HTTP `auto` once an archive listing is discovered, and back to false if the
///   source reverts to a single response;
/// - saving and reloading a glob selects newly discovered matching members (including cached
///   listings on 304 Not Modified) while preserving existing feeds and bundle memberships.
#[tokio::test(flavor = "multi_thread")]
async fn http_archive_capability_and_glob_selection_preserve_existing_membership() {
    use picket_provider_sdk::testkit::{gzip, tar};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const HTTP_HOST: &str = "lists.example";

    #[derive(Clone)]
    struct VersionedBody {
        etag: &'static str,
        body: Vec<u8>,
    }

    let tar_state = Arc::new(Mutex::new(VersionedBody {
        etag: "\"tar-v1\"",
        body: tar(&[
            (b"lists/one.txt", 0, b"0.0.0.0 tar-one.example\n"),
            (b"other/skip.txt", 0, b"||tar-skip.example^\n"),
        ]),
    }));
    let auto_state = Arc::new(Mutex::new(VersionedBody {
        etag: "\"auto-plain\"",
        body: b"||auto-single.example^\n".to_vec(),
    }));
    let revert_state = Arc::new(Mutex::new(VersionedBody {
        etag: "\"revert-tar\"",
        body: tar(&[(b"lists/a.txt", 0, b"0.0.0.0 revert-a.example\n")]),
    }));
    let auto_304_hits = Arc::new(AtomicUsize::new(0));

    let single_gz = gzip(b"||gz-single.example^\n");
    let tar_gz = gzip(&tar(&[(b"lists/gz.txt", 0, b"0.0.0.0 tar-gz.example\n")]));
    let none_tar = tar(&[(b"lists/a.txt", 0, b"||none-a.example^\n")]);

    let tar_srv = Arc::clone(&tar_state);
    let auto_srv = Arc::clone(&auto_state);
    let revert_srv = Arc::clone(&revert_state);
    let auto_304_srv = Arc::clone(&auto_304_hits);

    let reply_versioned =
        |seen: &Seen, st: &Arc<Mutex<VersionedBody>>, hits_304: Option<&Arc<AtomicUsize>>| {
            let cur = st.lock().unwrap().clone();
            if seen.header("if-none-match") == Some(cur.etag) {
                if let Some(counter) = hits_304 {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                Reply::status(304).header("etag", cur.etag)
            } else {
                Reply::ok(cur.body).header("etag", cur.etag)
            }
        };

    let srv = TestServer::start(&[HTTP_HOST], move |s: &Seen| match s.path.as_str() {
        "/single.txt" => Reply::ok("||single.example^\n"),
        "/single.txt.gz" => Reply::ok(single_gz.clone()),
        "/bundle.tar.gz" => Reply::ok(tar_gz.clone()),
        "/none.tar" => Reply::ok(none_tar.clone()),
        "/bundle.tar" => reply_versioned(s, &tar_srv, None),
        "/auto" => reply_versioned(s, &auto_srv, Some(&auto_304_srv)),
        "/revert" => reply_versioned(s, &revert_srv, None),
        _ => Reply::status(404),
    })
    .await;

    let c = core_with(Some(&srv), None).await;

    let provider_checks = |pid: &'static str| {
        let c = &c;
        async move {
            q_i64(
                c,
                "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1",
                pid,
            )
            .await
        }
    };

    let run_check = |pid: &'static str| {
        let c = &c;
        async move {
            settle(c, pid).await;
            let before = provider_checks(pid).await;
            check_provider(c, pid).await;
            wait_until("provider check recorded", || async {
                provider_checks(pid).await > before && !c.state.feeds.is_checking(pid)
            })
            .await;
            settle(c, pid).await;
        }
    };

    // 1. Create providers covering static listing, explicit tar, auto discovery, and single-file sources.
    for body in [
        json!({
            "id": "gh-idle",
            "name": "GH Idle",
            "enabled": false,
            "module": "github",
            "config": {"owner": "org", "repo": "lists"}
        }),
        json!({
            "id": "am-single",
            "name": "AlphaMountain",
            "enabled": false,
            "module": "alphamountain_threat_1000",
            "config": {"min_risk_score": 7.0}
        }),
        json!({
            "id": "http-none",
            "name": "HTTP None",
            "enabled": false,
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/none.tar"), "archive": "none"}
        }),
        json!({
            "id": "http-gz",
            "name": "HTTP Standalone Gzip",
            "enabled": false,
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/single.txt.gz")}
        }),
        json!({
            "id": "http-gzip-tar",
            "name": "HTTP Explicit Gzip Tar",
            "enabled": false,
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/bundle.tar.gz"), "archive": "gzip"}
        }),
        json!({
            "id": "http-tar",
            "name": "HTTP Explicit Tar",
            "enabled": false,
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/bundle.tar"), "archive": "tar"}
        }),
        json!({
            "id": "http-auto",
            "name": "HTTP Auto",
            "enabled": false,
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/auto")}
        }),
        json!({
            "id": "http-revert",
            "name": "HTTP Revert",
            "enabled": false,
            "module": "http",
            "config": {"url": format!("https://{HTTP_HOST}/revert")}
        }),
    ] {
        let (st, v) = post(&c, "/feed-providers", body).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
    }

    // Before any check: github and explicit tar report lists_files=true; auto and single-file report false.
    for (id, expected) in [
        ("gh-idle", true),
        ("http-tar", true),
        ("am-single", false),
        ("http-none", false),
        ("http-gz", false),
        ("http-gzip-tar", false),
        ("http-auto", false),
        ("http-revert", false),
    ] {
        let st = get_json(&c, &format!("/feed-providers/{id}/status")).await;
        assert_eq!(st["lists_files"], expected, "{id}: {st}");
    }
    let all_status = get_json(&c, "/feed-provider-status?limit=50").await;
    let status_by_id: std::collections::BTreeMap<String, bool> = all_status["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["provider"].as_str().unwrap().to_string(),
                row["lists_files"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(status_by_id.get("http-tar"), Some(&true));
    assert_eq!(status_by_id.get("http-auto"), Some(&false));
    assert_eq!(status_by_id.get("http-none"), Some(&false));

    // Config change via PUT immediately updates GET /feed-providers/{id}/status lists_files.
    let mut toggle = get_json(&c, "/feed-providers/http-none").await;
    toggle["config"]["archive"] = json!("tar");
    let (st, v) = put(&c, "/feed-providers/http-none", toggle.clone()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        get_json(&c, "/feed-providers/http-none/status").await["lists_files"],
        true
    );
    toggle["config"]["archive"] = json!("none");
    let (st, v) = put(&c, "/feed-providers/http-none", toggle).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        get_json(&c, "/feed-providers/http-none/status").await["lists_files"],
        false
    );

    // 2. Single-file HTTP sources (archive: none and standalone gzip) stay lists_files=false after check.
    for pid in ["http-none", "http-gz"] {
        let mut p = get_json(&c, &format!("/feed-providers/{pid}")).await;
        p["enabled"] = json!(true);
        let (st, v) = put(&c, &format!("/feed-providers/{pid}"), p).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        wait_until("single-file check completed", || async {
            provider_checks(pid).await >= 1 && !c.state.feeds.is_checking(pid)
        })
        .await;
        settle(&c, pid).await;
        let st_json = get_json(&c, &format!("/feed-providers/{pid}/status")).await;
        assert_eq!(st_json["lists_files"], false, "{pid}: {st_json}");
        assert!(st_json["listing"].is_null(), "{pid}: {st_json}");
    }

    // 3. Explicit tar: save and reload a glob BEFORE discovery, then verify initial discovery,
    //    bundle membership preservation, and newly discovered matching member selection.
    let (st, v) = post(
        &c,
        "/feed-providers/http-tar/files/apply",
        json!({"inclusion_pattern": "lists/*.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let reloaded_tar = get_json(&c, "/feed-providers/http-tar").await;
    assert_eq!(reloaded_tar["files"], json!([{"match": "lists/*.txt"}]));

    let mut enable_tar = reloaded_tar;
    enable_tar["enabled"] = json!(true);
    let (st, v) = put(&c, "/feed-providers/http-tar", enable_tar).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("explicit tar discovers lists/one.txt", || async {
        c.state.feeds.def("http-tar-lists-one").is_some() && !c.state.feeds.is_checking("http-tar")
    })
    .await;
    settle(&c, "http-tar").await;
    assert!(c.state.feeds.def("http-tar-other-skip").is_none());
    let tar_status = get_json(&c, "/feed-providers/http-tar/status").await;
    assert_eq!(tar_status["lists_files"], true);
    assert_eq!(tar_status["listing"]["files"], 2);

    // Attach existing tar feed to block-common.
    let mut bc = get_json(&c, "/bundles/block-common").await;
    bc["feeds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"feed": "http-tar-lists-one"}));
    let (st, v) = put(&c, "/bundles/block-common", bc).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    // Publish v2 of bundle.tar with a newly discovered matching member and a non-matching member.
    *tar_state.lock().unwrap() = VersionedBody {
        etag: "\"tar-v2\"",
        body: tar(&[
            (b"lists/one.txt", 0, b"0.0.0.0 tar-one.example\n"),
            (b"lists/two.txt", 0, b"0.0.0.0 tar-two.example\n"),
            (b"other/skip.txt", 0, b"||tar-skip.example^\n"),
            (b"other/two.txt", 0, b"||tar-other-two.example^\n"),
        ]),
    };
    run_check("http-tar").await;
    assert!(
        c.state.feeds.def("http-tar-lists-two").is_some(),
        "newly discovered matching tar member must be selected"
    );
    assert!(c.state.feeds.def("http-tar-other-two").is_none());
    assert!(c.state.feeds.def("http-tar-lists-one").is_some());
    let bc_after_tar = get_json(&c, "/bundles/block-common").await;
    assert!(
        bc_after_tar["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "http-tar-lists-one"),
        "existing tar feed bundle membership must be preserved: {bc_after_tar}"
    );

    // Clearing the glob on an archive provider removes only the glob and keeps existing feeds and
    // bundle memberships intact.
    let (st, v) = post(
        &c,
        "/feed-providers/http-tar/files/apply",
        json!({"inclusion_pattern": ""}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get_json(&c, "/feed-providers/http-tar").await["files"], json!([]));
    assert!(c.state.feeds.def("http-tar-lists-one").is_some());
    assert!(c.state.feeds.def("http-tar-lists-two").is_some());
    let bc_after_clear = get_json(&c, "/bundles/block-common").await;
    assert!(
        bc_after_clear["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "http-tar-lists-one"),
        "clearing glob must preserve existing bundle membership: {bc_after_clear}"
    );

    // Explicit `archive: gzip` serving a tar.gz flips lists_files from false to true on discovery.
    let mut enable_gzip_tar = get_json(&c, "/feed-providers/http-gzip-tar").await;
    enable_gzip_tar["enabled"] = json!(true);
    let (st, v) = put(&c, "/feed-providers/http-gzip-tar", enable_gzip_tar).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("explicit gzip tar.gz discovered", || async {
        provider_checks("http-gzip-tar").await >= 1 && !c.state.feeds.is_checking("http-gzip-tar")
    })
    .await;
    settle(&c, "http-gzip-tar").await;
    let gzip_tar_status = get_json(&c, "/feed-providers/http-gzip-tar/status").await;
    assert_eq!(gzip_tar_status["lists_files"], true, "{gzip_tar_status}");
    assert_eq!(gzip_tar_status["listing"]["files"], 1, "{gzip_tar_status}");

    // 4. Automatic discovery (archive: auto):
    //    a) Before discovery and while serving a plain file, lists_files=false and globs are refused.
    let (st, v) = post(
        &c,
        "/feed-providers/http-auto/files/apply",
        json!({"inclusion_pattern": "lists/*.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "glob_needs_listing"),
        "{v}"
    );

    let mut enable_auto = get_json(&c, "/feed-providers/http-auto").await;
    enable_auto["enabled"] = json!(true);
    let (st, v) = put(&c, "/feed-providers/http-auto", enable_auto).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("auto single-file check completes", || async {
        provider_checks("http-auto").await >= 1 && !c.state.feeds.is_checking("http-auto")
    })
    .await;
    settle(&c, "http-auto").await;
    let auto_before = get_json(&c, "/feed-providers/http-auto/status").await;
    assert_eq!(auto_before["lists_files"], false, "{auto_before}");
    assert!(auto_before["listing"].is_null(), "{auto_before}");

    //    b) Switch /auto to a tar.gz archive: Core discovers the listing and flips lists_files=true.
    *auto_state.lock().unwrap() = VersionedBody {
        etag: "\"auto-tar-v1\"",
        body: gzip(&tar(&[
            (b"lists/existing.txt", 0, b"0.0.0.0 auto-existing.example\n"),
            (b"lists/pending.txt", 0, b"0.0.0.0 auto-pending.example\n"),
            (b"other/skip.txt", 0, b"||auto-skip.example^\n"),
        ])),
    };
    run_check("http-auto").await;
    let auto_discovered = get_json(&c, "/feed-providers/http-auto/status").await;
    assert_eq!(auto_discovered["lists_files"], true, "{auto_discovered}");
    assert_eq!(auto_discovered["listing"]["files"], 3, "{auto_discovered}");

    //    c) Add lists/existing.txt into block-common, confirm its version against the archive,
    //       then save and reload glob `lists/*.txt`.
    let (st, v) = post(
        &c,
        "/feed-providers/http-auto/files/apply",
        json!({
            "add": [{"file": "lists/existing.txt", "format": "hosts", "bundles": ["block-common"]}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["added"], json!(["http-auto-lists-existing"]));
    // Confirm the archive validator covers lists/existing.txt before adding the glob.
    run_check("http-auto").await;
    let hits_before_glob = auto_304_hits.load(Ordering::Relaxed);

    let (st, v) = post(
        &c,
        "/feed-providers/http-auto/files/apply",
        json!({"inclusion_pattern": "lists/*.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");

    let reloaded_auto = get_json(&c, "/feed-providers/http-auto").await;
    assert!(
        reloaded_auto["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["match"] == "lists/*.txt"),
        "saved glob must reload on auto archive provider: {reloaded_auto}"
    );
    let bc_after_glob = get_json(&c, "/bundles/block-common").await;
    assert!(
        bc_after_glob["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "http-auto-lists-existing"),
        "existing archive feed bundle membership must be preserved on glob save: {bc_after_glob}"
    );

    //    d) On an unchanged archive check (304 Not Modified -> no fresh listing), Core still
    //       auto-probes unprobed matching members from the cached listing (lists/pending.txt).
    run_check("http-auto").await;
    assert!(
        auto_304_hits.load(Ordering::Relaxed) > hits_before_glob,
        "conditional check should have hit 304 Not Modified"
    );
    assert!(
        c.state.feeds.def("http-auto-lists-pending").is_some(),
        "matching member in stored archive listing must be probed and selected on 304"
    );

    //    e) Publish v2 adding newly discovered lists/new.txt and non-matching other/new.txt.
    *auto_state.lock().unwrap() = VersionedBody {
        etag: "\"auto-tar-v2\"",
        body: gzip(&tar(&[
            (b"lists/existing.txt", 0, b"0.0.0.0 auto-existing.example\n"),
            (b"lists/pending.txt", 0, b"0.0.0.0 auto-pending.example\n"),
            (b"lists/new.txt", 0, b"0.0.0.0 auto-new.example\n"),
            (b"other/skip.txt", 0, b"||auto-skip.example^\n"),
            (b"other/new.txt", 0, b"||auto-other-new.example^\n"),
        ])),
    };
    run_check("http-auto").await;
    assert!(
        c.state.feeds.def("http-auto-lists-new").is_some(),
        "newly discovered matching auto-archive member must be selected"
    );
    assert!(c.state.feeds.def("http-auto-other-new").is_none());
    assert!(c.state.feeds.def("http-auto-lists-existing").is_some());
    assert!(c.state.feeds.def("http-auto").is_some());
    let bc_final = get_json(&c, "/bundles/block-common").await;
    assert!(
        bc_final["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["feed"] == "http-auto-lists-existing"),
        "existing archive feed bundle membership must remain intact after new discovery: {bc_final}"
    );

    // 5. Reverting an auto archive back to a single response clears listing and flips lists_files=false.
    let mut enable_revert = get_json(&c, "/feed-providers/http-revert").await;
    enable_revert["enabled"] = json!(true);
    let (st, v) = put(&c, "/feed-providers/http-revert", enable_revert).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("revert provider discovers tar", || async {
        provider_checks("http-revert").await >= 1 && !c.state.feeds.is_checking("http-revert")
    })
    .await;
    settle(&c, "http-revert").await;
    assert_eq!(
        get_json(&c, "/feed-providers/http-revert/status").await["lists_files"],
        true
    );
    // Save a glob while the listing is present, then revert to a single response and clear the
    // stale glob via files/apply.
    let (st, v) = post(
        &c,
        "/feed-providers/http-revert/files/apply",
        json!({"inclusion_pattern": "lists/*.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");

    *revert_state.lock().unwrap() = VersionedBody {
        etag: "\"revert-plain\"",
        body: b"||back-to-single.example^\n".to_vec(),
    };
    run_check("http-revert").await;
    let reverted = get_json(&c, "/feed-providers/http-revert/status").await;
    assert_eq!(reverted["lists_files"], false, "{reverted}");
    assert!(reverted["listing"].is_null(), "{reverted}");

    let (st, v) = post(
        &c,
        "/feed-providers/http-revert/files/apply",
        json!({"inclusion_pattern": ""}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "clearing stale glob after revert must succeed: {v}"
    );
    assert_eq!(
        get_json(&c, "/feed-providers/http-revert").await["files"],
        json!([])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn edited_provider_checks_the_saved_source_and_keeps_selected_files() {
    use picket_provider_sdk::testkit::tar;

    let server = TestServer::start(&["lists.example"], |req| {
        let body: &[u8] = match req.path.as_str() {
            "/old" => b"||old.example^\n",
            "/new"
                if req.header("authorization") == Some("Bearer test-value")
                    && req.header("accept") == Some("application/x-tar") =>
            {
                b"||new.example^\n"
            }
            _ => return Reply::status(403),
        };
        Reply::ok(tar(&[(b"list.txt", 0, body), (b"skip.txt", 0, body)]))
    })
    .await;
    let c = core_with(Some(&server), None).await;
    assert!(
        put(&c, "/secrets/key", json!({"value":"test-value"}))
            .await
            .0
            .is_success()
    );
    let (status, result) = post(
        &c,
        "/feed-providers",
        json!({
            "id":"lists", "name":"Lists", "module":"http",
            "config":{"url":"https://lists.example/old", "archive":"tar",
                "headers":{"Authorization":"Bearer ${secret:key}"}},
            "files":[{"match":"*.txt","feed":{"format":"adblock"}}], "exclude":["skip.txt"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    wait_until("initial selection", || async { runs(&c, "lists-list").await > 0 }).await;
    settle(&c, "lists").await;
    let mut bundle = get_json(&c, "/bundles/block-common").await;
    bundle["feeds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"feed":"lists-list"}));
    assert_eq!(put(&c, "/bundles/block-common", bundle).await.0, StatusCode::OK);

    let path = "/feed-providers/lists";
    let resolved = "/feed-providers/lists/resolved";
    let mut edit = get_json(&c, resolved).await["stored"].clone();
    assert_eq!(edit["config"]["headers"]["Authorization"], "Bearer ${secret:key}");
    for (key, value) in [
        ("url", json!("http://lists.example/new")),
        ("headers", json!({"Authorization":"literal"})),
    ] {
        let mut invalid = edit.clone();
        invalid["config"][key] = value;
        assert_eq!(put(&c, path, invalid).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(get_json(&c, resolved).await["stored"], edit);
    }

    edit["config"]["url"] = json!("https://lists.example/new");
    edit["config"]["headers"]["Accept"] = json!("application/x-tar");
    let (status, result) = put(&c, path, edit.clone()).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let saved = get_json(&c, resolved).await;
    assert_eq!(saved["stored"], edit);
    assert!(!saved.to_string().contains("test-value"));
    wait_until("the edited source to be checked", || async {
        server.seen().iter().any(|r| r.path == "/new")
    })
    .await;
    settle(&c, "lists").await;
    server.clear();
    common::feeds::check_now(&c, "lists-list").await;
    let requests = server.seen();
    assert!(!requests.is_empty());
    assert!(requests.iter().all(|r| r.path == "/new"
        && r.header("authorization") == Some("Bearer test-value")
        && r.header("accept") == Some("application/x-tar")));
    assert_eq!(get_json(&c, "/feeds/lists-list").await["file"], "list.txt");
    assert!(c.state.feeds.def("lists-skip").is_none());
    assert!(
        get_json(&c, "/bundles/block-common").await["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["feed"] == "lists-list")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_preserves_existing_feed_template_and_skips_probe_when_source_unavailable() {
    use picket_provider_sdk::testkit::tar;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let offline = Arc::new(AtomicBool::new(false));
    let offline_srv = Arc::clone(&offline);
    let server = TestServer::start(&["lists.example"], move |_req| {
        if offline_srv.load(Ordering::SeqCst) {
            return Reply::status(503);
        }
        Reply::ok(tar(&[
            (b"lists/custom.txt", 0, b"||one.example^\n||two.example^\n"),
            (
                b"lists/new.txt",
                0,
                b"0.0.0.0 bad1.example\n0.0.0.0 bad2.example\n",
            ),
        ]))
    })
    .await;
    let c = core_with(Some(&server), None).await;
    let template = json!({
        "format": "adblock",
        "name": "Custom Malware",
        "category": "security",
        "modes": {"dns": {"mode": "aggregate", "expire_after": "1w"}, "ip": {"mode": "drop"}},
        "update_gates": {"max_change_ratio": 0.25}
    });
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "tpl",
            "name": "Templated Archive",
            "module": "http",
            "config": {"url": "https://lists.example/archive.tar", "archive": "tar"},
            "files": [{"match": "lists/custom.txt", "feed": template}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("initial custom feed created", || async {
        runs(&c, "tpl-lists-custom").await > 0
    })
    .await;
    settle(&c, "tpl").await;

    // Take source offline; attach existing unprobed feed to block-common without passing format.
    offline.store(true, Ordering::SeqCst);
    server.clear();
    let (st, v) = post(
        &c,
        "/feed-providers/tpl/files/apply",
        json!({
            "add": [{"file": "lists/custom.txt", "bundles": ["block-common"]}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        server.seen().is_empty(),
        "attaching an existing feed must not download/probe the source: {:?}",
        server.seen()
    );
    assert_eq!(
        get_json(&c, "/feed-providers/tpl").await["files"],
        json!([{"match": "lists/custom.txt", "feed": template}])
    );
    assert!(
        get_json(&c, "/bundles/block-common").await["feeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["feed"] == "tpl-lists-custom")
    );

    // Bring source back online; mixed batch with existing feed + brand-new unprobed file preserves
    // the existing template while probing and creating the new feed.
    offline.store(false, Ordering::SeqCst);
    let (st, v) = post(
        &c,
        "/feed-providers/tpl/files/apply",
        json!({
            "add": [
                {"file": "lists/custom.txt", "format": "adblock", "bundles": ["block-common"]},
                {"file": "lists/new.txt", "bundles": ["block-common"]}
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let p_after = get_json(&c, "/feed-providers/tpl").await;
    let custom_entry = p_after["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["match"] == "lists/custom.txt")
        .cloned()
        .expect("custom file entry preserved");
    assert_eq!(custom_entry["feed"], template);
    // The apply answers once its change is committed. The feeds load the new feed's definition
    // in their own task when they act on that configuration generation
    // (docs/decisions/0004-controlled-time-and-completion-signals.md).
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("the feeds to load the applied configuration", || async {
            c.state.feeds.config_seen().get() >= generation
        })
        .await;
    assert!(c.state.feeds.def("tpl-lists-new").is_some());
    let bundle_feeds = get_json(&c, "/bundles/block-common").await["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["feed"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(bundle_feeds.contains(&"tpl-lists-custom".to_string()));
    assert!(bundle_feeds.contains(&"tpl-lists-new".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_exclusions_and_prospective_pattern_preserve_templates_and_refuse_active_ignore() {
    use picket_provider_sdk::testkit::tar;

    let server = TestServer::start(&["lists.example"], |_req| {
        Reply::ok(tar(&[
            (b"lists/a.txt", 0, b"||a.example^\n"),
            (b"lists/skip.bak", 0, b"||skip.example^\n"),
            (b"lists/literal.txt", 0, b"||lit.example^\n"),
            (b"rules/keep.txt", 0, b"||keep.example^\n"),
        ]))
    })
    .await;
    let c = core_with(Some(&server), None).await;
    let glob_template = json!({"format": "adblock", "category": "security"});
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "ex",
            "name": "Exclusion Archive",
            "module": "http",
            "config": {"url": "https://lists.example/ex.tar", "archive": "tar"},
            "files": [{"match": "lists/*.txt", "feed": glob_template}],
            "exclude": ["lists/*.bak", "lists/literal.txt", r"lists/\*.bak"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("initial feed ex-lists-a created", || async {
        runs(&c, "ex-lists-a").await > 0
    })
    .await;
    settle(&c, "ex").await;

    // 1. Listing reports Core exclusion matching accurately for glob and literal exclusions.
    let listing = get_json(&c, "/feed-providers/ex/listing").await;
    let row = |path: &str| {
        listing["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["file"] == path)
            .cloned()
            .unwrap_or_else(|| panic!("missing {path} in {listing}"))
    };
    assert_eq!(row("lists/skip.bak")["excluded"], true);
    assert_eq!(row("lists/skip.bak")["excluded_by"], json!(["lists/*.bak"]));
    assert_eq!(row("lists/literal.txt")["excluded"], true);
    assert_eq!(
        row("lists/literal.txt")["excluded_by"],
        json!(["lists/literal.txt"])
    );
    assert_eq!(row("lists/a.txt")["excluded"], false);
    assert_eq!(row("lists/a.txt")["excluded_by"], json!([]));
    assert_eq!(row("lists/a.txt")["feed"], "ex-lists-a");

    // 2. Ignoring an active feed is refused; feed stays active and exclusions stay unchanged.
    let (st, v) = post(
        &c,
        "/feed-providers/ex/files/apply",
        json!({"ignore": ["lists/a.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "active_feed"),
        "{v}"
    );
    assert!(c.state.feeds.def("ex-lists-a").is_some());

    // 3. Prospective inclusion pattern rename preserves the glob's feed template in place and
    //    leaves existing feeds untouched.
    let (st, v) = post(
        &c,
        "/feed-providers/ex/files/apply",
        json!({"inclusion_pattern": "rules/*.txt"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        get_json(&c, "/feed-providers/ex").await["files"],
        json!([{"match": "rules/*.txt", "feed": glob_template}])
    );
    assert!(c.state.feeds.def("ex-lists-a").is_some());

    // 4. Unignore removes both glob and literal exclusions, and not the entry of a file named like
    //    the glob.
    let (st, v) = post(
        &c,
        "/feed-providers/ex/files/apply",
        json!({"unignore": ["lists/*.bak", "lists/literal.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        get_json(&c, "/feed-providers/ex").await["exclude"],
        json!([r"lists/\*.bak"])
    );
    let listing_after = get_json(&c, "/feed-providers/ex/listing").await;
    for path in ["lists/skip.bak", "lists/literal.txt"] {
        let r = listing_after["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["file"] == path)
            .unwrap();
        assert_eq!(r["excluded"], false, "{path}: {r}");
        assert_eq!(r["excluded_by"], json!([]), "{path}: {r}");
    }

    // Ignoring is for the file itself, also where the provider lists none.
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "one", "name": "One file", "module": "http", "enabled": false,
               "config": {"url": "https://lists.example/one.txt", "archive": "none"}}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let ignore = json!({"ignore": ["a*.txt"]});
    let (st, v) = post(&c, "/feed-providers/one/files/apply", ignore).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        get_json(&c, "/feed-providers/one").await["exclude"],
        json!([r"a\*.txt"])
    );

    // 5. Clearing the single glob leaves existing feeds untouched.
    let (st, v) = post(
        &c,
        "/feed-providers/ex/files/apply",
        json!({"inclusion_pattern": ""}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(get_json(&c, "/feed-providers/ex").await["files"], json!([]));
    assert!(c.state.feeds.def("ex-lists-a").is_some());

    // 6. ProviderStatus.pending_review matches discoveries.pending, including reopened feeds
    //    that no longer have an open feed_added alert.
    let disc_before = get_json(&c, "/feed-providers/ex/discoveries").await;
    let pending_ids: Vec<String> = disc_before["pending"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["feed"].as_str().map(str::to_string))
        .collect();
    assert!(pending_ids.contains(&"ex-lists-a".to_string()), "{disc_before}");
    assert_eq!(
        get_json(&c, "/feed-providers/ex/status").await["pending_review"],
        pending_ids.len()
    );
    let (st, v) = post(
        &c,
        "/feed-providers/ex/discoveries/review",
        json!({"feeds": pending_ids, "action": {"add_to_bundle": "block-common"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        get_json(&c, "/feed-providers/ex/status").await["pending_review"],
        0
    );

    // Removing ex-lists-a from its bundle reopens it for review without reopening feed_added alert.
    let mut bundle = get_json(&c, "/bundles/block-common").await;
    bundle["feeds"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item["feed"] != "ex-lists-a");
    let (st, v) = put(&c, "/bundles/block-common", bundle).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let disc = get_json(&c, "/feed-providers/ex/discoveries").await;
    assert_eq!(disc["pending"].as_array().unwrap().len(), 1, "{disc}");
    assert_eq!(disc["pending"][0]["feed"], "ex-lists-a", "{disc}");
    assert_eq!(disc["pending"][0]["reopened"], true, "{disc}");
    assert!(disc["pending"][0]["alert"].is_null(), "{disc}");
    assert_eq!(
        get_json(&c, "/feed-providers/ex/status").await["pending_review"],
        1
    );
    let list_row = get_json(&c, "/feed-provider-status").await["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "ex")
        .cloned()
        .expect("ex in provider status list");
    assert_eq!(list_row["pending_review"], 1, "{list_row}");
}

/// Provider file actions and probes bind to the provider's source generation (`source_version`):
/// switching the provider source refuses stale writes (409 `source_changed`) including identical
/// paths and round-tripping back to an earlier URL, and whole-listing ignores refuse vanished files
/// (`unknown_file`).
#[tokio::test(flavor = "multi_thread")]
async fn provider_file_actions_reject_stale_source_version_including_identical_paths() {
    use picket_provider_sdk::testkit::tar;

    const HOST: &str = "sources.example";
    let s1 = tar(&[
        (b"only-s1.txt", 0, b"||from-s1.example^\n"),
        (b"common.txt", 0, b"||common-s1.example^\n"),
    ]);
    let s2 = tar(&[
        (b"only-s2.txt", 0, b"||from-s2.example^\n"),
        (b"common.txt", 0, b"0.0.0.0 common-s2.example\n"),
    ]);
    let srv = TestServer::start(&[HOST], move |s: &Seen| match s.path.as_str() {
        "/s1.tar" => Reply::ok(s1.clone()),
        "/s2.tar" => Reply::ok(s2.clone()),
        _ => Reply::status(404),
    })
    .await;

    let c = core_with(Some(&srv), None).await;
    let wait_listing_has = |expected_file: &'static str| {
        let c = &c;
        async move {
            wait_until("provider listing to populate", || async {
                let l = get_json(c, "/feed-providers/src/listing").await;
                l["items"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item["file"] == expected_file))
            })
            .await;
            settle(c, "src").await;
        }
    };

    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "src",
            "name": "Source Bound",
            "module": "http",
            "config": {"url": format!("https://{HOST}/s1.tar"), "archive": "tar"},
            "files": []
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_listing_has("only-s1.txt").await;

    let listing1 = get_json(&c, "/feed-providers/src/listing").await;
    let status1 = get_json(&c, "/feed-providers/src/status").await;
    let v1 = listing1["source_version"]
        .as_str()
        .expect("listing must expose source_version")
        .to_string();
    assert!(!v1.is_empty(), "{listing1}");
    assert_eq!(status1["source_version"].as_str(), Some(v1.as_str()), "{status1}");

    // Another session switches the provider to Source 2 (which also contains `common.txt`).
    let mut updated = get_json(&c, "/feed-providers/src/resolved").await["stored"].clone();
    updated["config"]["url"] = json!(format!("https://{HOST}/s2.tar"));
    let (st, v) = put(&c, "/feed-providers/src", updated).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_listing_has("only-s2.txt").await;

    let listing2 = get_json(&c, "/feed-providers/src/listing").await;
    let status2 = get_json(&c, "/feed-providers/src/status").await;
    let v2 = listing2["source_version"]
        .as_str()
        .expect("listing2 must expose source_version")
        .to_string();
    assert_ne!(v1, v2, "source change must produce a new source_version");
    assert_eq!(status2["source_version"].as_str(), Some(v2.as_str()), "{status2}");

    // Every stale write or probe carrying v1 is refused with 409 source_changed, including
    // identical paths (`common.txt`), ignore, add, inclusion_pattern, probe, single-file add,
    // and discovery review.
    for (label, path, body) in [
        (
            "ignore old-only path",
            "/feed-providers/src/files/apply",
            json!({"source_version": v1, "ignore": ["only-s1.txt"]}),
        ),
        (
            "ignore identical path",
            "/feed-providers/src/files/apply",
            json!({"source_version": v1, "ignore": ["common.txt"]}),
        ),
        (
            "add identical path",
            "/feed-providers/src/files/apply",
            json!({"source_version": v1, "add": [{"file": "common.txt", "format": "adblock"}]}),
        ),
        (
            "inclusion pattern",
            "/feed-providers/src/files/apply",
            json!({"source_version": v1, "inclusion_pattern": "*.txt"}),
        ),
        (
            "probe identical path",
            "/feed-providers/src/files/probe",
            json!({"source_version": v1, "files": ["common.txt"]}),
        ),
        (
            "single add identical path",
            "/feed-providers/src/files",
            json!({"source_version": v1, "file": "common.txt", "feed": {"format": "adblock"}}),
        ),
        (
            "discovery review stale source",
            "/feed-providers/src/discoveries/review",
            json!({"source_version": v1, "feeds": ["nonexistent"], "action": "keep"}),
        ),
    ] {
        let (st, resp) = post(&c, path, body).await;
        assert_eq!(st, StatusCode::CONFLICT, "{label}: {resp}");
        assert_eq!(resp["error"]["code"], "source_changed", "{label}: {resp}");
    }

    // Persisted readback confirms Source 2 was untouched by every rejected write.
    let prov_after = get_json(&c, "/feed-providers/src").await;
    assert_eq!(prov_after["exclude"], json!([]), "{prov_after}");
    assert_eq!(prov_after["files"], json!([]), "{prov_after}");
    let feeds_resp = get_json(&c, "/feeds").await;
    let src_feeds: Vec<&Value> = feeds_resp["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["provider"] == "src")
        .collect();
    assert!(src_feeds.is_empty(), "{src_feeds:?}");

    // Even with current source_version v2, ignoring a vanished/absent file from a whole listing is refused.
    let (st, resp) = post(
        &c,
        "/feed-providers/src/files/apply",
        json!({"source_version": v2, "ignore": ["only-s1.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{resp}");
    assert_eq!(resp["error"]["issues"][0]["code"], "unknown_file", "{resp}");
    assert_eq!(get_json(&c, "/feed-providers/src").await["exclude"], json!([]));

    // Applying with fresh source_version v2 on Source 2's actual file succeeds and persists.
    let (st, resp) = post(
        &c,
        "/feed-providers/src/files/apply",
        json!({"source_version": v2, "ignore": ["only-s2.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(
        get_json(&c, "/feed-providers/src").await["exclude"],
        json!(["only-s2.txt"])
    );

    // Round-tripping back to s1.tar allocates a fresh v3 != v1, so v1 stays permanently rejected.
    let mut back = get_json(&c, "/feed-providers/src/resolved").await["stored"].clone();
    back["config"]["url"] = json!(format!("https://{HOST}/s1.tar"));
    let (st, v) = put(&c, "/feed-providers/src", back).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_listing_has("only-s1.txt").await;
    let v3 = get_json(&c, "/feed-providers/src/listing").await["source_version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(v3, v1);
    assert_ne!(v3, v2);
    let (st, resp) = post(
        &c,
        "/feed-providers/src/files/apply",
        json!({"source_version": v1, "ignore": ["only-s1.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{resp}");
    assert_eq!(resp["error"]["code"], "source_changed", "{resp}");
}

/// Under the same provider source (`source_version` unchanged), an upstream re-check that drops
/// one file refuses applying the vanished path (`422 unknown_file`) while allowing the surviving
/// file with its manual format to apply cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn same_source_vanished_file_refused_while_surviving_file_applies() {
    use picket_provider_sdk::testkit::tar;
    use std::sync::atomic::{AtomicBool, Ordering};

    const HOST: &str = "vanish.example";
    let v1_tar = tar(&[
        (b"dir/keep.txt", 0, b"bare1.example\n"),
        (b"dir/vanish.txt", 0, b"bare2.example\n"),
    ]);
    let v2_tar = tar(&[(b"dir/keep.txt", 0, b"bare1.example\n")]);
    let dropped = std::sync::Arc::new(AtomicBool::new(false));
    let dropped_srv = dropped.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| match s.path.as_str() {
        "/archive.tar" => {
            if dropped_srv.load(Ordering::Relaxed) {
                Reply::ok(v2_tar.clone())
            } else {
                Reply::ok(v1_tar.clone())
            }
        }
        _ => Reply::status(404),
    })
    .await;

    let c = core_with(Some(&srv), None).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "ghost",
            "name": "Ghost Archive",
            "module": "http",
            "config": {"url": format!("https://{HOST}/archive.tar"), "archive": "tar"},
            "files": []
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    wait_until("initial two-file listing", || async {
        get_json(&c, "/feed-providers/ghost/listing").await["items"]
            .as_array()
            .is_some_and(|items| items.len() == 2)
    })
    .await;
    settle(&c, "ghost").await;
    let sv_before = get_json(&c, "/feed-providers/ghost/listing").await["source_version"]
        .as_str()
        .unwrap()
        .to_string();

    // Upstream archive removes `dir/vanish.txt`; re-check the same source.
    dropped.store(true, Ordering::Relaxed);
    check_provider(&c, "ghost").await;
    wait_until("listing drops dir/vanish.txt", || async {
        let items = get_json(&c, "/feed-providers/ghost/listing").await["items"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        items.len() == 1 && items[0]["file"] == "dir/keep.txt"
    })
    .await;
    settle(&c, "ghost").await;

    let sv_after = get_json(&c, "/feed-providers/ghost/listing").await["source_version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sv_before, sv_after, "same-source re-check keeps source_version");

    // Attempting to add both files fails atomically with unknown_file on add[1] and creates no feed.
    let (st, resp) = post(
        &c,
        "/feed-providers/ghost/files/apply",
        json!({
            "source_version": sv_after,
            "add": [
                {"file": "dir/keep.txt", "format": "adblock"},
                {"file": "dir/vanish.txt", "format": "hosts"}
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{resp}");
    assert_eq!(resp["error"]["issues"][0]["field"], "add[1]", "{resp}");
    assert_eq!(resp["error"]["issues"][0]["code"], "unknown_file", "{resp}");
    let feeds_before = get_json(&c, "/feeds").await;
    let ghost_feeds_before: Vec<&Value> = feeds_before["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["provider"] == "ghost")
        .collect();
    assert!(ghost_feeds_before.is_empty(), "{ghost_feeds_before:?}");

    // After removing the vanished path, applying the surviving file with its manual format succeeds.
    let (st, resp) = post(
        &c,
        "/feed-providers/ghost/files/apply",
        json!({
            "source_version": sv_after,
            "add": [{"file": "dir/keep.txt", "format": "adblock"}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    let feeds_after = get_json(&c, "/feeds").await;
    let ghost_feeds_after: Vec<&Value> = feeds_after["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["provider"] == "ghost")
        .collect();
    assert_eq!(ghost_feeds_after.len(), 1, "{ghost_feeds_after:?}");
    assert_eq!(ghost_feeds_after[0]["file"], "dir/keep.txt");
    assert_eq!(ghost_feeds_after[0]["format"], "adblock");
}

/// A provider's listing page reads its rows and its `source_version` from one snapshot: while
/// another session switches the provider between two archives that share a path, no page pairs
/// one archive's files with the other's `source_version`, so a stale page's token is refused
/// (`409 source_changed`) after the switch and leaves the new source untouched, while a fresh
/// token still applies.
#[tokio::test(flavor = "multi_thread")]
async fn provider_listing_pairs_rows_with_their_own_source_version_during_switches() {
    use picket_provider_sdk::testkit::tar;
    use std::collections::{BTreeSet, HashMap};
    use std::sync::atomic::{AtomicBool, Ordering};

    const HOST: &str = "snap.example";
    const SWITCHES: usize = 12;
    // Enough files that reading and parsing the stored listing takes a while.
    let archive = |side: &str| {
        let common = format!("||common-{side}.example^\n");
        let pad = "s".repeat(64);
        let names: Vec<String> = (0..900).map(|i| format!("{side}-{i:05}-{pad}.txt")).collect();
        let mut entries: Vec<(&[u8], u8, &[u8])> = vec![(b"0common.txt", 0, common.as_bytes())];
        entries.extend(
            names
                .iter()
                .map(|n| (n.as_bytes(), 0, b"||x.example^\n".as_slice())),
        );
        tar(&entries)
    };
    let (a, b) = (archive("a"), archive("b"));
    let srv = TestServer::start(&[HOST], move |s: &Seen| match s.path.as_str() {
        "/a.tar" => Reply::ok(a.clone()),
        "/b.tar" => Reply::ok(b.clone()),
        _ => Reply::status(404),
    })
    .await;
    let c = core_with(Some(&srv), None).await;

    // The side ("a" or "b") a page's rows come from, by its first file after `0common.txt`.
    let side_of = |page: &Value| -> Option<String> {
        page["items"]
            .as_array()?
            .iter()
            .filter_map(|i| i["file"].as_str())
            .find(|f| *f != "0common.txt")
            .map(|f| f[..1].to_string())
    };
    let settled_on = |side: &'static str| {
        let c = &c;
        async move {
            wait_until("the listing of the new source", || async {
                side_of(&get_json(c, "/feed-providers/snap/listing?limit=2").await).as_deref() == Some(side)
            })
            .await;
            settle(c, "snap").await;
            get_json(c, "/feed-providers/snap/listing?limit=2").await["source_version"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };

    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({
            "id": "snap",
            "name": "Snapshot",
            "module": "http",
            "config": {"url": format!("https://{HOST}/a.tar"), "archive": "tar"},
            "files": []
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    // Each source version and the side it was settled on.
    let mut side_of_version = HashMap::from([(settled_on("a").await, "a")]);

    let mut pages = Vec::new();
    let mut side = "a";
    let mut latest = String::new();
    for _ in 0..SWITCHES {
        side = if side == "a" { "b" } else { "a" };
        let mut stored = get_json(&c, "/feed-providers/snap/resolved").await["stored"].clone();
        stored["config"]["url"] = json!(format!("https://{HOST}/{side}.tar"));
        let done = AtomicBool::new(false);
        // Other sessions read the first page back to back while this one switches.
        let (c, done) = (&c, &done);
        let read = || async move {
            let mut seen = Vec::new();
            while !done.load(Ordering::Relaxed) {
                seen.push(get_json(c, "/feed-providers/snap/listing?limit=2").await);
            }
            seen
        };
        let switch = async {
            let (st, v) = put(c, "/feed-providers/snap", stored).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            let version = settled_on(side).await;
            done.store(true, Ordering::Relaxed);
            version
        };
        let (r1, r2, r3, version) = tokio::join!(read(), read(), read(), switch);
        assert!(
            side_of_version.insert(version.clone(), side).is_none(),
            "a switch takes a new source_version"
        );
        latest = version;
        pages.extend(r1.into_iter().chain(r2).chain(r3));
    }

    let mut stale = BTreeSet::new();
    for page in &pages {
        let version = page["source_version"].as_str().unwrap();
        if let Some(rows) = side_of(page) {
            assert_eq!(
                side_of_version.get(version).copied(),
                Some(rows.as_str()),
                "a page's rows and source_version come from one source: {page}"
            );
        }
        if version != latest {
            stale.insert(version.to_string());
        }
    }
    assert!(!stale.is_empty(), "the readers saw earlier sources");

    // Every token served with the other source's rows is refused now, for apply and probe, and
    // changes nothing.
    for version in &stale {
        let (st, resp) = post(
            &c,
            "/feed-providers/snap/files/apply",
            json!({"source_version": version, "ignore": ["0common.txt"]}),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{resp}");
        assert_eq!(resp["error"]["code"], "source_changed", "{resp}");
        let (st, resp) = post(
            &c,
            "/feed-providers/snap/files/probe",
            json!({"source_version": version, "files": ["0common.txt"]}),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{resp}");
        assert_eq!(resp["error"]["code"], "source_changed", "{resp}");
    }
    assert_eq!(get_json(&c, "/feed-providers/snap").await["exclude"], json!([]));

    // A token read now still applies.
    let fresh = get_json(&c, "/feed-providers/snap/listing?limit=2").await;
    assert_eq!(side_of(&fresh).as_deref(), Some(side), "{fresh}");
    let (st, resp) = post(
        &c,
        "/feed-providers/snap/files/apply",
        json!({"source_version": fresh["source_version"], "ignore": ["0common.txt"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(
        get_json(&c, "/feed-providers/snap").await["exclude"],
        json!(["0common.txt"])
    );
}

/// A provider that finds its files by pattern has no feed before its first successful check: its
/// own failures bring the next one forward by the error backoff, across a restart too, and a
/// success leaves it to the trigger again.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_without_feeds_backs_off_after_a_failed_check() {
    let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let answers = up.clone();
    let srv = TestServer::start(&["misp.example"], move |_: &Seen| {
        if answers.load(std::sync::atomic::Ordering::SeqCst) {
            Reply::ok("[]").header("content-type", "application/json")
        } else {
            Reply::status(500)
        }
    })
    .await;
    // Keep the yearly trigger clear of all three retries, even across the restart.
    let time = picket_core::clock::ManualTime::starting_at("2026-06-15T12:00:00Z".parse().unwrap());
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(&srv),
        time: Some(time.clone()),
        ..Default::default()
    };
    let mut c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts.clone()).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "m", "name": "M", "module": "misp", "config": {"url": "https://misp.example"},
               "files": [{"match": "*"}],
               "trigger": {"kind": "cron", "cron": "0 0 1 1 *", "jitter": "0s", "min_interval": "1m"}}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let checked = async |c: &Core, n: i64| {
        wait_until("the provider's check", || async {
            let sql = "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1";
            q_i64(c, sql, "m").await == n
        })
        .await;
        settle(c, "m").await;
        c.state.feeds.next_due("m").unwrap() - c.state.clock.now()
    };
    let minutes = |m| jiff::SignedDuration::from_mins(m);
    // The clock can jump between the scheduler checking what is due and starting
    // its sleep. Run a turn at the new time before waiting with the clock stopped.
    let advance = |c: &Core, m: u64| {
        time.advance(std::time::Duration::from_secs(60 * m));
        let _ = picket_core::feeds::check_turn(&c.state);
    };
    assert_eq!(checked(&c, 1).await, minutes(1));
    advance(&c, 1);
    assert_eq!(checked(&c, 2).await, minutes(2));
    advance(&c, 2);
    assert_eq!(checked(&c, 3).await, minutes(4));

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    c = common::start_core_in(dir, init, opts).await;
    assert_eq!(checked(&c, 3).await, minutes(4));

    up.store(true, std::sync::atomic::Ordering::SeqCst);
    advance(&c, 4);
    let cron: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
    checked(&c, 4).await;
    assert_eq!(c.state.feeds.next_due("m"), Some(cron));
}

/// The console says to raise the cap, or remove feeds, and check the provider again when files are
/// left out by `max_per_provider`: that check adds them, also when the source hasn't changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_adds_the_files_a_raised_cap_or_a_deleted_feed_has_room_for() {
    let (srv, repo) = github::fake().await;
    let files = ["lists/a.txt", "lists/b.txt", "lists/c.txt", "lists/d.txt"];
    repo.lock().unwrap().set(1, &files.map(|f| (f, "||a.example^\n")));
    let c = core_with(Some(&srv), Some(json!({"feeds": {"max_per_provider": 2}}))).await;
    let (st, v) = post(
        &c,
        "/feed-providers",
        json!({"id": "hz", "name": "HZ", "module": "github", "config": {"owner": "o", "repo": "r"},
               "files": [{"match": "lists/*.txt", "feed": {"format": "adblock"}}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let ran = async |feed: &'static str| {
        wait_until("the feed's first run", || async { runs(&c, feed).await == 1 }).await;
        settle(&c, "hz").await;
    };
    ran("hz-lists-a").await;
    ran("hz-lists-b").await;
    let provider_checks = async || {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1 AND ok = 1",
            "hz",
        )
        .await
    };
    let check_again = async || {
        let n = provider_checks().await;
        check_provider(&c, "hz").await;
        wait_until("the check", || async { provider_checks().await > n }).await;
        settle(&c, "hz").await;
    };

    let (st, v) = put(&c, "/settings", json!({"feeds": {"max_per_provider": 3}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    check_again().await;
    let raised = feed_ids(&c);
    ran("hz-lists-c").await;

    let r = ui(&c, Method::DELETE, "/feeds/hz-lists-a")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the deletion", || async {
        !feed_ids(&c).contains(&"hz-lists-a".to_string())
    })
    .await;
    check_again().await;
    let deleted = feed_ids(&c);
    assert_eq!(
        (raised, deleted),
        (
            vec!["hz-lists-a".into(), "hz-lists-b".into(), "hz-lists-c".into()],
            vec!["hz-lists-b".into(), "hz-lists-c".into(), "hz-lists-d".into()],
        ),
        "after the raised cap; after the deletion"
    );

    // With the provider full again, a further check changes nothing. A new feed's first run does: it
    // stores whether the feed keeps bare addresses.
    ran("hz-lists-d").await;
    let generation = *c.state.config.subscribe().borrow();
    check_again().await;
    assert_eq!(*c.state.config.subscribe().borrow(), generation);
}
