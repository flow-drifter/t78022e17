//! Feed helpers shared by the feed tests: a running core with download modules pointed at a
//! local HTTPS server, and feeds written as one body.
//!
//! **One body per feed:** a test writes a downloaded feed as
//! `{id, …settings, "provider": "<module>", "provider_config": {"url": …, …}, "schedule"?}`.
//! [`create_feed`] makes it a feed provider whose id is the feed's id, whose config is
//! `provider_config` (an `http` provider: the URL), and whose one `files` entry carries the
//! feed's settings (`response` for `http`, a `path` for `github`), so the feed core creates for
//! it has the test's id (feeds.md §1: a provider of one fixed file gives its feed its id). A
//! manual feed (`"provider": "manual"`, or none) is created as is. [`check_now`] checks the
//! feed's provider.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{Core, client};

pub fn url(c: &Core, path: &str) -> String {
    format!("{}/api/ui/v1{path}", c.base("http"))
}

pub fn ui(c: &Core, method: Method, path: &str) -> reqwest::RequestBuilder {
    client()
        .request(method, url(c, path))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
}

/// Waits (generously: CI is slow) until `f` holds.
pub async fn wait_until<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    // A deadline, not a number of polls (whose length grows with the checks' own time). 120 s:
    // clear of a one-minute pacing interval plus a loaded machine — the former budget of 600
    // polls was exactly the `min_interval` several tests configure, so a step that waited out
    // one had no margin at all — and short of nextest's limit, so a stalled step still fails
    // here with its name.
    if !super::wait::poll_within(Duration::from_secs(120), f).await {
        panic!("timed out waiting for {what}");
    }
}

/// The keys of a feed body that belong to its provider, or to core.
const PROVIDER_KEYS: &[&str] = &[
    "id",
    "name",
    "provider",
    "provider_config",
    "schedule",
    "enabled",
    "system",
    "file",
];

/// A test's feed body split into its provider (`None` for a manual feed) and its feed settings.
pub fn split(body: &Value) -> (Option<Value>, Value) {
    let module = body.get("provider").and_then(Value::as_str).unwrap_or("manual");
    let mut feed = body.clone();
    let o = feed.as_object_mut().expect("a feed body is an object");
    if module == "manual" {
        o.remove("provider");
        o.remove("provider_config");
        o.remove("schedule");
        return (None, feed);
    }
    let id = body["id"].as_str().unwrap_or_default().to_string();
    let mut config = body.get("provider_config").cloned().unwrap_or_else(|| json!({}));
    let co = config.as_object_mut().expect("provider_config is an object");
    // An http provider is one URL (`provider_config.url`), its one file `response`; its feed
    // takes the provider's id, the test's (feeds.md §1).
    let mut files = json!([{ "match": "response" }]);
    if module == "github"
        && let Some(p) = co.remove("path").and_then(|p| p.as_str().map(str::to_string))
    {
        files = json!([{"match": p}]);
    }
    let mut template = serde_json::Map::new();
    for (k, v) in body.as_object().unwrap() {
        if !PROVIDER_KEYS.contains(&k.as_str()) {
            template.insert(k.clone(), v.clone());
        }
    }
    template.entry("format").or_insert(json!("adblock"));
    // A later `update_feed` with the same body leaves out what this one does, which is then the
    // default: a new feed starts with those here, not with a download's own.
    let options = match template["format"].as_str() {
        Some("adblock") => {
            json!({"domains_as": "exact", "bare_ips": "keep", "literal_punycode": false, "all_as_dns": false})
        }
        Some("plain") => json!({"domains_as": "exact", "bare_ips": "keep", "literal_punycode": false}),
        Some("hosts") => json!({"domains_as": "exact", "literal_punycode": false}),
        _ => json!({}),
    };
    if let Some(o) = template
        .entry("format_options")
        .or_insert_with(|| json!({}))
        .as_object_mut()
    {
        for (k, v) in options.as_object().unwrap() {
            o.entry(k).or_insert(v.clone());
        }
    }
    files[0]["feed"] = Value::Object(template);
    let mut provider = json!({"id": id, "name": body.get("name").cloned().unwrap_or(json!(id)), "module": module, "config": config, "files": files});
    if let Some(s) = body.get("schedule") {
        provider["trigger"] = s.clone();
    }
    for k in PROVIDER_KEYS {
        if *k != "name" {
            o.remove(*k);
        }
    }
    (Some(provider), feed)
}

/// Creates a test's feed (its provider first, for a downloaded one) and waits until the runtime
/// knows it.
pub async fn create_feed(c: &Core, body: Value) {
    let id = body["id"].as_str().unwrap_or_default().to_string();
    let (provider, mut feed) = split(&body);
    match provider {
        None => {
            let r = ui(c, Method::POST, "/feeds").json(&feed).send().await.unwrap();
            let st = r.status();
            let t = r.text().await.unwrap();
            assert_eq!(st, StatusCode::CREATED, "{t}");
        }
        Some(p) => {
            let r = ui(c, Method::POST, "/feed-providers")
                .json(&p)
                .send()
                .await
                .unwrap();
            let st = r.status();
            let t = r.text().await.unwrap();
            assert_eq!(st, StatusCode::CREATED, "{t}");
            let v: Value = serde_json::from_str(&t).unwrap();
            assert_eq!(v["feeds_added"], json!([id]), "{t}");
            // A new provider feed is enabled (feeds.md §1); a test's disabled one is disabled now.
            if body.get("enabled") == Some(&json!(false)) {
                feed["enabled"] = json!(false);
                if let Some(o) = feed.as_object_mut() {
                    o.entry("format").or_insert(json!("adblock"));
                }
                let r = ui(c, Method::PUT, &format!("/feeds/{id}"))
                    .json(&feed)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
            }
        }
    }
    let s = c.state.clone();
    let f = id.clone();
    wait_until("the runtime to know the feed", || {
        let (s, f) = (s.clone(), f.clone());
        async move { s.feeds.def_or_reload(&s, &f).await.is_some() }
    })
    .await;
}

/// Updates a test's feed: its provider when the body's provider part differs from the stored
/// one, then its settings. Returns the feed save's outcome.
pub async fn update_feed(c: &Core, id: &str, body: Value) -> Value {
    let mut full = body.clone();
    full["id"] = json!(id);
    let (provider, mut feed) = split(&full);
    if let Some(mut p) = provider {
        let r = client()
            .get(url(c, &format!("/feed-providers/{id}")))
            .header("cookie", c.cookie())
            .send()
            .await
            .unwrap();
        let cur: Value = r.json().await.unwrap();
        // The stored files keep their settings: only the provider's own fields change here.
        p["files"] = cur["files"].clone();
        p["exclude"] = cur["exclude"].clone();
        if p.get("trigger").is_none() {
            p["trigger"] = cur["trigger"].clone();
        }
        if p["config"] != cur["config"] || p["trigger"] != cur["trigger"] {
            let r = ui(c, Method::PUT, &format!("/feed-providers/{id}"))
                .json(&p)
                .send()
                .await
                .unwrap();
            let st = r.status();
            let v: Value = r.json().await.unwrap();
            assert_eq!(st, StatusCode::OK, "{v}");
        }
    }
    if let Some(o) = feed.as_object_mut() {
        o.remove("id");
        o.entry("format").or_insert(json!("adblock"));
    }
    if body.get("enabled").is_some() {
        feed["enabled"] = body["enabled"].clone();
    }
    let r = ui(c, Method::PUT, &format!("/feeds/{id}"))
        .json(&feed)
        .send()
        .await
        .unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap();
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

/// Checks recorded for a feed (warm-start rows left out).
pub async fn checks(c: &Core, feed: &str) -> i64 {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND method <> 'bootstrap' AND method <> 'history'",
                [f],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap()
}

/// "Check now" on a provider (its `min_interval` forgotten), once the feeds' runtime knows what was edited before;
/// `Accepted` expected.
pub async fn check_provider(c: &Core, provider: &str) -> Value {
    config_seen(c).await;
    c.state.feeds.clear_last_check(provider);
    let r = ui(c, Method::POST, &format!("/feed-providers/{provider}/check"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    r.json().await.unwrap()
}

/// Waits until the feeds' runtime has acted on the newest configuration: it does so after an edit is answered.
pub async fn config_seen(c: &Core) {
    let edited = c.state.config.subscribe();
    wait_until("the feeds' runtime to see the edit", || async {
        c.state.feeds.config_seen().get() >= *edited.borrow()
    })
    .await;
}

/// Checks a feed now through its provider and waits until the check is recorded and the feed is
/// free again (its run, if any, stored).
pub async fn check_now(c: &Core, feed: &str) {
    // A feed just added has its provider once the scheduler has seen the edit.
    let edited = c.state.config.subscribe();
    config_seen(c).await;
    let provider = c
        .state
        .feeds
        .def(feed)
        .and_then(|d| d.provider)
        .unwrap_or_else(|| feed.to_string());
    // A check of the provider or a prior run/discard of the feed may still be finishing, and an
    // edit still to be acted on can queue one: a check that finds the feed busy leaves it out.
    wait_until("the provider and feed to be free", || async {
        c.state.feeds.config_seen().get() >= *edited.borrow()
            && !c.state.feeds.is_checking(&provider)
            && !c.state.feeds.is_busy(feed)
    })
    .await;
    let (mut before, mut body) = (0, Value::Null);
    // A check that an edit asked for can start and end just before this one, which then has to wait for
    // `min_interval`: ask again. Not without end: a paused provider stays "scheduled".
    for _ in 0..5 {
        before = checks(c, feed).await;
        body = check_provider(c, &provider).await;
        if body["result"] != "scheduled" {
            break;
        }
    }
    assert!(
        ["started", "queued"].contains(&body["result"].as_str().unwrap()),
        "{body}"
    );
    wait_until("the check", || async {
        checks(c, feed).await > before
            && !c.state.feeds.is_busy(feed)
            && !c.state.feeds.is_checking(&provider)
    })
    .await;
}

/// The stored entries of `feed`, each in its newest state, by id: its live store's and those
/// of deleted feeds that had the id (`picket_core::feeds::testkit`).
pub fn stored(c: &Core, feed: &str) -> Vec<picket_core::feeds::testkit::Row> {
    picket_core::feeds::testkit::rows(&c.state, feed)
}

/// `rule_type:key` of the feed's open entries, sorted.
pub fn open_entry_keys(c: &Core, feed: &str) -> Vec<String> {
    let mut v: Vec<String> = stored(c, feed)
        .iter()
        .filter(|r| r.is_open())
        .map(|r| format!("{}:{}", r.rule_type, r.key))
        .collect();
    v.sort();
    v
}

/// How many of the feed's stored entries are closed.
pub fn closed_entries(c: &Core, feed: &str) -> i64 {
    stored(c, feed).iter().filter(|r| !r.is_open()).count() as i64
}

/// Moves every run the entries of `feed`'s store name to `at`, a storage timestamp: how a test
/// makes a feed's history old, as it did with an `UPDATE` of the rows' times.
pub async fn age_entries(c: &Core, feed: &str, at: &str) {
    let at = at.parse::<jiff::Timestamp>().unwrap().as_microsecond();
    picket_core::feeds::testkit::age(&c.state, feed, at)
        .await
        .unwrap();
}

/// Moves the dropped marks of `feed`'s open entries to `at`, a storage timestamp.
pub async fn age_dropped(c: &Core, feed: &str, at: &str) {
    let at = at.parse::<jiff::Timestamp>().unwrap().as_microsecond();
    picket_core::feeds::testkit::edit(&c.state, feed, move |r| {
        if let Some(d) = &mut r.dropped {
            d.at = at;
        }
    })
    .await
    .unwrap();
}

/// Damages the store file at `path`: flips a few bytes a third of the way in, inside a block
/// of records.
pub fn damage_file(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let at = bytes.len() / 3;
    for b in &mut bytes[at..at + 16] {
        *b ^= 0xff;
    }
    std::fs::write(path, bytes).unwrap();
}
