//! `feed_provider_down` and `feed_down` (#1553) on a manual clock: each is raised once every
//! check has failed for the delay in `alerts.delays`, or the default when none is set, and not
//! before. Its title names no duration, so it is right whatever the delay. While checks keep
//! failing it stays one alert, and the next good check resolves it. A file over the download limit
//! raises `feed_down` at the first failed check instead, for each such feed and not once more for
//! the provider.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::Core;
use common::feeds::{check_provider, checks, create_feed, ui, wait_until};
use picket_core::alerts::{Alert, AlertState, delayed};
use picket_core::clock::ManualTime;
use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::json;

const HOST: &str = "lists.example";
const MINUTE: Duration = Duration::from_secs(60);

/// A core on `time` whose feeds download from `srv`, with `kind`'s delay set to `delay` (the
/// default when `None`). Sessions last while the clock moves an hour between requests.
async fn core_at(srv: &TestServer, time: &ManualTime, kind: &str, delay: Option<&str>) -> Core {
    let mut settings = json!({});
    if let Some(d) = delay {
        let mut delays = serde_json::Map::new();
        delays.insert(kind.to_string(), json!(d));
        settings["alerts"] = json!({"delays": delays});
    }
    core_set(srv, time, settings).await
}

/// [`core_at`] with these settings.
async fn core_set(srv: &TestServer, time: &ManualTime, mut patch: serde_json::Value) -> Core {
    patch["web"] = json!({"tls": "off", "session_idle": "12h"});
    common::start_core_with(
        Some(patch),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(srv),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await
}

async fn alert(c: &Core, key: &str) -> Option<Alert> {
    c.state.alerts.get_by_key(key).await.unwrap()
}

/// Moves the clock on by `by`, checks `feed` through its provider and waits until a check at
/// the new time is recorded and the provider and feed are free. Once the clock has moved, the
/// provider's own retry may be due too: the scheduler can start that check first, and "Check
/// now" then answers `queued` or `scheduled` behind it. The checks are counted before the clock
/// moves (when none can be due), so either check counts.
async fn check_after(c: &Core, time: &ManualTime, by: Duration, feed: &str) {
    let provider = c.state.feeds.def(feed).and_then(|d| d.provider).unwrap();
    let free = || async { !c.state.feeds.is_checking(&provider) && !c.state.feeds.is_busy(feed) };
    wait_until("the provider and feed to be free", free).await;
    let before = checks(c, feed).await;
    time.advance(by);
    let body = check_provider(c, &provider).await;
    assert!(
        ["started", "queued", "scheduled"].contains(&body["result"].as_str().unwrap()),
        "{body}"
    );
    wait_until("the check", || async {
        checks(c, feed).await > before && free().await
    })
    .await;
}

fn ts(s: &str) -> jiff::Timestamp {
    picket_api::time::parse(s).unwrap()
}

/// Checks `feed` once `wait` less a minute has passed since its failing streak began (the
/// alert at `key` is not raised yet), then once `wait` has passed: returns the alert, open,
/// with its title and timing checked. A further failing check keeps it as the same alert.
async fn raised_after(
    c: &Core,
    time: &ManualTime,
    feed: &str,
    key: &str,
    wait: Duration,
    title: &str,
) -> Alert {
    check_after(c, time, wait - MINUTE, feed).await;
    assert!(alert(c, key).await.is_none(), "{key} raised before its delay");

    check_after(c, time, MINUTE, feed).await;
    let a = alert(c, key).await.expect("raised once its delay has passed");
    assert_eq!(a.state, AlertState::Open);
    assert_eq!(a.title, title);
    assert!(!a.title.contains("hour"), "{}", a.title);
    let held = ts(&a.first_seen) - ts(a.details["since"].as_str().unwrap());
    assert!(
        held >= jiff::SignedDuration::try_from(wait).unwrap(),
        "raised {held} after the first failure: {}",
        a.details
    );

    check_after(c, time, Duration::ZERO, feed).await;
    let again = alert(c, key).await.unwrap();
    assert_eq!(again.state, AlertState::Open);
    assert_eq!((again.id, again.count, &again.title), (a.id, 1, &a.title));
    a
}

/// An `http` provider whose one file fails: `feed_provider_down` after `wait`, no `feed_down`
/// (the provider's alert covers it), resolved by the next good check.
async fn provider_down(delay: Option<&str>, wait: Duration) {
    let ok = Arc::new(AtomicBool::new(false));
    let o = ok.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| {
        if o.load(Ordering::SeqCst) {
            Reply::ok("a.example\n")
        } else {
            Reply::status(503)
        }
    })
    .await;
    let time = ManualTime::new();
    let c = core_at(&srv, &time, "feed_provider_down", delay).await;
    create_feed(
        &c,
        json!({"id": "down", "name": "Down", "provider": "http", "provider_config": {"url": format!("https://{HOST}/d.txt")}}),
    )
    .await;
    wait_until("the first failed check", || async {
        checks(&c, "down").await >= 1 && !c.state.feeds.is_busy("down") && !c.state.feeds.is_checking("down")
    })
    .await;
    assert!(alert(&c, "feed_provider_down:down").await.is_none());

    raised_after(
        &c,
        &time,
        "down",
        "feed_provider_down:down",
        wait,
        "Feed provider Down: every check is failing",
    )
    .await;
    assert!(alert(&c, "feed_down:down").await.is_none());

    ok.store(true, Ordering::SeqCst);
    check_after(&c, &time, Duration::ZERO, "down").await;
    let a = alert(&c, "feed_provider_down:down").await.unwrap();
    assert_eq!(a.state, AlertState::Resolved);
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_provider_down_follows_a_set_delay() {
    provider_down(Some("2m"), 2 * MINUTE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_provider_down_follows_the_default_delay() {
    let wait = Duration::from_secs(delayed::FEED_PROVIDER_DOWN.default_s());
    provider_down(None, wait).await;
}

/// A `github` provider one of whose two files goes: `feed_down` for that feed after `wait`, no
/// `feed_provider_down` (its other file still works), resolved when the file is back.
async fn feed_down(delay: Option<&str>, wait: Duration) {
    let (srv, repo) = common::github::fake().await;
    repo.lock()
        .unwrap()
        .set(1, &[("good.txt", "a.example\n"), ("gone.txt", "b.example\n")]);
    let time = ManualTime::new();
    let c = core_at(&srv, &time, "feed_down", delay).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "two", "name": "Two", "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "*.txt", "feed": {"format": "plain"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    // The first check lists and adds the feeds; the first check it queues runs them.
    wait_until("both feeds' first checks", || async {
        checks(&c, "two-good").await >= 1
            && checks(&c, "two-gone").await >= 1
            && !c.state.feeds.is_checking("two")
            && !c.state.feeds.is_busy("two-good")
            && !c.state.feeds.is_busy("two-gone")
    })
    .await;

    // The streak begins with the first check that misses the file.
    repo.lock().unwrap().set(2, &[("good.txt", "a.example\n")]);
    check_after(&c, &time, Duration::ZERO, "two-gone").await;
    assert!(alert(&c, "feed_down:two-gone").await.is_none());

    let name = c.state.feeds.def("two-gone").unwrap().name;
    let a = raised_after(
        &c,
        &time,
        "two-gone",
        "feed_down:two-gone",
        wait,
        &format!("Feed {name}: every check is failing"),
    )
    .await;
    assert_eq!(a.details["file_gone"], true, "{}", a.details);
    assert!(alert(&c, "feed_provider_down:two").await.is_none());
    assert!(alert(&c, "feed_down:two-good").await.is_none());

    repo.lock()
        .unwrap()
        .set(3, &[("good.txt", "a.example\n"), ("gone.txt", "b.example\n")]);
    check_after(&c, &time, Duration::ZERO, "two-gone").await;
    let a = alert(&c, "feed_down:two-gone").await.unwrap();
    assert_eq!(a.state, AlertState::Resolved);
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_down_follows_a_set_delay() {
    feed_down(Some("2m"), 2 * MINUTE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_down_follows_the_default_delay() {
    let wait = Duration::from_secs(delayed::FEED_DOWN.default_s());
    feed_down(None, wait).await;
}

const OVER: &str = "the list is over the 1 MiB download limit; raise feeds.max_download_mib";

/// A plain list over 1 MiB, and under 2.
fn big_list() -> String {
    let mut s = String::new();
    while s.len() <= 1 << 20 {
        s.push_str(&format!("host-{}.example\n", s.len()));
    }
    s
}

fn gzip(b: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b).unwrap();
    gz.finish().unwrap()
}

async fn set_limit(c: &Core, mib: u32) {
    let r = ui(c, Method::PUT, "/settings")
        .json(&json!({"feeds": {"max_download_mib": mib}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
}

/// The feed's alert is open for a file over the limit, raised once, and its provider has none. The
/// feed's status says why too.
async fn over_limit(c: &Core, feed: &str) {
    let name = c.state.feeds.def(feed).unwrap().name;
    let provider = c.state.feeds.def(feed).and_then(|d| d.provider).unwrap();
    let a = alert(c, &format!("feed_down:{feed}")).await.expect(feed);
    assert_eq!((a.state, a.count), (AlertState::Open, 1), "{feed}");
    assert_eq!(
        a.title,
        format!("Feed {name}: the list is over the download limit")
    );
    assert_eq!(a.details["last_error"], OVER, "{feed}");
    let r = ui(c, Method::GET, &format!("/feeds/{feed}/status"))
        .send()
        .await
        .unwrap();
    let st: serde_json::Value = r.json().await.unwrap();
    assert_eq!(st["last_error"], OVER, "{st}");
    assert!(
        alert(c, &format!("feed_provider_down:{provider}"))
            .await
            .is_none(),
        "{feed}"
    );
}

/// The only file of a provider is over the limit: its feed's alert comes with the first failed
/// check and the provider's never does. It gives a later failure's own cause. Raising the limit
/// checks the feed before its backoff ends, and the file loads.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_over_the_limit_alerts_at_once_and_loads_once_it_is_raised() {
    let status = Arc::new(AtomicUsize::new(200));
    let (st, list) = (status.clone(), big_list());
    let srv = TestServer::start(&[HOST], move |_: &Seen| match st.load(Ordering::SeqCst) {
        200 => Reply::ok(list.clone()),
        _ => Reply::status(503),
    })
    .await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    create_feed(
        &c,
        json!({"id": "big", "name": "Big", "provider": "http", "provider_config": {"url": format!("https://{HOST}/big.txt")}}),
    )
    .await;
    let free = || async { !c.state.feeds.is_busy("big") && !c.state.feeds.is_checking("big") };
    wait_until("the first failed check", || async {
        checks(&c, "big").await >= 1 && free().await
    })
    .await;
    over_limit(&c, "big").await;

    // Another failure waits for the provider's threshold, and the open alert says what it is.
    status.store(503, Ordering::SeqCst);
    check_after(&c, &time, MINUTE, "big").await;
    let a = alert(&c, "feed_down:big").await.unwrap();
    assert_eq!(a.state, AlertState::Open);
    assert_eq!(a.title, "Feed Big: every check is failing");
    assert!(
        a.details["last_error"].as_str().unwrap().contains("503"),
        "{}",
        a.details
    );
    assert!(alert(&c, "feed_provider_down:big").await.is_none());

    // Past the provider's threshold it is still the feed's alert alone.
    status.store(200, Ordering::SeqCst);
    for _ in 0..4 {
        check_after(&c, &time, 30 * MINUTE, "big").await;
    }
    over_limit(&c, "big").await;

    // Those checks don't count towards the provider's threshold for another failure, however long
    // ago the last was.
    status.store(503, Ordering::SeqCst);
    check_after(&c, &time, 90 * MINUTE, "big").await;
    assert!(alert(&c, "feed_provider_down:big").await.is_none());
    status.store(200, Ordering::SeqCst);

    // Once a "check now" that came while the scheduler's own check ran is done, the next check is
    // due only after the backoff, until the limit is raised.
    time.advance(3 * MINUTE);
    wait_until("only the backoff's check to be due", || async {
        let later = c.state.clock.now() + jiff::SignedDuration::from_mins(10);
        free().await && c.state.feeds.next_due("big").is_some_and(|d| d > later)
    })
    .await;
    c.state.feeds.clear_last_check("big");
    let before = checks(&c, "big").await;
    set_limit(&c, 2).await;
    wait_until("the check the raised limit starts", || async {
        checks(&c, "big").await > before && free().await
    })
    .await;
    assert_eq!(
        alert(&c, "feed_down:big").await.unwrap().state,
        AlertState::Resolved
    );
}

/// The limit counts what a file decompresses to: sent with a content encoding, as a gzip file and
/// as a member of an archive.
#[tokio::test(flavor = "multi_thread")]
async fn a_compressed_feed_over_the_limit_alerts_at_once() {
    let list = big_list();
    let packed = gzip(list.as_bytes());
    let tar = gzip(&picket_provider_sdk::testkit::tar(&[(
        b"lists/big",
        b'0',
        list.as_bytes(),
    )]));
    assert!(packed.len().max(tar.len()) < 1 << 20);
    let srv = TestServer::start(&[HOST], move |s: &Seen| match s.path.as_str() {
        "/encoded" => Reply::ok(list.clone()).gzip(),
        "/list.gz" => Reply::ok(packed.clone()),
        _ => Reply::ok(tar.clone()),
    })
    .await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    for (id, path) in [("encoded", "encoded"), ("gz", "list.gz")] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "http", "provider_config": {"url": format!("https://{HOST}/{path}")}}),
        )
        .await;
    }
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "tar", "name": "Tar", "module": "http", "config": {"url": format!("https://{HOST}/lists.tar.gz"), "archive": "tar"},
                      "files": [{"match": "lists/*", "feed": {"format": "plain"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    for id in ["encoded", "gz", "tar-lists-big"] {
        wait_until(id, || async {
            checks(&c, id).await >= 1 && !c.state.feeds.is_busy(id)
        })
        .await;
        over_limit(&c, id).await;
    }
}

/// One file of a provider is over the limit: one alert, for that feed. When every file is, each
/// feed has its own and the provider none.
#[tokio::test(flavor = "multi_thread")]
async fn each_feed_over_the_limit_has_its_own_alert() {
    let (srv, repo) = common::github::fake().await;
    let list = big_list();
    repo.lock()
        .unwrap()
        .set(1, &[("a.txt", list.as_str()), ("b.txt", "b.example\n")]);
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "two", "name": "Two", "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "*.txt", "feed": {"format": "plain"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    wait_until("both feeds' first checks", || async {
        checks(&c, "two-a").await >= 1
            && checks(&c, "two-b").await >= 1
            && !c.state.feeds.is_checking("two")
            && !c.state.feeds.is_busy("two-b")
    })
    .await;
    over_limit(&c, "two-a").await;
    assert!(alert(&c, "feed_down:two-b").await.is_none());

    repo.lock()
        .unwrap()
        .set(2, &[("a.txt", list.as_str()), ("b.txt", list.as_str())]);
    check_after(&c, &time, 5 * MINUTE, "two-b").await;
    over_limit(&c, "two-a").await;
    over_limit(&c, "two-b").await;
}

/// A new provider whose one file's format is still to be detected has no feed yet: its own alert
/// comes at once, and the raised limit gives it its feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_provider_over_the_limit_alerts_at_once_without_a_feed() {
    let list = big_list();
    let srv = TestServer::start(&[HOST], move |_: &Seen| Reply::ok(list.clone())).await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "new", "name": "New", "module": "http", "config": {"url": format!("https://{HOST}/n.txt")}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the provider's alert", || async {
        alert(&c, "feed_provider_down:new").await.is_some() && !c.state.feeds.is_checking("new")
    })
    .await;
    let a = alert(&c, "feed_provider_down:new").await.unwrap();
    assert_eq!(a.title, "Feed provider New: the list is over the download limit");
    assert_eq!(a.details["last_error"], OVER);
    assert!(c.state.feeds.provider_feeds("new").is_empty());

    c.state.feeds.clear_last_check("new");
    set_limit(&c, 2).await;
    wait_until("the feed and its first file", || async {
        !c.state.feeds.provider_feeds("new").is_empty() && checks(&c, "new").await >= 1
    })
    .await;
    assert_eq!(
        alert(&c, "feed_provider_down:new").await.unwrap().state,
        AlertState::Resolved
    );
}

/// A list's `! Expires:` spaces a cron feed's downloads, but a raised limit doesn't wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cron_feed_over_the_limit_is_checked_before_its_list_expires() {
    let big = Arc::new(AtomicBool::new(false));
    let (b, list) = (big.clone(), big_list());
    let srv = TestServer::start(&[HOST], move |_: &Seen| {
        if b.load(Ordering::SeqCst) {
            Reply::ok(list.clone())
        } else {
            Reply::ok("! Expires: 1 day\n||a.example^\n")
        }
    })
    .await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "cron", "name": "Cron", "module": "http", "config": {"url": format!("https://{HOST}/c.txt")},
                      "trigger": {"kind": "cron", "cron": "0 0 1 1 *"},
                      "files": [{"match": "response", "feed": {"format": "adblock"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let free = || async { !c.state.feeds.is_busy("cron") && !c.state.feeds.is_checking("cron") };
    wait_until("the first download", || async {
        checks(&c, "cron").await >= 1 && free().await
    })
    .await;
    let expires: Option<i64> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT expires_s FROM feed_state WHERE feed_id = 'cron'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(expires, Some(86_400));

    big.store(true, Ordering::SeqCst);
    check_after(&c, &time, Duration::ZERO, "cron").await;
    over_limit(&c, "cron").await;

    c.state.feeds.clear_last_check("cron");
    let before = checks(&c, "cron").await;
    set_limit(&c, 2).await;
    wait_until("the check the raised limit starts", || async {
        checks(&c, "cron").await > before && free().await
    })
    .await;
    assert_eq!(
        alert(&c, "feed_down:cron").await.unwrap().state,
        AlertState::Resolved
    );
}
