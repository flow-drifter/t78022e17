//! `feed_provider_down` and `feed_down` (#1553) on a manual clock: each is raised once every
//! check has failed for the delay in `alerts.delays`, or the default when none is set, and not
//! before. Its title names no duration, so it is right whatever the delay. While checks keep
//! failing it stays one alert, and the next good check resolves it.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
    let mut patch = json!({"web": {"tls": "off", "session_idle": "12h"}});
    if let Some(d) = delay {
        let mut delays = serde_json::Map::new();
        delays.insert(kind.to_string(), json!(d));
        patch["alerts"] = json!({"delays": delays});
    }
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
