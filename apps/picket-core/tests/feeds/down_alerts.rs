//! `feed_provider_down` and `feed_down` (#1553) on a manual clock: each is raised once every
//! check has failed for the delay in `alerts.delays`, or the default when none is set, and not
//! before. Its title names no duration, so it is right whatever the delay. While checks keep
//! failing it stays one alert, and the next good check resolves it. A file over the download limit
//! raises `feed_down` at the first failed check instead, for each such feed and not once more for
//! the provider. Selected files that have no feed, because they can't be read to detect their
//! format, share one `feed_files_failing` for their provider.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::Core;
use common::feeds::{check_provider, checks, create_feed, ui, wait_until};
use picket_core::alerts::{Alert, AlertState, RaiseSpec, Severity, delayed};
use picket_core::clock::{ManualTime, far_away_schedule};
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
    common::start_core_with(Some(patch), options(srv, time)).await
}

fn options(srv: &TestServer, time: &ManualTime) -> picket_core::run::StartOptions {
    picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(srv),
        time: Some(time.clone()),
        ..Default::default()
    }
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
    // It fails for the limit again: a raised limit checks only what failed for it last.
    check_after(&c, &time, 3 * MINUTE, "big").await;
    over_limit(&c, "big").await;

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

/// A check that was under way while its feed or provider was switched off raises no alert: nothing checks
/// them any more, so nothing would end it.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_ends_after_its_feed_was_switched_off_raises_no_alert() {
    for off in [None, Some("feeds"), Some("feed-providers")] {
        let hold: Arc<std::sync::Mutex<Option<tokio_util::sync::CancellationToken>>> = Arc::default();
        let (held, list) = (hold.clone(), big_list());
        let srv = TestServer::start(&[HOST], move |_: &Seen| match held.lock().unwrap().clone() {
            Some(release) => Reply::ok(list.clone()).held(&release),
            None => Reply::ok("a.example\n"),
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
        wait_until("the first check", || async {
            checks(&c, "big").await >= 1 && free().await
        })
        .await;
        let release = tokio_util::sync::CancellationToken::new();
        *hold.lock().unwrap() = Some(release.clone());
        let asked = srv.seen().len();
        time.advance(61 * MINUTE);
        check_provider(&c, "big").await;
        wait_until("the check to ask", || async { srv.seen().len() > asked }).await;
        if let Some(kind) = off {
            let path = format!("/{kind}/big");
            let now = ui(&c, Method::GET, &path).send().await.unwrap();
            let mut def: serde_json::Value = now.json().await.unwrap();
            def["enabled"] = json!(false);
            let r = ui(&c, Method::PUT, &path).json(&def).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
            let edited = *c.state.config.subscribe().borrow();
            wait_until("the feeds to see the edit", || async {
                c.state.feeds.config_seen().get() >= edited
            })
            .await;
        }
        release.cancel();
        wait_until("the check to end", free).await;
        let raised = alert(&c, "feed_down:big").await;
        assert_eq!(raised.is_some(), off.is_none(), "{off:?}: {raised:?}");
    }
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
        .json(&json!({"id": "late", "name": "New", "module": "http", "config": {"url": format!("https://{HOST}/n.txt")}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the provider's alert", || async {
        alert(&c, "feed_provider_down:late").await.is_some() && !c.state.feeds.is_checking("late")
    })
    .await;
    let a = alert(&c, "feed_provider_down:late").await.unwrap();
    assert_eq!(a.title, "Feed provider New: the list is over the download limit");
    assert_eq!(a.details["last_error"], OVER);
    assert!(c.state.feeds.provider_feeds("late").is_empty());

    c.state.feeds.clear_last_check("late");
    set_limit(&c, 2).await;
    wait_until("the feed and its first file", || async {
        !c.state.feeds.provider_feeds("late").is_empty() && checks(&c, "late").await >= 1
    })
    .await;
    assert_eq!(
        alert(&c, "feed_provider_down:late").await.unwrap().state,
        AlertState::Resolved
    );
}

/// Core stopped right after a feed or a provider was deleted or switched off: the next one ends their alerts
/// with its first look at the configuration, and no others.
#[tokio::test(flavor = "multi_thread")]
async fn alerts_left_open_by_a_stop_after_an_edit_end() {
    let srv = TestServer::start(&[HOST], move |_: &Seen| Reply::ok("a.example\n")).await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({})).await;
    for (id, enabled) in [("on", true), ("off", false)] {
        let r = ui(&c, Method::POST, "/feed-providers")
            .json(
                &json!({"id": id, "name": id, "module": "http", "enabled": enabled,
                "config": {"url": format!("https://{HOST}/{id}.txt")},
                "files": [{"match": "response", "feed": {"format": "plain"}}]}),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    }
    wait_until("the feeds", || async {
        ["on", "off"]
            .iter()
            .all(|p| !c.state.feeds.provider_feeds(p).is_empty())
            && checks(&c, "on").await >= 1
    })
    .await;
    let feed = |p: &str| c.state.feeds.provider_feeds(p).pop().unwrap().id;
    let (on, off) = (feed("on"), feed("off"));
    // Its end settles alerts too.
    let free = || async { !c.state.feeds.is_checking("on") && !c.state.feeds.is_busy(&on) };
    wait_until("the first check to end", free).await;
    let ends = [
        ("feed_down:gone".to_owned(), "feed deleted"),
        ("feed_held:gone".to_owned(), "feed deleted"),
        ("feed_provider_on_backup:gone".to_owned(), "feed provider deleted"),
        (
            "feed_provider_other_account:gone:backup".to_owned(),
            "feed provider deleted",
        ),
        (format!("feed_stale:{off}"), "feed provider disabled"),
        ("feed_files_failing:off".to_owned(), "feed provider disabled"),
    ];
    let stays = [
        format!("feed_held:{off}"),
        format!("feed_held:{on}"),
        format!("feed_stale:{on}"),
        "feed_files_failing:on".to_owned(),
    ];
    for key in ends.iter().map(|(key, _)| key).chain(&stays) {
        let kind = key.split_once(':').unwrap().0;
        let spec = RaiseSpec::new(kind, Severity::Warning, key, "left open", json!({}));
        c.state.alerts.raise(spec).await.unwrap();
    }
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let c = common::start_core_in(dir, init, options(&srv, &time)).await;
    for (key, why) in ends {
        let a = alert(&c, &key).await.unwrap();
        assert_eq!(a.state, AlertState::Resolved, "{key}");
        let (_, history, _) = c.state.alerts.get(a.id).await.unwrap();
        assert!(
            history
                .iter()
                .any(|h| h.detail.as_ref().is_some_and(|d| d["by"] == why)),
            "{key}: {why}"
        );
    }
    for key in stays {
        assert_eq!(alert(&c, &key).await.unwrap().state, AlertState::Open, "{key}");
    }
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
                      "trigger": {"kind": "cron", "cron": far_away_schedule()},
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

async fn provider_checks(c: &Core, provider: &str) -> i64 {
    let p = provider.to_string();
    c.state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1",
                [p],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

/// Moves the clock on by `by` and checks `provider`, which may have no feed.
async fn check_provider_after(c: &Core, time: &ManualTime, by: Duration, provider: &str) {
    let free = || async { !c.state.feeds.is_checking(provider) };
    wait_until("the provider to be free", free).await;
    let before = provider_checks(c, provider).await;
    time.advance(by);
    check_provider(c, provider).await;
    wait_until("the check", || async {
        provider_checks(c, provider).await > before && free().await
    })
    .await;
}

/// A provider whose files are all to be detected, added and checked once.
async fn undetected(c: &Core, module: &str, config: serde_json::Value, pattern: &str) {
    let r = ui(c, Method::POST, "/feed-providers")
        .json(&json!({"id": "p", "name": "P", "module": module, "config": config, "files": [{"match": pattern}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    settled(c).await;
}

/// Waits until the provider was checked, with each feed that check added, and nothing runs.
async fn settled(c: &Core) {
    wait_until("the provider and its feeds to be checked", || async {
        if provider_checks(c, "p").await == 0 || c.state.feeds.is_checking("p") {
            return false;
        }
        // The feeds that check added: each has its first check still to come.
        for f in c.state.feeds.provider_feeds("p") {
            if checks(c, &f.id).await == 0 || c.state.feeds.is_busy(&f.id) {
                return false;
            }
        }
        !c.state.feeds.is_checking("p")
    })
    .await;
}

fn files_of(c: &Core) -> Vec<String> {
    let mut f: Vec<String> = c
        .state
        .feeds
        .provider_feeds("p")
        .into_iter()
        .filter_map(|f| f.file)
        .collect();
    f.sort();
    f
}

/// A file over the limit gets no feed while its format can't be detected: the provider's alert
/// names it at once, and the raised limit gives it its feed without the hour a retry waits.
#[tokio::test(flavor = "multi_thread")]
async fn an_undetected_file_over_the_limit_alerts_at_once() {
    let (srv, repo) = common::github::fake().await;
    let list = big_list();
    repo.lock()
        .unwrap()
        .set(1, &[("big.txt", list.as_str()), ("ok.txt", "b.example\n")]);
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    undetected(&c, "github", json!({"owner": "o", "repo": "r"}), "*.txt").await;
    assert_eq!(files_of(&c), ["ok.txt"]);
    let a = alert(&c, "feed_files_failing:p").await.expect("raised at once");
    assert_eq!((a.state, a.count), (AlertState::Open, 1));
    assert_eq!(
        a.title,
        "Feed provider P: the selected file big.txt can't be read"
    );
    assert_eq!(a.details["files"], json!(["big.txt"]));
    assert_eq!(a.details["last_error"], OVER);
    assert!(alert(&c, "feed_provider_down:p").await.is_none());

    c.state.feeds.clear_last_check("p");
    set_limit(&c, 2).await;
    wait_until("the big file's feed", || async {
        files_of(&c) == ["big.txt", "ok.txt"] && !c.state.feeds.is_checking("p")
    })
    .await;
    let a = alert(&c, "feed_files_failing:p").await.unwrap();
    assert_eq!(a.state, AlertState::Resolved);
}

/// The alert about unreadable files, resolved by hand, stays so at the next checks, until another file
/// can't be read.
#[tokio::test(flavor = "multi_thread")]
async fn an_alert_about_unreadable_files_waits_for_another_file() {
    let (srv, repo) = common::github::fake().await;
    let list = big_list();
    let big = list.as_str();
    repo.lock()
        .unwrap()
        .set(1, &[("big.txt", big), ("ok.txt", "b.example\n")]);
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    undetected(&c, "github", json!({"owner": "o", "repo": "r"}), "*.txt").await;
    let first = alert(&c, "feed_files_failing:p").await.expect("raised at once");
    c.state.alerts.resolve_id(first.id).await.unwrap();
    check_provider_after(&c, &time, 61 * MINUTE, "p").await;
    let a = alert(&c, "feed_files_failing:p").await.unwrap();
    assert!(a.resolved_by_hand && a.count == 1, "{a:?}");

    let files = [("big.txt", big), ("big2.txt", big), ("ok.txt", "b.example\n")];
    repo.lock().unwrap().set(2, &files);
    check_provider_after(&c, &time, 61 * MINUTE, "p").await;
    let a = alert(&c, "feed_files_failing:p").await.unwrap();
    assert_eq!((a.state, a.count), (AlertState::Open, 2));
    assert_eq!(a.details["files"], json!(["big.txt", "big2.txt"]));
}

/// One member over the limit costs only itself its feed: the archive's other file gets its own, and
/// one alert names the file that can't be read until it can.
#[tokio::test(flavor = "multi_thread")]
async fn an_undetected_archive_over_the_limit_alerts_once() {
    let archive = |big: &[u8]| {
        gzip(&picket_provider_sdk::testkit::tar(&[
            (b"lists/big", b'0', big),
            (b"lists/ok", b'0', b"b.example\n"),
        ]))
    };
    // Over the limit, then one with a member that is itself an archive, then a good one.
    let archives = [
        archive(big_list().as_bytes()),
        archive(&gzip(b"a.example\n")),
        archive(b"a.example\n"),
    ];
    let served = Arc::new(AtomicUsize::new(0));
    let n = served.clone();
    let srv = TestServer::start(&[HOST], move |_: &Seen| {
        Reply::ok(archives[n.load(Ordering::SeqCst)].clone())
    })
    .await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    let config = json!({"url": format!("https://{HOST}/l.tar.gz"), "archive": "tar"});
    undetected(&c, "http", config, "lists/*").await;
    assert_eq!(files_of(&c), ["lists/ok"]);
    let a = alert(&c, "feed_files_failing:p").await.expect("raised at once");
    assert_eq!(
        a.title,
        "Feed provider P: the selected file lists/big can't be read"
    );
    assert_eq!(a.details["files"], json!(["lists/big"]));
    assert_eq!(a.details["last_error"], OVER);

    // The try after the raise fails for another reason: still unreadable, so still open.
    served.store(1, Ordering::SeqCst);
    let before = provider_checks(&c, "p").await;
    c.state.feeds.clear_last_check("p");
    set_limit(&c, 2).await;
    wait_until("the check the raised limit starts", || async {
        provider_checks(&c, "p").await > before && !c.state.feeds.is_checking("p")
    })
    .await;
    let a = alert(&c, "feed_files_failing:p").await.unwrap();
    assert_eq!((a.state, a.count), (AlertState::Open, 1));
    let error = a.details["last_error"].as_str().unwrap();
    assert!(error.contains("nested archive"), "{error}");

    served.store(2, Ordering::SeqCst);
    check_provider_after(&c, &time, 61 * MINUTE, "p").await;
    assert_eq!(files_of(&c), ["lists/big", "lists/ok"]);
    let a = alert(&c, "feed_files_failing:p").await.unwrap();
    assert_eq!(a.state, AlertState::Resolved);
}

/// Another failure is reported once a try fails after the delay, not for one failure alone however
/// short the delay, and a file that can be read again resolves the alert.
#[tokio::test(flavor = "multi_thread")]
async fn an_undetected_file_that_keeps_failing_alerts_after_the_delay() {
    let fixed = Arc::new(AtomicBool::new(false));
    let f = fixed.clone();
    // A member that is itself an archive is refused once it is read, not when it is listed.
    let nested = picket_provider_sdk::testkit::tar(&[(b"list", b'0', &gzip(b"a.example\n"))]);
    let good = picket_provider_sdk::testkit::tar(&[(b"list", b'0', b"a.example\n")]);
    let srv = TestServer::start(&[HOST], move |_: &Seen| {
        Reply::ok(if f.load(Ordering::SeqCst) {
            good.clone()
        } else {
            nested.clone()
        })
    })
    .await;
    let time = ManualTime::new();
    let c = core_at(&srv, &time, "feed_files_failing", Some("5m")).await;
    let config = json!({"url": format!("https://{HOST}/l.tar"), "archive": "tar"});
    undetected(&c, "http", config, "*").await;
    check_provider_after(&c, &time, 59 * MINUTE, "p").await;
    assert!(alert(&c, "feed_files_failing:p").await.is_none());

    check_provider_after(&c, &time, 2 * MINUTE, "p").await;
    let a = alert(&c, "feed_files_failing:p")
        .await
        .expect("raised after its delay");
    assert_eq!(a.title, "Feed provider P: the selected file list can't be read");
    let error = a.details["last_error"].as_str().unwrap();
    assert!(error.contains("nested archive"), "{error}");
    assert!(!error.contains("max_download_mib"), "{error}");
    assert!(alert(&c, "feed_provider_down:p").await.is_none());

    fixed.store(true, Ordering::SeqCst);
    check_provider_after(&c, &time, 61 * MINUTE, "p").await;
    assert_eq!(files_of(&c), ["list"]);
    let a = alert(&c, "feed_files_failing:p").await.unwrap();
    assert_eq!(a.state, AlertState::Resolved);
}

/// While the provider itself fails, its own alert is the only one: a file whose format wasn't
/// recognized isn't tried, so it isn't reported as unreadable for the provider's failure.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_provider_raises_no_alert_for_its_undetected_files() {
    let down = Arc::new(AtomicBool::new(false));
    let d = down.clone();
    let tar = picket_provider_sdk::testkit::tar(&[
        (b"ok", b'0', b"a.example\nb.example\n"),
        (b"readme", b'0', b"These are my lists. Please enjoy them!\n"),
    ]);
    let srv = TestServer::start(&[HOST], move |_: &Seen| {
        if d.load(Ordering::SeqCst) {
            Reply::status(503)
        } else {
            Reply::ok(tar.clone())
        }
    })
    .await;
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({})).await;
    let config = json!({"url": format!("https://{HOST}/l.tar"), "archive": "tar"});
    undetected(&c, "http", config, "*").await;
    assert_eq!(files_of(&c), ["ok"]);

    down.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        check_provider_after(&c, &time, 61 * MINUTE, "p").await;
    }
    let a = alert(&c, "feed_provider_down:p")
        .await
        .expect("the provider's alert");
    assert_eq!(a.state, AlertState::Open);
    assert!(alert(&c, "feed_files_failing:p").await.is_none());
}

/// An unreadable file that leaves the listing resolves the alert, also while the provider's own
/// is open because its feeds fail.
#[tokio::test(flavor = "multi_thread")]
async fn an_undetected_file_that_is_gone_resolves_the_alert_while_the_provider_fails() {
    let (srv, repo) = common::github::fake().await;
    let list = big_list();
    repo.lock()
        .unwrap()
        .set(1, &[("big.txt", list.as_str()), ("ok.txt", "b.example\n")]);
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    undetected(&c, "github", json!({"owner": "o", "repo": "r"}), "*.txt").await;
    assert_eq!(files_of(&c), ["ok.txt"]);

    repo.lock().unwrap().set(2, &[("big.txt", list.as_str())]);
    for _ in 0..2 {
        check_provider_after(&c, &time, 61 * MINUTE, "p").await;
    }
    for key in ["feed_provider_down:p", "feed_files_failing:p"] {
        assert_eq!(alert(&c, key).await.expect(key).state, AlertState::Open, "{key}");
    }

    repo.lock().unwrap().set(3, &[("README", "gone")]);
    check_provider_after(&c, &time, 5 * MINUTE, "p").await;
    let files = alert(&c, "feed_files_failing:p").await.unwrap();
    assert_eq!(files.state, AlertState::Resolved);
    let provider = alert(&c, "feed_provider_down:p").await.unwrap();
    assert_eq!(provider.state, AlertState::Open);
}

/// An unreadable file that is excluded resolves the alert, also while the provider can't be reached.
#[tokio::test(flavor = "multi_thread")]
async fn an_undetected_file_that_is_excluded_resolves_the_alert_during_an_outage() {
    let (srv, repo) = common::github::fake().await;
    let list = big_list();
    repo.lock()
        .unwrap()
        .set(1, &[("big.txt", list.as_str()), ("ok.txt", "b.example\n")]);
    let time = ManualTime::new();
    let c = core_set(&srv, &time, json!({"feeds": {"max_download_mib": 1}})).await;
    let config = json!({"owner": "o", "repo": "r"});
    undetected(&c, "github", config.clone(), "*.txt").await;
    let state = || async { alert(&c, "feed_files_failing:p").await.unwrap().state };
    assert_eq!(state().await, AlertState::Open);

    repo.lock().unwrap().down = true;
    check_provider_after(&c, &time, 5 * MINUTE, "p").await;
    assert_eq!(state().await, AlertState::Open);

    c.state.feeds.clear_last_check("p");
    let r = ui(&c, Method::PUT, "/feed-providers/p")
        .json(
            &json!({"name": "P", "module": "github", "config": config, "files": [{"match": "*.txt"}],
                      "exclude": ["big.txt"]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the edit's check to resolve the alert", || async {
        state().await == AlertState::Resolved
    })
    .await;
}

/// The `http` module, but with no route to its source while `down` is set. Records how many
/// feeds each check was given.
struct NoRoute {
    http: Arc<dyn picket_download::DownloadModule>,
    down: Arc<AtomicBool>,
    asked: Arc<std::sync::Mutex<Vec<usize>>>,
}

#[async_trait::async_trait]
impl picket_download::DownloadModule for NoRoute {
    fn id(&self) -> &'static str {
        "no_route"
    }
    fn config_schema(&self) -> schemars::Schema {
        self.http.config_schema()
    }
    fn location(&self, cfg: &serde_json::Value) -> String {
        self.http.location(cfg)
    }
    fn fixed_file(&self) -> Option<&str> {
        self.http.fixed_file()
    }
    fn normalize_config(&self, cfg: &serde_json::Value) -> Result<picket_download::Normalized, String> {
        self.http.normalize_config(cfg)
    }
    async fn check(
        &self,
        ctx: &picket_download::Ctx,
        cfg: &serde_json::Value,
        state: Option<&serde_json::Value>,
        feeds: &[picket_download::FileCheck],
        select: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        self.asked.lock().unwrap().push(feeds.len());
        if self.down.load(Ordering::SeqCst) {
            return Err(picket_download::CheckError::RouteUnavailable("no route".into()));
        }
        self.http.check(ctx, cfg, state, feeds, select).await
    }
}

/// "Check now" reads a cron feed before its list's `! Expires:`. When that check finds no route,
/// the retry is still the check the administrator asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_now_that_finds_no_route_is_retried_as_one() {
    let srv = TestServer::start(&[HOST], move |_: &Seen| {
        Reply::ok("! Expires: 4 days\n||a.example^\n")
    })
    .await;
    let time = ManualTime::new();
    let (down, asked) = (Arc::new(AtomicBool::new(false)), Arc::default());
    let mut opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(&srv),
        time: Some(time.clone()),
        ..Default::default()
    };
    let http = opts.modules.downloads.get("http").unwrap();
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(NoRoute {
            http,
            down: down.clone(),
            asked: Arc::clone(&asked),
        }))
        .unwrap();
    let c = common::start_core_with(Some(json!({"web": {"tls": "off", "session_idle": "12h"}})), opts).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "cron", "name": "Cron", "module": "no_route", "config": {"url": format!("https://{HOST}/c.txt")},
                      "trigger": {"kind": "cron", "cron": far_away_schedule()},
                      "files": [{"match": "response", "feed": {"format": "adblock"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let free = || async { !c.state.feeds.is_busy("cron") && !c.state.feeds.is_checking("cron") };
    let calls = |n: usize| {
        let asked: Arc<std::sync::Mutex<Vec<usize>>> = Arc::clone(&asked);
        move || asked.lock().unwrap().len() >= n
    };
    wait_until("the first download", || async {
        checks(&c, "cron").await >= 1 && free().await
    })
    .await;

    // Hours later, days before the list expires, the route is gone and the administrator
    // asks for a check.
    time.advance(Duration::from_secs(6 * 3600));
    down.store(true, Ordering::SeqCst);
    let r = ui(&c, Method::POST, "/feed-providers/cron/check")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["result"], "started", "{body}");
    let second = calls(2);
    wait_until("the check without a route", || async { second() && free().await }).await;

    // The route is back when the retry is due.
    down.store(false, Ordering::SeqCst);
    time.advance(Duration::from_secs(31));
    let third = calls(3);
    wait_until("the retry", || async { third() && free().await }).await;
    assert_eq!(
        asked.lock().unwrap()[..3],
        [1, 1, 1],
        "the feeds each check was for: the retry leaves the feed out"
    );
}
