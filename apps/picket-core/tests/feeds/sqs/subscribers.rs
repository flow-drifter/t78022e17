//! Several feed providers subscribed to one SQS queue (#322, feed-scheduling.md §7): one poll of
//! the queue, each message nudging exactly the subscribers whose `match` holds (an SNS
//! notification by its `Message`), unreadable and unmatched messages deleted and counted, the
//! poll paused only while every subscriber is busy, and no poll for a queue without an enabled
//! subscriber.

use super::*;

/// Providers `a` (`$.list == "a"`), `b` (`$.list == "b"` and `$.version >= 3`) and `all` (no
/// match) on queue `q`, each past its first check.
async fn three_subscribers(srv: &TestServer, q: &Arc<Mutex<Queue>>) -> Core {
    let c = core_with(srv, json!({}), None).await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    secrets(&c).await;
    create_queue(&c).await;
    for (id, matches) in [
        ("a", json!([{"path": "$.list", "is": "== \"a\""}])),
        (
            "b",
            json!([{"path": "$.list", "is": "== \"b\""}, {"path": "$.version", "is": ">= 3"}]),
        ),
        ("all", json!([])),
    ] {
        save_config(
            &c,
            Method::POST,
            "/feed-providers",
            &subscriber(id, "q", matches, "1m", "1h"),
        )
        .await;
    }
    for id in ["a", "b", "all"] {
        wait_until("the first check", || async {
            provider_checks(&c, id).await >= 1 && !c.state.feeds.is_checking(id) && !c.state.feeds.is_busy(id)
        })
        .await;
    }
    reloaded(&c).await;
    c
}

/// The id of the message that last nudged `provider`.
async fn last_nudge(c: &Core, provider: &'static str) -> Option<String> {
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_nudge_message FROM feed_provider_state WHERE provider_id = ?1",
                [provider],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn pending(c: &Core, provider: &'static str) -> bool {
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT nudged_at IS NOT NULL FROM feed_provider_state WHERE provider_id = ?1",
                [provider],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

/// Lets `provider`'s pending nudge be checked at once, and waits until it is served.
async fn serve(c: &Core, provider: &'static str) {
    c.state.feeds.clear_last_check(provider);
    wait_until("the nudge's check", || async {
        !pending(c, provider).await && !c.state.feeds.is_checking(provider)
    })
    .await;
}

/// Pushes a message and waits until the queue has received it and deleted it.
async fn deliver(c: &Core, q: &Arc<Mutex<Queue>>, id: &str, body: &str) {
    let before = messages(c).await;
    q.lock().unwrap().push_body(id, body);
    let prefix = format!("rh-{id}-");
    wait_until("the message received and deleted", || async {
        messages(c).await > before && q.lock().unwrap().deleted.iter().any(|d| d.starts_with(&prefix))
    })
    .await;
}

async fn queue_status(c: &Core) -> Value {
    client()
        .get(common::feeds::url(c, "/sqs-queues/q/status"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Each message nudges exactly the subscribers whose conditions all hold: a subscriber without
/// `match` every message, one whose body isn't JSON included; an SNS notification by its
/// `Message`. The queue counts what it received, matched, left unmatched and couldn't read, and
/// deletes every message. A repeated id nudges nobody again.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_nudges_exactly_the_subscribers_it_matches() {
    let (srv, q, _) = servers().await;
    // A receive can straddle the subscriber edit below. Core leaves that batch
    // undeleted for SQS to deliver again under the new configuration.
    q.lock().unwrap().redeliver = true;
    let c = three_subscribers(&srv, &q).await;

    deliver(&c, &q, "m1", r#"{"list": "a", "version": 9}"#).await;
    assert_eq!(last_nudge(&c, "a").await.as_deref(), Some("m1"));
    assert_eq!(last_nudge(&c, "all").await.as_deref(), Some("m1"));
    assert_eq!(last_nudge(&c, "b").await, None);
    for p in ["a", "all"] {
        serve(&c, p).await;
    }

    // An SNS envelope is matched by its Message; `b` needs both of its conditions.
    let sns = |list: &str, version: u32| {
        json!({"Type": "Notification", "MessageId": "x", "TopicArn": "arn:aws:sns:us-east-1:123456789012:t",
               "Message": json!({"list": list, "version": version}).to_string()})
        .to_string()
    };
    deliver(&c, &q, "m2", &sns("b", 2)).await;
    assert_eq!(last_nudge(&c, "b").await, None, "version 2 fails `>= 3`");
    assert_eq!(last_nudge(&c, "all").await.as_deref(), Some("m2"));
    serve(&c, "all").await;
    deliver(&c, &q, "m3", &sns("b", 3)).await;
    assert_eq!(last_nudge(&c, "b").await.as_deref(), Some("m3"));
    assert_eq!(last_nudge(&c, "a").await.as_deref(), Some("m1"));
    for p in ["b", "all"] {
        serve(&c, p).await;
    }

    // A body that isn't JSON nudges only the subscriber without `match`.
    deliver(&c, &q, "m4", "plain text").await;
    assert_eq!(last_nudge(&c, "all").await.as_deref(), Some("m4"));
    assert_eq!(last_nudge(&c, "a").await.as_deref(), Some("m1"));
    assert_eq!(last_nudge(&c, "b").await.as_deref(), Some("m3"));
    serve(&c, "all").await;

    // The same id again: deleted, neither counted nor nudging.
    let received = messages(&c).await;
    q.lock().unwrap().push_body("m1", r#"{"list": "a"}"#);
    wait_until("the repeated id deleted", || async {
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .filter(|d| d.starts_with("rh-m1-"))
            .count()
            == 2
    })
    .await;
    assert_eq!(messages(&c).await, received);
    assert!(!pending(&c, "a").await && !pending(&c, "all").await);

    // Without the subscriber that takes everything, a message nobody matches is unmatched.
    let mut all = subscriber("all", "q", json!([]), "1m", "1h");
    all["enabled"] = json!(false);
    save_config(&c, Method::PUT, "/feed-providers/all", &all).await;
    reloaded(&c).await;
    deliver(&c, &q, "m5", r#"{"list": "c"}"#).await;
    deliver(&c, &q, "m6", "{not json").await;
    for p in ["a", "b"] {
        assert!(!pending(&c, p).await, "{p} was nudged");
    }

    let st = queue_status(&c).await;
    assert_eq!(st["subscribers"], json!(["a", "all", "b"]), "{st}");
    assert_eq!(st["polled"], true, "{st}");
    assert_eq!(
        (
            &st["received"],
            &st["matched"],
            &st["unmatched"],
            &st["unreadable"]
        ),
        (&json!(6), &json!(4), &json!(2), &json!(2)),
        "{st}"
    );
    assert_eq!(st["last_unreadable"], "the body isn't JSON", "{st}");
    let ps: Value = client()
        .get(common::feeds::url(&c, "/feed-providers/b/status"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ps["sqs"]["queue"], "q", "{ps}");
    assert_eq!(ps["sqs"]["last_nudge_message"], "m3", "{ps}");
    assert!(ps["sqs"]["last_nudge_at"].is_string(), "{ps}");
    assert_eq!(ps["sqs"]["queue_status"]["received"], 6, "{ps}");
    assert!(q.lock().unwrap().bad_auth.is_empty());
}

/// One poll for the queue whatever its subscribers: while a receive is held, no other receive
/// of the queue starts. The poll goes on while one subscriber is free, pauses while every
/// subscriber has a nudge pending, and resumes when one is served.
#[tokio::test(flavor = "multi_thread")]
async fn one_poll_paused_only_while_every_subscriber_is_busy() {
    let (srv, q, _) = servers().await;
    let c = three_subscribers(&srv, &q).await;
    let release = CancellationToken::new();
    let held = {
        let mut g = q.lock().unwrap();
        g.hold_receives = Some(release.clone());
        *g.receives.borrow()
    };
    wait_receives(&q, held + 1).await;
    let during = *q.lock().unwrap().receives.borrow();
    assert!(
        !common::wait::poll_within(Duration::from_secs(2), || async {
            *q.lock().unwrap().receives.borrow() > during
        })
        .await,
        "a second receive while one is held"
    );
    q.lock().unwrap().hold_receives = None;
    release.cancel();

    // `a` and `all` pending, `b` free: the poll goes on.
    deliver(&c, &q, "m1", r#"{"list": "a"}"#).await;
    deliver(&c, &q, "m2", r#"{"list": "b", "version": 3}"#).await;
    // Every subscriber has a nudge pending: the poll receives nothing.
    q.lock().unwrap().push_body("m3", r#"{"list": "a"}"#);
    assert!(
        !polls_on(&q, 0, Duration::from_secs(2)).await,
        "polled while every subscriber was busy"
    );
    serve(&c, "b").await;
    wait_until("m3 received once b is free", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m3-"))
    })
    .await;
    assert!(pending(&c, "a").await);
}

/// Disabling the last enabled subscriber stops the poll; enabling one starts it again; a queue
/// without subscribers is never polled and can be deleted, one with them can't.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_runs_only_while_an_enabled_subscriber_remains() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    save_config(&c, Method::POST, "/sqs-queues", &queue("idle", OTHER)).await;
    reloaded(&c).await;
    assert!(polls_on(&q, 1, Duration::from_secs(60)).await);
    assert_eq!(*q.lock().unwrap().other_receives.borrow(), 0);

    let r = ui(&c, Method::DELETE, "/sqs-queues/q").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT, "a subscribed queue is deleted");
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    reloaded(&c).await;
    assert!(
        !polls_on(&q, 0, Duration::from_secs(1)).await,
        "polled without a subscriber"
    );
    let st = queue_status(&c).await;
    assert_eq!(
        (&st["polled"], &st["subscribers"]),
        (&json!(false), &json!(["q"])),
        "{st}"
    );
    // No task, no receive: the message waits for a subscriber.
    q.lock().unwrap().push("m1");

    edit_provider(&c, |p| p["enabled"] = json!(true)).await;
    reloaded(&c).await;
    wait_until("m1 received", || async { nudged(&c).await }).await;

    save_config(&c, Method::DELETE, "/sqs-queues/idle", &json!({})).await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"})
    })
    .await;
    reloaded(&c).await;
    assert!(
        !polls_on(&q, 0, Duration::from_secs(1)).await,
        "polled without a subscriber"
    );
    save_config(&c, Method::DELETE, "/sqs-queues/q", &json!({})).await;
}

/// A subscription names a queue that exists, and its conditions parse.
#[tokio::test(flavor = "multi_thread")]
async fn a_subscription_names_an_existing_queue_and_valid_conditions() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    for (queue, matches, code) in [
        ("nope", json!([]), "unknown_queue"),
        ("q", json!([{"path": "list"}]), "bad_match"),
        ("q", json!([{"path": "$.list", "is": "~ a"}]), "bad_match"),
        ("q", json!([{"path": "$[?$.a]"}]), "bad_match"),
    ] {
        let r = ui(&c, Method::POST, "/feed-providers")
            .json(&subscriber("x", queue, matches, "1m", "1h"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(r.text().await.unwrap().contains(code), "{code}");
    }
    save_config(
        &c,
        Method::POST,
        "/feed-providers",
        &subscriber(
            "x",
            "q",
            json!([{"path": "$.lists[?@.full == true]"}]),
            "1m",
            "1h",
        ),
    )
    .await;
}

/// `GET /sqs-queue-status` paginates all configured queues in key order and matches single-queue
/// status (`GET /sqs-queues/{id}/status`), including polled vs idle state and subscribers.
#[tokio::test(flavor = "multi_thread")]
async fn all_queue_status_paginates_and_matches_single_queue_status() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    save_config(&c, Method::POST, "/sqs-queues", &queue("idle", OTHER)).await;
    reloaded(&c).await;

    let page1: Value = client()
        .get(common::feeds::url(&c, "/sqs-queue-status?limit=1"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items1 = page1["items"].as_array().unwrap();
    assert_eq!(items1.len(), 1, "{page1}");
    assert_eq!(items1[0]["queue"], "idle");
    assert_eq!(items1[0]["polled"], false);
    assert_eq!(items1[0]["subscribers"], json!([]));
    let cursor = page1["next_cursor"].as_str().expect("next_cursor");

    let page2: Value = client()
        .get(common::feeds::url(
            &c,
            &format!("/sqs-queue-status?limit=1&cursor={cursor}"),
        ))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items2 = page2["items"].as_array().unwrap();
    assert_eq!(items2.len(), 1, "{page2}");
    assert_eq!(items2[0]["queue"], "q");
    assert_eq!(items2[0]["polled"], true);
    assert_eq!(items2[0]["subscribers"], json!(["q"]));
    assert!(page2["next_cursor"].is_null(), "{page2}");
}

/// A message that arrives while a check adds a feed is owed to the provider's other feeds too: the
/// new feed's own first check, which leaves them out as just checked, doesn't serve it.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_during_a_check_that_adds_a_feed_still_reaches_the_other_feeds() {
    use common::github;
    let q = Arc::new(Mutex::new(Queue::default()));
    let repo = Arc::new(Mutex::new(github::Repo::default()));
    repo.lock().unwrap().set(1, &[("lists/a.txt", "a.example\n")]);
    let (q2, r2) = (q.clone(), repo.clone());
    let hosts: Vec<&str> = [SQS, LISTS].iter().chain(github::HOSTS).copied().collect();
    let srv = TestServer::start(&hosts, move |s: &Seen| match s.host.as_str() {
        SQS => handle(&mut q2.lock().unwrap(), s, QUEUE),
        LISTS => Reply::ok("other.example\n"),
        _ => github::handle(&r2.lock().unwrap(), s),
    })
    .await;
    let time = picket_core::clock::ManualTime::new();
    let c = core_with(&srv, json!({}), Some(time.clone())).await;
    secrets(&c).await;
    create_queue(&c).await;
    // Another subscriber of the queue, so the poll goes on while `gh` is checked.
    let other = json!([{"path": "$.list", "is": "== \"other\""}]);
    save_config(
        &c,
        Method::POST,
        "/feed-providers",
        &subscriber("other", "q", other, "1m", "7d"),
    )
    .await;
    save_config(
        &c,
        Method::POST,
        "/feed-providers",
        &json!({"id": "gh", "name": "GH", "module": "github", "config": {"owner": "o", "repo": "r"},
                "files": [{"match": "lists/*.txt", "feed": {"format": "plain"}}],
                "trigger": {"kind": "sqs", "queue": "q", "match": [{"path": "$.list", "is": "== \"gh\""}],
                            "backstop": "7d", "min_interval": "2m"}}),
    )
    .await;
    let runs = |feed: &'static str| {
        let c = &c;
        async move {
            q_i64(
                c,
                &format!("SELECT count(*) FROM feed_runs WHERE feed_id = '{feed}'"),
            )
            .await
        }
    };
    let idle = || {
        !c.state.feeds.is_checking("gh")
            && c.state
                .feeds
                .provider_feeds("gh")
                .iter()
                .all(|f| !c.state.feeds.is_busy(&f.id))
    };
    wait_until("the first feed's run", || async {
        runs("gh-lists-a").await == 1 && idle()
    })
    .await;
    reloaded(&c).await;

    // `new.txt` appears and its message starts a check, held at its first request.
    time.advance(Duration::from_secs(180));
    let release = CancellationToken::new();
    {
        let mut r = repo.lock().unwrap();
        r.set(
            2,
            &[("lists/a.txt", "a.example\n"), ("lists/new.txt", "new.example\n")],
        );
        r.refs_release = Some(release.clone());
    }
    let refs = || srv.seen().iter().filter(|s| s.host == "github.com").count();
    let before = refs();
    q.lock().unwrap().push_body("m1", r#"{"list": "gh"}"#);
    wait_until("the check of m1", || async { refs() > before }).await;
    // Meanwhile `a.txt` changes, with a message of its own.
    {
        let mut r = repo.lock().unwrap();
        r.set(
            3,
            &[
                ("lists/a.txt", "a.example\nb.example\n"),
                ("lists/new.txt", "new.example\n"),
            ],
        );
        r.refs_release = None;
    }
    deliver(&c, &q, "m2", r#"{"list": "gh"}"#).await;
    assert!(c.state.feeds.is_checking("gh") && pending(&c, "gh").await);
    release.cancel();
    wait_until("the new feed's run", || async {
        runs("gh-lists-new").await == 1 && idle()
    })
    .await;
    assert_eq!(
        runs("gh-lists-a").await,
        1,
        "just checked: it waits for `min_interval`"
    );
    assert!(pending(&c, "gh").await, "the nudge waits with it");

    // Past `min_interval`, m2 is served for `a.txt` too.
    time.advance(Duration::from_secs(180));
    let served = common::wait::poll_within(Duration::from_secs(60), || async {
        runs("gh-lists-a").await == 2
    })
    .await;
    let due = c.state.feeds.next_due("gh").unwrap() - time.now();
    assert!(
        served,
        "a.txt's change isn't fetched; pending: {}, next check in {due:#}",
        pending(&c, "gh").await
    );
    // That check serves the nudge: nothing is due before the backstop.
    wait_until("the end of that check", || async { idle() }).await;
    assert!(!pending(&c, "gh").await);
    let due = c.state.feeds.next_due("gh").unwrap() - time.now();
    assert!(due.as_hours() > 24, "{due:#}");
}
