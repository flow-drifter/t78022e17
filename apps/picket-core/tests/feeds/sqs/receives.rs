//! Receiving and deleting messages (feed-scheduling.md §7): signed requests, coalesced nudges
//! recorded before their batch is deleted, redelivered messages, bounded receives, failing receives
//! and deletes, the backstop, and a nudge during a check or for a busy feed.

use super::*;

/// Core's configured resolver group (#11, one DoH member) supplies the queue address for the SDK
/// operations. The group routes through a SOCKS5 proxy (#66) and the queue is direct: the
/// hostname resolves through the proxy, the only way to the member (its configured address
/// answers nothing), and nothing asks the member directly.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_uses_the_configured_doh_resolver_for_the_regional_hostname() {
    use base64::Engine;
    use hickory_proto::op::Message;
    use hickory_proto::rr::{RData, Record, RecordType, rdata::A};

    let (queue, q, _) = servers().await;
    let std::net::IpAddr::V4(queue_ip) = queue.addr.ip() else {
        panic!("expected IPv4 loopback")
    };
    let sqs_name = common::zones::name(SQS);
    let dns = TestServer::start(&["resolver.example"], move |request| {
        let query = Message::from_vec(&request.body).unwrap();
        let question = query.queries.first().unwrap();
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.add_query(question.clone());
        if question.name() == &sqs_name && question.query_type() == RecordType::A {
            reply.add_answer(Record::from_rdata(sqs_name.clone(), 30, RData::A(A(queue_ip))));
        }
        Reply::ok(reply.to_vec().unwrap()).header("content-type", "application/dns-message")
    })
    .await;
    let ca = base64::engine::general_purpose::STANDARD.encode(&dns.root_der);
    let trust_store = format!("-----BEGIN CERTIFICATE-----\n{ca}\n-----END CERTIFICATE-----\n");
    let relay = common::proxy::Proxy::forwarding(common::proxy::Kind::Socks5, dns.addr).await;

    let mut feed_http = picket_download::testkit::http_options(&queue);
    feed_http.resolve.retain(|(host, _)| host != SQS);
    feed_http.test_dns_port = queue.addr.port();
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    // #11: core's resolver is a shared upstream group; the DoH server is its only member,
    // reached through the group's proxy at an address nothing else answers on (#66).
    for (path, body) in [
        (
            "/trust-stores",
            json!({"id": "test-ca", "name": "Test CA", "pem": trust_store}),
        ),
        (
            "/proxies",
            json!({"id": "relay", "name": "Relay", "protocol": "socks5", "address": relay.addr.to_string()}),
        ),
        (
            "/upstreams",
            json!({"id": "test-doh", "name": "Test DoH", "protocol": "doh", "ip": "192.0.2.53",
                   "port": 443, "tls_host": "resolver.example", "path": "/dns-query",
                   "trust_store": "test-ca", "operator": "test"}),
        ),
        (
            "/upstream-groups",
            json!({"id": "core-dns", "name": "Core DNS", "upstreams": ["test-doh"], "proxy": "relay"}),
        ),
    ] {
        let r = ui(&c, Method::POST, path).json(&body).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    }
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"resolver": {"group": "core-dns"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    q.lock().unwrap().push("dns");
    secrets(&c).await;
    create_queue(&c).await;
    let (deleted, resume) = pause_once(&c, PausePoint::DeleteComplete);
    let response = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("1m", "1h"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "{}",
        response.text().await.unwrap()
    );
    deleted.await;

    let expected = common::zones::name(SQS);
    assert!(dns.seen().iter().any(|s| {
        s.path == "/dns-query"
            && Message::from_vec(&s.body)
                .unwrap()
                .queries
                .iter()
                .any(|q| q.name() == &expected && q.query_type() == RecordType::A)
    }));
    // Every tunnel went to the member's configured address; the queue itself is direct.
    let tunnels = relay.tunnels();
    assert!(!tunnels.is_empty());
    assert!(tunnels.iter().all(|t| t == "192.0.2.53:443"), "{tunnels:?}");
    let requests = queue.seen();
    for operation in ["AmazonSQS.ReceiveMessage", "AmazonSQS.DeleteMessageBatch"] {
        assert!(
            requests
                .iter()
                .any(|s| s.host == SQS && s.header("x-amz-target") == Some(operation))
        );
    }
    let q = q.lock().unwrap();
    assert_eq!(q.deleted, ["rh-dns-1"]);
    assert!(q.bad_auth.is_empty(), "{:?}", q.bad_auth);
    resume.send(()).unwrap();
}

/// Messages coalesce into one nudge and one check; the nudge is in core.db before the batch is
/// deleted; a redelivered id doesn't nudge again; a delete with a failed entry is retried; the
/// body is never stored; every request is signed.
#[tokio::test(flavor = "multi_thread")]
async fn messages_nudge_once_are_deleted_after_the_nudge_and_redeliveries_are_ignored() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    {
        let mut g = q.lock().unwrap();
        g.push("m1");
        g.push("m2");
        g.push("m3");
    }
    wait_until("the nudge", || async {
        nudged(&c).await || sqs_checks(&c).await >= 1
    })
    .await;
    // min_interval holds the check back; the test skips the wait.
    c.state.feeds.clear_last_check("q");
    wait_until("one sqs check", || async {
        sqs_checks(&c).await == 1 && !nudged(&c).await
    })
    .await;
    wait_until("the deletes", || async { q.lock().unwrap().deleted.len() == 3 }).await;
    assert!(
        q.lock().unwrap().nudged_at_delete.iter().all(|n| *n),
        "the nudge is recorded before the batch is deleted"
    );
    // A redelivered id: deleted, no new nudge.
    let receives = *q.lock().unwrap().receives.borrow();
    q.lock().unwrap().push("m2");
    wait_until("the redelivery's delete", || async {
        q.lock().unwrap().deleted.len() == 4
    })
    .await;
    wait_receives(&q, receives + 2).await;
    assert!(!nudged(&c).await);
    c.state.feeds.clear_last_check("q");
    assert_eq!(
        sqs_checks(&c).await,
        1,
        "a redelivered message id doesn't nudge again"
    );
    // A delete reply with a failed entry (HTTP 200): retried.
    {
        let mut g = q.lock().unwrap();
        g.push("m4");
        let rh = g.waiting.back().unwrap().1.clone();
        g.fail_delete.insert(rh);
        g.push("m5");
        g.push("m6");
        let rh = g.waiting.back().unwrap().1.clone();
        g.omit_delete.insert(rh);
    }
    wait_until("the retried delete", || async {
        let g = q.lock().unwrap();
        ["rh-m4-", "rh-m6-"]
            .iter()
            .all(|prefix| g.deleted.iter().any(|d| d.starts_with(prefix)))
    })
    .await;
    c.state.feeds.clear_last_check("q");
    wait_until("m4's check", || async { sqs_checks(&c).await == 2 }).await;
    // The body is never stored; the queue's state keeps counts and times. A body that isn't
    // JSON nudges a subscriber without `match`, and is counted unreadable.
    let st = trigger_state(&c).await;
    assert!(!st.to_string().contains("SECRET-MESSAGE-BODY"), "{st}");
    assert_eq!(st["received"], 6, "{st}");
    assert_eq!(
        (&st["matched"], &st["unmatched"], &st["unreadable"]),
        (&json!(6), &json!(0), &json!(6)),
        "{st}"
    );
    assert_eq!(st["last_unreadable"], "the body isn't JSON", "{st}");
    assert_eq!(
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .filter(|rh| rh.starts_with("rh-m5-"))
            .count(),
        1,
        "the successful sibling was never retried"
    );
    assert!(st["last_receive_at"].is_string() && st["last_message_at"].is_string());
    let ps = client()
        .get(common::feeds::url(&c, "/feed-providers/q/status"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(ps["trigger"], "sqs");
    assert!(ps["sqs"]["queue_status"]["last_receive_at"].is_string(), "{ps}");
    {
        let q = q.lock().unwrap();
        assert!(q.bad_auth.is_empty(), "{:?}", q.bad_auth);
    }
    let mut captured_delete = srv
        .seen()
        .into_iter()
        .find(|s| s.header("x-amz-target") == Some("AmazonSQS.DeleteMessageBatch"))
        .unwrap();
    captured_delete.body = bytes::Bytes::from_static(b"{}");
    assert!(verify_signature(&captured_delete, "AKIDTEST").is_err());
}

/// A whole batch fails. Its durable nudge survives shutdown during the retry, and the next
/// core acknowledges the redelivery with a fresh handle without counting a second message.
#[tokio::test(flavor = "multi_thread")]
async fn restart_during_a_failed_delete_recovers_the_nudge_and_deduplicates_redelivery() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({"alerts":{"delays":{"sqs_queue_down":"0s"}}})).await;
    let (complete, resume) = pause_once(&c, PausePoint::DeleteComplete);
    {
        let mut g = q.lock().unwrap();
        g.reject_deletes = true;
        g.redeliver = true;
        g.push("restart");
    }
    complete.await;
    assert!(nudged(&c).await);
    assert!(q.lock().unwrap().deleted.is_empty());
    let rotated = ui(&c, Method::PUT, "/secrets/aws_id")
        .json(&json!({"value":"ROTATED"}))
        .send()
        .await
        .unwrap();
    assert!(rotated.status().is_success());
    let release = CancellationToken::new();
    let (at, retry) = tokio::sync::oneshot::channel();
    {
        let mut g = q.lock().unwrap();
        g.expected_key_id = Some("ROTATED".into());
        g.hold_delete = Some((at, release.clone()));
    }
    resume.send(()).unwrap();
    wait_signal("the retried batch delete", retry).await;
    assert_eq!(alert_state(&c, "sqs_queue_down:q").await.as_deref(), Some("open"));
    let state = trigger_state(&c).await;
    assert!(state["last_error"].as_str().unwrap().contains("503"), "{state}");
    assert!(!state.to_string().contains("private queue detail"));
    assert!(
        q.lock().unwrap().bad_auth.is_empty(),
        "the delete retry used the rotated credential"
    );

    let (exited, _finish) = pause_once(&c, PausePoint::TaskExited);
    c.stop.cancel();
    exited.await; // cancellation drops the in-flight SDK operation with its reply still held
    release.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    {
        let mut g = q.lock().unwrap();
        g.db = Some(dir.path().join("core.db"));
        g.reject_deletes = false;
    }
    let restarted = common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&srv),
            release_dir: "/nonexistent/picket-core/edge".into(),
            ..Default::default()
        },
    )
    .await;
    restarted.state.feeds.clear_last_check("q");
    wait_until("redelivery deleted", || async {
        !q.lock().unwrap().deleted.is_empty()
    })
    .await;
    assert_eq!(q.lock().unwrap().deleted, ["rh-restart-2"]);
    assert_eq!(messages(&restarted).await, 1);
    assert_eq!(sqs_checks(&restarted).await, 1);
    assert!(!nudged(&restarted).await);
}

/// SQS may return ten 1 MiB tab bodies, with each tab encoded in six bytes of JSON.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_batch_of_large_escaped_bodies_is_nudged_before_delete() {
    use std::fmt::Write;

    let (srv, q, _) = servers().await;
    let (c, poll) = start_manual(&srv, &q, json!({}), picket_core::clock::ManualTime::new(), true).await;
    let encoded_body = r"\u0009".repeat(1 << 20);
    let mut reply = String::with_capacity((60 << 20) + 1024);
    reply.push_str(r#"{"Messages":["#);
    for i in 0..10 {
        if i > 0 {
            reply.push(',');
        }
        write!(
            reply,
            r#"{{"MessageId":"m{i}","ReceiptHandle":"rh-m{i}-1","Body":"{encoded_body}"}}"#
        )
        .unwrap();
    }
    reply.push_str("]}");
    assert!(reply.len() > (60 << 20));
    q.lock().unwrap().receive_reply =
        Some(Reply::ok(reply).header("content-type", "application/x-amz-json-1.0"));
    let (deleted, resume) = pause_once(&c, PausePoint::DeleteComplete);
    poll.send(()).unwrap();
    deleted.await;
    assert_eq!(messages(&c).await, 10);
    {
        let q = q.lock().unwrap();
        let mut deleted = q.deleted.clone();
        deleted.sort();
        let expected: Vec<_> = (0..10).map(|i| format!("rh-m{i}-1")).collect();
        assert_eq!(deleted, expected);
        assert_eq!(q.nudged_at_delete, [true]);
        assert!(q.bad_auth.is_empty(), "{:?}", q.bad_auth);
    }
    resume.send(()).unwrap();
}

/// The transport caps even a well-formed response before decoding. Malformed messages and
/// non-JSON replies invalidate the batch without leaking body text or acknowledging siblings.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_or_incomplete_receives_cannot_acknowledge_messages() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let (c, mut poll_go) = start_manual(&srv, &q, json!({}), time.clone(), true).await;

    let mut overfull: Vec<_> = (0..10)
        .map(|i| json!({"MessageId": format!("m{i}"), "ReceiptHandle": format!("r{i}")}))
        .collect();
    overfull.push(json!({"MessageId": "missing-receipt"}));
    // Valid JSON with enough trailing whitespace to exceed the success response limit by one byte.
    let mut oversized = br#"{"Messages":[]}"#.to_vec();
    oversized.resize((61 << 20) + 1, b' ');
    let cases: Vec<(Reply, &str, Option<&str>)> = vec![
        (
            Reply::ok(json!({"Messages": overfull}).to_string())
                .header("content-type", "application/x-amz-json-1.0"),
            "more than 10 messages",
            None,
        ),
        (
            Reply::ok(oversized).header("content-type", "application/x-amz-json-1.0"),
            "63963136",
            None,
        ),
        (
            Reply {
                status: 503,
                headers: vec![],
                body: ReplyBody::Bytes(bytes::Bytes::from(vec![b' '; (1 << 20) + 1])),
            },
            "1048576",
            None,
        ),
        (
            Reply::ok(
                json!({"Messages":[{"MessageId":"valid","ReceiptHandle":"r"},{"MessageId":"missing-receipt"}]})
                    .to_string(),
            )
            .header("content-type", "application/x-amz-json-1.0"),
            "missing",
            None,
        ),
        (
            Reply::ok(
                json!({"Messages":[{"MessageId":"valid","ReceiptHandle":"r"},{"MessageId":"","ReceiptHandle":"r2"}]})
                    .to_string(),
            )
            .header("content-type", "application/x-amz-json-1.0"),
            "invalid",
            None,
        ),
        (
            Reply::ok(
                json!({"Messages":[{"MessageId":"valid","ReceiptHandle":"r"},{"MessageId":"m2","ReceiptHandle":"x".repeat(8193)}]})
                    .to_string(),
            )
            .header("content-type", "application/x-amz-json-1.0"),
            "invalid",
            None,
        ),
        (
            Reply::ok("<html>SECRET-200-BODY</html>").header("content-type", "text/html"),
            "unreadable SQS response (HTTP 200)",
            Some("SECRET-200-BODY"),
        ),
        (
            {
                let mut r = Reply::ok("<html>SECRET-503-BODY</html>").header("content-type", "text/html");
                r.status = 503;
                r
            },
            "SQS answered HTTP 503",
            Some("SECRET-503-BODY"),
        ),
    ];

    for (reply, expected, secret) in cases {
        let (backed_off, resume_backoff) = pause_once(&c, PausePoint::ReceiveBackoff);
        q.lock().unwrap().receive_reply = Some(reply);
        poll_go.send(()).unwrap();
        backed_off.await;
        let state = trigger_state(&c).await;
        let last_error = state["last_error"].as_str().unwrap_or_default();
        assert!(
            last_error.contains(expected),
            "expected {expected:?} in {last_error:?}"
        );
        if let Some(secret) = secret {
            assert!(!state.to_string().contains(secret), "{state}");
        }
        let (next_poll, next_go) = pause_once(&c, PausePoint::PollDecision);
        time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
        resume_backoff.send(()).unwrap();
        next_poll.await;
        poll_go = next_go;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = poll_go.send(());
    assert_eq!(messages(&c).await, 0);
    assert!(q.lock().unwrap().deleted.is_empty());
}

/// A signed receive and its request body stay at the configured queue host across cross-origin
/// and same-origin redirects alike.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_cannot_forward_a_signed_request() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let (c, mut poll_go) = start_manual(&srv, &q, json!({}), time.clone(), true).await;

    for target in [
        "https://lists.example/redirected",
        "https://sqs.us-east-1.amazonaws.com/redirected",
    ] {
        let (backed_off, resume_backoff) = pause_once(&c, PausePoint::ReceiveBackoff);
        q.lock().unwrap().receive_redirect = Some(target.into());
        poll_go.send(()).unwrap();
        backed_off.await;
        assert_eq!(
            trigger_state(&c).await["last_error"].as_str(),
            Some("redirects are not allowed")
        );
        let (next_poll, next_go) = pause_once(&c, PausePoint::PollDecision);
        time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
        resume_backoff.send(()).unwrap();
        next_poll.await;
        poll_go = next_go;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = poll_go.send(());
    assert!(srv.seen().iter().all(|s| s.path != "/redirected"));
}

/// Missing AWS secrets surface Picket's own error through the SDK credentials provider without
/// sending a request, follow `state.clock.now()` for the alert threshold, and recover once set.
#[tokio::test(flavor = "multi_thread")]
async fn missing_aws_secrets_surface_picket_error_and_follow_clock_threshold() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let (c, start_polling) = start_manual(
        &srv,
        &q,
        json!({"alerts": {"delays": {"sqs_queue_down": "1h"}}}),
        time.clone(),
        false,
    )
    .await;
    let key = "sqs_queue_down:q";

    let (first_backoff, resume_first) = pause_once(&c, PausePoint::ReceiveBackoff);
    start_polling.send(()).unwrap();
    first_backoff.await;
    assert_eq!(
        trigger_state(&c).await["last_error"].as_str(),
        Some("the AWS keys' secrets have no value yet")
    );
    assert_eq!(*q.lock().unwrap().receives.borrow(), 0);
    assert_ne!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "the 1 h threshold has not elapsed yet"
    );

    let (second_backoff, resume_second) = pause_once(&c, PausePoint::ReceiveBackoff);
    time.advance(Duration::from_secs(3600));
    resume_first.send(()).unwrap();
    second_backoff.await;
    assert_eq!(*q.lock().unwrap().receives.borrow(), 0);
    assert_eq!(alert_state(&c, key).await.as_deref(), Some("open"));

    secrets(&c).await;
    time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
    resume_second.send(()).unwrap();
    wait_until("trigger_down resolved after secrets added", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    let checks = sqs_checks(&c).await;
    let (deleted, resume_poll) = pause_once(&c, PausePoint::DeleteComplete);
    q.lock().unwrap().push("m-recovered");
    deleted.await;
    assert!(
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .any(|d| d.starts_with("rh-m-recovered-"))
    );
    c.state.feeds.clear_last_check("q");
    wait_until("the recovered message's check to finish", || async {
        sqs_checks(&c).await > checks && !c.state.feeds.is_checking("q")
    })
    .await;
    assert!(
        !nudged(&c).await,
        "the completed check consumed the recovered message's nudge"
    );
    let receives = *q.lock().unwrap().receives.borrow();
    resume_poll.send(()).unwrap();
    wait_receives(&q, receives + 1).await;
}

/// A check clears only the nudges recorded before it started: one recorded during a check makes
/// the provider due again when it ends; the task doesn't poll while a check runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_during_a_check_makes_the_provider_due_again() {
    let (srv, q, slow) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let release = CancellationToken::new();
    *slow.lock().unwrap() = Some(release.clone());
    let before = sqs_checks(&c).await;
    let started = || async {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT check_started_at FROM feed_provider_state WHERE provider_id = 'q'",
                    [],
                    |r| r.get::<_, Option<String>>(0),
                )?)
            })
            .await
            .unwrap()
    };
    let started_before = started().await;
    // Start the check between polls, with every earlier receive already counted.
    let (between_polls, poll) = pause_once(&c, PausePoint::PollDecision);
    between_polls.await;
    check_provider(&c, "q").await;
    // The check has recorded its start (a nudge after it is one "during" the check).
    wait_until("the check to run", || async {
        c.state.feeds.is_checking("q") && started().await != started_before
    })
    .await;
    let receives = *q.lock().unwrap().receives.borrow();
    let (next_decision, resume) = pause_once(&c, PausePoint::PollDecision);
    poll.send(()).unwrap();
    next_decision.await;
    assert_eq!(
        *q.lock().unwrap().receives.borrow(),
        receives,
        "no polling while a check runs"
    );
    // Record a nudge during the check, as when a previously started long poll returns.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_provider_state SET nudged_at = ?1 WHERE provider_id = 'q'",
                [picket_core::util::now_ts()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    slow.lock().unwrap().take();
    release.cancel();
    wait_until("the check to end", || async { !c.state.feeds.is_checking("q") }).await;
    assert!(nudged(&c).await, "a nudge during the check survives it");
    resume.send(()).unwrap();
    c.state.feeds.clear_last_check("q");
    wait_until("the nudge's check", || async {
        sqs_checks(&c).await > before && !nudged(&c).await
    })
    .await;
}

/// The backstop: with no message, the provider is due `backstop` after its previous check.
#[tokio::test(flavor = "multi_thread")]
async fn the_backstop_schedules_a_quiet_queue() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let last: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_check_at FROM feed_provider_state WHERE provider_id = 'q'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let last = picket_core::util::parse_ts(&last).unwrap();
    let due = c.state.feeds.next_due("q").unwrap();
    let gap = (due - last).as_secs();
    assert!((3500..=3700).contains(&gap), "the backstop (1 h): {gap} s");
}

/// Receives failing for the threshold raise `sqs_queue_down` (which says which), shown on the
/// subscriber's status; both succeeding again resolve it. A second queue object can't read the
/// same queue URL.
#[tokio::test(flavor = "multi_thread")]
async fn failing_receives_raise_queue_down_and_a_second_object_for_the_url_is_refused() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().receive_fails = true;
    let c = start(&srv, &q, json!({"alerts": {"delays": {"sqs_queue_down": "0s"}}})).await;
    wait_until("trigger_down", || async {
        alert_state(&c, "sqs_queue_down:q").await.as_deref() == Some("open")
    })
    .await;
    let a = c
        .state
        .alerts
        .get_by_key("sqs_queue_down:q")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.details["failing"], json!(["receive"]), "{}", a.details);
    assert!(a.details["last_error"].as_str().unwrap().contains("AccessDenied"));
    assert!(
        !a.details.to_string().contains("123456789012"),
        "nothing the reply said beyond its type"
    );
    assert_eq!(a.feed_provider, None, "one alert for the queue, not per provider");
    let ps = client()
        .get(common::feeds::url(&c, "/feed-providers/q/status"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(ps["sqs"]["queue_status"]["alert"], true, "{ps}");
    assert!(
        ps["sqs"]["queue_status"]["receive_failing_since"].is_string(),
        "{ps}"
    );
    // Backstop checks go on: the provider keeps its schedule.
    assert!(c.state.feeds.next_due("q").is_some());
    q.lock().unwrap().receive_fails = false;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, "sqs_queue_down:q").await.as_deref() == Some("resolved")
    })
    .await;
    let r = ui(&c, Method::POST, "/sqs-queues")
        .json(&queue("q2", QUEUE))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.text().await.unwrap().contains("queue_url_taken"));
}

/// feed-scheduling.md §7: the nudge is recorded before the batch is deleted. A nudge that can't
/// be recorded deletes nothing; the message comes back and is deleted once its nudge is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_that_cant_be_recorded_deletes_nothing() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let c = start(&srv, &q, json!({})).await;
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_nudge BEFORE UPDATE OF nudged_at ON feed_provider_state
                 WHEN NEW.nudged_at IS NOT NULL BEGIN SELECT RAISE(FAIL, 'simulated storage failure'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let receives = *q.lock().unwrap().receives.borrow();
    q.lock().unwrap().push("m1");
    wait_receives(&q, receives + 3).await;
    assert!(
        q.lock().unwrap().deleted.is_empty(),
        "no delete without a durable nudge"
    );
    assert!(!nudged(&c).await);
    c.state
        .db
        .write(|db| {
            db.execute_batch("DROP TRIGGER fail_nudge")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    wait_until("the delete", || async { !q.lock().unwrap().deleted.is_empty() }).await;
    assert!(q.lock().unwrap().nudged_at_delete.iter().all(|n| *n));
    serve_nudge(&c).await;
    assert_eq!(sqs_checks(&c).await, 1);
}

/// feed-scheduling.md §7 Errors: a delete entry that can't succeed with its receipt handle (an
/// invalid one, as a FIFO queue's become after the visibility timeout) is a failing delete that
/// isn't retried with that handle: its message comes back and the delete goes through with the
/// fresh one, which ends the streak. One the server keeps failing is retried on its own backoff
/// while receives go on (its message coming back meanwhile takes the fresh handle and waits for
/// that backoff), raises `sqs_queue_down` ("delete") after its threshold, and
/// resolves once it goes through.
#[tokio::test(flavor = "multi_thread")]
async fn failing_deletes_never_stop_receives() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let c = start(&srv, &q, json!({"alerts": {"delays": {"sqs_queue_down": "0s"}}})).await;
    let key = "sqs_queue_down:q";
    {
        let mut g = q.lock().unwrap();
        g.push("m1");
        let rh = g.waiting.back().unwrap().1.clone();
        g.stale_once.insert(rh);
    }
    wait_until("m1's failed delete", || async {
        q.lock().unwrap().delete_failures >= 1
    })
    .await;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    serve_nudge(&c).await;
    wait_until("m1 deleted with its fresh receipt handle", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m1-"))
    })
    .await;
    assert_eq!(
        q.lock().unwrap().delete_failures,
        1,
        "an entry that can't succeed isn't retried with its handle"
    );
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    q.lock().unwrap().push("m2");
    wait_until("m2's nudge", || async { messages(&c).await >= 2 }).await;
    serve_nudge(&c).await;
    // The server fails m3's delete every time.
    q.lock()
        .unwrap()
        .fail_always
        .insert("m3".into(), ("InternalError".into(), false));
    q.lock().unwrap().push("m3");
    wait_until("m3's retries", || async {
        q.lock().unwrap().delete_failures >= 3
    })
    .await;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["failing"], json!(["delete"]), "{}", a.details);
    serve_nudge(&c).await;
    q.lock().unwrap().push("m4");
    wait_until("m4's nudge while m3's delete is retried", || async {
        messages(&c).await >= 4
    })
    .await;
    wait_until("m4 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m4-"))
    })
    .await;
    assert_eq!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "m3's delete still fails"
    );
    q.lock().unwrap().fail_always.clear();
    wait_until("m3 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m3-"))
    })
    .await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
}

/// feed-scheduling.md §7, README §2 Alerts: pending deletes live in memory, so a task's start
/// ends a delete streak a stop left behind (an idle queue raises no `sqs_queue_down`
/// for it); a trigger changed away from `sqs` resolves an open one.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_start_ends_a_delete_streak_and_leaving_sqs_resolves_trigger_down() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({"alerts": {"delays": {"sqs_queue_down": "0s"}}})).await;
    let key = "sqs_queue_down:q";
    let old = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(2)));
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE sqs_queue_state SET delete_failing_since = ?1 WHERE queue_id = 'q'",
                [old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // The task starts again, as after a restart (an edit of the queue restarts it).
    edit_queue(&c, |q| q["name"] = json!("Renamed")).await;
    let receives = *q.lock().unwrap().receives.borrow();
    wait_receives(&q, receives + 2).await;
    assert_ne!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "no delete is pending, so nothing is failing"
    );
    // Receives failing: open; the only subscriber changed to `dynamic`: resolved.
    q.lock().unwrap().receive_fails = true;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    edit_provider(&c, |p| {
        p["trigger"] = json!({"kind": "dynamic", "min_interval": "1m"})
    })
    .await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    reloaded(&c).await;
    assert!(!c.state.feeds.sqs_running("q").await);
    assert_eq!(
        alert_state(&c, key).await.as_deref(),
        Some("resolved"),
        "the stopped task writes nothing more"
    );
}

/// feeds.md §3 step 1: a busy feed (its run waiting) is left out of a check "until its run is
/// stored": a nudge the check couldn't serve for it stays recorded (durable), and once the run
/// is stored the provider is due again and a check covers the feed.
#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_waits_for_a_busy_feed() {
    use picket_core::scheduler::Priority;
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({})).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    // the feed's re-ingest waits behind it: the feed is busy.
    let r = client()
        .get(common::feeds::url(&c, "/feeds/q"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut f: Value = r.json().await.unwrap();
    f["modes"]["dns"] = json!({"mode": "aggregate"});
    let r = ui(&c, Method::PUT, "/feeds/q").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the feed busy", || async { c.state.feeds.is_busy("q") }).await;
    let feed_checks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_checks fc JOIN feed_provider_checks pc ON pc.id = fc.provider_check_id
             WHERE fc.feed_id = 'q' AND pc.cause = 'sqs'",
        )
        .await
    };
    q.lock().unwrap().push("m1");
    wait_until("the nudge", || async { nudged(&c).await }).await;
    c.state.feeds.clear_last_check("q");
    wait_until("the nudge's check", || async {
        sqs_checks(&c).await == 1 && !c.state.feeds.is_checking("q")
    })
    .await;
    assert_eq!(feed_checks().await, 0, "the feed was left out");
    assert!(nudged(&c).await, "the nudge stays for the feed left out");
    assert_eq!(c.state.feeds.owed("q"), Some("sqs"));
    gate.notify_one();
    wait_until("the feed's run stored", || async { !c.state.feeds.is_busy("q") }).await;
    c.state.feeds.clear_last_check("q");
    wait_until("the check that covers the feed", || async {
        feed_checks().await == 1 && !nudged(&c).await && !c.state.feeds.is_checking("q")
    })
    .await;
    assert_eq!(c.state.feeds.owed("q"), None);
}

/// Q1 (feed-scheduling.md §7 Errors, core.md §9): a failed delete entry SQS says can't succeed
/// with its receipt handle (`SenderFault`) is a failing delete: it starts the delete streak
/// (`sqs_queue_down` "delete" after its threshold), which only a delete that goes
/// through ends; the message comes back and is deleted with its fresh receipt handle.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_entry_that_cant_succeed_keeps_the_streak_until_a_delete_succeeds() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let c = start(&srv, &q, json!({"alerts": {"delays": {"sqs_queue_down": "0s"}}})).await;
    let key = "sqs_queue_down:q";
    q.lock()
        .unwrap()
        .fail_always
        .insert("m1".into(), ("AccessDenied".into(), true));
    q.lock().unwrap().push("m1");
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    let a = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["failing"], json!(["delete"]), "{}", a.details);
    // Served, the queue hands m1 back: still failing, still open.
    serve_nudge(&c).await;
    let fails = q.lock().unwrap().delete_failures;
    wait_until("m1's delete retried", || async {
        q.lock().unwrap().delete_failures > fails
    })
    .await;
    assert_eq!(alert_state(&c, key).await.as_deref(), Some("open"));
    assert!(trigger_state(&c).await["delete_failing_since"].is_string());
    // The delete goes through with m1's fresh receipt handle: resolved.
    q.lock().unwrap().fail_always.clear();
    wait_until("m1 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m1-"))
    })
    .await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    assert!(trigger_state(&c).await["delete_failing_since"].is_null());
}

/// Q4 (feed-scheduling.md §7 Errors and Pacing): a message whose delete is pending comes back
/// (here at once, a visibility timeout of zero): it takes its fresh receipt handle and waits for
/// the pending backoff (1, 2, 4 … s), and receives that bring only such messages wait for it too
/// (at most a long poll's time), instead of a delete, a receive and a core.db write per loop.
#[tokio::test(flavor = "multi_thread")]
async fn a_redelivered_message_whose_delete_is_pending_waits_for_its_backoff() {
    let (srv, q, _) = servers().await;
    q.lock().unwrap().redeliver = true;
    let time = picket_core::clock::ManualTime::new();
    let (c, start_polling) = start_manual(&srv, &q, json!({}), time.clone(), true).await;
    let (first_delete, resume) = pause_once(&c, PausePoint::DeleteComplete);
    {
        let mut g = q.lock().unwrap();
        g.fail_always.insert("m1".into(), ("InternalError".into(), false));
        g.push("m1");
    }
    start_polling.send(()).unwrap();
    first_delete.await;
    serve_nudge(&c).await;
    let initial_receives = *q.lock().unwrap().receives.borrow();
    let one = Duration::from_secs(1);
    let (mut reached, mut go) = pause_once(&c, PausePoint::RedeliveryWait(one));
    resume.send(()).unwrap();
    for failures in 1..=3 {
        reached.await;
        {
            let g = q.lock().unwrap();
            assert_eq!(g.delete_failures, failures);
            assert_eq!(*g.receives.borrow() - initial_receives, failures);
        }
        let delay = one * (1 << (failures - 1));
        if failures == 3 {
            q.lock().unwrap().fail_always.clear();
            time.advance(delay);
            go.send(()).unwrap();
            break;
        }
        let next = pause_once(&c, PausePoint::RedeliveryWait(delay * 2));
        time.advance(delay);
        go.send(()).unwrap();
        (reached, go) = next;
    }
    wait_until("m1 deleted", || async {
        q.lock().unwrap().deleted.iter().any(|d| d.starts_with("rh-m1-"))
    })
    .await;
}

/// Q5 (feed-scheduling.md §7, README §2 Alerts): disabling an `sqs` provider ends its trigger
/// state like a trigger change (the receive streak goes, so enabling it again doesn't alert at
/// the first failed receive), and a stopped task's delete still in flight writes nothing (its
/// result can't reopen `sqs_queue_down`).
#[tokio::test(flavor = "multi_thread")]
async fn disabling_ends_the_trigger_state_and_a_stopped_task_writes_nothing() {
    let (srv, q, _) = servers().await;
    let c = start(&srv, &q, json!({"alerts": {"delays": {"sqs_queue_down": "0s"}}})).await;
    let key = "sqs_queue_down:q";
    q.lock().unwrap().receive_fails = true;
    wait_until("trigger_down", || async {
        alert_state(&c, key).await.as_deref() == Some("open")
    })
    .await;
    let (first_exited, release_first) = pause_once(&c, PausePoint::TaskExited);
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    wait_until("trigger_down resolved", || async {
        alert_state(&c, key).await.as_deref() == Some("resolved")
    })
    .await;
    first_exited.await;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = release_first.send(());
    assert!(!c.state.feeds.sqs_running("q").await);
    assert!(
        trigger_state(&c).await["receive_failing_since"].is_null(),
        "the receive streak ends with the task"
    );
    // A completed delete is about to record a failure when the provider is disabled.
    q.lock().unwrap().receive_fails = false;
    edit_provider(&c, |p| p["enabled"] = json!(true)).await;
    reloaded(&c).await;
    let (complete, resume) = pause_once(&c, PausePoint::DeleteComplete);
    let (exited, release) = pause_once(&c, PausePoint::TaskExited);
    {
        let mut g = q.lock().unwrap();
        g.fail_always.insert("m1".into(), ("InternalError".into(), false));
        g.push("m1");
    }
    complete.await;
    edit_provider(&c, |p| p["enabled"] = json!(false)).await;
    reloaded(&c).await;
    resume.send(()).unwrap();
    exited.await;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = release.send(());
    assert_ne!(
        alert_state(&c, key).await.as_deref(),
        Some("open"),
        "a stopped task reopened a disabled provider's alert"
    );
    assert!(trigger_state(&c).await["delete_failing_since"].is_null());
}
