//! Downloads through a provider's proxy route and queue operations through a queue's (#66):
//! cutovers during a check or a secret read, and routes a replaced queue can't adopt.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_download_stops_before_a_redirect_after_its_resolver_changes() {
    let (release, blocked) = std::sync::mpsc::channel();
    let blocked = Mutex::new(blocked);
    let entered = CancellationToken::new();
    let started = entered.clone();
    let server = TestServer::start(&[LISTS], move |req| {
        if req.path == "/a.txt" {
            started.cancel();
            blocked
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(15))
                .unwrap();
            Reply::status(302).header("location", "/next")
        } else {
            Reply::ok("unexpected")
        }
    })
    .await;
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&server),
            ..Default::default()
        },
    )
    .await;
    let mut def = provider("1m", "1h");
    def["trigger"] = json!({"kind":"dynamic"});
    save_config(&c, Method::POST, "/feed-providers", &def).await;
    tokio::time::timeout(Duration::from_secs(15), entered.cancelled())
        .await
        .unwrap();
    // Core's resolver names a shared upstream group (#11).
    save_config(
        &c,
        Method::POST,
        "/upstreams",
        &json!({"id":"tmp-dot","name":"tmp","protocol":"dot",
        "ip":"127.0.0.1","port":853,"tls_host":"resolver.example","operator":"test"}),
    )
    .await;
    save_config(
        &c,
        Method::POST,
        "/upstream-groups",
        &json!({"id":"tmp","name":"tmp","upstreams":["tmp-dot"]}),
    )
    .await;
    save_config(&c, Method::PUT, "/settings", &json!({"resolver":{"group":"tmp"}})).await;
    release.send(()).unwrap();
    wait_until("redirect refused after the resolver edit", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id='q' AND ok=0
            AND error LIKE '%provider route changed%'",
        )
        .await
            > 0
    })
    .await;
    assert_eq!(server.seen().len(), 1);
    c.stop.cancel();
}

/// Coalesce both queue edits into one reload while the direct poller is in receive backoff: the
/// queue's new generation restarts its task, which receives at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_sqs_poller_wakes_after_a_proxy_edit_is_reverted_between_reloads() {
    let (srv, queue, _) = servers().await;
    let (c, poll) = start_manual(
        &srv,
        &queue,
        json!({}),
        picket_core::clock::ManualTime::new(),
        true,
    )
    .await;
    queue.lock().unwrap().receive_fails = true;
    let (backoff, resume) = pause_once(&c, PausePoint::ReceiveBackoff);
    poll.send(()).unwrap();
    backoff.await;

    let (snapshot, release) = pause_once(&c, PausePoint::ReloadRead);
    save_config(
        &c,
        Method::POST,
        "/proxies",
        &json!({"id":"temporary","name":"Temporary","address":"127.0.0.1:1"}),
    )
    .await;
    snapshot.await;
    edit_queue(&c, |q| q["proxy"] = json!("temporary")).await;
    edit_queue(&c, |q| q["proxy"] = Value::Null).await;
    release.send(()).unwrap();
    reloaded(&c).await;
    queue.lock().unwrap().receive_fails = false;
    resume.send(()).unwrap();

    // Manual time stays frozen. Only the queue's new generation can interrupt the failed
    // receive's backoff.
    wait_receives(&queue, 2).await;
    wait_until("the next direct receive clears the failure", || async {
        trigger_state(&c).await["receive_failing_since"].is_null()
    })
    .await;
}

/// While a download waits on a secret source, move the proxy and rotate its password.
/// A successful retry must use the new endpoint; even a TCP connection to the old one fails the test.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_cutover_during_a_secret_read_discards_the_superseded_route() {
    cut_over_during_secret_read("proxy-password").await;
}

/// The check has already obtained its client when it asks for a destination credential.
#[tokio::test(flavor = "multi_thread")]
async fn a_prepared_download_cannot_open_a_connection_to_its_retired_proxy() {
    cut_over_during_secret_read("module-token").await;
}

async fn cut_over_during_secret_read(paused_name: &'static str) {
    use picket_core::config::sources::{Read, SecretEntry, SecretSource, testing::ReadOnly};
    use picket_core::error::CoreResult;
    use std::collections::BTreeMap;
    use tokio::sync::oneshot;

    struct PausedSource {
        source: ReadOnly,
        paused_name: &'static str,
        first_read: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    }

    #[async_trait::async_trait]
    impl SecretSource for PausedSource {
        fn id(&self) -> &str {
            self.source.id()
        }
        fn writable(&self) -> bool {
            false
        }
        async fn list(&self) -> CoreResult<Vec<SecretEntry>> {
            self.source.list().await
        }
        async fn read(&self, names: &[String]) -> CoreResult<BTreeMap<String, Read>> {
            if names.iter().any(|name| name == self.paused_name) {
                let pause = self.first_read.lock().unwrap().take();
                if let Some((reached, resume)) = pause {
                    reached.send(()).unwrap();
                    resume.await.unwrap();
                }
            }
            self.source.read(names).await
        }
    }

    let (server, _, _) = servers().await;
    let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
    let mut feed_http = picket_download::testkit::http_options(&direct);
    feed_http.extra_roots.push(server.root_der.clone());
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    let retired = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (replacement, stop) = socks_fixture(server.addr, Some(("reader", "new-password"))).await;
    let (entered, reading) = oneshot::channel();
    let (resume, release) = oneshot::channel();
    let source = Arc::new(PausedSource {
        paused_name,
        source: ReadOnly {
            id: "test-vault".into(),
            ..Default::default()
        },
        first_read: Mutex::new(Some((entered, release))),
    });
    let rotate = |value: &str, rev: &str| {
        source
            .source
            .values
            .lock()
            .unwrap()
            .insert("proxy-password".into(), (value.into(), rev.into()));
    };
    source
        .source
        .values
        .lock()
        .unwrap()
        .insert("module-token".into(), ("test-token".into(), "1".into()));
    rotate("old-password", "1");
    c.state.config.secret_sources().add(source.clone());
    let mut proxy = json!({"id":"cutover", "name":"cutover", "address":retired.local_addr().unwrap(),
        "authentication":{"username":"reader", "password_secret":"${secret:proxy-password}"}});
    save_config(&c, Method::POST, "/proxies", &proxy).await;

    let mut def = provider("1m", "1h");
    def["trigger"] = json!({"kind":"dynamic"});
    def["proxy"] = json!("cutover");
    def["config"]["headers"] = json!({"Authorization":"${secret:module-token}"});
    save_config(&c, Method::POST, "/feed-providers", &def).await;
    wait_signal(format!("download reading {paused_name}"), reading).await;
    proxy["address"] = json!(replacement);
    save_config(&c, Method::PUT, "/proxies/cutover", &proxy).await;
    rotate("new-password", "2");
    resume.send(()).unwrap();

    tokio::select! {
        biased;
        _ = retired.accept() => panic!("a connection reached the retired proxy during cutover"),
        () = wait_until("download through the replacement proxy", || async {
            server.seen().iter().any(|request| request.host == LISTS)
        }) => {}
    }
    assert!(direct.seen().is_empty());
    c.stop.cancel();
    stop.await;
}

/// Suspend the first check between observing its inputs and acquiring its HTTP client.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_cannot_adopt_a_replacement_route_with_the_same_proxy_id() {
    for recreate in [false, true] {
        let (routed, _, _) = servers().await;
        let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
        let (old_address, stop_old) = socks_fixture(routed.addr, None).await;
        let (new_address, stop_new) = socks_fixture(routed.addr, None).await;
        let mut feed_http = picket_download::testkit::http_options(&direct);
        feed_http.extra_roots.push(routed.root_der.clone());
        let c = common::start_core_with(
            Some(json!({"web":{"tls":"off"}})),
            picket_core::run::StartOptions {
                feed_http,
                ..Default::default()
            },
        )
        .await;
        let mut proxy = json!({"id":"relay","name":"Relay","address":old_address});
        save_config(&c, Method::POST, "/proxies", &proxy).await;
        let mut def = provider("1m", "1h");
        // Excluding the child feed allows deletion through the public API.
        def["exclude"] = json!(["response"]);
        def["trigger"] = json!({"kind":"dynamic"});
        def["proxy"] = json!("relay");
        let (observed, resume) = pause_once(&c, PausePoint::BeforeCheckRoute);
        save_config(&c, Method::POST, "/feed-providers", &def).await;
        observed.await;
        reloaded(&c).await;
        let (read, publish) = pause_once(&c, PausePoint::ReloadRead);
        if recreate {
            save_config(&c, Method::DELETE, "/feed-providers/q", &json!({})).await;
            read.await;
            save_config(&c, Method::POST, "/feed-providers", &def).await;
        } else {
            proxy["address"] = json!(new_address);
            save_config(&c, Method::PUT, "/proxies/relay", &proxy).await;
            read.await;
        }
        resume.send(()).unwrap();
        wait_until("retired check finished", || async {
            !c.state.feeds.is_checking("q")
        })
        .await;
        assert!(
            routed.seen().is_empty(),
            "retired check used the replacement route"
        );
        assert!(direct.seen().is_empty());
        publish.send(()).unwrap();
        wait_until("replacement check uses its proxy", || async {
            routed.seen().iter().any(|request| request.host == LISTS)
        })
        .await;
        assert!(direct.seen().is_empty());
        c.stop.cancel();
        stop_old.await;
        stop_new.await;
    }
}

/// Suspend a delete before its transport call. Commit a queue that replaces it (another URL,
/// the same one again, or the queue deleted and created again with identical settings), then let
/// the old poller finish before reload can cancel it: it neither takes the replacement's route
/// nor deletes its receipt.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_sqs_delete_cannot_adopt_a_replacement_queues_route() {
    for replacement_queue in [Some(OTHER), Some(QUEUE), None] {
        let (routed, queue, _) = servers().await;
        let direct = TestServer::start(&[SQS, LISTS], |_| Reply::status(503)).await;
        let (proxy, stop) = socks_fixture(routed.addr, None).await;
        let mut feed_http = picket_download::testkit::http_options(&direct);
        feed_http.extra_roots.push(routed.root_der.clone());
        let c = common::start_core_with(
            Some(json!({"web":{"tls":"off"}})),
            picket_core::run::StartOptions {
                feed_http,
                ..Default::default()
            },
        )
        .await;
        secrets(&c).await;
        save_config(
            &c,
            Method::POST,
            "/proxies",
            &json!({"id":"old","name":"old","address":proxy}),
        )
        .await;
        let mut q_def = super::queue("q", QUEUE);
        q_def["proxy"] = json!("old");
        save_config(&c, Method::POST, "/sqs-queues", &q_def).await;
        let mut def = provider("1m", "1h");
        // Keep this provider free of child feeds so we can delete it through the API.
        def["exclude"] = json!(["response"]);
        def["proxy"] = json!("old");
        save_config(&c, Method::POST, "/feed-providers", &def).await;
        wait_receives(&queue, 1).await;
        let (pending, resume) = pause_once(&c, PausePoint::BeforeDelete);
        queue.lock().unwrap().push("old-message");
        pending.await;
        reloaded(&c).await;
        let (read, publish) = pause_once(&c, PausePoint::ReloadRead);
        if let Some(url) = replacement_queue {
            q_def["proxy"] = Value::Null;
            q_def["queue_url"] = json!(OTHER);
            save_config(&c, Method::PUT, "/sqs-queues/q", &q_def).await;
            read.await;
            if url == QUEUE {
                // Restore the URL while reload still holds the intermediate snapshot.
                q_def["queue_url"] = json!(QUEUE);
                save_config(&c, Method::PUT, "/sqs-queues/q", &q_def).await;
            }
        } else {
            save_config(&c, Method::DELETE, "/feed-providers/q", &json!({})).await;
            read.await;
            save_config(&c, Method::DELETE, "/sqs-queues/q", &json!({})).await;
            save_config(&c, Method::POST, "/sqs-queues", &q_def).await;
            save_config(&c, Method::POST, "/feed-providers", &def).await;
        }
        let (exited, release) = pause_once(&c, PausePoint::TaskExited);
        resume.send(()).unwrap();
        exited.await;
        assert!(
            direct.seen().is_empty(),
            "old poller used the replacement's direct route"
        );
        assert!(
            queue.lock().unwrap().deleted.is_empty(),
            "old receipt was deleted"
        );
        release.send(()).unwrap();
        publish.send(()).unwrap();
        c.stop.cancel();
        stop.await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proxies_route_downloads_and_signed_queue_operations_without_direct_fallback() {
    const BLUE_QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/blue";
    let (red, red_queue, red_gate) = servers().await;
    let (blue, blue_queue, blue_gate) = servers_for(BLUE_QUEUE).await;
    let direct = TestServer::start(&[SQS, LISTS], |_| Reply::status(503)).await;
    let (red_proxy, stop_red) = socks_fixture(red.addr, Some(("red:user", "test%2F/@secret"))).await;
    let (blue_proxy, stop_blue) = socks_fixture(blue.addr, None).await;
    let mut feed_http = picket_download::testkit::http_options(&direct);
    feed_http
        .extra_roots
        .extend([red.root_der.clone(), blue.root_der.clone()]);
    // Manual time stays frozen while both providers keep their one-minute min_interval, so every
    // step must proceed on its own events rather than waiting out a pacing interval.
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            time: Some(picket_core::clock::ManualTime::new()),
            ..Default::default()
        },
    )
    .await;
    secrets(&c).await;
    for (name, value) in [("route-user", "red:user"), ("route-pass", "test%2F/@secret")] {
        ui(&c, Method::PUT, &format!("/secrets/{name}"))
            .json(&json!({"value":value}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    for (id, address, authentication) in [
        (
            "red",
            red_proxy,
            json!({"username_secret":"${secret:route-user}","password_secret":"${secret:route-pass}"}),
        ),
        ("blue", blue_proxy, Value::Null),
    ] {
        let proxy = json!({"id":id, "name":id, "address":address, "authentication":authentication});
        ui(&c, Method::POST, "/proxies")
            .json(&proxy)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    let initial_release = CancellationToken::new();
    *red_gate.lock().unwrap() = Some(initial_release.clone());
    *blue_gate.lock().unwrap() = Some(initial_release.clone());
    for (id, route, queue) in [("q", "red", QUEUE), ("b", "blue", BLUE_QUEUE)] {
        let mut q_def = super::queue(id, queue);
        q_def["proxy"] = json!(route);
        save_config(&c, Method::POST, "/sqs-queues", &q_def).await;
        let mut def = provider("1m", "1h");
        def["id"] = json!(id);
        def["name"] = json!(id);
        def["proxy"] = json!(route);
        def["trigger"]["queue"] = json!(id);
        ui(&c, Method::POST, "/feed-providers")
            .json(&def)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    // Hold both initial list replies until each proxy has seen its request, exercising completion
    // of the initial checks after their requests reach the proxies before clearing their pacing
    // gates and delivering queue messages.
    wait_until("initial downloads", || async {
        [&red, &blue]
            .iter()
            .all(|s| s.seen().iter().any(|r| r.host == LISTS))
    })
    .await;
    assert!(
        c.state.feeds.is_checking("q") && c.state.feeds.is_checking("b"),
        "initial checks should still be running after their requests reach the proxies"
    );
    red_gate.lock().unwrap().take();
    blue_gate.lock().unwrap().take();
    initial_release.cancel();
    for id in ["q", "b"] {
        wait_until("initial provider check recorded", || async {
            provider_checks(&c, id).await >= 1
        })
        .await;
        quiet(&c, id, "the initial check and its ingest").await;
    }
    let mut sqs_before = [("q", 0), ("b", 0)];
    for (id, count) in &mut sqs_before {
        *count = sqs_checks_for(&c, id).await;
    }
    for (q, id, msg) in [(&red_queue, "q", "red"), (&blue_queue, "b", "blue")] {
        c.state.feeds.clear_last_check(id);
        q.lock().unwrap().push(msg);
    }
    for ((server, queue, name), (id, before)) in [(&red, &red_queue, "red"), (&blue, &blue_queue, "blue")]
        .into_iter()
        .zip(sqs_before)
    {
        wait_until("routed download and SQS delete", || async {
            queue.lock().unwrap().deleted.contains(&format!("rh-{name}-1"))
                && server.seen().iter().any(|s| s.host == LISTS)
        })
        .await;
        wait_until("the nudge's check", || async {
            sqs_checks_for(&c, id).await > before
        })
        .await;
        quiet(&c, id, "the nudge's check and its ingest").await;
        let seen = server.seen();
        for operation in ["AmazonSQS.ReceiveMessage", "AmazonSQS.DeleteMessageBatch"] {
            assert!(
                seen.iter()
                    .any(|s| s.host == SQS && s.header("x-amz-target") == Some(operation))
            );
        }
        assert!(queue.lock().unwrap().bad_auth.is_empty());
        assert!(seen.iter().all(|s| s.header("proxy-authorization").is_none()));
    }
    assert!(direct.seen().is_empty());
    // The shared object and its credentials cannot be removed while referenced.
    for path in ["/proxies/red", "/secrets/route-user"] {
        assert!(
            ui(&c, Method::DELETE, path)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    let refs: Value = ui(&c, Method::GET, "/references?kind=proxy&id=red")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refs["used_by"][0]["id"], "q");
    async fn generations(c: &Core) -> (i64, i64) {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT creation_gen, source_gen FROM feed_provider_state WHERE provider_id = 'q'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap()
    }
    async fn failed_download(c: &Core) -> String {
        quiet(c, "q", "provider settles before manual check").await;
        let last = |db: &rusqlite::Connection| -> anyhow::Result<(i64, String)> {
            Ok(db.query_row("SELECT coalesce(max(id),0), coalesce(error,'') FROM feed_provider_checks WHERE provider_id='q' AND ok=0", [], |r| Ok((r.get(0)?, r.get(1)?)))?)
        };
        let before = c.state.db.read(last).await.unwrap().0;
        check_provider(c, "q").await;
        wait_until("failed download recorded", || async {
            c.state.db.read(last).await.unwrap().0 > before
        })
        .await;
        quiet(c, "q", "failed download check settles").await;
        c.state.db.read(last).await.unwrap().1
    }
    let original = generations(&c).await;
    const ROTATED: &str = "rotated/%25:@password";
    ui(&c, Method::PUT, "/secrets/route-pass")
        .json(&json!({"value":ROTATED}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wait_until("proxy rejects the rotated password", || async {
        trigger_state(&c).await["receive_failing_since"].is_string()
    })
    .await;
    let trigger_error = trigger_state(&c).await["last_error"].as_str().unwrap().to_owned();
    let check_error = failed_download(&c).await;
    for error in [&trigger_error, &check_error] {
        assert!(
            error.to_lowercase().contains("credentials not accepted"),
            "{error}"
        );
        assert!(
            !error.contains(ROTATED) && !error.contains("test%2F/@secret") && !error.contains("red:user")
        );
    }
    assert_eq!(generations(&c).await, original);
    let checked_before_edit = provider_checks(&c, "q").await;
    let (replacement, stop_replacement) = socks_fixture(red.addr, Some(("feed-reader", ROTATED))).await;
    ui(&c, Method::PUT, "/proxies/red")
        .json(&json!({"name":"red", "address":replacement,
        "authentication":{"username":"feed-reader","password_secret":"${secret:route-pass}"}}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    stop_red.await;
    wait_until("SQS reconnects through the edited proxy", || async {
        trigger_state(&c).await["receive_failing_since"].is_null()
    })
    .await;
    // The route edit starts a check of its own over the replacement proxy. Let it and its ingest
    // settle before clearing the pacing gate for the pending-delete nudge below.
    wait_until("the route change's check", || async {
        provider_checks(&c, "q").await > checked_before_edit
    })
    .await;
    quiet(&c, "q", "the route change's check and its ingest").await;
    let changed = generations(&c).await;
    assert_eq!(changed.0, original.0);
    assert_ne!(changed.1, original.1);
    let (pending_delete, resume_delete) = pause_once(&c, PausePoint::BeforeDelete);
    c.state.feeds.clear_last_check("q");
    red_queue.lock().unwrap().push("pending");
    pending_delete.await;
    stop_replacement.await;
    resume_delete.send(()).unwrap();
    wait_until("offline route reported for SQS delete and receive", || async {
        let status = trigger_state(&c).await;
        status["delete_failing_since"].is_string() && status["receive_failing_since"].is_string()
    })
    .await;
    let offline = failed_download(&c).await;
    assert!(offline.to_lowercase().contains("socks"), "{offline}");
    assert!(
        !red_queue
            .lock()
            .unwrap()
            .deleted
            .iter()
            .any(|r| r.starts_with("rh-pending-"))
    );
    blue_queue.lock().unwrap().push("healthy");
    wait_until("independent queue keeps deleting", || async {
        blue_queue
            .lock()
            .unwrap()
            .deleted
            .iter()
            .any(|s| s.starts_with("rh-healthy-"))
    })
    .await;
    assert!(
        direct.seen().is_empty(),
        "traffic reached the direct DNS override"
    );
    // The proxy edit restarts the queue's task, and pending deletes live in memory: the message
    // comes back after its visibility timeout, is known by its id, and is deleted with its fresh
    // receipt handle without nudging again.
    let received = messages(&c).await;
    let (recovered, stop_recovered) = socks_fixture(red.addr, Some(("feed-reader", ROTATED))).await;
    ui(&c, Method::PUT, "/proxies/red")
        .json(&json!({"name":"red", "address":recovered, "authentication":{
            "username":"feed-reader", "password_secret":"${secret:route-pass}"}}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    red_queue.lock().unwrap().push("pending");
    wait_until(
        "the redelivered message is deleted on the repaired route",
        || async {
            red_queue
                .lock()
                .unwrap()
                .deleted
                .iter()
                .any(|r| r.starts_with("rh-pending-"))
        },
    )
    .await;
    wait_until("delete streak ends", || async {
        trigger_state(&c).await["delete_failing_since"].is_null()
    })
    .await;
    assert_eq!(messages(&c).await, received, "the redelivery isn't counted again");
    stop_recovered.await;
    stop_blue.await;
    c.stop.cancel();
}
