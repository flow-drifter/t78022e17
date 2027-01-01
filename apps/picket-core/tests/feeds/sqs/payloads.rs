//! End-to-end Core integration test for SQS payload delivery to a download module opting into
//! `DownloadModule::receives_sqs_messages()`: SQS transport `MessageAttributes`, SNS envelope
//! `MessageAttributes`, FIFO `MessageGroupId` / `SentTimestamp`, multi-message batching,
//! `min_interval: "0s"`, in-flight arrival queueing, partial failure retention + backoff across
//! restart, full-check fallbacks (`First`, `Backstop`, `Check now`), and status privacy.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use jiff::Timestamp;
use picket_download::testkit::{SqsPayloadTestModule, SqsPayloadTestState};
use picket_provider_sdk::download::{SqsAttribute, SqsDelivery};
use serde_json::json;
use tokio::sync::oneshot;

use super::*;

fn payload_opts(
    srv: &TestServer,
    time: &picket_core::clock::ManualTime,
    shared: Arc<SqsPayloadTestState>,
) -> picket_core::run::StartOptions {
    let mut opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        feed_http: picket_download::testkit::http_options(srv),
        time: Some(time.clone()),
        ..Default::default()
    };
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(SqsPayloadTestModule::new("sqs_payload_test", shared)))
        .unwrap();
    opts
}

async fn pending_payload_count(c: &Core, provider: &str) -> i64 {
    let p = provider.to_owned();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_provider_sqs_messages WHERE provider_id = ?1",
                [p],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn pending_attr_count(c: &Core, provider: &str) -> i64 {
    let p = provider.to_owned();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_provider_sqs_message_attributes WHERE provider_id = ?1",
                [p],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

fn provider_idle(c: &Core) -> bool {
    !c.state.feeds.is_checking("p")
        && !c.state.feeds.is_busy("p-group-a")
        && !c.state.feeds.is_busy("p-group-b")
}

async fn advance_until(
    time: &picket_core::clock::ManualTime,
    step: Duration,
    what: &str,
    mut cond: impl FnMut() -> bool,
) {
    for _ in 0..40 {
        if cond() {
            return;
        }
        time.advance(step);
        if common::wait::poll_within(Duration::from_millis(100), || {
            let ready = cond();
            async move { ready }
        })
        .await
        {
            return;
        }
    }
    assert!(cond(), "timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sqs_payload_delivery_attributes_failure_backoff_restart_and_full_check_fallbacks() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let shared = Arc::new(SqsPayloadTestState::default());
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        payload_opts(&srv, &time, Arc::clone(&shared)),
    )
    .await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));

    // Create secrets, SQS queue, and payload-receiving provider with min_interval = 0s.
    secrets(&c).await;
    save_config(&c, Method::POST, "/sqs-queues", &queue("q", QUEUE)).await;
    save_config(
        &c,
        Method::POST,
        "/feed-providers",
        &json!({
            "id": "p",
            "name": "Payload Provider",
            "module": "sqs_payload_test",
            "config": {"location": "https://lists.example/folders"},
            "files": [
                {"match": "group-a.txt", "feed": {"format": "plain"}},
                {"match": "group-b.txt", "feed": {"format": "plain"}}
            ],
            "trigger": {
                "kind": "sqs",
                "queue": "q",
                "match": [],
                "backstop": "1h",
                "min_interval": "0s"
            }
        }),
    )
    .await;
    reloaded(&c).await;

    // 1. Initial check (`First`): must receive `ctx.sqs() == None` (full check).
    wait_until("initial full check", || async {
        !shared.seen.lock().unwrap().is_empty() && provider_idle(&c)
    })
    .await;
    assert_eq!(shared.seen.lock().unwrap().len(), 1);
    assert!(shared.seen.lock().unwrap()[0].is_none());

    // 2. Multi-message batch carrying both SQS transport MessageAttributes (String + Binary),
    //    MessageGroupId / SentTimestamp, AND an SNS Notification envelope with SNS MessageAttributes.
    let sns_body = json!({
        "Type": "Notification",
        "Message": r#"{"group":"group-b"}"#,
        "MessageAttributes": {
            "source_revision_token": {
                "Type": "String",
                "Value": "11111111-11111-111-111111111"
            },
            "something": {
                "Type": "String",
                "Value": "something"
            }
        }
    })
    .to_string();
    {
        let mut g = q.lock().unwrap();
        g.sys_attrs.insert(
            "m1".into(),
            json!({
                "SentTimestamp": "1700000000123",
                "MessageGroupId": "grp-a"
            }),
        );
        g.msg_attrs.insert(
            "m1".into(),
            json!({
                "source_revision_token": {"DataType": "String", "StringValue": "sqs-rev-111"},
                "sig": {"DataType": "Binary", "BinaryValue": "AQID"}
            }),
        );
        g.push_body(
            "m1",
            r#"{"group":"group-a","secret_marker":"SECRET-BODY-SENTINEL"}"#,
        );
        g.push_body("m2", &sns_body);
    }
    wait_until("batch check #2", || async {
        shared.seen.lock().unwrap().len() >= 2 && provider_idle(&c)
    })
    .await;
    {
        let seen = shared.seen.lock().unwrap();
        let delivery = seen[1].as_ref().expect("check #2 must receive SQS delivery");
        let msgs = delivery.complete_messages().expect("delivery must be complete");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].id, "m1");
        assert_eq!(msgs[0].json().unwrap()["group"], "group-a");
        assert_eq!(
            msgs[0].sent_at,
            Timestamp::from_millisecond(1_700_000_000_123).ok()
        );
        assert_eq!(msgs[0].message_group_id.as_deref(), Some("grp-a"));
        assert_eq!(
            msgs[0]
                .attribute("source_revision_token")
                .as_ref()
                .and_then(SqsAttribute::as_str),
            Some("sqs-rev-111")
        );
        assert_eq!(
            msgs[0].attribute("sig").as_ref().and_then(SqsAttribute::as_bytes),
            Some([1_u8, 2, 3].as_slice())
        );

        assert_eq!(msgs[1].id, "m2");
        assert_eq!(msgs[1].json().unwrap()["group"], "group-b");
        assert_eq!(
            msgs[1]
                .attribute("source_revision_token")
                .as_ref()
                .and_then(SqsAttribute::as_str),
            Some("11111111-11111-111-111111111")
        );
        assert_eq!(
            msgs[1]
                .attribute("something")
                .as_ref()
                .and_then(SqsAttribute::as_str),
            Some("something")
        );
    }
    assert_eq!(pending_payload_count(&c, "p").await, 0);
    assert_eq!(pending_attr_count(&c, "p").await, 0);

    // Privacy: status APIs must never expose body or attribute values.
    let p_status = ui(&c, Method::GET, "/feed-providers/p/status")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let q_status = ui(&c, Method::GET, "/sqs-queues/q/status")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for secret in [
        "SECRET-BODY-SENTINEL",
        "sqs-rev-111",
        "11111111-11111-111-111111111",
        "something",
    ] {
        assert!(
            !p_status.contains(secret),
            "provider status leaked {secret}: {p_status}"
        );
        assert!(
            !q_status.contains(secret),
            "queue status leaked {secret}: {q_status}"
        );
    }

    // 3. In-flight check + queued follow-up with `min_interval: "0s"`:
    //    push `m3`, hold check #3 in progress, push `m4` while check #3 runs, release check #3;
    //    `m4` waits in SQS and runs immediately after check #3 completes. (If `group-a` is still
    //    ingesting check #3's file when `m4`'s check starts, Core retains `m4` for the owed
    //    catch-up check until `group-a` is also covered.)
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    *shared.hold_next.lock().unwrap() = Some((entered_tx, release_rx));
    q.lock().unwrap().push_body("m3", r#"{"group":"group-a"}"#);
    wait_signal("check #3 entered", entered_rx).await;
    q.lock().unwrap().push_body("m4", r#"{"group":"group-b"}"#);
    release_tx.send(()).ok();
    wait_until("follow-up check delivered and consumed m4", || async {
        let saw_m4 = shared.seen.lock().unwrap().iter().skip(2).any(|d| {
            d.as_ref()
                .and_then(SqsDelivery::complete_messages)
                .is_some_and(|msgs| msgs.iter().any(|m| m.id == "m4"))
        });
        saw_m4 && pending_payload_count(&c, "p").await == 0 && provider_idle(&c)
    })
    .await;
    {
        let seen = shared.seen.lock().unwrap();
        let m3 = seen[2].as_ref().unwrap().complete_messages().unwrap();
        assert_eq!(m3.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), vec!["m3"]);
        let m4_check = seen[3..].iter().find(|d| {
            d.as_ref()
                .and_then(SqsDelivery::complete_messages)
                .is_some_and(|msgs| msgs.iter().any(|m| m.id == "m4"))
        });
        assert!(m4_check.is_some(), "m4 must be delivered after m3");
    }
    assert_eq!(pending_payload_count(&c, "p").await, 0);

    // 4. Partial failure retains payload + attributes, honors exponential backoff (1m) even with
    //    `min_interval: "0s"`, and survives Core restart.
    let before_fail = shared.seen.lock().unwrap().len();
    shared.fail_once.store(true, Ordering::Release);
    {
        let mut g = q.lock().unwrap();
        g.msg_attrs.insert(
            "m5".into(),
            json!({
                "source_revision_token": {"DataType": "String", "StringValue": "retry-core-tok"}
            }),
        );
        g.push_body("m5", r#"{"group":"group-a"}"#);
    }
    wait_until("failing check", || async {
        shared.seen.lock().unwrap().len() > before_fail && provider_idle(&c)
    })
    .await;
    let after_fail = shared.seen.lock().unwrap().len();
    assert_eq!(after_fail, before_fail + 1);
    assert_eq!(pending_payload_count(&c, "p").await, 1);
    assert_eq!(pending_attr_count(&c, "p").await, 1);

    // Advance 30s (< 1m backoff): must NOT spin-retry even though min_interval is 0s.
    time.advance(Duration::from_secs(30));
    assert!(
        !common::wait::poll_within(Duration::from_millis(150), || async {
            shared.seen.lock().unwrap().len() > after_fail
        })
        .await,
        "backoff must hold failed SQS delivery despite 0s min_interval"
    );

    // Restart Core on a copy of the data directory while the queue is empty.
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let c = common::start_core_in(dir, init, payload_opts(&srv, &time, Arc::clone(&shared))).await;
    assert_eq!(pending_payload_count(&c, "p").await, 1);
    assert!(
        !common::wait::poll_within(Duration::from_millis(150), || async {
            shared.seen.lock().unwrap().len() > after_fail
        })
        .await,
        "restarted Core must keep honoring persisted sqs_retry_at backoff"
    );

    // Crossing the 1m backoff lets the retry run with retained `m5` and consume it cleanly.
    advance_until(&time, Duration::from_secs(10), "post-backoff retry", || {
        shared.seen.lock().unwrap().len() > after_fail
    })
    .await;
    wait_until("retry finished", || async {
        pending_payload_count(&c, "p").await == 0 && provider_idle(&c)
    })
    .await;
    {
        let seen = shared.seen.lock().unwrap();
        let retry_msgs = seen[after_fail].as_ref().unwrap().complete_messages().unwrap();
        assert_eq!(retry_msgs.len(), 1);
        assert_eq!(retry_msgs[0].id, "m5");
        assert_eq!(
            retry_msgs[0]
                .attribute("source_revision_token")
                .as_ref()
                .and_then(SqsAttribute::as_str),
            Some("retry-core-tok")
        );
    }
    assert_eq!(pending_payload_count(&c, "p").await, 0);
    assert_eq!(pending_attr_count(&c, "p").await, 0);

    // 5. Manual `Check now` and `backstop` (1h idle) both deliver `ctx.sqs() == None` (full check).
    let before_check_now = shared.seen.lock().unwrap().len();
    check_provider(&c, "p").await;
    wait_until("check-now finished", || async {
        shared.seen.lock().unwrap().len() > before_check_now && provider_idle(&c)
    })
    .await;
    assert!(shared.seen.lock().unwrap()[before_check_now].is_none());

    let before_backstop = shared.seen.lock().unwrap().len();
    advance_until(&time, Duration::from_secs(20 * 60), "backstop check", || {
        shared.seen.lock().unwrap().len() > before_backstop
    })
    .await;
    wait_until("backstop finished", || async { provider_idle(&c) }).await;
    assert!(shared.seen.lock().unwrap()[before_backstop].is_none());
    assert!(q.lock().unwrap().bad_auth.is_empty());
}

/// A provider `p` of two feeds, each with a new list at every full check, once its first check is done.
async fn payload_core(
    srv: &TestServer,
    q: &Arc<std::sync::Mutex<Queue>>,
    time: &picket_core::clock::ManualTime,
    shared: &Arc<SqsPayloadTestState>,
    min_interval: &str,
) -> Core {
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        payload_opts(srv, time, Arc::clone(shared)),
    )
    .await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    secrets(&c).await;
    save_config(&c, Method::POST, "/sqs-queues", &queue("q", QUEUE)).await;
    save_config(
        &c,
        Method::POST,
        "/feed-providers",
        &json!({
            "id": "p", "name": "Payload Provider", "module": "sqs_payload_test", "config": {},
            "files": [
                {"match": "group-a.txt", "feed": {"format": "plain"}},
                {"match": "group-b.txt", "feed": {"format": "plain"}}
            ],
            "trigger": {"kind": "sqs", "queue": "q", "match": [], "backstop": "1h", "min_interval": min_interval}
        }),
    )
    .await;
    reloaded(&c).await;
    wait_until("the first check", || async {
        shared.seen.lock().unwrap().len() == 1 && provider_idle(&c)
    })
    .await;
    c
}

/// "Check now" of a provider whose feeds are all busy.
async fn left_out_of_check_now(c: &Core) {
    let asked = "SELECT count(*) FROM feed_provider_checks WHERE cause = 'check_now'";
    let earlier = q_i64(c, asked).await;
    check_provider(c, "p").await;
    wait_until("the \"Check now\" that leaves the feeds out", || async {
        q_i64(c, asked).await > earlier && !c.state.feeds.is_checking("p")
    })
    .await;
}

/// Two feeds that get a new run with each check, both busy when a check comes: each gets the check it
/// missed, and the checks end, though each finds the other feed busy. A "Check now" they missed is made up
/// for in full, also where messages wait, and after a restart.
async fn both_feeds_catch_up(messages: bool, check_now: bool, restart: Option<&str>) {
    // A restart with this `min_interval`: a check for the messages has run before it, or still waits.
    let min_interval = restart.unwrap_or("0s");
    let waits = min_interval != "0s";
    let restart = restart.is_some();
    use picket_core::scheduler::Priority;
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let shared = Arc::new(SqsPayloadTestState::default());
    let opts = || payload_opts(&srv, &time, Arc::clone(&shared));
    let mut c = payload_core(&srv, &q, &time, &shared, min_interval).await;
    let checks = || shared.seen.lock().unwrap().len();

    // The runs of the next check wait, so the one after it finds both feeds busy.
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
    let feeds = ["p-group-a", "p-group-b"];
    check_provider(&c, "p").await;
    wait_until("both feeds busy", || async {
        !c.state.feeds.is_checking("p") && feeds.iter().all(|f| c.state.feeds.is_busy(f))
    })
    .await;
    if restart && check_now {
        // The messages come later here, and don't take its place.
        left_out_of_check_now(&c).await;
    }
    let earlier = q_i64(&c, "SELECT max(id) FROM feed_provider_checks").await;
    if messages {
        // Both at once: no more are received while a check is wanted for the first.
        let mut q = q.lock().unwrap();
        q.push_body("m1", r#"{"group":"group-a"}"#);
        q.push_body("m2", r#"{"group":"group-b"}"#);
    } else {
        check_provider(&c, "p").await;
    }
    let pending = if messages { 2 } else { 0 };
    wait_until("the check that leaves both out", || async {
        !c.state.feeds.is_checking("p")
            && feeds.iter().all(|f| c.state.feeds.owed(f).is_some())
            && pending_payload_count(&c, "p").await == pending
            && (waits || q_i64(&c, "SELECT max(id) FROM feed_provider_checks").await > earlier)
    })
    .await;
    if check_now && !restart {
        left_out_of_check_now(&c).await;
    }
    let last: i64 = q_i64(&c, "SELECT max(id) FROM feed_provider_checks").await;
    let before = checks();
    if restart {
        c.stop.cancel();
        let dir = tempfile::tempdir().unwrap();
        common::snapshot_dir(c.dir.path(), dir.path());
        let init = c.init.clone();
        drop(c);
        c = common::start_core_in(dir, init, opts()).await;
        if waits {
            advance_until(
                &time,
                Duration::from_secs(61),
                "the checks after the start",
                || {
                    checks() > before
                        && provider_idle(&c)
                        && feeds.iter().all(|f| c.state.feeds.owed(f).is_none())
                },
            )
            .await;
        }
    } else {
        gate.notify_one();
    }
    for feed in feeds {
        let sql = format!(
            "SELECT count(*) FROM feed_checks WHERE feed_id = '{feed}' AND provider_check_id > {last}"
        );
        wait_until("the check the feed missed", || async {
            q_i64(&c, &sql).await > 0
        })
        .await;
    }
    wait_until("the end of the checks", || async {
        assert!(checks() < before + 20, "the checks go on and on");
        provider_idle(&c)
            && feeds.iter().all(|f| c.state.feeds.owed(f).is_none())
            && pending_payload_count(&c, "p").await == 0
    })
    .await;
    if check_now || restart {
        let seen = shared.seen.lock().unwrap();
        assert!(seen[before..].iter().all(Option::is_none), "each is a full check");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_feeds_catch_up_on_a_check() {
    both_feeds_catch_up(false, false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_feeds_catch_up_on_messages() {
    both_feeds_catch_up(true, false, None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_feeds_catch_up_in_full_on_a_check_now_while_messages_wait() {
    both_feeds_catch_up(true, true, None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_feeds_catch_up_in_full_after_a_restart() {
    both_feeds_catch_up(true, true, Some("0s")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_feeds_catch_up_in_full_after_a_restart_while_messages_wait() {
    both_feeds_catch_up(true, true, Some("1m")).await;
}

/// The lists of the last full check were read, but Core ended before it had stored them.
#[tokio::test(flavor = "multi_thread")]
async fn lists_lost_by_a_restart_are_read_in_full_though_messages_wait() {
    both_feeds_catch_up(true, false, Some("0s")).await;
}

/// A full check that fails for one list is made up for in full, though a message that names only the other list
/// asks for the next check. If that fails too, messages are served alone again: a list that is gone for good
/// doesn't hold up the others.
async fn a_failed_check_is_made_up_for(backstop: bool) {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let shared = Arc::new(SqsPayloadTestState::default());
    let c = payload_core(&srv, &q, &time, &shared, "0s").await;
    let checks = || shared.seen.lock().unwrap().len();
    let failed_check = async || {
        shared.fail_once.store(true, Ordering::Release);
        if backstop {
            // In one step: a further one could make the retry due as well.
            time.advance(Duration::from_secs(61 * 60));
        } else {
            check_provider(&c, "p").await;
        }
    };
    failed_check().await;
    let failing = "SELECT count(*) FROM feed_state WHERE feed_id = 'p-group-a' AND failures > 0";
    wait_until("the failed check", || async {
        checks() == 2 && provider_idle(&c) && q_i64(&c, failing).await == 1
    })
    .await;
    q.lock().unwrap().push_body("m1", r#"{"group":"group-b"}"#);
    wait_until("the next check", || async {
        checks() > 2 && provider_idle(&c) && pending_payload_count(&c, "p").await == 0
    })
    .await;
    assert!(shared.seen.lock().unwrap()[2].is_none(), "it is a full check");
    assert_eq!(q_i64(&c, failing).await, 0);

    // After that, a message alone decides again.
    let before = checks();
    q.lock().unwrap().push_body("m2", r#"{"group":"group-b"}"#);
    wait_until("the check for a message", || async {
        checks() > before && provider_idle(&c) && pending_payload_count(&c, "p").await == 0
    })
    .await;
    assert!(shared.seen.lock().unwrap()[before].is_some());

    failed_check().await;
    wait_until("the next failed check", || async {
        checks() == before + 2 && provider_idle(&c) && q_i64(&c, failing).await == 1
    })
    .await;
    shared.fail_once.store(true, Ordering::Release);
    q.lock().unwrap().push_body("m3", r#"{"group":"group-b"}"#);
    wait_until("the retry that fails", || async {
        checks() == before + 3 && provider_idle(&c) && pending_payload_count(&c, "p").await == 1
    })
    .await;
    time.advance(Duration::from_secs(61));
    wait_until("the check for the message alone", || async {
        checks() > before + 3
    })
    .await;
    let seen = shared.seen.lock().unwrap();
    assert!(seen[before + 2].is_none() && seen[before + 3].is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_check_now_is_made_up_for_in_full() {
    a_failed_check_is_made_up_for(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_backstop_is_made_up_for_in_full() {
    a_failed_check_is_made_up_for(true).await;
}

/// The module did its part, but the disk has no room for the list by then: the messages stay for the retry.
#[tokio::test(flavor = "multi_thread")]
async fn messages_stay_while_their_list_cannot_be_stored() {
    let (srv, q, _) = servers().await;
    let time = picket_core::clock::ManualTime::new();
    let shared = Arc::new(SqsPayloadTestState::default());
    let mut opts = payload_opts(&srv, &time, Arc::clone(&shared));
    opts.disk_space = common::test_disk;
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts).await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    secrets(&c).await;
    save_config(&c, Method::POST, "/sqs-queues", &queue("q", QUEUE)).await;
    save_config(
        &c,
        Method::POST,
        "/feed-providers",
        &json!({
            "id": "p", "name": "Payload Provider", "module": "sqs_payload_test", "config": {},
            "files": [{"match": "group-a.txt", "feed": {"format": "plain"}}],
            "trigger": {"kind": "sqs", "queue": "q", "match": [], "backstop": "1h", "min_interval": "0s"}
        }),
    )
    .await;
    reloaded(&c).await;
    let checks = || shared.seen.lock().unwrap().len();
    wait_until("the first check", || async { checks() == 1 && provider_idle(&c) }).await;

    let (staged_tx, staged_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    *shared.hold_staged.lock().unwrap() = Some((staged_tx, release_rx));
    q.lock().unwrap().push_body("m1", r#"{"group":"group-a"}"#);
    wait_signal("the list to be staged", staged_rx).await;
    common::set_free(c.dir.path(), 0);
    release_tx.send(()).unwrap();
    wait_until("the end of the check", || async { provider_idle(&c) }).await;
    common::set_free(c.dir.path(), 1 << 40);
    assert_eq!(checks(), 2);
    assert_eq!(pending_payload_count(&c, "p").await, 1);

    advance_until(&time, Duration::from_secs(10), "the retry", || checks() > 2).await;
    wait_until("the end of the retry", || async {
        pending_payload_count(&c, "p").await == 0 && provider_idle(&c)
    })
    .await;
    let seen = shared.seen.lock().unwrap();
    let retried = seen[2].as_ref().unwrap().complete_messages().unwrap();
    assert_eq!(retried[0].id, "m1");
}
