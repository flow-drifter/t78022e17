//! The `sqs` trigger against a local SQS-compatible server (build-and-test.md §5 "Scheduler",
//! feed-scheduling.md §7): SigV4-signed JSON-protocol requests, messages coalesced into one
//! nudge and one check, the nudge recorded in core.db before the batch is deleted (so a restart
//! between receive and check loses none), a redelivered message id ignored, a delete reply with
//! failed entries retried, a nudge during a check, the backstop, receives failing raising
//! `sqs_queue_down`, and several providers subscribed to one queue with one poll and per-provider
//! matches (`subscribers`).

use crate::common;

use std::collections::{HashSet, VecDeque};
use std::fmt::Display;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::feeds::{check_provider, ui, wait_until};
use common::{Core, client};
use jiff::Timestamp;
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const SQS: &str = "sqs.us-east-1.amazonaws.com";
const LISTS: &str = "lists.example";
const QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/lists";
/// A second queue (a trigger edited to another queue).
const OTHER: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/other";
const TEST_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const BODY: &str = "SECRET-MESSAGE-BODY {\"Records\": []}";

/// The fake queue.
#[derive(Default)]
struct Queue {
    /// (id, receipt) waiting.
    waiting: VecDeque<(String, String)>,
    /// Message bodies by id ([`BODY`] for the others).
    bodies: std::collections::HashMap<String, String>,
    /// Optional SQS system `Attributes` by message id (e.g., `SentTimestamp`, `MessageGroupId`).
    sys_attrs: std::collections::HashMap<String, Value>,
    /// Optional SQS `MessageAttributes` by message id.
    msg_attrs: std::collections::HashMap<String, Value>,
    /// Receipts deleted, in order.
    deleted: Vec<String>,
    /// Receipts whose delete fails (once each).
    fail_delete: HashSet<String>,
    /// Omit these entries once from both result lists.
    omit_delete: HashSet<String>,
    /// Receipts whose delete fails once with `ReceiptHandleIsInvalid` (a sender fault), as a FIFO
    /// queue's do after the visibility timeout.
    stale_once: HashSet<String>,
    /// Message ids whose deletes always fail: `(code, sender fault)`.
    fail_always: std::collections::HashMap<String, (String, bool)>,
    /// Messages received and not deleted come back at the next receive with a new receipt handle
    /// (a visibility timeout of zero).
    redeliver: bool,
    /// (id, receipt) received and not deleted.
    inflight: Vec<(String, String)>,
    receive_fails: bool,
    receive_reply: Option<Reply>,
    receive_redirect: Option<String>,
    expected_key_id: Option<String>,
    receives: tokio::sync::watch::Sender<usize>,
    /// `nudged_at` as core.db held it when each delete arrived.
    nudged_at_delete: Vec<bool>,
    /// A request whose signature header was wrong.
    bad_auth: Vec<String>,
    db: Option<std::path::PathBuf>,
    next: u32,
    /// Delete entries answered with a failure from `fail_always`.
    delete_failures: usize,
    /// Entire batch requests rejected before SQS applies any entry.
    reject_deletes: bool,
    /// Hold the next delete response until the test releases it.
    hold_delete: Option<(tokio::sync::oneshot::Sender<()>, CancellationToken)>,
    /// Receives of [`OTHER`].
    other_receives: tokio::sync::watch::Sender<usize>,
    /// Hold every receive's reply until this is cancelled.
    hold_receives: Option<CancellationToken>,
}

impl Queue {
    fn push(&mut self, id: &str) {
        self.next += 1;
        self.waiting
            .push_back((id.to_string(), format!("rh-{id}-{}", self.next)));
    }

    /// A message with its own body.
    fn push_body(&mut self, id: &str, body: &str) {
        self.bodies.insert(id.to_string(), body.to_string());
        self.push(id);
    }
}

/// A missing fixture event should name what stalled, even when the poller's clock is manual.
async fn wait_signal<T, E: Display>(event: impl Display, signal: impl Future<Output = Result<T, E>>) {
    tokio::time::timeout(Duration::from_secs(60), signal)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {event}"))
        .unwrap_or_else(|e| panic!("failed waiting for {event}: {e}"));
}

async fn wait_receives(q: &Mutex<Queue>, count: usize) {
    let mut receives = q.lock().unwrap().receives.subscribe();
    wait_signal(
        format!("{count} queue receives"),
        receives.wait_for(|n| *n >= count),
    )
    .await;
}

/// Verify the signed headers and payload exactly as received, including headers/URI rebuilt
/// by the transport. The HTTP client can also add unsigned headers of its own.
fn verify_signature(s: &Seen, key_id: &str) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
    use aws_sigv4::sign::v4;

    let auth = s.header("authorization").context("missing Authorization")?;
    let signed = auth
        .split(", ")
        .find_map(|field| field.strip_prefix("SignedHeaders="))
        .context("missing SignedHeaders")?;
    let names: HashSet<_> = signed.split(';').collect();
    ensure!(
        ["host", "x-amz-date", "x-amz-target", "content-type"]
            .iter()
            .all(|h| names.contains(h)),
        "missing signed SQS header"
    );
    let date =
        jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", s.header("x-amz-date").context("missing date")?)?;
    let identity = aws_credential_types::Credentials::new(key_id, TEST_SECRET, None, None, "fixture").into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region("us-east-1")
        .name("sqs")
        .time(jiff::tz::Offset::UTC.to_timestamp(date)?.try_into()?)
        .settings(SigningSettings::default())
        .build()?
        .into();
    let mut uri = format!("https://{}{}", s.header("host").unwrap_or(&s.host), s.path);
    if let Some(query) = &s.query {
        uri.push('?');
        uri.push_str(query);
    }
    let headers = s
        .headers
        .iter()
        .filter(|(k, _)| names.contains(k.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()));
    let request = SignableRequest::new(&s.method, uri.as_str(), headers, SignableBody::Bytes(&s.body))?;
    let (instructions, _) = sign(request, &params)?.into_parts();
    ensure!(
        instructions
            .headers()
            .any(|(name, value)| name == "authorization" && value == auth),
        "SigV4 signature mismatch"
    );
    Ok(())
}

fn handle(q: &mut Queue, s: &Seen, queue_url: &str) -> Reply {
    if let Err(e) = verify_signature(s, q.expected_key_id.as_deref().unwrap_or("AKIDTEST")) {
        q.bad_auth.push(e.to_string());
    }
    let body: Value = serde_json::from_slice(&s.body).unwrap_or(Value::Null);
    if body["QueueUrl"] == OTHER {
        // The other queue is only ever polled, and stays empty.
        assert_eq!(s.header("x-amz-target"), Some("AmazonSQS.ReceiveMessage"));
        q.other_receives.send_modify(|n| *n += 1);
        return Reply {
            status: 200,
            headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
            body: ReplyBody::Slow {
                chunk: bytes::Bytes::from_static(b"{\"Messages\": []}"),
                count: 1,
                delay: Duration::from_millis(200),
            },
        };
    }
    assert_eq!(body["QueueUrl"], queue_url);
    match s.header("x-amz-target") {
        Some("AmazonSQS.ReceiveMessage") => {
            q.receives.send_modify(|n| *n += 1);
            if let Some(reply) = q.receive_reply.take() {
                return reply;
            }
            if let Some(location) = q.receive_redirect.clone() {
                return Reply::status(307).header("location", &location);
            }
            if q.receive_fails {
                let mut r = Reply::ok(
                    "{\"__type\": \"com.amazonaws.sqs#AccessDenied\", \"message\": \"account 123456789012\"}",
                )
                .header("content-type", "application/x-amz-json-1.0");
                r.status = 400;
                return r;
            }
            if q.redeliver {
                let back: Vec<(String, String)> = std::mem::take(&mut q.inflight);
                for (id, _) in back.into_iter().rev() {
                    q.next += 1;
                    let rh = format!("rh-{id}-{}", q.next);
                    q.waiting.push_front((id, rh));
                }
            }
            let batch: Vec<(String, String)> = {
                let n = q.waiting.len().min(10);
                q.waiting.drain(..n).collect()
            };
            if q.redeliver {
                q.inflight.extend(batch.iter().cloned());
            }
            let msgs: Vec<Value> = batch
                .into_iter()
                .map(|(id, rh)| {
                    let body = q.bodies.get(&id).map_or(BODY, String::as_str);
                    let mut m = json!({"MessageId": id, "ReceiptHandle": rh, "MD5OfBody": "x", "Body": body});
                    if let Some(a) = q.sys_attrs.get(&id) {
                        m["Attributes"] = a.clone();
                    }
                    if let Some(a) = q.msg_attrs.get(&id) {
                        m["MessageAttributes"] = a.clone();
                    }
                    m
                })
                .collect();
            let text = json!({"Messages": msgs}).to_string();
            if msgs.is_empty() {
                // A long poll that waits: a short delay keeps the loop from spinning.
                return Reply {
                    status: 200,
                    headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
                    body: ReplyBody::Slow {
                        chunk: bytes::Bytes::from(text),
                        count: 1,
                        delay: Duration::from_millis(200),
                    },
                };
            }
            Reply::ok(text).header("content-type", "application/x-amz-json-1.0")
        }
        Some("AmazonSQS.DeleteMessageBatch") => {
            let nudged = q.db.as_ref().is_some_and(|db| {
                let c = rusqlite::Connection::open(db).unwrap();
                c.query_row(
                    "SELECT nudged_at IS NOT NULL FROM feed_provider_state WHERE provider_id = 'q'",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false)
            });
            q.nudged_at_delete.push(nudged);
            if q.reject_deletes {
                let mut r = Reply::ok(r#"{"__type":"ServiceUnavailable","message":"private queue detail"}"#);
                r.status = 503;
                return r;
            }
            let mut ok = Vec::new();
            let mut failed = Vec::new();
            let entries = body["Entries"].as_array().cloned().unwrap_or_default();
            assert!(entries.len() <= 10, "DeleteMessageBatch takes at most 10 entries");
            for e in entries {
                let rh = e["ReceiptHandle"].as_str().unwrap().to_string();
                let id = e["Id"].as_str().unwrap().to_string();
                let msg = rh
                    .strip_prefix("rh-")
                    .and_then(|r| r.rsplit_once('-'))
                    .map(|(m, _)| m.to_string())
                    .unwrap_or_default();
                if let Some((code, sender)) = q.fail_always.get(&msg).cloned() {
                    failed.push(json!({"Id": id, "SenderFault": sender, "Code": code, "Message": "x"}));
                    q.delete_failures += 1;
                } else if q.stale_once.remove(&rh) {
                    failed.push(
                        json!({"Id": id, "SenderFault": true, "Code": "ReceiptHandleIsInvalid", "Message": "x"}),
                    );
                    q.delete_failures += 1;
                } else if q.omit_delete.remove(&rh) {
                    continue;
                } else if q.fail_delete.remove(&rh) {
                    failed.push(
                        json!({"Id": id, "SenderFault": false, "Code": "InternalError", "Message": "x"}),
                    );
                } else {
                    q.inflight.retain(|(_, r)| *r != rh);
                    q.deleted.push(rh);
                    ok.push(json!({"Id": id}));
                }
            }
            Reply::ok(json!({"Successful": ok, "Failed": failed}).to_string())
                .header("content-type", "application/x-amz-json-1.0")
        }
        other => panic!("unexpected SQS target {other:?}"),
    }
}

/// The fake SQS and a list server whose reply a test can hold during a check.
async fn servers() -> (
    TestServer,
    Arc<Mutex<Queue>>,
    Arc<Mutex<Option<CancellationToken>>>,
) {
    servers_for(QUEUE).await
}

async fn servers_for(
    queue_url: &'static str,
) -> (
    TestServer,
    Arc<Mutex<Queue>>,
    Arc<Mutex<Option<CancellationToken>>>,
) {
    let q = Arc::new(Mutex::new(Queue::default()));
    let list_gate = Arc::new(Mutex::new(None::<CancellationToken>));
    let (q2, gate) = (q.clone(), list_gate.clone());
    let srv = TestServer::start(&[SQS, LISTS], move |s: &Seen| {
        if s.host == SQS {
            // One guard for the whole request: a receive is held or counted as the test set it.
            let mut g = q2.lock().unwrap();
            if let Some(release) = g.hold_receives.clone()
                && s.header("x-amz-target") == Some("AmazonSQS.ReceiveMessage")
            {
                g.receives.send_modify(|n| *n += 1);
                return Reply {
                    status: 200,
                    headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
                    body: ReplyBody::Gated {
                        chunk: bytes::Bytes::from_static(b"{\"Messages\": []}"),
                        release,
                    },
                };
            }
            let mut reply = handle(&mut g, s, queue_url);
            if s.header("x-amz-target") == Some("AmazonSQS.DeleteMessageBatch")
                && let Some((reached, release)) = g.hold_delete.take()
                && let ReplyBody::Bytes(chunk) = reply.body
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = reached.send(());
                reply.body = ReplyBody::Gated { chunk, release };
            }
            return reply;
        }
        if let Some(release) = gate.lock().unwrap().clone() {
            return Reply {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: ReplyBody::Gated {
                    chunk: bytes::Bytes::from_static(b"a.example\nb.example\n"),
                    release,
                },
            };
        }
        Reply::ok("a.example\n")
    })
    .await;
    (srv, q, list_gate)
}

async fn core_with(srv: &TestServer, patch: Value, time: Option<picket_core::clock::ManualTime>) -> Core {
    let mut p = json!({"web": {"tls": "off"}});
    for (k, v) in patch.as_object().unwrap() {
        p[k] = v.clone();
    }
    common::start_core_with(
        Some(p),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(srv),
            time,
            ..Default::default()
        },
    )
    .await
}

async fn secrets(c: &Core) {
    for (n, v) in [("aws_id", "AKIDTEST"), ("aws_key", TEST_SECRET)] {
        let r = ui(c, Method::PUT, &format!("/secrets/{n}"))
            .json(&json!({"value": v}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }
}

/// The queue object `id` for `url`.
fn queue(id: &str, url: &str) -> Value {
    json!({"id": id, "name": id.to_uppercase(), "queue_url": url, "access_key_id": "${secret:aws_id}",
           "secret_access_key": "${secret:aws_key}"})
}

/// Provider `q` (its list at `/a.txt`), subscribed to queue `q` without a match.
fn provider(min_interval: &str, backstop: &str) -> Value {
    let mut p = subscriber("q", "q", json!([]), min_interval, backstop);
    p["config"]["url"] = json!(format!("https://{LISTS}/a.txt"));
    p
}

/// Provider `id`, subscribed to `queue` with `matches` (its own list URL).
fn subscriber(id: &str, queue: &str, matches: Value, min_interval: &str, backstop: &str) -> Value {
    json!({"id": id, "name": id.to_uppercase(), "module": "http", "config": {"url": format!("https://{LISTS}/{id}.txt")},
           "files": [{"match": "response", "feed": {"format": "plain"}}],
           "trigger": {"kind": "sqs", "queue": queue, "match": matches, "backstop": backstop, "min_interval": min_interval}})
}

/// Creates the queue object `q` for [`QUEUE`].
async fn create_queue(c: &Core) {
    save_config(c, Method::POST, "/sqs-queues", &queue("q", QUEUE)).await;
}

async fn q_i64(c: &Core, sql: &str) -> i64 {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn provider_checks(c: &Core, id: &'static str) -> i64 {
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1",
                [id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn sqs_checks_for(c: &Core, id: &'static str) -> i64 {
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1 AND cause = 'sqs'",
                [id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn sqs_checks(c: &Core) -> i64 {
    sqs_checks_for(c, "q").await
}

/// Waits until provider `id` has no check running or owed and its feed no ingest: the point to
/// clear its pacing gate or change its route or secrets at. While a nudge waits for its check the
/// poller makes no receives (feed-scheduling.md §7 Pacing), and a check that found the feed still
/// ingesting leaves the feed out and owes it another, which the provider's `min_interval` then
/// holds back for a minute: a step that needs the next receive would wait that out. Moving on only
/// from here keeps every such step on its own events, so a route change that failed to let the
/// next check run at once would fail the test rather than be waited out.
async fn quiet(c: &Core, id: &'static str, what: &str) {
    wait_until(what, || async move {
        let pending: i64 = c
            .state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT count(*) FROM feed_provider_state WHERE provider_id = ?1 AND nudged_at IS NOT NULL",
                    [id],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        pending == 0
            && c.state.feeds.owed(id).is_none()
            && !c.state.feeds.is_checking(id)
            && !c.state.feeds.is_busy(id)
    })
    .await;
}

async fn nudged(c: &Core) -> bool {
    q_i64(
        c,
        "SELECT count(*) FROM feed_provider_state WHERE provider_id = 'q' AND nudged_at IS NOT NULL",
    )
    .await
        == 1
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

async fn start(srv: &TestServer, q: &Arc<Mutex<Queue>>, patch: Value) -> Core {
    start_with_time(srv, q, patch, None).await
}

async fn start_with_time(
    srv: &TestServer,
    q: &Arc<Mutex<Queue>>,
    patch: Value,
    time: Option<picket_core::clock::ManualTime>,
) -> Core {
    let c = core_with(srv, patch, time).await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    secrets(&c).await;
    create_queue(&c).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("1m", "1h"))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the first check", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
        .await
            >= 1
            && !c.state.feeds.is_checking("q")
            && !c.state.feeds.is_busy("q")
    })
    .await;
    reloaded(&c).await;
    c
}

/// Starts core on `ManualTime`, its AWS secrets set only if `configure_secrets`, and waits for the
/// provider's first check.
async fn start_manual(
    srv: &TestServer,
    q: &Arc<Mutex<Queue>>,
    patch: Value,
    time: picket_core::clock::ManualTime,
    configure_secrets: bool,
) -> Core {
    let c = core_with(srv, patch, Some(time)).await;
    q.lock().unwrap().db = Some(c.dir.path().join("core.db"));
    if configure_secrets {
        secrets(&c).await;
    }
    create_queue(&c).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("1m", "1h"))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::CREATED, "{}", r.text().await.unwrap());
    wait_until("the first check", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
        .await
            >= 1
            && !c.state.feeds.is_checking("q")
            && !c.state.feeds.is_busy("q")
    })
    .await;
    reloaded(&c).await;
    c
}

/// Moves the clock on until `done`: past any backoff the poller is in, or enters meanwhile.
async fn advance_until<F: Future<Output = bool>>(
    time: &picket_core::clock::ManualTime,
    what: &str,
    mut done: impl FnMut() -> F,
) {
    // Far fewer than the 12 steps that would end the UI's session (an hour idle).
    for _ in 0..8 {
        time.advance(picket_core::feeds::sqs::MAX_BACKOFF);
        if common::wait::poll_within(Duration::from_secs(3), &mut done).await {
            return;
        }
    }
    panic!("not reached: {what}");
}

/// Whether a receive of `q` beyond the `allowed` next ones starts within `time`.
async fn polls_on(q: &Mutex<Queue>, allowed: usize, time: Duration) -> bool {
    let from = *q.lock().unwrap().receives.borrow();
    common::wait::poll_within(time, || async {
        *q.lock().unwrap().receives.borrow() > from + allowed
    })
    .await
}

async fn edit_provider(c: &Core, f: impl FnOnce(&mut Value)) {
    edit(c, "/feed-providers/q", f).await;
}

/// Edits queue `q`.
async fn edit_queue(c: &Core, f: impl FnOnce(&mut Value)) {
    edit(c, "/sqs-queues/q", f).await;
}

async fn edit(c: &Core, path: &str, f: impl FnOnce(&mut Value)) {
    let r = client()
        .get(common::feeds::url(c, path))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    let mut p: Value = r.json().await.unwrap();
    f(&mut p);
    let r = ui(c, Method::PUT, path).json(&p).send().await.unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::OK, "{}", r.text().await.unwrap());
}

/// The feed watcher has finished applying the last committed edit, including the poller sync.
async fn reloaded(c: &Core) {
    let generation = *c.state.config.subscribe().borrow();
    let mut seen = c.state.feeds.config_seen().subscribe();
    wait_signal(
        format!("feed configuration generation {generation}"),
        seen.wait_for(|n| *n >= generation),
    )
    .await;
}

/// Messages counted in queue `q`'s state.
async fn messages(c: &Core) -> i64 {
    q_i64(
        c,
        "SELECT coalesce((SELECT received FROM sqs_queue_state WHERE queue_id = 'q'), 0)",
    )
    .await
}

/// Lets the pending nudge's check run (min_interval holds it back) and waits until it is served.
async fn serve_nudge(c: &Core) {
    wait_until("the nudge", || async { nudged(c).await }).await;
    c.state.feeds.clear_last_check("q");
    wait_until("the nudge's check", || async {
        !nudged(c).await && !c.state.feeds.is_checking("q")
    })
    .await;
}

/// Queue `q`'s stored state, as its status shows it, with its recent ids.
async fn trigger_state(c: &Core) -> Value {
    let (mut v, recent): (Value, String) = c
        .state
        .db
        .read(|db| {
            let state = picket_core::feeds::sqs::load_state(db, "q")?.unwrap();
            let recent: String = db.query_row(
                "SELECT recent_ids_json FROM sqs_queue_state WHERE queue_id = 'q'",
                [],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((serde_json::to_value(state)?, recent))
        })
        .await
        .unwrap();
    v["recent_ids"] = serde_json::from_str(&recent).unwrap();
    v
}

/// A loopback proxy with one fixed target. Only this proxy knows the target's port.
async fn socks_fixture(
    target: std::net::SocketAddr,
    auth: Option<(&'static str, &'static str)>,
) -> (std::net::SocketAddr, impl Future<Output = ()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let server = tokio::spawn(async move {
        let mut tunnels = tokio::task::JoinSet::new();
        loop {
            let (mut client, _) = tokio::select! {
                _ = shutdown.cancelled() => break,
                Some(done) = tunnels.join_next() => { done.unwrap(); continue; },
                conn = listener.accept() => conn.unwrap(),
            };
            let shutdown = shutdown.clone();
            tunnels.spawn(async move {
                let tunnel = async {
                    let method = if auth.is_some() { 2 } else { 0 };
                    let mut hello = [0; 3];
                    client.read_exact(&mut hello).await?;
                    assert_eq!(hello, [5, 1, method]);
                    client.write_all(&[5, method]).await?;
                    if let Some((user, password)) = auth {
                        assert_eq!(client.read_u8().await?, 1);
                        let mut username = vec![0; client.read_u8().await? as usize];
                        client.read_exact(&mut username).await?;
                        let mut supplied = vec![0; client.read_u8().await? as usize];
                        client.read_exact(&mut supplied).await?;
                        let ok = username == user.as_bytes() && supplied == password.as_bytes();
                        client.write_all(&[1, u8::from(!ok)]).await?;
                        if !ok {
                            return Ok(());
                        }
                    }
                    let mut request = [0; 4];
                    client.read_exact(&mut request).await?;
                    assert_eq!(request, [5, 1, 0, 3], "the proxy resolves the destination name");
                    let mut name = vec![0; client.read_u8().await? as usize];
                    client.read_exact(&mut name).await?;
                    assert!(name == SQS.as_bytes() || name == LISTS.as_bytes());
                    assert_eq!(client.read_u16().await?, 443);
                    let mut upstream = TcpStream::connect(target).await?;
                    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                    Ok::<_, std::io::Error>(())
                };
                tokio::select! {
                    _ = shutdown.cancelled() => {}
                    _ = tunnel => {}
                }
            });
        }
        drop(listener);
        while let Some(done) = tunnels.join_next().await {
            done.unwrap();
        }
    });
    (address, async move {
        stop.cancel();
        server.await.unwrap();
    })
}

async fn save_config(c: &Core, method: Method, path: &str, body: &Value) {
    let response = ui(c, method, path).json(body).send().await.unwrap();
    let status = response.status();
    assert!(
        status.is_success(),
        "{path}: {status} {}",
        response.text().await.unwrap()
    );
}

mod connect_proxy;
mod mtls_tunnel;
mod payloads;
mod proxy_routes;
mod receives;
mod schedule_writes;
mod subscribers;
mod trigger_edits;
