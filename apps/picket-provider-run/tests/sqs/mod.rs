//! Integration tests for SQS-triggered `collect` against a dedicated local SQS-compatible test
//! queue (`sqs.us-east-1.amazonaws.com`) with SigV4 signature verification, plus interval-based
//! `collect --every` regression coverage.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use jiff::Timestamp;
use picket_core::clock::ManualTime;
use picket_download::testkit::{SqsPayloadTestModule, SqsPayloadTestState};
use picket_provider_run::{Cli, Runner};
use picket_provider_sdk::download::SqsAttribute;
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::{Body, exported, modules, proxy, run, s, write_json};

const SQS_HOST: &str = "sqs.us-east-1.amazonaws.com";
const LISTS_HOST: &str = "lists.example";
const AUTH_HOST: &str = "auth.example";
const TEST_QUEUE_URL: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/provider-run-test";
const TEST_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
const TEST_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

/// A dedicated local test queue implementing the AWS SQS JSON protocol (`ReceiveMessage` and
/// `DeleteMessageBatch`) with SigV4 verification.
struct TestQueue {
    waiting: VecDeque<(String, String, String)>,
    sys_attrs: HashMap<String, Value>,
    msg_attrs: HashMap<String, Value>,
    deleted: Vec<String>,
    fail_delete_once: HashSet<String>,
    stale_delete_once: HashSet<String>,
    reject_deletes: bool,
    redeliver: bool,
    inflight: Vec<(String, String, String)>,
    receive_fails: bool,
    receives: watch::Sender<usize>,
    /// Whether SQLite had a nudge for the messages when each delete arrived.
    nudged_at_delete: Vec<bool>,
    /// The last nudge's number at the last delete.
    nudge_seq: i64,
    bad_auth: Vec<String>,
    db: Option<PathBuf>,
    next_seq: u32,
    hold_delete: Option<(oneshot::Sender<()>, CancellationToken)>,
}

impl Default for TestQueue {
    fn default() -> Self {
        Self {
            waiting: VecDeque::new(),
            sys_attrs: HashMap::new(),
            msg_attrs: HashMap::new(),
            deleted: Vec::new(),
            fail_delete_once: HashSet::new(),
            stale_delete_once: HashSet::new(),
            reject_deletes: false,
            redeliver: false,
            inflight: Vec::new(),
            receive_fails: false,
            receives: watch::channel(0).0,
            nudged_at_delete: Vec::new(),
            nudge_seq: 0,
            bad_auth: Vec::new(),
            db: None,
            next_seq: 0,
            hold_delete: None,
        }
    }
}

impl TestQueue {
    fn push(&mut self, id: &str, body: &str) -> String {
        self.next_seq += 1;
        let receipt = format!("rh-{id}-{}", self.next_seq);
        self.waiting
            .push_back((id.to_owned(), receipt.clone(), body.to_owned()));
        receipt
    }
}

fn verify_signature(seen: &Seen) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
    use aws_sigv4::sign::v4;

    let auth = seen.header("authorization").context("missing Authorization")?;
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
    let date = jiff::civil::DateTime::strptime(
        "%Y%m%dT%H%M%SZ",
        seen.header("x-amz-date").context("missing x-amz-date")?,
    )?;
    let identity =
        aws_credential_types::Credentials::new(TEST_KEY_ID, TEST_SECRET_KEY, None, None, "test").into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region("us-east-1")
        .name("sqs")
        .time(jiff::tz::Offset::UTC.to_timestamp(date)?.try_into()?)
        .settings(SigningSettings::default())
        .build()?
        .into();
    let mut uri = format!(
        "https://{}{}",
        seen.header("host").unwrap_or(&seen.host),
        seen.path
    );
    if let Some(query) = &seen.query {
        uri.push('?');
        uri.push_str(query);
    }
    let headers = seen
        .headers
        .iter()
        .filter(|(k, _)| names.contains(k.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()));
    let request = SignableRequest::new(
        &seen.method,
        uri.as_str(),
        headers,
        SignableBody::Bytes(&seen.body),
    )?;
    let (instructions, _) = sign(request, &params)?.into_parts();
    ensure!(
        instructions
            .headers()
            .any(|(name, value)| name == "authorization" && value == auth),
        "SigV4 signature mismatch"
    );
    Ok(())
}

fn handle_sqs_receive(q: &mut TestQueue) -> Reply {
    q.receives.send_modify(|n| *n += 1);
    if q.receive_fails {
        let mut r = Reply::ok(
            r#"{"__type": "com.amazonaws.sqs#AccessDenied", "message": "PRIVATE-SQS-DETAIL-123456789012"}"#,
        )
        .header("content-type", "application/x-amz-json-1.0");
        r.status = 400;
        return r;
    }
    if q.redeliver {
        let back = std::mem::take(&mut q.inflight);
        for (id, _, msg_body) in back.into_iter().rev() {
            q.next_seq += 1;
            let rh = format!("rh-{id}-{}", q.next_seq);
            q.waiting.push_front((id, rh, msg_body));
        }
    }
    let n = q.waiting.len().min(10);
    let batch: Vec<_> = q.waiting.drain(..n).collect();
    if q.redeliver {
        q.inflight.extend(batch.iter().cloned());
    }
    let msgs: Vec<Value> = batch
        .into_iter()
        .map(|(id, rh, msg_body)| {
            let mut m = json!({"MessageId": id, "ReceiptHandle": rh, "MD5OfBody": "x", "Body": msg_body});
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
        return Reply {
            status: 200,
            headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
            body: ReplyBody::Slow {
                chunk: bytes::Bytes::from(text),
                count: 1,
                delay: Duration::from_millis(40),
            },
        };
    }
    Reply::ok(text).header("content-type", "application/x-amz-json-1.0")
}

fn handle_sqs_delete(q: &mut TestQueue, body: &Value) -> Reply {
    // A check can have used the nudge up by now: its number tells that there was one.
    let (pending, seq) = q.db.as_ref().map_or((false, 0), |db| {
        let c = rusqlite::Connection::open(db).unwrap();
        c.query_row(
            "SELECT nudged_at IS NOT NULL, nudge_seq FROM provider WHERE id = 1",
            [],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?)),
        )
        .unwrap_or_default()
    });
    q.nudged_at_delete.push(pending || seq > q.nudge_seq);
    q.nudge_seq = seq;
    let mut reply = if q.reject_deletes {
        let mut r = Reply::ok(r#"{"__type":"ServiceUnavailable","message":"PRIVATE-DELETE-DETAIL"}"#)
            .header("content-type", "application/x-amz-json-1.0");
        r.status = 503;
        r
    } else {
        delete_batch_reply(q, body)
    };
    if let Some((reached, release)) = q.hold_delete.take()
        && let ReplyBody::Bytes(chunk) = reply.body
    {
        let _ = reached.send(());
        reply.body = ReplyBody::Gated { chunk, release };
    }
    reply
}

fn delete_batch_reply(q: &mut TestQueue, body: &Value) -> Reply {
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    let entries = body["Entries"].as_array().cloned().unwrap_or_default();
    assert!(entries.len() <= 10);
    for entry in entries {
        let rh = entry["ReceiptHandle"].as_str().unwrap().to_owned();
        let id = entry["Id"].as_str().unwrap().to_owned();
        if q.stale_delete_once.remove(&rh) {
            failed.push(json!({
                "Id": id,
                "SenderFault": true,
                "Code": "ReceiptHandleIsInvalid",
                "Message": "stale"
            }));
        } else if q.fail_delete_once.remove(&rh) {
            failed.push(json!({
                "Id": id,
                "SenderFault": false,
                "Code": "InternalError",
                "Message": "transient"
            }));
        } else {
            q.inflight.retain(|(_, r, _)| *r != rh);
            q.deleted.push(rh);
            ok.push(json!({"Id": id}));
        }
    }
    Reply::ok(json!({"Successful": ok, "Failed": failed}).to_string())
        .header("content-type", "application/x-amz-json-1.0")
}

fn handle_sqs(q: &mut TestQueue, seen: &Seen) -> Reply {
    if let Err(e) = verify_signature(seen) {
        q.bad_auth.push(e.to_string());
    }
    let body: Value = serde_json::from_slice(&seen.body).unwrap_or(Value::Null);
    assert_eq!(body["QueueUrl"], TEST_QUEUE_URL);
    match seen.header("x-amz-target") {
        Some("AmazonSQS.ReceiveMessage") => handle_sqs_receive(q),
        Some("AmazonSQS.DeleteMessageBatch") => handle_sqs_delete(q, &body),
        other => panic!("unexpected SQS target {other:?}"),
    }
}

async fn start_servers(
    body: Body,
    auth_hits: Option<Arc<Mutex<u32>>>,
) -> (TestServer, Arc<Mutex<TestQueue>>) {
    let q = Arc::new(Mutex::new(TestQueue::default()));
    let q2 = Arc::clone(&q);
    let srv = TestServer::start(&[SQS_HOST, LISTS_HOST, AUTH_HOST], move |seen: &Seen| {
        if seen.host == SQS_HOST {
            let mut guard = q2.lock().unwrap();
            return handle_sqs(&mut guard, seen);
        }
        if seen.host == AUTH_HOST {
            if let Some(hits) = &auth_hits {
                let mut n = hits.lock().unwrap();
                *n += 1;
                return Reply::ok(format!("ok-{n}"));
            }
            return Reply::ok("ok");
        }
        let (text, etag) = body.lock().unwrap().clone();
        if seen.header("if-none-match") == Some(etag.as_str()) {
            return Reply::status(304).header("etag", &etag);
        }
        Reply::ok(text).header("etag", &etag)
    })
    .await;
    (srv, q)
}

fn sqs_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("PICKET_SECRET_AWS_ID", TEST_KEY_ID),
        ("PICKET_SECRET_AWS_KEY", TEST_SECRET_KEY),
    ]
}

fn runner_with_time(
    srv: &TestServer,
    mods: picket_core::modules::Catalogues,
    env: &[(&str, &str)],
    time: ManualTime,
) -> Runner {
    let env: BTreeMap<String, OsString> = env.iter().map(|(k, v)| ((*k).to_owned(), (*v).into())).collect();
    Runner::new(mods)
        .with_http_options(picket_download::testkit::http_options(srv))
        .with_env(Arc::new(move |k| env.get(k).cloned()))
        .with_time(time)
}

#[derive(Clone, Default)]
struct SharedOut(Arc<Mutex<Vec<u8>>>);

impl SharedOut {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for SharedOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct RunningCollect {
    shutdown: CancellationToken,
    out: SharedOut,
    handle: tokio::task::JoinHandle<Result<(), String>>,
}

impl RunningCollect {
    async fn stop(self) -> String {
        self.shutdown.cancel();
        let res = tokio::time::timeout(Duration::from_secs(10), self.handle)
            .await
            .expect("collect did not stop on shutdown")
            .unwrap();
        let text = self.out.text();
        assert!(res.is_ok(), "collect failed: {res:?}\n{text}");
        text
    }
}

fn spawn_collect(r: Runner, args: &[&str]) -> RunningCollect {
    let cli =
        Cli::try_parse_from(std::iter::once("picket-provider-run").chain(args.iter().copied())).unwrap();
    let shutdown = r.shutdown();
    let out = SharedOut::default();
    let mut writer = out.clone();
    let handle = tokio::spawn(async move {
        r.run(cli.command, &mut writer)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    RunningCollect {
        shutdown,
        out,
        handle,
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if cond() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_receives(q: &Mutex<TestQueue>, target: usize) {
    let mut rx = q.lock().unwrap().receives.subscribe();
    tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|n| *n >= target))
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {target} SQS receives"))
        .unwrap();
}

async fn advance_until(time: &ManualTime, step: Duration, what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..20 {
        if cond() {
            return;
        }
        time.advance(step);
        let until = tokio::time::Instant::now() + Duration::from_millis(150);
        while tokio::time::Instant::now() < until {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    panic!("not reached: {what}");
}

fn run_count(db: &Path) -> i64 {
    let Ok(c) = rusqlite::Connection::open(db) else {
        return 0;
    };
    c.query_row("SELECT count(*) FROM runs", [], |r| r.get(0))
        .unwrap_or(0)
}

fn has_nudge(db: &Path) -> bool {
    let Ok(c) = rusqlite::Connection::open(db) else {
        return false;
    };
    c.query_row(
        "SELECT nudged_at IS NOT NULL FROM provider WHERE id = 1",
        [],
        |r| r.get(0),
    )
    .unwrap_or(false)
}

fn base_sqs_cfg(matches: Value, min_interval: &str, backstop: &str) -> Value {
    json!({
        "config": {"url": format!("https://{LISTS_HOST}/list.txt")},
        "files": [{"file": "response", "format": "plain"}],
        "sqs": {
            "queue_url": TEST_QUEUE_URL,
            "access_key_id": "${secret:aws_id}",
            "secret_access_key": "${secret:aws_key}",
            "match": matches,
            "min_interval": min_interval,
            "backstop": backstop
        }
    })
}

/// Acceptance criteria 1, 2, 5: matching messages (including SNS notifications) trigger a
/// download subject to `min_interval`, unmatched and unreadable messages do not, SQLite records
/// pending triggers before messages are deleted, redelivered IDs do not re-trigger, and no
/// message bodies or AWS secrets leak into output or SQLite.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_matching_unmatched_min_interval_sns_and_dedup() {
    let body: Body = Arc::new(Mutex::new(("a.example\n".into(), "\"1\"".into())));
    let (srv, q) = start_servers(Arc::clone(&body), None).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    q.lock().unwrap().db = Some(db.clone());
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &base_sqs_cfg(json!([{"path": "$.list", "is": "== \"domains\""}]), "2m", "1h"),
    );
    let time = ManualTime::new();
    let r = runner_with_time(&srv, modules(), &sqs_env(), time.clone());
    let proc = spawn_collect(
        r,
        &["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)],
    );

    // Initial check runs at startup.
    wait_until("initial check", || run_count(&db) == 1).await;

    // Unmatched JSON and unreadable non-JSON messages are deleted and trigger no download.
    *body.lock().unwrap() = ("a.example\nb.example\n".into(), "\"2\"".into());
    {
        let mut g = q.lock().unwrap();
        g.push("m-other", r#"{"list": "other", "note": "SECRET-UNMATCHED-BODY"}"#);
        g.push("m-bad", "not-json SECRET-UNREADABLE-BODY");
    }
    wait_until("unmatched messages deleted", || {
        q.lock().unwrap().deleted.len() == 2
    })
    .await;
    let receives = *q.lock().unwrap().receives.borrow();
    wait_receives(&q, receives + 2).await;
    assert_eq!(run_count(&db), 1, "unmatched messages must not trigger downloads");
    assert!(!has_nudge(&db));
    assert_eq!(q.lock().unwrap().nudged_at_delete, [false]);

    // Matching message: SQLite records the pending trigger before SQS deletion, and `min_interval`
    // holds the download back until 2 minutes have elapsed.
    q.lock()
        .unwrap()
        .push("m-match", r#"{"list": "domains", "token": "SECRET-MATCH-BODY"}"#);
    wait_until("matching message deleted", || {
        q.lock().unwrap().deleted.len() == 3
    })
    .await;
    assert_eq!(
        q.lock().unwrap().nudged_at_delete,
        [false, true],
        "pending trigger must be durable in SQLite before DeleteMessageBatch"
    );
    assert!(has_nudge(&db));

    // Only 1 minute elapsed (< 2m min_interval): still held back.
    time.advance(Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(run_count(&db), 1, "min_interval must hold the triggered check");

    // Another 1 minute elapsed (= 2m min_interval): triggered check runs and clears nudge.
    time.advance(Duration::from_secs(60));
    wait_until("sqs-triggered download", || {
        run_count(&db) == 2 && !has_nudge(&db)
    })
    .await;

    // Redelivered message ID: deleted without triggering another check.
    let receives = *q.lock().unwrap().receives.borrow();
    q.lock().unwrap().push("m-match", r#"{"list": "domains"}"#);
    wait_until("redelivery deleted", || q.lock().unwrap().deleted.len() == 4).await;
    wait_receives(&q, receives + 2).await;
    time.advance(Duration::from_secs(5 * 60));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(run_count(&db), 2, "redelivered message id must not re-trigger");

    // SNS notification wrapper: since > min_interval already passed, triggers immediately.
    *body.lock().unwrap() = ("a.example\nb.example\nc.example\n".into(), "\"3\"".into());
    q.lock().unwrap().push(
        "m-sns",
        &json!({"Type": "Notification", "Message": r#"{"list":"domains"}"#}).to_string(),
    );
    wait_until("SNS-triggered download", || {
        run_count(&db) == 3 && !has_nudge(&db)
    })
    .await;

    let out = proc.stop().await;
    assert!(out.contains("sqs route: direct"), "{out}");
    assert!(
        q.lock().unwrap().bad_auth.is_empty(),
        "{:?}",
        q.lock().unwrap().bad_auth
    );

    let export_runner = runner_with_time(&srv, modules(), &sqs_env(), time.clone());
    let lines: Vec<String> = exported(&export_runner, &db, "response", &[])
        .await
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    assert_eq!(lines, ["a.example", "b.example", "c.example"]);

    // Neither output nor SQLite retains message bodies or AWS secrets.
    for secret in [
        "SECRET-UNMATCHED-BODY",
        "SECRET-UNREADABLE-BODY",
        "SECRET-MATCH-BODY",
        TEST_SECRET_KEY,
    ] {
        assert!(!out.contains(secret), "output leaked {secret}");
    }
    let _ = rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
    let bytes = std::fs::read(&db).unwrap();
    for secret in [
        "SECRET-UNMATCHED-BODY",
        "SECRET-UNREADABLE-BODY",
        "SECRET-MATCH-BODY",
        TEST_SECRET_KEY,
    ] {
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "SQLite file leaked {secret}"
        );
    }
}

/// Acceptance criterion 2: restarting between recording a pending trigger and running its check
/// (both after delete on an empty queue and before delete with redelivery) never loses the check
/// and never triggers twice on redelivery.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_restart_preserves_pending_trigger_and_deduplicates_redelivery() {
    let body: Body = Arc::new(Mutex::new(("v1.example\n".into(), "\"1\"".into())));
    let (srv, q) = start_servers(Arc::clone(&body), None).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    q.lock().unwrap().db = Some(db.clone());
    let cfg = write_json(dir.path(), "cfg.json", &base_sqs_cfg(json!([]), "2m", "1h"));
    let collect_args = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];

    // Part A: message recorded and deleted while waiting on `min_interval`, then process stops
    // leaving an empty queue.
    let time = ManualTime::new();
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &collect_args,
    );
    wait_until("initial check", || run_count(&db) == 1).await;

    *body.lock().unwrap() = ("v1.example\nv2.example\n".into(), "\"2\"".into());
    q.lock().unwrap().push("m-after-del", r#"{"ok": true}"#);
    wait_until("m-after-del deleted", || q.lock().unwrap().deleted.len() == 1).await;
    assert_eq!(q.lock().unwrap().nudged_at_delete, [true]);
    assert!(has_nudge(&db));
    assert_eq!(run_count(&db), 1);

    // Stop before `min_interval` elapses. Queue is now empty.
    proc.stop().await;
    assert!(
        has_nudge(&db),
        "pending trigger must remain in SQLite across shutdown"
    );

    // Restart with clock past `min_interval`: pending check runs even with an empty queue.
    time.advance(Duration::from_secs(2 * 60));
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &collect_args,
    );
    wait_until("recovered check after restart", || {
        run_count(&db) == 2 && !has_nudge(&db)
    })
    .await;

    // Part B: stop AFTER SQLite commits pending trigger + recent id, BEFORE delete succeeds.
    *body.lock().unwrap() = ("v1.example\nv2.example\nv3.example\n".into(), "\"3\"".into());
    let release_delete = CancellationToken::new();
    let (reached_tx, reached_rx) = oneshot::channel();
    {
        let mut g = q.lock().unwrap();
        g.reject_deletes = true;
        g.redeliver = true;
        g.hold_delete = Some((reached_tx, release_delete.clone()));
        g.push("m-before-del", r#"{"ok": true}"#);
    }
    tokio::time::timeout(Duration::from_secs(15), reached_rx)
        .await
        .expect("timed out waiting for first DeleteMessageBatch")
        .unwrap();
    assert!(
        has_nudge(&db),
        "nudge must already be committed when delete is sent"
    );
    assert_eq!(q.lock().unwrap().deleted.len(), 1, "m-before-del not deleted yet");

    // Stop while delete is in flight and unblock the server.
    release_delete.cancel();
    proc.stop().await;
    q.lock().unwrap().reject_deletes = false;

    // Restart past `min_interval`: check #3 runs from SQLite nudge, and redelivered `m-before-del`
    // is deleted without causing a 4th check.
    time.advance(Duration::from_secs(2 * 60));
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &collect_args,
    );
    wait_until("check #3 and redelivery deleted", || {
        run_count(&db) == 3
            && !has_nudge(&db)
            && q.lock()
                .unwrap()
                .deleted
                .iter()
                .any(|rh| rh.starts_with("rh-m-before-del-"))
    })
    .await;
    time.advance(Duration::from_secs(5 * 60));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        run_count(&db),
        3,
        "redelivered message must not trigger a duplicate check"
    );
    proc.stop().await;

    let export_runner = runner_with_time(&srv, modules(), &sqs_env(), time);
    let lines: Vec<String> = exported(&export_runner, &db, "response", &[])
        .await
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    assert_eq!(lines, ["v1.example", "v2.example", "v3.example"]);
}

/// Custom download module that fetches a plain list AND schedules a recurring `upkeep`
/// maintenance task, to verify backstop checks and maintenance continue when SQS is idle.
struct MaintainedList;

#[async_trait::async_trait]
impl picket_download::DownloadModule for MaintainedList {
    fn id(&self) -> &'static str {
        "maintained_list"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, cfg: &Value) -> String {
        cfg["url"].as_str().unwrap_or_default().to_owned()
    }
    fn fixed_file(&self) -> Option<&'static str> {
        Some("response")
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Ok(picket_download::Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &picket_download::Ctx,
        cfg: &Value,
        _: Option<&Value>,
        feeds: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        use picket_download::store::Schedule;
        let store = ctx.store();
        // Seed the recurring upkeep task once, due 15 minutes after the initial check.
        if store
            .tasks()
            .await
            .map_err(|e| picket_download::CheckError::Failed(e.into()))?
            .is_empty()
        {
            store
                .schedule(
                    "upkeep",
                    Schedule::once(ctx.now + jiff::SignedDuration::from_mins(15)),
                )
                .await
                .map_err(|e| picket_download::CheckError::Failed(e.into()))?;
        }
        let url = picket_download::http::check_url(cfg["url"].as_str().unwrap_or_default())
            .map_err(|e| picket_download::CheckError::Failed(anyhow::anyhow!(e)))?;
        let resp = ctx.http.send(picket_download::Req::get(url)).await?;
        let version = picket_download::http::etag_of(&resp).unwrap_or_default();
        let file = ctx.stage(resp).await?;
        let bytes = file.size();
        let outcome = picket_download::CheckOutcome::Changed {
            updated_at: ctx.now,
            version,
            state: Value::Null,
            change_times: vec![],
            bytes,
            file,
            method: "get",
        };
        let files = vec![(feeds[0].file.clone(), Ok(outcome))];
        Ok(picket_download::ProviderCheck {
            state: json!({}),
            files,
            listing: None,
        })
    }
    async fn maintain(&self, ctx: &picket_download::Ctx, cfg: &Value, task: &str) -> anyhow::Result<()> {
        use picket_download::store::Schedule;
        anyhow::ensure!(task == "upkeep", "unknown task {task:?}");
        let url = picket_download::http::check_url(cfg["upkeep_url"].as_str().unwrap_or_default())
            .map_err(anyhow::Error::msg)?;
        let _ = ctx
            .http
            .send(picket_download::Req::get(url))
            .await?
            .bytes_limited(1024)
            .await?;
        ctx.store()
            .schedule(
                "upkeep",
                Schedule::once(ctx.now + jiff::SignedDuration::from_mins(20)),
            )
            .await?;
        Ok(())
    }
}

/// Acceptance criterion 3: backstop checks and scheduled maintenance continue when the queue is
/// idle (and even while SQS receives are failing), and SQS resumes once it recovers.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_idle_queue_runs_backstop_and_maintenance_and_recovers_from_receive_errors() {
    let body: Body = Arc::new(Mutex::new(("idle1.example\n".into(), "\"1\"".into())));
    let auth_hits = Arc::new(Mutex::new(0u32));
    let (srv, q) = start_servers(Arc::clone(&body), Some(Arc::clone(&auth_hits))).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    q.lock().unwrap().db = Some(db.clone());
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": {
                "url": format!("https://{LISTS_HOST}/list.txt"),
                "upkeep_url": format!("https://{AUTH_HOST}/upkeep")
            },
            "files": [{"file": "response", "format": "plain"}],
            "sqs": {
                "queue_url": TEST_QUEUE_URL,
                "access_key_id": "${secret:aws_id}",
                "secret_access_key": "${secret:aws_key}",
                "min_interval": "2m",
                "backstop": "1h"
            }
        }),
    );
    let mut mods = modules();
    Arc::make_mut(&mut mods.downloads)
        .register(Arc::new(MaintainedList))
        .unwrap();
    let time = ManualTime::new();
    let proc = spawn_collect(
        runner_with_time(&srv, mods, &sqs_env(), time.clone()),
        &[
            "collect",
            "--module",
            "maintained_list",
            "--config",
            s(&cfg),
            "--db",
            s(&db),
        ],
    );

    // Initial check runs at t0.
    wait_until("initial check", || run_count(&db) == 1).await;
    assert_eq!(*auth_hits.lock().unwrap(), 0);

    // t0 + 15m: first scheduled maintenance runs while queue is idle.
    time.advance(Duration::from_secs(15 * 60));
    wait_until("first maintenance run", || *auth_hits.lock().unwrap() == 1).await;
    assert_eq!(run_count(&db), 1);

    // t0 + 35m: second scheduled maintenance runs while queue is idle.
    time.advance(Duration::from_secs(20 * 60));
    wait_until("second maintenance run", || *auth_hits.lock().unwrap() == 2).await;
    assert_eq!(run_count(&db), 1);

    // SQS fails with HTTP 400 AccessDenied; backstop at t0 + 60m still runs on time.
    q.lock().unwrap().receive_fails = true;
    wait_until("receive failure reported", || {
        proc.out
            .text()
            .contains("sqs: receive failed: SQS answered HTTP 400 (AccessDenied)")
    })
    .await;
    *body.lock().unwrap() = ("idle1.example\nbackstop.example\n".into(), "\"2\"".into());
    time.advance(Duration::from_secs(25 * 60));
    wait_until("backstop check while SQS failing", || run_count(&db) == 2).await;

    // SQS recovers: backoff clears, matching message triggers check #3.
    *body.lock().unwrap() = (
        "idle1.example\nbackstop.example\nrecovered.example\n".into(),
        "\"3\"".into(),
    );
    {
        let mut g = q.lock().unwrap();
        g.receive_fails = false;
        g.push("m-rec", r#"{"recovered": true}"#);
    }
    advance_until(&time, Duration::from_secs(5 * 60), "recovered SQS check", || {
        // On a slow machine the backstop's check can come before the recovery.
        run_count(&db) >= 3 && proc.out.text().contains("sqs: receive recovered")
    })
    .await;

    let out = proc.stop().await;
    assert!(out.contains("maintenance upkeep: ok"), "{out}");
    assert!(
        !out.contains("PRIVATE-SQS-DETAIL-123456789012"),
        "SQS error message leaked free-text response body: {out}"
    );
}

/// Core's retry invariants in the runner: a DB storage failure prevents deletion until SQLite
/// recovers, and transient or stale delete failures retry until the message is deleted.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_storage_failure_skips_delete_and_delete_failures_retry() {
    let body: Body = Arc::new(Mutex::new(("one.example\n".into(), "\"1\"".into())));
    let (srv, q) = start_servers(Arc::clone(&body), None).await;
    q.lock().unwrap().redeliver = true;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    q.lock().unwrap().db = Some(db.clone());
    let cfg = write_json(dir.path(), "cfg.json", &base_sqs_cfg(json!([]), "2m", "1d"));
    let time = ManualTime::new();
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)],
    );
    wait_until("initial check", || run_count(&db) == 1).await;

    // Simulate a SQLite failure when recording `nudged_at`: the message must NOT be deleted.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_nudge BEFORE UPDATE OF nudged_at ON provider
             WHEN NEW.nudged_at IS NOT NULL
             BEGIN SELECT RAISE(FAIL, 'simulated sqlite write failure'); END;",
        )
        .unwrap();
    q.lock().unwrap().push("m-db-fail", r#"{"ok": true}"#);
    advance_until(&time, Duration::from_secs(5), "SQLite failure diagnostic", || {
        proc.out.text().contains("sqs: cannot record pending trigger")
    })
    .await;
    let receives_after_err = *q.lock().unwrap().receives.borrow();
    advance_until(
        &time,
        Duration::from_secs(5),
        "retried receive after storage failure",
        || *q.lock().unwrap().receives.borrow() > receives_after_err,
    )
    .await;
    assert!(
        q.lock().unwrap().deleted.is_empty(),
        "must not delete SQS message when SQLite commit fails"
    );
    assert!(!has_nudge(&db));

    // Recover SQLite: message is persisted and deleted.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("DROP TRIGGER fail_nudge;")
        .unwrap();
    advance_until(
        &time,
        Duration::from_secs(5 * 60),
        "m-db-fail persisted, deleted, and checked",
        || run_count(&db) >= 2 && !q.lock().unwrap().deleted.is_empty(),
    )
    .await;

    // Transient delete failure (`SenderFault: false`) and stale receipt handle (`SenderFault: true`)
    // both recover via Core's `Pending` retry logic.
    {
        let mut g = q.lock().unwrap();
        let rh1 = g.push("m-retry", r#"{"ok": true}"#);
        g.fail_delete_once.insert(rh1);
        let rh2 = g.push("m-stale", r#"{"ok": true}"#);
        g.stale_delete_once.insert(rh2);
    }
    advance_until(
        &time,
        Duration::from_secs(5 * 60),
        "both failed deletes retried and succeeded",
        || {
            let g = q.lock().unwrap();
            g.deleted.iter().any(|r| r.starts_with("rh-m-retry-"))
                && g.deleted.iter().any(|r| r.starts_with("rh-m-stale-"))
                && run_count(&db) >= 3
                // The queue records a delete before the runner has read the reply.
                && proc.out.text().contains("sqs: deletes recovered")
        },
    )
    .await;

    let out = proc.stop().await;
    assert!(out.contains("sqs: delete failed:"), "{out}");
}

/// Validation rules, `--every` conflict, `check` ignoring `sqs`, SQS through `sqs.proxy`, and
/// existing interval-based `collect --every` without SQS (acceptance criterion 4).
#[tokio::test(flavor = "multi_thread")]
async fn sqs_validation_proxy_and_interval_collect() {
    let body: Body = Arc::new(Mutex::new(("p1.example\n".into(), "\"1\"".into())));
    let (srv, q) = start_servers(Arc::clone(&body), None).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");

    // 1. Validation failures and `--every` + `sqs` conflict.
    let bad_cases: &[(&str, Value, &[&str], &str)] = &[
        (
            "bad-url.json",
            json!({
                "config": {"url": format!("https://{LISTS_HOST}/list.txt")},
                "sqs": {
                    "queue_url": "https://evil.example/123456789012/q",
                    "access_key_id": TEST_KEY_ID,
                    "secret_access_key": "${secret:aws_key}"
                }
            }),
            &[],
            "sqs.queue_url must be",
        ),
        (
            "literal-secret.json",
            json!({
                "config": {"url": format!("https://{LISTS_HOST}/list.txt")},
                "sqs": {
                    "queue_url": TEST_QUEUE_URL,
                    "access_key_id": TEST_KEY_ID,
                    "secret_access_key": TEST_SECRET_KEY
                }
            }),
            &[],
            "sqs.secret_access_key takes a ${secret:name} reference",
        ),
        (
            "bad-match.json",
            json!({
                "config": {"url": format!("https://{LISTS_HOST}/list.txt")},
                "sqs": {
                    "queue_url": TEST_QUEUE_URL,
                    "access_key_id": TEST_KEY_ID,
                    "secret_access_key": "${secret:aws_key}",
                    "match": [{"path": "not-jsonpath"}]
                }
            }),
            &[],
            "sqs.match[0]",
        ),
        (
            "short-min.json",
            base_sqs_cfg(json!([]), "30s", "1h"),
            &[],
            "sqs.min_interval must be 1m–7d",
        ),
        (
            "short-backstop.json",
            base_sqs_cfg(json!([]), "2m", "30s"),
            &[],
            "sqs.backstop must be 1m–7d",
        ),
        (
            "conflict-every.json",
            base_sqs_cfg(json!([]), "2m", "1h"),
            &["--every", "5m"],
            "cannot use --every with an sqs trigger",
        ),
        (
            "secret-clash.json",
            json!({
                "config": {
                    "url": format!("https://{LISTS_HOST}/list.txt"),
                    "headers": {"Authorization": "${secret:aws-key}"}
                },
                "sqs": {
                    "queue_url": TEST_QUEUE_URL,
                    "access_key_id": TEST_KEY_ID,
                    "secret_access_key": "${secret:aws_key}"
                }
            }),
            &[],
            "both read PICKET_SECRET_AWS_KEY",
        ),
    ];
    for (name, val, extra, expected) in bad_cases {
        let cfg = write_json(dir.path(), name, val);
        let r = runner_with_time(&srv, modules(), &sqs_env(), ManualTime::new());
        let mut args = vec!["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];
        args.extend_from_slice(extra);
        let err = run(&r, &args).await.unwrap_err();
        assert!(err.contains(expected), "{name}: expected {expected:?}, got {err}");
    }

    // 2. `check` ignores `sqs` so developers can run one-off checks without AWS secrets set.
    let sqs_cfg = write_json(dir.path(), "with-sqs.json", &base_sqs_cfg(json!([]), "2m", "1h"));
    let no_env_runner = runner_with_time(&srv, modules(), &[], ManualTime::new());
    let out = run(
        &no_env_runner,
        &[
            "check",
            "--module",
            "http",
            "--config",
            s(&sqs_cfg),
            "--stage-dir",
            s(dir.path()),
        ],
    )
    .await
    .unwrap();
    assert!(out.contains("file response: changed"), "{out}");

    // 3. SQS polling through `sqs.proxy` (SOCKS5) with a literal `access_key_id`.
    let socks = proxy::Proxy::forwarding(proxy::Kind::Socks5, srv.addr).await;
    let proxy_db = dir.path().join("proxy.sqlite");
    q.lock().unwrap().db = Some(proxy_db.clone());
    let proxy_cfg = write_json(
        dir.path(),
        "sqs-proxy.json",
        &json!({
            "config": {"url": format!("https://{LISTS_HOST}/list.txt")},
            "files": [{"file": "response", "format": "plain"}],
            "sqs": {
                "queue_url": TEST_QUEUE_URL,
                "access_key_id": TEST_KEY_ID,
                "secret_access_key": "${secret:aws_key}",
                "min_interval": "1m",
                "backstop": "1h",
                "proxy": {
                    "id": "sqs-socks",
                    "name": "SQS SOCKS5",
                    "protocol": "socks5",
                    "address": socks.addr.to_string()
                }
            }
        }),
    );
    let time = ManualTime::new();
    let proc = spawn_collect(
        runner_with_time(
            &srv,
            modules(),
            &[("PICKET_SECRET_AWS_KEY", TEST_SECRET_KEY)],
            time.clone(),
        ),
        &[
            "collect",
            "--module",
            "http",
            "--config",
            s(&proxy_cfg),
            "--db",
            s(&proxy_db),
        ],
    );
    wait_until("initial check with sqs proxy", || run_count(&proxy_db) == 1).await;
    *body.lock().unwrap() = ("p1.example\np2.example\n".into(), "\"2\"".into());
    q.lock().unwrap().push("m-proxy", r#"{"ok": true}"#);
    wait_until("proxy message deleted", || {
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .any(|r| r.starts_with("rh-m-proxy-"))
    })
    .await;
    time.advance(Duration::from_secs(60));
    wait_until("proxy-triggered check", || run_count(&proxy_db) == 2).await;
    let out = proc.stop().await;
    assert!(
        out.contains(&format!("sqs route: socks5 {} (proxy sqs-socks)", socks.addr)),
        "{out}"
    );
    assert!(
        socks.tunnels().iter().any(|t| t == &format!("{SQS_HOST}:443")),
        "{:?}",
        socks.tunnels()
    );

    // 4. Existing interval-based `collect --every` (without SQS) still works.
    let every_db = dir.path().join("every.sqlite");
    let every_cfg = write_json(
        dir.path(),
        "every.json",
        &json!({
            "config": {"url": format!("https://{LISTS_HOST}/list.txt")},
            "files": [{"file": "response", "format": "plain"}]
        }),
    );
    let every_time = ManualTime::new();
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &[], every_time.clone()),
        &[
            "collect",
            "--module",
            "http",
            "--config",
            s(&every_cfg),
            "--db",
            s(&every_db),
            "--every",
            "10m",
        ],
    );
    wait_until("first --every check", || run_count(&every_db) == 1).await;
    *body.lock().unwrap() = ("p1.example\np2.example\np3.example\n".into(), "\"3\"".into());
    every_time.advance(Duration::from_secs(10 * 60));
    wait_until("second --every check", || run_count(&every_db) == 2).await;
    let out = proc.stop().await;
    assert!(!out.contains("sqs route:"), "{out}");
    assert!(out.contains("response: changed, 3 lines (1 new)"), "{out}");
}

/// Covers the subtle concurrency and lifecycle edges:
/// 1. A matching message received while a check is in flight survives check completion (`nudge_seq`),
///    even without wall-clock advancement, and triggers a follow-up check after `min_interval`.
/// 2. A server `429 Retry-After` cooldown holds back a pending SQS nudge past `min_interval`.
/// 3. Shutdown interrupting a check mid-flight preserves the pending SQS nudge without recording
///    a bogus failure.
/// 4. Moving the provider's location resets `nudged_at` and runs a fresh check.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_mid_check_nudge_cooldown_mid_check_shutdown_and_location_move() {
    type Gate = (oneshot::Sender<()>, CancellationToken);
    type ReceiveGate = (oneshot::Sender<()>, CancellationToken, String);
    let q = Arc::new(Mutex::new(TestQueue::default()));
    let body: Body = Arc::new(Mutex::new(("m1.example\n".into(), "\"1\"".into())));
    let list_gate: Arc<Mutex<Option<Gate>>> = Arc::new(Mutex::new(None));
    let receive_gate: Arc<Mutex<Option<ReceiveGate>>> = Arc::new(Mutex::new(None));
    let rate_limit_secs: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));

    let (q2, body2, list_gate2, receive_gate2, rl2) = (
        Arc::clone(&q),
        Arc::clone(&body),
        Arc::clone(&list_gate),
        Arc::clone(&receive_gate),
        Arc::clone(&rate_limit_secs),
    );
    let srv = TestServer::start(&[SQS_HOST, LISTS_HOST], move |seen: &Seen| {
        if seen.host == SQS_HOST {
            if seen.header("x-amz-target") == Some("AmazonSQS.ReceiveMessage")
                && let Some((reached, release, msg_body)) = receive_gate2.lock().unwrap().take()
            {
                let _ = reached.send(());
                let chunk = bytes::Bytes::from(
                    json!({"Messages": [{
                        "MessageId": "m-mid-check",
                        "ReceiptHandle": "rh-m-mid-check-1",
                        "MD5OfBody": "x",
                        "Body": msg_body
                    }]})
                    .to_string(),
                );
                return Reply {
                    status: 200,
                    headers: vec![("content-type".into(), "application/x-amz-json-1.0".into())],
                    body: ReplyBody::Gated { chunk, release },
                };
            }
            let mut guard = q2.lock().unwrap();
            return handle_sqs(&mut guard, seen);
        }
        if let Some(secs) = rl2.lock().unwrap().take() {
            return Reply::status(429).header("retry-after", &secs.to_string());
        }
        if let Some((reached, release)) = list_gate2.lock().unwrap().take() {
            let _ = reached.send(());
            let (text, etag) = body2.lock().unwrap().clone();
            return Reply {
                status: 200,
                headers: vec![
                    ("content-type".into(), "text/plain".into()),
                    ("etag".into(), etag),
                ],
                body: ReplyBody::Gated {
                    chunk: bytes::Bytes::from(text),
                    release,
                },
            };
        }
        let (text, etag) = body2.lock().unwrap().clone();
        if seen.header("if-none-match") == Some(etag.as_str()) {
            return Reply::status(304).header("etag", &etag);
        }
        Reply::ok(text).header("etag", &etag)
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    q.lock().unwrap().db = Some(db.clone());
    let cfg = write_json(dir.path(), "cfg.json", &base_sqs_cfg(json!([]), "2m", "1h"));
    let collect_args = ["collect", "--module", "http", "--config", s(&cfg), "--db", s(&db)];

    let time = ManualTime::new();
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &collect_args,
    );
    wait_until("initial check", || run_count(&db) == 1).await;

    // 1. Hold an SQS ReceiveMessage in flight, then start backstop check #2 and hold its HTTP
    // response. Release the SQS message WHILE check #2 is in flight (with `ManualTime` frozen),
    // then let check #2 finish: `nudge_seq` must preserve the mid-check nudge.
    let release_receive = CancellationToken::new();
    let (recv_in_flight_tx, recv_in_flight_rx) = oneshot::channel();
    *receive_gate.lock().unwrap() = Some((
        recv_in_flight_tx,
        release_receive.clone(),
        r#"{"mid": true}"#.to_owned(),
    ));
    tokio::time::timeout(Duration::from_secs(15), recv_in_flight_rx)
        .await
        .expect("timed out waiting for in-flight ReceiveMessage")
        .unwrap();

    *body.lock().unwrap() = ("m1.example\nm2.example\n".into(), "\"2\"".into());
    let release_list = CancellationToken::new();
    let (check_in_flight_tx, check_in_flight_rx) = oneshot::channel();
    *list_gate.lock().unwrap() = Some((check_in_flight_tx, release_list.clone()));
    time.advance(Duration::from_secs(60 * 60));
    tokio::time::timeout(Duration::from_secs(15), check_in_flight_rx)
        .await
        .expect("timed out waiting for check #2 in flight")
        .unwrap();

    // Deliver the matching SQS message while check #2 is still running (same frozen timestamp).
    release_receive.cancel();
    wait_until("mid-check message deleted and nudged", || {
        q.lock().unwrap().deleted.iter().any(|r| r == "rh-m-mid-check-1") && has_nudge(&db)
    })
    .await;

    // Now let check #2 finish: it must NOT clear the mid-check nudge.
    *body.lock().unwrap() = ("m1.example\nm2.example\nm3.example\n".into(), "\"3\"".into());
    release_list.cancel();
    wait_until("check #2 finished", || run_count(&db) == 2).await;
    assert!(
        has_nudge(&db),
        "a nudge committed during a check must survive check completion"
    );

    // Advance past `min_interval` (2m): follow-up check #3 runs and clears the nudge.
    time.advance(Duration::from_secs(2 * 60));
    wait_until("follow-up check #3", || run_count(&db) == 3 && !has_nudge(&db)).await;

    // 2. HTTP 429 Retry-After (5m > 2m min_interval) holds back a pending SQS nudge.
    *rate_limit_secs.lock().unwrap() = Some(300);
    q.lock().unwrap().push("m-rl", r#"{"rl": true}"#);
    wait_until("m-rl deleted", || {
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .any(|r| r.starts_with("rh-m-rl-"))
    })
    .await;
    time.advance(Duration::from_secs(2 * 60));
    wait_until("rate-limited check #4", || run_count(&db) == 4 && !has_nudge(&db)).await;

    *body.lock().unwrap() = (
        "m1.example\nm2.example\nm3.example\nm4.example\n".into(),
        "\"4\"".into(),
    );
    q.lock().unwrap().push("m-after-rl", r#"{"after_rl": true}"#);
    wait_until("m-after-rl deleted", || {
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .any(|r| r.starts_with("rh-m-after-rl-"))
    })
    .await;
    assert!(has_nudge(&db));
    // 3m > 2m min_interval, but still inside the 5m Retry-After cooldown—even across a restart.
    time.advance(Duration::from_secs(3 * 60));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(run_count(&db), 4, "Retry-After cooldown must hold back SQS nudge");

    proc.stop().await;
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &collect_args,
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        run_count(&db),
        4,
        "restarted runner must still honor persisted Retry-After cooldown"
    );

    // Reaching 5m lets check #5 run.
    time.advance(Duration::from_secs(2 * 60));
    wait_until("post-cooldown check #5", || {
        run_count(&db) == 5 && !has_nudge(&db)
    })
    .await;

    // 3. Shutdown interrupting a check mid-flight preserves the pending nudge without recording a
    // bogus failure.
    q.lock().unwrap().push("m-shutdown", r#"{"shutdown": true}"#);
    wait_until("m-shutdown deleted", || {
        q.lock()
            .unwrap()
            .deleted
            .iter()
            .any(|r| r.starts_with("rh-m-shutdown-"))
    })
    .await;
    let release_cancel_list = CancellationToken::new();
    let (cancel_in_flight_tx, cancel_in_flight_rx) = oneshot::channel();
    *list_gate.lock().unwrap() = Some((cancel_in_flight_tx, release_cancel_list.clone()));
    time.advance(Duration::from_secs(2 * 60));
    tokio::time::timeout(Duration::from_secs(15), cancel_in_flight_rx)
        .await
        .expect("timed out waiting for check #6 in flight")
        .unwrap();

    proc.stop().await;
    release_cancel_list.cancel();
    assert!(
        has_nudge(&db),
        "shutdown during an in-flight check must keep the pending nudge"
    );
    assert_eq!(run_count(&db), 5, "aborted check must not record a failed run");

    // 4. Moving the provider's location resets `nudged_at` and runs a fresh check immediately.
    let moved_cfg = write_json(
        dir.path(),
        "moved.json",
        &json!({
            "config": {"url": format!("https://{LISTS_HOST}/other-list.txt")},
            "files": [{"file": "response", "format": "plain"}],
            "sqs": {
                "queue_url": TEST_QUEUE_URL,
                "access_key_id": "${secret:aws_id}",
                "secret_access_key": "${secret:aws_key}",
                "min_interval": "2m",
                "backstop": "1h"
            }
        }),
    );
    let proc = spawn_collect(
        runner_with_time(&srv, modules(), &sqs_env(), time.clone()),
        &[
            "collect",
            "--module",
            "http",
            "--config",
            s(&moved_cfg),
            "--db",
            s(&db),
        ],
    );
    wait_until("fresh check after location move", || {
        run_count(&db) == 6 && !has_nudge(&db)
    })
    .await;
    let out = proc.stop().await;
    assert!(
        out.contains("the provider's location changed: its state starts afresh"),
        "{out}"
    );
}

fn pending_msg_count(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row("SELECT count(*) FROM feed_provider_sqs_messages", [], |r| {
            r.get(0)
        })
        .unwrap()
}

fn pending_msg_attr_count(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM feed_provider_sqs_message_attributes",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// Lists `a.txt`, and `b.txt` too from its third check on. The check after that one fails to download `b.txt`
/// (`fails`), or finds `c.txt`. `seen`: whether each check was given SQS messages.
struct FindsMore {
    seen: Arc<Mutex<Vec<bool>>>,
    fails: bool,
}

#[async_trait::async_trait]
impl picket_download::DownloadModule for FindsMore {
    fn id(&self) -> &'static str {
        "finds_more"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, _: &Value) -> String {
        format!("https://{LISTS_HOST}/")
    }
    fn lists_files(&self) -> bool {
        true
    }
    fn receives_sqs_messages(&self) -> bool {
        true
    }
    fn normalize_config(&self, cfg: &Value) -> Result<picket_download::Normalized, String> {
        Ok(picket_download::Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &picket_download::Ctx,
        _: &Value,
        _: Option<&Value>,
        feeds: &[picket_download::FileCheck],
        _: &[String],
    ) -> Result<picket_download::ProviderCheck, picket_download::CheckError> {
        use picket_download::{CheckError, CheckOutcome, Listing, ProviderCheck, Req};
        let n = {
            let mut seen = self.seen.lock().unwrap();
            seen.push(ctx.sqs().is_some());
            seen.len()
        };
        let mut files = Vec::new();
        for f in feeds {
            let url = format!("https://{LISTS_HOST}/{}", f.file).parse().unwrap();
            let file = ctx.stage(ctx.send(Req::get(url)).await?).await?;
            let result = if f.file == "b.txt" && self.fails {
                Err(CheckError::Failed(anyhow::anyhow!("not now")))
            } else {
                Ok(CheckOutcome::downloaded(file, None, ctx.now, Value::Null))
            };
            files.push((f.file.clone(), result));
        }
        let listed = match n {
            ..=2 => &["a.txt"][..],
            4.. if !self.fails => &["a.txt", "b.txt", "c.txt"],
            _ => &["a.txt", "b.txt"],
        };
        Ok(ProviderCheck {
            state: Value::Null,
            files,
            listing: Some(Listing {
                files: listed.iter().map(|f| (*f).to_owned()).collect(),
                whole: true,
                adds: false,
            }),
        })
    }
}

/// A check that finds a file is followed by another at once, which downloads it. That one is a full check,
/// without the SQS messages, and they stay when it fails, or finds a file again.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_messages_stay_until_the_files_found_are_downloaded() {
    for fails in [true, false] {
        messages_stay(fails).await;
    }
}

async fn messages_stay(fails: bool) {
    let body: Body = Arc::new(Mutex::new(("one.example\n".into(), "\"1\"".into())));
    let (srv, q) = start_servers(body, None).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut m = modules();
    Arc::make_mut(&mut m.downloads)
        .register(Arc::new(FindsMore {
            seen: seen.clone(),
            fails,
        }))
        .unwrap();
    let mut cfg = base_sqs_cfg(json!([]), "0s", "1h");
    cfg["config"] = json!({});
    cfg["files"] = json!([{"match": "*.txt", "format": "plain"}]);
    let cfg = write_json(dir.path(), "cfg.json", &cfg);
    let args = [
        "collect",
        "--module",
        "finds_more",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
    ];
    let proc = spawn_collect(runner_with_time(&srv, m, &sqs_env(), ManualTime::new()), &args);
    wait_until("the first check", || run_count(&db) == 1).await;
    q.lock().unwrap().push("m1", "{}");
    wait_until("the check of both files", || run_count(&db) == 4).await;
    let out = proc.stop().await;
    assert_eq!(*seen.lock().unwrap(), [false, false, true, false], "{out}");
    assert_eq!(pending_msg_count(&db), 1);
}

/// End-to-end SQS payload delivery in `picket-provider-run`:
/// 1. Initial check receives `ctx.sqs() == None` (full check).
/// 2. Multi-message batch carries SQS transport `MessageAttributes` (String + Binary), FIFO
///    `MessageGroupId`, `SentTimestamp`, and SNS Notification `MessageAttributes`, delivered in
///    order with `min_interval: "0s"` and consumed on clean completion.
/// 3. Selective update changes only the notified file while keeping the untouched file `unchanged`.
/// 4. Messages arriving while a check is in progress queue in SQS and run immediately once the
///    in-flight check finishes.
/// 5. Partial file failure retains pending payloads + attributes, enforces exponential backoff
///    even with `min_interval: "0s"`, survives process restart, and consumes on clean retry.
/// 6. Backstop check delivers `ctx.sqs() == None` (full check), and stdout never leaks payloads.
#[tokio::test(flavor = "multi_thread")]
async fn sqs_payload_delivery_attributes_restart_failure_backoff_and_zero_min_interval() {
    let body: Body = Arc::new(Mutex::new(("unused.example\n".into(), "\"1\"".into())));
    let (srv, q) = start_servers(Arc::clone(&body), None).await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    q.lock().unwrap().db = Some(db.clone());
    let shared = Arc::new(SqsPayloadTestState::default());
    let make_modules = || {
        let mut m = modules();
        Arc::make_mut(&mut m.downloads)
            .register(Arc::new(SqsPayloadTestModule::new(
                "sqs_payload_runner",
                Arc::clone(&shared),
            )))
            .unwrap();
        m
    };
    let cfg = write_json(
        dir.path(),
        "cfg.json",
        &json!({
            "config": {"location": "https://lists.example/folders"},
            "files": [
                {"file": "group-a.txt", "format": "plain"},
                {"file": "group-b.txt", "format": "plain"}
            ],
            "sqs": {
                "queue_url": TEST_QUEUE_URL,
                "access_key_id": "${secret:aws_id}",
                "secret_access_key": "${secret:aws_key}",
                "min_interval": "0s",
                "backstop": "1h"
            }
        }),
    );
    let time = ManualTime::new();
    let collect_args = [
        "collect",
        "--module",
        "sqs_payload_runner",
        "--config",
        s(&cfg),
        "--db",
        s(&db),
    ];
    let proc = spawn_collect(
        runner_with_time(&srv, make_modules(), &sqs_env(), time.clone()),
        &collect_args,
    );

    // 1. Initial full check (`ctx.sqs() == None`).
    wait_until("initial check", || run_count(&db) == 2).await;
    assert_eq!(shared.seen.lock().unwrap().len(), 1);
    assert!(shared.seen.lock().unwrap()[0].is_none());

    // 2. Multi-message batch with SQS transport attributes + SNS Notification MessageAttributes.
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
        g.push("m1", r#"{"group":"group-a"}"#);
        g.push("m2", &sns_body);
    }
    wait_until("batch check #2", || run_count(&db) == 4).await;
    {
        let seen = shared.seen.lock().unwrap();
        let msgs = seen[1]
            .as_ref()
            .expect("check #2 must receive SQS delivery")
            .complete_messages()
            .expect("delivery must be complete");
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
    assert_eq!(pending_msg_count(&db), 0);
    assert_eq!(pending_msg_attr_count(&db), 0);
    wait_until("the deletes", || q.lock().unwrap().deleted.len() == 2).await;
    assert!(q.lock().unwrap().nudged_at_delete.iter().all(|n| *n));

    // 3. Selective update: only group-a changes; group-b returns `unchanged`.
    q.lock().unwrap().push("m3", r#"{"group":"group-a"}"#);
    wait_until("selective check #3", || run_count(&db) == 6).await;
    let last_outcomes: Vec<(String, String)> = {
        let c = rusqlite::Connection::open(&db).unwrap();
        let mut st = c
            .prepare("SELECT file, outcome FROM runs ORDER BY id DESC LIMIT 2")
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let mut by_file: BTreeMap<String, String> = last_outcomes.into_iter().collect();
    assert_eq!(by_file.remove("group-a.txt").as_deref(), Some("changed"));
    assert_eq!(by_file.remove("group-b.txt").as_deref(), Some("unchanged"));

    // 4. In-flight run + queued arrival: hold check #4 while m5 arrives in SQS; release check #4
    //    and verify check #5 runs immediately after with m5.
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    *shared.hold_next.lock().unwrap() = Some((entered_tx, release_rx));
    q.lock().unwrap().push("m4", r#"{"group":"group-a"}"#);
    tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("check #4 did not enter")
        .unwrap();
    q.lock().unwrap().push("m5", r#"{"group":"group-b"}"#);
    release_tx.send(()).ok();
    wait_until("follow-up check #5 delivered m5", || run_count(&db) == 10).await;
    {
        let seen = shared.seen.lock().unwrap();
        assert_eq!(
            seen[3]
                .as_ref()
                .unwrap()
                .complete_messages()
                .unwrap()
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            vec!["m4"]
        );
        assert_eq!(
            seen[4]
                .as_ref()
                .unwrap()
                .complete_messages()
                .unwrap()
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            vec!["m5"]
        );
    }

    // 5. Partial failure retains payload + attributes, honors exponential backoff (1m) even with
    //    min_interval = 0s, and survives process restart.
    shared.fail_once.store(true, Ordering::Release);
    {
        let mut g = q.lock().unwrap();
        g.msg_attrs.insert(
            "m6".into(),
            json!({
                "source_revision_token": {"DataType": "String", "StringValue": "retry-runner-tok"}
            }),
        );
        g.push("m6", r#"{"group":"group-a"}"#);
    }
    wait_until("failing check #6", || run_count(&db) == 12).await;
    assert!(has_nudge(&db), "failed check must retain pending SQS nudge");
    assert_eq!(pending_msg_count(&db), 1);
    assert_eq!(pending_msg_attr_count(&db), 1);

    // 30s < 1m exponential backoff: must not spin-retry despite 0s min_interval.
    time.advance(Duration::from_secs(30));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(run_count(&db), 12);

    // Restart runner with empty queue; persisted failure backoff and payload must survive.
    let out1 = proc.stop().await;
    let proc = spawn_collect(
        runner_with_time(&srv, make_modules(), &sqs_env(), time.clone()),
        &collect_args,
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(run_count(&db), 12);
    assert_eq!(pending_msg_count(&db), 1);

    // Crossing 1m backoff retries check #7 with persisted m6 and consumes cleanly.
    time.advance(Duration::from_secs(35));
    wait_until("post-backoff retry #7", || run_count(&db) == 14).await;
    {
        let seen = shared.seen.lock().unwrap();
        let retry_msgs = seen[6].as_ref().unwrap().complete_messages().unwrap();
        assert_eq!(retry_msgs.len(), 1);
        assert_eq!(retry_msgs[0].id, "m6");
        assert_eq!(
            retry_msgs[0]
                .attribute("source_revision_token")
                .as_ref()
                .and_then(SqsAttribute::as_str),
            Some("retry-runner-tok")
        );
    }
    assert!(!has_nudge(&db));
    assert_eq!(pending_msg_count(&db), 0);
    assert_eq!(pending_msg_attr_count(&db), 0);

    // 6. Backstop check (1h idle) passes `ctx.sqs() == None` (full check).
    time.advance(Duration::from_secs(60 * 60));
    wait_until("backstop check #8", || run_count(&db) == 16).await;
    assert!(shared.seen.lock().unwrap()[7].is_none());

    let out2 = proc.stop().await;
    let combined = format!("{out1}\n{out2}");
    for secret in ["sqs-rev-111", "11111111-11111-111-111111111", "retry-runner-tok"] {
        assert!(
            !combined.contains(secret),
            "runner stdout leaked {secret}:\n{combined}"
        );
    }
    assert!(q.lock().unwrap().bad_auth.is_empty());
}

/// A server's cooldown holds after a restart without SQS too: `--every` waits for its end, a
/// single run sends no check, and a new location starts without it.
#[tokio::test(flavor = "multi_thread")]
async fn a_cooldown_holds_across_restarts_without_sqs() {
    let limited = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let limit = limited.clone();
    let srv = TestServer::start(&[LISTS_HOST], move |_: &Seen| {
        if limit.load(Ordering::SeqCst) {
            Reply::status(429).header("retry-after", "3600")
        } else {
            Reply::ok("a.example\n")
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let cfg = |path: &str| {
        write_json(
            dir.path(),
            "cfg.json",
            &json!({
                "config": {"url": format!("https://{LISTS_HOST}/{path}")},
                "files": [{"file": "response", "format": "plain"}]
            }),
        )
    };
    let file = cfg("list.txt");
    let once = [
        "collect",
        "--module",
        "http",
        "--config",
        s(&file),
        "--db",
        s(&db),
    ];
    // Far from the host's clock, so a time read from that one shows.
    let time = ManualTime::starting_at("2026-06-01T12:00:00Z".parse().unwrap());
    let runner = || runner_with_time(&srv, modules(), &[], time.clone());
    let out = run(&runner(), &once).await.unwrap();
    assert!(out.contains("response: rate-limited"), "{out}");
    limited.store(false, Ordering::SeqCst);
    srv.clear();

    let out = run(&runner(), &once).await.unwrap();
    assert!(
        out.contains("no check: the server's cooldown lasts until 2026-06-01T13:00:00Z"),
        "{out}"
    );
    assert_eq!((srv.seen().len(), run_count(&db)), (0, 1));

    let every = [&once[..], &["--every", "10m"]].concat();
    let proc = spawn_collect(runner(), &every);
    wait_until("the pause to be announced", || {
        proc.out.text().contains("next check: ")
    })
    .await;
    assert_eq!(srv.seen().len(), 0);
    time.advance(Duration::from_secs(3600));
    wait_until("the check after the pause", || run_count(&db) == 2).await;
    proc.stop().await;

    limited.store(true, Ordering::SeqCst);
    time.advance(Duration::from_secs(600));
    run(&runner(), &once).await.unwrap();
    limited.store(false, Ordering::SeqCst);
    cfg("other.txt");
    let out = run(&runner(), &once).await.unwrap();
    assert!(out.contains("response: changed"), "{out}");
}
