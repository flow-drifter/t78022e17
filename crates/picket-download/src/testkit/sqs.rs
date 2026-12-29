//! A fake SQS queue for tests that run a module through a host: it answers the requests of the host's
//! own SQS client, behind the SDK's test server.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use anyhow::{Context, ensure};
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

/// The host name of every [`SqsTestQueue`]: serve it with the
/// [`TestServer`](picket_provider_sdk::testkit::TestServer).
pub const SQS_HOST: &str = "sqs.us-east-1.amazonaws.com";

/// The body of a message pushed without one. A host never shows a body: look for this text.
pub const SQS_BODY: &str = "SECRET-MESSAGE-BODY";

/// The free text in the queue's error answers. A host names the error and never shows this text.
pub const SQS_ERROR_TEXT: &str = "PRIVATE-SQS-DETAIL-123456789012";

const JSON: &str = "application/x-amz-json-1.0";

/// One queue: the JSON protocol's `ReceiveMessage` and `DeleteMessageBatch`, with every request's
/// SigV4 signature checked. A request for another queue or operation panics, which fails the test at
/// its next lock of the queue.
#[derive(Debug)]
pub struct SqsTestQueue {
    url: String,
    /// The access key that signs the requests. A test that rotates it sets the new one.
    pub key_id: String,
    pub secret_key: String,
    /// Why the signatures of requests were wrong: a test checks that there are none.
    pub bad_auth: Vec<String>,

    waiting: VecDeque<Message>,
    /// Received and not deleted.
    inflight: Vec<Message>,
    next: u32,
    /// SQS's own `Attributes` by message id (`SentTimestamp`, `MessageGroupId`).
    pub sys_attrs: HashMap<String, Value>,
    /// The sender's `MessageAttributes` by message id.
    pub msg_attrs: HashMap<String, Value>,

    /// How many receives came.
    pub receives: watch::Sender<usize>,
    /// How long a receive of an empty queue waits for its answer, so that a host's loop doesn't spin.
    pub empty_wait: Duration,
    /// Messages received and not deleted come back, in order and with new receipt handles, at the next
    /// receive (a visibility timeout of zero).
    pub redeliver: bool,
    /// Receives fail with `AccessDenied`.
    pub receive_fails: bool,
    /// The next receive's answer.
    pub receive_reply: Option<Reply>,
    /// Receives are redirected there.
    pub receive_redirect: Option<String>,
    /// Receives bring no message, and their answers wait until this is cancelled.
    pub hold_receives: Option<CancellationToken>,

    /// The receipt handles deleted, in order.
    pub deleted: Vec<String>,
    /// Receipt handles whose delete fails once with a server fault.
    pub fail_delete: HashSet<String>,
    /// Receipt handles whose delete fails once with `ReceiptHandleIsInvalid` (a sender fault), as a FIFO
    /// queue's do after the visibility timeout.
    pub stale_once: HashSet<String>,
    /// Receipt handles left out of the answer once.
    pub omit_delete: HashSet<String>,
    /// Message ids whose deletes always fail: `(code, sender fault)`.
    pub fail_always: HashMap<String, (String, bool)>,
    /// Failures answered for [`Self::fail_always`] and [`Self::stale_once`].
    pub delete_failures: usize,
    /// Whole delete requests are refused with `503`.
    pub reject_deletes: bool,
    /// The next delete's answer waits until the token is cancelled; the sender tells that the queue has
    /// handled the request.
    pub hold_delete: Option<(oneshot::Sender<()>, CancellationToken)>,
}

#[derive(Clone, Debug)]
struct Message {
    id: String,
    receipt: String,
    body: String,
}

impl SqsTestQueue {
    /// An empty queue at `url` (on [`SQS_HOST`]), read with this access key.
    pub fn new(url: &str, key_id: &str, secret_key: &str) -> Self {
        Self {
            url: url.to_owned(),
            key_id: key_id.to_owned(),
            secret_key: secret_key.to_owned(),
            bad_auth: Vec::new(),
            waiting: VecDeque::new(),
            inflight: Vec::new(),
            next: 0,
            sys_attrs: HashMap::new(),
            msg_attrs: HashMap::new(),
            receives: watch::Sender::default(),
            empty_wait: Duration::from_millis(200),
            redeliver: false,
            receive_fails: false,
            receive_reply: None,
            receive_redirect: None,
            hold_receives: None,
            deleted: Vec::new(),
            fail_delete: HashSet::new(),
            stale_once: HashSet::new(),
            omit_delete: HashSet::new(),
            fail_always: HashMap::new(),
            delete_failures: 0,
            reject_deletes: false,
            hold_delete: None,
        }
    }

    /// Adds a message whose body is [`SQS_BODY`]. Returns its receipt handle, `rh-<id>-<number>`.
    pub fn push(&mut self, id: &str) -> String {
        self.push_body(id, SQS_BODY)
    }

    /// Adds a message. Returns its receipt handle, `rh-<id>-<number>`.
    pub fn push_body(&mut self, id: &str, body: &str) -> String {
        let receipt = self.new_receipt(id);
        self.waiting.push_back(Message {
            id: id.to_owned(),
            receipt: receipt.clone(),
            body: body.to_owned(),
        });
        receipt
    }

    fn new_receipt(&mut self, id: &str) -> String {
        self.next += 1;
        format!("rh-{id}-{}", self.next)
    }

    /// Answers a request for this queue.
    pub fn handle(&mut self, seen: &Seen) -> Reply {
        if let Err(e) = self.verify(seen) {
            self.bad_auth.push(e.to_string());
        }
        let body: Value = serde_json::from_slice(&seen.body).unwrap_or(Value::Null);
        assert_eq!(body["QueueUrl"], self.url.as_str(), "the queue asked for");
        match seen.header("x-amz-target") {
            Some("AmazonSQS.ReceiveMessage") => self.receive(),
            Some("AmazonSQS.DeleteMessageBatch") => {
                let mut reply = self.delete_batch(&body);
                if let Some((reached, release)) = self.hold_delete.take() {
                    reached.send(()).ok();
                    reply = gated(reply, release);
                }
                reply
            }
            other => panic!("unexpected SQS operation {other:?}"),
        }
    }

    /// Works the signature out again over the request as it was received: the method, the URI, the
    /// signed headers and the exact body. The client may add unsigned headers of its own.
    pub fn verify(&self, seen: &Seen) -> anyhow::Result<()> {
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
            aws_credential_types::Credentials::new(&self.key_id, &self.secret_key, None, None, "test").into();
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

    fn receive(&mut self) -> Reply {
        self.receives.send_modify(|n| *n += 1);
        if let Some(release) = self.hold_receives.clone() {
            return gated(messages(&[]), release);
        }
        if let Some(reply) = self.receive_reply.take() {
            return reply;
        }
        if let Some(location) = &self.receive_redirect {
            return Reply::status(307).header("location", location);
        }
        if self.receive_fails {
            return error(400, "com.amazonaws.sqs#AccessDenied");
        }
        if self.redeliver {
            for mut message in std::mem::take(&mut self.inflight).into_iter().rev() {
                message.receipt = self.new_receipt(&message.id);
                self.waiting.push_front(message);
            }
        }
        let batch: Vec<Message> = self.waiting.drain(..self.waiting.len().min(10)).collect();
        let answer: Vec<Value> = batch.iter().map(|m| self.message(m)).collect();
        let mut reply = messages(&answer);
        if batch.is_empty()
            && let ReplyBody::Bytes(chunk) = reply.body
        {
            reply.body = ReplyBody::Slow {
                chunk,
                count: 1,
                delay: self.empty_wait,
            };
        }
        if self.redeliver {
            self.inflight.extend(batch);
        }
        reply
    }

    fn message(&self, m: &Message) -> Value {
        let mut out =
            json!({"MessageId": m.id, "ReceiptHandle": m.receipt, "MD5OfBody": "x", "Body": m.body});
        if let Some(a) = self.sys_attrs.get(&m.id) {
            out["Attributes"] = a.clone();
        }
        if let Some(a) = self.msg_attrs.get(&m.id) {
            out["MessageAttributes"] = a.clone();
        }
        out
    }

    fn delete_batch(&mut self, body: &Value) -> Reply {
        if self.reject_deletes {
            return error(503, "ServiceUnavailable");
        }
        let mut ok = Vec::new();
        let mut failed = Vec::new();
        let entries = body["Entries"].as_array().map_or(&[][..], Vec::as_slice);
        assert!(entries.len() <= 10, "DeleteMessageBatch takes at most 10 entries");
        for entry in entries {
            let text = |field: &str| {
                let text = entry[field].as_str();
                text.unwrap_or_else(|| panic!("a delete without {field}: {entry}"))
            };
            let (id, receipt) = (text("Id"), text("ReceiptHandle"));
            let message = receipt
                .strip_prefix("rh-")
                .and_then(|r| r.rsplit_once('-'))
                .map_or("", |(message, _)| message);
            let mut fail = |code: &str, sender: bool| {
                failed.push(json!({"Id": id, "SenderFault": sender, "Code": code, "Message": "x"}));
            };
            if let Some((code, sender)) = self.fail_always.get(message) {
                fail(code, *sender);
                self.delete_failures += 1;
            } else if self.stale_once.remove(receipt) {
                fail("ReceiptHandleIsInvalid", true);
                self.delete_failures += 1;
            } else if self.omit_delete.remove(receipt) {
                // In neither list.
            } else if self.fail_delete.remove(receipt) {
                fail("InternalError", false);
            } else {
                self.inflight.retain(|m| m.receipt != receipt);
                self.deleted.push(receipt.to_owned());
                ok.push(json!({"Id": id}));
            }
        }
        Reply::ok(json!({"Successful": ok, "Failed": failed}).to_string()).header("content-type", JSON)
    }
}

fn messages(messages: &[Value]) -> Reply {
    Reply::ok(json!({"Messages": messages}).to_string()).header("content-type", JSON)
}

fn error(status: u16, kind: &str) -> Reply {
    Reply {
        status,
        ..Reply::ok(json!({"__type": kind, "message": SQS_ERROR_TEXT}).to_string())
            .header("content-type", JSON)
    }
}

/// `reply` with its body sent only once `release` is cancelled.
fn gated(mut reply: Reply, release: CancellationToken) -> Reply {
    if let ReplyBody::Bytes(chunk) = reply.body {
        reply.body = ReplyBody::Gated { chunk, release };
    }
    reply
}
