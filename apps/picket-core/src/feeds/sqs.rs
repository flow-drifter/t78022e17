//! The `sqs` trigger (feed-scheduling.md §7): feed providers subscribe to an SQS queue (an
//! `sqs_queues` object), and one realtime task per queue with an enabled subscriber long-polls it
//! (`ReceiveMessage`, `WaitTimeSeconds` 20, up to 10 messages) over the AWS SDK using the feed
//! HTTP client, through the queue's proxy when it names one (no direct fallback), with signed
//! requests and credentials going only to the queue's host (never across a redirect).
//!
//! - **A message nudges the subscribers it matches.** A subscriber's `match` is a list of
//!   `{path, is}` conditions on the message body, all of which must hold (the shared JSON matcher,
//!   [`picket_provider_sdk::json_match`], as `http_json` verdicts use it). An SNS notification's body
//!   (`"Type": "Notification"` with a `Message` string) is matched by its parsed `Message`. A
//!   subscriber without `match` is nudged by every message; a body that isn't JSON nudges only
//!   those, and is counted unreadable with the reason. A message that nudges nobody is counted
//!   unmatched. Every message is deleted. Picket keeps a message's id and receipt handle and
//!   discards its body once matched.
//! - **Nudges are durable before the delete.** The task records each nudge
//!   (`feed_provider_state.nudged_at`, and the provider's last nudge with the message id) in
//!   `core.db`, then deletes the batch (`DeleteMessageBatch`), so a restart loses no nudge. Each
//!   provider is due at once, or when its `min_interval` allows; a check clears only the nudges
//!   recorded before it started (`feeds::check`). A message id seen in the last [`RECENT_IDS`]
//!   doesn't nudge again (SQS delivers at least once).
//! - **Pacing:** the task doesn't poll while every subscriber has a nudge pending or a check
//!   running.
//! - **Backstop:** each provider's due time (`schedule::provider_due`) checks it `backstop` after
//!   its previous check whatever the queue says.
//! - **Errors:** a failed receive, or a failed entry in a delete reply (which can come with HTTP
//!   200), is retried after 1, 2, 4 … s, up to 5 min. A nudge that can't be recorded deletes
//!   nothing: the task backs off and the messages come back after their visibility timeout.
//!   Failed deletes are retried on their own backoff without holding up receives, at most
//!   [`MAX_PENDING_DELETES`] messages for at most [`MAX_DELETE_AGE`] each. An entry SQS says
//!   can't succeed with its receipt handle (`SenderFault`, an invalid or expired handle, as a FIFO
//!   queue's become after the visibility timeout) waits for its message to come back: a message
//!   whose delete is pending takes the fresh receipt handle it comes back with and waits for the
//!   pending backoff (no delete, receive and core.db write per loop when the queue hands it back
//!   at once). Receives failing for 1 h, or deletes failing for 1 h, raise `sqs_queue_down` once
//!   for the queue (each subscriber's status shows it), resolved once both succeed again: a delete
//!   streak ends only when a delete goes through with nothing left pending (or at a task's start);
//!   an entry that can't succeed counts as a failure, and one that ages out or is dropped past the
//!   cap keeps the streak. Pending deletes live in memory, so a task's start ends a delete streak.
//!   A queue deleted, or left without an enabled subscriber, ends its streaks and resolves the
//!   alert ([`sync`]), after its task is stopped; a stopped task (its cancellation token
//!   cancelled) writes nothing more.
//! - **A task follows its queue's definition and generation** (`sqs_queue_state.gen`, new at each
//!   save of the queue and each change to its proxy's connection): an edit stops it and the
//!   reload starts another. Subscribers are read at each poll, so a subscription edit restarts
//!   nothing. **A task that ends by itself** (the stored queue is no longer its own, or has no
//!   enabled subscriber: an edit not reloaded yet, a deletion) removes its own entry while it
//!   still holds its generation, and [`sync`] starts a task for an entry whose task has finished.
//!   When the stored queue is already its own again, the ending task starts its successor at
//!   once (the reload that brought it back may have run while it was still registered).
//! - **FIFO queues** (`.fifo`) are accepted: the spec's queue URL allows them, and with a delete
//!   whose receipt handle expired waiting for the message's fresh one they work as nudges. S3
//!   event notifications can't target them (an AWS restriction), SNS FIFO topics and CI jobs can.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use jiff::Timestamp;
use picket_provider_sdk::download::sqs::{
    SqsAttribute, SqsAttributeValue, SqsBodyError, SqsDelivery, SqsMessage, parse_document,
};
use picket_provider_sdk::json_match::{Comparison, Condition, JsonPath};
use rusqlite::OptionalExtension;
use serde::Serialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::Cause;
use crate::alerts::{Changes as AlertChanges, RaiseSpec, Severity, names};
use crate::config::model::{SqsMatch, SqsQueueDef, Trigger};
use aws_sdk_sqs::config::Credentials;

mod client;
use crate::state::SharedState;
pub use client::QueueClient;

/// Message ids remembered against redelivery.
pub const RECENT_IDS: usize = 1000;
/// The longest retry delay after an error.
pub const MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// `WaitTimeSeconds` of a receive.
pub const WAIT_SECONDS: u16 = 20;
/// How often a paused task looks again (a pending nudge, a running check).
const PAUSE_TICK: Duration = Duration::from_millis(500);
/// The longest a failed delete entry is retried (policy choice): by then its receipt handle may
/// have expired, and the message comes back anyway, to be ignored by id and deleted with a fresh
/// handle.
pub const MAX_DELETE_AGE: Duration = Duration::from_secs(15 * 60);
/// The most messages kept for a delete retry; the oldest go first (README §2 Bounded).
pub const MAX_PENDING_DELETES: usize = 100;
/// Entries per `DeleteMessageBatch` (SQS's limit).
pub const DELETE_BATCH: usize = 10;
/// The pending SQS payload tables' SQL, in `core.db`'s schema and in `picket-provider-run`'s file
/// ([`PENDING_TABLES`]).
macro_rules! pending_tables_sql {
    () => {
        "CREATE TABLE feed_provider_sqs_messages (
    provider_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    queue_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    body TEXT NOT NULL,
    sent_at TEXT,
    message_group_id TEXT,
    received_at TEXT NOT NULL,
    byte_len INTEGER NOT NULL,
    PRIMARY KEY (provider_id, seq),
    UNIQUE (provider_id, queue_id, message_id)
) STRICT;
CREATE INDEX feed_provider_sqs_messages_queue
    ON feed_provider_sqs_messages(queue_id);
CREATE TABLE feed_provider_sqs_message_attributes (
    provider_id TEXT NOT NULL,
    message_seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    data_type TEXT NOT NULL,
    string_value TEXT,
    binary_value BLOB,
    PRIMARY KEY (provider_id, message_seq, name)
) STRICT;
"
    };
}
pub(crate) use pending_tables_sql;

/// The pending SQS payload tables, for `picket-provider-run`'s own file.
pub const PENDING_TABLES: &str = pending_tables_sql!();

/// Maximum pending SQS messages persisted per provider for modules opting into
/// `DownloadModule::receives_sqs_messages()`.
pub const MAX_PENDING_MESSAGES: usize = 64;
/// Maximum total pending SQS payload bytes persisted per provider (holds a full 10 × 1 MiB batch
/// losslessly while bounding SQLite on shared queues).
pub const MAX_PENDING_BYTES: usize = 16 << 20;

/// The running long-poll tasks, by queue.
#[derive(Default)]
pub struct Tasks {
    inner: Mutex<Polls>,
    /// The next task's generation: a task that ends by itself removes its own entry only while
    /// it still holds it ([`Tasks::ended`]).
    next_gen: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct Polls {
    tasks: HashMap<String, Task>,
    /// Queues polled since their streaks last ended: one that is no longer wanted ends them.
    polled: HashSet<String>,
    /// Explicit route-skip reason while a queue's poll is deferred due to route unavailability.
    skipped_reasons: HashMap<String, String>,
    /// The first sync has run: until then, every queue (and every one with an open
    /// `sqs_queue_down`) is taken as polled, so one a previous run left with an open alert and
    /// no enabled subscriber ends it.
    started: bool,
}

/// The persisted queue a task polls: its definition and poll generation. The task owns the
/// queue's requests and their results while the stored queue is this one and has an enabled
/// subscriber.
#[derive(Debug, PartialEq)]
pub(super) struct PollOwner {
    pub(super) queue: SqsQueueDef,
    poll_gen: i64,
}

impl PollOwner {
    pub(super) fn id(&self) -> &str {
        &self.queue.id
    }

    pub(super) fn is_current(&self, db: &rusqlite::Connection) -> anyhow::Result<bool> {
        let row: Option<(SqsQueueDef, bool)> = db
            .query_row(
                "SELECT q.name, q.queue_url, q.access_key_id, q.secret_access_key, q.proxy_id,
                        EXISTS (SELECT 1 FROM feed_providers f WHERE f.enabled
                                AND json_extract(f.trigger_json, '$.kind') = 'sqs'
                                AND json_extract(f.trigger_json, '$.queue') = q.id)
                 FROM sqs_queues q JOIN sqs_queue_state s ON s.queue_id = q.id
                 WHERE q.id = ?1 AND s.gen = ?2",
                rusqlite::params![self.queue.id, self.poll_gen],
                |r| {
                    Ok((
                        SqsQueueDef {
                            id: self.queue.id.clone(),
                            name: r.get(0)?,
                            queue_url: r.get(1)?,
                            access_key_id: r.get(2)?,
                            secret_access_key: r.get(3)?,
                            proxy: r.get(4)?,
                        },
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.is_some_and(|(q, subscribed)| subscribed && q == self.queue))
    }
}

/// One queue's long-poll task.
struct Task {
    owner: Arc<PollOwner>,
    cancel: CancellationToken,
    generation: u64,
    handle: tokio::task::JoinHandle<()>,
}

impl Tasks {
    /// A task that ended by itself (`poll` returned without being stopped) removes its entry if
    /// it is still the registered one, so the next [`sync`] starts another.
    async fn ended(&self, queue: &str, generation: u64) {
        let mut m = self.inner.lock().await;
        if m.tasks.get(queue).is_some_and(|t| t.generation == generation) {
            m.tasks.remove(queue);
            m.skipped_reasons.remove(queue);
        }
    }

    async fn set_skipped_reason(&self, queue: &str, reason: Option<String>) {
        let mut m = self.inner.lock().await;
        match reason {
            Some(r) => {
                m.skipped_reasons.insert(queue.to_owned(), r);
            }
            None => {
                m.skipped_reasons.remove(queue);
            }
        }
    }

    /// Explicit route-skip reason if the queue's active poller is currently deferred due to an
    /// unavailable route or disabled proxy access.
    pub async fn skipped_reason(&self, queue: &str) -> Option<String> {
        self.inner.lock().await.skipped_reasons.get(queue).cloned()
    }
}

/// Starts a task for each queue with an enabled subscriber and without one (or whose definition
/// or generation changed, or whose task ended by itself), stops the others, and ends the streaks
/// and alert of a queue no longer polled ([`queue_left`]).
///
/// Syncs run one at a time, each reading the runtime's definitions while it holds the task map:
/// a reload and an ending task's restart ([`restart_if_back`]) can sync at once, and an older
/// sync applying what it read before a newer one would put back a task for the old queue, which
/// ends at once (its queue isn't the stored one) and leaves no poller. So the last sync applies
/// the runtime's definitions as they are then. Those are the newest: reloads run one at a time,
/// each in the order it read the configuration, and each loads what it read before it syncs
/// ([`super::Feeds::reload`]).
pub async fn sync(state: &SharedState) {
    let tasks = &state.feeds.sqs;
    let mut m = tasks.inner.lock().await;
    // The feeds lock is taken inside the task map's; nothing takes them the other way round.
    let (wanted, defined): (HashMap<String, Arc<PollOwner>>, HashSet<String>) = state
        .feeds
        .with(|i| {
            let subscribed: HashSet<&str> = i
                .providers
                .values()
                .filter_map(|p| p.def.as_ref().filter(|d| d.enabled)?.sqs_queue())
                .collect();
            let wanted = i
                .sqs_queues
                .iter()
                .filter(|(id, _)| subscribed.contains(id.as_str()))
                .map(|(id, (q, poll_gen))| {
                    (
                        id.clone(),
                        Arc::new(PollOwner {
                            queue: q.clone(),
                            poll_gen: *poll_gen,
                        }),
                    )
                })
                .collect();
            (wanted, i.sqs_queues.keys().cloned().collect())
        })
        .unwrap_or_default();
    m.tasks.retain(|id, t| {
        // A task that ended by itself is started again below while it is wanted.
        if wanted.get(id).is_some_and(|next| *next == t.owner) && !t.handle.is_finished() {
            return true;
        }
        t.cancel.cancel();
        false
    });
    let polls = &mut *m;
    polls.skipped_reasons.retain(|id, _| polls.tasks.contains_key(id));
    if !std::mem::replace(&mut m.started, true) {
        m.polled.extend(defined.iter().cloned());
        // A queue deleted before its alert was resolved (core stopped in between).
        let open = state
            .db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT dedupe_key FROM alerts WHERE kind = 'sqs_queue_down'
                       AND (state = 'open' OR resolved_by_hand = 1)",
                )?;
                let keys = st
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(keys)
            })
            .await
            .unwrap_or_default();
        m.polled.extend(
            open.iter()
                .filter_map(|k| k.strip_prefix("sqs_queue_down:"))
                .map(str::to_owned),
        );
    }
    let left: Vec<String> = m
        .polled
        .iter()
        .filter(|q| !wanted.contains_key(*q))
        .cloned()
        .collect();
    for (id, owner) in wanted {
        m.polled.insert(id.clone());
        if m.tasks.contains_key(&id) {
            continue;
        }
        let cancel = state.shutdown.child_token();
        let generation = state
            .feeds
            .sqs
            .next_gen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let handle = spawn_poller(state.clone(), Arc::clone(&owner), cancel.clone(), generation);
        m.tasks.insert(
            id,
            Task {
                owner,
                cancel,
                generation,
                handle,
            },
        );
    }
    state.feeds.retain_queue_pools(|q| m.tasks.contains_key(q));
    // The tasks of these queues are stopped above, so nothing they had in flight lands after
    // their streaks end here. One whose end can't be stored is tried again at the next sync.
    for q in left {
        let by = if defined.contains(&q) {
            "no enabled feed provider subscribes"
        } else {
            "SQS queue deleted"
        };
        if queue_left(state, &q, by).await {
            m.polled.remove(&q);
        }
    }
}

fn spawn_poller(
    s: SharedState,
    owner: Arc<PollOwner>,
    cancel: CancellationToken,
    generation: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let gone = poll(s.clone(), Arc::clone(&owner), cancel.clone()).await;
        if !cancel.is_cancelled() {
            s.feeds.sqs.ended(owner.id(), generation).await;
            if gone {
                restart_if_back(&s, owner).await;
            }
        }
    })
}

/// After a task ended because the stored queue wasn't its own (or had no enabled subscriber), a
/// queue that is already this one again (an edit undone before its reload) starts a task at
/// once: the reload that brought it back may have run while the ending task was still
/// registered. Any other stored queue waits for its own reload, which starts its task.
async fn restart_if_back(state: &SharedState, owner: Arc<PollOwner>) {
    if state
        .db
        .read(move |db| owner.is_current(db))
        .await
        .unwrap_or(false)
    {
        sync(state).await;
    }
}

/// A queue's poll state (`sqs_queue_state`), as the UI API shows it (feed-scheduling.md §6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct QueueState {
    pub last_receive_at: Option<String>,
    pub last_message_at: Option<String>,
    /// Messages received in all (each id once).
    pub received: u64,
    /// Messages that nudged at least one subscriber.
    pub matched: u64,
    /// Messages that nudged no subscriber (deleted all the same).
    pub unmatched: u64,
    /// Messages whose body (or SNS `Message`) isn't JSON: they nudge only the subscribers
    /// without `match`, and count as matched or unmatched as well.
    pub unreadable: u64,
    /// Why the last unreadable message couldn't be read.
    pub last_unreadable: Option<String>,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
    pub receive_failing_since: Option<String>,
    pub delete_failing_since: Option<String>,
}

const STATE_COLUMNS: &str = "last_receive_at, last_message_at, received, matched, unmatched, unreadable,
     last_unreadable, last_error, last_error_at, receive_failing_since, delete_failing_since";

fn state_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<QueueState> {
    let n = |i: usize| r.get::<_, i64>(i).map(crate::util::nonneg);
    Ok(QueueState {
        last_receive_at: r.get(0)?,
        last_message_at: r.get(1)?,
        received: n(2)?,
        matched: n(3)?,
        unmatched: n(4)?,
        unreadable: n(5)?,
        last_unreadable: r.get(6)?,
        last_error: r.get(7)?,
        last_error_at: r.get(8)?,
        receive_failing_since: r.get(9)?,
        delete_failing_since: r.get(10)?,
    })
}

/// A queue's stored poll state; none for a queue without one.
pub fn load_state(c: &rusqlite::Connection, queue: &str) -> rusqlite::Result<Option<QueueState>> {
    c.query_row(
        &format!("SELECT {STATE_COLUMNS} FROM sqs_queue_state WHERE queue_id = ?1"),
        [queue],
        state_of,
    )
    .optional()
}

fn store_state(
    tx: &rusqlite::Transaction<'_>,
    queue: &str,
    st: &QueueState,
    recent: &VecDeque<String>,
) -> anyhow::Result<()> {
    let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    tx.execute(
        "UPDATE sqs_queue_state SET last_receive_at = ?2, last_message_at = ?3, received = ?4,
             matched = ?5, unmatched = ?6, unreadable = ?7, last_unreadable = ?8, last_error = ?9,
             last_error_at = ?10, receive_failing_since = ?11, delete_failing_since = ?12,
             recent_ids_json = ?13
         WHERE queue_id = ?1",
        rusqlite::params![
            queue,
            st.last_receive_at,
            st.last_message_at,
            n(st.received),
            n(st.matched),
            n(st.unmatched),
            n(st.unreadable),
            st.last_unreadable,
            st.last_error,
            st.last_error_at,
            st.receive_failing_since,
            st.delete_failing_since,
            serde_json::to_string(recent)?,
        ],
    )?;
    Ok(())
}

fn recent_ids(c: &rusqlite::Connection, queue: &str) -> rusqlite::Result<VecDeque<String>> {
    let j: Option<String> = c
        .query_row(
            "SELECT recent_ids_json FROM sqs_queue_state WHERE queue_id = ?1",
            [queue],
            |r| r.get(0),
        )
        .optional()?;
    Ok(j.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default())
}

/// The dedupe key of a queue's `sqs_queue_down`.
pub fn alert_key(queue: &str) -> String {
    format!("sqs_queue_down:{queue}")
}

/// An `sqs` trigger's condition as the matcher takes it, or why it can't be one.
pub fn condition(m: &SqsMatch) -> Result<Condition, String> {
    let path = JsonPath::parse(&m.path).map_err(|e| format!("path: {e}"))?;
    let is =
        m.is.as_deref()
            .map(Comparison::parse)
            .transpose()
            .map_err(|e| format!("is: {e}"))?;
    Ok(Condition { path, is })
}

/// One enabled provider subscribed to the queue, as the runtime holds it: its nudges are
/// recorded only while the stored provider is still this one.
#[derive(Clone, Debug)]
struct Subscriber {
    provider: String,
    module: String,
    trigger: Trigger,
    creation_gen: Option<i64>,
    trigger_gen: i64,
    receives_messages: bool,
    /// Its `match` (empty: every message); none when a condition can't be parsed (validation
    /// refuses that), which matches nothing.
    conditions: Option<Vec<Condition>>,
}

impl Subscriber {
    fn is_current(&self, db: &rusqlite::Connection) -> anyhow::Result<bool> {
        let trigger: Option<String> = db
            .query_row(
                "SELECT f.trigger_json FROM feed_providers f
                 LEFT JOIN feed_provider_state s ON s.provider_id = f.id
                 WHERE f.id = ?1 AND f.enabled AND s.creation_gen IS ?2 AND coalesce(s.trigger_gen, 0) = ?3",
                rusqlite::params![self.provider, self.creation_gen, self.trigger_gen],
                |row| row.get(0),
            )
            .optional()?;
        Ok(trigger.is_some_and(|t| serde_json::from_str::<Trigger>(&t).ok().as_ref() == Some(&self.trigger)))
    }

    /// Whether a message whose body reads as `doc` nudges this subscriber.
    fn wants(&self, doc: &Result<Value, &'static str>) -> bool {
        self.conditions.as_deref().is_some_and(|c| matches(c, doc))
    }
}

/// Whether a message body parsed with [`document`] matches `conditions` (empty: every message,
/// including unreadable ones).
pub fn matches(conditions: &[Condition], doc: &Result<Value, &'static str>) -> bool {
    match doc {
        Ok(doc) => conditions.iter().all(|c| c.holds(doc)),
        Err(_) => conditions.is_empty(),
    }
}

/// The queue's enabled subscribers as the runtime holds them now.
fn subscribers(state: &SharedState, queue: &str) -> Vec<Subscriber> {
    let reg = state.feeds.registry();
    state
        .feeds
        .with(|i| {
            let mut v: Vec<Subscriber> = i
                .providers
                .iter()
                .filter_map(|(id, p)| {
                    let d = p.def.as_ref().filter(|d| d.enabled)?;
                    let Trigger::Sqs {
                        queue: q, conditions, ..
                    } = &d.trigger
                    else {
                        return None;
                    };
                    (q == queue).then(|| Subscriber {
                        provider: id.clone(),
                        module: d.module.clone(),
                        trigger: d.trigger.clone(),
                        creation_gen: p.generations.route.creation_gen,
                        trigger_gen: p.generations.trigger,
                        receives_messages: reg.receives_sqs_messages(&d.module),
                        conditions: conditions.iter().map(condition).collect::<Result<_, _>>().ok(),
                    })
                })
                .collect();
            v.sort_by(|a, b| a.provider.cmp(&b.provider));
            v
        })
        .unwrap_or_default()
}

/// A message body as the subscribers' conditions read it: its JSON, or an SNS notification's
/// parsed `Message`; else why it can't be read.
pub fn document(body: &str) -> Result<Value, &'static str> {
    parse_document(body).map_err(SqsBodyError::as_str)
}

/// An error a reply carries, without anything the queue sent beyond its error type.
#[derive(Debug, thiserror::Error)]
pub enum SqsError {
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    RouteUnavailable(String),
}

impl SqsError {
    pub fn is_route_unavailable(&self) -> bool {
        matches!(self, Self::RouteUnavailable(_))
    }
}

/// The bounded fields Picket retains from an SDK message.
#[derive(Clone, Debug)]
pub struct MessageIds {
    pub id: String,
    pub receipt: String,
}

/// A received message: its ids, body, and attributes, until it is matched.
///
/// [`fmt::Debug`] omits `body` and attribute values.
pub struct Received {
    pub ids: MessageIds,
    pub body: Option<String>,
    pub sent_at: Option<Timestamp>,
    pub message_group_id: Option<String>,
    pub attributes: BTreeMap<String, SqsAttribute>,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received")
            .field("id", &self.ids.id)
            .field("body_bytes", &self.body.as_deref().map_or(0, str::len))
            .field("sent_at", &self.sent_at)
            .field("message_group_id", &self.message_group_id)
            .field("attributes", &self.attributes.len())
            .finish()
    }
}

/// A deduplicated new message with its raw payload, attributes, and parsed JSON document (or why
/// it couldn't be read).
///
/// [`fmt::Debug`] omits `body` and attribute values.
pub struct NewMessage {
    pub id: String,
    pub body: String,
    pub sent_at: Option<Timestamp>,
    pub message_group_id: Option<String>,
    pub attributes: BTreeMap<String, SqsAttribute>,
    pub doc: Result<Value, &'static str>,
}

impl fmt::Debug for NewMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewMessage")
            .field("id", &self.id)
            .field("body_bytes", &self.body.len())
            .field("sent_at", &self.sent_at)
            .field("message_group_id", &self.message_group_id)
            .field("attributes", &self.attributes.len())
            .finish()
    }
}

impl NewMessage {
    /// Converts this received message into an SDK [`SqsMessage`] stamped with `received_at`.
    pub fn into_sdk_message(self, received_at: Timestamp) -> SqsMessage {
        SqsMessage {
            id: self.id,
            body: self.body,
            sent_at: self.sent_at,
            message_group_id: self.message_group_id,
            received_at,
            attributes: self.attributes,
        }
    }
}

/// Splits `messages` into messages not in `seen` (deduplicated within the batch too, each parsed
/// with [`document`]) and every message's id and receipt handle for deletion.
pub fn deduplicate_batch(
    messages: Vec<Received>,
    seen: &VecDeque<String>,
) -> (Vec<NewMessage>, Vec<MessageIds>) {
    let mut ids = Vec::with_capacity(messages.len());
    let mut fresh = Vec::new();
    let mut batch_seen: HashSet<String> = HashSet::new();
    for m in messages {
        if !seen.contains(&m.ids.id) && batch_seen.insert(m.ids.id.clone()) {
            let body = m.body.unwrap_or_default();
            let doc = document(&body);
            fresh.push(NewMessage {
                id: m.ids.id.clone(),
                body,
                sent_at: m.sent_at,
                message_group_id: m.message_group_id,
                attributes: m.attributes,
                doc,
            });
        }
        ids.push(m.ids);
    }
    (fresh, ids)
}

/// A new message as matched: its payload fields, whom it nudges (indexes into the subscribers),
/// and why its body couldn't be read.
#[derive(Clone)]
struct Matched {
    id: String,
    body: String,
    sent_at: Option<Timestamp>,
    message_group_id: Option<String>,
    attributes: BTreeMap<String, SqsAttribute>,
    nudges: Vec<usize>,
    unreadable: Option<&'static str>,
}

/// What one round of deletes left.
#[derive(Default)]
pub struct DeleteRound {
    /// Messages whose delete is worth retrying with the same receipt handle.
    pub retry: Vec<MessageIds>,
    /// Messages whose delete can't succeed with this receipt handle
    /// (a sender fault or invalid receipt): retried once they come back with a fresh one.
    pub stale: Vec<MessageIds>,
    /// What went wrong, if anything did.
    pub error: Option<String>,
    /// True when a delete attempt was skipped because no usable route existed.
    pub route_unavailable: bool,
}

/// One message whose delete waits for a retry.
#[derive(Clone, Debug)]
struct PendingDelete {
    /// The newest receipt handle.
    msg: MessageIds,
    /// When its delete first failed.
    since: tokio::time::Instant,
    /// False when SQS said this handle can't succeed: no retry until the message comes back with
    /// a fresh one.
    usable: bool,
}

/// Deletes waiting for a retry, in memory (after a restart their messages come back and are
/// deleted then, ignored by id).
#[derive(Default)]
struct Pending {
    entries: Vec<PendingDelete>,
    failures: u32,
    next_try: Option<tokio::time::Instant>,
}

/// What a settled round of deletes means for the delete streak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Streak {
    /// Every delete tried went through and nothing is pending: the streak ends.
    Ended,
    /// An entry failed (one that can't succeed with its receipt handle included).
    Failing(String),
    /// Nothing that ends or starts it: deletes still pending, or an entry that aged out or was
    /// dropped past the cap without a delete going through (its message comes back and is
    /// deleted then).
    Unchanged,
}

impl Pending {
    /// The messages to retry now: those whose receipt handle may still work, once the backoff
    /// allows.
    fn due(&self, now: tokio::time::Instant) -> Vec<MessageIds> {
        if self.next_try.is_some_and(|t| t > now) {
            return vec![];
        }
        self.entries
            .iter()
            .filter(|e| e.usable)
            .map(|e| e.msg.clone())
            .collect()
    }

    /// How long a paused loop waits before it looks again: [`PAUSE_TICK`], or less when a retry is
    /// due sooner. A retry time that has passed leaves only deletes that can't succeed before
    /// their messages come back, so nothing is due.
    fn pause_tick(&self, now: tokio::time::Instant) -> Duration {
        self.next_try
            .filter(|t| *t > now)
            .map_or(PAUSE_TICK, |t| (t - now).min(PAUSE_TICK))
    }

    /// A received message whose delete is pending takes the fresh receipt handle it came back
    /// with and stays for the pending backoff; true when it was pending.
    fn refresh(&mut self, m: &MessageIds) -> bool {
        match self.entries.iter_mut().find(|e| e.msg.id == m.id) {
            Some(e) => {
                e.msg.receipt = m.receipt.clone();
                e.usable = true;
                true
            }
            None => false,
        }
    }

    /// Takes in a round's result for the messages it tried: deleted ones leave, failed ones stay
    /// (their first failure kept), entries past [`MAX_DELETE_AGE`] or past
    /// [`MAX_PENDING_DELETES`] go; what that means for the delete streak.
    fn settle(&mut self, tried: &[MessageIds], round: &DeleteRound, now: tokio::time::Instant) -> Streak {
        let failed: std::collections::HashSet<&str> = round
            .retry
            .iter()
            .chain(&round.stale)
            .map(|m| m.id.as_str())
            .collect();
        self.entries
            .retain(|e| failed.contains(e.msg.id.as_str()) || !tried.iter().any(|t| t.id == e.msg.id));
        for (m, usable) in round
            .retry
            .iter()
            .map(|m| (m, true))
            .chain(round.stale.iter().map(|m| (m, false)))
        {
            match self.entries.iter_mut().find(|e| e.msg.id == m.id) {
                Some(e) => {
                    e.msg.receipt = m.receipt.clone();
                    e.usable = usable;
                }
                None => self.entries.push(PendingDelete {
                    msg: m.clone(),
                    since: now,
                    usable,
                }),
            }
        }
        let before = self.entries.len();
        self.entries
            .retain(|e| now.saturating_duration_since(e.since) < MAX_DELETE_AGE);
        while self.entries.len() > MAX_PENDING_DELETES {
            self.entries.remove(0);
        }
        let gone = before - self.entries.len();
        if let Some(e) = &round.error {
            self.failures = self.failures.saturating_add(1);
            self.next_try = Some(now + backoff(self.failures));
            let mut msg = e.clone();
            if !round.stale.is_empty() {
                msg.push_str("; it is deleted when its message comes back with a fresh receipt handle");
            }
            return Streak::Failing(msg);
        }
        if round.route_unavailable {
            self.next_try = Some(now + Duration::from_secs(30));
            return Streak::Unchanged;
        }
        if self.entries.is_empty() {
            self.failures = 0;
            self.next_try = None;
            // An entry that aged out or was dropped never went through: the streak stays until a
            // delete does (feed-scheduling.md §7 Errors).
            if gone == 0 {
                return Streak::Ended;
            }
        }
        Streak::Unchanged
    }
}

/// Outcome of recording a poll step in storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// Persisted cleanly; polling continues (and received messages may now be deleted).
    Stored,
    /// Transient storage failure or stale snapshot: leave received messages in SQS and back off.
    Retry,
    /// The poller no longer owns this queue: exit returning `true`.
    Gone,
}

/// State checked before each receive (pacing and recent message deduplication).
pub enum PollReady<S> {
    /// Ready to long-poll with the recent message ids and a caller-owned snapshot.
    Ready { seen: VecDeque<String>, snapshot: S },
    /// Every subscriber already has a pending nudge or running check; pause until notified.
    Paused,
    /// No enabled subscribers remain: exit returning `true`.
    Stop,
}

/// Caller-specific storage and status hooks for [`poll_loop`], shared by Core and the standalone
/// provider runner.
#[async_trait::async_trait]
pub trait PollHooks: Send {
    type Snapshot: Send;

    /// Checks pacing and loads recent message ids before each receive.
    async fn prepare(&mut self) -> PollReady<Self::Snapshot>;
    /// Clears any route-unavailable state after a receive attempt runs.
    async fn on_route_available(&mut self);
    /// Records that a receive was deferred because no route was available.
    async fn on_route_unavailable(&mut self, reason: &str);
    /// Resolves when routes may have changed, waking a route-unavailable wait early.
    async fn wait_route_change(&mut self) {
        std::future::pending().await
    }
    /// Records a failed receive attempt.
    async fn on_receive_failed(&mut self, error: &str) -> StepOutcome;
    /// Persists any new messages and pending nudges before [`poll_loop`] deletes `messages`.
    /// Returning [`StepOutcome::Retry`] skips deletion so SQS redelivers after visibility timeout.
    async fn on_messages(
        &mut self,
        messages: Vec<Received>,
        seen: &VecDeque<String>,
        snapshot: Self::Snapshot,
    ) -> (StepOutcome, Vec<MessageIds>);
    /// Records a delete streak transition.
    async fn on_delete_streak(&mut self, streak: Streak) -> StepOutcome;
}

/// Runs a cancellable delete round and reports its streak transition through `hooks`.
async fn delete_messages<H: PollHooks>(
    clock: &crate::clock::Clock,
    cancel: &CancellationToken,
    pending: &mut Pending,
    tried: &[MessageIds],
    client: &QueueClient,
    hooks: &mut H,
) -> StepOutcome {
    let Some(round) = cancel.run_until_cancelled(client.delete_all(tried)).await else {
        return StepOutcome::Gone;
    };
    let streak = pending.settle(tried, &round, clock.instant());
    hooks.on_delete_streak(streak).await
}

/// Shared SQS long-poll, pacing, backoff and delete-retry loop used by Core and the standalone
/// provider runner. Returns `true` when stopped by [`StepOutcome::Gone`] or [`PollReady::Stop`],
/// and `false` when stopped by `cancel`.
pub async fn poll_loop<H: PollHooks>(
    client: &QueueClient,
    clock: &crate::clock::Clock,
    cancel: &CancellationToken,
    checked: &tokio::sync::Notify,
    hooks: &mut H,
) -> bool {
    let mut failures = 0u32;
    let mut pending = Pending::default();
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        // Deletes that failed are retried on their own backoff, without holding up receives (a
        // message whose delete keeps failing comes back and is ignored by id meanwhile).
        let tried = pending.due(clock.instant());
        if !tried.is_empty()
            && delete_messages(clock, cancel, &mut pending, &tried, client, hooks).await == StepOutcome::Gone
        {
            return !cancel.is_cancelled();
        }
        // Pacing: no poll while every subscriber has a nudge pending or a check running.
        // Register the wake notification before `prepare` reads the state so no completion is lost.
        let wake_checked = checked.notified();
        tokio::pin!(wake_checked);
        wake_checked.as_mut().enable();
        let (seen, snapshot) = match hooks.prepare().await {
            PollReady::Stop => return true,
            PollReady::Paused => {
                let tick = pending.pause_tick(clock.instant());
                tokio::select! {
                    () = cancel.cancelled() => return false,
                    () = &mut wake_checked => {}
                    () = sleep(clock, cancel, tick.max(Duration::from_millis(50))) => {}
                }
                continue;
            }
            PollReady::Ready { seen, snapshot } => (seen, snapshot),
        };
        let r = tokio::select! {
            _ = cancel.cancelled() => return false,
            r = client.receive() => r,
        };
        let msgs = match r {
            Ok(messages) => {
                hooks.on_route_available().await;
                messages
            }
            Err(e) if e.is_route_unavailable() => {
                hooks.on_route_unavailable(&e.to_string()).await;
                tokio::select! {
                    _ = cancel.cancelled() => return false,
                    _ = hooks.wait_route_change() => {
                        pending.next_try = None;
                    }
                    _ = sleep(clock, cancel, Duration::from_secs(30)) => {}
                }
                continue;
            }
            Err(e) => {
                hooks.on_route_available().await;
                failures = failures.saturating_add(1);
                if hooks.on_receive_failed(&e.to_string()).await == StepOutcome::Gone {
                    return !cancel.is_cancelled();
                }
                sleep_receive_backoff(clock, cancel, backoff(failures)).await;
                continue;
            }
        };
        let (outcome, msgs) = hooks.on_messages(msgs, &seen, snapshot).await;
        match outcome {
            StepOutcome::Gone => return !cancel.is_cancelled(),
            StepOutcome::Retry => {
                // Leave the messages in SQS so they can return after their visibility timeout.
                failures = failures.saturating_add(1);
                sleep_receive_backoff(clock, cancel, backoff(failures)).await;
                continue;
            }
            StepOutcome::Stored => failures = 0,
        }
        // A message whose delete is pending takes its fresh receipt handle and waits for
        // the pending backoff; the others are deleted now.
        let fresh: Vec<MessageIds> = msgs.iter().filter(|m| !pending.refresh(m)).cloned().collect();
        if !fresh.is_empty() {
            if delete_messages(clock, cancel, &mut pending, &fresh, client, hooks).await == StepOutcome::Gone
            {
                return !cancel.is_cancelled();
            }
        } else if !msgs.is_empty() {
            // The queue handed back only messages whose delete is pending (a visibility
            // timeout shorter than the backoff): the next receive waits for their retry,
            // at most a long poll's time, so receives and DB writes don't spin.
            let wait = pending
                .next_try
                .map_or(Duration::ZERO, |t| t.saturating_duration_since(clock.instant()))
                .min(Duration::from_secs(u64::from(WAIT_SECONDS)));
            let deadline = clock.instant() + wait;
            sleep_until(clock, cancel, deadline).await;
        }
    }
}

/// The next retry delay: 1, 2, 4 … s, up to 5 min.
pub fn backoff(failures: u32) -> Duration {
    crate::queues::Backoff {
        first: Duration::from_secs(1),
        cap: MAX_BACKOFF,
        jitter: false,
    }
    .delay(failures)
}

/// What one step of the task changes in the queue's state.
enum Event<'a> {
    /// The task started: nothing is pending (deletes live in memory), so a delete streak ends.
    Start,
    ReceiveOk,
    /// New messages, as matched against `subscribers` (a successful receive).
    Received {
        messages: &'a [Matched],
        subscribers: &'a [Subscriber],
    },
    ReceiveFailed(&'a str),
    /// Deletes went through with nothing left pending.
    DeleteDone,
    /// A delete entry failed.
    DeleteFailed(&'a str),
}

/// Whether [`record`] stored its event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recorded {
    Stored,
    /// The task was stopped, or the queue is gone or no longer this one: the task ends.
    Gone,
    /// The database refused it (the caller decides what that means: a nudge deletes nothing).
    Failed,
    /// The queue's subscribers changed (an edit, a new or a disabled one) since the poll read
    /// them: nothing is recorded, and the messages come back once the runtime has the edit.
    Stale,
}

/// Applies an event to the queue's stored state, the subscribers' nudges, and `sqs_queue_down`
/// (in one transaction), unless the task was stopped (`cancel`).
async fn record(
    state: &SharedState,
    owner: &Arc<PollOwner>,
    cancel: &CancellationToken,
    ev: Event<'_>,
) -> Recorded {
    record_nudges(state, owner, cancel, ev).await.0
}

/// [`record`], with the providers it nudged.
async fn record_nudges(
    state: &SharedState,
    owner: &Arc<PollOwner>,
    cancel: &CancellationToken,
    ev: Event<'_>,
) -> (Recorded, Vec<String>) {
    let now = state.clock.now();
    // Whether a check has seen the nudge is told by `nudge_seq`, not by this time.
    let nudged_at = state.clock.now_ts();
    let queue = owner.id().to_string();
    let owner = Arc::clone(owner);
    let cancel = cancel.clone();
    let threshold = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::SQS_QUEUE_DOWN);
    let alerts = state.alerts.clone();
    // What the transaction needs of the event, owned.
    enum Step {
        Start,
        Receive(Vec<Matched>, Vec<Subscriber>),
        ReceiveFailed(String),
        DeleteDone,
        DeleteFailed(String),
    }
    let registry = state.config.modules.downloads.clone();
    let step = match ev {
        Event::Start => Step::Start,
        Event::ReceiveOk => Step::Receive(vec![], vec![]),
        Event::Received {
            messages,
            subscribers,
        } => Step::Receive(messages.to_vec(), subscribers.to_vec()),
        Event::ReceiveFailed(e) => Step::ReceiveFailed(e.to_string()),
        Event::DeleteDone => Step::DeleteDone,
        Event::DeleteFailed(e) => Step::DeleteFailed(e.to_string()),
    };
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            // A stopped task writes nothing (its successor, or nobody, owns the state now): the
            // writer runs one transaction at a time, and whoever stops a task cancels it before
            // it ends the queue's state (`sqs::sync` before [`queue_left`]), so a result of a
            // request still in flight never lands after that (README §2 Alerts).
            if cancel.is_cancelled() || !owner.is_current(&tx)? {
                return Ok::<_, anyhow::Error>(Err(Recorded::Gone));
            }
            let q = owner.id();
            let mut st = load_state(&tx, q)?.unwrap_or_default();
            let mut recent = recent_ids(&tx, q)?;
            let ts = crate::util::ts(&now);
            let mut nudged = Vec::new();
            // A failure dated ahead of now counts from now, or its delay would never pass.
            for since in [&mut st.receive_failing_since, &mut st.delete_failing_since] {
                *since = since.take().map(|t| t.min(ts.clone()));
            }
            let error = match step {
                Step::Start => {
                    st.delete_failing_since = None;
                    None
                }
                Step::Receive(messages, subscribers) => {
                    st.last_receive_at = Some(ts.clone());
                    st.receive_failing_since = None;
                    // Another build of a plugin may want the bodies that this poll didn't keep.
                    let as_polled = subscribers
                        .iter()
                        .all(|s| s.receives_messages == registry.receives_sqs_messages(&s.module));
                    if !messages.is_empty() && !(as_polled && subscribers_current(&tx, q, &subscribers)?) {
                        return Ok(Err(Recorded::Stale));
                    }
                    nudged = record_messages(&tx, q, &mut st, &mut recent, messages, &subscribers, &ts, &nudged_at)?;
                    None
                }
                Step::ReceiveFailed(e) => {
                    st.receive_failing_since.get_or_insert(ts.clone());
                    Some(e)
                }
                Step::DeleteDone => {
                    st.delete_failing_since = None;
                    None
                }
                Step::DeleteFailed(e) => {
                    st.delete_failing_since.get_or_insert(ts.clone());
                    Some(e)
                }
            };
            if let Some(e) = &error {
                st.last_error = Some(crate::util::sanitize_for_message(e, 300));
                st.last_error_at = Some(ts.clone());
            }
            store_state(&tx, q, &st, &recent)?;
            // Receives or deletes failing for its threshold (1 h) raise the alert; both working
            // again resolve it.
            let since = [&st.receive_failing_since, &st.delete_failing_since]
                .into_iter()
                .flatten()
                .filter_map(|s| crate::util::parse_ts(s))
                .min();
            let which: Vec<&str> = [
                st.receive_failing_since.as_ref().map(|_| "receive"),
                st.delete_failing_since.as_ref().map(|_| "delete"),
            ]
            .into_iter()
            .flatten()
            .collect();
            let fails = match which.as_slice() {
                ["delete"] => "its messages can't be deleted",
                ["receive", "delete"] => "it can't be read, and its messages can't be deleted",
                _ => "it can't be read",
            };
            let spec = RaiseSpec::new(
                "sqs_queue_down",
                Severity::Warning,
                alert_key(q),
                format!("SQS queue {}: {fails}", names::sqs_queue(q)),
                json!({"queue": q, "failing": which, "since": since.map(|s| crate::util::ts(&s)), "last_error": st.last_error}),
            );
            let mut ch = AlertChanges::default();
            if alerts.condition_in(&tx, &spec, since, threshold, now, &mut ch)? {
                alerts.refresh_open_in(&tx, &spec, &mut ch)?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok(Ok((ch, nudged)))
        })
        .await;
    match r {
        Ok(Ok((ch, nudged))) => {
            state.alerts.announce(ch);
            (Recorded::Stored, nudged)
        }
        Ok(Err(outcome)) => (outcome, vec![]),
        Err(e) => {
            tracing::warn!(queue = %queue, error = %format!("{e:#}"), "cannot record the SQS queue's state");
            (Recorded::Failed, vec![])
        }
    }
}

/// Counts newly received messages in the queue's state, persists matched payloads for opted-in
/// subscribers, and records the nudges of the subscribers they matched; returns those providers.
/// The caller checked the subscribers are still current ([`subscribers_current`]).
#[expect(
    clippy::too_many_arguments,
    reason = "atomic receive-recording transaction updating queue state, recent ids, payloads, and nudges"
)]
fn record_messages(
    tx: &rusqlite::Transaction<'_>,
    queue_id: &str,
    st: &mut QueueState,
    recent: &mut VecDeque<String>,
    messages: Vec<Matched>,
    subscribers: &[Subscriber],
    ts: &str,
    nudged_at: &str,
) -> anyhow::Result<Vec<String>> {
    let mut hits_by_sub: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (msg_idx, msg) in messages.iter().enumerate() {
        st.last_message_at = Some(ts.to_owned());
        st.received = st.received.saturating_add(1);
        if msg.nudges.is_empty() {
            st.unmatched = st.unmatched.saturating_add(1);
        } else {
            st.matched = st.matched.saturating_add(1);
        }
        if let Some(why) = msg.unreadable {
            st.unreadable = st.unreadable.saturating_add(1);
            st.last_unreadable = Some(why.into());
        }
        for &sub_idx in &msg.nudges {
            hits_by_sub.entry(sub_idx).or_default().push(msg_idx);
        }
        recent.push_back(msg.id.clone());
    }
    while recent.len() > RECENT_IDS {
        recent.pop_front();
    }
    let mut nudged = Vec::with_capacity(hits_by_sub.len());
    for (sub_idx, msg_indices) in hits_by_sub {
        let sub = &subscribers[sub_idx];
        let p = &sub.provider;
        super::store::ensure_provider_state(tx, p)?;
        let last_id = &messages[*msg_indices.last().unwrap_or(&0)].id;
        if sub.receives_messages {
            let (seq, overflow_seq): (i64, i64) = tx.query_row(
                "SELECT nudge_seq, sqs_overflow_seq FROM feed_provider_state WHERE provider_id = ?1",
                [p],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let batch_msgs: Vec<SqsMessage> = msg_indices
                .iter()
                .map(|&idx| {
                    let m = &messages[idx];
                    SqsMessage {
                        id: m.id.clone(),
                        body: m.body.clone(),
                        sent_at: m.sent_at,
                        message_group_id: m.message_group_id.clone(),
                        received_at: crate::util::parse_ts(nudged_at).unwrap_or(Timestamp::UNIX_EPOCH),
                        attributes: m.attributes.clone(),
                    }
                })
                .collect();
            let (seq, overflow_seq) =
                insert_pending_messages(tx, p, queue_id, &batch_msgs, seq, overflow_seq)?;
            // The nudge and payloads are durable before the batch is deleted. A full check that is still to
            // come stays one.
            tx.execute(
                "UPDATE feed_provider_state
                 SET nudged_at = ?2, due_cause = coalesce(due_cause, 'sqs'), last_nudge_at = ?2,
                     last_nudge_message = ?3, nudge_seq = ?4, sqs_overflow_seq = ?5
                 WHERE provider_id = ?1",
                rusqlite::params![p, nudged_at, last_id, seq, overflow_seq],
            )?;
        } else {
            // The nudge is durable before the batch is deleted.
            tx.execute(
                "UPDATE feed_provider_state
                 SET nudged_at = ?2, due_cause = 'sqs', last_nudge_at = ?2,
                     last_nudge_message = ?3, nudge_seq = nudge_seq + 1
                 WHERE provider_id = ?1",
                rusqlite::params![p, nudged_at, last_id],
            )?;
        }
        nudged.push(p.clone());
    }
    Ok(nudged)
}

/// Persists matched SQS messages and their attributes into `feed_provider_sqs_messages` /
/// `feed_provider_sqs_message_attributes` within `tx`, bounded by [`MAX_PENDING_MESSAGES`] and
/// [`MAX_PENDING_BYTES`]. Returns the updated `(nudge_seq, sqs_overflow_seq)`. Shared by Core
/// and `picket-provider-run`.
pub fn insert_pending_messages(
    tx: &rusqlite::Transaction<'_>,
    provider_id: &str,
    queue_id: &str,
    messages: &[SqsMessage],
    mut seq: i64,
    mut overflow_seq: i64,
) -> rusqlite::Result<(i64, i64)> {
    let (mut pending_count, mut pending_bytes): (usize, usize) = tx.query_row(
        "SELECT count(*), coalesce(sum(byte_len), 0)
         FROM feed_provider_sqs_messages WHERE provider_id = ?1",
        [provider_id],
        |r| {
            Ok((
                usize::try_from(r.get::<_, i64>(0)?.max(0)).unwrap_or(usize::MAX),
                usize::try_from(r.get::<_, i64>(1)?.max(0)).unwrap_or(usize::MAX),
            ))
        },
    )?;
    for m in messages {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM feed_provider_sqs_messages
                WHERE provider_id = ?1 AND queue_id = ?2 AND message_id = ?3
             )",
            rusqlite::params![provider_id, queue_id, m.id],
            |r| r.get(0),
        )?;
        if exists {
            continue;
        }
        seq = seq.saturating_add(1);
        let byte_len = m.byte_len();
        if overflow_seq == 0
            && pending_count < MAX_PENDING_MESSAGES
            && pending_bytes.saturating_add(byte_len) <= MAX_PENDING_BYTES
        {
            insert_one_pending_message(tx, provider_id, queue_id, seq, m, byte_len)?;
            pending_count = pending_count.saturating_add(1);
            pending_bytes = pending_bytes.saturating_add(byte_len);
        } else {
            overflow_seq = seq;
        }
    }
    Ok((seq, overflow_seq))
}

fn insert_one_pending_message(
    tx: &rusqlite::Transaction<'_>,
    provider_id: &str,
    queue_id: &str,
    seq: i64,
    m: &SqsMessage,
    byte_len: usize,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO feed_provider_sqs_messages(
             provider_id, seq, queue_id, message_id, body, sent_at,
             message_group_id, received_at, byte_len
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            provider_id,
            seq,
            queue_id,
            m.id,
            m.body,
            m.sent_at.as_ref().map(crate::util::ts),
            m.message_group_id,
            crate::util::ts(&m.received_at),
            crate::util::sat_i64(byte_len),
        ],
    )?;
    for (name, attr) in &m.attributes {
        let (str_val, bin_val) = match &attr.value {
            SqsAttributeValue::String(s) => (Some(s.as_str()), None),
            SqsAttributeValue::Binary(b) => (None, Some(b.as_ref())),
        };
        tx.execute(
            "INSERT INTO feed_provider_sqs_message_attributes(
                 provider_id, message_seq, name, data_type, string_value, binary_value
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![provider_id, seq, name, attr.data_type, str_val, bin_val],
        )?;
    }
    Ok(())
}

/// Deletes pending SQS message rows and attributes up to `seen_seq` for `provider_id`. Shared by
/// Core and `picket-provider-run`.
pub fn consume_pending_rows(
    tx: &rusqlite::Transaction<'_>,
    provider_id: &str,
    seen_seq: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM feed_provider_sqs_message_attributes
         WHERE provider_id = ?1 AND message_seq <= ?2",
        rusqlite::params![provider_id, seen_seq],
    )?;
    tx.execute(
        "DELETE FROM feed_provider_sqs_messages
         WHERE provider_id = ?1 AND seq <= ?2",
        rusqlite::params![provider_id, seen_seq],
    )?;
    Ok(())
}

/// Deletes all pending SQS message rows and attributes for `provider_id`. Shared by Core and
/// `picket-provider-run`.
pub fn delete_pending_rows(tx: &rusqlite::Transaction<'_>, provider_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM feed_provider_sqs_message_attributes WHERE provider_id = ?1",
        [provider_id],
    )?;
    tx.execute(
        "DELETE FROM feed_provider_sqs_messages WHERE provider_id = ?1",
        [provider_id],
    )?;
    Ok(())
}

/// Drops pending SQS message rows belonging to any queue other than `queue_id` for `provider_id`,
/// returning whether any rows were removed and whether none remain.
pub fn delete_other_queue_pending_rows(
    tx: &rusqlite::Transaction<'_>,
    provider_id: &str,
    queue_id: &str,
) -> rusqlite::Result<(bool, bool)> {
    let has_other: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM feed_provider_sqs_messages
            WHERE provider_id = ?1 AND queue_id != ?2
         )",
        rusqlite::params![provider_id, queue_id],
        |r| r.get(0),
    )?;
    if !has_other {
        return Ok((false, false));
    }
    tx.execute(
        "DELETE FROM feed_provider_sqs_message_attributes
         WHERE provider_id = ?1 AND message_seq IN (
             SELECT seq FROM feed_provider_sqs_messages
             WHERE provider_id = ?1 AND queue_id != ?2
         )",
        rusqlite::params![provider_id, queue_id],
    )?;
    tx.execute(
        "DELETE FROM feed_provider_sqs_messages
         WHERE provider_id = ?1 AND queue_id != ?2",
        rusqlite::params![provider_id, queue_id],
    )?;
    let any_left: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM feed_provider_sqs_messages WHERE provider_id = ?1)",
        [provider_id],
        |r| r.get(0),
    )?;
    Ok((true, !any_left))
}

/// Loads all pending SQS messages up to `max_seq` for `provider_id`, returning `None` when neither
/// pending messages nor an overflow marker exist at or before `max_seq`. Shared by Core and
/// `picket-provider-run`.
pub fn load_pending_delivery(
    c: &rusqlite::Connection,
    provider_id: &str,
    max_seq: i64,
    overflow_seq: i64,
) -> rusqlite::Result<Option<SqsDelivery>> {
    let truncated = overflow_seq > 0 && overflow_seq <= max_seq;
    let mut stmt = c.prepare(
        "SELECT seq, message_id, body, sent_at, message_group_id, received_at
         FROM feed_provider_sqs_messages
         WHERE provider_id = ?1 AND seq <= ?2
         ORDER BY seq ASC",
    )?;
    let mut rows: Vec<(i64, SqsMessage)> = stmt
        .query_map(rusqlite::params![provider_id, max_seq], |r| {
            let seq: i64 = r.get(0)?;
            let id: String = r.get(1)?;
            let body: String = r.get(2)?;
            let sent_at = r
                .get::<_, Option<String>>(3)?
                .as_deref()
                .and_then(crate::util::parse_ts);
            let message_group_id: Option<String> = r.get(4)?;
            let received_at = r
                .get::<_, String>(5)
                .ok()
                .as_deref()
                .and_then(crate::util::parse_ts)
                .unwrap_or(Timestamp::UNIX_EPOCH);
            Ok((
                seq,
                SqsMessage {
                    id,
                    body,
                    sent_at,
                    message_group_id,
                    received_at,
                    attributes: BTreeMap::new(),
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if rows.is_empty() && !truncated {
        return Ok(None);
    }
    if !rows.is_empty() {
        let mut by_seq: HashMap<i64, usize> = HashMap::with_capacity(rows.len());
        for (idx, (seq, _)) in rows.iter().enumerate() {
            by_seq.insert(*seq, idx);
        }
        let mut attr_stmt = c.prepare(
            "SELECT message_seq, name, data_type, string_value, binary_value
             FROM feed_provider_sqs_message_attributes
             WHERE provider_id = ?1 AND message_seq <= ?2
             ORDER BY message_seq ASC, name ASC",
        )?;
        let mut attrs = attr_stmt.query(rusqlite::params![provider_id, max_seq])?;
        while let Some(r) = attrs.next()? {
            let seq: i64 = r.get(0)?;
            let Some(&idx) = by_seq.get(&seq) else {
                continue;
            };
            let name: String = r.get(1)?;
            let data_type: String = r.get(2)?;
            let str_val: Option<String> = r.get(3)?;
            let bin_val: Option<Vec<u8>> = r.get(4)?;
            let value = if let Some(s) = str_val {
                SqsAttributeValue::String(s)
            } else if let Some(b) = bin_val {
                SqsAttributeValue::Binary(bytes::Bytes::from(b))
            } else {
                continue;
            };
            rows[idx]
                .1
                .attributes
                .insert(name, SqsAttribute::typed(data_type, value));
        }
    }
    Ok(Some(SqsDelivery {
        messages: rows.into_iter().map(|(_, m)| m).collect(),
        truncated,
    }))
}

/// Consumes pending SQS messages up to `seen_seq` after a clean check completion, leaving any
/// messages that arrived during the check (`seq > seen_seq`) intact.
pub fn consume_pending(
    tx: &rusqlite::Transaction<'_>,
    provider_id: &str,
    seen_seq: i64,
) -> rusqlite::Result<()> {
    consume_pending_rows(tx, provider_id, seen_seq)?;
    tx.execute(
        "UPDATE feed_provider_state
         SET sqs_overflow_seq = CASE WHEN sqs_overflow_seq <= ?2 THEN 0 ELSE sqs_overflow_seq END,
             nudged_at = CASE WHEN nudge_seq <= ?2 THEN NULL ELSE nudged_at END,
             sqs_failures = 0,
             sqs_retry_at = NULL
         WHERE provider_id = ?1",
        rusqlite::params![provider_id, seen_seq],
    )?;
    Ok(())
}

/// Purges all pending SQS messages and delivery retry state for `provider_id` (on provider
/// deletion, source change, or trigger/queue retargeting).
pub fn clear_provider_pending(tx: &rusqlite::Transaction<'_>, provider_id: &str) -> rusqlite::Result<()> {
    delete_pending_rows(tx, provider_id)?;
    tx.execute(
        "UPDATE feed_provider_state
         SET nudged_at = NULL, sqs_overflow_seq = 0, sqs_failures = 0, sqs_retry_at = NULL
         WHERE provider_id = ?1",
        [provider_id],
    )?;
    Ok(())
}

/// Purges all pending SQS messages received from `queue_id` when that queue's URL changes.
pub fn clear_queue_pending(tx: &rusqlite::Transaction<'_>, queue_id: &str) -> rusqlite::Result<()> {
    let mut stmt =
        tx.prepare("SELECT DISTINCT provider_id FROM feed_provider_sqs_messages WHERE queue_id = ?1")?;
    let providers: Vec<String> = stmt
        .query_map([queue_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);
    for p in providers {
        clear_provider_pending(tx, &p)?;
    }
    Ok(())
}

/// Whether the stored enabled subscribers of `queue` are still exactly `subscribers`, each as it
/// was read: a match edit, a new or a dropped subscriber all change whom a message nudges.
fn subscribers_current(
    tx: &rusqlite::Transaction<'_>,
    queue: &str,
    subscribers: &[Subscriber],
) -> anyhow::Result<bool> {
    let mut st = tx.prepare(
        "SELECT id FROM feed_providers WHERE enabled
             AND json_extract(trigger_json, '$.kind') = 'sqs' AND json_extract(trigger_json, '$.queue') = ?1
         ORDER BY id",
    )?;
    let stored: Vec<String> = st
        .query_map([queue], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if !stored.iter().eq(subscribers.iter().map(|s| &s.provider)) {
        return Ok(false);
    }
    for s in subscribers {
        if !s.is_current(tx)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Matches the messages not seen before against the subscribers, and records them before any
/// delete. Only providers whose nudge is durable are woken.
async fn record_received(
    state: &SharedState,
    owner: &Arc<PollOwner>,
    cancel: &CancellationToken,
    messages: Vec<Received>,
    seen: &VecDeque<String>,
    subscribers: &[Subscriber],
) -> (Recorded, Vec<MessageIds>) {
    let (fresh, ids) = deduplicate_batch(messages, seen);
    let matched: Vec<Matched> = fresh
        .into_iter()
        .map(|m| {
            let nudges = subscribers
                .iter()
                .enumerate()
                .filter(|(_, s)| s.wants(&m.doc))
                .map(|(i, _)| i)
                .collect();
            Matched {
                id: m.id,
                body: m.body,
                sent_at: m.sent_at,
                message_group_id: m.message_group_id,
                attributes: m.attributes,
                nudges,
                unreadable: m.doc.err(),
            }
        })
        .collect();
    if matched.is_empty() {
        return (record(state, owner, cancel, Event::ReceiveOk).await, ids);
    }
    let (outcome, nudged) = record_nudges(
        state,
        owner,
        cancel,
        Event::Received {
            messages: &matched,
            subscribers,
        },
    )
    .await;
    if outcome == Recorded::Stored {
        tracing::info!(queue = %owner.id(), messages = matched.len(), providers = nudged.len(), "SQS messages");
        for p in &nudged {
            state.feeds.want_now(p, Cause::Sqs);
        }
    }
    (outcome, ids)
}

/// The queue's recent message ids, and which of `subscribers` have a nudge pending.
async fn stored(
    state: &SharedState,
    queue: &str,
    subscribers: &[Subscriber],
) -> (VecDeque<String>, HashSet<String>) {
    let q = queue.to_string();
    let providers: Vec<String> = subscribers.iter().map(|s| s.provider.clone()).collect();
    state
        .db
        .read(move |c| {
            let ids = recent_ids(c, &q)?;
            let mut nudged = HashSet::new();
            for p in providers {
                if super::store::load_provider_state(c, &p)?.nudged_at.is_some() {
                    nudged.insert(p);
                }
            }
            Ok::<_, anyhow::Error>((ids, nudged))
        })
        .await
        .unwrap_or_default()
}

/// The credentials: the secret access key resolved from its `${secret:name}` reference, the
/// access key id as typed or resolved from its reference.
async fn creds(state: &SharedState, q: &SqsQueueDef) -> Result<Credentials, SqsError> {
    let v = serde_json::json!({"a": q.access_key_id, "s": q.secret_access_key});
    let values = state
        .config
        .secret_values(q.secret_refs())
        .await
        .map_err(|_| SqsError::Failed("the AWS keys' secrets can't be read".into()))?;
    let r = picket_lookup::secrets::resolve(&v, &values)
        .map_err(|_| SqsError::Failed("the AWS keys' secrets have no value yet".into()))?;
    let get = |k: &str| {
        r.config
            .get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let (id, key) = (get("a"), get("s"));
    if id.is_empty() || key.is_empty() {
        return Err(SqsError::Failed("the AWS keys' secrets have no value yet".into()));
    }
    Ok(Credentials::new(id, key, None, None, "picket"))
}

impl From<Recorded> for StepOutcome {
    fn from(r: Recorded) -> Self {
        match r {
            Recorded::Stored => Self::Stored,
            Recorded::Failed | Recorded::Stale => Self::Retry,
            Recorded::Gone => Self::Gone,
        }
    }
}

struct CorePoller {
    state: SharedState,
    owner: Arc<PollOwner>,
    cancel: CancellationToken,
    route_changes: tokio::sync::watch::Receiver<u64>,
}

#[async_trait::async_trait]
impl PollHooks for CorePoller {
    type Snapshot = Vec<Subscriber>;

    async fn prepare(&mut self) -> PollReady<Self::Snapshot> {
        let queue = self.owner.id();
        let subscribers = subscribers(&self.state, queue);
        if subscribers.is_empty() {
            // The reload that left it without one stops this task.
            return PollReady::Stop;
        }
        let (seen, nudged) = stored(&self.state, queue, &subscribers).await;
        if subscribers
            .iter()
            .all(|s| nudged.contains(&s.provider) || self.state.feeds.is_checking(&s.provider))
        {
            return PollReady::Paused;
        }
        PollReady::Ready {
            seen,
            snapshot: subscribers,
        }
    }

    async fn on_route_available(&mut self) {
        self.state
            .feeds
            .sqs
            .set_skipped_reason(self.owner.id(), None)
            .await;
    }

    async fn on_route_unavailable(&mut self, reason: &str) {
        let queue = self.owner.id();
        let prev = self.state.feeds.sqs.skipped_reason(queue).await;
        if prev.as_deref() != Some(reason) {
            tracing::info!(queue = %queue, reason = %reason, "SQS poll skipped: route unavailable");
        }
        self.state
            .feeds
            .sqs
            .set_skipped_reason(queue, Some(reason.to_owned()))
            .await;
    }

    async fn wait_route_change(&mut self) {
        if self.route_changes.changed().await.is_err() {
            std::future::pending().await
        }
    }

    async fn on_receive_failed(&mut self, error: &str) -> StepOutcome {
        record(
            &self.state,
            &self.owner,
            &self.cancel,
            Event::ReceiveFailed(error),
        )
        .await
        .into()
    }

    async fn on_messages(
        &mut self,
        messages: Vec<Received>,
        seen: &VecDeque<String>,
        subscribers: Self::Snapshot,
    ) -> (StepOutcome, Vec<MessageIds>) {
        let (outcome, ids) = record_received(
            &self.state,
            &self.owner,
            &self.cancel,
            messages,
            seen,
            &subscribers,
        )
        .await;
        (outcome.into(), ids)
    }

    async fn on_delete_streak(&mut self, streak: Streak) -> StepOutcome {
        match streak {
            Streak::Ended => record(&self.state, &self.owner, &self.cancel, Event::DeleteDone)
                .await
                .into(),
            Streak::Failing(msg) => record(&self.state, &self.owner, &self.cancel, Event::DeleteFailed(&msg))
                .await
                .into(),
            Streak::Unchanged => StepOutcome::Stored,
        }
    }
}

/// One queue's long-poll loop, until it is stopped (`cancel`) or the stored queue is no longer
/// this one (then `true`: [`sync`] starts it again once it is wanted).
async fn poll(state: SharedState, owner: Arc<PollOwner>, cancel: CancellationToken) -> bool {
    let queue = owner.id();
    let Some((region, _, _)) = crate::config::validate::parse_queue_url(&owner.queue.queue_url) else {
        return false;
    };
    let Some(client) = QueueClient::for_core(&state, Arc::clone(&owner), region) else {
        return false;
    };
    // Nothing is taken from the queue while a recovered instance's first start is unconfirmed:
    // a rollback would lose what was recorded, and the queue can't send it again (decision
    // record 0240).
    tokio::select! {
        () = state.recovery.wait_confirmed() => {}
        () = cancel.cancelled() => return false,
    }
    let route_changes = state.routes.subscribe();
    tracing::info!(queue = %queue, "SQS queue polling");
    if record(&state, &owner, &cancel, Event::Start).await == Recorded::Gone {
        return true;
    }
    let mut hooks = CorePoller {
        state: state.clone(),
        owner,
        cancel: cancel.clone(),
        route_changes,
    };
    poll_loop(&client, &state.clock, &cancel, &state.feeds.checked, &mut hooks).await
}

async fn sleep(clock: &crate::clock::Clock, cancel: &CancellationToken, d: Duration) {
    sleep_until(clock, cancel, clock.instant() + d).await;
}

async fn sleep_until(
    clock: &crate::clock::Clock,
    cancel: &CancellationToken,
    deadline: tokio::time::Instant,
) {
    cancel.run_until_cancelled(clock.sleep_until(deadline)).await;
}

async fn sleep_receive_backoff(clock: &crate::clock::Clock, cancel: &CancellationToken, d: Duration) {
    let deadline = clock.instant() + d;
    sleep_until(clock, cancel, deadline).await;
}

/// A queue deleted, or left without an enabled subscriber: its `sqs_queue_down` resolves (`by`)
/// and the receive and delete streaks end, as nothing reads the queue any more
/// (feed-scheduling.md §7, README §2 Alerts). The caller stopped the task first ([`sync`]), so
/// nothing it had in flight lands after this. False when that couldn't be stored.
async fn queue_left(state: &SharedState, queue: &str, by: &'static str) -> bool {
    let alerts = state.alerts.clone();
    let q = queue.to_string();
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE sqs_queue_state SET receive_failing_since = NULL, delete_failing_since = NULL
                 WHERE queue_id = ?1",
                [&q],
            )?;
            let mut ch = AlertChanges::default();
            alerts.resolve_in(&tx, &alert_key(&q), Some(&json!({"by": by})), &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await;
    match r {
        Ok(ch) => {
            state.alerts.announce(ch);
            true
        }
        Err(e) => {
            tracing::warn!(queue = %queue, error = %format!("{e:#}"), "cannot end the SQS queue's state");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(conditions: &[(&str, Option<&str>)]) -> Subscriber {
        let conditions: Vec<SqsMatch> = conditions
            .iter()
            .map(|(path, is)| SqsMatch {
                path: (*path).into(),
                is: is.map(str::to_owned),
            })
            .collect();
        Subscriber {
            module: "http".into(),
            provider: "p".into(),
            trigger: Trigger::default(),
            creation_gen: None,
            trigger_gen: 0,
            receives_messages: false,
            conditions: conditions.iter().map(condition).collect::<Result<_, _>>().ok(),
        }
    }

    /// #322: a body is its JSON, an SNS notification its parsed `Message`; a subscriber is
    /// nudged when every condition holds, one without conditions by every message, unreadable
    /// ones included.
    #[test]
    fn messages_match_their_subscribers() {
        let plain = document(r#"{"list": "malware-domains", "version": 3, "lists": [{"full": true}]}"#);
        let sns = document(
            &json!({"Type": "Notification", "Message": r#"{"list": "malware-domains", "version": 2}"#})
                .to_string(),
        );
        let bad_sns = document(&json!({"Type": "Notification", "Message": "x"}).to_string());
        let unreadable = document("not json");
        assert_eq!(unreadable, Err("the body isn't JSON"));
        assert_eq!(bad_sns, Err("the SNS notification's Message isn't JSON"));
        assert_eq!(sns.as_ref().unwrap()["version"], 2);
        // A `Type` other than Notification is the message itself.
        assert_eq!(
            document(r#"{"Type": "Other", "Message": "{}"}"#).unwrap()["Type"],
            "Other"
        );

        let everything = sub(&[]);
        let list = sub(&[
            ("$.list", Some(r#"== "malware-domains""#)),
            ("$.version", Some(">= 3")),
        ]);
        let full = sub(&[("$.lists[?@.full == true]", None)]);
        let broken = sub(&[("list", None)]);
        for doc in [&plain, &sns, &bad_sns, &unreadable] {
            assert!(everything.wants(doc));
            assert!(!broken.wants(doc));
        }
        assert!(list.wants(&plain));
        assert!(!list.wants(&sns), "version 2");
        assert!(!list.wants(&unreadable));
        assert!(full.wants(&plain) && !full.wants(&sns));
        assert!(
            condition(&SqsMatch {
                path: "$.a".into(),
                is: Some("~ 1".into())
            })
            .is_err()
        );
    }

    #[test]
    fn backoff_doubles_to_five_minutes() {
        let v: Vec<u64> = (1..=11).map(|f| backoff(f).as_secs()).collect();
        assert_eq!(v, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
    }

    fn m(id: &str, rh: &str) -> MessageIds {
        MessageIds {
            id: id.into(),
            receipt: rh.into(),
        }
    }

    fn ids(p: &Pending) -> Vec<&str> {
        p.entries.iter().map(|e| e.msg.id.as_str()).collect()
    }

    /// feed-scheduling.md §7 Errors: failed deletes are kept per message (the newest receipt
    /// handle), deleted ones leave, and none stays past its age or the cap.
    #[test]
    fn pending_deletes_are_bounded() {
        let t0 = tokio::time::Instant::now();
        let mut p = Pending::default();
        let tried = vec![m("a", "ra1"), m("b", "rb1"), m("c", "rc1")];
        let round = DeleteRound {
            retry: vec![m("a", "ra1")],
            stale: vec![m("b", "rb1")],
            error: Some("x".into()),
            route_unavailable: false,
        };
        assert!(matches!(p.settle(&tried, &round, t0), Streak::Failing(_)));
        assert_eq!(ids(&p), ["a", "b"]);
        // "a" comes back with a new receipt handle and fails again: one entry, the new handle,
        // its first failure kept.
        let round = DeleteRound {
            retry: vec![m("a", "ra2")],
            error: Some("x".into()),
            ..Default::default()
        };
        p.settle(&[m("a", "ra2")], &round, t0 + Duration::from_secs(60));
        assert_eq!(ids(&p), ["a", "b"]);
        assert_eq!(p.entries[0].msg.receipt, "ra2");
        assert_eq!(p.entries[0].since, t0);
        // Past their age they go, retried or not.
        p.settle(&[m("a", "ra2")], &round, t0 + MAX_DELETE_AGE);
        assert!(p.entries.is_empty());
        // The cap: the oldest go first.
        let many: Vec<MessageIds> = (0..MAX_PENDING_DELETES + 5)
            .map(|i| m(&format!("m{i}"), "r"))
            .collect();
        let round = DeleteRound {
            retry: many.clone(),
            error: Some("x".into()),
            ..Default::default()
        };
        p.settle(&many, &round, t0);
        assert_eq!(p.entries.len(), MAX_PENDING_DELETES);
        assert_eq!(p.entries[0].msg.id, "m5");
        // A message deleted on a later round leaves; untouched ones stay.
        p.settle(&[m("m5", "r")], &DeleteRound::default(), t0);
        assert_eq!(p.entries.len(), MAX_PENDING_DELETES - 1);
        assert_eq!(p.entries[0].msg.id, "m6");
    }

    /// Q1 (feed-scheduling.md §7 Errors, core.md §9): the delete streak ends only when deletes go
    /// through with nothing pending. An entry that can't succeed with its receipt handle is a
    /// failure and waits for a fresh handle; one that ages out (or is dropped past the cap)
    /// without a delete going through keeps the streak, so a delete that always fails reaches the
    /// alert's threshold.
    #[test]
    fn a_delete_streak_ends_only_when_a_delete_goes_through() {
        let t0 = tokio::time::Instant::now();
        let mut p = Pending::default();
        // A retryable failure: failing, retried after the backoff.
        let failed = DeleteRound {
            retry: vec![m("a", "ra1")],
            error: Some("InternalError".into()),
            ..Default::default()
        };
        assert!(matches!(
            p.settle(&[m("a", "ra1")], &failed, t0),
            Streak::Failing(_)
        ));
        assert!(p.due(t0).is_empty(), "the backoff holds the retry");
        assert_eq!(p.due(t0 + backoff(1)).len(), 1);
        // It ages out still failing: nothing pending, but the streak stays.
        let t1 = t0 + MAX_DELETE_AGE;
        assert_eq!(
            p.settle(&[m("a", "ra2")], &failed, t1),
            Streak::Failing("InternalError".into())
        );
        assert!(p.entries.is_empty());
        assert_eq!(
            p.settle(&[], &DeleteRound::default(), t1),
            Streak::Ended,
            "a round that tried nothing pending and had nothing to age"
        );
        let mut p = Pending::default();
        p.settle(&[m("a", "ra1")], &failed, t0);
        // Another message's delete goes through as "a" ages out: the streak stays.
        assert_eq!(
            p.settle(&[m("b", "rb1")], &DeleteRound::default(), t1),
            Streak::Unchanged
        );
        assert!(p.entries.is_empty());
        // An entry that can't succeed with its handle: a failure, kept without a retry until its
        // message comes back with a fresh handle; that one goes through and ends the streak.
        let mut p = Pending::default();
        let stale = DeleteRound {
            stale: vec![m("c", "rc1")],
            error: Some("an entry of a delete failed (AccessDenied)".into()),
            ..Default::default()
        };
        assert!(matches!(
            p.settle(&[m("c", "rc1")], &stale, t0),
            Streak::Failing(_)
        ));
        assert_eq!(ids(&p), ["c"]);
        assert!(
            p.due(t0 + MAX_BACKOFF).is_empty(),
            "no retry with a handle that can't succeed"
        );
        let soon = Duration::from_millis(100);
        assert_eq!(p.pause_tick(t0), PAUSE_TICK);
        assert_eq!(p.pause_tick(t0 + backoff(1) - soon), soon, "until the retry");
        assert_eq!(p.pause_tick(t0 + backoff(1)), PAUSE_TICK, "nothing is due");
        assert_eq!(p.pause_tick(t0 + MAX_BACKOFF), PAUSE_TICK);
        assert!(p.refresh(&m("c", "rc2")), "it came back");
        assert!(!p.refresh(&m("d", "rd1")), "not pending");
        let due = p.due(t0 + backoff(1));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].receipt, "rc2", "retried with the fresh handle");
        assert_eq!(
            p.settle(&due, &DeleteRound::default(), t0 + backoff(1)),
            Streak::Ended
        );
        assert!(p.entries.is_empty() && p.next_try.is_none() && p.failures == 0);
    }

    #[derive(Debug, Default)]
    struct CapturedEvent {
        level: &'static str,
        message: String,
        kind: Option<String>,
        id: Option<i64>,
        count: Option<i64>,
    }

    struct EventVisitor<'a>(&'a mut CapturedEvent);

    impl tracing::field::Visit for EventVisitor<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            match field.name() {
                "message" => self.0.message = value.to_owned(),
                "kind" => self.0.kind = Some(value.to_owned()),
                _ => {}
            }
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            match field.name() {
                "id" => self.0.id = Some(value),
                "count" => self.0.count = Some(value),
                _ => {}
            }
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            match field.name() {
                "message" => self.0.message = format!("{value:?}"),
                "kind" => self.0.kind = Some(format!("{value:?}").trim_matches('"').to_owned()),
                _ => {}
            }
        }
    }

    struct LogCapture(Arc<std::sync::Mutex<Vec<CapturedEvent>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
            let mut captured = CapturedEvent {
                level: event.metadata().level().as_str(),
                ..Default::default()
            };
            event.record(&mut EventVisitor(&mut captured));
            self.0.lock().unwrap().push(captured);
        }
    }

    async fn record_capturing(
        state: &SharedState,
        owner: &Arc<PollOwner>,
        cancel: &CancellationToken,
        ev: Event<'_>,
    ) -> (Recorded, Vec<CapturedEvent>) {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::layer::SubscriberExt;

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(LogCapture(Arc::clone(&events)));
        let outcome = record(state, owner, cancel, ev).with_subscriber(subscriber).await;
        let captured = std::mem::take(&mut *events.lock().unwrap());
        (outcome, captured)
    }

    fn alert_events(events: &[CapturedEvent]) -> Vec<&CapturedEvent> {
        events
            .iter()
            .filter(|e| {
                e.message == "alert raised"
                    || e.message == "alert updated"
                    || e.message == "alert resolved"
                    || e.message.starts_with("alert dropped:")
            })
            .collect()
    }

    async fn sqs_record_fixture() -> (
        tempfile::TempDir,
        crate::run::Headless,
        crate::clock::ManualTime,
        Arc<PollOwner>,
        CancellationToken,
    ) {
        let dir = tempfile::tempdir().unwrap();
        crate::instance::init(&crate::instance::InitOptions {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        let time = crate::clock::ManualTime::new();
        let shutdown = CancellationToken::new();
        let headless = crate::run::open_headless(
            dir.path(),
            shutdown,
            crate::run::StartOptions {
                time: Some(time.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let queue = SqsQueueDef {
            id: "q".into(),
            name: "Q".into(),
            queue_url: "https://sqs.us-east-1.amazonaws.com/123456789012/lists".into(),
            access_key_id: "${secret:aws_id}".into(),
            secret_access_key: "${secret:aws_key}".into(),
            proxy: None,
        };
        let trigger = serde_json::to_string(&Trigger::Sqs {
            queue: "q".into(),
            conditions: vec![],
            backstop: picket_api::DurationStr::hours(1),
            min_interval: picket_api::DurationStr::minutes(1),
        })
        .unwrap();
        headless
            .db
            .write(move |c| {
                c.execute(
                    "INSERT INTO sqs_queues(id, name, queue_url, access_key_id, secret_access_key)
                     VALUES ('q', 'Q', 'https://sqs.us-east-1.amazonaws.com/123456789012/lists',
                             '${secret:aws_id}', '${secret:aws_key}')",
                    [],
                )?;
                c.execute("INSERT INTO sqs_queue_state(queue_id, gen) VALUES ('q', 1)", [])?;
                c.execute(
                    "INSERT INTO feed_providers(id, name, enabled, module, config_json, trigger_json, files_json)
                     VALUES ('p', 'P', 1, 'http', '{\"url\":\"https://lists.example/a.txt\"}', ?1, '[]')",
                    [&trigger],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let owner = Arc::new(PollOwner { queue, poll_gen: 1 });
        (dir, headless, time, owner, CancellationToken::new())
    }

    async fn fill_trigger_down_kind_cap(state: &SharedState) {
        state
            .db
            .write(|c| {
                c.execute(
                    "WITH RECURSIVE seq(n) AS (
                         SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?1
                     )
                     INSERT INTO alerts(
                         type, severity, kind, dedupe_key, title, details_json,
                         first_seen, last_seen, count, state
                     )
                     SELECT
                         'condition', 'warning', 'sqs_queue_down',
                         'sqs_queue_down:cap-' || n, 'cap', '{}',
                         '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 'resolved'
                     FROM seq",
                    [crate::alerts::MAX_PER_KIND],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn record_announces_raised_and_resolved_alerts_once_after_commit() {
        let (_dir, state, time, owner, cancel) = sqs_record_fixture().await;

        // First failure starts the streak below the 1-hour threshold: no alert change yet.
        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("queue offline")).await;
        assert_eq!(outcome, Recorded::Stored);
        assert!(alert_events(&events).is_empty(), "{events:?}");
        assert_eq!(state.alerts.dropped(), 0);

        // Reaching the threshold raises the alert and announces it once.
        time.advance(Duration::from_secs(3600));
        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("still offline")).await;
        assert_eq!(outcome, Recorded::Stored);
        let alert = state
            .alerts
            .get_by_key("sqs_queue_down:q")
            .await
            .unwrap()
            .expect("alert stored");
        assert_eq!(alert.state, crate::alerts::AlertState::Open);
        let announced = alert_events(&events);
        assert_eq!(announced.len(), 1, "{events:?}");
        assert_eq!(announced[0].level, "INFO");
        assert_eq!(announced[0].message, "alert raised");
        assert_eq!(announced[0].kind.as_deref(), Some("sqs_queue_down"));
        assert_eq!(announced[0].id, Some(alert.id));
        assert_eq!(announced[0].count, Some(1));
        assert_eq!(state.alerts.dropped(), 0);

        // Another error while already open is announced as the same occurrence, the same one not at
        // all.
        for announced in [1, 0] {
            let (outcome, events) =
                record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("access denied")).await;
            assert_eq!(outcome, Recorded::Stored);
            let events = alert_events(&events);
            assert_eq!(events.len(), announced, "{events:?}");
            assert!(events.iter().all(|e| e.message == "alert updated"), "{events:?}");
        }
        let now = state
            .alerts
            .get_by_key("sqs_queue_down:q")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(now.details["last_error"], "access denied");
        assert_eq!((now.id, now.count), (alert.id, 1));
        assert_eq!(state.alerts.dropped(), 0);

        // Recovery resolves the alert and announces the resolution once.
        let (outcome, events) = record_capturing(&state, &owner, &cancel, Event::ReceiveOk).await;
        assert_eq!(outcome, Recorded::Stored);
        let resolved = state
            .alerts
            .get_by_key("sqs_queue_down:q")
            .await
            .unwrap()
            .expect("alert retained");
        assert_eq!(resolved.state, crate::alerts::AlertState::Resolved);
        let announced = alert_events(&events);
        assert_eq!(announced.len(), 1, "{events:?}");
        assert_eq!(announced[0].level, "INFO");
        assert_eq!(announced[0].message, "alert resolved");
        assert_eq!(announced[0].kind.as_deref(), Some("sqs_queue_down"));
        assert_eq!(announced[0].id, Some(alert.id));
        assert_eq!(state.alerts.dropped(), 0);
    }

    /// The title follows what fails now, receives or deletes or both, while the alert stays open.
    #[tokio::test(flavor = "current_thread")]
    async fn the_alert_title_says_what_fails() {
        let (_dir, state, time, owner, cancel) = sqs_record_fixture().await;
        record(&state, &owner, &cancel, Event::DeleteFailed("denied")).await;
        time.advance(Duration::from_secs(3600));
        for (event, title) in [
            (
                Event::DeleteFailed("denied"),
                "SQS queue Q: its messages can't be deleted",
            ),
            (
                Event::ReceiveFailed("denied"),
                "SQS queue Q: it can't be read, and its messages can't be deleted",
            ),
            (Event::DeleteDone, "SQS queue Q: it can't be read"),
        ] {
            assert_eq!(
                record(&state, &owner, &cancel, event).await,
                Recorded::Stored,
                "{title}"
            );
            let a = state
                .alerts
                .get_by_key("sqs_queue_down:q")
                .await
                .unwrap()
                .expect("alert stored");
            assert_eq!(
                (a.title.as_str(), a.state, a.count),
                (title, crate::alerts::AlertState::Open, 1)
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn record_announces_dropped_alert_once_when_kind_cap_is_full() {
        let (_dir, state, time, owner, cancel) = sqs_record_fixture().await;
        fill_trigger_down_kind_cap(&state).await;

        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("queue offline")).await;
        assert_eq!(outcome, Recorded::Stored);
        assert!(alert_events(&events).is_empty(), "{events:?}");
        assert_eq!(state.alerts.dropped(), 0);

        time.advance(Duration::from_secs(3600));
        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("still offline")).await;
        assert_eq!(outcome, Recorded::Stored);
        assert!(
            state
                .alerts
                .get_by_key("sqs_queue_down:q")
                .await
                .unwrap()
                .is_none(),
            "capped alert must not be inserted"
        );
        assert_eq!(state.alerts.dropped(), 1);
        let announced = alert_events(&events);
        assert_eq!(announced.len(), 1, "{events:?}");
        assert_eq!(announced[0].level, "WARN");
        assert!(announced[0].message.starts_with("alert dropped:"), "{events:?}");
        assert_eq!(announced[0].kind.as_deref(), Some("sqs_queue_down"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn record_emits_no_alert_log_or_drop_count_when_commit_fails() {
        let (_dir, state, time, owner, cancel) = sqs_record_fixture().await;

        // Commit the start of the failure streak, then move past the alert threshold.
        let (outcome, _) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("queue offline")).await;
        assert_eq!(outcome, Recorded::Stored);
        time.advance(Duration::from_secs(3600));

        // Defer a foreign-key violation until COMMIT so condition_in runs and populates
        // AlertChanges inside the transaction, and tx.commit() itself fails and rolls back.
        state
            .db
            .write(|c| {
                c.execute_batch(
                    "PRAGMA foreign_keys = ON;
                     CREATE TABLE test_commit_parent (id INTEGER PRIMARY KEY);
                     CREATE TABLE test_commit_child (
                         parent_id INTEGER REFERENCES test_commit_parent(id) DEFERRABLE INITIALLY DEFERRED
                     );
                     CREATE TRIGGER test_fail_sqs_commit
                     AFTER UPDATE OF last_error ON sqs_queue_state
                     BEGIN
                         INSERT INTO test_commit_child(parent_id) VALUES (999);
                     END;",
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();

        // A raise whose commit fails must emit no alert log and no dropped-alert accounting.
        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("commit fails")).await;
        assert_eq!(outcome, Recorded::Failed);
        assert!(
            state
                .alerts
                .get_by_key("sqs_queue_down:q")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(state.alerts.dropped(), 0);
        assert!(alert_events(&events).is_empty(), "{events:?}");

        // A capped drop whose commit fails must also emit neither.
        fill_trigger_down_kind_cap(&state).await;
        let (outcome, events) = record_capturing(
            &state,
            &owner,
            &cancel,
            Event::ReceiveFailed("commit fails at cap"),
        )
        .await;
        assert_eq!(outcome, Recorded::Failed);
        assert_eq!(state.alerts.dropped(), 0);
        assert!(alert_events(&events).is_empty(), "{events:?}");

        // Once commits succeed again, the capped alert is dropped and announced exactly once.
        state
            .db
            .write(|c| {
                c.execute_batch("DROP TRIGGER test_fail_sqs_commit;")?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("commit succeeds")).await;
        assert_eq!(outcome, Recorded::Stored);
        assert_eq!(state.alerts.dropped(), 1);
        let announced = alert_events(&events);
        assert_eq!(announced.len(), 1, "{events:?}");
        assert!(announced[0].message.starts_with("alert dropped:"), "{events:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn record_emits_no_alert_log_or_drop_count_for_cancelled_or_gone_owner() {
        let (_dir, state, time, owner, cancel) = sqs_record_fixture().await;

        let (outcome, _) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("queue offline")).await;
        assert_eq!(outcome, Recorded::Stored);
        time.advance(Duration::from_secs(3600));

        // Cancelled task: returns Gone without writing or announcing.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let (outcome, events) =
            record_capturing(&state, &owner, &cancelled, Event::ReceiveFailed("cancelled")).await;
        assert_eq!(outcome, Recorded::Gone);
        assert!(
            state
                .alerts
                .get_by_key("sqs_queue_down:q")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(state.alerts.dropped(), 0);
        assert!(alert_events(&events).is_empty(), "{events:?}");

        // Stale owner (the queue's generation moved on): returns Gone without writing or
        // announcing, both when uncapped and when the kind cap is full.
        state
            .db
            .write(|c| {
                c.execute("UPDATE sqs_queue_state SET gen = 2 WHERE queue_id = 'q'", [])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let (outcome, events) =
            record_capturing(&state, &owner, &cancel, Event::ReceiveFailed("stale owner")).await;
        assert_eq!(outcome, Recorded::Gone);
        assert!(
            state
                .alerts
                .get_by_key("sqs_queue_down:q")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(state.alerts.dropped(), 0);
        assert!(alert_events(&events).is_empty(), "{events:?}");

        fill_trigger_down_kind_cap(&state).await;
        let (outcome, events) = record_capturing(
            &state,
            &owner,
            &cancel,
            Event::ReceiveFailed("stale owner at cap"),
        )
        .await;
        assert_eq!(outcome, Recorded::Gone);
        assert_eq!(state.alerts.dropped(), 0);
        assert!(alert_events(&events).is_empty(), "{events:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn skipped_reason_tracks_active_route_skips_and_clears_on_recovery_or_exit() {
        let tasks = Tasks::default();
        assert_eq!(tasks.skipped_reason("q1").await, None);

        tasks
            .set_skipped_reason("q1", Some("proxy route unavailable on wlan0".into()))
            .await;
        assert_eq!(
            tasks.skipped_reason("q1").await.as_deref(),
            Some("proxy route unavailable on wlan0")
        );

        // Recovery clears the active skip reason.
        tasks.set_skipped_reason("q1", None).await;
        assert_eq!(tasks.skipped_reason("q1").await, None);

        // Ending a registered task drops its skip reason too.
        {
            let mut m = tasks.inner.lock().await;
            m.tasks.insert(
                "q1".into(),
                Task {
                    owner: Arc::new(PollOwner {
                        queue: SqsQueueDef {
                            id: "q1".into(),
                            name: "Queue 1".into(),
                            queue_url: "https://sqs.us-east-1.amazonaws.com/123456789012/q1".into(),
                            access_key_id: "${secret:aws_id}".into(),
                            secret_access_key: "${secret:sqs_key}".into(),
                            proxy: None,
                        },
                        poll_gen: 1,
                    }),
                    cancel: CancellationToken::new(),
                    generation: 7,
                    handle: tokio::spawn(async {}),
                },
            );
            m.skipped_reasons
                .insert("q1".into(), "proxy disabled for core".into());
        }
        tasks.ended("q1", 7).await;
        assert_eq!(tasks.skipped_reason("q1").await, None);
    }
}
