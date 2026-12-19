//! SQS trigger polling for `collect`, reusing Core's SQS client, long-poll loop, JSON/SNS
//! matching, and receive/delete retry logic (`picket_core::feeds::sqs`).
//!
//! Pending triggers and recent message ids are committed to SQLite before any message is deleted
//! from the queue, so a restart never loses a pending check and redeliveries do not re-trigger.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use picket_core::clock::Clock;
use picket_core::feeds::sqs::{
    MessageIds, PollHooks, PollReady, QueueClient, Received, StepOutcome, Streak, deduplicate_batch, matches,
    poll_loop,
};
use picket_provider_sdk::json_match::Condition;
use rusqlite::Connection;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use crate::db;
use crate::download::error_text;

/// Runs Core's shared SQS polling loop for a single standalone download provider until `cancel`
/// is cancelled.
#[expect(
    clippy::too_many_arguments,
    reason = "wires the SQS client, matching conditions, SQLite connection, clock, and shutdown/pacing signals"
)]
pub async fn run(
    client: QueueClient,
    queue_url: String,
    conditions: Vec<Condition>,
    receives_messages: bool,
    conn: Connection,
    clock: Arc<Clock>,
    cancel: CancellationToken,
    checking: Arc<AtomicBool>,
    checked: Arc<Notify>,
    nudged: Arc<Notify>,
    events: mpsc::Sender<String>,
) {
    let mut hooks = RunnerPoller {
        queue_url,
        conditions,
        receives_messages,
        conn: Arc::new(Mutex::new(conn)),
        clock: Arc::clone(&clock),
        checking,
        nudged,
        events,
        skipped_reason: None,
        last_poll_state_error: None,
        last_receive_error: None,
        last_delete_error: None,
    };
    poll_loop(&client, &clock, &cancel, &checked, &mut hooks).await;
}

struct RunnerPoller {
    queue_url: String,
    conditions: Vec<Condition>,
    receives_messages: bool,
    conn: Arc<Mutex<Connection>>,
    clock: Arc<Clock>,
    checking: Arc<AtomicBool>,
    nudged: Arc<Notify>,
    events: mpsc::Sender<String>,
    skipped_reason: Option<String>,
    last_poll_state_error: Option<String>,
    last_receive_error: Option<String>,
    last_delete_error: Option<String>,
}

impl RunnerPoller {
    fn emit(&self, msg: String) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "dropping status lines when the output channel is full or closed never blocks polling"
        )]
        let _ = self.events.try_send(msg);
    }
}

#[async_trait::async_trait]
impl PollHooks for RunnerPoller {
    type Snapshot = ();

    async fn prepare(&mut self) -> PollReady<Self::Snapshot> {
        if self.checking.load(Ordering::Acquire) {
            return PollReady::Paused;
        }
        let conn = Arc::clone(&self.conn);
        let queue_url = self.queue_url.clone();
        let state = tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            db::sqs_poll_state(&guard, &queue_url)
        })
        .await;
        match state {
            Ok(Ok((_, true))) => {
                self.last_poll_state_error = None;
                PollReady::Paused
            }
            Ok(Ok((seen, false))) => {
                self.last_poll_state_error = None;
                PollReady::Ready { seen, snapshot: () }
            }
            Ok(Err(e)) => {
                let msg = error_text(&e);
                if self.last_poll_state_error.as_deref() != Some(msg.as_str()) {
                    self.emit(format!("sqs: cannot read poll state: {msg}"));
                    self.last_poll_state_error = Some(msg);
                }
                PollReady::Paused
            }
            Err(e) => {
                let msg = error_text(&e);
                if self.last_poll_state_error.as_deref() != Some(msg.as_str()) {
                    self.emit(format!("sqs: cannot read poll state: {msg}"));
                    self.last_poll_state_error = Some(msg);
                }
                PollReady::Paused
            }
        }
    }

    async fn on_route_available(&mut self) {
        self.skipped_reason = None;
    }

    async fn on_route_unavailable(&mut self, reason: &str) {
        if self.skipped_reason.as_deref() != Some(reason) {
            self.skipped_reason = Some(reason.to_owned());
            self.emit(format!(
                "sqs: poll skipped (route unavailable): {}",
                error_text(&reason)
            ));
        }
    }

    async fn on_receive_failed(&mut self, error: &str) -> StepOutcome {
        if self.last_receive_error.as_deref() != Some(error) {
            self.last_receive_error = Some(error.to_owned());
            self.emit(format!("sqs: receive failed: {}", error_text(&error)));
        }
        StepOutcome::Stored
    }

    async fn on_messages(
        &mut self,
        messages: Vec<Received>,
        seen: &VecDeque<String>,
        (): Self::Snapshot,
    ) -> (StepOutcome, Vec<MessageIds>) {
        if self.last_receive_error.take().is_some() {
            self.emit("sqs: receive recovered".to_owned());
        }
        let (fresh, ids) = deduplicate_batch(messages, seen);
        if fresh.is_empty() {
            return (StepOutcome::Stored, ids);
        }
        let now = self.clock.now();
        let mut matched = 0usize;
        let mut new_ids = Vec::with_capacity(fresh.len());
        let mut matched_messages = Vec::new();
        for msg in fresh {
            let is_match = matches(&self.conditions, &msg.doc);
            new_ids.push(msg.id.clone());
            if is_match {
                matched += 1;
                if self.receives_messages {
                    matched_messages.push(msg.into_sdk_message(now));
                }
            }
        }
        let matched_at = (matched > 0).then_some(now);
        let total = new_ids.len();
        let conn = Arc::clone(&self.conn);
        let queue_url = self.queue_url.clone();
        let persisted = tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            db::record_sqs_messages(&mut guard, &queue_url, &new_ids, matched_at, &matched_messages)
        })
        .await;
        match persisted {
            Ok(Ok(())) => {
                if matched > 0 {
                    self.nudged.notify_waiters();
                    self.emit(format!("sqs: matched {matched} of {total} message(s)"));
                } else {
                    self.emit(format!("sqs: ignored {total} unmatched message(s)"));
                }
                (StepOutcome::Stored, ids)
            }
            Ok(Err(e)) => {
                self.emit(format!("sqs: cannot record pending trigger: {}", error_text(&e)));
                (StepOutcome::Retry, vec![])
            }
            Err(e) => {
                self.emit(format!("sqs: cannot record pending trigger: {}", error_text(&e)));
                (StepOutcome::Retry, vec![])
            }
        }
    }

    async fn on_delete_streak(&mut self, streak: Streak) -> StepOutcome {
        match streak {
            Streak::Ended => {
                if self.last_delete_error.take().is_some() {
                    self.emit("sqs: deletes recovered".to_owned());
                }
            }
            Streak::Failing(msg) => {
                if self.last_delete_error.as_deref() != Some(msg.as_str()) {
                    self.emit(format!("sqs: delete failed: {}", error_text(&msg)));
                    self.last_delete_error = Some(msg);
                }
            }
            Streak::Unchanged => {}
        }
        StepOutcome::Stored
    }
}
