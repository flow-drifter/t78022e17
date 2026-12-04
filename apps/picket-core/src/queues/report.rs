//! Live queue state uses the owner's table or scheduler. Windowed counts come from metrics.db.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;

use super::{Activity, WaitingReason};
use crate::scheduler::BoxFuture;
use crate::state::AppState;

#[derive(Clone, Debug, Default)]
pub struct Counts {
    pub sampled_at: Option<jiff::Timestamp>,
    pub awaiting_sample: bool,
    pub unavailable: bool,
    pub ready: u64,
    pub delayed: u64,
    pub in_flight: u64,
    pub oldest_ready: Option<jiff::Timestamp>,
    pub retries: u64,
    pub next_retry: Option<String>,
    pub waiting: Option<WaitingReason>,
    pub wait_ms: Option<u64>,
    pub run_ms: Option<u64>,
}

impl Counts {
    pub fn with_timings(mut self, activity: Activity) -> Self {
        self.wait_ms = activity.wait_ms;
        self.run_ms = activity.run_ms;
        self
    }

    pub fn gate(&mut self, reason: WaitingReason) {
        self.delayed += self.ready;
        self.ready = 0;
        self.oldest_ready = None;
        self.waiting = Some(reason);
    }
}

pub trait QueueReport: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn lane(&self) -> &'static str;
    fn counts<'a>(&'a self, state: &'a AppState) -> BoxFuture<'a, anyhow::Result<Counts>>;
}

/// What a queue is doing. The first that applies: its counts couldn't be read, a scan awaits its
/// first sample, work runs, work is ready, work waits for a deadline or a gate, or none is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueueState {
    Unavailable,
    Sampling,
    Running,
    Ready,
    Waiting,
    Idle,
}

#[derive(Serialize, JsonSchema)]
pub struct QueueStatus {
    pub state: QueueState,
    /// Why a waiting queue waits. Only a waiting queue has one.
    pub waiting_reason: Option<WaitingReason>,
}

#[derive(Serialize, JsonSchema)]
pub struct Dropped {
    pub window_s: u64,
    /// Historical metrics could not be read for this window.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unavailable: bool,
    /// Drops within the selected window. Process-only drops from an unsynchronised clock have no time bin.
    pub by_reason: BTreeMap<String, u64>,
}

#[derive(Serialize, JsonSchema)]
pub struct QueueRow {
    pub id: &'static str,
    pub name: &'static str,
    pub lane: &'static str,
    /// Time of the last successful scan sample, retained when the next sample fails. Live sources omit this field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampled_at: Option<String>,
    /// Runnable items, excluding those already executing. Analysis counts log records and retro-match counts partitions.
    pub ready: u64,
    /// Pending items waiting on a deadline or a gate, in the same units as ready.
    pub delayed: u64,
    /// Items currently executing.
    pub in_flight: u64,
    /// Age in seconds of the oldest runnable item.
    pub oldest_ready_s: Option<u64>,
    pub status: QueueStatus,
    pub dropped: Dropped,
}

impl QueueRow {
    pub fn new(source: &dyn QueueReport, counts: &Counts, now: jiff::Timestamp, dropped: Dropped) -> Self {
        let state = if counts.unavailable {
            QueueState::Unavailable
        } else if counts.awaiting_sample {
            QueueState::Sampling
        } else if counts.in_flight > 0 {
            QueueState::Running
        } else if counts.ready > 0 {
            QueueState::Ready
        } else if counts.delayed > 0 || counts.waiting.is_some() {
            QueueState::Waiting
        } else {
            QueueState::Idle
        };
        Self {
            id: source.id(),
            name: source.name(),
            lane: source.lane(),
            sampled_at: counts.sampled_at.as_ref().map(crate::util::ts),
            ready: counts.ready,
            delayed: counts.delayed,
            in_flight: counts.in_flight,
            oldest_ready_s: counts
                .oldest_ready
                .filter(|_| counts.ready > 0)
                .map(|t| u64::try_from((counts.sampled_at.unwrap_or(now) - t).as_secs()).unwrap_or(0)),
            status: QueueStatus {
                state,
                waiting_reason: (state == QueueState::Waiting)
                    .then_some(counts.waiting.unwrap_or(WaitingReason::Scheduled)),
            },
            dropped,
        }
    }
}
