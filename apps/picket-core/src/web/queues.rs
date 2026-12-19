//! System → Queues, backed by the same registry as the queue metrics.

use axum::{Json, extract::State};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::queues::{
    registry,
    report::{Counts, Dropped, QueueReport, QueueRow},
};
use crate::scheduler::HeavyQueue;
use crate::state::{AppState, SharedState};
use std::collections::BTreeMap;

#[derive(Default, Deserialize, JsonSchema)]
pub struct QueueQuery {
    /// Window for dropped work (not with from and to). Scan depths come from the most recent completed sample.
    #[schemars(extend("enum" = crate::metrics::query::WINDOWS))]
    pub window: Option<String>,
    #[serde(flatten)]
    pub range: super::range::RangeQuery,
}

impl QueueQuery {
    fn bounds(&self, now: jiff::Timestamp, retention_s: i64) -> ApiResult<super::range::Range> {
        if let Some(r) = self.range.parse(self.window.is_some(), now)? {
            let retained = now - jiff::SignedDuration::from_secs(retention_s);
            let (r, _) = r.retained(retained)?;
            return Ok(r);
        }
        let secs = crate::metrics::query::Window::parse(self.window.as_deref().unwrap_or("24h"))
            .map(|w| w.secs)
            .ok_or_else(|| ApiError::bad_request("window is 1h, 6h, 24h or 72h"))?;
        if secs > retention_s {
            return Err(ApiError::unprocessable(
                "the window is longer than the metrics retention",
            ));
        }
        Ok(super::range::Range::ending(now, secs))
    }
}

#[derive(Serialize, JsonSchema)]
pub struct QueueDetail {
    #[serde(flatten)]
    pub queue: QueueRow,
    pub retries: u64,
    pub next_retry: Option<String>,
    /// Most recently observed admission-to-start and run durations.
    pub wait_ms: Option<u64>,
    pub run_ms: Option<u64>,
    pub heavy: Option<HeavyQueue>,
}

struct DropWindow {
    seconds: u64,
    by_queue: Option<BTreeMap<String, BTreeMap<String, u64>>>,
}

impl DropWindow {
    async fn read(s: &AppState, range: super::range::Range) -> Self {
        let by_queue = registry::drops(s, range.from, range.to)
            .await
            .inspect_err(|error| tracing::warn!(%error, "queue drop history unavailable"))
            .ok();
        Self {
            seconds: range.secs().unsigned_abs(),
            by_queue,
        }
    }

    fn take(&mut self, id: &str) -> Dropped {
        Dropped {
            window_s: self.seconds,
            unavailable: self.by_queue.is_none(),
            by_reason: self
                .by_queue
                .as_mut()
                .and_then(|rows| rows.remove(id))
                .unwrap_or_default(),
        }
    }
}

async fn read_counts(s: &AppState, queue: &registry::Queue) -> Counts {
    queue.counts(s).await.unwrap_or_else(|error| {
        tracing::warn!(queue = queue.id(), %error, "queue counts unavailable");
        Counts {
            unavailable: true,
            ..Default::default()
        }
    })
}

pub async fn list(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<QueueQuery>,
) -> ApiResult<Json<Vec<QueueRow>>> {
    let now = s.clock.now();
    let retention = crate::util::sat_i64(s.settings().retention.short_term.as_secs());
    let range = q.bounds(now, retention)?;
    let mut drops = DropWindow::read(&s, range).await;
    let mut rows = Vec::with_capacity(registry::ALL.len());
    for queue in registry::ALL {
        let counts = read_counts(&s, queue).await;
        rows.push(QueueRow::new(queue, &counts, now, drops.take(queue.id())));
    }
    Ok(Json(rows))
}

pub async fn detail(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<QueueQuery>,
) -> ApiResult<Json<QueueDetail>> {
    let queue = registry::ALL
        .iter()
        .find(|item| item.id() == id)
        .ok_or_else(|| ApiError::not_found("unknown queue"))?;
    let now = s.clock.now();
    let retention = crate::util::sat_i64(s.settings().retention.short_term.as_secs());
    let range = q.bounds(now, retention)?;
    let mut drops = DropWindow::read(&s, range).await;
    let counts = read_counts(&s, queue).await;
    let row = QueueRow::new(queue, &counts, now, drops.take(queue.id()));
    Ok(Json(QueueDetail {
        queue: row,
        retries: counts.retries,
        next_retry: counts.next_retry,
        wait_ms: counts.wait_ms,
        run_ms: counts.run_ms,
        heavy: queue.heavy_jobs(&s),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn preset_window_respects_metrics_retention() {
        let now: jiff::Timestamp = "2026-12-19T12:00:00Z".parse().unwrap();
        let q = QueueQuery {
            window: Some("72h".into()),
            range: Default::default(),
        };
        let err = q.bounds(now, 3600).unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

        let ok = QueueQuery {
            window: Some("1h".into()),
            range: Default::default(),
        }
        .bounds(now, 3600)
        .unwrap();
        assert_eq!(ok.secs(), 3600);
    }
}
