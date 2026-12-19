//! A scan owns its cursor and commits it with the effects of the bounded step.
//! Keep any earlier writes to the partition replay safe. Failed records get a savepoint
//! and a bounded number of attempts, shared by directly driven and scheduled steps.

use crate::scheduler::BoxFuture;
use crate::state::SharedState;
use std::sync::PoisonError;

pub trait Scan {
    type Cursor: Send;
    type Output: Send;
    fn step(state: &SharedState, cursor: Self::Cursor) -> BoxFuture<'_, anyhow::Result<Self::Output>>;
}

pub fn isolated<T>(
    tx: &rusqlite::Transaction<'_>,
    exhausted: impl FnOnce() -> bool,
    apply: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<Option<T>> {
    tx.execute_batch("SAVEPOINT picket_item")?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(apply));
    let err = match result {
        Ok(Ok(value)) => {
            tx.execute_batch("RELEASE picket_item")?;
            return Ok(Some(value));
        }
        Ok(Err(err)) => err,
        Err(_) => anyhow::anyhow!("the item's writes panicked"),
    };
    tx.execute_batch("ROLLBACK TO picket_item; RELEASE picket_item")?;
    if exhausted() {
        tracing::warn!(error = %format!("{err:#}"), "an item's writes keep failing; skipped");
        Ok(None)
    } else {
        Err(err)
    }
}

/// Admit one partition to its existing light-lane key. Both tests and workers run the same step.
pub fn dispatch<S, K>(
    state: &SharedState,
    claims: &std::sync::Arc<super::Claims<K>>,
    key: K,
    lane_key: &str,
    cursor: S::Cursor,
) -> Option<tokio::task::JoinHandle<anyhow::Result<S::Output>>>
where
    S: Scan + 'static,
    S::Cursor: 'static,
    S::Output: 'static,
    K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    let claim = claims.claim(key, crate::scheduler::LightLane::CAP).ok()?;
    let st = state.clone();
    claim.spawn(&state.scheduler.light, &[lane_key], move |_| async move {
        S::step(&st, cursor).await
    })
}

pub fn exhausted<K: Eq + std::hash::Hash>(
    attempts: &std::sync::Mutex<std::collections::HashMap<K, u32>>,
    key: K,
    budget: u32,
    cap: usize,
) -> bool {
    let mut counts = attempts.lock().unwrap_or_else(PoisonError::into_inner);
    if counts.len() >= cap && !counts.contains_key(&key) {
        counts.clear();
    }
    let n = counts.entry(key).or_default();
    *n = n.saturating_add(1);
    *n >= budget
}
