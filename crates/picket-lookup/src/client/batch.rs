//! Group misses only after checking eligibility. A request shares admission, while each name
//! still has its own flight, waiters, cache entry and late-answer handling.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use super::{
    AsyncOutcome, AsyncResult, CallGuard, CallResult, Flight, LookupClient, Metrics, Refusal, Spec, Ticket,
    lock, run_module,
};
use crate::check_name;

pub(super) struct Window {
    until: Instant,
    epoch: u64,
    full: Notify,
    members: Mutex<Vec<CallGuard>>,
}

impl LookupClient {
    /// Called under the flight map lock. A window belongs to one settings snapshot and flush
    /// epoch. Only the dispatch task holds it alive, and taking its members closes it.
    pub(super) fn start_edge_call(
        &self,
        spec: &Arc<Spec>,
        name: &Arc<str>,
        flight: &Arc<Flight>,
        now: Instant,
    ) -> Result<(), Refusal> {
        let Some(batch) = spec.batch.filter(|b| b.max_wait_ms != 0) else {
            let ticket = lock(&self.inner.adm).try_admit(now, &spec.settings)?;
            self.spawn_call(flight.clone(), ticket, spec.clone(), name.clone(), true, true);
            return Ok(());
        };
        let max = usize::from(batch.max_size);
        let mut pending = lock(&spec.pending);
        if let Some(window) = pending.upgrade()
            && window.epoch == flight.epoch
            && now < window.until
            && !lock(&self.inner.adm).breaker_open(now)
        {
            let mut members = lock(&window.members);
            if !members.is_empty() && members.len() < max {
                members.push(CallGuard::new(
                    &self.inner,
                    flight.clone(),
                    name.clone(),
                    true,
                    None,
                ));
                if members.len() == max {
                    window.full.notify_one();
                }
                return Ok(());
            }
        }
        let ticket = lock(&self.inner.adm).try_admit(now, &spec.settings)?;
        if ticket.probe || ticket.auth_probe || ticket.trial {
            self.spawn_call(flight.clone(), ticket, spec.clone(), name.clone(), true, true);
            return Ok(());
        }
        let window = Arc::new(Window {
            until: now + Duration::from_millis(u64::from(batch.max_wait_ms)),
            epoch: flight.epoch,
            full: Notify::new(),
            members: Mutex::new(vec![CallGuard::new(
                &self.inner,
                flight.clone(),
                name.clone(),
                true,
                Some(ticket),
            )]),
        });
        *pending = Arc::downgrade(&window);
        let spec = spec.clone();
        let inner = self.inner.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = window.full.notified() => {}
                _ = tokio::time::sleep_until(window.until) => {}
                _ = inner.cancel.cancelled() => return,
            }
            let mut members = std::mem::take(&mut *lock(&window.members));
            let gate = lock(&inner.adm).window_gate(Instant::now(), &spec.settings.limits);
            if let Some(result) = gate {
                members[0].ticket.take();
                inner.adm_notify.notify_waiters();
                if matches!(result, CallResult::Paused { .. }) {
                    Metrics::inc(&inner.metrics.paused);
                }
                for member in &mut members {
                    member.complete(result.clone(), Duration::ZERO, false, false);
                }
                return;
            }
            Metrics::inc(&inner.metrics.calls);
            run_module(&spec, members, true).await;
        });
        Ok(())
    }

    /// How many queue claims to prepare together for this provider.
    pub fn batch_size(&self) -> usize {
        self.inner
            .spec
            .load()
            .batch
            .map_or(1, |b| usize::from(b.max_size))
    }

    /// Core has already checked its durable cache and scope for each claim. Return outcomes
    /// in input order. The flag identifies the claim charged for a shared request.
    pub async fn lookup_queued_batch(&self, claims: &[(&str, bool, &str)]) -> Vec<(AsyncOutcome, bool)> {
        let start = Instant::now();
        let spec = self.inner.spec.load_full();
        let max = spec.batch.map_or(1, |b| usize::from(b.max_size));
        if max == 1 || self.inner.ram.is_some() || self.inner.set.load().is_some() {
            return futures_util::future::join_all(claims.iter().map(
                |&(name, skip, generation)| async move {
                    let (mut out, charged) = self.queued_single(name, skip, generation).await;
                    out.elapsed = start.elapsed();
                    (out, charged)
                },
            ))
            .await;
        }
        // A provider reload may have reduced the maximum since core claimed the rows.
        futures_util::future::join_all(
            claims
                .chunks(max)
                .map(|chunk| self.queued_request(spec.clone(), chunk, start)),
        )
        .await
        .into_iter()
        .flatten()
        .collect()
    }

    fn admit_queued(&self, spec: &Spec) -> Result<Ticket, AsyncResult> {
        lock(&self.inner.adm)
            .try_admit(Instant::now(), &spec.settings)
            .map_err(|why| match why {
                Refusal::Paused { until } => {
                    Metrics::inc(&self.inner.metrics.paused);
                    AsyncResult::Paused { until }
                }
                Refusal::BreakerOpen { until } => AsyncResult::BreakerOpen { until },
                Refusal::InvalidCredentials { until } => AsyncResult::InvalidCredentials { until },
                Refusal::Limits { retry_in } => AsyncResult::WaitingForCapacity { retry_in },
            })
    }

    async fn queued_request(
        &self,
        spec: Arc<Spec>,
        claims: &[(&str, bool, &str)],
        start: Instant,
    ) -> Vec<(AsyncOutcome, bool)> {
        let mut members: Vec<CallGuard> = Vec::new();
        let waits = {
            let mut flights = lock(&self.inner.flights);
            let epoch = self.inner.epoch.load(Ordering::Acquire);
            let mut admission = None;
            let mut admit = |&(name, skip, generation): &(&str, bool, &str)| {
                if generation != spec.generation.as_ref() || self.inner.spec.load().gen_key != spec.gen_key {
                    return Err(AsyncResult::GenerationMoved { called: false });
                }
                let name: Arc<str> = Arc::from(check_name(name).ok_or(AsyncResult::NameCheck)?.as_ref());
                let key = (name.clone(), spec.gen_key);
                if !skip {
                    Metrics::inc(&self.inner.metrics.cache_misses);
                    if let Some(f) = flights.get(&key)
                        && f.epoch == epoch
                    {
                        return Ok((f.clone(), true, false));
                    }
                }
                // A forced recheck bypasses existing calls, but its name still appears only
                // once in this request, even if another spelling normalises to the same key.
                if let Some(other) = members.iter().find(|g| g.name == name) {
                    return Ok((other.flight.clone(), true, false));
                }
                if !self.inner.clock.synced() {
                    return Err(AsyncResult::ClockUnsynced);
                }
                let ticket = if members.is_empty() {
                    Some(
                        admission
                            .get_or_insert_with(|| self.admit_queued(&spec))
                            .clone()?,
                    )
                } else {
                    None
                };
                let flight = Arc::new(Flight::new(&spec, epoch, *lock(&self.inner.activation)));
                if !skip {
                    flights.insert(key, flight.clone());
                }
                members.push(CallGuard::new(&self.inner, flight.clone(), name, !skip, ticket));
                Ok((flight, false, ticket.is_some()))
            };
            claims.iter().map(&mut admit).collect::<Vec<_>>()
        };
        if !members.is_empty() {
            Metrics::inc(&self.inner.metrics.calls);
            tokio::spawn(async move { run_module(&spec, members, true).await });
        }
        let mut results = futures_util::future::join_all(waits.into_iter().map(|wait| async move {
            let ((result, generation), member) = match wait {
                Err(r) => ((r, self.generation()), false),
                Ok((flight, joined, charged)) => (
                    self.wait_async(&flight, joined, true, charged)
                        .await
                        .unwrap_or_else(|| {
                            (AsyncResult::GenerationMoved { called: false }, self.generation())
                        }),
                    !joined,
                ),
            };
            (
                AsyncOutcome {
                    result,
                    generation,
                    elapsed: start.elapsed(),
                },
                member,
            )
        }))
        .await;
        // Attribute a partial response to a missing name so core records one request error
        // regardless of answer order. External joins and skipped claims never own this call.
        let owner = results
            .iter()
            .enumerate()
            .filter(|(_, (_, member))| *member)
            .max_by_key(|(_, (out, _))| matches!(out.result, AsyncResult::Error { .. }))
            .map(|(i, _)| i);
        for (i, (_, charged)) in results.iter_mut().enumerate() {
            *charged = owner == Some(i);
        }
        results
    }
}
