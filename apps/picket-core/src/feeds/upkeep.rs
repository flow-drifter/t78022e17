//! Runs the feed providers' maintenance tasks (`picket_provider_sdk::download::store`, #1041),
//! which their modules schedule through the provider's store ([`super::provider_store`]).
//!
//! The queue sleeps until the earliest task is due, or until a store schedules one. Each due task
//! of an enabled provider runs as a job in the light lane, under its module's share and the feed
//! checks' share as a check does, one run of a task at a time ([`Claims`]):
//!
//! 1. **Lease**, in one transaction with the provider's generations: the task's retry is stored
//!    and its failures counted ([`picket_download::store::Lease`]), so a run that fails, panics or
//!    is cut short by a stop runs again after the retry delay. A task of a provider disabled,
//!    reconfigured or deleted has no row any more: nothing runs.
//! 2. **Run**: the module's `maintain` with a check's context (the provider's HTTP client on its
//!    route, with its proxy and trust store; its config with secrets resolved; its store), within
//!    [`DEADLINE`].
//! 3. **End**: a success stores the task's next run, unless it was rescheduled or cancelled
//!    meanwhile; a failure keeps the lease's retry and is logged with secret values redacted.
//!
//! Nothing here touches the feeds' history, the provider's state or when it is checked.

use std::time::Duration;

use anyhow::Result;
use tokio::sync::Notify;

use super::provider_store::{self, Bound, DbStore};
use crate::config::model::FeedProviderDef;
use crate::modules::download::store::Lease;
use crate::state::SharedState;

/// The longest a task's run takes before it counts as failed.
pub const DEADLINE: Duration = Duration::from_secs(300);
/// The most tasks a turn starts.
const BATCH: usize = 32;
/// The longest the queue sleeps before it reads the tasks again.
const MAX_SLEEP: Duration = Duration::from_secs(60);

/// The runs under way, by provider and task.
pub(crate) type Claims = crate::queues::Claims<(String, String)>;

pub(super) struct Upkeep;

impl crate::queues::ItemQueue for Upkeep {
    fn wake(state: &SharedState) -> &Notify {
        &state.feeds.upkeep.wake
    }
    async fn turn(state: &SharedState) -> Result<Duration> {
        turn(state).await
    }
}

/// One turn: starts the tasks due now, and says how long until the next is due. The queue's loop
/// runs it; tests drive it against a controlled clock.
pub async fn turn(state: &SharedState) -> Result<Duration> {
    let now = state.clock.now();
    let (due, next) = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(provider_store::due(c, now, BATCH)?))
        .await?;
    for (provider, task) in due {
        let Some((pdef, gens)) = state
            .feeds
            .with(|i| {
                let p = i.providers.get(&provider)?;
                Some((p.def.clone().filter(|d| d.enabled)?, p.generations))
            })
            .flatten()
        else {
            continue;
        };
        // A run of this task is under way.
        let Ok(claim) = state
            .feeds
            .upkeep
            .claim((provider.clone(), task.clone()), crate::scheduler::LightLane::CAP)
        else {
            continue;
        };
        let (p, t) = (provider.clone(), task.clone());
        let leased = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let Some(bound) = provider_store::bound_now(&tx, &p)? else {
                    return Ok(None);
                };
                let Some(lease) = provider_store::lease(&tx, &p, &t, now)? else {
                    return Ok(None);
                };
                tx.commit()?;
                Ok::<_, anyhow::Error>(Some((bound, lease)))
            })
            .await?;
        let Some((bound, (lease, rev))) = leased else {
            continue;
        };
        // The runtime's definition is the stored one (a reload follows each commit): otherwise the
        // task runs at its retry.
        if bound.source_gen != gens.source || bound.creation_gen != gens.route.creation_gen {
            continue;
        }
        let module_key = format!("feed:{}", pdef.module);
        let keys = [module_key.as_str(), crate::modules::download::FEED_SHARE_KEY];
        let run = Run {
            state: state.clone(),
            pdef,
            route: gens.route,
            bound,
            task,
            lease,
            rev,
        };
        // The job reports its own outcome; with the lane full, the task runs at its retry.
        let _ = claim.spawn(&state.scheduler.light, &keys, move |slot| run.go(slot));
    }
    let wait = next
        .map(|n| Duration::try_from(n - state.clock.now()).unwrap_or(Duration::ZERO))
        .unwrap_or(MAX_SLEEP);
    Ok(wait.min(MAX_SLEEP))
}

/// One leased run.
struct Run {
    state: SharedState,
    pdef: FeedProviderDef,
    route: super::proxy::RouteRevision,
    bound: Bound,
    task: String,
    lease: Lease,
    rev: i64,
}

impl Run {
    async fn go(self, slot: crate::scheduler::LightSlot) {
        let (provider, task) = (self.pdef.id.clone(), self.task.clone());
        match self.maintain(slot).await {
            Ok(()) => {
                let (p, t, rev, lease) = (provider.clone(), task.clone(), self.rev, self.lease);
                let stored = self
                    .state
                    .db
                    .write(move |c| {
                        Ok::<_, anyhow::Error>(provider_store::succeeded(c, &p, &t, rev, &lease)?)
                    })
                    .await;
                match stored {
                    Ok(()) => {
                        tracing::debug!(provider = %provider, task = %task, "provider maintenance task ran")
                    }
                    Err(e) => tracing::warn!(
                        provider = %provider, task = %task, error = %format!("{e:#}"),
                        "provider maintenance task ran, but its next run couldn't be stored; it runs again at its retry"
                    ),
                }
            }
            Err(e) => tracing::warn!(
                provider = %provider,
                task = %task,
                failures = self.lease.failures,
                retry_at = %self.lease.retry_at,
                error = %picket_lookup::secrets::redact_line(&e),
                "provider maintenance task failed"
            ),
        }
    }

    /// The module's run of the task; the error with every secret value it used redacted.
    async fn maintain(&self, slot: crate::scheduler::LightSlot) -> Result<(), String> {
        let module = self
            .state
            .feeds
            .registry()
            .get(&self.pdef.module)
            .ok_or_else(|| format!("{:?} is not a download module", self.pdef.module))?;
        let store = DbStore::bound(&self.state, self.bound.clone());
        let (ctx, cfg, redactor) = super::check::prepare(&self.state, &self.pdef, None, self.route, store)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let ctx = ctx.with_slot(slot);
        let r = tokio::time::timeout(DEADLINE, module.maintain(&ctx, &cfg, &self.task)).await;
        match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(redactor.redact(&format!("{e:#}"))),
            Err(_) => Err("the task timed out".into()),
        }
    }
}
