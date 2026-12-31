//! Runs the feed providers' maintenance tasks (`picket_provider_sdk::download::store`, #1041),
//! which their modules schedule through the provider's store ([`super::provider_store`]).
//!
//! The queue sleeps until the earliest task is due, or until a store schedules one. Each due task
//! of an enabled provider runs as a job in the light lane, under its module's share and the feed
//! checks' share as a check does, one run of a task at a time ([`Claims`]). Once the job has its
//! slot:
//!
//! 1. **Lease**, in one transaction with the provider's source generation, which must be the one
//!    the runtime loaded: the task's retry is stored and its failures counted
//!    ([`picket_download::store::Lease`]), so a run that fails, panics or is cut short by a stop
//!    runs again after the retry delay. A task of a provider disabled, reconfigured or deleted
//!    while the job waited has no row any more: nothing runs.
//! 2. **Run**: the module's `maintain` with a check's context (the provider's HTTP client on its
//!    route, with its proxy and trust store; its config with secrets resolved; its store), within
//!    [`DEADLINE`]. A cooldown it notes doesn't pause the provider's checks.
//! 3. **End**: a success stores the task's next run, unless it was rescheduled or cancelled
//!    meanwhile; a failure keeps the lease's retry and is logged with secret values redacted.
//!
//! Nothing here touches the feeds' history, the provider's state or when it is checked.

use std::time::Duration;

use anyhow::Result;
use tokio::sync::Notify;

use super::provider_store::{self, Bound, DbStore};
use crate::scheduler::{LightLane, LightSlot};
use crate::state::SharedState;

/// The longest a task's run takes before it counts as failed.
pub const DEADLINE: Duration = Duration::from_secs(300);
/// The longest the queue sleeps before it reads the tasks again.
const MAX_SLEEP: Duration = Duration::from_secs(60);
/// How long the queue waits while the light lane admits no more jobs.
const BACKOFF: Duration = Duration::from_secs(5);

/// The runs queued or under way, by provider and task.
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

/// One turn: queues a job for each task due now that has none, and says how long until the next
/// is due. The queue's loop runs it; tests drive it against a controlled clock.
pub async fn turn(state: &SharedState) -> Result<Duration> {
    let now = state.clock.now();
    let (due, next) = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(provider_store::due(c, now)?))
        .await?;
    for (provider, task) in due {
        // Checked before a claim, whose release wakes the queue: a full lane never spins it.
        if state.scheduler.light.depth() >= LightLane::CAP {
            return Ok(BACKOFF);
        }
        let Some(module) = state
            .feeds
            .with(|i| {
                let d = i.providers.get(&provider)?.def.as_ref()?;
                d.enabled.then(|| d.module.clone())
            })
            .flatten()
        else {
            continue;
        };
        // Its tasks stay due until the plugin is back.
        if state.feeds.registry().waiting(&module).is_some() {
            continue;
        }
        // A job of this task is queued or under way.
        let Ok(claim) = state
            .feeds
            .upkeep
            .claim((provider.clone(), task.clone()), LightLane::CAP)
        else {
            continue;
        };
        let module_key = format!("feed:{module}");
        let keys = [module_key.as_str(), crate::modules::download::FEED_SHARE_KEY];
        let s = state.clone();
        if claim
            .spawn(&state.scheduler.light, &keys, move |slot| {
                run(s, provider, task, slot)
            })
            .is_none()
        {
            return Ok(BACKOFF);
        }
    }
    let wait = next
        .map(|n| Duration::try_from(n - state.clock.now()).unwrap_or(Duration::ZERO))
        .unwrap_or(MAX_SLEEP);
    Ok(wait.min(MAX_SLEEP))
}

/// One job: the lease, the module's run and its end (module docs).
async fn run(state: SharedState, provider: String, task: String, slot: LightSlot) {
    // The provider as the runtime holds it now.
    let Some((pdef, gens)) = state
        .feeds
        .with(|i| {
            let p = i.providers.get(&provider)?;
            Some((p.def.clone().filter(|d| d.enabled)?, p.generations))
        })
        .flatten()
    else {
        return;
    };
    let module = match state.feeds.registry().runnable(&pdef.module) {
        Some(Ok(m)) => Ok(m),
        // Its plugin went meanwhile: the task stays due.
        Some(Err(_)) => return,
        None => Err(format!("{:?} is not a download module", pdef.module)),
    };
    let now = state.clock.now();
    let (p, t) = (provider.clone(), task.clone());
    let leased = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if provider_store::enabled_source_gen(&tx, &p)? != Some(gens.source) {
                anyhow::bail!("the provider changed since the runtime loaded it");
            }
            let lease = provider_store::lease(&tx, &p, &t, now)?;
            tx.commit()?;
            Ok(lease)
        })
        .await;
    let (lease, rev) = match leased {
        Ok(Some(l)) => l,
        // No longer due: cancelled, rescheduled or run meanwhile.
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(provider = %provider, task = %task, error = %format!("{e:#}"), "cannot start a provider maintenance task");
            // The task is still due: the claim waits, without the lane slot, before its release
            // wakes the queue, which would otherwise start it again at once.
            slot.released(crate::queues::wait_after_failure(&state)).await;
            return;
        }
    };
    let store = DbStore::bound(
        &state,
        Bound {
            provider: provider.clone(),
            creation_gen: gens.route.creation_gen,
            source_gen: gens.source,
        },
    );
    let outcome = async {
        let module = module?;
        let (ctx, cfg, redactor) =
            super::check::prepare(&state, &pdef, None, gens.route, store.clone(), None)
                .await
                .map_err(|e| format!("{e:#}"))?;
        let ctx = super::check::with_slot(ctx, slot, module.as_ref());
        match tokio::time::timeout(DEADLINE, module.maintain(&ctx, &cfg, &task)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(store.redactor().redact(&redactor.redact(&format!("{e:#}")))),
            Err(_) => Err("the task timed out".to_owned()),
        }
    }
    .await;
    match outcome {
        Ok(()) => {
            let (p, t) = (provider.clone(), task.clone());
            let stored = state
                .db
                .write(move |c| Ok::<_, anyhow::Error>(provider_store::succeeded(c, &p, &t, rev, &lease)?))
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
            failures = lease.failures,
            retry_at = %lease.retry_at,
            error = %picket_lookup::secrets::redact_line(&e),
            "provider maintenance task failed"
        ),
    }
}
