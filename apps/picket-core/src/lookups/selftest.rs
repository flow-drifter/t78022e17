//! Self-tests on core (providers.md §4 "Self-tests"; core.md §7, §9).
//!
//! A module can name a self-test for a provider: a name, the verdict it must get and a `cron`
//! schedule (UTC). Only core runs them, in the light lane: on the schedule, when the provider is
//! saved (or first seen), and from **Test now**. A test skips the verdict cache and its result is
//! never cached or logged as a query ([`picket_lookup::LookupClient::run_self_test`]). A failed
//! test, a wrong verdict or a call that failed or timed out (`error`, with its reason, #148), is
//! tested again 5 min later (**Test now** confirms sooner): a right one then raises nothing; a
//! second failure raises `lookup_self_test_failed` with the answer's detail or the call's error
//! (one whose failures since the last pass include a wrong verdict offers **Flush cached
//! verdicts**, a wrong verdict then a failed call too); the next passing test resolves it, and so
//! does removing the test or the provider ([`super::sample_once`]).
//! A test that got nothing it could judge (a rate-limit rejection, a pause, an open breaker,
//! exhausted limits) is `inconclusive`, not failed; a save's is run again 5 min later. A failed
//! test changes nothing else.
//!
//! The last result is kept in `lookup_providers.last_self_test_json` (time, name, expectation,
//! result, verdict, detail, why, state); its state survives restarts, so a retest due 5 min
//! after a failed test still runs after one.
//!
//! **Clocks** (README §2): the schedule is wall-clock time, so the scheduler runs nothing before
//! the clock is synchronised, and then works out every scheduled time again (one computed on a
//! boot clock days ahead would hold the tests for days). **Test now** runs whenever asked.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use jiff::Timestamp;
use picket_lookup::{Expect, SelfTestAction, SelfTestResult, SelfTestState, StoredVerdict};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Notify;

use crate::alerts::{Alerts, names};
use crate::modules::plugins::Kind;
use crate::state::{AppState, SharedState};

/// A self-test's last result, as `last_self_test_json` and the API hold it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SelfTestView {
    pub at: String,
    /// The name tested.
    pub name: String,
    /// `block` or `clean`.
    pub expect: String,
    /// `pass`; `wrong` (another verdict); `error` (the call failed or timed out: `why` says
    /// how; a failed test, like `wrong`); or `inconclusive` (nothing to judge: a rate-limit
    /// rejection, a pause, an open breaker, exhausted limits, an unsynchronised clock; `why`).
    pub result: String,
    /// The verdict got (`block`, `clean`, `unknown`), when there was one.
    pub verdict: Option<String>,
    pub reason: Option<String>,
    /// The module's detail of the answer.
    pub detail: Option<Value>,
    /// Why an `error` test's call failed, or why an `inconclusive` one had no verdict.
    pub why: Option<String>,
    /// `ok`, `suspect` (one failed test, a retest due 5 min later) or `failing` (two in a row:
    /// the alert is raised).
    #[schemars(with = "String")]
    pub state: SelfTestState,
    /// A test since the last pass got a wrong verdict (this one or an earlier one that left the
    /// provider suspect or failing), so the alert that confirms the failure offers **Flush cached
    /// verdicts** even when the confirming test's call failed: the wrong verdicts may be cached.
    #[serde(default)]
    pub wrong_since_pass: bool,
    /// When the next test is due.
    pub next_at: Option<String>,
    /// `schedule`, `save` or `manual`.
    pub trigger: String,
}

/// When a provider's next test is due, and its trigger.
type Request = (Timestamp, &'static str);

/// The scheduler's state.
#[derive(Default)]
pub struct SelfTests {
    pub wake: Notify,
    next: std::sync::Mutex<HashMap<String, Request>>,
    running: std::sync::Mutex<HashSet<String>>,
}

impl SelfTests {
    /// The provider was saved: its test runs now.
    pub fn due_now(&self, provider: &str, now: Timestamp) {
        if let Ok(mut n) = self.next.lock() {
            n.insert(provider.to_string(), (now, "save"));
        }
        self.wake.notify_one();
    }

    /// At start: a suspect test's retest is due 5 min after it (it survives restarts); otherwise
    /// the next run is the schedule's next time (a start isn't a save).
    pub fn schedule_initial(&self, state: &AppState, provider: &str) {
        let model = state.lookups.model();
        let last: Option<SelfTestView> = model
            .lookup_providers
            .get(provider)
            .and_then(|p| p.last_self_test.clone())
            .and_then(|v| serde_json::from_value(v).ok());
        let retest =
            jiff::SignedDuration::try_from(picket_lookup::selftest::RETEST_AFTER).unwrap_or_default();
        let when = match &last {
            Some(l) if l.state == SelfTestState::Suspect => Some(suspect_retest_at(
                crate::util::parse_ts(&l.at),
                state.clock.now(),
                retest,
            )),
            _ => next_scheduled(state, provider, state.clock.now()),
        };
        if let Some(when) = when {
            self.set_next(provider, Some((when, "schedule")));
        }
    }

    /// Sets the provider's next test, or none. A save's request stays: its test runs first and then
    /// sets the next one.
    fn set_next(&self, provider: &str, next: Option<Request>) {
        if let Ok(mut n) = self.next.lock()
            && !matches!(n.get(provider), Some((_, "save")))
        {
            match next {
                Some(r) => n.insert(provider.to_string(), r),
                None => n.remove(provider),
            };
        }
    }

    /// [`SelfTests::set_next`], but only when nothing is set: a test that ended meanwhile knows
    /// better when the next one is due.
    fn set_if_none(&self, provider: &str, next: Request) {
        if let Ok(mut n) = self.next.lock() {
            n.entry(provider.to_string()).or_insert(next);
        }
    }

    /// Takes the provider's request, if it is due by `by`, as its test starts: what is there when
    /// the test ends came after it.
    fn take(&self, provider: &str, by: Timestamp) -> Option<Request> {
        let mut n = self.next.lock().ok()?;
        n.get(provider).filter(|(t, _)| *t <= by)?;
        n.remove(provider)
    }

    fn next_of(&self, provider: &str) -> Option<Request> {
        self.next.lock().ok().and_then(|n| n.get(provider).copied())
    }
}

/// When a suspect test stored at `at` is retested after a start: `retest` after it, never later
/// than `retest` from `now` (a test stamped by a clock that was ahead), and now when its time
/// can't be read. The stored time is anything the RFC 3339 reader accepts, so the sum saturates:
/// one at the end of the timestamp range can't panic core's start.
fn suspect_retest_at(at: Option<Timestamp>, now: Timestamp, retest: jiff::SignedDuration) -> Timestamp {
    // `now + retest`: the wall clock plus RETEST_AFTER (5 min).
    at.map_or(now, |t| picket_api::time::saturating_add(t, retest))
        .min(now + retest)
}

fn verdict_text(v: &StoredVerdict) -> (&'static str, Option<String>) {
    match v {
        StoredVerdict::Block { reason, .. } => ("block", Some(reason.to_string())),
        StoredVerdict::Clean => ("clean", None),
        StoredVerdict::Unknown => ("unknown", None),
    }
}

/// The next scheduled run after `after`, from the module's test for the provider.
fn next_scheduled(state: &AppState, provider: &str, after: Timestamp) -> Option<Timestamp> {
    let model = state.lookups.model();
    let p = model.lookup_providers.get(provider)?;
    let module = state.lookups.modules().get(&p.module)?;
    let cfg = picket_lookup::secrets::with_placeholders(&p.config).ok()?;
    let test = module.self_test(&cfg)?;
    let cron = picket_lookup::cron::parse_cron(&test.cron).ok()?;
    picket_lookup::cron::next_after(&cron, after)
}

/// The scheduler: runs due tests in the light lane (module docs).
pub async fn run(state: SharedState) {
    let mut was_unsynced = false;
    let mut last_step = state.clock.last_step().0;
    loop {
        let synced = state.clock.synced();
        let stepped = std::mem::replace(&mut last_step, state.clock.last_step().0) != last_step;
        if synced && (was_unsynced || stepped) {
            // The times were worked out on an unsynchronised clock, or before it stepped: again, now. A save's test is
            // due at once.
            let model = state.lookups.model();
            for id in model.lookup_providers.keys() {
                match state.lookups.selftests.next_of(id) {
                    Some((_, "save")) => state.lookups.selftests.due_now(id, state.clock.now()),
                    _ => state.lookups.selftests.schedule_initial(&state, id),
                }
            }
        }
        was_unsynced = !synced;
        let now = state.clock.now();
        let model = state.lookups.model();
        for id in model.lookup_providers.keys().filter(|_| synced) {
            let next = state.lookups.selftests.next_of(id);
            let due = match next {
                Some((t, _)) => t <= now,
                None => {
                    if let Some(t) = next_scheduled(&state, id, now) {
                        state.lookups.selftests.set_if_none(id, (t, "schedule"));
                    }
                    continue;
                }
            };
            if !due {
                continue;
            }
            let running = state
                .lookups
                .selftests
                .running
                .lock()
                .map(|mut r| !r.insert(id.clone()))
                .unwrap_or(true);
            if running {
                continue;
            }
            let st = state.clone();
            let pid = id.clone();
            let spawned = state.scheduler.light.spawn(Some(&super::lane_key(id)), async move {
                let result = run_due(&st, &pid).await;
                if let Ok(mut r) = st.lookups.selftests.running.lock() {
                    r.remove(&pid);
                }
                match result {
                    // A save while the test ran is due now.
                    Ok(Some(_)) => st.lookups.selftests.wake.notify_one(),
                    Ok(None) => {}
                    // Tried again at the next tick, not at once.
                    Err(e) => {
                        tracing::warn!(provider = %pid, error = %format!("{e:#}"), "a lookup self-test failed to run");
                    }
                }
            });
            if spawned.is_none()
                && let Ok(mut r) = state.lookups.selftests.running.lock()
            {
                r.remove(id);
            }
        }
        tokio::select! {
            _ = state.shutdown.cancelled() => return,
            _ = state.lookups.selftests.wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
        }
    }
}

fn flush_action(provider: &str) -> Value {
    serde_json::json!({
        "action": format!("lookup-providers/{provider}/flush"),
        "label": "Flush cached verdicts",
    })
}

/// A wrong verdict after confirmation can leave bad verdicts cached even after a pass or a
/// manual resolution. Keep the action with the incident and preserve its original failure reason.
fn retain_flush_action(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    key: &str,
    provider: &str,
    changes: &mut crate::alerts::Changes,
) -> anyhow::Result<()> {
    let previous: Option<String> = tx
        .query_row(
            "SELECT details_json FROM alerts WHERE dedupe_key = ?1
             AND json_extract(details_json, '$.result') = 'error' AND json_type(details_json, '$.flush') IS NULL",
            [key],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(previous) = previous {
        let mut details: Value = serde_json::from_str(&previous)?;
        details["flush"] = flush_action(provider);
        alerts.update_details_in(tx, key, &details, &[], changes)?;
    }
    Ok(())
}

/// [`SelfTests::take`]; none without a synchronised clock: nothing is called then, so a request
/// stays.
fn take_request(state: &AppState, provider: &str, by: Timestamp) -> Option<Request> {
    state
        .clock
        .synced()
        .then(|| state.lookups.selftests.take(provider, by))
        .flatten()
}

/// Runs the provider's test that is due, if one still is: **Test now** may have run while this one
/// waited for the lane.
async fn run_due(state: &AppState, provider: &str) -> anyhow::Result<Option<SelfTestView>> {
    match take_request(state, provider, state.clock.now()) {
        Some(taken) => run_test(state, provider, taken.1, Some(taken)).await,
        None => Ok(None),
    }
}

/// Runs a provider's self-test now (**Test now**) and records it; `None` when its module names no
/// test for its config.
pub async fn run_now(state: &AppState, provider: &str) -> anyhow::Result<Option<SelfTestView>> {
    let taken = take_request(state, provider, Timestamp::MAX);
    run_test(state, provider, "manual", taken).await
}

/// Runs a provider's self-test and records it. The caller took `taken` off the schedule before the
/// client is read here, so a save after that is a newer request.
async fn run_test(
    state: &AppState,
    provider: &str,
    trigger: &str,
    taken: Option<Request>,
) -> anyhow::Result<Option<SelfTestView>> {
    let selftests = &state.lookups.selftests;
    let Some(client) = state.lookups.client(provider) else {
        if taken.is_some() {
            selftests.set_next(provider, taken);
        }
        return Ok(None);
    };
    let Some(run) = client.run_self_test().await else {
        // No test for this config: nothing scheduled.
        selftests.set_next(provider, None);
        return Ok(None);
    };
    let model = state.lookups.model();
    let key = format!("lookup_self_test_failed:{provider}");
    let (prior, prior_wrong, is_off): (SelfTestState, bool, bool) = {
        let (pid, key) = (provider.to_string(), key.clone());
        let module = model.lookup_providers.get(provider).map(|p| p.module.clone());
        state
            .db
            .read(move |c| {
                let tx = c.unchecked_transaction()?;
                let s: Option<Option<String>> = rusqlite::OptionalExtension::optional(tx.query_row(
                    "SELECT last_self_test_json FROM lookup_providers WHERE id = ?1",
                    [&pid],
                    |r| r.get(0),
                ))?;
                let (mut prior, wrong) = s
                    .flatten()
                    .and_then(|s| serde_json::from_str::<SelfTestView>(&s).ok())
                    .map(|v| (v.state, v.wrong_since_pass))
                    .unwrap_or_default();
                let off = crate::modules::plugins::are_off(&tx)?;
                let is_off = module.is_some_and(|m| off.get(&m) == Some(&Kind::Lookup));
                // Switching the plugin off ended the alert ([`crate::feeds::waiting`]): the next failure raises it again.
                if prior == SelfTestState::Failing && Alerts::unsettled_in(&tx, &key)?.is_none() {
                    prior = SelfTestState::Suspect;
                }
                Ok::<_, anyhow::Error>((prior, wrong, is_off))
            })
            .await
            .inspect_err(|_| {
                if taken.is_some() {
                    selftests.set_next(provider, taken);
                }
            })?
    };
    let (next_state, action) = picket_lookup::selftest::next_state(prior, &run.result);
    let now = state.clock.now();
    // A save whose test had nothing to judge (a pause, an open breaker) still waits for one.
    let retry_save =
        matches!(taken, Some((_, "save"))) && matches!(run.result, SelfTestResult::Inconclusive { .. });
    let next_at = match action {
        SelfTestAction::RetestIn(d) => Some(d),
        _ => retry_save.then_some(picket_lookup::selftest::RETEST_AFTER),
    }
    .map(|d| now + jiff::SignedDuration::try_from(d).unwrap_or(jiff::SignedDuration::from_mins(5)))
    .or_else(|| next_scheduled(state, provider, now));
    let next_trigger = if retry_save { "save" } else { "schedule" };
    selftests.set_next(provider, next_at.map(|t| (t, next_trigger)));
    let expect = match run.test.expect {
        Expect::Block => "block",
        Expect::Clean => "clean",
    };
    let (result, verdict, reason, detail, why) = match &run.result {
        SelfTestResult::Pass { verdict, detail } => {
            let (v, r) = verdict_text(verdict);
            ("pass", Some(v.to_string()), r, detail.as_deref().cloned(), None)
        }
        SelfTestResult::Wrong { verdict, detail } => {
            let (v, r) = verdict_text(verdict);
            ("wrong", Some(v.to_string()), r, detail.as_deref().cloned(), None)
        }
        SelfTestResult::Error { why } => (
            "error",
            None,
            None,
            None,
            Some(crate::util::sanitize_for_message(why, 300)),
        ),
        SelfTestResult::Inconclusive { why } => (
            "inconclusive",
            None,
            None,
            None,
            Some(crate::util::sanitize_for_message(why, 300)),
        ),
    };
    // Since the last pass: a pass clears it, a wrong verdict sets it, and anything else keeps
    // what the failed tests before it left.
    let wrong_since_pass = match &run.result {
        SelfTestResult::Pass { .. } => false,
        SelfTestResult::Wrong { .. } => true,
        _ => prior != SelfTestState::Ok && prior_wrong,
    };
    let view = SelfTestView {
        at: crate::util::ts(&now),
        name: run.test.name.clone(),
        expect: expect.into(),
        result: result.into(),
        verdict,
        reason,
        detail,
        why,
        state: next_state,
        wrong_since_pass,
        next_at: next_at.map(|t| crate::util::ts(&t)),
        trigger: trigger.to_string(),
    };
    let pname = model
        .lookup_providers
        .get(provider)
        .map(|p| p.name.clone())
        .unwrap_or_default();
    // A test can outlast the switching off of its plugin.
    let raise = (action == SelfTestAction::RaiseAlert && !is_off).then(|| {
        let mut details = serde_json::json!({
            "provider": provider,
            "provider_name": pname,
            "name": view.name,
            "expect": view.expect,
            "result": view.result,
            "verdict": view.verdict,
            "reason": view.reason,
            "detail": view.detail,
            "why": view.why,
        });
        let why = view.why.as_deref().unwrap_or("no reason given");
        let named = names::lookup_provider(provider);
        let title = match (view.result == "error", view.wrong_since_pass) {
            (true, false) => format!("Lookup provider {named}'s self-test call failed twice: {why}"),
            (true, true) => format!(
                "Lookup provider {named} failed its self-test twice: a wrong verdict, then a failed call: {why}"
            ),
            _ => format!("Lookup provider {named} failed its self-test twice"),
        };
        // Cached verdicts are what a wrong-filtering provider left behind: offered when a test
        // since the last pass got a wrong verdict (a failed call alone left none).
        if view.wrong_since_pass {
            details["flush"] = flush_action(provider);
        }
        crate::alerts::RaiseSpec::new(
            "lookup_self_test_failed",
            crate::alerts::Severity::Warning,
            key.clone(),
            title,
            details,
        )
    });
    let resolve = action == SelfTestAction::ResolveAlert;
    let retain_flush = prior == SelfTestState::Failing && (prior_wrong || wrong_since_pass);
    let json = serde_json::to_string(&view)?;
    let me = state.alerts.clone();
    let pid = provider.to_string();
    let detail = serde_json::json!({"provider": provider, "name": view.name, "verdict": view.verdict});
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE lookup_providers SET last_self_test_json = ?2 WHERE id = ?1",
                rusqlite::params![pid, json],
            )?;
            let mut ch = crate::alerts::Changes::default();
            if let Some(spec) = &raise {
                me.raise_in(&tx, spec, &mut ch)?;
            }
            if retain_flush {
                retain_flush_action(&tx, &me, &key, &pid, &mut ch)?;
            }
            if resolve {
                me.resolve_in(&tx, &key, Some(&detail), &mut ch)?;
            }
            tx.commit()?;
            me.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(Some(view))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored suspect test at the end of the timestamp range is retested `RETEST_AFTER` from
    /// now instead of overflowing; an earlier one `RETEST_AFTER` after it; an unreadable one now.
    #[test]
    fn suspect_retest_times() {
        let retest = jiff::SignedDuration::try_from(picket_lookup::selftest::RETEST_AFTER).unwrap();
        let now: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let end = crate::util::parse_ts("9999-12-30T22:00:00.000000Z");
        assert_eq!(
            end.map(|t| crate::util::ts(&t)).as_deref(),
            Some("9999-12-30T22:00:00.000000Z")
        );
        assert_eq!(suspect_retest_at(end, now, retest), now + retest);
        assert_eq!(suspect_retest_at(Some(Timestamp::MAX), now, retest), now + retest);
        let earlier = now - jiff::SignedDuration::from_mins(2);
        assert_eq!(suspect_retest_at(Some(earlier), now, retest), earlier + retest);
        assert_eq!(suspect_retest_at(None, now, retest), now);
    }
}
