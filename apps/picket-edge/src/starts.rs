//! A start from disk that kills the edge (decision record 0340): counted, and after
//! [`CRASHES_PER_STEP`] crashes in a row the next start tries an older stored config, then none
//! ([`Step`]). It never runs a config with less filtering than that config asks for: an edge that
//! can't is closed, answers no DNS and waits for core.
//!
//! - **The mark.** `state.json`'s `start` ([`StartMark`]) is part of the write every start makes
//!   anyway ([`crate::state::StateStore::record_start`]) and is cleared right before the first
//!   config goes live ([`live`]). Listeners bind only after that, so no client's query can end a
//!   run that still counts. One found by the next start ended with the process.
//! - **What counts** is [`counts`]'s to say: ends that the start itself can have caused.
//! - **The way back.** Nothing stored is deleted. Core's targets are tried at once as any other
//!   attempt, and end the fallback when they run ([`crate::oom::end`]). Without core, the start
//!   after a fallback that got as far as it goes tries the newest config once more
//!   ([`FailedStarts::settled`]).

use serde::{Deserialize, Serialize};
use serde_json::json;

use picket_api::session::condition_kind::START_FALLBACK;
use picket_api::time::Timestamp;

use crate::edge::Edge;
use crate::oom::{ExitNote, Kernel, cause};
use crate::state::{State, StoredConfig};

/// The keys of `start_fallback`: which step the edge is at.
const OLDER_CONFIG: &str = "older_config";
const CLOSED: &str = "closed";

/// Crashes in a row before the next start goes one step further.
pub const CRASHES_PER_STEP: u32 = 3;

/// What a start from disk runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// The newest stored config, or an older one when it can't run.
    #[default]
    Full,
    /// An older stored config, with everything it names loaded.
    OlderConfig,
    /// Nothing stored: no DNS until core sends a config that runs.
    Closed,
}

impl Step {
    fn next(self, configs: usize) -> Self {
        match self {
            Self::Full if configs > 1 => Self::OlderConfig,
            _ => Self::Closed,
        }
    }

    /// The stored configs a start at this step reads, in the order it tries them.
    pub fn candidates(self, configs: &[StoredConfig]) -> &[StoredConfig] {
        match self {
            Self::Full => configs,
            Self::OlderConfig => configs.get(1..).unwrap_or_default(),
            Self::Closed => &[],
        }
    }
}

/// The start from disk under way (`state.json` `start`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartMark {
    pub step: Step,
    /// The release that starts.
    pub version: String,
    /// The boot and the kernel's kill counts when it began.
    pub kernel: Kernel,
}

impl StartMark {
    pub fn now(step: Step) -> Self {
        Self {
            step,
            version: picket_api::release_version().to_owned(),
            kernel: Kernel::read(),
        }
    }
}

/// Starts from disk the edge didn't live through (`state.json` `failed_starts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedStarts {
    /// Where the crashes led.
    pub step: Step,
    /// Crashes in a row, and those at `step`.
    pub crashes: u32,
    pub at_step: u32,
    /// `step` was reached: the next start tries the newest config once, and one crash leads back.
    pub settled: bool,
    /// How the last one ended ([`cause`]), and when the start after it found it.
    pub cause: String,
    #[serde(with = "picket_api::time::micros")]
    pub at: Timestamp,
    /// The newest stored config then.
    pub config: String,
    /// The release that crashed: another one starts with everything again.
    pub version: String,
}

/// A panic on the main thread: Rust ends the process with this status.
pub fn panicked(note: Option<&ExitNote>) -> bool {
    note.is_some_and(|n| n.result == "exit-code" && n.status == "101")
}

/// Whether a start that ended this way counts. A stop the edge or systemd chose doesn't, nor a
/// reboot or power cut, nor a plain SIGKILL the kernel's memory counts don't explain: somebody
/// sent it.
pub fn counts(note: Option<&ExitNote>, why: &str) -> bool {
    match why {
        cause::OOM_KILL | cause::WATCHDOG | cause::PANIC => true,
        cause::SIGNAL => note.is_none_or(|n| n.status != "KILL"),
        // A start that ran out of time. Without a note nobody knows: it may have been stopped by
        // hand outside the service, or the disk was full.
        cause::UNKNOWN => note.is_some_and(|n| n.result == "timeout"),
        _ => false,
    }
}

/// Counts a start at `ran` the edge didn't live through.
pub fn count(s: &mut State, ran: Step, why: &str, at: Timestamp) {
    let configs = s.configs.len();
    let f = s.failed_starts.get_or_insert_with(|| FailedStarts {
        step: Step::Full,
        crashes: 0,
        at_step: 0,
        settled: false,
        cause: String::new(),
        at,
        config: String::new(),
        version: picket_api::release_version().to_owned(),
    });
    f.crashes = f.crashes.saturating_add(1);
    why.clone_into(&mut f.cause);
    f.at = at;
    f.config = s.configs.first().map(|c| c.hash.clone()).unwrap_or_default();
    f.settled = false;
    // The one try with the newest config after a fallback leads straight back to it.
    if ran < f.step {
        return;
    }
    f.at_step = f.at_step.saturating_add(1);
    if f.at_step >= CRASHES_PER_STEP && f.step < Step::Closed {
        f.step = f.step.next(configs);
        f.at_step = 0;
    }
}

/// The step the next start runs.
pub fn next(s: &State) -> Step {
    match &s.failed_starts {
        Some(f) if !f.settled && !s.configs.is_empty() => f.step,
        _ => Step::Full,
    }
}

/// The first config is about to go live (`from_disk`: its id, when it is a stored one and
/// not core's). The start is over, before anything answers a client: what a client does can't count
/// as the start's.
pub async fn live(edge: &Edge, from_disk: Option<&str>) {
    if let Some(config) = from_disk {
        settle(edge, edge.start_step, Some(config)).await;
    } else if edge.state.get().start.is_some() {
        write(edge, |s| {
            s.start = None;
            // It may be stored, and the next start must not pass it over.
            if let Some(f) = s.failed_starts.as_mut() {
                f.settled = true;
            }
        })
        .await;
    }
}

/// Nothing stored runs: closed until core sends a config that does.
pub async fn closed(edge: &Edge) {
    // The bundle follower asks again every few seconds.
    if edge.state.get().start.is_some() {
        settle(edge, Step::Closed, None).await;
    }
}

/// No stored config could run. In a fallback that closes the edge, unless an SSD is still to come.
pub async fn none_ran(edge: &Edge) {
    if edge.start_step == Step::OlderConfig
        && (crate::bundles::store_settled(edge) || !edge.storage.in_start_window())
    {
        closed(edge).await;
    }
}

/// The start got to `step` without a crash, and runs the stored config `running`.
pub async fn settle(edge: &Edge, step: Step, running: Option<&str>) {
    write(edge, move |s| {
        s.start = None;
        if step == Step::Full {
            s.failed_starts = None;
        } else if let Some(f) = s.failed_starts.as_mut() {
            f.step = step;
            f.at_step = 0;
            f.settled = true;
        }
    })
    .await;
    report(edge, step, running);
}

async fn write(edge: &Edge, f: impl FnOnce(&mut State) + Send + 'static) {
    if let Err(e) = edge.state.update_async(f).await {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

/// Holds `start_fallback` while this run's start from disk is at `step`.
pub fn report(edge: &Edge, step: Step, running: Option<&str>) {
    if edge.start_step == Step::Full {
        return;
    }
    let Some(f) = edge.state.get().failed_starts.clone() else {
        return;
    };
    let (key, runs) = match step {
        Step::Full => return,
        Step::OlderConfig => (
            OLDER_CONFIG,
            "runs an older stored config, without what was changed since",
        ),
        Step::Closed => (
            CLOSED,
            "ANSWERS NO DNS, on purpose, because it can't load its filter: change its configuration \
             in core, or install another release by hand",
        ),
    };
    if edge.conditions.is_set(START_FALLBACK, Some(key)) {
        return;
    }
    let other = if key == CLOSED { OLDER_CONFIG } else { CLOSED };
    edge.conditions.clear(START_FALLBACK, Some(other));
    tracing::error!(
        "{} starts in a row ended ({}) before a config ran: this edge {runs}",
        f.crashes,
        f.cause
    );
    let stored_at = running
        .and_then(|c| std::fs::metadata(edge.layout.config_dir().join(format!("{c}.json"))).ok())
        .and_then(|m| Timestamp::try_from(m.modified().ok()?).ok());
    edge.conditions.set(
        START_FALLBACK,
        Some(key),
        Some(json!({
            "crashes": f.crashes,
            "cause": f.cause,
            "config": picket_api::ids::short_id(&f.config),
            "at": picket_api::time::format_micros(&f.at),
            "running": running.map(picket_api::ids::short_id),
            "running_stored_at": stored_at.map(|t| picket_api::time::format_micros(&t)),
        })),
    );
}

/// The fallback is over.
pub fn over(edge: &Edge) {
    for key in [OLDER_CONFIG, CLOSED] {
        edge.conditions.clear(START_FALLBACK, Some(key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(configs: usize) -> State {
        State {
            configs: (0..configs)
                .map(|i| StoredConfig { hash: i.to_string() })
                .collect(),
            ..State::default()
        }
    }

    fn crash(s: &mut State) {
        let step = next(s);
        count(s, step, cause::SIGNAL, Timestamp::UNIX_EPOCH);
    }

    #[test]
    fn three_crashes_in_a_row_lead_to_the_next_step() {
        use Step::*;
        for (configs, want) in [
            (
                3,
                [
                    Full,
                    Full,
                    OlderConfig,
                    OlderConfig,
                    OlderConfig,
                    Closed,
                    Closed,
                    Closed,
                ],
            ),
            (1, [Full, Full, Closed, Closed, Closed, Closed, Closed, Closed]),
        ] {
            let mut s = state(configs);
            for (i, w) in want.into_iter().enumerate() {
                crash(&mut s);
                assert_eq!(next(&s), w, "{configs} configs, crash {}", i + 1);
            }
        }
    }

    #[test]
    fn a_fallback_that_ran_is_left_once_and_one_crash_leads_back() {
        let mut s = state(2);
        for _ in 0..6 {
            crash(&mut s);
        }
        assert_eq!(next(&s), Step::Closed);
        s.failed_starts.as_mut().unwrap().settled = true;
        assert_eq!(next(&s), Step::Full);
        crash(&mut s);
        assert_eq!(next(&s), Step::Closed);
        assert_eq!(s.failed_starts.as_ref().unwrap().at_step, 0);
    }

    #[test]
    fn only_ends_a_start_can_cause_count() {
        let note = |result: &str, status: &str| ExitNote {
            result: result.into(),
            status: status.into(),
            ..Default::default()
        };
        assert!(counts(Some(&note("core-dump", "SEGV")), cause::SIGNAL));
        assert!(counts(Some(&note("signal", "ABRT")), cause::SIGNAL));
        assert!(counts(Some(&note("signal", "KILL")), cause::OOM_KILL));
        assert!(counts(Some(&note("oom-kill", "KILL")), cause::OOM_KILL));
        assert!(counts(Some(&note("watchdog", "ABRT")), cause::WATCHDOG));
        assert!(counts(Some(&note("timeout", "TERM")), cause::UNKNOWN));
        assert!(!counts(None, cause::UNKNOWN));
        assert!(panicked(Some(&note("exit-code", "101"))) && counts(None, cause::PANIC));
        assert!(!panicked(Some(&note("exit-code", "1"))));
        assert!(!counts(Some(&note("signal", "KILL")), cause::SIGNAL));
        assert!(!counts(Some(&note("resources", "")), cause::UNKNOWN));
        assert!(!counts(None, cause::REBOOT));
    }
}
