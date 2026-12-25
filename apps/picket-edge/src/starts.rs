//! A start from disk that kills the edge (decision record 0340): counted, and after
//! [`CRASHES_TO_CLOSE`] crashes in a row the edge is closed: it runs nothing it has stored, answers
//! no DNS and waits for core, instead of restarting for ever without reaching it.
//!
//! - **The mark.** `state.json`'s `start` ([`StartMark`]) is part of the write every start makes
//!   anyway ([`crate::state::StateStore::record_start`]) and is cleared right before the first
//!   config goes live ([`live`]). Listeners bind only after that, so no client's query can end a
//!   run that still counts. One found by the next start ended with the process.
//! - **What counts** is [`counts`]'s to say: ends that the start itself can have caused.
//! - **A config that can't run** without a crash ([`cannot_run`]) closes the edge as well: no older one
//!   runs in its place. It is tried again after 5 s, then
//!   less often, up to once a minute, and when the SSD's state changes.
//! - **The way back.** Nothing stored is deleted. Core's targets are tried at once as any other
//!   attempt, and reopen the edge when they go live ([`live`]). Without core, the start
//!   after a closed one tries the stored config once more ([`FailedStarts::settled`]). A closed edge
//!   takes an update: its trial is closed too, and the new release counts from zero.

use serde::{Deserialize, Serialize};
use serde_json::json;

use picket_api::session::condition_kind::START_FALLBACK;
use picket_api::time::Timestamp;

use crate::edge::Edge;
use crate::oom::{ExitNote, Kernel, cause};
use crate::state::State;

/// Crashes in a row before the edge is closed.
pub const CRASHES_TO_CLOSE: u32 = 3;

/// The start from disk under way (`state.json` `start`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartMark {
    /// The release that starts.
    pub version: String,
    /// The boot and the kernel's kill counts when it began.
    pub kernel: Kernel,
}

impl StartMark {
    pub fn now() -> Self {
        Self {
            version: picket_api::release_version().to_owned(),
            kernel: Kernel::read(),
        }
    }
}

/// Starts from disk the edge didn't live through (`state.json` `failed_starts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedStarts {
    /// Crashes in a row.
    pub crashes: u32,
    /// The edge was closed for them and lived: the next start tries what is stored once more, and
    /// one crash closes it again.
    pub settled: bool,
    /// How the last one ended ([`cause`]), and when the start after it found it.
    pub cause: String,
    #[serde(with = "picket_api::time::micros")]
    pub at: Timestamp,
    /// The newest stored config then.
    pub config: String,
    /// The release that crashed: another one starts its own count.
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

/// Counts a start the edge didn't live through.
pub fn count(s: &mut State, why: &str, at: Timestamp) {
    let before = s.failed_starts.as_ref().map_or(0, |f| f.crashes);
    s.failed_starts = Some(FailedStarts {
        crashes: before.saturating_add(1),
        settled: false,
        cause: why.to_owned(),
        at,
        config: s.configs.first().map(|c| c.hash.clone()).unwrap_or_default(),
        version: picket_api::release_version().to_owned(),
    });
}

/// Whether the next start is a closed one.
pub fn closes(s: &State) -> bool {
    s.failed_starts
        .as_ref()
        .is_some_and(|f| f.crashes >= CRASHES_TO_CLOSE && !f.settled)
}

/// A config is about to go live, from the disk or from core: the start is over, and with it the
/// crashes in a row and a closed edge. That is before anything answers a client, so what a client
/// does can't count as the start's.
pub async fn live(edge: &Edge) {
    let s = edge.state.get();
    if s.start.is_some() || s.failed_starts.is_some() {
        write(edge, |s| {
            s.start = None;
            s.failed_starts = None;
        })
        .await;
    }
}

/// A config went live: the edge isn't closed any more.
pub fn opened(edge: &Edge) {
    edge.conditions.clear(START_FALLBACK, None);
}

/// A closed edge got through its start.
pub async fn closed(edge: &Edge) {
    // The bundle follower asks again every few seconds.
    if edge.state.get().start.is_none() {
        return;
    }
    write(edge, |s| {
        s.start = None;
        if let Some(f) = s.failed_starts.as_mut() {
            f.settled = true;
        }
    })
    .await;
}

async fn write(edge: &Edge, f: impl FnOnce(&mut State) + Send + 'static) {
    if let Err(e) = edge.state.update_async(f).await {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

/// The stored config can't run, so the edge has none (`for_good`: trying it again won't help). Said
/// at once then; else only after a while, as what it waits for usually comes. From then on an end
/// of this run doesn't count as the start's: it isn't what the edge does any more.
pub async fn cannot_run(edge: &Edge, reason: &str, for_good: bool) {
    let state = edge.state.get();
    // Without a stored config there is nothing to run yet, as on a first install.
    let Some(config) = state.configs.first() else {
        return;
    };
    let reason = crate::diag::cap(reason);
    let waits = !for_good && edge.started.elapsed() < edge.bundles.start_grace();
    if !waits && state.start.is_some() {
        write(edge, |s| s.start = None).await;
    }
    // Core's config, or another try, may be live by now.
    if edge.active().config.is_some() {
        return;
    }
    if waits {
        tracing::warn!("the stored config can't run yet: {reason}");
        return;
    }
    if !edge.conditions.is_set(START_FALLBACK, None) {
        tracing::error!("the stored config can't run, so this edge ANSWERS NO DNS: {reason}");
    }
    edge.conditions.set(
        START_FALLBACK,
        None,
        Some(json!({"reason": reason, "config": picket_api::ids::short_id(&config.hash)})),
    );
    // [`opened`] comes after the publication, so one of the two clears it.
    if edge.active().config.is_some() {
        opened(edge);
    }
}

/// Holds `start_fallback` while the edge is closed after crashes.
pub fn report(edge: &Edge) {
    let state = edge.state.get();
    let Some(f) = state.failed_starts.as_ref().filter(|_| edge.closed) else {
        return;
    };
    tracing::error!(
        "{} starts in a row ended ({}) before a config ran: this edge ANSWERS NO DNS, on purpose, because \
         it can't load its filter. Change its configuration in core, or update it to another release",
        f.crashes,
        f.cause
    );
    edge.conditions.set(
        START_FALLBACK,
        None,
        Some(json!({
            "crashes": f.crashes,
            "cause": f.cause,
            "config": picket_api::ids::short_id(&f.config),
            "at": picket_api::time::format_micros(&f.at),
        })),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_crashes_in_a_row_close_the_edge_and_one_does_after_that() {
        let mut s = State::default();
        for n in 1..=4 {
            count(&mut s, cause::SIGNAL, Timestamp::UNIX_EPOCH);
            assert_eq!(closes(&s), n >= CRASHES_TO_CLOSE, "{n}");
        }
        s.failed_starts.as_mut().unwrap().settled = true;
        assert!(!closes(&s), "what is stored gets one try");
        count(&mut s, cause::SIGNAL, Timestamp::UNIX_EPOCH);
        assert!(closes(&s));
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
