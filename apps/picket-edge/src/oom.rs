//! An edge that runs out of memory (#56, decision record 0230).
//!
//! The planner budgets the memory it accounts for (`bundle_budget_mib`, `BATCH_RESERVE`); this
//! module handles an edge the kernel kills anyway (accounting drift, other processes, the unit's
//! `MemoryMax`), so that it neither loops on the attempt that killed it nor goes unreported.
//!
//! - **How the last run ended.** systemd runs `picket-edge note-exit` after every stop of the
//!   unit (`ExecStopPost`). It writes `exit.json` with systemd's `SERVICE_RESULT`, `EXIT_CODE` and
//!   `EXIT_STATUS` ([`ExitNote`]); the next start reads and removes it, and a later stop never
//!   replaces one still there (a start that failed early). A start on trial after an update leaves
//!   it until the trial is confirmed, so that after a rollback the previous release reports it.
//!   `oom-kill` is a kill for memory, whether or not an attempt ran.
//! - **The attempt under way.** `state.json`'s `attempt` ([`AttemptMark`]) names the activation
//!   attempt under way, with the kernel's out-of-memory kill counts at its start. It is written
//!   before the attempt and cleared when the attempt ends or the edge stops cleanly, so one found
//!   at start ended with the process. Where systemd can't say (no note, or a plain SIGKILL as
//!   cgroup v1 gives), a kill count that grew in the same boot says the kill was for memory. A
//!   note or mark another release outlived (a rollback) is set aside.
//! - **Killed attempts.** `state.json`'s `killed` ([`KilledAttempts`]) counts attempts on the same
//!   targets (config and heads, [`target_key`]) the edge didn't live through. The convergence
//!   loop waits before the next attempt on them and runs it step by step, and refuses them after
//!   [`KILLED_REFUSE_AFTER`] until core sends others (stage [`STAGE_KILLED`]). An attempt on them
//!   that completes, or one on other targets, ends the count. An attempt that fails without
//!   killing the edge leaves it: the next may kill it again.
//! - **Reporting.** A start that finds a kill for memory holds `oom_killed` for [`OOM_HOLD`] of
//!   its uptime, and every start holds it until a report carrying it reached core, so core raises
//!   `edge_oom_killed`; `state.json`'s `oom_kill` ([`OomKill`]) keeps the last one for `status`.
//!
//! A start from disk has a mark and a count of its own ([`crate::starts`]).

use std::io;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use picket_api::session::KILLED_REFUSE_AFTER;
use picket_api::time::Timestamp;

use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts};
use crate::paths::DataLayout;
use crate::state::StateStore;
use crate::sysinfo;

/// The activation failure stage of targets the edge didn't live through (`have.activation`).
pub const STAGE_KILLED: &str = "killed";
/// How long a start that found a kill for memory holds `oom_killed`, counted in its uptime.
pub const OOM_HOLD: Duration = Duration::from_secs(3600);
/// Largest `exit.json` read.
const MAX_NOTE: u64 = 4096;
/// Longest field kept from systemd's environment.
const MAX_FIELD: usize = 64;

/// How a run of the service ended, as systemd tells `ExecStopPost`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExitNote {
    /// `SERVICE_RESULT`: `success`, `exit-code`, `signal`, `core-dump`, `watchdog`, `timeout`,
    /// `oom-kill`, …
    pub result: String,
    /// `EXIT_CODE`: `exited`, `killed` or `dumped`.
    pub code: String,
    /// `EXIT_STATUS`: the exit status, or the signal's name.
    pub status: String,
    /// When the stop was noted (for whoever reads the file).
    #[serde(with = "picket_api::time::micros_opt")]
    pub at: Option<Timestamp>,
    /// The release that wrote it (for whoever reads the file: during an update it is the new
    /// one, whichever stopped).
    pub version: String,
    /// `state.json`'s `ready_version` when the run stopped: the release that ran, if it bound
    /// its listeners. [`at_start`] sets aside a note another release outlived.
    pub ready: Option<String>,
}

impl ExitNote {
    /// The note from systemd's environment (`SERVICE_RESULT`, `EXIT_CODE`, `EXIT_STATUS`).
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).map(|v| clip(&v)).unwrap_or_default();
        Self {
            result: var("SERVICE_RESULT"),
            code: var("EXIT_CODE"),
            status: var("EXIT_STATUS"),
            at: Some(Timestamp::now()),
            version: picket_api::release_version().to_owned(),
            ready: None,
        }
    }

    /// The edge stopped by itself: a clean stop, or an exit with a status (a critical task's
    /// failure). Nothing killed it.
    fn by_itself(&self) -> bool {
        matches!(self.result.as_str(), "success" | "exit-code")
    }
}

fn clip(s: &str) -> String {
    s.chars().filter(char::is_ascii_graphic).take(MAX_FIELD).collect()
}

/// Writes `exit.json` (`picket-edge note-exit`).
pub fn write_exit_note(layout: &DataLayout, note: &ExitNote) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(note).map_err(io::Error::other)?;
    bytes.push(b'\n');
    fsutil::atomic_write(&layout.exit_note(), &bytes, WriteOpts::mode(0o640))
}

/// `picket-edge note-exit`: writes `exit.json`, with `state.json`'s `ready_version` as `ready`.
/// A start reads and removes the note, so one still there is from a run whose next start failed
/// early (`ExecStopPost` runs after a failed start too): it stays, unless it says the run stopped
/// by itself and this one doesn't (a run that stopped by itself left no attempt marked for it to
/// explain), or this one is a kill for memory and it isn't (that kill goes unreported otherwise;
/// an attempt the first left marked is still counted, as a kill for memory). True when written.
pub fn note_exit(layout: &DataLayout, note: &ExitNote) -> io::Result<bool> {
    let kill = |n: &ExitNote| n.result == "oom-kill";
    if let Some(old) = read_exit_note(layout)
        && !(old.by_itself() && !note.by_itself())
        && !(kill(note) && !kill(&old))
    {
        return Ok(false);
    }
    let mut note = note.clone();
    note.ready = crate::state::StateStore::load(&layout.state_json())
        .ok()
        .and_then(|s| s.get().ready_version.clone());
    write_exit_note(layout, &note).map(|()| true)
}

/// Reads `exit.json`; `None` when there is none or it doesn't parse.
fn read_exit_note(layout: &DataLayout) -> Option<ExitNote> {
    let bytes = fsutil::read_nofollow_bounded(&layout.exit_note(), MAX_NOTE).ok()?;
    let mut n: ExitNote = serde_json::from_slice(&bytes).ok()?;
    n.result = clip(&n.result);
    n.code = clip(&n.code);
    n.status = clip(&n.status);
    n.version = clip(&n.version);
    n.ready = n.ready.as_deref().map(clip);
    Some(n)
}

/// The activation attempt under way (`state.json` `attempt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptMark {
    /// Its targets ([`target_key`]).
    pub target: String,
    /// The config object, and its config's id.
    pub object: String,
    pub config: String,
    #[serde(with = "picket_api::time::micros")]
    pub started: Timestamp,
    /// The system's boot, and the kernel's out-of-memory kill counts at the start: the whole
    /// system's ([`sysinfo::oom_kills`]) and the edge's cgroup's.
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub oom_kills: Option<u64>,
    #[serde(default)]
    pub cgroup_oom_kills: Option<u64>,
    /// The release that wrote it ([`at_start`] sets aside one another release outlived).
    #[serde(default)]
    pub version: String,
    /// The edge served these targets already when the attempt began.
    #[serde(default)]
    pub served: bool,
}

impl AttemptMark {
    /// A mark for an attempt starting now; `served`: the edge serves its targets already.
    pub fn now(target: &str, object: &str, config: &str, served: bool) -> Self {
        let k = Kernel::read();
        Self {
            target: target.to_owned(),
            object: object.to_owned(),
            config: config.to_owned(),
            started: Timestamp::now(),
            boot_id: k.boot_id,
            oom_kills: k.oom_kills,
            cgroup_oom_kills: k.cgroup_oom_kills,
            version: picket_api::release_version().to_owned(),
            served,
        }
    }
}

/// Attempts on one set of targets the edge didn't live through (`state.json` `killed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KilledAttempts {
    /// The targets ([`target_key`]), and the last attempt's object and config.
    pub target: String,
    pub object: String,
    pub config: String,
    pub kills: u32,
    /// How the last one ended ([`cause`]).
    pub cause: String,
    /// When the start after it found it.
    #[serde(with = "picket_api::time::micros")]
    pub at: Timestamp,
    /// The last one began with the targets served already: the edge died though nothing was to
    /// change, so serving them says nothing about what kills it.
    #[serde(default)]
    pub served: bool,
    /// The release that counted it: a release that ran since (a rollback) may have run other
    /// targets, which ends the count, without knowing to clear it, so [`at_start`] does.
    #[serde(default)]
    pub version: String,
}

/// The last kill for memory the edge found (`state.json` `oom_kill`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OomKill {
    /// When the start after it found it.
    #[serde(with = "picket_api::time::micros")]
    pub at: Timestamp,
    /// `systemd`, `cgroup` or `vmstat` (`oom_killed`'s detail).
    pub source: String,
    /// The config of the attempt it cut short.
    #[serde(default)]
    pub during: Option<String>,
    /// Core has had a report holding `oom_killed` for it ([`note_delivered`]): until then every
    /// start holds the condition again, so a restart or an hour offline doesn't lose it.
    #[serde(default)]
    pub delivered: bool,
}

impl OomKill {
    /// `oom_killed`'s detail.
    pub fn detail(&self) -> serde_json::Value {
        let mut d = serde_json::json!({
            "at": picket_api::time::format_micros(&self.at),
            "source": self.source,
        });
        if let Some(c) = &self.during {
            d["during"] = picket_api::ids::short_id(c).into();
        }
        d
    }
}

/// How an attempt the edge didn't finish ended.
pub mod cause {
    /// Killed for want of memory.
    pub const OOM_KILL: &str = "oom_kill";
    /// systemd's watchdog stopped it: it stopped answering.
    pub const WATCHDOG: &str = "watchdog";
    /// A signal: killed, or a crash.
    pub const SIGNAL: &str = "signal";
    /// A panic on the main thread.
    pub const PANIC: &str = "panic";
    /// The system booted again meanwhile.
    pub const REBOOT: &str = "reboot";
    /// No note and nothing else to tell.
    pub const UNKNOWN: &str = "unknown";
}

/// The kernel's facts a mark is compared with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kernel {
    pub boot_id: Option<String>,
    pub oom_kills: Option<u64>,
    pub cgroup_oom_kills: Option<u64>,
}

impl Kernel {
    pub fn read() -> Self {
        Self {
            boot_id: sysinfo::boot_id(),
            oom_kills: sysinfo::oom_kills(),
            cgroup_oom_kills: sysinfo::memory_events().and_then(|e| e.oom_kill),
        }
    }
}

/// What the start found of how the previous run ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ended {
    /// Killed for memory: how the edge knows (`systemd`, `cgroup`, `vmstat`).
    pub oom: Option<&'static str>,
    /// The attempt it didn't finish, and why ([`cause`]); `None` when none ran or the edge
    /// stopped by itself.
    pub attempt: Option<(AttemptMark, &'static str)>,
}

/// How the previous run ended, from systemd's note, the attempt mark it left and the kernel now.
pub fn classify(note: Option<&ExitNote>, mark: Option<&AttemptMark>, now: &Kernel) -> Ended {
    let mut oom = by_systemd(note);
    let attempt = mark.filter(|_| !note.is_some_and(ExitNote::by_itself)).map(|m| {
        let then = Kernel {
            boot_id: m.boot_id.clone(),
            oom_kills: m.oom_kills,
            cgroup_oom_kills: m.cgroup_oom_kills,
        };
        let (found, why) = why_ended(note, &then, now);
        oom = found;
        (m.clone(), why)
    });
    Ended { oom, attempt }
}

fn by_systemd(note: Option<&ExitNote>) -> Option<&'static str> {
    note.filter(|n| n.result == "oom-kill").map(|_| "systemd")
}

/// Whether memory ran out, and how it is known, and why ([`cause`]) a run that didn't stop by
/// itself ended, given the kernel's facts at its mark (`then`) and `now`.
fn why_ended(note: Option<&ExitNote>, then: &Kernel, now: &Kernel) -> (Option<&'static str>, &'static str) {
    let mut oom = by_systemd(note);
    // The kernel's counts speak only where systemd couldn't: no note, or a plain SIGKILL (cgroup
    // v1 reports an out-of-memory kill so). A watchdog, a crash or another signal is what the
    // note says it is, whatever else the kernel killed meanwhile.
    let counts_speak = note.is_none_or(|n| n.result == "signal" && n.status == "KILL");
    let same_boot = then.boot_id.is_some() && then.boot_id == now.boot_id;
    let grew = |then: Option<u64>, now: Option<u64>| matches!((then, now), (Some(a), Some(b)) if b > a);
    if oom.is_none() && same_boot && counts_speak {
        if grew(then.cgroup_oom_kills, now.cgroup_oom_kills) {
            oom = Some("cgroup");
        } else if grew(then.oom_kills, now.oom_kills) {
            oom = Some("vmstat");
        }
    }
    let why = if oom.is_some() {
        cause::OOM_KILL
    } else {
        match note.map(|n| n.result.as_str()) {
            Some("watchdog") => cause::WATCHDOG,
            Some("signal" | "core-dump") => cause::SIGNAL,
            None if !same_boot && then.boot_id.is_some() && now.boot_id.is_some() => cause::REBOOT,
            _ => cause::UNKNOWN,
        }
    };
    (oom, why)
}

/// Removes the note a start has read, once `state.json` holds what it said.
pub(crate) fn remove_note(layout: &DataLayout) {
    if let Err(e) = std::fs::remove_file(layout.exit_note())
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!("removing {}: {e}", layout.exit_note().display());
    }
}

/// Startup (before anything else runs): reads how the previous run ended, counts the attempt it
/// cut short against its targets, records a kill for memory, and clears the mark. The note is
/// removed only once `state.json` holds what it said: on trial after an update, where nothing is
/// saved, it stays until the trial is confirmed ([`remove_note`]) or a start that isn't on trial,
/// after a rollback, reads it.
///
/// `ran`: the release whose listeners were last bound (`ready_version` before this start cleared
/// it). A note or mark another release wrote is set aside: a rollback to a release without them
/// left them behind, and the release that ran since lived on.
pub fn at_start(layout: &DataLayout, state: &StateStore, ran: Option<&str>) -> anyhow::Result<Ended> {
    // A note says which release had bound its listeners when the run stopped; a mark, which
    // release made the attempt. Another release ran since if `ran` names another.
    let note = read_exit_note(layout).filter(|n| n.ready.as_deref() == ran);
    let mark = state
        .get()
        .attempt
        .clone()
        .filter(|m| ran.is_none_or(|r| m.version.is_empty() || m.version == r));
    let now = Kernel::read();
    let mut ended = classify(note.as_ref(), mark.as_ref(), &now);
    // A start from disk the run didn't get through. One that ended in an activation attempt is
    // that attempt's; another release's says nothing about this one.
    let release = picket_api::release_version();
    let panicked = crate::starts::panicked(note.as_ref());
    let crashed = state
        .get()
        .start
        .clone()
        .filter(|m| m.version == release && ran.is_none_or(|r| r == release))
        .filter(|_| ended.attempt.is_none() && (panicked || !note.as_ref().is_some_and(ExitNote::by_itself)))
        .and_then(|m| {
            let (oom, mut why) = why_ended(note.as_ref(), &m.kernel, &now);
            if panicked {
                why = cause::PANIC;
            }
            ended.oom = ended.oom.or(oom);
            crate::starts::counts(note.as_ref(), why).then_some(why)
        });
    let at = Timestamp::now();
    let e = ended.clone();
    // A count another release outlived: one that ran since, neither this release nor the one
    // that counted (a rollback), may have run other targets without knowing to end the count.
    let outlived = ran
        .filter(|r| *r != picket_api::release_version())
        .map(str::to_owned);
    state.update(move |s| {
        s.attempt = None;
        s.start = None;
        s.failed_starts.take_if(|f| f.version != release);
        if let Some(why) = crashed {
            crate::starts::count(s, why, at);
        }
        if let Some(r) = &outlived
            && s.killed
                .as_ref()
                .is_some_and(|k| !k.version.is_empty() && k.version != *r)
        {
            s.killed = None;
        }
        if let Some((m, why)) = &e.attempt {
            let before = s
                .killed
                .as_ref()
                .filter(|k| k.target == m.target)
                .map_or(0, |k| k.kills);
            s.killed = Some(KilledAttempts {
                target: m.target.clone(),
                object: m.object.clone(),
                config: m.config.clone(),
                kills: before.saturating_add(1),
                cause: (*why).to_owned(),
                at,
                served: m.served,
                // The release counting it, not the one that made the attempt: that one may be
                // an update ago, and an upgrade mustn't take this count for a rollback's.
                version: picket_api::release_version().to_owned(),
            });
        }
        if let Some(source) = e.oom {
            s.oom_kill = Some(OomKill {
                at,
                source: source.to_owned(),
                during: e.attempt.as_ref().map(|(m, _)| m.config.clone()),
                delivered: false,
            });
        }
    })?;
    // Read (or unreadable, or set aside): gone either way.
    if !state.is_trial() {
        remove_note(layout);
    }
    if let Some(source) = ended.oom {
        tracing::warn!("the previous run was killed for want of memory ({source})");
    }
    if let Some(f) = state.get().failed_starts.as_ref().filter(|_| crashed.is_some()) {
        tracing::warn!(
            "the previous run ended ({}) while it started from disk: {} in a row",
            f.cause,
            f.crashes
        );
    }
    if let Some(k) = state.get().killed.as_ref().filter(|_| ended.attempt.is_some()) {
        tracing::warn!(
            "the previous run ended ({}) during an activation of config {}: {} of {KILLED_REFUSE_AFTER} such attempts on its targets",
            k.cause,
            picket_api::ids::short_id(&k.config),
            k.kills
        );
    }
    Ok(ended)
}

/// The targets of a config object: its config and the bundle and verdict-set heads it names, as
/// its manifest says (so known before the config is fetched or parsed). An object's id changes
/// with every flush request or release offer; its targets don't.
pub fn target_key(
    config_hash: &str,
    bundles: &std::collections::BTreeMap<String, String>,
    verdict_sets: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(config_hash.as_bytes());
    for (tag, map) in [(b'b', bundles), (b'v', verdict_sets)] {
        for (k, v) in map {
            h.update(&[0, tag]);
            h.update(k.as_bytes());
            h.update(&[0]);
            h.update(v.as_bytes());
        }
    }
    h.finalize().to_hex().to_string()
}

/// Marks an attempt on `mark.target` as under way, unless the edge is stopping; ends the count of
/// killed attempts on other targets. A mark that can't be written doesn't stop the attempt: a
/// `data_dir` that takes no writes would otherwise keep the edge from ever converging, which is
/// worse than losing this protection while it lasts.
pub async fn begin(edge: &Edge, mark: AttemptMark) {
    let stopping = std::sync::Arc::clone(&edge.stopping);
    let r = edge
        .state
        .update_async(move |s| {
            // Read under the state's write lock: [`stop`] sets it before taking that lock, so a
            // mark is never written after the stop cleared it.
            if !stopping.load(SeqCst) {
                if s.killed.as_ref().is_some_and(|k| k.target != mark.target) {
                    s.killed = None;
                }
                s.attempt = Some(mark);
            }
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

/// The attempt ended (`done`: its targets run, so their count of killed attempts ends).
pub async fn end(edge: &Edge, target: &str, done: bool) {
    let target = target.to_owned();
    let r = edge
        .state
        .update_async(move |s| {
            s.attempt = None;
            if done && s.killed.as_ref().is_some_and(|k| k.target == target) {
                s.killed = None;
            }
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

/// A hello core welcomed carried `conditions` (core applies a hello's conditions before it
/// welcomes it; a heartbeat sent is no proof, it can be dropped or rate-limited): one holding
/// `oom_killed` among those core keeps delivers the kill, so later starts don't hold it again.
pub async fn note_delivered(edge: &Edge, conditions: &[picket_api::session::Condition]) {
    use picket_api::session::{MAX_CONDITIONS, condition_kind::OOM_KILLED};
    if !conditions
        .iter()
        .take(MAX_CONDITIONS)
        .any(|c| c.kind == OOM_KILLED)
        || !edge.state.get().oom_kill.as_ref().is_some_and(|o| !o.delivered)
    {
        return;
    }
    let r = edge
        .state
        .update_async(|s| {
            if let Some(o) = s.oom_kill.as_mut() {
                o.delivered = true;
            }
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

/// Whether `oom_killed` holds now: until core has had it, for an hour of uptime from the start
/// that found the kill (`found`), and for an hour from its delivery in this run (`delivered`:
/// how long ago, when this run delivered it), so an alert core raises late stays as long.
pub fn oom_held(o: Option<&OomKill>, found: bool, up: Duration, delivered: Option<Duration>) -> bool {
    o.is_some_and(|o| !o.delivered || (found && up < OOM_HOLD) || delivered.is_some_and(|d| d < OOM_HOLD))
}

/// A clean stop: an attempt or a start it cuts short wasn't killed, and no attempt is marked
/// after this.
pub fn stop(edge: &Edge) {
    edge.stopping.store(true, SeqCst);
    if let Err(e) = edge.state.update(|s| {
        s.attempt = None;
        s.start = None;
    }) {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(boot: &str, vm: u64, cg: Option<u64>) -> AttemptMark {
        AttemptMark {
            target: "t".into(),
            object: "o".into(),
            config: "c".into(),
            started: Timestamp::now(),
            boot_id: Some(boot.into()),
            oom_kills: Some(vm),
            cgroup_oom_kills: cg,
            version: "1.0.0".into(),
            served: false,
        }
    }

    fn kernel(boot: &str, vm: u64, cg: Option<u64>) -> Kernel {
        Kernel {
            boot_id: Some(boot.into()),
            oom_kills: Some(vm),
            cgroup_oom_kills: cg,
        }
    }

    fn note(result: &str) -> ExitNote {
        ExitNote {
            result: result.into(),
            ..Default::default()
        }
    }

    #[test]
    fn systemd_says_oom_kill_with_or_without_an_attempt() {
        let k = kernel("b", 5, None);
        let e = classify(Some(&note("oom-kill")), None, &k);
        assert_eq!(e.oom, Some("systemd"));
        assert_eq!(e.attempt, None);
        let m = mark("b", 5, None);
        let e = classify(Some(&note("oom-kill")), Some(&m), &k);
        assert_eq!(e.oom, Some("systemd"));
        assert_eq!(e.attempt, Some((m, cause::OOM_KILL)));
    }

    #[test]
    fn without_a_note_the_kernel_counts_tell_within_the_same_boot() {
        let m = mark("b", 5, Some(0));
        // The cgroup's count is the edge's own.
        let e = classify(None, Some(&m), &kernel("b", 6, Some(1)));
        assert_eq!(
            (e.oom, e.attempt.map(|a| a.1)),
            (Some("cgroup"), Some(cause::OOM_KILL))
        );
        // A new cgroup (its count from zero) leaves the system's.
        let e = classify(None, Some(&m), &kernel("b", 6, None));
        assert_eq!(
            (e.oom, e.attempt.map(|a| a.1)),
            (Some("vmstat"), Some(cause::OOM_KILL))
        );
        // Nothing grew: killed some other way.
        let e = classify(None, Some(&m), &kernel("b", 5, Some(0)));
        assert_eq!((e.oom, e.attempt.map(|a| a.1)), (None, Some(cause::UNKNOWN)));
        // Another boot: the counts restarted, so they say nothing.
        let e = classify(None, Some(&m), &kernel("other", 9, Some(3)));
        assert_eq!((e.oom, e.attempt.map(|a| a.1)), (None, Some(cause::REBOOT)));
    }

    #[test]
    fn a_stop_by_itself_cuts_no_attempt_short_and_other_ends_say_how() {
        let m = mark("b", 5, None);
        let k = kernel("b", 6, None);
        for by_itself in ["success", "exit-code"] {
            let e = classify(Some(&note(by_itself)), Some(&m), &k);
            assert_eq!(e, Ended::default(), "{by_itself}");
        }
        let k = kernel("b", 5, None);
        for (result, why) in [
            ("watchdog", cause::WATCHDOG),
            ("signal", cause::SIGNAL),
            ("core-dump", cause::SIGNAL),
            ("timeout", cause::UNKNOWN),
        ] {
            let e = classify(Some(&note(result)), Some(&m), &k);
            assert_eq!(e.attempt.map(|a| a.1), Some(why), "{result}");
            assert_eq!(e.oom, None);
        }
        assert_eq!(classify(Some(&note("signal")), None, &k), Ended::default());
    }

    #[test]
    fn start_counts_killed_attempts_per_target_and_keeps_the_last_oom_kill() {
        let d = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(d.path());
        let state = StateStore::load(&layout.state_json()).unwrap();
        // A clean start: nothing found, nothing written.
        assert_eq!(at_start(&layout, &state, None).unwrap(), Ended::default());
        assert_eq!(state.get().killed, None);

        let mut m = AttemptMark::now("t1", "o1", "c1", false);
        for n in 1..=2u32 {
            let m2 = m.clone();
            state.update(move |s| s.attempt = Some(m2)).unwrap();
            write_exit_note(&layout, &note("oom-kill")).unwrap();
            let e = at_start(&layout, &state, None).unwrap();
            assert_eq!(e.oom, Some("systemd"));
            let st = state.get();
            assert_eq!(st.attempt, None, "the mark is cleared");
            let k = st.killed.clone().unwrap();
            assert_eq!(
                (k.target.as_str(), k.kills, k.cause.as_str()),
                ("t1", n, cause::OOM_KILL)
            );
            let o = st.oom_kill.clone().unwrap();
            assert_eq!((o.source.as_str(), o.during.as_deref()), ("systemd", Some("c1")));
            assert!(!layout.exit_note().exists(), "the note is read once");
        }
        // Other targets start their own count.
        m.target = "t2".into();
        state.update(move |s| s.attempt = Some(m)).unwrap();
        write_exit_note(&layout, &note("watchdog")).unwrap();
        at_start(&layout, &state, None).unwrap();
        let k = state.get().killed.clone().unwrap();
        assert_eq!(
            (k.target.as_str(), k.kills, k.cause.as_str()),
            ("t2", 1, cause::WATCHDOG)
        );
        // A kill while serving: recorded, nothing counted.
        write_exit_note(&layout, &note("oom-kill")).unwrap();
        let e = at_start(&layout, &state, None).unwrap();
        assert_eq!((e.oom, e.attempt), (Some("systemd"), None));
        assert_eq!(state.get().oom_kill.clone().unwrap().during, None);
        assert_eq!(state.get().killed.clone().unwrap().kills, 1);
    }

    /// A kill for memory during an update's trial is reported once: by the release that comes back
    /// after a rollback, or by the one that was on trial if it is kept.
    #[test]
    fn a_kill_during_a_trial_is_reported_once_after_it() {
        for kept in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let layout = DataLayout::new(d.path());
            let load = || StateStore::load(&layout.state_json()).unwrap();
            load().mark_ready("1.0.0").unwrap();
            let start = |state: &StateStore| {
                let ran = state.get().ready_version.clone();
                at_start(&layout, state, ran.as_deref()).unwrap().oom
            };
            // The previous release's clean stop, then the candidate's kill.
            assert!(note_exit(&layout, &note("success")).unwrap());
            let mut candidate = load();
            candidate.begin_trial("r".into());
            assert_eq!(start(&candidate), None);
            assert!(note_exit(&layout, &note("oom-kill")).unwrap());
            let mut candidate = load();
            candidate.begin_trial("r".into());
            assert_eq!(start(&candidate), Some("systemd"));
            assert_eq!(load().get().oom_kill, None, "a trial saves nothing");

            if kept {
                candidate.confirm_trial(&layout).unwrap();
                assert!(load().get().oom_kill.is_some());
            }
            // The stop that ends the trial, or a later one.
            note_exit(&layout, &note("success")).unwrap();
            let after = load();
            assert_eq!(start(&after), (!kept).then_some("systemd"), "kept: {kept}");
            assert!(after.get().oom_kill.is_some());
            note_exit(&layout, &note("success")).unwrap();
            assert_eq!(start(&load()), None, "once");
        }
    }

    #[test]
    fn exit_notes_are_bounded_and_survive_junk() {
        let d = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(d.path());
        let long = ExitNote {
            result: format!("oom-kill{}", "x".repeat(200)),
            code: "killed\n".into(),
            status: "KILL".into(),
            at: None,
            version: "1.0.0".into(),
            ready: None,
        };
        write_exit_note(&layout, &long).unwrap();
        let n = read_exit_note(&layout).unwrap();
        assert_eq!(n.result.len(), MAX_FIELD);
        assert_eq!(n.code, "killed");
        std::fs::write(layout.exit_note(), b"not json").unwrap();
        assert_eq!(read_exit_note(&layout), None);
        // A start removes even one it can't read: it would hold every later note back.
        let state = StateStore::load(&layout.state_json()).unwrap();
        at_start(&layout, &state, None).unwrap();
        assert!(!layout.exit_note().exists());
    }

    #[test]
    fn a_note_and_mark_another_release_outlived_are_set_aside() {
        let d = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(d.path());
        let state = StateStore::load(&layout.state_json()).unwrap();
        let seed = |state: &StateStore| {
            let m = mark("b", 5, None);
            state.update(move |s| s.attempt = Some(m)).unwrap();
            let n = ExitNote {
                result: "oom-kill".into(),
                version: "1.0.1".into(),
                ready: Some("1.0.0".into()),
                ..Default::default()
            };
            write_exit_note(&layout, &n).unwrap();
        };
        // 1.0.0 ran (the note's `version` is whichever release's helper wrote it, during an
        // update the new one: it doesn't count); 0.9.0, rolled back to, ran with its listeners
        // bound since.
        seed(&state);
        assert_eq!(
            at_start(&layout, &state, Some("0.9.0")).unwrap(),
            Ended::default()
        );
        let st = state.get();
        assert_eq!(
            (st.attempt.clone(), st.killed.clone(), st.oom_kill.clone()),
            (None, None, None)
        );
        assert!(!layout.exit_note().exists(), "set aside for good");
        // The release that ran is the last that bound its listeners: they count.
        seed(&state);
        let e = at_start(&layout, &state, Some("1.0.0")).unwrap();
        assert_eq!(e.oom, Some("systemd"));
        assert!(e.attempt.is_some());
        // A run that never bound its listeners, and no other since: they count too.
        let m = mark("b", 5, None);
        state.update(move |s| s.attempt = Some(m)).unwrap();
        write_exit_note(&layout, &note("oom-kill")).unwrap();
        let e = at_start(&layout, &state, None).unwrap();
        assert_eq!(e.oom, Some("systemd"));
        assert!(e.attempt.is_some());
    }

    #[test]
    fn a_kill_count_another_release_outlived_is_set_aside() {
        let d = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(d.path());
        let state = StateStore::load(&layout.state_json()).unwrap();
        let seed = |state: &StateStore| {
            state
                .update(|s| {
                    s.killed = Some(KilledAttempts {
                        target: "t".into(),
                        object: "o".into(),
                        config: "c".into(),
                        kills: 2,
                        cause: cause::OOM_KILL.into(),
                        at: Timestamp::now(),
                        served: false,
                        version: "1.0.0".into(),
                    });
                })
                .unwrap();
        };
        // The release that counted ran last, or this one did, or none bound its listeners: kept.
        for ran in [Some("1.0.0"), Some(picket_api::release_version()), None] {
            seed(&state);
            at_start(&layout, &state, ran).unwrap();
            assert_eq!(state.get().killed.as_ref().map(|k| k.kills), Some(2), "{ran:?}");
        }
        // Another release (rolled back to) ran since: it may have run other targets.
        seed(&state);
        at_start(&layout, &state, Some("0.9.0")).unwrap();
        assert_eq!(state.get().killed, None);
        // An attempt 0.9.0 made and this release counted: the count is this release's, so an
        // upgrade after this release ran keeps it.
        let mut m = mark("b", 5, None);
        m.version = "0.9.0".into();
        state.update(move |s| s.attempt = Some(m)).unwrap();
        at_start(&layout, &state, Some("0.9.0")).unwrap();
        let k = state.get().killed.clone().unwrap();
        assert_eq!((k.kills, k.version.as_str()), (1, picket_api::release_version()));
        at_start(&layout, &state, Some(picket_api::release_version())).unwrap();
        assert_eq!(state.get().killed.as_ref().map(|k| k.kills), Some(1));
    }

    #[test]
    fn targets_name_the_config_and_heads_not_the_object() {
        use std::collections::BTreeMap;
        let m = |kv: &[(&str, &str)]| -> BTreeMap<String, String> {
            kv.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        let a = target_key("cfg", &m(&[("b", "h1")]), &m(&[]));
        assert_eq!(a, target_key("cfg", &m(&[("b", "h1")]), &m(&[])));
        assert_ne!(a, target_key("cfg", &m(&[("b", "h2")]), &m(&[])));
        assert_ne!(
            a,
            target_key("cfg", &m(&[]), &m(&[("b", "h1")])),
            "a set isn't a bundle"
        );
        assert_ne!(a, target_key("cfg2", &m(&[("b", "h1")]), &m(&[])));
        assert_ne!(
            target_key("c", &m(&[("ab", "c")]), &m(&[])),
            target_key("c", &m(&[("a", "bc")]), &m(&[])),
            "names and heads stay apart"
        );
    }

    #[test]
    fn the_kernel_counts_never_override_what_systemd_says() {
        let m = mark("b", 5, Some(0));
        let grown = kernel("b", 6, Some(1));
        for (result, why) in [("watchdog", cause::WATCHDOG), ("core-dump", cause::SIGNAL)] {
            let e = classify(Some(&note(result)), Some(&m), &grown);
            assert_eq!((e.oom, e.attempt.map(|a| a.1)), (None, Some(why)), "{result}");
        }
        let segv = ExitNote {
            result: "signal".into(),
            status: "SEGV".into(),
            ..Default::default()
        };
        let e = classify(Some(&segv), Some(&m), &grown);
        assert_eq!((e.oom, e.attempt.map(|a| a.1)), (None, Some(cause::SIGNAL)));
        // A plain SIGKILL is how cgroup v1 reports an out-of-memory kill: the counts tell.
        let kill = ExitNote {
            result: "signal".into(),
            status: "KILL".into(),
            ..Default::default()
        };
        let e = classify(Some(&kill), Some(&m), &grown);
        assert_eq!(
            (e.oom, e.attempt.map(|a| a.1)),
            (Some("cgroup"), Some(cause::OOM_KILL))
        );
    }

    #[test]
    fn a_failed_start_keeps_the_note_of_the_run_before() {
        let d = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(d.path());
        let state = StateStore::load(&layout.state_json()).unwrap();
        state.mark_ready("1.0.0").unwrap();
        assert!(note_exit(&layout, &note("oom-kill")).unwrap());
        assert_eq!(read_exit_note(&layout).unwrap().ready.as_deref(), Some("1.0.0"));
        // A start that failed before reading it ends with its own result: the first stays.
        assert!(!note_exit(&layout, &note("exit-code")).unwrap());
        assert_eq!(read_exit_note(&layout).unwrap().result, "oom-kill");
        assert_eq!(
            at_start(&layout, &state, Some("1.0.0")).unwrap().oom,
            Some("systemd")
        );
        // Read: the next is written. A stop by itself gives way to a kill, never the reverse.
        assert!(note_exit(&layout, &note("success")).unwrap());
        assert!(note_exit(&layout, &note("oom-kill")).unwrap());
        assert!(!note_exit(&layout, &note("success")).unwrap());
        assert_eq!(read_exit_note(&layout).unwrap().result, "oom-kill");
        // Any other end gives way to a kill for memory, which would go unreported otherwise; a
        // kill stays over anything after it.
        std::fs::remove_file(layout.exit_note()).unwrap();
        assert!(note_exit(&layout, &note("watchdog")).unwrap());
        assert!(!note_exit(&layout, &note("signal")).unwrap());
        assert!(note_exit(&layout, &note("oom-kill")).unwrap());
        assert!(!note_exit(&layout, &note("watchdog")).unwrap());
        assert_eq!(read_exit_note(&layout).unwrap().result, "oom-kill");
    }

    #[test]
    fn oom_killed_holds_for_an_hour_and_until_delivered() {
        let o = |delivered| OomKill {
            at: Timestamp::now(),
            source: "systemd".into(),
            during: None,
            delivered,
        };
        let hour = OOM_HOLD;
        let min = Duration::from_secs(60);
        assert!(!oom_held(None, true, min, None));
        assert!(oom_held(Some(&o(false)), true, min, None));
        assert!(
            oom_held(Some(&o(false)), true, hour, None),
            "not delivered: held on"
        );
        assert!(
            oom_held(Some(&o(false)), false, min, None),
            "a later start holds it again"
        );
        assert!(oom_held(Some(&o(true)), true, min, None));
        assert!(!oom_held(Some(&o(true)), true, hour, None));
        assert!(
            !oom_held(Some(&o(true)), false, min, None),
            "delivered before this start"
        );
        // Delivered late (a later start, or after an hour without core): an hour from then.
        assert!(oom_held(Some(&o(true)), false, hour * 2, Some(min)));
        assert!(!oom_held(Some(&o(true)), false, hour * 2, Some(hour)));
    }
}
