//! An edge that runs out of memory (#56, decision record 0210).
//!
//! The planner budgets the memory it accounts for (`bundle_budget_mib`, `BATCH_RESERVE`); this
//! module handles an edge the kernel kills anyway (accounting drift, other processes, the unit's
//! `MemoryMax`), so that it neither loops on the attempt that killed it nor goes unreported.
//!
//! - **How the last run ended.** systemd runs `picket-edge note-exit` after every stop of the
//!   unit (`ExecStopPost`). It writes `exit.json` with systemd's `SERVICE_RESULT`, `EXIT_CODE` and
//!   `EXIT_STATUS` ([`ExitNote`]); the next start reads and removes it. `oom-kill` is a kill for
//!   memory, whether or not an attempt ran.
//! - **The attempt under way.** `state.json`'s `attempt` ([`AttemptMark`]) names the activation
//!   attempt under way, with the kernel's out-of-memory kill counts at its start. It is written
//!   before the attempt and cleared when the attempt ends or the edge stops cleanly, so one found
//!   at start ended with the process. Without a note (no systemd, cgroup v1), a kill count that
//!   grew in the same boot says the kill was for memory.
//! - **Killed attempts.** `state.json`'s `killed` ([`KilledAttempts`]) counts attempts on the same
//!   targets (config and heads, [`target_key`]) the edge didn't live through. The convergence
//!   loop waits before the next attempt on them and runs it step by step, and refuses them after
//!   [`KILLED_REFUSE_AFTER`] until core sends others (stage [`STAGE_KILLED`]). An attempt on them
//!   that completes, or one on other targets, ends the count. An attempt that fails without
//!   killing the edge leaves it: the next may kill it again.
//! - **Reporting.** A start that finds a kill for memory holds `oom_killed` for [`OOM_HOLD`] of
//!   its uptime, so core raises `edge_oom_killed`; `state.json`'s `oom_kill` ([`OomKill`]) keeps
//!   the last one for `status`.
//!
//! A start from disk isn't marked: what it runs is the stored config, the last revision that
//! completed, and there is nothing safer to fall back to than what it already falls back to.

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
    #[serde(with = "picket_api::time::micros_opt")]
    pub at: Option<Timestamp>,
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
        }
    }

    /// The edge stopped by itself: a clean stop, or an exit with a status (a critical task's
    /// failure). Nothing killed it.
    fn by_itself(&self) -> bool {
        matches!(self.result.as_str(), "success" | "exit-code")
    }
}

fn clip(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(MAX_FIELD)
        .collect()
}

/// Writes `exit.json` (`picket-edge note-exit`).
pub fn write_exit_note(layout: &DataLayout, note: &ExitNote) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(note).map_err(io::Error::other)?;
    bytes.push(b'\n');
    fsutil::atomic_write(&layout.exit_note(), &bytes, WriteOpts::mode(0o640))
}

/// Reads `exit.json`; `None` when there is none or it doesn't parse.
fn read_exit_note(layout: &DataLayout) -> Option<ExitNote> {
    let bytes = fsutil::read_nofollow_bounded(&layout.exit_note(), MAX_NOTE).ok()?;
    let mut n: ExitNote = serde_json::from_slice(&bytes).ok()?;
    n.result = clip(&n.result);
    n.code = clip(&n.code);
    n.status = clip(&n.status);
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
}

impl AttemptMark {
    /// A mark for an attempt starting now.
    pub fn now(target: &str, object: &str, config: &str) -> Self {
        let k = Kernel::read();
        Self {
            target: target.to_owned(),
            object: object.to_owned(),
            config: config.to_owned(),
            started: Timestamp::now(),
            boot_id: k.boot_id,
            oom_kills: k.oom_kills,
            cgroup_oom_kills: k.cgroup_oom_kills,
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
    /// The system booted again meanwhile.
    pub const REBOOT: &str = "reboot";
    /// No note and nothing else to tell.
    pub const UNKNOWN: &str = "unknown";
}

/// The kernel's facts a mark is compared with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
    let mut oom = note.filter(|n| n.result == "oom-kill").map(|_| "systemd");
    let attempt = mark.filter(|_| !note.is_some_and(ExitNote::by_itself)).map(|m| {
        let same_boot = m.boot_id.is_some() && m.boot_id == now.boot_id;
        let grew = |then: Option<u64>, now: Option<u64>| matches!((then, now), (Some(a), Some(b)) if b > a);
        if oom.is_none() && same_boot {
            if grew(m.cgroup_oom_kills, now.cgroup_oom_kills) {
                oom = Some("cgroup");
            } else if grew(m.oom_kills, now.oom_kills) {
                oom = Some("vmstat");
            }
        }
        let why = if oom.is_some() {
            cause::OOM_KILL
        } else {
            match note.map(|n| n.result.as_str()) {
                Some("watchdog") => cause::WATCHDOG,
                Some("signal" | "core-dump") => cause::SIGNAL,
                None if !same_boot && m.boot_id.is_some() && now.boot_id.is_some() => cause::REBOOT,
                _ => cause::UNKNOWN,
            }
        };
        (m.clone(), why)
    });
    Ended { oom, attempt }
}

/// Startup (before anything else runs): reads how the previous run ended, counts the attempt it
/// cut short against its targets, records a kill for memory, and clears the mark. The note is
/// removed only once `state.json` holds what it said.
pub fn at_start(layout: &DataLayout, state: &StateStore) -> anyhow::Result<Ended> {
    let note = read_exit_note(layout);
    let ended = classify(note.as_ref(), state.get().attempt.as_ref(), &Kernel::read());
    let at = Timestamp::now();
    let e = ended.clone();
    state.update(move |s| {
        s.attempt = None;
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
            });
        }
        if let Some(source) = e.oom {
            s.oom_kill = Some(OomKill {
                at,
                source: source.to_owned(),
                during: e.attempt.as_ref().map(|(m, _)| m.config.clone()),
            });
        }
    })?;
    if note.is_some()
        && let Err(e) = std::fs::remove_file(layout.exit_note())
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!("removing {}: {e}", layout.exit_note().display());
    }
    if let Some(source) = ended.oom {
        tracing::warn!("the previous run was killed for want of memory ({source})");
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

/// The targets of a config object: its config and the bundle and verdict-set heads it names. An
/// object's id changes with every flush request or release offer; its targets don't.
pub fn target_key(config_hash: &str, d: &crate::desired::Desired) -> String {
    let mut h = blake3::Hasher::new();
    h.update(config_hash.as_bytes());
    for (tag, map) in [(b'b', &d.bundles), (b'v', &d.verdict_sets)] {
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
/// killed attempts on other targets.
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

/// A clean stop: an attempt it cuts short wasn't killed, and none is marked after this.
pub fn stop(edge: &Edge) {
    edge.stopping.store(true, SeqCst);
    if let Err(e) = edge.state.update(|s| s.attempt = None) {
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
        assert_eq!(at_start(&layout, &state).unwrap(), Ended::default());
        assert_eq!(state.get().killed, None);

        let mut m = AttemptMark::now("t1", "o1", "c1");
        for n in 1..=2u32 {
            let m2 = m.clone();
            state.update(move |s| s.attempt = Some(m2)).unwrap();
            write_exit_note(&layout, &note("oom-kill")).unwrap();
            let e = at_start(&layout, &state).unwrap();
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
        at_start(&layout, &state).unwrap();
        let k = state.get().killed.clone().unwrap();
        assert_eq!(
            (k.target.as_str(), k.kills, k.cause.as_str()),
            ("t2", 1, cause::WATCHDOG)
        );
        // A kill while serving: recorded, nothing counted.
        write_exit_note(&layout, &note("oom-kill")).unwrap();
        let e = at_start(&layout, &state).unwrap();
        assert_eq!((e.oom, e.attempt), (Some("systemd"), None));
        assert_eq!(state.get().oom_kill.clone().unwrap().during, None);
        assert_eq!(state.get().killed.clone().unwrap().kills, 1);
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
        };
        write_exit_note(&layout, &long).unwrap();
        let n = read_exit_note(&layout).unwrap();
        assert_eq!(n.result.len(), MAX_FIELD);
        assert_eq!(n.code, "killed");
        std::fs::write(layout.exit_note(), b"not json").unwrap();
        assert_eq!(read_exit_note(&layout), None);
    }

    #[test]
    fn targets_name_the_config_and_heads_not_the_object() {
        let mut d = crate::desired::Desired::default();
        d.bundles.insert("b".into(), "h1".into());
        let a = target_key("cfg", &d);
        assert_eq!(a, target_key("cfg", &d.clone()));
        let mut d2 = d.clone();
        d2.bundles.insert("b".into(), "h2".into());
        assert_ne!(a, target_key("cfg", &d2));
        let mut d3 = d.clone();
        d3.verdict_sets.insert("b".into(), "h1".into());
        assert_ne!(a, target_key("cfg", &d3));
        assert_ne!(a, target_key("cfg2", &d));
    }
}
