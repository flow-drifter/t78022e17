//! Instance backup and restart-based recovery (decision record 0240; #81).
//!
//! **A backup** ([`backup`]) is a file the admin downloads (`GET instance/backup`) or the offline
//! `picket-core backup` writes: a `.tar.zst` archive ([`archive`]) of a consistent snapshot of
//! `core.db` and the files its rows name (blobs, feed segments, key-set files), with the marker,
//! core's identity, the LAN CA and `secrets.key`. Query logs, `metrics.db` and the generated
//! browser lists are left out, and the snapshot's rows that follow the logs are
//! cleared ([`backup::CLEARED`]).
//!
//! **A recovery** replaces the instance with a backup's while core is stopped, so nothing of the
//! old instance's in-process work can outlive it:
//!
//! 1. **Validate offline** (`picket-core recover --archive FILE`): unpacked under
//!    `recovery/candidates/<op>` within the archive's bounds, then every file against the manifest
//!    or the row that names it, `core.db`'s integrity and schema version, the modules its
//!    providers name, its configuration, and the key material (identity, LAN CA, every secret
//!    opening with `secrets.key`). A refused candidate changes nothing (`rejected`), and an
//!    accepted one is recorded (`accepted`) in `recovery/state.json`. Startup cleanup leaves
//!    `recovery/` alone.
//! 2. **Install** at the next start, holding the data directory's lock, before any database is
//!    opened ([`at_start`], [`install`]): the admin password and the edges' own state are carried
//!    into the candidate, the current state is parked in `recovery/previous/<op>`, the candidate
//!    is put in its place, and a new dataset id is recorded. Each step is recorded first, so an
//!    interrupted install finishes at the next start.
//! 3. **Confirm or roll back.** Both listeners bind and the writer answers before confirmation.
//!    If core fails or stops before confirmation, the next start rolls back to the parked
//!    state (`failed`) once, so a candidate that can't start never makes core restart in a loop.
//!    The parked state is kept for [`WINDOW`] after a completed recovery.
//!
//! An operation outlives the cores that run it and parts of it run with none, so its times are the
//! host's ([`crate::clock::host_now`]), never a core's clock. How long an ended one's files are kept
//! is counted, and they are removed, only while the clock is synchronised ([`retire`]).
//!
//! What stays with the instance being replaced, and why, is decision record 0240's.

pub mod api;
pub mod archive;
pub mod backup;
pub mod candidate;
pub mod install;
pub(crate) mod upgrade;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use picket_api::files::MissingFile as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::clock::host_now_ts;
use crate::error::ExitError;

/// The recovery's directory under the data directory: not cleaned at start.
pub const DIR: &str = "recovery";
const STATE_FILE: &str = "state.json";
/// How long the state a recovery replaced is kept after the recovery completed (policy choice: a
/// week, long enough to notice a wrong backup; it is removed sooner once the next recovery is
/// confirmed).
pub const WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
/// Finished operations kept in `state.json` for the UI.
pub const RECENT: usize = 5;

pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR)
}

fn sub(data_dir: &Path, name: &str, op: &str) -> PathBuf {
    dir(data_dir).join(name).join(op)
}

/// Where an operation's candidate is unpacked (`data/` under it).
pub fn candidate_dir(data_dir: &Path, op: &str) -> PathBuf {
    sub(data_dir, "candidates", op)
}

/// Where the state an operation replaced is parked.
pub fn previous_dir(data_dir: &Path, op: &str) -> PathBuf {
    sub(data_dir, "previous", op)
}

/// Where rollback moves a failed trial. Only archive restores keep it for [`WINDOW`].
pub fn failed_dir(data_dir: &Path, op: &str) -> PathBuf {
    sub(data_dir, "failed", op)
}

/// Scratch for backups being written ([`backup`]): emptied at start.
pub fn work_dir(data_dir: &Path) -> PathBuf {
    dir(data_dir).join("work")
}

/// Where a recovery operation stands (decision record 0240).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The archive was refused; nothing changed. Final.
    Rejected,
    /// The candidate passed every check; the next start of core installs it.
    Accepted,
    /// Being installed, at start (only seen in `state.json`: core serves nothing meanwhile).
    Installing,
    /// Installed; the first start with it hasn't confirmed yet.
    Starting,
    /// Core started with the recovered instance. Final.
    Completed,
    /// The recovered instance didn't start, and is being swapped back for the parked one.
    RollingBack,
    /// Rolled back: core runs the state it had before, with the error that stopped the recovery.
    /// Final.
    Failed,
}

impl Phase {
    pub fn is_final(self) -> bool {
        matches!(self, Phase::Rejected | Phase::Completed | Phase::Failed)
    }
}

/// What a recovered instance was made from: its backup's manifest, in short.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupInfo {
    pub created_at: String,
    pub core_version: String,
    pub instance_id: String,
    pub fingerprint: String,
    pub files: u64,
    pub bytes: u64,
}

impl BackupInfo {
    /// Summarizes a validated manifest with bounded, single-line safe display fields.
    pub fn from_manifest(m: &archive::Manifest) -> Self {
        Self {
            created_at: archive::diagnostic_id(&m.created_at),
            core_version: archive::diagnostic_id(&m.core_version),
            instance_id: archive::diagnostic_id(&m.instance_id),
            fingerprint: archive::diagnostic_id(&m.fingerprint),
            files: m.entries,
            bytes: m.bytes,
        }
    }
}

/// Maximum UTF-8 byte budget for a single recovery diagnostic message before adding `...`.
pub(crate) const MAX_DIAGNOSTIC_BYTES: usize = 512;

/// Formats a recovery diagnostic as a single bounded line: control characters and Unicode line
/// separators are escaped, and the message is truncated at a character boundary without splitting
/// an escape sequence.
pub(crate) fn bound_diagnostic(msg: &str) -> String {
    bound_diagnostic_with_limit(msg, MAX_DIAGNOSTIC_BYTES)
}

pub(crate) fn bound_diagnostic_with_limit(msg: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in msg.chars() {
        let start = out.len();
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            out.extend(ch.escape_debug());
        } else {
            out.push(ch);
        }
        if out.len() > max_bytes {
            out.truncate(start);
            out.push_str("...");
            break;
        }
    }
    out
}

/// Concise, single-line summary of a `serde_json::Error` that preserves location and schema
/// context without echoing raw untrusted values or secret material.
pub(super) fn json_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    match e.classify() {
        Category::Syntax => format!("invalid JSON syntax at line {}, column {}", e.line(), e.column()),
        Category::Eof => format!(
            "unexpected end of JSON at line {}, column {}",
            e.line(),
            e.column()
        ),
        Category::Io => "cannot read JSON".to_string(),
        Category::Data => {
            let raw = e.to_string();
            if raw.starts_with("missing field ")
                || raw.starts_with("duplicate field ")
                || raw.starts_with("invalid length ")
            {
                bound_diagnostic_with_limit(&raw, 160)
            } else {
                format!("invalid JSON value at line {}, column {}", e.line(), e.column())
            }
        }
    }
}

/// Summarizes an error chain for recovery refusals without echoing raw JSON payloads.
pub(super) fn summarize_error(e: &anyhow::Error) -> String {
    if let Some(je) = e.chain().find_map(|c| c.downcast_ref::<serde_json::Error>()) {
        return json_error(je);
    }
    bound_diagnostic_with_limit(&format!("{e:#}"), 256)
}

/// The step an install or a rollback is at ([`install`]): each is recorded before it starts, so
/// an interrupted one is finished at the next start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Moving the current state into `previous/<op>`.
    Park,
    /// Moving the candidate into the data directory.
    Place,
    /// Moving the failed instance into `failed/<op>`.
    Unplace,
    /// Moving the parked state back.
    Unpark,
}

/// One recovery operation (`recovery/state.json`; `GET instance/recovery`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Operation {
    pub id: String,
    pub phase: Phase,
    /// `cli` (offline recovery) or `upgrade` (a new core release).
    pub source: String,
    /// Set only for an automatic release change. The old marker stays in the snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_to: Option<String>,
    /// The archive's size.
    pub archive_bytes: u64,
    /// When the archive was received.
    pub received_at: String,
    /// When the phase last changed.
    pub updated_at: String,
    /// The backup, once its manifest was read.
    #[serde(default)]
    pub backup: Option<BackupInfo>,
    /// Why it was rejected or failed.
    #[serde(default)]
    pub error: Option<String>,
    /// Its first start stopped before it could give an error.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(skip)]
    pub interrupted: bool,
    #[serde(default)]
    pub accepted_at: Option<String>,
    #[serde(default)]
    pub installed_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    /// Until when the state it replaced is kept (`recovery/previous/<id>`), once completed.
    #[serde(default)]
    pub previous_kept_until: Option<String>,
    /// It ended, and the time its files are kept for hasn't begun: that waits until core's clock is
    /// synchronised.
    #[serde(default)]
    pub awaiting_clock: bool,
    /// The dataset id the recovered instance got.
    #[serde(default)]
    pub dataset: Option<String>,
    /// The install's or rollback's step, while one runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub step: Option<Step>,
}

impl Operation {
    pub fn new(id: String, source: &str, phase: Phase, archive_bytes: u64) -> Self {
        let now = host_now_ts();
        Self {
            id,
            phase,
            source: source.into(),
            upgrade_to: None,
            archive_bytes,
            received_at: now.clone(),
            updated_at: now.clone(),
            backup: None,
            error: None,
            interrupted: false,
            accepted_at: None,
            installed_at: None,
            finished_at: phase.is_final().then_some(now),
            previous_kept_until: None,
            awaiting_clock: false,
            dataset: None,
            step: None,
        }
    }

    fn set(&mut self, phase: Phase) {
        self.phase = phase;
        self.updated_at = host_now_ts();
        if phase.is_final() {
            self.finished_at = Some(self.updated_at.clone());
            self.awaiting_clock = true;
        }
    }
}

/// `recovery/state.json`: the operation under way, if any, and the last few that ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Each rollback requires its own explicit retry, even after its history expires.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_upgrades: BTreeSet<String>,
    /// Releases whose first start stopped once without an error of its own, such as in a power cut or
    /// because core was stopped while it upgraded a database. They get one more try.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interrupted_upgrades: BTreeSet<String>,
    #[serde(default)]
    pub current: Option<Operation>,
    #[serde(default)]
    pub recent: Vec<Operation>,
}

impl State {
    /// A backup can be accepted and installed by different binaries. Check the
    /// release performing each step, independently of the backup's marker.
    pub(crate) fn require_unblocked_release(&self) -> Result<(), ExitError> {
        let target = picket_api::release_version();
        if self.blocked_upgrades.contains(target) {
            return Err(ExitError::config(format!(
                "the previous start of {target} failed and its changes were rolled back. Use the previous release to finish any pending recovery, or fix the cause and run `picket-core retry-upgrade` with this release and data directory, {}",
                crate::instance::AS_CORES_USER
            )));
        }
        Ok(())
    }

    /// Moves a final current operation into `recent`. Keep the last [`RECENT`] operations, and
    /// older ones that failed or whose files may still be kept until [`retire`] drops them.
    pub fn settle(&mut self) {
        if let Some(op) = self.current.take_if(|o| o.phase.is_final()) {
            if let Some(target) = &op.upgrade_to {
                let failed = op.phase == Phase::Failed;
                if failed && op.interrupted && self.interrupted_upgrades.insert(target.clone()) {
                    tracing::warn!(release = %target, "the upgrade was interrupted; it gets one more try");
                } else {
                    self.interrupted_upgrades.remove(target);
                    if failed {
                        self.blocked_upgrades.insert(target.clone());
                    }
                }
            }
            self.recent.insert(0, op);
        }
        self.keep_recent(|o| o.awaiting_clock || o.previous_kept_until.is_some() || o.phase == Phase::Failed);
    }

    fn keep_recent(&mut self, beyond: impl Fn(&Operation) -> bool) {
        let mut n = 0;
        self.recent.retain(|o| {
            n += 1;
            n <= RECENT || beyond(o)
        });
    }

    /// The operation under way, or the last one.
    pub fn latest(&self) -> Option<&Operation> {
        self.current.as_ref().or(self.recent.first())
    }
}

/// Reads `recovery/state.json` (an empty state when there is none). An unreadable file stops
/// the start: it may hold an install that must finish first.
pub fn read_state(data_dir: &Path) -> Result<State> {
    let p = dir(data_dir).join(STATE_FILE);
    match fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).with_context(|| format!("{} is unreadable", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
    }
}

/// Writes `recovery/state.json` durably (temporary file, fsync, rename, directory fsync).
pub fn write_state(data_dir: &Path, st: &State) -> Result<()> {
    let d = dir(data_dir);
    ensure_private_dir(&d)?;
    crate::util::write_atomic(&d.join(STATE_FILE), &serde_json::to_vec_pretty(st)?, 0o600)
}

/// Creates `p` (and parents) 0700 when missing, each with the owner of the directory it is in. One
/// that exists keeps its owner and mode.
pub(crate) fn ensure_private_dir(p: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => anyhow::bail!("{} exists and is not a directory", p.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The missing ancestors first; each new directory's name is made durable in its
            // parent before anything (a journal step) depends on it.
            // An existing parent may be reached through a symlink (the data directory may be
            // one); only what is created here is checked for one.
            let parent = p.parent().filter(|q| !q.as_os_str().is_empty());
            if let Some(q) = parent {
                match fs::metadata(q) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => anyhow::bail!("{} exists and is not a directory", q.display()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => ensure_private_dir(q)?,
                    Err(e) => return Err(e).with_context(|| format!("stat {}", q.display())),
                }
            }
            match fs::DirBuilder::new().mode(0o700).create(p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return ensure_private_dir(p),
                Err(e) => return Err(e).with_context(|| format!("create {}", p.display())),
            }
            let made = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW)
                        .bits()
                        .cast_signed(),
                )
                .open(p)
                .with_context(|| format!("open {}", p.display()))?;
            made.set_permissions(fs::Permissions::from_mode(0o700))?;
            if let Some(q) = parent {
                crate::util::take_owner_of_dir(&made, q)?;
                crate::util::fsync_dir(q)?;
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

/// Removes a file or a directory tree; a missing one is fine.
pub fn remove_any(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p).with_context(|| format!("remove {}", p.display())),
        Ok(_) => fs::remove_file(p).with_context(|| format!("remove {}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
    }
}

pub(crate) fn exists(p: &Path) -> Result<bool> {
    let meta = fs::symlink_metadata(p)
        .missing_as_none()
        .with_context(|| format!("stat {}", p.display()))?;
    Ok(meta.is_some())
}

/// A new operation id: `r-` and 16 hex digits.
pub fn new_id() -> String {
    format!("r-{}", crate::util::random_hex(8))
}

// ---------------------------------------------------------------------------------------------
// At start

/// What [`at_start`] did, for the start's log and [`confirm_start`].
#[derive(Clone, Debug, Default)]
pub struct AtStart {
    /// An install waits for this start to confirm it.
    pub unconfirmed: Option<String>,
    /// That trial is of another release than the one that ran before, newer or older.
    pub other_release: bool,
    /// Why the last recovery, a restore, was given up before anything moved, while core hasn't run
    /// properly since: it may be what the administrator needs when this start fails too.
    pub given_up: Option<String>,
}

/// Runs before anything opens a database, holding the data directory's lock: finishes an
/// interrupted install or rollback, installs an accepted candidate, rolls back one whose first
/// start didn't confirm, and removes what no operation keeps (module docs). Only an operation makes a
/// failed write end the start: without one, core starts on a full disk too, where it can free space.
pub fn at_start(data_dir: &Path) -> Result<AtStart, ExitError> {
    let fail = |e: anyhow::Error| {
        ExitError::failed(format!(
            "the instance recovery under {} can't go on: {e:#}",
            dir(data_dir).display()
        ))
    };
    if !exists(&dir(data_dir)).map_err(fail)? {
        return Ok(AtStart::default());
    }
    let mut st = read_state(data_dir).map_err(fail)?;
    let before = st.clone();
    let without_operation = |r: Result<()>| match r {
        Err(e) if before.current.is_none() => {
            tracing::warn!(error = %format!("{e:#}"), "cannot tidy the finished instance recoveries; the next start tries again");
            Ok(())
        }
        r => r.map_err(fail),
    };
    // Check under the lock before even recovery cleanup can change a refused instance.
    let source = install::source_dir(data_dir, st.current.as_ref()).map_err(fail)?;
    crate::instance::require_marker(&source)?;
    without_operation(remove_any(&work_dir(data_dir)))?;
    let mut out = AtStart::default();
    if let Some(mut op) = st.current.take() {
        let mut persist = |op: &Operation| write_op(data_dir, op);
        match op.phase {
            Phase::Accepted | Phase::Installing => {
                st.require_unblocked_release()?;
                tracing::info!(operation = %op.id, "installing the accepted backup");
                // Acceptance may have used a different floor. Preserve a pending
                // restore for that binary, but unwind a switch already in progress.
                let candidate = candidate_dir(data_dir, &op.id).join(archive::DATA);
                if op.phase == Phase::Accepted {
                    install::same_schemas(data_dir, &candidate, &crate::db::schema::CORE)?;
                }
                let unsupported = crate::instance::require_instance(&candidate)
                    .map(|marker| crate::instance::unsupported_release(&marker.confirmed_release));
                let installed = match unsupported {
                    Ok(None) => install::install(data_dir, &mut op, &mut persist),
                    Ok(Some(why)) if op.phase == Phase::Accepted => {
                        return Err(ExitError::config(format!(
                            "the accepted backup's {why}. Finish the restore with a release that supports both instances"
                        )));
                    }
                    Ok(Some(why)) => Err(anyhow::anyhow!("the backup's {why}")),
                    // A failed read says nothing about the backup.
                    Err(e) if e.code != crate::error::EXIT_CONFIG => {
                        return Err(ExitError::failed(format!(
                            "cannot read the accepted backup: {e}. The next start tries again. To give the \
                             restore up instead, stop core, remove {} and start core",
                            candidate.display()
                        )));
                    }
                    Err(e) => Err(e.into()),
                };
                match installed {
                    Ok(()) => out.unconfirmed = Some(op.id.clone()),
                    Err(e) if op.step.is_none() && op.phase != Phase::Starting => {
                        // Nothing was moved yet: the current state stays as it was.
                        tracing::error!(operation = %op.id, error = %format!("{e:#}"), "the backup can't be installed");
                        op.error = Some(bound_diagnostic(&format!("the backup can't be installed: {e:#}")));
                        // The candidate goes once this is recorded ([`expire`]).
                        op.set(Phase::Failed);
                    }
                    Err(e) if matches!(op.step, Some(Step::Park | Step::Place)) => {
                        // The live state is (partly) parked and a step keeps failing: core goes
                        // back to the parked state now rather than retry it at every start.
                        tracing::error!(operation = %op.id, error = %format!("{e:#}"), "the backup can't be installed; going back to the state before it");
                        op.error = Some(bound_diagnostic(&format!(
                            "the backup can't be installed, so core went back to the state it had before: {e:#}"
                        )));
                        if op.step == Some(Step::Place) {
                            // What was placed goes to `failed/`, then the parked state returns.
                            op.set(Phase::Starting);
                            op.step = None;
                        } else {
                            // Recorded before anything moves back: a stop meanwhile resumes the
                            // rollback, never the install.
                            op.set(Phase::RollingBack);
                            op.step = Some(Step::Unpark);
                            persist(&op).map_err(fail)?;
                        }
                        install::roll_back(data_dir, &mut op, &mut persist).map_err(fail)?;
                    }
                    Err(e) => return Err(fail(e)),
                }
            }
            Phase::Starting | Phase::RollingBack => {
                if op.phase == Phase::Starting {
                    op.interrupted = op.error.is_none();
                    let why = op.error.clone().unwrap_or_else(|| {
                        "core stopped before the recovered instance had started".to_string()
                    });
                    tracing::error!(operation = %op.id, error = %why, "the recovered instance didn't start; rolling back");
                    op.error = Some(bound_diagnostic(&format!(
                        "the recovered instance didn't start, so core went back to the state it had before: {why}"
                    )));
                }
                install::roll_back(data_dir, &mut op, &mut persist).map_err(fail)?;
            }
            Phase::Rejected | Phase::Completed | Phase::Failed => {}
        }
        st.current = Some(op);
    }
    st.settle();
    if st != before {
        without_operation(write_state(data_dir, &st))?;
    }
    expire(data_dir, &st, None);
    out.given_up = st
        .latest()
        .filter(|o| o.phase == Phase::Failed && o.upgrade_to.is_none() && o.installed_at.is_none())
        // Retention, which a running core does, has dated it ([`retire`]).
        .filter(|o| o.awaiting_clock)
        .and_then(|o| o.error.clone());
    // Let rollback finish and persist its block before deciding whether to start.
    st.require_unblocked_release()?;
    Ok(out)
}

fn keep_beyond_recent(o: &Operation, now: jiff::Timestamp) -> bool {
    let until = |t: Option<&str>| t.and_then(crate::util::parse_ts);
    until(o.previous_kept_until.as_deref()).is_some_and(|u| u > now)
        || (o.phase == Phase::Failed
            && until(o.finished_at.as_deref()).is_some_and(|at| plus_window(at) > now))
}

/// Starts the time that the files of ended operations are kept for, and removes what has outlived
/// it. `now` comes from a synchronised clock: a wrong one would remove them too early. An operation
/// under way leaves everything as it is. A time started while the clock was ahead, later than `wrong_after`
/// ([`crate::clock::Clock::wrong_after`]) can give, starts anew.
pub fn retire(data_dir: &Path, now: jiff::Timestamp, wrong_after: jiff::Timestamp) -> Result<()> {
    if !exists(&dir(data_dir).join(STATE_FILE))? {
        return Ok(());
    }
    let mut st = read_state(data_dir)?;
    if st.current.is_some() {
        return Ok(());
    }
    let before = st.clone();
    let after = |t: Option<&str>, end| t.and_then(crate::util::parse_ts).is_some_and(|t| t > end);
    for op in &mut st.recent {
        op.awaiting_clock |= after(op.previous_kept_until.as_deref(), plus_window(wrong_after))
            || (op.phase == Phase::Failed && after(op.finished_at.as_deref(), wrong_after));
    }
    for op in st.recent.iter_mut().filter(|o| o.awaiting_clock) {
        op.awaiting_clock = false;
        if op.phase == Phase::Completed {
            let until = if op.upgrade_to.is_some() {
                now.checked_add(jiff::SignedDuration::from_hours(72))
                    .unwrap_or_else(|_| plus_window(now))
            } else {
                plus_window(now)
            };
            op.previous_kept_until = Some(crate::util::ts(&until));
        } else {
            op.finished_at = Some(crate::util::ts(&now));
        }
    }
    st.keep_recent(|o| keep_beyond_recent(o, now));
    let written = if st == before {
        Ok(())
    } else {
        write_state(data_dir, &st)
    };
    // Also when a full disk refused the write: this frees space.
    expire(data_dir, &st, Some(now));
    written
}

/// The retention hook that runs [`retire`]: retention waits for a synchronised clock.
pub(crate) struct Retire {
    data_dir: PathBuf,
    /// Held until the files are gone, also when core stops meanwhile: a recovery accepted then
    /// would lose its candidate.
    lock: Arc<crate::instance::DataDirLock>,
}

impl Retire {
    pub(crate) fn of(state: &crate::state::AppState) -> Self {
        Self {
            data_dir: state.data_dir.clone(),
            lock: Arc::clone(&state.dir_lock),
        }
    }

    /// Runs [`retire`] (blocking).
    pub(crate) fn run(&self, now: jiff::Timestamp, wrong_after: jiff::Timestamp) -> Result<()> {
        retire(&self.data_dir, now, wrong_after)
    }
}

impl crate::retention::RetentionHook for Retire {
    fn name(&self) -> &str {
        "recovery"
    }

    fn step<'a>(
        &'a self,
        cx: &'a crate::retention::RetentionCx,
    ) -> crate::scheduler::BoxFuture<'a, Result<crate::scheduler::Step>> {
        // Read here, where retention has just checked the clock.
        let (now, wrong_after) = (cx.clock.now(), cx.clock.wrong_after());
        let held = Self {
            data_dir: self.data_dir.clone(),
            lock: Arc::clone(&self.lock),
        };
        Box::pin(async move {
            tokio::task::spawn_blocking(move || held.run(now, wrong_after)).await??;
            Ok(crate::scheduler::Step::Done)
        })
    }
}

fn plus_window(t: jiff::Timestamp) -> jiff::Timestamp {
    jiff::SignedDuration::try_from(WINDOW)
        .ok()
        .and_then(|w| t.checked_add(w).ok())
        .unwrap_or(t)
}

/// Replaces the current operation in `state.json` with `op` (the same id), settling it when final.
pub fn write_op(data_dir: &Path, op: &Operation) -> Result<()> {
    let mut st = read_state(data_dir)?;
    match st.current.as_mut() {
        Some(c) if c.id == op.id => *c = op.clone(),
        _ => anyhow::bail!("operation {} is no longer the current one", op.id),
    }
    write_state(data_dir, &st)
}

/// Best-effort cleanup after the restored files and journal are durable.
/// A failed upgrade only needs its diagnostic and retry block from here on. Without `now`, the
/// clock may be wrong, and what an operation keeps for a time stays.
fn expire(data_dir: &Path, st: &State, now: Option<jiff::Timestamp>) {
    let after_now = |t: jiff::Timestamp| now.is_none_or(|now| t > now);
    let current = st.current.as_ref().map(|o| o.id.as_str());
    let keep_previous = |id: &str| {
        st.recent.iter().any(|o| {
            o.id == id
                && (o.awaiting_clock
                    || o.previous_kept_until
                        .as_deref()
                        .and_then(crate::util::parse_ts)
                        .is_some_and(after_now))
        })
    };
    let keep_failed = |id: &str| {
        st.recent.iter().any(|o| {
            o.id == id
                && o.upgrade_to.is_none()
                && o.finished_at
                    .as_deref()
                    .and_then(crate::util::parse_ts)
                    .is_some_and(|at| after_now(plus_window(at)))
        })
    };
    for (name, keep) in [
        ("previous", &keep_previous as &dyn Fn(&str) -> bool),
        ("failed", &keep_failed),
        ("candidates", &|_: &str| false),
    ] {
        let Ok(rd) = fs::read_dir(dir(data_dir).join(name)) else {
            continue;
        };
        for e in rd.flatten() {
            let id = e.file_name().to_string_lossy().into_owned();
            if Some(id.as_str()) == current || keep(&id) {
                continue;
            }
            if let Err(err) = remove_any(&e.path()) {
                tracing::warn!(path = %e.path().display(), error = %format!("{err:#}"), "cannot remove an expired recovery directory");
            } else {
                tracing::info!(path = %e.path().display(), "removed an expired recovery directory");
            }
        }
    }
}

/// Confirms the install after its listeners and database writer are ready.
pub fn confirm_start(data_dir: &Path, at: &AtStart) -> Result<()> {
    let Some(id) = at.unconfirmed.as_deref() else {
        return Ok(());
    };
    let mut st = read_state(data_dir)?;
    let Some(op) = st
        .current
        .as_mut()
        .filter(|o| o.id == id && o.phase == Phase::Starting)
    else {
        anyhow::bail!("cannot confirm missing start operation {id}");
    };
    upgrade::confirm(data_dir)?;
    op.set(Phase::Completed);
    tracing::info!(operation = %id, "the recovered instance started");
    // One parked state at a time (decision record 0240, Disk): an earlier recovery's goes once
    // this one is confirmed, first from the history, then from the disk (or by `expire`).
    for o in &mut st.recent {
        o.previous_kept_until = None;
        o.awaiting_clock &= o.phase == Phase::Failed;
    }
    st.settle();
    write_state(data_dir, &st)?;
    if let Ok(rd) = fs::read_dir(dir(data_dir).join("previous")) {
        for e in rd.flatten().filter(|e| e.file_name() != id) {
            if let Err(err) = remove_any(&e.path()) {
                tracing::warn!(path = %e.path().display(), error = %format!("{err:#}"), "cannot remove an earlier parked instance; the next start does");
            }
        }
    }
    Ok(())
}

/// After a start failed: records why on the install it ran with, so the next start rolls back
/// naming it. The start's exit code becomes 1 (never 78), so the supervisor starts core again
/// to roll back. The reason an earlier restore was given up comes last ([`AtStart::given_up`]).
pub fn start_failed(data_dir: &Path, at: &AtStart, e: ExitError) -> ExitError {
    let mut e = trial_failed(data_dir, at, e);
    if let Some(why) = &at.given_up {
        e.message = format!("{}\nThe last restore was given up: {why}", e.message);
    }
    e
}

fn trial_failed(data_dir: &Path, at: &AtStart, e: ExitError) -> ExitError {
    let Some(id) = at.unconfirmed.as_deref() else {
        return e;
    };
    let note = || -> Result<()> {
        let mut st = read_state(data_dir)?;
        if let Some(op) = st.current.as_mut().filter(|o| o.id == id) {
            op.error = Some(bound_diagnostic(&e.message));
            op.updated_at = host_now_ts();
        }
        write_state(data_dir, &st)
    };
    if let Err(err) = note() {
        tracing::error!(error = %format!("{err:#}"), "cannot record why the recovered instance didn't start");
    }
    ExitError::failed(format!(
        "{}; the recovered instance didn't start, so the next start goes back to the state before it",
        e.message
    ))
}

// ---------------------------------------------------------------------------------------------
// The running core's side

/// The recovery's runtime state in a running core.
pub struct Runtime {
    /// One backup download at a time (decision record 0240: bounded disk for its snapshot).
    backup: Arc<AtomicBool>,
    /// The dataset this core serves (`dataset` table): the UI tells a replaced one by it.
    pub dataset: String,
    /// What tests set in place of [`DEFAULT_MARGINS`].
    #[cfg(feature = "testkit")]
    margins: std::sync::Mutex<Option<(u64, u64)>>,
    /// What tests set in place of [`STREAM_IDLE`].
    #[cfg(feature = "testkit")]
    stream_idle: std::sync::Mutex<Option<Duration>>,
    /// What `at_start` found (an install awaiting confirmation).
    pub(crate) at_start: AtStart,
    /// The install this start runs is confirmed (or there was none): until then a change from
    /// the UI or an edge's request is refused, and nothing is taken from an SQS queue, since a
    /// rollback would undo it.
    confirmed: tokio::sync::watch::Sender<bool>,
}

/// The most free space a backup or candidate unpack leaves on the data disk besides what it
/// writes: a policy choice, a quarter of the 2 GB at which `core_disk_low` fires.
pub const DISK_MARGIN: u64 = 512 * 1024 * 1024;
/// The least it leaves.
pub const DISK_MARGIN_FLOOR: u64 = 64 * 1024 * 1024;
/// Default `(floor, cap)` headroom margins for recovery snapshot and unpack operations.
pub const DEFAULT_MARGINS: (u64, u64) = (DISK_MARGIN_FLOOR, DISK_MARGIN);
/// How long a backup or diagnostics download may take no chunk before it is ended.
pub const STREAM_IDLE: Duration = Duration::from_secs(60);

/// The free space a job writing `bytes` leaves besides them: its own size within (floor, cap).
pub fn margin_for(bytes: u64, (floor, cap): (u64, u64)) -> u64 {
    bytes.clamp(floor, cap.max(floor))
}

/// Data-volume free-space requirement for taking a backup snapshot under `recovery/work/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotRoom {
    /// Combined bytes of `core.db` and `core.db-wal` copied on the data volume.
    pub db_bytes: u64,
    /// Free-space margin that must stay available on the data volume besides the snapshot copy.
    pub margin: u64,
}

impl SnapshotRoom {
    /// Total free bytes required on the data volume (`db_bytes + margin`, saturating).
    #[cfg(test)]
    pub fn required_bytes(self) -> u64 {
        self.db_bytes.saturating_add(self.margin)
    }

    /// Actionable message naming the data-volume snapshot need and required free margin.
    pub fn shortage_message(self) -> String {
        format!(
            "the data volume has too little free space for the backup's snapshot (needs {} MiB for core.db and WAL plus at least {} MiB free margin)",
            self.db_bytes.div_ceil(1 << 20),
            self.margin.div_ceil(1 << 20),
        )
    }
}

/// Measures the snapshot headroom needed on `data_dir` for `core.db` and `core.db-wal`.
pub fn snapshot_room(data_dir: &Path, margins: (u64, u64)) -> SnapshotRoom {
    let mut db_bytes = 0u64;
    for f in ["core.db", "core.db-wal"] {
        db_bytes = db_bytes.saturating_add(fs::metadata(data_dir.join(f)).map_or(0, |m| m.len()));
    }
    SnapshotRoom {
        db_bytes,
        margin: margin_for(db_bytes, margins),
    }
}

/// Checks that the data volume holding `data_dir` has room for a backup snapshot (`core.db` and
/// `core.db-wal`) plus its margin (`margins`), returning [`SnapshotRoom`] on shortage.
pub fn check_snapshot_room(data_dir: &Path, margins: (u64, u64)) -> std::result::Result<(), SnapshotRoom> {
    let room = snapshot_room(data_dir, margins);
    if has_room(data_dir, room.db_bytes, room.margin) {
        Ok(())
    } else {
        Err(room)
    }
}

/// A job slot ([`Runtime::begin_backup`]); dropping it frees the slot.
#[derive(Debug)]
#[must_use = "the job runs while the slot is held"]
pub struct Slot(Arc<AtomicBool>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn take(flag: &Arc<AtomicBool>) -> Option<Slot> {
    flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| Slot(flag.clone()))
}

impl Runtime {
    pub fn new(dataset: String, at_start: AtStart) -> Self {
        Self {
            backup: Arc::default(),
            dataset,
            #[cfg(feature = "testkit")]
            margins: std::sync::Mutex::default(),
            #[cfg(feature = "testkit")]
            stream_idle: std::sync::Mutex::default(),
            confirmed: tokio::sync::watch::Sender::new(at_start.unconfirmed.is_none()),
            at_start,
        }
    }

    /// Whether the UI's changes are taken: not while the install this start runs is unconfirmed.
    pub fn confirmed(&self) -> bool {
        *self.confirmed.borrow()
    }

    /// Returns once the install this start runs is confirmed (at once when there was none).
    pub async fn wait_confirmed(&self) {
        let mut rx = self.confirmed.subscribe();
        // The sender lives as long as `self`, so the wait ends only once it is confirmed.
        #[expect(clippy::let_underscore_must_use, reason = "the sender outlives this borrow")]
        let _ = rx.wait_for(|c| *c).await;
    }

    /// The install is confirmed ([`confirm_start`]).
    pub(crate) fn set_confirmed(&self) {
        self.confirmed.send_replace(true);
    }

    /// Tests: a start whose install isn't confirmed yet (`false`), or confirmed.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_confirmed_for_tests(&self, confirmed: bool) {
        self.confirmed.send_replace(confirmed);
    }

    pub fn begin_backup(&self) -> Option<Slot> {
        take(&self.backup)
    }

    /// (floor, cap) of the free space a backup leaves besides what it writes.
    pub fn margins(&self) -> (u64, u64) {
        #[cfg(feature = "testkit")]
        if let Some(margins) = *self
            .margins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return margins;
        }
        DEFAULT_MARGINS
    }

    /// Tests: a disk without room, or with little.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_margins(&self, floor: u64, cap: u64) {
        *self
            .margins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((floor, cap));
    }

    /// How long a download may take no chunk before it is ended ([`STREAM_IDLE`]).
    pub fn stream_idle(&self) -> Duration {
        #[cfg(feature = "testkit")]
        if let Some(idle) = *self
            .stream_idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return idle;
        }
        STREAM_IDLE
    }

    /// Tests: sets [`Self::stream_idle`] for the downloads that start from now on.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_stream_idle(&self, d: Duration) {
        *self
            .stream_idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(d);
    }
}

/// Free space on the data disk: at least `need` plus `margin`.
pub fn has_room(data_dir: &Path, need: u64, margin: u64) -> bool {
    crate::run::disk_space(data_dir).is_ok_and(|(free, _)| free >= need.saturating_add(margin))
}

// ---------------------------------------------------------------------------------------------
// The dataset id

/// The dataset `core.db` holds (`dataset` table): made at `init`, replaced by each recovery.
pub fn dataset(c: &rusqlite::Connection, now: &str) -> Result<String> {
    use rusqlite::OptionalExtension;
    if let Some(id) = c
        .query_row("SELECT id FROM dataset LIMIT 1", [], |r| r.get::<_, String>(0))
        .optional()?
    {
        return Ok(id);
    }
    let id = new_dataset_id();
    c.execute(
        "INSERT INTO dataset(id, since, source) VALUES (?1, ?2, 'init')",
        rusqlite::params![id, now],
    )?;
    Ok(id)
}

/// A new dataset id: `d-` and 16 hex digits.
pub fn new_dataset_id() -> String {
    format!("d-{}", crate::util::random_hex(8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::host_now;

    /// A data directory with a `core.db` of this schema holding `tag` in `ui_account`, and a
    /// file in each other item, all saying `tag`.
    fn instance(dir: &Path, tag: &str) {
        fs::create_dir_all(dir).unwrap();
        let opts = crate::db::DbOptions::core(dir);
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        c.execute(
            "INSERT INTO ui_account(name, password_argon2id, changed_at) VALUES ('admin', ?1, 'now')",
            [tag],
        )
        .unwrap();
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)", []).ok();
        drop(c);
        for d in ["blobs", "feeds", "bundles", "identity", "lanca", "logs"] {
            fs::create_dir_all(dir.join(d)).unwrap();
            fs::write(dir.join(d).join("x"), tag).unwrap();
        }
        fs::write(dir.join("secrets.key"), tag).unwrap();
        fs::write(
            dir.join(crate::instance::MARKER),
            serde_json::to_vec(&crate::instance::Marker {
                format: 1,
                instance_id: format!("i-{tag}"),
                created_at: "now".into(),
                created_by: String::new(),
                confirmed_release: picket_api::release_version().into(),
            })
            .unwrap(),
        )
        .unwrap();
    }

    fn tag_of(dir: &Path) -> String {
        let c = rusqlite::Connection::open(dir.join("core.db")).unwrap();
        c.query_row("SELECT password_argon2id FROM ui_account", [], |r| r.get(0))
            .unwrap()
    }

    fn file(dir: &Path, rel: &str) -> String {
        fs::read_to_string(dir.join(rel)).unwrap()
    }

    /// Only a missing file means that nothing waits: one that can't be read may hold an install that
    /// must finish first.
    #[test]
    fn what_cant_be_read_is_not_missing() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_state(d.path()).unwrap(), State::default());
        remove_any(&d.path().join("gone")).unwrap();
        // A file where a folder belongs: nothing below it can be read, and nothing says it is missing.
        let file = d.path().join("file");
        fs::write(&file, "x").unwrap();
        let below = file.join("below");
        read_state(&file).unwrap_err();
        remove_any(&below).unwrap_err();
        for p in [&file, &below, &below.join("further")] {
            ensure_private_dir(p).unwrap_err();
        }
        fs::create_dir_all(dir(d.path()).join(STATE_FILE)).unwrap();
        read_state(d.path()).unwrap_err();
        assert_eq!(fs::read(&file).unwrap(), b"x");
    }

    /// An accepted candidate ("new") beside the current instance ("old").
    fn accepted(dir: &Path) -> String {
        instance(dir, "old");
        let id = new_id();
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        instance(&cand, "new");
        // A candidate never holds the logs.
        remove_any(&cand.join("logs")).unwrap();
        let op = Operation::new(id.clone(), "cli", Phase::Accepted, 1);
        write_state(
            dir,
            &State {
                current: Some(op),
                ..State::default()
            },
        )
        .unwrap();
        id
    }

    #[test]
    fn a_below_floor_backup_stays_accepted_without_touching_either_instance() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        below_floor(&cand);
        let before = read_state(dir).unwrap();
        for _ in 0..2 {
            let error = upgrade::prepare(dir).unwrap_err();
            assert_eq!(error.code, crate::error::EXIT_CONFIG);
            assert!(error.message.contains("upgrade floor"), "{error}");
            assert_eq!(read_state(dir).unwrap(), before);
            assert_eq!(file(dir, "feeds/x"), "old");
            assert_eq!(tag_of(&cand), "new", "carry must not run");
            assert!(!previous_dir(dir, &id).exists());
        }
    }

    fn below_floor(dir: &Path) {
        let mut marker = crate::instance::require_marker(dir).unwrap();
        marker.confirmed_release = "0.0.0".into();
        fs::write(
            dir.join(crate::instance::MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
    }

    /// An instance last run by another release, which the next start upgrades.
    fn before_upgrade(dir: &Path) {
        instance(dir, "old");
        let mut marker = crate::instance::require_marker(dir).unwrap();
        marker.confirmed_release = "999.0.0".into();
        fs::write(
            dir.join(crate::instance::MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
    }

    /// An upgrade that can't be prepared changes nothing. A read that failed lets the service start
    /// again; what the files are doesn't.
    #[test]
    fn an_upgrade_that_cannot_be_prepared_is_tried_again_after_a_failed_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        before_upgrade(dir);
        let marker = crate::instance::require_marker(dir).unwrap();
        let refused = |code: u8| {
            let e = upgrade::prepare(dir).unwrap_err();
            assert_eq!(e.code, code, "{e}");
            assert!(e.message.contains("cannot prepare the upgrade"), "{e}");
            assert_eq!(read_state(dir).unwrap(), State::default());
            assert_eq!(crate::instance::require_marker(dir).unwrap(), marker);
            assert_eq!(tag_of(dir), "old");
        };
        let mode = |m| fs::set_permissions(dir.join("feeds/x"), fs::Permissions::from_mode(m)).unwrap();
        // Root reads it all the same.
        if !rustix::process::geteuid().is_root() {
            mode(0o000);
            refused(1);
            mode(0o600);
        }
        let link = dir.join("feeds/link");
        std::os::unix::fs::symlink("x", &link).unwrap();
        refused(crate::error::EXIT_CONFIG);
        fs::remove_file(link).unwrap();
        assert!(upgrade::prepare(dir).unwrap().unconfirmed.is_some());
        assert_eq!(file(dir, "feeds/x"), "old");
    }

    /// Without room for the whole copy nothing is copied: the service starts core again every few
    /// seconds, and each start would write most of it.
    #[test]
    fn an_upgrade_without_room_copies_nothing() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        before_upgrade(dir);
        // As large as the disk, and without a block of its own.
        let (_, size) = crate::run::disk_space(dir).unwrap();
        let large = fs::File::create(dir.join("logs/large")).unwrap();
        large.set_len(size).unwrap();
        let e = match upgrade::prepare(dir) {
            // This file system clones files, which needs no room.
            Ok(_) => return,
            Err(e) => e,
        };
        assert_eq!(e.code, 1, "{e}");
        assert!(e.message.contains("insufficient disk space"), "{e}");
        let copy = fs::read_dir(super::dir(dir).join("previous"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
            .join("core.db");
        assert_eq!(fs::metadata(copy).unwrap().len(), 0);
    }

    /// Makes [`write_state`] fail, as on a full disk: its temporary file's name is taken.
    fn refuse_writes(dir: &Path) {
        fs::create_dir_all(super::dir(dir).join(".state.json.tmp/taken")).unwrap();
    }

    #[test]
    fn a_start_without_an_operation_needs_no_write() {
        let finished = |phase| Operation::new(new_id(), "cli", phase, 1);
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        instance(dir, "old");
        for recent in [1, RECENT + 2] {
            let st = State {
                recent: (0..recent).map(|_| finished(Phase::Rejected)).collect(),
                ..State::default()
            };
            write_state(dir, &st).unwrap();
            let file = super::dir(dir).join(STATE_FILE);
            let inode = |p: &Path| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).unwrap());
            let before = inode(&file);
            upgrade::prepare(dir).unwrap();
            assert_eq!(inode(&file) == before, recent == 1, "written only when changed");
            write_state(dir, &st).unwrap();
            refuse_writes(dir);
            upgrade::prepare(dir).unwrap();
            assert_eq!(read_state(dir).unwrap(), st);
            remove_any(&super::dir(dir).join(".state.json.tmp")).unwrap();
        }
    }

    /// What ran is recorded before core goes on, whether it still has steps to take or only its end
    /// is missing from the history.
    #[test]
    fn a_start_with_an_operation_fails_while_it_cannot_be_recorded() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        refuse_writes(dir);
        for _ in 0..2 {
            assert_eq!(at_start(dir).unwrap_err().code, 1);
            assert_eq!(file(dir, "feeds/x"), "old");
            assert_eq!(tag_of(dir), "old");
            assert!(
                candidate_dir(dir, &id)
                    .join(archive::DATA)
                    .join("feeds/x")
                    .exists()
            );
        }
        remove_any(&super::dir(dir).join(".state.json.tmp")).unwrap();
        let mut st = read_state(dir).unwrap();
        assert_eq!(st.current.as_ref().unwrap().phase, Phase::Accepted);
        st.current.as_mut().unwrap().set(Phase::Failed);
        write_state(dir, &st).unwrap();
        refuse_writes(dir);
        assert_eq!(at_start(dir).unwrap_err().code, 1);
    }

    /// A read of the backup's marker that failed changes nothing, before the switch and during it, and the
    /// next start goes on.
    #[test]
    fn a_failed_read_of_the_candidate_marker_leaves_the_restore() {
        for switching in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let dir = d.path();
            let id = accepted(dir);
            if switching {
                let mut op = read_state(dir).unwrap().current.unwrap();
                install::install(dir, &mut op, &mut |o| {
                    write_op(dir, o)?;
                    anyhow::ensure!(o.step != Some(Step::Place), "stopped");
                    Ok(())
                })
                .unwrap_err();
            }
            let before = read_state(dir).unwrap();
            let marker = candidate_dir(dir, &id)
                .join(archive::DATA)
                .join(crate::instance::MARKER);
            let bytes = fs::read(&marker).unwrap();
            // A folder can't be read as a file.
            fs::remove_file(&marker).unwrap();
            fs::create_dir(&marker).unwrap();
            for _ in 0..2 {
                let e = upgrade::prepare(dir).unwrap_err();
                assert_eq!(e.code, 1, "{e}");
                assert!(e.message.contains("cannot read the accepted backup"), "{e}");
                assert_eq!(read_state(dir).unwrap(), before);
            }
            fs::remove_dir(&marker).unwrap();
            fs::write(&marker, bytes).unwrap();
            let at = upgrade::prepare(dir).unwrap();
            assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()));
            assert_eq!(file(dir, "feeds/x"), "new");
        }
    }

    #[test]
    fn a_missing_candidate_marker_fails_the_restore_without_blocking_startup() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        fs::remove_file(cand.join(crate::instance::MARKER)).unwrap();
        assert!(upgrade::prepare(dir).unwrap().unconfirmed.is_none());
        assert_eq!(file(dir, "feeds/x"), "old");
        assert_eq!(read_state(dir).unwrap().recent[0].phase, Phase::Failed);
    }

    #[test]
    fn a_below_floor_instance_keeps_recovery_scratch_untouched() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        instance(dir, "old");
        below_floor(dir);
        fs::create_dir_all(work_dir(dir)).unwrap();
        let error = upgrade::prepare(dir).unwrap_err();
        assert_eq!(error.code, crate::error::EXIT_CONFIG);
        assert!(work_dir(dir).exists());
        assert!(!super::dir(dir).join(STATE_FILE).exists());
    }

    #[test]
    fn a_below_floor_trial_can_finish_rolling_back_to_a_supported_instance() {
        for stop in [None, Some(Step::Unplace), Some(Step::Unpark)] {
            let d = tempfile::tempdir().unwrap();
            let dir = d.path();
            accepted(dir);
            at_start(dir).unwrap();
            below_floor(dir);
            if stop.is_some() {
                let mut op = read_state(dir).unwrap().current.unwrap();
                install::roll_back(dir, &mut op, &mut |o| {
                    write_op(dir, o)?;
                    anyhow::ensure!(o.step != stop, "stopped");
                    Ok(())
                })
                .unwrap_err();
            }
            assert!(upgrade::prepare(dir).unwrap().unconfirmed.is_none());
            assert_eq!(file(dir, "feeds/x"), "old");
            assert_eq!(crate::instance::require_marker(dir).unwrap().instance_id, "i-old");
            assert_eq!(read_state(dir).unwrap().recent[0].phase, Phase::Failed);
        }
    }

    #[test]
    fn an_interrupted_install_rolls_back_if_the_candidate_is_now_below_floor() {
        for stop_after in [Step::Park, Step::Place] {
            let d = tempfile::tempdir().unwrap();
            let dir = d.path();
            let id = accepted(dir);
            let mut op = read_state(dir).unwrap().current.unwrap();
            // Stop at the end of the step, before recording the following one.
            install::install(dir, &mut op, &mut |o| {
                if (stop_after == Step::Park && o.step == Some(Step::Place)) || o.phase == Phase::Starting {
                    anyhow::bail!("stopped");
                }
                write_op(dir, o)
            })
            .unwrap_err();
            assert_eq!(read_state(dir).unwrap().current.unwrap().step, Some(stop_after));
            below_floor(&candidate_dir(dir, &id).join(archive::DATA));
            if stop_after == Step::Place {
                below_floor(dir);
            }
            assert!(upgrade::prepare(dir).unwrap().unconfirmed.is_none());
            assert_eq!(file(dir, "feeds/x"), "old");
            assert_eq!(read_state(dir).unwrap().recent[0].phase, Phase::Failed);
        }
    }

    #[test]
    fn a_partial_placement_never_labels_failed_files_with_the_original_marker() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        let mut op = read_state(dir).unwrap().current.unwrap();
        install::install(dir, &mut op, &mut |o| {
            write_op(dir, o)?;
            anyhow::ensure!(o.step != Some(Step::Place), "stopped");
            Ok(())
        })
        .unwrap_err();
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        // The first file moved, but the live marker still names the original.
        fs::rename(cand.join("core.db"), dir.join("core.db")).unwrap();
        below_floor(&cand);
        upgrade::prepare(dir).unwrap();
        let failed = failed_dir(dir, &id);
        assert!(failed.join("core.db").is_file());
        assert!(!failed.join(crate::instance::MARKER).exists());
        assert_eq!(crate::instance::require_marker(dir).unwrap().instance_id, "i-old");
        assert_eq!(file(dir, "feeds/x"), "old");
    }

    #[test]
    fn a_below_floor_rollback_source_is_refused_before_cleanup() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        at_start(dir).unwrap();
        let prev = previous_dir(dir, &id);
        below_floor(&prev);
        let before = read_state(dir).unwrap();
        fs::create_dir_all(work_dir(dir)).unwrap();
        let error = upgrade::prepare(dir).unwrap_err();
        assert_eq!(error.code, crate::error::EXIT_CONFIG);
        assert_eq!(read_state(dir).unwrap(), before);
        assert!(work_dir(dir).exists());
        assert_eq!(file(dir, "feeds/x"), "new");
        assert_eq!(file(&prev, "feeds/x"), "old");
    }

    #[test]
    fn a_blocked_release_leaves_an_accepted_backup_for_another_binary() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let mut state = read_state(d.path()).unwrap();
        state
            .blocked_upgrades
            .insert(picket_api::release_version().into());
        write_state(d.path(), &state).unwrap();

        let err = upgrade::prepare(d.path()).unwrap_err();
        assert_eq!(err.code, crate::error::EXIT_CONFIG);
        assert_eq!(read_state(d.path()).unwrap(), state);
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(
            file(&candidate_dir(d.path(), &id).join(archive::DATA), "feeds/x"),
            "new"
        );
        assert!(!previous_dir(d.path(), &id).try_exists().unwrap());
    }

    #[test]
    fn an_accepted_candidate_is_installed_and_confirmed() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let mut state = read_state(d.path()).unwrap();
        state.blocked_upgrades.insert("0.0.1".into());
        write_state(d.path(), &state).unwrap();
        let at = at_start(d.path()).unwrap();
        assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()));
        // What stays local: the admin password of the instance it replaced.
        assert_eq!(tag_of(d.path()), "old", "the password is carried over");
        assert_eq!(file(d.path(), "feeds/x"), "new");
        assert_eq!(file(d.path(), "secrets.key"), "new");
        assert!(!d.path().join("logs").exists(), "the logs start empty");
        let marker = crate::instance::read_marker(d.path()).unwrap().unwrap();
        assert_eq!(marker.instance_id, "i-new");
        let prev = previous_dir(d.path(), &id);
        assert_eq!(file(&prev, "feeds/x"), "old");
        assert_eq!(file(&prev, "logs/x"), "old");
        assert_eq!(tag_of(&prev), "old");
        assert!(
            !candidate_dir(d.path(), &id).exists(),
            "the candidate's leftovers go"
        );
        let st = read_state(d.path()).unwrap();
        assert_eq!(st.current.as_ref().unwrap().phase, Phase::Starting);
        confirm_start(d.path(), &at).unwrap();
        let st = read_state(d.path()).unwrap();
        assert!(st.blocked_upgrades.contains("0.0.1"));
        assert!(st.current.is_none());
        assert_eq!(st.recent[0].phase, Phase::Completed);
        assert!(st.recent[0].awaiting_clock);
        assert!(st.recent[0].dataset.is_some());
        // The next start leaves it alone, and the parked state stays within the window.
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert!(prev.join("core.db").exists());
    }

    /// Interruption: a stop at any step of the install finishes it at the next start, never
    /// mixing the two sets. (A stop once it is installed, before a start confirmed it, rolls
    /// back: `a_start_that_never_confirmed_rolls_back_once`.)
    #[test]
    fn an_interrupted_install_finishes_at_the_next_start() {
        for stop_after in 1..=2 {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            let mut st = read_state(d.path()).unwrap();
            let mut op = st.current.take().unwrap();
            let mut n = 0;
            let r = install::install(d.path(), &mut op, &mut |o| {
                write_op(d.path(), o)?;
                n += 1;
                if n == stop_after {
                    anyhow::bail!("stopped");
                }
                Ok(())
            });
            assert!(r.is_err(), "step {stop_after}");
            at_start(d.path()).unwrap();
            assert_eq!(file(d.path(), "feeds/x"), "new", "step {stop_after}");
            assert_eq!(
                file(&previous_dir(d.path(), &id), "feeds/x"),
                "old",
                "step {stop_after}"
            );
            assert_eq!(
                read_state(d.path()).unwrap().current.unwrap().phase,
                Phase::Starting
            );
        }
    }

    /// A recovered instance whose first start didn't confirm is rolled back once: the next
    /// start runs the state it replaced, and the one after that changes nothing (no loop).
    #[test]
    fn a_start_that_never_confirmed_rolls_back_once() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        let e = start_failed(d.path(), &at, ExitError::config("core.db is broken"));
        assert_eq!(
            e.code, 1,
            "never 78: the supervisor must start core again to roll back"
        );
        at_start(d.path()).unwrap();
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(file(d.path(), "logs/x"), "old");
        assert_eq!(tag_of(d.path()), "old");
        assert_eq!(
            crate::instance::read_marker(d.path())
                .unwrap()
                .unwrap()
                .instance_id,
            "i-old"
        );
        assert_eq!(file(&failed_dir(d.path(), &id), "feeds/x"), "new");
        assert_eq!(
            crate::instance::require_marker(&failed_dir(d.path(), &id))
                .unwrap()
                .instance_id,
            "i-new"
        );
        let st = read_state(d.path()).unwrap();
        assert!(st.current.is_none());
        let op = &st.recent[0];
        assert_eq!(op.phase, Phase::Failed);
        assert!(
            op.error.as_deref().unwrap().contains("core.db is broken"),
            "{op:?}"
        );
        let again = at_start(d.path()).unwrap();
        assert!(again.unconfirmed.is_none());
        assert_eq!(file(d.path(), "feeds/x"), "old");
    }

    #[test]
    fn an_interrupted_rollback_finishes_at_the_next_start() {
        let d = tempfile::tempdir().unwrap();
        accepted(d.path());
        at_start(d.path()).unwrap();
        let mut st = read_state(d.path()).unwrap();
        let mut op = st.current.take().unwrap();
        let r = install::roll_back(d.path(), &mut op, &mut |o| {
            write_op(d.path(), o)?;
            if o.step == Some(Step::Unpark) {
                anyhow::bail!("stopped");
            }
            Ok(())
        });
        assert!(r.is_err());
        at_start(d.path()).unwrap();
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(read_state(d.path()).unwrap().recent[0].phase, Phase::Failed);
    }

    /// A candidate that can't be installed (here: its core.db isn't a database) is refused
    /// before anything moves.
    #[test]
    fn a_candidate_that_cannot_be_carried_into_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let cand = candidate_dir(d.path(), &id).join(archive::DATA);
        fs::write(cand.join("core.db"), b"not a database").unwrap();
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert_eq!(file(d.path(), "feeds/x"), "old");
        let st = read_state(d.path()).unwrap();
        assert_eq!(st.recent[0].phase, Phase::Failed);
    }

    /// The remedy for a broken core.db: whatever is wrong with the file itself, the recovery goes on
    /// without the administrator's help, and with the backup's password.
    #[test]
    fn a_broken_core_db_never_stops_a_recovery() {
        type Break = fn(&Path, u64);
        let breaks: [(&str, Break); 6] = [
            ("half of it", |db, len| {
                fs::write(db, &fs::read(db).unwrap()[..usize::try_from(len / 2).unwrap()]).unwrap()
            }),
            ("a page and a bit", |db, _| {
                fs::write(db, &fs::read(db).unwrap()[..4196]).unwrap()
            }),
            ("less than its header", |db, _| {
                fs::write(db, &fs::read(db).unwrap()[..50]).unwrap()
            }),
            ("garbage", |db, len| {
                fs::write(db, vec![0xa5; usize::try_from(len).unwrap()]).unwrap()
            }),
            ("garbage after the first page", |db, _| {
                let mut b = fs::read(db).unwrap();
                b[4096..].fill(0xa5);
                fs::write(db, b).unwrap();
            }),
            ("empty", |db, _| fs::write(db, b"").unwrap()),
        ];
        for (what, damage) in breaks {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            let db = d.path().join("core.db");
            damage(&db, fs::metadata(&db).unwrap().len());
            let at = at_start(d.path()).unwrap();
            assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()), "{what}");
            assert_eq!((tag_of(d.path()).as_str(), at.given_up), ("new", None), "{what}");
        }
    }

    /// One that can't be read (here: a directory in its place) may be whole: nothing moves, and the
    /// reason and the way out are kept. Moved away as they say, a new recovery goes on.
    #[test]
    fn a_core_db_that_cannot_be_read_gives_the_recovery_up_before_anything_moves() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        let (db, kept) = (dir.join("core.db"), dir.join("kept"));
        fs::rename(&db, &kept).unwrap();
        fs::create_dir(&db).unwrap();
        let at = at_start(dir).unwrap();
        assert!(at.unconfirmed.is_none());
        assert!(!previous_dir(dir, &id).exists() && !candidate_dir(dir, &id).exists());
        assert_eq!(
            (file(dir, "feeds/x"), file(dir, "secrets.key")),
            ("old".into(), "old".into())
        );
        let st = read_state(dir).unwrap();
        assert_eq!(
            (st.recent[0].phase, &st.recent[0].installed_at),
            (Phase::Failed, &None)
        );
        let why = st.recent[0].error.clone().unwrap();
        let way_out = format!(
            "move core.db, core.db-wal and core.db-shm out of {} and run `picket-core recover` again: the \
             backup's admin password applies afterwards",
            dir.display()
        );
        assert!(why.contains(&way_out) && why.contains("unable to open"), "{why}");
        // The last thing any later start says that fails too.
        for _ in 0..2 {
            let at = at_start(dir).unwrap();
            let e = start_failed(dir, &at, ExitError::config("cannot open core.db"));
            assert_eq!(e.code, crate::error::EXIT_CONFIG);
            assert!(
                e.message.starts_with("cannot open core.db\n") && e.message.ends_with(&why),
                "{}",
                e.message
            );
        }

        // Once core has run properly, it is no news any more.
        retire(dir, host_now(), jiff::Timestamp::MAX).unwrap();
        assert_eq!(at_start(dir).unwrap().given_up, None);

        // It was only for a moment: the same backup again takes over what stays local.
        fs::remove_dir(&db).unwrap();
        fs::rename(&kept, &db).unwrap();
        accept_another(dir);
        let at = at_start(dir).unwrap();
        assert!(at.unconfirmed.is_some() && at.given_up.is_none());
        assert_eq!(
            (tag_of(dir), file(dir, "feeds/x")),
            ("old".into(), "newer".into())
        );
    }

    /// While the end of a restore can't be recorded, its candidate stays for the next start.
    #[test]
    fn a_given_up_restore_keeps_its_candidate_until_it_is_recorded() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let id = accepted(dir);
        let db = dir.join("core.db");
        fs::rename(&db, dir.join("kept")).unwrap();
        fs::create_dir(&db).unwrap();
        refuse_writes(dir);
        at_start(dir).unwrap_err();
        assert!(
            candidate_dir(dir, &id)
                .join(archive::DATA)
                .join("core.db")
                .exists()
        );
        remove_any(&super::dir(dir).join(".state.json.tmp")).unwrap();
        assert!(at_start(dir).unwrap().given_up.unwrap().contains("move core.db"));
        assert!(!candidate_dir(dir, &id).exists());
    }

    /// An upgrade that the same start tries after it gave a restore up keeps its own reason, and the way
    /// out still comes last.
    #[test]
    fn the_way_out_comes_after_a_failed_upgrade_and_is_not_its_reason() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        accepted(dir);
        let mut at = at_start(dir).unwrap();
        at.given_up = Some("move core.db away".into());
        let e = start_failed(dir, &at, ExitError::config("the port is busy"));
        assert_eq!(e.code, 1);
        assert!(e.message.ends_with("move core.db away"), "{}", e.message);
        let op = read_state(dir).unwrap().current.unwrap();
        assert_eq!(op.error.as_deref(), Some("the port is busy"));
    }

    /// A current core.db without a table the carry reads carries nothing, and the recovery goes on; one
    /// without an admin account keeps the backup's.
    #[test]
    fn a_damaged_current_database_carries_nothing() {
        for damage in ["DROP TABLE edge_grants", "DELETE FROM ui_account"] {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
            c.execute_batch(damage).unwrap();
            drop(c);
            let at = at_start(d.path()).unwrap();
            assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()), "{damage}");
            assert_eq!(tag_of(d.path()), "new", "{damage}: the backup's password stays");
            assert_eq!(file(d.path(), "feeds/x"), "new");
        }
    }

    fn exec(db: &Path, sql: &str) {
        rusqlite::Connection::open(db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn boots(db: &Path) -> Vec<String> {
        let c = rusqlite::Connection::open(db).unwrap();
        let mut st = c
            .prepare("SELECT edge_id || '/' || boot FROM edge_boots ORDER BY 1")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    const EDGES: &str = "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES
        ('e1', 'one', 'k1', '{}', 'now'), ('e2', 'two', 'k2', '{}', 'now');";

    /// An edge's own state is carried when the candidate has it with the same id and key; the
    /// candidate's own rows for it are replaced, and those of an edge with another key kept.
    #[test]
    fn edge_state_is_carried_for_the_same_edge_only() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let cand = candidate_dir(d.path(), &id).join(archive::DATA).join("core.db");
        exec(
            &d.path().join("core.db"),
            &format!(
                "{EDGES} INSERT INTO edge_boots(edge_id, boot, first_seen) VALUES ('e1', 'now', 'x'), ('e2', 'now', 'x');"
            ),
        );
        exec(
            &cand,
            &format!(
                "{} INSERT INTO edge_boots(edge_id, boot, first_seen) VALUES ('e1', 'then', 'x'), ('e2', 'then', 'x');",
                EDGES.replace("'k2'", "'k2-other'")
            ),
        );
        at_start(d.path()).unwrap();
        assert_eq!(boots(&d.path().join("core.db")), ["e1/now", "e2/then"]);
    }

    /// Tables with an edge's id that come from the backup, as the rest of `core.db` does. A new
    /// table goes here, or into [`install::EDGE_TABLES`] if the edge still holds what it says
    /// whatever the backup holds (`docs/decisions/0240-instance-backup-and-restart-recovery.md`,
    /// What stays local).
    const EDGE_TABLES_OF_THE_BACKUP: &[&str] = &[
        "activation_query_bounds",
        "activation_windows",
        "alert_device_context",
        "alert_evidence",
        "alerts",
        "crosscheck_queue",
        "dnssec_queue",
        "edge_configs",
        "edge_envelopes",
        "edge_events",
        "edge_manifests",
        "edge_named",
        "edge_pins",
        "log_clamped",
        "lookup_answers_counted",
        "lookup_flushes",
        "lookup_ingested",
        "lookup_unrecorded",
        "unifi_assignments",
        "unifi_bindings",
        "unifi_controllers",
        "unifi_deletions",
        "unifi_edge_state",
        "unifi_nat_targets",
        "unifi_network_approvals",
        "unifi_reads",
        "unifi_sites",
        "unifi_writes",
        "wire_examples",
    ];

    /// `edge_external_health` was added without a decision here, and a recovery lost it.
    #[test]
    fn each_table_with_an_edge_id_is_carried_or_comes_from_the_backup() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let c = rusqlite::Connection::open(candidate_dir(d.path(), &id).join(archive::DATA).join("core.db"))
            .unwrap();
        let mut st = c
            .prepare(
                "SELECT m.name FROM sqlite_schema m JOIN pragma_table_info(m.name) t
                 WHERE m.type = 'table' AND t.name = 'edge_id' ORDER BY 1",
            )
            .unwrap();
        let tables: Vec<String> = st
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut decided = [install::EDGE_TABLES, EDGE_TABLES_OF_THE_BACKUP].concat();
        decided.sort_unstable();
        assert_eq!(tables, decided);
    }

    /// A carried grant links only to its own refusal's alert: an id that is another alert's in the
    /// backup, or that the backup doesn't have, goes, so the next start raises the refusal again.
    #[test]
    fn a_carried_grant_never_links_to_another_alert() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let cand = candidate_dir(d.path(), &id).join(archive::DATA).join("core.db");
        let grant = |g: &str, alert: &str| {
            format!(
                "INSERT INTO edge_grants(edge_id, grant_id, record_id, client, target, subdomains,
                     requested_at, expires_at, state, refusal, refused_by, alert_id)
                 VALUES ('e1', '{g}', 'r-{g}', '192.0.2.7', 'example.com', 0, 'x', 'x', 'refused',
                     'bypass_off', 'edge', {alert});"
            )
        };
        exec(
            &d.path().join("core.db"),
            &[
                EDGES.to_string(),
                grant("g-kept", "1"),
                grant("g-other", "2"),
                grant("g-missing", "500"),
                grant("g-unlinked", "NULL"),
            ]
            .concat(),
        );
        let alert = |alert_id: i64, key: &str| {
            format!(
                "INSERT INTO alerts(id, type, severity, kind, dedupe_key, title, details_json,
                     first_seen, last_seen, count, state)
                 VALUES ({alert_id}, 'x', 'warning', 'x', '{key}', 'x', '{{}}', 'x', 'x', 1, 'open');"
            )
        };
        exec(
            &cand,
            &[
                EDGES.to_string(),
                alert(1, &crate::edges::grants::refusal_key("e1", "g-kept")),
                alert(2, "core_disk_low"),
            ]
            .concat(),
        );
        at_start(d.path()).unwrap();
        let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
        let mut st = c
            .prepare("SELECT grant_id, alert_id FROM edge_grants ORDER BY grant_id")
            .unwrap();
        let links: Vec<(String, Option<i64>)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            links,
            [
                ("g-kept".to_string(), Some(1)),
                ("g-missing".to_string(), None),
                ("g-other".to_string(), None),
                ("g-unlinked".to_string(), None),
            ]
        );
    }

    /// A candidate the carried state can't be written into (here: it refuses the admin account,
    /// or has no edges to compare with) fails the install before anything moves.
    #[test]
    fn a_failed_write_into_the_candidate_changes_nothing() {
        for refuse in [
            "CREATE TRIGGER refuse BEFORE INSERT ON ui_account BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            "DROP TABLE edges;",
        ] {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            exec(&d.path().join("core.db"), EDGES);
            exec(
                &candidate_dir(d.path(), &id).join(archive::DATA).join("core.db"),
                refuse,
            );
            let at = at_start(d.path()).unwrap();
            assert!(at.unconfirmed.is_none(), "{refuse}");
            assert_eq!(file(d.path(), "feeds/x"), "old", "{refuse}");
            assert_eq!(tag_of(d.path()), "old", "{refuse}");
            let st = read_state(d.path()).unwrap();
            assert_eq!(st.recent[0].phase, Phase::Failed, "{refuse}");
        }
    }

    /// A park that can't make its directory (here: `recovery/previous` is a dangling link) moved
    /// nothing: the rollback ends at once, and core starts with the state it had.
    #[test]
    fn a_park_that_moved_nothing_rolls_back_at_once() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let previous = dir(d.path()).join("previous");
        std::os::unix::fs::symlink(d.path().join("nowhere"), &previous).unwrap();
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert_eq!(tag_of(d.path()), "old");
        assert_eq!(file(d.path(), "feeds/x"), "old");
        assert_eq!(
            crate::instance::read_marker(d.path())
                .unwrap()
                .unwrap()
                .instance_id,
            "i-old"
        );
        let st = read_state(d.path()).unwrap();
        assert!(st.current.is_none());
        assert_eq!(st.recent[0].id, id);
        assert_eq!(st.recent[0].phase, Phase::Failed);
        fs::remove_file(&previous).unwrap();
        assert!(at_start(d.path()).unwrap().unconfirmed.is_none());
        assert_eq!(file(d.path(), "feeds/x"), "old");
    }

    /// A wrong clock at the install or at a start never shortens the time the replaced instance, or
    /// a failed one, is kept: it is counted, and ends, by a synchronised clock alone.
    #[test]
    fn only_a_synchronised_clock_retires_a_kept_instance() {
        let day = |n: i64| {
            crate::util::parse_ts("2026-12-26T00:00:00.000000Z").unwrap()
                + jiff::SignedDuration::from_hours(24 * n)
        };
        for fails in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let id = accepted(d.path());
            let at = at_start(d.path()).unwrap();
            let kept = if fails {
                start_failed(d.path(), &at, ExitError::config("broken"));
                at_start(d.path()).unwrap();
                failed_dir(d.path(), &id)
            } else {
                confirm_start(d.path(), &at).unwrap();
                previous_dir(d.path(), &id)
            };
            // As a clock far behind would have dated it.
            let mut st = read_state(d.path()).unwrap();
            st.recent[0].finished_at = Some("2000-01-01T00:00:00.000000Z".into());
            write_state(d.path(), &st).unwrap();
            at_start(d.path()).unwrap();
            assert!(kept.exists(), "undated: fails {fails}");
            retire(d.path(), day(0), jiff::Timestamp::MAX).unwrap();
            retire(d.path(), day(6), jiff::Timestamp::MAX).unwrap();
            assert!(kept.exists(), "within its time: fails {fails}");
            // Its time was started by a clock that was a year ahead: it starts anew once that is sure.
            let good = read_state(d.path()).unwrap();
            let mut st = good.clone();
            let year = Some(crate::util::ts(&day(365)));
            if fails {
                st.recent[0].finished_at = year;
            } else {
                st.recent[0].previous_kept_until = year;
            }
            write_state(d.path(), &st).unwrap();
            retire(d.path(), day(6), jiff::Timestamp::MAX).unwrap();
            assert_eq!(read_state(d.path()).unwrap(), st, "the clock may be behind");
            retire(d.path(), day(6), day(6)).unwrap();
            let op = &read_state(d.path()).unwrap().recent[0];
            let dated = if fails {
                &op.finished_at
            } else {
                &op.previous_kept_until
            };
            let from_then = if fails { day(6) } else { plus_window(day(6)) };
            assert_eq!(*dated, Some(crate::util::ts(&from_then)), "fails {fails}");
            write_state(d.path(), &good).unwrap();
            // Past its time, but a start can't tell whether the clock is right.
            let mut st = read_state(d.path()).unwrap();
            let past = Some("2000-01-01T00:00:00.000000Z".to_string());
            let dated = std::mem::replace(&mut st.recent[0].finished_at, past.clone());
            let until = st.recent[0].previous_kept_until.take();
            if !fails {
                st.recent[0].previous_kept_until = past;
            }
            write_state(d.path(), &st).unwrap();
            at_start(d.path()).unwrap();
            assert!(kept.exists(), "at a start: fails {fails}");
            st.recent[0].finished_at = dated;
            st.recent[0].previous_kept_until = until;
            write_state(d.path(), &st).unwrap();
            retire(d.path(), day(8), jiff::Timestamp::MAX).unwrap();
            assert!(!kept.exists(), "after its time: fails {fails}");
        }
    }

    /// A second accepted candidate ("newer") beside the instance a first recovery installed.
    fn accept_another(dir: &Path) -> String {
        let id = new_id();
        let cand = candidate_dir(dir, &id).join(archive::DATA);
        instance(&cand, "newer");
        remove_any(&cand.join("logs")).unwrap();
        let mut st = read_state(dir).unwrap();
        let op = Operation::new(id.clone(), "cli", Phase::Accepted, 1);
        st.current = Some(op);
        write_state(dir, &st).unwrap();
        id
    }

    /// An earlier recovery's parked instance stays through the next one's install and failed
    /// start (still in the history), and goes once a next one is confirmed.
    #[test]
    fn an_earlier_parked_instance_stays_until_the_next_recovery_is_confirmed() {
        let d = tempfile::tempdir().unwrap();
        let first = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        confirm_start(d.path(), &at).unwrap();
        retire(d.path(), host_now(), jiff::Timestamp::MAX).unwrap();
        let kept = |d: &Path| {
            let st = read_state(d).unwrap();
            st.recent
                .iter()
                .find(|o| o.id == first)
                .and_then(|o| o.previous_kept_until.clone())
        };
        assert!(kept(d.path()).is_some());
        // A second recovery whose first start fails: rolled back, the first's parked state stays.
        accept_another(d.path());
        let at = at_start(d.path()).unwrap();
        assert!(previous_dir(d.path(), &first).join("core.db").exists());
        let e = start_failed(d.path(), &at, ExitError::config("broken"));
        assert_eq!(e.code, 1);
        at_start(d.path()).unwrap();
        assert_eq!(file(d.path(), "feeds/x"), "new");
        assert_eq!(file(&previous_dir(d.path(), &first), "feeds/x"), "old");
        assert!(kept(d.path()).is_some());
        // A third that is confirmed: the first's parked state goes, from the history too.
        let third = accept_another(d.path());
        let at = at_start(d.path()).unwrap();
        confirm_start(d.path(), &at).unwrap();
        assert!(!previous_dir(d.path(), &first).exists());
        assert!(kept(d.path()).is_none());
        assert_eq!(file(&previous_dir(d.path(), &third), "feeds/x"), "new");
        assert_eq!(file(d.path(), "feeds/x"), "newer");
    }

    /// A data directory reached through a symlink installs and rolls back like any other.
    #[test]
    fn a_data_directory_behind_a_symlink_installs_and_rolls_back() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let id = accepted(&link);
        let at = at_start(&link).unwrap();
        assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()));
        assert_eq!(file(&link, "feeds/x"), "new");
        assert_eq!(file(&previous_dir(&link, &id), "feeds/x"), "old");
        start_failed(&link, &at, ExitError::config("broken"));
        at_start(&link).unwrap();
        assert_eq!(file(&link, "feeds/x"), "old");
        assert_eq!(file(&failed_dir(&link, &id), "feeds/x"), "new");
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    }

    /// What waits for the confirmation (an SQS poller) waits while a recovered instance's first
    /// start is unconfirmed, and goes on once it is; a start with no install goes on at once.
    #[tokio::test]
    async fn waiting_for_the_confirmation_ends_once_the_install_is_confirmed() {
        let quick = std::time::Duration::from_millis(50);
        let none = Runtime::new("d-1".into(), AtStart::default());
        tokio::time::timeout(quick, none.wait_confirmed()).await.unwrap();
        let installed = Runtime::new(
            "d-1".into(),
            AtStart {
                unconfirmed: Some("r-1".into()),
                ..AtStart::default()
            },
        );
        assert!(
            tokio::time::timeout(quick, installed.wait_confirmed())
                .await
                .is_err()
        );
        let wait = installed.wait_confirmed();
        installed.set_confirmed();
        tokio::time::timeout(quick, wait).await.unwrap();
        assert!(installed.confirmed());
    }

    /// Refused recoveries after a recovery never shorten its parked instance's window.
    #[test]
    fn later_refusals_keep_the_parked_instance() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let at = at_start(d.path()).unwrap();
        confirm_start(d.path(), &at).unwrap();
        for _ in 0..RECENT + 2 {
            let mut st = read_state(d.path()).unwrap();
            let op = Operation::new(new_id(), "cli", Phase::Rejected, 1);
            st.current = Some(op);
            st.settle();
            write_state(d.path(), &st).unwrap();
        }
        at_start(d.path()).unwrap();
        assert!(previous_dir(d.path(), &id).join("core.db").exists());
        let st = read_state(d.path()).unwrap();
        assert!(st.recent.iter().any(|o| o.id == id));
    }

    /// A step of the install that keeps failing once the live state is parked (here: a file the
    /// candidate would replace is in the way) goes back to the parked state at once.
    #[test]
    fn a_placement_that_keeps_failing_goes_back_at_once() {
        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let mut st = read_state(d.path()).unwrap();
        let mut op = st.current.take().unwrap();
        let mut n = 0;
        // Stops once the state is parked and the placement is recorded as next.
        let r = install::install(d.path(), &mut op, &mut |o| {
            write_op(d.path(), o)?;
            n += 1;
            if n == 2 {
                anyhow::bail!("stopped");
            }
            Ok(())
        });
        assert!(r.is_err());
        fs::write(d.path().join("secrets.key"), b"in the way").unwrap();
        let at = at_start(d.path()).unwrap();
        assert!(at.unconfirmed.is_none());
        assert_eq!(tag_of(d.path()), "old");
        assert_eq!(file(d.path(), "feeds/x"), "old");
        let st = read_state(d.path()).unwrap();
        let op = &st.recent[0];
        assert_eq!(op.id, id);
        assert_eq!(op.phase, Phase::Failed, "{op:?}");
        assert!(
            op.error.as_deref().is_some_and(|e| e.contains("went back")),
            "{op:?}"
        );
    }

    #[test]
    fn work_and_orphans_are_cleaned_at_start() {
        let d = tempfile::tempdir().unwrap();
        instance(d.path(), "old");
        fs::create_dir_all(work_dir(d.path()).join("b-1")).unwrap();
        fs::create_dir_all(candidate_dir(d.path(), "r-gone")).unwrap();
        at_start(d.path()).unwrap();
        assert!(!work_dir(d.path()).exists());
        assert!(!candidate_dir(d.path(), "r-gone").exists());
    }

    #[test]
    fn bound_diagnostic_escapes_controls_and_respects_unicode_boundaries() {
        let raw = format!("line1\nline2\r\t\u{1b}[31m\u{2028}\u{2029}{}", "é".repeat(400));
        let bounded = bound_diagnostic(&raw);
        assert_eq!(bounded.lines().count(), 1, "{bounded}");
        assert!(
            !bounded
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
            "{bounded}"
        );
        assert!(bounded.ends_with("..."), "{bounded}");
        assert!(bounded.len() <= MAX_DIAGNOSTIC_BYTES + 3, "{bounded}");
        // Multi-byte 4-byte emoji and escape sequences straddling the exact boundary never split.
        let emoji = format!("a{}", "🦀".repeat(5));
        assert_eq!(bound_diagnostic_with_limit(&emoji, 6), "a🦀...");
        let esc = "abc\u{1b}z";
        assert_eq!(bound_diagnostic_with_limit(esc, 5), "abc...");
        // Normal already-escaped single-line message within limit stays verbatim.
        let normal = "the backup's secret admin\\n... doesn't open with its secrets.key";
        assert_eq!(bound_diagnostic(normal), normal);
    }

    #[test]
    fn json_error_hides_raw_values_while_keeping_missing_fields_and_location() {
        #[derive(Debug, Deserialize)]
        #[expect(dead_code, reason = "test schema for serde_json error classification")]
        struct Sample {
            format: String,
            count: u32,
        }
        let secret = "SYNTHETIC-SECRET-TOKEN\nLINE2";
        let wrong_type = serde_json::json!({ "format": "ok", "count": secret }).to_string();
        let err = serde_json::from_str::<Sample>(&wrong_type).unwrap_err();
        let msg = json_error(&err);
        assert!(!msg.contains("SYNTHETIC-SECRET-TOKEN"), "{msg}");
        assert!(msg.contains("line 1"), "{msg}");
        assert_eq!(msg.lines().count(), 1, "{msg}");

        let missing = serde_json::from_str::<Sample>(r#"{"format":"ok"}"#).unwrap_err();
        let msg = json_error(&missing);
        assert!(msg.contains("missing field `count`"), "{msg}");

        let syntax = serde_json::from_str::<Sample>("{bad").unwrap_err();
        let msg = json_error(&syntax);
        assert!(msg.contains("invalid JSON syntax at line 1"), "{msg}");
    }

    #[test]
    fn snapshot_room_counts_core_db_and_wal_with_margin() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("core.db"), vec![0u8; 3 * (1 << 20)]).unwrap();
        fs::write(d.path().join("core.db-wal"), vec![0u8; 2 * (1 << 20)]).unwrap();
        let room = snapshot_room(d.path(), DEFAULT_MARGINS);
        assert_eq!(room.db_bytes, 5 * (1 << 20));
        assert_eq!(room.margin, DISK_MARGIN_FLOOR);
        assert_eq!(room.required_bytes(), 5 * (1 << 20) + DISK_MARGIN_FLOOR);
        check_snapshot_room(d.path(), (1, 1)).unwrap();
        let short = check_snapshot_room(d.path(), (u64::MAX / 4, u64::MAX / 4)).unwrap_err();
        let msg = short.shortage_message();
        assert!(msg.contains("data volume"), "{msg}");
        assert!(msg.contains("core.db and WAL"), "{msg}");
        assert!(msg.contains("free margin"), "{msg}");
    }

    #[test]
    fn edge_external_health_is_carried_for_matching_edges_cleared_when_removed_and_rolls_back() {
        type ExtRow = (
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            i64,
            Option<i64>,
        );
        let ext_rows = |db: &Path| -> Vec<ExtRow> {
            let c = rusqlite::Connection::open(db).unwrap();
            let mut st = c
                .prepare(
                    "SELECT edge_id, name, status, version, summary, checked_at_unix, max_age_secs
                     FROM edge_external_health
                     ORDER BY edge_id, name",
                )
                .unwrap();
            st.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
        };

        let d = tempfile::tempdir().unwrap();
        let id = accepted(d.path());
        let live_db = d.path().join("core.db");
        let cand_db = candidate_dir(d.path(), &id).join(archive::DATA).join("core.db");

        // Current live instance:
        // - e1 (matching key k1): updated guard report, AP guard entry removed since backup.
        // - e2 (replacement key k2-live): newer report that must NOT transfer to backup's k2-old.
        // - e3 (matching key k3): cleared all external health entries since backup.
        exec(
            &live_db,
            "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES
                ('e1', 'gw1', 'k1', '{}', 'now'),
                ('e2', 'gw2', 'k2-live', '{}', 'now'),
                ('e3', 'gw3', 'k3', '{}', 'now');
             INSERT INTO edge_status(edge_id, last_seen, heartbeat_at) VALUES
                ('e1', '2026-12-20T00:10:00.000000Z', '2026-12-20T00:10:00.000000Z'),
                ('e2', '2026-12-20T00:10:00.000000Z', '2026-12-20T00:10:00.000000Z'),
                ('e3', '2026-12-20T00:10:00.000000Z', '2026-12-20T00:10:00.000000Z');
             INSERT INTO edge_external_health
                (edge_id, name, status, version, summary, checked_at_unix, max_age_secs) VALUES
                ('e1', 'picket-unifi-guard', 'ok', '0.2.0', 'newer report', 1700000900, 900),
                ('e2', 'picket-unifi-guard', 'ok', '0.2.0', 'live key report', 1700000950, 900);",
        );

        // Older backup candidate:
        // - e1 (same key k1): older guard report + stale AP guard entry.
        // - e2 (old key k2-old): old guard report, must stay untouched.
        // - e3 (same key k3): stale guard entry that must be cleared on carry.
        exec(
            &cand_db,
            "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES
                ('e1', 'gw1', 'k1', '{}', 'now'),
                ('e2', 'gw2', 'k2-old', '{}', 'now'),
                ('e3', 'gw3', 'k3', '{}', 'now');
             INSERT INTO edge_status(edge_id, last_seen, heartbeat_at) VALUES
                ('e1', '2026-12-20T00:01:00.000000Z', '2026-12-20T00:01:00.000000Z'),
                ('e2', '2026-12-20T00:01:00.000000Z', '2026-12-20T00:01:00.000000Z'),
                ('e3', '2026-12-20T00:01:00.000000Z', '2026-12-20T00:01:00.000000Z');
             INSERT INTO edge_external_health
                (edge_id, name, status, version, summary, checked_at_unix, max_age_secs) VALUES
                ('e1', 'picket-unifi-guard', 'ok', '0.1.0', 'older report', 1700000000, 1800),
                ('e1', 'picket-unifi-guard-ap-020000000053', 'ok', '0.1.0', 'stale ap', 1700000005, 1800),
                ('e2', 'picket-unifi-guard', 'ok', '0.1.0', 'backup key report', 1700000010, 1800),
                ('e3', 'picket-unifi-guard', 'ok', '0.1.0', 'cleared later', 1700000020, 1800);",
        );

        let before_rollback = ext_rows(&live_db);
        let at = at_start(d.path()).unwrap();
        assert_eq!(at.unconfirmed.as_deref(), Some(id.as_str()));

        assert_eq!(
            ext_rows(&live_db),
            vec![
                (
                    "e1".into(),
                    "picket-unifi-guard".into(),
                    "ok".into(),
                    Some("0.2.0".into()),
                    Some("newer report".into()),
                    1700000900,
                    Some(900),
                ),
                (
                    "e2".into(),
                    "picket-unifi-guard".into(),
                    "ok".into(),
                    Some("0.1.0".into()),
                    Some("backup key report".into()),
                    1700000010,
                    Some(1800),
                ),
            ]
        );

        // Rolling back an unconfirmed start restores the pre-recovery external health rows intact.
        start_failed(d.path(), &at, ExitError::config("startup failed"));
        at_start(d.path()).unwrap();
        assert_eq!(ext_rows(&live_db), before_rollback);
    }
}
