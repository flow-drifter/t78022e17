//! The update run: `picket-edge-update` with no arguments, started by
//! `picket-edge-update.service` (edge.md §14 "How" steps 2–4, Lock, Interrupted update, Result).
//!
//! In order, it takes the lock; recovers from a leftover snapshot; drops a duplicate request;
//! checks the version; compares with `bin/current`; streams and verifies the executables;
//! runs the new `units`; snapshots; retires, writes, enables and switches; restarts; waits for
//! readiness; and then writes its result, rolling back on failure. `pending.json` is deleted only
//! when the run ends, and kept if its result can't be written.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use crate::api::{self, Outcome, Pending, UpdateResult, compare_versions, is_release_version, stage};
use crate::error::{Context, Result};
use crate::fsx::{self, Dir, ReadError, Root, is_link_or_not_dir};
use crate::install::prune;
use crate::lock::{self, LOCK_WAIT};
use crate::platform::{LAYOUT, Layout, Purpose, Settings, check_data_dir, check_dir_setting, load_settings};
use crate::release;
use crate::snapshot::{self, Manifest, Snapshot};
use crate::system::System;
use crate::systemd::{Systemd, is_running};
use crate::units::{self, EDGE, HELPER, Installed, UPDATE_SERVICE};
use crate::{accounts, log, result};

/// Maximum wait for this candidate to restore filtering and acknowledge this run.
pub const READY_WAIT: Duration = Duration::from_secs(120);

fn readiness_deadline() -> Duration {
    #[cfg(feature = "package-ci")]
    if std::env::var("PICKET_PACKAGE_CI_FAST_READINESS").as_deref() == Ok("1") {
        return Duration::from_secs(20);
    }
    READY_WAIT
}
const READY_POLL: Duration = Duration::from_millis(500);
// The signed document and signature are JSON strings, including escape expansion.
pub(crate) const PENDING_MAX: u64 = 512 * 1024;
pub const READY_FILE: &str = ".update-ready.json";
const REQUEST_ID_MAX: usize = 256;
/// As long as a signed release may name.
const VERSION_MAX: usize = 64;
/// How much of a parse error is logged: it may quote the file.
const PARSE_ERROR_MAX: usize = 200;
pub const CURRENT: &str = "current";
/// `bin/.update-interrupted.json`: attempts at one release that ended after the switch without a
/// result. In `bin/`, so it survives a reboot and is read by whichever release's updater runs.
pub const INTERRUPTED_FILE: &str = ".update-interrupted.json";
/// One interruption may be a power cut. The second blocks the release.
const MAX_INTERRUPTED: usize = 2;

/// What a run ended with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEnd {
    /// No `pending.json`.
    Nothing,
    /// A request the existing result already carries: `pending.json` deleted, result left.
    Duplicate,
    /// A result was written.
    Result(UpdateResult),
    /// A result was due but couldn't be written, even after retries: the run kept
    /// `pending.json`, so a later run records the outcome once the write works.
    Unrecorded(UpdateResult),
    /// The rollback result was recorded, but the previous services still need restoring.
    RestorePending(UpdateResult),
}

/// The host a run works on.
pub struct Env<'a> {
    pub root: &'a Root,
    pub sys: &'a dyn System,
    /// `--data-dir`: the `data_dir` the units were written for, which the path unit watches.
    /// It wins over `edge.json`'s, which may since have changed or become unreadable.
    pub data_dir: Option<String>,
}

/// `pending.json` as found.
enum PendingState {
    Missing,
    /// `releases` itself isn't a directory.
    BadReleases,
    /// A link, directory, FIFO, socket or device.
    NotRegular,
    Invalid(String),
    /// A storage fault cannot decide whether this is the finished request.
    Unreadable(String),
    Valid(Pending),
}

struct PendingFile {
    /// The directory holding it (`data_dir` for [`PendingState::BadReleases`]).
    dir: Option<Dir>,
    /// The entry to delete at the end, with its identity when read: one the edge replaced
    /// meanwhile is left for the next run.
    entry: Option<(String, (u64, u64))>,
    state: PendingState,
}

impl PendingFile {
    fn ids(&self) -> (Option<String>, String) {
        match &self.state {
            PendingState::Valid(p) => (
                p.request_id.clone(),
                if is_release_version(&p.version) {
                    p.version.clone()
                } else {
                    String::new()
                },
            ),
            _ => (None, String::new()),
        }
    }

    fn transfer_id(&self) -> Option<u64> {
        match &self.state {
            PendingState::Valid(p) if p.transfer_id != 0 => Some(p.transfer_id),
            _ => None,
        }
    }
}

fn nonzero_transfer(id: u64) -> Option<u64> {
    (id != 0).then_some(id)
}

struct Run<'a> {
    root: &'a Root,
    sys: &'a dyn System,
    layout: Layout,
    settings: Settings,
    bin: Dir,
    sd: Systemd<'a>,
    result_id: String,
    gid: u32,
    /// The result couldn't be written: `pending.json` stays (see [`Run::write_result`]).
    unrecorded: Cell<bool>,
    /// Keep the path trigger until both required services are back, even across a reboot.
    restore_pending: Cell<bool>,
    /// The release whose interruption recovery couldn't count: this run doesn't try it again.
    uncounted: RefCell<Option<String>>,
}

#[derive(Default, serde::Serialize, Deserialize)]
#[serde(default)]
struct Interrupted {
    version: String,
    /// The result ID of each such run, so one whose recovery is itself cut short counts once.
    runs: Vec<String>,
}

/// The settings of a run: its `--data-dir` wins over `edge.json`'s.
pub(crate) fn load_env_settings(env: &Env) -> Result<Settings> {
    let mut settings = load_settings(env.root, &LAYOUT, env.sys, Purpose::Update, None)?;
    if let Some(d) = &env.data_dir {
        match check_dir_setting("data_dir", d).and_then(|()| check_data_dir(&LAYOUT, d)) {
            Ok(()) => settings.data_dir = d.clone(),
            Err(e) => settings
                .notes
                .push(format!("--data-dir: {e}; using {}", settings.data_dir)),
        }
    }
    Ok(settings)
}

/// Runs one update.
pub fn run(env: &Env) -> Result<RunEnd> {
    let layout = LAYOUT;
    let bin = Dir::open(env.root, layout.bin_dir).with_context(|| {
        format!(
            "can't open {} (is picket-edge installed? run `picket-edge-update install` first)",
            layout.bin_dir
        )
    })?;
    // Only the lock owner can end a request. A contender must never
    // overwrite the success that lets the serving trial resume normal work.
    let _lock = lock::acquire(&bin, env.sys, LOCK_WAIT).context("can't take the lock")?;
    let settings = load_env_settings(env)?;
    for note in &settings.notes {
        log(note);
    }
    let run = Run {
        root: env.root,
        sys: env.sys,
        result_id: format!("{:016x}", env.sys.random_u64()?),
        gid: accounts::picket_gid(env.root),
        layout,
        settings,
        bin,
        sd: Systemd { sys: env.sys },
        unrecorded: Cell::new(false),
        restore_pending: Cell::new(false),
        uncounted: RefCell::new(None),
    };
    let end = run.locked()?;
    // A candidate restarting during the trial still needs the handoff.
    if !run.unrecorded.get()
        && matches!(run.bin.lstat(snapshot::NAME), Ok(None))
        && let Err(e) = run.bin.remove(release::HANDOFF)
    {
        log(&format!("can't remove handoff receipt: {e}"));
    }
    Ok(match end {
        RunEnd::Result(r) if run.unrecorded.get() => RunEnd::Unrecorded(r),
        RunEnd::Result(r) if run.restore_pending.get() => RunEnd::RestorePending(r),
        end => end,
    })
}

impl Run<'_> {
    fn locked(&self) -> Result<RunEnd> {
        self.delete_leftovers();
        // Without them, a finished update would be rolled back or a request run again.
        let existing = self.sd.retry(&format!("read {}", result::NAME), || {
            result::read_all(&self.bin).map_err(Into::into)
        })?;

        // Interrupted update: recover from bin/.units-prev/ first.
        match snapshot::read(&self.bin) {
            Ok(None) => {}
            Ok(Some(snap)) => {
                if let Some(end) = self.recover(&snap, &existing)? {
                    return Ok(end);
                }
            }
            Err(e) => {
                log(&format!(
                    "can't read {}: {e}; run install to repair",
                    snapshot::NAME
                ));
                let pending = self.open_data().map(|d| read_pending(&d));
                let (request_id, version) = pending.as_ref().map(PendingFile::ids).unwrap_or_default();
                let transfer_id = pending.as_ref().and_then(PendingFile::transfer_id);
                let r = self.write_result(
                    &self.result_id,
                    Outcome::Failed,
                    Some(stage::ROLLBACK),
                    request_id,
                    transfer_id,
                    version,
                );
                self.delete_pending(pending.as_ref())?;
                return Ok(RunEnd::Result(r));
            }
        }

        let Some(data) = self.open_data() else {
            return Ok(RunEnd::Nothing);
        };
        let pending_file = read_pending(&data);
        let pending = match &pending_file.state {
            PendingState::Missing => return Ok(RunEnd::Nothing),
            PendingState::Unreadable(e) => crate::bail!("can't check pending.json: {e}"),
            PendingState::BadReleases | PendingState::NotRegular | PendingState::Invalid(_) => {
                let why = match &pending_file.state {
                    PendingState::BadReleases => "releases isn't a directory".to_string(),
                    PendingState::NotRegular => "pending.json isn't a regular file".to_string(),
                    PendingState::Invalid(e) => format!("pending.json is invalid: {e}"),
                    _ => String::new(),
                };
                log(&why);
                return self.finish(
                    &pending_file,
                    Outcome::Failed,
                    Some(stage::PENDING),
                    None,
                    String::new(),
                );
            }
            PendingState::Valid(p) => p.clone(),
        };

        // Only then: a request an existing terminal result already carries is done.
        if let Some(id) = &pending.request_id
            && existing
                .iter()
                .any(|r| r.request_id.as_ref() == Some(id) && !api::retryable(r.stage.as_deref()))
        {
            log(&format!("request {id} already has a result; nothing to do"));
            self.delete_pending(Some(&pending_file))?;
            return Ok(RunEnd::Duplicate);
        }

        // The version is checked before it is used in any path.
        if !is_release_version(&pending.version) {
            log(&format!(
                "pending.json names an invalid version {:?}",
                pending.version
            ));
            return self.finish(
                &pending_file,
                Outcome::Failed,
                Some(stage::PENDING),
                pending.request_id,
                String::new(),
            );
        }
        let version = pending.version.clone();
        let request_id = pending.request_id.clone();

        let fail = |failed_stage, reason: String| {
            log(&format!("{failed_stage}: {reason}"));
            self.finish(
                &pending_file,
                Outcome::Failed,
                Some(failed_stage),
                request_id.clone(),
                version.clone(),
            )
        };
        // Without it, this run could neither go back nor tell which release to keep.
        let current = match self.read_current() {
            Ok(Some(current)) => current,
            Ok(None) => {
                return fail(
                    stage::STAGE,
                    "bin/current is missing or doesn't name a release as Picket writes it, so there would be \
                     nothing to go back to; run `picket-edge-update install` from the installed release's \
                     directory in bin"
                        .into(),
                );
            }
            Err(e) => return fail(stage::STAGE, format!("can't read bin/current: {e}")),
        };
        if current == version {
            log(&format!("{version} is already installed"));
            return self.finish(&pending_file, Outcome::Ok, None, request_id, version);
        }
        if compare_versions(&current, &version) == Some(std::cmp::Ordering::Greater)
            && (pending.request_id.is_none() || pending.downgrade_from.as_ref() != Some(&current))
        {
            log(&format!(
                "{current} is newer than {version}, which isn't marked as a rollback"
            ));
            return self.finish(
                &pending_file,
                Outcome::Failed,
                Some(stage::SUPERSEDED),
                request_id,
                version,
            );
        }

        if let Some((failed_stage, why)) = self.held_back(&version) {
            return fail(failed_stage, why);
        }
        // The same request may try again: nothing is known against the release.
        if let Some(why) = &self.settings.unread {
            return fail(stage::STAGE, format!("{why}; it may name the release's key"));
        }
        let manifest =
            match release::authenticate(&pending, &self.settings.release_keys, &self.sys.host_arch()) {
                Ok(manifest) => manifest,
                Err(e) => return fail(stage::VERIFY, e.to_string()),
            };
        let (created_version_dir, mut sender) = match release::stage(
            &self.bin,
            self.sys,
            self.gid,
            &version,
            &manifest,
            &self.result_id,
        ) {
            Ok(staged) => staged,
            Err(e) => return fail(stage::STAGE, e.to_string()),
        };

        // Units: the only new-release code run as root before readiness.
        let exe = self.root.real(
            Path::new(self.layout.bin_dir)
                .join(&version)
                .join("picket-edge-update"),
        );
        let new_units = match self
            .sys
            .run_units(&exe, &self.settings.data_dir)
            .map_err(|e| format!("{version}'s `units`: {e}"))
            .and_then(|raw| units::parse_units_output(&raw).map_err(|e| format!("{version}'s `units`: {e}")))
        {
            Ok(u) => u,
            Err(e) => {
                if created_version_dir && let Err(err) = self.bin.remove(&version) {
                    log(&format!("can't delete bin/{version}: {err}"));
                }
                return fail(stage::UNITS, e);
            }
        };

        // Closing without a receipt makes the edge back off on a snapshot
        // fault. A disconnected source can change policy, so don't switch.
        let staged = self
            .take_snapshot(&new_units, &pending, created_version_dir, Some(current.clone()))
            .and_then(|snapshot| {
                sender
                    .write_all(&[u8::MAX])
                    .context("can't acknowledge handoff")?;
                Ok(snapshot)
            });
        let (snap, masked) = match staged {
            Ok(s) => s,
            Err(e) => {
                self.discard_unapplied_snapshot(created_version_dir, &version);
                return fail(stage::STAGE, e.to_string());
            }
        };
        // Retire, write, enable, switch, restart.
        if let Err(e) = self.apply(&snap, &new_units, &masked, &version) {
            return self.roll_back_and_finish(&snap, stage::UNITS, &e.to_string(), &pending_file);
        }

        // Readiness.
        let ready_deadline = readiness_deadline();
        if !self.wait_ready(&data, &version, ready_deadline) {
            return self.roll_back_and_finish(
                &snap,
                stage::READINESS,
                &format!(
                    "{version} didn't report ready within {} s",
                    ready_deadline.as_secs()
                ),
                &pending_file,
            );
        }

        // Success: the result first, so a failed or interrupted snapshot delete can't later
        // trigger a rollback (see `recover`).
        let r = self.write_result(
            &self.result_id,
            Outcome::Ok,
            None,
            request_id,
            pending_file.transfer_id(),
            version.clone(),
        );
        if self.unrecorded.get() {
            // Until the edge can see this run's success it has only a trial.
            // Preserve the snapshot and request for interrupted-run recovery.
            return Ok(RunEnd::Result(r));
        }
        if let Err(e) = self.sys.checkpoint("result-written") {
            log(&format!("{e}"));
        }
        // Keep the snapshot until the request is retired so recovery can
        // recognise this result even for an automatic update with no ID.
        self.delete_pending(Some(&pending_file))?;
        if let Err(e) = snapshot::delete(&self.bin, self.sys) {
            log(&format!(
                "can't delete {} after a successful update: {e}",
                snapshot::NAME
            ));
        }
        let mut keep = vec![version.as_str()];
        if let Some(c) = &snap.manifest.current {
            keep.push(c);
        }
        let (deleted, failed) = prune(&self.bin, &keep);
        deleted.iter().chain(&failed).for_each(|line| log(line));
        Ok(RunEnd::Result(r))
    }

    /// Temporary files are deleted at start (README §2, Restarts); a snapshot still under its
    /// temporary name is deleted, since nothing had changed yet (edge.md §14). A failure here
    /// is logged, never fatal: the run must still end its request.
    fn delete_leftovers(&self) {
        match snapshot::delete_leftovers(&self.bin) {
            Ok(names) => names
                .iter()
                .for_each(|n| log(&format!("deleted leftover bin/{n}"))),
            Err(e) => log(&format!("can't delete a leftover snapshot: {e}")),
        }
        match self.bin.names(10_000) {
            Ok(names) => {
                for name in names {
                    if (name == release::SOCKET || fsx::is_temp_name(&name, "."))
                        && let Err(e) = self.bin.remove(&name)
                    {
                        log(&format!("can't delete bin/{name}: {e}"));
                    }
                }
            }
            Err(e) => log(&format!("can't list bin: {e}")),
        }
        if let Ok(dir) = units::open_unit_dir(self.root) {
            fsx::remove_temp_files(&dir, ".picket-");
        }
    }

    fn open_data(&self) -> Option<Dir> {
        match Dir::open(self.root, &self.settings.data_dir) {
            Ok(d) => Some(d),
            Err(e) => {
                log(&format!("can't open data_dir {}: {e}", self.settings.data_dir));
                None
            }
        }
    }

    fn read_current(&self) -> Result<Option<String>> {
        self.sd
            .retry("read bin/current", || read_current(&self.bin).map_err(Into::into))
    }

    /// Whether `bin/current` points at `version`. `None` if it can't be read: the version may be the
    /// active one then, so it must not be deleted.
    fn is_current(&self, version: &str) -> Option<bool> {
        match self.read_current() {
            Ok(current) => Some(current.as_deref() == Some(version)),
            Err(e) => {
                log(&format!("can't read bin/current: {e}"));
                None
            }
        }
    }

    /// Records every current `picket-edge*` unit, `bin/current`, the enabled and active states and
    /// the boot ID, and returns the snapshot with the units an admin masked.
    fn take_snapshot(
        &self,
        new_units: &BTreeMap<String, String>,
        pending: &Pending,
        created_version_dir: bool,
        current: Option<String>,
    ) -> Result<(Snapshot, BTreeSet<String>)> {
        let unit_dir = units::open_unit_dir(self.root).context("can't open the unit directory")?;
        let installed = units::scan_installed(&unit_dir)?;
        let mut masked = BTreeSet::new();
        let mut recorded = BTreeMap::new();
        for (name, entry) in &installed {
            let en = self.sd.is_enabled(name)?;
            let state = self.sd.is_active(name)?;
            // Disabled and inactive units still report a state. An empty
            // response cannot tell rollback how to restore this unit.
            if en.is_empty() || state.is_empty() {
                crate::bail!("systemctl did not report the installed state of {name}");
            }
            if entry.is_mask() || en.starts_with("masked") {
                masked.insert(name.clone());
            }
            recorded.insert(
                name.clone(),
                snapshot::snap_unit(entry, en == "enabled", state == "active"),
            );
        }
        for name in new_units.keys().filter(|n| !installed.contains_key(*n)) {
            // A runtime mask (/run/systemd/system) has no file here.
            if self.sd.is_enabled(name)?.starts_with("masked") {
                masked.insert(name.clone());
            }
        }
        let manifest = Manifest {
            format: snapshot::FORMAT,
            result_id: self.result_id.clone(),
            transfer_id: pending.transfer_id,
            request_id: pending.request_id.clone(),
            version: pending.version.clone(),
            created_version_dir,
            current,
            boot_id: self.sys.boot_id().context("can't read the boot id")?,
            units: recorded,
        };
        snapshot::write(&self.bin, self.sys, &manifest, &installed).context("can't write the snapshot")?;
        self.sys.checkpoint("snapshot-written")?;
        Ok((
            Snapshot {
                manifest,
                files: installed,
            },
            masked,
        ))
    }

    /// No units or links have changed. A failed directory sync can leave the
    /// snapshot under its final name. Keep the previous release in place.
    fn discard_unapplied_snapshot(&self, created_version_dir: bool, version: &str) {
        if let Err(e) = self.bin.remove(snapshot::TEMP_NAME) {
            log(&format!("can't remove temporary snapshot: {e}"));
        }
        if let Err(e) = snapshot::delete(&self.bin, self.sys) {
            log(&format!("can't remove unused snapshot: {e}"));
        }
        if created_version_dir && let Err(e) = release::restage(&self.bin, version) {
            log(&format!("can't return bin/{version} to staging: {e}"));
        }
    }

    /// Step 3 after the snapshot: retire, write, enable, switch, restart.
    fn apply(
        &self,
        snap: &Snapshot,
        new_units: &BTreeMap<String, String>,
        masked: &BTreeSet<String>,
        version: &str,
    ) -> Result<()> {
        let unit_dir = units::open_unit_dir(self.root).context("can't open the unit directory")?;
        let installed = &snap.files;

        // Retire, before the switch, so each unit stops under the text and binaries it started with.
        let retired: Vec<&String> = installed
            .iter()
            .filter(|(n, e)| !new_units.contains_key(*n) && !e.is_mask() && n.as_str() != UPDATE_SERVICE)
            .map(|(n, _)| n)
            .collect();
        for u in &retired {
            self.sd.disable_now(u)?;
            self.sys.checkpoint("retired-unit")?;
        }
        for u in &retired {
            unit_dir.remove(u).with_context(|| format!("can't delete {u}"))?;
        }
        if !retired.is_empty() {
            self.sd.daemon_reload()?;
        }

        // Write; an admin's mask is never replaced.
        let mut changed = Vec::new();
        for (name, text) in new_units {
            if masked.contains(name) {
                log(&format!("{name} is masked; leaving it alone"));
                continue;
            }
            if installed.get(name).is_some_and(|e| e.is_file_with(text)) {
                continue;
            }
            unit_dir
                .write_atomic(self.sys, name, text.as_bytes(), 0o644, (0, 0))
                .with_context(|| format!("can't write {name}"))?;
            changed.push(name.clone());
        }
        self.sys.checkpoint("units-written")?;
        if !changed.is_empty() {
            self.sd.daemon_reload()?;
        }
        let added: Vec<&String> = new_units
            .keys()
            .filter(|n| !installed.contains_key(*n) && !masked.contains(*n))
            .collect();
        let mut enabled_added = Vec::new();
        for u in &added {
            if units::has_install_section(new_units[*u].as_bytes()) {
                self.sd.enable(u)?;
                enabled_added.push(*u);
            }
        }
        // An enabled unit whose file changed gets links matching its new [Install] section;
        // a unit an admin disabled stays disabled.
        for u in &changed {
            if snap.manifest.units.get(u).is_some_and(|s| s.enabled) {
                self.sd.reenable(u)?;
            }
        }

        // Switch, keeping the previous version.
        self.bin
            .symlink_atomic(self.sys, CURRENT, Path::new(version))
            .context("can't switch bin/current")?;
        self.sys.checkpoint("switched")?;

        // The helper, then the edge, then other running units whose file changed, then the
        // added units it enabled. Never its own service.
        for u in [HELPER, EDGE] {
            if new_units.contains_key(u) && !masked.contains(u) {
                self.sd.restart(u)?;
            }
        }
        for u in &changed {
            if [HELPER, EDGE, UPDATE_SERVICE].contains(&u.as_str()) || added.contains(&u) {
                continue;
            }
            if is_running(&self.sd.is_active(u)?) {
                self.sd.restart(u)?;
            }
        }
        for u in enabled_added {
            if ![HELPER, EDGE, UPDATE_SERVICE].contains(&u.as_str()) {
                self.sd.start(u)?;
            }
        }
        Ok(())
    }

    /// A previous update to the same version cannot confirm this attempt.
    fn wait_ready(&self, data: &Dir, version: &str, deadline: Duration) -> bool {
        let start = self.sys.monotonic();
        let reported = || {
            data.read_bounded(READY_FILE, 1024, true)
                .ok()
                .and_then(|bytes| parse_ready_version(&bytes))
                .is_some_and(|r| r.result_id == self.result_id && r.ready_version == version)
        };
        loop {
            // A dead process leaves its report during RestartSec. A replacement
            // clears it before notifying systemd, so re-read after the active check.
            if reported() && self.sd.is_active(EDGE).is_ok_and(|s| s == "active") && reported() {
                return true;
            }
            if self.sys.monotonic().saturating_sub(start) >= deadline {
                return false;
            }
            self.sys.sleep(READY_POLL);
        }
    }

    /// Rolls back after a failure past the snapshot, then records the outcome.
    fn roll_back_and_finish(
        &self,
        snap: &Snapshot,
        failed_stage: &'static str,
        why: &str,
        pending: &PendingFile,
    ) -> Result<RunEnd> {
        log(&format!(
            "update to {} failed at stage {failed_stage}: {why}; rolling back",
            snap.manifest.version
        ));
        let (request_id, version) = (snap.manifest.request_id.clone(), snap.manifest.version.clone());
        let transfer_id = nonzero_transfer(snap.manifest.transfer_id);
        // Counted as `recover` does, in case this run is cut off before its result, which settles it.
        if self.is_current(&version) == Some(true) {
            self.count_interruption(&snap.manifest);
        }
        match self.roll_back(snap, true) {
            Ok(()) => {
                let r = self.write_result(
                    &self.result_id,
                    Outcome::Failed,
                    Some(failed_stage),
                    request_id,
                    transfer_id,
                    version,
                );
                self.delete_pending(Some(pending))?;
                if let Err(e) = self.forget_snapshot(snap) {
                    log(&e.to_string());
                }
                Ok(RunEnd::Result(r))
            }
            Err(e) => {
                log(&format!(
                    "rollback failed: {e}; keeping {} for the next run",
                    snapshot::NAME
                ));
                let r = self.write_result(
                    &self.result_id,
                    Outcome::Failed,
                    Some(stage::ROLLBACK),
                    request_id,
                    transfer_id,
                    version,
                );
                self.delete_pending(Some(pending))?;
                Ok(RunEnd::Result(r))
            }
        }
    }

    /// After a completed rollback: delete the snapshot and a version directory the run created.
    fn forget_snapshot(&self, snap: &Snapshot) -> Result<()> {
        snapshot::delete(&self.bin, self.sys).with_context(|| format!("can't delete {}", snapshot::NAME))?;
        let m = &snap.manifest;
        if m.created_version_dir
            && is_release_version(&m.version)
            && self.is_current(&m.version) == Some(false)
            && let Err(e) = self.bin.remove(&m.version)
        {
            log(&format!("can't delete bin/{}: {e}", m.version));
        }
        Ok(())
    }

    /// A finished run may still have its boot trigger. Retire only its own
    /// request before dropping the snapshot that identifies this result. After a success the version
    /// directory is the installed release and stays.
    fn finish_recorded(&self, snap: &Snapshot, outcome: Outcome) -> Result<Option<RunEnd>> {
        let m = &snap.manifest;
        let Some(data) = self.open_data() else {
            crate::bail!("can't check whether the finished request is still pending");
        };
        let pending = read_pending(&data);
        if let PendingState::Unreadable(e) = &pending.state {
            crate::bail!("can't check pending.json: {e}");
        }
        let duplicate = matches!(&pending.state, PendingState::Valid(p)
            if p.transfer_id == m.transfer_id && p.request_id == m.request_id && p.version == m.version);
        if duplicate {
            self.delete_pending(Some(&pending))?;
        } else if let Some(dir) = &pending.dir {
            // The previous unlink may have succeeded but failed to sync.
            dir.sync().context("can't sync the request directory")?;
        }
        if outcome == Outcome::Ok {
            snapshot::delete(&self.bin, self.sys)
                .with_context(|| format!("can't delete {}", snapshot::NAME))?;
        } else {
            self.forget_snapshot(snap)?;
        }
        Ok(duplicate.then_some(RunEnd::Duplicate))
    }

    fn recover(&self, snap: &Snapshot, existing: &[UpdateResult]) -> Result<Option<RunEnd>> {
        let m = &snap.manifest;
        let recorded = existing.iter().find(|r| r.result_id == m.result_id);
        if let Some(r) = recorded
            && (r.outcome == Outcome::Ok || r.stage.as_deref() != Some(stage::ROLLBACK))
        {
            // That run wrote its final result (success, or a completed rollback) and only the
            // snapshot delete didn't happen: rolling back now would undo a finished update.
            log(&format!(
                "{} belongs to a finished run ({}); deleting it",
                snapshot::NAME,
                r.result_id
            ));
            self.settle_interruptions(r);
            return self.finish_recorded(snap, r.outcome);
        }
        let same_boot = self.sys.boot_id().map(|b| b == m.boot_id).unwrap_or(false);
        log(&format!(
            "recovering from an interrupted update to {}{}",
            m.version,
            if same_boot {
                ""
            } else {
                " (recorded in another boot)"
            }
        ));
        // Counted before the link goes back: afterwards nothing shows the switch took place.
        let switched = match recorded {
            None => self.is_current(&m.version),
            Some(_) => Some(false),
        };
        let mut counted = match switched {
            Some(true) => self.count_interruption(m),
            Some(false) => true,
            None => false,
        };
        if let Err(e) = self.roll_back(snap, same_boot) {
            // Report the interrupted run once under its saved ID. A waiting
            // request may belong to a different transfer and must survive.
            if recorded.is_none() {
                self.write_result(
                    &m.result_id,
                    Outcome::Failed,
                    Some(stage::ROLLBACK),
                    m.request_id.clone(),
                    nonzero_transfer(m.transfer_id),
                    m.version.clone(),
                );
            }
            crate::bail!("still restoring from {}: {e}", snapshot::NAME);
        }
        if let Some(r) = recorded {
            self.settle_interruptions(r);
            return self.finish_recorded(snap, r.outcome);
        }
        if !counted && switched == Some(true) {
            counted = self.count_interruption(m);
        }
        if !counted {
            *self.uncounted.borrow_mut() = Some(m.version.clone());
        }
        // While that can't be read, the previous release is back and no new attempt starts.
        if matches!(self.interrupted_too_often(&m.version), Ok(true)) {
            // Under the interrupted run's ID, so a crash from here on finds that run finished.
            let r = self.write_result(
                &m.result_id,
                Outcome::Failed,
                Some(stage::INTERRUPTED),
                m.request_id.clone(),
                nonzero_transfer(m.transfer_id),
                m.version.clone(),
            );
            if self.unrecorded.get() {
                // The count and the request stay, so the next run blocks the release without
                // another rollback.
                self.forget_snapshot(snap)?;
                return Ok(Some(RunEnd::Result(r)));
            }
            return Ok(self.finish_recorded(snap, r.outcome)?.map(|_| RunEnd::Result(r)));
        }
        // Return the interrupted run's own directory to staging. A retry
        // can reuse its files without leaving a damaged release published.
        if m.created_version_dir
            && is_release_version(&m.version)
            && self.is_current(&m.version) == Some(false)
            && self.open_data().is_some_and(|data| {
                matches!(read_pending(&data).state, PendingState::Valid(p)
                    if p.request_id == m.request_id && p.version == m.version)
            })
        {
            release::restage(&self.bin, &m.version).context("can't return interrupted release to staging")?;
        }
        self.forget_snapshot(snap)?;
        Ok(None)
    }

    /// None if the file is missing or damaged; a failed read is an error, as the count may still be there.
    fn read_interrupted(&self) -> Result<Interrupted> {
        self.sd.retry(&format!("read {INTERRUPTED_FILE}"), || {
            match self.bin.read_bounded(INTERRUPTED_FILE, 4096, false) {
                Ok(bytes) => Ok(serde_json::from_slice(&bytes).unwrap_or_default()),
                Err(ReadError::Io(e)) => Err(e.into()),
                Err(_) => Ok(Interrupted::default()),
            }
        })
    }

    /// The stage and reason that `version` must not be tried now: the administrator's setting, or the
    /// attempts that were cut off.
    fn held_back(&self, version: &str) -> Option<(&'static str, String)> {
        if !self.settings.updates_enabled {
            let why = format!("updates_enabled is false in {}", self.layout.edge_json);
            return Some((stage::PENDING, why));
        }
        if self.uncounted.borrow().as_deref() == Some(version) {
            return Some((stage::STAGE, "can't count the interrupted attempt".into()));
        }
        match self.interrupted_too_often(version) {
            Ok(false) => None,
            // Recovery couldn't record the block.
            Ok(true) => Some((
                stage::INTERRUPTED,
                format!("{MAX_INTERRUPTED} attempts to install {version} were cut off after the switch"),
            )),
            // Another attempt might be one too many.
            Err(e) => Some((stage::STAGE, format!("can't read {INTERRUPTED_FILE}: {e}"))),
        }
    }

    fn interrupted_too_often(&self, version: &str) -> Result<bool> {
        let i = self.read_interrupted()?;
        Ok(i.version == version && i.runs.len() >= MAX_INTERRUPTED)
    }

    /// Records that the run of `m` was cut off after the switch, and returns whether that is recorded. A
    /// failed read or write is no error: restoring the previous release matters more than the count.
    fn count_interruption(&self, m: &Manifest) -> bool {
        let mut i = match self.read_interrupted() {
            Ok(i) => i,
            Err(e) => {
                log(&format!("can't count the interrupted update: {e}"));
                return false;
            }
        };
        if i.version != m.version {
            i = Interrupted {
                version: m.version.clone(),
                runs: Vec::new(),
            };
        }
        if i.runs.contains(&m.result_id) {
            return true;
        }
        i.runs.push(m.result_id.clone());
        let written = self.sd.retry(&format!("write {INTERRUPTED_FILE}"), || {
            let bytes = serde_json::to_vec(&i).map_err(std::io::Error::other)?;
            self.bin
                .write_atomic(self.sys, INTERRUPTED_FILE, &bytes, 0o600, (0, 0))
                .map_err(Into::into)
        });
        if let Err(e) = &written {
            log(&format!("can't count the interrupted update: {e}"));
        }
        written.is_ok()
    }

    /// Forgets interruptions once `r` settles them: that release installed or is blocked, or
    /// another release was tried. A retryable failure of the same release keeps them.
    fn settle_interruptions(&self, r: &UpdateResult) {
        let another =
            || !r.version.is_empty() && self.read_interrupted().is_ok_and(|i| i.version != r.version);
        if (r.outcome == Outcome::Ok
            || api::blocks_reinstall(r.outcome, r.stage.as_deref(), &r.version)
            || another())
            && let Err(e) = self.bin.remove(INTERRUPTED_FILE)
        {
            log(&format!("can't remove {INTERRUPTED_FILE}: {e}"));
        }
    }

    /// Retry each step with backoff. Restore as much as possible, but never
    /// restart a failed candidate if the link could not be switched back.
    fn roll_back(&self, snap: &Snapshot, same_boot: bool) -> std::result::Result<(), String> {
        self.restore_pending.set(true);
        let m = &snap.manifest;
        let mut failures: Vec<String> = Vec::new();
        let mut step = |what: String, r: Result<()>| {
            if let Err(e) = r {
                failures.push(format!("{what}: {e}"));
            }
        };
        let unit_dir = match units::open_unit_dir(self.root) {
            Ok(d) => d,
            Err(e) => return Err(format!("can't open the unit directory: {e}")),
        };
        // Active states hold only for the boot they were recorded in.
        let active = |name: &str| {
            m.units
                .get(name)
                .is_some_and(|u| u.active || (!same_boot && u.enabled))
        };
        let is_mask = |name: &str| snap.files.get(name).is_some_and(Installed::is_mask);
        let sd = &self.sd;

        // Stop, disable and delete each unit the snapshot doesn't hold (one the update added),
        // even when stopping it fails. As below, a unit that isn't running gets no stop, since a
        // stop also stops the units that require it.
        let now = match units::scan_installed(&unit_dir) {
            Ok(n) => n,
            Err(e) => {
                step("scan the unit directory".into(), Err(e));
                BTreeMap::new()
            }
        };
        for (name, entry) in &now {
            if snap.files.contains_key(name) || entry.is_mask() || name == UPDATE_SERVICE {
                continue;
            }
            step(
                format!("stop {name}"),
                sd.retry(&format!("stop {name}"), || {
                    if is_running(&sd.is_active(name)?) {
                        sd.stop(name)
                    } else {
                        Ok(())
                    }
                }),
            );
            step(
                format!("disable {name}"),
                sd.retry(&format!("disable {name}"), || sd.disable(name)),
            );
            step(
                format!("delete {name}"),
                sd.retry(&format!("delete {name}"), || {
                    unit_dir.remove(name).map(|_| ()).map_err(Into::into)
                }),
            );
        }

        // Put back the saved unit files byte for byte, then reload.
        for (name, saved) in &snap.files {
            if now.get(name) == Some(saved) {
                continue;
            }
            step(
                format!("restore {name}"),
                sd.retry(&format!("restore {name}"), || {
                    match saved {
                        Installed::File(b) => unit_dir.write_atomic(self.sys, name, b, 0o644, (0, 0)),
                        Installed::Symlink(t) => unit_dir.symlink_atomic(self.sys, name, t),
                    }
                    .map_err(Into::into)
                }),
            );
        }
        step(
            "daemon-reload".into(),
            sd.retry("daemon-reload", || sd.daemon_reload()),
        );

        // Re-enable every unit recorded as enabled, so its links are exactly what its restored
        // [Install] section names. A unit recorded as not enabled is left as it is.
        for (name, u) in &m.units {
            if u.enabled {
                step(
                    format!("reenable {name}"),
                    sd.retry(&format!("reenable {name}"), || sd.reenable(name)),
                );
            }
        }

        // Stop each unit recorded as not active that is running now, except the helper, the edge
        // and its own service. A unit that isn't running gets no stop.
        for name in m.units.keys() {
            if active(name) || [HELPER, EDGE, UPDATE_SERVICE].contains(&name.as_str()) || is_mask(name) {
                continue;
            }
            step(
                format!("stop {name}"),
                sd.retry(&format!("stop {name}"), || {
                    if is_running(&sd.is_active(name)?) {
                        sd.stop(name)
                    } else {
                        Ok(())
                    }
                }),
            );
        }

        // Point bin/current back, then restart the helper, the edge, and every other unit
        // recorded as active except its own service.
        if let Some(cur) = &m.current
            && !cur.is_empty()
            && !cur.contains('/')
            && cur != "."
            && cur != ".."
        {
            sd.retry("point bin/current back", || {
                if read_current(&self.bin).is_ok_and(|c| c.as_ref() == Some(cur)) {
                    return Ok(());
                }
                self.bin
                    .symlink_atomic(self.sys, CURRENT, Path::new(cur))
                    .map_err(Into::into)
            })
            .map_err(|e| format!("can't restore bin/current: {e}"))?;
        }
        self.restore_pending.set(false);
        for u in [HELPER, EDGE] {
            if !m.units.contains_key(u) || is_mask(u) {
                continue;
            }
            // A runtime mask lives outside the snapshot and expires on reboot.
            if sd.is_enabled(u).is_ok_and(|state| state.starts_with("masked")) {
                continue;
            }
            let restart = sd.retry(&format!("restart {u}"), || sd.restart(u));
            if restart.is_err() {
                self.restore_pending.set(true);
            }
            step(format!("restart {u}"), restart);
        }
        for name in m.units.keys() {
            if [HELPER, EDGE, UPDATE_SERVICE].contains(&name.as_str()) || !active(name) || is_mask(name) {
                continue;
            }
            step(
                format!("restart {name}"),
                sd.retry(&format!("restart {name}"), || sd.restart(name)),
            );
        }
        drop(step);
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    /// Writes `bin/update-result.json` (`root:picket`, 0640), preserving earlier results in its
    /// bounded `previous` list and retrying with backoff. If the write still fails, keep
    /// `pending.json` and exit non-zero. On the next run a snapshot without a matching result
    /// triggers rollback before the updater tries the pending request again.
    fn write_result(
        &self,
        result_id: &str,
        outcome: Outcome,
        failed_stage: Option<&str>,
        request_id: Option<String>,
        transfer_id: Option<u64>,
        version: String,
    ) -> UpdateResult {
        let r = UpdateResult {
            result_id: result_id.to_owned(),
            request_id,
            transfer_id,
            outcome,
            stage: failed_stage.map(String::from),
            version,
            at: api::format_rfc3339_micros(self.sys.now()),
        };
        let written = self.sd.retry(&format!("write {}", result::NAME), || {
            let file = result::append(result::read_all(&self.bin)?, r.clone());
            result::write_file(&self.bin, self.sys, &file, self.gid).map_err(Into::into)
        });
        match written {
            Ok(()) => {
                log(&format!(
                    "result {}: {:?}{} for {:?}",
                    r.result_id,
                    r.outcome,
                    r.stage
                        .as_deref()
                        .map(|s| format!(" at stage {s}"))
                        .unwrap_or_default(),
                    r.version
                ));
                self.settle_interruptions(&r);
            }
            Err(e) => {
                log(&format!(
                    "can't write {}: {e}; keeping pending.json so a later run records the outcome",
                    result::NAME
                ));
                self.unrecorded.set(true);
            }
        }
        r
    }

    /// Records the result and ends the request.
    fn finish(
        &self,
        pending: &PendingFile,
        outcome: Outcome,
        failed_stage: Option<&str>,
        request_id: Option<String>,
        version: String,
    ) -> Result<RunEnd> {
        let r = self.write_result(
            &self.result_id,
            outcome,
            failed_stage,
            request_id,
            pending.transfer_id(),
            version,
        );
        self.delete_pending(Some(pending))?;
        Ok(RunEnd::Result(r))
    }

    /// Keep the boot trigger until the result is durable and rollback has
    /// restored the services. Delete only the entry this run read, then sync it.
    fn delete_pending(&self, pending: Option<&PendingFile>) -> Result<()> {
        if self.unrecorded.get() || self.restore_pending.get() {
            return Ok(());
        }
        let Some(PendingFile {
            dir: Some(dir),
            entry: Some((name, ident)),
            ..
        }) = pending
        else {
            return Ok(());
        };
        let path = dir.logical_at(name);
        match dir
            .lstat(name)
            .with_context(|| format!("can't inspect {}", path.display()))?
        {
            Some(meta) if (meta.dev(), meta.ino()) == *ident => {
                dir.remove(name)
                    .with_context(|| format!("can't delete {}", path.display()))?;
            }
            Some(_) => log(&format!(
                "{} was replaced during the run; leaving it for the next run",
                path.display()
            )),
            None => {}
        }
        dir.sync().context("can't sync the request directory")
    }
}

/// The version `bin/current` points at: a link to `<version>` (as the updater writes it) or to
/// `<bin>/<version>`. Anything else (a link elsewhere, even to a directory of that name, a name
/// that isn't a version, or nothing) is `None`, so `install` repairs it rather than trusting it. An
/// entry that can't be read as a link is an error: which version is active is unknown then.
pub fn read_current(bin: &Dir) -> std::io::Result<Option<String>> {
    let Some(target) = bin.read_link(CURRENT)? else {
        return Ok(None);
    };
    let parent_ok = match target.parent() {
        None => true,
        Some(p) => p.as_os_str().is_empty() || p == bin.logical(),
    };
    Ok(target
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| parent_ok && is_release_version(name))
        .map(String::from))
}

/// Reads `<data_dir>/releases/pending.json` (untrusted) without following links.
fn read_pending(data: &Dir) -> PendingFile {
    let releases = match data.subdir("releases") {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return PendingFile {
                dir: None,
                entry: None,
                state: PendingState::Missing,
            };
        }
        Err(e) if is_link_or_not_dir(&e) => {
            // Something the path unit may see through: remove it so it can't trigger forever.
            let entry = data
                .lstat("releases")
                .ok()
                .flatten()
                .map(|m| ("releases".to_string(), (m.dev(), m.ino())));
            return PendingFile {
                dir: data.try_clone().ok(),
                entry,
                state: PendingState::BadReleases,
            };
        }
        Err(e) => {
            return PendingFile {
                dir: None,
                entry: None,
                state: PendingState::Unreadable(format!("can't open releases: {e}")),
            };
        }
    };
    let name = "pending.json";
    let meta = match releases.lstat(name) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return PendingFile {
                dir: Some(releases),
                entry: None,
                state: PendingState::Missing,
            };
        }
        Err(e) => {
            return PendingFile {
                dir: Some(releases),
                entry: None,
                state: PendingState::Unreadable(e.to_string()),
            };
        }
    };
    let entry = Some((name.to_string(), (meta.dev(), meta.ino())));
    if !meta.file_type().is_file() {
        return PendingFile {
            dir: Some(releases),
            entry,
            state: PendingState::NotRegular,
        };
    }
    let state = match releases.read_bounded(name, PENDING_MAX, true) {
        Ok(bytes) => parse_pending(&bytes),
        Err(ReadError::NotRegular) => PendingState::NotRegular,
        Err(ReadError::Io(e)) => PendingState::Unreadable(e.to_string()),
        Err(e) => PendingState::Invalid(e.to_string()),
    };
    PendingFile {
        dir: Some(releases),
        entry,
        state,
    }
}

/// Parses `pending.json`. Public for the fuzz target.
pub fn parse_pending_bytes(bytes: &[u8]) -> std::result::Result<Pending, String> {
    let p: Pending = serde_json::from_slice(bytes).map_err(|e| {
        let mut why = crate::printable(&e.to_string());
        why.truncate(why.floor_char_boundary(PARSE_ERROR_MAX));
        why
    })?;
    if p.version.len() > VERSION_MAX {
        return Err(format!("version longer than {VERSION_MAX} bytes"));
    }
    if p.request_id.as_ref().is_some_and(|id| id.len() > REQUEST_ID_MAX) {
        return Err(format!("request_id longer than {REQUEST_ID_MAX} bytes"));
    }
    // The id is logged as written: a newline in it would forge a log line of the root updater.
    if p.request_id
        .as_ref()
        .is_some_and(|id| id.chars().any(char::is_control))
    {
        return Err("request_id holds a control character".into());
    }
    Ok(p)
}

fn parse_pending(bytes: &[u8]) -> PendingState {
    match parse_pending_bytes(bytes) {
        Ok(p) => PendingState::Valid(p),
        Err(e) => PendingState::Invalid(e),
    }
}

#[derive(serde::Serialize, Deserialize)]
pub struct StateReady {
    pub result_id: String,
    pub ready_version: String,
}

/// Parse the candidate's bounded readiness report. Public for the fuzz target.
pub fn parse_ready_version(bytes: &[u8]) -> Option<StateReady> {
    serde_json::from_slice(bytes).ok()
}
