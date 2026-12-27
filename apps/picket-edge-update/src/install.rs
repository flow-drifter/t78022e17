//! `picket-edge-update install [--force]`, run by hand as root: install
//! or repair binaries, accounts, directories and units (edge-unifi.md §2 steps 1–6). Each step
//! changes only what differs, so a second run changes and restarts nothing, and a re-run
//! repairs deleted or edited units.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Seek, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::accounts::{self, HELPER_GID, HELPER_UID, PICKET_GID, PICKET_UID};
use crate::api::{self, DIAG_LOOSE_BITS, Outcome, UpdateResult, compare_versions, is_release_version};
use crate::error::{Context, Error, Result};
use crate::fsx::{self, Dir, ReadError, Root, is_link_or_not_dir};
use crate::hostinfo;
use crate::lock::{self, LOCK_WAIT, LockError};
use crate::platform::{
    LAYOUT, Layout, Purpose, SSD_ID, Settings, SsdMount, UNIT_DIR, check_host, check_root_only,
    check_ssd_dir, check_ssd_mount_point, load_settings, open_ssd_parent, ssd_recorded_in,
    unmounted_ssd_mount_state,
};
use crate::release::{BINARIES, INSTALLED_MODE};
use crate::result;
use crate::snapshot;
use crate::system::System;
use crate::systemd::Systemd;
use crate::units::{self, EDGE, HELPER, UPDATE_PATH, UPDATE_SERVICE};
use crate::update::{CURRENT, INTERRUPTED_FILE, read_current};

/// What to install.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// `--force`: install over a newer `bin/current` (a manual downgrade).
    pub force: bool,
    /// Logical path under `root` holding the four binaries: the unpacked tarball, or
    /// `bin/<version>/` itself when re-run from `bin/current`.
    pub src_dir: PathBuf,
    /// The version being installed: this binary's.
    pub version: String,
}

/// What `install` did, for the operator.
#[derive(Clone, Debug, Default)]
pub struct InstallReport {
    pub version: String,
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
}

const BINARY_MAX: u64 = 256 * 1024 * 1024;
const ID_MAX: u64 = 256;
pub const SSD_MARKER: &str = ".picket-ssd";

/// Runs `install`.
pub fn install(root: &Root, sys: &dyn System, opts: &InstallOptions) -> Result<InstallReport> {
    // Step 1: root, under systemd.
    if !sys.is_root() {
        crate::bail!("install must run as root");
    }
    if !sys.booted_with_systemd() {
        crate::bail!("install needs a system booted with systemd");
    }
    if !is_release_version(&opts.version) {
        crate::bail!("{:?} isn't a release version", opts.version);
    }
    let mut source = open_source(root, sys, &opts.src_dir)?;
    check_host(root)?;
    let layout = LAYOUT;
    // Read before the lock, which lives in bin/ (created below if missing), so a bad edge.json
    // is refused before anything changes. Nothing writes edge.json under the lock, so reading it
    // first races with no update or install.
    let mut settings = load_settings(root, &layout, sys, Purpose::Install, None)?;
    let mut rep = InstallReport {
        version: opts.version.clone(),
        ..Default::default()
    };
    check_unifi(root, sys, &mut rep);

    // The lock lives in bin/, so the install and bin directories are created first if missing;
    // an existing one is repaired only once the lock is held, so an install that times out
    // waiting changes nothing.
    let install_dir = ensure_path(root, sys, layout.install_dir, (0, 0), 0o755, false)?;
    let (bin, _) = ensure_dir(&install_dir, sys, "bin", (0, 0), 0o755, false)?;
    let _lock = lock::acquire(&bin, sys, LOCK_WAIT).map_err(|e| match e {
        LockError::Timeout => Error::msg(format!(
            "an update holds {}/.lock and didn't finish within {} s; nothing was changed, try again later",
            layout.bin_dir,
            LOCK_WAIT.as_secs()
        )),
        LockError::Io(e) => Error::msg(format!("can't take {}/.lock: {e}", layout.bin_dir)),
    })?;
    for d in [&install_dir, &bin] {
        fix_meta(sys, d.file(), d.logical(), (0, 0), 0o755, &mut rep)?;
    }
    // Read bin/current again now that the lock is held. One that can't be read is written anew, and
    // no version is deleted.
    let current = read_current(&bin).ok().flatten();
    // Temporary files a run cut short left behind.
    fsx::remove_temp_files(&bin, ".");
    if let Ok(d) = bin.subdir(&opts.version) {
        fsx::remove_temp_files(&d, ".");
    }
    if let Some(cur) = &current
        && compare_versions(cur, &opts.version) == Some(std::cmp::Ordering::Greater)
        && !opts.force
    {
        crate::bail!(
            "bin/current is {cur}, newer than {}; use --force to downgrade",
            opts.version
        );
    }

    // The parents of the directories created below are checked before a release is selected,
    // so a refusal leaves bin/current, which the running units start from, as it was.
    for dir in [layout.config_dir, settings.data_dir.as_str(), layout.helper_dir] {
        if let Some(parent) = Path::new(dir).parent() {
            open_root_only(root, sys, parent)?;
        }
    }
    let unit_dir = open_unit_dir_for_install(root, sys)?;
    fsx::remove_temp_files(&unit_dir, ".picket-");

    // Confirm the service group before granting it access or switching bin/current.
    let config = ensure_path(root, sys, layout.config_dir, (0, 0), 0o750, false)?;
    let conf_changed = write_if_different(
        &config,
        sys,
        "sysusers.conf",
        accounts::SYSUSERS_CONF.as_bytes(),
        0o644,
        (0, 0),
    )?;
    if conf_changed {
        rep.actions
            .push(format!("wrote {}/sysusers.conf", layout.config_dir));
    }
    if conf_changed || accounts::verify(root).is_err() {
        let conf = root.real(accounts::conf_path(layout.config_dir));
        let out = sys.sysusers(&conf).context("can't run systemd-sysusers")?;
        if !out.success() {
            crate::bail!("systemd-sysusers failed: {}", out.stderr.trim());
        }
        rep.actions.push("ran systemd-sysusers".into());
    }
    accounts::verify(root).map_err(|e| {
        Error::msg(format!(
            "the accounts aren't as {}/sysusers.conf declares them: {e}. Free those names and IDs, then re-run install",
            layout.config_dir
        ))
    })?;

    let mut owed = Owed::read(&bin, units::render(&settings).into_keys(), &mut rep);

    // Record the restarts we owe before copying any binary or switching bin/current.
    let differing = binaries_differing(&bin, &mut source, current.as_deref())?;
    owed.add(&bin, sys, differing.iter().map(ToString::to_string), [])?;
    copy_binaries(&bin, sys, &mut source, &opts.version, &mut rep)?;
    if current.as_deref() != Some(opts.version.as_str()) {
        bin.symlink_atomic(sys, CURRENT, Path::new(&opts.version))
            .context("can't point bin/current")?;
        rep.actions.push(format!("bin/current -> {}", opts.version));
        // Installing by hand settles attempts that were cut off.
        if let Err(e) = bin.remove(INTERRUPTED_FILE) {
            rep.warnings
                .push(format!("can't delete {}/{INTERRUPTED_FILE}: {e}", layout.bin_dir));
        }
        // Only the current and previous versions are kept; with no valid previous link there
        // is no previous version to tell apart, so nothing is deleted.
        if let Some(c) = &current {
            let (deleted, failed) = prune(&bin, &[opts.version.as_str(), c]);
            rep.actions.extend(deleted);
            rep.warnings.extend(failed);
        }
    }

    // Step 4: directories and ownership.
    fix_meta(
        sys,
        config.file(),
        config.logical(),
        (0, PICKET_GID),
        0o750,
        &mut rep,
    )?;
    match fix_file(&config, sys, "edge.json", (0, PICKET_GID), 0o640, &mut rep) {
        Ok(true) => {}
        // install never writes it (edge-unifi.md §2 step 4); say who does.
        Ok(false) => rep.warnings.push(format!(
            "{} doesn't exist yet: run `/data/picket/bin/current/picket-edge setup` as root to \
             write it. Until then the units use the default data_dir and the gateway's SSD if it has one. \
             `/data/picket/bin/current/picket-edge setup --ssd-dir <path>` sets another SSD directory; \
             re-run install if you set either",
            layout.edge_json
        )),
        Err(e) => rep
            .warnings
            .push(format!("{}: {e}; left alone", layout.edge_json)),
    }
    let data = ensure_path(
        root,
        sys,
        &settings.data_dir,
        (PICKET_UID, PICKET_GID),
        0o750,
        false,
    )?;
    warn_foreign_data_dir(sys, &data, &mut rep)?;
    ensure_path(
        root,
        sys,
        layout.helper_dir,
        (HELPER_UID, HELPER_GID),
        0o700,
        false,
    )?;
    settings.ssd_mount = ssd(root, sys, &layout, &settings, &data, &mut rep);

    // Step 5: units.
    let changed_units = write_units(root, sys, &settings, &bin, &unit_dir, &mut owed, &mut rep)?;

    // Step 6: start and restart, including what a run cut short owed.
    let owed_bins: BTreeSet<&'static str> = BINARIES
        .into_iter()
        .filter(|b| owed.binaries.contains(*b))
        .collect();
    start_units(sys, &settings, &changed_units, &owed_bins, &mut rep)?;
    if let Err(e) = bin
        .remove(OWED)
        .and_then(|removed| if removed { bin.sync() } else { Ok(()) })
    {
        rep.warnings.push(format!(
            "can't delete {}/{OWED}: {e}; the next install restarts its units again",
            layout.bin_dir
        ));
    }
    settle_failed_update(&bin, sys, &mut rep);
    Ok(rep)
}

/// Records this install as a success if the last recorded update failed and it settles that: core
/// keeps the alert for a failed update open until a later result is good. An older release settles
/// nothing, as the one that failed still isn't installed.
fn settle_failed_update(bin: &Dir, sys: &dyn System, rep: &mut InstallReport) {
    let results = match result::read_all(bin) {
        Ok(results) => results,
        Err(e) => {
            rep.warnings.push(format!(
                "can't read {}/{}: {e}; a failed update stays reported until install is run again",
                LAYOUT.bin_dir,
                result::NAME
            ));
            return;
        }
    };
    let Some(last) = results.last() else { return };
    // A failure that names no release blocks none.
    let settles = last.version.is_empty()
        || compare_versions(&last.version, &rep.version).is_some_and(std::cmp::Ordering::is_le);
    if last.outcome != Outcome::Failed || !settles {
        return;
    }
    let written = sys.random_u64().and_then(|id| {
        let ok = UpdateResult {
            result_id: format!("{id:016x}"),
            outcome: Outcome::Ok,
            version: rep.version.clone(),
            at: api::format_rfc3339_micros(sys.now()),
            ..Default::default()
        };
        result::write_file(bin, sys, &result::append(results, ok), PICKET_GID)
    });
    match written {
        Ok(()) => rep
            .actions
            .push("recorded the install, which settles the failed update".into()),
        Err(e) => rep.warnings.push(format!(
            "can't write {}/{}: {e}; the failed update stays reported until install is run again",
            LAYOUT.bin_dir,
            result::NAME
        )),
    }
}

/// `bin/.install-owed`: the restarts an `install` owes running units, recorded before the step
/// that creates them (copying a binary, which the switch makes current, writing or retiring a
/// unit, or deleting an unfinished update's snapshot) and deleted once step 6 has made them. A run
/// cut short (a crash, a failed restart, a refusal after the switch) leaves them to the re-run,
/// which would otherwise find binaries and units already right and restart nothing while the old
/// processes run on.
pub const OWED: &str = ".install-owed";
const OWED_MAX: u64 = 64 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Owed {
    /// Binaries whose units restart.
    #[serde(default)]
    binaries: BTreeSet<String>,
    /// Unit files written or retired: reload, then re-enable and restart those still listed.
    #[serde(default)]
    units: BTreeSet<String>,
}

impl Owed {
    /// What a run cut short left. A file that can't be read owes every binary and unit.
    fn read(bin: &Dir, all_units: impl Iterator<Item = String>, rep: &mut InstallReport) -> Owed {
        let why = match bin.read_bounded(OWED, OWED_MAX, true) {
            Err(ReadError::Missing) => return Owed::default(),
            Ok(b) => match serde_json::from_slice(&b) {
                Ok(o) => return o,
                Err(e) => e.to_string(),
            },
            Err(e) => e.to_string(),
        };
        rep.warnings.push(format!(
            "{}: {why}; restarting every unit",
            bin.logical_at(OWED).display()
        ));
        Owed {
            binaries: BINARIES.iter().map(|b| b.to_string()).collect(),
            units: all_units.collect(),
        }
    }

    /// Adds to what is owed and writes it down (root:root 0600) before the caller acts.
    fn add(
        &mut self,
        bin: &Dir,
        sys: &dyn System,
        binaries: impl IntoIterator<Item = String>,
        units: impl IntoIterator<Item = String>,
    ) -> Result<()> {
        let before = (self.binaries.len(), self.units.len());
        self.binaries.extend(binaries);
        self.units.extend(units);
        if (self.binaries.len(), self.units.len()) != before {
            let bytes = serde_json::to_vec(self).map_err(|e| Error::msg(e.to_string()))?;
            bin.write_atomic(sys, OWED, &bytes, 0o600, (0, 0))
                .with_context(|| format!("can't write {}", bin.logical_at(OWED).display()))?;
        }
        Ok(())
    }
}

/// The release's four binaries, opened before anything changes, from a directory nobody but
/// root can change, and never through a link. Otherwise picket-edge could swap in its own
/// picket-edge-update (say the tarball was unpacked in its `releases/<version>/`) for the next
/// update to run as root. Every directory from `root`'s `/` to `src_dir` (and through any symlink
/// target along the way) must be root's and writable by root alone, or sticky like `/tmp`; each
/// binary root's and writable by root alone.
struct Source {
    files: Vec<(&'static str, File)>,
}

fn open_source(root: &Root, sys: &dyn System, src_dir: &Path) -> Result<Source> {
    let advice = "install copies the binaries only from a directory nobody but root can change: \
                  unpack the tarball as root into a new directory such as /root/picket-edge \
                  (with `tar --no-same-owner`) and run install from there";
    let dir = fsx::resolve_existing_dir_checked(root, src_dir, &mut |d| {
        let meta = d.metadata()?;
        check_root_only(sys, &meta, d.logical(), true)
            .map_err(|why| std::io::Error::other(format!("{why}; {advice}")))
    })
    .with_context(|| format!("can't open {}", src_dir.display()))?;
    let mut files = Vec::new();
    for b in BINARIES {
        let path = dir.logical_at(b);
        let (file, meta) = dir
            .open_regular(b)
            .map_err(|e| Error::msg(format!("can't open {}: {e}", path.display())))?;
        if meta.len() > BINARY_MAX {
            crate::bail!("{} is larger than {BINARY_MAX} bytes", path.display());
        }
        check_root_only(sys, &meta, &path, false).map_err(|why| Error::msg(format!("{why}; {advice}")))?;
        files.push((b, file));
    }
    Ok(Source { files })
}

fn check_unifi(root: &Root, sys: &dyn System, rep: &mut InstallReport) {
    match sys.device_model() {
        Ok(m) if m == hostinfo::EXPECTED_MODEL => {}
        Ok(m) => rep.warnings.push(format!(
            "this is a {m:?}, not a {}; carrying on",
            hostinfo::EXPECTED_MODEL
        )),
        Err(e) => rep
            .warnings
            .push(format!("can't read the device model: {e}; carrying on")),
    }
    let version = Dir::open_follow(root, "/usr/lib")
        .ok()
        .and_then(|d| d.read_bounded("version", 4096, false).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned());
    if let Some(w) = hostinfo::firmware_warning(version.as_deref(), &hostinfo::firmware_minimums()) {
        rep.warnings.push(format!("{w}; carrying on"));
    }
}

/// The binaries that differ from the ones `bin/current` holds: their units restart.
fn binaries_differing(
    bin: &Dir,
    source: &mut Source,
    current: Option<&str>,
) -> Result<BTreeSet<&'static str>> {
    let cur_dir = current.and_then(|c| bin.subdir(c).ok());
    let mut differing = BTreeSet::new();
    for (b, src) in &mut source.files {
        src.rewind()?;
        let same = match cur_dir.as_ref().map(|d| d.open_regular(b)) {
            Some(Ok((mut f, _))) => fsx::same_contents(&mut f, src)?,
            _ => false,
        };
        if !same {
            differing.insert(*b);
        }
    }
    Ok(differing)
}

/// Copies the binaries into `bin/<version>/` where they differ.
fn copy_binaries(
    bin: &Dir,
    sys: &dyn System,
    source: &mut Source,
    version: &str,
    rep: &mut InstallReport,
) -> Result<()> {
    let (vdir, _) = ensure_dir(bin, sys, version, (0, PICKET_GID), INSTALLED_MODE, true)?;
    for (b, src) in &mut source.files {
        let b: &'static str = b;
        src.rewind()?;
        let same_dest = match vdir.open_regular(b) {
            Ok((mut f, _)) => fsx::same_contents(&mut f, src)?,
            Err(_) => false,
        };
        src.rewind()?;
        if same_dest {
            fix_file(&vdir, sys, b, (0, PICKET_GID), INSTALLED_MODE, rep)
                .with_context(|| format!("bin/{version}/{b}"))?;
            continue;
        }
        let tmp = format!(".{b}.tmp-{:016x}", sys.random_u64()?);
        let mut out = vdir.create_new(&tmp, INSTALLED_MODE)?;
        let r = (|| -> std::io::Result<()> {
            fsx::copy_capped(src, &mut out, BINARY_MAX)?;
            out.flush()?;
            out.set_permissions(std::fs::Permissions::from_mode(INSTALLED_MODE))?;
            sys.chown(&out, &vdir.logical_at(b), 0, PICKET_GID)?;
            out.sync_all()?;
            vdir.rename(&tmp, b)
        })();
        if let Err(e) = r {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = vdir.remove(&tmp);
            return Err(e).with_context(|| format!("can't copy {b} into bin/{version}"));
        }
        vdir.sync()?;
        rep.actions.push(format!("copied {b} to bin/{version}/"));
    }
    Ok(())
}

/// Deletes every `bin/<version>/` directory but those in `keep`. Returns what it deleted and what
/// went wrong, a line each.
pub(crate) fn prune(bin: &Dir, keep: &[&str]) -> (Vec<String>, Vec<String>) {
    let (mut deleted, mut failed) = (Vec::new(), Vec::new());
    let names = bin.names(10_000).unwrap_or_else(|e| {
        failed.push(format!("can't list bin: {e}"));
        Vec::new()
    });
    for name in names {
        if !is_release_version(&name)
            || keep.contains(&name.as_str())
            || !matches!(bin.lstat(&name), Ok(Some(m)) if m.file_type().is_dir())
        {
            continue;
        }
        match bin.remove(&name) {
            Ok(_) => deleted.push(format!("deleted bin/{name}")),
            Err(e) => failed.push(format!("can't delete bin/{name}: {e}")),
        }
    }
    (deleted, failed)
}

/// Step 5: write the units as files, retire unlisted `picket-edge*` units, delete a leftover
/// snapshot, reload, enable. Returns the units whose files changed, in this run or a run cut
/// short before it made their restarts ([`OWED`]).
fn write_units(
    root: &Root,
    sys: &dyn System,
    settings: &Settings,
    bin: &Dir,
    unit_dir: &Dir,
    owed: &mut Owed,
    rep: &mut InstallReport,
) -> Result<BTreeSet<String>> {
    let sd = Systemd { sys };
    let new_units = units::render(settings);
    let installed = units::scan_installed(unit_dir)?;
    let mut enabled_state = BTreeMap::new();
    let mut masked = BTreeSet::new();
    for name in new_units.keys() {
        let st = sd.is_enabled(name)?;
        if st.starts_with("masked") || installed.get(name).is_some_and(units::Installed::is_mask) {
            masked.insert(name.clone());
        }
        enabled_state.insert(name.clone(), st);
    }

    // Retire every picket-edge* unit this version doesn't list (never its own service; masks stay).
    let retired: Vec<&String> = installed
        .iter()
        .filter(|(n, e)| !new_units.contains_key(*n) && !e.is_mask() && n.as_str() != UPDATE_SERVICE)
        .map(|(n, _)| n)
        .collect();
    let to_write: BTreeSet<&String> = new_units
        .iter()
        .filter(|(n, t)| !masked.contains(*n) && !installed.get(*n).is_some_and(|e| e.is_file_with(t)))
        .map(|(n, _)| n)
        .collect();
    owed.add(
        bin,
        sys,
        [],
        retired.iter().chain(&to_write).map(ToString::to_string),
    )?;
    for u in &retired {
        sd.disable_now(u)?;
        unit_dir.remove(u).with_context(|| format!("can't delete {u}"))?;
        rep.actions.push(format!("retired {u}"));
    }
    // A snapshot left by an interrupted update is obsolete once install rewrites everything.
    for name in snapshot::delete_leftovers(bin)? {
        rep.actions.push(format!("deleted leftover bin/{name}"));
    }
    if bin.lstat(snapshot::NAME)?.is_some() {
        // The update may have stopped before its restarts, or left the edge on trial, waiting for
        // a result nobody will write now. Without the snapshot a restarted edge runs normally.
        owed.add(
            bin,
            sys,
            ["picket-edge", "picket-edge-helper"].map(String::from),
            [],
        )?;
        bin.remove(snapshot::NAME)?;
        rep.actions
            .push(format!("deleted leftover bin/{}", snapshot::NAME));
    }

    for (name, text) in &new_units {
        if masked.contains(name) {
            rep.warnings.push(format!(
                "{name} is masked; left alone (unmask it and re-run install)"
            ));
            continue;
        }
        if !to_write.contains(name) {
            fix_file(unit_dir, sys, name, (0, 0), 0o644, rep)?;
            continue;
        }
        unit_dir
            .write_atomic(sys, name, text.as_bytes(), 0o644, (0, 0))
            .with_context(|| format!("can't write {UNIT_DIR}/{name}"))?;
        rep.actions.push(format!("wrote {UNIT_DIR}/{name}"));
    }
    // Written or retired now or by a run cut short: the reload, re-enabling and restarts may not
    // have happened yet.
    let changed: BTreeSet<String> = owed
        .units
        .iter()
        .filter(|n| new_units.contains_key(*n) && !masked.contains(*n))
        .cloned()
        .collect();
    if !owed.units.is_empty() {
        sd.daemon_reload()?;
    }
    for (name, text) in &new_units {
        if masked.contains(name) || !units::has_install_section(text.as_bytes()) {
            continue;
        }
        let enabled = enabled_state.get(name).map(String::as_str) == Some("enabled");
        if enabled && changed.contains(name) {
            // No link from an older [Install] section stays behind.
            sd.reenable(name)?;
            rep.actions.push(format!("re-enabled {name}"));
        } else if !enabled {
            sd.enable(name)?;
            rep.actions.push(format!("enabled {name}"));
        }
    }
    if !changed.is_empty() {
        let paths: Vec<PathBuf> = changed
            .iter()
            .map(|n| root.real(Path::new(UNIT_DIR).join(n)))
            .collect();
        match sys.analyze_verify(&paths) {
            Ok(out) if out.success() => {}
            Ok(out) => rep.warnings.push(format!(
                "systemd-analyze verify: {}",
                format!("{} {}", out.stdout.trim(), out.stderr.trim()).trim()
            )),
            Err(e) => rep
                .warnings
                .push(format!("can't run systemd-analyze verify: {e}")),
        }
    }
    Ok(changed)
}

/// True when a unit runs this binary from `bin/current`.
fn references_binary(text: &str, binary: &str) -> bool {
    let needle = format!("/bin/current/{binary}");
    text.match_indices(&needle).any(|(i, _)| {
        text[i + needle.len()..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    })
}

/// Step 6: start the helper, then the edge, then the path unit and other enabled units; restart
/// a running unit only if its binary or unit file changed; never touch the update service.
fn start_units(
    sys: &dyn System,
    settings: &Settings,
    changed_units: &BTreeSet<String>,
    changed_bins: &BTreeSet<&'static str>,
    rep: &mut InstallReport,
) -> Result<()> {
    let sd = Systemd { sys };
    let new_units = units::render(settings);
    let needs_restart = |name: &str, text: &str| {
        changed_units.contains(name) || changed_bins.iter().any(|b| references_binary(text, b))
    };
    let running = |st: &str| matches!(st, "active" | "activating" | "reloading" | "refreshing");
    let masked = |name: &str| sd.is_enabled(name).is_ok_and(|s| s.starts_with("masked"));

    // Units without [Install] (the accounts oneshot) only restart, and only if they changed.
    for (name, text) in &new_units {
        if name == UPDATE_SERVICE || units::has_install_section(text.as_bytes()) || masked(name) {
            continue;
        }
        if running(&sd.is_active(name)?) && needs_restart(name, text) {
            sd.restart(name)?;
            rep.actions.push(format!("restarted {name}"));
        }
    }
    let mut order: Vec<&str> = vec![HELPER, EDGE, UPDATE_PATH];
    for name in new_units.keys() {
        if !order.contains(&name.as_str()) {
            order.push(name);
        }
    }
    for name in order {
        let Some(text) = new_units.get(name) else { continue };
        if name == UPDATE_SERVICE || !units::has_install_section(text.as_bytes()) || masked(name) {
            continue;
        }
        if running(&sd.is_active(name)?) {
            if needs_restart(name, text) {
                sd.restart(name)?;
                rep.actions.push(format!("restarted {name}"));
            }
        } else {
            sd.start(name)?;
            rep.actions.push(format!("started {name}"));
        }
    }
    Ok(())
}

/// Creates the directory at `logical` if missing (missing parents root-owned, 0755) and opens it
/// without following a link in its last component. With `fix_existing`, an existing directory
/// also gets `owner` and `mode`. Its parents must be ones only root can change
/// ([`open_root_only`]).
fn ensure_path(
    root: &Root,
    sys: &dyn System,
    logical: &str,
    owner: (u32, u32),
    mode: u32,
    fix_existing: bool,
) -> Result<Dir> {
    let path = Path::new(logical);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        crate::bail!("{logical} has no parent");
    };
    let parent_dir = open_root_only(root, sys, parent)?;
    let (dir, _) = ensure_dir(
        &parent_dir,
        sys,
        &name.to_string_lossy(),
        owner,
        mode,
        fix_existing,
    )
    .with_context(|| logical.to_string())?;
    Ok(dir)
}

/// An existing `data_dir` keeps its owner (it may be a folder named by mistake), but the edge can't
/// start with one that isn't picket's, so this says so and how to correct it.
fn warn_foreign_data_dir(sys: &dyn System, data: &Dir, rep: &mut InstallReport) -> Result<()> {
    let dir = data.logical().display();
    let md = data.metadata().with_context(|| format!("can't stat {dir}"))?;
    let (uid, _) = sys.owner(&md, data.logical());
    if uid != PICKET_UID {
        rep.warnings.push(format!(
            "{dir} is owned by uid {uid}, not picket; left alone, and picket-edge can't start with it. If it \
             holds only Picket's data, run `chown -R picket:picket {dir}` and \
             `systemctl restart picket-edge.service` as root. If not, set another data_dir in edge.json and \
             re-run install"
        ));
    }
    Ok(())
}

/// Opens [`UNIT_DIR`] (`/etc/systemd/system`) for `install`, validating each existing component
/// without following symlinks. Unlike general configurable paths ([`open_root_only`]), stock
/// UniFi OS ships `/etc` and `/etc/systemd` as `0775 root:root`; existing intermediate parents
/// of [`UNIT_DIR`] are accepted when owned by `root`, not world-writable, and group-writable only
/// for `gid == 0`. `/` and [`UNIT_DIR`] itself still require strict root-only permissions
/// (`uid == 0`, no group or world write). If any component is missing, falls back to strict
/// [`ensure_path`].
fn open_unit_dir_for_install(root: &Root, sys: &dyn System) -> Result<Dir> {
    let mut cur = Dir::open_follow(root, "/").context("can't open /")?;
    check_unit_component(&cur, sys, false)?;
    let parts: Vec<&str> = Path::new(UNIT_DIR)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    for (idx, name) in parts.iter().enumerate() {
        let is_parent = idx + 1 < parts.len();
        cur = match cur.subdir(name) {
            Ok(d) => {
                check_unit_component(&d, sys, is_parent)?;
                d
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return ensure_path(root, sys, UNIT_DIR, (0, 0), 0o755, false);
            }
            Err(e) if is_link_or_not_dir(&e) => {
                crate::bail!("{} is a link or not a directory", cur.logical_at(name).display());
            }
            Err(e) => {
                crate::bail!("can't open {}: {e}", cur.logical_at(name).display());
            }
        };
    }
    Ok(cur)
}

fn check_unit_component(dir: &Dir, sys: &dyn System, allow_root_group_write: bool) -> Result<()> {
    let md = dir
        .metadata()
        .with_context(|| format!("can't stat {}", dir.logical().display()))?;
    let (uid, gid) = sys.owner(&md, dir.logical());
    let mode = md.permissions().mode();
    let bad_mode = if allow_root_group_write && gid == 0 {
        mode & 0o002 != 0
    } else {
        mode & 0o022 != 0
    };
    if uid != 0 || bad_mode {
        crate::bail!(
            "{} can be changed by a user other than root (owner uid {uid} gid {gid}, mode {:o}); \
             the systemd unit directory must be under root-owned directories",
            dir.logical().display(),
            mode & 0o7777
        );
    }
    if is_unfinished(dir, &md) {
        fix_meta(
            sys,
            dir.file(),
            dir.logical(),
            (0, 0),
            0o755,
            &mut InstallReport::default(),
        )?;
    }
    Ok(())
}

/// Opens the directory `logical`, creating it and any missing parents (root-owned, 0755), once
/// every existing directory the path passes through is one only root can change: owned by root
/// and not writable by group or others. Links on the way are followed one component at a time
/// ([`fsx::resolve_dir_checked`]), so the directories a link's target passes through are checked
/// too, not just where it ends. Following them is safe only then: a link in a directory another
/// user can change (say, under a custom `data_dir`) could send what the updater creates there,
/// and the owner it gives, anywhere, systemd's unit directory included.
fn open_root_only(root: &Root, sys: &dyn System, logical: &Path) -> Result<Dir> {
    let (mut held, missing) = fsx::resolve_dir_checked(root, logical, &mut |d| {
        let md = d.metadata()?;
        let (uid, _) = sys.owner(&md, d.logical());
        let mode = md.permissions().mode();
        if uid != 0 || mode & 0o022 != 0 {
            return Err(std::io::Error::other(format!(
                "{} can be changed by a user other than root (owner uid {uid}, mode {:o}); \
                 a directory the updater creates must be under directories only root can change",
                d.logical().display(),
                mode & 0o7777
            )));
        }
        if is_unfinished(d, &md) {
            fix_meta(
                sys,
                d.file(),
                d.logical(),
                (0, 0),
                0o755,
                &mut InstallReport::default(),
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        Ok(())
    })
    .map_err(|e| {
        if is_link_or_not_dir(&e) {
            Error::msg(format!(
                "{} is not a directory, or is too many links or levels deep",
                logical.display()
            ))
        } else {
            Error::msg(format!("can't open {}: {e}", logical.display()))
        }
    })?;
    // The rest is missing: created by root in the directory just checked or created, 0755
    // whatever the umask (a group-writable one would be refused on the next run).
    for name in missing {
        let Some(name) = name.to_str() else {
            crate::bail!(
                "{} leads to a missing directory whose name isn't UTF-8 ({name:?}); create it first",
                logical.display()
            );
        };
        held = ensure_dir(&held, sys, name, (0, 0), 0o755, false)?.0;
    }
    Ok(held)
}

/// The mode [`ensure_dir`] creates a directory with, before it gives it its owner and then its
/// mode. Only the owner (root) can use it, and the sticky bit, which no directory the updater
/// makes keeps, marks it as unfinished: a run cut short leaves it so, and the next run finishes
/// it ([`is_unfinished`]).
const UNFINISHED_DIR: u32 = 0o1700;

/// Whether `d` is as [`ensure_dir`] leaves a directory it hasn't finished: mode
/// [`UNFINISHED_DIR`] (with any setgid bit inherited from its parent) and empty. Nothing is put in
/// a directory before it is finished, so finishing one that only looks unfinished exposes or
/// hands over nothing.
fn is_unfinished(d: &Dir, md: &std::fs::Metadata) -> bool {
    md.mode() & 0o5777 == UNFINISHED_DIR && d.is_empty().unwrap_or(false)
}

/// Opens `parent/name`, creating it (with `owner` and `mode`) if missing. A link or
/// non-directory there is refused, never followed. Returns whether it was created, or found
/// unfinished ([`UNFINISHED_DIR`]) and finished.
fn ensure_dir(
    parent: &Dir,
    sys: &dyn System,
    name: &str,
    owner: (u32, u32),
    mode: u32,
    fix_existing: bool,
) -> Result<(Dir, bool)> {
    match parent.subdir(name) {
        Ok(d) => {
            // Ours if root (before the chown) or `owner` (after it) owns it; anyone else's
            // directory is left as it is.
            let md = d.metadata()?;
            let uid = sys.owner(&md, d.logical()).0;
            let unfinished = (uid == 0 || uid == owner.0) && is_unfinished(&d, &md);
            if fix_existing || unfinished {
                let mut scratch = InstallReport::default();
                fix_meta(sys, d.file(), d.logical(), owner, mode, &mut scratch)?;
            }
            Ok((d, unfinished))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            parent
                .mkdir(name, UNFINISHED_DIR)
                .with_context(|| format!("can't create {}", parent.logical_at(name).display()))?;
            let d = parent.subdir(name)?;
            // The owner first and the mode last, so the mode says whether both are done.
            sys.chown(d.file(), d.logical(), owner.0, owner.1)?;
            d.file().set_permissions(std::fs::Permissions::from_mode(mode))?;
            Ok((d, true))
        }
        Err(e) if is_link_or_not_dir(&e) => Err(Error::msg(format!(
            "{} is a link or not a directory; left alone",
            parent.logical_at(name).display()
        ))),
        Err(e) => Err(e).with_context(|| format!("can't open {}", parent.logical_at(name).display())),
    }
}

/// Opens `parent/name` if `owner` owns it, or creates it with `owner` and `mode` if missing. An
/// existing directory is never chowned or chmodded, and one owned by anyone else is refused, so a
/// folder named by mistake (a UniFi one, say) stays as it was (edge-unifi.md §2 step 4: "create
/// … if missing").
fn ensure_own_dir(
    parent: &Dir,
    sys: &dyn System,
    name: &str,
    owner: (u32, u32),
    mode: u32,
) -> Result<(Dir, bool)> {
    let (d, created) = ensure_dir(parent, sys, name, owner, mode, false)?;
    if !created {
        let (uid, _) = sys.owner(&d.metadata()?, d.logical());
        if uid != owner.0 {
            crate::bail!(
                "{} exists and is owned by uid {uid}, not {}; left alone. If it is meant for \
                 Picket, give it to that user (or delete it) and re-run install",
                d.logical().display(),
                owner.0
            );
        }
    }
    Ok((d, created))
}

/// Warns if picket's existing `<ssd>/logs` has a mode picket-edge refuses to log to. Install keeps
/// the mode, so only the operator can restore SSD logging. The command runs as picket, who can
/// replace `logs` with a link: root's chmod would follow it to a file picket doesn't own.
fn warn_loose_logs(logs: &Dir, ssd: &str, rep: &mut InstallReport) {
    match logs.metadata() {
        Ok(m) if m.mode() & DIAG_LOOSE_BITS != 0 => rep.warnings.push(format!(
            "SSD: {ssd}/logs has mode {:04o}; left alone, but picket-edge won't write its diagnostics \
             there and uses the journal instead. The directory must be owned by picket with no \
             group-write or other bits, for example 0750. To restore SSD logging, run: \
             runuser -u picket -- chmod 0750 {ssd}/logs",
            m.mode() & 0o7777
        )),
        Ok(_) => {}
        Err(e) => rep.warnings.push(format!("SSD: can't stat {ssd}/logs: {e}")),
    }
}

/// Gives an open file or directory `owner` and `mode` where they differ.
fn fix_meta(
    sys: &dyn System,
    file: &File,
    logical: &Path,
    owner: (u32, u32),
    mode: u32,
    rep: &mut InstallReport,
) -> Result<()> {
    let meta = file.metadata()?;
    if sys.owner(&meta, logical) != owner {
        sys.chown(file, logical, owner.0, owner.1)
            .with_context(|| format!("can't chown {}", logical.display()))?;
        rep.actions
            .push(format!("chown {}:{} {}", owner.0, owner.1, logical.display()));
    }
    if meta.mode() & 0o7777 != mode {
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        rep.actions.push(format!("chmod {mode:o} {}", logical.display()));
    }
    Ok(())
}

/// Gives an existing regular file `owner` and `mode`, opened without following a link and
/// refused if it has other hard links (so a chown never reaches another file). `Ok(false)` if
/// it is missing.
fn fix_file(
    dir: &Dir,
    sys: &dyn System,
    name: &str,
    owner: (u32, u32),
    mode: u32,
    rep: &mut InstallReport,
) -> Result<bool> {
    match dir.open_regular(name) {
        Ok((file, meta)) => {
            if meta.nlink() != 1 {
                crate::bail!(
                    "{} has {} hard links; not changing it",
                    dir.logical_at(name).display(),
                    meta.nlink()
                );
            }
            fix_meta(sys, &file, &dir.logical_at(name), owner, mode, rep)?;
            Ok(true)
        }
        Err(ReadError::Missing) => Ok(false),
        Err(e) => crate::bail!("{}: {e}", dir.logical_at(name).display()),
    }
}

/// Writes a file unless it already holds exactly `bytes`; returns whether it wrote.
fn write_if_different(
    dir: &Dir,
    sys: &dyn System,
    name: &str,
    bytes: &[u8],
    mode: u32,
    owner: (u32, u32),
) -> Result<bool> {
    if let Ok(existing) = dir.read_bounded(name, 1024 * 1024, true)
        && existing == bytes
    {
        let mut scratch = InstallReport::default();
        fix_file(dir, sys, name, owner, mode, &mut scratch)?;
        return Ok(false);
    }
    dir.write_atomic(sys, name, bytes, mode, owner)
        .with_context(|| format!("can't write {}", dir.logical_at(name).display()))?;
    Ok(true)
}

/// A marker id: 32 lowercase hex digits.
pub(crate) fn parse_id(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?.trim();
    (s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then(|| s.to_string())
}

/// Step 4's SSD part: finds the drive, prepares `ssd_dir` on it and returns the [`SsdMount`]
/// decision, so Step 5 renders `ReadWritePaths=-<mount>` from the same mount that was validated
/// and prepared, falls back to the configured parent only when simply unmounted and safe, and
/// omits `ReadWritePaths` whenever the target or containing mount is forbidden. Every problem is a
/// warning; one bad entry doesn't stop the rest or the install.
///
/// Without an `ssd_dir` on UniFi, a gateway with no drive is no problem: unless an earlier install
/// recorded one, it says nothing and the edge gets no SSD, unless it refuses a directory others can
/// change.
fn ssd(
    root: &Root,
    sys: &dyn System,
    layout: &Layout,
    settings: &Settings,
    data: &Dir,
    rep: &mut InstallReport,
) -> SsdMount {
    let Some(ssd) = settings.ssd_dir.as_deref() else {
        return SsdMount::FallbackParent;
    };
    let drive = match find_drive(root, sys, layout, settings, ssd, data) {
        Ok(d) => d,
        Err(none) if settings.ssd_auto && !none.unsafe_dir && !ssd_recorded_in(data) => {
            return SsdMount::Forbidden;
        }
        Err(none) => {
            rep.warnings.push(format!("SSD: {}", none.why));
            return none.mount;
        }
    };
    let prepared = prepare_ssd(sys, settings, ssd, &drive, data, rep);
    // Without a recorded id, `units` and the edge use no drive they weren't told of.
    if settings.ssd_auto && !ssd_recorded_in(data) {
        return SsdMount::Forbidden;
    }
    prepared
}

/// Why there is no drive for `ssd_dir`.
struct NoDrive {
    /// What the units get.
    mount: SsdMount,
    why: String,
    /// A directory on the way can be changed by others: said even if no drive was ever recorded.
    unsafe_dir: bool,
}

/// The drive `ssd_dir` goes on.
struct Drive {
    /// `ssd_dir`'s resolved parent, held open.
    parent: Dir,
    mount: hostinfo::Mount,
}

/// Finds the drive: `ssd_dir`'s resolved parent must sit on a non-root mount point on another
/// filesystem than `data_dir` (supporting direct children like `/volume/<uuid>/picket`, nested
/// folders like `/volume/<uuid>/.srv/picket`, and symlinked parents like
/// `/srv/picket -> /volume/<uuid>/.srv/picket`), and pass the stricter rules of
/// [`hostinfo::auto_ssd_mount_usable`] if `edge.json` doesn't name it. Changes nothing. An error
/// says what the units get and why.
fn find_drive(
    root: &Root,
    sys: &dyn System,
    layout: &Layout,
    settings: &Settings,
    ssd: &str,
    data: &Dir,
) -> std::result::Result<Drive, NoDrive> {
    let none = |mount, why| NoDrive {
        mount,
        why,
        unsafe_dir: false,
    };
    let refused = |why: String| none(SsdMount::Forbidden, why);
    let advice = if settings.ssd_auto {
        "Check the SSD mount point with findmnt. Re-run install once the SSD is mounted, or run \
         `/data/picket/bin/current/picket-edge setup --ssd-dir none` if this gateway has none any more."
    } else {
        "Check the SSD mount point with findmnt. If it moved, update ssd_dir in edge.json \
         (`/data/picket/bin/current/picket-edge setup --ssd-dir <path>`). Re-run install once the \
         configured parent is mounted on the SSD."
    };
    sys.checkpoint("before_ssd").map_err(|e| refused(e.to_string()))?;
    let path = Path::new(ssd);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refused(format!("{ssd} has no parent")));
    };
    let resolved_data = fsx::resolve_dir(root, Path::new(&settings.data_dir))
        .ok()
        .map(|d| d.logical().to_string_lossy().into_owned())
        .unwrap_or_else(|| settings.data_dir.clone());
    let unmounted = || unmounted_ssd_mount_state(root, layout, ssd, &settings.data_dir, &resolved_data);
    let parent_dir = open_ssd_parent(root, sys, parent).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return NoDrive {
                unsafe_dir: true,
                ..refused(format!(
                    "{e}; not preparing {ssd}. Every directory on the way to it must belong to root, and only \
                     root may write in it. Correct that directory's owner or mode, then re-run install."
                ))
            };
        }
        let state = if e.kind() == std::io::ErrorKind::NotFound {
            unmounted()
        } else {
            SsdMount::Forbidden
        };
        let parent = parent.display();
        none(
            state,
            format!("can't resolve {parent}: {e}; not preparing {ssd}. {advice}"),
        )
    })?;
    sys.checkpoint("ssd_parent_opened")
        .map_err(|e| refused(e.to_string()))?;
    let resolved_parent_s = parent_dir.logical().to_string_lossy().into_owned();
    let resolved_ssd = parent_dir.logical().join(name);
    let resolved_ssd_s = resolved_ssd.to_string_lossy();
    for data_dir in [&settings.data_dir, &resolved_data] {
        check_ssd_dir(layout, &resolved_ssd_s, data_dir).map_err(|e| {
            refused(format!(
                "{ssd} resolves to {resolved_ssd_s} ({e}); not preparing {ssd}."
            ))
        })?;
    }
    let mounts = sys
        .mountinfo()
        .map(|t| hostinfo::parse_mountinfo(&t))
        .map_err(|e| refused(format!("can't read the mount table: {e}")))?;
    let usable = if settings.ssd_auto {
        hostinfo::auto_ssd_mount_usable(&mounts, &resolved_parent_s, &resolved_data)
    } else {
        hostinfo::ssd_mount_usable(&mounts, &resolved_parent_s, &resolved_data)
    };
    let mount = usable.map_err(|why| {
        let state = match why {
            hostinfo::SsdMountError::Unmounted(_) => unmounted(),
            hostinfo::SsdMountError::UnsupportedFilesystem(_)
            | hostinfo::SsdMountError::SameFilesystem(_)
            | hostinfo::SsdMountError::NotAutomatic(_) => SsdMount::Forbidden,
        };
        none(state, format!("{why}; not preparing {ssd}. {advice}"))
    })?;
    check_ssd_mount_point(layout, &mount.mount_point, &settings.data_dir, &resolved_data).map_err(|e| {
        refused(format!(
            "mount point {} for {ssd} is not safe for ReadWritePaths ({e}); not preparing {ssd}.",
            mount.mount_point
        ))
    })?;
    let parent_meta = parent_dir
        .metadata()
        .map_err(|e| refused(format!("can't stat {resolved_parent_s}: {e}")))?;
    let parent_mnt = sys.mount_id(parent_dir.file(), &parent_meta, parent_dir.logical());
    if parent_mnt != Some(mount.id) {
        return Err(refused(format!(
            "{resolved_parent_s} is on mount {} instead of {} (id {}); not preparing {ssd}.",
            parent_mnt.map_or_else(|| "unknown".into(), |id| id.to_string()),
            mount.mount_point,
            mount.id,
        )));
    }
    let data_meta = data
        .metadata()
        .map_err(|e| refused(format!("can't stat {}: {e}", settings.data_dir)))?;
    if let Some(data_mnt) = sys.mount_id(data.file(), &data_meta, data.logical())
        && (data_mnt == mount.id
            || hostinfo::mount_by_id(&mounts, data_mnt).is_some_and(|dm| dm.dev == mount.dev))
    {
        return Err(refused(format!(
            "{resolved_parent_s} is on the same filesystem as {} ({}); not preparing {ssd}.",
            settings.data_dir, mount.dev,
        )));
    }
    sys.checkpoint("ssd_parent_validated")
        .map_err(|e| refused(e.to_string()))?;
    Ok(Drive {
        mount: mount.clone(),
        parent: parent_dir,
    })
}

/// Makes `ssd_dir` and its folders on the drive, then the id and the marker.
fn prepare_ssd(
    sys: &dyn System,
    settings: &Settings,
    ssd: &str,
    drive: &Drive,
    data: &Dir,
    rep: &mut InstallReport,
) -> SsdMount {
    let ssd_mount = &drive.mount;
    let Some(name) = Path::new(ssd).file_name() else {
        return SsdMount::Forbidden;
    };
    let picket = (PICKET_UID, PICKET_GID);
    let ssd_dir = match ensure_own_dir(&drive.parent, sys, &name.to_string_lossy(), picket, 0o750) {
        Ok((d, created)) => {
            if created {
                rep.actions.push(format!("created {ssd}"));
            }
            d
        }
        Err(e) => {
            rep.warnings.push(format!("SSD: {e}"));
            return SsdMount::Forbidden;
        }
    };
    match ssd_dir.metadata() {
        Ok(m) if sys.mount_id(ssd_dir.file(), &m, ssd_dir.logical()) == Some(ssd_mount.id) => {}
        Ok(m) => {
            rep.warnings.push(format!(
                "SSD: {} is on mount {} instead of {} (id {}); not preparing {ssd}.",
                ssd_dir.logical().display(),
                sys.mount_id(ssd_dir.file(), &m, ssd_dir.logical())
                    .map_or_else(|| "unknown".into(), |id| id.to_string()),
                ssd_mount.mount_point,
                ssd_mount.id,
            ));
            return SsdMount::Forbidden;
        }
        Err(e) => {
            rep.warnings.push(format!("SSD: can't stat {ssd}: {e}"));
            return SsdMount::Forbidden;
        }
    }
    let prepared_mount = SsdMount::Resolved(ssd_mount.mount_point.clone());
    for sub in ["bundles", "spool", "verdicts", "logs"] {
        match ensure_own_dir(&ssd_dir, sys, sub, picket, 0o750) {
            Ok((d, false)) if sub == "logs" => warn_loose_logs(&d, ssd, rep),
            Ok(_) => {}
            Err(e) => rep.warnings.push(format!("SSD: {e}")),
        }
    }
    // The id: <data_dir>/ssd-id, generated on first use.
    let id = match data.read_bounded(SSD_ID, ID_MAX, true) {
        Ok(b) => match parse_id(&b) {
            Some(id) => {
                if let Err(e) = fix_file(data, sys, SSD_ID, picket, 0o640, rep) {
                    rep.warnings.push(format!("SSD: {e}"));
                }
                id
            }
            None => {
                rep.warnings.push(format!(
                    "SSD: {}/{SSD_ID} doesn't hold an id; not writing the marker",
                    settings.data_dir
                ));
                return prepared_mount;
            }
        },
        Err(ReadError::Missing) => {
            let id = match (sys.random_u64(), sys.random_u64()) {
                (Ok(a), Ok(b)) => format!("{a:016x}{b:016x}"),
                (Err(e), _) | (_, Err(e)) => {
                    rep.warnings.push(format!("SSD: no random id: {e}"));
                    return prepared_mount;
                }
            };
            if let Err(e) = data.write_atomic(sys, SSD_ID, format!("{id}\n").as_bytes(), 0o640, picket) {
                rep.warnings
                    .push(format!("SSD: can't write {}/{SSD_ID}: {e}", settings.data_dir));
                return prepared_mount;
            }
            rep.actions.push(format!("wrote {}/{SSD_ID}", settings.data_dir));
            id
        }
        Err(e) => {
            rep.warnings.push(format!(
                "SSD: {}/{SSD_ID}: {e}; not writing the marker",
                settings.data_dir
            ));
            return prepared_mount;
        }
    };
    match ssd_dir.read_bounded(SSD_MARKER, ID_MAX, true) {
        Err(ReadError::Missing) => {
            match ssd_dir.write_atomic(sys, SSD_MARKER, format!("{id}\n").as_bytes(), 0o640, picket) {
                Ok(()) => rep.actions.push(format!("wrote {ssd}/{SSD_MARKER}")),
                Err(e) => rep
                    .warnings
                    .push(format!("SSD: can't write {ssd}/{SSD_MARKER}: {e}")),
            }
        }
        Ok(b) if parse_id(&b).as_deref() == Some(id.as_str()) => {
            if let Err(e) = fix_file(&ssd_dir, sys, SSD_MARKER, picket, 0o640, rep) {
                rep.warnings.push(format!("SSD: {e}"));
            }
        }
        Ok(_) => rep.warnings.push(format!(
            "SSD: {ssd}/{SSD_MARKER} holds another id (another gateway's drive?); left alone. \
             Delete it and re-run install to give this drive to this gateway"
        )),
        Err(e) => rep
            .warnings
            .push(format!("SSD: {ssd}/{SSD_MARKER}: {e}; left alone")),
    }
    prepared_mount
}
