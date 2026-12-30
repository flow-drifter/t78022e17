use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::{
    FileLifecycle, ManagedOwner, StateLedger, TrackedFileStatus, TrackedHostFile, check_tracked_host_file,
    sha256_hex,
};

use crate::check::{REBOOT_ONCE, is_reserved_state_or_lock_path, remove_public_status_file};
use crate::command::system_command;
use crate::config::{
    DEFAULT_PUBLIC_STATUS_FILE, DEFAULT_STATUS_FILE, DEFAULT_UBNTHAL_SYSTEM_INFO, Role,
    verify_ap_model_supported,
};
use crate::csp::{atomic_write_0644, atomic_write_bytes_with_mode};
use crate::files::{
    ManagedFilePaths, TrackedRemoveAction, ap_role_gateway_blocker, check_remove_tracked_file,
    left_in_unifi_warning, remove_empty_dir_best_effort, remove_managed_files, scan_untracked_host_files,
};
use crate::iptables::{GuardChainScan, ensure_safe_to_remove_nat, loaded_guard_chains, remove_guard_chains};
use crate::state::{
    acquire_state_file_lock, load_ledger, load_ledger_unlocked, remove_lock_files, save_ledger_unlocked,
    state_path_for,
};

const EXAMPLE_CONFIG: &str = include_str!("../egress.example.json");
const AP_EXAMPLE_CONFIG: &str = include_str!("../egress.ap.example.json");
pub const BIN_NAME: &str = "picket-unifi-guard";
pub const GUARD_UNIT: &str = "picket-unifi-guard.service";
pub const FILES_UNIT: &str = "picket-unifi-guard-files.service";
pub const CHECK_UNIT: &str = "picket-unifi-guard-check.service";
pub const CHECK_TIMER: &str = "picket-unifi-guard-check.timer";
pub const WATCH_UNIT: &str = "picket-unifi-guard-watch.service";
const UNIFI_CORE_DROPIN_DIR: &str = "unifi-core.service.d";
const UNIFI_CORE_FILES_DROPIN: &str = "picket-unifi-guard-files.conf";

/// The systemd files a gateway install writes to `abs_systemd`. An access point has some of them.
fn own_systemd_files(abs_systemd: &Path) -> [PathBuf; 6] {
    [
        abs_systemd.join(GUARD_UNIT),
        abs_systemd.join(FILES_UNIT),
        abs_systemd.join(CHECK_UNIT),
        abs_systemd.join(CHECK_TIMER),
        abs_systemd.join(WATCH_UNIT),
        abs_systemd
            .join(UNIFI_CORE_DROPIN_DIR)
            .join(UNIFI_CORE_FILES_DROPIN),
    ]
}

/// The guard's own systemd files in `abs_systemd` while one of its units is enabled there, else none.
/// `uninstall` disables the units first, so files it had to leave behind are not among them.
pub(crate) fn enabled_guard_systemd_files(abs_systemd: &Path) -> io::Result<BTreeSet<String>> {
    let absent =
        |err: &io::Error| matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory);
    let entries = match fs::read_dir(abs_systemd) {
        Ok(entries) => entries,
        Err(err) if absent(&err) => return Ok(BTreeSet::new()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let dir = entry?.path();
        if dir.extension() != Some(OsStr::new("wants")) {
            continue;
        }
        for unit in [GUARD_UNIT, FILES_UNIT, CHECK_TIMER, WATCH_UNIT] {
            match fs::symlink_metadata(dir.join(unit)) {
                Ok(_) => {
                    return Ok(own_systemd_files(abs_systemd)
                        .iter()
                        .map(|path| path.to_string_lossy().into_owned())
                        .collect());
                }
                Err(err) if absent(&err) => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(BTreeSet::new())
}

pub(crate) fn normalize_absolute(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .context("cannot determine current working directory")?
            .join(path)
    };
    let mut clean = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !clean.pop() {
                    bail!("path escapes root directory: {}", path.display());
                }
            }
            other => clean.push(other),
        }
    }
    Ok(clean)
}

fn validate_systemd_path(path: &Path, label: &str) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("{label} is not valid UTF-8: {}", path.display()))?;
    if !path.is_absolute() || s.is_empty() {
        bail!("{label} must be an absolute path: {s:?}");
    }
    if s.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '%' | '"' | '\'' | '\\' | ';'))
    {
        bail!(
            "{label} contains characters not permitted in systemd unit paths (whitespace, control chars, %, quotes, backslash, semicolon): {s:?}"
        );
    }
    Ok(s.to_string())
}

fn mounts_for(install_dir: &Path, config_path: &Path) -> Result<String> {
    let inst = validate_systemd_path(install_dir, "install_dir")?;
    let mut mounts = vec![inst];
    if let Some(cfg_parent) = config_path.parent()
        && !cfg_parent.as_os_str().is_empty()
    {
        let parent_s = validate_systemd_path(cfg_parent, "config parent directory")?;
        if !mounts.contains(&parent_s) {
            mounts.push(parent_s);
        }
    }
    Ok(mounts.join(" "))
}

/// Start limits of the oneshot units, which have none by default. A process that hangs in the kernel
/// can't be killed, but systemd gives up on it after four times `TimeoutStopSec=` and marks the unit
/// failed: the units ordered after it start, and the timer starts the next check.
///
/// The firewall chains, before the network: calls to iptables that wait at most 10 s each for its
/// lock. `Restart=on-failure` tries again after a timeout.
const GUARD_TIMEOUTS: &str = "TimeoutStartSec=2min\nTimeoutStopSec=10s\n";
/// The host files, before UniFi's services. Longer than the 90 s systemd gives a Bluetooth service
/// that doesn't stop.
const FILES_TIMEOUTS: &str = "TimeoutStartSec=3min\nTimeoutStopSec=10s\n";
/// A check, normally done within a minute; one that provisions again over a slow UniFi API takes a
/// few. As long as the timer's interval, so a report is less than 30 minutes old (when the edge
/// calls it stale) once the check after a hung one is done.
const CHECK_TIMEOUTS: &str = "TimeoutStartSec=10min\nTimeoutStopSec=10s\n";
/// The watcher signals every 5 minutes; one round, with the controller lock, takes less than 10.
/// systemd restarts it when the signals stop, since only then it hangs.
const WATCH_WATCHDOG: &str = "WatchdogSec=20min\nTimeoutStopSec=10s\n";

pub fn render_unit_guard(install_dir: &Path, config_path: &Path) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=UniFi gateway egress guard for Picket\n\
         DefaultDependencies=no\n\
         After=local-fs.target\n\
         RequiresMountsFor={mounts}\n\
         Before=sysinit.target network-init.service udapi-server.service\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         ExecStart={bin} --config {cfg} apply\n\
         ExecReload={bin} --config {cfg} apply --reset-boots\n\
         {GUARD_TIMEOUTS}\
         Environment=MALLOC_ARENA_MAX=2\n\
         MemoryHigh=48M\n\
         MemoryMax=64M\n\
         MemorySwapMax=0\n\
         TasksMax=32\n\
         \n\
         [Install]\n\
         WantedBy=sysinit.target\n"
    ))
}

#[cfg(test)]
pub fn render_unit_files_service(install_dir: &Path, config_path: &Path) -> Result<String> {
    render_unit_files_service_for_role(install_dir, config_path, Role::Gateway)
}

pub fn render_unit_files_service_for_role(
    install_dir: &Path,
    config_path: &Path,
    role: Role,
) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    // `mesh-mode.target` exists only on AP-mode UniFi OS; naming it on a gateway makes
    // `systemctl enable` warn about a missing unit.
    let (description, after, wanted_by) = match role {
        Role::Gateway => (
            "UniFi OS host integration files for Picket egress guard",
            format!("{GUARD_UNIT} sysinit.target"),
            "multi-user.target",
        ),
        Role::Ap => (
            "UniFi OS host integration files for Picket AP guard",
            "sysinit.target".to_string(),
            "multi-user.target mesh-mode.target",
        ),
    };
    Ok(format!(
        "[Unit]\n\
         Description={description}\n\
         After={after}\n\
         RequiresMountsFor={mounts}\n\
         Before=bt.service bt_hci.service ble-http-transport.service bluetooth.service syslog-ng.service linkcheck.service mcagent.service unifi-core.service unifi.service\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart={bin} --config {cfg} apply-files\n\
         ExecReload={bin} --config {cfg} apply-files\n\
         {FILES_TIMEOUTS}\
         Environment=MALLOC_ARENA_MAX=2\n\
         MemoryHigh=64M\n\
         MemoryMax=96M\n\
         MemorySwapMax=0\n\
         TasksMax=64\n\
         \n\
         [Install]\n\
         WantedBy={wanted_by}\n"
    ))
}

#[cfg(test)]
pub fn render_unit_check_service(install_dir: &Path, config_path: &Path) -> Result<String> {
    render_unit_check_service_for_role(install_dir, config_path, Role::Gateway)
}

pub fn render_unit_check_service_for_role(
    install_dir: &Path,
    config_path: &Path,
    role: Role,
) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    let (description, after) = match role {
        Role::Gateway => (
            "UniFi gateway egress guard leak self-test and repair",
            format!("{GUARD_UNIT} {FILES_UNIT} network-online.target"),
        ),
        Role::Ap => (
            "UniFi AP guard host file self-test and repair",
            format!("{FILES_UNIT} network-online.target"),
        ),
    };
    Ok(format!(
        "[Unit]\n\
         Description={description}\n\
         After={after}\n\
         RequiresMountsFor={mounts}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={bin} --config {cfg} check --repair\n\
         {CHECK_TIMEOUTS}\
         Environment=MALLOC_ARENA_MAX=2\n\
         MemoryHigh=64M\n\
         MemoryMax=96M\n\
         MemorySwapMax=0\n\
         CPUQuota=50%\n\
         TasksMax=64\n"
    ))
}

#[cfg(test)]
pub fn render_unit_check_timer() -> String {
    render_unit_check_timer_for_role(Role::Gateway)
}

pub fn render_unit_check_timer_for_role(role: Role) -> String {
    let description = match role {
        Role::Gateway => "Periodic UniFi gateway egress leak self-test and repair",
        Role::Ap => "Periodic UniFi AP guard host file self-test and repair",
    };
    format!(
        "[Unit]\n\
         Description={description}\n\
         \n\
         [Timer]\n\
         OnBootSec=2min\n\
         OnUnitActiveSec=10min\n\
         RandomizedDelaySec=30s\n\
         Persistent=false\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

pub fn render_unit_watch_service(install_dir: &Path, config_path: &Path) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=UniFi gateway IP address watcher for Picket egress backstop\n\
         After={GUARD_UNIT} network-online.target\n\
         RequiresMountsFor={mounts}\n\
         StartLimitIntervalSec=300\n\
         StartLimitBurst=5\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} --config {cfg} watch\n\
         Restart=on-failure\n\
         RestartSec=10\n\
         {WATCH_WATCHDOG}\
         Environment=MALLOC_ARENA_MAX=2\n\
         MemoryHigh=32M\n\
         MemoryMax=48M\n\
         MemorySwapMax=0\n\
         CPUQuota=25%\n\
         TasksMax=32\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

/// The judge of an update ([`crate::update`]). Like the guard's own unit it starts before UniFi's network,
/// and before the guard, which waits for it only up to `TimeoutStartSec=`. It runs on for some minutes.
pub fn render_unit_update(install_dir: &Path, config_path: &Path, judge: &Path) -> Result<String> {
    let bin = validate_systemd_path(judge, "judge path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=Update of the UniFi gateway egress guard, with a way back\n\
         DefaultDependencies=no\n\
         After=local-fs.target\n\
         RequiresMountsFor={mounts}\n\
         Before={GUARD_UNIT} sysinit.target network-init.service udapi-server.service shutdown.target\n\
         Conflicts=shutdown.target\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         Type=notify\n\
         ExecStart={bin} --config {cfg} judge-update\n\
         Restart=on-failure\n\
         RestartSec=60\n\
         TimeoutStartSec=8min\n\
         TimeoutStopSec=10s\n\
         Environment=MALLOC_ARENA_MAX=2\n\
         MemoryHigh=96M\n\
         MemoryMax=128M\n\
         MemorySwapMax=0\n\
         TasksMax=64\n\
         \n\
         [Install]\n\
         WantedBy=sysinit.target\n"
    ))
}

pub fn render_unifi_core_files_dropin(install_dir: &Path, config_path: &Path) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    // Omit RequiresMountsFor= intentionally: adding a hard mount requirement onto
    // unifi-core.service would prevent UniFi Core from starting if the guard lived on a failed
    // optional mount, defeating the fail-open `+-` ExecStartPre prefix. unifi-core.service already
    // orders after local-fs.target via DefaultDependencies=yes.
    Ok(format!(
        "[Service]\n\
         ExecStartPre=+-{bin} --config {cfg} apply-files --http-only --no-reload\n"
    ))
}

fn enable_and_refresh_units_with(
    role: Role,
    run_systemctl: &mut impl FnMut(&[&str]) -> Result<()>,
) -> Result<()> {
    run_systemctl(&["daemon-reload"]).context("failed running systemctl daemon-reload")?;
    match role {
        Role::Gateway => {
            run_systemctl(&["enable", GUARD_UNIT, FILES_UNIT, CHECK_TIMER, WATCH_UNIT])
                .context("failed enabling systemd units")?;
            println!("Enabled {GUARD_UNIT}, {FILES_UNIT}, {CHECK_TIMER}, and {WATCH_UNIT}.");
            run_systemctl(&["try-restart", WATCH_UNIT]).with_context(|| {
                format!("installed binary and units, but failed refreshing active {WATCH_UNIT}")
            })?;
        }
        Role::Ap => {
            // Enable only: starting the timer here lets an overdue `OnBootSec=` run of the check
            // race the first `apply-files`, report the missing files as drift and repair them.
            // The caller starts the timer once the files are in place and the first check ran.
            run_systemctl(&["enable", FILES_UNIT, CHECK_TIMER]).context("failed enabling systemd units")?;
            println!(
                "Enabled {FILES_UNIT} and {CHECK_TIMER} (role=ap) without starting them: restart \
                 {FILES_UNIT}, run `check --repair`, then start {CHECK_TIMER} (or reboot)."
            );
        }
    }
    Ok(())
}

fn run_systemctl_status(args: &[&str]) -> Result<()> {
    let out = system_command("systemctl")
        .args(args)
        .stdout(Stdio::inherit())
        // Longer than the 90 s systemd gives a service to stop.
        .limit(Duration::from_secs(120))
        .output()
        .with_context(|| format!("failed spawning systemctl {}", args.join(" ")))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        bail!(
            "systemctl {} failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    eprint!("{stderr}");
    Ok(())
}

/// Whether a failed `systemctl` command only reports a unit systemd never loaded.
fn systemctl_failure_is_benign(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("does not exist") || lower.contains("not loaded")
}

/// Whether `systemctl` itself could not be found, as opposed to a unit or its file.
fn is_not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Stops `unit`; one systemd never loaded counts as stopped.
fn stop_unit(unit: &str, run_systemctl: &mut impl FnMut(&[&str]) -> Result<()>) -> Result<()> {
    run_systemctl(&["stop", unit]).or_else(|err| {
        if systemctl_failure_is_benign(&format!("{err:#}")) {
            Ok(())
        } else {
            Err(err)
        }
    })
}

/// Stops and disables `unit`; one systemd never loaded counts as both.
fn disable_and_stop_unit(unit: &str, run_systemctl: &mut impl FnMut(&[&str]) -> Result<()>) -> Result<()> {
    match run_systemctl(&["disable", "--now", unit]) {
        // Without its unit file, `disable` fails before `--now` stops a still-loaded unit, so stop
        // it explicitly.
        Err(err) if systemctl_failure_is_benign(&format!("{err:#}")) => stop_unit(unit, run_systemctl),
        result => result,
    }
}

/// Names of the tracked units this install no longer installs whose file is still the installed
/// one or is gone: they are stopped and disabled before their file and ledger entry are removed,
/// since systemd keeps running a loaded unit whose file was deleted. An externally modified unit
/// is kept. A unit that only moved to another `systemd_dir` keeps its name and keeps running under
/// its new path.
fn units_to_retire(ledger: &StateLedger, current_units: &[&str]) -> BTreeSet<String> {
    let mut units = BTreeSet::new();
    for file in &ledger.host_files {
        let path = Path::new(&file.path);
        let name = path.file_name().and_then(std::ffi::OsStr::to_str);
        if let Some(name) = name
            && file.logical_key.starts_with("systemd_unit:")
            && !current_units.contains(&name)
            && matches!(
                check_tracked_host_file(file),
                Ok(TrackedFileStatus::Matches | TrackedFileStatus::Missing)
            )
        {
            units.insert(name.to_string());
        }
    }
    units
}

fn copy_if_different(src: &Path, dst: &Path) -> Result<()> {
    let same = match (fs::canonicalize(src), fs::canonicalize(dst)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        let tmp = dst.with_extension("tmp");
        let mut reader =
            fs::File::open(src).with_context(|| format!("failed opening {} for copy", src.display()))?;
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("failed creating temp binary {}", tmp.display()))?;
        let _ = io::copy(&mut reader, &mut writer)
            .with_context(|| format!("failed copying {} to {}", src.display(), tmp.display()))?;
        writer
            .sync_all()
            .with_context(|| format!("failed fsync on {}", tmp.display()))?;
        drop(writer);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)) // NOSONAR: binary must be 0755 so privilege-dropped check probe (nobody) can re-exec it
            .with_context(|| format!("failed chmod 755 on {}", tmp.display()))?;
        fs::rename(&tmp, dst).with_context(|| format!("failed installing {}", dst.display()))?;
    }
    Ok(())
}

pub fn run_install(
    install_dir: &Path,
    config_path: &Path,
    systemd_dir: &Path,
    enable: bool,
    role: Role,
    allow_untested_model: bool,
) -> Result<()> {
    run_install_with_system_info(
        install_dir,
        config_path,
        systemd_dir,
        enable,
        role,
        allow_untested_model,
        Path::new(DEFAULT_UBNTHAL_SYSTEM_INFO),
    )
}

pub fn run_install_with_system_info(
    install_dir: &Path,
    config_path: &Path,
    systemd_dir: &Path,
    enable: bool,
    role: Role,
    allow_untested_model: bool,
    system_info_path: &Path,
) -> Result<()> {
    install_with(
        install_dir,
        config_path,
        systemd_dir,
        enable.then_some(&mut run_systemctl_status),
        &loaded_guard_chains,
        role,
        allow_untested_model,
        system_info_path,
    )
}

/// Installs the binary and units; `systemctl` is `None` for `--no-enable`, which runs no
/// `systemctl` command at all. `loaded_guard_chains` is only called for an online role=ap install
/// that retires gateway units.
#[expect(
    clippy::too_many_arguments,
    reason = "host commands are injected so tests never run them"
)]
fn install_with(
    install_dir: &Path,
    config_path: &Path,
    systemd_dir: &Path,
    mut systemctl: Option<&mut impl FnMut(&[&str]) -> Result<()>>,
    loaded_guard_chains: &dyn Fn() -> Result<Vec<String>>,
    role: Role,
    allow_untested_model: bool,
    system_info_path: &Path,
) -> Result<()> {
    if role == Role::Ap {
        let _ = verify_ap_model_supported(allow_untested_model, system_info_path)?;
    }
    let abs_install = normalize_absolute(install_dir)?;
    let abs_config = normalize_absolute(config_path)?;
    let abs_systemd = normalize_absolute(systemd_dir)?;

    let state_path = state_path_for(&abs_config);
    let current_units = installed_units(role);
    refuse_unfinishable_install(
        &state_path,
        role,
        current_units,
        systemctl.is_some(),
        loaded_guard_chains,
    )?;

    let guard_unit = render_unit_guard(&abs_install, &abs_config)?;
    let files_unit = render_unit_files_service_for_role(&abs_install, &abs_config, role)?;
    let check_unit = render_unit_check_service_for_role(&abs_install, &abs_config, role)?;
    let watch_unit = render_unit_watch_service(&abs_install, &abs_config)?;
    let files_dropin = render_unifi_core_files_dropin(&abs_install, &abs_config)?;

    install_program_files(&abs_install, &abs_config, role)?;
    let first = !abs_systemd.join(GUARD_UNIT).try_exists()?;

    fs::create_dir_all(&abs_systemd).with_context(|| format!("cannot create {}", abs_systemd.display()))?;
    let check_timer = render_unit_check_timer_for_role(role);
    let dropin_dir = abs_systemd.join(UNIFI_CORE_DROPIN_DIR);
    let managed_units: Vec<(&str, PathBuf, &str)> = match role {
        Role::Gateway => {
            fs::create_dir_all(&dropin_dir)
                .with_context(|| format!("cannot create {}", dropin_dir.display()))?;
            vec![
                (
                    "systemd_unit:guard",
                    abs_systemd.join(GUARD_UNIT),
                    guard_unit.as_str(),
                ),
                (
                    "systemd_unit:files",
                    abs_systemd.join(FILES_UNIT),
                    files_unit.as_str(),
                ),
                (
                    "systemd_unit:check_service",
                    abs_systemd.join(CHECK_UNIT),
                    check_unit.as_str(),
                ),
                (
                    "systemd_unit:check_timer",
                    abs_systemd.join(CHECK_TIMER),
                    check_timer.as_str(),
                ),
                (
                    "systemd_unit:watch",
                    abs_systemd.join(WATCH_UNIT),
                    watch_unit.as_str(),
                ),
                (
                    "systemd_dropin:unifi_core_files",
                    dropin_dir.join(UNIFI_CORE_FILES_DROPIN),
                    files_dropin.as_str(),
                ),
            ]
        }
        Role::Ap => vec![
            (
                "systemd_unit:files",
                abs_systemd.join(FILES_UNIT),
                files_unit.as_str(),
            ),
            (
                "systemd_unit:check_service",
                abs_systemd.join(CHECK_UNIT),
                check_unit.as_str(),
            ),
            (
                "systemd_unit:check_timer",
                abs_systemd.join(CHECK_TIMER),
                check_timer.as_str(),
            ),
        ],
    };
    let active_paths: BTreeSet<String> = managed_units
        .iter()
        .map(|(_, path, _)| path.to_string_lossy().into_owned())
        .collect();
    let retiring = record_managed_units(&state_path, role, &managed_units, current_units)?;

    // Stop and disable retired units without holding the state lock, which a stopping unit (the
    // watch service) may wait for.
    let mut retired_errors = Vec::new();
    let disabled = disable_retired_units(&retiring, systemctl.as_deref_mut(), &mut retired_errors);
    unlink_retired_files(
        &state_path,
        &active_paths,
        current_units,
        &disabled,
        &mut retired_errors,
    )?;

    match role {
        Role::Gateway => {
            println!(
                "Installed binary, systemd units, and unifi-core integration drop-in into {}",
                abs_systemd.display()
            );
            if first {
                println!("{REBOOT_ONCE}");
            }
        }
        Role::Ap => println!(
            "Installed binary and AP-mode systemd units into {}",
            abs_systemd.display()
        ),
    }

    if let Some(run) = systemctl {
        enable_and_refresh_units_with(role, run)?;
    }

    if !retired_errors.is_empty() {
        bail!(
            "install updated current units, but retiring previous systemd files failed:\n- {}",
            retired_errors.join("\n- ")
        );
    }

    Ok(())
}

/// Names of the units `role` installs.
fn installed_units(role: Role) -> &'static [&'static str] {
    match role {
        Role::Gateway => &[GUARD_UNIT, FILES_UNIT, CHECK_UNIT, CHECK_TIMER, WATCH_UNIT],
        Role::Ap => &[FILES_UNIT, CHECK_UNIT, CHECK_TIMER],
    }
}

/// Refuses what install cannot finish before it changes anything: a role=ap install while the
/// ledger still holds gateway state, an offline (`--no-enable`) install that would retire units,
/// and an online role=ap install that retires gateway units while the guard chains are loaded.
fn refuse_unfinishable_install(
    state_path: &Path,
    role: Role,
    current_units: &[&str],
    online: bool,
    loaded_guard_chains: &dyn Fn() -> Result<Vec<String>>,
) -> Result<()> {
    let mut gateway_units_tracked = false;
    if state_path.try_exists()? {
        let ledger = load_ledger(state_path)?;
        gateway_units_tracked = ledger.host_files.iter().any(|file| {
            let name = Path::new(&file.path)
                .file_name()
                .and_then(std::ffi::OsStr::to_str);
            file.logical_key.starts_with("systemd_unit:") && name.is_some_and(|n| !current_units.contains(&n))
        });
        if role == Role::Ap
            && let Some(reason) = ap_role_gateway_blocker(&ledger)
        {
            bail!("refusing to install role=ap: {reason}");
        }
        let retiring = units_to_retire(&ledger, current_units);
        if !online && !retiring.is_empty() {
            bail!(
                "refusing to install with --no-enable: retired units {} may still be enabled or running \
                 (re-run install without --no-enable to stop, disable and remove them)",
                retiring.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
    }
    // Tracked gateway-only units (retired, or kept because they were edited) mean this was a
    // gateway install, whose egress chains may be loaded.
    if role == Role::Ap && online && gateway_units_tracked {
        let loaded = loaded_guard_chains()?;
        if !loaded.is_empty() {
            bail!(
                "refusing to install role=ap: the gateway egress firewall chains are still loaded ({}); \
                 set \"role\": \"gateway\" again, run 'picket-unifi-guard remove' (or 'uninstall') to \
                 remove them, then switch to \"role\": \"ap\" and retry",
                loaded.join(", ")
            );
        }
    }
    Ok(())
}

/// What keeps a role=ap host from being handled as an AP yet, and what is only worth a warning.
#[derive(Debug, Default)]
pub(crate) struct ApConversion {
    /// Why the role=ap files must wait, and how to finish the switch from role=gateway.
    pub(crate) blocker: Option<String>,
    pub(crate) warnings: Vec<String>,
}

/// Finds the gateway firewall chains and units left when the configuration changed to role=ap
/// without `install`, which alone stops and removes the units. `install` keeps an externally
/// modified unit too, so that is only a warning, as is a failed search for chains: an AP that never
/// was a gateway must not fail for its iptables.
pub(crate) fn unfinished_ap_conversion(ledger: &StateLedger, chains: GuardChainScan) -> ApConversion {
    let current_units = installed_units(Role::Ap);
    let mut conversion = ApConversion::default();
    for file in &ledger.host_files {
        let name = Path::new(&file.path)
            .file_name()
            .and_then(std::ffi::OsStr::to_str);
        if file.logical_key.starts_with("systemd_unit:")
            && name.is_some_and(|n| !current_units.contains(&n))
            && !matches!(
                check_tracked_host_file(file),
                Ok(TrackedFileStatus::Matches | TrackedFileStatus::Missing)
            )
        {
            conversion.warnings.push(format!(
                "kept gateway-only unit {} because it was modified externally or cannot be read; \
                 stop, disable and remove it by hand if it is not needed",
                file.path
            ));
        }
    }
    for err in chains.errors {
        conversion
            .warnings
            .push(format!("cannot rule out leftover gateway firewall chains: {err}"));
    }
    let units = units_to_retire(ledger, current_units);
    if !chains.loaded.is_empty() {
        conversion.blocker = Some(format!(
            "the gateway egress firewall chains are still loaded ({}); set \"role\": \"gateway\" again, \
             run 'picket-unifi-guard uninstall' to stop the gateway units and remove the chains, then \
             switch to \"role\": \"ap\" and run 'picket-unifi-guard install'",
            chains.loaded.join(", ")
        ));
    } else if !units.is_empty() {
        conversion.blocker = Some(format!(
            "the switch from role=gateway is not finished: units {} are still tracked; run \
             'picket-unifi-guard install' (without --no-enable) to stop, disable and remove them",
            units.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    conversion
}

/// Installs the binary, the example configs and, when `abs_config` is absent, a default config.
fn install_program_files(abs_install: &Path, abs_config: &Path, role: Role) -> Result<()> {
    let created_install_dir = !abs_install.try_exists()?;
    fs::create_dir_all(abs_install).with_context(|| format!("cannot create {}", abs_install.display()))?;
    if created_install_dir {
        fs::set_permissions(abs_install, fs::Permissions::from_mode(0o755)) // NOSONAR: install dir must be traversable by privilege-dropped check probe user (nobody)
            .with_context(|| format!("cannot chmod {}", abs_install.display()))?;
    }
    let exe = env::current_exe().context("cannot determine current executable path")?;
    let dst_bin = abs_install.join(BIN_NAME);
    copy_if_different(&exe, &dst_bin)?;

    let example_dst = abs_install.join("egress.example.json");
    fs::write(&example_dst, EXAMPLE_CONFIG)
        .with_context(|| format!("cannot write {}", example_dst.display()))?;
    let ap_example_dst = abs_install.join("egress.ap.example.json");
    fs::write(&ap_example_dst, AP_EXAMPLE_CONFIG)
        .with_context(|| format!("cannot write {}", ap_example_dst.display()))?;

    if !abs_config.try_exists()? {
        if let Some(parent) = abs_config.parent() {
            fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        let template = match role {
            Role::Gateway => EXAMPLE_CONFIG,
            Role::Ap => AP_EXAMPLE_CONFIG,
        };
        // Whole or not at all: the next install keeps whatever is there.
        atomic_write_bytes_with_mode(abs_config, template.as_bytes(), 0o640, None, || Ok(()))?;
        println!(
            "Created default config at {} (role={})",
            abs_config.display(),
            role.as_str()
        );
    }
    Ok(())
}

/// Under the state lock: re-checks the role=ap refusal, writes the current units and records them
/// in the ledger, then returns the tracked units to retire.
fn record_managed_units(
    state_path: &Path,
    role: Role,
    managed_units: &[(&str, PathBuf, &str)],
    current_units: &[&str],
) -> Result<BTreeSet<String>> {
    let _lock = acquire_state_file_lock(state_path)?;
    let mut ledger = load_ledger_unlocked(state_path)?;
    if role == Role::Ap
        && let Some(reason) = ap_role_gateway_blocker(&ledger)
    {
        bail!("refusing to install role=ap: {reason}");
    }

    // Check existing untracked files before writing so install never silently clobbers an
    // unrelated admin-authored file.
    for (_, path, content) in managed_units {
        let path_str = path.to_string_lossy();
        let is_tracked = ledger.host_files.iter().any(|f| f.path == path_str);
        if !is_tracked {
            match fs::read_to_string(path) {
                Ok(existing) if existing != *content && !existing.contains("picket-unifi-guard") => {
                    bail!(
                        "refusing to overwrite unmanaged systemd file {} \
                         (not tracked in unifi-state.json and does not reference picket-unifi-guard)",
                        path.display()
                    );
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| format!("cannot read {}", path.display()));
                }
            }
        }
    }

    // Atomically install each unit BEFORE recording its new SHA-256 in the ledger so a failed
    // write never corrupts the unit on disk or commits a hash for bytes that were not installed.
    for (logical_key, path, content) in managed_units {
        let path_str = path.to_string_lossy().into_owned();
        atomic_write_0644(path, content).with_context(|| format!("cannot write {}", path.display()))?;
        ledger.record_host_file(TrackedHostFile {
            logical_key: (*logical_key).to_string(),
            path: path_str,
            sha256: sha256_hex(content.as_bytes()),
            lifecycle: FileLifecycle::Persistent,
            extra: BTreeMap::new(),
        });
        save_ledger_unlocked(state_path, &ledger)?;
    }
    Ok(units_to_retire(&ledger, current_units))
}

/// Stops and disables each retired unit and returns those disabled; a unit systemd never loaded
/// counts as disabled. Each failure is pushed to `errors`, and that unit is kept.
fn disable_retired_units(
    retiring: &BTreeSet<String>,
    mut systemctl: Option<&mut impl FnMut(&[&str]) -> Result<()>>,
    errors: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut disabled = BTreeSet::new();
    for unit in retiring {
        let result = match systemctl.as_deref_mut() {
            Some(run) => disable_and_stop_unit(unit, run),
            None => Err(anyhow::anyhow!("install ran with --no-enable")),
        };
        if let Err(err) = result {
            errors.push(format!(
                "kept retired unit {unit} because stopping and disabling it failed: {err:#}"
            ));
            continue;
        }
        disabled.insert(unit.clone());
    }
    disabled
}

/// Under the state lock: unlinks and forgets the tracked units and drop-ins this install no longer
/// installs. Retired units that were not disabled stay tracked, and so do externally modified
/// files, which are reported in `errors`.
fn unlink_retired_files(
    state_path: &Path,
    active_paths: &BTreeSet<String>,
    current_units: &[&str],
    disabled: &BTreeSet<String>,
    errors: &mut Vec<String>,
) -> Result<()> {
    let _lock = acquire_state_file_lock(state_path)?;
    let mut ledger = load_ledger_unlocked(state_path)?;
    for obsolete in ledger.obsolete_host_files(&["systemd_unit:", "systemd_dropin:"], active_paths) {
        let p = Path::new(&obsolete.path);
        match check_tracked_host_file(&obsolete) {
            Ok(TrackedFileStatus::Matches) => {
                // Keep a retired unit that was not stopped and disabled above.
                if keeps_retired_unit(&obsolete, current_units, disabled) {
                    continue;
                }
                if let Err(err) = fs::remove_file(p)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    errors.push(format!("failed removing retired {}: {err}", p.display()));
                    continue;
                }
                if let Some(parent) = p.parent()
                    && parent
                        .file_name()
                        .and_then(std::ffi::OsStr::to_str)
                        .is_some_and(|n| n.ends_with(".service.d"))
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of drop-in dir if now empty"
                    )]
                    let _ = fs::remove_dir(parent);
                }
                let _ = ledger.remove_host_file(&obsolete.path);
            }
            // Systemd keeps running a loaded unit whose file is gone: forget a retired one only once
            // it was stopped and disabled above.
            Ok(TrackedFileStatus::Missing) => {
                if !keeps_retired_unit(&obsolete, current_units, disabled) {
                    let _ = ledger.remove_host_file(&obsolete.path);
                }
            }
            Ok(TrackedFileStatus::ModifiedExternally { .. }) => {
                errors.push(format!(
                    "refusing to delete externally modified retired systemd file {} \
                     (SHA-256 differs from state ledger)",
                    p.display()
                ));
            }
            Err(err) => {
                errors.push(format!("cannot verify retired {}: {err}", p.display()));
            }
        }
    }
    save_ledger_unlocked(state_path, &ledger)
}

/// Whether `file` is a unit this install retires but did not stop and disable, so it stays.
fn keeps_retired_unit(file: &TrackedHostFile, current_units: &[&str], disabled: &BTreeSet<String>) -> bool {
    let path = Path::new(&file.path);
    let Some(unit_name) = path.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    file.logical_key.starts_with("systemd_unit:")
        && !current_units.contains(&unit_name)
        && !disabled.contains(unit_name)
}

/// Unlinks and forgets the installed units and drop-ins, except the units named in `kept`, and
/// returns what failed. Externally modified and untracked files stay.
fn remove_tracked_systemd_files(
    systemd_dir: &Path,
    state_path: &Path,
    kept: &BTreeSet<&str>,
) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    let abs_systemd = normalize_absolute(systemd_dir)?;
    let _lock = acquire_state_file_lock(state_path)?;
    let mut ledger = load_ledger_unlocked(state_path)?;

    let mut candidate_paths = BTreeSet::from(own_systemd_files(&abs_systemd));
    for entry in &ledger.host_files {
        if entry.logical_key.starts_with("systemd_unit:") || entry.logical_key.starts_with("systemd_dropin:")
        {
            candidate_paths.insert(PathBuf::from(&entry.path));
        }
    }
    candidate_paths.retain(|path| {
        let name = path.file_name().and_then(std::ffi::OsStr::to_str);
        name.is_none_or(|name| !kept.contains(name))
    });

    let mut removals = Vec::new();
    for path in candidate_paths {
        match check_remove_tracked_file(&path, Some(&ledger)) {
            Ok(TrackedRemoveAction::Delete) => {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        errors.push(format!("failed removing {}: {err}", path.display()));
                        continue;
                    }
                }
                if let Some(parent) = path.parent()
                    && parent
                        .file_name()
                        .and_then(std::ffi::OsStr::to_str)
                        .is_some_and(|n| n.ends_with(".service.d"))
                    && let Err(err) = fs::remove_dir(parent)
                    && !matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                    )
                {
                    errors.push(format!("failed removing empty {}: {err}", parent.display()));
                }
                removals.push(path.to_string_lossy().into_owned());
            }
            Ok(TrackedRemoveAction::DropMissing) => {
                removals.push(path.to_string_lossy().into_owned());
            }
            Ok(TrackedRemoveAction::RefuseModified) => {
                errors.push(format!(
                    "refusing to delete externally modified tracked systemd file {} \
                     (SHA-256 differs from state ledger)",
                    path.display()
                ));
            }
            Ok(TrackedRemoveAction::Untracked) => {
                if fs::symlink_metadata(&path).is_ok() {
                    errors.push(format!(
                        "untracked systemd file {} remains on disk (not in unifi-state.json; \
                         inspect and run 'picket-unifi-guard cleanup-orphans --files --yes')",
                        path.display()
                    ));
                }
            }
            Err(err) => errors.push(format!("{err:#}")),
        }
    }

    if !removals.is_empty() {
        for p in &removals {
            let _ = ledger.remove_host_file(p);
        }
        save_ledger_unlocked(state_path, &ledger)?;
    }

    Ok(errors)
}

fn cleanup_lock_files_if_ledger_absent(state_path: &Path, prior_errors: &[String]) {
    if !prior_errors.is_empty() {
        return;
    }
    let ledger_absent = matches!(
        fs::symlink_metadata(state_path),
        Err(err) if err.kind() == io::ErrorKind::NotFound
    );
    if ledger_absent && let Err(err) = remove_lock_files(state_path) {
        eprintln!("WARNING: left advisory lock files in place: {err:#}");
    }
}

/// Stops, disables and removes the installed units. Returns what failed and the units it kept: one
/// that may still run keeps its file and ledger entry, so running uninstall again retries it.
fn uninstall_units(
    systemd_dir: &Path,
    state_path: &Path,
    role: Role,
    run_systemctl: &mut impl FnMut(&[&str]) -> Result<()>,
) -> (Vec<String>, BTreeSet<&'static str>) {
    let mut errors = Vec::new();
    let mut kept = BTreeSet::new();
    // Whether any command ran: a `systemctl` that only goes missing later leaves units running.
    let has_systemctl = Cell::new(false);
    let mut run_systemctl = |args: &[&str]| {
        let result = run_systemctl(args);
        if !result.as_ref().is_err_and(is_not_found) {
            has_systemctl.set(true);
        }
        result
    };
    // Each unit on its own, so the gateway-only units a role=ap host never had, or one failure,
    // cannot keep the others running. The timer goes before the check service it starts, which has
    // nothing to disable.
    for unit in [CHECK_TIMER, CHECK_UNIT, WATCH_UNIT, FILES_UNIT, GUARD_UNIT] {
        // A check that outlives uninstall can provision Layer 2 SNAT again, which UniFi reloads
        // at every boot. Only the guard unit restores Picket's exemption from it then.
        if unit == GUARD_UNIT
            && role == Role::Gateway
            && (kept.contains(CHECK_TIMER) || kept.contains(CHECK_UNIT))
        {
            errors.push(format!(
                "kept {unit} and its chains because a check may still run"
            ));
            kept.insert(unit);
            continue;
        }
        let result = if unit == CHECK_UNIT {
            stop_unit(unit, &mut run_systemctl)
        } else {
            disable_and_stop_unit(unit, &mut run_systemctl)
        };
        match result {
            Ok(()) => {}
            Err(_) if !has_systemctl.get() => {
                eprintln!("WARNING: systemctl not found; skipping unit stop/disable.");
                break;
            }
            Err(err) => {
                errors.push(format!("kept {unit} because it may still run: {err:#}"));
                kept.insert(unit);
            }
        }
    }

    match remove_tracked_systemd_files(systemd_dir, state_path, &kept) {
        Ok(unit_errors) => errors.extend(unit_errors),
        Err(err) => errors.push(format!("{err:#}")),
    }

    if has_systemctl.get()
        && let Err(err) = run_systemctl(&["daemon-reload"])
    {
        errors.push(format!("{err:#}"));
    }
    (errors, kept)
}

/// Removes the directory the guard creates for `default_status_path`, unless other health reports
/// are in it. The directory of a configured status file may be someone else's, so it stays. An empty
/// directory left behind does no harm, so a failure only warns.
fn remove_default_status_dir_if_empty(status_path: &Path, default_status_path: &Path) {
    if status_path == default_status_path
        && let Some(dir) = default_status_path.parent()
        && let Err(err) = remove_empty_dir_best_effort(dir)
    {
        eprintln!("WARNING: {err:#}");
    }
}

pub fn run_uninstall(
    systemd_dir: &Path,
    status_file: Option<&Path>,
    blackhole_ipv4: Ipv4Addr,
    force: bool,
    role: Role,
    state_path: &Path,
) -> Result<()> {
    // Check before touching systemd units so a refused uninstall leaves the boot unit intact
    // rather than dropping PICKET-EGRESS-NAT on the next reboot while UniFi SNAT stays loaded.
    // The controller lock stays held until the chains are removed, so the check still holds then.
    let removal = if role == Role::Gateway {
        Some(ensure_safe_to_remove_nat(blackhole_ipv4, state_path, force)?)
    } else {
        None
    };

    if role == Role::Gateway {
        // First, or it would put a guard back.
        crate::update::forget(state_path, systemd_dir, &mut run_systemctl_status)
            .context("cannot stop the update of the guard; nothing was uninstalled")?;
    }
    let (mut errors, kept) = uninstall_units(systemd_dir, state_path, role, &mut run_systemctl_status);

    if let Some(status_path) = status_file {
        if is_reserved_state_or_lock_path(status_path, Some(state_path)) {
            errors.push(format!(
                "refusing to unlink status_file {} because it aliases the state ledger or its lock files",
                status_path.display()
            ));
        } else {
            match fs::remove_file(status_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => errors.push(format!(
                    "failed removing status file {}: {err}",
                    status_path.display()
                )),
            }
            remove_default_status_dir_if_empty(status_path, Path::new(DEFAULT_STATUS_FILE));
        }
    }

    if let Err(err) = remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE)) {
        errors.push(format!("{err:#}"));
    }

    if let Some((controller_lock, gone)) = removal {
        // The chains go only with the guard unit, which would load them again at boot. Any other
        // unit kept above does not hold them up. A rerun removes what is left.
        if !kept.contains(GUARD_UNIT)
            && let Err(err) = remove_guard_chains(controller_lock.as_ref(), state_path, &gone)
        {
            errors.push(format!("{err:#}"));
        }
        // Release the controller lock before lock-file cleanup, which leaves a held lock file in place.
        drop(controller_lock);
    }

    if let Err(err) = remove_managed_files(state_path) {
        errors.push(format!(
            "failed removing managed UniFi OS integration files: {err:#}"
        ));
    }

    let scan_ledger = match load_ledger(state_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("WARNING: {err:#}; scanning host directories against an empty ledger");
            StateLedger::new(ManagedOwner::Guard)
        }
    };
    let scan_paths = ManagedFilePaths {
        systemd_dir: Some(systemd_dir),
        ..ManagedFilePaths::for_state(state_path)
    };
    if let Ok(untracked) = scan_untracked_host_files(scan_paths, &scan_ledger)
        && !untracked.is_empty()
    {
        eprintln!(
            "WARNING: {} untracked host file(s) matching picket-unifi-guard prefix remain (not auto-deleted):",
            untracked.len()
        );
        for item in untracked {
            eprintln!("  {}", item.path);
        }
        eprintln!("  Run 'picket-unifi-guard cleanup-orphans --files --yes' to remove them.");
    }

    if let Some(left) = left_in_unifi_warning(&scan_ledger, role) {
        eprintln!("WARNING: {left}.");
    }

    cleanup_lock_files_if_ledger_absent(state_path, &errors);

    if !errors.is_empty() {
        bail!("uninstall encountered errors:\n- {}", errors.join("\n- "));
    }

    println!(
        "Uninstalled systemd units from {} (config files preserved).",
        systemd_dir.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_CONFIG_PATH, DEFAULT_INSTALL_DIR};

    /// An install never overwrites a unit file that somebody else wrote, but takes over its own.
    #[test]
    fn a_foreign_unit_file_is_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("unifi-state.json");
        let path = tmp.path().join("picket-x.service");
        let install = |content: &str| {
            let units = [("systemd_unit:picket-x.service", path.clone(), content)];
            record_managed_units(&state, Role::Gateway, &units, &["picket-x.service"])
        };
        fs::write(&path, "[Unit]\nDescription=mine\n").unwrap();
        let err = install("[Unit]\nDescription=new\n").unwrap_err();
        assert!(format!("{err:#}").contains("refusing to overwrite"), "{err:#}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "[Unit]\nDescription=mine\n");
        // One that can't be read as text is no reason to go on either.
        fs::write(&path, [0xff, 0xfe]).unwrap();
        install("[Unit]\nDescription=new\n").unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), [0xff, 0xfe]);
        // The guard's own from an install that lost its ledger.
        fs::write(&path, "[Service]\nExecStart=/data/picket-unifi-guard/x\n").unwrap();
        install("[Unit]\nDescription=new\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "[Unit]\nDescription=new\n");
        // Now it is tracked: an update replaces it.
        install("[Unit]\nDescription=newer\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "[Unit]\nDescription=newer\n");
    }

    #[test]
    fn install_writes_units_with_restart_and_preserves_existing_config() {
        let tmp = tempfile::tempdir().unwrap();
        let inst_dir = tmp.path().join("install");
        let sysd_dir = tmp.path().join("systemd");
        let cfg_path = inst_dir.join("egress.json");

        // As an install cut short leaves it: the atomic writer deletes it when it writes the config.
        fs::create_dir_all(&inst_dir).unwrap();
        let left = inst_dir.join(format!(".picket-managed.tmp.{}.0", i32::MAX));
        fs::write(&left, "{").unwrap();
        run_install(&inst_dir, &cfg_path, &sysd_dir, false, Role::Gateway, false).unwrap();
        assert!(inst_dir.join(BIN_NAME).try_exists().unwrap());
        assert!(cfg_path.try_exists().unwrap());

        let guard_unit = fs::read_to_string(sysd_dir.join(GUARD_UNIT)).unwrap();
        assert!(guard_unit.contains("Before=sysinit.target network-init.service udapi-server.service"));
        assert!(guard_unit.contains("Restart=on-failure"));
        assert!(guard_unit.contains("RestartSec=5"));
        assert!(guard_unit.contains("RequiresMountsFor="));
        assert!(guard_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(guard_unit.contains("MemoryHigh=48M"));
        assert!(guard_unit.contains("MemoryMax=64M"));
        assert!(guard_unit.contains("MemorySwapMax=0"));
        assert!(guard_unit.contains("TasksMax=32"));
        assert!(guard_unit.contains("\nTimeoutStartSec=2min\nTimeoutStopSec=10s\n"));
        assert!(!guard_unit.contains("ExecStop="));

        let files_unit = fs::read_to_string(sysd_dir.join(FILES_UNIT)).unwrap();
        assert!(files_unit.contains(&format!("After={GUARD_UNIT} sysinit.target")));
        // Gateways have no mesh-mode.target: naming it makes `systemctl enable` warn.
        assert!(files_unit.contains("\nWantedBy=multi-user.target\n"));
        assert!(!files_unit.contains("mesh-mode.target"));
        assert!(!files_unit.contains("Requires="));
        assert!(files_unit.contains(
            "Before=bt.service bt_hci.service ble-http-transport.service bluetooth.service syslog-ng.service linkcheck.service mcagent.service unifi-core.service unifi.service"
        ));
        assert!(files_unit.contains("apply-files\n"));
        assert!(files_unit.contains("RequiresMountsFor="));
        assert!(files_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(files_unit.contains("MemoryHigh=64M"));
        assert!(files_unit.contains("MemoryMax=96M"));
        assert!(files_unit.contains("MemorySwapMax=0"));
        assert!(files_unit.contains("TasksMax=64"));
        assert!(files_unit.contains("\nTimeoutStartSec=3min\nTimeoutStopSec=10s\n"));

        let check_unit = fs::read_to_string(sysd_dir.join(CHECK_UNIT)).unwrap();
        assert!(check_unit.contains("check --repair"));
        assert!(check_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(check_unit.contains("MemoryHigh=64M"));
        assert!(check_unit.contains("MemoryMax=96M"));
        assert!(check_unit.contains("MemorySwapMax=0"));
        assert!(check_unit.contains("CPUQuota=50%"));
        assert!(check_unit.contains("TasksMax=64"));
        assert!(check_unit.contains("\nTimeoutStartSec=10min\nTimeoutStopSec=10s\n"));

        let watch_unit = fs::read_to_string(sysd_dir.join(WATCH_UNIT)).unwrap();
        assert!(watch_unit.contains(" watch\n"));
        assert!(watch_unit.contains("StartLimitIntervalSec=300"));
        assert!(watch_unit.contains("StartLimitBurst=5"));
        assert!(watch_unit.contains("Restart=on-failure"));
        assert!(watch_unit.contains("\nWatchdogSec=20min\nTimeoutStopSec=10s\n"));
        assert!(watch_unit.contains("RequiresMountsFor="));
        assert!(watch_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(watch_unit.contains("MemoryHigh=32M"));
        assert!(watch_unit.contains("MemoryMax=48M"));
        assert!(watch_unit.contains("MemorySwapMax=0"));
        assert!(watch_unit.contains("CPUQuota=25%"));
        assert!(watch_unit.contains("TasksMax=32"));

        let files_dropin =
            fs::read_to_string(sysd_dir.join(UNIFI_CORE_DROPIN_DIR).join(UNIFI_CORE_FILES_DROPIN)).unwrap();
        assert!(files_dropin.contains("ExecStartPre=+-"));
        assert!(files_dropin.contains("apply-files --http-only --no-reload"));
        assert!(
            !files_dropin.contains("RequiresMountsFor="),
            "unifi-core drop-in must not add hard mount requirements onto unifi-core.service"
        );
        assert!(
            !files_dropin.contains("MemoryHigh=")
                && !files_dropin.contains("MemoryMax=")
                && !files_dropin.contains("MemorySwapMax=")
                && !files_dropin.contains("CPUQuota=")
                && !files_dropin.contains("TasksMax=")
                && !files_dropin.contains("Environment="),
            "unifi-core drop-in must never impose resource limits onto unifi-core.service"
        );

        assert!(!left.try_exists().unwrap());
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), EXAMPLE_CONFIG);
        assert_eq!(
            fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Re-install must preserve customized config
        fs::write(&cfg_path, r#"{"mode":"monitor"}"#).unwrap();
        run_install(&inst_dir, &cfg_path, &sysd_dir, false, Role::Gateway, false).unwrap();
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), r#"{"mode":"monitor"}"#);
    }

    #[test]
    fn install_ap_role_installs_only_ap_units_and_enforces_tested_models() {
        let tmp = tempfile::tempdir().unwrap();
        let inst_dir = tmp.path().join("install");
        let sysd_dir = tmp.path().join("systemd");
        let cfg_path = inst_dir.join("egress.json");
        let ux_info = tmp.path().join("ux.info");
        let other_info = tmp.path().join("other.info");
        fs::write(&ux_info, "systemid=a667\nshortname=UX\n").unwrap();
        fs::write(&other_info, "systemid=beef\nshortname=U7Pro\n").unwrap();

        // Untested AP model is refused by default.
        assert!(
            run_install_with_system_info(
                &inst_dir,
                &cfg_path,
                &sysd_dir,
                false,
                Role::Ap,
                false,
                &other_info
            )
            .is_err()
        );
        assert!(!sysd_dir.join(FILES_UNIT).try_exists().unwrap());

        // Tested UX model succeeds and writes only files + check service + check timer.
        run_install_with_system_info(&inst_dir, &cfg_path, &sysd_dir, false, Role::Ap, false, &ux_info)
            .unwrap();
        assert!(sysd_dir.join(FILES_UNIT).try_exists().unwrap());
        assert!(sysd_dir.join(CHECK_UNIT).try_exists().unwrap());
        assert!(sysd_dir.join(CHECK_TIMER).try_exists().unwrap());
        assert!(!sysd_dir.join(GUARD_UNIT).try_exists().unwrap());
        assert!(!sysd_dir.join(WATCH_UNIT).try_exists().unwrap());
        assert!(!sysd_dir.join(UNIFI_CORE_DROPIN_DIR).try_exists().unwrap());

        let files_unit = fs::read_to_string(sysd_dir.join(FILES_UNIT)).unwrap();
        assert!(files_unit.contains("WantedBy=multi-user.target mesh-mode.target\n"));
        assert!(files_unit.contains("Before=bt.service bt_hci.service"));
        assert!(!files_unit.contains("After=picket-unifi-guard.service"));

        let check_unit = fs::read_to_string(sysd_dir.join(CHECK_UNIT)).unwrap();
        assert!(check_unit.contains("After=picket-unifi-guard-files.service network-online.target\n"));

        // AP units describe the AP guard, never the gateway's egress guard.
        let check_timer = fs::read_to_string(sysd_dir.join(CHECK_TIMER)).unwrap();
        for unit in [&files_unit, &check_unit, &check_timer] {
            let description = unit.lines().find(|l| l.starts_with("Description=")).unwrap();
            assert!(description.contains("AP guard"), "{description}");
            assert!(!description.contains("egress"), "{description}");
            assert!(!description.contains("gateway"), "{description}");
        }

        let created_cfg = fs::read_to_string(&cfg_path).unwrap();
        assert!(created_cfg.contains(r#""role": "ap""#));
    }

    #[test]
    fn rejects_unsafe_systemd_paths() {
        assert!(render_unit_guard(Path::new("/data/my guard"), Path::new("/data/egress.json")).is_err());
        assert!(render_unit_guard(Path::new("/data/guard"), Path::new("/data/%i.json")).is_err());
        assert!(render_unit_guard(Path::new("relative/dir"), Path::new("/data/egress.json")).is_err());
    }

    #[test]
    fn committed_systemd_units_match_rendered_defaults_verbatim() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("systemd");
        let default_dir = Path::new(DEFAULT_INSTALL_DIR);
        let default_cfg = Path::new(DEFAULT_CONFIG_PATH);

        assert_eq!(
            fs::read_to_string(root.join(GUARD_UNIT)).unwrap(),
            render_unit_guard(default_dir, default_cfg).unwrap()
        );
        assert_eq!(
            fs::read_to_string(root.join(FILES_UNIT)).unwrap(),
            render_unit_files_service(default_dir, default_cfg).unwrap()
        );
        assert_eq!(
            fs::read_to_string(root.join(CHECK_UNIT)).unwrap(),
            render_unit_check_service(default_dir, default_cfg).unwrap()
        );
        assert_eq!(
            fs::read_to_string(root.join(CHECK_TIMER)).unwrap(),
            render_unit_check_timer()
        );
        assert_eq!(
            fs::read_to_string(root.join(WATCH_UNIT)).unwrap(),
            render_unit_watch_service(default_dir, default_cfg).unwrap()
        );
        assert_eq!(
            fs::read_to_string(root.join(UNIFI_CORE_DROPIN_DIR).join(UNIFI_CORE_FILES_DROPIN)).unwrap(),
            render_unifi_core_files_dropin(default_dir, default_cfg).unwrap()
        );
    }

    #[test]
    fn uninstall_removes_only_an_empty_default_status_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("picket-health");
        let default_path = dir.join("picket-unifi-guard.json");
        fs::create_dir(&dir).unwrap();

        remove_default_status_dir_if_empty(&dir.join("custom.json"), &default_path);
        assert!(
            dir.try_exists().unwrap(),
            "a configured status file's directory stays"
        );

        let other_report = dir.join("other.json");
        fs::write(&other_report, "{}").unwrap();
        remove_default_status_dir_if_empty(&default_path, &default_path);
        assert!(other_report.try_exists().unwrap());

        fs::remove_file(&other_report).unwrap();
        remove_default_status_dir_if_empty(&default_path, &default_path);
        assert!(!dir.try_exists().unwrap());

        // A second uninstall finds nothing to remove.
        remove_default_status_dir_if_empty(&default_path, &default_path);
        assert!(!dir.try_exists().unwrap());
    }

    #[test]
    fn remove_files_dropin_cleans_empty_dir_and_preserves_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let sysd = tmp.path().join("systemd");
        let state_path = tmp.path().join("unifi-state.json");
        let dir = sysd.join(UNIFI_CORE_DROPIN_DIR);
        let dropin_path = dir.join(UNIFI_CORE_FILES_DROPIN);
        fs::create_dir_all(&dir).unwrap();
        fs::write(&dropin_path, "[Service]\n").unwrap();
        crate::state::update_ledger(&state_path, |l| {
            l.record_host_file(TrackedHostFile {
                logical_key: "systemd_dropin:unifi_core_files".into(),
                path: dropin_path.to_string_lossy().into_owned(),
                sha256: sha256_hex(b"[Service]\n"),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();

        let errs = remove_tracked_systemd_files(&sysd, &state_path, &BTreeSet::new()).unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        assert!(!dir.try_exists().unwrap());

        // When another drop-in exists in the same directory, only ours is removed.
        fs::create_dir_all(&dir).unwrap();
        fs::write(&dropin_path, "[Service]\n").unwrap();
        fs::write(dir.join("other.conf"), "[Service]\n").unwrap();
        crate::state::update_ledger(&state_path, |l| {
            l.record_host_file(TrackedHostFile {
                logical_key: "systemd_dropin:unifi_core_files".into(),
                path: dropin_path.to_string_lossy().into_owned(),
                sha256: sha256_hex(b"[Service]\n"),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();

        let errs = remove_tracked_systemd_files(&sysd, &state_path, &BTreeSet::new()).unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        assert!(!dropin_path.try_exists().unwrap());
        assert!(dir.join("other.conf").try_exists().unwrap());
    }

    #[test]
    fn enable_and_refresh_runs_daemon_reload_enable_and_try_restart_watch() {
        let mut calls: Vec<Vec<String>> = Vec::new();
        enable_and_refresh_units_with(Role::Gateway, &mut |args| {
            calls.push(args.iter().map(|s| (*s).to_string()).collect());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            vec![
                vec!["daemon-reload"],
                vec!["enable", GUARD_UNIT, FILES_UNIT, CHECK_TIMER, WATCH_UNIT],
                vec!["try-restart", WATCH_UNIT],
            ]
        );

        let mut ap_calls: Vec<Vec<String>> = Vec::new();
        enable_and_refresh_units_with(Role::Ap, &mut |args| {
            ap_calls.push(args.iter().map(|s| (*s).to_string()).collect());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            ap_calls,
            vec![vec!["daemon-reload"], vec!["enable", FILES_UNIT, CHECK_TIMER],]
        );

        let err = enable_and_refresh_units_with(Role::Gateway, &mut |args| {
            if args.first() == Some(&"try-restart") {
                bail!("systemctl try-restart failed (exit status: 1)");
            }
            Ok(())
        })
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("installed binary and units"));
        assert!(msg.contains(WATCH_UNIT));
    }

    #[test]
    fn install_tracks_units_retires_obsolete_and_refuses_modified_on_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let inst_dir = tmp.path().join("install");
        let sysd_dir = tmp.path().join("systemd");
        let cfg_path = inst_dir.join("egress.json");
        let state_path = state_path_for(&cfg_path);

        run_install(&inst_dir, &cfg_path, &sysd_dir, false, Role::Gateway, false).unwrap();
        let ledger = load_ledger(&state_path).unwrap();
        assert_eq!(ledger.host_files.len(), 6);

        // Simulate an obsolete unit tracked by an earlier release; re-running install cleans it.
        let legacy_unit = sysd_dir.join("picket-unifi-guard-legacy.service");
        fs::write(&legacy_unit, "[Unit]\nDescription=Legacy\n").unwrap();
        crate::state::update_ledger(&state_path, |l| {
            l.record_host_file(TrackedHostFile {
                logical_key: "systemd_unit:legacy".into(),
                path: legacy_unit.to_string_lossy().into_owned(),
                sha256: sha256_hex(b"[Unit]\nDescription=Legacy\n"),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();

        let mut disabled = Vec::new();
        let mut systemctl = |args: &[&str]| {
            if args.first() == Some(&"disable") {
                disabled.push(args.join(" "));
            }
            Ok(())
        };
        install_with(
            &inst_dir,
            &cfg_path,
            &sysd_dir,
            Some(&mut systemctl),
            &|| unreachable!("a gateway install never inspects the guard chains"),
            Role::Gateway,
            false,
            Path::new(DEFAULT_UBNTHAL_SYSTEM_INFO),
        )
        .unwrap();
        assert_eq!(disabled, ["disable --now picket-unifi-guard-legacy.service"]);
        assert!(!legacy_unit.try_exists().unwrap());
        assert_eq!(load_ledger(&state_path).unwrap().host_files.len(), 6);

        // Externally modifying one unit prevents blind deletion while untouched units are removed.
        let modified_unit = sysd_dir.join(GUARD_UNIT);
        fs::write(&modified_unit, "[Unit]\nDescription=Admin customized\n").unwrap();
        let errs = remove_tracked_systemd_files(&sysd_dir, &state_path, &BTreeSet::new()).unwrap();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("externally modified"));
        assert!(modified_unit.try_exists().unwrap());
        assert!(!sysd_dir.join(FILES_UNIT).try_exists().unwrap());
        assert!(!sysd_dir.join(UNIFI_CORE_DROPIN_DIR).try_exists().unwrap());
        assert_eq!(load_ledger(&state_path).unwrap().host_files.len(), 1);

        // If the ledger is wiped while a fixed guard unit still sits on disk, removal reports an
        // explicit error instead of silently claiming clean uninstall.
        fs::remove_file(&state_path).unwrap();
        let untracked_errs = remove_tracked_systemd_files(&sysd_dir, &state_path, &BTreeSet::new()).unwrap();
        assert_eq!(untracked_errs.len(), 1);
        assert!(
            untracked_errs[0].contains("untracked systemd file"),
            "{untracked_errs:?}"
        );
    }

    struct InstallEnv {
        _tmp: tempfile::TempDir,
        inst_dir: PathBuf,
        sysd_dir: PathBuf,
        cfg_path: PathBuf,
        state_path: PathBuf,
        ux_info: PathBuf,
        /// What the simulated iptables reports as loaded guard chains.
        chains: Vec<String>,
    }

    impl InstallEnv {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let inst_dir = tmp.path().join("install");
            let cfg_path = inst_dir.join("egress.json");
            let ux_info = tmp.path().join("ux.info");
            fs::write(&ux_info, "systemid=a667\nshortname=UX\n").unwrap();
            Self {
                sysd_dir: tmp.path().join("systemd"),
                state_path: state_path_for(&cfg_path),
                inst_dir,
                cfg_path,
                ux_info,
                chains: Vec::new(),
                _tmp: tmp,
            }
        }

        /// Runs `install` for `role`: offline like `--no-enable` when `enable` is false, otherwise
        /// with a simulated `systemctl` that records each command and fails `failing.0` with stderr
        /// `failing.1`, and a simulated iptables reporting `self.chains`.
        fn install(
            &self,
            role: Role,
            enable: bool,
            failing: Option<(&str, &str)>,
        ) -> (Result<()>, Vec<String>) {
            let mut calls = Vec::new();
            let mut systemctl = |args: &[&str]| {
                let cmd = args.join(" ");
                calls.push(cmd.clone());
                if let Some((target, stderr)) = failing
                    && target == cmd
                {
                    bail!("systemctl {cmd} failed (exit status: 1): {stderr}");
                }
                Ok(())
            };
            let chains = || -> Result<Vec<String>> {
                assert!(enable && role == Role::Ap, "unexpected iptables check");
                Ok(self.chains.clone())
            };
            let result = install_with(
                &self.inst_dir,
                &self.cfg_path,
                &self.sysd_dir,
                enable.then_some(&mut systemctl),
                &chains,
                role,
                false,
                &self.ux_info,
            );
            (result, calls)
        }

        /// Runs the unit part of `uninstall` with a simulated `systemctl` that records each command
        /// and fails those in `failing` with the stderr given there. Returns the errors, the kept
        /// units and the commands.
        fn uninstall(
            &self,
            role: Role,
            failing: &[(&str, &str)],
        ) -> (Vec<String>, Vec<&'static str>, Vec<String>) {
            let mut calls = Vec::new();
            let mut systemctl = |args: &[&str]| {
                let cmd = args.join(" ");
                calls.push(cmd.clone());
                match failing.iter().find(|(target, _)| *target == cmd) {
                    Some((_, stderr)) => bail!("systemctl {cmd} failed (exit status: 1): {stderr}"),
                    None => Ok(()),
                }
            };
            let (errors, kept) = uninstall_units(&self.sysd_dir, &self.state_path, role, &mut systemctl);
            (errors, kept.into_iter().collect(), calls)
        }

        fn tracked(&self, path: &Path) -> bool {
            let ledger = load_ledger(&self.state_path).unwrap();
            ledger.host_files.iter().any(|f| Path::new(&f.path) == path)
        }
    }

    const MISSING_FILE: &str = "Failed to disable unit: Unit file does not exist.";
    const NOT_LOADED: &str = "Failed to stop unit: Unit not loaded.";

    /// The commands uninstall runs when none fails.
    fn uninstall_commands() -> Vec<String> {
        vec![
            format!("disable --now {CHECK_TIMER}"),
            format!("stop {CHECK_UNIT}"),
            format!("disable --now {WATCH_UNIT}"),
            format!("disable --now {FILES_UNIT}"),
            format!("disable --now {GUARD_UNIT}"),
            "daemon-reload".to_string(),
        ]
    }

    #[test]
    fn uninstall_stops_a_loaded_unit_whose_file_was_deleted_and_retries_a_failure() {
        let env = InstallEnv::new();
        env.install(Role::Gateway, false, None).0.unwrap();
        let watch = env.sysd_dir.join(WATCH_UNIT);
        fs::remove_file(&watch).unwrap();
        let disable = format!("disable --now {WATCH_UNIT}");
        let stop = format!("stop {WATCH_UNIT}");
        // `disable` never gets to stop the unit, so an explicit stop follows it.
        let mut commands = uninstall_commands();
        commands.insert(3, stop.clone());

        // The loaded unit does not stop: it alone stays tracked.
        let failing = [(disable.as_str(), MISSING_FILE), (stop.as_str(), "Access denied")];
        let (errors, kept, calls) = env.uninstall(Role::Gateway, &failing);
        assert_eq!(calls, commands);
        assert_eq!(kept, [WATCH_UNIT]);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains(WATCH_UNIT) && errors[0].contains("Access denied"),
            "{errors:?}"
        );
        assert!(env.tracked(&watch));
        assert_eq!(load_ledger(&env.state_path).unwrap().host_files.len(), 1);
        assert!(!env.sysd_dir.join(GUARD_UNIT).try_exists().unwrap());

        // The rerun stops it and forgets it. The units already gone are harmless.
        let gone: Vec<(String, &str)> = [CHECK_TIMER, FILES_UNIT, GUARD_UNIT]
            .iter()
            .flat_map(|unit| {
                [
                    (format!("disable --now {unit}"), MISSING_FILE),
                    (format!("stop {unit}"), NOT_LOADED),
                ]
            })
            .chain([(format!("stop {CHECK_UNIT}"), NOT_LOADED)])
            .collect();
        let mut failing: Vec<(&str, &str)> = gone.iter().map(|(cmd, err)| (cmd.as_str(), *err)).collect();
        failing.push((disable.as_str(), MISSING_FILE));
        let (errors, kept, calls) = env.uninstall(Role::Gateway, &failing);
        assert!(errors.is_empty() && kept.is_empty(), "{errors:?}");
        assert!(calls.contains(&stop), "{calls:?}");
        assert!(!env.state_path.try_exists().unwrap());
    }

    #[test]
    fn uninstall_keeps_a_unit_that_fails_to_disable_and_edited_files() {
        let env = InstallEnv::new();
        env.install(Role::Gateway, false, None).0.unwrap();
        let [guard, files, watch] = [GUARD_UNIT, FILES_UNIT, WATCH_UNIT].map(|unit| env.sysd_dir.join(unit));
        fs::write(&files, "[Unit]\n# edited\n").unwrap();

        // The guard unit stays enabled, so it is kept, and its chains with it. No other command
        // follows for it.
        let disable_guard = format!("disable --now {GUARD_UNIT}");
        let (errors, kept, calls) =
            env.uninstall(Role::Gateway, &[(disable_guard.as_str(), "Access denied")]);
        assert_eq!(calls, uninstall_commands());
        assert_eq!(kept, [GUARD_UNIT]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors[0].contains(GUARD_UNIT) && errors[0].contains("Access denied"),
            "{errors:?}"
        );
        assert!(errors[1].contains("externally modified"), "{errors:?}");
        for path in [&guard, &files] {
            assert!(path.try_exists().unwrap(), "{}", path.display());
            assert!(env.tracked(path), "{}", path.display());
        }
        assert!(!watch.try_exists().unwrap());
        assert!(!env.sysd_dir.join(UNIFI_CORE_DROPIN_DIR).try_exists().unwrap());
        assert_eq!(load_ledger(&env.state_path).unwrap().host_files.len(), 2);

        // The rerun finishes it. The edited file stays, and stays reported.
        let (errors, kept, _) = env.uninstall(Role::Gateway, &[]);
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("externally modified"), "{errors:?}");
        assert!(!guard.try_exists().unwrap());
        assert_eq!(fs::read_to_string(&files).unwrap(), "[Unit]\n# edited\n");
        assert_eq!(load_ledger(&env.state_path).unwrap().host_files.len(), 1);
    }

    #[test]
    fn uninstall_keeps_the_guard_unit_while_a_check_may_still_run() {
        let disable_timer = format!("disable --now {CHECK_TIMER}");
        let stop_check = format!("stop {CHECK_UNIT}");
        for (command, unit) in [(&disable_timer, CHECK_TIMER), (&stop_check, CHECK_UNIT)] {
            let failing = [(command.as_str(), "Connection timed out")];
            let env = InstallEnv::new();
            env.install(Role::Gateway, false, None).0.unwrap();
            let (errors, kept, calls) = env.uninstall(Role::Gateway, &failing);
            // The guard unit is not even disabled: it has to run at the next boot.
            let mut commands = uninstall_commands();
            commands.retain(|c| !c.contains(GUARD_UNIT));
            assert_eq!(calls, commands);
            assert_eq!(
                kept,
                BTreeSet::from([unit, GUARD_UNIT]).into_iter().collect::<Vec<_>>()
            );
            assert_eq!(errors.len(), 2, "{errors:?}");
            assert!(errors[0].contains(unit), "{errors:?}");
            assert!(errors[1].contains(GUARD_UNIT), "{errors:?}");
            for name in [unit, GUARD_UNIT] {
                assert!(env.sysd_dir.join(name).try_exists().unwrap(), "{name}");
                assert!(env.tracked(&env.sysd_dir.join(name)), "{name}");
            }
            assert_eq!(load_ledger(&env.state_path).unwrap().host_files.len(), 2);

            let (errors, kept, _) = env.uninstall(Role::Gateway, &[]);
            assert!(errors.is_empty() && kept.is_empty(), "{errors:?}");
            assert!(!env.state_path.try_exists().unwrap());

            // A check on an AP provisions nothing, and there is no guard unit to keep.
            let env = InstallEnv::new();
            env.install(Role::Ap, false, None).0.unwrap();
            let (_, kept, _) = env.uninstall(Role::Ap, &failing);
            assert_eq!(kept, [unit]);
        }
    }

    #[test]
    fn uninstall_on_an_ap_ignores_the_gateway_only_units() {
        let env = InstallEnv::new();
        env.install(Role::Ap, false, None).0.unwrap();
        let absent: Vec<(String, &str)> = [WATCH_UNIT, GUARD_UNIT]
            .iter()
            .flat_map(|unit| {
                [
                    (format!("disable --now {unit}"), MISSING_FILE),
                    (format!("stop {unit}"), NOT_LOADED),
                ]
            })
            .collect();
        let failing: Vec<(&str, &str)> = absent.iter().map(|(cmd, err)| (cmd.as_str(), *err)).collect();
        let (errors, kept, calls) = env.uninstall(Role::Ap, &failing);
        assert!(errors.is_empty() && kept.is_empty(), "{errors:?}");
        for unit in [CHECK_TIMER, FILES_UNIT] {
            assert!(calls.contains(&format!("disable --now {unit}")), "{calls:?}");
            assert!(!env.sysd_dir.join(unit).try_exists().unwrap());
        }
        assert!(!env.state_path.try_exists().unwrap());
    }

    #[test]
    fn uninstall_without_systemctl_still_removes_the_files() {
        let env = InstallEnv::new();
        env.install(Role::Gateway, false, None).0.unwrap();
        // The error `run_systemctl_status` returns for a missing executable, which must not pass for
        // a missing unit file.
        let mut calls = 0;
        let mut systemctl = |_: &[&str]| {
            calls += 1;
            Err(io::Error::from(io::ErrorKind::NotFound)).context("failed spawning systemctl")
        };
        let (errors, kept) = uninstall_units(&env.sysd_dir, &env.state_path, Role::Gateway, &mut systemctl);
        assert_eq!(calls, 1);
        assert!(errors.is_empty() && kept.is_empty(), "{errors:?}");
        assert!(!env.sysd_dir.join(GUARD_UNIT).try_exists().unwrap());
        assert!(!env.state_path.try_exists().unwrap());

        // If it only goes missing after the first command, whatever that reported, every unit not
        // stopped by then may still run.
        for (first, stopped) in [(None, Some(CHECK_TIMER)), (Some(MISSING_FILE), None)] {
            let env = InstallEnv::new();
            env.install(Role::Gateway, false, None).0.unwrap();
            let mut calls = 0;
            let mut systemctl = |_: &[&str]| {
                calls += 1;
                match first {
                    None if calls == 1 => Ok(()),
                    Some(stderr) if calls == 1 => bail!("{stderr}"),
                    _ => Err(io::Error::from(io::ErrorKind::NotFound)).context("failed spawning systemctl"),
                }
            };
            let (_, kept) = uninstall_units(&env.sysd_dir, &env.state_path, Role::Gateway, &mut systemctl);
            let mut running: BTreeSet<&str> = installed_units(Role::Gateway).iter().copied().collect();
            running.retain(|unit| Some(*unit) != stopped);
            assert_eq!(kept, running);
        }
    }

    #[test]
    fn install_ap_over_gateway_disables_retired_units_before_unlinking_them() {
        let env = InstallEnv::new();
        let (result, calls) = env.install(Role::Gateway, true, None);
        result.unwrap();
        assert!(!calls.iter().any(|c| c.starts_with("disable")), "{calls:?}");
        fs::write(&env.cfg_path, r#"{"role":"ap"}"#).unwrap();
        let guard = env.sysd_dir.join(GUARD_UNIT);
        let watch = env.sysd_dir.join(WATCH_UNIT);
        let dropin_dir = env.sysd_dir.join(UNIFI_CORE_DROPIN_DIR);
        let dropin = dropin_dir.join(UNIFI_CORE_FILES_DROPIN);
        let untracked = env.sysd_dir.join("picket-unifi-guard-custom.service");
        fs::write(&untracked, "[Unit]\n").unwrap();
        let ledger_before = fs::read(&env.state_path).unwrap();
        let files_unit_before = fs::read(env.sysd_dir.join(FILES_UNIT)).unwrap();

        // Offline, the retired gateway units may still be enabled or running: install refuses
        // before changing anything and says how to finish.
        let (result, calls) = env.install(Role::Ap, false, None);
        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains("without --no-enable"), "{msg}");
        assert!(msg.contains(GUARD_UNIT) && msg.contains(WATCH_UNIT), "{msg}");
        assert!(calls.is_empty(), "{calls:?}");
        assert_eq!(fs::read(&env.state_path).unwrap(), ledger_before);
        let files_unit = fs::read(env.sysd_dir.join(FILES_UNIT)).unwrap();
        assert_eq!(files_unit, files_unit_before);
        for unit in [&guard, &watch, &dropin] {
            assert!(unit.try_exists().unwrap(), "{}", unit.display());
        }

        // A unit that fails to stop and disable keeps its file and ledger entry.
        let disable_guard = format!("disable --now {GUARD_UNIT}");
        let (result, calls) = env.install(Role::Ap, true, Some((disable_guard.as_str(), "Access denied")));
        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains("kept retired unit"), "{msg}");
        assert!(msg.contains(GUARD_UNIT), "{msg}");
        assert!(guard.try_exists().unwrap());
        assert!(env.tracked(&guard));
        let disable_watch = format!("disable --now {WATCH_UNIT}");
        assert!(calls.contains(&disable_watch), "{calls:?}");
        assert!(!watch.try_exists().unwrap());
        assert!(!env.tracked(&watch));
        assert!(!dropin.try_exists().unwrap());
        assert!(!env.tracked(&dropin));
        let files_unit = fs::read_to_string(env.sysd_dir.join(FILES_UNIT)).unwrap();
        assert!(files_unit.contains("mesh-mode.target"), "{files_unit}");

        // A rerun finishes the switch, disabling only the units no longer installed; a unit
        // systemd never loaded counts as disabled.
        let not_loaded = format!("Unit {GUARD_UNIT} not loaded.");
        let failing = Some((disable_guard.as_str(), not_loaded.as_str()));
        let (result, calls) = env.install(Role::Ap, true, failing);
        result.unwrap();
        let disabled: Vec<&String> = calls.iter().filter(|c| c.starts_with("disable")).collect();
        assert_eq!(disabled, [&disable_guard]);
        assert!(!guard.try_exists().unwrap());
        assert!(!env.tracked(&guard));
        assert_eq!(load_ledger(&env.state_path).unwrap().host_files.len(), 3);
        assert!(untracked.try_exists().unwrap());

        let (result, calls) = env.install(Role::Ap, true, None);
        result.unwrap();
        let enable = format!("enable {FILES_UNIT} {CHECK_TIMER}");
        assert_eq!(calls, vec!["daemon-reload".to_string(), enable]);
    }

    #[test]
    fn install_ap_over_gateway_disables_tracked_units_whose_file_was_deleted() {
        let env = InstallEnv::new();
        let (result, _) = env.install(Role::Gateway, true, None);
        result.unwrap();
        fs::write(&env.cfg_path, r#"{"role":"ap"}"#).unwrap();
        // The guard unit file is deleted while systemd may still run the loaded unit, the watch
        // unit is edited by hand, and a custom unit was never installed by Picket.
        let guard = env.sysd_dir.join(GUARD_UNIT);
        let watch = env.sysd_dir.join(WATCH_UNIT);
        let untracked = env.sysd_dir.join("picket-unifi-guard-custom.service");
        fs::remove_file(&guard).unwrap();
        fs::write(&watch, "[Unit]\n# edited\n").unwrap();
        fs::write(&untracked, "[Unit]\n").unwrap();
        let disable_guard = format!("disable --now {GUARD_UNIT}");
        // Only the deleted unit is disabled; the edited and the untracked units are left alone.
        let assert_disabled_only_guard = |calls: &[String]| {
            let disabled: Vec<&String> = calls.iter().filter(|c| c.starts_with("disable")).collect();
            assert_eq!(disabled, [&disable_guard]);
            assert_eq!(fs::read_to_string(&watch).unwrap(), "[Unit]\n# edited\n");
            assert!(env.tracked(&watch));
            assert_eq!(fs::read_to_string(&untracked).unwrap(), "[Unit]\n");
        };

        // Offline, the deleted unit may still be loaded and running: install refuses.
        let (result, calls) = env.install(Role::Ap, false, None);
        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains("without --no-enable"), "{msg}");
        assert!(msg.contains(GUARD_UNIT), "{msg}");
        assert!(!msg.contains(WATCH_UNIT), "{msg}");
        assert!(calls.is_empty(), "{calls:?}");
        assert!(env.tracked(&guard));

        // A failed disable keeps the ledger entry, so a rerun retries it.
        let (result, calls) = env.install(Role::Ap, true, Some((disable_guard.as_str(), "Access denied")));
        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains("kept retired unit"), "{msg}");
        assert!(msg.contains("externally modified"), "{msg}");
        assert_disabled_only_guard(&calls);
        assert!(env.tracked(&guard));

        // Without its file, systemd's `disable` reports it missing before `--now` can stop the
        // loaded unit, so install stops it explicitly. Then the deleted unit is forgotten; the
        // edited unit stays tracked and reported.
        let missing = format!("Failed to disable unit: Unit file {GUARD_UNIT} does not exist.");
        let (result, calls) = env.install(Role::Ap, true, Some((disable_guard.as_str(), missing.as_str())));
        let msg = format!("{:#}", result.unwrap_err());
        assert!(!msg.contains("kept retired unit"), "{msg}");
        assert!(msg.contains("externally modified"), "{msg}");
        assert_disabled_only_guard(&calls);
        assert!(calls.contains(&format!("stop {GUARD_UNIT}")), "{calls:?}");
        assert!(!env.tracked(&guard));
        assert!(!guard.try_exists().unwrap());

        // With no unit left to disable, an offline install no longer refuses.
        let (result, calls) = env.install(Role::Ap, false, None);
        let msg = format!("{:#}", result.unwrap_err());
        assert!(!msg.contains("--no-enable"), "{msg}");
        assert!(msg.contains("externally modified"), "{msg}");
        assert!(calls.is_empty(), "{calls:?}");
        assert!(env.tracked(&watch));
    }

    #[test]
    fn install_ap_refuses_live_gateway_state_before_changing_anything() {
        let mut env = InstallEnv::new();
        let (result, _) = env.install(Role::Gateway, true, None);
        result.unwrap();
        crate::state::update_ledger(&env.state_path, |l| {
            l.prior.wan_slas.insert("wan-1".into(), String::new());
            l.prior.ntp = Some(picket_unifi::api::NtpSetting::default());
            Ok(())
        })
        .unwrap();
        let files_unit = env.sysd_dir.join(FILES_UNIT);
        let files_unit_before = fs::read(&files_unit).unwrap();
        let assert_refused = |env: &InstallEnv, enable: bool, needles: &[&str]| {
            let ledger_before = fs::read(&env.state_path).unwrap();
            let (result, calls) = env.install(Role::Ap, enable, None);
            let msg = format!("{:#}", result.unwrap_err());
            assert!(msg.contains("refusing to install role=ap"), "{msg}");
            assert!(needles.iter().all(|n| msg.contains(n)), "{msg}");
            assert!(calls.is_empty(), "{calls:?}");
            assert_eq!(fs::read(&env.state_path).unwrap(), ledger_before);
            assert_eq!(fs::read(&files_unit).unwrap(), files_unit_before);
            assert!(env.sysd_dir.join(GUARD_UNIT).try_exists().unwrap());
        };

        let needles = [
            "prior WAN SLA settings",
            "prior NTP setting",
            "unprovision-unifi --restore-ntp",
        ];
        for enable in [true, false] {
            assert_refused(&env, enable, needles.as_slice());
        }

        // Once unprovisioned, guard chains still loaded block an online switch until removed.
        crate::state::update_ledger(&env.state_path, |l| {
            l.prior = Default::default();
            Ok(())
        })
        .unwrap();
        env.chains = vec!["IPv4 *raw PICKET-EGRESS".to_string()];
        let needles = ["IPv4 *raw PICKET-EGRESS", "picket-unifi-guard remove"];
        assert_refused(&env, true, needles.as_slice());
    }

    #[test]
    fn role_switch_is_unfinished_until_install_retires_the_gateway_units() {
        let env = InstallEnv::new();
        let conversion = |loaded: &[&str]| {
            let chains = GuardChainScan {
                loaded: loaded.iter().map(ToString::to_string).collect(),
                errors: Vec::new(),
            };
            unfinished_ap_conversion(&load_ledger(&env.state_path).unwrap(), chains)
        };
        let chain = "IPv4 *raw PICKET-EGRESS";

        let (result, _) = env.install(Role::Gateway, true, None);
        result.unwrap();
        fs::write(&env.cfg_path, r#"{"role":"ap"}"#).unwrap();

        // The gateway units are still there, one of them with its file deleted.
        fs::remove_file(env.sysd_dir.join(GUARD_UNIT)).unwrap();
        let reason = conversion(&[]).blocker.unwrap();
        assert!(
            reason.contains(GUARD_UNIT) && reason.contains(WATCH_UNIT),
            "{reason}"
        );
        assert!(!reason.contains(FILES_UNIT), "{reason}");
        assert!(reason.contains("picket-unifi-guard install"), "{reason}");

        // Loaded chains come first: `install` refuses while they are there.
        let reason = conversion(&[chain]).blocker.unwrap();
        assert!(reason.contains(chain) && reason.contains("uninstall"), "{reason}");

        // `install` finishes the switch but keeps an edited unit, which only warns from then on.
        let watch = env.sysd_dir.join(WATCH_UNIT);
        fs::write(&watch, "[Unit]\n# edited\n").unwrap();
        let (result, _) = env.install(Role::Ap, true, None);
        assert!(format!("{:#}", result.unwrap_err()).contains("externally modified"));
        let kept = conversion(&[]);
        assert!(kept.blocker.is_none(), "{kept:?}");
        assert_eq!(kept.warnings.len(), 1, "{kept:?}");
        assert!(kept.warnings[0].contains(WATCH_UNIT), "{kept:?}");

        // With that unit gone the host is a clean AP; chains left loaded are still reported.
        crate::state::update_ledger(&env.state_path, |l| {
            let _ = l.remove_host_file(&watch.to_string_lossy());
            Ok(())
        })
        .unwrap();
        let clean = conversion(&[]);
        assert!(clean.blocker.is_none() && clean.warnings.is_empty(), "{clean:?}");
        assert!(conversion(&[chain]).blocker.is_some());
    }

    #[test]
    fn new_ap_install_does_not_depend_on_guard_chains() {
        let mut env = InstallEnv::new();
        // Chains reported as loaded refuse a gateway-to-AP switch; an AP that never ran the
        // gateway units installs whatever iptables reports.
        env.chains = vec!["IPv4 *raw PICKET-EGRESS".to_string()];
        let (result, _) = env.install(Role::Ap, true, None);
        result.unwrap();
    }

    #[test]
    fn install_into_another_systemd_dir_unlinks_moved_units_without_disabling_them() {
        let mut env = InstallEnv::new();
        let (result, _) = env.install(Role::Gateway, true, None);
        result.unwrap();
        let old_dir = env.sysd_dir.clone();
        env.sysd_dir = env.inst_dir.with_file_name("systemd-moved");

        let (result, calls) = env.install(Role::Gateway, true, None);
        result.unwrap();
        assert!(!calls.iter().any(|c| c.starts_with("disable")), "{calls:?}");
        assert!(!old_dir.join(GUARD_UNIT).try_exists().unwrap());
        assert!(!old_dir.join(UNIFI_CORE_DROPIN_DIR).try_exists().unwrap());
        assert!(env.sysd_dir.join(GUARD_UNIT).try_exists().unwrap());
        assert_eq!(load_ledger(&env.state_path).unwrap().host_files.len(), 6);
    }

    #[test]
    fn cleanup_lock_files_only_removes_locks_when_clean_and_ledger_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join(crate::state::STATE_FILENAME);
        let ctrl_lock = tmp.path().join(crate::state::CONTROLLER_LOCK_FILENAME);
        let state_lock = tmp.path().join(crate::state::STATE_LOCK_FILENAME);

        drop(crate::state::acquire_controller_lock(&state_path).unwrap());
        drop(crate::state::acquire_state_file_lock(&state_path).unwrap());
        fs::write(&state_path, "{}\n").unwrap();

        // While ledger still exists, lock files stay intact for follow-up cleanup.
        cleanup_lock_files_if_ledger_absent(&state_path, &[]);
        assert!(ctrl_lock.try_exists().unwrap());
        assert!(state_lock.try_exists().unwrap());

        // When prior uninstall errors occurred, lock files stay intact.
        fs::remove_file(&state_path).unwrap();
        let prior_errors = vec!["earlier failure".to_string()];
        cleanup_lock_files_if_ledger_absent(&state_path, &prior_errors);
        assert!(ctrl_lock.try_exists().unwrap());
        assert!(state_lock.try_exists().unwrap());

        // A busy controller lock is left in place with a warning while the idle state lock is removed.
        let held = crate::state::acquire_controller_lock(&state_path).unwrap();
        cleanup_lock_files_if_ledger_absent(&state_path, &[]);
        assert!(ctrl_lock.try_exists().unwrap());
        assert!(!state_lock.try_exists().unwrap());
        drop(held);

        // With no errors, no ledger, and no held locks, remaining lock files are removed.
        cleanup_lock_files_if_ledger_absent(&state_path, &[]);
        assert!(!ctrl_lock.try_exists().unwrap());
        assert!(!state_lock.try_exists().unwrap());
    }
}
