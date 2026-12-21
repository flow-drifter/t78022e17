use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::{
    FileLifecycle, ManagedOwner, StateLedger, TrackedFileStatus, TrackedHostFile, check_tracked_host_file,
    sha256_hex,
};

use crate::check::{is_reserved_state_or_lock_path, remove_public_status_file};
use crate::config::{
    DEFAULT_PUBLIC_STATUS_FILE, DEFAULT_UBNTHAL_SYSTEM_INFO, Role, verify_ap_model_supported,
};
use crate::csp::atomic_write_0644;
use crate::files::{
    LedgerAccess, ManagedFilePaths, TrackedRemoveAction, check_remove_tracked_file, remove_managed_files,
    scan_untracked_host_files,
};
use crate::iptables::{ensure_safe_to_remove_nat, remove_guard_chains};
use crate::state::{
    acquire_state_file_lock, load_ledger, load_ledger_unlocked, remove_lock_files, save_ledger_unlocked,
    state_path_for,
};

const EXAMPLE_CONFIG: &str = include_str!("../egress.example.json");
const AP_EXAMPLE_CONFIG: &str = include_str!("../egress.ap.example.json");
const BIN_NAME: &str = "picket-unifi-guard";
const GUARD_UNIT: &str = "picket-unifi-guard.service";
const FILES_UNIT: &str = "picket-unifi-guard-files.service";
const CHECK_UNIT: &str = "picket-unifi-guard-check.service";
const CHECK_TIMER: &str = "picket-unifi-guard-check.timer";
pub const WATCH_UNIT: &str = "picket-unifi-guard-watch.service";
const UNIFI_CORE_DROPIN_DIR: &str = "unifi-core.service.d";
const UNIFI_CORE_FILES_DROPIN: &str = "picket-unifi-guard-files.conf";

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
         ExecReload={bin} --config {cfg} apply\n\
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
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .with_context(|| format!("failed spawning systemctl {}", args.join(" ")))?;
    if !status.success() {
        bail!("systemctl {} failed ({status})", args.join(" "));
    }
    Ok(())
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
    if role == Role::Ap {
        let _ = verify_ap_model_supported(allow_untested_model, system_info_path)?;
    }
    let abs_install = normalize_absolute(install_dir)?;
    let abs_config = normalize_absolute(config_path)?;
    let abs_systemd = normalize_absolute(systemd_dir)?;

    let guard_unit = render_unit_guard(&abs_install, &abs_config)?;
    let files_unit = render_unit_files_service_for_role(&abs_install, &abs_config, role)?;
    let check_unit = render_unit_check_service_for_role(&abs_install, &abs_config, role)?;
    let watch_unit = render_unit_watch_service(&abs_install, &abs_config)?;
    let files_dropin = render_unifi_core_files_dropin(&abs_install, &abs_config)?;

    let created_install_dir = !abs_install.try_exists()?;
    fs::create_dir_all(&abs_install).with_context(|| format!("cannot create {}", abs_install.display()))?;
    if created_install_dir {
        fs::set_permissions(&abs_install, fs::Permissions::from_mode(0o755)) // NOSONAR: install dir must be traversable by privilege-dropped check probe user (nobody)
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
        fs::write(&abs_config, template).with_context(|| format!("cannot write {}", abs_config.display()))?;
        fs::set_permissions(&abs_config, fs::Permissions::from_mode(0o640))
            .with_context(|| format!("cannot chmod {}", abs_config.display()))?;
        println!(
            "Created default config at {} (role={})",
            abs_config.display(),
            role.as_str()
        );
    }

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
    let state_path = state_path_for(&abs_config);
    let mut retired_errors = Vec::new();
    {
        let _lock = acquire_state_file_lock(&state_path)?;
        let mut ledger = load_ledger_unlocked(&state_path)?;
        let mut active_paths = BTreeSet::new();

        // Check existing untracked files before writing so install never silently clobbers an
        // unrelated admin-authored file.
        for (_, path, content) in &managed_units {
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
        for (logical_key, path, content) in &managed_units {
            let path_str = path.to_string_lossy().into_owned();
            active_paths.insert(path_str.clone());
            atomic_write_0644(path, content).with_context(|| format!("cannot write {}", path.display()))?;
            ledger.record_host_file(TrackedHostFile {
                logical_key: (*logical_key).to_string(),
                path: path_str,
                sha256: sha256_hex(content.as_bytes()),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            save_ledger_unlocked(&state_path, &ledger)?;
        }

        for obsolete in ledger.obsolete_host_files(&["systemd_unit:", "systemd_dropin:"], &active_paths) {
            let p = Path::new(&obsolete.path);
            match check_tracked_host_file(&obsolete) {
                Ok(TrackedFileStatus::Matches) => {
                    if let Err(err) = fs::remove_file(p)
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        retired_errors.push(format!("failed removing retired {}: {err}", p.display()));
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
                Ok(TrackedFileStatus::Missing) => {
                    let _ = ledger.remove_host_file(&obsolete.path);
                }
                Ok(TrackedFileStatus::ModifiedExternally { .. }) => {
                    retired_errors.push(format!(
                        "refusing to delete externally modified retired systemd file {} \
                         (SHA-256 differs from state ledger)",
                        p.display()
                    ));
                }
                Err(err) => {
                    retired_errors.push(format!("cannot verify retired {}: {err}", p.display()));
                }
            }
        }
        save_ledger_unlocked(&state_path, &ledger)?;
    }

    match role {
        Role::Gateway => println!(
            "Installed binary, systemd units, and unifi-core integration drop-in into {}",
            abs_systemd.display()
        ),
        Role::Ap => println!(
            "Installed binary and AP-mode systemd units into {}",
            abs_systemd.display()
        ),
    }

    if enable {
        enable_and_refresh_units_with(role, &mut run_systemctl_status)?;
    }

    if !retired_errors.is_empty() {
        bail!(
            "install updated current units, but retiring previous systemd files failed:\n- {}",
            retired_errors.join("\n- ")
        );
    }

    Ok(())
}

fn remove_tracked_systemd_files(systemd_dir: &Path, state_path: &Path) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    let abs_systemd = normalize_absolute(systemd_dir)?;
    let _lock = acquire_state_file_lock(state_path)?;
    let mut ledger = load_ledger_unlocked(state_path)?;

    let mut candidate_paths: BTreeSet<PathBuf> = [
        abs_systemd.join(GUARD_UNIT),
        abs_systemd.join(FILES_UNIT),
        abs_systemd.join(CHECK_UNIT),
        abs_systemd.join(CHECK_TIMER),
        abs_systemd.join(WATCH_UNIT),
        abs_systemd
            .join(UNIFI_CORE_DROPIN_DIR)
            .join(UNIFI_CORE_FILES_DROPIN),
    ]
    .into_iter()
    .collect();
    for entry in &ledger.host_files {
        if entry.logical_key.starts_with("systemd_unit:") || entry.logical_key.starts_with("systemd_dropin:")
        {
            candidate_paths.insert(PathBuf::from(&entry.path));
        }
    }

    let mut removals = Vec::new();
    for path in candidate_paths {
        match check_remove_tracked_file(&path, LedgerAccess::Loaded(&ledger)) {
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

    let mut errors = Vec::new();

    // Stop and disable each unit individually so missing gateway-only units on `role=ap`
    // (where watch/guard services are never installed) cannot abort disabling `check.timer`
    // or `files.service`.
    for args in [
        &["disable", "--now", CHECK_TIMER][..],
        &["disable", "--now", WATCH_UNIT][..],
        &["disable", "--now", FILES_UNIT][..],
        &["disable", "--now", GUARD_UNIT][..],
        &["stop", CHECK_UNIT][..],
    ] {
        match Command::new("systemctl").args(args).output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let benign = stderr.to_ascii_lowercase().contains("does not exist")
                    || stderr.to_ascii_lowercase().contains("not loaded");
                if !benign {
                    errors.push(format!(
                        "systemctl {} failed ({}): {}",
                        args.join(" "),
                        out.status,
                        stderr.trim()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                eprintln!("WARNING: systemctl not found; skipping unit stop/disable.");
                break;
            }
            Err(err) => errors.push(format!("failed running systemctl {}: {err}", args.join(" "))),
        }
    }

    match remove_tracked_systemd_files(systemd_dir, state_path) {
        Ok(unit_errors) => errors.extend(unit_errors),
        Err(err) => errors.push(format!("{err:#}")),
    }

    match Command::new("systemctl").arg("daemon-reload").output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            errors.push(format!(
                "systemctl daemon-reload failed ({}): {}",
                out.status,
                stderr.trim()
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => errors.push(format!("failed running systemctl daemon-reload: {err}")),
    }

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
        }
    }

    if let Err(err) = remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE)) {
        errors.push(format!("{err:#}"));
    }

    if let Some((controller_lock, gone)) = removal {
        if let Err(err) = remove_guard_chains(state_path, &gone) {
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
        state_path: Some(state_path),
        ..ManagedFilePaths::default()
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

    #[test]
    fn install_writes_units_with_restart_and_preserves_existing_config() {
        let tmp = tempfile::tempdir().unwrap();
        let inst_dir = tmp.path().join("install");
        let sysd_dir = tmp.path().join("systemd");
        let cfg_path = inst_dir.join("egress.json");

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

        let check_unit = fs::read_to_string(sysd_dir.join(CHECK_UNIT)).unwrap();
        assert!(check_unit.contains("check --repair"));
        assert!(check_unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(check_unit.contains("MemoryHigh=64M"));
        assert!(check_unit.contains("MemoryMax=96M"));
        assert!(check_unit.contains("MemorySwapMax=0"));
        assert!(check_unit.contains("CPUQuota=50%"));
        assert!(check_unit.contains("TasksMax=64"));

        let watch_unit = fs::read_to_string(sysd_dir.join(WATCH_UNIT)).unwrap();
        assert!(watch_unit.contains(" watch\n"));
        assert!(watch_unit.contains("StartLimitIntervalSec=300"));
        assert!(watch_unit.contains("StartLimitBurst=5"));
        assert!(watch_unit.contains("Restart=on-failure"));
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

        let errs = remove_tracked_systemd_files(&sysd, &state_path).unwrap();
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

        let errs = remove_tracked_systemd_files(&sysd, &state_path).unwrap();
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

        run_install(&inst_dir, &cfg_path, &sysd_dir, false, Role::Gateway, false).unwrap();
        assert!(!legacy_unit.try_exists().unwrap());
        assert_eq!(load_ledger(&state_path).unwrap().host_files.len(), 6);

        // Externally modifying one unit prevents blind deletion while untouched units are removed.
        let modified_unit = sysd_dir.join(GUARD_UNIT);
        fs::write(&modified_unit, "[Unit]\nDescription=Admin customized\n").unwrap();
        let errs = remove_tracked_systemd_files(&sysd_dir, &state_path).unwrap();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("externally modified"));
        assert!(modified_unit.try_exists().unwrap());
        assert!(!sysd_dir.join(FILES_UNIT).try_exists().unwrap());
        assert!(!sysd_dir.join(UNIFI_CORE_DROPIN_DIR).try_exists().unwrap());
        assert_eq!(load_ledger(&state_path).unwrap().host_files.len(), 1);

        // If the ledger is wiped while a fixed guard unit still sits on disk, removal reports an
        // explicit error instead of silently claiming clean uninstall.
        fs::remove_file(&state_path).unwrap();
        let untracked_errs = remove_tracked_systemd_files(&sysd_dir, &state_path).unwrap();
        assert_eq!(untracked_errs.len(), 1);
        assert!(
            untracked_errs[0].contains("untracked systemd file"),
            "{untracked_errs:?}"
        );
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
