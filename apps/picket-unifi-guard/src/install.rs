use std::env;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::check::remove_public_status_file;
use crate::config::DEFAULT_PUBLIC_STATUS_FILE;
use crate::files::remove_managed_files;
use crate::iptables::{ensure_safe_to_remove_nat, remove_rules};

const EXAMPLE_CONFIG: &str = include_str!("../egress.example.json");
const BIN_NAME: &str = "picket-unifi-guard";
const GUARD_UNIT: &str = "picket-unifi-guard.service";
const FILES_UNIT: &str = "picket-unifi-guard-files.service";
const CHECK_UNIT: &str = "picket-unifi-guard-check.service";
const CHECK_TIMER: &str = "picket-unifi-guard-check.timer";
pub const WATCH_UNIT: &str = "picket-unifi-guard-watch.service";
const UNIFI_CORE_DROPIN_DIR: &str = "unifi-core.service.d";
const UNIFI_CORE_FILES_DROPIN: &str = "picket-unifi-guard-files.conf";

fn normalize_absolute(path: &Path) -> Result<PathBuf> {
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

pub fn render_unit_files_service(install_dir: &Path, config_path: &Path) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=UniFi OS host integration files for Picket egress guard\n\
         After={GUARD_UNIT} sysinit.target\n\
         RequiresMountsFor={mounts}\n\
         Before=syslog-ng.service linkcheck.service mcagent.service unifi-core.service unifi.service\n\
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
         WantedBy=multi-user.target\n"
    ))
}

pub fn render_unit_check_service(install_dir: &Path, config_path: &Path) -> Result<String> {
    let bin = validate_systemd_path(&install_dir.join(BIN_NAME), "binary path")?;
    let cfg = validate_systemd_path(config_path, "config path")?;
    let mounts = mounts_for(install_dir, config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=UniFi gateway egress guard leak self-test and repair\n\
         After={GUARD_UNIT} {FILES_UNIT} network-online.target\n\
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

pub fn render_unit_check_timer() -> &'static str {
    "[Unit]\n\
     Description=Periodic UniFi gateway egress leak self-test and repair\n\
     \n\
     [Timer]\n\
     OnBootSec=2min\n\
     OnUnitActiveSec=10min\n\
     RandomizedDelaySec=30s\n\
     Persistent=false\n\
     \n\
     [Install]\n\
     WantedBy=timers.target\n"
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

fn enable_and_refresh_units_with(run_systemctl: &mut impl FnMut(&[&str]) -> Result<()>) -> Result<()> {
    run_systemctl(&["daemon-reload"]).context("failed running systemctl daemon-reload")?;
    run_systemctl(&["enable", GUARD_UNIT, FILES_UNIT, CHECK_TIMER, WATCH_UNIT])
        .context("failed enabling systemd units")?;
    println!("Enabled {GUARD_UNIT}, {FILES_UNIT}, {CHECK_TIMER}, and {WATCH_UNIT}.");
    run_systemctl(&["try-restart", WATCH_UNIT])
        .with_context(|| format!("installed binary and units, but failed refreshing active {WATCH_UNIT}"))?;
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

pub fn run_install(install_dir: &Path, config_path: &Path, systemd_dir: &Path, enable: bool) -> Result<()> {
    let abs_install = normalize_absolute(install_dir)?;
    let abs_config = normalize_absolute(config_path)?;
    let abs_systemd = normalize_absolute(systemd_dir)?;

    let guard_unit = render_unit_guard(&abs_install, &abs_config)?;
    let files_unit = render_unit_files_service(&abs_install, &abs_config)?;
    let check_unit = render_unit_check_service(&abs_install, &abs_config)?;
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

    if !abs_config.try_exists()? {
        if let Some(parent) = abs_config.parent() {
            fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        fs::write(&abs_config, EXAMPLE_CONFIG)
            .with_context(|| format!("cannot write {}", abs_config.display()))?;
        fs::set_permissions(&abs_config, fs::Permissions::from_mode(0o640))
            .with_context(|| format!("cannot chmod {}", abs_config.display()))?;
        println!("Created default config at {}", abs_config.display());
    }

    fs::create_dir_all(&abs_systemd).with_context(|| format!("cannot create {}", abs_systemd.display()))?;
    fs::write(abs_systemd.join(GUARD_UNIT), guard_unit)?;
    fs::write(abs_systemd.join(FILES_UNIT), files_unit)?;
    fs::write(abs_systemd.join(CHECK_UNIT), check_unit)?;
    fs::write(abs_systemd.join(CHECK_TIMER), render_unit_check_timer())?;
    fs::write(abs_systemd.join(WATCH_UNIT), watch_unit)?;
    let dropin_dir = abs_systemd.join(UNIFI_CORE_DROPIN_DIR);
    fs::create_dir_all(&dropin_dir).with_context(|| format!("cannot create {}", dropin_dir.display()))?;
    fs::write(dropin_dir.join(UNIFI_CORE_FILES_DROPIN), files_dropin)?;
    println!(
        "Installed binary, systemd units, and unifi-core integration drop-in into {}",
        abs_systemd.display()
    );

    if enable {
        enable_and_refresh_units_with(&mut run_systemctl_status)?;
    }

    Ok(())
}

pub fn run_uninstall(
    systemd_dir: &Path,
    status_file: Option<&Path>,
    blackhole_ipv4: Ipv4Addr,
    force: bool,
) -> Result<()> {
    // Check before touching systemd units so a refused uninstall leaves the boot unit intact
    // rather than dropping PICKET-EGRESS-NAT on the next reboot while UniFi SNAT stays loaded.
    ensure_safe_to_remove_nat(blackhole_ipv4, force)?;

    let mut errors = Vec::new();

    // Stop timer, watcher, any in-flight check service, files service, and the guard service
    // before deleting the status drop-in, iptables chains, and managed files so nothing can race
    // uninstall.
    for args in [
        &[
            "disable",
            "--now",
            CHECK_TIMER,
            WATCH_UNIT,
            FILES_UNIT,
            GUARD_UNIT,
        ][..],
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

    for unit in [GUARD_UNIT, FILES_UNIT, CHECK_UNIT, CHECK_TIMER, WATCH_UNIT] {
        let path = systemd_dir.join(unit);
        if path.try_exists()? {
            fs::remove_file(&path).with_context(|| format!("failed removing {}", path.display()))?;
        }
    }
    if let Err(err) = remove_unifi_core_files_dropin(systemd_dir) {
        errors.push(format!("{err:#}"));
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
        match fs::remove_file(status_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!(
                "failed removing status file {}: {err}",
                status_path.display()
            )),
        }
    }

    if let Err(err) = remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE)) {
        errors.push(format!("{err:#}"));
    }

    if let Err(err) = remove_rules(blackhole_ipv4, force) {
        errors.push(format!("{err:#}"));
    }

    if let Err(err) = remove_managed_files() {
        errors.push(format!(
            "failed removing managed UniFi OS integration files: {err:#}"
        ));
    }

    if !errors.is_empty() {
        bail!("uninstall encountered errors:\n- {}", errors.join("\n- "));
    }

    println!(
        "Uninstalled systemd units from {} (config files preserved).",
        systemd_dir.display()
    );
    Ok(())
}

fn remove_unifi_core_files_dropin(systemd_dir: &Path) -> Result<()> {
    let dropin_dir = systemd_dir.join(UNIFI_CORE_DROPIN_DIR);
    let dropin_path = dropin_dir.join(UNIFI_CORE_FILES_DROPIN);
    if dropin_path.try_exists()? {
        fs::remove_file(&dropin_path)
            .with_context(|| format!("failed removing {}", dropin_path.display()))?;
    }
    // Remove the drop-in directory only if it is now empty; leave sibling drop-ins untouched.
    if let Err(err) = fs::remove_dir(&dropin_dir)
        && !matches!(
            err.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
        )
    {
        return Err(err).with_context(|| format!("failed removing empty {}", dropin_dir.display()));
    }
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

        run_install(&inst_dir, &cfg_path, &sysd_dir, false).unwrap();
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
        assert!(!files_unit.contains("Requires="));
        assert!(files_unit.contains(
            "Before=syslog-ng.service linkcheck.service mcagent.service unifi-core.service unifi.service"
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
        run_install(&inst_dir, &cfg_path, &sysd_dir, false).unwrap();
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), r#"{"mode":"monitor"}"#);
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
        let sysd = tmp.path();
        let dir = sysd.join(UNIFI_CORE_DROPIN_DIR);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(UNIFI_CORE_FILES_DROPIN), "[Service]\n").unwrap();

        remove_unifi_core_files_dropin(sysd).unwrap();
        assert!(!dir.try_exists().unwrap());

        // When another drop-in exists in the same directory, only ours is removed.
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(UNIFI_CORE_FILES_DROPIN), "[Service]\n").unwrap();
        fs::write(dir.join("other.conf"), "[Service]\n").unwrap();

        remove_unifi_core_files_dropin(sysd).unwrap();
        assert!(!dir.join(UNIFI_CORE_FILES_DROPIN).try_exists().unwrap());
        assert!(dir.join("other.conf").try_exists().unwrap());
    }

    #[test]
    fn enable_and_refresh_runs_daemon_reload_enable_and_try_restart_watch() {
        let mut calls: Vec<Vec<String>> = Vec::new();
        enable_and_refresh_units_with(&mut |args| {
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

        let err = enable_and_refresh_units_with(&mut |args| {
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
}
