use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::config::{ConsoleCspConfig, DEFAULT_UNIFI_UIDB_SEED_PATH, GuardConfig, UidbLoopbackConfig};
use crate::csp::{
    CspPaths, MANAGED_HEADER, MIN_NGINX_VERSION, NginxControl, SystemNginx, atomic_write_0644,
    atomic_write_bytes_0644, csp_config_path, read_existing_file, render_csp_nginx_conf, rollback_file,
    supports_add_header_inherit,
};

pub const UIDB_NGINX_FILENAME: &str = "site-picket-uidb.conf";
const UIDB_NGINX_TEMPLATE: &str = include_str!("../nginx/uidb-loopback.conf");

pub const DEFAULT_UNIFI_CORE_OVERRIDES_DIR: &str = "/data/unifi-core/config/overrides";
pub const UNIFI_CORE_OVERRIDE_FILENAME: &str = "production.yaml";

pub const DEFAULT_SYSTEMD_RUNTIME_DIR: &str = "/run/systemd/system";
pub const SYSTEMD_LOGFILTER_DROPIN: &str = "picket-unifi-guard-logfilter.conf";
/// `LogFilterPatterns=` was added in systemd 253.
pub const MIN_SYSTEMD_LOG_FILTER_VERSION: u32 = 253;

pub const DEFAULT_SYSLOG_NG_CONF_D: &str = "/etc/syslog-ng/conf.d";
pub const SYSLOG_NG_FILTER_FILENAME: &str = "00-picket-unifi-guard-filter.conf";

const MAX_UIDB_SEED_BYTES: u64 = 32 * 1024 * 1024;

const SYSTEMD_LOGFILTER_UNITS: [(&str, &str); 2] = [
    ("mcagent.service", SYSTEMD_MCAGENT_LOGFILTER),
    ("linkcheck.service", SYSTEMD_LINKCHECK_LOGFILTER),
];

const SYSTEMD_MCAGENT_LOGFILTER: &str = "\
# Managed by picket-unifi-guard; do not edit manually.
[Service]
LogFilterPatterns=~^wan\\.wan_geoinfo_start\\(\\): Starting GeoInfo\\b
LogFilterPatterns=~^ace_reporter\\.geo_info_send\\(\\): Sending geo-info request\\b
LogFilterPatterns=~^wan\\.wan_geoinfo_error_cb\\(\\): Processing GeoInfo error\\b
";

const SYSTEMD_LINKCHECK_LOGFILTER: &str = "\
# Managed by picket-unifi-guard; do not edit manually.
[Service]
LogFilterPatterns=~^\\[msg\\] Nameserver 127\\.0\\.0\\.1:53 has failed: Bad response 5 \\(refused\\)$
LogFilterPatterns=~^\\[msg\\] All nameservers have failed$
";

const SYSLOG_NG_FILTER_CONF: &str = "\
# Managed by picket-unifi-guard; do not edit manually.
filter f_picket_unifi_guard_drop {
    (program(\"^dpi-flow-stats$\") or program(\"^ubios-udapi-server$\"))
    and (
        message(\"ubnt-dpi-util: resolve: Host not found\")
        or message(\"ubnt-dpi-util: dpi ml request failed\")
    );
};

log {
    source(s_src);
    filter(f_picket_unifi_guard_drop);
    flags(final);
};
";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyFilesOptions {
    pub dry_run: bool,
    pub reload: bool,
    pub http_only: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyFilesSummary {
    pub dry_run: bool,
    pub changed_paths: Vec<PathBuf>,
    pub removed_paths: Vec<PathBuf>,
    pub nginx_reloaded: bool,
    pub nginx_skipped_not_running: bool,
    pub uidb_seeded: bool,
    pub uidb_skipped_no_source: bool,
    pub override_changed: bool,
    pub systemd_reloaded: bool,
    pub systemd_skipped_unsupported: bool,
    pub syslog_ng_reloaded: bool,
}

pub trait SystemdControl {
    fn version(&self) -> Result<u32>;
    fn daemon_reload(&self) -> Result<()>;
}

pub trait SyslogNgControl {
    fn is_running(&self) -> bool;
    fn test_config(&self) -> Result<()>;
    fn reload(&self) -> Result<()>;
}

#[derive(Default)]
pub struct SystemSystemd;

impl SystemdControl for SystemSystemd {
    fn version(&self) -> Result<u32> {
        let out = Command::new("systemctl")
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .context("failed executing `systemctl --version`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("`systemctl --version` failed ({}): {}", out.status, stderr.trim());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_systemd_version(&stdout)
            .with_context(|| format!("could not parse systemd version from: {}", stdout.trim()))
    }

    fn daemon_reload(&self) -> Result<()> {
        let out = Command::new("systemctl")
            .arg("daemon-reload")
            .stdin(Stdio::null())
            .output()
            .context("failed executing `systemctl daemon-reload`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "`systemctl daemon-reload` failed ({}): {}",
                out.status,
                stderr.trim()
            );
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct SystemSyslogNg;

impl SyslogNgControl for SystemSyslogNg {
    fn is_running(&self) -> bool {
        Command::new("systemctl")
            .args(["is-active", "--quiet", "syslog-ng.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn test_config(&self) -> Result<()> {
        let out = Command::new("syslog-ng")
            .arg("--syntax-only")
            .stdin(Stdio::null())
            .output()
            .context("failed executing `syslog-ng --syntax-only`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            bail!("`syslog-ng --syntax-only` failed ({}): {detail}", out.status);
        }
        Ok(())
    }

    fn reload(&self) -> Result<()> {
        let out = Command::new("systemctl")
            .args(["reload", "syslog-ng.service"])
            .stdin(Stdio::null())
            .output()
            .context("failed executing `systemctl reload syslog-ng.service`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "`systemctl reload syslog-ng.service` failed ({}): {}",
                out.status,
                stderr.trim()
            );
        }
        Ok(())
    }
}

pub struct ManagedFileControls<'a> {
    pub nginx: &'a dyn NginxControl,
    pub systemd: &'a dyn SystemdControl,
    pub syslog_ng: &'a dyn SyslogNgControl,
}

#[derive(Clone, Copy, Debug)]
pub struct ManagedFilePaths<'a> {
    pub csp: CspPaths<'a>,
    pub unifi_core_overrides_dir: &'a Path,
    pub uidb_seed_path: &'a Path,
    pub systemd_runtime_dir: &'a Path,
    pub syslog_ng_conf_d: &'a Path,
}

impl Default for ManagedFilePaths<'static> {
    fn default() -> Self {
        Self {
            csp: CspPaths::default(),
            unifi_core_overrides_dir: Path::new(DEFAULT_UNIFI_CORE_OVERRIDES_DIR),
            uidb_seed_path: Path::new(DEFAULT_UNIFI_UIDB_SEED_PATH),
            systemd_runtime_dir: Path::new(DEFAULT_SYSTEMD_RUNTIME_DIR),
            syslog_ng_conf_d: Path::new(DEFAULT_SYSLOG_NG_CONF_D),
        }
    }
}

pub fn uidb_nginx_config_path(http_config_dir: &Path) -> PathBuf {
    http_config_dir.join(UIDB_NGINX_FILENAME)
}

pub fn uidb_override_path(overrides_dir: &Path) -> PathBuf {
    overrides_dir.join(UNIFI_CORE_OVERRIDE_FILENAME)
}

pub fn systemd_logfilter_path(runtime_dir: &Path, unit: &str) -> PathBuf {
    runtime_dir
        .join(format!("{unit}.d"))
        .join(SYSTEMD_LOGFILTER_DROPIN)
}

pub fn syslog_ng_filter_path(conf_d: &Path) -> PathBuf {
    conf_d.join(SYSLOG_NG_FILTER_FILENAME)
}

pub fn parse_systemd_version(text: &str) -> Option<u32> {
    let first_line = text.lines().find(|l| !l.trim().is_empty())?;
    let mut tokens = first_line.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("systemd") {
            let ver_tok = tokens.next()?;
            let major: String = ver_tok.chars().take_while(char::is_ascii_digit).collect();
            return major.parse::<u32>().ok();
        }
    }
    None
}

pub fn render_uidb_nginx_conf(cfg: &UidbLoopbackConfig) -> String {
    UIDB_NGINX_TEMPLATE
        .replace("{{UIDB_PORT}}", &cfg.listen_port.to_string())
        .replace("{{UIDB_SOURCE_PATH}}", &cfg.source_path)
}

pub fn render_uidb_override_yaml(cfg: &UidbLoopbackConfig) -> String {
    format!(
        "{MANAGED_HEADER}\n\
         discovery:\n\
         \x20\x20uidbUrl: http://127.0.0.1:{}/public.json\n",
        cfg.listen_port
    )
}

pub fn render_syslog_ng_filter_conf() -> &'static str {
    SYSLOG_NG_FILTER_CONF
}

fn is_managed_content(text: &str) -> bool {
    text.lines().next() == Some(MANAGED_HEADER)
}

fn path_is_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn path_is_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

fn remove_empty_dir_best_effort(dir: &Path) -> Result<()> {
    if let Err(err) = fs::remove_dir(dir)
        && !matches!(err.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty)
    {
        return Err(err).with_context(|| format!("failed removing empty directory {}", dir.display()));
    }
    Ok(())
}

fn ensure_dir_0755(dir: &Path) -> Result<()> {
    if !dir.try_exists()? {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)) // NOSONAR: config/drop-in directory must be traversable by unifi-core/nginx/systemd
            .with_context(|| format!("cannot chmod {}", dir.display()))?;
    }
    Ok(())
}

/// Seeds `source_path` atomically from `seed_path` when `source_path` is absent.
/// Returns `Ok((available, seeded))`.
fn ensure_uidb_source_seeded(source_path: &Path, seed_path: &Path) -> Result<(bool, bool)> {
    if path_is_file(source_path) {
        return Ok((true, false));
    }
    let seed_meta = match fs::metadata(seed_path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Ok((false, false)),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok((false, false)),
        Err(err) => {
            return Err(err).with_context(|| format!("cannot stat uidb seed {}", seed_path.display()));
        }
    };
    if seed_meta.len() > MAX_UIDB_SEED_BYTES {
        bail!(
            "uidb seed {} exceeds max size ({MAX_UIDB_SEED_BYTES} bytes)",
            seed_path.display()
        );
    }
    let bytes =
        fs::read(seed_path).with_context(|| format!("cannot read uidb seed {}", seed_path.display()))?;
    serde_json::from_slice::<serde::de::IgnoredAny>(&bytes)
        .with_context(|| format!("uidb seed {} is not valid JSON", seed_path.display()))?;
    if let Some(parent) = source_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_0755(parent)?;
    }
    atomic_write_bytes_0644(source_path, &bytes)?;
    Ok((true, true))
}

fn check_uidb_override_unmanaged(overrides_dir: &Path) -> Result<()> {
    let target = uidb_override_path(overrides_dir);
    if let Some(existing) = read_existing_file(&target)?
        && !is_managed_content(&existing)
    {
        bail!(
            "refusing to overwrite unmanaged UniFi Core override {} \
             (set uidb_loopback.enabled=false to manage production.yaml manually)",
            target.display()
        );
    }
    Ok(())
}

fn precheck_uidb_override_writable(overrides_dir: &Path) -> Result<()> {
    check_uidb_override_unmanaged(overrides_dir)?;
    if !path_is_dir(overrides_dir)
        && let Some(parent) = overrides_dir.parent()
        && !path_is_dir(parent)
    {
        bail!(
            "UniFi Core config directory does not exist: {} \
             (set uidb_loopback.enabled=false on non-UniFi hosts)",
            parent.display()
        );
    }
    Ok(())
}

struct FileBackup {
    path: PathBuf,
    prev: Option<String>,
    label: &'static str,
}

fn rollback_all(backups: &[FileBackup]) {
    for b in backups.iter().rev() {
        rollback_file(&b.path, b.prev.as_deref(), b.label);
    }
}

fn reconcile_nginx_files(
    csp_cfg: Option<&ConsoleCspConfig>,
    uidb_cfg: Option<&UidbLoopbackConfig>,
    paths: CspPaths<'_>,
    nginx: &dyn NginxControl,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let csp_path = csp_config_path(paths.http_config_dir);
    let uidb_path = uidb_nginx_config_path(paths.http_config_dir);

    let nginx_running = nginx.is_running();
    let skip_writes_not_running = reload && !nginx_running;

    // Validate nginx version for console_csp when we are actually going to ensure it is present.
    if csp_cfg.is_some() && !skip_writes_not_running {
        let version = nginx.version()?;
        if !supports_add_header_inherit(version) {
            if let Err(err) = fs::remove_file(&csp_path)
                && err.kind() != ErrorKind::NotFound
            {
                eprintln!(
                    "WARNING: failed removing stale CSP config {}: {err}",
                    csp_path.display()
                );
            }
            bail!(
                "console_csp requires nginx >= {}.{}.{} for `add_header_inherit merge`, found {}.{}.{} \
                 (set console_csp.enabled=false to disable)",
                MIN_NGINX_VERSION.0,
                MIN_NGINX_VERSION.1,
                MIN_NGINX_VERSION.2,
                version.0,
                version.1,
                version.2
            );
        }
    }

    let desired_csp = csp_cfg.map(|c| render_csp_nginx_conf(c, paths));
    let desired_uidb = uidb_cfg.map(render_uidb_nginx_conf);

    if skip_writes_not_running && (desired_csp.is_some() || desired_uidb.is_some()) {
        summary.nginx_skipped_not_running = true;
    }

    let specs: [(&Path, Option<&str>, &'static str); 2] = [
        (&csp_path, desired_csp.as_deref(), "console CSP nginx config"),
        (&uidb_path, desired_uidb.as_deref(), "uidb loopback nginx config"),
    ];

    let mut backups: Vec<FileBackup> = Vec::new();
    let mut written: Vec<PathBuf> = Vec::new();
    let mut removed: Vec<PathBuf> = Vec::new();

    for (target, desired, label) in specs {
        let prev = match read_existing_file(target) {
            Ok(p) => p,
            Err(err) => {
                rollback_all(&backups);
                return Err(err);
            }
        };
        match desired {
            Some(content) => {
                if skip_writes_not_running {
                    continue;
                }
                if prev.as_deref() == Some(content) {
                    continue;
                }
                if !path_is_dir(paths.http_config_dir) {
                    rollback_all(&backups);
                    bail!(
                        "UniFi nginx HTTP config directory does not exist: {} \
                         (disable console_csp and uidb_loopback on non-UniFi hosts)",
                        paths.http_config_dir.display()
                    );
                }
                if let Err(err) = atomic_write_0644(target, content) {
                    rollback_all(&backups);
                    return Err(err);
                }
                backups.push(FileBackup {
                    path: target.to_path_buf(),
                    prev,
                    label,
                });
                written.push(target.to_path_buf());
            }
            None => {
                let Some(old) = prev else {
                    continue;
                };
                if let Err(err) = fs::remove_file(target)
                    .with_context(|| format!("failed removing {label} {}", target.display()))
                {
                    rollback_all(&backups);
                    return Err(err);
                }
                backups.push(FileBackup {
                    path: target.to_path_buf(),
                    prev: Some(old),
                    label,
                });
                removed.push(target.to_path_buf());
            }
        }
    }

    if !backups.is_empty() && reload && nginx_running {
        if let Err(err) = nginx.test_config() {
            rollback_all(&backups);
            return Err(err.context("nginx rejected managed config; rolled back"));
        }
        if let Err(err) = nginx.reload() {
            rollback_all(&backups);
            return Err(err.context("nginx reload failed after updating managed config; rolled back"));
        }
        summary.nginx_reloaded = true;
    }

    summary.changed_paths.extend(written);
    summary.removed_paths.extend(removed);
    Ok(())
}

fn reconcile_uidb_override(
    uidb_cfg: Option<&UidbLoopbackConfig>,
    overrides_dir: &Path,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let target = uidb_override_path(overrides_dir);
    let prev = read_existing_file(&target)?;
    if let Some(cfg) = uidb_cfg {
        if let Some(existing) = prev.as_deref()
            && !is_managed_content(existing)
        {
            bail!(
                "refusing to overwrite unmanaged UniFi Core override {} \
                 (set uidb_loopback.enabled=false to manage production.yaml manually)",
                target.display()
            );
        }
        let desired = render_uidb_override_yaml(cfg);
        if prev.as_deref() == Some(desired.as_str()) {
            return Ok(());
        }
        ensure_dir_0755(overrides_dir)?;
        atomic_write_0644(&target, &desired)?;
        summary.changed_paths.push(target);
        summary.override_changed = true;
    } else if let Some(existing) = prev.as_deref()
        && is_managed_content(existing)
    {
        fs::remove_file(&target)
            .with_context(|| format!("failed removing UniFi Core override {}", target.display()))?;
        remove_empty_dir_best_effort(overrides_dir)?;
        summary.removed_paths.push(target);
        summary.override_changed = true;
    }
    Ok(())
}

fn rollback_systemd_dropins(backups: &[FileBackup], created_dirs: &[PathBuf]) {
    for b in backups.iter().rev() {
        if b.prev.is_some()
            && let Some(parent) = b.path.parent()
        {
            drop(ensure_dir_0755(parent));
        }
        rollback_file(&b.path, b.prev.as_deref(), b.label);
    }
    for d in created_dirs.iter().rev() {
        drop(remove_empty_dir_best_effort(d));
    }
}

fn reconcile_systemd_log_filters(
    enabled: bool,
    runtime_dir: &Path,
    systemd: &dyn SystemdControl,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    if !path_is_dir(runtime_dir) {
        return Ok(());
    }

    let should_install = if enabled {
        let ver = systemd.version()?;
        if ver < MIN_SYSTEMD_LOG_FILTER_VERSION {
            summary.systemd_skipped_unsupported = true;
            false
        } else {
            true
        }
    } else {
        false
    };

    let mut backups: Vec<FileBackup> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut written: Vec<PathBuf> = Vec::new();
    let mut removed: Vec<PathBuf> = Vec::new();

    for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
        let dropin_dir = runtime_dir.join(format!("{unit}.d"));
        let target = dropin_dir.join(SYSTEMD_LOGFILTER_DROPIN);
        let prev = match read_existing_file(&target) {
            Ok(p) => p,
            Err(err) => {
                rollback_systemd_dropins(&backups, &created_dirs);
                return Err(err);
            }
        };

        if should_install {
            if prev.as_deref() == Some(template) {
                continue;
            }
            let dir_existed = match dropin_dir.try_exists() {
                Ok(existed) => existed,
                Err(err) => {
                    rollback_systemd_dropins(&backups, &created_dirs);
                    return Err(err).with_context(|| format!("cannot stat {}", dropin_dir.display()));
                }
            };
            if let Err(err) = ensure_dir_0755(&dropin_dir) {
                rollback_systemd_dropins(&backups, &created_dirs);
                return Err(err);
            }
            if !dir_existed {
                created_dirs.push(dropin_dir);
            }
            if let Err(err) = atomic_write_0644(&target, template) {
                rollback_systemd_dropins(&backups, &created_dirs);
                return Err(err);
            }
            backups.push(FileBackup {
                path: target.clone(),
                prev,
                label: "systemd log-filter drop-in",
            });
            written.push(target);
        } else if let Some(old) = prev {
            if let Err(err) = fs::remove_file(&target)
                .with_context(|| format!("failed removing systemd log-filter {}", target.display()))
            {
                rollback_systemd_dropins(&backups, &created_dirs);
                return Err(err);
            }
            backups.push(FileBackup {
                path: target.clone(),
                prev: Some(old),
                label: "systemd log-filter drop-in",
            });
            if let Err(err) = remove_empty_dir_best_effort(&dropin_dir) {
                rollback_systemd_dropins(&backups, &created_dirs);
                return Err(err);
            }
            removed.push(target);
        }
    }

    if !backups.is_empty() && reload {
        if let Err(err) = systemd.daemon_reload() {
            rollback_systemd_dropins(&backups, &created_dirs);
            return Err(
                err.context("systemctl daemon-reload failed after updating log-filter drop-ins; rolled back")
            );
        }
        summary.systemd_reloaded = true;
    }

    summary.changed_paths.extend(written);
    summary.removed_paths.extend(removed);
    Ok(())
}

fn reconcile_syslog_ng_filter(
    enabled: bool,
    conf_d: &Path,
    syslog_ng: &dyn SyslogNgControl,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    if !path_is_dir(conf_d) {
        return Ok(());
    }

    let target = syslog_ng_filter_path(conf_d);
    let prev = read_existing_file(&target)?;
    let desired = enabled.then(render_syslog_ng_filter_conf);

    match desired {
        Some(content) => {
            if prev.as_deref() == Some(content) {
                return Ok(());
            }
            atomic_write_0644(&target, content)?;
            if let Err(err) = syslog_ng.test_config() {
                rollback_file(&target, prev.as_deref(), "syslog-ng filter");
                return Err(err.context("syslog-ng rejected filter config; rolled back"));
            }
            if reload && syslog_ng.is_running() {
                if let Err(err) = syslog_ng.reload() {
                    rollback_file(&target, prev.as_deref(), "syslog-ng filter");
                    return Err(err.context("syslog-ng reload failed after writing filter; rolled back"));
                }
                summary.syslog_ng_reloaded = true;
            }
            summary.changed_paths.push(target);
        }
        None => {
            let Some(old) = prev else {
                return Ok(());
            };
            fs::remove_file(&target)
                .with_context(|| format!("failed removing syslog-ng filter {}", target.display()))?;
            if reload && syslog_ng.is_running() {
                if let Err(err) = syslog_ng.test_config() {
                    rollback_file(&target, Some(&old), "syslog-ng filter");
                    return Err(
                        err.context("syslog-ng rejected config after removing filter; restored prior file")
                    );
                }
                if let Err(err) = syslog_ng.reload() {
                    rollback_file(&target, Some(&old), "syslog-ng filter");
                    return Err(
                        err.context("syslog-ng reload failed after removing filter; restored prior file")
                    );
                }
                summary.syslog_ng_reloaded = true;
            }
            summary.removed_paths.push(target);
        }
    }
    Ok(())
}

fn print_dry_run(cfg: &GuardConfig, paths: ManagedFilePaths<'_>, opts: ApplyFilesOptions) {
    let csp_target = csp_config_path(paths.csp.http_config_dir);
    if cfg.console_csp.enabled {
        println!(
            "=== Console CSP nginx snippet ({}) ===\n{}",
            csp_target.display(),
            render_csp_nginx_conf(&cfg.console_csp, paths.csp).trim_end()
        );
    } else {
        println!(
            "=== Console CSP disabled (would remove {}) ===",
            csp_target.display()
        );
    }

    let source_path = Path::new(&cfg.uidb_loopback.source_path);
    let source_present = path_is_file(source_path);
    let seed_present = path_is_file(paths.uidb_seed_path);
    let uidb_nginx_target = uidb_nginx_config_path(paths.csp.http_config_dir);
    let uidb_yaml_target = uidb_override_path(paths.unifi_core_overrides_dir);

    if cfg.uidb_loopback.enabled && (source_present || seed_present) {
        if !source_present {
            println!(
                "\n=== UIDB seed (would copy {} -> {}) ===",
                paths.uidb_seed_path.display(),
                source_path.display()
            );
        }
        println!(
            "\n=== UIDB loopback nginx snippet ({}) ===\n{}",
            uidb_nginx_target.display(),
            render_uidb_nginx_conf(&cfg.uidb_loopback).trim_end()
        );
        if !opts.http_only {
            println!(
                "\n=== UniFi Core override ({}) ===\n{}",
                uidb_yaml_target.display(),
                render_uidb_override_yaml(&cfg.uidb_loopback).trim_end()
            );
        }
    } else if cfg.uidb_loopback.enabled {
        println!(
            "\n=== UIDB loopback skipped (neither {} nor {} exists) ===",
            source_path.display(),
            paths.uidb_seed_path.display()
        );
    } else {
        println!(
            "\n=== UIDB loopback disabled (would remove {} and managed {}) ===",
            uidb_nginx_target.display(),
            uidb_yaml_target.display()
        );
    }

    if opts.http_only {
        return;
    }

    for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
        let target = systemd_logfilter_path(paths.systemd_runtime_dir, unit);
        if cfg.log_filters.systemd {
            println!(
                "\n=== systemd log filter ({}) ===\n{}",
                target.display(),
                template.trim_end()
            );
        } else {
            println!(
                "\n=== systemd log filter disabled (would remove {}) ===",
                target.display()
            );
        }
    }

    let syslog_target = syslog_ng_filter_path(paths.syslog_ng_conf_d);
    if cfg.log_filters.syslog_ng {
        println!(
            "\n=== syslog-ng drop filter ({}) ===\n{}",
            syslog_target.display(),
            render_syslog_ng_filter_conf().trim_end()
        );
    } else {
        println!(
            "\n=== syslog-ng drop filter disabled (would remove {}) ===",
            syslog_target.display()
        );
    }
}

pub fn apply_managed_files_with(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    opts: ApplyFilesOptions,
) -> Result<ApplyFilesSummary> {
    if opts.dry_run {
        print_dry_run(cfg, paths, opts);
        return Ok(ApplyFilesSummary {
            dry_run: true,
            ..ApplyFilesSummary::default()
        });
    }

    let mut summary = ApplyFilesSummary::default();
    let mut errors: Vec<String> = Vec::new();

    let source_path = Path::new(&cfg.uidb_loopback.source_path);
    let mut uidb_active = if cfg.uidb_loopback.enabled {
        match ensure_uidb_source_seeded(source_path, paths.uidb_seed_path) {
            Ok((available, seeded)) => {
                summary.uidb_seeded = seeded;
                if !available {
                    summary.uidb_skipped_no_source = true;
                }
                available
            }
            Err(err) => {
                errors.push(format!("{err:#}"));
                false
            }
        }
    } else {
        false
    };

    // Skip the UIDB nginx site if production.yaml is owned by the operator (also checked
    // read-only in --http-only mode so ExecStartPre never serves an unused loopback endpoint).
    if uidb_active {
        let precheck = if opts.http_only {
            check_uidb_override_unmanaged(paths.unifi_core_overrides_dir)
        } else {
            precheck_uidb_override_writable(paths.unifi_core_overrides_dir)
        };
        if let Err(err) = precheck {
            uidb_active = false;
            if !opts.http_only {
                errors.push(format!("{err:#}"));
            }
        }
    }

    let csp_cfg = cfg.console_csp.enabled.then_some(&cfg.console_csp);
    let uidb_cfg = uidb_active.then_some(&cfg.uidb_loopback);

    let mut nginx_failed = false;
    if let Err(err) = reconcile_nginx_files(
        csp_cfg,
        uidb_cfg,
        paths.csp,
        controls.nginx,
        opts.reload,
        &mut summary,
    ) {
        nginx_failed = true;
        errors.push(format!("{err:#}"));
    }

    if !opts.http_only {
        // Avoid writing production.yaml pointing at loopback if nginx rejected site-picket-uidb.conf.
        if !(nginx_failed && uidb_active)
            && let Err(err) = reconcile_uidb_override(uidb_cfg, paths.unifi_core_overrides_dir, &mut summary)
        {
            errors.push(format!("{err:#}"));
        }

        if let Err(err) = reconcile_systemd_log_filters(
            cfg.log_filters.systemd,
            paths.systemd_runtime_dir,
            controls.systemd,
            opts.reload,
            &mut summary,
        ) {
            errors.push(format!("{err:#}"));
        }

        if let Err(err) = reconcile_syslog_ng_filter(
            cfg.log_filters.syslog_ng,
            paths.syslog_ng_conf_d,
            controls.syslog_ng,
            opts.reload,
            &mut summary,
        ) {
            errors.push(format!("{err:#}"));
        }
    }

    if !errors.is_empty() {
        bail!(
            "applying managed UniFi OS integration files encountered errors:\n- {}",
            errors.join("\n- ")
        );
    }

    Ok(summary)
}

pub fn with_system_controls<T>(f: impl FnOnce(&ManagedFileControls<'_>) -> T) -> T {
    let nginx = SystemNginx::default();
    let systemd = SystemSystemd;
    let syslog_ng = SystemSyslogNg;
    let controls = ManagedFileControls {
        nginx: &nginx,
        systemd: &systemd,
        syslog_ng: &syslog_ng,
    };
    f(&controls)
}

pub fn apply_managed_files(cfg: &GuardConfig, opts: ApplyFilesOptions) -> Result<ApplyFilesSummary> {
    with_system_controls(|controls| {
        apply_managed_files_with(cfg, ManagedFilePaths::default(), controls, opts)
    })
}

pub fn remove_managed_files_with(
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
) -> Result<ApplyFilesSummary> {
    let mut summary = ApplyFilesSummary::default();
    let mut errors: Vec<String> = Vec::new();
    if let Err(err) = reconcile_nginx_files(None, None, paths.csp, controls.nginx, true, &mut summary) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_uidb_override(None, paths.unifi_core_overrides_dir, &mut summary) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_systemd_log_filters(
        false,
        paths.systemd_runtime_dir,
        controls.systemd,
        true,
        &mut summary,
    ) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_syslog_ng_filter(
        false,
        paths.syslog_ng_conf_d,
        controls.syslog_ng,
        true,
        &mut summary,
    ) {
        errors.push(format!("{err:#}"));
    }
    if !errors.is_empty() {
        bail!(
            "removing managed UniFi OS integration files encountered errors:\n- {}",
            errors.join("\n- ")
        );
    }
    Ok(summary)
}

pub fn remove_managed_files() -> Result<ApplyFilesSummary> {
    with_system_controls(|controls| remove_managed_files_with(ManagedFilePaths::default(), controls))
}

fn verify_managed_file(
    target: &Path,
    expected: Option<&str>,
    label: &str,
    check_managed_header: bool,
    failures: &mut Vec<String>,
) {
    match (read_existing_file(target), expected) {
        (Ok(Some(actual)), Some(want)) => {
            if check_managed_header && !is_managed_content(&actual) {
                failures.push(format!(
                    "unmanaged {label} present at {} \
                     (disable the corresponding option to manage this file manually)",
                    target.display()
                ));
            } else if actual != want {
                failures.push(format!(
                    "{label} drifted at {} (run 'apply-files' or 'check --repair')",
                    target.display()
                ));
            }
        }
        (Ok(None), Some(_)) => {
            failures.push(format!(
                "{label} missing at {} (run 'apply-files' or 'check --repair')",
                target.display()
            ));
        }
        (Ok(Some(actual)), None) if !check_managed_header || is_managed_content(&actual) => {
            failures.push(format!(
                "stale {label} present at {} (run 'apply-files' or 'check --repair')",
                target.display()
            ));
        }
        (Ok(Some(_) | None), None) => {}
        (Err(err), _) => {
            failures.push(format!("cannot read {label} {}: {err:#}", target.display()));
        }
    }
}

pub fn verify_managed_files_with(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
) -> Vec<String> {
    let mut failures = Vec::new();

    // 1. Console CSP nginx drop-in
    let csp_expected = cfg
        .console_csp
        .enabled
        .then(|| render_csp_nginx_conf(&cfg.console_csp, paths.csp));
    verify_managed_file(
        &csp_config_path(paths.csp.http_config_dir),
        csp_expected.as_deref(),
        "console CSP config",
        false,
        &mut failures,
    );

    // 2. UIDB loopback mirror + nginx site + UniFi Core override
    let source_path = Path::new(&cfg.uidb_loopback.source_path);
    let source_exists = path_is_file(source_path);
    let seed_exists = path_is_file(paths.uidb_seed_path);
    let uidb_active = cfg.uidb_loopback.enabled && (source_exists || seed_exists);

    if uidb_active && !source_exists {
        failures.push(format!(
            "uidb loopback mirror missing at {} (seed available at {}; run 'apply-files' or 'check --repair')",
            source_path.display(),
            paths.uidb_seed_path.display()
        ));
    }

    let uidb_nginx_expected = uidb_active.then(|| render_uidb_nginx_conf(&cfg.uidb_loopback));
    verify_managed_file(
        &uidb_nginx_config_path(paths.csp.http_config_dir),
        uidb_nginx_expected.as_deref(),
        "uidb loopback nginx config",
        false,
        &mut failures,
    );

    let uidb_yaml_expected = uidb_active.then(|| render_uidb_override_yaml(&cfg.uidb_loopback));
    verify_managed_file(
        &uidb_override_path(paths.unifi_core_overrides_dir),
        uidb_yaml_expected.as_deref(),
        "UniFi Core override",
        true,
        &mut failures,
    );

    if (cfg.console_csp.enabled || uidb_active) && !controls.nginx.is_running() {
        failures.push("managed nginx integration enabled, but nginx is not running".to_string());
    }

    // 3. Runtime systemd LogFilterPatterns= drop-ins
    if path_is_dir(paths.systemd_runtime_dir) {
        let expect_systemd = if cfg.log_filters.systemd {
            match controls.systemd.version() {
                Ok(ver) => Some(ver >= MIN_SYSTEMD_LOG_FILTER_VERSION),
                Err(err) => {
                    failures.push(format!("cannot check systemd version for log filters: {err:#}"));
                    None
                }
            }
        } else {
            Some(false)
        };

        if let Some(expect_present) = expect_systemd {
            for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
                verify_managed_file(
                    &systemd_logfilter_path(paths.systemd_runtime_dir, unit),
                    expect_present.then_some(template),
                    "systemd log filter",
                    false,
                    &mut failures,
                );
            }
        }
    }

    // 4. syslog-ng add-only drop filter
    if path_is_dir(paths.syslog_ng_conf_d) {
        verify_managed_file(
            &syslog_ng_filter_path(paths.syslog_ng_conf_d),
            cfg.log_filters.syslog_ng.then(render_syslog_ng_filter_conf),
            "syslog-ng log filter",
            false,
            &mut failures,
        );
    }

    failures
}

fn describe_file_state(path: &Path, expected: Option<&str>, check_managed_header: bool) -> &'static str {
    match (read_existing_file(path), expected) {
        (Ok(Some(actual)), Some(want)) if actual == want => "active (in sync)",
        (Ok(Some(actual)), Some(_)) if check_managed_header && !is_managed_content(&actual) => {
            "unmanaged (conflict)"
        }
        (Ok(Some(_)), Some(_)) => "drifted",
        (Ok(None), Some(_)) => "missing",
        (Ok(Some(actual)), None) if check_managed_header && !is_managed_content(&actual) => {
            "unmanaged (untouched)"
        }
        (Ok(Some(_)), None) => "stale file present",
        (Ok(None), None) => "absent (OK)",
        (Err(_), _) => "unreadable",
    }
}

pub fn print_managed_files_status(cfg: &GuardConfig) {
    with_system_controls(|controls| {
        let paths = ManagedFilePaths::default();

        // Console CSP
        let csp_target = csp_config_path(paths.csp.http_config_dir);
        let csp_mode = if !cfg.console_csp.enabled {
            "disabled"
        } else if cfg.console_csp.report_only {
            "report-only"
        } else {
            "enforce"
        };
        let csp_expected = cfg
            .console_csp
            .enabled
            .then(|| render_csp_nginx_conf(&cfg.console_csp, paths.csp));
        let csp_state = describe_file_state(&csp_target, csp_expected.as_deref(), false);

        println!("\n=== Managed UniFi OS Integration Files ===");
        println!("console_csp ({csp_mode}): {} ({csp_state})", csp_target.display());

        // UIDB loopback
        let source_path = Path::new(&cfg.uidb_loopback.source_path);
        let source_exists = path_is_file(source_path);
        let seed_exists = path_is_file(paths.uidb_seed_path);
        let uidb_active = cfg.uidb_loopback.enabled && (source_exists || seed_exists);
        let uidb_nginx_target = uidb_nginx_config_path(paths.csp.http_config_dir);
        let uidb_yaml_target = uidb_override_path(paths.unifi_core_overrides_dir);
        let uidb_nginx_expected = uidb_active.then(|| render_uidb_nginx_conf(&cfg.uidb_loopback));
        let uidb_yaml_expected = uidb_active.then(|| render_uidb_override_yaml(&cfg.uidb_loopback));

        let uidb_mode = if !cfg.uidb_loopback.enabled {
            "disabled"
        } else if uidb_active {
            "enabled"
        } else {
            "skipped (no uidb.json)"
        };
        println!(
            "uidb_loopback ({uidb_mode}, 127.0.0.1:{}): mirror={} ({})",
            cfg.uidb_loopback.listen_port,
            source_path.display(),
            if source_exists { "present" } else { "missing" }
        );
        println!(
            "  nginx site: {} ({})",
            uidb_nginx_target.display(),
            describe_file_state(&uidb_nginx_target, uidb_nginx_expected.as_deref(), false)
        );
        println!(
            "  unifi-core override: {} ({})",
            uidb_yaml_target.display(),
            describe_file_state(&uidb_yaml_target, uidb_yaml_expected.as_deref(), true)
        );
        println!(
            "nginx running: {}",
            if controls.nginx.is_running() { "yes" } else { "no" }
        );

        // Systemd runtime log filters
        let systemd_dir_present = path_is_dir(paths.systemd_runtime_dir);
        let systemd_ver = controls.systemd.version().ok();
        let systemd_supported =
            systemd_dir_present && systemd_ver.is_some_and(|v| v >= MIN_SYSTEMD_LOG_FILTER_VERSION);
        let systemd_label = if !cfg.log_filters.systemd {
            "disabled".to_string()
        } else if !systemd_dir_present {
            "skipped (no /run/systemd/system)".to_string()
        } else if let Some(v) = systemd_ver {
            if v >= MIN_SYSTEMD_LOG_FILTER_VERSION {
                format!("enabled (systemd {v})")
            } else {
                format!("skipped (systemd {v} < {MIN_SYSTEMD_LOG_FILTER_VERSION})")
            }
        } else {
            "enabled (systemd version unknown)".to_string()
        };
        println!("log_filters.systemd ({systemd_label}):");
        for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
            let target = systemd_logfilter_path(paths.systemd_runtime_dir, unit);
            let expected = (cfg.log_filters.systemd && systemd_supported).then_some(template);
            println!(
                "  {unit}: {} ({})",
                target.display(),
                describe_file_state(&target, expected, false)
            );
        }

        // syslog-ng drop filter
        let syslog_target = syslog_ng_filter_path(paths.syslog_ng_conf_d);
        let syslog_expected = (cfg.log_filters.syslog_ng && path_is_dir(paths.syslog_ng_conf_d))
            .then(render_syslog_ng_filter_conf);
        let syslog_label = if !cfg.log_filters.syslog_ng {
            "disabled"
        } else if !path_is_dir(paths.syslog_ng_conf_d) {
            "skipped (no conf.d)"
        } else {
            "enabled"
        };
        println!(
            "log_filters.syslog_ng ({syslog_label}): {} ({}), active: {}",
            syslog_target.display(),
            describe_file_state(&syslog_target, syslog_expected, false),
            if controls.syslog_ng.is_running() {
                "yes"
            } else {
                "no"
            }
        );
    });
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::config::parse_config_str;

    struct FakeNginx {
        running: bool,
        version: Result<(u32, u32, u32), String>,
        test_ok: bool,
        reload_ok: bool,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeNginx {
        fn healthy(running: bool) -> Self {
            Self {
                running,
                version: Ok((1, 30, 7)),
                test_ok: true,
                reload_ok: true,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl NginxControl for FakeNginx {
        fn is_running(&self) -> bool {
            self.running
        }

        fn version(&self) -> Result<(u32, u32, u32)> {
            self.calls.borrow_mut().push("version");
            match &self.version {
                Ok(v) => Ok(*v),
                Err(msg) => bail!("{msg}"),
            }
        }

        fn test_config(&self) -> Result<()> {
            self.calls.borrow_mut().push("test");
            if self.test_ok {
                Ok(())
            } else {
                bail!("simulated nginx -t failure")
            }
        }

        fn reload(&self) -> Result<()> {
            self.calls.borrow_mut().push("reload");
            if self.reload_ok {
                Ok(())
            } else {
                bail!("simulated nginx -s reload failure")
            }
        }
    }

    struct FakeSystemd {
        version: Result<u32, String>,
        reload_ok: bool,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeSystemd {
        fn healthy(version: u32) -> Self {
            Self {
                version: Ok(version),
                reload_ok: true,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl SystemdControl for FakeSystemd {
        fn version(&self) -> Result<u32> {
            self.calls.borrow_mut().push("version");
            match &self.version {
                Ok(v) => Ok(*v),
                Err(msg) => bail!("{msg}"),
            }
        }

        fn daemon_reload(&self) -> Result<()> {
            self.calls.borrow_mut().push("daemon-reload");
            if self.reload_ok {
                Ok(())
            } else {
                bail!("simulated systemctl daemon-reload failure")
            }
        }
    }

    struct FakeSyslogNg {
        running: bool,
        test_ok: bool,
        reload_ok: bool,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeSyslogNg {
        fn healthy(running: bool) -> Self {
            Self {
                running,
                test_ok: true,
                reload_ok: true,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl SyslogNgControl for FakeSyslogNg {
        fn is_running(&self) -> bool {
            self.running
        }

        fn test_config(&self) -> Result<()> {
            self.calls.borrow_mut().push("test");
            if self.test_ok {
                Ok(())
            } else {
                bail!("simulated syslog-ng --syntax-only failure")
            }
        }

        fn reload(&self) -> Result<()> {
            self.calls.borrow_mut().push("reload");
            if self.reload_ok {
                Ok(())
            } else {
                bail!("simulated syslog-ng reload failure")
            }
        }
    }

    struct TestEnv {
        _tmp: tempfile::TempDir,
        http_dir: PathBuf,
        overrides_dir: PathBuf,
        uidb_seed: PathBuf,
        uidb_mirror: PathBuf,
        systemd_dir: PathBuf,
        syslog_dir: PathBuf,
    }

    impl TestEnv {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let http_dir = tmp.path().join("unifi-core/config/http");
            let overrides_dir = tmp.path().join("unifi-core/config/overrides");
            let uidb_seed = tmp.path().join("unifi-core/uidb.json");
            let uidb_mirror = tmp.path().join("guard/uidb.json");
            let systemd_dir = tmp.path().join("run/systemd/system");
            let syslog_dir = tmp.path().join("etc/syslog-ng/conf.d");
            fs::create_dir_all(&http_dir).unwrap();
            fs::create_dir_all(&systemd_dir).unwrap();
            fs::create_dir_all(&syslog_dir).unwrap();
            Self {
                _tmp: tmp,
                http_dir,
                overrides_dir,
                uidb_seed,
                uidb_mirror,
                systemd_dir,
                syslog_dir,
            }
        }

        fn write_seed(&self, content: &str) {
            fs::write(&self.uidb_seed, content).unwrap();
        }

        fn paths(&self) -> ManagedFilePaths<'_> {
            ManagedFilePaths {
                csp: CspPaths {
                    http_config_dir: &self.http_dir,
                    vendor_http_dir: None,
                    network_images_dir: None,
                },
                unifi_core_overrides_dir: &self.overrides_dir,
                uidb_seed_path: &self.uidb_seed,
                systemd_runtime_dir: &self.systemd_dir,
                syslog_ng_conf_d: &self.syslog_dir,
            }
        }

        fn default_cfg(&self) -> GuardConfig {
            let json = format!(
                r#"{{"uidb_loopback":{{"source_path":"{}"}}}}"#,
                self.uidb_mirror.display()
            );
            parse_config_str(&json).unwrap()
        }
    }

    #[test]
    fn parses_systemd_versions() {
        assert_eq!(
            parse_systemd_version("systemd 257 (257.4-1~bpo12+1)\n+PAM +AUDIT\n"),
            Some(257)
        );
        assert_eq!(
            parse_systemd_version("systemd 255 (255.4-1ubuntu8.19)\n"),
            Some(255)
        );
        assert_eq!(
            parse_systemd_version("systemd 252 (252.31-1~deb12u1)\n"),
            Some(252)
        );
        assert_eq!(parse_systemd_version("systemd 256.7\n"), Some(256));
        assert_eq!(parse_systemd_version("not systemd"), None);
    }

    #[test]
    fn renders_uidb_nginx_and_override_yaml() {
        let cfg = UidbLoopbackConfig {
            enabled: true,
            listen_port: 11440,
            source_path: "/data/picket-unifi-guard/uidb.json".to_string(),
        };
        let nginx = render_uidb_nginx_conf(&cfg);
        assert!(nginx.starts_with(MANAGED_HEADER));
        assert!(nginx.contains("listen 127.0.0.1:11440;"));
        assert!(nginx.contains("access_log off;"));
        assert!(nginx.contains("default_type application/json;"));
        assert!(nginx.contains("etag on;"));
        assert!(nginx.contains("alias /data/picket-unifi-guard/uidb.json;"));
        assert!(!nginx.contains("{{"));

        let yaml = render_uidb_override_yaml(&cfg);
        assert_eq!(
            yaml,
            "# Managed by picket-unifi-guard; do not edit manually.\n\
             discovery:\n\
             \x20\x20uidbUrl: http://127.0.0.1:11440/public.json\n"
        );
    }

    #[test]
    fn full_apply_is_idempotent_verifies_and_removes_cleanly() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        // First apply writes all 6 managed files and reloads each daemon exactly once
        let summary = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(summary.uidb_seeded);
        assert!(summary.nginx_reloaded);
        assert!(summary.override_changed);
        assert!(summary.systemd_reloaded);
        assert!(summary.syslog_ng_reloaded);
        assert_eq!(summary.changed_paths.len(), 6);
        assert_eq!(*nginx.calls.borrow(), vec!["version", "test", "reload"]);
        assert_eq!(*systemd.calls.borrow(), vec!["version", "daemon-reload"]);
        assert_eq!(*syslog_ng.calls.borrow(), vec!["test", "reload"]);
        assert_eq!(fs::read_to_string(&env.uidb_mirror).unwrap(), r#"{"devices":[]}"#);
        assert!(verify_managed_files_with(&cfg, env.paths(), &controls).is_empty());

        // Second apply must be a complete no-op with zero reloads
        nginx.calls.borrow_mut().clear();
        systemd.calls.borrow_mut().clear();
        syslog_ng.calls.borrow_mut().clear();
        let second = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(second.changed_paths.is_empty());
        assert!(second.removed_paths.is_empty());
        assert!(!second.nginx_reloaded);
        assert!(!second.systemd_reloaded);
        assert!(!second.syslog_ng_reloaded);
        assert_eq!(*nginx.calls.borrow(), vec!["version"]);
        assert_eq!(*systemd.calls.borrow(), vec!["version"]);
        assert!(syslog_ng.calls.borrow().is_empty());

        // Remove cleans up all 6 foreign integration files and empty drop-in/overrides dirs,
        // while preserving the mirror file in the guard data directory.
        nginx.calls.borrow_mut().clear();
        systemd.calls.borrow_mut().clear();
        syslog_ng.calls.borrow_mut().clear();
        let removed = remove_managed_files_with(env.paths(), &controls).unwrap();
        assert_eq!(removed.removed_paths.len(), 6);
        assert!(removed.nginx_reloaded);
        assert!(removed.systemd_reloaded);
        assert!(removed.syslog_ng_reloaded);
        assert_eq!(*nginx.calls.borrow(), vec!["test", "reload"]);
        assert_eq!(*systemd.calls.borrow(), vec!["daemon-reload"]);
        assert_eq!(*syslog_ng.calls.borrow(), vec!["test", "reload"]);
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.overrides_dir.try_exists().unwrap());
        assert!(!env.systemd_dir.join("mcagent.service.d").try_exists().unwrap());
        assert!(!env.systemd_dir.join("linkcheck.service.d").try_exists().unwrap());
        assert!(!syslog_ng_filter_path(&env.syslog_dir).try_exists().unwrap());
        assert!(env.uidb_mirror.try_exists().unwrap());
    }

    #[test]
    fn boot_skips_nginx_when_stopped_while_applying_other_files_and_http_only_writes_without_reload() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(false);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(false);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        // Early boot: nginx and syslog-ng are stopped, so nginx files are deferred to unifi-core
        // ExecStartPre while production.yaml, systemd drop-ins, and syslog-ng filter are written.
        let boot = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(boot.nginx_skipped_not_running);
        assert!(!boot.nginx_reloaded);
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(uidb_override_path(&env.overrides_dir).try_exists().unwrap());
        assert!(
            systemd_logfilter_path(&env.systemd_dir, "mcagent.service")
                .try_exists()
                .unwrap()
        );
        assert!(syslog_ng_filter_path(&env.syslog_dir).try_exists().unwrap());
        assert_eq!(*syslog_ng.calls.borrow(), vec!["test"]);
        assert!(!boot.syslog_ng_reloaded);

        // unifi-core ExecStartPre: `apply-files --http-only --no-reload` writes both nginx files
        // without touching systemd/syslog-ng or reloading nginx.
        systemd.calls.borrow_mut().clear();
        syslog_ng.calls.borrow_mut().clear();
        let pre_start = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: false,
                http_only: true,
            },
        )
        .unwrap();
        assert_eq!(pre_start.changed_paths.len(), 2);
        assert!(!pre_start.nginx_reloaded);
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert_eq!(*nginx.calls.borrow(), vec!["version"]);
        assert!(systemd.calls.borrow().is_empty());
        assert!(syslog_ng.calls.borrow().is_empty());
    }

    #[test]
    fn skips_uidb_gracefully_when_no_source_or_seed_exists() {
        let env = TestEnv::new();
        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        let summary = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(summary.uidb_skipped_no_source);
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_override_path(&env.overrides_dir).try_exists().unwrap());
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(verify_managed_files_with(&cfg, env.paths(), &controls).is_empty());
    }

    #[test]
    fn refuses_to_overwrite_or_delete_unmanaged_production_yaml() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        fs::create_dir_all(&env.overrides_dir).unwrap();
        let yaml_path = uidb_override_path(&env.overrides_dir);
        let custom = "custom:\n  key: value\n";
        fs::write(&yaml_path, custom).unwrap();

        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        // Apply must fail before writing site-picket-uidb.conf and leave production.yaml intact
        let err = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("unmanaged"));
        assert_eq!(fs::read_to_string(&yaml_path).unwrap(), custom);
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());

        // Verify reports conflict while uidb_loopback.enabled=true
        let fails = verify_managed_files_with(&cfg, env.paths(), &controls);
        assert!(fails.iter().any(|f| f.contains("unmanaged")));

        // Removing managed files must leave unmanaged production.yaml untouched
        remove_managed_files_with(env.paths(), &controls).unwrap();
        assert_eq!(fs::read_to_string(&yaml_path).unwrap(), custom);

        // When disabled, verify must not complain about unmanaged production.yaml
        let mut disabled = cfg;
        disabled.uidb_loopback.enabled = false;
        disabled.console_csp.enabled = false;
        disabled.log_filters.systemd = false;
        disabled.log_filters.syslog_ng = false;
        assert!(verify_managed_files_with(&disabled, env.paths(), &controls).is_empty());
    }

    #[test]
    fn skips_systemd_log_filters_below_253_and_rolls_back_on_daemon_reload_failure() {
        let env = TestEnv::new();
        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(true);
        let old_systemd = FakeSystemd::healthy(252);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let old_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &old_systemd,
            syslog_ng: &syslog_ng,
        };

        let summary = apply_managed_files_with(
            &cfg,
            env.paths(),
            &old_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(summary.systemd_skipped_unsupported);
        assert!(
            !systemd_logfilter_path(&env.systemd_dir, "mcagent.service")
                .try_exists()
                .unwrap()
        );
        assert!(verify_managed_files_with(&cfg, env.paths(), &old_controls).is_empty());

        // On systemd >= 253, failing daemon-reload rolls back newly written drop-ins and dirs
        let mut bad_systemd = FakeSystemd::healthy(257);
        bad_systemd.reload_ok = false;
        let bad_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &bad_systemd,
            syslog_ng: &syslog_ng,
        };
        assert!(
            apply_managed_files_with(
                &cfg,
                env.paths(),
                &bad_controls,
                ApplyFilesOptions {
                    dry_run: false,
                    reload: true,
                    http_only: false,
                },
            )
            .is_err()
        );
        assert!(!env.systemd_dir.join("mcagent.service.d").try_exists().unwrap());
        assert!(!env.systemd_dir.join("linkcheck.service.d").try_exists().unwrap());
    }

    #[test]
    fn rolls_back_both_nginx_files_on_test_or_reload_failure_and_rejects_old_nginx() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let cfg_v1 = env.default_cfg();
        let mut cfg_v2 = env.default_cfg();
        cfg_v2.console_csp.report_only = true;
        cfg_v2.uidb_loopback.listen_port = 11441;

        let ok_nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let ok_controls = ManagedFileControls {
            nginx: &ok_nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        // Fresh install failing nginx -t rolls back BOTH nginx files and skips production.yaml
        let mut bad_test = FakeNginx::healthy(true);
        bad_test.test_ok = false;
        let bad_test_controls = ManagedFileControls {
            nginx: &bad_test,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };
        assert!(
            apply_managed_files_with(
                &cfg_v1,
                env.paths(),
                &bad_test_controls,
                ApplyFilesOptions {
                    dry_run: false,
                    reload: true,
                    http_only: false,
                },
            )
            .is_err()
        );
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_override_path(&env.overrides_dir).try_exists().unwrap());

        // Install v1 cleanly
        apply_managed_files_with(
            &cfg_v1,
            env.paths(),
            &ok_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        let v1_csp = fs::read_to_string(csp_config_path(&env.http_dir)).unwrap();
        let v1_uidb = fs::read_to_string(uidb_nginx_config_path(&env.http_dir)).unwrap();

        // Update v1 -> v2 failing nginx -s reload restores BOTH v1 files verbatim
        let mut bad_reload = FakeNginx::healthy(true);
        bad_reload.reload_ok = false;
        let bad_reload_controls = ManagedFileControls {
            nginx: &bad_reload,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };
        assert!(
            apply_managed_files_with(
                &cfg_v2,
                env.paths(),
                &bad_reload_controls,
                ApplyFilesOptions {
                    dry_run: false,
                    reload: true,
                    http_only: false,
                },
            )
            .is_err()
        );
        assert_eq!(
            fs::read_to_string(csp_config_path(&env.http_dir)).unwrap(),
            v1_csp
        );
        assert_eq!(
            fs::read_to_string(uidb_nginx_config_path(&env.http_dir)).unwrap(),
            v1_uidb
        );

        // Removal failing nginx -s reload restores both files
        assert!(remove_managed_files_with(env.paths(), &bad_reload_controls).is_err());
        assert_eq!(
            fs::read_to_string(csp_config_path(&env.http_dir)).unwrap(),
            v1_csp
        );
        assert_eq!(
            fs::read_to_string(uidb_nginx_config_path(&env.http_dir)).unwrap(),
            v1_uidb
        );

        // Old nginx (< 1.29.3) must be rejected and stale CSP file removed
        let mut old_nginx = FakeNginx::healthy(true);
        old_nginx.version = Ok((1, 24, 0));
        let old_controls = ManagedFileControls {
            nginx: &old_nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };
        let err = apply_managed_files_with(
            &cfg_v1,
            env.paths(),
            &old_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("1.29.3"));
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
    }

    #[test]
    fn rolls_back_syslog_ng_filter_on_syntax_or_reload_failure() {
        let env = TestEnv::new();
        let mut cfg = env.default_cfg();
        cfg.console_csp.enabled = false;
        cfg.uidb_loopback.enabled = false;
        cfg.log_filters.systemd = false;

        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);

        // Failing --syntax-only rolls back newly written filter
        let mut bad_syntax = FakeSyslogNg::healthy(true);
        bad_syntax.test_ok = false;
        let bad_syntax_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &bad_syntax,
        };
        assert!(
            apply_managed_files_with(
                &cfg,
                env.paths(),
                &bad_syntax_controls,
                ApplyFilesOptions {
                    dry_run: false,
                    reload: true,
                    http_only: false,
                },
            )
            .is_err()
        );
        assert!(!syslog_ng_filter_path(&env.syslog_dir).try_exists().unwrap());

        // Install cleanly, then verify reload failure on removal restores it
        let ok_syslog = FakeSyslogNg::healthy(true);
        let ok_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &ok_syslog,
        };
        apply_managed_files_with(
            &cfg,
            env.paths(),
            &ok_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        let saved = fs::read_to_string(syslog_ng_filter_path(&env.syslog_dir)).unwrap();

        let mut bad_reload = FakeSyslogNg::healthy(true);
        bad_reload.reload_ok = false;
        let bad_reload_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &bad_reload,
        };
        assert!(remove_managed_files_with(env.paths(), &bad_reload_controls).is_err());
        assert_eq!(
            fs::read_to_string(syslog_ng_filter_path(&env.syslog_dir)).unwrap(),
            saved
        );
    }

    #[test]
    fn dry_run_leaves_filesystem_and_daemons_untouched() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        let summary = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: true,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(summary.dry_run);
        assert!(!env.uidb_mirror.try_exists().unwrap());
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_override_path(&env.overrides_dir).try_exists().unwrap());
        assert!(!syslog_ng_filter_path(&env.syslog_dir).try_exists().unwrap());
        assert!(nginx.calls.borrow().is_empty());
        assert!(systemd.calls.borrow().is_empty());
        assert!(syslog_ng.calls.borrow().is_empty());
    }

    #[test]
    fn verify_detects_missing_drifted_stale_and_stopped_nginx() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let cfg = env.default_cfg();
        let running = FakeNginx::healthy(true);
        let stopped = FakeNginx::healthy(false);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);

        let running_controls = ManagedFileControls {
            nginx: &running,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };
        let stopped_controls = ManagedFileControls {
            nginx: &stopped,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        // Before apply: reports every missing managed file + missing mirror
        let missing = verify_managed_files_with(&cfg, env.paths(), &running_controls);
        assert!(missing.iter().any(|f| f.contains("console CSP config missing")));
        assert!(missing.iter().any(|f| f.contains("uidb loopback mirror missing")));
        assert!(
            missing
                .iter()
                .any(|f| f.contains("uidb loopback nginx config missing"))
        );
        assert!(missing.iter().any(|f| f.contains("UniFi Core override missing")));
        assert!(missing.iter().any(|f| f.contains("systemd log filter missing")));
        assert!(missing.iter().any(|f| f.contains("syslog-ng log filter missing")));

        // Apply cleanly
        apply_managed_files_with(
            &cfg,
            env.paths(),
            &running_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(verify_managed_files_with(&cfg, env.paths(), &running_controls).is_empty());

        // Stopped nginx triggers a single failure
        let stopped_fails = verify_managed_files_with(&cfg, env.paths(), &stopped_controls);
        assert_eq!(stopped_fails.len(), 1);
        assert!(stopped_fails[0].contains("nginx is not running"));

        // Drift in syslog-ng and mcagent drop-in is caught
        fs::write(syslog_ng_filter_path(&env.syslog_dir), "# edited\n").unwrap();
        fs::write(
            systemd_logfilter_path(&env.systemd_dir, "mcagent.service"),
            "# edited\n",
        )
        .unwrap();
        let drifted = verify_managed_files_with(&cfg, env.paths(), &running_controls);
        assert_eq!(drifted.len(), 2);
        assert!(drifted.iter().any(|f| f.contains("syslog-ng log filter drifted")));
        assert!(drifted.iter().any(|f| f.contains("systemd log filter drifted")));

        // Disabling everything reports stale files
        let mut disabled = cfg;
        disabled.console_csp.enabled = false;
        disabled.uidb_loopback.enabled = false;
        disabled.log_filters.systemd = false;
        disabled.log_filters.syslog_ng = false;
        let stale = verify_managed_files_with(&disabled, env.paths(), &running_controls);
        assert_eq!(stale.len(), 6);
        assert!(stale.iter().all(|f| f.contains("stale")));
    }

    #[test]
    fn isolates_partial_failures_rejects_corrupt_uidb_seed_and_guards_http_only() {
        let env = TestEnv::new();
        // Truncated/invalid JSON seed must be rejected without writing a corrupt mirror,
        // while independent subsystems (CSP, systemd, syslog-ng) still succeed.
        env.write_seed("{truncated");
        let cfg = env.default_cfg();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };

        let err = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("not valid JSON"));
        assert!(!env.uidb_mirror.try_exists().unwrap());
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(
            systemd_logfilter_path(&env.systemd_dir, "mcagent.service")
                .try_exists()
                .unwrap()
        );
        assert!(syslog_ng_filter_path(&env.syslog_dir).try_exists().unwrap());

        // With valid seed and unmanaged production.yaml, `--http-only` must skip site-picket-uidb.conf
        // while still recreating shared-runnable-picket-csp.conf cleanly.
        env.write_seed(r#"{"devices":[]}"#);
        fs::create_dir_all(&env.overrides_dir).unwrap();
        fs::write(uidb_override_path(&env.overrides_dir), "custom: true\n").unwrap();
        fs::remove_file(csp_config_path(&env.http_dir)).unwrap();
        apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: false,
                http_only: true,
            },
        )
        .unwrap();
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());

        // On remove, a failing nginx reload must not block removing systemd and syslog-ng files.
        let mut bad_nginx = FakeNginx::healthy(true);
        bad_nginx.reload_ok = false;
        let bad_controls = ManagedFileControls {
            nginx: &bad_nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
        };
        assert!(remove_managed_files_with(env.paths(), &bad_controls).is_err());
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(
            !systemd_logfilter_path(&env.systemd_dir, "mcagent.service")
                .try_exists()
                .unwrap()
        );
        assert!(!syslog_ng_filter_path(&env.syslog_dir).try_exists().unwrap());
    }
}
