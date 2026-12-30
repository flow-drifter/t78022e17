use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::{
    FileLifecycle, ManagedOwner, StateLedger, TrackedFileStatus, TrackedHostFile, UntrackedHostFile,
    WatchedDir, check_tracked_host_file, find_untracked_host_files, sha256_hex,
};

use crate::bluetooth::{
    BLUETOOTH_SYSTEMD_UNITS, BluetoothControl, BluetoothEnforceSummary, BluetoothPaths,
    KEY_BLUETOOTH_MODPROBE, KEY_BLUETOOTH_UDEV, SystemBluetooth, bluetooth_systemd_dropin_path,
    bluetooth_systemd_key, enforce_bluetooth_runtime, inspect_bluetooth_runtime, modprobe_bluetooth_path,
    render_bluetooth_systemd_dropin, render_modprobe_bluetooth_conf, render_udev_bluetooth_rules,
    udev_bluetooth_path, verify_bluetooth_runtime,
};
use crate::command::system_command;
use crate::config::{
    ConsoleBadgeConfig, ConsoleCspConfig, DEFAULT_CONSOLE_BADGE_JS_PATH, DEFAULT_PUBLIC_STATUS_FILE,
    DEFAULT_SYSTEMD_DIR, DEFAULT_UNIFI_UIDB_SEED_PATH, GuardConfig, Role, UidbLoopbackConfig,
    ensure_config_unchanged,
};
use crate::csp::{
    CspPaths, MANAGED_HEADER, MIN_NGINX_VERSION, NginxControl, SystemNginx, atomic_write_0644,
    atomic_write_bytes_0644, csp_config_path, loopback_port_in_use, read_existing_file,
    render_csp_nginx_conf, rollback_file, supports_add_header_inherit,
};
use crate::install::{ApConversion, enabled_guard_systemd_files, unfinished_ap_conversion};
use crate::iptables::{GuardChainScan, scan_guard_chains};
use crate::state::{
    StateFileLock, acquire_state_file_lock, load_ledger, load_ledger_unlocked, save_ledger_unlocked,
    state_path_for,
};

pub const UI_NGINX_FILENAME: &str = "shared-runnable-picket-ui.conf";
const CONSOLE_UI_NGINX_TEMPLATE: &str = include_str!("../nginx/console-ui.conf");
const CONSOLE_UI_AUTH_TEMPLATE: &str = include_str!("../nginx/console-ui-auth-status.conf");
const CONSOLE_BADGE_JS_TEMPLATE: &str = include_str!("../nginx/console-badge.js");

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

const KEY_NGINX_CSP: &str = "nginx:csp";
const KEY_NGINX_CONSOLE_UI: &str = "nginx:console_ui";
const KEY_SCRIPT_CONSOLE_BADGE: &str = "script:console_badge";
const KEY_NGINX_UIDB: &str = "nginx:uidb_loopback";
const KEY_UNIFI_CORE_OVERRIDE: &str = "unifi_core:override";
const KEY_SYSLOG_NG_FILTER: &str = "syslog_ng:filter";

fn systemd_logfilter_key(unit: &str) -> String {
    format!("systemd_logfilter:{unit}")
}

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
    pub badge_skipped_unsupported: bool,
    pub uidb_seeded: bool,
    pub uidb_skipped_no_source: bool,
    pub override_changed: bool,
    pub systemd_reloaded: bool,
    pub systemd_logfilters_changed: bool,
    pub systemd_skipped_unsupported: bool,
    pub syslog_ng_reloaded: bool,
    pub udev_reloaded: bool,
    pub bluetooth_enforced: BluetoothEnforceSummary,
    pub refused_removals: Vec<String>,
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
        let out = system_command("systemctl")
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
        let out = system_command("systemctl")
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
        system_command("systemctl")
            .args(["is-active", "--quiet", "syslog-ng.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn test_config(&self) -> Result<()> {
        let out = system_command("syslog-ng")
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
        // Reload directly via syslog-ng-ctl rather than `systemctl reload syslog-ng.service`:
        // `picket-unifi-guard-files.service` declares `Before=syslog-ng.service`, so queueing a
        // synchronous systemd reload job from inside `apply-files` deadlocks the systemd job queue.
        let out = system_command("syslog-ng-ctl")
            .arg("reload")
            .stdin(Stdio::null())
            .output()
            .context("failed executing `syslog-ng-ctl reload`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            bail!("`syslog-ng-ctl reload` failed ({}): {detail}", out.status);
        }
        Ok(())
    }
}

pub struct ManagedFileControls<'a> {
    pub nginx: &'a dyn NginxControl,
    pub systemd: &'a dyn SystemdControl,
    pub syslog_ng: &'a dyn SyslogNgControl,
    pub bluetooth: &'a dyn BluetoothControl,
    /// Looks for gateway firewall chains; only called on role=ap.
    pub guard_chains: &'a dyn Fn() -> GuardChainScan,
}

#[derive(Clone, Copy, Debug)]
pub struct ManagedFilePaths<'a> {
    pub csp: CspPaths<'a>,
    pub badge_js_path: &'a Path,
    pub public_status_path: &'a Path,
    pub unifi_core_overrides_dir: &'a Path,
    pub uidb_seed_path: &'a Path,
    pub systemd_runtime_dir: &'a Path,
    pub syslog_ng_conf_d: &'a Path,
    pub bluetooth: BluetoothPaths<'a>,
    pub systemd_dir: Option<&'a Path>,
    pub state_path: &'a Path,
    /// The configuration being applied and where it was read, to stop if it changed since.
    pub config: Option<(&'a Path, &'a GuardConfig)>,
}

impl<'a> ManagedFilePaths<'a> {
    pub fn for_state(state_path: &'a Path) -> Self {
        Self {
            csp: CspPaths::default(),
            badge_js_path: Path::new(DEFAULT_CONSOLE_BADGE_JS_PATH),
            public_status_path: Path::new(DEFAULT_PUBLIC_STATUS_FILE),
            unifi_core_overrides_dir: Path::new(DEFAULT_UNIFI_CORE_OVERRIDES_DIR),
            uidb_seed_path: Path::new(DEFAULT_UNIFI_UIDB_SEED_PATH),
            systemd_runtime_dir: Path::new(DEFAULT_SYSTEMD_RUNTIME_DIR),
            syslog_ng_conf_d: Path::new(DEFAULT_SYSLOG_NG_CONF_D),
            bluetooth: BluetoothPaths::default(),
            systemd_dir: Some(Path::new(DEFAULT_SYSTEMD_DIR)),
            state_path,
            config: None,
        }
    }

    fn ensure_config_unchanged(&self) -> Result<()> {
        self.config
            .map_or(Ok(()), |(path, cfg)| ensure_config_unchanged(path, cfg))
    }
}

pub fn ui_nginx_config_path(http_config_dir: &Path) -> PathBuf {
    http_config_dir.join(UI_NGINX_FILENAME)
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

pub fn render_console_badge_js(cfg: &ConsoleBadgeConfig) -> String {
    CONSOLE_BADGE_JS_TEMPLATE.replace(
        "{{HIDE_REMOTE_ACCESS_NOTICE}}",
        if cfg.hide_remote_access_notice {
            "true"
        } else {
            "false"
        },
    )
}

fn vendor_auth_include_dir(vendor_http_dir: Option<&Path>) -> Option<&Path> {
    let dir = vendor_http_dir?;
    path_is_file(&dir.join("auth.conf")).then_some(dir)
}

pub fn render_console_ui_nginx_conf(cfg: &GuardConfig, paths: ManagedFilePaths<'_>) -> String {
    let mut rendered = CONSOLE_UI_NGINX_TEMPLATE
        .replace("{{BADGE_JS_PATH}}", &paths.badge_js_path.display().to_string())
        .replace(
            "{{PUBLIC_STATUS_PATH}}",
            &paths.public_status_path.display().to_string(),
        );
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    if let (Some(auth_status_path), Some(vendor_dir)) = (
        cfg.check.status_file.as_deref(),
        vendor_auth_include_dir(paths.csp.vendor_http_dir),
    ) {
        rendered.push('\n');
        rendered.push_str(
            &CONSOLE_UI_AUTH_TEMPLATE
                .replace("{{VENDOR_HTTP_DIR}}", &vendor_dir.display().to_string())
                .replace("{{AUTH_STATUS_PATH}}", auth_status_path),
        );
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
    }
    rendered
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

const JS_MANAGED_HEADER: &str = "// Managed by picket-unifi-guard; do not edit manually.";

fn is_managed_content(text: &str) -> bool {
    text.lines().next() == Some(MANAGED_HEADER)
}

fn is_managed_host_content(text: &str) -> bool {
    matches!(text.lines().next(), Some(MANAGED_HEADER | JS_MANAGED_HEADER))
}

/// Refuses to overwrite an existing untracked file on disk that lacks our managed header,
/// preventing automatic reconcile/repair from adopting and later deleting an admin's custom file.
fn ensure_safe_to_overwrite(
    target: &Path,
    prev: Option<&str>,
    label: &str,
    ledger: Option<&StateLedger>,
) -> Result<()> {
    let Some(existing) = prev else {
        return Ok(());
    };
    let path_str = target.to_string_lossy();
    let is_tracked = ledger.is_some_and(|l| l.host_files.iter().any(|f| f.path == path_str));
    if is_tracked || is_managed_host_content(existing) {
        return Ok(());
    }
    bail!(
        "refusing to overwrite unmanaged {label} {} (not tracked in unifi-state.json and missing managed header)",
        target.display()
    );
}

fn path_is_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn path_is_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

pub(crate) fn remove_empty_dir_best_effort(dir: &Path) -> Result<()> {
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

pub(crate) enum TrackedRemoveAction {
    Delete,
    DropMissing,
    RefuseModified,
    Untracked,
}

/// Whether `path` may be deleted. `ledger` is `None` when it can't be read (corrupt, or a newer
/// format): nothing proves ownership then, so nothing may be deleted.
pub(crate) fn check_remove_tracked_file(
    path: &Path,
    ledger: Option<&StateLedger>,
) -> Result<TrackedRemoveAction> {
    let Some(ledger) = ledger else {
        return Ok(TrackedRemoveAction::Untracked);
    };
    let path_str = path.to_string_lossy();
    let Some(entry) = ledger.host_files.iter().find(|f| f.path == path_str) else {
        return Ok(TrackedRemoveAction::Untracked);
    };
    match check_tracked_host_file(entry)
        .with_context(|| format!("cannot verify tracked host file {}", path.display()))?
    {
        TrackedFileStatus::Matches => Ok(TrackedRemoveAction::Delete),
        TrackedFileStatus::Missing => Ok(TrackedRemoveAction::DropMissing),
        TrackedFileStatus::ModifiedExternally { .. } => Ok(TrackedRemoveAction::RefuseModified),
    }
}

struct LockedLedger {
    _lock: StateFileLock,
    /// `None` when the ledger can't be read: files may still be written under the overwrite
    /// guards, but none are deleted and the ledger is not saved.
    ledger: Option<StateLedger>,
}

/// Acquires [`StateFileLock`] and loads the state ledger best-effort.
///
/// If the ledger is corrupt, unreadable, or a newer unsupported format, logs a warning and
/// returns no ledger, so desired host files (such as Console CSP after a `unifi-core`
/// pre-start wipe) are still written while removals never delete files and the unreadable ledger
/// file is never clobbered.
fn lock_and_load_ledger_best_effort(state_path: &Path) -> Result<LockedLedger> {
    let lock = acquire_state_file_lock(state_path)?;
    let ledger = load_ledger_unlocked(state_path)
        .inspect_err(|err| {
            eprintln!(
                "WARNING: {err:#}; continuing to apply desired host files without deleting untracked files or overwriting state ledger"
            );
        })
        .ok();
    Ok(LockedLedger { _lock: lock, ledger })
}

/// Like [`lock_and_load_ledger_best_effort`], for files that restrict something: the wait for the
/// lock may be long, and an older configuration must not remove those of a newer one.
fn lock_and_load_ledger_for_config(paths: ManagedFilePaths<'_>) -> Result<LockedLedger> {
    let locked = lock_and_load_ledger_best_effort(paths.state_path)?;
    paths.ensure_config_unchanged()?;
    Ok(locked)
}

fn commit_host_file_updates_locked(
    state_path: &Path,
    locked: &mut LockedLedger,
    upserts: &[TrackedHostFile],
    removals: &[String],
) -> Result<()> {
    if upserts.is_empty() && removals.is_empty() {
        return Ok(());
    }
    let Some(ledger) = locked.ledger.as_mut() else {
        return Ok(());
    };
    for entry in upserts {
        ledger.record_host_file(entry.clone());
    }
    for path in removals {
        let _ = ledger.remove_host_file(path);
    }
    save_ledger_unlocked(state_path, ledger)
}

fn make_tracked_host_file(
    logical_key: impl Into<String>,
    path: &Path,
    content: &str,
    lifecycle: FileLifecycle,
) -> TrackedHostFile {
    TrackedHostFile {
        logical_key: logical_key.into(),
        path: path.to_string_lossy().into_owned(),
        sha256: sha256_hex(content.as_bytes()),
        lifecycle,
        extra: BTreeMap::new(),
    }
}

fn ensure_nginx_csp_version(
    nginx: &dyn NginxControl,
    csp_path: &Path,
    locked: &mut LockedLedger,
    state_path: &Path,
) -> Result<()> {
    let version = nginx.version()?;
    if supports_add_header_inherit(version) {
        return Ok(());
    }
    match check_remove_tracked_file(csp_path, locked.ledger.as_ref()) {
        Ok(TrackedRemoveAction::Delete) => {
            if let Err(err) = fs::remove_file(csp_path)
                && err.kind() != ErrorKind::NotFound
            {
                eprintln!(
                    "WARNING: failed removing stale CSP config {}: {err}",
                    csp_path.display()
                );
            } else if let Err(err) = commit_host_file_updates_locked(
                state_path,
                locked,
                &[],
                &[csp_path.to_string_lossy().into_owned()],
            ) {
                eprintln!("WARNING: failed updating state ledger after removing stale CSP config: {err:#}");
            }
        }
        Ok(TrackedRemoveAction::DropMissing) => {
            if let Err(err) = commit_host_file_updates_locked(
                state_path,
                locked,
                &[],
                &[csp_path.to_string_lossy().into_owned()],
            ) {
                eprintln!("WARNING: failed updating state ledger after dropping missing CSP config: {err:#}");
            }
        }
        Ok(TrackedRemoveAction::RefuseModified) => {
            eprintln!(
                "WARNING: refusing to remove externally modified stale CSP config {}",
                csp_path.display()
            );
        }
        Ok(TrackedRemoveAction::Untracked) => {}
        Err(err) => {
            eprintln!(
                "WARNING: cannot verify stale CSP config {}: {err:#}",
                csp_path.display()
            );
        }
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

struct ReconcileBatch {
    backups: Vec<FileBackup>,
    written: Vec<PathBuf>,
    removed: Vec<PathBuf>,
    upserts: Vec<TrackedHostFile>,
    removed_ledger_paths: Vec<String>,
    refused_errors: Vec<String>,
    nginx_config_changed: bool,
    /// Drop-in directories to remove again on rollback.
    created_dirs: Vec<PathBuf>,
}

impl ReconcileBatch {
    fn new() -> Self {
        Self {
            backups: Vec::new(),
            written: Vec::new(),
            removed: Vec::new(),
            upserts: Vec::new(),
            removed_ledger_paths: Vec::new(),
            refused_errors: Vec::new(),
            nginx_config_changed: false,
            created_dirs: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum HostFileKind<'a> {
    /// A file in a directory that the caller created or that UniFi OS provides.
    Plain,
    /// An nginx config, or (`is_config: false`) the badge script that one serves.
    Nginx {
        http_config_dir: &'a Path,
        skip_writes_not_running: bool,
        is_config: bool,
    },
    /// A drop-in in a unit's own `<unit>.d` directory, which comes and goes with it.
    SystemdDropin,
}

struct HostFileSpec<'a> {
    logical_key: &'a str,
    target: &'a Path,
    desired: Option<&'a str>,
    label: &'static str,
    lifecycle: FileLifecycle,
    kind: HostFileKind<'a>,
}

fn prepare_parent_dir(target: &Path, kind: HostFileKind<'_>, created_dirs: &mut Vec<PathBuf>) -> Result<()> {
    match kind {
        HostFileKind::Plain => {}
        HostFileKind::Nginx {
            http_config_dir,
            is_config,
            ..
        } => {
            if !path_is_dir(http_config_dir) {
                bail!(
                    "UniFi nginx HTTP config directory does not exist: {} \
                     (disable console_csp, console_badge, and uidb_loopback on non-UniFi hosts)",
                    http_config_dir.display()
                );
            }
            if !is_config
                && let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_dir_0755(parent)?;
            }
        }
        HostFileKind::SystemdDropin => {
            let dropin_dir = target
                .parent()
                .with_context(|| format!("path has no parent directory: {}", target.display()))?;
            let dir_existed = dropin_dir
                .try_exists()
                .with_context(|| format!("cannot stat {}", dropin_dir.display()))?;
            ensure_dir_0755(dropin_dir)?;
            if !dir_existed {
                created_dirs.push(dropin_dir.to_path_buf());
            }
        }
    }
    Ok(())
}

/// Writes or removes one tracked file and records it in `batch`. On an error the caller rolls back
/// what `batch` already holds.
fn apply_host_file(
    spec: &HostFileSpec<'_>,
    ledger: Option<&StateLedger>,
    batch: &mut ReconcileBatch,
) -> Result<()> {
    let &HostFileSpec {
        target, label, kind, ..
    } = spec;
    let is_nginx_config = matches!(kind, HostFileKind::Nginx { is_config: true, .. });
    let prev = read_existing_file(target)?;

    if let Some(content) = spec.desired {
        if let HostFileKind::Nginx {
            skip_writes_not_running: true,
            ..
        } = kind
        {
            return Ok(());
        }
        if prev.as_deref() != Some(content) {
            ensure_safe_to_overwrite(target, prev.as_deref(), label, ledger)?;
            prepare_parent_dir(target, kind, &mut batch.created_dirs)?;
            atomic_write_0644(target, content)?;
            batch.backups.push(FileBackup {
                path: target.to_path_buf(),
                prev,
                label,
            });
            batch.written.push(target.to_path_buf());
            batch.nginx_config_changed |= is_nginx_config;
        }
        batch.upserts.push(make_tracked_host_file(
            spec.logical_key,
            target,
            content,
            spec.lifecycle,
        ));
        return Ok(());
    }

    match check_remove_tracked_file(target, ledger)? {
        TrackedRemoveAction::Delete => {
            if let Some(old) = prev {
                fs::remove_file(target)
                    .with_context(|| format!("failed removing {label} {}", target.display()))?;
                batch.backups.push(FileBackup {
                    path: target.to_path_buf(),
                    prev: Some(old),
                    label,
                });
                if matches!(kind, HostFileKind::SystemdDropin)
                    && let Some(dropin_dir) = target.parent()
                {
                    remove_empty_dir_best_effort(dropin_dir)?;
                }
                batch.removed.push(target.to_path_buf());
                batch.nginx_config_changed |= is_nginx_config;
            }
            batch
                .removed_ledger_paths
                .push(target.to_string_lossy().into_owned());
        }
        TrackedRemoveAction::DropMissing => {
            batch
                .removed_ledger_paths
                .push(target.to_string_lossy().into_owned());
        }
        TrackedRemoveAction::RefuseModified => {
            batch.refused_errors.push(format!(
                "refusing to delete externally modified tracked {label} {} \
                 (SHA-256 differs from state ledger)",
                target.display()
            ));
        }
        TrackedRemoveAction::Untracked => {}
    }
    Ok(())
}

fn retire_obsolete_nginx_files(
    http_config_dir: &Path,
    known_paths: &BTreeSet<String>,
    ledger: Option<&StateLedger>,
    batch: &mut ReconcileBatch,
) -> Result<()> {
    let Some(ledger) = ledger else {
        return Ok(());
    };
    for entry in ledger.obsolete_host_files(&["nginx:", "script:"], known_paths) {
        let target = Path::new(&entry.path);
        match check_tracked_host_file(&entry)
            .with_context(|| format!("cannot verify retired host file {}", target.display()))?
        {
            TrackedFileStatus::Matches => {
                let old = read_existing_file(target)?;
                fs::remove_file(target)
                    .with_context(|| format!("failed removing retired host file {}", target.display()))?;
                if let Some(old_content) = old {
                    batch.backups.push(FileBackup {
                        path: target.to_path_buf(),
                        prev: Some(old_content),
                        label: "retired managed file",
                    });
                }
                batch.removed.push(target.to_path_buf());
                batch.removed_ledger_paths.push(entry.path.clone());
                if target.starts_with(http_config_dir) {
                    batch.nginx_config_changed = true;
                }
            }
            TrackedFileStatus::Missing => {
                batch.removed_ledger_paths.push(entry.path.clone());
            }
            TrackedFileStatus::ModifiedExternally { .. } => {
                batch.refused_errors.push(format!(
                    "refusing to delete externally modified retired file {} (SHA-256 differs from state ledger)",
                    target.display()
                ));
            }
        }
    }
    Ok(())
}

fn resolve_badge_active<'a>(
    badge_cfg: Option<&'a GuardConfig>,
    nginx: &dyn NginxControl,
    skip_writes_not_running: bool,
    summary: &mut ApplyFilesSummary,
) -> Option<&'a GuardConfig> {
    let cfg = badge_cfg?;
    if skip_writes_not_running {
        return Some(cfg);
    }
    match nginx.supports_sub_filter() {
        Ok(true) => Some(cfg),
        Ok(false) => {
            summary.badge_skipped_unsupported = true;
            None
        }
        Err(err) => {
            eprintln!("WARNING: cannot check nginx http_sub_module support: {err:#}; skipping console badge");
            summary.badge_skipped_unsupported = true;
            None
        }
    }
}

fn reconcile_badge_script(
    paths: ManagedFilePaths<'_>,
    desired_badge_js: Option<&str>,
    skip_writes_not_running: bool,
    ledger: Option<&StateLedger>,
    batch: &mut ReconcileBatch,
) -> Result<bool> {
    let badge_js_spec = HostFileSpec {
        logical_key: KEY_SCRIPT_CONSOLE_BADGE,
        target: paths.badge_js_path,
        desired: desired_badge_js,
        label: "console badge script",
        lifecycle: FileLifecycle::Persistent,
        kind: HostFileKind::Nginx {
            http_config_dir: paths.csp.http_config_dir,
            skip_writes_not_running,
            is_config: false,
        },
    };
    match apply_host_file(&badge_js_spec, ledger, batch) {
        Ok(()) => Ok(true),
        Err(err) if desired_badge_js.is_some() && !path_is_dir(paths.csp.http_config_dir) => Err(err),
        Err(err) => {
            eprintln!(
                "WARNING: failed reconciling console badge script {}: {err:#}; skipping console badge",
                paths.badge_js_path.display()
            );
            Ok(false)
        }
    }
}

/// Whether nginx opens `port` after a reload, which only sends it a signal. An nginx that can't open a
/// port gives up after about 2.5 seconds and keeps its old configuration.
fn nginx_opens_port(nginx: &dyn NginxControl, port: u16) -> Result<bool> {
    for _ in 0..50 {
        if nginx.listens_on(port)? {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(false)
}

fn reconcile_nginx_files(
    csp_cfg: Option<&ConsoleCspConfig>,
    badge_cfg: Option<&GuardConfig>,
    uidb_cfg: Option<&UidbLoopbackConfig>,
    paths: ManagedFilePaths<'_>,
    nginx: &dyn NginxControl,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let mut locked = lock_and_load_ledger_for_config(paths)?;
    let csp_path = csp_config_path(paths.csp.http_config_dir);
    let ui_nginx_path = ui_nginx_config_path(paths.csp.http_config_dir);
    let uidb_path = uidb_nginx_config_path(paths.csp.http_config_dir);

    let nginx_running = nginx.is_running();
    let skip_writes_not_running = reload && !nginx_running;

    if csp_cfg.is_some() && !skip_writes_not_running {
        ensure_nginx_csp_version(nginx, &csp_path, &mut locked, paths.state_path)?;
    }
    let ledger = locked.ledger.as_ref();

    let badge_active = resolve_badge_active(badge_cfg, nginx, skip_writes_not_running, summary);

    let desired_csp = csp_cfg.map(|c| render_csp_nginx_conf(c, paths.csp));
    let mut desired_ui_nginx = badge_active.map(|c| render_console_ui_nginx_conf(c, paths));
    let desired_badge_js = badge_active.map(|c| render_console_badge_js(&c.console_badge));
    let desired_uidb = uidb_cfg.map(render_uidb_nginx_conf);

    let mut batch = ReconcileBatch::new();
    if !reconcile_badge_script(
        paths,
        desired_badge_js.as_deref(),
        skip_writes_not_running,
        ledger,
        &mut batch,
    )? {
        desired_ui_nginx = None;
    }

    if skip_writes_not_running
        && (desired_csp.is_some() || desired_ui_nginx.is_some() || desired_uidb.is_some())
    {
        summary.nginx_skipped_not_running = true;
    }

    let kind = HostFileKind::Nginx {
        http_config_dir: paths.csp.http_config_dir,
        skip_writes_not_running,
        is_config: true,
    };
    let specs = [
        HostFileSpec {
            logical_key: KEY_NGINX_CSP,
            target: &csp_path,
            desired: desired_csp.as_deref(),
            label: "console CSP nginx config",
            lifecycle: FileLifecycle::Persistent,
            kind,
        },
        HostFileSpec {
            logical_key: KEY_NGINX_CONSOLE_UI,
            target: &ui_nginx_path,
            desired: desired_ui_nginx.as_deref(),
            label: "console badge nginx config",
            lifecycle: FileLifecycle::Persistent,
            kind,
        },
        HostFileSpec {
            logical_key: KEY_NGINX_UIDB,
            target: &uidb_path,
            desired: desired_uidb.as_deref(),
            label: "uidb loopback nginx config",
            lifecycle: FileLifecycle::Persistent,
            kind,
        },
    ];

    for spec in &specs {
        if let Err(err) = apply_host_file(spec, ledger, &mut batch) {
            rollback_all(&batch.backups);
            return Err(err);
        }
    }

    // Retire any obsolete tracked nginx/script files left by an earlier release.
    let known_http_paths: BTreeSet<String> = [
        csp_path.to_string_lossy().into_owned(),
        ui_nginx_path.to_string_lossy().into_owned(),
        uidb_path.to_string_lossy().into_owned(),
        paths.badge_js_path.to_string_lossy().into_owned(),
    ]
    .into_iter()
    .collect();
    if let Err(err) =
        retire_obsolete_nginx_files(paths.csp.http_config_dir, &known_http_paths, ledger, &mut batch)
    {
        rollback_all(&batch.backups);
        return Err(err);
    }

    // An earlier reload may have failed inside nginx, for example while the port was taken.
    let reload_needed = batch.nginx_config_changed
        || uidb_cfg.is_some_and(|uidb| !nginx.listens_on(uidb.listen_port).unwrap_or(true));
    if reload_needed && reload && nginx_running {
        if let Err(err) = nginx.test_config() {
            rollback_all(&batch.backups);
            return Err(err.context("nginx rejected managed config; rolled back"));
        }
        if let Err(err) = nginx.reload() {
            rollback_all(&batch.backups);
            return Err(err.context("nginx reload failed after updating managed config; rolled back"));
        }
        if let Some(uidb) = uidb_cfg {
            let port = uidb.listen_port;
            let opened = nginx_opens_port(nginx, port).and_then(|opened| {
                if !opened {
                    bail!("nginx did not listen on 127.0.0.1:{port} after the reload; see its error log");
                }
                Ok(())
            });
            if let Err(err) = opened {
                rollback_all(&batch.backups);
                return Err(err.context("nginx did not take over the managed config; rolled back"));
            }
        }
        summary.nginx_reloaded = true;
    }

    commit_host_file_updates_locked(
        paths.state_path,
        &mut locked,
        &batch.upserts,
        &batch.removed_ledger_paths,
    )?;
    summary.changed_paths.extend(batch.written);
    summary.removed_paths.extend(batch.removed);
    summary.refused_removals.extend(batch.refused_errors);
    Ok(())
}

fn reconcile_uidb_override(
    uidb_cfg: Option<&UidbLoopbackConfig>,
    overrides_dir: &Path,
    state_path: &Path,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let mut locked = lock_and_load_ledger_best_effort(state_path)?;
    let target = uidb_override_path(overrides_dir);
    let prev = read_existing_file(&target)?;
    let mut upserts = Vec::new();
    let mut removals = Vec::new();
    let mut refused = Vec::new();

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
        if prev.as_deref() != Some(desired.as_str()) {
            ensure_dir_0755(overrides_dir)?;
            atomic_write_0644(&target, &desired)?;
            summary.changed_paths.push(target.clone());
            summary.override_changed = true;
        }
        upserts.push(make_tracked_host_file(
            KEY_UNIFI_CORE_OVERRIDE,
            &target,
            &desired,
            FileLifecycle::Persistent,
        ));
    } else {
        match check_remove_tracked_file(&target, locked.ledger.as_ref())? {
            TrackedRemoveAction::Delete => {
                if let Some(existing) = prev.as_deref()
                    && is_managed_content(existing)
                {
                    fs::remove_file(&target).with_context(|| {
                        format!("failed removing UniFi Core override {}", target.display())
                    })?;
                    remove_empty_dir_best_effort(overrides_dir)?;
                    summary.removed_paths.push(target.clone());
                    summary.override_changed = true;
                }
                removals.push(target.to_string_lossy().into_owned());
            }
            TrackedRemoveAction::DropMissing => {
                removals.push(target.to_string_lossy().into_owned());
            }
            TrackedRemoveAction::RefuseModified => {
                refused.push(format!(
                    "refusing to delete externally modified tracked UniFi Core override {} \
                     (SHA-256 differs from state ledger)",
                    target.display()
                ));
            }
            TrackedRemoveAction::Untracked => {}
        }
    }

    if let Some(ledger) = locked.ledger.as_ref() {
        let known = BTreeSet::from([target.to_string_lossy().into_owned()]);
        for entry in ledger.obsolete_host_files(&["unifi_core:"], &known) {
            let p = Path::new(&entry.path);
            match check_tracked_host_file(&entry)? {
                TrackedFileStatus::Matches => {
                    fs::remove_file(p)
                        .with_context(|| format!("failed removing retired override {}", p.display()))?;
                    if let Some(parent) = p.parent() {
                        remove_empty_dir_best_effort(parent)?;
                    }
                    summary.removed_paths.push(p.to_path_buf());
                    summary.override_changed = true;
                    removals.push(entry.path.clone());
                }
                TrackedFileStatus::Missing => removals.push(entry.path.clone()),
                TrackedFileStatus::ModifiedExternally { .. } => refused.push(format!(
                    "refusing to delete externally modified retired file {} (SHA-256 differs from state ledger)",
                    p.display()
                )),
            }
        }
    }

    commit_host_file_updates_locked(state_path, &mut locked, &upserts, &removals)?;
    summary.refused_removals.extend(refused);
    Ok(())
}

fn rollback_systemd_dropins(batch: &ReconcileBatch) {
    for b in batch.backups.iter().rev() {
        if b.prev.is_some()
            && let Some(parent) = b.path.parent()
        {
            drop(ensure_dir_0755(parent));
        }
        rollback_file(&b.path, b.prev.as_deref(), b.label);
    }
    for d in batch.created_dirs.iter().rev() {
        drop(remove_empty_dir_best_effort(d));
    }
}

fn retire_obsolete_systemd_log_filters(
    ledger: &StateLedger,
    known_paths: &BTreeSet<String>,
    batch: &mut ReconcileBatch,
) -> Result<()> {
    for entry in ledger.obsolete_host_files(&["systemd_logfilter:"], known_paths) {
        let target = Path::new(&entry.path);
        match check_tracked_host_file(&entry) {
            Ok(TrackedFileStatus::Matches) => {
                let old = read_existing_file(target).ok().flatten();
                if let Err(err) = fs::remove_file(target) {
                    rollback_systemd_dropins(batch);
                    return Err(err).with_context(|| {
                        format!("failed removing retired systemd drop-in {}", target.display())
                    });
                }
                if let Some(old_content) = old {
                    batch.backups.push(FileBackup {
                        path: target.to_path_buf(),
                        prev: Some(old_content),
                        label: "retired systemd log-filter drop-in",
                    });
                }
                if let Some(parent) = target.parent() {
                    drop(remove_empty_dir_best_effort(parent));
                }
                batch.removed.push(target.to_path_buf());
                batch.removed_ledger_paths.push(entry.path.clone());
            }
            Ok(TrackedFileStatus::Missing) => {
                batch.removed_ledger_paths.push(entry.path.clone());
            }
            Ok(TrackedFileStatus::ModifiedExternally { .. }) => {
                batch.refused_errors.push(format!(
                    "refusing to delete externally modified retired file {} \
                     (SHA-256 differs from state ledger)",
                    target.display()
                ));
            }
            Err(err) => {
                rollback_systemd_dropins(batch);
                return Err(err.into());
            }
        }
    }
    Ok(())
}

fn reconcile_systemd_log_filters(
    enabled: bool,
    runtime_dir: &Path,
    systemd: &dyn SystemdControl,
    reload: bool,
    state_path: &Path,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    // When disabled, still forget tracked entries whose directory (and so file) is gone.
    if enabled && !path_is_dir(runtime_dir) {
        return Ok(());
    }
    let mut locked = lock_and_load_ledger_best_effort(state_path)?;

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

    let mut batch = ReconcileBatch::new();
    let mut known_paths = BTreeSet::new();

    for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
        let target = systemd_logfilter_path(runtime_dir, unit);
        known_paths.insert(target.to_string_lossy().into_owned());
        let logical_key = systemd_logfilter_key(unit);
        let spec = HostFileSpec {
            logical_key: &logical_key,
            target: &target,
            desired: should_install.then_some(template),
            label: "systemd log-filter drop-in",
            lifecycle: FileLifecycle::Runtime,
            kind: HostFileKind::SystemdDropin,
        };
        if let Err(err) = apply_host_file(&spec, locked.ledger.as_ref(), &mut batch) {
            rollback_systemd_dropins(&batch);
            return Err(err);
        }
    }

    if let Some(ledger) = locked.ledger.as_ref() {
        retire_obsolete_systemd_log_filters(ledger, &known_paths, &mut batch)?;
    }

    if !batch.backups.is_empty() && reload {
        if let Err(err) = systemd.daemon_reload() {
            rollback_systemd_dropins(&batch);
            return Err(
                err.context("systemctl daemon-reload failed after updating log-filter drop-ins; rolled back")
            );
        }
        summary.systemd_reloaded = true;
    }
    if !batch.backups.is_empty() {
        summary.systemd_logfilters_changed = true;
    }

    commit_host_file_updates_locked(
        state_path,
        &mut locked,
        &batch.upserts,
        &batch.removed_ledger_paths,
    )?;
    summary.changed_paths.extend(batch.written);
    summary.removed_paths.extend(batch.removed);
    summary.refused_removals.extend(batch.refused_errors);
    Ok(())
}

/// Deletes unchanged tracked files in `scope` at paths other than `known`, which another release
/// used, and refuses edited ones. On an error the caller rolls back what `batch` already holds.
fn retire_obsolete_host_files(
    ledger: Option<&StateLedger>,
    scope: &str,
    known: &BTreeSet<String>,
    label: &'static str,
    batch: &mut ReconcileBatch,
) -> Result<()> {
    let Some(ledger) = ledger else {
        return Ok(());
    };
    for entry in ledger.obsolete_host_files(&[scope], known) {
        let p = Path::new(&entry.path);
        match check_tracked_host_file(&entry)? {
            TrackedFileStatus::Matches => {
                let old = read_existing_file(p)?;
                fs::remove_file(p).with_context(|| format!("failed removing {label} {}", p.display()))?;
                if let Some(old_content) = old {
                    batch.backups.push(FileBackup {
                        path: p.to_path_buf(),
                        prev: Some(old_content),
                        label,
                    });
                }
                batch.removed.push(p.to_path_buf());
                batch.removed_ledger_paths.push(entry.path.clone());
            }
            TrackedFileStatus::Missing => batch.removed_ledger_paths.push(entry.path.clone()),
            TrackedFileStatus::ModifiedExternally { .. } => batch.refused_errors.push(format!(
                "refusing to delete externally modified retired file {} \
                 (SHA-256 differs from state ledger)",
                p.display()
            )),
        }
    }
    Ok(())
}

/// Applies `spec` as the only file in `scope`: files that another release tracked there go. Undone
/// as a whole on an error.
fn apply_only_host_file(
    spec: &HostFileSpec<'_>,
    scope: &str,
    retired_label: &'static str,
    ledger: Option<&StateLedger>,
    batch: &mut ReconcileBatch,
) -> Result<()> {
    let known = BTreeSet::from([spec.target.to_string_lossy().into_owned()]);
    let result = apply_host_file(spec, ledger, batch)
        .and_then(|()| retire_obsolete_host_files(ledger, scope, &known, retired_label, batch));
    if result.is_err() {
        rollback_all(&batch.backups);
    }
    result
}

fn reconcile_syslog_ng_filter(
    enabled: bool,
    conf_d: &Path,
    syslog_ng: &dyn SyslogNgControl,
    reload: bool,
    state_path: &Path,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    // When disabled, still forget tracked entries whose directory (and so file) is gone.
    if enabled && !path_is_dir(conf_d) {
        return Ok(());
    }
    let mut locked = lock_and_load_ledger_best_effort(state_path)?;
    let target = syslog_ng_filter_path(conf_d);
    let desired = enabled.then(render_syslog_ng_filter_conf);

    let mut batch = ReconcileBatch::new();
    apply_only_host_file(
        &HostFileSpec {
            logical_key: KEY_SYSLOG_NG_FILTER,
            target: &target,
            desired,
            label: "syslog-ng filter",
            lifecycle: FileLifecycle::Persistent,
            kind: HostFileKind::Plain,
        },
        "syslog_ng:",
        "retired syslog-ng filter",
        locked.ledger.as_ref(),
        &mut batch,
    )?;

    let disk_changed = !batch.written.is_empty() || !batch.removed.is_empty();
    if disk_changed {
        let need_test = !batch.written.is_empty() || (reload && syslog_ng.is_running());
        if need_test && let Err(err) = syslog_ng.test_config() {
            rollback_all(&batch.backups);
            return Err(err.context("syslog-ng rejected filter config; rolled back"));
        }
        if reload && syslog_ng.is_running() {
            if let Err(err) = syslog_ng.reload() {
                rollback_all(&batch.backups);
                return Err(err.context("syslog-ng reload failed after updating filter; rolled back"));
            }
            summary.syslog_ng_reloaded = true;
        }
    }

    commit_host_file_updates_locked(
        state_path,
        &mut locked,
        &batch.upserts,
        &batch.removed_ledger_paths,
    )?;
    summary.changed_paths.extend(batch.written);
    summary.removed_paths.extend(batch.removed);
    summary.refused_removals.extend(batch.refused_errors);
    Ok(())
}

fn reconcile_bluetooth_modprobe(
    enabled: bool,
    paths: ManagedFilePaths<'_>,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let modprobe_dir = paths.bluetooth.modprobe_dir;
    if enabled {
        fs::create_dir_all(modprobe_dir)
            .with_context(|| format!("cannot create {}", modprobe_dir.display()))?;
    } else if !path_is_dir(modprobe_dir) {
        return Ok(());
    }
    let mut locked = lock_and_load_ledger_for_config(paths)?;
    let target = modprobe_bluetooth_path(modprobe_dir);
    let desired = enabled.then(render_modprobe_bluetooth_conf);

    let mut batch = ReconcileBatch::new();
    apply_only_host_file(
        &HostFileSpec {
            logical_key: KEY_BLUETOOTH_MODPROBE,
            target: &target,
            desired: desired.as_deref(),
            label: "Bluetooth modprobe blacklist",
            lifecycle: FileLifecycle::Persistent,
            kind: HostFileKind::Plain,
        },
        "bluetooth_modprobe:",
        "retired Bluetooth modprobe blacklist",
        locked.ledger.as_ref(),
        &mut batch,
    )?;

    commit_host_file_updates_locked(
        paths.state_path,
        &mut locked,
        &batch.upserts,
        &batch.removed_ledger_paths,
    )?;
    summary.changed_paths.extend(batch.written);
    summary.removed_paths.extend(batch.removed);
    summary.refused_removals.extend(batch.refused_errors);
    Ok(())
}

fn reconcile_bluetooth_udev(
    enabled: bool,
    paths: ManagedFilePaths<'_>,
    bluetooth: &dyn BluetoothControl,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let udev_rules_dir = paths.bluetooth.udev_rules_dir;
    if enabled {
        fs::create_dir_all(udev_rules_dir)
            .with_context(|| format!("cannot create {}", udev_rules_dir.display()))?;
    } else if !path_is_dir(udev_rules_dir) {
        return Ok(());
    }
    let mut locked = lock_and_load_ledger_for_config(paths)?;
    let target = udev_bluetooth_path(udev_rules_dir);
    let desired = enabled.then(render_udev_bluetooth_rules);

    let mut batch = ReconcileBatch::new();
    apply_only_host_file(
        &HostFileSpec {
            logical_key: KEY_BLUETOOTH_UDEV,
            target: &target,
            desired,
            label: "Bluetooth udev rules",
            lifecycle: FileLifecycle::Persistent,
            kind: HostFileKind::Plain,
        },
        "bluetooth_udev:",
        "retired Bluetooth udev rules",
        locked.ledger.as_ref(),
        &mut batch,
    )?;

    if !batch.backups.is_empty() && reload {
        if let Err(err) = bluetooth.reload_udev_rules() {
            rollback_all(&batch.backups);
            return Err(err.context("udev rules reload failed after updating Bluetooth rules; rolled back"));
        }
        summary.udev_reloaded = true;
    }

    commit_host_file_updates_locked(
        paths.state_path,
        &mut locked,
        &batch.upserts,
        &batch.removed_ledger_paths,
    )?;
    summary.changed_paths.extend(batch.written);
    summary.removed_paths.extend(batch.removed);
    summary.refused_removals.extend(batch.refused_errors);
    Ok(())
}

fn reconcile_bluetooth_systemd_dropins(
    enabled: bool,
    paths: ManagedFilePaths<'_>,
    systemd: &dyn SystemdControl,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let Some(raw_systemd_dir) = paths.systemd_dir else {
        return Ok(());
    };
    let abs_systemd = crate::install::normalize_absolute(raw_systemd_dir)?;
    if !path_is_dir(&abs_systemd) {
        return Ok(());
    }
    let mut locked = lock_and_load_ledger_for_config(paths)?;

    let mut batch = ReconcileBatch::new();
    let mut known = BTreeSet::new();

    for unit in BLUETOOTH_SYSTEMD_UNITS {
        let target = bluetooth_systemd_dropin_path(&abs_systemd, unit);
        known.insert(target.to_string_lossy().into_owned());
        let desired = enabled.then(|| render_bluetooth_systemd_dropin(&target));
        let logical_key = bluetooth_systemd_key(unit);
        let spec = HostFileSpec {
            logical_key: &logical_key,
            target: &target,
            desired: desired.as_deref(),
            label: "Bluetooth systemd drop-in",
            lifecycle: FileLifecycle::Persistent,
            kind: HostFileKind::SystemdDropin,
        };
        if let Err(err) = apply_host_file(&spec, locked.ledger.as_ref(), &mut batch) {
            rollback_systemd_dropins(&batch);
            return Err(err);
        }
    }
    let retired_from = batch.removed.len();
    if let Err(err) = retire_obsolete_host_files(
        locked.ledger.as_ref(),
        "bluetooth_systemd:",
        &known,
        "retired Bluetooth systemd drop-in",
        &mut batch,
    ) {
        rollback_systemd_dropins(&batch);
        return Err(err);
    }
    for dir in batch.removed[retired_from..].iter().filter_map(|p| p.parent()) {
        drop(remove_empty_dir_best_effort(dir));
    }

    if !batch.backups.is_empty() && reload && path_is_dir(paths.systemd_runtime_dir) {
        if let Err(err) = systemd.daemon_reload() {
            rollback_systemd_dropins(&batch);
            return Err(err.context(
                "systemctl daemon-reload failed after updating Bluetooth systemd drop-ins; rolled back",
            ));
        }
        summary.systemd_reloaded = true;
    }

    commit_host_file_updates_locked(
        paths.state_path,
        &mut locked,
        &batch.upserts,
        &batch.removed_ledger_paths,
    )?;
    summary.changed_paths.extend(batch.written);
    summary.removed_paths.extend(batch.removed);
    summary.refused_removals.extend(batch.refused_errors);
    Ok(())
}

fn reconcile_bluetooth_block(
    enabled: bool,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    reload: bool,
    summary: &mut ApplyFilesSummary,
) -> Result<()> {
    let mut errors = Vec::new();
    if let Err(err) = reconcile_bluetooth_modprobe(enabled, paths, summary) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_bluetooth_udev(enabled, paths, controls.bluetooth, reload, summary) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_bluetooth_systemd_dropins(enabled, paths, controls.systemd, reload, summary) {
        errors.push(format!("{err:#}"));
    }
    if enabled && reload {
        let systemd_running = path_is_dir(paths.systemd_runtime_dir);
        match paths
            .ensure_config_unchanged()
            .and_then(|()| enforce_bluetooth_runtime(paths.bluetooth, systemd_running, controls.bluetooth))
        {
            Ok(enforced) => summary.bluetooth_enforced = enforced,
            Err(err) => errors.push(format!("{err:#}")),
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n- "));
    }
    Ok(())
}

/// Ledger scopes of host files that only the gateway role installs.
const GATEWAY_FILE_SCOPES: [&str; 5] = [
    "nginx:",
    "script:",
    "unifi_core:",
    "systemd_logfilter:",
    "syslog_ng:",
];
/// Ledger scopes of the Bluetooth block files, which every role manages.
const BLUETOOTH_FILE_SCOPES: [&str; 3] = ["bluetooth_modprobe:", "bluetooth_udev:", "bluetooth_systemd:"];
/// Why role=ap fails closed when the state ledger cannot be read.
const AP_LEDGER_UNREADABLE: &str =
    "cannot read unifi-state.json to rule out gateway state an earlier role=gateway install left";

/// Returns why a `role: "ap"` configuration must not take over `ledger`, or `None` if it may.
///
/// Tracked UniFi controller resources (including the backstop SNAT rules) and prior UniFi
/// settings awaiting restoration can only be removed or restored by `unprovision-unifi`, which
/// refuses to run once the configuration says `role: "ap"`. Resources released to the
/// administrator are no longer Picket's to remove. A prior NTP setting is restored (and forgotten)
/// only by `unprovision-unifi --restore-ntp`.
pub(crate) fn ap_role_gateway_blocker(ledger: &StateLedger) -> Option<String> {
    let (held, unprovision) = left_in_unifi(ledger)?;
    Some(format!(
        "unifi-state.json still records gateway state that only the gateway configuration can remove \
         ({held}); set \"role\": \"gateway\" again, run '{unprovision}', \
         then switch to \"role\": \"ap\" and retry"
    ))
}

/// What `uninstall` says about the guard's objects and settings that stay in UniFi, if any do.
pub(crate) fn left_in_unifi_warning(ledger: &StateLedger, role: Role) -> Option<String> {
    let (held, unprovision) = left_in_unifi(ledger)?;
    let first = match role {
        Role::Gateway => "",
        Role::Ap => "set \"role\": \"gateway\" again and ",
    };
    Some(format!(
        "UniFi still has what the guard set up there ({held}). To take it back, {first}run '{unprovision}' \
         before you delete the guard's directory"
    ))
}

/// What `ledger` records that is still in UniFi, and the command that takes it back.
fn left_in_unifi(ledger: &StateLedger) -> Option<(String, String)> {
    let resources = ledger.resources.iter().filter(|r| !r.released).count();
    let mut held = Vec::new();
    if resources > 0 {
        held.push(format!("{resources} tracked UniFi controller resource(s)"));
    }
    if !ledger.prior.wan_slas.is_empty() {
        held.push("prior WAN SLA settings to restore".to_string());
    }
    if ledger.prior.ntp.is_some() {
        held.push("a prior NTP setting to restore".to_string());
    }
    if held.is_empty() {
        return None;
    }
    let restore_ntp = ledger.prior.ntp.as_ref().map_or("", |_| " --restore-ntp");
    Some((
        held.join(" and "),
        format!("picket-unifi-guard unprovision-unifi{restore_ntp}"),
    ))
}

/// What an earlier role=gateway install left that `role: "ap"` must not take over: controller state
/// (see [`ap_role_gateway_blocker`]), then firewall chains and units (see
/// [`unfinished_ap_conversion`]).
fn ap_conversion(ledger: Option<&StateLedger>, controls: &ManagedFileControls<'_>) -> ApConversion {
    if let Some(reason) = ledger.and_then(ap_role_gateway_blocker) {
        return ApConversion {
            blocker: Some(reason),
            warnings: Vec::new(),
        };
    }
    let empty = StateLedger::new(ManagedOwner::Guard);
    unfinished_ap_conversion(ledger.unwrap_or(&empty), (controls.guard_chains)())
}

/// Loads the state ledger at `state_path` if one exists, without creating its directory. Only a
/// missing ledger counts as absent: a path that cannot be inspected or read is an error.
fn load_existing_ledger(state_path: &Path) -> Result<Option<StateLedger>> {
    match fs::symlink_metadata(state_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("cannot inspect {}", state_path.display())),
        Ok(_) => load_ledger(state_path).map(Some),
    }
}

fn print_dry_run(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    opts: ApplyFilesOptions,
) {
    match cfg.role {
        crate::config::Role::Gateway => print_gateway_dry_run(cfg, paths, opts),
        crate::config::Role::Ap => match ap_retirement_dry_run(paths, controls, opts) {
            Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
            Err(refusal) => {
                println!("=== role=ap would be refused: {refusal} ===");
                return;
            }
        },
    }
    if !opts.http_only {
        print_bluetooth_dry_run(cfg, paths);
    }
}

/// Describes what an AP apply would do with gateway-only files: retire only those the ledger
/// tracks, or (as `Err`) the refusal while the ledger is unreadable or gateway state is left.
fn ap_retirement_dry_run(
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    opts: ApplyFilesOptions,
) -> Result<Vec<String>, String> {
    let ledger =
        load_existing_ledger(paths.state_path).map_err(|err| format!("{AP_LEDGER_UNREADABLE}: {err:#}"))?;
    if let Some(reason) = ap_conversion(ledger.as_ref(), controls).blocker {
        return Err(reason);
    }
    let Some(ledger) = ledger else {
        return Ok(Vec::new());
    };
    // `apply-files --http-only` reconciles only the nginx and script scopes.
    let scopes = if opts.http_only {
        &GATEWAY_FILE_SCOPES[..2]
    } else {
        &GATEWAY_FILE_SCOPES[..]
    };
    let mut lines = Vec::new();
    for entry in ledger.obsolete_host_files(scopes, &BTreeSet::new()) {
        let path = &entry.path;
        match check_tracked_host_file(&entry) {
            Ok(TrackedFileStatus::Matches) => {
                lines.push(format!("=== Unused gateway-only file (would remove {path}) ==="));
            }
            Ok(TrackedFileStatus::ModifiedExternally { .. }) => {
                lines.push(format!(
                    "=== Modified gateway-only file {path} (would keep it) ==="
                ));
            }
            Ok(TrackedFileStatus::Missing) => {}
            Err(err) => {
                lines.push(format!("=== Cannot verify gateway-only file {path} ({err}) ==="));
            }
        }
    }
    Ok(lines)
}

fn print_gateway_dry_run(cfg: &GuardConfig, paths: ManagedFilePaths<'_>, opts: ApplyFilesOptions) {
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

    let ui_nginx_target = ui_nginx_config_path(paths.csp.http_config_dir);
    if cfg.console_badge.enabled {
        println!(
            "\n=== Console status badge nginx snippet ({}) ===\n{}",
            ui_nginx_target.display(),
            render_console_ui_nginx_conf(cfg, paths).trim_end()
        );
        println!(
            "\n=== Console status badge script ({}, hide_remote_access_notice={}) ===",
            paths.badge_js_path.display(),
            cfg.console_badge.hide_remote_access_notice
        );
    } else {
        println!(
            "\n=== Console status badge disabled (would remove {} and {}) ===",
            ui_nginx_target.display(),
            paths.badge_js_path.display()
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

fn print_bluetooth_dry_run(cfg: &GuardConfig, paths: ManagedFilePaths<'_>) {
    let modprobe_target = modprobe_bluetooth_path(paths.bluetooth.modprobe_dir);
    let udev_target = udev_bluetooth_path(paths.bluetooth.udev_rules_dir);
    if cfg.bluetooth_block.enabled {
        println!(
            "\n=== Bluetooth modprobe blacklist ({}) ===\n{}",
            modprobe_target.display(),
            render_modprobe_bluetooth_conf().trim_end()
        );
        println!(
            "\n=== Bluetooth udev rules ({}) ===\n{}",
            udev_target.display(),
            render_udev_bluetooth_rules().trim_end()
        );
        if let Some(systemd_dir) = paths.systemd_dir {
            let abs_systemd =
                crate::install::normalize_absolute(systemd_dir).unwrap_or_else(|_| systemd_dir.to_path_buf());
            for unit in BLUETOOTH_SYSTEMD_UNITS {
                let target = bluetooth_systemd_dropin_path(&abs_systemd, unit);
                println!(
                    "\n=== Bluetooth systemd drop-in ({}) ===\n{}",
                    target.display(),
                    render_bluetooth_systemd_dropin(&target).trim_end()
                );
            }
        }
    } else {
        println!(
            "\n=== Bluetooth block disabled (would remove {}, {}, and Bluetooth systemd drop-ins) ===",
            modprobe_target.display(),
            udev_target.display()
        );
    }
}

pub fn apply_managed_files_with(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    opts: ApplyFilesOptions,
) -> Result<ApplyFilesSummary> {
    apply_managed_files_inner(cfg, paths, controls, opts, true)
}

/// Like [`apply_managed_files_with`], but treats externally modified retired-file refusals as
/// alert-only (`ApplyFilesSummary::refused_removals`) instead of failing the repair run.
pub(crate) fn repair_managed_files_with(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    opts: ApplyFilesOptions,
) -> Result<ApplyFilesSummary> {
    apply_managed_files_inner(cfg, paths, controls, opts, false)
}

fn resolve_uidb_active(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    nginx: &dyn NginxControl,
    opts: ApplyFilesOptions,
    summary: &mut ApplyFilesSummary,
    errors: &mut Vec<String>,
) -> bool {
    if !cfg.uidb_loopback.enabled {
        return false;
    }
    let source_path = Path::new(&cfg.uidb_loopback.source_path);
    let available = match ensure_uidb_source_seeded(source_path, paths.uidb_seed_path) {
        Ok((available, seeded)) => {
            summary.uidb_seeded = seeded;
            if !available {
                summary.uidb_skipped_no_source = true;
            }
            available
        }
        Err(err) => {
            errors.push(format!("{err:#}"));
            return false;
        }
    };
    if !available {
        return false;
    }
    // Skip the UIDB nginx site if production.yaml is owned by the operator (also checked
    // read-only in --http-only mode so ExecStartPre never serves an unused loopback endpoint).
    let precheck = if opts.http_only {
        check_uidb_override_unmanaged(paths.unifi_core_overrides_dir)
    } else {
        precheck_uidb_override_writable(paths.unifi_core_overrides_dir)
    };
    if let Err(err) = precheck {
        if !opts.http_only {
            errors.push(format!("{err:#}"));
        }
        return false;
    }
    if let Err(err) = check_uidb_port_available(nginx, cfg.uidb_loopback.listen_port) {
        errors.push(format!("{err:#}"));
        return false;
    }
    true
}

/// Refuses a port that a process other than nginx holds. nginx's own listener is no conflict: it stays
/// open while unifi-core's pre-start wipes the site file and the guard writes it again.
fn check_uidb_port_available(nginx: &dyn NginxControl, port: u16) -> Result<()> {
    if !nginx.listens_on(port)? && loopback_port_in_use(port)? {
        bail!(
            "uidb_loopback.listen_port {port} is already used by another process: nginx would reject every \
             reload and could not start again. Not setting up uidb_loopback; choose another port or \
             set uidb_loopback.enabled=false"
        );
    }
    Ok(())
}

fn apply_gateway_host_files(
    cfg: &GuardConfig,
    uidb_override: Option<Option<&UidbLoopbackConfig>>,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    reload: bool,
    summary: &mut ApplyFilesSummary,
    errors: &mut Vec<String>,
) {
    // On role=ap the log filters are retired even if the config enables them.
    let gateway = cfg.role == crate::config::Role::Gateway;
    // Avoid writing production.yaml pointing at loopback if nginx rejected site-picket-uidb.conf.
    if let Some(uidb_cfg) = uidb_override
        && let Err(err) = reconcile_uidb_override(
            uidb_cfg,
            paths.unifi_core_overrides_dir,
            paths.state_path,
            summary,
        )
    {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_systemd_log_filters(
        gateway && cfg.log_filters.systemd,
        paths.systemd_runtime_dir,
        controls.systemd,
        reload,
        paths.state_path,
        summary,
    ) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_syslog_ng_filter(
        gateway && cfg.log_filters.syslog_ng,
        paths.syslog_ng_conf_d,
        controls.syslog_ng,
        reload,
        paths.state_path,
        summary,
    ) {
        errors.push(format!("{err:#}"));
    }
}

fn apply_managed_files_inner(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    opts: ApplyFilesOptions,
    fail_on_refused_removals: bool,
) -> Result<ApplyFilesSummary> {
    if opts.dry_run {
        print_dry_run(cfg, paths, controls, opts);
        return Ok(ApplyFilesSummary {
            dry_run: true,
            ..ApplyFilesSummary::default()
        });
    }

    // An earlier role=gateway install may have left state that only the gateway configuration or
    // `install` can remove: refuse before changing anything rather than convert half-way.
    if cfg.role == crate::config::Role::Ap {
        let ledger = load_existing_ledger(paths.state_path).context(AP_LEDGER_UNREADABLE)?;
        if let Some(reason) = ap_conversion(ledger.as_ref(), controls).blocker {
            bail!("refusing to apply role=ap files: {reason}");
        }
    }

    // A check reaches this only after its repairs of the chains and the backstop.
    paths.ensure_config_unchanged()?;

    let mut summary = ApplyFilesSummary::default();
    let mut errors: Vec<String> = Vec::new();
    let uidb_active = resolve_uidb_active(cfg, paths, controls.nginx, opts, &mut summary, &mut errors);

    let csp_cfg = cfg.console_csp.enabled.then_some(&cfg.console_csp);
    let badge_cfg = cfg.console_badge.enabled.then_some(cfg);
    let uidb_cfg = uidb_active.then_some(&cfg.uidb_loopback);

    // The gateway-only files are reconciled on every role: role=ap never wants them (its config
    // rejects the features), so this retires the ones an earlier role=gateway install left tracked.
    let mut nginx_failed = false;
    if let Err(err) = reconcile_nginx_files(
        csp_cfg,
        badge_cfg,
        uidb_cfg,
        paths,
        controls.nginx,
        opts.reload,
        &mut summary,
    ) {
        nginx_failed = true;
        errors.push(format!("{err:#}"));
    }

    if !opts.http_only {
        let uidb_override = (!(nginx_failed && uidb_active)).then_some(uidb_cfg);
        apply_gateway_host_files(
            cfg,
            uidb_override,
            paths,
            controls,
            opts.reload,
            &mut summary,
            &mut errors,
        );

        if let Err(err) = reconcile_bluetooth_block(
            cfg.bluetooth_block.enabled,
            paths,
            controls,
            opts.reload,
            &mut summary,
        ) {
            errors.push(format!("{err:#}"));
        }
    }

    if fail_on_refused_removals {
        errors.extend(summary.refused_removals.iter().cloned());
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
    let bluetooth = SystemBluetooth;
    let controls = ManagedFileControls {
        nginx: &nginx,
        systemd: &systemd,
        syslog_ng: &syslog_ng,
        bluetooth: &bluetooth,
        guard_chains: &scan_guard_chains,
    };
    f(&controls)
}

pub fn apply_managed_files(
    cfg: &GuardConfig,
    config_path: &Path,
    opts: ApplyFilesOptions,
) -> Result<ApplyFilesSummary> {
    let state_path = state_path_for(config_path);
    let paths = ManagedFilePaths {
        config: Some((config_path, cfg)),
        ..ManagedFilePaths::for_state(&state_path)
    };
    with_system_controls(|controls| apply_managed_files_with(cfg, paths, controls, opts))
}

pub fn remove_managed_files_with(
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
) -> Result<ApplyFilesSummary> {
    let mut summary = ApplyFilesSummary::default();
    let mut errors: Vec<String> = Vec::new();
    if let Err(err) = reconcile_nginx_files(None, None, None, paths, controls.nginx, true, &mut summary) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_uidb_override(
        None,
        paths.unifi_core_overrides_dir,
        paths.state_path,
        &mut summary,
    ) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_systemd_log_filters(
        false,
        paths.systemd_runtime_dir,
        controls.systemd,
        true,
        paths.state_path,
        &mut summary,
    ) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_syslog_ng_filter(
        false,
        paths.syslog_ng_conf_d,
        controls.syslog_ng,
        true,
        paths.state_path,
        &mut summary,
    ) {
        errors.push(format!("{err:#}"));
    }
    if let Err(err) = reconcile_bluetooth_block(false, paths, controls, true, &mut summary) {
        errors.push(format!("{err:#}"));
    }
    errors.extend(summary.refused_removals.iter().cloned());
    if !errors.is_empty() {
        bail!(
            "removing managed UniFi OS integration files encountered errors:\n- {}",
            errors.join("\n- ")
        );
    }
    Ok(summary)
}

pub fn remove_managed_files(state_path: &Path) -> Result<ApplyFilesSummary> {
    with_system_controls(|controls| {
        remove_managed_files_with(ManagedFilePaths::for_state(state_path), controls)
    })
}

/// The installed guard's own systemd files that `ledger` does not list, for example because
/// unifi-state.json was cleared.
fn unregistered_guard_systemd_files(
    paths: ManagedFilePaths<'_>,
    ledger: &StateLedger,
) -> Result<Vec<String>> {
    let Some(systemd_dir) = paths.systemd_dir else {
        return Ok(Vec::new());
    };
    let mut files = enabled_guard_systemd_files(&crate::install::normalize_absolute(systemd_dir)?)
        .context("cannot tell whether the guard's systemd units are enabled")?;
    files.retain(|path| {
        fs::symlink_metadata(path).is_ok() && !ledger.host_files.iter().any(|file| file.path == *path)
    });
    Ok(files.into_iter().collect())
}

fn unregistered_guard_file_message(path: &str) -> String {
    format!(
        "systemd file {path} of the installed guard is not registered in unifi-state.json \
         (run 'picket-unifi-guard install' again to register it)"
    )
}

/// Pass 2: scans watched host directories for untracked prefixed files absent from `ledger`.
/// Never deletes anything. The installed guard's own systemd files are not orphans, even when the
/// ledger lost them: without them nothing loads the firewall at the next boot.
pub fn scan_untracked_host_files(
    paths: ManagedFilePaths<'_>,
    ledger: &StateLedger,
) -> Result<Vec<UntrackedHostFile>> {
    let mut watched = vec![
        WatchedDir {
            dir: paths.csp.http_config_dir,
            filename_prefixes: &["shared-runnable-picket-", "site-picket-", "picket-unifi-guard"],
            scan_service_dropin_dirs: false,
        },
        WatchedDir {
            dir: paths.systemd_runtime_dir,
            filename_prefixes: &["picket-unifi-guard"],
            scan_service_dropin_dirs: true,
        },
        WatchedDir {
            dir: paths.syslog_ng_conf_d,
            filename_prefixes: &["00-picket-unifi-guard", "picket-unifi-guard"],
            scan_service_dropin_dirs: false,
        },
        WatchedDir {
            dir: paths.bluetooth.modprobe_dir,
            filename_prefixes: &["picket-unifi-guard"],
            scan_service_dropin_dirs: false,
        },
        WatchedDir {
            dir: paths.bluetooth.udev_rules_dir,
            filename_prefixes: &["90-picket-unifi-guard", "picket-unifi-guard"],
            scan_service_dropin_dirs: false,
        },
    ];
    let abs_systemd = paths
        .systemd_dir
        .map(crate::install::normalize_absolute)
        .transpose()?;
    if let Some(ref systemd_dir) = abs_systemd {
        watched.push(WatchedDir {
            dir: systemd_dir.as_path(),
            filename_prefixes: &["picket-unifi-guard"],
            scan_service_dropin_dirs: true,
        });
    }

    let mut found: BTreeSet<String> = find_untracked_host_files(&watched, &ledger.host_files)
        .context("failed scanning watched host directories for untracked files")?
        .into_iter()
        .map(|u| u.path)
        .collect();

    for path in unregistered_guard_systemd_files(paths, ledger)? {
        found.remove(&path);
    }

    // The judge of an update writes its unit and removes it.
    if let Some(systemd_dir) = &abs_systemd {
        found.remove(
            systemd_dir
                .join(crate::update::UPDATE_UNIT)
                .to_string_lossy()
                .as_ref(),
        );
    }

    let tracked_paths: BTreeSet<&str> = ledger.host_files.iter().map(|f| f.path.as_str()).collect();

    // Check console-badge.js explicitly without scanning the guard data directory (which holds the
    // binary, config, API key, and state file).
    let badge_str = paths.badge_js_path.to_string_lossy();
    if !tracked_paths.contains(badge_str.as_ref())
        && fs::symlink_metadata(paths.badge_js_path).is_ok_and(|m| !m.file_type().is_dir())
    {
        found.insert(badge_str.into_owned());
    }

    // Check production.yaml only when it carries our managed header (never flag operator-owned files).
    let override_path = uidb_override_path(paths.unifi_core_overrides_dir);
    let override_str = override_path.to_string_lossy();
    if !tracked_paths.contains(override_str.as_ref())
        && let Ok(Some(content)) = read_existing_file(&override_path)
        && is_managed_content(&content)
    {
        found.insert(override_str.into_owned());
    }

    Ok(found.into_iter().map(|path| UntrackedHostFile { path }).collect())
}

#[derive(Default)]
struct OrphanReloadFlags {
    nginx: bool,
    systemd: bool,
    syslog_ng: bool,
    udev: bool,
}

fn record_removed_orphan_scope(
    p: &Path,
    paths: ManagedFilePaths<'_>,
    abs_systemd: Option<&Path>,
    flags: &mut OrphanReloadFlags,
) {
    if p.starts_with(paths.csp.http_config_dir) {
        flags.nginx = true;
    }
    if p.starts_with(paths.systemd_runtime_dir) || abs_systemd.is_some_and(|sd| p.starts_with(sd)) {
        flags.systemd = true;
        if let Some(parent) = p.parent()
            && parent
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|n| n.ends_with(".service.d"))
        {
            drop(remove_empty_dir_best_effort(parent));
        }
    }
    if p.starts_with(paths.unifi_core_overrides_dir) {
        drop(remove_empty_dir_best_effort(paths.unifi_core_overrides_dir));
    }
    if p.starts_with(paths.syslog_ng_conf_d) {
        flags.syslog_ng = true;
    }
    if p.starts_with(paths.bluetooth.udev_rules_dir) {
        flags.udev = true;
    }
}

fn reload_services_after_orphan_cleanup(
    flags: OrphanReloadFlags,
    controls: &ManagedFileControls<'_>,
    errors: &mut Vec<String>,
) {
    if flags.nginx
        && controls.nginx.is_running()
        && let Err(err) = controls
            .nginx
            .test_config()
            .and_then(|()| controls.nginx.reload())
    {
        errors.push(format!("nginx reload after orphan cleanup failed: {err:#}"));
    }
    if flags.systemd
        && let Err(err) = controls.systemd.daemon_reload()
    {
        errors.push(format!(
            "systemd daemon-reload after orphan cleanup failed: {err:#}"
        ));
    }
    if flags.syslog_ng
        && controls.syslog_ng.is_running()
        && let Err(err) = controls
            .syslog_ng
            .test_config()
            .and_then(|()| controls.syslog_ng.reload())
    {
        errors.push(format!("syslog-ng reload after orphan cleanup failed: {err:#}"));
    }
    if flags.udev
        && let Err(err) = controls.bluetooth.reload_udev_rules()
    {
        errors.push(format!("udev rules reload after orphan cleanup failed: {err:#}"));
    }
}

/// Explicit opt-in cleanup for untracked host files reported by [`scan_untracked_host_files`].
///
/// Acquires [`StateFileLock`] across scan and deletion so concurrent `apply-files` runs cannot
/// create and register a file between scanning and unlinking. Never removes tracked files or
/// symlinks. Reloads nginx, systemd, or syslog-ng when files in their directories are removed.
pub fn cleanup_untracked_host_files_with(
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    dry_run: bool,
) -> Result<Vec<UntrackedHostFile>> {
    let lock = acquire_state_file_lock(paths.state_path)?;
    let ledger = load_ledger_unlocked(paths.state_path)?;
    let untracked = scan_untracked_host_files(paths, &ledger)?;
    for path in unregistered_guard_systemd_files(paths, &ledger)? {
        eprintln!("WARNING: kept {}.", unregistered_guard_file_message(&path));
    }
    if untracked.is_empty() || dry_run {
        return Ok(untracked);
    }

    let abs_systemd = paths
        .systemd_dir
        .map(crate::install::normalize_absolute)
        .transpose()?;
    let mut flags = OrphanReloadFlags::default();
    let mut removed = Vec::new();
    let mut errors = Vec::new();

    for item in untracked {
        let p = Path::new(&item.path);
        let meta = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                errors.push(format!("cannot stat untracked file {}: {err}", p.display()));
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            errors.push(format!(
                "refusing to remove non-regular untracked path {}",
                p.display()
            ));
            continue;
        }
        if let Err(err) = fs::remove_file(p) {
            errors.push(format!("failed removing untracked file {}: {err}", p.display()));
            continue;
        }
        println!("Deleted untracked host file {}.", p.display());
        record_removed_orphan_scope(p, paths, abs_systemd.as_deref(), &mut flags);
        removed.push(item);
    }
    drop(lock);

    reload_services_after_orphan_cleanup(flags, controls, &mut errors);

    if !errors.is_empty() {
        bail!(
            "orphan host file cleanup encountered errors:\n- {}",
            errors.join("\n- ")
        );
    }
    Ok(removed)
}

/// Structured verification output for managed UniFi OS host files.
///
/// - `failures`: actionable missing/drifted/unmodified-stale files that `check --repair` can fix
///   (or hard conflicts on enabled managed files).
/// - `warnings`: alert-only Pass 2 findings (untracked prefixed files, externally modified retired
///   files, unreadable ledger) that are never auto-deleted and do not fail Layer 1 guard health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManagedFilesVerification {
    pub failures: Vec<String>,
    pub warnings: Vec<String>,
    /// Gateway state blocks role=ap, as the first failure says: do not repair anything.
    pub repair_blocked: bool,
}

impl ManagedFilesVerification {
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.failures.is_empty() && self.warnings.is_empty()
    }
}

fn verify_managed_file(
    target: &Path,
    expected: Option<&str>,
    label: &str,
    check_managed_header: bool,
    ledger: Option<&StateLedger>,
    out: &mut ManagedFilesVerification,
) {
    match (read_existing_file(target), expected) {
        (Ok(Some(actual)), Some(want)) => {
            if check_managed_header && !is_managed_content(&actual) {
                out.failures.push(format!(
                    "unmanaged {label} present at {} \
                     (disable the corresponding option to manage this file manually)",
                    target.display()
                ));
            } else if actual != want {
                out.failures.push(format!(
                    "{label} drifted at {} (run 'apply-files' or 'check --repair')",
                    target.display()
                ));
            }
        }
        (Ok(None), Some(_)) => {
            out.failures.push(format!(
                "{label} missing at {} (run 'apply-files' or 'check --repair')",
                target.display()
            ));
        }
        (Ok(Some(actual)), None) if !check_managed_header || is_managed_content(&actual) => {
            match ledger {
                Some(ledger) => {
                    let path_str = target.to_string_lossy();
                    if let Some(entry) = ledger.host_files.iter().find(|f| f.path == path_str) {
                        match check_tracked_host_file(entry) {
                            Ok(TrackedFileStatus::Matches) => {
                                out.failures.push(format!(
                                    "stale {label} present at {} (run 'apply-files' or 'check --repair')",
                                    target.display()
                                ));
                            }
                            Ok(TrackedFileStatus::ModifiedExternally { .. }) => {
                                out.warnings.push(format!(
                                    "stale {label} at {} was modified externally \
                                     (SHA-256 differs from state ledger; refusing to auto-delete)",
                                    target.display()
                                ));
                            }
                            Ok(TrackedFileStatus::Missing) => {}
                            Err(err) => {
                                out.warnings.push(format!(
                                    "cannot verify stale {label} {}: {err:#}",
                                    target.display()
                                ));
                            }
                        }
                    }
                    // Untracked disabled files are surfaced once by Pass 2 scan below.
                }
                None => {
                    out.warnings.push(format!(
                        "stale {label} present at {} (cannot verify ownership while state ledger is unreadable)",
                        target.display()
                    ));
                }
            }
        }
        (Ok(Some(_) | None), None) => {}
        (Err(err), _) => {
            out.failures
                .push(format!("cannot read {label} {}: {err:#}", target.display()));
        }
    }
}

struct VerifyTracker<'a> {
    ledger: Option<&'a StateLedger>,
    known_paths: BTreeSet<String>,
    active_expected_paths: BTreeSet<String>,
    out: ManagedFilesVerification,
}

impl VerifyTracker<'_> {
    fn check_file(&mut self, target: &Path, expected: Option<&str>, label: &str, check_managed_header: bool) {
        let path_str = target.to_string_lossy().into_owned();
        self.known_paths.insert(path_str.clone());
        if expected.is_some() {
            self.active_expected_paths.insert(path_str);
        }
        verify_managed_file(
            target,
            expected,
            label,
            check_managed_header,
            self.ledger,
            &mut self.out,
        );
    }
}

/// The files alone don't show that nginx uses them: a reload that fails inside nginx keeps the old
/// configuration.
fn verify_uidb_listener(nginx: &dyn NginxControl, port: u16, out: &mut ManagedFilesVerification) {
    match nginx.listens_on(port) {
        Ok(true) => {}
        Ok(false) => out.failures.push(format!(
            "nginx does not listen on 127.0.0.1:{port} for uidb_loopback, so it runs with an old configuration \
             or another process has the port (run 'apply-files' or 'check --repair')"
        )),
        Err(err) => out.failures.push(format!(
            "cannot check whether nginx listens on 127.0.0.1:{port} for uidb_loopback: {err:#}"
        )),
    }
}

fn verify_log_filter_files(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    tracker: &mut VerifyTracker<'_>,
) {
    // 4. Runtime systemd LogFilterPatterns= drop-ins
    if path_is_dir(paths.systemd_runtime_dir) {
        let expect_systemd = if cfg.log_filters.systemd {
            match controls.systemd.version() {
                Ok(ver) => Some(ver >= MIN_SYSTEMD_LOG_FILTER_VERSION),
                Err(err) => {
                    tracker
                        .out
                        .failures
                        .push(format!("cannot check systemd version for log filters: {err:#}"));
                    None
                }
            }
        } else {
            Some(false)
        };

        if let Some(expect_present) = expect_systemd {
            for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
                let p = systemd_logfilter_path(paths.systemd_runtime_dir, unit);
                tracker.check_file(
                    &p,
                    expect_present.then_some(template),
                    "systemd log filter",
                    false,
                );
            }
        }
    }

    // 5. syslog-ng add-only drop filter
    if path_is_dir(paths.syslog_ng_conf_d) {
        let p = syslog_ng_filter_path(paths.syslog_ng_conf_d);
        tracker.check_file(
            &p,
            cfg.log_filters.syslog_ng.then(render_syslog_ng_filter_conf),
            "syslog-ng log filter",
            false,
        );
    }
}

fn verify_bluetooth_block(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    tracker: &mut VerifyTracker<'_>,
) {
    let enabled = cfg.bluetooth_block.enabled;

    if enabled || path_is_dir(paths.bluetooth.modprobe_dir) {
        let p = modprobe_bluetooth_path(paths.bluetooth.modprobe_dir);
        let expected = enabled.then(render_modprobe_bluetooth_conf);
        tracker.check_file(&p, expected.as_deref(), "Bluetooth modprobe blacklist", false);
    }

    if enabled || path_is_dir(paths.bluetooth.udev_rules_dir) {
        let p = udev_bluetooth_path(paths.bluetooth.udev_rules_dir);
        tracker.check_file(
            &p,
            enabled.then(render_udev_bluetooth_rules),
            "Bluetooth udev rules",
            false,
        );
    }

    if let Some(systemd_dir) = paths.systemd_dir {
        match crate::install::normalize_absolute(systemd_dir) {
            Ok(abs_systemd) if path_is_dir(&abs_systemd) => {
                for unit in BLUETOOTH_SYSTEMD_UNITS {
                    let p = bluetooth_systemd_dropin_path(&abs_systemd, unit);
                    let expected = enabled.then(|| render_bluetooth_systemd_dropin(&p));
                    tracker.check_file(&p, expected.as_deref(), "Bluetooth systemd drop-in", false);
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracker
                    .out
                    .failures
                    .push(format!("cannot resolve systemd_dir for Bluetooth block: {err:#}"));
            }
        }
    }

    if enabled {
        let runtime_failures = verify_bluetooth_runtime(
            paths.bluetooth,
            path_is_dir(paths.systemd_runtime_dir),
            controls.bluetooth,
        );
        tracker.out.failures.extend(runtime_failures);
    }
}

fn verify_retired_and_untracked_files(
    paths: ManagedFilePaths<'_>,
    ledger: &StateLedger,
    tracker: &mut VerifyTracker<'_>,
) {
    let file_scopes = [&GATEWAY_FILE_SCOPES[..], &BLUETOOTH_FILE_SCOPES[..]].concat();
    for entry in ledger.obsolete_host_files(&file_scopes, &tracker.known_paths) {
        match check_tracked_host_file(&entry) {
            Ok(TrackedFileStatus::Matches) => {
                tracker.out.failures.push(format!(
                    "stale tracked file present at {} (run 'apply-files' or 'check --repair')",
                    entry.path
                ));
            }
            Ok(TrackedFileStatus::ModifiedExternally { .. }) => {
                tracker.out.warnings.push(format!(
                    "stale tracked file at {} was modified externally \
                     (SHA-256 differs from state ledger; refusing to auto-delete)",
                    entry.path
                ));
            }
            Ok(TrackedFileStatus::Missing) => {}
            Err(err) => {
                tracker
                    .out
                    .warnings
                    .push(format!("cannot verify tracked file {}: {err:#}", entry.path));
            }
        }
    }

    match scan_untracked_host_files(paths, ledger) {
        Ok(untracked) => {
            for item in untracked {
                if tracker.active_expected_paths.contains(&item.path) {
                    tracker.out.warnings.push(format!(
                        "active managed host file {} is not registered in unifi-state.json \
                         (run 'picket-unifi-guard apply-files' to register)",
                        item.path
                    ));
                    continue;
                }
                tracker.out.warnings.push(format!(
                    "untracked host file matching picket-unifi-guard prefix: {} \
                     (inspect and run 'picket-unifi-guard cleanup-orphans --files --yes' to remove)",
                    item.path
                ));
            }
        }
        Err(err) => {
            tracker
                .out
                .warnings
                .push(format!("cannot scan watched host directories: {err:#}"));
        }
    }
    // The scan above has already reported a failure to read the directory.
    for path in unregistered_guard_systemd_files(paths, ledger).unwrap_or_default() {
        tracker.out.warnings.push(unregistered_guard_file_message(&path));
    }
}

pub fn verify_managed_files_with(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
) -> ManagedFilesVerification {
    let mut initial_warnings = Vec::new();
    let ledger = load_ledger(paths.state_path)
        .inspect_err(|err| initial_warnings.push(format!("{err:#}")))
        .ok();
    let mut tracker = VerifyTracker {
        ledger: ledger.as_ref(),
        known_paths: BTreeSet::new(),
        active_expected_paths: BTreeSet::new(),
        out: ManagedFilesVerification {
            failures: Vec::new(),
            warnings: initial_warnings,
            repair_blocked: false,
        },
    };

    if cfg.role == crate::config::Role::Ap {
        if ledger.is_none() {
            tracker.out.failures.push(AP_LEDGER_UNREADABLE.to_string());
        }
        let conversion = ap_conversion(ledger.as_ref(), controls);
        tracker.out.failures.extend(conversion.blocker);
        tracker.out.warnings.extend(conversion.warnings);
        tracker.out.repair_blocked = !tracker.out.failures.is_empty();
    }

    if cfg.role == crate::config::Role::Gateway {
        // 1. Console CSP nginx drop-in
        let csp_path = csp_config_path(paths.csp.http_config_dir);
        let csp_expected = cfg
            .console_csp
            .enabled
            .then(|| render_csp_nginx_conf(&cfg.console_csp, paths.csp));
        tracker.check_file(&csp_path, csp_expected.as_deref(), "console CSP config", false);

        // 2. Console status badge nginx drop-in + script
        let badge_active = if cfg.console_badge.enabled {
            match controls.nginx.supports_sub_filter() {
                Ok(supported) => supported,
                Err(err) => {
                    eprintln!(
                        "WARNING: cannot check nginx http_sub_module support: {err:#}; skipping console badge"
                    );
                    false
                }
            }
        } else {
            false
        };
        let ui_nginx_path = ui_nginx_config_path(paths.csp.http_config_dir);
        let ui_nginx_expected = badge_active.then(|| render_console_ui_nginx_conf(cfg, paths));
        tracker.check_file(
            &ui_nginx_path,
            ui_nginx_expected.as_deref(),
            "console badge nginx config",
            false,
        );
        let badge_js_expected = badge_active.then(|| render_console_badge_js(&cfg.console_badge));
        tracker.check_file(
            paths.badge_js_path,
            badge_js_expected.as_deref(),
            "console badge script",
            false,
        );

        // 3. UIDB loopback mirror + nginx site + UniFi Core override
        let source_path = Path::new(&cfg.uidb_loopback.source_path);
        let source_exists = path_is_file(source_path);
        let seed_exists = path_is_file(paths.uidb_seed_path);
        let uidb_active = cfg.uidb_loopback.enabled && (source_exists || seed_exists);

        if uidb_active && !source_exists {
            tracker.out.failures.push(format!(
                "uidb loopback mirror missing at {} (seed available at {}; run 'apply-files' or 'check --repair')",
                source_path.display(),
                paths.uidb_seed_path.display()
            ));
        }

        let uidb_nginx_path = uidb_nginx_config_path(paths.csp.http_config_dir);
        let uidb_nginx_expected = uidb_active.then(|| render_uidb_nginx_conf(&cfg.uidb_loopback));
        tracker.check_file(
            &uidb_nginx_path,
            uidb_nginx_expected.as_deref(),
            "uidb loopback nginx config",
            false,
        );

        let uidb_yaml_path = uidb_override_path(paths.unifi_core_overrides_dir);
        let uidb_yaml_expected = uidb_active.then(|| render_uidb_override_yaml(&cfg.uidb_loopback));
        tracker.check_file(
            &uidb_yaml_path,
            uidb_yaml_expected.as_deref(),
            "UniFi Core override",
            true,
        );

        if cfg.console_csp.enabled || badge_active || uidb_active {
            if !controls.nginx.is_running() {
                tracker
                    .out
                    .failures
                    .push("managed nginx integration enabled, but nginx is not running".to_string());
            } else if uidb_active {
                verify_uidb_listener(controls.nginx, cfg.uidb_loopback.listen_port, &mut tracker.out);
            }
        }

        verify_log_filter_files(cfg, paths, controls, &mut tracker);
    }
    verify_bluetooth_block(cfg, paths, controls, &mut tracker);

    // 6. Check retired tracked files and Pass 2 untracked host files when the ledger can be read.
    if let Some(ledger) = ledger.as_ref() {
        verify_retired_and_untracked_files(paths, ledger, &mut tracker);
    }

    tracker.out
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

fn print_console_csp_status(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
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
    writeln!(
        out,
        "console_csp ({csp_mode}): {} ({csp_state})",
        csp_target.display()
    )
}

fn print_console_badge_status(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    nginx: &dyn NginxControl,
    out: &mut impl Write,
) -> io::Result<()> {
    let ui_nginx_target = ui_nginx_config_path(paths.csp.http_config_dir);
    let sub_filter_supported = cfg
        .console_badge
        .enabled
        .then(|| nginx.supports_sub_filter().ok())
        .flatten();
    let badge_active = cfg.console_badge.enabled && sub_filter_supported == Some(true);
    let ui_nginx_expected = badge_active.then(|| render_console_ui_nginx_conf(cfg, paths));
    let badge_js_expected = badge_active.then(|| render_console_badge_js(&cfg.console_badge));
    let badge_label = match (cfg.console_badge.enabled, sub_filter_supported) {
        (false, _) => "disabled",
        (true, Some(true)) => "enabled",
        (true, Some(false)) => "skipped (nginx lacks http_sub_module)",
        (true, None) => "enabled (nginx module support unknown)",
    };
    writeln!(out, "console_badge ({badge_label}):")?;
    writeln!(
        out,
        "  nginx snippet: {} ({})",
        ui_nginx_target.display(),
        describe_file_state(&ui_nginx_target, ui_nginx_expected.as_deref(), false)
    )?;
    writeln!(
        out,
        "  badge script: {} ({})",
        paths.badge_js_path.display(),
        describe_file_state(paths.badge_js_path, badge_js_expected.as_deref(), false)
    )
}

fn print_uidb_status(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    nginx: &dyn NginxControl,
    out: &mut impl Write,
) -> io::Result<()> {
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
    writeln!(
        out,
        "uidb_loopback ({uidb_mode}, 127.0.0.1:{}): mirror={} ({})",
        cfg.uidb_loopback.listen_port,
        source_path.display(),
        if source_exists { "present" } else { "missing" }
    )?;
    writeln!(
        out,
        "  nginx site: {} ({})",
        uidb_nginx_target.display(),
        describe_file_state(&uidb_nginx_target, uidb_nginx_expected.as_deref(), false)
    )?;
    writeln!(
        out,
        "  unifi-core override: {} ({})",
        uidb_yaml_target.display(),
        describe_file_state(&uidb_yaml_target, uidb_yaml_expected.as_deref(), true)
    )?;
    writeln!(
        out,
        "nginx running: {}",
        if nginx.is_running() { "yes" } else { "no" }
    )
}

fn print_systemd_log_filters_status(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    systemd: &dyn SystemdControl,
    out: &mut impl Write,
) -> io::Result<()> {
    let systemd_dir_present = path_is_dir(paths.systemd_runtime_dir);
    let systemd_ver = systemd.version().ok();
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
    writeln!(out, "log_filters.systemd ({systemd_label}):")?;
    for (unit, template) in SYSTEMD_LOGFILTER_UNITS {
        let target = systemd_logfilter_path(paths.systemd_runtime_dir, unit);
        let expected = (cfg.log_filters.systemd && systemd_supported).then_some(template);
        writeln!(
            out,
            "  {unit}: {} ({})",
            target.display(),
            describe_file_state(&target, expected, false)
        )?;
    }
    Ok(())
}

fn print_syslog_ng_status(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    syslog_ng: &dyn SyslogNgControl,
    out: &mut impl Write,
) -> io::Result<()> {
    let syslog_target = syslog_ng_filter_path(paths.syslog_ng_conf_d);
    let syslog_expected =
        (cfg.log_filters.syslog_ng && path_is_dir(paths.syslog_ng_conf_d)).then(render_syslog_ng_filter_conf);
    let syslog_label = if !cfg.log_filters.syslog_ng {
        "disabled"
    } else if !path_is_dir(paths.syslog_ng_conf_d) {
        "skipped (no conf.d)"
    } else {
        "enabled"
    };
    writeln!(
        out,
        "log_filters.syslog_ng ({syslog_label}): {} ({}), active: {}",
        syslog_target.display(),
        describe_file_state(&syslog_target, syslog_expected, false),
        if syslog_ng.is_running() { "yes" } else { "no" }
    )
}

fn print_bluetooth_block_status(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    bluetooth: &dyn BluetoothControl,
    out: &mut impl Write,
) -> io::Result<()> {
    let enabled = cfg.bluetooth_block.enabled;
    let label = if enabled { "enabled" } else { "disabled" };
    writeln!(out, "bluetooth_block ({label}):")?;

    let modprobe_target = modprobe_bluetooth_path(paths.bluetooth.modprobe_dir);
    let modprobe_expected =
        (enabled && path_is_dir(paths.bluetooth.modprobe_dir)).then(render_modprobe_bluetooth_conf);
    writeln!(
        out,
        "  modprobe blacklist: {} ({})",
        modprobe_target.display(),
        if !path_is_dir(paths.bluetooth.modprobe_dir) {
            "skipped (no modprobe.d)"
        } else {
            describe_file_state(&modprobe_target, modprobe_expected.as_deref(), false)
        }
    )?;

    let udev_target = udev_bluetooth_path(paths.bluetooth.udev_rules_dir);
    let udev_expected =
        (enabled && path_is_dir(paths.bluetooth.udev_rules_dir)).then(render_udev_bluetooth_rules);
    writeln!(
        out,
        "  udev rules: {} ({})",
        udev_target.display(),
        if !path_is_dir(paths.bluetooth.udev_rules_dir) {
            "skipped (no udev/rules.d)"
        } else {
            describe_file_state(&udev_target, udev_expected, false)
        }
    )?;

    if let Some(systemd_dir) = paths.systemd_dir
        && let Ok(abs_systemd) = crate::install::normalize_absolute(systemd_dir)
        && path_is_dir(&abs_systemd)
    {
        for unit in BLUETOOTH_SYSTEMD_UNITS {
            let target = bluetooth_systemd_dropin_path(&abs_systemd, unit);
            let expected = enabled.then(|| render_bluetooth_systemd_dropin(&target));
            writeln!(
                out,
                "  systemd drop-in ({unit}): {} ({})",
                target.display(),
                describe_file_state(&target, expected.as_deref(), false)
            )?;
        }
    }

    let snap = inspect_bluetooth_runtime(paths.bluetooth, path_is_dir(paths.systemd_runtime_dir), bluetooth);
    let usb_active = snap.usb_entries.iter().filter(|e| e.is_active()).count();
    let usb_blocked = snap.usb_entries.len() - usb_active;
    let rfkill_unblocked = snap.rfkill_entries.iter().filter(|e| !e.blocked).count();
    let rfkill_blocked = snap.rfkill_entries.len() - rfkill_unblocked;
    let rproc_active = snap.remoteproc_entries.iter().filter(|e| e.is_active()).count();
    let rproc_offline = snap.remoteproc_entries.len() - rproc_active;
    let runtime_state = if snap.active_services.is_empty()
        && usb_active == 0
        && rfkill_unblocked == 0
        && rproc_active == 0
        && snap.up_hci_adapters.is_empty()
        && snap.loaded_modules.is_empty()
        && snap.inspection_errors.is_empty()
    {
        "blocked"
    } else {
        "active/unblocked"
    };
    writeln!(
        out,
        "  runtime: {runtime_state} (services active={}, usb authorized={usb_active}/deauthorized={usb_blocked}, rfkill unblocked={rfkill_unblocked}/blocked={rfkill_blocked}, remoteproc active={rproc_active}/offline={rproc_offline}, hci up={}/{}, modules loaded={})",
        snap.active_services.len(),
        snap.up_hci_adapters.len(),
        snap.hci_adapters.len(),
        snap.loaded_modules.len()
    )?;
    for err in &snap.inspection_errors {
        writeln!(out, "  inspection error: {err}")?;
    }
    Ok(())
}

fn print_managed_files_status_with(
    cfg: &GuardConfig,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(out, "\n=== Managed UniFi OS Integration Files ===")?;
    print_console_csp_status(cfg, paths, out)?;
    print_console_badge_status(cfg, paths, controls.nginx, out)?;
    print_uidb_status(cfg, paths, controls.nginx, out)?;
    print_systemd_log_filters_status(cfg, paths, controls.systemd, out)?;
    print_syslog_ng_status(cfg, paths, controls.syslog_ng, out)?;
    print_bluetooth_block_status(cfg, paths, controls.bluetooth, out)?;
    match load_ledger(paths.state_path) {
        Ok(ledger) => {
            writeln!(
                out,
                "state ledger ({}): {} UniFi resource(s), {} host file(s)",
                paths.state_path.display(),
                ledger.resources.len(),
                ledger.host_files.len()
            )?;
            if let Ok(untracked) = scan_untracked_host_files(paths, &ledger)
                && !untracked.is_empty()
            {
                writeln!(
                    out,
                    "WARNING: {} untracked host file(s) matching picket-unifi-guard prefix:",
                    untracked.len()
                )?;
                for item in untracked {
                    writeln!(out, "  {}", item.path)?;
                }
            }
        }
        Err(err) => {
            writeln!(
                out,
                "state ledger ({}): unreadable ({err:#})",
                paths.state_path.display()
            )?;
        }
    }
    Ok(())
}

pub fn print_managed_files_status(
    cfg: &GuardConfig,
    state_path: &Path,
    out: &mut impl Write,
) -> io::Result<()> {
    with_system_controls(|controls| {
        print_managed_files_status_with(cfg, ManagedFilePaths::for_state(state_path), controls, out)
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::check::{ManagedFileCheckState, check_and_repair_managed_files_with};
    use crate::config::parse_config_str;

    /// Only a file with the guard's header, or one its ledger names, may be replaced.
    #[test]
    fn a_foreign_host_file_is_not_replaced() {
        let target = Path::new("/run/x.conf");
        let check = |text: Option<&str>, ledger: Option<&StateLedger>| {
            ensure_safe_to_overwrite(target, text, "file", ledger)
        };
        check(None, None).unwrap();
        check(Some(&format!("{MANAGED_HEADER}\nx\n")), None).unwrap();
        check(Some(&format!("{JS_MANAGED_HEADER}\nx\n")), None).unwrap();
        check(Some("server {}\n"), None).unwrap_err();
        check(Some(&format!("server {{}}\n{MANAGED_HEADER}\n")), None).unwrap_err();
        let tracking = |path: &str| {
            let mut ledger = StateLedger::new(ManagedOwner::Guard);
            ledger.record_host_file(TrackedHostFile {
                logical_key: path.into(),
                path: path.into(),
                sha256: String::new(),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            ledger
        };
        check(Some("server {}\n"), Some(&tracking("/run/other.conf"))).unwrap_err();
        check(Some("server {}\n"), Some(&tracking("/run/x.conf"))).unwrap();
    }

    struct FakeNginx {
        running: bool,
        version: Result<(u32, u32, u32), String>,
        sub_filter: Result<bool, String>,
        test_ok: bool,
        reload_ok: bool,
        listening: Cell<bool>,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeNginx {
        fn healthy(running: bool) -> Self {
            Self {
                running,
                version: Ok((1, 30, 7)),
                sub_filter: Ok(true),
                test_ok: true,
                reload_ok: true,
                listening: Cell::new(true),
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

        fn supports_sub_filter(&self) -> Result<bool> {
            self.calls.borrow_mut().push("sub_filter");
            match &self.sub_filter {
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
                self.listening.set(true);
                Ok(())
            } else {
                bail!("simulated nginx -s reload failure")
            }
        }

        fn listens_on(&self, _port: u16) -> Result<bool> {
            Ok(self.listening.get())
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

    struct NoopBluetooth;

    impl BluetoothControl for NoopBluetooth {
        fn active_services(&self) -> Result<Vec<String>> {
            Ok(Vec::new())
        }

        fn stop_service(&self, _unit: &str) -> Result<()> {
            Ok(())
        }

        fn reload_udev_rules(&self) -> Result<()> {
            Ok(())
        }

        fn unload_module(&self, _module: &str) -> Result<()> {
            Ok(())
        }

        fn is_hci_up(&self, _hci: &str) -> Result<bool> {
            Ok(false)
        }

        fn bring_hci_down(&self, _hci: &str) -> Result<()> {
            Ok(())
        }
    }

    struct FakeBluetooth {
        active_services: RefCell<Vec<String>>,
        up_hcis: RefCell<BTreeSet<String>>,
        udev_reload_ok: bool,
        calls: RefCell<Vec<String>>,
        proc_modules_path: Option<PathBuf>,
    }

    impl FakeBluetooth {
        fn new() -> Self {
            Self {
                active_services: RefCell::new(Vec::new()),
                up_hcis: RefCell::new(BTreeSet::new()),
                udev_reload_ok: true,
                calls: RefCell::new(Vec::new()),
                proc_modules_path: None,
            }
        }
    }

    impl BluetoothControl for FakeBluetooth {
        fn active_services(&self) -> Result<Vec<String>> {
            Ok(self.active_services.borrow().clone())
        }

        fn stop_service(&self, unit: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("stop:{unit}"));
            self.active_services.borrow_mut().retain(|u| u != unit);
            Ok(())
        }

        fn reload_udev_rules(&self) -> Result<()> {
            self.calls.borrow_mut().push("udev-reload".to_string());
            if self.udev_reload_ok {
                Ok(())
            } else {
                bail!("simulated udevadm control --reload-rules failure")
            }
        }

        fn unload_module(&self, module: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("rmmod:{module}"));
            if let Some(ref proc_path) = self.proc_modules_path
                && let Ok(text) = fs::read_to_string(proc_path)
            {
                let remaining: String = text
                    .lines()
                    .filter(|l| l.split_whitespace().next() != Some(module))
                    .map(|l| format!("{l}\n"))
                    .collect();
                fs::write(proc_path, remaining).unwrap();
            }
            Ok(())
        }

        fn is_hci_up(&self, hci: &str) -> Result<bool> {
            Ok(self.up_hcis.borrow().contains(hci))
        }

        fn bring_hci_down(&self, hci: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("hci-down:{hci}"));
            self.up_hcis.borrow_mut().remove(hci);
            Ok(())
        }
    }

    struct TestEnv {
        _tmp: tempfile::TempDir,
        http_dir: PathBuf,
        badge_js: PathBuf,
        public_status: PathBuf,
        overrides_dir: PathBuf,
        uidb_seed: PathBuf,
        uidb_mirror: PathBuf,
        systemd_dir: PathBuf,
        syslog_dir: PathBuf,
        etc_systemd_dir: PathBuf,
        modprobe_dir: PathBuf,
        udev_rules_dir: PathBuf,
        sys_usb_dir: PathBuf,
        sys_btusb_unbind: PathBuf,
        sys_bt_class: PathBuf,
        sys_rfkill_dir: PathBuf,
        sys_remoteproc_dir: PathBuf,
        proc_modules: PathBuf,
        state_path: PathBuf,
    }

    impl TestEnv {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let http_dir = tmp.path().join("unifi-core/config/http");
            let badge_js = tmp.path().join("guard/console-badge.js");
            let public_status = tmp.path().join("run/picket-unifi-guard/public-status.json");
            let overrides_dir = tmp.path().join("unifi-core/config/overrides");
            let uidb_seed = tmp.path().join("unifi-core/uidb.json");
            let uidb_mirror = tmp.path().join("guard/uidb.json");
            let systemd_dir = tmp.path().join("run/systemd/system");
            let syslog_dir = tmp.path().join("etc/syslog-ng/conf.d");
            let etc_systemd_dir = tmp.path().join("etc/systemd/system");
            let modprobe_dir = tmp.path().join("etc/modprobe.d");
            let udev_rules_dir = tmp.path().join("etc/udev/rules.d");
            let sys_usb_dir = tmp.path().join("sys/bus/usb/devices");
            let sys_btusb_unbind = tmp.path().join("sys/bus/usb/drivers/btusb/unbind");
            let sys_bt_class = tmp.path().join("sys/class/bluetooth");
            let sys_rfkill_dir = tmp.path().join("sys/class/rfkill");
            let sys_remoteproc_dir = tmp.path().join("sys/class/remoteproc");
            let proc_modules = tmp.path().join("proc/modules");
            let state_path = tmp.path().join("guard/unifi-state.json");
            fs::create_dir_all(&http_dir).unwrap();
            fs::create_dir_all(&systemd_dir).unwrap();
            fs::create_dir_all(&syslog_dir).unwrap();
            Self {
                _tmp: tmp,
                http_dir,
                badge_js,
                public_status,
                overrides_dir,
                uidb_seed,
                uidb_mirror,
                systemd_dir,
                syslog_dir,
                etc_systemd_dir,
                modprobe_dir,
                udev_rules_dir,
                sys_usb_dir,
                sys_btusb_unbind,
                sys_bt_class,
                sys_rfkill_dir,
                sys_remoteproc_dir,
                proc_modules,
                state_path,
            }
        }

        fn enable_bluetooth_host_dirs(&self) {
            fs::create_dir_all(&self.etc_systemd_dir).unwrap();
            fs::create_dir_all(&self.modprobe_dir).unwrap();
            fs::create_dir_all(&self.udev_rules_dir).unwrap();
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
                badge_js_path: &self.badge_js,
                public_status_path: &self.public_status,
                unifi_core_overrides_dir: &self.overrides_dir,
                uidb_seed_path: &self.uidb_seed,
                systemd_runtime_dir: &self.systemd_dir,
                syslog_ng_conf_d: &self.syslog_dir,
                bluetooth: BluetoothPaths {
                    modprobe_dir: &self.modprobe_dir,
                    udev_rules_dir: &self.udev_rules_dir,
                    sys_bus_usb_devices: &self.sys_usb_dir,
                    sys_usb_btusb_unbind: &self.sys_btusb_unbind,
                    sys_class_bluetooth: &self.sys_bt_class,
                    sys_class_rfkill: &self.sys_rfkill_dir,
                    sys_class_remoteproc: &self.sys_remoteproc_dir,
                    proc_modules: &self.proc_modules,
                },
                systemd_dir: None,
                state_path: &self.state_path,
                config: None,
            }
        }

        fn paths_with_etc_systemd(&self) -> ManagedFilePaths<'_> {
            ManagedFilePaths {
                systemd_dir: Some(&self.etc_systemd_dir),
                ..self.paths()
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
    fn uninstall_names_what_the_guard_set_up_in_unifi() {
        use picket_unifi::ledger::{ResourceKind, TrackedResource};

        let mut ledger = StateLedger::new(ManagedOwner::Guard);
        assert_eq!(left_in_unifi_warning(&ledger, Role::Gateway), None);

        // Neither keeps `uninstall` from succeeding: it refuses only for NAT rules and groups.
        ledger.record_resource(TrackedResource {
            logical_key: "wan_sla".into(),
            kind: ResourceKind::WanSla,
            unifi_id: "sla-1".into(),
            name: None,
            site: None,
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        let sla = left_in_unifi_warning(&ledger, Role::Gateway).unwrap();
        assert!(sla.contains("1 tracked UniFi controller resource(s)"), "{sla}");
        assert!(sla.contains("'picket-unifi-guard unprovision-unifi'"), "{sla}");

        ledger.resources.clear();
        ledger.prior.ntp = Some(picket_unifi::api::NtpSetting::default());
        let ntp = left_in_unifi_warning(&ledger, Role::Gateway).unwrap();
        assert!(ntp.contains("a prior NTP setting"), "{ntp}");
        assert!(ntp.contains("unprovision-unifi --restore-ntp"), "{ntp}");

        // The command refuses to run with the access point's role.
        assert!(!ntp.contains("role"), "{ntp}");
        let ap = left_in_unifi_warning(&ledger, Role::Ap).unwrap();
        assert!(ap.contains(r#"set "role": "gateway" again and run"#), "{ap}");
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };

        // First apply writes all 10 managed files (including Bluetooth modprobe + udev) and reloads each daemon once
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
        assert_eq!(summary.changed_paths.len(), 10);
        assert_eq!(
            *nginx.calls.borrow(),
            vec!["version", "sub_filter", "test", "reload"]
        );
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
        assert_eq!(*nginx.calls.borrow(), vec!["version", "sub_filter"]);
        assert_eq!(*systemd.calls.borrow(), vec!["version"]);
        assert!(syslog_ng.calls.borrow().is_empty());

        // Remove cleans up all 10 managed integration files and empty drop-in/overrides dirs,
        // while preserving the mirror file in the guard data directory.
        nginx.calls.borrow_mut().clear();
        systemd.calls.borrow_mut().clear();
        syslog_ng.calls.borrow_mut().clear();
        let removed = remove_managed_files_with(env.paths(), &controls).unwrap();
        assert_eq!(removed.removed_paths.len(), 10);
        assert!(removed.nginx_reloaded);
        assert!(removed.systemd_reloaded);
        assert!(removed.syslog_ng_reloaded);
        assert_eq!(*nginx.calls.borrow(), vec!["test", "reload"]);
        assert_eq!(*systemd.calls.borrow(), vec!["daemon-reload"]);
        assert_eq!(*syslog_ng.calls.borrow(), vec!["test", "reload"]);
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.badge_js.try_exists().unwrap());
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.badge_js.try_exists().unwrap());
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

        // unifi-core ExecStartPre: `apply-files --http-only --no-reload` writes all nginx files
        // and the console badge script without touching systemd/syslog-ng or reloading nginx.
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
        assert_eq!(pre_start.changed_paths.len(), 4);
        assert!(!pre_start.nginx_reloaded);
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(env.badge_js.try_exists().unwrap());
        assert!(uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert_eq!(*nginx.calls.borrow(), vec!["version", "sub_filter"]);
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
        let res = verify_managed_files_with(&cfg, env.paths(), &controls);
        assert!(res.failures.iter().any(|f| f.contains("unmanaged")));

        // Removing managed files must leave unmanaged production.yaml untouched
        remove_managed_files_with(env.paths(), &controls).unwrap();
        assert_eq!(fs::read_to_string(&yaml_path).unwrap(), custom);

        // When disabled, verify must not complain about unmanaged production.yaml
        let mut disabled = cfg;
        disabled.uidb_loopback.enabled = false;
        disabled.console_csp.enabled = false;
        disabled.console_badge.enabled = false;
        disabled.log_filters.systemd = false;
        disabled.log_filters.syslog_ng = false;
        disabled.bluetooth_block.enabled = false;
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
    fn every_kind_of_host_file_is_written_tracked_kept_when_edited_and_removed() {
        let env = TestEnv::new();
        let content = format!("{MANAGED_HEADER}\nmanaged\n");
        let nginx = |is_config| HostFileKind::Nginx {
            http_config_dir: &env.http_dir,
            skip_writes_not_running: false,
            is_config,
        };
        let dropin = env.systemd_dir.join("kind.service.d/kind.conf");
        let script = env.http_dir.join("new-dir/kind.js");
        for (target, kind, lifecycle) in [
            (
                env.syslog_dir.join("kind.conf"),
                HostFileKind::Plain,
                FileLifecycle::Persistent,
            ),
            (
                env.http_dir.join("kind.conf"),
                nginx(true),
                FileLifecycle::Persistent,
            ),
            (script.clone(), nginx(false), FileLifecycle::Persistent),
            (
                dropin.clone(),
                HostFileKind::SystemdDropin,
                FileLifecycle::Runtime,
            ),
            (
                dropin.clone(),
                HostFileKind::SystemdDropin,
                FileLifecycle::Persistent,
            ),
        ] {
            let is_nginx_config = matches!(kind, HostFileKind::Nginx { is_config: true, .. });
            let apply = |desired, ledger: &StateLedger| {
                let mut batch = ReconcileBatch::new();
                let spec = HostFileSpec {
                    logical_key: "test:kind",
                    target: &target,
                    desired,
                    label: "test file",
                    lifecycle,
                    kind,
                };
                apply_host_file(&spec, Some(ledger), &mut batch).map(|()| batch)
            };
            let mut ledger = StateLedger::new(ManagedOwner::Guard);

            let written = apply(Some(&content), &ledger).unwrap();
            assert_eq!(fs::read_to_string(&target).unwrap(), content);
            assert_eq!(written.written, std::slice::from_ref(&target));
            assert_eq!(written.nginx_config_changed, is_nginx_config);
            assert_eq!(written.upserts[0].lifecycle, lifecycle);
            let created: &[_] = if target == dropin {
                &[dropin.parent().unwrap().to_path_buf()]
            } else {
                &[]
            };
            assert_eq!(written.created_dirs, created);
            ledger.record_host_file(written.upserts[0].clone());

            let unchanged = apply(Some(&content), &ledger).unwrap();
            assert!(unchanged.backups.is_empty() && unchanged.written.is_empty());
            assert!(!unchanged.nginx_config_changed);
            assert_eq!(unchanged.upserts, written.upserts);

            // An edited file is neither deleted while tracked nor overwritten once untracked.
            fs::write(&target, "# admin\n").unwrap();
            let refused = apply(None, &ledger).unwrap();
            assert!(refused.removed.is_empty() && refused.removed_ledger_paths.is_empty());
            assert!(refused.refused_errors[0].contains("externally modified tracked test file"));
            let err = apply(Some(&content), &StateLedger::new(ManagedOwner::Guard))
                .err()
                .unwrap();
            assert!(format!("{err:#}").contains("unmanaged test file"), "{err:#}");
            assert_eq!(fs::read_to_string(&target).unwrap(), "# admin\n");

            fs::write(&target, &content).unwrap();
            let removed = apply(None, &ledger).unwrap();
            assert!(!target.try_exists().unwrap());
            assert_eq!(removed.removed, std::slice::from_ref(&target));
            assert_eq!(removed.backups[0].prev.as_deref(), Some(content.as_str()));
            assert_eq!(removed.nginx_config_changed, is_nginx_config);
            // Only a drop-in's directory goes with it.
            assert_eq!(target.parent().unwrap().try_exists().unwrap(), target != dropin);

            let missing = apply(None, &ledger).unwrap();
            assert!(missing.backups.is_empty() && missing.removed.is_empty());
            assert_eq!(missing.removed_ledger_paths, removed.removed_ledger_paths);
        }
    }

    #[test]
    fn nginx_files_are_not_written_while_nginx_is_stopped_or_without_its_config_directory() {
        let env = TestEnv::new();
        let absent = env.http_dir.join("absent");
        for (is_config, target) in [(true, absent.join("a.conf")), (false, absent.join("js/a.js"))] {
            for skip_writes_not_running in [true, false] {
                let mut batch = ReconcileBatch::new();
                let spec = HostFileSpec {
                    logical_key: "test:nginx",
                    target: &target,
                    desired: Some("new"),
                    label: "test file",
                    lifecycle: FileLifecycle::Persistent,
                    kind: HostFileKind::Nginx {
                        http_config_dir: &absent,
                        skip_writes_not_running,
                        is_config,
                    },
                };
                match apply_host_file(&spec, None, &mut batch) {
                    Ok(()) => assert!(skip_writes_not_running),
                    Err(err) => {
                        assert!(!skip_writes_not_running);
                        assert!(format!("{err:#}").contains("HTTP config directory does not exist"));
                    }
                }
                assert!(batch.upserts.is_empty() && batch.backups.is_empty());
                assert!(!absent.try_exists().unwrap());
            }
        }
    }

    #[test]
    fn dropin_rollback_restores_removed_files_and_keeps_directories_it_did_not_create() {
        let env = TestEnv::new();
        let state = &env.state_path;
        let reconcile = |enabled, systemd: &FakeSystemd| {
            let mut summary = ApplyFilesSummary::default();
            reconcile_systemd_log_filters(enabled, &env.systemd_dir, systemd, true, state, &mut summary)
        };
        let ok = FakeSystemd::healthy(257);
        let mut bad = FakeSystemd::healthy(257);
        bad.reload_ok = false;
        let existing_dir = env.systemd_dir.join("mcagent.service.d");
        fs::create_dir(&existing_dir).unwrap();

        reconcile(true, &bad).unwrap_err();
        assert!(existing_dir.try_exists().unwrap());
        assert!(!env.systemd_dir.join("linkcheck.service.d").try_exists().unwrap());

        reconcile(true, &ok).unwrap();
        reconcile(false, &bad).unwrap_err();
        for (unit, content) in SYSTEMD_LOGFILTER_UNITS {
            let target = systemd_logfilter_path(&env.systemd_dir, unit);
            assert_eq!(fs::read_to_string(target).unwrap(), content);
        }
    }

    #[test]
    fn rolls_back_both_nginx_files_on_test_or_reload_failure_and_rejects_old_nginx() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let cfg_v1 = env.default_cfg();
        let mut cfg_v2 = env.default_cfg();
        cfg_v2.console_csp.report_only = true;
        cfg_v2.console_badge.hide_remote_access_notice = false;
        cfg_v2.uidb_loopback.listen_port = 11441;

        let ok_nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let ok_controls = ManagedFileControls {
            nginx: &ok_nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };

        // Fresh install failing nginx -t rolls back ALL nginx/badge files and skips production.yaml
        let mut bad_test = FakeNginx::healthy(true);
        bad_test.test_ok = false;
        let bad_test_controls = ManagedFileControls {
            nginx: &bad_test,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.badge_js.try_exists().unwrap());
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
        let v1_ui = fs::read_to_string(ui_nginx_config_path(&env.http_dir)).unwrap();
        let v1_js = fs::read_to_string(&env.badge_js).unwrap();
        let v1_uidb = fs::read_to_string(uidb_nginx_config_path(&env.http_dir)).unwrap();

        // Update v1 -> v2 failing nginx -s reload restores ALL v1 files verbatim
        let mut bad_reload = FakeNginx::healthy(true);
        bad_reload.reload_ok = false;
        let bad_reload_controls = ManagedFileControls {
            nginx: &bad_reload,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            fs::read_to_string(ui_nginx_config_path(&env.http_dir)).unwrap(),
            v1_ui
        );
        assert_eq!(fs::read_to_string(&env.badge_js).unwrap(), v1_js);
        assert_eq!(
            fs::read_to_string(uidb_nginx_config_path(&env.http_dir)).unwrap(),
            v1_uidb
        );

        // Removal failing nginx -s reload restores all files
        assert!(remove_managed_files_with(env.paths(), &bad_reload_controls).is_err());
        assert_eq!(
            fs::read_to_string(csp_config_path(&env.http_dir)).unwrap(),
            v1_csp
        );
        assert_eq!(
            fs::read_to_string(ui_nginx_config_path(&env.http_dir)).unwrap(),
            v1_ui
        );
        assert_eq!(fs::read_to_string(&env.badge_js).unwrap(), v1_js);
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
        cfg.console_badge.enabled = false;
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.badge_js.try_exists().unwrap());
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let stopped_controls = ManagedFileControls {
            nginx: &stopped,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };

        // Before apply: reports every missing managed file + missing mirror
        let missing = verify_managed_files_with(&cfg, env.paths(), &running_controls).failures;
        assert!(missing.iter().any(|f| f.contains("console CSP config missing")));
        assert!(
            missing
                .iter()
                .any(|f| f.contains("console badge nginx config missing"))
        );
        assert!(missing.iter().any(|f| f.contains("console badge script missing")));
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
        let stopped_fails = verify_managed_files_with(&cfg, env.paths(), &stopped_controls).failures;
        assert_eq!(stopped_fails.len(), 1);
        assert!(stopped_fails[0].contains("nginx is not running"));

        // Drift in syslog-ng and mcagent drop-in is caught
        fs::write(syslog_ng_filter_path(&env.syslog_dir), "# edited\n").unwrap();
        fs::write(
            systemd_logfilter_path(&env.systemd_dir, "mcagent.service"),
            "# edited\n",
        )
        .unwrap();
        let drifted = verify_managed_files_with(&cfg, env.paths(), &running_controls).failures;
        assert_eq!(drifted.len(), 2);
        assert!(drifted.iter().any(|f| f.contains("syslog-ng log filter drifted")));
        assert!(drifted.iter().any(|f| f.contains("systemd log filter drifted")));

        // Disabling everything reports 6 unmodified stale files as failures and 2 externally
        // modified stale files as alert-only warnings.
        let mut disabled = cfg;
        disabled.console_csp.enabled = false;
        disabled.console_badge.enabled = false;
        disabled.uidb_loopback.enabled = false;
        disabled.log_filters.systemd = false;
        disabled.log_filters.syslog_ng = false;
        let stale = verify_managed_files_with(&disabled, env.paths(), &running_controls);
        assert_eq!(stale.failures.len(), 6);
        assert_eq!(stale.warnings.len(), 2);
        assert!(stale.failures.iter().all(|f| f.contains("stale")));
        assert!(stale.warnings.iter().all(|w| w.contains("modified externally")));
    }

    #[test]
    fn renders_console_badge_nginx_and_js_with_and_without_vendor_auth() {
        let env = TestEnv::new();
        let mut cfg = env.default_cfg();

        // Without vendor auth.conf: omits /picket-guard/status.json
        let without_auth = render_console_ui_nginx_conf(&cfg, env.paths());
        assert!(without_auth.starts_with(MANAGED_HEADER));
        assert!(without_auth.contains("sub_filter '</body></html>'"));
        assert!(without_auth.contains("location = /picket-guard/badge.js"));
        assert!(without_auth.contains("location = /picket-guard/public.json"));
        assert!(!without_auth.contains("location = /picket-guard/status.json"));
        assert!(!without_auth.contains("{{"));

        // With vendor auth.conf and configured status_file: emits authenticated status endpoint
        let vendor_dir = env._tmp.path().join("vendor-http");
        fs::create_dir_all(&vendor_dir).unwrap();
        fs::write(
            vendor_dir.join("auth.conf"),
            "auth_request /internal/auth/public-api;\n",
        )
        .unwrap();
        let mut paths = env.paths();
        paths.csp.vendor_http_dir = Some(&vendor_dir);

        let with_auth = render_console_ui_nginx_conf(&cfg, paths);
        assert!(with_auth.contains("location = /picket-guard/status.json"));
        assert!(with_auth.contains(&format!("include {}/auth.conf;", vendor_dir.display())));
        assert!(with_auth.contains("alias /run/picket-health/picket-unifi-guard.json;"));
        assert!(!with_auth.contains("{{"));

        // With status_file = None: omits /picket-guard/status.json even if auth.conf exists
        cfg.check.status_file = None;
        let no_status_file = render_console_ui_nginx_conf(&cfg, paths);
        assert!(!no_status_file.contains("location = /picket-guard/status.json"));

        // JS template substitutes hide_remote_access_notice cleanly
        let js_hide = render_console_badge_js(&ConsoleBadgeConfig {
            enabled: true,
            hide_remote_access_notice: true,
            picket_ui_url: None,
        });
        assert!(js_hide.contains("const HIDE_REMOTE_ACCESS_NOTICE = true;"));
        assert!(!js_hide.contains("{{"));

        let js_show = render_console_badge_js(&ConsoleBadgeConfig {
            enabled: true,
            hide_remote_access_notice: false,
            picket_ui_url: None,
        });
        assert!(js_show.contains("const HIDE_REMOTE_ACCESS_NOTICE = false;"));
        assert!(!js_show.contains("{{"));
    }

    #[test]
    fn skips_console_badge_without_sub_filter_and_avoids_reload_on_js_only_change() {
        let env = TestEnv::new();
        let mut cfg = env.default_cfg();
        cfg.console_csp.enabled = false;
        cfg.uidb_loopback.enabled = false;
        cfg.log_filters.systemd = false;
        cfg.log_filters.syslog_ng = false;

        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);

        // Initial apply with http_sub_module writes nginx snippet + badge JS and reloads nginx
        let ok_nginx = FakeNginx::healthy(true);
        let ok_controls = ManagedFileControls {
            nginx: &ok_nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let first = apply_managed_files_with(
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
        assert!(first.nginx_reloaded);
        assert!(!first.badge_skipped_unsupported);
        assert!(ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(env.badge_js.try_exists().unwrap());

        // Toggling hide_remote_access_notice updates only console-badge.js without reloading nginx
        ok_nginx.calls.borrow_mut().clear();
        cfg.console_badge.hide_remote_access_notice = false;
        let js_only = apply_managed_files_with(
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
        assert_eq!(js_only.changed_paths, vec![env.badge_js.clone()]);
        assert!(!js_only.nginx_reloaded);
        assert_eq!(*ok_nginx.calls.borrow(), vec!["sub_filter"]);
        assert!(
            fs::read_to_string(&env.badge_js)
                .unwrap()
                .contains("const HIDE_REMOTE_ACCESS_NOTICE = false;")
        );

        // When nginx lacks http_sub_module, badge is skipped and stale files are cleaned up
        let mut no_sub = FakeNginx::healthy(true);
        no_sub.sub_filter = Ok(false);
        let no_sub_controls = ManagedFileControls {
            nginx: &no_sub,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let skipped = apply_managed_files_with(
            &cfg,
            env.paths(),
            &no_sub_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(skipped.badge_skipped_unsupported);
        assert!(skipped.nginx_reloaded);
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.badge_js.try_exists().unwrap());
        assert!(verify_managed_files_with(&cfg, env.paths(), &no_sub_controls).is_empty());

        // When `nginx -V` errors, console badge must fail open without blocking CSP or UIDB
        env.write_seed(r#"{"devices":[]}"#);
        let mut all_cfg = env.default_cfg();
        all_cfg.log_filters.systemd = false;
        all_cfg.log_filters.syslog_ng = false;
        let mut err_sub = FakeNginx::healthy(true);
        err_sub.sub_filter = Err("simulated nginx -V failure".to_string());
        let err_sub_controls = ManagedFileControls {
            nginx: &err_sub,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let fail_open = apply_managed_files_with(
            &all_cfg,
            env.paths(),
            &err_sub_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(fail_open.badge_skipped_unsupported);
        assert!(fail_open.nginx_reloaded);
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!env.badge_js.try_exists().unwrap());
        // Verification must match the fail-open skipped state instead of turning it into drift
        assert!(verify_managed_files_with(&all_cfg, env.paths(), &err_sub_controls).is_empty());

        // A badge script read/write error (e.g., directory at badge_js_path) must not block CSP/UIDB
        // whether console_badge is enabled or disabled.
        fs::remove_file(csp_config_path(&env.http_dir)).unwrap();
        fs::remove_file(uidb_nginx_config_path(&env.http_dir)).unwrap();
        fs::create_dir_all(&env.badge_js).unwrap();
        let bad_js_enabled = apply_managed_files_with(
            &all_cfg,
            env.paths(),
            &ok_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(bad_js_enabled.nginx_reloaded);
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());

        let mut bad_js_disabled_cfg = all_cfg.clone();
        bad_js_disabled_cfg.console_badge.enabled = false;
        fs::remove_file(csp_config_path(&env.http_dir)).unwrap();
        fs::remove_file(uidb_nginx_config_path(&env.http_dir)).unwrap();
        apply_managed_files_with(
            &bad_js_disabled_cfg,
            env.paths(),
            &ok_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert!(uidb_nginx_config_path(&env.http_dir).try_exists().unwrap());
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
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

    #[test]
    fn managed_files_status_stops_on_write_error_before_subsequent_probes() {
        struct FailWriter(ErrorKind);
        impl Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "write failed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let env = TestEnv::new();
        let cfg = parse_config_str("{}").unwrap();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(254);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };

        let mut broken = FailWriter(ErrorKind::BrokenPipe);
        let err = print_managed_files_status_with(&cfg, env.paths(), &controls, &mut broken).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        assert!(
            nginx.calls.borrow().is_empty(),
            "must stop before invoking nginx probes after BrokenPipe"
        );

        let mut denied = FailWriter(ErrorKind::PermissionDenied);
        let err = print_managed_files_status_with(&cfg, env.paths(), &controls, &mut denied).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn host_file_ledger_retires_renamed_files_refuses_modified_and_alerts_on_untracked() {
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };

        // 1. Apply records all 10 host files in unifi-state.json with persistent vs runtime lifecycle.
        apply_managed_files_with(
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
        let ledger = load_ledger(&env.state_path).unwrap();
        assert_eq!(ledger.host_files.len(), 10);
        assert_eq!(
            ledger
                .host_files
                .iter()
                .filter(|f| f.lifecycle == FileLifecycle::Runtime)
                .count(),
            2
        );

        // 2. Simulate an upgrade retiring an old tracked nginx snippet: matching hash is deleted
        // automatically on reconcile; externally modified retired file is refused and alerted.
        let retired_ok = env.http_dir.join("shared-runnable-picket-legacy.conf");
        let retired_mod = env.http_dir.join("shared-runnable-picket-custom.conf");
        fs::write(&retired_ok, "# old ok\n").unwrap();
        fs::write(&retired_mod, "# admin edited\n").unwrap();
        crate::state::update_ledger(&env.state_path, |l| {
            l.record_host_file(make_tracked_host_file(
                "nginx:legacy_ok",
                &retired_ok,
                "# old ok\n",
                FileLifecycle::Persistent,
            ));
            l.record_host_file(make_tracked_host_file(
                "nginx:legacy_mod",
                &retired_mod,
                "# original before admin edit\n",
                FileLifecycle::Persistent,
            ));
            Ok(())
        })
        .unwrap();

        let err = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: true,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("externally modified"));
        assert!(
            !retired_ok.try_exists().unwrap(),
            "matching retired file must be removed"
        );
        assert!(
            retired_mod.try_exists().unwrap(),
            "externally modified retired file must stay"
        );

        // Remove the externally modified retired entry to continue testing normal removal.
        fs::remove_file(&retired_mod).unwrap();
        crate::state::update_ledger(&env.state_path, |l| {
            let _ = l.remove_host_file(&retired_mod.to_string_lossy());
            Ok(())
        })
        .unwrap();

        // 3. Externally modifying a tracked CSP file prevents blind deletion on remove-files,
        // while missing runtime drop-ins (e.g. after reboot) clear cleanly from the ledger.
        let csp_path = csp_config_path(&env.http_dir);
        fs::write(&csp_path, "# custom admin edit\n").unwrap();
        fs::remove_file(systemd_logfilter_path(&env.systemd_dir, "mcagent.service")).unwrap();

        let remove_err = remove_managed_files_with(env.paths(), &controls).unwrap_err();
        assert!(format!("{remove_err:#}").contains("externally modified"));
        assert!(
            csp_path.try_exists().unwrap(),
            "modified CSP file must not be blindly deleted"
        );
        assert!(!ui_nginx_config_path(&env.http_dir).try_exists().unwrap());
        let after_remove = load_ledger(&env.state_path).unwrap();
        assert_eq!(after_remove.host_files.len(), 1);
        assert_eq!(after_remove.host_files[0].logical_key, KEY_NGINX_CSP);

        // 4. Pass 2: untracked prefixed files (e.g. after wiped state) are detected without auto-delete,
        // and removed only via explicit opt-in cleanup.
        let orphan_nginx = env.http_dir.join("shared-runnable-picket-orphan.conf");
        let orphan_syslog = env.syslog_dir.join("00-picket-unifi-guard-old.conf");
        fs::write(&orphan_nginx, "# stale\n").unwrap();
        fs::write(&orphan_syslog, "# stale\n").unwrap();

        let mut disabled = cfg;
        disabled.console_csp.enabled = false;
        disabled.console_badge.enabled = false;
        disabled.uidb_loopback.enabled = false;
        disabled.log_filters.systemd = false;
        disabled.log_filters.syslog_ng = false;
        disabled.bluetooth_block.enabled = false;

        let verify = verify_managed_files_with(&disabled, env.paths(), &controls);
        assert!(
            verify.failures.is_empty(),
            "alert-only findings must not fail check: {:?}",
            verify.failures
        );
        assert!(
            verify
                .warnings
                .iter()
                .any(|f| f.contains("shared-runnable-picket-orphan.conf"))
        );
        assert!(
            verify
                .warnings
                .iter()
                .any(|f| f.contains("00-picket-unifi-guard-old.conf"))
        );
        assert!(verify.warnings.iter().any(|f| f.contains("modified externally")));

        // Dry-run cleanup preserves untracked files; opt-in cleanup deletes only untracked files
        // and leaves the tracked externally modified CSP file untouched.
        let preview = cleanup_untracked_host_files_with(env.paths(), &controls, true).unwrap();
        assert_eq!(preview.len(), 2);
        assert!(orphan_nginx.try_exists().unwrap());

        let deleted = cleanup_untracked_host_files_with(env.paths(), &controls, false).unwrap();
        assert_eq!(deleted.len(), 2);
        assert!(!orphan_nginx.try_exists().unwrap());
        assert!(!orphan_syslog.try_exists().unwrap());
        assert!(
            csp_path.try_exists().unwrap(),
            "tracked file must not be touched by orphan cleanup"
        );
    }

    #[test]
    fn corrupt_ledger_does_not_block_desired_host_files_and_untracked_custom_file_is_not_overwritten() {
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };

        // 1. Corrupt unifi-state.json must not prevent apply-files from writing Console CSP/badge
        //    (e.g. after unifi-core pre-start wipes /data/unifi-core/config/http/) and must not
        //    overwrite the unreadable ledger file — nor authorize deleting disabled files.
        let bad_ledger = "{corrupt json";
        fs::create_dir_all(env.state_path.parent().unwrap()).unwrap();
        fs::write(&env.state_path, bad_ledger).unwrap();
        let admin_syslog = syslog_ng_filter_path(&env.syslog_dir);
        fs::write(&admin_syslog, "# admin custom syslog-ng filter\n").unwrap();
        let mut partial_cfg = cfg.clone();
        partial_cfg.log_filters.syslog_ng = false;
        apply_managed_files_with(
            &partial_cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: false,
                http_only: false,
            },
        )
        .unwrap();
        assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        assert_eq!(fs::read_to_string(&env.state_path).unwrap(), bad_ledger);
        assert!(
            admin_syslog.try_exists().unwrap(),
            "corrupt ledger must never authorize deleting disabled host files"
        );
        fs::remove_file(&admin_syslog).unwrap();

        // 2. An untracked admin-authored file without our managed header must not be overwritten.
        fs::remove_file(&env.state_path).unwrap();
        let csp_path = csp_config_path(&env.http_dir);
        let custom_csp = "# admin custom csp\nadd_header Content-Security-Policy \"default-src 'self'\";\n";
        fs::write(&csp_path, custom_csp).unwrap();
        let err = apply_managed_files_with(
            &cfg,
            env.paths(),
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: false,
                http_only: true,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("unmanaged"), "{err:#}");
        assert_eq!(fs::read_to_string(&csp_path).unwrap(), custom_csp);
    }

    #[test]
    fn relative_systemd_dir_matches_absolute_tracked_units_during_orphan_cleanup() {
        let env = TestEnv::new();
        let unit_dir = env._tmp.path().join("units");
        fs::create_dir_all(&unit_dir).unwrap();
        let tracked_unit = unit_dir.join("picket-unifi-guard.service");
        let orphan_unit = unit_dir.join("picket-unifi-guard-old.service");
        fs::write(&tracked_unit, "[Unit]\nDescription=tracked\n").unwrap();
        fs::write(&orphan_unit, "[Unit]\nDescription=orphan\n").unwrap();

        let abs_tracked = crate::install::normalize_absolute(&tracked_unit).unwrap();
        crate::state::update_ledger(&env.state_path, |l| {
            l.record_host_file(TrackedHostFile {
                logical_key: "systemd_unit:guard".into(),
                path: abs_tracked.to_string_lossy().into_owned(),
                sha256: sha256_hex(b"[Unit]\nDescription=tracked\n"),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();

        // Build a path with redundant `./` and `../` segments (equivalent to a relative/unnormalized
        // CLI argument) and verify cleanup excludes the tracked unit while removing only the orphan.
        let unnormalized_dir = unit_dir.join(".").join("..").join("units");
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let mut paths = env.paths();
        paths.systemd_dir = Some(&unnormalized_dir);

        let removed = cleanup_untracked_host_files_with(paths, &controls, false).unwrap();
        assert_eq!(removed.len(), 1);
        assert!(tracked_unit.try_exists().unwrap(), "tracked unit must remain");
        assert!(!orphan_unit.try_exists().unwrap(), "orphan unit must be removed");
    }

    #[test]
    fn orphan_cleanup_keeps_the_units_of_an_installed_guard_whose_ledger_was_cleared() {
        let env = TestEnv::new();
        let unit_dir = &env.etc_systemd_dir;
        let own = [
            unit_dir.join("picket-unifi-guard.service"),
            unit_dir.join("picket-unifi-guard-files.service"),
            unit_dir.join("picket-unifi-guard-check.service"),
            unit_dir.join("picket-unifi-guard-check.timer"),
            unit_dir.join("picket-unifi-guard-watch.service"),
            unit_dir.join("unifi-core.service.d/picket-unifi-guard-files.conf"),
        ];
        fs::create_dir_all(unit_dir.join("unifi-core.service.d")).unwrap();
        for path in &own {
            fs::write(path, "[Unit]\n").unwrap();
        }
        let wants = unit_dir.join("sysinit.target.wants");
        fs::create_dir_all(&wants).unwrap();
        let link = wants.join("picket-unifi-guard.service");
        std::os::unix::fs::symlink(&own[0], &link).unwrap();
        let orphan = unit_dir.join("picket-unifi-guard-old.service");
        fs::write(&orphan, "[Unit]\n").unwrap();

        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let paths = env.paths_with_etc_systemd();

        let warnings = verify_managed_files_with(&env.default_cfg(), paths, &controls).warnings;
        for path in &own {
            let path = path.to_str().unwrap();
            let about: Vec<_> = warnings.iter().filter(|w| w.contains(path)).collect();
            assert_eq!(about.len(), 1, "{warnings:?}");
            assert!(
                about[0].contains("'picket-unifi-guard install' again"),
                "{about:?}"
            );
            assert!(!about[0].contains("cleanup-orphans"), "{about:?}");
        }

        let removed = cleanup_untracked_host_files_with(paths, &controls, false).unwrap();
        assert_eq!(removed.len(), 1);
        assert!(!orphan.try_exists().unwrap());
        for path in &own {
            assert!(path.try_exists().unwrap(), "{} must remain", path.display());
        }

        // `uninstall` disables the units. What it could not remove without the ledger is left over.
        fs::remove_file(&link).unwrap();
        let removed = cleanup_untracked_host_files_with(paths, &controls, false).unwrap();
        assert_eq!(removed.len(), own.len());
        for path in &own {
            assert!(!path.try_exists().unwrap(), "{} must be gone", path.display());
        }
    }

    #[test]
    fn a_uidb_port_of_another_process_is_refused_and_leaves_the_other_files_in_place() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let other_process = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut cfg = env.default_cfg();
        cfg.uidb_loopback.listen_port = other_process.local_addr().unwrap().port();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let site = uidb_nginx_config_path(&env.http_dir);
        let apply = |http_only: bool| {
            let opts = ApplyFilesOptions {
                dry_run: false,
                reload: !http_only,
                http_only,
            };
            apply_managed_files_with(&cfg, env.paths(), &controls, opts)
        };

        for http_only in [true, false] {
            nginx.listening.set(false);
            let err = format!("{:#}", apply(http_only).unwrap_err());
            assert!(err.contains("already used by another process"), "{err}");
            assert!(!site.try_exists().unwrap());
            assert!(!uidb_override_path(&env.overrides_dir).try_exists().unwrap());
            assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        }

        // The listener is nginx's own: unifi-core's pre-start wipes the site file while nginx runs.
        nginx.listening.set(true);
        apply(true).unwrap();
        assert!(site.try_exists().unwrap());
    }

    #[test]
    fn check_reports_a_uidb_site_that_nginx_does_not_serve_and_a_repair_reloads_nginx() {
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
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let opts = ApplyFilesOptions {
            dry_run: false,
            reload: true,
            http_only: false,
        };
        apply_managed_files_with(&cfg, env.paths(), &controls, opts).unwrap();

        nginx.listening.set(false);
        let failures = verify_managed_files_with(&cfg, env.paths(), &controls).failures;
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains("nginx does not listen on 127.0.0.1:11440"),
            "{failures:?}"
        );

        // The files are unchanged, but nginx has to read them again.
        let mut summary = ApplyFilesSummary::default();
        reconcile_nginx_files(
            Some(&cfg.console_csp),
            Some(&cfg),
            Some(&cfg.uidb_loopback),
            env.paths(),
            &nginx,
            true,
            &mut summary,
        )
        .unwrap();
        assert!(summary.nginx_reloaded);
        assert!(summary.changed_paths.is_empty());
        assert!(verify_managed_files_with(&cfg, env.paths(), &controls).is_empty());
    }

    #[test]
    fn an_older_config_does_not_remove_the_files_of_a_newer_one() {
        let env = TestEnv::new();
        env.enable_bluetooth_host_dirs();
        let config_path = env.http_dir.join("egress.json");
        let read = |block: bool| {
            let json = format!(
                r#"{{"bluetooth_block": {{"enabled": {block}}}, "console_csp": {{"enabled": {block}}}, "uidb_loopback": {{"enabled": false}}}}"#
            );
            fs::write(&config_path, json).unwrap();
            crate::config::load_config(&config_path).unwrap()
        };
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let bluetooth = FakeBluetooth::new();
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &bluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let paths = |cfg| ManagedFilePaths {
            config: Some((&config_path, cfg)),
            ..env.paths_with_etc_systemd()
        };
        let opts = ApplyFilesOptions {
            dry_run: false,
            reload: true,
            http_only: false,
        };
        let files = [
            udev_bluetooth_path(&env.udev_rules_dir),
            modprobe_bluetooth_path(&env.modprobe_dir),
            bluetooth_systemd_dropin_path(&env.etc_systemd_dir, "bluetooth.service"),
            csp_config_path(&env.http_dir),
        ];
        let present = || files.iter().filter(|f| f.try_exists().unwrap()).count();

        // Another command applies the new configuration while this one hangs with the old one.
        let old = read(false);
        let new = read(true);
        apply_managed_files_with(&new, paths(&new), &controls, opts).unwrap();
        assert_eq!(present(), files.len());

        let err = apply_managed_files_with(&old, paths(&old), &controls, opts).unwrap_err();
        assert!(format!("{err:#}").contains("changed since"), "{err:#}");
        let mut state = ManagedFileCheckState::default();
        check_and_repair_managed_files_with(&old, true, paths(&old), &controls, &mut state);
        assert!(!state.repaired);
        assert!(
            state.rule_failures.iter().any(|f| f.contains("changed since")),
            "{:?}",
            state.rule_failures
        );
        assert_eq!(present(), files.len());

        // The same when it changed while a part waited for the lock of the ledger.
        let mut summary = ApplyFilesSummary::default();
        reconcile_bluetooth_block(false, paths(&old), &controls, true, &mut summary).unwrap_err();
        reconcile_nginx_files(None, None, None, paths(&old), &nginx, true, &mut summary).unwrap_err();
        let service = vec!["bluetooth.service".to_string()];
        bluetooth.active_services.replace(service.clone());
        reconcile_bluetooth_block(true, paths(&old), &controls, true, &mut summary).unwrap_err();
        assert_eq!(*bluetooth.active_services.borrow(), service);
        assert_eq!(present(), files.len());

        let old = read(false);
        apply_managed_files_with(&old, paths(&old), &controls, opts).unwrap();
        assert_eq!(present(), 0);
    }

    #[test]
    fn bluetooth_block_applies_verifies_is_idempotent_and_removes_cleanly() {
        let env = TestEnv::new();
        env.enable_bluetooth_host_dirs();
        env.write_seed(r#"{"devices":[]}"#);

        // Create fake USB root hub (must stay authorized) + pure USB Bluetooth device 1-1.
        let usb_hub = env.sys_usb_dir.join("usb1");
        fs::create_dir_all(&usb_hub).unwrap();
        fs::write(usb_hub.join("bDeviceClass"), "09\n").unwrap();
        fs::write(usb_hub.join("bDeviceSubClass"), "00\n").unwrap();
        fs::write(usb_hub.join("bDeviceProtocol"), "01\n").unwrap();
        fs::write(usb_hub.join("authorized"), "1\n").unwrap();

        let usb_bt = env.sys_usb_dir.join("1-1");
        fs::create_dir_all(&usb_bt).unwrap();
        fs::write(usb_bt.join("bDeviceClass"), "e0\n").unwrap();
        fs::write(usb_bt.join("bDeviceSubClass"), "01\n").unwrap();
        fs::write(usb_bt.join("bDeviceProtocol"), "01\n").unwrap();
        fs::write(usb_bt.join("authorized"), "1\n").unwrap();

        let rf_bt = env.sys_rfkill_dir.join("rfkill0");
        fs::create_dir_all(&rf_bt).unwrap();
        fs::write(rf_bt.join("type"), "bluetooth\n").unwrap();
        fs::write(rf_bt.join("soft"), "0\n").unwrap();

        fs::create_dir_all(env.sys_bt_class.join("hci0")).unwrap();
        fs::create_dir_all(env.proc_modules.parent().unwrap()).unwrap();
        fs::write(
            &env.proc_modules,
            "hci_uart 100 0 - Live 0x0\nbluetooth 200 1 hci_uart, Live 0x0\n",
        )
        .unwrap();

        let mut cfg = env.default_cfg();
        cfg.console_csp.enabled = false;
        cfg.console_badge.enabled = false;
        cfg.uidb_loopback.enabled = false;
        cfg.log_filters.systemd = false;
        cfg.log_filters.syslog_ng = false;
        cfg.bluetooth_block.enabled = true;

        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let mut bluetooth = FakeBluetooth::new();
        bluetooth.proc_modules_path = Some(env.proc_modules.clone());
        bluetooth
            .active_services
            .borrow_mut()
            .push("bluetooth-controller@hci0.service".to_string());
        bluetooth.up_hcis.borrow_mut().insert("hci0".to_string());

        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &bluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let paths = env.paths_with_etc_systemd();

        // --http-only must not touch Bluetooth files or live runtime state.
        let http_only = apply_managed_files_with(
            &cfg,
            paths,
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: true,
            },
        )
        .unwrap();
        assert!(http_only.changed_paths.is_empty());
        assert!(!modprobe_bluetooth_path(&env.modprobe_dir).try_exists().unwrap());
        assert_eq!(fs::read_to_string(usb_bt.join("authorized")).unwrap().trim(), "1");

        // Full apply writes 7 Bluetooth block files (modprobe + udev + 5 systemd drop-ins),
        // reloads udev + systemd, and blocks runtime.
        let first = apply_managed_files_with(
            &cfg,
            paths,
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert_eq!(first.changed_paths.len(), 7);
        assert!(first.udev_reloaded);
        assert!(first.systemd_reloaded);
        assert_eq!(
            first.bluetooth_enforced.services_stopped,
            vec!["bluetooth-controller@hci0.service"]
        );
        assert_eq!(first.bluetooth_enforced.rfkill_blocked, vec!["rfkill0"]);
        assert_eq!(first.bluetooth_enforced.usb_deauthorized, vec!["1-1"]);
        assert_eq!(first.bluetooth_enforced.hci_downed, vec!["hci0"]);
        assert_eq!(
            first.bluetooth_enforced.modules_unloaded,
            vec!["hci_uart", "bluetooth"]
        );
        assert_eq!(
            fs::read_to_string(usb_hub.join("authorized")).unwrap().trim(),
            "1"
        );
        assert_eq!(fs::read_to_string(usb_bt.join("authorized")).unwrap().trim(), "0");
        assert_eq!(fs::read_to_string(rf_bt.join("soft")).unwrap().trim(), "1");

        // Verify passes cleanly and status shows blocked runtime.
        let verify_ok = verify_managed_files_with(&cfg, paths, &controls);
        assert!(verify_ok.is_empty(), "{verify_ok:?}");
        let mut status_buf = Vec::new();
        print_managed_files_status_with(&cfg, paths, &controls, &mut status_buf).unwrap();
        let status_text = String::from_utf8(status_buf).unwrap();
        assert!(
            status_text.contains("bluetooth_block (enabled):"),
            "{status_text}"
        );
        assert!(status_text.contains("runtime: blocked"), "{status_text}");

        // Second apply is completely idempotent (0 writes, 0 reloads, 0 runtime changes).
        systemd.calls.borrow_mut().clear();
        bluetooth.calls.borrow_mut().clear();
        let second = apply_managed_files_with(
            &cfg,
            paths,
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
        assert!(!second.udev_reloaded);
        assert!(!second.systemd_reloaded);
        assert_eq!(second.bluetooth_enforced, BluetoothEnforceSummary::default());
        assert!(systemd.calls.borrow().is_empty());
        assert!(bluetooth.calls.borrow().is_empty());

        // Disabling bluetooth_block removes all 7 managed files and empty drop-in dirs cleanly.
        cfg.bluetooth_block.enabled = false;
        let removed = apply_managed_files_with(
            &cfg,
            paths,
            &controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap();
        assert_eq!(removed.removed_paths.len(), 7);
        assert!(removed.udev_reloaded);
        assert!(removed.systemd_reloaded);
        assert!(!modprobe_bluetooth_path(&env.modprobe_dir).try_exists().unwrap());
        assert!(!udev_bluetooth_path(&env.udev_rules_dir).try_exists().unwrap());
        for unit in BLUETOOTH_SYSTEMD_UNITS {
            assert!(
                !bluetooth_systemd_dropin_path(&env.etc_systemd_dir, unit)
                    .try_exists()
                    .unwrap()
            );
            assert!(
                !env.etc_systemd_dir
                    .join(format!("{unit}.d"))
                    .try_exists()
                    .unwrap()
            );
        }
        assert!(verify_managed_files_with(&cfg, paths, &controls).is_empty());
    }

    /// Files at paths that only another release used, recorded in the ledger.
    #[test]
    fn retired_bluetooth_files_are_removed_unless_edited() {
        for enabled in [true, false] {
            let env = TestEnv::new();
            env.enable_bluetooth_host_dirs();
            let mut cfg = env.default_cfg();
            cfg.console_csp.enabled = false;
            cfg.console_badge.enabled = false;
            cfg.uidb_loopback.enabled = false;
            cfg.log_filters.systemd = false;
            cfg.log_filters.syslog_ng = false;
            cfg.bluetooth_block.enabled = enabled;
            let nginx = FakeNginx::healthy(true);
            let syslog_ng = FakeSyslogNg::healthy(true);
            let systemd = FakeSystemd::healthy(257);
            let mut bluetooth = FakeBluetooth::new();
            let paths = env.paths_with_etc_systemd();
            let options = ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            };

            let unit_dir = env.etc_systemd_dir.join("old-bluetooth.service.d");
            fs::create_dir_all(&unit_dir).unwrap();
            let old = [
                ("bluetooth_modprobe:old", env.modprobe_dir.join("old-name.conf")),
                ("bluetooth_udev:old", env.udev_rules_dir.join("old-name.rules")),
                ("bluetooth_systemd:old", unit_dir.join("old-name.conf")),
            ];
            let edited = env.modprobe_dir.join("old-edited.conf");
            fs::write(&edited, "# edited by an admin\n").unwrap();
            crate::state::update_ledger(&env.state_path, |l| {
                for (key, path) in &old {
                    fs::write(path, "# old\n").unwrap();
                    l.record_host_file(make_tracked_host_file(
                        *key,
                        path,
                        "# old\n",
                        FileLifecycle::Persistent,
                    ));
                }
                l.record_host_file(make_tracked_host_file(
                    "bluetooth_modprobe:edited",
                    &edited,
                    "# as written\n",
                    FileLifecycle::Persistent,
                ));
                Ok(())
            })
            .unwrap();

            // A failed udev reload puts the old rules back.
            bluetooth.udev_reload_ok = false;
            let controls = ManagedFileControls {
                nginx: &nginx,
                systemd: &systemd,
                syslog_ng: &syslog_ng,
                bluetooth: &bluetooth,
                guard_chains: &GuardChainScan::default,
            };
            apply_managed_files_with(&cfg, paths, &controls, options).unwrap_err();
            assert_eq!(fs::read_to_string(&old[1].1).unwrap(), "# old\n");

            bluetooth.udev_reload_ok = true;
            let controls = ManagedFileControls {
                nginx: &nginx,
                systemd: &systemd,
                syslog_ng: &syslog_ng,
                bluetooth: &bluetooth,
                guard_chains: &GuardChainScan::default,
            };
            let err = apply_managed_files_with(&cfg, paths, &controls, options).unwrap_err();
            assert!(format!("{err:#}").contains("externally modified"), "{err:#}");
            for (_, path) in &old {
                assert!(!path.try_exists().unwrap(), "{}", path.display());
            }
            assert!(!unit_dir.try_exists().unwrap());
            assert_eq!(fs::read_to_string(&edited).unwrap(), "# edited by an admin\n");
            let verify = verify_managed_files_with(&cfg, paths, &controls);
            assert!(
                !verify.failures.iter().any(|f| f.contains("stale tracked file")),
                "{:?}",
                verify.failures
            );
        }
    }

    #[test]
    fn bluetooth_block_rolls_back_on_reload_failure_guards_unmanaged_and_cleans_orphans() {
        let env = TestEnv::new();
        env.enable_bluetooth_host_dirs();
        let mut cfg = env.default_cfg();
        cfg.console_csp.enabled = false;
        cfg.console_badge.enabled = false;
        cfg.uidb_loopback.enabled = false;
        cfg.log_filters.systemd = false;
        cfg.log_filters.syslog_ng = false;
        cfg.bluetooth_block.enabled = true;

        let nginx = FakeNginx::healthy(true);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let paths = env.paths_with_etc_systemd();

        // Failing udev reload rolls back the udev rules file.
        let mut bad_udev_bt = FakeBluetooth::new();
        bad_udev_bt.udev_reload_ok = false;
        let ok_systemd = FakeSystemd::healthy(257);
        let bad_udev_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &ok_systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &bad_udev_bt,
            guard_chains: &GuardChainScan::default,
        };
        let err = apply_managed_files_with(
            &cfg,
            paths,
            &bad_udev_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("udev rules reload failed"), "{err:#}");
        assert!(!udev_bluetooth_path(&env.udev_rules_dir).try_exists().unwrap());

        // Failing systemd daemon-reload rolls back newly created drop-in files and dirs.
        let _ = remove_managed_files_with(
            paths,
            &ManagedFileControls {
                nginx: &nginx,
                systemd: &ok_systemd,
                syslog_ng: &syslog_ng,
                bluetooth: &NoopBluetooth,
                guard_chains: &GuardChainScan::default,
            },
        )
        .unwrap();
        let mut bad_systemd = FakeSystemd::healthy(257);
        bad_systemd.reload_ok = false;
        let bad_systemd_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &bad_systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let err = apply_managed_files_with(
            &cfg,
            paths,
            &bad_systemd_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("daemon-reload failed"), "{err:#}");
        for unit in BLUETOOTH_SYSTEMD_UNITS {
            assert!(
                !env.etc_systemd_dir
                    .join(format!("{unit}.d"))
                    .try_exists()
                    .unwrap()
            );
        }

        // Unmanaged file without managed header is refused and untouched.
        let _ = remove_managed_files_with(
            paths,
            &ManagedFileControls {
                nginx: &nginx,
                systemd: &ok_systemd,
                syslog_ng: &syslog_ng,
                bluetooth: &NoopBluetooth,
                guard_chains: &GuardChainScan::default,
            },
        )
        .unwrap();
        let modprobe_path = modprobe_bluetooth_path(&env.modprobe_dir);
        fs::write(&modprobe_path, "# custom admin file\nblacklist btusb\n").unwrap();
        let ok_bt = FakeBluetooth::new();
        let ok_controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &ok_systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &ok_bt,
            guard_chains: &GuardChainScan::default,
        };
        let err = apply_managed_files_with(
            &cfg,
            paths,
            &ok_controls,
            ApplyFilesOptions {
                dry_run: false,
                reload: true,
                http_only: false,
            },
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("unmanaged"), "{err:#}");
        assert_eq!(
            fs::read_to_string(&modprobe_path).unwrap(),
            "# custom admin file\nblacklist btusb\n"
        );
        fs::remove_file(&modprobe_path).unwrap();

        // Untracked prefixed orphans in modprobe.d, udev/rules.d, and systemd drop-in dir are
        // surfaced by Pass 2 scan and removed with udev + systemd reload by cleanup-orphans.
        let _ = remove_managed_files_with(paths, &ok_controls).unwrap();
        let orphan_modprobe = env.modprobe_dir.join("picket-unifi-guard-old-bt.conf");
        let orphan_udev = env.udev_rules_dir.join("90-picket-unifi-guard-old-bt.rules");
        let orphan_dropin_dir = env.etc_systemd_dir.join("bluetooth.service.d");
        let orphan_dropin = orphan_dropin_dir.join("picket-unifi-guard-old-bt.conf");
        fs::create_dir_all(&orphan_dropin_dir).unwrap();
        fs::write(&orphan_modprobe, "# old\n").unwrap();
        fs::write(&orphan_udev, "# old\n").unwrap();
        fs::write(&orphan_dropin, "# old\n").unwrap();

        ok_systemd.calls.borrow_mut().clear();
        ok_bt.calls.borrow_mut().clear();
        let removed = cleanup_untracked_host_files_with(paths, &ok_controls, false).unwrap();
        assert_eq!(removed.len(), 3, "{removed:?}");
        assert!(!orphan_modprobe.try_exists().unwrap());
        assert!(!orphan_udev.try_exists().unwrap());
        assert!(!orphan_dropin.try_exists().unwrap());
        assert!(!orphan_dropin_dir.try_exists().unwrap());
        assert!(ok_bt.calls.borrow().iter().any(|c| c == "udev-reload"));
        assert!(ok_systemd.calls.borrow().contains(&"daemon-reload"));
    }

    #[test]
    fn ap_role_leaves_files_alone_until_gateway_units_and_chains_are_gone() {
        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let ap_cfg = parse_config_str(r#"{"role":"ap"}"#).unwrap();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let chains = RefCell::new(Vec::new());
        let scan_errors = RefCell::new(Vec::new());
        let scans = Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            GuardChainScan {
                loaded: chains.borrow().clone(),
                errors: scan_errors.borrow().clone(),
            }
        };
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &scan,
        };
        let apply = ApplyFilesOptions {
            dry_run: false,
            reload: true,
            http_only: false,
        };
        // `apply-files`, its dry run and `check` with and without `--repair` all give `reason` and
        // leave every tracked file in place.
        let assert_blocked = |reason: &str| {
            let ledger = fs::read(&env.state_path).unwrap();
            let http_only = ApplyFilesOptions {
                http_only: true,
                ..apply
            };
            for result in [
                apply_managed_files_with(&ap_cfg, env.paths(), &controls, apply),
                apply_managed_files_with(&ap_cfg, env.paths(), &controls, http_only),
                repair_managed_files_with(&ap_cfg, env.paths(), &controls, apply),
            ] {
                let msg = format!("{:#}", result.unwrap_err());
                assert!(msg.contains("refusing to apply role=ap files"), "{msg}");
                assert!(msg.contains(reason), "{msg}");
            }
            let refusal = ap_retirement_dry_run(env.paths(), &controls, apply).unwrap_err();
            assert!(refusal.contains(reason), "{refusal}");
            let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
            assert!(report.failures[0].contains(reason), "{:?}", report.failures);
            // `check --repair` decides on one scan, so a later one that finds less cannot let it
            // repair, and gives the reason once.
            scans.set(0);
            let mut state = ManagedFileCheckState::default();
            check_and_repair_managed_files_with(&ap_cfg, true, env.paths(), &controls, &mut state);
            assert_eq!(scans.get(), 1);
            assert!(!state.repaired);
            let given = state.rule_failures.iter().filter(|f| f.contains(reason));
            assert_eq!(given.count(), 1, "{:?}", state.rule_failures);
            assert_eq!(fs::read(&env.state_path).unwrap(), ledger);
            assert!(csp_config_path(&env.http_dir).try_exists().unwrap());
        };

        // A role=gateway install, then only the role changes.
        apply_managed_files_with(&env.default_cfg(), env.paths(), &controls, apply).unwrap();
        let unit = env.state_path.with_file_name("picket-unifi-guard.service");
        fs::write(&unit, "[Unit]\n").unwrap();
        crate::state::update_ledger(&env.state_path, |l| {
            l.record_host_file(TrackedHostFile {
                logical_key: "systemd_unit:guard".to_string(),
                path: unit.to_string_lossy().into_owned(),
                sha256: sha256_hex(b"[Unit]\n"),
                lifecycle: FileLifecycle::Persistent,
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();
        assert_blocked("run 'picket-unifi-guard install'");
        chains.borrow_mut().push("IPv4 *raw PICKET-EGRESS".to_string());
        assert_blocked("run 'picket-unifi-guard uninstall'");
        // Chains found count even if part of the search failed.
        scan_errors.borrow_mut().push("ip6tables-save failed".to_string());
        assert_blocked("IPv4 *raw PICKET-EGRESS");
        chains.borrow_mut().clear();

        // An edited unit is kept, also by `install`: it warns, and so does a failed search. The
        // tracked files are retired.
        fs::write(&unit, "[Unit]\n# edited\n").unwrap();
        apply_managed_files_with(&ap_cfg, env.paths(), &controls, apply).unwrap();
        assert!(!csp_config_path(&env.http_dir).try_exists().unwrap());
        assert_eq!(fs::read_to_string(&unit).unwrap(), "[Unit]\n# edited\n");
        let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        for warning in [
            "picket-unifi-guard.service because it was modified",
            "ip6tables-save failed",
        ] {
            assert!(
                report.warnings.iter().any(|w| w.contains(warning)),
                "{:?}",
                report.warnings
            );
        }
    }

    #[test]
    fn ap_role_retires_tracked_gateway_files_or_refuses_live_gateway_state() {
        use picket_unifi::ledger::{ResourceKind, TrackedResource};

        let env = TestEnv::new();
        env.write_seed(r#"{"devices":[]}"#);
        let gateway_cfg = env.default_cfg();
        let ap_cfg = parse_config_str(r#"{"role":"ap"}"#).unwrap();
        let nginx = FakeNginx::healthy(true);
        let systemd = FakeSystemd::healthy(257);
        let syslog_ng = FakeSyslogNg::healthy(true);
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &NoopBluetooth,
            guard_chains: &GuardChainScan::default,
        };
        let apply = ApplyFilesOptions {
            dry_run: false,
            reload: true,
            http_only: false,
        };
        let dry_run = ApplyFilesOptions {
            dry_run: true,
            ..apply
        };
        let clear_calls = || {
            nginx.calls.borrow_mut().clear();
            systemd.calls.borrow_mut().clear();
            syslog_ng.calls.borrow_mut().clear();
        };
        let gateway_tracked = || {
            let ledger = load_ledger(&env.state_path).unwrap();
            ledger.obsolete_host_files(&GATEWAY_FILE_SCOPES, &BTreeSet::new())
        };

        // A role=gateway install leaves 8 tracked gateway-only files behind.
        apply_managed_files_with(&gateway_cfg, env.paths(), &controls, apply).unwrap();
        let syslog_filter = syslog_ng_filter_path(&env.syslog_dir);
        let retired = [
            csp_config_path(&env.http_dir),
            ui_nginx_config_path(&env.http_dir),
            env.badge_js.clone(),
            uidb_nginx_config_path(&env.http_dir),
            uidb_override_path(&env.overrides_dir),
            systemd_logfilter_path(&env.systemd_dir, SYSTEMD_LOGFILTER_UNITS[0].0),
            systemd_logfilter_path(&env.systemd_dir, SYSTEMD_LOGFILTER_UNITS[1].0),
        ];
        for path in retired.iter().chain([&syslog_filter]) {
            assert!(path.try_exists().unwrap(), "{}", path.display());
        }
        assert_eq!(gateway_tracked().len(), 8);

        // Controller resources and prior settings only the gateway config can remove: every AP
        // entry point refuses before touching a file or a daemon.
        crate::state::update_ledger(&env.state_path, |l| {
            l.record_resource(TrackedResource {
                logical_key: "nat:backstop:wan1".into(),
                kind: ResourceKind::NatRule,
                unifi_id: "nat-1".into(),
                name: None,
                site: None,
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
            l.prior.wan_slas.insert("wan-1".into(), String::new());
            Ok(())
        })
        .unwrap();
        clear_calls();
        for result in [
            apply_managed_files_with(&ap_cfg, env.paths(), &controls, apply),
            repair_managed_files_with(&ap_cfg, env.paths(), &controls, apply),
        ] {
            let msg = format!("{:#}", result.unwrap_err());
            assert!(msg.contains("refusing to apply role=ap files"), "{msg}");
            assert!(msg.contains("1 tracked UniFi controller resource(s)"), "{msg}");
            assert!(msg.contains("prior WAN SLA settings"), "{msg}");
            assert!(msg.contains("unprovision-unifi"), "{msg}");
        }
        let refusal = ap_retirement_dry_run(env.paths(), &controls, apply).unwrap_err();
        assert!(refusal.contains("unprovision-unifi"), "{refusal}");
        let previewed = apply_managed_files_with(&ap_cfg, env.paths(), &controls, dry_run).unwrap();
        assert!(previewed.dry_run);
        let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
        assert!(
            report.failures.iter().any(|f| f.contains("unprovision-unifi")),
            "{:?}",
            report.failures
        );
        for path in retired.iter().chain([&syslog_filter]) {
            assert!(path.try_exists().unwrap(), "{}", path.display());
        }
        assert_eq!(gateway_tracked().len(), 8);
        assert!(nginx.calls.borrow().is_empty());
        assert!(systemd.calls.borrow().is_empty());
        assert!(syslog_ng.calls.borrow().is_empty());

        // Once unprovisioned (released resources belong to the administrator), the tracked gateway
        // files are stale on role=ap and apply retires them; an externally modified one is kept.
        crate::state::update_ledger(&env.state_path, |l| {
            for resource in &mut l.resources {
                resource.released = true;
            }
            l.prior.wan_slas.clear();
            Ok(())
        })
        .unwrap();
        fs::write(&syslog_filter, "# admin edit\n").unwrap();
        let untracked = env.http_dir.join("site-picket-admin.conf");
        fs::write(&untracked, "# admin file\n").unwrap();
        let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
        assert_eq!(report.failures.len(), retired.len(), "{:?}", report.failures);
        assert!(report.failures.iter().all(|f| f.contains("stale tracked file")));

        // The dry run lists exactly the tracked files apply would remove, and the modified one.
        let planned = ap_retirement_dry_run(env.paths(), &controls, apply).unwrap();
        assert_eq!(planned.len(), retired.len() + 1, "{planned:?}");
        for path in &retired {
            let needle = format!("would remove {})", path.display());
            assert!(planned.iter().any(|l| l.contains(&needle)), "{planned:?}");
        }
        let needle = format!("{} (would keep it)", syslog_filter.display());
        assert!(planned.iter().any(|l| l.contains(&needle)), "{planned:?}");
        let http_only = ApplyFilesOptions {
            http_only: true,
            ..apply
        };
        assert_eq!(
            ap_retirement_dry_run(env.paths(), &controls, http_only)
                .unwrap()
                .len(),
            4
        );
        let previewed = apply_managed_files_with(&ap_cfg, env.paths(), &controls, dry_run).unwrap();
        assert!(previewed.dry_run);
        assert!(retired.iter().all(|p| p.try_exists().unwrap()));

        clear_calls();
        let err = apply_managed_files_with(&ap_cfg, env.paths(), &controls, apply).unwrap_err();
        assert!(format!("{err:#}").contains("externally modified"), "{err:#}");
        for path in &retired {
            assert!(!path.try_exists().unwrap(), "{}", path.display());
        }
        assert!(syslog_filter.try_exists().unwrap());
        assert!(untracked.try_exists().unwrap());
        assert_eq!(*nginx.calls.borrow(), vec!["test", "reload"]);
        assert_eq!(*systemd.calls.borrow(), vec!["daemon-reload"]);
        assert!(syslog_ng.calls.borrow().is_empty());
        assert_eq!(gateway_tracked().len(), 1);
        let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        assert!(
            report.warnings.iter().any(|w| w.contains("modified externally")),
            "{:?}",
            report.warnings
        );

        // `check --repair` treats the kept file as an alert, and a rerun changes nothing else.
        clear_calls();
        let repaired = repair_managed_files_with(&ap_cfg, env.paths(), &controls, apply).unwrap();
        assert_eq!(repaired.refused_removals.len(), 1);
        assert!(repaired.removed_paths.is_empty());
        assert!(nginx.calls.borrow().is_empty());
        assert!(systemd.calls.borrow().is_empty());

        // After the administrator deals with the files, apply forgets them and verify is clean.
        fs::remove_file(&syslog_filter).unwrap();
        fs::remove_file(&untracked).unwrap();
        let summary = apply_managed_files_with(&ap_cfg, env.paths(), &controls, apply).unwrap();
        assert!(summary.removed_paths.is_empty());
        assert!(gateway_tracked().is_empty());
        assert!(
            ap_retirement_dry_run(env.paths(), &controls, apply)
                .unwrap()
                .is_empty()
        );
        let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
        assert!(report.is_empty(), "{report:?}");

        // An unreadable ledger cannot rule out gateway state: role=ap fails closed.
        fs::write(&env.state_path, "not json").unwrap();
        let err = apply_managed_files_with(&ap_cfg, env.paths(), &controls, apply).unwrap_err();
        assert!(format!("{err:#}").contains(AP_LEDGER_UNREADABLE), "{err:#}");
        assert!(ap_retirement_dry_run(env.paths(), &controls, apply).is_err());
        let report = verify_managed_files_with(&ap_cfg, env.paths(), &controls);
        assert!(
            report.failures.iter().any(|f| f == AP_LEDGER_UNREADABLE),
            "{report:?}"
        );
    }
}
