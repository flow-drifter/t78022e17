// First, so that its `eprintln!` replaces the standard one in the modules after it.
#[macro_use]
mod stderr;

mod bluetooth;
mod boots;
mod check;
mod command;
mod config;
mod csp;
mod fail_fast;
mod files;
mod install;
mod iptables;
mod new_ids;
mod state;
mod unifi;
mod update;
mod version;
mod watch;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};

use crate::check::{
    BACKSTOP_SNAT_WAIT_ATTEMPTS, REBOOT_ONCE, clear_stale_default_status, format_probe_outcome_line,
    remove_public_status_file, run_check, run_check_ap, run_probe_connect, settle_backstop_snat,
    unknown_backstop_coverage_message, wait_backstop_snat_gone, was_monitoring, write_startup_failure_status,
};
use crate::command::limit_run;
use crate::config::{
    DEFAULT_BLACKHOLE_IPV4, DEFAULT_CONFIG_PATH, DEFAULT_INSTALL_DIR, DEFAULT_PUBLIC_STATUS_FILE,
    DEFAULT_STATUS_FILE, DEFAULT_SYSTEMD_DIR, DEFAULT_UBNTHAL_SYSTEM_INFO, GuardConfig, Mode, ResolvedUids,
    Role, detect_unifi_model, load_config, parse_probe_target, resolve_uids, set_console_ui_enabled,
    verify_ap_model_supported,
};
use crate::files::{
    ApplyFilesOptions, ManagedFilePaths, apply_managed_files, cleanup_untracked_host_files_with,
    print_managed_files_status, remove_managed_files, with_system_controls,
};
use crate::install::{run_install, run_uninstall};
use crate::iptables::{
    apply_rules, detect_local_gateway_ipv4s, forget_live_converged_snat_targets, format_ip_set,
    nat_exemption_active, print_status, remove_rules,
};
use crate::state::{
    ControllerLock, acquire_controller_lock, forget_snat_targets, load_ledger, retained_snat_targets,
    state_path_for,
};
use crate::unifi::{
    HttpUnifiClient, ProvisionOptions, cleanup_untracked_unifi_resources, provision_unifi, read_api_key,
    refresh_untracked_snat_targets, unprovision_unifi,
};
use crate::update::{Gateway, Paths};
use crate::watch::{DEFAULT_DEBOUNCE_SECS, run_watch};

#[derive(Debug, Parser)]
#[command(
    name = "picket-unifi-guard",
    version = version::release_version(),
    about = "Standalone two-layer egress guard for UniFi OS gateways running Picket."
)]
struct Cli {
    /// Path to egress.json configuration file.
    #[arg(long, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Apply IPv4/IPv6 *raw OUTPUT and IPv4 *nat POSTROUTING firewall rules atomically.
    Apply {
        /// Print rendered iptables-restore rules without applying them.
        #[arg(long)]
        dry_run: bool,
        /// Go back from the basic rules to the full guard, and count boots without a LAN network anew.
        #[arg(long, conflicts_with = "dry_run")]
        reset_boots: bool,
    },
    /// Reconcile add-only UniFi OS integration files (nginx CSP/badge/UIDB, Core override, log filters, Bluetooth block).
    ApplyFiles {
        /// Print rendered integration files without modifying disk or reloading daemons.
        #[arg(long)]
        dry_run: bool,
        /// Write or remove files without reloading nginx, systemd, or syslog-ng.
        #[arg(long)]
        no_reload: bool,
        /// Only reconcile /data/unifi-core/config/http/* files (used by unifi-core ExecStartPre).
        #[arg(long)]
        http_only: bool,
        /// Allow AP role on a UniFi model outside the tested AP allowlist.
        #[arg(long)]
        allow_untested_model: bool,
    },
    /// Remove managed UniFi OS integration files without touching firewall rules.
    RemoveFiles,
    /// Enable or disable UniFi OS console web/nginx injections (status badge and CSP) for troubleshooting.
    ConsoleUi {
        #[command(subcommand)]
        action: ConsoleUiAction,
    },
    /// Remove PICKET-EGRESS* (*raw), PICKET-EGRESS-NAT (*nat), and managed UniFi OS integration files.
    Remove {
        /// Remove PICKET-EGRESS-NAT even if Layer 2 UniFi SNAT backstop rules appear active.
        #[arg(long)]
        force: bool,
    },
    /// Show active chains, counters, and last health check status.
    Status,
    /// Verify firewall chains/hooks, routes, and run the non-Picket outbound leak self-test.
    Check {
        /// Automatically re-apply rules if hook/chain or Layer 2 gateway-IP drift is detected.
        #[arg(long)]
        repair: bool,
        /// Allow AP role on a UniFi model outside the tested AP allowlist.
        #[arg(long)]
        allow_untested_model: bool,
    },
    /// Provision Layer 2 UniFi SNAT backstop, Custom WAN SLA, and NTP via X-API-KEY.
    ProvisionUnifi {
        /// Override backstop.api_key_file from config.
        #[arg(long)]
        api_key_file: Option<PathBuf>,
        /// Print planned API changes without modifying the controller.
        #[arg(long)]
        dry_run: bool,
        /// Only configure Custom WAN SLA and manual NTP; skip SNAT backstop rules.
        #[arg(long)]
        prep_only: bool,
        /// Provision SNAT backstop rules even if PICKET-EGRESS-NAT is not yet active locally.
        #[arg(long)]
        force: bool,
    },
    /// Remove managed UniFi SNAT backstop rules and Custom WAN SLA.
    UnprovisionUnifi {
        /// Override backstop.api_key_file from config.
        #[arg(long)]
        api_key_file: Option<PathBuf>,
        /// Also restore the UniFi NTP setting from before the guard, if it still has the guard's.
        #[arg(long)]
        restore_ntp: bool,
    },
    /// Inspect or remove untracked UniFi resources and local host files matching PicketGuard prefixes.
    CleanupOrphans {
        /// Delete the listed untracked resources/files (default is read-only preview).
        #[arg(long)]
        yes: bool,
        /// Only inspect/clean untracked UniFi controller resources.
        #[arg(long)]
        unifi: bool,
        /// Only inspect/clean untracked local host files.
        #[arg(long)]
        files: bool,
        /// Override backstop.api_key_file from config.
        #[arg(long)]
        api_key_file: Option<PathBuf>,
        /// Target systemd unit directory to scan for untracked guard units/drop-ins.
        #[arg(long, default_value = DEFAULT_SYSTEMD_DIR)]
        systemd_dir: PathBuf,
    },
    /// Watch Linux IPv4 address changes and refresh UniFi's Gateway IPs group in place.
    Watch {
        /// Debounce window in seconds after an IPv4 address event (1-300).
        #[arg(
            long,
            default_value_t = DEFAULT_DEBOUNCE_SECS,
            value_parser = clap::value_parser!(u64).range(1..=300)
        )]
        debounce_secs: u64,
    },
    /// Install binary, default config, and systemd units on the gateway or supported AP.
    Install {
        /// Target installation directory.
        #[arg(long, default_value = DEFAULT_INSTALL_DIR)]
        dir: PathBuf,
        /// Target systemd unit directory.
        #[arg(long, default_value = DEFAULT_SYSTEMD_DIR)]
        systemd_dir: PathBuf,
        /// Write unit files without running systemctl daemon-reload / enable.
        #[arg(long)]
        no_enable: bool,
        /// Deployment role ("gateway" or "ap"). Defaults to the config's role if present, else "gateway".
        #[arg(long)]
        role: Option<String>,
        /// Allow AP role on a UniFi model outside the tested AP allowlist.
        #[arg(long)]
        allow_untested_model: bool,
    },
    /// Disable systemd units, remove health status drop-in, and remove iptables rules.
    Uninstall {
        /// Target systemd unit directory.
        #[arg(long, default_value = DEFAULT_SYSTEMD_DIR)]
        systemd_dir: PathBuf,
        /// Remove PICKET-EGRESS-NAT even if Layer 2 UniFi SNAT backstop rules appear active.
        #[arg(long)]
        force: bool,
    },
    /// Update the installed guard of a gateway to this one, and go back by itself if this one is bad.
    Update {
        /// The new guard, if it isn't this program.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Don't wait for the result, which is in guard-update.json.
        #[arg(long)]
        no_wait: bool,
    },
    /// Judges an update; run by picket-unifi-guard-update.service only.
    #[command(hide = true)]
    JudgeUpdate,
    /// Internal helper invoked with dropped privileges by `check`.
    #[command(hide = true)]
    ProbeConnect {
        #[arg(long)]
        target: String,
        #[arg(long)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Subcommand)]
enum ConsoleUiAction {
    /// Disable console web/nginx injections in egress.json and immediately remove them from nginx.
    Disable {
        /// Only disable console_badge (keep console_csp unchanged).
        #[arg(long, conflicts_with = "csp_only")]
        badge_only: bool,
        /// Only disable console_csp (keep console_badge unchanged).
        #[arg(long, conflicts_with = "badge_only")]
        csp_only: bool,
    },
    /// Enable console web/nginx injections in egress.json and immediately re-apply them to nginx.
    Enable {
        /// Only enable console_badge (keep console_csp unchanged).
        #[arg(long, conflicts_with = "csp_only")]
        badge_only: bool,
        /// Only enable console_csp (keep console_badge unchanged).
        #[arg(long, conflicts_with = "badge_only")]
        csp_only: bool,
    },
}

fn record_failure_if_enabled(
    status_file: Option<&str>,
    write_public: bool,
    mode: Mode,
    blackhole_ipv4: Ipv4Addr,
    msg: &str,
) {
    write_startup_failure_status(
        status_file.map(Path::new),
        write_public,
        mode,
        blackhole_ipv4,
        msg,
    );
}

/// Whether this is an access point, where the guard has no firewall.
fn is_ap(cfg: &Result<GuardConfig>) -> bool {
    cfg.as_ref().is_ok_and(|cfg| cfg.role == Role::Ap)
}

fn cmd_apply(config_path: &Path, dry_run: bool, reset_boots: bool) -> Result<bool> {
    // Before the configuration is read, so that a run that waited doesn't load an older one.
    let _firewall = fail_fast::lock(&state_path_for(config_path));
    let reset = if reset_boots {
        load_config(config_path)
            .and_then(|cfg| boots::reset(config_path, &cfg.lan_interfaces, false))
            .context("the guard may still load its basic rules only")
    } else {
        Ok(())
    };
    let applied = apply_and_clear(config_path, dry_run);
    // Only now, so that writing to a slow disk doesn't hold up the chains.
    if !dry_run
        && !reset_boots
        && load_config(config_path).is_ok_and(|cfg| cfg.role == Role::Gateway)
        && let Err(err) = boots::count(config_path)
    {
        eprintln!("WARNING: cannot count boots without a LAN network: {err:#}");
    }
    applied.and_then(|ok| reset.map(|()| ok))
}

fn apply_and_clear(config_path: &Path, dry_run: bool) -> Result<bool> {
    let cfg = load_config(config_path);
    if is_ap(&cfg) {
        println!("Skipping gateway iptables firewall apply (role=ap).");
        return Ok(true);
    }
    if let Some(basic) = cfg.as_ref().ok().filter(|cfg| cfg.basic) {
        eprintln!("WARNING: {}", boots::message(basic).join(" "));
    }
    let applied = match &cfg {
        Ok(cfg) => apply_firewall(cfg, config_path, dry_run),
        Err(err) => Err(anyhow::anyhow!("apply failed loading config: {err:#}")),
    };
    // Only now, so that it can't hold up the chains, but also when they or the configuration failed:
    // UniFi's network service can't start with such a rule.
    let rules_left = if dry_run {
        Vec::new()
    } else {
        fail_fast::clear_all(true)
    };
    let result = match applied {
        Ok(()) if rules_left.is_empty() => Ok(true),
        Ok(()) => Err(anyhow::anyhow!("apply failed: {}", rules_left.join("; "))),
        Err(err) => {
            for left in &rules_left {
                eprintln!("WARNING: {left}");
            }
            Err(err)
        }
    };
    if !dry_run {
        let default = (
            Some(DEFAULT_STATUS_FILE),
            true,
            Mode::Enforce,
            DEFAULT_BLACKHOLE_IPV4,
        );
        let (status_file, badge, mode, blackhole) = cfg.as_ref().map_or(default, |cfg| {
            (
                cfg.check.status_file.as_deref(),
                cfg.console_badge.enabled,
                cfg.mode,
                cfg.backstop.blackhole_ipv4,
            )
        });
        match &result {
            Ok(_) => {
                if mode == Mode::Enforce && was_monitoring(status_file) {
                    println!("{REBOOT_ONCE}");
                }
                clear_stale_default_status(status_file);
            }
            Err(err) => {
                record_failure_if_enabled(status_file, badge, mode, blackhole, &format!("{err:#}"));
            }
        }
    }
    result
}

fn apply_firewall(cfg: &GuardConfig, config_path: &Path, dry_run: bool) -> Result<()> {
    let uids = resolve_uids(cfg).context("apply failed resolving UIDs")?;
    apply_rules(cfg, &uids, config_path, &state_path_for(config_path), dry_run).context("apply failed")
}

fn cmd_apply_files(
    config_path: &Path,
    dry_run: bool,
    no_reload: bool,
    http_only: bool,
    allow_untested_model: bool,
) -> Result<bool> {
    let cfg = load_config(config_path)?;
    if cfg.role == Role::Ap {
        let _ = verify_ap_model_supported(
            allow_untested_model || cfg.allow_untested_model,
            Path::new(DEFAULT_UBNTHAL_SYSTEM_INFO),
        )?;
    }
    let summary = apply_managed_files(
        &cfg,
        config_path,
        ApplyFilesOptions {
            dry_run,
            reload: !no_reload,
            http_only,
        },
    )?;
    if summary.dry_run {
        return Ok(true);
    }
    if summary.uidb_seeded {
        println!("Seeded uidb mirror at {}.", cfg.uidb_loopback.source_path);
    }
    if summary.uidb_skipped_no_source {
        println!(
            "Skipped uidb loopback (neither {} nor /data/unifi-core/uidb.json exists).",
            cfg.uidb_loopback.source_path
        );
    }
    if summary.nginx_skipped_not_running {
        println!("Skipped managed nginx snippets (nginx is not running).");
    }
    if summary.badge_skipped_unsupported {
        println!("Skipped console status badge (nginx lacks http_sub_module).");
    }
    if summary.systemd_skipped_unsupported {
        println!("Skipped systemd LogFilterPatterns drop-ins (requires systemd >= 253).");
    }
    if !summary.changed_paths.is_empty() {
        println!(
            "Updated {} managed UniFi OS integration file(s).",
            summary.changed_paths.len()
        );
    }
    if !summary.removed_paths.is_empty() {
        println!(
            "Removed {} managed UniFi OS integration file(s).",
            summary.removed_paths.len()
        );
    }
    if summary.nginx_reloaded {
        println!("Reloaded nginx.");
    }
    if summary.systemd_reloaded {
        if summary.systemd_logfilters_changed {
            println!(
                "Reloaded systemd daemon configuration \
                 (restart mcagent.service / linkcheck.service or reboot to apply filters to running instances)."
            );
        } else {
            println!("Reloaded systemd daemon configuration.");
        }
    }
    if summary.override_changed {
        println!(
            "Updated UniFi Core override \
             (restart unifi-core.service or reboot for uidbUrl changes to take effect)."
        );
    }
    if summary.syslog_ng_reloaded {
        println!("Reloaded syslog-ng.");
    }
    if summary.udev_reloaded {
        println!("Reloaded udev rules.");
    }
    if !summary.bluetooth_enforced.services_stopped.is_empty() {
        println!(
            "Stopped Bluetooth service(s): {}.",
            summary.bluetooth_enforced.services_stopped.join(", ")
        );
    }
    if !summary.bluetooth_enforced.rfkill_blocked.is_empty() {
        println!(
            "Soft-blocked Bluetooth rfkill switch(es): {}.",
            summary.bluetooth_enforced.rfkill_blocked.join(", ")
        );
    }
    if !summary.bluetooth_enforced.remoteproc_stopped.is_empty() {
        println!(
            "Stopped Bluetooth remoteproc(s): {}.",
            summary.bluetooth_enforced.remoteproc_stopped.join(", ")
        );
    }
    if !summary.bluetooth_enforced.usb_deauthorized.is_empty() {
        println!(
            "Deauthorized USB Bluetooth device(s): {}.",
            summary.bluetooth_enforced.usb_deauthorized.join(", ")
        );
    }
    if !summary.bluetooth_enforced.hci_downed.is_empty() {
        println!(
            "Brought down Bluetooth HCI adapter(s): {}.",
            summary.bluetooth_enforced.hci_downed.join(", ")
        );
    }
    if !summary.bluetooth_enforced.modules_unloaded.is_empty() {
        println!(
            "Unloaded Bluetooth kernel module(s): {}.",
            summary.bluetooth_enforced.modules_unloaded.join(", ")
        );
    }
    Ok(true)
}

fn cmd_remove_files(config_path: &Path) -> Result<bool> {
    let state_path = state_path_for(config_path);
    let summary = remove_managed_files(&state_path)?;
    remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE))?;
    if !summary.removed_paths.is_empty() {
        println!(
            "Removed {} managed UniFi OS integration file(s).",
            summary.removed_paths.len()
        );
    }
    Ok(true)
}

#[derive(Clone, Copy)]
enum ConsoleUiTarget {
    Both,
    Badge,
    Csp,
}

impl ConsoleUiTarget {
    fn from_flags(badge_only: bool, csp_only: bool) -> Self {
        match (badge_only, csp_only) {
            (true, false) => Self::Badge,
            (false, true) => Self::Csp,
            _ => Self::Both,
        }
    }

    fn update_badge(self) -> bool {
        matches!(self, Self::Both | Self::Badge)
    }

    fn update_csp(self) -> bool {
        matches!(self, Self::Both | Self::Csp)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Both => "console_badge and console_csp",
            Self::Badge => "console_badge",
            Self::Csp => "console_csp",
        }
    }
}

fn cmd_console_ui(config_path: &Path, enabled: bool, target: ConsoleUiTarget) -> Result<bool> {
    let existing = load_config(config_path)?;
    if existing.role == Role::Ap {
        bail!("console-ui is only supported on gateway role (config specifies role=ap)");
    }
    let cfg = set_console_ui_enabled(config_path, enabled, target.update_badge(), target.update_csp())?;
    if existing.basic {
        println!("NOTE: the guard has only its basic rules now. The CSP comes back with the full guard.");
    }
    if !cfg.console_badge.enabled {
        remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE))?;
    }
    let summary = apply_managed_files(
        &load_config(config_path)?,
        config_path,
        ApplyFilesOptions {
            dry_run: false,
            reload: true,
            http_only: true,
        },
    )?;
    let state_word = if enabled { "Enabled" } else { "Disabled" };
    println!(
        "{state_word} {} in {} (console_badge.enabled={}, console_csp.enabled={}).",
        target.label(),
        config_path.display(),
        cfg.console_badge.enabled,
        cfg.console_csp.enabled
    );
    if !summary.changed_paths.is_empty() {
        println!("Updated {} managed file(s).", summary.changed_paths.len());
    }
    if !summary.removed_paths.is_empty() {
        println!("Removed {} managed file(s).", summary.removed_paths.len());
    }
    if summary.nginx_reloaded {
        println!("Reloaded nginx.");
    }
    if summary.nginx_skipped_not_running {
        println!("NOTE: nginx is not running; console nginx config updates were skipped.");
    }
    if summary.badge_skipped_unsupported {
        println!("NOTE: nginx lacks http_sub_module (or nginx -V failed); console status badge was skipped.");
    }
    if enabled && cfg.console_badge.enabled {
        println!("Run 'picket-unifi-guard check' to refresh console badge status immediately.");
    }
    Ok(true)
}

fn cmd_check(config_path: &Path, repair: bool, allow_untested_model: bool) -> Result<bool> {
    let firewall = fail_fast::lock(&state_path_for(config_path));
    let cfg = load_config(config_path);
    let rules_left = if is_ap(&cfg) {
        Vec::new()
    } else {
        fail_fast::clear_all(repair)
    };
    // Here too, as the check may stop before its verdict.
    for left in &rules_left {
        eprintln!("WARNING: {left}");
    }
    let cfg = match cfg {
        Ok(c) => c,
        Err(err) => {
            write_startup_failure_status(
                Some(Path::new(DEFAULT_STATUS_FILE)),
                true,
                Mode::Enforce,
                DEFAULT_BLACKHOLE_IPV4,
                &format!("check failed loading config: {err:#}"),
            );
            return Err(err);
        }
    };
    let state_path = state_path_for(config_path);
    if cfg.role == Role::Ap {
        if let Err(err) = verify_ap_model_supported(
            allow_untested_model || cfg.allow_untested_model,
            Path::new(DEFAULT_UBNTHAL_SYSTEM_INFO),
        ) {
            record_failure_if_enabled(
                cfg.check.status_file.as_deref(),
                false,
                cfg.mode,
                cfg.backstop.blackhole_ipv4,
                &format!("check failed model verification: {err:#}"),
            );
            return Err(err);
        }
        return run_check_ap(&cfg, repair, config_path, &state_path);
    }
    if repair && let Err(err) = boots::check(config_path, &cfg.lan_interfaces) {
        eprintln!("WARNING: cannot tell whether a LAN network has an address: {err:#}");
    }
    let uids = match resolve_uids(&cfg) {
        Ok(u) => u,
        Err(err) => {
            record_failure_if_enabled(
                cfg.check.status_file.as_deref(),
                cfg.console_badge.enabled,
                cfg.mode,
                cfg.backstop.blackhole_ipv4,
                &format!("check failed resolving UIDs: {err:#}"),
            );
            return Err(err);
        }
    };
    run_check(
        &cfg,
        &uids,
        repair,
        config_path,
        &state_path,
        firewall,
        rules_left,
    )
}

fn write_status(
    cfg: &GuardConfig,
    uids: Option<&ResolvedUids>,
    state_path: &Path,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    match (cfg.role, uids) {
        (Role::Gateway, Some(resolved)) => print_status(cfg, resolved, out)?,
        (Role::Ap, _) => {
            writeln!(out, "=== Picket UniFi Guard (role=ap) ===")?;
            if let Ok(Some(model)) = detect_unifi_model(Path::new(DEFAULT_UBNTHAL_SYSTEM_INFO)) {
                writeln!(
                    out,
                    "model: {} (systemid={}, tested={})",
                    model.shortname,
                    model.system_id,
                    model.is_tested_ap()
                )?;
            }
        }
        (Role::Gateway, None) => {}
    }
    print_managed_files_status(cfg, state_path, out)?;
    match Paths::new(state_path, Path::new(DEFAULT_SYSTEMD_DIR)).and_then(|paths| paths.outcome()) {
        Ok(Some(last)) => writeln!(out, "\nlast update: {last}")?,
        Ok(None) => {}
        Err(err) => writeln!(out, "\nlast update: {err:#}")?,
    }
    if let Some(status_path) = &cfg.check.status_file
        && let Ok(text) = std::fs::read_to_string(status_path)
    {
        writeln!(
            out,
            "\n=== Last Health Status ({status_path}) ===\n{}",
            text.trim()
        )?;
    }
    out.flush()
}

fn finish_status_output(res: std::io::Result<()>) -> Result<bool> {
    match res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(err.into()),
    }
}

fn cmd_status(config_path: &Path) -> Result<bool> {
    let cfg = load_config(config_path)?;
    let uids = match cfg.role {
        Role::Gateway => Some(resolve_uids(&cfg)?),
        Role::Ap => None,
    };
    let state_path = state_path_for(config_path);
    let mut out = std::io::stdout().lock();
    finish_status_output(write_status(&cfg, uids.as_ref(), &state_path, &mut out))
}

fn cmd_provision_unifi(
    config_path: &Path,
    api_key_file: Option<PathBuf>,
    dry_run: bool,
    prep_only: bool,
    force: bool,
) -> Result<bool> {
    let cfg = load_config(config_path)?;
    if cfg.role == Role::Ap {
        bail!("provision-unifi is only supported on gateway role (config specifies role=ap)");
    }
    let key_path = api_key_file.unwrap_or_else(|| PathBuf::from(&cfg.backstop.api_key_file));
    let api_key = read_api_key(&key_path)?;
    let mut client = HttpUnifiClient::new(&cfg.backstop.controller_url, api_key, cfg.backstop.insecure_tls)?;
    let state_path = state_path_for(config_path);
    // Decide under the controller lock, so a removal or config change made while waiting for it is
    // seen before the controller is changed.
    let lock = if dry_run {
        None
    } else {
        Some(acquire_controller_lock(&state_path)?)
    };
    if lock.is_some() && load_config(config_path)? != cfg {
        bail!(
            "{} changed while waiting for the controller lock; run provision-unifi again",
            config_path.display()
        );
    }
    let nat_exemption_ready = if cfg.backstop.enabled && !prep_only && !dry_run && !force {
        resolve_uids(&cfg)
            .map(|uids| nat_exemption_active(&cfg, &uids))
            .unwrap_or(false)
    } else {
        true
    };
    let local_gateway_ips = if cfg.backstop.enabled && !prep_only && cfg.backstop.gateway_ips.is_empty() {
        detect_local_gateway_ipv4s(cfg.backstop.blackhole_ipv4)?
    } else {
        Vec::new()
    };
    let opts = ProvisionOptions {
        dry_run,
        prep_only,
        force,
        nat_exemption_ready,
        force_recreate: false,
    };
    provision_unifi(&cfg, &mut client, opts, &local_gateway_ips, Some(&state_path))?;
    let Some(lock) = lock.filter(|_| !prep_only) else {
        return Ok(true);
    };
    if !cfg.backstop.enabled {
        let after = "provisioning with the backstop disabled";
        return backstop_snat_left_kernel(&lock, cfg.backstop.blackhole_ipv4, &state_path, after);
    }

    let desired_ips = if !cfg.backstop.gateway_ips.is_empty() {
        &cfg.backstop.gateway_ips
    } else {
        &local_gateway_ips
    };
    let desired_set: BTreeSet<Ipv4Addr> = desired_ips.iter().copied().collect();
    let gaps = settle_backstop_snat(&lock, &cfg, &desired_set, &state_path)?;
    if !gaps.missing.is_empty() {
        eprintln!(
            "FAIL: Layer 2 SNAT backstop rules did not appear in kernel iptables within {}s for gateway IP(s): {}",
            BACKSTOP_SNAT_WAIT_ATTEMPTS,
            gaps.describe_missing(),
        );
    }
    // Coverage that cannot be confirmed fails like a gap, as it does in 'check'.
    if let Some(reason) = &gaps.unknown {
        eprintln!("FAIL: {}", unknown_backstop_coverage_message(reason));
    }
    Ok(gaps.is_complete())
}

/// Waits for UniFi to remove the deleted Layer 2 SNAT rules, to the `configured` target and every
/// earlier one recorded in the state ledger, from the kernel, so a `remove` or `uninstall` run
/// straight afterwards isn't refused. The recorded targets that are gone are forgotten. `Ok(false)`
/// (after a message) when some stay, or when the controller still has a rule to a recorded target
/// that the ledger does not track, keeping those recorded.
fn backstop_snat_left_kernel(
    lock: &ControllerLock,
    configured: Ipv4Addr,
    state_path: &Path,
    after: &str,
) -> Result<bool> {
    // No use waiting for the kernel to drop a rule nobody deleted.
    let untracked = load_ledger(state_path)?.untracked_snat_targets;
    let mut targets = retained_snat_targets(state_path, configured)?;
    targets.retain(|target| !untracked.contains(target));
    let converged = deleted_snat_left_kernel(lock, targets, state_path, after)?;
    if untracked.is_empty() {
        return Ok(converged);
    }
    eprintln!(
        "FAIL: the UniFi controller has NAT rules to {} that this guard does not track, so it did not \
         delete them; 'remove' and 'uninstall' refuse while they are there. Delete them in UniFi, or with \
         --yes if 'picket-unifi-guard cleanup-orphans --unifi' lists them, then run this command again.",
        format_ip_set(&untracked)
    );
    Ok(false)
}

fn deleted_snat_left_kernel(
    lock: &ControllerLock,
    targets: BTreeSet<Ipv4Addr>,
    state_path: &Path,
    after: &str,
) -> Result<bool> {
    if wait_backstop_snat_gone(&targets)
        .context("cannot read kernel iptables (*nat) to confirm the Layer 2 SNAT rules are gone")?
    {
        // The rules are gone; failing to forget them only keeps the exemption longer.
        if let Err(err) = forget_snat_targets(lock, state_path, &targets, None) {
            eprintln!("WARNING: kept recorded Layer 2 SNAT backstop targets: {err:#}");
        }
        return Ok(true);
    }
    // Forget the targets that did converge, and name only those still loaded.
    let still_active = match forget_live_converged_snat_targets(lock, state_path, &targets, None) {
        Ok(still_active) => still_active,
        Err(err) => {
            eprintln!("WARNING: kept recorded Layer 2 SNAT backstop targets: {err:#}");
            targets
        }
    };
    if still_active.is_empty() {
        return Ok(true);
    }
    eprintln!(
        "FAIL: Layer 2 SNAT backstop rules to {} are still in kernel iptables (*nat) \
         {BACKSTOP_SNAT_WAIT_ATTEMPTS}s after {after}; 'remove' and 'uninstall' refuse while they \
         are there. Check the UniFi NAT rules, then run this command again.",
        format_ip_set(&still_active)
    );
    Ok(false)
}

fn cmd_unprovision_unifi(
    config_path: &Path,
    api_key_file: Option<PathBuf>,
    restore_ntp: bool,
) -> Result<bool> {
    let cfg = load_config(config_path)?;
    if cfg.role == Role::Ap {
        bail!("unprovision-unifi is only supported on gateway role (config specifies role=ap)");
    }
    let key_path = api_key_file.unwrap_or_else(|| PathBuf::from(&cfg.backstop.api_key_file));
    let api_key = read_api_key(&key_path)?;
    let mut client = HttpUnifiClient::new(&cfg.backstop.controller_url, api_key, cfg.backstop.insecure_tls)?;
    let state_path = state_path_for(config_path);
    let lock = acquire_controller_lock(&state_path)?;
    unprovision_unifi(&cfg, &mut client, restore_ntp, Some(&state_path))?;
    backstop_snat_left_kernel(&lock, cfg.backstop.blackhole_ipv4, &state_path, "unprovisioning")
}

fn cleanup_unifi_orphans(
    config_path: &Path,
    state_path: &Path,
    yes: bool,
    only_unifi: bool,
    api_key_file: Option<PathBuf>,
) -> Result<usize> {
    let cfg = load_config(config_path)?;
    if cfg.role == Role::Ap {
        if only_unifi {
            bail!("cleanup-orphans --unifi is only supported on gateway role (config specifies role=ap)");
        }
        println!("Skipping UniFi controller orphan scan (role=ap).");
        return Ok(0);
    }
    let key_path = api_key_file.unwrap_or_else(|| PathBuf::from(&cfg.backstop.api_key_file));
    if !key_path.try_exists()? && !only_unifi {
        println!(
            "Skipping UniFi controller orphan scan ({} does not exist).",
            key_path.display()
        );
        return Ok(0);
    }
    let dry_run = !yes;
    let api_key = read_api_key(&key_path)?;
    let mut client = HttpUnifiClient::new(&cfg.backstop.controller_url, api_key, cfg.backstop.insecure_tls)?;
    let _lock = if yes {
        Some(acquire_controller_lock(state_path)?)
    } else {
        None
    };
    let mut ledger = load_ledger(state_path)?;
    new_ids::take_over(
        &cfg.backstop.site,
        &mut client,
        &mut ledger,
        yes.then_some(state_path),
    )?;
    let items = cleanup_untracked_unifi_resources(&cfg, &mut client, &ledger, dry_run)?;
    if yes {
        refresh_untracked_snat_targets(&cfg, &mut client, &ledger, state_path)?;
    }
    if items.is_empty() {
        println!("No untracked UniFi controller resources found.");
    } else if dry_run {
        println!(
            "Untracked UniFi controller resources matching PicketGuard prefix ({}):",
            items.len()
        );
        for item in &items {
            println!(
                "  [dry-run] {}: _id={} name={:?}",
                item.kind, item.unifi_id, item.name
            );
        }
    }
    Ok(items.len())
}

fn cleanup_host_file_orphans(state_path: &Path, systemd_dir: &Path, dry_run: bool) -> Result<usize> {
    let paths = ManagedFilePaths {
        systemd_dir: Some(systemd_dir),
        ..ManagedFilePaths::for_state(state_path)
    };
    let items = with_system_controls(|controls| cleanup_untracked_host_files_with(paths, controls, dry_run))?;
    if items.is_empty() {
        println!("No untracked host files found.");
    } else if dry_run {
        println!(
            "Untracked host files matching picket-unifi-guard prefix ({}):",
            items.len()
        );
        for item in &items {
            println!("  [dry-run] {}", item.path);
        }
    }
    Ok(items.len())
}

fn cmd_cleanup_orphans(
    config_path: &Path,
    yes: bool,
    only_unifi: bool,
    only_files: bool,
    api_key_file: Option<PathBuf>,
    systemd_dir: &Path,
) -> Result<bool> {
    let do_unifi = only_unifi || !only_files;
    let do_files = only_files || !only_unifi;
    let state_path = state_path_for(config_path);
    let dry_run = !yes;
    let mut total_found = 0_usize;

    if do_unifi {
        total_found += cleanup_unifi_orphans(config_path, &state_path, yes, only_unifi, api_key_file)?;
    }
    if do_files {
        total_found += cleanup_host_file_orphans(&state_path, systemd_dir, dry_run)?;
    }

    if dry_run && total_found > 0 {
        println!(
            "Dry-run only (nothing deleted). Re-run with '--yes' to delete the {total_found} untracked item(s)."
        );
    }
    Ok(true)
}

fn cmd_remove(config_path: &Path, force: bool) -> Result<bool> {
    let (role, blackhole_v4) = match load_config(config_path) {
        Ok(c) => (c.role, c.backstop.blackhole_ipv4),
        Err(_) if force => (Role::Gateway, DEFAULT_BLACKHOLE_IPV4),
        Err(err) => {
            return Err(err.context(
                "cannot load config to check active Layer 2 SNAT backstop before removing rules \
                 (pass --force to override)",
            ));
        }
    };
    let state_path = state_path_for(config_path);
    if role == Role::Gateway {
        remove_rules(blackhole_v4, &state_path, force)?;
    }
    let removed = remove_managed_files(&state_path)?;
    remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE))?;
    if !removed.removed_paths.is_empty() {
        println!(
            "Removed {} managed UniFi OS integration file(s).",
            removed.removed_paths.len()
        );
    }
    Ok(true)
}

fn cmd_uninstall(config_path: &Path, systemd_dir: &Path, force: bool) -> Result<bool> {
    let (role, status_path, blackhole_v4) = match load_config(config_path) {
        Ok(c) => (
            c.role,
            c.check
                .status_file
                .map(PathBuf::from)
                .or_else(|| Some(PathBuf::from(DEFAULT_STATUS_FILE))),
            c.backstop.blackhole_ipv4,
        ),
        Err(_) if force => (
            Role::Gateway,
            Some(PathBuf::from(DEFAULT_STATUS_FILE)),
            DEFAULT_BLACKHOLE_IPV4,
        ),
        Err(err) => {
            return Err(err.context(
                "cannot load config to check active Layer 2 SNAT backstop before uninstalling \
                 (pass --force to override)",
            ));
        }
    };
    let state_path = state_path_for(config_path);
    run_uninstall(
        systemd_dir,
        status_path.as_deref(),
        blackhole_v4,
        force,
        role,
        &state_path,
    )?;
    if let Err(err) = boots::remove(config_path) {
        eprintln!("WARNING: {err:#}");
    }
    Ok(true)
}

/// The installed guard prepares its own update, and later judges it, if its version can.
fn cmd_update(config_path: &Path, from: Option<PathBuf>, no_wait: bool) -> Result<bool> {
    let this = std::env::current_exe().context("cannot determine current executable path")?;
    let from = from.map_or_else(|| Ok(this.clone()), std::fs::canonicalize)?;
    let paths = Paths::new(config_path, Path::new(DEFAULT_SYSTEMD_DIR))?;
    if let Some(proven) = paths.proven_guard(&Gateway, &this)? {
        let mut cmd = std::process::Command::new(proven);
        cmd.arg("--config").arg(config_path);
        cmd.arg("update").arg("--from").arg(&from);
        cmd.args(no_wait.then_some("--no-wait"));
        return Ok(cmd
            .status()
            .context("cannot start the installed guard")?
            .success());
    }
    if !update::prepare(&Gateway, &paths, &from)? || no_wait {
        return Ok(true);
    }
    update::wait(&Gateway, &paths)
}

/// Starts to count boots anew for the version just installed, with the full guard.
fn reset_boots_after_install(config_path: &Path) {
    let _firewall = fail_fast::lock(&state_path_for(config_path));
    let reset = load_config(config_path).and_then(|cfg| match cfg.role {
        Role::Gateway => boots::reset(config_path, &cfg.lan_interfaces, true),
        Role::Ap => Ok(()),
    });
    if let Err(err) = reset {
        eprintln!("WARNING: cannot count boots anew; the guard may still load its basic rules only: {err:#}");
    }
}

/// The time for all waits of the commands that UniFi's services or systemd wait for: less than their
/// unit has (`TimeoutStartSec=`), and little for the one before UniFi's console starts.
fn run_limit(command: &Commands) -> Option<Duration> {
    let secs = match command {
        Commands::Apply { .. } => 90,
        Commands::ApplyFiles { http_only: true, .. } => 20,
        Commands::ApplyFiles { .. } => 150,
        Commands::Check { .. } => 540,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

fn run(cli: Cli) -> Result<bool> {
    if let Some(limit) = run_limit(&cli.command) {
        limit_run(limit);
    }
    match cli.command {
        Commands::Remove { force } => cmd_remove(&cli.config, force),
        Commands::Install {
            dir,
            systemd_dir,
            no_enable,
            role,
            allow_untested_model,
        } => {
            let existing_cfg = cli
                .config
                .try_exists()?
                .then(|| load_config(&cli.config))
                .transpose()
                .with_context(|| {
                    format!(
                        "nothing was installed, because {} can't be used. Correct it, or move it away to get \
                         a default one",
                        cli.config.display()
                    )
                })?;
            let effective_role = match role {
                Some(r) => {
                    let parsed = Role::parse(&r)?;
                    if let Some(ref existing) = existing_cfg
                        && existing.role != parsed
                    {
                        bail!(
                            "refusing to install with --role {} when existing config {} specifies role={}",
                            parsed.as_str(),
                            cli.config.display(),
                            existing.role.as_str()
                        );
                    }
                    parsed
                }
                None => existing_cfg.as_ref().map_or(Role::Gateway, |c| c.role),
            };
            let effective_allow_untested =
                allow_untested_model || existing_cfg.as_ref().is_some_and(|c| c.allow_untested_model);
            run_install(
                &dir,
                &cli.config,
                &systemd_dir,
                !no_enable,
                effective_role,
                effective_allow_untested,
            )?;
            reset_boots_after_install(&cli.config);
            if effective_role == Role::Gateway
                && let Err(err) = update::installed_by_hand(&cli.config, version::release_version())
            {
                eprintln!("WARNING: cannot save which version was installed: {err:#}");
            }
            Ok(true)
        }
        Commands::Update { from, no_wait } => cmd_update(&cli.config, from, no_wait),
        Commands::JudgeUpdate => {
            update::judge(
                &Gateway,
                &Paths::new(&cli.config, Path::new(DEFAULT_SYSTEMD_DIR))?,
            )?;
            Ok(true)
        }
        Commands::Uninstall { systemd_dir, force } => cmd_uninstall(&cli.config, &systemd_dir, force),
        Commands::ProbeConnect { target, timeout_ms } => {
            let parsed = parse_probe_target(&target, "probe-connect --target")?;
            let outcome = run_probe_connect(&parsed, timeout_ms);
            println!("{}", format_probe_outcome_line(&outcome));
            Ok(true)
        }
        Commands::Apply { dry_run, reset_boots } => cmd_apply(&cli.config, dry_run, reset_boots),
        Commands::ApplyFiles {
            dry_run,
            no_reload,
            http_only,
            allow_untested_model,
        } => cmd_apply_files(&cli.config, dry_run, no_reload, http_only, allow_untested_model),
        Commands::RemoveFiles => cmd_remove_files(&cli.config),
        Commands::ConsoleUi { action } => match action {
            ConsoleUiAction::Disable { badge_only, csp_only } => cmd_console_ui(
                &cli.config,
                false,
                ConsoleUiTarget::from_flags(badge_only, csp_only),
            ),
            ConsoleUiAction::Enable { badge_only, csp_only } => cmd_console_ui(
                &cli.config,
                true,
                ConsoleUiTarget::from_flags(badge_only, csp_only),
            ),
        },
        Commands::Status => cmd_status(&cli.config),
        Commands::Check {
            repair,
            allow_untested_model,
        } => cmd_check(&cli.config, repair, allow_untested_model),
        Commands::ProvisionUnifi {
            api_key_file,
            dry_run,
            prep_only,
            force,
        } => cmd_provision_unifi(&cli.config, api_key_file, dry_run, prep_only, force),
        Commands::UnprovisionUnifi {
            api_key_file,
            restore_ntp,
        } => cmd_unprovision_unifi(&cli.config, api_key_file, restore_ntp),
        Commands::CleanupOrphans {
            yes,
            unifi,
            files,
            api_key_file,
            systemd_dir,
        } => cmd_cleanup_orphans(&cli.config, yes, unifi, files, api_key_file, &systemd_dir),
        Commands::Watch { debounce_secs } => {
            let state_path = state_path_for(&cli.config);
            run_watch(&cli.config, &state_path, Duration::from_secs(debounce_secs))?;
            Ok(true)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("ERROR: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Write};

    use super::*;
    use crate::config::parse_config_str;

    struct FailingWriter {
        kind: ErrorKind,
        fail_on_flush: bool,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush {
                Ok(buf.len())
            } else {
                Err(io::Error::new(self.kind, "boom"))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_on_flush {
                Err(io::Error::new(self.kind, "flush boom"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn version_flag_uses_release_version() {
        let Err(err) = Cli::try_parse_from(["picket-unifi-guard", "--version"]) else {
            panic!("expected --version to exit with DisplayVersion");
        };
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(
            err.to_string(),
            format!("picket-unifi-guard {}\n", version::release_version())
        );
    }

    #[test]
    fn install_refuses_a_config_it_cannot_use_and_leaves_it() {
        for text in ["", r#"{"mode": "enf"#, r#"{"mode": "nope"}"#] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = |name: &str| tmp.path().join(name).display().to_string();
            let config = tmp.path().join("egress.json");
            std::fs::write(&config, text).unwrap();
            let args = [
                "picket-unifi-guard",
                "--config",
                &dir("egress.json"),
                "install",
                "--no-enable",
                "--dir",
                &dir("install"),
                "--systemd-dir",
                &dir("systemd"),
            ];
            let err = format!("{:#}", run(Cli::try_parse_from(args).unwrap()).unwrap_err());
            assert!(err.contains("nothing was installed, because"), "{err}");
            assert!(err.contains(&dir("egress.json")), "{err}");
            assert_eq!(std::fs::read_to_string(&config).unwrap(), text);
            assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn status_treats_broken_pipe_as_clean_exit_and_propagates_other_io_errors() {
        let cfg = parse_config_str("{}").unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: None,
            extra_uids: Default::default(),
        };

        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let mut broken = FailingWriter {
            kind: ErrorKind::BrokenPipe,
            fail_on_flush: false,
        };
        assert!(finish_status_output(write_status(&cfg, Some(&uids), &state_path, &mut broken)).unwrap());

        let mut denied = FailingWriter {
            kind: ErrorKind::PermissionDenied,
            fail_on_flush: false,
        };
        let err =
            finish_status_output(write_status(&cfg, Some(&uids), &state_path, &mut denied)).unwrap_err();
        let io_err = err.downcast_ref::<io::Error>().expect("io error preserved");
        assert_eq!(io_err.kind(), ErrorKind::PermissionDenied);

        let mut flush_broken = FailingWriter {
            kind: ErrorKind::BrokenPipe,
            fail_on_flush: true,
        };
        assert!(finish_status_output(flush_broken.flush()).unwrap());
    }

    #[test]
    fn cleanup_orphans_unifi_on_ap_names_the_supported_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let config_path = tmp.path().join("egress.json");
        std::fs::write(&config_path, r#"{"role":"ap"}"#).unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let err = cleanup_unifi_orphans(&config_path, &state_path, false, true, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cleanup-orphans --unifi "), "{err}");
        assert!(!err.contains("--only-unifi"), "{err}");

        // Without --unifi the AP skips the controller scan instead of failing.
        let skipped = cleanup_unifi_orphans(&config_path, &state_path, false, false, None).unwrap();
        assert_eq!(skipped, 0);
    }
}
