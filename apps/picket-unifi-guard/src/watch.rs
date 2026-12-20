use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::{GuardConfig, load_config, resolve_uids};
use crate::iptables::{active_backstop_snat_sources, detect_local_gateway_ipv4s, nat_exemption_active};
use crate::state::acquire_controller_lock;
use crate::unifi::{GroupSyncOutcome, HttpUnifiClient, read_api_key, sync_gateway_ip_group};

pub const DEFAULT_DEBOUNCE_SECS: u64 = 5;
const MAX_RETRY_ATTEMPTS: u32 = 5;
const DEFAULT_RETRY_BASE_SECS: u64 = 15;
const RECONNECT_BACKOFF_SECS: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchEvent {
    AddressChanged,
    StreamEnded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileStatus {
    /// Already up to date (or backstop disabled/pinned/unprovisioned); no retry needed.
    NoChange,
    /// UniFi `Gateway IPs` Address Group was updated in place.
    Updated,
    /// Transient failure (e.g. controller still booting); retry with backoff.
    RetryableError,
}

#[derive(Clone, Copy, Debug)]
pub struct WatchTiming {
    pub debounce: Duration,
    pub max_wait: Duration,
    pub retry_base: Duration,
    pub max_retries: u32,
}

impl WatchTiming {
    pub fn from_debounce(debounce: Duration) -> Self {
        Self {
            debounce,
            max_wait: (debounce * 4).max(Duration::from_secs(20)),
            retry_base: Duration::from_secs(DEFAULT_RETRY_BASE_SECS),
            max_retries: MAX_RETRY_ATTEMPTS,
        }
    }

    fn retry_delay(self, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt.min(10)).unwrap_or(1024);
        self.retry_base.saturating_mul(factor)
    }
}

pub trait WatchBackend {
    fn reconcile(&mut self, last_synced_local: &mut Option<BTreeSet<Ipv4Addr>>) -> ReconcileStatus;
}

/// Returns true iff an `ip -4 monitor address` output line reports a non-loopback, non-link-local
/// IPv4 address addition, change, or deletion.
pub fn is_relevant_address_event(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if !tokens.contains(&"inet") {
        return false;
    }
    !tokens
        .windows(2)
        .any(|w| w[0] == "scope" && matches!(w[1], "host" | "link"))
}

/// Returns true iff an `ip -4 monitor address route` line reports an IPv4 default route added
/// (not deleted), in any table: UniFi gateways keep WAN default routes in policy tables (201 and
/// up). Unreachable and blackhole defaults don't count, nor one over a link that is down (another
/// WAN's, unplugged), which would only spend the restart's cooldown.
pub fn is_default_route_added(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    tokens.next() == Some("default") && !tokens.any(|t| t == "linkdown")
}

/// systemd-timesyncd's flag, present once it has synchronised the clock since boot.
const TIMESYNCD_FLAG: &str = "/run/systemd/timesync/synchronized";

/// The least time between two restarts of systemd-timesyncd, longer than systemd's default
/// start-limit window (5 starts in 10 s), so route churn can never leave timesyncd failed.
const TIMESYNC_KICK_COOLDOWN: Duration = Duration::from_secs(15);

/// Restarts systemd-timesyncd when the clock isn't synchronised yet, at most once per
/// [`TIMESYNC_KICK_COOLDOWN`] (`last`: the previous restart). After a failed request (sent at boot
/// before the WAN's default route existed, say) timesyncd sleeps its poll interval, about a
/// minute, and a new route doesn't wake it; restarting it with the route up synchronises within a
/// second. Picket's edge serves DNS from its saved UniFi assignment only once the clock is
/// synchronised, so this shortens how long it refuses clients after a reboot.
fn kick_timesync_with(
    last: &mut Option<Instant>,
    now: Instant,
    synchronised: impl FnOnce() -> bool,
    restart: impl FnOnce() -> Result<()>,
) {
    if last.is_some_and(|at| now.saturating_duration_since(at) < TIMESYNC_KICK_COOLDOWN) || synchronised() {
        return;
    }
    *last = Some(now);
    match restart() {
        Ok(()) => println!("Default route up with the clock unsynchronised: restarting systemd-timesyncd."),
        Err(err) => eprintln!("WARNING: watch failed restarting systemd-timesyncd: {err:#}"),
    }
}

/// [`kick_timesync_with`] on this host. `--no-block` queues the restart, so the monitor's reader
/// never waits on systemd.
fn kick_timesync(last: &Mutex<Option<Instant>>) {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    kick_timesync_with(
        &mut last,
        Instant::now(),
        || matches!(Path::new(TIMESYNCD_FLAG).try_exists(), Ok(true)),
        || {
            let status = Command::new("systemctl")
                .args(["--no-block", "try-restart", "systemd-timesyncd.service"])
                .stdin(Stdio::null())
                .status()
                .context("failed spawning systemctl")?;
            anyhow::ensure!(
                status.success(),
                "systemctl try-restart systemd-timesyncd.service: {status}"
            );
            Ok(())
        },
    );
}

/// Whether any table has an IPv4 default route now.
fn has_default_route() -> bool {
    Command::new("ip")
        .args(["-4", "route", "show", "table", "all", "default"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(is_default_route_added)
        })
}

/// Returns true iff an `ip -4 monitor address` stderr line reports a netlink buffer overrun
/// (`ENOBUFS`), where `iproute2` logs the loss and keeps listening instead of exiting.
pub fn is_overrun_diagnostic(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("no buffer space") || lower.contains("enobufs") || lower.contains("overrun")
}

/// Pure decision helper: returns true iff we have not yet reconciled since startup, local gateway
/// IPv4 addresses are missing from the active Layer 2 SNAT ipset, or local addresses changed
/// (e.g. a retired WAN/VLAN IP disappeared) since our last sync.
pub fn needs_gateway_group_sync(
    local_ips: &BTreeSet<Ipv4Addr>,
    active_snat_sources: &BTreeSet<Ipv4Addr>,
    last_synced_local: Option<&BTreeSet<Ipv4Addr>>,
) -> bool {
    if local_ips.is_empty() {
        return false;
    }
    match last_synced_local {
        None => true,
        Some(prev) => prev != local_ips || !local_ips.is_subset(active_snat_sources),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DrainOutcome {
    Ready,
    StreamEnded,
}

fn drain_debounce_window(rx: &mpsc::Receiver<WatchEvent>, timing: WatchTiming) -> DrainOutcome {
    let started = Instant::now();
    let mut deadline = started + timing.debounce;
    let cap = started + timing.max_wait;
    loop {
        let now = Instant::now();
        let wait_until = deadline.min(cap);
        let Some(rem) = wait_until.checked_duration_since(now) else {
            return DrainOutcome::Ready;
        };
        match rx.recv_timeout(rem) {
            Ok(WatchEvent::AddressChanged) => {
                deadline = Instant::now() + timing.debounce;
            }
            Ok(WatchEvent::StreamEnded) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return DrainOutcome::StreamEnded;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return DrainOutcome::Ready;
            }
        }
    }
}

fn apply_reconcile_step(
    backend: &mut dyn WatchBackend,
    last_synced_local: &mut Option<BTreeSet<Ipv4Addr>>,
    timing: WatchTiming,
    retry_attempt: &mut u32,
    next_retry: &mut Option<Instant>,
) {
    match backend.reconcile(last_synced_local) {
        ReconcileStatus::NoChange | ReconcileStatus::Updated => {
            *retry_attempt = 0;
            *next_retry = None;
        }
        ReconcileStatus::RetryableError => {
            if *retry_attempt < timing.max_retries {
                let delay = timing.retry_delay(*retry_attempt);
                *retry_attempt += 1;
                *next_retry = Some(Instant::now() + delay);
            } else {
                eprintln!(
                    "WARNING: watch retry budget exhausted after {} attempts; waiting for next address event or check timer.",
                    timing.max_retries
                );
                *retry_attempt = 0;
                *next_retry = None;
            }
        }
    }
}

/// Runs the event loop for one `ip -4 monitor address` event stream until `StreamEnded` or channel
/// disconnect. Performs an immediate startup reconcile so offline WAN IP changes are caught right
/// away without waiting for the next netlink event.
pub fn run_watch_stream(
    rx: &mpsc::Receiver<WatchEvent>,
    backend: &mut dyn WatchBackend,
    last_synced_local: &mut Option<BTreeSet<Ipv4Addr>>,
    timing: WatchTiming,
) {
    let mut retry_attempt: u32 = 0;
    let mut next_retry: Option<Instant> = None;

    apply_reconcile_step(
        backend,
        last_synced_local,
        timing,
        &mut retry_attempt,
        &mut next_retry,
    );

    loop {
        let event = match next_retry {
            Some(at) => match rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(ev) => Some(ev),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    apply_reconcile_step(
                        backend,
                        last_synced_local,
                        timing,
                        &mut retry_attempt,
                        &mut next_retry,
                    );
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            },
            None => match rx.recv() {
                Ok(ev) => Some(ev),
                Err(mpsc::RecvError) => return,
            },
        };

        match event {
            Some(WatchEvent::AddressChanged) => {
                // Any fresh address event supersedes an old retry schedule.
                retry_attempt = 0;
                next_retry = None;
                match drain_debounce_window(rx, timing) {
                    DrainOutcome::Ready => {
                        apply_reconcile_step(
                            backend,
                            last_synced_local,
                            timing,
                            &mut retry_attempt,
                            &mut next_retry,
                        );
                    }
                    DrainOutcome::StreamEnded => return,
                }
            }
            Some(WatchEvent::StreamEnded) | None => return,
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControllerSync {
    Updated,
    UpToDate,
    GroupMissing,
    MissingApiKey,
    RetryableError,
}

struct LiveWatchBackend {
    config_path: PathBuf,
    state_path: PathBuf,
    /// When Layer 2 is unprovisioned (`Gateway IPs` group absent), remember the local IP set we
    /// already checked so unchanged DHCP renewals do not repeatedly query the controller.
    group_missing_for: Option<BTreeSet<Ipv4Addr>>,
}

impl LiveWatchBackend {
    fn sync_via_controller(&self, cfg: &GuardConfig, local_ips: &[Ipv4Addr]) -> ControllerSync {
        let key_path = Path::new(&cfg.backstop.api_key_file);
        match key_path.try_exists() {
            Ok(false) => return ControllerSync::MissingApiKey,
            Ok(true) => {}
            Err(err) => {
                eprintln!("WARNING: watch cannot stat API key {}: {err}", key_path.display());
                return ControllerSync::RetryableError;
            }
        }
        let api_key = match read_api_key(key_path) {
            Ok(k) => k,
            Err(err) => {
                eprintln!("WARNING: watch failed reading API key: {err:#}");
                return ControllerSync::RetryableError;
            }
        };
        let mut client =
            match HttpUnifiClient::new(&cfg.backstop.controller_url, api_key, cfg.backstop.insecure_tls) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("WARNING: watch failed initializing UniFi client: {err:#}");
                    return ControllerSync::RetryableError;
                }
            };
        match sync_gateway_ip_group(cfg, &mut client, local_ips, Some(&self.state_path)) {
            Ok(GroupSyncOutcome::Updated) => ControllerSync::Updated,
            Ok(GroupSyncOutcome::UpToDate) => ControllerSync::UpToDate,
            Ok(GroupSyncOutcome::GroupMissing) => ControllerSync::GroupMissing,
            Err(err) => {
                eprintln!("WARNING: watch failed refreshing UniFi Gateway IPs group: {err:#}");
                ControllerSync::RetryableError
            }
        }
    }

    fn apply_locked_sync(
        &mut self,
        local_ips: &[Ipv4Addr],
        local_set: BTreeSet<Ipv4Addr>,
        last_synced_local: &mut Option<BTreeSet<Ipv4Addr>>,
    ) -> ReconcileStatus {
        let _lock = match acquire_controller_lock(&self.state_path) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("WARNING: watch failed acquiring controller lock: {err:#}");
                return ReconcileStatus::RetryableError;
            }
        };
        let cfg = match load_config(&self.config_path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("WARNING: watch failed re-loading config under lock: {err:#}");
                return ReconcileStatus::RetryableError;
            }
        };
        if !cfg.backstop.enabled || !cfg.backstop.gateway_ips.is_empty() {
            self.group_missing_for = None;
            return ReconcileStatus::NoChange;
        }
        let exemption_ready = resolve_uids(&cfg)
            .map(|u| nat_exemption_active(&cfg, &u))
            .unwrap_or(false);
        if !exemption_ready {
            eprintln!(
                "WARNING: watch skipped Gateway IPs refresh because PICKET-EGRESS-NAT exemption is not active."
            );
            return ReconcileStatus::RetryableError;
        }
        match self.sync_via_controller(&cfg, local_ips) {
            ControllerSync::Updated => {
                self.group_missing_for = None;
                *last_synced_local = Some(local_set);
                ReconcileStatus::Updated
            }
            ControllerSync::UpToDate => {
                self.group_missing_for = None;
                *last_synced_local = Some(local_set);
                ReconcileStatus::NoChange
            }
            ControllerSync::GroupMissing => {
                self.group_missing_for = Some(local_set);
                ReconcileStatus::NoChange
            }
            ControllerSync::MissingApiKey => ReconcileStatus::NoChange,
            ControllerSync::RetryableError => ReconcileStatus::RetryableError,
        }
    }
}

impl WatchBackend for LiveWatchBackend {
    fn reconcile(&mut self, last_synced_local: &mut Option<BTreeSet<Ipv4Addr>>) -> ReconcileStatus {
        let cfg = match load_config(&self.config_path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!(
                    "WARNING: watch failed loading config {}: {err:#}",
                    self.config_path.display()
                );
                return ReconcileStatus::RetryableError;
            }
        };
        if !cfg.backstop.enabled || !cfg.backstop.gateway_ips.is_empty() {
            self.group_missing_for = None;
            return ReconcileStatus::NoChange;
        }

        let local_ips = match detect_local_gateway_ipv4s(cfg.backstop.blackhole_ipv4) {
            Ok(ips) => ips,
            Err(err) => {
                eprintln!("WARNING: watch failed detecting local gateway IPv4s: {err:#}");
                return ReconcileStatus::RetryableError;
            }
        };
        let local_set: BTreeSet<Ipv4Addr> = local_ips.iter().copied().collect();
        let active_sources = match active_backstop_snat_sources(cfg.backstop.blackhole_ipv4) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("WARNING: watch failed inspecting active Layer 2 SNAT sources: {err:#}");
                return ReconcileStatus::RetryableError;
            }
        };
        if !active_sources.is_empty() {
            self.group_missing_for = None;
        } else if self.group_missing_for.as_ref() == Some(&local_set) {
            return ReconcileStatus::NoChange;
        }

        if !needs_gateway_group_sync(&local_set, &active_sources, last_synced_local.as_ref()) {
            return ReconcileStatus::NoChange;
        }

        self.apply_locked_sync(&local_ips, local_set, last_synced_local)
    }
}

fn spawn_stderr_monitor(stderr: std::process::ChildStderr, tx: mpsc::SyncSender<WatchEvent>) -> Result<()> {
    let _handle = thread::Builder::new()
        .name("ip-monitor-err".to_string())
        .spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                let Ok(text) = line else { break };
                eprintln!("ip-monitor: {text}");
                if is_overrun_diagnostic(&text) {
                    match tx.try_send(WatchEvent::AddressChanged) {
                        Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    }
                }
            }
        })
        .context("failed spawning ip-monitor stderr reader thread")?;
    Ok(())
}

/// `kicks`: when systemd-timesyncd was last restarted, kept across monitor restarts.
fn spawn_ip_monitor(kicks: Arc<Mutex<Option<Instant>>>) -> Result<(ChildGuard, mpsc::Receiver<WatchEvent>)> {
    let child = Command::new("ip")
        .args(["-4", "monitor", "address", "route"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning `ip -4 monitor address route`")?;
    // Wrap immediately so any later setup failure kills and reaps the child process.
    let mut guard = ChildGuard(child);
    let stdout = guard
        .0
        .stdout
        .take()
        .context("`ip -4 monitor address route` stdout pipe missing")?;
    let stderr = guard
        .0
        .stderr
        .take()
        .context("`ip -4 monitor address route` stderr pipe missing")?;

    let (tx, rx) = mpsc::sync_channel(16);
    spawn_stderr_monitor(stderr, tx.clone())?;
    let _handle = thread::Builder::new()
        .name("ip-monitor".to_string())
        .spawn(move || {
            // A default route that came up before the monitor started.
            if has_default_route() {
                kick_timesync(&kicks);
            }
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(text) if is_relevant_address_event(&text) => {
                        match tx.try_send(WatchEvent::AddressChanged) {
                            Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                            Err(mpsc::TrySendError::Disconnected(_)) => break,
                        }
                    }
                    Ok(text) if is_default_route_added(&text) => kick_timesync(&kicks),
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            if tx.send(WatchEvent::StreamEnded).is_err() {
                // Main watcher loop already exited.
            }
        })
        .context("failed spawning ip-monitor reader thread")?;

    Ok((guard, rx))
}

pub fn run_watch(config_path: &Path, state_path: &Path, debounce: Duration) -> Result<()> {
    let timing = WatchTiming::from_debounce(debounce);
    let mut backend = LiveWatchBackend {
        config_path: config_path.to_path_buf(),
        state_path: state_path.to_path_buf(),
        group_missing_for: None,
    };
    let mut last_synced_local: Option<BTreeSet<Ipv4Addr>> = None;
    let timesync_kicks = Arc::new(Mutex::new(None));

    println!(
        "Watching IPv4 address and default route changes (debounce={}s) for config {}.",
        debounce.as_secs(),
        config_path.display()
    );

    loop {
        match spawn_ip_monitor(Arc::clone(&timesync_kicks)) {
            Ok((child_guard, rx)) => {
                run_watch_stream(&rx, &mut backend, &mut last_synced_local, timing);
                drop(child_guard);
                eprintln!(
                    "WARNING: `ip -4 monitor address route` stream ended; restarting in {RECONNECT_BACKOFF_SECS}s."
                );
            }
            Err(err) => {
                eprintln!("WARNING: {err:#}; retrying in {RECONNECT_BACKOFF_SECS}s.");
            }
        }
        thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_SECS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_additions_are_recognised() {
        assert!(is_default_route_added(
            "default via 203.0.113.1 dev eth4 proto dhcp src 203.0.113.10 metric 1"
        ));
        assert!(is_default_route_added(
            "default via 203.0.113.1 dev eth4 table main proto dhcp"
        ));
        assert!(is_default_route_added(
            "default via 203.0.113.1 dev eth4 table 201 proto static"
        ));
        assert!(is_default_route_added("default dev ppp0 table 202 scope link"));
        // Deletions, unreachable defaults, other routes, address lines.
        assert!(!is_default_route_added(
            "Deleted default via 203.0.113.1 dev eth4 proto dhcp"
        ));
        assert!(!is_default_route_added(
            "unreachable default table 201 metric 4278198272"
        ));
        assert!(!is_default_route_added("blackhole default"));
        assert!(!is_default_route_added(
            "default via 198.51.100.1 dev eth9 table 202 proto dhcp linkdown"
        ));
        assert!(!is_default_route_added(
            "203.0.113.0/24 dev eth4 proto kernel scope link src 203.0.113.10"
        ));
        assert!(!is_default_route_added(
            "2: eth4    inet 203.0.113.10/24 brd 203.0.113.255 scope global dynamic eth4"
        ));
        assert!(!is_relevant_address_event(
            "default via 203.0.113.1 dev eth4 proto dhcp src 203.0.113.10 metric 1"
        ));
    }

    #[test]
    fn timesyncd_restarts_only_while_unsynchronised_and_at_most_every_cooldown() {
        let t0 = Instant::now();
        let mut last = None;
        let mut restarts = 0;
        kick_timesync_with(&mut last, t0, || true, || panic!("synchronised: no restart"));
        assert_eq!(last, None);
        for secs in [0, 1, 14] {
            kick_timesync_with(
                &mut last,
                t0 + Duration::from_secs(secs),
                || false,
                || {
                    restarts += 1;
                    Ok(())
                },
            );
        }
        assert_eq!(restarts, 1, "one restart within the cooldown");
        kick_timesync_with(
            &mut last,
            t0 + TIMESYNC_KICK_COOLDOWN,
            || false,
            || {
                restarts += 1;
                Ok(())
            },
        );
        assert_eq!(restarts, 2);
        // A failed restart is reported, not fatal, and still counts for the cooldown.
        let later = t0 + TIMESYNC_KICK_COOLDOWN * 2;
        kick_timesync_with(&mut last, later, || false, || Err(anyhow::anyhow!("no systemd")));
        assert_eq!(last, Some(later));
    }

    #[test]
    fn filters_relevant_ip_monitor_lines() {
        assert!(is_relevant_address_event(
            "2: eth4    inet 203.0.113.10/24 brd 203.0.113.255 scope global dynamic eth4"
        ));
        assert!(is_relevant_address_event(
            "Deleted 2: eth4    inet 203.0.113.10/24 brd 203.0.113.255 scope global dynamic eth4"
        ));
        assert!(is_relevant_address_event(
            "15: br99    inet 198.51.100.1/24 scope global br99"
        ));
        assert!(is_relevant_address_event(
            "8: wgsrv1    inet 198.51.100.129/25 scope global wgsrv1"
        ));

        // Lifetime continuation lines, loopback, and link-local must be ignored
        assert!(!is_relevant_address_event(
            "       valid_lft 86400sec preferred_lft 86400sec"
        ));
        assert!(!is_relevant_address_event(""));
        assert!(!is_relevant_address_event(
            "1: lo    inet 127.0.0.1/8 scope host lo"
        ));
        assert!(!is_relevant_address_event(
            "4: eth4    inet 169.254.10.2/16 scope link eth4"
        ));
    }

    #[test]
    fn needs_gateway_group_sync_handles_renewal_rotation_vlan_and_empty() {
        let wan1 = Ipv4Addr::new(203, 0, 113, 10);
        let wan1_new = Ipv4Addr::new(203, 0, 113, 11);
        let lan0 = Ipv4Addr::new(198, 51, 100, 1);
        let lan99 = Ipv4Addr::new(198, 51, 100, 99);
        let vpn = Ipv4Addr::new(198, 51, 100, 129);

        // Startup (no baseline yet) reconciles once so offline removals are also cleaned up;
        // once a baseline exists, steady-state renewals make zero controller calls.
        let local = BTreeSet::from([wan1, lan0]);
        let active = BTreeSet::from([wan1, lan0, vpn]);
        assert!(needs_gateway_group_sync(&local, &active, None));
        assert!(!needs_gateway_group_sync(&local, &active, Some(&local)));

        // Netlink ENOBUFS stderr detection
        assert!(is_overrun_diagnostic(
            "netlink receive error No buffer space available (105)"
        ));
        assert!(is_overrun_diagnostic("ENOBUFS while reading netlink"));
        assert!(!is_overrun_diagnostic("normal warning message"));

        // DHCP rotation replaces wan1 with wan1_new -> sync required
        let rotated = BTreeSet::from([wan1_new, lan0]);
        assert!(needs_gateway_group_sync(&rotated, &active, Some(&local)));

        // New VLAN gateway IP added -> sync required
        let with_vlan = BTreeSet::from([wan1, lan0, lan99]);
        assert!(needs_gateway_group_sync(&with_vlan, &active, Some(&local)));

        // VLAN gateway IP removed (still present in kernel ipset) -> sync cleans stale IP
        let active_with_vlan = BTreeSet::from([wan1, lan0, lan99]);
        assert!(needs_gateway_group_sync(
            &local,
            &active_with_vlan,
            Some(&with_vlan)
        ));

        // Transiently empty local IPs (WAN down) -> never push empty list
        assert!(!needs_gateway_group_sync(&BTreeSet::new(), &active, Some(&local)));
    }

    struct ScriptedBackend {
        responses: Vec<ReconcileStatus>,
        calls: usize,
    }

    impl WatchBackend for ScriptedBackend {
        fn reconcile(&mut self, _last_synced_local: &mut Option<BTreeSet<Ipv4Addr>>) -> ReconcileStatus {
            let idx = self.calls;
            self.calls += 1;
            self.responses
                .get(idx)
                .copied()
                .unwrap_or(ReconcileStatus::NoChange)
        }
    }

    #[test]
    fn watcher_debounces_burst_and_retries_transient_errors() {
        let timing = WatchTiming {
            debounce: Duration::from_millis(40),
            max_wait: Duration::from_millis(160),
            retry_base: Duration::from_millis(30),
            max_retries: 3,
        };
        let mut backend = ScriptedBackend {
            // 0: startup NoChange, 1: burst -> RetryableError, 2: retry -> Updated
            responses: vec![
                ReconcileStatus::NoChange,
                ReconcileStatus::RetryableError,
                ReconcileStatus::Updated,
            ],
            calls: 0,
        };
        let (tx, rx) = mpsc::sync_channel(16);
        let producer = thread::spawn(move || {
            // Let startup reconcile settle
            thread::sleep(Duration::from_millis(20));
            // Burst of 5 rapid events should coalesce into 1 reconcile call
            for _ in 0..5 {
                tx.send(WatchEvent::AddressChanged).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
            // Wait long enough for debounce (40ms) + first retry (30ms) + margin
            thread::sleep(Duration::from_millis(150));
            tx.send(WatchEvent::StreamEnded).unwrap();
        });

        let mut synced = None;
        run_watch_stream(&rx, &mut backend, &mut synced, timing);
        producer.join().unwrap();
        assert_eq!(backend.calls, 3, "expected startup + 1 coalesced burst + 1 retry");
    }

    #[test]
    fn watcher_flapping_respects_max_wait_cap() {
        let timing = WatchTiming {
            debounce: Duration::from_millis(50),
            max_wait: Duration::from_millis(100),
            retry_base: Duration::from_millis(30),
            max_retries: 1,
        };
        let mut backend = ScriptedBackend {
            responses: vec![ReconcileStatus::NoChange, ReconcileStatus::Updated],
            calls: 0,
        };
        let (tx, rx) = mpsc::sync_channel(16);
        let producer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            // Keep sending events faster than debounce (every 20ms for 160ms) -> must still fire at max_wait
            for _ in 0..8 {
                tx.send(WatchEvent::AddressChanged).unwrap();
                thread::sleep(Duration::from_millis(20));
            }
            thread::sleep(Duration::from_millis(80));
            tx.send(WatchEvent::StreamEnded).unwrap();
        });

        let mut synced = None;
        run_watch_stream(&rx, &mut backend, &mut synced, timing);
        producer.join().unwrap();
        assert!(
            backend.calls >= 2,
            "continuous flapping must still trigger reconcile once max_wait elapses (calls={})",
            backend.calls
        );
    }
}
