use std::collections::BTreeSet;
use std::env;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::command::system_command;
use crate::config::{GuardConfig, load_config, resolve_uids};
use crate::iptables::{
    BackstopSnatCoverage, backstop_snat_coverage, detect_local_gateway_ipv4s, nat_exemption_active,
};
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

/// How often the loop shows systemd that it still runs, well within `WatchdogSec=` of the unit.
const ALIVE_INTERVAL: Duration = Duration::from_secs(300);

/// systemd restarts a watcher that hangs and stops calling this. The unit stays active meanwhile, so
/// a check can't tell.
fn tell_systemd_alive() {
    notify_systemd("WATCHDOG=1");
}

/// Tells systemd about this service's state, if it is one that systemd listens to.
pub fn notify_systemd(state: &str) {
    if let Some(socket) = env::var_os("NOTIFY_SOCKET")
        && let Err(err) = notify(&socket, state)
    {
        eprintln!("WARNING: cannot tell systemd {state}: {err}");
    }
}

fn notify(socket: &OsStr, state: &str) -> std::io::Result<()> {
    let from = UnixDatagram::unbound()?;
    from.set_nonblocking(true)?;
    from.send_to(state.as_bytes(), socket).map(drop)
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
        tell_systemd_alive();
        let until_retry = next_retry.map(|at| at.saturating_duration_since(Instant::now()));
        match rx.recv_timeout(until_retry.unwrap_or(ALIVE_INTERVAL).min(ALIVE_INTERVAL)) {
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if next_retry.is_some_and(|at| at <= Instant::now()) {
                    apply_reconcile_step(
                        backend,
                        last_synced_local,
                        timing,
                        &mut retry_attempt,
                        &mut next_retry,
                    );
                }
            }
            Ok(WatchEvent::AddressChanged) => {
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
            Ok(WatchEvent::StreamEnded) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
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
    /// Whether the controller was already found without a gateway-IP group for this local IP set.
    /// Any active rule, even one for stale addresses only, means it was provisioned since.
    fn known_unprovisioned(
        &mut self,
        coverage: &BackstopSnatCoverage,
        local_set: &BTreeSet<Ipv4Addr>,
    ) -> bool {
        if coverage.is_active() {
            self.group_missing_for = None;
        }
        self.group_missing_for.as_ref() == Some(local_set)
    }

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
            // Nothing to do until an address changes.
            Ok(GroupSyncOutcome::UpToDate | GroupSyncOutcome::GroupRenamed) => ControllerSync::UpToDate,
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
        if cfg.basic || !cfg.backstop.enabled || !cfg.backstop.gateway_ips.is_empty() {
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
                // Said once for these addresses.
                eprintln!(
                    "WARNING: watch found no Gateway IPs group in UniFi that the guard knows as its own, so none was \
                     updated; run 'picket-unifi-guard provision-unifi' unless the backstop was never provisioned"
                );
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
        if cfg.basic || !cfg.backstop.enabled || !cfg.backstop.gateway_ips.is_empty() {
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
        // The gateway-IP group is shared by every WAN's rule, so any source missing from all of
        // them needs a group sync; a gap on one uplink only is left to `check --repair`.
        let coverage = match backstop_snat_coverage(cfg.backstop.blackhole_ipv4) {
            Ok(coverage) => coverage,
            Err(err) => {
                eprintln!("WARNING: watch failed inspecting active Layer 2 SNAT sources: {err:#}");
                return ReconcileStatus::RetryableError;
            }
        };
        if self.known_unprovisioned(&coverage, &local_set) {
            return ReconcileStatus::NoChange;
        }

        let active_sources = coverage.covered_somewhere(&local_set);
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

fn spawn_ip_monitor() -> Result<(ChildGuard, mpsc::Receiver<WatchEvent>)> {
    let child = system_command("ip")
        .args(["-4", "monitor", "address"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning `ip -4 monitor address`")?;
    // Wrap immediately so any later setup failure kills and reaps the child process.
    let mut guard = ChildGuard(child);
    let stdout = guard
        .0
        .stdout
        .take()
        .context("`ip -4 monitor address` stdout pipe missing")?;
    let stderr = guard
        .0
        .stderr
        .take()
        .context("`ip -4 monitor address` stderr pipe missing")?;

    let (tx, rx) = mpsc::sync_channel(16);
    spawn_stderr_monitor(stderr, tx.clone())?;
    let _handle = thread::Builder::new()
        .name("ip-monitor".to_string())
        .spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(text) if is_relevant_address_event(&text) => {
                        match tx.try_send(WatchEvent::AddressChanged) {
                            Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                            Err(mpsc::TrySendError::Disconnected(_)) => break,
                        }
                    }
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

    println!(
        "Watching IPv4 address changes (debounce={}s) for config {}.",
        debounce.as_secs(),
        config_path.display()
    );

    loop {
        match spawn_ip_monitor() {
            Ok((child_guard, rx)) => {
                run_watch_stream(&rx, &mut backend, &mut last_synced_local, timing);
                drop(child_guard);
                eprintln!(
                    "WARNING: `ip -4 monitor address` stream ended; restarting in {RECONNECT_BACKOFF_SECS}s."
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
    use crate::iptables::{backstop_snat_coverage_from_dump, parse_table_save};

    #[test]
    fn systemd_gets_the_sign_of_life() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("notify");
        assert!(notify(path.as_os_str(), "WATCHDOG=1").is_err());
        let systemd = UnixDatagram::bind(&path).unwrap();
        notify(path.as_os_str(), "WATCHDOG=1").unwrap();
        let mut buf = [0; 32];
        let len = systemd.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"WATCHDOG=1");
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
    fn active_rules_for_stale_addresses_end_the_unprovisioned_state() {
        let coverage = |rules: &str| {
            let save = format!(
                "*nat\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_POSTROUTING_USER_HOOK - [0:0]\n{rules}COMMIT\n"
            );
            let dump = parse_table_save(&save, "nat", Some("POSTROUTING")).unwrap();
            backstop_snat_coverage_from_dump(&dump, Ipv4Addr::new(192, 0, 2, 1)).unwrap()
        };
        let local = BTreeSet::from([Ipv4Addr::new(198, 51, 100, 10)]);
        let mut backend = LiveWatchBackend {
            config_path: PathBuf::new(),
            state_path: PathBuf::new(),
            group_missing_for: Some(local.clone()),
        };
        assert!(backend.known_unprovisioned(&coverage(""), &local));
        let nowhere =
            "-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 ! -o + -j SNAT --to-source 192.0.2.1\n";
        assert!(backend.known_unprovisioned(&coverage(nowhere), &local));

        // Provisioned since, but for an address the gateway no longer has.
        let stale =
            "-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth8 -j SNAT --to-source 192.0.2.1\n";
        assert!(coverage(stale).covered_somewhere(&local).is_empty());
        assert!(!backend.known_unprovisioned(&coverage(stale), &local));
        assert!(!backend.known_unprovisioned(&coverage(""), &local));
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
