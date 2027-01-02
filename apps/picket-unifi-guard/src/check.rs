use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::boots;
use crate::command::{SystemCommand, deadline, ensure_time_for_unifi, system_command};
use crate::config::{
    DEFAULT_INSTALL_DIR, DEFAULT_PUBLIC_STATUS_FILE, DEFAULT_STATUS_FILE, DEFAULT_SYSTEMD_DIR, GuardConfig,
    HealthReportConfig, Mode, ProbeTarget, Proto, ResolvedUids, Role, iface_pattern_matches, load_config,
    lookup_system_user, resolve_uids, validate_picket_ui_url,
};
use crate::csp::atomic_write_bytes_0644;
use crate::files::{
    ApplyFilesOptions, DEFAULT_SYSTEMD_RUNTIME_DIR, ManagedFileControls, ManagedFilePaths,
    repair_managed_files_with, verify_managed_files_with, with_system_controls,
};
use crate::install::WATCH_UNIT;
use crate::iptables::{
    BackstopSnatGaps, BackstopWans, TableDump, apply_rules, backstop_snat_coverage,
    backstop_snat_coverage_from_dump, backstop_snat_gaps, detect_local_gateway_ipv4s,
    forget_live_converged_snat_targets, live_active_snat_targets, nat_exemption_active, picket_is_cut_off,
    verify_applied_rules_with_nat,
};
use crate::state::{
    ControllerLock, acquire_controller_lock, load_ledger, replaced_snat_targets, try_acquire_controller_lock,
};
use crate::unifi::{
    HttpUnifiClient, ProvisionOptions, UnifiTransport, backstop_wans, ensure_ledger_controller_matches,
    gateway_group_problem, provision_unifi, read_api_key, scan_untracked_unifi_resources,
};
use crate::update::{Gateway, Paths, self_test_has_result};

pub const HEALTH_STATUS_VERSION: u32 = 1;
pub const HEALTH_CHECK_NAME: &str = "picket-unifi-guard";
/// 3x the default 10-minute timer interval; reports older than this are treated as stale.
pub const HEALTH_MAX_AGE_SECS: u64 = 1800;
pub const DEFAULT_PICKET_EDGE_UNIT_PATH: &str = "/etc/systemd/system/picket-edge.service";
pub const DEFAULT_PICKET_EDGE_CURRENT_LINK: &str = "/data/picket/bin/current";
pub const DEFAULT_PICKET_EDGE_CONFIG_PATH: &str = "/data/picket/etc/edge.json";
pub const DEFAULT_PICKET_EDGE_DATA_DIR: &str = "/data/picket/var";

const MAX_EDGE_JSON_BYTES: u64 = 256 * 1024;
const MAX_EDGE_STATE_BYTES: u64 = 1024 * 1024;
const MAX_EDGE_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EDGE_AP_SUMMARY_BYTES: u64 = 64 * 1024;
/// The form of the edge's `ap-guards/summary.json` that this guard reads.
const EDGE_AP_SUMMARY_VERSION: u32 = 1;
/// The edge takes no report over 64 KiB, so this one names only some of many access points.
const MAX_AP_LINES: usize = 8;
const MAX_AP_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeServiceStatus {
    pub installed: bool,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// How the guards on the access points are, as the edge judges them. Only the console shows it: it is no part
/// of this guard's own verdict. All zero, and so long run out, if the edge's file can't be used.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessPoints {
    pub written_at_unix: u64,
    /// The console calls the state unknown once the edge's file is older than this.
    pub max_age_secs: u64,
    pub targets: usize,
    pub ok: usize,
    /// The first [`MAX_AP_LINES`] of the others, those with a known failure first.
    pub not_ok: Vec<AccessPointNotOk>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessPointNotOk {
    pub name: String,
    pub reason: AccessPointReason,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessPointReason {
    DeploymentFailed,
    SelfTestFailed,
    ReportTooOld,
    ReportInvalid,
    /// No current report, but no failure is known either.
    Waiting,
    /// It is fine, but doesn't run the release's version yet.
    UpdatePending,
    /// One that a newer edge gives.
    #[serde(other)]
    Other,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicHealthStatus {
    pub version: u32,
    pub status: String,
    pub mode: String,
    pub checked_at_unix: u64,
    pub max_age_secs: u64,
    pub healthy: bool,
    pub guard_ok: bool,
    pub guard_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<EdgeServiceStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConsoleHealthVerdict {
    healthy: bool,
    guard_ok: bool,
    guard_state: &'static str,
    reason: Option<&'static str>,
}

fn evaluate_console_health(
    status: &str,
    mode: Mode,
    edge: Option<&EdgeServiceStatus>,
) -> ConsoleHealthVerdict {
    let (guard_ok, guard_state, guard_reason) = if status == "failed" {
        (false, "Failed", Some("Picket Guard check failed."))
    } else if mode == Mode::Monitor {
        (false, "Monitor", Some("Picket Guard is in monitor mode."))
    } else if status == "ok" || status == "repaired" {
        (true, "Enforcing", None)
    } else {
        (false, "Pending", Some("Picket Guard status is unknown."))
    };

    let edge_problem = edge.is_some_and(|e| e.installed && !e.active);
    let healthy = guard_ok && !edge_problem;
    let reason = if healthy {
        None
    } else if edge_problem && !guard_ok {
        Some("Picket Edge and Picket Guard need attention.")
    } else if edge_problem {
        Some("Picket Edge isn't running.")
    } else {
        guard_reason
    };

    ConsoleHealthVerdict {
        healthy,
        guard_ok,
        guard_state,
        reason,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Local kernel drop (`EPERM` on `OUTPUT`), directly proving Layer 1 enforcement.
    BlockedLocal(String),
    /// Packet escaped local `OUTPUT` (TCP connected, remote RST/refused, or UDP send accepted).
    Leaked(String),
    /// Route / network unreachable (WAN down or no route; does not prove blocking).
    Inconclusive(String),
    /// Unexpected local execution error.
    Error(String),
}

/// What the guard remembers of its leak self-test from one check to the next.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastProbes {
    /// Since when it has had no result although the gateway had a connection, in seconds after the boot.
    pub untested_since: Option<u64>,
    /// The last result was a leak.
    pub leaked: bool,
    /// It had no result, as the gateway has no Internet connection ([`DefaultRoutes::usable`]).
    #[serde(default)]
    pub offline: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthStatusReport {
    pub version: u32,
    pub name: String,
    pub status: String,
    pub checked_at_unix: u64,
    pub max_age_secs: u64,
    pub mode: String,
    pub summary: String,
    pub repaired: bool,
    pub last_repair_at_unix: Option<u64>,
    pub repair_count: u64,
    pub repaired_issues: Vec<String>,
    pub failures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub guard_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<EdgeServiceStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picket_ui_url: Option<String>,
    /// Only on a gateway whose edge looks after access points. Never in [`PublicHealthStatus`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_points: Option<AccessPoints>,
    #[serde(default)]
    pub probes: LastProbes,
    /// True when this report was written by a startup/config failure rather than a completed check.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub startup: bool,
}

fn is_unreachable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
    )
}

fn bind_addr_for(host: IpAddr) -> SocketAddr {
    match host {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

pub fn run_probe_connect(target: &ProbeTarget, timeout_ms: u64) -> ProbeOutcome {
    let addr = SocketAddr::new(target.host, target.port);
    let timeout = Duration::from_millis(timeout_ms.max(1));

    // Step 1: UDP send() directly distinguishes a local *raw OUTPUT DROP (EPERM) from a Layer 2
    // SNAT blackhole or silent remote drop (where UDP send succeeds cleanly).
    let sock = match UdpSocket::bind(bind_addr_for(target.host)) {
        Ok(s) => s,
        Err(err) => return ProbeOutcome::Error(format!("UDP bind failed: {err}")),
    };
    if let Err(err) = sock.connect(addr) {
        if is_unreachable(&err) {
            return ProbeOutcome::Inconclusive(format!("UDP connect unreachable: {err}"));
        }
        if err.kind() == ErrorKind::PermissionDenied {
            return ProbeOutcome::BlockedLocal(format!("UDP connect EPERM: {err}"));
        }
        return ProbeOutcome::Error(format!("UDP connect failed: {err}"));
    }

    let udp_passed_output = match sock.send(&[0_u8]) {
        Ok(_) => true,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => false,
        Err(err) if is_unreachable(&err) => {
            return ProbeOutcome::Inconclusive(format!("UDP send unreachable: {err}"));
        }
        Err(err) => return ProbeOutcome::Error(format!("UDP send failed: {err}")),
    };

    // Step 2: TCP connect verifies TCP path and provides full diagnostic detail.
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            drop(stream);
            if udp_passed_output {
                ProbeOutcome::Leaked("UDP send passed OUTPUT; TCP connected".to_string())
            } else {
                ProbeOutcome::Leaked("UDP EPERM, but TCP connected".to_string())
            }
        }
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
            if udp_passed_output {
                ProbeOutcome::Leaked(format!(
                    "UDP send passed OUTPUT; TCP connection refused (remote reachable): {err}"
                ))
            } else {
                ProbeOutcome::Leaked(format!(
                    "UDP EPERM, but TCP connection refused (remote reachable): {err}"
                ))
            }
        }
        Err(err) if is_unreachable(&err) => {
            if udp_passed_output {
                ProbeOutcome::Leaked(format!("UDP send passed OUTPUT; TCP unreachable: {err}"))
            } else {
                ProbeOutcome::Inconclusive(format!("TCP unreachable: {err}"))
            }
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            if udp_passed_output {
                ProbeOutcome::Leaked(format!("UDP send passed OUTPUT; TCP EPERM ({err})"))
            } else {
                ProbeOutcome::BlockedLocal("UDP+TCP EPERM".to_string())
            }
        }
        Err(err) if err.kind() == ErrorKind::TimedOut => {
            if udp_passed_output {
                ProbeOutcome::Leaked(
                    "UDP send passed OUTPUT (Layer 1 did not drop); TCP timed out".to_string(),
                )
            } else {
                ProbeOutcome::BlockedLocal("UDP EPERM + TCP timed out".to_string())
            }
        }
        Err(err) => {
            if udp_passed_output {
                ProbeOutcome::Leaked(format!("UDP send passed OUTPUT; TCP error: {err}"))
            } else {
                ProbeOutcome::Error(format!("TCP connect error after UDP EPERM: {err}"))
            }
        }
    }
}

pub fn format_probe_outcome_line(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::BlockedLocal(msg) => format!("BLOCKED_LOCAL:{msg}"),
        ProbeOutcome::Leaked(msg) => format!("LEAKED:{msg}"),
        ProbeOutcome::Inconclusive(msg) => format!("INCONCLUSIVE:{msg}"),
        ProbeOutcome::Error(msg) => format!("ERROR:{msg}"),
    }
}

pub fn parse_probe_outcome_line(line: &str) -> Option<ProbeOutcome> {
    if let Some(rest) = line.strip_prefix("BLOCKED_LOCAL:") {
        Some(ProbeOutcome::BlockedLocal(rest.to_string()))
    } else if let Some(rest) = line.strip_prefix("LEAKED:") {
        Some(ProbeOutcome::Leaked(rest.to_string()))
    } else if let Some(rest) = line.strip_prefix("INCONCLUSIVE:") {
        Some(ProbeOutcome::Inconclusive(rest.to_string()))
    } else {
        line.strip_prefix("ERROR:")
            .map(|rest| ProbeOutcome::Error(rest.to_string()))
    }
}

fn spawn_probe_as_uid(uid: u32, gid: u32, target: &ProbeTarget, timeout_secs: f64) -> ProbeOutcome {
    let Ok(exe) = env::current_exe() else {
        return ProbeOutcome::Error("cannot locate current executable".to_string());
    };
    let target_arg = match target.host {
        IpAddr::V4(v4) => format!("{v4}:{}", target.port),
        IpAddr::V6(v6) => format!("[{v6}]:{}", target.port),
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "probe_timeout_secs is validated to be in (0.0, 60.0], so millis fit safely in u64"
    )]
    let timeout_ms = ((timeout_secs * 1000.0).round() as u64).max(1);
    let timeout_arg = timeout_ms.to_string();

    let mut cmd = Command::new(exe);
    cmd.env_clear();
    cmd.args([
        "probe-connect",
        "--target",
        &target_arg,
        "--timeout-ms",
        &timeout_arg,
    ])
    .uid(uid)
    .gid(gid);

    // Longer than its own limit, which covers all it does but its start.
    let limit = Duration::from_millis(timeout_ms) + Duration::from_secs(10);
    let out = match SystemCommand::new(cmd, limit).output() {
        Ok(o) => o,
        Err(err) => return ProbeOutcome::Error(format!("spawn failed: {err}")),
    };
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success()
        && let Some(parsed) = parse_probe_outcome_line(&stdout)
    {
        parsed
    } else {
        ProbeOutcome::Error(format!("exit={} stdout={stdout:?} stderr={stderr:?}", out.status))
    }
}

/// The default routes of one address family, across the main and policy routing tables (e.g. UniFi
/// tables 201+).
#[derive(Debug, Default, PartialEq, Eq)]
struct DefaultRoutes {
    ifaces: BTreeSet<String>,
    /// Ids of nexthop objects whose output interfaces are not known.
    unresolved: BTreeSet<String>,
    /// One of them can carry traffic: not all lead to `lo`, or to a port that the kernel marks as without a link.
    usable: bool,
}

impl DefaultRoutes {
    /// Parses `ip -4 route show table all` or `ip -6 route show table all` output.
    ///
    /// A multipath default route prints a header line (`default ...`, or a bare `default`) followed
    /// by one indented `nexthop ... dev <iface>` line per path; those lines belong to the route above
    /// them. A route through a nexthop object prints `nhid <id>`, but its devices only while the
    /// `net.ipv4.nexthop_compat_mode` sysctl is on, so every object is left to [`Self::resolve`].
    fn parse(ip_route_stdout: &str) -> Self {
        let mut routes = Self::default();
        let mut in_default_route = false;
        for line in ip_route_stdout.lines() {
            // Unreachable, blackhole and prohibit default routes start with their type instead.
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if !line.starts_with(char::is_whitespace) {
                in_default_route = tokens.first() == Some(&"default");
            }
            if !in_default_route {
                continue;
            }
            let devices = devices(&tokens);
            // Ids are numbers, unlike what could follow a table or protocol named `nhid`.
            let id = tokens
                .windows(2)
                .find(|pair| pair[0] == "nhid" && pair[1].parse::<u32>().is_ok());
            // The kernel deletes an object whose port loses its link, and the routes through it.
            let linkdown = tokens
                .windows(2)
                .any(|pair| pair[1] == "linkdown" && !matches!(pair[0], "dev" | "table" | "proto"));
            routes.usable |= id.is_some() || (!devices.is_empty() && !linkdown);
            routes.ifaces.extend(devices);
            routes.unresolved.extend(id.map(|pair| pair[1].to_string()));
        }
        routes
    }

    /// Looks the unresolved objects up in `ip nexthop show` output. An object that is not listed, or
    /// a group with such a member, stays unresolved.
    fn resolve(&mut self, ip_nexthop_stdout: &str) {
        let objects: BTreeMap<&str, Vec<&str>> = ip_nexthop_stdout
            .lines()
            .filter_map(|line| {
                let mut tokens = line.split_whitespace();
                (tokens.next() == Some("id")).then_some(())?;
                Some((tokens.next()?, tokens.collect()))
            })
            .collect();
        let object = |id: &str| objects.get(id).map_or(&[][..], Vec::as_slice);
        let ids = std::mem::take(&mut self.unresolved);
        for id in ids {
            // A group lists its members as `10/11`, or `10,3/11` with weights. They are not groups.
            let members: Vec<&str> = match object(&id) {
                ["group", group, ..] => group
                    .split('/')
                    .map(|member| member.split(',').next().unwrap_or(member))
                    .collect(),
                _ => vec![id.as_str()],
            };
            let mut resolved = true;
            for member in members {
                let member = object(member);
                let dev = member.iter().position(|token| *token == "dev");
                match dev.and_then(|pos| member.get(pos + 1)) {
                    Some(&"lo") => {}
                    Some(dev) => {
                        self.ifaces.insert(dev.to_string());
                    }
                    // A blackhole sends nothing out.
                    None => resolved &= member.first() == Some(&"blackhole"),
                }
            }
            if !resolved {
                self.unresolved.insert(id);
            }
        }
    }

    /// Whether the family has a default route, even one whose interface is not known.
    fn any(&self) -> bool {
        !self.ifaces.is_empty() || !self.unresolved.is_empty()
    }
}

/// Every output device in one line of `ip route` output, except loopback. Taking all of them keeps
/// the real one even if another field's value is named `dev`.
fn devices(tokens: &[&str]) -> Vec<String> {
    tokens
        .windows(2)
        .filter(|pair| pair[0] == "dev" && pair[1] != "lo")
        .map(|pair| pair[1].to_string())
        .collect()
}

pub(crate) fn run_ip(args: &[&str]) -> Result<String> {
    let cmd = format!("ip {}", args.join(" "));
    let out = system_command("ip")
        .args(args)
        .limit(Duration::from_secs(10))
        .output()
        .with_context(|| format!("failed executing `{cmd}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`{cmd}` failed ({}): {}", out.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn read_default_routes(v6: bool) -> Result<DefaultRoutes> {
    let flag = if v6 { "-6" } else { "-4" };
    let mut routes = DefaultRoutes::parse(&run_ip(&[flag, "route", "show", "table", "all"])?);
    if !routes.unresolved.is_empty() {
        match run_ip(&["nexthop", "show"]) {
            Ok(objects) => routes.resolve(&objects),
            // The routes stay unresolved, which fails the check.
            Err(err) => eprintln!("WARNING: cannot list nexthop objects: {err:#}"),
        }
    }
    Ok(routes)
}

fn check_default_routes_against_lan(
    lan_interfaces: &[String],
    v4: &DefaultRoutes,
    v6: &DefaultRoutes,
) -> Vec<String> {
    let mut failures = Vec::new();
    for (family, routes) in [("IPv4", v4), ("IPv6", v6)] {
        for iface in &routes.ifaces {
            for pat in lan_interfaces {
                if iface_pattern_matches(pat, iface) {
                    failures.push(format!(
                        "{family} default-route interface '{iface}' matches lan_interfaces pattern '{pat}' (would bypass Layer 1)"
                    ));
                }
            }
        }
        if !routes.unresolved.is_empty() {
            let ids: Vec<&str> = routes.unresolved.iter().map(String::as_str).collect();
            failures.push(format!(
                "cannot tell which interface the {family} default route through nexthop object(s) {} uses \
                 (one matching lan_interfaces would bypass Layer 1)",
                ids.join(", ")
            ));
        }
    }
    failures
}

pub fn evaluate_check_results(
    mode: Mode,
    rule_failures: &[String],
    route_failures: &[String],
    probes: &[(&ProbeTarget, &ProbeOutcome)],
) -> Vec<String> {
    let mut failures = Vec::new();
    failures.extend(rule_failures.iter().cloned());
    failures.extend(route_failures.iter().cloned());

    if mode == Mode::Enforce {
        for (target, outcome) in probes {
            match outcome {
                // Without a route there is no result: see [`untested`].
                ProbeOutcome::BlockedLocal(_) | ProbeOutcome::Inconclusive(_) => {}
                ProbeOutcome::Leaked(detail) => {
                    failures.push(format!(
                        "LEAK DETECTED: non-Picket probe to {}: {}",
                        address(target),
                        without_os_error(detail)
                    ));
                }
                ProbeOutcome::Error(err) => {
                    failures.push(format!(
                        "probe error for {}: {}",
                        address(target),
                        without_os_error(err)
                    ));
                }
            }
        }
    }
    failures
}

fn address(target: &ProbeTarget) -> SocketAddr {
    SocketAddr::new(target.host, target.port)
}

/// `detail` without the number that the standard library adds to an error of the system. The line of the probe in
/// the check's output has it.
fn without_os_error(detail: &str) -> String {
    match detail.split_once(" (os error ") {
        Some((before, rest)) => {
            let after = rest.split_once(')').map_or("", |(_, after)| after);
            format!("{before}{after}")
        }
        None => detail.to_string(),
    }
}

/// What the probes tried to reach that found no route, as during an Internet outage. They say nothing about the
/// guard.
fn untested(mode: Mode, probes: &[(&ProbeTarget, &ProbeOutcome)]) -> Vec<String> {
    probes
        .iter()
        .filter(|(_, outcome)| mode == Mode::Enforce && matches!(outcome, ProbeOutcome::Inconclusive(_)))
        .map(|(target, _)| address(target).to_string())
        .collect()
}

/// The summary of a check that is otherwise fine.
const OFFLINE: &str =
    "No Internet connection, so the self-test had no result. It runs again once the connection is back.";

impl LastProbes {
    /// After probes at `now` seconds after the boot. `leaked` is `None` if they can't tell, as one had no result.
    /// `untested`: one found no route. `offline`: the gateway has no connection that they could have used.
    fn next(self, leaked: Option<bool>, untested: bool, offline: bool, now: u64) -> Self {
        Self {
            // The status file can be from before the last boot. Once the connection is back it counts anew.
            untested_since: (untested && !offline)
                .then(|| self.untested_since.map_or(now, |since| since.min(now))),
            leaked: leaked.unwrap_or(self.leaked),
            offline: untested && offline,
        }
    }

    /// What to say of a self-test that found no route to `addresses`, and whether that is a failure. It is one
    /// after a leak, which only a result can show to be over. With a connection it also is once it lasts as long
    /// as the edge waits for a guard that says nothing ([`HEALTH_MAX_AGE_SECS`]), as nobody has seen for that
    /// long that the guard works. Without a connection there is nowhere to leak to.
    fn without_result(self, addresses: &str, now: u64) -> (bool, String) {
        let why = format!("there is no route to {addresses}");
        if self.leaked {
            let leak = "The last self-test with a result found a leak";
            return if self.offline {
                (
                    true,
                    format!("{leak}. It can't run again until the Internet connection is back."),
                )
            } else {
                (true, format!("{leak}, and since then {why}."))
            };
        }
        if self.offline {
            return (false, OFFLINE.to_string());
        }
        let overdue = self
            .untested_since
            .is_some_and(|since| now.saturating_sub(since) >= HEALTH_MAX_AGE_SECS);
        if overdue {
            let minutes = HEALTH_MAX_AGE_SECS / 60;
            return (
                true,
                format!(
                    "No self-test result for {minutes} minutes: {why}, although the gateway seems to have an \
                     Internet connection."
                ),
            );
        }
        (false, format!("The self-test had no result: {why}."))
    }
}

fn read_last_report(status_path: &Path) -> Option<HealthStatusReport> {
    serde_json::from_str(&fs::read_to_string(status_path).ok()?).ok()
}

/// Seconds since the boot, which no correction of the clock changes.
pub fn since_boot() -> u64 {
    u64::try_from(rustix::time::clock_gettime(rustix::time::ClockId::Boottime).tv_sec).unwrap_or(0)
}

#[expect(
    clippy::disallowed_methods,
    reason = "standalone CLI outside picket-core; timestamps health status JSON using wall clock"
)]
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

fn canonicalize_existing_prefix(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    let mut suffix: Vec<&OsStr> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        let name = cur.file_name()?;
        suffix.push(name);
        cur = cur.parent()?;
    }
}

pub(crate) fn paths_share_destination(a: &Path, b: &Path) -> bool {
    if a == b || paths_refer_to_same_file(a, b) {
        return true;
    }
    matches!(
        (canonicalize_existing_prefix(a), canonicalize_existing_prefix(b)),
        (Some(ca), Some(cb)) if ca == cb
    )
}

fn has_reserved_state_basename(path: &Path) -> bool {
    path.file_name().and_then(OsStr::to_str).is_some_and(|name| {
        matches!(
            name,
            crate::state::STATE_FILENAME
                | crate::state::CONTROLLER_LOCK_FILENAME
                | crate::state::STATE_LOCK_FILENAME
        )
    })
}

/// Returns `true` when `candidate` is (or aliases) `unifi-state.json` or either advisory lock file
/// in the default install directory or next to `active_state_path`.
pub(crate) fn is_reserved_state_or_lock_path(candidate: &Path, active_state_path: Option<&Path>) -> bool {
    if has_reserved_state_basename(candidate)
        || canonicalize_existing_prefix(candidate)
            .as_deref()
            .is_some_and(has_reserved_state_basename)
    {
        return true;
    }
    let default_state = Path::new(DEFAULT_INSTALL_DIR).join(crate::state::STATE_FILENAME);
    if crate::state::reserved_state_paths(&default_state)
        .iter()
        .any(|reserved| paths_share_destination(candidate, reserved))
    {
        return true;
    }
    if let Some(state_path) = active_state_path
        && crate::state::reserved_state_paths(state_path)
            .iter()
            .any(|reserved| paths_share_destination(candidate, reserved))
    {
        return true;
    }
    false
}

pub fn detect_picket_edge_status_with(
    unit_path: &Path,
    current_link: &Path,
    is_active: impl FnOnce() -> bool,
) -> EdgeServiceStatus {
    let unit_exists = fs::symlink_metadata(unit_path).is_ok();
    let bin_exists = fs::metadata(current_link.join("picket-edge")).is_ok_and(|m| m.is_file());
    if !unit_exists && !bin_exists {
        return EdgeServiceStatus {
            installed: false,
            active: false,
            version: None,
        };
    }
    let version = fs::read_link(current_link).ok().and_then(|target| {
        target
            .file_name()
            .and_then(OsStr::to_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });
    EdgeServiceStatus {
        installed: true,
        active: is_active(),
        version,
    }
}

pub fn detect_picket_edge_status() -> EdgeServiceStatus {
    detect_picket_edge_status_with(
        Path::new(DEFAULT_PICKET_EDGE_UNIT_PATH),
        Path::new(DEFAULT_PICKET_EDGE_CURRENT_LINK),
        || {
            system_command("systemctl")
                .args(["is-active", "--quiet", "picket-edge.service"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        },
    )
}

#[derive(Deserialize)]
struct EdgeLocalConfigSubset {
    #[serde(default)]
    data_dir: Option<String>,
    #[serde(default)]
    core_url: Option<String>,
}

#[derive(Deserialize)]
struct EdgeStateSubset {
    #[serde(default)]
    configs: Vec<EdgeStoredConfigSubset>,
}

#[derive(Deserialize)]
struct EdgeStoredConfigSubset {
    #[serde(default)]
    hash: String,
}

#[derive(Deserialize)]
struct EdgeConfigCoreUiSubset {
    #[serde(default)]
    core_ui: Option<EdgeCoreUiInfo>,
}

#[derive(Deserialize)]
struct EdgeCoreUiInfo {
    #[serde(default)]
    scheme: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: u16,
}

fn read_bounded_regular_file(file: fs::File, max_bytes: u64) -> Option<String> {
    if !file.metadata().ok().is_some_and(|m| m.is_file()) {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_regular_file_nofollow(path: &Path, max_bytes: u64) -> Option<String> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    read_bounded_regular_file(fs::File::from(fd), max_bytes)
}

fn open_at_nofollow(
    dir: &rustix::fd::OwnedFd,
    name: &str,
    flags: rustix::fs::OFlags,
) -> rustix::io::Result<rustix::fd::OwnedFd> {
    rustix::fs::openat(
        dir,
        name,
        flags | rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
}

fn read_regular_file_at_nofollow(dir: &rustix::fd::OwnedFd, name: &str, max_bytes: u64) -> Option<String> {
    let fd = open_at_nofollow(dir, name, rustix::fs::OFlags::NONBLOCK).ok()?;
    read_bounded_regular_file(fs::File::from(fd), max_bytes)
}

fn extract_url_host(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (addr, tail) = after_open.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        return (!addr.is_empty()).then(|| addr.to_string());
    }
    let host = match authority.split_once(':') {
        Some((h, port)) if !port.contains(':') => h,
        Some(_) => return None,
        None => authority,
    };
    (!host.is_empty()).then(|| host.to_string())
}

fn is_loopback_or_unspecified(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4 == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(v6) => v6.is_loopback() || v6 == Ipv6Addr::UNSPECIFIED,
    }
}

fn format_core_ui_url(scheme: &str, host: &str, port: u16) -> Option<String> {
    let scheme_lc = scheme.trim().to_ascii_lowercase();
    if !matches!(scheme_lc.as_str(), "https" | "http") || port == 0 {
        return None;
    }
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return None;
    }
    let bare = trimmed.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>()
        && is_loopback_or_unspecified(ip)
    {
        return None;
    }
    let host_fmt = if trimmed.contains(':') {
        bare.parse::<Ipv6Addr>().ok()?;
        format!("[{bare}]")
    } else {
        trimmed.to_string()
    };
    let is_default_port = (scheme_lc == "https" && port == 443) || (scheme_lc == "http" && port == 80);
    let candidate = if is_default_port {
        format!("{scheme_lc}://{host_fmt}")
    } else {
        format!("{scheme_lc}://{host_fmt}:{port}")
    };
    validate_picket_ui_url(&candidate).ok().flatten()
}

/// Whether `host` can only be on the local network: a private or link-local address, or a name that
/// public DNS doesn't have. Only plain ASCII names count, not what a browser may read as another host.
fn is_local_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return match ip.to_canonical() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        };
    }
    let plain = host.starts_with(|c: char| c.is_ascii_alphanumeric())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let local = match host.rsplit_once('.') {
        // A number is an address.
        None => {
            !host.bytes().all(|b| b.is_ascii_digit())
                && !host
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        Some((_, "internal" | "lan" | "local" | "home" | "localdomain")) => true,
        Some(_) => host.ends_with(".home.arpa"),
    };
    plain && local
}

/// The host of the "Open Picket" link. `edge.json`'s `core_url` is the administrator's; the name in the
/// edge's own files takes its place only where it can't lead out of the local network.
fn core_ui_host(named: Option<&str>, core_url: Option<&str>) -> Option<String> {
    named
        .map(str::trim)
        .filter(|h| is_local_host(h))
        .map(str::to_owned)
        .or_else(|| core_url.and_then(extract_url_host))
}

/// The edge's `edge.json`, and its data directory.
fn open_edge_data(
    edge_json_path: &Path,
    default_data_dir: &Path,
) -> Option<(EdgeLocalConfigSubset, rustix::fd::OwnedFd)> {
    let edge_json_text = read_regular_file_nofollow(edge_json_path, MAX_EDGE_JSON_BYTES)?;
    let local: EdgeLocalConfigSubset = serde_json::from_str(&edge_json_text).ok()?;
    let data_dir = local
        .data_dir
        .as_deref()
        .map(str::trim)
        .filter(|d| {
            let p = Path::new(d);
            !d.is_empty()
                && p.is_absolute()
                && !p
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        })
        .map_or_else(|| default_data_dir.to_path_buf(), PathBuf::from);

    let data_fd = rustix::fs::open(
        &data_dir,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    Some((local, data_fd))
}

pub fn detect_picket_edge_ui_url_with(edge_json_path: &Path, default_data_dir: &Path) -> Option<String> {
    let (local, data_fd) = open_edge_data(edge_json_path, default_data_dir)?;
    let state_text = read_regular_file_at_nofollow(&data_fd, "state.json", MAX_EDGE_STATE_BYTES)?;
    let state: EdgeStateSubset = serde_json::from_str(&state_text).ok()?;
    let hash = state.configs.first()?.hash.trim();
    if hash.is_empty() || hash.len() > 128 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let config_fd = open_at_nofollow(&data_fd, "config", rustix::fs::OFlags::DIRECTORY).ok()?;
    let cfg_text = read_regular_file_at_nofollow(&config_fd, &format!("{hash}.json"), MAX_EDGE_CONFIG_BYTES)?;
    let edge_cfg: EdgeConfigCoreUiSubset = serde_json::from_str(&cfg_text).ok()?;
    let core_ui = edge_cfg.core_ui?;

    let host = core_ui_host(core_ui.host.as_deref(), local.core_url.as_deref())?;

    format_core_ui_url(&core_ui.scheme, &host, core_ui.port)
}

pub fn detect_picket_edge_ui_url() -> Option<String> {
    detect_picket_edge_ui_url_with(
        Path::new(DEFAULT_PICKET_EDGE_CONFIG_PATH),
        Path::new(DEFAULT_PICKET_EDGE_DATA_DIR),
    )
}

#[derive(Deserialize)]
struct EdgeApSummary {
    version: u32,
    #[serde(flatten)]
    access_points: AccessPoints,
}

/// `None` if the edge's file isn't one that this guard can rely on.
fn parse_edge_ap_summary(text: &str) -> Option<AccessPoints> {
    let EdgeApSummary {
        version,
        access_points: mut aps,
    } = serde_json::from_str(text).ok()?;
    if version != EDGE_AP_SUMMARY_VERSION || aps.ok.checked_add(aps.not_ok.len()) != Some(aps.targets) {
        return None;
    }
    aps.max_age_secs = aps.max_age_secs.min(HEALTH_MAX_AGE_SECS);
    aps.not_ok.sort_by_key(|ap| {
        matches!(
            ap.reason,
            AccessPointReason::Waiting | AccessPointReason::UpdatePending
        )
    });
    aps.not_ok.truncate(MAX_AP_LINES);
    for ap in &mut aps.not_ok {
        ap.name.retain(|c| !c.is_control());
        ap.name.truncate(ap.name.floor_char_boundary(MAX_AP_NAME_BYTES));
    }
    Some(aps)
}

/// What the edge says of the access points that are meant to have a guard. `None` if there are none, or if the
/// edge writes no such file, as an older one. A file that can't be used counts as one that ran out long ago.
fn detect_access_points_with(edge_json_path: &Path, default_data_dir: &Path) -> Option<AccessPoints> {
    let (_, data_fd) = open_edge_data(edge_json_path, default_data_dir)?;
    let file = open_at_nofollow(&data_fd, "ap-guards", rustix::fs::OFlags::DIRECTORY)
        .and_then(|dir| open_at_nofollow(&dir, "summary.json", rustix::fs::OFlags::NONBLOCK));
    let aps = match file {
        Err(rustix::io::Errno::NOENT) => return None,
        Err(_) => None,
        Ok(fd) => read_bounded_regular_file(fs::File::from(fd), MAX_EDGE_AP_SUMMARY_BYTES)
            .and_then(|text| parse_edge_ap_summary(&text)),
    };
    match aps {
        Some(aps) if aps.targets == 0 => None,
        aps => Some(aps.unwrap_or_default()),
    }
}

fn detect_access_points() -> Option<AccessPoints> {
    detect_access_points_with(
        Path::new(DEFAULT_PICKET_EDGE_CONFIG_PATH),
        Path::new(DEFAULT_PICKET_EDGE_DATA_DIR),
    )
}

fn atomic_write_json_0644<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.try_exists()?
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create status directory {}", parent.display()))?;
        // Only chmod a directory we actually created; never alter permissions of an existing
        // shared directory such as /tmp or /run.
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)) // NOSONAR: health drop-in dir must be traversable/readable by unprivileged picket/nginx users while root-owned
            .with_context(|| format!("cannot chmod {}", parent.display()))?;
    }

    let mut data = serde_json::to_vec_pretty(value).context("failed serializing status JSON")?;
    data.push(b'\n');
    atomic_write_bytes_0644(path, &data)
}

pub fn remove_public_status_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("failed removing public status {}", path.display()));
        }
    }
    if let Some(parent) = path.parent()
        && parent.file_name() == Some(OsStr::new("picket-unifi-guard"))
        && let Err(err) = fs::remove_dir(parent)
        && !matches!(err.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty)
    {
        return Err(err).with_context(|| format!("failed removing empty directory {}", parent.display()));
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "internal testable writer separating full/public paths and optional metadata"
)]
pub fn write_status_files_with(
    status_path: Option<&Path>,
    public_status_path: Option<&Path>,
    mode: Mode,
    repaired: bool,
    repaired_issues: &[String],
    failures: &[String],
    edge: Option<EdgeServiceStatus>,
    picket_ui_url: Option<String>,
) -> Result<()> {
    let input = HealthStatusInput {
        name: HEALTH_CHECK_NAME,
        role: Role::Gateway,
        status_path,
        mode,
        repaired,
        repaired_issues,
        failures,
        warnings: &[],
        probes: None,
        edge,
        picket_ui_url,
        access_points: None,
    };
    write_status_files(input, public_status_path, false)
}

fn write_status_files(
    input: HealthStatusInput<'_>,
    public_status_path: Option<&Path>,
    startup: bool,
) -> Result<()> {
    let status_path = input.status_path;
    if let Some(primary) = status_path
        && is_reserved_state_or_lock_path(primary, None)
    {
        bail!(
            "refusing to write health status to reserved state ledger or lock path ({})",
            primary.display()
        );
    }
    if let (Some(primary), Some(public)) = (status_path, public_status_path)
        && paths_share_destination(primary, public)
    {
        bail!(
            "refusing to write primary and public health status to the same destination ({})",
            primary.display()
        );
    }

    let (mut report, public_report) = build_health_status_report(input);
    report.startup = startup;

    // Write the primary health report first so a failed public badge write never
    // prevents picket-edge from receiving fresh health status. Still publish the
    // public verdict if the primary write fails so /login does not stay stale-green.
    let primary = status_path.map_or(Ok(()), |path| atomic_write_json_0644(path, &report));
    if let Some(pub_path) = public_status_path
        && let Err(err) = atomic_write_json_0644(pub_path, &public_report)
    {
        eprintln!(
            "WARNING: failed writing public console status to {}: {err:#}",
            pub_path.display()
        );
    }
    primary
}

/// Said when the guard starts to enforce on a gateway that is already running.
pub const REBOOT_ONCE: &str = "NOTE: connections opened before the guard enforced can still send what they \
                               had queued. Once the guard is set up and enforces, reboot the gateway so that \
                               none is left.";

/// Whether the last report since the boot is one of monitor mode.
pub fn was_monitoring(status_file: Option<&str>) -> bool {
    status_file
        .and_then(|path| read_regular_file_nofollow(Path::new(path), MAX_EDGE_STATE_BYTES))
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .is_some_and(|report| report["mode"] == Mode::Monitor.as_str())
}

/// Removes a fallback failure report written to `DEFAULT_STATUS_FILE` (e.g. during a prior
/// config syntax error) once the guard recovers with a custom `check.status_file` path.
pub fn clear_stale_default_status(status_file: Option<&str>) {
    if let Some(custom) = status_file
        && (custom == DEFAULT_STATUS_FILE
            || paths_refer_to_same_file(Path::new(custom), Path::new(DEFAULT_STATUS_FILE)))
    {
        return;
    }
    if let Err(err) = fs::remove_file(DEFAULT_STATUS_FILE)
        && err.kind() != ErrorKind::NotFound
    {
        eprintln!("WARNING: failed removing stale fallback status {DEFAULT_STATUS_FILE}: {err}");
    }
}

pub fn write_startup_failure_status(
    path: Option<&Path>,
    write_public: bool,
    mode: Mode,
    blackhole_ipv4: Ipv4Addr,
    message: &str,
) {
    let public_path = write_public.then_some(Path::new(DEFAULT_PUBLIC_STATUS_FILE));
    if path.is_none() && public_path.is_none() {
        return;
    }
    let failures = explain_cut_off(&[message.to_string()], || picket_is_cut_off(blackhole_ipv4, None));
    let edge = detect_picket_edge_status();
    // Only startup failures come here, and their summary is the failure itself on either role.
    let input = HealthStatusInput {
        name: HEALTH_CHECK_NAME,
        role: Role::Gateway,
        status_path: path,
        mode,
        repaired: false,
        repaired_issues: &[],
        failures: &failures,
        warnings: &[],
        probes: None,
        edge: Some(edge),
        picket_ui_url: None,
        access_points: None,
    };
    if let Err(err) = write_status_files(input, public_path, true) {
        eprintln!("WARNING: failed writing failure status: {err:#}");
    }
}

/// The report's `status` and its one-line `summary`. An AP runs no egress guard and its `mode`
/// does not apply, so its summaries say so in the AP's own terms.
fn health_status_summary(
    role: Role,
    mode: Mode,
    repaired: bool,
    repaired_issues: &[String],
    failures: &[String],
) -> (String, String) {
    let guard = match role {
        Role::Gateway => "egress guard",
        Role::Ap => "AP guard",
    };
    let (status, summary) = if let Some(first) = failures.first() {
        ("failed", first.clone())
    } else if repaired {
        (
            "repaired",
            format!(
                "{guard} repaired {} drift issue(s) and passed verification",
                repaired_issues.len()
            ),
        )
    } else {
        let scope = match role {
            Role::Gateway => format!("mode={}", mode.as_str()),
            Role::Ap => "role=ap".to_string(),
        };
        ("ok", format!("{guard} check passed ({scope})"))
    };
    (status.to_string(), summary)
}

struct HealthStatusInput<'a> {
    name: &'a str,
    role: Role,
    status_path: Option<&'a Path>,
    mode: Mode,
    repaired: bool,
    repaired_issues: &'a [String],
    failures: &'a [String],
    warnings: &'a [String],
    /// `None`: no probe ran, and what the last report says of them still holds.
    probes: Option<LastProbes>,
    edge: Option<EdgeServiceStatus>,
    picket_ui_url: Option<String>,
    access_points: Option<AccessPoints>,
}

fn build_health_status_report(input: HealthStatusInput<'_>) -> (HealthStatusReport, PublicHealthStatus) {
    let HealthStatusInput {
        name,
        role,
        status_path,
        mode,
        repaired,
        repaired_issues,
        failures,
        warnings,
        probes,
        edge,
        picket_ui_url,
        access_points,
    } = input;
    let prev = status_path.and_then(read_last_report);

    let now = unix_now();
    let (last_repair_at_unix, repair_count) = if repaired {
        (Some(now), prev.as_ref().map_or(0, |p| p.repair_count) + 1)
    } else {
        (
            prev.as_ref().and_then(|p| p.last_repair_at_unix),
            prev.as_ref().map_or(0, |p| p.repair_count),
        )
    };

    let (status, mut summary) = health_status_summary(role, mode, repaired, repaired_issues, failures);
    if let Some(probes) = probes.filter(|_| failures.is_empty()) {
        if probes.offline && repaired {
            summary = format!("{summary}. {OFFLINE}");
        } else if probes.offline {
            summary = OFFLINE.to_string();
        } else if probes.untested_since.is_some() {
            summary.push_str("; the self-test had no result, as it found no route");
        }
    }

    let verdict = evaluate_console_health(&status, mode, edge.as_ref());
    let report = HealthStatusReport {
        version: HEALTH_STATUS_VERSION,
        name: name.to_string(),
        status: status.clone(),
        checked_at_unix: now,
        max_age_secs: HEALTH_MAX_AGE_SECS,
        mode: mode.as_str().to_string(),
        summary,
        repaired,
        last_repair_at_unix,
        repair_count,
        repaired_issues: repaired_issues.to_vec(),
        failures: failures.iter().flat_map(|f| split_for_edge(f)).collect(),
        warnings: warnings.to_vec(),
        healthy: verdict.healthy,
        guard_ok: verdict.guard_ok,
        guard_state: Some(verdict.guard_state.to_string()),
        reason: verdict.reason.map(str::to_string),
        guard_version: Some(crate::version::release_version().to_owned()),
        edge: edge.clone(),
        picket_ui_url,
        access_points,
        probes: probes.or(prev.map(|p| p.probes)).unwrap_or_default(),
        startup: false,
    };
    let public_edge = edge.map(|e| EdgeServiceStatus {
        installed: e.installed,
        active: e.active,
        version: None,
    });
    let public_report = PublicHealthStatus {
        version: HEALTH_STATUS_VERSION,
        status,
        mode: mode.as_str().to_string(),
        checked_at_unix: now,
        max_age_secs: HEALTH_MAX_AGE_SECS,
        healthy: verdict.healthy,
        guard_ok: verdict.guard_ok,
        guard_state: verdict.guard_state.to_string(),
        reason: verdict.reason.map(str::to_string),
        edge: public_edge,
    };
    (report, public_report)
}

pub fn push_health_report(cfg: &HealthReportConfig, report: &HealthStatusReport) -> Result<()> {
    use picket_unifi::client::{Client, MAX_SMALL, Trust, parse_pin_sha256};

    if !cfg.enabled {
        return Ok(());
    }
    let identity = fs::read(&cfg.identity_file)
        .with_context(|| format!("cannot read health report certificate from {}", cfg.identity_file))?;
    let trust = match cfg.pin_sha256.as_deref() {
        Some(pin_hex) => Trust::Pin(parse_pin_sha256(pin_hex).context("invalid health_report.pin_sha256")?),
        None => Trust::Loopback,
    };
    let agent = concat!("picket-unifi-guard/", env!("CARGO_PKG_VERSION"));
    let client = Client::with_certificate(&cfg.origin_url, &identity, trust, agent)
        .context("failed configuring health report HTTPS client")?;
    let body = serde_json::to_value(report).context("cannot serialize health report JSON")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start tokio runtime for health report push")?;
    let reply = rt
        .block_on(async {
            tokio::time::timeout_at(
                deadline(Duration::from_secs(10)).into(),
                client.post_json(&cfg.path, &body, MAX_SMALL),
            )
            .await
        })
        .with_context(|| format!("health report POST {}{} timed out", cfg.origin_url, cfg.path))?
        .with_context(|| format!("health report POST {}{} failed", cfg.origin_url, cfg.path))?;
    if !reply.status.is_success() {
        bail!(
            "health report POST {}{} rejected with HTTP {}",
            cfg.origin_url,
            cfg.path,
            reply.status
        );
    }
    Ok(())
}

/// What a failure of the guard means for DNS while [`picket_is_cut_off`], and what ends it. In two
/// items, as the edge cuts each after 200 bytes.
const CUT_OFF: [&str; 2] = [
    "UniFi's backstop rules cut Picket on this gateway off from IPv4 upstreams on the WANs they cover, as \
     the guard's exception for Picket isn't loaded. Allowed names that need one don't resolve.",
    "The guard tries again by itself. Restarting picket-unifi-guard.service ends it once the cause is \
     gone; 'picket-unifi-guard unprovision-unifi' ends it by removing the backstop.",
];

/// What the edge shows of one failure in a report (`MAX_ITEM_BYTES` there).
pub(crate) const MAX_ITEM_BYTES: usize = 200;

/// What a part of a failure starts with when it goes on from the part before it. The console puts the
/// parts together again (`wholeFailures` in `ui/src/lib/guard-failures.ts`).
const CONTINUES: &str = "… ";

/// `failure` in parts that the edge shows in full, as a command to run often comes last. Split where a
/// sentence or a part of it ends, if there is such a place. Every part but the first starts with
/// [`CONTINUES`].
fn split_for_edge(failure: &str) -> Vec<String> {
    let max = MAX_ITEM_BYTES - CONTINUES.len();
    let mut parts = Vec::new();
    let mut rest = failure.trim();
    while rest.len() > max {
        let head = &rest[..rest.floor_char_boundary(max)];
        let end = [". ", "; "].iter().filter_map(|end| head.rfind(end)).max();
        let at = end
            .map(|at| at + 1)
            .or_else(|| head.rfind(' '))
            .unwrap_or(head.len());
        parts.push(rest[..at].to_string());
        rest = rest[at..].trim_start();
    }
    parts.push(rest.to_string());
    for part in &mut parts[1..] {
        part.insert_str(0, CONTINUES);
    }
    parts
}

/// `failures` with [`CUT_OFF`] right after the first, which is the cause.
fn explain_cut_off(failures: &[String], cut_off: impl FnOnce() -> bool) -> Vec<String> {
    let mut explained = failures.to_vec();
    if !explained.is_empty() && cut_off() {
        explained.splice(1..1, CUT_OFF.map(str::to_string));
    }
    explained
}

fn persist_status_best_effort(
    cfg: &GuardConfig,
    repaired: bool,
    repaired_issues: &[String],
    failures: &[String],
    warnings: &[String],
    probes: Option<LastProbes>,
) -> bool {
    let failures = &explain_cut_off(failures, || {
        let uid = resolve_uids(cfg).ok().map(|uids| uids.picket_uid);
        cfg.role == Role::Gateway && picket_is_cut_off(cfg.backstop.blackhole_ipv4, uid)
    });
    let status_path = cfg.check.status_file.as_deref().map(Path::new);
    let public_path = cfg
        .console_badge
        .enabled
        .then_some(Path::new(DEFAULT_PUBLIC_STATUS_FILE));
    if !cfg.console_badge.enabled
        && let Err(err) = remove_public_status_file(Path::new(DEFAULT_PUBLIC_STATUS_FILE))
    {
        eprintln!("WARNING: {err:#}");
    }
    let edge = (cfg.role == Role::Gateway).then(detect_picket_edge_status);
    let picket_ui_url = cfg.console_badge.picket_ui_url.clone().or_else(|| {
        edge.as_ref()
            .filter(|e| e.installed)
            .and_then(|_| detect_picket_edge_ui_url())
    });
    // Only a gateway has an edge.
    let access_points = edge
        .as_ref()
        .filter(|e| e.installed)
        .and_then(|_| detect_access_points());
    let report_name = cfg
        .health_report
        .report_name
        .as_deref()
        .unwrap_or(HEALTH_CHECK_NAME);
    let (report, public_report) = build_health_status_report(HealthStatusInput {
        name: report_name,
        role: cfg.role,
        status_path,
        mode: cfg.mode,
        repaired,
        repaired_issues,
        failures,
        warnings,
        probes,
        edge,
        picket_ui_url,
        access_points,
    });

    let mut persisted = true;
    if let (Some(primary), Some(public)) = (status_path, public_path)
        && paths_share_destination(primary, public)
    {
        eprintln!(
            "WARNING: refusing to write primary and public health status to the same destination ({})",
            primary.display()
        );
        persisted = false;
    } else {
        if let Some(path) = status_path
            && let Err(err) = atomic_write_json_0644(path, &report)
        {
            eprintln!("WARNING: failed writing status file {}: {err:#}", path.display());
            persisted = false;
        }
        if let Some(pub_path) = public_path
            && let Err(err) = atomic_write_json_0644(pub_path, &public_report)
        {
            eprintln!(
                "WARNING: failed writing public console status to {}: {err:#}",
                pub_path.display()
            );
        }
    }

    if cfg.health_report.enabled
        && let Err(err) = push_health_report(&cfg.health_report, &report)
    {
        eprintln!("WARNING: failed pushing AP health report: {err:#}");
    }

    persisted
}

fn resolve_probe_user(cfg: &GuardConfig, uids: &ResolvedUids) -> Result<(u32, u32)> {
    let (probe_uid, probe_gid) = match lookup_system_user(&cfg.check.probe_user)? {
        Some(pair) => pair,
        None => {
            let msg = format!(
                "check.probe_user {:?} does not exist in /etc/passwd",
                cfg.check.probe_user
            );
            persist_status_best_effort(cfg, false, &[], std::slice::from_ref(&msg), &[], None);
            bail!("{msg}");
        }
    };
    if probe_uid == uids.picket_uid {
        let msg = format!(
            "check.probe_user ({}) has the same UID ({}) as picket",
            cfg.check.probe_user, uids.picket_uid
        );
        persist_status_best_effort(cfg, false, &[], std::slice::from_ref(&msg), &[], None);
        bail!("{msg}");
    }
    Ok((probe_uid, probe_gid))
}

struct ChainCheckResult {
    rule_failures: Vec<String>,
    repaired: bool,
    repaired_issues: Vec<String>,
    nat_dump: Option<TableDump>,
}

fn check_and_repair_chains(
    cfg: &GuardConfig,
    uids: &ResolvedUids,
    repair: bool,
    config_path: &Path,
    state_path: &Path,
) -> Result<ChainCheckResult> {
    let initial = verify_applied_rules_with_nat(cfg, uids, state_path);
    let mut rule_failures = initial.failures;
    if !repair || rule_failures.is_empty() {
        return Ok(ChainCheckResult {
            rule_failures,
            repaired: false,
            repaired_issues: Vec::new(),
            nat_dump: initial.nat_dump,
        });
    }

    eprintln!(
        "WARNING: detected {} firewall hook/chain drift issue(s); re-applying rules...",
        rule_failures.len()
    );
    for issue in &rule_failures {
        eprintln!("  drift: {issue}");
    }
    let repaired_issues = rule_failures.clone();
    if let Err(err) = apply_rules(cfg, uids, config_path, state_path, false) {
        let msg = format!("repair apply failed: {err:#}");
        // First, as it is the cause of the others, and the edge keeps only 8 of them.
        rule_failures.insert(0, msg.clone());
        persist_status_best_effort(cfg, false, &[], &rule_failures, &[], None);
        bail!("{msg}");
    }
    // Discard pre-repair NAT snapshot and verify against fresh post-repair dumps.
    let after = verify_applied_rules_with_nat(cfg, uids, state_path);
    if after.failures.is_empty() {
        Ok(ChainCheckResult {
            rule_failures: after.failures,
            repaired: true,
            repaired_issues,
            nat_dump: after.nat_dump,
        })
    } else {
        Ok(ChainCheckResult {
            rule_failures: after.failures,
            repaired: false,
            repaired_issues: Vec::new(),
            nat_dump: after.nat_dump,
        })
    }
}

/// Maximum 1-second polls waiting for UniFi's udapi-server to materialize Layer 2 SNAT rules and
/// ipsets in the kernel after controller provisioning.
pub const BACKSTOP_SNAT_WAIT_ATTEMPTS: usize = 15;

/// Polls local kernel iptables/ipsets until every IP in `desired_set` is covered by an active
/// Layer 2 SNAT backstop rule on each provisioned WAN uplink, returning the gaps left after the
/// wait.
fn wait_backstop_snat(
    cfg: &GuardConfig,
    desired_set: &BTreeSet<Ipv4Addr>,
    provisioned_wans: BackstopWans,
) -> BackstopSnatGaps {
    wait_backstop_snat_with(
        desired_set,
        BACKSTOP_SNAT_WAIT_ATTEMPTS,
        || {
            let coverage = backstop_snat_coverage(cfg.backstop.blackhole_ipv4)?;
            Ok(backstop_snat_gaps(
                &coverage,
                desired_set,
                &cfg.wan_interfaces,
                provisioned_wans,
            ))
        },
        || std::thread::sleep(Duration::from_secs(1)),
    )
}

/// Waits for the kernel after a provision under `lock`, then forgets the earlier SNAT targets it
/// replaced (or an earlier provision did, whose rules drained after its wait). Returns the gaps
/// left. Replaced targets still loaded stay recorded until a later provision finds them gone.
pub fn settle_backstop_snat(
    lock: &ControllerLock,
    cfg: &GuardConfig,
    desired_set: &BTreeSet<Ipv4Addr>,
    state_path: &Path,
) -> Result<BackstopSnatGaps> {
    let provisioned_wans = backstop_wans(&load_ledger(state_path)?);
    let in_use = cfg.backstop.blackhole_ipv4;
    Ok(settle_backstop_snat_with(
        state_path,
        in_use,
        || wait_backstop_snat(cfg, desired_set, provisioned_wans),
        |replaced| forget_live_converged_snat_targets(lock, state_path, replaced, Some(in_use)),
    ))
}

/// While `wait` reports gaps, UniFi may not have loaded the current rules, so the kernel does not
/// show yet which earlier targets are gone for good: none is forgotten.
pub(crate) fn settle_backstop_snat_with(
    state_path: &Path,
    in_use: Ipv4Addr,
    wait: impl FnOnce() -> BackstopSnatGaps,
    forget: impl FnOnce(&BTreeSet<Ipv4Addr>) -> Result<BTreeSet<Ipv4Addr>>,
) -> BackstopSnatGaps {
    let gaps = wait();
    if gaps.is_complete()
        && let Err(err) = replaced_snat_targets(state_path, in_use).and_then(|replaced| forget(&replaced))
    {
        eprintln!("WARNING: kept recorded Layer 2 SNAT backstop targets: {err:#}");
    }
    gaps
}

fn wait_backstop_snat_with<F, S>(
    desired_set: &BTreeSet<Ipv4Addr>,
    attempts: usize,
    mut query: F,
    mut sleep: S,
) -> BackstopSnatGaps
where
    F: FnMut() -> Result<BackstopSnatGaps>,
    S: FnMut(),
{
    if desired_set.is_empty() {
        return BackstopSnatGaps::default();
    }
    // Waiting cannot settle which interfaces are the WANs, so stop once nothing is missing.
    let mut gaps = match query() {
        Ok(gaps) if gaps.missing.is_empty() => return gaps,
        Ok(gaps) => gaps,
        Err(err) => BackstopSnatGaps {
            unknown: Some(format!(
                "cannot inspect active Layer 2 SNAT backstop rules: {err:#}"
            )),
            ..BackstopSnatGaps::default()
        },
    };
    for _ in 0..attempts {
        sleep();
        if let Ok(updated) = query() {
            gaps = updated;
            if gaps.missing.is_empty() {
                break;
            }
        }
    }
    gaps
}

/// Polls local kernel iptables until no Layer 2 SNAT backstop rule targets any of `targets`, for at
/// most [`BACKSTOP_SNAT_WAIT_ATTEMPTS`] seconds. UniFi's udapi-server removes them from the kernel a
/// few seconds after the controller deletes them, and `remove`/`uninstall` refuse while they are
/// there. `Ok(false)`: still there at the limit.
pub fn wait_backstop_snat_gone(targets: &BTreeSet<Ipv4Addr>) -> Result<bool> {
    wait_backstop_snat_gone_with(
        BACKSTOP_SNAT_WAIT_ATTEMPTS,
        || Ok(!live_active_snat_targets(targets)?.is_empty()),
        || std::thread::sleep(Duration::from_secs(1)),
    )
}

fn wait_backstop_snat_gone_with<F, S>(attempts: usize, mut active: F, mut sleep: S) -> Result<bool>
where
    F: FnMut() -> Result<bool>,
    S: FnMut(),
{
    let mut last = active();
    for _ in 0..attempts {
        if matches!(last, Ok(false)) {
            break;
        }
        sleep();
        last = active();
    }
    last.map(|present| !present)
}

/// Re-provisions the Layer 2 SNAT backstop for `check --repair`. Another command may have run
/// while this check did, so it decides again under the controller lock: it stops when the config
/// changed or the NAT exemption is not in place, and does not provision when the kernel already
/// covers every gateway IP.
fn refresh_backstop_snat(
    cfg: &GuardConfig,
    config_path: &Path,
    chains_ok: bool,
    state_path: &Path,
) -> Result<BackstopRefresh> {
    let key = read_api_key(Path::new(&cfg.backstop.api_key_file))?;
    let mut client = HttpUnifiClient::new(&cfg.backstop.controller_url, key, cfg.backstop.insecure_tls)?;
    let lock = acquire_controller_lock(state_path)?;
    if load_config(config_path)? != *cfg {
        bail!("config changed during this check; leaving Layer 2 SNAT to the next check");
    }
    // Without the exemption provisioning would add no SNAT rules, yet still change WAN SLA and NTP
    // and record them again after an 'unprovision-unifi' or 'remove' that ran meanwhile.
    let nat_exemption_ready =
        chains_ok && resolve_uids(cfg).is_ok_and(|uids| nat_exemption_active(cfg, &uids));
    if !nat_exemption_ready {
        bail!("PICKET-EGRESS-NAT is not in place; leaving Layer 2 SNAT to the next check");
    }
    let local_ips = if cfg.backstop.gateway_ips.is_empty() {
        detect_local_gateway_ipv4s(cfg.backstop.blackhole_ipv4)?
    } else {
        cfg.backstop.gateway_ips.clone()
    };
    let desired_set: BTreeSet<Ipv4Addr> = local_ips.iter().copied().collect();
    let coverage = backstop_snat_coverage(cfg.backstop.blackhole_ipv4)?;
    let provisioned_wans = backstop_wans(&load_ledger(state_path)?);
    let gaps = backstop_snat_gaps(&coverage, &desired_set, &cfg.wan_interfaces, provisioned_wans);
    let opts = ProvisionOptions {
        dry_run: false,
        prep_only: false,
        force: false,
        nat_exemption_ready: true,
        force_recreate: true,
    };
    provision_if_missing(gaps, || {
        ensure_time_for_unifi()?;
        provision_unifi(cfg, &mut client, opts, &local_ips, Some(state_path))?;
        settle_backstop_snat(&lock, cfg, &desired_set, state_path)
    })
}

/// How [`refresh_backstop_snat`] left Layer 2 SNAT coverage.
struct BackstopRefresh {
    gaps: BackstopSnatGaps,
    /// Whether this check provisioned. If not, the gap was gone once it had the controller lock,
    /// for example because another command filled it.
    provisioned: bool,
}

/// Runs `provision` only if `gaps`, read under the controller lock, still lack a source.
fn provision_if_missing(
    gaps: BackstopSnatGaps,
    provision: impl FnOnce() -> Result<BackstopSnatGaps>,
) -> Result<BackstopRefresh> {
    let provisioned = !gaps.missing.is_empty();
    let gaps = if provisioned { provision()? } else { gaps };
    Ok(BackstopRefresh { gaps, provisioned })
}

/// Records a refresh for the gateway IPs in `missing_s`: a repair only if this check provisioned.
fn record_backstop_refresh(refresh: &BackstopRefresh, missing_s: &str, chains: &mut ChainCheckResult) {
    let BackstopRefresh { gaps, provisioned } = refresh;
    if !gaps.missing.is_empty() {
        chains.rule_failures.push(format!(
            "Layer 2 SNAT backstop still missing gateway IP(s) after refresh: {}",
            gaps.describe_missing()
        ));
    }
    if let Some(reason) = &gaps.unknown {
        chains
            .rule_failures
            .push(unknown_backstop_coverage_message(reason));
    }
    if !gaps.is_complete() {
        return;
    }
    if *provisioned {
        chains.repaired = true;
        chains
            .repaired_issues
            .push(format!("Layer 2 SNAT refreshed for gateway IP(s): {missing_s}"));
    } else {
        eprintln!("Layer 2 SNAT coverage is now complete; no refresh was needed.");
    }
}

pub fn unknown_backstop_coverage_message(reason: &str) -> String {
    format!("cannot confirm Layer 2 SNAT backstop coverage on every WAN: {reason}")
}

/// Layer 2 SNAT gateway-IP coverage check, per WAN uplink: on steady state this inspects only
/// local kernel state and the local state ledger (zero UniFi API calls). If a DHCP WAN IP rotates
/// or a new VLAN gateway IP appears, `check --repair` automatically re-runs `provision-unifi` to
/// keep Layer 2 current.
fn check_and_repair_backstop_snat(
    cfg: &GuardConfig,
    repair: bool,
    config_path: &Path,
    state_path: &Path,
    chains: &mut ChainCheckResult,
) {
    if !cfg.backstop.enabled {
        return;
    }
    let ChainCheckResult {
        rule_failures,
        nat_dump,
        ..
    } = &mut *chains;
    let local_ips = if !cfg.backstop.gateway_ips.is_empty() {
        cfg.backstop.gateway_ips.clone()
    } else {
        match detect_local_gateway_ipv4s(cfg.backstop.blackhole_ipv4) {
            Ok(ips) => ips,
            Err(err) => {
                rule_failures.push(format!("cannot detect local gateway IPv4 addresses: {err:#}"));
                return;
            }
        }
    };
    let coverage_res = match nat_dump {
        Some(dump) => backstop_snat_coverage_from_dump(dump, cfg.backstop.blackhole_ipv4),
        None => backstop_snat_coverage(cfg.backstop.blackhole_ipv4),
    };
    let coverage = match coverage_res {
        Ok(coverage) => coverage,
        Err(err) => {
            rule_failures.push(format!(
                "cannot inspect active Layer 2 SNAT backstop rules: {err:#}"
            ));
            return;
        }
    };
    let provisioned_wans = match load_ledger(state_path) {
        Ok(ledger) => backstop_wans(&ledger),
        Err(err) => {
            rule_failures.push(format!(
                "cannot count the WANs the Layer 2 SNAT backstop is provisioned for: {err:#}"
            ));
            return;
        }
    };

    let desired_set: BTreeSet<Ipv4Addr> = local_ips.iter().copied().collect();
    let gaps = backstop_snat_gaps(&coverage, &desired_set, &cfg.wan_interfaces, provisioned_wans);
    let chains_ok = rule_failures.is_empty();
    let missing_s = gaps.describe_missing();
    if !repair && !gaps.missing.is_empty() {
        rule_failures.push(format!(
            "Layer 2 SNAT backstop missing gateway IP(s) [{missing_s}] (run 'provision-unifi' or 'check --repair')"
        ));
    }
    // A repair runs only for definitely missing sources; its result replaces this one.
    if !repair || gaps.missing.is_empty() {
        if let Some(reason) = &gaps.unknown {
            rule_failures.push(unknown_backstop_coverage_message(reason));
        }
        return;
    }

    eprintln!(
        "WARNING: Layer 2 SNAT backstop missing gateway IP(s) [{missing_s}]; refreshing via UniFi API..."
    );
    match refresh_backstop_snat(cfg, config_path, chains_ok, state_path) {
        Ok(refresh) => record_backstop_refresh(&refresh, &missing_s, chains),
        Err(err) => {
            rule_failures.push(format!(
                "Layer 2 SNAT backstop missing gateway IP(s) [{missing_s}] and auto-refresh failed: {err:#}"
            ));
            if let Some(reason) = &gaps.unknown {
                rule_failures.push(unknown_backstop_coverage_message(reason));
            }
        }
    }
}

/// Reports a provisioning run that stopped before the backstop's NAT rules were complete. The kernel's
/// coverage doesn't show it: an earlier run's rules may cover every gateway IP while a new allow rule
/// is missing. Says nothing while another command holds the controller lock, as that may be the run.
fn report_unfinished_provisioning(state_path: &Path, rule_failures: &mut Vec<String>) -> Result<()> {
    let Some(_lock) = try_acquire_controller_lock(state_path)? else {
        return Ok(());
    };
    if load_ledger(state_path)?.nat_rules_unfinished {
        rule_failures.push(
            "the last provisioning run stopped before all of the Layer 2 SNAT backstop's NAT rules were made, so \
             allowed traffic may be blocked (run 'provision-unifi' and see its error)"
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct ManagedFileCheckState {
    pub(crate) rule_failures: Vec<String>,
    warnings: Vec<String>,
    pub(crate) repaired: bool,
    repaired_issues: Vec<String>,
}

pub(crate) fn check_and_repair_managed_files_with(
    cfg: &GuardConfig,
    repair: bool,
    paths: ManagedFilePaths<'_>,
    controls: &ManagedFileControls<'_>,
    state: &mut ManagedFileCheckState,
) {
    let report = verify_managed_files_with(cfg, paths, controls);
    if report.failures.is_empty() {
        state.warnings.extend(report.warnings);
        return;
    }
    if !repair || report.repair_blocked {
        state.rule_failures.extend(report.failures);
        state.warnings.extend(report.warnings);
        return;
    }

    eprintln!(
        "WARNING: detected {} managed UniFi OS integration file drift issue(s); reconciling...",
        report.failures.len()
    );
    for issue in &report.failures {
        eprintln!("  drift: {issue}");
    }
    match repair_managed_files_with(
        cfg,
        paths,
        controls,
        ApplyFilesOptions {
            dry_run: false,
            reload: true,
            http_only: false,
        },
    ) {
        Ok(_) => {
            let after = verify_managed_files_with(cfg, paths, controls);
            let after_set: BTreeSet<&str> = after.failures.iter().map(String::as_str).collect();
            let fixed: Vec<String> = report
                .failures
                .into_iter()
                .filter(|f| !after_set.contains(f.as_str()))
                .collect();
            if !fixed.is_empty() {
                state.repaired = true;
                state.repaired_issues.extend(fixed);
            }
            state.rule_failures.extend(after.failures);
            state.warnings.extend(after.warnings);
        }
        Err(err) => {
            state
                .rule_failures
                .push(format!("managed integration file repair failed: {err:#}"));
            state.warnings.extend(report.warnings);
        }
    }
}

fn check_and_repair_managed_files(
    cfg: &GuardConfig,
    repair: bool,
    config_path: &Path,
    state_path: &Path,
    state: &mut ManagedFileCheckState,
) {
    with_system_controls(|controls| {
        check_and_repair_managed_files_with(
            cfg,
            repair,
            ManagedFilePaths {
                config: Some((config_path, cfg)),
                ..ManagedFilePaths::for_state(state_path)
            },
            controls,
            state,
        );
    });
}

fn format_untracked_unifi_warnings(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    ledger: &picket_unifi::ledger::StateLedger,
) -> Result<Vec<String>> {
    let untracked = scan_untracked_unifi_resources(cfg, client, ledger)?;
    Ok(untracked
        .into_iter()
        .map(|item| {
            format!(
                "untracked UniFi {} matching PicketGuard prefix: _id={} name={:?} \
                 (inspect and run 'picket-unifi-guard cleanup-orphans --unifi --yes' to remove)",
                item.kind, item.unifi_id, item.name
            )
        })
        .collect())
}

/// What UniFi holds of the guard: takes over new ids ([`crate::new_ids`]). A missing group of gateway addresses
/// is one of `rule_failures`. Untracked objects with the guard's prefix are only `warnings`, and never deleted.
///
/// It doesn't wait for the [`crate::state::ControllerLock`], so an in-progress `provision-unifi` never looks like
/// an orphan.
fn check_unifi_objects(
    cfg: &GuardConfig,
    state_path: &Path,
    rule_failures: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let key_path = Path::new(&cfg.backstop.api_key_file);
    if !key_path.try_exists().unwrap_or(false) {
        return;
    }
    let _lock = match try_acquire_controller_lock(state_path) {
        Ok(Some(lock)) => lock,
        Ok(None) => return,
        Err(err) => {
            eprintln!("WARNING: cannot lock UniFi controller for orphan check: {err:#}");
            return;
        }
    };
    let mut ledger = match load_ledger(state_path) {
        Ok(l) => l,
        Err(err) => {
            warnings.push(format!("{err:#}"));
            return;
        }
    };
    let api_key = match read_api_key(key_path) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("WARNING: cannot read UniFi API key for orphan check: {err:#}");
            return;
        }
    };
    let mut client =
        match HttpUnifiClient::new(&cfg.backstop.controller_url, api_key, cfg.backstop.insecure_tls) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("WARNING: cannot initialize UniFi client for orphan check: {err:#}");
                return;
            }
        };
    let site = &cfg.backstop.site;
    if let Err(err) = ensure_ledger_controller_matches(&ledger, cfg) {
        eprintln!("WARNING: {err:#}");
        return;
    }
    if let Err(err) = crate::new_ids::take_over(site, &mut client, &mut ledger, Some(state_path)) {
        eprintln!("WARNING: cannot look for UniFi's new ids: {err:#}");
        return;
    }
    match gateway_group_problem(cfg, &mut client, &ledger) {
        Ok(problem) => rule_failures.extend(problem),
        Err(err) => eprintln!("WARNING: cannot read UniFi's firewall groups: {err:#}"),
    }
    match format_untracked_unifi_warnings(cfg, &mut client, &ledger) {
        Ok(untracked) => warnings.extend(untracked),
        Err(err) => {
            eprintln!("WARNING: cannot scan UniFi controller for untracked resources: {err:#}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchUnitStatus {
    pub load_state: String,
    pub unit_file_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub result: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchCheckOutcome {
    Skipped,
    Ok,
    Failed(String),
}

pub fn parse_watch_unit_status(output: &str) -> WatchUnitStatus {
    let mut status = WatchUnitStatus::default();
    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let v = value.trim().to_string();
        match key.trim() {
            "LoadState" => status.load_state = v,
            "UnitFileState" => status.unit_file_state = v,
            "ActiveState" => status.active_state = v,
            "SubState" => status.sub_state = v,
            "Result" => status.result = v,
            _ => {}
        }
    }
    status
}

pub fn evaluate_watch_unit_status(status: &WatchUnitStatus) -> WatchCheckOutcome {
    if matches!(status.load_state.as_str(), "not-found" | "masked") {
        return WatchCheckOutcome::Skipped;
    }
    if status.load_state != "loaded" {
        let load = if status.load_state.is_empty() {
            "unknown"
        } else {
            &status.load_state
        };
        return WatchCheckOutcome::Failed(format!("{WATCH_UNIT} failed to load (load_state={load})"));
    }
    if status.unit_file_state == "bad" {
        return WatchCheckOutcome::Failed(format!(
            "{WATCH_UNIT} has invalid unit file state (unit_file_state=bad)"
        ));
    }
    if !matches!(status.unit_file_state.as_str(), "enabled" | "enabled-runtime") {
        return WatchCheckOutcome::Skipped;
    }
    if status.active_state == "active" && status.sub_state == "running" {
        return WatchCheckOutcome::Ok;
    }
    let result = (!status.result.is_empty() && status.result != "success").then_some(status.result.as_str());
    if status.active_state == "failed" {
        let msg = match result {
            Some(res) => format!("{WATCH_UNIT} is failed (result={res})"),
            None => format!("{WATCH_UNIT} is failed"),
        };
        return WatchCheckOutcome::Failed(msg);
    }
    let active = if status.active_state.is_empty() {
        "unknown"
    } else {
        &status.active_state
    };
    let state = if status.sub_state.is_empty() {
        active.to_string()
    } else {
        format!("{active}/{}", status.sub_state)
    };
    let msg = match result {
        Some(res) => format!("{WATCH_UNIT} is not running (state={state}, result={res})"),
        None => format!("{WATCH_UNIT} is not running (state={state})"),
    };
    WatchCheckOutcome::Failed(msg)
}

pub fn check_watch_service_with(
    cfg: &GuardConfig,
    systemd_running: bool,
    query_unit: impl FnOnce() -> std::result::Result<Option<WatchUnitStatus>, String>,
) -> WatchCheckOutcome {
    if !cfg.backstop.enabled || !cfg.backstop.gateway_ips.is_empty() || !systemd_running {
        return WatchCheckOutcome::Skipped;
    }
    match query_unit() {
        Ok(Some(status)) => evaluate_watch_unit_status(&status),
        Ok(None) => WatchCheckOutcome::Skipped,
        Err(err) => WatchCheckOutcome::Failed(err),
    }
}

fn check_watch_service(cfg: &GuardConfig) -> WatchCheckOutcome {
    let systemd_running = fs::metadata(DEFAULT_SYSTEMD_RUNTIME_DIR).is_ok_and(|meta| meta.is_dir());
    check_watch_service_with(cfg, systemd_running, || {
        let out = match system_command("systemctl")
            .args([
                "show",
                WATCH_UNIT,
                "--no-pager",
                "-p",
                "LoadState",
                "-p",
                "UnitFileState",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "Result",
            ])
            .stdin(Stdio::null())
            .output()
        {
            Ok(o) => o,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("cannot inspect {WATCH_UNIT}: {err}")),
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "cannot inspect {WATCH_UNIT} ({}): {}",
                out.status,
                stderr.trim()
            ));
        }
        Ok(Some(parse_watch_unit_status(&String::from_utf8_lossy(
            &out.stdout,
        ))))
    })
}

struct RouteCheck {
    failures: Vec<String>,
    has_v6_default: bool,
    /// No default route of either family can carry traffic. Not if one of them can't be read.
    offline: bool,
}

fn check_routes(cfg: &GuardConfig, v4: Result<DefaultRoutes>, v6: Result<DefaultRoutes>) -> RouteCheck {
    let offline = [&v4, &v6]
        .iter()
        .all(|routes| routes.as_ref().is_ok_and(|routes| !routes.usable));
    let mut failures = Vec::new();
    let mut or_none = |family: &str, routes: Result<DefaultRoutes>| {
        routes.unwrap_or_else(|err| {
            failures.push(format!("cannot inspect {family} routing tables: {err:#}"));
            DefaultRoutes::default()
        })
    };
    let (v4, v6) = (or_none("IPv4", v4), or_none("IPv6", v6));
    failures.extend(check_default_routes_against_lan(&cfg.lan_interfaces, &v4, &v6));
    RouteCheck {
        failures,
        has_v6_default: v6.any(),
        offline,
    }
}

/// How much the probes could test, which takes a route to the Internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tested {
    /// No probe whose traffic the guard blocks had a result.
    Nothing,
    /// One had, but not all. A gateway may have no route for one of the addresses at any time.
    Partly,
    Fully,
}

fn has_result(outcome: &ProbeOutcome) -> bool {
    matches!(outcome, ProbeOutcome::BlockedLocal(_) | ProbeOutcome::Leaked(_))
}

/// What is wrong with the gateway's traffic, whichever rules are loaded, in words that name no detail
/// that changes. And how much of it could be tested.
///
/// Unlike [`run_check`] it also tries as Picket, whose traffic must pass, and it finds a guard that
/// blocks in monitor mode.
pub fn traffic_faults(cfg: &GuardConfig) -> Result<(BTreeSet<String>, Tested)> {
    let uids = resolve_uids(cfg)?;
    let user = |name: &str| lookup_system_user(name)?.with_context(|| format!("no user {name:?}"));
    let picket = lookup_system_user(&cfg.picket.user)?.unwrap_or((uids.picket_uid, uids.picket_uid));
    let v6 = read_default_routes(true)?.any();
    let mut faults = BTreeSet::new();
    let (mut any, mut all) = (false, true);
    for (name, (uid, gid), may_pass) in [
        (
            &cfg.check.probe_user,
            user(&cfg.check.probe_user)?,
            cfg.mode == Mode::Monitor,
        ),
        (&cfg.picket.user, picket, true),
    ] {
        let (targets, outcomes) = run_probe_suite(cfg, name, uid, gid, v6);
        any |= *name == cfg.check.probe_user && outcomes.iter().any(has_result);
        all &= judge_probes(cfg, name, may_pass, targets.iter().zip(&outcomes), &mut faults);
    }
    if picket_is_cut_off(cfg.backstop.blackhole_ipv4, Some(uids.picket_uid)) {
        faults.insert("the SNAT rules in UniFi catch Picket's traffic too".to_string());
    }
    let tested = match (any, all) {
        (false, _) => Tested::Nothing,
        (true, false) => Tested::Partly,
        (true, true) => Tested::Fully,
    };
    Ok((faults, tested))
}

/// Adds what is wrong with the probes as the user `name`, whose traffic passes if it `may_pass`. Whether every probe
/// had a result.
fn judge_probes<'a>(
    cfg: &GuardConfig,
    name: &str,
    may_pass: bool,
    probes: impl IntoIterator<Item = (&'a ProbeTarget, &'a ProbeOutcome)>,
    faults: &mut BTreeSet<String>,
) -> bool {
    let mut conclusive = true;
    for (target, outcome) in probes {
        // Picket may be allowed to reach only some addresses.
        if name == cfg.picket.user && !picket_may_reach(cfg, target) {
            continue;
        }
        let fault = match outcome {
            ProbeOutcome::BlockedLocal(_) if may_pass => "is blocked",
            ProbeOutcome::Leaked(_) if !may_pass => "isn't blocked",
            ProbeOutcome::BlockedLocal(_) | ProbeOutcome::Leaked(_) => continue,
            // An error is this program's own.
            ProbeOutcome::Inconclusive(_) | ProbeOutcome::Error(_) => {
                conclusive = false;
                continue;
            }
        };
        faults.insert(format!("{name} to {}:{} {fault}", target.host, target.port));
    }
    conclusive
}

fn picket_may_reach(cfg: &GuardConfig, target: &ProbeTarget) -> bool {
    let allow = if target.host.is_ipv6() {
        &cfg.picket.allow_v6
    } else {
        &cfg.picket.allow_v4
    };
    allow.iter().any(|rule| {
        rule.dst.contains(&target.host)
            && rule.proto == Proto::All
            && rule.dport.is_none_or(|port| port == target.port)
    })
}

fn run_probe_suite(
    cfg: &GuardConfig,
    probe_user: &str,
    probe_uid: u32,
    probe_gid: u32,
    has_v6_default: bool,
) -> (Vec<ProbeTarget>, Vec<ProbeOutcome>) {
    let mut targets = cfg.check.probe_targets.clone();
    if has_v6_default && !targets.iter().any(|t| t.host.is_ipv6()) {
        targets.push(ProbeTarget {
            host: IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            port: 443,
        });
    }

    let mut outcomes: Vec<ProbeOutcome> = Vec::with_capacity(targets.len());
    for target in &targets {
        let outcome = spawn_probe_as_uid(probe_uid, probe_gid, target, cfg.check.probe_timeout_secs);
        let label = match &outcome {
            ProbeOutcome::BlockedLocal(detail) => format!("BLOCKED locally ({detail})"),
            ProbeOutcome::Leaked(detail) if probe_user == cfg.picket.user => format!("passes ({detail})"),
            ProbeOutcome::Leaked(detail) => format!("LEAKED ({detail})"),
            ProbeOutcome::Inconclusive(detail) => format!("INCONCLUSIVE ({detail})"),
            ProbeOutcome::Error(err) => format!("ERROR ({err})"),
        };
        println!(
            "probe uid={probe_uid} ({probe_user}) -> {}:{}: {label}",
            target.host, target.port
        );
        outcomes.push(outcome);
    }
    (targets, outcomes)
}

pub fn run_check_ap(cfg: &GuardConfig, repair: bool, config_path: &Path, state_path: &Path) -> Result<bool> {
    let mut file_state = ManagedFileCheckState {
        rule_failures: Vec::new(),
        warnings: Vec::new(),
        repaired: false,
        repaired_issues: Vec::new(),
    };
    check_and_repair_managed_files(cfg, repair, config_path, state_path, &mut file_state);
    let ManagedFileCheckState {
        rule_failures: failures,
        warnings,
        repaired,
        repaired_issues,
    } = file_state;

    if failures.is_empty() {
        println!("host files & Bluetooth block: OK");
    } else {
        for f in &failures {
            println!("host files & Bluetooth block: FAIL ({f})");
        }
    }
    for w in &warnings {
        eprintln!("WARNING: {w}");
    }

    let persisted = persist_status_best_effort(cfg, repaired, &repaired_issues, &failures, &warnings, None);
    if failures.is_empty() {
        if persisted {
            clear_stale_default_status(cfg.check.status_file.as_deref());
        }
        if repaired {
            println!("OK: AP guard repaired drift and passed check (role=ap).");
        } else {
            println!("OK: AP guard check passed (role=ap).");
        }
        Ok(true)
    } else {
        for msg in &failures {
            eprintln!("FAIL: {msg}");
        }
        Ok(false)
    }
}

/// What UniFi's Network application asks for after firewall and NAT changes.
const UNIFI_CONFIG_HOST: &str = "config.ubnt.com";

/// Whether UniFi may wait for blocked connections, because the gateway resolves the name they go to.
fn unifi_changes_wait() -> bool {
    system_command("timeout")
        .args(["-k", "1", "2", "getent", "ahosts", UNIFI_CONFIG_HOST])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|out| resolves(&String::from_utf8_lossy(&out.stdout)))
}

/// Whether `getent ahosts` lists an address that isn't a block's `0.0.0.0` or the gateway itself.
fn resolves(getent: &str) -> bool {
    getent
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.parse::<IpAddr>().ok())
        .any(|ip| ip != Ipv4Addr::UNSPECIFIED && ip != Ipv6Addr::UNSPECIFIED && !ip.is_loopback())
}

/// Adds what there is to say of probes without a result to the `failures` or the `warnings`. Returns what the next
/// check has to know.
fn judge_self_test(
    cfg: &GuardConfig,
    probes: &[(&ProbeTarget, &ProbeOutcome)],
    leaked: bool,
    offline: bool,
    failures: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> LastProbes {
    let untested = untested(cfg.mode, probes);
    let can_tell = leaked || probes.iter().all(|(_, outcome)| has_result(outcome));
    let now = since_boot();
    // Without a status file nothing is remembered.
    let last = cfg
        .check
        .status_file
        .as_deref()
        .map(Path::new)
        .map(|path| read_last_report(path).map_or_else(LastProbes::default, |report| report.probes));
    let next = last
        .unwrap_or_default()
        .next(can_tell.then_some(leaked), !untested.is_empty(), offline, now);
    if untested.is_empty() {
        return next;
    }
    let (failed, text) = next.without_result(&untested.join(", "), now);
    if failed {
        failures.push(text);
    } else if last.is_none() {
        failures.push(format!(
            "{text} Without check.status_file the guard doesn't know whether the last one found a leak."
        ));
    } else {
        eprintln!("WARNING: {text}");
        warnings.push(text);
    }
    next
}

pub fn run_check(
    cfg: &GuardConfig,
    uids: &ResolvedUids,
    repair: bool,
    config_path: &Path,
    state_path: &Path,
    firewall: Option<fs::File>,
    rules_left: Vec<String>,
) -> Result<bool> {
    let (probe_uid, probe_gid) = resolve_probe_user(cfg, uids)?;
    let mut chains = check_and_repair_chains(cfg, uids, repair, config_path, state_path)?;
    drop(firewall);
    if !cfg.basic {
        check_and_repair_backstop_snat(cfg, repair, config_path, state_path, &mut chains);
    }
    if cfg.backstop.enabled
        && !cfg.basic
        && let Err(err) = report_unfinished_provisioning(state_path, &mut chains.rule_failures)
    {
        chains
            .rule_failures
            .push(format!("cannot tell whether provisioning finished: {err:#}"));
    }
    // Only now: they don't keep the backstop from being repaired.
    chains.rule_failures.extend(rules_left);
    let ChainCheckResult {
        rule_failures,
        repaired,
        repaired_issues,
        ..
    } = chains;
    let mut file_state = ManagedFileCheckState {
        rule_failures,
        warnings: Vec::new(),
        repaired,
        repaired_issues,
    };
    check_and_repair_managed_files(cfg, repair, config_path, state_path, &mut file_state);
    let ManagedFileCheckState {
        mut rule_failures,
        mut warnings,
        repaired,
        repaired_issues,
    } = file_state;
    check_unifi_objects(cfg, state_path, &mut rule_failures, &mut warnings);
    if cfg.basic {
        warnings.push(boots::PROVISION_HINT.to_string());
    }

    let routes = check_routes(cfg, read_default_routes(false), read_default_routes(true));
    let (targets, outcomes) = run_probe_suite(
        cfg,
        &cfg.check.probe_user,
        probe_uid,
        probe_gid,
        routes.has_v6_default,
    );
    let watch_outcome = check_watch_service(cfg);

    if rule_failures.is_empty() {
        println!("chains & hooks: OK");
    } else {
        for f in &rule_failures {
            println!("chains & hooks: FAIL ({f})");
        }
    }
    for w in &warnings {
        eprintln!("WARNING: {w}");
    }
    match &watch_outcome {
        WatchCheckOutcome::Skipped => {}
        WatchCheckOutcome::Ok => println!("watch service: OK"),
        WatchCheckOutcome::Failed(f) => println!("watch service: FAIL ({f})"),
    }

    let paired: Vec<(&ProbeTarget, &ProbeOutcome)> = targets.iter().zip(outcomes.iter()).collect();
    let mut failures = evaluate_check_results(cfg.mode, &rule_failures, &routes.failures, &paired);
    let leaked = cfg.mode == Mode::Enforce && outcomes.iter().any(|o| matches!(o, ProbeOutcome::Leaked(_)));
    let probes = judge_self_test(cfg, &paired, leaked, routes.offline, &mut failures, &mut warnings);
    if let WatchCheckOutcome::Failed(f) = watch_outcome {
        failures.push(f);
    }
    if cfg.basic {
        // Last: the reports show the first failure, and this one says that the traffic is blocked.
        failures.extend(boots::message(cfg));
    }
    let persisted = persist_status_best_effort(
        cfg,
        repaired,
        &repaired_issues,
        &failures,
        &warnings,
        Some(probes),
    );
    // What else fails may come from the update, but shows only with a connection. The next boot judges that.
    if (leaked || (failures.is_empty() && outcomes.iter().any(has_result)))
        && let Err(err) = Paths::new(config_path, Path::new(DEFAULT_SYSTEMD_DIR))
            .and_then(|paths| self_test_has_result(&Gateway, &paths))
    {
        eprintln!("WARNING: cannot go on with the trial of an update: {err:#}");
    }
    // Only now, so that a slow DNS server doesn't hold up the report.
    if cfg.mode == Mode::Enforce && unifi_changes_wait() {
        println!(
            "HINT: changes made in UniFi can take minutes to reach the gateway, because it resolves \
             {UNIFI_CONFIG_HOST}. Let its DNS server answer that name with NXDOMAIN or 0.0.0.0; see \"UniFi's \
             own changes can be slow\" in the guard's README."
        );
    }

    if failures.is_empty() {
        if persisted {
            clear_stale_default_status(cfg.check.status_file.as_deref());
        }
        if repaired {
            println!(
                "OK: egress guard repaired drift and passed check (mode={}).",
                cfg.mode.as_str()
            );
        } else {
            println!("OK: egress guard check passed (mode={}).", cfg.mode.as_str());
        }
        Ok(true)
    } else {
        for msg in &failures {
            eprintln!("FAIL: {msg}");
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn a_long_failure_reaches_the_edge_in_full() {
        assert_eq!(split_for_edge("short: run 'apply'"), ["short: run 'apply'"]);
        let long = "cannot confirm Layer 2 SNAT backstop coverage on every WAN: cannot tell which kernel \
                    interfaces are the 2 provisioned WAN uplink(s) (Layer 2 SNAT coverage checked on [eth4, \
                    eth5]); list each WAN's kernel interface in wan_interfaces, and run 'provision-unifi' if a \
                    WAN's SNAT rule is missing";
        let parts = split_for_edge(long);
        assert_eq!(parts.join(" ").replace(CONTINUES, ""), long);
        assert_eq!(parts.len(), 2);
        assert!(parts[1].starts_with("… list each WAN's"), "{}", parts[1]);
        let role = "unifi-state.json still records gateway state that only the gateway configuration can remove \
                    (6 tracked UniFi controller resource(s)); set \"role\": \"gateway\" again, run \
                    'picket-unifi-guard unprovision-unifi', then switch to \"role\": \"ap\" and retry";
        assert!(split_for_edge(role)[1].starts_with("… set \"role\": \"gateway\" again"));
        // Without a place to split, and with characters of more than one byte.
        for text in ["é".repeat(500), "word ".repeat(100)] {
            let parts = split_for_edge(&text);
            assert!(
                parts
                    .iter()
                    .all(|part| part.len() <= MAX_ITEM_BYTES && !part.is_empty())
            );
            assert_eq!(parts.concat().replace(['…', ' '], ""), text.replace(' ', ""));
        }
    }

    /// An edge's files with `summary` in them, as [`detect_access_points_with`] reads them.
    struct EdgeFiles {
        _tmp: tempfile::TempDir,
        edge_json: PathBuf,
        data: PathBuf,
        summary: PathBuf,
    }

    impl EdgeFiles {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let edge_json = tmp.path().join("edge.json");
            let data = tmp.path().join("var");
            fs::write(&edge_json, r#"{"core_url":"https://192.0.2.10:7443"}"#).unwrap();
            fs::create_dir_all(data.join("ap-guards")).unwrap();
            Self {
                edge_json,
                summary: data.join("ap-guards/summary.json"),
                data,
                _tmp: tmp,
            }
        }

        fn read(&self) -> Option<AccessPoints> {
            detect_access_points_with(&self.edge_json, &self.data)
        }

        fn read_as(&self, summary: &str) -> Option<AccessPoints> {
            fs::write(&self.summary, summary).unwrap();
            self.read()
        }
    }

    /// What the edge writes (`ap_guard/summary.rs` there).
    fn edge_summary(targets: usize, not_ok: &[(&str, &str)]) -> serde_json::Value {
        let list: Vec<_> = not_ok
            .iter()
            .map(|(name, reason)| serde_json::json!({ "name": name, "reason": reason }))
            .collect();
        serde_json::json!({
            "version": 1,
            "written_at_unix": 1_700_000_000,
            "max_age_secs": 1800,
            "targets": targets,
            "ok": targets - list.len(),
            "not_ok": list,
        })
    }

    #[test]
    fn reads_the_edges_summary() {
        let edge = EdgeFiles::new();
        let aps = edge.read_as(&edge_summary(2, &[]).to_string()).unwrap();
        assert_eq!((aps.written_at_unix, aps.max_age_secs), (1_700_000_000, 1800));
        assert_eq!((aps.targets, aps.ok, aps.not_ok.len()), (2, 2, 0));

        let reasons = [
            ("deployment_failed", AccessPointReason::DeploymentFailed),
            ("self_test_failed", AccessPointReason::SelfTestFailed),
            ("report_too_old", AccessPointReason::ReportTooOld),
            ("report_invalid", AccessPointReason::ReportInvalid),
            ("waiting", AccessPointReason::Waiting),
            ("update_pending", AccessPointReason::UpdatePending),
            ("a reason of a newer edge", AccessPointReason::Other),
        ];
        for (text, reason) in reasons {
            let aps = edge
                .read_as(&edge_summary(2, &[("Lobby", text)]).to_string())
                .unwrap();
            assert_eq!(aps.ok, 1);
            assert_eq!(
                aps.not_ok,
                [AccessPointNotOk {
                    name: "Lobby".into(),
                    reason
                }]
            );
        }

        let mut lasting = edge_summary(2, &[]);
        lasting["max_age_secs"] = 180_000.into();
        assert_eq!(edge.read_as(&lasting.to_string()).unwrap().max_age_secs, 1800);

        // No access point is meant to have a guard.
        assert_eq!(edge.read_as(&edge_summary(0, &[]).to_string()), None);
    }

    #[test]
    fn names_only_some_of_many_access_points_and_the_failed_ones_first() {
        let edge = EdgeFiles::new();
        let long = format!("\u{1}{}", "\u{e9}".repeat(20_000 / 2));
        let mut list = vec![("new", "waiting"); 50];
        list.push((&long, "self_test_failed"));
        let aps = edge.read_as(&edge_summary(64, &list).to_string()).unwrap();
        assert_eq!((aps.targets, aps.ok), (64, 13));
        assert_eq!(aps.not_ok.len(), MAX_AP_LINES);
        assert_eq!(aps.not_ok[0].name, "\u{e9}".repeat(32));
        assert!(
            aps.not_ok[1..]
                .iter()
                .all(|ap| ap.reason == AccessPointReason::Waiting)
        );
    }

    #[test]
    fn a_missing_summary_is_none_and_one_that_cannot_be_used_is_unknown() {
        use std::os::unix::fs::symlink;
        let edge = EdgeFiles::new();
        let unknown = Some(AccessPoints::default());
        assert_eq!(edge.read(), None, "an older edge writes none");

        let good = edge_summary(2, &[]);
        let with = |key: &str, value: serde_json::Value| {
            let mut changed = good.clone();
            changed[key] = value;
            changed.to_string()
        };
        let mut incomplete = good.clone();
        incomplete.as_object_mut().unwrap().remove("written_at_unix");
        for bad in [
            String::new(),
            "{".into(),
            "[]".into(),
            incomplete.to_string(),
            with("version", 2.into()),
            with("written_at_unix", (-1).into()),
            with("ok", 1.into()),
            with("ok", 3.into()),
            with("targets", 0.into()),
            format!("{good}{}", " ".repeat(64 * 1024)),
        ] {
            assert_eq!(edge.read_as(&bad), unknown, "{:.60}", bad);
        }

        let elsewhere = edge.data.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("summary.json"), good.to_string()).unwrap();
        fs::remove_file(&edge.summary).unwrap();
        symlink(elsewhere.join("summary.json"), &edge.summary).unwrap();
        assert_eq!(edge.read(), unknown, "a link to a file");
        fs::remove_file(&edge.summary).unwrap();
        fs::create_dir(&edge.summary).unwrap();
        assert_eq!(edge.read(), unknown, "a directory");
        fs::remove_dir_all(edge.data.join("ap-guards")).unwrap();
        assert_eq!(edge.read(), None);
        symlink(&elsewhere, edge.data.join("ap-guards")).unwrap();
        assert_eq!(edge.read(), unknown, "a link to a directory");

        fs::remove_file(&edge.edge_json).unwrap();
        assert_eq!(edge.read(), None);
    }

    /// The guard runs as root, and must not be led elsewhere by a link in the place of `edge.json` or the data
    /// directory. Links further up aren't looked at.
    #[test]
    fn the_edges_data_is_read_where_edge_json_says_unless_either_is_a_link() {
        use std::os::unix::fs::symlink;
        let edge = EdgeFiles::new();
        fs::write(&edge.summary, edge_summary(2, &[]).to_string()).unwrap();
        let moved = edge.data.with_file_name("moved");
        fs::create_dir_all(moved.join("ap-guards")).unwrap();
        fs::write(
            moved.join("ap-guards/summary.json"),
            edge_summary(3, &[]).to_string(),
        )
        .unwrap();
        let link = edge.data.with_file_name("link");
        symlink(&moved, &link).unwrap();

        let (moved, link) = (moved.to_str().unwrap(), link.to_str().unwrap());
        for (data_dir, targets) in [
            (moved, Some(3)),
            ("", Some(2)),
            ("moved", Some(2)),
            (&format!("{moved}/../moved"), Some(2)),
            (link, None),
        ] {
            fs::write(
                &edge.edge_json,
                serde_json::json!({ "data_dir": data_dir }).to_string(),
            )
            .unwrap();
            assert_eq!(edge.read().map(|aps| aps.targets), targets, "{data_dir:?}");
        }

        fs::write(&edge.edge_json, "{}").unwrap();
        assert!(edge.read().is_some());
        let real = edge.edge_json.with_file_name("real.json");
        fs::rename(&edge.edge_json, &real).unwrap();
        symlink(&real, &edge.edge_json).unwrap();
        assert_eq!(edge.read(), None, "a link to edge.json");
    }

    /// The edge passes this report on to Core, and raises the gateway guard's alert by it.
    #[test]
    fn access_points_change_nothing_else_in_the_report_and_are_not_in_the_public_one() {
        let build = |access_points| {
            let (report, public) = build_health_status_report(HealthStatusInput {
                name: HEALTH_CHECK_NAME,
                role: Role::Gateway,
                status_path: None,
                mode: Mode::Enforce,
                repaired: false,
                repaired_issues: &[],
                failures: &[],
                warnings: &[],
                probes: None,
                edge: Some(EdgeServiceStatus {
                    installed: true,
                    active: true,
                    version: Some("1.0.5".into()),
                }),
                picket_ui_url: None,
                access_points,
            });
            let plain = |value: serde_json::Value| {
                let mut value = value;
                value.as_object_mut().unwrap().remove("checked_at_unix");
                value
            };
            (
                plain(serde_json::to_value(report).unwrap()),
                plain(serde_json::to_value(public).unwrap()),
            )
        };
        let edge = EdgeFiles::new();
        let failed = edge
            .read_as(
                &edge_summary(2, &[("Lobby", "deployment_failed"), ("Hall", "self_test_failed")]).to_string(),
            )
            .unwrap();

        let (report, public) = build(None);
        assert!(report.get("access_points").is_none());
        for aps in [failed, AccessPoints::default()] {
            let (mut with, public_with) = build(Some(aps.clone()));
            let shown = with.as_object_mut().unwrap().remove("access_points").unwrap();
            assert_eq!(shown, serde_json::to_value(aps).unwrap());
            assert_eq!(with, report);
            assert_eq!(public_with, public);
        }
        assert_eq!(report["status"], "ok");
        assert_eq!(report["healthy"], true);
    }

    #[test]
    fn a_failure_explains_the_missing_dns_right_after_its_cause() {
        let failures = ["cause".to_string(), "other".to_string()];
        let explained = explain_cut_off(&failures, || true);
        assert_eq!(explained, ["cause", CUT_OFF[0], CUT_OFF[1], "other"]);
        assert_eq!(explain_cut_off(&failures, || false), failures);
        // Nothing failed, so there is nothing to explain, and no table to read.
        assert!(explain_cut_off(&[], || panic!("read the table")).is_empty());
        for line in CUT_OFF {
            assert!(line.len() <= 200, "the edge cuts it: {line}");
        }
    }

    /// What decides whether a guard on trial stays.
    #[test]
    fn traffic_is_wrong_if_it_passes_or_not_against_the_rules() {
        let text = r#"{"picket": {"user": "picket", "allow_v4": ["192.0.2.0/24"]}}"#;
        let cfg = crate::config::parse_config_str(text).unwrap();
        let target = |host: &str| ProbeTarget {
            host: host.parse().unwrap(),
            port: 443,
        };
        let (allowed, other) = (target("192.0.2.1"), target("198.51.100.1"));
        let judge = |name: &str, may_pass: bool, target: &ProbeTarget, outcome: ProbeOutcome| {
            let mut faults = BTreeSet::from(["found before".to_string()]);
            let conclusive = judge_probes(&cfg, name, may_pass, [(target, &outcome)], &mut faults);
            assert!(faults.remove("found before"));
            (faults.into_iter().next(), conclusive)
        };
        let blocked = || ProbeOutcome::BlockedLocal("EPERM".into());
        let leaked = || ProbeOutcome::Leaked("connected".into());
        let fault = |text: &str| (Some(text.to_string()), true);
        for (name, may_pass, target, outcome, want) in [
            ("nobody", false, &other, blocked(), (None, true)),
            (
                "nobody",
                false,
                &other,
                leaked(),
                fault("nobody to 198.51.100.1:443 isn't blocked"),
            ),
            // In monitor mode.
            ("nobody", true, &other, leaked(), (None, true)),
            (
                "nobody",
                true,
                &other,
                blocked(),
                fault("nobody to 198.51.100.1:443 is blocked"),
            ),
            ("picket", true, &allowed, leaked(), (None, true)),
            (
                "picket",
                true,
                &allowed,
                blocked(),
                fault("picket to 192.0.2.1:443 is blocked"),
            ),
            // The configuration doesn't let Picket reach it.
            ("picket", true, &other, blocked(), (None, true)),
        ] {
            assert_eq!(judge(name, may_pass, target, outcome), want, "{name} {may_pass}");
        }
        for outcome in [
            ProbeOutcome::Inconclusive("no route".into()),
            ProbeOutcome::Error("spawn".into()),
        ] {
            assert_eq!(judge("nobody", false, &other, outcome), (None, false));
        }
        // One probe without a result is enough, wherever it comes.
        let probes = [
            (&other, &ProbeOutcome::Inconclusive("no route".into())),
            (&other, &blocked()),
        ];
        assert!(!judge_probes(&cfg, "nobody", false, probes, &mut BTreeSet::new()));
    }

    /// Otherwise a guard on trial would be bad for blocking what the configuration doesn't allow.
    #[test]
    fn picket_must_only_reach_what_it_is_allowed_to() {
        let cfg = |v4: &str, v6: &str| {
            let text = format!(r#"{{"picket": {{"allow_v4": ["{v4}"], "allow_v6": ["{v6}"]}}}}"#);
            crate::config::parse_config_str(&text).unwrap()
        };
        let reaches = |cfg: &GuardConfig, host: &str| {
            let host = host.parse().unwrap();
            picket_may_reach(cfg, &ProbeTarget { host, port: 443 })
        };
        let all = cfg("0.0.0.0/0", "::/0");
        assert!(reaches(&all, "192.0.2.1") && reaches(&all, "2001:db8::1"));
        let some = cfg("192.0.2.0/24", "2001:db8:1::/48");
        assert!(reaches(&some, "192.0.2.1") && reaches(&some, "2001:db8:1::1"));
        assert!(!reaches(&some, "198.51.100.1") && !reaches(&some, "2001:db8:2::1"));
        // Rules for one protocol don't let every probe through.
        assert!(!reaches(&cfg("tcp:192.0.2.1:443", "::/0"), "192.0.2.1"));
        for (port, allowed) in [(443, true), (53, false)] {
            let mut cfg = cfg("192.0.2.0/24", "::/0");
            cfg.picket.allow_v4[0].dport = Some(port);
            assert_eq!(reaches(&cfg, "192.0.2.1"), allowed, "{port}");
        }
    }

    #[test]
    fn evaluates_enforce_and_monitor_verdicts_strictly() {
        let target = ProbeTarget {
            host: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 443,
        };
        let blocked_local = ProbeOutcome::BlockedLocal("UDP+TCP EPERM".to_string());
        let leaked = ProbeOutcome::Leaked("TCP connection refused".to_string());
        let inconclusive = ProbeOutcome::Inconclusive("network unreachable".to_string());

        assert!(evaluate_check_results(Mode::Enforce, &[], &[], &[(&target, &blocked_local)]).is_empty());

        let leak_fails = evaluate_check_results(Mode::Enforce, &[], &[], &[(&target, &leaked)]);
        assert_eq!(leak_fails.len(), 1);
        assert!(leak_fails[0].contains("LEAK DETECTED"));

        // Without a route there is no result: see `without_result`.
        let probes = [(&target, &inconclusive), (&target, &blocked_local)];
        assert!(evaluate_check_results(Mode::Enforce, &[], &[], &probes).is_empty());
        assert_eq!(untested(Mode::Enforce, &probes), ["1.1.1.1:443"]);
        assert!(untested(Mode::Monitor, &probes).is_empty());

        // In plain words, also if more follows.
        for (outcome, text) in [
            (
                ProbeOutcome::Error("UDP bind failed: Too many open files (os error 24)".into()),
                "probe error for 1.1.1.1:443: UDP bind failed: Too many open files",
            ),
            (
                ProbeOutcome::Leaked("TCP EPERM (Operation not permitted (os error 1))".into()),
                "LEAK DETECTED: non-Picket probe to 1.1.1.1:443: TCP EPERM (Operation not permitted)",
            ),
        ] {
            let failures = evaluate_check_results(Mode::Enforce, &[], &[], &[(&target, &outcome)]);
            assert_eq!(failures, [text]);
        }

        let rule_fails = evaluate_check_results(
            Mode::Enforce,
            &["IPv4 *raw: missing DROP".to_string()],
            &[],
            &[(&target, &blocked_local)],
        );
        assert_eq!(rule_fails.len(), 1);

        // Monitor mode allows leaked probes while still enforcing chain/route checks
        assert!(evaluate_check_results(Mode::Monitor, &[], &[], &[(&target, &leaked)]).is_empty());
        assert_eq!(
            evaluate_check_results(
                Mode::Monitor,
                &[],
                &["default route overlaps lan".to_string()],
                &[(&target, &leaked)],
            )
            .len(),
            1
        );
    }

    /// The check runs every ten minutes. With a connection, half an hour without a result fails it. Without one
    /// nothing does but a leak before. The wall clock has no part in it.
    #[test]
    fn a_self_test_without_a_result_fails_after_a_leak_or_half_an_hour_with_a_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let report = |probes: Option<LastProbes>, repaired, failures: &[String]| {
            let input = HealthStatusInput {
                name: HEALTH_CHECK_NAME,
                role: Role::Gateway,
                status_path: Some(&path),
                mode: Mode::Enforce,
                repaired,
                repaired_issues: &[],
                failures,
                warnings: &[],
                probes,
                edge: None,
                picket_ui_url: None,
                access_points: None,
            };
            let (report, public) = build_health_status_report(input);
            atomic_write_json_0644(&path, &report).unwrap();
            (report, public)
        };
        let last = || read_last_report(&path).map_or_else(LastProbes::default, |r| r.probes);
        // As `run_check` reports a check whose probes found no route.
        let untested = |offline, now| {
            let probes = last().next(None, true, offline, now);
            let (failed, text) = probes.without_result("1.1.1.1:443", now);
            report(
                Some(probes),
                false,
                if failed { std::slice::from_ref(&text) } else { &[] },
            )
            .0
        };
        let status = |offline, now| untested(offline, now).status;
        let blocked = |now| report(Some(last().next(Some(false), false, false, now)), false, &[]).0;
        let broken_config = || report(None, false, &["cannot read the config".to_string()]);
        let (online, offline) = (false, true);

        let first = untested(online, 5_000);
        assert_eq!(first.status, "ok", "no report yet");
        assert!(
            first
                .summary
                .ends_with("the self-test had no result, as it found no route")
        );
        assert_eq!(status(online, 5_630), "ok");
        assert_eq!(last().untested_since, Some(5_000));
        let overdue = untested(online, 6_890);
        assert_eq!(overdue.status, "failed");
        assert_eq!(
            overdue.failures,
            [
                "No self-test result for 30 minutes: there is no route to 1.1.1.1:443, although the gateway seems to \
                 have an Internet connection."
            ]
        );
        // A report without probes, of a mistake in the config say, changes nothing.
        broken_config();
        assert_eq!(status(online, 8_150), "failed");
        // A result ends it, and a restart of the gateway starts it again.
        assert_eq!(blocked(8_780).summary, "egress guard check passed (mode=enforce)");
        assert_eq!(status(online, 9_410), "ok");
        assert_eq!(status(online, 130), "ok");

        // An outage of any length is fine, from the first check on too, and its time doesn't count later.
        assert_eq!(status(offline, 760), "ok");
        fs::remove_file(&path).unwrap();
        for now in [1_000, 9_000, 90_000] {
            let report = untested(offline, now);
            assert_eq!((report.status.as_str(), report.healthy), ("ok", true));
            assert_eq!(report.guard_state.as_deref(), Some("Enforcing"));
            assert_eq!(report.summary, OFFLINE);
        }
        broken_config();
        assert!(last().offline);
        assert_eq!(status(online, 90_630), "ok");
        assert_eq!(status(online, 92_430), "failed");
        // The sign-in page learns nothing of it, and a repair still shows.
        let probes = last().next(None, true, offline, 93_000);
        let (repaired, public) = report(Some(probes), true, &[]);
        assert_eq!(repaired.status, "repaired");
        assert!(repaired.summary.starts_with("egress guard repaired") && repaired.summary.ends_with(OFFLINE));
        assert!(!serde_json::to_string(&public).unwrap().contains("Internet"));

        // An outage doesn't end a leak, right after the start either.
        blocked(700);
        let leaked = last().next(Some(true), false, false, 1_330);
        report(Some(leaked), false, &["LEAK DETECTED".to_string()]);
        // Nor do probes that couldn't even run.
        let error = last().next(None, false, false, 1_400);
        report(Some(error), false, &["probe error".to_string()]);
        for (offline, now, why) in [
            (
                offline,
                1_960,
                ". It can't run again until the Internet connection is back.",
            ),
            (
                online,
                2_590,
                ", and since then there is no route to 1.1.1.1:443.",
            ),
        ] {
            let report = untested(offline, now);
            assert_eq!(report.status, "failed");
            assert_eq!(
                report.failures,
                [format!("The last self-test with a result found a leak{why}")]
            );
            broken_config();
        }
        blocked(3_220);
        assert_eq!(status(online, 3_850), "ok");
    }

    /// The guard before this one wrote no `offline`, and reads a report that has it.
    #[test]
    fn what_the_last_probes_showed_can_be_read_by_both_versions() {
        let old: LastProbes = serde_json::from_str(r#"{"untested_since": 5, "leaked": true}"#).unwrap();
        let want = LastProbes {
            untested_since: Some(5),
            leaked: true,
            offline: false,
        };
        assert_eq!(old, want);
        let new = serde_json::to_value(LastProbes::default().next(Some(true), true, true, 9)).unwrap();
        assert_eq!(
            new,
            serde_json::json!({"untested_since": null, "leaked": true, "offline": true})
        );
    }

    #[test]
    fn the_gateway_is_offline_only_if_no_default_route_can_carry_traffic() {
        let cfg = crate::config::parse_config_str("{}").unwrap();
        let routes = |text: &str| Ok(DefaultRoutes::parse(text));
        let offline = |v4, v6| check_routes(&cfg, v4, v6).offline;
        let none = "192.0.2.0/24 dev br0 proto kernel scope link src 192.0.2.1\n";
        let none_v6 =
            "unreachable default dev lo metric 4294967295 pref medium\nfe80::/64 dev br0 metric 256\n";
        assert!(offline(routes(none), routes(none_v6)));
        assert!(offline(routes(""), routes("")));
        for down in [
            "blackhole default table 201\n",
            "default via 198.51.100.1 dev eth8 table 201 proto static linkdown \n",
            "default table 201 \n\tnexthop via 198.51.100.1 dev eth8 weight 1 linkdown \n\tnexthop via \
             203.0.113.1 dev eth9 weight 1 dead linkdown \n",
        ] {
            assert!(offline(routes(down), routes(none_v6)), "{down}");
        }
        // One is enough, in any table and of either family, also one whose port can't be told.
        for up in [
            "default via 198.51.100.1 dev eth8 proto static \n",
            "default dev ppp0 table 202 scope link \n",
            "default dev linkdown table linkdown proto linkdown \n",
            "default nhid 10 table 201 \n",
            "default table 201 \n\tnexthop via 198.51.100.1 dev eth8 weight 1 linkdown \n\tnexthop via \
             203.0.113.1 dev eth9 weight 1 \n",
        ] {
            assert!(!offline(routes(up), routes(none_v6)), "{up}");
            assert!(!offline(routes(none), routes(up)), "{up}");
        }
        // What can't be read proves nothing.
        assert!(!offline(Err(anyhow::anyhow!("no ip")), routes("")));
        let unread = check_routes(&cfg, routes(""), Err(anyhow::anyhow!("no ip")));
        assert!(!unread.offline);
        assert_eq!(unread.failures, ["cannot inspect IPv6 routing tables: no ip"]);
    }

    #[test]
    fn only_an_address_of_another_host_makes_unifi_wait() {
        assert!(resolves(
            "192.0.2.7      STREAM config.ubnt.com\n192.0.2.7      DGRAM\n"
        ));
        assert!(resolves("2001:db8::7     STREAM config.ubnt.com\n"));
        for blocked in [
            "",
            "0.0.0.0 STREAM config.ubnt.com\n:: STREAM\n",
            "127.0.0.1 STREAM\n",
        ] {
            assert!(!resolves(blocked), "{blocked}");
        }
    }

    fn default_routes(ifaces: &[&str], unresolved: &[&str]) -> DefaultRoutes {
        let set = |names: &[&str]| names.iter().map(ToString::to_string).collect();
        DefaultRoutes {
            ifaces: set(ifaces),
            unresolved: set(unresolved),
            usable: !ifaces.is_empty() || !unresolved.is_empty(),
        }
    }

    #[test]
    fn ip_route_table_all_parsing_catches_policy_table_lan_overlap() {
        let v4 = "\
default via 198.51.100.1 dev eth4 proto dhcp metric 100
default via 203.0.113.1 dev br0 table 201 proto static
198.51.100.0/24 dev eth4 proto kernel scope link src 198.51.100.2
";
        let v6 = "\
default via fe80::1 dev eth4 table 201 proto ra metric 1024
2001:db8::/64 dev br0 proto kernel metric 256
";
        let v4 = DefaultRoutes::parse(v4);
        let v6 = DefaultRoutes::parse(v6);
        assert_eq!(v4, default_routes(&["br0", "eth4"], &[]));
        assert_eq!(v6, default_routes(&["eth4"], &[]));

        // Must catch policy-table default route on br0 matching lan_interfaces ["br+"]
        let fails = check_default_routes_against_lan(&["br+".to_string()], &v4, &v6);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("br0"));
    }

    #[test]
    fn ip_route_table_all_parsing_reads_every_multipath_nexthop() {
        // `ip route` prints a multipath route as a header line (here with and without trailing
        // spaces) and indented nexthop lines. An unrelated multipath route and a loopback nexthop
        // must not count.
        let v4 = "\
default table 201 proto static metric 100 \n\
\tnexthop via 192.0.2.1 dev br0 weight 1 \n\
\tnexthop via 198.51.100.1 dev eth8 weight 1 \n\
192.0.2.0/24 proto static metric 50 \n\
\tnexthop via 192.0.2.254 dev br7 weight 1 \n\
\tnexthop via 192.0.2.253 dev br8 weight 1 \n\
default\n\
\tnexthop via 203.0.113.1 dev eth9 weight 1 \n\
\tnexthop dev lo weight 1 \n\
198.51.100.0/24 dev eth8 proto kernel scope link src 198.51.100.2 \n\
";
        let v6 = "\
2001:db8:1::/64 dev br0 proto kernel metric 256 pref medium\n\
default proto static metric 1024 pref medium\n\
\tnexthop via fe80::1 dev eth8 weight 1 \n\
\tnexthop via fe80::2 dev br3 weight 1 \n\
2001:db8:2::/64 proto static metric 1024 pref medium\n\
\tnexthop via fe80::3 dev br9 weight 1 \n\
";
        let v4 = DefaultRoutes::parse(v4);
        // The only IPv6 default route is multipath: it still counts (and enables the IPv6 probe).
        let v6 = DefaultRoutes::parse(v6);
        assert_eq!(v4, default_routes(&["br0", "eth8", "eth9"], &[]));
        assert_eq!(v6, default_routes(&["br3", "eth8"], &[]));
        assert!(v6.any());

        let fails = check_default_routes_against_lan(&["br+".to_string()], &v4, &v6);
        assert_eq!(fails.len(), 2, "{fails:?}");
        assert!(fails.iter().any(|f| f.contains("br0")), "{fails:?}");
        assert!(fails.iter().any(|f| f.contains("br3")), "{fails:?}");

        // Single-nexthop and unreachable defaults keep their old results.
        let single = "\
default via 198.51.100.1 dev eth8 proto dhcp metric 100
unreachable default table 202 metric 4278198272
";
        assert_eq!(DefaultRoutes::parse(single), default_routes(&["eth8"], &[]));
    }

    #[test]
    fn default_routes_through_nexthop_objects_are_resolved_or_reported() {
        // While net.ipv4.nexthop_compat_mode is on, `ip route` prints the devices beside the ids.
        let compat = "\
default nhid 10 via 192.0.2.1 dev eth8 \n\
default nhid 20 table 201 \n\
\tnexthop via 192.0.2.1 dev eth8 weight 3 \n\
\tnexthop dev br0 weight 1 \n\
blackhole default nhid 30 dev lo table 202 \n\
";
        assert_eq!(
            DefaultRoutes::parse(compat),
            default_routes(&["br0", "eth8"], &["10", "20"])
        );

        // With it off, only the ids. Another route's object must not count.
        let ids_only = "\
default nhid 10 \n\
default nhid 20 table 201 \n\
default via 198.51.100.1 dev ppp0 table 203 \n\
blackhole default nhid 30 table 202 \n\
203.0.113.0/24 nhid 99 \n\
default nhid 42 metric 1024 pref medium\n\
";
        let objects = "\
id 10 via 192.0.2.1 dev eth8 scope link proto zebra \n\
id 12 dev br0 scope host \n\
id 20 group 10,3/12 \n\
id 30 blackhole \n\
id 40 via 2001:db8::1 dev eth9 scope link \n\
id 41 group 40/30 type resilient buckets 8 idle_timer 120 \n\
";
        let parsed = DefaultRoutes::parse(ids_only);
        assert_eq!(parsed, default_routes(&["ppp0"], &["10", "20", "42"]));

        // Object 42 is not listed: it stays unresolved, beside the interfaces that are known.
        let lan = ["br+".to_string()];
        let mut v4 = parsed;
        v4.resolve(objects);
        assert_eq!(v4, default_routes(&["br0", "eth8", "ppp0"], &["42"]));
        let failures = check_default_routes_against_lan(&lan, &v4, &DefaultRoutes::default());
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].contains("'br0'"), "{failures:?}");
        assert!(
            failures[1].contains("IPv4 default route through nexthop object(s) 42"),
            "{failures:?}"
        );

        // A group with an unknown member keeps the interfaces of the others.
        let mut partial = default_routes(&[], &["20"]);
        partial.resolve("id 10 via 192.0.2.1 dev eth8 \nid 20 group 10/12 \n");
        assert_eq!(partial, default_routes(&["eth8"], &["20"]));

        // A blackhole member sends nothing out; a group on WANs only passes.
        let mut v6 = default_routes(&[], &["41"]);
        v6.resolve(objects);
        assert_eq!(v6, default_routes(&["eth9"], &[]));
        assert!(check_default_routes_against_lan(&lan, &DefaultRoutes::default(), &v6).is_empty());

        // Names that look like fields hide neither an object nor a device.
        for (route, iface) in [
            ("default nhid 20 table dev proto static", "eth8"),
            ("default nhid 20 proto dev metric 1024", "eth8"),
            ("default dev br0 table nhid proto static", "br0"),
            (
                "default encap seg6local action End.T table 201 dev br0 metric 1024",
                "br0",
            ),
        ] {
            let mut routes = DefaultRoutes::parse(route);
            routes.resolve(objects);
            assert!(routes.ifaces.contains(iface), "{route}: {routes:?}");
            assert!(routes.unresolved.is_empty(), "{route}: {routes:?}");
        }
        let mut named = default_routes(&[], &["20"]);
        named.resolve("id 10 dev group scope host \nid 11 dev dev scope host \nid 20 group 10/11 \n");
        assert_eq!(named, default_routes(&["dev", "group"], &[]));

        // An unresolved default route is still one (the IPv6 probe runs), unlike none at all.
        let unresolved = DefaultRoutes::parse("default nhid 42 metric 1024 pref medium\n");
        assert!(unresolved.any());
        let none = DefaultRoutes::parse("192.0.2.0/24 nhid 10 \nblackhole default nhid 30 table 202 \n");
        assert_eq!(none, DefaultRoutes::default());
        assert!(!none.any());
        assert!(check_default_routes_against_lan(&lan, &none, &none).is_empty());
    }

    #[test]
    fn writes_status_json_and_never_chmods_existing_parent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let existing_dir = tmp.path().join("sticky");
        fs::create_dir(&existing_dir).unwrap();
        fs::set_permissions(&existing_dir, fs::Permissions::from_mode(0o1777)).unwrap();
        let existing_status = existing_dir.join("guard.json");

        write_status_files_with(
            Some(&existing_status),
            None,
            Mode::Enforce,
            true,
            &["IPv4 *raw: displaced hook".to_string()],
            &[],
            None,
            None,
        )
        .unwrap();
        let mode_after = fs::metadata(&existing_dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode_after, 0o1777,
            "existing parent directory mode must not change"
        );

        let r1: HealthStatusReport =
            serde_json::from_str(&fs::read_to_string(&existing_status).unwrap()).unwrap();
        assert_eq!(r1.status, "repaired");
        assert!(r1.repaired);
        assert_eq!(r1.repair_count, 1);
        assert!(r1.last_repair_at_unix.is_some());

        // Subsequent clean run transitions status back to "ok" while retaining repair history
        write_status_files_with(
            Some(&existing_status),
            None,
            Mode::Enforce,
            false,
            &[],
            &[],
            None,
            None,
        )
        .unwrap();
        let r2: HealthStatusReport =
            serde_json::from_str(&fs::read_to_string(&existing_status).unwrap()).unwrap();
        assert_eq!(r2.status, "ok");
        assert!(!r2.repaired);
        assert_eq!(r2.repair_count, 1);
        assert_eq!(r2.last_repair_at_unix, r1.last_repair_at_unix);
    }

    #[test]
    fn roundtrips_probe_outcome_wire_format() {
        let cases = [
            ProbeOutcome::BlockedLocal("UDP+TCP EPERM".to_string()),
            ProbeOutcome::Leaked("refused".to_string()),
            ProbeOutcome::Inconclusive("no route".to_string()),
            ProbeOutcome::Error("boom".to_string()),
        ];
        for case in cases {
            let line = format_probe_outcome_line(&case);
            assert_eq!(parse_probe_outcome_line(&line), Some(case));
        }
    }

    #[test]
    fn check_and_repair_managed_files_detects_and_heals_drift() {
        use crate::bluetooth::{BluetoothControl, BluetoothPaths};
        use crate::csp::{CspPaths, NginxControl};
        use crate::files::{SyslogNgControl, SystemdControl};

        struct MockNginx;
        impl NginxControl for MockNginx {
            fn is_running(&self) -> bool {
                true
            }
            fn version(&self) -> Result<(u32, u32, u32)> {
                Ok((1, 30, 7))
            }
            fn supports_sub_filter(&self) -> Result<bool> {
                Ok(true)
            }
            fn test_config(&self) -> Result<()> {
                Ok(())
            }
            fn reload(&self) -> Result<()> {
                Ok(())
            }
            fn listens_on(&self, _port: u16) -> Result<bool> {
                Ok(true)
            }
        }

        struct MockSystemd;
        impl SystemdControl for MockSystemd {
            fn version(&self) -> Result<u32> {
                Ok(257)
            }
            fn daemon_reload(&self) -> Result<()> {
                Ok(())
            }
        }

        struct MockSyslogNg;
        impl SyslogNgControl for MockSyslogNg {
            fn is_running(&self) -> bool {
                true
            }
            fn test_config(&self) -> Result<()> {
                Ok(())
            }
            fn reload(&self) -> Result<()> {
                Ok(())
            }
        }

        struct MockBluetooth;
        impl BluetoothControl for MockBluetooth {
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

        let tmp = tempfile::tempdir().unwrap();
        let http_dir = tmp.path().join("unifi-core/config/http");
        let overrides_dir = tmp.path().join("unifi-core/config/overrides");
        let seed_path = tmp.path().join("unifi-core/uidb.json");
        let mirror_path = tmp.path().join("guard/uidb.json");
        let badge_js_path = tmp.path().join("guard/console-badge.js");
        let public_status_path = tmp.path().join("run/picket-unifi-guard/public-status.json");
        let systemd_dir = tmp.path().join("run/systemd/system");
        let syslog_dir = tmp.path().join("etc/syslog-ng/conf.d");
        let bt_modprobe_dir = tmp.path().join("etc/modprobe.d");
        let bt_udev_dir = tmp.path().join("etc/udev/rules.d");
        let bt_usb_dir = tmp.path().join("sys/bus/usb/devices");
        let bt_unbind_path = tmp.path().join("sys/bus/usb/drivers/btusb/unbind");
        let bt_class_dir = tmp.path().join("sys/class/bluetooth");
        let bt_rfkill_dir = tmp.path().join("sys/class/rfkill");
        let bt_proc_modules = tmp.path().join("proc/modules");
        let state_path = tmp.path().join("guard/unifi-state.json");
        fs::create_dir_all(&http_dir).unwrap();
        fs::create_dir_all(&systemd_dir).unwrap();
        fs::create_dir_all(&syslog_dir).unwrap();
        fs::write(&seed_path, r#"{"devices":[]}"#).unwrap();

        let paths = ManagedFilePaths {
            csp: CspPaths {
                http_config_dir: &http_dir,
                vendor_http_dir: None,
                network_images_dir: None,
            },
            badge_js_path: &badge_js_path,
            public_status_path: &public_status_path,
            unifi_core_overrides_dir: &overrides_dir,
            uidb_seed_path: &seed_path,
            systemd_runtime_dir: &systemd_dir,
            syslog_ng_conf_d: &syslog_dir,
            bluetooth: BluetoothPaths {
                modprobe_dir: &bt_modprobe_dir,
                udev_rules_dir: &bt_udev_dir,
                sys_bus_usb_devices: &bt_usb_dir,
                sys_usb_btusb_unbind: &bt_unbind_path,
                sys_class_bluetooth: &bt_class_dir,
                sys_class_rfkill: &bt_rfkill_dir,
                sys_class_remoteproc: &tmp.path().join("bt-remoteproc"),
                proc_modules: &bt_proc_modules,
            },
            systemd_dir: None,
            state_path: &state_path,
            config: None,
        };
        let cfg = crate::config::parse_config_str(&format!(
            r#"{{"uidb_loopback":{{"source_path":"{}"}}}}"#,
            mirror_path.display()
        ))
        .unwrap();
        let nginx = MockNginx;
        let systemd = MockSystemd;
        let syslog_ng = MockSyslogNg;
        let bluetooth = MockBluetooth;
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &bluetooth,
            guard_chains: &crate::iptables::GuardChainScan::default,
        };

        // Without --repair: reports missing integration files (including Bluetooth modprobe/udev)
        let mut state = ManagedFileCheckState::default();
        check_and_repair_managed_files_with(&cfg, false, paths, &controls, &mut state);
        assert_eq!(state.rule_failures.len(), 11);
        assert!(state.warnings.is_empty());
        assert!(!state.repaired);

        // With --repair: restores all integration files and records drift in repaired_issues
        state.rule_failures.clear();
        check_and_repair_managed_files_with(&cfg, true, paths, &controls, &mut state);
        assert!(
            state.rule_failures.is_empty(),
            "unexpected failures: {:?}",
            state.rule_failures
        );
        assert!(state.repaired);
        assert_eq!(state.repaired_issues.len(), 11);

        // Subsequent check passes cleanly with zero repair
        state.repaired = false;
        state.repaired_issues.clear();
        check_and_repair_managed_files_with(&cfg, true, paths, &controls, &mut state);
        assert!(state.rule_failures.is_empty());
        assert!(!state.repaired);

        // Untracked prefixed host file surfaces as an alert-only warning, never failing health or
        // auto-deleting even under --repair.
        let orphan = http_dir.join("shared-runnable-picket-orphan.conf");
        fs::write(&orphan, "# orphan\n").unwrap();
        state.warnings.clear();
        check_and_repair_managed_files_with(&cfg, true, paths, &controls, &mut state);
        assert!(state.rule_failures.is_empty());
        assert!(!state.repaired);
        assert_eq!(state.warnings.len(), 1);
        assert!(state.warnings[0].contains("shared-runnable-picket-orphan.conf"));
        assert!(orphan.try_exists().unwrap());
    }

    #[test]
    fn writes_split_public_status_without_sensitive_fields_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let full_path = tmp.path().join("picket-health/picket-unifi-guard.json");
        let public_path = tmp.path().join("picket-unifi-guard/public-status.json");
        let edge = EdgeServiceStatus {
            installed: true,
            active: false,
            version: Some("0.9.0".to_string()),
        };

        write_status_files_with(
            Some(&full_path),
            Some(&public_path),
            Mode::Enforce,
            false,
            &[],
            &["LEAK DETECTED: probe failed".to_string()],
            Some(edge.clone()),
            Some("https://picket.example.test".to_string()),
        )
        .unwrap();

        let full_text = fs::read_to_string(&full_path).unwrap();
        let full: HealthStatusReport = serde_json::from_str(&full_text).unwrap();
        assert_eq!(full.status, "failed");
        assert_eq!(full.edge, Some(edge));
        assert_eq!(
            full.guard_version.as_deref(),
            Some(crate::version::release_version())
        );
        assert_eq!(full.picket_ui_url.as_deref(), Some("https://picket.example.test"));

        let pub_text = fs::read_to_string(&public_path).unwrap();
        assert!(!pub_text.contains("LEAK DETECTED"));
        assert!(!pub_text.contains("picket.example.test"));
        assert!(!pub_text.contains("failures"));
        assert!(!pub_text.contains("0.9.0"));
        let public: PublicHealthStatus = serde_json::from_str(&pub_text).unwrap();
        assert_eq!(public.status, "failed");
        assert_eq!(public.mode, "enforce");
        assert!(!public.healthy);
        assert!(!public.guard_ok);
        assert_eq!(public.guard_state, "Failed");
        assert_eq!(
            public.reason.as_deref(),
            Some("Picket Edge and Picket Guard need attention.")
        );
        assert_eq!(
            public.edge,
            Some(EdgeServiceStatus {
                installed: true,
                active: false,
                version: None,
            })
        );

        remove_public_status_file(&public_path).unwrap();
        assert!(!public_path.try_exists().unwrap());
        assert!(!public_path.parent().unwrap().try_exists().unwrap());

        // A failing public-status write must not block the primary health report
        let blocker = tmp.path().join("not-a-dir");
        fs::write(&blocker, b"file").unwrap();
        let bad_public_path = blocker.join("public-status.json");
        let fresh_full = tmp.path().join("picket-health/fresh.json");
        write_status_files_with(
            Some(&fresh_full),
            Some(&bad_public_path),
            Mode::Enforce,
            false,
            &[],
            &[],
            None,
            None,
        )
        .unwrap();
        let fresh: HealthStatusReport =
            serde_json::from_str(&fs::read_to_string(&fresh_full).unwrap()).unwrap();
        assert_eq!(fresh.status, "ok");
        assert!(fresh.healthy);
        assert!(fresh.guard_ok);
        assert_eq!(fresh.guard_state.as_deref(), Some("Enforcing"));
        assert_eq!(fresh.reason, None);
    }

    #[test]
    fn evaluates_console_health_verdict_matrix() {
        let edge_running = EdgeServiceStatus {
            installed: true,
            active: true,
            version: Some("0.9.0".to_string()),
        };
        let edge_stopped = EdgeServiceStatus {
            installed: true,
            active: false,
            version: Some("0.9.0".to_string()),
        };
        let edge_absent = EdgeServiceStatus {
            installed: false,
            active: false,
            version: None,
        };

        assert_eq!(
            evaluate_console_health("ok", Mode::Enforce, Some(&edge_running)),
            ConsoleHealthVerdict {
                healthy: true,
                guard_ok: true,
                guard_state: "Enforcing",
                reason: None,
            }
        );
        assert_eq!(
            evaluate_console_health("repaired", Mode::Enforce, Some(&edge_absent)),
            ConsoleHealthVerdict {
                healthy: true,
                guard_ok: true,
                guard_state: "Enforcing",
                reason: None,
            }
        );
        assert_eq!(
            evaluate_console_health("ok", Mode::Enforce, Some(&edge_stopped)),
            ConsoleHealthVerdict {
                healthy: false,
                guard_ok: true,
                guard_state: "Enforcing",
                reason: Some("Picket Edge isn't running."),
            }
        );
        assert_eq!(
            evaluate_console_health("ok", Mode::Monitor, Some(&edge_running)),
            ConsoleHealthVerdict {
                healthy: false,
                guard_ok: false,
                guard_state: "Monitor",
                reason: Some("Picket Guard is in monitor mode."),
            }
        );
        assert_eq!(
            evaluate_console_health("failed", Mode::Enforce, Some(&edge_running)),
            ConsoleHealthVerdict {
                healthy: false,
                guard_ok: false,
                guard_state: "Failed",
                reason: Some("Picket Guard check failed."),
            }
        );
        assert_eq!(
            evaluate_console_health("failed", Mode::Enforce, Some(&edge_stopped)),
            ConsoleHealthVerdict {
                healthy: false,
                guard_ok: false,
                guard_state: "Failed",
                reason: Some("Picket Edge and Picket Guard need attention."),
            }
        );
    }

    #[test]
    fn detects_picket_edge_presence_version_and_active_state() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let unit = tmp.path().join("systemd/picket-edge.service");
        let bin_dir = tmp.path().join("picket/bin/0.9.1");
        let current = tmp.path().join("picket/bin/current");

        // Neither unit nor binary present
        let absent = detect_picket_edge_status_with(&unit, &current, || unreachable!("should not query"));
        assert_eq!(
            absent,
            EdgeServiceStatus {
                installed: false,
                active: false,
                version: None,
            }
        );

        // Symlinked release directory + binary present
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("picket-edge"), b"").unwrap();
        symlink(&bin_dir, &current).unwrap();

        let running = detect_picket_edge_status_with(&unit, &current, || true);
        assert_eq!(
            running,
            EdgeServiceStatus {
                installed: true,
                active: true,
                version: Some("0.9.1".to_string()),
            }
        );

        let stopped = detect_picket_edge_status_with(&unit, &current, || false);
        assert_eq!(
            stopped,
            EdgeServiceStatus {
                installed: true,
                active: false,
                version: Some("0.9.1".to_string()),
            }
        );
    }

    #[test]
    fn public_status_still_publishes_when_primary_write_fails_and_refuses_same_destination() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let primary_dir = tmp.path().join("unwritable-primary");
        fs::create_dir_all(&primary_dir).unwrap();
        let pub_path = tmp.path().join("public/public-status.json");

        // Primary path points to a directory -> primary write fails, but public status still publishes
        let err = write_status_files_with(
            Some(&primary_dir),
            Some(&pub_path),
            Mode::Enforce,
            false,
            &[],
            &["simulated check failure".to_string()],
            None,
            None,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("cannot rename"));
        let pub_report: PublicHealthStatus =
            serde_json::from_str(&fs::read_to_string(&pub_path).unwrap()).unwrap();
        assert_eq!(pub_report.status, "failed");
        assert!(!pub_report.healthy);

        // Public-only publication succeeds when primary path is omitted (e.g. startup failure)
        let pub_only = tmp.path().join("public-only/public-status.json");
        write_status_files_with(
            None,
            Some(&pub_only),
            Mode::Enforce,
            false,
            &[],
            &["apply failed resolving UIDs".to_string()],
            None,
            None,
        )
        .unwrap();
        let pub_only_report: PublicHealthStatus =
            serde_json::from_str(&fs::read_to_string(&pub_only).unwrap()).unwrap();
        assert_eq!(pub_only_report.status, "failed");
        assert!(!pub_only_report.healthy);

        // Same destination must be refused for exact path, symlinked parent, symlinked file, and hard link
        assert!(
            write_status_files_with(
                Some(&pub_path),
                Some(&pub_path),
                Mode::Enforce,
                false,
                &[],
                &[],
                None,
                None
            )
            .is_err()
        );

        let dir_link = tmp.path().join("public-link");
        symlink(tmp.path().join("public"), &dir_link).unwrap();
        let via_dir_link = dir_link.join("public-status.json");
        assert!(
            write_status_files_with(
                Some(&via_dir_link),
                Some(&pub_path),
                Mode::Enforce,
                false,
                &[],
                &[],
                None,
                None,
            )
            .is_err()
        );

        let file_symlink = tmp.path().join("file-symlink.json");
        symlink(&pub_path, &file_symlink).unwrap();
        assert!(
            write_status_files_with(
                Some(&file_symlink),
                Some(&pub_path),
                Mode::Enforce,
                false,
                &[],
                &[],
                None,
                None,
            )
            .is_err()
        );

        let hard_link = tmp.path().join("hard-link.json");
        fs::hard_link(&pub_path, &hard_link).unwrap();
        assert!(
            write_status_files_with(
                Some(&hard_link),
                Some(&pub_path),
                Mode::Enforce,
                false,
                &[],
                &[],
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn a_report_of_monitor_mode_is_recognised() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("status.json");
        let path_s = path.to_str();
        assert!(!was_monitoring(None));
        assert!(!was_monitoring(path_s), "none since the boot");
        for (mode, monitoring) in [(Mode::Monitor, true), (Mode::Enforce, false)] {
            write_status_files_with(Some(&path), None, mode, false, &[], &[], None, None).unwrap();
            assert_eq!(was_monitoring(path_s), monitoring);
        }
    }

    #[test]
    fn a_name_from_the_edges_files_replaces_core_urls_host_only_if_it_is_local() {
        const CORE: &str = "https://core.example.com:7443";
        let host = |named: &str| core_ui_host(Some(named), Some(CORE)).unwrap();
        for local in [
            "picket.home.arpa",
            "Picket.Home.Arpa.",
            "picket",
            "3dcore",
            "core.lan",
            "core.internal",
            "core.local",
            "core.home",
            "core.localdomain",
            "192.168.1.20",
            "10.0.0.2",
            "169.254.1.1",
            "fd00::20",
            "[fe80::20]",
        ] {
            assert_eq!(host(local), local);
        }
        for other in [
            "",
            " ",
            ".",
            "picket.example.net",
            "home.arpa.example.net",
            "nothome.arpa",
            "example.net\\.lan",
            "example.net:443.lan",
            "example%2enet",
            "example。net",
            "203.0.113.5",
            "2001:db8::5",
            "3405803781",
            "0xcb007105",
            "100.64.0.1",
            // The same host as `core_url`'s, so either will do.
            "CORE.example.com.",
        ] {
            assert_eq!(host(other), "core.example.com", "{other:?}");
        }
        assert_eq!(
            core_ui_host(None, Some(CORE)).as_deref(),
            Some("core.example.com")
        );
        assert_eq!(core_ui_host(Some("picket.example.net"), None), None);
    }

    #[test]
    fn detects_core_ui_url_from_edge_config_and_core_url_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let edge_json = tmp.path().join("etc/edge.json");
        let data_dir = tmp.path().join("var");
        let cfg_dir = data_dir.join("config");
        fs::create_dir_all(edge_json.parent().unwrap()).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();

        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(
            &edge_json,
            format!(
                r#"{{"core_url":"https://192.0.2.10:7443","data_dir":"{}"}}"#,
                data_dir.display()
            ),
        )
        .unwrap();
        fs::write(
            data_dir.join("state.json"),
            format!(r#"{{"configs":[{{"hash":"{hash}"}}]}}"#),
        )
        .unwrap();

        // No host in core_ui -> combines core_ui scheme+port with edge.json core_url host
        fs::write(
            cfg_dir.join(format!("{hash}.json")),
            r#"{"core_ui":{"scheme":"https","port":8443}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_picket_edge_ui_url_with(&edge_json, &data_dir).as_deref(),
            Some("https://192.0.2.10:8443")
        );

        // Explicit host in core_ui + default port 443 -> omits :443
        fs::write(
            cfg_dir.join(format!("{hash}.json")),
            r#"{"core_ui":{"scheme":"https","host":"picket.home.arpa.","port":443}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_picket_edge_ui_url_with(&edge_json, &data_dir).as_deref(),
            Some("https://picket.home.arpa")
        );

        // IPv6 host in edge.json core_url with HTTP on port 8080
        fs::write(
            &edge_json,
            format!(
                r#"{{"core_url":"https://[2001:db8::10]:7443","data_dir":"{}"}}"#,
                data_dir.display()
            ),
        )
        .unwrap();
        fs::write(
            cfg_dir.join(format!("{hash}.json")),
            r#"{"core_ui":{"scheme":"http","port":8080}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_picket_edge_ui_url_with(&edge_json, &data_dir).as_deref(),
            Some("http://[2001:db8::10]:8080")
        );

        // Rejects loopback and unspecified hosts (including IPv4-mapped IPv6)
        for bad_host in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "localhost",
        ] {
            assert_eq!(format_core_ui_url("https", bad_host, 8443), None, "{bad_host}");
        }

        // Rejects non-hex path traversal hash in state.json
        fs::write(
            data_dir.join("state.json"),
            r#"{"configs":[{"hash":"../etc/passwd"}]}"#,
        )
        .unwrap();
        assert_eq!(detect_picket_edge_ui_url_with(&edge_json, &data_dir), None);

        // Rejects oversize state.json
        let oversize = " ".repeat(usize::try_from(MAX_EDGE_STATE_BYTES + 16).unwrap());
        fs::write(data_dir.join("state.json"), oversize).unwrap();
        assert_eq!(detect_picket_edge_ui_url_with(&edge_json, &data_dir), None);

        // Rejects symlinked state.json
        use std::os::unix::fs::symlink;
        let real_state = tmp.path().join("real-state.json");
        fs::write(&real_state, format!(r#"{{"configs":[{{"hash":"{hash}"}}]}}"#)).unwrap();
        fs::remove_file(data_dir.join("state.json")).unwrap();
        symlink(&real_state, data_dir.join("state.json")).unwrap();
        assert_eq!(detect_picket_edge_ui_url_with(&edge_json, &data_dir), None);
    }

    #[test]
    fn parses_and_evaluates_watch_unit_status() {
        let healthy = parse_watch_unit_status(
            "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nResult=success\n",
        );
        assert_eq!(evaluate_watch_unit_status(&healthy), WatchCheckOutcome::Ok);

        let runtime_enabled = WatchUnitStatus {
            unit_file_state: "enabled-runtime".to_string(),
            ..healthy.clone()
        };
        assert_eq!(
            evaluate_watch_unit_status(&runtime_enabled),
            WatchCheckOutcome::Ok
        );

        // Not installed, masked, or disabled -> skipped without failing check
        for skipped in [
            WatchUnitStatus {
                load_state: "not-found".to_string(),
                unit_file_state: String::new(),
                active_state: "inactive".to_string(),
                sub_state: "dead".to_string(),
                result: "success".to_string(),
            },
            WatchUnitStatus {
                load_state: "masked".to_string(),
                unit_file_state: "masked".to_string(),
                active_state: "inactive".to_string(),
                sub_state: "dead".to_string(),
                result: "success".to_string(),
            },
            WatchUnitStatus {
                unit_file_state: "disabled".to_string(),
                active_state: "inactive".to_string(),
                sub_state: "dead".to_string(),
                ..healthy.clone()
            },
        ] {
            assert_eq!(evaluate_watch_unit_status(&skipped), WatchCheckOutcome::Skipped);
        }

        // Failed after OOM kill or start-limit-hit
        let oom_failed = WatchUnitStatus {
            active_state: "failed".to_string(),
            sub_state: "failed".to_string(),
            result: "oom-kill".to_string(),
            ..healthy.clone()
        };
        assert_eq!(
            evaluate_watch_unit_status(&oom_failed),
            WatchCheckOutcome::Failed(format!("{WATCH_UNIT} is failed (result=oom-kill)"))
        );

        let limit_failed = WatchUnitStatus {
            active_state: "failed".to_string(),
            sub_state: "failed".to_string(),
            result: "start-limit-hit".to_string(),
            ..healthy.clone()
        };
        assert_eq!(
            evaluate_watch_unit_status(&limit_failed),
            WatchCheckOutcome::Failed(format!("{WATCH_UNIT} is failed (result=start-limit-hit)"))
        );

        // Crash-looping mid-restart
        let restarting = WatchUnitStatus {
            active_state: "activating".to_string(),
            sub_state: "auto-restart".to_string(),
            result: "exit-code".to_string(),
            ..healthy.clone()
        };
        assert_eq!(
            evaluate_watch_unit_status(&restarting),
            WatchCheckOutcome::Failed(format!(
                "{WATCH_UNIT} is not running (state=activating/auto-restart, result=exit-code)"
            ))
        );

        // Enabled but stopped cleanly
        let stopped = WatchUnitStatus {
            active_state: "inactive".to_string(),
            sub_state: "dead".to_string(),
            result: "success".to_string(),
            ..healthy.clone()
        };
        assert_eq!(
            evaluate_watch_unit_status(&stopped),
            WatchCheckOutcome::Failed(format!("{WATCH_UNIT} is not running (state=inactive/dead)"))
        );

        // Corrupt / unloadable unit file
        let bad_load = WatchUnitStatus {
            load_state: "error".to_string(),
            ..healthy.clone()
        };
        assert_eq!(
            evaluate_watch_unit_status(&bad_load),
            WatchCheckOutcome::Failed(format!("{WATCH_UNIT} failed to load (load_state=error)"))
        );

        let bad_unit_file = WatchUnitStatus {
            unit_file_state: "bad".to_string(),
            ..healthy
        };
        assert_eq!(
            evaluate_watch_unit_status(&bad_unit_file),
            WatchCheckOutcome::Failed(format!(
                "{WATCH_UNIT} has invalid unit file state (unit_file_state=bad)"
            ))
        );
    }

    #[test]
    fn check_watch_service_skips_when_backstop_inactive_pinned_or_no_systemd() {
        let base_cfg = crate::config::parse_config_str("{}").unwrap();
        let failed = WatchUnitStatus {
            load_state: "loaded".to_string(),
            unit_file_state: "enabled".to_string(),
            active_state: "failed".to_string(),
            sub_state: "failed".to_string(),
            result: "oom-kill".to_string(),
        };

        // Backstop enabled + auto-discovered IPs + systemd running -> reports failure
        assert_eq!(
            check_watch_service_with(&base_cfg, true, || Ok(Some(failed.clone()))),
            WatchCheckOutcome::Failed(format!("{WATCH_UNIT} is failed (result=oom-kill)"))
        );

        // No systemd -> skipped without calling query
        assert_eq!(
            check_watch_service_with(&base_cfg, false, || panic!("must not query without systemd")),
            WatchCheckOutcome::Skipped
        );

        // Backstop disabled -> skipped
        let disabled_cfg = crate::config::parse_config_str(r#"{"backstop":{"enabled":false}}"#).unwrap();
        assert_eq!(
            check_watch_service_with(&disabled_cfg, true, || panic!(
                "must not query when backstop disabled"
            )),
            WatchCheckOutcome::Skipped
        );

        // Gateway IPs pinned -> skipped
        let pinned_cfg =
            crate::config::parse_config_str(r#"{"backstop":{"gateway_ips":["192.168.1.1"]}}"#).unwrap();
        assert_eq!(
            check_watch_service_with(&pinned_cfg, true, || panic!(
                "must not query when gateway_ips pinned"
            )),
            WatchCheckOutcome::Skipped
        );

        // systemctl error propagates as failure; missing systemctl skips cleanly
        assert_eq!(
            check_watch_service_with(&base_cfg, true, || Ok(None)),
            WatchCheckOutcome::Skipped
        );
        assert_eq!(
            check_watch_service_with(&base_cfg, true, || Err("systemctl failed".to_string())),
            WatchCheckOutcome::Failed("systemctl failed".to_string())
        );
    }

    #[test]
    fn wait_backstop_snat_with_polls_until_converged_or_times_out() {
        let ip1: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let ip2: Ipv4Addr = "198.51.100.1".parse().unwrap();
        let desired: BTreeSet<Ipv4Addr> = [ip1, ip2].into_iter().collect();
        let missing_on_eth9 = |ips: Vec<Ipv4Addr>| BackstopSnatGaps {
            missing: [(Some("eth9".to_string()), ips)].into_iter().collect(),
            unknown: None,
        };

        // Empty desired set returns immediately without polling or sleeping.
        let mut sleeps = 0usize;
        let gaps = wait_backstop_snat_with(
            &BTreeSet::new(),
            5,
            || panic!("must not query for empty desired set"),
            || sleeps += 1,
        );
        assert!(gaps.is_complete());
        assert_eq!(sleeps, 0);

        // Already complete on initial check -> 0 sleeps.
        let mut sleeps = 0usize;
        let gaps = wait_backstop_snat_with(&desired, 5, || Ok(BackstopSnatGaps::default()), || sleeps += 1);
        assert!(gaps.is_complete());
        assert_eq!(sleeps, 0);

        // Transient error + one uplink incomplete + complete -> converges on 2nd sleep.
        let mut polls = 0usize;
        let mut sleeps = 0usize;
        let gaps = wait_backstop_snat_with(
            &desired,
            5,
            || {
                polls += 1;
                match polls {
                    1 => Err(anyhow::anyhow!("transient iptables error")),
                    2 => Ok(missing_on_eth9(vec![ip2])),
                    _ => Ok(BackstopSnatGaps::default()),
                }
            },
            || sleeps += 1,
        );
        assert!(gaps.is_complete());
        assert_eq!(polls, 3);
        assert_eq!(sleeps, 2);

        // Never converges -> sleeps `attempts` times and reports the remaining per-WAN gap.
        let mut sleeps = 0usize;
        let gaps = wait_backstop_snat_with(&desired, 3, || Ok(missing_on_eth9(vec![ip2])), || sleeps += 1);
        assert_eq!(gaps, missing_on_eth9(vec![ip2]));
        assert_eq!(gaps.describe_missing(), "198.51.100.1 on eth9");
        assert_eq!(sleeps, 3);

        // Inspection never succeeds -> reported as unknown, never as complete.
        let gaps = wait_backstop_snat_with(&desired, 2, || Err(anyhow::anyhow!("no iptables")), || {});
        assert!(gaps.missing.is_empty());
        assert!(gaps.unknown.unwrap().contains("no iptables"));
    }

    #[test]
    fn snat_gap_filled_by_another_command_is_healthy_but_not_a_repair() {
        let missing = || BackstopSnatGaps {
            missing: BTreeMap::from([(None, vec![Ipv4Addr::new(198, 51, 100, 10)])]),
            unknown: None,
        };
        let unknown = || BackstopSnatGaps {
            unknown: Some("which interfaces are the WANs".to_string()),
            ..BackstopSnatGaps::default()
        };
        let record = |refresh: Result<BackstopRefresh>| {
            let mut chains = ChainCheckResult {
                rule_failures: Vec::new(),
                repaired: false,
                repaired_issues: Vec::new(),
                nat_dump: None,
            };
            record_backstop_refresh(&refresh.unwrap(), "198.51.100.10", &mut chains);
            chains
        };
        let not_needed = || -> Result<BackstopSnatGaps> { panic!("provisioned without a gap") };

        // Another command filled the gap before this check got the lock: healthy, no repair.
        let chains = record(provision_if_missing(BackstopSnatGaps::default(), not_needed));
        assert!(chains.rule_failures.is_empty(), "{:?}", chains.rule_failures);
        assert!(!chains.repaired && chains.repaired_issues.is_empty());

        // The gap was still there: this check provisioned, which is a repair.
        let chains = record(provision_if_missing(
            missing(),
            || Ok(BackstopSnatGaps::default()),
        ));
        assert!(chains.rule_failures.is_empty(), "{:?}", chains.rule_failures);
        assert!(chains.repaired);
        assert_eq!(
            chains.repaired_issues,
            ["Layer 2 SNAT refreshed for gateway IP(s): 198.51.100.10"]
        );

        // Coverage left incomplete or unconfirmed is a failure either way, never a repair.
        for (refresh, failure) in [
            (
                provision_if_missing(missing(), || Ok(missing())),
                "still missing gateway IP(s)",
            ),
            (
                provision_if_missing(missing(), || Ok(unknown())),
                "which interfaces are the WANs",
            ),
            (
                provision_if_missing(unknown(), not_needed),
                "which interfaces are the WANs",
            ),
        ] {
            let chains = record(refresh);
            assert_eq!(chains.rule_failures.len(), 1, "{:?}", chains.rule_failures);
            assert!(
                chains.rule_failures[0].contains(failure),
                "{:?}",
                chains.rule_failures
            );
            assert!(!chains.repaired && chains.repaired_issues.is_empty());
        }

        // A repair the chain check already made is kept.
        let mut chains = ChainCheckResult {
            rule_failures: Vec::new(),
            repaired: true,
            repaired_issues: vec!["chain drift".to_string()],
            nat_dump: None,
        };
        let filled = provision_if_missing(BackstopSnatGaps::default(), not_needed).unwrap();
        record_backstop_refresh(&filled, "198.51.100.10", &mut chains);
        assert!(chains.repaired);
        assert_eq!(chains.repaired_issues, ["chain drift"]);
    }

    #[test]
    fn an_unfinished_provisioning_run_fails_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let failures = || {
            let mut failures = Vec::new();
            report_unfinished_provisioning(&state_path, &mut failures).unwrap();
            failures
        };
        assert!(failures().is_empty());
        crate::state::update_ledger(&state_path, |ledger| {
            ledger.nat_rules_unfinished = true;
            Ok(())
        })
        .unwrap();
        assert!(failures()[0].contains("run 'provision-unifi'"));
        // Another command provisions right now.
        let _lock = acquire_controller_lock(&state_path).unwrap();
        assert!(failures().is_empty());
    }

    #[test]
    fn wait_backstop_snat_gone_with_polls_until_removed_or_times_out() {
        // Already gone: no sleep.
        let mut sleeps = 0usize;
        assert!(wait_backstop_snat_gone_with(5, || Ok(false), || sleeps += 1).unwrap());
        assert_eq!(sleeps, 0);

        // A read error, then still there, then gone: two sleeps.
        let mut polls = 0usize;
        let mut sleeps = 0usize;
        let gone = wait_backstop_snat_gone_with(
            5,
            || {
                polls += 1;
                match polls {
                    1 => Err(anyhow::anyhow!("transient iptables error")),
                    2 => Ok(true),
                    _ => Ok(false),
                }
            },
            || sleeps += 1,
        );
        assert!(gone.unwrap());
        assert_eq!((polls, sleeps), (3, 2));

        // Still there at the limit.
        let mut sleeps = 0usize;
        assert!(!wait_backstop_snat_gone_with(3, || Ok(true), || sleeps += 1).unwrap());
        assert_eq!(sleeps, 3);

        // Unreadable at the limit: the error, not a guess.
        let err = wait_backstop_snat_gone_with(2, || Err(anyhow::anyhow!("no iptables")), || {}).unwrap_err();
        assert!(err.to_string().contains("no iptables"));
    }

    #[test]
    fn check_surfaces_untracked_unifi_resources_without_auto_deleting() {
        use picket_unifi::ledger::{ManagedOwner, StateLedger};
        use picket_unifi::testkit::{Site, State};
        use serde_json::json;

        struct TestClient(State);
        impl UnifiTransport for TestClient {
            fn request(
                &mut self,
                method: &str,
                path: &str,
                body: Option<&serde_json::Value>,
            ) -> Result<serde_json::Value> {
                let (status, reply) = self.0.call(&method.parse()?, path, body);
                if !(200..300).contains(&status) {
                    bail!("{method} {path} failed ({status})");
                }
                Ok(reply.unwrap_or_default())
            }
        }

        let cfg = crate::config::parse_config_str("{}").unwrap();
        let mut client = TestClient(State::new(vec![Site {
            name: "default".into(),
            nat: Some(vec![json!({
                "_id": "orphan-nat-1",
                "description": "PicketGuard:Old Rule",
                "type": "SNAT",
                "rule_index": 5,
            })]),
            firewall_groups: vec![json!({
                "_id": "orphan-fg-1",
                "name": "PicketGuard:Old Group",
                "group_type": "address-group",
                "group_members": ["192.0.2.10"],
            })],
            ..Site::default()
        }]));
        let empty = StateLedger::new(ManagedOwner::Guard);

        let warnings = format_untracked_unifi_warnings(&cfg, &mut client, &empty).unwrap();
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("nat_rule")
            && w.contains("orphan-nat-1")
            && w.contains("cleanup-orphans --unifi --yes")));
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("firewall_group") && w.contains("orphan-fg-1"))
        );
        assert!(client.0.requests.iter().all(|(m, _)| m == "GET"));
    }

    #[test]
    fn check_and_repair_heals_os_update_bluetooth_drift() {
        use std::cell::RefCell;

        use crate::bluetooth::{
            BluetoothControl, BluetoothPaths, bluetooth_systemd_dropin_path, udev_bluetooth_path,
        };
        use crate::csp::{CspPaths, NginxControl};
        use crate::files::{SyslogNgControl, SystemdControl};

        struct MockNginx;
        impl NginxControl for MockNginx {
            fn is_running(&self) -> bool {
                true
            }
            fn version(&self) -> Result<(u32, u32, u32)> {
                Ok((1, 30, 7))
            }
            fn supports_sub_filter(&self) -> Result<bool> {
                Ok(true)
            }
            fn test_config(&self) -> Result<()> {
                Ok(())
            }
            fn reload(&self) -> Result<()> {
                Ok(())
            }
            fn listens_on(&self, _port: u16) -> Result<bool> {
                Ok(true)
            }
        }

        struct MockSystemd;
        impl SystemdControl for MockSystemd {
            fn version(&self) -> Result<u32> {
                Ok(257)
            }
            fn daemon_reload(&self) -> Result<()> {
                Ok(())
            }
        }

        struct MockSyslogNg;
        impl SyslogNgControl for MockSyslogNg {
            fn is_running(&self) -> bool {
                true
            }
            fn test_config(&self) -> Result<()> {
                Ok(())
            }
            fn reload(&self) -> Result<()> {
                Ok(())
            }
        }

        struct StatefulBluetooth {
            active_services: RefCell<Vec<String>>,
        }
        impl BluetoothControl for StatefulBluetooth {
            fn active_services(&self) -> Result<Vec<String>> {
                Ok(self.active_services.borrow().clone())
            }
            fn stop_service(&self, unit: &str) -> Result<()> {
                self.active_services.borrow_mut().retain(|u| u != unit);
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

        let tmp = tempfile::tempdir().unwrap();
        let http_dir = tmp.path().join("unifi-core/config/http");
        let overrides_dir = tmp.path().join("unifi-core/config/overrides");
        let seed_path = tmp.path().join("unifi-core/uidb.json");
        let badge_js_path = tmp.path().join("guard/console-badge.js");
        let public_status_path = tmp.path().join("run/picket-unifi-guard/public-status.json");
        let systemd_runtime_dir = tmp.path().join("run/systemd/system");
        let etc_systemd_dir = tmp.path().join("etc/systemd/system");
        let syslog_dir = tmp.path().join("etc/syslog-ng/conf.d");
        let modprobe_dir = tmp.path().join("etc/modprobe.d");
        let udev_dir = tmp.path().join("etc/udev/rules.d");
        let usb_dir = tmp.path().join("sys/bus/usb/devices");
        let unbind_path = tmp.path().join("sys/bus/usb/drivers/btusb/unbind");
        let bt_class_dir = tmp.path().join("sys/class/bluetooth");
        let rfkill_dir = tmp.path().join("sys/class/rfkill");
        let proc_modules = tmp.path().join("proc/modules");
        let state_path = tmp.path().join("guard/unifi-state.json");

        fs::create_dir_all(&http_dir).unwrap();
        fs::create_dir_all(&systemd_runtime_dir).unwrap();
        fs::create_dir_all(&etc_systemd_dir).unwrap();
        fs::create_dir_all(&modprobe_dir).unwrap();
        fs::create_dir_all(&udev_dir).unwrap();

        let usb_bt = usb_dir.join("1-1");
        fs::create_dir_all(&usb_bt).unwrap();
        fs::write(usb_bt.join("bDeviceClass"), "e0\n").unwrap();
        fs::write(usb_bt.join("bDeviceSubClass"), "01\n").unwrap();
        fs::write(usb_bt.join("bDeviceProtocol"), "01\n").unwrap();
        fs::write(usb_bt.join("authorized"), "1\n").unwrap();

        let cfg = crate::config::parse_config_str(
            r#"{
                "console_csp": { "enabled": false },
                "console_badge": { "enabled": false },
                "uidb_loopback": { "enabled": false },
                "log_filters": { "systemd": false, "syslog_ng": false },
                "bluetooth_block": { "enabled": true }
            }"#,
        )
        .unwrap();

        let paths = ManagedFilePaths {
            csp: CspPaths {
                http_config_dir: &http_dir,
                vendor_http_dir: None,
                network_images_dir: None,
            },
            badge_js_path: &badge_js_path,
            public_status_path: &public_status_path,
            unifi_core_overrides_dir: &overrides_dir,
            uidb_seed_path: &seed_path,
            systemd_runtime_dir: &systemd_runtime_dir,
            syslog_ng_conf_d: &syslog_dir,
            bluetooth: BluetoothPaths {
                modprobe_dir: &modprobe_dir,
                udev_rules_dir: &udev_dir,
                sys_bus_usb_devices: &usb_dir,
                sys_usb_btusb_unbind: &unbind_path,
                sys_class_bluetooth: &bt_class_dir,
                sys_class_rfkill: &rfkill_dir,
                sys_class_remoteproc: &tmp.path().join("sys/class/remoteproc"),
                proc_modules: &proc_modules,
            },
            systemd_dir: Some(&etc_systemd_dir),
            state_path: &state_path,
            config: None,
        };

        let nginx = MockNginx;
        let systemd = MockSystemd;
        let syslog_ng = MockSyslogNg;
        let bluetooth = StatefulBluetooth {
            active_services: RefCell::new(vec!["bluetooth-controller@hci0.service".to_string()]),
        };
        let controls = ManagedFileControls {
            nginx: &nginx,
            systemd: &systemd,
            syslog_ng: &syslog_ng,
            bluetooth: &bluetooth,
            guard_chains: &crate::iptables::GuardChainScan::default,
        };

        // Initial check --repair installs all 7 Bluetooth block files and blocks runtime state.
        let mut state = ManagedFileCheckState::default();
        check_and_repair_managed_files_with(&cfg, true, paths, &controls, &mut state);
        assert!(state.rule_failures.is_empty(), "{:?}", state.rule_failures);
        assert!(state.repaired);
        assert_eq!(state.repaired_issues.len(), 9);
        assert_eq!(fs::read_to_string(usb_bt.join("authorized")).unwrap().trim(), "0");

        // Simulate an OS update deleting a drop-in, altering the udev rule, re-authorizing USB,
        // and re-starting ble-http-transport.service.
        fs::remove_file(bluetooth_systemd_dropin_path(
            &etc_systemd_dir,
            "ble-http-transport.service",
        ))
        .unwrap();
        fs::write(
            udev_bluetooth_path(&udev_dir),
            "# Managed by picket-unifi-guard; do not edit manually.\n# tampered\n",
        )
        .unwrap();
        fs::write(usb_bt.join("authorized"), "1\n").unwrap();
        bluetooth
            .active_services
            .borrow_mut()
            .push("ble-http-transport.service".to_string());

        // Read-only check flags all 4 drift issues without mutating state.
        let mut ro_state = ManagedFileCheckState::default();
        check_and_repair_managed_files_with(&cfg, false, paths, &controls, &mut ro_state);
        assert_eq!(ro_state.rule_failures.len(), 4, "{:?}", ro_state.rule_failures);
        assert!(!ro_state.repaired);

        // check --repair heals all 4 issues automatically.
        let mut repair_state = ManagedFileCheckState::default();
        check_and_repair_managed_files_with(&cfg, true, paths, &controls, &mut repair_state);
        assert!(
            repair_state.rule_failures.is_empty(),
            "{:?}",
            repair_state.rule_failures
        );
        assert!(repair_state.repaired);
        assert_eq!(repair_state.repaired_issues.len(), 4);
        assert_eq!(fs::read_to_string(usb_bt.join("authorized")).unwrap().trim(), "0");
        assert!(bluetooth.active_services.borrow().is_empty());

        // Subsequent check passes with zero drift.
        let mut clean_state = ManagedFileCheckState::default();
        check_and_repair_managed_files_with(&cfg, true, paths, &controls, &mut clean_state);
        assert!(clean_state.rule_failures.is_empty());
        assert!(!clean_state.repaired);
    }

    #[test]
    fn push_health_report_proves_itself_with_the_certificate_in_its_file() {
        use std::io::{Read, Write};
        use std::sync::Arc;

        let tmp = tempfile::tempdir().unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.self_signed(&ca_key).unwrap().der().clone()).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["ap".to_owned()])
            .unwrap()
            .signed_by(&key, &rcgen::Issuer::new(ca, ca_key))
            .unwrap();
        let identity_path = tmp.path().join("ap-report.pem");
        fs::write(&identity_path, cert.pem() + &key.serialize_pem()).unwrap();

        let server = rcgen::generate_simple_self_signed(vec!["edge".to_owned()]).unwrap();
        let pin = picket_unifi::client::sha256(server.cert.der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.cert.der().clone()],
                server.signing_key.serialize_der().try_into().unwrap(),
            )
            .unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::new(tls)).unwrap();
            let mut sock = rustls::StreamOwned::new(conn, sock);
            let mut req = String::new();
            let mut buf = [0_u8; 8192];
            while !req.contains(r#""guard_version":"#) {
                let n = sock.read(&mut buf).unwrap();
                assert_ne!(n, 0, "{req}");
                req.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
            let shown = sock.conn.peer_certificates().unwrap()[0].to_vec();
            (req, shown)
        });

        let hr_cfg = HealthReportConfig {
            enabled: true,
            origin_url: format!("https://{addr}"),
            path: "/ap-guard/report".to_string(),
            identity_file: identity_path.to_string_lossy().into_owned(),
            report_name: Some("picket-unifi-guard-ap-020000000001".to_string()),
            pin_sha256: Some(pin.iter().map(|b| format!("{b:02x}")).collect()),
        };
        let (report, _) = build_health_status_report(HealthStatusInput {
            name: "picket-unifi-guard-ap-020000000001",
            role: Role::Ap,
            status_path: None,
            mode: Mode::Enforce,
            repaired: false,
            repaired_issues: &[],
            failures: &[],
            warnings: &[],
            probes: None,
            edge: None,
            picket_ui_url: None,
            access_points: None,
        });
        assert_eq!(report.summary, "AP guard check passed (role=ap)");
        push_health_report(&hr_cfg, &report).unwrap();
        let (req, shown) = handle.join().unwrap();
        assert_eq!(shown, cert.der().to_vec());
        assert!(req.starts_with("POST /ap-guard/report HTTP/1.1\r\n"));
        assert!(!req.to_ascii_lowercase().contains("authorization:"));
        assert!(req.contains(r#""name":"picket-unifi-guard-ap-020000000001""#));
        assert!(req.contains(r#""guard_version":"#));
    }

    #[test]
    fn health_summaries_name_the_role_that_ran_the_check() {
        let issues = ["files: restored".to_string()];
        let summary = |role, repaired, failures: &[String]| {
            health_status_summary(role, Mode::Enforce, repaired, &issues, failures)
        };
        assert_eq!(
            summary(Role::Gateway, false, &[]),
            ("ok".into(), "egress guard check passed (mode=enforce)".into())
        );
        assert_eq!(
            summary(Role::Gateway, true, &[]),
            (
                "repaired".into(),
                "egress guard repaired 1 drift issue(s) and passed verification".into()
            )
        );
        assert_eq!(
            summary(Role::Ap, false, &[]),
            ("ok".into(), "AP guard check passed (role=ap)".into())
        );
        assert_eq!(
            summary(Role::Ap, true, &[]),
            (
                "repaired".into(),
                "AP guard repaired 1 drift issue(s) and passed verification".into()
            )
        );
        let failures = ["bluetooth block missing".to_string()];
        assert_eq!(
            summary(Role::Ap, true, &failures),
            ("failed".into(), "bluetooth block missing".into())
        );
    }
}
