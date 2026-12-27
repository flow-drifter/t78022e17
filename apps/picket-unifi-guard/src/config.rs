use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use picket_unifi::client::{Origin, parse_pin_sha256};
use picket_unifi::ledger::{ManagedOwner, prefixes_overlap};
use serde::Deserialize;

use crate::csp::DEFAULT_CONSOLE_CSP;

pub const DEFAULT_INSTALL_DIR: &str = "/data/picket-unifi-guard";
pub const DEFAULT_CONFIG_PATH: &str = "/data/picket-unifi-guard/egress.json";
pub const DEFAULT_API_KEY_FILE: &str = "/data/picket-unifi-guard/unifi-api-key";
pub const DEFAULT_AP_REPORT_IDENTITY_FILE: &str = "/data/picket-unifi-guard/ap-report.pem";
pub const DEFAULT_AP_REPORT_PATH: &str = "/ap-guard/report";
pub const DEFAULT_UBNTHAL_SYSTEM_INFO: &str = "/proc/ubnthal/system.info";
pub const DEFAULT_STATUS_FILE: &str = "/run/picket-health/picket-unifi-guard.json";
pub const DEFAULT_PUBLIC_STATUS_FILE: &str = "/run/picket-unifi-guard/public-status.json";
pub const DEFAULT_CONSOLE_BADGE_JS_PATH: &str = "/data/picket-unifi-guard/console-badge.js";
pub const DEFAULT_SYSTEMD_DIR: &str = "/etc/systemd/system";
pub const DEFAULT_UIDB_LOOPBACK_PORT: u16 = 11440;
pub const DEFAULT_UIDB_SOURCE_PATH: &str = "/data/picket-unifi-guard/uidb.json";
pub const DEFAULT_UNIFI_UIDB_SEED_PATH: &str = "/data/unifi-core/uidb.json";
pub const DEFAULT_BLACKHOLE_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub const MAX_USERSPACE_UID: u32 = 4_294_967_294;
pub const MAX_UNIFI_NAME_LEN: usize = 32;
pub const MAX_UNIFI_RULE_PREFIX_LEN: usize = 16;
const MAX_CONSOLE_CSP_LEN: usize = 2048;
const MAX_UIDB_SOURCE_PATH_LEN: usize = 512;
const MAX_STATUS_FILE_PATH_LEN: usize = 512;
const MAX_PICKET_UI_URL_LEN: usize = 256;
const MIN_UNPRIVILEGED_PORT: u16 = 1024;
const PASSWD_MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_UNIFI_NTP_SERVERS: usize = 4;

/// UniFi OS AP-mode models tested with `picket-unifi-guard`: `(systemid, shortname)` from
/// `/proc/ubnthal/system.info`. Untested AP models are refused by default so AP deployment never
/// touches unverified hardware.
pub const TESTED_AP_MODELS: [(&str, &str); 1] = [("a667", "UX")];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    #[default]
    Gateway,
    Ap,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Ap => "ap",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gateway" => Ok(Self::Gateway),
            "ap" => Ok(Self::Ap),
            other => bail!("role must be 'gateway' or 'ap', got {other:?}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedUnifiModel {
    pub system_id: String,
    pub shortname: String,
}

impl DetectedUnifiModel {
    pub fn is_tested_ap(&self) -> bool {
        TESTED_AP_MODELS.iter().any(|(sysid, short)| {
            self.system_id.eq_ignore_ascii_case(sysid) && self.shortname.eq_ignore_ascii_case(short)
        })
    }
}

pub fn parse_ubnthal_system_info(text: &str) -> Option<DetectedUnifiModel> {
    let mut system_id = None;
    let mut shortname = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match k.trim() {
            "systemid" => system_id = Some(val.to_string()),
            "shortname" => shortname = Some(val.to_string()),
            _ => {}
        }
    }
    Some(DetectedUnifiModel {
        system_id: system_id?,
        shortname: shortname?,
    })
}

pub fn detect_unifi_model(system_info_path: &Path) -> Result<Option<DetectedUnifiModel>> {
    match fs::read_to_string(system_info_path) {
        Ok(text) => Ok(parse_ubnthal_system_info(&text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", system_info_path.display())),
    }
}

pub fn format_tested_ap_models() -> String {
    TESTED_AP_MODELS
        .iter()
        .map(|(sysid, short)| format!("{short} ({sysid})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Ensures the local host is in [`TESTED_AP_MODELS`] before applying AP-role changes unless
/// `allow_untested` is set explicitly.
pub fn verify_ap_model_supported(
    allow_untested: bool,
    system_info_path: &Path,
) -> Result<Option<DetectedUnifiModel>> {
    let detected = detect_unifi_model(system_info_path)?;
    if allow_untested {
        return Ok(detected);
    }
    match detected {
        Some(model) if model.is_tested_ap() => Ok(Some(model)),
        Some(model) => bail!(
            "refusing AP mode on untested UniFi model {} (systemid={}); tested AP models: {} \
             (pass --allow-untested-model or set allow_untested_model=true to override)",
            model.shortname,
            model.system_id,
            format_tested_ap_models()
        ),
        None => bail!(
            "refusing AP mode because UniFi model could not be identified from {}; tested AP models: {} \
             (pass --allow-untested-model or set allow_untested_model=true to override)",
            system_info_path.display(),
            format_tested_ap_models()
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Monitor,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Monitor => "monitor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    All,
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
    Esp,
    Gre,
}

impl Proto {
    pub fn as_unifi_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::IcmpV6 => "ipv6-icmp",
            Self::Esp => "esp",
            Self::Gre => "gre",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowRule {
    pub dst: IpNet,
    pub proto: Proto,
    pub dport: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraAllowRule {
    pub kernel: bool,
    pub user: String,
    pub uid: Option<u32>,
    pub dst: IpNet,
    pub proto: Proto,
    pub dport: Option<u16>,
    pub comment: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub host: IpAddr,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PicketConfig {
    pub user: String,
    pub fallback_uid: Option<u32>,
    pub allow_v4: Vec<AllowRule>,
    pub allow_v6: Vec<AllowRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiConfig {
    pub allow_dhcp: bool,
    pub wan_sla_icmp: Vec<IpAddr>,
    pub ntp_user: String,
    pub ntp_servers: Vec<IpAddr>,
    pub extra_allow: Vec<ExtraAllowRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackstopConfig {
    pub enabled: bool,
    pub blackhole_ipv4: Ipv4Addr,
    pub rule_prefix: String,
    pub wan_sla_name: String,
    pub controller_url: String,
    pub site: String,
    pub api_key_file: String,
    pub insecure_tls: bool,
    pub manage_ntp: bool,
    pub gateway_ips: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleCspConfig {
    pub enabled: bool,
    pub report_only: bool,
    pub policy: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleBadgeConfig {
    pub enabled: bool,
    pub hide_remote_access_notice: bool,
    pub picket_ui_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UidbLoopbackConfig {
    pub enabled: bool,
    pub listen_port: u16,
    pub source_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFiltersConfig {
    pub systemd: bool,
    pub syslog_ng: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BluetoothBlockConfig {
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthReportConfig {
    pub enabled: bool,
    /// Scheme + host + port origin (e.g. `https://192.0.2.1:8449`).
    pub origin_url: String,
    /// Absolute request path (default `/ap-guard/report`).
    pub path: String,
    /// PEM file with the certificate the guard proves itself with, and its key.
    pub identity_file: String,
    pub report_name: Option<String>,
    /// 64-hex-digit SHA-256 of the receiver's DER leaf certificate (required for non-loopback HTTPS).
    pub pin_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CheckConfig {
    pub probe_user: String,
    pub probe_targets: Vec<ProbeTarget>,
    pub probe_timeout_secs: f64,
    pub status_file: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GuardConfig {
    pub role: Role,
    pub allow_untested_model: bool,
    pub mode: Mode,
    pub lan_interfaces: Vec<String>,
    pub wan_interfaces: Vec<String>,
    pub picket: PicketConfig,
    pub unifi: UnifiConfig,
    pub backstop: BackstopConfig,
    pub console_csp: ConsoleCspConfig,
    pub console_badge: ConsoleBadgeConfig,
    pub uidb_loopback: UidbLoopbackConfig,
    pub log_filters: LogFiltersConfig,
    pub bluetooth_block: BluetoothBlockConfig,
    pub health_report: HealthReportConfig,
    pub check: CheckConfig,
    /// The guard fell back to its basic rules (see [`crate::boots`]). Not part of the file.
    pub basic: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedUids {
    pub picket_uid: u32,
    pub ntp_uid: Option<u32>,
    pub extra_uids: BTreeMap<usize, u32>,
}

#[derive(Clone, Debug, Default)]
pub struct PasswdDb {
    by_name: BTreeMap<String, (u32, u32)>,
    by_uid: BTreeMap<u32, Vec<String>>,
}

impl PasswdDb {
    pub fn parse(passwd_text: &str) -> Self {
        let mut db = Self::default();
        for line in passwd_text.lines() {
            let mut fields = line.split(':');
            let Some(user) = fields.next() else { continue };
            if user.is_empty() || user.starts_with('#') {
                continue;
            }
            let Some(_pw) = fields.next() else { continue };
            let Some(uid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Some(gid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            db.by_name.entry(user.to_string()).or_insert((uid, gid));
            db.by_uid.entry(uid).or_default().push(user.to_string());
        }
        db
    }

    pub fn load_system() -> Result<Self> {
        let meta = fs::metadata("/etc/passwd").context("cannot stat /etc/passwd")?;
        if meta.len() > PASSWD_MAX_BYTES {
            bail!("/etc/passwd exceeds size limit");
        }
        let bytes = fs::read("/etc/passwd").context("cannot read /etc/passwd")?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(Self::parse(&text))
    }

    pub fn lookup_user(&self, name: &str) -> Option<(u32, u32)> {
        self.by_name.get(name).copied()
    }

    pub fn users_for_uid(&self, uid: u32) -> &[String] {
        self.by_uid.get(&uid).map(Vec::as_slice).unwrap_or(&[])
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    role: Option<String>,
    allow_untested_model: Option<bool>,
    mode: Option<String>,
    lan_interfaces: Option<Vec<String>>,
    wan_interfaces: Option<Vec<String>>,
    #[serde(default)]
    picket: RawPicketConfig,
    #[serde(default)]
    unifi: RawUnifiConfig,
    #[serde(default)]
    backstop: RawBackstopConfig,
    #[serde(default)]
    console_csp: RawConsoleCspConfig,
    #[serde(default)]
    console_badge: RawConsoleBadgeConfig,
    #[serde(default)]
    uidb_loopback: RawUidbLoopbackConfig,
    #[serde(default)]
    log_filters: RawLogFiltersConfig,
    #[serde(default)]
    bluetooth_block: RawBluetoothBlockConfig,
    #[serde(default)]
    health_report: RawHealthReportConfig,
    #[serde(default)]
    check: RawCheckConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPicketConfig {
    user: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u32")]
    fallback_uid: Option<Option<u32>>,
    allow_v4: Option<Vec<String>>,
    allow_v6: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnifiConfig {
    allow_dhcp: Option<bool>,
    wan_sla_icmp: Option<Vec<String>>,
    ntp_user: Option<String>,
    ntp_servers: Option<Vec<String>>,
    extra_allow: Option<Vec<RawExtraAllow>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExtraAllow {
    #[serde(default)]
    kernel: bool,
    #[serde(default)]
    user: String,
    uid: Option<u32>,
    dst: String,
    proto: Option<String>,
    dport: Option<u16>,
    #[serde(default)]
    comment: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBackstopConfig {
    enabled: Option<bool>,
    blackhole_ipv4: Option<String>,
    rule_prefix: Option<String>,
    wan_sla_name: Option<String>,
    controller_url: Option<String>,
    site: Option<String>,
    api_key_file: Option<String>,
    insecure_tls: Option<bool>,
    manage_ntp: Option<bool>,
    gateway_ips: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConsoleCspConfig {
    enabled: Option<bool>,
    report_only: Option<bool>,
    policy: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConsoleBadgeConfig {
    enabled: Option<bool>,
    hide_remote_access_notice: Option<bool>,
    picket_ui_url: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUidbLoopbackConfig {
    enabled: Option<bool>,
    listen_port: Option<u16>,
    source_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLogFiltersConfig {
    systemd: Option<bool>,
    syslog_ng: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBluetoothBlockConfig {
    enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHealthReportConfig {
    enabled: Option<bool>,
    url: Option<String>,
    identity_file: Option<String>,
    report_name: Option<String>,
    pin_sha256: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheckConfig {
    probe_user: Option<String>,
    probe_targets: Option<Vec<String>>,
    probe_timeout_secs: Option<f64>,
    status_file: Option<String>,
}

fn deserialize_opt_u32<'de, D>(deserializer: D) -> std::result::Result<Option<Option<u32>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u32>::deserialize(deserializer).map(Some)
}

pub fn iface_pattern_matches(pattern: &str, iface: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('+') {
        iface.starts_with(prefix)
    } else {
        iface == pattern
    }
}

pub fn iface_patterns_overlap(a: &str, b: &str) -> bool {
    match (a.strip_suffix('+'), b.strip_suffix('+')) {
        (Some(pa), Some(pb)) => pa.starts_with(pb) || pb.starts_with(pa),
        (Some(pa), None) => b.starts_with(pa),
        (None, Some(pb)) => a.starts_with(pb),
        (None, None) => a == b,
    }
}

fn validate_iface(name: &str, field: &str) -> Result<String> {
    let valid_len = !name.is_empty() && name.len() <= 15;
    let valid_chars = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if !valid_len || !valid_chars {
        bail!("invalid interface name in {field}: {name:?}");
    }
    if name == "+" {
        bail!("bare '+' wildcard is not allowed in {field} (matches all interfaces)");
    }
    if let Some(pos) = name.find('+')
        && pos != name.len() - 1
    {
        bail!("wildcard '+' in {field} may only appear as a trailing suffix: {name:?}");
    }
    Ok(name.to_string())
}

fn validate_comment(comment: &str, field: &str) -> Result<String> {
    if comment.is_empty() {
        return Ok(String::new());
    }
    let valid_len = comment.len() <= 64;
    let valid_chars = comment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b':' | b'/' | b'-'));
    if !valid_len || !valid_chars {
        bail!("invalid comment characters in {field}: {comment:?}");
    }
    Ok(comment.to_string())
}

fn validate_site(site: &str) -> Result<String> {
    let valid_len = !site.is_empty() && site.len() <= 64;
    let valid_chars = site
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !valid_len || !valid_chars {
        bail!("invalid backstop.site: {site:?}");
    }
    Ok(site.to_string())
}

/// The rules are the client's own ([`picket_unifi::client::Origin`]): HTTPS, or plain HTTP to a
/// loopback host.
pub fn validate_controller_url(raw_url: &str, insecure_tls: bool) -> Result<String> {
    let origin =
        Origin::parse(raw_url).with_context(|| format!("invalid backstop.controller_url: {raw_url:?}"))?;
    if insecure_tls && !origin.is_loopback() {
        bail!("backstop.insecure_tls=true is only permitted for loopback controller_url");
    }
    Ok(raw_url.trim().trim_end_matches('/').to_string())
}

fn validate_uid(uid: u32, field: &str) -> Result<u32> {
    if uid > MAX_USERSPACE_UID {
        bail!("uid in {field} exceeds max userspace UID ({MAX_USERSPACE_UID}): {uid}");
    }
    Ok(uid)
}

fn validate_port(port: u16, field: &str) -> Result<u16> {
    if port == 0 {
        bail!("port in {field} must be 1..=65535");
    }
    Ok(port)
}

fn parse_ipnet(text: &str, expected_v4: Option<bool>, field: &str) -> Result<IpNet> {
    let net: IpNet = if text.contains('/') {
        text.parse::<IpNet>()
            .with_context(|| format!("invalid CIDR in {field}: {text:?}"))?
            .trunc()
    } else {
        let addr: IpAddr = text
            .parse()
            .with_context(|| format!("invalid IP in {field}: {text:?}"))?;
        match addr {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::from(v4)),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::from(v6)),
        }
    };
    if let Some(want_v4) = expected_v4 {
        let is_v4 = matches!(net, IpNet::V4(_));
        if is_v4 != want_v4 {
            let fam = if want_v4 { "IPv4" } else { "IPv6" };
            bail!("expected {fam} CIDR/IP in {field}, got {text:?}");
        }
    }
    Ok(net)
}

fn parse_proto(text: &str, is_v4: bool, field: &str) -> Result<Proto> {
    let proto = match text.to_ascii_lowercase().as_str() {
        "all" => Proto::All,
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        "icmpv6" => Proto::IcmpV6,
        "esp" => Proto::Esp,
        "gre" => Proto::Gre,
        other => bail!("unsupported protocol in {field}: {other:?}"),
    };
    if is_v4 && proto == Proto::IcmpV6 {
        bail!("protocol icmpv6 is not valid for IPv4 in {field}");
    }
    if !is_v4 && proto == Proto::Icmp {
        bail!("protocol icmp is not valid for IPv6 in {field} (use icmpv6)");
    }
    Ok(proto)
}

pub fn parse_allow_entry(entry: &str, is_v4: bool, field: &str) -> Result<AllowRule> {
    let raw = entry.trim();
    if raw.is_empty() {
        bail!("empty entry in {field}");
    }

    let mut proto = Proto::All;
    let mut rest = raw;
    if let Some((head, tail)) = raw.split_once(':') {
        let lower = head.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "all" | "tcp" | "udp" | "icmp" | "icmpv6" | "esp" | "gre"
        ) {
            proto = parse_proto(&lower, is_v4, field)?;
            rest = tail;
        }
    }

    let mut dport: Option<u16> = None;
    let addr_part: &str;
    if let Some(after_open) = rest.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once(']') else {
            bail!("unclosed '[' in {field}: {entry:?}");
        };
        addr_part = inside;
        if !after_close.is_empty() {
            let Some(port_text) = after_close.strip_prefix(':') else {
                bail!("unexpected suffix after ']' in {field}: {entry:?}");
            };
            let parsed_port: u16 = port_text
                .parse()
                .with_context(|| format!("invalid port in {field}: {entry:?}"))?;
            dport = Some(validate_port(parsed_port, field)?);
        }
    } else if is_v4 && let Some((host_s, port_s)) = rest.rsplit_once(':') {
        let parsed_port: u16 = port_s
            .parse()
            .with_context(|| format!("invalid port in {field}: {entry:?}"))?;
        dport = Some(validate_port(parsed_port, field)?);
        addr_part = host_s;
    } else {
        if !is_v4
            && matches!(proto, Proto::Tcp | Proto::Udp)
            && parse_ipnet(rest, Some(false), field).is_err()
        {
            bail!(
                "invalid IPv6 destination in {field}: {entry:?} \
                 (use brackets when specifying a port, e.g. tcp:[2001:db8::1/128]:443)"
            );
        }
        addr_part = rest;
    }

    if dport.is_some() && !matches!(proto, Proto::Tcp | Proto::Udp) {
        bail!("port requires tcp or udp in {field}: {entry:?}");
    }

    let dst = parse_ipnet(addr_part, Some(is_v4), field)?;
    Ok(AllowRule { dst, proto, dport })
}

pub fn parse_probe_target(entry: &str, field: &str) -> Result<ProbeTarget> {
    let raw = entry.trim();
    if raw.is_empty() {
        bail!("empty probe target in {field}");
    }
    let (host_s, port_s) = if let Some(after_open) = raw.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once("]:") else {
            bail!("invalid bracketed probe target in {field}: {entry:?}");
        };
        (inside, after_close)
    } else {
        if raw.matches(':').count() != 1 {
            bail!("invalid probe target in {field}: {entry:?} (expected ip:port or [ipv6]:port)");
        }
        raw.rsplit_once(':')
            .with_context(|| format!("invalid probe target in {field}: {entry:?}"))?
    };

    let host: IpAddr = host_s
        .parse()
        .with_context(|| format!("invalid probe IP in {field}: {entry:?}"))?;
    let port: u16 = port_s
        .parse()
        .with_context(|| format!("invalid probe port in {field}: {entry:?}"))?;
    validate_port(port, field)?;
    Ok(ProbeTarget { host, port })
}

fn parse_interfaces(
    raw_lan: Option<Vec<String>>,
    raw_wan: Option<Vec<String>>,
) -> Result<(Vec<String>, Vec<String>)> {
    let raw_lan = raw_lan.unwrap_or_else(|| vec!["br+".to_string()]);
    if raw_lan.is_empty() {
        bail!("lan_interfaces must be non-empty (e.g. [\"br+\"])");
    }
    let lan_interfaces = raw_lan
        .iter()
        .map(|s| validate_iface(s, "lan_interfaces"))
        .collect::<Result<Vec<_>>>()?;

    let wan_interfaces = raw_wan
        .unwrap_or_default()
        .iter()
        .map(|s| validate_iface(s, "wan_interfaces"))
        .collect::<Result<Vec<_>>>()?;

    for wan in &wan_interfaces {
        if iface_pattern_matches(wan, "lo") {
            bail!("wan_interfaces entry {wan:?} matches loopback interface 'lo'");
        }
        for lan in &lan_interfaces {
            if iface_patterns_overlap(lan, wan) {
                bail!("lan_interfaces entry {lan:?} overlaps with wan_interfaces entry {wan:?}");
            }
        }
    }
    Ok((lan_interfaces, wan_interfaces))
}

fn parse_picket_config(raw: RawPicketConfig) -> Result<PicketConfig> {
    let user = raw.user.unwrap_or_else(|| "picket".to_string());
    if user.is_empty() {
        bail!("picket.user must be non-empty");
    }
    if user == "root" {
        bail!("picket.user cannot be 'root' (would exempt all root-owned gateway services)");
    }
    let fallback_uid = match raw.fallback_uid {
        None => Some(880),
        Some(None) => None,
        Some(Some(0)) => {
            bail!("picket.fallback_uid cannot be 0 (would exempt all root-owned gateway services)");
        }
        Some(Some(u)) => Some(validate_uid(u, "picket.fallback_uid")?),
    };
    let allow_v4 = raw
        .allow_v4
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string()])
        .iter()
        .map(|s| parse_allow_entry(s, true, "picket.allow_v4"))
        .collect::<Result<Vec<_>>>()?;
    let allow_v6 = raw
        .allow_v6
        .unwrap_or_else(|| vec!["::/0".to_string()])
        .iter()
        .map(|s| parse_allow_entry(s, false, "picket.allow_v6"))
        .collect::<Result<Vec<_>>>()?;
    Ok(PicketConfig {
        user,
        fallback_uid,
        allow_v4,
        allow_v6,
    })
}

fn parse_extra_allow_rule(idx: usize, item: RawExtraAllow) -> Result<ExtraAllowRule> {
    let loc = format!("unifi.extra_allow[{idx}]");
    if item.kernel && (!item.user.is_empty() || item.uid.is_some()) {
        bail!("{loc}: 'kernel: true' cannot be combined with 'user' or 'uid'");
    }
    if !item.kernel && item.user.is_empty() && item.uid.is_none() {
        bail!("{loc} requires 'user', 'uid', or 'kernel: true'");
    }
    let uid = match item.uid {
        Some(u) => Some(validate_uid(u, &format!("{loc}.uid"))?),
        None => None,
    };
    let dst = parse_ipnet(&item.dst, None, &format!("{loc}.dst"))?;
    let is_v4 = matches!(dst, IpNet::V4(_));
    let proto = parse_proto(
        item.proto.as_deref().unwrap_or("all"),
        is_v4,
        &format!("{loc}.proto"),
    )?;
    let dport = match item.dport {
        Some(p) => {
            if !matches!(proto, Proto::Tcp | Proto::Udp) {
                bail!("{loc}.dport requires proto tcp or udp");
            }
            Some(validate_port(p, &format!("{loc}.dport"))?)
        }
        None => None,
    };
    let comment = validate_comment(&item.comment, &format!("{loc}.comment"))?;
    Ok(ExtraAllowRule {
        kernel: item.kernel,
        user: item.user,
        uid,
        dst,
        proto,
        dport,
        comment,
    })
}

fn parse_unifi_config(raw: RawUnifiConfig) -> Result<UnifiConfig> {
    let allow_dhcp = raw.allow_dhcp.unwrap_or(true);
    let wan_sla_icmp = raw
        .wan_sla_icmp
        .unwrap_or_else(|| vec!["1.1.1.1".to_string()])
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .with_context(|| format!("invalid IP in unifi.wan_sla_icmp: {s:?}"))
        })
        .collect::<Result<Vec<_>>>()?;

    let ntp_user = raw.ntp_user.unwrap_or_else(|| "systemd-timesync".to_string());
    if ntp_user.is_empty() {
        bail!("unifi.ntp_user must be non-empty");
    }
    let ntp_servers = raw
        .ntp_servers
        .unwrap_or_else(|| vec!["162.159.200.1".to_string()])
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .with_context(|| format!("invalid IP in unifi.ntp_servers: {s:?}"))
        })
        .collect::<Result<Vec<_>>>()?;

    let extra_allow = raw
        .extra_allow
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(idx, item)| parse_extra_allow_rule(idx, item))
        .collect::<Result<Vec<_>>>()?;

    Ok(UnifiConfig {
        allow_dhcp,
        wan_sla_icmp,
        ntp_user,
        ntp_servers,
        extra_allow,
    })
}

fn parse_backstop_config(
    raw: RawBackstopConfig,
    ntp_server_count: usize,
    default_enabled: bool,
) -> Result<BackstopConfig> {
    let enabled = raw.enabled.unwrap_or(default_enabled);
    let bh_v4_str = raw
        .blackhole_ipv4
        .unwrap_or_else(|| DEFAULT_BLACKHOLE_IPV4.to_string());
    let blackhole_ipv4: Ipv4Addr = bh_v4_str
        .parse()
        .with_context(|| format!("invalid IPv4 in backstop.blackhole_ipv4: {bh_v4_str:?}"))?;
    let rule_prefix = raw
        .rule_prefix
        .unwrap_or_else(|| ManagedOwner::Guard.prefix().to_string())
        .trim()
        .to_string();
    if rule_prefix.is_empty() || rule_prefix.chars().count() > MAX_UNIFI_RULE_PREFIX_LEN {
        bail!(
            "backstop.rule_prefix must be 1..={MAX_UNIFI_RULE_PREFIX_LEN} characters (UniFi UI limits names to {MAX_UNIFI_NAME_LEN} chars)"
        );
    }
    for owner in ManagedOwner::ALL {
        if owner != ManagedOwner::Guard && prefixes_overlap(&rule_prefix, owner.prefix()) {
            bail!(
                "backstop.rule_prefix {rule_prefix:?} overlaps with reserved owner prefix {:?}",
                owner.prefix()
            );
        }
    }
    let wan_sla_name = raw
        .wan_sla_name
        .unwrap_or_else(|| ManagedOwner::Guard.format_name("WAN SLA (ICMP)"))
        .trim()
        .to_string();
    if wan_sla_name.is_empty() || wan_sla_name.chars().count() > MAX_UNIFI_NAME_LEN {
        bail!("backstop.wan_sla_name must be 1..={MAX_UNIFI_NAME_LEN} characters");
    }
    for owner in ManagedOwner::ALL {
        if owner != ManagedOwner::Guard && prefixes_overlap(&wan_sla_name, owner.prefix()) {
            bail!(
                "backstop.wan_sla_name {wan_sla_name:?} overlaps with reserved owner prefix {:?}",
                owner.prefix()
            );
        }
    }
    let insecure_tls = raw.insecure_tls.unwrap_or(true);
    let raw_controller_url = raw
        .controller_url
        .unwrap_or_else(|| "https://127.0.0.1".to_string());
    let controller_url = validate_controller_url(&raw_controller_url, insecure_tls)?;
    let site = validate_site(raw.site.as_deref().unwrap_or("default"))?;
    let api_key_file = raw
        .api_key_file
        .unwrap_or_else(|| DEFAULT_API_KEY_FILE.to_string());
    if api_key_file.is_empty() {
        bail!("backstop.api_key_file must be non-empty");
    }
    let manage_ntp = raw.manage_ntp.unwrap_or(true);
    if manage_ntp && ntp_server_count > MAX_UNIFI_NTP_SERVERS {
        bail!(
            "unifi.ntp_servers has {ntp_server_count} entries, but UniFi supports at most {MAX_UNIFI_NTP_SERVERS} when backstop.manage_ntp is true"
        );
    }
    let gateway_ips = raw
        .gateway_ips
        .unwrap_or_default()
        .iter()
        .map(|s| {
            let ip: Ipv4Addr = s
                .parse()
                .with_context(|| format!("invalid IPv4 in backstop.gateway_ips: {s:?}"))?;
            if ip == blackhole_ipv4 {
                bail!("backstop.gateway_ips must not include backstop.blackhole_ipv4 ({ip})");
            }
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                bail!("backstop.gateway_ips entry {ip} is not a routable host IPv4 address");
            }
            Ok(ip)
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(BackstopConfig {
        enabled,
        blackhole_ipv4,
        rule_prefix,
        wan_sla_name,
        controller_url,
        site,
        api_key_file,
        insecure_tls,
        manage_ntp,
        gateway_ips,
    })
}

fn parse_console_csp_config(raw: RawConsoleCspConfig, default_enabled: bool) -> Result<ConsoleCspConfig> {
    let enabled = raw.enabled.unwrap_or(default_enabled);
    let report_only = raw.report_only.unwrap_or(false);
    let policy = match raw.policy {
        Some(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.len() > MAX_CONSOLE_CSP_LEN {
                bail!("console_csp.policy must be 1..={MAX_CONSOLE_CSP_LEN} bytes");
            }
            if !trimmed
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b) && !matches!(b, b'"' | b'\\' | b'$' | b'{' | b'}'))
            {
                bail!(
                    "console_csp.policy contains disallowed characters (only printable ASCII without '\"', '\\\\', '$', '{{', '}}' is permitted)"
                );
            }
            trimmed.to_string()
        }
        None => DEFAULT_CONSOLE_CSP.to_string(),
    };
    Ok(ConsoleCspConfig {
        enabled,
        report_only,
        policy,
    })
}

pub(crate) fn validate_picket_ui_url(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_PICKET_UI_URL_LEN {
        bail!("console_badge.picket_ui_url exceeds max length ({MAX_PICKET_UI_URL_LEN} bytes)");
    }
    if !trimmed
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b'<' | b'>'))
    {
        bail!("console_badge.picket_ui_url contains disallowed characters: {trimmed:?}");
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            anyhow::anyhow!("console_badge.picket_ui_url must start with https:// or http://: {trimmed:?}")
        })?;
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host_port.is_empty() || host_port.starts_with(':') {
        bail!("console_badge.picket_ui_url must include a host: {trimmed:?}");
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_console_badge_config(
    raw: RawConsoleBadgeConfig,
    default_enabled: bool,
) -> Result<ConsoleBadgeConfig> {
    let enabled = raw.enabled.unwrap_or(default_enabled);
    let hide_remote_access_notice = raw.hide_remote_access_notice.unwrap_or(true);
    let picket_ui_url = match raw.picket_ui_url {
        Some(text) => validate_picket_ui_url(&text)?,
        None => None,
    };
    Ok(ConsoleBadgeConfig {
        enabled,
        hide_remote_access_notice,
        picket_ui_url,
    })
}

/// The checks that the settings naming a file share: an absolute path without `..`.
fn normalize_file_path(setting: &str, trimmed: &str) -> Result<PathBuf> {
    if trimmed.ends_with('/') {
        bail!("{setting} must be a file path, not a directory: {trimmed:?}");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        bail!(
            "{setting} contains disallowed characters (only ASCII letters, digits, '/', '.', '_', '-', '+' are permitted): {trimmed:?}"
        );
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        bail!("{setting} must be an absolute path: {trimmed:?}");
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("{setting} must not contain '..': {trimmed:?}");
            }
            other => normalized.push(other),
        }
    }
    Ok(normalized)
}

fn validate_status_file_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_STATUS_FILE_PATH_LEN {
        bail!("check.status_file exceeds max length ({MAX_STATUS_FILE_PATH_LEN} bytes)");
    }
    let normalized = normalize_file_path("check.status_file", trimmed)?;
    let normalized_str = normalized
        .to_str()
        .with_context(|| format!("invalid check.status_file: {trimmed:?}"))?;
    if normalized_str == DEFAULT_PUBLIC_STATUS_FILE {
        bail!(
            "check.status_file must not be the reserved public console status path ({DEFAULT_PUBLIC_STATUS_FILE})"
        );
    }
    if crate::check::is_reserved_state_or_lock_path(&normalized, None) {
        bail!("check.status_file must not target the state ledger or its lock files ({normalized_str})");
    }
    Ok(normalized_str.to_string())
}

fn update_bool_section(
    root: &mut serde_json::Map<String, serde_json::Value>,
    section: &str,
    enabled: bool,
) -> Result<()> {
    let entry = root
        .entry(section.to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if entry.is_null() {
        *entry = serde_json::Value::Object(serde_json::Map::new());
    }
    let obj = entry
        .as_object_mut()
        .with_context(|| format!("config field {section:?} must be a JSON object"))?;
    obj.insert("enabled".to_string(), serde_json::Value::Bool(enabled));
    Ok(())
}

/// Updates `console_badge.enabled` and/or `console_csp.enabled` in an existing `config_path`,
/// validates the resulting configuration, and writes it atomically while preserving unrelated
/// keys, file permissions, and ownership (following symlinks to their target file).
pub fn set_console_ui_enabled(
    config_path: &Path,
    enabled: bool,
    update_badge: bool,
    update_csp: bool,
) -> Result<GuardConfig> {
    let target_path = fs::canonicalize(config_path)
        .with_context(|| format!("cannot read config file {}", config_path.display()))?;
    let meta = fs::metadata(&target_path)
        .with_context(|| format!("cannot stat config file {}", target_path.display()))?;
    let text = fs::read_to_string(&target_path)
        .with_context(|| format!("cannot read config file {}", target_path.display()))?;
    let mut doc: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("invalid JSON in {}", target_path.display()))?;

    let root = doc
        .as_object_mut()
        .with_context(|| format!("config root in {} must be a JSON object", target_path.display()))?;
    if update_badge {
        update_bool_section(root, "console_badge", enabled)?;
    }
    if update_csp {
        update_bool_section(root, "console_csp", enabled)?;
    }

    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(&doc).context("failed serializing updated config JSON")?
    );
    let parsed = parse_config_str(&rendered)
        .with_context(|| format!("updated config for {} failed validation", target_path.display()))?;

    replace_config_text(&target_path, &text, &rendered, &meta)?;

    Ok(parsed)
}

/// Replaces the configuration at `path` with `new`, unless it is no longer `old`: a change made
/// meanwhile, such as to `enforce`, must not be undone.
fn replace_config_text(path: &Path, old: &str, new: &str, meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let owner = Some((meta.uid(), meta.gid()));
    crate::csp::atomic_write_bytes_with_mode(path, new.as_bytes(), meta.mode() & 0o777, owner, || {
        let now = fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        if now != old {
            bail!(
                "{} changed meanwhile and was left as it is; run this command again",
                path.display()
            );
        }
        Ok(())
    })
}

fn validate_uidb_source_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_UIDB_SOURCE_PATH_LEN {
        bail!("uidb_loopback.source_path must be 1..={MAX_UIDB_SOURCE_PATH_LEN} bytes");
    }
    let normalized = normalize_file_path("uidb_loopback.source_path", trimmed)?;
    if normalized == Path::new(DEFAULT_UNIFI_UIDB_SEED_PATH) {
        bail!(
            "uidb_loopback.source_path must not point to {DEFAULT_UNIFI_UIDB_SEED_PATH} \
             (unifi-core rewrites that file on fetch, defeating 304 caching)"
        );
    }
    let normalized_str = normalized
        .to_str()
        .with_context(|| format!("invalid uidb_loopback.source_path: {trimmed:?}"))?;
    if !normalized_str.ends_with(".json") {
        bail!("uidb_loopback.source_path must end with '.json': {trimmed:?}");
    }
    Ok(normalized_str.to_string())
}

fn parse_uidb_loopback_config(
    raw: RawUidbLoopbackConfig,
    default_enabled: bool,
) -> Result<UidbLoopbackConfig> {
    let enabled = raw.enabled.unwrap_or(default_enabled);
    let listen_port = raw.listen_port.unwrap_or(DEFAULT_UIDB_LOOPBACK_PORT);
    if listen_port < MIN_UNPRIVILEGED_PORT {
        bail!("uidb_loopback.listen_port must be {MIN_UNPRIVILEGED_PORT}..=65535, got {listen_port}");
    }
    let source_path = match raw.source_path {
        Some(text) => validate_uidb_source_path(&text)?,
        None => DEFAULT_UIDB_SOURCE_PATH.to_string(),
    };
    Ok(UidbLoopbackConfig {
        enabled,
        listen_port,
        source_path,
    })
}

fn parse_log_filters_config(raw: RawLogFiltersConfig, default_enabled: bool) -> LogFiltersConfig {
    LogFiltersConfig {
        systemd: raw.systemd.unwrap_or(default_enabled),
        syslog_ng: raw.syslog_ng.unwrap_or(default_enabled),
    }
}

fn parse_bluetooth_block_config(raw: RawBluetoothBlockConfig) -> BluetoothBlockConfig {
    BluetoothBlockConfig {
        enabled: raw.enabled.unwrap_or(true),
    }
}

fn validate_report_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("health_report.report_name must be 1..=64 characters");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!(
            "health_report.report_name contains disallowed characters \
             (only ASCII letters, digits, '.', '_', '-' are permitted): {trimmed:?}"
        );
    }
    Ok(trimmed.to_string())
}

fn split_origin_and_path(raw_url: &str) -> Result<(String, String)> {
    let trimmed = raw_url.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        bail!("health_report.url must include https:// or http:// scheme: {trimmed:?}");
    };
    let rest = &trimmed[scheme_end + 3..];
    let (origin_part, path_part) = match rest.find('/') {
        Some(idx) => (&trimmed[..scheme_end + 3 + idx], &rest[idx..]),
        None => (trimmed, DEFAULT_AP_REPORT_PATH),
    };
    if path_part.contains('?') || path_part.contains('#') || path_part.contains("..") {
        bail!("health_report.url path must not contain query, fragment, or '..': {trimmed:?}");
    }
    if !path_part.starts_with('/')
        || path_part.len() > 128
        || !path_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        bail!("health_report.url has invalid path: {path_part:?}");
    }
    let _ = Origin::parse(origin_part)
        .with_context(|| format!("invalid health_report.url origin: {origin_part:?}"))?;
    Ok((origin_part.to_string(), path_part.to_string()))
}

fn parse_health_report_config(raw: RawHealthReportConfig) -> Result<HealthReportConfig> {
    let enabled = raw.enabled.unwrap_or(false);
    let identity_file = raw
        .identity_file
        .unwrap_or_else(|| DEFAULT_AP_REPORT_IDENTITY_FILE.to_string());
    if identity_file.trim().is_empty() || !Path::new(&identity_file).is_absolute() {
        bail!("health_report.identity_file must be an absolute path: {identity_file:?}");
    }
    let report_name = match raw.report_name {
        Some(name) if !name.trim().is_empty() => Some(validate_report_name(&name)?),
        _ => None,
    };
    let pin_sha256 = match raw.pin_sha256 {
        Some(pin) if !pin.trim().is_empty() => {
            parse_pin_sha256(&pin).context("invalid health_report.pin_sha256")?;
            Some(pin.trim().to_ascii_lowercase())
        }
        _ => None,
    };
    if !enabled {
        let (origin_url, path) = match raw.url {
            Some(u) if !u.trim().is_empty() => split_origin_and_path(&u)?,
            _ => (String::new(), DEFAULT_AP_REPORT_PATH.to_string()),
        };
        return Ok(HealthReportConfig {
            enabled: false,
            origin_url,
            path,
            identity_file,
            report_name,
            pin_sha256,
        });
    }
    let raw_url = raw
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("health_report.url is required when health_report.enabled is true")?;
    let (origin_url, path) = split_origin_and_path(raw_url)?;
    let origin = Origin::parse(&origin_url)
        .with_context(|| format!("invalid health_report.url origin: {origin_url:?}"))?;
    if !origin.https {
        bail!("health_report.url must use https ({origin_url})");
    }
    if !origin.is_loopback() && pin_sha256.is_none() {
        bail!("health_report.pin_sha256 is required for non-loopback health_report.url ({origin_url})");
    }
    Ok(HealthReportConfig {
        enabled: true,
        origin_url,
        path,
        identity_file,
        report_name,
        pin_sha256,
    })
}

fn parse_check_config(raw: RawCheckConfig) -> Result<CheckConfig> {
    let probe_user = raw.probe_user.unwrap_or_else(|| "nobody".to_string());
    if probe_user.is_empty() {
        bail!("check.probe_user must be non-empty");
    }
    let raw_probes = raw
        .probe_targets
        .unwrap_or_else(|| vec!["1.1.1.1:443".to_string(), "8.8.8.8:443".to_string()]);
    if raw_probes.is_empty() {
        bail!("check.probe_targets must be non-empty");
    }
    let probe_targets = raw_probes
        .iter()
        .map(|s| parse_probe_target(s, "check.probe_targets"))
        .collect::<Result<Vec<_>>>()?;
    let probe_timeout_secs = raw.probe_timeout_secs.unwrap_or(2.0);
    if !probe_timeout_secs.is_finite() || probe_timeout_secs <= 0.0 || probe_timeout_secs > 60.0 {
        bail!("check.probe_timeout_secs must be between 0 and 60");
    }
    let raw_status_file = raw.status_file.unwrap_or_else(|| DEFAULT_STATUS_FILE.to_string());
    let status_file = if raw_status_file.trim().is_empty() {
        None
    } else {
        Some(validate_status_file_path(&raw_status_file)?)
    };
    Ok(CheckConfig {
        probe_user,
        probe_targets,
        probe_timeout_secs,
        status_file,
    })
}

pub fn parse_config_str(json_text: &str) -> Result<GuardConfig> {
    let raw: RawConfig = serde_json::from_str(json_text).context("invalid JSON config")?;
    let role = match raw.role.as_deref() {
        Some(r) => Role::parse(r)?,
        None => Role::Gateway,
    };
    let allow_untested_model = raw.allow_untested_model.unwrap_or(false);
    let mode = match raw.mode.as_deref().unwrap_or("enforce") {
        "enforce" => Mode::Enforce,
        "monitor" => Mode::Monitor,
        other => bail!("mode must be 'enforce' or 'monitor', got {other:?}"),
    };
    let is_gateway = role == Role::Gateway;
    let (lan_interfaces, wan_interfaces) = parse_interfaces(raw.lan_interfaces, raw.wan_interfaces)?;
    let picket = parse_picket_config(raw.picket)?;
    let unifi = parse_unifi_config(raw.unifi)?;
    let backstop = parse_backstop_config(raw.backstop, unifi.ntp_servers.len(), is_gateway)?;
    let console_csp = parse_console_csp_config(raw.console_csp, is_gateway)?;
    let console_badge = parse_console_badge_config(raw.console_badge, is_gateway)?;
    let uidb_loopback = parse_uidb_loopback_config(raw.uidb_loopback, is_gateway)?;
    let log_filters = parse_log_filters_config(raw.log_filters, is_gateway);
    let bluetooth_block = parse_bluetooth_block_config(raw.bluetooth_block);
    let health_report = parse_health_report_config(raw.health_report)?;
    let check = parse_check_config(raw.check)?;
    if role == Role::Ap {
        if backstop.enabled {
            bail!("backstop.enabled cannot be true when role is 'ap'");
        }
        if console_csp.enabled {
            bail!("console_csp.enabled cannot be true when role is 'ap'");
        }
        if console_badge.enabled {
            bail!("console_badge.enabled cannot be true when role is 'ap'");
        }
        if uidb_loopback.enabled {
            bail!("uidb_loopback.enabled cannot be true when role is 'ap'");
        }
        // The AP role has no Layer 1 rules for monitor mode to relax, and its install never
        // writes the log filters.
        if mode == Mode::Monitor {
            bail!("mode cannot be 'monitor' when role is 'ap'");
        }
        if log_filters.systemd {
            bail!("log_filters.systemd cannot be true when role is 'ap'");
        }
        if log_filters.syslog_ng {
            bail!("log_filters.syslog_ng cannot be true when role is 'ap'");
        }
    }
    Ok(GuardConfig {
        role,
        allow_untested_model,
        mode,
        lan_interfaces,
        wan_interfaces,
        picket,
        unifi,
        backstop,
        console_csp,
        console_badge,
        uidb_loopback,
        log_filters,
        bluetooth_block,
        health_report,
        check,
        basic: false,
    })
}

pub fn load_config(path: &Path) -> Result<GuardConfig> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read config file {}", path.display()))?;
    let mut cfg = parse_config_str(&text)?;
    if cfg.role == Role::Gateway && crate::boots::basic(path) {
        cfg.basic = true;
        cfg.console_csp.enabled = false;
        cfg.uidb_loopback.enabled = false;
        cfg.log_filters.systemd = false;
        cfg.log_filters.syslog_ng = false;
        cfg.bluetooth_block.enabled = false;
    }
    if let Some(status_file) = cfg.check.status_file.as_deref() {
        let state_path = crate::state::state_path_for(path);
        if crate::check::is_reserved_state_or_lock_path(Path::new(status_file), Some(&state_path)) {
            bail!(
                "check.status_file ({status_file}) must not alias state ledger or lock files next to {}",
                path.display()
            );
        }
    }
    Ok(cfg)
}

/// Fails if the configuration at `path` is no longer `cfg`. A command that hung on the way must not
/// put an older configuration in place of the one another command applied meanwhile: what is loaded
/// stays, and the next run uses the new one.
pub fn ensure_config_unchanged(path: &Path, cfg: &GuardConfig) -> Result<()> {
    if load_config(path)? != *cfg {
        bail!(
            "{} changed since this command read it; run it again, or leave it to the next check",
            path.display()
        );
    }
    Ok(())
}

pub fn lookup_system_user(name: &str) -> Result<Option<(u32, u32)>> {
    let db = PasswdDb::load_system()?;
    Ok(db.lookup_user(name))
}

pub fn resolve_uids_with_passwd(cfg: &GuardConfig, passwd: &PasswdDb) -> Result<ResolvedUids> {
    let picket_uid = match passwd.lookup_user(&cfg.picket.user) {
        Some((0, _)) => {
            bail!(
                "picket.user {:?} resolves to UID 0 (would exempt all root-owned gateway services)",
                cfg.picket.user
            );
        }
        Some((uid, _)) => validate_uid(uid, "picket.user")?,
        None => {
            let fb = cfg.picket.fallback_uid.with_context(|| {
                format!(
                    "cannot resolve picket.user {:?} and no fallback_uid set",
                    cfg.picket.user
                )
            })?;
            if fb == 0 {
                bail!("picket.fallback_uid cannot be 0");
            }
            let owners = passwd.users_for_uid(fb);
            if !owners.is_empty() {
                bail!(
                    "picket.user {:?} does not exist, and picket.fallback_uid {} is already owned by {:?}",
                    cfg.picket.user,
                    fb,
                    owners
                );
            }
            validate_uid(fb, "picket.fallback_uid")?
        }
    };

    let ntp_uid = if cfg.unifi.ntp_servers.is_empty() {
        passwd
            .lookup_user(&cfg.unifi.ntp_user)
            .map(|(uid, _)| validate_uid(uid, "unifi.ntp_user"))
            .transpose()?
    } else {
        let (uid, _) = passwd.lookup_user(&cfg.unifi.ntp_user).with_context(|| {
            format!(
                "unifi.ntp_user {:?} does not exist in /etc/passwd, but unifi.ntp_servers is non-empty",
                cfg.unifi.ntp_user
            )
        })?;
        Some(validate_uid(uid, "unifi.ntp_user")?)
    };

    let mut extra_uids = BTreeMap::new();
    for (idx, rule) in cfg.unifi.extra_allow.iter().enumerate() {
        if rule.kernel {
            continue;
        }
        let resolved = if !rule.user.is_empty() {
            match passwd.lookup_user(&rule.user) {
                Some((uid, _)) => Some(uid),
                None => {
                    if let Some(fb) = rule.uid {
                        let owners = passwd.users_for_uid(fb);
                        if !owners.is_empty() {
                            bail!(
                                "unifi.extra_allow[{idx}] user {:?} does not exist, and fallback uid {} is already owned by {:?}",
                                rule.user,
                                fb,
                                owners
                            );
                        }
                    }
                    rule.uid
                }
            }
        } else {
            rule.uid
        };
        let uid = resolved.with_context(|| {
            format!(
                "cannot resolve user {:?} for unifi.extra_allow[{idx}] and no fallback uid set",
                rule.user
            )
        })?;
        extra_uids.insert(idx, validate_uid(uid, &format!("unifi.extra_allow[{idx}]"))?);
    }

    Ok(ResolvedUids {
        picket_uid,
        ntp_uid,
        extra_uids,
    })
}

pub fn resolve_uids(cfg: &GuardConfig) -> Result<ResolvedUids> {
    let passwd = PasswdDb::load_system()?;
    resolve_uids_with_passwd(cfg, &passwd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_patterns_overlap_when_one_name_can_match_both() {
        for (a, b) in [
            ("br0", "br0"),
            ("br+", "br0"),
            ("br0", "br+"),
            ("br+", "br1+"),
            ("br1+", "br+"),
        ] {
            assert!(iface_patterns_overlap(a, b), "{a} {b}");
        }
        for (a, b) in [("br0", "br1"), ("br+", "eth0"), ("eth0", "br+"), ("br1+", "br2+")] {
            assert!(!iface_patterns_overlap(a, b), "{a} {b}");
        }
    }

    #[test]
    fn a_config_changed_meanwhile_is_not_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("egress.json");
        fs::write(&path, "enforce").unwrap();
        let meta = fs::metadata(&path).unwrap();

        let err = replace_config_text(&path, "monitor", "monitor, badge", &meta).unwrap_err();
        assert!(format!("{err:#}").contains("changed meanwhile"), "{err:#}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "enforce");
        assert_eq!(
            fs::read_dir(tmp.path()).unwrap().count(),
            1,
            "a temporary file is left"
        );

        replace_config_text(&path, "enforce", "enforce, badge", &meta).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "enforce, badge");
    }

    #[test]
    fn a_changed_or_unreadable_config_stops_a_command_that_read_it_before() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("egress.json");
        fs::write(&path, r#"{"mode": "monitor"}"#).unwrap();
        let cfg = load_config(&path).unwrap();
        ensure_config_unchanged(&path, &cfg).unwrap();

        fs::write(&path, r#"{"mode": "enforce"}"#).unwrap();
        let err = ensure_config_unchanged(&path, &cfg).unwrap_err();
        assert!(
            format!("{err:#}").contains("changed since this command read it"),
            "{err:#}"
        );
        fs::write(&path, "{").unwrap();
        ensure_config_unchanged(&path, &cfg).unwrap_err();
        fs::remove_file(&path).unwrap();
        ensure_config_unchanged(&path, &cfg).unwrap_err();
    }

    #[test]
    fn example_config_parses_cleanly() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("egress.example.json");
        let cfg = load_config(&example).expect("example config must parse");
        assert_eq!(cfg.mode, Mode::Enforce);
        assert_eq!(cfg.lan_interfaces, vec!["br+".to_string()]);
        assert_eq!(cfg.picket.user, "picket");
        assert_eq!(cfg.picket.fallback_uid, Some(880));
        assert_eq!(cfg.picket.allow_v4.len(), 1);
        assert_eq!(cfg.picket.allow_v4[0].dst.to_string(), "0.0.0.0/0");
        assert_eq!(cfg.picket.allow_v6[0].dst.to_string(), "::/0");
        assert_eq!(cfg.backstop.blackhole_ipv4, Ipv4Addr::new(192, 0, 2, 1));
        assert!(cfg.console_csp.enabled);
        assert!(!cfg.console_csp.report_only);
        assert_eq!(cfg.console_csp.policy, DEFAULT_CONSOLE_CSP);
        assert!(cfg.console_badge.enabled);
        assert!(cfg.console_badge.hide_remote_access_notice);
        assert_eq!(cfg.console_badge.picket_ui_url, None);
        assert!(cfg.uidb_loopback.enabled);
        assert_eq!(cfg.uidb_loopback.listen_port, DEFAULT_UIDB_LOOPBACK_PORT);
        assert_eq!(cfg.uidb_loopback.source_path, DEFAULT_UIDB_SOURCE_PATH);
        assert!(cfg.log_filters.systemd);
        assert!(cfg.log_filters.syslog_ng);
        assert!(cfg.bluetooth_block.enabled);
    }

    #[test]
    fn allow_entry_parsing_v4_v6_and_tunnel_protos() {
        let r1 = parse_allow_entry("tcp:198.51.100.10/32:8443", true, "allow_v4").unwrap();
        assert_eq!(r1.proto, Proto::Tcp);
        assert_eq!(r1.dst.to_string(), "198.51.100.10/32");
        assert_eq!(r1.dport, Some(8443));

        let r2 = parse_allow_entry("udp:198.51.100.5:53", true, "allow_v4").unwrap();
        assert_eq!(r2.proto, Proto::Udp);
        assert_eq!(r2.dst.to_string(), "198.51.100.5/32");
        assert_eq!(r2.dport, Some(53));

        let r3 = parse_allow_entry("tcp:[2001:db8::10/128]:443", false, "allow_v6").unwrap();
        assert_eq!(r3.proto, Proto::Tcp);
        assert_eq!(r3.dst.to_string(), "2001:db8::10/128");
        assert_eq!(r3.dport, Some(443));

        let r4 = parse_allow_entry("esp:198.51.100.20/32", true, "allow_v4").unwrap();
        assert_eq!(r4.proto, Proto::Esp);
        assert_eq!(r4.dport, None);

        let r5 = parse_allow_entry("gre:2001:db8::20/128", false, "allow_v6").unwrap();
        assert_eq!(r5.proto, Proto::Gre);
        assert_eq!(r5.dport, None);

        assert!(parse_allow_entry("tcp:2001:db8::10/128:443", false, "allow_v6").is_err());
        assert!(parse_allow_entry("icmp:198.51.100.1/32:80", true, "allow_v4").is_err());
        assert!(parse_allow_entry("esp:198.51.100.1/32:500", true, "allow_v4").is_err());
        assert!(parse_allow_entry("icmpv6:198.51.100.1/32", true, "allow_v4").is_err());
        assert!(parse_allow_entry("tcp:198.51.100.1/32:0", true, "allow_v4").is_err());
    }

    #[test]
    fn rejects_dangerous_and_invalid_configs() {
        assert!(parse_config_str(r#"{"mode":"invalid"}"#).is_err());
        assert!(parse_config_str(r#"{"lan_interfaces":[]}"#).is_err());
        assert!(parse_config_str(r#"{"lan_interfaces":["+"]}"#).is_err());
        assert!(parse_config_str(r#"{"lan_interfaces":["br+0"]}"#).is_err());
        assert!(parse_config_str(r#"{"lan_interfaces":["br0;id"]}"#).is_err());
        assert!(parse_config_str(r#"{"lan_interfaces":["br+"],"wan_interfaces":["br0"]}"#).is_err());
        assert!(parse_config_str(r#"{"wan_interfaces":["lo"]}"#).is_err());
        assert!(parse_config_str(r#"{"picket":{"user":"root"}}"#).is_err());
        assert!(parse_config_str(r#"{"picket":{"fallback_uid":0}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"blackhole_ipv4":"2001:db8::1"}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"controller_url":"http://198.51.100.1"}}"#).is_err());
        assert!(
            parse_config_str(r#"{"backstop":{"controller_url":"https://198.51.100.1","insecure_tls":true}}"#)
                .is_err()
        );
        assert!(
            parse_config_str(
                r#"{"backstop":{"controller_url":"https://198.51.100.1","insecure_tls":false}}"#
            )
            .is_ok()
        );
        assert!(
            parse_config_str(
                r#"{"unifi":{"ntp_servers":["198.51.100.1","198.51.100.2","198.51.100.3","198.51.100.4","198.51.100.5"]}}"#
            )
            .is_err()
        );
        assert!(
            parse_config_str(
                r#"{"unifi":{"extra_allow":[{"kernel":true,"user":"root","dst":"198.51.100.20/32","proto":"udp","dport":51820}]}}"#
            )
            .is_err()
        );
        assert!(
            parse_config_str(
                r#"{"unifi":{"extra_allow":[{"kernel":true,"dst":"198.51.100.20/32","proto":"udp","dport":51820}]}}"#
            )
            .is_ok()
        );
        assert!(parse_config_str(r#"{"backstop":{"gateway_ips":["192.0.2.1"]}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"gateway_ips":["127.0.0.1"]}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"gateway_ips":["198.51.100.1"]}}"#).is_ok());
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"PicketEdge:"}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"Picket:Default:"}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"Picket:Allow:"}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"Picket"}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"wan_sla_name":"PicketEdge:SLA"}}"#).is_err());
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"PicketGuard:"}}"#).is_ok());
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"MyGuard:"}}"#).is_ok());
        assert!(parse_config_str(r#"{"check":{"status_file":"relative/status.json"}}"#).is_err());
        assert!(parse_config_str(r#"{"check":{"status_file":"/run/../etc/passwd"}}"#).is_err());
        assert!(parse_config_str(r#"{"check":{"status_file":"/run/status.json; return 200;"}}"#).is_err());
        assert!(parse_config_str(r#"{"check":{"status_file":""}}"#).is_ok());
        let folded =
            parse_config_str(r#"{"check":{"status_file":"/run/./picket-health//guard.json"}}"#).unwrap();
        assert_eq!(
            folded.check.status_file.as_deref(),
            Some("/run/picket-health/guard.json")
        );
        assert!(
            parse_config_str(r#"{"check":{"status_file":"/run/picket-unifi-guard/public-status.json"}}"#)
                .is_err()
        );
        assert!(
            parse_config_str(r#"{"check":{"status_file":"/run/picket-unifi-guard/./public-status.json"}}"#)
                .is_err()
        );
        assert!(
            parse_config_str(r#"{"check":{"status_file":"/run/picket-unifi-guard/status.json"}}"#).is_ok()
        );
        assert!(
            parse_config_str(r#"{"check":{"status_file":"/data/picket-unifi-guard/unifi-state.json"}}"#)
                .is_err()
        );
        assert!(
            parse_config_str(r#"{"check":{"status_file":"/data/picket-unifi-guard/unifi-controller.lock"}}"#)
                .is_err()
        );
        assert!(
            parse_config_str(r#"{"check":{"status_file":"/data/picket-unifi-guard/unifi-state.lock"}}"#)
                .is_err()
        );
        assert!(parse_config_str(r#"{"console_badge":{"enabled":false}}"#).is_ok());
        assert!(
            parse_config_str(
                r#"{"console_badge":{"hide_remote_access_notice":false,"picket_ui_url":"https://picket.example.test"}}"#
            )
            .is_ok()
        );
        assert!(parse_config_str(r#"{"console_badge":{"picket_ui_url":""}}"#).is_ok());
        assert!(parse_config_str(r#"{"console_badge":{"picket_ui_url":"javascript:alert(1)"}}"#).is_err());
        assert!(parse_config_str(r#"{"console_badge":{"picket_ui_url":"https://"}}"#).is_err());
        assert!(parse_config_str(r#"{"console_badge":{"picket_ui_url":"https://a b"}}"#).is_err());
        assert!(
            parse_config_str(r#"{"console_badge":{"picket_ui_url":"https://picket.test/\"x"}}"#).is_err()
        );
        assert!(parse_config_str(r#"{"console_csp":{"enabled":false}}"#).is_ok());
        assert!(parse_config_str(r#"{"console_csp":{"report_only":true}}"#).is_ok());
        assert!(parse_config_str(r#"{"console_csp":{"policy":"default-src 'self';"}}"#).is_ok());
        assert!(parse_config_str(r#"{"console_csp":{"policy":""}}"#).is_err());
        assert!(parse_config_str(r#"{"console_csp":{"policy":"default-src \"self\""}}"#).is_err());
        assert!(
            parse_config_str(r#"{"console_csp":{"policy":"default-src 'self';\nadd_header X 1;"}}"#).is_err()
        );
        assert!(parse_config_str(r#"{"console_csp":{"policy":"default-src $http_host"}}"#).is_err());
        assert!(parse_config_str(r#"{"console_csp":{"policy":"default-src 'self' }"}}"#).is_err());
        assert!(parse_config_str(r#"{"uidb_loopback":{"enabled":false}}"#).is_ok());
        assert!(parse_config_str(r#"{"uidb_loopback":{"listen_port":11440}}"#).is_ok());
        assert!(parse_config_str(r#"{"uidb_loopback":{"listen_port":1024}}"#).is_ok());
        assert!(parse_config_str(r#"{"uidb_loopback":{"listen_port":0}}"#).is_err());
        assert!(parse_config_str(r#"{"uidb_loopback":{"listen_port":80}}"#).is_err());
        assert!(parse_config_str(r#"{"uidb_loopback":{"listen_port":1023}}"#).is_err());
        assert!(
            parse_config_str(r#"{"uidb_loopback":{"source_path":"/data/custom/uidb-mirror.json"}}"#).is_ok()
        );
        assert!(parse_config_str(r#"{"uidb_loopback":{"source_path":"relative/uidb.json"}}"#).is_err());
        assert!(parse_config_str(r#"{"uidb_loopback":{"source_path":"/data/../etc/passwd"}}"#).is_err());
        assert!(parse_config_str(r#"{"uidb_loopback":{"source_path":"/data/dir/"}}"#).is_err());
        assert!(
            parse_config_str(r#"{"uidb_loopback":{"source_path":"/data/uidb.json; return 200;"}}"#).is_err()
        );
        assert!(
            parse_config_str(r#"{"uidb_loopback":{"source_path":"/data/unifi-core/uidb.json"}}"#).is_err()
        );
        assert!(
            parse_config_str(r#"{"uidb_loopback":{"source_path":"/data/unifi-core//./uidb.json"}}"#).is_err()
        );
        assert!(parse_config_str(r#"{"uidb_loopback":{"source_path":"/etc/shadow"}}"#).is_err());
        assert!(parse_config_str(r#"{"log_filters":{"systemd":false,"syslog_ng":false}}"#).is_ok());
        assert!(parse_config_str(r#"{"bluetooth_block":{"enabled":false}}"#).is_ok());
        assert!(parse_config_str(r#"{"bluetooth_block":{"enabled":true}}"#).is_ok());
        assert!(parse_config_str(r#"{"bluetooth_block":{"unknown":true}}"#).is_err());
        assert!(parse_config_str(r#"{"unknown_field":1}"#).is_err());
    }

    #[test]
    fn passwd_lookup_fallback_collision_and_missing_ntp_user() {
        let passwd_bytes = b"root:x:0:0:root:/root:/bin/bash\n\
            alias0:x:0:0:bad\xffgecos:/root:/bin/bash\n\
            systemd-timesync:x:105:110::/nonexistent:/usr/sbin/nologin\n\
            other:x:881:881::/nonexistent:/usr/sbin/nologin\n";
        let db = PasswdDb::parse(&String::from_utf8_lossy(passwd_bytes));
        assert_eq!(db.lookup_user("root"), Some((0, 0)));
        assert_eq!(db.lookup_user("systemd-timesync"), Some((105, 110)));
        assert_eq!(db.lookup_user("picket"), None);

        let cfg = parse_config_str("{}").unwrap();
        let uids = resolve_uids_with_passwd(&cfg, &db).unwrap();
        assert_eq!(uids.picket_uid, 880);
        assert_eq!(uids.ntp_uid, Some(105));

        // Reject alias account resolving to UID 0
        let alias_cfg = parse_config_str(r#"{"picket":{"user":"alias0"}}"#).unwrap();
        assert!(resolve_uids_with_passwd(&alias_cfg, &db).is_err());

        // Reject fallback_uid already owned by another account
        let collide_cfg = parse_config_str(r#"{"picket":{"fallback_uid":881}}"#).unwrap();
        assert!(resolve_uids_with_passwd(&collide_cfg, &db).is_err());

        // Reject missing ntp_user when ntp_servers is non-empty
        let missing_ntp = parse_config_str(r#"{"unifi":{"ntp_user":"does-not-exist"}}"#).unwrap();
        assert!(resolve_uids_with_passwd(&missing_ntp, &db).is_err());

        // Missing ntp_user is fine when ntp_servers is empty
        let no_ntp = parse_config_str(r#"{"unifi":{"ntp_user":"does-not-exist","ntp_servers":[]}}"#).unwrap();
        let no_ntp_uids = resolve_uids_with_passwd(&no_ntp, &db).unwrap();
        assert_eq!(no_ntp_uids.ntp_uid, None);
    }

    #[test]
    fn toggles_console_ui_config_preserving_other_fields_and_mode() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("egress.json");
        fs::write(
            &cfg_path,
            r#"{
  "mode": "monitor",
  "console_badge": {
    "hide_remote_access_notice": false,
    "picket_ui_url": "https://picket.example.test:8443"
  },
  "console_csp": {
    "report_only": true
  }
}
"#,
        )
        .unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Disable both while keeping unrelated fields and file permissions intact
        let disabled = set_console_ui_enabled(&cfg_path, false, true, true).unwrap();
        assert_eq!(disabled.mode, Mode::Monitor);
        assert!(!disabled.console_badge.enabled);
        assert!(!disabled.console_badge.hide_remote_access_notice);
        assert_eq!(
            disabled.console_badge.picket_ui_url.as_deref(),
            Some("https://picket.example.test:8443")
        );
        assert!(!disabled.console_csp.enabled);
        assert!(disabled.console_csp.report_only);
        assert_eq!(
            fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Re-enable badge only -> CSP remains disabled
        let badge_only = set_console_ui_enabled(&cfg_path, true, true, false).unwrap();
        assert!(badge_only.console_badge.enabled);
        assert!(!badge_only.console_csp.enabled);

        // Re-enable CSP only -> both enabled
        let both_on = set_console_ui_enabled(&cfg_path, true, false, true).unwrap();
        assert!(both_on.console_badge.enabled);
        assert!(both_on.console_csp.enabled);

        // Symlinked config path updates the target file without replacing the symlink
        use std::os::unix::fs::symlink;
        let cfg_link = tmp.path().join("egress-link.json");
        symlink(&cfg_path, &cfg_link).unwrap();
        let via_link = set_console_ui_enabled(&cfg_link, false, true, false).unwrap();
        assert!(!via_link.console_badge.enabled);
        assert!(via_link.console_csp.enabled);
        assert!(fs::symlink_metadata(&cfg_link).unwrap().file_type().is_symlink());
        assert!(!load_config(&cfg_path).unwrap().console_badge.enabled);

        // Missing config file must be refused rather than creating one with default enforce mode
        let missing_path = tmp.path().join("missing/egress.json");
        assert!(set_console_ui_enabled(&missing_path, false, true, true).is_err());
        assert!(!missing_path.try_exists().unwrap());
    }

    #[test]
    fn parses_ap_role_defaults_and_rejects_gateway_only_features() {
        let cfg = parse_config_str(r#"{"role":"ap"}"#).unwrap();
        assert_eq!(cfg.role, Role::Ap);
        assert!(!cfg.allow_untested_model);
        assert!(cfg.bluetooth_block.enabled);
        assert!(!cfg.backstop.enabled);
        assert!(!cfg.console_csp.enabled);
        assert!(!cfg.console_badge.enabled);
        assert!(!cfg.uidb_loopback.enabled);
        assert!(!cfg.log_filters.systemd);
        assert!(!cfg.log_filters.syslog_ng);
        assert!(!cfg.health_report.enabled);

        assert!(parse_config_str(r#"{"role":"ap","backstop":{"enabled":true}}"#).is_err());
        assert!(parse_config_str(r#"{"role":"ap","console_csp":{"enabled":true}}"#).is_err());
        assert!(parse_config_str(r#"{"role":"ap","console_badge":{"enabled":true}}"#).is_err());
        assert!(parse_config_str(r#"{"role":"ap","uidb_loopback":{"enabled":true}}"#).is_err());
        assert!(parse_config_str(r#"{"role":"switch"}"#).is_err());
    }

    #[test]
    fn ap_role_rejects_monitor_mode_and_log_filters() {
        let monitor = parse_config_str(r#"{"role":"ap","mode":"monitor"}"#)
            .unwrap_err()
            .to_string();
        assert!(monitor.starts_with("mode cannot be 'monitor'"), "{monitor}");
        for filter in ["systemd", "syslog_ng"] {
            let json = format!(r#"{{"role":"ap","log_filters":{{"{filter}":true}}}}"#);
            let err = parse_config_str(&json).unwrap_err().to_string();
            let expected = format!("log_filters.{filter} cannot be true");
            assert!(err.starts_with(&expected), "{json}: {err}");
        }

        let cfg = parse_config_str(r#"{"role":"ap","mode":"enforce"}"#).unwrap();
        assert_eq!(cfg.mode, Mode::Enforce);
        // The gateway role keeps accepting both.
        let gw = parse_config_str(
            r#"{"role":"gateway","mode":"monitor","log_filters":{"systemd":true,"syslog_ng":true}}"#,
        )
        .unwrap();
        assert_eq!(gw.mode, Mode::Monitor);
        assert!(gw.log_filters.systemd && gw.log_filters.syslog_ng);
    }

    #[test]
    fn ap_example_and_edge_rendered_ap_configs_parse() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("egress.ap.example.json");
        let cfg = load_config(&example).expect("AP example config must parse");
        assert_eq!(cfg.role, Role::Ap);
        assert_eq!(cfg.mode, Mode::Enforce);

        // The shape Picket Edge renders for a managed AP; kept as a literal so Guard does not
        // depend on the Edge crate.
        let pin = "ab".repeat(32);
        let rendered = format!(
            r#"{{
                "role": "ap",
                "bluetooth_block": {{ "enabled": true }},
                "log_filters": {{ "systemd": false, "syslog_ng": false }},
                "health_report": {{
                    "enabled": true,
                    "url": "https://192.0.2.1:8449/ap-guard/report",
                    "identity_file": "/data/picket-unifi-guard/ap-report.pem",
                    "report_name": "picket-unifi-guard-ap-020000000001",
                    "pin_sha256": "{pin}"
                }},
                "check": {{ "status_file": "/run/picket-health/picket-unifi-guard.json" }}
            }}"#
        );
        let cfg = parse_config_str(&rendered).expect("Edge-rendered AP config must parse");
        assert_eq!(cfg.role, Role::Ap);
        assert_eq!(cfg.mode, Mode::Enforce);
        assert!(cfg.health_report.enabled);
    }

    #[test]
    fn validates_health_report_config_and_requires_pin_off_loopback() {
        let pin = "ab".repeat(32);
        let ok = parse_config_str(&format!(
            r#"{{
                "role": "ap",
                "health_report": {{
                    "enabled": true,
                    "url": "https://192.0.2.1:8449/ap-guard/report",
                    "identity_file": "/data/picket-unifi-guard/ap-report.pem",
                    "report_name": "picket-unifi-guard-ap-020000000001",
                    "pin_sha256": "{pin}"
                }}
            }}"#
        ))
        .unwrap();
        assert!(ok.health_report.enabled);
        assert_eq!(ok.health_report.origin_url, "https://192.0.2.1:8449");
        assert_eq!(ok.health_report.path, "/ap-guard/report");
        assert_eq!(ok.health_report.pin_sha256.as_deref(), Some(pin.as_str()));

        // Missing pin for non-loopback HTTPS is refused
        assert!(
            parse_config_str(
                r#"{"role":"ap","health_report":{"enabled":true,"url":"https://192.0.2.1:8449/ap-guard/report"}}"#
            )
            .is_err()
        );
        // Plain HTTP carries no certificate, so it is refused on loopback too
        for host in ["192.0.2.1", "127.0.0.1"] {
            assert!(
                parse_config_str(&format!(
                    r#"{{"role":"ap","health_report":{{"enabled":true,"url":"http://{host}:8449/ap-guard/report","pin_sha256":"{pin}"}}}}"#
                ))
                .is_err()
            );
        }
        // Loopback needs no pin
        let lb = parse_config_str(
            r#"{"role":"ap","health_report":{"enabled":true,"url":"https://127.0.0.1:8449/ap-guard/report"}}"#,
        )
        .unwrap();
        assert!(lb.health_report.enabled);
    }

    #[test]
    fn checks_tested_ap_models_from_ubnthal_system_info() {
        let tmp = tempfile::tempdir().unwrap();
        let ux_info = tmp.path().join("ux.info");
        fs::write(&ux_info, "cpu=Maple 1.1\nsystemid=a667\nshortname=UX\n").unwrap();
        let model = verify_ap_model_supported(false, &ux_info).unwrap().unwrap();
        assert_eq!(model.system_id, "a667");
        assert_eq!(model.shortname, "UX");
        assert!(model.is_tested_ap());

        let other_info = tmp.path().join("other.info");
        fs::write(&other_info, "systemid=beef\nshortname=U7Pro\n").unwrap();
        assert!(verify_ap_model_supported(false, &other_info).is_err());
        let forced = verify_ap_model_supported(true, &other_info).unwrap().unwrap();
        assert_eq!(forced.shortname, "U7Pro");

        let missing = tmp.path().join("missing.info");
        assert!(verify_ap_model_supported(false, &missing).is_err());
        assert!(verify_ap_model_supported(true, &missing).unwrap().is_none());
    }

    /// The checks of `check.status_file` and `uidb_loopback.source_path`, in their order: a path that
    /// fails several is refused for the first.
    #[test]
    fn path_settings_name_what_is_wrong() {
        const CHARS: &str = "contains disallowed characters (only ASCII letters, digits, '/', '.', '_', '-', '+' are permitted)";
        type Check = fn(&str) -> Result<String>;
        let checks: [(&str, Check); 2] = [
            ("check.status_file", validate_status_file_path),
            ("uidb_loopback.source_path", validate_uidb_source_path),
        ];
        for (setting, check) in checks {
            let refused = |raw: &str| format!("{:#}", check(raw).unwrap_err());
            for (raw, why) in [
                ("/data/dir/", "must be a file path, not a directory"),
                ("a b/", "must be a file path, not a directory"),
                ("/data/x;.json", CHARS),
                ("../x y", CHARS),
                ("/data/bü.json", CHARS),
                ("data/x.json", "must be an absolute path"),
                ("../x.json", "must be an absolute path"),
                ("/data/../x.json", "must not contain '..'"),
                ("/data/x.json/..", "must not contain '..'"),
            ] {
                assert_eq!(refused(&format!(" {raw}\n")), format!("{setting} {why}: {raw:?}"));
            }
            assert_eq!(check(" /data/.//x+1_-.json ").unwrap(), "/data/x+1_-.json");
        }

        let refused = |check: Check, raw: &str| format!("{:#}", check(raw).unwrap_err());
        let status = |raw: &str| refused(validate_status_file_path, raw);
        let long = |max: usize| format!("{}/", "x".repeat(max));
        assert_eq!(
            status(&long(MAX_STATUS_FILE_PATH_LEN)),
            format!("check.status_file exceeds max length ({MAX_STATUS_FILE_PATH_LEN} bytes)")
        );
        assert_eq!(status(""), "check.status_file must be an absolute path: \"\"");
        assert_eq!(
            status(&DEFAULT_PUBLIC_STATUS_FILE.replacen('/', "//", 1)),
            format!(
                "check.status_file must not be the reserved public console status path \
                 ({DEFAULT_PUBLIC_STATUS_FILE})"
            )
        );
        assert_eq!(
            status("/x/./unifi-state.json"),
            "check.status_file must not target the state ledger or its lock files (/x/unifi-state.json)"
        );

        let source = |raw: &str| refused(validate_uidb_source_path, raw);
        for raw in ["", " ", &long(MAX_UIDB_SOURCE_PATH_LEN)] {
            assert_eq!(
                source(raw),
                format!("uidb_loopback.source_path must be 1..={MAX_UIDB_SOURCE_PATH_LEN} bytes")
            );
        }
        assert_eq!(
            source(&DEFAULT_UNIFI_UIDB_SEED_PATH.replacen('/', "/./", 1)),
            format!(
                "uidb_loopback.source_path must not point to {DEFAULT_UNIFI_UIDB_SEED_PATH} \
                 (unifi-core rewrites that file on fetch, defeating 304 caching)"
            )
        );
        assert_eq!(
            source("/x//y"),
            "uidb_loopback.source_path must end with '.json': \"/x//y\""
        );

        let status_file = |text: &str| parse_config_str(text).unwrap().check.status_file;
        assert_eq!(status_file(r#"{"check":{"status_file":" "}}"#), None);
        assert_eq!(status_file("{}").as_deref(), Some(DEFAULT_STATUS_FILE));
        parse_config_str(r#"{"uidb_loopback":{"source_path":" "}}"#).unwrap_err();
    }
}
