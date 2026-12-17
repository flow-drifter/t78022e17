use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use picket_unifi::client::Origin;
use picket_unifi::ledger::{ManagedOwner, prefixes_overlap};
use serde::Deserialize;

use crate::csp::DEFAULT_CONSOLE_CSP;

pub const DEFAULT_INSTALL_DIR: &str = "/data/picket-unifi-guard";
pub const DEFAULT_CONFIG_PATH: &str = "/data/picket-unifi-guard/egress.json";
pub const DEFAULT_API_KEY_FILE: &str = "/data/picket-unifi-guard/unifi-api-key";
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

#[derive(Clone, Debug, PartialEq)]
pub struct CheckConfig {
    pub probe_user: String,
    pub probe_targets: Vec<ProbeTarget>,
    pub probe_timeout_secs: f64,
    pub status_file: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GuardConfig {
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
    pub check: CheckConfig,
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

fn parse_backstop_config(raw: RawBackstopConfig, ntp_server_count: usize) -> Result<BackstopConfig> {
    let enabled = raw.enabled.unwrap_or(true);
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

fn parse_console_csp_config(raw: RawConsoleCspConfig) -> Result<ConsoleCspConfig> {
    let enabled = raw.enabled.unwrap_or(true);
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

fn parse_console_badge_config(raw: RawConsoleBadgeConfig) -> Result<ConsoleBadgeConfig> {
    let enabled = raw.enabled.unwrap_or(true);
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

fn validate_status_file_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_STATUS_FILE_PATH_LEN {
        bail!("check.status_file exceeds max length ({MAX_STATUS_FILE_PATH_LEN} bytes)");
    }
    if trimmed.ends_with('/') {
        bail!("check.status_file must be a file path, not a directory: {trimmed:?}");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        bail!(
            "check.status_file contains disallowed characters (only ASCII letters, digits, '/', '.', '_', '-', '+' are permitted): {trimmed:?}"
        );
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        bail!("check.status_file must be an absolute path: {trimmed:?}");
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("check.status_file must not contain '..': {trimmed:?}");
            }
            other => normalized.push(other),
        }
    }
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
    use std::os::unix::fs::MetadataExt;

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

    crate::csp::atomic_write_bytes_with_mode(
        &target_path,
        rendered.as_bytes(),
        meta.mode() & 0o777,
        Some((meta.uid(), meta.gid())),
    )?;

    Ok(parsed)
}

fn validate_uidb_source_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_UIDB_SOURCE_PATH_LEN {
        bail!("uidb_loopback.source_path must be 1..={MAX_UIDB_SOURCE_PATH_LEN} bytes");
    }
    if trimmed.ends_with('/') {
        bail!("uidb_loopback.source_path must be a file path, not a directory: {trimmed:?}");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        bail!(
            "uidb_loopback.source_path contains disallowed characters (only ASCII letters, digits, '/', '.', '_', '-', '+' are permitted): {trimmed:?}"
        );
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        bail!("uidb_loopback.source_path must be an absolute path: {trimmed:?}");
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("uidb_loopback.source_path must not contain '..': {trimmed:?}");
            }
            other => normalized.push(other),
        }
    }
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

fn parse_uidb_loopback_config(raw: RawUidbLoopbackConfig) -> Result<UidbLoopbackConfig> {
    let enabled = raw.enabled.unwrap_or(true);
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

fn parse_log_filters_config(raw: RawLogFiltersConfig) -> LogFiltersConfig {
    LogFiltersConfig {
        systemd: raw.systemd.unwrap_or(true),
        syslog_ng: raw.syslog_ng.unwrap_or(true),
    }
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
    let mode = match raw.mode.as_deref().unwrap_or("enforce") {
        "enforce" => Mode::Enforce,
        "monitor" => Mode::Monitor,
        other => bail!("mode must be 'enforce' or 'monitor', got {other:?}"),
    };
    let (lan_interfaces, wan_interfaces) = parse_interfaces(raw.lan_interfaces, raw.wan_interfaces)?;
    let picket = parse_picket_config(raw.picket)?;
    let unifi = parse_unifi_config(raw.unifi)?;
    let backstop = parse_backstop_config(raw.backstop, unifi.ntp_servers.len())?;
    let console_csp = parse_console_csp_config(raw.console_csp)?;
    let console_badge = parse_console_badge_config(raw.console_badge)?;
    let uidb_loopback = parse_uidb_loopback_config(raw.uidb_loopback)?;
    let log_filters = parse_log_filters_config(raw.log_filters);
    let check = parse_check_config(raw.check)?;
    Ok(GuardConfig {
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
        check,
    })
}

pub fn load_config(path: &Path) -> Result<GuardConfig> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read config file {}", path.display()))?;
    let cfg = parse_config_str(&text)?;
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
        assert!(parse_config_str(r#"{"backstop":{"rule_prefix":"Picket:Profile:"}}"#).is_err());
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
}
