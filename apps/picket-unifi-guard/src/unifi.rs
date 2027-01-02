use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use picket_unifi::api::{
    ADDRESS_GROUP, FirewallGroup, Legacy, NtpSetting, PORT_GROUP, SlaAlert, SlaMonitor, WDevice, WNetwork,
    WanSla, firewall_groups_path, is_new_id, is_old_id, legacy, nat_path, networks_path, settings_path,
    wan_slas_path,
};
use picket_unifi::client::{Client, Origin, Trust, is_html_document};
use picket_unifi::ledger::{
    LiveResource, ManagedOwner, ResourceKind, StateLedger, TrackedResource, UntrackedResource,
    find_untracked_resources,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::config::{GuardConfig, MAX_UNIFI_NAME_LEN};
use crate::iptables::{BackstopWans, snat_source_is};
use crate::state::{load_ledger, persist_unifi_section, record_snat_target, record_untracked_snat_targets};

/// The longest one request may take, its connection included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Most bytes of one reply.
const MAX_REPLY: u64 = 8 << 20;

const KEY_GROUP_GATEWAY_IPS: &str = "firewall_group:gateway_ips";
const KEY_GROUP_WAN_SLA_IPS: &str = "firewall_group:wan_sla_ips";
const KEY_GROUP_NTP_SERVERS: &str = "firewall_group:ntp_servers";
const KEY_GROUP_NTP_PORT: &str = "firewall_group:ntp_port";
const KEY_WAN_SLA: &str = "wan_sla:default";
/// Logical-key prefix of the per-WAN "Block GW" SNAT rule; the controller WAN id follows it.
const KEY_NAT_BLOCK_GW_PREFIX: &str = "nat:block_gw:";

#[derive(Debug)]
struct UnifiHttpError {
    method: String,
    path: String,
    status: u16,
    body: String,
}

impl fmt::Display for UnifiHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UniFi API {} {} failed ({}): {}",
            self.method, self.path, self.status, self.body
        )
    }
}

impl std::error::Error for UnifiHttpError {}

fn is_already_absent(err: &anyhow::Error, kind: ResourceKind) -> bool {
    let Some(http_err) = err.downcast_ref::<UnifiHttpError>() else {
        return false;
    };
    if http_err.status == 404 {
        return true;
    }
    kind == ResourceKind::FirewallGroup
        && http_err.status == 400
        && http_err.body.contains("api.err.IdInvalid")
}

fn is_firewall_group_exists(err: &anyhow::Error) -> bool {
    err.downcast_ref::<UnifiHttpError>()
        .is_some_and(|e| e.status == 400 && e.body.contains("api.err.FirewallGroupExisted"))
}

pub trait UnifiTransport {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value>;
}

pub struct HttpUnifiClient {
    client: Client,
    rt: tokio::runtime::Runtime,
}

/// The certificates the gateway's own system trusts.
fn system_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

impl HttpUnifiClient {
    pub fn new(base_url: &str, api_key: String, insecure_tls: bool) -> Result<Self> {
        let origin = Origin::parse(base_url).context("controller url")?;
        let trust = if insecure_tls || !origin.https {
            Trust::Loopback
        } else {
            Trust::Roots(system_roots())
        };
        let agent = concat!("picket-unifi-guard/", env!("CARGO_PKG_VERSION"));
        let client =
            Client::new(base_url, &api_key, trust, agent).context("failed to set up the UniFi client")?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed to start tokio runtime")?;
        Ok(Self { client, rt })
    }
}

impl UnifiTransport for HttpUnifiClient {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let parsed_method = method
            .parse()
            .with_context(|| format!("invalid HTTP method: {method}"))?;
        let reply = self
            .rt
            .block_on(async {
                tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    self.client.call(parsed_method, path, body, MAX_REPLY),
                )
                .await
            })
            .with_context(|| format!("UniFi API request {method} {path} timed out"))?
            .with_context(|| format!("UniFi API request {method} {path} failed"))?;
        let status = reply.status;
        if status.is_redirection() {
            bail!(
                "UniFi API {method} {path} returned redirect ({status}); redirects are refused to protect X-API-KEY"
            );
        }
        let bytes = reply
            .body
            .with_context(|| format!("failed reading response body for {method} {path} ({status})"))?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            return Err(UnifiHttpError {
                method: method.to_string(),
                path: path.to_string(),
                status: status.as_u16(),
                body: text,
            }
            .into());
        }
        parse_response_body(method, path, &bytes)
    }
}

fn parse_response_body(method: &str, path: &str, bytes: &[u8]) -> Result<Value> {
    let trimmed = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(bytes)
        .trim_ascii();
    if trimmed.is_empty() {
        if method.eq_ignore_ascii_case("GET") {
            bail!(
                "UniFi API {method} {path} returned an empty response body \
                 (the Network application may be starting or unavailable)"
            );
        }
        return Ok(Value::Null);
    }
    match serde_json::from_slice(trimmed) {
        Ok(val) => Ok(val),
        Err(_) if is_html_document(trimmed) => bail!(
            "UniFi API {method} {path} returned an HTML response instead of JSON \
             (the Network application may be starting or unavailable)"
        ),
        Err(err) => Err(err).with_context(|| format!("invalid JSON from {method} {path}")),
    }
}

pub fn read_api_key(path: &Path) -> Result<String> {
    let meta =
        fs::metadata(path).with_context(|| format!("cannot stat UniFi API key file {}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        eprintln!(
            "WARNING: API key file {} is accessible by group/others (recommend chmod 600)",
            path.display()
        );
    }
    let key = fs::read_to_string(path)
        .with_context(|| format!("cannot read UniFi API key file {}", path.display()))?
        .trim()
        .to_string();
    if key.is_empty() {
        bail!("UniFi API key file {} is empty", path.display());
    }
    Ok(key)
}

fn load_unifi_ledger(state_path: Option<&Path>) -> Result<StateLedger> {
    match state_path {
        Some(p) => load_ledger(p),
        None => Ok(StateLedger::new(ManagedOwner::Guard)),
    }
}

pub fn save_unifi_ledger(state_path: Option<&Path>, ledger: &StateLedger) -> Result<()> {
    if let Some(p) = state_path {
        persist_unifi_section(p, ledger)?;
    }
    Ok(())
}

/// GETs a legacy list.
pub fn list<T: DeserializeOwned>(client: &mut dyn UnifiTransport, path: &str) -> Result<Vec<T>> {
    let resp = client.request("GET", path, None)?;
    entries(resp, path)
}

/// The entries of a legacy reply.
fn entries<T: DeserializeOwned>(resp: Value, path: &str) -> Result<Vec<T>> {
    let reply: Legacy<T> = serde_json::from_value(resp)
        .with_context(|| format!("unexpected UniFi API response shape from {path}"))?;
    Ok(reply.ok(path)?)
}

pub fn expect_json_array<'a>(resp: &'a Value, endpoint: &str) -> Result<&'a [Value]> {
    resp.as_array()
        .map(Vec::as_slice)
        .with_context(|| format!("unexpected UniFi API response shape from {endpoint} (expected JSON array)"))
}

#[derive(Clone, Copy, Debug)]
pub struct ProvisionOptions {
    pub dry_run: bool,
    pub prep_only: bool,
    pub force: bool,
    pub nat_exemption_ready: bool,
    /// When true (used by `check --repair` after live kernel SNAT drift), recreate managed NAT
    /// rules even if controller objects already match config so `udapi-server` reloads iptables.
    pub force_recreate: bool,
}

#[derive(Clone, Debug)]
pub struct SelectedGateway {
    pub wans: Vec<WNetwork>,
    pub gateway_ips: Vec<Ipv4Addr>,
}

fn extract_gateway_ipv4_from_subnet(network: &WNetwork) -> Option<Ipv4Addr> {
    let raw = network.ip_subnet.as_deref()?.trim();
    let (host_str, prefix_str) = raw.split_once('/')?;
    let ip: Ipv4Addr = host_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    // Skip pure network address (e.g. .0/24); UniFi stores the gateway host IP (e.g. .1/24).
    if prefix < 31 {
        let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
        let addr_u32 = u32::from(ip);
        if (addr_u32 & !mask) == 0 {
            return None;
        }
    }
    Some(ip)
}

fn enabled_wans(networkconfs: &[WNetwork]) -> Result<Vec<WNetwork>> {
    let wans: Vec<WNetwork> = networkconfs
        .iter()
        .filter(|n| n.purpose == "wan" && n.enabled != Some(false) && !n.id.as_live().is_empty())
        .cloned()
        .collect();
    if wans.is_empty() {
        bail!("no enabled WAN networkconf found on UniFi controller");
    }
    Ok(wans)
}

/// Whether UniFi puts a WAN of this network group on one of the gateway's ports. Others, such as an LTE
/// backup, need none.
fn is_port_group(group: &str) -> bool {
    matches!(
        group.strip_prefix("WAN").map(str::as_bytes),
        Some([] | [b'2'..=b'9'])
    )
}

/// The ids of those of `wans` that have no port. UniFi keeps its second WAN in the list of networks without
/// one and doesn't let anyone delete it, but loads none of its NAT rules into the kernel.
///
/// Whatever isn't certain counts as having a port: the coverage check would otherwise miss a WAN. So another
/// WAN has to be on a port by the same list, or that list says nothing about WANs.
fn wans_without_port(
    site: &str,
    client: &mut dyn UnifiTransport,
    wans: &[WNetwork],
) -> Result<BTreeSet<String>> {
    let devices: Vec<WDevice> = list(client, &legacy(site, "stat/device"))?;
    let in_overrides: Option<BTreeSet<&str>> = devices
        .iter()
        .filter_map(|d| d.ethernet_overrides.as_array())
        .flatten()
        .map(|port| port["networkgroup"].as_str())
        .collect();
    // A port whose group can't be read may be any WAN's.
    let Some(in_overrides) = in_overrides else {
        return Ok(BTreeSet::new());
    };
    let port_group = |wan: &WNetwork| wan.wan_networkgroup.clone().filter(|g| is_port_group(g));
    if !wans
        .iter()
        .filter_map(port_group)
        .any(|g| in_overrides.contains(g.as_str()))
    {
        return Ok(BTreeSet::new());
    }
    // The overrides may leave out a port that has the group it came with. The table of ports can only speak for
    // a port, never against one.
    let in_port_table = |wan: &WNetwork, group: &str| {
        devices
            .iter()
            .flat_map(|d| &d.port_table)
            .filter_map(|port| port.network_name.as_deref())
            .any(|name| name.eq_ignore_ascii_case(group) || name == wan.name)
    };
    Ok(wans
        .iter()
        .filter(|wan| {
            port_group(wan).is_some_and(|g| !in_overrides.contains(g.as_str()) && !in_port_table(wan, &g))
        })
        .map(|wan| wan.id.as_live().to_owned())
        .collect())
}

pub fn select_wans_and_gateway_ips(
    cfg: &GuardConfig,
    networkconfs: &[WNetwork],
    local_gateway_ips: &[Ipv4Addr],
) -> Result<SelectedGateway> {
    let wans = enabled_wans(networkconfs)?;

    let bh = cfg.backstop.blackhole_ipv4;
    let mut gw_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
    if !cfg.backstop.gateway_ips.is_empty() {
        gw_ips.extend(cfg.backstop.gateway_ips.iter().copied());
    } else {
        for &ip in local_gateway_ips {
            if ip != bh
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
            {
                gw_ips.insert(ip);
            }
        }
        for net in networkconfs {
            if net.purpose == "wan" || net.enabled == Some(false) {
                continue;
            }
            if let Some(ip) = extract_gateway_ipv4_from_subnet(net)
                && ip != bh
            {
                gw_ips.insert(ip);
            }
        }
    }

    if gw_ips.is_empty() {
        bail!(
            "could not determine any gateway IPv4 address from local interfaces or UniFi networkconfs; \
             set backstop.gateway_ips explicitly"
        );
    }

    Ok(SelectedGateway {
        wans,
        gateway_ips: gw_ips.into_iter().collect(),
    })
}

/// The indexes planned rules get.
struct RuleIndices {
    used: BTreeSet<i64>,
    /// By logical key, the index of each allow rule that is updated in place.
    kept: BTreeMap<String, i64>,
    last_allow: i64,
}

impl RuleIndices {
    fn next_free(&mut self, start: i64) -> i64 {
        let mut idx = start;
        while self.used.contains(&idx) {
            idx += 1;
        }
        self.used.insert(idx);
        idx
    }

    fn for_allow(&mut self, logical_key: &str) -> i64 {
        let kept = self.kept.get(logical_key).copied();
        let idx = kept.unwrap_or_else(|| self.next_free(1));
        self.last_allow = self.last_allow.max(idx);
        idx
    }
}

fn normalized_prefix_delimiter(prefix: &str) -> String {
    if prefix.ends_with(':') {
        prefix.to_string()
    } else {
        format!("{prefix}:")
    }
}

fn format_unifi_name(prefix: &str, suffix: &str) -> String {
    let full = format!("{}{suffix}", normalized_prefix_delimiter(prefix));
    if full.chars().count() <= MAX_UNIFI_NAME_LEN {
        return full;
    }
    full.chars()
        .take(MAX_UNIFI_NAME_LEN)
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn gateway_ip_group_name(prefix: &str) -> String {
    format_unifi_name(prefix, "Gateway IPs")
}

fn icmp_targets_group_name(prefix: &str) -> String {
    format_unifi_name(prefix, "WAN SLA IPs")
}

fn ntp_servers_group_name(prefix: &str) -> String {
    format_unifi_name(prefix, "NTP Servers")
}

fn ntp_port_group_name(prefix: &str) -> String {
    format_unifi_name(prefix, "NTP Port")
}

#[derive(Clone, Debug)]
pub struct ManagedGroupIds {
    pub gateway_ips: String,
    pub icmp_targets: Option<String>,
    pub ntp_servers: Option<String>,
    pub ntp_port: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PlannedNatRule {
    pub logical_key: String,
    pub body: Value,
}

fn gateway_group_src_filter(group_id: &str) -> Value {
    json!({
        "filter_type": "FIREWALL_GROUPS",
        "firewall_group_ids": [group_id],
        "invert_address": false,
    })
}

fn wan_tag(wan_index: usize, total_wans: usize) -> String {
    if total_wans <= 1 {
        String::new()
    } else {
        format!(" W{}", wan_index + 1)
    }
}

fn push_wan_excludes(
    cfg: &GuardConfig,
    wan_id: &str,
    wtag: &str,
    groups: &ManagedGroupIds,
    indices: &mut RuleIndices,
    excludes: &mut Vec<PlannedNatRule>,
) {
    let prefix = &cfg.backstop.rule_prefix;
    let src_filter = gateway_group_src_filter(&groups.gateway_ips);

    if let Some(icmp_gid) = &groups.icmp_targets {
        let logical_key = format!("nat:allow_sla:{wan_id}");
        let idx = indices.for_allow(&logical_key);
        excludes.push(PlannedNatRule {
            logical_key,
            body: json!({
                "type": "MASQUERADE",
                "enabled": true,
                "description": format_unifi_name(prefix, &format!("Allow SLA{wtag}")),
                "rule_index": idx,
                "protocol": "icmp",
                "logging": false,
                "exclude": true,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": src_filter,
                "destination_filter": {
                    "filter_type": "FIREWALL_GROUPS",
                    "firewall_group_ids": [icmp_gid],
                    "invert_address": false,
                },
            }),
        });
    }

    if let (Some(ntp_gid), Some(ntp_port_gid)) = (&groups.ntp_servers, &groups.ntp_port) {
        let logical_key = format!("nat:allow_ntp:{wan_id}");
        let idx = indices.for_allow(&logical_key);
        excludes.push(PlannedNatRule {
            logical_key,
            body: json!({
                "type": "MASQUERADE",
                "enabled": true,
                "description": format_unifi_name(prefix, &format!("Allow NTP{wtag}")),
                "rule_index": idx,
                "protocol": "udp",
                "logging": false,
                "exclude": true,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": src_filter,
                "destination_filter": {
                    "filter_type": "FIREWALL_GROUPS",
                    "firewall_group_ids": [ntp_gid, ntp_port_gid],
                    "invert_address": false,
                    "invert_port": false,
                },
            }),
        });
    }

    for (i, extra) in cfg.unifi.extra_allow.iter().enumerate() {
        let IpNet::V4(net) = extra.dst else { continue };
        // UniFi refuses a single address with its prefix.
        let address = if net.prefix_len() == 32 {
            net.addr().to_string()
        } else {
            net.to_string()
        };
        let mut dst_filter = json!({
            "filter_type": "ADDRESS_AND_PORT",
            "address": address,
            "invert_address": false,
        });
        if let Some(dport) = extra.dport
            && let Some(obj) = dst_filter.as_object_mut()
        {
            obj.insert("port".to_string(), json!(dport.to_string()));
            obj.insert("invert_port".to_string(), json!(false));
        }
        let suffix = if extra.comment.is_empty() {
            format!("Extra {}{wtag}", i + 1)
        } else {
            format!("{}{wtag}", extra.comment)
        };
        let logical_key = format!("nat:extra:{i}:{wan_id}");
        let idx = indices.for_allow(&logical_key);
        excludes.push(PlannedNatRule {
            logical_key,
            body: json!({
                "type": "MASQUERADE",
                "enabled": true,
                "description": format_unifi_name(prefix, &suffix),
                "rule_index": idx,
                "protocol": extra.proto.as_unifi_str(),
                "logging": false,
                "exclude": true,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": src_filter,
                "destination_filter": dst_filter,
            }),
        });
    }
}

/// `kept_indices`: by logical key, the index of each allow rule that is updated in place.
pub fn plan_unifi_nat_rules(
    cfg: &GuardConfig,
    selected: &SelectedGateway,
    groups: &ManagedGroupIds,
    existing_nat_rules: &[Value],
    tracked_nat_ids: &BTreeSet<String>,
    kept_indices: BTreeMap<String, i64>,
    avoid_tracked_indices: bool,
) -> Result<Vec<PlannedNatRule>> {
    let prefix = &cfg.backstop.rule_prefix;
    let used: BTreeSet<i64> = existing_nat_rules
        .iter()
        .filter(|r| {
            avoid_tracked_indices
                || !r
                    .get("_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| tracked_nat_ids.contains(id))
        })
        .filter_map(|r| r.get("rule_index").and_then(Value::as_i64))
        .collect();

    let none_filter = json!({ "filter_type": "NONE" });
    let bh_v4 = cfg.backstop.blackhole_ipv4.to_string();
    let total_wans = selected.wans.len();

    let mut excludes = Vec::new();
    let mut indices = RuleIndices {
        used,
        kept: kept_indices,
        last_allow: 0,
    };

    for (wan_idx, wan) in selected.wans.iter().enumerate() {
        let wan_id = wan.id.as_live();
        let wtag = wan_tag(wan_idx, total_wans);
        push_wan_excludes(cfg, wan_id, &wtag, groups, &mut indices, &mut excludes);
    }

    let catch_all_start = (indices.last_allow + 1).max(10);
    let mut catch_alls = Vec::new();
    for (wan_idx, wan) in selected.wans.iter().enumerate() {
        let wan_id = wan.id.as_live();
        let wtag = wan_tag(wan_idx, total_wans);
        catch_alls.push(PlannedNatRule {
            logical_key: format!("{KEY_NAT_BLOCK_GW_PREFIX}{wan_id}"),
            body: json!({
                "type": "SNAT",
                "enabled": true,
                "description": format_unifi_name(prefix, &format!("Block GW{wtag}")),
                "rule_index": indices.next_free(catch_all_start),
                "ip_address": bh_v4,
                "protocol": "all",
                "logging": false,
                "exclude": false,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": gateway_group_src_filter(&groups.gateway_ips),
                "destination_filter": none_filter,
            }),
        });
    }

    let mut planned = excludes;
    planned.extend(catch_alls);
    Ok(planned)
}

/// The tracked "Block GW" rules, one per WAN: the WAN's id and the rule's.
fn block_rules(ledger: &StateLedger) -> impl Iterator<Item = (&str, &String)> {
    ledger
        .resources
        .iter()
        .filter(|r| r.kind == ResourceKind::NatRule && !r.released)
        .filter_map(|r| Some((r.logical_key.strip_prefix(KEY_NAT_BLOCK_GW_PREFIX)?, &r.unifi_id)))
}

/// The controller WANs the Layer 2 SNAT backstop is provisioned for, by their tracked "Block GW" rules in
/// the local state ledger. A WAN is expected in the kernel as soon as one of its rules isn't recorded as
/// that of a WAN without a port.
pub fn backstop_wans(ledger: &StateLedger) -> BackstopWans {
    let all: BTreeSet<&str> = block_rules(ledger).map(|(wan, _)| wan).collect();
    let expected = block_rules(ledger)
        .filter(|(_, rule)| !ledger.portless_wan_rules.contains(*rule))
        .map(|(wan, _)| wan)
        .collect::<BTreeSet<&str>>()
        .len();
    BackstopWans {
        expected,
        portless: all.len() - expected,
    }
}

pub fn plan_wan_sla(cfg: &GuardConfig) -> Option<WanSla> {
    if cfg.unifi.wan_sla_icmp.is_empty() {
        return None;
    }
    let monitors: Vec<SlaMonitor> = cfg
        .unifi
        .wan_sla_icmp
        .iter()
        .map(|target| SlaMonitor {
            kind: "ICMP".into(),
            target: target.to_string(),
            interval: json!(3),
            time_period: json!(60),
            alert: SlaAlert {
                threshold_policy: "any".into(),
                loss_threshold: json!(50),
            },
        })
        .collect();
    let health_type = if monitors.len() == 1 { "ALL" } else { "ANY" };
    Some(WanSla {
        id: String::new(),
        name: cfg.backstop.wan_sla_name.clone(),
        monitor_health_type: health_type.into(),
        monitors,
    })
}

fn normalize_filter(val: &Value, is_destination: bool) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let filter_type = obj.get("filter_type").and_then(Value::as_str).unwrap_or("NONE");
    let mut m = serde_json::Map::new();
    m.insert("filter_type".to_string(), json!(filter_type));
    if filter_type == "NONE" {
        return Value::Object(m);
    }
    let keys: &[&str] = if is_destination {
        &["address", "invert_address"]
    } else {
        &["network_conf_id", "address", "invert_address"]
    };
    for key in keys {
        if let Some(v) = obj.get(*key)
            && !v.is_null()
            && v.as_str() != Some("")
        {
            m.insert((*key).to_string(), v.clone());
        }
    }
    if filter_type == "FIREWALL_GROUPS"
        && let Some(ids) = obj.get("firewall_group_ids").and_then(Value::as_array)
        && !ids.is_empty()
    {
        let mut sorted: Vec<String> = ids
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
        sorted.sort();
        m.insert("firewall_group_ids".to_string(), json!(sorted));
    }
    if is_destination {
        if let Some(port) = obj.get("port")
            && port.as_str().is_some_and(|s| !s.is_empty())
        {
            m.insert("port".to_string(), port.clone());
            let inv_port = obj.get("invert_port").and_then(Value::as_bool).unwrap_or(false);
            m.insert("invert_port".to_string(), json!(inv_port));
        } else if filter_type == "FIREWALL_GROUPS" {
            let inv_port = obj.get("invert_port").and_then(Value::as_bool).unwrap_or(false);
            m.insert("invert_port".to_string(), json!(inv_port));
        }
    }
    Value::Object(m)
}

pub fn normalize_nat_rule(rule: &Value) -> BTreeMap<String, Value> {
    const SCALAR_KEYS: [&str; 9] = [
        "type",
        "enabled",
        "description",
        "ip_address",
        "protocol",
        "logging",
        "exclude",
        "ip_version",
        "out_interface",
    ];
    let mut out = BTreeMap::new();
    let Some(obj) = rule.as_object() else {
        return out;
    };
    for key in SCALAR_KEYS {
        if let Some(val) = obj.get(key)
            && (key != "ip_address" || (!val.is_null() && val.as_str() != Some("")))
        {
            out.insert(key.to_string(), val.clone());
        }
    }
    if let Some(sf) = obj.get("source_filter") {
        out.insert("source_filter".to_string(), normalize_filter(sf, false));
    }
    if let Some(df) = obj.get("destination_filter") {
        out.insert("destination_filter".to_string(), normalize_filter(df, true));
    }
    out
}

fn delete_nat_rule_by_id(client: &mut dyn UnifiTransport, site: &str, id: &str) -> Result<bool> {
    match client.request("DELETE", &nat_path(site, Some(id)), None) {
        Ok(_) => Ok(true),
        Err(err) if is_already_absent(&err, ResourceKind::NatRule) => Ok(false),
        Err(err) => Err(err),
    }
}

fn delete_firewall_group_by_id(client: &mut dyn UnifiTransport, site: &str, id: &str) -> Result<bool> {
    match client.request("DELETE", &firewall_groups_path(site, Some(id)), None) {
        Ok(_) => Ok(true),
        Err(err) if is_already_absent(&err, ResourceKind::FirewallGroup) => Ok(false),
        Err(err) => Err(err),
    }
}

fn delete_wan_sla_by_id(client: &mut dyn UnifiTransport, site: &str, id: &str) -> Result<bool> {
    match client.request("DELETE", &wan_slas_path(site, Some(id)), None) {
        Ok(_) => Ok(true),
        Err(err) if is_already_absent(&err, ResourceKind::WanSla) => Ok(false),
        Err(err) => Err(err),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "detach+delete needs site, SLA id/label, controller lists, optional prior map, client, and dry-run flag"
)]
fn detach_and_delete_wan_sla(
    site: &str,
    sla_id: &str,
    label: &str,
    all_slas: &[WanSla],
    networkconfs: &[WNetwork],
    prior_wan_slas: Option<&mut BTreeMap<String, String>>,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
) -> Result<()> {
    let valid_sla_ids: BTreeSet<&str> = all_slas
        .iter()
        .map(|s| s.id.as_str())
        .filter(|id| *id != sla_id)
        .collect();

    let mut prior_wan_slas = prior_wan_slas;
    for wan in networkconfs {
        if !wan.id.as_live().is_empty() && wan.wan_sla.as_deref() == Some(sla_id) {
            let wan_id = wan.id.as_live();
            let restore_id = prior_wan_slas
                .as_deref()
                .and_then(|m| m.get(wan_id))
                .filter(|prev| !prev.is_empty() && valid_sla_ids.contains(prev.as_str()))
                .cloned()
                .unwrap_or_default();
            if dry_run {
                println!("[dry-run] PUT networkconf/{wan_id} wan_sla={restore_id:?}");
            } else {
                let body = json!({ "wan_sla": restore_id });
                let _ = client.request("PUT", &networks_path(site, Some(wan_id)), Some(&body))?;
                if let Some(map) = prior_wan_slas.as_deref_mut() {
                    let _ = map.remove(wan_id);
                }
                let name = wan.name.as_str();
                if restore_id.is_empty() {
                    println!("Detached Custom WAN SLA from WAN {name:?} (restored default).");
                } else {
                    println!("Restored prior WAN SLA ({restore_id}) on WAN {name:?}.");
                }
            }
        }
    }

    if dry_run {
        println!("[dry-run] DELETE wan-slas/{sla_id} ({label:?})");
    } else if delete_wan_sla_by_id(client, site, sla_id)? {
        println!("Deleted Custom WAN SLA {label:?} ({sla_id}).");
    }
    Ok(())
}

fn ensure_managed_wan_sla(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    existing: Option<&WanSla>,
    desired: &WanSla,
    dry_run: bool,
) -> Result<String> {
    let site = &cfg.backstop.site;
    if let Some(existing) = existing {
        let id = existing.id.clone();
        let updated = WanSla {
            id: id.clone(),
            ..desired.clone()
        };
        if *existing == updated {
            println!(
                "Custom WAN SLA {:?} ({id}) already matches config.",
                cfg.backstop.wan_sla_name
            );
            return Ok(id);
        }
        let updated = json!(updated);
        if dry_run {
            println!("[dry-run] PUT wan-slas/{id}: {updated}");
        } else {
            let _ = client.request("PUT", &wan_slas_path(site, Some(&id)), Some(&updated))?;
            println!("Updated Custom WAN SLA {:?} ({id}).", cfg.backstop.wan_sla_name);
        }
        return Ok(id);
    }

    let payload = json!(desired);
    if dry_run {
        println!("[dry-run] POST wan-slas: {payload}");
        return Ok("<new-sla-id>".to_string());
    }
    let created = client.request("POST", &wan_slas_path(site, None), Some(&payload))?;
    let id = created
        .get("_id")
        .and_then(Value::as_str)
        .context("created WAN SLA missing _id")?
        .to_string();
    println!("Created Custom WAN SLA {:?} ({id}).", cfg.backstop.wan_sla_name);
    Ok(id)
}

/// Gives each of `wans` the SLA `sla_id`. `other_slas`: those in UniFi that aren't the guard's.
fn attach_wan_sla_to_wans(
    site: &str,
    client: &mut dyn UnifiTransport,
    wans: &[WNetwork],
    sla_id: &str,
    other_slas: &BTreeSet<&str>,
    slas: &[WanSla],
    ctx: &mut WanSlaLedger<'_>,
) -> Result<()> {
    for wan in wans {
        let wan_id = wan.id.as_live();
        let prev_sla = wan.wan_sla.as_deref().unwrap_or("");
        if prev_sla == sla_id {
            continue;
        }
        let name = wan.name.as_str();
        if ctx.dry_run {
            println!("[dry-run] PUT networkconf/{wan_id} wan_sla={sla_id} (prior wan_sla={prev_sla:?})");
            continue;
        }
        println!("Prior WAN {name:?} ({wan_id}) wan_sla: {prev_sla:?}");
        // One the guard didn't set is the administrator's latest choice, whatever was there before. One
        // that UniFi no longer has may have been the guard's.
        let prior = &mut ctx.ledger.prior.wan_slas;
        if prev_sla.is_empty() || other_slas.contains(prev_sla) || !prior.contains_key(wan_id) {
            prior.insert(wan_id.to_string(), prev_sla.to_string());
            if let Some(sla) = slas.iter().find(|s| s.id == prev_sla) {
                ctx.ledger.contents.insert(sla.id.clone(), sla_contents(sla));
            }
            save_unifi_ledger(ctx.state_path, ctx.ledger)?;
        }
        let body = json!({ "wan_sla": sla_id });
        let _ = client.request("PUT", &networks_path(site, Some(wan_id)), Some(&body))?;
        println!("Attached Custom WAN SLA to WAN {name:?}.");
    }
    Ok(())
}

pub fn list_wan_slas(site: &str, client: &mut dyn UnifiTransport) -> Result<Vec<WanSla>> {
    let path = wan_slas_path(site, None);
    let resp = client.request("GET", &path, None)?;
    let slas: Vec<WanSla> = serde_json::from_value(resp)
        .with_context(|| format!("unexpected UniFi API response shape from {path}"))?;
    if slas.iter().any(|s| s.id.is_empty()) {
        bail!("{path}: a WAN SLA without an _id");
    }
    Ok(slas)
}

/// Refuses to act on a different UniFi controller URL or site while the ledger still holds
/// tracked resources, prior settings or untracked SNAT targets from another controller/site.
pub fn ensure_ledger_controller_matches(ledger: &StateLedger, cfg: &GuardConfig) -> Result<()> {
    if ledger.resources.is_empty() && ledger.prior.is_empty() && ledger.untracked_snat_targets.is_empty() {
        return Ok(());
    }
    if let Some(prev_url) = ledger.controller_url.as_deref()
        && prev_url != cfg.backstop.controller_url
    {
        bail!(
            "unifi-state.json belongs to controller {prev_url:?}, not configured {:?}; \
             unprovision against the previous controller or clear unifi-state.json after verifying it, \
             then run 'picket-unifi-guard install' again",
            cfg.backstop.controller_url
        );
    }
    if let Some(prev_site) = ledger.site.as_deref()
        && prev_site != cfg.backstop.site
    {
        bail!(
            "unifi-state.json belongs to site {prev_site:?}, not configured {:?}; \
             unprovision against the previous site or clear unifi-state.json after verifying it, \
             then run 'picket-unifi-guard install' again",
            cfg.backstop.site
        );
    }
    Ok(())
}

/// Checks whether a live UniFi object's name still looks guard-owned (never deleting an object an
/// administrator explicitly renamed outside the guard prefix).
fn is_guard_owned_name(live_name: &str, tracked_name: Option<&str>, cfg: &GuardConfig) -> bool {
    if ManagedOwner::Guard.matches_name(live_name) {
        return true;
    }
    let custom_prefix = normalized_prefix_delimiter(&cfg.backstop.rule_prefix);
    if live_name
        .get(..custom_prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(&custom_prefix))
    {
        return true;
    }
    if live_name.eq_ignore_ascii_case(&cfg.backstop.wan_sla_name) {
        return true;
    }
    tracked_name.is_some_and(|n| live_name == n)
}

/// What the ledger keeps of a WAN SLA ([`StateLedger::contents`]).
pub fn sla_contents(sla: &WanSla) -> Value {
    json!(WanSla {
        id: String::new(),
        ..sla.clone()
    })
}

/// What the ledger keeps of a firewall group.
pub fn group_contents(group: &FirewallGroup) -> Value {
    let mut group = FirewallGroup {
        id: String::new(),
        ..group.clone()
    };
    group.group_members.sort();
    json!(group)
}

struct WanSlaLedger<'a> {
    ledger: &'a mut StateLedger,
    state_path: Option<&'a Path>,
    dry_run: bool,
}

fn record_managed_wan_sla(
    site: &str,
    sla_id: &str,
    sla: &WanSla,
    live_sla_ids: &BTreeSet<&str>,
    ctx: &mut WanSlaLedger<'_>,
) -> Result<()> {
    if ctx.dry_run {
        return Ok(());
    }
    // Drop any stale missing IDs for KEY_WAN_SLA so a dead ID never sorts ahead of the
    // live one on a subsequent retry.
    let stale_ids: Vec<String> = ctx
        .ledger
        .resources_for_key(KEY_WAN_SLA, ResourceKind::WanSla)
        .into_iter()
        .filter(|r| r.unifi_id != sla_id && !live_sla_ids.contains(r.unifi_id.as_str()))
        .map(|r| r.unifi_id.clone())
        .collect();
    for stale in stale_ids {
        let _ = ctx.ledger.remove_resource(ResourceKind::WanSla, &stale);
    }
    ctx.ledger.record_resource(TrackedResource {
        logical_key: KEY_WAN_SLA.to_string(),
        kind: ResourceKind::WanSla,
        unifi_id: sla_id.to_string(),
        name: Some(sla.name.clone()),
        site: Some(site.to_string()),
        marker: None,
        released: false,
        networks: BTreeMap::new(),
        extra: BTreeMap::new(),
    });
    ctx.ledger.contents.insert(sla_id.to_string(), sla_contents(sla));
    save_unifi_ledger(ctx.state_path, ctx.ledger)
}

fn resolve_networks_after_sla_attach(
    site: &str,
    wans: &[WNetwork],
    networkconfs: &[WNetwork],
    sla_id: &str,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
) -> Result<Vec<WNetwork>> {
    if !dry_run {
        return list::<WNetwork>(client, &networks_path(site, None));
    }
    let attached_ids: BTreeSet<&str> = wans.iter().map(|w| w.id.as_live()).collect();
    Ok(networkconfs
        .iter()
        .cloned()
        .map(|mut n| {
            if attached_ids.contains(n.id.as_live()) {
                n.wan_sla = Some(sla_id.to_string());
            }
            n
        })
        .collect())
}

fn remove_tracked_wan_slas(
    site: &str,
    slas: &[WanSla],
    networks: &[WNetwork],
    targets: &[TrackedResource],
    client: &mut dyn UnifiTransport,
    ctx: &mut WanSlaLedger<'_>,
) -> Result<()> {
    for old in targets {
        detach_and_delete_wan_sla(
            site,
            &old.unifi_id,
            old.name.as_deref().unwrap_or(&old.logical_key),
            slas,
            networks,
            Some(&mut ctx.ledger.prior.wan_slas),
            client,
            ctx.dry_run,
        )?;
        if !ctx.dry_run {
            let _ = ctx.ledger.remove_resource(ResourceKind::WanSla, &old.unifi_id);
            save_unifi_ledger(ctx.state_path, ctx.ledger)?;
        }
    }
    Ok(())
}

/// Stops tracking the guard's WAN SLAs that an administrator renamed: they are the administrator's now,
/// and so is their use on a WAN.
fn release_renamed_wan_slas(
    cfg: &GuardConfig,
    slas: &[WanSla],
    networks: &[WNetwork],
    ctx: &mut WanSlaLedger<'_>,
) -> Result<()> {
    let renamed: Vec<&WanSla> = ctx
        .ledger
        .resources
        .iter()
        .filter(|res| res.kind == ResourceKind::WanSla)
        .filter_map(|res| {
            let live = slas.iter().find(|sla| sla.id == res.unifi_id)?;
            let owned = live.name.is_empty() || is_guard_owned_name(&live.name, res.name.as_deref(), cfg);
            (!owned).then_some(live)
        })
        .collect();
    let dry_run = if ctx.dry_run { "[dry-run] " } else { "" };
    for live in &renamed {
        eprintln!(
            "{dry_run}WARNING: skipping tracked WAN SLA {} because it was renamed externally to {:?}",
            live.id, live.name
        );
        let _ = ctx.ledger.remove_resource(ResourceKind::WanSla, &live.id);
        let uses_it = |wan_id: &str| {
            networks
                .iter()
                .any(|wan| wan.id.as_live() == wan_id && wan.wan_sla.as_deref() == Some(live.id.as_str()))
        };
        let forgotten: BTreeMap<String, String> = ctx
            .ledger
            .prior
            .wan_slas
            .extract_if(.., |wan_id, _| uses_it(wan_id))
            .collect();
        for note in describe_forgotten_wan_slas(&forgotten, slas, networks) {
            eprintln!("{dry_run}WARNING: {note}");
        }
    }
    // A dry run only forgets them for the rest of its plan.
    if !renamed.is_empty() && !ctx.dry_run {
        save_unifi_ledger(ctx.state_path, ctx.ledger)?;
    }
    Ok(())
}

fn reconcile_wan_sla(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    wans: &[WNetwork],
    networkconfs: &[WNetwork],
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let slas = list_wan_slas(site, client)?;
    let mut ctx = WanSlaLedger {
        ledger,
        state_path,
        dry_run,
    };
    release_renamed_wan_slas(cfg, &slas, networkconfs, &mut ctx)?;

    let live_sla_ids: BTreeSet<&str> = slas.iter().map(|s| s.id.as_str()).collect();
    let existing_sla = ctx
        .ledger
        .resources_for_key(KEY_WAN_SLA, ResourceKind::WanSla)
        .into_iter()
        .find_map(|t| slas.iter().find(|s| s.id == t.unifi_id));

    if let Some(desired) = plan_wan_sla(cfg) {
        let is_tracked = |id: &str| ctx.ledger.find_resource_by_id(ResourceKind::WanSla, id).is_some();
        let other_slas: BTreeSet<&str> = live_sla_ids
            .iter()
            .copied()
            .filter(|id| !is_tracked(id))
            .collect();
        let sla_id = ensure_managed_wan_sla(cfg, client, existing_sla, &desired, dry_run)?;
        record_managed_wan_sla(site, &sla_id, &desired, &live_sla_ids, &mut ctx)?;
        attach_wan_sla_to_wans(site, client, wans, &sla_id, &other_slas, &slas, &mut ctx)?;

        // Clean up any other superseded tracked WAN SLAs using fresh networkconfs so WANs just
        // switched to `sla_id` are never reverted back to their prior SLA.
        let obsolete_slas: Vec<TrackedResource> = ctx
            .ledger
            .resources
            .iter()
            .filter(|r| r.kind == ResourceKind::WanSla && r.unifi_id != sla_id)
            .cloned()
            .collect();
        if !obsolete_slas.is_empty() {
            let current_networks =
                resolve_networks_after_sla_attach(site, wans, networkconfs, &sla_id, client, dry_run)?;
            remove_tracked_wan_slas(site, &slas, &current_networks, &obsolete_slas, client, &mut ctx)?;
        }
        return Ok(());
    }

    let tracked_slas: Vec<TrackedResource> = ctx
        .ledger
        .resources
        .iter()
        .filter(|r| r.kind == ResourceKind::WanSla)
        .cloned()
        .collect();
    remove_tracked_wan_slas(site, &slas, networkconfs, &tracked_slas, client, &mut ctx)?;
    if !dry_run
        && !ctx
            .ledger
            .resources
            .iter()
            .any(|r| r.kind == ResourceKind::WanSla)
        && !ctx.ledger.prior.wan_slas.is_empty()
    {
        for note in describe_forgotten_wan_slas(&ctx.ledger.prior.wan_slas, &slas, networkconfs) {
            eprintln!("WARNING: {note}");
        }
        ctx.ledger.prior.wan_slas.clear();
        save_unifi_ledger(state_path, ctx.ledger)?;
    }
    Ok(())
}

fn read_ntp(site: &str, client: &mut dyn UnifiTransport) -> Result<Option<NtpSetting>> {
    let settings: Vec<Value> = list(client, &settings_path(site, None))?;
    settings
        .into_iter()
        .find(|s| s.get("key").and_then(Value::as_str) == Some("ntp"))
        .map(serde_json::from_value::<NtpSetting>)
        .transpose()
        .context("unexpected shape of the UniFi ntp setting")
}

fn reconcile_ntp(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
) -> Result<()> {
    if !cfg.backstop.manage_ntp || cfg.unifi.ntp_servers.is_empty() {
        return Ok(());
    }
    let site = &cfg.backstop.site;
    let current = read_ntp(site, client)?;
    let servers: Vec<String> = cfg.unifi.ntp_servers.iter().map(ToString::to_string).collect();
    let server = |i: usize| servers.get(i).cloned().unwrap_or_default();
    let desired = NtpSetting {
        setting_preference: "manual".into(),
        ntp_server_1: server(0),
        ntp_server_2: server(1),
        ntp_server_3: server(2),
        ntp_server_4: server(3),
    };
    if current.as_ref() == Some(&desired) {
        println!("UniFi NTP servers already match config.");
        // The reply to the write that made it so may have been lost.
        keep_only_ntp_written(&desired, dry_run, ledger, state_path)?;
        return Ok(());
    }
    let desired_ntp = json!(desired);
    if dry_run {
        println!("[dry-run] PUT rest/setting/ntp: {desired_ntp}");
        return Ok(());
    }
    if let Some(snapshot) = current {
        println!("Prior UniFi NTP setting: {}", json!(snapshot));
        let prior = &mut ledger.prior;
        // One the guard didn't write is the administrator's latest choice, whatever was there before.
        if prior.ntp.is_none() || !prior.ntp_written.contains(&snapshot) {
            prior.ntp = Some(snapshot);
            prior.ntp_written.clear();
        }
        // Before the write, whose reply may be lost.
        if !prior.ntp_written.contains(&desired) {
            prior.ntp_written.push(desired.clone());
        }
        save_unifi_ledger(state_path, ledger)?;
    }
    let _ = client.request("PUT", &settings_path(site, Some("ntp")), Some(&desired_ntp))?;
    println!("Configured manual UniFi NTP servers: {servers:?}.");
    keep_only_ntp_written(&desired, dry_run, ledger, state_path)
}

/// UniFi has `current`: another setting the guard wrote earlier would now be the administrator's
/// choice. So is `current` itself if the guard never wrote it and it only matches the config.
fn keep_only_ntp_written(
    current: &NtpSetting,
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
) -> Result<()> {
    let written = &mut ledger.prior.ntp_written;
    if dry_run || written.iter().all(|w| w == current) {
        return Ok(());
    }
    written.retain(|w| w == current);
    save_unifi_ledger(state_path, ledger)
}

pub fn list_firewall_groups(site: &str, client: &mut dyn UnifiTransport) -> Result<Vec<FirewallGroup>> {
    let path = firewall_groups_path(site, None);
    let groups: Vec<FirewallGroup> = list(client, &path)?;
    if groups.iter().any(|g| g.id.is_empty()) {
        bail!("{path}: a firewall group without an _id");
    }
    Ok(groups)
}

fn same_members(a: &[String], b: &[String]) -> bool {
    a.iter().collect::<BTreeSet<_>>() == b.iter().collect::<BTreeSet<_>>()
}

fn collect_ipv4_strings(ips: &[IpAddr]) -> Vec<String> {
    ips.iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|ip| ip.to_string())
        .collect()
}

/// Pass 1: creates or updates one managed UniFi Firewall Group by exact tracked `_id`.
///
/// Never silently adopts an untracked group by name; if a name collision occurs against an
/// untracked object (for example after `unifi-state.json` was wiped), returns an actionable error
/// pointing to `cleanup-orphans`.
#[expect(
    clippy::too_many_arguments,
    reason = "group reconciliation needs site, logical key, desired spec, ledger, and transport"
)]
fn reconcile_firewall_group(
    site: &str,
    logical_key: &str,
    existing_groups: &[FirewallGroup],
    group_name: &str,
    group_type: &str,
    desired_members: &[String],
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
    client: &mut dyn UnifiTransport,
) -> Result<(String, bool)> {
    let desired = FirewallGroup {
        id: String::new(),
        name: group_name.to_string(),
        group_type: group_type.to_string(),
        group_members: desired_members.to_vec(),
    };
    let payload = json!(desired);

    let live_ids: BTreeSet<&str> = existing_groups.iter().map(|g| g.id.as_str()).collect();
    let tracked = ledger
        .resources_for_key(logical_key, ResourceKind::FirewallGroup)
        .into_iter()
        .find_map(|t| {
            existing_groups
                .iter()
                .find(|g| g.id == t.unifi_id && g.group_type == group_type)
        });

    // Records the group `id`, and forgets those of its key that the controller no longer has.
    let record = |ledger: &mut StateLedger, id: &str| -> Result<()> {
        let stale_ids: Vec<String> = ledger
            .resources_for_key(logical_key, ResourceKind::FirewallGroup)
            .into_iter()
            .filter(|r| r.unifi_id != id && !live_ids.contains(r.unifi_id.as_str()))
            .map(|r| r.unifi_id.clone())
            .collect();
        for stale in stale_ids {
            let _ = ledger.remove_resource(ResourceKind::FirewallGroup, &stale);
        }
        ledger.record_resource(TrackedResource {
            logical_key: logical_key.to_string(),
            kind: ResourceKind::FirewallGroup,
            unifi_id: id.to_string(),
            name: Some(group_name.to_string()),
            site: Some(site.to_string()),
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.contents.insert(id.to_string(), group_contents(&desired));
        save_unifi_ledger(state_path, ledger)
    };

    if let Some(cur) = tracked {
        let id = cur.id.clone();
        let in_sync = cur.name == group_name && same_members(&cur.group_members, desired_members);
        if in_sync {
            println!("UniFi Firewall Group '{group_name}' ({id}) already matches config.");
        } else if dry_run {
            println!("[dry-run] PUT firewallgroup/{id}: {payload}");
        } else {
            let _ = client.request("PUT", &firewall_groups_path(site, Some(&id)), Some(&payload))?;
            println!("Updated UniFi Firewall Group '{group_name}' ({id}) with {desired_members:?}.");
        }
        if !dry_run {
            record(ledger, &id)?;
        }
        return Ok((id, !in_sync));
    }

    if dry_run {
        println!("[dry-run] POST firewallgroup: {payload}");
        return Ok((format!("<new-group:{group_name}>"), true));
    }
    let path = firewall_groups_path(site, None);
    let created = match client.request("POST", &path, Some(&payload)) {
        Ok(val) => val,
        Err(err) if is_firewall_group_exists(&err) => {
            bail!(
                "untracked UniFi Firewall Group named '{group_name}' already exists on the controller \
                 (not tracked in unifi-state.json); inspect it, then rename it in UniFi if a NAT rule of \
                 yours uses it, or else run 'picket-unifi-guard cleanup-orphans --unifi --yes', before re-running \
                 'provision-unifi'"
            );
        }
        Err(err) => return Err(err),
    };
    let id = entries::<FirewallGroup>(created, &path)?
        .into_iter()
        .map(|g| g.id)
        .find(|id| !id.is_empty())
        .context("created firewallgroup missing _id")?;
    record(ledger, &id)?;
    println!("Created UniFi Firewall Group '{group_name}' ({id}) with {desired_members:?}.");
    Ok((id, true))
}

/// Stops tracking the guard's firewall groups that an administrator renamed. The guard then makes its
/// own again, and moves its NAT rules there before it deletes those that name the renamed one.
fn release_renamed_groups(
    cfg: &GuardConfig,
    existing_groups: &[FirewallGroup],
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
) -> Result<()> {
    let renamed: Vec<&FirewallGroup> = existing_groups
        .iter()
        .filter(|group| {
            ledger
                .find_resource_by_id(ResourceKind::FirewallGroup, &group.id)
                .is_some_and(|res| {
                    !group.name.is_empty() && !is_guard_owned_name(&group.name, res.name.as_deref(), cfg)
                })
        })
        .collect();
    let mark = if dry_run { "[dry-run] " } else { "" };
    for group in &renamed {
        eprintln!(
            "{mark}WARNING: skipping tracked Firewall Group {} because it was renamed externally to {:?}",
            group.id, group.name
        );
        let _ = ledger.remove_resource(ResourceKind::FirewallGroup, &group.id);
    }
    // A dry run only forgets them for the rest of its plan.
    if !renamed.is_empty() && !dry_run {
        save_unifi_ledger(state_path, ledger)?;
    }
    Ok(())
}

fn reconcile_managed_groups(
    cfg: &GuardConfig,
    selected: &SelectedGateway,
    existing_groups: &[FirewallGroup],
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
    client: &mut dyn UnifiTransport,
) -> Result<(ManagedGroupIds, bool)> {
    let site = &cfg.backstop.site;
    let prefix = &cfg.backstop.rule_prefix;

    let gw_members: Vec<String> = selected.gateway_ips.iter().map(ToString::to_string).collect();
    let (gateway_ips, mut any_changed) = reconcile_firewall_group(
        site,
        KEY_GROUP_GATEWAY_IPS,
        existing_groups,
        &gateway_ip_group_name(prefix),
        ADDRESS_GROUP,
        &gw_members,
        dry_run,
        ledger,
        state_path,
        client,
    )?;

    let icmp_members = collect_ipv4_strings(&cfg.unifi.wan_sla_icmp);
    let icmp_targets = if icmp_members.is_empty() {
        None
    } else {
        let (id, changed) = reconcile_firewall_group(
            site,
            KEY_GROUP_WAN_SLA_IPS,
            existing_groups,
            &icmp_targets_group_name(prefix),
            ADDRESS_GROUP,
            &icmp_members,
            dry_run,
            ledger,
            state_path,
            client,
        )?;
        any_changed |= changed;
        Some(id)
    };

    let ntp_members = collect_ipv4_strings(&cfg.unifi.ntp_servers);
    let (ntp_servers, ntp_port) = if ntp_members.is_empty() {
        (None, None)
    } else {
        let (srv_id, srv_changed) = reconcile_firewall_group(
            site,
            KEY_GROUP_NTP_SERVERS,
            existing_groups,
            &ntp_servers_group_name(prefix),
            ADDRESS_GROUP,
            &ntp_members,
            dry_run,
            ledger,
            state_path,
            client,
        )?;
        let port_members = vec!["123".to_string()];
        let (port_id, port_changed) = reconcile_firewall_group(
            site,
            KEY_GROUP_NTP_PORT,
            existing_groups,
            &ntp_port_group_name(prefix),
            PORT_GROUP,
            &port_members,
            dry_run,
            ledger,
            state_path,
            client,
        )?;
        any_changed |= srv_changed || port_changed;
        (Some(srv_id), Some(port_id))
    };

    Ok((
        ManagedGroupIds {
            gateway_ips,
            icmp_targets,
            ntp_servers,
            ntp_port,
        },
        any_changed,
    ))
}

fn active_group_resources(site: &str, groups: &ManagedGroupIds) -> Vec<TrackedResource> {
    let make = |key: &str, id: &str| TrackedResource {
        logical_key: key.to_string(),
        kind: ResourceKind::FirewallGroup,
        unifi_id: id.to_string(),
        name: None,
        site: Some(site.to_string()),
        marker: None,
        released: false,
        networks: BTreeMap::new(),
        extra: BTreeMap::new(),
    };
    let mut active = vec![make(KEY_GROUP_GATEWAY_IPS, &groups.gateway_ips)];
    if let Some(id) = &groups.icmp_targets {
        active.push(make(KEY_GROUP_WAN_SLA_IPS, id));
    }
    if let Some(id) = &groups.ntp_servers {
        active.push(make(KEY_GROUP_NTP_SERVERS, id));
    }
    if let Some(id) = &groups.ntp_port {
        active.push(make(KEY_GROUP_NTP_PORT, id));
    }
    active
}

/// Deletes tracked objects that are no longer needed. A group that another rule in `nat_list` still
/// names stays, and is no longer tracked.
fn delete_obsolete_nat_and_groups(
    site: &str,
    obsolete: &[TrackedResource],
    nat_list: &[Value],
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
    client: &mut dyn UnifiTransport,
) -> Result<()> {
    let in_use = groups_in_use(nat_list, |id| {
        obsolete
            .iter()
            .any(|r| r.kind == ResourceKind::NatRule && r.unifi_id == id)
    });
    for res in obsolete {
        match res.kind {
            ResourceKind::NatRule => {
                if dry_run {
                    println!("[dry-run] DELETE nat/{}", res.unifi_id);
                } else {
                    let _ = delete_nat_rule_by_id(client, site, &res.unifi_id)?;
                    let _ = ledger.remove_resource(ResourceKind::NatRule, &res.unifi_id);
                    save_unifi_ledger(state_path, ledger)?;
                }
            }
            ResourceKind::FirewallGroup => {
                let label = res.name.as_deref().unwrap_or(&res.logical_key);
                let keep = in_use.contains(&res.unifi_id);
                if keep {
                    warn_group_kept(label, &res.unifi_id);
                }
                if dry_run {
                    if !keep {
                        println!("[dry-run] DELETE firewallgroup/{} ('{label}')", res.unifi_id);
                    }
                } else {
                    if !keep && delete_firewall_group_by_id(client, site, &res.unifi_id)? {
                        println!("Deleted UniFi Firewall Group '{label}' ({}).", res.unifi_id);
                    }
                    let _ = ledger.remove_resource(ResourceKind::FirewallGroup, &res.unifi_id);
                    save_unifi_ledger(state_path, ledger)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn warn_group_kept(label: &str, id: &str) {
    eprintln!(
        "WARNING: keeping UniFi Firewall Group '{label}' ({id}) because a remaining NAT rule uses it; \
         rename it in UniFi before the guard needs this group again, or delete it once no rule uses it"
    );
}

/// The firewall groups that the rules in `nat_list` other than the `deleted` ones name, as source or
/// destination. UniFi lets a group be deleted while a rule names it, and the rule then points at
/// nothing.
fn groups_in_use(nat_list: &[Value], deleted: impl Fn(&str) -> bool) -> BTreeSet<String> {
    nat_list
        .iter()
        .filter(|rule| !rule.get("_id").and_then(Value::as_str).is_some_and(&deleted))
        .flat_map(|rule| [rule.get("source_filter"), rule.get("destination_filter")])
        .filter_map(|filter| filter?.get("firewall_group_ids")?.as_array())
        .flatten()
        .filter_map(|id| id.as_str().map(ToString::to_string))
        .collect()
}

fn is_exclude(rule: &Value) -> bool {
    rule.get("exclude").and_then(Value::as_bool).unwrap_or(false)
}

fn rule_index(rule: &Value) -> i64 {
    rule.get("rule_index").and_then(Value::as_i64).unwrap_or(0)
}

/// Whether an enabled NAT rule on the controller translates its source to `target`.
fn nat_rule_snats_to(rule: &Value, target: Ipv4Addr) -> bool {
    rule.get("enabled").and_then(Value::as_bool).unwrap_or(true) && is_block_rule(rule, target)
}

/// Whether a NAT rule on the controller, enabled or not, translates its source to `target`.
fn is_block_rule(rule: &Value, target: Ipv4Addr) -> bool {
    rule.get("type").and_then(Value::as_str) == Some("SNAT")
        && !is_exclude(rule)
        && rule
            .get("ip_address")
            .and_then(Value::as_str)
            .is_some_and(|source| snat_source_is(source, target))
}

/// Records which recorded SNAT targets the rules in `nat_list` other than the `managed` ones
/// translate to. They belong to the operator and are neither adopted nor deleted here, whatever
/// their name, but the NAT exemption has to outlive them.
fn note_untracked_snat_rules(
    cfg: &GuardConfig,
    state_path: &Path,
    nat_list: &[Value],
    managed: impl Fn(&str) -> bool,
) -> Result<()> {
    let (url, site) = (&cfg.backstop.controller_url, &cfg.backstop.site);
    record_untracked_snat_targets(state_path, url, site, |target| {
        nat_list.iter().any(|rule| {
            let id = rule.get("_id").and_then(Value::as_str);
            !id.is_some_and(&managed) && nat_rule_snats_to(rule, target)
        })
    })
}

/// Reads the controller's NAT rules again after an operator removed untracked ones, so targets no
/// rule uses any more stop holding the NAT exemption. Reads nothing when no target is recorded.
/// Needs the controller lock, and follows [`cleanup_untracked_unifi_resources`], which refuses
/// another controller's rules.
pub fn refresh_untracked_snat_targets(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    ledger: &StateLedger,
    state_path: &Path,
) -> Result<()> {
    if ledger.backstop_snat_targets.is_empty() {
        return Ok(());
    }
    let endpoint = nat_path(&cfg.backstop.site, None);
    let resp = client.request("GET", &endpoint, None)?;
    note_untracked_snat_rules(cfg, state_path, expect_json_array(&resp, &endpoint)?, |id| {
        ledger.find_resource_by_id(ResourceKind::NatRule, id).is_some()
    })
}

/// The tracked NAT rules that an administrator renamed, by id, with the name each has now.
fn renamed_nat_rules(
    cfg: &GuardConfig,
    nat_list: &[Value],
    ledger: &StateLedger,
) -> BTreeMap<String, String> {
    let text = |rule: &Value, key: &str| {
        let text = rule.get(key).and_then(Value::as_str);
        text.filter(|s| !s.is_empty()).map(ToString::to_string)
    };
    nat_list
        .iter()
        .filter_map(|rule| Some((text(rule, "_id")?, text(rule, "description")?)))
        .filter(|(id, live_name)| {
            ledger
                .find_resource_by_id(ResourceKind::NatRule, id)
                .is_some_and(|res| !is_guard_owned_name(live_name, res.name.as_deref(), cfg))
        })
        .collect()
}

/// Stops tracking `renamed` ([`renamed_nat_rules`]). Not before the guard's own rules are complete: the
/// check takes the WANs to cover from the tracked ones, also after a run that failed half-way.
fn release_nat_rules(
    renamed: &BTreeMap<String, String>,
    dry_run: bool,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
) -> Result<()> {
    let mark = if dry_run { "[dry-run] " } else { "" };
    for (id, live_name) in renamed {
        eprintln!(
            "{mark}WARNING: skipping tracked NAT rule {id} because it was renamed externally to {live_name:?}"
        );
        let _ = ledger.remove_resource(ResourceKind::NatRule, id);
    }
    // A dry run only forgets them for the rest of its plan.
    if !renamed.is_empty() && !dry_run {
        save_unifi_ledger(state_path, ledger)?;
    }
    Ok(())
}

/// The lowest index of a `Block GW` rule that is no longer the guard's, such as one an administrator
/// renamed. The guard's allow rules have to come before it as well.
fn first_foreign_block(
    cfg: &GuardConfig,
    nat_list: &[Value],
    tracked_nat_ids: &BTreeSet<String>,
    ledger: &StateLedger,
) -> Option<i64> {
    let mut targets = ledger.backstop_snat_targets.clone();
    targets.insert(cfg.backstop.blackhole_ipv4);
    nat_list
        .iter()
        .filter(|rule| {
            let id = rule.get("_id").and_then(Value::as_str);
            !id.is_some_and(|id| tracked_nat_ids.contains(id))
        })
        .filter(|rule| targets.iter().any(|target| is_block_rule(rule, *target)))
        .map(rule_index)
        .min()
}

/// Whether every allow rule in `managed` comes before every `Block GW` rule, the foreign ones included.
fn allows_come_first(managed: &[&Value], foreign_block: Option<i64>) -> bool {
    let (allows, blocks): (Vec<&Value>, Vec<&Value>) = managed.iter().partition(|rule| is_exclude(rule));
    let first_block = blocks.into_iter().map(rule_index).chain(foreign_block).min();
    let last_allow = allows.into_iter().map(rule_index).max();
    last_allow.is_none_or(|allow| first_block.is_none_or(|block| allow < block))
}

/// By logical key, the allow rules in `managed` that come before a foreign `Block GW` rule. None
/// without such a rule: the guard then makes all of its rules again.
fn allows_to_keep<'a>(
    managed: &[&'a Value],
    foreign_block: Option<i64>,
    ledger: &StateLedger,
) -> BTreeMap<String, &'a Value> {
    managed
        .iter()
        .filter(|rule| is_exclude(rule) && foreign_block.is_some_and(|block| rule_index(rule) < block))
        .filter_map(|rule| {
            let id = rule.get("_id").and_then(Value::as_str)?;
            let res = ledger.find_resource_by_id(ResourceKind::NatRule, id)?;
            Some((res.logical_key.clone(), *rule))
        })
        .collect()
}

fn warn_if_allows_come_late(planned: &[PlannedNatRule], foreign_block: Option<i64>) {
    if let Some(block) = foreign_block
        && planned
            .iter()
            .any(|r| is_exclude(&r.body) && rule_index(&r.body) > block)
    {
        eprintln!(
            "WARNING: a NAT rule at index {block} that isn't the guard's also translates to its blackhole address, \
             and not all of the guard's allow rules fit before it now: it may block the gateway's allowed traffic. \
             Run 'provision-unifi' again; if this warning stays, delete that rule in UniFi first"
        );
    }
}

/// Makes the planned `rule`, or updates `live` to it.
fn write_nat_rule(
    site: &str,
    client: &mut dyn UnifiTransport,
    rule: &PlannedNatRule,
    live: Option<&Value>,
) -> Result<TrackedResource> {
    let stored = if let Some(live) = live {
        let mut body = live.clone();
        if let (Some(body), Some(planned)) = (body.as_object_mut(), rule.body.as_object()) {
            body.extend(planned.clone());
        }
        let id = body.get("_id").and_then(Value::as_str);
        let _ = client.request("PUT", &nat_path(site, id), Some(&body))?;
        body
    } else {
        client.request("POST", &nat_path(site, None), Some(&rule.body))?
    };
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(ToString::to_string);
    Ok(TrackedResource {
        logical_key: rule.logical_key.clone(),
        kind: ResourceKind::NatRule,
        unifi_id: text(&stored, "_id").context("created NAT rule missing _id")?,
        name: text(&rule.body, "description"),
        site: Some(site.to_string()),
        marker: None,
        released: false,
        networks: BTreeMap::new(),
        extra: BTreeMap::new(),
    })
}

fn reconcile_nat_backstop(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    opts: ProvisionOptions,
    selected: &SelectedGateway,
    ledger: &mut StateLedger,
    state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let nat_endpoint = nat_path(site, None);
    let nat_resp = client.request("GET", &nat_endpoint, None)?;
    let nat_list = expect_json_array(&nat_resp, &nat_endpoint)?;
    let renamed = renamed_nat_rules(cfg, nat_list, ledger);

    let tracked_nat_ids: BTreeSet<String> = ledger
        .resources
        .iter()
        .filter(|r| r.kind == ResourceKind::NatRule && !renamed.contains_key(&r.unifi_id))
        .map(|r| r.unifi_id.clone())
        .collect();

    let managed: Vec<&Value> = nat_list
        .iter()
        .filter(|r| {
            r.get("_id")
                .and_then(Value::as_str)
                .is_some_and(|id| tracked_nat_ids.contains(id))
        })
        .collect();

    // Record the target before any UniFi rule can SNAT to it, so removal checks still see it after
    // the configured target changes or the backstop is disabled.
    if !opts.dry_run
        && let Some(path) = state_path
    {
        if cfg.backstop.enabled {
            record_snat_target(path, cfg.backstop.blackhole_ipv4)?;
        }
        note_untracked_snat_rules(cfg, path, nat_list, |id| tracked_nat_ids.contains(id))?;
    }

    let tracks_groups = ledger
        .resources
        .iter()
        .any(|r| r.kind == ResourceKind::FirewallGroup);
    let existing_groups = if cfg.backstop.enabled || tracks_groups {
        list_firewall_groups(site, client)?
    } else {
        Vec::new()
    };
    release_renamed_groups(cfg, &existing_groups, opts.dry_run, ledger, state_path)?;

    if !cfg.backstop.enabled {
        release_nat_rules(&renamed, opts.dry_run, ledger, state_path)?;
        let keep_slas: Vec<TrackedResource> = ledger
            .resources
            .iter()
            .filter(|r| r.kind == ResourceKind::WanSla)
            .cloned()
            .collect();
        let obsolete = ledger.obsolete_resources(&keep_slas);
        let nat_count = obsolete
            .iter()
            .filter(|r| r.kind == ResourceKind::NatRule)
            .count();
        if nat_count == 0 {
            println!("Backstop disabled; no tracked UniFi SNAT rules present.");
        } else if opts.dry_run {
            println!("[dry-run] Backstop disabled; would delete {nat_count} tracked UniFi SNAT rule(s).");
        }
        delete_obsolete_nat_and_groups(
            site,
            &obsolete,
            nat_list,
            opts.dry_run,
            ledger,
            state_path,
            client,
        )?;
        if !opts.dry_run && nat_count > 0 {
            println!("Backstop disabled; deleted {nat_count} tracked UniFi SNAT rule(s).");
        }
        return Ok(());
    }

    let (groups, groups_changed) = reconcile_managed_groups(
        cfg,
        selected,
        &existing_groups,
        opts.dry_run,
        ledger,
        state_path,
        client,
    )?;

    let desired_for_cmp = plan_unifi_nat_rules(
        cfg,
        selected,
        &groups,
        nat_list,
        &tracked_nat_ids,
        BTreeMap::new(),
        false,
    )?;
    // The order of the allow rules among themselves makes no difference.
    let normalized = |rules: &mut dyn Iterator<Item = &Value>| {
        let mut rules: Vec<_> = rules.map(normalize_nat_rule).collect();
        rules.sort_by_cached_key(|rule| json!(rule).to_string());
        rules
    };
    let foreign_block = first_foreign_block(cfg, nat_list, &tracked_nat_ids, ledger);
    let up_to_date = normalized(&mut managed.iter().copied())
        == normalized(&mut desired_for_cmp.iter().map(|r| &r.body))
        && allows_come_first(&managed, foreign_block);
    let all_tracked_live = managed.len() == tracked_nat_ids.len();

    // Build the set of non-NAT resources that stay active (active groups + tracked WAN SLAs).
    let mut keep_non_nat = active_group_resources(site, &groups);
    keep_non_nat.extend(
        ledger
            .resources
            .iter()
            .filter(|r| r.kind == ResourceKind::WanSla)
            .cloned(),
    );

    // If a firewall group was just updated in place, udapi-server automatically reloads the ipset;
    // only force-recreate NAT rules when kernel rules were missing despite unchanged groups.
    if (!opts.force_recreate || groups_changed) && all_tracked_live && up_to_date {
        println!(
            "UniFi SNAT backstop already up to date ({} rules).",
            managed.len()
        );
        release_nat_rules(&renamed, opts.dry_run, ledger, state_path)?;
        let mut keep = keep_non_nat;
        keep.extend(
            ledger
                .resources
                .iter()
                .filter(|r| r.kind == ResourceKind::NatRule)
                .cloned(),
        );
        let obsolete = ledger.obsolete_resources(&keep);
        delete_obsolete_nat_and_groups(
            site,
            &obsolete,
            nat_list,
            opts.dry_run,
            ledger,
            state_path,
            client,
        )?;
        return Ok(());
    }

    // Plan non-colliding indices against BOTH unmanaged and old tracked rules so we can create
    // the new backstop rules BEFORE deleting the old ones (no unguarded gap on mid-way error).
    // UniFi takes no two rules with one index, so with a foreign `Block GW` rule there may be too few
    // free ones before it: the allow rules that are before it already are updated in place.
    let kept = allows_to_keep(&managed, foreign_block, ledger);
    let kept_indices = kept
        .iter()
        .map(|(key, rule)| (key.clone(), rule_index(rule)))
        .collect();
    let mut desired_create = plan_unifi_nat_rules(
        cfg,
        selected,
        &groups,
        nat_list,
        &tracked_nat_ids,
        kept_indices,
        true,
    )?;
    desired_create.sort_by_key(|r| rule_index(&r.body));
    warn_if_allows_come_late(&desired_create, foreign_block);

    if opts.dry_run {
        let updated: BTreeSet<&str> = desired_create
            .iter()
            .filter_map(|r| kept.get(&r.logical_key)?.get("_id")?.as_str())
            .collect();
        println!(
            "[dry-run] Would create {} new managed NAT rules, update {} in place and then delete {} previous rules:",
            desired_create.len() - updated.len(),
            updated.len(),
            tracked_nat_ids.len() - updated.len()
        );
        for r in &desired_create {
            println!("  {}", r.body);
        }
        release_nat_rules(&renamed, opts.dry_run, ledger, state_path)?;
        let mut obsolete = ledger.obsolete_resources(&keep_non_nat);
        obsolete.retain(|r| !updated.contains(r.unifi_id.as_str()));
        delete_obsolete_nat_and_groups(site, &obsolete, nat_list, true, ledger, state_path, client)?;
        return Ok(());
    }

    ledger.nat_rules_unfinished = true;
    save_unifi_ledger(state_path, ledger)?;
    let mut new_active = keep_non_nat;
    for rule in &desired_create {
        let tracked = write_nat_rule(site, client, rule, kept.get(&rule.logical_key).copied())?;
        // Persist each newly created _id immediately before deleting any superseded _id so a crash
        // mid-pass never leaves an untracked rule behind.
        ledger.record_resource(tracked.clone());
        ledger
            .contents
            .insert(tracked.unifi_id.clone(), rule.body.clone());
        save_unifi_ledger(state_path, ledger)?;
        new_active.push(tracked);
    }

    release_nat_rules(&renamed, opts.dry_run, ledger, state_path)?;
    // Dependency-safe deletion order: obsolete NAT rules are deleted before obsolete firewall groups.
    let obsolete = ledger.obsolete_resources(&new_active);
    let old_nat_count = obsolete
        .iter()
        .filter(|r| r.kind == ResourceKind::NatRule)
        .count();
    delete_obsolete_nat_and_groups(site, &obsolete, nat_list, false, ledger, state_path, client)?;
    println!(
        "Provisioned {} UniFi SNAT backstop rules (replaced {} previous).",
        desired_create.len(),
        old_nat_count
    );
    Ok(())
}

/// Pass 2: read-only scan for live UniFi resources matching this guard's prefix that are absent
/// from `ledger`, except firewall groups that a rule not listed itself still names: those have to
/// stay. Never modifies controller state.
pub fn scan_untracked_unifi_resources(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    ledger: &StateLedger,
) -> Result<Vec<UntrackedResource>> {
    ensure_ledger_controller_matches(ledger, cfg)?;
    let site = &cfg.backstop.site;
    let nat_endpoint = nat_path(site, None);
    let nat_resp = client.request("GET", &nat_endpoint, None)?;
    let nat_list = expect_json_array(&nat_resp, &nat_endpoint)?;
    let groups = list_firewall_groups(site, client)?;
    let slas = list_wan_slas(site, client)?;

    let mut live = Vec::with_capacity(nat_list.len() + groups.len() + slas.len());
    for rule in nat_list {
        let Some(id) = rule.get("_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(desc) = rule.get("description").and_then(Value::as_str) else {
            continue;
        };
        live.push(LiveResource {
            kind: ResourceKind::NatRule,
            unifi_id: id.to_string(),
            name: desc.to_string(),
            site: Some(site.clone()),
        });
    }
    for group in groups {
        live.push(LiveResource {
            kind: ResourceKind::FirewallGroup,
            unifi_id: group.id,
            name: group.name,
            site: Some(site.clone()),
        });
    }
    for sla in &slas {
        live.push(LiveResource {
            kind: ResourceKind::WanSla,
            unifi_id: sla.id.clone(),
            name: sla.name.clone(),
            site: Some(site.clone()),
        });
    }

    let custom_prefix = normalized_prefix_delimiter(&cfg.backstop.rule_prefix);
    let mut extra_prefixes: Vec<&str> = Vec::new();
    if !custom_prefix.eq_ignore_ascii_case(ManagedOwner::Guard.prefix()) {
        extra_prefixes.push(custom_prefix.as_str());
    }

    let mut untracked =
        find_untracked_resources(ManagedOwner::Guard, &extra_prefixes, &live, &ledger.resources);

    // Also detect an untracked WAN SLA matching a customized wan_sla_name that doesn't start with
    // PicketGuard: or custom_prefix.
    let already_found: BTreeSet<(ResourceKind, String)> =
        untracked.iter().map(|u| (u.kind, u.unifi_id.clone())).collect();
    for sla in slas {
        if sla.name.eq_ignore_ascii_case(&cfg.backstop.wan_sla_name)
            && ledger
                .find_resource_by_id(ResourceKind::WanSla, &sla.id)
                .is_none()
            && !already_found.contains(&(ResourceKind::WanSla, sla.id.clone()))
        {
            untracked.push(UntrackedResource {
                kind: ResourceKind::WanSla,
                unifi_id: sla.id,
                name: sla.name,
                site: Some(site.clone()),
            });
        }
    }
    let untracked_nat: BTreeSet<&str> = untracked
        .iter()
        .filter(|u| u.kind == ResourceKind::NatRule)
        .map(|u| u.unifi_id.as_str())
        .collect();
    let in_use = groups_in_use(nat_list, |id| untracked_nat.contains(id));
    untracked.retain(|u| u.kind != ResourceKind::FirewallGroup || !in_use.contains(&u.unifi_id));
    untracked.sort_by(|a, b| {
        a.kind
            .delete_priority()
            .cmp(&b.kind.delete_priority())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.unifi_id.cmp(&b.unifi_id))
    });
    Ok(untracked)
}

fn warn_untracked_unifi_resources(untracked: &[UntrackedResource]) {
    if untracked.is_empty() {
        return;
    }
    eprintln!(
        "WARNING: detected {} untracked UniFi resource(s) matching PicketGuard prefix (not auto-deleted):",
        untracked.len()
    );
    for item in untracked {
        eprintln!(
            "  untracked {}: _id={} name={:?}",
            item.kind, item.unifi_id, item.name
        );
    }
    eprintln!(
        "  Inspect these objects and run 'picket-unifi-guard cleanup-orphans --unifi --yes' to remove them."
    );
}

/// Explicit opt-in cleanup for untracked UniFi resources reported by Pass 2.
///
/// Never touches any resource present in `ledger`. Deletes NAT rules before firewall groups before
/// custom WAN SLAs (detaching WAN SLAs first).
pub fn cleanup_untracked_unifi_resources(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    ledger: &StateLedger,
    dry_run: bool,
) -> Result<Vec<UntrackedResource>> {
    let site = &cfg.backstop.site;
    let untracked = scan_untracked_unifi_resources(cfg, client, ledger)?;
    if untracked.is_empty() || dry_run {
        return Ok(untracked);
    }

    let has_slas = untracked.iter().any(|u| u.kind == ResourceKind::WanSla);
    let (all_slas, networkconfs) = if has_slas {
        (
            list_wan_slas(site, client)?,
            list::<WNetwork>(client, &networks_path(site, None))?,
        )
    } else {
        (Vec::new(), Vec::new())
    };

    for item in &untracked {
        match item.kind {
            ResourceKind::NatRule => {
                if delete_nat_rule_by_id(client, site, &item.unifi_id)? {
                    println!(
                        "Deleted untracked UniFi NAT rule {:?} ({}).",
                        item.name, item.unifi_id
                    );
                }
            }
            ResourceKind::FirewallGroup => {
                if delete_firewall_group_by_id(client, site, &item.unifi_id)? {
                    println!(
                        "Deleted untracked UniFi Firewall Group {:?} ({}).",
                        item.name, item.unifi_id
                    );
                }
            }
            ResourceKind::WanSla => {
                detach_and_delete_wan_sla(
                    site,
                    &item.unifi_id,
                    &item.name,
                    &all_slas,
                    &networkconfs,
                    None,
                    client,
                    false,
                )?;
            }
            _ => {}
        }
    }
    Ok(untracked)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSyncOutcome {
    UpToDate,
    Updated,
    GroupMissing,
    /// An administrator renamed the group, so it is theirs. The next provisioning makes a new one.
    GroupRenamed,
}

/// Refreshes only the tracked `Gateway IPs` UniFi Address Group in place by exact `_id` from
/// `unifi-state.json`. Never adopts an untracked group or creates missing resources.
pub fn sync_gateway_ip_group(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    local_gateway_ips: &[Ipv4Addr],
    state_path: Option<&Path>,
) -> Result<GroupSyncOutcome> {
    let mut ledger = load_unifi_ledger(state_path)?;
    ensure_ledger_controller_matches(&ledger, cfg)?;
    crate::new_ids::take_over(&cfg.backstop.site, client, &mut ledger, state_path)?;
    let tracked_ids: Vec<String> = ledger
        .resources_for_key(KEY_GROUP_GATEWAY_IPS, ResourceKind::FirewallGroup)
        .into_iter()
        .map(|r| r.unifi_id.clone())
        .collect();
    if tracked_ids.is_empty() {
        return Ok(GroupSyncOutcome::GroupMissing);
    }

    let site = &cfg.backstop.site;
    let networkconfs: Vec<WNetwork> = list(client, &networks_path(site, None))?;
    let selected = select_wans_and_gateway_ips(cfg, &networkconfs, local_gateway_ips)?;

    let existing_groups = list_firewall_groups(site, client)?;
    let Some(cur) = tracked_ids.iter().find_map(|id| {
        existing_groups
            .iter()
            .find(|g| g.id == *id && g.group_type == ADDRESS_GROUP)
    }) else {
        return Ok(GroupSyncOutcome::GroupMissing);
    };
    let tracked_name = ledger
        .find_resource_by_id(ResourceKind::FirewallGroup, &cur.id)
        .and_then(|res| res.name.as_deref());
    if !cur.name.is_empty() && !is_guard_owned_name(&cur.name, tracked_name, cfg) {
        eprintln!(
            "WARNING: Firewall Group {} was renamed externally to {:?} and isn't updated any more; run \
             'provision-unifi' to move the guard's NAT rules to a group of their own",
            cur.id, cur.name
        );
        return Ok(GroupSyncOutcome::GroupRenamed);
    }
    let group_name = gateway_ip_group_name(&cfg.backstop.rule_prefix);
    let desired_members: Vec<String> = selected.gateway_ips.iter().map(ToString::to_string).collect();
    if cur.name == group_name && same_members(&cur.group_members, &desired_members) {
        return Ok(GroupSyncOutcome::UpToDate);
    }

    let desired = FirewallGroup {
        id: String::new(),
        name: group_name.clone(),
        group_type: ADDRESS_GROUP.to_string(),
        group_members: desired_members.clone(),
    };
    let payload = json!(desired);
    let _ = client.request("PUT", &firewall_groups_path(site, Some(&cur.id)), Some(&payload))?;
    ledger.record_resource(TrackedResource {
        logical_key: KEY_GROUP_GATEWAY_IPS.to_string(),
        kind: ResourceKind::FirewallGroup,
        unifi_id: cur.id.clone(),
        name: Some(group_name.clone()),
        site: Some(site.clone()),
        marker: None,
        released: false,
        networks: BTreeMap::new(),
        extra: BTreeMap::new(),
    });
    ledger.contents.insert(cur.id.clone(), group_contents(&desired));
    save_unifi_ledger(state_path, &ledger)?;
    println!(
        "Updated UniFi Firewall Group '{group_name}' ({}) with {desired_members:?}.",
        cur.id
    );
    Ok(GroupSyncOutcome::Updated)
}

/// What is wrong with the group of gateway addresses that the backstop's rules go by, if the guard has made
/// rules: without it they keep the addresses of before.
pub fn gateway_group_problem(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    ledger: &StateLedger,
) -> Result<Option<String>> {
    let made = |r: &TrackedResource| matches!(r.kind, ResourceKind::NatRule | ResourceKind::FirewallGroup);
    if !cfg.backstop.enabled || !ledger.resources.iter().any(made) {
        return Ok(None);
    }
    let live = list_firewall_groups(&cfg.backstop.site, client)?;
    let there = ledger
        .resources_for_key(KEY_GROUP_GATEWAY_IPS, ResourceKind::FirewallGroup)
        .into_iter()
        .any(|r| {
            let ours = |g: &FirewallGroup| is_guard_owned_name(&g.name, r.name.as_deref(), cfg);
            live.iter().any(|g| g.id == r.unifi_id && ours(g))
        });
    Ok((!there).then(|| {
        format!(
            "UniFi has no firewall group {:?} that the guard knows as its own, so the SNAT backstop's rules don't \
             follow a change of the gateway's addresses. If UniFi lists one, run 'picket-unifi-guard \
             cleanup-orphans --unifi' to see what the guard doesn't know, and with --yes to delete it. Then run \
             'picket-unifi-guard provision-unifi'",
            gateway_ip_group_name(&cfg.backstop.rule_prefix)
        )
    }))
}

pub fn provision_unifi(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    opts: ProvisionOptions,
    local_gateway_ips: &[Ipv4Addr],
    state_path: Option<&Path>,
) -> Result<()> {
    // Refuse before changing anything, so a refused run leaves WAN SLA, NTP and the ledger as they
    // were (another command may have removed the exemption while this one waited for the lock).
    let snat_backstop = cfg.backstop.enabled && !opts.prep_only;
    if snat_backstop && !opts.dry_run && !opts.force && !opts.nat_exemption_ready {
        bail!(
            "PICKET-EGRESS-NAT exemption is not active in IPv4 *nat POSTROUTING; provisioning \
             UniFi SNAT backstop now would blackhole Picket. Run 'provision-unifi --prep-only', \
             then 'apply' (or 'systemctl restart picket-unifi-guard.service'), then 'provision-unifi' \
             (or pass --force to bypass this check)."
        );
    }
    let site = &cfg.backstop.site;
    let networkconfs: Vec<WNetwork> = list(client, &networks_path(site, None))?;

    let selected = if snat_backstop {
        select_wans_and_gateway_ips(cfg, &networkconfs, local_gateway_ips)?
    } else {
        SelectedGateway {
            wans: enabled_wans(&networkconfs)?,
            gateway_ips: Vec::new(),
        }
    };

    // Before anything in UniFi is changed, so that a failed read changes nothing.
    let portless = if snat_backstop && selected.wans.len() > 1 {
        wans_without_port(site, client, &selected.wans)?
    } else {
        BTreeSet::new()
    };
    for wan in selected.wans.iter().filter(|w| portless.contains(w.id.as_live())) {
        println!(
            "WAN {:?} has no port in UniFi: its SNAT rules are kept there, but not expected in the kernel. Run \
             'provision-unifi' again once it has one.",
            wan.name
        );
    }

    let mut ledger = load_unifi_ledger(state_path)?;
    ensure_ledger_controller_matches(&ledger, cfg)?;
    crate::new_ids::take_over(site, client, &mut ledger, state_path.filter(|_| !opts.dry_run))?;
    // What it doesn't recognise as its own it would make a second time.
    if !opts.dry_run
        && ledger.resources.iter().any(|r| is_old_id(&r.unifi_id))
        && scan_untracked_unifi_resources(cfg, client, &ledger)?
            .iter()
            .any(|u| is_new_id(&u.unifi_id))
    {
        bail!(
            "UniFi gave its objects new ids, and some that the guard made can't be told from others for certain. \
             Nothing in UniFi was changed. UniFi's next answer may name the old ids: run this again. If it still fails, \
             run 'picket-unifi-guard cleanup-orphans --unifi' to list what the guard doesn't know, and with \
             --yes to delete that, then 'picket-unifi-guard provision-unifi'"
        );
    }
    ledger.controller_url = Some(cfg.backstop.controller_url.clone());
    ledger.site = Some(site.clone());

    reconcile_wan_sla(
        cfg,
        client,
        &selected.wans,
        &networkconfs,
        opts.dry_run,
        &mut ledger,
        state_path,
    )?;
    reconcile_ntp(cfg, client, opts.dry_run, &mut ledger, state_path)?;

    if opts.prep_only {
        println!("Prep-only complete (WAN SLA + NTP provisioned; SNAT backstop skipped).");
        return Ok(());
    }

    reconcile_nat_backstop(cfg, client, opts, &selected, &mut ledger, state_path)?;
    let portless_wan_rules = block_rules(&ledger)
        .filter(|(wan, _)| portless.contains(*wan))
        .map(|(_, rule)| rule.clone())
        .collect();
    // Also when the rules were up to date: a WAN may have got a port or lost it.
    if !opts.dry_run && (ledger.nat_rules_unfinished || ledger.portless_wan_rules != portless_wan_rules) {
        ledger.nat_rules_unfinished = false;
        ledger.portless_wan_rules = portless_wan_rules;
        save_unifi_ledger(state_path, &ledger)?;
    }

    match scan_untracked_unifi_resources(cfg, client, &ledger) {
        Ok(untracked) => warn_untracked_unifi_resources(&untracked),
        Err(err) => eprintln!("WARNING: Pass 2 untracked UniFi resource scan failed: {err:#}"),
    }
    Ok(())
}

struct UnprovisionSnapshot {
    nat_names: BTreeMap<String, Option<String>>,
    group_names: BTreeMap<String, String>,
    /// Firewall groups that a rule left on the controller names.
    groups_in_use: BTreeSet<String>,
    slas: Vec<WanSla>,
    networks: Vec<WNetwork>,
}

/// The name an administrator gave the tracked NAT rule `res`, if it is no longer the guard's.
/// Unprovisioning leaves that rule alone and stops tracking it.
fn nat_rule_renamed_to<'a>(
    nat_names: &'a BTreeMap<String, Option<String>>,
    res: &TrackedResource,
    cfg: &GuardConfig,
) -> Option<&'a str> {
    let live_name = nat_names.get(&res.unifi_id)?.as_deref()?;
    (!is_guard_owned_name(live_name, res.name.as_deref(), cfg)).then_some(live_name)
}

fn unprovision_one_resource(
    cfg: &GuardConfig,
    res: &TrackedResource,
    snap: &UnprovisionSnapshot,
    client: &mut dyn UnifiTransport,
    ledger: &mut StateLedger,
) -> Result<usize> {
    let site = &cfg.backstop.site;
    let mut deleted_nat = 0_usize;
    match res.kind {
        ResourceKind::NatRule => {
            if let Some(live_name) = nat_rule_renamed_to(&snap.nat_names, res, cfg) {
                eprintln!(
                    "WARNING: skipping tracked NAT rule {} because it was renamed externally to {live_name:?}",
                    res.unifi_id
                );
            } else if delete_nat_rule_by_id(client, site, &res.unifi_id)? {
                deleted_nat = 1;
            }
            let _ = ledger.remove_resource(ResourceKind::NatRule, &res.unifi_id);
        }
        ResourceKind::FirewallGroup => {
            let label = res.name.as_deref().unwrap_or(&res.logical_key);
            if let Some(live_name) = snap.group_names.get(&res.unifi_id)
                && !live_name.is_empty()
                && !is_guard_owned_name(live_name, res.name.as_deref(), cfg)
            {
                eprintln!(
                    "WARNING: skipping tracked Firewall Group {} because it was renamed externally to {live_name:?}",
                    res.unifi_id
                );
            } else if snap.groups_in_use.contains(&res.unifi_id) {
                warn_group_kept(label, &res.unifi_id);
            } else if delete_firewall_group_by_id(client, site, &res.unifi_id)? {
                println!("Deleted UniFi Firewall Group '{label}' ({}).", res.unifi_id);
            }
            let _ = ledger.remove_resource(ResourceKind::FirewallGroup, &res.unifi_id);
        }
        ResourceKind::WanSla => {
            let label = res.name.as_deref().unwrap_or(&res.logical_key);
            if let Some(live) = snap.slas.iter().find(|s| s.id == res.unifi_id)
                && !live.name.is_empty()
                && !is_guard_owned_name(&live.name, res.name.as_deref(), cfg)
            {
                eprintln!(
                    "WARNING: skipping tracked WAN SLA {} because it was renamed externally to {:?}",
                    res.unifi_id, live.name
                );
            } else {
                detach_and_delete_wan_sla(
                    site,
                    &res.unifi_id,
                    label,
                    &snap.slas,
                    &snap.networks,
                    Some(&mut ledger.prior.wan_slas),
                    client,
                    false,
                )?;
            }
            let _ = ledger.remove_resource(ResourceKind::WanSla, &res.unifi_id);
        }
        _ => {}
    }
    Ok(deleted_nat)
}

/// What to say about the WANs whose earlier SLA the ledger gives up without restoring it. The guard no
/// longer tracks the one they have now, such as one an administrator renamed and kept.
fn describe_forgotten_wan_slas(
    forgotten: &BTreeMap<String, String>,
    slas: &[WanSla],
    networks: &[WNetwork],
) -> Vec<String> {
    let name = |id: &str| match slas.iter().find(|sla| sla.id == id) {
        _ if id.is_empty() => "UniFi's default".to_string(),
        Some(sla) => format!("{:?}", sla.name),
        None => format!("one that UniFi no longer has ({id})"),
    };
    networks
        .iter()
        .filter_map(|wan| {
            let (now, before) = (wan.wan_sla.as_deref().unwrap_or(""), forgotten.get(wan.id.as_live())?);
            (now != before).then(|| {
                format!(
                    "WAN {:?} has another WAN SLA, {}, than before the guard. The guard no longer restores the \
                     earlier one, {}",
                    wan.name,
                    name(now),
                    name(before)
                )
            })
        })
        .collect()
}

pub fn unprovision_unifi(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    restore_ntp: bool,
    state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let mut ledger = load_unifi_ledger(state_path)?;
    ensure_ledger_controller_matches(&ledger, cfg)?;
    crate::new_ids::take_over(site, client, &mut ledger, state_path)?;
    let to_delete = ledger.resources_in_delete_order();

    let has_nat = to_delete.iter().any(|r| r.kind == ResourceKind::NatRule);
    let has_groups = to_delete.iter().any(|r| r.kind == ResourceKind::FirewallGroup);
    let has_slas = to_delete.iter().any(|r| r.kind == ResourceKind::WanSla);

    // Recorded targets and groups need the list too: a rule that uses one may be left that the
    // ledger does not track.
    let (nat_names, groups_in_use) = if has_nat || has_groups || !ledger.backstop_snat_targets.is_empty() {
        let ep = nat_path(site, None);
        let resp = client.request("GET", &ep, None)?;
        let nat_list = expect_json_array(&resp, &ep)?;
        let nat_names: BTreeMap<String, Option<String>> = nat_list
            .iter()
            .filter_map(|r| {
                Some((
                    r.get("_id")?.as_str()?.to_string(),
                    r.get("description")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                ))
            })
            .collect();
        let deleted: BTreeSet<&str> = to_delete
            .iter()
            .filter(|r| r.kind == ResourceKind::NatRule)
            .filter(|r| nat_rule_renamed_to(&nat_names, r, cfg).is_none())
            .map(|r| r.unifi_id.as_str())
            .collect();
        // Before the ledger stops tracking anything, which is what held the exemption until now.
        if let Some(path) = state_path {
            note_untracked_snat_rules(cfg, path, nat_list, |id| deleted.contains(id))?;
        }
        let in_use = groups_in_use(nat_list, |id| deleted.contains(id));
        (nat_names, in_use)
    } else {
        (BTreeMap::new(), BTreeSet::new())
    };
    let group_names: BTreeMap<String, String> = if has_groups {
        list_firewall_groups(site, client)?
            .into_iter()
            .map(|g| (g.id, g.name))
            .collect()
    } else {
        BTreeMap::new()
    };
    let (slas, networks) = if has_slas || !ledger.prior.wan_slas.is_empty() {
        (
            list_wan_slas(site, client)?,
            list::<WNetwork>(client, &networks_path(site, None))?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let snap = UnprovisionSnapshot {
        nat_names,
        group_names,
        groups_in_use,
        slas,
        networks,
    };

    let mut deleted_nat = 0_usize;
    for res in &to_delete {
        deleted_nat += unprovision_one_resource(cfg, res, &snap, client, &mut ledger)?;
        save_unifi_ledger(state_path, &ledger)?;
    }
    println!("Deleted {deleted_nat} tracked UniFi SNAT rules.");
    ledger.nat_rules_unfinished = false;

    // What is left belongs to WANs that no longer use an SLA of the guard's.
    if !ledger.resources.iter().any(|r| r.kind == ResourceKind::WanSla) {
        let forgotten = std::mem::take(&mut ledger.prior.wan_slas);
        for note in describe_forgotten_wan_slas(&forgotten, &snap.slas, &snap.networks) {
            eprintln!("WARNING: {note}");
        }
    }

    if restore_ntp {
        if let Some(prior) = &ledger.prior.ntp {
            let body = json!(prior);
            let guards = read_ntp(site, client)?.is_some_and(|now| ledger.prior.ntp_written.contains(&now));
            if guards {
                let _ = client.request("PUT", &settings_path(site, Some("ntp")), Some(&body))?;
                println!("Restored UniFi NTP setting: {body}.");
            } else {
                println!("The UniFi NTP setting was changed since the guard set it; leaving it unchanged.");
            }
            ledger.prior.ntp = None;
            ledger.prior.ntp_written.clear();
        } else {
            println!("No saved prior UniFi NTP setting to restore; leaving UniFi NTP unchanged.");
        }
    }

    save_unifi_ledger(state_path, &ledger)?;

    // Pass 2: warn about any untracked PicketGuard resources left on the controller (never auto-delete).
    match scan_untracked_unifi_resources(cfg, client, &ledger) {
        Ok(untracked) => warn_untracked_unifi_resources(&untracked),
        Err(err) => eprintln!("WARNING: Pass 2 untracked UniFi resource scan failed: {err:#}"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use picket_unifi::testkit::{Site, State};

    use super::*;
    use crate::check::settle_backstop_snat_with;
    use crate::config::parse_config_str;
    use crate::iptables::{
        BackstopSnatGaps, DisabledBackstopNat, TableDump, evaluate_nat_removal_guard,
        forget_converged_snat_targets, parse_table_save, plan_disabled_backstop_nat,
        retained_active_snat_targets,
    };
    use crate::state::{ControllerLock, acquire_controller_lock, try_acquire_controller_lock};

    /// UniFi takes the first rule that matches, so an allow rule after any block rule does nothing.
    #[test]
    fn allow_rules_count_only_before_every_block_rule() {
        let allow =
            |index: i64| json!({"_id": format!("allow-{index}"), "exclude": true, "rule_index": index});
        let block = |index: i64| json!({"_id": format!("block-{index}"), "rule_index": index});
        for (rules, foreign, first) in [
            (vec![], None, true),
            (vec![allow(5)], None, true),
            (vec![block(5)], Some(1), true),
            (vec![allow(1), allow(2), block(3)], None, true),
            (vec![allow(1), allow(4), block(3)], None, false),
            (vec![allow(1), allow(2), block(3)], Some(4), true),
            (vec![allow(1), allow(3), block(4)], Some(2), false),
            (vec![allow(2)], Some(2), false),
        ] {
            let managed: Vec<&Value> = rules.iter().collect();
            assert_eq!(
                allows_come_first(&managed, foreign),
                first,
                "{rules:?} {foreign:?}"
            );
        }

        let mut ledger = StateLedger::new(ManagedOwner::Guard);
        for id in ["allow-1", "allow-3", "block-2"] {
            ledger.record_resource(TrackedResource {
                logical_key: format!("nat:{id}"),
                kind: ResourceKind::NatRule,
                unifi_id: id.into(),
                name: None,
                site: None,
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
        }
        let rules = [allow(1), block(2), allow(3), allow(0)];
        let managed: Vec<&Value> = rules.iter().collect();
        let kept =
            |foreign| -> Vec<String> { allows_to_keep(&managed, foreign, &ledger).into_keys().collect() };
        assert!(kept(None).is_empty());
        assert_eq!(kept(Some(3)), ["nat:allow-1"]);
        assert_eq!(kept(Some(4)), ["nat:allow-1", "nat:allow-3"]);
    }

    /// The shared fake controller, with the one site the guard manages.
    struct FakeUnifi(State);

    impl FakeUnifi {
        fn new(networks: Vec<Value>, nat_rules: Vec<Value>) -> Self {
            Self(State::new(vec![Site {
                name: "default".into(),
                networks,
                nat: Some(nat_rules),
                settings: vec![
                    json!({"key": "mgmt", "led_enabled": true}),
                    json!({
                        "_id": "ntp-1",
                        "key": "ntp",
                        "setting_preference": "auto",
                        "ntp_server_1": "0.ubnt.pool.ntp.org",
                        "ntp_server_2": "1.ubnt.pool.ntp.org",
                        "ntp_server_3": "",
                        "ntp_server_4": "",
                    }),
                ],
                ..Site::default()
            }]))
        }

        fn nat_rules(&self) -> &[Value] {
            self.nat.as_deref().unwrap()
        }

        fn ntp(&self) -> &Value {
            &self.settings[1]
        }
    }

    impl std::ops::Deref for FakeUnifi {
        type Target = Site;
        fn deref(&self) -> &Site {
            &self.0.sites[0]
        }
    }

    impl std::ops::DerefMut for FakeUnifi {
        fn deref_mut(&mut self) -> &mut Site {
            &mut self.0.sites[0]
        }
    }

    impl UnifiTransport for FakeUnifi {
        fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            let (status, reply) = self.0.call(&method.parse()?, path, body);
            if !(200..300).contains(&status) {
                return Err(UnifiHttpError {
                    method: method.to_string(),
                    path: path.to_string(),
                    status,
                    body: reply.map_or_else(String::new, |v| v.to_string()),
                }
                .into());
            }
            Ok(reply.unwrap_or_default())
        }
    }

    /// Whether `remove`, `uninstall` or `apply` with the backstop disabled may remove
    /// PICKET-EGRESS-NAT now, deciding under the controller lock as they do. `kernel_snat` says
    /// whether the IPv4 *nat table SNATs to the configured target.
    fn nat_removal_allowed(state_path: &Path, kernel_snat: bool) -> bool {
        let bh = parse_config_str("{}").unwrap().backstop.blackhole_ipv4;
        let rule = format!("-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -j SNAT --to-source {bh}\n");
        let save = format!(
            "*nat\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_POSTROUTING_USER_HOOK - [0:0]\n{}COMMIT\n",
            if kernel_snat { rule.as_str() } else { "" }
        );
        let dump = parse_table_save(&save, "nat", Some("POSTROUTING")).unwrap();
        let _lock = acquire_controller_lock(state_path).unwrap();
        retained_active_snat_targets(bh, state_path, &dump)
            .unwrap()
            .is_empty()
    }

    /// Starts a removal decision on another thread; it waits while this thread holds the
    /// controller lock.
    fn spawn_nat_removal(state_path: &Path) -> std::thread::JoinHandle<bool> {
        let state_path = state_path.to_path_buf();
        std::thread::spawn(move || nat_removal_allowed(&state_path, false))
    }

    fn backstop_fixture() -> (FakeUnifi, [Ipv4Addr; 2]) {
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "LAN", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 1)];
        (FakeUnifi::new(ncs, vec![]), local_ips)
    }

    const WAN: &str = "0000000000000000000000a1";
    const WAN2: &str = "0000000000000000000000a2";
    const ADMINS_SLA: &str = "0000000000000000000000b2";

    /// A provisioned guard on Network 10, whose WAN had an SLA of the administrator's, and the update to 11.
    fn updated_to_network_11(cfg: &GuardConfig, state_path: &Path) -> (FakeUnifi, [Ipv4Addr; 2]) {
        let (mut fake, local_ips) = backstop_fixture();
        fake.networks[0]["_id"] = WAN.into();
        fake.networks[1]["_id"] = "0000000000000000000000c3".into();
        fake.networks[0]["wan_sla"] = ADMINS_SLA.into();
        fake.wan_slas = vec![json!({
            "_id": ADMINS_SLA, "name": "Ours", "monitor_health_type": "ALL",
            "monitors": [{"type": "ICMP", "target": "192.0.2.53", "interval": 5, "time_period": 30,
                          "alert": {"threshold_policy": "any", "loss_threshold": 20}}],
        })];
        fake.id = "000000000000000000000051".into();
        provision_unifi(cfg, &mut fake, ready_opts(), &local_ips, Some(state_path)).unwrap();
        fake.to_network_11();
        (fake, local_ips)
    }

    fn held(fake: &FakeUnifi) -> Value {
        json!([
            fake.networks,
            fake.nat_rules(),
            fake.firewall_groups,
            fake.wan_slas
        ])
    }

    /// After the update to UniFi Network 11 the guard still knows what it made: provisioning finds all in place,
    /// nothing of it counts as left over, and removing the guard takes it out and gives the WAN the
    /// administrator's SLA back (#2847).
    #[test]
    fn the_guard_keeps_what_it_made_under_new_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, local_ips) = updated_to_network_11(&cfg, &state_path);
        // The administrator changed their own SLA meanwhile.
        fake.wan_slas[0]["monitors"][0]["target"] = "192.0.2.54".into();
        let before = held(&fake);

        let mut ledger = load_unifi_ledger(Some(&state_path)).unwrap();
        let old = ledger.clone();
        crate::new_ids::take_over("default", &mut fake, &mut ledger, None).unwrap();
        assert!(
            scan_untracked_unifi_resources(&cfg, &mut fake, &ledger)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            load_unifi_ledger(Some(&state_path)).unwrap(),
            old,
            "a dry run saves nothing"
        );

        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(held(&fake), before);
        let now = load_unifi_ledger(Some(&state_path)).unwrap();
        assert_eq!(now.resources.len(), old.resources.len());
        assert!(now.resources.iter().all(|r| is_new_id(&r.unifi_id)), "{now:?}");
        assert_eq!(
            now.contents.len(),
            now.resources.len() + 1,
            "the administrator's SLA too"
        );

        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert!(fake.nat_rules().is_empty() && fake.firewall_groups.is_empty());
        assert_eq!(fake.wan_slas.len(), 1);
        assert_eq!(fake.networks[0]["wan_sla"], fake.wan_slas[0]["_id"]);
        assert_eq!(fake.wan_slas[0]["name"], "Ours");
    }

    /// What only looks like the guard's isn't taken over: one of its name that holds something else, and two
    /// that hold the same.
    #[test]
    fn a_look_alike_isnt_taken_over() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, _) = updated_to_network_11(&cfg, &state_path);
        let ours = fake
            .wan_slas
            .iter()
            .position(|s| s["name"] == cfg.backstop.wan_sla_name.as_str())
            .unwrap();
        fake.wan_slas[ours]["monitors"][0]["target"] = "192.0.2.99".into();
        let mut copy = fake.nat_rules()[0].clone();
        copy["_id"] = "00000000-0000-4000-8000-000000000001".into();
        copy["rule_index"] = json!(90);
        fake.nat.as_mut().unwrap().push(copy);
        let before = held(&fake);

        let mut ledger = load_unifi_ledger(Some(&state_path)).unwrap();
        assert!(gateway_group_problem(&cfg, &mut fake, &ledger).unwrap().is_some());
        crate::new_ids::take_over("default", &mut fake, &mut ledger, Some(&state_path)).unwrap();
        assert_eq!(held(&fake), before);
        assert_eq!(gateway_group_problem(&cfg, &mut fake, &ledger).unwrap(), None);
        let old: Vec<ResourceKind> = ledger
            .resources
            .iter()
            .filter(|r| is_old_id(&r.unifi_id))
            .map(|r| r.kind)
            .collect();
        assert_eq!(old.len(), 2, "{ledger:?}");
        assert!(old.contains(&ResourceKind::WanSla) && old.contains(&ResourceKind::NatRule));
    }

    /// An answer lacks the WAN's old id, or every network's: the guard's rules can't be told for certain, so provisioning
    /// makes no second set. It goes on with a whole answer, or once a person has removed the first set.
    #[test]
    fn provisioning_waits_while_its_own_objects_are_unclear() {
        for (every_network, removed) in [(false, false), (true, false), (false, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let state_path = tmp.path().join("unifi-state.json");
            let cfg = parse_config_str("{}").unwrap();
            let (mut fake, local_ips) = updated_to_network_11(&cfg, &state_path);
            let whole = fake.networks.clone();
            let unnamed = if every_network { whole.len() } else { 1 };
            for n in &mut fake.networks[..unnamed] {
                n.as_object_mut().unwrap().remove("legacy_id");
            }
            let before = held(&fake);
            let provision =
                |fake: &mut FakeUnifi, opts| provision_unifi(&cfg, fake, opts, &local_ips, Some(&state_path));
            let refused = provision(&mut fake, ready_opts()).unwrap_err().to_string();
            assert!(refused.contains("cleanup-orphans --unifi"), "{refused}");
            assert_eq!(held(&fake), before);
            // A dry run still shows what it would write.
            let dry_run = ProvisionOptions {
                dry_run: true,
                ..ready_opts()
            };
            provision(&mut fake, dry_run).unwrap();
            assert_eq!(held(&fake), before);

            let rules = fake.nat_rules().len();
            if removed {
                let ledger = load_unifi_ledger(Some(&state_path)).unwrap();
                cleanup_untracked_unifi_resources(&cfg, &mut fake, &ledger, false).unwrap();
                assert!(fake.nat_rules().is_empty());
            } else {
                fake.networks = whole;
            }
            provision(&mut fake, ready_opts()).unwrap();
            assert_eq!(fake.nat_rules().len(), rules);
            let ledger = load_unifi_ledger(Some(&state_path)).unwrap();
            assert_eq!(
                scan_untracked_unifi_resources(&cfg, &mut fake, &ledger).unwrap(),
                []
            );
        }
    }

    /// The first look at the group of gateway addresses after the update brings it up to date as well.
    #[test]
    fn the_gateway_group_follows_an_address_right_after_the_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, mut local_ips) = updated_to_network_11(&cfg, &state_path);
        let rules = fake.nat_rules().to_vec();
        local_ips[0] = Ipv4Addr::new(203, 0, 113, 77);
        let synced = sync_gateway_ip_group(&cfg, &mut fake, &local_ips, Some(&state_path)).unwrap();
        assert_eq!(synced, GroupSyncOutcome::Updated);
        let group = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "PicketGuard:Gateway IPs")
            .unwrap();
        assert!(
            group["group_members"]
                .as_array()
                .unwrap()
                .contains(&json!("203.0.113.77")),
            "{group}"
        );
        assert_eq!(fake.nat_rules(), rules);

        // Without the group, or once somebody took it over, a check fails. Before the guard has made anything, there is nothing to miss.
        let ledger = load_unifi_ledger(Some(&state_path)).unwrap();
        assert_eq!(gateway_group_problem(&cfg, &mut fake, &ledger).unwrap(), None);
        let gateway_ips = |g: &&mut Value| g["name"] == "PicketGuard:Gateway IPs";
        fake.firewall_groups.iter_mut().find(gateway_ips).unwrap()["name"] = "Mine".into();
        assert!(gateway_group_problem(&cfg, &mut fake, &ledger).unwrap().is_some());
        fake.firewall_groups.clear();
        assert!(gateway_group_problem(&cfg, &mut fake, &ledger).unwrap().is_some());
        let none = StateLedger::new(ManagedOwner::Guard);
        assert_eq!(gateway_group_problem(&cfg, &mut fake, &none).unwrap(), None);
    }

    #[test]
    fn nat_removal_waits_for_provisioning_and_counts_rules_not_yet_in_kernel() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, local_ips) = backstop_fixture();

        // A removal asks while provisioning holds the lock. It decides once provisioning is
        // done, when the controller has the rules but UniFi has not loaded them into the kernel.
        let provisioning = acquire_controller_lock(&state_path).unwrap();
        let removal = spawn_nat_removal(&state_path);
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert!(!fake.nat_rules().is_empty());
        drop(provisioning);
        assert!(!removal.join().unwrap());

        // Disabling the backstop: a provisioning pass deletes the rules while `apply` waits.
        // The exemption stays until UniFi has taken them out of the kernel too.
        let disabled = parse_config_str(r#"{"backstop":{"enabled":false}}"#).unwrap();
        let provisioning = acquire_controller_lock(&state_path).unwrap();
        let removal = spawn_nat_removal(&state_path);
        provision_unifi(&disabled, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert!(fake.nat_rules().is_empty());
        drop(provisioning);
        assert!(removal.join().unwrap());
        assert!(!nat_removal_allowed(&state_path, true));
    }

    #[test]
    fn nat_removal_after_failed_provisioning_keeps_exemption_until_unprovisioned() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, local_ips) = backstop_fixture();

        // The pass fails after creating the firewall groups. The lock is released with them
        // recorded, and a removal keeps the exemption.
        fake.0.refuse_nat_create = true;
        let lock = acquire_controller_lock(&state_path).unwrap();
        assert!(provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).is_err());
        drop(lock);
        assert!(fake.nat_rules().is_empty());
        assert!(!fake.firewall_groups.is_empty());
        assert!(!nat_removal_allowed(&state_path, false));

        // The next pass completes from there.
        let lock = acquire_controller_lock(&state_path).unwrap();
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        drop(lock);
        assert!(!fake.nat_rules().is_empty());
        assert!(!nat_removal_allowed(&state_path, false));

        // After unprovisioning, the exemption may go once the kernel has dropped the rules.
        let lock = acquire_controller_lock(&state_path).unwrap();
        unprovision_unifi(&cfg, &mut fake, false, Some(&state_path)).unwrap();
        drop(lock);
        assert!(!nat_removal_allowed(&state_path, true));
        assert!(nat_removal_allowed(&state_path, false));
    }

    /// Loses the controller's reply to the next create of a translating (Block GW) rule, not of the
    /// exclusions created before it.
    struct LosesSnatReply<'a>(&'a mut FakeUnifi);

    impl UnifiTransport for LosesSnatReply<'_> {
        fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            if method == "POST" && body.is_some_and(|b| b["type"] == "SNAT") {
                self.0.0.lose_nat_create = true;
            }
            self.0.request(method, path, body)
        }
    }

    /// Kernel IPv4 `*nat` with a UniFi SNAT rule to each of `targets`.
    fn kernel_nat(targets: &[Ipv4Addr]) -> TableDump {
        let rules: String = targets
            .iter()
            .map(|t| format!("-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -j SNAT --to-source {t}\n"))
            .collect();
        let save =
            format!("*nat\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_POSTROUTING_USER_HOOK - [0:0]\n{rules}COMMIT\n");
        parse_table_save(&save, "nat", Some("POSTROUTING")).unwrap()
    }

    /// Answers every request with one HTTP error.
    struct Refusing(u16, &'static str);

    impl UnifiTransport for Refusing {
        fn request(&mut self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            Err(UnifiHttpError {
                method: method.into(),
                path: path.into(),
                status: self.0,
                body: self.1.into(),
            }
            .into())
        }
    }

    /// Only an answer that says the resource is gone counts as one deleted before: after any other the
    /// resource is still there, and the ledger must go on tracking it.
    #[test]
    fn a_refused_deletion_is_not_taken_for_an_absent_resource() {
        let nat = |status, body| delete_nat_rule_by_id(&mut Refusing(status, body), "default", "a1");
        let group = |status, body| delete_firewall_group_by_id(&mut Refusing(status, body), "default", "a1");
        let sla = |status, body| delete_wan_sla_by_id(&mut Refusing(status, body), "default", "a1");
        let invalid = r#"{"meta":{"rc":"error","msg":"api.err.IdInvalid"}}"#;
        assert!(!nat(404, "").unwrap());
        assert!(!group(404, "").unwrap());
        assert!(!sla(404, "").unwrap());
        // The controller's answer for a group that is gone.
        assert!(!group(400, invalid).unwrap());
        for (status, body) in [
            (
                400,
                r#"{"meta":{"rc":"error","msg":"api.err.FirewallGroupInUse"}}"#,
            ),
            (401, ""),
            (500, ""),
            (500, invalid),
        ] {
            nat(status, body).unwrap_err();
            group(status, body).unwrap_err();
            sla(status, body).unwrap_err();
        }
        nat(400, invalid).unwrap_err();
        sla(400, invalid).unwrap_err();
    }

    /// The SNAT backstop applies only to the gateway's own addresses: all of them, and no others.
    #[test]
    fn the_gateways_addresses_are_told_from_other_values() {
        let gateway = |subnet: &str| {
            extract_gateway_ipv4_from_subnet(&WNetwork {
                ip_subnet: Some(subnet.into()),
                ..Default::default()
            })
        };
        for (subnet, ip) in [
            ("192.0.2.1/24", [192, 0, 2, 1]),
            ("192.0.2.129/25", [192, 0, 2, 129]),
            ("192.0.2.5/30", [192, 0, 2, 5]),
            ("192.0.2.4/31", [192, 0, 2, 4]),
            ("192.0.2.4/32", [192, 0, 2, 4]),
        ] {
            assert_eq!(gateway(subnet), Some(Ipv4Addr::from(ip)), "{subnet}");
        }
        for subnet in [
            "192.0.2.0/24",
            "192.0.2.128/25",
            "192.0.2.4/30",
            "192.0.2.1/33",
            "127.0.0.1/8",
            "169.254.1.1/16",
            "0.0.0.0/32",
            "224.0.0.1/24",
            "192.0.2.1",
        ] {
            assert_eq!(gateway(subnet), None, "{subnet}");
        }

        let target = Ipv4Addr::new(192, 0, 2, 200);
        let cfg = cfg_with_target(target);
        let network = |purpose: &str, enabled, subnet: &str| WNetwork {
            id: picket_unifi::api::LiveId(subnet.into()),
            purpose: purpose.into(),
            enabled,
            ip_subnet: Some(subnet.into()),
            ..Default::default()
        };
        let networks = [
            network("wan", None, "203.0.113.7/24"),
            network("corporate", None, "192.0.2.1/24"),
            network("corporate", Some(false), "198.51.100.1/24"),
        ];
        let local = [
            "192.0.2.129",
            "192.0.2.200",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
        ]
        .map(|a| a.parse().unwrap());
        let selected = select_wans_and_gateway_ips(&cfg, &networks, &local).unwrap();
        assert_eq!(
            selected.gateway_ips,
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 129)]
        );
    }

    fn cfg_with_target(target: Ipv4Addr) -> GuardConfig {
        parse_config_str(&format!(r#"{{"backstop":{{"blackhole_ipv4":"{target}"}}}}"#)).unwrap()
    }

    /// The live rules the ledger does not track.
    fn untracked_rules(fake: &FakeUnifi, state_path: &Path) -> Vec<Value> {
        let ledger = load_ledger(state_path).unwrap();
        fake.nat_rules()
            .iter()
            .filter(|r| {
                let id = r["_id"].as_str().unwrap();
                ledger.find_resource_by_id(ResourceKind::NatRule, id).is_none()
            })
            .cloned()
            .collect()
    }

    fn group_names(fake: &FakeUnifi) -> Vec<&str> {
        fake.firewall_groups
            .iter()
            .map(|g| g["name"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn nat_removal_keeps_exemption_when_a_nat_create_reply_is_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let target_a = Ipv4Addr::new(192, 0, 2, 1);
        let target_b = Ipv4Addr::new(192, 0, 2, 2);
        let (cfg_a, cfg_b) = (cfg_with_target(target_a), cfg_with_target(target_b));
        let (mut fake, local_ips) = backstop_fixture();
        let recorded = || load_ledger(&state_path).unwrap().backstop_snat_targets;
        // What `remove` and `uninstall`, and `apply` with the backstop disabled, decide with A
        // configured and a kernel that SNATs to `loaded`: the targets they keep the exemption for.
        let kept_for = |loaded: &[Ipv4Addr]| {
            let in_use = retained_active_snat_targets(target_a, &state_path, &kernel_nat(loaded)).unwrap();
            let (refused, _) = evaluate_nat_removal_guard(Ok(in_use.clone()), false);
            assert_eq!(refused, !in_use.is_empty());
            let plan = plan_disabled_backstop_nat(target_a, &state_path, Ok(kernel_nat(loaded)));
            if in_use.is_empty() {
                assert!(matches!(plan, DisabledBackstopNat::Remove(_)));
            } else {
                assert_eq!(plan, DisabledBackstopNat::Keep(in_use.clone()));
            }
            in_use
        };
        let lock = acquire_controller_lock(&state_path).unwrap();

        provision_unifi(&cfg_a, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert!(untracked_rules(&fake, &state_path).is_empty());

        // The controller made the translating rule to B but its reply was lost, so the ledger lacks
        // that rule alone.
        let mut lossy = LosesSnatReply(&mut fake);
        assert!(provision_unifi(&cfg_b, &mut lossy, ready_opts(), &local_ips, Some(&state_path)).is_err());
        let lost = untracked_rules(&fake, &state_path);
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0]["type"], "SNAT");
        assert_eq!(lost[0]["ip_address"], target_b.to_string());
        assert_eq!(recorded(), BTreeSet::from([target_a, target_b]));

        // Back to A, which the kernel covers completely while it does not show the rule to B yet:
        // that rule is neither adopted nor deleted, and B stays recorded.
        provision_unifi(&cfg_a, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        settle_backstop_snat_with(&state_path, target_a, BackstopSnatGaps::default, |replaced| {
            let kernel = kernel_nat(&[target_a]);
            forget_converged_snat_targets(&lock, &state_path, replaced, &kernel, Some(target_a))
        });
        assert_eq!(untracked_rules(&fake, &state_path), lost);
        assert_eq!(recorded(), BTreeSet::from([target_a, target_b]));

        // Unprovisioning removes everything tracked but the firewall group the rule to B names. A is
        // forgotten once the kernel drops it. B is not, whether or not the kernel has its rule by then.
        unprovision_unifi(&cfg_a, &mut fake, true, Some(&state_path)).unwrap();
        assert!(load_ledger(&state_path).unwrap().resources.is_empty());
        assert_eq!(group_names(&fake), ["PicketGuard:Gateway IPs"]);
        assert_eq!(fake.nat_rules(), lost);
        let both = BTreeSet::from([target_a, target_b]);
        forget_converged_snat_targets(&lock, &state_path, &both, &kernel_nat(&[]), None).unwrap();
        assert_eq!(recorded(), BTreeSet::from([target_b]));
        assert_eq!(kept_for(&[]), BTreeSet::from([target_b]));
        assert_eq!(kept_for(&[target_b]), BTreeSet::from([target_b]));

        // Another site's rules say nothing about the rule to B, so every command that reads them
        // refuses instead of taking it for gone.
        let mut other_site = cfg_a.clone();
        other_site.backstop.site = "branch".to_string();
        let (mut empty, _) = backstop_fixture();
        empty.name = "branch".into();
        let err = unprovision_unifi(&other_site, &mut empty, true, Some(&state_path)).unwrap_err();
        assert!(format!("{err:#}").contains("belongs to site"), "{err:#}");
        let provisioned = provision_unifi(
            &other_site,
            &mut empty,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        );
        assert!(provisioned.is_err());
        assert_eq!(kept_for(&[]), BTreeSet::from([target_b]));

        // The operator cleans up. The kernel rule alone holds the exemption until it is gone too.
        let ledger = load_ledger(&state_path).unwrap();
        let cleaned = cleanup_untracked_unifi_resources(&cfg_a, &mut fake, &ledger, false).unwrap();
        assert_eq!(cleaned.len(), 2);
        assert!(fake.firewall_groups.is_empty());
        refresh_untracked_snat_targets(&cfg_a, &mut fake, &ledger, &state_path).unwrap();
        assert!(fake.nat_rules().is_empty());
        assert_eq!(kept_for(&[target_b]), BTreeSet::from([target_b]));
        assert!(kept_for(&[]).is_empty());
        forget_converged_snat_targets(&lock, &state_path, &both, &kernel_nat(&[]), None).unwrap();
        assert!(!state_path.try_exists().unwrap());
    }

    #[test]
    fn rule_an_administrator_took_over_holds_its_target_until_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let target = Ipv4Addr::new(192, 0, 2, 1);
        let cfg = cfg_with_target(target);
        let (mut fake, local_ips) = backstop_fixture();
        let lock = acquire_controller_lock(&state_path).unwrap();
        let forget = || {
            let recorded = BTreeSet::from([target]);
            forget_converged_snat_targets(&lock, &state_path, &recorded, &kernel_nat(&[]), None).unwrap();
            load_ledger(&state_path).unwrap().backstop_snat_targets
        };
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();

        // Unprovisioning leaves a renamed rule on the controller with the group it names, and stops
        // tracking both. The other groups go.
        for rule in fake.nat.as_mut().unwrap() {
            if rule["type"] == "SNAT" {
                rule["description"] = json!("Administrator's rule");
            }
        }
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules().len(), 1);
        assert_eq!(group_names(&fake), ["PicketGuard:Gateway IPs"]);
        assert!(load_ledger(&state_path).unwrap().resources.is_empty());
        assert_eq!(forget(), BTreeSet::from([target]));
        // The orphan clean-up leaves the group alone too while the rule names it.
        let ledger = load_ledger(&state_path).unwrap();
        assert!(
            cleanup_untracked_unifi_resources(&cfg, &mut fake, &ledger, false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(group_names(&fake), ["PicketGuard:Gateway IPs"]);

        // Disabled, it translates nothing. The next run sees that, though it has nothing to delete.
        fake.nat.as_mut().unwrap()[0]["enabled"] = json!(false);
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules().len(), 1);
        assert!(forget().is_empty());

        // Provisioning again needs the group's name, which the administrator can free by renaming it.
        let provision =
            |fake: &mut FakeUnifi| provision_unifi(&cfg, fake, ready_opts(), &local_ips, Some(&state_path));
        let err = provision(&mut fake).unwrap_err();
        assert!(format!("{err:#}").contains("rename it in UniFi"), "{err:#}");
        fake.firewall_groups[0]["name"] = json!("Administrator's group");
        provision(&mut fake).unwrap();
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(group_names(&fake), ["Administrator's group"]);

        // Once no rule names it, the clean-up takes a group with the guard's name.
        fake.firewall_groups[0]["name"] = json!("PicketGuard:Gateway IPs");
        fake.nat.as_mut().unwrap().clear();
        let ledger = load_ledger(&state_path).unwrap();
        cleanup_untracked_unifi_resources(&cfg, &mut fake, &ledger, false).unwrap();
        assert!(fake.firewall_groups.is_empty());
    }

    /// A run that failed after the NAT rules left only groups in the ledger. The next run still
    /// has to see which of them a rule names, as its source or its destination.
    #[test]
    fn unprovision_with_only_groups_tracked_keeps_the_ones_a_rule_names() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, local_ips) = backstop_fixture();
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        crate::state::update_ledger(&state_path, |ledger| {
            ledger.resources.retain(|r| r.kind == ResourceKind::FirewallGroup);
            ledger.backstop_snat_targets.clear();
            Ok(())
        })
        .unwrap();
        let group = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "PicketGuard:NTP Servers")
            .unwrap()["_id"]
            .clone();
        *fake.nat.as_mut().unwrap() = vec![json!({
            "_id": "admin-rule",
            "description": "Administrator's rule",
            "source_filter": {"filter_type": "NONE"},
            "destination_filter": {"filter_type": "FIREWALL_GROUPS", "firewall_group_ids": [group]},
        })];

        unprovision_unifi(&cfg, &mut fake, false, Some(&state_path)).unwrap();
        assert_eq!(group_names(&fake), ["PicketGuard:NTP Servers"]);
        assert_eq!(fake.nat_rules().len(), 1);
    }

    #[test]
    fn only_a_rule_translating_to_the_exact_target_counts() {
        let target = Ipv4Addr::new(192, 0, 2, 1);
        let snat = |source: &str| json!({"type": "SNAT", "enabled": true, "ip_address": source});
        assert!(nat_rule_snats_to(&snat("192.0.2.1"), target));
        assert!(nat_rule_snats_to(&snat("192.0.2.1-192.0.2.4"), target));
        assert!(!nat_rule_snats_to(&snat("192.0.2.10"), target));
        for other in [
            json!({"type": "DNAT", "enabled": true, "ip_address": "192.0.2.1"}),
            json!({"type": "MASQUERADE", "enabled": true}),
            json!({"type": "SNAT", "enabled": true, "exclude": true, "ip_address": "192.0.2.1"}),
            json!({"type": "SNAT", "enabled": false, "ip_address": "192.0.2.1"}),
        ] {
            assert!(!nat_rule_snats_to(&other, target), "{other}");
        }
    }

    fn ready_opts() -> ProvisionOptions {
        ProvisionOptions {
            dry_run: false,
            prep_only: false,
            force: false,
            nat_exemption_ready: true,
            force_recreate: false,
        }
    }

    #[test]
    fn backstop_wans_counts_each_unreleased_block_gw_wan_once() {
        let nat_rule = |key: &str, id: &str, released: bool| TrackedResource {
            logical_key: key.to_string(),
            kind: ResourceKind::NatRule,
            unifi_id: id.to_string(),
            name: None,
            site: Some("default".to_string()),
            marker: None,
            released,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        };
        let mut ledger = StateLedger::new(ManagedOwner::Guard);
        assert_eq!(backstop_wans(&ledger).expected, 0);

        ledger.resources = vec![
            nat_rule("nat:block_gw:wan1", "rule-1", false),
            // A duplicate id for the same WAN counts once.
            nat_rule("nat:block_gw:wan1", "rule-2", false),
            // Released rules and other NAT rules do not count.
            nat_rule("nat:block_gw:wan2", "rule-3", true),
            nat_rule("nat:allow_sla:wan2", "rule-4", false),
        ];
        assert_eq!(backstop_wans(&ledger).expected, 1);

        ledger
            .resources
            .push(nat_rule("nat:block_gw:wan2", "rule-5", false));
        assert_eq!(backstop_wans(&ledger).expected, 2);
    }

    #[test]
    fn provision_is_idempotent_preserves_user_rules_and_restores_prior_state() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");

        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "prior-sla"}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let user_rule = json!({
            "_id": "user-nat-1",
            "type": "SNAT",
            "enabled": true,
            "description": "Existing User Rule",
            "rule_index": 1,
            "ip_address": "198.51.100.50",
            "protocol": "all",
            "logging": false,
            "exclude": false,
            "ip_version": "IPV4",
            "out_interface": "wan-1",
            "source_filter": {"filter_type": "NONE"},
            "destination_filter": {"filter_type": "NONE"},
        });
        let mut fake = FakeUnifi::new(ncs, vec![user_rule]);
        fake.wan_slas
            .push(json!({"_id": "prior-sla", "name": "Existing SLA"}));
        fake.settings[1] = json!({
            "_id": "ntp-1",
            "key": "ntp",
            "setting_preference": "manual",
            "ntp_server_1": "203.0.113.123",
            "ntp_server_2": "",
            "ntp_server_3": "",
            "ntp_server_4": "",
        });

        let local_ips = [Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(198, 51, 100, 1)];

        // Must refuse SNAT provisioning when PICKET-EGRESS-NAT is not active
        let unready = ProvisionOptions {
            nat_exemption_ready: false,
            ..ready_opts()
        };
        assert!(provision_unifi(&cfg, &mut fake, unready, &local_ips, Some(&state_path)).is_err());
        // The refusal comes before any change.
        assert_eq!(fake.wan_slas.len(), 1);
        assert_eq!(fake.ntp()["ntp_server_1"], "203.0.113.123");
        assert!(!state_path.try_exists().unwrap());

        // Prep-only succeeds without NAT exemption and configures SLA + NTP
        let prep = ProvisionOptions {
            prep_only: true,
            nat_exemption_ready: false,
            ..ready_opts()
        };
        provision_unifi(&cfg, &mut fake, prep, &local_ips, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules().len(), 1);
        assert_eq!(fake.wan_slas.len(), 2);
        assert_eq!(fake.ntp()["ntp_server_1"], "162.159.200.1");

        // Full provision succeeds once PICKET-EGRESS-NAT is armed:
        // 4 managed firewall groups and 3 managed NAT rules + 1 user rule = 4.
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(fake.firewall_groups.len(), 4);
        assert!(
            fake.firewall_groups
                .iter()
                .all(|g| g["name"].as_str().unwrap().chars().count() <= MAX_UNIFI_NAME_LEN)
        );
        assert_eq!(fake.nat_rules().len(), 4);
        assert_eq!(fake.nat_rules()[0]["_id"], "user-nat-1");
        let ledger = load_ledger(&state_path).unwrap();
        assert_eq!(ledger.resources.len(), 8); // 4 groups + 1 SLA + 3 NAT rules
        let tracked_nat_ids: BTreeSet<&str> = ledger
            .resources
            .iter()
            .filter(|r| r.kind == ResourceKind::NatRule)
            .map(|r| r.unifi_id.as_str())
            .collect();
        let managed: Vec<&Value> = fake
            .nat_rules()
            .iter()
            .filter(|r| tracked_nat_ids.contains(r["_id"].as_str().unwrap()))
            .collect();
        assert_eq!(managed.len(), 3);
        assert!(managed.iter().all(|r| r["rule_index"].as_i64() != Some(1)));
        let gw_group_id = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "PicketGuard:Gateway IPs")
            .unwrap()["_id"]
            .as_str()
            .unwrap();
        assert!(managed.iter().all(|r| {
            let desc = r["description"].as_str().unwrap();
            desc.starts_with("PicketGuard:")
                && desc.chars().count() <= MAX_UNIFI_NAME_LEN
                && r["source_filter"]["filter_type"] == "FIREWALL_GROUPS"
                && r["source_filter"]["invert_address"].as_bool() == Some(false)
                && r["source_filter"]["firewall_group_ids"] == json!([gw_group_id])
        }));
        assert!(managed.iter().filter(|r| r["exclude"] == true).all(|r| {
            r["type"] == "MASQUERADE"
                && r.get("ip_address").is_none()
                && r["destination_filter"]["filter_type"] == "FIREWALL_GROUPS"
        }));
        assert!(
            managed
                .iter()
                .filter(|r| r["exclude"] == false)
                .all(|r| { r["type"] == "SNAT" && r["ip_address"] == "192.0.2.1" })
        );

        // Second run must perform zero write requests even with server-added default filter fields
        fake.0.requests.clear();
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert!(fake.0.requests.iter().all(|(m, _)| m == "GET"));

        // Updating wan_sla_icmp must PUT the existing SLA AND the ICMP Targets group in place
        // with ZERO NAT rule churn (POST/DELETE).
        let updated_cfg = parse_config_str(r#"{"unifi":{"wan_sla_icmp":["9.9.9.9","8.8.8.8"]}}"#).unwrap();
        fake.0.requests.clear();
        provision_unifi(
            &updated_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        assert!(
            fake.0
                .requests
                .iter()
                .any(|(m, p)| m == "PUT" && p.contains("/wan-slas/"))
        );
        assert!(
            fake.0
                .requests
                .iter()
                .any(|(m, p)| m == "PUT" && p.contains("/rest/firewallgroup/"))
        );
        assert!(
            !fake
                .0
                .requests
                .iter()
                .any(|(m, p)| m == "POST" && p.ends_with("/nat"))
        );
        assert!(
            !fake
                .0
                .requests
                .iter()
                .any(|(m, p)| m == "DELETE" && p.contains("/nat/"))
        );
        assert_eq!(fake.nat_rules().len(), 4);

        // Adding an extra_allow entry requires NAT rule replacement and must create new rules
        // BEFORE deleting old ones (and omit ip_address via MASQUERADE+exclude).
        let extra_cfg = parse_config_str(
            r#"{"unifi":{"wan_sla_icmp":["9.9.9.9","8.8.8.8"],"extra_allow":[{"kernel":true,"proto":"udp","dst":"198.51.100.20/32","dport":51820,"comment":"wg-peer"}]}}"#,
        )
        .unwrap();
        fake.0.requests.clear();
        provision_unifi(&extra_cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        let first_post = fake
            .0
            .requests
            .iter()
            .position(|(m, p)| m == "POST" && p.ends_with("/nat"))
            .unwrap();
        let first_del = fake
            .0
            .requests
            .iter()
            .position(|(m, p)| m == "DELETE" && p.contains("/nat/"))
            .unwrap();
        assert!(
            first_post < first_del,
            "new NAT rules must be created before old ones are deleted"
        );
        let wg_rule = fake
            .nat_rules()
            .iter()
            .find(|r| r["description"] == "PicketGuard:wg-peer")
            .unwrap();
        assert_eq!(wg_rule["type"], "MASQUERADE");
        assert_eq!(wg_rule["exclude"], true);
        assert!(wg_rule.get("ip_address").is_none());

        // Unprovision removes managed NAT rules, then all managed firewall groups, then restores SLA + NTP
        fake.0.requests.clear();
        unprovision_unifi(&extra_cfg, &mut fake, true, Some(&state_path)).unwrap();
        let deleted = |what: &str| {
            let of = |(m, p): &(_, String)| *m == "DELETE" && p.contains(what);
            let all = &fake.0.requests;
            (
                all.iter().position(of).unwrap(),
                all.iter().rposition(of).unwrap(),
            )
        };
        assert!(deleted("/nat/").1 < deleted("/firewallgroup/").0);
        assert_eq!(fake.nat_rules().len(), 1);
        assert_eq!(fake.nat_rules()[0]["_id"], "user-nat-1");
        assert!(fake.firewall_groups.is_empty());
        assert_eq!(fake.wan_slas.len(), 1);
        assert_eq!(fake.networks[0]["wan_sla"], "prior-sla");
        assert_eq!(fake.ntp()["setting_preference"], "manual");
        assert_eq!(fake.ntp()["ntp_server_1"], "203.0.113.123");
        // Only the SNAT target stays recorded until the kernel is seen without it; then the ledger
        // file is removed cleanly.
        let ledger = load_ledger(&state_path).unwrap();
        assert!(ledger.resources.is_empty() && ledger.prior.is_empty());
        let recorded = BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]);
        assert_eq!(ledger.backstop_snat_targets, recorded);
        let lock = acquire_controller_lock(&state_path).unwrap();
        crate::state::forget_snat_targets(&lock, &state_path, &recorded, None).unwrap();
        drop(lock);
        assert!(!state_path.try_exists().unwrap());

        // Second unprovision --restore-ntp with no remaining snapshot must NOT overwrite NTP
        fake.0.requests.clear();
        unprovision_unifi(&updated_cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert!(
            !fake
                .0
                .requests
                .iter()
                .any(|(m, p)| m == "PUT" && p.ends_with("/rest/setting/ntp")),
            "second --restore-ntp must not overwrite NTP when no snapshot exists"
        );
        assert_eq!(fake.ntp()["setting_preference"], "manual");
        assert_eq!(fake.ntp()["ntp_server_1"], "203.0.113.123");

        // Ownership boundary: an unrelated rule starting with "PicketGuard " (without ':') must
        // never be touched or reported as untracked.
        let lookalike = json!({
            "_id": "user-lookalike",
            "type": "SNAT",
            "enabled": true,
            "description": "PicketGuard for lab",
            "rule_index": 2,
            "ip_address": "198.51.100.51",
            "protocol": "all",
            "logging": false,
            "exclude": false,
            "ip_version": "IPV4",
            "out_interface": "wan-1",
            "source_filter": {"filter_type": "NONE"},
            "destination_filter": {"filter_type": "NONE"},
        });
        fake.nat.as_mut().unwrap().push(lookalike);
        provision_unifi(
            &updated_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        let ledger = load_ledger(&state_path).unwrap();
        assert!(
            scan_untracked_unifi_resources(&updated_cfg, &mut fake, &ledger)
                .unwrap()
                .is_empty()
        );
        unprovision_unifi(&updated_cfg, &mut fake, false, Some(&state_path)).unwrap();
        assert!(fake.nat_rules().iter().any(|r| r["_id"] == "user-lookalike"));

        // force_recreate replaces identical controller rules (used when live kernel rules drift)
        provision_unifi(
            &updated_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        fake.0.requests.clear();
        let recreate_opts = ProvisionOptions {
            force_recreate: true,
            ..ready_opts()
        };
        provision_unifi(
            &updated_cfg,
            &mut fake,
            recreate_opts,
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        assert!(
            fake.0
                .requests
                .iter()
                .any(|(m, p)| m == "POST" && p.ends_with("/nat"))
        );
        assert!(
            fake.0
                .requests
                .iter()
                .any(|(m, p)| m == "DELETE" && p.contains("/nat/"))
        );
    }

    #[test]
    fn upgrade_rename_reconciles_by_id_without_leaving_orphans() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);

        let v1_cfg =
            parse_config_str(r#"{"backstop":{"rule_prefix":"OldGuard:","wan_sla_name":"OldGuard:Old SLA"}}"#)
                .unwrap();
        provision_unifi(&v1_cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        let orig_gw_id = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "OldGuard:Gateway IPs")
            .unwrap()["_id"]
            .as_str()
            .unwrap()
            .to_string();
        let orig_sla_id = fake.wan_slas[0]["_id"].as_str().unwrap().to_string();

        // Simulate upgrade changing prefixes & WAN SLA name.
        let v2_cfg = parse_config_str("{}").unwrap();
        provision_unifi(&v2_cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();

        // Firewall group and WAN SLA were renamed in place by exact _id (no duplicates).
        assert_eq!(fake.firewall_groups.len(), 4);
        let renamed_gw = fake
            .firewall_groups
            .iter()
            .find(|g| g["_id"] == orig_gw_id)
            .unwrap();
        assert_eq!(renamed_gw["name"], "PicketGuard:Gateway IPs");
        assert_eq!(fake.wan_slas.len(), 1);
        assert_eq!(fake.wan_slas[0]["_id"], orig_sla_id);
        assert_eq!(fake.wan_slas[0]["name"], "PicketGuard:WAN SLA (ICMP)");

        // Old NAT rules were replaced by new PicketGuard: rules with zero orphans left behind.
        assert_eq!(fake.nat_rules().len(), 3);
        assert!(
            fake.nat_rules()
                .iter()
                .all(|r| r["description"].as_str().unwrap().starts_with("PicketGuard:"))
        );
        let ledger = load_ledger(&state_path).unwrap();
        assert!(
            scan_untracked_unifi_resources(&v2_cfg, &mut fake, &ledger)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn wiped_state_alerts_on_untracked_prefix_never_auto_deletes_and_supports_opt_in_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);

        // Also seed an Edge-owned rule and an admin rule that Guard must never touch.
        fake.nat.as_mut().unwrap().push(json!({
            "_id": "edge-nat-1",
            "type": "DNAT",
            "enabled": true,
            "description": "PicketEdge:DNS[0123456789abcdef]",
            "rule_index": 20001,
            "ip_address": "198.51.100.53",
            "protocol": "all",
            "logging": false,
            "exclude": false,
            "ip_version": "IPV4",
            "source_filter": {"filter_type": "NONE"},
            "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "53"},
        }));

        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules().len(), 4);
        assert_eq!(fake.firewall_groups.len(), 4);
        assert_eq!(fake.wan_slas.len(), 1);

        // Simulate wiped state file.
        fs::remove_file(&state_path).unwrap();

        // unprovision_unifi must NOT auto-delete untracked objects when ledger is empty.
        unprovision_unifi(&cfg, &mut fake, false, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules().len(), 4);
        assert_eq!(fake.firewall_groups.len(), 4);
        assert_eq!(fake.wan_slas.len(), 1);

        // Pass 2 reports all 8 untracked PicketGuard objects (and ignores PicketEdge:).
        let empty_ledger = load_ledger(&state_path).unwrap();
        let untracked = scan_untracked_unifi_resources(&cfg, &mut fake, &empty_ledger).unwrap();
        assert_eq!(untracked.len(), 8);
        assert!(untracked.iter().all(|u| u.unifi_id != "edge-nat-1"));

        // Dry-run cleanup deletes nothing.
        let preview = cleanup_untracked_unifi_resources(&cfg, &mut fake, &empty_ledger, true).unwrap();
        assert_eq!(preview.len(), 8);
        assert_eq!(fake.nat_rules().len(), 4);
        assert_eq!(fake.firewall_groups.len(), 4);

        // Explicit opt-in cleanup deletes in safe order (NAT -> groups -> SLA) and preserves Edge rule.
        fake.0.requests.clear();
        let cleaned = cleanup_untracked_unifi_resources(&cfg, &mut fake, &empty_ledger, false).unwrap();
        assert_eq!(cleaned.len(), 8);
        assert_eq!(fake.nat_rules().len(), 1);
        assert_eq!(fake.nat_rules()[0]["_id"], "edge-nat-1");
        assert!(fake.firewall_groups.is_empty());
        assert!(fake.wan_slas.is_empty());
        let last_nat_del = fake
            .0
            .requests
            .iter()
            .rposition(|(m, p)| m == "DELETE" && p.contains("/nat/"))
            .unwrap();
        let first_fg_del = fake
            .0
            .requests
            .iter()
            .position(|(m, p)| m == "DELETE" && p.contains("/firewallgroup/"))
            .unwrap();
        let first_sla_del = fake
            .0
            .requests
            .iter()
            .position(|(m, p)| m == "DELETE" && p.contains("/wan-slas/"))
            .unwrap();
        assert!(last_nat_del < first_fg_del);
        assert!(first_fg_del < first_sla_del);
    }

    #[test]
    fn disabling_backstop_or_emptying_wan_sla_cleans_up_controller() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules().len(), 3);
        assert_eq!(fake.firewall_groups.len(), 4);
        assert_eq!(fake.wan_slas.len(), 1);

        // Emptying wan_sla_icmp and ntp_servers while keeping backstop enabled must drop Allow
        // rules and delete the unused ICMP/NTP firewall groups while keeping Gateway IPs + Block.
        let empty_targets_cfg =
            parse_config_str(r#"{"unifi":{"wan_sla_icmp":[],"ntp_servers":[]}}"#).unwrap();
        provision_unifi(
            &empty_targets_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        assert_eq!(fake.nat_rules().len(), 1);
        assert_eq!(fake.firewall_groups.len(), 1);
        assert_eq!(fake.firewall_groups[0]["name"], "PicketGuard:Gateway IPs");
        assert!(fake.wan_slas.is_empty());
        assert_eq!(fake.networks[0]["wan_sla"], "");

        let disabled_cfg =
            parse_config_str(r#"{"backstop":{"enabled":false},"unifi":{"wan_sla_icmp":[]}}"#).unwrap();
        provision_unifi(
            &disabled_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        assert!(fake.nat_rules().is_empty());
        assert!(fake.firewall_groups.is_empty());
        assert!(fake.wan_slas.is_empty());
        assert_eq!(fake.networks[0]["wan_sla"], "");
    }

    #[test]
    fn provisioning_keeps_an_obsolete_group_that_another_rule_names() {
        let no_ntp = r#"{"unifi":{"ntp_servers":[]}}"#;
        let disabled = r#"{"backstop":{"enabled":false}}"#;
        for (config, left) in [
            (
                no_ntp,
                &[
                    "PicketGuard:Gateway IPs",
                    "PicketGuard:NTP Servers",
                    "PicketGuard:WAN SLA IPs",
                ][..],
            ),
            (disabled, &["PicketGuard:NTP Servers"][..]),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let state_path = tmp.path().join("unifi-state.json");
            let (mut fake, local_ips) = backstop_fixture();
            let cfg = parse_config_str("{}").unwrap();
            provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
            let group = fake
                .firewall_groups
                .iter()
                .find(|g| g["name"] == "PicketGuard:NTP Servers")
                .unwrap()["_id"]
                .as_str()
                .unwrap()
                .to_string();
            fake.nat.as_mut().unwrap().push(json!({
                "_id": "admin-rule",
                "description": "Administrator's rule",
                "rule_index": 50,
                "source_filter": {"filter_type": "NONE"},
                "destination_filter": {"filter_type": "FIREWALL_GROUPS", "firewall_group_ids": [&group]},
            }));

            let cfg = parse_config_str(config).unwrap();
            provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
            let mut names = group_names(&fake);
            names.sort_unstable();
            assert_eq!(names, left, "{config}");
            assert!(fake.nat_rules().iter().any(|r| r["_id"] == "admin-rule"));
            let ledger = load_ledger(&state_path).unwrap();
            let tracked = ledger.find_resource_by_id(ResourceKind::FirewallGroup, &group);
            assert!(tracked.is_none(), "{config}");

            // Another run changes nothing, and the kept group isn't reported as an orphan.
            fake.0.requests.clear();
            provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
            assert!(fake.0.requests.iter().all(|(m, _)| m == "GET"), "{config}");
            let ledger = load_ledger(&state_path).unwrap();
            let untracked = scan_untracked_unifi_resources(&cfg, &mut fake, &ledger).unwrap();
            assert!(untracked.is_empty(), "{config}: {untracked:?}");
        }
    }

    #[test]
    fn multi_vlan_vpn_and_dhcp_wan_rotation_update_single_group_without_nat_churn() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str(
            r#"{"unifi":{"wan_sla_icmp":["1.1.1.1","8.8.8.8"],"ntp_servers":["162.159.200.1","162.159.200.123"]}}"#,
        )
        .unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
            json!({"_id": "lan-2", "name": "VLAN99", "purpose": "corporate", "ip_subnet": "203.0.113.1/24"}),
            json!({"_id": "vpn-1", "name": "WireGuard", "purpose": "remote-user-vpn", "ip_subnet": "198.51.100.129/25"}),
        ];
        let local_ips_v1 = [
            Ipv4Addr::new(203, 0, 113, 200),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
        ];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips_v1, Some(&state_path)).unwrap();

        // Rule count stays constant (3 per WAN) even with 4 gateway IPs, 2 ICMP targets, and 2 NTP servers.
        assert_eq!(fake.nat_rules().len(), 3);
        assert_eq!(fake.firewall_groups.len(), 4);
        let gw_group = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "PicketGuard:Gateway IPs")
            .unwrap();
        let group_id = gw_group["_id"].as_str().unwrap().to_string();
        assert!(fake.nat_rules().iter().all(|r| {
            r["source_filter"]["filter_type"] == "FIREWALL_GROUPS"
                && r["source_filter"]["invert_address"].as_bool() == Some(false)
                && r["source_filter"]["firewall_group_ids"] == json!([group_id])
        }));

        let members: BTreeSet<&str> = gw_group["group_members"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            members,
            BTreeSet::from(["203.0.113.200", "198.51.100.1", "203.0.113.1", "198.51.100.129"])
        );
        assert!(!members.contains("203.0.113.50"));

        // Simulate DHCP WAN IP rotation: updates ONLY the gateway address group in place with zero NAT churn
        let local_ips_v2 = [
            Ipv4Addr::new(203, 0, 113, 201),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
        ];
        fake.0.requests.clear();
        let repair_opts = ProvisionOptions {
            force_recreate: true,
            ..ready_opts()
        };
        provision_unifi(&cfg, &mut fake, repair_opts, &local_ips_v2, Some(&state_path)).unwrap();
        assert!(
            fake.0
                .requests
                .iter()
                .any(|(m, p)| m == "PUT" && p.contains("/rest/firewallgroup/"))
        );
        assert!(
            !fake
                .0
                .requests
                .iter()
                .any(|(m, p)| m == "POST" && p.ends_with("/nat"))
        );
        assert!(
            !fake
                .0
                .requests
                .iter()
                .any(|(m, p)| m == "DELETE" && p.contains("/nat/"))
        );
        let after_members: BTreeSet<&str> = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "PicketGuard:Gateway IPs")
            .unwrap()["group_members"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(after_members.contains("203.0.113.201"));
        assert!(!after_members.contains("203.0.113.200"));
    }

    #[test]
    fn multi_wan_ordering_and_error_handling() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "wan-2", "name": "WAN2", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        // 2 WANs * 3 rules (ICMP exclude, NTP exclude, blackhole) = 6 rules total
        assert_eq!(fake.nat_rules().len(), 6);
        assert!(
            fake.nat_rules()
                .iter()
                .all(|r| r["description"].as_str().unwrap().chars().count() <= MAX_UNIFI_NAME_LEN)
        );
        let max_exclude = fake
            .nat_rules()
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(true))
            .filter_map(|r| r["rule_index"].as_i64())
            .max()
            .unwrap();
        let min_catchall = fake
            .nat_rules()
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(false))
            .filter_map(|r| r["rule_index"].as_i64())
            .min()
            .unwrap();
        assert!(max_exclude < min_catchall);
        // The ledger records each WAN's blackhole rule, so the coverage check can count WANs locally.
        assert_eq!(backstop_wans(&load_ledger(&state_path).unwrap()).expected, 2);

        // Mid-way POST failure must keep existing managed rules intact
        let updated = parse_config_str(
            r#"{"unifi":{"extra_allow":[{"kernel":true,"proto":"udp","dst":"203.0.113.50/32","dport":51820,"comment":"wg"}]}}"#,
        )
        .unwrap();
        fake.0.refuse_nat_create = true;
        assert!(provision_unifi(&updated, &mut fake, ready_opts(), &local_ips, Some(&state_path)).is_err());
        assert_eq!(fake.nat_rules().len(), 6);

        // Unexpected API JSON shape must fail loudly instead of reporting 0 deleted
        fake.0.nat_list_reply = Some(json!({ "unexpected": true }));
        assert!(unprovision_unifi(&cfg, &mut fake, false, Some(&state_path)).is_err());
    }

    /// Two WANs, as UniFi Network 10 lists them: neither says whether it is enabled. `gateway` is the
    /// gateway's entry in `stat/device`.
    fn two_wans(gateway: Value) -> (FakeUnifi, [Ipv4Addr; 2]) {
        let wan = |id: &str, name: &str, group: &str| json!({"_id": id, "name": name, "purpose": "wan", "wan_networkgroup": group});
        let (mut fake, local_ips) = backstop_fixture();
        fake.networks[0] = wan(WAN, "Internet 1", "WAN");
        fake.networks.insert(1, wan(WAN2, "Internet 2", "WAN2"));
        fake.networks[2]["_id"] = "0000000000000000000000c3".into();
        fake.id = "000000000000000000000051".into();
        fake.devices = vec![json!({"type": "usw", "port_table": [{"port_idx": 1}]}), gateway];
        (fake, local_ips)
    }

    /// The gateway with these ports in `ethernet_overrides`.
    fn ports(overrides: &[(&str, &str)]) -> Value {
        let overrides: Vec<Value> = overrides
            .iter()
            .map(|(ifname, group)| json!({"ifname": ifname, "networkgroup": group}))
            .collect();
        json!({"type": "udm", "ethernet_overrides": overrides})
    }

    fn wans_in(state_path: &Path) -> BackstopWans {
        backstop_wans(&load_ledger(state_path).unwrap())
    }

    const ONE_WITHOUT_PORT: BackstopWans = BackstopWans {
        expected: 1,
        portless: 1,
    };
    const BOTH_EXPECTED: BackstopWans = BackstopWans {
        expected: 2,
        portless: 0,
    };

    /// UniFi keeps its second WAN without a port and loads no rule for it, so the check must not wait for
    /// one. Whatever isn't certain counts as a WAN with a port.
    #[test]
    fn only_a_wan_that_certainly_has_no_port_is_taken_to_have_none() {
        let without_port = |gateway: &Value, edit: &dyn Fn(&mut FakeUnifi)| -> Vec<String> {
            let (mut fake, _) = two_wans(gateway.clone());
            edit(&mut fake);
            let networks: Vec<WNetwork> = list(&mut fake, &networks_path("default", None)).unwrap();
            let wans = enabled_wans(&networks).unwrap();
            assert_eq!(wans.len(), 2);
            let ids = wans_without_port("default", &mut fake, &wans).unwrap();
            ids.into_iter().collect()
        };
        let as_is = |_: &mut FakeUnifi| {};

        let only_first = ports(&[("eth4", "WAN"), ("eth0", "LAN")]);
        assert_eq!(without_port(&only_first, &as_is), [WAN2]);
        let in_lan = ports(&[("eth4", "WAN"), ("eth6", "LAN"), ("eth0", "LAN")]);
        assert_eq!(without_port(&in_lan, &as_is), [WAN2]);
        assert_eq!(without_port(&ports(&[("eth6", "WAN2")]), &as_is), [WAN]);

        let with = |key: &str, value: Value| {
            let mut gateway = only_first.clone();
            gateway[key] = value;
            gateway
        };
        // A table that has no port for it changes nothing.
        let table = json!([{"ifname": "eth4", "network_name": "wan"}, {"ifname": "eth6", "network_name": 7}]);
        assert_eq!(without_port(&with("port_table", table), &as_is), [WAN2]);

        let none: [&str; 0] = [];
        for gateway in [
            ports(&[("eth4", "WAN"), ("eth6", "WAN2")]),
            // Nothing that names a WAN's port.
            ports(&[]),
            ports(&[("eth0", "LAN")]),
            ports(&[("eth4", "WAN3")]),
            json!({"type": "udm"}),
            with("ethernet_overrides", Value::Null),
            with("ethernet_overrides", json!("odd")),
            // A port whose group can't be read.
            with(
                "ethernet_overrides",
                json!([{"networkgroup": "WAN"}, {"networkgroup": ["WAN2"]}]),
            ),
            with(
                "ethernet_overrides",
                json!([{"networkgroup": "WAN"}, {"ifname": "eth6"}]),
            ),
            with("ethernet_overrides", json!([{"networkgroup": "WAN"}, null])),
            // The table of ports still has one for it.
            with("port_table", json!([{"ifname": "eth6", "network_name": "wan2"}])),
            with(
                "port_table",
                json!([{"ifname": "eth6", "network_name": "Internet 2"}]),
            ),
        ] {
            assert_eq!(without_port(&gateway, &as_is), none, "{gateway}");
        }
        assert_eq!(without_port(&only_first, &|fake| fake.devices.clear()), none);

        // A WAN that need not be on a port, or doesn't say which it is.
        for group in [
            json!("WAN_LTE_FAILOVER"),
            json!("WAN1"),
            json!("WAN22"),
            json!("WAN0"),
            json!("wan2"),
            json!(""),
            json!(2),
            Value::Null,
        ] {
            let other = |fake: &mut FakeUnifi| fake.networks[1]["wan_networkgroup"] = group.clone();
            assert_eq!(without_port(&only_first, &other), none, "{group}");
        }
    }

    #[test]
    fn provisioning_again_follows_a_wan_that_gets_a_port_or_loses_it() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let both = ports(&[("eth4", "WAN"), ("eth6", "WAN2")]);
        let one = ports(&[("eth4", "WAN"), ("eth6", "LAN")]);
        let (mut fake, local_ips) = two_wans(both.clone());
        let provision = |fake: &mut FakeUnifi, opts| {
            provision_unifi(&cfg, fake, opts, &local_ips, Some(&state_path)).unwrap();
        };
        provision(&mut fake, ready_opts());
        assert_eq!(wans_in(&state_path), BOTH_EXPECTED);
        // An earlier release's ledger has no such field, and a WAN with a port leaves it out.
        assert!(!fs::read_to_string(&state_path).unwrap().contains("portless"));
        let rules = fake.nat_rules().to_vec();

        // The rules are up to date, and the ledger learns of the WAN all the same. A dry run and --prep-only
        // leave it as it is.
        fake.devices[1] = one;
        provision(
            &mut fake,
            ProvisionOptions {
                dry_run: true,
                ..ready_opts()
            },
        );
        assert_eq!(wans_in(&state_path), BOTH_EXPECTED);
        provision(&mut fake, ready_opts());
        assert_eq!(wans_in(&state_path), ONE_WITHOUT_PORT);
        assert_eq!(fake.nat_rules(), rules);
        assert_eq!(rules.len(), 6, "every WAN has its rules");
        fake.devices[1] = both;
        fake.0.fail.insert("stat/device".into(), 500);
        provision(
            &mut fake,
            ProvisionOptions {
                prep_only: true,
                ..ready_opts()
            },
        );
        assert_eq!(wans_in(&state_path), ONE_WITHOUT_PORT);

        // Without the list of ports nothing is changed, in UniFi or in the ledger.
        let (held_before, ledger) = (held(&fake), fs::read(&state_path).unwrap());
        let more = parse_config_str(r#"{"unifi":{"extra_allow":[{"kernel":true,"proto":"udp","dst":"203.0.113.50/32","dport":51820}]}}"#)
            .unwrap();
        assert!(provision_unifi(&more, &mut fake, ready_opts(), &local_ips, Some(&state_path)).is_err());
        assert_eq!(held(&fake), held_before);
        assert_eq!(fs::read(&state_path).unwrap(), ledger);

        fake.0.fail.clear();
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(wans_in(&state_path), BOTH_EXPECTED);
        assert_eq!(fake.nat_rules(), rules);
    }

    /// Only a gateway with several WANs needs the list of ports, and only for the SNAT backstop.
    #[test]
    fn provisioning_reads_the_ports_only_when_it_has_to_choose() {
        let on = parse_config_str("{}").unwrap();
        let off = parse_config_str(r#"{"backstop":{"enabled":false}}"#).unwrap();
        let provision = |cfg: &GuardConfig, wans: usize| {
            let (mut fake, local_ips) = two_wans(ports(&[("eth4", "WAN")]));
            fake.networks.drain(wans..2);
            fake.0.fail.insert("stat/device".into(), 500);
            provision_unifi(cfg, &mut fake, ready_opts(), &local_ips, None)
        };
        provision(&on, 1).unwrap();
        provision(&off, 2).unwrap();
        assert!(provision(&on, 2).is_err());
    }

    /// The list of WANs without a port names rules: one that an earlier release made since isn't in it, and the
    /// update to UniFi Network 11 gives those in it new ids.
    #[test]
    fn a_rule_made_since_counts_and_one_with_a_new_id_still_has_no_port() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let (mut fake, local_ips) = two_wans(ports(&[("eth4", "WAN")]));
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();

        fake.to_network_11();
        sync_gateway_ip_group(&cfg, &mut fake, &local_ips, Some(&state_path)).unwrap();
        let mut ledger = load_ledger(&state_path).unwrap();
        assert!(ledger.resources.iter().all(|r| is_new_id(&r.unifi_id)));
        assert_eq!(backstop_wans(&ledger), ONE_WITHOUT_PORT);

        let portless = ledger.portless_wan_rules.first().unwrap().clone();
        for r in &mut ledger.resources {
            if r.unifi_id == portless {
                r.unifi_id = "made-since".into();
            }
        }
        assert_eq!(backstop_wans(&ledger), BOTH_EXPECTED);
        // What names no rule any more goes with the next save.
        save_unifi_ledger(Some(&state_path), &ledger).unwrap();
        assert!(load_ledger(&state_path).unwrap().portless_wan_rules.is_empty());
    }

    #[test]
    fn sync_gateway_ip_group_updates_in_place_and_never_provisions_when_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_v1 = [Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);

        // Before provisioning (or after unprovision-unifi), sync must return GroupMissing with zero writes.
        assert_eq!(
            sync_gateway_ip_group(&cfg, &mut fake, &local_v1, Some(&state_path)).unwrap(),
            GroupSyncOutcome::GroupMissing
        );
        assert!(fake.0.requests.iter().all(|(m, _)| m == "GET"));
        assert!(fake.nat_rules().is_empty());
        assert!(fake.firewall_groups.is_empty());

        // After provisioning, unchanged IPs return UpToDate with zero writes.
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_v1, Some(&state_path)).unwrap();
        fake.0.requests.clear();
        assert_eq!(
            sync_gateway_ip_group(&cfg, &mut fake, &local_v1, Some(&state_path)).unwrap(),
            GroupSyncOutcome::UpToDate
        );
        assert!(fake.0.requests.iter().all(|(m, _)| m == "GET"));

        // Rotating WAN IP + adding a new VLAN gateway IP updates ONLY the Gateway IPs group in place.
        let local_v2 = [
            Ipv4Addr::new(203, 0, 113, 25),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 99),
        ];
        fake.0.requests.clear();
        assert_eq!(
            sync_gateway_ip_group(&cfg, &mut fake, &local_v2, Some(&state_path)).unwrap(),
            GroupSyncOutcome::Updated
        );
        assert_eq!(
            fake.0
                .requests
                .iter()
                .filter(|(m, _)| m != "GET")
                .map(|(m, p)| (m.as_str(), p.contains("/rest/firewallgroup/")))
                .collect::<Vec<_>>(),
            vec![("PUT", true)]
        );
        let gw_members: BTreeSet<&str> = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "PicketGuard:Gateway IPs")
            .unwrap()["group_members"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            gw_members,
            BTreeSet::from(["203.0.113.25", "198.51.100.1", "198.51.100.99"])
        );

        // Advisory lock helper acquires and drops cleanly
        let lock = acquire_controller_lock(&state_path).unwrap();
        drop(lock);
        let _lock2 = acquire_controller_lock(&state_path).unwrap();
    }

    #[test]
    fn http_unifi_client_performs_loopback_http1_json_roundtrip() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"data":[{"_id":"grp-1"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            req
        });

        let mut client =
            HttpUnifiClient::new(&format!("http://127.0.0.1:{port}"), "test-key".to_string(), false).unwrap();
        let reply = client
            .request(
                "POST",
                "/proxy/network/api/s/default/rest/firewallgroup",
                Some(&json!({"name": "g"})),
            )
            .unwrap();
        let req_text = server.join().unwrap();

        assert!(req_text.starts_with("POST /proxy/network/api/s/default/rest/firewallgroup HTTP/1.1\r\n"));
        assert!(req_text.to_ascii_lowercase().contains("x-api-key: test-key\r\n"));
        assert_eq!(reply["data"][0]["_id"], "grp-1");
    }

    #[test]
    fn parse_response_body_explains_html_and_empty_get_responses() {
        let path = "/proxy/network/v2/api/site/default/nat";

        let html_err = parse_response_body("GET", path, b"<!DOCTYPE html><html><body>Booting</body></html>")
            .unwrap_err()
            .to_string();
        assert!(html_err.contains("HTML response instead of JSON"), "{html_err}");
        assert!(!html_err.contains("Booting"), "{html_err}");

        let empty_get_err = parse_response_body("GET", path, b"  \n").unwrap_err().to_string();
        assert!(empty_get_err.contains("empty response body"), "{empty_get_err}");

        assert_eq!(parse_response_body("DELETE", path, b"").unwrap(), Value::Null);

        let bad_json = parse_response_body("GET", path, b"{bad").unwrap_err().to_string();
        assert!(bad_json.contains("invalid JSON"), "{bad_json}");

        assert_eq!(parse_response_body("GET", path, b"[]").unwrap(), json!([]));
    }

    #[test]
    fn guard_refuses_ledger_controller_or_site_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg =
            parse_config_str(r#"{"backstop":{"controller_url":"https://127.0.0.1:8443","site":"default"}}"#)
                .unwrap();
        let mut client = FakeUnifi::new(
            vec![json!({
                "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "default-sla"
            })],
            vec![],
        );
        provision_unifi(
            &cfg,
            &mut client,
            ready_opts(),
            &["198.51.100.10".parse().unwrap()],
            Some(&state_path),
        )
        .unwrap();

        let other_url =
            parse_config_str(r#"{"backstop":{"controller_url":"https://127.0.0.1:8444","site":"default"}}"#)
                .unwrap();
        let err = unprovision_unifi(&other_url, &mut client, true, Some(&state_path))
            .unwrap_err()
            .to_string();
        assert!(err.contains("belongs to controller"), "{err}");

        let other_site =
            parse_config_str(r#"{"backstop":{"controller_url":"https://127.0.0.1:8443","site":"branch"}}"#)
                .unwrap();
        let err = unprovision_unifi(&other_site, &mut client, true, Some(&state_path))
            .unwrap_err()
            .to_string();
        assert!(err.contains("belongs to site"), "{err}");
    }

    /// A group that is made and one that is there already are recorded the same way: what the ledger
    /// had of it goes, except a group the controller still has, and nothing is written in a dry run.
    #[test]
    fn a_firewall_group_is_recorded_and_its_stale_ids_forgotten() {
        let resource = |id: &str, name: &str| TrackedResource {
            logical_key: "key".to_string(),
            kind: ResourceKind::FirewallGroup,
            unifi_id: id.to_string(),
            name: Some(name.to_string()),
            site: Some("default".to_string()),
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        };
        let group = |id: &str, name: &str, kind: &str, members: &[&str]| json!({"_id": id, "name": name, "group_type": kind, "group_members": members});
        let address = |members: &[&str]| group("live", "Group", ADDRESS_GROUP, members);
        // Of another type, so it isn't the tracked group, but the controller has it.
        let other = || group("other", "Ports", PORT_GROUP, &["53"]);
        for (there, changed) in [
            (vec![other()], true),
            (vec![other(), address(&["192.0.2.1"])], false),
            (vec![other(), address(&["192.0.2.9"])], true),
        ] {
            let exists = there.len() == 2;
            for dry_run in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let state_path = dir.path().join("unifi-state.json");
                let groups: Vec<FirewallGroup> = serde_json::from_value(json!(there)).unwrap();
                let mut ledger = StateLedger::new(ManagedOwner::Guard);
                for id in ["gone", "live", "other"] {
                    if id != "live" || exists {
                        ledger.record_resource(resource(id, "Old name"));
                    }
                }
                // Gone as well, but not this group's.
                let elsewhere = TrackedResource {
                    logical_key: "another key".to_string(),
                    ..resource("gone-too", "Old name")
                };
                ledger.record_resource(elsewhere.clone());
                let before = ledger.clone();
                let run = |ledger: &mut StateLedger, path: &Path| {
                    let mut fake = FakeUnifi::new(vec![], vec![]);
                    fake.firewall_groups = there.clone();
                    reconcile_firewall_group(
                        "default",
                        "key",
                        &groups,
                        "Group",
                        ADDRESS_GROUP,
                        &["192.0.2.1".to_string()],
                        dry_run,
                        ledger,
                        Some(path),
                        &mut fake,
                    )
                };
                let (id, did) = run(&mut ledger, &state_path).unwrap();
                assert_eq!(did, changed);
                if dry_run {
                    assert_eq!(id, if exists { "live" } else { "<new-group:Group>" });
                    assert_eq!(ledger, before);
                    assert!(!state_path.try_exists().unwrap());
                    continue;
                }
                assert_eq!(exists, id == "live");
                let mut want = StateLedger::new(ManagedOwner::Guard);
                want.record_resource(elsewhere);
                want.record_resource(resource("other", "Old name"));
                want.record_resource(resource(&id, "Group"));
                want.sort_entries();
                let saved = crate::state::load_ledger(&state_path).unwrap();
                ledger.sort_entries();
                assert_eq!(
                    (&ledger.resources, &saved.resources),
                    (&want.resources, &want.resources)
                );

                // A ledger that can't be saved ends it.
                let under_a_file = state_path.join("unifi-state.json");
                let err = run(&mut before.clone(), &under_a_file).unwrap_err();
                assert!(!err.to_string().contains("untracked"), "{err:#}");
            }
        }
    }

    #[test]
    fn interrupted_group_replacement_recovers_when_stale_id_sorts_first() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let mut client = FakeUnifi::new(
            vec![json!({
                "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "default-sla"
            })],
            vec![],
        );
        let ips = vec!["198.51.100.10".parse().unwrap()];
        provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();

        // Inject a dead/stale ID sorting lexicographically BEFORE the real live gateway IP group ID.
        crate::state::update_ledger(&state_path, |ledger| {
            ledger.record_resource(TrackedResource {
                logical_key: KEY_GROUP_GATEWAY_IPS.to_string(),
                kind: ResourceKind::FirewallGroup,
                unifi_id: "0000-stale-deleted-id".to_string(),
                name: Some("PicketGuard:Gateway IPs".to_string()),
                site: Some("default".to_string()),
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();

        // Both sync_gateway_ip_group and provision_unifi must find the live group instead of
        // colliding with FirewallGroupExisted, and provision_unifi prunes the dead ID.
        let outcome = sync_gateway_ip_group(
            &cfg,
            &mut client,
            &["198.51.100.11".parse().unwrap()],
            Some(&state_path),
        )
        .unwrap();
        assert_eq!(outcome, GroupSyncOutcome::Updated);

        provision_unifi(
            &cfg,
            &mut client,
            ready_opts(),
            &["198.51.100.11".parse().unwrap()],
            Some(&state_path),
        )
        .unwrap();
        let ledger = crate::state::load_ledger(&state_path).unwrap();
        assert!(
            ledger
                .find_resource_by_id(ResourceKind::FirewallGroup, "0000-stale-deleted-id")
                .is_none(),
            "stale dead group ID should be pruned"
        );
    }

    #[test]
    fn wan_sla_replacement_preserves_prior_sla_and_unprovision_removes_empty_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let mut client = FakeUnifi::new(
            vec![json!({
                "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "isp-original-sla"
            })],
            vec![],
        );
        client.0.sites[0].wan_slas.push(json!({
            "_id": "isp-original-sla",
            "name": "ISP Original SLA",
            "type": "CUSTOM",
            "target_server": "9.9.9.9"
        }));
        let ips = vec!["198.51.100.10".parse().unwrap()];
        provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();

        // Simulate a second tracked WAN SLA (e.g. from an interrupted upgrade) still attached to wan1
        // in the initial snapshot, while a newer SLA replaces it.
        let current_sla = crate::state::load_ledger(&state_path)
            .unwrap()
            .find_resource(KEY_WAN_SLA, ResourceKind::WanSla)
            .unwrap()
            .unifi_id
            .clone();
        client.0.sites[0].wan_slas.push(json!({
            "_id": "zzz-old-sla",
            "name": "PicketGuard:Old SLA",
            "type": "CUSTOM",
            "target_server": "1.1.1.1"
        }));
        client.0.sites[0].networks[0]["wan_sla"] = json!("zzz-old-sla");
        crate::state::update_ledger(&state_path, |ledger| {
            ledger.record_resource(TrackedResource {
                logical_key: "wan_sla:legacy".to_string(),
                kind: ResourceKind::WanSla,
                unifi_id: "zzz-old-sla".to_string(),
                name: Some("PicketGuard:Old SLA".to_string()),
                site: Some("default".to_string()),
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();

        provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();

        // WAN1 must stay attached to `current_sla` (NOT reverted by stale networkconfs) and retain
        // its original pre-Picket prior SLA!
        assert_eq!(client.0.sites[0].networks[0]["wan_sla"], json!(current_sla));
        let ledger = crate::state::load_ledger(&state_path).unwrap();
        assert_eq!(
            ledger.prior.wan_slas.get("wan1").map(String::as_str),
            Some("isp-original-sla")
        );
        assert!(
            ledger
                .find_resource_by_id(ResourceKind::WanSla, "zzz-old-sla")
                .is_none()
        );

        // Full unprovision restores WAN1 to `isp-original-sla`, and the ledger file goes once the
        // kernel no longer SNATs to the recorded target.
        unprovision_unifi(&cfg, &mut client, true, Some(&state_path)).unwrap();
        assert_eq!(
            client.0.sites[0].networks[0]["wan_sla"],
            json!("isp-original-sla")
        );
        let recorded = BTreeSet::from([cfg.backstop.blackhole_ipv4]);
        let lock = acquire_controller_lock(&state_path).unwrap();
        crate::state::forget_snat_targets(&lock, &state_path, &recorded, None).unwrap();
        drop(lock);
        assert!(!state_path.try_exists().unwrap_or(false));
    }

    #[test]
    fn changed_or_disabled_snat_target_stays_recorded_through_unprovision() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let earlier = Ipv4Addr::new(192, 0, 2, 1);
        let changed = Ipv4Addr::new(192, 0, 2, 2);
        let mut client = FakeUnifi::new(
            vec![json!({
                "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""
            })],
            vec![],
        );
        let ips = vec!["198.51.100.10".parse().unwrap()];
        let recorded = |state_path: &Path| load_ledger(state_path).unwrap().backstop_snat_targets;

        let cfg = parse_config_str("{}").unwrap();
        assert_eq!(cfg.backstop.blackhole_ipv4, earlier);

        // Prep-only provisioning creates no SNAT rules, so it records no target.
        let prep = ProvisionOptions {
            prep_only: true,
            ..ready_opts()
        };
        provision_unifi(&cfg, &mut client, prep, &ips, Some(&state_path)).unwrap();
        assert!(recorded(&state_path).is_empty());

        provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();
        assert_eq!(recorded(&state_path), BTreeSet::from([earlier]));

        // Changing the target replaces the UniFi rules; the earlier target stays recorded because
        // the kernel may still SNAT to it.
        let changed_cfg = parse_config_str(r#"{"backstop":{"blackhole_ipv4":"192.0.2.2"}}"#).unwrap();
        provision_unifi(&changed_cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();
        let snat_targets: BTreeSet<&str> = client
            .nat_rules()
            .iter()
            .filter(|r| r["type"] == "SNAT")
            .filter_map(|r| r["ip_address"].as_str())
            .collect();
        assert_eq!(snat_targets, BTreeSet::from(["192.0.2.2"]));
        assert_eq!(recorded(&state_path), BTreeSet::from([earlier, changed]));

        // Disabling the backstop deletes the UniFi rules and keeps both targets recorded.
        let disabled_cfg =
            parse_config_str(r#"{"backstop":{"enabled":false,"blackhole_ipv4":"192.0.2.2"}}"#).unwrap();
        provision_unifi(&disabled_cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();
        assert!(client.nat_rules().is_empty());
        assert_eq!(recorded(&state_path), BTreeSet::from([earlier, changed]));

        // Unprovisioning removes every tracked resource but not the recorded targets.
        unprovision_unifi(&disabled_cfg, &mut client, true, Some(&state_path)).unwrap();
        let ledger = load_ledger(&state_path).unwrap();
        assert!(ledger.resources.is_empty());
        assert_eq!(ledger.backstop_snat_targets, BTreeSet::from([earlier, changed]));
    }

    #[test]
    fn returning_to_an_earlier_snat_target_keeps_it_recorded_before_its_rule_loads() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let target_a = Ipv4Addr::new(192, 0, 2, 1);
        let target_b = Ipv4Addr::new(192, 0, 2, 2);
        let (fake, local_ips) = backstop_fixture();
        let fake = std::sync::Mutex::new(fake);

        // One provision: reconcile the controller to `target`, then wait for the kernel (running
        // `during_wait`), which shows `loaded` as the only SNAT target, and forget what it dropped.
        let provision = |lock: ControllerLock, target: Ipv4Addr, loaded: Ipv4Addr, during_wait: &dyn Fn()| {
            let json = format!(r#"{{"backstop":{{"blackhole_ipv4":"{target}"}}}}"#);
            let cfg = parse_config_str(&json).unwrap();
            provision_unifi(
                &cfg,
                &mut *fake.lock().unwrap(),
                ready_opts(),
                &local_ips,
                Some(&state_path),
            )
            .unwrap();
            let save = format!(
                "*nat\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_POSTROUTING_USER_HOOK - [0:0]\n\
                 -A UBIOS_POSTROUTING_USER_HOOK -o eth8 -j SNAT --to-source {loaded}\nCOMMIT\n"
            );
            let dump = parse_table_save(&save, "nat", Some("POSTROUTING")).unwrap();
            let wait = || {
                during_wait();
                let missing = (loaded != target).then(|| (None, local_ips.to_vec()));
                BackstopSnatGaps {
                    missing: missing.into_iter().collect(),
                    unknown: None,
                }
            };
            settle_backstop_snat_with(&state_path, target, wait, |replaced| {
                forget_converged_snat_targets(&lock, &state_path, replaced, &dump, Some(target))
            });
        };
        let recorded = || load_ledger(&state_path).unwrap().backstop_snat_targets;
        let lock = || acquire_controller_lock(&state_path).unwrap();

        provision(lock(), target_a, target_a, &|| ());
        assert_eq!(recorded(), BTreeSet::from([target_a]));

        // The change to B still holds the lock while it waits for the kernel, so the change back
        // to A only starts after B has judged A. It is done before UniFi has loaded A's new rule.
        std::thread::scope(|scope| {
            let to_b = lock();
            let back_to_a = scope.spawn(|| provision(lock(), target_a, target_b, &|| ()));
            provision(to_b, target_b, target_b, &|| {
                assert!(try_acquire_controller_lock(&state_path).unwrap().is_none());
                assert_eq!(recorded(), BTreeSet::from([target_a, target_b]));
            });
            back_to_a.join().unwrap();
        });
        assert_eq!(recorded(), BTreeSet::from([target_a, target_b]));

        // Once A's rule has replaced B's in the kernel, a later provision forgets B.
        provision(lock(), target_a, target_a, &|| ());
        assert_eq!(recorded(), BTreeSet::from([target_a]));
    }

    #[test]
    fn replaced_snat_targets_stay_recorded_until_the_current_rules_load() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("unifi-state.json");
        let current = Ipv4Addr::new(192, 0, 2, 2);
        record_snat_target(&state_path, Ipv4Addr::new(192, 0, 2, 1)).unwrap();
        record_snat_target(&state_path, current).unwrap();
        let gaps = BackstopSnatGaps {
            missing: BTreeMap::from([(None, vec![Ipv4Addr::new(198, 51, 100, 10)])]),
            unknown: None,
        };
        let left = settle_backstop_snat_with(
            &state_path,
            current,
            || gaps.clone(),
            |_| panic!("judged replaced targets before the current rules loaded"),
        );
        assert_eq!(left, gaps);
    }

    #[test]
    fn unprovision_deletes_unnamed_tracked_nat_and_leaves_a_renamed_attached_sla() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let mut client = FakeUnifi::new(
            vec![json!({
                "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "isp-original-sla"
            })],
            vec![],
        );
        client.0.sites[0].wan_slas.push(json!({
            "_id": "isp-original-sla",
            "name": "ISP Original SLA",
            "type": "CUSTOM",
            "target_server": "9.9.9.9"
        }));
        let ips = vec!["198.51.100.10".parse().unwrap()];
        provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();

        // Strip `description` from the first tracked NAT rule (absent description != explicit rename)
        // and externally rename the tracked WAN SLA while wan1 is still attached to it.
        if let Some(first_nat) = client.0.sites[0].nat.as_mut().unwrap().first_mut() {
            first_nat.as_object_mut().unwrap().remove("description");
        }
        let tracked_sla_id = crate::state::load_ledger(&state_path)
            .unwrap()
            .find_resource(KEY_WAN_SLA, ResourceKind::WanSla)
            .unwrap()
            .unifi_id
            .clone();
        for sla in &mut client.0.sites[0].wan_slas {
            if sla["_id"] == tracked_sla_id {
                sla["name"] = json!("Admin Repurposed SLA");
            }
        }

        unprovision_unifi(&cfg, &mut client, false, Some(&state_path)).unwrap();

        // Unnamed tracked NAT rule must have been deleted by exact _id.
        assert!(
            client.0.sites[0].nat.as_ref().unwrap().is_empty(),
            "unnamed tracked NAT rule must be deleted by exact _id"
        );
        // The renamed WAN SLA is the administrator's, and so is its use on the WAN.
        let site = &client.0.sites[0];
        assert_eq!(site.networks[0]["wan_sla"], json!(tracked_sla_id));
        let after = crate::state::load_ledger(&state_path).unwrap();
        assert!(after.prior.wan_slas.is_empty());

        let list = |values: &[Value]| json!(values);
        let slas: Vec<WanSla> = serde_json::from_value(list(&site.wan_slas)).unwrap();
        let networks: Vec<WNetwork> = serde_json::from_value(list(&site.networks)).unwrap();
        let prior = BTreeMap::from([("wan1".to_string(), "isp-original-sla".to_string())]);
        let notes = describe_forgotten_wan_slas(&prior, &slas, &networks);
        assert_eq!(notes.len(), 1);
        for name in ["\"WAN1\"", "\"Admin Repurposed SLA\"", "\"ISP Original SLA\""] {
            assert!(notes[0].contains(name), "{}", notes[0]);
        }

        let mut odd = networks.clone();
        odd[0].name = "WAN1\n\u{1b}[2J\u{9b}m Büro".to_string();
        let notes = describe_forgotten_wan_slas(&prior, &slas, &odd);
        assert!(
            notes[0].starts_with(r#"WAN "WAN1\n\u{1b}[2J\u{9b}m Büro" has"#),
            "{}",
            notes[0]
        );

        let gone = BTreeMap::from([("wan1".to_string(), "deleted-sla".to_string())]);
        let notes = describe_forgotten_wan_slas(&gone, &slas, &networks);
        assert!(
            notes[0].ends_with("one that UniFi no longer has (deleted-sla)"),
            "{}",
            notes[0]
        );

        // A WAN that has its earlier SLA again needs no word.
        let same = BTreeMap::from([("wan1".to_string(), tracked_sla_id)]);
        assert!(describe_forgotten_wan_slas(&same, &slas, &networks).is_empty());
    }

    #[test]
    fn provisioning_leaves_a_renamed_wan_sla_to_the_administrator() {
        for (icmp, unprovision_first) in [("[]", false), (r#"["1.1.1.1"]"#, false), (r#"["1.1.1.1"]"#, true)]
        {
            let dir = tempfile::tempdir().unwrap();
            let state_path = dir.path().join("unifi-state.json");
            let mut client = FakeUnifi::new(
                vec![json!({
                    "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "isp-sla"
                })],
                vec![],
            );
            client.0.sites[0]
                .wan_slas
                .push(json!({"_id": "isp-sla", "name": "ISP"}));
            let ips = vec!["198.51.100.10".parse().unwrap()];
            let cfg = parse_config_str("{}").unwrap();
            provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();
            let renamed = client.0.sites[0].networks[0]["wan_sla"].clone();
            for sla in &mut client.0.sites[0].wan_slas {
                if sla["_id"] == renamed {
                    sla["name"] = json!("Mine");
                }
            }

            let cfg = parse_config_str(&format!(r#"{{"unifi": {{"wan_sla_icmp": {icmp}}}}}"#)).unwrap();
            let dry_run = ProvisionOptions {
                dry_run: true,
                ..ready_opts()
            };
            if unprovision_first {
                unprovision_unifi(&cfg, &mut client, false, Some(&state_path)).unwrap();
            }
            let before = std::fs::read(&state_path).unwrap();
            provision_unifi(&cfg, &mut client, dry_run, &ips, Some(&state_path)).unwrap();
            assert_eq!(std::fs::read(&state_path).unwrap(), before);

            provision_unifi(&cfg, &mut client, ready_opts(), &ips, Some(&state_path)).unwrap();
            let site = &client.0.sites[0];
            assert!(
                site.wan_slas
                    .iter()
                    .any(|sla| sla["_id"] == renamed && sla["name"] == "Mine")
            );
            let ledger = crate::state::load_ledger(&state_path).unwrap();
            assert!(ledger.resources.iter().all(|res| renamed != res.unifi_id));
            if icmp == "[]" {
                assert_eq!(site.networks[0]["wan_sla"], renamed);
                assert!(ledger.prior.wan_slas.is_empty());
            } else {
                // The guard has a new one, and gives the WAN the administrator's back afterwards.
                assert_ne!(site.networks[0]["wan_sla"], renamed);
                unprovision_unifi(&cfg, &mut client, false, Some(&state_path)).unwrap();
                assert_eq!(client.0.sites[0].networks[0]["wan_sla"], renamed);
            }
        }
    }

    /// UniFi takes a single address only without its prefix, and lists it that way.
    #[test]
    fn a_single_address_is_allowed_once_and_stays_up_to_date() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let (mut fake, ips) = backstop_fixture();
        for (dst, address) in [
            ("203.0.113.1/32", "203.0.113.1"),
            ("203.0.113.1", "203.0.113.1"),
            ("203.0.113.2/31", "203.0.113.2/31"),
        ] {
            let extra =
                json!([{"kernel": true, "proto": "udp", "dst": dst, "dport": 51820, "comment": "wg"}]);
            let cfg = parse_config_str(&json!({"unifi": {"extra_allow": extra}}).to_string()).unwrap();
            provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
            let sent: Vec<&Value> = fake
                .nat_rules()
                .iter()
                .filter(|r| r["description"].as_str().unwrap().contains("wg"))
                .map(|r| &r["destination_filter"]["address"])
                .collect();
            assert_eq!(sent, [address], "{dst}");
            fake.0.requests.clear();
            provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
            assert!(fake.0.requests.iter().all(|(method, _)| method == "GET"), "{dst}");
        }
    }

    /// An administrator who renames a `Block GW` rule keeps it. The guard's allow rules still come
    /// before it, however many there are, in this run and in later ones that add or replace rules.
    #[test]
    fn allow_rules_come_before_a_renamed_block_rule() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let wans =
            ["wan1", "wan2"].map(|id| json!({"_id": id, "name": id, "purpose": "wan", "enabled": true}));
        let mut fake = FakeUnifi::new(wans.to_vec(), vec![]);
        let ips = ["198.51.100.10".parse().unwrap()];
        let cfg = |extra: &[&str]| {
            let extra: Vec<Value> = extra
                .iter()
                .map(|dst| json!({"dst": dst, "proto": "tcp", "dport": 443, "kernel": true}))
                .collect();
            parse_config_str(&json!({"unifi": {"extra_allow": extra}}).to_string()).unwrap()
        };
        let one = cfg(&["203.0.113.1/32"]);
        provision_unifi(&one, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        let first = fake.nat.as_mut().unwrap().iter_mut();
        let block = first
            .filter(|r| r["type"] == "SNAT")
            .min_by_key(|r| rule_index(r))
            .unwrap();
        block["description"] = json!("Mine");
        let mine = block.clone();

        let recreate = ProvisionOptions {
            force_recreate: true,
            ..ready_opts()
        };
        let two = cfg(&["203.0.113.2/32", "203.0.113.3/32"]);
        for (cfg, opts, allows) in [
            (&one, ready_opts(), 6),
            (&one, recreate, 6),
            (&two, ready_opts(), 8),
            (&one, ready_opts(), 6),
        ] {
            provision_unifi(cfg, &mut fake, opts, &ips, Some(&state_path)).unwrap();
            let rules = fake.nat_rules();
            assert!(rules.contains(&mine));
            let indices = |allow: bool| {
                rules
                    .iter()
                    .filter(move |r| is_exclude(r) == allow)
                    .map(rule_index)
            };
            assert_eq!((indices(true).count(), indices(false).count()), (allows, 3));
            assert!(indices(true).max() < indices(false).min(), "{rules:#?}");
            // Every rule the guard has is tracked, and a further run has nothing to change.
            assert_eq!(untracked_rules(&fake, &state_path), std::slice::from_ref(&mine));
            fake.0.requests.clear();
            provision_unifi(cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
            assert!(fake.0.requests.iter().all(|(method, _)| method == "GET"));
        }
    }

    /// A controller whose one WAN has the administrator's SLA `sla-a`, and an NTP server.
    fn settings_fixture() -> FakeUnifi {
        let mut fake = FakeUnifi::new(
            vec![json!({
                "_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": "sla-a"
            })],
            vec![],
        );
        for id in ["sla-a", "sla-b"] {
            fake.wan_slas.push(json!({"_id": id, "name": id}));
        }
        choose_ntp(&mut fake, "203.0.113.1");
        fake
    }

    /// An administrator chooses the NTP server `server` in UniFi.
    fn choose_ntp(fake: &mut FakeUnifi, server: &str) {
        let ntp = fake.settings.iter_mut().find(|s| s["key"] == "ntp").unwrap();
        ntp["setting_preference"] = json!("manual");
        ntp["ntp_server_1"] = json!(server);
        for other in ["ntp_server_2", "ntp_server_3", "ntp_server_4"] {
            ntp[other] = json!("");
        }
    }

    #[test]
    fn unprovisioning_leaves_an_ntp_setting_the_administrator_chose() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        choose_ntp(&mut fake, "203.0.113.2");
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.ntp()["ntp_server_1"], "203.0.113.2");
        assert!(load_ledger(&state_path).unwrap().prior.is_empty());
    }

    /// Other servers in the guard's config are the guard's own change, whether or not UniFi took it.
    #[test]
    fn an_ntp_change_of_the_guards_own_keeps_the_setting_to_restore() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        for (server, refused) in [("192.0.2.1", false), ("192.0.2.2", true), ("192.0.2.3", false)] {
            let cfg = parse_config_str(&format!(r#"{{"unifi": {{"ntp_servers": ["{server}"]}}}}"#)).unwrap();
            if refused {
                fake.0.fail.insert("/rest/setting/ntp".into(), 500);
            }
            let done = provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path));
            assert_eq!(done.is_err(), refused, "{done:?}");
            fake.0.fail.clear();
        }
        let cfg = parse_config_str("{}").unwrap();
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.ntp()["ntp_server_1"], "203.0.113.1");
    }

    /// An NTP server that the guard used before its config changed is the administrator's own once they
    /// choose it.
    #[test]
    fn a_server_the_guard_no_longer_uses_is_the_administrators_choice() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        for server in ["192.0.2.1", "192.0.2.2"] {
            let cfg = parse_config_str(&format!(r#"{{"unifi": {{"ntp_servers": ["{server}"]}}}}"#)).unwrap();
            provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        }
        choose_ntp(&mut fake, "192.0.2.1");
        let cfg = parse_config_str("{}").unwrap();
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.ntp()["ntp_server_1"], "192.0.2.1");
    }

    /// So is one from before a write whose reply was lost, once a later run found that write made.
    #[test]
    fn a_confirmed_ntp_change_leaves_only_its_own_setting_the_guards() {
        struct LoseNtpReply<'a>(&'a mut FakeUnifi);
        impl UnifiTransport for LoseNtpReply<'_> {
            fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
                let reply = self.0.request(method, path, body);
                if method == "PUT" && path.ends_with("/ntp") {
                    bail!("no reply");
                }
                reply
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        let cfg = |server: &str| {
            parse_config_str(&json!({"unifi": {"ntp_servers": [server]}}).to_string()).unwrap()
        };
        let run = |client: &mut dyn UnifiTransport, server: &str| {
            provision_unifi(&cfg(server), client, ready_opts(), &ips, Some(&state_path))
        };
        run(&mut fake, "192.0.2.1").unwrap();
        run(&mut LoseNtpReply(&mut fake), "192.0.2.2").unwrap_err();
        assert_eq!(fake.ntp()["ntp_server_1"], "192.0.2.2", "made all the same");
        run(&mut fake, "192.0.2.2").unwrap();
        choose_ntp(&mut fake, "192.0.2.1");
        unprovision_unifi(&cfg("192.0.2.2"), &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.ntp()["ntp_server_1"], "192.0.2.1");
    }

    /// So is one from before the administrator set the config's new servers by hand.
    #[test]
    fn an_administrators_setting_that_matches_the_config_ends_the_guards_claim() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        let cfg = |server: &str| {
            parse_config_str(&json!({"unifi": {"ntp_servers": [server]}}).to_string()).unwrap()
        };
        provision_unifi(
            &cfg("192.0.2.1"),
            &mut fake,
            ready_opts(),
            &ips,
            Some(&state_path),
        )
        .unwrap();
        choose_ntp(&mut fake, "192.0.2.2");
        provision_unifi(
            &cfg("192.0.2.2"),
            &mut fake,
            ready_opts(),
            &ips,
            Some(&state_path),
        )
        .unwrap();
        for server in ["192.0.2.2", "192.0.2.1"] {
            choose_ntp(&mut fake, server);
            let before = std::fs::read(&state_path).unwrap();
            unprovision_unifi(&cfg("192.0.2.2"), &mut fake, true, Some(&state_path)).unwrap();
            assert_eq!(fake.ntp()["ntp_server_1"], server);
            std::fs::write(&state_path, before).unwrap();
        }
    }

    /// The guard's SLA was deleted in UniFi and the WAN still names it: that is no choice of the
    /// administrator's, also after a run that made the new SLA and failed to attach it.
    #[test]
    fn a_deleted_sla_of_the_guards_keeps_the_one_to_restore() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        let guards = fake.networks[0]["wan_sla"].clone();
        fake.wan_slas.retain(|sla| sla["_id"] != guards);
        fake.0.fail.insert("/networkconf/wan1".into(), 500);
        provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap_err();
        fake.0.fail.clear();
        provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        assert_ne!(fake.networks[0]["wan_sla"], guards);
        unprovision_unifi(&cfg, &mut fake, false, Some(&state_path)).unwrap();
        assert_eq!(fake.networks[0]["wan_sla"], "sla-a");
    }

    /// `provision-unifi` replaces what an administrator chose since the last run: that is what
    /// `unprovision-unifi` restores, not what was there before the first run.
    #[test]
    fn provisioning_again_records_what_the_administrator_chose_since() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let cfg = parse_config_str("{}").unwrap();
        let ips = ["198.51.100.10".parse().unwrap()];
        let mut fake = settings_fixture();
        provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        choose_ntp(&mut fake, "203.0.113.2");
        fake.networks[0]["wan_sla"] = json!("sla-b");
        provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
        assert_ne!(fake.networks[0]["wan_sla"], "sla-b");
        unprovision_unifi(&cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.ntp()["ntp_server_1"], "203.0.113.2");
        assert_eq!(fake.networks[0]["wan_sla"], "sla-b");
    }

    #[test]
    fn a_renamed_firewall_group_is_left_to_the_administrator() {
        let names = |group: &Value, rule: &Value| {
            let id = &group["_id"];
            ["source_filter", "destination_filter"].iter().any(|filter| {
                rule[*filter]["firewall_group_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(id))
            })
        };
        for (config, name) in [
            ("{}", "PicketGuard:Gateway IPs"),
            ("{}", "PicketGuard:NTP Port"),
            (r#"{"backstop": {"enabled": false}}"#, "PicketGuard:Gateway IPs"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let state_path = dir.path().join("unifi-state.json");
            let wan = json!({"_id": "wan1", "name": "WAN1", "purpose": "wan", "enabled": true});
            let mut fake = FakeUnifi::new(vec![wan], vec![]);
            let (old, new) = (
                ["198.51.100.10".parse().unwrap()],
                ["198.51.100.20".parse().unwrap()],
            );
            let cfg = parse_config_str("{}").unwrap();
            provision_unifi(&cfg, &mut fake, ready_opts(), &old, Some(&state_path)).unwrap();
            let group = fake
                .firewall_groups
                .iter_mut()
                .find(|g| g["name"] == name)
                .unwrap();
            group["name"] = json!("Mine");
            let mine = group.clone();

            // Neither the watch service nor a dry run touches it.
            fake.0.requests.clear();
            let synced = sync_gateway_ip_group(&cfg, &mut fake, &old, Some(&state_path)).unwrap();
            let gateway_ips = name == "PicketGuard:Gateway IPs";
            assert_eq!(synced == GroupSyncOutcome::GroupRenamed, gateway_ips);
            let cfg = parse_config_str(config).unwrap();
            let before = std::fs::read(&state_path).unwrap();
            let dry_run = ProvisionOptions {
                dry_run: true,
                ..ready_opts()
            };
            provision_unifi(&cfg, &mut fake, dry_run, &new, Some(&state_path)).unwrap();
            assert!(fake.0.requests.iter().all(|(method, _)| method == "GET"));
            assert_eq!(std::fs::read(&state_path).unwrap(), before);

            provision_unifi(&cfg, &mut fake, ready_opts(), &new, Some(&state_path)).unwrap();
            assert!(fake.firewall_groups.contains(&mine));
            assert!(!fake.nat_rules().iter().any(|rule| names(&mine, rule)));
            if cfg.backstop.enabled {
                let own = fake.firewall_groups.iter().find(|g| g["name"] == name).unwrap();
                assert!(fake.nat_rules().iter().any(|rule| names(own, rule)));
                // The rules always name a group that exists: first the group, then the new rules, and
                // only then the old ones go.
                let at = |method: &str, path: &str| {
                    let mut found = fake.0.requests.iter();
                    found.position(|(m, p)| m == method && p.contains(path)).unwrap()
                };
                assert!(at("POST", "/firewallgroup") < at("POST", "/nat"));
                let last_new = fake
                    .0
                    .requests
                    .iter()
                    .rposition(|(m, p)| m == "POST" && p.contains("/nat"));
                assert!(last_new.unwrap() < at("DELETE", "/nat"));

                // Once is enough.
                fake.0.requests.clear();
                provision_unifi(&cfg, &mut fake, ready_opts(), &new, Some(&state_path)).unwrap();
                assert!(fake.0.requests.iter().all(|(method, _)| method == "GET"));
            }
            unprovision_unifi(&cfg, &mut fake, false, Some(&state_path)).unwrap();
            assert_eq!(fake.firewall_groups, [mine]);
            assert!(fake.nat_rules().is_empty());
        }
    }

    /// Refuses every new NAT rule.
    struct RefuseNatCreate<'a>(&'a mut FakeUnifi);

    impl UnifiTransport for RefuseNatCreate<'_> {
        fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            if method == "POST" && path.contains("/nat") {
                bail!("refused");
            }
            self.0.request(method, path, body)
        }
    }

    /// A run that stops at a refused rule leaves a note for the check, until a later run has all rules in
    /// place, also by finding them there, or takes them away.
    #[test]
    fn an_unfinished_run_is_noted_until_the_rules_are_complete() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("unifi-state.json");
        let (mut fake, ips) = backstop_fixture();
        let plain = parse_config_str("{}").unwrap();
        let extra = r#"{"unifi":{"extra_allow":[{"kernel":true,"proto":"esp","dst":"203.0.113.1"}]}}"#;
        let extra = parse_config_str(extra).unwrap();
        let noted = || load_ledger(&state_path).unwrap().nat_rules_unfinished;
        let run = |client: &mut dyn UnifiTransport, cfg: &GuardConfig| {
            provision_unifi(cfg, client, ready_opts(), &ips, Some(&state_path))
        };
        run(&mut RefuseNatCreate(&mut fake), &plain).unwrap_err();
        assert!(noted(), "the first run");
        run(&mut fake, &plain).unwrap();
        assert!(!noted());

        run(&mut RefuseNatCreate(&mut fake), &extra).unwrap_err();
        assert!(noted(), "a rule is missing beside the earlier ones");
        run(&mut fake, &plain).unwrap();
        assert!(!noted(), "the earlier ones are what the config asks for again");

        run(&mut RefuseNatCreate(&mut fake), &extra).unwrap_err();
        unprovision_unifi(&extra, &mut fake, false, Some(&state_path)).unwrap();
        assert!(!noted());
    }

    #[test]
    fn a_renamed_nat_rule_is_left_to_the_administrator() {
        let target = Ipv4Addr::new(192, 0, 2, 1);
        let block = "PicketGuard:Block GW";
        for (rename, enabled) in [("PicketGuard:Allow NTP", true), (block, true), (block, false)] {
            let dir = tempfile::tempdir().unwrap();
            let state_path = dir.path().join("unifi-state.json");
            let (mut fake, ips) = backstop_fixture();
            let mut cfg = cfg_with_target(target);
            provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
            let count = fake.nat_rules().len();
            let mut rules = fake.nat.as_mut().unwrap().iter_mut();
            let rule = rules
                .find(|r| r["description"].as_str().unwrap().starts_with(rename))
                .unwrap();
            rule["description"] = json!("Mine");
            let mine = rule.clone();

            cfg.backstop.enabled = enabled;
            let dry_run = ProvisionOptions {
                dry_run: true,
                ..ready_opts()
            };
            let before = std::fs::read(&state_path).unwrap();
            provision_unifi(&cfg, &mut fake, dry_run, &ips, Some(&state_path)).unwrap();
            assert_eq!(std::fs::read(&state_path).unwrap(), before);

            // A run that fails before the guard has its own again still counts the WAN to cover.
            if enabled {
                let mut failing = RefuseNatCreate(&mut fake);
                provision_unifi(&cfg, &mut failing, ready_opts(), &ips, Some(&state_path)).unwrap_err();
                assert_eq!(backstop_wans(&load_ledger(&state_path).unwrap()).expected, 1);
                assert!(fake.nat_rules().contains(&mine));
            }

            // Twice: a second run has nothing to change.
            for _ in 0..2 {
                fake.0.requests.clear();
                provision_unifi(&cfg, &mut fake, ready_opts(), &ips, Some(&state_path)).unwrap();
                assert_eq!(untracked_rules(&fake, &state_path), std::slice::from_ref(&mine));
                assert_eq!(fake.nat_rules().len(), if enabled { count + 1 } else { 1 });
                // It still sends traffic to the blackhole address, so it keeps the exemption.
                let ledger = load_ledger(&state_path).unwrap();
                let held = ledger.untracked_snat_targets.contains(&target);
                assert_eq!(held, mine["type"] == "SNAT" && rename == block);
            }
            assert!(fake.0.requests.iter().all(|(method, _)| method == "GET"));
        }
    }
}
