use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use picket_unifi::api::{
    ADDRESS_GROUP, FirewallGroup, Legacy, NtpSetting, PORT_GROUP, SlaAlert, SlaMonitor, WNetwork, WanSla,
    firewall_groups_path, nat_path, networks_path, settings_path, wan_slas_path,
};
use picket_unifi::client::{Client, Origin, Trust, is_html_document};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{GuardConfig, MAX_UNIFI_NAME_LEN};

/// The longest one request may take, its connection included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Most bytes of one reply.
const MAX_REPLY: u64 = 8 << 20;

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
            let text = String::from_utf8_lossy(&bytes);
            bail!("UniFi API {method} {path} failed ({status}): {text}");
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
    serde_json::from_slice(trimmed).map_err(|err| {
        if is_html_document(trimmed) {
            anyhow::anyhow!(
                "UniFi API {method} {path} returned an HTML response instead of JSON \
                 (the Network application may be starting or unavailable)"
            )
        } else {
            anyhow::Error::new(err).context(format!("invalid JSON from {method} {path}"))
        }
    })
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

pub struct ControllerLock(
    #[expect(dead_code, reason = "RAII guard keeping OS flock held until drop")] fs::File,
);

/// Acquires an exclusive advisory lock alongside `prior_state_path` so concurrent runs of
/// `provision-unifi`, `unprovision-unifi`, `check --repair`, and `watch` never race on controller
/// updates or `prior-unifi-state.json`.
pub fn acquire_controller_lock(prior_state_path: &Path) -> Result<ControllerLock> {
    let lock_path = prior_state_path.with_extension("lock");
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("cannot open controller lock {}", lock_path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot chmod controller lock {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("cannot acquire exclusive lock on {}", lock_path.display()))?;
    Ok(ControllerLock(file))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PriorUnifiState {
    #[serde(default)]
    pub wan_slas: BTreeMap<String, String>,
    pub ntp: Option<NtpSetting>,
}

impl PriorUnifiState {
    fn is_empty(&self) -> bool {
        self.wan_slas.is_empty() && self.ntp.is_none()
    }
}

fn load_prior_state(path: &Path) -> Result<PriorUnifiState> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("invalid prior state JSON in {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PriorUnifiState::default()),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn save_prior_state(path: &Path, state: &PriorUnifiState) -> Result<()> {
    if state.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err).with_context(|| format!("cannot remove {}", path.display())),
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(state).context("failed serializing prior UniFi state")?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot chmod {}", tmp.display()))?;
    file.write_all(&data)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot fsync {}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, path)
        .with_context(|| format!("cannot rename {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

/// GETs a legacy list.
fn list<T: DeserializeOwned>(client: &mut dyn UnifiTransport, path: &str) -> Result<Vec<T>> {
    let resp = client.request("GET", path, None)?;
    entries(resp, path)
}

/// The entries of a legacy reply.
fn entries<T: DeserializeOwned>(resp: Value, path: &str) -> Result<Vec<T>> {
    let reply: Legacy<T> = serde_json::from_value(resp)
        .with_context(|| format!("unexpected UniFi API response shape from {path}"))?;
    Ok(reply.ok(path)?)
}

fn expect_json_array<'a>(resp: &'a Value, endpoint: &str) -> Result<&'a [Value]> {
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

fn is_managed_nat_rule(rule: &Value, prefix: &str) -> bool {
    let Some(desc) = rule.get("description").and_then(Value::as_str) else {
        return false;
    };
    desc.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with(" - "))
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
        .filter(|n| n.purpose == "wan" && n.enabled != Some(false) && !n.id.is_empty())
        .cloned()
        .collect();
    if wans.is_empty() {
        bail!("no enabled WAN networkconf found on UniFi controller");
    }
    Ok(wans)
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

fn next_free_index(used: &mut BTreeSet<i64>, start: i64) -> i64 {
    let mut idx = start;
    while used.contains(&idx) {
        idx += 1;
    }
    used.insert(idx);
    idx
}

fn format_unifi_name(prefix: &str, suffix: &str) -> String {
    let full = format!("{prefix} - {suffix}");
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
    used_indices: &mut BTreeSet<i64>,
    excludes: &mut Vec<Value>,
    max_exclude_index: &mut i64,
) {
    let prefix = &cfg.backstop.rule_prefix;
    let src_filter = gateway_group_src_filter(&groups.gateway_ips);

    if let Some(icmp_gid) = &groups.icmp_targets {
        let idx = next_free_index(used_indices, 1);
        *max_exclude_index = (*max_exclude_index).max(idx);
        excludes.push(json!({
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
        }));
    }

    if let (Some(ntp_gid), Some(ntp_port_gid)) = (&groups.ntp_servers, &groups.ntp_port) {
        let idx = next_free_index(used_indices, 1);
        *max_exclude_index = (*max_exclude_index).max(idx);
        excludes.push(json!({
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
        }));
    }

    for (i, extra) in cfg.unifi.extra_allow.iter().enumerate() {
        let IpNet::V4(net) = extra.dst else { continue };
        let mut dst_filter = json!({
            "filter_type": "ADDRESS_AND_PORT",
            "address": net.to_string(),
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
        let idx = next_free_index(used_indices, 1);
        *max_exclude_index = (*max_exclude_index).max(idx);
        excludes.push(json!({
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
        }));
    }
}

pub fn plan_unifi_nat_rules(
    cfg: &GuardConfig,
    selected: &SelectedGateway,
    groups: &ManagedGroupIds,
    existing_nat_rules: &[Value],
    avoid_managed_indices: bool,
) -> Result<Vec<Value>> {
    let prefix = &cfg.backstop.rule_prefix;
    let mut used_indices: BTreeSet<i64> = existing_nat_rules
        .iter()
        .filter(|r| avoid_managed_indices || !is_managed_nat_rule(r, prefix))
        .filter_map(|r| r.get("rule_index").and_then(Value::as_i64))
        .collect();

    let none_filter = json!({ "filter_type": "NONE" });
    let bh_v4 = cfg.backstop.blackhole_ipv4.to_string();
    let total_wans = selected.wans.len();

    // Scope BOTH exclude rules (MASQUERADE + exclude: true, omitting dummy ip_address) and
    // blackhole rules (SNAT -> blackhole_ipv4) strictly to the managed UniFi Address Group
    // containing only the gateway's own IPv4 host addresses. ICMP targets and NTP servers also use
    // managed Firewall Groups so rule count stays constant regardless of VLAN/target count and
    // LAN/VLAN/VPN clients keep normal WAN masquerade.
    let mut excludes = Vec::new();
    let mut max_exclude_index: i64 = 0;

    for (wan_idx, wan) in selected.wans.iter().enumerate() {
        let wan_id = wan.id.as_str();
        let wtag = wan_tag(wan_idx, total_wans);
        push_wan_excludes(
            cfg,
            wan_id,
            &wtag,
            groups,
            &mut used_indices,
            &mut excludes,
            &mut max_exclude_index,
        );
    }

    let catch_all_start = (max_exclude_index + 1).max(10);
    let mut catch_alls = Vec::new();
    for (wan_idx, wan) in selected.wans.iter().enumerate() {
        let wan_id = wan.id.as_str();
        let wtag = wan_tag(wan_idx, total_wans);
        catch_alls.push(json!({
            "type": "SNAT",
            "enabled": true,
            "description": format_unifi_name(prefix, &format!("Block GW{wtag}")),
            "rule_index": next_free_index(&mut used_indices, catch_all_start),
            "ip_address": bh_v4,
            "protocol": "all",
            "logging": false,
            "exclude": false,
            "ip_version": "IPV4",
            "out_interface": wan_id,
            "source_filter": gateway_group_src_filter(&groups.gateway_ips),
            "destination_filter": none_filter,
        }));
    }

    let mut planned = excludes;
    planned.extend(catch_alls);
    Ok(planned)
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

fn normalize_nat_rule(rule: &Value) -> BTreeMap<String, Value> {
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

fn detach_and_delete_managed_sla(
    cfg: &GuardConfig,
    sla_id: &str,
    all_slas: &[WanSla],
    networkconfs: &[WNetwork],
    prior_state: &mut PriorUnifiState,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let sla_name = &cfg.backstop.wan_sla_name;
    let valid_sla_ids: BTreeSet<&str> = all_slas
        .iter()
        .map(|s| s.id.as_str())
        .filter(|id| *id != sla_id)
        .collect();

    for wan in networkconfs {
        if !wan.id.is_empty() && wan.wan_sla.as_deref() == Some(sla_id) {
            let wan_id = wan.id.as_str();
            let restore_id = prior_state
                .wan_slas
                .get(wan_id)
                .filter(|prev| !prev.is_empty() && valid_sla_ids.contains(prev.as_str()))
                .cloned()
                .unwrap_or_default();
            if dry_run {
                println!("[dry-run] PUT networkconf/{wan_id} wan_sla={restore_id:?}");
            } else {
                let body = json!({ "wan_sla": restore_id });
                let _ = client.request("PUT", &networks_path(site, Some(wan_id)), Some(&body))?;
                let _ = prior_state.wan_slas.remove(wan_id);
                let name = wan.name.as_str();
                if restore_id.is_empty() {
                    println!("Detached Custom WAN SLA from WAN '{name}' (restored default).");
                } else {
                    println!("Restored prior WAN SLA ({restore_id}) on WAN '{name}'.");
                }
            }
        }
    }

    if dry_run {
        println!("[dry-run] DELETE wan-slas/{sla_id}");
    } else {
        let _ = client.request("DELETE", &wan_slas_path(site, Some(sla_id)), None)?;
        println!("Deleted Custom WAN SLA '{sla_name}' ({sla_id}).");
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
                "Custom WAN SLA '{}' ({id}) already matches config.",
                cfg.backstop.wan_sla_name
            );
            return Ok(id);
        }
        let updated = json!(updated);
        if dry_run {
            println!("[dry-run] PUT wan-slas/{id}: {updated}");
        } else {
            let _ = client.request("PUT", &wan_slas_path(site, Some(&id)), Some(&updated))?;
            println!("Updated Custom WAN SLA '{}' ({id}).", cfg.backstop.wan_sla_name);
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
    println!("Created Custom WAN SLA '{}' ({id}).", cfg.backstop.wan_sla_name);
    Ok(id)
}

fn attach_wan_sla_to_wans(
    site: &str,
    client: &mut dyn UnifiTransport,
    wans: &[WNetwork],
    sla_id: &str,
    dry_run: bool,
    prior_state: &mut PriorUnifiState,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    for wan in wans {
        let wan_id = wan.id.as_str();
        let prev_sla = wan.wan_sla.as_deref().unwrap_or("");
        if prev_sla == sla_id {
            continue;
        }
        let name = wan.name.as_str();
        if dry_run {
            println!("[dry-run] PUT networkconf/{wan_id} wan_sla={sla_id} (prior wan_sla={prev_sla:?})");
            continue;
        }
        println!("Prior WAN '{name}' ({wan_id}) wan_sla: {prev_sla:?}");
        if !prior_state.wan_slas.contains_key(wan_id) {
            prior_state
                .wan_slas
                .insert(wan_id.to_string(), prev_sla.to_string());
            if let Some(p) = prior_state_path {
                save_prior_state(p, prior_state)?;
            }
        }
        let body = json!({ "wan_sla": sla_id });
        let _ = client.request("PUT", &networks_path(site, Some(wan_id)), Some(&body))?;
        println!("Attached Custom WAN SLA to WAN '{name}'.");
    }
    Ok(())
}

fn list_wan_slas(site: &str, client: &mut dyn UnifiTransport) -> Result<Vec<WanSla>> {
    let path = wan_slas_path(site, None);
    let resp = client.request("GET", &path, None)?;
    let slas: Vec<WanSla> = serde_json::from_value(resp)
        .with_context(|| format!("unexpected UniFi API response shape from {path}"))?;
    if slas.iter().any(|s| s.id.is_empty()) {
        bail!("{path}: a WAN SLA without an _id");
    }
    Ok(slas)
}

fn reconcile_wan_sla(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    wans: &[WNetwork],
    networkconfs: &[WNetwork],
    dry_run: bool,
    prior_state: &mut PriorUnifiState,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let slas = list_wan_slas(site, client)?;
    let existing_sla = slas.iter().find(|s| s.name == cfg.backstop.wan_sla_name);

    if let Some(desired) = plan_wan_sla(cfg) {
        let sla_id = ensure_managed_wan_sla(cfg, client, existing_sla, &desired, dry_run)?;
        return attach_wan_sla_to_wans(
            site,
            client,
            wans,
            &sla_id,
            dry_run,
            prior_state,
            prior_state_path,
        );
    }

    if let Some(existing) = existing_sla {
        detach_and_delete_managed_sla(
            cfg,
            &existing.id,
            &slas,
            networkconfs,
            prior_state,
            client,
            dry_run,
        )?;
        if !dry_run && let Some(p) = prior_state_path {
            save_prior_state(p, prior_state)?;
        }
    }
    Ok(())
}

fn reconcile_ntp(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
    prior_state: &mut PriorUnifiState,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    if !cfg.backstop.manage_ntp || cfg.unifi.ntp_servers.is_empty() {
        return Ok(());
    }
    let site = &cfg.backstop.site;
    let settings: Vec<Value> = list(client, &settings_path(site, None))?;
    let current = settings
        .into_iter()
        .find(|s| s.get("key").and_then(Value::as_str) == Some("ntp"))
        .map(serde_json::from_value::<NtpSetting>)
        .transpose()
        .context("unexpected shape of the UniFi ntp setting")?;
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
        return Ok(());
    }
    let desired_ntp = json!(desired);
    if dry_run {
        println!("[dry-run] PUT rest/setting/ntp: {desired_ntp}");
        return Ok(());
    }
    if let Some(snapshot) = current {
        println!("Prior UniFi NTP setting: {}", json!(snapshot));
        if prior_state.ntp.is_none() {
            prior_state.ntp = Some(snapshot);
            if let Some(p) = prior_state_path {
                save_prior_state(p, prior_state)?;
            }
        }
    }
    let _ = client.request("PUT", &settings_path(site, Some("ntp")), Some(&desired_ntp))?;
    println!("Configured manual UniFi NTP servers: {servers:?}.");
    Ok(())
}

fn delete_managed_nat_rules(client: &mut dyn UnifiTransport, site: &str, managed: &[&Value]) -> Result<()> {
    for old in managed {
        let id = old
            .get("_id")
            .and_then(Value::as_str)
            .context("managed NAT rule missing _id")?;
        let _ = client.request("DELETE", &nat_path(site, Some(id)), None)?;
    }
    Ok(())
}

fn list_firewall_groups(site: &str, client: &mut dyn UnifiTransport) -> Result<Vec<FirewallGroup>> {
    let path = firewall_groups_path(site, None);
    let groups: Vec<FirewallGroup> = list(client, &path)?;
    if groups.iter().any(|g| g.id.is_empty()) {
        bail!("{path}: a firewall group without an _id");
    }
    Ok(groups)
}

fn find_firewall_group<'a>(
    groups: &'a [FirewallGroup],
    group_name: &str,
    group_type: &str,
) -> Option<&'a FirewallGroup> {
    groups
        .iter()
        .find(|g| g.name == group_name && g.group_type == group_type)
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

/// Creates or updates one managed UniFi Firewall Group (`address-group` or `port-group`).
/// Returns `(group_id, changed)`.
fn reconcile_firewall_group(
    site: &str,
    existing_groups: &[FirewallGroup],
    group_name: &str,
    group_type: &str,
    desired_members: &[String],
    dry_run: bool,
    client: &mut dyn UnifiTransport,
) -> Result<(String, bool)> {
    let payload = json!(FirewallGroup {
        id: String::new(),
        name: group_name.to_string(),
        group_type: group_type.to_string(),
        group_members: desired_members.to_vec(),
    });

    if let Some(cur) = find_firewall_group(existing_groups, group_name, group_type) {
        let id = cur.id.clone();
        if same_members(&cur.group_members, desired_members) {
            println!("UniFi Firewall Group '{group_name}' ({id}) already matches config.");
            return Ok((id, false));
        }
        if dry_run {
            println!("[dry-run] PUT firewallgroup/{id}: {payload}");
        } else {
            let _ = client.request("PUT", &firewall_groups_path(site, Some(&id)), Some(&payload))?;
            println!("Updated UniFi Firewall Group '{group_name}' ({id}) with {desired_members:?}.");
        }
        return Ok((id, true));
    }

    if dry_run {
        println!("[dry-run] POST firewallgroup: {payload}");
        return Ok((format!("<new-group:{group_name}>"), true));
    }
    let path = firewall_groups_path(site, None);
    let created = client.request("POST", &path, Some(&payload))?;
    let id = entries::<FirewallGroup>(created, &path)?
        .into_iter()
        .map(|g| g.id)
        .find(|id| !id.is_empty())
        .context("created firewallgroup missing _id")?;
    println!("Created UniFi Firewall Group '{group_name}' ({id}) with {desired_members:?}.");
    Ok((id, true))
}

fn delete_firewall_group_if_present(
    site: &str,
    existing_groups: &[FirewallGroup],
    group_name: &str,
    group_type: &str,
    dry_run: bool,
    client: &mut dyn UnifiTransport,
) -> Result<()> {
    let Some(group) = find_firewall_group(existing_groups, group_name, group_type) else {
        return Ok(());
    };
    let id = &group.id;
    if dry_run {
        println!("[dry-run] DELETE firewallgroup/{id} ('{group_name}')");
    } else {
        let _ = client.request("DELETE", &firewall_groups_path(site, Some(id)), None)?;
        println!("Deleted UniFi Firewall Group '{group_name}' ({id}).");
    }
    Ok(())
}

fn delete_all_managed_groups(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let prefix = &cfg.backstop.rule_prefix;
    let existing = list_firewall_groups(site, client)?;
    for (name, gtype) in [
        (gateway_ip_group_name(prefix), ADDRESS_GROUP),
        (icmp_targets_group_name(prefix), ADDRESS_GROUP),
        (ntp_servers_group_name(prefix), ADDRESS_GROUP),
        (ntp_port_group_name(prefix), PORT_GROUP),
    ] {
        delete_firewall_group_if_present(site, &existing, &name, gtype, dry_run, client)?;
    }
    Ok(())
}

fn reconcile_managed_groups(
    cfg: &GuardConfig,
    selected: &SelectedGateway,
    existing_groups: &[FirewallGroup],
    dry_run: bool,
    client: &mut dyn UnifiTransport,
) -> Result<(ManagedGroupIds, bool)> {
    let site = &cfg.backstop.site;
    let prefix = &cfg.backstop.rule_prefix;

    let gw_members: Vec<String> = selected.gateway_ips.iter().map(ToString::to_string).collect();
    let (gateway_ips, mut any_changed) = reconcile_firewall_group(
        site,
        existing_groups,
        &gateway_ip_group_name(prefix),
        ADDRESS_GROUP,
        &gw_members,
        dry_run,
        client,
    )?;

    let icmp_members = collect_ipv4_strings(&cfg.unifi.wan_sla_icmp);
    let icmp_targets = if icmp_members.is_empty() {
        None
    } else {
        let (id, changed) = reconcile_firewall_group(
            site,
            existing_groups,
            &icmp_targets_group_name(prefix),
            ADDRESS_GROUP,
            &icmp_members,
            dry_run,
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
            existing_groups,
            &ntp_servers_group_name(prefix),
            ADDRESS_GROUP,
            &ntp_members,
            dry_run,
            client,
        )?;
        let port_members = vec!["123".to_string()];
        let (port_id, port_changed) = reconcile_firewall_group(
            site,
            existing_groups,
            &ntp_port_group_name(prefix),
            PORT_GROUP,
            &port_members,
            dry_run,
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

fn cleanup_unused_optional_groups(
    cfg: &GuardConfig,
    groups: &ManagedGroupIds,
    existing_groups: &[FirewallGroup],
    dry_run: bool,
    client: &mut dyn UnifiTransport,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let prefix = &cfg.backstop.rule_prefix;
    if groups.icmp_targets.is_none() {
        delete_firewall_group_if_present(
            site,
            existing_groups,
            &icmp_targets_group_name(prefix),
            ADDRESS_GROUP,
            dry_run,
            client,
        )?;
    }
    if groups.ntp_servers.is_none() {
        delete_firewall_group_if_present(
            site,
            existing_groups,
            &ntp_servers_group_name(prefix),
            ADDRESS_GROUP,
            dry_run,
            client,
        )?;
        delete_firewall_group_if_present(
            site,
            existing_groups,
            &ntp_port_group_name(prefix),
            PORT_GROUP,
            dry_run,
            client,
        )?;
    }
    Ok(())
}

fn reconcile_nat_backstop(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    opts: ProvisionOptions,
    selected: &SelectedGateway,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let nat_endpoint = nat_path(site, None);
    let nat_resp = client.request("GET", &nat_endpoint, None)?;
    let nat_list = expect_json_array(&nat_resp, &nat_endpoint)?;
    let prefix = &cfg.backstop.rule_prefix;
    let mut managed: Vec<&Value> = nat_list
        .iter()
        .filter(|r| is_managed_nat_rule(r, prefix))
        .collect();
    managed.sort_by_key(|r| r.get("rule_index").and_then(Value::as_i64).unwrap_or(0));

    if !cfg.backstop.enabled {
        if managed.is_empty() {
            println!("Backstop disabled; no managed UniFi SNAT rules present.");
        } else if opts.dry_run {
            println!(
                "[dry-run] Backstop disabled; would delete {} managed UniFi SNAT rules.",
                managed.len()
            );
        } else {
            delete_managed_nat_rules(client, site, &managed)?;
            println!(
                "Backstop disabled; deleted {} managed UniFi SNAT rules.",
                managed.len()
            );
        }
        delete_all_managed_groups(cfg, client, opts.dry_run)?;
        return Ok(());
    }

    if !opts.dry_run && !opts.force && !opts.nat_exemption_ready {
        bail!(
            "PICKET-EGRESS-NAT exemption is not active in IPv4 *nat POSTROUTING; provisioning \
             UniFi SNAT backstop now would blackhole Picket. Run 'provision-unifi --prep-only', \
             then 'apply' (or 'systemctl start picket-unifi-guard.service'), then 'provision-unifi' \
             (or pass --force to bypass this check)."
        );
    }

    let existing_groups = list_firewall_groups(site, client)?;
    let (groups, groups_changed) =
        reconcile_managed_groups(cfg, selected, &existing_groups, opts.dry_run, client)?;

    let mut desired_for_cmp = plan_unifi_nat_rules(cfg, selected, &groups, nat_list, false)?;
    desired_for_cmp.sort_by_key(|r| r.get("rule_index").and_then(Value::as_i64).unwrap_or(0));

    let cur_norm: Vec<_> = managed.iter().map(|r| normalize_nat_rule(r)).collect();
    let des_norm: Vec<_> = desired_for_cmp.iter().map(normalize_nat_rule).collect();
    // If a firewall group was just updated in place, udapi-server automatically reloads the ipset;
    // only force-recreate NAT rules when kernel rules were missing despite unchanged groups.
    if (!opts.force_recreate || groups_changed) && cur_norm == des_norm {
        println!(
            "UniFi SNAT backstop already up to date ({} rules).",
            managed.len()
        );
        cleanup_unused_optional_groups(cfg, &groups, &existing_groups, opts.dry_run, client)?;
        return Ok(());
    }

    // Plan non-colliding indices against BOTH unmanaged and old managed rules so we can create
    // the new backstop rules BEFORE deleting the old ones (no unguarded gap on mid-way error).
    let mut desired_create = plan_unifi_nat_rules(cfg, selected, &groups, nat_list, true)?;
    desired_create.sort_by_key(|r| r.get("rule_index").and_then(Value::as_i64).unwrap_or(0));

    if opts.dry_run {
        println!(
            "[dry-run] Would create {} new managed NAT rules and then delete {} previous rules:",
            desired_create.len(),
            managed.len()
        );
        for r in &desired_create {
            println!("  {r}");
        }
        cleanup_unused_optional_groups(cfg, &groups, &existing_groups, true, client)?;
        return Ok(());
    }

    for rule in &desired_create {
        let _ = client.request("POST", &nat_endpoint, Some(rule))?;
    }
    delete_managed_nat_rules(client, site, &managed)?;
    println!(
        "Provisioned {} UniFi SNAT backstop rules (replaced {} previous).",
        desired_create.len(),
        managed.len()
    );
    cleanup_unused_optional_groups(cfg, &groups, &existing_groups, false, client)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSyncOutcome {
    UpToDate,
    Updated,
    GroupMissing,
}

/// Refreshes only the managed `Gateway IPs` UniFi Address Group in place when it already exists.
/// Unlike `provision_unifi`, this never creates missing NAT rules, WAN SLAs, or NTP settings, so
/// an event-driven watcher can safely sync DHCP WAN / VLAN IP changes without undoing
/// `unprovision-unifi` or touching unrelated controller state.
pub fn sync_gateway_ip_group(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    local_gateway_ips: &[Ipv4Addr],
) -> Result<GroupSyncOutcome> {
    let site = &cfg.backstop.site;
    let networkconfs: Vec<WNetwork> = list(client, &networks_path(site, None))?;
    let selected = select_wans_and_gateway_ips(cfg, &networkconfs, local_gateway_ips)?;

    let existing_groups = list_firewall_groups(site, client)?;
    let group_name = gateway_ip_group_name(&cfg.backstop.rule_prefix);
    let Some(cur) = find_firewall_group(&existing_groups, &group_name, ADDRESS_GROUP) else {
        return Ok(GroupSyncOutcome::GroupMissing);
    };
    let id = &cur.id;
    let desired_members: Vec<String> = selected.gateway_ips.iter().map(ToString::to_string).collect();
    if same_members(&cur.group_members, &desired_members) {
        return Ok(GroupSyncOutcome::UpToDate);
    }

    let payload = json!(FirewallGroup {
        id: String::new(),
        name: group_name.clone(),
        group_type: ADDRESS_GROUP.to_string(),
        group_members: desired_members.clone(),
    });
    let _ = client.request("PUT", &firewall_groups_path(site, Some(id)), Some(&payload))?;
    println!("Updated UniFi Firewall Group '{group_name}' ({id}) with {desired_members:?}.");
    Ok(GroupSyncOutcome::Updated)
}

pub fn provision_unifi(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    opts: ProvisionOptions,
    local_gateway_ips: &[Ipv4Addr],
    prior_state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let networkconfs: Vec<WNetwork> = list(client, &networks_path(site, None))?;

    let selected = if cfg.backstop.enabled && !opts.prep_only {
        select_wans_and_gateway_ips(cfg, &networkconfs, local_gateway_ips)?
    } else {
        SelectedGateway {
            wans: enabled_wans(&networkconfs)?,
            gateway_ips: Vec::new(),
        }
    };

    let mut prior_state = match prior_state_path {
        Some(p) => load_prior_state(p)?,
        None => PriorUnifiState::default(),
    };

    reconcile_wan_sla(
        cfg,
        client,
        &selected.wans,
        &networkconfs,
        opts.dry_run,
        &mut prior_state,
        prior_state_path,
    )?;
    reconcile_ntp(cfg, client, opts.dry_run, &mut prior_state, prior_state_path)?;

    if opts.prep_only {
        println!("Prep-only complete (WAN SLA + NTP provisioned; SNAT backstop skipped).");
        return Ok(());
    }

    reconcile_nat_backstop(cfg, client, opts, &selected)
}

pub fn unprovision_unifi(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    restore_ntp: bool,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let prefix = &cfg.backstop.rule_prefix;

    let mut prior_state = match prior_state_path {
        Some(p) => load_prior_state(p)?,
        None => PriorUnifiState::default(),
    };

    let nat_endpoint = nat_path(site, None);
    let nat_resp = client.request("GET", &nat_endpoint, None)?;
    let nat_list = expect_json_array(&nat_resp, &nat_endpoint)?;
    let mut deleted = 0_usize;
    for old in nat_list {
        if is_managed_nat_rule(old, prefix) {
            let id = old
                .get("_id")
                .and_then(Value::as_str)
                .context("managed NAT rule missing _id")?;
            let _ = client.request("DELETE", &nat_path(site, Some(id)), None)?;
            deleted += 1;
        }
    }
    println!("Deleted {deleted} managed UniFi SNAT rules.");

    // Delete managed Firewall Groups AFTER deleting NAT rules that reference them.
    delete_all_managed_groups(cfg, client, false)?;

    let slas = list_wan_slas(site, client)?;
    if let Some(found) = slas.iter().find(|s| s.name == cfg.backstop.wan_sla_name) {
        let networkconfs: Vec<WNetwork> = list(client, &networks_path(site, None))?;
        detach_and_delete_managed_sla(
            cfg,
            &found.id,
            &slas,
            &networkconfs,
            &mut prior_state,
            client,
            false,
        )?;
    }

    if restore_ntp {
        if let Some(prior) = prior_state.ntp.take() {
            let body = json!(prior);
            let _ = client.request("PUT", &settings_path(site, Some("ntp")), Some(&body))?;
            println!("Restored UniFi NTP setting: {body}.");
        } else {
            println!("No saved prior UniFi NTP setting to restore; leaving UniFi NTP unchanged.");
        }
    }

    if let Some(p) = prior_state_path {
        save_prior_state(p, &prior_state)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use picket_unifi::testkit::{Site, State};

    use super::*;
    use crate::config::parse_config_str;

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
                bail!("{method} {path} failed ({status}): {reply:?}");
            }
            Ok(reply.unwrap_or_default())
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
    fn provision_is_idempotent_preserves_user_rules_and_restores_prior_state() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("prior-unifi-state.json");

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
        // 4 managed firewall groups (Gateway IPs, ICMP Targets, NTP Servers, NTP Port) and
        // 1 WAN * (1 ICMP exclude + 1 NTP exclude + 1 blackhole) = 3 managed + 1 user = 4
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(fake.firewall_groups.len(), 4);
        assert!(
            fake.firewall_groups
                .iter()
                .all(|g| g["name"].as_str().unwrap().chars().count() <= MAX_UNIFI_NAME_LEN)
        );
        assert_eq!(fake.nat_rules().len(), 4);
        assert_eq!(fake.nat_rules()[0]["_id"], "user-nat-1");
        let managed: Vec<&Value> = fake
            .nat_rules()
            .iter()
            .filter(|r| is_managed_nat_rule(r, &cfg.backstop.rule_prefix))
            .collect();
        assert_eq!(managed.len(), 3);
        assert!(managed.iter().all(|r| r["rule_index"].as_i64() != Some(1)));
        // Every managed rule name must fit UniFi's 32-char UI limit, every managed rule
        // (both excludes and blackholes) must reference the positive gateway IP group,
        // Allow rules must use MASQUERADE+exclude with no dummy ip_address, and Block rules
        // must use SNAT with the blackhole IPv4.
        let gw_group_id = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "Picket Guard - Gateway IPs")
            .unwrap()["_id"]
            .as_str()
            .unwrap();
        assert!(managed.iter().all(|r| {
            r["description"].as_str().unwrap().chars().count() <= MAX_UNIFI_NAME_LEN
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
            .find(|r| r["description"] == "Picket Guard - wg-peer")
            .unwrap();
        assert_eq!(wg_rule["type"], "MASQUERADE");
        assert_eq!(wg_rule["exclude"], true);
        assert!(wg_rule.get("ip_address").is_none());

        // Unprovision removes managed NAT rules, then all managed firewall groups, then restores SLA + NTP
        fake.0.requests.clear();
        unprovision_unifi(&extra_cfg, &mut fake, true, Some(&state_path)).unwrap();
        // The controller deletes a group whether or not a rule still names it.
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

        // Ownership boundary: an unrelated rule starting with the same prefix (without ` - `) must never be touched
        let lookalike = json!({
            "_id": "user-lookalike",
            "type": "SNAT",
            "enabled": true,
            "description": "Picket Guard for lab",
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
    fn disabling_backstop_or_emptying_wan_sla_cleans_up_controller() {
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, None).unwrap();
        assert_eq!(fake.nat_rules().len(), 3);
        assert_eq!(fake.firewall_groups.len(), 4);
        assert_eq!(fake.wan_slas.len(), 1);

        // Emptying wan_sla_icmp and ntp_servers while keeping backstop enabled must drop Allow
        // rules and delete the unused ICMP/NTP firewall groups while keeping Gateway IPs + Block.
        let empty_targets_cfg =
            parse_config_str(r#"{"unifi":{"wan_sla_icmp":[],"ntp_servers":[]}}"#).unwrap();
        provision_unifi(&empty_targets_cfg, &mut fake, ready_opts(), &local_ips, None).unwrap();
        assert_eq!(fake.nat_rules().len(), 1);
        assert_eq!(fake.firewall_groups.len(), 1);
        assert_eq!(fake.firewall_groups[0]["name"], "Picket Guard - Gateway IPs");
        assert!(fake.wan_slas.is_empty());
        assert_eq!(fake.networks[0]["wan_sla"], "");

        let disabled_cfg =
            parse_config_str(r#"{"backstop":{"enabled":false},"unifi":{"wan_sla_icmp":[]}}"#).unwrap();
        provision_unifi(&disabled_cfg, &mut fake, ready_opts(), &local_ips, None).unwrap();
        assert!(fake.nat_rules().is_empty());
        assert!(fake.firewall_groups.is_empty());
        assert!(fake.wan_slas.is_empty());
        assert_eq!(fake.networks[0]["wan_sla"], "");
    }

    #[test]
    fn multi_vlan_vpn_and_dhcp_wan_rotation_update_single_group_without_nat_churn() {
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
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips_v1, None).unwrap();

        // Rule count stays constant (3 per WAN) even with 4 gateway IPs, 2 ICMP targets, and 2 NTP servers.
        assert_eq!(fake.nat_rules().len(), 3);
        assert_eq!(fake.firewall_groups.len(), 4);
        let gw_group = fake
            .firewall_groups
            .iter()
            .find(|g| g["name"] == "Picket Guard - Gateway IPs")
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
            BTreeSet::from(["203.0.113.200", "198.51.100.1", "203.0.113.1", "198.51.100.129",])
        );
        // A client on VLAN99 (203.0.113.50) is never in the gateway IP group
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
        provision_unifi(&cfg, &mut fake, repair_opts, &local_ips_v2, None).unwrap();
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
            .find(|g| g["name"] == "Picket Guard - Gateway IPs")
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
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "wan-2", "name": "WAN2", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_ips = [Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, None).unwrap();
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

        // Mid-way POST failure must keep existing managed rules intact
        let updated = parse_config_str(
            r#"{"unifi":{"extra_allow":[{"kernel":true,"proto":"udp","dst":"203.0.113.50/32","dport":51820,"comment":"wg"}]}}"#,
        )
        .unwrap();
        fake.0.refuse_nat_create = true;
        assert!(provision_unifi(&updated, &mut fake, ready_opts(), &local_ips, None).is_err());
        assert_eq!(fake.nat_rules().len(), 6);

        // Unexpected API JSON shape must fail loudly instead of reporting 0 deleted
        fake.0.nat_list_reply = Some(json!({ "unexpected": true }));
        assert!(unprovision_unifi(&cfg, &mut fake, false, None).is_err());
    }

    #[test]
    fn sync_gateway_ip_group_updates_in_place_and_never_provisions_when_absent() {
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let local_v1 = [Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 1)];
        let mut fake = FakeUnifi::new(ncs, vec![]);

        // Before provisioning (or after unprovision-unifi), sync must return GroupMissing with zero writes.
        assert_eq!(
            sync_gateway_ip_group(&cfg, &mut fake, &local_v1).unwrap(),
            GroupSyncOutcome::GroupMissing
        );
        assert!(fake.0.requests.iter().all(|(m, _)| m == "GET"));
        assert!(fake.nat_rules().is_empty());
        assert!(fake.firewall_groups.is_empty());

        // After provisioning, unchanged IPs return UpToDate with zero writes.
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_v1, None).unwrap();
        fake.0.requests.clear();
        assert_eq!(
            sync_gateway_ip_group(&cfg, &mut fake, &local_v1).unwrap(),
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
            sync_gateway_ip_group(&cfg, &mut fake, &local_v2).unwrap(),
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
            .find(|g| g["name"] == "Picket Guard - Gateway IPs")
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
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("prior-unifi-state.json");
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
}
