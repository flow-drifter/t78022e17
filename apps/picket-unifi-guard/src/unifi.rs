use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{GuardConfig, validate_controller_url};

pub trait UnifiTransport {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value>;
}

pub struct HttpUnifiClient {
    base_url: String,
    api_key_header: HeaderValue,
    client: reqwest::Client,
    rt: tokio::runtime::Runtime,
}

impl HttpUnifiClient {
    pub fn new(base_url: &str, api_key: String, insecure_tls: bool) -> Result<Self> {
        let validated_url = validate_controller_url(base_url, insecure_tls)?;
        let mut api_key_header = HeaderValue::from_str(&api_key)
            .context("UniFi API key contains invalid HTTP header characters")?;
        api_key_header.set_sensitive(true);

        if rustls::crypto::CryptoProvider::get_default().is_none() {
            rustls::crypto::aws_lc_rs::default_provider()
                .install_default()
                .map_err(|_| anyhow::anyhow!("failed installing AWS-LC rustls crypto provider"))?;
        }

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .danger_accept_invalid_certs(insecure_tls)
            .timeout(Duration::from_secs(15))
            .build()
            .context("failed to build reqwest client")?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed to start tokio runtime")?;

        Ok(Self {
            base_url: validated_url,
            api_key_header,
            client,
            rt,
        })
    }
}

impl UnifiTransport for HttpUnifiClient {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let parsed_method = reqwest::Method::from_bytes(method.as_bytes())
            .with_context(|| format!("invalid HTTP method: {method}"))?;

        self.rt.block_on(async {
            let mut req = self
                .client
                .request(parsed_method, &url)
                .header("Accept", "application/json")
                .header("X-API-KEY", self.api_key_header.clone());
            if let Some(payload) = body {
                req = req.json(payload);
            }
            let resp = req
                .send()
                .await
                .with_context(|| format!("UniFi API request {method} {path} failed"))?;
            let status = resp.status();
            let text = resp
                .text()
                .await
                .with_context(|| format!("failed reading response body for {method} {path}"))?;
            if status.is_redirection() {
                bail!(
                    "UniFi API {method} {path} returned redirect ({status}); redirects are refused to protect X-API-KEY"
                );
            }
            if !status.is_success() {
                bail!("UniFi API {method} {path} failed ({status}): {text}");
            }
            if text.trim().is_empty() {
                Ok(Value::Null)
            } else {
                serde_json::from_str(&text)
                    .with_context(|| format!("invalid JSON from {method} {path}"))
            }
        })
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

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PriorUnifiState {
    #[serde(default)]
    pub wan_slas: BTreeMap<String, String>,
    pub ntp: Option<Value>,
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

fn expect_data_array<'a>(resp: &'a Value, endpoint: &str) -> Result<&'a [Value]> {
    resp.get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .with_context(|| {
            format!("unexpected UniFi API response shape from {endpoint} (expected object with 'data' array)")
        })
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
    pub wans: Vec<Value>,
    pub gateway_ips: Vec<Ipv4Addr>,
}

fn extract_gateway_ipv4_from_subnet(network: &Value) -> Option<Ipv4Addr> {
    let raw = network.get("ip_subnet").and_then(Value::as_str)?.trim();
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

pub fn select_wans_and_gateway_ips(
    cfg: &GuardConfig,
    networkconfs: &[Value],
    local_gateway_ips: &[Ipv4Addr],
) -> Result<SelectedGateway> {
    let wans: Vec<Value> = networkconfs
        .iter()
        .filter(|n| {
            n.get("purpose").and_then(Value::as_str) == Some("wan")
                && n.get("enabled").and_then(Value::as_bool) != Some(false)
                && n.get("_id").and_then(Value::as_str).is_some()
        })
        .cloned()
        .collect();
    if wans.is_empty() {
        bail!("no enabled WAN networkconf found on UniFi controller");
    }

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
            if net.get("purpose").and_then(Value::as_str) == Some("wan")
                || net.get("enabled").and_then(Value::as_bool) == Some(false)
            {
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

fn gateway_src_filter(gw_ip: Ipv4Addr) -> Value {
    json!({
        "filter_type": "ADDRESS_AND_PORT",
        "address": gw_ip.to_string(),
        "invert_address": false,
    })
}

fn push_gateway_excludes(
    cfg: &GuardConfig,
    wan_id: &str,
    wan_label: &str,
    gw_ip: Ipv4Addr,
    used_indices: &mut BTreeSet<i64>,
    excludes: &mut Vec<Value>,
    max_exclude_index: &mut i64,
) {
    let prefix = &cfg.backstop.rule_prefix;
    let bh_v4 = cfg.backstop.blackhole_ipv4.to_string();
    let src_filter = gateway_src_filter(gw_ip);

    for ip in &cfg.unifi.wan_sla_icmp {
        let IpAddr::V4(v4) = ip else { continue };
        let idx = next_free_index(used_indices, 1);
        *max_exclude_index = (*max_exclude_index).max(idx);
        excludes.push(json!({
            "type": "SNAT",
            "enabled": true,
            "description": format!("{prefix} - Exclude WAN SLA ICMP ({gw_ip} -> {v4}) [{wan_label}]"),
            "rule_index": idx,
            "ip_address": bh_v4,
            "protocol": "icmp",
            "logging": false,
            "exclude": true,
            "ip_version": "IPV4",
            "out_interface": wan_id,
            "source_filter": src_filter,
            "destination_filter": {
                "filter_type": "ADDRESS_AND_PORT",
                "address": v4.to_string(),
                "invert_address": false,
            },
        }));
    }

    for ip in &cfg.unifi.ntp_servers {
        let IpAddr::V4(v4) = ip else { continue };
        let idx = next_free_index(used_indices, 1);
        *max_exclude_index = (*max_exclude_index).max(idx);
        excludes.push(json!({
            "type": "SNAT",
            "enabled": true,
            "description": format!("{prefix} - Exclude NTP ({gw_ip} -> {v4}:123) [{wan_label}]"),
            "rule_index": idx,
            "ip_address": bh_v4,
            "protocol": "udp",
            "logging": false,
            "exclude": true,
            "ip_version": "IPV4",
            "out_interface": wan_id,
            "source_filter": src_filter,
            "destination_filter": {
                "filter_type": "ADDRESS_AND_PORT",
                "address": v4.to_string(),
                "port": "123",
                "invert_address": false,
                "invert_port": false,
            },
        }));
    }

    for extra in &cfg.unifi.extra_allow {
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
        let label = if extra.comment.is_empty() {
            net.to_string()
        } else {
            extra.comment.clone()
        };
        let idx = next_free_index(used_indices, 1);
        *max_exclude_index = (*max_exclude_index).max(idx);
        excludes.push(json!({
            "type": "SNAT",
            "enabled": true,
            "description": format!("{prefix} - Exclude Extra ({gw_ip} -> {label}) [{wan_label}]"),
            "rule_index": idx,
            "ip_address": bh_v4,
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

    // Scope BOTH exclude rules and blackhole rules strictly to the gateway's own /32 IPv4
    // addresses. An `exclude: true` SNAT rule renders to `-j ACCEPT` before UniFi's WAN
    // MASQUERADE, so an unscoped exclude would strip masquerading from LAN clients hitting
    // those destinations.
    let mut excludes = Vec::new();
    let mut max_exclude_index: i64 = 0;

    for wan in &selected.wans {
        let wan_id = wan
            .get("_id")
            .and_then(Value::as_str)
            .context("WAN networkconf missing _id")?;
        let wan_label = wan
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| wan.get("wan_networkgroup").and_then(Value::as_str))
            .unwrap_or("WAN");

        for &gw_ip in &selected.gateway_ips {
            push_gateway_excludes(
                cfg,
                wan_id,
                wan_label,
                gw_ip,
                &mut used_indices,
                &mut excludes,
                &mut max_exclude_index,
            );
        }
    }

    // Positively match ONLY the gateway's own IPv4 host addresses (/32). Never use inverted
    // !LAN rules, which would blackhole multi-VLAN, guest, VPN, or newly created networks.
    let catch_all_start = (max_exclude_index + 1).max(10);
    let mut catch_alls = Vec::new();
    for wan in &selected.wans {
        let wan_id = wan
            .get("_id")
            .and_then(Value::as_str)
            .context("WAN networkconf missing _id")?;
        let wan_label = wan
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| wan.get("wan_networkgroup").and_then(Value::as_str))
            .unwrap_or("WAN");

        for &gw_ip in &selected.gateway_ips {
            catch_alls.push(json!({
                "type": "SNAT",
                "enabled": true,
                "description": format!(
                    "{prefix} - Blackhole Gateway IP ({gw_ip}; Picket exempt via iptables) [{wan_label}]"
                ),
                "rule_index": next_free_index(&mut used_indices, catch_all_start),
                "ip_address": bh_v4,
                "protocol": "all",
                "logging": false,
                "exclude": false,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": gateway_src_filter(gw_ip),
                "destination_filter": none_filter,
            }));
        }
    }

    let mut planned = excludes;
    planned.extend(catch_alls);
    Ok(planned)
}

pub fn plan_wan_sla_payload(cfg: &GuardConfig) -> Option<Value> {
    if cfg.unifi.wan_sla_icmp.is_empty() {
        return None;
    }
    let monitors: Vec<Value> = cfg
        .unifi
        .wan_sla_icmp
        .iter()
        .map(|target| {
            json!({
                "type": "ICMP",
                "target": target.to_string(),
                "interval": 3,
                "time_period": 60,
                "alert": {
                    "threshold_policy": "any",
                    "loss_threshold": 50,
                },
            })
        })
        .collect();
    let health_type = if monitors.len() == 1 { "ALL" } else { "ANY" };
    Some(json!({
        "name": cfg.backstop.wan_sla_name,
        "monitor_health_type": health_type,
        "monitors": monitors,
    }))
}

fn normalize_wan_sla_monitor(m: &Value) -> Value {
    json!({
        "type": m.get("type").cloned().unwrap_or(Value::Null),
        "target": m.get("target").cloned().unwrap_or(Value::Null),
        "interval": m.get("interval").cloned().unwrap_or(Value::Null),
        "time_period": m.get("time_period").cloned().unwrap_or(Value::Null),
        "alert": {
            "threshold_policy": m.get("alert").and_then(|a| a.get("threshold_policy")).cloned().unwrap_or(Value::Null),
            "loss_threshold": m.get("alert").and_then(|a| a.get("loss_threshold")).cloned().unwrap_or(Value::Null),
        },
    })
}

fn wan_sla_matches(existing: &Value, desired: &Value) -> bool {
    if existing.get("name") != desired.get("name")
        || existing.get("monitor_health_type") != desired.get("monitor_health_type")
    {
        return false;
    }
    let Some(ex_mon) = existing.get("monitors").and_then(Value::as_array) else {
        return false;
    };
    let Some(des_mon) = desired.get("monitors").and_then(Value::as_array) else {
        return false;
    };
    let ex_norm: Vec<Value> = ex_mon.iter().map(normalize_wan_sla_monitor).collect();
    let des_norm: Vec<Value> = des_mon.iter().map(normalize_wan_sla_monitor).collect();
    ex_norm == des_norm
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
    if is_destination
        && let Some(port) = obj.get("port")
        && port.as_str().is_some_and(|s| !s.is_empty())
    {
        m.insert("port".to_string(), port.clone());
        if let Some(inv_port) = obj.get("invert_port")
            && !inv_port.is_null()
        {
            m.insert("invert_port".to_string(), inv_port.clone());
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
        if let Some(val) = obj.get(key) {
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

fn extract_ntp_snapshot(cur: &Value) -> Value {
    json!({
        "setting_preference": cur.get("setting_preference").and_then(Value::as_str).unwrap_or("auto"),
        "ntp_server_1": cur.get("ntp_server_1").and_then(Value::as_str).unwrap_or(""),
        "ntp_server_2": cur.get("ntp_server_2").and_then(Value::as_str).unwrap_or(""),
        "ntp_server_3": cur.get("ntp_server_3").and_then(Value::as_str).unwrap_or(""),
        "ntp_server_4": cur.get("ntp_server_4").and_then(Value::as_str).unwrap_or(""),
    })
}

fn detach_and_delete_managed_sla(
    cfg: &GuardConfig,
    sla_id: &str,
    all_slas: &[Value],
    networkconfs: &[Value],
    prior_state: &mut PriorUnifiState,
    client: &mut dyn UnifiTransport,
    dry_run: bool,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let sla_name = &cfg.backstop.wan_sla_name;
    let valid_sla_ids: BTreeSet<&str> = all_slas
        .iter()
        .filter_map(|s| s.get("_id").and_then(Value::as_str))
        .filter(|id| *id != sla_id)
        .collect();

    for wan in networkconfs {
        if wan.get("wan_sla").and_then(Value::as_str) == Some(sla_id)
            && let Some(wan_id) = wan.get("_id").and_then(Value::as_str)
        {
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
                let _ = client.request(
                    "PUT",
                    &format!("/proxy/network/api/s/{site}/rest/networkconf/{wan_id}"),
                    Some(&body),
                )?;
                let _ = prior_state.wan_slas.remove(wan_id);
                let name = wan.get("name").and_then(Value::as_str).unwrap_or(wan_id);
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
        let _ = client.request(
            "DELETE",
            &format!("/proxy/network/v2/api/site/{site}/wan-slas/{sla_id}"),
            None,
        )?;
        println!("Deleted Custom WAN SLA '{sla_name}' ({sla_id}).");
    }
    Ok(())
}

fn select_enabled_wans_only(networkconfs: &[Value]) -> Result<SelectedGateway> {
    let wans: Vec<Value> = networkconfs
        .iter()
        .filter(|n| {
            n.get("purpose").and_then(Value::as_str) == Some("wan")
                && n.get("enabled").and_then(Value::as_bool) != Some(false)
                && n.get("_id").and_then(Value::as_str).is_some()
        })
        .cloned()
        .collect();
    if wans.is_empty() {
        bail!("no enabled WAN networkconf found on UniFi controller");
    }
    Ok(SelectedGateway {
        wans,
        gateway_ips: Vec::new(),
    })
}

fn ensure_managed_wan_sla(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    sla_endpoint: &str,
    existing_sla: Option<&Value>,
    sla_payload: &Value,
    dry_run: bool,
) -> Result<String> {
    if let Some(existing) = existing_sla {
        let id = existing
            .get("_id")
            .and_then(Value::as_str)
            .context("existing WAN SLA missing _id")?
            .to_string();
        if wan_sla_matches(existing, sla_payload) {
            println!(
                "Custom WAN SLA '{}' ({id}) already matches config.",
                cfg.backstop.wan_sla_name
            );
            return Ok(id);
        }
        let mut updated = sla_payload.clone();
        if let Some(obj) = updated.as_object_mut() {
            obj.insert("_id".to_string(), json!(id));
        }
        if dry_run {
            println!("[dry-run] PUT wan-slas/{id}: {updated}");
        } else {
            let _ = client.request("PUT", &format!("{sla_endpoint}/{id}"), Some(&updated))?;
            println!("Updated Custom WAN SLA '{}' ({id}).", cfg.backstop.wan_sla_name);
        }
        return Ok(id);
    }

    if dry_run {
        println!("[dry-run] POST wan-slas: {sla_payload}");
        return Ok("<new-sla-id>".to_string());
    }
    let created = client.request("POST", sla_endpoint, Some(sla_payload))?;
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
    wans: &[Value],
    sla_id: &str,
    dry_run: bool,
    prior_state: &mut PriorUnifiState,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    for wan in wans {
        let wan_id = wan
            .get("_id")
            .and_then(Value::as_str)
            .context("WAN networkconf missing _id")?;
        let prev_sla = wan.get("wan_sla").and_then(Value::as_str).unwrap_or("");
        if prev_sla == sla_id {
            continue;
        }
        let name = wan.get("name").and_then(Value::as_str).unwrap_or(wan_id);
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
        let _ = client.request(
            "PUT",
            &format!("/proxy/network/api/s/{site}/rest/networkconf/{wan_id}"),
            Some(&body),
        )?;
        println!("Attached Custom WAN SLA to WAN '{name}'.");
    }
    Ok(())
}

fn reconcile_wan_sla(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    wans: &[Value],
    networkconfs: &[Value],
    dry_run: bool,
    prior_state: &mut PriorUnifiState,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let sla_endpoint = format!("/proxy/network/v2/api/site/{site}/wan-slas");
    let slas_resp = client.request("GET", &sla_endpoint, None)?;
    let slas_list = expect_json_array(&slas_resp, &sla_endpoint)?;
    let existing_sla = slas_list
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some(cfg.backstop.wan_sla_name.as_str()));

    if let Some(sla_payload) = plan_wan_sla_payload(cfg) {
        let sla_id = ensure_managed_wan_sla(cfg, client, &sla_endpoint, existing_sla, &sla_payload, dry_run)?;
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
        let id = existing
            .get("_id")
            .and_then(Value::as_str)
            .context("existing WAN SLA missing _id")?;
        detach_and_delete_managed_sla(cfg, id, slas_list, networkconfs, prior_state, client, dry_run)?;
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
    let setting_endpoint = format!("/proxy/network/api/s/{site}/rest/setting");
    let settings_resp = client.request("GET", &setting_endpoint, None)?;
    let settings_list = expect_data_array(&settings_resp, &setting_endpoint)?;
    let ntp_cur = settings_list
        .iter()
        .find(|s| s.get("key").and_then(Value::as_str) == Some("ntp"));
    let mut servers: Vec<String> = cfg
        .unifi
        .ntp_servers
        .iter()
        .take(4)
        .map(ToString::to_string)
        .collect();
    while servers.len() < 4 {
        servers.push(String::new());
    }
    let desired_ntp = json!({
        "setting_preference": "manual",
        "ntp_server_1": servers[0],
        "ntp_server_2": servers[1],
        "ntp_server_3": servers[2],
        "ntp_server_4": servers[3],
    });
    let changed = match (ntp_cur, desired_ntp.as_object()) {
        (Some(cur), Some(des)) => des.iter().any(|(k, v)| cur.get(k) != Some(v)),
        _ => true,
    };
    if !changed {
        println!("UniFi NTP servers already match config.");
        return Ok(());
    }
    if dry_run {
        println!("[dry-run] PUT rest/setting/ntp: {desired_ntp}");
        return Ok(());
    }
    if let Some(cur) = ntp_cur {
        let snapshot = extract_ntp_snapshot(cur);
        println!("Prior UniFi NTP setting: {snapshot}");
        if prior_state.ntp.is_none() {
            prior_state.ntp = Some(snapshot);
            if let Some(p) = prior_state_path {
                save_prior_state(p, prior_state)?;
            }
        }
    }
    let _ = client.request(
        "PUT",
        &format!("/proxy/network/api/s/{site}/rest/setting/ntp"),
        Some(&desired_ntp),
    )?;
    let non_empty: Vec<&str> = servers
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    println!("Configured manual UniFi NTP servers: {non_empty:?}.");
    Ok(())
}

fn delete_managed_nat_rules(
    client: &mut dyn UnifiTransport,
    nat_endpoint: &str,
    managed: &[&Value],
) -> Result<()> {
    for old in managed {
        let id = old
            .get("_id")
            .and_then(Value::as_str)
            .context("managed NAT rule missing _id")?;
        let _ = client.request("DELETE", &format!("{nat_endpoint}/{id}"), None)?;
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
    let nat_endpoint = format!("/proxy/network/v2/api/site/{site}/nat");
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
            delete_managed_nat_rules(client, &nat_endpoint, &managed)?;
            println!(
                "Backstop disabled; deleted {} managed UniFi SNAT rules.",
                managed.len()
            );
        }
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

    let mut desired_for_cmp = plan_unifi_nat_rules(cfg, selected, nat_list, false)?;
    desired_for_cmp.sort_by_key(|r| r.get("rule_index").and_then(Value::as_i64).unwrap_or(0));

    let cur_norm: Vec<_> = managed.iter().map(|r| normalize_nat_rule(r)).collect();
    let des_norm: Vec<_> = desired_for_cmp.iter().map(normalize_nat_rule).collect();
    if !opts.force_recreate && cur_norm == des_norm {
        println!(
            "UniFi SNAT backstop already up to date ({} rules).",
            managed.len()
        );
        return Ok(());
    }

    // Plan non-colliding indices against BOTH unmanaged and old managed rules so we can create
    // the new backstop rules BEFORE deleting the old ones (no unguarded gap on mid-way error).
    let mut desired_create = plan_unifi_nat_rules(cfg, selected, nat_list, true)?;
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
        return Ok(());
    }

    for rule in &desired_create {
        let _ = client.request("POST", &nat_endpoint, Some(rule))?;
    }
    delete_managed_nat_rules(client, &nat_endpoint, &managed)?;
    println!(
        "Provisioned {} UniFi SNAT backstop rules (replaced {} previous).",
        desired_create.len(),
        managed.len()
    );
    Ok(())
}

pub fn provision_unifi(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    opts: ProvisionOptions,
    local_gateway_ips: &[Ipv4Addr],
    prior_state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let nc_endpoint = format!("/proxy/network/api/s/{site}/rest/networkconf");
    let nc_resp = client.request("GET", &nc_endpoint, None)?;
    let networkconfs = expect_data_array(&nc_resp, &nc_endpoint)?;

    let selected = if cfg.backstop.enabled && !opts.prep_only {
        select_wans_and_gateway_ips(cfg, networkconfs, local_gateway_ips)?
    } else {
        select_enabled_wans_only(networkconfs)?
    };

    let mut prior_state = match prior_state_path {
        Some(p) => load_prior_state(p)?,
        None => PriorUnifiState::default(),
    };

    reconcile_wan_sla(
        cfg,
        client,
        &selected.wans,
        networkconfs,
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

    let nat_endpoint = format!("/proxy/network/v2/api/site/{site}/nat");
    let nat_resp = client.request("GET", &nat_endpoint, None)?;
    let nat_list = expect_json_array(&nat_resp, &nat_endpoint)?;
    let mut deleted = 0_usize;
    for old in nat_list {
        if is_managed_nat_rule(old, prefix) {
            let id = old
                .get("_id")
                .and_then(Value::as_str)
                .context("managed NAT rule missing _id")?;
            let _ = client.request("DELETE", &format!("{nat_endpoint}/{id}"), None)?;
            deleted += 1;
        }
    }
    println!("Deleted {deleted} managed UniFi SNAT rules.");

    let sla_endpoint = format!("/proxy/network/v2/api/site/{site}/wan-slas");
    let slas_resp = client.request("GET", &sla_endpoint, None)?;
    let slas_list = expect_json_array(&slas_resp, &sla_endpoint)?;
    let found_sla = slas_list
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some(cfg.backstop.wan_sla_name.as_str()))
        .and_then(|s| s.get("_id").and_then(Value::as_str))
        .map(ToString::to_string);

    if let Some(sla_id) = found_sla {
        let nc_endpoint = format!("/proxy/network/api/s/{site}/rest/networkconf");
        let nc_resp = client.request("GET", &nc_endpoint, None)?;
        let networkconfs = expect_data_array(&nc_resp, &nc_endpoint)?;
        detach_and_delete_managed_sla(
            cfg,
            &sla_id,
            slas_list,
            networkconfs,
            &mut prior_state,
            client,
            false,
        )?;
    }

    if restore_ntp {
        if let Some(body) = prior_state.ntp.take() {
            let _ = client.request(
                "PUT",
                &format!("/proxy/network/api/s/{site}/rest/setting/ntp"),
                Some(&body),
            )?;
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
    use super::*;
    use crate::config::parse_config_str;

    struct FakeUnifi {
        networkconfs: Vec<Value>,
        nat_rules: Vec<Value>,
        wan_slas: Vec<Value>,
        ntp_setting: Value,
        calls: Vec<(String, String)>,
        seq: usize,
        fail_next_nat_post: bool,
        malformed_nat_response: bool,
    }

    impl FakeUnifi {
        fn new(networkconfs: Vec<Value>, nat_rules: Vec<Value>) -> Self {
            Self {
                networkconfs,
                nat_rules,
                wan_slas: Vec::new(),
                ntp_setting: json!({
                    "_id": "ntp-1",
                    "key": "ntp",
                    "setting_preference": "auto",
                    "ntp_server_1": "0.ubnt.pool.ntp.org",
                    "ntp_server_2": "1.ubnt.pool.ntp.org",
                    "ntp_server_3": "",
                    "ntp_server_4": "",
                }),
                calls: Vec::new(),
                seq: 1,
                fail_next_nat_post: false,
                malformed_nat_response: false,
            }
        }

        fn next_id(&mut self, prefix: &str) -> String {
            let id = format!("{prefix}-{}", self.seq);
            self.seq += 1;
            id
        }

        fn merge_object(target: &mut Value, patch: Option<&Value>) {
            if let (Some(dst), Some(src)) = (target.as_object_mut(), patch.and_then(Value::as_object)) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }

        fn handle_networkconf(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            if method == "GET" && path.ends_with("/rest/networkconf") {
                return Ok(json!({ "data": self.networkconfs }));
            }
            if method == "PUT" && path.contains("/rest/networkconf/") {
                let id = path.rsplit('/').next().unwrap();
                if let Some(n) = self
                    .networkconfs
                    .iter_mut()
                    .find(|n| n.get("_id").and_then(Value::as_str) == Some(id))
                {
                    Self::merge_object(n, body);
                    return Ok(json!({ "data": [n.clone()] }));
                }
                bail!("unknown networkconf {id}");
            }
            bail!("unhandled networkconf call: {method} {path}");
        }

        fn handle_setting(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            if method == "GET" && path.ends_with("/rest/setting") {
                return Ok(json!({ "data": [self.ntp_setting.clone()] }));
            }
            if method == "PUT" && path.ends_with("/rest/setting/ntp") {
                Self::merge_object(&mut self.ntp_setting, body);
                return Ok(json!({ "data": [self.ntp_setting.clone()] }));
            }
            bail!("unhandled setting call: {method} {path}");
        }

        fn handle_wan_slas(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            match method {
                "GET" if path.ends_with("/wan-slas") => Ok(Value::Array(self.wan_slas.clone())),
                "POST" if path.ends_with("/wan-slas") => {
                    let mut item = body.cloned().unwrap();
                    let id = self.next_id("sla");
                    item.as_object_mut().unwrap().insert("_id".to_string(), json!(id));
                    self.wan_slas.push(item.clone());
                    Ok(item)
                }
                "PUT" if path.contains("/wan-slas/") => {
                    let id = path.rsplit('/').next().unwrap();
                    let Some(slot) = self
                        .wan_slas
                        .iter_mut()
                        .find(|s| s.get("_id").and_then(Value::as_str) == Some(id))
                    else {
                        bail!("unknown wan-sla {id}");
                    };
                    let mut updated = body.cloned().unwrap();
                    updated
                        .as_object_mut()
                        .unwrap()
                        .insert("_id".to_string(), json!(id));
                    *slot = updated.clone();
                    Ok(updated)
                }
                "DELETE" if path.contains("/wan-slas/") => {
                    let id = path.rsplit('/').next().unwrap();
                    self.wan_slas
                        .retain(|s| s.get("_id").and_then(Value::as_str) != Some(id));
                    Ok(Value::Null)
                }
                _ => bail!("unhandled wan-slas call: {method} {path}"),
            }
        }

        fn handle_nat(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            match method {
                "GET" if path.ends_with("/nat") => {
                    if self.malformed_nat_response {
                        return Ok(json!({ "unexpected": true }));
                    }
                    Ok(Value::Array(self.nat_rules.clone()))
                }
                "POST" if path.ends_with("/nat") => {
                    if self.fail_next_nat_post {
                        self.fail_next_nat_post = false;
                        bail!("injected NAT POST failure");
                    }
                    let mut item = body.cloned().unwrap();
                    let id = self.next_id("nat");
                    item.as_object_mut().unwrap().insert("_id".to_string(), json!(id));
                    // Simulate controller injecting extra server-side default fields
                    if let Some(df) = item.get_mut("destination_filter").and_then(Value::as_object_mut) {
                        df.insert("address_group_id".to_string(), json!(""));
                        df.entry("invert_port".to_string()).or_insert(json!(false));
                    }
                    self.nat_rules.push(item.clone());
                    Ok(item)
                }
                "DELETE" if path.contains("/nat/") => {
                    let id = path.rsplit('/').next().unwrap();
                    self.nat_rules
                        .retain(|r| r.get("_id").and_then(Value::as_str) != Some(id));
                    Ok(Value::Null)
                }
                _ => bail!("unhandled nat call: {method} {path}"),
            }
        }
    }

    impl UnifiTransport for FakeUnifi {
        fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            self.calls.push((method.to_string(), path.to_string()));
            if path.contains("/rest/networkconf") {
                return self.handle_networkconf(method, path, body);
            }
            if path.contains("/rest/setting") {
                return self.handle_setting(method, path, body);
            }
            if path.contains("/wan-slas") {
                return self.handle_wan_slas(method, path, body);
            }
            if path.contains("/nat") {
                return self.handle_nat(method, path, body);
            }
            bail!("unhandled mock call: {method} {path}");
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
        fake.ntp_setting = json!({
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
        assert_eq!(fake.nat_rules.len(), 1);
        assert_eq!(fake.wan_slas.len(), 2);
        assert_eq!(fake.ntp_setting["ntp_server_1"], "162.159.200.1");

        // Full provision succeeds once PICKET-EGRESS-NAT is armed:
        // 2 gateway IPs * (1 ICMP exclude + 1 NTP exclude + 1 blackhole) = 6 managed + 1 user = 7
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules.len(), 7);
        assert_eq!(fake.nat_rules[0]["_id"], "user-nat-1");
        let managed: Vec<&Value> = fake
            .nat_rules
            .iter()
            .filter(|r| {
                r["description"]
                    .as_str()
                    .unwrap()
                    .starts_with(&cfg.backstop.rule_prefix)
            })
            .collect();
        assert_eq!(managed.len(), 6);
        assert!(managed.iter().all(|r| r["rule_index"].as_i64() != Some(1)));
        // Every managed rule (both excludes and blackholes) must positively match only a
        // gateway /32 IP—never inverted (!LAN) and never unscoped (NONE), so LAN clients
        // never lose masquerade or get blackholed.
        assert!(managed.iter().all(|r| {
            r["source_filter"]["filter_type"] == "ADDRESS_AND_PORT"
                && r["source_filter"]["invert_address"].as_bool() == Some(false)
                && r["source_filter"]["address"].as_str().is_some()
        }));

        // Second run must perform zero write requests even with server-added default filter fields
        fake.calls.clear();
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips, Some(&state_path)).unwrap();
        assert!(fake.calls.iter().all(|(m, _)| m == "GET"));

        // Updating wan_sla_icmp must PUT the existing SLA in place and replace SNAT create-before-delete
        let updated_cfg = parse_config_str(r#"{"unifi":{"wan_sla_icmp":["9.9.9.9"]}}"#).unwrap();
        fake.calls.clear();
        provision_unifi(
            &updated_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        assert!(
            fake.calls
                .iter()
                .any(|(m, p)| m == "PUT" && p.contains("/wan-slas/"))
        );
        let first_post = fake
            .calls
            .iter()
            .position(|(m, p)| m == "POST" && p.ends_with("/nat"))
            .unwrap();
        let first_del = fake
            .calls
            .iter()
            .position(|(m, p)| m == "DELETE" && p.contains("/nat/"))
            .unwrap();
        assert!(
            first_post < first_del,
            "new NAT rules must be created before old ones are deleted"
        );

        // Unprovision removes only managed resources and restores prior WAN SLA + prior manual NTP
        unprovision_unifi(&updated_cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules.len(), 1);
        assert_eq!(fake.nat_rules[0]["_id"], "user-nat-1");
        assert_eq!(fake.wan_slas.len(), 1);
        assert_eq!(fake.networkconfs[0]["wan_sla"], "prior-sla");
        assert_eq!(fake.ntp_setting["setting_preference"], "manual");
        assert_eq!(fake.ntp_setting["ntp_server_1"], "203.0.113.123");

        // Second unprovision --restore-ntp with no remaining snapshot must NOT overwrite NTP
        fake.calls.clear();
        unprovision_unifi(&updated_cfg, &mut fake, true, Some(&state_path)).unwrap();
        assert!(
            !fake
                .calls
                .iter()
                .any(|(m, p)| m == "PUT" && p.ends_with("/rest/setting/ntp")),
            "second --restore-ntp must not overwrite NTP when no snapshot exists"
        );
        assert_eq!(fake.ntp_setting["setting_preference"], "manual");
        assert_eq!(fake.ntp_setting["ntp_server_1"], "203.0.113.123");

        // Ownership boundary: an unrelated rule starting with the same prefix (without ` - `) must never be touched
        let lookalike = json!({
            "_id": "user-lookalike",
            "type": "SNAT",
            "enabled": true,
            "description": "Picket Egress Backstop for lab",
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
        fake.nat_rules.push(lookalike);
        provision_unifi(
            &updated_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        unprovision_unifi(&updated_cfg, &mut fake, false, Some(&state_path)).unwrap();
        assert!(fake.nat_rules.iter().any(|r| r["_id"] == "user-lookalike"));

        // force_recreate replaces identical controller rules (used when live kernel rules drift)
        provision_unifi(
            &updated_cfg,
            &mut fake,
            ready_opts(),
            &local_ips,
            Some(&state_path),
        )
        .unwrap();
        fake.calls.clear();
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
        assert!(fake.calls.iter().any(|(m, p)| m == "POST" && p.ends_with("/nat")));
        assert!(
            fake.calls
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
        assert_eq!(fake.nat_rules.len(), 6);
        assert_eq!(fake.wan_slas.len(), 1);

        let disabled_cfg =
            parse_config_str(r#"{"backstop":{"enabled":false},"unifi":{"wan_sla_icmp":[]}}"#).unwrap();
        provision_unifi(&disabled_cfg, &mut fake, ready_opts(), &local_ips, None).unwrap();
        assert!(fake.nat_rules.is_empty());
        assert!(fake.wan_slas.is_empty());
        assert_eq!(fake.networkconfs[0]["wan_sla"], "");
    }

    #[test]
    fn multi_vlan_vpn_and_dhcp_wan_rotation_never_blackhole_clients() {
        let cfg = parse_config_str("{}").unwrap();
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

        // Every exclude rule must also be scoped strictly to a gateway /32 IP so LAN clients
        // pinging WAN SLA targets or querying NTP servers keep normal WAN masquerade.
        let excludes: Vec<&Value> = fake
            .nat_rules
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(true))
            .collect();
        assert_eq!(excludes.len(), 8);
        assert!(excludes.iter().all(|r| {
            r["source_filter"]["filter_type"] == "ADDRESS_AND_PORT"
                && r["source_filter"]["invert_address"].as_bool() == Some(false)
        }));

        let blackholes: Vec<&Value> = fake
            .nat_rules
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(false))
            .collect();
        // 4 gateway /32 IPs: WAN 203.0.113.200, Default 198.51.100.1, VLAN99 203.0.113.1, VPN 198.51.100.129
        assert_eq!(blackholes.len(), 4);
        let matched_srcs: BTreeSet<&str> = blackholes
            .iter()
            .map(|r| {
                assert_eq!(r["source_filter"]["filter_type"], "ADDRESS_AND_PORT");
                assert_eq!(r["source_filter"]["invert_address"], false);
                r["source_filter"]["address"].as_str().unwrap()
            })
            .collect();
        assert!(matched_srcs.contains("203.0.113.200"));
        assert!(matched_srcs.contains("198.51.100.1"));
        assert!(matched_srcs.contains("203.0.113.1"));
        assert!(matched_srcs.contains("198.51.100.129"));
        // A client on VLAN99 (203.0.113.50) or a newly created VLAN never matches any blackhole rule
        assert!(!matched_srcs.contains("203.0.113.50"));

        // Simulate DHCP WAN IP rotation: old WAN IP replaced with new WAN IP cleanly
        let local_ips_v2 = [
            Ipv4Addr::new(203, 0, 113, 201),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
        ];
        provision_unifi(&cfg, &mut fake, ready_opts(), &local_ips_v2, None).unwrap();
        let after_srcs: BTreeSet<&str> = fake
            .nat_rules
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(false))
            .map(|r| r["source_filter"]["address"].as_str().unwrap())
            .collect();
        assert!(after_srcs.contains("203.0.113.201"));
        assert!(!after_srcs.contains("203.0.113.200"));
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
        assert_eq!(fake.nat_rules.len(), 12);
        let max_exclude = fake
            .nat_rules
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(true))
            .filter_map(|r| r["rule_index"].as_i64())
            .max()
            .unwrap();
        let min_catchall = fake
            .nat_rules
            .iter()
            .filter(|r| r["exclude"].as_bool() == Some(false))
            .filter_map(|r| r["rule_index"].as_i64())
            .min()
            .unwrap();
        assert!(max_exclude < min_catchall);

        // Mid-way POST failure must keep existing managed rules intact
        let updated = parse_config_str(r#"{"unifi":{"ntp_servers":["203.0.113.123"]}}"#).unwrap();
        fake.fail_next_nat_post = true;
        assert!(provision_unifi(&updated, &mut fake, ready_opts(), &local_ips, None).is_err());
        assert_eq!(fake.nat_rules.len(), 12);

        // Unexpected API JSON shape must fail loudly instead of reporting 0 deleted
        fake.malformed_nat_response = true;
        assert!(unprovision_unifi(&cfg, &mut fake, false, None).is_err());
    }
}
