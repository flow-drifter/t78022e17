use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::net::IpAddr;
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
}

#[derive(Clone, Debug)]
pub struct SelectedNetworks {
    pub wans: Vec<Value>,
    pub lan: Value,
    pub gateway_lan_ips: Vec<IpAddr>,
}

fn parse_network_subnet(network: &Value) -> Result<Option<IpNet>> {
    let Some(raw) = network.get("ip_subnet").and_then(Value::as_str) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed: IpNet = trimmed
        .parse()
        .with_context(|| format!("invalid ip_subnet {trimmed:?} in UniFi networkconf"))?;
    Ok(Some(parsed.trunc()))
}

pub fn select_wan_and_lan(cfg: &GuardConfig, networkconfs: &[Value]) -> Result<SelectedNetworks> {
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

    let enabled_non_wan: Vec<&Value> = networkconfs
        .iter()
        .filter(|n| {
            n.get("purpose").and_then(Value::as_str) != Some("wan")
                && n.get("enabled").and_then(Value::as_bool) != Some(false)
        })
        .collect();

    let lans: Vec<&Value> = enabled_non_wan
        .iter()
        .copied()
        .filter(|n| {
            matches!(
                n.get("purpose").and_then(Value::as_str),
                Some("corporate" | "guest")
            ) && n.get("_id").and_then(Value::as_str).is_some()
                && n.get("ip_subnet")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
        })
        .collect();

    let lan = if !cfg.backstop.lan_network_name.is_empty() {
        lans.iter()
            .copied()
            .find(|n| n.get("name").and_then(Value::as_str) == Some(cfg.backstop.lan_network_name.as_str()))
            .with_context(|| {
                format!(
                    "configured backstop.lan_network_name {:?} not found",
                    cfg.backstop.lan_network_name
                )
            })?
            .clone()
    } else if lans.len() == 1 {
        lans[0].clone()
    } else if lans.is_empty() {
        bail!("no LAN networkconf with ip_subnet found on UniFi controller");
    } else {
        let names: Vec<&str> = lans
            .iter()
            .filter_map(|n| n.get("name").and_then(Value::as_str))
            .collect();
        bail!(
            "multiple LAN networks found ({names:?}); inverted single-network SNAT would affect other LANs. \
             Set backstop.lan_network_name only if one network covers all routed/VPN subnets, or disable backstop."
        );
    };

    let selected_id = lan.get("_id").and_then(Value::as_str);
    let selected_net =
        parse_network_subnet(&lan)?.context("selected LAN networkconf is missing a valid ip_subnet")?;

    // Verify that EVERY other enabled non-WAN routed or VPN network falls strictly inside the
    // selected LAN supernet. Otherwise, UniFi's inverted !LAN SNAT rule would blackhole those
    // subnets' forwarded WAN traffic (including remote-user-vpn / site-vpn / additional VLANs).
    let mut uncovered = Vec::new();
    for other in enabled_non_wan {
        if other.get("_id").and_then(Value::as_str) == selected_id {
            continue;
        }
        let purpose = other.get("purpose").and_then(Value::as_str).unwrap_or("unknown");
        let name = other.get("name").and_then(Value::as_str).unwrap_or("<unnamed>");
        match parse_network_subnet(other)? {
            Some(other_net) => {
                if !selected_net.contains(&other_net) {
                    uncovered.push(format!("{name} (purpose={purpose}, subnet={other_net})"));
                }
            }
            None if purpose.to_ascii_lowercase().contains("vpn") => {
                uncovered.push(format!("{name} (purpose={purpose}, subnet=<unspecified>)"));
            }
            None => {}
        }
    }
    if !uncovered.is_empty() {
        bail!(
            "refusing inverted-LAN SNAT backstop: selected LAN ({selected_net}) does not cover \
             other enabled routed/VPN network(s): {}. These networks would match !LAN and be \
             blackholed on WAN.",
            uncovered.join(", ")
        );
    }

    let gateway_lan_ips = if !cfg.backstop.gateway_lan_ips.is_empty() {
        cfg.backstop.gateway_lan_ips.clone()
    } else {
        let subnet = lan.get("ip_subnet").and_then(Value::as_str).unwrap_or_default();
        let Some((host_str, _)) = subnet.split_once('/') else {
            bail!(
                "could not auto-detect gateway LAN IP from ip_subnet {subnet:?}; set backstop.gateway_lan_ips"
            );
        };
        let ip: IpAddr = host_str.parse().with_context(|| {
            format!("invalid gateway LAN IP {host_str:?} in ip_subnet; set backstop.gateway_lan_ips")
        })?;
        vec![ip]
    };

    Ok(SelectedNetworks {
        wans,
        lan,
        gateway_lan_ips,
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

pub fn plan_unifi_nat_rules(
    cfg: &GuardConfig,
    selected: &SelectedNetworks,
    existing_nat_rules: &[Value],
    avoid_managed_indices: bool,
) -> Result<Vec<Value>> {
    let prefix = &cfg.backstop.rule_prefix;
    let mut used_indices: BTreeSet<i64> = existing_nat_rules
        .iter()
        .filter(|r| {
            avoid_managed_indices
                || !r
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .starts_with(prefix)
        })
        .filter_map(|r| r.get("rule_index").and_then(Value::as_i64))
        .collect();

    let lan_id = selected
        .lan
        .get("_id")
        .and_then(Value::as_str)
        .context("selected LAN missing _id")?;
    let inv_lan_src = json!({
        "filter_type": "NETWORK_CONF",
        "network_conf_id": lan_id,
        "invert_address": true,
    });
    let none_filter = json!({ "filter_type": "NONE" });
    let bh_v4 = cfg.backstop.blackhole_ipv4.to_string();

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

        for ip in &cfg.unifi.wan_sla_icmp {
            let IpAddr::V4(v4) = ip else { continue };
            let idx = next_free_index(&mut used_indices, 1);
            max_exclude_index = max_exclude_index.max(idx);
            excludes.push(json!({
                "type": "SNAT",
                "enabled": true,
                "description": format!("{prefix} - Exclude WAN SLA ICMP ({v4}) [{wan_label}]"),
                "rule_index": idx,
                "ip_address": bh_v4,
                "protocol": "icmp",
                "logging": false,
                "exclude": true,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": inv_lan_src,
                "destination_filter": {
                    "filter_type": "ADDRESS_AND_PORT",
                    "address": v4.to_string(),
                    "invert_address": false,
                },
            }));
        }

        for ip in &cfg.unifi.ntp_servers {
            let IpAddr::V4(v4) = ip else { continue };
            let idx = next_free_index(&mut used_indices, 1);
            max_exclude_index = max_exclude_index.max(idx);
            excludes.push(json!({
                "type": "SNAT",
                "enabled": true,
                "description": format!("{prefix} - Exclude NTP ({v4}:123) [{wan_label}]"),
                "rule_index": idx,
                "ip_address": bh_v4,
                "protocol": "udp",
                "logging": false,
                "exclude": true,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": inv_lan_src,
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
            let idx = next_free_index(&mut used_indices, 1);
            max_exclude_index = max_exclude_index.max(idx);
            excludes.push(json!({
                "type": "SNAT",
                "enabled": true,
                "description": format!("{prefix} - Exclude Extra ({label}) [{wan_label}]"),
                "rule_index": idx,
                "ip_address": bh_v4,
                "protocol": extra.proto.as_unifi_str(),
                "logging": false,
                "exclude": true,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": inv_lan_src,
                "destination_filter": dst_filter,
            }));
        }
    }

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

        // Catch-all IPv4 SNAT: !LAN (automatically tracks dynamic DHCP WAN IPs)
        catch_alls.push(json!({
            "type": "SNAT",
            "enabled": true,
            "description": format!(
                "{prefix} - Blackhole Gateway WAN (!LAN; Picket exempt via iptables) [{wan_label}]"
            ),
            "rule_index": next_free_index(&mut used_indices, catch_all_start),
            "ip_address": bh_v4,
            "protocol": "all",
            "logging": false,
            "exclude": false,
            "ip_version": "IPV4",
            "out_interface": wan_id,
            "source_filter": inv_lan_src,
            "destination_filter": none_filter,
        }));

        // Catch-all IPv4 SNAT for gateway's own LAN IP(s)
        for gw_ip in &selected.gateway_lan_ips {
            let IpAddr::V4(v4) = gw_ip else { continue };
            catch_alls.push(json!({
                "type": "SNAT",
                "enabled": true,
                "description": format!(
                    "{prefix} - Blackhole Gateway LAN IP ({v4}; Picket exempt via iptables) [{wan_label}]"
                ),
                "rule_index": next_free_index(&mut used_indices, catch_all_start),
                "ip_address": bh_v4,
                "protocol": "all",
                "logging": false,
                "exclude": false,
                "ip_version": "IPV4",
                "out_interface": wan_id,
                "source_filter": {
                    "filter_type": "ADDRESS_AND_PORT",
                    "address": v4.to_string(),
                    "invert_address": false,
                },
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

pub fn provision_unifi(
    cfg: &GuardConfig,
    client: &mut dyn UnifiTransport,
    opts: ProvisionOptions,
    prior_state_path: Option<&Path>,
) -> Result<()> {
    let site = &cfg.backstop.site;
    let nc_endpoint = format!("/proxy/network/api/s/{site}/rest/networkconf");
    let nc_resp = client.request("GET", &nc_endpoint, None)?;
    let networkconfs = expect_data_array(&nc_resp, &nc_endpoint)?;

    // Only enforce single-LAN/VPN safety checks when we will actually create SNAT rules.
    let selected = if cfg.backstop.enabled && !opts.prep_only {
        Some(select_wan_and_lan(cfg, networkconfs)?)
    } else {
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
        Some(SelectedNetworks {
            wans,
            lan: Value::Null,
            gateway_lan_ips: Vec::new(),
        })
    };
    let selected = selected.context("internal error: missing selected networks")?;

    let mut prior_state = match prior_state_path {
        Some(p) => load_prior_state(p)?,
        None => PriorUnifiState::default(),
    };

    // 1. Custom WAN SLA (ICMP-only, replacing UniFi DNS/cloud monitors)
    let sla_endpoint = format!("/proxy/network/v2/api/site/{site}/wan-slas");
    let slas_resp = client.request("GET", &sla_endpoint, None)?;
    let slas_list = expect_json_array(&slas_resp, &sla_endpoint)?;
    let existing_sla = slas_list
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some(cfg.backstop.wan_sla_name.as_str()));

    if let Some(sla_payload) = plan_wan_sla_payload(cfg) {
        let sla_id = if let Some(existing) = existing_sla {
            let id = existing
                .get("_id")
                .and_then(Value::as_str)
                .context("existing WAN SLA missing _id")?
                .to_string();
            if wan_sla_matches(existing, &sla_payload) {
                println!(
                    "Custom WAN SLA '{}' ({id}) already matches config.",
                    cfg.backstop.wan_sla_name
                );
            } else {
                let mut updated = sla_payload.clone();
                if let Some(obj) = updated.as_object_mut() {
                    obj.insert("_id".to_string(), json!(id));
                }
                if opts.dry_run {
                    println!("[dry-run] PUT wan-slas/{id}: {updated}");
                } else {
                    let _ = client.request("PUT", &format!("{sla_endpoint}/{id}"), Some(&updated))?;
                    println!("Updated Custom WAN SLA '{}' ({id}).", cfg.backstop.wan_sla_name);
                }
            }
            id
        } else if opts.dry_run {
            println!("[dry-run] POST wan-slas: {sla_payload}");
            "<new-sla-id>".to_string()
        } else {
            let created = client.request("POST", &sla_endpoint, Some(&sla_payload))?;
            let id = created
                .get("_id")
                .and_then(Value::as_str)
                .context("created WAN SLA missing _id")?
                .to_string();
            println!("Created Custom WAN SLA '{}' ({id}).", cfg.backstop.wan_sla_name);
            id
        };

        for wan in &selected.wans {
            let wan_id = wan
                .get("_id")
                .and_then(Value::as_str)
                .context("WAN networkconf missing _id")?;
            let prev_sla = wan.get("wan_sla").and_then(Value::as_str).unwrap_or("");
            if prev_sla != sla_id {
                let name = wan.get("name").and_then(Value::as_str).unwrap_or(wan_id);
                if opts.dry_run {
                    println!(
                        "[dry-run] PUT networkconf/{wan_id} wan_sla={sla_id} (prior wan_sla={prev_sla:?})"
                    );
                } else {
                    println!("Prior WAN '{name}' ({wan_id}) wan_sla: {prev_sla:?}");
                    if !prior_state.wan_slas.contains_key(wan_id) {
                        prior_state
                            .wan_slas
                            .insert(wan_id.to_string(), prev_sla.to_string());
                        if let Some(p) = prior_state_path {
                            save_prior_state(p, &prior_state)?;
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
            }
        }
    } else if let Some(existing) = existing_sla {
        let id = existing
            .get("_id")
            .and_then(Value::as_str)
            .context("existing WAN SLA missing _id")?;
        detach_and_delete_managed_sla(
            cfg,
            id,
            slas_list,
            networkconfs,
            &mut prior_state,
            client,
            opts.dry_run,
        )?;
        if !opts.dry_run
            && let Some(p) = prior_state_path
        {
            save_prior_state(p, &prior_state)?;
        }
    }

    // 2. Manual IP-literal NTP servers
    if cfg.backstop.manage_ntp && !cfg.unifi.ntp_servers.is_empty() {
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
        if changed {
            if opts.dry_run {
                println!("[dry-run] PUT rest/setting/ntp: {desired_ntp}");
            } else {
                if let Some(cur) = ntp_cur {
                    let snapshot = extract_ntp_snapshot(cur);
                    println!("Prior UniFi NTP setting: {snapshot}");
                    if prior_state.ntp.is_none() {
                        prior_state.ntp = Some(snapshot);
                        if let Some(p) = prior_state_path {
                            save_prior_state(p, &prior_state)?;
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
            }
        } else {
            println!("UniFi NTP servers already match config.");
        }
    }

    if opts.prep_only {
        println!("Prep-only complete (WAN SLA + NTP provisioned; SNAT backstop skipped).");
        return Ok(());
    }

    // 3. Persistent UniFi SNAT backstop rules (IPv4 only)
    let nat_endpoint = format!("/proxy/network/v2/api/site/{site}/nat");
    let nat_resp = client.request("GET", &nat_endpoint, None)?;
    let nat_list = expect_json_array(&nat_resp, &nat_endpoint)?;
    let prefix = &cfg.backstop.rule_prefix;
    let mut managed: Vec<&Value> = nat_list
        .iter()
        .filter(|r| {
            r.get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .starts_with(prefix)
        })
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
            for old in &managed {
                let id = old
                    .get("_id")
                    .and_then(Value::as_str)
                    .context("managed NAT rule missing _id")?;
                let _ = client.request("DELETE", &format!("{nat_endpoint}/{id}"), None)?;
            }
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

    let mut desired_for_cmp = plan_unifi_nat_rules(cfg, &selected, nat_list, false)?;
    desired_for_cmp.sort_by_key(|r| r.get("rule_index").and_then(Value::as_i64).unwrap_or(0));

    let cur_norm: Vec<_> = managed.iter().map(|r| normalize_nat_rule(r)).collect();
    let des_norm: Vec<_> = desired_for_cmp.iter().map(normalize_nat_rule).collect();
    if cur_norm == des_norm {
        println!(
            "UniFi SNAT backstop already up to date ({} rules).",
            managed.len()
        );
        return Ok(());
    }

    // Plan non-colliding indices against BOTH unmanaged and old managed rules so we can create
    // the new backstop rules BEFORE deleting the old ones (no unguarded gap on mid-way error).
    let mut desired_create = plan_unifi_nat_rules(cfg, &selected, nat_list, true)?;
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
    for old in &managed {
        let id = old
            .get("_id")
            .and_then(Value::as_str)
            .context("existing managed NAT rule missing _id")?;
        let _ = client.request("DELETE", &format!("{nat_endpoint}/{id}"), None)?;
    }
    println!(
        "Provisioned {} UniFi SNAT backstop rules (replaced {} previous).",
        desired_create.len(),
        managed.len()
    );

    Ok(())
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
        let is_ours = old
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .starts_with(prefix);
        if is_ours {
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
        let body = prior_state
            .ntp
            .take()
            .unwrap_or_else(|| json!({ "setting_preference": "auto" }));
        let _ = client.request(
            "PUT",
            &format!("/proxy/network/api/s/{site}/rest/setting/ntp"),
            Some(&body),
        )?;
        println!("Restored UniFi NTP setting: {body}.");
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
    }

    impl UnifiTransport for FakeUnifi {
        fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            self.calls.push((method.to_string(), path.to_string()));
            if method == "GET" && path.ends_with("/rest/networkconf") {
                return Ok(json!({ "data": self.networkconfs }));
            }
            if method == "PUT" && path.contains("/rest/networkconf/") {
                let id = path.rsplit('/').next().unwrap();
                for n in &mut self.networkconfs {
                    if n.get("_id").and_then(Value::as_str) == Some(id) {
                        if let (Some(dst), Some(src)) = (n.as_object_mut(), body.and_then(Value::as_object)) {
                            for (k, v) in src {
                                dst.insert(k.clone(), v.clone());
                            }
                        }
                        return Ok(json!({ "data": [n.clone()] }));
                    }
                }
                bail!("unknown networkconf {id}");
            }
            if method == "GET" && path.ends_with("/rest/setting") {
                return Ok(json!({ "data": [self.ntp_setting.clone()] }));
            }
            if method == "PUT" && path.ends_with("/rest/setting/ntp") {
                if let (Some(dst), Some(src)) =
                    (self.ntp_setting.as_object_mut(), body.and_then(Value::as_object))
                {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                return Ok(json!({ "data": [self.ntp_setting.clone()] }));
            }
            if method == "GET" && path.ends_with("/wan-slas") {
                return Ok(Value::Array(self.wan_slas.clone()));
            }
            if method == "POST" && path.ends_with("/wan-slas") {
                let mut item = body.cloned().unwrap();
                let id = self.next_id("sla");
                item.as_object_mut().unwrap().insert("_id".to_string(), json!(id));
                self.wan_slas.push(item.clone());
                return Ok(item);
            }
            if method == "PUT" && path.contains("/wan-slas/") {
                let id = path.rsplit('/').next().unwrap();
                for s in &mut self.wan_slas {
                    if s.get("_id").and_then(Value::as_str) == Some(id) {
                        let mut updated = body.cloned().unwrap();
                        updated
                            .as_object_mut()
                            .unwrap()
                            .insert("_id".to_string(), json!(id));
                        *s = updated.clone();
                        return Ok(updated);
                    }
                }
                bail!("unknown wan-sla {id}");
            }
            if method == "DELETE" && path.contains("/wan-slas/") {
                let id = path.rsplit('/').next().unwrap();
                self.wan_slas
                    .retain(|s| s.get("_id").and_then(Value::as_str) != Some(id));
                return Ok(Value::Null);
            }
            if method == "GET" && path.ends_with("/nat") {
                if self.malformed_nat_response {
                    return Ok(json!({ "unexpected": true }));
                }
                return Ok(Value::Array(self.nat_rules.clone()));
            }
            if method == "POST" && path.ends_with("/nat") {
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
                return Ok(item);
            }
            if method == "DELETE" && path.contains("/nat/") {
                let id = path.rsplit('/').next().unwrap();
                self.nat_rules
                    .retain(|r| r.get("_id").and_then(Value::as_str) != Some(id));
                return Ok(Value::Null);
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

        // Must refuse SNAT provisioning when PICKET-EGRESS-NAT is not active
        let unready = ProvisionOptions {
            nat_exemption_ready: false,
            ..ready_opts()
        };
        assert!(provision_unifi(&cfg, &mut fake, unready, Some(&state_path)).is_err());

        // Prep-only succeeds without NAT exemption and configures SLA + NTP
        let prep = ProvisionOptions {
            prep_only: true,
            nat_exemption_ready: false,
            ..ready_opts()
        };
        provision_unifi(&cfg, &mut fake, prep, Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules.len(), 1);
        assert_eq!(fake.wan_slas.len(), 2);
        assert_eq!(fake.ntp_setting["ntp_server_1"], "162.159.200.1");

        // Full provision succeeds once PICKET-EGRESS-NAT is armed
        provision_unifi(&cfg, &mut fake, ready_opts(), Some(&state_path)).unwrap();
        assert_eq!(fake.nat_rules.len(), 5);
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
        assert_eq!(managed.len(), 4);
        assert!(managed.iter().all(|r| r["rule_index"].as_i64() != Some(1)));

        // Second run must perform zero write requests even with server-added default filter fields
        fake.calls.clear();
        provision_unifi(&cfg, &mut fake, ready_opts(), Some(&state_path)).unwrap();
        assert!(fake.calls.iter().all(|(m, _)| m == "GET"));

        // Updating wan_sla_icmp must PUT the existing SLA in place and replace SNAT create-before-delete
        let updated_cfg = parse_config_str(r#"{"unifi":{"wan_sla_icmp":["9.9.9.9"]}}"#).unwrap();
        fake.calls.clear();
        provision_unifi(&updated_cfg, &mut fake, ready_opts(), Some(&state_path)).unwrap();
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
    }

    #[test]
    fn disabling_backstop_or_emptying_wan_sla_cleans_up_controller() {
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), None).unwrap();
        assert_eq!(fake.nat_rules.len(), 4);
        assert_eq!(fake.wan_slas.len(), 1);

        let disabled_cfg =
            parse_config_str(r#"{"backstop":{"enabled":false},"unifi":{"wan_sla_icmp":[]}}"#).unwrap();
        provision_unifi(&disabled_cfg, &mut fake, ready_opts(), None).unwrap();
        assert!(fake.nat_rules.is_empty());
        assert!(fake.wan_slas.is_empty());
        assert_eq!(fake.networkconfs[0]["wan_sla"], "");
    }

    #[test]
    fn refuses_multi_lan_and_remote_user_vpn_even_with_lan_network_name() {
        let cfg = parse_config_str(r#"{"backstop":{"lan_network_name":"Default"}}"#).unwrap();
        let ncs_multi_lan = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
            json!({"_id": "lan-2", "name": "IoT", "purpose": "corporate", "ip_subnet": "203.0.113.1/24"}),
        ];
        assert!(select_wan_and_lan(&cfg, &ncs_multi_lan).is_err());

        let ncs_vpn = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
            json!({"_id": "vpn-1", "name": "WireGuard", "purpose": "remote-user-vpn", "ip_subnet": "192.0.2.1/24"}),
        ];
        assert!(select_wan_and_lan(&cfg, &ncs_vpn).is_err());

        // Supernet containing a sub-VLAN is allowed
        let ncs_contained = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
            json!({"_id": "lan-2", "name": "Sub", "purpose": "guest", "ip_subnet": "198.51.100.129/25"}),
        ];
        assert!(select_wan_and_lan(&cfg, &ncs_contained).is_ok());
    }

    #[test]
    fn multi_wan_ordering_and_error_handling() {
        let cfg = parse_config_str("{}").unwrap();
        let ncs = vec![
            json!({"_id": "wan-1", "name": "WAN1", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "wan-2", "name": "WAN2", "purpose": "wan", "enabled": true, "wan_sla": ""}),
            json!({"_id": "lan-1", "name": "Default", "purpose": "corporate", "ip_subnet": "198.51.100.1/24"}),
        ];
        let mut fake = FakeUnifi::new(ncs, vec![]);
        provision_unifi(&cfg, &mut fake, ready_opts(), None).unwrap();
        assert_eq!(fake.nat_rules.len(), 8);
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
        assert!(provision_unifi(&updated, &mut fake, ready_opts(), None).is_err());
        assert_eq!(fake.nat_rules.len(), 8);

        // Unexpected API JSON shape must fail loudly instead of reporting 0 deleted
        fake.malformed_nat_response = true;
        assert!(unprovision_unifi(&cfg, &mut fake, false, None).is_err());
    }
}
