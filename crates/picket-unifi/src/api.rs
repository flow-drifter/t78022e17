//! The endpoints Picket uses (the Network application under [`NETWORK`]), and the fields it reads
//! of their replies.
//!
//! The legacy API (`api/s/<site>/…`) wraps its lists in [`Legacy`]; the v2 API
//! (`v2/api/site/<site>/…`) answers bare arrays and objects. NAT rules have no type here: an
//! update must send back every field as it was read, known or not, so they stay JSON.
//!
//! The 32-character limit on names is the UniFi web UI's, not the API's: the API takes 64 for a
//! firewall group and sets none on a NAT rule's description (Network 11.1.61).

use serde::{Deserialize, Deserializer, Serialize};

use crate::client::endpoint;
use crate::{Error, code};

/// The Network application's prefix on a UniFi OS console.
pub const NETWORK: &str = "/proxy/network";

pub fn sites_path() -> String {
    format!("{NETWORK}/api/self/sites")
}
pub fn legacy(site: &str, rest: &str) -> String {
    format!("{NETWORK}/api/s/{site}/{rest}")
}
pub fn groups_path(site: &str) -> String {
    v2(site, "network-members-groups", None)
}
pub fn group_path(site: &str, id: Option<&str>) -> String {
    v2(site, "network-members-group", id)
}
pub fn tags_path(site: &str, id: Option<&str>) -> String {
    v2(site, "device-tags", id)
}
/// Deletes a device tag by id (Network 11.1.61 serves `DELETE` without the site segment;
/// `DELETE /v2/api/site/<site>/device-tags/<id>` returns 405).
pub fn delete_tag_path(id: &str) -> String {
    format!("{NETWORK}/v2/api/device-tags/{id}")
}
pub fn nat_path(site: &str, id: Option<&str>) -> String {
    v2(site, "nat", id)
}
pub fn wan_slas_path(site: &str, id: Option<&str>) -> String {
    v2(site, "wan-slas", id)
}
pub fn networks_path(site: &str, id: Option<&str>) -> String {
    rest(site, "networkconf", id)
}
pub fn firewall_groups_path(site: &str, id: Option<&str>) -> String {
    rest(site, "firewallgroup", id)
}
/// The site's settings, or the one under `key` (`ntp`).
pub fn settings_path(site: &str, key: Option<&str>) -> String {
    rest(site, "setting", key)
}
/// The wired port timeline from `from_ms` to `to_ms`.
pub fn timeline_path(site: &str, from_ms: i64, to_ms: i64) -> String {
    format!("{NETWORK}/v2/api/site/{site}/ports/history/timeline?start={from_ms}&end={to_ms}")
}
pub fn system_log_path(site: &str) -> String {
    v2(site, "system-log/all", None)
}

fn v2(site: &str, what: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => format!("{NETWORK}/v2/api/site/{site}/{what}/{id}"),
        None => format!("{NETWORK}/v2/api/site/{site}/{what}"),
    }
}

fn rest(site: &str, what: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => legacy(site, &format!("rest/{what}/{id}")),
        None => legacy(site, &format!("rest/{what}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Wire shapes (only the fields Picket reads; the rest is ignored)

/// The legacy API's envelope: `{"meta": {"rc": "ok"}, "data": [...]}`.
#[derive(Debug, Deserialize)]
pub struct Legacy<T> {
    #[serde(default)]
    pub meta: Meta,
    /// Absent is not empty: a reply without it is `incompatible`.
    pub data: Option<Vec<T>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub rc: String,
    pub msg: Option<String>,
    /// The number of entries, when the controller says (a paged or cut list has fewer in
    /// `data`).
    pub count: Option<serde_json::Value>,
}

impl<T> Legacy<T> {
    /// The data, when `rc` is `ok`, `data` is there and holds every entry `meta.count` says.
    pub fn ok(self, path: &str) -> Result<Vec<T>, Error> {
        self.meta.check(path)?;
        let data = self.data.ok_or_else(|| {
            Error::new(
                code::INCOMPATIBLE,
                format!("{}: the reply has no data", endpoint(path)),
            )
        })?;
        self.meta.holds(path, data.len())?;
        Ok(data)
    }
}

impl Meta {
    /// `Ok` when `count`, if the controller says it, is `len`: a paged or cut list is
    /// `truncated`.
    pub fn holds(&self, path: &str, len: usize) -> Result<(), Error> {
        let Some(count) = &self.count else {
            return Ok(());
        };
        let n = count
            .as_u64()
            .or_else(|| count.as_str().and_then(|s| s.trim().parse().ok()));
        if n == u64::try_from(len).ok() {
            return Ok(());
        }
        Err(Error::new(
            code::TRUNCATED,
            format!("{}: the reply holds {len} of {count} entries", endpoint(path)),
        ))
    }

    /// `Ok` when `rc` is `ok`; else the error it names.
    pub fn check(&self, path: &str) -> Result<(), Error> {
        if self.rc == "ok" {
            return Ok(());
        }
        let msg = crate::text(self.msg.as_deref().unwrap_or(""), 128);
        let code = match msg.as_str() {
            "api.err.LoginRequired" | "api.err.Invalid" => code::UNAUTHORIZED,
            "api.err.NoPermission" => code::FORBIDDEN,
            "api.err.NoSiteContext" | "api.err.UnknownSite" => code::NOT_FOUND,
            _ => code::INVALID,
        };
        Err(Error::new(code, format!("{}: {msg}", endpoint(path))))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WSite {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: String,
    pub desc: String,
    pub role: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WSysinfo {
    pub version: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct WNetwork {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: String,
    pub purpose: String,
    #[serde(deserialize_with = "loose_u16")]
    pub vlan: Option<u16>,
    pub vlan_enabled: Option<bool>,
    pub ip_subnet: Option<String>,
    pub ipv6_interface_type: Option<String>,
    pub ipv6_subnet: Option<String>,
    pub enabled: Option<bool>,
    /// The `_id` of a WAN's custom SLA; empty or absent for the default.
    pub wan_sla: Option<String>,
}

/// A client, from `stat/sta` (active) or `rest/user` (known).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WClient {
    // What its icon is chosen by ([`crate::icons`]). These have changed type across controller
    // releases, and a malformed one must never invalidate a membership read.
    pub ai_icon: serde_json::Value,
    pub icon_filename: serde_json::Value,
    pub dev_id_override: serde_json::Value,
    pub dev_id: serde_json::Value,
    #[serde(rename = "_id")]
    pub id: Option<String>,
    pub mac: String,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub fixed_ip: Option<String>,
    pub last_ipv6: Vec<String>,
    pub network_id: Option<String>,
    pub last_connection_network_id: Option<String>,
    pub is_wired: Option<bool>,
    pub last_seen: Option<i64>,
    pub sw_mac: Option<String>,
    #[serde(deserialize_with = "loose_u16")]
    pub sw_port: Option<u16>,
    pub ap_mac: Option<String>,
    pub essid: Option<String>,
    pub oui: Option<String>,
    /// The client groups the record says it is in, when it says.
    pub network_members_group_ids: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WDeviceUplink {
    pub uplink_mac: Option<String>,
    #[serde(deserialize_with = "loose_u16")]
    pub uplink_remote_port: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WDevice {
    #[serde(rename = "_id")]
    pub id: Option<String>,
    pub mac: String,
    pub name: Option<String>,
    pub model: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub adopted: Option<bool>,
    pub state: Option<i64>,
    pub last_seen: Option<i64>,
    pub ip: Option<String>,
    pub uplink: Option<WDeviceUplink>,
    pub is_access_point: Option<bool>,
    pub lldp_table: serde_json::Value,
    pub device_mode_override: Option<String>,
    /// A switch's ports, for their labels.
    pub port_table: Vec<WPort>,
}

/// One port of a switch's `port_table`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WPort {
    #[serde(deserialize_with = "loose_u16")]
    pub port_idx: Option<u16>,
    pub up: Option<bool>,
    pub is_uplink: Option<bool>,
    pub name: Option<String>,
}

/// A client group (`network-members-groups`): `type` `CLIENTS` holds client MACs.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WGroup {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// `None`: missing (or null), never taken as no members.
    pub members: Option<Vec<String>>,
}

/// The group type that holds clients.
pub const CLIENTS: &str = "CLIENTS";

/// A device tag (`device-tags`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WTag {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: String,
    /// `None`: missing (or null), never taken as no members.
    pub member_device_macs: Option<Vec<String>>,
}

/// A firewall group (`rest/firewallgroup`). A NAT rule names it by `_id`; deleting one a rule
/// still uses succeeds and leaves the rule naming nothing, so rules go first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallGroup {
    #[serde(rename = "_id", skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    /// [`ADDRESS_GROUP`] or [`PORT_GROUP`].
    #[serde(deserialize_with = "or_default")]
    pub group_type: String,
    #[serde(deserialize_with = "or_default")]
    pub group_members: Vec<String>,
}

pub const ADDRESS_GROUP: &str = "address-group";
pub const PORT_GROUP: &str = "port-group";

/// A custom WAN SLA (`wan-slas`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WanSla {
    #[serde(rename = "_id", skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    /// `ALL` or `ANY` of the monitors.
    #[serde(deserialize_with = "or_default")]
    pub monitor_health_type: String,
    #[serde(deserialize_with = "or_default")]
    pub monitors: Vec<SlaMonitor>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlaMonitor {
    #[serde(rename = "type", deserialize_with = "or_default")]
    pub kind: String,
    #[serde(deserialize_with = "or_default")]
    pub target: String,
    pub interval: serde_json::Value,
    pub time_period: serde_json::Value,
    #[serde(deserialize_with = "or_default")]
    pub alert: SlaAlert,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlaAlert {
    #[serde(deserialize_with = "or_default")]
    pub threshold_policy: String,
    pub loss_threshold: serde_json::Value,
}

/// The `ntp` setting (`rest/setting`), as it is written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NtpSetting {
    /// `auto` or `manual`.
    pub setting_preference: String,
    #[serde(deserialize_with = "or_default")]
    pub ntp_server_1: String,
    #[serde(deserialize_with = "or_default")]
    pub ntp_server_2: String,
    #[serde(deserialize_with = "or_default")]
    pub ntp_server_3: String,
    #[serde(deserialize_with = "or_default")]
    pub ntp_server_4: String,
}

impl Default for NtpSetting {
    fn default() -> Self {
        Self {
            setting_preference: "auto".into(),
            ntp_server_1: String::new(),
            ntp_server_2: String::new(),
            ntp_server_3: String::new(),
            ntp_server_4: String::new(),
        }
    }
}

/// `null` read as an absent field is: an administrator's own objects may leave more out than
/// Picket's do.
fn or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// A number the API sends as a number or a string; anything else (or out of range) is absent.
fn loose_u16<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    })
}
