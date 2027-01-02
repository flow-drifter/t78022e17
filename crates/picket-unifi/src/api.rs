//! The endpoints Picket uses (the Network application under [`NETWORK`]), and the fields it reads
//! of their replies.
//!
//! The legacy API (`api/s/<site>/…`) wraps its lists in [`Legacy`]; the v2 API
//! (`v2/api/site/<site>/…`) answers bare arrays and objects. NAT rules have no type here: an
//! update must send back every field as it was read, known or not, so they stay JSON.
//!
//! The 32-character limit on names is the UniFi web UI's, not the API's: the API takes 64 for a
//! firewall group and sets none on a NAT rule's description (Network 11.1.61).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::client::endpoint;
use crate::{Error, code};

/// The Network application's prefix on a UniFi OS console.
pub const NETWORK: &str = "/proxy/network";
/// The Integration API v1 prefix on a UniFi OS console.
pub const INTEGRATION_V1: &str = "/proxy/network/integration/v1";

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
/// The models of the site's adopted devices, with the ids of their pictures.
pub fn models_path(site: &str) -> String {
    v2(site, "models", None)
}
/// A picture of a device model, as the console's own page shows it.
pub fn model_picture_path(file: &str) -> String {
    format!("/app-assets/network/react/images/uidb/{file}")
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
pub fn integration_sites_path(offset: usize, limit: usize) -> String {
    format!("{INTEGRATION_V1}/sites?offset={offset}&limit={limit}")
}
pub fn firewall_zones_path(site_id: &str, offset: usize, limit: usize) -> String {
    format!("{INTEGRATION_V1}/sites/{site_id}/firewall/zones?offset={offset}&limit={limit}")
}
pub fn firewall_policies_path(site_id: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => format!("{INTEGRATION_V1}/sites/{site_id}/firewall/policies/{id}"),
        None => format!("{INTEGRATION_V1}/sites/{site_id}/firewall/policies"),
    }
}
pub fn firewall_policies_page_path(site_id: &str, offset: usize, limit: usize) -> String {
    format!("{INTEGRATION_V1}/sites/{site_id}/firewall/policies?offset={offset}&limit={limit}")
}
pub fn firewall_policy_ordering_path(site_id: &str, src_zone_id: &str, dst_zone_id: &str) -> String {
    format!(
        "{INTEGRATION_V1}/sites/{site_id}/firewall/policies/ordering\
         ?sourceFirewallZoneId={src_zone_id}&destinationFirewallZoneId={dst_zone_id}"
    )
}
pub fn dpi_applications_path(offset: usize, limit: usize) -> String {
    format!("{INTEGRATION_V1}/dpi/applications?offset={offset}&limit={limit}")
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

/// The id UniFi gives a site or network now. It is of a type of its own because it can change: UniFi Network 11
/// gave every object a new one. Picket stores and compares another, which only picket-edge's `controller::ids`
/// makes of it; this one goes to UniFi alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LiveId(pub String);

impl LiveId {
    /// For a request to UniFi, or to compare with what UniFi says now.
    pub fn as_live(&self) -> &str {
        &self.0
    }
}

/// Whether `id` has the form of the ids before UniFi Network 11: 24 hex digits.
pub fn is_old_id(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `id` has the form of UniFi Network 11's: a UUID.
pub fn is_new_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct WSite {
    #[serde(rename = "_id")]
    pub id: LiveId,
    /// Its id before UniFi Network 11.
    #[serde(deserialize_with = "loose_text")]
    pub legacy_id: Option<String>,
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
    pub id: LiveId,
    /// Its id before UniFi Network 11.
    #[serde(deserialize_with = "loose_text")]
    pub legacy_id: Option<String>,
    /// Its id in Integration API v1, which firewall zones and policies name it by.
    pub external_id: Option<String>,
    pub name: String,
    pub purpose: String,
    /// Which VPN a network of a VPN purpose is (`wireguard-server`, `ipsec-vpn`).
    #[serde(deserialize_with = "loose_text")]
    pub vpn_type: Option<String>,
    // Of an IPsec tunnel: whether it is route-based, its interface and the other site's networks. An odd one
    // must never fail the read.
    pub ipsec_dynamic_routing: serde_json::Value,
    pub ifname: serde_json::Value,
    pub remote_vpn_subnets: serde_json::Value,
    #[serde(deserialize_with = "loose_u16")]
    pub vlan: Option<u16>,
    pub vlan_enabled: Option<bool>,
    pub ip_subnet: Option<String>,
    pub ipv6_interface_type: Option<String>,
    pub ipv6_subnet: Option<String>,
    pub enabled: Option<bool>,
    /// The `_id` of a WAN's custom SLA; empty or absent for the default.
    pub wan_sla: Option<String>,
    /// Which WAN of the gateway it is (`WAN`, `WAN2`), as [`WDevice::ethernet_overrides`] names it.
    #[serde(deserialize_with = "loose_text")]
    pub wan_networkgroup: Option<String>,
}

/// The answer to [`models_path`]. Without its list it is no such answer.
#[derive(Debug, Deserialize)]
pub struct WModels {
    pub model_list: Vec<WModel>,
}

/// A device model.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WModel {
    pub model_name: String,
    pub id: String,
    pub default_image_id: Option<String>,
}

/// A client, from `stat/sta` (active) or `rest/user` (known).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WClient {
    #[serde(rename = "_id")]
    pub id: Option<String>,
    pub mac: String,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub fixed_ip: Option<String>,
    pub last_ipv6: Vec<String>,
    pub network_id: Option<LiveId>,
    pub last_connection_network_id: Option<LiveId>,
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
    /// CPU architecture reported by `stat/device` (e.g. `aarch64`), when present.
    pub architecture: Option<String>,
    /// Device SSH host key fingerprint reported by `stat/device`, when present.
    pub x_ssh_hostkey_fingerprint: Option<String>,
    /// A switch's ports, for their labels, and a gateway's.
    pub port_table: Vec<WPort>,
    /// Which network group each of a gateway's ports is in (`[{"ifname": "eth4", "networkgroup": "WAN"}]`).
    /// An odd one must never fail the read.
    pub ethernet_overrides: serde_json::Value,
}

/// Site `mgmt` setting from `get/setting`, holding UniFi device SSH credentials.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct WMgmtSetting {
    pub key: String,
    pub x_ssh_enabled: Option<bool>,
    pub x_ssh_auth_password_enabled: Option<bool>,
    pub x_ssh_username: Option<String>,
    pub x_ssh_password: Option<String>,
}

impl std::fmt::Debug for WMgmtSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WMgmtSetting")
            .field("key", &self.key)
            .field("x_ssh_enabled", &self.x_ssh_enabled)
            .field("x_ssh_auth_password_enabled", &self.x_ssh_auth_password_enabled)
            .field("x_ssh_username", &self.x_ssh_username)
            .field(
                "has_password",
                &self.x_ssh_password.as_ref().is_some_and(|p| !p.is_empty()),
            )
            .finish()
    }
}

/// One port of a device's `port_table`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WPort {
    #[serde(deserialize_with = "loose_u16")]
    pub port_idx: Option<u16>,
    pub up: Option<bool>,
    pub is_uplink: Option<bool>,
    pub name: Option<String>,
    #[serde(deserialize_with = "loose_text")]
    pub network_name: Option<String>,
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

/// A `rest/setting` row carrying the DPI toggle (`key == "dpi"`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SiteSetting {
    #[serde(deserialize_with = "or_default")]
    pub key: String,
    pub enabled: Option<bool>,
}

/// Paginated list envelope returned by UniFi Integration API v1 endpoints.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationPage<T> {
    pub offset: usize,
    pub count: usize,
    pub total_count: usize,
    pub data: Vec<T>,
}

impl<T> IntegrationPage<T> {
    /// Checks that the page matches the requested `expected_offset` and its own `count`.
    pub fn check(&self, path: &str, expected_offset: usize) -> Result<(), Error> {
        if self.offset != expected_offset {
            return Err(Error::new(
                code::INCOMPATIBLE,
                format!(
                    "{}: expected offset {expected_offset}, got {}",
                    endpoint(path),
                    self.offset
                ),
            ));
        }
        if self.count != self.data.len() {
            return Err(Error::new(
                code::TRUNCATED,
                format!(
                    "{}: the page holds {} of {} entries",
                    endpoint(path),
                    self.data.len(),
                    self.count
                ),
            ));
        }
        Ok(())
    }
}

/// One site returned by `GET /integration/v1/sites`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IntegrationSite {
    #[serde(deserialize_with = "or_default")]
    pub id: String,
    #[serde(deserialize_with = "or_default")]
    pub internal_reference: String,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
}

/// Origin metadata returned on Integration API v1 firewall zones and policies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IntegrationMetadata {
    #[serde(deserialize_with = "or_default")]
    pub origin: String,
}

impl IntegrationMetadata {
    pub fn is_system_defined(&self) -> bool {
        self.origin.eq_ignore_ascii_case("SYSTEM_DEFINED")
    }
}

/// One firewall zone returned by `GET /integration/v1/sites/{siteId}/firewall/zones`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallZone {
    #[serde(deserialize_with = "or_default")]
    pub id: String,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    /// The Integration API ids of its networks.
    #[serde(deserialize_with = "or_default")]
    pub network_ids: Vec<String>,
    pub metadata: IntegrationMetadata,
}

/// One DPI application returned by `GET /integration/v1/dpi/applications`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DpiApplication {
    pub id: u64,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
}

/// Action field of an Integration API v1 firewall policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallPolicyAction {
    #[serde(rename = "type", deserialize_with = "or_default")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_return_traffic: Option<bool>,
}

/// Source or destination endpoint of an Integration API v1 firewall policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallPolicyEndpoint {
    #[serde(deserialize_with = "or_default")]
    pub zone_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_filter: Option<serde_json::Value>,
    /// Fields Picket doesn't know, by name.
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}

/// IP version and protocol filter scope of an Integration API v1 firewall policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallIpProtocolScope {
    #[serde(deserialize_with = "or_default")]
    pub ip_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_filter: Option<serde_json::Value>,
    /// Fields Picket doesn't know, by name.
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}

/// One firewall policy returned by Integration API v1 `GET`/`POST`/`PUT` firewall policy endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallPolicy {
    #[serde(deserialize_with = "or_default")]
    pub id: String,
    pub enabled: bool,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    #[serde(deserialize_with = "or_default")]
    pub description: String,
    pub index: Option<i64>,
    pub action: FirewallPolicyAction,
    pub source: FirewallPolicyEndpoint,
    pub destination: FirewallPolicyEndpoint,
    pub ip_protocol_scope: FirewallIpProtocolScope,
    pub connection_state_filter: Option<serde_json::Value>,
    pub ipsec_filter: Option<serde_json::Value>,
    pub schedule: Option<serde_json::Value>,
    pub logging_enabled: bool,
    /// Whether UniFi lists matching traffic among its flows. It is `true` where a write leaves it out.
    pub report_flow_enabled: Option<bool>,
    pub metadata: IntegrationMetadata,
    /// Fields Picket doesn't know, by name.
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}

/// Request body for `POST` and `PUT` on Integration API v1 firewall policies.
///
/// Omits response-only fields (`id`, `index`, `metadata`), which UniFi Network rejects on `PUT`
/// with HTTP 400 (`api.request.unknown-property`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyRequest {
    pub enabled: bool,
    pub name: String,
    pub description: String,
    pub action: FirewallPolicyAction,
    pub source: FirewallPolicyEndpoint,
    pub destination: FirewallPolicyEndpoint,
    pub ip_protocol_scope: FirewallIpProtocolScope,
    pub logging_enabled: bool,
}

/// Envelope for `GET` and `PUT /integration/v1/sites/{siteId}/firewall/policies/ordering`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallPolicyOrderingEnvelope {
    pub ordered_firewall_policy_ids: FirewallPolicyOrdering,
}

/// Ordered user-defined firewall policy IDs for one `(sourceZone, destinationZone)` pair.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallPolicyOrdering {
    #[serde(deserialize_with = "or_default")]
    pub before_system_defined: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub after_system_defined: Vec<String>,
}

/// `null` read as an absent field is: an administrator's own objects may leave more out than
/// Picket's do.
fn or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// A text, or `None` for anything else.
fn loose_text<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A cut or refused list is never taken for the whole one: what is missing from it would be
    /// created again or forgotten.
    #[test]
    fn a_cut_list_is_no_list() {
        let read = |meta: &str| {
            let doc = format!(r#"{{"meta":{meta},"data":[1,2]}}"#);
            serde_json::from_str::<Legacy<u8>>(&doc)
                .unwrap()
                .ok("/x")
                .map_err(|e| e.code)
        };
        assert_eq!(read(r#"{"rc":"ok"}"#), Ok(vec![1, 2]));
        assert_eq!(read(r#"{"rc":"ok","count":2}"#), Ok(vec![1, 2]));
        assert_eq!(read(r#"{"rc":"ok","count":"2"}"#), Ok(vec![1, 2]));
        for count in ["3", "1", "\"3\"", "\"x\""] {
            let meta = format!(r#"{{"rc":"ok","count":{count}}}"#);
            assert_eq!(read(&meta), Err(code::TRUNCATED.to_string()), "{count}");
        }
        for (msg, want) in [
            ("api.err.LoginRequired", code::UNAUTHORIZED),
            ("api.err.Invalid", code::UNAUTHORIZED),
            ("api.err.NoPermission", code::FORBIDDEN),
            ("api.err.NoSiteContext", code::NOT_FOUND),
            ("api.err.UnknownSite", code::NOT_FOUND),
            ("api.err.Other", code::INVALID),
        ] {
            let meta = format!(r#"{{"rc":"error","msg":"{msg}"}}"#);
            assert_eq!(read(&meta), Err(want.to_string()), "{msg}");
        }
        let page = |offset, count| IntegrationPage {
            offset,
            count,
            total_count: 9,
            data: vec![1, 2],
        };
        assert!(page(4, 2).check("/x", 4).is_ok());
        assert_eq!(page(0, 2).check("/x", 4).unwrap_err().code, code::INCOMPATIBLE);
        assert_eq!(page(4, 3).check("/x", 4).unwrap_err().code, code::TRUNCATED);
    }

    #[test]
    fn a_vlan_is_read_from_a_number_or_a_text() {
        let vlan = |v: &str| {
            serde_json::from_str::<WNetwork>(&format!(r#"{{"vlan":{v}}}"#))
                .unwrap()
                .vlan
        };
        assert_eq!(vlan("40"), Some(40));
        assert_eq!(vlan("\"40\""), Some(40));
        assert_eq!(vlan("\"\""), None);
        assert_eq!(vlan("null"), None);
    }
}
