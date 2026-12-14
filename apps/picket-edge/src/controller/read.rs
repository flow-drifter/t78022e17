//! One controller read: every configured site's lists, one request at a time, each bounded,
//! assembled into an [`Inventory`].
//!
//! Endpoints (the Network application under `/proxy/network`):
//!
//! | List | Endpoint | Missing (404) |
//! |---|---|---|
//! | sites and the key's role | `api/self/sites` | read fails |
//! | version | `api/s/<site>/stat/sysinfo` | left out |
//! | networks | `api/s/<site>/rest/networkconf` | read fails |
//! | active clients | `api/s/<site>/stat/sta` | read fails |
//! | known clients (offline ones too) | `api/s/<site>/rest/user` | read fails |
//! | UniFi devices, and switch port labels (`port_table`) | `api/s/<site>/stat/device` | read fails |
//! | client groups | `v2/api/site/<site>/network-members-groups` | `groups: false` |
//! | device tags | `v2/api/site/<site>/device-tags` | `tags: false` |
//!
//! Group membership is a group's `members`. A client record that lists its groups
//! (`network_members_group_ids`) must agree with them: a disagreement (one side read before a
//! change, the other after) makes the read `inconsistent`, so a stale side never grants a
//! membership the other removed. A list over its bound, or a legacy reply whose `meta.count`
//! differs from its `data`, is `truncated`, and the read incomplete: a partial list is never sent
//! as complete. History (`stat/event` and the wired port timeline) is read by
//! [`super::topology`] after a complete read; the timeline sets `port_history`. NAT rules aren't
//! read by this release (`nat`: false).
//!
//! Text is cut to [`MAX_TEXT`] bytes and control characters dropped; MACs are lowercased. A
//! reply without its `data`, an object id the API couldn't have issued, a MAC that isn't one, an
//! object listed twice or a subnet that doesn't parse makes the read `incompatible`: nothing is
//! skipped, so a device is never mistaken for a client by leaving it out. A read that fails
//! [`Inventory::check`] goes as incomplete, without its sites.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Deserializer};

use picket_api::time::Timestamp;
use picket_api::unifi::{
    Adoption, Capabilities, ClientInfo, ControllerConfig, ControllerError, DeviceInfo, Group, Inventory,
    MAX_ADDRESSES, MAX_GROUP_MEMBERS, MAX_SITE_CLIENTS, MAX_SITE_DEVICES, MAX_SITE_GROUPS, MAX_SITE_NETWORKS,
    MAX_SITES, MAX_SUBNETS, MAX_TEXT, Network, Role, SiteInventory, Uplink, is_mac, is_object_id,
};

use super::client::{ControllerClient, code};

/// The Network application's prefix on a UniFi OS console.
pub const NETWORK: &str = "/proxy/network";
/// Most bytes of one client or device list (`stat/sta`, `rest/user`, `stat/device`): a few KiB
/// per entry at [`MAX_SITE_CLIENTS`].
pub const MAX_LIST_BYTES: u64 = 48 << 20;
/// Most bytes of the other lists.
pub const MAX_META_BYTES: u64 = 8 << 20;

pub fn sites_path() -> String {
    format!("{NETWORK}/api/self/sites")
}
pub fn legacy(site: &str, rest: &str) -> String {
    format!("{NETWORK}/api/s/{site}/{rest}")
}
pub fn groups_path(site: &str) -> String {
    format!("{NETWORK}/v2/api/site/{site}/network-members-groups")
}

pub fn tags_path(site: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => format!("{NETWORK}/v2/api/site/{site}/device-tags/{id}"),
        None => format!("{NETWORK}/v2/api/site/{site}/device-tags"),
    }
}
pub fn group_path(site: &str, id: Option<&str>) -> String {
    match id {
        Some(id) => format!("{NETWORK}/v2/api/site/{site}/network-members-group/{id}"),
        None => format!("{NETWORK}/v2/api/site/{site}/network-members-group"),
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
    pub fn ok(self, path: &str) -> Result<Vec<T>, ControllerError> {
        self.meta.check(path)?;
        let data = self.data.ok_or_else(|| {
            ControllerError::new(
                code::INCOMPATIBLE,
                format!("{}: the reply has no data", super::client::endpoint(path)),
            )
        })?;
        self.meta.holds(path, data.len())?;
        Ok(data)
    }
}

impl Meta {
    /// `Ok` when `count`, if the controller says it, is `len`: a paged or cut list is
    /// `truncated`.
    pub fn holds(&self, path: &str, len: usize) -> Result<(), ControllerError> {
        let Some(count) = &self.count else {
            return Ok(());
        };
        let n = count
            .as_u64()
            .or_else(|| count.as_str().and_then(|s| s.trim().parse().ok()));
        if n == u64::try_from(len).ok() {
            return Ok(());
        }
        Err(ControllerError::new(
            code::TRUNCATED,
            format!(
                "{}: the reply holds {len} of {count} entries",
                super::client::endpoint(path)
            ),
        ))
    }

    /// `Ok` when `rc` is `ok`; else the error it names.
    pub fn check(&self, path: &str) -> Result<(), ControllerError> {
        if self.rc == "ok" {
            return Ok(());
        }
        let msg = clean(self.msg.as_deref().unwrap_or(""));
        let code = match msg.as_str() {
            "api.err.LoginRequired" | "api.err.Invalid" => code::UNAUTHORIZED,
            "api.err.NoPermission" => code::FORBIDDEN,
            "api.err.NoSiteContext" | "api.err.UnknownSite" => code::NOT_FOUND,
            _ => code::INVALID,
        };
        Err(ControllerError::new(
            code,
            format!("{}: {msg}", super::client::endpoint(path)),
        ))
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

#[derive(Debug, Default, Deserialize)]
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
}

/// A client, from `stat/sta` (active) or `rest/user` (known).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WClient {
    // Optional presentation fields have changed type across controller releases. A malformed
    // one must never invalidate a membership read.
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
    pub icon_filename: serde_json::Value,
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

/// Ports of one switch whose labels are read at most.
const MAX_PORTS: usize = 128;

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

/// A number the API sends as a number or a string; anything else (or out of range) is absent.
pub(crate) fn loose_u16<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    })
}

// ---------------------------------------------------------------------------------------------
// Normalising

/// Text as the inventory carries it: no control characters, at most [`MAX_TEXT`] bytes.
pub fn clean(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(c);
    }
    out
}

fn clean_opt(s: Option<&str>) -> Option<String> {
    s.map(clean).filter(|s| !s.is_empty())
}

/// A MAC lowercased, when it is one.
pub fn mac(s: &str) -> Option<String> {
    let m = s.trim().to_ascii_lowercase();
    is_mac(&m).then_some(m)
}

/// A MAC the read needs: one that isn't fails it (`incompatible`).
fn need_mac(what: &str, s: &str) -> Result<String, ControllerError> {
    mac(s).ok_or_else(|| {
        ControllerError::new(
            code::INCOMPATIBLE,
            format!("{what}: a MAC this release can't read"),
        )
    })
}

/// A group or tag without its member list: never read as one without members.
fn no_members(what: &str) -> ControllerError {
    ControllerError::new(code::INCOMPATIBLE, format!("{what}: no member list"))
}

fn twice(what: &str) -> ControllerError {
    ControllerError::new(code::INCOMPATIBLE, format!("{what}: an entry listed twice"))
}

fn object_id(what: &str, s: &str) -> Result<String, ControllerError> {
    if is_object_id(s) {
        Ok(s.to_owned())
    } else {
        Err(ControllerError::new(
            code::INCOMPATIBLE,
            format!("{what}: an id this release can't read"),
        ))
    }
}

fn bound(what: &str, n: usize, max: usize) -> Result<(), ControllerError> {
    if n > max {
        return Err(ControllerError::new(
            code::TRUNCATED,
            format!("{what}: {n} entries, over {max}"),
        ));
    }
    Ok(())
}

fn addr(s: Option<&str>) -> Option<IpAddr> {
    s?.trim().parse().ok()
}

/// A subnet as the contract carries it (`192.168.1.1/24`), when it parses.
fn subnet(s: &str) -> Option<String> {
    let (a, l) = s.trim().split_once('/')?;
    let a: IpAddr = a.parse().ok()?;
    let l: u8 = l.parse().ok()?;
    (l <= if a.is_ipv4() { 32 } else { 128 }).then(|| format!("{a}/{l}"))
}

/// The key's role on a site.
pub fn role(s: Option<&str>) -> Role {
    match s {
        Some("admin") => Role::Admin,
        Some("readonly") => Role::ReadOnly,
        _ => Role::Unknown,
    }
}

/// The role over all sites read: admin only when it is admin on each.
pub fn combine(roles: impl IntoIterator<Item = Role>) -> Role {
    let mut out = None;
    for r in roles {
        out = Some(match (out, r) {
            (_, Role::ReadOnly) | (Some(Role::ReadOnly), _) => Role::ReadOnly,
            (_, Role::Unknown) | (Some(Role::Unknown), _) => Role::Unknown,
            _ => Role::Admin,
        });
    }
    out.unwrap_or(Role::Unknown)
}

/// The gateway types: USG, UDM/UCG family, UXG.
pub fn is_gateway(kind: &str) -> bool {
    matches!(kind, "ugw" | "udm" | "uxg")
}

/// Whether a device is online: `1` is connected, and `5` is provisioning, which every UniFi
/// setting change causes for a few seconds while the device keeps working and reporting.
fn is_online(state: Option<i64>) -> bool {
    matches!(state, Some(1 | 5))
}

/// One site's lists as read.
#[derive(Debug, Default)]
pub struct SiteLists {
    pub site: WSite,
    pub networks: Vec<WNetwork>,
    pub active: Vec<WClient>,
    pub known: Vec<WClient>,
    pub devices: Vec<WDevice>,
    /// `None`: the controller has no client groups.
    pub groups: Option<Vec<WGroup>>,
    /// `None`: the controller has no device tags.
    pub tags: Option<Vec<WTag>>,
}

fn site_networks(l: &SiteLists) -> Result<Vec<Network>, ControllerError> {
    let mut networks = Vec::with_capacity(l.networks.len());
    let mut network_ids = BTreeSet::new();
    for n in &l.networks {
        if !network_ids.insert(n.id.as_str()) {
            return Err(twice("networks"));
        }
        let mut subnets = Vec::new();
        for s in n.ip_subnet.iter().chain(
            n.ipv6_subnet
                .iter()
                .filter(|_| n.ipv6_interface_type.as_deref() == Some("static")),
        ) {
            subnets.push(subnet(s).ok_or_else(|| {
                ControllerError::new(code::INCOMPATIBLE, "network: a subnet this release can't read")
            })?);
        }
        bound("network subnets", subnets.len(), MAX_SUBNETS)?;
        networks.push(Network {
            id: object_id("network", &n.id)?,
            name: clean(&n.name),
            purpose: clean(&n.purpose),
            vlan: n.vlan.filter(|_| n.vlan_enabled != Some(false)),
            subnets,
            ipv6_pd: n.ipv6_interface_type.as_deref() == Some("pd"),
            enabled: n.enabled.unwrap_or(true),
        });
    }
    networks.sort_by(|a, b| a.id.cmp(&b.id));

    Ok(networks)
}

fn site_devices(l: &SiteLists) -> Result<(Vec<DeviceInfo>, bool), ControllerError> {
    let mut devices = Vec::with_capacity(l.devices.len());
    // A site without devices has none whose state is unknown.
    let mut adoption_reported = true;
    let mut seen = BTreeSet::new();
    for d in &l.devices {
        let m = need_mac("device", &d.mac)?;
        if !seen.insert(m.clone()) {
            return Err(twice("devices"));
        }
        adoption_reported &= d.adopted.is_some();
        devices.push(DeviceInfo {
            artwork: icon_name(&d.icon_filename).map(|custom| picket_api::unifi::Artwork {
                custom: Some(custom),
                ..Default::default()
            }),
            icon: None,
            mac: m,
            name: clean(d.name.as_deref().unwrap_or("")),
            model: clean(&d.model),
            kind: clean(&d.kind),
            adoption: match d.adopted {
                Some(true) => Adoption::Adopted,
                Some(false) => Adoption::Pending,
                None => Adoption::Unknown,
            },
            connected: is_online(d.state),
            is_gateway: is_gateway(&d.kind)
                && d.is_access_point != Some(true)
                && d.device_mode_override.as_deref() != Some("mesh"),
            last_seen: d.last_seen,
            ips: addr(d.ip.as_deref()).into_iter().collect(),
            uplink: Uplink {
                switch_mac: d.uplink.as_ref().and_then(|u| mac(u.uplink_mac.as_deref()?)),
                port: d.uplink.as_ref().and_then(|u| u.uplink_remote_port),
                ..Default::default()
            },
        });
    }
    // A child's cached remote port may lag behind the parent switch. Only
    // override it with a unique live LLDP match on that same parent.
    let mut ports = BTreeMap::new();
    for d in &l.devices {
        if !is_online(d.state) {
            continue;
        }
        let parent = need_mac("device", &d.mac)?;
        for row in d.lldp_table.as_array().into_iter().flatten().take(MAX_PORTS) {
            let Some(child) = row["chassis_id"].as_str().and_then(mac) else {
                continue;
            };
            let Some(port) = row["local_port_idx"].as_u64().and_then(|i| u16::try_from(i).ok()) else {
                continue;
            };
            if row["is_wired"] == true
                && d.port_table
                    .iter()
                    .take(MAX_PORTS)
                    .any(|p| p.port_idx == Some(port) && p.up == Some(true) && p.is_uplink == Some(false))
            {
                ports
                    .entry((parent.clone(), child))
                    .and_modify(|v| {
                        if *v != Some(port) {
                            *v = None;
                        }
                    })
                    .or_insert(Some(port));
            }
        }
    }
    for d in &mut devices {
        if d.connected
            && let Some(parent) = &d.uplink.switch_mac
            && let Some(port) = ports.get(&(parent.clone(), d.mac.clone()))
        {
            d.uplink.port = *port;
        }
    }
    devices.sort_by(|a, b| a.mac.cmp(&b.mac));
    Ok((devices, adoption_reported))
}

fn site_groups(l: &SiteLists) -> Result<(BTreeMap<String, Group>, Vec<Group>), ControllerError> {
    // Groups and tags: only client groups (`CLIENTS`); members by MAC.
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for g in l.groups.iter().flatten().filter(|g| g.kind == CLIENTS) {
        let id = object_id("group", &g.id)?;
        let listed = g.members.as_deref().ok_or_else(|| no_members("group"))?;
        bound("group members", listed.len(), MAX_GROUP_MEMBERS)?;
        let mut members = BTreeSet::new();
        for m in listed {
            if !members.insert(need_mac("group member", m)?) {
                return Err(twice("group members"));
            }
        }
        if groups.contains_key(&id) {
            return Err(twice("groups"));
        }
        groups.insert(
            id.clone(),
            Group {
                id,
                name: clean(&g.name),
                members: members.into_iter().collect(),
            },
        );
    }
    let mut tags = Vec::new();
    let mut tag_ids = BTreeSet::new();
    for t in l.tags.iter().flatten() {
        let listed = t.member_device_macs.as_deref().ok_or_else(|| no_members("tag"))?;
        bound("tag members", listed.len(), MAX_GROUP_MEMBERS)?;
        let mut members = BTreeSet::new();
        for m in listed {
            if !members.insert(need_mac("tag member", m)?) {
                return Err(twice("tag members"));
            }
        }
        let id = object_id("tag", &t.id)?;
        if !tag_ids.insert(id.clone()) {
            return Err(twice("tags"));
        }
        tags.push(Group {
            id,
            name: clean(&t.name),
            members: members.into_iter().collect(),
        });
    }
    tags.sort_by(|a, b| a.id.cmp(&b.id));

    Ok((groups, tags))
}

/// Assembles one site: bounded, normalised, membership joined. Also says whether its devices
/// report adoption.
pub fn assemble(l: SiteLists) -> Result<(SiteInventory, bool), ControllerError> {
    bound("networks", l.networks.len(), MAX_SITE_NETWORKS)?;
    bound("devices", l.devices.len(), MAX_SITE_DEVICES)?;
    bound("groups", l.groups.as_ref().map_or(0, Vec::len), MAX_SITE_GROUPS)?;
    bound("tags", l.tags.as_ref().map_or(0, Vec::len), MAX_SITE_GROUPS)?;

    let networks = site_networks(&l)?;
    let (groups, tags) = site_groups(&l)?;
    // Membership as the groups list it.
    let mut memberships: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in groups.values() {
        for m in &g.members {
            memberships.entry(m.clone()).or_default().insert(g.id.clone());
        }
    }

    // Clients: known ones, then the active list over them (it has the live location). A record
    // that lists its groups must list the ones that list it.
    let mut clients: BTreeMap<String, ClientInfo> = BTreeMap::new();
    for (list, active) in [(&l.known, false), (&l.active, true)] {
        let mut seen = BTreeSet::new();
        for c in list {
            let m = need_mac("client", &c.mac)?;
            if !seen.insert(m.clone()) {
                return Err(twice("clients"));
            }
            if l.groups.is_some()
                && let Some(ids) = &c.network_members_group_ids
            {
                let said: BTreeSet<&str> = ids
                    .iter()
                    .map(String::as_str)
                    .filter(|g| groups.contains_key(*g))
                    .collect();
                let listed: BTreeSet<&str> = memberships
                    .get(&m)
                    .map(|s| s.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                if said != listed {
                    return Err(ControllerError::new(
                        code::INCONSISTENT,
                        "a client's groups and the groups' members disagree (changed during the read)",
                    ));
                }
            }
            let e = clients.entry(m.clone()).or_insert_with(|| ClientInfo {
                mac: m,
                ..Default::default()
            });
            merge_client(e, c, active)?;
            bound("clients", clients.len(), MAX_SITE_CLIENTS)?;
        }
    }
    for (m, gs) in &memberships {
        // A member listed only by its group (no client record) is still a member.
        let e = clients.entry(m.clone()).or_insert_with(|| ClientInfo {
            mac: m.clone(),
            ..Default::default()
        });
        e.groups = gs.iter().cloned().collect();
    }
    bound("clients", clients.len(), MAX_SITE_CLIENTS)?;

    let (mut devices, adoption_reported) = site_devices(&l)?;
    // Each uplink names its switch port's label, as that switch's port table had it.
    let labels: BTreeMap<(String, u16), String> = l
        .devices
        .iter()
        .filter_map(|d| Some((mac(&d.mac)?, d)))
        .flat_map(|(m, d)| {
            d.port_table
                .iter()
                .take(MAX_PORTS)
                .filter_map(move |p| Some(((m.clone(), p.port_idx?), clean_opt(p.name.as_deref())?)))
        })
        .collect();
    let label = |u: &mut Uplink| {
        u.port_name = match (&u.switch_mac, u.port) {
            (Some(sw), Some(p)) => labels.get(&(sw.clone(), p)).cloned(),
            _ => None,
        };
    };
    for c in clients.values_mut() {
        label(&mut c.uplink);
    }
    for d in &mut devices {
        label(&mut d.uplink);
    }

    let site = SiteInventory {
        id: object_id("site", &l.site.id)?,
        name: clean(&l.site.name),
        desc: clean(&l.site.desc),
        networks,
        clients: clients.into_values().collect(),
        devices,
        groups: groups.into_values().collect(),
        tags,
    };
    Ok((site, adoption_reported))
}

fn icon_name(v: &serde_json::Value) -> Option<String> {
    let value = v.as_str()?;
    (value.len() <= 128
        && !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    .then(|| value.to_owned())
}

fn fingerprint(v: &serde_json::Value) -> Option<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| v.as_str()?.parse().ok())
        .filter(|n| *n != 0)
}

fn merge_client(e: &mut ClientInfo, c: &WClient, active: bool) -> Result<(), ControllerError> {
    let set = |dst: &mut Option<String>, v: Option<&str>| {
        if let Some(v) = clean_opt(v) {
            *dst = Some(v);
        }
    };
    let custom = icon_name(&c.icon_filename);
    let manual = fingerprint(&c.dev_id_override);
    let detected = fingerprint(&c.dev_id);
    if custom.is_some() || manual.is_some() || detected.is_some() {
        let a = e.artwork.get_or_insert_default();
        a.custom = custom.or(a.custom.take());
        a.manual = manual.or(a.manual);
        a.detected = detected.or(a.detected);
    }
    set(&mut e.name, c.name.as_deref());
    set(&mut e.hostname, c.hostname.as_deref());
    set(&mut e.oui, c.oui.as_deref());
    // The last connection is useful for offline clients only. A live observation
    // without a network must not inherit a prior connection's location.
    let network = c.network_id.as_deref().filter(|n| !n.is_empty()).or({
        if active {
            None
        } else {
            c.last_connection_network_id.as_deref()
        }
    });
    e.network_id = network
        .filter(|n| !n.is_empty())
        .map(|n| object_id("client network", n))
        .transpose()?;
    if let Some(w) = c.is_wired {
        e.wired = w;
    }
    e.last_seen = e.last_seen.max(c.last_seen);
    let mut ips: BTreeSet<IpAddr> = e.ips.iter().copied().collect();
    ips.extend(addr(c.ip.as_deref()));
    ips.extend(addr(c.fixed_ip.as_deref()));
    ips.extend(c.last_ipv6.iter().filter_map(|a| addr(Some(a))));
    e.ips = ips.into_iter().take(MAX_ADDRESSES).collect();
    if active {
        e.active = true;
        e.uplink = Uplink {
            switch_mac: c.sw_mac.as_deref().and_then(mac),
            port: c.sw_port,
            ap_mac: c.ap_mac.as_deref().and_then(mac),
            essid: clean_opt(c.essid.as_deref()),
            port_name: None,
        };
    }
    Ok(())
}

/// Reads one optional list: a 404 means the controller hasn't got it.
async fn optional<T: serde::de::DeserializeOwned>(
    client: &ControllerClient,
    path: &str,
    max: u64,
) -> Result<Option<T>, ControllerError> {
    match client.get::<T>(path, max).await {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.code == code::NOT_FOUND => Ok(None),
        Err(e) => Err(e),
    }
}

async fn legacy_list<T: serde::de::DeserializeOwned>(
    client: &ControllerClient,
    path: &str,
    max: u64,
) -> Result<Vec<T>, ControllerError> {
    client.get::<Legacy<T>>(path, max).await?.ok(path)
}

/// Reads every site `cfg.sites` names, one request at a time. Never fails: an error leaves the
/// read incomplete, with what it had read, and says why.
pub async fn read(client: &ControllerClient, cfg: &ControllerConfig, read_id: String) -> Inventory {
    let started_at = Timestamp::now();
    let mut inv = Inventory {
        read_id,
        generation: cfg.generation.clone(),
        started_at,
        observed_at: started_at,
        ..Default::default()
    };
    match read_sites(client, cfg, &mut inv).await {
        Ok(()) => inv.complete = true,
        Err(e) => {
            inv.complete = false;
            inv.error = Some(ControllerError::new(
                e.code,
                crate::diag::truncate(&e.detail, 1024),
            ));
        }
    }
    inv.observed_at = Timestamp::now().max(inv.started_at);
    checked(inv)
}

/// `inv`, or, when it fails core's check, incomplete without its sites (core would refuse it
/// whole, status and all).
pub fn checked(mut inv: Inventory) -> Inventory {
    if let Err(e) = inv.check() {
        inv.sites.clear();
        inv.complete = false;
        inv.error = Some(ControllerError::new(
            code::INCOMPATIBLE,
            crate::diag::truncate(&e, 1024),
        ));
    }
    inv
}

async fn read_sites(
    client: &ControllerClient,
    cfg: &ControllerConfig,
    inv: &mut Inventory,
) -> Result<(), ControllerError> {
    bound("configured sites", cfg.sites.len(), MAX_SITES)?;
    let path = sites_path();
    let listed: Vec<WSite> = legacy_list(client, &path, MAX_META_BYTES).await?;
    let mut ids = BTreeSet::new();
    if listed.iter().any(|s| !ids.insert(s.id.as_str())) {
        return Err(twice("sites"));
    }
    let mut roles = Vec::new();
    let mut groups_cap = true;
    let mut tags_cap = true;
    let mut adoption = true;
    let mut nat_cap = true;
    for want in &cfg.sites {
        let Some(site) = listed.iter().find(|s| s.id == *want) else {
            return Err(ControllerError::new(
                code::NOT_FOUND,
                "a configured site isn't on this controller (or the key can't see it)",
            ));
        };
        if !is_object_id(&site.name) {
            return Err(ControllerError::new(
                code::INCOMPATIBLE,
                "a site name this release can't use",
            ));
        }
        roles.push(role(site.role.as_deref()));
        let name = site.name.clone();
        if inv.version.is_none() {
            let p = legacy(&name, "stat/sysinfo");
            if let Ok(s) = legacy_list::<WSysinfo>(client, &p, MAX_META_BYTES).await {
                inv.version = s.into_iter().find_map(|s| clean_opt(s.version.as_deref()));
            }
        }
        let networks = legacy_list(client, &legacy(&name, "rest/networkconf"), MAX_META_BYTES).await?;
        let active = legacy_list(client, &legacy(&name, "stat/sta"), MAX_LIST_BYTES).await?;
        let known = legacy_list(client, &legacy(&name, "rest/user"), MAX_LIST_BYTES).await?;
        let devices = legacy_list(client, &legacy(&name, "stat/device"), MAX_LIST_BYTES).await?;
        let groups = optional::<Vec<WGroup>>(client, &groups_path(&name), MAX_META_BYTES).await?;
        let tags = optional::<Vec<WTag>>(client, &tags_path(&name, None), MAX_META_BYTES).await?;
        groups_cap &= groups.is_some();
        tags_cap &= tags.is_some();
        // The NAT rule list, as the redirect work reads it: the capability is what the
        // controller answers, never assumed. A failure here costs only the capability.
        let nat_path = super::nat::nat_path(&name, None);
        nat_cap &= match optional::<serde_json::Value>(client, &nat_path, MAX_META_BYTES).await {
            Ok(Some(v)) => super::nat::parse_list(&nat_path, v).is_ok(),
            Ok(None) => false,
            Err(e) => {
                tracing::debug!(code = %e.code, "reading the NAT rule list for its capability");
                false
            }
        };
        let (s, reported) = assemble(SiteLists {
            site: WSite {
                id: site.id.clone(),
                name,
                desc: site.desc.clone(),
                role: None,
            },
            networks,
            active,
            known,
            devices,
            groups,
            tags,
        })?;
        adoption &= reported;
        inv.sites.push(s);
    }
    let role = combine(roles);
    inv.capabilities = Capabilities {
        groups: groups_cap && !cfg.sites.is_empty(),
        tags: tags_cap && !cfg.sites.is_empty(),
        adoption: adoption && !cfg.sites.is_empty(),
        port_history: false,
        nat: nat_cap && !cfg.sites.is_empty(),
        role,
        writes: cfg.writes && role == Role::Admin,
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_delegated_network_does_not_trust_a_saved_static_prefix() {
        let (site, _) = assemble(SiteLists {
            site: WSite {
                id: "site".into(),
                name: "default".into(),
                ..Default::default()
            },
            networks: vec![WNetwork {
                id: "lan".into(),
                ip_subnet: Some("192.0.2.1/24".into()),
                ipv6_interface_type: Some("pd".into()),
                ipv6_subnet: Some("2001:db8:1::1/64".into()),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(site.networks[0].ipv6_pd);
        assert_eq!(site.networks[0].subnets, ["192.0.2.1/24"]);
    }

    #[test]
    fn artwork_hints_do_not_affect_memberships() {
        let mut client = ClientInfo::default();
        for doc in [
            serde_json::json!({"icon_filename":"desk.png", "dev_id_override":"7"}),
            serde_json::json!({"dev_id":8, "icon_filename":"../other", "dev_id_override":true}),
        ] {
            let raw: WClient = serde_json::from_value(doc).unwrap();
            merge_client(&mut client, &raw, true).unwrap();
        }
        let a = client.artwork.unwrap();
        assert_eq!(a.custom.as_deref(), Some("desk.png"));
        assert_eq!((a.manual, a.detected), (Some(7), Some(8)));
        assert!(client.groups.is_empty());
    }

    use super::*;

    #[test]
    fn mesh_roles_and_observed_ports_take_precedence_over_model_and_cached_port() {
        let devices = serde_json::from_value(serde_json::json!([
            {"mac":"02:00:00:00:00:11","type":"udm","state":1,
             "lldp_table":[{"chassis_id":"02:00:00:00:00:12","is_wired":true,"local_port_idx":8}],
             "port_table":[{"port_idx":8,"up":true,"is_uplink":false}]},
            {"mac":"02:00:00:00:00:12","type":"udm","is_access_point":true,"state":1,
             "uplink":{"uplink_mac":"02:00:00:00:00:11","uplink_remote_port":7}},
            {"mac":"02:00:00:00:00:13","type":"udm","device_mode_override":"mesh"}
        ]))
        .unwrap();
        let (devices, _) = site_devices(&SiteLists {
            devices,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(devices.iter().filter(|d| d.is_gateway).count(), 1);
        assert!(devices[0].is_gateway);
        assert_eq!(devices[1].uplink.port, Some(8));
    }

    #[test]
    fn a_provisioning_switch_stays_connected_and_keeps_its_live_ports() {
        let read = |state: i64| {
            let devices = serde_json::from_value(serde_json::json!([
                {"mac":"02:00:00:00:00:11","type":"udm","state":state,
                 "lldp_table":[{"chassis_id":"02:00:00:00:00:12","is_wired":true,"local_port_idx":8}],
                 "port_table":[{"port_idx":8,"up":true,"is_uplink":false}]},
                {"mac":"02:00:00:00:00:12","type":"uap","state":1,
                 "uplink":{"uplink_mac":"02:00:00:00:00:11","uplink_remote_port":7}}
            ]))
            .unwrap();
            let (devices, _) = site_devices(&SiteLists {
                devices,
                ..Default::default()
            })
            .unwrap();
            (devices[0].connected, devices[1].uplink.port)
        };
        assert_eq!(read(1), (true, Some(8)));
        assert_eq!(read(5), (true, Some(8)), "provisioning");
        assert_eq!(read(0), (false, Some(7)), "offline");
    }

    #[test]
    fn last_network_is_only_used_offline() {
        let mut info = ClientInfo::default();
        let c = WClient {
            last_connection_network_id: Some("prior".into()),
            ..Default::default()
        };
        merge_client(&mut info, &c, false).unwrap();
        assert_eq!(info.network_id.as_deref(), Some("prior"));
        merge_client(&mut info, &c, true).unwrap();
        assert_eq!(info.network_id, None);
    }

    fn client(mac: &str, groups: &[&str]) -> WClient {
        WClient {
            mac: mac.into(),
            network_members_group_ids: Some(groups.iter().map(|g| (*g).to_owned()).collect()),
            ..Default::default()
        }
    }

    #[test]
    fn membership_is_the_groups_and_both_sides_must_agree() {
        let lists = || SiteLists {
            site: WSite {
                id: "s1".into(),
                name: "default".into(),
                ..Default::default()
            },
            known: vec![
                client("AA:BB:CC:DD:EE:01", &["g1", "gone"]),
                client("aa:bb:cc:dd:ee:02", &["g1"]),
            ],
            active: vec![WClient {
                mac: "aa:bb:cc:dd:ee:02".into(),
                ip: Some("192.168.1.20".into()),
                sw_mac: Some("AA:00:00:00:00:01".into()),
                sw_port: Some(4),
                ..Default::default()
            }],
            devices: vec![
                serde_json::from_value(serde_json::json!({"mac": "aa:00:00:00:00:01", "type": "usw",
                    "port_table": [{"port_idx": 4, "name": "Desk"}, {"port_idx": "9", "name": "Port 9"}]}))
                .unwrap(),
                serde_json::from_value(serde_json::json!({"mac": "aa:00:00:00:00:02", "type": "uap",
                    "uplink": {"uplink_mac": "aa:00:00:00:00:01", "uplink_remote_port": 9}}))
                .unwrap(),
            ],
            groups: Some(vec![
                WGroup {
                    id: "g1".into(),
                    name: "Picket:Profile:kids".into(),
                    kind: CLIENTS.into(),
                    members: Some(vec![
                        "aa:bb:cc:dd:ee:01".into(),
                        "aa:bb:cc:dd:ee:02".into(),
                        "aa:bb:cc:dd:ee:03".into(),
                    ]),
                },
                WGroup {
                    id: "g2".into(),
                    name: "ports".into(),
                    kind: "PORTS".into(),
                    members: None,
                },
            ]),
            ..Default::default()
        };
        let (s, _) = assemble(lists()).unwrap();
        assert_eq!(s.groups.len(), 1, "only client groups");
        assert_eq!(
            s.groups[0].members,
            ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"]
        );
        let c: BTreeMap<_, _> = s.clients.iter().map(|c| (c.mac.as_str(), c)).collect();
        assert_eq!(
            c["aa:bb:cc:dd:ee:01"].groups,
            ["g1"],
            "an unknown group id is left out"
        );
        assert!(!c["aa:bb:cc:dd:ee:01"].active, "offline, still known");
        assert!(c["aa:bb:cc:dd:ee:02"].active);
        assert_eq!(c["aa:bb:cc:dd:ee:02"].uplink.port, Some(4));
        assert_eq!(c["aa:bb:cc:dd:ee:02"].uplink.port_name.as_deref(), Some("Desk"));
        let d: BTreeMap<_, _> = s.devices.iter().map(|d| (d.mac.as_str(), d)).collect();
        assert_eq!(d["aa:00:00:00:00:02"].uplink.port_name.as_deref(), Some("Port 9"));
        assert_eq!(
            c["aa:bb:cc:dd:ee:02"].uplink.switch_mac.as_deref(),
            Some("aa:00:00:00:00:01")
        );
        assert_eq!(
            c["aa:bb:cc:dd:ee:03"].groups,
            ["g1"],
            "a member only its group lists"
        );
        // A record still naming a group that no longer lists it (or the reverse) is a change
        // caught between two lists: the read is refused, never the union of the two.
        let mut stale = lists();
        stale.known[1].network_members_group_ids = Some(vec![]);
        assert_eq!(assemble(stale).unwrap_err().code, code::INCONSISTENT);
        let mut stale = lists();
        stale.groups.as_mut().unwrap()[0]
            .members
            .as_mut()
            .unwrap()
            .retain(|m| m != "aa:bb:cc:dd:ee:01");
        assert_eq!(assemble(stale).unwrap_err().code, code::INCONSISTENT);
        // A client group, or a tag, without its member list is refused, never read as empty:
        // that would read as every member removed.
        let mut missing = lists();
        missing.groups.as_mut().unwrap()[0].members = None;
        assert_eq!(assemble(missing).unwrap_err().code, code::INCOMPATIBLE);
        let mut missing = lists();
        missing.tags = Some(vec![WTag {
            id: "t1".into(),
            name: "iot".into(),
            member_device_macs: None,
        }]);
        assert_eq!(assemble(missing).unwrap_err().code, code::INCOMPATIBLE);
        // A device or client whose MAC isn't one, or listed twice, is refused, never skipped.
        let mut bad = lists();
        bad.devices.push(WDevice {
            mac: "nope".into(),
            ..Default::default()
        });
        assert_eq!(assemble(bad).unwrap_err().code, code::INCOMPATIBLE);
        let mut twice = lists();
        twice.known.push(client("aa:bb:cc:dd:ee:02", &["g1"]));
        assert_eq!(assemble(twice).unwrap_err().code, code::INCOMPATIBLE);
    }

    #[test]
    fn lists_over_their_bound_are_truncated_not_cut() {
        let lists = SiteLists {
            site: WSite {
                id: "s1".into(),
                name: "default".into(),
                ..Default::default()
            },
            known: (0..=MAX_SITE_CLIENTS)
                .map(|i| {
                    client(
                        &format!(
                            "aa:bb:cc:{:02x}:{:02x}:{:02x}",
                            i >> 16,
                            (i >> 8) & 0xff,
                            i & 0xff
                        ),
                        &[],
                    )
                })
                .collect(),
            ..Default::default()
        };
        assert_eq!(assemble(lists).unwrap_err().code, code::TRUNCATED);
    }

    #[test]
    fn text_is_bounded_and_ids_checked() {
        let long = "é".repeat(200);
        assert!(clean(&long).len() <= MAX_TEXT);
        assert_eq!(clean("a\u{7}b\nc"), "abc");
        let lists = SiteLists {
            site: WSite {
                id: "s1".into(),
                name: "default".into(),
                ..Default::default()
            },
            networks: vec![WNetwork {
                id: "bad/id".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(assemble(lists).unwrap_err().code, code::INCOMPATIBLE);
    }

    #[test]
    fn roles_combine_to_the_weakest() {
        assert_eq!(combine([Role::Admin, Role::Admin]), Role::Admin);
        assert_eq!(combine([Role::Admin, Role::ReadOnly]), Role::ReadOnly);
        assert_eq!(combine([Role::Admin, Role::Unknown]), Role::Unknown);
        assert_eq!(combine([]), Role::Unknown);
    }

    #[test]
    fn devices_report_adoption_only_when_every_one_says() {
        let d = |mac: &str, adopted| WDevice {
            mac: mac.into(),
            kind: "udm".into(),
            adopted,
            state: Some(1),
            ..Default::default()
        };
        let site = || WSite {
            id: "s1".into(),
            name: "default".into(),
            ..Default::default()
        };
        let (s, reported) = assemble(SiteLists {
            site: site(),
            devices: vec![
                d("aa:00:00:00:00:01", Some(true)),
                d("aa:00:00:00:00:02", Some(false)),
            ],
            ..Default::default()
        })
        .unwrap();
        assert!(reported);
        assert_eq!(s.devices[0].adoption, Adoption::Adopted);
        assert!(s.devices[0].is_gateway && s.devices[0].connected);
        assert_eq!(s.devices[1].adoption, Adoption::Pending);
        let (_, reported) = assemble(SiteLists {
            site: site(),
            devices: vec![d("aa:00:00:00:00:01", None)],
            ..Default::default()
        })
        .unwrap();
        assert!(!reported);
        // A site without devices doesn't hide what the others report.
        let (_, reported) = assemble(SiteLists {
            site: site(),
            ..Default::default()
        })
        .unwrap();
        assert!(reported);
    }
}
