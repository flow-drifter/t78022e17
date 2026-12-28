//! One controller read: the lists of the controller's one site, one request at a time, each
//! bounded, assembled into an [`Inventory`]. A controller that lists more than one site is
//! refused ([`MULTI_SITE`]): only single-site controllers, such as a UniFi gateway's own
//! Network application, are supported.
//!
//! Endpoints (the Network application under `/proxy/network`):
//!
//! | List | Endpoint | Missing (404) |
//! |---|---|---|
//! | sites, and whether the key can only read (refused) | `api/self/sites` | read fails |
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
//! as complete. Only of the clients that are offline and in no group may the inventory of a complete
//! read list fewer than UniFi has ([`listed_clients`]), and then it says how many are left out. History (`stat/event` and the wired port timeline) is read by
//! [`super::topology`] after a complete read; the timeline sets `port_history`. NAT rules aren't
//! read by this release (`nat`: false).
//!
//! Text is cut to [`MAX_TEXT`] bytes and control characters dropped; MACs are lowercased. A
//! reply without its `data`, an object id the API couldn't have issued, a MAC that isn't one, an
//! object listed twice or a subnet that doesn't parse makes the read `incompatible`: nothing is
//! skipped, so a device is never mistaken for a client by leaving it out. A read that fails
//! [`Inventory::check`] goes as incomplete, without its site.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use picket_api::time::Timestamp;
use picket_api::unifi::{
    Adoption, Capabilities, ClientInfo, ControllerConfig, ControllerError, DeviceInfo, Group, Inventory,
    MAX_ADDRESSES, MAX_GROUP_MEMBERS, MAX_SITE_CLIENTS, MAX_SITE_DEVICES, MAX_SITE_GROUPS, MAX_SITE_NETWORKS,
    MAX_SITE_TUNNEL_RANGES, MAX_SUBNETS, MAX_TEXT, MAX_TUNNEL_RANGES, MULTI_SITE, Network, SiteInventory,
    Tunnel, Uplink, Vpn, is_mac, is_object_id, overlap, parse_subnet,
};

use picket_unifi::api::{
    CLIENTS, Legacy, LiveId, WClient, WDevice, WGroup, WNetwork, WSite, WSysinfo, WTag, groups_path, legacy,
    nat_path, networks_path, sites_path, tags_path,
};
use picket_unifi::ledger::LedgerConsole;

use super::client::{ControllerClient, code};
use super::ids::{Ids, Memory};

/// Most bytes of one client or device list (`stat/sta`, `rest/user`, `stat/device`): a few KiB
/// per entry at [`MAX_SITE_CLIENTS`].
pub const MAX_LIST_BYTES: u64 = 48 << 20;
/// Most bytes of the other lists.
pub const MAX_META_BYTES: u64 = 8 << 20;

/// Ports of one switch whose labels are read at most.
const MAX_PORTS: usize = 128;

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

/// The id of a client's or device's own record, when it has a usable one. It only addresses the
/// object's page, so a missing or odd one never fails the read.
fn record_id(s: Option<&str>) -> Option<String> {
    s.filter(|s| is_object_id(s)).map(str::to_owned)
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
    picket_api::unifi::parse_subnet(s.trim()).map(|(a, l)| format!("{a}/{l}"))
}

/// The gateway types: USG, UDM/UCG family, UXG.
pub fn is_gateway(kind: &str) -> bool {
    matches!(kind, "ugw" | "udm" | "uxg")
}

/// Whether a device is online: `1` is connected, and `5` is provisioning, which every UniFi
/// setting change causes for a few seconds while the device keeps working and reporting.
pub(crate) fn is_online(state: Option<i64>) -> bool {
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

/// The route-based IPsec tunnel of `n`. `None` if it isn't one, or something of it isn't as this release
/// knows it: its DNS then isn't redirected.
fn tunnel(n: &WNetwork) -> Option<Tunnel> {
    if n.purpose != "site-vpn" || n.vpn_type.as_deref() != Some("ipsec-vpn") {
        return None;
    }
    let interface = n
        .ifname
        .as_str()
        .filter(|_| n.ipsec_dynamic_routing == true)
        .and_then(picket_api::helper::IfName::new)?;
    Some(Tunnel {
        interface: interface.as_str().to_owned(),
        remote: remote(n).filter(|r| (1..=MAX_TUNNEL_RANGES).contains(&r.len()))?,
    })
}

/// The other site's networks of `n`. `None` if they can't be read.
pub(super) fn remote(n: &WNetwork) -> Option<Vec<String>> {
    let ranges = n.remote_vpn_subnets.as_array()?;
    ranges.iter().map(|r| subnet(r.as_str()?)).collect()
}

/// Each network's [`tunnel`]. `None` also if a VPN to another site without such a tunnel, as a policy-based
/// one, may have addresses of its ranges, which the kernel's routes don't show, and for all over the limit.
fn tunnels(networks: &[WNetwork]) -> Vec<Option<Tunnel>> {
    let mut tunnels: Vec<_> = networks.iter().map(tunnel).collect();
    let others: Option<Vec<_>> = networks
        .iter()
        .zip(&tunnels)
        .filter(|(n, t)| t.is_none() && n.purpose == "site-vpn" && n.enabled != Some(false))
        .map(|(n, _)| remote(n))
        .collect();
    let others = others.map(|o| {
        o.concat()
            .iter()
            .filter_map(|r| parse_subnet(r))
            .collect::<Vec<_>>()
    });
    let count: usize = tunnels.iter().flatten().map(|t| t.remote.len()).sum();
    let others = others.filter(|o| count.max(o.len()) <= MAX_SITE_TUNNEL_RANGES);
    let free = |t: &Tunnel| {
        let others = others.as_ref();
        others.is_some_and(|o| !t.ranges().any(|r| o.iter().any(|&other| overlap(r, other))))
    };
    for t in &mut tunnels {
        *t = t.take().filter(free);
    }
    tunnels
}

fn site_networks(l: &SiteLists, ids: &Ids) -> Result<Vec<Network>, ControllerError> {
    let mut networks = Vec::with_capacity(l.networks.len());
    let mut network_ids = BTreeSet::new();
    for (n, tunnel) in l.networks.iter().zip(tunnels(&l.networks)) {
        if !network_ids.insert(&n.id) {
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
            id: object_id("network", &ids.kept(&n.id))?,
            name: clean(&n.name),
            purpose: clean(&n.purpose),
            vpn: match (n.purpose.as_str(), n.vpn_type.as_deref()) {
                ("remote-user-vpn", Some("wireguard-server")) => Some(Vpn::WireguardServer),
                ("site-vpn", Some("ipsec-vpn")) if tunnel.is_some() => Some(Vpn::IpsecSite),
                _ => None,
            },
            tunnel,
            vlan: n.vlan.filter(|_| n.vlan_enabled != Some(false)),
            subnets,
            ipv6_pd: n.ipv6_interface_type.as_deref() == Some("pd"),
            enabled: n.enabled.unwrap_or(true),
        });
    }
    networks.sort_by(|a, b| a.id.cmp(&b.id));

    Ok(networks)
}

/// Which console lists `devices` on the site `site_id`; `None` unless exactly one gateway is
/// connected.
pub(super) fn console(site_id: &str, devices: &[DeviceInfo]) -> Option<LedgerConsole> {
    let mut gateways = connected_gateways(devices);
    let (Some(gateway), None) = (gateways.next(), gateways.next()) else {
        return None;
    };
    Some(LedgerConsole {
        site_id: site_id.to_owned(),
        gateway_mac: gateway.to_owned(),
    })
}

/// The MACs of the connected gateways in `devices`.
pub(super) fn connected_gateways(devices: &[DeviceInfo]) -> impl Iterator<Item = &str> {
    devices
        .iter()
        .filter(|d| d.is_gateway && d.connected)
        .map(|d| d.mac.as_str())
}

pub(super) fn site_devices(l: &SiteLists) -> Result<(Vec<DeviceInfo>, bool), ControllerError> {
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
            icon: None,
            id: record_id(d.id.as_deref()),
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
                && d.adopted != Some(false)
                && d.is_access_point != Some(true)
                && d.device_mode_override.as_deref() != Some("mesh"),
            architecture: clean_opt(d.architecture.as_deref()),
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
            && let Some(&Some(port)) = ports.get(&(parent.clone(), d.mac.clone()))
        {
            d.uplink.port = Some(port);
        }
    }
    devices.sort_by(|a, b| a.mac.cmp(&b.mac));
    Ok((devices, adoption_reported))
}

fn group_members(what: &str, listed: Option<&[String]>) -> Result<Vec<String>, ControllerError> {
    let listed = listed.ok_or_else(|| no_members(what))?;
    bound(&format!("{what} members"), listed.len(), MAX_GROUP_MEMBERS)?;
    let mut members = BTreeSet::new();
    for m in listed {
        if !members.insert(need_mac(&format!("{what} member"), m)?) {
            return Err(twice(&format!("{what} members")));
        }
    }
    Ok(members.into_iter().collect())
}

fn site_groups(l: &SiteLists) -> Result<(BTreeMap<String, Group>, Vec<Group>), ControllerError> {
    // Groups and tags: only client groups (`CLIENTS`); members by MAC.
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for g in l.groups.iter().flatten().filter(|g| g.kind == CLIENTS) {
        let id = object_id("group", &g.id)?;
        let members = group_members("group", g.members.as_deref())?;
        if groups.contains_key(&id) {
            return Err(twice("groups"));
        }
        groups.insert(
            id.clone(),
            Group {
                id,
                name: clean(&g.name),
                members,
            },
        );
    }
    let mut tags = Vec::new();
    let mut tag_ids = BTreeSet::new();
    for t in l.tags.iter().flatten() {
        let members = group_members("tag", t.member_device_macs.as_deref())?;
        let id = object_id("tag", &t.id)?;
        if !tag_ids.insert(id.clone()) {
            return Err(twice("tags"));
        }
        tags.push(Group {
            id,
            name: clean(&t.name),
            members,
        });
    }
    tags.sort_by(|a, b| a.id.cmp(&b.id));

    Ok((groups, tags))
}

/// The clients the inventory lists, and how many others UniFi has. Every active client and every
/// group's member is listed: a site with more of them than fit can't be read. The other clients, all
/// of them offline and in no group, have no part in who gets DNS; when they don't fit, those seen
/// last are listed. Every record is checked here, also one that is left out: a bad one says
/// something is wrong with the whole list.
fn listed_clients(
    l: &SiteLists,
    ids: &Ids,
    groups: &BTreeMap<String, Group>,
    memberships: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(BTreeSet<String>, usize), ControllerError> {
    let mut listed: BTreeSet<String> = memberships.keys().cloned().collect();
    let mut others: Vec<(Option<i64>, String)> = Vec::new();
    for (list, active) in [(&l.active, true), (&l.known, false)] {
        let mut seen = BTreeSet::new();
        for c in list {
            let m = need_mac("client", &c.mac)?;
            if !seen.insert(m.clone()) {
                return Err(twice("clients"));
            }
            // A record that lists its groups must list the ones that list it.
            if l.groups.is_some()
                && let Some(ids) = &c.network_members_group_ids
            {
                let said: BTreeSet<&str> = ids
                    .iter()
                    .map(String::as_str)
                    .filter(|g| groups.contains_key(*g))
                    .collect();
                let member_of: BTreeSet<&str> = memberships
                    .get(&m)
                    .map(|s| s.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                if said != member_of {
                    return Err(ControllerError::new(
                        code::INCONSISTENT,
                        "a client's groups and the groups' members disagree (changed during the read)",
                    ));
                }
            }
            client_network(c, active, ids)?;
            if active {
                listed.insert(m);
            } else if !listed.contains(&m) {
                others.push((c.last_seen, m));
            }
        }
    }
    if listed.len() > MAX_SITE_CLIENTS {
        return Err(ControllerError::new(
            code::TRUNCATED,
            format!(
                "clients: {} connected or in a client group, over {MAX_SITE_CLIENTS}",
                listed.len()
            ),
        ));
    }
    let room = MAX_SITE_CLIENTS - listed.len();
    let left_out = others.len().saturating_sub(room);
    // By their MAC where the time is the same, so the next read lists the same ones.
    others.sort_by(|(at, a), (bt, b)| bt.cmp(at).then_with(|| a.cmp(b)));
    listed.extend(others.into_iter().take(room).map(|(_, m)| m));
    Ok((listed, left_out))
}

/// Assembles one site: bounded, normalised, membership joined. Also says whether its devices
/// report adoption.
pub fn assemble(l: SiteLists, ids: &Ids) -> Result<(SiteInventory, bool), ControllerError> {
    bound("networks", l.networks.len(), MAX_SITE_NETWORKS)?;
    bound("devices", l.devices.len(), MAX_SITE_DEVICES)?;
    bound("groups", l.groups.as_ref().map_or(0, Vec::len), MAX_SITE_GROUPS)?;
    bound("tags", l.tags.as_ref().map_or(0, Vec::len), MAX_SITE_GROUPS)?;

    let networks = site_networks(&l, ids)?;
    let (groups, tags) = site_groups(&l)?;
    // Membership as the groups list it.
    let mut memberships: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in groups.values() {
        for m in &g.members {
            memberships.entry(m.clone()).or_default().insert(g.id.clone());
        }
    }

    let (listed, left_out) = listed_clients(&l, ids, &groups, &memberships)?;
    if left_out > 0 {
        tracing::debug!(
            left_out,
            "the site has more offline clients than the inventory lists"
        );
    }
    // Clients: known ones, then the active list over them (it has the live location).
    let mut clients: BTreeMap<String, ClientInfo> = BTreeMap::new();
    for (list, active) in [(&l.known, false), (&l.active, true)] {
        for c in list {
            let m = need_mac("client", &c.mac)?;
            if !listed.contains(&m) {
                continue;
            }
            let e = clients.entry(m.clone()).or_insert_with(|| ClientInfo {
                mac: m,
                ..Default::default()
            });
            merge_client(e, c, active, ids)?;
        }
    }
    for (m, gs) in &memberships {
        // A member listed only by its group (no client record) is still a member.
        let e = clients.entry(m.clone()).or_insert_with(|| ClientInfo {
            mac: m.clone(),
            group_only: true,
            ..Default::default()
        });
        e.groups = gs.iter().cloned().collect();
    }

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
        id: object_id("site", &ids.kept(&l.site.id))?,
        current_id: object_id("site", l.site.id.as_live())?,
        name: clean(&l.site.name),
        desc: clean(&l.site.desc),
        networks,
        clients: clients.into_values().collect(),
        clients_left_out: u32::try_from(left_out).unwrap_or(u32::MAX),
        devices,
        groups: groups.into_values().collect(),
        tags,
    };
    Ok((site, adoption_reported))
}

/// The network a client's record places it on.
fn client_network(c: &WClient, active: bool, ids: &Ids) -> Result<Option<String>, ControllerError> {
    let set = |n: &Option<LiveId>| n.clone().filter(|n| !n.as_live().is_empty());
    // The last connection is useful for offline clients only. A live observation
    // without a network must not inherit a prior connection's location.
    let last = || {
        if active {
            None
        } else {
            set(&c.last_connection_network_id)
        }
    };
    set(&c.network_id)
        .or_else(last)
        .map(|n| object_id("client network", &ids.kept(&n)))
        .transpose()
}

fn merge_client(e: &mut ClientInfo, c: &WClient, active: bool, ids: &Ids) -> Result<(), ControllerError> {
    let set = |dst: &mut Option<String>, v: Option<&str>| {
        if let Some(v) = clean_opt(v) {
            *dst = Some(v);
        }
    };
    // The known-client record's id, which is merged first; an active client without one has its own.
    e.id = e.id.take().or_else(|| record_id(c.id.as_deref()));
    set(&mut e.name, c.name.as_deref());
    set(&mut e.hostname, c.hostname.as_deref());
    set(&mut e.oui, c.oui.as_deref());
    e.network_id = client_network(c, active, ids)?;
    if let Some(w) = c.is_wired {
        e.wired = w;
    }
    e.last_seen = e.last_seen.max(c.last_seen);
    // An active client has the addresses the active list gives it now: its known record's
    // reservation or last address may be another device's.
    let mut ips: BTreeSet<IpAddr> = if active {
        BTreeSet::new()
    } else {
        e.ips.iter().copied().collect()
    };
    ips.extend(addr(c.ip.as_deref()));
    if !active {
        ips.extend(addr(c.fixed_ip.as_deref()));
    }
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
pub(super) async fn optional<T: serde::de::DeserializeOwned>(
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

pub(super) async fn legacy_list<T: serde::de::DeserializeOwned>(
    client: &ControllerClient,
    path: &str,
    max: u64,
) -> Result<Vec<T>, ControllerError> {
    client
        .get::<Legacy<T>>(path, max)
        .await?
        .ok(path)
        .map_err(super::client::error)
}

/// Reads the controller's one site, one request at a time. Never fails: an error leaves the
/// read incomplete, with what it had read, and says why.
pub async fn read(client: &ControllerClient, cfg: &ControllerConfig, read_id: String) -> Inventory {
    read_all(client, cfg, read_id, None).await.0
}

/// What a read found besides the inventory.
#[derive(Debug, Default)]
pub struct Found {
    /// The parsed NAT rule list, when the controller exposes `/nat`.
    pub nat: Option<Vec<super::nat::Rule>>,
    pub ids: Ids,
}

/// Like [`read`], with what else it [`Found`]. `memory`: the ids remembered from earlier reads.
pub async fn read_all(
    client: &ControllerClient,
    cfg: &ControllerConfig,
    read_id: String,
    memory: Option<&Memory>,
) -> (Inventory, Found) {
    let started_at = Timestamp::now();
    let mut inv = Inventory {
        read_id,
        generation: cfg.generation.clone(),
        url: cfg.url.clone(),
        started_at,
        observed_at: started_at,
        ..Default::default()
    };
    let found = match read_sites(client, &mut inv, memory).await {
        Ok(found) => {
            inv.complete = true;
            found
        }
        Err(e) => {
            inv.complete = false;
            inv.error = Some(ControllerError::new(
                e.code,
                crate::diag::truncate(&e.detail, 1024),
            ));
            Found::default()
        }
    };
    inv.observed_at = Timestamp::now().max(inv.started_at);
    let inv = checked(inv);
    (inv, found)
}

/// `inv`, or, when it fails core's check, incomplete without its site (core would refuse it
/// whole, status and all).
pub fn checked(mut inv: Inventory) -> Inventory {
    if let Err(e) = inv.check() {
        inv.site = None;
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
    inv: &mut Inventory,
    memory: Option<&Memory>,
) -> Result<Found, ControllerError> {
    let path = sites_path();
    let listed: Vec<WSite> = legacy_list(client, &path, MAX_META_BYTES).await?;
    let site = match listed.as_slice() {
        [one] => one,
        [] => {
            return Err(ControllerError::new(
                code::NOT_FOUND,
                "the controller lists no site the key can see",
            ));
        }
        _ => {
            return Err(ControllerError::new(
                MULTI_SITE,
                "the controller lists more than one site; Picket supports only single-site controllers, such as a UniFi gateway's own Network application",
            ));
        }
    };
    if !is_object_id(site.id.as_live()) || !is_object_id(&site.name) {
        return Err(ControllerError::new(
            code::INCOMPATIBLE,
            "a site id or name this release can't use",
        ));
    }
    // Picket keeps its redirects, groups and tags in UniFi: such a key is as good as refused.
    if site.role.as_deref() == Some("readonly") {
        return Err(ControllerError::new(
            code::FORBIDDEN,
            "the API key can only read; Picket needs an admin's key",
        ));
    }
    let name = site.name.clone();
    let p = legacy(&name, "stat/sysinfo");
    if let Ok(s) = legacy_list::<WSysinfo>(client, &p, MAX_META_BYTES).await {
        inv.version = s.into_iter().find_map(|s| clean_opt(s.version.as_deref()));
    }
    let networks: Vec<WNetwork> = legacy_list(client, &networks_path(&name, None), MAX_META_BYTES).await?;
    let active = legacy_list(client, &legacy(&name, "stat/sta"), MAX_LIST_BYTES).await?;
    let known = legacy_list(client, &legacy(&name, "rest/user"), MAX_LIST_BYTES).await?;
    let devices = legacy_list(client, &legacy(&name, "stat/device"), MAX_LIST_BYTES).await?;
    let groups = optional::<Vec<WGroup>>(client, &groups_path(&name), MAX_META_BYTES).await?;
    let tags = optional::<Vec<WTag>>(client, &tags_path(&name, None), MAX_META_BYTES).await?;
    let (groups_cap, tags_cap) = (groups.is_some(), tags.is_some());
    let mut lists = SiteLists {
        site: site.clone(),
        networks,
        active,
        known,
        devices,
        groups,
        tags,
    };
    lists.site.role = None;
    let listed = site_devices(&lists)?.0;
    let gateways: Vec<&str> = connected_gateways(&listed).collect();
    let ids = Ids::resolve(&lists.site, &lists.networks, memory, &inv.generation, &gateways)?;
    // The NAT rule list, as the redirect work reads it: the capability is what the
    // controller answers, never assumed. A failure here costs only the capability.
    let nat_path = nat_path(&name, None);
    let live_nat = match optional::<serde_json::Value>(client, &nat_path, MAX_META_BYTES).await {
        Ok(Some(v)) => super::nat::parse_list(&nat_path, v, &ids).ok(),
        Ok(None) => None,
        Err(e) => {
            tracing::debug!(code = %e.code, "reading the NAT rule list for its capability");
            None
        }
    };
    let nat_cap = live_nat.is_some();
    let (s, adoption) = assemble(lists, &ids)?;
    inv.site = Some(s);
    inv.capabilities = Capabilities {
        groups: groups_cap,
        tags: tags_cap,
        adoption,
        port_history: false,
        nat: nat_cap,
    };
    Ok(Found { nat: live_nat, ids })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_delegated_network_does_not_trust_a_saved_static_prefix() {
        let (site, _) = assemble(
            SiteLists {
                site: WSite {
                    id: LiveId("site".into()),
                    name: "default".into(),
                    ..Default::default()
                },
                networks: vec![WNetwork {
                    id: LiveId("lan".into()),
                    ip_subnet: Some("192.0.2.1/24".into()),
                    ipv6_interface_type: Some("pd".into()),
                    ipv6_subnet: Some("2001:db8:1::1/64".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            &Ids::default(),
        )
        .unwrap();
        assert!(site.networks[0].ipv6_pd);
        assert_eq!(site.networks[0].subnets, ["192.0.2.1/24"]);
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

    /// Only a wired neighbour on a port that is up and isn't the parent's own uplink takes the place of the port
    /// UniFi remembers.
    #[test]
    fn only_a_live_downlink_takes_the_place_of_the_cached_port() {
        let read = |wired: bool, row: serde_json::Value| {
            let devices = serde_json::from_value(serde_json::json!([
                {"mac":"02:00:00:00:00:11","type":"usw","state":1,
                 "lldp_table":[{"chassis_id":"02:00:00:00:00:12","is_wired":wired,"local_port_idx":8}],
                 "port_table":[row]},
                {"mac":"02:00:00:00:00:12","type":"uap","state":1,
                 "uplink":{"uplink_mac":"02:00:00:00:00:11","uplink_remote_port":7}}
            ]))
            .unwrap();
            let (devices, _) = site_devices(&SiteLists {
                devices,
                ..Default::default()
            })
            .unwrap();
            devices[1].uplink.port
        };
        let row = |port: u16, up: bool, uplink: bool| serde_json::json!({"port_idx":port,"up":up,"is_uplink":uplink});
        assert_eq!(read(true, row(8, true, false)), Some(8));
        assert_eq!(read(false, row(8, true, false)), Some(7), "not wired");
        assert_eq!(read(true, row(9, true, false)), Some(7), "another port");
        assert_eq!(read(true, row(8, false, false)), Some(7), "down");
        assert_eq!(read(true, row(8, true, true)), Some(7), "the parent's uplink");
    }

    /// A parent that reports one child on two ports (a LAG, redundant links, a cable being moved)
    /// says nothing about which port it is: the child's own cached port stands. One port, even
    /// reported twice, still wins.
    #[test]
    fn an_ambiguous_lldp_match_keeps_the_cached_uplink_port() {
        let read = |lldp_ports: &[u16]| {
            let child = "02:00:00:00:00:12";
            let lldp: Vec<_> = lldp_ports
                .iter()
                .map(|p| serde_json::json!({"chassis_id":child,"is_wired":true,"local_port_idx":p}))
                .collect();
            let (site, _) = assemble(
                SiteLists {
                    site: serde_json::from_value(serde_json::json!({"_id": "site", "name": "default"}))
                        .unwrap(),
                    devices: serde_json::from_value(serde_json::json!([
                        {"mac":"02:00:00:00:00:11","type":"usw","state":1,"lldp_table":lldp,
                         "port_table":[{"port_idx":3,"up":true,"is_uplink":false,"name":"Desk"},
                                       {"port_idx":4,"up":true,"is_uplink":false,"name":"Shelf"},
                                       {"port_idx":7,"name":"Hall"}]},
                        {"mac":"02:00:00:00:00:12","type":"uap","state":1,
                         "uplink":{"uplink_mac":"02:00:00:00:00:11","uplink_remote_port":7}}
                    ]))
                    .unwrap(),
                    ..Default::default()
                },
                &Ids::default(),
            )
            .unwrap();
            let u = &site.devices[1].uplink;
            (u.port, u.port_name.clone())
        };
        assert_eq!(read(&[3, 4]), (Some(7), Some("Hall".into())), "two ports");
        assert_eq!(
            read(&[4, 3, 4]),
            (Some(7), Some("Hall".into())),
            "two ports, one repeated"
        );
        assert_eq!(read(&[3]), (Some(3), Some("Desk".into())), "one port");
        assert_eq!(
            read(&[4, 4]),
            (Some(4), Some("Shelf".into())),
            "one port, reported twice"
        );
        assert_eq!(read(&[]), (Some(7), Some("Hall".into())), "no live match");
    }

    /// An active client has the addresses the active list gives it; its known record's
    /// reservation and last addresses count only while it is offline.
    #[test]
    fn an_active_client_has_only_its_live_addresses() {
        let known = WClient {
            ip: Some("192.168.1.20".into()),
            fixed_ip: Some("192.168.1.30".into()),
            last_ipv6: vec!["fd00::20".into()],
            ..Default::default()
        };
        let mut offline = ClientInfo::default();
        merge_client(&mut offline, &known, false, &Ids::default()).unwrap();
        let ips = |c: &ClientInfo| c.ips.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(ips(&offline), ["192.168.1.20", "192.168.1.30", "fd00::20"]);
        let live = WClient {
            ip: Some("192.168.1.40".into()),
            fixed_ip: Some("192.168.1.30".into()),
            last_ipv6: vec!["fd00::40".into()],
            ..Default::default()
        };
        let mut active = offline.clone();
        merge_client(&mut active, &live, true, &Ids::default()).unwrap();
        assert_eq!(ips(&active), ["192.168.1.40", "fd00::40"]);
    }

    #[test]
    fn last_network_is_only_used_offline() {
        let mut info = ClientInfo::default();
        let c = WClient {
            last_connection_network_id: Some(LiveId("prior".into())),
            ..Default::default()
        };
        merge_client(&mut info, &c, false, &Ids::default()).unwrap();
        assert_eq!(info.network_id.as_deref(), Some("prior"));
        merge_client(&mut info, &c, true, &Ids::default()).unwrap();
        assert_eq!(info.network_id, None);
    }

    #[test]
    fn clients_and_devices_carry_their_controller_ids() {
        fn json<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> T {
            serde_json::from_value(v).unwrap()
        }
        let (site, _) = assemble(
            SiteLists {
                site: json(serde_json::json!({"_id": "site", "name": "default"})),
                known: json(serde_json::json!([{"_id": "known-1", "mac": "02:00:00:00:00:01"}])),
                active: json(serde_json::json!([
                    {"_id": "active-1", "mac": "02:00:00:00:00:01"},
                    {"_id": "active-2", "mac": "02:00:00:00:00:02"},
                    {"_id": "not/an id", "mac": "02:00:00:00:00:03"},
                ])),
                groups: Some(json(serde_json::json!([
                    {"id": "g1", "type": "CLIENTS", "members": ["02:00:00:00:00:04"]},
                ]))),
                devices: json(serde_json::json!([
                    {"_id": "device-1", "mac": "02:00:00:00:00:11", "type": "udm"},
                    {"mac": "02:00:00:00:00:12", "type": "uap"},
                    {"_id": "not/an id", "mac": "02:00:00:00:00:13", "type": "usw"},
                ])),
                ..Default::default()
            },
            &Ids::default(),
        )
        .unwrap();
        let clients: Vec<_> = site.clients.iter().map(|c| c.id.as_deref()).collect();
        assert_eq!(
            clients,
            [Some("known-1"), Some("active-2"), None, None],
            "the known record's id first; none that is unusable, or for a member only its group lists"
        );
        let group_only: Vec<_> = site.clients.iter().map(|c| c.group_only).collect();
        assert_eq!(
            group_only,
            [false, false, false, true],
            "a record without a usable id is still a record"
        );
        let devices: Vec<_> = site.devices.iter().map(|d| d.id.as_deref()).collect();
        assert_eq!(devices, [Some("device-1"), None, None]);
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
                id: LiveId("s1".into()),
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
                    name: "Picket:Default:kids".into(),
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
        let (s, _) = assemble(lists(), &Ids::default()).unwrap();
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
        assert_eq!(
            assemble(stale, &Ids::default()).unwrap_err().code,
            code::INCONSISTENT
        );
        let mut stale = lists();
        stale.groups.as_mut().unwrap()[0]
            .members
            .as_mut()
            .unwrap()
            .retain(|m| m != "aa:bb:cc:dd:ee:01");
        assert_eq!(
            assemble(stale, &Ids::default()).unwrap_err().code,
            code::INCONSISTENT
        );
        // A client group, or a tag, without its member list is refused, never read as empty:
        // that would read as every member removed.
        let mut missing = lists();
        missing.groups.as_mut().unwrap()[0].members = None;
        assert_eq!(
            assemble(missing, &Ids::default()).unwrap_err().code,
            code::INCOMPATIBLE
        );
        let mut missing = lists();
        missing.tags = Some(vec![WTag {
            id: "t1".into(),
            name: "iot".into(),
            member_device_macs: None,
        }]);
        assert_eq!(
            assemble(missing, &Ids::default()).unwrap_err().code,
            code::INCOMPATIBLE
        );
        // A device or client whose MAC isn't one, or listed twice, is refused, never skipped.
        let mut bad = lists();
        bad.devices.push(WDevice {
            mac: "nope".into(),
            ..Default::default()
        });
        assert_eq!(
            assemble(bad, &Ids::default()).unwrap_err().code,
            code::INCOMPATIBLE
        );
        let mut twice = lists();
        twice.known.push(client("aa:bb:cc:dd:ee:02", &["g1"]));
        assert_eq!(
            assemble(twice, &Ids::default()).unwrap_err().code,
            code::INCOMPATIBLE
        );
    }

    fn numbered(i: usize) -> String {
        format!(
            "aa:bb:cc:{:02x}:{:02x}:{:02x}",
            i >> 16,
            (i >> 8) & 0xff,
            i & 0xff
        )
    }

    /// `n` known clients, each seen a second after the one before it, and `active` ones after them.
    fn crowd(n: usize, active: usize) -> SiteLists {
        let row = |i: usize| WClient {
            last_seen: Some(1_000 + i as i64),
            ..client(&numbered(i), &[])
        };
        SiteLists {
            site: WSite {
                id: LiveId("s1".into()),
                name: "default".into(),
                ..Default::default()
            },
            known: (0..n).map(row).collect(),
            active: (n..n + active).map(row).collect(),
            ..Default::default()
        }
    }

    fn group(members: &[usize]) -> WGroup {
        WGroup {
            id: "g1".into(),
            name: "Picket:Default:kids".into(),
            kind: CLIENTS.into(),
            members: Some(members.iter().map(|&i| numbered(i)).collect()),
        }
    }

    /// Every connected client and every group's member is listed, whatever UniFi says of when it was
    /// seen, with what its record says of it; of the others those seen last. The next read lists the same.
    #[test]
    fn a_site_with_too_many_clients_lists_those_that_matter() {
        // 100 more than fit, with the active ones; a group has the oldest and one without a record.
        let lists = || {
            let mut l = crowd(MAX_SITE_CLIENTS + 49, 50);
            l.groups = Some(vec![group(&[0, 99_999])]);
            l.known[0].network_members_group_ids = Some(vec!["g1".into()]);
            l.known[0].name = Some("Oldest".into());
            // Never seen: before all the others. The same time: by the MAC.
            l.known[4_000].last_seen = None;
            l.known[99].last_seen = l.known[100].last_seen;
            l.known.reverse();
            l
        };
        let (s, _) = assemble(lists(), &Ids::default()).unwrap();
        assert_eq!((s.clients.len(), s.clients_left_out), (MAX_SITE_CLIENTS, 100));
        let has = |i: usize| s.clients.iter().find(|c| c.mac == numbered(i));
        let oldest = has(0).unwrap();
        assert_eq!((oldest.name.as_deref(), oldest.groups.len()), (Some("Oldest"), 1));
        assert!(has(99_999).unwrap().group_only);
        assert_eq!(s.clients.iter().filter(|c| c.active).count(), 50);
        let macs: BTreeSet<&str> = s.clients.iter().map(|c| c.mac.as_str()).collect();
        let gone: Vec<usize> = (0..MAX_SITE_CLIENTS + 99)
            .filter(|&i| !macs.contains(numbered(i).as_str()))
            .collect();
        let expected: Vec<usize> = (1..=98).chain([100, 4_000]).collect();
        assert_eq!(gone, expected);
        assert_eq!(
            assemble(lists(), &Ids::default()).unwrap().0,
            s,
            "the same ones again"
        );

        // One that was left out and connects is listed: nothing else about it changes.
        let mut back = lists();
        back.active.push(client(&numbered(5), &[]));
        let (s, _) = assemble(back, &Ids::default()).unwrap();
        assert!(s.clients.iter().any(|c| c.mac == numbered(5) && c.active));
        assert_eq!((s.clients.len(), s.clients_left_out), (MAX_SITE_CLIENTS, 100));

        // The ones that must be listed may take all the room.
        let (s, _) = assemble(crowd(50, MAX_SITE_CLIENTS), &Ids::default()).unwrap();
        assert_eq!((s.clients.len(), s.clients_left_out), (MAX_SITE_CLIENTS, 50));
        assert!(s.clients.iter().all(|c| c.active));

        // At the limit, none is left out.
        let (s, _) = assemble(crowd(MAX_SITE_CLIENTS - 1, 1), &Ids::default()).unwrap();
        assert_eq!((s.clients.len(), s.clients_left_out), (MAX_SITE_CLIENTS, 0));
    }

    /// No part of what decides who gets DNS is ever left out: the read fails and says how many there are.
    /// So it does for a bad record of a client that would be left out.
    #[test]
    fn a_site_is_never_read_in_part_where_it_matters() {
        let mut l = crowd(500, MAX_SITE_CLIENTS);
        l.groups = Some(vec![group(&[0, 1, 99_999])]);
        for c in &mut l.known[..2] {
            c.network_members_group_ids = Some(vec!["g1".into()]);
        }
        let e = assemble(l, &Ids::default()).unwrap_err();
        assert_eq!(e.code, code::TRUNCATED);
        assert_eq!(
            e.detail,
            "clients: 8195 connected or in a client group, over 8192"
        );

        let refused = |change: fn(&mut WClient)| {
            let mut l = crowd(MAX_SITE_CLIENTS + 10, 0);
            l.groups = Some(vec![group(&[])]);
            change(&mut l.known[0]);
            assemble(l, &Ids::default()).unwrap_err().code
        };
        assert_eq!(refused(|c| c.mac = "nope".into()), code::INCOMPATIBLE);
        assert_eq!(
            refused(|c| c.mac = numbered(1)),
            code::INCOMPATIBLE,
            "listed twice"
        );
        assert_eq!(
            refused(|c| c.network_id = Some(LiveId("a b".into()))),
            code::INCOMPATIBLE
        );
        let stale = |c: &mut WClient| c.network_members_group_ids = Some(vec!["g1".into()]);
        assert_eq!(refused(stale), code::INCONSISTENT);
    }

    #[test]
    fn text_is_bounded_and_ids_checked() {
        let long = "é".repeat(200);
        assert!(clean(&long).len() <= MAX_TEXT);
        assert_eq!(clean("a\u{7}b\nc"), "abc");
        let lists = SiteLists {
            site: WSite {
                id: LiveId("s1".into()),
                name: "default".into(),
                ..Default::default()
            },
            networks: vec![WNetwork {
                id: LiveId("bad/id".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            assemble(lists, &Ids::default()).unwrap_err().code,
            code::INCOMPATIBLE
        );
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
            id: LiveId("s1".into()),
            name: "default".into(),
            ..Default::default()
        };
        let (s, reported) = assemble(
            SiteLists {
                site: site(),
                devices: vec![
                    d("aa:00:00:00:00:01", Some(true)),
                    d("aa:00:00:00:00:02", Some(false)),
                ],
                ..Default::default()
            },
            &Ids::default(),
        )
        .unwrap();
        assert!(reported);
        assert_eq!(s.devices[0].adoption, Adoption::Adopted);
        assert!(s.devices[0].is_gateway && s.devices[0].connected);
        assert_eq!(s.devices[1].adoption, Adoption::Pending);
        // One that waits for adoption is not the site's gateway.
        assert!(!s.devices[1].is_gateway);
        let (_, reported) = assemble(
            SiteLists {
                site: site(),
                devices: vec![d("aa:00:00:00:00:01", None)],
                ..Default::default()
            },
            &Ids::default(),
        )
        .unwrap();
        assert!(!reported);
        // A site without devices doesn't hide what the others report.
        let (_, reported) = assemble(
            SiteLists {
                site: site(),
                ..Default::default()
            },
            &Ids::default(),
        )
        .unwrap();
        assert!(reported);
    }
}
