//! Profile choice on an integrated edge (#729): who a query comes from and which profile the
//! applied UniFi assignment ([`crate::assignment`]) gives it. A standalone edge keeps
//! [`super::profiles`]; on an integrated edge the default profile, client entries and
//! `admitted_sources` don't apply, and neither do any address lists.
//!
//! - **Identity.** The source is the canonical address with the MAC the kernel's neighbour table
//!   holds for it **on the ingress link** ([`NeighbourMap::mac_on`]): UDP's `IP_PKTINFO` names
//!   that link. A stream (TCP, DoT, DoH) has none; its handshake proves the peer answers on the
//!   route back, so the link is the one link the address has an entry on, and an address on two
//!   links is unresolved. Loopback and the edge's own addresses never resolve: a local resolver
//!   forwarding LAN queries looks the same, and nothing here verifies a local origin, so the
//!   gateway's privileges are never given to them.
//! - **Network.** The ingress link's networks are those whose gateway address is configured on
//!   it (a fresh interface read); the one whose subnet holds the source decides, a link-local
//!   source taking the link's only network. A link carrying no network admits only routed
//!   clients without a MAC: the one routed (VPN) network whose subnets hold the address. A
//!   stale interface table, a controller location or a listener address never decide.
//! - **Choice** ([`select`]), in order: infrastructure (an adopted UniFi device's sole tag
//!   profile; pending, unknown adoption and conflicting tags refuse), then the unknown-source
//!   rule (unknown network, an on-link source without a verified MAC), then the client's mapped
//!   groups against its network (the matrix of #729 §1). A named request (DoH path, DoT name)
//!   may use only what the same row permits.
//! - **Device.** Limits, temporary allows and the log's `device` key a source by its verified
//!   MAC, else its address; `$client` is that MAC (never a display name) and `$ctag` the
//!   mapped tags of the applied assignment, so renames and unrelated memberships don't change
//!   filtering.
//!
//! This is the edge's adapter onto the assignment types; core's replay of a record reads the
//! same rules from the assignment the record names.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use ipnet::IpNet;

use picket_api::logs::{Refusal, Selected};
use picket_api::session::condition_kind::UNIFI_ASSIGNMENT_CONFLICT;
use picket_api::unifi::{Adoption, Assignment, NetworkAssignment};

use super::interfaces::Table;
use super::profiles::{Choice, Device, DeviceKey};
use super::runtime::DnsRuntime;
use crate::assignment::{Held, refusal};
use crate::edge::Edge;
use crate::neighbours::{Mac, NeighbourMap, format_mac, parse_mac};

/// An assignment compiled against one interface read: lookups by link and MAC.
#[derive(Debug, Default)]
pub struct Compiled {
    /// Ingress link → the subnets (with their network's index) whose gateway address is on it.
    links: HashMap<u32, Vec<(IpNet, u16)>>,
    /// Routed (VPN) networks' subnets.
    routed: Vec<(IpNet, u16)>,
    /// Other networks' subnets: an address in one is an on-link client's.
    lan: Vec<(IpNet, u16)>,
    clients: HashMap<Mac, u32>,
    devices: HashMap<Mac, u32>,
}

/// A subnet as the assignment gives it: the gateway address with its prefix.
fn subnet(s: &str) -> Option<(IpAddr, IpNet)> {
    let n: IpNet = s.trim().parse().ok()?;
    let gw = n.addr().to_canonical();
    let net = match (gw, n) {
        (IpAddr::V4(v4), IpNet::V6(v6)) => {
            IpNet::V4(ipnet::Ipv4Net::new(v4, v6.prefix_len().checked_sub(96)?).ok()?)
        }
        _ => n,
    };
    Some((gw, net.trunc()))
}

impl Compiled {
    /// Compiles `a`; `local(ip)` is the link a local address is configured on.
    pub fn build(a: &Assignment, local: impl Fn(IpAddr) -> Option<u32>) -> Self {
        let mut c = Compiled::default();
        for (i, n) in (0u16..).zip(a.networks.iter()) {
            for (gw, net) in n.subnets.iter().filter_map(|s| subnet(s)) {
                if let Some(l) = local(gw) {
                    c.links.entry(l).or_default().push((net, i));
                }
                if n.routed {
                    c.routed.push((net, i));
                } else {
                    c.lan.push((net, i));
                }
            }
        }
        for (i, x) in (0u32..).zip(a.clients.iter()) {
            if let Some(m) = parse_mac(&x.mac) {
                c.clients.entry(m).or_insert(i);
            }
        }
        for (i, x) in (0u32..).zip(a.devices.iter()) {
            if let Some(m) = parse_mac(&x.mac) {
                c.devices.entry(m).or_insert(i);
            }
        }
        c
    }
}

/// Where a query comes from, as far as the edge can verify it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    /// Canonical (an IPv4-mapped IPv6 address as IPv4).
    pub ip: IpAddr,
    /// The link it arrived on: UDP's ingress interface, else the one link the address has a
    /// neighbour entry on.
    pub link: Option<u32>,
    /// Its MAC on that link.
    pub mac: Option<Mac>,
    /// The address has entries on several links and nothing tells which one sent it.
    pub ambiguous: bool,
    /// Loopback, or one of the edge's own addresses.
    pub local: bool,
}

/// The source of a query from `ip`, arrived on `ingress` when the transport knows it.
pub fn identify(ip: IpAddr, ingress: Option<u32>, nb: &NeighbourMap, local: bool) -> Source {
    let ip = ip.to_canonical();
    let local = local || ip.is_loopback();
    let mut s = Source {
        ip,
        link: None,
        mac: None,
        ambiguous: false,
        local,
    };
    if local {
        return s;
    }
    match ingress {
        Some(l) => {
            s.link = Some(l);
            s.mac = nb.mac_on(l, &ip);
        }
        None => match nb.links_of(&ip) {
            [] => {}
            [(l, m)] => {
                s.link = Some(*l);
                s.mac = Some(*m);
            }
            _ => s.ambiguous = true,
        },
    }
    s
}

/// A profile the assignment gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pick<'a> {
    pub profile: &'a str,
    pub selected: Selected,
    /// `$ctag` values.
    pub ctags: &'a [String],
}

/// [`select`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection<'a> {
    /// The network the source is on, when it resolved.
    pub network: Option<u16>,
    pub result: Result<Pick<'a>, Refusal>,
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// The most specific subnet of `nets` holding `ip`.
fn best(nets: &[(IpNet, u16)], ip: IpAddr) -> Option<u16> {
    nets.iter()
        .filter(|(n, _)| n.contains(&ip))
        .max_by_key(|(n, _)| n.prefix_len())
        .map(|(_, i)| *i)
}

/// The one network of `nets` holding `ip`; `None` for none or several.
fn only(nets: &[(IpNet, u16)], ip: IpAddr) -> Option<u16> {
    let mut found = None;
    for (n, i) in nets {
        if n.contains(&ip) {
            match found {
                None => found = Some(*i),
                Some(f) if f == *i => {}
                Some(_) => return None,
            }
        }
    }
    found
}

/// The network `s` is on.
fn network(c: &Compiled, s: &Source) -> Result<u16, Refusal> {
    if let Some(l) = s.link
        && let Some(nets) = c.links.get(&l).filter(|v| !v.is_empty())
    {
        if let Some(i) = best(nets, s.ip) {
            return Ok(i);
        }
        if is_link_local(s.ip) {
            let mut ids = nets.iter().map(|(_, i)| *i);
            let first = ids.next();
            if let Some(f) = first
                && ids.all(|i| i == f)
            {
                return Ok(f);
            }
        }
        return Err(Refusal::UnknownNetwork);
    }
    // No network on the link (or no link): an on-link device here is on no network.
    if s.mac.is_some() {
        return Err(Refusal::UnknownNetwork);
    }
    // A source in a LAN subnet without a verified MAC is a client the table hasn't shown yet.
    if s.link.is_none() && best(&c.lan, s.ip).is_some() {
        return Err(Refusal::UnresolvedIdentity);
    }
    only(&c.routed, s.ip).ok_or(Refusal::UnknownNetwork)
}

/// The profile the assignment gives `s` (named: the profile in the DoH path or DoT name).
pub fn select<'a>(c: &Compiled, a: &'a Assignment, s: &Source, named: Option<&str>) -> Selection<'a> {
    let refuse = |network, r| Selection {
        network,
        result: Err(r),
    };
    if s.local || s.ambiguous {
        return refuse(None, Refusal::UnresolvedIdentity);
    }
    let net = network(c, s);
    let net_idx = net.ok();
    // Infrastructure first: an adopted UniFi device (the gateway too) by its tags alone.
    if let Some(d) = s
        .mac
        .and_then(|m| c.devices.get(&m))
        .and_then(|&i| a.devices.get(i as usize))
    {
        let r = if !a.adoption_known {
            Err(Refusal::AdoptionUnknown)
        } else {
            match d.adoption {
                Adoption::Pending => Err(Refusal::PendingAdoption),
                Adoption::Unknown => Err(Refusal::AdoptionUnknown),
                Adoption::Adopted => match d.profiles.as_slice() {
                    [] => Err(Refusal::DeviceUntagged),
                    [p] => match named {
                        None => Ok((p.as_str(), Selected::DeviceTag)),
                        Some(n) if n == p => Ok((p.as_str(), Selected::NamedTag)),
                        Some(_) => Err(Refusal::NamedNotPermitted),
                    },
                    _ => Err(Refusal::TagConflict),
                },
            }
        };
        return Selection {
            network: net_idx,
            result: r.map(|(profile, selected)| Pick {
                profile,
                selected,
                ctags: &d.ctags,
            }),
        };
    }
    // The unknown-source rule before any group or network permission.
    let n = match net {
        Ok(i) => i,
        Err(r) => return refuse(None, r),
    };
    let Some(na) = a.networks.get(usize::from(n)) else {
        return refuse(None, Refusal::UnknownNetwork);
    };
    let routed = s.mac.is_none();
    if routed && !na.routed {
        return refuse(Some(n), Refusal::UnresolvedIdentity);
    }
    let client = s
        .mac
        .and_then(|m| c.clients.get(&m))
        .and_then(|&i| a.clients.get(i as usize));
    let (groups, ctags): (&[String], &[String]) = client.map_or((&[], &[]), |c| (&c.profiles, &c.ctags));
    let pick = |profile: &'a str, selected| {
        Ok(Pick {
            profile,
            selected,
            ctags,
        })
    };
    let r = match (named, groups) {
        (None, []) => match &na.profile {
            Some(p) => pick(
                p,
                if routed {
                    Selected::RoutedNetwork
                } else {
                    Selected::NetworkProfile
                },
            ),
            None => Err(Refusal::NetworkUnassigned),
        },
        (None, [p]) => pick(p, Selected::GroupProfile),
        (None, _) => match &na.profile {
            Some(p) if groups.iter().any(|g| g == p) => pick(p, Selected::GroupsIncludeNetwork),
            _ => Err(Refusal::GroupConflict),
        },
        (Some(x), []) => match network_permits(na, x) {
            Some(p) => pick(p, Selected::NamedNetwork),
            None => Err(Refusal::NamedNotPermitted),
        },
        (Some(x), _) => match groups.iter().find(|g| *g == x) {
            Some(p) => pick(p, Selected::NamedGroup),
            None => Err(Refusal::NamedNotPermitted),
        },
    };
    Selection {
        network: Some(n),
        result: r,
    }
}

/// The profile `x` when the network permits naming it: its profile or an additional one, and
/// additional ones only beside a profile.
fn network_permits<'a>(na: &'a NetworkAssignment, x: &str) -> Option<&'a str> {
    let p = na.profile.as_deref()?;
    if p == x {
        return Some(p);
    }
    na.additional.iter().find(|a| *a == x).map(String::as_str)
}

// ---------------------------------------------------------------------------------------------
// The edge's side

/// The compiled form of the assignment in use, rebuilt when it or the interface read changes.
#[derive(Default)]
pub struct Cache(ArcSwapOption<Entry>);

struct Entry {
    assignment: Arc<Assignment>,
    table: Arc<Table>,
    compiled: Arc<Compiled>,
}

impl Cache {
    fn get(&self, a: &Arc<Assignment>, t: &Arc<Table>) -> Arc<Compiled> {
        if let Some(e) = &*self.0.load()
            && Arc::ptr_eq(&e.assignment, a)
            && Arc::ptr_eq(&e.table, t)
        {
            return Arc::clone(&e.compiled);
        }
        let compiled = Arc::new(Compiled::build(a, |ip| t.addrs.get(&ip).copied()));
        self.0.store(Some(Arc::new(Entry {
            assignment: Arc::clone(a),
            table: Arc::clone(t),
            compiled: Arc::clone(&compiled),
        })));
        compiled
    }
}

/// Whether `rt` is an integrated edge's config (it names a UniFi site).
pub fn integrated(rt: &DnsRuntime) -> bool {
    rt.config.unifi.site.is_some()
}

/// The device a source is on an integrated edge: its verified MAC, else its address.
pub fn identity(edge: &Edge, ip: IpAddr, ingress: Option<u32>) -> (Source, Device, DeviceKey) {
    let ip = ip.to_canonical();
    let snap = edge.dns.interfaces.snapshot();
    // A stale table still knows the edge's own addresses: they stay local.
    let local = snap.last_table().addrs.contains_key(&ip);
    let s = identify(ip, ingress, &edge.neighbours.snapshot(), local);
    let device = Device {
        ip,
        mac: s.mac,
        mac_client: None,
        range_client: None,
    };
    let key = s.mac.map_or(DeviceKey::Addr(ip), DeviceKey::Mac);
    (s, device, key)
}

/// A query's source and choice on an integrated edge, with what its record says of them.
pub struct Resolved {
    pub device: Device,
    pub key: DeviceKey,
    pub choice: Choice,
    pub selected: Option<Selected>,
    pub refusal: Option<Refusal>,
    /// The assignment in use (none when it is missing or its lease can't grant).
    pub held: Option<Arc<Held>>,
    network: Option<u16>,
    tags: Tags,
}

#[derive(Clone, Copy, Debug)]
enum Tags {
    None,
    Client(u32),
    Device(u32),
}

impl Resolved {
    /// The network's id.
    pub fn network(&self) -> Option<&str> {
        let a = &self.held.as_ref()?.assignment;
        Some(a.networks.get(usize::from(self.network?))?.id.as_str())
    }

    /// `$ctag` values.
    pub fn ctags(&self) -> &[String] {
        let Some(h) = &self.held else { return &[] };
        let a = &h.assignment;
        match self.tags {
            Tags::None => &[],
            Tags::Client(i) => a.clients.get(i as usize).map_or(&[], |c| c.ctags.as_slice()),
            Tags::Device(i) => a.devices.get(i as usize).map_or(&[], |d| d.ctags.as_slice()),
        }
    }

    /// The assignment's id.
    pub fn assignment(&self) -> Option<&str> {
        self.held.as_ref().map(|h| h.lease.id.as_str())
    }
}

fn now_s() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// The source of a query from `ip` (arrived on `ingress`) and the profile it gets, `named` in
/// the DoH path or DoT name. Refusals of conflicting groups or tags raise
/// `unifi_assignment_conflict`, which [`sweep_conflicts`] clears (nothing on the query path
/// allocates to clear it).
pub fn resolve(
    edge: &Edge,
    rt: &DnsRuntime,
    ip: IpAddr,
    ingress: Option<u32>,
    named: Option<&str>,
) -> Resolved {
    let (s, device, key) = identity(edge, ip, ingress);
    let mut out = Resolved {
        device,
        key,
        choice: if named.is_some() {
            Choice::NamedRefused
        } else {
            Choice::Refused
        },
        selected: None,
        refusal: None,
        held: None,
        network: None,
        tags: Tags::None,
    };
    let held = match edge.assignment.usable(edge.clock.synced(), now_s()) {
        Ok(h) => h,
        Err(why) => {
            out.refusal = Some(if why == refusal::EXPIRED {
                Refusal::AssignmentExpired
            } else {
                Refusal::AssignmentMissing
            });
            out.held = edge.assignment.held();
            return out;
        }
    };
    let snap = edge.dns.interfaces.snapshot();
    let Some(table) = snap.fresh_table() else {
        out.refusal = Some(Refusal::UnknownNetwork);
        out.held = Some(held);
        return out;
    };
    let c = edge.dns.assigned.get(&held.assignment, table);
    let a = &held.assignment;
    let sel = select(&c, a, &s, named);
    out.network = sel.network;
    match sel.result {
        Ok(p) => {
            if let Some(m) = s.mac {
                out.tags = match (c.devices.get(&m), c.clients.get(&m)) {
                    (Some(&i), _) => Tags::Device(i),
                    (None, Some(&i)) => Tags::Client(i),
                    _ => Tags::None,
                };
            }
            match rt.profile(p.profile) {
                Some(pr) => {
                    out.choice = Choice::Profile(Arc::clone(&pr.id));
                    out.selected = Some(p.selected);
                }
                // A profile this edge doesn't serve is no profile.
                None => {
                    out.refusal = Some(if named.is_some() {
                        Refusal::NamedNotPermitted
                    } else {
                        Refusal::NetworkUnassigned
                    })
                }
            }
        }
        Err(r) => {
            out.refusal = Some(r);
            if let (Some(m), Refusal::GroupConflict | Refusal::TagConflict) = (s.mac, r) {
                let kind = if r == Refusal::GroupConflict {
                    "group"
                } else {
                    "tag"
                };
                let profiles = match r {
                    Refusal::TagConflict => c
                        .devices
                        .get(&m)
                        .and_then(|&i| a.devices.get(i as usize))
                        .map(|d| d.profiles.clone()),
                    _ => c
                        .clients
                        .get(&m)
                        .and_then(|&i| a.clients.get(i as usize))
                        .map(|c| c.profiles.clone()),
                };
                let key = conflict_key(kind, &m);
                if !edge.conditions.is_set(UNIFI_ASSIGNMENT_CONFLICT, Some(&key)) {
                    edge.conditions.set(
                        UNIFI_ASSIGNMENT_CONFLICT,
                        Some(&key),
                        Some(serde_json::json!({
                            "assignment": held.lease.id,
                            "network": sel.network.and_then(|i| a.networks.get(usize::from(i))).map(|n| n.id.clone()),
                            "profiles": profiles.unwrap_or_default(),
                        })),
                    );
                }
            }
        }
    }
    out.held = Some(held);
    out
}

fn conflict_key(kind: &str, m: &Mac) -> String {
    format!("{kind}:{}", format_mac(m))
}

/// Clears the conflicts the assignment usable now no longer has: a client whose mapped groups
/// give at most one profile, a device whose tags do, and all of them when none is usable.
pub fn sweep_conflicts(edge: &Edge, usable: Option<&Assignment>) {
    for c in edge.conditions.snapshot() {
        if c.kind != UNIFI_ASSIGNMENT_CONFLICT {
            continue;
        }
        let Some(key) = c.key.as_deref() else { continue };
        let still = usable.is_some_and(|a| match key.split_once(':') {
            Some(("group", mac)) => a.clients.iter().any(|x| x.mac == mac && x.profiles.len() > 1),
            Some(("tag", mac)) => a
                .devices
                .iter()
                .any(|x| x.mac == mac && x.adoption == Adoption::Adopted && x.profiles.len() > 1),
            _ => false,
        });
        if !still {
            edge.conditions.clear(UNIFI_ASSIGNMENT_CONFLICT, Some(key));
        }
    }
}

/// The profile a device gets without a name in its request, on an integrated edge: for a
/// temporary allow's governing profiles. Only a MAC verified at `ip` on one link counts (an
/// address alone never carries an allow); `None` when it isn't, or the choice refuses.
pub fn ordinary_profile(edge: &Edge, rt: &DnsRuntime, ip: IpAddr, mac: Mac) -> Option<Arc<str>> {
    let r = resolve(edge, rt, ip, None, None);
    if r.device.mac != Some(mac) {
        return None;
    }
    match r.choice {
        Choice::Profile(p) => Some(p),
        _ => None,
    }
}

/// Whether the device `mac`, verified at `ip`, may use `profile` now: as its ordinary profile
/// or by naming it. A temporary allow made under a profile the assignment no longer authorises
/// for the device ends (#729).
pub fn authorised(edge: &Edge, rt: &DnsRuntime, ip: IpAddr, mac: Mac, profile: &str) -> bool {
    let ok = |named| {
        let r = resolve(edge, rt, ip, None, named);
        r.device.mac == Some(mac) && matches!(&r.choice, Choice::Profile(p) if &**p == profile)
    };
    ok(None) || ok(Some(profile))
}

/// `aa:bb:cc:dd:ee:ff` on the stack, for `$client` (nothing allocated on the query path).
#[derive(Clone, Copy, Debug)]
pub struct MacText([u8; 17]);

impl MacText {
    pub fn new(m: &Mac) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut b = [b':'; 17];
        for (i, x) in m.iter().enumerate() {
            b[i * 3] = HEX[usize::from(x >> 4)];
            b[i * 3 + 1] = HEX[usize::from(x & 0xf)];
        }
        Self(b)
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::unifi::{ClientAssignment, DeviceAssignment};

    const LAN: u32 = 10;
    const IOT: u32 = 20;
    const VPN: u32 = 30;
    const WAN: u32 = 2;

    fn mac(n: u8) -> Mac {
        [0x02, 0, 0, 0, 0, n]
    }

    fn net(
        id: &str,
        subnets: &[&str],
        profile: Option<&str>,
        additional: &[&str],
        routed: bool,
    ) -> NetworkAssignment {
        NetworkAssignment {
            id: id.into(),
            subnets: subnets.iter().map(|s| s.to_string()).collect(),
            routed,
            profile: profile.map(Into::into),
            additional: additional.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn client(m: Mac, profiles: &[&str], ctags: &[&str]) -> ClientAssignment {
        ClientAssignment {
            mac: format_mac(&m),
            profiles: profiles.iter().map(|s| s.to_string()).collect(),
            ctags: ctags.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn device(m: Mac, adoption: Adoption, profiles: &[&str]) -> DeviceAssignment {
        DeviceAssignment {
            mac: format_mac(&m),
            adoption,
            is_gateway: false,
            profiles: profiles.iter().map(|s| s.to_string()).collect(),
            ctags: vec!["infra".into()],
        }
    }

    /// Networks: lan (profile `home`, additional `adults`), iot (blocked), vpn routed (profile
    /// `vpn`) and a site-to-site routed subnet with no local gateway (profile `remote`).
    fn assignment() -> Assignment {
        Assignment {
            site: "s1".into(),
            read_id: "r1".into(),
            adoption_known: true,
            networks: vec![
                net(
                    "lan",
                    &["192.168.1.1/24", "fd00:1::1/64"],
                    Some("home"),
                    &["adults"],
                    false,
                ),
                net("iot", &["192.168.20.1/24"], None, &[], false),
                net("vpn", &["192.168.30.1/24"], Some("vpn"), &[], true),
                net("s2s", &["10.50.0.1/16"], Some("remote"), &[], true),
            ],
            clients: vec![
                client(mac(1), &["kids"], &["kid"]),
                client(mac(2), &["home", "kids"], &["kid", "family"]),
                client(mac(3), &["adults", "kids"], &[]),
            ],
            devices: vec![
                device(mac(10), Adoption::Adopted, &["infra"]),
                device(mac(11), Adoption::Adopted, &["infra", "home"]),
                device(mac(12), Adoption::Adopted, &[]),
                device(mac(13), Adoption::Pending, &["infra"]),
                device(mac(14), Adoption::Unknown, &["infra"]),
            ],
        }
    }

    fn compiled(a: &Assignment) -> Compiled {
        Compiled::build(a, |ip| match ip.to_string().as_str() {
            "192.168.1.1" | "fd00:1::1" => Some(LAN),
            "192.168.20.1" => Some(IOT),
            "192.168.30.1" => Some(VPN),
            _ => None,
        })
    }

    fn on(link: u32, ip: &str, m: Option<Mac>) -> Source {
        Source {
            ip: ip.parse().unwrap(),
            link: Some(link),
            mac: m,
            ambiguous: false,
            local: false,
        }
    }

    fn sel<'a>(a: &'a Assignment, s: Source, named: Option<&str>) -> Result<(&'a str, Selected), Refusal> {
        select(&compiled(a), a, &s, named)
            .result
            .map(|p| (p.profile, p.selected))
    }

    #[test]
    fn ordinary_dns_follows_the_assignment_matrix() {
        let a = assignment();
        // Without mapped groups: the network's profile, or refused on a blocked network.
        assert_eq!(
            sel(&a, on(LAN, "192.168.1.50", Some(mac(50))), None),
            Ok(("home", Selected::NetworkProfile))
        );
        assert_eq!(
            sel(&a, on(IOT, "192.168.20.50", Some(mac(50))), None),
            Err(Refusal::NetworkUnassigned)
        );
        // One group profile, wherever the client is.
        assert_eq!(
            sel(&a, on(IOT, "192.168.20.51", Some(mac(1))), None),
            Ok(("kids", Selected::GroupProfile))
        );
        // Several: the network's if among them, else refused.
        assert_eq!(
            sel(&a, on(LAN, "192.168.1.52", Some(mac(2))), None),
            Ok(("home", Selected::GroupsIncludeNetwork))
        );
        assert_eq!(
            sel(&a, on(LAN, "192.168.1.53", Some(mac(3))), None),
            Err(Refusal::GroupConflict)
        );
        assert_eq!(
            sel(&a, on(IOT, "192.168.20.52", Some(mac(2))), None),
            Err(Refusal::GroupConflict),
            "the iot network has no profile to break the tie"
        );
    }

    #[test]
    fn named_requests_use_only_what_the_row_permits() {
        let a = assignment();
        let lan = |m| on(LAN, "192.168.1.60", Some(m));
        // No groups: the network's profile and its additional ones.
        assert_eq!(
            sel(&a, lan(mac(60)), Some("home")),
            Ok(("home", Selected::NamedNetwork))
        );
        assert_eq!(
            sel(&a, lan(mac(60)), Some("adults")),
            Ok(("adults", Selected::NamedNetwork))
        );
        assert_eq!(
            sel(&a, lan(mac(60)), Some("kids")),
            Err(Refusal::NamedNotPermitted)
        );
        // An unassigned network permits none, additional or not.
        assert_eq!(
            sel(&a, on(IOT, "192.168.20.60", Some(mac(60))), Some("home")),
            Err(Refusal::NamedNotPermitted)
        );
        // Groups: only the group profiles, never the network's own.
        assert_eq!(
            sel(&a, lan(mac(1)), Some("kids")),
            Ok(("kids", Selected::NamedGroup))
        );
        assert_eq!(
            sel(&a, lan(mac(1)), Some("home")),
            Err(Refusal::NamedNotPermitted)
        );
        assert_eq!(
            sel(&a, lan(mac(3)), Some("adults")),
            Ok(("adults", Selected::NamedGroup)),
            "a group conflict still permits each group profile by name"
        );
    }

    #[test]
    fn infrastructure_is_decided_by_its_tags_before_client_rules() {
        let a = assignment();
        let dev = |m| on(IOT, "192.168.20.70", Some(m));
        assert_eq!(sel(&a, dev(mac(10)), None), Ok(("infra", Selected::DeviceTag)));
        assert_eq!(
            sel(&a, dev(mac(10)), Some("infra")),
            Ok(("infra", Selected::NamedTag))
        );
        assert_eq!(
            sel(&a, dev(mac(10)), Some("home")),
            Err(Refusal::NamedNotPermitted)
        );
        assert_eq!(sel(&a, dev(mac(11)), None), Err(Refusal::TagConflict));
        assert_eq!(sel(&a, dev(mac(11)), Some("infra")), Err(Refusal::TagConflict));
        assert_eq!(sel(&a, dev(mac(12)), None), Err(Refusal::DeviceUntagged));
        assert_eq!(sel(&a, dev(mac(13)), None), Err(Refusal::PendingAdoption));
        assert_eq!(sel(&a, dev(mac(14)), None), Err(Refusal::AdoptionUnknown));
        // On a network nothing maps (the WAN side) the device's tags still decide.
        assert_eq!(
            sel(&a, on(WAN, "203.0.113.9", Some(mac(10))), None),
            Ok(("infra", Selected::DeviceTag))
        );
        // Without adoption reported, an adopted-looking device is refused.
        let mut b = assignment();
        b.adoption_known = false;
        assert_eq!(sel(&b, dev(mac(10)), None), Err(Refusal::AdoptionUnknown));
        // The device's ctags come with it.
        let c = compiled(&a);
        let p = select(&c, &a, &dev(mac(10)), None).result.unwrap();
        assert_eq!(p.ctags, ["infra".to_string()]);
    }

    #[test]
    fn unknown_sources_are_refused_before_any_permission() {
        let a = assignment();
        // An on-link client without a verified MAC: pending verification, even in a group-free
        // network with a profile.
        assert_eq!(
            sel(&a, on(LAN, "192.168.1.80", None), None),
            Err(Refusal::UnresolvedIdentity)
        );
        // A source outside every subnet of its link.
        assert_eq!(
            sel(&a, on(LAN, "172.16.0.5", Some(mac(1))), None),
            Err(Refusal::UnknownNetwork),
            "a group member on an unknown network gets nothing"
        );
        // A device on a link carrying no network.
        assert_eq!(
            sel(&a, on(WAN, "203.0.113.5", Some(mac(1))), None),
            Err(Refusal::UnknownNetwork)
        );
        // An address on two links, a loopback or own address: never resolved.
        let mut s = on(LAN, "192.168.1.81", Some(mac(1)));
        s.ambiguous = true;
        assert_eq!(sel(&a, s, None), Err(Refusal::UnresolvedIdentity));
        let lo = identify(
            "127.0.0.1".parse().unwrap(),
            Some(1),
            &NeighbourMap::default(),
            false,
        );
        assert_eq!(sel(&a, lo, None), Err(Refusal::UnresolvedIdentity));
        let own = identify(
            "192.168.1.1".parse().unwrap(),
            Some(LAN),
            &NeighbourMap::default(),
            true,
        );
        assert_eq!(
            sel(&a, own, Some("infra")),
            Err(Refusal::UnresolvedIdentity),
            "a forwarding resolver on the gateway never gets the gateway's tag"
        );
    }

    #[test]
    fn routed_clients_need_one_trusted_network() {
        let a = assignment();
        // A VPN client on the VPN link (no neighbour entries on a tunnel).
        assert_eq!(
            sel(&a, on(VPN, "192.168.30.5", None), None),
            Ok(("vpn", Selected::RoutedNetwork))
        );
        // A site-to-site source with no local gateway, arriving on a link carrying no network.
        assert_eq!(
            sel(&a, on(WAN, "10.50.3.4", None), None),
            Ok(("remote", Selected::RoutedNetwork))
        );
        // The same source spoofed from a LAN link: that link's networks don't hold it.
        assert_eq!(
            sel(&a, on(LAN, "10.50.3.4", None), None),
            Err(Refusal::UnknownNetwork)
        );
        // A stream with no ingress and no neighbour entry: routed only.
        let s = identify(
            "10.50.3.4".parse().unwrap(),
            None,
            &NeighbourMap::default(),
            false,
        );
        assert_eq!(sel(&a, s, None), Ok(("remote", Selected::RoutedNetwork)));
        let s = identify(
            "192.168.1.90".parse().unwrap(),
            None,
            &NeighbourMap::default(),
            false,
        );
        assert_eq!(
            sel(&a, s, None),
            Err(Refusal::UnresolvedIdentity),
            "a LAN address without its neighbour entry yet"
        );
        // Named on a routed network: the network's permissions.
        assert_eq!(
            sel(&a, on(VPN, "192.168.30.5", None), Some("vpn")),
            Ok(("vpn", Selected::NamedNetwork))
        );
        // Overlapping routed subnets: ambiguous, refused.
        let mut b = assignment();
        b.networks
            .push(net("s2s-b", &["10.50.0.1/16"], Some("other"), &[], true));
        assert_eq!(
            sel(&b, on(WAN, "10.50.3.4", None), None),
            Err(Refusal::UnknownNetwork)
        );
    }

    #[test]
    fn link_local_sources_take_their_links_only_network() {
        let a = assignment();
        assert_eq!(
            sel(&a, on(LAN, "fe80::1234", Some(mac(1))), None),
            Ok(("kids", Selected::GroupProfile))
        );
        assert_eq!(
            sel(&a, on(LAN, "fd00:1::99", Some(mac(70))), None),
            Ok(("home", Selected::NetworkProfile))
        );
        // A link with two networks can't place a link-local source.
        let mut b = assignment();
        b.networks[1].subnets.push("192.168.1.1/24".into());
        b.networks[1].subnets[0] = "192.168.21.1/24".into();
        let c = Compiled::build(&b, |ip| {
            ["192.168.1.1", "192.168.21.1", "fd00:1::1"]
                .contains(&ip.to_string().as_str())
                .then_some(LAN)
        });
        let s = on(LAN, "fe80::1234", Some(mac(70)));
        assert_eq!(select(&c, &b, &s, None).result, Err(Refusal::UnknownNetwork));
    }

    /// The neighbour entry on the ingress link decides who a source is: the same address on two
    /// links is two devices, and without an ingress it resolves to neither.
    #[test]
    fn neighbour_bindings_are_per_link() {
        let n = crate::neighbours::Neighbours::new();
        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        n.apply_on(&[
            (crate::neighbours::Change::Upsert { ip, mac: mac(1) }, LAN),
            (crate::neighbours::Change::Upsert { ip, mac: mac(2) }, IOT),
        ]);
        let snap = n.snapshot();
        assert_eq!(identify(ip, Some(LAN), &snap, false).mac, Some(mac(1)));
        assert_eq!(identify(ip, Some(IOT), &snap, false).mac, Some(mac(2)));
        assert_eq!(identify(ip, Some(VPN), &snap, false).mac, None);
        let s = identify(ip, None, &snap, false);
        assert!(s.ambiguous && s.mac.is_none());
        // One link's entry goes: the other's stays, and a stream resolves to it.
        n.apply_on(&[(crate::neighbours::Change::Remove { ip }, LAN)]);
        let snap = n.snapshot();
        assert_eq!(n.mac_of(&ip), Some(mac(2)));
        let s = identify(ip, None, &snap, false);
        assert_eq!((s.link, s.mac, s.ambiguous), (Some(IOT), Some(mac(2)), false));
        // An IPv4-mapped source is its IPv4 address.
        let mapped: IpAddr = "::ffff:192.168.1.5".parse().unwrap();
        assert_eq!(identify(mapped, Some(IOT), &snap, false).mac, Some(mac(2)));
        // A dump replaces every link's entries.
        n.replace_on(&[(ip, mac(3), LAN)]);
        let snap = n.snapshot();
        assert_eq!(snap.links_of(&ip), &[(LAN, mac(3))]);
        n.apply(&[crate::neighbours::Change::Remove { ip }]);
        assert!(n.snapshot().links_of(&ip).is_empty());
    }

    #[test]
    fn subnets_parse_with_their_gateway() {
        assert_eq!(
            subnet("192.168.1.1/24"),
            Some(("192.168.1.1".parse().unwrap(), "192.168.1.0/24".parse().unwrap()))
        );
        assert_eq!(
            subnet("::ffff:10.0.0.1/104"),
            Some(("10.0.0.1".parse().unwrap(), "10.0.0.0/8".parse().unwrap()))
        );
        assert_eq!(subnet("lan"), None);
        assert_eq!(
            MacText::new(&[0xaa, 0x0b, 0, 0xff, 1, 2]).as_str(),
            "aa:0b:00:ff:01:02"
        );
    }
}
