//! Profile choice (#729): who a query comes from and which profile the applied UniFi assignment
//! ([`crate::assignment`]) gives it.
//!
//! - **Link.** The link a query came in on: UDP's `IP_PKTINFO`, or a link-local IPv6 peer's
//!   scope. A stream (TCP, DoT, DoH) has neither; its handshake proved the peer answers on the
//!   route back, so its link is the one connected subnet of a fresh interface read that holds
//!   the address most specifically, or the tunnel the kernel routes it into. Two links holding it equally
//!   (overlapping subnets) leave it unresolved. A neighbour entry on another link (a device that roamed, a reused address)
//!   never decides.
//! - **Identity.** The source's MAC is the one the kernel's neighbour table holds for it **on
//!   that link** ([`NeighbourMap::mac_on`]). Loopback and the edge's own addresses never
//!   resolve to a client: a local resolver forwarding LAN queries looks the same. Such a query
//!   is the gateway's own only when the kernel names its socket's owner and that owner is
//!   trusted and serves no DNS ([`crate::gateway::origin`]); a resolver's is refused
//!   ([`Refusal::SharedResolver`]), any other unproven one too.
//! - **Network.** The link's networks are those whose gateway address is configured on it (a
//!   fresh interface read); the one whose subnet holds the source most specifically decides (two
//!   at once refuse), a link-local source taking the link's only network. An IPsec tunnel's interface has no
//!   such address: the controller names it, and it carries only the tunnel's own ranges ([`tunnels`]).
//!   The address alone never places a source, as a datagram can carry any. A stale interface table, a
//!   controller location or a listener address never decide.
//! - **Choice:** [`picket_api::unifi::rights`], the rules core previews and replays too, on
//!   what was resolved here. The gateway's MAC gets nothing ([`Refusal::GatewayUnverified`]):
//!   a resolver there forwards any client's query, and a MAC can't tell who asked. Only a
//!   verified local origin gets the gateway's row: its tags'.
//! - **Device.** Limits, temporary allows and the log's `device` key a source by its verified
//!   MAC, else its address; `$client` is that MAC (never a display name) and `$ctag` the
//!   profile that answers ([`picket_api::unifi::profile_ctag`]), so renames and unrelated
//!   memberships don't change filtering.
//!
//! An unresolved identity asks the neighbour watch for a re-read (and an unknown link the
//! interface reader), rate-limited there; an unknown network or adoption asks for a controller
//! read ([`crate::controller::Controller::note_unresolved`]). The query itself is refused, never
//! given broader permissions while it waits. A UDP query whose on-link source only lacks a MAC
//! ([`Resolved::unresolved_on`]) first has the kernel resolve it ([`crate::neighbour_resolve`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use ipnet::IpNet;

use picket_api::logs::{Refusal, Selected};
use picket_api::session::condition_kind::UNIFI_ASSIGNMENT_CONFLICT;
use picket_api::unifi::{Adoption, Assignment, Tunnel, Who, overlap, rights};

use super::interfaces::{SeenAddrs, Snapshot, Table};
use super::profiles::{Choice, Device, DeviceKey};
use super::runtime::DnsRuntime;
use crate::assignment::{Held, refusal};
use crate::edge::Edge;
use crate::gateway::origin::Verdict;
use crate::neighbours::{Mac, NeighbourMap, parse_mac};

/// An assignment compiled against one interface read: lookups by link and MAC.
#[derive(Debug, Default)]
pub struct Compiled {
    /// Ingress link → the subnets (with their network's index) whose gateway address is on it.
    links: HashMap<u32, Vec<(IpNet, u16)>>,
    /// An IPsec tunnel's link → its network and the ranges behind it ([`tunnels`]).
    tunnels: HashMap<u32, (u16, Vec<IpNet>)>,
    /// Other subnets of networks that aren't routed: an address in one is an on-link client's.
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

/// Why an IPsec site's network can't be told, by its index in the assignment, or its tunnel's link. Its
/// interface has to be here and no other tunnel's, and nothing else may have an address of its ranges.
pub fn tunnels(a: &Assignment, table: &Table) -> HashMap<usize, Result<u32, &'static str>> {
    let ambiguous = a.ambiguous_tunnels();
    let sites = || {
        a.networks
            .iter()
            .enumerate()
            .filter_map(|(i, n)| Some((i, n.tunnel.as_ref()?)))
    };
    let judge = |i: usize, t: &Tunnel| {
        let mut names = table.names.iter();
        let (&link, _) = names
            .find(|(_, n)| ***n == *t.interface)
            .ok_or("the tunnel's interface isn't on this gateway: the VPN may be off or not route-based")?;
        let connected = |r| {
            table
                .nets
                .iter()
                .any(|(n, _)| overlap(r, (n.addr(), n.prefix_len())))
        };
        if ambiguous.contains(&i) || t.ranges().any(connected) {
            return Err(
                "the remote site's addresses overlap another network's, or two VPNs name one interface",
            );
        }
        Ok(link)
    };
    sites().map(|(i, t)| (i, judge(i, t))).collect()
}

impl Compiled {
    /// A delegated prefix can change between controller reads. Use only a connected
    /// global IPv6 subnet on a link already identified by one LAN's gateway.
    fn on_links(a: &Assignment, table: &Table) -> Self {
        let mut compiled = Self::build(a, |ip| {
            table
                .addrs
                .get(&ip)
                .filter(|_| !table.shared.contains(&ip))
                .copied()
        });
        for (i, link) in tunnels(a, table) {
            let (Ok(link), Ok(id)) = (link, u16::try_from(i)) else {
                continue;
            };
            let ranges = a.networks[i].tunnel.iter().flat_map(Tunnel::ranges);
            let ranges = ranges.filter_map(|(ip, len)| IpNet::new(ip, len).ok()).collect();
            compiled.tunnels.insert(link, (id, ranges));
        }
        for &(net, link) in &table.nets {
            let IpNet::V6(v6) = net else { continue };
            // Global unicast (2000::/3) on a SLAAC LAN.
            if v6.prefix_len() != 64 || !(0x2000..=0x3fff).contains(&v6.network().segments()[0]) {
                continue;
            }
            let Some(nets) = compiled.links.get_mut(&link) else {
                continue;
            };
            let Some(&(_, id)) = nets.first() else { continue };
            let n = &a.networks[usize::from(id)];
            if n.ipv6_pd && !n.routed && nets.iter().all(|(_, i)| *i == id) {
                nets.push((net.trunc(), id));
            }
        }
        compiled
    }

    /// Compiles `a`; `local(ip)` is the link a local address is configured on.
    pub fn build(a: &Assignment, local: impl Fn(IpAddr) -> Option<u32>) -> Self {
        let mut c = Compiled::default();
        for (i, n) in (0u16..).zip(a.networks.iter()) {
            for (gw, net) in n.subnets.iter().filter_map(|s| subnet(s)) {
                match local(gw) {
                    Some(l) => c.links.entry(l).or_default().push((net, i)),
                    None if !n.routed => c.lan.push((net, i)),
                    None => {}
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
    /// The link it arrived on: the transport's ingress, else the route back's.
    pub link: Option<u32>,
    /// Its MAC on that link.
    pub mac: Option<Mac>,
    /// Two links hold the address equally and nothing tells which one sent it.
    pub ambiguous: bool,
    /// Loopback, or one of the edge's own addresses.
    pub local: bool,
    /// For a local source, what its socket's owner proves ([`crate::gateway::origin`]):
    /// unproven until judged.
    pub origin: Verdict,
}

/// The ingress a stream's peer address carries itself: a link-local IPv6 peer's scope (the
/// interface it was accepted on).
pub fn peer_ingress(peer: &SocketAddr) -> Option<u32> {
    match peer {
        SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() && v6.scope_id() != 0 => Some(v6.scope_id()),
        _ => None,
    }
}

/// The value of `nets` whose subnet holds `ip` most specifically: `Ok(None)` for none, `Err(())`
/// when two different values hold it equally.
fn longest_prefix<T: Copy + Eq>(nets: &[(IpNet, T)], ip: IpAddr) -> Result<Option<T>, ()> {
    let mut best: Option<(u8, T)> = None;
    let mut tied = false;
    for &(n, v) in nets {
        if !n.contains(&ip) {
            continue;
        }
        match best {
            Some((len, _)) if n.prefix_len() < len => {}
            Some((len, bv)) if n.prefix_len() == len => tied |= bv != v,
            _ => {
                best = Some((n.prefix_len(), v));
                tied = false;
            }
        }
    }
    if tied { Err(()) } else { Ok(best.map(|(_, v)| v)) }
}

/// The link the route back to `ip` leaves by: the connected subnet of `t` holding it most
/// specifically. `Err` when two links hold it equally.
pub(crate) fn route_link(t: &Table, ip: IpAddr) -> Result<Option<u32>, ()> {
    longest_prefix(&t.nets, ip)
}

/// The source of a query from `ip`, arrived on `ingress` when the transport knows it, under the
/// interface read `t`. `local`: the address is this host's own ([`super::interfaces::Snapshot::is_own`]).
pub fn identify(ip: IpAddr, ingress: Option<u32>, nb: &NeighbourMap, t: &Table, local: bool) -> Source {
    let ip = ip.to_canonical();
    let mut s = Source {
        ip,
        link: None,
        mac: None,
        ambiguous: false,
        local,
        origin: Verdict::Unproven,
    };
    if local {
        return s;
    }
    s.link = match ingress {
        Some(l) => Some(l),
        None => match route_link(t, ip) {
            Ok(l) => l.or_else(|| t.routed_into(ip)),
            Err(()) => {
                s.ambiguous = true;
                return s;
            }
        },
    };
    s.mac = s.link.and_then(|l| nb.mac_on(l, &ip));
    s
}

/// A profile the assignment gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pick<'a> {
    pub profile: &'a str,
    pub selected: Selected,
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

/// The network `s` is on.
fn network(c: &Compiled, s: &Source) -> Result<u16, Refusal> {
    if let Some((i, ranges)) = s.link.and_then(|l| c.tunnels.get(&l)) {
        let own = ranges.iter().any(|r| r.contains(&s.ip));
        return own.then_some(*i).ok_or(Refusal::UnknownNetwork);
    }
    if let Some(l) = s.link
        && let Some(nets) = c.links.get(&l).filter(|v| !v.is_empty())
    {
        match longest_prefix(nets, s.ip) {
            Ok(Some(i)) => return Ok(i),
            Err(()) => return Err(Refusal::UnknownNetwork),
            Ok(None) => {}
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
    // No network on the link: an on-link device here is on no network.
    if s.mac.is_some() {
        return Err(Refusal::UnknownNetwork);
    }
    // A LAN address arriving where its network isn't: a client the table hasn't placed yet.
    if c.lan.iter().any(|(n, _)| n.contains(&s.ip)) {
        return Err(Refusal::UnresolvedIdentity);
    }
    Err(Refusal::UnknownNetwork)
}

/// The profile the assignment gives `s` (named: the profile in the DoH path or DoT name).
/// Nothing allocated.
pub fn select<'a>(c: &Compiled, a: &'a Assignment, s: &Source, named: Option<&str>) -> Selection<'a> {
    if s.local {
        // The gateway's own query gets the gateway's row; nothing else local gets anything.
        let who = match s.origin {
            Verdict::Gateway => a
                .gateway()
                .map_or(Who::Refused(Refusal::GatewayUnverified), Who::Device),
            Verdict::Shared => Who::Refused(Refusal::SharedResolver),
            Verdict::Unproven => Who::Refused(Refusal::GatewayUnverified),
        };
        return Selection {
            network: None,
            result: rights(a, who)
                .choose(named)
                .map(|(profile, selected)| Pick { profile, selected }),
        };
    }
    if s.ambiguous {
        return Selection {
            network: None,
            result: Err(Refusal::UnresolvedIdentity),
        };
    }
    let net = network(c, s);
    let device = s
        .mac
        .and_then(|m| c.devices.get(&m))
        .and_then(|&i| a.devices.get(i as usize));
    let client = s
        .mac
        .and_then(|m| c.clients.get(&m))
        .and_then(|&i| a.clients.get(i as usize));
    // Infrastructure first: a UniFi device by its tags alone, on whatever network. The gateway's
    // MAC proves nothing (a resolver there forwards any client's query, a NAT hides many): its
    // row needs a verified origin, which nothing here gives.
    let (network, who) = match (device, net) {
        (Some(d), net) if d.is_gateway => (net.ok(), Who::Refused(Refusal::GatewayUnverified)),
        (Some(d), net) => (net.ok(), Who::Device(d)),
        (None, Err(r)) => (None, Who::Refused(r)),
        (None, Ok(i)) => match a.networks.get(usize::from(i)) {
            Some(n) => (
                Some(i),
                Who::Client {
                    network: n,
                    groups: client,
                    routed: s.mac.is_none(),
                },
            ),
            None => (None, Who::Refused(Refusal::UnknownNetwork)),
        },
    };
    Selection {
        network,
        result: rights(a, who)
            .choose(named)
            .map(|(profile, selected)| Pick { profile, selected }),
    }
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
        let compiled = Arc::new(Compiled::on_links(a, t));
        self.0.store(Some(Arc::new(Entry {
            assignment: Arc::clone(a),
            table: Arc::clone(t),
            compiled: Arc::clone(&compiled),
        })));
        compiled
    }
}

/// The source of a query from `ip` (arrived on `ingress`) under one interface snapshot, with the
/// device it is: its verified MAC, else its address.
fn identity_in(
    edge: &Edge,
    snap: &super::interfaces::Snapshot,
    ip: IpAddr,
    ingress: Option<u32>,
) -> (Source, Device, DeviceKey) {
    let ip = ip.to_canonical();
    // A stale table still knows the edge's own addresses: they stay local.
    let table = snap.last_table();
    let local = snap.is_own_on(ip, ingress);
    let s = identify(ip, ingress, &edge.neighbours.snapshot(), table, local);
    let device = Device { ip, mac: s.mac };
    let key = s.mac.map_or(DeviceKey::Addr(ip), DeviceKey::Mac);
    (s, device, key)
}

/// The device a source is: its MAC verified on its link, else its address.
/// `ingress`: the transport's ([`Inbound::ingress`](super::pipeline::Inbound), or
/// [`peer_ingress`] for a stream).
pub fn identity(edge: &Edge, ip: IpAddr, ingress: Option<u32>) -> (Source, Device, DeviceKey) {
    identity_in(edge, &edge.dns.interfaces.snapshot(), ip, ingress)
}

/// A query's source and choice, with what its record says of them.
pub struct Resolved {
    pub device: Device,
    pub key: DeviceKey,
    pub choice: Choice,
    pub selected: Option<Selected>,
    pub refusal: Option<Refusal>,
    /// The assignment in use (none when it is missing or its lease can't grant).
    pub held: Option<Arc<Held>>,
    /// The query is the gateway's own, proven, and got its profile: its answers never enter
    /// client firewall sets.
    pub gateway: bool,
    /// The ingress link index resolved for the source, when known.
    pub link: Option<u32>,
    network: Option<u16>,
}

impl Resolved {
    /// The link to resolve the source on: it is an address of that link's network, refused only
    /// because the neighbour table has no MAC for it there.
    pub fn unresolved_on(&self) -> Option<u32> {
        (self.refusal == Some(Refusal::UnresolvedIdentity)
            && self.device.mac.is_none()
            && self.network.is_some())
        .then_some(self.link)?
    }

    /// The network's id.
    pub fn network(&self) -> Option<&str> {
        let a = &self.held.as_ref()?.assignment;
        Some(a.networks.get(usize::from(self.network?))?.id.as_str())
    }

    /// The addresses the client reaches this edge at: its network's gateway addresses, or the one
    /// its query came to (`local`) where that network's gateway is elsewhere (site-to-site).
    pub fn edge_ips(&self, edge: &Edge, local: Option<SocketAddr>) -> Vec<IpAddr> {
        // A link-local address means nothing without its link.
        let usable = |ip: &IpAddr| {
            !picket_api::is_unspecified(*ip) && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        };
        let snap = edge.dns.interfaces.snapshot();
        let network = self
            .held
            .as_ref()
            .and_then(|h| h.assignment.networks.get(usize::from(self.network?)));
        let mut ips: Vec<IpAddr> = network
            .into_iter()
            .flat_map(|n| n.subnets.iter().filter_map(|s| subnet(s)))
            .map(|(gw, _)| gw)
            .filter(|gw| usable(gw) && snap.is_own(*gw))
            .collect();
        if ips.is_empty() {
            ips.extend(local.map(|l| l.ip().to_canonical()).filter(usable));
        }
        ips
    }

    /// The assignment's id.
    pub fn assignment(&self) -> Option<&str> {
        self.held.as_ref().map(|h| h.lease.id.as_str())
    }
}

/// Choose under the config captured for this query. A live request carries
/// an origin verdict (unproven for ordinary clients). Explanations and re-checks of a temporary
/// allow's policy carry none and have no side effects. They judge by the last interface table
/// read: a failed read grants no query, but doesn't end what was allowed either.
pub fn resolve_arrived(
    edge: &Edge,
    rt: &DnsRuntime,
    config: Option<&str>,
    ip: IpAddr,
    ingress: Option<u32>,
    named: Option<&str>,
    origin: Option<Verdict>,
) -> Resolved {
    let ifs = edge.dns.interfaces.snapshot();
    resolve_arrived_with_slot(edge, &ifs, None, rt, config, ip, ingress, named, origin)
}

/// Like [`resolve_arrived`], reading the assignment from `active`'s config-local slot so a
/// query or policy check captured against `active` cannot observe a newer config's assignment.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors resolve_arrived with the captured ActiveState for snapshot-consistent assignment lookup"
)]
pub fn resolve_arrived_in(
    edge: &Edge,
    active: &crate::edge::ActiveState,
    rt: &DnsRuntime,
    config: Option<&str>,
    ip: IpAddr,
    ingress: Option<u32>,
    named: Option<&str>,
    origin: Option<Verdict>,
) -> Resolved {
    resolve_arrived_with_slot(
        edge,
        &edge.dns.interfaces.snapshot(),
        active.assignment.as_deref(),
        rt,
        config,
        ip,
        ingress,
        named,
        origin,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared implementation for resolve_arrived and resolve_arrived_in"
)]
fn resolve_arrived_with_slot(
    edge: &Edge,
    snap: &Snapshot,
    slot: Option<&crate::assignment::Slot>,
    rt: &DnsRuntime,
    config: Option<&str>,
    ip: IpAddr,
    ingress: Option<u32>,
    named: Option<&str>,
    origin: Option<Verdict>,
) -> Resolved {
    let (mut s, device, key) = identity_in(edge, snap, ip, ingress);
    if s.local {
        s.origin = origin.unwrap_or(Verdict::Unproven);
    }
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
        gateway: false,
        link: s.link,
        network: None,
    };
    let generation = rt.config.unifi.generation();
    let held = match edge.assignment.checked_in(
        slot,
        generation,
        config,
        edge.clock.synced(),
        crate::assignment::Now::read(),
    ) {
        Ok(h) => h,
        Err((why, evidence)) => {
            let expired = why == refusal::EXPIRED;
            out.refusal = Some(if expired {
                Refusal::AssignmentExpired
            } else {
                Refusal::AssignmentMissing
            });
            // The record names the assignment whose lease ended (never another controller generation's).
            out.held = evidence;
            return out;
        }
    };
    let Some(table) = snap
        .fresh_table()
        .or_else(|| origin.is_none().then(|| snap.last_table()))
    else {
        edge.dns.interfaces.ask_refresh();
        out.refusal = Some(Refusal::UnknownNetwork);
        out.held = Some(held);
        return out;
    };
    let c = edge.dns.assigned.get(&held.assignment, table);
    let a = &held.assignment;
    let resolved = named.map(|label| rt.profile_by_dns_name(label).unwrap_or(""));
    let sel = select(&c, a, &s, resolved);
    out.network = sel.network;
    // Only a proven local sender can use the gateway's stable identity.
    if s.local
        && s.origin == Verdict::Gateway
        && let Some(mac) = a.gateway().and_then(|d| parse_mac(&d.mac))
    {
        out.device.mac = Some(mac);
        out.key = DeviceKey::Mac(mac);
    }
    match sel.result {
        Ok(p) => {
            out.gateway = s.local && s.origin == Verdict::Gateway;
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
            match r {
                _ if origin.is_none() => {}
                // Not verified yet: the tables are asked to look again (rate-limited there).
                Refusal::UnresolvedIdentity if !s.local => {
                    edge.neighbours.nudge();
                    if s.link.is_none_or(|l| !table.names.contains_key(&l)) {
                        edge.dns.interfaces.ask_refresh();
                    }
                }
                Refusal::GroupConflict | Refusal::TagConflict => {
                    if let Some(m) = out.device.mac {
                        raise_conflict(edge, &c, &held, r, &m);
                    }
                }
                // A newer interface read (new or renumbered VLAN) or controller read may place it:
                // both triggers are rate-limited by their workers.
                Refusal::UnknownNetwork => {
                    if !s.local {
                        edge.dns.interfaces.ask_refresh();
                    }
                    edge.controller.note_unresolved(refused_key(r, &out.key));
                }
                Refusal::PendingAdoption | Refusal::AdoptionUnknown => {
                    edge.controller.note_unresolved(refused_key(r, &out.key));
                }
                _ => {}
            }
        }
    }
    out.held = Some(held);
    out
}

/// What the controller worker tells refused sources apart by: the source and the reason, hashed
/// (nothing allocated).
fn refused_key(r: Refusal, key: &DeviceKey) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut h = std::hash::DefaultHasher::new();
    r.hash(&mut h);
    key.hash(&mut h);
    h.finish()
}

/// Raises `unifi_assignment_conflict` for `m` once (the key is built on the stack: a device
/// in conflict asks again and again). The conflict is site-wide per device/assignment rather than
/// scoped to whichever network happened to carry the first query.
fn raise_conflict(edge: &Edge, c: &Compiled, held: &Held, r: Refusal, m: &Mac) {
    let tag = r == Refusal::TagConflict;
    let key = ConflictKey::new(tag, m);
    if edge
        .conditions
        .is_set(UNIFI_ASSIGNMENT_CONFLICT, Some(key.as_str()))
    {
        return;
    }
    let a = &held.assignment;
    let profiles = if tag {
        c.devices
            .get(m)
            .and_then(|&i| a.devices.get(i as usize))
            .map(|d| d.profiles.clone())
    } else {
        c.clients
            .get(m)
            .and_then(|&i| a.clients.get(i as usize))
            .map(|c| c.profiles.clone())
    };
    edge.conditions.set(
        UNIFI_ASSIGNMENT_CONFLICT,
        Some(key.as_str()),
        Some(conflict_detail(&held.lease.id, &profiles.unwrap_or_default())),
    );
}

/// Most profiles a conflict names. Every heartbeat carries the conflicts of hundreds of devices, and
/// core takes only so much of one.
const MAX_CONFLICT_PROFILES: usize = 16;

fn conflict_detail(assignment: &str, profiles: &[String]) -> serde_json::Value {
    let named = &profiles[..profiles.len().min(MAX_CONFLICT_PROFILES)];
    serde_json::json!({"assignment": assignment, "profiles": named, "profile_count": profiles.len()})
}

/// `group:<mac>` or `tag:<mac>`, on the stack.
struct ConflictKey {
    buf: [u8; 23],
    len: usize,
}

impl ConflictKey {
    fn new(tag: bool, m: &Mac) -> Self {
        let prefix: &[u8] = if tag { b"tag:" } else { b"group:" };
        let mut buf = [0u8; 23];
        let mac = MacText::new(m);
        let len = prefix.len() + mac.0.len();
        buf[..prefix.len()].copy_from_slice(prefix);
        buf[prefix.len()..len].copy_from_slice(&mac.0);
        Self { buf, len }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// Clears the conflicts the assignment usable now no longer has: a client in at most one
/// `Picket:Default:` group, a device with at most one such tag, and all of them when none is usable.
pub fn sweep_conflicts(edge: &Edge, usable: Option<&Assignment>) {
    for c in edge.conditions.snapshot() {
        if c.kind != UNIFI_ASSIGNMENT_CONFLICT {
            continue;
        }
        let Some(key) = c.key.as_deref() else { continue };
        let still = usable.is_some_and(|a| match key.split_once(':') {
            Some(("group", mac)) => a.client(mac).is_some_and(|x| x.profiles.len() > 1),
            Some(("tag", mac)) => a
                .device(mac)
                .is_some_and(|x| x.adoption == Adoption::Adopted && x.profiles.len() > 1),
            _ => false,
        });
        if !still {
            edge.conditions.clear(UNIFI_ASSIGNMENT_CONFLICT, Some(key));
        }
    }
}

/// The profile a device gets without a name in its request, under `active`'s config and assignment
/// slot and the interface read `ifs`: for a temporary allow's governing profiles. Only a MAC
/// verified at `ip` on its link (`link`, the one its neighbour entry is on; else the route back's)
/// counts (an address alone never carries an allow); `None` when it isn't, or the choice refuses.
pub fn ordinary_profile_in(
    edge: &Edge,
    active: &crate::edge::ActiveState,
    ifs: &Snapshot,
    rt: &DnsRuntime,
    ip: IpAddr,
    link: Option<u32>,
    mac: Mac,
) -> Option<Arc<str>> {
    let r = resolve_arrived_with_slot(
        edge,
        ifs,
        active.assignment.as_deref(),
        rt,
        active.config_version.as_deref(),
        ip,
        link,
        None,
        None,
    );
    if r.device.mac != Some(mac) {
        return None;
    }
    match r.choice {
        Choice::Profile(p) => Some(p),
        _ => None,
    }
}

/// Whether the device `mac`, verified at `ip` (on `link`, as [`ordinary_profile_in`]), may use
/// `profile` under `active`'s config and assignment slot and the interface read `ifs`: as its
/// ordinary profile or by naming it. A temporary allow made under a profile the assignment no
/// longer authorises for the device ends (#729).
#[expect(
    clippy::too_many_arguments,
    reason = "one device's right judged against one captured state and interface read"
)]
pub fn authorised_in(
    edge: &Edge,
    active: &crate::edge::ActiveState,
    ifs: &Snapshot,
    rt: &DnsRuntime,
    ip: IpAddr,
    link: Option<u32>,
    mac: Mac,
    profile: &str,
) -> bool {
    let ok = |named| {
        let r = resolve_arrived_with_slot(
            edge,
            ifs,
            active.assignment.as_deref(),
            rt,
            active.config_version.as_deref(),
            ip,
            link,
            named,
            None,
        );
        r.device.mac == Some(mac) && matches!(&r.choice, Choice::Profile(p) if &**p == profile)
    };
    let dns_name = rt.profile(profile).map(|p| p.dns_name.as_ref());
    ok(None) || dns_name.is_some_and(|n| ok(Some(n)))
}

/// A subnet the assignment lists.
struct Listed {
    /// Its network's index.
    network: usize,
    gateway: IpAddr,
    net: IpNet,
    /// The link that has its gateway, unless several do.
    link: Option<u32>,
}

/// The subnets that would place `ip`, an address on a link whose networks don't, each with its
/// gateway if it is listed: another listed subnet of a network the device `has` an address on, or
/// the /64 of a delegated prefix. `None` when neither can still come.
fn late_nets(
    ip: IpAddr,
    listed: &[Listed],
    seen: &SeenAddrs,
    table: &Table,
    has: impl Fn(usize) -> bool,
) -> Option<Vec<LateNet>> {
    let fits: Vec<&Listed> = listed.iter().filter(|l| l.net.contains(&ip)).collect();
    if let Some(first) = fits.first() {
        let late = |l: &&Listed| l.network == first.network && l.link.is_none() && !seen.contains(&l.gateway);
        return (has(first.network) && fits.iter().all(late))
            .then(|| fits.iter().map(|l| (Some(l.gateway), l.net)).collect());
    }
    // Global unicast (2000::/3), as a delegated prefix is, and no part of its /64 connected anywhere.
    let global = matches!(ip, IpAddr::V6(v6) if (0x2000..=0x3fff).contains(&v6.segments()[0]));
    let prefix = IpNet::new(ip, 64).ok().filter(|_| global)?.trunc();
    let connected = |n: &IpNet| n.contains(&ip) || prefix.contains(&n.addr());
    (!table.nets.iter().any(|(n, _)| connected(n))).then(|| vec![(None, prefix)])
}

/// A subnet to judge as if it were there, with its gateway if it is listed.
type LateNet = (Option<IpAddr>, IpNet);

/// On `link`, which has a network's gateway: the device's addresses `here` that no network there
/// holds, each with the subnets that would place it ([`late_nets`]). `None` when one can't be placed,
/// or none is placed now.
fn late_on_link(
    compiled: &Compiled,
    listed: &[Listed],
    seen: &SeenAddrs,
    table: &Table,
    link: u32,
    here: &[IpAddr],
) -> Option<Vec<(IpAddr, Vec<LateNet>)>> {
    let on = |ip: IpAddr| {
        let source = Source {
            ip,
            link: Some(link),
            mac: None,
            ambiguous: false,
            local: false,
            origin: Verdict::Unproven,
        };
        network(compiled, &source).ok().map(usize::from)
    };
    let (placed, rest): (Vec<IpAddr>, Vec<IpAddr>) = here.iter().partition(|ip| on(**ip).is_some());
    if placed.is_empty() {
        return None;
    }
    let has = |n| placed.iter().any(|ip| on(*ip) == Some(n));
    rest.into_iter()
        .map(|ip| Some((ip, late_nets(ip, listed, seen, table, has)?)))
        .collect()
}

/// On `link`, which has no network's gateway: the subnets of the one network awaited there, or `None`
/// when nothing tells which, or it is gone. `here` and `was` as for [`with_awaited_networks`].
fn first_on_link(
    a: &Assignment,
    seen: &SeenAddrs,
    table: &Table,
    link: u32,
    here: &[IpAddr],
    was: &[IpAddr],
) -> Option<Vec<LateNet>> {
    let addressed = |&(n, on): &(IpNet, u32)| on == link && !is_link_local(n.addr());
    if table.nets.iter().any(addressed) {
        return None;
    }
    // Each network holding one of `ips`, as its subnets that do.
    let homes = |ips: &[IpAddr]| -> Vec<Vec<(IpAddr, IpNet)>> {
        a.networks
            .iter()
            .filter(|n| !n.routed)
            .map(|n| {
                n.subnets
                    .iter()
                    .filter_map(|s| subnet(s))
                    .filter(|(_, net)| ips.iter().any(|ip| net.contains(ip)))
                    .collect::<Vec<_>>()
            })
            .filter(|nets| !nets.is_empty())
            .collect()
    };
    let mut home = homes(here);
    if home.is_empty() && here.iter().all(|&ip| is_link_local(ip)) {
        home = homes(was);
    }
    let [nets] = &home[..] else { return None };
    if nets.iter().any(|(gw, _)| seen.contains(gw)) {
        return None;
    }
    // A delegated prefix comes with the network, one /64 a link.
    let prefixes = here
        .iter()
        .filter(|ip| ip.is_ipv6())
        .filter_map(|&ip| Some((None, IpNet::new(ip, 64).ok()?.trunc())));
    Some(
        nets.iter()
            .map(|&(gw, net)| (Some(gw), net))
            .chain(prefixes)
            .collect(),
    )
}

/// `ifs` as it will be once the networks a device is on have their gateway address, or `None`
/// when none is awaited. `owned` is the device's addresses with their links; `was` those its allow
/// was made at, which name the network while only link-local ones are known.
///
/// A network is awaited on a link that has no address yet (a link-local one names no network), and
/// only while its gateway was in no table read so far: one that was is gone, not late. Where the
/// addresses fit several networks (overlapping subnets), nothing tells which one is awaited. One
/// link that has no network's gateway and awaits none gives `None` for all: the others alone can't
/// say what the device may use.
///
/// On a link that has a network's gateway, while another address of the device is on a network there,
/// a subnet can be awaited (#1935): a listed one of a network on the link, its gateway in no table
/// yet, or the delegated prefix of an address in no connected or listed subnet. The addresses that
/// await theirs come second.
pub(crate) fn with_awaited_networks(
    edge: &Edge,
    ifs: &Snapshot,
    seen: &SeenAddrs,
    a: &Arc<Assignment>,
    owned: &[(IpAddr, Option<u32>)],
    was: &[IpAddr],
) -> Option<(Snapshot, Vec<IpAddr>)> {
    let table = ifs.last_table();
    let mut links: Vec<u32> = owned.iter().filter_map(|&(_, l)| l).collect();
    links.sort_unstable();
    links.dedup();
    let listed: Vec<Listed> = (0..)
        .zip(a.networks.iter())
        .flat_map(|(i, n)| n.subnets.iter().filter_map(|s| subnet(s)).map(move |s| (i, s)))
        .map(|(network, (gateway, net))| Listed {
            network,
            gateway,
            net,
            link: table
                .addrs
                .get(&gateway)
                .filter(|_| !table.shared.contains(&gateway))
                .copied(),
        })
        .collect();
    let mut awaited: Vec<(LateNet, u32)> = Vec::new();
    let mut late: Vec<IpAddr> = Vec::new();
    for link in links {
        let here: Vec<IpAddr> = owned
            .iter()
            .filter(|&&(_, l)| l == Some(link))
            .map(|&(ip, _)| ip)
            .collect();
        if listed.iter().any(|l| l.link == Some(link)) {
            let compiled = edge.dns.assigned.get(a, table);
            for (ip, nets) in late_on_link(&compiled, &listed, seen, table, link, &here)? {
                late.push(ip);
                awaited.extend(nets.into_iter().map(|n| (n, link)));
            }
        } else {
            let nets = first_on_link(a, seen, table, link, &here, was)?;
            awaited.extend(nets.into_iter().map(|n| (n, link)));
        }
    }
    // An address is stored without its link, so one held on another too can't wait.
    let on_two_links = |ip: &IpAddr| owned.iter().filter(|(x, _)| x == ip).count() > 1;
    if awaited.is_empty() || late.iter().any(on_two_links) {
        return None;
    }
    let mut next = Table::clone(table);
    for ((gw, net), link) in awaited {
        next.addrs.extend(gw.map(|gw| (gw, link)));
        next.nets.push((net, link));
    }
    Some((ifs.with_table(next), late))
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
    use super::super::interfaces::Route;
    use super::*;
    use crate::neighbours::{Change, Neighbours, format_mac};
    use picket_api::unifi::{ClientAssignment, DeviceAssignment, NetworkAssignment};

    const LAN: u32 = 10;
    const IOT: u32 = 20;
    const VPN: u32 = 30;
    const VTI: u32 = 64;
    const WAN: u32 = 2;

    fn mac(n: u8) -> Mac {
        [0x02, 0, 0, 0, 0, n]
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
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
            ipv6_pd: false,
            profile: profile.map(Into::into),
            additional: additional.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// An IPsec site's network on `interface`.
    fn site(id: &str, interface: &str, remote: &[&str], profile: &str) -> NetworkAssignment {
        NetworkAssignment {
            tunnel: Some(Tunnel {
                interface: interface.into(),
                remote: remote.iter().map(|s| s.to_string()).collect(),
            }),
            ..net(id, &[], Some(profile), &[], true)
        }
    }

    fn client(m: Mac, profiles: &[&str]) -> ClientAssignment {
        ClientAssignment {
            mac: format_mac(&m),
            profiles: profiles.iter().map(|s| s.to_string()).collect(),
            allowed: vec![],
        }
    }

    fn device(m: Mac, adoption: Adoption, profiles: &[&str]) -> DeviceAssignment {
        DeviceAssignment {
            mac: format_mac(&m),
            adoption,
            is_gateway: false,
            profiles: profiles.iter().map(|s| s.to_string()).collect(),
            allowed: vec![],
        }
    }

    /// Networks: lan (profile `home`, additional `adults`), iot (blocked), vpn routed (profile
    /// `vpn`) and an IPsec site with two networks (profile `remote`). Device 15 is the gateway.
    fn assignment() -> Assignment {
        Assignment {
            site: "s1".into(),
            generation: "g1".into(),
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
                site("s2s", "if64", &["10.50.0.0/16", "203.0.114.0/24"], "remote"),
            ],
            clients: vec![
                client(mac(1), &["kids"]),
                client(mac(2), &["home", "kids"]),
                client(mac(3), &["adults", "kids"]),
            ],
            devices: vec![
                device(mac(10), Adoption::Adopted, &["infra"]),
                device(mac(11), Adoption::Adopted, &["infra", "home"]),
                device(mac(12), Adoption::Adopted, &[]),
                device(mac(13), Adoption::Pending, &["infra"]),
                device(mac(14), Adoption::Unknown, &["infra"]),
                DeviceAssignment {
                    is_gateway: true,
                    ..device(mac(15), Adoption::Adopted, &["infra"])
                },
            ],
        }
    }

    fn route(net: &str, link: Option<u32>) -> Route {
        Route {
            net: net.parse().unwrap(),
            link,
            metric: 30,
        }
    }

    /// The edge's interfaces: the gateway addresses of lan, iot and vpn, a WAN address, and the site's
    /// tunnel with its routes.
    fn table() -> Table {
        let mut t = Table::default();
        for (a, l) in [
            ("192.168.1.1/24", LAN),
            ("fd00:1::1/64", LAN),
            ("fe80::1/64", LAN),
            ("192.168.20.1/24", IOT),
            ("fe80::1/64", IOT),
            ("192.168.30.1/24", VPN),
            ("203.0.113.2/24", WAN),
        ] {
            let n: IpNet = a.parse().unwrap();
            t.addrs.insert(n.addr(), l);
            t.nets.push((n, l));
            t.names.insert(l, format!("if{l}").into());
        }
        t.names.insert(VTI, "if64".into());
        for r in ["10.50.0.0/16", "203.0.114.0/24"] {
            t.routes.push(route(r, Some(VTI)));
        }
        t
    }

    fn compiled(a: &Assignment) -> Compiled {
        Compiled::on_links(a, &table())
    }

    /// A datagram from `ip` on `link` whose neighbour entry there is `m`.
    fn on(link: u32, ip: &str, m: Option<Mac>) -> Source {
        Source {
            ip: ip.parse().unwrap(),
            link: Some(link),
            mac: m,
            ambiguous: false,
            local: false,
            origin: Verdict::Unproven,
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
        // Without a group of Picket's: the network's profile, or refused on a blocked network.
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
            Err(Refusal::GroupConflict),
            "though one of them is the network's"
        );
        assert_eq!(
            sel(&a, on(LAN, "192.168.1.53", Some(mac(3))), None),
            Err(Refusal::GroupConflict)
        );
        assert_eq!(
            sel(&a, on(IOT, "192.168.20.52", Some(mac(2))), None),
            Err(Refusal::GroupConflict),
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
            Err(Refusal::NetworkUnassigned)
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
        assert_eq!(
            sel(&a, dev(mac(11)), Some("infra")),
            Ok(("infra", Selected::NamedTag))
        );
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
    }

    /// A query whose link-layer source is the gateway (a resolver there forwarding a LAN
    /// client's query, a shared NAT) gets nothing: not its tag profile, not a network's.
    #[test]
    fn the_gateways_mac_gets_no_privilege() {
        let a = assignment();
        for (link, src) in [
            (LAN, "192.168.1.254"),
            (IOT, "192.168.20.254"),
            (WAN, "203.0.113.1"),
        ] {
            for named in [None, Some("infra"), Some("home")] {
                assert_eq!(
                    sel(&a, on(link, src, Some(mac(15))), named),
                    Err(Refusal::GatewayUnverified),
                    "{src} {named:?}"
                );
            }
        }
    }

    #[test]
    fn unknown_sources_are_refused_before_any_permission() {
        let a = assignment();
        let t = table();
        let nb = NeighbourMap::default();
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
        // An ambiguous source, a loopback or own address: never resolved.
        let mut s = on(LAN, "192.168.1.81", Some(mac(1)));
        s.ambiguous = true;
        assert_eq!(sel(&a, s, None), Err(Refusal::UnresolvedIdentity));
        let lo = identify(ip("127.0.0.1"), Some(1), &nb, &t, true);
        assert_eq!(sel(&a, lo, None), Err(Refusal::GatewayUnverified));
        let own = identify(ip("192.168.1.1"), Some(LAN), &nb, &t, true);
        assert_eq!(
            sel(&a, own, Some("infra")),
            Err(Refusal::GatewayUnverified),
            "an unproven local sender never gets the gateway's tag"
        );
        // Two networks claiming one subnet on one link: neither is chosen.
        let mut b = assignment();
        b.networks
            .push(net("lan-b", &["192.168.1.1/24"], Some("kids"), &[], false));
        assert_eq!(
            sel(&b, on(LAN, "192.168.1.82", Some(mac(60))), None),
            Err(Refusal::UnknownNetwork)
        );
        // The more specific subnet still decides.
        b.networks[4].subnets = vec!["192.168.1.1/25".into()];
        assert_eq!(
            sel(&b, on(LAN, "192.168.1.82", Some(mac(60))), None),
            Ok(("kids", Selected::NetworkProfile))
        );
    }

    /// A routed client (no link-layer identity) is placed only where the edge can trust the
    /// route: on its network's own link, or, for a site-to-site subnet, by a stream's route
    /// back. A datagram's source address alone never places it.
    #[test]
    fn routed_clients_need_a_trusted_route() {
        let a = assignment();
        let t = table();
        let nb = NeighbourMap::default();
        // A VPN client on the VPN link (no neighbour entries on a tunnel), over UDP or a stream.
        assert_eq!(
            sel(&a, on(VPN, "192.168.30.5", None), None),
            Ok(("vpn", Selected::RoutedNetwork))
        );
        let s = identify(ip("192.168.30.5"), None, &nb, &t, false);
        assert_eq!(s.link, Some(VPN));
        assert_eq!(sel(&a, s, None), Ok(("vpn", Selected::RoutedNetwork)));
        // The VPN's addresses spoofed in datagrams from the WAN or a LAN: refused.
        assert_eq!(
            sel(&a, on(WAN, "192.168.30.5", None), None),
            Err(Refusal::UnknownNetwork)
        );
        assert_eq!(
            sel(&a, on(LAN, "192.168.30.5", None), None),
            Err(Refusal::UnknownNetwork)
        );
        // A site's device through its tunnel, over UDP or a stream, whose answers go there.
        for addr in ["10.50.3.4", "203.0.114.9"] {
            let s = identify(ip(addr), None, &nb, &t, false);
            assert_eq!(s.link, Some(VTI));
            for s in [s, on(VTI, addr, None)] {
                assert_eq!(sel(&a, s, None), Ok(("remote", Selected::RoutedNetwork)));
            }
        }
        // The tunnel's address can be forged in a datagram: refused on every other link.
        for link in [WAN, LAN, VPN] {
            assert_eq!(
                sel(&a, on(link, "10.50.3.4", None), None),
                Err(Refusal::UnknownNetwork),
                "{link}"
            );
        }
        // A LAN address without its neighbour entry yet, over a stream: pending verification.
        let s = identify(ip("192.168.1.90"), None, &nb, &t, false);
        assert_eq!(s.link, Some(LAN));
        assert_eq!(sel(&a, s, None), Err(Refusal::UnresolvedIdentity));
        // Named on a routed network: the network's permissions.
        assert_eq!(
            sel(&a, on(VPN, "192.168.30.5", None), Some("vpn")),
            Ok(("vpn", Selected::NamedNetwork))
        );
        // Out of the tunnel only its own ranges: no LAN's, VPN's or link-local address, nor any other.
        for addr in [
            "192.168.1.50",
            "192.168.30.5",
            "169.254.3.4",
            "fe80::4",
            "8.8.8.8",
        ] {
            assert_eq!(
                sel(&a, on(VTI, addr, None), None),
                Err(Refusal::UnknownNetwork),
                "{addr}"
            );
        }
    }

    /// Whatever isn't sure about an IPsec site's tunnel refuses its DNS, over UDP and streams, and leaves the
    /// other networks as they are.
    #[test]
    fn a_site_is_placed_only_while_its_tunnel_is_unmistakable() {
        let judge = |a: &Assignment, t: &Table| {
            let c = Compiled::on_links(a, t);
            let pick = |s: Source| select(&c, a, &s, None).result.map(|p| p.profile.to_owned());
            let lan = pick(on(LAN, "192.168.1.50", Some(mac(50))));
            assert_eq!(lan.as_deref(), Ok("home"));
            let stream = pick(identify(
                ip("10.50.3.4"),
                None,
                &NeighbourMap::default(),
                t,
                false,
            ));
            [pick(on(VTI, "10.50.3.4", None)), stream].map(|r| r.is_ok())
        };
        let (a, t) = (assignment(), table());
        assert_eq!(judge(&a, &t), [true, true]);
        // The route is gone, as when the tunnel is down: a stream's answers go elsewhere.
        let mut no_route = t.clone();
        no_route.routes.clear();
        assert_eq!(judge(&a, &no_route), [true, false]);
        // A better one goes elsewhere: through a LAN's router, or to a network behind a WireGuard peer.
        for link in [None, Some(VPN)] {
            let mut better = t.clone();
            better.routes.push(route("10.50.3.0/24", link));
            assert_eq!(judge(&a, &better), [true, false], "{link:?}");
        }
        // The interface is gone, or came back with another number and isn't read again yet.
        let mut gone = t.clone();
        gone.names.remove(&VTI);
        gone.names.insert(VTI + 1, "if64".into());
        gone.routes.clear();
        assert_eq!(judge(&a, &gone), [false, false]);
        // Its name went to another VPN, and the read of UniFi is new.
        let mut other = a.clone();
        other.networks[3] = site("b", "if64", &["10.60.0.0/16"], "other");
        assert_eq!(judge(&other, &t), [false, false]);
        // Overlaps, wider and narrower: a LAN here, an unknown connected network, another VPN's.
        let with = |more: NetworkAssignment| {
            let mut a = a.clone();
            a.networks.push(more);
            a
        };
        let lan = net("lab", &["10.50.9.1/24"], Some("home"), &[], false);
        for a in [
            with(lan),
            with(net("wg", &["10.48.0.1/12"], Some("other"), &[], true)),
            with(site("c", "if65", &["10.50.3.0/24"], "other")),
            with(site("d", "if64", &["10.70.0.0/16"], "other")),
        ] {
            assert_eq!(judge(&a, &t), [false, false], "{:?}", a.networks.last());
        }
        let mut connected = t.clone();
        connected.nets.push(("10.50.200.0/24".parse().unwrap(), WAN));
        assert_eq!(judge(&a, &connected), [false, false]);
    }

    /// Whichever of a VPN's and a LAN's profile is the stricter: a device of one that sends with an address
    /// of the other gets neither's. In a datagram the link tells; a stream's answer goes to the address's own
    /// link, so only a device there completes the handshake, over plain TCP, DoT and DoH alike.
    #[test]
    fn neither_a_lan_nor_a_vpn_device_gets_the_others_profile() {
        let (peer, site, lan) = ("192.168.30.5", "10.50.3.4", "192.168.1.50");
        let nb = Neighbours::new();
        nb.apply_on(&[(
            Change::Upsert {
                ip: ip(lan),
                mac: mac(50),
            },
            LAN,
        )]);
        let (nb, t) = (nb.snapshot(), table());
        for (of_vpn, of_lan) in [("strict", "loose"), ("loose", "strict")] {
            let mut a = assignment();
            a.networks[0].profile = Some(of_lan.into());
            a.networks[2].profile = Some(of_vpn.into());
            a.networks[3].profile = Some(of_vpn.into());
            // UDP, with and without a neighbour entry for the forged address.
            for m in [None, Some(mac(50)), Some(mac(1))] {
                let forged = [
                    (LAN, peer),
                    (WAN, peer),
                    (VTI, peer),
                    (LAN, site),
                    (WAN, site),
                    (VPN, site),
                ];
                for (link, forged) in forged.into_iter().chain([(VPN, lan), (VTI, lan)]) {
                    let got = sel(&a, on(link, forged, m), None);
                    assert_eq!(got, Err(Refusal::UnknownNetwork), "{forged} on {link}");
                }
            }
            let got = |s: Source, named| sel(&a, s, named).map(|(p, _)| p);
            assert_eq!(got(on(VPN, peer, None), None), Ok(of_vpn));
            assert_eq!(got(on(LAN, lan, Some(mac(50))), None), Ok(of_lan));
            // Streams.
            for (addr, link, own, other) in [
                (peer, VPN, of_vpn, of_lan),
                (site, VTI, of_vpn, of_lan),
                (lan, LAN, of_lan, of_vpn),
            ] {
                let s = identify(ip(addr), None, &nb, &t, false);
                assert_eq!(s.link, Some(link));
                assert_eq!(got(s, None), Ok(own));
                assert_eq!(got(s, Some(own)), Ok(own));
                assert_eq!(got(s, Some(other)), Err(Refusal::NamedNotPermitted));
            }
        }
    }

    #[test]
    fn delegated_ipv6_follows_only_the_fresh_unambiguous_lan() {
        let mut a = assignment();
        a.networks[0].subnets.truncate(1);
        let mut t = table();
        let client = on(LAN, "2001:db8:1::5", Some(mac(1)));
        t.nets.push(("2001:db8:1::/64".parse().unwrap(), LAN));
        let pick = |a: &Assignment, t: &Table, s: &Source| {
            select(&Compiled::on_links(a, t), a, s, None)
                .result
                .map(|p| p.selected)
        };
        assert_eq!(pick(&a, &t, &client), Err(Refusal::UnknownNetwork));
        a.networks[0].ipv6_pd = true;
        assert_eq!(pick(&a, &t, &client), Ok(Selected::GroupProfile));
        assert_eq!(
            pick(&a, &t, &Source { mac: None, ..client }),
            Err(Refusal::UnresolvedIdentity)
        );
        assert_eq!(
            pick(
                &a,
                &t,
                &Source {
                    link: Some(IOT),
                    ..client
                }
            ),
            Err(Refusal::UnknownNetwork)
        );
        assert_eq!(pick(&a, &table(), &client), Err(Refusal::UnknownNetwork));
        a.networks[1].subnets = a.networks[0].subnets.clone();
        assert_eq!(pick(&a, &t, &client), Err(Refusal::UnknownNetwork));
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
        // A link-local stream peer: its scope is its ingress; without one, every link holds it.
        let peer: SocketAddr = "[fe80::1234%20]:853".parse().unwrap();
        assert_eq!(peer_ingress(&peer), Some(IOT));
        let peer: SocketAddr = "[fe80::1234]:853".parse().unwrap();
        assert_eq!(peer_ingress(&peer), None);
        let s = identify(ip("fe80::1234"), None, &NeighbourMap::default(), &table(), false);
        assert!(s.ambiguous);
        assert_eq!(peer_ingress(&"192.168.1.5:853".parse().unwrap()), None);
    }

    /// The neighbour entry on the query's link decides who a source is: the same address on two
    /// links is two devices, and a stream's link is its route back's, never the link of an
    /// entry a roaming device or a reused address left elsewhere.
    #[test]
    fn neighbour_bindings_are_per_link() {
        let n = Neighbours::new();
        let t = table();
        let a = assignment();
        let addr = ip("192.168.1.5");
        n.apply_on(&[
            (
                Change::Upsert {
                    ip: addr,
                    mac: mac(1),
                },
                LAN,
            ),
            (
                Change::Upsert {
                    ip: addr,
                    mac: mac(2),
                },
                IOT,
            ),
        ]);
        let snap = n.snapshot();
        assert_eq!(identify(addr, Some(LAN), &snap, &t, false).mac, Some(mac(1)));
        assert_eq!(identify(addr, Some(IOT), &snap, &t, false).mac, Some(mac(2)));
        assert_eq!(identify(addr, Some(VPN), &snap, &t, false).mac, None);
        // A stream from it: the route back is LAN's, so LAN's device; IoT's entry never counts.
        let s = identify(addr, None, &snap, &t, false);
        assert_eq!((s.link, s.mac, s.ambiguous), (Some(LAN), Some(mac(1)), false));
        assert_eq!(sel(&a, s, None), Ok(("kids", Selected::GroupProfile)));
        // The device roamed to IoT: LAN's entry goes, the stale IoT one for its old address
        // stays. A stream from that address is LAN's again, unverified until LAN has an entry.
        n.apply_on(&[(Change::Remove { ip: addr }, LAN)]);
        let snap = n.snapshot();
        assert_eq!(n.mac_of(&addr), Some(mac(2)));
        let s = identify(addr, None, &snap, &t, false);
        assert_eq!((s.link, s.mac), (Some(LAN), None));
        assert_eq!(sel(&a, s, None), Err(Refusal::UnresolvedIdentity));
        // The address reused on LAN by another device: that device, never the old one's groups.
        n.apply_on(&[(
            Change::Upsert {
                ip: addr,
                mac: mac(60),
            },
            LAN,
        )]);
        let s = identify(addr, None, &n.snapshot(), &t, false);
        assert_eq!(s.mac, Some(mac(60)));
        assert_eq!(sel(&a, s, None), Ok(("home", Selected::NetworkProfile)));
        // An IPv4-mapped source is its IPv4 address.
        let mapped = ip("::ffff:192.168.1.5");
        assert_eq!(identify(mapped, Some(IOT), &snap, &t, false).mac, Some(mac(2)));
        // Two links holding one subnet equally: a stream can't tell which, refused.
        let mut t2 = table();
        t2.nets.push(("192.168.1.2/24".parse().unwrap(), IOT));
        let s = identify(addr, None, &snap, &t2, false);
        assert!(s.ambiguous);
        assert_eq!(sel(&a, s, None), Err(Refusal::UnresolvedIdentity));
        // A dump replaces every link's entries.
        n.replace_on(&[(addr, mac(3), LAN)]);
        assert_eq!(n.snapshot().links_of(&addr), &[(LAN, mac(3))]);
        n.apply(&[Change::Remove { ip: addr }]);
        assert!(n.snapshot().links_of(&addr).is_empty());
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
        assert_eq!(
            ConflictKey::new(false, &[0xaa, 0x0b, 0, 0xff, 1, 2]).as_str(),
            "group:aa:0b:00:ff:01:02"
        );
        assert_eq!(ConflictKey::new(true, &mac(3)).as_str(), "tag:02:00:00:00:00:03");
    }
}
