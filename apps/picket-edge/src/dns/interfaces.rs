//! The kernel's interface and address tables, read unprivileged over rtnetlink: they place a query
//! on its network ([`super::assigned`]) without `SO_BINDTODEVICE`. Refreshed every 30 s and on
//! demand (rate-limited, whether the last attempt failed or not) when a query can't be placed.
//!
//! **Reading.** One refresh dumps the links, the IPv4 and the IPv6 addresses, each in its own
//! request on one netlink socket, then the IPv4 routes on another, all within [`DUMP_TIMEOUT`]. Without the
//! routes it still succeeds. It never opens an `AF_INET6`
//! socket to find out whether the host has IPv6: systemd's `RestrictAddressFamilies` can refuse
//! one while the addresses are there. Anything short of a complete, well-formed dump fails the
//! refresh: a lost or oversized datagram ([`BoundedSocket`]), a message that doesn't parse
//! ([`StrictNetlinkCodec`]), `NLM_F_DUMP_INTR`, a missing or failed `NLMSG_DONE`, an address of a
//! family not asked for. A kernel without IPv6 (`ipv6.disable=1`, `CONFIG_IPV6=n`) answers the
//! IPv6 request with "unsupported", or with every other family's addresses: accepted when those
//! are exactly the IPv4 addresses just read. Names that aren't UTF-8 don't fail a refresh, but
//! never enter the table or the report, where a lossy form could match a permitted name.
//!
//! **Serving.** A read holds for [`MAX_MAPPING_AGE`], and while a refresh runs only until that
//! refresh's deadline, so a blocked syscall can't keep old mappings alive. Once it is over, or a
//! refresh fails, no client's network is known and queries are refused until a refresh succeeds.
//! The last table is kept for what must stay excluded (`is_local`, `is_local_broadcast`).
//! More than [`MAX_ENTRIES`] local addresses leave it uncertain whether an address is local
//! ([`LocalMembership::Uncertain`]); temporary allows are then refused.
//! Everything is in one `RwLock<State>`, and the clock is always read while it is held: a reader
//! that saw the deadline pass is never followed by that refresh's publication.
//!
//! On point-to-point links with a distinct peer (`IFA_LOCAL != IFA_ADDRESS`), `IFA_LOCAL` is a
//! host address (`/32` or `/128`) and the client network is the peer's. The local subnets'
//! broadcast addresses, for the UDP source policy, are a set built when the table is stored; that
//! lookup never asks for a refresh (a miss is its usual answer), so a subnet added since the last
//! read is judged within 30 s.
//!
//! The same read gives the **inventory** core shows where an interface or address is chosen
//! (#125; [`picket_api::session::InterfaceReport`]): each link's name, state, kind and hardware
//! address with its addresses, bounded. It is kept only as the last report and replaced when a
//! read differs from it; a [`ReportStamp`] tells a session whether to send it again.

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(test)]
use std::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Release},
};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use futures_util::{FutureExt, Stream, StreamExt, ready};
use netlink_packet_route::address::{AddressAttribute, AddressHeader, AddressMessage};
use netlink_packet_route::link::{
    LinkAttribute, LinkFlags, LinkHeader, LinkInfo, LinkLayerType, LinkMessage,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::packet_core::{
    DecodeError, ErrorMessage, NLM_F_ACK_TLVS, NLM_F_CAPPED, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
    NetlinkBuffer, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload, NetlinkSerializable,
    NlaBuffer, Parseable, ParseableParametrized,
};
use rtnetlink::proto::{NetlinkCodec, NetlinkMessageCodec};
use rtnetlink::sys::{AsyncSocket, Socket, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE};
use tokio::sync::{Notify, watch};

use picket_api::session::{
    Interface, InterfaceReport, MAX_INTERFACE_ADDRESSES, MAX_INTERFACES, MAX_REPORT_ADDRESSES,
};
use picket_api::time::Timestamp;

const REFRESH: Duration = Duration::from_secs(30);
const MIN_ON_DEMAND: Duration = Duration::from_secs(2);
const DUMP_TIMEOUT: Duration = Duration::from_secs(5);
/// Of that at most this much for the routes, which come last, and none within the margin before its end. A start
/// waits 2 s for the first read.
const ROUTES_TIMEOUT: Duration = Duration::from_millis(500);
const ROUTES_MARGIN: Duration = Duration::from_millis(500);
/// Maximum time after a successful refresh before its mappings expire
/// independently on the monotonic clock (`REFRESH + DUMP_TIMEOUT`), even if a blocked RTNL
/// syscall prevents the refresh task from reaching `mark_unavailable()`.
const MAX_MAPPING_AGE: Duration = Duration::from_secs(35);
const MAX_ENTRIES: usize = 4096;

/// Local addresses remembered across table reads ([`SeenAddrs`]).
const MAX_SEEN: usize = 4 * MAX_ENTRIES;

enum Monotonic {
    Std(Instant),
    #[cfg(test)]
    Manual(AtomicU64),
}

impl Monotonic {
    fn elapsed_ms(&self) -> u64 {
        match self {
            Self::Std(base) => picket_api::duration::as_millis_u64(base.elapsed()),
            #[cfg(test)]
            Self::Manual(ms) => ms.load(Acquire),
        }
    }

    #[cfg(test)]
    fn advance(&self, delta: Duration) {
        if let Self::Manual(ms) = self {
            ms.fetch_add(picket_api::duration::as_millis_u64(delta), Release);
        }
    }
}

fn host_prefix_len(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn ip_matches_family(ip: IpAddr, family: AddressFamily) -> bool {
    matches!(
        (family, ip),
        (AddressFamily::Inet, IpAddr::V4(_)) | (AddressFamily::Inet6, IpAddr::V6(_))
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ParsedAddress {
    index: u32,
    local: IpAddr,
    local_prefix_len: u8,
    client_net: Option<ipnet::IpNet>,
}

/// Validates an rtnetlink address message against the requested `expected_family` and extracts
/// the local endpoint (with its reported prefix length) and on-link client network.
///
/// Rejects replies whose header family, interface index, prefix length, or address attributes are
/// incomplete or disagree with `expected_family` before inserting anything into the table or
/// inventory. Linux `net/ipv4/devinet.c:inet_fill_ifaddr` and
/// `net/ipv6/addrconf.c:inet6_fill_ifaddr` never emit ordinary address records with interface
/// index 0 or with neither `IFA_LOCAL` nor `IFA_ADDRESS`, so endpoint-less records fail closed.
/// For broadcast interfaces, IPv4 carries identical `IFA_LOCAL` and `IFA_ADDRESS` while IPv6
/// carries only `IFA_ADDRESS`: both the local endpoint and client network use that address and
/// `ifa_prefixlen`. For point-to-point links with a distinct peer (`IFA_LOCAL != IFA_ADDRESS`),
/// `IFA_LOCAL` is this host's endpoint (modeled as a `/32` or `/128` host so no local subnet is
/// invented), while `IFA_ADDRESS/ifa_prefixlen` gives the peer/client network without reporting
/// the peer as a local address.
fn parse_address_for_family(
    msg: &AddressMessage,
    expected_family: AddressFamily,
) -> anyhow::Result<ParsedAddress> {
    let max_prefix = match expected_family {
        AddressFamily::Inet => 32,
        AddressFamily::Inet6 => 128,
        other => anyhow::bail!("unsupported requested address family: {other:?}"),
    };
    if msg.header.family != expected_family {
        anyhow::bail!(
            "address dump expected {expected_family:?}, got {:?}",
            msg.header.family
        );
    }
    if msg.header.index == 0 {
        anyhow::bail!("address message has invalid interface index 0 for {expected_family:?}");
    }
    if msg.header.prefix_len > max_prefix {
        anyhow::bail!(
            "address message has invalid prefix length {} for {expected_family:?}",
            msg.header.prefix_len
        );
    }
    let mut local = None;
    let mut address = None;
    for attr in &msg.attributes {
        match attr {
            AddressAttribute::Local(ip) => {
                if !ip_matches_family(*ip, expected_family) {
                    anyhow::bail!("IFA_LOCAL {ip} does not match requested family {expected_family:?}");
                }
                if local.is_some_and(|prev| prev != *ip) {
                    anyhow::bail!(
                        "conflicting duplicate IFA_LOCAL attributes in {expected_family:?} address message"
                    );
                }
                local = Some(*ip);
            }
            AddressAttribute::Address(ip) => {
                if !ip_matches_family(*ip, expected_family) {
                    anyhow::bail!("IFA_ADDRESS {ip} does not match requested family {expected_family:?}");
                }
                if address.is_some_and(|prev| prev != *ip) {
                    anyhow::bail!(
                        "conflicting duplicate IFA_ADDRESS attributes in {expected_family:?} address message"
                    );
                }
                address = Some(*ip);
            }
            AddressAttribute::Broadcast(_) if expected_family != AddressFamily::Inet => {
                anyhow::bail!("IPv4 IFA_BROADCAST attribute in {expected_family:?} address message");
            }
            AddressAttribute::Anycast(_) | AddressAttribute::Multicast(_)
                if expected_family != AddressFamily::Inet6 =>
            {
                anyhow::bail!("IPv6 multicast/anycast attribute in {expected_family:?} address message");
            }
            _ => {}
        }
    }
    let index = msg.header.index;
    match (local, address) {
        (Some(local), Some(peer)) if local != peer => {
            let local_canon = local.to_canonical();
            let net = ipnet::IpNet::new(peer, msg.header.prefix_len)
                .ok()
                .map(|n| n.trunc());
            Ok(ParsedAddress {
                index,
                local: local_canon,
                local_prefix_len: host_prefix_len(local_canon),
                client_net: net,
            })
        }
        (None, Some(_)) if expected_family == AddressFamily::Inet => {
            anyhow::bail!("IPv4 address record has no IFA_LOCAL");
        }
        (Some(_), None) if expected_family == AddressFamily::Inet6 => {
            anyhow::bail!("IPv6 address record has no IFA_ADDRESS");
        }
        (Some(ip), _) | (None, Some(ip)) => {
            let net = ipnet::IpNet::new(ip, msg.header.prefix_len)
                .ok()
                .map(|n| n.trunc());
            let canon = ip.to_canonical();
            let prefix = if canon == ip {
                msg.header.prefix_len
            } else {
                host_prefix_len(canon)
            };
            Ok(ParsedAddress {
                index,
                local: canon,
                local_prefix_len: prefix,
                client_net: net,
            })
        }
        (None, None) => {
            anyhow::bail!("{expected_family:?} address message has neither IFA_LOCAL nor IFA_ADDRESS");
        }
    }
}

struct Dump {
    table: Table,
    links: Vec<Link>,
    addrs: Vec<(IpAddr, u8, u32)>,
    /// True when the inventory lists (`links` or `addrs`) hit `MAX_ENTRIES` for reporting.
    report_truncated: bool,
    /// True when `table.addrs` hit `MAX_ENTRIES` and omitted a distinct local address, making
    /// non-membership in `table.addrs` uncertain for local-address enforcement.
    local_addrs_truncated: bool,
}

/// Whether an IP address is known to belong to this edge host, known not to belong to it, or
/// uncertain because a healthy interface dump exceeded [`MAX_ENTRIES`] distinct local addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalMembership {
    Local,
    NotLocal,
    Uncertain,
}

/// A point-in-time snapshot of [`Interfaces`] state linearized under `state.read()` so a single
/// admission decision (such as UDP source validation plus arrival-interface lookup) observes one
/// consistent table generation and freshness evaluation without holding any lock after return.
pub struct Snapshot {
    table: Arc<Table>,
    fresh: bool,
    local_addrs_truncated: bool,
    simulated: bool,
}

/// The local addresses any table read so far had, for telling a network whose address isn't
/// configured yet from one that is gone.
#[derive(Clone, Debug, Default)]
pub struct SeenAddrs(HashSet<IpAddr>);

impl SeenAddrs {
    /// Whether `ip` was local at some read. Once [`MAX_SEEN`] are remembered, any may have been.
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.0.len() >= MAX_SEEN || self.0.contains(ip)
    }

    /// Remembers the addresses of `table`.
    fn note(this: &mut Arc<Self>, table: &Table) {
        if table.addrs.keys().any(|ip| !this.contains(ip)) {
            Arc::make_mut(this).0.extend(table.addrs.keys());
        }
    }
}

impl Snapshot {
    /// This snapshot with `table` in place of its own: what holds once `table` is read.
    pub(crate) fn with_table(&self, table: Table) -> Self {
        Self {
            table: Arc::new(table),
            ..*self
        }
    }

    /// True when this snapshot reflects a current, unexpired successful refresh.
    pub fn available(&self) -> bool {
        self.fresh
    }

    /// True when this snapshot is fresh and did not omit local addresses beyond [`MAX_ENTRIES`].
    pub fn is_fresh_complete(&self) -> bool {
        self.fresh && !self.local_addrs_truncated
    }

    /// True when `ip` is the directed broadcast address of an IPv4 subnet in this snapshot's
    /// table (preserving last-known broadcasts across refresh failures and deadline expiry).
    pub fn is_local_broadcast(&self, ip: Ipv4Addr) -> bool {
        self.table.broadcasts.contains(&ip)
    }

    /// True when `ip` is this host's own: loopback, or an address the last table read has on an
    /// interface. On a simulated LAN loopback addresses are the clients.
    pub fn is_own(&self, ip: IpAddr) -> bool {
        self.table.addrs.contains_key(&ip) || (ip.is_loopback() && !self.simulated)
    }

    /// True when `ip` is this host's own on `ingress`: loopback (unless simulated), or a local
    /// address in the last table read. For IPv6 unicast link-local addresses (`fe80::/10`), local
    /// ownership is scoped to `ingress`: only interfaces holding `ip` count as own, while an
    /// unscoped lookup (`ingress == None`) fails closed as own if any interface holds `ip`.
    pub fn is_own_on(&self, ip: IpAddr, ingress: Option<u32>) -> bool {
        let ip = ip.to_canonical();
        if ip.is_loopback() && !self.simulated {
            return true;
        }
        if let IpAddr::V6(v6) = ip
            && v6.is_unicast_link_local()
        {
            return match ingress {
                Some(link) => self
                    .table
                    .link_local_links
                    .get(&v6)
                    .is_some_and(|links| links.contains(&link)),
                None => self.table.link_local_links.contains_key(&v6),
            };
        }
        self.table.addrs.contains_key(&ip)
    }

    /// The table when this snapshot has current usable mappings: the edge maps an
    /// ingress link to its networks only from a fresh read (#729).
    pub fn fresh_table(&self) -> Option<&Arc<Table>> {
        self.fresh.then_some(&self.table)
    }

    /// The last table read, fresh or not: what must stay excluded (the edge's own addresses)
    /// stays so across a failed refresh.
    pub fn last_table(&self) -> &Arc<Table> {
        &self.table
    }

    /// The name of interface `index` when this snapshot has current usable mappings, or `None`
    /// if unknown, unavailable, or expired.
    #[cfg(test)]
    pub(crate) fn name_of(&self, index: u32) -> Option<Arc<str>> {
        self.fresh
            .then(|| self.table.names.get(&index).cloned())
            .flatten()
    }
}

/// An IPv4 route of the kernel's main table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub net: ipnet::IpNet,
    /// The interface it leads straight into; `None` through a gateway, or if it drops the packets.
    pub link: Option<u32>,
    pub metric: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Table {
    pub names: HashMap<u32, Arc<str>>,
    /// Each local address and the interface it is configured on: the last one read where it is
    /// on several ([`Self::shared`]).
    pub addrs: HashMap<IpAddr, u32>,
    /// The local addresses configured on more than one interface: `addrs` can't tell which one
    /// such an address names.
    pub shared: HashSet<IpAddr>,
    /// Every interface index holding each local IPv6 unicast link-local address (`fe80::/10`),
    /// so link-local ownership is checked on the incoming link instead of across all links.
    pub link_local_links: HashMap<Ipv6Addr, HashSet<u32>>,
    /// Each local address's network (address, prefix length) and interface, for the interface a
    /// client's traffic enters on (edge.md §12 "IP allow": the client's interface).
    pub nets: Vec<(ipnet::IpNet, u32)>,
    /// The kernel's IPv4 routes ([`Self::routed_into`]). Empty if they couldn't be read.
    pub routes: Vec<Route>,
    /// The directed broadcast address of every IPv4 subnet in `nets` (/30 and wider: /31 and /32
    /// networks have none, RFC 3021), derived from `nets` whenever the table is stored.
    pub broadcasts: HashSet<Ipv4Addr>,
}

impl Table {
    /// The interface the kernel's best route for `ip` leads straight into, as an IPsec tunnel's. `None` if
    /// there is none, it goes elsewhere, or two are as good.
    pub fn routed_into(&self, ip: IpAddr) -> Option<u32> {
        let rank = |r: &Route| (std::cmp::Reverse(r.net.prefix_len()), r.metric);
        let holds = || self.routes.iter().filter(|r| r.net.contains(&ip));
        let best = holds().min_by_key(|r| rank(r))?;
        holds()
            .all(|r| rank(r) != rank(best) || r.link == best.link)
            .then_some(best.link)?
    }

    /// Whether `other` holds what this table does, apart from what only the kernel's dump order
    /// decides: the order of `nets`, and which interface `addrs` names for a shared address.
    fn same_as(&self, other: &Self) -> bool {
        let sorted = |t: &Self| {
            let (mut nets, mut routes) = (t.nets.clone(), t.routes.clone());
            nets.sort_unstable();
            routes.sort_unstable();
            (nets, routes)
        };
        self.names == other.names
            && self.shared == other.shared
            && self.addrs.len() == other.addrs.len()
            && self.addrs.iter().all(|(ip, link)| {
                other
                    .addrs
                    .get(ip)
                    .is_some_and(|o| o == link || self.shared.contains(ip))
            })
            && self.link_local_links == other.link_local_links
            && self.broadcasts == other.broadcasts
            && sorted(self) == sorted(other)
    }

    /// The table with `broadcasts` derived from `nets` and `link_local_links` backfilled from
    /// `addrs` (at most [`MAX_ENTRIES`] of each).
    fn with_broadcasts(mut self) -> Self {
        self.broadcasts = self
            .nets
            .iter()
            .filter_map(|(n, _)| match n {
                ipnet::IpNet::V4(v4) if v4.prefix_len() <= 30 => Some(v4.broadcast()),
                _ => None,
            })
            .collect();
        for (&ip, &link) in &self.addrs {
            if let IpAddr::V6(v6) = ip
                && v6.is_unicast_link_local()
            {
                self.link_local_links.entry(v6).or_default().insert(link);
            }
        }
        self
    }
}

/// One link as the kernel lists it, before its addresses are attached.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub carrier: bool,
    pub kind: String,
    pub mac: Option<String>,
}

/// Longest interface name and kind reported (the kernel's names are at most 15 bytes).
const MAX_NAME: usize = 64;

/// The inventory of `links` with the addresses of `addrs` (address, prefix length, interface
/// index), sorted by name and bounded: at most [`MAX_INTERFACES`] interfaces with
/// [`MAX_INTERFACE_ADDRESSES`] addresses each and [`MAX_REPORT_ADDRESSES`] in all, so the report
/// stays a small part of a session message whatever the device holds. The second value says
/// something was left out.
pub fn inventory(links: &[Link], addrs: &[(IpAddr, u8, u32)]) -> (Vec<Interface>, bool) {
    let mut truncated = false;
    let mut links: Vec<&Link> = links.iter().collect();
    links.sort_by(|a, b| a.name.cmp(&b.name).then(a.index.cmp(&b.index)));
    if links.len() > MAX_INTERFACES {
        links.truncate(MAX_INTERFACES);
        truncated = true;
    }
    // Addresses by interface index, in address order (the kernel's order isn't stable).
    let mut sorted: Vec<&(IpAddr, u8, u32)> = addrs.iter().collect();
    sorted.sort_by_key(|(ip, len, index)| (*index, *ip, *len));
    sorted.dedup();
    let mut left = MAX_REPORT_ADDRESSES;
    let items = links
        .into_iter()
        .map(|l| {
            let start = sorted.partition_point(|(_, _, i)| *i < l.index);
            let own = sorted
                .get(start..)
                .unwrap_or_default()
                .iter()
                .take_while(|(_, _, i)| *i == l.index);
            let held = own.clone().count();
            let take = held.min(MAX_INTERFACE_ADDRESSES).min(left);
            truncated |= take < held;
            left -= take;
            Interface {
                name: crate::diag::truncate(&l.name, MAX_NAME),
                index: l.index,
                up: l.up,
                carrier: l.carrier,
                kind: crate::diag::truncate(&l.kind, MAX_NAME),
                mac: l.mac.clone(),
                addresses: own.take(take).map(|(ip, len, _)| format!("{ip}/{len}")).collect(),
            }
        })
        .collect();
    (items, truncated)
}

/// `aa:bb:cc:dd:ee:ff` for a 6-byte hardware address that isn't all zero (loopback's is).
fn mac_text(bytes: &[u8]) -> Option<String> {
    let b: &[u8; 6] = bytes.try_into().ok()?;
    if b.iter().all(|x| *x == 0) {
        return None;
    }
    Some(b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"))
}

/// Which report [`Interfaces::report_stamped`] gave: its generation, and whether it was available
/// then. Availability also ends with time, without a new generation, so a session compares both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportStamp {
    pub generation: u64,
    pub available: Option<bool>,
}

#[derive(Debug, Default)]
struct State {
    /// The table's mappings hold until this time on the clock (`None`: no read yet, or the last
    /// one failed). A refresh lowers it to its own deadline when it starts.
    fresh_until_ms: Option<u64>,
    /// When the last refresh started or ended: on-demand refreshes are rate-limited from it.
    last_attempt_ms: Option<u64>,
    /// The table omits a local address ([`MAX_ENTRIES`]).
    local_addrs_truncated: bool,
    /// The table last read, kept when a later read fails.
    table: Arc<Table>,
    /// The local addresses of every table read.
    seen: Arc<SeenAddrs>,
    /// The inventory last read (`None` until the first read, successful or not). Its `available`
    /// says whether the last read succeeded.
    report: Option<InterfaceReport>,
    /// Counts changes to `report`.
    generation: u64,
}

impl State {
    fn is_fresh(&self, now_ms: u64) -> bool {
        self.fresh_until_ms.is_some_and(|until| now_ms <= until)
    }

    fn report_stamp(&self, now_ms: u64) -> ReportStamp {
        ReportStamp {
            generation: self.generation,
            available: self.report.as_ref().map(|r| r.available && self.is_fresh(now_ms)),
        }
    }

    fn stamped_report(&self, stamp: ReportStamp) -> Option<InterfaceReport> {
        self.report.clone().map(|r| InterfaceReport {
            available: stamp.available.unwrap_or(false),
            ..r
        })
    }

    /// A read gave `items`: only a change replaces the report and counts.
    fn store_report(&mut self, items: Vec<Interface>, truncated: bool) {
        if self
            .report
            .as_ref()
            .is_some_and(|r| r.available && r.truncated == truncated && r.items == items)
        {
            return;
        }
        self.report = Some(InterfaceReport {
            since: Timestamp::now(),
            available: true,
            items,
            truncated,
        });
        self.generation = self.generation.wrapping_add(1);
    }

    /// A refresh failed: the mappings and the report no longer hold, the table stays.
    fn fail(&mut self, now_ms: u64) {
        self.fresh_until_ms = None;
        self.last_attempt_ms = Some(now_ms);
        match &mut self.report {
            Some(r) if !r.available => return,
            Some(r) => r.available = false,
            None => {
                self.report = Some(InterfaceReport {
                    since: Timestamp::now(),
                    available: false,
                    items: Vec::new(),
                    truncated: false,
                });
            }
        }
        self.generation = self.generation.wrapping_add(1);
    }

    /// Stores a table read at `now_ms`, giving back the one it replaces and whether this changes
    /// what the last one held: it differs, or the last one had failed or run out.
    fn store_table(
        &mut self,
        table: Arc<Table>,
        local_addrs_truncated: bool,
        now_ms: u64,
    ) -> (Arc<Table>, bool) {
        let changed = !self.is_fresh(now_ms)
            || self.local_addrs_truncated != local_addrs_truncated
            || !self.table.same_as(&table);
        self.fresh_until_ms =
            Some(now_ms.saturating_add(picket_api::duration::as_millis_u64(MAX_MAPPING_AGE)));
        self.last_attempt_ms = Some(now_ms);
        self.local_addrs_truncated = local_addrs_truncated;
        SeenAddrs::note(&mut self.seen, &table);
        (std::mem::replace(&mut self.table, table), changed)
    }
}

pub struct Interfaces {
    /// The clock is read only while this is held (see the module's "Serving").
    state: RwLock<State>,
    clock: Monotonic,
    /// Asks the refresh loop for a refresh now; it ignores one asked while a refresh ran.
    refresh_now: Notify,
    /// Counts the complete (`!local_addrs_truncated`) tables published, so bypass re-checks
    /// resume expansions deferred while local membership was uncertain.
    complete_inventory: watch::Sender<u64>,
    /// Incremented on every refresh outcome (success, truncated, or failure), strictly after
    /// releasing `state.write()`.
    changes: watch::Sender<u64>,
    /// Incremented with `changes` when a refresh fails, or stores a table that differs from the
    /// last one or follows a failed or expired one. A refresh that only confirms the table leaves
    /// it alone, so work begun on the table isn't restarted by every periodic refresh.
    table_changes: watch::Sender<u64>,
    /// A fixed table stands in for the kernel's ([`crate::testkit`]).
    simulated: bool,
}

impl Interfaces {
    pub fn new() -> Arc<Self> {
        Self::with_clock(Monotonic::Std(Instant::now()), false)
    }

    /// A fixed table in place of the kernel's, whose loopback addresses are LAN clients.
    #[cfg(any(test, feature = "testkit"))]
    pub fn simulated(table: Table) -> Arc<Self> {
        let s = Self::with_clock(Monotonic::Std(Instant::now()), true);
        s.set(table);
        s.write().fresh_until_ms = Some(u64::MAX);
        s
    }

    fn with_clock(clock: Monotonic, simulated: bool) -> Arc<Self> {
        let (complete_inventory, _) = watch::channel(0);
        let (changes, _) = watch::channel(0);
        let (table_changes, _) = watch::channel(0);
        Arc::new(Self {
            state: RwLock::new(State::default()),
            clock,
            refresh_now: Notify::new(),
            complete_inventory,
            changes,
            table_changes,
            simulated,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_manual_clock() -> Arc<Self> {
        Self::with_clock(Monotonic::Manual(AtomicU64::new(0)), false)
    }

    #[cfg(test)]
    pub(crate) fn advance_clock(&self, delta: Duration) {
        self.clock.advance(delta);
    }

    #[cfg(test)]
    pub(crate) const MAX_MAPPING_AGE_FOR_TEST: Duration = MAX_MAPPING_AGE;

    /// Applies a synthetic healthy refresh from benign link/address fixtures (tests).
    #[cfg(test)]
    pub(crate) fn refresh_simple_for_test(&self, links: Vec<Link>, addrs: Vec<(IpAddr, u8, u32)>) {
        let mut table = Table::default();
        for l in &links {
            table.names.insert(l.index, Arc::from(l.name.as_str()));
        }
        for &(ip, prefix_len, index) in &addrs {
            let ip = ip.to_canonical();
            if table.addrs.insert(ip, index).is_some_and(|other| other != index) {
                table.shared.insert(ip);
            }
            if let IpAddr::V6(v6) = ip
                && v6.is_unicast_link_local()
            {
                table.link_local_links.entry(v6).or_default().insert(index);
            }
            if let Ok(net) = ipnet::IpNet::new(ip, prefix_len) {
                table.nets.push((net.trunc(), index));
            }
        }
        self.publish(
            Dump {
                table,
                links,
                addrs,
                report_truncated: false,
                local_addrs_truncated: false,
            },
            u64::MAX,
        )
        .expect("no deadline to miss");
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The inventory to report (#125), if the tables were read (or a read was tried) yet, and its
    /// [`ReportStamp`].
    pub fn report_stamped(&self) -> (Option<InterfaceReport>, ReportStamp) {
        let st = self.read();
        let stamp = st.report_stamp(self.clock.elapsed_ms());
        (st.stamped_report(stamp), stamp)
    }

    /// [`Self::report_stamped`] when the stamp differs from `last` or `force` is set.
    pub fn report_if_changed(
        &self,
        last: ReportStamp,
        force: bool,
    ) -> Option<(Option<InterfaceReport>, ReportStamp)> {
        let st = self.read();
        let stamp = st.report_stamp(self.clock.elapsed_ms());
        (force || stamp != last).then(|| (st.stamped_report(stamp), stamp))
    }

    /// The inventory to report (#125), if the tables were read (or a read was tried) yet.
    pub fn report(&self) -> Option<InterfaceReport> {
        self.report_stamped().0
    }

    /// A table set directly (tests).
    pub fn set(&self, t: Table) {
        self.set_with_local_uncertainty(t, false);
    }

    /// A table set directly, omitting a local address if `local_addrs_truncated` (tests).
    pub(crate) fn set_with_local_uncertainty(&self, t: Table, local_addrs_truncated: bool) {
        let table = Arc::new(t.with_broadcasts());
        let mut st = self.write();
        let now = self.clock.elapsed_ms();
        let (old, changed) = st.store_table(table, local_addrs_truncated, now);
        drop(st);
        drop(old);
        self.notify_complete(local_addrs_truncated, changed);
    }

    fn notify_complete(&self, local_addrs_truncated: bool, changed: bool) {
        if !local_addrs_truncated {
            self.complete_inventory.send_modify(|n| *n = n.wrapping_add(1));
        }
        self.notify(changed);
    }

    /// Announces a refresh outcome, and a table change when `changed`.
    fn notify(&self, changed: bool) {
        if changed {
            self.table_changes.send_modify(|n| *n = n.wrapping_add(1));
        }
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Starts a refresh: gives its deadline, which also bounds the current mappings from here on.
    fn begin_refresh(&self) -> u64 {
        let mut st = self.write();
        let now = self.clock.elapsed_ms();
        let deadline_ms = now.saturating_add(picket_api::duration::as_millis_u64(DUMP_TIMEOUT));
        st.fresh_until_ms = st.fresh_until_ms.map(|until| until.min(deadline_ms));
        st.last_attempt_ms = Some(now);
        deadline_ms
    }

    /// Records a failed refresh: the mappings and the reported inventory are unavailable until a
    /// refresh succeeds. The last table stays for the exclusions read from it.
    pub fn mark_unavailable(&self) {
        {
            let mut st = self.write();
            let now = self.clock.elapsed_ms();
            st.fail(now);
        }
        self.notify(true);
    }

    /// Publishes what a refresh read, or fails the refresh when `deadline_ms` has passed.
    fn publish(&self, dump: Dump, deadline_ms: u64) -> anyhow::Result<()> {
        let (items, inventory_truncated) = inventory(&dump.links, &dump.addrs);
        let truncated = inventory_truncated || dump.report_truncated || dump.local_addrs_truncated;
        let table = Arc::new(dump.table.with_broadcasts());
        let mut st = self.write();
        let now = self.clock.elapsed_ms();
        if now > deadline_ms {
            st.fail(now);
            drop(st);
            self.notify(true);
            anyhow::bail!(
                "interface dump finished {} ms past its deadline",
                now - deadline_ms
            );
        }
        st.store_report(items, truncated);
        let (old, changed) = st.store_table(table, dump.local_addrs_truncated, now);
        drop(st);
        drop(old);
        self.notify_complete(dump.local_addrs_truncated, changed);
        Ok(())
    }

    /// One consistent view of the table and whether it holds, for a decision that looks twice
    /// (the UDP source check, then the arrival interface).
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot_of(&self.read())
    }

    /// [`Self::snapshot`] with every local address read up to it.
    pub fn snapshot_and_seen(&self) -> (Snapshot, Arc<SeenAddrs>) {
        let st = self.read();
        (self.snapshot_of(&st), Arc::clone(&st.seen))
    }

    fn snapshot_of(&self, st: &State) -> Snapshot {
        Snapshot {
            fresh: st.is_fresh(self.clock.elapsed_ms()),
            local_addrs_truncated: st.local_addrs_truncated,
            table: Arc::clone(&st.table),
            simulated: self.simulated,
        }
    }

    pub fn available(&self) -> bool {
        self.snapshot().available()
    }

    fn on_demand_ready(&self) -> bool {
        self.read().last_attempt_ms.is_none_or(|last| {
            self.clock.elapsed_ms().saturating_sub(last) >= picket_api::duration::as_millis_u64(MIN_ON_DEMAND)
        })
    }

    /// Asks the reader for an early refresh (rate-limited).
    pub(crate) fn ask_refresh(&self) {
        if self.on_demand_ready() {
            self.refresh_now.notify_one();
        }
    }

    /// The name of interface `index`, or `None` when unknown, expired, or after a failed refresh:
    /// a miss asks for a refresh.
    #[cfg(test)]
    pub(crate) fn name_of(&self, index: u32) -> Option<Arc<str>> {
        let r = self.snapshot().name_of(index);
        if r.is_none() {
            self.ask_refresh();
        }
        r
    }

    /// True when the interface table is currently fresh (within `MAX_MAPPING_AGE` and any
    /// in-flight deadline) and did not omit local addresses beyond [`MAX_ENTRIES`], so missing
    /// addresses in `table.addrs` can be proved non-local.
    pub fn has_fresh_complete_local_table(&self) -> bool {
        let st = self.read();
        !st.local_addrs_truncated && st.is_fresh(self.clock.elapsed_ms())
    }

    /// True when the interface table is currently fresh and complete (ready for host-dependent
    /// startup and loop checks).
    pub fn has_inventory(&self) -> bool {
        self.has_fresh_complete_local_table()
    }

    /// Waits up to `limit` for a fresh, complete interface table to be stored (retrying past
    /// transient failed refreshes within the budget), returning whether one is now available.
    pub async fn first_read(&self, limit: Duration) -> bool {
        if self.has_fresh_complete_local_table() {
            return true;
        }
        let mut rx = self.complete_inventory.subscribe();
        let wait = async {
            loop {
                if self.has_fresh_complete_local_table() {
                    return true;
                }
                if rx.changed().await.is_err() {
                    return self.has_fresh_complete_local_table();
                }
            }
        };
        tokio::time::timeout(limit, wait).await.unwrap_or(false)
    }

    /// Subscribes to notifications emitted whenever a fresh, complete local-address table is
    /// published (strictly after releasing `state.write()`).
    pub fn subscribe_complete_inventory(&self) -> watch::Receiver<u64> {
        self.complete_inventory.subscribe()
    }

    /// Subscribes to notifications emitted on every refresh outcome (published or failed),
    /// strictly after releasing `state.write()`.
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Subscribes to notifications emitted when a refresh fails or changes the table, not when
    /// it confirms the same fresh table, strictly after releasing `state.write()`.
    pub fn subscribe_table_changes(&self) -> watch::Receiver<u64> {
        self.table_changes.subscribe()
    }

    /// Classifies whether `ip` is known to be one of the edge's own addresses, verified not to be
    /// against a fresh complete local-address table, or uncertain because the table has not loaded
    /// yet, is stale/unavailable after a failed or expired refresh, or omitted local addresses
    /// beyond [`MAX_ENTRIES`]. Preserves positive exclusions (`Local`) across failed refreshes.
    pub fn local_membership(&self, ip: IpAddr) -> LocalMembership {
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return LocalMembership::Local;
        }
        let st = self.read();
        if st.table.addrs.contains_key(&ip) {
            LocalMembership::Local
        } else if st.local_addrs_truncated || !st.is_fresh(self.clock.elapsed_ms()) {
            LocalMembership::Uncertain
        } else {
            LocalMembership::NotLocal
        }
    }

    /// True when `ip` is known to be one of the edge's own addresses. Preserves last-known local
    /// addresses across a failed refresh until a fresh read replaces them. Callers deciding
    /// whether a temporary allow may target `ip` should use [`Self::local_membership`] so
    /// truncated local tables fail closed.
    pub fn is_local(&self, ip: IpAddr) -> bool {
        self.local_membership(ip) == LocalMembership::Local
    }

    /// True when `ip` is the directed broadcast address of an IPv4 subnet configured on any
    /// local interface (/31 and /32 networks have none, RFC 3021): one set lookup. False before
    /// the first successful read; preserves the last-known broadcast addresses across a failed
    /// refresh so UDP listeners keep rejecting local directed-broadcast sources
    /// until a fresh read replaces them. A subnet added since the last read counts from the next
    /// one, within 30 s (this lookup doesn't ask for a refresh).
    pub fn is_local_broadcast(&self, ip: Ipv4Addr) -> bool {
        self.snapshot().is_local_broadcast(ip)
    }

    /// The interface a local address is configured on, or `None` when unknown, expired, or after
    /// a failed refresh: a miss asks for a refresh.
    #[cfg(test)]
    pub(crate) fn interface_of(&self, ip: IpAddr) -> Option<Arc<str>> {
        let snap = self.snapshot();
        let ip = ip.to_canonical();
        let r = snap
            .fresh
            .then(|| {
                snap.table
                    .addrs
                    .get(&ip)
                    .and_then(|i| snap.table.names.get(i).cloned())
            })
            .flatten();
        if r.is_none() {
            self.ask_refresh();
        }
        r
    }

    /// Keeps the table fresh (a simulated one always is).
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        if self.simulated {
            return std::future::pending().await;
        }
        self.run_with(dump_kernel, || tokio::time::sleep(REFRESH)).await
    }

    async fn run_with<F, Fut, W, Wait>(
        self: Arc<Self>,
        mut fetch: F,
        mut next_periodic: W,
    ) -> anyhow::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<Dump>>,
        W: FnMut() -> Wait,
        Wait: std::future::Future<Output = ()>,
    {
        let mut warned = false;
        loop {
            let deadline_ms = self.begin_refresh();
            let outcome = match fetch().await {
                Ok(dump) => self.publish(dump, deadline_ms),
                Err(e) => {
                    self.mark_unavailable();
                    Err(e)
                }
            };
            match outcome {
                Ok(()) => warned = false,
                Err(e) => {
                    if !warned {
                        tracing::warn!(
                            "interface table unavailable ({}); clients can't be placed on a network, so their queries are refused",
                            crate::diag::cap_chain(&e)
                        );
                        warned = true;
                    }
                }
            }

            let periodic = next_periodic();
            tokio::pin!(periodic);
            loop {
                tokio::select! {
                    _ = &mut periodic => break,
                    _ = self.refresh_now.notified() => {
                        if self.on_demand_ready() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Upper bound on one rtnetlink datagram accepted by [`StrictSocket`]. Kernel dump skbs are at
/// most 32 KiB (or one page on large-page hosts); 256 KiB leaves headroom while keeping receive
/// memory strictly bounded.
const MAX_DATAGRAM_BYTES: usize = 256 * 1024;

fn check_recv_len(received: usize, capacity: usize) -> io::Result<()> {
    if received > capacity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("netlink datagram truncated or oversized ({received} > {capacity} bytes)"),
        ));
    }
    Ok(())
}

/// An async netlink socket wrapper that receives into a single pre-allocated `max_datagram + 1`
/// byte scratch buffer, enforcing the datagram size cap before copying into the caller's buffer
/// and detecting any datagram larger than `max_datagram` via the extra sentinel byte without
/// `MSG_PEEK` over-allocation or silent fixed-buffer truncation.
struct BoundedSocket<S> {
    inner: S,
    max_datagram: usize,
    recv_buf: std::sync::Mutex<Vec<u8>>,
}

impl<S> BoundedSocket<S> {
    fn with_limit(inner: S, max_datagram: usize) -> Self {
        Self {
            inner,
            max_datagram,
            recv_buf: std::sync::Mutex::new(Vec::with_capacity(max_datagram.saturating_add(1))),
        }
    }

    fn receive_with<B, R>(
        &self,
        buf: &mut B,
        recv: impl FnOnce(&S, &mut bytes::buf::Limit<&mut Vec<u8>>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>>
    where
        B: BufMut,
    {
        let max_allowed = self.max_datagram.min(buf.remaining_mut());
        let probe_cap = max_allowed
            .saturating_add(1)
            .min(self.max_datagram.saturating_add(1));
        let mut scratch = self
            .recv_buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scratch.clear();
        let mut bounded = (&mut *scratch).limit(probe_cap);
        let res = ready!(recv(&self.inner, &mut bounded))?;
        let n = scratch.len();
        let ok = check_recv_len(n, max_allowed);
        if ok.is_ok() {
            buf.put_slice(&scratch);
        }
        scratch.clear();
        ok?;
        Poll::Ready(Ok(res))
    }
}

type StrictSocket = BoundedSocket<TokioSocket>;

impl<S: AsyncSocket> AsyncSocket for BoundedSocket<S> {
    fn socket_ref(&self) -> &Socket {
        self.inner.socket_ref()
    }

    fn socket_mut(&mut self) -> &mut Socket {
        self.inner.socket_mut()
    }

    fn new(protocol: isize) -> io::Result<Self> {
        S::new(protocol).map(|inner| Self::with_limit(inner, MAX_DATAGRAM_BYTES))
    }

    fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_send(cx, buf)
    }

    fn poll_send_to(&self, cx: &mut Context<'_>, buf: &[u8], addr: &SocketAddr) -> Poll<io::Result<usize>> {
        self.inner.poll_send_to(cx, buf, addr)
    }

    fn poll_recv<B>(&self, cx: &mut Context<'_>, buf: &mut B) -> Poll<io::Result<()>>
    where
        B: BufMut,
    {
        self.receive_with(buf, |inner, bounded| inner.poll_recv(cx, bounded))
    }

    fn poll_recv_from<B>(&self, cx: &mut Context<'_>, buf: &mut B) -> Poll<io::Result<SocketAddr>>
    where
        B: BufMut,
    {
        self.receive_with(buf, |inner, bounded| inner.poll_recv_from(cx, bounded))
    }

    fn poll_recv_from_full(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
        let mut out = Vec::new();
        let addr = ready!(self.poll_recv_from(cx, &mut out))?;
        Poll::Ready(Ok((out, addr)))
    }
}

fn align4(len: usize) -> Option<usize> {
    len.checked_add(3).map(|n| n & !3)
}

/// Validates framing of one netlink message at the start of `buf`, returning `(nlmsg_len, step)`
/// where `step` is the 4-byte aligned stride to the next message (or `nlmsg_len` if it ends the
/// datagram without padding).
fn next_message_step(buf: &[u8]) -> io::Result<(usize, usize)> {
    let nb = NetlinkBuffer::new_checked(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len = usize::try_from(nb.length())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "netlink length overflow"))?;
    let step = if len == buf.len() {
        len
    } else {
        let aligned = align4(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "netlink alignment overflow"))?;
        if aligned > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated netlink alignment padding ({aligned} > {})", buf.len()),
            ));
        }
        aligned
    };
    Ok((len, step))
}

/// Fail-closed [`NetlinkMessageCodec`] that propagates every framing, truncation, and
/// deserialization error instead of dropping bad datagrams or skipping corrupt messages like
/// `netlink_proto::NetlinkCodec`.
///
/// Validates one message per call (`O(1)` per message, `O(M)` per datagram). Because both
/// `NLMSG_DONE` and `NLMSG_ERROR` terminate a request (and an unsupported-family `NLMSG_ERROR`
/// can be accepted as a clean omission), any bytes trailing after either terminal message in the
/// same datagram are checked once before emitting it: only trailing `NLMSG_NOOP` messages are
/// permitted; trailing truncation, corrupt payloads, or unexpected messages fail closed.
struct StrictNetlinkCodec;

impl NetlinkMessageCodec for StrictNetlinkCodec {
    fn decode<T>(src: &mut BytesMut) -> io::Result<Option<NetlinkMessage<T>>>
    where
        T: NetlinkDeserializable + Debug,
    {
        if src.is_empty() {
            return Ok(None);
        }
        let (len, step) = next_message_step(src.as_ref())?;
        let frame = src.split_to(step);
        let msg = NetlinkMessage::<T>::deserialize(&frame[..len])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if matches!(msg.payload, NetlinkPayload::Done(_) | NetlinkPayload::Error(_)) && !src.is_empty() {
            let mut rest = src.as_ref();
            while !rest.is_empty() {
                let (rlen, rstep) = next_message_step(rest)?;
                let trailing = NetlinkMessage::<T>::deserialize(&rest[..rlen])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if trailing.header.flags & NLM_F_DUMP_INTR != 0
                    || !matches!(trailing.payload, NetlinkPayload::Noop)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected trailing netlink message after terminal reply",
                    ));
                }
                rest = &rest[rstep..];
            }
        }
        Ok(Some(msg))
    }

    fn encode<T>(msg: NetlinkMessage<T>, buf: &mut BytesMut) -> io::Result<()>
    where
        T: NetlinkSerializable + Debug,
    {
        NetlinkCodec::encode(msg, buf)
    }
}

const NETLINK_HEADER_LEN: usize = 16;
const RTM_NEWLINK: u16 = 16;
const LINK_HEADER_LEN: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_IFALIAS: u16 = 20;
const IFLA_PROP_LIST: u16 = 52;
const IFLA_ALT_IFNAME: u16 = 53;
const RTM_NEWADDR: u16 = 20;
const ADDRESS_HEADER_LEN: usize = 8;
const IFA_LABEL: u16 = 3;
/// Linux `IFNAMSIZ` (up to 15 non-NUL bytes plus NUL terminator).
const IFNAMSIZ: usize = 16;
/// Linux `IFALIASZ` (up to 255 non-NUL bytes plus NUL terminator).
const IFALIASZ: usize = 256;
/// Linux `ALTIFNAMSIZ` (up to 127 non-NUL bytes plus NUL terminator).
const ALTIFNAMSIZ: usize = 128;

/// Reads one strictly framed NLA from `tail`, enforcing valid header/payload length and 4-byte
/// alignment padding, and returns `(nla, remaining_tail)`.
fn next_nla<'a>(tail: &'a [u8], what: &str) -> Result<(NlaBuffer<&'a [u8]>, &'a [u8]), DecodeError> {
    let nla = NlaBuffer::new_checked(tail)?;
    let len = usize::from(nla.length());
    let step = if len == tail.len() {
        len
    } else {
        let aligned =
            align4(len).ok_or_else(|| DecodeError::from(format!("{what} NLA alignment overflow")))?;
        if aligned > tail.len() {
            return Err(DecodeError::from(format!(
                "truncated {what} NLA alignment padding"
            )));
        }
        aligned
    };
    Ok((nla, &tail[step..]))
}

/// Validates a raw netlink C-string attribute payload without requiring UTF-8: strips at most one
/// trailing NUL byte and rejects empty (unless `allow_empty`), oversized, or interior-NUL values.
fn strip_cstr_bytes<'a>(
    payload: &'a [u8],
    max_size: usize,
    allow_empty: bool,
    what: &str,
) -> Result<&'a [u8], DecodeError> {
    let raw = payload.strip_suffix(&[0]).unwrap_or(payload);
    if !allow_empty && raw.is_empty() {
        return Err(DecodeError::from(format!("empty {what}")));
    }
    if raw.len() >= max_size {
        return Err(DecodeError::from(format!(
            "oversized {what} ({} bytes >= {max_size})",
            raw.len()
        )));
    }
    if raw.contains(&0) {
        return Err(DecodeError::from(format!("interior NUL in {what}")));
    }
    Ok(raw)
}

/// Linux kernel `net/core/dev.c:dev_valid_name` character checks for primary interface names
/// (`IFLA_IFNAME`), including 0xa0 from the kernel's bytewise `isspace` table.
fn has_invalid_primary_ifname_bytes(raw: &[u8]) -> bool {
    raw == b"."
        || raw == b".."
        || raw
            .iter()
            .any(|&b| matches!(b, b'/' | b':' | b' ' | b'\t'..=b'\r' | 0xa0))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LinkName {
    /// Exact valid UTF-8 Linux interface name, eligible for policy matching and inventory display.
    Utf8(String),
    /// Valid Linux interface name containing non-UTF-8 bytes; never used as a policy key or lossy
    /// display name.
    NonUtf8(Vec<u8>),
}

/// Validates Linux kernel `dev_valid_name` rules on raw `IFLA_IFNAME` bytes without requiring
/// UTF-8, preserving exact UTF-8 names for policy admission and isolating non-UTF-8 names so
/// lossy display names can never authorize admission.
fn parse_ifname_bytes(payload: &[u8]) -> Result<LinkName, DecodeError> {
    let raw = strip_cstr_bytes(payload, IFNAMSIZ, false, "IFLA_IFNAME")?;
    if has_invalid_primary_ifname_bytes(raw) {
        return Err(DecodeError::from("invalid characters in IFLA_IFNAME"));
    }
    match std::str::from_utf8(raw) {
        Ok(s) => Ok(LinkName::Utf8(s.to_owned())),
        Err(_) => Ok(LinkName::NonUtf8(raw.to_vec())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DumpLink {
    header: LinkHeader,
    name: Option<LinkName>,
    mac: Option<String>,
    kind: Option<String>,
}

fn parse_link_ifname_nla(nla: &NlaBuffer<&[u8]>, name: &mut Option<LinkName>) -> Result<(), DecodeError> {
    if nla.nested_flag() {
        return Err(DecodeError::from("unexpected NLA_F_NESTED on IFLA_IFNAME"));
    }
    let parsed = parse_ifname_bytes(nla.value())?;
    if name.as_ref().is_some_and(|prev| prev != &parsed) {
        return Err(DecodeError::from("conflicting duplicate IFLA_IFNAME attributes"));
    }
    *name = Some(parsed);
    Ok(())
}

fn validate_link_prop_list(mut prop_tail: &[u8]) -> Result<(), DecodeError> {
    while !prop_tail.is_empty() {
        let (prop, prop_rest) = next_nla(prop_tail, "IFLA_PROP_LIST")?;
        if prop.kind() == IFLA_ALT_IFNAME {
            if prop.nested_flag() {
                return Err(DecodeError::from("unexpected NLA_F_NESTED on IFLA_ALT_IFNAME"));
            }
            // Kernel policy `[IFLA_ALT_IFNAME] = { .type = NLA_STRING, .len = ALTIFNAMSIZ - 1 }`:
            // The payload needs a byte, but that byte can be the terminating NUL.
            if prop.value().is_empty() {
                return Err(DecodeError::from("missing IFLA_ALT_IFNAME value"));
            }
            let _ = strip_cstr_bytes(prop.value(), ALTIFNAMSIZ, true, "IFLA_ALT_IFNAME")?;
        }
        prop_tail = prop_rest;
    }
    Ok(())
}

fn parse_standard_link_attr(
    nla: &NlaBuffer<&[u8]>,
    family: AddressFamily,
    mac: &mut Option<String>,
    kind: &mut Option<String>,
) -> Result<(), DecodeError> {
    match LinkAttribute::parse_with_param(nla, family)? {
        LinkAttribute::Address(b) => *mac = mac_text(&b),
        LinkAttribute::LinkInfo(infos) => {
            *kind = infos.iter().find_map(|i| match i {
                LinkInfo::Kind(k) => Some(k.to_string()),
                _ => None,
            });
        }
        _ => {}
    }
    Ok(())
}

/// Strictly decodes an `RTM_NEWLINK` payload while accepting valid non-UTF-8 Linux interface
/// names (`IFLA_IFNAME`), aliases (`IFLA_IFALIAS`), and alternate names (`IFLA_PROP_LIST` /
/// `IFLA_ALT_IFNAME`). Every NLA is validated for framing and 4-byte alignment, conflicting
/// duplicate `IFLA_IFNAME` attributes are rejected, and all other link attributes undergo full
/// `LinkAttribute::parse_with_param` validation.
fn parse_dump_link_payload(payload: &[u8]) -> Result<DumpLink, DecodeError> {
    let header = LinkHeader::parse(payload)?;
    let mut tail = payload
        .get(LINK_HEADER_LEN..)
        .ok_or_else(|| DecodeError::from("truncated RTM_NEWLINK payload"))?;
    let mut name: Option<LinkName> = None;
    let mut mac = None;
    let mut kind = None;
    while !tail.is_empty() {
        let (nla, rest) = next_nla(tail, "RTM_NEWLINK")?;
        match nla.kind() {
            IFLA_IFNAME => parse_link_ifname_nla(&nla, &mut name)?,
            IFLA_IFALIAS => {
                if nla.nested_flag() {
                    return Err(DecodeError::from("unexpected NLA_F_NESTED on IFLA_IFALIAS"));
                }
                let _ = strip_cstr_bytes(nla.value(), IFALIASZ, true, "IFLA_IFALIAS")?;
            }
            IFLA_PROP_LIST => validate_link_prop_list(nla.value())?,
            _ => parse_standard_link_attr(&nla, header.interface_family, &mut mac, &mut kind)?,
        }
        tail = rest;
    }
    Ok(DumpLink {
        header,
        name,
        mac,
        kind,
    })
}

/// Strictly decodes an `AF_INET` / `AF_INET6` `RTM_NEWADDR` payload while tolerating valid
/// non-UTF-8 `IFA_LABEL` bytes (which Linux `inet_fill_ifaddr` emits for IPv4 addresses on
/// non-UTF-8 interfaces) so local-address and directed-broadcast exclusions are preserved.
fn parse_dump_ip_address_payload(payload: &[u8]) -> Result<AddressMessage, DecodeError> {
    let header = AddressHeader::parse(payload)?;
    let mut tail = payload
        .get(ADDRESS_HEADER_LEN..)
        .ok_or_else(|| DecodeError::from("truncated IP RTM_NEWADDR payload"))?;
    let mut attributes = Vec::new();
    while !tail.is_empty() {
        let (nla, rest) = next_nla(tail, "IP RTM_NEWADDR")?;
        if nla.kind() == IFA_LABEL {
            if nla.nested_flag() {
                return Err(DecodeError::from("unexpected NLA_F_NESTED on IFA_LABEL"));
            }
            // Kernel `net/ipv4/devinet.c` copies `IFA_LABEL` via `nla_strscpy(..., IFNAMSIZ)`:
            // permits spaces, colons (e.g. `eth0:0`), and non-UTF-8 bytes up to 15 bytes.
            let raw = strip_cstr_bytes(nla.value(), IFNAMSIZ, false, "IFA_LABEL")?;
            if let Ok(label) = std::str::from_utf8(raw) {
                attributes.push(AddressAttribute::Label(label.to_owned()));
            }
        } else {
            attributes.push(AddressAttribute::parse(&nla)?);
        }
        tail = rest;
    }
    let mut msg = AddressMessage::default();
    msg.header = header;
    msg.attributes = attributes;
    Ok(msg)
}

/// Wire message type for rtnetlink dumps: strictly parses `RTM_NEWLINK` with raw-byte
/// `IFLA_IFNAME` handling and `AF_INET`/`AF_INET6` `RTM_NEWADDR` with raw-byte `IFA_LABEL`
/// handling.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DumpRouteMessage {
    Route(RouteNetlinkMessage),
    Link(DumpLink),
}

impl From<RouteNetlinkMessage> for DumpRouteMessage {
    fn from(msg: RouteNetlinkMessage) -> Self {
        Self::Route(msg)
    }
}

impl NetlinkSerializable for DumpRouteMessage {
    fn message_type(&self) -> u16 {
        match self {
            Self::Route(msg) => msg.message_type(),
            Self::Link(_) => RTM_NEWLINK,
        }
    }

    fn buffer_len(&self) -> usize {
        match self {
            Self::Route(msg) => msg.buffer_len(),
            Self::Link(_) => 0,
        }
    }

    fn serialize(&self, buffer: &mut [u8]) {
        if let Self::Route(msg) = self {
            msg.serialize(buffer);
        }
    }
}

impl NetlinkDeserializable for DumpRouteMessage {
    type Error = DecodeError;

    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, Self::Error> {
        if header.message_type == RTM_NEWLINK {
            return parse_dump_link_payload(payload).map(Self::Link);
        }
        let ip_families = [AddressFamily::Inet, AddressFamily::Inet6].map(u8::from);
        if header.message_type == RTM_NEWADDR && payload.first().is_some_and(|f| ip_families.contains(f)) {
            return parse_dump_ip_address_payload(payload)
                .map(|msg| Self::Route(RouteNetlinkMessage::NewAddress(msg)));
        }
        RouteNetlinkMessage::deserialize(header, payload).map(Self::Route)
    }
}

fn dump_request(msg: RouteNetlinkMessage) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut req = NetlinkMessage::from(msg);
    req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    req
}

fn dump_wire_request(req: &NetlinkMessage<RouteNetlinkMessage>) -> NetlinkMessage<DumpRouteMessage> {
    let payload = match &req.payload {
        NetlinkPayload::InnerMessage(inner) => {
            NetlinkPayload::InnerMessage(DumpRouteMessage::Route(inner.clone()))
        }
        _ => NetlinkPayload::Noop,
    };
    NetlinkMessage::new(req.header, payload)
}

fn address_dump_request(family: AddressFamily) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut msg = AddressMessage::default();
    msg.header.family = family;
    dump_request(RouteNetlinkMessage::GetAddress(msg))
}

fn route_dump_request() -> NetlinkMessage<RouteNetlinkMessage> {
    let mut msg = RouteMessage::default();
    msg.header.address_family = AddressFamily::Inet;
    dump_request(RouteNetlinkMessage::GetRoute(msg))
}

/// An IPv4 route of the main table, but for the default one and what the kernel remembers of one address,
/// as a path's MTU.
fn main_route(msg: &RouteMessage) -> Option<Route> {
    let h = &msg.header;
    if (h.address_family, h.table) != (AddressFamily::Inet, RouteHeader::RT_TABLE_MAIN)
        || h.destination_prefix_length == 0
        || h.flags.contains(RouteFlags::Cloned)
    {
        return None;
    }
    let (mut net, mut link, mut metric, mut direct) = (None, None, 0, h.kind == RouteType::Unicast);
    for a in &msg.attributes {
        match a {
            RouteAttribute::Destination(RouteAddress::Inet(ip)) => {
                net = ipnet::IpNet::new((*ip).into(), h.destination_prefix_length).ok();
            }
            RouteAttribute::Oif(index) => link = Some(*index),
            RouteAttribute::Priority(m) => metric = *m,
            RouteAttribute::Gateway(_) | RouteAttribute::Via(_) | RouteAttribute::MultiPath(_) => {
                direct = false
            }
            _ => {}
        }
    }
    Some(Route {
        net: net?.trunc(),
        link: link.filter(|_| direct),
        metric,
    })
}

async fn routes_on_socket<S: AsyncSocket>(socket: S) -> anyhow::Result<Vec<Route>> {
    let (mut conn, handle, mut unsolicited) =
        rtnetlink::proto::from_socket_with_codec::<DumpRouteMessage, S, StrictNetlinkCodec>(socket);
    conn.set_forward_done(true);
    let read = async move {
        let mut routes = Vec::new();
        let req = dump_wire_request(&route_dump_request());
        let stream = handle.request(req, SocketAddr::new(0, 0))?;
        collect_dump(stream, &mut unsolicited, "route", None, |inner| {
            if let DumpRouteMessage::Route(RouteNetlinkMessage::NewRoute(r)) = &inner
                && let Some(route) = main_route(r)
            {
                anyhow::ensure!(routes.len() < MAX_ENTRIES, "over {MAX_ENTRIES} routes");
                routes.push(route);
            }
            Ok(())
        })
        .await?;
        Ok(routes)
    };
    tokio::pin!(conn, read);
    tokio::select! {
        biased;
        res = &mut read => res,
        () = &mut conn => anyhow::bail!("netlink connection ended before the routes were read"),
    }
}

/// [`Table::routes`], within `left`. Only the networks behind tunnels need them, so a failure leaves them
/// out and nothing else.
async fn read_routes<S, F>(left: Duration, open_socket: F) -> Vec<Route>
where
    S: AsyncSocket,
    F: FnOnce() -> io::Result<S>,
{
    let read = async move { routes_on_socket(open_socket()?).await };
    let read = tokio::time::timeout(left.min(ROUTES_TIMEOUT), read).await;
    let read = read.unwrap_or_else(|_| Err(anyhow::anyhow!("the kernel took too long")));
    read.unwrap_or_else(|e| {
        tracing::debug!("can't read the routes: {}", crate::diag::cap_chain(&e));
        Vec::new()
    })
}

fn serialize_nlmsg(mut msg: NetlinkMessage<RouteNetlinkMessage>, seq: u32) -> Vec<u8> {
    msg.header.sequence_number = seq;
    msg.finalize();
    let mut buf = vec![0u8; msg.buffer_len()];
    msg.serialize(&mut buf);
    buf
}

fn valid_ack_tlvs(mut tail: &[u8]) -> bool {
    while !tail.is_empty() {
        let Ok(nla) = NlaBuffer::new_checked(tail) else {
            return false;
        };
        let len = usize::from(nla.length());
        let step = if len == tail.len() {
            len
        } else {
            let Some(aligned) = align4(len) else {
                return false;
            };
            if aligned > tail.len() {
                return false;
            }
            aligned
        };
        tail = &tail[step..];
    }
    true
}

/// Returns `true` only when `err` is an `-EAFNOSUPPORT` or `-EOPNOTSUPP` `nlmsgerr` echoing the
/// exact request we sent (its full serialized header + payload when uncapped, or its exact 16-byte
/// `nlmsghdr` when `NLM_F_CAPPED`), with any trailing bytes present only under `NLM_F_ACK_TLVS`
/// and framed as valid NLAs.
fn is_matching_unsupported_family_error(
    expected_req: &NetlinkMessage<RouteNetlinkMessage>,
    outer: &NetlinkHeader,
    err: &ErrorMessage,
) -> bool {
    let unsupported_errno = err.code.and_then(|c| c.get().checked_neg()).is_some_and(|errno| {
        errno == rustix::io::Errno::AFNOSUPPORT.raw_os_error()
            || errno == rustix::io::Errno::OPNOTSUPP.raw_os_error()
    });
    if !unsupported_errno || outer.sequence_number == 0 {
        return false;
    }
    let expected_wire = serialize_nlmsg(expected_req.clone(), outer.sequence_number);
    let expected_echo = if outer.flags & NLM_F_CAPPED != 0 {
        let Some(hdr) = expected_wire.get(..NETLINK_HEADER_LEN) else {
            return false;
        };
        hdr
    } else {
        expected_wire.as_slice()
    };
    let Some(tail) = err.header.strip_prefix(expected_echo) else {
        return false;
    };
    ack_tail_valid(outer.flags, tail)
}

fn ack_tail_valid(flags: u16, tail: &[u8]) -> bool {
    tail.is_empty() || (flags & NLM_F_ACK_TLVS != 0 && valid_ack_tlvs(tail))
}

struct LinkCollector<'a> {
    table: &'a mut Table,
    found: &'a mut Vec<Link>,
    seen: HashMap<u32, LinkName>,
    truncated: bool,
}

impl LinkCollector<'_> {
    fn record(&mut self, l: &DumpLink) -> anyhow::Result<()> {
        let index = l.header.index;
        if index == 0 {
            anyhow::bail!("link record has interface index zero");
        }
        let link_name = l
            .name
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("link record has no interface name"))?;
        if let Some(prev) = self.seen.get(&index) {
            if prev != link_name {
                anyhow::bail!("link dump returned conflicting names for interface index {index}");
            }
            return Ok(());
        }
        if self.seen.len() < MAX_ENTRIES {
            self.seen.insert(index, link_name.clone());
        }
        match link_name {
            LinkName::Utf8(name) => {
                if self.table.names.contains_key(&index) || self.table.names.len() < MAX_ENTRIES {
                    self.table.names.insert(index, name.as_str().into());
                }
                if self.found.len() < MAX_ENTRIES {
                    let flags = l.header.flags;
                    self.found.push(Link {
                        index,
                        up: flags.contains(LinkFlags::Up),
                        carrier: flags.contains(LinkFlags::LowerUp),
                        kind: l.kind.clone().unwrap_or_else(|| {
                            if flags.contains(LinkFlags::Loopback) {
                                "loopback".into()
                            } else if l.header.link_layer_type == LinkLayerType::Ether {
                                "ethernet".into()
                            } else {
                                "other".into()
                            }
                        }),
                        mac: l.mac.clone(),
                        name: name.clone(),
                    });
                } else {
                    self.truncated = true;
                }
            }
            LinkName::NonUtf8(_) => {
                // Valid Linux non-UTF-8 interface names must never poison other links or local
                // address exclusions, and must never enter `table.names` or `InterfaceReport` via
                // a lossy display name so only exact permitted UTF-8 names authorize admission.
                self.truncated = true;
            }
        }
        Ok(())
    }
}

struct AddrCollector<'a> {
    table: &'a mut Table,
    held: &'a mut Vec<(IpAddr, u8, u32)>,
    seen_held: HashSet<(IpAddr, u8, u32)>,
    seen_nets: HashSet<(ipnet::IpNet, u32)>,
    /// True when `held` hit `MAX_ENTRIES` (for `InterfaceReport::truncated`).
    report_truncated: bool,
    /// True when `table.addrs` hit `MAX_ENTRIES` and omitted a distinct local address.
    local_addrs_truncated: bool,
}

impl AddrCollector<'_> {
    fn record(
        &mut self,
        msg: &AddressMessage,
        expected_family: AddressFamily,
    ) -> anyhow::Result<ParsedAddress> {
        let parsed = parse_address_for_family(msg, expected_family)?;
        let ParsedAddress {
            index,
            local,
            local_prefix_len,
            client_net,
        } = parsed;
        if self.table.addrs.contains_key(&local) || self.table.addrs.len() < MAX_ENTRIES {
            if self
                .table
                .addrs
                .insert(local, index)
                .is_some_and(|other| other != index)
            {
                self.table.shared.insert(local);
            }
            if let IpAddr::V6(v6) = local
                && v6.is_unicast_link_local()
            {
                let links = self.table.link_local_links.entry(v6).or_default();
                if links.contains(&index) || links.len() < MAX_ENTRIES {
                    links.insert(index);
                } else {
                    self.local_addrs_truncated = true;
                }
            }
        } else {
            self.local_addrs_truncated = true;
        }
        let inv_entry = (local, local_prefix_len, index);
        if !self.seen_held.contains(&inv_entry) {
            if self.held.len() < MAX_ENTRIES {
                self.seen_held.insert(inv_entry);
                self.held.push(inv_entry);
            } else {
                self.report_truncated = true;
            }
        }
        if let Some(net) = client_net {
            let net_entry = (net, index);
            if !self.seen_nets.contains(&net_entry) && self.table.nets.len() < MAX_ENTRIES {
                self.seen_nets.insert(net_entry);
                self.table.nets.push(net_entry);
            }
        }
        Ok(parsed)
    }
}

fn check_unsolicited(
    item: Option<(NetlinkMessage<DumpRouteMessage>, SocketAddr)>,
    what: &str,
) -> anyhow::Result<()> {
    match item {
        Some((msg, _)) => match msg.payload {
            NetlinkPayload::Overrun(_) => {
                anyhow::bail!("{what} dump lost netlink messages (ENOBUFS / NLMSG_OVERRUN)");
            }
            NetlinkPayload::Error(err) => {
                anyhow::bail!("{what} dump received unsolicited netlink error: {err}");
            }
            NetlinkPayload::Noop => Ok(()),
            other => {
                anyhow::bail!("{what} dump received unexpected unsolicited message: {other:?}");
            }
        },
        None => anyhow::bail!("{what} netlink connection closed unexpectedly"),
    }
}

fn drain_unsolicited<U>(unsolicited: &mut U, what: &str) -> anyhow::Result<()>
where
    U: Stream<Item = (NetlinkMessage<DumpRouteMessage>, SocketAddr)> + Unpin,
{
    while let Some(item) = unsolicited.next().now_or_never() {
        check_unsolicited(item, what)?;
    }
    Ok(())
}

enum DumpOutcome {
    Completed,
    UnsupportedFamily,
}

/// Drains one rtnetlink multipart dump response stream, monitoring the unsolicited channel for
/// receive overruns (`ENOBUFS`) or connection closure, checking header flags on every message,
/// and requiring an explicit successful `NLMSG_DONE` terminator.
async fn collect_dump<S, U>(
    stream: S,
    unsolicited: &mut U,
    what: &str,
    expected_req: Option<&NetlinkMessage<RouteNetlinkMessage>>,
    mut on_inner: impl FnMut(DumpRouteMessage) -> anyhow::Result<()>,
) -> anyhow::Result<DumpOutcome>
where
    S: Stream<Item = NetlinkMessage<DumpRouteMessage>>,
    U: Stream<Item = (NetlinkMessage<DumpRouteMessage>, SocketAddr)> + Unpin,
{
    tokio::pin!(stream);
    let mut done_ok = false;
    let mut saw_inner = false;
    loop {
        let next = tokio::select! {
            biased;
            u = unsolicited.next() => {
                check_unsolicited(u, what)?;
                continue;
            }
            m = stream.next() => m,
        };
        let Some(NetlinkMessage { header, payload, .. }) = next else {
            break;
        };
        if header.flags & NLM_F_DUMP_INTR != 0 {
            anyhow::bail!("{what} dump interrupted by concurrent kernel change (NLM_F_DUMP_INTR)");
        }
        match payload {
            NetlinkPayload::InnerMessage(inner) => {
                saw_inner = true;
                on_inner(inner)?;
            }
            NetlinkPayload::Done(done) => {
                drain_unsolicited(unsolicited, what)?;
                if done.code != 0 {
                    anyhow::bail!("{what} dump failed on NLMSG_DONE (code {})", done.code);
                }
                if !ack_tail_valid(header.flags, &done.extended_ack) {
                    anyhow::bail!("{what} dump ended with invalid extended acknowledgement attributes");
                }
                done_ok = true;
                break;
            }
            NetlinkPayload::Error(err) => {
                if let Some(expected_req) = expected_req
                    && !saw_inner
                    && is_matching_unsupported_family_error(expected_req, &header, &err)
                {
                    drain_unsolicited(unsolicited, what)?;
                    return Ok(DumpOutcome::UnsupportedFamily);
                }
                anyhow::bail!("{what} dump returned netlink error: {err}");
            }
            NetlinkPayload::Overrun(_) => {
                anyhow::bail!("{what} dump overrun (NLMSG_OVERRUN)");
            }
            NetlinkPayload::Noop => {}
            other => {
                anyhow::bail!("{what} dump returned unexpected netlink payload: {other:?}");
            }
        }
    }
    drain_unsolicited(unsolicited, what)?;
    if !done_ok {
        anyhow::bail!("{what} dump ended without NLMSG_DONE");
    }
    Ok(DumpOutcome::Completed)
}

async fn collect_links<S, U>(
    stream: S,
    unsolicited: &mut U,
    t: &mut Table,
    found: &mut Vec<Link>,
) -> anyhow::Result<bool>
where
    S: Stream<Item = NetlinkMessage<DumpRouteMessage>>,
    U: Stream<Item = (NetlinkMessage<DumpRouteMessage>, SocketAddr)> + Unpin,
{
    let mut collector = LinkCollector {
        table: t,
        found,
        seen: HashMap::new(),
        truncated: false,
    };
    collect_dump(stream, unsolicited, "link", None, |inner| match inner {
        DumpRouteMessage::Link(l) => collector.record(&l),
        other => anyhow::bail!("link dump returned unexpected message: {other:?}"),
    })
    .await?;
    Ok(collector.truncated)
}

fn hash_parsed_address(addr: &ParsedAddress, domain: u8) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    domain.hash(&mut hasher);
    addr.hash(&mut hasher);
    hasher.finish()
}

/// Bounded multiset summary of parsed IPv4 records collected during `RTM_GETADDR(AF_INET)`, used
/// to verify that an all-`AF_INET` response to `RTM_GETADDR(AF_INET6)` is Linux's `PF_UNSPEC`
/// `rtnl_dump_all` fallback rather than partial, extraneous, or corrupt records.
#[derive(Default)]
struct V4Evidence {
    /// Exact multiset of parsed IPv4 records while distinct entries stay within `MAX_ENTRIES`.
    /// Cleared if distinct entries exceed `MAX_ENTRIES` so memory stays strictly bounded.
    entries: HashMap<ParsedAddress, usize>,
    total: usize,
    overflowed: bool,
    hash_sum_a: u64,
    hash_sum_b: u64,
}

impl V4Evidence {
    fn record(&mut self, addr: ParsedAddress) {
        self.total = self.total.saturating_add(1);
        self.hash_sum_a = self.hash_sum_a.wrapping_add(hash_parsed_address(&addr, 0));
        self.hash_sum_b = self.hash_sum_b.wrapping_add(hash_parsed_address(&addr, 1));
        if self.overflowed {
            return;
        }
        if let Some(count) = self.entries.get_mut(&addr) {
            *count = count.saturating_add(1);
        } else if self.entries.len() < MAX_ENTRIES {
            self.entries.insert(addr, 1);
        } else {
            self.overflowed = true;
            self.entries.clear();
            self.entries.shrink_to_fit();
        }
    }

    fn is_empty(&self) -> bool {
        self.total == 0
    }
}

enum V4FallbackMatcher<'a> {
    Exact(HashMap<ParsedAddress, usize>),
    Digest {
        expected: &'a V4Evidence,
        seen: usize,
        hash_sum_a: u64,
        hash_sum_b: u64,
    },
}

impl<'a> V4FallbackMatcher<'a> {
    fn new(expected: &'a V4Evidence) -> Self {
        if expected.overflowed {
            Self::Digest {
                expected,
                seen: 0,
                hash_sum_a: 0,
                hash_sum_b: 0,
            }
        } else {
            Self::Exact(expected.entries.clone())
        }
    }

    fn observe(&mut self, addr: ParsedAddress, what: &str) -> anyhow::Result<()> {
        match self {
            Self::Exact(remaining) => {
                let Some(count) = remaining.get_mut(&addr) else {
                    anyhow::bail!("{what} dump returned AF_INET record not matching IPv4 inventory");
                };
                if *count <= 1 {
                    remaining.remove(&addr);
                } else {
                    *count -= 1;
                }
                Ok(())
            }
            Self::Digest {
                expected,
                seen,
                hash_sum_a,
                hash_sum_b,
            } => {
                *seen = seen.saturating_add(1);
                if *seen > expected.total {
                    anyhow::bail!("{what} dump returned more AF_INET fallback records than IPv4 inventory");
                }
                *hash_sum_a = hash_sum_a.wrapping_add(hash_parsed_address(&addr, 0));
                *hash_sum_b = hash_sum_b.wrapping_add(hash_parsed_address(&addr, 1));
                Ok(())
            }
        }
    }

    fn verify_complete(&self, what: &str) -> anyhow::Result<()> {
        match self {
            Self::Exact(remaining) => {
                if !remaining.is_empty() {
                    anyhow::bail!("{what} IPv4 fallback dump did not match complete IPv4 inventory");
                }
                Ok(())
            }
            Self::Digest {
                expected,
                seen,
                hash_sum_a,
                hash_sum_b,
            } => {
                if *seen != expected.total
                    || *hash_sum_a != expected.hash_sum_a
                    || *hash_sum_b != expected.hash_sum_b
                {
                    anyhow::bail!("{what} IPv4 fallback dump did not match complete IPv4 inventory");
                }
                Ok(())
            }
        }
    }
}

enum AddressFamilyPass<'a> {
    /// `RTM_GETADDR(AF_INET)`: records parsed IPv4 inventory evidence for the following `AF_INET6`
    /// fallback check.
    Ipv4(&'a mut V4Evidence),
    /// `RTM_GETADDR(AF_INET6)`: accepts Linux's `PF_UNSPEC` `rtnl_dump_all` fallback only when
    /// it reproduces the complete non-empty IPv4 inventory from the preceding `AF_INET` pass
    /// and nothing else.
    Ipv6 { v4_fallback: Option<&'a V4Evidence> },
}

struct AddressFamilyCollector<'a, 'b, 'c> {
    what: &'static str,
    expected_family: AddressFamily,
    pass: AddressFamilyPass<'a>,
    collector: &'b mut AddrCollector<'c>,
    saw_requested_family: bool,
    v4_fallback: Option<V4FallbackMatcher<'a>>,
}

impl<'a, 'b, 'c> AddressFamilyCollector<'a, 'b, 'c> {
    fn new(pass: AddressFamilyPass<'a>, collector: &'b mut AddrCollector<'c>) -> Self {
        let (what, expected_family) = match &pass {
            AddressFamilyPass::Ipv4(_) => ("IPv4 address", AddressFamily::Inet),
            AddressFamilyPass::Ipv6 { .. } => ("IPv6 address", AddressFamily::Inet6),
        };
        Self {
            what,
            expected_family,
            pass,
            collector,
            saw_requested_family: false,
            v4_fallback: None,
        }
    }

    fn observe(&mut self, inner: DumpRouteMessage) -> anyhow::Result<()> {
        match inner {
            DumpRouteMessage::Route(RouteNetlinkMessage::NewAddress(a)) => self.observe_ip_address(&a),
            other => anyhow::bail!("{} dump returned unexpected message: {other:?}", self.what),
        }
    }

    fn observe_ip_address(&mut self, a: &AddressMessage) -> anyhow::Result<()> {
        if let AddressFamilyPass::Ipv6 {
            v4_fallback: Some(expected_v4),
        } = &self.pass
            && a.header.family == AddressFamily::Inet
            && !expected_v4.is_empty()
        {
            if self.saw_requested_family {
                anyhow::bail!("{} dump mixed AF_INET fallback and AF_INET6 records", self.what);
            }
            // Linux without a PF_INET6 handler dispatches `AF_INET6 RTM_GETADDR`
            // through `PF_UNSPEC` `rtnl_dump_all`, returning the host's IPv4 records.
            // Validate every record strictly as a real `AF_INET` address matching the
            // IPv4 inventory just collected without re-inserting it.
            let parsed = parse_address_for_family(a, AddressFamily::Inet)?;
            let matcher = self
                .v4_fallback
                .get_or_insert_with(|| V4FallbackMatcher::new(expected_v4));
            matcher.observe(parsed, self.what)?;
            return Ok(());
        }
        if self.v4_fallback.is_some() {
            anyhow::bail!(
                "{} dump mixed fallback and {:?} records",
                self.what,
                a.header.family
            );
        }
        let parsed = self.collector.record(a, self.expected_family)?;
        if let AddressFamilyPass::Ipv4(evidence) = &mut self.pass {
            evidence.record(parsed);
        }
        self.saw_requested_family = true;
        Ok(())
    }

    fn finish(self, outcome: DumpOutcome) -> anyhow::Result<DumpOutcome> {
        if let Some(matcher) = self.v4_fallback {
            matcher.verify_complete(self.what)?;
            return Ok(DumpOutcome::UnsupportedFamily);
        }
        Ok(outcome)
    }
}

async fn collect_address_family<S, U>(
    stream: S,
    unsolicited: &mut U,
    expected_req: &NetlinkMessage<RouteNetlinkMessage>,
    pass: AddressFamilyPass<'_>,
    collector: &mut AddrCollector<'_>,
) -> anyhow::Result<DumpOutcome>
where
    S: Stream<Item = NetlinkMessage<DumpRouteMessage>>,
    U: Stream<Item = (NetlinkMessage<DumpRouteMessage>, SocketAddr)> + Unpin,
{
    let mut state = AddressFamilyCollector::new(pass, collector);
    let outcome = collect_dump(stream, unsolicited, state.what, Some(expected_req), |inner| {
        state.observe(inner)
    })
    .await?;
    state.finish(outcome)
}

async fn dump_on_socket<S>(socket: S) -> anyhow::Result<Dump>
where
    S: AsyncSocket,
{
    let (mut conn, handle, mut unsolicited) =
        rtnetlink::proto::from_socket_with_codec::<DumpRouteMessage, S, StrictNetlinkCodec>(socket);
    // Forward NLMSG_DONE so we can inspect its NLM_F_DUMP_INTR flag, error code, and explicit
    // dump completion on link and address dumps.
    conn.set_forward_done(true);

    // Drive the netlink connection inline in this future rather than spawning a background task,
    // so timing out or failing drops the connection and socket synchronously with zero stuck
    // background work.
    let dump_fut = async move {
        let kernel = SocketAddr::new(0, 0);
        let mut t = Table::default();
        // For the inventory: the links, and each address with its prefix length and interface.
        let mut found: Vec<Link> = Vec::new();
        let mut held: Vec<(IpAddr, u8, u32)> = Vec::new();
        // Drain each dump completely to NLMSG_DONE before issuing the next on the same netlink
        // socket (Linux allows one active dump per socket). Always request IPv4 and IPv6
        // addresses separately over NETLINK_ROUTE rather than probing `socket(AF_INET6)` (which
        // can return `EAFNOSUPPORT` under systemd `RestrictAddressFamilies` even when IPv6
        // addresses are readable over netlink, and can wait on kernel module autoload). Share one
        // collector/cap across both families.
        let link_req = dump_request(RouteNetlinkMessage::GetLink(LinkMessage::default()));
        let links = handle.request(dump_wire_request(&link_req), kernel)?;
        let links_truncated = collect_links(links, &mut unsolicited, &mut t, &mut found).await?;
        let (addrs_report_truncated, local_addrs_truncated) = {
            let mut collector = AddrCollector {
                table: &mut t,
                held: &mut held,
                seen_held: HashSet::new(),
                seen_nets: HashSet::new(),
                report_truncated: false,
                local_addrs_truncated: false,
            };
            let mut supported_families = 0usize;
            let mut v4_evidence = V4Evidence::default();
            let v4_req = address_dump_request(AddressFamily::Inet);
            let v4_addrs = handle.request(dump_wire_request(&v4_req), kernel)?;
            let v4_completed = matches!(
                collect_address_family(
                    v4_addrs,
                    &mut unsolicited,
                    &v4_req,
                    AddressFamilyPass::Ipv4(&mut v4_evidence),
                    &mut collector,
                )
                .await?,
                DumpOutcome::Completed
            );
            if v4_completed {
                supported_families += 1;
            }
            let v6_req = address_dump_request(AddressFamily::Inet6);
            let v6_addrs = handle.request(dump_wire_request(&v6_req), kernel)?;
            if matches!(
                collect_address_family(
                    v6_addrs,
                    &mut unsolicited,
                    &v6_req,
                    AddressFamilyPass::Ipv6 {
                        v4_fallback: v4_completed.then_some(&v4_evidence),
                    },
                    &mut collector,
                )
                .await?,
                DumpOutcome::Completed
            ) {
                supported_families += 1;
            }
            if supported_families == 0 {
                anyhow::bail!("kernel rejected all attempted IP address dumps as unsupported");
            }
            (collector.report_truncated, collector.local_addrs_truncated)
        };
        Ok(Dump {
            table: t,
            links: found,
            addrs: held,
            report_truncated: links_truncated || addrs_report_truncated,
            local_addrs_truncated,
        })
    };

    tokio::pin!(conn);
    tokio::pin!(dump_fut);
    tokio::select! {
        biased;
        res = &mut dump_fut => res,
        () = &mut conn => anyhow::bail!("netlink connection ended before interface dump completed"),
    }
}

/// Gives up after `timeout`. A syscall that blocks the thread past it can still end in a dump:
/// [`Interfaces::publish`] refuses one that comes after the refresh's deadline.
async fn dump_with_timeout<S, F>(timeout: Duration, open_socket: F) -> anyhow::Result<Dump>
where
    S: AsyncSocket,
    F: FnOnce() -> io::Result<S>,
{
    tokio::time::timeout(timeout, async move {
        let socket = open_socket()?;
        dump_on_socket(socket).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("interface dump timed out"))?
}

async fn dump_kernel() -> anyhow::Result<Dump> {
    let started = Instant::now();
    let mut dump = dump_with_timeout(DUMP_TIMEOUT, || StrictSocket::new(NETLINK_ROUTE)).await?;
    // Well before the refresh's deadline, which refuses the whole read.
    let left = (DUMP_TIMEOUT - ROUTES_MARGIN).saturating_sub(started.elapsed());
    dump.table.routes = read_routes(left, || StrictSocket::new(NETLINK_ROUTE)).await;
    Ok(dump)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    use rtnetlink::packet_core::{
        DefaultNla, DoneMessage, Emitable, NLA_F_NESTED, NLM_F_ACK, NLM_F_MULTIPART,
    };

    use super::*;
    use crate::bypass::{allowable_ip, firewall_target_ip};

    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    const MS: Duration = Duration::from_millis(1);

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn link(index: u32, name: &str) -> Link {
        Link {
            index,
            name: name.into(),
            up: true,
            carrier: true,
            kind: "ethernet".into(),
            mac: mac_text(&[2, 0, 0, 0, 0, u8::try_from(index).unwrap_or(0)]),
        }
    }

    /// What a clean refresh reads on a host with `links`, each with one address (`ip/prefix`).
    fn dump_for(links: &[(u32, &str, &str)]) -> Dump {
        let mut dump = Dump {
            table: Table::default(),
            links: Vec::new(),
            addrs: Vec::new(),
            report_truncated: false,
            local_addrs_truncated: false,
        };
        for &(index, name, addr) in links {
            let net: ipnet::IpNet = addr.parse().unwrap();
            dump.table.names.insert(index, name.into());
            dump.table.addrs.insert(net.addr(), index);
            dump.table.nets.push((net.trunc(), index));
            dump.links.push(link(index, name));
            dump.addrs.push((net.addr(), net.prefix_len(), index));
        }
        dump
    }

    impl Interfaces {
        fn apply_refresh(&self, dump: Dump) {
            self.publish(dump, u64::MAX).unwrap();
        }

        /// The networks clients can be on, each with its interface's name, in order; the last
        /// known ones when no read is fresh.
        fn networks(&self) -> Vec<(String, Option<String>)> {
            let table = Arc::clone(&self.read().table);
            let mut nets: Vec<_> = table
                .nets
                .iter()
                .map(|(n, i)| (n.to_string(), table.names.get(i).map(ToString::to_string)))
                .collect();
            nets.sort_unstable();
            nets
        }
    }

    /// What [`Interfaces::networks`] gives for these networks and interfaces.
    fn on(nets: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
        nets.iter()
            .map(|&(n, i)| (n.to_owned(), Some(i.to_owned())))
            .collect()
    }

    #[test]
    fn the_inventory_is_sorted_bounded_and_carries_each_links_addresses() {
        let links = [link(3, "br0"), link(1, "lo"), link(2, "eth0")];
        let addrs = [
            (ip("fd00::1"), 64, 3),
            (ip("192.168.1.1"), 24, 3),
            (ip("192.168.1.1"), 24, 3),
            (ip("127.0.0.1"), 8, 1),
            (ip("10.0.0.1"), 30, 9),
        ];
        let (items, truncated) = inventory(&links, &addrs);
        assert!(!truncated);
        assert_eq!(
            items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            ["br0", "eth0", "lo"]
        );
        assert_eq!(items[0].addresses, ["192.168.1.1/24", "fd00::1/64"]);
        assert_eq!(items[0].index, 3);
        assert_eq!(items[0].mac.as_deref(), Some("02:00:00:00:00:03"));
        assert!(
            items[1].addresses.is_empty(),
            "an address of no listed link is left out"
        );
        assert_eq!(mac_text(&[0; 6]), None);
        assert_eq!(mac_text(&[1, 2, 3]), None);

        // Bounded, and it says so.
        let many: Vec<Link> = (0..300).map(|i| link(i, &format!("v{i:03}"))).collect();
        let (items, truncated) = inventory(&many, &[]);
        assert_eq!(items.len(), MAX_INTERFACES);
        assert!(truncated);
        let addrs: Vec<(IpAddr, u8, u32)> = (0..100u32)
            .map(|i| (IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)), 32, 1))
            .collect();
        let (items, truncated) = inventory(&[link(1, "lo")], &addrs);
        assert_eq!(items[0].addresses.len(), MAX_INTERFACE_ADDRESSES);
        assert!(truncated);
    }

    #[test]
    fn only_a_change_replaces_the_report() {
        let ifs = Interfaces::with_manual_clock();
        let generation = || ifs.report_stamped().1.generation;
        assert!(ifs.report().is_none());
        // Never readable: an empty, unavailable report.
        ifs.mark_unavailable();
        let r = ifs.report().unwrap();
        assert!(!r.available && r.items.is_empty());
        let lo = || dump_for(&[(1, "lo", "127.0.0.1/8")]);
        ifs.apply_refresh(lo());
        let first = ifs.report().unwrap();
        assert!(first.available);
        assert_eq!(generation(), 2);
        // The same read again, also after the last one ran out: nothing changes, `since` stays.
        ifs.apply_refresh(lo());
        ifs.advance_clock(MAX_MAPPING_AGE + MS);
        assert!(!ifs.report().unwrap().available);
        ifs.apply_refresh(lo());
        assert_eq!(generation(), 2);
        assert_eq!(ifs.report().unwrap(), first);
        // A failed read keeps the items, marked unavailable, once.
        ifs.mark_unavailable();
        ifs.mark_unavailable();
        assert_eq!(generation(), 3);
        let r = ifs.report().unwrap();
        assert!(!r.available);
        assert_eq!(r.items, first.items);
        // Readable again, and changed.
        ifs.apply_refresh(dump_for(&[(1, "lo", "127.0.0.1/8"), (2, "eth0", "10.0.0.1/24")]));
        assert_eq!(generation(), 4);
        assert!(ifs.report().unwrap().available);
    }

    /// Every refresh is announced to `subscribe_changes`, but only a failed one, or one that
    /// changes the table, its completeness or its freshness, to `subscribe_table_changes`: a
    /// probe pass slower than the refresh period still ends (#1516).
    #[test]
    fn only_a_failed_or_changed_refresh_is_a_table_change() {
        let ifs = Interfaces::with_manual_clock();
        let mut every = ifs.subscribe_changes();
        let mut table_changes = ifs.subscribe_table_changes();
        let mut announced = |table_changed: bool| {
            assert!(every.has_changed().unwrap());
            every.mark_unchanged();
            assert_eq!(table_changes.has_changed().unwrap(), table_changed);
            table_changes.mark_unchanged();
        };
        let lo = || dump_for(&[(1, "lo", "127.0.0.1/8")]);
        let two = || dump_for(&[(1, "lo", "127.0.0.1/8"), (2, "eth0", "10.0.0.1/24")]);
        // The first table is a change; the same one read again is not.
        ifs.apply_refresh(lo());
        announced(true);
        for _ in 0..3 {
            ifs.apply_refresh(lo());
            announced(false);
        }
        // A failure is, and so is the same table read once it ends.
        ifs.mark_unavailable();
        announced(true);
        ifs.apply_refresh(lo());
        announced(true);
        // A refresh that ends past its deadline fails, also with the same table.
        ifs.advance_clock(MS);
        assert!(ifs.publish(lo(), 0).is_err());
        announced(true);
        ifs.apply_refresh(lo());
        announced(true);
        // The same table after the last one ran out.
        ifs.advance_clock(MAX_MAPPING_AGE + MS);
        ifs.apply_refresh(lo());
        announced(true);
        // A different table, and the same one omitting a local address.
        ifs.apply_refresh(two());
        announced(true);
        ifs.apply_refresh(two());
        announced(false);
        // The same table in another dump order is no change either.
        ifs.apply_refresh(dump_for(&[(2, "eth0", "10.0.0.1/24"), (1, "lo", "127.0.0.1/8")]));
        announced(false);
        let mut truncated = two();
        truncated.local_addrs_truncated = true;
        ifs.apply_refresh(truncated);
        announced(true);
    }

    // ---- The netlink reader, against a scripted socket ----

    type Msg = NetlinkMessage<RouteNetlinkMessage>;

    fn route(inner: RouteNetlinkMessage) -> Msg {
        let mut m = NetlinkMessage::from(inner);
        m.header.flags = NLM_F_MULTIPART;
        m
    }

    fn link_msg(index: u32, name: &str) -> Msg {
        let mut msg = LinkMessage::default();
        msg.header.index = index;
        msg.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        msg.header.link_layer_type = LinkLayerType::Ether;
        msg.attributes.push(LinkAttribute::IfName(name.into()));
        route(RouteNetlinkMessage::NewLink(msg))
    }

    fn addr_msg(family: AddressFamily, index: u32, prefix_len: u8, attributes: Vec<AddressAttribute>) -> Msg {
        let mut msg = AddressMessage::default();
        msg.header.family = family;
        msg.header.index = index;
        msg.header.prefix_len = prefix_len;
        msg.attributes = attributes;
        route(RouteNetlinkMessage::NewAddress(msg))
    }

    /// `addr` (`ip/prefix`) on a broadcast link, as Linux sends it: IPv4 gives the address as
    /// both `IFA_ADDRESS` and `IFA_LOCAL`, IPv6 only as `IFA_ADDRESS`.
    fn on_link(index: u32, addr: &str) -> Msg {
        let net: ipnet::IpNet = addr.parse().unwrap();
        let address = AddressAttribute::Address(net.addr());
        match net {
            ipnet::IpNet::V4(_) => addr_msg(
                AddressFamily::Inet,
                index,
                net.prefix_len(),
                vec![address, AddressAttribute::Local(net.addr())],
            ),
            ipnet::IpNet::V6(_) => addr_msg(AddressFamily::Inet6, index, net.prefix_len(), vec![address]),
        }
    }

    /// `local` on a point-to-point link to `peer` (`ip/prefix`).
    fn to_peer(index: u32, local: &str, peer: &str) -> Msg {
        let net: ipnet::IpNet = peer.parse().unwrap();
        let family = match net {
            ipnet::IpNet::V4(_) => AddressFamily::Inet,
            ipnet::IpNet::V6(_) => AddressFamily::Inet6,
        };
        let attributes = vec![
            AddressAttribute::Address(net.addr()),
            AddressAttribute::Local(ip(local)),
        ];
        addr_msg(family, index, net.prefix_len(), attributes)
    }

    fn done_with(code: i32, flags: u16, extended_ack: Vec<u8>) -> Msg {
        let mut done = DoneMessage::default();
        done.code = code;
        done.extended_ack = extended_ack;
        let mut m = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Done(done));
        m.header.flags = flags;
        m
    }

    fn done() -> Msg {
        done_with(0, NLM_F_MULTIPART, vec![])
    }

    fn noop(flags: u16) -> Msg {
        let mut m = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Noop);
        m.header.flags = flags;
        m
    }

    fn flagged(mut m: Msg, flags: u16) -> Msg {
        m.header.flags |= flags;
        m
    }

    fn encode(m: Msg) -> Vec<u8> {
        serialize_nlmsg(m, 0)
    }

    fn raw(message_type: u16, body: &[u8]) -> Vec<u8> {
        let total = NETLINK_HEADER_LEN + body.len();
        let mut raw = vec![0u8; total];
        let mut nb = NetlinkBuffer::new(&mut raw);
        nb.set_length(u32::try_from(total).unwrap());
        nb.set_message_type(message_type);
        nb.set_flags(NLM_F_MULTIPART);
        raw[NETLINK_HEADER_LEN..].copy_from_slice(body);
        raw
    }

    fn nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let nla = DefaultNla::new(kind, value.to_vec());
        let mut buf = vec![0u8; nla.buffer_len()];
        nla.emit(&mut buf);
        buf
    }

    fn raw_link(index: u32, nlas: &[Vec<u8>]) -> Vec<u8> {
        let hdr = LinkHeader {
            index,
            link_layer_type: LinkLayerType::Ether,
            flags: LinkFlags::Up | LinkFlags::LowerUp,
            ..Default::default()
        };
        let mut body = vec![0u8; hdr.buffer_len()];
        hdr.emit(&mut body);
        raw(RTM_NEWLINK, &[body, nlas.concat()].concat())
    }

    fn raw_addr(family: AddressFamily, index: u32, prefix_len: u8, nlas: &[Vec<u8>]) -> Vec<u8> {
        let hdr = AddressHeader {
            family,
            prefix_len,
            index,
            ..Default::default()
        };
        let mut body = vec![0u8; hdr.buffer_len()];
        hdr.emit(&mut body);
        raw(RTM_NEWADDR, &[body, nlas.concat()].concat())
    }

    /// A message whose header is valid but whose body is too short to parse.
    fn corrupt(message_type: u16) -> Vec<u8> {
        raw(message_type, &[0; 2])
    }

    /// The start of a message cut off inside its header.
    fn cut_off() -> Vec<u8> {
        vec![28, 0, 0, 0, 16, 0, 2, 0]
    }

    /// The kernel's `nlmsgerr` for `errno`, echoing `echoed` with `flags`, then `tail`.
    fn error(errno: rustix::io::Errno, echoed: &[u8], flags: u16, tail: &[u8]) -> Vec<u8> {
        let mut err = ErrorMessage::default();
        err.code = std::num::NonZeroI32::new(-errno.raw_os_error());
        err.header = [echoed, tail].concat();
        let mut m = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
        m.header.flags = flags;
        encode(m)
    }

    /// The kernel's "no such address family", echoing the whole request for `family`.
    fn unsupported(family: AddressFamily) -> Vec<u8> {
        let request = encode(address_dump_request(family));
        error(rustix::io::Errno::AFNOSUPPORT, &request, 0, &[])
    }

    fn concat_aligned(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for frame in frames {
            out.resize(align4(out.len()).unwrap(), 0);
            out.extend_from_slice(frame);
        }
        out
    }

    #[derive(Clone)]
    enum FakeRecv {
        /// One datagram of these messages. Their sequence numbers (and the one an `nlmsgerr`
        /// echoes) are offsets from the request's.
        Datagram(Vec<Vec<u8>>),
        Error(io::ErrorKind),
        Enobufs,
        Yield,
    }

    /// Adds `seq` to the sequence number at `at`, if the message holds one there.
    fn add_seq(frame: &mut [u8], at: usize, seq: u32) {
        if let Some(b) = frame.get_mut(at..at + 4) {
            let offset = u32::from_ne_bytes((&*b).try_into().unwrap());
            b.copy_from_slice(&seq.wrapping_add(offset).to_ne_bytes());
        }
    }

    impl FakeRecv {
        fn answering(mut self, seq: u32) -> Self {
            if let Self::Datagram(frames) = &mut self {
                for f in frames {
                    let is_error = f.get(4..6) == Some(&2u16.to_ne_bytes()[..]);
                    add_seq(f, 8, seq);
                    if is_error {
                        add_seq(f, NETLINK_HEADER_LEN + 4 + 8, seq);
                    }
                }
            }
            self
        }
    }

    /// How the socket answers one request.
    type Reply = Vec<FakeRecv>;

    fn frames(frames: Vec<Vec<u8>>) -> Reply {
        vec![FakeRecv::Datagram(frames)]
    }

    /// `msgs` in one datagram, as they are.
    fn exactly(msgs: Vec<Msg>) -> Reply {
        frames(msgs.into_iter().map(encode).collect())
    }

    /// A complete dump of `msgs`.
    fn dumped(mut msgs: Vec<Msg>) -> Reply {
        msgs.push(done());
        exactly(msgs)
    }

    #[derive(Default)]
    struct FakeSocketState {
        replies: VecDeque<Reply>,
        ready: VecDeque<FakeRecv>,
        waker: Option<std::task::Waker>,
    }

    #[derive(Clone, Default)]
    struct FakeSocketProbe {
        sent: Arc<Mutex<Vec<RouteNetlinkMessage>>>,
        max_chunk_seen: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    /// An in-memory socket that receives like `TokioSocket` (at most `buf.chunk_mut().len()`
    /// bytes of a datagram), under the real [`BoundedSocket`], framing and codec. A request
    /// beyond the script is never answered.
    struct FakeNetlinkSocket {
        state: Mutex<FakeSocketState>,
        probe: FakeSocketProbe,
    }

    impl Drop for FakeNetlinkSocket {
        fn drop(&mut self) {
            self.probe.dropped.store(true, Release);
        }
    }

    impl FakeNetlinkSocket {
        fn new(replies: Vec<Reply>, ready: Reply) -> (BoundedSocket<Self>, FakeSocketProbe) {
            let probe = FakeSocketProbe::default();
            let sock = Self {
                state: Mutex::new(FakeSocketState {
                    replies: replies.into(),
                    ready: ready.into(),
                    waker: None,
                }),
                probe: probe.clone(),
            };
            (BoundedSocket::with_limit(sock, MAX_DATAGRAM_BYTES), probe)
        }
    }

    impl AsyncSocket for FakeNetlinkSocket {
        fn socket_ref(&self) -> &Socket {
            unreachable!("no kernel socket")
        }

        fn socket_mut(&mut self) -> &mut Socket {
            unreachable!("no kernel socket")
        }

        fn new(_protocol: isize) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn poll_send(&self, _cx: &mut Context<'_>, _buf: &[u8]) -> Poll<io::Result<usize>> {
            unreachable!("netlink-proto sends to an address")
        }

        fn poll_send_to(
            &self,
            _cx: &mut Context<'_>,
            buf: &[u8],
            _addr: &SocketAddr,
        ) -> Poll<io::Result<usize>> {
            let msg = Msg::deserialize(buf).unwrap();
            let seq = msg.header.sequence_number;
            if let NetlinkPayload::InnerMessage(inner) = msg.payload {
                self.probe.sent.lock().unwrap().push(inner);
            }
            let mut st = self.state.lock().unwrap();
            let reply = st.replies.pop_front().unwrap_or_default();
            st.ready.extend(reply.into_iter().map(|r| r.answering(seq)));
            if let Some(w) = st.waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_recv<B: BufMut>(&self, cx: &mut Context<'_>, buf: &mut B) -> Poll<io::Result<()>> {
            self.poll_recv_from(cx, buf).map_ok(|_| ())
        }

        fn poll_recv_from<B: BufMut>(
            &self,
            cx: &mut Context<'_>,
            buf: &mut B,
        ) -> Poll<io::Result<SocketAddr>> {
            let mut st = self.state.lock().unwrap();
            let Some(item) = st.ready.pop_front() else {
                st.waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            match item {
                FakeRecv::Datagram(frames) => {
                    let bytes = concat_aligned(&frames);
                    let cap = buf.chunk_mut().len();
                    self.probe.max_chunk_seen.fetch_max(cap, Relaxed);
                    buf.put_slice(&bytes[..bytes.len().min(cap)]);
                    Poll::Ready(Ok(SocketAddr::new(0, 0)))
                }
                FakeRecv::Enobufs => Poll::Ready(Err(io::Error::from_raw_os_error(105))),
                FakeRecv::Error(kind) => Poll::Ready(Err(kind.into())),
                FakeRecv::Yield => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        fn poll_recv_from_full(&self, _cx: &mut Context<'_>) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
            unreachable!("BoundedSocket receives into its own buffer")
        }
    }

    /// One refresh's read, the socket answering its three requests like this.
    async fn read(links: Reply, v4: Reply, v6: Reply) -> anyhow::Result<Dump> {
        dump_on_socket(FakeNetlinkSocket::new(vec![links, v4, v6], vec![]).0).await
    }

    /// `br0` (2) and `ppp0` (4).
    fn links() -> Reply {
        dumped(vec![link_msg(2, "br0"), link_msg(4, "ppp0")])
    }

    /// What [`links`] has for IPv4.
    fn v4_msgs() -> Vec<Msg> {
        vec![
            on_link(2, "192.168.1.1/24"),
            to_peer(4, "10.0.0.1", "10.0.0.2/32"),
        ]
    }

    /// A tunnel's networks are those whose best route leads straight into it. Without the routes nothing is.
    #[tokio::test(start_paused = true)]
    async fn the_kernels_best_route_tells_what_is_behind_a_tunnel() {
        let route = |net: &str, link: u32, more: Vec<RouteAttribute>| {
            let net: ipnet::Ipv4Net = net.parse().unwrap();
            let mut m = RouteMessage::default();
            m.header.address_family = AddressFamily::Inet;
            m.header.destination_prefix_length = net.prefix_len();
            m.header.table = RouteHeader::RT_TABLE_MAIN;
            m.header.kind = RouteType::Unicast;
            m.attributes = vec![
                RouteAttribute::Destination(RouteAddress::Inet(net.addr())),
                RouteAttribute::Oif(link),
            ];
            m.attributes.extend(more);
            m
        };
        let via = || vec![RouteAttribute::Gateway(RouteAddress::Inet(v4("192.168.1.9")))];
        let mut other_table = route("10.50.7.0/24", 2, vec![]);
        other_table.header.table = 201;
        let mut dropped = route("10.50.6.0/24", 64, vec![]);
        dropped.header.kind = RouteType::BlackHole;
        let mut remembered = route("10.50.3.1/32", 64, vec![]);
        remembered.header.flags = RouteFlags::Cloned;
        let routes = [
            remembered,
            route("0.0.0.0/0", 64, vec![]),
            route("10.50.0.0/16", 64, vec![RouteAttribute::Priority(30)]),
            // More specific: through a gateway, into another interface, two alike, dropped.
            route("10.50.3.0/24", 2, via()),
            route("10.50.4.0/24", 5, vec![]),
            route("10.50.5.0/24", 64, vec![]),
            route("10.50.5.0/24", 5, vec![]),
            dropped,
            other_table,
            // The same network with a better metric elsewhere.
            route("10.60.0.0/16", 64, vec![RouteAttribute::Priority(30)]),
            route("10.60.0.0/16", 2, via()),
            // And with the better one into the tunnel.
            route("10.70.0.0/16", 5, vec![RouteAttribute::Priority(30)]),
            route("10.70.0.0/16", 64, vec![RouteAttribute::Priority(20)]),
        ]
        .map(|r| {
            let mut m = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(r));
            m.header.flags = NLM_F_MULTIPART;
            m
        })
        .to_vec();
        let read = |reply: Reply| {
            let sock = FakeNetlinkSocket::new(vec![reply], vec![]).0;
            read_routes(DUMP_TIMEOUT, move || Ok(sock))
        };
        let t = Table {
            routes: read(dumped(routes.clone())).await,
            ..Table::default()
        };
        for (addr, link) in [
            ("10.50.9.1", Some(64)),
            ("10.50.7.1", Some(64)),
            ("10.50.4.1", Some(5)),
            ("10.50.3.1", None),
            ("10.50.5.1", None),
            ("10.50.6.1", None),
            ("10.60.0.1", None),
            ("10.70.0.1", Some(64)),
            ("8.8.8.8", None),
            ("fd00::1", None),
        ] {
            assert_eq!(t.routed_into(ip(addr)), link, "{addr}");
        }
        let mut odd = encode(routes[1].clone());
        odd.truncate(NETLINK_HEADER_LEN + 4);
        for failed in [
            exactly(routes),
            vec![],
            vec![FakeRecv::Enobufs],
            frames(vec![odd]),
        ] {
            assert!(read(failed).await.is_empty());
        }
        assert!(
            read_routes(DUMP_TIMEOUT, || Err::<StrictSocket, _>(
                io::ErrorKind::PermissionDenied.into()
            ))
            .await
            .is_empty()
        );
    }

    #[tokio::test]
    async fn each_family_is_read_in_its_own_request_without_an_ipv6_socket() {
        let v6 = vec![
            on_link(2, "fd00::1/64"),
            to_peer(4, "2001:db8:1::1", "2001:db8:1::2/128"),
        ];
        let (sock, probe) =
            FakeNetlinkSocket::new(vec![links(), dumped(v4_msgs()), dumped(v6.clone())], vec![]);
        let dump = dump_with_timeout(DUMP_TIMEOUT, move || Ok(sock)).await.unwrap();
        assert!(
            probe.dropped.load(Acquire),
            "the socket goes with the refresh that opened it"
        );
        assert!(!dump.report_truncated && !dump.local_addrs_truncated);
        {
            let sent = probe.sent.lock().unwrap();
            let [
                RouteNetlinkMessage::GetLink(_),
                RouteNetlinkMessage::GetAddress(a),
                RouteNetlinkMessage::GetAddress(b),
            ] = sent.as_slice()
            else {
                panic!("unexpected requests: {sent:?}");
            };
            assert_eq!(
                (a.header.family, b.header.family),
                (AddressFamily::Inet, AddressFamily::Inet6)
            );
        }
        let ifs = Interfaces::new();
        ifs.apply_refresh(dump);
        for (own, name) in [
            ("192.168.1.1", "br0"),
            ("10.0.0.1", "ppp0"),
            ("fd00::1", "br0"),
            ("2001:db8:1::1", "ppp0"),
        ] {
            assert_eq!(ifs.interface_of(ip(own)).as_deref(), Some(name), "{own}");
            assert!(!allowable_ip(ip(own), &ifs), "{own}");
        }
        for client in ["fd00::42", "2001:db8:1::2"] {
            assert!(allowable_ip(ip(client), &ifs), "{client}");
        }
        assert_eq!(
            ifs.networks(),
            on(&[
                ("10.0.0.2/32", "ppp0"),
                ("192.168.1.0/24", "br0"),
                ("2001:db8:1::2/128", "ppp0"),
                ("fd00::/64", "br0"),
            ])
        );
        let report = ifs.report().unwrap();
        assert_eq!(report.items[0].addresses, ["192.168.1.1/24", "fd00::1/64"]);
        assert_eq!(report.items[1].addresses, ["10.0.0.1/32", "2001:db8:1::1/128"]);

        // A family without addresses, or neither with any, is still a complete read.
        for (v4, v6, held) in [(v4_msgs(), vec![], 2), (vec![], v6, 2), (vec![], vec![], 0)] {
            let dump = read(links(), dumped(v4), dumped(v6)).await.unwrap();
            assert_eq!(dump.table.addrs.len(), held);
        }
    }

    #[tokio::test]
    async fn point_to_point_links_keep_the_local_address_and_the_peers_network_apart() {
        use crate::dns::listeners::source::{BadSource, check as check_source};

        let dump = read(
            dumped(vec![link_msg(2, "br0"), link_msg(4, "ppp0"), link_msg(5, "tun0")]),
            dumped(vec![
                to_peer(4, "10.0.0.1", "10.0.0.2/32"),
                // The peer in another, wider network than the local address.
                to_peer(5, "10.1.0.1", "198.51.100.2/24"),
                on_link(2, "192.168.1.1/24"),
            ]),
            dumped(vec![
                to_peer(5, "fd00:1::1", "fd00:2::2/64"),
                on_link(2, "fd00::1/64"),
            ]),
        )
        .await
        .unwrap();
        let ifs = Interfaces::new();
        ifs.apply_refresh(dump);
        let report = ifs.report().unwrap();
        let addresses: Vec<_> = report.items.iter().map(|i| i.addresses.join(" ")).collect();
        assert_eq!(
            addresses,
            [
                "192.168.1.1/24 fd00::1/64",
                "10.0.0.1/32",
                "10.1.0.1/32 fd00:1::1/128"
            ]
        );
        for own in ["10.0.0.1", "10.1.0.1", "fd00:1::1", "192.168.1.1", "fd00::1"] {
            assert!(ifs.is_local(ip(own)), "{own}");
        }
        for peer in ["10.0.0.2", "198.51.100.2", "fd00:2::2"] {
            assert!(!ifs.is_local(ip(peer)), "{peer}");
            assert_eq!(ifs.interface_of(ip(peer)), None, "{peer}");
            assert!(allowable_ip(ip(peer), &ifs), "{peer}");
        }
        // Clients come from the peer's network; none is made up around the local address.
        assert_eq!(
            ifs.networks(),
            on(&[
                ("10.0.0.2/32", "ppp0"),
                ("192.168.1.0/24", "br0"),
                ("198.51.100.0/24", "tun0"),
                ("fd00:2::/64", "tun0"),
                ("fd00::/64", "br0"),
            ])
        );
        assert_eq!(check_source("10.1.0.255:53000".parse().unwrap(), &ifs), Ok(()));
        assert_eq!(
            check_source("198.51.100.255:53000".parse().unwrap(), &ifs),
            Err(BadSource::Broadcast)
        );
    }

    #[tokio::test]
    async fn an_incomplete_interrupted_or_malformed_dump_fails_whole() {
        assert!(
            read(links(), dumped(v4_msgs()), dumped(vec![])).await.is_ok(),
            "the baseline the cases below break"
        );
        let br0 = || link_msg(2, "br0");
        let lan = || on_link(2, "192.168.1.1/24");
        let then = |first: FakeRecv| {
            vec![
                FakeRecv::Datagram(vec![encode(br0())]),
                first,
                FakeRecv::Datagram(vec![encode(done())]),
            ]
        };
        let mut unnamed = LinkMessage::default();
        unnamed.header.index = 3;
        let mut overrun = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Overrun(vec![]));
        overrun.header.flags = 0;
        let link_cases = [
            ("interface index zero", dumped(vec![link_msg(0, "br0")])),
            (
                "a link without a name",
                dumped(vec![route(RouteNetlinkMessage::NewLink(unnamed))]),
            ),
            ("an address", dumped(vec![lan()])),
            (
                "an interrupted link",
                dumped(vec![flagged(br0(), NLM_F_DUMP_INTR)]),
            ),
            (
                "an interrupted end",
                exactly(vec![br0(), flagged(done(), NLM_F_DUMP_INTR)]),
            ),
            (
                "a failed end",
                exactly(vec![br0(), done_with(-12, NLM_F_MULTIPART, vec![])]),
            ),
            (
                "an end with attributes it doesn't announce",
                exactly(vec![br0(), done_with(0, 0, vec![4, 0, 1, 0])]),
            ),
            (
                "an end with malformed attributes",
                exactly(vec![br0(), done_with(0, NLM_F_ACK_TLVS, vec![1])]),
            ),
            (
                "an interrupted NOOP after the end",
                exactly(vec![br0(), done(), noop(NLM_F_DUMP_INTR)]),
            ),
            (
                "an error",
                frames(vec![error(rustix::io::Errno::ACCESS, &[], 0, &[])]),
            ),
            ("an overrun message", dumped(vec![overrun])),
            ("datagrams lost (ENOBUFS)", then(FakeRecv::Enobufs)),
            (
                "datagrams lost between polls",
                [
                    vec![FakeRecv::Yield, FakeRecv::Enobufs, FakeRecv::Yield],
                    dumped(vec![]),
                ]
                .concat(),
            ),
            ("a socket error", then(FakeRecv::Error(io::ErrorKind::BrokenPipe))),
            (
                "a datagram cut off in a header",
                then(FakeRecv::Datagram(vec![cut_off()])),
            ),
            (
                "a datagram cut off in a message",
                then(FakeRecv::Datagram(vec![encode(br0())[..24].to_vec()])),
            ),
            (
                "a datagram over the size limit",
                then(FakeRecv::Datagram(vec![vec![0; MAX_DATAGRAM_BYTES + 1]])),
            ),
            (
                "a corrupt link",
                frames(vec![corrupt(RTM_NEWLINK), encode(done())]),
            ),
            (
                "a corrupt message after the end",
                frames(vec![encode(done()), corrupt(RTM_NEWLINK)]),
            ),
        ];
        for (label, links) in link_cases {
            let got = read(links, dumped(v4_msgs()), dumped(vec![])).await;
            assert!(got.is_err(), "{label}");
        }
        let addr_cases = [
            (
                "an interrupted address",
                dumped(vec![flagged(lan(), NLM_F_DUMP_INTR)]),
            ),
            ("a link", dumped(vec![br0()])),
            (
                "a corrupt address",
                frames(vec![encode(lan()), corrupt(RTM_NEWADDR), encode(done())]),
            ),
            (
                "a socket error",
                vec![
                    FakeRecv::Datagram(vec![encode(lan())]),
                    FakeRecv::Error(io::ErrorKind::BrokenPipe),
                ],
            ),
        ];
        for (label, v4) in addr_cases {
            assert!(read(links(), v4, dumped(vec![])).await.is_err(), "{label}");
        }
        // Not part of a multipart reply, so the stream ends with it, without `NLMSG_DONE`.
        let mut alone = lan();
        alone.header.flags = 0;
        let got = read(links(), exactly(vec![alone]), dumped(vec![])).await;
        let err = got.err().expect("a dump without its end").to_string();
        assert!(err.contains("ended without NLMSG_DONE"), "{err}");
        for (label, end) in [
            ("a clean NOOP after the end", vec![br0(), done(), noop(0)]),
            (
                "an end with well-formed attributes",
                vec![br0(), done_with(0, NLM_F_ACK_TLVS, vec![4, 0, 1, 0])],
            ),
        ] {
            let got = read(exactly(end), dumped(vec![lan()]), dumped(vec![])).await;
            assert!(got.is_ok(), "{label}");
        }
    }

    #[tokio::test]
    async fn an_address_message_must_be_complete_and_of_the_family_asked_for() {
        use AddressAttribute::{Address, Broadcast, Label, Local, Multicast};
        use AddressFamily::{Inet, Inet6, Unspec};

        let (lan4, other4) = (ip("192.168.1.1"), ip("10.99.0.1"));
        let (lan6, other6) = (ip("fd00::1"), ip("fd00::2"));
        let v4_cases = [
            ("IPv6", on_link(2, "fd00::1/64")),
            ("no family", addr_msg(Unspec, 2, 24, vec![Local(lan4)])),
            (
                "an IPv6 IFA_LOCAL",
                addr_msg(Inet, 2, 24, vec![Address(lan4), Local(lan6)]),
            ),
            (
                "an IPv6 IFA_ADDRESS",
                addr_msg(Inet, 2, 24, vec![Local(lan4), Address(lan6)]),
            ),
            ("a prefix over 32", addr_msg(Inet, 2, 33, vec![Local(lan4)])),
            (
                "IFA_MULTICAST",
                addr_msg(
                    Inet,
                    2,
                    24,
                    vec![Local(lan4), Multicast("ff02::1".parse().unwrap())],
                ),
            ),
            ("no IFA_LOCAL", addr_msg(Inet, 2, 32, vec![Address(other4)])),
            ("no address", addr_msg(Inet, 2, 24, vec![Label("br0".into())])),
            (
                "interface index zero",
                addr_msg(Inet, 0, 24, vec![Address(lan4), Local(lan4)]),
            ),
            (
                "two IFA_LOCAL",
                addr_msg(Inet, 2, 24, vec![Local(lan4), Local(other4)]),
            ),
        ];
        for (label, bad) in v4_cases {
            let got = read(links(), dumped(vec![bad]), dumped(vec![on_link(2, "fd00::1/64")])).await;
            assert!(got.is_err(), "{label}");
        }
        let v6_cases = [
            ("an IPv4 IFA_LOCAL", addr_msg(Inet6, 2, 64, vec![Local(lan4)])),
            ("a prefix over 128", addr_msg(Inet6, 2, 129, vec![Address(lan6)])),
            (
                "IFA_BROADCAST",
                addr_msg(Inet6, 2, 64, vec![Address(lan6), Broadcast(v4("192.168.1.255"))]),
            ),
            ("no IFA_ADDRESS", addr_msg(Inet6, 2, 64, vec![Local(lan6)])),
            ("no address", addr_msg(Inet6, 2, 64, vec![])),
            (
                "interface index zero",
                addr_msg(Inet6, 0, 64, vec![Address(lan6)]),
            ),
            (
                "two IFA_ADDRESS",
                addr_msg(Inet6, 2, 64, vec![Address(lan6), Address(other6)]),
            ),
        ];
        for (label, bad) in v6_cases {
            let got = read(links(), dumped(v4_msgs()), dumped(vec![bad])).await;
            assert!(got.is_err(), "{label}");
        }
    }

    /// `ipv6.disable=1` or `CONFIG_IPV6=n`: the kernel refuses the IPv6 request.
    #[tokio::test]
    async fn an_unsupported_family_is_left_out_only_on_the_kernels_answer_to_our_request() {
        use rustix::io::Errno;

        let request = || encode(address_dump_request(AddressFamily::Inet6));
        let request_header = || request()[..NETLINK_HEADER_LEN].to_vec();
        let (nosupport, opnot) = (Errno::AFNOSUPPORT, Errno::OPNOTSUPP);
        let attrs = [nla(1, b"Operation not supported\0"), nla(2, &[16, 0, 0, 0])].concat();
        // 9 bytes, padded to 12.
        let padded = nla(1, b"fail\0");
        let capped_tlvs = NLM_F_CAPPED | NLM_F_ACK_TLVS;
        for (label, reply) in [
            ("whole request", vec![error(nosupport, &request(), 0, &[])]),
            ("EOPNOTSUPP", vec![error(opnot, &request(), 0, &[])]),
            (
                "with attributes",
                vec![error(opnot, &request(), NLM_F_ACK_TLVS, &attrs)],
            ),
            (
                "header only",
                vec![error(nosupport, &request_header(), NLM_F_CAPPED, &[])],
            ),
            (
                "header and attributes",
                vec![error(opnot, &request_header(), capped_tlvs, &attrs)],
            ),
            (
                "header and a padded attribute",
                vec![error(nosupport, &request_header(), capped_tlvs, &padded)],
            ),
            (
                "then NOOP",
                vec![error(nosupport, &request(), 0, &[]), encode(noop(0))],
            ),
        ] {
            let dump = read(links(), dumped(v4_msgs()), frames(reply)).await;
            assert_eq!(dump.expect(label).table.addrs.len(), 2, "{label}");
        }

        let mut link_request = dump_request(RouteNetlinkMessage::GetLink(LinkMessage::default()));
        let link_request = {
            link_request.header.sequence_number = 0;
            encode(link_request)[..NETLINK_HEADER_LEN].to_vec()
        };
        let with_header = |change: fn(&mut NetlinkBuffer<&mut Vec<u8>>)| {
            let mut echoed = request_header();
            change(&mut NetlinkBuffer::new(&mut echoed));
            vec![error(nosupport, &echoed, NLM_F_CAPPED, &[])]
        };
        let mut other_index = request();
        other_index[NETLINK_HEADER_LEN + 4] = 99;
        let tail = |flags: u16, tail: &[u8]| vec![error(nosupport, &request_header(), flags, tail)];
        let refused = || error(nosupport, &request(), 0, &[]);
        for (label, reply) in [
            ("another error", vec![error(Errno::ACCESS, &request(), 0, &[])]),
            ("no echo", vec![error(nosupport, &[], 0, &[])]),
            (
                "half a header",
                vec![error(nosupport, &request()[..8], NLM_F_CAPPED, &[])],
            ),
            (
                "another request type",
                vec![error(nosupport, &link_request, NLM_F_CAPPED, &[])],
            ),
            (
                "another sequence number",
                with_header(|h| h.set_sequence_number(1)),
            ),
            ("not a dump request", with_header(|h| h.set_flags(NLM_F_REQUEST))),
            (
                "a flag not sent",
                with_header(|h| h.set_flags(NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK)),
            ),
            ("another length", with_header(|h| h.set_length(16))),
            ("another port", with_header(|h| h.set_port_number(4242))),
            (
                "a header not marked capped",
                vec![error(nosupport, &request_header(), 0, &[])],
            ),
            ("another family", vec![unsupported(AddressFamily::Inet)]),
            (
                "another address message",
                vec![error(nosupport, &other_index, 0, &[])],
            ),
            ("unannounced attributes", tail(NLM_F_CAPPED, &attrs)),
            ("half an attribute header", tail(capped_tlvs, &[8, 0])),
            ("an attribute length under 4", tail(capped_tlvs, &[2, 0, 1, 0])),
            (
                "a truncated attribute",
                tail(capped_tlvs, &[12, 0, 1, 0, b'a', b'b', 0, 0]),
            ),
            (
                "truncated attribute padding",
                tail(capped_tlvs, &[9, 0, 1, 0, b'f', b'a', b'i', b'l', 0, 0]),
            ),
            (
                "then an interrupted NOOP",
                vec![refused(), encode(noop(NLM_F_DUMP_INTR))],
            ),
            ("then cut off", vec![refused(), cut_off()]),
            ("then corrupt", vec![refused(), corrupt(RTM_NEWADDR)]),
            (
                "then an address",
                vec![refused(), encode(on_link(2, "fd00::1/64"))],
            ),
            (
                "after an address",
                vec![encode(on_link(2, "fd00::1/64")), refused()],
            ),
        ] {
            let got = read(links(), dumped(v4_msgs()), frames(reply)).await;
            assert!(got.is_err(), "{label}");
        }

        let no_v4 = || frames(vec![unsupported(AddressFamily::Inet)]);
        for (label, v6) in [
            ("neither family", frames(vec![unsupported(AddressFamily::Inet6)])),
            ("IPv4 only as the IPv6 answer", dumped(v4_msgs())),
        ] {
            assert!(read(links(), no_v4(), v6).await.is_err(), "{label}");
        }
    }

    /// `ipv6.disable=1` or `CONFIG_IPV6=n` on kernels that answer the IPv6 request with every
    /// other family's addresses instead (`rtnl_dump_all`).
    #[tokio::test]
    async fn the_ipv6_request_may_be_answered_with_exactly_the_ipv4_addresses() {
        let reversed = || v4_msgs().into_iter().rev().collect::<Vec<_>>();
        for v6 in [v4_msgs(), reversed()] {
            let dump = read(links(), dumped(v4_msgs()), dumped(v6)).await.unwrap();
            assert!(!dump.report_truncated && !dump.local_addrs_truncated);
            assert_eq!(dump.addrs.len(), 2, "not counted twice");
            assert_eq!(dump.table.addrs.len(), 2);
        }

        let with = |extra: Vec<u8>| {
            let mut f: Vec<_> = v4_msgs().into_iter().map(encode).collect();
            f.extend([extra, encode(done())]);
            frames(f)
        };
        let [lan, ppp] = <[Msg; 2]>::try_from(v4_msgs()).unwrap();
        let no_address = addr_msg(
            AddressFamily::Inet,
            2,
            24,
            vec![AddressAttribute::Label("br0".into())],
        );
        for (label, v6) in [
            ("one missing", dumped(vec![lan.clone()])),
            ("one more", with(encode(on_link(2, "10.9.9.9/24")))),
            ("one twice", with(encode(lan.clone()))),
            ("one without an address", with(encode(no_address))),
            (
                "another interface",
                dumped(vec![on_link(9, "192.168.1.1/24"), ppp.clone()]),
            ),
            (
                "another prefix",
                dumped(vec![on_link(2, "192.168.1.1/32"), ppp.clone()]),
            ),
            ("then IPv6", with(encode(on_link(2, "fd00::1/64")))),
            (
                "after IPv6",
                dumped(vec![on_link(2, "fd00::1/64"), lan.clone(), ppp.clone()]),
            ),
            // Families Picket's hosts don't use: a refresh there fails closed.
            (
                "an AF_PHONET address",
                with(raw_addr(AddressFamily::Phonet, 2, 0, &[nla(IFA_LOCAL, &[8])])),
            ),
            (
                "an AF_MCTP address",
                with(raw_addr(
                    AddressFamily::Mctp,
                    2,
                    0,
                    &[nla(IFA_LOCAL, &[8]), nla(IFA_ADDRESS, &[8])],
                )),
            ),
            (
                "interrupted",
                exactly(vec![lan, ppp, flagged(done(), NLM_F_DUMP_INTR)]),
            ),
        ] {
            let got = read(links(), dumped(v4_msgs()), v6).await;
            assert!(got.is_err(), "{label}");
        }
        let got = read(links(), dumped(vec![]), dumped(v4_msgs())).await;
        assert!(got.is_err(), "IPv4 addresses the IPv4 request didn't give");

        // Also beyond the entries kept: one missing or different is noticed.
        let many = u32::try_from(MAX_ENTRIES).unwrap() + 128;
        let dump = read(links(), many_v4(0..many), many_v4(0..many)).await.unwrap();
        assert!(dump.report_truncated && dump.local_addrs_truncated);
        assert_eq!(dump.addrs.len(), MAX_ENTRIES);
        for v6 in [many_v4(0..many - 1), many_v4(1..many + 1)] {
            assert!(read(links(), many_v4(0..many), v6).await.is_err());
        }
    }

    /// A dump of these hosts of 10.16.0.0/14 on `br0`, over several datagrams.
    fn many_v4(hosts: std::ops::Range<u32>) -> Reply {
        let mut msgs: Vec<_> = hosts
            .map(|i| encode(on_link(2, &format!("{}/14", Ipv4Addr::from(0x0a10_0001 + i)))))
            .collect();
        msgs.push(encode(done()));
        msgs.chunks(500).map(|c| FakeRecv::Datagram(c.to_vec())).collect()
    }

    #[tokio::test]
    async fn names_and_labels_that_are_not_utf8_fail_nothing_and_are_never_shown() {
        // What the kernel allows: an alias of up to 255 bytes, other names of up to 127, with
        // spaces, colons and bytes that aren't UTF-8; also in an IPv4 label (up to 15).
        let longest = |len: usize| [vec![b'a'; len - 1], vec![0]].concat();
        let other_names = [
            nla(IFLA_ALT_IFNAME, b"\0"),
            nla(IFLA_ALT_IFNAME, b"alt \xfe:0/1\0"),
            nla(IFLA_ALT_IFNAME, &longest(ALTIFNAMSIZ)),
        ];
        let links = frames(vec![
            raw_link(
                2,
                &[
                    nla(IFLA_IFNAME, b"br0\0"),
                    nla(IFLA_IFALIAS, b"uplink \xff\0"),
                    nla(IFLA_PROP_LIST | NLA_F_NESTED, &other_names.concat()),
                ],
            ),
            raw_link(
                3,
                &[nla(IFLA_IFNAME, b"wan0\0"), nla(IFLA_IFALIAS, &longest(IFALIASZ))],
            ),
            raw_link(4, &[nla(IFLA_IFNAME, b"lan0\0"), nla(IFLA_IFALIAS, b"\0")]),
            raw_link(9, &[nla(IFLA_IFNAME, b"eth\xff0\0")]),
            encode(done()),
        ]);
        let labelled = |index, last: u8, label: &[u8]| {
            let addr = [10, 99, u8::try_from(index).unwrap(), last];
            raw_addr(
                AddressFamily::Inet,
                index,
                24,
                &[
                    nla(IFA_ADDRESS, &addr),
                    nla(IFA_LOCAL, &addr),
                    nla(IFA_LABEL, label),
                ],
            )
        };
        let v4_reply = frames(vec![
            labelled(2, 1, b"br0:lan 1/2\0"),
            labelled(2, 2, b"br0:\xff 123456789\0"),
            labelled(9, 1, b"eth\xff0\0"),
            encode(done()),
        ]);
        let dump = read(links, v4_reply, dumped(vec![on_link(9, "fd99::1/64")]))
            .await
            .unwrap();
        let ifs = Interfaces::new();
        ifs.apply_refresh(dump);
        assert!(ifs.has_fresh_complete_local_table());
        for (index, name) in [(2, Some("br0")), (3, Some("wan0")), (4, Some("lan0")), (9, None)] {
            assert_eq!(ifs.name_of(index).as_deref(), name);
        }
        assert_eq!(ifs.interface_of(ip("10.99.2.2")).as_deref(), Some("br0"));
        // The link without a usable name matches no policy, but its addresses stay excluded.
        assert_eq!(ifs.interface_of(ip("10.99.9.1")), None);
        assert!(ifs.networks().contains(&("10.99.9.0/24".into(), None)));
        assert!(ifs.is_local(ip("10.99.9.1")) && ifs.is_local(ip("fd99::1")));
        assert!(ifs.is_local_broadcast(v4("10.99.9.255")));
        let report = ifs.report().unwrap();
        assert!(report.truncated, "the report says a link is left out");
        assert_eq!(
            report.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            ["br0", "lan0", "wan0"]
        );
    }

    #[tokio::test]
    async fn malformed_names_and_labels_fail_the_refresh() {
        let too_long = |len: usize| [vec![b'a'; len], vec![0]].concat();
        let br0 = || nla(IFLA_IFNAME, b"br0\0");
        let name = |n: &[u8]| vec![nla(IFLA_IFNAME, n)];
        let alt_name = |kind: u16, n: &[u8]| {
            vec![
                br0(),
                nla(IFLA_PROP_LIST | NLA_F_NESTED, &nla(IFLA_ALT_IFNAME | kind, n)),
            ]
        };
        for (label, attrs) in [
            ("an empty name", name(b"\0")),
            ("NUL in a name", name(b"br0\0evil\0")),
            ("a name too long", name(b"0123456789abcdef\0")),
            ("a slash", name(b"eth/0\0")),
            ("a colon", name(b"eth0:1\0")),
            ("the kernel's non-breaking space", name(b"eth\xa00\0")),
            ("a space", name(b"eth 0\0")),
            ("a dot", name(b".\0")),
            ("two dots", name(b"..\0")),
            (
                "a nested name",
                vec![nla(IFLA_IFNAME | NLA_F_NESTED, b"eth\xff0\0")],
            ),
            ("two names", vec![br0(), nla(IFLA_IFNAME, b"eth\xff0\0")]),
            (
                "an alias too long",
                vec![br0(), nla(IFLA_IFALIAS, &too_long(IFALIASZ))],
            ),
            ("NUL in an alias", vec![br0(), nla(IFLA_IFALIAS, b"up\0link\0")]),
            (
                "a nested alias",
                vec![br0(), nla(IFLA_IFALIAS | NLA_F_NESTED, b"uplink\0")],
            ),
            ("an empty other name", alt_name(0, b"")),
            ("an other name too long", alt_name(0, &too_long(ALTIFNAMSIZ))),
            ("NUL in an other name", alt_name(0, b"alt\0bad\0")),
            ("a nested other name", alt_name(NLA_F_NESTED, b"alt\0")),
            (
                "another attribute malformed (IFLA_MTU)",
                vec![nla(IFLA_IFNAME, b"eth\xff0\0"), nla(4, &[1])],
            ),
        ] {
            let links = frames(vec![raw_link(9, &attrs), encode(done())]);
            let got = read(links, dumped(vec![]), dumped(vec![])).await;
            assert!(got.is_err(), "{label}");
        }
        let renamed = vec![link_msg(9, "br0"), link_msg(9, "br1")];
        assert!(
            read(dumped(renamed), dumped(vec![]), dumped(vec![]))
                .await
                .is_err(),
            "one interface listed under two names"
        );

        let local = || nla(IFA_LOCAL, &[10, 99, 0, 1]);
        for (label, attrs) in [
            ("an empty label", vec![local(), nla(IFA_LABEL, b"\0")]),
            (
                "a label too long",
                vec![local(), nla(IFA_LABEL, b"0123456789abcdef\0")],
            ),
            ("NUL in a label", vec![local(), nla(IFA_LABEL, b"eth\0bad\0")]),
            (
                "a nested label",
                vec![local(), nla(IFA_LABEL | NLA_F_NESTED, b"br0:0\0")],
            ),
            (
                "a 3-byte address",
                vec![nla(IFA_LOCAL, &[10, 99, 0]), nla(IFA_LABEL, b"eth\xff0\0")],
            ),
        ] {
            let v4 = frames(vec![raw_addr(AddressFamily::Inet, 2, 24, &attrs), encode(done())]);
            assert!(read(links(), v4, dumped(vec![])).await.is_err(), "{label}");
        }
    }

    #[test]
    fn the_codec_drops_nothing_it_cannot_read() {
        let decode = |frames: &[Vec<u8>]| {
            let mut buf = BytesMut::from(&concat_aligned(frames)[..]);
            let mut payloads = Vec::new();
            loop {
                match StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut buf) {
                    Ok(Some(m)) => payloads.push(m.payload),
                    Ok(None) => return (payloads.len(), true),
                    Err(_) => return (payloads.len(), false),
                }
            }
        };
        let br0 = || encode(link_msg(2, "br0"));
        let end = || encode(done());
        let refused = || unsupported(AddressFamily::Inet6);
        // 18 bytes, and one of the two that pad it.
        let half_padded = || [corrupt(RTM_NEWADDR), vec![0]].concat();
        for (label, frames, decoded, clean) in [
            ("messages and their end", vec![br0(), br0(), end()], 3, true),
            ("NOOP after the end", vec![end(), encode(noop(0))], 2, true),
            ("NOOP after an error", vec![refused(), encode(noop(0))], 2, true),
            ("cut off in a header", vec![cut_off()], 0, false),
            ("cut off in a body", vec![br0()[..28].to_vec()], 0, false),
            ("cut off in padding", vec![half_padded()], 0, false),
            (
                "a corrupt message before the end",
                vec![corrupt(RTM_NEWLINK), end()],
                0,
                false,
            ),
            ("cut off after a message", vec![br0(), cut_off()], 1, false),
            // What follows the end of a dump is judged before the end is given.
            ("cut off after the end", vec![end(), cut_off()], 0, false),
            ("a message after the end", vec![end(), br0()], 0, false),
            (
                "an interrupted NOOP after the end",
                vec![end(), encode(noop(NLM_F_DUMP_INTR))],
                0,
                false,
            ),
            ("cut off after an error", vec![refused(), cut_off()], 0, false),
            ("a message after an error", vec![refused(), br0()], 0, false),
        ] {
            assert_eq!(decode(&frames), (decoded, clean), "{label}");
        }
    }

    #[tokio::test]
    async fn a_datagram_over_the_limit_is_refused_before_it_is_copied() {
        let recv = |sock: &BoundedSocket<FakeNetlinkSocket>, out: &mut BytesMut| {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match sock.poll_recv_from(&mut cx, out) {
                Poll::Ready(r) => r.map(|_| ()).map_err(|e| e.kind()),
                Poll::Pending => panic!("a datagram is ready"),
            }
        };
        let sizes = [
            (128, true),
            // More than netlink-proto's own 64 KiB buffer.
            (80 * 1024, true),
            (MAX_DATAGRAM_BYTES, true),
            (MAX_DATAGRAM_BYTES + 1, false),
            (1024 * 1024, false),
        ];
        let ready = sizes.map(|(n, _)| FakeRecv::Datagram(vec![vec![0x5a; n]]));
        let (sock, probe) = FakeNetlinkSocket::new(vec![], ready.to_vec());
        let capacity = sock.recv_buf.lock().unwrap().capacity();
        for (size, fits) in sizes {
            let mut out = BytesMut::new();
            let got = recv(&sock, &mut out);
            if fits {
                assert_eq!(got, Ok(()), "{size}");
                assert_eq!(out.as_ref(), vec![0x5a; size]);
            } else {
                assert_eq!(got, Err(io::ErrorKind::InvalidData), "{size}");
                assert!(out.is_empty(), "{size}");
            }
        }
        assert_eq!(probe.max_chunk_seen.load(Relaxed), MAX_DATAGRAM_BYTES + 1);
        assert_eq!(sock.recv_buf.lock().unwrap().capacity(), capacity);

        // A caller's smaller buffer is a limit too.
        let ready = [32, 33].map(|n| FakeRecv::Datagram(vec![vec![0x5a; n]]));
        let (sock, _) = FakeNetlinkSocket::new(vec![], ready.to_vec());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for (want, fits) in [([0x5a; 32], true), ([0; 32], false)] {
            let mut fixed = [0u8; 32];
            let got = sock.poll_recv_from(&mut cx, &mut &mut fixed[..]);
            assert!(matches!(got, Poll::Ready(r) if r.is_ok() == fits));
            assert_eq!(fixed, want);
        }
    }

    #[tokio::test]
    async fn a_refresh_is_bounded_and_takes_its_socket_with_it() {
        let short = Duration::from_millis(25);
        for answered in [vec![], vec![links()], vec![links(), dumped(v4_msgs())]] {
            let label = format!("{} requests answered", answered.len());
            let (sock, probe) = FakeNetlinkSocket::new(answered, vec![]);
            let err = dump_with_timeout(short, move || Ok(sock)).await.err().unwrap();
            assert!(err.to_string().contains("timed out"), "{label}: {err}");
            assert!(probe.dropped.load(Acquire), "{label}");
        }
        let refused = dump_with_timeout::<BoundedSocket<FakeNetlinkSocket>, _>(DUMP_TIMEOUT, || {
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert!(refused.await.is_err());
    }

    #[tokio::test]
    async fn the_address_limit_is_shared_by_both_families_and_tracked_apart_from_the_report() {
        let many_v6 = |count: u32| {
            let mut msgs: Vec<_> = (1..=count)
                .map(|i| encode(on_link(2, &format!("fd00::{i:x}/64"))))
                .collect();
            msgs.push(encode(done()));
            msgs.chunks(500)
                .map(|c| FakeRecv::Datagram(c.to_vec()))
                .collect::<Reply>()
        };
        for (v6, truncated) in [(1096, false), (1097, true)] {
            let dump = read(links(), many_v4(0..3000), many_v6(v6)).await.unwrap();
            assert_eq!(dump.addrs.len(), MAX_ENTRIES);
            assert_eq!(dump.table.addrs.len(), MAX_ENTRIES);
            assert_eq!(dump.report_truncated, truncated);
            assert_eq!(dump.local_addrs_truncated, truncated);
        }

        let ext = ip("93.184.216.34");
        // More addresses than the report carries, all known: nothing is uncertain.
        let ifs = Interfaces::new();
        ifs.apply_refresh(read(links(), many_v4(0..80), dumped(vec![])).await.unwrap());
        assert!(ifs.report().unwrap().truncated);
        assert_eq!(ifs.local_membership(ext), LocalMembership::NotLocal);
        assert!(allowable_ip(ext, &ifs));

        // More than the table holds: what isn't in it may be the edge's own, so no temporary
        // allow for it, while answers confirmed by the firewall still count.
        let max = u32::try_from(MAX_ENTRIES).unwrap();
        let omitted = ip("10.16.16.1");
        let full = read(links(), many_v4(0..max + 1), dumped(vec![])).await.unwrap();
        assert!(!full.table.addrs.contains_key(&omitted));
        ifs.apply_refresh(full);
        assert!(ifs.available());
        assert_eq!(ifs.local_membership(ip("10.16.0.1")), LocalMembership::Local);
        assert!(!firewall_target_ip(ip("10.16.0.1"), &ifs));
        for unknown in [omitted, ext, ip("2001:db8::99")] {
            assert_eq!(ifs.local_membership(unknown), LocalMembership::Uncertain);
            assert!(!allowable_ip(unknown, &ifs));
            assert!(firewall_target_ip(unknown, &ifs));
        }
        // It stays so when the next refresh fails, and ends with a complete one.
        ifs.mark_unavailable();
        assert_eq!(ifs.local_membership(omitted), LocalMembership::Uncertain);
        ifs.apply_refresh(dump_for(&[(2, "br0", "192.168.1.1/24")]));
        assert_eq!(ifs.local_membership(ext), LocalMembership::NotLocal);
    }

    /// An address on two interfaces is marked shared: `addrs` keeps only the last of them. One
    /// listed twice on the same interface isn't.
    #[tokio::test]
    async fn an_address_on_two_interfaces_is_marked_shared() {
        let v4 = vec![
            on_link(2, "192.168.1.1/24"),
            on_link(4, "192.168.1.1/24"),
            on_link(2, "192.168.9.1/24"),
            on_link(2, "192.168.9.1/25"),
        ];
        let dump = read(links(), dumped(v4), dumped(vec![])).await.unwrap();
        assert!(dump.table.shared.contains(&ip("192.168.1.1")));
        assert!(!dump.table.shared.contains(&ip("192.168.9.1")));
        assert_eq!(dump.table.shared.len(), 1);
        assert_eq!(dump.table.addrs.get(&ip("192.168.9.1")), Some(&2));
    }

    #[tokio::test]
    async fn repeated_addresses_and_subnets_leave_room_for_the_others() {
        let max = u32::try_from(MAX_ENTRIES).unwrap();
        // One address on as many interfaces as the report's list holds: the others are still
        // known to be local.
        let mut msgs: Vec<_> = (10..10 + max).map(|i| on_link(i, "10.0.0.1/32")).collect();
        msgs.push(on_link(2, "192.168.1.1/24"));
        let dump = read(
            links(),
            dumped_in_chunks(msgs),
            dumped(vec![on_link(2, "fd00::1/64")]),
        )
        .await
        .unwrap();
        assert!(dump.report_truncated && !dump.local_addrs_truncated);
        for own in ["192.168.1.1", "fd00::1"] {
            assert_eq!(dump.table.addrs.get(&ip(own)), Some(&2), "{own}");
        }

        // The same record over and over is one.
        let mut msgs = vec![on_link(2, "10.0.0.1/24"); MAX_ENTRIES];
        msgs.push(on_link(4, "192.168.1.1/24"));
        let dump = read(links(), dumped_in_chunks(msgs), dumped(vec![]))
            .await
            .unwrap();
        assert!(!dump.report_truncated && !dump.local_addrs_truncated);
        assert_eq!((dump.addrs.len(), dump.table.nets.len()), (2, 2));

        // As many addresses of one subnet as the table holds: another interface's subnet is
        // still known.
        let mut v4_reply = many_v4(0..max);
        let extra = FakeRecv::Datagram(vec![encode(on_link(4, "192.168.9.1/24"))]);
        v4_reply.insert(v4_reply.len() - 1, extra);
        let dump = read(links(), v4_reply, dumped(vec![])).await.unwrap();
        assert!(dump.report_truncated && dump.local_addrs_truncated);
        let ifs = Interfaces::new();
        ifs.apply_refresh(dump);
        assert!(
            ifs.networks()
                .contains(&("192.168.9.0/24".into(), Some("ppp0".into())))
        );
        assert!(ifs.is_local_broadcast(v4("192.168.9.255")));
    }

    fn dumped_in_chunks(mut msgs: Vec<Msg>) -> Reply {
        msgs.push(done());
        msgs.chunks(500)
            .map(|c| FakeRecv::Datagram(c.iter().cloned().map(encode).collect()))
            .collect()
    }

    // ---- The refresh loop and what it serves, on a manual clock ----

    enum Fetch {
        Now(anyhow::Result<Dump>),
        /// Signals `started`, then waits for `release`.
        Held(anyhow::Result<Dump>),
    }

    fn fails() -> anyhow::Result<Dump> {
        Err(anyhow::anyhow!("rtnetlink unavailable"))
    }

    /// The refresh loop, its reads scripted.
    struct Driven {
        ifs: Arc<Interfaces>,
        attempts: Arc<AtomicUsize>,
        started: Arc<Notify>,
        release: Arc<Notify>,
        /// The 30 s are up.
        periodic: Arc<Notify>,
        ended: tokio::sync::mpsc::UnboundedReceiver<()>,
        task: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    impl Driven {
        fn start(ifs: Arc<Interfaces>, script: Vec<Fetch>) -> Self {
            let attempts = Arc::new(AtomicUsize::new(0));
            let [started, release, periodic] = std::array::from_fn(|_| Arc::new(Notify::new()));
            let (ended_tx, ended) = tokio::sync::mpsc::unbounded_channel();
            let mut script = VecDeque::from(script);
            let (a, s, r, p) = (
                attempts.clone(),
                started.clone(),
                release.clone(),
                periodic.clone(),
            );
            let task = tokio::spawn(Arc::clone(&ifs).run_with(
                move || {
                    a.fetch_add(1, Relaxed);
                    let next = script.pop_front().expect("no more reads scripted");
                    let (s, r) = (s.clone(), r.clone());
                    async move {
                        match next {
                            Fetch::Now(result) => result,
                            Fetch::Held(result) => {
                                s.notify_one();
                                r.notified().await;
                                result
                            }
                        }
                    }
                },
                move || {
                    ended_tx.send(()).ok();
                    let p = p.clone();
                    async move { p.notified().await }
                },
            ));
            Self {
                ifs,
                attempts,
                started,
                release,
                periodic,
                ended,
                task,
            }
        }

        /// The refresh under way ended.
        async fn ended(&mut self) {
            self.ended.recv().await.unwrap();
        }

        /// Misses that must not start a refresh; `attempts` so far.
        async fn misses(&mut self, attempts: usize) {
            for _ in 0..10 {
                assert_eq!(self.ifs.name_of(99), None);
                assert_eq!(self.ifs.interface_of(ip("203.0.113.99")), None);
            }
            tokio::task::yield_now().await;
            assert_eq!(self.attempts.load(Relaxed), attempts);
            assert!(self.ended.try_recv().is_err());
        }
    }

    impl Drop for Driven {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[tokio::test]
    async fn failed_refresh_invalidates_enforcement_table_and_recovers() {
        let mut d = Driven::start(
            Interfaces::with_manual_clock(),
            vec![
                Fetch::Now(Ok(dump_for(&[
                    (2, "br0", "192.168.1.1/24"),
                    (3, "wg0", "10.10.0.1/24"),
                ]))),
                Fetch::Now(fails()),
                Fetch::Now(Ok(dump_for(&[
                    (2, "wan0", "203.0.113.1/24"),
                    (5, "br0", "192.168.2.1/24"),
                ]))),
            ],
        );
        let ifs = d.ifs.clone();
        let (old_own, new_own) = (ip("192.168.1.1"), ip("192.168.2.1"));
        let old_client = ip("192.168.1.20");

        d.ended().await;
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(old_own).as_deref(), Some("br0"));
        let first = ifs.report().unwrap();
        assert!(first.available);

        // The next one fails: restricted listeners have no mapping, the edge's own addresses,
        // broadcasts and client networks stay, and whether others are local is unknown.
        ifs.advance_clock(REFRESH);
        d.periodic.notify_one();
        d.ended().await;
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.interface_of(old_own), None);
        assert_eq!(
            ifs.networks(),
            on(&[("10.10.0.0/24", "wg0"), ("192.168.1.0/24", "br0")])
        );
        for own in [old_own, ip("10.10.0.1"), ip("127.0.0.1")] {
            assert!(ifs.is_local(own));
            assert!(!allowable_ip(own, &ifs));
            assert!(!firewall_target_ip(own, &ifs));
        }
        for other in [old_client, new_own] {
            assert_eq!(ifs.local_membership(other), LocalMembership::Uncertain);
            assert!(!allowable_ip(other, &ifs));
            assert!(firewall_target_ip(other, &ifs));
        }
        assert!(ifs.is_local_broadcast(v4("192.168.1.255")));
        let failed = ifs.report().unwrap();
        assert!(!failed.available);
        assert_eq!(failed.items, first.items);

        // Once the on-demand interval is over, a miss brings it back, with what is there now.
        ifs.advance_clock(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        d.ended().await;
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("wan0"));
        assert_eq!(ifs.interface_of(new_own).as_deref(), Some("br0"));
        assert_eq!(
            ifs.networks(),
            on(&[("192.168.2.0/24", "br0"), ("203.0.113.0/24", "wan0")])
        );
        assert!(allowable_ip(old_own, &ifs) && !allowable_ip(new_own, &ifs));
        assert!(!ifs.is_local_broadcast(v4("192.168.1.255")));
        assert!(ifs.is_local_broadcast(v4("192.168.2.255")));
        assert!(ifs.report().unwrap().available);
    }

    #[tokio::test]
    async fn on_demand_refreshes_are_rate_limited_from_the_end_of_the_last_attempt() {
        let ifs = Interfaces::with_manual_clock();
        let br0 = || Ok(dump_for(&[(2, "br0", "192.168.1.1/24")]));
        // A miss before the loop starts doesn't make it refresh twice.
        assert_eq!(ifs.name_of(2), None);
        let mut d = Driven::start(
            ifs.clone(),
            vec![Fetch::Held(fails()), Fetch::Now(br0()), Fetch::Now(fails())],
        );
        d.started.notified().await;
        ifs.advance_clock(MIN_ON_DEMAND + MS);
        d.misses(1).await;
        d.release.notify_one();
        d.ended().await;
        // Two seconds from its end, whether it failed or not.
        for (attempts, available) in [(1, false), (2, true), (3, false)] {
            assert_eq!(ifs.available(), available);
            d.misses(attempts).await;
            ifs.advance_clock(MIN_ON_DEMAND - MS);
            d.misses(attempts).await;
            if attempts < 3 {
                ifs.advance_clock(MS);
                assert_eq!(ifs.name_of(99), None);
                d.ended().await;
            }
        }
    }

    #[tokio::test]
    async fn mappings_expire_by_the_clock_and_a_late_refresh_is_discarded() {
        let br0 = || Ok(dump_for(&[(2, "br0", "192.168.1.1/24")]));
        let mut d = Driven::start(
            Interfaces::with_manual_clock(),
            vec![
                Fetch::Now(br0()),
                Fetch::Held(br0()),
                Fetch::Held(Ok(dump_for(&[(9, "late0", "10.77.0.1/24")]))),
                Fetch::Now(Ok(dump_for(&[(5, "wan0", "192.168.5.1/24")]))),
            ],
        );
        let ifs = d.ifs.clone();
        let own = ip("192.168.1.1");
        let expired = |ifs: &Interfaces| {
            assert!(!ifs.available());
            assert!(!ifs.snapshot().available());
            assert_eq!(ifs.snapshot().name_of(2), None);
            let report = ifs.report().unwrap();
            assert!(!report.available);
            assert_eq!(report.items[0].name, "br0");
            assert!(ifs.is_local(own));
            assert!(ifs.is_local_broadcast(v4("192.168.1.255")));
            assert_eq!(ifs.networks(), on(&[("192.168.1.0/24", "br0")]));
        };

        // Without another refresh, they hold for `MAX_MAPPING_AGE`.
        d.ended().await;
        ifs.advance_clock(MAX_MAPPING_AGE);
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        ifs.advance_clock(MS);
        expired(&ifs);
        // Starting one doesn't bring them back; it succeeding at its deadline does.
        assert_eq!(ifs.name_of(2), None);
        d.started.notified().await;
        expired(&ifs);
        ifs.advance_clock(DUMP_TIMEOUT);
        expired(&ifs);
        d.release.notify_one();
        d.ended().await;
        assert!(ifs.available());

        // While one runs they hold until its deadline, however far off their own end is.
        ifs.advance_clock(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(99), None);
        d.started.notified().await;
        ifs.advance_clock(DUMP_TIMEOUT);
        assert!(ifs.available());
        ifs.advance_clock(MS);
        expired(&ifs);
        d.misses(3).await;
        // What it then reads is discarded.
        d.release.notify_one();
        d.ended().await;
        expired(&ifs);
        assert!(!ifs.is_local(ip("10.77.0.1")));

        ifs.advance_clock(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(5), None);
        d.ended().await;
        assert_eq!(ifs.name_of(5).as_deref(), Some("wan0"));
        assert!(!ifs.is_local(own));
    }

    #[tokio::test]
    async fn a_cancelled_refresh_does_not_extend_the_mappings() {
        for cancelled_after in [Duration::from_secs(1), DUMP_TIMEOUT + MS] {
            let mut d = Driven::start(
                Interfaces::with_manual_clock(),
                vec![
                    Fetch::Now(Ok(dump_for(&[(2, "br0", "192.168.1.1/24")]))),
                    Fetch::Held(fails()),
                ],
            );
            let ifs = d.ifs.clone();
            d.ended().await;
            ifs.advance_clock(MIN_ON_DEMAND);
            assert_eq!(ifs.name_of(99), None);
            d.started.notified().await;
            ifs.advance_clock(cancelled_after);
            d.task.abort();
            assert!((&mut d.task).await.unwrap_err().is_cancelled());
            assert_eq!(ifs.available(), cancelled_after <= DUMP_TIMEOUT);
            ifs.advance_clock(DUMP_TIMEOUT.saturating_sub(cancelled_after));
            assert_eq!(ifs.available(), cancelled_after <= DUMP_TIMEOUT);
            ifs.advance_clock(MS);
            assert!(!ifs.available());
            assert!(!ifs.report().unwrap().available);
            assert!(ifs.is_local(ip("192.168.1.1")));
        }
    }

    #[test]
    fn only_a_fresh_complete_table_proves_an_address_is_not_local() {
        let (own, new_own, ext) = (ip("192.168.1.1"), ip("192.168.9.1"), ip("93.184.216.34"));
        let ifs = Interfaces::with_manual_clock();
        let mut complete = ifs.subscribe_complete_inventory();
        let unproven = |ifs: &Interfaces| {
            assert!(!ifs.has_fresh_complete_local_table());
            assert_eq!(ifs.local_membership(ip("::1")), LocalMembership::Local);
            for other in [new_own, ext, ip("2001:db8::42")] {
                assert_eq!(ifs.local_membership(other), LocalMembership::Uncertain);
                assert!(!ifs.is_local(other));
                assert!(!allowable_ip(other, ifs));
                assert!(firewall_target_ip(other, ifs));
            }
        };
        // Not read yet.
        unproven(&ifs);
        // Read, and bypass re-checks told.
        let br0 = || dump_for(&[(2, "br0", "192.168.1.1/24")]);
        ifs.apply_refresh(br0());
        assert!(complete.has_changed().unwrap());
        complete.mark_unchanged();
        assert!(ifs.has_fresh_complete_local_table());
        assert!(allowable_ip(ext, &ifs));
        assert!(!allowable_ip(own, &ifs) && !firewall_target_ip(own, &ifs));
        // The next read failed.
        ifs.mark_unavailable();
        unproven(&ifs);
        assert!(ifs.is_local(own));
        // Read, but not all of it.
        let mut partial = br0();
        partial.local_addrs_truncated = true;
        ifs.apply_refresh(partial);
        unproven(&ifs);
        assert!(!complete.has_changed().unwrap());
        // Expired.
        ifs.apply_refresh(br0());
        assert!(complete.has_changed().unwrap());
        ifs.advance_clock(MAX_MAPPING_AGE + MS);
        unproven(&ifs);
        assert!(ifs.is_local(own));
        // The address the edge got meanwhile is known with the next read.
        ifs.apply_refresh(dump_for(&[
            (2, "br0", "192.168.1.1/24"),
            (3, "br1", "192.168.9.1/24"),
        ]));
        assert!(ifs.is_local(new_own));
        assert!(allowable_ip(ext, &ifs));
    }

    #[test]
    fn link_local_ipv6_ownership_is_scoped_by_ingress_link() {
        let ifs = Interfaces::with_manual_clock();
        ifs.refresh_simple_for_test(
            vec![
                Link {
                    index: 10,
                    name: "br10".into(),
                    up: true,
                    carrier: true,
                    ..Default::default()
                },
                Link {
                    index: 20,
                    name: "br20".into(),
                    up: true,
                    carrier: true,
                    ..Default::default()
                },
                Link {
                    index: 30,
                    name: "br30".into(),
                    up: true,
                    carrier: true,
                    ..Default::default()
                },
            ],
            vec![
                (ip("fe80::1"), 64, 10),
                (ip("fe80::1"), 64, 30),
                (ip("fd00:10::1"), 64, 10),
                (ip("192.168.20.1"), 24, 20),
            ],
        );
        let snap = ifs.snapshot();
        // Edge owns fe80::1 on br10 and br30, NOT on br20 (where a client may hold fe80::1).
        assert!(snap.is_own_on(ip("fe80::1"), Some(10)));
        assert!(snap.is_own_on(ip("fe80::1"), Some(30)));
        assert!(!snap.is_own_on(ip("fe80::1"), Some(20)));
        // Without ingress scope, link-local ownership fails closed as own.
        assert!(snap.is_own_on(ip("fe80::1"), None));
        // Non-link-local addresses remain owned regardless of ingress.
        assert!(snap.is_own_on(ip("fd00:10::1"), Some(20)));
        assert!(snap.is_own_on(ip("192.168.20.1"), Some(10)));
        assert!(!snap.is_own_on(ip("fe80::2"), Some(10)));
        assert!(!snap.is_own_on(ip("fe80::2"), None));
    }
}
