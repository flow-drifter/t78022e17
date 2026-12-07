//! The kernel's interface and address tables (edge.md §5 "Interfaces without SO_BINDTODEVICE"),
//! read unprivileged over rtnetlink: interface index → name (UDP's `IP_PKTINFO` gives the index
//! a datagram arrived on), and local address → interface (TCP, DoT and DoH match the local
//! address's interface). Refreshed every 30 s and on demand (rate-limited across both failed and
//! successful attempts) when a name or address lookup misses. Both link and address dumps use a
//! bounded netlink socket ([`StrictSocket`], enforcing a 256 KiB per-datagram cap before copying
//! via a single pre-allocated sentinel buffer) and fail-closed linear codec
//! ([`StrictNetlinkCodec`]), monitor the unsolicited channel for buffer overruns (`ENOBUFS` /
//! `NLMSG_OVERRUN`), always request IPv4 (`AF_INET`) and IPv6 (`AF_INET6`) addresses separately
//! over `NETLINK_ROUTE` inside [`DUMP_TIMEOUT`] (driving the netlink connection inline with no
//! background tasks or blocking `AF_INET6` socket probes, so systemd `RestrictAddressFamilies`
//! policies cannot drop IPv6 local-address exclusions and module autoload cannot stall a worker
//! thread), check response flags (`NLM_F_DUMP_INTR`), and require an explicit successful
//! `NLMSG_DONE`; any receive loss, decode error, interruption, timeout or truncation fails the
//! refresh. On IPv4-only kernels without a `PF_INET6` rtnetlink handler (`ipv6.disable=1` /
//! `CONFIG_IPV6=n`), `RTM_GETADDR(AF_INET6)` cleanly accepts either an exact request-echoed
//! `-EAFNOSUPPORT`/`-EOPNOTSUPP` `nlmsgerr` or Linux's `PF_UNSPEC` `rtnl_dump_all` fallback when
//! the response matches the complete non-empty IPv4 inventory just collected from
//! `RTM_GETADDR(AF_INET)` (optionally accompanied by strictly validated kernel-shaped `AF_MCTP`
//! `RTM_NEWADDR` records with matching 1-byte `IFA_LOCAL` and `IFA_ADDRESS` EIDs on
//! `CONFIG_MCTP=y` hosts or structurally valid 1-byte `IFA_LOCAL` `AF_PHONET` `RTM_NEWADDR`
//! records on `CONFIG_PHONET=y` hosts, never mixed with `AF_INET6`). Valid non-UTF-8 Linux
//! interface names (`IFLA_IFNAME`) and IPv4 address labels (`IFA_LABEL`) are decoded as raw bytes
//! without failing the whole dump, preserving local-address and broadcast exclusions while never
//! entering lossy display names into `table.names` or `InterfaceReport` so only exact permitted
//! UTF-8 interface names may authorize admission. Ordinary IPv4/IPv6 address records without
//! any endpoint (`IFA_LOCAL` / `IFA_ADDRESS`) or with interface index 0 fail closed rather than
//! being ignored. Table mappings, freshness deadlines (`MAX_MAPPING_AGE` and any in-flight
//! refresh's `DUMP_TIMEOUT`), `last_success_ms`, `last_attempt_ms`, local-address enforcement
//! uncertainty, and inventory report state are synchronized under one `RwLock<State>`. Heavy work
//! (netlink I/O, `prepare_refresh` sorting/broadcast construction, inventory report
//! comparison/building, and dropping retired tables/reports) runs outside the lock; every reader
//! (`snapshot`, `report_stamped`, `report_if_changed`, `last_success_age`, `local_membership`,
//! `interface_for_client`) acquires `state.read()` and samples the monotonic clock inside that
//! read critical section (zero heap allocation on the per-query admission path and unchanged
//! heartbeats, cloning only `Arc<Table>` or pre-built `Arc<InterfaceReport>` handles when needed
//! and performing any `InterfaceReport` deep clone or subnet scan after releasing the read lock),
//! while every state transition (`begin_refresh`, `try_publish_refresh_prepared`,
//! `mark_unavailable`, `cancel_refresh`, `set_inventory`) acquires `state.write()` only for the
//! O(1) commit point, sampling the monotonic clock under the exclusive write lock and dropping any
//! retired `Arc<Table>` or `Arc<InterfaceReport>` after releasing the write lock. This establishes a real linearization across uncontended delay and
//! repeated contention: an expired observation by any reader happens-before any subsequent
//! publication commit (so an overdue refresh cannot reopen `Fresh` admission or advance
//! `last_success_ms`), and a reader cannot pair a pre-replacement state with a post-deadline
//! timestamp after an on-time replacement succeeds (preventing spurious expiration). Results that
//! finish past their deadline are discarded without republishing stale mappings — even if a kernel
//! RTNL syscall blocks past Tokio's timeout. Local-address enforcement uncertainty (when a healthy
//! dump exceeds [`MAX_ENTRIES`] distinct local addresses and omits an entry from `table.addrs`) is
//! tracked separately from inventory report truncation so temporary allows fail closed when local
//! membership is uncertain. A failed refresh marks the active restricted-listener mappings and
//! reported inventory unavailable so interface-restricted listeners fail closed until a later clean
//! refresh succeeds, while preserving the last-known table for defensive source/self exclusions
//! (`is_local_broadcast`, `is_local`) and baseline known client-interface classification
//! (`interface_for_client`). Callers combining source validation with interface matching
//! ([`Interfaces::snapshot`]) evaluate both against one consistent generation. On point-to-point
//! links with a distinct peer (`IFA_LOCAL != IFA_ADDRESS`), `IFA_LOCAL` is modeled as a host
//! endpoint (`/32` or `/128`) and the client network is derived from peer `IFA_ADDRESS/prefix`
//! without inventing a local subnet or reporting the peer as a local address. The local subnets'
//! broadcast addresses, for the UDP source policy, are a set built when the table is stored; that
//! lookup never asks for a refresh (a miss is its usual answer), so a subnet added since the last
//! read is judged within 30 s.
//!
//! The same read gives the **inventory** core shows where an interface or address is chosen
//! (#125; [`picket_api::session::InterfaceReport`]): each link's name, state, kind and hardware
//! address with its addresses, bounded. It is kept only as the last report and replaced when a
//! read differs from it; [`Interfaces::report_stamped`] and [`Interfaces::report_if_changed`] pair
//! the effective report with its [`ReportStamp`] (inventory generation plus effective availability)
//! so an existing session reports both inventory changes and monotonic deadline expiry /
//! identical-inventory recovery promptly on its next heartbeat without cloning reports on unchanged
//! heartbeats.

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(test)]
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Release},
};
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use futures_util::{FutureExt, Stream, StreamExt, ready};
use netlink_packet_route::address::{AddressAttribute, AddressHeader, AddressMessage};
use netlink_packet_route::link::{
    LinkAttribute, LinkFlags, LinkHeader, LinkInfo, LinkLayerType, LinkMessage,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::packet_core::{
    DecodeError, ErrorMessage, NLM_F_ACK_TLVS, NLM_F_CAPPED, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART,
    NLM_F_REQUEST, NetlinkBuffer, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    NetlinkSerializable, NlaBuffer, Parseable, ParseableParametrized,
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
/// Maximum time after a successful refresh before restricted-listener admission expires
/// independently on the monotonic clock (`REFRESH + DUMP_TIMEOUT`), even if a blocked RTNL
/// syscall prevents the refresh task from reaching `mark_unavailable()`.
const MAX_MAPPING_AGE: Duration = Duration::from_secs(35);
const MAX_ENTRIES: usize = 4096;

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
}

impl Snapshot {
    /// True when this snapshot reflects a current, unexpired successful refresh.
    pub fn available(&self) -> bool {
        self.fresh
    }

    /// True when `ip` is the directed broadcast address of an IPv4 subnet in this snapshot's
    /// table (preserving last-known broadcasts across refresh failures and deadline expiry).
    pub fn is_local_broadcast(&self, ip: Ipv4Addr) -> bool {
        self.table.broadcasts.contains(&ip)
    }

    /// The name of interface `index` when this snapshot has current usable mappings, or `None`
    /// if unknown, unavailable, or expired.
    pub fn name_of(&self, index: u32) -> Option<Arc<str>> {
        self.fresh
            .then(|| self.table.names.get(&index).cloned())
            .flatten()
    }
}

#[derive(Debug, Default)]
pub struct Table {
    pub names: HashMap<u32, Arc<str>>,
    pub addrs: HashMap<IpAddr, u32>,
    /// Each local address's network (address, prefix length) and interface, for the interface a
    /// client's traffic enters on (edge.md §12 "IP allow": the client's interface).
    pub nets: Vec<(ipnet::IpNet, u32)>,
    /// The directed broadcast address of every IPv4 subnet in `nets` (/30 and wider: /31 and /32
    /// networks have none, RFC 3021), derived from `nets` whenever the table is stored.
    pub broadcasts: HashSet<Ipv4Addr>,
}

impl Table {
    /// The table with `broadcasts` derived from `nets` (at most [`MAX_ENTRIES`] of them).
    fn with_broadcasts(mut self) -> Self {
        self.broadcasts = self
            .nets
            .iter()
            .filter_map(|(n, _)| match n {
                ipnet::IpNet::V4(v4) if v4.prefix_len() <= 30 => Some(v4.broadcast()),
                _ => None,
            })
            .collect();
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

/// Change-detection stamp for [`Interfaces::report_stamped`] and [`Interfaces::report_if_changed`]:
/// combines the stored inventory `generation` with the effective `available` flag after monotonic
/// deadline evaluation, so existing heartbeat sessions report both inventory changes and deadline
/// expiry / identical-inventory recovery promptly even when `generation` does not advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportStamp {
    pub generation: u64,
    pub available: Option<bool>,
}

/// Pre-built immutable report pair for one published inventory snapshot.
///
/// Storing both the `available: true` and `available: false` immutable views (constructed outside
/// `state.write()`) ensures monotonic-expiry reads, availability-only transitions
/// (`mark_unavailable`, `begin_refresh`/`cancel_refresh` expiry collapse, overdue refresh refusal,
/// `set_inventory(None)`), and unchanged heartbeats never clone `InterfaceReport` while holding
/// `Interfaces::state` locks.
#[derive(Clone, Debug)]
enum StoredReport {
    /// Snapshot from a successful read.
    Available {
        available: Arc<InterfaceReport>,
        unavailable: Arc<InterfaceReport>,
    },
    /// Snapshot explicitly marked unavailable (preserving last-read items, or empty if no read has
    /// succeeded yet).
    Unavailable(Arc<InterfaceReport>),
}

impl StoredReport {
    /// Builds both `available: true` and `available: false` immutable views outside `state.write()`.
    fn from_available(items: Vec<Interface>, truncated: bool) -> Self {
        let since = Timestamp::now();
        let unavailable = Arc::new(InterfaceReport {
            since,
            available: false,
            items: items.clone(),
            truncated,
        });
        let available = Arc::new(InterfaceReport {
            since,
            available: true,
            items,
            truncated,
        });
        Self::Available {
            available,
            unavailable,
        }
    }

    fn empty_unavailable() -> Self {
        Self::Unavailable(Arc::new(InterfaceReport {
            since: Timestamp::now(),
            available: false,
            items: Vec::new(),
            truncated: false,
        }))
    }

    fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }

    fn items(&self) -> &[Interface] {
        match self {
            Self::Available { available, .. } => &available.items,
            Self::Unavailable(unavailable) => &unavailable.items,
        }
    }

    fn matches_available(&self, items: &[Interface], truncated: bool) -> bool {
        match self {
            Self::Available { available, .. } => available.truncated == truncated && available.items == items,
            Self::Unavailable(_) => false,
        }
    }

    fn effective_arc(&self, effective_available: bool) -> Arc<InterfaceReport> {
        match self {
            Self::Available { available, .. } if effective_available => Arc::clone(available),
            Self::Available { unavailable, .. } | Self::Unavailable(unavailable) => Arc::clone(unavailable),
        }
    }

    fn same_snapshot(a: Option<&Self>, b: Option<&Self>) -> bool {
        match (a, b) {
            (None, None) => true,
            (
                Some(Self::Available {
                    available: a1,
                    unavailable: u1,
                }),
                Some(Self::Available {
                    available: a2,
                    unavailable: u2,
                }),
            ) => Arc::ptr_eq(a1, a2) && Arc::ptr_eq(u1, u2),
            (Some(Self::Unavailable(u1)), Some(Self::Unavailable(u2))) => Arc::ptr_eq(u1, u2),
            _ => false,
        }
    }
}

/// Transitions `Some(StoredReport::Available { available, unavailable })` to
/// `Some(StoredReport::Unavailable(unavailable))` in O(1) without allocating, cloning, or dropping
/// any `Arc<InterfaceReport>` under `state.write()`. Returns `Some(retired_available)` iff a
/// transition occurred so the caller advances `generation` and drops `retired_available` after
/// releasing the write lock.
fn mark_stored_report_unavailable(slot: &mut Option<StoredReport>) -> Option<Arc<InterfaceReport>> {
    let current = slot.take()?;
    match current {
        StoredReport::Available {
            available,
            unavailable,
        } => {
            *slot = Some(StoredReport::Unavailable(unavailable));
            Some(available)
        }
        unavailable @ StoredReport::Unavailable(_) => {
            *slot = Some(unavailable);
            None
        }
    }
}

/// Candidate available report built outside `state.write()` only when the inventory differs from
/// the currently stored snapshot (or when the stored snapshot is unavailable/absent).
enum CandidateReport {
    Pending(Vec<Interface>),
    Built(StoredReport),
}

impl CandidateReport {
    fn items(&self) -> &[Interface] {
        match self {
            Self::Pending(items) => items,
            Self::Built(stored) => stored.items(),
        }
    }

    /// Builds `StoredReport` once outside any lock. Returns `true` iff a new `StoredReport` was
    /// constructed.
    fn ensure_built(&mut self, truncated: bool) -> bool {
        if let Self::Pending(items) = self {
            let owned = std::mem::take(items);
            *self = Self::Built(StoredReport::from_available(owned, truncated));
            true
        } else {
            false
        }
    }

    fn take_built(&mut self) -> Option<StoredReport> {
        match std::mem::replace(self, Self::Pending(Vec::new())) {
            Self::Built(stored) => Some(stored),
            other => {
                *self = other;
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PublishDeadline {
    started_ms: u64,
    deadline_ms: Option<u64>,
    timeout_ms: u64,
}

struct PublishHooks<C, S, R> {
    on_before_compare: C,
    on_before_sample: S,
    on_after_sample_before_release: R,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Freshness {
    /// No successful table refresh yet (initial state before first refresh or `set()`).
    #[default]
    NeverLoaded,
    /// Table mappings are usable until `valid_until_ms`, and while a refresh is in flight also
    /// bounded by `in_flight_deadline_ms`.
    Fresh {
        valid_until_ms: u64,
        in_flight_deadline_ms: Option<u64>,
    },
    /// Mappings were invalidated by refresh failure, timeout, late completion, or expiry observed
    /// on refresh start or cancellation. Last-known `table` is preserved for defensive exclusions.
    Unavailable,
}

#[derive(Debug, Default)]
struct State {
    /// Freshness state and monotonic deadlines synchronized together with `table`,
    /// `last_success_ms`, `last_attempt_ms`, and `report` under `Interfaces::state`.
    freshness: Freshness,
    /// Elapsed ms since `clock`'s origin of the most recent refresh attempt (successful or
    /// failed), or `None` before any attempt. Rate-limits on-demand refreshes.
    last_attempt_ms: Option<u64>,
    /// Elapsed ms since `clock`'s origin of the most recent successful publication of usable
    /// interface data, or `None` before any refresh has succeeded. Synchronized inside `State` so
    /// overdue or failed attempts never mutate `last_success_ms` and readers always see a single
    /// linearized snapshot.
    last_success_ms: Option<u64>,
    /// True when the latest read omitted at least one distinct local address beyond
    /// `MAX_ENTRIES`, tracked separately from inventory report truncation so temporary allows
    /// fail closed while local membership is uncertain.
    local_addrs_truncated: bool,
    /// The latest successfully read table (preserved across failed refreshes and deadline expiry
    /// for defensive source/self exclusions while gated on freshness for current-mapping
    /// enforcement).
    table: Arc<Table>,
    /// The inventory last read (`None` until the first read, successful or not).
    report: Option<StoredReport>,
    /// Counts changes to `report`.
    generation: u64,
}

struct PreparedRefresh {
    table: Arc<Table>,
    items: Vec<Interface>,
    report_truncated: bool,
    local_addrs_truncated: bool,
}

fn prepare_refresh(dump: Dump) -> PreparedRefresh {
    let (items, inv_truncated) = inventory(&dump.links, &dump.addrs);
    let report_truncated = inv_truncated || dump.report_truncated || dump.local_addrs_truncated;
    let table = Arc::new(dump.table.with_broadcasts());
    PreparedRefresh {
        table,
        items,
        report_truncated,
        local_addrs_truncated: dump.local_addrs_truncated,
    }
}

impl State {
    fn is_fresh(&self, now_ms: u64) -> bool {
        match self.freshness {
            Freshness::Fresh {
                valid_until_ms,
                in_flight_deadline_ms,
            } => now_ms <= valid_until_ms && in_flight_deadline_ms.is_none_or(|d| now_ms <= d),
            Freshness::NeverLoaded | Freshness::Unavailable => false,
        }
    }

    fn effective_report_stamp(&self, now_ms: u64) -> ReportStamp {
        let available = self.report.as_ref().map(|r| {
            r.is_available() && (matches!(self.freshness, Freshness::NeverLoaded) || self.is_fresh(now_ms))
        });
        ReportStamp {
            generation: self.generation,
            available,
        }
    }

    fn effective_report_arc_for_avail(
        &self,
        effective_available: Option<bool>,
    ) -> Option<Arc<InterfaceReport>> {
        let (report, available) = self.report.as_ref().zip(effective_available)?;
        Some(report.effective_arc(available))
    }

    fn effective_report_arc(&self, now_ms: u64) -> (Option<Arc<InterfaceReport>>, ReportStamp) {
        let stamp = self.effective_report_stamp(now_ms);
        let report = self.effective_report_arc_for_avail(stamp.available);
        (report, stamp)
    }

    /// Marks `self.report` unavailable in O(1) without allocating, cloning, or dropping any
    /// `InterfaceReport` while `state.write()` is held. Uses `empty_fallback` (pre-built outside
    /// the write lock) only when `self.report` is `None`. Returns any retired `available` `Arc`
    /// for the caller to drop after releasing the write lock.
    fn mark_report_unavailable_in_place(
        &mut self,
        empty_fallback: &mut Option<StoredReport>,
    ) -> Option<Arc<InterfaceReport>> {
        if self.report.is_none() {
            if let Some(empty) = empty_fallback.take() {
                self.report = Some(empty);
                self.generation = self.generation.wrapping_add(1);
            }
            None
        } else {
            let retired = mark_stored_report_unavailable(&mut self.report);
            if retired.is_some() {
                self.generation = self.generation.wrapping_add(1);
            }
            retired
        }
    }
}

pub struct Interfaces {
    /// Linearized state protecting freshness/deadlines, `last_attempt_ms`, `last_success_ms`,
    /// local-address truncation flag, last-known table, reported inventory, and inventory
    /// generation.
    ///
    /// **Linearization model**:
    /// - Readers (`snapshot`, `report_stamped`, `report_if_changed`, `last_success_age`,
    ///   `last_attempt_age`, `local_membership`, `interface_for_client`) acquire `state.read()`
    ///   and sample `self.clock.elapsed_ms()` inside the read critical section, cloning only
    ///   `Arc<Table>` or pre-built `Arc<InterfaceReport>` handles when needed (zero heap
    ///   allocation on the admission hot path and unchanged heartbeats) and releasing the lock
    ///   before any `InterfaceReport` deep clone or subnet scan.
    /// - Heavy refresh work (netlink I/O, [`prepare_refresh`] sorting/broadcast building,
    ///   inventory report comparison/construction, and dropping retired tables/reports) runs
    ///   outside the lock; state transitions (`begin_refresh`, `try_publish_refresh_prepared`,
    ///   `mark_unavailable`, `cancel_refresh`, `set_inventory`) acquire `state.write()` only for
    ///   the O(1) commit point, sampling `self.clock.elapsed_ms()` under the exclusive write lock
    ///   right before mutating `State` and dropping any retired `Arc<Table>` /
    ///   `Arc<InterfaceReport>` after releasing `state.write()`.
    /// - Because `RwLock` strictly orders every reader's `(state, now_ms)` sample against every
    ///   publisher's `(deadline check, state commit)` and `self.clock` is monotonic:
    ///   1. Any reader that observes expiration (`now_ms > deadline_ms`) releases `state.read()`
    ///      before any later publication acquires `state.write()`, guaranteeing the publisher
    ///      observes `now_ms > deadline_ms`, refuses publication, transitions to `Unavailable`, and
    ///      preserves prior table/exclusions/`last_success_ms`.
    ///   2. A reader cannot load a pre-replacement state and evaluate it against a post-deadline
    ///      timestamp after an on-time replacement commits, eliminating spurious expiration.
    ///   3. Rust's writer-preferring futex `RwLock` on Linux keeps hot-path cost bounded (O(1),
    ///      zero allocation) and guarantees forward progress under repeated contention.
    state: RwLock<State>,
    clock: Monotonic,
    /// True while a refresh attempt is actively in flight.
    refreshing: AtomicBool,
    refresh_now: Notify,
    /// Monotonic counter incremented (after releasing `state.write()`) whenever a fresh, complete
    /// (`!local_addrs_truncated`) local-address table is published, allowing bypass re-checks to
    /// resume expansions deferred while local membership was uncertain.
    complete_inventory: watch::Sender<u64>,
    /// Test-only counter of owned `InterfaceReport` clones performed by report readers.
    #[cfg(test)]
    report_clones: AtomicU64,
    /// Test-only counter of full `StoredReport::from_available` snapshot constructions.
    #[cfg(test)]
    report_builds: AtomicU64,
}

impl Interfaces {
    pub fn new() -> Arc<Self> {
        Self::with_clock(Monotonic::Std(Instant::now()))
    }

    fn with_clock(clock: Monotonic) -> Arc<Self> {
        let (complete_inventory, _) = watch::channel(0);
        Arc::new(Self {
            state: RwLock::new(State::default()),
            clock,
            refreshing: AtomicBool::new(false),
            refresh_now: Notify::new(),
            complete_inventory,
            #[cfg(test)]
            report_clones: AtomicU64::new(0),
            #[cfg(test)]
            report_builds: AtomicU64::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_manual_clock() -> Arc<Self> {
        Self::with_clock(Monotonic::Manual(AtomicU64::new(0)))
    }

    #[cfg(test)]
    pub(crate) fn advance_clock(&self, delta: Duration) {
        self.clock.advance(delta);
    }

    #[cfg(test)]
    pub(crate) fn refresh_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.refresh_now.notified()
    }

    #[cfg(test)]
    pub(crate) const MAX_MAPPING_AGE_FOR_TEST: Duration = MAX_MAPPING_AGE;

    #[cfg(test)]
    pub(crate) fn report_clone_count_for_test(&self) -> u64 {
        self.report_clones.load(Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn report_build_count_for_test(&self) -> u64 {
        self.report_builds.load(Relaxed)
    }

    fn ensure_candidate_built(&self, candidate: &mut CandidateReport, truncated: bool) {
        if candidate.ensure_built(truncated) {
            #[cfg(test)]
            self.report_builds.fetch_add(1, Relaxed);
        }
    }

    fn clone_report_with_hook(
        &self,
        report: Option<Arc<InterfaceReport>>,
        on_before_clone: impl FnOnce(),
    ) -> Option<InterfaceReport> {
        let report = report?;
        on_before_clone();
        #[cfg(test)]
        self.report_clones.fetch_add(1, Relaxed);
        Some((*report).clone())
    }

    /// Sets a table directly with an explicit local-address uncertainty flag (tests).
    #[cfg(test)]
    pub(crate) fn set_with_local_uncertainty(&self, t: Table, local_addrs_truncated: bool) {
        let table = Arc::new(t.with_broadcasts());
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.elapsed_ms();
        let valid_until_ms = now.saturating_add(picket_api::duration::as_millis_u64(MAX_MAPPING_AGE));
        st.freshness = Freshness::Fresh {
            valid_until_ms,
            in_flight_deadline_ms: None,
        };
        st.last_attempt_ms = Some(now);
        st.last_success_ms = Some(now);
        st.local_addrs_truncated = local_addrs_truncated;
        let retired_table = std::mem::replace(&mut st.table, table);
        drop(st);
        drop(retired_table);
        if !local_addrs_truncated {
            self.complete_inventory.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Applies a synthetic healthy refresh from benign link/address fixtures (tests).
    #[cfg(test)]
    pub(crate) fn refresh_simple_for_test(&self, links: Vec<Link>, addrs: Vec<(IpAddr, u8, u32)>) {
        let mut table = Table::default();
        for l in &links {
            table.names.insert(l.index, Arc::from(l.name.as_str()));
        }
        for &(ip, prefix_len, index) in &addrs {
            let ip = ip.to_canonical();
            table.addrs.insert(ip, index);
            if let Ok(net) = ipnet::IpNet::new(ip, prefix_len) {
                table.nets.push((net.trunc(), index));
            }
        }
        self.apply_refresh(Dump {
            table,
            links,
            addrs,
            report_truncated: false,
            local_addrs_truncated: false,
        });
    }

    /// Captures the effective immutable `Arc<InterfaceReport>` handle together with its
    /// [`ReportStamp`] from one linearized `state.read()` critical section, cloning only the
    /// `Arc` reference count under the lock.
    pub(crate) fn report_arc_stamped(&self) -> (Option<Arc<InterfaceReport>>, ReportStamp) {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let result = st.effective_report_arc(self.clock.elapsed_ms());
        drop(st);
        result
    }

    /// Returns the effective immutable `Arc<InterfaceReport>` handle and updated [`ReportStamp`]
    /// only when the stamp differs from `last` or `force` is true. On an unchanged non-forced
    /// heartbeat, releases `state.read()` immediately without cloning `Arc<InterfaceReport>` or
    /// `InterfaceReport`.
    pub(crate) fn report_arc_if_changed(
        &self,
        last: ReportStamp,
        force: bool,
    ) -> Option<(Option<Arc<InterfaceReport>>, ReportStamp)> {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let stamp = st.effective_report_stamp(self.clock.elapsed_ms());
        if !force && stamp == last {
            drop(st);
            return None;
        }
        let report = st.effective_report_arc_for_avail(stamp.available);
        drop(st);
        Some((report, stamp))
    }

    #[cfg(test)]
    fn report_if_changed_with_hook(
        &self,
        last: ReportStamp,
        force: bool,
        on_before_clone: impl FnOnce(),
    ) -> Option<(Option<InterfaceReport>, ReportStamp)> {
        let (report, stamp) = self.report_arc_if_changed(last, force)?;
        Some((self.clone_report_with_hook(report, on_before_clone), stamp))
    }

    #[cfg(test)]
    fn report_stamped_with_hook(
        &self,
        on_before_clone: impl FnOnce(),
    ) -> (Option<InterfaceReport>, ReportStamp) {
        let (report, stamp) = self.report_arc_stamped();
        (self.clone_report_with_hook(report, on_before_clone), stamp)
    }

    /// Returns a cloned [`InterfaceReport`] and updated [`ReportStamp`] only when the effective
    /// stamp differs from `last` or `force` is true. Unchanged non-forced calls return `None` with
    /// zero `InterfaceReport` clones; changed or forced calls clone `InterfaceReport` only after
    /// releasing `state.read()`.
    pub fn report_if_changed(
        &self,
        last: ReportStamp,
        force: bool,
    ) -> Option<(Option<InterfaceReport>, ReportStamp)> {
        let (report, stamp) = self.report_arc_if_changed(last, force)?;
        Some((self.clone_report_with_hook(report, || {}), stamp))
    }

    /// The inventory to report (#125) together with its [`ReportStamp`] from one linearized state
    /// read, so heartbeat sessions detect both inventory changes and monotonic availability
    /// transitions (expiry and identical-inventory recovery). Clones `InterfaceReport` only after
    /// releasing `state.read()`.
    pub fn report_stamped(&self) -> (Option<InterfaceReport>, ReportStamp) {
        let (report, stamp) = self.report_arc_stamped();
        (self.clone_report_with_hook(report, || {}), stamp)
    }

    /// The inventory to report (#125), if the tables were read (or a read was tried) yet.
    pub fn report(&self) -> Option<InterfaceReport> {
        self.report_stamped().0
    }

    /// Counts the changes of [`Self::report`]: a session sends the report again when this
    /// differs from the value it read before it last sent one.
    pub fn generation(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    fn set_inventory_with_hooks(
        &self,
        read: Option<(Vec<Interface>, bool)>,
        mut on_before_compare: impl FnMut(),
        on_before_release: impl FnOnce(),
    ) {
        match read {
            None => {
                let mut empty_fallback = {
                    let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
                    st.report.is_none()
                }
                .then(StoredReport::empty_unavailable);

                let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
                let retired_report = st.mark_report_unavailable_in_place(&mut empty_fallback);
                on_before_release();
                drop(st);
                drop((retired_report, empty_fallback));
            }
            Some((items, truncated)) => {
                let mut candidate = CandidateReport::Pending(items);
                loop {
                    let (observed_gen, observed_report) = {
                        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
                        (st.generation, st.report.clone())
                    };
                    on_before_compare();
                    let same_as_observed = observed_report
                        .as_ref()
                        .is_some_and(|r| r.matches_available(candidate.items(), truncated));
                    if !same_as_observed {
                        self.ensure_candidate_built(&mut candidate, truncated);
                    }
                    let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    if st.generation != observed_gen
                        || !StoredReport::same_snapshot(st.report.as_ref(), observed_report.as_ref())
                    {
                        drop(st);
                        drop(observed_report);
                        continue;
                    }
                    let retired_report = if same_as_observed {
                        None
                    } else if let Some(new_report) = candidate.take_built() {
                        st.generation = st.generation.wrapping_add(1);
                        st.report.replace(new_report)
                    } else {
                        None
                    };
                    on_before_release();
                    drop(st);
                    drop((retired_report, observed_report, candidate));
                    return;
                }
            }
        }
    }

    /// Records the inventory a read gave (`Some`), or that the read failed (`None`: the last
    /// items stay, marked unavailable). Only a change replaces the report and counts.
    pub fn set_inventory(&self, read: Option<(Vec<Interface>, bool)>) {
        self.set_inventory_with_hooks(read, || {}, || {});
    }

    /// A table set directly (tests).
    pub fn set(&self, t: Table) {
        let table = Arc::new(t.with_broadcasts());
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.elapsed_ms();
        let valid_until_ms = now.saturating_add(picket_api::duration::as_millis_u64(MAX_MAPPING_AGE));
        st.freshness = Freshness::Fresh {
            valid_until_ms,
            in_flight_deadline_ms: None,
        };
        st.last_attempt_ms = Some(now);
        st.last_success_ms = Some(now);
        st.local_addrs_truncated = false;
        let retired_table = std::mem::replace(&mut st.table, table);
        drop(st);
        drop(retired_table);
        self.complete_inventory.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Linearizes refresh start under `state.write()`: samples `started_ms`, computes
    /// `deadline_ms = started_ms + timeout_ms`, records `last_attempt_ms`, bounds any live `Fresh`
    /// state by `deadline_ms`, and collapses any already-expired `Fresh` state directly into
    /// `Unavailable` so stale admission can never reopen while the refresh runs.
    fn begin_refresh(&self, timeout_ms: u64) -> (u64, u64) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let started_ms = self.clock.elapsed_ms();
        let deadline_ms = started_ms.saturating_add(timeout_ms);
        let mut retired_report = None;
        match st.freshness {
            Freshness::Fresh {
                valid_until_ms,
                in_flight_deadline_ms,
            } if st.is_fresh(started_ms) => {
                st.freshness = Freshness::Fresh {
                    valid_until_ms,
                    in_flight_deadline_ms: Some(
                        in_flight_deadline_ms.map_or(deadline_ms, |d| d.min(deadline_ms)),
                    ),
                };
            }
            Freshness::Fresh { .. } => {
                st.freshness = Freshness::Unavailable;
                retired_report = mark_stored_report_unavailable(&mut st.report);
                if retired_report.is_some() {
                    st.generation = st.generation.wrapping_add(1);
                }
            }
            Freshness::NeverLoaded | Freshness::Unavailable => {}
        }
        st.last_attempt_ms = Some(started_ms);
        drop(st);
        drop(retired_report);
        (started_ms, deadline_ms)
    }

    fn cancel_refresh(&self, deadline_ms: u64) {
        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.elapsed_ms();
        let mut retired_report = None;
        if let Freshness::Fresh {
            valid_until_ms,
            in_flight_deadline_ms: Some(d),
        } = st.freshness
            && d == deadline_ms
        {
            if !st.is_fresh(now) {
                st.freshness = Freshness::Unavailable;
                retired_report = mark_stored_report_unavailable(&mut st.report);
                if retired_report.is_some() {
                    st.generation = st.generation.wrapping_add(1);
                }
            } else {
                // Fold `deadline_ms` into `valid_until_ms` when clearing the in-flight marker so
                // cancellation never reopens expired state or extends validity past the cancelled
                // refresh's deadline.
                st.freshness = Freshness::Fresh {
                    valid_until_ms: valid_until_ms.min(deadline_ms),
                    in_flight_deadline_ms: None,
                };
            }
        }
        drop(st);
        drop(retired_report);
    }

    fn mark_unavailable_with_hook(&self, on_before_release: impl FnOnce()) {
        let mut empty_fallback = {
            let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
            st.report.is_none()
        }
        .then(StoredReport::empty_unavailable);

        let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.elapsed_ms();
        st.last_attempt_ms = Some(now);
        let retired_report = st.mark_report_unavailable_in_place(&mut empty_fallback);
        st.freshness = Freshness::Unavailable;
        on_before_release();
        drop(st);
        drop((retired_report, empty_fallback));
    }

    /// Records a failed refresh: marks restricted-listener mappings and the reported inventory
    /// unavailable so interface-restricted listeners fail closed, preserves the last-known table
    /// (and any local-address truncation uncertainty) for defensive source/self exclusions
    /// (`is_local_broadcast`, `is_local`, `local_membership`) and baseline known
    /// client-interface classification (`interface_for_client`), and advances the attempt
    /// timestamp without resetting the age of the last successful read.
    pub fn mark_unavailable(&self) {
        self.mark_unavailable_with_hook(|| {});
    }

    /// Linearizes publication of a prepared refresh under `state.write()`: compares and builds any
    /// new immutable [`StoredReport`] outside the lock, verifies the observed report snapshot is
    /// unchanged under `state.write()`, samples the monotonic clock right at the commit boundary,
    /// and drops any retired `Arc<Table>` / `StoredReport` only after releasing `state.write()`.
    /// If overdue (`now_ms > deadline_ms`), transitions directly to `Freshness::Unavailable` while
    /// keeping the prior table, local-address uncertainty, and `last_success_ms` intact so overdue
    /// data can never reopen admission or reset usable-data age.
    fn try_publish_refresh_inner<C, S, R>(
        &self,
        prepared: PreparedRefresh,
        deadline: PublishDeadline,
        mut hooks: PublishHooks<C, S, R>,
    ) -> anyhow::Result<()>
    where
        C: FnMut(),
        S: FnOnce(),
        R: FnOnce(bool),
    {
        let PreparedRefresh {
            table,
            items,
            report_truncated,
            local_addrs_truncated,
        } = prepared;
        let mut table = Some(table);
        let mut candidate = CandidateReport::Pending(items);
        let mut empty_fallback: Option<StoredReport> = None;

        loop {
            let (observed_gen, observed_report) = {
                let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
                (st.generation, st.report.clone())
            };

            (hooks.on_before_compare)();
            let same_as_observed = observed_report
                .as_ref()
                .is_some_and(|r| r.matches_available(candidate.items(), report_truncated));
            if !same_as_observed {
                self.ensure_candidate_built(&mut candidate, report_truncated);
            }
            if observed_report.is_none() && empty_fallback.is_none() {
                empty_fallback = Some(StoredReport::empty_unavailable());
            }

            let mut st = self.state.write().unwrap_or_else(PoisonError::into_inner);
            if st.generation != observed_gen
                || !StoredReport::same_snapshot(st.report.as_ref(), observed_report.as_ref())
            {
                let now_ms = self.clock.elapsed_ms();
                if deadline.deadline_ms.is_some_and(|d| now_ms > d) {
                    let retired_avail = st.mark_report_unavailable_in_place(&mut empty_fallback);
                    st.freshness = Freshness::Unavailable;
                    st.last_attempt_ms = Some(now_ms);
                    (hooks.on_after_sample_before_release)(false);
                    drop(st);
                    drop((retired_avail, observed_report, empty_fallback, candidate, table));
                    anyhow::bail!(
                        "interface dump finished late ({} ms > {} ms deadline)",
                        now_ms.saturating_sub(deadline.started_ms),
                        deadline.timeout_ms
                    );
                }
                drop(st);
                drop(observed_report);
                continue;
            }

            (hooks.on_before_sample)();
            let now_ms = self.clock.elapsed_ms();
            if deadline.deadline_ms.is_some_and(|d| now_ms > d) {
                let retired_avail = st.mark_report_unavailable_in_place(&mut empty_fallback);
                st.freshness = Freshness::Unavailable;
                st.last_attempt_ms = Some(now_ms);
                (hooks.on_after_sample_before_release)(false);
                drop(st);
                drop((retired_avail, observed_report, empty_fallback, candidate, table));
                anyhow::bail!(
                    "interface dump finished late ({} ms > {} ms deadline)",
                    now_ms.saturating_sub(deadline.started_ms),
                    deadline.timeout_ms
                );
            }

            let retired_report = if same_as_observed {
                None
            } else if let Some(new_report) = candidate.take_built() {
                st.generation = st.generation.wrapping_add(1);
                st.report.replace(new_report)
            } else {
                None
            };
            st.freshness = Freshness::Fresh {
                valid_until_ms: now_ms.saturating_add(picket_api::duration::as_millis_u64(MAX_MAPPING_AGE)),
                in_flight_deadline_ms: None,
            };
            st.last_success_ms = Some(now_ms);
            st.last_attempt_ms = Some(now_ms);
            st.local_addrs_truncated = local_addrs_truncated;
            let retired_table = table
                .take()
                .map(|new_table| std::mem::replace(&mut st.table, new_table));
            (hooks.on_after_sample_before_release)(true);
            drop(st);
            drop((
                retired_table,
                retired_report,
                observed_report,
                empty_fallback,
                candidate,
                table,
            ));
            if !local_addrs_truncated {
                self.complete_inventory.send_modify(|n| *n = n.wrapping_add(1));
            }
            return Ok(());
        }
    }

    #[cfg(test)]
    fn try_publish_refresh_with_hooks(
        &self,
        prepared: PreparedRefresh,
        started_ms: u64,
        deadline_ms: Option<u64>,
        timeout_ms: u64,
        on_before_sample: impl FnOnce(),
        on_after_sample_before_release: impl FnOnce(bool),
    ) -> anyhow::Result<()> {
        self.try_publish_refresh_inner(
            prepared,
            PublishDeadline {
                started_ms,
                deadline_ms,
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {},
                on_before_sample,
                on_after_sample_before_release,
            },
        )
    }

    fn try_publish_refresh_prepared(
        &self,
        prepared: PreparedRefresh,
        started_ms: u64,
        deadline_ms: u64,
        timeout_ms: u64,
    ) -> anyhow::Result<()> {
        self.try_publish_refresh_inner(
            prepared,
            PublishDeadline {
                started_ms,
                deadline_ms: Some(deadline_ms),
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {},
                on_before_sample: || {},
                on_after_sample_before_release: |_| {},
            },
        )
    }

    #[cfg(test)]
    fn apply_refresh(&self, dump: Dump) {
        let prepared = prepare_refresh(dump);
        if let Err(e) = self.try_publish_refresh_with_hooks(prepared, 0, None, 0, || {}, |_| {}) {
            unreachable!("unbounded test refresh publication failed: {e}");
        }
    }

    fn snapshot_with_hook(&self, on_before_sample: impl FnOnce()) -> Snapshot {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        on_before_sample();
        let fresh = st.is_fresh(self.clock.elapsed_ms());
        let table = Arc::clone(&st.table);
        drop(st);
        Snapshot { table, fresh }
    }

    /// Captures one consistent point-in-time snapshot of the interface state for multi-step
    /// admission checks (such as UDP source validation plus arrival-interface lookup), linearized
    /// with publication and expiration under `state.read()` with zero heap allocation.
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot_with_hook(|| {})
    }

    pub fn available(&self) -> bool {
        self.snapshot().available()
    }

    /// True when the latest table omitted one or more distinct local addresses beyond
    /// [`MAX_ENTRIES`], making non-membership in `table.addrs` uncertain for temporary allows.
    /// Tracked independently of [`InterfaceReport::truncated`].
    pub fn local_addrs_uncertain(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .local_addrs_truncated
    }

    /// Time elapsed since the most recent refresh attempt (successful or failed), or `None`
    /// before any attempt has been recorded.
    pub fn last_attempt_age(&self) -> Option<Duration> {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let last = st.last_attempt_ms?;
        Some(Duration::from_millis(
            self.clock.elapsed_ms().saturating_sub(last),
        ))
    }

    /// Time elapsed since the most recent successful read of usable interface data, or `None`
    /// before any refresh has succeeded. Failed or overdue refresh attempts do not reset this age.
    pub fn last_success_age(&self) -> Option<Duration> {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let last = st.last_success_ms?;
        Some(Duration::from_millis(
            self.clock.elapsed_ms().saturating_sub(last),
        ))
    }

    fn on_demand_ready(&self) -> bool {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        match st.last_attempt_ms {
            None => true,
            Some(last) => {
                self.clock.elapsed_ms().saturating_sub(last)
                    >= picket_api::duration::as_millis_u64(MIN_ON_DEMAND)
            }
        }
    }

    fn ask_refresh(&self) -> bool {
        if self.refreshing.load(Acquire) || !self.on_demand_ready() {
            return false;
        }
        self.refresh_now.notify_one();
        true
    }

    /// The name of interface `index` within a pre-captured `snapshot`, requesting a rate-limited
    /// on-demand refresh on `self` when the index is unknown or `snapshot` is unavailable.
    pub fn name_of_in(&self, snapshot: &Snapshot, index: u32) -> Option<Arc<str>> {
        let r = snapshot.name_of(index);
        if r.is_none() {
            self.ask_refresh();
        }
        r
    }

    /// The name of interface `index`, or `None` when unknown, expired, or after a failed refresh.
    pub fn name_of(&self, index: u32) -> Option<Arc<str>> {
        let snap = self.snapshot();
        self.name_of_in(&snap, index)
    }

    /// True when the interface table is currently fresh (within `MAX_MAPPING_AGE` and any
    /// in-flight deadline) and did not omit local addresses beyond [`MAX_ENTRIES`], so missing
    /// addresses in `table.addrs` can be proved non-local.
    pub fn has_fresh_complete_local_table(&self) -> bool {
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
        !st.local_addrs_truncated && st.is_fresh(self.clock.elapsed_ms())
    }

    /// Subscribes to notifications emitted whenever a fresh, complete local-address table is
    /// published (strictly after releasing `state.write()`).
    pub fn subscribe_complete_inventory(&self) -> watch::Receiver<u64> {
        self.complete_inventory.subscribe()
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
        let st = self.state.read().unwrap_or_else(PoisonError::into_inner);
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

    /// The interface a client address is on: the most specific local network holding it. `None`
    /// for an address beyond another hop (or before the first successful read). Preserves the
    /// last-known table across a failed refresh so firewall confirmation retains baseline known
    /// interface classification (including non-enforcing interfaces) without weakening the
    /// unknown-client fallback.
    pub fn interface_for_client(&self, ip: IpAddr) -> Option<Arc<str>> {
        let table = Arc::clone(&self.state.read().unwrap_or_else(PoisonError::into_inner).table);
        let ip = ip.to_canonical();
        table
            .nets
            .iter()
            .filter(|(n, _)| n.contains(&ip) && n.prefix_len() > 0)
            .max_by_key(|(n, _)| n.prefix_len())
            .and_then(|(_, i)| table.names.get(i).cloned())
    }

    /// True when `ip` is the directed broadcast address of an IPv4 subnet configured on any
    /// local interface (/31 and /32 networks have none, RFC 3021): one set lookup. False before
    /// the first successful read; preserves the last-known broadcast addresses across a failed
    /// refresh so unrestricted UDP listeners keep rejecting local directed-broadcast sources
    /// until a fresh read replaces them. A subnet added since the last read counts from the next
    /// one, within 30 s (this lookup doesn't ask for a refresh).
    pub fn is_local_broadcast(&self, ip: Ipv4Addr) -> bool {
        self.snapshot().is_local_broadcast(ip)
    }

    /// The interface a local address is configured on, or `None` when unknown, expired, or after
    /// a failed refresh.
    pub fn interface_of(&self, ip: IpAddr) -> Option<Arc<str>> {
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

    /// Keeps the table fresh.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        self.run_with(dump_kernel, || tokio::time::sleep(REFRESH)).await
    }

    async fn run_with<F, Fut, W, Wait>(self: Arc<Self>, fetch: F, next_periodic: W) -> anyhow::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<Dump>>,
        W: FnMut() -> Wait,
        Wait: std::future::Future<Output = ()>,
    {
        self.run_with_prepare(fetch, prepare_refresh, next_periodic).await
    }

    async fn run_with_prepare<F, Fut, P, W, Wait>(
        self: Arc<Self>,
        mut fetch: F,
        mut prepare: P,
        mut next_periodic: W,
    ) -> anyhow::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<Dump>>,
        P: FnMut(Dump) -> PreparedRefresh,
        W: FnMut() -> Wait,
        Wait: std::future::Future<Output = ()>,
    {
        struct ClearRefreshing<'a> {
            interfaces: &'a Interfaces,
            deadline_ms: Option<u64>,
            completed: bool,
        }
        impl Drop for ClearRefreshing<'_> {
            fn drop(&mut self) {
                if !self.completed
                    && let Some(deadline_ms) = self.deadline_ms
                {
                    self.interfaces.cancel_refresh(deadline_ms);
                }
                self.interfaces.refreshing.store(false, Release);
            }
        }

        let timeout_ms = picket_api::duration::as_millis_u64(DUMP_TIMEOUT);
        let mut warned = false;
        loop {
            self.refreshing.store(true, Release);
            let mut clear = ClearRefreshing {
                interfaces: &self,
                deadline_ms: None,
                completed: false,
            };
            let (started_ms, deadline_ms) = self.begin_refresh(timeout_ms);
            clear.deadline_ms = Some(deadline_ms);
            let outcome = match fetch().await {
                Ok(dump) => {
                    let fetched_ms = self.clock.elapsed_ms();
                    if fetched_ms > deadline_ms {
                        self.mark_unavailable();
                        Err(anyhow::anyhow!(
                            "interface dump finished late ({} ms > {} ms deadline)",
                            fetched_ms.saturating_sub(started_ms),
                            timeout_ms
                        ))
                    } else {
                        // Prepare inventory sorting and broadcast generation outside the lock,
                        // then linearize deadline validation and state publication under
                        // `state.write()`.
                        let prepared = prepare(dump);
                        self.try_publish_refresh_prepared(prepared, started_ms, deadline_ms, timeout_ms)
                    }
                }
                Err(e) => {
                    self.mark_unavailable();
                    Err(e)
                }
            };
            clear.completed = true;
            match outcome {
                Ok(()) => warned = false,
                Err(e) => {
                    if !warned {
                        tracing::warn!(
                            "interface table unavailable ({}); listeners restricted by `interfaces` drop their queries",
                            crate::diag::cap_chain(&e)
                        );
                        warned = true;
                    }
                }
            }
            drop(clear);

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

#[cfg(test)]
thread_local! {
    static NEXT_MESSAGE_STEP_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn align4(len: usize) -> Option<usize> {
    len.checked_add(3).map(|n| n & !3)
}

/// Validates framing of one netlink message at the start of `buf`, returning `(nlmsg_len, step)`
/// where `step` is the 4-byte aligned stride to the next message (or `nlmsg_len` if it ends the
/// datagram without padding).
fn next_message_step(buf: &[u8]) -> io::Result<(usize, usize)> {
    #[cfg(test)]
    NEXT_MESSAGE_STEP_CALLS.with(|c| c.set(c.get() + 1));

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
        let mut msg = NetlinkMessage::<T>::deserialize(&frame[..len])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        // Real Linux `net/phonet/pn_netlink.c:fill_addr` passes `flags = 0` (omitting
        // `NLM_F_MULTIPART`) even during `PF_UNSPEC` `rtnl_dump_all` multipart dumps (with
        // `NLM_F_DUMP_INTR` optionally OR'd in by `netlink_dump`). `netlink-proto` otherwise
        // closes the pending request on the first non-multipart inner message and drops trailing
        // records and `NLMSG_DONE`. Normalize ONLY strictly validated `AF_PHONET` `RTM_NEWADDR`
        // frames whose flags are `0` or `NLM_F_DUMP_INTR` so `netlink-proto` keeps awaiting the
        // explicit `NLMSG_DONE` while preserving `NLM_F_DUMP_INTR`, sequence matching, and
        // fail-closed non-Phonet framing.
        if matches!(msg.payload, NetlinkPayload::InnerMessage(_))
            && msg.header.message_type == RTM_NEWADDR
            && frame[..len].get(NETLINK_HEADER_LEN).copied() == Some(u8::from(AddressFamily::Phonet))
            && (msg.header.flags == 0 || msg.header.flags == NLM_F_DUMP_INTR)
        {
            msg.header.flags |= NLM_F_MULTIPART;
        }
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
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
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

/// Validates a Linux `AF_MCTP` `RTM_NEWADDR` payload (`net/mctp/device.c:mctp_fill_addrinfo`):
/// `ifaddrmsg` with `ifa_family == AF_MCTP`, `ifa_prefixlen == 0`, non-zero `ifa_index`, strict
/// NLA framing, and matching 1-byte `IFA_LOCAL` and `IFA_ADDRESS` EIDs (since
/// `netlink-packet-route` only accepts 4- or 16-byte address attributes).
fn validate_mctp_address_payload(payload: &[u8]) -> Result<(), DecodeError> {
    let header = AddressHeader::parse(payload)?;
    if header.family != AddressFamily::Mctp {
        return Err(DecodeError::from(format!(
            "expected AF_MCTP address header, got {:?}",
            header.family
        )));
    }
    if header.prefix_len != 0 {
        return Err(DecodeError::from(format!(
            "invalid AF_MCTP prefix length {}",
            header.prefix_len
        )));
    }
    if header.index == 0 {
        return Err(DecodeError::from(
            "invalid AF_MCTP address with interface index 0",
        ));
    }
    let mut tail = payload
        .get(ADDRESS_HEADER_LEN..)
        .ok_or_else(|| DecodeError::from("truncated AF_MCTP address payload"))?;
    let mut local_eid: Option<u8> = None;
    let mut addr_eid: Option<u8> = None;
    while !tail.is_empty() {
        let (nla, rest) = next_nla(tail, "AF_MCTP")?;
        match nla.kind() {
            IFA_LOCAL => {
                if nla.nested_flag() {
                    return Err(DecodeError::from("unexpected NLA_F_NESTED on AF_MCTP IFA_LOCAL"));
                }
                let [eid] = nla.value() else {
                    return Err(DecodeError::from(format!(
                        "invalid AF_MCTP IFA_LOCAL length {}",
                        nla.value().len()
                    )));
                };
                if local_eid.is_some_and(|prev| prev != *eid) {
                    return Err(DecodeError::from("conflicting duplicate AF_MCTP IFA_LOCAL EIDs"));
                }
                local_eid = Some(*eid);
            }
            IFA_ADDRESS => {
                if nla.nested_flag() {
                    return Err(DecodeError::from(
                        "unexpected NLA_F_NESTED on AF_MCTP IFA_ADDRESS",
                    ));
                }
                let [eid] = nla.value() else {
                    return Err(DecodeError::from(format!(
                        "invalid AF_MCTP IFA_ADDRESS length {}",
                        nla.value().len()
                    )));
                };
                if addr_eid.is_some_and(|prev| prev != *eid) {
                    return Err(DecodeError::from(
                        "conflicting duplicate AF_MCTP IFA_ADDRESS EIDs",
                    ));
                }
                addr_eid = Some(*eid);
            }
            _ => {}
        }
        tail = rest;
    }
    match (local_eid, addr_eid) {
        (Some(local), Some(addr)) if local == addr => Ok(()),
        (Some(local), Some(addr)) => Err(DecodeError::from(format!(
            "mismatched AF_MCTP IFA_LOCAL ({local}) and IFA_ADDRESS ({addr}) EIDs"
        ))),
        (None, _) => Err(DecodeError::from("AF_MCTP address missing 1-byte IFA_LOCAL EID")),
        (_, None) => Err(DecodeError::from(
            "AF_MCTP address missing 1-byte IFA_ADDRESS EID",
        )),
    }
}

/// Validates a Linux `AF_PHONET` `RTM_NEWADDR` payload (`net/phonet/pn_netlink.c:fill_addr`):
/// `ifaddrmsg` with `ifa_family == AF_PHONET`, `ifa_prefixlen == 0`, non-zero `ifa_index`, strict
/// NLA framing, mandatory 1-byte `IFA_LOCAL` Phonet address, and no `IFA_ADDRESS` attribute.
fn validate_phonet_address_payload(payload: &[u8]) -> Result<(), DecodeError> {
    let header = AddressHeader::parse(payload)?;
    if header.family != AddressFamily::Phonet {
        return Err(DecodeError::from(format!(
            "expected AF_PHONET address header, got {:?}",
            header.family
        )));
    }
    if header.prefix_len != 0 {
        return Err(DecodeError::from(format!(
            "invalid AF_PHONET prefix length {}",
            header.prefix_len
        )));
    }
    if header.index == 0 {
        return Err(DecodeError::from(
            "invalid AF_PHONET address with interface index 0",
        ));
    }
    let mut tail = payload
        .get(ADDRESS_HEADER_LEN..)
        .ok_or_else(|| DecodeError::from("truncated AF_PHONET address payload"))?;
    let mut local_addr: Option<u8> = None;
    while !tail.is_empty() {
        let (nla, rest) = next_nla(tail, "AF_PHONET")?;
        match nla.kind() {
            IFA_LOCAL => {
                if nla.nested_flag() {
                    return Err(DecodeError::from(
                        "unexpected NLA_F_NESTED on AF_PHONET IFA_LOCAL",
                    ));
                }
                let [addr] = nla.value() else {
                    return Err(DecodeError::from(format!(
                        "invalid AF_PHONET IFA_LOCAL length {}",
                        nla.value().len()
                    )));
                };
                if local_addr.is_some_and(|prev| prev != *addr) {
                    return Err(DecodeError::from(
                        "conflicting duplicate AF_PHONET IFA_LOCAL addresses",
                    ));
                }
                local_addr = Some(*addr);
            }
            IFA_ADDRESS => {
                return Err(DecodeError::from(
                    "unexpected IFA_ADDRESS in AF_PHONET address record",
                ));
            }
            _ => {}
        }
        tail = rest;
    }
    local_addr
        .map(|_| ())
        .ok_or_else(|| DecodeError::from("AF_PHONET address missing 1-byte IFA_LOCAL"))
}

/// Wire message type for rtnetlink dumps: strictly parses `RTM_NEWLINK` with raw-byte
/// `IFLA_IFNAME` handling, `AF_INET`/`AF_INET6` `RTM_NEWADDR` with raw-byte `IFA_LABEL` handling,
/// and kernel-shaped `AF_MCTP` / `AF_PHONET` `RTM_NEWADDR` records emitted alongside `AF_INET`
/// during Linux's `PF_UNSPEC` `rtnl_dump_all` fallback on IPv4-only hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DumpRouteMessage {
    Route(RouteNetlinkMessage),
    Link(DumpLink),
    MctpAddress,
    PhonetAddress,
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
            Self::MctpAddress | Self::PhonetAddress => RTM_NEWADDR,
        }
    }

    fn buffer_len(&self) -> usize {
        match self {
            Self::Route(msg) => msg.buffer_len(),
            Self::Link(_) | Self::MctpAddress | Self::PhonetAddress => 0,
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
        if header.message_type == RTM_NEWADDR {
            match payload.first().copied() {
                Some(f) if f == u8::from(AddressFamily::Mctp) => {
                    validate_mctp_address_payload(payload)?;
                    return Ok(Self::MctpAddress);
                }
                Some(f) if f == u8::from(AddressFamily::Phonet) => {
                    if header.flags & !(NLM_F_MULTIPART | NLM_F_DUMP_INTR) != 0 {
                        return Err(DecodeError::from(format!(
                            "unexpected netlink flags {:#x} on AF_PHONET address record",
                            header.flags
                        )));
                    }
                    validate_phonet_address_payload(payload)?;
                    return Ok(Self::PhonetAddress);
                }
                Some(f) if f == u8::from(AddressFamily::Inet) || f == u8::from(AddressFamily::Inet6) => {
                    return parse_dump_ip_address_payload(payload)
                        .map(|msg| Self::Route(RouteNetlinkMessage::NewAddress(msg)));
                }
                _ => {}
            }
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
    fn record_dump_link(&mut self, l: &DumpLink) -> anyhow::Result<()> {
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

    fn record(&mut self, l: &LinkMessage) -> anyhow::Result<()> {
        let mut name: Option<LinkName> = None;
        let mut mac = None;
        let mut kind = None;
        for a in &l.attributes {
            match a {
                LinkAttribute::IfName(n) => {
                    let parsed = parse_ifname_bytes(n.as_bytes()).map_err(|e| anyhow::anyhow!("{e}"))?;
                    if name.as_ref().is_some_and(|prev| prev != &parsed) {
                        anyhow::bail!("conflicting duplicate IFLA_IFNAME attributes");
                    }
                    name = Some(parsed);
                }
                LinkAttribute::Address(b) => mac = mac_text(b),
                LinkAttribute::LinkInfo(infos) => {
                    kind = infos.iter().find_map(|i| match i {
                        LinkInfo::Kind(k) => Some(k.to_string()),
                        _ => None,
                    });
                }
                _ => {}
            }
        }
        self.record_dump_link(&DumpLink {
            header: l.header.clone(),
            name,
            mac,
            kind,
        })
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
            self.table.addrs.insert(local, index);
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
        DumpRouteMessage::Link(l) => collector.record_dump_link(&l),
        DumpRouteMessage::Route(RouteNetlinkMessage::NewLink(l)) => collector.record(&l),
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
    /// (optionally accompanied by strictly validated `AF_MCTP` or `AF_PHONET` records, never mixed
    /// with `AF_INET6` and never accepting non-IP fallback records without the complete IPv4
    /// fallback).
    Ipv6 { v4_fallback: Option<&'a V4Evidence> },
}

struct AddressFamilyCollector<'a, 'b, 'c> {
    what: &'static str,
    expected_family: AddressFamily,
    pass: AddressFamilyPass<'a>,
    collector: &'b mut AddrCollector<'c>,
    saw_requested_family: bool,
    saw_non_ip_fallback: Option<&'static str>,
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
            saw_non_ip_fallback: None,
            v4_fallback: None,
        }
    }

    fn observe(&mut self, inner: DumpRouteMessage) -> anyhow::Result<()> {
        match inner {
            DumpRouteMessage::MctpAddress => self.observe_non_ip_fallback("AF_MCTP"),
            DumpRouteMessage::PhonetAddress => self.observe_non_ip_fallback("AF_PHONET"),
            DumpRouteMessage::Route(RouteNetlinkMessage::NewAddress(a)) => self.observe_ip_address(&a),
            other => anyhow::bail!("{} dump returned unexpected message: {other:?}", self.what),
        }
    }

    fn observe_non_ip_fallback(&mut self, family_name: &'static str) -> anyhow::Result<()> {
        let AddressFamilyPass::Ipv6 {
            v4_fallback: Some(expected_v4),
        } = &self.pass
        else {
            anyhow::bail!(
                "{} dump returned unexpected {family_name} address record",
                self.what
            );
        };
        if expected_v4.is_empty() {
            anyhow::bail!(
                "{} dump returned unexpected {family_name} address record",
                self.what
            );
        }
        if self.saw_requested_family {
            anyhow::bail!(
                "{} dump mixed {family_name} fallback and AF_INET6 records",
                self.what
            );
        }
        // On IPv4-only Linux hosts with `CONFIG_MCTP=y` or `CONFIG_PHONET=y`,
        // `PF_UNSPEC` `rtnl_dump_all` emits non-IP `RTM_NEWADDR` records alongside
        // `inet_dump_ifaddr`. Track them here and still require the complete
        // matching IPv4 inventory before accepting.
        self.saw_non_ip_fallback.get_or_insert(family_name);
        Ok(())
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
        if self.v4_fallback.is_some() || self.saw_non_ip_fallback.is_some() {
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
        if let Some(family_name) = self.saw_non_ip_fallback
            && self.v4_fallback.is_none()
        {
            anyhow::bail!(
                "{} dump returned {family_name} without matching IPv4 fallback inventory",
                self.what
            );
        }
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

async fn dump_with_timeout<S, F>(timeout: Duration, open_socket: F) -> anyhow::Result<Dump>
where
    S: AsyncSocket,
    F: FnOnce() -> io::Result<S>,
{
    let started = Instant::now();
    let dump = tokio::time::timeout(timeout, async move {
        let socket = open_socket()?;
        dump_on_socket(socket).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("interface dump timed out"))??;
    // `tokio::time::timeout` polls the inner future before checking its timer, so a blocked RTNL
    // syscall that outlasted `timeout` and returned `Ok(dump)` on that poll could still win the
    // race. Reject any dump whose monotonic elapsed duration exceeded `timeout`.
    if started.elapsed() > timeout {
        anyhow::bail!("interface dump exceeded deadline");
    }
    Ok(dump)
}

async fn dump_kernel() -> anyhow::Result<Dump> {
    dump_with_timeout(DUMP_TIMEOUT, || StrictSocket::new(NETLINK_ROUTE)).await
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn the_inventory_is_sorted_bounded_and_carries_each_links_addresses() {
        let links = [link(3, "br0"), link(1, "lo"), link(2, "eth0")];
        let addrs: Vec<(IpAddr, u8, u32)> = vec![
            ("fd00::1".parse().unwrap(), 64, 3),
            ("192.168.1.1".parse().unwrap(), 24, 3),
            ("192.168.1.1".parse().unwrap(), 24, 3),
            ("127.0.0.1".parse().unwrap(), 8, 1),
            ("10.0.0.1".parse().unwrap(), 30, 9),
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
        // The whole report is bounded too: a hello stays far below core's message limit.
        let addrs: Vec<(IpAddr, u8, u32)> = (0..300u32)
            .flat_map(|l| {
                (0..16u32).map(move |i| (IpAddr::V6((u128::MAX - u128::from(l * 16 + i)).into()), 128, l))
            })
            .collect();
        let (items, truncated) = inventory(&many, &addrs);
        assert!(truncated);
        assert_eq!(
            items.iter().map(|i| i.addresses.len()).sum::<usize>(),
            MAX_REPORT_ADDRESSES
        );
        let report = InterfaceReport {
            since: Timestamp::now(),
            available: true,
            items,
            truncated,
        };
        let bytes = serde_json::to_vec(&report).unwrap().len();
        assert!(bytes < 64 << 10, "{bytes} bytes");
    }

    #[test]
    fn only_a_change_replaces_the_report() {
        let i = Interfaces::new();
        assert!(i.report().is_none());
        assert_eq!(i.generation(), 0);
        let inv = inventory(&[link(1, "lo")], &[]);
        i.set_inventory(Some(inv.clone()));
        let first = i.report().unwrap();
        assert!(first.available);
        assert_eq!(i.generation(), 1);
        // The same read again: nothing changes, `since` stays.
        i.set_inventory(Some(inv.clone()));
        assert_eq!(i.generation(), 1);
        assert_eq!(i.report().unwrap(), first);
        // A failed read keeps the items, marked unavailable, once.
        i.set_inventory(None);
        i.set_inventory(None);
        assert_eq!(i.generation(), 2);
        let r = i.report().unwrap();
        assert!(!r.available);
        assert_eq!(r.items, first.items);
        // Readable again, and changed.
        i.set_inventory(Some(inventory(&[link(1, "lo"), link(2, "eth0")], &[])));
        assert_eq!(i.generation(), 3);
        assert!(i.report().unwrap().available);
        // Never readable: an empty, unavailable report.
        let j = Interfaces::new();
        j.set_inventory(None);
        let r = j.report().unwrap();
        assert!(!r.available && r.items.is_empty());
    }

    fn addr_msg(index: u32, prefix_len: u8, attributes: Vec<AddressAttribute>) -> AddressMessage {
        let mut msg = AddressMessage::default();
        msg.header.index = index;
        msg.header.prefix_len = prefix_len;
        for attr in &attributes {
            match attr {
                AddressAttribute::Address(IpAddr::V4(_)) | AddressAttribute::Local(IpAddr::V4(_)) => {
                    msg.header.family = netlink_packet_route::AddressFamily::Inet;
                    break;
                }
                AddressAttribute::Address(IpAddr::V6(_)) | AddressAttribute::Local(IpAddr::V6(_)) => {
                    msg.header.family = netlink_packet_route::AddressFamily::Inet6;
                    break;
                }
                _ => {}
            }
        }
        msg.attributes = attributes;
        msg
    }

    fn dump_for(links: Vec<Link>, addrs: Vec<(IpAddr, u8, u32)>) -> Dump {
        let mut table = Table::default();
        for l in &links {
            table.names.insert(l.index, l.name.as_str().into());
        }
        for &(ip, prefix_len, index) in &addrs {
            table.addrs.insert(ip.to_canonical(), index);
            if let Ok(n) = ipnet::IpNet::new(ip.to_canonical(), prefix_len) {
                table.nets.push((n.trunc(), index));
            }
        }
        Dump {
            table,
            links,
            addrs,
            report_truncated: false,
            local_addrs_truncated: false,
        }
    }

    #[test]
    fn point_to_point_prefers_local_attribute_and_excludes_peer() {
        use crate::dns::listeners::source::{BadSource, check as check_source};

        let links = [link(2, "br0"), link(4, "ppp0"), link(5, "tun0")];
        let mut t = Table::default();
        for l in &links {
            t.names.insert(l.index, l.name.as_str().into());
        }
        let mut held = Vec::new();

        let ppp_local: IpAddr = "10.0.0.1".parse().unwrap();
        let ppp_peer: IpAddr = "10.0.0.2".parse().unwrap();
        // Peer in a different, wider prefix than the local endpoint.
        let tun_local4: IpAddr = "10.1.0.1".parse().unwrap();
        let tun_peer4: IpAddr = "198.51.100.2".parse().unwrap();
        let tun_local6: IpAddr = "fd00:1::1".parse().unwrap();
        let tun_peer6: IpAddr = "fd00:2::2".parse().unwrap();
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();

        let messages = [
            // Linux IPv4 point-to-point emits IFA_ADDRESS (peer) alongside IFA_LOCAL (local).
            addr_msg(
                4,
                32,
                vec![
                    AddressAttribute::Address(ppp_peer),
                    AddressAttribute::Local(ppp_local),
                ],
            ),
            // Reverse attribute order: IFA_LOCAL before IFA_ADDRESS, peer in a different /24.
            addr_msg(
                5,
                24,
                vec![
                    AddressAttribute::Local(tun_local4),
                    AddressAttribute::Address(tun_peer4),
                ],
            ),
            // IPv6 point-to-point with both IFA_LOCAL and peer IFA_ADDRESS in a different /64.
            addr_msg(
                5,
                64,
                vec![
                    AddressAttribute::Address(tun_peer6),
                    AddressAttribute::Local(tun_local6),
                ],
            ),
            // Broadcast IPv4 carries identical IFA_ADDRESS and IFA_LOCAL: record once.
            addr_msg(
                2,
                24,
                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
            ),
            // Normal IPv6 carries only IFA_ADDRESS.
            addr_msg(2, 64, vec![AddressAttribute::Address(lan6)]),
        ];
        let mut collector = AddrCollector {
            table: &mut t,
            held: &mut held,
            seen_held: HashSet::new(),
            seen_nets: HashSet::new(),
            report_truncated: false,
            local_addrs_truncated: false,
        };
        for msg in &messages {
            collector.record(msg, msg.header.family).unwrap();
        }
        // Endpoint-less ordinary address records fail closed rather than being ignored.
        let mut metadata_only = addr_msg(2, 24, vec![AddressAttribute::Label("br0".into())]);
        metadata_only.header.family = AddressFamily::Inet;
        assert!(
            collector.record(&metadata_only, AddressFamily::Inet).is_err(),
            "endpoint-less ordinary IPv4 address message must fail closed"
        );
        assert!(!collector.report_truncated);
        assert!(!collector.local_addrs_truncated);

        // Each address message contributes one inventory entry and one client network.
        assert_eq!(t.nets.len(), 5);
        assert_eq!(held.len(), 5);

        // Local point-to-point endpoints are reported as host addresses (/32, /128); peers are
        // excluded and no local subnet is invented from the peer's prefix length.
        let (items, truncated) = inventory(&links, &held);
        assert!(!truncated);
        let addrs_of = |name: &str| items.iter().find(|i| i.name == name).unwrap().addresses.clone();
        assert_eq!(addrs_of("br0"), ["192.168.1.1/24", "fd00::1/64"]);
        assert_eq!(addrs_of("ppp0"), ["10.0.0.1/32"]);
        assert_eq!(addrs_of("tun0"), ["10.1.0.1/32", "fd00:1::1/128"]);

        let ifs = Interfaces::new();
        ifs.set(t);
        for (ip, name) in [
            (ppp_local, "ppp0"),
            (tun_local4, "tun0"),
            (tun_local6, "tun0"),
            (lan4, "br0"),
            (lan6, "br0"),
        ] {
            assert!(ifs.is_local(ip), "local {ip}");
            assert_eq!(ifs.interface_of(ip).as_deref(), Some(name), "local {ip}");
            assert!(
                !crate::bypass::allowable_ip(ip, &ifs),
                "local {ip} is not bypassable"
            );
        }
        for peer in [ppp_peer, tun_peer4, tun_peer6] {
            assert!(!ifs.is_local(peer), "peer {peer} must not be local");
            assert_eq!(
                ifs.interface_of(peer),
                None,
                "peer {peer} must not map to a local interface"
            );
            assert!(
                crate::bypass::allowable_ip(peer, &ifs),
                "peer {peer} must remain allowable"
            );
        }

        // Client networks come from peer IFA_ADDRESS/prefix without inventing a local subnet.
        assert_eq!(ifs.interface_for_client(ppp_peer).as_deref(), Some("ppp0"));
        assert_eq!(ifs.interface_for_client("10.0.0.3".parse().unwrap()), None);
        assert_eq!(ifs.interface_for_client(tun_peer4).as_deref(), Some("tun0"));
        assert_eq!(
            ifs.interface_for_client("198.51.100.50".parse().unwrap())
                .as_deref(),
            Some("tun0")
        );
        assert_eq!(
            ifs.interface_for_client("10.1.0.50".parse().unwrap()),
            None,
            "no local 10.1.0.0/24 subnet invented from peer prefix"
        );
        assert_eq!(ifs.interface_for_client(tun_peer6).as_deref(), Some("tun0"));
        assert_eq!(
            ifs.interface_for_client("fd00:2::99".parse().unwrap()).as_deref(),
            Some("tun0")
        );
        assert_eq!(
            ifs.interface_for_client("fd00:1::99".parse().unwrap()),
            None,
            "no local fd00:1::/64 subnet invented from peer prefix"
        );
        assert_eq!(
            ifs.interface_for_client("192.168.1.20".parse().unwrap())
                .as_deref(),
            Some("br0")
        );

        // No directed broadcast is invented for the local endpoint's non-existent /24.
        assert!(!ifs.is_local_broadcast(Ipv4Addr::new(10, 1, 0, 255)));
        assert_eq!(check_source("10.1.0.255:53000".parse().unwrap(), &ifs), Ok(()));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(198, 51, 100, 255)));
        assert_eq!(
            check_source("198.51.100.255:53000".parse().unwrap(), &ifs),
            Err(BadSource::Broadcast)
        );
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
    }

    #[tokio::test]
    async fn failed_refresh_invalidates_enforcement_table_and_recovers() {
        use crate::dns::listeners::source::{BadSource, check as check_source};

        let ifs = Interfaces::with_manual_clock();
        let results = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            Ok(dump_for(
                vec![link(2, "br0"), link(3, "wg0")],
                vec![
                    ("192.168.1.1".parse().unwrap(), 24, 2),
                    ("10.10.0.1".parse().unwrap(), 24, 3),
                ],
            )),
            Err(anyhow::anyhow!("rtnetlink unavailable")),
            Ok(dump_for(
                vec![link(2, "wan0"), link(5, "br0")],
                vec![
                    ("203.0.113.1".parse().unwrap(), 24, 2),
                    ("192.168.2.1".parse().unwrap(), 24, 5),
                ],
            )),
        ])));
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let q = Arc::clone(&results);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let next = q
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Err(anyhow::anyhow!("exhausted")));
                async move { next }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        let old_own: IpAddr = "192.168.1.1".parse().unwrap();
        let new_own: IpAddr = "192.168.2.1".parse().unwrap();
        let client_old: IpAddr = "192.168.1.20".parse().unwrap();
        let client_new: IpAddr = "192.168.2.20".parse().unwrap();

        // Initial refresh succeeds.
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(old_own).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_for_client(client_old).as_deref(), Some("br0"));
        assert!(ifs.is_local(old_own));
        assert!(!crate::bypass::allowable_ip(old_own, &ifs));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        let first_report = ifs.report().unwrap();
        assert!(first_report.available);
        assert_eq!(ifs.generation(), 1);

        // Next periodic refresh fails: restricted-listener mappings fail closed and the inventory
        // is marked unavailable, while last-known own IPs, directed broadcasts, and baseline
        // client-interface classification are preserved (and unknown clients stay `None`).
        ifs.clock.advance(REFRESH);
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.interface_of(old_own), None);
        assert_eq!(ifs.interface_for_client(client_old).as_deref(), Some("br0"));
        assert_eq!(
            ifs.interface_for_client("10.10.0.20".parse().unwrap()).as_deref(),
            Some("wg0")
        );
        assert_eq!(ifs.interface_for_client("10.9.9.9".parse().unwrap()), None);
        assert!(ifs.is_local(old_own));
        assert!(ifs.is_local("10.10.0.1".parse().unwrap()));
        assert!(ifs.is_local("127.0.0.1".parse().unwrap()));
        assert!(!crate::bypass::allowable_ip(old_own, &ifs));
        assert_eq!(ifs.local_membership(client_old), LocalMembership::Uncertain);
        assert_eq!(ifs.local_membership(new_own), LocalMembership::Uncertain);
        assert!(!crate::bypass::allowable_ip(client_old, &ifs));
        assert!(!crate::bypass::allowable_ip(new_own, &ifs));
        assert!(crate::bypass::firewall_target_ip(client_old, &ifs));
        assert!(!crate::bypass::firewall_target_ip(old_own, &ifs));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(10, 10, 0, 255)));
        assert_eq!(
            check_source("192.168.1.255:53000".parse().unwrap(), &ifs),
            Err(BadSource::Broadcast)
        );
        let failed_report = ifs.report().unwrap();
        assert!(!failed_report.available);
        assert_eq!(failed_report.items, first_report.items);
        assert_eq!(ifs.generation(), 2);

        // After the on-demand cooldown, a lookup miss triggers recovery with updated mappings and
        // replaces the last-known local/broadcast exclusions with the fresh read.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("wan0"));
        assert_eq!(ifs.name_of(5).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(old_own), None);
        assert_eq!(ifs.interface_of(new_own).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_for_client(client_old), None);
        assert_eq!(ifs.interface_for_client(client_new).as_deref(), Some("br0"));
        assert!(!ifs.is_local(old_own));
        assert!(crate::bypass::allowable_ip(old_own, &ifs));
        assert!(ifs.is_local(new_own));
        assert!(!crate::bypass::allowable_ip(new_own, &ifs));
        assert!(!ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(check_source("192.168.1.255:53000".parse().unwrap(), &ifs), Ok(()));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 2, 255)));
        assert_eq!(
            check_source("192.168.2.255:53000".parse().unwrap(), &ifs),
            Err(BadSource::Broadcast)
        );
        assert!(ifs.report().unwrap().available);
        assert_eq!(ifs.generation(), 3);

        task.abort();
    }

    #[tokio::test]
    async fn failed_on_demand_refreshes_are_rate_limited_and_keep_usable_data_age_independent() {
        let ifs = Interfaces::with_manual_clock();
        let attempts = Arc::new(AtomicU64::new(0));
        let results = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            Ok(dump_for(
                vec![link(2, "br0")],
                vec![("192.168.1.1".parse().unwrap(), 24, 2)],
            )),
            Err(anyhow::anyhow!("dump failed 1")),
            Err(anyhow::anyhow!("dump failed 2")),
            Ok(dump_for(
                vec![link(2, "br0")],
                vec![("192.168.1.1".parse().unwrap(), 24, 2)],
            )),
        ])));
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let a = Arc::clone(&attempts);
        let q = Arc::clone(&results);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                a.fetch_add(1, Relaxed);
                let next = q
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Err(anyhow::anyhow!("exhausted")));
                async move { next }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // t = 0: initial read succeeds.
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 1);
        assert!(ifs.available());
        assert_eq!(ifs.last_attempt_age(), Some(Duration::ZERO));
        assert_eq!(ifs.last_success_age(), Some(Duration::ZERO));

        // Misses before MIN_ON_DEMAND do not wake the refresh loop.
        ifs.clock.advance(Duration::from_millis(1999));
        assert_eq!(ifs.name_of(99), None);
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Relaxed), 1);
        assert!(done_rx.try_recv().is_err());

        // t = 2s: miss triggers an on-demand refresh, which fails.
        ifs.clock.advance(Duration::from_millis(1));
        assert_eq!(ifs.name_of(99), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 2);
        assert!(!ifs.available());
        assert_eq!(ifs.last_attempt_age(), Some(Duration::ZERO));
        assert_eq!(ifs.last_success_age(), Some(Duration::from_secs(2)));

        // Repeated misses after the failed attempt are rate-limited for MIN_ON_DEMAND.
        for step in [0, 500, 1499] {
            if step > 0 {
                ifs.clock.advance(Duration::from_millis(step));
            }
            for _ in 0..10 {
                assert_eq!(ifs.name_of(2), None);
                assert_eq!(ifs.interface_of("192.168.1.1".parse().unwrap()), None);
            }
            tokio::task::yield_now().await;
            assert_eq!(attempts.load(Relaxed), 2);
            assert!(done_rx.try_recv().is_err());
        }
        assert_eq!(ifs.last_attempt_age(), Some(Duration::from_millis(1999)));
        assert_eq!(ifs.last_success_age(), Some(Duration::from_millis(3999)));

        // t = 4s: another miss triggers a second failing attempt; usable-data age stays anchored at t = 0.
        ifs.clock.advance(Duration::from_millis(1));
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 3);
        assert!(!ifs.available());
        assert_eq!(ifs.last_attempt_age(), Some(Duration::ZERO));
        assert_eq!(ifs.last_success_age(), Some(Duration::from_secs(4)));

        // Still rate-limited after the second failure.
        ifs.clock.advance(Duration::from_secs(1));
        assert_eq!(ifs.name_of(2), None);
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Relaxed), 3);
        assert!(done_rx.try_recv().is_err());
        assert_eq!(ifs.last_attempt_age(), Some(Duration::from_secs(1)));
        assert_eq!(ifs.last_success_age(), Some(Duration::from_secs(5)));

        // t = 6s: miss triggers a successful refresh; both timestamps reset.
        ifs.clock.advance(Duration::from_secs(1));
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 4);
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.last_attempt_age(), Some(Duration::ZERO));
        assert_eq!(ifs.last_success_age(), Some(Duration::ZERO));

        task.abort();
    }

    #[tokio::test]
    async fn lookup_misses_during_slow_failed_refresh_do_not_trigger_immediate_retry() {
        let ifs = Interfaces::with_manual_clock();
        // A miss before the refresh loop starts stores a pending notify permit; the loop must
        // discard it after completing the first attempt rather than immediately retrying.
        assert_eq!(ifs.name_of(2), None);

        let attempts = Arc::new(AtomicU64::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();

        let a = Arc::clone(&attempts);
        let st = Arc::clone(&started);
        let rel = Arc::clone(&release);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let n = a.fetch_add(1, Relaxed);
                let st = Arc::clone(&st);
                let rel = Arc::clone(&rel);
                async move {
                    if n == 0 {
                        st.notify_one();
                        rel.notified().await;
                    }
                    Err(anyhow::anyhow!("dump timed out"))
                }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // t = 0: slow first attempt is actively in flight.
        started.notified().await;
        assert_eq!(attempts.load(Relaxed), 1);

        // Lookup misses arrive while the slow attempt is in flight past MIN_ON_DEMAND.
        ifs.clock.advance(Duration::from_millis(2500));
        for _ in 0..10 {
            assert_eq!(ifs.name_of(2), None);
            assert!(!ifs.ask_refresh());
        }
        assert_eq!(attempts.load(Relaxed), 1);

        // t = 3s: first attempt fails. Neither the pre-start permit nor in-flight misses retry.
        ifs.clock.advance(Duration::from_millis(500));
        release.notify_one();
        done_rx.recv().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Relaxed), 1);
        assert!(done_rx.try_recv().is_err());
        assert!(!ifs.available());
        assert_eq!(ifs.last_success_age(), None);
        assert_eq!(ifs.last_attempt_age(), Some(Duration::ZERO));

        // Cooldown is measured from completion (t = 3s), not start (t = 0s).
        ifs.clock.advance(Duration::from_millis(1999));
        assert_eq!(ifs.name_of(2), None);
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Relaxed), 1);
        assert!(done_rx.try_recv().is_err());

        // t = 5s: 2s after completion, a lookup miss triggers the retry.
        ifs.clock.advance(Duration::from_millis(1));
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 2);
        assert_eq!(ifs.last_success_age(), None);

        task.abort();
    }

    fn link_nlmsg(index: u32, name: &str, flags: u16) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut msg = LinkMessage::default();
        msg.header.index = index;
        msg.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        msg.header.link_layer_type = LinkLayerType::Ether;
        msg.attributes.push(LinkAttribute::IfName(name.into()));
        let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewLink(msg));
        nl.header.flags = flags;
        nl
    }

    fn addr_nlmsg(
        index: u32,
        prefix_len: u8,
        attrs: Vec<AddressAttribute>,
        flags: u16,
    ) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(addr_msg(
            index, prefix_len, attrs,
        )));
        nl.header.flags = flags;
        nl
    }

    fn done_nlmsg(code: i32, flags: u16) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut done = rtnetlink::packet_core::DoneMessage::default();
        done.code = code;
        let mut nl = NetlinkMessage::new(
            rtnetlink::packet_core::NetlinkHeader::default(),
            NetlinkPayload::Done(done),
        );
        nl.header.flags = flags;
        nl
    }

    fn error_nlmsg(errno: i32) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut err = rtnetlink::packet_core::ErrorMessage::default();
        err.code = std::num::NonZeroI32::new(errno);
        NetlinkMessage::new(
            rtnetlink::packet_core::NetlinkHeader::default(),
            NetlinkPayload::Error(err),
        )
    }

    fn overrun_nlmsg() -> NetlinkMessage<RouteNetlinkMessage> {
        NetlinkMessage::new(
            rtnetlink::packet_core::NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        )
    }

    fn to_dump_nlmsg(msg: NetlinkMessage<RouteNetlinkMessage>) -> NetlinkMessage<DumpRouteMessage> {
        let payload = match msg.payload {
            NetlinkPayload::InnerMessage(inner) => {
                NetlinkPayload::InnerMessage(DumpRouteMessage::Route(inner))
            }
            NetlinkPayload::Done(done) => NetlinkPayload::Done(done),
            NetlinkPayload::Error(err) => NetlinkPayload::Error(err),
            NetlinkPayload::Overrun(bytes) => NetlinkPayload::Overrun(bytes),
            NetlinkPayload::Noop => NetlinkPayload::Noop,
            _ => unreachable!("unexpected test netlink payload"),
        };
        NetlinkMessage::new(msg.header, payload)
    }

    async fn collect_dump_streams(
        links: Vec<NetlinkMessage<RouteNetlinkMessage>>,
        addrs: Vec<NetlinkMessage<RouteNetlinkMessage>>,
    ) -> anyhow::Result<Dump> {
        let mut t = Table::default();
        let mut found = Vec::new();
        let mut held = Vec::new();
        let mut unsolicited = futures_util::stream::pending();
        let links_truncated = collect_links(
            futures_util::stream::iter(links.into_iter().map(to_dump_nlmsg)),
            &mut unsolicited,
            &mut t,
            &mut found,
        )
        .await?;
        let mut collector = AddrCollector {
            table: &mut t,
            held: &mut held,
            seen_held: HashSet::new(),
            seen_nets: HashSet::new(),
            report_truncated: false,
            local_addrs_truncated: false,
        };
        let mut v4_evidence = V4Evidence::default();
        let v4_req = address_dump_request(AddressFamily::Inet);
        collect_address_family(
            futures_util::stream::iter(addrs.into_iter().map(to_dump_nlmsg)),
            &mut unsolicited,
            &v4_req,
            AddressFamilyPass::Ipv4(&mut v4_evidence),
            &mut collector,
        )
        .await?;
        let (addrs_report_truncated, local_addrs_truncated) =
            (collector.report_truncated, collector.local_addrs_truncated);
        Ok(Dump {
            table: t,
            links: found,
            addrs: held,
            report_truncated: links_truncated || addrs_report_truncated,
            local_addrs_truncated,
        })
    }

    async fn collect_dual_dump_streams(
        links: Vec<NetlinkMessage<RouteNetlinkMessage>>,
        v4_addrs: Vec<NetlinkMessage<RouteNetlinkMessage>>,
        v6_addrs: Vec<NetlinkMessage<RouteNetlinkMessage>>,
    ) -> anyhow::Result<Dump> {
        let mut t = Table::default();
        let mut found = Vec::new();
        let mut held = Vec::new();
        let mut unsolicited = futures_util::stream::pending();
        let links_truncated = collect_links(
            futures_util::stream::iter(links.into_iter().map(to_dump_nlmsg)),
            &mut unsolicited,
            &mut t,
            &mut found,
        )
        .await?;
        let mut collector = AddrCollector {
            table: &mut t,
            held: &mut held,
            seen_held: HashSet::new(),
            seen_nets: HashSet::new(),
            report_truncated: false,
            local_addrs_truncated: false,
        };
        let mut v4_evidence = V4Evidence::default();
        let v4_req = address_dump_request(AddressFamily::Inet);
        let v4_completed = matches!(
            collect_address_family(
                futures_util::stream::iter(v4_addrs.into_iter().map(to_dump_nlmsg)),
                &mut unsolicited,
                &v4_req,
                AddressFamilyPass::Ipv4(&mut v4_evidence),
                &mut collector,
            )
            .await?,
            DumpOutcome::Completed
        );
        let v6_req = address_dump_request(AddressFamily::Inet6);
        collect_address_family(
            futures_util::stream::iter(v6_addrs.into_iter().map(to_dump_nlmsg)),
            &mut unsolicited,
            &v6_req,
            AddressFamilyPass::Ipv6 {
                v4_fallback: v4_completed.then_some(&v4_evidence),
            },
            &mut collector,
        )
        .await?;
        let (addrs_report_truncated, local_addrs_truncated) =
            (collector.report_truncated, collector.local_addrs_truncated);
        Ok(Dump {
            table: t,
            links: found,
            addrs: held,
            report_truncated: links_truncated || addrs_report_truncated,
            local_addrs_truncated,
        })
    }

    #[tokio::test]
    async fn dump_completion_checks_extended_ack_framing() {
        for (flags, tail, valid) in [
            (0, vec![], true),
            (NLM_F_ACK_TLVS, vec![4, 0, 1, 0], true),
            (0, vec![4, 0, 1, 0], false),
            (NLM_F_ACK_TLVS, vec![1], false),
        ] {
            let mut terminal = done_nlmsg(0, flags);
            let NetlinkPayload::Done(done) = &mut terminal.payload else {
                unreachable!()
            };
            done.extended_ack = tail;
            let dump = collect_dump_streams(vec![terminal], vec![done_nlmsg(0, 0)]).await;
            assert_eq!(dump.is_ok(), valid);
        }
    }

    #[tokio::test]
    async fn incomplete_or_interrupted_netlink_dumps_are_refused_and_keep_restricted_listeners_closed() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let mon4: IpAddr = "192.168.2.1".parse().unwrap();
        let new4: IpAddr = "192.168.5.1".parse().unwrap();
        let clean_links = || {
            vec![
                link_nlmsg(2, "br0", NLM_F_MULTIPART),
                link_nlmsg(3, "br1", NLM_F_MULTIPART),
                done_nlmsg(0, NLM_F_MULTIPART),
            ]
        };
        let clean_addrs = || {
            vec![
                addr_nlmsg(
                    2,
                    24,
                    vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                    NLM_F_MULTIPART,
                ),
                addr_nlmsg(
                    3,
                    24,
                    vec![AddressAttribute::Address(mon4), AddressAttribute::Local(mon4)],
                    NLM_F_MULTIPART,
                ),
                done_nlmsg(0, NLM_F_MULTIPART),
            ]
        };

        // Direct refusal checks on all incomplete / interrupted link & address dump failure modes.
        assert!(collect_dump_streams(clean_links(), clean_addrs()).await.is_ok());

        let bad_cases: Vec<(&str, Vec<_>, Vec<_>)> = vec![
            (
                "named link with interface index zero",
                vec![
                    link_nlmsg(0, "br0", NLM_F_MULTIPART),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
                clean_addrs(),
            ),
            (
                "link without IFLA_IFNAME",
                vec![
                    {
                        let mut link = LinkMessage::default();
                        link.header.index = 3;
                        let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewLink(link));
                        nl.header.flags = NLM_F_MULTIPART;
                        nl
                    },
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
                clean_addrs(),
            ),
            (
                "NLM_F_DUMP_INTR on NewLink",
                vec![
                    link_nlmsg(2, "br0", NLM_F_MULTIPART | NLM_F_DUMP_INTR),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
                clean_addrs(),
            ),
            (
                "NLM_F_DUMP_INTR on link NLMSG_DONE",
                vec![
                    link_nlmsg(2, "br0", NLM_F_MULTIPART),
                    done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR),
                ],
                clean_addrs(),
            ),
            (
                "link dump EOF before NLMSG_DONE",
                vec![link_nlmsg(2, "br0", NLM_F_MULTIPART)],
                clean_addrs(),
            ),
            (
                "link NLMSG_DONE with non-zero error code",
                vec![
                    link_nlmsg(2, "br0", NLM_F_MULTIPART),
                    done_nlmsg(-12, NLM_F_MULTIPART),
                ],
                clean_addrs(),
            ),
            (
                "NLM_F_DUMP_INTR on NewAddress",
                clean_links(),
                vec![
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART | NLM_F_DUMP_INTR,
                    ),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
            ),
            (
                "NLM_F_DUMP_INTR on address NLMSG_DONE",
                clean_links(),
                vec![
                    addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                    done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR),
                ],
            ),
            (
                "address dump EOF before NLMSG_DONE",
                clean_links(),
                vec![addr_nlmsg(
                    2,
                    24,
                    vec![AddressAttribute::Local(lan4)],
                    NLM_F_MULTIPART,
                )],
            ),
            (
                "address NLMSG_DONE with non-zero error code",
                clean_links(),
                vec![
                    addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                    done_nlmsg(-1, NLM_F_MULTIPART),
                ],
            ),
            (
                "NLMSG_ERROR during link dump",
                vec![error_nlmsg(-13)],
                clean_addrs(),
            ),
            (
                "NLMSG_OVERRUN during address dump",
                clean_links(),
                vec![overrun_nlmsg()],
            ),
        ];
        for (label, links, addrs) in bad_cases {
            assert!(
                collect_dump_streams(links, addrs).await.is_err(),
                "must refuse: {label}"
            );
        }

        // End-to-end refresh loop: clean -> interrupted link DONE -> interrupted addr data -> clean recovery.
        let ifs = Interfaces::with_manual_clock();
        let rounds = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            (clean_links(), clean_addrs()),
            (
                // Interrupted link DONE carrying only partial renamed link: must be refused whole.
                vec![
                    link_nlmsg(9, "partial0", NLM_F_MULTIPART),
                    done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR),
                ],
                clean_addrs(),
            ),
            (
                // Clean links, but address data carries NLM_F_DUMP_INTR: must be refused whole.
                vec![
                    link_nlmsg(9, "partial0", NLM_F_MULTIPART),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
                vec![
                    addr_nlmsg(
                        9,
                        24,
                        vec![AddressAttribute::Local(new4)],
                        NLM_F_MULTIPART | NLM_F_DUMP_INTR,
                    ),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
            ),
            (
                vec![
                    link_nlmsg(2, "wan0", NLM_F_MULTIPART),
                    link_nlmsg(5, "br0", NLM_F_MULTIPART),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
                vec![
                    addr_nlmsg(
                        5,
                        24,
                        vec![AddressAttribute::Address(new4), AddressAttribute::Local(new4)],
                        NLM_F_MULTIPART,
                    ),
                    done_nlmsg(0, NLM_F_MULTIPART),
                ],
            ),
        ])));
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let q = Arc::clone(&rounds);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let next = q.lock().unwrap().pop_front();
                async move {
                    let (links, addrs) = next.ok_or_else(|| anyhow::anyhow!("exhausted"))?;
                    collect_dump_streams(links, addrs).await
                }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // Round 1: clean complete dump.
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(lan4).as_deref(), Some("br0"));

        // Round 2: interrupted link DONE fails refresh, keeps restricted closed, retains prior
        // exclusions & baseline client classification, and never installs `partial0`.
        ifs.clock.advance(REFRESH);
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.name_of(9), None);
        assert_eq!(ifs.interface_of(lan4), None);
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(
            ifs.interface_for_client("192.168.2.10".parse().unwrap())
                .as_deref(),
            Some("br1")
        );
        assert!(!ifs.report().unwrap().available);

        // Round 3: after cooldown, interrupted address data also keeps restricted closed and
        // preserves round 1's retained exclusions without installing `new4`.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(5), None);
        assert!(ifs.is_local(lan4));
        assert!(!ifs.is_local(new4));
        assert_eq!(ifs.last_success_age(), Some(REFRESH + MIN_ON_DEMAND));

        // Round 4: after cooldown, clean complete dump recovers with new mappings & exclusions.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(5), None);
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("wan0"));
        assert_eq!(ifs.name_of(5).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(new4).as_deref(), Some("br0"));
        assert!(!ifs.is_local(lan4));
        assert!(ifs.is_local(new4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 5, 255)));
        assert!(!ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(ifs.report().unwrap().available);

        task.abort();
    }

    fn encode_nlmsg(msg: NetlinkMessage<RouteNetlinkMessage>, seq: u32) -> Vec<u8> {
        serialize_nlmsg(msg, seq)
    }

    fn concat_aligned(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            out.extend_from_slice(frame);
            if idx + 1 < frames.len() {
                let aligned = align4(frame.len()).unwrap();
                out.resize(out.len() + (aligned - frame.len()), 0);
            }
        }
        out
    }

    /// Synthesizes a framed netlink message whose header is valid (`nlmsg_len` matches the slice)
    /// but whose route payload is too short to deserialize (`RTM_NEWLINK` = 16, `RTM_NEWADDR` = 20).
    fn corrupt_route_frame(message_type: u16, seq: u32, payload_len: usize) -> Vec<u8> {
        let total = 16 + payload_len;
        let mut raw = vec![0u8; total];
        let mut nb = NetlinkBuffer::new(&mut raw);
        nb.set_length(u32::try_from(total).unwrap());
        nb.set_message_type(message_type);
        nb.set_flags(rtnetlink::packet_core::NLM_F_MULTIPART);
        nb.set_sequence_number(seq);
        nb.set_port_number(0);
        raw
    }

    enum FakeRecv {
        Datagram(Vec<u8>),
        Enobufs,
        IoError(io::ErrorKind),
        Yield,
    }

    type ExchangeFn = Box<dyn FnOnce(u32) -> Vec<FakeRecv> + Send>;

    struct FakeSocketState {
        exchanges: std::collections::VecDeque<ExchangeFn>,
        ready_recvs: std::collections::VecDeque<FakeRecv>,
        recv_waker: Option<std::task::Waker>,
    }

    #[derive(Clone, Default)]
    struct FakeSocketProbe {
        sent: Arc<std::sync::Mutex<Vec<RouteNetlinkMessage>>>,
        max_chunk_seen: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    /// In-memory synthetic [`AsyncSocket`] mimicking `TokioSocket::poll_recv_from` (copying at
    /// most `buf.chunk_mut().len()` bytes) so `BoundedSocket<FakeNetlinkSocket>` exercises the
    /// real production receive wrapper, `NetlinkFramed`, `StrictNetlinkCodec`, and unsolicited
    /// channel below decoded messages.
    struct FakeNetlinkSocket {
        state: std::sync::Mutex<FakeSocketState>,
        probe: FakeSocketProbe,
        live: Option<Arc<std::sync::atomic::AtomicUsize>>,
    }

    impl Drop for FakeNetlinkSocket {
        fn drop(&mut self) {
            self.probe.dropped.store(true, Release);
            if let Some(live) = &self.live {
                live.fetch_sub(1, Release);
            }
        }
    }

    impl FakeNetlinkSocket {
        fn raw(ready: Vec<FakeRecv>) -> (Self, FakeSocketProbe) {
            let probe = FakeSocketProbe::default();
            let sock = Self {
                state: std::sync::Mutex::new(FakeSocketState {
                    exchanges: std::collections::VecDeque::new(),
                    ready_recvs: ready.into(),
                    recv_waker: None,
                }),
                probe: probe.clone(),
                live: None,
            };
            (sock, probe)
        }

        fn scripted_exchanges_with_probe(
            exchanges: Vec<ExchangeFn>,
            live: Option<Arc<std::sync::atomic::AtomicUsize>>,
        ) -> (BoundedSocket<Self>, FakeSocketProbe) {
            if let Some(live) = &live {
                live.fetch_add(1, Release);
            }
            let probe = FakeSocketProbe::default();
            let sock = Self {
                state: std::sync::Mutex::new(FakeSocketState {
                    exchanges: exchanges.into(),
                    ready_recvs: std::collections::VecDeque::new(),
                    recv_waker: None,
                }),
                probe: probe.clone(),
                live,
            };
            (BoundedSocket::with_limit(sock, MAX_DATAGRAM_BYTES), probe)
        }

        fn scripted_with_probe(
            links: impl FnOnce(u32) -> Vec<FakeRecv> + Send + 'static,
            v4: impl FnOnce(u32) -> Vec<FakeRecv> + Send + 'static,
            v6: impl FnOnce(u32) -> Vec<FakeRecv> + Send + 'static,
        ) -> (BoundedSocket<Self>, FakeSocketProbe) {
            Self::scripted_exchanges_with_probe(
                vec![
                    Box::new(links) as ExchangeFn,
                    Box::new(v4) as ExchangeFn,
                    Box::new(v6) as ExchangeFn,
                ],
                None,
            )
        }

        fn scripted(
            links: impl FnOnce(u32) -> Vec<FakeRecv> + Send + 'static,
            v4: impl FnOnce(u32) -> Vec<FakeRecv> + Send + 'static,
            v6: impl FnOnce(u32) -> Vec<FakeRecv> + Send + 'static,
        ) -> BoundedSocket<Self> {
            Self::scripted_with_probe(links, v4, v6).0
        }
    }

    impl AsyncSocket for FakeNetlinkSocket {
        fn socket_ref(&self) -> &Socket {
            unreachable!("FakeNetlinkSocket does not wrap a kernel socket")
        }

        fn socket_mut(&mut self) -> &mut Socket {
            unreachable!("FakeNetlinkSocket does not wrap a kernel socket")
        }

        fn new(_protocol: isize) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FakeNetlinkSocket::new is unsupported",
            ))
        }

        fn poll_send(&self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_send_to(
            &self,
            _cx: &mut Context<'_>,
            buf: &[u8],
            _addr: &SocketAddr,
        ) -> Poll<io::Result<usize>> {
            let msg = match NetlinkMessage::<RouteNetlinkMessage>::deserialize(buf) {
                Ok(msg) => msg,
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, e.to_string())));
                }
            };
            let seq = msg.header.sequence_number;
            if let NetlinkPayload::InnerMessage(inner) = msg.payload {
                self.probe.sent.lock().unwrap().push(inner);
            }
            let mut st = self.state.lock().unwrap();
            if let Some(make) = st.exchanges.pop_front() {
                st.ready_recvs.extend(make(seq));
            }
            if let Some(w) = st.recv_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_recv<B>(&self, cx: &mut Context<'_>, buf: &mut B) -> Poll<io::Result<()>>
        where
            B: BufMut,
        {
            self.poll_recv_from(cx, buf).map_ok(|_| ())
        }

        fn poll_recv_from<B>(&self, cx: &mut Context<'_>, buf: &mut B) -> Poll<io::Result<SocketAddr>>
        where
            B: BufMut,
        {
            let mut st = self.state.lock().unwrap();
            let Some(item) = st.ready_recvs.pop_front() else {
                st.recv_waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            match item {
                FakeRecv::Datagram(bytes) => {
                    let cap = buf.chunk_mut().len();
                    self.probe.max_chunk_seen.fetch_max(cap, Relaxed);
                    // Mimic `recvfrom(..., 0)`: write at most `cap` bytes into the caller's slice.
                    let n = bytes.len().min(cap);
                    buf.put_slice(&bytes[..n]);
                    Poll::Ready(Ok(SocketAddr::new(0, 0)))
                }
                FakeRecv::Enobufs => Poll::Ready(Err(io::Error::from_raw_os_error(105))),
                FakeRecv::IoError(kind) => Poll::Ready(Err(io::Error::from(kind))),
                FakeRecv::Yield => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        fn poll_recv_from_full(&self, _cx: &mut Context<'_>) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FakeNetlinkSocket::poll_recv_from_full is unsupported",
            )))
        }
    }

    fn noop_nlmsg_with_flags(seq: u32, flags: u16) -> Vec<u8> {
        let mut nl = NetlinkMessage::<RouteNetlinkMessage>::new(
            rtnetlink::packet_core::NetlinkHeader::default(),
            NetlinkPayload::Noop,
        );
        nl.header.flags = flags;
        serialize_nlmsg(nl, seq)
    }

    fn noop_nlmsg(seq: u32) -> Vec<u8> {
        noop_nlmsg_with_flags(seq, 0)
    }

    fn encode_nla(kind: u16, value: &[u8]) -> Vec<u8> {
        use rtnetlink::packet_core::{DefaultNla, Emitable};

        let nla = DefaultNla::new(kind, value.to_vec());
        let mut buf = vec![0u8; nla.buffer_len()];
        nla.emit(&mut buf);
        buf
    }

    /// Builds a realistic Linux kernel `NLMSG_ERROR` (`struct nlmsgerr`) echoing either the full
    /// original `RTM_GETADDR` request (uncapped) or its 16-byte `nlmsghdr` (`NLM_F_CAPPED`,
    /// optionally followed by extack TLVs with `NLM_F_ACK_TLVS`).
    fn kernel_addr_error_nlmsg(
        errno: i32,
        seq: u32,
        family: AddressFamily,
        capped: bool,
        extra_tail: &[u8],
    ) -> NetlinkMessage<RouteNetlinkMessage> {
        let req_bytes = encode_nlmsg(address_dump_request(family), seq);
        let mut header = if capped {
            req_bytes[..NETLINK_HEADER_LEN].to_vec()
        } else {
            req_bytes
        };
        header.extend_from_slice(extra_tail);
        let mut err = ErrorMessage::default();
        err.code = std::num::NonZeroI32::new(errno);
        err.header = header;
        let mut nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
        if capped {
            nl.header.flags |= NLM_F_CAPPED;
        }
        if !extra_tail.is_empty() {
            nl.header.flags |= NLM_F_ACK_TLVS;
        }
        nl
    }

    #[test]
    fn strict_netlink_codec_rejects_truncation_and_decode_errors() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        assert!(check_recv_len(MAX_DATAGRAM_BYTES, MAX_DATAGRAM_BYTES).is_ok());
        assert!(check_recv_len(MAX_DATAGRAM_BYTES + 1, MAX_DATAGRAM_BYTES).is_err());

        // Truncated header (< 16 bytes) returns Err instead of clearing and returning Ok(None).
        let mut short_hdr = BytesMut::from(&[20u8, 0, 0, 0, 16, 0, 2, 0][..]);
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut short_hdr).is_err());

        // Truncated payload (nlmsg_len > buffer len) returns Err.
        let full = encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), 1);
        let mut short_body = BytesMut::from(&full[..full.len() - 4]);
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut short_body).is_err());

        // Truncated alignment padding between messages returns Err.
        let mut unaligned = corrupt_route_frame(20, 1, 2); // nlmsg_len = 18 (not 4-byte aligned)
        unaligned.push(0); // 19 bytes total < aligned 20
        let mut bad_pad = BytesMut::from(&unaligned[..]);
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut bad_pad).is_err());

        // Corrupt message body returns Err instead of skipping to a subsequent NLMSG_DONE.
        let mut corrupt_then_done = BytesMut::from(
            &concat_aligned(&[
                corrupt_route_frame(16, 1, 4),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), 1),
            ])[..],
        );
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut corrupt_then_done).is_err());

        // Valid message followed by trailing truncated bytes: valid decodes first, then Err.
        let mut valid_then_trunc = encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), 1);
        valid_then_trunc.extend_from_slice(&[24, 0, 0, 0, 16, 0]);
        let mut buf = BytesMut::from(&valid_then_trunc[..]);
        assert!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut buf)
                .unwrap()
                .is_some()
        );
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut buf).is_err());

        // Trailing truncated bytes after a valid NLMSG_DONE fail before DONE is emitted.
        let mut done_then_trunc = encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), 1);
        done_then_trunc.extend_from_slice(&[24, 0, 0, 0, 16, 0]);
        let mut buf = BytesMut::from(&done_then_trunc[..]);
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut buf).is_err());

        // Unexpected non-NOOP message trailing after NLMSG_DONE fails before DONE is emitted.
        let mut done_then_link = BytesMut::from(
            &concat_aligned(&[
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), 1),
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), 1),
            ])[..],
        );
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut done_then_link).is_err());

        // Terminal NLMSG_ERROR also runs datagram tail validation before emitting Error.
        let afnosupp = -rustix::io::Errno::AFNOSUPPORT.raw_os_error();
        let valid_err = encode_nlmsg(
            kernel_addr_error_nlmsg(afnosupp, 1, AddressFamily::Inet6, false, &[]),
            1,
        );
        let mut err_then_trunc = valid_err.clone();
        err_then_trunc.extend_from_slice(&[24, 0, 0, 0, 20, 0]);
        let mut buf = BytesMut::from(&err_then_trunc[..]);
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut buf).is_err());

        let mut err_then_corrupt =
            BytesMut::from(&concat_aligned(&[valid_err.clone(), corrupt_route_frame(20, 1, 2)])[..]);
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut err_then_corrupt).is_err());

        let mut err_then_link = BytesMut::from(
            &concat_aligned(&[
                valid_err.clone(),
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), 1),
            ])[..],
        );
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut err_then_link).is_err());

        // Interrupted trailing NLMSG_NOOP (NLM_F_DUMP_INTR) after NLMSG_DONE or NLMSG_ERROR
        // fails closed before emitting the terminal reply.
        let mut done_then_intr_noop = BytesMut::from(
            &concat_aligned(&[
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), 1),
                noop_nlmsg_with_flags(1, NLM_F_DUMP_INTR),
            ])[..],
        );
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut done_then_intr_noop).is_err());

        let mut err_then_intr_noop = BytesMut::from(
            &concat_aligned(&[valid_err.clone(), noop_nlmsg_with_flags(1, NLM_F_DUMP_INTR)])[..],
        );
        assert!(StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut err_then_intr_noop).is_err());

        let mut err_then_noop = BytesMut::from(&concat_aligned(&[valid_err, noop_nlmsg(1)])[..]);
        assert!(matches!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut err_then_noop)
                .unwrap()
                .map(|m| m.payload),
            Some(NetlinkPayload::Error(_))
        ));
        assert!(matches!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut err_then_noop)
                .unwrap()
                .map(|m| m.payload),
            Some(NetlinkPayload::Noop)
        ));
        assert!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut err_then_noop)
                .unwrap()
                .is_none()
        );

        // Trailing NLMSG_NOOP after NLMSG_DONE is accepted cleanly.
        let mut done_then_noop = BytesMut::from(
            &concat_aligned(&[encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), 1), noop_nlmsg(1)])[..],
        );
        assert!(matches!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut done_then_noop)
                .unwrap()
                .map(|m| m.payload),
            Some(NetlinkPayload::Done(_))
        ));
        assert!(matches!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut done_then_noop)
                .unwrap()
                .map(|m| m.payload),
            Some(NetlinkPayload::Noop)
        ));
        assert!(
            StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut done_then_noop)
                .unwrap()
                .is_none()
        );

        // Linear framing complexity: decoding M messages performs exactly M header checks (not O(M^2)).
        const COUNT: usize = 500;
        let mut frames = Vec::with_capacity(COUNT + 1);
        for i in 1..=u32::try_from(COUNT).unwrap() {
            frames.push(encode_nlmsg(link_nlmsg(i, "veth0", NLM_F_MULTIPART), 1));
        }
        frames.push(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), 1));
        let mut big = BytesMut::from(&concat_aligned(&frames)[..]);
        NEXT_MESSAGE_STEP_CALLS.with(|c| c.set(0));
        let mut decoded = 0usize;
        while StrictNetlinkCodec::decode::<RouteNetlinkMessage>(&mut big)
            .unwrap()
            .is_some()
        {
            decoded += 1;
        }
        assert_eq!(decoded, COUNT + 1);
        assert_eq!(NEXT_MESSAGE_STEP_CALLS.with(std::cell::Cell::get), COUNT + 1);
    }

    #[tokio::test]
    async fn bounded_socket_enforces_cap_before_copy_and_accepts_large_valid_datagrams() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let poll_recv_from_now = |sock: &BoundedSocket<FakeNetlinkSocket>, buf: &mut BytesMut| {
            let waker = futures_util::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            match sock.poll_recv_from(&mut cx, buf) {
                Poll::Ready(res) => res,
                Poll::Pending => panic!("expected ready fake datagram"),
            }
        };

        let small = vec![0x11u8; 128];
        let above_64k = vec![0x22u8; 80 * 1024];
        let exact_cap = vec![0x33u8; MAX_DATAGRAM_BYTES];
        let over_by_one = vec![0x44u8; MAX_DATAGRAM_BYTES + 1];
        let huge_1mib = vec![0x55u8; 1024 * 1024];

        let (fake, probe) = FakeNetlinkSocket::raw(vec![
            FakeRecv::Datagram(small.clone()),
            FakeRecv::Datagram(above_64k.clone()),
            FakeRecv::Datagram(exact_cap.clone()),
            FakeRecv::Datagram(over_by_one),
            FakeRecv::Datagram(huge_1mib),
        ]);
        let sock = BoundedSocket::with_limit(fake, MAX_DATAGRAM_BYTES);
        let initial_scratch_cap = sock.recv_buf.lock().unwrap().capacity();

        // Normal 128 B datagram succeeds.
        let mut out = BytesMut::new();
        poll_recv_from_now(&sock, &mut out).unwrap();
        assert_eq!(out.as_ref(), small.as_slice());

        // 80 KiB datagram (exceeding netlink-proto's 64 KiB reader reserve) arrives whole.
        out.clear();
        poll_recv_from_now(&sock, &mut out).unwrap();
        assert_eq!(out.as_ref(), above_64k.as_slice());

        // Exact 256 KiB datagram arrives whole.
        out.clear();
        poll_recv_from_now(&sock, &mut out).unwrap();
        assert_eq!(out.as_ref(), exact_cap.as_slice());

        // 256 KiB + 1 byte fails before copying into `out`.
        out.clear();
        let err = poll_recv_from_now(&sock, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            out.is_empty(),
            "oversized datagram must not be copied into caller buffer"
        );

        // 1 MiB datagram never exposes > MAX_DATAGRAM_BYTES + 1 to the socket or grows scratch.
        out.clear();
        let err = poll_recv_from_now(&sock, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(out.is_empty());
        assert_eq!(probe.max_chunk_seen.load(Relaxed), MAX_DATAGRAM_BYTES + 1);
        assert_eq!(sock.recv_buf.lock().unwrap().capacity(), initial_scratch_cap);

        // Fixed-size caller buffer smaller than MAX_DATAGRAM_BYTES also enforces its own bound.
        let (fake_small, _) = FakeNetlinkSocket::raw(vec![
            FakeRecv::Datagram(vec![0xaa; 32]),
            FakeRecv::Datagram(vec![0xbb; 33]),
        ]);
        let small_sock = BoundedSocket::with_limit(fake_small, MAX_DATAGRAM_BYTES);
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fixed = [0u8; 32];
        let mut slice = &mut fixed[..];
        assert!(matches!(
            small_sock.poll_recv_from(&mut cx, &mut slice),
            Poll::Ready(Ok(_))
        ));
        assert_eq!(fixed, [0xaa; 32]);
        let mut fixed_reject = [0u8; 32];
        let mut slice_reject = &mut fixed_reject[..];
        assert!(matches!(
            small_sock.poll_recv_from(&mut cx, &mut slice_reject),
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert_eq!(fixed_reject, [0u8; 32]);

        // End-to-end through `dump_on_socket`: a > 64 KiB valid datagram succeeds cleanly.
        let big_v4 = move |seq: u32| {
            let mut frames = Vec::with_capacity(2001);
            for i in 0..2000u32 {
                let ip = IpAddr::V4(Ipv4Addr::from(0x0a02_0001 + i));
                frames.push(encode_nlmsg(
                    addr_nlmsg(
                        2,
                        16,
                        vec![AddressAttribute::Address(ip), AddressAttribute::Local(ip)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ));
            }
            frames.push(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq));
            let dgram = concat_aligned(&frames);
            assert!(dgram.len() > 64 * 1024 && dgram.len() <= MAX_DATAGRAM_BYTES);
            vec![FakeRecv::Datagram(dgram)]
        };
        let dump = dump_on_socket(FakeNetlinkSocket::scripted(
            |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            big_v4,
            |seq| {
                vec![FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                ))]
            },
        ))
        .await
        .expect(">64 KiB datagram within 256 KiB bound succeeds");
        assert_eq!(dump.table.addrs.len(), 2000);
        assert!(!dump.report_truncated);
        assert!(!dump.local_addrs_truncated);

        // End-to-end through `dump_on_socket`: > 256 KiB datagram followed by clean DONE fails.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![
                        FakeRecv::Datagram(vec![0u8; MAX_DATAGRAM_BYTES + 1]),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                |seq| vec![FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq
                ))],
                |seq| vec![FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq
                ))],
            ))
            .await
            .is_err(),
            "oversized datagram followed by clean NLMSG_DONE must fail"
        );
    }

    #[tokio::test]
    async fn address_dumps_split_ipv4_and_ipv6_handle_empty_or_unsupported_families_and_share_cap() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let empty_done = |seq: u32| {
            vec![FakeRecv::Datagram(encode_nlmsg(
                done_nlmsg(0, NLM_F_MULTIPART),
                seq,
            ))]
        };
        let one_v4 = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let one_v6 = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };

        // 1. Dual-stack: verifies separate AF_INET and AF_INET6 requests (never AF_UNSPEC).
        let (sock, probe) = FakeNetlinkSocket::scripted_with_probe(clean_links, one_v4, one_v6);
        let dump = dump_on_socket(sock).await.expect("dual-stack dump succeeds");
        {
            let sent = probe.sent.lock().unwrap();
            assert_eq!(sent.len(), 3);
            assert!(matches!(sent[0], RouteNetlinkMessage::GetLink(_)));
            assert!(matches!(
                &sent[1],
                RouteNetlinkMessage::GetAddress(a) if a.header.family == AddressFamily::Inet
            ));
            assert!(matches!(
                &sent[2],
                RouteNetlinkMessage::GetAddress(a) if a.header.family == AddressFamily::Inet6
            ));
        }
        assert_eq!(dump.table.addrs.get(&lan4), Some(&2));
        assert_eq!(dump.table.addrs.get(&lan6), Some(&2));
        assert!(!dump.report_truncated);
        assert!(!dump.local_addrs_truncated);

        // 2. Ordinary IPv4-only host (IPv6 enabled, zero IPv6 addresses): succeeds cleanly.
        let dump = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, one_v4, empty_done))
            .await
            .expect("IPv4-only host with empty IPv6 dump succeeds");
        assert_eq!(dump.table.addrs.get(&lan4), Some(&2));
        assert_eq!(dump.table.addrs.len(), 1);

        // 3. Ordinary IPv6-only host (IPv4 enabled, zero IPv4 addresses): succeeds cleanly.
        let dump = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, empty_done, one_v6))
            .await
            .expect("IPv6-only host with empty IPv4 dump succeeds");
        assert_eq!(dump.table.addrs.get(&lan6), Some(&2));
        assert_eq!(dump.table.addrs.len(), 1);

        // 4. Kernel with IPv6 disabled: realistic uncapped, uncapped+extack, NLM_F_CAPPED,
        // NLM_F_CAPPED+extack (including non-4-byte-aligned padded string NLAs), and trailing
        // clean NOOP nlmsgerr replies for -EAFNOSUPPORT / -EOPNOTSUPP all succeed.
        let afnosupp = -rustix::io::Errno::AFNOSUPPORT.raw_os_error();
        let opnot = -rustix::io::Errno::OPNOTSUPP.raw_os_error();
        let mut extack_tlvs = encode_nla(1, b"Operation not supported\0"); // NLMSGERR_ATTR_MSG (28 B aligned, len 28)
        extack_tlvs.extend_from_slice(&encode_nla(2, &16u32.to_ne_bytes())); // NLMSGERR_ATTR_OFFS
        let unaligned_padded_tlv = encode_nla(1, b"fail\0"); // nla_len = 9, padded to 12 bytes
        for (label, errno, capped, tail, append_noop) in [
            ("uncapped -EAFNOSUPPORT", afnosupp, false, &[][..], false),
            ("uncapped -EOPNOTSUPP", opnot, false, &[][..], false),
            (
                "uncapped -EOPNOTSUPP with valid ACK_TLVS",
                opnot,
                false,
                extack_tlvs.as_slice(),
                false,
            ),
            ("capped -EAFNOSUPPORT", afnosupp, true, &[][..], false),
            (
                "capped -EOPNOTSUPP with multi-NLA ACK_TLVS",
                opnot,
                true,
                extack_tlvs.as_slice(),
                false,
            ),
            (
                "capped -EAFNOSUPPORT with padded non-aligned NLA ACK_TLVS",
                afnosupp,
                true,
                unaligned_padded_tlv.as_slice(),
                false,
            ),
            (
                "capped -EAFNOSUPPORT + clean trailing NOOP",
                afnosupp,
                true,
                &[][..],
                true,
            ),
        ] {
            let tail = tail.to_vec();
            let dump = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, one_v4, move |seq| {
                let err_frame = encode_nlmsg(
                    kernel_addr_error_nlmsg(errno, seq, AddressFamily::Inet6, capped, &tail),
                    seq,
                );
                let dgram = if append_noop {
                    concat_aligned(&[err_frame, noop_nlmsg(seq)])
                } else {
                    err_frame
                };
                vec![FakeRecv::Datagram(dgram)]
            }))
            .await
            .unwrap_or_else(|e| panic!("expected {label} to succeed: {e}"));
            assert_eq!(dump.table.addrs.get(&lan4), Some(&2));
        }

        // Clean trailing NLMSG_NOOP after NLMSG_DONE succeeds, while interrupted trailing NOOP fails.
        let ok_trailing_noop = dump_on_socket(FakeNetlinkSocket::scripted(
            |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    noop_nlmsg(seq),
                ]))]
            },
            one_v4,
            empty_done,
        ))
        .await
        .expect("clean trailing NOOP after NLMSG_DONE succeeds");
        assert_eq!(ok_trailing_noop.table.addrs.get(&lan4), Some(&2));

        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        noop_nlmsg_with_flags(seq, NLM_F_DUMP_INTR),
                    ]))]
                },
                one_v4,
                empty_done,
            ))
            .await
            .is_err(),
            "interrupted trailing NOOP after link NLMSG_DONE must fail"
        );

        // 5. Both families unsupported (even with valid echoed headers): must fail closed.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                move |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet, false, &[]),
                        seq,
                    ))]
                },
                move |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, true, &[]),
                        seq,
                    ))]
                },
            ))
            .await
            .is_err(),
            "reject dump if neither IPv4 nor IPv6 is supported"
        );

        // 6. IPv4 succeeds, IPv6 fails: exact echoed-request binding, ACK_TLVS framing,
        // terminal-tail validation (including interrupted NOOP), and mid-dump failure modes.
        let ipv6_failures: Vec<(&str, ExchangeFn)> = vec![
            (
                "IPv6 EACCES with valid echoed header",
                Box::new(|seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        kernel_addr_error_nlmsg(-13, seq, AddressFamily::Inet6, false, &[]),
                        seq,
                    ))]
                }),
            ),
            (
                "IPv6 EAFNOSUPPORT with empty echoed nlmsgerr header",
                Box::new(move |seq| vec![FakeRecv::Datagram(encode_nlmsg(error_nlmsg(afnosupp), seq))]),
            ),
            (
                "IPv6 EAFNOSUPPORT with short echoed header (< 16 bytes)",
                Box::new(move |seq| {
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = vec![24, 0, 0, 0, 22, 0, 1, 3];
                    let nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 EAFNOSUPPORT echoing RTM_GETLINK instead of RTM_GETADDR",
                Box::new(move |seq| {
                    let link_req = encode_nlmsg(
                        dump_request(RouteNetlinkMessage::GetLink(LinkMessage::default())),
                        seq,
                    );
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = link_req[..NETLINK_HEADER_LEN].to_vec();
                    let mut nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    nl.header.flags |= NLM_F_CAPPED;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 EAFNOSUPPORT echoing mismatched sequence number",
                Box::new(move |seq| {
                    let nl = kernel_addr_error_nlmsg(
                        afnosupp,
                        seq.wrapping_add(1),
                        AddressFamily::Inet6,
                        true,
                        &[],
                    );
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 EAFNOSUPPORT echoing request missing NLM_F_DUMP",
                Box::new(move |seq| {
                    let mut req =
                        NetlinkMessage::from(RouteNetlinkMessage::GetAddress(AddressMessage::default()));
                    req.header.flags = NLM_F_REQUEST;
                    let req_bytes = encode_nlmsg(req, seq);
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = req_bytes[..NETLINK_HEADER_LEN].to_vec();
                    let mut nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    nl.header.flags |= NLM_F_CAPPED;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT echoing extra flag bit (NLM_F_ACK)",
                Box::new(move |seq| {
                    let mut req = address_dump_request(AddressFamily::Inet6);
                    req.header.flags |= rtnetlink::packet_core::NLM_F_ACK;
                    let req_bytes = encode_nlmsg(req, seq);
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = req_bytes[..NETLINK_HEADER_LEN].to_vec();
                    let mut nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    nl.header.flags |= NLM_F_CAPPED;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT echoing wrong nlmsg_len (16 instead of 24)",
                Box::new(move |seq| {
                    let mut req_bytes = encode_nlmsg(address_dump_request(AddressFamily::Inet6), seq);
                    NetlinkBuffer::new(&mut req_bytes).set_length(16);
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = req_bytes[..NETLINK_HEADER_LEN].to_vec();
                    let mut nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    nl.header.flags |= NLM_F_CAPPED;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT echoing non-zero port_number",
                Box::new(move |seq| {
                    let mut req_bytes = encode_nlmsg(address_dump_request(AddressFamily::Inet6), seq);
                    NetlinkBuffer::new(&mut req_bytes).set_port_number(4242);
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = req_bytes[..NETLINK_HEADER_LEN].to_vec();
                    let mut nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    nl.header.flags |= NLM_F_CAPPED;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 uncapped EAFNOSUPPORT with truncated echoed payload",
                Box::new(move |seq| {
                    let req_bytes = encode_nlmsg(address_dump_request(AddressFamily::Inet6), seq);
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = req_bytes[..NETLINK_HEADER_LEN].to_vec(); // missing 8-byte ifaddrmsg without NLM_F_CAPPED
                    let nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 uncapped EAFNOSUPPORT echoing AF_INET family instead of AF_INET6",
                Box::new(move |seq| {
                    let nl = kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet, false, &[]);
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 uncapped EAFNOSUPPORT echoing modified ifaddrmsg payload (non-zero index)",
                Box::new(move |seq| {
                    let mut req = address_dump_request(AddressFamily::Inet6);
                    if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetAddress(ref mut a)) =
                        req.payload
                    {
                        a.header.index = 99;
                    }
                    let mut err = ErrorMessage::default();
                    err.code = std::num::NonZeroI32::new(afnosupp);
                    err.header = encode_nlmsg(req, seq);
                    let nl = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(err));
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT with trailing NLA bytes but missing NLM_F_ACK_TLVS",
                Box::new(move |seq| {
                    let mut nl = kernel_addr_error_nlmsg(
                        afnosupp,
                        seq,
                        AddressFamily::Inet6,
                        true,
                        &encode_nla(1, b"ok\0"),
                    );
                    nl.header.flags &= !NLM_F_ACK_TLVS;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 uncapped EAFNOSUPPORT with trailing NLA bytes but missing NLM_F_ACK_TLVS",
                Box::new(move |seq| {
                    let mut nl = kernel_addr_error_nlmsg(
                        afnosupp,
                        seq,
                        AddressFamily::Inet6,
                        false,
                        &encode_nla(1, b"ok\0"),
                    );
                    nl.header.flags &= !NLM_F_ACK_TLVS;
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT with NLM_F_ACK_TLVS and truncated NLA header (< 4 B)",
                Box::new(move |seq| {
                    let nl = kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, true, &[8, 0]);
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT with NLM_F_ACK_TLVS and invalid nla_len (< 4)",
                Box::new(move |seq| {
                    let nl =
                        kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, true, &[2, 0, 1, 0]);
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT with NLM_F_ACK_TLVS and truncated NLA value",
                Box::new(move |seq| {
                    let nl = kernel_addr_error_nlmsg(
                        afnosupp,
                        seq,
                        AddressFamily::Inet6,
                        true,
                        &[12, 0, 1, 0, b'a', b'b', 0, 0],
                    );
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 capped EAFNOSUPPORT with NLM_F_ACK_TLVS and truncated NLA alignment padding",
                Box::new(move |seq| {
                    // nla_len = 9 requires 12 aligned bytes when extra bytes follow; 10 bytes is truncated padding.
                    let nl = kernel_addr_error_nlmsg(
                        afnosupp,
                        seq,
                        AddressFamily::Inet6,
                        true,
                        &[9, 0, 1, 0, b'f', b'a', b'i', b'l', 0, 0],
                    );
                    vec![FakeRecv::Datagram(encode_nlmsg(nl, seq))]
                }),
            ),
            (
                "IPv6 valid EAFNOSUPPORT followed by interrupted trailing NOOP (NLM_F_DUMP_INTR)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, true, &[]),
                            seq,
                        ),
                        noop_nlmsg_with_flags(seq, NLM_F_DUMP_INTR),
                    ]))]
                }),
            ),
            (
                "IPv6 valid EAFNOSUPPORT followed by trailing truncated bytes in same datagram",
                Box::new(move |seq| {
                    let mut dgram = encode_nlmsg(
                        kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, true, &[]),
                        seq,
                    );
                    dgram.extend_from_slice(&[24, 0, 0, 0, 20, 0]);
                    vec![FakeRecv::Datagram(dgram)]
                }),
            ),
            (
                "IPv6 valid EAFNOSUPPORT followed by trailing corrupt frame in same datagram",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, false, &[]),
                            seq,
                        ),
                        corrupt_route_frame(20, seq, 2),
                    ]))]
                }),
            ),
            (
                "IPv6 valid EAFNOSUPPORT followed by unexpected NewAddress in same datagram",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet6, true, &[]),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                    ]))]
                }),
            ),
            (
                "IPv6 NLM_F_DUMP_INTR",
                Box::new(|seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR),
                        seq,
                    ))]
                }),
            ),
            (
                "IPv6 ENOBUFS before clean DONE",
                Box::new(|seq| {
                    vec![
                        FakeRecv::Enobufs,
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                }),
            ),
            (
                "IPv6 EOF before DONE",
                Box::new(move |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        )),
                        FakeRecv::IoError(io::ErrorKind::BrokenPipe),
                    ]
                }),
            ),
            (
                "IPv6 valid EOPNOTSUPP after partial data",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            kernel_addr_error_nlmsg(opnot, seq, AddressFamily::Inet6, false, &[]),
                            seq,
                        ),
                    ]))]
                }),
            ),
        ];
        for (label, v6_fn) in ipv6_failures {
            let (sock, _) = FakeNetlinkSocket::scripted_with_probe(clean_links, one_v4, v6_fn);
            assert!(
                dump_on_socket(sock).await.is_err(),
                "must fail whole dump on {label}"
            );
        }

        // 7. Requested-family validation on NewAddress header and attributes before insertion.
        let bad_v4_cases: Vec<(&str, AddressMessage)> = vec![
            (
                "AF_INET6 header inside AF_INET dump",
                addr_msg(2, 64, vec![AddressAttribute::Address(lan6)]),
            ),
            ("AF_UNSPEC header inside AF_INET dump", {
                let mut m = addr_msg(2, 24, vec![AddressAttribute::Local(lan4)]);
                m.header.family = AddressFamily::Unspec;
                m
            }),
            ("IPv6 IFA_ADDRESS inside AF_INET header", {
                let mut m = addr_msg(2, 24, vec![AddressAttribute::Address(lan6)]);
                m.header.family = AddressFamily::Inet;
                m
            }),
            (
                "mixed IPv4 IFA_LOCAL and IPv6 IFA_ADDRESS inside AF_INET header",
                {
                    let mut m = addr_msg(
                        2,
                        24,
                        vec![AddressAttribute::Local(lan4), AddressAttribute::Address(lan6)],
                    );
                    m.header.family = AddressFamily::Inet;
                    m
                },
            ),
            (
                "prefix_len > 32 inside AF_INET dump",
                addr_msg(2, 33, vec![AddressAttribute::Local(lan4)]),
            ),
            (
                "IPv6-only IFA_MULTICAST attribute inside AF_INET dump",
                addr_msg(
                    2,
                    24,
                    vec![
                        AddressAttribute::Local(lan4),
                        AddressAttribute::Multicast("ff02::1".parse().unwrap()),
                    ],
                ),
            ),
        ];
        for (label, bad_msg) in bad_v4_cases {
            let res = dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                move |seq| {
                    let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(bad_msg));
                    nl.header.flags = NLM_F_MULTIPART;
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(nl, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                empty_done,
            ))
            .await;
            assert!(res.is_err(), "must reject {label}");
        }

        let unmatched4: IpAddr = "10.99.0.1".parse().unwrap();
        let bad_v6_cases: Vec<(&str, AddressMessage)> = vec![
            (
                "unmatched AF_INET header inside AF_INET6 dump",
                addr_msg(2, 24, vec![AddressAttribute::Local(unmatched4)]),
            ),
            ("IPv4 IFA_LOCAL inside AF_INET6 header", {
                let mut m = addr_msg(2, 64, vec![AddressAttribute::Local(lan4)]);
                m.header.family = AddressFamily::Inet6;
                m
            }),
            (
                "prefix_len > 128 inside AF_INET6 dump",
                addr_msg(2, 129, vec![AddressAttribute::Address(lan6)]),
            ),
            (
                "IPv4-only IFA_BROADCAST attribute inside AF_INET6 dump",
                addr_msg(
                    2,
                    64,
                    vec![
                        AddressAttribute::Address(lan6),
                        AddressAttribute::Broadcast(Ipv4Addr::new(192, 168, 1, 255)),
                    ],
                ),
            ),
        ];
        for (label, bad_msg) in bad_v6_cases {
            let res = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, one_v4, move |seq| {
                let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(bad_msg));
                nl.header.flags = NLM_F_MULTIPART;
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(nl, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            }))
            .await;
            assert!(res.is_err(), "must reject {label}");
        }
        // AF_INET inside AF_INET6 dump when AF_INET returned no addresses must also fail closed.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(clean_links, empty_done, move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(
                        addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                        seq,
                    ),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },))
            .await
            .is_err(),
            "must reject AF_INET record inside AF_INET6 dump when AF_INET dump was empty"
        );

        // Ordinary AF_INET and AF_INET6 records with no endpoints (neither IFA_LOCAL nor
        // IFA_ADDRESS), interface index 0, or conflicting duplicate endpoint attributes fail
        // closed rather than being silently ignored (matching Linux `inet_fill_ifaddr` /
        // `inet6_fill_ifaddr`, which never emit endpoint-less or index-0 address records).
        let incomplete_ordinary_v4: Vec<(&str, AddressMessage)> = vec![
            (
                "AF_INET peer address without IFA_LOCAL",
                addr_msg(2, 32, vec![AddressAttribute::Address(unmatched4)]),
            ),
            ("AF_INET metadata-only label with no IFA_LOCAL/IFA_ADDRESS", {
                let mut m = addr_msg(2, 24, vec![AddressAttribute::Label("br0".into())]);
                m.header.family = AddressFamily::Inet;
                m
            }),
            (
                "AF_INET record with interface index 0",
                addr_msg(
                    0,
                    24,
                    vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                ),
            ),
            (
                "AF_INET record with conflicting duplicate IFA_LOCAL",
                addr_msg(
                    2,
                    24,
                    vec![AddressAttribute::Local(lan4), AddressAttribute::Local(unmatched4)],
                ),
            ),
        ];
        for (label, bad_msg) in incomplete_ordinary_v4 {
            let res = dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                move |seq| {
                    let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(bad_msg));
                    nl.header.flags = NLM_F_MULTIPART;
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(nl, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                one_v6,
            ))
            .await;
            assert!(res.is_err(), "must fail closed on {label}");
        }

        let other6: IpAddr = "fd00::2".parse().unwrap();
        let incomplete_ordinary_v6: Vec<(&str, AddressMessage)> = vec![
            (
                "AF_INET6 record with IFA_LOCAL but no IFA_ADDRESS",
                addr_msg(2, 64, vec![AddressAttribute::Local(lan6)]),
            ),
            ("AF_INET6 metadata-only record with no IFA_LOCAL/IFA_ADDRESS", {
                let mut m = addr_msg(2, 64, vec![]);
                m.header.family = AddressFamily::Inet6;
                m
            }),
            (
                "AF_INET6 record with interface index 0",
                addr_msg(0, 64, vec![AddressAttribute::Address(lan6)]),
            ),
            (
                "AF_INET6 record with conflicting duplicate IFA_ADDRESS",
                addr_msg(
                    2,
                    64,
                    vec![AddressAttribute::Address(lan6), AddressAttribute::Address(other6)],
                ),
            ),
        ];
        for (label, bad_msg) in incomplete_ordinary_v6 {
            let res = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, one_v4, move |seq| {
                let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(bad_msg));
                nl.header.flags = NLM_F_MULTIPART;
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(nl, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            }))
            .await;
            assert!(res.is_err(), "must fail closed on {label}");
        }

        // 8. Single cumulative MAX_ENTRIES cap shared across IPv4 + IPv6 dumps.
        let make_v4_batch = |count: u32| {
            move |seq: u32| {
                let mut recvs = Vec::new();
                for chunk_start in (0..count).step_by(500) {
                    let chunk_end = (chunk_start + 500).min(count);
                    let mut frames = Vec::new();
                    for i in chunk_start..chunk_end {
                        let ip = IpAddr::V4(Ipv4Addr::from(0x0a10_0001 + i));
                        frames.push(encode_nlmsg(
                            addr_nlmsg(
                                2,
                                16,
                                vec![AddressAttribute::Address(ip), AddressAttribute::Local(ip)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ));
                    }
                    recvs.push(FakeRecv::Datagram(concat_aligned(&frames)));
                }
                recvs.push(FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                )));
                recvs
            }
        };
        let make_v6_batch = |count: u32| {
            move |seq: u32| {
                let mut recvs = Vec::new();
                for chunk_start in (0..count).step_by(500) {
                    let chunk_end = (chunk_start + 500).min(count);
                    let mut frames = Vec::new();
                    for i in chunk_start..chunk_end {
                        let ip = IpAddr::V6(
                            (0xfd00_0000_0000_0000_0000_0000_0000_0001u128 + u128::from(i)).into(),
                        );
                        frames.push(encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(ip)], NLM_F_MULTIPART),
                            seq,
                        ));
                    }
                    recvs.push(FakeRecv::Datagram(concat_aligned(&frames)));
                }
                recvs.push(FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                )));
                recvs
            }
        };

        // Exactly MAX_ENTRIES across IPv4 (3000) + IPv6 (1096): not truncated.
        let exact = dump_on_socket(FakeNetlinkSocket::scripted(
            clean_links,
            make_v4_batch(3000),
            make_v6_batch(1096),
        ))
        .await
        .unwrap();
        assert_eq!(exact.addrs.len(), MAX_ENTRIES);
        assert_eq!(exact.table.addrs.len(), MAX_ENTRIES);
        assert!(!exact.report_truncated);
        assert!(!exact.local_addrs_truncated);

        // Over MAX_ENTRIES across IPv4 (3000) + IPv6 (2000): capped cumulatively at MAX_ENTRIES.
        let over = dump_on_socket(FakeNetlinkSocket::scripted(
            clean_links,
            make_v4_batch(3000),
            make_v6_batch(2000),
        ))
        .await
        .unwrap();
        assert_eq!(over.addrs.len(), MAX_ENTRIES);
        assert_eq!(over.table.addrs.len(), MAX_ENTRIES);
        assert!(over.report_truncated);
        assert!(over.local_addrs_truncated);
    }

    #[tokio::test]
    async fn ipv4_only_hosts_handle_pf_unspec_fallback_using_inventory_evidence_without_weakening_validation()
    {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let extra4: IpAddr = "10.9.9.9".parse().unwrap();
        let ppp_local: IpAddr = "10.0.0.1".parse().unwrap();
        let ppp_peer: IpAddr = "10.0.0.2".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let afnosupp = -rustix::io::Errno::AFNOSUPPORT.raw_os_error();

        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(4, "ppp0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let empty_done = |seq: u32| {
            vec![FakeRecv::Datagram(encode_nlmsg(
                done_nlmsg(0, NLM_F_MULTIPART),
                seq,
            ))]
        };
        let v4_and_ptp = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(
                    addr_nlmsg(
                        4,
                        32,
                        vec![
                            AddressAttribute::Address(ppp_peer),
                            AddressAttribute::Local(ppp_local),
                        ],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let v4_and_ptp_reversed = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        4,
                        32,
                        vec![
                            AddressAttribute::Address(ppp_peer),
                            AddressAttribute::Local(ppp_local),
                        ],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };

        // 1. Realistic Linux v6.12 `PF_UNSPEC` `rtnl_dump_all` fallback (`ipv6.disable=1` /
        // `CONFIG_IPV6=n`): AF_INET6 RTM_GETADDR returns the exact IPv4 + PtP inventory just
        // collected by AF_INET + clean NLMSG_DONE(0). Succeeds cleanly without duplicating
        // entries or marking restricted listeners unavailable (regardless of record order).
        for (label, v6_fallback) in [
            ("same order", Box::new(v4_and_ptp) as ExchangeFn),
            ("reversed order", Box::new(v4_and_ptp_reversed) as ExchangeFn),
        ] {
            let (sock, probe) = FakeNetlinkSocket::scripted_with_probe(clean_links, v4_and_ptp, v6_fallback);
            let dump = dump_on_socket(sock)
                .await
                .unwrap_or_else(|e| panic!("PF_UNSPEC rtnl_dump_all IPv4 fallback ({label}) succeeds: {e}"));
            {
                let sent = probe.sent.lock().unwrap();
                assert_eq!(sent.len(), 3);
                assert!(matches!(sent[0], RouteNetlinkMessage::GetLink(_)));
                assert!(matches!(
                    &sent[1],
                    RouteNetlinkMessage::GetAddress(a) if a.header.family == AddressFamily::Inet
                ));
                assert!(matches!(
                    &sent[2],
                    RouteNetlinkMessage::GetAddress(a) if a.header.family == AddressFamily::Inet6
                ));
            }
            assert!(!dump.report_truncated);
            assert!(!dump.local_addrs_truncated);
            assert_eq!(
                dump.addrs.len(),
                2,
                "fallback IPv4 records must not double-count inventory"
            );
            assert_eq!(dump.table.addrs.len(), 2);
            let ifs_fallback = Interfaces::new();
            ifs_fallback.apply_refresh(dump);
            assert!(ifs_fallback.available());
            assert_eq!(ifs_fallback.name_of(2).as_deref(), Some("br0"));
            assert_eq!(ifs_fallback.interface_of(lan4).as_deref(), Some("br0"));
            assert_eq!(ifs_fallback.interface_of(ppp_local).as_deref(), Some("ppp0"));
            assert_eq!(ifs_fallback.interface_of(ppp_peer), None);
            assert_eq!(
                ifs_fallback.interface_for_client(ppp_peer).as_deref(),
                Some("ppp0")
            );
            assert!(ifs_fallback.is_local(lan4));
            assert!(ifs_fallback.is_local(ppp_local));
            assert!(!ifs_fallback.is_local(ppp_peer));
            assert!(ifs_fallback.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        }

        // Empty IPv4 + empty IPv6 (e.g. ipv6.disable=1 with zero IPv4 addresses) succeeds cleanly.
        let empty = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, empty_done, empty_done))
            .await
            .expect("empty IPv4 and empty IPv6 dumps succeed cleanly");
        assert!(empty.addrs.is_empty());

        // 2. Bounded high-scale (> MAX_ENTRIES) IPv4-only fallback via digest mode: exact match
        // succeeds cleanly without unbounded memory, while missing or altered records fail closed.
        let make_many_v4 = |count: u32, alter_last: Option<u32>| {
            move |seq: u32| {
                let mut recvs = Vec::new();
                for chunk_start in (0..count).step_by(500) {
                    let chunk_end = (chunk_start + 500).min(count);
                    let mut frames = Vec::new();
                    for i in chunk_start..chunk_end {
                        let offset = if i + 1 == count {
                            alter_last.unwrap_or(i)
                        } else {
                            i
                        };
                        let ip = IpAddr::V4(Ipv4Addr::from(0x0a20_0001 + offset));
                        frames.push(encode_nlmsg(
                            addr_nlmsg(
                                2,
                                16,
                                vec![AddressAttribute::Address(ip), AddressAttribute::Local(ip)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ));
                    }
                    recvs.push(FakeRecv::Datagram(concat_aligned(&frames)));
                }
                recvs.push(FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                )));
                recvs
            }
        };
        let high_count = u32::try_from(MAX_ENTRIES + 128).unwrap();
        let high_ok = dump_on_socket(FakeNetlinkSocket::scripted(
            clean_links,
            make_many_v4(high_count, None),
            make_many_v4(high_count, None),
        ))
        .await
        .expect("high-scale > MAX_ENTRIES IPv4 fallback succeeds cleanly");
        assert!(high_ok.report_truncated);
        assert!(high_ok.local_addrs_truncated);
        assert_eq!(high_ok.addrs.len(), MAX_ENTRIES);
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                make_many_v4(high_count, None),
                make_many_v4(high_count - 1, None),
            ))
            .await
            .is_err(),
            "high-scale IPv4 fallback missing one address must fail closed"
        );
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                make_many_v4(high_count, None),
                make_many_v4(high_count, Some(high_count + 5000)),
            ))
            .await
            .is_err(),
            "high-scale IPv4 fallback with one altered address must fail closed"
        );

        // 3. Strict fail-closed checks on metadata-only, partial, extraneous, mismatched, mixed,
        // malformed, interrupted, or truncated AF_INET6 responses:
        let fallback_failures: Vec<(&str, ExchangeFn)> = vec![
            (
                "metadata-only IPv4 record in AF_INET6 dump",
                Box::new(|seq| {
                    let mut msg = addr_msg(2, 24, vec![AddressAttribute::Label("br0".into())]);
                    msg.header.family = AddressFamily::Inet;
                    let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(msg));
                    nl.header.flags = NLM_F_MULTIPART;
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(nl, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "matching IPv4 fallback plus trailing metadata-only IPv4 record",
                Box::new(move |seq| {
                    let mut meta = addr_msg(2, 24, vec![AddressAttribute::Label("br0".into())]);
                    meta.header.family = AddressFamily::Inet;
                    let mut meta_nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(meta));
                    meta_nl.header.flags = NLM_F_MULTIPART;
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(meta_nl, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "partial IPv4 fallback missing PtP address from AF_INET dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "extra unknown AF_INET record appended to IPv4 fallback",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(extra4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_INET fallback with wrong interface index",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(9, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_INET fallback with wrong prefix length",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 32, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "duplicate AF_INET fallback record with wrong multiplicity",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "mixed AF_INET then AF_INET6 in AF_INET6 dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "mixed AF_INET6 then AF_INET in AF_INET6 dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_INET fallback record carrying IPv6 IFA_ADDRESS",
                Box::new(move |seq| {
                    let mut bad = addr_msg(2, 24, vec![AddressAttribute::Address(lan6)]);
                    bad.header.family = AddressFamily::Inet;
                    let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(bad));
                    nl.header.flags = NLM_F_MULTIPART;
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(nl, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_INET fallback record with prefix_len > 32",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 33, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_UNSPEC record inside AF_INET6 fallback dump",
                Box::new(move |seq| {
                    let mut bad = addr_msg(2, 24, vec![AddressAttribute::Local(lan4)]);
                    bad.header.family = AddressFamily::Unspec;
                    let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(bad));
                    nl.header.flags = NLM_F_MULTIPART;
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(nl, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "interrupted AF_INET fallback dump (NLM_F_DUMP_INTR)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR), seq),
                    ]))]
                }),
            ),
            (
                "ENOBUFS during AF_INET fallback before clean DONE",
                Box::new(move |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        )),
                        FakeRecv::Enobufs,
                        FakeRecv::Datagram(concat_aligned(&[
                            encode_nlmsg(
                                addr_nlmsg(
                                    4,
                                    32,
                                    vec![
                                        AddressAttribute::Address(ppp_peer),
                                        AddressAttribute::Local(ppp_local),
                                    ],
                                    NLM_F_MULTIPART,
                                ),
                                seq,
                            ),
                            encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        ])),
                    ]
                }),
            ),
            (
                "EOF before DONE during AF_INET fallback",
                Box::new(move |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        )),
                        FakeRecv::IoError(io::ErrorKind::BrokenPipe),
                    ]
                }),
            ),
        ];
        for (label, v6_fn) in fallback_failures {
            let (sock, _) = FakeNetlinkSocket::scripted_with_probe(clean_links, v4_and_ptp, v6_fn);
            assert!(dump_on_socket(sock).await.is_err(), "must fail closed on {label}");
        }

        // If AF_INET was unsupported and AF_INET6 only returned AF_INET fallback, fail closed.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                move |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet, true, &[]),
                        seq,
                    ))]
                },
                v4_and_ptp,
            ))
            .await
            .is_err(),
            "must fail closed if IPv4 was unsupported and IPv6 only returned IPv4 fallback"
        );
    }

    #[tokio::test]
    async fn policy_denied_ipv6_socket_still_reads_netlink_ipv6_inventory_and_exclusions() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        // Under systemd `RestrictAddressFamilies=AF_INET AF_NETLINK AF_UNIX`, creating an
        // `AF_INET6` socket fails with `EAFNOSUPPORT` even though `NETLINK_ROUTE` still reads
        // the host's IPv6 addresses. Because `dump_with_timeout` / `dump_on_socket` never probes
        // `socket(AF_INET6)` and always queries `RTM_GETADDR(AF_INET6)` over netlink, edge-local
        // IPv6 exclusions, client classification, and inventory reporting stay intact.
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let lan6_client: IpAddr = "fd00::42".parse().unwrap();
        let ptp6_local: IpAddr = "2001:db8:1::1".parse().unwrap();
        let ptp6_peer: IpAddr = "2001:db8:1::2".parse().unwrap();

        let (sock, probe) = FakeNetlinkSocket::scripted_with_probe(
            |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                    encode_nlmsg(link_nlmsg(4, "ppp0", NLM_F_MULTIPART), seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(
                        addr_nlmsg(
                            2,
                            24,
                            vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                            NLM_F_MULTIPART,
                        ),
                        seq,
                    ),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(
                        addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                        seq,
                    ),
                    encode_nlmsg(
                        addr_nlmsg(
                            4,
                            128,
                            vec![
                                AddressAttribute::Address(ptp6_peer),
                                AddressAttribute::Local(ptp6_local),
                            ],
                            NLM_F_MULTIPART,
                        ),
                        seq,
                    ),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
        );

        let dump = dump_with_timeout(Duration::from_secs(1), move || Ok(sock))
            .await
            .expect("netlink refresh succeeds with valid IPv6 inventory without probing AF_INET6");
        assert!(
            probe.dropped.load(Acquire),
            "netlink socket must be dropped synchronously when refresh finishes"
        );
        {
            let sent = probe.sent.lock().unwrap();
            assert_eq!(sent.len(), 3);
            assert!(matches!(sent[0], RouteNetlinkMessage::GetLink(_)));
            assert!(matches!(
                &sent[1],
                RouteNetlinkMessage::GetAddress(a) if a.header.family == AddressFamily::Inet
            ));
            assert!(matches!(
                &sent[2],
                RouteNetlinkMessage::GetAddress(a) if a.header.family == AddressFamily::Inet6
            ));
        }

        let ifs = Interfaces::new();
        ifs.apply_refresh(dump);
        assert!(ifs.available());
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local(lan6));
        assert!(ifs.is_local(ptp6_local));
        assert!(!ifs.is_local(ptp6_peer));
        assert!(!crate::bypass::allowable_ip(lan6, &ifs));
        assert!(!crate::bypass::allowable_ip(ptp6_local, &ifs));
        assert!(crate::bypass::allowable_ip(lan6_client, &ifs));
        assert!(crate::bypass::allowable_ip(ptp6_peer, &ifs));
        assert_eq!(ifs.interface_of(lan6).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(ptp6_local).as_deref(), Some("ppp0"));
        assert_eq!(ifs.interface_of(ptp6_peer), None);
        assert_eq!(ifs.interface_for_client(lan6_client).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_for_client(ptp6_peer).as_deref(), Some("ppp0"));
        let report = ifs.report().expect("inventory report recorded");
        assert!(report.available);
        let br0 = report.items.iter().find(|i| i.name == "br0").unwrap();
        assert!(br0.addresses.iter().any(|a| a == "fd00::1/64"));
        let ppp0 = report.items.iter().find(|i| i.name == "ppp0").unwrap();
        assert!(ppp0.addresses.iter().any(|a| a == "2001:db8:1::1/128"));
    }

    #[tokio::test]
    async fn bounded_refresh_times_out_cleanly_drops_socket_and_recovers() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;
        use std::sync::atomic::AtomicUsize;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let new4: IpAddr = "192.168.5.1".parse().unwrap();
        let new6: IpAddr = "fd00:5::1".parse().unwrap();

        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let clean_v4 = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let clean_v6 = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };

        let live = Arc::new(AtomicUsize::new(0));
        let short_timeout = Duration::from_millis(25);

        // 1. Stalling at GetLink, GetAddress(AF_INET), or GetAddress(AF_INET6) is bounded by
        // the refresh deadline and drops the inline connection and socket synchronously without
        // leaving background work behind.
        let stalled_cases: Vec<(&str, Vec<ExchangeFn>)> = vec![
            ("stalled GetLink", vec![]),
            ("stalled GetAddress(AF_INET)", vec![Box::new(clean_links)]),
            (
                "stalled GetAddress(AF_INET6)",
                vec![Box::new(clean_links), Box::new(clean_v4)],
            ),
        ];
        for (label, exchanges) in stalled_cases {
            let (sock, probe) =
                FakeNetlinkSocket::scripted_exchanges_with_probe(exchanges, Some(Arc::clone(&live)));
            assert_eq!(live.load(Acquire), 1);
            let started = Instant::now();
            let err = dump_with_timeout(short_timeout, move || Ok(sock))
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} must time out"));
            assert!(
                err.to_string().contains("timed out"),
                "{label} error should report timeout: {err}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{label} exceeded bounded refresh deadline"
            );
            assert!(
                probe.dropped.load(Acquire),
                "{label} must drop netlink socket synchronously on timeout"
            );
            assert_eq!(
                live.load(Acquire),
                0,
                "{label} must leave zero live sockets or stuck background tasks"
            );
        }

        // Socket-open errors fail immediately inside the bounded wrapper without waiting.
        let started = Instant::now();
        let err = dump_with_timeout::<BoundedSocket<FakeNetlinkSocket>, _>(Duration::from_secs(5), || {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "netlink denied"))
        })
        .await
        .err()
        .expect("socket open error must fail");
        assert!(err.to_string().contains("netlink denied"));
        assert!(started.elapsed() < Duration::from_secs(1));

        // 2. End-to-end `Interfaces::run_with` lifecycle across repeated bounded timeouts and
        // clean recovery: restricted listeners fail closed, last-good exclusions stay intact,
        // zero sockets accumulate across timeouts, and recovery installs fresh IPv4 + IPv6 state.
        let ifs = Interfaces::with_manual_clock();
        let sockets = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            FakeNetlinkSocket::scripted_exchanges_with_probe(
                vec![Box::new(clean_links), Box::new(clean_v4), Box::new(clean_v6)],
                Some(Arc::clone(&live)),
            )
            .0,
            // Timeout 1: stalls during AF_INET6 after replying to GetLink + AF_INET.
            FakeNetlinkSocket::scripted_exchanges_with_probe(
                vec![Box::new(clean_links), Box::new(clean_v4)],
                Some(Arc::clone(&live)),
            )
            .0,
            // Timeout 2: stalls immediately on GetLink.
            FakeNetlinkSocket::scripted_exchanges_with_probe(vec![], Some(Arc::clone(&live))).0,
            // Recovery: clean dual-stack dump with new addresses.
            FakeNetlinkSocket::scripted_exchanges_with_probe(
                vec![
                    Box::new(clean_links),
                    Box::new(move |seq: u32| {
                        vec![FakeRecv::Datagram(concat_aligned(&[
                            encode_nlmsg(
                                addr_nlmsg(
                                    2,
                                    24,
                                    vec![AddressAttribute::Address(new4), AddressAttribute::Local(new4)],
                                    NLM_F_MULTIPART,
                                ),
                                seq,
                            ),
                            encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        ]))]
                    }),
                    Box::new(move |seq: u32| {
                        vec![FakeRecv::Datagram(concat_aligned(&[
                            encode_nlmsg(
                                addr_nlmsg(2, 64, vec![AddressAttribute::Address(new6)], NLM_F_MULTIPART),
                                seq,
                            ),
                            encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        ]))]
                    }),
                ],
                Some(Arc::clone(&live)),
            )
            .0,
        ])));
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let q = Arc::clone(&sockets);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let next = q.lock().unwrap().pop_front();
                async move {
                    let sock = next.ok_or_else(|| anyhow::anyhow!("exhausted"))?;
                    dump_with_timeout(short_timeout, move || Ok(sock)).await
                }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // Round 1: clean dual-stack refresh.
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.interface_of(lan6).as_deref(), Some("br0"));
        assert!(!crate::bypass::allowable_ip(lan6, &ifs));
        assert_eq!(live.load(Acquire), 3); // 3 queued sockets remain; active refresh socket was dropped

        // Round 2: timeout during AF_INET6 invalidates mappings, preserves last-good exclusions,
        // and drops the stalled socket cleanly.
        ifs.clock.advance(REFRESH);
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.interface_of(lan4), None);
        assert_eq!(ifs.interface_of(lan6), None);
        assert!(!ifs.report().unwrap().available);
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local(lan6));
        assert!(!crate::bypass::allowable_ip(lan6, &ifs));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(
            ifs.interface_for_client("fd00::99".parse().unwrap()).as_deref(),
            Some("br0")
        );
        assert_eq!(ifs.last_success_age(), Some(REFRESH));
        assert_eq!(live.load(Acquire), 2); // timed-out socket dropped; only 2 queued sockets remain

        // Round 3: repeated timeout drops its socket too without accumulating stuck work.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.last_success_age(), Some(REFRESH + MIN_ON_DEMAND));
        assert_eq!(live.load(Acquire), 1); // only 1 queued recovery socket remains

        // Round 4: clean dual-stack dump recovers with fresh IPv4 + IPv6 inventory.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.interface_of(new4).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(new6).as_deref(), Some("br0"));
        assert!(!ifs.is_local(lan6));
        assert!(ifs.is_local(new6));
        assert!(!crate::bypass::allowable_ip(new6, &ifs));
        assert_eq!(live.load(Acquire), 0);

        task.abort();
    }

    #[tokio::test]
    async fn netlink_transport_and_codec_loss_invalidates_refresh_even_with_clean_done() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let mon4: IpAddr = "192.168.2.1".parse().unwrap();
        let new4: IpAddr = "192.168.5.1".parse().unwrap();

        let clean_link_frames = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(3, "br1", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let clean_v4_frames = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(
                    addr_nlmsg(
                        3,
                        24,
                        vec![AddressAttribute::Address(mon4), AddressAttribute::Local(mon4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let clean_v6_frames = |seq: u32| {
            vec![FakeRecv::Datagram(encode_nlmsg(
                done_nlmsg(0, NLM_F_MULTIPART),
                seq,
            ))]
        };

        // Baseline: clean wire-encoded dump over BoundedSocket<FakeNetlinkSocket> succeeds.
        let ok = dump_on_socket(FakeNetlinkSocket::scripted(
            clean_link_frames,
            clean_v4_frames,
            clean_v6_frames,
        ))
        .await
        .expect("clean wire dump succeeds");
        assert!(!ok.report_truncated);
        assert!(!ok.local_addrs_truncated);
        assert_eq!(ok.table.names.get(&2).map(Arc::as_ref), Some("br0"));
        assert_eq!(ok.table.addrs.get(&lan4), Some(&2));
        assert_eq!(ok.table.addrs.get(&mon4), Some(&3));

        // 1. ENOBUFS during link dump followed by clean NLMSG_DONE (same poll) -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq)),
                        FakeRecv::Enobufs,
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "ENOBUFS before clean link NLMSG_DONE must fail"
        );

        // 2. ENOBUFS during address dump across separate polls followed by clean NLMSG_DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_link_frames,
                move |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        )),
                        FakeRecv::Yield,
                        FakeRecv::Enobufs,
                        FakeRecv::Yield,
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "ENOBUFS across polls before clean address NLMSG_DONE must fail"
        );

        // 3. Truncated netlink header followed by clean NLMSG_DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![
                        FakeRecv::Datagram(vec![32, 0, 0, 0, 16, 0, 2, 0]),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "truncated header followed by clean NLMSG_DONE must fail"
        );

        // 4. Truncated netlink payload followed by clean NLMSG_DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    let mut truncated = encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq);
                    truncated.truncate(24);
                    vec![
                        FakeRecv::Datagram(truncated),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "truncated payload followed by clean NLMSG_DONE must fail"
        );

        // 5. Valid message + trailing truncated bytes followed in next datagram by clean DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    let mut dgram = encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq);
                    dgram.extend_from_slice(&[28, 0, 0, 0, 16, 0, 2, 0]);
                    vec![
                        FakeRecv::Datagram(dgram),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "trailing truncated bytes before next datagram's clean NLMSG_DONE must fail"
        );

        // 6. Trailing truncated bytes in the same datagram after clean NLMSG_DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    let mut dgram = encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq);
                    dgram.extend_from_slice(&[28, 0, 0, 0, 16, 0, 2, 0]);
                    vec![FakeRecv::Datagram(dgram)]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "trailing truncated bytes after clean NLMSG_DONE must fail"
        );

        // 7. Corrupt NewLink payload + clean NLMSG_DONE in the same datagram -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        corrupt_route_frame(16, seq, 4),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "corrupt NewLink before clean NLMSG_DONE must fail"
        );

        // 8. Corrupt NewAddress payload + clean NLMSG_DONE in the next datagram -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_link_frames,
                |seq| {
                    vec![
                        FakeRecv::Datagram(corrupt_route_frame(20, seq, 2)),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "corrupt NewAddress followed by clean NLMSG_DONE must fail"
        );

        // 9. Corrupt message trailing after clean NLMSG_DONE in the same datagram -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_link_frames,
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        corrupt_route_frame(20, seq, 2),
                    ]))]
                },
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "corrupt message trailing after clean NLMSG_DONE must fail"
        );

        // 10. Oversized (> 256 KiB) datagram followed by clean NLMSG_DONE -> Err via BoundedSocket.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    let mut oversized = encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq);
                    oversized.resize(MAX_DATAGRAM_BYTES + 1, 0);
                    vec![
                        FakeRecv::Datagram(oversized),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "oversized datagram followed by clean NLMSG_DONE must fail"
        );

        // 11. Wire-serialized NLM_F_DUMP_INTR on NLMSG_DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR), seq),
                    ]))]
                },
                clean_v4_frames,
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "wire NLM_F_DUMP_INTR on NLMSG_DONE must fail"
        );

        // 12. Socket I/O error before NLMSG_DONE -> Err.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_link_frames,
                move |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(lan4)], NLM_F_MULTIPART),
                            seq,
                        )),
                        FakeRecv::IoError(io::ErrorKind::BrokenPipe),
                    ]
                },
                clean_v6_frames,
            ))
            .await
            .is_err(),
            "socket error before NLMSG_DONE must fail"
        );

        // End-to-end Interfaces::run_with lifecycle driven by BoundedSocket<FakeNetlinkSocket>:
        // clean -> ENOBUFS+DONE -> corrupt addr+DONE -> oversized+DONE -> clean recovery.
        let ifs = Interfaces::with_manual_clock();
        let sockets = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            FakeNetlinkSocket::scripted(clean_link_frames, clean_v4_frames, clean_v6_frames),
            FakeNetlinkSocket::scripted(
                |seq| {
                    vec![
                        FakeRecv::Datagram(encode_nlmsg(link_nlmsg(9, "partial0", NLM_F_MULTIPART), seq)),
                        FakeRecv::Enobufs,
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ),
            FakeNetlinkSocket::scripted(
                clean_link_frames,
                move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(5, 24, vec![AddressAttribute::Local(new4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        corrupt_route_frame(20, seq, 2),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                clean_v6_frames,
            ),
            FakeNetlinkSocket::scripted(
                |seq| {
                    let mut oversized = encode_nlmsg(link_nlmsg(9, "partial0", NLM_F_MULTIPART), seq);
                    oversized.resize(MAX_DATAGRAM_BYTES + 1, 0);
                    vec![
                        FakeRecv::Datagram(oversized),
                        FakeRecv::Datagram(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq)),
                    ]
                },
                clean_v4_frames,
                clean_v6_frames,
            ),
            FakeNetlinkSocket::scripted(
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(link_nlmsg(2, "wan0", NLM_F_MULTIPART), seq),
                        encode_nlmsg(link_nlmsg(5, "br0", NLM_F_MULTIPART), seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                5,
                                24,
                                vec![AddressAttribute::Address(new4), AddressAttribute::Local(new4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                clean_v6_frames,
            ),
        ])));
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let q = Arc::clone(&sockets);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let next = q.lock().unwrap().pop_front();
                async move {
                    let sock = next.ok_or_else(|| anyhow::anyhow!("exhausted"))?;
                    dump_on_socket(sock).await
                }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // Round 1: clean wire dump.
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(lan4).as_deref(), Some("br0"));

        // Round 2: ENOBUFS + clean NLMSG_DONE invalidates refresh, keeps restricted closed,
        // preserves prior exclusions & baseline client classification, never installs partial0.
        ifs.clock.advance(REFRESH);
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.name_of(9), None);
        assert_eq!(ifs.interface_of(lan4), None);
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(
            ifs.interface_for_client("192.168.2.10".parse().unwrap())
                .as_deref(),
            Some("br1")
        );
        assert!(!ifs.report().unwrap().available);

        // Round 3: corrupt NewAddress + clean NLMSG_DONE stays closed without installing new4.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert!(ifs.is_local(lan4));
        assert!(!ifs.is_local(new4));
        assert_eq!(ifs.last_success_age(), Some(REFRESH + MIN_ON_DEMAND));

        // Round 4: oversized (> 256 KiB) + clean NLMSG_DONE stays closed without installing partial0.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(2), None);
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(9), None);
        assert_eq!(ifs.last_success_age(), Some(REFRESH + MIN_ON_DEMAND * 2));

        // Round 5: clean wire dump recovers with updated mappings and exclusions.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(5), None);
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("wan0"));
        assert_eq!(ifs.name_of(5).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(new4).as_deref(), Some("br0"));
        assert!(!ifs.is_local(lan4));
        assert!(ifs.is_local(new4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 5, 255)));
        assert!(!ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(ifs.report().unwrap().available);

        task.abort();
    }

    #[tokio::test]
    async fn duplicate_addresses_do_not_starve_distinct_own_ips_or_subnets() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        // Case 1: One shared own IP across MAX_ENTRIES distinct interfaces fills the cumulative
        // inventory address cap (`held`), but `t.addrs` only has 1 distinct IP so subsequent
        // distinct own IPs (both same-family IPv4 and cross-family IPv6 on `br0`) are still
        // recorded for `is_local` and `interface_of`.
        let shared4: IpAddr = "10.0.0.1".parse().unwrap();
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let mut v4_addrs = Vec::with_capacity(MAX_ENTRIES + 2);
        for idx in 1..=u32::try_from(MAX_ENTRIES).unwrap() {
            v4_addrs.push(addr_nlmsg(
                idx,
                32,
                vec![
                    AddressAttribute::Address(shared4),
                    AddressAttribute::Local(shared4),
                ],
                NLM_F_MULTIPART,
            ));
        }
        v4_addrs.push(addr_nlmsg(
            5000,
            24,
            vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
            NLM_F_MULTIPART,
        ));
        v4_addrs.push(done_nlmsg(0, NLM_F_MULTIPART));

        let v6_addrs = vec![
            addr_nlmsg(5000, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
            done_nlmsg(0, NLM_F_MULTIPART),
        ];

        let dump = collect_dual_dump_streams(
            vec![
                link_nlmsg(5000, "br0", NLM_F_MULTIPART),
                done_nlmsg(0, NLM_F_MULTIPART),
            ],
            v4_addrs,
            v6_addrs,
        )
        .await
        .unwrap();
        assert_eq!(dump.addrs.len(), MAX_ENTRIES);
        assert!(dump.report_truncated);
        assert!(!dump.local_addrs_truncated);
        assert_eq!(dump.table.addrs.len(), 3);
        assert_eq!(dump.table.addrs.get(&lan4), Some(&5000));
        assert_eq!(dump.table.addrs.get(&lan6), Some(&5000));

        let ifs = Interfaces::new();
        ifs.apply_refresh(dump);
        assert!(!ifs.local_addrs_uncertain());
        for own in [lan4, lan6] {
            assert!(ifs.is_local(own));
            assert!(!crate::bypass::allowable_ip(own, &ifs));
            assert_eq!(ifs.interface_of(own).as_deref(), Some("br0"));
        }
        assert!(crate::bypass::allowable_ip(
            "93.184.216.34".parse().unwrap(),
            &ifs
        ));
        assert!(ifs.report().unwrap().truncated);

        // Case 2: MAX_ENTRIES identical duplicate address entries do not consume inventory,
        // `t.addrs`, or `t.nets` capacity and do not spuriously mark the dump truncated.
        let dup_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut dup_addrs = Vec::with_capacity(MAX_ENTRIES + 2);
        for _ in 0..MAX_ENTRIES {
            dup_addrs.push(addr_nlmsg(
                2,
                24,
                vec![AddressAttribute::Address(dup_ip), AddressAttribute::Local(dup_ip)],
                NLM_F_MULTIPART,
            ));
        }
        dup_addrs.push(addr_nlmsg(
            3,
            24,
            vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
            NLM_F_MULTIPART,
        ));
        dup_addrs.push(done_nlmsg(0, NLM_F_MULTIPART));

        let dup_dump = collect_dump_streams(
            vec![
                link_nlmsg(2, "br0", NLM_F_MULTIPART),
                link_nlmsg(3, "br1", NLM_F_MULTIPART),
                done_nlmsg(0, NLM_F_MULTIPART),
            ],
            dup_addrs,
        )
        .await
        .unwrap();
        assert!(!dup_dump.report_truncated);
        assert!(!dup_dump.local_addrs_truncated);
        assert_eq!(dup_dump.addrs.len(), 2);
        assert_eq!(dup_dump.table.addrs.len(), 2);
        assert_eq!(dup_dump.table.nets.len(), 2);

        let ifs2 = Interfaces::new();
        ifs2.apply_refresh(dup_dump);
        assert!(!ifs2.local_addrs_uncertain());
        assert!(ifs2.is_local(dup_ip));
        assert!(ifs2.is_local(lan4));
        assert_eq!(ifs2.interface_of(dup_ip).as_deref(), Some("br0"));
        assert_eq!(ifs2.interface_of(lan4).as_deref(), Some("br1"));
        assert_eq!(
            ifs2.interface_for_client("192.168.1.25".parse().unwrap())
                .as_deref(),
            Some("br1")
        );
        assert!(ifs2.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!ifs2.report().unwrap().truncated);

        // Case 3: MAX_ENTRIES distinct IPs in one /16 subnet fill `held` and `t.addrs`, but
        // deduplicated `t.nets` only holds 1 subnet so another interface's client subnet and
        // directed broadcast are still recorded; local-address truncation marks enforcement
        // uncertain so temporary allows fail closed for omitted or unverified IPs.
        let other_lan: IpAddr = "192.168.9.1".parse().unwrap();
        let mut subnet_addrs = Vec::with_capacity(MAX_ENTRIES + 2);
        for i in 0..u32::try_from(MAX_ENTRIES).unwrap() {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a01_0001 + i));
            subnet_addrs.push(addr_nlmsg(
                2,
                16,
                vec![AddressAttribute::Address(ip), AddressAttribute::Local(ip)],
                NLM_F_MULTIPART,
            ));
        }
        subnet_addrs.push(addr_nlmsg(
            3,
            24,
            vec![
                AddressAttribute::Address(other_lan),
                AddressAttribute::Local(other_lan),
            ],
            NLM_F_MULTIPART,
        ));
        subnet_addrs.push(done_nlmsg(0, NLM_F_MULTIPART));

        let subnet_dump = collect_dump_streams(
            vec![
                link_nlmsg(2, "br0", NLM_F_MULTIPART),
                link_nlmsg(3, "br1", NLM_F_MULTIPART),
                done_nlmsg(0, NLM_F_MULTIPART),
            ],
            subnet_addrs,
        )
        .await
        .unwrap();
        assert!(subnet_dump.report_truncated);
        assert!(subnet_dump.local_addrs_truncated);
        assert_eq!(subnet_dump.addrs.len(), MAX_ENTRIES);
        assert_eq!(subnet_dump.table.addrs.len(), MAX_ENTRIES);
        assert_eq!(subnet_dump.table.nets.len(), 2);

        let ifs3 = Interfaces::new();
        ifs3.apply_refresh(subnet_dump);
        assert!(ifs3.local_addrs_uncertain());
        assert_eq!(ifs3.local_membership(other_lan), LocalMembership::Uncertain);
        assert!(!crate::bypass::allowable_ip(other_lan, &ifs3));
        assert_eq!(
            ifs3.interface_for_client("192.168.9.42".parse().unwrap())
                .as_deref(),
            Some("br1")
        );
        assert!(ifs3.is_local_broadcast(Ipv4Addr::new(192, 168, 9, 255)));
        assert!(ifs3.report().unwrap().truncated);
    }

    /// Builds a Linux `AF_MCTP` `RTM_NEWADDR` wire frame (`net/mctp/device.c:mctp_fill_addrinfo`):
    /// 16-byte `nlmsghdr` + 8-byte `ifaddrmsg` + raw attribute bytes.
    fn mctp_raw_addr_frame(index: u32, prefix_len: u8, nlas: &[u8], flags: u16, seq: u32) -> Vec<u8> {
        use rtnetlink::packet_core::Emitable;

        let hdr = AddressHeader {
            family: AddressFamily::Mctp,
            prefix_len,
            index,
            ..Default::default()
        };
        let total = NETLINK_HEADER_LEN + hdr.buffer_len() + nlas.len();
        let mut raw = vec![0u8; total];
        let mut nb = NetlinkBuffer::new(&mut raw);
        nb.set_length(u32::try_from(total).unwrap());
        nb.set_message_type(RTM_NEWADDR);
        nb.set_flags(flags);
        nb.set_sequence_number(seq);
        nb.set_port_number(0);
        hdr.emit(&mut raw[NETLINK_HEADER_LEN..NETLINK_HEADER_LEN + hdr.buffer_len()]);
        raw[NETLINK_HEADER_LEN + hdr.buffer_len()..].copy_from_slice(nlas);
        raw
    }

    /// Kernel-shaped `mctp_fill_addrinfo` wire frame (`net/mctp/device.c`): emits both
    /// `nla_put_u8(skb, IFA_LOCAL, eid)` and `nla_put_u8(skb, IFA_ADDRESS, eid)` with the same
    /// 1-byte EID (each a 5-byte NLA padded to 8 bytes).
    fn mctp_addr_frame(index: u32, eid: u8, flags: u16, seq: u32) -> Vec<u8> {
        let mut nlas = encode_nla(IFA_LOCAL, &[eid]);
        nlas.extend_from_slice(&encode_nla(IFA_ADDRESS, &[eid]));
        mctp_raw_addr_frame(index, 0, &nlas, flags, seq)
    }

    #[tokio::test]
    async fn ipv4_and_mctp_fallback_succeeds_without_masking_incomplete_ipv6_inventory() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let extra4: IpAddr = "10.9.9.9".parse().unwrap();
        let ppp_local: IpAddr = "10.0.0.1".parse().unwrap();
        let ppp_peer: IpAddr = "10.0.0.2".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let afnosupp = -rustix::io::Errno::AFNOSUPPORT.raw_os_error();

        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(4, "ppp0", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(7, "mctpi2c0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let empty_done = |seq: u32| {
            vec![FakeRecv::Datagram(encode_nlmsg(
                done_nlmsg(0, NLM_F_MULTIPART),
                seq,
            ))]
        };
        let v4_and_ptp = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(
                    addr_nlmsg(
                        4,
                        32,
                        vec![
                            AddressAttribute::Address(ppp_peer),
                            AddressAttribute::Local(ppp_local),
                        ],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };

        // 1. Realistic IPv4-only Linux host (`ipv6.disable=1` + `CONFIG_MCTP=y`): `AF_INET6`
        // falls through `PF_UNSPEC` `rtnl_dump_all`, emitting the complete `AF_INET` inventory
        // followed by kernel-shaped `AF_MCTP` `mctp_fill_addrinfo` records (matching 1-byte
        // `IFA_LOCAL` + `IFA_ADDRESS` EIDs) and clean `DONE(0)`.
        for (label, v6_fallback) in [
            (
                "IPv4 then MCTP (kernel rtnl_dump_all order, multiple EIDs)",
                Box::new(move |seq| {
                    let mut with_flags = encode_nla(IFA_LOCAL, &[9]);
                    with_flags.extend_from_slice(&encode_nla(IFA_ADDRESS, &[9]));
                    with_flags.extend_from_slice(&encode_nla(8, &0u32.to_ne_bytes()));
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        mctp_raw_addr_frame(7, 0, &with_flags, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }) as ExchangeFn,
            ),
            (
                "MCTP (unpadded trailing 5-byte IFA_ADDRESS NLA) before complete IPv4 fallback",
                Box::new(move |seq| {
                    let mut unpadded_tail = encode_nla(IFA_LOCAL, &[12]);
                    unpadded_tail.extend_from_slice(&[5, 0, 1, 0, 12]);
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        mctp_raw_addr_frame(7, 0, &unpadded_tail, NLM_F_MULTIPART, seq),
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }) as ExchangeFn,
            ),
        ] {
            let dump = dump_on_socket(FakeNetlinkSocket::scripted(clean_links, v4_and_ptp, v6_fallback))
                .await
                .unwrap_or_else(|e| panic!("expected IPv4 + MCTP fallback ({label}) to succeed: {e}"));
            assert!(!dump.report_truncated);
            assert!(!dump.local_addrs_truncated);
            assert_eq!(dump.addrs.len(), 2);
            assert_eq!(dump.table.addrs.len(), 2);
            assert_eq!(dump.table.addrs.get(&lan4), Some(&2));
            assert_eq!(dump.table.addrs.get(&ppp_local), Some(&4));
        }

        // 2. Fail-closed checks: MCTP must NEVER mask an incomplete/missing IPv6 inventory or
        // bypass strict wire/framing validation.
        let mctp_v6_failures: Vec<(&str, ExchangeFn)> = vec![
            (
                "MCTP-only in AF_INET6 dump without matching IPv4 fallback",
                Box::new(|seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "partial IPv4 + MCTP in AF_INET6 dump (missing PtP IPv4 address)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "extra unknown IPv4 + MCTP in AF_INET6 dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(2, 24, vec![AddressAttribute::Local(extra4)], NLM_F_MULTIPART),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "mixed AF_INET6 then AF_MCTP in AF_INET6 dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "mixed AF_MCTP then AF_INET6 in AF_INET6 dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "mixed AF_INET + AF_MCTP + AF_INET6 in AF_INET6 dump",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP missing IFA_LOCAL (metadata-only)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &[], NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP missing IFA_ADDRESS (IFA_LOCAL only)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &encode_nla(IFA_LOCAL, &[8]), NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP missing IFA_LOCAL (IFA_ADDRESS only)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &encode_nla(IFA_ADDRESS, &[8]), NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with mismatched IFA_LOCAL and IFA_ADDRESS EIDs",
                Box::new(move |seq| {
                    let mut nlas = encode_nla(IFA_LOCAL, &[8]);
                    nlas.extend_from_slice(&encode_nla(IFA_ADDRESS, &[9]));
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &nlas, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with 4-byte IFA_LOCAL",
                Box::new(move |seq| {
                    let mut nlas = encode_nla(IFA_LOCAL, &[192, 168, 1, 1]);
                    nlas.extend_from_slice(&encode_nla(IFA_ADDRESS, &[8]));
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &nlas, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with 4-byte IFA_ADDRESS",
                Box::new(move |seq| {
                    let mut nlas = encode_nla(IFA_LOCAL, &[8]);
                    nlas.extend_from_slice(&encode_nla(IFA_ADDRESS, &[192, 168, 1, 1]));
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &nlas, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with conflicting duplicate IFA_LOCAL EIDs",
                Box::new(move |seq| {
                    let mut nlas = encode_nla(IFA_LOCAL, &[8]);
                    nlas.extend_from_slice(&encode_nla(IFA_LOCAL, &[9]));
                    nlas.extend_from_slice(&encode_nla(IFA_ADDRESS, &[8]));
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &nlas, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with non-zero prefix_len",
                Box::new(move |seq| {
                    let mut nlas = encode_nla(IFA_LOCAL, &[8]);
                    nlas.extend_from_slice(&encode_nla(IFA_ADDRESS, &[8]));
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 8, &nlas, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with zero interface index",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_addr_frame(0, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "malformed AF_MCTP with truncated NLA padding",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_raw_addr_frame(7, 0, &[5, 0, 2, 0, 8, 0], NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_MCTP trailing after clean NLMSG_DONE in same datagram",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                    ]))]
                }),
            ),
            (
                "interrupted IPv4 + MCTP fallback (NLM_F_DUMP_INTR)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        encode_nlmsg(
                            addr_nlmsg(
                                4,
                                32,
                                vec![
                                    AddressAttribute::Address(ppp_peer),
                                    AddressAttribute::Local(ppp_local),
                                ],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR), seq),
                    ]))]
                }),
            ),
        ];
        for (label, v6_fn) in mctp_v6_failures {
            assert!(
                dump_on_socket(FakeNetlinkSocket::scripted(clean_links, v4_and_ptp, v6_fn))
                    .await
                    .is_err(),
                "must fail closed on {label}"
            );
        }

        // AF_MCTP in AF_INET6 when AF_INET returned empty or EAFNOSUPPORT -> fail closed.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(clean_links, empty_done, |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },))
            .await
            .is_err(),
            "AF_MCTP in AF_INET6 when AF_INET was empty must fail closed"
        );
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                move |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        kernel_addr_error_nlmsg(afnosupp, seq, AddressFamily::Inet, true, &[]),
                        seq,
                    ))]
                },
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
            ))
            .await
            .is_err(),
            "AF_MCTP in AF_INET6 when AF_INET was unsupported must fail closed"
        );

        // AF_MCTP in GetLink or GetAddress(AF_INET) -> fail closed.
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                v4_and_ptp,
                empty_done,
            ))
            .await
            .is_err(),
            "AF_MCTP inside link dump must fail closed"
        );
        assert!(
            dump_on_socket(FakeNetlinkSocket::scripted(
                clean_links,
                move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        mctp_addr_frame(7, 8, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                empty_done,
            ))
            .await
            .is_err(),
            "AF_MCTP inside AF_INET dump must fail closed"
        );
    }

    #[test]
    fn blocked_socket_open_and_send_cannot_publish_late_dumps() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;
        use std::sync::atomic::AtomicUsize;

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();

        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let clean_v4 = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let clean_v6 = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };

        // A synchronously blocked RTNL syscall inside `open_socket` or `poll_send_to` that
        // outlasts Tokio's timeout and then finishes cleanly must still be rejected by
        // `dump_with_timeout`'s elapsed-time check and drop its socket synchronously.
        let live = Arc::new(AtomicUsize::new(0));
        let (sock_open_block, probe_open) = FakeNetlinkSocket::scripted_exchanges_with_probe(
            vec![Box::new(clean_links), Box::new(clean_v4), Box::new(clean_v6)],
            Some(Arc::clone(&live)),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let err = runtime
            .block_on(dump_with_timeout(Duration::from_millis(15), move || {
                std::thread::sleep(Duration::from_millis(35));
                Ok(sock_open_block)
            }))
            .err()
            .expect("late dump after blocked socket open must be rejected");
        assert!(
            err.to_string().contains("deadline") || err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(probe_open.dropped.load(Acquire));
        assert_eq!(live.load(Acquire), 0);

        let (sock_send_block, probe_send) = FakeNetlinkSocket::scripted_exchanges_with_probe(
            vec![
                Box::new(clean_links),
                Box::new(clean_v4),
                Box::new(move |seq| {
                    std::thread::sleep(Duration::from_millis(35));
                    clean_v6(seq)
                }),
            ],
            Some(Arc::clone(&live)),
        );
        let err = runtime
            .block_on(dump_with_timeout(Duration::from_millis(15), move || {
                Ok(sock_send_block)
            }))
            .err()
            .expect("late dump after blocked RTNL send must be rejected");
        assert!(
            err.to_string().contains("deadline") || err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(probe_send.dropped.load(Acquire));
        assert_eq!(live.load(Acquire), 0);
    }

    #[tokio::test]
    async fn blocked_rtnl_syscall_expires_admission_independently_and_discards_late_results() {
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();
        let stale_ip: IpAddr = "10.77.0.1".parse().unwrap();
        let new4: IpAddr = "192.168.5.1".parse().unwrap();
        let new6: IpAddr = "fd00:5::1".parse().unwrap();

        // - Admission expires independently at `MAX_MAPPING_AGE` even when no refresh runs.
        // - Admission expires independently at `DUMP_TIMEOUT` while a blocked refresh is still in
        //   flight (even well before `MAX_MAPPING_AGE`).
        // - When the blocked refresh finishes late with `Ok(stale_dump)`, stale mappings are
        //   discarded instead of republished, last-good exclusions stay intact, and a later
        //   on-time refresh recovers cleanly.
        let ifs = Interfaces::with_manual_clock();
        let attempts = Arc::new(AtomicU64::new(0));
        let round3_started = Arc::new(Notify::new());
        let round3_release = Arc::new(Notify::new());
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();

        let a = Arc::clone(&attempts);
        let r3_start = Arc::clone(&round3_started);
        let r3_rel = Arc::clone(&round3_release);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let n = a.fetch_add(1, Relaxed);
                let r3_start = Arc::clone(&r3_start);
                let r3_rel = Arc::clone(&r3_rel);
                async move {
                    match n {
                        0 | 1 => Ok(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2), (lan6, 64, 2)])),
                        2 => {
                            // Simulates an RTNL syscall blocked past DUMP_TIMEOUT that eventually
                            // returns `Ok` with stale/obsolete mappings.
                            r3_start.notify_one();
                            r3_rel.notified().await;
                            Ok(dump_for(vec![link(9, "stale0")], vec![(stale_ip, 24, 9)]))
                        }
                        _ => Ok(dump_for(
                            vec![link(5, "wan0")],
                            vec![(new4, 24, 5), (new6, 64, 5)],
                        )),
                    }
                }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // Round 1 at t = 0: clean refresh.
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(lan4).as_deref(), Some("br0"));
        assert!(ifs.report().unwrap().available);

        // At exact MAX_MAPPING_AGE boundary (t = 35s), mappings are still valid.
        ifs.clock.advance(MAX_MAPPING_AGE);
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));

        // 1ms past MAX_MAPPING_AGE (no refresh ran): admission expires independently, while
        // last-good defensive exclusions and client classification remain intact.
        ifs.clock.advance(Duration::from_millis(1));
        assert!(!ifs.available());
        assert!(!ifs.snapshot().available());
        assert_eq!(ifs.snapshot().name_of(2), None);
        assert!(!ifs.report().unwrap().available);
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local(lan6));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(
            ifs.interface_for_client("192.168.1.20".parse().unwrap())
                .as_deref(),
            Some("br0")
        );

        // Lookup miss wakes Round 2 on-demand at t = 35_001ms -> recovers cleanly.
        assert_eq!(ifs.interface_of(lan4), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 2);
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert!(ifs.report().unwrap().available);

        // Start on-demand Round 3 at t = 38_001ms (3s later, 32s before valid_until): blocks.
        ifs.clock.advance(Duration::from_secs(3));
        assert_eq!(ifs.name_of(99), None);
        round3_started.notified().await;
        assert_eq!(attempts.load(Relaxed), 3);

        // Within DUMP_TIMEOUT (t + 5s): still available while refresh is in flight.
        ifs.clock.advance(DUMP_TIMEOUT);
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));

        // 1ms past in-flight DUMP_TIMEOUT (while Round 3 is STILL blocked!): admission expires
        // independently even though valid_until is still 27s away.
        ifs.clock.advance(Duration::from_millis(1));
        assert!(!ifs.available());
        assert!(!ifs.snapshot().available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.interface_of(lan4), None);
        assert!(!ifs.report().unwrap().available);
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local(lan6));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(
            attempts.load(Relaxed),
            3,
            "blocked refresh must not spawn duplicate attempts"
        );

        // 7s later (12s total in flight), Round 3 finishes late with `Ok(stale_dump)`:
        // stale0 / stale_ip MUST be discarded, never republished!
        ifs.clock.advance(Duration::from_secs(7));
        round3_release.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(9), None);
        assert_eq!(ifs.interface_of(stale_ip), None);
        assert!(!ifs.is_local(stale_ip));
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local(lan6));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        let late_report = ifs.report().unwrap();
        assert!(!late_report.available);
        assert!(late_report.items.iter().all(|i| i.name != "stale0"));
        assert_eq!(
            ifs.last_success_age(),
            Some(Duration::from_secs(3) + DUMP_TIMEOUT + Duration::from_millis(1) + Duration::from_secs(7))
        );

        // After MIN_ON_DEMAND cooldown, Round 4 succeeds on time and recovers cleanly.
        ifs.clock.advance(MIN_ON_DEMAND);
        assert_eq!(ifs.name_of(5), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 4);
        assert!(ifs.available());
        assert_eq!(ifs.name_of(5).as_deref(), Some("wan0"));
        assert_eq!(ifs.interface_of(new4).as_deref(), Some("wan0"));
        assert_eq!(ifs.interface_of(new6).as_deref(), Some("wan0"));
        assert!(!ifs.is_local(lan4));
        assert!(ifs.is_local(new4));
        assert!(ifs.is_local(new6));
        assert!(ifs.report().unwrap().available);

        task.abort();
    }

    #[tokio::test]
    async fn oversized_local_address_dump_tracks_enforcement_uncertainty_separately_from_report_truncation() {
        use rtnetlink::packet_core::NLM_F_MULTIPART;

        let ext4: IpAddr = "93.184.216.34".parse().unwrap();
        let ext6: IpAddr = "2001:db8::99".parse().unwrap();
        let old_own4: IpAddr = "192.168.1.1".parse().unwrap();
        let old_own6: IpAddr = "fd00::1".parse().unwrap();

        // 1. Report truncation WITHOUT enforcement uncertainty: 80 distinct addresses on one
        // interface exceeds `MAX_INTERFACE_ADDRESSES` (64) so `InterfaceReport.truncated == true`,
        // but stays well under `MAX_ENTRIES` (4096) so `local_addrs_uncertain() == false` and
        // temporary allows for non-local IPs remain permitted.
        let mut eighty_v4 = Vec::with_capacity(81);
        for i in 0..80u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a30_0001 + i));
            eighty_v4.push(addr_nlmsg(
                2,
                24,
                vec![AddressAttribute::Address(ip), AddressAttribute::Local(ip)],
                NLM_F_MULTIPART,
            ));
        }
        eighty_v4.push(done_nlmsg(0, NLM_F_MULTIPART));
        let dump_report_only = collect_dump_streams(
            vec![
                link_nlmsg(2, "br0", NLM_F_MULTIPART),
                done_nlmsg(0, NLM_F_MULTIPART),
            ],
            eighty_v4,
        )
        .await
        .unwrap();
        assert!(!dump_report_only.report_truncated);
        assert!(!dump_report_only.local_addrs_truncated);
        let ifs = Interfaces::new();
        ifs.apply_refresh(dump_report_only);
        assert!(ifs.available());
        assert!(ifs.report().unwrap().truncated);
        assert!(!ifs.local_addrs_uncertain());
        assert_eq!(
            ifs.local_membership("10.48.0.1".parse().unwrap()),
            LocalMembership::Local
        );
        assert_eq!(ifs.local_membership(ext4), LocalMembership::NotLocal);
        assert!(!crate::bypass::allowable_ip("10.48.0.1".parse().unwrap(), &ifs));
        assert!(crate::bypass::allowable_ip(ext4, &ifs));
        assert!(crate::bypass::firewall_target_ip(ext4, &ifs));

        // 2. Round 1: healthy complete dump establishes previously known local addresses
        // `old_own4` and `old_own6`.
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(dump_for(
            vec![link(2, "br0")],
            vec![(old_own4, 24, 2), (old_own6, 64, 2)],
        ));
        assert!(!ifs.local_addrs_uncertain());
        assert_eq!(ifs.local_membership(old_own4), LocalMembership::Local);
        assert_eq!(ifs.local_membership(old_own6), LocalMembership::Local);
        assert_eq!(ifs.local_membership(ext4), LocalMembership::NotLocal);
        assert!(!crate::bypass::allowable_ip(old_own4, &ifs));
        assert!(!crate::bypass::allowable_ip(old_own6, &ifs));
        assert!(crate::bypass::allowable_ip(ext4, &ifs));

        // Round 2: healthy dump over MAX_ENTRIES (4096) distinct local addresses omits previously
        // known `old_own4` and `old_own6` past the cap. Enforcement uncertainty is recorded so
        // temporary allows fail closed for both the omitted local addresses and unverified IPs,
        // while firewall answer confirmation still treats unverified unicast destinations as
        // confirmable targets.
        let mut overflow_v4 = Vec::with_capacity(MAX_ENTRIES + 2);
        for i in 0..u32::try_from(MAX_ENTRIES).unwrap() {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a40_0001 + i));
            overflow_v4.push(addr_nlmsg(
                2,
                16,
                vec![AddressAttribute::Address(ip), AddressAttribute::Local(ip)],
                NLM_F_MULTIPART,
            ));
        }
        overflow_v4.push(addr_nlmsg(
            2,
            24,
            vec![
                AddressAttribute::Address(old_own4),
                AddressAttribute::Local(old_own4),
            ],
            NLM_F_MULTIPART,
        ));
        overflow_v4.push(done_nlmsg(0, NLM_F_MULTIPART));
        let overflow_v6 = vec![
            addr_nlmsg(2, 64, vec![AddressAttribute::Address(old_own6)], NLM_F_MULTIPART),
            done_nlmsg(0, NLM_F_MULTIPART),
        ];
        let dump_overflow = collect_dual_dump_streams(
            vec![
                link_nlmsg(2, "br0", NLM_F_MULTIPART),
                done_nlmsg(0, NLM_F_MULTIPART),
            ],
            overflow_v4,
            overflow_v6,
        )
        .await
        .unwrap();
        assert!(dump_overflow.report_truncated);
        assert!(dump_overflow.local_addrs_truncated);
        assert_eq!(dump_overflow.table.addrs.len(), MAX_ENTRIES);

        ifs.apply_refresh(dump_overflow);
        assert!(ifs.available());
        assert!(ifs.local_addrs_uncertain());
        assert!(ifs.report().unwrap().truncated);

        let kept_own: IpAddr = "10.64.0.1".parse().unwrap();
        assert_eq!(ifs.local_membership(kept_own), LocalMembership::Local);
        assert_eq!(
            ifs.local_membership("127.0.0.1".parse().unwrap()),
            LocalMembership::Local
        );
        assert!(!crate::bypass::allowable_ip(kept_own, &ifs));
        assert!(!crate::bypass::firewall_target_ip(kept_own, &ifs));

        for omitted_or_unverified in [old_own4, old_own6, ext4, ext6] {
            assert_eq!(
                ifs.local_membership(omitted_or_unverified),
                LocalMembership::Uncertain,
                "{omitted_or_unverified} must be uncertain under local address truncation"
            );
            assert!(
                !crate::bypass::allowable_ip(omitted_or_unverified, &ifs),
                "temporary allow must fail closed for uncertain IP {omitted_or_unverified}"
            );
        }
        assert_eq!(ifs.interface_of(old_own4), None);
        assert_eq!(ifs.interface_of(old_own6), None);
        assert!(crate::bypass::firewall_target_ip(ext4, &ifs));
        assert!(crate::bypass::firewall_target_ip(ext6, &ifs));

        // Round 3: a subsequent failed refresh preserves local-address uncertainty alongside the
        // last-known table rather than clearing it.
        ifs.mark_unavailable();
        assert!(!ifs.available());
        assert!(ifs.local_addrs_uncertain());
        assert_eq!(ifs.local_membership(old_own4), LocalMembership::Uncertain);
        assert!(!crate::bypass::allowable_ip(old_own4, &ifs));
        assert!(!crate::bypass::allowable_ip(ext4, &ifs));

        // Round 4: a healthy complete dump under MAX_ENTRIES clears uncertainty and restores
        // temporary allows for verified non-local unicast IPs.
        ifs.apply_refresh(dump_for(
            vec![link(2, "br0")],
            vec![(old_own4, 24, 2), (old_own6, 64, 2)],
        ));
        assert!(ifs.available());
        assert!(!ifs.local_addrs_uncertain());
        assert_eq!(ifs.local_membership(old_own4), LocalMembership::Local);
        assert_eq!(ifs.local_membership(ext4), LocalMembership::NotLocal);
        assert!(!crate::bypass::allowable_ip(old_own4, &ifs));
        assert!(crate::bypass::allowable_ip(ext4, &ifs));
    }

    #[tokio::test]
    async fn coherent_state_swaps_never_reopen_stale_admission_on_start_timeout_or_cancel() {
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let wan4: IpAddr = "192.168.5.1".parse().unwrap();

        // 1. Starting a refresh after MAX_MAPPING_AGE expiry collapses into `Unavailable` and
        // never reopens stale admission while in flight; canceling an in-flight refresh after
        // `DUMP_TIMEOUT` also stays `Unavailable` even while `valid_until_ms` is still far ahead.
        let ifs = Interfaces::with_manual_clock();
        let attempts = Arc::new(AtomicU64::new(0));
        let round2_started = Arc::new(Notify::new());
        let round2_release = Arc::new(Notify::new());
        let round4_started = Arc::new(Notify::new());
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();

        let a = Arc::clone(&attempts);
        let r2_start = Arc::clone(&round2_started);
        let r2_rel = Arc::clone(&round2_release);
        let r4_start = Arc::clone(&round4_started);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with(
            move || {
                let n = a.fetch_add(1, Relaxed);
                let r2_start = Arc::clone(&r2_start);
                let r2_rel = Arc::clone(&r2_rel);
                let r4_start = Arc::clone(&r4_start);
                async move {
                    match n {
                        0 => Ok(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)])),
                        1 => {
                            r2_start.notify_one();
                            r2_rel.notified().await;
                            Err(anyhow::anyhow!("simulated netlink error"))
                        }
                        2 => Ok(dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)])),
                        _ => {
                            r4_start.notify_one();
                            std::future::pending().await
                        }
                    }
                }
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        // Round 1 succeeds at t = 0 (`valid_until = 35s`).
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));

        // Expire past MAX_MAPPING_AGE (`t = 35_001ms`), then start Round 2 via lookup miss.
        ifs.clock.advance(MAX_MAPPING_AGE + Duration::from_millis(1));
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        round2_started.notified().await;
        assert_eq!(attempts.load(Relaxed), 2);
        // While Round 2 is in flight, stale admission MUST stay closed (never reopened by start).
        assert!(!ifs.available());
        assert!(!ifs.snapshot().available());
        assert_eq!(ifs.snapshot().name_of(2), None);
        assert!(!ifs.report().unwrap().available);
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));

        // Round 2 fails cleanly; state remains unavailable.
        round2_release.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());

        // Round 3 succeeds at `t = 38_001ms` (`valid_until = 73_001ms`), replacing `br0` with `wan0`.
        ifs.clock.advance(Duration::from_secs(3));
        assert_eq!(ifs.name_of(5), None);
        done_rx.recv().await.unwrap();
        assert_eq!(attempts.load(Relaxed), 3);
        let snap = ifs.snapshot();
        assert!(snap.available());
        assert_eq!(snap.name_of(5).as_deref(), Some("wan0"));
        assert_eq!(snap.name_of(2), None);
        let (rep, stamp) = ifs.report_stamped();
        assert_eq!(stamp.available, Some(true));
        assert_eq!(rep.unwrap().items[0].name, "wan0");

        // Advance 3s (`t = 41_001ms`, 32s left on `valid_until`), start Round 4 (`deadline = 46_001ms`).
        ifs.clock.advance(Duration::from_secs(3));
        assert_eq!(ifs.name_of(99), None);
        round4_started.notified().await;
        assert_eq!(attempts.load(Relaxed), 4);
        // Advance 1ms past `DUMP_TIMEOUT` (`t = 46_002ms`): expired while `valid_until` is 27s away.
        ifs.clock.advance(DUMP_TIMEOUT + Duration::from_millis(1));
        assert!(!ifs.available());
        assert!(!ifs.report().unwrap().available);

        // Cancel the refresh task mid-flight: `ClearRefreshing::drop` MUST NOT reopen stale
        // admission even though `valid_until_ms` is still 27s in the future!
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!ifs.available());
        assert!(!ifs.snapshot().available());
        assert_eq!(ifs.name_of(5), None);
        assert_eq!(ifs.interface_of(wan4), None);
        assert!(!ifs.report().unwrap().available);
        assert!(ifs.is_local(wan4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 5, 255)));

        // 2. Canceling an in-flight refresh BEFORE `DUMP_TIMEOUT` caps `valid_until_ms` at the
        // cancelled refresh's deadline rather than extending validity back to the old window.
        let ifs2 = Interfaces::with_manual_clock();
        let r2_started = Arc::new(Notify::new());
        let p2 = Arc::new(Notify::new());
        let (done2_tx, mut done2_rx) = tokio::sync::mpsc::unbounded_channel();
        let attempts2 = Arc::new(AtomicU64::new(0));
        let a2 = Arc::clone(&attempts2);
        let r2_s = Arc::clone(&r2_started);
        let p2_c = Arc::clone(&p2);
        let task2 = tokio::spawn(Arc::clone(&ifs2).run_with(
            move || {
                let n = a2.fetch_add(1, Relaxed);
                let r2_s = Arc::clone(&r2_s);
                async move {
                    if n == 0 {
                        Ok(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]))
                    } else {
                        r2_s.notify_one();
                        std::future::pending().await
                    }
                }
            },
            move || {
                done2_tx.send(()).ok();
                let p2_c = Arc::clone(&p2_c);
                async move { p2_c.notified().await }
            },
        ));
        done2_rx.recv().await.unwrap();
        assert!(ifs2.available());

        // Start Round 2 at t = 3s (`deadline = 8s`, while `valid_until = 35s`), abort at t = 4s.
        ifs2.clock.advance(Duration::from_secs(3));
        assert_eq!(ifs2.name_of(99), None);
        r2_started.notified().await;
        ifs2.clock.advance(Duration::from_secs(1));
        assert!(ifs2.available());
        task2.abort();
        assert!(task2.await.unwrap_err().is_cancelled());

        // Still fresh through t = 8s, then expires at t = 8_001ms (capped at `deadline`).
        ifs2.clock.advance(Duration::from_secs(4));
        assert!(ifs2.available());
        ifs2.clock.advance(Duration::from_millis(1));
        assert!(!ifs2.available());
        assert!(!ifs2.report().unwrap().available);
        assert_eq!(ifs2.name_of(2), None);
    }

    #[tokio::test]
    async fn publication_and_reader_linearization_across_uncontended_delay_and_both_orderings() {
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let wan4: IpAddr = "192.168.5.1".parse().unwrap();
        let overdue4: IpAddr = "10.88.0.1".parse().unwrap();
        let late4: IpAddr = "10.99.0.1".parse().unwrap();
        let ext4: IpAddr = "93.184.216.34".parse().unwrap();
        let timeout_ms = picket_api::duration::as_millis_u64(DUMP_TIMEOUT);

        // 1. Deterministic clock advancement during inventory/broadcast preparation inside
        // `run_with_prepare` (uncontended — no competing writers):
        // - Round 1 (t = 0): succeeds (`br0`, `lan4`).
        // - Round 2 (t = 3_000ms, deadline = 8_000ms): `fetch` finishes at t = 7_500ms, then
        //   preparation advances clock by +500ms to EXACT deadline (t = 8_000ms) -> succeeds!
        // - Round 3 (t = 11_000ms, deadline = 16_000ms): `fetch` finishes at t = 15_500ms (before
        //   deadline!), then preparation advances clock by +501ms to t = 16_001ms (1ms PAST
        //   deadline!) -> refused at commit boundary; never reopens admission; keeps prior table
        //   (`wan0`), prior exclusions, `local_addrs_uncertain`, report items (marked unavailable),
        //   and prior `last_success_ms`!
        let ifs = Interfaces::with_manual_clock();
        let round = Arc::new(AtomicU64::new(0));
        let periodic = Arc::new(Notify::new());
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();

        let r_fetch = Arc::clone(&round);
        let ifs_fetch = Arc::clone(&ifs);
        let r_prep = Arc::clone(&round);
        let ifs_prep = Arc::clone(&ifs);
        let p = Arc::clone(&periodic);
        let task = tokio::spawn(Arc::clone(&ifs).run_with_prepare(
            move || {
                let n = r_fetch.fetch_add(1, Relaxed);
                let ifs_fetch = Arc::clone(&ifs_fetch);
                async move {
                    match n {
                        0 => Ok(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)])),
                        1 => {
                            ifs_fetch.clock.advance(Duration::from_millis(4_500));
                            let mut d = dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)]);
                            d.local_addrs_truncated = true;
                            Ok(d)
                        }
                        _ => {
                            ifs_fetch.clock.advance(Duration::from_millis(4_500));
                            Ok(dump_for(vec![link(9, "overdue0")], vec![(overdue4, 24, 9)]))
                        }
                    }
                }
            },
            move |dump| {
                let n = r_prep.load(Relaxed);
                let prepared = prepare_refresh(dump);
                match n {
                    2 => ifs_prep.clock.advance(Duration::from_millis(500)),
                    3 => ifs_prep.clock.advance(Duration::from_millis(501)),
                    _ => {}
                }
                prepared
            },
            move || {
                done_tx.send(()).ok();
                let p = Arc::clone(&p);
                async move { p.notified().await }
            },
        ));

        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.last_success_age(), Some(Duration::ZERO));

        ifs.clock.advance(Duration::from_secs(3));
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(ifs.available());
        assert_eq!(ifs.name_of(5).as_deref(), Some("wan0"));
        assert_eq!(ifs.name_of(2), None);
        assert!(ifs.local_addrs_uncertain());
        assert!(!crate::bypass::allowable_ip(ext4, &ifs));
        assert_eq!(ifs.last_success_age(), Some(Duration::ZERO));
        assert!(ifs.report().unwrap().available);
        assert_eq!(ifs.report().unwrap().items[0].name, "wan0");

        ifs.clock.advance(Duration::from_secs(3));
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert!(!ifs.snapshot().available());
        assert_eq!(ifs.name_of(5), None);
        assert_eq!(ifs.name_of(9), None);
        assert_eq!(ifs.interface_of(overdue4), None);
        assert!(!ifs.is_local(overdue4));
        assert!(ifs.is_local(wan4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 5, 255)));
        assert_eq!(
            ifs.interface_for_client("192.168.5.42".parse().unwrap())
                .as_deref(),
            Some("wan0")
        );
        assert!(ifs.local_addrs_uncertain());
        assert!(!crate::bypass::allowable_ip(ext4, &ifs));
        assert_eq!(ifs.last_success_age(), Some(Duration::from_millis(8_001)));
        assert_eq!(ifs.last_attempt_age(), Some(Duration::ZERO));
        let rep = ifs.report().unwrap();
        assert!(!rep.available);
        assert_eq!(rep.items.len(), 1);
        assert_eq!(rep.items[0].name, "wan0");

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        // 2. Uncontended delay inside `write` BEFORE sampling the clock (zero competing writers):
        // clock advances 1ms past deadline right before the commit sample -> refused cleanly with
        // prior table, exclusions, uncertainty, report items, and `last_success_ms` intact.
        let ifs_uncontended = Interfaces::with_manual_clock();
        let mut init_dump = dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]);
        init_dump.local_addrs_truncated = true;
        ifs_uncontended.apply_refresh(init_dump);
        ifs_uncontended.clock.advance(Duration::from_secs(3));
        let (started_ms, deadline_ms) = ifs_uncontended.begin_refresh(timeout_ms);
        ifs_uncontended.clock.advance(DUMP_TIMEOUT); // exact deadline: t = 8_000ms
        let late_prepared = prepare_refresh(dump_for(vec![link(11, "late0")], vec![(late4, 24, 11)]));
        let err = ifs_uncontended
            .try_publish_refresh_with_hooks(
                late_prepared,
                started_ms,
                Some(deadline_ms),
                timeout_ms,
                || {
                    // Uncontended delay crossing the deadline with NO competing writer.
                    ifs_uncontended.clock.advance(Duration::from_millis(1));
                },
                |published| assert!(!published),
            )
            .expect_err("uncontended delay past deadline before commit sample must be refused");
        assert!(err.to_string().contains("deadline"), "unexpected error: {err}");
        assert!(!ifs_uncontended.available());
        assert!(!ifs_uncontended.snapshot().available());
        assert_eq!(ifs_uncontended.name_of(2), None);
        assert_eq!(ifs_uncontended.name_of(11), None);
        assert!(!ifs_uncontended.is_local(late4));
        assert!(ifs_uncontended.is_local(lan4));
        assert!(ifs_uncontended.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(ifs_uncontended.local_addrs_uncertain());
        assert_eq!(
            ifs_uncontended.last_success_age(),
            Some(Duration::from_millis(8_001))
        );
        let rep = ifs_uncontended.report().unwrap();
        assert!(!rep.available);
        assert_eq!(rep.items[0].name, "br0");

        // 3. Uncontended delay AFTER publisher samples `t = 8_000ms <= deadline` and BEFORE
        // releasing `state.write()`, while a concurrent reader attempts to observe at `t = 8_001ms`:
        // the reader MUST NOT observe an unavailable generation followed by a late `Fresh` state;
        // once the commit releases the write lock, the reader observes the newly committed `wan0`
        // state as `Fresh`.
        let ifs_pub_first = Interfaces::with_manual_clock();
        ifs_pub_first.apply_refresh(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]));
        ifs_pub_first.clock.advance(Duration::from_secs(3));
        let (started_ms, deadline_ms) = ifs_pub_first.begin_refresh(timeout_ms);
        ifs_pub_first.clock.advance(DUMP_TIMEOUT); // exact deadline: t = 8_000ms
        let wan_prepared = prepare_refresh(dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)]));

        let (start_reader_tx, start_reader_rx) = std::sync::mpsc::channel::<()>();
        let (reader_entered_tx, reader_entered_rx) = std::sync::mpsc::channel::<()>();
        let ifs_r = Arc::clone(&ifs_pub_first);
        let reader_thread = std::thread::spawn(move || {
            start_reader_rx.recv().unwrap();
            reader_entered_tx.send(()).unwrap();
            let snap = ifs_r.snapshot();
            let (rep, stamp) = ifs_r.report_stamped();
            let age = ifs_r.last_success_age();
            (snap.available(), snap.name_of(5), rep, stamp, age)
        });

        ifs_pub_first
            .try_publish_refresh_with_hooks(
                wan_prepared,
                started_ms,
                Some(deadline_ms),
                timeout_ms,
                || {},
                |published| {
                    assert!(published);
                    // Advance clock past deadline WHILE still holding `state.write()` and wake the
                    // reader so it attempts to observe at `t = 8_001ms`.
                    ifs_pub_first.clock.advance(Duration::from_millis(1));
                    start_reader_tx.send(()).unwrap();
                    reader_entered_rx.recv().unwrap();
                    std::thread::yield_now();
                },
            )
            .expect("on-time commit must succeed");

        let (r_avail, r_wan_name, r_rep, r_stamp, r_age) = reader_thread.join().unwrap();
        assert!(
            r_avail,
            "reader racing with an on-time commit must never observe an unavailable generation"
        );
        assert_eq!(r_wan_name.as_deref(), Some("wan0"));
        assert!(r_rep.as_ref().unwrap().available);
        assert_eq!(r_stamp.available, Some(true));
        assert_eq!(r_age, Some(Duration::from_millis(1)));

        // 4. Opposite ordering (reader enters `state.read()` BEFORE publisher acquires
        // `state.write()` at `t = 7_999ms`, clock advances past deadline BEFORE reader samples
        // time, while publisher concurrently attempts publication): the reader holds out the
        // publisher until it samples `t = 8_001ms` (`available == false`), and the publisher MUST
        // then observe `t = 8_001ms > 8_000ms` and refuse publication — never spuriously expiring
        // after an on-time success and never reopening `Fresh` after an expiration observation!
        let ifs_read_first = Interfaces::with_manual_clock();
        let mut init_rf = dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]);
        init_rf.local_addrs_truncated = true;
        ifs_read_first.apply_refresh(init_rf);
        ifs_read_first.clock.advance(Duration::from_secs(3));
        let (started_ms, deadline_ms) = ifs_read_first.begin_refresh(timeout_ms);
        ifs_read_first.clock.advance(Duration::from_millis(4_999)); // t = 7_999ms (1ms before deadline)

        let (start_pub_tx, start_pub_rx) = std::sync::mpsc::channel::<()>();
        let (pub_about_to_lock_tx, pub_about_to_lock_rx) = std::sync::mpsc::channel::<()>();
        let ifs_p = Arc::clone(&ifs_read_first);
        let pub_thread = std::thread::spawn(move || {
            let prep = prepare_refresh(dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)]));
            start_pub_rx.recv().unwrap();
            pub_about_to_lock_tx.send(()).unwrap();
            ifs_p.try_publish_refresh_prepared(prep, started_ms, deadline_ms, timeout_ms)
        });

        let snap_expired = ifs_read_first.snapshot_with_hook(|| {
            // While holding `state.read()`, trigger the publisher to attempt `state.write()`, then
            // advance clock past the deadline before sampling time.
            start_pub_tx.send(()).unwrap();
            pub_about_to_lock_rx.recv().unwrap();
            std::thread::yield_now();
            ifs_read_first.clock.advance(Duration::from_millis(2)); // t = 8_001ms
        });
        let pub_res = pub_thread.join().unwrap();

        assert!(!snap_expired.available());
        assert!(
            pub_res.is_err(),
            "publisher linearized after reader's expiration observation must refuse publication"
        );
        assert!(!ifs_read_first.available());
        assert_eq!(ifs_read_first.name_of(2), None);
        assert_eq!(ifs_read_first.name_of(5), None);
        assert!(ifs_read_first.is_local(lan4));
        assert!(!ifs_read_first.is_local(wan4));
        assert!(ifs_read_first.local_addrs_uncertain());
        assert_eq!(
            ifs_read_first.last_success_age(),
            Some(Duration::from_millis(8_001))
        );
        assert!(!ifs_read_first.report().unwrap().available);
        assert_eq!(ifs_read_first.report().unwrap().items[0].name, "br0");

        // 5. On-time replacement completes BEFORE reader enters `state.read()`, then clock advances
        // past the previous deadline: reader observes the replacement cleanly (no spurious expiry).
        let ifs_ontime = Interfaces::with_manual_clock();
        ifs_ontime.apply_refresh(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]));
        ifs_ontime.clock.advance(Duration::from_secs(3));
        let (started_ms, deadline_ms) = ifs_ontime.begin_refresh(timeout_ms);
        ifs_ontime.clock.advance(DUMP_TIMEOUT); // t = 8_000ms == deadline
        let prep = prepare_refresh(dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)]));
        ifs_ontime
            .try_publish_refresh_prepared(prep, started_ms, deadline_ms, timeout_ms)
            .expect("on-time replacement succeeds");
        ifs_ontime.clock.advance(Duration::from_millis(1)); // t = 8_001ms > prior deadline
        let snap = ifs_ontime.snapshot();
        assert!(snap.available());
        assert_eq!(snap.name_of(5).as_deref(), Some("wan0"));
        let (rep, stamp) = ifs_ontime.report_stamped();
        assert!(rep.unwrap().available);
        assert_eq!(stamp.available, Some(true));
        assert_eq!(ifs_ontime.last_success_age(), Some(Duration::from_millis(1)));
    }

    #[test]
    fn repeated_multithreaded_contention_preserves_linearizability_and_progress() {
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let wan4: IpAddr = "192.168.5.1".parse().unwrap();
        let ext4: IpAddr = "93.184.216.34".parse().unwrap();
        let timeout_ms = picket_api::duration::as_millis_u64(DUMP_TIMEOUT);

        // Phase A: 40 consecutive strictly on-time refresh cycles under continuous 2-thread reader
        // contention. Each cycle advances past the previous cycle's in-flight deadline while
        // staying within `MAX_MAPPING_AGE`, verifying ZERO spurious expirations and forward
        // progress for both readers and publisher.
        let ifs_a = Interfaces::with_manual_clock();
        ifs_a.apply_refresh(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]));
        let stop_a = Arc::new(AtomicBool::new(false));
        let mut readers_a = Vec::new();
        for _ in 0..2 {
            let ifs = Arc::clone(&ifs_a);
            let stop = Arc::clone(&stop_a);
            readers_a.push(std::thread::spawn(move || {
                let mut reads = 0u64;
                while !stop.load(Acquire) || reads == 0 {
                    let snap = ifs.snapshot();
                    assert!(
                        snap.available(),
                        "continuous on-time replacements must never spuriously expire snapshot"
                    );
                    assert!(
                        snap.name_of(2).as_deref() == Some("br0")
                            || snap.name_of(5).as_deref() == Some("wan0"),
                        "fresh snapshot must expose a valid active link"
                    );
                    let (rep, stamp) = ifs.report_stamped();
                    let rep = rep.expect("report present after initial refresh");
                    assert!(
                        rep.available && stamp.available == Some(true),
                        "continuous on-time replacements must never spuriously expire report"
                    );
                    assert!(ifs.last_success_age().is_some());
                    reads += 1;
                }
                reads
            }));
        }

        for cycle in 0..40u32 {
            let (started_ms, deadline_ms) = ifs_a.begin_refresh(timeout_ms);
            // Advance right to the exact in-flight deadline boundary before committing.
            ifs_a.clock.advance(DUMP_TIMEOUT);
            let prep = if cycle % 2 == 0 {
                prepare_refresh(dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)]))
            } else {
                prepare_refresh(dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]))
            };
            ifs_a
                .try_publish_refresh_prepared(prep, started_ms, deadline_ms, timeout_ms)
                .expect("on-time cycle under reader contention must succeed");
            // Immediately step 1ms past the previous refresh's `deadline_ms`: any unsynchronized
            // reader that paired pre-replacement state with post-replacement time would spuriously
            // observe expiration here.
            ifs_a.clock.advance(Duration::from_millis(1));
        }
        stop_a.store(true, Release);
        for handle in readers_a {
            let reads = handle.join().unwrap();
            assert!(reads > 0, "reader thread must make progress under contention");
        }

        // Phase B: 40 alternating overdue / on-time recovery cycles under continuous 2-thread
        // reader contention, verifying overdue candidates are NEVER exposed to readers (neither
        // table mappings, local exclusions, nor reports), `last_success_age` stays valid,
        // cooldown/exclusions/truncation/grant checks remain intact, and both sides make progress.
        let ifs_b = Interfaces::with_manual_clock();
        let mut seed_b = dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]);
        seed_b.local_addrs_truncated = true;
        ifs_b.apply_refresh(seed_b);
        let stop_b = Arc::new(AtomicBool::new(false));
        let mut readers_b = Vec::new();
        for _ in 0..2 {
            let ifs = Arc::clone(&ifs_b);
            let stop = Arc::clone(&stop_b);
            readers_b.push(std::thread::spawn(move || {
                let mut reads = 0u64;
                while !stop.load(Acquire) || reads == 0 {
                    let snap = ifs.snapshot();
                    if snap.available() {
                        assert!(
                            snap.name_of(2).as_deref() == Some("br0")
                                || snap.name_of(5).as_deref() == Some("wan0"),
                            "fresh snapshot must only expose on-time links"
                        );
                    }
                    // Overdue cycle link indices (1000..1040) and IPs must NEVER leak.
                    assert_eq!(snap.name_of(1000), None);
                    assert_eq!(snap.name_of(1020), None);
                    assert!(!ifs.is_local(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 1))));
                    let (rep, stamp) = ifs.report_stamped();
                    let rep = rep.expect("report must remain present");
                    assert_eq!(stamp.available, Some(rep.available));
                    assert!(
                        rep.items.iter().all(|i| !i.name.starts_with("overdue")),
                        "overdue inventory item must never be published"
                    );
                    assert!(ifs.last_success_age().is_some());
                    reads += 1;
                }
                reads
            }));
        }

        for cycle in 0..40u32 {
            if cycle % 2 == 0 {
                // Overdue cycle: must fail, preserve prior exclusions/uncertainty/last_success.
                let age_before = ifs_b.last_success_age().unwrap();
                let (started_ms, deadline_ms) = ifs_b.begin_refresh(timeout_ms);
                ifs_b.clock.advance(DUMP_TIMEOUT + Duration::from_millis(1));
                let overdue_ip = IpAddr::V4(Ipv4Addr::new(10, 200, u8::try_from(cycle).unwrap(), 1));
                let prep = prepare_refresh(dump_for(
                    vec![link(1000 + cycle, &format!("overdue{cycle}"))],
                    vec![(overdue_ip, 24, 1000 + cycle)],
                ));
                assert!(
                    ifs_b
                        .try_publish_refresh_prepared(prep, started_ms, deadline_ms, timeout_ms)
                        .is_err(),
                    "overdue cycle {cycle} must be refused"
                );
                assert!(!ifs_b.available());
                assert!(!ifs_b.is_local(overdue_ip));
                assert_eq!(
                    ifs_b.last_success_age().unwrap(),
                    age_before + DUMP_TIMEOUT + Duration::from_millis(1)
                );
                // Cooldown prevents immediate on-demand refresh right after overdue failure.
                assert!(!ifs_b.ask_refresh());
            } else {
                // Recovery cycle after MIN_ON_DEMAND cooldown.
                ifs_b.clock.advance(MIN_ON_DEMAND);
                let (started_ms, deadline_ms) = ifs_b.begin_refresh(timeout_ms);
                ifs_b.clock.advance(Duration::from_millis(1_000));
                let mut d = if (cycle / 2) % 2 == 0 {
                    let mut d = dump_for(vec![link(5, "wan0")], vec![(wan4, 24, 5)]);
                    d.local_addrs_truncated = false;
                    d
                } else {
                    let mut d = dump_for(vec![link(2, "br0")], vec![(lan4, 24, 2)]);
                    d.local_addrs_truncated = true;
                    d
                };
                let expected_uncertain = d.local_addrs_truncated;
                d.report_truncated = expected_uncertain;
                let prep = prepare_refresh(d);
                ifs_b
                    .try_publish_refresh_prepared(prep, started_ms, deadline_ms, timeout_ms)
                    .expect("on-time recovery cycle must succeed");
                assert!(ifs_b.available());
                assert!(ifs_b.report().unwrap().available);
                assert_eq!(ifs_b.last_success_age(), Some(Duration::ZERO));
                assert_eq!(ifs_b.local_addrs_uncertain(), expected_uncertain);
                assert_eq!(crate::bypass::allowable_ip(ext4, &ifs_b), !expected_uncertain);
            }
        }
        stop_b.store(true, Release);
        for handle in readers_b {
            let reads = handle.join().unwrap();
            assert!(
                reads > 0,
                "reader thread must make progress under mixed contention"
            );
        }
    }

    fn populated_dump(seed: u8, count: u8) -> Dump {
        let mut links = Vec::with_capacity(usize::from(count));
        let mut addrs = Vec::with_capacity(usize::from(count) * 4);
        for i in 0..count {
            let idx = u32::from(seed) * 100 + u32::from(i) + 10;
            links.push(link(idx, &format!("eth{i:02}")));
            let v4a = IpAddr::V4(Ipv4Addr::new(10, seed, i, 1));
            let v4b = IpAddr::V4(Ipv4Addr::new(172, 16 + (seed % 16), i, 1));
            let v6a: IpAddr = format!("fd00:{seed:x}:{i:x}::1").parse().unwrap();
            let v6b: IpAddr = format!("fd01:{seed:x}:{i:x}::1").parse().unwrap();
            addrs.push((v4a, 24, idx));
            addrs.push((v4b, 24, idx));
            addrs.push((v6a, 64, idx));
            addrs.push((v6b, 64, idx));
        }
        dump_for(links, addrs)
    }

    #[test]
    fn populated_inventory_report_comparison_and_retired_drops_run_outside_locks() {
        let timeout_ms = picket_api::duration::as_millis_u64(DUMP_TIMEOUT);

        // 1. Identical populated refresh compares completely unlocked, reuses the exact immutable
        // `Arc<InterfaceReport>` with zero rebuilds, and drops the retired `Arc<Table>` only after
        // releasing `state.write()`.
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(populated_dump(1, 16));
        assert_eq!(ifs.report_build_count_for_test(), 1);
        let old_table_weak = {
            let snap = ifs.snapshot();
            assert_eq!(snap.table.names.len(), 16);
            assert_eq!(snap.table.addrs.len(), 64);
            Arc::downgrade(&snap.table)
        };
        let (old_avail_arc, stamp1) = ifs.report_arc_stamped();
        let old_avail_arc = old_avail_arc.expect("populated report present");
        assert_eq!(old_avail_arc.items.len(), 16);
        assert!(old_avail_arc.available);
        assert_eq!(Arc::strong_count(&old_avail_arc), 2);

        let mut compared = false;
        let prep_same = prepare_refresh(populated_dump(1, 16));
        ifs.try_publish_refresh_inner(
            prep_same,
            PublishDeadline {
                started_ms: 0,
                deadline_ms: Some(timeout_ms),
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {
                    compared = true;
                    assert!(
                        ifs.state.try_write().is_ok(),
                        "inventory comparison must not hold state.write() or state.read()"
                    );
                },
                on_before_sample: || {
                    assert!(
                        ifs.state.try_read().is_err(),
                        "commit clock sample must hold state.write()"
                    );
                },
                on_after_sample_before_release: |published: bool| {
                    assert!(published);
                    assert!(
                        ifs.state.try_read().is_err(),
                        "write lock must still be held before release hook"
                    );
                    assert_eq!(
                        old_table_weak.strong_count(),
                        1,
                        "retired Table destructor must not run while state.write() is held"
                    );
                },
            },
        )
        .expect("identical refresh succeeds");
        assert!(compared);
        assert_eq!(
            old_table_weak.strong_count(),
            0,
            "retired Table must drop once state.write() is released"
        );
        assert_eq!(
            ifs.report_build_count_for_test(),
            1,
            "identical populated refresh must not rebuild StoredReport"
        );
        let (after_avail_arc, stamp2) = ifs.report_arc_stamped();
        let after_avail_arc = after_avail_arc.expect("report still present");
        assert_eq!(stamp2, stamp1);
        assert!(
            Arc::ptr_eq(&old_avail_arc, &after_avail_arc),
            "identical populated refresh must reuse exact immutable Arc<InterfaceReport>"
        );
        drop((old_avail_arc, after_avail_arc));

        // 2. Changed populated refresh compares and constructs the new `StoredReport` outside
        // `state.write()`, and keeps the retired `Table` and both retired `available` and
        // `unavailable` `Arc<InterfaceReport>`s alive until AFTER `state.write()` releases.
        let old_table_weak = Arc::downgrade(&ifs.snapshot().table);
        let old_avail_weak = {
            let (arc, _) = ifs.report_arc_stamped();
            Arc::downgrade(arc.as_ref().unwrap())
        };
        let old_unavail_weak = {
            // Observe the pre-built `unavailable` view via monotonic expiry (without mutating
            // `State`) to obtain a weak handle to it before replacement.
            ifs.advance_clock(MAX_MAPPING_AGE + Duration::from_millis(1));
            let (arc, exp_stamp) = ifs.report_arc_stamped();
            assert_eq!(exp_stamp.available, Some(false));
            Arc::downgrade(arc.as_ref().unwrap())
        };
        assert_eq!(old_table_weak.strong_count(), 1);
        assert_eq!(old_avail_weak.strong_count(), 1);
        assert_eq!(old_unavail_weak.strong_count(), 1);

        let prep_changed = prepare_refresh(populated_dump(2, 16));
        ifs.try_publish_refresh_inner(
            prep_changed,
            PublishDeadline {
                started_ms: 0,
                deadline_ms: None,
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {
                    assert!(
                        ifs.state.try_write().is_ok(),
                        "changed report compare/build must run outside state.write()"
                    );
                },
                on_before_sample: || {},
                on_after_sample_before_release: |published: bool| {
                    assert!(published);
                    assert!(
                        old_table_weak.strong_count() >= 1,
                        "retired Table must not drop inside state.write()"
                    );
                    assert!(
                        old_avail_weak.strong_count() >= 1,
                        "retired available InterfaceReport must not drop inside state.write()"
                    );
                    assert!(
                        old_unavail_weak.strong_count() >= 1,
                        "retired unavailable InterfaceReport must not drop inside state.write()"
                    );
                },
            },
        )
        .expect("changed refresh succeeds");
        assert_eq!(old_table_weak.strong_count(), 0);
        assert_eq!(old_avail_weak.strong_count(), 0);
        assert_eq!(old_unavail_weak.strong_count(), 0);
        assert_eq!(ifs.report_build_count_for_test(), 2);

        // 3. `mark_unavailable` reuses the pre-built `unavailable` `Arc` with zero report builds
        // and drops the retired `available` `Arc` only after releasing `state.write()`.
        let avail_weak_3 = {
            let (arc, _) = ifs.report_arc_stamped();
            Arc::downgrade(arc.as_ref().unwrap())
        };
        let builds_before_fail = ifs.report_build_count_for_test();
        ifs.mark_unavailable_with_hook(|| {
            assert!(
                ifs.state.try_read().is_err(),
                "write lock must be held at before-release hook"
            );
            assert!(
                avail_weak_3.strong_count() >= 1,
                "retired available InterfaceReport must not drop inside mark_unavailable write lock"
            );
        });
        assert_eq!(avail_weak_3.strong_count(), 0);
        assert_eq!(
            ifs.report_build_count_for_test(),
            builds_before_fail,
            "mark_unavailable must not clone or rebuild InterfaceReport"
        );

        // 4. `begin_refresh` and `cancel_refresh` expiry collapse reuse the exact pre-built
        // `unavailable` `Arc<InterfaceReport>` with zero rebuilds and drop retired `available`.
        let ifs_begin = Interfaces::with_manual_clock();
        ifs_begin.apply_refresh(populated_dump(3, 16));
        let begin_avail_weak = Arc::downgrade(ifs_begin.report_arc_stamped().0.as_ref().unwrap());
        ifs_begin.advance_clock(MAX_MAPPING_AGE + Duration::from_millis(1));
        let expired_arc = ifs_begin.report_arc_stamped().0.unwrap();
        assert!(!expired_arc.available);
        let builds_before_begin = ifs_begin.report_build_count_for_test();
        let _ = ifs_begin.begin_refresh(timeout_ms);
        assert_eq!(ifs_begin.report_build_count_for_test(), builds_before_begin);
        assert_eq!(begin_avail_weak.strong_count(), 0);
        let post_begin_arc = ifs_begin.report_arc_stamped().0.unwrap();
        assert!(
            Arc::ptr_eq(&expired_arc, &post_begin_arc),
            "begin_refresh expiry collapse must reuse exact pre-built unavailable Arc"
        );

        let ifs_cancel = Interfaces::with_manual_clock();
        ifs_cancel.apply_refresh(populated_dump(4, 16));
        let cancel_avail_weak = Arc::downgrade(ifs_cancel.report_arc_stamped().0.as_ref().unwrap());
        let (_, cancel_deadline) = ifs_cancel.begin_refresh(timeout_ms);
        ifs_cancel.advance_clock(DUMP_TIMEOUT + Duration::from_millis(1));
        let cancel_expired_arc = ifs_cancel.report_arc_stamped().0.unwrap();
        let builds_before_cancel = ifs_cancel.report_build_count_for_test();
        ifs_cancel.cancel_refresh(cancel_deadline);
        assert_eq!(ifs_cancel.report_build_count_for_test(), builds_before_cancel);
        assert_eq!(cancel_avail_weak.strong_count(), 0);
        let post_cancel_arc = ifs_cancel.report_arc_stamped().0.unwrap();
        assert!(
            Arc::ptr_eq(&cancel_expired_arc, &post_cancel_arc),
            "cancel_refresh expiry collapse must reuse exact pre-built unavailable Arc"
        );

        // 5. Overdue refresh keeps prior Table intact and drops retired `available` `Arc` + unused
        // candidate outside `state.write()`.
        let ifs_late = Interfaces::with_manual_clock();
        ifs_late.apply_refresh(populated_dump(5, 16));
        let late_old_table_weak = Arc::downgrade(&ifs_late.snapshot().table);
        let late_avail_weak = Arc::downgrade(ifs_late.report_arc_stamped().0.as_ref().unwrap());
        let (late_start, late_deadline) = ifs_late.begin_refresh(timeout_ms);
        ifs_late.advance_clock(DUMP_TIMEOUT + Duration::from_millis(1));
        let late_unavail_arc = ifs_late.report_arc_stamped().0.unwrap();
        let err = ifs_late
            .try_publish_refresh_inner(
                prepare_refresh(populated_dump(6, 16)),
                PublishDeadline {
                    started_ms: late_start,
                    deadline_ms: Some(late_deadline),
                    timeout_ms,
                },
                PublishHooks {
                    on_before_compare: || {
                        assert!(ifs_late.state.try_write().is_ok());
                    },
                    on_before_sample: || {},
                    on_after_sample_before_release: |published: bool| {
                        assert!(!published);
                        assert!(late_avail_weak.strong_count() >= 1);
                        assert_eq!(late_old_table_weak.strong_count(), 1);
                    },
                },
            )
            .expect_err("overdue refresh must fail");
        assert!(err.to_string().contains("deadline"));
        assert_eq!(late_avail_weak.strong_count(), 0);
        assert_eq!(late_old_table_weak.strong_count(), 1);
        let post_late_arc = ifs_late.report_arc_stamped().0.unwrap();
        assert!(Arc::ptr_eq(&late_unavail_arc, &post_late_arc));

        // 6. `set_inventory` runs comparison/build outside `state.write()` and drops retired
        // reports only after releasing `state.write()`.
        let ifs_inv = Interfaces::with_manual_clock();
        let d7 = populated_dump(7, 16);
        let inv7 = inventory(&d7.links, &d7.addrs);
        let d8 = populated_dump(8, 16);
        let inv8 = inventory(&d8.links, &d8.addrs);
        ifs_inv.set_inventory(Some(inv7));
        let inv_avail_weak = Arc::downgrade(ifs_inv.report_arc_stamped().0.as_ref().unwrap());
        ifs_inv.set_inventory_with_hooks(
            Some(inv8),
            || assert!(ifs_inv.state.try_write().is_ok()),
            || assert!(inv_avail_weak.strong_count() >= 1),
        );
        assert_eq!(inv_avail_weak.strong_count(), 0);
        let inv8_avail_weak = Arc::downgrade(ifs_inv.report_arc_stamped().0.as_ref().unwrap());
        let builds_before_inv_none = ifs_inv.report_build_count_for_test();
        ifs_inv.set_inventory_with_hooks(None, || {}, || assert!(inv8_avail_weak.strong_count() >= 1));
        assert_eq!(inv8_avail_weak.strong_count(), 0);
        assert_eq!(ifs_inv.report_build_count_for_test(), builds_before_inv_none);
    }

    #[test]
    fn concurrent_writer_during_unlocked_report_compare_prevents_stale_publication() {
        let timeout_ms = picket_api::duration::as_millis_u64(DUMP_TIMEOUT);

        // Race 1: Refresh starts with inventory identical to stored snapshot (`same_as_observed ==
        // true`), but a concurrent `set_inventory` changes stored inventory before `state.write()`.
        // Publisher must detect the generation mismatch, retry unlocked, and commit its own
        // inventory consistently with its table (never leaving a stale report paired with a new
        // table).
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(populated_dump(1, 16));
        assert_eq!(ifs.generation(), 1);
        let d2 = populated_dump(2, 16);
        let inv2 = inventory(&d2.links, &d2.addrs);
        let mut compare_calls = 0u32;
        ifs.try_publish_refresh_inner(
            prepare_refresh(populated_dump(1, 16)),
            PublishDeadline {
                started_ms: 0,
                deadline_ms: Some(timeout_ms),
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {
                    compare_calls += 1;
                    assert!(ifs.state.try_write().is_ok());
                    if compare_calls == 1 {
                        ifs.set_inventory(Some(inv2.clone()));
                        assert_eq!(ifs.generation(), 2);
                    }
                },
                on_before_sample: || {},
                on_after_sample_before_release: |published: bool| assert!(published),
            },
        )
        .expect("refresh after concurrent set_inventory must retry and succeed");
        assert_eq!(compare_calls, 2);
        assert_eq!(ifs.generation(), 3);
        let rep = ifs.report().unwrap();
        assert!(rep.available);
        assert_eq!(rep.items[0].addresses[0], "10.1.0.1/24");

        // Race 2: Concurrent `mark_unavailable` lands during unlocked compare for an identical
        // inventory; retry must detect `Unavailable`, rebuild, advance generation, and publish
        // `available == true` (never leaving report stuck `Unavailable` while `Fresh`).
        let ifs2 = Interfaces::with_manual_clock();
        ifs2.apply_refresh(populated_dump(1, 16));
        assert_eq!(ifs2.generation(), 1);
        let mut calls2 = 0u32;
        ifs2.try_publish_refresh_inner(
            prepare_refresh(populated_dump(1, 16)),
            PublishDeadline {
                started_ms: 0,
                deadline_ms: Some(timeout_ms),
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {
                    calls2 += 1;
                    if calls2 == 1 {
                        ifs2.mark_unavailable();
                        assert_eq!(ifs2.generation(), 2);
                    }
                },
                on_before_sample: || {},
                on_after_sample_before_release: |published: bool| assert!(published),
            },
        )
        .expect("on-time refresh racing mark_unavailable must recover cleanly");
        assert_eq!(calls2, 2);
        assert_eq!(ifs2.generation(), 3);
        assert!(ifs2.available());
        assert!(ifs2.report().unwrap().available);

        // Race 3: Concurrent `mark_unavailable` + clock passing `deadline_ms` during unlocked
        // compare must refuse publication immediately without retrying or leaking overdue items.
        let ifs3 = Interfaces::with_manual_clock();
        ifs3.apply_refresh(populated_dump(1, 16));
        let (started3, deadline3) = ifs3.begin_refresh(timeout_ms);
        let mut calls3 = 0u32;
        let err = ifs3
            .try_publish_refresh_inner(
                prepare_refresh(populated_dump(9, 16)),
                PublishDeadline {
                    started_ms: started3,
                    deadline_ms: Some(deadline3),
                    timeout_ms,
                },
                PublishHooks {
                    on_before_compare: || {
                        calls3 += 1;
                        ifs3.mark_unavailable();
                        ifs3.advance_clock(DUMP_TIMEOUT + Duration::from_millis(1));
                    },
                    on_before_sample: || panic!("overdue mismatch path must not enter commit"),
                    on_after_sample_before_release: |published: bool| assert!(!published),
                },
            )
            .expect_err("overdue refresh racing concurrent writer must be refused");
        assert!(err.to_string().contains("deadline"));
        assert_eq!(calls3, 1);
        assert!(!ifs3.available());
        assert!(!ifs3.is_local(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1))));
        assert!(ifs3.is_local(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))));
        let rep3 = ifs3.report().unwrap();
        assert!(!rep3.available);
        assert_eq!(rep3.items[0].addresses[0], "10.1.0.1/24");

        // Race 4: Concurrent `set_inventory` publishes the exact same new inventory while refresh
        // was building its candidate; retry sees `same_as_observed == true`, keeps generation and
        // `Arc<InterfaceReport>` pointer stable, and drops the unused candidate outside the lock.
        let ifs4 = Interfaces::with_manual_clock();
        ifs4.apply_refresh(populated_dump(1, 16));
        let mut calls4 = 0u32;
        let mut concurrent_arc = None;
        ifs4.try_publish_refresh_inner(
            prepare_refresh(populated_dump(2, 16)),
            PublishDeadline {
                started_ms: 0,
                deadline_ms: Some(timeout_ms),
                timeout_ms,
            },
            PublishHooks {
                on_before_compare: || {
                    calls4 += 1;
                    if calls4 == 1 {
                        ifs4.set_inventory(Some(inv2.clone()));
                        concurrent_arc = ifs4.report_arc_stamped().0;
                    }
                },
                on_before_sample: || {},
                on_after_sample_before_release: |published: bool| assert!(published),
            },
        )
        .expect("refresh converging with concurrent identical set_inventory succeeds");
        assert_eq!(calls4, 2);
        assert_eq!(ifs4.generation(), 2);
        let final_arc = ifs4.report_arc_stamped().0.unwrap();
        assert!(Arc::ptr_eq(concurrent_arc.as_ref().unwrap(), &final_arc));
    }

    #[test]
    fn populated_inventory_report_readers_avoid_cloning_on_unchanged_heartbeats_and_clone_outside_lock() {
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(populated_dump(1, 16));
        assert_eq!(ifs.report_clone_count_for_test(), 0);

        // `report_stamped` clones `InterfaceReport` only AFTER releasing `state.read()`.
        let (initial, stamp) = ifs.report_stamped_with_hook(|| {
            assert!(
                ifs.state.try_write().is_ok(),
                "InterfaceReport::clone() must run after releasing state.read()"
            );
        });
        let initial = initial.expect("populated report");
        assert_eq!(initial.items.len(), 16);
        assert_eq!(stamp.available, Some(true));
        assert_eq!(ifs.report_clone_count_for_test(), 1);

        // Unchanged non-forced `report_if_changed` returns `None` without cloning either
        // `Arc<InterfaceReport>` or `InterfaceReport`.
        let (held_arc, _) = ifs.report_arc_stamped();
        let held_arc = held_arc.unwrap();
        assert_eq!(Arc::strong_count(&held_arc), 2);
        for _ in 0..10 {
            let res = ifs.report_if_changed_with_hook(stamp, false, || {
                panic!("unchanged heartbeat must never clone InterfaceReport");
            });
            assert!(res.is_none());
            assert!(ifs.report_arc_if_changed(stamp, false).is_none());
        }
        assert_eq!(ifs.report_clone_count_for_test(), 1);
        assert_eq!(Arc::strong_count(&held_arc), 2);

        // Monotonic expiry changes effective availability -> clones once, outside `state.read()`.
        ifs.advance_clock(MAX_MAPPING_AGE + Duration::from_millis(1));
        let (expired, exp_stamp) = ifs
            .report_if_changed_with_hook(stamp, false, || {
                assert!(
                    ifs.state.try_write().is_ok(),
                    "expiry report clone must run outside state.read()"
                );
            })
            .expect("expiry must be detected by report_if_changed");
        let expired = expired.unwrap();
        assert!(!expired.available);
        assert_eq!(expired.items, initial.items);
        assert_eq!(exp_stamp.available, Some(false));
        assert_eq!(ifs.report_clone_count_for_test(), 2);

        // Subsequent unchanged polls while expired perform zero clones.
        for _ in 0..5 {
            assert!(
                ifs.report_if_changed_with_hook(exp_stamp, false, || {
                    panic!("unchanged expired heartbeat must not clone");
                })
                .is_none()
            );
        }
        assert_eq!(ifs.report_clone_count_for_test(), 2);

        // Identical-inventory recovery flips effective availability back to true without advancing
        // generation or rebuilding `StoredReport`, and clones once outside `state.read()`.
        let builds_before = ifs.report_build_count_for_test();
        ifs.apply_refresh(populated_dump(1, 16));
        assert_eq!(ifs.report_build_count_for_test(), builds_before);
        let (recovered, rec_stamp) = ifs
            .report_if_changed_with_hook(exp_stamp, false, || {
                assert!(ifs.state.try_write().is_ok());
            })
            .expect("identical-inventory recovery must be detected");
        assert!(recovered.unwrap().available);
        assert_eq!(rec_stamp, stamp);
        assert_eq!(ifs.report_clone_count_for_test(), 3);

        // Forced resend clones once outside `state.read()`.
        let (forced, forced_stamp) = ifs
            .report_if_changed_with_hook(rec_stamp, true, || {
                assert!(ifs.state.try_write().is_ok());
            })
            .expect("forced resend must return report");
        assert_eq!(forced_stamp, rec_stamp);
        assert_eq!(forced.unwrap().items.len(), 16);
        assert_eq!(ifs.report_clone_count_for_test(), 4);
    }

    #[test]
    fn stale_and_never_loaded_local_membership_fail_closed_while_preserving_exclusions_and_confirmation() {
        let own4: IpAddr = "192.168.1.1".parse().unwrap();
        let own6: IpAddr = "fd00::1".parse().unwrap();
        let new_own4: IpAddr = "192.168.9.1".parse().unwrap();
        let ext4: IpAddr = "93.184.216.34".parse().unwrap();
        let ext6: IpAddr = "2001:db8::42".parse().unwrap();

        // 1. Never-loaded inventory fails closed for misses (`Uncertain`) while preserving
        // loopback exclusion and firewall answer confirmation (`firewall_target_ip`).
        let ifs = Interfaces::with_manual_clock();
        let mut complete_rx = ifs.subscribe_complete_inventory();
        assert!(!ifs.has_fresh_complete_local_table());
        assert_eq!(
            ifs.local_membership("127.0.0.1".parse().unwrap()),
            LocalMembership::Local
        );
        assert_eq!(
            ifs.local_membership("::1".parse().unwrap()),
            LocalMembership::Local
        );
        for ip in [own4, new_own4, ext4, ext6] {
            assert_eq!(ifs.local_membership(ip), LocalMembership::Uncertain);
            assert!(!ifs.is_local(ip));
            assert!(!crate::bypass::allowable_ip(ip, &ifs));
            assert!(crate::bypass::firewall_target_ip(ip, &ifs));
        }

        // 2. Fresh complete dump proves non-membership and notifies `complete_inventory`.
        ifs.apply_refresh(dump_for(vec![link(2, "br0")], vec![(own4, 24, 2), (own6, 64, 2)]));
        assert!(complete_rx.has_changed().unwrap());
        let epoch1 = *complete_rx.borrow_and_update();
        assert!(epoch1 >= 1);
        assert!(ifs.has_fresh_complete_local_table());
        assert_eq!(ifs.local_membership(own4), LocalMembership::Local);
        assert_eq!(ifs.local_membership(own6), LocalMembership::Local);
        assert_eq!(ifs.local_membership(ext4), LocalMembership::NotLocal);
        assert!(crate::bypass::allowable_ip(ext4, &ifs));
        assert!(!crate::bypass::firewall_target_ip(own4, &ifs));
        assert!(crate::bypass::firewall_target_ip(ext4, &ifs));

        // 3. Stale-complete (`mark_unavailable()` with `local_addrs_truncated == false`):
        // prior positive exclusions remain `Local`, misses (including newly acquired `new_own4`
        // and `ext4`) become `Uncertain` (failing closed for `allowable_ip`), confirmation keeps
        // accepting external destinations, and `complete_inventory` does NOT advance.
        ifs.mark_unavailable();
        assert!(!ifs.local_addrs_uncertain());
        assert!(!ifs.has_fresh_complete_local_table());
        assert!(!complete_rx.has_changed().unwrap());
        assert_eq!(ifs.local_membership(own4), LocalMembership::Local);
        assert_eq!(ifs.local_membership(own6), LocalMembership::Local);
        assert!(ifs.is_local(own4));
        assert!(ifs.is_local(own6));
        assert!(!crate::bypass::allowable_ip(own4, &ifs));
        assert!(!crate::bypass::firewall_target_ip(own4, &ifs));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));
        for ip in [new_own4, ext4, ext6] {
            assert_eq!(ifs.local_membership(ip), LocalMembership::Uncertain);
            assert!(!ifs.is_local(ip));
            assert!(!crate::bypass::allowable_ip(ip, &ifs));
            assert!(crate::bypass::firewall_target_ip(ip, &ifs));
        }

        // 4. Truncated fresh dump does NOT bump `complete_inventory` and keeps misses `Uncertain`.
        let mut trunc = dump_for(vec![link(2, "br0")], vec![(own4, 24, 2)]);
        trunc.local_addrs_truncated = true;
        ifs.apply_refresh(trunc);
        assert!(!ifs.has_fresh_complete_local_table());
        assert!(!complete_rx.has_changed().unwrap());
        assert_eq!(ifs.local_membership(own4), LocalMembership::Local);
        assert_eq!(ifs.local_membership(ext4), LocalMembership::Uncertain);
        assert!(!crate::bypass::allowable_ip(ext4, &ifs));

        // 5. Monotonic expiration (`MAX_MAPPING_AGE + 1ms`) without any writer call also turns
        // stale-complete misses into `Uncertain` while preserving `Local` exclusions.
        ifs.apply_refresh(dump_for(vec![link(2, "br0")], vec![(own4, 24, 2)]));
        assert!(complete_rx.has_changed().unwrap());
        let _ = *complete_rx.borrow_and_update();
        assert!(ifs.has_fresh_complete_local_table());
        assert!(crate::bypass::allowable_ip(ext4, &ifs));

        ifs.advance_clock(MAX_MAPPING_AGE + Duration::from_millis(1));
        assert!(!ifs.has_fresh_complete_local_table());
        assert_eq!(ifs.local_membership(own4), LocalMembership::Local);
        assert!(ifs.is_local(own4));
        assert_eq!(ifs.local_membership(new_own4), LocalMembership::Uncertain);
        assert_eq!(ifs.local_membership(ext4), LocalMembership::Uncertain);
        assert!(!crate::bypass::allowable_ip(new_own4, &ifs));
        assert!(!crate::bypass::allowable_ip(ext4, &ifs));
        assert!(crate::bypass::firewall_target_ip(ext4, &ifs));

        // 6. Fresh complete recovery incorporating `new_own4` bumps `complete_inventory`, marks
        // `new_own4` `Local`, and restores `NotLocal` / `allowable_ip` for `ext4`.
        ifs.apply_refresh(dump_for(
            vec![link(2, "br0"), link(3, "br1")],
            vec![(own4, 24, 2), (new_own4, 24, 3)],
        ));
        assert!(complete_rx.has_changed().unwrap());
        let _ = *complete_rx.borrow_and_update();
        assert!(ifs.has_fresh_complete_local_table());
        assert_eq!(ifs.local_membership(new_own4), LocalMembership::Local);
        assert!(!crate::bypass::allowable_ip(new_own4, &ifs));
        assert_eq!(ifs.local_membership(ext4), LocalMembership::NotLocal);
        assert!(crate::bypass::allowable_ip(ext4, &ifs));
    }

    fn raw_link_frame(index: u32, nlas: &[u8], flags: u16, seq: u32) -> Vec<u8> {
        use rtnetlink::packet_core::Emitable;

        let hdr = LinkHeader {
            index,
            link_layer_type: LinkLayerType::Ether,
            flags: LinkFlags::Up | LinkFlags::LowerUp,
            ..Default::default()
        };
        let total = NETLINK_HEADER_LEN + hdr.buffer_len() + nlas.len();
        let mut raw = vec![0u8; total];
        let mut nb = NetlinkBuffer::new(&mut raw);
        nb.set_length(u32::try_from(total).unwrap());
        nb.set_message_type(RTM_NEWLINK);
        nb.set_flags(flags);
        nb.set_sequence_number(seq);
        nb.set_port_number(0);
        hdr.emit(&mut raw[NETLINK_HEADER_LEN..NETLINK_HEADER_LEN + hdr.buffer_len()]);
        raw[NETLINK_HEADER_LEN + hdr.buffer_len()..].copy_from_slice(nlas);
        raw
    }

    fn raw_addr_frame(
        family: AddressFamily,
        index: u32,
        prefix_len: u8,
        nlas: &[u8],
        flags: u16,
        seq: u32,
    ) -> Vec<u8> {
        use rtnetlink::packet_core::Emitable;

        let hdr = AddressHeader {
            family,
            prefix_len,
            index,
            ..Default::default()
        };
        let total = NETLINK_HEADER_LEN + hdr.buffer_len() + nlas.len();
        let mut raw = vec![0u8; total];
        let mut nb = NetlinkBuffer::new(&mut raw);
        nb.set_length(u32::try_from(total).unwrap());
        nb.set_message_type(RTM_NEWADDR);
        nb.set_flags(flags);
        nb.set_sequence_number(seq);
        nb.set_port_number(0);
        hdr.emit(&mut raw[NETLINK_HEADER_LEN..NETLINK_HEADER_LEN + hdr.buffer_len()]);
        raw[NETLINK_HEADER_LEN + hdr.buffer_len()..].copy_from_slice(nlas);
        raw
    }

    fn phonet_addr_frame(index: u32, addr: u8, flags: u16, seq: u32) -> Vec<u8> {
        let nlas = encode_nla(IFA_LOCAL, &[addr]);
        raw_addr_frame(AddressFamily::Phonet, index, 0, &nlas, flags, seq)
    }

    #[tokio::test]
    async fn non_utf8_interface_names_preserve_valid_links_and_exclusions_without_lossy_admission() {
        use rtnetlink::packet_core::{NLA_F_NESTED, NLM_F_MULTIPART, Nla};

        let br0_ip = Ipv4Addr::new(192, 168, 1, 1);
        let non_utf8_ip4 = Ipv4Addr::new(10, 99, 0, 1);
        let non_utf8_ip6: IpAddr = "fd99::1".parse().unwrap();
        let ext4: IpAddr = "93.184.216.34".parse().unwrap();

        // Build `br0` with non-UTF-8 `IFLA_IFALIAS` and non-UTF-8 `IFLA_ALT_IFNAME`, plus an
        // unrelated valid Linux link named `b"eth\xff0\0"` (lossy display would be `"eth\u{fffd}0"`).
        let mut br0_nlas = encode_nla(IFLA_IFNAME, b"br0\0");
        let alias = LinkAttribute::IfAlias(String::new()).kind();
        let mask = LinkAttribute::ExtMask(Vec::new()).kind();
        br0_nlas.extend_from_slice(&encode_nla(alias, b"uplink \xff alias\0"));
        br0_nlas.extend_from_slice(&encode_nla(mask, &1u32.to_ne_bytes()));
        let prop_inner = encode_nla(IFLA_ALT_IFNAME, b"alt\xfe0\0");
        br0_nlas.extend_from_slice(&encode_nla(IFLA_PROP_LIST | NLA_F_NESTED, &prop_inner));

        let non_utf8_link_nlas = encode_nla(IFLA_IFNAME, b"eth\xff0\0");

        // IPv4 address for index 9 carries a non-UTF-8 `IFA_LABEL` matching Linux `inet_fill_ifaddr`.
        let mut non_utf8_v4_nlas = encode_nla(IFA_ADDRESS, &non_utf8_ip4.octets());
        non_utf8_v4_nlas.extend_from_slice(&encode_nla(IFA_LOCAL, &non_utf8_ip4.octets()));
        non_utf8_v4_nlas.extend_from_slice(&encode_nla(IFA_LABEL, b"eth\xff0\0"));

        let sock = FakeNetlinkSocket::scripted(
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    raw_link_frame(2, &br0_nlas, NLM_F_MULTIPART, seq),
                    raw_link_frame(9, &non_utf8_link_nlas, NLM_F_MULTIPART, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(
                        addr_nlmsg(
                            2,
                            24,
                            vec![
                                AddressAttribute::Address(IpAddr::V4(br0_ip)),
                                AddressAttribute::Local(IpAddr::V4(br0_ip)),
                            ],
                            NLM_F_MULTIPART,
                        ),
                        seq,
                    ),
                    raw_addr_frame(
                        AddressFamily::Inet,
                        9,
                        24,
                        &non_utf8_v4_nlas,
                        NLM_F_MULTIPART,
                        seq,
                    ),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(
                        addr_nlmsg(
                            9,
                            64,
                            vec![AddressAttribute::Address(non_utf8_ip6)],
                            NLM_F_MULTIPART,
                        ),
                        seq,
                    ),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
        );
        let dump = dump_on_socket(sock)
            .await
            .expect("valid non-UTF-8 interface name and label must not poison dump");
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(dump);

        // Valid UTF-8 link `br0` keeps full admission and classification.
        assert!(ifs.available());
        assert!(!ifs.local_addrs_uncertain());
        assert!(ifs.has_fresh_complete_local_table());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(IpAddr::V4(br0_ip)).as_deref(), Some("br0"));
        assert_eq!(
            ifs.interface_for_client("192.168.1.42".parse().unwrap())
                .as_deref(),
            Some("br0")
        );

        // Non-UTF-8 link 9 NEVER gets a lossy name for admission or classification.
        assert_eq!(ifs.name_of(9), None);
        assert_eq!(ifs.interface_of(IpAddr::V4(non_utf8_ip4)), None);
        assert_eq!(ifs.interface_of(non_utf8_ip6), None);
        assert_eq!(ifs.interface_for_client("10.99.0.42".parse().unwrap()), None);

        // Local-address and directed-broadcast exclusions for link 9 ARE preserved.
        assert!(ifs.is_local(IpAddr::V4(non_utf8_ip4)));
        assert!(ifs.is_local(non_utf8_ip6));
        assert!(!crate::bypass::allowable_ip(IpAddr::V4(non_utf8_ip4), &ifs));
        assert!(!crate::bypass::allowable_ip(non_utf8_ip6, &ifs));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(10, 99, 0, 255)));
        assert!(crate::bypass::allowable_ip(ext4, &ifs));

        // Report exposes only exact valid UTF-8 interfaces (never a lossy `"eth\u{fffd}0"` name)
        // and marks `truncated = true` because the non-UTF-8 link was omitted from the report.
        let report = ifs.report().expect("report present");
        assert!(report.available);
        assert!(report.truncated);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "br0");
        assert!(report.items.iter().all(|i| !i.name.contains('\u{fffd}')));

        // Negative cases: malformed or ambiguous link/label records must still fail closed.
        let bad_link_frames: Vec<(&str, Vec<Vec<u8>>)> = vec![
            (
                "empty IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "interior NUL in IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"br0\0evil\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "oversized IFLA_IFNAME (>= IFNAMSIZ)",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"0123456789abcdef\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "slash in IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"eth/0\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "colon in IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"eth0:1\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "kernel nonbreaking space in IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"eth\xa00\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "whitespace in IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"eth 0\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "dot IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b".\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "dotdot IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"..\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "NLA_F_NESTED on IFLA_IFNAME",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME | NLA_F_NESTED, b"eth\xff0\0"),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "oversized IFLA_IFALIAS (>= IFALIASZ)",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(IFLA_IFALIAS, &[vec![b'a'; IFALIASZ], vec![0]].concat()),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "interior NUL in IFLA_IFALIAS",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(IFLA_IFALIAS, b"up\0link\0"),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "NLA_F_NESTED on IFLA_IFALIAS",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(IFLA_IFALIAS | NLA_F_NESTED, b"uplink\0"),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "missing IFLA_ALT_IFNAME payload",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(IFLA_PROP_LIST | NLA_F_NESTED, &encode_nla(IFLA_ALT_IFNAME, b"")),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "oversized IFLA_ALT_IFNAME (>= ALTIFNAMSIZ)",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(
                            IFLA_PROP_LIST | NLA_F_NESTED,
                            &encode_nla(IFLA_ALT_IFNAME, &[vec![b'x'; ALTIFNAMSIZ], vec![0]].concat()),
                        ),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "interior NUL in IFLA_ALT_IFNAME",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(
                            IFLA_PROP_LIST | NLA_F_NESTED,
                            &encode_nla(IFLA_ALT_IFNAME, b"alt\0bad\0"),
                        ),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "NLA_F_NESTED on IFLA_ALT_IFNAME",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(
                            IFLA_PROP_LIST | NLA_F_NESTED,
                            &encode_nla(IFLA_ALT_IFNAME | NLA_F_NESTED, b"alt 1:0\0"),
                        ),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "conflicting duplicate IFLA_IFNAME in one link message",
                vec![raw_link_frame(
                    9,
                    &[
                        encode_nla(IFLA_IFNAME, b"br0\0"),
                        encode_nla(IFLA_IFNAME, b"eth\xff0\0"),
                    ]
                    .concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "conflicting names for same link index across records",
                vec![
                    raw_link_frame(9, &encode_nla(IFLA_IFNAME, b"br0\0"), NLM_F_MULTIPART, 1),
                    raw_link_frame(9, &encode_nla(IFLA_IFNAME, b"eth\xff0\0"), NLM_F_MULTIPART, 1),
                ],
            ),
            (
                "malformed IFLA_MTU on non-UTF-8 link",
                vec![raw_link_frame(
                    9,
                    &[encode_nla(IFLA_IFNAME, b"eth\xff0\0"), encode_nla(4, &[0x01])].concat(),
                    NLM_F_MULTIPART,
                    1,
                )],
            ),
            (
                "NLM_F_DUMP_INTR on non-UTF-8 link",
                vec![raw_link_frame(
                    9,
                    &encode_nla(IFLA_IFNAME, b"eth\xff0\0"),
                    NLM_F_MULTIPART | NLM_F_DUMP_INTR,
                    1,
                )],
            ),
        ];

        for (label, mut link_frames) in bad_link_frames {
            let sock = FakeNetlinkSocket::scripted(
                move |seq| {
                    for f in &mut link_frames {
                        let mut nb = NetlinkBuffer::new(f.as_mut_slice());
                        nb.set_sequence_number(seq);
                    }
                    link_frames.push(encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq));
                    vec![FakeRecv::Datagram(concat_aligned(&link_frames))]
                },
                |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        done_nlmsg(0, NLM_F_MULTIPART),
                        seq,
                    ))]
                },
                |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        done_nlmsg(0, NLM_F_MULTIPART),
                        seq,
                    ))]
                },
            );
            assert!(dump_on_socket(sock).await.is_err(), "{label} must fail closed");
        }

        // Malformed `IFA_LABEL` (empty, oversized, interior NUL, nested) and malformed `IFA_LOCAL`
        // alongside non-UTF-8 label must fail closed on IPv4 address dumps.
        let bad_addr_nlas: Vec<(&str, Vec<u8>)> = vec![
            (
                "empty IFA_LABEL",
                [
                    encode_nla(IFA_LOCAL, &non_utf8_ip4.octets()),
                    encode_nla(IFA_LABEL, b"\0"),
                ]
                .concat(),
            ),
            (
                "oversized IFA_LABEL (>= IFNAMSIZ)",
                [
                    encode_nla(IFA_LOCAL, &non_utf8_ip4.octets()),
                    encode_nla(IFA_LABEL, b"0123456789abcdef\0"),
                ]
                .concat(),
            ),
            (
                "interior NUL in IFA_LABEL",
                [
                    encode_nla(IFA_LOCAL, &non_utf8_ip4.octets()),
                    encode_nla(IFA_LABEL, b"eth\0bad\0"),
                ]
                .concat(),
            ),
            (
                "NLA_F_NESTED on IFA_LABEL",
                [
                    encode_nla(IFA_LOCAL, &non_utf8_ip4.octets()),
                    encode_nla(IFA_LABEL | NLA_F_NESTED, b"br0:0\0"),
                ]
                .concat(),
            ),
            (
                "malformed 3-byte IFA_LOCAL with non-UTF-8 IFA_LABEL",
                [
                    encode_nla(IFA_LOCAL, &[10, 99, 0]),
                    encode_nla(IFA_LABEL, b"eth\xff0\0"),
                ]
                .concat(),
            ),
        ];
        for (label, bad_nlas) in bad_addr_nlas {
            let sock = FakeNetlinkSocket::scripted(
                |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        raw_addr_frame(AddressFamily::Inet, 2, 24, &bad_nlas, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                },
                |seq| {
                    vec![FakeRecv::Datagram(encode_nlmsg(
                        done_nlmsg(0, NLM_F_MULTIPART),
                        seq,
                    ))]
                },
            );
            assert!(dump_on_socket(sock).await.is_err(), "{label} must fail closed");
        }
    }

    #[tokio::test]
    async fn ipv4_and_phonet_fallback_succeeds_and_rejects_malformed_or_mixed_records() {
        use rtnetlink::packet_core::{NLA_F_NESTED, NLM_F_MULTIPART};

        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let extra4: IpAddr = "10.9.9.9".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();

        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(8, "phonet0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let v4_addrs = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };

        // 1. Positive: IPv4-only fallback containing complete IPv4 inventory + valid 1-byte
        // `IFA_LOCAL` `AF_PHONET` record (and alongside valid `AF_MCTP`) succeeds cleanly.
        let sock_ok = FakeNetlinkSocket::scripted(clean_links, v4_addrs, move |seq| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                phonet_addr_frame(8, 0x10, NLM_F_MULTIPART, seq),
                mctp_addr_frame(8, 0x08, NLM_F_MULTIPART, seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        });
        let dump_ok = dump_on_socket(sock_ok)
            .await
            .expect("verified IPv4-only fallback with valid AF_PHONET record must succeed");
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(dump_ok);
        assert!(ifs.available());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert!(ifs.is_local(lan4));
        assert!(ifs.is_local_broadcast(Ipv4Addr::new(192, 168, 1, 255)));

        // 2. Negative: malformed Phonet records, Phonet without complete matching IPv4 fallback,
        // Phonet mixed with AF_INET6, Phonet on AF_INET, and interrupted Phonet fallback must all
        // fail closed.
        type RecvBuilder = Box<dyn Fn(u32) -> Vec<FakeRecv> + Send>;
        let bad_v6_cases: Vec<(&str, RecvBuilder)> = vec![
            (
                "AF_PHONET missing IFA_LOCAL",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        raw_addr_frame(AddressFamily::Phonet, 8, 0, &[], NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET 4-byte IFA_LOCAL",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        raw_addr_frame(
                            AddressFamily::Phonet,
                            8,
                            0,
                            &encode_nla(IFA_LOCAL, &[192, 168, 1, 1]),
                            NLM_F_MULTIPART,
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET conflicting duplicate IFA_LOCAL",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        raw_addr_frame(
                            AddressFamily::Phonet,
                            8,
                            0,
                            &[encode_nla(IFA_LOCAL, &[0x10]), encode_nla(IFA_LOCAL, &[0x20])].concat(),
                            NLM_F_MULTIPART,
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET unexpected IFA_ADDRESS",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        raw_addr_frame(
                            AddressFamily::Phonet,
                            8,
                            0,
                            &[encode_nla(IFA_LOCAL, &[0x10]), encode_nla(IFA_ADDRESS, &[0x10])].concat(),
                            NLM_F_MULTIPART,
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET non-zero prefix length",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        raw_addr_frame(
                            AddressFamily::Phonet,
                            8,
                            8,
                            &encode_nla(IFA_LOCAL, &[0x10]),
                            NLM_F_MULTIPART,
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET interface index 0",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        phonet_addr_frame(0, 0x10, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET NLA_F_NESTED on IFA_LOCAL",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        raw_addr_frame(
                            AddressFamily::Phonet,
                            8,
                            0,
                            &encode_nla(IFA_LOCAL | NLA_F_NESTED, &[0x10]),
                            NLM_F_MULTIPART,
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET without IPv4 fallback inventory",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        phonet_addr_frame(8, 0x10, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET with mismatched IPv4 fallback record",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(extra4), AddressAttribute::Local(extra4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        phonet_addr_frame(8, 0x10, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET mixed with AF_INET6 (Phonet then IPv6)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        phonet_addr_frame(8, 0x10, NLM_F_MULTIPART, seq),
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET mixed with AF_INET6 (IPv6 then Phonet)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        phonet_addr_frame(8, 0x10, NLM_F_MULTIPART, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "AF_PHONET with NLM_F_DUMP_INTR",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                                NLM_F_MULTIPART,
                            ),
                            seq,
                        ),
                        phonet_addr_frame(8, 0x10, NLM_F_MULTIPART | NLM_F_DUMP_INTR, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
        ];

        for (label, v6_responder) in bad_v6_cases {
            let sock = FakeNetlinkSocket::scripted(clean_links, v4_addrs, v6_responder);
            assert!(dump_on_socket(sock).await.is_err(), "{label} must fail closed");
        }

        // AF_PHONET during `RTM_GETADDR(AF_INET)` must always fail closed.
        let sock_v4_phonet = FakeNetlinkSocket::scripted(
            clean_links,
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    encode_nlmsg(
                        addr_nlmsg(
                            2,
                            24,
                            vec![AddressAttribute::Address(lan4), AddressAttribute::Local(lan4)],
                            NLM_F_MULTIPART,
                        ),
                        seq,
                    ),
                    phonet_addr_frame(8, 0x10, NLM_F_MULTIPART, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            |seq| {
                vec![FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                ))]
            },
        );
        assert!(
            dump_on_socket(sock_v4_phonet).await.is_err(),
            "AF_PHONET record during AF_INET dump must fail closed"
        );
    }

    #[tokio::test]
    async fn link_altname_alias_and_ipv4_label_accept_valid_kernel_abi_bytes() {
        use rtnetlink::packet_core::{NLA_F_NESTED, Nla};

        let br0_ip = Ipv4Addr::new(192, 168, 1, 1);
        let alias_ip = Ipv4Addr::new(192, 168, 1, 2);
        let non_utf8_label_ip = Ipv4Addr::new(192, 168, 1, 3);

        // Linux kernel ABI:
        // - `IFLA_IFALIAS` (20): `NLA_STRING` 0..=255 non-NUL bytes (accepts empty, spaces, `:`, `/`, non-UTF-8)
        // - `IFLA_EXT_MASK` (29): 4-byte u32 bitmask (must not collide with alias)
        // - `IFLA_ALT_IFNAME` (53 inside `IFLA_PROP_LIST`): `NLA_STRING` 0..=127 non-NUL bytes
        //   (accepts spaces, colons, slashes, non-UTF-8; never enters `table.names` or report)
        // - `IFA_LABEL` (3 on IPv4 `RTM_NEWADDR`): `nla_strscpy(..., IFNAMSIZ)` 1..=15 non-NUL bytes
        //   (accepts IPv4 alias colons like `br0:0`, spaces like `br0:lan 1`, and non-UTF-8 bytes)
        let alias = LinkAttribute::IfAlias(String::new()).kind();
        let mask = LinkAttribute::ExtMask(Vec::new()).kind();
        assert_eq!(alias, IFLA_IFALIAS);
        assert_ne!(mask, IFLA_IFALIAS);

        let max_alias = [vec![b'a'; IFALIASZ - 1], vec![0]].concat();
        let max_altname = [vec![b'b'; ALTIFNAMSIZ - 1], vec![0]].concat();
        let mut br0_nlas = encode_nla(IFLA_IFNAME, b"br0\0");
        br0_nlas.extend_from_slice(&encode_nla(alias, &max_alias));
        br0_nlas.extend_from_slice(&encode_nla(mask, &7u32.to_ne_bytes()));
        let prop_inner = [
            encode_nla(IFLA_ALT_IFNAME, b"\0"),
            encode_nla(IFLA_ALT_IFNAME, b"lan uplink:1\0"),
            encode_nla(IFLA_ALT_IFNAME, b"alt \xfe:0/1\0"),
            encode_nla(IFLA_ALT_IFNAME, &max_altname),
        ]
        .concat();
        br0_nlas.extend_from_slice(&encode_nla(IFLA_PROP_LIST | NLA_F_NESTED, &prop_inner));

        // Link 3 tests empty `IFLA_IFALIAS` (`b"\0"`).
        let mut wan_nlas = encode_nla(IFLA_IFNAME, b"wan0\0");
        wan_nlas.extend_from_slice(&encode_nla(alias, b"\0"));

        // IPv4 addresses with colon, space, and non-UTF-8 `IFA_LABEL` values (up to 15 bytes).
        let label_colon = [
            encode_nla(IFA_ADDRESS, &br0_ip.octets()),
            encode_nla(IFA_LOCAL, &br0_ip.octets()),
            encode_nla(IFA_LABEL, b"br0:0\0"),
        ]
        .concat();
        let label_space_colon = [
            encode_nla(IFA_ADDRESS, &alias_ip.octets()),
            encode_nla(IFA_LOCAL, &alias_ip.octets()),
            encode_nla(IFA_LABEL, b"br0:lan 1/2\0"),
        ]
        .concat();
        let label_non_utf8 = [
            encode_nla(IFA_ADDRESS, &non_utf8_label_ip.octets()),
            encode_nla(IFA_LOCAL, &non_utf8_label_ip.octets()),
            encode_nla(IFA_LABEL, b"br0:\xff 123456789\0"),
        ]
        .concat();

        let sock = FakeNetlinkSocket::scripted(
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    raw_link_frame(2, &br0_nlas, NLM_F_MULTIPART, seq),
                    raw_link_frame(3, &wan_nlas, NLM_F_MULTIPART, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    raw_addr_frame(AddressFamily::Inet, 2, 24, &label_colon, NLM_F_MULTIPART, seq),
                    raw_addr_frame(
                        AddressFamily::Inet,
                        2,
                        24,
                        &label_space_colon,
                        NLM_F_MULTIPART,
                        seq,
                    ),
                    raw_addr_frame(AddressFamily::Inet, 2, 24, &label_non_utf8, NLM_F_MULTIPART, seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            |seq| {
                vec![FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                ))]
            },
        );

        let dump = dump_on_socket(sock).await.expect(
            "valid spaces/colons/non-UTF-8 in IFA_LABEL, IFLA_ALT_IFNAME, and IFLA_IFALIAS must succeed",
        );
        let ifs = Interfaces::with_manual_clock();
        ifs.apply_refresh(dump);

        assert!(ifs.available());
        assert!(ifs.has_fresh_complete_local_table());
        assert_eq!(ifs.name_of(2).as_deref(), Some("br0"));
        assert_eq!(ifs.name_of(3).as_deref(), Some("wan0"));
        assert_eq!(ifs.interface_of(IpAddr::V4(br0_ip)).as_deref(), Some("br0"));
        assert_eq!(ifs.interface_of(IpAddr::V4(alias_ip)).as_deref(), Some("br0"));
        assert_eq!(
            ifs.interface_of(IpAddr::V4(non_utf8_label_ip)).as_deref(),
            Some("br0")
        );
        assert!(ifs.is_local(IpAddr::V4(br0_ip)));
        assert!(ifs.is_local(IpAddr::V4(alias_ip)));
        assert!(ifs.is_local(IpAddr::V4(non_utf8_label_ip)));
        let report = ifs.report().expect("report present");
        assert!(report.available);
        assert!(!report.truncated);
        assert_eq!(
            report.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["br0", "wan0"]
        );
    }

    #[tokio::test]
    async fn real_linux_phonet_flags_zero_fallback_succeeds_and_preserves_fail_closed_invariants() {
        let lan4_a: IpAddr = "192.168.1.1".parse().unwrap();
        let lan4_b: IpAddr = "10.20.30.1".parse().unwrap();
        let lan6: IpAddr = "fd00::1".parse().unwrap();

        let clean_links = |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(link_nlmsg(2, "br0", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(3, "br1", NLM_F_MULTIPART), seq),
                encode_nlmsg(link_nlmsg(8, "phonet0", NLM_F_MULTIPART), seq),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let v4_addrs = move |seq: u32| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                encode_nlmsg(
                    addr_nlmsg(
                        2,
                        24,
                        vec![AddressAttribute::Address(lan4_a), AddressAttribute::Local(lan4_a)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(
                    addr_nlmsg(
                        3,
                        24,
                        vec![AddressAttribute::Address(lan4_b), AddressAttribute::Local(lan4_b)],
                        NLM_F_MULTIPART,
                    ),
                    seq,
                ),
                encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
            ]))]
        };
        let make_v4_a = move |seq: u32| {
            encode_nlmsg(
                addr_nlmsg(
                    2,
                    24,
                    vec![AddressAttribute::Address(lan4_a), AddressAttribute::Local(lan4_a)],
                    NLM_F_MULTIPART,
                ),
                seq,
            )
        };
        let make_v4_b = move |seq: u32| {
            encode_nlmsg(
                addr_nlmsg(
                    3,
                    24,
                    vec![AddressAttribute::Address(lan4_b), AddressAttribute::Local(lan4_b)],
                    NLM_F_MULTIPART,
                ),
                seq,
            )
        };

        // 1. Positive placements of real Linux `AF_PHONET` (`nlmsg_flags == 0`, as emitted by
        // `net/phonet/pn_netlink.c:fill_addr`): before, between, after IPv4 fallback records,
        // multiple records, and across separate datagrams, always terminated by explicit `NLMSG_DONE`.
        type RecvBuilder = Box<dyn Fn(u32) -> Vec<FakeRecv> + Send>;
        let good_v6_cases: Vec<(&str, RecvBuilder)> = vec![
            (
                "flags==0 Phonet BEFORE IPv4 fallback records",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        phonet_addr_frame(8, 0x10, 0, seq),
                        make_v4_a(seq),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "flags==0 Phonet BETWEEN IPv4 fallback records",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        make_v4_a(seq),
                        phonet_addr_frame(8, 0x10, 0, seq),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "flags==0 Phonet AFTER IPv4 fallback records + multiple Phonet across datagrams",
                Box::new(move |seq| {
                    vec![
                        FakeRecv::Datagram(concat_aligned(&[
                            make_v4_a(seq),
                            phonet_addr_frame(8, 0x10, 0, seq),
                        ])),
                        FakeRecv::Datagram(concat_aligned(&[
                            make_v4_b(seq),
                            phonet_addr_frame(8, 0x14, 0, seq),
                            encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        ])),
                    ]
                }),
            ),
        ];

        for (label, v6_responder) in good_v6_cases {
            let sock = FakeNetlinkSocket::scripted(clean_links, v4_addrs, v6_responder);
            let dump = tokio::time::timeout(Duration::from_secs(2), dump_on_socket(sock))
                .await
                .unwrap_or_else(|_| panic!("{label} timed out"))
                .unwrap_or_else(|e| panic!("{label} must succeed: {e:#}"));
            let ifs = Interfaces::with_manual_clock();
            ifs.apply_refresh(dump);
            assert!(ifs.available(), "{label}");
            assert!(ifs.has_fresh_complete_local_table(), "{label}");
            assert!(ifs.is_local(lan4_a), "{label}");
            assert!(ifs.is_local(lan4_b), "{label}");
            assert_eq!(ifs.name_of(2).as_deref(), Some("br0"), "{label}");
            assert_eq!(ifs.name_of(3).as_deref(), Some("br1"), "{label}");
        }

        // 2. Negative fail-closed cases for `flags == 0` / non-multipart Phonet and non-Phonet control.
        let bad_v6_cases: Vec<(&str, RecvBuilder)> = vec![
            (
                "flags==0 Phonet followed by EOF without NLMSG_DONE",
                Box::new(move |seq| {
                    vec![
                        FakeRecv::Datagram(concat_aligned(&[
                            make_v4_a(seq),
                            make_v4_b(seq),
                            phonet_addr_frame(8, 0x10, 0, seq),
                        ])),
                        FakeRecv::IoError(io::ErrorKind::UnexpectedEof),
                    ]
                }),
            ),
            (
                "flags==0 Phonet with wrong sequence number",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        phonet_addr_frame(8, 0x10, 0, seq.wrapping_add(1)),
                        make_v4_a(seq),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "flags==NLM_F_DUMP_INTR Phonet (without NLM_F_MULTIPART)",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        make_v4_a(seq),
                        phonet_addr_frame(8, 0x10, NLM_F_DUMP_INTR, seq),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "flags==0 Phonet followed by NLMSG_DONE with NLM_F_DUMP_INTR",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        phonet_addr_frame(8, 0x10, 0, seq),
                        make_v4_a(seq),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART | NLM_F_DUMP_INTR), seq),
                    ]))]
                }),
            ),
            (
                "Phonet with unexpected NLM_F_REQUEST flag",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        make_v4_a(seq),
                        make_v4_b(seq),
                        phonet_addr_frame(8, 0x10, NLM_F_REQUEST, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "flags==0 Phonet trailing after NLMSG_DONE in same datagram",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        make_v4_a(seq),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                        phonet_addr_frame(8, 0x10, 0, seq),
                    ]))]
                }),
            ),
            (
                "flags==0 Phonet without complete matching IPv4 fallback",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        make_v4_a(seq),
                        phonet_addr_frame(8, 0x10, 0, seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "flags==0 Phonet mixed with AF_INET6",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        phonet_addr_frame(8, 0x10, 0, seq),
                        encode_nlmsg(
                            addr_nlmsg(2, 64, vec![AddressAttribute::Address(lan6)], NLM_F_MULTIPART),
                            seq,
                        ),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
            (
                "non-Phonet AF_INET record with flags==0 MUST still fail closed",
                Box::new(move |seq| {
                    vec![FakeRecv::Datagram(concat_aligned(&[
                        encode_nlmsg(
                            addr_nlmsg(
                                2,
                                24,
                                vec![AddressAttribute::Address(lan4_a), AddressAttribute::Local(lan4_a)],
                                0,
                            ),
                            seq,
                        ),
                        make_v4_b(seq),
                        encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                    ]))]
                }),
            ),
        ];

        for (label, v6_responder) in bad_v6_cases {
            let sock = FakeNetlinkSocket::scripted(clean_links, v4_addrs, v6_responder);
            let res = tokio::time::timeout(Duration::from_secs(2), dump_on_socket(sock))
                .await
                .unwrap_or_else(|_| panic!("{label} timed out"));
            assert!(res.is_err(), "{label} must fail closed");
        }

        // `flags == 0` Phonet followed by silence (missing `NLMSG_DONE`) keeps awaiting `NLMSG_DONE`
        // rather than accepting early completion, and fails closed cleanly on timeout.
        let sock_missing_done_timeout = FakeNetlinkSocket::scripted(clean_links, v4_addrs, move |seq| {
            vec![FakeRecv::Datagram(concat_aligned(&[
                make_v4_a(seq),
                make_v4_b(seq),
                phonet_addr_frame(8, 0x10, 0, seq),
            ]))]
        });
        let timeout_err = dump_with_timeout(Duration::from_millis(50), move || Ok(sock_missing_done_timeout))
            .await
            .err()
            .expect("flags==0 Phonet stalling without NLMSG_DONE must time out and fail closed");
        assert!(
            format!("{timeout_err:#}").contains("timed out"),
            "expected dump timeout when NLMSG_DONE never arrives, got: {timeout_err:#}"
        );

        // `flags == 0` Phonet during `RTM_GETADDR(AF_INET)` must still fail closed.
        let sock_v4_phonet = FakeNetlinkSocket::scripted(
            clean_links,
            move |seq| {
                vec![FakeRecv::Datagram(concat_aligned(&[
                    phonet_addr_frame(8, 0x10, 0, seq),
                    make_v4_a(seq),
                    make_v4_b(seq),
                    encode_nlmsg(done_nlmsg(0, NLM_F_MULTIPART), seq),
                ]))]
            },
            |seq| {
                vec![FakeRecv::Datagram(encode_nlmsg(
                    done_nlmsg(0, NLM_F_MULTIPART),
                    seq,
                ))]
            },
        );
        let res = tokio::time::timeout(Duration::from_secs(2), dump_on_socket(sock_v4_phonet))
            .await
            .expect("AF_PHONET on AF_INET timed out");
        assert!(
            res.is_err(),
            "flags==0 AF_PHONET during AF_INET dump must fail closed"
        );
    }
}
