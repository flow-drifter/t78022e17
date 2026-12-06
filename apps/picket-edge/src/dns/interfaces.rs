//! The kernel's interface and address tables (edge.md §5 "Interfaces without SO_BINDTODEVICE"),
//! read unprivileged over rtnetlink: interface index → name (UDP's `IP_PKTINFO` gives the index
//! a datagram arrived on), and local address → interface (TCP, DoT and DoH match the local
//! address's interface). Refreshed every 30 s and on demand (rate-limited across both failed and
//! successful attempts) when a name or address lookup misses. A failed refresh marks the active
//! enforcement mappings and reported inventory unavailable so interface-restricted listeners fail
//! closed (and client-interface lookups return `None` to err toward enforcement) until a later
//! refresh succeeds, while preserving the last-known table for defensive source and self
//! exclusions (`is_local_broadcast` and `is_local`). On point-to-point links with a distinct peer
//! (`IFA_LOCAL != IFA_ADDRESS`), `IFA_LOCAL` is modeled as a host endpoint (`/32` or `/128`) and
//! the client network is derived from peer `IFA_ADDRESS/prefix` without inventing a local subnet
//! or reporting the peer as a local address. The local subnets' broadcast addresses, for the UDP
//! source policy, are a set built when the table is stored; that lookup never asks for a refresh
//! (a miss is its usual answer), so a subnet added since the last read is judged within 30 s.
//!
//! The same read gives the **inventory** core shows where an interface or address is chosen
//! (#125; [`picket_api::session::InterfaceReport`]): each link's name, state, kind and hardware
//! address with its addresses, bounded. It is kept only as the last report and replaced when a
//! read differs from it; [`Interfaces::generation`] counts the changes, so a session sends it in
//! `hello` and again only when it changed.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::TryStreamExt;
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkInfo, LinkLayerType};
use tokio::sync::Notify;

use picket_api::session::{
    Interface, InterfaceReport, MAX_INTERFACE_ADDRESSES, MAX_INTERFACES, MAX_REPORT_ADDRESSES,
};
use picket_api::time::Timestamp;

const REFRESH: Duration = Duration::from_secs(30);
const MIN_ON_DEMAND: Duration = Duration::from_secs(2);
const DUMP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ENTRIES: usize = 4096;
/// Sentinel timestamp meaning no refresh attempt (or no successful read) has happened yet.
const NEVER_MS: u64 = u64::MAX;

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
            Self::Manual(ms) => ms.load(Relaxed),
        }
    }

    #[cfg(test)]
    fn advance(&self, delta: Duration) {
        if let Self::Manual(ms) = self {
            ms.fetch_add(picket_api::duration::as_millis_u64(delta), Relaxed);
        }
    }
}

fn host_prefix_len(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// Extracts the local endpoint (with its reported prefix length) and on-link client network from
/// an rtnetlink address message.
///
/// For broadcast interfaces, IPv4 carries identical `IFA_LOCAL` and `IFA_ADDRESS` while IPv6
/// carries only `IFA_ADDRESS`: both the local endpoint and client network use that address and
/// `ifa_prefixlen`. For point-to-point links with a distinct peer (`IFA_LOCAL != IFA_ADDRESS`),
/// `IFA_LOCAL` is this host's endpoint (modeled as a `/32` or `/128` host so no local subnet is
/// invented), while `IFA_ADDRESS/ifa_prefixlen` gives the peer/client network without reporting
/// the peer as a local address.
fn parse_address(msg: &AddressMessage) -> Option<(IpAddr, u8, Option<ipnet::IpNet>)> {
    let mut local = None;
    let mut address = None;
    for attr in &msg.attributes {
        match attr {
            AddressAttribute::Local(ip) => local = Some(ip.to_canonical()),
            AddressAttribute::Address(ip) => address = Some(ip.to_canonical()),
            _ => {}
        }
    }
    match (local, address) {
        (Some(local), Some(peer)) if local != peer => Some((
            local,
            host_prefix_len(local),
            ipnet::IpNet::new(peer, msg.header.prefix_len)
                .ok()
                .map(|n| n.trunc()),
        )),
        (Some(ip), _) | (None, Some(ip)) => Some((
            ip,
            msg.header.prefix_len,
            ipnet::IpNet::new(ip, msg.header.prefix_len)
                .ok()
                .map(|n| n.trunc()),
        )),
        (None, None) => None,
    }
}

fn record_address(t: &mut Table, held: &mut Vec<(IpAddr, u8, u32)>, msg: &AddressMessage) {
    let Some((local, local_prefix_len, client_net)) = parse_address(msg) else {
        return;
    };
    let index = msg.header.index;
    t.addrs.insert(local, index);
    held.push((local, local_prefix_len, index));
    if let Some(net) = client_net
        && t.nets.len() < MAX_ENTRIES
    {
        t.nets.push((net, index));
    }
}

struct Snapshot {
    table: Table,
    links: Vec<Link>,
    addrs: Vec<(IpAddr, u8, u32)>,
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

#[derive(Debug, Default)]
struct State {
    /// True only when the latest refresh succeeded (or `set()` was called).
    available: bool,
    /// The latest successfully read table (preserved across failed refreshes for defensive
    /// source/self exclusions while gated on `available` for current-mapping enforcement).
    table: Arc<Table>,
}

pub struct Interfaces {
    /// Current availability and last-known table kept in one atomic snapshot so availability and
    /// mappings never disagree.
    state: ArcSwap<State>,
    clock: Monotonic,
    /// Elapsed ms since `clock`'s origin of the most recent refresh attempt (successful or
    /// failed), or [`NEVER_MS`] before any attempt. Rate-limits on-demand refreshes.
    last_attempt_ms: AtomicU64,
    /// Elapsed ms since `clock`'s origin of the most recent successful read of usable data, or
    /// [`NEVER_MS`] before any success. Tracked independently of `last_attempt_ms`.
    last_success_ms: AtomicU64,
    /// True while a refresh attempt is actively in flight.
    refreshing: AtomicBool,
    refresh_now: Notify,
    /// The inventory last read (`None` until the first read, successful or not).
    report: ArcSwapOption<InterfaceReport>,
    /// Counts the changes of `report`.
    generation: AtomicU64,
}

impl Interfaces {
    pub fn new() -> Arc<Self> {
        Self::with_clock(Monotonic::Std(Instant::now()))
    }

    fn with_clock(clock: Monotonic) -> Arc<Self> {
        Arc::new(Self {
            state: ArcSwap::from_pointee(State::default()),
            clock,
            last_attempt_ms: AtomicU64::new(NEVER_MS),
            last_success_ms: AtomicU64::new(NEVER_MS),
            refreshing: AtomicBool::new(false),
            refresh_now: Notify::new(),
            report: ArcSwapOption::empty(),
            generation: AtomicU64::new(0),
        })
    }

    #[cfg(test)]
    fn with_manual_clock() -> Arc<Self> {
        Self::with_clock(Monotonic::Manual(AtomicU64::new(0)))
    }

    /// The inventory to report (#125), if the tables were read (or a read was tried) yet.
    pub fn report(&self) -> Option<InterfaceReport> {
        self.report.load().as_deref().cloned()
    }

    /// Counts the changes of [`Self::report`]: a session sends the report again when this
    /// differs from the value it read before it last sent one.
    pub fn generation(&self) -> u64 {
        self.generation.load(Relaxed)
    }

    /// Records the inventory a read gave (`Some`), or that the read failed (`None`: the last
    /// items stay, marked unavailable). Only a change replaces the report and counts.
    pub fn set_inventory(&self, read: Option<(Vec<Interface>, bool)>) {
        let cur = self.report.load_full();
        let next = match (read, cur.as_deref()) {
            (Some((items, truncated)), Some(c))
                if c.available && c.items == items && c.truncated == truncated =>
            {
                return;
            }
            (Some((items, truncated)), _) => InterfaceReport {
                since: Timestamp::now(),
                available: true,
                items,
                truncated,
            },
            (None, Some(c)) if !c.available => return,
            (None, Some(c)) => InterfaceReport {
                available: false,
                ..c.clone()
            },
            (None, None) => InterfaceReport {
                since: Timestamp::now(),
                available: false,
                items: Vec::new(),
                truncated: false,
            },
        };
        self.report.store(Some(Arc::new(next)));
        self.generation.fetch_add(1, Relaxed);
    }

    /// A table set directly (tests).
    pub fn set(&self, t: Table) {
        let now = self.clock.elapsed_ms();
        self.last_success_ms.store(now, Release);
        self.last_attempt_ms.store(now, Release);
        self.state.store(Arc::new(State {
            available: true,
            table: Arc::new(t.with_broadcasts()),
        }));
    }

    /// Records a failed refresh: marks current enforcement mappings unavailable so
    /// interface-restricted listeners fail closed, marks the reported inventory unavailable,
    /// preserves the last-known table for defensive source/self exclusions (`is_local_broadcast`,
    /// `is_local`), and advances the attempt timestamp without resetting the age of the last
    /// successful read.
    pub fn mark_unavailable(&self) {
        let now = self.clock.elapsed_ms();
        self.last_attempt_ms.store(now, Release);
        self.state.rcu(|cur| {
            if cur.available {
                Arc::new(State {
                    available: false,
                    table: Arc::clone(&cur.table),
                })
            } else {
                Arc::clone(cur)
            }
        });
        self.set_inventory(None);
    }

    fn apply_refresh(&self, snapshot: Snapshot) {
        let now = self.clock.elapsed_ms();
        self.last_success_ms.store(now, Release);
        self.last_attempt_ms.store(now, Release);
        self.set_inventory(Some(inventory(&snapshot.links, &snapshot.addrs)));
        self.state.store(Arc::new(State {
            available: true,
            table: Arc::new(snapshot.table.with_broadcasts()),
        }));
    }

    pub fn available(&self) -> bool {
        self.state.load().available
    }

    /// Time elapsed since the most recent refresh attempt (successful or failed), or `None`
    /// before any attempt has been recorded.
    pub fn last_attempt_age(&self) -> Option<Duration> {
        let last = self.last_attempt_ms.load(Acquire);
        (last != NEVER_MS).then(|| Duration::from_millis(self.clock.elapsed_ms().saturating_sub(last)))
    }

    /// Time elapsed since the most recent successful read of usable interface data, or `None`
    /// before any refresh has succeeded. Failed refresh attempts do not reset this age.
    pub fn last_success_age(&self) -> Option<Duration> {
        let last = self.last_success_ms.load(Acquire);
        (last != NEVER_MS).then(|| Duration::from_millis(self.clock.elapsed_ms().saturating_sub(last)))
    }

    fn on_demand_ready(&self) -> bool {
        let last = self.last_attempt_ms.load(Acquire);
        last == NEVER_MS
            || self.clock.elapsed_ms().saturating_sub(last)
                >= picket_api::duration::as_millis_u64(MIN_ON_DEMAND)
    }

    fn ask_refresh(&self) -> bool {
        if self.refreshing.load(Acquire) || !self.on_demand_ready() {
            return false;
        }
        self.refresh_now.notify_one();
        true
    }

    /// The name of interface `index`, or `None` when unknown or after a failed refresh.
    pub fn name_of(&self, index: u32) -> Option<Arc<str>> {
        let st = self.state.load();
        let r = st
            .available
            .then(|| st.table.names.get(&index).cloned())
            .flatten();
        if r.is_none() {
            self.ask_refresh();
        }
        r
    }

    /// True when `ip` is one of the edge's own addresses. Preserves last-known local addresses
    /// across a failed refresh so temporary-allow exclusions remain defensive until a fresh read
    /// replaces them.
    pub fn is_local(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || self.state.load().table.addrs.contains_key(&ip)
    }

    /// The interface a client address is on: the most specific local network holding it. `None`
    /// for an address beyond another hop (or when current interface mappings are unavailable).
    pub fn interface_for_client(&self, ip: IpAddr) -> Option<Arc<str>> {
        let st = self.state.load();
        if !st.available {
            return None;
        }
        let ip = ip.to_canonical();
        st.table
            .nets
            .iter()
            .filter(|(n, _)| n.contains(&ip) && n.prefix_len() > 0)
            .max_by_key(|(n, _)| n.prefix_len())
            .and_then(|(_, i)| st.table.names.get(i).cloned())
    }

    /// True when `ip` is the directed broadcast address of an IPv4 subnet configured on any
    /// local interface (/31 and /32 networks have none, RFC 3021): one set lookup. False before
    /// the first successful read; preserves the last-known broadcast addresses across a failed
    /// refresh so unrestricted UDP listeners keep rejecting local directed-broadcast sources
    /// until a fresh read replaces them. A subnet added since the last read counts from the next
    /// one, within 30 s (this lookup doesn't ask for a refresh).
    pub fn is_local_broadcast(&self, ip: Ipv4Addr) -> bool {
        self.state.load().table.broadcasts.contains(&ip)
    }

    /// The interface a local address is configured on, or `None` when unknown or after a failed
    /// refresh.
    pub fn interface_of(&self, ip: IpAddr) -> Option<Arc<str>> {
        let st = self.state.load();
        let ip = ip.to_canonical();
        let r = st
            .available
            .then(|| {
                st.table
                    .addrs
                    .get(&ip)
                    .and_then(|i| st.table.names.get(i).cloned())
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

    async fn run_with<F, Fut, W, Wait>(
        self: Arc<Self>,
        mut fetch: F,
        mut next_periodic: W,
    ) -> anyhow::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<Snapshot>>,
        W: FnMut() -> Wait,
        Wait: std::future::Future<Output = ()>,
    {
        struct ClearRefreshing<'a>(&'a AtomicBool);
        impl Drop for ClearRefreshing<'_> {
            fn drop(&mut self) {
                self.0.store(false, Release);
            }
        }

        let mut warned = false;
        loop {
            self.refreshing.store(true, Release);
            let clear = ClearRefreshing(&self.refreshing);
            self.last_attempt_ms.store(self.clock.elapsed_ms(), Release);
            match fetch().await {
                Ok(snapshot) => {
                    self.apply_refresh(snapshot);
                    warned = false;
                }
                Err(e) => {
                    // Mark both the enforcement table and the reported inventory unavailable:
                    // restricted listeners fail closed and core must not show stale data as current.
                    self.mark_unavailable();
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

async fn dump_kernel() -> anyhow::Result<Snapshot> {
    let (conn, handle, _) = rtnetlink::new_connection()?;
    let task = tokio::spawn(conn);
    struct Abort(tokio::task::JoinHandle<()>);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _g = Abort(task);
    let mut t = Table::default();
    // For the inventory: the links, and each address with its prefix length and interface.
    let mut found: Vec<Link> = Vec::new();
    let mut held: Vec<(IpAddr, u8, u32)> = Vec::new();
    let fut = async {
        let mut links = handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            if t.names.len() >= MAX_ENTRIES {
                break;
            }
            let mut name = None;
            let mut mac = None;
            let mut kind = None;
            for a in &l.attributes {
                match a {
                    LinkAttribute::IfName(n) => name = Some(n.clone()),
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
            let Some(name) = name else { continue };
            t.names.insert(l.header.index, name.as_str().into());
            let flags = l.header.flags;
            found.push(Link {
                index: l.header.index,
                up: flags.contains(LinkFlags::Up),
                carrier: flags.contains(LinkFlags::LowerUp),
                kind: kind.unwrap_or_else(|| {
                    if flags.contains(LinkFlags::Loopback) {
                        "loopback".into()
                    } else if l.header.link_layer_type == LinkLayerType::Ether {
                        "ethernet".into()
                    } else {
                        "other".into()
                    }
                }),
                mac,
                name,
            });
        }
        let mut addrs = handle.address().get().execute();
        while let Some(a) = addrs.try_next().await? {
            if t.addrs.len() >= MAX_ENTRIES {
                break;
            }
            record_address(&mut t, &mut held, &a);
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(DUMP_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow::anyhow!("interface dump timed out"))??;
    Ok(Snapshot {
        table: t,
        links: found,
        addrs: held,
    })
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
        msg.attributes = attributes;
        msg
    }

    fn snapshot_for(links: Vec<Link>, addrs: Vec<(IpAddr, u8, u32)>) -> Snapshot {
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
        Snapshot { table, links, addrs }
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
            // Non-address metadata only: ignored.
            addr_msg(2, 24, vec![AddressAttribute::Label("br0".into())]),
        ];
        for msg in &messages {
            record_address(&mut t, &mut held, msg);
        }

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
            Ok(snapshot_for(
                vec![link(2, "br0"), link(3, "wg0")],
                vec![
                    ("192.168.1.1".parse().unwrap(), 24, 2),
                    ("10.10.0.1".parse().unwrap(), 24, 3),
                ],
            )),
            Err(anyhow::anyhow!("rtnetlink unavailable")),
            Ok(snapshot_for(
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

        // Next periodic refresh fails: current enforcement mappings fail closed and the inventory
        // is marked unavailable, while last-known own IPs and directed broadcasts remain excluded.
        ifs.clock.advance(REFRESH);
        periodic.notify_one();
        done_rx.recv().await.unwrap();
        assert!(!ifs.available());
        assert_eq!(ifs.name_of(2), None);
        assert_eq!(ifs.interface_of(old_own), None);
        assert_eq!(ifs.interface_for_client(client_old), None);
        assert!(ifs.is_local(old_own));
        assert!(ifs.is_local("10.10.0.1".parse().unwrap()));
        assert!(ifs.is_local("127.0.0.1".parse().unwrap()));
        assert!(!crate::bypass::allowable_ip(old_own, &ifs));
        assert!(crate::bypass::allowable_ip(client_old, &ifs));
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
            Ok(snapshot_for(
                vec![link(2, "br0")],
                vec![("192.168.1.1".parse().unwrap(), 24, 2)],
            )),
            Err(anyhow::anyhow!("dump failed 1")),
            Err(anyhow::anyhow!("dump failed 2")),
            Ok(snapshot_for(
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
}
