//! The kernel's interface and address tables (edge.md §5 "Interfaces without SO_BINDTODEVICE"),
//! read unprivileged over rtnetlink: interface index → name (UDP's `IP_PKTINFO` gives the index
//! a datagram arrived on), and local address → interface (TCP, DoT and DoH match the local
//! address's interface). Refreshed every 30 s and on demand (rate-limited) when a name or
//! address lookup misses. The local subnets' broadcast addresses, for the UDP source policy, are
//! a set built when the table is stored; that lookup never asks for a refresh (a miss is its
//! usual answer), so a subnet added since the last read is judged within 30 s.
//!
//! The same read gives the **inventory** core shows where an interface or address is chosen
//! (#125; [`picket_api::session::InterfaceReport`]): each link's name, state, kind and hardware
//! address with its addresses, bounded. It is kept only as the last report and replaced when a
//! read differs from it; [`Interfaces::generation`] counts the changes, so a session sends it in
//! `hello` and again only when it changed.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::TryStreamExt;
use netlink_packet_route::address::AddressAttribute;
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

pub struct Interfaces {
    table: ArcSwap<Table>,
    available: AtomicBool,
    base: Instant,
    last_refresh_ms: AtomicU64,
    refresh_now: Notify,
    /// The inventory last read (`None` until the first read, successful or not).
    report: ArcSwapOption<InterfaceReport>,
    /// Counts the changes of `report`.
    generation: AtomicU64,
}

impl Interfaces {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            table: ArcSwap::from_pointee(Table::default()),
            available: AtomicBool::new(false),
            base: Instant::now(),
            last_refresh_ms: AtomicU64::new(0),
            refresh_now: Notify::new(),
            report: ArcSwapOption::empty(),
            generation: AtomicU64::new(0),
        })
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
        self.table.store(Arc::new(t.with_broadcasts()));
        self.available.store(true, Relaxed);
    }

    pub fn available(&self) -> bool {
        self.available.load(Relaxed)
    }

    fn ask_refresh(&self) {
        let now = picket_api::duration::as_millis_u64(self.base.elapsed());
        let last = self.last_refresh_ms.load(Relaxed);
        if now.saturating_sub(last) >= picket_api::duration::as_millis_u64(MIN_ON_DEMAND) {
            self.refresh_now.notify_one();
        }
    }

    /// The name of interface `index`.
    pub fn name_of(&self, index: u32) -> Option<Arc<str>> {
        let r = self.table.load().names.get(&index).cloned();
        if r.is_none() {
            self.ask_refresh();
        }
        r
    }

    /// True when `ip` is one of the edge's own addresses.
    pub fn is_local(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || self.table.load().addrs.contains_key(&ip)
    }

    /// The interface a client address is on: the most specific local network holding it. `None`
    /// for an address beyond another hop (or before the table is read).
    pub fn interface_for_client(&self, ip: IpAddr) -> Option<Arc<str>> {
        let t = self.table.load();
        let ip = ip.to_canonical();
        t.nets
            .iter()
            .filter(|(n, _)| n.contains(&ip) && n.prefix_len() > 0)
            .max_by_key(|(n, _)| n.prefix_len())
            .and_then(|(_, i)| t.names.get(i).cloned())
    }

    /// True when `ip` is the directed broadcast address of an IPv4 subnet configured on any
    /// local interface (/31 and /32 networks have none, RFC 3021): one set lookup. False before
    /// the table is read; a subnet added since the last read counts from the next one, within
    /// 30 s (this lookup doesn't ask for a refresh).
    pub fn is_local_broadcast(&self, ip: Ipv4Addr) -> bool {
        self.table.load().broadcasts.contains(&ip)
    }

    /// The interface a local address is configured on.
    pub fn interface_of(&self, ip: IpAddr) -> Option<Arc<str>> {
        let t = self.table.load();
        let ip = ip.to_canonical();
        let r = t.addrs.get(&ip).and_then(|i| t.names.get(i).cloned());
        if r.is_none() {
            self.ask_refresh();
        }
        r
    }

    async fn dump(&self) -> anyhow::Result<()> {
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
                for attr in &a.attributes {
                    if let AddressAttribute::Address(ip) | AddressAttribute::Local(ip) = attr {
                        t.addrs.insert(ip.to_canonical(), a.header.index);
                        held.push((ip.to_canonical(), a.header.prefix_len, a.header.index));
                        if let Ok(n) = ipnet::IpNet::new(ip.to_canonical(), a.header.prefix_len)
                            && t.nets.len() < MAX_ENTRIES
                        {
                            t.nets.push((n.trunc(), a.header.index));
                        }
                    }
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::time::timeout(DUMP_TIMEOUT, fut)
            .await
            .map_err(|_| anyhow::anyhow!("interface dump timed out"))??;
        self.set_inventory(Some(inventory(&found, &held)));
        self.table.store(Arc::new(t.with_broadcasts()));
        self.available.store(true, Relaxed);
        self.last_refresh_ms
            .store(picket_api::duration::as_millis_u64(self.base.elapsed()), Relaxed);
        Ok(())
    }

    /// Keeps the table fresh.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let mut warned = false;
        loop {
            match self.dump().await {
                Ok(()) => warned = false,
                Err(e) => {
                    // The report says so too: core must not show a stale inventory as current.
                    self.set_inventory(None);
                    if !warned {
                        tracing::warn!(
                            "interface table unavailable ({}); listeners restricted by `interfaces` drop their queries",
                            crate::diag::cap_chain(&e)
                        );
                        warned = true;
                    }
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(REFRESH) => {}
                _ = self.refresh_now.notified() => {}
            }
        }
    }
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
}
