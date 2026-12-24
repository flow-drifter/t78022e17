//! The neighbour watch (edge.md §1, §5 Devices): every IPv4 and IPv6 address the gateway's
//! neighbour table holds for one MAC (on-link only), from an unprivileged rtnetlink dump plus the
//! `RTNLGRP_NEIGH` multicast group (RTM_NEWNEIGH / RTM_DELNEIGH). The maps sit behind `ArcSwap`;
//! subscribers hear when a MAC gains an address (temporary allows, [`crate::bypass`], and the
//! firewall's backfill, [`crate::firewall`], use it). Without netlink (a sandbox, a container) the maps stay empty and devices fall back
//! to addresses; the watch retries every few minutes.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use arc_swap::ArcSwap;
use futures_util::{Stream, StreamExt};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_core::NetlinkPayload;
use tokio::sync::broadcast;

/// A MAC address.
pub type Mac = [u8; 6];

/// Most addresses tracked.
pub const MAX_ADDRESSES: usize = 65_536;
/// Full re-dump period (resynchronises after a missed multicast message).
const RESYNC: Duration = Duration::from_secs(300);
/// How long a full dump may take.
const DUMP_TIMEOUT: Duration = Duration::from_secs(30);
/// Fewest seconds between re-reads asked for by [`Neighbours::nudge`] or made up for lost messages.
pub const REREAD_EVERY: Duration = Duration::from_secs(2);

/// `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(m: &Mac) -> String {
    crate::dns::assigned::MacText::new(m).as_str().to_owned()
}

/// Parses `aa:bb:cc:dd:ee:ff` (any case).
pub fn parse_mac(s: &str) -> Option<Mac> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

/// The neighbour maps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NeighbourMap {
    pub by_mac: HashMap<Mac, BTreeSet<IpAddr>>,
    pub by_ip: HashMap<IpAddr, Mac>,
    /// Each address's entries by the link (interface index) the kernel holds them on, from the
    /// netlink watch ([`Neighbours::apply_on`], [`Neighbours::replace_on`]). One address can be a
    /// different device on each of two links (overlapping subnets, #729); `by_ip` keeps only the
    /// last. Changes without a link ([`Neighbours::apply`]) leave this map alone, except that a
    /// removal drops the address on every link.
    pub links: HashMap<IpAddr, LinkEntries>,
}

/// One address's entries, by link: (interface index, MAC).
pub type LinkEntries = smallvec::SmallVec<[(u32, Mac); 1]>;

/// Most links one address is tracked on: covers every network a site may hold.
pub const MAX_LINKS_PER_ADDRESS: usize = picket_api::unifi::MAX_SITE_NETWORKS;

impl NeighbourMap {
    /// The MAC `ip` has on link `link`.
    pub fn mac_on(&self, link: u32, ip: &IpAddr) -> Option<Mac> {
        self.links
            .get(&ip.to_canonical())?
            .iter()
            .find_map(|&(l, m)| (l == link).then_some(m))
    }

    /// Every link `ip` has an entry on, with its MAC there.
    pub fn links_of(&self, ip: &IpAddr) -> &[(u32, Mac)] {
        self.links.get(&ip.to_canonical()).map_or(&[], |v| v.as_slice())
    }
}

/// One change to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Upsert { ip: IpAddr, mac: Mac },
    Remove { ip: IpAddr },
}

/// What subscribers hear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighbourEvent {
    /// The same MAC and address appeared on a new link, or left one link of several without the
    /// address changing owner.
    LinkChanged {
        mac: Mac,
        ip: IpAddr,
    },
    Gained {
        mac: Mac,
        ip: IpAddr,
    },
    Lost {
        mac: Mac,
        ip: IpAddr,
    },
}

pub struct Neighbours {
    map: ArcSwap<NeighbourMap>,
    events: broadcast::Sender<NeighbourEvent>,
    available: AtomicBool,
    /// The owner each address had when it left the table ([`Self::departed`]). Changes to the
    /// table record their departures and store the new table under this lock, so a read under
    /// it sees the two agree.
    departed: std::sync::Mutex<Departed>,
    /// A re-read asked for ([`Self::nudge`]).
    reread: tokio::sync::Notify,
    /// The addresses the kernel was asked to resolve ([`crate::neighbour_resolve`]).
    pub(crate) resolving: crate::neighbour_resolve::Resolving,
}

/// The owners of addresses that left the table, each with the order it left in, bounded as the
/// table is: past the bound, the older half goes.
#[derive(Default)]
struct Departed {
    by_ip: HashMap<IpAddr, (Mac, u64)>,
    by_link: HashMap<(u32, IpAddr), (Mac, u64)>,
    seq: u64,
}

impl Departed {
    /// Notes `events` and per-link changes `link_changes`, which take the table to `next`: an
    /// address (or `(link, address)` entry) they take out of it departed with its owner then, and
    /// one they put (back) in it hasn't.
    fn note(
        &mut self,
        events: &[NeighbourEvent],
        link_changes: &[(u32, IpAddr, Option<Mac>)],
        next: &NeighbourMap,
    ) {
        for e in events {
            match *e {
                NeighbourEvent::Lost { mac, ip } if !next.by_ip.contains_key(&ip) => {
                    self.seq += 1;
                    self.by_ip.insert(ip, (mac, self.seq));
                }
                NeighbourEvent::Gained { ip, .. } => {
                    self.by_ip.remove(&ip);
                }
                NeighbourEvent::Lost { .. } | NeighbourEvent::LinkChanged { .. } => {}
            }
        }
        for &(link, ip, departed_mac) in link_changes {
            match departed_mac {
                Some(mac) if next.mac_on(link, &ip).is_none() => {
                    self.seq += 1;
                    self.by_link.insert((link, ip), (mac, self.seq));
                }
                None => {
                    self.by_link.remove(&(link, ip));
                }
                Some(_) => {}
            }
        }
        if self.by_ip.len() > MAX_ADDRESSES {
            let mut seqs: Vec<u64> = self.by_ip.values().map(|&(_, s)| s).collect();
            let from = seqs.len() - MAX_ADDRESSES / 2;
            let (_, floor, _) = seqs.select_nth_unstable(from);
            let floor = *floor;
            self.by_ip.retain(|_, &mut (_, s)| s >= floor);
        }
        if self.by_link.len() > MAX_ADDRESSES {
            let mut seqs: Vec<u64> = self.by_link.values().map(|&(_, s)| s).collect();
            let from = seqs.len() - MAX_ADDRESSES / 2;
            let (_, floor, _) = seqs.select_nth_unstable(from);
            let floor = *floor;
            self.by_link.retain(|_, &mut (_, s)| s >= floor);
        }
    }
}

impl Neighbours {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            map: ArcSwap::from_pointee(NeighbourMap::default()),
            events: broadcast::channel(1024).0,
            available: AtomicBool::new(false),
            departed: std::sync::Mutex::new(Departed::default()),
            reread: tokio::sync::Notify::new(),
            resolving: Default::default(),
        })
    }

    pub fn snapshot(&self) -> Arc<NeighbourMap> {
        self.map.load_full()
    }

    /// The MAC an address belongs to. An IPv4-mapped IPv6 address (how a dual-stack listener
    /// sees an IPv4 client) is looked up as IPv4.
    pub fn mac_of(&self, ip: &IpAddr) -> Option<Mac> {
        self.map.load().by_ip.get(&ip.to_canonical()).copied()
    }

    /// The owner an address had when it last left the table, while it stays out of it: the
    /// latest owner the table knew, whatever order its events reach their subscribers in. Read
    /// with the table under the lock its changes take, so the two agree.
    pub fn departed(&self, ip: &IpAddr) -> Option<Mac> {
        let ip = ip.to_canonical();
        let d = self
            .departed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.map.load().by_ip.contains_key(&ip) {
            return None;
        }
        d.by_ip.get(&ip).map(|&(mac, _)| mac)
    }

    /// The owner an address had on `link` when that link's entry last left the table, while no
    /// entry for `ip` is present on `link`. Read under the same lock as [`Self::departed`].
    pub fn departed_on(&self, link: u32, ip: &IpAddr) -> Option<Mac> {
        let ip = ip.to_canonical();
        let d = self
            .departed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.map.load().mac_on(link, &ip).is_some() {
            return None;
        }
        d.by_link.get(&(link, ip)).map(|&(mac, _)| mac)
    }

    pub fn addresses_of(&self, mac: &Mac) -> Vec<IpAddr> {
        self.map
            .load()
            .by_mac
            .get(mac)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Asks the watch to re-read the table soon: a source the query path couldn't verify may
    /// have an entry a missed message left out. At most one re-read per [`REREAD_EVERY`]; the
    /// call itself takes no lock and allocates nothing.
    pub fn nudge(&self) {
        self.reread.notify_one();
    }

    /// Whether the netlink watch is running.
    pub fn available(&self) -> bool {
        self.available.load(Relaxed)
    }

    /// Changes as they happen (a lagging subscriber misses some; it can re-read the map).
    pub fn subscribe(&self) -> broadcast::Receiver<NeighbourEvent> {
        self.events.subscribe()
    }

    /// Applies incremental changes.
    pub fn apply(&self, changes: &[Change]) {
        self.apply_links(changes.iter().map(|c| (*c, None)));
    }

    /// Applies incremental changes, each with the link (interface index) the kernel reported it
    /// on: a removal there drops only that link's entry.
    pub fn apply_on(&self, changes: &[(Change, u32)]) {
        self.apply_links(changes.iter().map(|&(c, l)| (c, Some(l))));
    }

    fn apply_links(&self, changes: impl ExactSizeIterator<Item = (Change, Option<u32>)>) {
        if changes.len() == 0 {
            return;
        }
        let mut next = NeighbourMap::clone(&self.map.load());
        let mut events = vec![];
        let mut link_changes = vec![];
        for (c, link) in changes {
            apply_one(&mut next, c, link, &mut events, &mut link_changes);
        }
        let mut d = self
            .departed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        d.note(&events, &link_changes, &next);
        self.map.store(Arc::new(next));
        drop(d);
        for e in events {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = self.events.send(e);
        }
    }

    /// Replaces the whole table with a dump, announcing the differences. An address the dump
    /// gives more than one owner (an entry on each of two links, an IPv4 address and its
    /// IPv4-mapped form) is the last one's, as a later change would make it: the owners it names
    /// before don't keep it.
    pub fn replace(&self, entries: &[(IpAddr, Mac)]) {
        self.replace_links(entries.iter().map(|&(ip, mac)| (ip, mac, None)));
    }

    /// [`Self::replace`] with each entry's link (interface index), as a dump gives them.
    pub fn replace_on(&self, entries: &[(IpAddr, Mac, u32)]) {
        self.replace_links(entries.iter().map(|&(ip, mac, l)| (ip, mac, Some(l))));
    }

    fn replace_links(&self, entries: impl Iterator<Item = (IpAddr, Mac, Option<u32>)>) {
        let cur = self.map.load_full();
        let next = build_neighbour_map(entries);
        let (events, link_changes) = diff_neighbour_maps(&cur, &next);
        let mut d = self
            .departed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        d.note(&events, &link_changes, &next);
        self.map.store(Arc::new(next));
        drop(d);
        for e in events {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = self.events.send(e);
        }
    }

    /// Dumps and follows the neighbour table; retries every 5 minutes where netlink isn't
    /// available, and after [`REREAD_EVERY`] when a watch that worked fails: until it is back,
    /// clients can't be told apart. The warning repeats only after the watch had worked in between.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let mut warned = false;
        let mut wait = RESYNC;
        loop {
            match self.watch().await {
                Ok(()) => {}
                Err(e) => {
                    // The previous dump can no longer prove who holds a reused address.
                    // Publish departures before retrying, including to firewall subscribers.
                    self.replace_on(&[]);
                    if self.available.swap(false, Relaxed) {
                        wait = REREAD_EVERY;
                        warned = false;
                    }
                    if !warned {
                        tracing::warn!(
                            "neighbour table unavailable ({}); devices fall back to addresses",
                            crate::diag::cap_chain(&e)
                        );
                        warned = true;
                    }
                }
            }
            tokio::time::sleep(wait).await;
        }
    }

    async fn watch(&self) -> anyhow::Result<()> {
        use rtnetlink::MulticastGroup;
        let (conn, handle, messages) = rtnetlink::new_multicast_connection(&[MulticastGroup::Neigh])?;
        let conn_task = tokio::spawn(conn);
        let _guard = AbortOnDrop(conn_task);
        self.dump(&handle).await?;
        self.available.store(true, Relaxed);
        self.follow(messages.map(|(m, _)| m.payload), || self.dump(&handle))
            .await
    }

    /// Applies `messages` as they come, and calls `dump` for a full read every [`RESYNC`], and
    /// within [`REREAD_EVERY`] of a [`Self::nudge`]. When the kernel drops messages because the
    /// socket is full, the read comes that long after it says so, which is before the older
    /// messages still in the socket: applied after the read, they would undo it, as the ones that
    /// replaced them are lost. Further losses until then don't put it off, but lead to
    /// another.
    async fn follow<D, F>(
        &self,
        mut messages: impl Stream<Item = NetlinkPayload<RouteNetlinkMessage>> + Unpin,
        dump: D,
    ) -> anyhow::Result<()>
    where
        D: Fn() -> F,
        F: Future<Output = anyhow::Result<()>>,
    {
        let mut resync = tokio::time::interval_at(tokio::time::Instant::now() + RESYNC, RESYNC);
        let mut next_read = tokio::time::Instant::now() + REREAD_EVERY;
        let mut pending = false;
        let mut lost: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                // Rate-limit full dumps without delaying multicast updates.
                () = self.reread.notified(), if !pending => pending = true,
                () = tokio::time::sleep_until(next_read), if pending => {
                    // One that came too soon after the last loss is followed by another.
                    lost = lost.filter(|at| at.elapsed() < REREAD_EVERY);
                    pending = lost.is_some();
                    dump().await?;
                    next_read = tokio::time::Instant::now() + REREAD_EVERY;
                }
                m = messages.next() => {
                    let Some(msg) = m else { anyhow::bail!("netlink connection closed") };
                    let mut changes: Vec<(Change, u32)> = vec![];
                    let mut dropped = push_change(&mut changes, msg);
                    // Batch whatever else is queued, then swap once.
                    while changes.len() < 4096 {
                        match tokio::time::timeout(Duration::ZERO, messages.next()).await {
                            Ok(Some(msg)) => dropped |= push_change(&mut changes, msg),
                            _ => break,
                        }
                    }
                    self.apply_on(&changes);
                    if dropped {
                        let now = tokio::time::Instant::now();
                        if lost.replace(now).is_none() {
                            pending = true;
                            next_read = now + REREAD_EVERY;
                        }
                    }
                }
                _ = resync.tick() => {
                    pending = lost.is_some();
                    dump().await?;
                    next_read = tokio::time::Instant::now() + REREAD_EVERY;
                }
            }
        }
    }

    async fn dump(&self, handle: &rtnetlink::Handle) -> anyhow::Result<()> {
        let mut stream = handle.neighbours().get().execute();
        let mut entries = vec![];
        let deadline = tokio::time::Instant::now() + DUMP_TIMEOUT;
        while let Some(m) = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| anyhow::anyhow!("neighbour dump timed out"))?
        {
            let m = m?;
            if let Some((Change::Upsert { ip, mac }, link)) = parse_link(&m, true) {
                entries.push((ip, mac, link));
            }
            if entries.len() >= MAX_ADDRESSES {
                break;
            }
        }
        self.replace_on(&entries);
        Ok(())
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Adds a message's change to `out`. True when it says that messages were lost instead.
fn push_change(out: &mut Vec<(Change, u32)>, payload: NetlinkPayload<RouteNetlinkMessage>) -> bool {
    match payload {
        NetlinkPayload::Overrun(_) => return true,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
            out.extend(parse_link(&m, true))
        }
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelNeighbour(m)) => {
            out.extend(parse_link(&m, false))
        }
        _ => {}
    }
    false
}

/// A neighbour message as a change: an on-link entry with a unicast MAC in a usable state is an
/// upsert; a deleted, failed, incomplete or unresolved (`NOARP`, `NONE`) one, or one without a
/// usable MAC, removes the address. Proxy entries (the gateway answering for another host) and
/// loopback, multicast or unspecified addresses are no device's. IPv4-mapped IPv6 addresses are
/// stored as IPv4.
pub fn parse(m: &NeighbourMessage, new: bool) -> Option<Change> {
    parse_link(m, new).map(|(c, _)| c)
}

/// [`parse`], with the link (interface index) the entry is on.
pub fn parse_link(m: &NeighbourMessage, new: bool) -> Option<(Change, u32)> {
    let link = m.header.ifindex;
    parse_entry(m, new).map(|c| (c, link))
}

fn parse_entry(m: &NeighbourMessage, new: bool) -> Option<Change> {
    if m.header.flags.contains(NeighbourFlags::Proxy) {
        return None;
    }
    let ip = m
        .attributes
        .iter()
        .find_map(|a| match a {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => Some(IpAddr::V4(*v4)),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => Some(IpAddr::V6(*v6)),
            _ => None,
        })?
        .to_canonical();
    if picket_api::is_unspecified(ip) || ip.is_loopback() || ip.is_multicast() {
        return None;
    }
    let gone = !new
        || matches!(
            m.header.state,
            NeighbourState::Failed
                | NeighbourState::Incomplete
                | NeighbourState::Noarp
                | NeighbourState::None
        );
    if gone {
        return Some(Change::Remove { ip });
    }
    let mac: Option<Mac> = m.attributes.iter().find_map(|a| match a {
        NeighbourAttribute::LinkLayerAddress(b) => b.as_slice().try_into().ok(),
        _ => None,
    });
    match mac {
        Some(mac) if mac != [0; 6] && mac[0] & 1 == 0 => Some(Change::Upsert { ip, mac }),
        _ => Some(Change::Remove { ip }),
    }
}

fn build_neighbour_map(entries: impl Iterator<Item = (IpAddr, Mac, Option<u32>)>) -> NeighbourMap {
    let mut next = NeighbourMap::default();
    for (ip, mac, link) in entries.take(MAX_ADDRESSES) {
        let ip = ip.to_canonical();
        if let Some(l) = link
            && !set_link(&mut next, ip, l, mac)
        {
            continue;
        }
        next.by_ip.insert(ip, mac);
    }
    for (&ip, &mac) in &next.by_ip {
        match next.links.get(&ip) {
            Some(links) if !links.is_empty() => {
                for &(_, m) in links {
                    next.by_mac.entry(m).or_default().insert(ip);
                }
            }
            _ => {
                next.by_mac.entry(mac).or_default().insert(ip);
            }
        }
    }
    next
}

type LinkChange = (u32, IpAddr, Option<Mac>);

fn diff_neighbour_maps(cur: &NeighbourMap, next: &NeighbourMap) -> (Vec<NeighbourEvent>, Vec<LinkChange>) {
    let mut events = vec![];
    for (ip, mac) in &next.by_ip {
        if cur.by_ip.get(ip) != Some(mac) {
            events.push(NeighbourEvent::Gained { mac: *mac, ip: *ip });
        } else if next
            .links_of(ip)
            .iter()
            .any(|(link, m)| m == mac && cur.mac_on(*link, ip) != Some(*m))
        {
            events.push(NeighbourEvent::LinkChanged { mac: *mac, ip: *ip });
        }
    }
    diff_secondary_link_events(cur, next, &mut events);
    for (ip, mac) in &cur.by_ip {
        if next.by_ip.get(ip) != Some(mac) {
            events.push(NeighbourEvent::Lost { mac: *mac, ip: *ip });
        }
    }
    let link_changes = diff_link_changes(cur, next);
    (events, link_changes)
}

fn diff_secondary_link_events(cur: &NeighbourMap, next: &NeighbourMap, events: &mut Vec<NeighbourEvent>) {
    // A new entry on one link of an address another link's device owns: its own device's
    // sighting, announced as one.
    for (ip, entries) in &next.links {
        for &(link, m) in entries {
            let e = NeighbourEvent::LinkChanged { mac: m, ip: *ip };
            if next.by_ip.get(ip) != Some(&m) && cur.mac_on(link, ip) != Some(m) && !events.contains(&e) {
                events.push(e);
            }
        }
    }
    // An entry gone from one link while the address stays its owner's.
    for (ip, entries) in &cur.links {
        let same_owner = next.by_ip.contains_key(ip) && next.by_ip.get(ip) == cur.by_ip.get(ip);
        if !same_owner {
            continue;
        }
        for &(link, m) in entries {
            let e = NeighbourEvent::LinkChanged { mac: m, ip: *ip };
            if next.mac_on(link, ip).is_none() && !events.contains(&e) {
                events.push(e);
            }
        }
    }
}

fn diff_link_changes(cur: &NeighbourMap, next: &NeighbourMap) -> Vec<LinkChange> {
    let mut link_changes = vec![];
    for (ip, entries) in &cur.links {
        for &(l, m) in entries {
            if next.mac_on(l, ip).is_none() {
                link_changes.push((l, *ip, Some(m)));
            }
        }
    }
    for (ip, entries) in &next.links {
        for &(l, _) in entries {
            link_changes.push((l, *ip, None));
        }
    }
    link_changes
}

fn apply_one(
    map: &mut NeighbourMap,
    c: Change,
    link: Option<u32>,
    events: &mut Vec<NeighbourEvent>,
    link_changes: &mut Vec<LinkChange>,
) {
    match c {
        Change::Upsert { ip, mac } => apply_upsert(map, ip.to_canonical(), mac, link, events, link_changes),
        Change::Remove { ip } => apply_remove(map, ip.to_canonical(), link, events, link_changes),
    }
}

fn apply_upsert(
    map: &mut NeighbourMap,
    ip: IpAddr,
    mac: Mac,
    link: Option<u32>,
    events: &mut Vec<NeighbourEvent>,
    link_changes: &mut Vec<LinkChange>,
) {
    if map.by_ip.len() >= MAX_ADDRESSES && !map.by_ip.contains_key(&ip) {
        return;
    }
    let linked = match link {
        Some(l) => match upsert_link_entry(map, ip, l, mac, link_changes) {
            Some(changed) => changed,
            None => return,
        },
        None => false,
    };
    if map.by_ip.get(&ip) == Some(&mac) {
        map.by_mac.entry(mac).or_default().insert(ip);
        if linked {
            events.push(NeighbourEvent::LinkChanged { mac, ip });
        }
        return;
    }
    replace_primary_owner(map, ip, mac, events);
}

fn upsert_link_entry(
    map: &mut NeighbourMap,
    ip: IpAddr,
    link: u32,
    mac: Mac,
    link_changes: &mut Vec<LinkChange>,
) -> Option<bool> {
    let prev = map.mac_on(link, &ip);
    if !set_link(map, ip, link, mac) {
        return None;
    }
    link_changes.push((link, ip, None));
    if let Some(old) = prev
        && old != mac
    {
        remove_if_unlinked(map, &old, &ip);
    }
    Some(prev != Some(mac))
}

fn apply_remove(
    map: &mut NeighbourMap,
    ip: IpAddr,
    link: Option<u32>,
    events: &mut Vec<NeighbourEvent>,
    link_changes: &mut Vec<LinkChange>,
) {
    // Removed on one link while another still holds it: the address stays, its owner's while that
    // owner still has an entry (a removal on a link without one changes nothing), else the last
    // remaining link's device's.
    let owner = map.by_ip.get(&ip).copied();
    let (left, gone) = remove_link_entries(map, ip, link, owner, link_changes);
    match left {
        Some(mac) if owner != Some(mac) => replace_primary_owner(map, ip, mac, events),
        Some(_) => {
            if let Some(mac) = gone {
                events.push(NeighbourEvent::LinkChanged { mac, ip });
            }
        }
        None => {
            if let Some(old) = map.by_ip.remove(&ip) {
                remove_from_mac(map, &old, &ip);
                events.push(NeighbourEvent::Lost { mac: old, ip });
            }
        }
    }
}

fn remove_link_entries(
    map: &mut NeighbourMap,
    ip: IpAddr,
    link: Option<u32>,
    owner: Option<Mac>,
    link_changes: &mut Vec<LinkChange>,
) -> (Option<Mac>, Option<Mac>) {
    let Some(l) = link else {
        if let Some(v) = map.links.remove(&ip) {
            for (l, m) in v {
                link_changes.push((l, ip, Some(m)));
                remove_from_mac(map, &m, &ip);
            }
        }
        return (None, None);
    };
    let Some(v) = map.links.get_mut(&ip) else {
        return (None, None);
    };
    let gone = v.iter().find_map(|e| (e.0 == l).then_some(e.1));
    v.retain(|e| e.0 != l);
    let left = owner
        .filter(|o| v.iter().any(|e| e.1 == *o))
        .or_else(|| v.last().map(|e| e.1));
    if v.is_empty() {
        map.links.remove(&ip);
    }
    if let Some(g) = gone {
        link_changes.push((l, ip, Some(g)));
        remove_if_unlinked(map, &g, &ip);
    }
    (left, gone)
}

fn replace_primary_owner(map: &mut NeighbourMap, ip: IpAddr, mac: Mac, events: &mut Vec<NeighbourEvent>) {
    if let Some(old) = map.by_ip.insert(ip, mac) {
        remove_if_unlinked(map, &old, &ip);
        events.push(NeighbourEvent::Lost { mac: old, ip });
    }
    map.by_mac.entry(mac).or_default().insert(ip);
    events.push(NeighbourEvent::Gained { mac, ip });
}

fn remove_if_unlinked(map: &mut NeighbourMap, mac: &Mac, ip: &IpAddr) {
    if !map.links_of(ip).iter().any(|&(_, m)| m == *mac) {
        remove_from_mac(map, mac, ip);
    }
}

/// Records `ip`'s entry on `link` as `mac`, within [`MAX_LINKS_PER_ADDRESS`]. Returns `false`
/// when `link` is new and `ip` already tracks [`MAX_LINKS_PER_ADDRESS`] links.
fn set_link(map: &mut NeighbourMap, ip: IpAddr, link: u32, mac: Mac) -> bool {
    let v = map.links.entry(ip).or_default();
    if let Some(e) = v.iter_mut().find(|e| e.0 == link) {
        e.1 = mac;
        true
    } else if v.len() < MAX_LINKS_PER_ADDRESS {
        v.push((link, mac));
        true
    } else {
        false
    }
}

fn remove_from_mac(map: &mut NeighbourMap, mac: &Mac, ip: &IpAddr) {
    if let Some(set) = map.by_mac.get_mut(mac) {
        set.remove(ip);
        if set.is_empty() {
            map.by_mac.remove(mac);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An address taken out of the table departs with its owner then; a move doesn't make it
    /// depart, and its return ends its departure. Past the bound, the older half goes.
    #[test]
    fn departures_follow_the_table() {
        let n = Neighbours::new();
        let (a, b) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.50".parse().unwrap(), "192.168.1.51".parse().unwrap());
        n.apply(&[Change::Upsert { ip: x, mac: a }]);
        assert_eq!(n.departed(&x), None, "in the table");
        n.apply(&[Change::Upsert { ip: x, mac: b }]);
        assert_eq!(n.departed(&x), None, "a move");
        n.apply(&[Change::Remove { ip: x }]);
        assert_eq!(n.departed(&x), Some(b));
        n.apply(&[Change::Upsert { ip: x, mac: a }]);
        assert_eq!(n.departed(&x), None, "back");
        n.replace(&[(y, a)]);
        assert_eq!(n.departed(&x), Some(a), "gone from a dump");
        n.apply(&[Change::Upsert { ip: x, mac: b }, Change::Remove { ip: x }]);
        assert_eq!(n.departed(&x), Some(b), "in and out in one batch");
        n.apply(&[Change::Remove { ip: y }]);
        for i in 0..MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            n.apply(&[Change::Upsert { ip, mac: a }, Change::Remove { ip }]);
        }
        let d = n.departed.lock().unwrap();
        assert!(d.by_ip.len() <= MAX_ADDRESSES);
        assert!(!d.by_ip.contains_key(&x), "the oldest went");
        assert!(d.by_ip.contains_key(&IpAddr::from(
            (0x0a00_0000 | (MAX_ADDRESSES as u32 - 1)).to_be_bytes()
        )));
    }
    use netlink_packet_route::neighbour::NeighbourHeader;

    fn msg(ip: IpAddr, mac: Option<Mac>, state: NeighbourState) -> NeighbourMessage {
        let mut m = NeighbourMessage::default();
        m.header = NeighbourHeader {
            state,
            ..Default::default()
        };
        m.attributes.push(NeighbourAttribute::Destination(match ip {
            IpAddr::V4(v) => NeighbourAddress::Inet(v),
            IpAddr::V6(v) => NeighbourAddress::Inet6(v),
        }));
        if let Some(mac) = mac {
            m.attributes
                .push(NeighbourAttribute::LinkLayerAddress(mac.to_vec()));
        }
        m
    }

    /// Messages the kernel dropped are made up for by one full read, whether the loss is the first
    /// message of a batch or a later one, and however often it is reported.
    #[tokio::test(start_paused = true)]
    async fn lost_messages_are_made_up_for_by_one_full_read() {
        let (moved, other): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let (a, b): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let lost = || NetlinkPayload::Overrun(vec![]);
        let news = || {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(msg(
                other,
                Some(a),
                NeighbourState::Reachable,
            )))
        };
        for (what, messages, reads) in [
            ("first", vec![lost()], 1),
            ("in the queue", vec![news(), lost(), lost()], 1),
            ("both", vec![lost(), news(), lost()], 1),
            ("none", vec![news()], 0),
        ] {
            let n = Neighbours::new();
            n.replace_on(&[(moved, a, 0)]);
            let dumps = std::cell::Cell::new(0);
            let dump = || {
                dumps.set(dumps.get() + 1);
                n.replace_on(&[(moved, b, 0), (other, a, 0)]);
                std::future::ready(Ok(()))
            };
            let messages = futures_util::stream::iter(messages).chain(futures_util::stream::pending());
            let followed = tokio::time::timeout(RESYNC / 2, n.follow(messages, dump)).await;
            assert!(followed.is_err(), "{what}: the watch goes on");
            assert_eq!(dumps.get(), reads, "{what}");
            assert_eq!(n.mac_of(&moved), Some(if reads == 0 { a } else { b }), "{what}");
        }
    }

    /// The kernel reports a loss before the older messages still queued, whose replacements are
    /// gone: one that arrives late doesn't undo the full read, and repeated losses don't put
    /// the read off, but lead to another.
    #[tokio::test(start_paused = true)]
    async fn an_older_message_after_a_loss_does_not_outlive_the_full_read() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let (a, b): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let second = Duration::from_secs(1);
        for losses in [1, 3] {
            let n = Neighbours::new();
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let messages = futures_util::stream::poll_fn({
                let mut rx = rx;
                move |cx| rx.poll_recv(cx)
            });
            let reads = std::cell::Cell::new(0);
            let dump = || {
                reads.set(reads.get() + 1);
                n.replace_on(&[(ip, b, 0)]);
                std::future::ready(Ok(()))
            };
            let kernel = async {
                // Long after the last read, so that another is allowed at once.
                tokio::time::sleep(10 * second).await; // flaky-ok: the paused clock
                for _ in 0..losses {
                    tx.send(NetlinkPayload::Overrun(vec![])).unwrap();
                    tokio::time::sleep(second * 9 / 10).await; // flaky-ok: the paused clock
                }
                let old = msg(ip, Some(a), NeighbourState::Reachable);
                tx.send(NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(
                    old,
                )))
                .unwrap();
                tokio::time::sleep(10 * second).await; // flaky-ok: the paused clock
            };
            tokio::select! {
                r = n.follow(messages, dump) => panic!("the watch ended: {r:?}"),
                () = kernel => {}
            }
            assert_eq!(n.mac_of(&ip), Some(b), "{losses} losses");
            assert_eq!(reads.get(), if losses == 1 { 1 } else { 2 }, "{losses} losses");
        }
    }

    #[test]
    fn a_link_added_or_lost_with_the_same_address_and_mac_is_announced_once() {
        let n = Neighbours::new();
        let ip = "192.0.2.1".parse().unwrap();
        let mac = [2, 0, 0, 0, 0, 1];
        n.replace_on(&[(ip, mac, 1)]);
        let mut rx = n.subscribe();
        n.apply_on(&[(Change::Upsert { ip, mac }, 2)]);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac, ip });
        n.apply_on(&[(Change::Upsert { ip, mac }, 2)]);
        assert!(rx.try_recv().is_err());
        n.replace_on(&[(ip, mac, 2)]);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac, ip });
        assert!(rx.try_recv().is_err());
        n.replace_on(&[(ip, mac, 1)]);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac, ip });
        assert!(rx.try_recv().is_err());
        n.apply_on(&[(Change::Upsert { ip, mac }, 2)]);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac, ip });
        n.apply_on(&[(Change::Remove { ip }, 1)]);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac, ip });
        assert!(rx.try_recv().is_err());
    }

    /// A dump that adds an entry on another link for an address it still gives its owner
    /// announces the new entry's device, and the same dump again announces nothing.
    #[test]
    fn a_dump_announces_a_new_entry_on_another_link_without_a_new_owner() {
        let n = Neighbours::new();
        let ip = "192.0.2.1".parse().unwrap();
        let (a, b): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        n.replace_on(&[(ip, b, 2)]);
        let mut rx = n.subscribe();
        n.replace_on(&[(ip, a, 1), (ip, b, 2)]);
        assert_eq!(n.mac_of(&ip), Some(b));
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac: a, ip });
        assert!(rx.try_recv().is_err());
        n.replace_on(&[(ip, a, 1), (ip, b, 2)]);
        assert!(rx.try_recv().is_err());
    }

    /// A removal on a link the address has no entry on changes nothing; one that leaves the
    /// owner an entry keeps it the owner.
    #[test]
    fn a_removal_keeps_the_owner_while_its_entry_stays() {
        let n = Neighbours::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let (a, b): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        // a is on link 1 and b on link 2; a's later update makes it the owner without moving
        // its entry last.
        n.apply_on(&[
            (Change::Upsert { ip, mac: a }, 1),
            (Change::Upsert { ip, mac: b }, 2),
        ]);
        n.apply_on(&[(Change::Upsert { ip, mac: a }, 1)]);
        assert_eq!(n.mac_of(&ip), Some(a));
        let mut rx = n.subscribe();
        n.apply_on(&[(Change::Remove { ip }, 3)]);
        assert_eq!(n.mac_of(&ip), Some(a), "no entry on link 3");
        assert!(rx.try_recv().is_err());
        n.apply_on(&[(Change::Upsert { ip, mac: b }, 3)]);
        n.apply_on(&[(Change::Upsert { ip, mac: a }, 1)]);
        while rx.try_recv().is_ok() {}
        n.apply_on(&[(Change::Remove { ip }, 2)]);
        assert_eq!(n.mac_of(&ip), Some(a), "a's entry on link 1 stays");
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::LinkChanged { mac: b, ip });
        assert!(rx.try_recv().is_err());
        // The owner's own entry going hands the address to the remaining one.
        n.apply_on(&[(Change::Remove { ip }, 1)]);
        assert_eq!(n.mac_of(&ip), Some(b));
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::Lost { mac: a, ip });
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::Gained { mac: b, ip });
    }

    #[test]
    fn maps_and_events() {
        let n = Neighbours::new();
        let mut rx = n.subscribe();
        let mac = parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let v4: IpAddr = "192.168.1.140".parse().unwrap();
        let v6: IpAddr = "fd00::140".parse().unwrap();
        let changes: Vec<Change> = [
            parse(&msg(v4, Some(mac), NeighbourState::Reachable), true),
            parse(&msg(v6, Some(mac), NeighbourState::Stale), true),
        ]
        .into_iter()
        .flatten()
        .collect();
        n.apply(&changes);
        assert_eq!(n.mac_of(&v4), Some(mac));
        assert_eq!(n.addresses_of(&mac).len(), 2);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::Gained { mac, ip: v4 });
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::Gained { mac, ip: v6 });
        // A failed entry or a delete removes the address.
        n.apply(&[parse(&msg(v4, None, NeighbourState::Failed), true).unwrap()]);
        assert_eq!(n.mac_of(&v4), None);
        assert_eq!(rx.try_recv().unwrap(), NeighbourEvent::Lost { mac, ip: v4 });
        n.apply(&[parse(&msg(v6, Some(mac), NeighbourState::Reachable), false).unwrap()]);
        assert!(n.addresses_of(&mac).is_empty());
        // A multicast or zero MAC is no device's: the address goes.
        assert_eq!(
            parse(
                &msg(v4, Some([1, 0, 0x5e, 0, 0, 1]), NeighbourState::Reachable),
                true
            ),
            Some(Change::Remove { ip: v4 })
        );
        assert_eq!(
            parse(&msg(v4, Some([0; 6]), NeighbourState::Reachable), true),
            Some(Change::Remove { ip: v4 })
        );
        assert_eq!(format_mac(&mac), "aa:bb:cc:dd:ee:02");
    }

    #[test]
    fn mapped_addresses_proxies_and_unusable_entries() {
        let n = Neighbours::new();
        let mac = parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let v4: IpAddr = "192.168.1.140".parse().unwrap();
        n.apply(&[Change::Upsert { ip: v4, mac }]);
        // A dual-stack listener sees IPv4 clients as IPv4-mapped IPv6 addresses.
        let mapped: IpAddr = "::ffff:192.168.1.140".parse().unwrap();
        assert_eq!(n.mac_of(&mapped), Some(mac));
        assert_eq!(
            parse(&msg(mapped, Some(mac), NeighbourState::Reachable), true),
            Some(Change::Upsert { ip: v4, mac })
        );
        // A proxy entry answers for another host: not an on-link device.
        let mut proxy = msg(v4, Some(mac), NeighbourState::Reachable);
        proxy.header.flags = NeighbourFlags::Proxy;
        assert_eq!(parse(&proxy, true), None);
        // Loopback, multicast and unspecified addresses are nobody's.
        for ip in ["127.0.0.1", "ff02::1", "0.0.0.0", "::"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(
                parse(&msg(ip, Some(mac), NeighbourState::Reachable), true),
                None,
                "{ip}"
            );
        }
        // An entry that isn't (or is no longer) resolved on the link removes the address.
        for st in [NeighbourState::Noarp, NeighbourState::None] {
            assert_eq!(
                parse(&msg(v4, Some(mac), st), true),
                Some(Change::Remove { ip: v4 })
            );
        }
        assert_eq!(
            parse(&msg(v4, None, NeighbourState::Stale), true),
            Some(Change::Remove { ip: v4 }),
            "no usable MAC any more"
        );
    }

    #[test]
    fn replace_diffs_the_table() {
        let n = Neighbours::new();
        let a: Mac = [2, 0, 0, 0, 0, 1];
        let b: Mac = [2, 0, 0, 0, 0, 2];
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        n.replace(&[(ip1, a)]);
        let mut rx = n.subscribe();
        n.replace(&[(ip1, b), (ip2, b)]);
        let evs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(evs.contains(&NeighbourEvent::Gained { mac: b, ip: ip1 }));
        assert!(evs.contains(&NeighbourEvent::Gained { mac: b, ip: ip2 }));
        assert!(evs.contains(&NeighbourEvent::Lost { mac: a, ip: ip1 }));
        assert_eq!(n.addresses_of(&b).len(), 2);
    }

    /// The two maps agree after a dump that gives an address more than one owner (#134 item
    /// 83): the last owner has it, and an earlier one keeps only its other addresses, so it isn't
    /// later refused the address it no longer has, nor counted as holding it.
    #[test]
    fn a_dump_naming_two_owners_for_an_address_keeps_the_maps_consistent() {
        let n = Neighbours::new();
        let (a, b): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        let mut rx = n.subscribe();
        n.replace(&[(ip1, a), (ip2, a), (ip1, b), (mapped, b)]);
        let m = n.snapshot();
        assert_eq!(m.by_ip.get(&ip1), Some(&b));
        assert_eq!(m.by_ip.get(&ip2), Some(&b));
        assert!(!m.by_mac.contains_key(&a), "{m:?}");
        assert_eq!(n.addresses_of(&b), vec![ip1, ip2]);
        // Each map is the other's inverse.
        for (mac, ips) in &m.by_mac {
            assert!(ips.iter().all(|ip| m.by_ip.get(ip) == Some(mac)), "{m:?}");
        }
        assert_eq!(m.by_mac.values().map(BTreeSet::len).sum::<usize>(), m.by_ip.len());
        let evs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(
            evs.len() == 2
                && [ip1, ip2]
                    .iter()
                    .all(|&ip| evs.contains(&NeighbourEvent::Gained { mac: b, ip })),
            "nothing announced for an owner the dump overrode: {evs:?}"
        );
        // The address leaving later departs with its last owner, and a has nothing to lose.
        n.replace(&[(ip2, b)]);
        assert_eq!(n.departed(&ip1), Some(b));
        assert!(n.addresses_of(&a).is_empty());
    }

    #[test]
    fn per_link_addresses_of_keeps_shared_addresses_for_all_links() {
        let n = Neighbours::new();
        let (a, b): (Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let shared: IpAddr = "192.168.1.50".parse().unwrap();

        // Incremental upsert on link 1 then link 2 keeps shared in both devices' addresses_of.
        n.apply_on(&[(Change::Upsert { ip: shared, mac: a }, 1)]);
        n.apply_on(&[(Change::Upsert { ip: shared, mac: b }, 2)]);
        assert_eq!(n.addresses_of(&a), vec![shared]);
        assert_eq!(n.addresses_of(&b), vec![shared]);
        assert_eq!(n.snapshot().mac_on(1, &shared), Some(a));
        assert_eq!(n.snapshot().mac_on(2, &shared), Some(b));

        // Full table dump (replace_on) preserves both owners in by_mac too.
        n.replace_on(&[(shared, a, 1), (shared, b, 2)]);
        assert_eq!(n.addresses_of(&a), vec![shared]);
        assert_eq!(n.addresses_of(&b), vec![shared]);

        // Removing on link 2 drops shared from b but keeps it for a.
        n.apply_on(&[(Change::Remove { ip: shared }, 2)]);
        assert_eq!(n.addresses_of(&a), vec![shared]);
        assert!(n.addresses_of(&b).is_empty());
    }

    #[test]
    fn link_local_address_tracks_five_or_more_networks_up_to_cap() {
        let n = Neighbours::new();
        let ll: IpAddr = "fe80::1".parse().unwrap();
        let count = 12usize;
        let entries: Vec<(IpAddr, Mac, u32)> = (1..=count)
            .map(|i| (ll, [2, 0, 0, 0, 0, i as u8], i as u32))
            .collect();
        n.replace_on(&entries);
        let snap1 = n.snapshot();
        for &(ip, mac, link) in &entries {
            assert_eq!(snap1.mac_on(link, &ip), Some(mac), "link {link}");
            assert_eq!(n.addresses_of(&mac), vec![ip], "mac on link {link}");
        }
        const { assert!(MAX_LINKS_PER_ADDRESS >= picket_api::unifi::MAX_SITE_NETWORKS) };

        // Exceeding MAX_LINKS_PER_ADDRESS does not drop tracked links or corrupt by_mac.
        let full: Vec<(IpAddr, Mac, u32)> = (1..=MAX_LINKS_PER_ADDRESS + 2)
            .map(|i| (ll, [2, 0, 0, 0, (i >> 8) as u8, i as u8], i as u32))
            .collect();
        n.replace_on(&full);
        let snap = n.snapshot();
        assert_eq!(snap.links_of(&ll).len(), MAX_LINKS_PER_ADDRESS);
        assert_eq!(snap.mac_on(1, &ll), Some(full[0].1));
        assert_eq!(
            snap.mac_on(MAX_LINKS_PER_ADDRESS as u32, &ll),
            Some(full[MAX_LINKS_PER_ADDRESS - 1].1)
        );
        assert_eq!(snap.mac_on((MAX_LINKS_PER_ADDRESS + 1) as u32, &ll), None);
        assert!(n.addresses_of(&full[MAX_LINKS_PER_ADDRESS].1).is_empty());
    }

    #[test]
    fn per_link_departures_survive_shared_address_removal() {
        let n = Neighbours::new();
        let (a, b, c): (Mac, Mac, Mac) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]);
        let shared: IpAddr = "192.168.1.50".parse().unwrap();
        n.replace_on(&[(shared, a, 1), (shared, b, 2)]);
        assert_eq!(n.departed_on(1, &shared), None);
        assert_eq!(n.departed_on(2, &shared), None);

        // Removing both links records per-link departures for both A on link 1 and B on link 2.
        n.apply_on(&[(Change::Remove { ip: shared }, 1)]);
        assert_eq!(n.departed_on(1, &shared), Some(a));
        assert_eq!(n.departed_on(2, &shared), None);
        n.apply_on(&[(Change::Remove { ip: shared }, 2)]);
        assert_eq!(n.departed_on(1, &shared), Some(a));
        assert_eq!(n.departed_on(2, &shared), Some(b));

        // Replacing on link 1 with C clears link 1's departure without touching link 2's.
        n.apply_on(&[(Change::Upsert { ip: shared, mac: c }, 1)]);
        assert_eq!(n.departed_on(1, &shared), None);
        assert_eq!(n.departed_on(2, &shared), Some(b));

        // A dump removing both records both per-link departures in one step.
        n.replace_on(&[(shared, a, 1), (shared, b, 2)]);
        n.replace_on(&[]);
        assert_eq!(n.departed_on(1, &shared), Some(a));
        assert_eq!(n.departed_on(2, &shared), Some(b));
    }
}
