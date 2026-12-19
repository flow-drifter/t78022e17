//! Paged `dump` (edge-firewall.md §4): one page of a timed set's entries with their remaining
//! timeouts, at most `limit` (≤ 4,096) per page.
//!
//! A per-device set (`picket4`, `picket6`) is every protected interface's kernel set together,
//! each entry with the interface it is granted on (`ingress`).
//!
//! The first page lists the set from the kernel once and keeps a compact copy (16 bytes per
//! IPv4 pair, 40 per IPv6 pair: 10 MiB for a full `picket6`); later pages are cut from that copy,
//! each entry's timeout aged by the time since the listing, so every page reports what is left
//! **as of that page**, and entries that expired in between are left out. At most
//! [`MAX_SNAPSHOTS`] copies exist at once, kept or still being listed (≤ 20 MiB against the
//! helper's `MemoryMax=64M`; README "Bounded"): a first page takes a slot before it lists the
//! set, evicting the least recently used kept copy, and is refused as `busy` if every slot holds
//! a listing in progress. Each copy is sized from the set's header up front, so it isn't built
//! by doubling. A copy is dropped after [`CURSOR_TTL`] without use or when its last page is
//! served. A cursor the helper no longer holds gets `cursor_expired`, and the edge restarts its
//! dump. Members Picket can't have added (wider prefixes than `/32` or `/128`) are deleted on
//! the way.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;

use picket_helper_api::helper::{
    DumpEntry, DumpRequest, DumpResponse, HelperError, IfName, MAX_DUMP_LIMIT, error_code, sets,
};

use crate::backend::{Backend, SetOp, kernel_set};
use crate::ipset::Elem;
use std::sync::PoisonError;

pub const MAX_SNAPSHOTS: usize = 2;
pub const CURSOR_TTL: Duration = Duration::from_secs(120);
const MAX_CURSOR_LEN: usize = 48;

/// Compact rows: addresses as byte arrays, so an IPv6 row isn't padded to `u128`'s 16-byte
/// alignment (a `(u128, u128, u32)` takes 48 bytes, this 40). A pair row's `u8` is its
/// interface's position in [`Snap::ifaces`].
enum Rows {
    V4Pair(Vec<([u8; 4], [u8; 4], u32, u8)>),
    V4(Vec<([u8; 4], u32)>),
    V6Pair(Vec<([u8; 16], [u8; 16], u32, u8)>),
    V6(Vec<([u8; 16], u32)>),
}

/// Pushes within `cap`, growing by an eighth rather than doubling when the reservation made
/// from the header falls short (entries added while listing).
fn push<T>(v: &mut Vec<T>, x: T, cap: usize) {
    if v.len() == v.capacity() {
        let room = cap.saturating_sub(v.len()).max(1);
        v.reserve_exact((v.capacity() / 8).max(1024).min(room));
    }
    v.push(x);
}

impl Rows {
    fn new(set: &str, reserve: usize) -> Rows {
        match set {
            sets::PICKET4 => Rows::V4Pair(Vec::with_capacity(reserve)),
            sets::PICKET6 => Rows::V6Pair(Vec::with_capacity(reserve)),
            sets::PICKET_G4 => Rows::V4(Vec::with_capacity(reserve)),
            _ => Rows::V6(Vec::with_capacity(reserve)),
        }
    }
    fn len(&self) -> usize {
        match self {
            Rows::V4Pair(v) => v.len(),
            Rows::V4(v) => v.len(),
            Rows::V6Pair(v) => v.len(),
            Rows::V6(v) => v.len(),
        }
    }
    /// Heap bytes held.
    fn bytes(&self) -> usize {
        fn of<T>(v: &Vec<T>) -> usize {
            v.capacity() * std::mem::size_of::<T>()
        }
        match self {
            Rows::V4Pair(v) => of(v),
            Rows::V4(v) => of(v),
            Rows::V6Pair(v) => of(v),
            Rows::V6(v) => of(v),
        }
    }
    /// Row `i`: source, destination, timeout and the interface's position.
    fn get(&self, i: usize) -> (Option<IpAddr>, IpAddr, u32, Option<u8>) {
        match self {
            Rows::V4Pair(v) => {
                let (s, d, t, f) = v[i];
                (
                    Some(Ipv4Addr::from(s).into()),
                    Ipv4Addr::from(d).into(),
                    t,
                    Some(f),
                )
            }
            Rows::V4(v) => (None, Ipv4Addr::from(v[i].0).into(), v[i].1, None),
            Rows::V6Pair(v) => {
                let (s, d, t, f) = v[i];
                (
                    Some(Ipv6Addr::from(s).into()),
                    Ipv6Addr::from(d).into(),
                    t,
                    Some(f),
                )
            }
            Rows::V6(v) => (None, Ipv6Addr::from(v[i].0).into(), v[i].1, None),
        }
    }
}

struct Snap {
    id: u64,
    set: &'static str,
    /// The interfaces a per-device set was listed for, by position.
    ifaces: Vec<IfName>,
    /// Monotonic time each kernel set was listed (indexed by interface position, or `[0]` for
    /// global sets), so each page ages rows from their own listing with a single rounding step.
    listed_at: Vec<Duration>,
    used: Duration,
    rows: Rows,
}

#[derive(Default)]
pub struct DumpStore {
    snaps: Vec<Snap>,
    next_id: u64,
    /// First pages listing their set right now; each holds a slot.
    listing: usize,
}

impl DumpStore {
    /// Heap bytes held by the kept copies.
    pub fn bytes(&self) -> usize {
        self.snaps.iter().map(|s| s.rows.bytes()).sum()
    }
}

/// A slot taken for a listing in progress: handed to the kept copy, or given back when dropped
/// (the listing failed).
struct Listing<'a> {
    store: &'a Mutex<DumpStore>,
    held: bool,
}

impl Listing<'_> {
    /// The slot now belongs to the copy about to be kept in `st` (under the store's lock, so no
    /// other listing can take it in between).
    fn into_kept(mut self, st: &mut DumpStore) {
        st.listing = st.listing.saturating_sub(1);
        self.held = false;
    }
}

impl Drop for Listing<'_> {
    fn drop(&mut self) {
        if self.held {
            let mut st = lock(self.store);
            st.listing = st.listing.saturating_sub(1);
        }
    }
}

/// Takes a slot for a new listing: expired copies go, then the least recently used kept ones
/// until there is room; with every slot holding a listing in progress, `busy`.
fn reserve(store: &Mutex<DumpStore>, now: Duration) -> Result<Listing<'_>, HelperError> {
    let mut st = lock(store);
    st.snaps.retain(|s| now.saturating_sub(s.used) < CURSOR_TTL);
    while st.snaps.len() + st.listing >= MAX_SNAPSHOTS && !st.snaps.is_empty() {
        let i = st
            .snaps
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| s.used)
            .map(|(i, _)| i)
            .unwrap_or(0);
        st.snaps.remove(i);
    }
    if st.snaps.len() + st.listing >= MAX_SNAPSHOTS {
        return Err(HelperError {
            code: error_code::BUSY.into(),
            message: "every dump slot is listing a set; retry".into(),
        });
    }
    st.listing += 1;
    Ok(Listing { store, held: true })
}

fn invalid(m: impl Into<String>) -> HelperError {
    HelperError {
        code: error_code::INVALID.into(),
        message: m.into(),
    }
}

fn lock(m: &Mutex<DumpStore>) -> std::sync::MutexGuard<'_, DumpStore> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Most members Picket never adds that one dump deletes; any more go at the next dump.
const MAX_FOREIGN: usize = 4096;

/// Is this a member Picket can have added: host addresses only (`/32` or `/128` members of
/// `hash:net,net`; `hash:ip` lists no prefix)?
pub fn is_host_member(e: &Elem) -> bool {
    let host = |ip: &IpAddr, c: Option<u8>| c.is_none_or(|c| c == if ip.is_ipv4() { 32 } else { 128 });
    host(&e.ip, e.cidr) && e.ip2.as_ref().is_none_or(|ip2| host(ip2, e.cidr2))
}

/// Deletes the members Picket never adds that a listing of `set` found in the kernel set `name`.
fn delete_foreign<B: Backend + ?Sized>(
    b: &B,
    set: &'static str,
    ingress: Option<IfName>,
    name: &str,
    foreign: &[Elem],
) {
    if foreign.is_empty() {
        return;
    }
    let ops: Vec<SetOp> = foreign
        .iter()
        .map(|&elem| SetOp {
            set,
            ingress,
            elem,
            timeout: None,
        })
        .collect();
    let failed = b.ipset_del_ctl(&ops).iter().filter(|r| r.is_err()).count();
    tracing::warn!(
        set = %name,
        deleted = ops.len() - failed,
        failed,
        "dump: deleted members with a wider prefix than Picket adds"
    );
}

/// Lists `set` from the kernel into compact rows: a per-device set from each of `ifaces`'
/// kernel sets. Members with a wider prefix (added by hand) are left out and deleted: they would
/// allow whole ranges, the edge can't express them in a `delete`, and the reconcile never adopts
/// what it didn't add.
/// Timeouts are stored as listed from the kernel alongside each kernel set's exact monotonic
/// listing time, so every served page computes elapsed time since that set's listing in one
/// rounding step (never rounding skew twice).
fn take<B: Backend + ?Sized>(
    b: &B,
    set: &'static str,
    ifaces: &[IfName],
) -> Result<(Rows, Vec<Duration>), HelperError> {
    let cap = sets::MAXELEM as usize;
    let lists: Vec<(Option<IfName>, u8)> = if set == sets::PICKET4 || set == sets::PICKET6 {
        ifaces
            .iter()
            .zip(0u8..=u8::MAX)
            .map(|(i, f)| (Some(*i), f))
            .collect()
    } else {
        vec![(None, 0)]
    };
    // Sized from the headers (expired entries not yet collected included), so the copy isn't
    // built by doubling; a failed header read just starts small.
    let expect = lists
        .iter()
        .map(|(i, _)| match b.ipset_header(&kernel_set(set, i.as_ref())) {
            Ok(Some(h)) => h.elements.unwrap_or(0) as usize,
            _ => 0,
        })
        .sum::<usize>()
        .min(cap);
    let mut rows = Rows::new(set, expect);
    let mut over = 0usize;
    let mut listed_at = Vec::with_capacity(lists.len());
    // The last kernel set that doesn't exist, and whether any does: one interface's missing set
    // hides only its own entries.
    let (mut missing, mut listed) = (None, false);
    for (ingress, f) in lists {
        let name = kernel_set(set, ingress.as_ref());
        listed_at.push(b.mono());
        let mut foreign: Vec<Elem> = Vec::new();
        let res = b.ipset_list(&name, &mut |m| {
            if !is_host_member(&m.elem) {
                if foreign.len() < MAX_FOREIGN {
                    foreign.push(m.elem);
                }
                return;
            }
            if rows.len() >= cap {
                over += 1;
                return;
            }
            // 0: permanent, never aged.
            let t = m.timeout.unwrap_or(0);
            match (&mut rows, m.elem.ip, m.elem.ip2) {
                (Rows::V4Pair(v), IpAddr::V4(s), Some(IpAddr::V4(d))) => {
                    push(v, (s.octets(), d.octets(), t, f), cap)
                }
                (Rows::V6Pair(v), IpAddr::V6(s), Some(IpAddr::V6(d))) => {
                    push(v, (s.octets(), d.octets(), t, f), cap)
                }
                (Rows::V4(v), IpAddr::V4(d), None) => push(v, (d.octets(), t), cap),
                (Rows::V6(v), IpAddr::V6(d), None) => push(v, (d.octets(), t), cap),
                _ => {}
            }
        });
        delete_foreign(b, set, ingress, &name, &foreign);
        match res {
            Ok(_) => listed = true,
            Err(e) if e.is_no_set() => missing = Some(name),
            Err(e) => {
                return Err(HelperError {
                    code: error_code::INTERNAL.into(),
                    message: e.to_string(),
                });
            }
        }
    }
    if let Some(name) = missing {
        if !listed {
            return Err(HelperError {
                code: error_code::NO_SET.into(),
                message: format!("no set {name}"),
            });
        }
        tracing::warn!(set = %name, "dump: the set doesn't exist; the other interfaces' entries are listed");
    }
    if over > 0 {
        tracing::warn!(
            set,
            over,
            "dump: set holds more entries than maxelem; the rest are left out"
        );
    }
    Ok((rows, listed_at))
}

/// Whole elapsed seconds, rounded down so a sub-second listing delay never omits an entry in
/// its final second.
fn secs(d: Duration) -> u32 {
    u32::try_from(d.as_secs()).unwrap_or(u32::MAX)
}

fn parse_cursor(c: &str) -> Option<(u64, usize)> {
    if c.len() > MAX_CURSOR_LEN {
        return None;
    }
    let (id, off) = c.split_once('.')?;
    Some((id.parse().ok()?, off.parse().ok()?))
}

/// Serves one `dump` page. Blocking (the first page lists the set from the kernel). `ifaces`:
/// the protected interfaces, whose kernel sets a per-device set's first page lists.
pub fn page<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    req: &DumpRequest,
    ifaces: &[IfName],
) -> Result<DumpResponse, HelperError> {
    let set = sets::TIMED
        .iter()
        .copied()
        .find(|s| *s == req.set)
        .ok_or_else(|| invalid("dump reaches only the four timed sets"))?;
    if req.limit == 0 {
        return Err(invalid("limit must be at least 1"));
    }
    let limit = req.limit.min(MAX_DUMP_LIMIT) as usize;
    let now = b.mono();

    let (mut st, now, id, offset) = match &req.cursor {
        None => {
            // The slot is taken before the listing, so copies being built count too.
            let slot = reserve(store, now)?;
            let (rows, listed_at) = take(b, set, ifaces)?;
            // Used as of the end of the listing, and kept under the lock until its first page
            // is cut, so no other first page can evict it in between.
            let used = b.mono();
            let mut st = lock(store);
            slot.into_kept(&mut st);
            st.next_id = st.next_id.wrapping_add(1);
            let id = st.next_id;
            st.snaps.push(Snap {
                id,
                set,
                ifaces: ifaces.to_vec(),
                listed_at,
                used,
                rows,
            });
            (st, used, id, 0)
        }
        Some(c) => {
            let (id, off) = parse_cursor(c).ok_or_else(|| invalid("malformed cursor"))?;
            (lock(store), now, id, off)
        }
    };

    st.snaps.retain(|s| now.saturating_sub(s.used) < CURSOR_TTL);
    let Some(pos) = st.snaps.iter().position(|s| s.id == id && s.set == set) else {
        return Err(HelperError {
            code: error_code::CURSOR_EXPIRED.into(),
            message: "cursor expired; restart the dump".into(),
        });
    };
    let snap = &mut st.snaps[pos];
    snap.used = now;
    let elapsed: Vec<u32> = snap
        .listed_at
        .iter()
        .map(|&at| secs(now.saturating_sub(at)))
        .collect();
    let mut entries = Vec::with_capacity(limit.min(snap.rows.len().saturating_sub(offset)));
    let mut i = offset;
    while i < snap.rows.len() && entries.len() < limit {
        let (src, dst, t, f) = snap.rows.get(i);
        i += 1;
        let el = f
            .and_then(|idx| elapsed.get(usize::from(idx)))
            .or_else(|| elapsed.first())
            .copied()
            .unwrap_or(0);
        let left = if t == 0 { 0 } else { t.saturating_sub(el) };
        if t != 0 && left == 0 {
            continue; // expired since the listing
        }
        entries.push(DumpEntry {
            src,
            dst,
            timeout_s: left,
            ingress: f.and_then(|f| snap.ifaces.get(usize::from(f)).copied()),
        });
    }
    let next_cursor = if i < snap.rows.len() {
        Some(format!("{id}.{i}"))
    } else {
        st.snaps.remove(pos);
        None
    };
    Ok(DumpResponse { entries, next_cursor })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeBackend;
    use crate::ipset::{CreateSpec, SetFamily, SetType};

    fn setup(n: u32) -> FakeBackend {
        let b = FakeBackend::new();
        b.ipset_create(&CreateSpec {
            name: "picket4-br0".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let ops: Vec<SetOp> = (0..n)
            .map(|i| SetOp {
                ingress: IfName::new("br0"),
                set: "picket4",
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 1, 10).into(),
                    Ipv4Addr::from(0x0a00_0000 + i).into(),
                ),
                // Entry i lives 10 + i seconds.
                timeout: Some(10 + i),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        b
    }

    fn br0() -> Vec<IfName> {
        vec![IfName::new("br0").unwrap()]
    }

    #[test]
    fn a_per_device_set_is_every_interfaces_set_with_its_interface() {
        let b = setup(3);
        b.ipset_create(&CreateSpec {
            name: "picket4-br10".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        // The same source and destination granted on br10 too: a separate entry.
        let same = Elem::host_pair(
            Ipv4Addr::new(192, 168, 1, 10).into(),
            Ipv4Addr::from(0x0a00_0000).into(),
        );
        let br10 = IfName::new("br10");
        assert!(
            b.ipset_add(&[SetOp {
                ingress: br10,
                set: "picket4",
                elem: same,
                timeout: Some(50),
            }])[0]
                .is_ok()
        );
        let store = Mutex::new(DumpStore::default());
        let both = [IfName::new("br0").unwrap(), IfName::new("br10").unwrap()];
        let p = page(&store, &b, &req(None, 100), &both).unwrap();
        assert_eq!(p.entries.len(), 4);
        let on = |i: Option<IfName>| p.entries.iter().filter(|e| e.ingress == i).count();
        assert_eq!((on(IfName::new("br0")), on(br10)), (3, 1));
        let e = p.entries.iter().find(|e| e.ingress == br10).unwrap();
        assert_eq!((e.dst, e.timeout_s), (Ipv4Addr::from(0x0a00_0000).into(), 50));
        // The global sets carry none.
        b.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        b.ipset_add(&[SetOp {
            ingress: None,
            set: "picket-g4",
            elem: Elem::ip(Ipv4Addr::new(1, 1, 1, 1).into()),
            timeout: Some(50),
        }]);
        let g = DumpRequest {
            set: "picket-g4".into(),
            cursor: None,
            limit: 10,
        };
        let p = page(&store, &b, &g, &both).unwrap();
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.entries[0].ingress, None);
    }

    fn req(cursor: Option<String>, limit: u32) -> DumpRequest {
        DumpRequest {
            set: "picket4".into(),
            cursor,
            limit,
        }
    }

    #[test]
    fn pages_age_timeouts_and_drop_expired() {
        let b = setup(100);
        let store = Mutex::new(DumpStore::default());
        let p1 = page(&store, &b, &req(None, 40), &br0()).unwrap();
        assert_eq!(p1.entries.len(), 40);
        let first_t: Vec<u32> = p1.entries.iter().map(|e| e.timeout_s).collect();
        assert!(first_t.iter().all(|t| (10..110).contains(t)));
        // 30 s later the next page reports what is left now; entries with ≤ 30 s are gone.
        b.advance(Duration::from_secs(30));
        let p2 = page(&store, &b, &req(p1.next_cursor.clone(), 40), &br0()).unwrap();
        for e in &p2.entries {
            let IpAddr::V4(d) = e.dst else { panic!() };
            let i = u32::from(d) - 0x0a00_0000;
            assert_eq!(
                e.timeout_s,
                10 + i - 30,
                "timeout as of this page, not the listing"
            );
        }
        let mut all = p1.entries.len() + p2.entries.len();
        let mut cur = p2.next_cursor;
        while let Some(c) = cur {
            let p = page(&store, &b, &req(Some(c), 40), &br0()).unwrap();
            assert!(p.entries.len() <= 40);
            all += p.entries.len();
            cur = p.next_cursor;
        }
        // The first 40 were served before the clock moved; among the other 60, those with
        // 10 + i ≤ 30 (i ≤ 20) expired — none of them, as i ≥ 40 there.
        assert_eq!(all, 100);
        // The last page removed the copy: its cursor is gone.
        assert!(store.lock().unwrap().snaps.is_empty());
    }

    #[test]
    fn limit_is_capped_and_validated() {
        let b = setup(5000);
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 100_000), &br0()).unwrap();
        assert_eq!(p.entries.len(), MAX_DUMP_LIMIT as usize);
        assert!(p.next_cursor.is_some());
        assert_eq!(
            page(&store, &b, &req(None, 0), &br0()).unwrap_err().code,
            "invalid"
        );
        let bad = DumpRequest {
            set: "picket-static4".into(),
            cursor: None,
            limit: 10,
        };
        assert_eq!(page(&store, &b, &bad, &br0()).unwrap_err().code, "invalid");
        let p = page(&store, &b, &req(Some("999.0".into()), 10), &br0()).unwrap_err();
        assert_eq!(p.code, "cursor_expired");
    }

    /// One interface's missing set hides only its own entries; with none there is no set.
    #[test]
    fn a_missing_interface_set_keeps_the_others_entries() {
        let b = setup(3);
        let store = Mutex::new(DumpStore::default());
        let ifaces =
            |names: &[&str]| -> Vec<IfName> { names.iter().filter_map(|n| IfName::new(n)).collect() };
        let p = page(&store, &b, &req(None, 100), &ifaces(&["br0", "br10"])).unwrap();
        assert_eq!(p.entries.len(), 3);
        let e = page(&store, &b, &req(None, 100), &ifaces(&["br10"])).unwrap_err();
        assert_eq!(e.code, "no_set");
    }

    #[test]
    fn members_picket_never_adds_are_left_out_and_deleted() {
        // A /24 pair (added by hand): the edge can neither see nor delete it, and it would
        // allow a whole range, so the dump drops it from the set.
        let b = setup(3);
        let wide = Elem {
            ip: Ipv4Addr::new(10, 9, 0, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
            cidr2: Some(32),
        };
        let narrow_dst = Elem {
            cidr2: Some(16),
            ..Elem::host_pair(
                Ipv4Addr::new(192, 168, 1, 10).into(),
                Ipv4Addr::new(8, 8, 0, 0).into(),
            )
        };
        let ops: Vec<SetOp> = [wide, narrow_dst]
            .into_iter()
            .map(|elem| SetOp {
                ingress: IfName::new("br0"),
                set: "picket4",
                elem,
                timeout: Some(100),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 100), &br0()).unwrap();
        assert_eq!(p.entries.len(), 3);
        assert!(
            p.entries
                .iter()
                .all(|e| e.src == Some(Ipv4Addr::new(192, 168, 1, 10).into()))
        );
        assert!(
            !p.entries
                .iter()
                .any(|e| e.dst == IpAddr::from(Ipv4Addr::new(8, 8, 0, 0)))
        );
        let left = b.members("picket4-br0");
        assert_eq!(left.len(), 3);
        assert!(
            left.iter()
                .all(|(e, _)| e.cidr == Some(32) && e.cidr2 == Some(32))
        );
    }

    #[test]
    fn a_full_ipv6_pair_copy_stays_compact() {
        // README "Bounded", MemoryMax=64M: a full picket6 copy is 36 bytes a row, with no
        // over-allocation.
        let b = FakeBackend::new();
        b.ipset_create(&CreateSpec {
            name: "picket6-br0".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet6,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        })
        .unwrap();
        let ops: Vec<SetOp> = (0..sets::MAXELEM as u128)
            .map(|i| SetOp {
                ingress: IfName::new("br0"),
                set: "picket6",
                elem: Elem::host_pair(
                    Ipv6Addr::from(0xfd00_u128 << 112 | i).into(),
                    Ipv6Addr::from(0x2001_0db8_u128 << 96 | i).into(),
                ),
                timeout: Some(300),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        drop(ops);
        let store = Mutex::new(DumpStore::default());
        let r = DumpRequest {
            set: "picket6".into(),
            cursor: None,
            limit: 10,
        };
        let p = page(&store, &b, &r, &br0()).unwrap();
        assert_eq!(p.entries.len(), 10);
        let bytes = store.lock().unwrap().bytes();
        assert!(
            bytes <= sets::MAXELEM as usize * 40 + 64 * 1024,
            "{bytes} bytes for a full IPv6 pair set"
        );
    }

    #[test]
    fn listings_in_progress_take_a_slot() {
        // At most MAX_SNAPSHOTS copies exist at once, kept or still being listed: a first page
        // that finds every slot taken by a listing is refused as busy, not listed.
        let b = setup(10);
        let store = Mutex::new(DumpStore::default());
        let held: Vec<_> = (0..MAX_SNAPSHOTS)
            .map(|_| reserve(&store, b.mono()).unwrap())
            .collect();
        assert_eq!(page(&store, &b, &req(None, 2), &br0()).unwrap_err().code, "busy");
        drop(held);
        assert!(page(&store, &b, &req(None, 2), &br0()).is_ok());
        // A kept copy gives way to a new listing (least recently used first).
        for _ in 0..MAX_SNAPSHOTS + 1 {
            page(&store, &b, &req(None, 2), &br0()).unwrap();
        }
        assert_eq!(store.lock().unwrap().snaps.len(), MAX_SNAPSHOTS);
    }

    #[test]
    fn a_slow_listing_is_used_as_of_its_end() {
        // #153: the copy counts as used when its listing ends, not when it began, and its pages
        // age the entries from the listing's start.
        let b = setup(100);
        let store = Mutex::new(DumpStore::default());
        b.st().list_delay = Duration::from_secs(100);
        let p1 = page(&store, &b, &req(None, 2), &br0()).unwrap();
        b.st().list_delay = Duration::ZERO;
        // Entry i had 10 + i seconds left at the listing: those with i < 91 are gone.
        let left: Vec<u32> = p1.entries.iter().map(|e| e.timeout_s).collect();
        assert_eq!(left, [1, 2]);
        // Within CURSOR_TTL of the listing's end (not of its start) the cursor still works.
        b.advance(CURSOR_TTL - Duration::from_secs(1));
        assert!(page(&store, &b, &req(p1.next_cursor, 2), &br0()).is_ok());
    }

    /// Each interface's rows are aged from their own listing: a later interface's row is never
    /// charged for the time the earlier listings took.
    #[test]
    fn each_interfaces_rows_age_from_their_own_listing() {
        let b = setup(1);
        b.ipset_create(&CreateSpec {
            name: "picket4-br10".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let br10 = IfName::new("br10");
        assert!(
            b.ipset_add(&[SetOp {
                ingress: br10,
                set: "picket4",
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 10, 10).into(),
                    Ipv4Addr::new(10, 9, 9, 9).into(),
                ),
                timeout: Some(12),
            }])[0]
                .is_ok()
        );
        // Each listing takes 5 s: br10's is read with 7 s left, and the page is cut 10 s after
        // the first listing began, when 2 s are left.
        b.st().list_delay = Duration::from_secs(5);
        let store = Mutex::new(DumpStore::default());
        let both = [IfName::new("br0").unwrap(), IfName::new("br10").unwrap()];
        let p = page(&store, &b, &req(None, 10), &both).unwrap();
        let e = p.entries.iter().find(|e| e.ingress == br10).expect("still live");
        assert_eq!(e.timeout_s, 2);
    }

    #[test]
    fn idle_cursor_expires_and_slots_are_bounded() {
        let b = setup(10);
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 2), &br0()).unwrap();
        b.advance(CURSOR_TTL + Duration::from_secs(1));
        assert_eq!(
            page(&store, &b, &req(p.next_cursor, 2), &br0()).unwrap_err().code,
            "cursor_expired"
        );
        for _ in 0..5 {
            page(&store, &b, &req(None, 2), &br0()).unwrap();
        }
        assert!(store.lock().unwrap().snaps.len() <= MAX_SNAPSHOTS);
    }

    #[test]
    fn subsecond_listing_delays_do_not_double_round_or_omit_last_second() {
        let b = setup(1);
        b.ipset_create(&CreateSpec {
            name: "picket4-br10".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let br10 = IfName::new("br10");
        let ops = [
            SetOp {
                ingress: br10,
                set: "picket4",
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 10, 10).into(),
                    Ipv4Addr::new(10, 9, 9, 1).into(),
                ),
                timeout: Some(1),
            },
            SetOp {
                ingress: br10,
                set: "picket4",
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 10, 10).into(),
                    Ipv4Addr::new(10, 9, 9, 2).into(),
                ),
                timeout: Some(10),
            },
        ];
        assert!(b.ipset_add(&ops).iter().all(Result::is_ok));
        // Each interface list takes 600 ms: br0 is listed at t=0 (finishing at t=600ms), then
        // br10 is listed at t=600ms (finishing at t=1200ms). At t=600ms the fake kernel reports
        // timeouts 1s (clamped from 400ms) and 9s (floor of 9.4s). Rounding elapsed time down
        // (`secs(1200ms - 600ms) = 0`) preserves both remaining timeouts without double rounding
        // or omitting the final second.
        b.st().list_delay = Duration::from_millis(600);
        let store = Mutex::new(DumpStore::default());
        let both = [IfName::new("br0").unwrap(), IfName::new("br10").unwrap()];
        let p = page(&store, &b, &req(None, 10), &both).unwrap();
        let br10_entries: Vec<_> = p.entries.iter().filter(|e| e.ingress == br10).collect();
        assert_eq!(
            br10_entries.len(),
            2,
            "1s entry must not be omitted: {br10_entries:?}"
        );
        assert_eq!(br10_entries[0].timeout_s, 1);
        assert_eq!(br10_entries[1].timeout_s, 9);
    }
}
