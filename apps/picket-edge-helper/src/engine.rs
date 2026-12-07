//! The helper's state machine (edge-firewall.md §4, §5): start-up step 1, `apply`, `disable`,
//! `enable`, and the re-assert pass that keeps Picket's sets, chains and jumps in place, checks
//! the port-53 redirect and reports conditions.
//!
//! The engine runs on one thread of its own ([`run`]) and does all of the slow work there:
//! `iptables-save`/`iptables-restore` (which may wait up to 5 s on the xtables lock), set
//! creation and the static sets' contents. `ensure` and `delete` never go through it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, sync_channel};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use picket_api::edge_config::FwMode;
use picket_api::helper::{
    ApplyRequest, ApplyResponse, CatchAllFinding, Conditions, HelperError, LocalDst, MAX_LOCAL_DST_NETS,
    MAX_LOCAL_DST_TOTAL, RedirectCheck, RulesRepaired, SetStatus, error_code, sets,
};
use tokio::sync::oneshot;

use crate::backend::{Backend, SetOp};
use crate::ipset::{CreateSpec, Elem, SetFamily, SetHeader, SetType};
use crate::iptables::layout::{self, DNS6, FWD, Found, MON, Platform};
use crate::iptables::model::Table;
use crate::iptables::nat::{IfAddr, redirect_present};
use crate::iptables::plan::{self, IfFinding, Obj, ObjState, Want};
use crate::iptables::{Family, TableName};
use crate::rules::{Desired, RULES_FILE, RULES_MAX, RulesFile, STATIC_MAX};
use crate::shared::Shared;
use crate::snapshot::{self, SNAP_FILE};

/// The re-assert backstop (edge-firewall.md §4 "Re-assert").
pub const REASSERT: Duration = Duration::from_secs(2);
/// Shortest pause between two passes, however often inotify fires.
const MIN_GAP: Duration = Duration::from_millis(500);
/// Deepest `list:set` nesting resolved when reading UniFi's `…local_zoned_subnets`.
const MAX_LIST_SET_DEPTH: usize = 4;
/// Most member sets inspected across a `list:set` expansion.
const MAX_LIST_SET_MEMBERS: usize = 64;
/// Full comparison of the static and exempt sets' contents at least this often.
const STATIC_FULL_CHECK: Duration = Duration::from_secs(60);
/// The DNSFILTER check reads the nat table at least this often even without a redirect
/// (edge-unifi.md §7: "at start and every minute").
const NAT_CHECK: Duration = Duration::from_secs(60);
/// The redirect check reuses the gateway's addresses (`ip -j addr`) this long, so the 2 s check
/// doesn't run `ip` every time…
const ADDR_TTL: Duration = Duration::from_secs(60);
/// …but reads them again first, at most this often, when they would report a redirect
/// missing (the gateway may have been renumbered and the rule with it).
const ADDR_RETRY: Duration = Duration::from_secs(10);

/// One of Picket's sets (edge-firewall.md §2).
#[derive(Clone, Copy, Debug)]
pub struct SetDef {
    pub name: &'static str,
    pub set_type: SetType,
    pub family: SetFamily,
    pub timeout: Option<u32>,
    pub maxelem: u32,
}

impl SetDef {
    pub fn spec(&self) -> CreateSpec {
        CreateSpec {
            name: self.name.into(),
            set_type: self.set_type,
            family: self.family,
            revision: 0,
            timeout: self.timeout,
            maxelem: self.maxelem,
        }
    }
    pub fn timed(&self) -> bool {
        self.timeout.is_some()
    }
}

const fn def(name: &'static str, set_type: SetType, family: SetFamily, timed: bool) -> SetDef {
    SetDef {
        name,
        set_type,
        family,
        timeout: if timed {
            Some(sets::DEFAULT_TIMEOUT_S)
        } else {
            None
        },
        maxelem: if timed { sets::MAXELEM } else { STATIC_MAX },
    }
}

pub const SETS: [SetDef; 8] = [
    def(sets::PICKET4, SetType::HashNetNet, SetFamily::Inet, true),
    def(sets::PICKET6, SetType::HashNetNet, SetFamily::Inet6, true),
    def(sets::PICKET_G4, SetType::HashIp, SetFamily::Inet, true),
    def(sets::PICKET_G6, SetType::HashIp, SetFamily::Inet6, true),
    def(sets::STATIC4, SetType::HashNet, SetFamily::Inet, false),
    def(sets::STATIC6, SetType::HashNet, SetFamily::Inet6, false),
    def(sets::EXEMPT4, SetType::HashNet, SetFamily::Inet, false),
    def(sets::EXEMPT6, SetType::HashNet, SetFamily::Inet6, false),
];

pub fn set_def(name: &str) -> Option<&'static SetDef> {
    SETS.iter().find(|d| d.name == name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Startup,
    Apply,
    Enable,
    Reassert,
}

/// What one pass did.
#[derive(Clone, Debug, Default)]
pub struct PassReport {
    pub repaired: Vec<String>,
    pub recreated: Vec<String>,
    pub gap: Duration,
    pub pending: Vec<String>,
    pub rules_ok: bool,
    pub conditions: Conditions,
}

enum SetCheck {
    Ok(SetHeader),
    Created,
    Failed(String),
}

struct LocalSetWalk {
    family: SetFamily,
    visiting: HashSet<String>,
    visited: HashSet<String>,
    sets_seen: usize,
    nets: BTreeSet<(IpAddr, u8)>,
}

pub struct Engine<B: Backend> {
    b: Arc<B>,
    shared: Arc<Shared>,
    platform: Platform,
    desired: Desired,
    has_rules: bool,
    /// The bytes of `rules.json` as last read or written: an unchanged file isn't rewritten
    /// (eMMC writes, README hard rule 8).
    persisted: Option<Vec<u8>>,
    /// `rules.json` lags the rules in force (a write failed): every pass retries it, and it is
    /// `pending` as `persist` until it succeeds, so a restart doesn't lose an `apply` or a
    /// `disable`.
    persist_due: bool,
    /// The current failure has been logged.
    persist_logged: bool,
    disabled: bool,
    /// When each object (internal key) was last seen in place.
    last_ok: HashMap<String, Duration>,
    counter_last: HashMap<(Family, &'static str), u64>,
    redirect_missing: BTreeMap<Family, bool>,
    /// The gateway's addresses and when they were read.
    addrs: Option<(Duration, Vec<IfAddr>)>,
    dnsfilter_nat: bool,
    findings: BTreeMap<Family, Vec<IfFinding>>,
    /// Each family's local destinations, read on every pass with its table; a family whose table
    /// can't be read has none (they would be stale).
    local_dst: BTreeMap<Family, Vec<LocalDst>>,
    shadowed: BTreeMap<Family, bool>,
    /// When each static or exempt set's members were last read, compared with the wanted ones
    /// and left equal to them (#175). A set without a time here is compared at the next pass
    /// whatever its entry count: after an `apply`, a failed read or a failed write.
    static_checked: HashMap<&'static str, Duration>,
    /// Deleted static/exempt prefixes whose immediate swap rollback failed after a definitive
    /// replacement rejection; rechecked against `desired` and fresh kernel listings on later passes
    /// until coverage is restored or the replacement is installed/removed.
    pending_swap_restores: HashMap<&'static str, Vec<PendingSwapRestore>>,
    last_nat_check: Option<Duration>,
    set_alarm: HashMap<&'static str, bool>,
    last_emitted: Option<Conditions>,
}

fn internal_key(f: Family, o: &Obj, target: Option<&str>) -> String {
    match o {
        Obj::Chain(c) => format!("chain{}:{c}", f.digit()),
        Obj::Jump(i) => format!("jump{}:{i}:{}", f.digit(), target.unwrap_or("")),
        Obj::Dns6(i) => format!("dns6:{i}"),
    }
}

fn label(f: Family, o: &Obj, st: ObjState) -> String {
    match (o, st) {
        (Obj::Chain(c), _) => format!("chain{}:{c}", f.digit()),
        (Obj::Jump(i), ObjState::Misplaced) => format!("moved{}:{i}", f.digit()),
        (Obj::Jump(i), _) => format!("jump{}:{i}", f.digit()),
        (Obj::Dns6(i), ObjState::Misplaced) => format!("moved-dns6:{i}"),
        (Obj::Dns6(i), _) => format!("dns6:{i}"),
    }
}

fn compatible(h: &SetHeader, d: &SetDef) -> bool {
    h.type_name == d.set_type.name()
        && h.family == Some(d.family)
        && h.timeout.is_some() == d.timed()
        && h.maxelem.is_none_or(|m| m == d.maxelem)
}

fn elem_cidr(e: &Elem) -> (IpAddr, u8) {
    let prefix = e.cidr.unwrap_or_else(|| if e.ip.is_ipv4() { 32 } else { 128 });
    (e.ip, prefix)
}

fn v4_range(ip: std::net::Ipv4Addr, len: u8) -> (u32, u32) {
    let p = len.min(32);
    if p == 0 {
        (0, u32::MAX)
    } else {
        let mask = u32::MAX << (32 - p);
        let start = u32::from(ip) & mask;
        (start, start | !mask)
    }
}

fn v6_range(ip: std::net::Ipv6Addr, len: u8) -> (u128, u128) {
    let p = len.min(128);
    if p == 0 {
        (0, u128::MAX)
    } else {
        let mask = u128::MAX << (128 - p);
        let start = u128::from(ip) & mask;
        (start, start | !mask)
    }
}

/// Returns whether two CIDRs overlap (share at least one address).
#[cfg(test)]
fn cidrs_overlap(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    match (a, b) {
        ((IpAddr::V4(ip_a), len_a), (IpAddr::V4(ip_b), len_b)) => {
            let (s1, e1) = v4_range(ip_a, len_a);
            let (s2, e2) = v4_range(ip_b, len_b);
            s1 <= e2 && s2 <= e1
        }
        ((IpAddr::V6(ip_a), len_a), (IpAddr::V6(ip_b), len_b)) => {
            let (s1, e1) = v6_range(ip_a, len_a);
            let (s2, e2) = v6_range(ip_b, len_b);
            s1 <= e2 && s2 <= e1
        }
        _ => false,
    }
}

fn merge_intervals<T: Ord + Copy>(mut raw: Vec<(T, T)>) -> Vec<(T, T)> {
    raw.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(raw.len());
    for (start, end) in raw {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn intervals_overlap<T: Ord + Copy>(merged: &[(T, T)], q_start: T, q_end: T) -> bool {
    let i = merged.partition_point(|&(_, end)| end < q_start);
    merged.get(i).is_some_and(|&(start, _)| start <= q_end)
}

/// Sorted merged-interval index for O(log N) CIDR overlap queries across IPv4 and IPv6.
#[derive(Default)]
struct CidrIndex {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl CidrIndex {
    fn build(cidrs: impl IntoIterator<Item = (IpAddr, u8)>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (ip, len) in cidrs {
            match ip {
                IpAddr::V4(a) => v4.push(v4_range(a, len)),
                IpAddr::V6(a) => v6.push(v6_range(a, len)),
            }
        }
        Self {
            v4: merge_intervals(v4),
            v6: merge_intervals(v6),
        }
    }

    fn overlaps(&self, cidr: (IpAddr, u8)) -> bool {
        match cidr {
            (IpAddr::V4(a), len) if !self.v4.is_empty() => {
                let (s, e) = v4_range(a, len);
                intervals_overlap(&self.v4, s, e)
            }
            (IpAddr::V6(a), len) if !self.v6.is_empty() => {
                let (s, e) = v6_range(a, len);
                intervals_overlap(&self.v6, s, e)
            }
            _ => false,
        }
    }
}

const NO_NODE: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Add,
    Del,
}

fn to_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(NO_NODE - 1)
}

const DEL_TAG: u32 = 1 << 31;

/// Builds parent pointers for one address family's dyadic CIDR intervals sorted by
/// `(start ASC, end DESC, Add before Del)` using a monotone ancestor stack (height <= 33 for IPv4,
/// <= 129 for IPv6). Every node appears after its parent so `0..len` is top-down and reverse is
/// bottom-up topological order.
fn append_family_nodes<T: Ord + Copy>(
    mut items: Vec<(T, T, u32)>,
    kind: &mut Vec<NodeKind>,
    item_id: &mut Vec<u32>,
    parent: &mut Vec<u32>,
) {
    if items.is_empty() {
        return;
    }
    items.sort_unstable_by_key(|&(s, e, tagged)| (s, std::cmp::Reverse(e), tagged));
    let mut stack: Vec<(T, u32)> = Vec::new();
    for (s, e, tagged) in items {
        let _ = s;
        while stack.last().is_some_and(|&(top_end, _)| top_end < e) {
            stack.pop();
        }
        let u = to_u32(kind.len());
        let p = stack.last().map_or(NO_NODE, |&(_, pu)| pu);
        let k = if tagged & DEL_TAG != 0 {
            NodeKind::Del
        } else {
            NodeKind::Add
        };
        kind.push(k);
        item_id.push(tagged & !DEL_TAG);
        parent.push(p);
        stack.push((e, u));
    }
}

fn build_children_csr(parent: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let n = parent.len();
    let mut offsets = vec![0u32; n + 1];
    for &p in parent {
        if p != NO_NODE {
            offsets[p as usize + 1] += 1;
        }
    }
    for i in 0..n {
        offsets[i + 1] += offsets[i];
    }
    let total = offsets[n] as usize;
    let mut nodes = vec![0u32; total];
    let mut cursor = offsets[..n].to_vec();
    for (u, &p) in parent.iter().enumerate() {
        if p != NO_NODE {
            let slot = cursor[p as usize] as usize;
            nodes[slot] = to_u32(u);
            cursor[p as usize] += 1;
        }
    }
    (offsets, nodes)
}

/// Implicit dyadic prefix forest over active adds and unblocked dels (`K = A + D` nodes).
///
/// Uses strictly `O(A + D)` memory with zero explicit overlap edges even when nested IPv6
/// prefixes create millions of pairwise overlaps (e.g. 128 nested prefixes over 65,408 `/128`s).
struct PrefixForest {
    kind: Vec<NodeKind>,
    active: Vec<bool>,
    item_id: Vec<u32>,
    parent: Vec<u32>,
    child_offsets: Vec<u32>,
    child_nodes: Vec<u32>,
    /// Active Add count in subtree (including self).
    sub_adds: Vec<u32>,
    /// XOR of active Add `item_id`s in subtree (including self).
    sub_adds_xor: Vec<u32>,
    /// Active Del count in subtree (including self).
    sub_dels: Vec<u32>,
    /// Active `DirectUnlock` Add count in subtree (including self).
    sub_direct: Vec<u32>,
    add_node: Vec<u32>,
    del_node: Vec<u32>,
}

fn push_family_cidrs(
    cidrs: &[(IpAddr, u8)],
    tag: u32,
    v4: &mut Vec<(u32, u32, u32)>,
    v6: &mut Vec<([u8; 16], [u8; 16], u32)>,
) {
    for (idx, &(ip, len)) in cidrs.iter().enumerate() {
        let tagged = tag | to_u32(idx);
        match ip {
            IpAddr::V4(v4_ip) => {
                let (s, e) = v4_range(v4_ip, len);
                v4.push((s, e, tagged));
            }
            IpAddr::V6(v6_ip) => {
                let (s, e) = v6_range(v6_ip, len);
                v6.push((s.to_be_bytes(), e.to_be_bytes(), tagged));
            }
        }
    }
}

impl PrefixForest {
    fn build(adds: &[(IpAddr, u8)], dels: &[(IpAddr, u8)]) -> Self {
        let total = adds.len() + dels.len();
        let mut kind = Vec::with_capacity(total);
        let mut item_id = Vec::with_capacity(total);
        let mut parent = Vec::with_capacity(total);
        {
            let mut v4: Vec<(u32, u32, u32)> = Vec::new();
            let mut v6: Vec<([u8; 16], [u8; 16], u32)> = Vec::new();
            push_family_cidrs(adds, 0, &mut v4, &mut v6);
            push_family_cidrs(dels, DEL_TAG, &mut v4, &mut v6);
            append_family_nodes(v4, &mut kind, &mut item_id, &mut parent);
            append_family_nodes(v6, &mut kind, &mut item_id, &mut parent);
        }
        let (child_offsets, child_nodes) = build_children_csr(&parent);

        let mut add_node = vec![NO_NODE; adds.len()];
        let mut del_node = vec![NO_NODE; dels.len()];
        let mut sub_adds = vec![0u32; total];
        let mut sub_adds_xor = vec![0u32; total];
        let mut sub_dels = vec![0u32; total];
        for u in 0..total {
            let id = item_id[u] as usize;
            match kind[u] {
                NodeKind::Add => {
                    add_node[id] = to_u32(u);
                    sub_adds[u] = 1;
                    sub_adds_xor[u] = item_id[u];
                }
                NodeKind::Del => {
                    del_node[id] = to_u32(u);
                    sub_dels[u] = 1;
                }
            }
        }
        // Reverse order is guaranteed bottom-up topological order (parents precede children).
        for u in (0..total).rev() {
            let p = parent[u];
            if p != NO_NODE {
                let pi = p as usize;
                sub_adds[pi] += sub_adds[u];
                sub_adds_xor[pi] ^= sub_adds_xor[u];
                sub_dels[pi] += sub_dels[u];
            }
        }

        Self {
            kind,
            active: vec![true; total],
            item_id,
            parent,
            child_offsets,
            child_nodes,
            sub_adds,
            sub_adds_xor,
            sub_dels,
            sub_direct: vec![0u32; total],
            add_node,
            del_node,
        }
    }

    fn children(&self, u: usize) -> &[u32] {
        &self.child_nodes[self.child_offsets[u] as usize..self.child_offsets[u + 1] as usize]
    }

    fn is_active_add(&self, u: usize) -> bool {
        self.active[u] && self.kind[u] == NodeKind::Add
    }

    fn is_active_del(&self, u: usize) -> bool {
        self.active[u] && self.kind[u] == NodeKind::Del
    }

    /// Returns `(active_add_ancestors, xor_of_active_add_ancestors, active_del_ancestors)`
    /// strictly above `u` (bounded by tree height <= 32 IPv4 / <= 128 IPv6).
    fn ancestor_summary(&self, u: usize) -> (u32, u32, u32) {
        let (mut add_cnt, mut add_xor, mut del_cnt) = (0u32, 0u32, 0u32);
        let mut p = self.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.active[pi] {
                match self.kind[pi] {
                    NodeKind::Add => {
                        add_cnt += 1;
                        add_xor ^= self.item_id[pi];
                    }
                    NodeKind::Del => {
                        del_cnt += 1;
                    }
                }
            }
            p = self.parent[pi];
        }
        (add_cnt, add_xor, del_cnt)
    }

    fn adjust_sub_direct(&mut self, mut u: u32, delta: i32) {
        while u != NO_NODE {
            let ui = u as usize;
            self.sub_direct[ui] = self.sub_direct[ui].saturating_add_signed(delta);
            u = self.parent[ui];
        }
    }

    /// Walks down from `root` to the first active `Add` matching `prefer_direct` in `O(height)`.
    fn first_descendant_add(
        &self,
        root: usize,
        prefer_direct: bool,
        add_unlock_count: &[u32],
    ) -> Option<usize> {
        let mut cur = root;
        loop {
            let mut next = None;
            for &c in self.children(cur) {
                let ci = c as usize;
                let has = if prefer_direct {
                    self.sub_direct[ci] > 0
                } else {
                    self.sub_adds[ci] > 0
                };
                if has {
                    next = Some(ci);
                    break;
                }
            }
            let ci = next?;
            if self.is_active_add(ci) {
                let a = self.item_id[ci] as usize;
                if !prefer_direct || add_unlock_count[a] > 0 {
                    return Some(a);
                }
            }
            cur = ci;
        }
    }

    #[cfg(test)]
    fn heap_bytes(&self) -> usize {
        self.kind.capacity() * std::mem::size_of::<NodeKind>()
            + self.active.capacity() * std::mem::size_of::<bool>()
            + self.item_id.capacity() * std::mem::size_of::<u32>()
            + self.parent.capacity() * std::mem::size_of::<u32>()
            + self.child_offsets.capacity() * std::mem::size_of::<u32>()
            + self.child_nodes.capacity() * std::mem::size_of::<u32>()
            + self.sub_adds.capacity() * std::mem::size_of::<u32>()
            + self.sub_adds_xor.capacity() * std::mem::size_of::<u32>()
            + self.sub_dels.capacity() * std::mem::size_of::<u32>()
            + self.sub_direct.capacity() * std::mem::size_of::<u32>()
            + self.add_node.capacity() * std::mem::size_of::<u32>()
            + self.del_node.capacity() * std::mem::size_of::<u32>()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddTier {
    DirectUnlock,
    Progress,
    Unrelated,
}

fn add_tier(unlock_count: u32, has_overlap: bool) -> AddTier {
    if unlock_count > 0 {
        AddTier::DirectUnlock
    } else if has_overlap {
        AddTier::Progress
    } else {
        AddTier::Unrelated
    }
}

/// Incremental `O(A + D)`-memory static/exempt replacement planner backed by [`PrefixForest`].
///
/// Tracks exact CIDR overlap dependencies without allocating pairwise overlap edges, immediately
/// unlocks newly safe deletions after every swap at any scale (`STATIC_MAX = 65,536`), prefers
/// additions that unlock overlapping old members over unrelated additions, and batches independent
/// `Progress` additions while preserving exact unlock priority after any acknowledgment that can
/// promote a `DirectUnlock` add.
const SUB_BUCKET_NONE: u8 = 3;

/// Active overlapping deletions with `dep >= 2` and `sub_adds >= 1`, partitioned by active-Add
/// ancestor count (`0`, `1`, or `>= 2`). Buckets `0` and `1` have exact total remaining blockers
/// (`sub_adds` and `sub_adds + 1`) so non-fitting groups can never precede a fitting group;
/// bucket `2` scans past non-fitting entries within bounded limits.
struct SubAddDelIndex {
    buckets: [BTreeSet<(u32, u32)>; 3],
    del_bucket: Vec<u8>,
}

impl SubAddDelIndex {
    fn new(n_dels: usize) -> Self {
        Self {
            buckets: Default::default(),
            del_bucket: vec![SUB_BUCKET_NONE; n_dels],
        }
    }

    fn insert(&mut self, d: u32, sub: u32, anc_adds: u32) {
        let b = u8::try_from(anc_adds.min(2)).unwrap_or(2);
        self.buckets[usize::from(b)].insert((sub, d));
        self.del_bucket[d as usize] = b;
    }

    fn remove(&mut self, d: u32, sub: u32) {
        let b = self.del_bucket[d as usize];
        if b < SUB_BUCKET_NONE {
            self.buckets[b as usize].remove(&(sub, d));
            self.del_bucket[d as usize] = SUB_BUCKET_NONE;
        }
    }

    fn move_bucket(&mut self, d: u32, sub: u32, new_anc_adds: u32) {
        self.remove(d, sub);
        self.insert(d, sub, new_anc_adds);
    }

    #[cfg(test)]
    fn heap_bytes(&self) -> usize {
        self.del_bucket.capacity()
    }
}

struct RestoreGroup {
    rem: usize,
    rollback_only: bool,
    pending_ids: Vec<usize>,
}

struct StaticSyncPlanner {
    set: &'static str,
    adds: Vec<Option<(IpAddr, u8)>>,
    dels: Vec<Option<(IpAddr, u8)>>,
    forest: PrefixForest,
    ready_dels: BTreeSet<u32>,
    overlapping_dels: BTreeSet<u32>,
    sub_add_dels: SubAddDelIndex,
    /// Per active `Add` node `u`, exact count of active `sub_adds == 0` deletions whose lowest
    /// active `Add` ancestor is `u`. Maintained incrementally in `O(height)` so ancestor-only
    /// groups are indexed directly by distinct blocker group with exact unlocked-deletion counts.
    anc_group_dels: Vec<u32>,
    /// Distinct active `Add` node indices `u` with `anc_group_dels[u] > 0`, ordered by
    /// `(Reverse(anc_group_dels[u]), u)` so larger replacement groups are evaluated first.
    active_anc_groups: BTreeSet<(std::cmp::Reverse<u32>, u32)>,
    add_unlock_count: Vec<u32>,
    add_has_overlap: Vec<bool>,
    /// Tier 1: installing this add immediately makes at least one overlapping old member safe to delete.
    direct_unlock_adds: BTreeSet<u32>,
    /// Same active `DirectUnlock` adds indexed by `(Reverse(unlock_count), add_id)` for `O(1)`
    /// best-swap selection with deterministic CIDR ordering on ties.
    direct_unlock_by_count: BTreeSet<(std::cmp::Reverse<u32>, u32)>,
    /// Tier 2: installing this add reduces remaining overlap blockers on an old member.
    progress_adds: BTreeSet<u32>,
    /// Tier 3: unrelated addition overlapping no pending deletion.
    unrelated_adds: BTreeSet<u32>,
    /// Replacements associated with recoverable retained pending swap restores; always prioritized
    /// ahead of unrelated additions while respecting slots reserved for other groups.
    priority_adds: BTreeSet<u32>,
    /// Free slots reserved across all retained pending swap restores (recoverable + rollback-only).
    reserved_slots: usize,
    /// Subset of `reserved_slots` belonging to rollback-only groups (at least one blocked/rejected
    /// replacement); never consumed by any add so `settle_one_pending_restore` can restore `old`.
    rollback_reserved: usize,
    /// Per retained restore group state (`rem`, `rollback_only`, active `pending_ids`).
    restore_groups: Vec<RestoreGroup>,
    /// Maps active planner add index `a` to the restore groups it helps resolve.
    add_restore_groups: HashMap<usize, Vec<usize>>,
    /// Lazy CIDR-to-add-ID index populated on first swap-restore reservation lookup (`O(1)` lookup).
    add_index: HashMap<NetCidr, usize>,
    pending_adds: usize,
    /// Reusable DFS stack for downward lazy-pruned propagation (bounded by `K`, zero per-op alloc).
    walk_stack: Vec<u32>,
    /// Count of downward propagation node visits (verified linear in tests).
    #[cfg(test)]
    prop_visits: usize,
}

struct ForestAncestors {
    adds: Vec<u32>,
    adds_xor: Vec<u32>,
    dels: Vec<u32>,
    lowest_add: Vec<u32>,
}

struct InitialDeps {
    ready_dels: BTreeSet<u32>,
    overlapping_dels: BTreeSet<u32>,
    sub_add_dels: SubAddDelIndex,
    anc_group_dels: Vec<u32>,
    active_anc_groups: BTreeSet<(std::cmp::Reverse<u32>, u32)>,
    add_unlock_count: Vec<u32>,
    add_has_overlap: Vec<bool>,
}

#[derive(Clone, Copy)]
enum CompletableTarget {
    Del(usize),
    AncAdd(usize),
}

fn filter_unblocked_dels(
    candidate_dels: Vec<(IpAddr, u8)>,
    blocked_adds: &[(IpAddr, u8)],
) -> Vec<(IpAddr, u8)> {
    if blocked_adds.is_empty() {
        return candidate_dels;
    }
    let blocked_idx = CidrIndex::build(blocked_adds.iter().copied());
    candidate_dels
        .into_iter()
        .filter(|&cidr| !blocked_idx.overlaps(cidr))
        .collect()
}

fn compute_forest_ancestors(forest: &PrefixForest) -> ForestAncestors {
    let k = forest.kind.len();
    let mut adds = vec![0u32; k];
    let mut adds_xor = vec![0u32; k];
    let mut dels = vec![0u32; k];
    let mut lowest_add = vec![NO_NODE; k];
    for u in 0..k {
        let p = forest.parent[u];
        if p == NO_NODE {
            continue;
        }
        let pi = p as usize;
        let p_add = u32::from(forest.kind[pi] == NodeKind::Add);
        let p_del = u32::from(forest.kind[pi] == NodeKind::Del);
        adds[u] = adds[pi] + p_add;
        adds_xor[u] = adds_xor[pi] ^ (p_add * forest.item_id[pi]);
        dels[u] = dels[pi] + p_del;
        lowest_add[u] = if forest.kind[pi] == NodeKind::Add {
            p
        } else {
            lowest_add[pi]
        };
    }
    ForestAncestors {
        adds,
        adds_xor,
        dels,
        lowest_add,
    }
}

fn init_planner_deps(forest: &PrefixForest, anc: &ForestAncestors, n_a: usize) -> InitialDeps {
    let mut ready_dels = BTreeSet::new();
    let mut overlapping_dels = BTreeSet::new();
    let mut sub_add_dels = SubAddDelIndex::new(forest.del_node.len());
    let mut anc_group_dels = vec![0u32; forest.kind.len()];
    let mut active_anc_groups = BTreeSet::new();
    let mut add_unlock_count = vec![0u32; n_a];
    let mut add_has_overlap = vec![false; n_a];
    for u in 0..forest.kind.len() {
        let id = forest.item_id[u];
        if forest.kind[u] == NodeKind::Add {
            add_has_overlap[id as usize] = anc.dels[u] > 0 || forest.sub_dels[u] > 0;
            continue;
        }
        let dep = anc.adds[u] + forest.sub_adds[u];
        if dep == 0 {
            ready_dels.insert(id);
        } else {
            overlapping_dels.insert(id);
            if dep == 1 {
                let sole = (anc.adds_xor[u] ^ forest.sub_adds_xor[u]) as usize;
                add_unlock_count[sole] += 1;
            } else if forest.sub_adds[u] >= 1 {
                sub_add_dels.insert(id, forest.sub_adds[u], anc.adds[u]);
            }
            if forest.sub_adds[u] == 0 && anc.lowest_add[u] != NO_NODE {
                anc_group_dels[anc.lowest_add[u] as usize] += 1;
            }
        }
    }
    for (u, &cnt) in anc_group_dels.iter().enumerate() {
        if cnt > 0 {
            active_anc_groups.insert((std::cmp::Reverse(cnt), to_u32(u)));
        }
    }
    InitialDeps {
        ready_dels,
        overlapping_dels,
        sub_add_dels,
        anc_group_dels,
        active_anc_groups,
        add_unlock_count,
        add_has_overlap,
    }
}

struct InitialAddTiers {
    direct_unlock_adds: BTreeSet<u32>,
    direct_unlock_by_count: BTreeSet<(std::cmp::Reverse<u32>, u32)>,
    progress_adds: BTreeSet<u32>,
    unrelated_adds: BTreeSet<u32>,
}

fn init_add_tiers(
    forest: &mut PrefixForest,
    add_unlock_count: &[u32],
    add_has_overlap: &[bool],
) -> InitialAddTiers {
    let mut direct_unlock_adds = BTreeSet::new();
    let mut direct_unlock_by_count = BTreeSet::new();
    let mut progress_adds = BTreeSet::new();
    let mut unrelated_adds = BTreeSet::new();
    for a in 0..add_unlock_count.len() {
        let a_u32 = to_u32(a);
        match add_tier(add_unlock_count[a], add_has_overlap[a]) {
            AddTier::DirectUnlock => {
                direct_unlock_adds.insert(a_u32);
                direct_unlock_by_count.insert((std::cmp::Reverse(add_unlock_count[a]), a_u32));
                forest.sub_direct[forest.add_node[a] as usize] = 1;
            }
            AddTier::Progress => {
                progress_adds.insert(a_u32);
            }
            AddTier::Unrelated => {
                unrelated_adds.insert(a_u32);
            }
        }
    }
    for u in (0..forest.kind.len()).rev() {
        let p = forest.parent[u];
        if p != NO_NODE {
            forest.sub_direct[p as usize] += forest.sub_direct[u];
        }
    }
    InitialAddTiers {
        direct_unlock_adds,
        direct_unlock_by_count,
        progress_adds,
        unrelated_adds,
    }
}

impl StaticSyncPlanner {
    fn build(
        set: &'static str,
        refill_adds: Vec<(IpAddr, u8)>,
        candidate_dels: Vec<(IpAddr, u8)>,
        blocked_adds: &[(IpAddr, u8)],
    ) -> Self {
        let dels = filter_unblocked_dels(candidate_dels, blocked_adds);
        let n_a = refill_adds.len();
        let mut forest = PrefixForest::build(&refill_adds, &dels);
        let anc = compute_forest_ancestors(&forest);
        let deps = init_planner_deps(&forest, &anc, n_a);
        let tiers = init_add_tiers(&mut forest, &deps.add_unlock_count, &deps.add_has_overlap);

        Self {
            set,
            adds: refill_adds.into_iter().map(Some).collect(),
            dels: dels.into_iter().map(Some).collect(),
            forest,
            ready_dels: deps.ready_dels,
            overlapping_dels: deps.overlapping_dels,
            sub_add_dels: deps.sub_add_dels,
            anc_group_dels: deps.anc_group_dels,
            active_anc_groups: deps.active_anc_groups,
            add_unlock_count: deps.add_unlock_count,
            add_has_overlap: deps.add_has_overlap,
            direct_unlock_adds: tiers.direct_unlock_adds,
            direct_unlock_by_count: tiers.direct_unlock_by_count,
            progress_adds: tiers.progress_adds,
            unrelated_adds: tiers.unrelated_adds,
            priority_adds: BTreeSet::new(),
            reserved_slots: 0,
            rollback_reserved: 0,
            restore_groups: Vec::new(),
            add_restore_groups: HashMap::new(),
            add_index: HashMap::new(),
            pending_adds: n_a,
            walk_stack: Vec::new(),
            #[cfg(test)]
            prop_visits: 0,
        }
    }

    fn make_op(&self, (ip, prefix): (IpAddr, u8)) -> SetOp {
        SetOp {
            set: self.set,
            elem: Elem::net(ip, prefix),
            timeout: None,
        }
    }

    fn tier_set_mut(&mut self, tier: AddTier) -> &mut BTreeSet<u32> {
        match tier {
            AddTier::DirectUnlock => &mut self.direct_unlock_adds,
            AddTier::Progress => &mut self.progress_adds,
            AddTier::Unrelated => &mut self.unrelated_adds,
        }
    }

    fn apply_tier_change(&mut self, a: usize, old: AddTier, new: AddTier) {
        if old == new {
            return;
        }
        let a_u32 = to_u32(a);
        self.tier_set_mut(old).remove(&a_u32);
        self.tier_set_mut(new).insert(a_u32);
        let u = self.forest.add_node[a];
        if old != AddTier::DirectUnlock && new == AddTier::DirectUnlock {
            self.forest.adjust_sub_direct(u, 1);
        } else if old == AddTier::DirectUnlock && new != AddTier::DirectUnlock {
            self.forest.adjust_sub_direct(u, -1);
        }
    }

    fn adjust_add_unlock(&mut self, a: usize, delta: i32) {
        if self.adds[a].is_none() {
            return;
        }
        let old_cnt = self.add_unlock_count[a];
        let old = add_tier(old_cnt, self.add_has_overlap[a]);
        let new_cnt = old_cnt.saturating_add_signed(delta);
        if old_cnt != new_cnt {
            let a_u32 = to_u32(a);
            if old_cnt > 0 {
                self.direct_unlock_by_count
                    .remove(&(std::cmp::Reverse(old_cnt), a_u32));
            }
            self.add_unlock_count[a] = new_cnt;
            if new_cnt > 0 {
                self.direct_unlock_by_count
                    .insert((std::cmp::Reverse(new_cnt), a_u32));
            }
        }
        let new = add_tier(new_cnt, self.add_has_overlap[a]);
        self.apply_tier_change(a, old, new);
    }

    fn clear_add_overlap(&mut self, a: usize) {
        if self.adds[a].is_none() || !self.add_has_overlap[a] {
            return;
        }
        let old = add_tier(self.add_unlock_count[a], true);
        self.add_has_overlap[a] = false;
        let new = add_tier(self.add_unlock_count[a], false);
        self.apply_tier_change(a, old, new);
    }

    fn ensure_add_index(&mut self) {
        if !self.add_index.is_empty() || self.pending_adds == 0 {
            return;
        }
        self.add_index.reserve(self.pending_adds);
        for (a, cidr) in self.adds.iter().enumerate() {
            if let Some(c) = *cidr {
                self.add_index.insert(c, a);
            }
        }
    }

    fn add_restore_reservation(&mut self, replacements: &[NetCidr], blocked_adds: &HashSet<NetCidr>) {
        self.ensure_add_index();
        let mut blocked_cnt = 0usize;
        let mut pending_ids = Vec::new();
        for &cidr in replacements {
            if blocked_adds.contains(&cidr) {
                blocked_cnt += 1;
                continue;
            }
            if let Some(&a) = self.add_index.get(&cidr)
                && self.adds[a] == Some(cidr)
            {
                pending_ids.push(a);
            }
        }
        let rem = blocked_cnt + pending_ids.len();
        if rem == 0 {
            return;
        }
        let rollback_only = blocked_cnt > 0;
        let group = self.restore_groups.len();
        self.reserved_slots += 1;
        if rollback_only {
            self.rollback_reserved += 1;
            self.restore_groups.push(RestoreGroup {
                rem,
                rollback_only: true,
                pending_ids: Vec::new(),
            });
            return;
        }
        for &a in &pending_ids {
            self.priority_adds.insert(to_u32(a));
            self.add_restore_groups.entry(a).or_default().push(group);
        }
        self.restore_groups.push(RestoreGroup {
            rem,
            rollback_only: false,
            pending_ids,
        });
    }

    fn configure_restore_reservations(
        &mut self,
        still_pending: &[PendingSwapRestore],
        blocked_adds: &HashSet<NetCidr>,
    ) {
        self.reserved_slots = 0;
        self.rollback_reserved = 0;
        self.priority_adds.clear();
        self.restore_groups.clear();
        self.add_restore_groups.clear();
        for r in still_pending {
            self.add_restore_reservation(&r.replacements, blocked_adds);
        }
    }

    fn demote_restore_groups_for_blocked_add(&mut self, a: usize) {
        let Some(groups) = self.add_restore_groups.remove(&a) else {
            return;
        };
        for g in groups {
            if self.restore_groups[g].rollback_only || self.restore_groups[g].rem == 0 {
                continue;
            }
            self.restore_groups[g].rollback_only = true;
            self.rollback_reserved += 1;
            let members = std::mem::take(&mut self.restore_groups[g].pending_ids);
            for m in members {
                if m == a {
                    continue;
                }
                let still_priority = self.add_restore_groups.get(&m).is_some_and(|gs| {
                    gs.iter()
                        .any(|&og| !self.restore_groups[og].rollback_only && self.restore_groups[og].rem > 0)
                });
                if !still_priority {
                    self.priority_adds.remove(&to_u32(m));
                }
            }
        }
    }

    fn remove_add(&mut self, a: usize) -> bool {
        if self.adds[a].take().is_none() {
            return false;
        }
        self.pending_adds = self.pending_adds.saturating_sub(1);
        let a_u32 = to_u32(a);
        let old_cnt = self.add_unlock_count[a];
        let tier = add_tier(old_cnt, self.add_has_overlap[a]);
        self.tier_set_mut(tier).remove(&a_u32);
        if old_cnt > 0 {
            self.direct_unlock_by_count
                .remove(&(std::cmp::Reverse(old_cnt), a_u32));
        }
        self.priority_adds.remove(&a_u32);
        let u = self.forest.add_node[a];
        if tier == AddTier::DirectUnlock {
            self.forest.adjust_sub_direct(u, -1);
        }
        self.forest.active[u as usize] = false;
        true
    }

    fn has_ready_dels(&self) -> bool {
        !self.ready_dels.is_empty()
    }

    fn has_overlapping_dels(&self) -> bool {
        !self.overlapping_dels.is_empty()
    }

    fn all_dels_empty(&self) -> bool {
        self.ready_dels.is_empty() && self.overlapping_dels.is_empty()
    }

    fn has_pending_adds(&self) -> bool {
        self.pending_adds > 0
    }

    fn pending_adds_len(&self) -> usize {
        self.pending_adds
    }

    fn collect_ready_dels(&self) -> (Vec<usize>, Vec<SetOp>) {
        let mut ids = Vec::with_capacity(self.ready_dels.len());
        let mut ops = Vec::with_capacity(self.ready_dels.len());
        for &d in &self.ready_dels {
            let di = d as usize;
            if let Some(cidr) = self.dels[di] {
                ids.push(di);
                ops.push(self.make_op(cidr));
            }
        }
        (ids, ops)
    }

    fn push_del_children_to(&self, parent_u: usize, stack: &mut Vec<u32>) {
        let start = self.forest.child_offsets[parent_u] as usize;
        let end = self.forest.child_offsets[parent_u + 1] as usize;
        for idx in (start..end).rev() {
            let c = self.forest.child_nodes[idx];
            if self.forest.sub_dels[c as usize] > 0 {
                stack.push(c);
            }
        }
    }

    /// Finds a deterministic active overlapping `Del` whose sole remaining blocker is add `a`.
    fn sole_blocked_del_for_add(&self, a: usize) -> Option<usize> {
        let u = self.forest.add_node[a] as usize;
        let mut anc_adds_of_u = 0u32;
        let mut anc_dels = Vec::new();
        let mut p = self.forest.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.forest.is_active_add(pi) {
                anc_adds_of_u += 1;
            } else if self.forest.is_active_del(pi) && self.forest.sub_adds[pi] == 1 {
                anc_dels.push((pi, anc_adds_of_u));
            }
            p = self.forest.parent[pi];
        }
        for (pi, seen_below) in anc_dels {
            if anc_adds_of_u == seen_below {
                return Some(self.forest.item_id[pi] as usize);
            }
        }
        if anc_adds_of_u > 0 || self.forest.sub_dels[u] == 0 {
            return None;
        }
        let mut stack = Vec::new();
        self.push_del_children_to(u, &mut stack);
        while let Some(c) = stack.pop() {
            let ci = c as usize;
            if self.forest.is_active_add(ci) {
                continue;
            }
            if self.forest.is_active_del(ci) && self.forest.sub_adds[ci] == 0 {
                return Some(self.forest.item_id[ci] as usize);
            }
            self.push_del_children_to(ci, &mut stack);
        }
        None
    }

    /// Picks the best overlapping deletion for an unavoidable full-set single swap, preferring a
    /// `DirectUnlock` replacement whose first refill unlocks the most additional deletions (freeing
    /// slots for safe replacements), with deterministic CIDR ordering on ties.
    fn best_swap_del(&self) -> Option<(usize, SetOp, Option<usize>)> {
        if let Some(&(_, a_u32)) = self.direct_unlock_by_count.first() {
            let a = a_u32 as usize;
            if let Some(di) = self.sole_blocked_del_for_add(a)
                && let Some(cidr) = self.dels[di]
            {
                return Some((di, self.make_op(cidr), Some(a)));
            }
        }
        let &d = self.overlapping_dels.first()?;
        let di = d as usize;
        Some((di, self.make_op(self.dels[di]?), self.preferred_add_for_del(di)))
    }

    /// Collects all active `Add` CIDRs overlapping deletion `d` (ancestors and descendants).
    fn overlapping_add_cidrs_for_del(&self, d: usize) -> Vec<NetCidr> {
        let del_u = self.forest.del_node[d] as usize;
        let mut out = Vec::new();
        let mut p = self.forest.parent[del_u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.forest.is_active_add(pi)
                && let Some(cidr) = self.adds[self.forest.item_id[pi] as usize]
            {
                out.push(cidr);
            }
            p = self.forest.parent[pi];
        }
        let mut stack = Vec::new();
        self.push_add_children_to(del_u, &mut stack);
        while let Some(c) = stack.pop() {
            let ci = c as usize;
            if self.forest.is_active_add(ci)
                && let Some(cidr) = self.adds[self.forest.item_id[ci] as usize]
            {
                out.push(cidr);
            }
            self.push_add_children_to(ci, &mut stack);
        }
        out
    }

    fn consider_preferred(&self, best: &mut Option<(bool, usize)>, a: usize) {
        let key = (self.add_unlock_count[a] == 0, a);
        if best.is_none_or(|b| key < b) {
            *best = Some(key);
        }
    }

    /// Selects a deterministic active replacement overlapping `d` in `O(height)` without scanning
    /// all overlapping pairs, preferring `DirectUnlock` additions first.
    fn preferred_add_for_del(&self, d: usize) -> Option<usize> {
        let u = self.forest.del_node[d] as usize;
        let mut best: Option<(bool, usize)> = None;
        let mut p = self.forest.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.forest.is_active_add(pi) {
                self.consider_preferred(&mut best, self.forest.item_id[pi] as usize);
            }
            p = self.forest.parent[pi];
        }
        if self.forest.sub_direct[u] > 0
            && let Some(a) = self.forest.first_descendant_add(u, true, &self.add_unlock_count)
        {
            self.consider_preferred(&mut best, a);
        }
        if best.is_none_or(|(not_direct, _)| not_direct)
            && self.forest.sub_adds[u] > 0
            && let Some(a) = self.forest.first_descendant_add(u, false, &self.add_unlock_count)
        {
            self.consider_preferred(&mut best, a);
        }
        best.map(|(_, a)| a)
    }

    fn extend_from_tier(tier: &BTreeSet<u32>, limit: usize, skip: Option<usize>, out: &mut Vec<usize>) {
        for &a in tier {
            if out.len() >= limit {
                break;
            }
            let ai = a as usize;
            if Some(ai) != skip {
                out.push(ai);
            }
        }
    }

    /// Ensures every active `Del` ancestor of `u` has its current dependency count cached in
    /// `rem_dep`, computing ancestor add counts in one `O(height)` top-down pass over `path`.
    fn cache_del_ancestors(&self, u: usize, path: &mut Vec<u32>, rem_dep: &mut HashMap<u32, u32>) {
        path.clear();
        let mut p = self.forest.parent[u];
        let mut missing = false;
        while p != NO_NODE {
            let pi = p as usize;
            path.push(p);
            if self.forest.is_active_del(pi) && !rem_dep.contains_key(&p) {
                missing = true;
            }
            p = self.forest.parent[pi];
        }
        if !missing {
            return;
        }
        let mut anc_adds = 0u32;
        for &node in path.iter().rev() {
            let ni = node as usize;
            if self.forest.is_active_del(ni) {
                rem_dep
                    .entry(node)
                    .or_insert_with(|| anc_adds + self.forest.sub_adds[ni]);
            } else if self.forest.is_active_add(ni) {
                anc_adds += 1;
            }
        }
    }

    fn decrement_ancestor_deps(path: &[u32], rem_dep: &mut HashMap<u32, u32>) -> bool {
        let mut promotes = false;
        for &node in path {
            if let Some(dep) = rem_dep.get_mut(&node) {
                *dep = dep.saturating_sub(1);
                promotes |= *dep <= 1;
            }
        }
        promotes
    }

    fn push_add_children_to(&self, parent_u: usize, stack: &mut Vec<u32>) {
        let start = self.forest.child_offsets[parent_u] as usize;
        let end = self.forest.child_offsets[parent_u + 1] as usize;
        for idx in (start..end).rev() {
            let c = self.forest.child_nodes[idx];
            if self.forest.sub_adds[c as usize] > 0 {
                stack.push(c);
            }
        }
    }

    /// Collects all active `Add` blockers (ancestors and descendants) of deletion node `del_u`.
    fn collect_del_blockers(&self, del_u: usize, limit: usize) -> Vec<usize> {
        let mut ids = Vec::with_capacity(limit);
        let mut p = self.forest.parent[del_u];
        while p != NO_NODE && ids.len() < limit {
            let pi = p as usize;
            if self.forest.is_active_add(pi) {
                ids.push(self.forest.item_id[pi] as usize);
            }
            p = self.forest.parent[pi];
        }
        let mut stack = Vec::new();
        self.push_add_children_to(del_u, &mut stack);
        while let Some(c) = stack.pop() {
            if ids.len() >= limit {
                break;
            }
            let ci = c as usize;
            if self.forest.is_active_add(ci) {
                ids.push(self.forest.item_id[ci] as usize);
            }
            self.push_add_children_to(ci, &mut stack);
        }
        ids
    }

    fn lowest_active_add_ancestor(&self, mut u: usize) -> Option<usize> {
        let mut p = self.forest.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.forest.is_active_add(pi) {
                return Some(pi);
            }
            u = pi;
            p = self.forest.parent[u];
        }
        None
    }

    fn adjust_anc_group_dels(&mut self, add_u: usize, delta: i32) {
        let old = self.anc_group_dels[add_u];
        let new = old.saturating_add_signed(delta);
        if old == new {
            return;
        }
        let u32_id = to_u32(add_u);
        if old > 0 {
            self.active_anc_groups.remove(&(std::cmp::Reverse(old), u32_id));
        }
        self.anc_group_dels[add_u] = new;
        if new > 0 {
            self.active_anc_groups.insert((std::cmp::Reverse(new), u32_id));
        }
    }

    fn anc_add_group_stats_bounded(&self, a_u: usize, limit: usize) -> Option<(u32, u32)> {
        let mut total_adds = 1u32;
        let mut unlocked = self.anc_group_dels[a_u];
        let mut p = self.forest.parent[a_u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.forest.is_active_add(pi) {
                total_adds += 1;
                if (total_adds as usize) > limit {
                    return None;
                }
                unlocked += self.anc_group_dels[pi];
            }
            p = self.forest.parent[pi];
        }
        (total_adds >= 2).then_some((total_adds, unlocked))
    }

    fn collect_anc_add_blockers(&self, a_u: usize, limit: usize) -> Vec<usize> {
        let mut ids = Vec::with_capacity(limit);
        let mut cur = to_u32(a_u);
        while cur != NO_NODE && ids.len() < limit {
            let ci = cur as usize;
            if self.forest.is_active_add(ci) {
                ids.push(self.forest.item_id[ci] as usize);
            }
            cur = self.forest.parent[ci];
        }
        ids
    }

    fn consider_sub_del_candidate(
        &self,
        d: u32,
        total_u32: u32,
        best: &mut Option<((i64, i64), CompletableTarget)>,
    ) {
        let del_u = self.forest.del_node[d as usize] as usize;
        let total_i64 = i64::from(total_u32);
        let score = (i64::from(self.forest.sub_dels[del_u]) - total_i64, -total_i64);
        if best.is_none_or(|(b_score, _)| score > b_score) {
            *best = Some((score, CompletableTarget::Del(del_u)));
        }
    }

    fn best_sub_add_target(&self, limit: usize) -> Option<((i64, i64), CompletableTarget)> {
        let mut best: Option<((i64, i64), CompletableTarget)> = None;
        for anc_fixed in 0u32..=1 {
            for (checked, &(sub, d)) in self.sub_add_dels.buckets[anc_fixed as usize].iter().enumerate() {
                let total_u32 = sub + anc_fixed;
                if checked >= 64 || (total_u32 as usize) > limit {
                    break;
                }
                self.consider_sub_del_candidate(d, total_u32, &mut best);
            }
        }
        if limit >= 3 {
            let mut fitting = 0usize;
            for (scanned, &(sub, d)) in self.sub_add_dels.buckets[2].iter().enumerate() {
                if fitting >= 64 || scanned >= 8192 || (sub as usize) + 2 > limit {
                    break;
                }
                let del_u = self.forest.del_node[d as usize] as usize;
                let (anc_adds, _, _) = self.forest.ancestor_summary(del_u);
                let total_u32 = anc_adds + sub;
                if (total_u32 as usize) > limit {
                    continue;
                }
                fitting += 1;
                self.consider_sub_del_candidate(d, total_u32, &mut best);
            }
        }
        best
    }

    fn best_anc_add_target(&self, limit: usize) -> Option<((i64, i64), CompletableTarget)> {
        let mut best: Option<((i64, i64), CompletableTarget)> = None;
        let mut unit_scanned = 0usize;
        for (scanned, &(std::cmp::Reverse(dels), a_u32)) in self.active_anc_groups.iter().enumerate() {
            if scanned >= 8192 {
                break;
            }
            if dels <= 1 {
                if best.is_some_and(|((net, _), _)| net > 0) || unit_scanned >= 256 {
                    break;
                }
                unit_scanned += 1;
            }
            let a_u = a_u32 as usize;
            let Some((total_u32, unlocked)) = self.anc_add_group_stats_bounded(a_u, limit) else {
                continue;
            };
            let total_i64 = i64::from(total_u32);
            let score = (i64::from(unlocked) - total_i64, -total_i64);
            if best.is_none_or(|(b_score, _)| score > b_score) {
                best = Some((score, CompletableTarget::AncAdd(a_u)));
            }
        }
        best
    }

    fn best_completable_target(&self, limit: usize) -> Option<CompletableTarget> {
        let sub_best = self.best_sub_add_target(limit);
        let anc_best = self.best_anc_add_target(limit);
        match (sub_best, anc_best) {
            (Some((s1, t1)), Some((s2, t2))) => Some(if s2 > s1 { t2 } else { t1 }),
            (Some((_, t)), None) | (None, Some((_, t))) => Some(t),
            (None, None) => None,
        }
    }

    fn take_completable_del_blockers(&self, limit: usize, keep_all: bool) -> Option<Vec<usize>> {
        if limit < 2 {
            return None;
        }
        let target = self.best_completable_target(limit)?;
        let mut ids = match target {
            CompletableTarget::Del(del_u) => self.collect_del_blockers(del_u, limit),
            CompletableTarget::AncAdd(a_u) => self.collect_anc_add_blockers(a_u, limit),
        };
        if !keep_all && ids.len() > 1 {
            // Stop at the 2->1 promotion boundary so the final blocker re-evaluates in
            // `DirectUnlock` after ACK before spending the last spare slot.
            ids.pop();
        }
        (!ids.is_empty()).then_some(ids)
    }

    /// Prefers an overlapping deletion group whose full set of remaining replacements fits within
    /// `limit` spare slots (maximizing net freed slots, then smallest blocker count) so spare
    /// capacity unlocks ready deletions instead of spreading thinly across larger groups.
    fn take_completable_del_batch(&self, limit: usize) -> Option<Vec<usize>> {
        self.take_completable_del_blockers(limit, false)
    }

    /// Batches independent `Progress` adds while every overlapping `Del` keeps `dep >= 2`,
    /// preferring any replacement group that can complete within `limit` spare slots and otherwise
    /// stopping immediately after any add that drops a `Del` to `dep == 1` (promoting its sole
    /// remaining blocker to `DirectUnlock`) or that covers descendant `Del`s (`sub_dels > 0`).
    fn take_progress_batch(&self, limit: usize) -> Vec<usize> {
        if let Some(batch) = self.take_completable_del_batch(limit) {
            return batch;
        }
        let mut ids = Vec::new();
        let mut path = Vec::with_capacity(128);
        let mut rem_dep: HashMap<u32, u32> = HashMap::new();
        for &a in &self.progress_adds {
            if ids.len() >= limit {
                break;
            }
            let ai = a as usize;
            let u = self.forest.add_node[ai] as usize;
            if self.forest.sub_dels[u] > 0 {
                if ids.is_empty() {
                    ids.push(ai);
                }
                break;
            }
            self.cache_del_ancestors(u, &mut path, &mut rem_dep);
            let promotes = Self::decrement_ancestor_deps(&path, &mut rem_dep);
            ids.push(ai);
            if promotes {
                break;
            }
        }
        ids
    }

    /// Selects a priority refill batch for the smallest recoverable restore group, spending only
    /// that group's own slot plus unreserved capacity and never touching any rollback-only slot.
    fn take_priority_refill_batch(&self, available_slots: usize, budget_left: usize) -> Vec<usize> {
        let others = self.reserved_slots.saturating_sub(1);
        let slot_cap = if available_slots >= self.reserved_slots {
            available_slots - others
        } else if available_slots > self.rollback_reserved {
            1
        } else {
            0
        };
        let limit = slot_cap.min(budget_left);
        if limit == 0 {
            return Vec::new();
        }
        let Some(group) = self
            .restore_groups
            .iter()
            .filter(|g| !g.rollback_only && g.rem > 0)
            .min_by_key(|g| g.rem)
        else {
            return Vec::new();
        };
        let mut ids = Vec::with_capacity(limit.min(group.rem));
        for &a in &group.pending_ids {
            if ids.len() >= limit {
                break;
            }
            if self.adds[a].is_some() {
                ids.push(a);
            }
        }
        ids
    }

    /// Selects the next refill batch: batches all independent work within the highest active tier
    /// while stopping immediately before spending spare slots past an ACK that can promote a new
    /// `DirectUnlock` add.
    fn take_next_refill_batch(
        &self,
        available_slots: usize,
        preferred: Option<usize>,
        dels_empty: bool,
        budget_left: usize,
    ) -> (Vec<usize>, Vec<SetOp>) {
        if budget_left == 0 || self.pending_adds == 0 {
            return (Vec::new(), Vec::new());
        }
        let non_priority_slots = available_slots.saturating_sub(self.reserved_slots);
        let ids = if let Some(a) = preferred.filter(|&a| self.adds[a].is_some()) {
            vec![a]
        } else if !self.priority_adds.is_empty() {
            self.take_priority_refill_batch(available_slots, budget_left)
        } else if dels_empty {
            let limit = if self.reserved_slots > 0 {
                non_priority_slots.min(self.pending_adds).min(budget_left)
            } else {
                self.pending_adds.min(budget_left)
            };
            let mut ids = Vec::with_capacity(limit);
            Self::extend_from_tier(&self.direct_unlock_adds, limit, None, &mut ids);
            Self::extend_from_tier(&self.progress_adds, limit, None, &mut ids);
            Self::extend_from_tier(&self.unrelated_adds, limit, None, &mut ids);
            ids
        } else if !self.direct_unlock_adds.is_empty() {
            let n = non_priority_slots
                .min(self.direct_unlock_adds.len())
                .min(budget_left);
            let mut ids = Vec::with_capacity(n);
            Self::extend_from_tier(&self.direct_unlock_adds, n, None, &mut ids);
            ids
        } else if !self.progress_adds.is_empty() {
            let n = non_priority_slots.min(self.progress_adds.len()).min(budget_left);
            if n == 0 {
                Vec::new()
            } else {
                self.take_progress_batch(n)
            }
        } else {
            let n = non_priority_slots.min(self.unrelated_adds.len()).min(budget_left);
            let mut ids = Vec::with_capacity(n);
            Self::extend_from_tier(&self.unrelated_adds, n, None, &mut ids);
            ids
        };
        let ops = ids
            .iter()
            .filter_map(|&a| self.adds[a].map(|cidr| self.make_op(cidr)))
            .collect();
        (ids, ops)
    }

    fn push_del_children(&mut self, parent_u: usize) {
        let start = self.forest.child_offsets[parent_u] as usize;
        let end = self.forest.child_offsets[parent_u + 1] as usize;
        for idx in start..end {
            let c = self.forest.child_nodes[idx];
            if self.forest.sub_dels[c as usize] > 0 {
                self.walk_stack.push(c);
            }
        }
    }

    /// Propagates the `2 -> 1` active-Add-ancestor transition into `root`'s unshielded subtree,
    /// stopping at any active `Add` (which keeps descendants at `>= 2` active Add ancestors).
    fn propagate_one_anc_add(&mut self, root: usize, sole_anc: usize) {
        let base = self.walk_stack.len();
        self.push_del_children(root);
        while self.walk_stack.len() > base {
            let Some(c) = self.walk_stack.pop() else { break };
            let ci = c as usize;
            #[cfg(test)]
            {
                self.prop_visits += 1;
            }
            if self.forest.is_active_add(ci) {
                continue;
            }
            let self_del = u32::from(self.forest.is_active_del(ci));
            if self_del == 1 {
                let sub = self.forest.sub_adds[ci];
                if sub == 0 {
                    self.adjust_add_unlock(sole_anc, 1);
                } else {
                    self.sub_add_dels.move_bucket(self.forest.item_id[ci], sub, 1);
                }
            }
            if self.forest.sub_dels[ci] > self_del {
                self.push_del_children(ci);
            }
        }
    }

    /// Propagates the `1 -> 0` active-Add-ancestor transition into `root`'s unshielded subtree,
    /// unlocking `dep == 0` deletions immediately and promoting `2 -> 1` descendants.
    fn propagate_zero_anc_adds(&mut self, root: usize) {
        let base = self.walk_stack.len();
        self.push_del_children(root);
        while self.walk_stack.len() > base {
            let Some(c) = self.walk_stack.pop() else { break };
            let ci = c as usize;
            #[cfg(test)]
            {
                self.prop_visits += 1;
            }
            if self.forest.is_active_add(ci) {
                let ca = self.forest.item_id[ci] as usize;
                self.propagate_one_anc_add(ci, ca);
                continue;
            }
            let self_del = u32::from(self.forest.is_active_del(ci));
            if self_del == 1 {
                let d = self.forest.item_id[ci];
                let sub = self.forest.sub_adds[ci];
                match sub {
                    0 => {
                        self.overlapping_dels.remove(&d);
                        self.ready_dels.insert(d);
                    }
                    1 => {
                        self.sub_add_dels.remove(d, 1);
                        let sole = self.forest.sub_adds_xor[ci] as usize;
                        self.adjust_add_unlock(sole, 1);
                    }
                    _ => {
                        self.sub_add_dels.move_bucket(d, sub, 0);
                    }
                }
            }
            if self.forest.sub_dels[ci] > self_del {
                self.push_del_children(ci);
            }
        }
    }

    fn transition_del_ancestor(&mut self, pi: usize, old_sub: u32, cur_anc_cnt: u32, cur_anc_xor: u32) {
        let d = self.forest.item_id[pi];
        let new_sub = self.forest.sub_adds[pi];
        self.sub_add_dels.remove(d, old_sub);
        let dep = cur_anc_cnt + new_sub;
        if dep == 0 {
            self.overlapping_dels.remove(&d);
            self.ready_dels.insert(d);
        } else if dep == 1 {
            let sole = (cur_anc_xor ^ self.forest.sub_adds_xor[pi]) as usize;
            self.adjust_add_unlock(sole, 1);
        } else if new_sub >= 1 {
            self.sub_add_dels.insert(d, new_sub, cur_anc_cnt);
        }
        if new_sub == 0
            && cur_anc_cnt >= 1
            && let Some(la) = self.lowest_active_add_ancestor(pi)
        {
            self.adjust_anc_group_dels(la, 1);
        }
    }

    /// Marks `a` installed and immediately unlocks any overlapping deletions whose last blocker
    /// just landed, or promotes newly single-blocked deletions into `DirectUnlock`.
    fn on_add_installed(&mut self, a: usize) {
        let u = self.forest.add_node[a] as usize;
        let (above_cnt, above_xor, _) = self.forest.ancestor_summary(u);
        if !self.remove_add(a) {
            return;
        }
        if let Some(groups) = self.add_restore_groups.remove(&a) {
            for g in groups {
                let grp = &mut self.restore_groups[g];
                if grp.rollback_only || grp.rem == 0 {
                    continue;
                }
                grp.rem -= 1;
                if grp.rem == 0 {
                    self.reserved_slots = self.reserved_slots.saturating_sub(1);
                }
            }
        }
        let moved_anc = std::mem::take(&mut self.anc_group_dels[u]);
        if moved_anc > 0 {
            self.active_anc_groups
                .remove(&(std::cmp::Reverse(moved_anc), to_u32(u)));
            if let Some(pa) = self.lowest_active_add_ancestor(u) {
                self.adjust_anc_group_dels(pa, i32::try_from(moved_anc).unwrap_or(i32::MAX));
            }
        }
        let a_u32 = to_u32(a);
        self.forest.sub_adds[u] -= 1;
        self.forest.sub_adds_xor[u] ^= a_u32;

        // Step A: update `sub_adds` up ancestors and transition any active Del ancestor.
        let (mut cur_anc_cnt, mut cur_anc_xor) = (above_cnt, above_xor);
        let mut p = self.forest.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            let old_sub = self.forest.sub_adds[pi];
            self.forest.sub_adds[pi] = old_sub - 1;
            self.forest.sub_adds_xor[pi] ^= a_u32;
            if self.forest.is_active_add(pi) {
                cur_anc_cnt -= 1;
                cur_anc_xor ^= self.forest.item_id[pi];
            } else if self.forest.is_active_del(pi) {
                self.transition_del_ancestor(pi, old_sub, cur_anc_cnt, cur_anc_xor);
            }
            p = self.forest.parent[pi];
        }

        // Step B: propagate downward only when `above_cnt <= 1` (each node visited <= 2x total).
        if above_cnt == 0 {
            self.propagate_zero_anc_adds(u);
        } else if above_cnt == 1 {
            self.propagate_one_anc_add(u, above_xor as usize);
        }
    }

    fn push_add_children(&mut self, parent_u: usize) {
        let start = self.forest.child_offsets[parent_u] as usize;
        let end = self.forest.child_offsets[parent_u + 1] as usize;
        for idx in start..end {
            let c = self.forest.child_nodes[idx];
            if self.forest.sub_adds[c as usize] > 0 {
                self.walk_stack.push(c);
            }
        }
    }

    fn propagate_zero_anc_dels(&mut self, root: usize) {
        let base = self.walk_stack.len();
        self.push_add_children(root);
        while self.walk_stack.len() > base {
            let Some(c) = self.walk_stack.pop() else { break };
            let ci = c as usize;
            if self.forest.is_active_del(ci) {
                continue;
            }
            let self_add = u32::from(self.forest.is_active_add(ci));
            if self_add == 1 && self.forest.sub_dels[ci] == 0 {
                let a = self.forest.item_id[ci] as usize;
                self.clear_add_overlap(a);
            }
            if self.forest.sub_adds[ci] > self_add {
                self.push_add_children(ci);
            }
        }
    }

    /// Marks `d` resolved (deleted, permanently rejected, or permanently blocked) and updates
    /// unlock/overlap tiers on its remaining active add neighbors.
    fn on_del_resolved(&mut self, d: usize) {
        if self.dels[d].take().is_none() {
            return;
        }
        let d_u32 = to_u32(d);
        let u = self.forest.del_node[d] as usize;
        let (anc_add_cnt, anc_add_xor, anc_del_cnt) = self.forest.ancestor_summary(u);
        let dep = anc_add_cnt + self.forest.sub_adds[u];
        if dep == 0 {
            self.ready_dels.remove(&d_u32);
        } else {
            self.overlapping_dels.remove(&d_u32);
            self.sub_add_dels.remove(d_u32, self.forest.sub_adds[u]);
            if anc_add_cnt >= 1
                && self.forest.sub_adds[u] == 0
                && let Some(la) = self.lowest_active_add_ancestor(u)
            {
                self.adjust_anc_group_dels(la, -1);
            }
            if dep == 1 {
                let sole = (anc_add_xor ^ self.forest.sub_adds_xor[u]) as usize;
                self.adjust_add_unlock(sole, -1);
            }
        }
        self.forest.active[u] = false;
        self.forest.sub_dels[u] -= 1;

        let mut cur_anc_dels = anc_del_cnt;
        let mut p = self.forest.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            self.forest.sub_dels[pi] -= 1;
            if self.forest.is_active_del(pi) {
                cur_anc_dels -= 1;
            } else if self.forest.is_active_add(pi) && self.forest.sub_dels[pi] == 0 && cur_anc_dels == 0 {
                let a = self.forest.item_id[pi] as usize;
                self.clear_add_overlap(a);
            }
            p = self.forest.parent[pi];
        }
        if anc_del_cnt == 0 && self.forest.sub_adds[u] > 0 {
            self.propagate_zero_anc_dels(u);
        }
    }

    /// Marks `a` permanently blocked for this pass (non-`set_full`, non-transport failure) and
    /// preserves every overlapping old member by removing it from deletion queues.
    fn on_add_blocked(&mut self, a: usize) {
        if self.adds[a].is_none() {
            return;
        }
        let u = self.forest.add_node[a] as usize;
        let mut to_block: Vec<usize> = Vec::new();
        let mut p = self.forest.parent[u];
        while p != NO_NODE {
            let pi = p as usize;
            if self.forest.is_active_del(pi) {
                to_block.push(self.forest.item_id[pi] as usize);
            }
            p = self.forest.parent[pi];
        }
        let base = self.walk_stack.len();
        self.push_del_children(u);
        while self.walk_stack.len() > base {
            let Some(c) = self.walk_stack.pop() else { break };
            let ci = c as usize;
            let self_del = u32::from(self.forest.is_active_del(ci));
            if self_del == 1 {
                to_block.push(self.forest.item_id[ci] as usize);
            }
            if self.forest.sub_dels[ci] > self_del {
                self.push_del_children(ci);
            }
        }
        for d in to_block {
            self.on_del_resolved(d);
        }
        if !self.remove_add(a) {
            return;
        }
        self.demote_restore_groups_for_blocked_add(a);
        let a_u32 = to_u32(a);
        let mut cur = to_u32(u);
        while cur != NO_NODE {
            let ci = cur as usize;
            self.forest.sub_adds[ci] -= 1;
            self.forest.sub_adds_xor[ci] ^= a_u32;
            cur = self.forest.parent[ci];
        }
    }

    #[cfg(test)]
    fn heap_bytes(&self) -> usize {
        self.forest.heap_bytes()
            + self.sub_add_dels.heap_bytes()
            + self.adds.capacity() * std::mem::size_of::<Option<(IpAddr, u8)>>()
            + self.dels.capacity() * std::mem::size_of::<Option<(IpAddr, u8)>>()
            + self.anc_group_dels.capacity() * std::mem::size_of::<u32>()
            + self.add_unlock_count.capacity() * std::mem::size_of::<u32>()
            + self.add_has_overlap.capacity() * std::mem::size_of::<bool>()
            + self.walk_stack.capacity() * std::mem::size_of::<u32>()
    }
}

#[derive(Default)]
struct StaticPassBudget {
    /// Pass-wide count and elapsed monotonic duration of transport-interrupted delete rounds
    /// across all static/exempt sets in one pass (clean swaps never charge these budgets).
    del_transport_retries: usize,
    del_retry_spent: Duration,
    last_del_error: Option<String>,
}

impl StaticPassBudget {
    fn del_retries_exhausted(&self) -> bool {
        self.del_transport_retries >= MAX_STATIC_PASS_DEL_RETRIES
            || self.del_retry_spent >= STATIC_DEL_RETRY_BUDGET
    }

    fn note_del_transport_failure(&mut self, elapsed: Duration, reason: Option<&str>) {
        self.del_transport_retries += 1;
        self.del_retry_spent = self.del_retry_spent.saturating_add(elapsed);
        if let Some(r) = reason {
            self.last_del_error = Some(r.to_owned());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingSwapRestore {
    old: NetCidr,
    replacements: Vec<NetCidr>,
}

struct StaticUpdateOutcome {
    error: Option<String>,
    blocked_adds: Vec<NetCidr>,
    definitive_rejected_adds: HashSet<NetCidr>,
    restore_attempted_olds: HashSet<NetCidr>,
    transport_failed: bool,
    pending_adds: Vec<NetCidr>,
    failed_restores: Vec<PendingSwapRestore>,
}

struct StaticSyncState<'a> {
    refill_adds: Vec<(IpAddr, u8)>,
    blocked_adds: Vec<(IpAddr, u8)>,
    blocked_set: HashSet<NetCidr>,
    definitive_rejected_adds: HashSet<NetCidr>,
    restore_attempted_olds: HashSet<NetCidr>,
    failed_swap_restores: Vec<PendingSwapRestore>,
    failed: Option<String>,
    capacity_error: Option<String>,
    refill_transport_error: Option<String>,
    transport_failed: bool,
    /// Persistent transport failure count across all refill rounds in this pass.
    refill_transport_failures: usize,
    /// Set once refill transport retries are exhausted so remaining disjoint deletes can finish
    /// productively without repeating doomed refill submissions.
    refill_transport_exhausted: bool,
    /// Total refill ops submitted in this pass, capped linearly by `max_refill_submissions`.
    refill_submissions: usize,
    max_refill_submissions: usize,
    budget: &'a mut StaticPassBudget,
}

impl StaticSyncState<'_> {
    fn push_blocked(&mut self, cidr: NetCidr) {
        if self.blocked_set.insert(cidr) {
            self.blocked_adds.push(cidr);
        }
    }

    fn del_retries_exhausted(&self) -> bool {
        self.budget.del_retries_exhausted()
    }

    fn note_del_transport_failure(&mut self, elapsed: Duration, reason: Option<&str>) {
        self.budget.note_del_transport_failure(elapsed, reason);
    }
}

struct RefillRoundOutcome {
    resolved: usize,
    installed: usize,
    definitive_rejected: bool,
    hit_full: bool,
    transport_error: Option<String>,
}

/// Maximum bounded fresh-socket retries for transport-interrupted static/exempt batches.
const MAX_STATIC_DEL_RETRIES: usize = 3;
/// Pass-wide cap on transport-interrupted static deletion retries across disjoint and swap rounds.
const MAX_STATIC_PASS_DEL_RETRIES: usize = 6;
/// Pass-wide monotonic time budget spent on static deletion transport retries (keeps engine passes
/// bounded well below `engine_timeout` even across repeated single swaps).
const STATIC_DEL_RETRY_BUDGET: Duration = Duration::from_secs(30);

fn should_stop_static_retry(retries: usize, resolved: usize, prior_transport_failure: bool) -> bool {
    ((retries > 0 || prior_transport_failure) && resolved == 0) || retries >= MAX_STATIC_DEL_RETRIES
}

fn pick_initial_spare_adds(
    planner: &mut StaticSyncPlanner,
    add_cidrs: &[NetCidr],
    mut rem: usize,
    picked: &mut [bool],
    ordered: &mut Vec<NetCidr>,
) {
    while rem > 0 {
        if let Some(&a_u32) = planner.direct_unlock_adds.first() {
            let a = a_u32 as usize;
            picked[a] = true;
            ordered.push(add_cidrs[a]);
            planner.on_add_installed(a);
            rem -= 1;
            continue;
        }
        if rem < 2 {
            break;
        }
        let Some(group) = planner.take_completable_del_blockers(rem, true) else {
            break;
        };
        if group.len() > rem {
            break;
        }
        for a in group {
            if !picked[a] {
                picked[a] = true;
                ordered.push(add_cidrs[a]);
                planner.on_add_installed(a);
                rem -= 1;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum PreReplaceOutcome {
    Installed,
    DefinitiveRejected,
    Full,
    Transport,
}

#[derive(Default)]
struct PreSwapSettle {
    still_pending: Vec<PendingSwapRestore>,
    blocked_adds: Vec<NetCidr>,
    definitive_rejected_adds: HashSet<NetCidr>,
    error: Option<String>,
    transport_failed: bool,
}

fn split_reserved_non_priority_adds(
    add_cidrs: Vec<NetCidr>,
    priority: &HashSet<NetCidr>,
    spare_slots: usize,
    reserved_slots: usize,
    rollback_reserved: usize,
) -> (Vec<NetCidr>, Vec<NetCidr>) {
    if reserved_slots == 0 || add_cidrs.is_empty() {
        return (add_cidrs, Vec::new());
    }
    let mut allowed_priority = spare_slots.saturating_sub(rollback_reserved);
    let mut allowed_non_priority = spare_slots.saturating_sub(reserved_slots);
    let mut initial = Vec::with_capacity(add_cidrs.len());
    let mut deferred = Vec::new();
    for cidr in add_cidrs {
        if priority.contains(&cidr) && allowed_priority > 0 {
            allowed_priority -= 1;
            initial.push(cidr);
        } else if !priority.contains(&cidr) && allowed_non_priority > 0 {
            allowed_non_priority -= 1;
            initial.push(cidr);
        } else {
            deferred.push(cidr);
        }
    }
    (initial, deferred)
}

fn order_initial_static_adds(
    set: &'static str,
    add_cidrs: Vec<NetCidr>,
    del_cidrs: &[NetCidr],
    spare_slots: usize,
    priority: &HashSet<NetCidr>,
) -> Vec<NetCidr> {
    if add_cidrs.len() <= 1 || (del_cidrs.is_empty() && priority.is_empty()) {
        return add_cidrs;
    }
    let mut ordered = Vec::with_capacity(add_cidrs.len());
    let mut rest = Vec::with_capacity(add_cidrs.len());
    for cidr in add_cidrs {
        if priority.contains(&cidr) {
            ordered.push(cidr);
        } else {
            rest.push(cidr);
        }
    }
    if rest.len() <= 1 || del_cidrs.is_empty() {
        ordered.extend(rest);
        return ordered;
    }
    let mut planner = StaticSyncPlanner::build(set, rest.clone(), del_cidrs.to_vec(), &[]);
    let mut picked = vec![false; rest.len()];
    let rem = spare_slots.saturating_sub(ordered.len()).min(rest.len());
    if rem > 0 && rem < rest.len() {
        pick_initial_spare_adds(&mut planner, &rest, rem, &mut picked, &mut ordered);
    }
    for tier in [AddTier::DirectUnlock, AddTier::Progress, AddTier::Unrelated] {
        for (a, &cidr) in rest.iter().enumerate() {
            if !picked[a] && add_tier(planner.add_unlock_count[a], planner.add_has_overlap[a]) == tier {
                picked[a] = true;
                ordered.push(cidr);
            }
        }
    }
    ordered
}

type NetCidr = (IpAddr, u8);

fn cidr_in_sorted(nets: &[IpNet], (ip, prefix): NetCidr) -> bool {
    IpNet::new(ip, prefix).is_ok_and(|net| nets.binary_search(&net).is_ok())
}

fn diff_sorted_nets(want: &[IpNet], have: &[IpNet]) -> (Vec<NetCidr>, Vec<NetCidr>) {
    let mut add_cidrs = Vec::new();
    let mut del_cidrs = Vec::new();
    let (mut wi, mut hi) = (0usize, 0usize);
    while wi < want.len() && hi < have.len() {
        match want[wi].cmp(&have[hi]) {
            std::cmp::Ordering::Less => {
                add_cidrs.push((want[wi].addr(), want[wi].prefix_len()));
                wi += 1;
            }
            std::cmp::Ordering::Greater => {
                del_cidrs.push((have[hi].addr(), have[hi].prefix_len()));
                hi += 1;
            }
            std::cmp::Ordering::Equal => {
                wi += 1;
                hi += 1;
            }
        }
    }
    add_cidrs.extend(want[wi..].iter().map(|n| (n.addr(), n.prefix_len())));
    del_cidrs.extend(have[hi..].iter().map(|n| (n.addr(), n.prefix_len())));
    (add_cidrs, del_cidrs)
}

fn push_bounded_net(have: &mut Vec<IpNet>, cap: usize, m: &crate::ipset::Member, cut: &mut bool) {
    if *cut {
        return;
    }
    let (ip, prefix) = elem_cidr(&m.elem);
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    let Ok(net) = IpNet::new(ip, prefix.min(max_prefix)) else {
        return;
    };
    if have.len() >= cap {
        *cut = true;
        return;
    }
    if have.len() == have.capacity() {
        let room = cap.saturating_sub(have.len()).max(1);
        have.reserve_exact((have.capacity() / 8).max(1024).min(room));
    }
    have.push(net);
}

impl<B: Backend> Engine<B> {
    pub fn new(b: Arc<B>, shared: Arc<Shared>, platform: Platform) -> Self {
        Self {
            b,
            shared,
            platform,
            desired: Desired::default(),
            has_rules: false,
            disabled: false,
            last_ok: HashMap::new(),
            counter_last: HashMap::new(),
            redirect_missing: BTreeMap::new(),
            addrs: None,
            dnsfilter_nat: false,
            findings: BTreeMap::new(),
            local_dst: BTreeMap::new(),
            shadowed: BTreeMap::new(),
            static_checked: HashMap::new(),
            pending_swap_restores: HashMap::new(),
            last_nat_check: None,
            set_alarm: HashMap::new(),
            last_emitted: None,
            persisted: None,
            persist_due: false,
            persist_logged: false,
        }
    }

    pub fn disabled(&self) -> bool {
        self.disabled
    }

    pub fn desired(&self) -> &Desired {
        &self.desired
    }

    fn mode_target(&self, iface: &str) -> Option<&'static str> {
        self.desired
            .interfaces
            .iter()
            .find(|(n, _)| n == iface)
            .and_then(|(_, m)| match m {
                FwMode::Enforce => Some(FWD),
                FwMode::Monitor => Some(MON),
                FwMode::Off => None,
            })
    }

    /// Start-up step 1 (edge-firewall.md §5): delete leftover temporary files, read
    /// `rules.json`, create the sets if missing and restore the snapshot into the ones it had
    /// to create, delete the snapshot, then apply the last rules. While `disable` is in force
    /// it creates no set and no rule.
    pub fn startup(&mut self) -> PassReport {
        for tmp in [format!("{RULES_FILE}.tmp"), format!("{SNAP_FILE}.tmp")] {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.b.remove_file(&tmp);
        }
        self.load_rules();
        if !self.disabled {
            let mut created = Vec::new();
            for d in &SETS {
                if let SetCheck::Created = self.check_set(d) {
                    created.push(d.name);
                }
            }
            let timed: Vec<&'static str> = created
                .iter()
                .copied()
                .filter(|n| sets::TIMED.contains(n))
                .collect();
            if !timed.is_empty() {
                match snapshot::restore(&*self.b, &timed) {
                    Ok(r) if r.failed > 0 => tracing::warn!(
                        restored = r.restored,
                        skipped = r.skipped,
                        failed = r.failed,
                        clock_earlier = r.clock_earlier,
                        "snapshot restore finished with unresolved entries"
                    ),
                    Ok(r) if r != snapshot::RestoreReport::default() => tracing::info!(
                        restored = r.restored,
                        skipped = r.skipped,
                        failed = r.failed,
                        clock_earlier = r.clock_earlier,
                        "snapshot restore"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "snapshot restore failed"),
                }
            }
        }
        if let Err(e) = self.b.remove_file(SNAP_FILE) {
            tracing::warn!(error = %e, "cannot delete the snapshot");
        }
        self.pass(Mode::Startup)
    }

    fn load_rules(&mut self) {
        let bytes = match self.b.read_file(RULES_FILE, RULES_MAX) {
            Ok(Some(b)) => b,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, "cannot read rules.json; starting without rules");
                return;
            }
        };
        self.persisted = Some(bytes.clone());
        let file: RulesFile = match serde_json::from_slice(&bytes) {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(error = %e, "rules.json is malformed; starting without rules");
                return;
            }
        };
        self.disabled = file.disabled;
        if let Some(req) = file.apply {
            match Desired::from_request(&req) {
                Ok(d) => {
                    self.desired = d;
                    self.has_rules = true;
                }
                Err(e) => tracing::error!(error = %e, "rules.json holds an invalid apply; ignoring it"),
            }
        }
    }

    fn persist(&mut self) -> Result<(), String> {
        let f = RulesFile {
            version: RulesFile::VERSION,
            disabled: self.disabled,
            apply: self.has_rules.then(|| self.desired.to_request()),
        };
        let bytes = serde_json::to_vec(&f).map_err(|e| e.to_string())?;
        if self.persisted.as_ref() == Some(&bytes) {
            return Ok(());
        }
        self.b
            .write_file(RULES_FILE, &mut |w| w.write_all(&bytes))
            .map_err(|e| e.to_string())?;
        self.persisted = Some(bytes);
        Ok(())
    }

    /// `apply` (edge-firewall.md §4).
    pub fn apply(&mut self, req: &ApplyRequest) -> Result<ApplyResponse, HelperError> {
        let d = Desired::from_request(req).map_err(|message| HelperError {
            code: error_code::INVALID.into(),
            message,
            set_incarnation: None,
        })?;
        Ok(self.apply_desired(d))
    }

    /// Socket requests have already been validated, without retaining their decoded strings.
    fn apply_desired(&mut self, d: Desired) -> ApplyResponse {
        self.desired = d;
        self.has_rules = true;
        self.persist_due = true;
        self.prune();
        let rep = self.pass(Mode::Apply);
        self.response(rep)
    }

    /// `disable`: save the flag, remove the jumps; sets and chains stay.
    pub fn disable(&mut self) -> ApplyResponse {
        self.disabled = true;
        self.persist_due = true;
        // Jumps removed on purpose are not "seen in place" any more: re-adding them at `enable`
        // is not a repair.
        self.last_ok
            .retain(|k, _| !(k.starts_with("jump") || k.starts_with("dns6")));
        self.last_emitted = None;
        let rep = self.pass(Mode::Apply);
        tracing::warn!("firewall disabled: Picket's jumps removed until enable");
        self.response(rep)
    }

    /// `enable`: clear the flag and re-add everything.
    pub fn enable(&mut self) -> ApplyResponse {
        self.disabled = false;
        self.persist_due = true;
        self.last_emitted = None;
        let rep = self.pass(Mode::Enable);
        tracing::info!("firewall enabled");
        self.response(rep)
    }

    fn response(&self, rep: PassReport) -> ApplyResponse {
        ApplyResponse {
            ok: true,
            rules_ok: rep.rules_ok,
            pending: rep.pending,
            conditions: rep.conditions,
        }
    }

    /// Writes `rules.json` if it lags the rules in force; logs a failure once.
    fn persist_if_due(&mut self) {
        if !self.persist_due {
            return;
        }
        match self.persist() {
            Ok(()) => {
                if self.persist_logged {
                    tracing::info!("rules.json written");
                }
                self.persist_due = false;
                self.persist_logged = false;
            }
            Err(e) => {
                if !self.persist_logged {
                    tracing::error!(error = %e, "cannot write rules.json; retrying at every re-assert");
                    self.persist_logged = true;
                }
            }
        }
    }

    /// At SIGTERM: write the snapshot (edge-firewall.md §4 "Persistence").
    pub fn shutdown(&mut self) {
        self.persist_if_due();
        match snapshot::write(&*self.b) {
            Ok(n) => tracing::info!(entries = n, "snapshot written"),
            Err(e) => tracing::error!(error = %e, "cannot write the snapshot"),
        }
    }

    /// Keys of every object the current rules want.
    fn desired_keys(&self) -> HashSet<String> {
        let mut k: HashSet<String> = SETS.iter().map(|d| format!("set:{}", d.name)).collect();
        let dns6 = self.desired.dns6_interfaces();
        for f in Family::BOTH {
            for c in [FWD, MON] {
                k.insert(internal_key(f, &Obj::Chain(c), None));
            }
            for (i, _) in &self.desired.interfaces {
                if let Some(t) = self.mode_target(i) {
                    k.insert(internal_key(f, &Obj::Jump(i.clone()), Some(t)));
                }
            }
        }
        if !dns6.is_empty() {
            k.insert(internal_key(Family::V6, &Obj::Chain(DNS6), None));
            for i in dns6 {
                k.insert(internal_key(Family::V6, &Obj::Dns6(i), None));
            }
        }
        k
    }

    fn prune(&mut self) {
        let keep = self.desired_keys();
        self.last_ok.retain(|k, _| keep.contains(k));
    }

    fn create_set_raw(&self, d: &SetDef) -> SetCheck {
        match self.b.ipset_create(&d.spec()) {
            Ok(()) => SetCheck::Created,
            Err(e) => SetCheck::Failed(e.reason()),
        }
    }

    fn create_set(&self, d: &SetDef) -> SetCheck {
        let _guard = d.timed().then(|| self.shared.begin_set_replacement(d.name));
        self.create_set_raw(d)
    }

    fn check_set(&mut self, d: &SetDef) -> SetCheck {
        match self.b.ipset_header(d.name) {
            Ok(Some(h)) if compatible(&h, d) => SetCheck::Ok(h),
            Ok(Some(h)) => {
                // Ours by name but created differently (an older helper, or by hand). It can be
                // replaced only while no rule references it.
                if h.references == Some(0) {
                    let _guard = d.timed().then(|| self.shared.begin_set_replacement(d.name));
                    if let Err(e) = self.b.ipset_destroy(d.name) {
                        return SetCheck::Failed(format!("incompatible:{}", e.reason()));
                    }
                    self.create_set_raw(d)
                } else {
                    SetCheck::Failed("incompatible".into())
                }
            }
            Ok(None) => self.create_set(d),
            Err(e) => SetCheck::Failed(e.reason()),
        }
    }

    fn alarm(&mut self, name: &'static str, entries: u64, max: u64) {
        if max == 0 {
            return;
        }
        let was = self.set_alarm.get(name).copied().unwrap_or(false);
        if entries * 5 >= max * 4 && !was {
            // 80 % (edge-firewall.md §2): the edge reports fw_set_full.
            self.set_alarm.insert(name, true);
            tracing::warn!(set = name, entries, max, "set at 80 % of maxelem");
            self.shared.publish_set_full(name);
        } else if entries * 4 < max * 3 && was {
            self.set_alarm.insert(name, false);
        }
    }

    fn read(&self, f: Family, t: TableName) -> Result<Table, String> {
        let text = self.b.save(f, t).map_err(|e| e.code().to_string())?;
        Table::parse(&text).map_err(|e| e.to_string())
    }

    fn account_counters(&mut self, f: Family, t: &Table) {
        let mut add = [0u64; 2];
        for (i, chain) in [FWD, MON].into_iter().enumerate() {
            if let Some(p) = plan::final_return_packets(t, f, chain) {
                let growth = match self.counter_last.insert((f, chain), p) {
                    Some(last) if p >= last => p - last,
                    // The rule was re-added: it counts from zero.
                    Some(_) => p,
                    // First sight after the helper started: the baseline.
                    None => 0,
                };
                add[i] = growth;
            }
        }
        if add != [0, 0] {
            self.shared
                .counters
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .add(add[0], add[1]);
        }
    }

    /// Makes the static and exempt sets hold exactly the wanted members. A set whose members
    /// were compared and left equal within [`STATIC_FULL_CHECK`] is skipped while its entry count
    /// still matches; the count alone never stands in for a comparison that hasn't succeeded
    /// (#175: members replaced one for one keep the count). `force` compares every set.
    ///
    /// Sets that failed [`Self::check_set`] (e.g. a referenced incompatible set) or hold more
    /// than [`STATIC_MAX`] members are left untouched and reported truthfully without allocating
    /// unbounded listing/planner buffers or removing unrelated coverage.
    fn sync_static(
        &mut self,
        fills: &HashMap<&'static str, u64>,
        now: Duration,
        force: bool,
        pending: &mut Vec<String>,
    ) {
        let mut budget = StaticPassBudget::default();
        for set in [sets::STATIC4, sets::STATIC6, sets::EXEMPT4, sets::EXEMPT6] {
            self.sync_one_static_set(set, fills, now, force, pending, &mut budget);
        }
    }

    fn prune_pending_swap_restores(&mut self, set: &'static str, have: &[IpNet]) {
        let want = self.desired.members(set);
        let Some(entries) = self.pending_swap_restores.get_mut(set) else {
            return;
        };
        entries.retain_mut(|r| {
            if cidr_in_sorted(want, r.old) || cidr_in_sorted(have, r.old) {
                return false;
            }
            r.replacements
                .retain(|&c| cidr_in_sorted(want, c) && !cidr_in_sorted(have, c));
            !r.replacements.is_empty()
        });
        if entries.is_empty() {
            self.pending_swap_restores.remove(set);
        }
    }

    fn try_restore_pending_old(
        &self,
        set: &'static str,
        old: NetCidr,
        spare_slots: Option<&mut usize>,
        error: &mut Option<String>,
        transport_failed: Option<&mut bool>,
    ) -> bool {
        let op = SetOp {
            set,
            elem: Elem::net(old.0, old.1),
            timeout: None,
        };
        match self.b.ipset_add_ctl(&[op]).pop() {
            Some(Ok(())) => {
                if let Some(slots) = spare_slots {
                    *slots = slots.saturating_sub(1);
                }
                true
            }
            Some(Err(e)) => {
                if let Some(tf) = transport_failed {
                    *tf |= e.is_transport();
                }
                *error = Some(format!("swap_restore:{}", e.reason()));
                false
            }
            None => {
                if let Some(tf) = transport_failed {
                    *tf = true;
                }
                *error = Some("swap_restore:short_batch".into());
                false
            }
        }
    }

    fn attempt_pre_swap_replacement(
        &self,
        set: &'static str,
        replacement: NetCidr,
        add_cidrs: &mut Vec<NetCidr>,
        spare_slots: &mut usize,
        pre: &mut PreSwapSettle,
    ) -> PreReplaceOutcome {
        if pre.transport_failed {
            add_cidrs.retain(|c| *c != replacement);
            pre.blocked_adds.push(replacement);
            return PreReplaceOutcome::Transport;
        }
        let op = SetOp {
            set,
            elem: Elem::net(replacement.0, replacement.1),
            timeout: None,
        };
        match self.b.ipset_add_ctl(&[op]).pop() {
            Some(Ok(())) => {
                add_cidrs.retain(|c| *c != replacement);
                *spare_slots = spare_slots.saturating_sub(1);
                PreReplaceOutcome::Installed
            }
            Some(Err(e)) if e.is_set_full() => {
                *spare_slots = 0;
                PreReplaceOutcome::Full
            }
            Some(Err(e)) if !e.is_transport() => {
                add_cidrs.retain(|c| *c != replacement);
                pre.blocked_adds.push(replacement);
                pre.definitive_rejected_adds.insert(replacement);
                pre.error.get_or_insert_with(|| e.reason());
                PreReplaceOutcome::DefinitiveRejected
            }
            Some(Err(e)) => {
                add_cidrs.retain(|c| *c != replacement);
                pre.blocked_adds.push(replacement);
                pre.transport_failed = true;
                pre.error.get_or_insert_with(|| e.reason());
                PreReplaceOutcome::Transport
            }
            None => {
                add_cidrs.retain(|c| *c != replacement);
                pre.blocked_adds.push(replacement);
                pre.transport_failed = true;
                pre.error.get_or_insert_with(|| "short_batch".into());
                PreReplaceOutcome::Transport
            }
        }
    }

    fn pre_settle_one_restore(
        &self,
        set: &'static str,
        r: PendingSwapRestore,
        add_cidrs: &mut Vec<NetCidr>,
        spare_slots: &mut usize,
        attempted: &mut HashMap<NetCidr, PreReplaceOutcome>,
        pre: &mut PreSwapSettle,
    ) {
        let mut remaining = Vec::with_capacity(r.replacements.len());
        let mut any_definitive_rejected = false;
        for (idx, &replacement) in r.replacements.iter().enumerate() {
            let outcome = match attempted.get(&replacement).copied() {
                Some(prev) => prev,
                None => {
                    let res =
                        self.attempt_pre_swap_replacement(set, replacement, add_cidrs, spare_slots, pre);
                    attempted.insert(replacement, res);
                    res
                }
            };
            match outcome {
                PreReplaceOutcome::Installed => {}
                PreReplaceOutcome::DefinitiveRejected => {
                    any_definitive_rejected = true;
                    remaining.extend_from_slice(&r.replacements[idx..]);
                    break;
                }
                PreReplaceOutcome::Full | PreReplaceOutcome::Transport => {
                    remaining.push(replacement);
                }
            }
        }
        if any_definitive_rejected {
            let restored = !pre.transport_failed
                && self.try_restore_pending_old(
                    set,
                    r.old,
                    Some(spare_slots),
                    &mut pre.error,
                    Some(&mut pre.transport_failed),
                );
            if !restored {
                pre.still_pending.push(PendingSwapRestore {
                    old: r.old,
                    replacements: remaining,
                });
            }
        } else if !remaining.is_empty() {
            pre.still_pending.push(PendingSwapRestore {
                old: r.old,
                replacements: remaining,
            });
        }
    }

    /// Prioritizes retained swap-restore replacements and immediate rollbacks BEFORE ordinary
    /// additions can consume freed capacity; distinguishes confirmed rejections (which restore the
    /// old CIDR immediately) from unknown transport/timeout outcomes (which stay retained until
    /// the next pass's fresh listing verifies kernel state).
    fn pre_settle_pending_swap_restores(
        &mut self,
        set: &'static str,
        add_cidrs: &mut Vec<NetCidr>,
        spare_slots: &mut usize,
    ) -> PreSwapSettle {
        let mut pre = PreSwapSettle::default();
        let Some(existing) = self.pending_swap_restores.remove(set) else {
            return pre;
        };
        let mut attempted: HashMap<NetCidr, PreReplaceOutcome> = HashMap::new();
        for r in existing {
            self.pre_settle_one_restore(set, r, add_cidrs, spare_slots, &mut attempted, &mut pre);
        }
        pre
    }

    fn settle_one_pending_restore(
        &self,
        set: &'static str,
        mut r: PendingSwapRestore,
        unresolved: &HashSet<NetCidr>,
        pre: &PreSwapSettle,
        outcome: &StaticUpdateOutcome,
        error: &mut Option<String>,
    ) -> Option<PendingSwapRestore> {
        r.replacements.retain(|c| unresolved.contains(c));
        if r.replacements.is_empty() {
            return None;
        }
        let definitively_rejected = r.replacements.iter().any(|c| {
            outcome.definitive_rejected_adds.contains(c) || pre.definitive_rejected_adds.contains(c)
        });
        let can_restore = definitively_rejected
            && !pre.transport_failed
            && !outcome.transport_failed
            && !outcome.restore_attempted_olds.contains(&r.old);
        if can_restore && self.try_restore_pending_old(set, r.old, None, error, None) {
            return None;
        }
        Some(r)
    }

    fn settle_pending_swap_restores(
        &mut self,
        set: &'static str,
        pre: PreSwapSettle,
        outcome: &StaticUpdateOutcome,
        error: &mut Option<String>,
    ) {
        if pre.still_pending.is_empty() && outcome.failed_restores.is_empty() {
            return;
        }
        let unresolved: HashSet<NetCidr> = pre
            .blocked_adds
            .iter()
            .copied()
            .chain(outcome.blocked_adds.iter().copied())
            .chain(outcome.definitive_rejected_adds.iter().copied())
            .chain(outcome.pending_adds.iter().copied())
            .collect();
        let cap = STATIC_MAX as usize;
        let mut retained: Vec<PendingSwapRestore> = Vec::new();
        let mut seen_old: HashSet<NetCidr> = HashSet::new();
        for r in pre
            .still_pending
            .iter()
            .cloned()
            .chain(outcome.failed_restores.iter().cloned())
        {
            if retained.len() >= cap || seen_old.contains(&r.old) {
                continue;
            }
            if let Some(keep) = self.settle_one_pending_restore(set, r, &unresolved, &pre, outcome, error) {
                seen_old.insert(keep.old);
                retained.push(keep);
            }
        }
        if !retained.is_empty() {
            error.get_or_insert_with(|| "swap_restore:pending".into());
            self.pending_swap_restores.insert(set, retained);
        }
    }

    fn sync_one_static_set(
        &mut self,
        set: &'static str,
        fills: &HashMap<&'static str, u64>,
        now: Duration,
        force: bool,
        pending: &mut Vec<String>,
        budget: &mut StaticPassBudget,
    ) {
        let cap = STATIC_MAX as usize;
        let Some(&fill) = fills.get(set) else {
            // `check_set` already reported this set pending (e.g. referenced incompatible set);
            // avoid listing/mutating it or allocating buffers for an oversized foreign set.
            self.static_checked.remove(set);
            return;
        };
        let want_len = self.desired.members(set).len();
        let has_pending_restores = self.pending_swap_restores.get(set).is_some_and(|v| !v.is_empty());
        let checked = self
            .static_checked
            .get(set)
            .is_some_and(|t| now.saturating_sub(*t) < STATIC_FULL_CHECK);
        if !force && checked && fill == want_len as u64 && !has_pending_restores {
            return;
        }
        // Unchecked until this comparison succeeds: a failure below is retried at the next
        // pass (2 s), not at the next full check.
        self.static_checked.remove(set);
        if fill > u64::from(STATIC_MAX) {
            pending.push(format!("entries:{set}:too_many"));
            return;
        }
        let reserve = usize::try_from(fill).unwrap_or(cap).min(cap);
        let mut have: Vec<IpNet> = Vec::with_capacity(reserve);
        let mut cut = false;
        let header = match self.b.ipset_list(set, &mut |m| {
            push_bounded_net(&mut have, cap, &m, &mut cut);
        }) {
            Ok(h) => h,
            Err(e) => {
                pending.push(format!("entries:{set}:{}", e.reason()));
                return;
            }
        };
        if header.undecoded > 0 {
            // Refuse to diff, delete, or cache against a partially decoded listing so unreadable
            // kernel members cannot remain silently behind `rules_ok`.
            drop(have);
            pending.push(format!("entries:{set}:undecoded"));
            return;
        }
        if cut {
            // Refuse to diff or delete against a truncated listing so unrelated coverage is
            // never removed; report bounded overflow truthfully.
            drop(have);
            pending.push(format!("entries:{set}:too_many"));
            return;
        }
        have.sort_unstable();
        have.dedup();
        self.prune_pending_swap_restores(set, &have);
        let mut spare_slots = cap.saturating_sub(have.len());
        let (mut add_cidrs, del_cidrs) = diff_sorted_nets(self.desired.members(set), &have);
        drop(have);
        let pre = self.pre_settle_pending_swap_restores(set, &mut add_cidrs, &mut spare_slots);
        let outcome = self.update_static_members(set, add_cidrs, del_cidrs, spare_slots, &pre, budget);
        let mut error = pre.error.clone().or_else(|| outcome.error.clone());
        self.settle_pending_swap_restores(set, pre, &outcome, &mut error);
        if let Some(r) = error {
            pending.push(format!("entries:{set}:{r}"));
        } else {
            self.static_checked.insert(set, now);
        }
    }

    /// Add before deleting to keep coverage continuous. Uses [`StaticSyncPlanner`] to track CIDR
    /// overlap dependencies incrementally in `O((N + M) log(N + M))`, run disjoint revocations
    /// first, refill verified `set_full`-eligible additions immediately upon freed capacity
    /// (preferring replacements that unlock overlapping old members over unrelated additions),
    /// unlock newly safe deletions after every single swap at any scale, and fall back to an
    /// unavoidable single swap only when genuinely full with no disjoint deletions left.
    fn update_static_members(
        &self,
        set: &'static str,
        add_cidrs: Vec<(IpAddr, u8)>,
        del_cidrs: Vec<(IpAddr, u8)>,
        spare_slots: usize,
        pre: &PreSwapSettle,
        budget: &mut StaticPassBudget,
    ) -> StaticUpdateOutcome {
        let pre_blocked: HashSet<NetCidr> = pre.blocked_adds.iter().copied().collect();
        let reserved_slots = pre.still_pending.len();
        let rollback_reserved = pre
            .still_pending
            .iter()
            .filter(|r| r.replacements.iter().any(|c| pre_blocked.contains(c)))
            .count();
        let priority: HashSet<NetCidr> = pre
            .still_pending
            .iter()
            .filter(|r| !r.replacements.iter().any(|c| pre_blocked.contains(c)))
            .flat_map(|r| r.replacements.iter().copied())
            .collect();
        let ordered = order_initial_static_adds(
            set,
            add_cidrs,
            &del_cidrs,
            spare_slots.saturating_sub(reserved_slots),
            &priority,
        );
        let (initial_adds, deferred_adds) = split_reserved_non_priority_adds(
            ordered,
            &priority,
            spare_slots,
            reserved_slots,
            rollback_reserved,
        );
        let mut st = self.run_initial_static_adds(set, &initial_adds, pre, budget);
        drop(initial_adds);
        st.refill_adds.extend(deferred_adds);

        let pending_adds = if del_cidrs.is_empty() {
            std::mem::take(&mut st.refill_adds)
        } else {
            let mut planner = StaticSyncPlanner::build(
                set,
                std::mem::take(&mut st.refill_adds),
                del_cidrs,
                &st.blocked_adds,
            );
            planner.configure_restore_reservations(&pre.still_pending, &st.blocked_set);
            self.run_static_dels_and_refill(&mut planner, &mut st);
            planner.adds.into_iter().flatten().collect()
        };
        let error = if !pending_adds.is_empty() {
            st.failed
                .or(st.refill_transport_error)
                .or(st.capacity_error)
                .or_else(|| Some("deferred_adds".into()))
        } else {
            st.failed
        };
        StaticUpdateOutcome {
            error,
            blocked_adds: st.blocked_adds,
            definitive_rejected_adds: st.definitive_rejected_adds,
            restore_attempted_olds: st.restore_attempted_olds,
            transport_failed: st.transport_failed,
            pending_adds,
            failed_restores: st.failed_swap_restores,
        }
    }

    fn run_initial_static_adds<'a>(
        &self,
        set: &'static str,
        add_cidrs: &[(IpAddr, u8)],
        pre: &PreSwapSettle,
        budget: &'a mut StaticPassBudget,
    ) -> StaticSyncState<'a> {
        let mut st = StaticSyncState {
            refill_adds: Vec::new(),
            blocked_set: pre.blocked_adds.iter().copied().collect(),
            blocked_adds: pre.blocked_adds.clone(),
            definitive_rejected_adds: HashSet::new(),
            restore_attempted_olds: HashSet::new(),
            failed_swap_restores: Vec::new(),
            failed: None,
            capacity_error: None,
            refill_transport_error: None,
            transport_failed: pre.transport_failed,
            refill_transport_failures: 0,
            refill_transport_exhausted: false,
            refill_submissions: 0,
            max_refill_submissions: 0,
            budget,
        };
        if add_cidrs.is_empty() {
            return st;
        }
        let ops: Vec<SetOp> = add_cidrs
            .iter()
            .map(|&(ip, prefix)| SetOp {
                set,
                elem: Elem::net(ip, prefix),
                timeout: None,
            })
            .collect();
        let mut results = self.b.ipset_add_ctl(&ops).into_iter();
        drop(ops);
        for &cidr in add_cidrs {
            match results.next() {
                Some(Ok(())) => {}
                Some(Err(e)) if e.is_set_full() => {
                    st.capacity_error = Some(e.reason());
                    st.refill_adds.push(cidr);
                }
                Some(Err(e)) => {
                    if e.is_transport() {
                        st.transport_failed = true;
                    } else {
                        st.definitive_rejected_adds.insert(cidr);
                    }
                    st.failed.get_or_insert_with(|| e.reason());
                    st.push_blocked(cidr);
                }
                None => {
                    st.transport_failed = true;
                    st.failed.get_or_insert_with(|| "short_batch".into());
                    st.push_blocked(cidr);
                }
            }
        }
        st
    }

    /// Runs static/exempt deletions preferring disjoint revocations first, refilling verified
    /// `set_full`-eligible additions immediately upon freed capacity (preferring unlocking
    /// replacements), and falling back to an unavoidable single swap only when full with no
    /// disjoint deletions left.
    fn run_static_dels_and_refill(&self, planner: &mut StaticSyncPlanner, st: &mut StaticSyncState<'_>) {
        st.max_refill_submissions = planner
            .pending_adds_len()
            .saturating_mul(MAX_STATIC_DEL_RETRIES + 1)
            .max(MAX_STATIC_DEL_RETRIES + 1);
        let mut available_slots = 0usize;
        let mut del_retries = 0usize;

        loop {
            if planner.has_ready_dels() {
                if !self.run_disjoint_del_step(planner, st, &mut available_slots, &mut del_retries) {
                    break;
                }
                continue;
            }
            if !planner.has_overlapping_dels() {
                break;
            }
            if !self.run_single_swap_step(planner, st, &mut available_slots) {
                break;
            }
        }
    }

    fn run_disjoint_del_step(
        &self,
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        available_slots: &mut usize,
        del_retries: &mut usize,
    ) -> bool {
        if st.del_retries_exhausted() {
            if *available_slots > 0 && planner.has_pending_adds() {
                self.refill_static_adds(planner, st, available_slots, None);
            }
            st.failed.get_or_insert_with(|| {
                st.budget
                    .last_del_error
                    .clone()
                    .unwrap_or_else(|| "del_retry_budget_exhausted".into())
            });
            return false;
        }
        let t0 = self.b.mono();
        let (round_freed, resolved, unresolved_transport) = self.run_ready_del_round(planner, &mut st.failed);
        let elapsed = self.b.mono().saturating_sub(t0);
        *available_slots += round_freed;

        let all_dels_empty = planner.all_dels_empty();
        if (round_freed > 0 || all_dels_empty) && *available_slots > 0 && planner.has_pending_adds() {
            self.refill_static_adds(planner, st, available_slots, None);
        }
        let Some(reason) = unresolved_transport else {
            // A successful refill can make more deletions eligible for their first attempt.
            *del_retries = 0;
            return true;
        };
        st.note_del_transport_failure(elapsed, Some(&reason));
        if should_stop_static_retry(*del_retries, resolved, st.transport_failed) || st.del_retries_exhausted()
        {
            st.failed.get_or_insert(reason);
            return false;
        }
        *del_retries += 1;
        true
    }

    fn restore_swapped_del(
        &self,
        deleted_op: SetOp,
        replacements: Vec<NetCidr>,
        st: &mut StaticSyncState<'_>,
        available_slots: &mut usize,
    ) {
        let old = elem_cidr(&deleted_op.elem);
        st.restore_attempted_olds.insert(old);
        match self.b.ipset_add_ctl(&[deleted_op]).pop() {
            Some(Ok(())) => {
                *available_slots = available_slots.saturating_sub(1);
            }
            Some(Err(e)) => {
                st.transport_failed |= e.is_transport();
                st.failed = Some(format!("swap_restore:{}", e.reason()));
                Self::record_pending_swap_restore(st, old, replacements);
            }
            None => {
                st.transport_failed = true;
                st.failed = Some("swap_restore:short_batch".into());
                Self::record_pending_swap_restore(st, old, replacements);
            }
        }
    }

    fn record_pending_swap_restore(st: &mut StaticSyncState<'_>, old: NetCidr, replacements: Vec<NetCidr>) {
        if !replacements.is_empty() {
            st.failed_swap_restores
                .push(PendingSwapRestore { old, replacements });
        }
    }

    fn finish_partial_swap(
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        old: NetCidr,
        mut covered: Vec<NetCidr>,
        installed: Option<NetCidr>,
    ) {
        st.refill_transport_error = None;
        if let Some(cidr) = installed {
            covered.retain(|c| *c != cidr);
        }
        if !covered.is_empty() {
            planner.add_restore_reservation(&covered, &st.blocked_set);
            Self::record_pending_swap_restore(st, old, covered);
        }
    }

    fn swap_retry_stopped(
        planner: &StaticSyncPlanner,
        st: &StaticSyncState<'_>,
        available_slots: usize,
    ) -> bool {
        st.refill_transport_exhausted
            || st.refill_submissions >= st.max_refill_submissions
            || available_slots == 0
            || !planner.has_pending_adds()
    }

    fn retry_swap_replacement_add(
        &self,
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        preferred_add: Option<usize>,
        deleted_op: SetOp,
        covered: Vec<NetCidr>,
        available_slots: &mut usize,
    ) -> bool {
        let old = elem_cidr(&deleted_op.elem);
        let mut swap_failures = 0usize;
        loop {
            let budget_left = st.max_refill_submissions.saturating_sub(st.refill_submissions);
            let (ids, ops) = planner.take_next_refill_batch(1, preferred_add, false, budget_left);
            if ops.is_empty() {
                Self::record_pending_swap_restore(st, old, covered);
                return false;
            }
            let attempted = ids.first().and_then(|&a| planner.adds[a]);
            let outcome = self.run_static_refill_round(planner, st, ids, &ops, available_slots);
            if outcome.hit_full {
                *available_slots = 0;
            }
            if let Some(reason) = outcome.transport_error {
                Self::record_refill_transport_error(st, reason, outcome.resolved, swap_failures);
                swap_failures += 1;
                if Self::swap_retry_stopped(planner, st, *available_slots) {
                    Self::record_pending_swap_restore(st, old, covered);
                    return false;
                }
                continue;
            }
            if outcome.definitive_rejected {
                if *available_slots > 0 {
                    self.restore_swapped_del(deleted_op, covered, st, available_slots);
                } else {
                    Self::record_pending_swap_restore(st, old, covered);
                }
                return false;
            }
            if outcome.installed > 0 {
                Self::finish_partial_swap(planner, st, old, covered, attempted);
                return true;
            }
            Self::record_pending_swap_restore(st, old, covered);
            return false;
        }
    }

    /// Performs at most one unavoidable overlapping deletion + immediate single replacement refill
    /// when the set is genuinely full (`available_slots == 0`) with no disjoint deletions left;
    /// prefers candidates whose first refill unlocks the most additional deletions, retries a
    /// transient transport error on that replacement within the pass's refill budget, retains
    /// swap recovery on unknown delete outcomes or partial multi-replacement splits, and restores
    /// the deleted CIDR immediately on definitive kernel rejection.
    fn run_single_swap_step(
        &self,
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        available_slots: &mut usize,
    ) -> bool {
        if *available_slots > 0
            || !planner.has_pending_adds()
            || st.refill_transport_error.is_some()
            || st.refill_transport_exhausted
            || st.refill_submissions >= st.max_refill_submissions
            || st.capacity_error.is_none()
            || st.del_retries_exhausted()
        {
            return false;
        }
        let Some((target_d, target_op, preferred_add)) = planner.best_swap_del() else {
            return false;
        };
        let old = elem_cidr(&target_op.elem);
        let covered = planner.overlapping_add_cidrs_for_del(target_d);
        let deleted_op = target_op;
        let mut single = vec![target_op];
        let freed = self.delete_single_with_retry(&mut single, st);
        if freed == 0 {
            if single.is_empty() {
                planner.on_del_resolved(target_d);
                return true;
            }
            Self::record_pending_swap_restore(st, old, covered);
            return false;
        }
        planner.on_del_resolved(target_d);
        *available_slots += freed;
        self.retry_swap_replacement_add(planner, st, preferred_add, deleted_op, covered, available_slots)
    }

    fn delete_single_with_retry(&self, single: &mut Vec<SetOp>, st: &mut StaticSyncState<'_>) -> usize {
        let mut retries = 0usize;
        while !single.is_empty() {
            let t0 = self.b.mono();
            let (freed, resolved, unresolved_transport) = self.run_static_del_round(single, &mut st.failed);
            let elapsed = self.b.mono().saturating_sub(t0);
            if freed > 0 || single.is_empty() {
                return freed;
            }
            st.note_del_transport_failure(elapsed, unresolved_transport.as_deref());
            if should_stop_static_retry(retries, resolved, st.transport_failed) || st.del_retries_exhausted()
            {
                if let Some(reason) = unresolved_transport {
                    st.failed.get_or_insert(reason);
                }
                return 0;
            }
            retries += 1;
        }
        0
    }

    fn run_ready_del_round(
        &self,
        planner: &mut StaticSyncPlanner,
        failed: &mut Option<String>,
    ) -> (usize, usize, Option<String>) {
        let (ids, ops) = planner.collect_ready_dels();
        let mut results = self.b.ipset_del_ctl(&ops).into_iter();
        let mut round_freed = 0usize;
        let mut resolved = 0usize;
        let mut unresolved_transport: Option<String> = None;
        for d in ids {
            match results.next() {
                Some(Ok(())) => {
                    planner.on_del_resolved(d);
                    round_freed += 1;
                    resolved += 1;
                }
                Some(Err(e)) if !e.is_transport() => {
                    failed.get_or_insert_with(|| e.reason());
                    planner.on_del_resolved(d);
                    resolved += 1;
                }
                Some(Err(e)) => {
                    unresolved_transport.get_or_insert_with(|| e.reason());
                }
                None => {
                    unresolved_transport.get_or_insert_with(|| "short_batch".into());
                }
            }
        }
        (round_freed, resolved, unresolved_transport)
    }

    fn run_static_del_round(
        &self,
        dels: &mut Vec<SetOp>,
        failed: &mut Option<String>,
    ) -> (usize, usize, Option<String>) {
        let mut results = self.b.ipset_del_ctl(dels).into_iter();
        let mut round_freed = 0usize;
        let mut resolved = 0usize;
        let mut unresolved_transport: Option<String> = None;
        dels.retain(|_| match results.next() {
            Some(Ok(())) => {
                round_freed += 1;
                resolved += 1;
                false
            }
            Some(Err(e)) if !e.is_transport() => {
                failed.get_or_insert_with(|| e.reason());
                resolved += 1;
                false
            }
            Some(Err(e)) => {
                unresolved_transport.get_or_insert_with(|| e.reason());
                true
            }
            None => {
                unresolved_transport.get_or_insert_with(|| "short_batch".into());
                true
            }
        });
        (round_freed, resolved, unresolved_transport)
    }

    fn run_static_refill_round(
        &self,
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        ids: Vec<usize>,
        ops: &[SetOp],
        available_slots: &mut usize,
    ) -> RefillRoundOutcome {
        st.refill_submissions = st.refill_submissions.saturating_add(ops.len());
        let mut results = self.b.ipset_add_ctl(ops).into_iter();
        let mut outcome = RefillRoundOutcome {
            resolved: 0,
            installed: 0,
            definitive_rejected: false,
            hit_full: false,
            transport_error: None,
        };
        for a in ids {
            match results.next() {
                Some(Ok(())) => {
                    planner.on_add_installed(a);
                    *available_slots = available_slots.saturating_sub(1);
                    outcome.resolved += 1;
                    outcome.installed += 1;
                }
                Some(Err(e)) if e.is_set_full() => {
                    // Entry remains pending in `planner`; do not count `set_full` as resolved
                    // progress for transport retry accounting.
                    st.capacity_error = Some(e.reason());
                    outcome.hit_full = true;
                }
                Some(Err(e)) if !e.is_transport() => {
                    if let Some(cidr) = planner.adds[a] {
                        st.push_blocked(cidr);
                        st.definitive_rejected_adds.insert(cidr);
                    }
                    st.failed.get_or_insert_with(|| e.reason());
                    planner.on_add_blocked(a);
                    outcome.resolved += 1;
                    outcome.definitive_rejected = true;
                }
                Some(Err(e)) => {
                    outcome.transport_error.get_or_insert_with(|| e.reason());
                }
                None => {
                    outcome
                        .transport_error
                        .get_or_insert_with(|| "short_batch".into());
                }
            }
        }
        outcome
    }

    fn record_refill_transport_error(
        st: &mut StaticSyncState<'_>,
        reason: String,
        resolved: usize,
        local_failures: usize,
    ) -> bool {
        st.refill_transport_error = Some(reason);
        let stop = should_stop_static_retry(local_failures, resolved, st.transport_failed);
        st.refill_transport_failures += 1;
        if stop || st.refill_transport_failures > MAX_STATIC_DEL_RETRIES {
            st.refill_transport_exhausted = true;
        }
        st.refill_transport_exhausted
    }

    fn run_refill_step(
        &self,
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        available_slots: &mut usize,
        preferred_add: &mut Option<usize>,
    ) -> bool {
        if st.refill_transport_exhausted || st.refill_submissions >= st.max_refill_submissions {
            return false;
        }
        let dels_empty = planner.all_dels_empty();
        let pref = preferred_add.take();
        let used_priority = pref.is_none() && !planner.priority_adds.is_empty();
        let budget_left = st.max_refill_submissions.saturating_sub(st.refill_submissions);
        let (ids, ops) = planner.take_next_refill_batch(*available_slots, pref, dels_empty, budget_left);
        if ops.is_empty() {
            return false;
        }
        let outcome = self.run_static_refill_round(planner, st, ids, &ops, available_slots);
        if outcome.hit_full {
            *available_slots = 0;
        }
        if let Some(reason) = outcome.transport_error {
            // Account for simultaneous `hit_full` and transport failure before returning so
            // neither the ambiguous transport error nor the persistent retry budget is dropped.
            let exhausted = Self::record_refill_transport_error(
                st,
                reason,
                outcome.resolved,
                st.refill_transport_failures,
            );
            return !outcome.hit_full && !exhausted && dels_empty;
        }
        if outcome.hit_full {
            return false;
        }
        if !planner.has_pending_adds() {
            st.refill_transport_error = None;
        }
        !(dels_empty && pref.is_none() && !used_priority)
    }

    fn refill_static_adds(
        &self,
        planner: &mut StaticSyncPlanner,
        st: &mut StaticSyncState<'_>,
        available_slots: &mut usize,
        mut preferred_add: Option<usize>,
    ) {
        while *available_slots > 0 && planner.has_pending_adds() {
            if !self.run_refill_step(planner, st, available_slots, &mut preferred_add) {
                return;
            }
        }
    }

    fn check_nat(&mut self, now: Duration, force: bool, pending: &mut Vec<String>) {
        let redirect = self.desired.redirect.clone();
        if !force
            && redirect.is_none()
            && self
                .last_nat_check
                .is_some_and(|t| now.saturating_sub(t) < NAT_CHECK)
        {
            return;
        }
        self.last_nat_check = Some(now);
        let mut tables = Vec::with_capacity(2);
        let mut dnsfilter = false;
        for f in Family::BOTH {
            match self.read(f, TableName::Nat) {
                Ok(t) => {
                    dnsfilter |= layout::dnsfilter_active(&t);
                    tables.push((f, t));
                }
                Err(code) => pending.push(format!("nat{}:{code}", f.digit())),
            }
        }
        self.dnsfilter_nat = dnsfilter;
        let Some(r) = redirect else {
            self.redirect_missing.clear();
            return;
        };
        let age = |a: &Option<(Duration, Vec<IfAddr>)>| a.as_ref().map(|(t, _)| now.saturating_sub(*t));
        let read_now =
            (force || age(&self.addrs).is_none_or(|a| a >= ADDR_TTL)) && self.read_addrs(now, pending);
        let mut missing = self.redirect_check(&tables, &r);
        if !read_now
            && missing.values().any(|m| *m)
            && age(&self.addrs).is_some_and(|a| a >= ADDR_RETRY)
            && self.read_addrs(now, pending)
        {
            missing = self.redirect_check(&tables, &r);
        }
        for f in Family::BOTH {
            if f == Family::V6 && !r.ipv6 {
                self.redirect_missing.remove(&f);
                continue;
            }
            match missing.get(&f) {
                Some(m) => {
                    self.redirect_missing.insert(f, *m);
                }
                // Never checked successfully: missing until proven present. A failed read keeps
                // the last result rather than flapping.
                None => {
                    self.redirect_missing.entry(f).or_insert(true);
                }
            }
        }
    }

    fn read_addrs(&mut self, now: Duration, pending: &mut Vec<String>) -> bool {
        match self.b.addresses() {
            Ok(a) => {
                self.addrs = Some((now, a));
                true
            }
            Err(e) => {
                pending.push(format!("addresses:{}", e.code()));
                false
            }
        }
    }

    /// Per family checked: whether the redirect is missing, by the cached addresses.
    fn redirect_check(&self, tables: &[(Family, Table)], r: &RedirectCheck) -> BTreeMap<Family, bool> {
        let Some((_, addrs)) = &self.addrs else {
            return BTreeMap::new();
        };
        tables
            .iter()
            .filter(|(f, _)| *f == Family::V4 || r.ipv6)
            .map(|(f, t)| (*f, !redirect_present(t, *f, &r.interfaces, r.port, addrs)))
            .collect()
    }

    fn conditions(&self, dnsfilter_filter: bool) -> Conditions {
        let mut c = Conditions {
            redirect_missing: self
                .redirect_missing
                .iter()
                .filter(|(_, m)| **m)
                .map(|(f, _)| f.label().to_string())
                .collect(),
            helper_disabled: self.disabled,
            ..Default::default()
        };
        if dnsfilter_filter || self.dnsfilter_nat {
            c.unifi_conflict.push("dnsfilter".into());
        }
        if self.shadowed.values().any(|s| *s) {
            c.unifi_conflict.push("shadowed_rules".into());
        }
        let mut unknown = BTreeSet::new();
        let mut found: BTreeMap<String, Found> = BTreeMap::new();
        for fs in self.findings.values() {
            for f in fs {
                if f.layout_unknown() {
                    unknown.insert(f.iface.clone());
                }
                if let Some(x) = f.found() {
                    let e = found.entry(f.iface.clone()).or_insert(x);
                    *e = (*e).min(x);
                }
            }
        }
        c.fw_layout_unknown = unknown.into_iter().collect();
        c.fw_catch_all = found
            .into_iter()
            .map(|(interface, f)| CatchAllFinding {
                interface,
                found: f.as_str().into(),
            })
            .collect();
        c.local_dst = self.local_dst.values().flatten().cloned().collect();
        c
    }

    /// The local destinations of each `enforce` interface of family `f` that has a place for its
    /// jump on UniFi ([`layout::unifi_local_set`]). Each set is read once per pass.
    fn local_dst(&self, f: Family, findings: &[IfFinding]) -> Vec<LocalDst> {
        let mut read: HashMap<&str, Result<Vec<String>, String>> = HashMap::new();
        let mut out = Vec::new();
        for x in findings {
            let Some(found) = &x.local_set else { continue };
            let (set, res) = match found {
                Err(e) => (String::new(), Err(format!("layout:{e}"))),
                Ok(name) => {
                    let r = read.entry(name).or_insert_with(|| self.read_local_set(f, name));
                    (name.clone(), r.clone())
                }
            };
            out.push(LocalDst {
                interface: x.iface.clone(),
                family: f.label().into(),
                set,
                nets: res.clone().unwrap_or_default(),
                unavailable: res.err(),
            });
        }
        within_budget(&mut out);
        out
    }

    /// Reads one of UniFi's `…local_zoned_subnets` sets as networks. Only what a plain lookup
    /// means can be used: a `hash:net` or `hash:ip` set of the table's family, or a bounded
    /// `list:set` (as on UCG-Fiber 6.0.19, wrapping `UBIOS4local_zoned_subnets` and
    /// `UBIOS6local_zoned_subnets`) whose child sets of the requested family are `hash:net` /
    /// `hash:ip` (child sets of the other address family are ignored, as the kernel ignores them).
    /// Every member must decode and none may be `nomatch` (an exception inside a wider member),
    /// with at most [`MAX_LOCAL_DST_NETS`] networks. Anything else is reported, never partly used.
    fn read_local_set(&self, f: Family, name: &str) -> Result<Vec<String>, String> {
        let family = match f {
            Family::V4 => SetFamily::Inet,
            Family::V6 => SetFamily::Inet6,
        };
        let mut state = LocalSetWalk {
            family,
            visiting: HashSet::new(),
            visited: HashSet::new(),
            sets_seen: 0,
            nets: BTreeSet::new(),
        };
        self.read_local_set_into(name, 0, &mut state)?;
        Ok(state
            .nets
            .into_iter()
            .map(|(ip, c)| format!("{ip}/{c}"))
            .collect())
    }

    fn read_local_set_into(&self, name: &str, depth: usize, state: &mut LocalSetWalk) -> Result<(), String> {
        if state.visiting.contains(name) {
            return Err("list_cycle".into());
        }
        if state.visited.contains(name) {
            return Ok(());
        }
        if depth > 0 {
            if state.sets_seen >= MAX_LIST_SET_MEMBERS {
                return Err("too_large".into());
            }
            state.sets_seen += 1;
        }

        // The header first, so an oversized or foreign set is never listed.
        let h = match self.b.ipset_header(name) {
            Ok(Some(h)) => h,
            Ok(None) => return Err("read:no_set".into()),
            Err(e) => return Err(format!("read:{}", e.reason())),
        };
        // Inside a `list:set`, a child set of the other address family can never match packets of
        // `state.family` in the kernel (`ip_set_test`), so ignore it without listing it.
        if depth > 0 && h.family.is_some_and(|fam| fam != state.family) {
            state.visited.insert(name.to_string());
            return Ok(());
        }
        if h.type_name == "list:set" {
            if depth >= MAX_LIST_SET_DEPTH {
                return Err("list_depth".into());
            }
            let list_usable = |h: &SetHeader| -> Result<(), String> {
                if h.type_name != "list:set" {
                    return Err(format!("set_type:{}", h.type_name));
                }
                if h.family.is_some_and(|fam| fam != state.family) {
                    return Err("family".into());
                }
                if h.elements.is_some_and(|n| n as usize > MAX_LIST_SET_MEMBERS) {
                    return Err("too_large".into());
                }
                Ok(())
            };
            list_usable(&h)?;
            let mut children = Vec::new();
            let (mut over, mut nomatch) = (false, false);
            let lh = self
                .b
                .ipset_list_sets(name, &mut |m| {
                    nomatch |= m.nomatch;
                    if children.len() >= MAX_LIST_SET_MEMBERS {
                        over = true;
                    } else {
                        children.push(m.name);
                    }
                })
                .map_err(|e| format!("read:{}", e.reason()))?;
            list_usable(&lh)?;
            if lh.undecoded > 0 {
                return Err("undecodable".into());
            }
            if nomatch {
                return Err("nomatch".into());
            }
            if over {
                return Err("too_large".into());
            }
            state.visiting.insert(name.to_string());
            let mut res = Ok(());
            for child in &children {
                if let Err(e) = self.read_local_set_into(child, depth + 1, state) {
                    res = Err(e);
                    break;
                }
            }
            state.visiting.remove(name);
            res?;
            state.visited.insert(name.to_string());
            return Ok(());
        }

        let family = state.family;
        let usable = |h: &SetHeader| -> Result<(), String> {
            if !matches!(h.type_name.as_str(), "hash:net" | "hash:ip") {
                return Err(format!("set_type:{}", h.type_name));
            }
            if h.family != Some(family) {
                return Err("family".into());
            }
            if h.elements.is_some_and(|n| n as usize > MAX_LOCAL_DST_NETS) {
                return Err("too_large".into());
            }
            Ok(())
        };
        usable(&h)?;
        let host = family.host_mask();
        let (mut over, mut nomatch, mut foreign) = (false, false, false);
        let lh = self
            .b
            .ipset_list(name, &mut |m| {
                nomatch |= m.nomatch;
                foreign |= SetFamily::of(&m.elem.ip) != family || m.elem.ip2.is_some();
                let entry = (m.elem.ip, m.elem.cidr.unwrap_or(host));
                if !state.nets.contains(&entry) {
                    if state.nets.len() >= MAX_LOCAL_DST_NETS {
                        over = true;
                    } else {
                        state.nets.insert(entry);
                    }
                }
            })
            .map_err(|e| format!("read:{}", e.reason()))?;
        // The set may have changed between the two reads.
        usable(&lh)?;
        if lh.undecoded > 0 {
            return Err("undecodable".into());
        }
        if foreign {
            return Err("family".into());
        }
        if nomatch {
            return Err("nomatch".into());
        }
        if over {
            return Err("too_large".into());
        }
        state.visited.insert(name.to_string());
        Ok(())
    }

    /// One pass: sets, static contents, both families' chains and jumps (repaired and
    /// verified), the redirect and DNSFILTER checks, conditions and events.
    pub fn pass(&mut self, mode: Mode) -> PassReport {
        // The rules (and the `disable` flag) are saved before the kernel is changed.
        self.persist_if_due();
        let now = self.b.mono();
        let mut rep = PassReport::default();
        let mut all_ok = !self.disabled;
        let mut fills: HashMap<&'static str, u64> = HashMap::new();
        let mut timed_status = Vec::new();

        // Sets: created when missing unless disabled; their fill either way.
        for d in &SETS {
            let key = format!("set:{}", d.name);
            if self.disabled {
                if let Ok(Some(h)) = self.b.ipset_header(d.name) {
                    fills.insert(d.name, h.elements.unwrap_or(0) as u64);
                }
                continue;
            }
            match self.check_set(d) {
                SetCheck::Ok(h) => {
                    fills.insert(d.name, h.elements.unwrap_or(0) as u64);
                    self.last_ok.insert(key, now);
                }
                SetCheck::Created => {
                    fills.insert(d.name, 0);
                    let seen = self.last_ok.get(&key).copied();
                    if let Some(t) = seen {
                        rep.repaired.push(key.clone());
                        rep.gap = rep.gap.max(now.saturating_sub(t));
                    }
                    // A recreated set starts empty: the edge re-sends its entries for it
                    // (edge-firewall.md §4 "Re-assert"). That holds for a set never seen in
                    // place too (its creation failed at start-up, or `enable` after a disabled
                    // boot); only start-up step 1 needs no notice, as the edge connects after it
                    // and seeds itself from `dump`.
                    if d.timed() && mode != Mode::Startup {
                        rep.recreated.push(d.name.to_string());
                    }
                    self.last_ok.insert(key, now);
                }
                SetCheck::Failed(r) => {
                    all_ok = false;
                    rep.pending.push(format!("set:{}:{r}", d.name));
                }
            }
        }
        for d in SETS.iter().filter(|d| d.timed()) {
            if let Some(&n) = fills.get(d.name) {
                self.alarm(d.name, n, d.maxelem as u64);
                timed_status.push(SetStatus {
                    name: d.name.into(),
                    entries: n,
                    max: d.maxelem as u64,
                });
            }
        }
        if !self.disabled {
            self.sync_static(&fills, now, mode != Mode::Reassert, &mut rep.pending);
        }

        // Chains and jumps, per family.
        let dns6 = self.desired.dns6_interfaces();
        let mut dnsfilter_filter = false;
        let interfaces = self.desired.interfaces.clone();
        for f in Family::BOTH {
            let want = Want {
                family: f,
                platform: self.platform,
                interfaces: &interfaces,
                dns6: if f == Family::V6 { &dns6 } else { &[] },
                disabled: self.disabled,
            };
            let table = match self.read(f, TableName::Filter) {
                Ok(t) => t,
                Err(code) => {
                    all_ok = false;
                    rep.pending.push(format!("save{}:{code}", f.digit()));
                    self.local_dst.remove(&f);
                    continue;
                }
            };
            self.account_counters(f, &table);
            dnsfilter_filter |= layout::dnsfilter_active(&table);
            let first = plan::plan(&table, &want);
            let mut last = first.clone();
            // Whether `last` describes the table as it is: not after a write whose read-back failed.
            let mut verified = true;
            // Write, then read back to verify: UniFi may have changed the chain in between.
            for _ in 0..2 {
                let Some(text) = last.restore.clone() else { break };
                if let Err(e) = self.b.restore(f, &text) {
                    rep.pending.push(format!("restore{}:{}", f.digit(), e.code()));
                    // A failed restore (a timeout, say) may still have committed: the layout is
                    // unknown until the next pass reads it.
                    verified = false;
                    tracing::warn!(family = f.label(), error = %e, "iptables-restore failed; retrying at the next re-assert");
                    break;
                }
                for (o, st) in &last.states {
                    if let (Obj::Chain(c), true) = (o, *st != ObjState::Ok) {
                        // Our chain was (re)written: its counters restart from zero.
                        self.counter_last.insert((f, c), 0);
                    }
                }
                match self.read(f, TableName::Filter) {
                    Ok(t) => last = plan::plan(&t, &want),
                    Err(code) => {
                        rep.pending.push(format!("save{}:{code}", f.digit()));
                        verified = false;
                        break;
                    }
                }
            }
            if !last.all_ok() || last.restore.is_some() {
                all_ok = false;
            }
            rep.pending.extend(last.problems.iter().cloned());
            let final_state: HashMap<&Obj, ObjState> = last.states.iter().map(|(o, s)| (o, *s)).collect();
            for (o, st) in &first.states {
                if !matches!(st, ObjState::Missing | ObjState::Misplaced) {
                    continue;
                }
                if final_state.get(o) != Some(&ObjState::Ok) {
                    continue;
                }
                let target = match o {
                    Obj::Jump(i) => self.mode_target(i),
                    _ => None,
                };
                if let Some(t) = self.last_ok.get(&internal_key(f, o, target)) {
                    rep.repaired.push(label(f, o, *st));
                    rep.gap = rep.gap.max(now.saturating_sub(*t));
                }
            }
            for (o, st) in &last.states {
                if *st == ObjState::Ok {
                    let target = match o {
                        Obj::Jump(i) => self.mode_target(i),
                        _ => None,
                    };
                    self.last_ok.insert(internal_key(f, o, target), now);
                }
            }
            if verified {
                let local = self.local_dst(f, &last.findings);
                for l in &local {
                    let before = self
                        .local_dst
                        .get(&f)
                        .and_then(|v| v.iter().find(|p| p.interface == l.interface));
                    if l.unavailable.is_some() && before.is_none_or(|p| p.unavailable != l.unavailable) {
                        tracing::info!(interface = %l.interface, family = f.label(), reason = l.unavailable.as_deref(), "UniFi's local networks can't be read; every destination counts as blockable");
                    }
                }
                self.local_dst.insert(f, local);
            } else {
                // The layout the local networks rest on is unknown until a table read succeeds.
                self.local_dst.remove(&f);
            }
            self.findings.insert(f, last.findings.clone());
            self.shadowed.insert(f, last.shadowed);
        }

        // Picket's own objects decide rules_ok (rule presence, edge-firewall.md §4 `status`); a
        // pending `persist` and the redirect and DNSFILTER reads only add pending steps and
        // conditions (picket_api::helper::ApplyResponse::rules_ok).
        rep.rules_ok = all_ok && rep.pending.is_empty();
        if self.persist_due {
            rep.pending.push("persist".into());
        }
        self.check_nat(now, mode != Mode::Reassert, &mut rep.pending);
        let cond = self.conditions(dnsfilter_filter);
        rep.conditions = cond.clone();

        let repaired = mode != Mode::Startup && (!rep.repaired.is_empty() || !rep.recreated.is_empty());
        let last_repair =
            repaired.then(|| picket_api::time::format_secs(&picket_api::time::Timestamp::now()));
        let interfaces = self.desired.interface_modes();
        let pending = rep.pending.clone();
        let rules_ok = rep.rules_ok;
        self.shared.update(|s| {
            s.rules_ok = rules_ok;
            s.conditions = cond.clone();
            s.interfaces = interfaces;
            s.sets = timed_status;
            s.pending = pending;
            if last_repair.is_some() {
                s.last_repair = last_repair;
            }
        });
        if repaired {
            let ev = RulesRepaired {
                missing: rep.repaired.clone(),
                gap_ms: u64::try_from(rep.gap.as_millis()).unwrap_or(u64::MAX),
                recreated_sets: rep.recreated.clone(),
                set_incarnations: self.shared.set_incarnations_for(&rep.recreated),
            };
            tracing::warn!(missing = ?ev.missing, recreated = ?ev.recreated_sets, gap_ms = ev.gap_ms, "rules repaired");
            self.shared.publish_repaired(&ev);
        }
        if self.last_emitted.as_ref() != Some(&cond) {
            self.shared.publish_conditions(&cond);
            self.last_emitted = Some(cond);
        }
        self.shared.beat(self.b.mono().as_secs());
        rep
    }
}

/// Requests to the engine thread.
pub enum Cmd {
    /// A socket `apply` is waiting in [`Shared::take_apply`]: only a wake, since the engine
    /// also looks there before every command.
    ApplyPending,
    Disable(oneshot::Sender<ApplyResponse>),
    Enable(oneshot::Sender<ApplyResponse>),
    /// Run a pass soon (inotify on UniFi's state file, or an `ensure` that found no set).
    Trigger,
    Shutdown(oneshot::Sender<()>),
}

/// The engine thread: commands, triggers and the 2 s re-assert. Runs until `Shutdown` or until
/// every sender is gone; writes the snapshot on the way out.
pub fn run<B: Backend>(mut engine: Engine<B>, rx: Receiver<Cmd>) {
    let close = CloseOnExit::new(rx, engine.shared.clone());
    let rx = &close.rx;
    let mut next = Instant::now() + REASSERT;
    let mut follow_up: Option<Instant> = None;
    let mut last_end = Instant::now();
    loop {
        // The newest socket apply, ahead of the next command: when the queue was full its wake
        // was dropped, and the commands still queued bring the engine back here.
        let applied = match engine.shared.take_apply() {
            Some(p) => {
                let response = engine.apply_desired(*p.desired);
                for w in p.waiters {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = w.send(response.clone());
                }
                last_end = Instant::now();
                next = last_end + REASSERT;
                true
            }
            None => false,
        };
        let got = if applied {
            // After an apply, take at most one queued command without waiting before looking at
            // the slot again, so applies arriving back to back can't hold off a `disable` or a
            // shutdown. Wakes cost no pass and don't count: they are taken on the way.
            let mut got = Err(RecvTimeoutError::Timeout);
            for _ in 0..=CMD_QUEUE {
                match rx.try_recv() {
                    Ok(Cmd::ApplyPending) => {}
                    Ok(Cmd::Trigger) => on_trigger(&mut next, &mut follow_up, last_end),
                    Ok(cmd) => {
                        got = Ok(cmd);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        got = Err(RecvTimeoutError::Disconnected);
                        break;
                    }
                }
            }
            got
        } else {
            rx.recv_timeout(
                follow_up
                    .map_or(next, |f| f.min(next))
                    .saturating_duration_since(Instant::now()),
            )
        };
        match got {
            Ok(Cmd::ApplyPending) => {}
            Err(RecvTimeoutError::Timeout) if applied => {}
            Ok(Cmd::Disable(tx)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(engine.disable());
                last_end = Instant::now();
                next = last_end + REASSERT;
            }
            Ok(Cmd::Enable(tx)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(engine.enable());
                last_end = Instant::now();
                next = last_end + REASSERT;
            }
            Ok(Cmd::Trigger) => on_trigger(&mut next, &mut follow_up, last_end),
            Ok(Cmd::Shutdown(tx)) => {
                engine.shutdown();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(());
                return;
            }
            Err(RecvTimeoutError::Timeout) => {
                let start = Instant::now();
                if follow_up.is_some_and(|f| f <= start) {
                    follow_up = None;
                }
                engine.pass(Mode::Reassert);
                last_end = Instant::now();
                next = (start + REASSERT).max(last_end + MIN_GAP);
            }
            Err(RecvTimeoutError::Disconnected) => {
                engine.shutdown();
                return;
            }
        }
    }
}

/// The engine's command queue (`sync_channel` in main).
pub const CMD_QUEUE: usize = 16;

/// UniFi may write its state file before or after it rewrites the chains: look now and again a
/// second later.
fn on_trigger(next: &mut Instant, follow_up: &mut Option<Instant>, last_end: Instant) {
    let soon = (Instant::now() + Duration::from_millis(100)).max(last_end + MIN_GAP);
    *next = (*next).min(soon);
    *follow_up = Some(soon + Duration::from_secs(1));
}

/// However the engine thread ends (shutdown, every sender gone, or a panic): close the queue
/// first, then free a waiting apply. A socket apply arriving after that finds the queue closed
/// and gives up at once (server.rs), instead of waiting `engine_timeout` on a slot nobody takes.
pub(crate) struct CloseOnExit {
    rx: Receiver<Cmd>,
    shared: Arc<Shared>,
}

impl CloseOnExit {
    pub(crate) fn new(rx: Receiver<Cmd>, shared: Arc<Shared>) -> Self {
        Self { rx, shared }
    }
}

impl Drop for CloseOnExit {
    fn drop(&mut self) {
        drop(std::mem::replace(&mut self.rx, sync_channel(0).1));
        drop(self.shared.take_apply());
    }
}

/// Keeps one family's entries within [`MAX_LOCAL_DST_TOTAL`] networks together, in order: an
/// entry that would pass it is reported `too_large` and carries none, so every message carrying
/// the conditions fits a frame.
fn within_budget(entries: &mut [LocalDst]) {
    let mut total = 0usize;
    for e in entries {
        if e.unavailable.is_some() {
            continue;
        }
        if total + e.nets.len() > MAX_LOCAL_DST_TOTAL {
            e.nets = Vec::new();
            e.unavailable = Some("too_large".into());
        } else {
            total += e.nets.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(iface: &str, n: usize) -> LocalDst {
        LocalDst {
            interface: iface.into(),
            family: "ipv4".into(),
            set: "UBIOS_local_zoned_subnets".into(),
            nets: (0..n)
                .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
                .collect(),
            unavailable: None,
        }
    }

    /// Every interface's entry repeats its set, so a family's entries share one budget: past
    /// it, an entry is `too_large` rather than part of a frame too big to send.
    #[test]
    fn entries_past_the_family_budget_are_too_large() {
        let per = MAX_LOCAL_DST_TOTAL / MAX_LOCAL_DST_NETS;
        let mut v: Vec<LocalDst> = (0..=per)
            .map(|i| entry(&format!("br{i}"), MAX_LOCAL_DST_NETS))
            .collect();
        let mut gone = entry("br99", 0);
        gone.unavailable = Some("read:no_set".into());
        v.insert(1, gone);
        v.push(entry("small", 0));
        within_budget(&mut v);
        let usable = v.iter().filter(|e| e.unavailable.is_none()).count();
        assert_eq!(usable, per + 1, "the first {per} full ones and the empty one");
        let over = &v[per + 1];
        assert_eq!(
            (over.unavailable.as_deref(), over.nets.len()),
            (Some("too_large"), 0)
        );
        assert_eq!(v[1].unavailable.as_deref(), Some("read:no_set"), "left as it was");
        assert!(v.iter().map(|e| e.nets.len()).sum::<usize>() <= MAX_LOCAL_DST_TOTAL);
        // The whole conditions message fits a frame even with IPv6's longest networks.
        let long = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120".to_string();
        let mut c = Conditions::default();
        for fam in ["ipv4", "ipv6"] {
            for i in 0..=per {
                let mut e = entry(&format!("br{i}"), 0);
                e.family = fam.into();
                e.nets = vec![long.clone(); MAX_LOCAL_DST_NETS];
                c.local_dst.push(e);
            }
        }
        let (v4, v6): (Vec<_>, Vec<_>) = c.local_dst.into_iter().partition(|e| e.family == "ipv4");
        let (mut v4, mut v6) = (v4, v6);
        within_budget(&mut v4);
        within_budget(&mut v6);
        c.local_dst = v4.into_iter().chain(v6).collect();
        let bytes = serde_json::to_vec(&c).unwrap().len();
        assert!(bytes < picket_api::helper::MAX_FRAME / 2, "{bytes} bytes");
    }

    #[test]
    fn cidrs_overlap_checks_v4_v6_zero_and_disjoint_ranges() {
        let v4 = |s: &str, len: u8| (s.parse::<IpAddr>().unwrap(), len);
        let v6 = |s: &str, len: u8| (s.parse::<IpAddr>().unwrap(), len);

        assert!(cidrs_overlap(v4("10.0.0.0", 24), v4("10.0.0.0", 16)));
        assert!(cidrs_overlap(v4("10.0.0.5", 32), v4("10.0.0.0", 24)));
        assert!(cidrs_overlap(v4("10.0.0.0", 24), v4("0.0.0.0", 0)));
        assert!(!cidrs_overlap(v4("10.0.0.1", 32), v4("10.0.0.2", 32)));
        assert!(!cidrs_overlap(v4("10.0.0.0", 24), v4("10.0.1.0", 24)));

        assert!(cidrs_overlap(v6("2001:db8::", 32), v6("2001:db8:1::", 64)));
        assert!(!cidrs_overlap(v6("2001:db8::", 48), v6("2001:db8:1::", 64)));
        assert!(cidrs_overlap(v6("2001:db8::1", 128), v6("::", 0)));
        assert!(!cidrs_overlap(v6("2001:db8::1", 128), v6("2001:db8::2", 128)));
        assert!(!cidrs_overlap(v4("10.0.0.0", 24), v6("2001:db8::", 48)));
    }

    #[test]
    fn cidr_index_handles_65536_disjoint_v4_and_v6_entries_and_exact_overlaps() {
        const N: u32 = 65_536;
        // 65,536 disjoint IPv4 /32s in 10.0.0.0/16 queried against 65,536 disjoint IPv4 /32s in 10.1.0.0/16.
        let v4_idx = CidrIndex::build((0..N).map(|i| {
            let ip = std::net::Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            (IpAddr::V4(ip), 32)
        }));
        for i in 0..N {
            let disjoint = std::net::Ipv4Addr::new(10, 1, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            assert!(!v4_idx.overlaps((IpAddr::V4(disjoint), 32)));
        }
        assert!(v4_idx.overlaps((IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 12, 34)), 32)));
        assert!(v4_idx.overlaps((IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)), 16)));
        assert!(v4_idx.overlaps((IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)));
        assert!(!v4_idx.overlaps((IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 0)), 16)));

        // 65,536 disjoint IPv6 /64s in 2001:db8:0::/48 queried against 65,536 disjoint /64s in 2001:db8:1::/48.
        let v6_idx = CidrIndex::build((0..N).map(|i| {
            let hi = (i >> 8) as u16;
            let lo = (i & 0xff) as u16;
            let ip = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, (hi << 8) | lo, 0, 0, 0, 0);
            (IpAddr::V6(ip), 64)
        }));
        for i in 0..N {
            let hi = (i >> 8) as u16;
            let lo = (i & 0xff) as u16;
            let disjoint = std::net::Ipv6Addr::new(0x2001, 0x0db8, 1, (hi << 8) | lo, 0, 0, 0, 0);
            assert!(!v6_idx.overlaps((IpAddr::V6(disjoint), 64)));
        }
        assert!(v6_idx.overlaps((
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0x1234, 0, 0, 0, 1)),
            128
        )));
        assert!(v6_idx.overlaps((
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)),
            48
        )));
        assert!(v6_idx.overlaps((IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)));
        assert!(!v6_idx.overlaps((
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 0)),
            48
        )));
    }

    #[test]
    fn static_sync_planner_promotes_sole_blockers_and_cleans_up_blocked_adds() {
        let cidr = |s: &str, len: u8| (s.parse::<IpAddr>().unwrap(), len);
        // d0 (10.0.0.0/24) is blocked by TWO halves: a1 (10.0.0.0/25) and a2 (10.0.0.128/25).
        // d1 (10.1.0.0/24) is blocked by ONE replacement: a3 (10.1.0.1/32).
        // a0 (1.1.1.1/32) is unrelated and sorts first.
        let adds = vec![
            cidr("1.1.1.1", 32),
            cidr("10.0.0.0", 25),
            cidr("10.0.0.128", 25),
            cidr("10.1.0.1", 32),
        ];
        let dels = vec![cidr("10.0.0.0", 24), cidr("10.1.0.0", 24)];
        let mut p = StaticSyncPlanner::build(sets::STATIC4, adds, dels, &[]);
        assert!(!p.has_ready_dels());
        assert_eq!(p.overlapping_dels.len(), 2);

        // Tier 1 (direct unlock: a3) beats Tier 2 (progress: a1, a2) and Tier 3 (unrelated: a0).
        let (ids, _) = p.take_next_refill_batch(1, None, false, 16);
        assert_eq!(
            ids,
            vec![3],
            "direct unlock add must precede progress and unrelated adds"
        );
        p.on_add_installed(3);
        assert!(p.ready_dels.contains(&1), "installing a3 immediately unlocks d1");
        p.on_del_resolved(1);

        // Next spare slot prefers Tier 2 (progress: a1) over Tier 3 (unrelated: a0).
        // Even with 2 spare slots, a1 drops d0 from 2->1 blockers so the batch stops at [1]
        // to re-evaluate after ACK before spending slot #2.
        let (ids, _) = p.take_next_refill_batch(2, None, false, 16);
        assert_eq!(
            ids,
            vec![1],
            "progress add must precede unrelated add and stop on 2->1"
        );
        p.on_add_installed(1);
        // Removing one of d0's two blockers promotes the sole remaining blocker (a2) to Tier 1!
        assert!(
            p.direct_unlock_adds.contains(&2),
            "2->1 dep transition must promote sole blocker a2 via sub_adds_xor"
        );
        let (ids, _) = p.take_next_refill_batch(1, None, false, 16);
        assert_eq!(ids, vec![2]);

        // If a2 fails permanently (non-transport), d0 is preserved (removed from overlapping_dels).
        p.on_add_blocked(2);
        assert!(p.all_dels_empty());
        let (ids, _) = p.take_next_refill_batch(1, None, true, 16);
        assert_eq!(ids, vec![0], "unrelated add remains available last");
    }

    #[test]
    fn nested_ipv6_prefixes_stay_strictly_bounded_in_memory_and_propagation_work() {
        // 1a. 113 nested IPv6 adds (`::/0 .. ::/112`) ALL containing all 65,423 `/128` dels
        // (`::0/128 .. ::ff8e/128`): 7,392,799 exact pairwise overlaps (>236 MiB with explicit
        // edges). Every leaf has depth 113, so the first 111 installs stay completely shielded.
        const NESTED_ALL: usize = 113;
        const LEAVES_ALL: usize = STATIC_MAX as usize - NESTED_ALL; // 65,423 leaves
        let nested_adds: Vec<(IpAddr, u8)> = (0..NESTED_ALL)
            .map(|len| (IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), len as u8))
            .collect();
        let leaf_dels: Vec<(IpAddr, u8)> = (0..LEAVES_ALL)
            .map(|i| {
                (
                    IpAddr::V6(std::net::Ipv6Addr::from(u128::try_from(i).unwrap())),
                    128,
                )
            })
            .collect();
        let mut p = StaticSyncPlanner::build(sets::STATIC6, nested_adds, leaf_dels, &[]);
        // Without edge expansion, peak heap stays far below MemoryMax=64M (vs >236 MiB with edges).
        assert!(
            p.heap_bytes() < 8 << 20,
            "nested IPv6 planner heap must stay bounded: {} bytes",
            p.heap_bytes()
        );
        assert!(p.ready_dels.is_empty());
        assert_eq!(p.overlapping_dels.len(), LEAVES_ALL);
        assert!(p.direct_unlock_adds.is_empty());
        assert_eq!(p.progress_adds.len(), NESTED_ALL);

        // Removing the first 111 prefixes visits only O(1) shielded nodes (never scanning leaves).
        for a in 0..(NESTED_ALL - 2) {
            p.on_add_installed(a);
            assert!(p.ready_dels.is_empty());
            assert!(p.direct_unlock_adds.is_empty());
        }
        assert!(
            p.prop_visits < 256,
            "shielded nested installs must not scan descendants: {}",
            p.prop_visits
        );
        // Removing prefix #111 drops all 65,423 leaves from 2->1 blockers, promoting prefix #112.
        p.on_add_installed(NESTED_ALL - 2);
        assert!(p.ready_dels.is_empty());
        assert!(p.direct_unlock_adds.contains(&to_u32(NESTED_ALL - 1)));
        assert_eq!(p.add_unlock_count[NESTED_ALL - 1] as usize, LEAVES_ALL);

        // Removing prefix #112 unlocks all 65,423 leaves immediately into `ready_dels`.
        p.on_add_installed(NESTED_ALL - 1);
        assert_eq!(p.ready_dels.len(), LEAVES_ALL);
        assert!(p.overlapping_dels.is_empty());
        assert!(
            p.prop_visits <= 2 * (NESTED_ALL + LEAVES_ALL) + 256,
            "total downward visits must be <= 2K (got {} for 7.39M overlaps)",
            p.prop_visits
        );

        // 1b. Full 128-deep tower (`::/0 .. ::/127`) overlapping 65,408 `/128` dels (`::0..::ff7f`):
        // each `/128` unlocks as soon as its deepest covering prefix installs, with <= 2K visits.
        const NESTED_128: usize = 128;
        const LEAVES_128: usize = STATIC_MAX as usize - NESTED_128;
        let tower_adds: Vec<(IpAddr, u8)> = (0..NESTED_128)
            .map(|len| (IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), len as u8))
            .collect();
        let tower_dels: Vec<(IpAddr, u8)> = (0..LEAVES_128)
            .map(|i| {
                (
                    IpAddr::V6(std::net::Ipv6Addr::from(u128::try_from(i).unwrap())),
                    128,
                )
            })
            .collect();
        let mut p_tower = StaticSyncPlanner::build(sets::STATIC6, tower_adds, tower_dels, &[]);
        assert!(
            p_tower.heap_bytes() < 8 << 20,
            "128-deep nested IPv6 heap must stay bounded: {} bytes",
            p_tower.heap_bytes()
        );
        for a in 0..NESTED_128 {
            p_tower.on_add_installed(a);
        }
        assert_eq!(p_tower.ready_dels.len(), LEAVES_128);
        assert!(p_tower.overlapping_dels.is_empty());
        assert!(
            p_tower.prop_visits <= 2 * (NESTED_128 + LEAVES_128) + 256,
            "128-deep tower downward visits must be <= 2K (got {})",
            p_tower.prop_visits
        );

        // 2. Reverse direction: 113 nested IPv6 dels (`::/0 .. ::/112`) overlapping 65,423 `/128` adds.
        let nested_dels: Vec<(IpAddr, u8)> = (0..NESTED_ALL)
            .map(|len| (IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), len as u8))
            .collect();
        let leaf_adds: Vec<(IpAddr, u8)> = (0..LEAVES_ALL)
            .map(|i| {
                (
                    IpAddr::V6(std::net::Ipv6Addr::from(u128::try_from(i).unwrap())),
                    128,
                )
            })
            .collect();
        let mut p2 = StaticSyncPlanner::build(sets::STATIC6, leaf_adds, nested_dels, &[]);
        assert!(
            p2.heap_bytes() < 8 << 20,
            "reverse nested IPv6 heap must stay bounded: {} bytes",
            p2.heap_bytes()
        );
        // Batched progress refill: all 65,422 independent hosts fit in ONE refill batch before
        // the 2->1 promotion triggers on host #65,422!
        let (batch, _) = p2.take_next_refill_batch(LEAVES_ALL, None, false, LEAVES_ALL);
        assert_eq!(
            batch.len(),
            LEAVES_ALL - 1,
            "independent hosts under covering dels must batch into one call until 2->1 promotion"
        );
        for a in batch {
            p2.on_add_installed(a);
        }
        assert!(p2.direct_unlock_adds.contains(&to_u32(LEAVES_ALL - 1)));
        assert_eq!(p2.add_unlock_count[LEAVES_ALL - 1] as usize, NESTED_ALL);
        let (last, _) = p2.take_next_refill_batch(1, None, false, LEAVES_ALL);
        assert_eq!(last, vec![LEAVES_ALL - 1]);
        p2.on_add_installed(LEAVES_ALL - 1);
        assert_eq!(p2.ready_dels.len(), NESTED_ALL);
        assert_eq!(p2.prop_visits, 0);
    }

    #[test]
    fn static_sync_planner_ancestor_groups_ignore_leaf_fanout_and_score_only_unlocked_dels() {
        let mut adds: Vec<(IpAddr, u8)> = Vec::new();
        let mut dels: Vec<(IpAddr, u8)> = Vec::new();

        // 1. Earlier over-budget group (needs 3 ancestor adds, limit = 2) with 300 leaf `/32`
        //    deletions must NOT hide a later fitting 2-add ancestor group.
        adds.push(("10.0.0.0".parse().unwrap(), 16));
        adds.push(("10.0.0.0".parse().unwrap(), 17));
        adds.push(("10.0.0.0".parse().unwrap(), 18));
        for i in 0..300u32 {
            dels.push((
                IpAddr::V4(std::net::Ipv4Addr::new(
                    10,
                    0,
                    ((i >> 8) & 0x3f) as u8,
                    (i & 0xff) as u8,
                )),
                32,
            ));
        }

        // 2. Earlier 2-add group (`10.2.0.0/16`, `/17`) has 1 actually-unlocked deletion
        //    (`10.2.0.1/32`) plus 5 deletions still blocked by descendant adds (`10.2.1.0/24`..
        //    `10.2.5.0/24` each containing a `/32` add). Its subtree has 6 dels total, but
        //    installing the 2 ancestor adds only unlocks 1 deletion!
        adds.push(("10.2.0.0".parse().unwrap(), 16));
        adds.push(("10.2.0.0".parse().unwrap(), 17));
        dels.push(("10.2.0.1".parse().unwrap(), 32));
        for j in 1..=5u8 {
            dels.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 2, j, 0)), 24));
            adds.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 2, j, 1)), 32));
        }

        // 3. 70 earlier small 2-add fitting groups (each unlocking 1 del) MUST NOT hide a later
        //    larger 2-add group (`10.3.0.0/24`, `/25`) unlocking 3 deletions (`10.3.0.1..=3/32`).
        for g in 0..70u8 {
            adds.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 100, g, 0)), 24));
            adds.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 100, g, 0)), 25));
            dels.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 100, g, 1)), 32));
        }

        let win_a = adds.len();
        adds.push(("10.3.0.0".parse().unwrap(), 24));
        let win_b = adds.len();
        adds.push(("10.3.0.0".parse().unwrap(), 25));
        for k in 1..=3u8 {
            dels.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 3, 0, k)), 32));
        }

        let mut p = StaticSyncPlanner::build(sets::STATIC4, adds, dels, &[]);
        // Full selection (`keep_all = true`, initial spare slots = 2) picks `{win_b, win_a}`.
        let mut initial = p
            .take_completable_del_blockers(2, true)
            .expect("fitting ancestor-only group must be found past 300 over-budget leaves");
        initial.sort_unstable();
        assert_eq!(
            initial,
            vec![win_a, win_b],
            "must select the group with 3 actually unlocked dels over the partial group with 1 unlocked + 5 still-blocked dels"
        );

        // Refill selection (`keep_all = false`, spare slots = 2) stops at the 2->1 boundary.
        let batch = p.take_progress_batch(2);
        assert_eq!(batch, vec![win_b]);
        p.on_add_installed(win_b);
        assert!(p.direct_unlock_adds.contains(&to_u32(win_a)));
        assert_eq!(p.add_unlock_count[win_a], 3);
        p.on_add_installed(win_a);
        assert_eq!(p.ready_dels.len(), 3);
    }

    #[test]
    fn static_sync_planner_non_fitting_sub_groups_do_not_hide_fitting_group() {
        // 1. With `limit = 2`, 70 deletions with `sub = 1, anc = 2` (`total = 3 > 2`) must NOT
        //    hide a later fitting group with `sub = 2, anc = 0` (`total = 2 <= 2`), even when
        //    earlier `Progress` adds belong to a 3-add prefix.
        let mut adds: Vec<(IpAddr, u8)> = Vec::new();
        let mut dels: Vec<(IpAddr, u8)> = Vec::new();

        // Earlier 3-add prefix that would otherwise be picked by `progress_adds` fallback.
        dels.push(("10.0.0.0".parse().unwrap(), 24));
        adds.push(("10.0.0.1".parse().unwrap(), 32));
        adds.push(("10.0.0.2".parse().unwrap(), 32));
        adds.push(("10.0.0.3".parse().unwrap(), 32));

        // 70 deletions each with `sub = 1` and `anc = 2` (`total = 3 > 2`).
        for g in 0..70u8 {
            adds.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 10, g, 0)), 24));
            adds.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 10, g, 0)), 25));
            dels.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 10, g, 0)), 26));
            adds.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 10, g, 1)), 32));
        }

        // Later fitting deletion with `sub = 2, anc = 0` (`total = 2 <= 2`).
        dels.push(("10.20.0.0".parse().unwrap(), 24));
        let fit_a = adds.len();
        adds.push(("10.20.0.1".parse().unwrap(), 32));
        let fit_b = adds.len();
        adds.push(("10.20.0.2".parse().unwrap(), 32));

        let p = StaticSyncPlanner::build(sets::STATIC4, adds, dels, &[]);
        let mut picked = p
            .take_completable_del_blockers(2, true)
            .expect("fitting 2-sub-add group must not be hidden behind 70 non-fitting sub=1,anc=2 groups");
        picked.sort_unstable();
        assert_eq!(picked, vec![fit_a, fit_b]);

        // 2. With `limit = 3`, 70 deletions with `sub = 1, anc = 3` (`total = 4 > 3`) in bucket 2
        //    must NOT hide a later fitting bucket-2 deletion with `sub = 1, anc = 2` (`total = 3`).
        let mut adds2: Vec<(IpAddr, u8)> = Vec::new();
        let mut dels2: Vec<(IpAddr, u8)> = Vec::new();
        for g in 0..70u8 {
            adds2.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 30, g, 0)), 24));
            adds2.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 30, g, 0)), 25));
            adds2.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 30, g, 0)), 26));
            dels2.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 30, g, 0)), 27));
            adds2.push((IpAddr::V4(std::net::Ipv4Addr::new(10, 30, g, 1)), 32));
        }
        let fit2_a = adds2.len();
        adds2.push(("10.40.0.0".parse().unwrap(), 24));
        let fit2_b = adds2.len();
        adds2.push(("10.40.0.0".parse().unwrap(), 25));
        dels2.push(("10.40.0.0".parse().unwrap(), 26));
        let fit2_c = adds2.len();
        adds2.push(("10.40.0.1".parse().unwrap(), 32));

        let p2 = StaticSyncPlanner::build(sets::STATIC4, adds2, dels2, &[]);
        let mut picked2 = p2
            .take_completable_del_blockers(3, true)
            .expect("fitting sub=1,anc=2 group must not be hidden behind 70 non-fitting sub=1,anc=3 groups");
        picked2.sort_unstable();
        assert_eq!(picked2, vec![fit2_a, fit2_b, fit2_c]);
    }
}
