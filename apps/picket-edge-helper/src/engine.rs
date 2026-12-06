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

/// Partitions candidate deletions against current `blocked_adds` and `refill_adds` using
/// [`CidrIndex`]: drops deletions overlapping `blocked_adds` (permanently deferred for this
/// pass), puts deletions disjoint from all uninstalled adds first, and holds deletions overlapping
/// still-uninstalled `refill_adds` separately.
fn partition_static_dels(dels: Vec<SetOp>, st: &StaticSyncState) -> (Vec<SetOp>, Vec<SetOp>) {
    if st.blocked_adds.is_empty() && st.refill_adds.is_empty() {
        return (dels, Vec::new());
    }
    let blocked_idx = CidrIndex::build(st.blocked_adds.iter().copied());
    let refill_idx = CidrIndex::build(st.refill_adds.iter().map(|o| elem_cidr(&o.elem)));
    let mut disjoint = Vec::new();
    let mut overlapping = Vec::new();
    for op in dels {
        let c = elem_cidr(&op.elem);
        if blocked_idx.overlaps(c) {
            continue;
        }
        if refill_idx.overlaps(c) {
            overlapping.push(op);
        } else {
            disjoint.push(op);
        }
    }
    (disjoint, overlapping)
}

struct StaticSyncState {
    refill_adds: Vec<SetOp>,
    blocked_adds: Vec<(IpAddr, u8)>,
    failed: Option<String>,
    capacity_error: Option<String>,
    refill_transport_error: Option<String>,
    transport_failed: bool,
}

/// Maximum bounded fresh-socket retries for transport-interrupted static/exempt batches.
const MAX_STATIC_DEL_RETRIES: usize = 3;

fn should_stop_static_retry(retries: usize, resolved: usize, prior_transport_failure: bool) -> bool {
    ((retries > 0 || prior_transport_failure) && resolved == 0) || retries >= MAX_STATIC_DEL_RETRIES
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

    fn check_set(&mut self, d: &SetDef) -> SetCheck {
        match self.b.ipset_header(d.name) {
            Ok(Some(h)) if compatible(&h, d) => SetCheck::Ok(h),
            Ok(Some(h)) => {
                // Ours by name but created differently (an older helper, or by hand). It can be
                // replaced only while no rule references it.
                if h.references == Some(0) {
                    if let Err(e) = self.b.ipset_destroy(d.name) {
                        return SetCheck::Failed(format!("incompatible:{}", e.reason()));
                    }
                    match self.b.ipset_create(&d.spec()) {
                        Ok(()) => SetCheck::Created,
                        Err(e) => SetCheck::Failed(e.reason()),
                    }
                } else {
                    SetCheck::Failed("incompatible".into())
                }
            }
            Ok(None) => match self.b.ipset_create(&d.spec()) {
                Ok(()) => SetCheck::Created,
                Err(e) => SetCheck::Failed(e.reason()),
            },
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
    fn sync_static(
        &mut self,
        fills: &HashMap<&'static str, u64>,
        now: Duration,
        force: bool,
        pending: &mut Vec<String>,
    ) {
        for set in [sets::STATIC4, sets::STATIC6, sets::EXEMPT4, sets::EXEMPT6] {
            let want: BTreeSet<(IpAddr, u8)> = self
                .desired
                .members(set)
                .iter()
                .map(|n| (n.addr(), n.prefix_len()))
                .collect();
            let checked = self
                .static_checked
                .get(set)
                .is_some_and(|t| now.saturating_sub(*t) < STATIC_FULL_CHECK);
            if !force && checked && fills.get(set) == Some(&(want.len() as u64)) {
                continue;
            }
            // Unchecked until this comparison succeeds: a failure below is retried at the next
            // pass (2 s), not at the next full check.
            self.static_checked.remove(set);
            let mut have = BTreeSet::new();
            let mut cut = false;
            let host = |ip: &IpAddr| if ip.is_ipv4() { 32 } else { 128 };
            let listed = self.b.ipset_list(set, &mut |m| {
                if have.len() <= 2 * STATIC_MAX as usize {
                    have.insert((m.elem.ip, m.elem.cidr.unwrap_or_else(|| host(&m.elem.ip))));
                } else {
                    cut = true;
                }
            });
            if let Err(e) = listed {
                pending.push(format!("entries:{set}:{}", e.reason()));
                continue;
            }
            if let Some(r) = self.update_static_members(set, want, have) {
                pending.push(format!("entries:{set}:{r}"));
            } else if cut {
                // More members than were read: the rest go at the next pass.
                pending.push(format!("entries:{set}:too_many"));
            } else {
                self.static_checked.insert(set, now);
            }
        }
    }

    /// Add before deleting to keep coverage continuous. Uses [`CidrIndex`] to partition obsolete
    /// members so disjoint revocations run first, verified `set_full`-eligible additions refill
    /// immediately upon freed capacity, dependencies are recomputed from actual refill outcomes
    /// before issuing later deletes, and overlapping coverage is preserved except for an
    /// unavoidable single swap when full.
    fn update_static_members(
        &self,
        set: &'static str,
        want: BTreeSet<(IpAddr, u8)>,
        have: BTreeSet<(IpAddr, u8)>,
    ) -> Option<String> {
        let add_cidrs: Vec<(IpAddr, u8)> = want.difference(&have).copied().collect();
        let mut st = self.run_initial_static_adds(set, &add_cidrs);

        let candidate_dels: Vec<SetOp> = have
            .difference(&want)
            .copied()
            .map(|(ip, prefix)| SetOp {
                set,
                elem: Elem::net(ip, prefix),
                timeout: None,
            })
            .collect();
        drop(want);
        drop(have);
        drop(add_cidrs);

        if !candidate_dels.is_empty() {
            self.run_static_dels_and_refill(candidate_dels, &mut st);
        }
        if !st.refill_adds.is_empty() {
            return st.failed.or(st.refill_transport_error).or(st.capacity_error);
        }
        st.failed
    }

    fn run_initial_static_adds(&self, set: &'static str, add_cidrs: &[(IpAddr, u8)]) -> StaticSyncState {
        let mut st = StaticSyncState {
            refill_adds: Vec::new(),
            blocked_adds: Vec::new(),
            failed: None,
            capacity_error: None,
            refill_transport_error: None,
            transport_failed: false,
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
        for (&cidr, op) in add_cidrs.iter().zip(ops) {
            match results.next() {
                Some(Ok(())) => {}
                Some(Err(e)) if e.is_set_full() => {
                    st.capacity_error = Some(e.reason());
                    st.refill_adds.push(op);
                }
                Some(Err(e)) => {
                    st.transport_failed |= e.is_transport();
                    st.failed.get_or_insert_with(|| e.reason());
                    st.blocked_adds.push(cidr);
                }
                None => {
                    st.transport_failed = true;
                    st.failed.get_or_insert_with(|| "short_batch".into());
                    st.blocked_adds.push(cidr);
                }
            }
        }
        st
    }

    /// Runs static/exempt deletions preferring disjoint revocations first, refilling verified
    /// `set_full`-eligible additions immediately upon freed capacity, recomputing overlap
    /// dependencies from actual refill outcomes, and falling back to an unavoidable single swap
    /// only when full with no disjoint deletions left.
    fn run_static_dels_and_refill(&self, candidate_dels: Vec<SetOp>, st: &mut StaticSyncState) {
        let (mut disjoint_dels, mut overlapping_dels) = partition_static_dels(candidate_dels, st);
        let mut available_slots = 0usize;
        let mut del_retries = 0usize;
        let mut swaps = 0usize;

        loop {
            if !disjoint_dels.is_empty() {
                if !self.run_disjoint_del_step(
                    &mut disjoint_dels,
                    &mut overlapping_dels,
                    st,
                    &mut available_slots,
                    &mut del_retries,
                ) {
                    break;
                }
                continue;
            }
            if overlapping_dels.is_empty() {
                break;
            }
            swaps += 1;
            if !self.run_single_swap_step(
                &mut disjoint_dels,
                &mut overlapping_dels,
                st,
                &mut available_slots,
                swaps,
            ) {
                break;
            }
        }
    }

    fn run_disjoint_del_step(
        &self,
        disjoint_dels: &mut Vec<SetOp>,
        overlapping_dels: &mut Vec<SetOp>,
        st: &mut StaticSyncState,
        available_slots: &mut usize,
        del_retries: &mut usize,
    ) -> bool {
        let (round_freed, resolved, unresolved_transport) =
            self.run_static_del_round(disjoint_dels, &mut st.failed);
        *available_slots += round_freed;

        let all_dels_empty = disjoint_dels.is_empty() && overlapping_dels.is_empty();
        if (round_freed > 0 || all_dels_empty) && *available_slots > 0 && !st.refill_adds.is_empty() {
            let before = (st.refill_adds.len(), st.blocked_adds.len());
            self.refill_static_adds(st, available_slots, all_dels_empty);
            if !overlapping_dels.is_empty() && (st.refill_adds.len(), st.blocked_adds.len()) != before {
                let (newly_disjoint, still_overlapping) =
                    partition_static_dels(std::mem::take(overlapping_dels), st);
                disjoint_dels.extend(newly_disjoint);
                *overlapping_dels = still_overlapping;
            }
        }
        let Some(reason) = unresolved_transport else {
            // A successful refill can make more deletions eligible for their first attempt.
            *del_retries = 0;
            return true;
        };
        if should_stop_static_retry(*del_retries, resolved, st.transport_failed) {
            st.failed.get_or_insert(reason);
            return false;
        }
        *del_retries += 1;
        true
    }

    /// Performs at most one unavoidable overlapping deletion + immediate refill when the set is
    /// genuinely full (`available_slots == 0`) with no disjoint deletions left, then recomputes
    /// overlap dependencies from the actual refill outcome.
    fn run_single_swap_step(
        &self,
        disjoint_dels: &mut Vec<SetOp>,
        overlapping_dels: &mut Vec<SetOp>,
        st: &mut StaticSyncState,
        available_slots: &mut usize,
        swaps: usize,
    ) -> bool {
        if *available_slots > 0
            || st.refill_adds.is_empty()
            || st.refill_transport_error.is_some()
            || st.capacity_error.is_none()
        {
            return false;
        }
        let target = overlapping_dels.remove(0);
        let target_cidr = elem_cidr(&target.elem);
        let mut single = vec![target];
        let freed = self.delete_single_with_retry(&mut single, st);
        if freed == 0 {
            return single.is_empty();
        }
        *available_slots += freed;
        if let Some(pos) = st
            .refill_adds
            .iter()
            .position(|op| cidrs_overlap(elem_cidr(&op.elem), target_cidr))
        {
            st.refill_adds.swap(0, pos);
        }
        let before = (st.refill_adds.len(), st.blocked_adds.len());
        self.refill_static_adds(st, available_slots, overlapping_dels.is_empty());
        let after = (st.refill_adds.len(), st.blocked_adds.len());
        let should_repartition = !overlapping_dels.is_empty()
            && (st.refill_adds.is_empty()
                || after.1 > before.1
                || st.refill_adds.len() <= 256
                || swaps.is_multiple_of(64));
        if should_repartition {
            let (newly_disjoint, still_overlapping) =
                partition_static_dels(std::mem::take(overlapping_dels), st);
            *disjoint_dels = newly_disjoint;
            *overlapping_dels = still_overlapping;
        }
        after != before
    }

    fn delete_single_with_retry(&self, single: &mut Vec<SetOp>, st: &mut StaticSyncState) -> usize {
        let mut retries = 0usize;
        while !single.is_empty() {
            let (freed, resolved, unresolved_transport) = self.run_static_del_round(single, &mut st.failed);
            if freed > 0 || single.is_empty() {
                return freed;
            }
            if should_stop_static_retry(retries, resolved, st.transport_failed) {
                if let Some(reason) = unresolved_transport {
                    st.failed.get_or_insert(reason);
                }
                return 0;
            }
            retries += 1;
        }
        0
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
        st: &mut StaticSyncState,
        send_len: usize,
        available_slots: &mut usize,
    ) -> (usize, bool, Option<String>) {
        let tail = st.refill_adds.split_off(send_len);
        let mut results = self.b.ipset_add_ctl(&st.refill_adds).into_iter();
        let mut resolved = 0usize;
        let mut hit_full = false;
        let mut round_transport: Option<String> = None;
        st.refill_adds.retain(|op| match results.next() {
            Some(Ok(())) => {
                *available_slots = available_slots.saturating_sub(1);
                resolved += 1;
                false
            }
            Some(Err(e)) if e.is_set_full() => {
                st.capacity_error = Some(e.reason());
                hit_full = true;
                resolved += 1;
                true
            }
            Some(Err(e)) if !e.is_transport() => {
                st.failed.get_or_insert_with(|| e.reason());
                st.blocked_adds.push(elem_cidr(&op.elem));
                resolved += 1;
                false
            }
            Some(Err(e)) => {
                round_transport.get_or_insert_with(|| e.reason());
                true
            }
            None => {
                round_transport.get_or_insert_with(|| "short_batch".into());
                true
            }
        });
        st.refill_adds.extend(tail);
        (resolved, hit_full, round_transport)
    }

    fn refill_static_adds(&self, st: &mut StaticSyncState, available_slots: &mut usize, dels_empty: bool) {
        let mut refill_retries = 0usize;
        while *available_slots > 0 && !st.refill_adds.is_empty() {
            let send_len = if dels_empty {
                st.refill_adds.len()
            } else {
                (*available_slots).min(st.refill_adds.len())
            };
            let (resolved, hit_full, round_transport) =
                self.run_static_refill_round(st, send_len, available_slots);
            if hit_full {
                *available_slots = 0;
                return;
            }
            if let Some(reason) = round_transport {
                st.refill_transport_error = Some(reason);
                if !dels_empty || should_stop_static_retry(refill_retries, resolved, false) {
                    return;
                }
                refill_retries += 1;
                continue;
            }
            st.refill_transport_error = None;
            if dels_empty {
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
}
