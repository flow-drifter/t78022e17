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
use picket_helper_api::FwMode;
use picket_helper_api::helper::{
    AFTER_SIGN_IN, ApplyRequest, ApplyResponse, CatchAllFinding, Conditions, DnsCoverage, FwNetwork,
    HelperError, IfName, ListenerTarget, LocalDst, MAX_LOCAL_DST_NETS, MAX_LOCAL_DST_TOTAL, RedirectCheck,
    RulesRepaired, SetStatus, error_code, sets,
};
use picket_helper_api::names::RuleResponse;
use tokio::sync::oneshot;

use crate::backend::{Backend, kernel_set};
use crate::copies::{Copies, NAMES};
use crate::ipset::{CreateSpec, SetFamily, SetHeader, SetType};
use crate::iptables::layout::{self, CatchAll, DNS6, FWD, MON, OUR_CHAINS, Scopes};
use crate::iptables::model::{Rule, Table};
use crate::iptables::nat::{Coverage, IfAddr, dns6_moved_to, redirect_coverage};
use crate::iptables::plan::{self, IfFinding, Obj, ObjState, Want};
use crate::iptables::portal::{BRIDGE_TABLES, BridgeTable, Marks, uses_portal_mark};
use crate::iptables::{ExecError, Family, TableName};
use crate::rules::{Desired, RULES_FILE, RULES_MAX, RulesFile};
use crate::shared::{Shared, WAKE_COPIES, WAKE_FAST, WAKE_LOCK, WAKE_STATE, WAKE_WATCH_EVENT};
use crate::snapshot::{self, SNAP_FILE};
use crate::watch::LockWatch;
use std::sync::PoisonError;

/// Fast interval for netlink set checks, and the full table re-assert interval when no lock watch
/// is active or the engine has pending or unverified work.
pub const REASSERT: Duration = Duration::from_secs(2);
/// Full table re-assert backstop while the xtables lock watcher is healthy and rules are settled.
pub const HEALTHY_REASSERT: Duration = Duration::from_secs(10);
/// Shortest pause between two full passes, however often triggers arrive.
const MIN_GAP: Duration = Duration::from_millis(500);
/// Trailing debounce on xtables lock close bursts (UniFi rewrites span ~50–170 ms per group).
const LOCK_DEBOUNCE: Duration = Duration::from_millis(250);
/// Maximum wait from the first lock close in a continuous burst before running a pass.
const LOCK_MAX_WAIT: Duration = Duration::from_millis(500);
/// Delay after UniFi's state file changes before checking tables, plus a follow-up check in case
/// UniFi writes the state file before rewriting the chains.
const STATE_DEBOUNCE: Duration = Duration::from_millis(100);
const STATE_FOLLOW_UP: Duration = Duration::from_secs(1);
/// Grace window after a pass that itself called `iptables-restore`: lock closes arriving within
/// this window schedule a verification pass at [`REASSERT`] instead of immediate debouncing,
/// avoiding self-trigger loops without deferring concurrent foreign writes to [`HEALTHY_REASSERT`].
const SELF_RESTORE_WINDOW: Duration = Duration::from_millis(100);
/// Deepest `list:set` nesting resolved when reading UniFi's `…local_zoned_subnets`.
const MAX_LIST_SET_DEPTH: usize = 4;
/// Most member sets inspected across a `list:set` expansion.
const MAX_LIST_SET_MEMBERS: usize = 64;
/// The nat and scoped filter chain of the local DNS bypass ([`Engine::dns_bypass`]).
pub const BYPASS: &str = "PICKET-DNSBYPASS";
/// The DNSFILTER check reads the nat table at least this often even without a redirect
/// (edge-unifi.md §7: "at start and every minute").
const NAT_CHECK: Duration = Duration::from_secs(60);
/// How long a filter-only pass can wait between source subnet refreshes.
const ADDR_TTL: Duration = Duration::from_secs(60);
/// A failed refresh leaves filter scopes usable for at most this long since the last read.
const ADDR_MAX_AGE: Duration = Duration::from_secs(180);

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

const fn def(name: &'static str, set_type: SetType, family: SetFamily) -> SetDef {
    SetDef {
        name,
        set_type,
        family,
        timeout: Some(sets::DEFAULT_TIMEOUT_S),
        maxelem: sets::MAXELEM,
    }
}

pub const SETS: [SetDef; 4] = [
    def(sets::PICKET4, SetType::HashNetNet, SetFamily::Inet),
    def(sets::PICKET6, SetType::HashNetNet, SetFamily::Inet6),
    def(sets::PICKET_G4, SetType::HashIp, SetFamily::Inet),
    def(sets::PICKET_G6, SetType::HashIp, SetFamily::Inet6),
];

/// Whether `d` holds per-device entries: one kernel set per protected interface
/// ([`sets::pair_set`]), never one for every interface.
pub fn per_interface(d: &SetDef) -> bool {
    d.name == sets::PICKET4 || d.name == sets::PICKET6
}

/// Every kernel set of Picket's timed and global sets for these protected interfaces: the global
/// sets once, the per-device ones once per interface.
pub fn kernel_sets(pairs: &[IfName]) -> Vec<(&'static SetDef, Option<IfName>)> {
    let mut v = Vec::new();
    for d in &SETS {
        if per_interface(d) {
            v.extend(pairs.iter().map(|i| (d, Some(*i))));
        } else {
            v.push((d, None));
        }
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Startup,
    Apply,
    Enable,
    Reassert,
}

/// How long a network whose redirect left `desired.redirect` keeps the short interval between passes, for
/// a flush of port-53 conntrack as soon as UniFi removes its DNAT rule. It is watched after that too: a
/// client that keeps using its socket renews the old mapping, however late the rule goes.
const REMOVED_REDIRECT_WATCH: Duration = Duration::from_secs(300);
/// How long a pending port-53 conntrack flush is tried on every pass, and waits for its
/// interface to hold a client subnet (Linux's default `nf_conntrack_udp_timeout_stream`).
const CONNTRACK_FLUSH_RETRY: Duration = Duration::from_secs(180);
/// How often a flush that kept failing for that long is tried after it. It is never given up: a
/// client that keeps using its socket renews the old mapping, however long ago the redirect moved.
const CONNTRACK_FLUSH_SLOW_RETRY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
struct PendingConntrack {
    since: Duration,
    require_subnets: bool,
    /// When the interface last held a client subnet to flush, or `since`.
    subnets_at: Duration,
    /// Set once it has kept failing for [`CONNTRACK_FLUSH_RETRY`].
    stuck: Option<StuckFlush>,
}

#[derive(Clone, Copy, Debug)]
struct StuckFlush {
    tried: Duration,
    code: &'static str,
}

impl PendingConntrack {
    fn new(now: Duration, require_subnets: bool) -> Self {
        Self {
            since: now,
            require_subnets,
            subnets_at: now,
            stuck: None,
        }
    }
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
    /// Pass over `hash:mac` sets as holding no network, rather than fail on them.
    skip_macs: bool,
    visiting: HashSet<String>,
    visited: HashSet<String>,
    sets_seen: usize,
    nets: BTreeSet<(IpAddr, u8)>,
}

pub struct Engine<B: Backend> {
    pub(crate) b: Arc<B>,
    pub(crate) shared: Arc<Shared>,
    pub(crate) copies: Copies,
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
    /// The local DNS bypass is wanted ([`Engine::dns_bypass`]).
    dns_bypass: bool,
    /// When each object (internal key) was last seen in place.
    last_ok: HashMap<String, Duration>,
    /// The rules of each Picket chain and IPv6 DNS reject interface when last written or verified
    /// in place: an object that still holds them was changed on request, not by something else.
    last_rules: HashMap<(Family, Obj), Vec<String>>,
    counter_last: HashMap<(Family, &'static str), u64>,
    /// Each redirect interface and what is proven of its (IPv4) redirect, or why nothing can be
    /// proven (the nat table or the gateway's addresses can't be read); `None` without a check. A
    /// failed read never keeps an earlier result: the redirect or its listener may have changed
    /// since.
    redirect_cov: Option<Result<BTreeMap<String, Coverage>, String>>,
    /// Last verified redirect per `(family, interface)` (`Some` when redirecting,
    /// `None` when missing), used to detect bind/unbind/port-move/portal transitions for conntrack flush.
    redirect_seen: BTreeMap<(Family, String), Option<SeenRedirect>>,
    /// Recently-unbound interfaces that were previously redirected to `port`, watched in `nat`
    /// until UniFi removes the DNAT rule so conntrack is flushed after rule removal rather than
    /// before. Not saved: a helper that restarts in between flushes nothing.
    removed_redirects: BTreeMap<(Family, String), (u16, Duration)>,
    /// The networks behind each tunnel among all these interfaces, whose clients a flush has to find.
    tunnel_nets: BTreeMap<String, Vec<IpNet>>,
    /// Port-53 conntrack flushes waiting on gateway addresses, interface subnets, or a
    /// succeeding `conntrack -D` call. Only one whose interface has held no subnet for
    /// [`CONNTRACK_FLUSH_RETRY`] is dropped, or a network that lost its IPv6 prefix would wait for
    /// good.
    pending_conntrack_flushes: BTreeMap<(Family, String), PendingConntrack>,
    /// Interfaces verified on the latest IPv6 filter pass to have no non-link-local IPv6 subnets
    /// (empty when addresses could not be verified, failing closed).
    v6_unrouted: BTreeSet<String>,
    /// IPv6 DNS reject interfaces: whether the reject is in place and every query meets it
    /// (`plan::Plan::dns6_reached`), from the last IPv6 filter table read, or why it can't be
    /// verified.
    dns6_reached: Result<BTreeMap<String, bool>, String>,
    /// Why IPv6 DNS reject interfaces' queries may get past the reject by a NAT rule, from the last
    /// ip6 nat table read, or why that can't be told.
    dns6_moved: Result<BTreeMap<String, String>, String>,
    /// The interfaces of the last [`Self::dns6_moved`] that could be told.
    dns6_moved_last: BTreeSet<String>,
    /// The gateway's addresses and when they were read.
    addrs: Option<(Duration, Vec<IfAddr>)>,
    /// Per family, whether its last readable nat table, and its last readable filter table,
    /// showed UniFi's DNSFILTER. A family whose read fails keeps its last finding.
    dnsfilter_nat: BTreeMap<Family, bool>,
    dnsfilter_filter: BTreeMap<Family, bool>,
    /// [`Conditions::zone_chains`] as last read.
    zone_chains: BTreeMap<String, String>,
    findings: BTreeMap<Family, Vec<IfFinding>>,
    /// Each family's local destinations, read on every pass with its table; a family whose table
    /// can't be read has none (they would be stale).
    local_dst: BTreeMap<Family, Vec<LocalDst>>,
    shadowed: BTreeMap<Family, bool>,
    last_nat_check: Option<Duration>,
    /// The last nat check couldn't confirm the bypass as wanted in both families.
    bypass_unsettled: bool,
    set_alarm: HashMap<&'static str, bool>,
    last_emitted: Option<Conditions>,
    /// Per-device kernel sets this helper has had in place: one no longer wanted (its interface
    /// left the rules or went `off`) is destroyed once no rule refers to it, so its entries
    /// can't come back with the interface.
    pair_sets: BTreeSet<String>,
    /// Set keys (`set:<kernel_set>`) whose creation/check failed on an earlier pass (or saw a
    /// fast-path `no_set`): a subsequent `Apply` that creates the set reports it in
    /// `recreated_sets` so the edge retries refused grants.
    failed_sets: HashSet<String>,
    /// True after a full pass finishes with no pending work and rules verified (or cleanly disabled).
    last_settled: bool,
    /// True if the last full pass called `iptables-restore` (filter or nat).
    last_pass_restored: bool,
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

impl<B: Backend> Engine<B> {
    pub fn new(b: Arc<B>, shared: Arc<Shared>) -> Self {
        Self {
            b,
            shared,
            copies: Copies::default(),
            desired: Desired::default(),
            has_rules: false,
            disabled: false,
            dns_bypass: false,
            last_ok: HashMap::new(),
            last_rules: HashMap::new(),
            counter_last: HashMap::new(),
            redirect_cov: None,
            redirect_seen: BTreeMap::new(),
            removed_redirects: BTreeMap::new(),
            tunnel_nets: BTreeMap::new(),
            pending_conntrack_flushes: BTreeMap::new(),
            v6_unrouted: BTreeSet::new(),
            dns6_reached: Ok(BTreeMap::new()),
            dns6_moved: Ok(BTreeMap::new()),
            dns6_moved_last: BTreeSet::new(),
            addrs: None,
            dnsfilter_nat: BTreeMap::new(),
            dnsfilter_filter: BTreeMap::new(),
            zone_chains: BTreeMap::new(),
            findings: BTreeMap::new(),
            local_dst: BTreeMap::new(),
            shadowed: BTreeMap::new(),
            last_nat_check: None,
            bypass_unsettled: false,
            set_alarm: HashMap::new(),
            last_emitted: None,
            pair_sets: BTreeSet::new(),
            failed_sets: HashSet::new(),
            persisted: None,
            persist_due: false,
            persist_logged: false,
            last_settled: false,
            last_pass_restored: false,
        }
    }

    pub fn disabled(&self) -> bool {
        self.disabled
    }

    pub fn settled(&self) -> bool {
        self.last_settled
    }

    pub fn last_pass_restored(&self) -> bool {
        self.last_pass_restored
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
    /// it creates no set and no rule. Fails if `rules.json` can't be read, with the firewall and the
    /// file untouched: starting without it would undo a `disable` and then overwrite the file.
    pub fn startup(&mut self) -> std::io::Result<PassReport> {
        for tmp in [format!("{RULES_FILE}.tmp"), format!("{SNAP_FILE}.tmp")] {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = self.b.remove_file(&tmp);
        }
        self.load_rules()?;
        if !self.disabled {
            let mut created = Vec::new();
            for (d, ingress) in kernel_sets(&self.desired.pair_interfaces()) {
                if let SetCheck::Created = self.check_set(d, ingress.as_ref()) {
                    created.push((d.name, ingress));
                }
            }
            let timed: Vec<(&'static str, Option<IfName>)> = created
                .iter()
                .copied()
                .filter(|(n, _)| sets::TIMED.contains(n))
                .collect();
            if !timed.is_empty() {
                match snapshot::restore(&*self.b, &timed) {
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
        Ok(self.pass(Mode::Startup))
    }

    /// Loads `rules.json`. A missing, malformed or too large one leaves the engine without rules; any
    /// other failed read says nothing about the file and is returned.
    fn load_rules(&mut self) -> std::io::Result<()> {
        let bytes = match self.b.read_file(RULES_FILE, RULES_MAX) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                tracing::error!(error = %e, "rules.json is damaged; starting without rules");
                return Ok(());
            }
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("cannot read rules.json: {e}"),
                ));
            }
        };
        self.persisted = Some(bytes.clone());
        let file: RulesFile = match serde_json::from_slice(&bytes) {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(error = %e, "rules.json is malformed; starting without rules");
                return Ok(());
            }
        };
        self.disabled = file.disabled;
        self.dns_bypass = file.dns_bypass;
        if let Some(req) = file.apply {
            match Desired::from_request(&req) {
                Ok(d) => {
                    self.desired = d;
                    self.has_rules = true;
                }
                Err(e) => tracing::error!(error = %e, "rules.json holds an invalid apply; ignoring it"),
            }
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<(), String> {
        let f = RulesFile {
            version: RulesFile::VERSION,
            disabled: self.disabled,
            dns_bypass: self.dns_bypass,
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

    /// `apply`.
    pub fn apply(&mut self, req: &ApplyRequest) -> Result<ApplyResponse, HelperError> {
        let d = Desired::from_request(req).map_err(|message| HelperError {
            code: error_code::INVALID.into(),
            message,
        })?;
        Ok(self.apply_desired(d).0)
    }

    /// Socket requests have already been validated, without retaining their decoded strings.
    /// Returns the response and whether a full pass ran (`false` if resetting a newly protected
    /// interface's set failed before modifying state).
    fn apply_desired(&mut self, d: Desired) -> (ApplyResponse, bool) {
        // A crash after persisting a removal can strand the interface's sets in
        // the kernel. Never attach those permissions to a newly protected link.
        // Clear them before persisting the new policy so a restart retries this
        // step. Leave grants on continuously protected interfaces alone.
        let previous = self.desired.pair_interfaces();
        for link in d.pair_interfaces().iter().filter(|link| !previous.contains(link)) {
            for v4 in [true, false] {
                let name = sets::pair_set(v4, link);
                if let Err(e) = self.b.ipset_destroy(&name)
                    && !e.is_no_set()
                {
                    return (
                        ApplyResponse {
                            pending: vec![format!("reset:{name}:{}", e.reason())],
                            conditions: self.conditions(),
                            ..Default::default()
                        },
                        false,
                    );
                }
            }
        }
        self.desired = d;
        self.has_rules = true;
        self.persist_due = true;
        self.prune();
        let rep = self.pass(Mode::Apply);
        (self.response(rep), true)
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
        tracing::warn!("firewall disable requested, checking rule removal");
        self.response(rep)
    }

    /// `dns-bypass on|off` (local recovery, root only): with it on, port-53 traffic skips the
    /// nat table's `PREROUTING` rules (UniFi's DNS redirects, Picket's managed ones included),
    /// suspends `PICKET-DNS6`, and accepts non-WAN client `:53` traffic in the filter table
    /// (`INPUT` per non-WAN interface and non-WAN zone→External chains, leaving WAN-in drops and
    /// inter-VLAN isolation intact) through `PICKET-DNSBYPASS` in both families; off removes it.
    /// Needs neither core nor the controller, and no redirect or IPv6 reject check passes while
    /// it is on.
    pub fn dns_bypass(&mut self, on: bool) -> ApplyResponse {
        self.dns_bypass = on;
        self.persist_due = true;
        if on {
            // Removing PICKET-DNS6 intentionally during bypass must not count as drift repair on off.
            self.last_ok.retain(|k, _| !k.starts_with("dns6"));
        }
        self.last_emitted = None;
        let rep = self.pass(Mode::Apply);
        if on {
            tracing::warn!(
                "DNS bypass on: port-53 traffic skips nat rules and is accepted for non-WAN ingress/egress until `dns-bypass off`"
            );
        } else {
            tracing::info!("DNS bypass off");
        }
        self.response(rep)
    }

    /// Keeps `PICKET-DNSBYPASS` first in `f`'s nat `PREROUTING` while the bypass is on, and gone
    /// while it is off. `t`: the table as just read. Returns whether it changed the table.
    fn sync_bypass(&self, f: Family, t: &Table, pending: &mut Vec<String>) -> bool {
        let Some(text) = self.bypass_fix(t) else {
            return false;
        };
        if let Err(e) = self.b.restore(f, &text) {
            pending.push(format!("bypass{}:{}", f.digit(), e.code()));
        }
        true
    }

    /// Keeps scoped `PICKET-DNSBYPASS` jumps in `f`'s filter table (per non-WAN interface in
    /// `INPUT` and at the top of each non-WAN zone→External chain) while the bypass is on, and
    /// removes every `PICKET-DNSBYPASS` jump/chain while it is off. Returns `Some(true)` if
    /// restored successfully, `Some(false)` if restore failed, or `None` if no change was needed.
    fn sync_filter_bypass(&self, f: Family, t: &Table, pending: &mut Vec<String>) -> Option<bool> {
        let text = self.filter_bypass_fix(t)?;
        match self.b.restore(f, &text) {
            Ok(()) => Some(true),
            Err(e) => {
                pending.push(format!("bypass_filter{}:{}", f.digit(), e.code()));
                Some(false)
            }
        }
    }

    /// The nat restore that brings `t` to the bypass wanted, or None when it is there already.
    fn bypass_fix(&self, t: &Table) -> Option<String> {
        let mut desired: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if self.dns_bypass && t.chain("PREROUTING").is_some() {
            desired.insert("PREROUTING".into(), vec![format!("-j {BYPASS}")]);
        }
        self.bypass_fix_map("nat", &desired, t)
    }

    /// The filter restore that brings `t` to the scoped non-WAN bypass wanted, or None when it is
    /// there already. Never installs unconditional `INPUT` or `FORWARD` jumps (preserving WAN-in
    /// blocks and inter-VLAN isolation).
    fn filter_bypass_fix(&self, t: &Table) -> Option<String> {
        let mut desired: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if self.dns_bypass {
            let mut targets = layout::non_wan_dns_bypass_targets(t);
            for r in &self.desired.redirect {
                for iface in &r.interfaces {
                    if !targets.wan_ifaces.contains(iface) {
                        targets.input_ifaces.insert(iface.clone());
                    }
                }
            }
            for (iface, _) in &self.desired.interfaces {
                if !targets.wan_ifaces.contains(iface) {
                    targets.input_ifaces.insert(iface.clone());
                }
            }
            if t.chain("INPUT").is_some() && !targets.input_ifaces.is_empty() {
                let jumps: Vec<String> = targets
                    .input_ifaces
                    .iter()
                    .map(|iface| format!("-i {iface} -j {BYPASS}"))
                    .collect();
                desired.insert("INPUT".into(), jumps);
            }
            for ext_chain in targets.ext_chains {
                if t.chain(&ext_chain).is_some() {
                    desired.insert(ext_chain, vec![format!("-j {BYPASS}")]);
                }
            }
        }
        self.bypass_fix_map("filter", &desired, t)
    }

    fn bypass_fix_map(
        &self,
        table_name: &str,
        desired: &BTreeMap<String, Vec<String>>,
        t: &Table,
    ) -> Option<String> {
        const WANT_RULES: [&str; 2] = [
            "-p udp -m udp --dport 53 -j ACCEPT",
            "-p tcp -m tcp --dport 53 -j ACCEPT",
        ];
        let existing_jumps = bypass_existing_jumps(t);
        let mut text = format!("*{table_name}\n");
        if self.dns_bypass && !desired.is_empty() {
            if bypass_desired_in_place(t, desired, &existing_jumps, &WANT_RULES) {
                return None;
            }
            append_bypass_install(&mut text, desired, &existing_jumps, &WANT_RULES);
        } else {
            let has_chain = t.chain(BYPASS).is_some();
            if !has_chain && existing_jumps.is_empty() {
                return None;
            }
            append_bypass_remove(&mut text, &existing_jumps, has_chain);
        }
        text.push_str("COMMIT\n");
        Some(text)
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

    /// `remove`, with the service stopped: takes out every jump as `disable` and `dns-bypass off`
    /// do, then Picket's chains and sets by their fixed names. Writes nothing to the state
    /// directory, so the service would start with the rules it had. Returns what is left.
    pub fn remove(&mut self) -> Vec<String> {
        let unread = self.load_rules().err();
        let pairs = self.desired.pair_interfaces();
        self.desired = Desired::default();
        self.disabled = true;
        self.dns_bypass = false;
        let mut left = self.pass(Mode::Apply).pending;
        if let Some(e) = unread {
            left.push(format!("the ipsets of the interfaces it names: {e}"));
        }
        if self.copies.failed {
            left.push(format!("the chain {NAMES} in the mangle tables"));
        }
        for f in Family::BOTH {
            for t in [TableName::Filter, TableName::Nat] {
                if let Err(e) = self.remove_chains(f, t) {
                    left.push(format!("{} {} chains: {e}", f.label(), t.as_str()));
                }
            }
        }
        let mut names: BTreeSet<String> = std::mem::take(&mut self.pair_sets);
        names.extend(
            kernel_sets(&pairs)
                .into_iter()
                .map(|(d, i)| kernel_set(d.name, i.as_ref()).into_owned()),
        );
        for name in names {
            if let Err(e) = self.b.ipset_destroy(&name)
                && !e.is_no_set()
            {
                left.push(format!("ipset {name}: {e}"));
            }
        }
        left
    }

    /// The rules by which UniFi still redirects DNS to a listener on this gateway, in the kernel: it drops a
    /// deleted NAT rule only a few seconds later. A `DNAT` to any port but 53 counts, since the edge
    /// may have been moving to another one; a `REDIRECT` only to the edge's own port, and
    /// none in `DNSFILTER`, since UniFi's web and content filters keep such rules of their own. What the edge last asked for doesn't matter: it may have
    /// given a redirect up that UniFi hasn't dropped yet. A table or address list that can't be read is an error.
    pub fn redirects_left(&mut self) -> Result<Vec<String>, String> {
        self.load_rules().map_err(|e| e.to_string())?;
        let addrs = self.b.addresses().map_err(|e| e.to_string())?;
        let local = |to: &str| {
            to.parse::<std::net::SocketAddr>()
                .is_ok_and(|a| a.port() != 53 && addrs.iter().any(|i| i.addr == a.ip()))
        };
        let to_edge = |r: &Rule| {
            let Some(args) = r.args_text() else { return false };
            let words: Vec<&str> = args.split_whitespace().collect();
            let after = |name: &str| words.windows(2).find(|w| w[0] == name).map(|w| w[1]);
            after("--dport") == Some("53")
                && match r.target_name() {
                    Some("DNAT") => after("--to-destination").is_some_and(local),
                    Some("REDIRECT") => after("--to-ports")
                        .is_some_and(|p| self.desired.redirect.iter().any(|r| r.port.to_string() == p)),
                    _ => false,
                }
        };
        let mut left = Vec::new();
        for f in Family::BOTH {
            let t = self.read(f, TableName::Nat)?;
            left.extend(
                t.chains
                    .iter()
                    .filter(|c| c.name != "DNSFILTER")
                    .flat_map(|c| &c.rules)
                    .filter(|r| to_edge(r))
                    .filter_map(Rule::args_text),
            );
        }
        Ok(left)
    }

    /// Deletes Picket's chains from one table. The kernel refuses while a rule still jumps to one.
    fn remove_chains(&self, f: Family, table: TableName) -> Result<(), String> {
        let t = self.read(f, table)?;
        let ours: Vec<&str> = OUR_CHAINS
            .into_iter()
            .chain([BYPASS])
            .filter(|c| t.has_chain(c))
            .collect();
        if ours.is_empty() {
            return Ok(());
        }
        let mut text = format!("*{}\n", table.as_str());
        for c in &ours {
            text.push_str(&format!(":{c} - [0:0]\n-F {c}\n-X {c}\n"));
        }
        text.push_str("COMMIT\n");
        self.b.restore(f, &text).map_err(|e| e.to_string())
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

    /// At SIGTERM: write the snapshot, and take the rule for connection names away. A connection
    /// that wants it may not have ended yet, and the helper isn't there to look after it any more.
    pub fn shutdown(&mut self) {
        self.persist_if_due();
        match snapshot::write(&*self.b, &self.desired.pair_interfaces()) {
            Ok(n) => tracing::info!(entries = n, "snapshot written"),
            Err(e) => tracing::error!(error = %e, "cannot write the snapshot"),
        }
        self.set_copies(false);
    }

    /// Keys of every object the current rules want.
    fn desired_keys(&self) -> HashSet<String> {
        let mut k: HashSet<String> = kernel_sets(&self.desired.pair_interfaces())
            .into_iter()
            .map(|(d, i)| format!("set:{}", kernel_set(d.name, i.as_ref())))
            .collect();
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
        self.failed_sets.retain(|k| keep.contains(k));
        self.last_rules
            .retain(|(f, o), _| keep.contains(&internal_key(*f, o, None)));
    }

    /// Checks (and creates or replaces) `d`'s kernel set for `ingress`.
    fn check_set(&mut self, d: &SetDef, ingress: Option<&IfName>) -> SetCheck {
        let name = kernel_set(d.name, ingress);
        let spec = CreateSpec {
            name: name.to_string(),
            ..d.spec()
        };
        if per_interface(d) {
            self.pair_sets.insert(name.to_string());
        }
        match self.b.ipset_header(&name) {
            Ok(Some(h)) if compatible(&h, d) => SetCheck::Ok(h),
            Ok(Some(h)) => {
                // Ours by name but created differently (an older helper, or by hand). It can be
                // replaced only while no rule references it.
                if h.references == Some(0) {
                    if let Err(e) = self.b.ipset_destroy(&name) {
                        return SetCheck::Failed(format!("incompatible:{}", e.reason()));
                    }
                    match self.b.ipset_create(&spec) {
                        Ok(()) => SetCheck::Created,
                        Err(e) => SetCheck::Failed(e.reason()),
                    }
                } else {
                    SetCheck::Failed("incompatible".into())
                }
            }
            Ok(None) => match self.b.ipset_create(&spec) {
                Ok(()) => SetCheck::Created,
                Err(e) => SetCheck::Failed(e.reason()),
            },
            Err(e) => SetCheck::Failed(e.reason()),
        }
    }

    /// Destroys the per-device kernel sets of interfaces no longer protected, now that the
    /// chains no longer refer to them. One still referred to (the chain write failed) is tried
    /// again at the next pass.
    fn drop_stale_pair_sets(&mut self, pairs: &[IfName]) {
        let want: BTreeSet<String> = kernel_sets(pairs)
            .into_iter()
            .filter(|(d, _)| per_interface(d))
            .map(|(d, i)| kernel_set(d.name, i.as_ref()).into_owned())
            .collect();
        let stale: Vec<String> = self.pair_sets.difference(&want).cloned().collect();
        for name in stale {
            match self.b.ipset_destroy(&name) {
                Ok(()) => {
                    self.pair_sets.remove(&name);
                    self.last_ok.remove(&format!("set:{name}"));
                    self.failed_sets.remove(&format!("set:{name}"));
                }
                Err(e) if e.is_no_set() => {
                    self.pair_sets.remove(&name);
                    self.failed_sets.remove(&format!("set:{name}"));
                }
                Err(e) => {
                    tracing::debug!(set = %name, error = %e, "a per-device set no longer wanted can't be destroyed yet")
                }
            }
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
        let pairs = self.desired.pair_interfaces();
        for (i, chain) in [FWD, MON].into_iter().enumerate() {
            if let Some(p) = plan::final_return_packets(t, f, chain, &pairs) {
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
                .unwrap_or_else(PoisonError::into_inner)
                .add(add[0], add[1]);
        }
    }

    fn check_nat(
        &mut self,
        now: Duration,
        force: bool,
        addresses_read: bool,
        pending: &mut Vec<String>,
    ) -> bool {
        let checks = self.desired.redirect.clone();
        if !force
            && checks.is_empty()
            && self.removed_redirects.is_empty()
            && self.redirect_seen.is_empty()
            && self.pending_conntrack_flushes.is_empty()
            && !self.dns_bypass
            && !self.bypass_unsettled
            && self
                .last_nat_check
                .is_some_and(|t| now.saturating_sub(t) < NAT_CHECK)
        {
            return false;
        }
        self.last_nat_check = Some(now);
        let mut nat = self.read_nat_tables(pending);
        let desired_keys = desired_redirect_keys(&checks);
        let marks = self.read_marks(&nat.tables, &desired_keys);
        self.track_removed_redirects(&desired_keys, now);
        self.queue_bypass_flushes(&nat.bypass_changed, &desired_keys, now);
        if addresses_read {
            self.check_removed_redirects(&nat.tables, &marks, now);
        }
        self.dns6_moved = match nat.failed.remove(&Family::V6) {
            Some(e) => Err(e),
            None => Ok(self.moved_dns6(&nat.tables, now)),
        };
        self.flush_returned_dns6(now);
        if checks.is_empty() {
            self.redirect_cov = None;
            self.flush_pending_conntrack(now, pending);
            return nat.restored;
        }
        // A positive result can retire a working listener. Never use the
        // filter cache to prove a wildcard DNAT target is still local.
        let cov = if addresses_read {
            self.redirect_check(&nat.tables, &checks, &marks, now)
        } else {
            None
        };
        // Only this pass's read proves anything: a failed one reports the redirect unverified,
        // never its last result (the redirect or the listener it must reach may have changed).
        let f = Family::V4;
        let v = match (nat.failed.remove(&f), cov) {
            (Some(e), _) => Err(e),
            (None, Some(m)) => {
                self.note_redirect_coverage(f, &m, &desired_keys, now);
                Ok(m)
            }
            (None, None) => Err(self.missing_addrs_reason(now)),
        };
        if v.is_err() {
            // Queries may go elsewhere until the redirects are proven again.
            for seen in self.redirect_seen.values_mut().flatten() {
                seen.undecided = true;
            }
        }
        self.redirect_cov = Some(v);
        self.flush_pending_conntrack(now, pending);
        nat.restored
    }

    /// The tables that show who carries the hotspot portal's mark, for each checked family whose nat
    /// table matches it: without a UniFi guest network nothing more is read.
    fn read_marks(
        &self,
        tables: &[(Family, Table)],
        desired_keys: &BTreeMap<(Family, String), u16>,
    ) -> BTreeMap<Family, Result<Marks, String>> {
        let mut bridge = None;
        let mut out = BTreeMap::new();
        for (f, t) in tables {
            let checked = desired_keys
                .keys()
                .chain(self.redirect_seen.keys())
                .chain(self.removed_redirects.keys())
                .any(|(k, _)| k == f);
            if !checked || !uses_portal_mark(t) {
                continue;
            }
            let bridge = bridge.get_or_insert_with(|| self.read_bridge_tables().map(Arc::new));
            let marks = bridge.clone().and_then(|bridge| {
                Ok(Marks {
                    bridge,
                    raw: self.read_mark_table(*f, TableName::Raw)?,
                    mangle: self.read_mark_table(*f, TableName::Mangle)?,
                })
            });
            out.insert(*f, marks);
        }
        out
    }

    /// One iptables table that may set marks; `None` if the kernel doesn't have it.
    fn read_mark_table(&self, f: Family, name: TableName) -> Result<Option<Table>, String> {
        let why = match self.b.save(f, name) {
            Ok(text) => match Table::parse(&text) {
                Ok(t) if t.has_chain("PREROUTING") => return Ok(Some(t)),
                // iptables-nft-save succeeds without a chain for a table whose rules it can't show.
                Ok(_) => "its built-in chain is missing".to_string(),
                Err(e) => e.to_string(),
            },
            Err(e) if e.no_such_table() => return Ok(None),
            Err(e) => e.code().to_string(),
        };
        Err(format!(
            "the {} {} table can't be read ({why})",
            f.label(),
            name.as_str()
        ))
    }

    fn read_bridge_tables(&self) -> Result<Vec<BridgeTable>, String> {
        let mut out = Vec::with_capacity(BRIDGE_TABLES.len());
        let mut missing = false;
        for (name, entry) in BRIDGE_TABLES {
            match self.b.bridge_table(name) {
                Ok(text) => out.push(
                    BridgeTable::parse(&text, entry)
                        .map_err(|e| format!("the ebtables {name} table can't be read ({e})"))?,
                ),
                // Told apart from a refused read by another table that can be read.
                Err(e) if e.no_such_table() => missing = true,
                Err(e) => return Err(format!("the ebtables {name} table can't be read ({})", e.code())),
            }
        }
        if missing && out.is_empty() {
            return Err("the ebtables tables can't be read".into());
        }
        Ok(out)
    }

    fn read_nat_tables(&mut self, pending: &mut Vec<String>) -> NatRead {
        let mut tables = Vec::with_capacity(2);
        let mut failed = BTreeMap::new();
        // Until both tables read back the bypass as wanted (its removal included), the next
        // pass checks again rather than waiting for [`NAT_CHECK`].
        let mut unsettled = false;
        let mut restored = false;
        let mut bypass_changed = BTreeSet::new();
        for f in Family::BOTH {
            let read = match self.read(f, TableName::Nat) {
                Ok(t) if self.sync_bypass(f, &t, pending) => {
                    restored = true;
                    bypass_changed.insert(f);
                    let again = self.read(f, TableName::Nat);
                    if again.as_ref().is_ok_and(|t| self.bypass_fix(t).is_some()) {
                        unsettled = true;
                        let tag = format!("bypass{}:", f.digit());
                        if !pending.iter().any(|p| p.starts_with(&tag)) {
                            pending.push(format!("{tag}unconfirmed"));
                        }
                    }
                    again
                }
                r => r,
            };
            match read {
                Ok(t) => {
                    self.dnsfilter_nat.insert(f, layout::dnsfilter_active(&t));
                    tables.push((f, t));
                }
                Err(code) => {
                    unsettled = true;
                    // A family whose table can't be read keeps what its last read found: a
                    // failed read never clears a conflict.
                    pending.push(format!("nat{}:{code}", f.digit()));
                    failed.insert(f, format!("the {} nat table can't be read ({code})", f.label()));
                }
            }
        }
        self.bypass_unsettled = unsettled;
        NatRead {
            tables,
            failed,
            restored,
            bypass_changed,
        }
    }

    /// Moves any previously-redirected interface that left `desired.redirect` into
    /// `removed_redirects` so we flush conntrack once UniFi actually removes its DNAT rule.
    fn track_removed_redirects(&mut self, desired_keys: &BTreeMap<(Family, String), u16>, now: Duration) {
        let gone: Vec<((Family, String), Option<u16>)> = self
            .redirect_seen
            .iter()
            .filter(|(k, _)| !desired_keys.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.map(|r| r.port)))
            .collect();
        for (key, prev) in gone {
            self.redirect_seen.remove(&key);
            if let Some(port) = prev {
                self.removed_redirects.entry(key).or_insert((port, now));
            }
        }
        for key in desired_keys.keys() {
            self.removed_redirects.remove(key);
        }
        for r in self.desired.redirect.iter().flat_map(|r| &r.remote) {
            let nets = r.nets.iter().filter_map(|n| n.parse::<IpNet>().ok());
            self.tunnel_nets
                .insert(r.interface.clone(), nets.map(|n| n.trunc()).collect());
        }
        let watched = desired_keys.keys().chain(self.removed_redirects.keys());
        let watched: BTreeSet<_> = watched
            .chain(self.pending_conntrack_flushes.keys())
            .map(|(_, i)| i)
            .collect();
        self.tunnel_nets.retain(|i, _| watched.contains(i));
    }

    fn queue_conntrack_flush(&mut self, key: (Family, String), now: Duration, require_subnets: bool) {
        self.pending_conntrack_flushes
            .entry(key)
            .and_modify(|e| *e = PendingConntrack::new(now, e.require_subnets | require_subnets))
            .or_insert(PendingConntrack::new(now, require_subnets));
    }

    fn queue_bypass_flushes(
        &mut self,
        bypass_changed: &BTreeSet<Family>,
        desired_keys: &BTreeMap<(Family, String), u16>,
        now: Duration,
    ) {
        let mut redirect_targets = Vec::new();
        let mut iface_targets = Vec::new();
        for &f in bypass_changed {
            for (kf, iface) in desired_keys
                .keys()
                .chain(self.redirect_seen.keys())
                .chain(self.removed_redirects.keys())
            {
                if *kf == f {
                    redirect_targets.push((f, iface.clone()));
                }
            }
            for (iface, _) in &self.desired.interfaces {
                iface_targets.push((f, iface.clone()));
            }
        }
        for key in redirect_targets {
            self.queue_conntrack_flush(key, now, true);
        }
        for key in iface_targets {
            self.queue_conntrack_flush(key, now, false);
        }
    }

    fn note_redirect_coverage(
        &mut self,
        f: Family,
        m: &BTreeMap<String, Coverage>,
        desired_keys: &BTreeMap<(Family, String), u16>,
        now: Duration,
    ) {
        for (iface, coverage) in m {
            let key = (f, iface.clone());
            if matches!(coverage, Coverage::Missing(Some(_))) {
                // The redirect last seen may still be there, or queries may go elsewhere.
                if let Some(Some(seen)) = self.redirect_seen.get_mut(&key) {
                    seen.undecided = true;
                }
                continue;
            }
            let proven = *coverage != Coverage::Missing(None);
            let next = desired_keys
                .get(&key)
                .filter(|_| proven)
                .map(|&port| SeenRedirect {
                    port,
                    after_sign_in: *coverage == Coverage::AfterSignIn,
                    undecided: false,
                });
            let prev = self.redirect_seen.insert(key.clone(), next);
            if prev != Some(next) && (next.is_some() || matches!(prev, Some(Some(_)))) {
                self.queue_conntrack_flush(key, now, true);
            }
        }
    }

    fn missing_addrs_reason(&self, now: Duration) -> String {
        match &self.addrs {
            None => "the gateway's addresses can't be read".to_string(),
            Some((t, _)) => format!(
                "the gateway's addresses can't be read (the last read is {} s old)",
                now.saturating_sub(*t).as_secs()
            ),
        }
    }
}

/// A redirect as last verified. Flows older than a change of any field may still go where they
/// went before it, so a change flushes them.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SeenRedirect {
    port: u16,
    /// UniFi answers guests who haven't signed in.
    after_sign_in: bool,
    /// A later pass couldn't tell who carries the portal's mark, or couldn't read the nat table
    /// or the gateway's addresses.
    undecided: bool,
}

struct NatRead {
    tables: Vec<(Family, Table)>,
    failed: BTreeMap<Family, String>,
    restored: bool,
    bypass_changed: BTreeSet<Family>,
}

fn bypass_existing_jumps(t: &Table) -> BTreeMap<String, Vec<String>> {
    let mut existing = BTreeMap::new();
    for c in &t.chains {
        if c.name == BYPASS {
            continue;
        }
        let jumps: Vec<String> = c
            .rules
            .iter()
            .filter(|r| r.target_name() == Some(BYPASS))
            .filter_map(Rule::args_text)
            .collect();
        if !jumps.is_empty() {
            existing.insert(c.name.clone(), jumps);
        }
    }
    existing
}

fn bypass_chain_matches(t: &Table, want_rules: &[&str]) -> bool {
    t.chain(BYPASS).is_some_and(|c| {
        c.rules.len() == want_rules.len()
            && c.rules
                .iter()
                .zip(want_rules)
                .all(|(r, w)| r.args_text().is_some_and(|a| a.trim() == *w))
    })
}

fn bypass_desired_in_place(
    t: &Table,
    desired: &BTreeMap<String, Vec<String>>,
    existing_jumps: &BTreeMap<String, Vec<String>>,
    want_rules: &[&str],
) -> bool {
    if !bypass_chain_matches(t, want_rules) || existing_jumps.keys().any(|k| !desired.contains_key(k)) {
        return false;
    }
    desired.iter().all(|(cname, want_jumps)| {
        let cur_count = existing_jumps.get(cname).map_or(0, Vec::len);
        cur_count == want_jumps.len()
            && t.chain(cname).is_some_and(|c| {
                c.rules.len() >= want_jumps.len()
                    && c.rules
                        .iter()
                        .zip(want_jumps)
                        .all(|(r, w)| r.args_text().is_some_and(|a| a.trim() == w))
            })
    })
}

fn append_bypass_deletes(text: &mut String, existing_jumps: &BTreeMap<String, Vec<String>>) {
    for (cname, jumps) in existing_jumps {
        for j in jumps {
            text.push_str(&format!("-D {cname} {j}\n"));
        }
    }
}

fn append_bypass_install(
    text: &mut String,
    desired: &BTreeMap<String, Vec<String>>,
    existing_jumps: &BTreeMap<String, Vec<String>>,
    want_rules: &[&str],
) {
    text.push_str(&format!(":{BYPASS} - [0:0]\n-F {BYPASS}\n"));
    for r in want_rules {
        text.push_str(&format!("-A {BYPASS} {r}\n"));
    }
    append_bypass_deletes(text, existing_jumps);
    for (cname, want_jumps) in desired {
        for j in want_jumps.iter().rev() {
            text.push_str(&format!("-I {cname} 1 {j}\n"));
        }
    }
}

fn append_bypass_remove(text: &mut String, existing_jumps: &BTreeMap<String, Vec<String>>, has_chain: bool) {
    append_bypass_deletes(text, existing_jumps);
    if has_chain {
        text.push_str(&format!(":{BYPASS} - [0:0]\n-F {BYPASS}\n-X {BYPASS}\n"));
    }
}

fn desired_redirect_keys(checks: &[RedirectCheck]) -> BTreeMap<(Family, String), u16> {
    checks
        .iter()
        .flat_map(|r| {
            r.interfaces
                .iter()
                .map(move |i| ((Family::V4, i.clone()), r.port))
        })
        .collect()
}

impl<B: Backend> Engine<B> {
    fn check_removed_redirects(
        &mut self,
        tables: &[(Family, Table)],
        marks: &BTreeMap<Family, Result<Marks, String>>,
        now: Duration,
    ) {
        // The local bypass takes the queries before UniFi's rule, which then looks gone.
        if self.removed_redirects.is_empty() || self.dns_bypass || self.bypass_unsettled {
            return;
        }
        let Some((_, addrs)) = self.addrs.as_ref().filter(|(at, _)| *at == now) else {
            return;
        };
        let none = Ok(Marks::default());
        let mut done = Vec::new();
        let mut flush = Vec::new();
        for ((f, iface), &(port, since)) in &self.removed_redirects {
            // Without an address there is nothing to flush, and a rule for the one it had looks gone. A watch
            // that isn't new ends then: the interface may have left, and another network get its name. A tunnel
            // needs none.
            if !self.tunnel_nets.contains_key(iface) && !addrs.iter().any(|a| a.ifname == *iface) {
                if now.saturating_sub(since) >= REMOVED_REDIRECT_WATCH {
                    done.push((*f, iface.clone()));
                }
                continue;
            }
            let Some((_, table)) = tables.iter().find(|(tf, _)| tf == f) else {
                continue;
            };
            let marks = marks.get(f).unwrap_or(&none);
            let cov = redirect_coverage(table, *f, std::slice::from_ref(iface), port, addrs, marks);
            // Undecided (the hotspot portal's mark) isn't gone: it is looked at again.
            if cov.iter().all(|(_, c)| *c == Coverage::Missing(None)) {
                flush.push((*f, iface.clone()));
                done.push((*f, iface.clone()));
            }
        }
        for key in flush {
            self.queue_conntrack_flush(key, now, true);
        }
        for key in done {
            self.removed_redirects.remove(&key);
        }
    }

    fn flush_pending_conntrack(&mut self, now: Duration, pending: &mut Vec<String>) {
        if self.pending_conntrack_flushes.is_empty() {
            return;
        }
        let addrs_failed = pending.iter().any(|p| p.starts_with("addresses:"));
        let Some(addrs) = (!addrs_failed).then(|| self.fresh_addrs(now)).flatten() else {
            pending.push("conntrack:addresses_unavailable".into());
            return;
        };
        let entries: Vec<((Family, String), PendingConntrack)> = self
            .pending_conntrack_flushes
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let mut done = Vec::new();
        let mut waiting = Vec::new();
        // One call that hangs stands for the rest of this pass: they would hold up the engine
        // thread as long each.
        let mut hung = false;
        for ((f, iface), entry) in entries {
            let remote = self.tunnel_nets.get(&iface).into_iter().flatten();
            let nets: Vec<IpNet> = crate::iptables::nat::client_subnets(addrs, f, &iface)
                .into_iter()
                .filter(|n| !is_link_local(n))
                .chain(
                    remote
                        .copied()
                        .filter(|n| n.addr().is_ipv4() == (f == Family::V4)),
                )
                .collect();
            if nets.is_empty() {
                if entry.require_subnets && now.saturating_sub(entry.subnets_at) < CONNTRACK_FLUSH_RETRY {
                    pending.push(format!("conntrack{}:{iface}:no_subnets", f.digit()));
                } else {
                    done.push((f, iface));
                }
                continue;
            }
            let mut left = PendingConntrack {
                subnets_at: now,
                ..entry
            };
            if entry
                .stuck
                .is_none_or(|s| now.saturating_sub(s.tried) >= CONNTRACK_FLUSH_SLOW_RETRY)
            {
                let answering = own_v6_addrs(addrs, f, &iface);
                let flushed = if hung {
                    Err(ExecError::Timeout)
                } else {
                    self.b.flush_dns_conntrack(f, &nets, &answering)
                };
                hung = matches!(flushed, Err(ExecError::Timeout));
                match flushed {
                    Ok(()) => {
                        done.push((f, iface));
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            interface = %iface,
                            family = f.label(),
                            error = %e,
                            "failed to flush port-53 conntrack entries after DNS redirect change; retrying"
                        );
                        pending.push(format!("conntrack{}:{iface}:{}", f.digit(), e.code()));
                        left.stuck =
                            (now.saturating_sub(entry.since) >= CONNTRACK_FLUSH_RETRY).then(|| StuckFlush {
                                tried: now,
                                code: e.code(),
                            });
                    }
                }
            }
            waiting.push(((f, iface), left));
        }
        self.pending_conntrack_flushes.extend(waiting);
        for key in done {
            self.pending_conntrack_flushes.remove(&key);
        }
    }

    /// The IPv6 DNS reject interfaces with a NAT rule that sends queries past the reject, with why.
    fn moved_dns6(&self, tables: &[(Family, Table)], now: Duration) -> BTreeMap<String, String> {
        let Some((_, t)) = tables.iter().find(|(f, _)| *f == Family::V6) else {
            return BTreeMap::new();
        };
        let addrs = self.fresh_addrs(now).unwrap_or_default();
        let interfaces = self.desired.dns6_interfaces().into_iter();
        interfaces
            .filter_map(|i| {
                let port = dns6_moved_to(t, &i, addrs)?;
                let why = format!("UniFi's NAT rules may send IPv6 DNS to port {port}, past Picket's reject");
                Some((i, why))
            })
            .collect()
    }

    /// A client's connection from before keeps the port that a NAT rule gave it, also once the rule is
    /// gone, and gets past the reject. So it is flushed when an interface has no such rule any more. A
    /// table that couldn't be read in between says nothing. A network without IPv6 has none to flush.
    fn flush_returned_dns6(&mut self, now: Duration) {
        let Ok(moved) = &self.dns6_moved else { return };
        let moved: BTreeSet<String> = moved.keys().cloned().collect();
        let before = std::mem::replace(&mut self.dns6_moved_last, moved);
        let returned: Vec<String> = before.difference(&self.dns6_moved_last).cloned().collect();
        for iface in returned {
            self.queue_conntrack_flush((Family::V6, iface), now, false);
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

    /// Redirects need addresses read during this very pass.
    fn redirect_check(
        &self,
        tables: &[(Family, Table)],
        checks: &[RedirectCheck],
        marks: &BTreeMap<Family, Result<Marks, String>>,
        now: Duration,
    ) -> Option<BTreeMap<String, Coverage>> {
        let (_, addrs) = self.addrs.as_ref().filter(|(at, _)| *at == now)?;
        let (f, t) = tables.iter().find(|(f, _)| *f == Family::V4)?;
        let none = Ok(Marks::default());
        let marks = marks.get(f).unwrap_or(&none);
        let cov = checks
            .iter()
            .flat_map(|r| redirect_coverage(t, *f, &r.interfaces, r.port, addrs, marks));
        Some(cov.collect())
    }

    /// The gateway's cached interface addresses for filter-scope verification (source-scoped
    /// network blocks and IPv6 DNS reject proofs), reusable for up to [`ADDR_MAX_AGE`] (180 s,
    /// inclusive) after a failed refresh. Redirect proofs (`redirect_check` / `check_nat`) never
    /// use this cache and require a fresh read on the current pass.
    fn fresh_addrs(&self, now: Duration) -> Option<&[IfAddr]> {
        self.addrs
            .as_ref()
            .filter(|(t, _)| now.saturating_sub(*t) <= ADDR_MAX_AGE)
            .map(|(_, a)| a.as_slice())
    }

    /// Reads the gateway's addresses when the cached ones are older than [`ADDR_TTL`] (60 s) on
    /// a filter-only pass, or whenever `force` is set (unless already read in this pass).
    fn ensure_addrs(&mut self, now: Duration, force: bool, pending: &mut Vec<String>) {
        let age = self.addrs.as_ref().map(|(t, _)| now.saturating_sub(*t));
        if (force && age != Some(Duration::ZERO)) || age.is_none_or(|a| a >= ADDR_TTL) {
            self.read_addrs(now, pending);
        }
    }

    /// One family's network scopes for the filter plan: each protected or redirect interface's
    /// subnets (link-local excluded) and the members of the source sets its chain's denies use.
    /// Addresses older than [`ADDR_MAX_AGE`] are never used: a source-scoped rule then can't be
    /// verified against them ([`Scopes::unverified`]).
    fn scopes(&self, f: Family, table: &Table, now: Duration) -> Scopes {
        let mut sc = Scopes::default();
        let addrs = match self.fresh_addrs(now) {
            Some(a) => a,
            None => {
                sc.unverified = Some(match &self.addrs {
                    None => "the gateway's addresses can't be read".to_string(),
                    Some((t, _)) => format!(
                        "the gateway's addresses can't be read (the last read is {} s old)",
                        now.saturating_sub(*t).as_secs()
                    ),
                });
                &[][..]
            }
        };
        let subnets_of = |iface: &str| -> Vec<IpNet> {
            crate::iptables::nat::client_subnets(addrs, f, iface)
                .into_iter()
                .filter(|n| !is_link_local(n))
                .collect()
        };
        // The IPv6 DNS reject's proof needs a redirect network's sources whatever its
        // destination mode.
        for r in &self.desired.redirect {
            for iface in &r.interfaces {
                sc.subnets.insert(iface.clone(), subnets_of(iface));
            }
        }
        for (iface, mode) in &self.desired.interfaces {
            if *mode == FwMode::Off {
                continue;
            }
            sc.subnets.insert(iface.clone(), subnets_of(iface));
            for name in layout::source_sets(table, iface) {
                if let std::collections::hash_map::Entry::Vacant(e) = sc.sets.entry(name) {
                    let members = self
                        .read_local_set(f, e.key(), true)
                        .map(|v| v.iter().filter_map(|n| n.parse::<IpNet>().ok()).collect());
                    e.insert(members);
                }
            }
        }
        sc
    }

    /// Family `f`'s filter table can't be read, or a change to it can't be verified: forget
    /// everything learned from it (each network's place and state, local destinations,
    /// shadowed rules, the IPv6 DNS reject) and report every network of the family unavailable,
    /// with `why`. The other family keeps its own results.
    fn unverified(&mut self, f: Family, why: String) {
        self.local_dst.remove(&f);
        self.shadowed.remove(&f);
        let findings = self
            .desired
            .interfaces
            .iter()
            .filter(|(_, m)| *m != FwMode::Off)
            .map(|(i, m)| IfFinding::unverified(i, *m, why.clone()))
            .collect();
        self.findings.insert(f, findings);
        if f == Family::V6 {
            self.dns6_reached = Err(why);
        }
    }

    /// What the last pass proved of `iface`'s port-53 traffic ([`DnsCoverage::coverage`]), if
    /// anything, or why it couldn't tell: IPv4's redirect, or IPv6's reject.
    fn interception(&self, f: Family, iface: &str) -> Result<Option<&'static str>, &String> {
        if f == Family::V6 {
            let reached = self.dns6_reached.as_ref()?;
            if let Some(why) = self.dns6_moved.as_ref()?.get(iface) {
                return Err(why);
            }
            return Ok((reached.get(iface) == Some(&true)).then_some("reject"));
        }
        let Some(cov) = self.redirect_cov.as_ref() else {
            return Ok(None);
        };
        match cov.as_ref()?.get(iface) {
            Some(Coverage::Redirect) => Ok(Some("redirect")),
            Some(Coverage::AfterSignIn) => Ok(Some(AFTER_SIGN_IN)),
            Some(Coverage::Missing(Some(why))) => Err(why),
            Some(Coverage::Missing(None)) | None => Ok(None),
        }
    }

    fn dns_conditions(&self, c: &mut Conditions) {
        for f in Family::BOTH {
            for r in &self.desired.redirect {
                for iface in &r.interfaces {
                    let proven = self.interception(f, iface);
                    // While the bypass is wanted neither redirect nor IPv6 reject coverage counts,
                    // even if read back in place (insertion may have failed): recovery promises
                    // none is reported while bypass is active.
                    let (coverage, reason) = match proven {
                        _ if self.dns_bypass => (
                            "missing",
                            Some(
                                "the local DNS bypass is on. To end it, run /data/picket/bin/current/picket-edge-helper \
                                 dns-bypass off as root"
                                    .to_string(),
                            ),
                        ),
                        Ok(Some(AFTER_SIGN_IN)) => (
                            AFTER_SIGN_IN,
                            Some(
                                "UniFi's own resolver answers guests who haven't signed in at the hotspot portal"
                                    .to_string(),
                            ),
                        ),
                        Ok(Some(kind)) => (kind, None),
                        Ok(None) => ("missing", None),
                        Err(e) => ("missing", Some(e.clone())),
                    };
                    let flush = self.pending_conntrack_flushes.get(&(f, iface.clone()));
                    let conntrack_pending = flush.is_some();
                    let redirected = matches!(coverage, "redirect" | AFTER_SIGN_IN);
                    let stuck = flush.and_then(|e| e.stuck).filter(|_| redirected).map(|s| {
                        format!(
                            "DNS connections from before the redirect last changed can't be removed \
                             (conntrack: {}), so some clients may not reach Picket; it keeps trying",
                            s.code
                        )
                    });
                    let reason = match (reason, stuck) {
                        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
                        (a, b) => a.or(b),
                    };
                    c.dns_coverage.push(DnsCoverage {
                        interface: iface.clone(),
                        family: f.label().into(),
                        coverage: coverage.into(),
                        listener: redirected.then_some(ListenerTarget { port: r.port }),
                        conntrack_pending,
                        reason,
                    });
                }
            }
            if c.dns_coverage
                .iter()
                .any(|d| d.family == f.label() && d.coverage == "missing")
            {
                c.redirect_missing.push(f.label().into());
            }
        }
    }

    fn conditions(&self) -> Conditions {
        let mut c = Conditions {
            helper_disabled: self.disabled,
            dns_bypass: self.dns_bypass,
            zone_chains: self.zone_chains.clone(),
            ..Default::default()
        };
        self.dns_conditions(&mut c);
        if self.dnsfilter_filter.values().any(|d| *d) || self.dnsfilter_nat.values().any(|d| *d) {
            c.unifi_conflict.push("dnsfilter".into());
        }
        if self.shadowed.values().any(|s| *s) {
            c.unifi_conflict.push("shadowed_rules".into());
        }
        let mut unknown = BTreeSet::new();
        for (fam, fs) in &self.findings {
            for x in fs {
                let skip_v6 = *fam == Family::V6 && self.v6_unrouted.contains(&x.iface);
                if x.layout_unknown() && !skip_v6 {
                    unknown.insert(x.iface.clone());
                }
                if let Some(found) = x.found()
                    && !skip_v6
                {
                    c.fw_catch_all.push(CatchAllFinding {
                        interface: x.iface.clone(),
                        family: fam.label().into(),
                        found: found.as_str().into(),
                    });
                }
                let chain = match &x.catch_all {
                    CatchAll::At { chain, .. } | CatchAll::Partial { chain } => Some(chain.clone()),
                    CatchAll::Unknown(_) => None,
                };
                c.fw_networks.push(FwNetwork {
                    interface: x.iface.clone(),
                    family: fam.label().into(),
                    mode: x.mode,
                    state: if self.disabled { "unavailable" } else { x.state() }.into(),
                    chain,
                    block: x.place.block.clone(),
                    guards: u32::try_from(x.place.guards.len()).unwrap_or(u32::MAX),
                    reason: if self.disabled {
                        Some("helper disabled".into())
                    } else {
                        x.reason()
                    },
                });
            }
        }
        c.fw_layout_unknown = unknown.into_iter().collect();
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
                    let r = read
                        .entry(name)
                        .or_insert_with(|| self.read_local_set(f, name, false));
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

    /// Reads one of UniFi's sets as networks: a `…local_zoned_subnets` set, or a deny's source
    /// set. Only what a plain lookup means can be used: a `hash:net` or `hash:ip` set of the
    /// table's family, or a bounded `list:set` (as on UCG-Fiber 6.0.19, wrapping
    /// `UBIOS4local_zoned_subnets` and `UBIOS6local_zoned_subnets`) whose child sets of the
    /// requested family are `hash:net` / `hash:ip` (child sets of the other address family are
    /// ignored, as the kernel ignores them). Every member must decode and none may be `nomatch`
    /// (an exception inside a wider member), with at most [`MAX_LOCAL_DST_NETS`] networks.
    /// Anything else is reported, never partly used.
    ///
    /// `skip_macs` is for source sets: a `hash:mac` set names single devices, so it is known to
    /// cover no network, and a deny on it is one for part of a network. Local destinations must be
    /// complete, so there such a set is reported.
    fn read_local_set(&self, f: Family, name: &str, skip_macs: bool) -> Result<Vec<String>, String> {
        let family = match f {
            Family::V4 => SetFamily::Inet,
            Family::V6 => SetFamily::Inet6,
        };
        let mut state = LocalSetWalk {
            family,
            skip_macs,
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
        if state.skip_macs && h.type_name == "hash:mac" {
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

    /// Read-only 2 s netlink set check used between full table passes while the xtables lock
    /// watcher is healthy. Updates timed set fills, 80 % fill alarms and `engine_beat`. Returns
    /// `false` if any desired set is missing, incompatible or unreadable so the caller runs a
    /// full pass to recreate it and verify the referencing tables.
    fn sets_tick(&mut self) -> bool {
        let now = self.b.mono();
        let pairs = self.desired.pair_interfaces();
        let mut fills: HashMap<&'static str, u64> = HashMap::new();
        for (d, ingress) in kernel_sets(&pairs) {
            let name = kernel_set(d.name, ingress.as_ref());
            match self.b.ipset_header(&name) {
                Ok(Some(h)) if self.disabled || compatible(&h, d) => {
                    *fills.entry(d.name).or_default() += h.elements.unwrap_or(0) as u64;
                    if !self.disabled {
                        self.last_ok.insert(format!("set:{name}"), now);
                    }
                }
                _ if self.disabled => {}
                _ => return false,
            }
        }
        let timed_status = self.timed_fills(&fills);
        self.shared.update(|s| s.sets = timed_status);
        self.shared.beat(self.b.mono().as_secs());
        true
    }

    /// One full pass: sets, both families' chains and jumps (repaired and verified), the redirect
    /// and DNSFILTER checks, conditions and events.
    pub fn pass(&mut self, mode: Mode) -> PassReport {
        self.pass_with_nat(mode, mode != Mode::Reassert)
    }

    fn pass_with_nat(&mut self, mode: Mode, force_nat: bool) -> PassReport {
        // The rules (and the `disable` flag) are saved before the kernel is changed.
        self.persist_if_due();
        let now = self.b.mono();
        let mut rep = PassReport::default();
        let mut tables_ok = true;
        let pairs = self.desired.pair_interfaces();
        let timed_status = self.reconcile_sets(mode, now, &pairs, &mut rep, &mut tables_ok);

        // Chains and jumps, per family. Network blocks are verified against the interfaces'
        // subnets, so the addresses come first.
        let dns6 = self.desired.dns6_interfaces();
        let interfaces = self.desired.interfaces.clone();
        let addresses_read = self.refresh_pass_addrs(mode, now, &interfaces, &dns6, &mut rep.pending);
        let mut restored = false;
        for f in Family::BOTH {
            let fam_dns6 = if f == Family::V6 && !self.dns_bypass {
                dns6.as_slice()
            } else {
                &[]
            };
            restored |= self.reconcile_filter_family(f, now, &interfaces, fam_dns6, &mut rep, &mut tables_ok);
        }

        // Retire per-device sets for removed interfaces even while disabled, now that unused
        // chains have dropped their references, so re-adding an interface while disabled succeeds.
        self.drop_stale_pair_sets(&pairs);

        // Picket's own objects decide rules_ok (rule presence in `status`); address-read, persist
        // and nat failures stay in `pending` without clearing `rules_ok` unless a filter plan
        // itself could not verify a rule (`tables_ok == false`).
        rep.rules_ok = !self.disabled && tables_ok && rep.pending.iter().all(|p| p.starts_with("addresses:"));
        if self.persist_due {
            rep.pending.push("persist".into());
        }
        restored |= self.check_nat(now, force_nat, addresses_read, &mut rep.pending);
        // Last, so that it holds up nothing that filtering needs, and never among what is pending.
        restored |= self.sync_copies();
        self.last_pass_restored = restored;
        // An incomplete `disable` (jumps still seen on read-back) clears `tables_ok` even when
        // `pending` is empty, keeping the 2 s retry interval until removal is confirmed.
        self.last_settled = tables_ok
            && rep.pending.is_empty()
            && !self.persist_due
            && !self.bypass_unsettled
            && self
                .removed_redirects
                .values()
                .all(|(_, since)| now.saturating_sub(*since) >= REMOVED_REDIRECT_WATCH)
            // One tried only now and then doesn't keep the short interval.
            && self.pending_conntrack_flushes.values().all(|e| e.stuck.is_some());
        let cond = self.conditions();
        rep.conditions = cond.clone();
        self.publish_pass(mode, &rep, cond, timed_status);
        rep
    }

    /// Checks and creates desired kernel sets, returning the timed sets' fill summary.
    fn reconcile_sets(
        &mut self,
        mode: Mode,
        now: Duration,
        pairs: &[IfName],
        rep: &mut PassReport,
        tables_ok: &mut bool,
    ) -> Vec<SetStatus> {
        let mut fills: HashMap<&'static str, u64> = HashMap::new();
        // Sets: created when missing unless disabled; their fill either way (a per-device set's
        // fill is all its interfaces' together, the room the edge accounts for).
        for (d, ingress) in kernel_sets(pairs) {
            let name = kernel_set(d.name, ingress.as_ref());
            let key = format!("set:{name}");
            if self.disabled {
                if let Ok(Some(h)) = self.b.ipset_header(&name) {
                    if per_interface(d) {
                        self.pair_sets.insert(name.to_string());
                    }
                    *fills.entry(d.name).or_default() += h.elements.unwrap_or(0) as u64;
                }
                continue;
            }
            match self.check_set(d, ingress.as_ref()) {
                SetCheck::Ok(h) => {
                    *fills.entry(d.name).or_default() += h.elements.unwrap_or(0) as u64;
                    self.failed_sets.remove(&key);
                    // A fast-path `ensure` can hit `no_set` and record it after `Apply` already
                    // created the set on the engine thread; surface `recreated` on the follow-up
                    // pass so the edge still resends any refused grants.
                    if self.shared.take_no_set(&name)
                        && d.timed()
                        && mode != Mode::Startup
                        && !rep.recreated.iter().any(|r| r == d.name)
                    {
                        rep.recreated.push(d.name.to_string());
                    }
                    self.last_ok.insert(key, now);
                }
                SetCheck::Created => {
                    fills.entry(d.name).or_default();
                    let seen = self.last_ok.get(&key).copied();
                    let had_failure = self.failed_sets.remove(&key) | self.shared.take_no_set(&name);
                    if let Some(t) = seen {
                        rep.repaired.push(key.clone());
                        rep.gap = rep.gap.max(now.saturating_sub(t));
                    }
                    // A recreated set starts empty: the edge re-sends its entries for it. That
                    // holds for a set never seen in place too (its creation failed at start-up,
                    // `enable` after a disabled boot, or an earlier `Apply` / fast-path `no_set`
                    // failed); only start-up step 1 needs no notice, as the edge connects after
                    // it and seeds itself from `dump`.
                    // A newly protected interface's first set held nothing the edge must re-send
                    // unless an earlier creation or ensure already failed on it.
                    let added = per_interface(d) && seen.is_none() && !had_failure && mode == Mode::Apply;
                    if d.timed()
                        && mode != Mode::Startup
                        && !added
                        && !rep.recreated.iter().any(|r| r == d.name)
                    {
                        rep.recreated.push(d.name.to_string());
                    }
                    self.last_ok.insert(key, now);
                }
                SetCheck::Failed(r) => {
                    *tables_ok = false;
                    self.failed_sets.insert(key);
                    self.shared.take_no_set(&name);
                    rep.pending.push(format!("set:{name}:{r}"));
                }
            }
        }
        self.timed_fills(&fills)
    }

    /// The timed sets' fill summary from what was read of each, raising and clearing their alarms.
    fn timed_fills(&mut self, fills: &HashMap<&'static str, u64>) -> Vec<SetStatus> {
        let mut timed_status = Vec::new();
        for d in SETS.iter().filter(|d| d.timed()) {
            // Without a protected interface a per-device set has no kernel set and holds nothing.
            let fill = fills
                .get(d.name)
                .copied()
                .or_else(|| per_interface(d).then_some(0));
            if let Some(n) = fill {
                self.alarm(d.name, n, d.maxelem as u64);
                timed_status.push(SetStatus {
                    name: d.name.into(),
                    entries: n,
                    max: d.maxelem as u64,
                });
            }
        }
        timed_status
    }

    /// Reads fresh gateway addresses when redirects are configured, or refreshes the bounded
    /// subnet cache for filter scopes when stale or on non-reassert passes.
    fn refresh_pass_addrs(
        &mut self,
        mode: Mode,
        now: Duration,
        interfaces: &[(String, FwMode)],
        dns6: &[String],
        pending: &mut Vec<String>,
    ) -> bool {
        // A failed read must withhold redirect proof even if the clock has
        // not advanced. The filter can still use its bounded subnet cache.
        if self.desired.redirect.is_empty()
            && self.removed_redirects.is_empty()
            && self.redirect_seen.is_empty()
            && self.pending_conntrack_flushes.is_empty()
        {
            if interfaces.iter().any(|(_, m)| *m != FwMode::Off) || !dns6.is_empty() {
                self.ensure_addrs(now, mode != Mode::Reassert, pending);
            }
            false
        } else {
            self.read_addrs(now, pending)
        }
    }

    /// Reconciles one address family's filter table, returning whether `restore` was called.
    fn reconcile_filter_family(
        &mut self,
        f: Family,
        now: Duration,
        interfaces: &[(String, FwMode)],
        dns6: &[String],
        rep: &mut PassReport,
        tables_ok: &mut bool,
    ) -> bool {
        let mut table = match self.read(f, TableName::Filter) {
            Ok(t) => t,
            Err(code) => {
                *tables_ok = false;
                rep.pending.push(format!("save{}:{code}", f.digit()));
                self.unverified(
                    f,
                    format!("the {} filter table can't be read ({code})", f.label()),
                );
                return false;
            }
        };
        let mut bypass_restored = false;
        if let Some(ok) = self.sync_filter_bypass(f, &table, &mut rep.pending) {
            bypass_restored = true;
            if !ok {
                *tables_ok = false;
            }
            match self.read(f, TableName::Filter) {
                Ok(again) => {
                    if self.filter_bypass_fix(&again).is_some() {
                        *tables_ok = false;
                        let tag = format!("bypass_filter{}:", f.digit());
                        if !rep.pending.iter().any(|p| p.starts_with(&tag)) {
                            rep.pending.push(format!("{tag}unconfirmed"));
                        }
                    }
                    table = again;
                }
                Err(code) => {
                    *tables_ok = false;
                    rep.pending.push(format!("save{}:{code}", f.digit()));
                    self.unverified(
                        f,
                        format!("the {} filter table can't be read ({code})", f.label()),
                    );
                    return true;
                }
            }
        }
        self.account_counters(f, &table);
        self.dnsfilter_filter.insert(f, layout::dnsfilter_active(&table));
        if f == Family::V4 {
            let redirected = self.desired.redirect.iter().flat_map(|r| &r.interfaces);
            self.zone_chains = redirected
                .filter_map(|i| Some((i.clone(), layout::zone_chain(&table, i)?)))
                .collect();
        }
        let scopes = self.scopes(f, &table, now);
        let want = Want {
            family: f,
            interfaces,
            dns6,
            dns6_block_dot: !self.desired.unifi_dot_managed,
            disabled: self.disabled,
            scopes: &scopes,
        };
        let first = plan::plan(&table, &want);
        for name in &first.stale_pair_sets {
            self.pair_sets.insert(name.clone());
        }
        let mut last = first.clone();
        let (plan_restored, unverified, drifted) =
            self.apply_filter_restores(f, &want, &mut last, &mut rep.pending);
        if self.disabled && !first.stale_pair_sets.is_empty() && plan_restored {
            for c in [FWD, MON] {
                self.last_rules.remove(&(f, Obj::Chain(c)));
                self.last_ok.remove(&internal_key(f, &Obj::Chain(c), None));
            }
        }
        let restored = bypass_restored || plan_restored;
        if !last.all_ok() || last.restore.is_some() {
            *tables_ok = false;
        }
        rep.pending.extend(last.problems.iter().cloned());
        self.record_filter_repairs(f, now, &drifted, &last, rep);
        if let Some(why) = unverified {
            // Nothing read in this pass describes the table any more: none of it is reported,
            // only that the family is unverified, until a read succeeds.
            *tables_ok = false;
            self.unverified(f, why);
            return restored;
        }
        self.update_local_dst(f, &last.findings);
        self.findings.insert(f, last.findings.clone());
        self.shadowed.insert(f, last.shadowed);
        if f == Family::V6 {
            self.dns6_reached = Ok(last.dns6_reached.iter().cloned().collect());
            self.v6_unrouted = if scopes.unverified.is_none() {
                scopes
                    .subnets
                    .iter()
                    .filter(|(_, nets)| nets.is_empty())
                    .map(|(iface, _)| iface.clone())
                    .collect()
            } else {
                BTreeSet::new()
            };
        }
        restored
    }

    /// Writes planned filter restores and reads back to verify (at most twice), returning
    /// `(restored, unverified_reason, drifted)`: the last are the objects not in place before a
    /// write that didn't hold what was last written or verified either.
    fn apply_filter_restores(
        &mut self,
        f: Family,
        want: &Want<'_>,
        last: &mut plan::Plan,
        pending: &mut Vec<String>,
    ) -> (bool, Option<String>, Vec<(Obj, ObjState)>) {
        let mut restored = false;
        let mut unverified = None;
        let mut drifted: Vec<(Obj, ObjState)> = Vec::new();
        // Write, then read back to verify: UniFi may have changed the chain in between.
        for _ in 0..2 {
            let Some(text) = last.restore.clone() else { break };
            restored = true;
            for (o, st) in &last.states {
                let requested = self
                    .last_rules
                    .get(&(f, o.clone()))
                    .is_some_and(|r| last.held.get(o) == Some(r));
                if matches!(st, ObjState::Missing | ObjState::Misplaced)
                    && !requested
                    && !drifted.iter().any(|(d, _)| d == o)
                {
                    drifted.push((o.clone(), *st));
                }
            }
            if let Err(e) = self.b.restore(f, &text) {
                pending.push(format!("restore{}:{}", f.digit(), e.code()));
                // A failed restore (a timeout, say) may still have committed: the layout is
                // unknown until the next pass reads it.
                unverified = Some(format!(
                    "a change to the {} filter table failed ({}) and may have been applied in part",
                    f.label(),
                    e.code()
                ));
                tracing::warn!(family = f.label(), error = %e, "iptables-restore failed; retrying at the next re-assert");
                break;
            }
            for (o, st) in &last.states {
                if let (Obj::Chain(c), true) = (o, *st != ObjState::Ok) {
                    // Our chain was (re)written: its counters restart from zero.
                    self.counter_last.insert((f, c), 0);
                }
            }
            for (o, rules) in &last.wanted {
                self.last_rules.insert((f, o.clone()), rules.clone());
            }
            if f == Family::V6 && want.dns6.is_empty() && !want.disabled {
                // The write removed PICKET-DNS6 (the bypass is on): adding it again is no repair.
                self.last_ok.remove(&internal_key(f, &Obj::Chain(DNS6), None));
            }
            match self.read(f, TableName::Filter) {
                Ok(t) => *last = plan::plan(&t, want),
                Err(code) => {
                    // Read before the write: the table holds what was written now.
                    last.held.clear();
                    pending.push(format!("save{}:{code}", f.digit()));
                    unverified = Some(format!(
                        "the {} filter table can't be read back after a change ({code})",
                        f.label()
                    ));
                    break;
                }
            }
        }
        (restored, unverified, drifted)
    }

    /// Reports the `drifted` objects that are in place again, and remembers what is in place.
    fn record_filter_repairs(
        &mut self,
        f: Family,
        now: Duration,
        drifted: &[(Obj, ObjState)],
        last: &plan::Plan,
        rep: &mut PassReport,
    ) {
        let in_place: Vec<&Obj> = last
            .states
            .iter()
            .filter(|(_, st)| *st == ObjState::Ok)
            .map(|(o, _)| o)
            .collect();
        for (o, st) in drifted.iter().filter(|(o, _)| in_place.contains(&o)) {
            if let Some(t) = self.last_ok.get(&self.object_key(f, o)) {
                rep.repaired.push(label(f, o, *st));
                rep.gap = rep.gap.max(now.saturating_sub(*t));
            }
        }
        for o in in_place {
            self.last_ok.insert(self.object_key(f, o), now);
            if let Some(rules) = last.held.get(o) {
                self.last_rules.insert((f, o.clone()), rules.clone());
            }
        }
    }

    fn object_key(&self, f: Family, o: &Obj) -> String {
        let target = match o {
            Obj::Jump(i) => self.mode_target(i),
            _ => None,
        };
        internal_key(f, o, target)
    }

    fn update_local_dst(&mut self, f: Family, findings: &[IfFinding]) {
        let local = self.local_dst(f, findings);
        for l in &local {
            let before = self
                .local_dst
                .get(&f)
                .and_then(|v| v.iter().find(|p| p.interface == l.interface));
            if l.unavailable.is_some() && before.is_none_or(|p| p.unavailable != l.unavailable) {
                tracing::info!(
                    interface = %l.interface,
                    family = f.label(),
                    reason = l.unavailable.as_deref(),
                    "UniFi's local networks can't be read; every destination counts as blockable"
                );
            }
        }
        self.local_dst.insert(f, local);
    }

    fn publish_pass(&mut self, mode: Mode, rep: &PassReport, cond: Conditions, timed_status: Vec<SetStatus>) {
        let repaired = mode != Mode::Startup && (!rep.repaired.is_empty() || !rep.recreated.is_empty());
        #[expect(
            clippy::disallowed_methods,
            reason = "wall-clock timestamp for StatusResponse.last_repair in the standalone helper"
        )]
        let last_repair =
            repaired.then(|| picket_helper_api::format_rfc3339_secs(std::time::SystemTime::now()));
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
                since_verified_ms: u64::try_from(rep.gap.as_millis()).unwrap_or(u64::MAX),
                recreated_sets: rep.recreated.clone(),
            };
            tracing::warn!(
                missing = ?ev.missing,
                recreated = ?ev.recreated_sets,
                since_verified_ms = ev.since_verified_ms,
                "rules repaired"
            );
            self.shared.publish_repaired(&ev);
        }
        if self.last_emitted.as_ref() != Some(&cond) {
            self.shared.publish_conditions(&cond);
            self.last_emitted = Some(cond);
        }
        self.shared.beat(self.b.mono().as_secs());
    }
}

/// The gateway's IPv6 addresses on `iface` that no other interface holds. Every interface's
/// clients share the link-local prefix, so which of them a flow came from shows only in the
/// address that answers it.
fn own_v6_addrs(addrs: &[IfAddr], f: Family, iface: &str) -> Vec<IpAddr> {
    let (own, other): (Vec<&IfAddr>, Vec<&IfAddr>) = addrs
        .iter()
        .filter(|a| f == Family::V6 && a.addr.is_ipv6())
        .partition(|a| a.ifname == iface);
    own.iter()
        .map(|a| a.addr)
        .filter(|a| !other.iter().any(|o| o.addr == *a))
        .collect()
}

fn is_link_local(n: &IpNet) -> bool {
    match n {
        IpNet::V4(n) => n.addr().is_link_local(),
        IpNet::V6(n) => n.addr().is_unicast_link_local(),
    }
}

/// Requests to the engine thread.
pub enum Cmd {
    /// A socket `apply` is waiting in [`Shared::take_apply`]: only a wake, since the engine
    /// also looks there before every command.
    ApplyPending,
    Disable(oneshot::Sender<ApplyResponse>),
    Enable(oneshot::Sender<ApplyResponse>),
    DnsBypass(bool, oneshot::Sender<ApplyResponse>),
    /// A connection asked for the rule for connection names, or no longer does
    /// ([`Shared::copies_wanted`]).
    Copies(oneshot::Sender<RuleResponse>),
    /// Coalesced wake for external triggers stored in [`Shared::take_wake`].
    Trigger,
    Shutdown(oneshot::Sender<()>),
}

fn table_interval(watch_healthy: bool, settled: bool) -> Duration {
    if watch_healthy && settled {
        HEALTHY_REASSERT
    } else {
        REASSERT
    }
}

/// Pure deadline schedule for the engine thread: separates fast 2 s netlink set checks from
/// full table passes (10 s healthy backstop when the lock watcher is active, 2 s fallback
/// otherwise), debounces xtables lock bursts, keeps UniFi state-file follow-ups, and prevents
/// self-restore spin loops without dropping concurrent writes.
#[derive(Debug)]
struct Schedule {
    next_sets: Instant,
    next_table: Instant,
    lock_first: Option<Instant>,
    lock_due: Option<Instant>,
    state_due: Option<Instant>,
    state_follow_up: Option<Instant>,
    immediate_due: Option<Instant>,
    last_table_end: Instant,
    last_self_restore: Option<Instant>,
    /// Whether the rule for connection names is still wanted is to be looked at.
    copies: bool,
}

impl Schedule {
    fn new(now: Instant, watch_healthy: bool, settled: bool, startup_restored: bool) -> Self {
        let table_period = table_interval(watch_healthy, settled);
        Self {
            next_sets: now + REASSERT,
            next_table: now + table_period,
            lock_first: None,
            lock_due: None,
            state_due: None,
            state_follow_up: None,
            immediate_due: None,
            last_table_end: now,
            last_self_restore: startup_restored.then_some(now),
            copies: false,
        }
    }

    fn apply_wake(&mut self, bits: u8, now: Instant) {
        if bits == 0 {
            return;
        }
        self.copies |= bits & WAKE_COPIES != 0;
        let min_next = self.last_table_end + MIN_GAP;
        if bits & (WAKE_FAST | WAKE_WATCH_EVENT) != 0 {
            let due = now.max(min_next);
            self.immediate_due = Some(self.immediate_due.map_or(due, |d| d.min(due)));
        }
        if bits & WAKE_STATE != 0 {
            let soon = (now + STATE_DEBOUNCE).max(min_next);
            self.state_due = Some(self.state_due.map_or(soon, |d| d.min(soon)));
            self.state_follow_up = Some(soon + STATE_FOLLOW_UP);
        }
        if bits & WAKE_LOCK != 0 {
            if self
                .last_self_restore
                .is_some_and(|t| now.saturating_duration_since(t) <= SELF_RESTORE_WINDOW)
            {
                // Our own restore just released the lock: schedule a triggered verification pass
                // (checking both filter and nat) at REASSERT (2 s) rather than spinning on
                // immediate debounces or deferring a concurrent foreign write to 10 s / 60 s.
                let verify_at = self.next_sets.max(min_next);
                self.lock_due = Some(self.lock_due.map_or(verify_at, |d| d.min(verify_at)));
            } else {
                let first = *self.lock_first.get_or_insert(now);
                let debounced = (now + LOCK_DEBOUNCE).min(first + LOCK_MAX_WAIT);
                self.lock_due = Some(debounced.max(min_next));
            }
        }
    }

    fn has_due_trigger(&self, now: Instant) -> bool {
        self.next_trigger_due().is_some_and(|d| d <= now)
    }

    fn table_due(&self, now: Instant) -> bool {
        now >= self.next_table
    }

    fn next_trigger_due(&self) -> Option<Instant> {
        [
            self.lock_due,
            self.state_due,
            self.state_follow_up,
            self.immediate_due,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn next_deadline(&self) -> Instant {
        let periodic = self.next_sets.min(self.next_table);
        self.next_trigger_due().map_or(periodic, |t| periodic.min(t))
    }

    fn on_table_pass_done(
        &mut self,
        start: Instant,
        end: Instant,
        restored: bool,
        settled: bool,
        watch_healthy: bool,
        from_command: bool,
    ) {
        self.last_table_end = end;
        self.last_self_restore = restored.then_some(end);
        let min_next = end + MIN_GAP;
        if self.lock_due.is_some_and(|d| d <= start) {
            self.lock_first = None;
            self.lock_due = None;
        } else if let Some(d) = self.lock_due.as_mut() {
            *d = (*d).max(min_next);
        }
        if self.state_due.is_some_and(|d| d <= start) {
            self.state_due = None;
        } else if let Some(d) = self.state_due.as_mut() {
            *d = (*d).max(min_next);
        }
        if self.state_follow_up.is_some_and(|d| d <= start) {
            self.state_follow_up = None;
        } else if let Some(d) = self.state_follow_up.as_mut() {
            *d = (*d).max(min_next);
        }
        if self.immediate_due.is_some_and(|d| d <= start) {
            self.immediate_due = None;
        } else if let Some(d) = self.immediate_due.as_mut() {
            *d = (*d).max(min_next);
        }
        let period = table_interval(watch_healthy, settled);
        self.next_sets = if from_command {
            end + REASSERT
        } else {
            (start + REASSERT).max(min_next)
        };
        self.next_table = if from_command {
            end + period
        } else {
            (start + period).max(min_next)
        };
    }

    fn on_sets_tick_done(&mut self, start: Instant, end: Instant) {
        self.next_sets = (start + REASSERT).max(end + MIN_GAP);
    }
}

/// Runs a command that may execute a full table pass. Re-arms any unhealthy lock watcher *before*
/// the pass so a write between the table read and re-arming is never hidden for 10 s, and leaves
/// `sched` untouched if the command returned early without running a pass (e.g. a refused `apply`).
fn run_command_pass<B: Backend>(
    engine: &mut Engine<B>,
    watcher: &mut Option<LockWatch>,
    sched: &mut Schedule,
    run: impl FnOnce(&mut Engine<B>) -> (ApplyResponse, bool),
) -> ApplyResponse {
    let start = Instant::now();
    let armed_before = watcher.as_mut().is_some_and(LockWatch::maintain);
    let (resp, ran_pass) = run(engine);
    if ran_pass {
        let end = Instant::now();
        let watch_healthy = armed_before && watcher.as_ref().is_some_and(LockWatch::is_healthy);
        sched.on_table_pass_done(
            start,
            end,
            engine.last_pass_restored(),
            engine.settled(),
            watch_healthy,
            true,
        );
    }
    resp
}

/// Reads the next engine command: after an `apply`, drains coalesced wakes without waiting and
/// returns at most one non-wake command before checking the apply slot again; otherwise waits up
/// to `sched.next_deadline()`.
fn recv_next_cmd(
    rx: &Receiver<Cmd>,
    shared: &Shared,
    sched: &mut Schedule,
    applied: bool,
) -> Result<Cmd, RecvTimeoutError> {
    if !applied {
        return rx.recv_timeout(sched.next_deadline().saturating_duration_since(Instant::now()));
    }
    for _ in 0..=CMD_QUEUE {
        match rx.try_recv() {
            Ok(Cmd::ApplyPending) => {}
            Ok(Cmd::Trigger) => {
                let bits = shared.take_wake();
                if bits != 0 {
                    sched.apply_wake(bits, Instant::now());
                }
            }
            Ok(cmd) => return Ok(cmd),
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
        }
    }
    Err(RecvTimeoutError::Timeout)
}

/// Handles a periodic or trigger deadline expiry: maintains the lock watcher when needed, runs a
/// read-only 2 s netlink set check when healthy and idle, or runs a full table pass otherwise.
fn handle_timeout<B: Backend>(engine: &mut Engine<B>, watcher: &mut Option<LockWatch>, sched: &mut Schedule) {
    let start = Instant::now();
    let trigger_due = sched.has_due_trigger(start);
    let table_due = sched.table_due(start);
    let watch_healthy = watcher.as_mut().is_some_and(|w| {
        if trigger_due || table_due || !w.is_healthy() {
            w.maintain()
        } else {
            w.is_healthy()
        }
    });
    let need_full = trigger_due || table_due || !watch_healthy || !engine.settled() || !engine.sets_tick();
    if need_full {
        let _ = engine.pass_with_nat(Mode::Reassert, trigger_due);
        let end = Instant::now();
        let still_healthy = watch_healthy && watcher.as_ref().is_some_and(LockWatch::is_healthy);
        sched.on_table_pass_done(
            start,
            end,
            engine.last_pass_restored(),
            engine.settled(),
            still_healthy,
            false,
        );
    } else {
        sched.on_sets_tick_done(start, Instant::now());
    }
}

/// What goes ahead of the next command: the newest waiting `apply`, then what is due, once. So neither
/// commands that keep coming nor refused applies hold a due pass off, and after it the queue has its
/// turn. Returns whether an `apply` was waiting.
fn before_next_cmd<B: Backend>(
    engine: &mut Engine<B>,
    watcher: &mut Option<LockWatch>,
    sched: &mut Schedule,
) -> bool {
    let bits = engine.shared.take_wake();
    if bits != 0 {
        sched.apply_wake(bits, Instant::now());
    }
    // When the queue was full its wake was dropped, and the commands still queued bring the engine
    // back here.
    let apply = engine.shared.take_apply();
    let applied = apply.is_some();
    if let Some(p) = apply {
        let response = run_command_pass(engine, watcher, sched, |e| e.apply_desired(*p.desired));
        for w in p.waiters {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = w.send(response.clone());
        }
    }
    if sched.next_deadline() <= Instant::now() {
        handle_timeout(engine, watcher, sched);
    }
    if std::mem::take(&mut sched.copies) {
        // By what is wanted now: a connection may have asked for it again.
        engine.sync_copies();
    }
    applied
}

/// The engine thread without a lock watcher (2 s table re-asserts). Runs until `Shutdown` or
/// until every sender is gone; writes the snapshot on the way out.
pub fn run<B: Backend>(engine: Engine<B>, rx: Receiver<Cmd>) {
    run_with_watcher(engine, rx, None);
}

/// The engine thread: commands, coalesced watcher triggers, 2 s set checks and the periodic table
/// backstop (10 s while `watcher` is healthy and rules are settled, 2 s otherwise).
///
/// Stops on `Cmd::Shutdown`, or on channel disconnect when `watcher` is `None` (a live
/// [`LockWatch`] retains a sender clone for inotify callbacks, so callers with a watcher stop
/// the loop via `Cmd::Shutdown`).
pub fn run_with_watcher<B: Backend>(
    mut engine: Engine<B>,
    rx: Receiver<Cmd>,
    mut watcher: Option<LockWatch>,
) {
    let close = CloseOnExit::new(rx, engine.shared.clone());
    let rx = &close.rx;
    let init_healthy = watcher.as_ref().is_some_and(LockWatch::is_healthy);
    let mut sched = Schedule::new(
        Instant::now(),
        init_healthy,
        engine.settled(),
        engine.last_pass_restored(),
    );
    loop {
        let applied = before_next_cmd(&mut engine, &mut watcher, &mut sched);
        match recv_next_cmd(rx, &engine.shared, &mut sched, applied) {
            // A deadline that passed meanwhile is met before the next command.
            Ok(Cmd::ApplyPending) | Ok(Cmd::Trigger) | Err(RecvTimeoutError::Timeout) => {}
            Ok(Cmd::Disable(tx)) => {
                let resp = run_command_pass(&mut engine, &mut watcher, &mut sched, |e| (e.disable(), true));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(resp);
            }
            Ok(Cmd::Enable(tx)) => {
                let resp = run_command_pass(&mut engine, &mut watcher, &mut sched, |e| (e.enable(), true));
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(resp);
            }
            Ok(Cmd::DnsBypass(on, tx)) => {
                let resp = run_command_pass(&mut engine, &mut watcher, &mut sched, |e| {
                    (e.dns_bypass(on), true)
                });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(resp);
            }
            Ok(Cmd::Copies(tx)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(engine.copies());
            }
            Ok(Cmd::Shutdown(tx)) => {
                engine.shutdown();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(());
                return;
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

    /// A set of Picket's name is used only when it can hold what Picket puts there.
    #[test]
    fn a_set_of_another_kind_is_not_used() {
        let d = &SETS[0];
        let made = SetHeader {
            name: d.name.into(),
            type_name: d.set_type.name().into(),
            family: Some(d.family),
            maxelem: Some(d.maxelem),
            timeout: d.timeout,
            ..SetHeader::default()
        };
        assert!(compatible(&made, d));
        // An old kernel doesn't tell its size.
        assert!(compatible(
            &SetHeader {
                maxelem: None,
                ..made.clone()
            },
            d
        ));
        let changes: [fn(&mut SetHeader); 5] = [
            |h| h.type_name = "hash:ip".into(),
            |h| h.family = Some(SetFamily::Inet6),
            |h| h.family = None,
            |h| h.timeout = None,
            |h| h.maxelem = Some(10),
        ];
        for change in changes {
            let mut other = made.clone();
            change(&mut other);
            assert!(!compatible(&other, d), "{other:?}");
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
        assert!(bytes < picket_helper_api::helper::MAX_FRAME / 2, "{bytes} bytes");
    }

    #[test]
    fn schedule_separates_set_ticks_and_healthy_table_backstop() {
        let t0 = Instant::now();
        let mut s = Schedule::new(t0, true, true, false);
        assert_eq!(s.next_sets, t0 + REASSERT);
        assert_eq!(s.next_table, t0 + HEALTHY_REASSERT);
        assert_eq!(s.next_deadline(), t0 + REASSERT);
        assert!(!s.table_due(t0 + REASSERT));
        s.on_sets_tick_done(t0 + REASSERT, t0 + REASSERT + Duration::from_millis(1));
        assert_eq!(s.next_sets, t0 + REASSERT * 2);
        assert!(!s.table_due(t0 + REASSERT * 4));
        assert!(s.table_due(t0 + HEALTHY_REASSERT));
        // Unhealthy watch or unsettled rules drop immediately to 2 s.
        let degraded = Schedule::new(t0, false, true, false);
        assert_eq!(degraded.next_table, t0 + REASSERT);
        let unsettled = Schedule::new(t0, true, false, false);
        assert_eq!(unsettled.next_table, t0 + REASSERT);
    }

    #[test]
    fn schedule_debounces_lock_bursts_and_caps_wait() {
        let t0 = Instant::now();
        let mut s = Schedule::new(t0, true, true, false);
        let burst_start = t0 + Duration::from_secs(3);
        s.apply_wake(WAKE_LOCK, burst_start);
        assert_eq!(s.lock_due, Some(burst_start + LOCK_DEBOUNCE));
        // Further closes push the deadline forward...
        s.apply_wake(WAKE_LOCK, burst_start + Duration::from_millis(100));
        assert_eq!(
            s.lock_due,
            Some(burst_start + Duration::from_millis(100) + LOCK_DEBOUNCE)
        );
        // ...but never past LOCK_MAX_WAIT from the first close in the burst.
        s.apply_wake(WAKE_LOCK, burst_start + Duration::from_millis(400));
        assert_eq!(s.lock_due, Some(burst_start + LOCK_MAX_WAIT));
        assert!(!s.has_due_trigger(burst_start + Duration::from_millis(499)));
        assert!(s.has_due_trigger(burst_start + LOCK_MAX_WAIT));
        let pass_start = burst_start + LOCK_MAX_WAIT;
        let pass_end = pass_start + Duration::from_millis(20);
        s.on_table_pass_done(pass_start, pass_end, false, true, true, false);
        assert_eq!(s.lock_due, None);
        assert_eq!(s.lock_first, None);
    }

    #[test]
    fn schedule_handles_self_restore_without_spinning_or_ten_second_deferral() {
        let t0 = Instant::now();
        let mut s = Schedule::new(t0, true, true, true);
        // Lock close right after our own restore: schedules a triggered verification pass (so
        // both filter and nat are verified) at REASSERT (2 s), not an immediate debounce and not
        // deferred to HEALTHY_REASSERT (10 s) or NAT_CHECK (60 s).
        s.apply_wake(WAKE_LOCK, t0 + Duration::from_millis(5));
        assert_eq!(s.lock_due, Some(t0 + REASSERT));
        assert!(s.has_due_trigger(t0 + REASSERT));
        assert!(!s.has_due_trigger(t0 + Duration::from_millis(1999)));
        // A lock close past SELF_RESTORE_WINDOW debounces normally (still respecting MIN_GAP).
        let foreign = t0 + SELF_RESTORE_WINDOW + Duration::from_millis(50);
        s.apply_wake(WAKE_LOCK, foreign);
        assert_eq!(s.lock_due, Some((foreign + LOCK_DEBOUNCE).max(t0 + MIN_GAP)));
        // Watch-loss/overflow events never get deferred by SELF_RESTORE_WINDOW.
        let mut s2 = Schedule::new(t0, true, true, true);
        s2.apply_wake(WAKE_WATCH_EVENT, t0 + Duration::from_millis(5));
        assert_eq!(s2.immediate_due, Some(t0 + MIN_GAP));
    }

    #[test]
    fn schedule_preserves_state_follow_up_and_enforces_min_gap() {
        let t0 = Instant::now();
        let mut s = Schedule::new(t0, true, true, false);
        let at = t0 + Duration::from_secs(3);
        s.apply_wake(WAKE_STATE, at);
        assert_eq!(s.state_due, Some(at + STATE_DEBOUNCE));
        assert_eq!(s.state_follow_up, Some(at + STATE_DEBOUNCE + STATE_FOLLOW_UP));
        // Running the initial pass clears state_due but keeps the +1 s follow-up.
        let start = at + STATE_DEBOUNCE;
        s.on_table_pass_done(start, start + Duration::from_millis(10), false, true, true, false);
        assert_eq!(s.state_due, None);
        assert_eq!(s.state_follow_up, Some(at + STATE_DEBOUNCE + STATE_FOLLOW_UP));
    }

    /// A started engine with nothing left to do, and its schedule.
    fn started() -> (
        Arc<crate::fake::FakeBackend>,
        Engine<crate::fake::FakeBackend>,
        Schedule,
    ) {
        let b = Arc::new(crate::fake::FakeBackend::new());
        let mut e = Engine::new(b.clone(), Shared::new());
        e.startup().unwrap();
        let sched = Schedule::new(Instant::now(), false, e.settled(), false);
        (b, e, sched)
    }

    /// How many passes read the tables so far.
    fn reads(b: &crate::fake::FakeBackend) -> usize {
        b.st().saves.len()
    }

    #[test]
    fn a_due_pass_goes_before_the_next_command_and_only_once() {
        let (b, mut e, mut sched) = started();
        let (tx, rx) = sync_channel(CMD_QUEUE);
        for _ in 0..3 {
            tx.try_send(Cmd::Copies(oneshot::channel().0)).unwrap();
        }
        let before = reads(&b);
        sched.next_table = Instant::now();
        assert!(!before_next_cmd(&mut e, &mut None, &mut sched));
        assert!(reads(&b) > before, "the due pass");
        assert!(
            sched.next_deadline() >= sched.last_table_end + MIN_GAP,
            "the queue's turn"
        );
        // No command was taken for it, and the first is there without a wait.
        let shared = e.shared.clone();
        for _ in 0..3 {
            let cmd = recv_next_cmd(&rx, &shared, &mut sched, true);
            assert!(matches!(cmd, Ok(Cmd::Copies(_))));
        }
    }

    #[test]
    fn a_refused_apply_does_not_hold_a_due_pass_off() {
        let (b, mut e, mut sched) = started();
        let one = [("br0".to_owned(), FwMode::Enforce)];
        // The set of an earlier run can't be cleared: refused before anything changes.
        let set = sets::pair_set(true, &IfName::new("br0").unwrap());
        b.put_set(&set, SetType::HashNetNet, SetFamily::Inet, &[]);
        let rule = format!(
            "*filter
:OTHER - [0:0]
-A OTHER -m set --match-set {set} src,dst -j ACCEPT
COMMIT
"
        );
        b.set_table(Family::V4, TableName::Filter, &rule);
        let desired = Desired {
            interfaces: one.to_vec(),
            ..Desired::default()
        };
        let (tx, mut answer) = oneshot::channel();
        assert!(e.shared.put_apply(Box::new(desired), tx));
        let before = reads(&b);
        sched.next_table = Instant::now();
        assert!(before_next_cmd(&mut e, &mut None, &mut sched));
        assert!(!answer.try_recv().unwrap().ok);
        assert!(reads(&b) > before, "the due pass");
    }

    #[test]
    fn a_closed_connections_wish_goes_by_what_is_wanted_when_it_is_looked_at() {
        let (b, mut e, mut sched) = started();
        let there = |b: &crate::fake::FakeBackend| {
            let t = b.table(Family::V4, TableName::Mangle);
            t.chain(NAMES).is_some()
        };
        let shared = e.shared.clone();
        let (tx, rx) = sync_channel(CMD_QUEUE);
        let first = shared.want_copies();
        assert!(e.copies().in_place && there(&b));
        // Closed, and another one asks before the engine looks.
        drop(first);
        for _ in 0..2 * CMD_QUEUE {
            crate::watch::wake(&shared, &tx, WAKE_COPIES);
        }
        let second = shared.want_copies();
        before_next_cmd(&mut e, &mut None, &mut sched);
        assert!(there(&b), "wanted again");
        assert!(matches!(rx.try_recv(), Ok(Cmd::Trigger)));
        assert!(
            rx.try_recv().is_err(),
            "however many closed, one place in the queue"
        );

        // Taken while the queue is drained after an apply, the wish isn't lost either.
        drop(second);
        crate::watch::wake(&shared, &tx, WAKE_COPIES);
        assert!(recv_next_cmd(&rx, &shared, &mut sched, true).is_err());
        assert!(there(&b));
        before_next_cmd(&mut e, &mut None, &mut sched);
        assert!(!there(&b));
    }
}
