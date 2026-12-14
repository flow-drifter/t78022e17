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
    ApplyRequest, ApplyResponse, CatchAllFinding, Conditions, DnsCoverage, FwNetwork, HelperError, IfName,
    LocalDst, MAX_LOCAL_DST_NETS, MAX_LOCAL_DST_TOTAL, RedirectCheck, RulesRepaired, SetStatus, error_code,
    sets,
};
use tokio::sync::oneshot;

use crate::backend::{Backend, kernel_set};
use crate::ipset::{CreateSpec, SetFamily, SetHeader, SetType};
use crate::iptables::layout::{self, CatchAll, DNS6, FWD, Found, MON, Platform, Scopes};
use crate::iptables::model::{Rule, Table};
use crate::iptables::nat::{IfAddr, redirect_coverage};
use crate::iptables::plan::{self, IfFinding, Obj, ObjState, Want};
use crate::iptables::{Family, TableName};
use crate::rules::{Desired, RULES_FILE, RULES_MAX, RulesFile};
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
/// The nat chain of the local DNS bypass ([`Engine::dns_bypass`]).
pub const BYPASS: &str = "PICKET-DNSBYPASS";
/// The DNSFILTER check reads the nat table at least this often even without a redirect
/// (edge-unifi.md §7: "at start and every minute").
const NAT_CHECK: Duration = Duration::from_secs(60);
/// The redirect check reuses the gateway's addresses (`ip -j addr`) this long, so the 2 s check
/// doesn't run `ip` every time…
const ADDR_TTL: Duration = Duration::from_secs(60);
/// …but reads them again first, at most this often, when they would report a redirect
/// missing (the gateway may have been renumbered and the rule with it).
const ADDR_RETRY: Duration = Duration::from_secs(10);
/// Addresses older than this (every read since has failed) prove no redirect: the gateway may
/// have been renumbered.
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

pub fn set_def(name: &str) -> Option<&'static SetDef> {
    SETS.iter().find(|d| d.name == name)
}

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
    /// The local DNS bypass is wanted ([`Engine::dns_bypass`]).
    dns_bypass: bool,
    /// When each object (internal key) was last seen in place.
    last_ok: HashMap<String, Duration>,
    counter_last: HashMap<(Family, &'static str), u64>,
    /// Per family checked: each redirect interface and whether its redirect is proven, or why
    /// nothing can be proven (its nat table or the gateway's addresses can't be read). A failed
    /// read never keeps an earlier result: the redirect or its listener may have changed since.
    redirect_cov: BTreeMap<Family, Result<BTreeMap<String, bool>, String>>,
    /// IPv6 DNS reject interfaces: whether the reject is in place and every query meets it
    /// (`plan::Plan::dns6_reached`), from the last IPv6 filter table read, or why it can't be
    /// verified.
    dns6_reached: Result<BTreeMap<String, bool>, String>,
    /// The gateway's addresses and when they were read.
    addrs: Option<(Duration, Vec<IfAddr>)>,
    /// Per family, whether its last readable nat table, and its last readable filter table,
    /// showed UniFi's DNSFILTER. A family whose read fails keeps its last finding.
    dnsfilter_nat: BTreeMap<Family, bool>,
    dnsfilter_filter: BTreeMap<Family, bool>,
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
    pub fn new(b: Arc<B>, shared: Arc<Shared>, platform: Platform) -> Self {
        Self {
            b,
            shared,
            platform,
            desired: Desired::default(),
            has_rules: false,
            disabled: false,
            dns_bypass: false,
            last_ok: HashMap::new(),
            counter_last: HashMap::new(),
            redirect_cov: BTreeMap::new(),
            dns6_reached: Ok(BTreeMap::new()),
            addrs: None,
            dnsfilter_nat: BTreeMap::new(),
            dnsfilter_filter: BTreeMap::new(),
            findings: BTreeMap::new(),
            local_dst: BTreeMap::new(),
            shadowed: BTreeMap::new(),
            last_nat_check: None,
            bypass_unsettled: false,
            set_alarm: HashMap::new(),
            last_emitted: None,
            pair_sets: BTreeSet::new(),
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
                    return ApplyResponse {
                        pending: vec![format!("reset:{name}:{}", e.reason())],
                        ..Default::default()
                    };
                }
            }
        }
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

    /// `dns-bypass on|off` (local recovery, root only): with it on, every port-53 packet skips
    /// the nat table's `PREROUTING` rules (UniFi's DNS redirects, Picket's managed ones
    /// included) through `PICKET-DNSBYPASS`, kept first in both families; off removes it. Needs
    /// neither core nor the controller, and no redirect check passes while it is on.
    pub fn dns_bypass(&mut self, on: bool) -> ApplyResponse {
        self.dns_bypass = on;
        self.persist_due = true;
        self.last_emitted = None;
        let rep = self.pass(Mode::Apply);
        if on {
            tracing::warn!("DNS bypass on: port-53 traffic skips every nat rule until `dns-bypass off`");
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

    /// The nat restore that brings `t` to the bypass wanted, or None when it is there already.
    fn bypass_fix(&self, t: &Table) -> Option<String> {
        let jump = format!("-j {BYPASS}");
        let pre = t.chain("PREROUTING");
        // Every jump to the chain, by the text that deletes it.
        let jumps: Vec<String> = pre
            .map(|c| {
                c.rules
                    .iter()
                    .filter(|r| r.target_name() == Some(BYPASS))
                    .filter_map(Rule::args_text)
                    .collect()
            })
            .unwrap_or_default();
        let first = pre
            .and_then(|c| c.rules.first())
            .and_then(Rule::args_text)
            .is_some_and(|r| r.trim() == jump);
        let has_chain = t.chain(BYPASS).is_some();
        let want_rules = [
            "-p udp -m udp --dport 53 -j ACCEPT",
            "-p tcp -m tcp --dport 53 -j ACCEPT",
        ];
        let chain_ok = t.chain(BYPASS).is_some_and(|c| {
            c.rules.len() == want_rules.len()
                && c.rules
                    .iter()
                    .zip(want_rules)
                    .all(|(r, w)| r.args_text().is_some_and(|a| a.trim() == w))
        });
        let mut text = String::from("*nat\n");
        if self.dns_bypass {
            if first && jumps.len() == 1 && chain_ok {
                return None;
            }
            text.push_str(&format!(":{BYPASS} - [0:0]\n"));
            for r in want_rules {
                text.push_str(&format!("-A {BYPASS} {r}\n"));
            }
            for j in &jumps {
                text.push_str(&format!("-D PREROUTING {j}\n"));
            }
            text.push_str(&format!("-I PREROUTING 1 {jump}\n"));
        } else {
            if !has_chain && jumps.is_empty() {
                return None;
            }
            for j in &jumps {
                text.push_str(&format!("-D PREROUTING {j}\n"));
            }
            if has_chain {
                text.push_str(&format!(":{BYPASS} - [0:0]\n-X {BYPASS}\n"));
            }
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
        match snapshot::write(&*self.b, &self.desired.pair_interfaces()) {
            Ok(n) => tracing::info!(entries = n, "snapshot written"),
            Err(e) => tracing::error!(error = %e, "cannot write the snapshot"),
        }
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
                }
                Err(e) if e.is_no_set() => {
                    self.pair_sets.remove(&name);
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
                .unwrap_or_else(|p| p.into_inner())
                .add(add[0], add[1]);
        }
    }

    fn check_nat(&mut self, now: Duration, force: bool, pending: &mut Vec<String>) {
        let checks = self.desired.redirect.clone();
        if !force
            && checks.is_empty()
            && !self.dns_bypass
            && !self.bypass_unsettled
            && self
                .last_nat_check
                .is_some_and(|t| now.saturating_sub(t) < NAT_CHECK)
        {
            return;
        }
        self.last_nat_check = Some(now);
        let mut tables = Vec::with_capacity(2);
        let mut failed = BTreeMap::new();
        // Until both tables read back the bypass as wanted (its removal included), the next
        // pass checks again rather than waiting for [`NAT_CHECK`].
        let mut unsettled = false;
        for f in Family::BOTH {
            let read = match self.read(f, TableName::Nat) {
                Ok(t) if self.sync_bypass(f, &t, pending) => {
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
        if checks.is_empty() {
            self.redirect_cov.clear();
            return;
        }
        // Addresses read earlier in this pass (for the filter table's scopes) are fresh enough.
        let age = |a: &Option<(Duration, Vec<IfAddr>)>| a.as_ref().map(|(t, _)| now.saturating_sub(*t));
        let fresh = age(&self.addrs) == Some(Duration::ZERO);
        let read_now = ((force && !fresh) || age(&self.addrs).is_none_or(|a| a >= ADDR_TTL))
            && self.read_addrs(now, pending);
        let mut cov = self.redirect_check(&tables, &checks, now);
        if !read_now
            && !fresh
            && cov.values().any(|m| m.values().any(|ok| !*ok))
            && age(&self.addrs).is_some_and(|a| a >= ADDR_RETRY)
            && self.read_addrs(now, pending)
        {
            cov = self.redirect_check(&tables, &checks, now);
        }
        let any_v6 = checks.iter().any(|r| r.ipv6);
        for f in Family::BOTH {
            if f == Family::V6 && !any_v6 {
                self.redirect_cov.remove(&f);
                continue;
            }
            // Only this pass's read proves anything: a failed one reports the family unverified,
            // never its last result (the redirect or the listener it must reach may have changed).
            let v = match (failed.remove(&f), cov.remove(&f)) {
                (Some(e), _) => Err(e),
                (None, Some(m)) => Ok(m),
                (None, None) => Err(match &self.addrs {
                    None => "the gateway's addresses can't be read".to_string(),
                    Some((t, _)) => format!(
                        "the gateway's addresses can't be read (the last read is {} s old)",
                        now.saturating_sub(*t).as_secs()
                    ),
                }),
            };
            self.redirect_cov.insert(f, v);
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

    /// Per family checked: each redirect interface and whether its redirect is proven, by the
    /// cached addresses. None while those are unknown or older than [`ADDR_MAX_AGE`].
    fn redirect_check(
        &self,
        tables: &[(Family, Table)],
        checks: &[RedirectCheck],
        now: Duration,
    ) -> BTreeMap<Family, BTreeMap<String, bool>> {
        let Some(addrs) = self.fresh_addrs(now) else {
            return BTreeMap::new();
        };
        let mut out: BTreeMap<Family, BTreeMap<String, bool>> = BTreeMap::new();
        for (f, t) in tables {
            for r in checks.iter().filter(|r| *f == Family::V4 || r.ipv6) {
                let l = r.listener(*f == Family::V6);
                out.entry(*f).or_default().extend(redirect_coverage(
                    t,
                    *f,
                    &r.interfaces,
                    l.port,
                    l.addr,
                    addrs,
                ));
            }
        }
        out
    }

    /// The gateway's addresses, unless unknown or older than [`ADDR_MAX_AGE`] (every read since
    /// failed: the gateway may have been renumbered).
    fn fresh_addrs(&self, now: Duration) -> Option<&[IfAddr]> {
        self.addrs
            .as_ref()
            .filter(|(t, _)| now.saturating_sub(*t) <= ADDR_MAX_AGE)
            .map(|(_, a)| a.as_slice())
    }

    /// Reads the gateway's addresses when the cached ones are older than [`ADDR_TTL`] (or
    /// `force`, unless already read in this pass).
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
            for name in layout::source_sets(table, self.platform, iface) {
                if let std::collections::hash_map::Entry::Vacant(e) = sc.sets.entry(name) {
                    let members = self
                        .read_local_set(f, e.key())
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

    fn dns_conditions(&self, c: &mut Conditions) {
        static NONE_PROVEN: BTreeMap<String, bool> = BTreeMap::new();
        for f in Family::BOTH {
            for r in &self.desired.redirect {
                for iface in &r.interfaces {
                    let (proven, kind) = if f == Family::V6 && !r.ipv6 {
                        // No IPv6 redirect asked for: only a verified reject counts.
                        (self.dns6_reached.as_ref(), "reject")
                    } else {
                        let cov = self.redirect_cov.get(&f).map(Result::as_ref);
                        (cov.unwrap_or(Ok(&NONE_PROVEN)), "redirect")
                    };
                    // While the bypass is wanted no redirect counts, even one read back in place
                    // (its insertion may have failed): the recovery promises none is reported.
                    let (coverage, reason) = match proven {
                        _ if self.dns_bypass && kind == "redirect" => (
                            "missing",
                            Some(
                                "the local DNS bypass is on (picket-edge-helper dns-bypass off)".to_string(),
                            ),
                        ),
                        Ok(m) if m.get(iface) == Some(&true) => (kind, None),
                        Ok(_) => ("missing", None),
                        Err(e) => ("missing", Some(e.clone())),
                    };
                    c.dns_coverage.push(DnsCoverage {
                        interface: iface.clone(),
                        family: f.label().into(),
                        coverage: coverage.into(),
                        listener: (coverage == "redirect").then(|| r.listener(f == Family::V6)),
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
        for (fam, fs) in &self.findings {
            for x in fs {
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

        // Sets: created when missing unless disabled; their fill either way (a per-device set's
        // fill is all its interfaces' together, the room the edge accounts for).
        let pairs = self.desired.pair_interfaces();
        for (d, ingress) in kernel_sets(&pairs) {
            let name = kernel_set(d.name, ingress.as_ref());
            let key = format!("set:{name}");
            if self.disabled {
                if let Ok(Some(h)) = self.b.ipset_header(&name) {
                    *fills.entry(d.name).or_default() += h.elements.unwrap_or(0) as u64;
                }
                continue;
            }
            match self.check_set(d, ingress.as_ref()) {
                SetCheck::Ok(h) => {
                    *fills.entry(d.name).or_default() += h.elements.unwrap_or(0) as u64;
                    self.last_ok.insert(key, now);
                }
                SetCheck::Created => {
                    fills.entry(d.name).or_default();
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
                    // A newly protected interface's first set held nothing the edge must re-send.
                    let added = per_interface(d) && seen.is_none() && mode == Mode::Apply;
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
                    all_ok = false;
                    rep.pending.push(format!("set:{name}:{r}"));
                }
            }
        }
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

        // Chains and jumps, per family. Network blocks are verified against the interfaces'
        // subnets, so the addresses come first.
        let dns6 = self.desired.dns6_interfaces();
        let interfaces = self.desired.interfaces.clone();
        if interfaces.iter().any(|(_, m)| *m != FwMode::Off) || !dns6.is_empty() {
            self.ensure_addrs(now, mode != Mode::Reassert, &mut rep.pending);
        }
        for f in Family::BOTH {
            let table = match self.read(f, TableName::Filter) {
                Ok(t) => t,
                Err(code) => {
                    all_ok = false;
                    rep.pending.push(format!("save{}:{code}", f.digit()));
                    self.unverified(
                        f,
                        format!("the {} filter table can't be read ({code})", f.label()),
                    );
                    continue;
                }
            };
            self.account_counters(f, &table);
            self.dnsfilter_filter.insert(f, layout::dnsfilter_active(&table));
            let scopes = self.scopes(f, &table, now);
            let want = Want {
                family: f,
                platform: self.platform,
                interfaces: &interfaces,
                dns6: if f == Family::V6 { &dns6 } else { &[] },
                disabled: self.disabled,
                scopes: &scopes,
            };
            let first = plan::plan(&table, &want);
            let mut last = first.clone();
            // Why `last` may not describe the table as it is: a write whose read-back failed.
            let mut unverified = None;
            // Write, then read back to verify: UniFi may have changed the chain in between.
            for _ in 0..2 {
                let Some(text) = last.restore.clone() else { break };
                if let Err(e) = self.b.restore(f, &text) {
                    rep.pending.push(format!("restore{}:{}", f.digit(), e.code()));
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
                match self.read(f, TableName::Filter) {
                    Ok(t) => last = plan::plan(&t, &want),
                    Err(code) => {
                        rep.pending.push(format!("save{}:{code}", f.digit()));
                        unverified = Some(format!(
                            "the {} filter table can't be read back after a change ({code})",
                            f.label()
                        ));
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
            if let Some(why) = unverified {
                // Nothing read in this pass describes the table any more: none of it is reported,
                // only that the family is unverified, until a read succeeds.
                all_ok = false;
                self.unverified(f, why);
                continue;
            }
            {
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
            }
            self.findings.insert(f, last.findings.clone());
            self.shadowed.insert(f, last.shadowed);
            if f == Family::V6 {
                self.dns6_reached = Ok(last.dns6_reached.iter().cloned().collect());
            }
        }

        if !self.disabled {
            self.drop_stale_pair_sets(&pairs);
        }

        // Picket's own objects decide rules_ok (rule presence, edge-firewall.md §4 `status`); a
        // pending `persist` and the redirect and DNSFILTER reads only add pending steps and
        // conditions (picket_api::helper::ApplyResponse::rules_ok).
        rep.rules_ok = all_ok && rep.pending.is_empty();
        if self.persist_due {
            rep.pending.push("persist".into());
        }
        self.check_nat(now, mode != Mode::Reassert, &mut rep.pending);
        let cond = self.conditions();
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
            Ok(Cmd::DnsBypass(on, tx)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(engine.dns_bypass(on));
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
}
