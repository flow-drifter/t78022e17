//! Compares one family's filter table with what Picket wants and writes the
//! `iptables-restore --noflush` text that repairs it (edge-firewall.md §2, §4).
//!
//! Picket only ever writes its own chains (`PICKET-FWD`, `PICKET-MON`, `PICKET-DNS6`) and its
//! own jump rules into UniFi's chains; it never declares a UniFi chain (in `--noflush` mode a
//! declaration would flush it). Jumps are inserted by position computed from the table just
//! read and deleted by rule spec, all in one atomic restore; the caller reads the table again
//! afterwards to verify, since UniFi may have changed it in between.

use std::collections::HashMap;

use ipnet::IpNet;
use picket_helper_api::FwMode;
use picket_helper_api::helper::{GUEST_PORTAL, IfName, sets};

use super::layout::{self, CatchAll, DNS6, FWD, Found, MON, NetPlace, OUR_CHAINS, Scopes, is_ours};
use super::model::{Chain, Table, norm_text};
use super::nat;

/// Address family of an iptables table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const BOTH: [Family; 2] = [Family::V4, Family::V6];
    pub fn label(self) -> &'static str {
        match self {
            Family::V4 => "ipv4",
            Family::V6 => "ipv6",
        }
    }
    pub fn digit(self) -> char {
        match self {
            Family::V4 => '4',
            Family::V6 => '6',
        }
    }
    /// The global set's name.
    pub fn global_set(self) -> &'static str {
        match self {
            Family::V4 => sets::PICKET_G4,
            Family::V6 => sets::PICKET_G6,
        }
    }
}

/// The rules of one of Picket's chains, as iptables-save prints them (edge-firewall.md §2).
///
/// `pairs`: the interfaces with per-device sets ([`crate::rules::pair_interfaces`]). Each one's
/// entries are matched only on traffic that interface receives: an entry granted to a device on
/// one network never lets the same source address through on another.
pub fn chain_rules(family: Family, chain: &str, pairs: &[IfName]) -> Vec<String> {
    let g = family.global_set();
    let v4 = family == Family::V4;
    let accepts = |verdict: &str| {
        let mut v = vec![
            format!("-m conntrack --ctstate RELATED,ESTABLISHED -j {verdict}"),
            // INVALID or untracked: left to the Block All, as without Picket.
            "-m conntrack ! --ctstate NEW -j RETURN".to_string(),
        ];
        for i in pairs {
            v.push(format!(
                "-i {i} -m set --match-set {} src,dst -j {verdict}",
                sets::pair_set(v4, i)
            ));
        }
        v.push(format!("-m set --match-set {g} dst -j {verdict}"));
        v
    };
    match chain {
        FWD => {
            let mut v = accepts("ACCEPT");
            // Counted (`rejects`); the Block All below refuses it.
            v.push("-j RETURN".into());
            v
        }
        MON => {
            let mut v = accepts("RETURN");
            // Its counter is the would-be-reject count (`mon_rejects`).
            v.push("-j RETURN".into());
            v
        }
        DNS6 => vec![
            "-p tcp -j REJECT --reject-with tcp-reset".into(),
            // Not `icmp6-adm-prohibited`: Linux gives that to the program as `EACCES`, for which
            // `systemd-resolved` (Ubuntu, Fedora) ends the lookup and keeps this server, so it goes
            // on failing. For `ECONNREFUSED`, from this one, it asks its next server.
            "-j REJECT --reject-with icmp6-port-unreachable".into(),
        ],
        _ => Vec::new(),
    }
}

/// The jump rule for one network, with its matches ([`NetPlace::matches`]).
pub fn network_jump(matches: &str, mode: FwMode) -> Option<String> {
    match mode {
        FwMode::Enforce => Some(format!("{matches} -j {FWD}")),
        FwMode::Monitor => Some(format!("{matches} -j {MON}")),
        FwMode::Off => None,
    }
}

/// `PICKET-FWD` with the networks' guards ([`NetPlace::guards`]) on top: each administrator
/// deny below a network's block as a `RETURN` (back to the block, which refuses) before anything
/// can accept. Each guard names its network's interface, so one network's guards never touch
/// another's traffic.
pub fn fwd_rules(family: Family, guards: &[String], pairs: &[IfName]) -> Vec<String> {
    let mut v: Vec<String> = guards.iter().map(|g| format!("{g} -j RETURN")).collect();
    v.extend(chain_rules(family, FWD, pairs));
    v
}

/// The `PICKET-DNS6` jumps for one redirect interface: IPv6 port 53 (`INPUT` and `FORWARD`
/// hooks), plus forwarded TCP port 853 (`block_dot == true`) whenever UniFi's managed zone
/// firewall policy is not verified to cover `:853`.
pub fn dns6_rules(iface: &str, block_dot: bool) -> Vec<String> {
    let mut v = vec![
        format!("-i {iface} -p udp -m udp --dport 53 -j {DNS6}"),
        format!("-i {iface} -p tcp -m tcp --dport 53 -j {DNS6}"),
    ];
    if block_dot {
        v.push(format!("-i {iface} -p tcp -m tcp --dport 853 -j {DNS6}"));
    }
    v
}

/// What the plan is asked for.
#[derive(Clone, Copy, Debug)]
pub struct Want<'a> {
    pub family: Family,
    pub interfaces: &'a [(String, FwMode)],
    /// Redirect interfaces that get the IPv6 DNS reject (none for IPv4).
    pub dns6: &'a [String],
    /// Include forwarded IPv6 TCP `:853` in `PICKET-DNS6` (true by default; false only while
    /// UniFi's managed `PicketEdge:DNS-Ext:*` policies are verified armed across all zones).
    pub dns6_block_dot: bool,
    /// `disable` in force: remove every jump, change nothing else.
    pub disabled: bool,
    /// The networks' subnets and source sets, for network-specific blocks.
    pub scopes: &'a Scopes,
}

/// A kernel object the plan tracks, for `rules_ok` and `rules_repaired`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Obj {
    Chain(&'static str),
    Jump(String),
    Dns6(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjState {
    Ok,
    Missing,
    /// Present, but not where it belongs (e.g. a UniFi rule landed between a jump and its
    /// catch-all).
    Misplaced,
    /// The interface has no place for a jump (`fw_layout_unknown` or `partial`).
    NoPlace,
}

/// One protected interface's finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfFinding {
    pub iface: String,
    pub mode: FwMode,
    pub catch_all: CatchAll,
    /// UniFi, `enforce` with a place for the jump: the `…local_zoned_subnets` set whose members
    /// never reach the jump ([`layout::unifi_local_set`]), or why none can be proven.
    pub local_set: Option<Result<String, String>>,
    /// The network's block, scope, guards and safety ([`layout::place_network`]).
    pub place: NetPlace,
    /// Whether the jump is in place in this table (read before any repair), and for `enforce`
    /// `PICKET-FWD` with its guards (or for `monitor`, `PICKET-MON` with its sets).
    pub jump_ok: bool,
}

impl IfFinding {
    /// A network whose family's table can't be read or verified: no place known, and why.
    pub fn unverified(iface: &str, mode: FwMode, reason: String) -> Self {
        let ca = CatchAll::Unknown(reason);
        IfFinding {
            iface: iface.to_string(),
            mode,
            catch_all: ca.clone(),
            local_set: None,
            place: NetPlace::plain(ca, false, iface),
            jump_ok: false,
        }
    }
    /// An `enforce` network with no block below its place: UniFi's default (or the chain policy)
    /// accepts. It gets no accepting jump, as there is nothing for Picket to stand in for.
    pub fn no_block(&self) -> bool {
        self.mode == FwMode::Enforce
            && matches!(
                self.catch_all,
                CatchAll::At {
                    found: Some(Found::Allow),
                    ..
                }
            )
    }
    /// An `enforce` network whose accepting jump would skip an administrator rule it can't
    /// re-check: no jump, and the reason.
    pub fn withheld(&self) -> Option<&str> {
        if self.mode != FwMode::Enforce || !matches!(self.catch_all, CatchAll::At { .. }) {
            return None;
        }
        self.place.unsafe_reason.as_deref()
    }
    /// An `enforce` network that UniFi's guest portal decides for ([`layout::place_network`]): no jump,
    /// whatever its block is.
    fn held_by_portal(&self) -> bool {
        self.mode == FwMode::Enforce && self.place.unsafe_reason.as_deref() == Some(GUEST_PORTAL)
    }
    /// Why the network has no jump, if it has none.
    pub fn reason(&self) -> Option<String> {
        if self.held_by_portal() {
            return Some(GUEST_PORTAL.into());
        }
        match &self.catch_all {
            CatchAll::Unknown(r) => Some(r.clone()),
            CatchAll::Partial { chain } if self.mode != FwMode::Enforce => Some(format!(
                "the last policy in {chain} denies only some connection states"
            )),
            _ => self.withheld().map(str::to_string),
        }
    }
    /// The network's state for `FwNetwork.state`: `active` (the jump in place above a verified
    /// block), `no_block` (nothing refuses the network's traffic: UniFi decides), `unavailable`
    /// (no jump, or not in place), or `partial` (a state-limited last policy).
    pub fn state(&self) -> &'static str {
        if self.held_by_portal() {
            return "unavailable";
        }
        match &self.catch_all {
            CatchAll::Unknown(_) => "unavailable",
            CatchAll::Partial { .. } => "partial",
            CatchAll::At { found, .. } => {
                if self.no_block() {
                    "no_block"
                } else if self.withheld().is_some() || !self.jump_ok {
                    "unavailable"
                } else if *found == Some(Found::Allow) {
                    "no_block"
                } else {
                    "active"
                }
            }
        }
    }
    /// The `fw_layout_unknown` finding: the interface's jump has no place. A state-limited last
    /// policy is reported as `fw_catch_all: partial` for an `enforce` interface; a `monitor`
    /// one, which has no `fw_catch_all`, is reported here.
    pub fn layout_unknown(&self) -> bool {
        match self.catch_all {
            _ if self.held_by_portal() => true,
            CatchAll::Unknown(_) => true,
            CatchAll::Partial { .. } => self.mode != FwMode::Enforce,
            CatchAll::At { .. } => self.withheld().is_some(),
        }
    }
    /// The `fw_catch_all` finding: only for `enforce` interfaces, and not where UniFi's guest portal
    /// holds the jump back: no change to the block helps there.
    pub fn found(&self) -> Option<Found> {
        if self.mode != FwMode::Enforce || self.held_by_portal() {
            return None;
        }
        match &self.catch_all {
            CatchAll::At {
                found: Some(Found::Allow),
                ..
            } if self.place.early_block => Some(Found::Early),
            CatchAll::At { found, .. } => *found,
            CatchAll::Partial { .. } => Some(Found::Partial),
            CatchAll::Unknown(_) => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// Restore text, or `None` if the table is already as wanted.
    pub restore: Option<String>,
    pub findings: Vec<IfFinding>,
    pub shadowed: bool,
    pub states: Vec<(Obj, ObjState)>,
    /// Things that can't be fixed from here (e.g. a missing UniFi hook chain).
    pub problems: Vec<String>,
    /// IPv6 DNS reject interfaces: whether their `PICKET-DNS6` jumps are in place and every
    /// port-53 query arriving on them is proven to reach the hooks they sit in.
    pub dns6_reached: Vec<(String, bool)>,
    /// The rules wanted for each needed Picket chain (its body) and each IPv6 DNS reject
    /// interface (its jumps, by hook chain).
    pub wanted: HashMap<Obj, Vec<String>>,
    /// The rules the table holds for the same objects, comparable with `wanted`. A reject
    /// interface's jumps are those in place, the DoT one included when it isn't wanted.
    pub held: HashMap<Obj, Vec<String>>,
    /// Per-device kernel sets referenced by stale rules removed from `PICKET-FWD`/`PICKET-MON`
    /// while disabled, so the engine can destroy them once unreferenced.
    pub stale_pair_sets: Vec<String>,
}

impl Plan {
    pub fn all_ok(&self) -> bool {
        self.states.iter().all(|(_, s)| *s == ObjState::Ok) && self.problems.is_empty()
    }
}

#[derive(Default)]
struct ChainWant {
    top: Vec<String>,
    /// Picket's jumps by insertion point: (index among the base rules, rules), one per block.
    blocks: Vec<(usize, Vec<String>)>,
}

fn chain_content_ok(c: &Chain, expected: &[String]) -> bool {
    rules_match(&c.rules, expected)
}

fn rules_match(rules: &[super::model::Rule], expected: &[String]) -> bool {
    rules.len() == expected.len()
        && rules
            .iter()
            .zip(expected)
            .all(|(r, e)| r.norm().is_some_and(|n| n == norm_text(e)))
}

/// One of Picket's rules in a chain, for [`chain_shape_ok`]: whether it is a `PICKET-DNS6` jump
/// (the top block) or a firewall jump (the block above the catch-all), and its normalised text.
type Ours = Option<(bool, String)>;

/// Sort each run of Picket rules of the same kind, so blocks compare as sets. Jumps of different
/// kinds are never interchangeable: a `PICKET-FWD` jump above the `PICKET-DNS6` ones would accept
/// DNS to a granted or static destination before the IPv6 DNS reject (edge-firewall.md §2).
fn sort_runs(v: &mut [Ours]) {
    let mut i = 0;
    while i < v.len() {
        let Some((kind, _)) = &v[i] else {
            i += 1;
            continue;
        };
        let kind = *kind;
        let mut j = i;
        while j < v.len() && v[j].as_ref().is_some_and(|(k, _)| *k == kind) {
            j += 1;
        }
        v[i..j].sort();
        i = j;
    }
}

fn is_dns6_jump(r: &super::model::Rule) -> bool {
    r.target_name() == Some(DNS6)
}

/// Does `c` hold exactly `want` (top block first, then the base rules with the block at its
/// index)? Base rules are compared by position only; they are never moved.
fn chain_shape_ok(c: &Chain, want: Option<&ChainWant>) -> bool {
    let mut obs: Vec<Ours> = c
        .rules
        .iter()
        .map(|r| {
            if is_ours(r) {
                r.norm().map(|n| (is_dns6_jump(r), n))
            } else {
                None
            }
        })
        .collect();
    let base_len = c.rules.iter().filter(|r| !is_ours(r)).count();
    let mut des: Vec<Ours> = Vec::with_capacity(obs.len());
    if let Some(w) = want {
        des.extend(w.top.iter().map(|s| Some((true, norm_text(s)))));
    }
    let blocks = want.map_or(&[][..], |w| w.blocks.as_slice());
    for i in 0..=base_len {
        for (idx, rules) in blocks {
            if *idx == i {
                des.extend(rules.iter().map(|s| Some((false, norm_text(s)))));
            }
        }
        if i < base_len {
            des.push(None);
        }
    }
    sort_runs(&mut obs);
    sort_runs(&mut des);
    obs == des
}

/// True when `rule` occurs exactly once in `chain` with `base_before` base rules above it, and
/// (for accepting `Enforce` jumps to `FWD`) no other rule anywhere in `t` jumps to `FWD` for
/// traffic matching `iface` (catching duplicates or stray jumps above an administrator's deny).
fn jump_in_place(t: &Table, chain: &str, rule: &str, base_before: usize, iface: &str, mode: FwMode) -> bool {
    let n = norm_text(rule);
    let Some(c) = t.chain(chain) else { return false };
    let mut base = 0usize;
    let mut at_place = 0usize;
    let mut total_exact = 0usize;
    for r in &c.rules {
        if is_ours(r) {
            if r.norm().is_some_and(|x| x == n) {
                total_exact += 1;
                if base == base_before {
                    at_place += 1;
                }
            }
        } else {
            base += 1;
        }
    }
    if at_place != 1 || total_exact != 1 {
        return false;
    }
    if mode != FwMode::Enforce {
        return true;
    }
    let mut seen_expected = false;
    for ch in &t.chains {
        if OUR_CHAINS.contains(&ch.name.as_str()) {
            continue;
        }
        for r in &ch.rules {
            if r.target_name() != Some(FWD) {
                continue;
            }
            if ch.name == chain && r.norm().is_some_and(|x| x == n) && !seen_expected {
                seen_expected = true;
                continue;
            }
            if r.spec().is_none_or(|s| layout::may_see(s.in_if.as_ref(), iface)) {
                return false;
            }
        }
    }
    true
}

/// Per-device set name (`picket4-*` / `picket6-*`) referenced by a rule in `PICKET-FWD`/`PICKET-MON`.
fn rule_pair_set(r: &super::model::Rule, family: Family) -> Option<&str> {
    let prefix = match family {
        Family::V4 => "picket4-",
        Family::V6 => "picket6-",
    };
    r.spec()?
        .modules
        .iter()
        .filter(|m| m.name == "set")
        .flat_map(|m| m.opts.iter())
        .filter(|o| o.name == "--match-set")
        .filter_map(|o| o.args.first().map(String::as_str))
        .find(|name| name.starts_with(prefix))
}

/// Builds the plan for one family's filter table.
pub fn plan(t: &Table, w: &Want<'_>) -> Plan {
    let mut p = Plan::default();
    let mut body = String::new();
    let mut tail = String::new();

    // 1. Where each jump goes, per network. The findings are reported while disabled too (they
    //    describe the layout); only the jumps themselves wait for `enable`. Their states follow
    //    the chains' (step 2), which are written first.
    let mut wants: HashMap<String, ChainWant> = HashMap::new();
    // (iface, chain, rule, index among the base rules, mode)
    let mut jump_place: Vec<(String, String, String, usize, FwMode)> = Vec::new();
    let mut guards: Vec<String> = Vec::new();
    let mut jump_states: Vec<(Obj, ObjState)> = Vec::new();
    for (iface, mode) in w.interfaces {
        if *mode == FwMode::Off {
            continue;
        }
        let place = layout::place_network(t, iface, w.scopes);
        let ca = place.catch_all.clone();
        p.shadowed |= place.shadowed;
        let withheld = *mode == FwMode::Enforce && place.unsafe_reason.is_some();
        let no_block = *mode == FwMode::Enforce
            && matches!(
                ca,
                CatchAll::At {
                    found: Some(Found::Allow),
                    ..
                }
            );
        let mut jump_ok = false;
        match &ca {
            // Nothing below refuses the network's traffic: an accepting jump has nothing to
            // stand in for, and is no object of `rules_ok`.
            CatchAll::At { .. } if no_block => {}
            CatchAll::At { chain, index, .. } if !withheld => {
                let Some(rule) = network_jump(&place.matches, *mode) else {
                    continue;
                };
                if !w.disabled {
                    let cw = wants.entry(chain.clone()).or_default();
                    match cw.blocks.iter_mut().find(|(i, _)| i == index) {
                        Some((_, rules)) => rules.push(rule.clone()),
                        None => cw.blocks.push((*index, vec![rule.clone()])),
                    }
                }
                if *mode == FwMode::Enforce {
                    guards.extend(place.guards.iter().cloned());
                }
                jump_ok = jump_in_place(t, chain, &rule, *index, iface, *mode);
                if !w.disabled {
                    jump_place.push((iface.clone(), chain.clone(), rule, *index, *mode));
                }
            }
            _ => {
                if !w.disabled {
                    jump_states.push((Obj::Jump(iface.clone()), ObjState::NoPlace));
                }
            }
        }
        let local_set = match (&ca, *mode) {
            (CatchAll::At { chain, .. }, FwMode::Enforce) if !withheld && !no_block => {
                Some(layout::unifi_local_set(t, iface, chain))
            }
            _ => None,
        };
        p.findings.push(IfFinding {
            iface: iface.clone(),
            mode: *mode,
            catch_all: ca,
            local_set,
            place,
            jump_ok,
        });
    }
    if !w.disabled && w.family == Family::V6 {
        let (input, forward) = layout::DNS6_HOOKS;
        for iface in w.dns6 {
            for (hook, block_dot) in [(input, false), (forward, w.dns6_block_dot)] {
                if t.has_chain(hook) {
                    wants
                        .entry(hook.to_string())
                        .or_default()
                        .top
                        .extend(dns6_rules(iface, block_dot));
                } else {
                    p.problems.push(format!("dns6_hook_missing:{hook}"));
                }
            }
        }
    }

    // 2. Picket's chains, `PICKET-FWD` with the guards (left alone while disabled: "sets and
    //    chains stay").
    let pairs = crate::rules::pair_interfaces(w.interfaces.iter().map(|(n, m)| (n.as_str(), *m)));
    if !w.disabled {
        let dns6_needed = w.family == Family::V6 && !w.dns6.is_empty();
        for name in OUR_CHAINS {
            let needed = name != DNS6 || dns6_needed;
            let expected = if name == FWD {
                fwd_rules(w.family, &guards, &pairs)
            } else {
                chain_rules(w.family, name, &pairs)
            };
            if needed {
                let body = expected.iter().map(|r| norm_text(r)).collect();
                p.wanted.insert(Obj::Chain(name), body);
                if let Some(c) = t.chain(name) {
                    let body = c.rules.iter().map(|r| r.norm().unwrap_or_default()).collect();
                    p.held.insert(Obj::Chain(name), body);
                }
            }
            match t.chain(name) {
                Some(c) if needed => {
                    if chain_content_ok(c, &expected) {
                        p.states.push((Obj::Chain(name), ObjState::Ok));
                        continue;
                    }
                    p.states.push((Obj::Chain(name), ObjState::Misplaced));
                }
                None if needed => p.states.push((Obj::Chain(name), ObjState::Missing)),
                Some(_) => {
                    // An unneeded PICKET-DNS6: removed after its jumps (below).
                    tail.push_str(&format!("-F {name}\n-X {name}\n"));
                    continue;
                }
                None => continue,
            }
            // Declaring a user chain in --noflush mode creates it or flushes it; the explicit
            // -F makes the flush independent of the iptables variant.
            body.push_str(&format!(":{name} - [0:0]\n-F {name}\n"));
            for r in &expected {
                body.push_str(&format!("-A {name} {r}\n"));
            }
        }
    } else {
        // While disabled, keep existing chains and wanted per-device sets intact, but drop rules
        // referencing per-device sets of removed interfaces so those sets can be destroyed and
        // interfaces can be re-added safely before `enable`.
        let v4 = w.family == Family::V4;
        let wanted_sets: Vec<String> = pairs.iter().map(|i| sets::pair_set(v4, i)).collect();
        for name in [FWD, MON] {
            let Some(c) = t.chain(name) else { continue };
            for r in &c.rules {
                if let Some(set_name) = rule_pair_set(r, w.family)
                    && !wanted_sets.iter().any(|s| s == set_name)
                    && let Some(a) = r.args_text()
                {
                    body.push_str(&format!("-D {name} {a}\n"));
                    if !p.stale_pair_sets.iter().any(|s| s == set_name) {
                        p.stale_pair_sets.push(set_name.to_string());
                    }
                }
            }
        }
    }

    p.states.extend(jump_states);
    // An enforce network is only protected as its guards are: with `PICKET-FWD` not as wanted,
    // a grant may skip an administrator deny. Likewise, a monitor network is only active when
    // `PICKET-MON` matches the expected chain rules.
    let fwd_ok = t
        .chain(FWD)
        .is_some_and(|c| chain_content_ok(c, &fwd_rules(w.family, &guards, &pairs)));
    let mon_ok = t
        .chain(MON)
        .is_some_and(|c| chain_content_ok(c, &chain_rules(w.family, MON, &pairs)));
    for f in &mut p.findings {
        match f.mode {
            FwMode::Enforce => f.jump_ok &= fwd_ok,
            FwMode::Monitor => f.jump_ok &= mon_ok,
            FwMode::Off => {}
        }
    }

    // 3. Compare each chain and write deletions and insertions. Several insertion points in one
    //    chain go in from the bottom up, so each position counts only base rules above it.
    for c in &t.chains {
        if OUR_CHAINS.contains(&c.name.as_str()) {
            continue;
        }
        let want = wants.get(&c.name);
        if want.is_none() && !c.rules.iter().any(is_ours) {
            continue;
        }
        let ok = chain_shape_ok(c, want);
        if ok {
            continue;
        }
        for r in c.rules.iter().filter(|r| is_ours(r)) {
            if let Some(a) = r.args_text() {
                body.push_str(&format!("-D {} {a}\n", c.name));
            }
        }
        if let Some(w) = want {
            for r in w.top.iter().rev() {
                body.push_str(&format!("-I {} 1 {r}\n", c.name));
            }
            let mut blocks: Vec<&(usize, Vec<String>)> = w.blocks.iter().collect();
            blocks.sort_by_key(|b| std::cmp::Reverse(b.0));
            for (idx, rules) in blocks {
                let pos = w.top.len() + idx + 1;
                for r in rules.iter().rev() {
                    body.push_str(&format!("-I {} {pos} {r}\n", c.name));
                }
            }
        }
    }

    // 4. Object states, each jump judged by its own position: in place when exactly as many base
    //    rules sit above it as its block's index (so a neighbour going missing doesn't make
    //    it "moved", and a UniFi rule landing between it and its block does).
    let present = |chain: &str, rule: &str| {
        let n = norm_text(rule);
        t.chain(chain)
            .is_some_and(|c| c.rules.iter().any(|r| r.norm().is_some_and(|x| x == n)))
    };
    // A `PICKET-DNS6` jump is in place only within the run of them that opens its hook chain.
    let first_in = |chain: &str, rule: &str| {
        let n = norm_text(rule);
        let Some(c) = t.chain(chain) else { return false };
        c.rules
            .iter()
            .take_while(|r| is_dns6_jump(r))
            .any(|r| r.norm().is_some_and(|x| x == n))
    };
    for (iface, chain, rule, idx, mode) in &jump_place {
        let state = if jump_in_place(t, chain, rule, *idx, iface, *mode) {
            ObjState::Ok
        } else if present(chain, rule) {
            ObjState::Misplaced
        } else {
            ObjState::Missing
        };
        p.states.push((Obj::Jump(iface.clone()), state));
    }
    if !w.disabled && w.family == Family::V6 {
        let (input, forward) = layout::DNS6_HOOKS;
        for iface in w.dns6 {
            let jumps = |block_dot: bool| {
                [(input, false), (forward, block_dot)]
                    .into_iter()
                    .flat_map(|(h, dot)| dns6_rules(iface, dot).into_iter().map(move |r| (h, r)))
            };
            let text = |(h, r): (&str, String)| format!("{h} {r}");
            let all_ok = jumps(w.dns6_block_dot).all(|(h, r)| first_in(h, &r));
            let obj = Obj::Dns6(iface.clone());
            p.wanted
                .insert(obj.clone(), jumps(w.dns6_block_dot).map(text).collect());
            p.held.insert(
                obj,
                jumps(true).filter(|(h, r)| first_in(h, r)).map(text).collect(),
            );
            let any_present = jumps(w.dns6_block_dot).any(|(h, r)| present(h, &r));
            let state = if all_ok {
                ObjState::Ok
            } else if any_present {
                ObjState::Misplaced
            } else {
                ObjState::Missing
            };
            p.states.push((Obj::Dns6(iface.clone()), state));
            // In place, but only a reject every query meets protects: nothing ahead of the hooks
            // may accept the network's DNS/DoT traffic. That needs the network's own subnets
            // (link-local alone would prove too much) and `PICKET-DNS6` holding the reject.
            let dns6_chain_ok = p
                .states
                .iter()
                .any(|(o, st)| *o == Obj::Chain(DNS6) && *st == ObjState::Ok);
            let mut subnets = w.scopes.subnets.get(iface).cloned().unwrap_or_default();
            // Only add link-local when global subnet information is present; when an interface
            // has no global IPv6 subnet, keep `subnets` empty so `nat::hook_reached` treats
            // earlier source-scoped ACCEPT rules conservatively instead of assuming only fe80::/64.
            if !subnets.is_empty() {
                subnets.push(IpNet::V6(ipnet::Ipv6Net::new_assert(
                    std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                    64,
                )));
            }
            // What [`dns6_rules`] rejects at each hook.
            let input_dns = [(nat::Proto::Udp, 53), (nat::Proto::Tcp, 53)];
            let forward_dns_dot = [
                (nat::Proto::Udp, 53),
                (nat::Proto::Tcp, 53),
                (nat::Proto::Tcp, 853),
            ];
            let forward_dns: &[(nat::Proto, u16)] = if w.dns6_block_dot {
                &forward_dns_dot
            } else {
                &input_dns
            };
            let reached = state == ObjState::Ok
                && dns6_chain_ok
                && w.scopes.unverified.is_none()
                && w.scopes.subnets.contains_key(iface.as_str())
                && nat::hook_reached(t, Family::V6, iface, &subnets, "INPUT", input, &input_dns)
                && nat::hook_reached(t, Family::V6, iface, &subnets, "FORWARD", forward, forward_dns);
            p.dns6_reached.push((iface.clone(), reached));
        }
    }

    body.push_str(&tail);
    if !body.is_empty() {
        p.restore = Some(format!("*filter\n{body}COMMIT\n"));
    }
    p
}

/// The packet counter of the final `RETURN` of one of Picket's chains, if the chain is intact
/// (edge-firewall.md §4 `status`).
pub fn final_return_packets(t: &Table, family: Family, chain: &str, pairs: &[IfName]) -> Option<u64> {
    let c = t.chain(chain)?;
    let expected = chain_rules(family, chain, pairs);
    // `PICKET-FWD`'s guards (`RETURN`s with an interface match) come first.
    let guards = c.rules.len().checked_sub(expected.len())?;
    if (chain != FWD && guards > 0)
        || !c.rules[..guards].iter().all(|r| {
            r.target_name() == Some("RETURN")
                && r.spec().is_some_and(|s| s.in_if.as_ref().is_some_and(|i| !i.neg))
        })
        || !rules_match(&c.rules[guards..], &expected)
    {
        return None;
    }
    c.rules.last()?.counters.map(|(p, _)| p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// eth1's zone and its chain to External, up to the administrator's block.
    const ZONE: &str = "-P FORWARD ACCEPT\n-N UBIOS_FORWARD_IN_USER\n-N Z\n-N ZW\n\
-A UBIOS_FORWARD_IN_USER -i eth1 -j Z\n-A Z -m set ! --match-set UBIOS_local_zoned_subnets dst -j ZW\n\
-A ZW -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n";
    const BLOCK_ALL: &str = "-A ZW -m comment --comment \"FIREWALL_POLICY 30000 Block All\" -j REJECT\n";

    fn eth1() -> Vec<IfName> {
        vec![IfName::new("eth1").unwrap()]
    }

    fn picket_chains(f: Family) -> String {
        let mut s = String::new();
        for c in [FWD, MON] {
            s.push_str(&format!("-N {c}\n"));
            for r in chain_rules(f, c, &eth1()) {
                s.push_str(&format!("-A {c} {r}\n"));
            }
        }
        s
    }

    /// The IPv6 DNS reject is proven only with `PICKET-DNS6` holding the reject, and against
    /// the network's own subnets: not when the chain reads back wrong, and not when the
    /// network's sources aren't known (link-local alone would make a global source's allow
    /// look impossible).
    #[test]
    fn the_dns6_reject_needs_its_chain_and_the_networks_subnets() {
        let table = |dns6_chain: &[String]| {
            let (input, forward) = layout::DNS6_HOOKS;
            let mut text = format!(
                "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-N PICKET-DNS6\n-N {input}\n-N {forward}\n\
-A INPUT -j {input}\n-A FORWARD -j {forward}\n"
            );
            for (hook, block_dot) in [(input, false), (forward, true)] {
                for r in dns6_rules("br0", block_dot) {
                    text.push_str(&format!("-A {hook} {r}\n"));
                }
            }
            for r in dns6_chain {
                text.push_str(&format!("-A {DNS6} {r}\n"));
            }
            Table::parse(&text).unwrap()
        };
        let dns6 = vec!["br0".to_string()];
        let mut scopes = Scopes::default();
        scopes
            .subnets
            .insert("br0".into(), vec!["2001:db8:1::/64".parse().unwrap()]);
        let reached = |t: &Table, scopes: &Scopes| {
            let w = Want {
                family: Family::V6,
                interfaces: &[],
                dns6: &dns6,
                dns6_block_dot: true,
                disabled: false,
                scopes,
            };
            plan(t, &w).dns6_reached
        };
        let good = chain_rules(Family::V6, DNS6, &[]);
        assert_eq!(reached(&table(&good), &scopes), vec![("br0".to_string(), true)]);
        assert_eq!(
            reached(&table(&good[..1]), &scopes),
            vec![("br0".to_string(), false)]
        );
        assert_eq!(
            reached(&table(&good), &Scopes::default()),
            vec![("br0".to_string(), false)]
        );
        scopes.unverified = Some("the gateway's addresses can't be read".into());
        assert_eq!(reached(&table(&good), &scopes), vec![("br0".to_string(), false)]);
    }

    #[test]
    fn jumps_go_above_the_block_and_stay_there() {
        let t = Table::parse(&format!("{ZONE}{BLOCK_ALL}{}", picket_chains(Family::V4))).unwrap();
        let ifs = vec![("eth1".to_string(), FwMode::Enforce)];
        let w = Want {
            family: Family::V4,
            interfaces: &ifs,
            dns6: &[],
            dns6_block_dot: true,
            disabled: false,
            scopes: &Scopes::default(),
        };
        let p = plan(&t, &w);
        assert_eq!(
            p.restore.as_deref(),
            Some("*filter\n-I ZW 2 -i eth1 -j PICKET-FWD\nCOMMIT\n")
        );
        assert_eq!(p.findings[0].found(), None);
        // Already in place: nothing to do.
        let placed = format!("{ZONE}-A ZW -i eth1 -j PICKET-FWD\n{BLOCK_ALL}");
        let t = Table::parse(&format!("{placed}{}", picket_chains(Family::V4))).unwrap();
        let p = plan(&t, &w);
        assert_eq!(p.restore, None);
        assert!(p.all_ok());
    }

    #[test]
    fn disabled_only_deletes_jumps() {
        let placed = format!("{ZONE}-A ZW -i eth1 -j PICKET-MON\n{BLOCK_ALL}");
        let t = Table::parse(&format!("{placed}{}", picket_chains(Family::V4))).unwrap();
        let ifs = vec![("eth1".to_string(), FwMode::Monitor)];
        let w = Want {
            family: Family::V4,
            interfaces: &ifs,
            dns6: &[],
            dns6_block_dot: true,
            disabled: true,
            scopes: &Scopes::default(),
        };
        let p = plan(&t, &w);
        assert_eq!(
            p.restore.as_deref(),
            Some("*filter\n-D ZW -i eth1 -j PICKET-MON\nCOMMIT\n")
        );
    }

    #[test]
    fn missing_chain_is_declared_flushed_and_filled() {
        let t = Table::parse("-P FORWARD ACCEPT\n-A FORWARD -j REJECT\n").unwrap();
        let w = Want {
            family: Family::V6,
            interfaces: &[],
            dns6: &[],
            dns6_block_dot: true,
            disabled: false,
            scopes: &Scopes::default(),
        };
        let p = plan(&t, &w);
        let r = p.restore.unwrap();
        assert!(r.contains(":PICKET-FWD - [0:0]\n-F PICKET-FWD\n-A PICKET-FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"));
        // No protected interface: no per-device set is matched.
        assert!(!r.contains("src,dst"));
        assert!(r.contains("-A PICKET-MON -m set --match-set picket-g6 dst -j RETURN\n"));
        assert!(!r.contains("PICKET-DNS6"));
    }

    #[test]
    fn counters_of_final_return() {
        let mut s = String::from("*filter\n:PICKET-FWD - [0:0]\n:PICKET-MON - [0:0]\n");
        for c in [FWD, MON] {
            let rules = chain_rules(Family::V4, c, &eth1());
            for (i, r) in rules.iter().enumerate() {
                let n = if i + 1 == rules.len() {
                    if c == FWD { 42 } else { 7 }
                } else {
                    0
                };
                s.push_str(&format!("[{n}:{}] -A {c} {r}\n", n * 60));
            }
        }
        s.push_str("COMMIT\n");
        let t = Table::parse(&s).unwrap();
        assert_eq!(final_return_packets(&t, Family::V4, FWD, &eth1()), Some(42));
        assert_eq!(final_return_packets(&t, Family::V4, MON, &eth1()), Some(7));
        assert_eq!(final_return_packets(&t, Family::V6, FWD, &eth1()), None); // wrong family's sets
        // Another interface's per-device set: not the chain as wanted.
        assert_eq!(
            final_return_packets(&t, Family::V4, FWD, &[IfName::new("br0").unwrap()]),
            None
        );
    }

    #[test]
    fn each_interface_matches_only_its_own_per_device_set() {
        let pairs = [IfName::new("br0").unwrap(), IfName::new("br10").unwrap()];
        assert_eq!(
            chain_rules(Family::V4, FWD, &pairs),
            [
                "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "-m conntrack ! --ctstate NEW -j RETURN",
                "-i br0 -m set --match-set picket4-br0 src,dst -j ACCEPT",
                "-i br10 -m set --match-set picket4-br10 src,dst -j ACCEPT",
                "-m set --match-set picket-g4 dst -j ACCEPT",
                "-j RETURN",
            ]
        );
        assert_eq!(
            chain_rules(Family::V6, MON, &pairs)[2],
            "-i br0 -m set --match-set picket6-br0 src,dst -j RETURN"
        );
    }

    #[test]
    fn dns6_reject_is_conservative_without_global_ipv6_subnet() {
        let (input, forward) = layout::DNS6_HOOKS;
        let build = |extra_fwd: &str| {
            let mut text = format!(
                "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-N PICKET-DNS6\n-N {input}\n-N {forward}\n\
-A INPUT -j {input}\n{extra_fwd}-A FORWARD -j {forward}\n"
            );
            for (hook, block_dot) in [(input, false), (forward, true)] {
                for r in dns6_rules("br0", block_dot) {
                    text.push_str(&format!("-A {hook} {r}\n"));
                }
            }
            for r in chain_rules(Family::V6, DNS6, &[]) {
                text.push_str(&format!("-A {DNS6} {r}\n"));
            }
            Table::parse(&text).unwrap()
        };
        let dns6 = vec!["br0".to_string()];
        let check = |t: &Table, scopes: &Scopes| {
            let w = Want {
                family: Family::V6,
                interfaces: &[],
                dns6: &dns6,
                dns6_block_dot: true,
                disabled: false,
                scopes,
            };
            plan(t, &w).dns6_reached
        };
        // No global IPv6 subnet on br0: empty subnet list must still treat an earlier global
        // source ACCEPT conservatively instead of assuming only fe80::/64 exists.
        let mut no_global = Scopes::default();
        no_global.subnets.insert("br0".into(), vec![]);
        let earlier_global = "-A FORWARD -s 2001:db8:1::/64 -p udp -m udp --dport 53 -j ACCEPT\n";
        assert_eq!(
            check(&build(earlier_global), &no_global),
            vec![("br0".to_string(), false)]
        );
        // Without any earlier source-scoped ACCEPT, an IPv4-only LAN still verifies.
        assert_eq!(check(&build(""), &no_global), vec![("br0".to_string(), true)]);
        // With a known global subnet, an unrelated subnet doesn't fail verification, while a
        // matching global or link-local ACCEPT does.
        let mut with_global = Scopes::default();
        with_global
            .subnets
            .insert("br0".into(), vec!["2001:db8:1::/64".parse().unwrap()]);
        let unrelated = "-A FORWARD -s 2001:db8:2::/64 -p udp -m udp --dport 53 -j ACCEPT\n";
        let link_local = "-A FORWARD -s fe80::/64 -p udp -m udp --dport 53 -j ACCEPT\n";
        assert_eq!(
            check(&build(unrelated), &with_global),
            vec![("br0".to_string(), true)]
        );
        assert_eq!(
            check(&build(earlier_global), &with_global),
            vec![("br0".to_string(), false)]
        );
        assert_eq!(
            check(&build(link_local), &with_global),
            vec![("br0".to_string(), false)]
        );
    }

    #[test]
    fn monitor_is_not_active_when_picket_mon_is_missing_or_incomplete() {
        let ifs = vec![("eth1".to_string(), FwMode::Monitor)];
        let w = Want {
            family: Family::V4,
            interfaces: &ifs,
            dns6: &[],
            dns6_block_dot: true,
            disabled: false,
            scopes: &Scopes::default(),
        };
        let placed = format!("{ZONE}-A ZW -i eth1 -j PICKET-MON\n{BLOCK_ALL}");
        let ok = Table::parse(&format!("{placed}{}", picket_chains(Family::V4))).unwrap();
        let p = plan(&ok, &w);
        assert_eq!(p.findings[0].state(), "active");
        assert!(p.findings[0].jump_ok);
        // Missing PICKET-MON chain: jump alone cannot report Monitor active.
        let missing_mon = Table::parse(&placed).unwrap();
        let p = plan(&missing_mon, &w);
        assert!(!p.findings[0].jump_ok);
        assert_eq!(p.findings[0].state(), "unavailable");
        assert!(p.restore.as_deref().is_some_and(|r| r.contains(":PICKET-MON")));
        // Empty PICKET-MON chain: still unavailable and scheduled for repair.
        let empty_mon = Table::parse(&format!("{placed}-N PICKET-MON\n")).unwrap();
        let p = plan(&empty_mon, &w);
        assert!(!p.findings[0].jump_ok);
        assert_eq!(p.findings[0].state(), "unavailable");
        assert!(p.restore.as_deref().is_some_and(|r| r.contains("-F PICKET-MON")));
    }

    #[test]
    fn duplicate_or_stray_accepting_jump_above_deny_fails_verification() {
        let ifs = vec![("eth1".to_string(), FwMode::Enforce)];
        let w = Want {
            family: Family::V4,
            interfaces: &ifs,
            dns6: &[],
            dns6_block_dot: true,
            disabled: false,
            scopes: &Scopes::default(),
        };
        let deny = "-A ZW -d 203.0.113.0/24 -j REJECT\n";
        let chains = picket_chains(Family::V4);
        // Duplicate -i eth1 -j PICKET-FWD above an administrator deny alongside the valid jump below it.
        let dup = Table::parse(&format!(
            "{ZONE}-A ZW -i eth1 -j PICKET-FWD\n{deny}-A ZW -i eth1 -j PICKET-FWD\n{BLOCK_ALL}{chains}"
        ))
        .unwrap();
        let p = plan(&dup, &w);
        assert!(!p.findings[0].jump_ok);
        assert_eq!(p.findings[0].state(), "unavailable");
        assert!(!p.all_ok());
        assert!(
            p.states
                .contains(&(Obj::Jump("eth1".into()), ObjState::Misplaced))
        );
        assert!(p.restore.as_deref().is_some_and(|r| r.contains("-D ZW")));
        // Stray interface-less -j PICKET-FWD above the deny.
        let stray_any = Table::parse(&format!(
            "{ZONE}-A ZW -j PICKET-FWD\n{deny}-A ZW -i eth1 -j PICKET-FWD\n{BLOCK_ALL}{chains}"
        ))
        .unwrap();
        let p = plan(&stray_any, &w);
        assert!(!p.findings[0].jump_ok);
        assert_eq!(p.findings[0].state(), "unavailable");
        // Stray jump for eth1 in another chain (FORWARD).
        let stray_chain = Table::parse(&format!(
            "{ZONE}-A FORWARD -i eth1 -j PICKET-FWD\n{deny}-A ZW -i eth1 -j PICKET-FWD\n{BLOCK_ALL}{chains}"
        ))
        .unwrap();
        let p = plan(&stray_chain, &w);
        assert!(!p.findings[0].jump_ok);
        assert_eq!(p.findings[0].state(), "unavailable");
        // Sibling interface jump (-i eth2) does not invalidate eth1.
        let sibling = Table::parse(&format!(
            "{ZONE}-A ZW -i eth2 -j PICKET-FWD\n{deny}-A ZW -i eth1 -j PICKET-FWD\n{BLOCK_ALL}{chains}"
        ))
        .unwrap();
        let p = plan(&sibling, &w);
        assert!(p.findings[0].jump_ok);
        assert_eq!(p.findings[0].state(), "active");
    }
}
