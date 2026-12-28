//! The port-53 redirect check (edge-firewall.md §4 "Redirect check", edge-unifi.md §3).
//!
//! Per family, interface and protocol (UDP and TCP), the helper walks the nat table from
//! `PREROUTING` the way the kernel would for a packet arriving on the interface from any of its
//! clients to any destination on port 53. The redirect counts as present only if **every** such
//! packet is proven to end in a DNAT to one of the gateway's own addresses at the `dns`
//! listener's port, which every one of them reaches. The walk is conservative:
//!
//! - each match is `Always`, `Never` or `Maybe` for the whole class of packets; an option the
//!   walk doesn't understand is `Maybe`;
//! - `-s` is honoured: a source match is `Always` only if it covers every on-link subnet of the
//!   interface, link-local ones included (a client querying the gateway's link-local address
//!   sends from its own), so a DNAT limited to some clients proves nothing;
//! - a correct DNAT that only maybe matches lets the rest of the packets continue; a wrong
//!   outcome (a DNAT elsewhere, another port, `ACCEPT`, an unknown target) that even maybe
//!   matches breaks the proof: an earlier rule that shadows the redirect is caught, and a later
//!   wrong rule shadowed by a correct one doesn't count.
//!
//! - UniFi's rule for guests who haven't signed in (`--mark 0x80000000/0x80000000`, to its own
//!   resolver) is judged by who can carry that mark ([`super::portal`]). Any other mark match is
//!   `Maybe`.
//!
//! The nat table is untrusted input, and the check runs on re-assert passes (triggered by
//! firewall changes, every 10 s while the lock watch is healthy, or every 2 s otherwise) and in
//! the start-up pass before `READY=1`: a run of conditional `RETURN`s
//! is walked in a loop, not by recursion; each chain is walked once per packet class and its
//! outcome reused wherever it is reached from; jumps nest at most [`MAX_DEPTH`] deep, a cycle is
//! never covered, and the whole check looks at no more than [`MAX_WALK_STEPS`] rules per family.
//! Running out of any of these counts as not covered (`redirect_missing`), never as present.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;

use super::model::{Neg, Rule, Spec, Table};
use super::plan::Family;
use super::portal::{self, Carried, Marks};

/// One address the gateway holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfAddr {
    pub ifname: String,
    pub addr: IpAddr,
    pub prefix: u8,
    /// The interface sits on another device, as a VLAN does.
    pub stacked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    fn name(self) -> &'static str {
        match self {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        }
    }
    fn number(self) -> &'static str {
        match self {
            Proto::Udp => "17",
            Proto::Tcp => "6",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    Never,
    Maybe,
    Always,
}

impl Tri {
    fn and(self, o: Tri) -> Tri {
        match (self, o) {
            (Tri::Never, _) | (_, Tri::Never) => Tri::Never,
            (Tri::Always, Tri::Always) => Tri::Always,
            _ => Tri::Maybe,
        }
    }
    fn not_if(self, neg: bool) -> Tri {
        if !neg {
            return self;
        }
        match self {
            Tri::Never => Tri::Always,
            Tri::Always => Tri::Never,
            Tri::Maybe => Tri::Maybe,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Every packet reaching this point ends in a correct DNAT.
    Covered,
    /// Some packet may end elsewhere.
    NotCovered,
    /// Some packets fall out of the chain (back to the caller) undecided; the rest are covered.
    Falls,
}

/// The class of packets being checked.
struct Class<'a> {
    family: Family,
    iface: &'a str,
    proto: Proto,
    /// The packets' destination port.
    dport: u16,
    /// The listener's port.
    port: u16,
    /// The interface's on-link subnets in this family (clients' sources).
    subnets: Vec<IpNet>,
    /// The gateway's own addresses (DNAT targets that count), loopback excluded.
    own: Vec<IpAddr>,
    /// The interface has an address of this family for a REDIRECT to go to.
    redirect_reaches: bool,
    /// Whether a match on the hotspot portal's mark holds.
    portal_mark: Tri,
}

/// Deepest jump nesting followed.
pub const MAX_DEPTH: usize = 16;
/// Most rules one walk (one redirect interface and protocol) looks at. Chain outcomes are
/// memoised, so a walk looks at each rule at most once and this covers any table that parses
/// ([`super::model::MAX_RULES`]): the budget bounds the cost (at most 2 × interfaces × this per
/// family and pass) without ever failing a table it could prove (edge-firewall.md §4 redirect
/// check; README §2 Bounded).
pub const MAX_WALK_STEPS: usize = super::model::MAX_RULES;
const DNS_PORT: u16 = 53;

fn parse_net(s: &str, family: Family) -> Option<IpNet> {
    let n = s
        .parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))?;
    match (family, n) {
        (Family::V4, IpNet::V4(_)) | (Family::V6, IpNet::V6(_)) => Some(n),
        _ => None,
    }
}

impl Class<'_> {
    fn iface_match(&self, n: &Neg) -> Tri {
        let hit = match n.val.strip_suffix('+') {
            Some(prefix) => self.iface.starts_with(prefix),
            None => n.val == self.iface,
        };
        (if hit { Tri::Always } else { Tri::Never }).not_if(n.neg)
    }

    fn proto_match(&self, n: &Neg) -> Tri {
        let v = n.val.to_ascii_lowercase();
        let hit = if v == "all" || v == "0" {
            true
        } else {
            v == self.proto.name() || v == self.proto.number()
        };
        (if hit { Tri::Always } else { Tri::Never }).not_if(n.neg)
    }

    fn src_match(&self, n: &Neg) -> Tri {
        let Some(net) = parse_net(&n.val, self.family) else {
            return Tri::Maybe;
        };
        let t = if net.prefix_len() == 0 {
            Tri::Always
        } else if self.subnets.is_empty() {
            Tri::Maybe
        } else if self.subnets.iter().all(|s| net.contains(s)) {
            Tri::Always
        } else if self.subnets.iter().all(|s| !net.contains(s) && !s.contains(&net)) {
            Tri::Never
        } else {
            Tri::Maybe
        };
        t.not_if(n.neg)
    }

    fn dst_match(&self, n: &Neg) -> Tri {
        // Any destination: only a match on everything is certain.
        match parse_net(&n.val, self.family) {
            Some(net) if net.prefix_len() == 0 => Tri::Always.not_if(n.neg),
            _ => Tri::Maybe,
        }
    }

    fn port_in(&self, list: &str) -> Option<bool> {
        let mut any = false;
        for part in list.split(',') {
            let (a, b) = match part.split_once(':') {
                Some((a, b)) => (
                    if a.is_empty() { 0 } else { a.parse::<u16>().ok()? },
                    if b.is_empty() {
                        u16::MAX
                    } else {
                        b.parse::<u16>().ok()?
                    },
                ),
                None => {
                    let p = part.parse::<u16>().ok()?;
                    (p, p)
                }
            };
            any |= a <= self.dport && self.dport <= b;
        }
        Some(any)
    }

    fn module_match(&self, m: &super::model::Module, proto_fixed: bool) -> Tri {
        let mut t = Tri::Always;
        match m.name.as_str() {
            "comment" => {}
            "udp" | "tcp" => {
                if m.name != self.proto.name() {
                    return Tri::Never;
                }
                for o in &m.opts {
                    let ot = match o.name.as_str() {
                        "--dport" | "--destination-port" => {
                            match o.args.first().and_then(|a| self.port_in(a)) {
                                Some(true) => Tri::Always,
                                Some(false) => Tri::Never,
                                None => Tri::Maybe,
                            }
                        }
                        "--sport" | "--source-port" => match o.args.first().map(String::as_str) {
                            Some("0:65535") | Some(":") => Tri::Always,
                            _ => Tri::Maybe,
                        },
                        _ => Tri::Maybe,
                    };
                    t = t.and(ot.not_if(o.neg));
                }
            }
            "multiport" => {
                if !proto_fixed {
                    return Tri::Maybe;
                }
                for o in &m.opts {
                    let ot = match o.name.as_str() {
                        "--dports" | "--destination-ports" => {
                            match o.args.first().and_then(|a| self.port_in(a)) {
                                Some(true) => Tri::Always,
                                Some(false) => Tri::Never,
                                None => Tri::Maybe,
                            }
                        }
                        "--ports" => match o.args.first().and_then(|a| self.port_in(a)) {
                            Some(true) => Tri::Always,
                            _ => Tri::Maybe,
                        },
                        _ => Tri::Maybe,
                    };
                    t = t.and(ot.not_if(o.neg));
                }
            }
            "mark" => {
                t = match portal::portal_match(m) {
                    Some(neg) => self.portal_mark.not_if(neg),
                    None => Tri::Maybe,
                }
            }
            "conntrack" | "state" => {
                for o in &m.opts {
                    let ot = match o.name.as_str() {
                        // A connection's first packet: NEW. In the filter table it can be
                        // translated as well.
                        "--ctstate" | "--state" => {
                            let has = |states: &[&str]| {
                                o.args
                                    .first()
                                    .is_some_and(|a| a.split(',').any(|s| states.contains(&s)))
                            };
                            if has(&["NEW"]) {
                                Tri::Always
                            } else if has(&["DNAT", "SNAT"]) {
                                Tri::Maybe
                            } else {
                                Tri::Never
                            }
                        }
                        _ => Tri::Maybe,
                    };
                    t = t.and(ot.not_if(o.neg));
                }
            }
            _ => t = Tri::Maybe,
        }
        t
    }

    fn rule_match(&self, s: &Spec) -> Tri {
        let mut t = if s.unknown > 0 { Tri::Maybe } else { Tri::Always };
        if let Some(n) = &s.in_if {
            t = t.and(self.iface_match(n));
        }
        if s.out_if.is_some() || s.fragment.is_some() {
            t = t.and(Tri::Maybe);
        }
        if let Some(n) = &s.proto {
            t = t.and(self.proto_match(n));
        }
        if let Some(n) = &s.src {
            t = t.and(self.src_match(n));
        }
        if let Some(n) = &s.dst {
            t = t.and(self.dst_match(n));
        }
        let proto_fixed = s
            .proto
            .as_ref()
            .is_some_and(|p| !p.neg && self.proto_match(p) == Tri::Always);
        for m in &s.modules {
            t = t.and(self.module_match(m, proto_fixed));
        }
        t
    }

    /// Is this DNAT target one of the gateway's own addresses at the listener's port?
    fn dnat_ok(&self, s: &Spec) -> bool {
        let Some(tg) = &s.target else { return false };
        let dests: Vec<&String> = tg
            .opts
            .iter()
            .filter(|o| o.name == "--to-destination" || o.name == "--to")
            .flat_map(|o| o.args.iter())
            .collect();
        if dests.is_empty() || tg.opts.iter().any(|o| o.neg) {
            return false;
        }
        dests.iter().all(|d| self.dest_ok(d))
    }

    fn dest_ok(&self, d: &str) -> bool {
        // [addr]:port, addr:port (IPv4), with optional ranges a-b and p1-p2.
        let (addr, port) = if let Some(rest) = d.strip_prefix('[') {
            let Some((a, p)) = rest.split_once(']') else {
                return false;
            };
            (a, p.strip_prefix(':'))
        } else if self.family == Family::V4 {
            match d.split_once(':') {
                Some((a, p)) => (a, Some(p)),
                None => (d, None),
            }
        } else {
            (d, None)
        };
        let single = |s: &str| -> Option<String> {
            match s.split_once('-') {
                Some((a, b)) if a == b => Some(a.to_string()),
                Some(_) => None,
                None => Some(s.to_string()),
            }
        };
        let Some(addr) = single(addr) else { return false };
        let Ok(ip) = addr.parse::<IpAddr>() else {
            return false;
        };
        let port_ok = match port {
            Some(p) => single(p).and_then(|p| p.parse::<u16>().ok()) == Some(self.port),
            None => self.port == DNS_PORT,
        };
        port_ok && self.own.contains(&ip)
    }

    fn redirect_ok(&self, s: &Spec) -> bool {
        // REDIRECT is a DNAT to one of the incoming interface's own addresses.
        let Some(tg) = &s.target else { return false };
        if tg.opts.iter().any(|o| o.neg) {
            return false;
        }
        match tg.opt("--to-ports").and_then(|o| o.args.first()) {
            Some(p) => {
                let p = match p.split_once('-') {
                    Some((a, b)) if a == b => a,
                    Some(_) => return false,
                    None => p.as_str(),
                };
                p.parse::<u16>().ok() == Some(self.port) && self.redirect_reaches
            }
            None => self.port == DNS_PORT && self.redirect_reaches,
        }
    }

    fn goal_met(&self, goal: Goal<'_>, target: &str, s: &Spec) -> bool {
        match goal {
            Goal::Redirect => {
                (target == "DNAT" && self.dnat_ok(s)) || (target == "REDIRECT" && self.redirect_ok(s))
            }
            Goal::Hook(hook) => target == hook || matches!(target, "DROP" | "REJECT"),
        }
    }

    /// A rule of `t` that may set the hotspot portal's mark on some packet of the class. `tracked`:
    /// conntrack has seen the packets by then, so the walk's view of their state holds.
    fn mark_setter(&self, t: &Table, tracked: bool) -> Option<String> {
        let mut seen = HashSet::from(["PREROUTING"]);
        let mut todo = vec!["PREROUTING"];
        while let Some(chain) = todo.pop() {
            for r in t.chain(chain).into_iter().flat_map(|c| &c.rules) {
                let Some(s) = r.spec() else {
                    return Some("rule too long to read".into());
                };
                let mut may_match = s.clone();
                if !tracked {
                    may_match
                        .modules
                        .retain(|m| !matches!(m.name.as_str(), "conntrack" | "state"));
                }
                if self.rule_match(&may_match) == Tri::Never {
                    continue;
                }
                match &s.target {
                    Some(tg) if t.has_chain(&tg.name) => {
                        if seen.insert(&tg.name) {
                            todo.push(&tg.name);
                        }
                    }
                    Some(tg) if portal::target_may_set(tg) => {
                        return Some(portal::shown(&r.args_text().unwrap_or_default()));
                    }
                    _ => {}
                }
            }
        }
        None
    }

    /// The outcome of `chain` for this class and `goal`, walked once and then reused.
    fn walk<'t>(&self, t: &'t Table, chain: &'t str, goal: Goal<'_>, w: &mut Walk<'t>) -> Outcome {
        if let Some(&o) = w.memo.get(chain) {
            return o;
        }
        if w.stack.len() > MAX_DEPTH || w.stack.contains(&chain) {
            return Outcome::NotCovered;
        }
        let Some(c) = t.chain(chain) else {
            return Outcome::NotCovered;
        };
        w.stack.push(chain);
        let out = self.walk_rules(t, &c.rules, goal, w);
        w.stack.pop();
        w.memo.insert(chain, out);
        out
    }

    fn walk_rules<'t>(&self, t: &'t Table, rules: &'t [Rule], goal: Goal<'_>, w: &mut Walk<'t>) -> Outcome {
        // Some packets already left this chain undecided (a RETURN or a goto that only maybe
        // matched): the rest can at best be covered, so the chain as a whole falls.
        let mut some_fell = false;
        let covered = |some_fell: bool| {
            if some_fell {
                Outcome::Falls
            } else {
                Outcome::Covered
            }
        };
        for r in rules {
            if w.steps == 0 {
                return Outcome::NotCovered;
            }
            w.steps -= 1;
            let Some(s) = r.spec() else {
                // Opaque: unknown match and target.
                return Outcome::NotCovered;
            };
            let m = self.rule_match(s);
            if matches!(goal, Goal::Hook(_)) && super::layout::is_ours(r) {
                // `PICKET-FWD` accepts granted destinations, a query to one among them: ahead
                // of the hook, it may let the query skip it. The other chains only return or
                // reject.
                if r.target_name() == Some(super::layout::FWD) && m != Tri::Never {
                    return Outcome::NotCovered;
                }
                continue;
            }
            if m == Tri::Never {
                continue;
            }
            let Some(target) = s.target_name() else { continue };
            match target {
                _ if self.goal_met(goal, target, s) => {
                    if m == Tri::Always {
                        return covered(some_fell);
                    }
                }
                // The marked packets' walk holds only while they keep the mark.
                "MARK" | "CONNMARK"
                    if self.portal_mark == Tri::Always
                        && s.target.as_ref().is_some_and(portal::target_may_change) =>
                {
                    return Outcome::NotCovered;
                }
                "LOG" | "NFLOG" | "MARK" | "CONNMARK" | "TRACE" | "AUDIT" => {}
                "RETURN" => {
                    if m == Tri::Always {
                        return Outcome::Falls;
                    }
                    // Some packets return, the rest go on here.
                    some_fell = true;
                }
                name if t.has_chain(name) => {
                    let sub = self.walk(t, name, goal, w);
                    let goto = s.target.as_ref().is_some_and(|tg| tg.goto);
                    match (sub, m) {
                        (Outcome::NotCovered, _) => return Outcome::NotCovered,
                        (Outcome::Covered, Tri::Always) => return covered(some_fell),
                        // A goto doesn't come back here: falling out of it returns from this
                        // chain.
                        (Outcome::Falls, Tri::Always) if goto => return Outcome::Falls,
                        (Outcome::Falls, _) if goto => some_fell = true,
                        _ => {} // the rest continue here
                    }
                }
                // Any other target (DNAT elsewhere, ACCEPT, DROP in redirect mode, or an unknown
                // target) may let matching packets miss the goal.
                _ => return Outcome::NotCovered,
            }
        }
        Outcome::Falls
    }
}

/// What a [`Class::walk`] proves every packet in the class reaches.
#[derive(Clone, Copy)]
enum Goal<'a> {
    /// A DNAT or REDIRECT to Picket's listener.
    Redirect,
    /// `hook` (or a DROP/REJECT ahead of it) in a filter table, skipping Picket's own jumps.
    Hook(&'a str),
}

/// One class's walk: outcomes of the chains walked so far, the chains being walked, and the
/// steps left of its budget.
struct Walk<'t> {
    memo: HashMap<&'t str, Outcome>,
    stack: Vec<&'t str>,
    steps: usize,
}

/// What the check proves of one interface's port-53 traffic in one family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// Every query reaches the listener.
    Redirect,
    /// Every query does, but for guests who haven't signed in at UniFi's hotspot portal: UniFi's
    /// own resolver answers them.
    AfterSignIn,
    /// Neither is proven; why, when it is only that the portal's mark can't be ruled out.
    Missing(Option<String>),
}

/// Is the redirect present for one family? `interfaces` are `redirect.interfaces`, `port` the
/// listener's port.
pub fn redirect_present(
    nat: &Table,
    family: Family,
    interfaces: &[String],
    port: u16,
    addrs: &[IfAddr],
) -> bool {
    redirect_coverage(nat, family, interfaces, port, addrs, &Ok(Marks::default()))
        .iter()
        .all(|(_, c)| *c == Coverage::Redirect)
}

/// [`redirect_present`] per interface, in the order given: each network's coverage is reported
/// on its own, so one network's gap never hides behind another's redirect. `marks` counts only if
/// `nat` matches the hotspot portal's mark ([`portal::uses_portal_mark`]); an error says why it
/// couldn't be read.
pub fn redirect_coverage(
    nat: &Table,
    family: Family,
    interfaces: &[String],
    port: u16,
    addrs: &[IfAddr],
    marks: &Result<Marks, String>,
) -> Vec<(String, Coverage)> {
    redirect_coverage_within(nat, family, interfaces, port, addrs, marks, MAX_WALK_STEPS)
}

/// The sources a client on `iface` may send from in `family`: its on-link subnets and, for IPv6,
/// the link-local prefix, which every IPv6 client holds whether or not the gateway lists an
/// address in it (a query to the gateway's link-local address comes from the client's own).
pub fn client_subnets(addrs: &[IfAddr], family: Family, iface: &str) -> Vec<IpNet> {
    let mut v: Vec<IpNet> = addrs
        .iter()
        .filter(|a| a.ifname == iface && fam_ok(family, &a.addr))
        .filter_map(|a| IpNet::new(a.addr, a.prefix).ok().map(|n| n.trunc()))
        .collect();
    if family == Family::V6 {
        let ll = IpNet::V6(ipnet::Ipv6Net::new_assert(
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            64,
        ));
        if !v.contains(&ll) {
            v.push(ll);
        }
    }
    v.sort();
    v.dedup();
    v
}

fn fam_ok(family: Family, a: &IpAddr) -> bool {
    matches!(
        (family, a),
        (Family::V4, IpAddr::V4(_)) | (Family::V6, IpAddr::V6(_))
    )
}

/// [`redirect_coverage`] with `steps` per walk.
fn redirect_coverage_within(
    nat: &Table,
    family: Family,
    interfaces: &[String],
    port: u16,
    addrs: &[IfAddr],
    marks: &Result<Marks, String>,
    steps: usize,
) -> Vec<(String, Coverage)> {
    let portal = portal::uses_portal_mark(nat);
    let own: Vec<IpAddr> = addrs
        .iter()
        .map(|a| a.addr)
        .filter(|a| fam_ok(family, a) && !a.is_loopback())
        .collect();
    let mut out = Vec::with_capacity(interfaces.len());
    for iface in interfaces {
        let subnets = client_subnets(addrs, family, iface);
        let redirect_reaches = addrs
            .iter()
            .any(|a| &a.ifname == iface && fam_ok(family, &a.addr));
        let classes = |port, portal_mark| {
            [Proto::Udp, Proto::Tcp].map(|proto| Class {
                family,
                iface,
                proto,
                dport: DNS_PORT,
                port,
                subnets: subnets.clone(),
                own: own.clone(),
                redirect_reaches,
                portal_mark,
            })
        };
        let covered = |classes: &[Class<'_>]| {
            classes.iter().all(|class| {
                let mut w = Walk {
                    memo: HashMap::new(),
                    stack: Vec::new(),
                    steps,
                };
                class.walk(nat, "PREROUTING", Goal::Redirect, &mut w) == Outcome::Covered
            })
        };
        // Who carries the portal's mark is settled once the packets without it are proven.
        let unmarked = classes(port, Tri::Never);
        let coverage = if !covered(&unmarked) {
            Coverage::Missing(None)
        } else if !portal {
            Coverage::Redirect
        } else {
            let stacked = addrs.iter().any(|a| &a.ifname == iface && a.stacked);
            match carried(nat, marks, &unmarked, stacked) {
                Ok(Carried::Never) => Coverage::Redirect,
                // The gateway's port 53 is UniFi's: none of the marked queries needs a Picket port.
                Ok(Carried::BeforeSignIn) if covered(&classes(DNS_PORT, Tri::Always)) => {
                    Coverage::AfterSignIn
                }
                // UniFi's chain for them is empty: they go on to Picket's redirect. Asked second,
                // as a listener on port 53 can't be told from UniFi's resolver.
                Ok(Carried::BeforeSignIn) if covered(&classes(port, Tri::Always)) => Coverage::Redirect,
                Ok(Carried::BeforeSignIn) => Coverage::Missing(Some(format!(
                    "DNS with UniFi's hotspot mark {:#x} isn't shown to reach UniFi's resolver on port 53 or Picket's port {port}",
                    portal::PORTAL_MARK
                ))),
                Err(why) => Coverage::Missing(Some(format!(
                    "who carries UniFi's hotspot mark {:#x} can't be told: {why}",
                    portal::PORTAL_MARK
                ))),
            }
        };
        out.push((iface.clone(), coverage));
    }
    out
}

/// Whose packets on the interface of `classes` carry the hotspot portal's mark in the nat table.
/// `stacked`: the interface sits on another device, whose bridge may have marked them.
fn carried(
    nat: &Table,
    marks: &Result<Marks, String>,
    classes: &[Class<'_>],
    stacked: bool,
) -> Result<Carried, String> {
    if stacked {
        return Err("the interface sits on another device".into());
    }
    let marks = marks.as_ref().map_err(Clone::clone)?;
    // The raw table comes before conntrack.
    let tables = [
        (marks.raw.as_ref(), false),
        (marks.mangle.as_ref(), true),
        (Some(nat), true),
    ];
    for (t, tracked) in tables.into_iter().filter_map(|(t, tracked)| Some((t?, tracked))) {
        // Wherever it is: it may set or clear the mark before the rest of its rule is compared.
        if portal::copies_socket_mark(t) {
            return Err("an iptables rule copies the mark of a socket".into());
        }
        if let Some(rule) = classes.iter().find_map(|c| c.mark_setter(t, tracked)) {
            return Err(format!("iptables {rule}"));
        }
    }
    match classes.first() {
        Some(c) => portal::bridge_carried(&marks.bridge, c.iface),
        None => Ok(Carried::Never),
    }
}

/// UniFi's chain for the NAT rules an administrator (or Picket) makes.
const NAT_RULES: &str = "UBIOS_PREROUTING_USER_HOOK";
/// UniFi's chain for Content Filtering.
const CONTENT_FILTER: &str = "DNSFILTER";

/// The other port that a NAT rule of UniFi's may send some IPv6 port-53 query from `iface` to, given
/// the ip6 nat table. The IPv6 DNS reject never sees such a query: it matches port 53 in the filter
/// table, which comes later. Only [`NAT_RULES`] and [`CONTENT_FILTER`] count: another chain of UniFi's
/// holds a rule for packets with a mark of its own, which would always look like a maybe.
pub fn dns6_moved_to(nat: &Table, iface: &str, addrs: &[IfAddr]) -> Option<String> {
    // Without addresses every source match is a maybe.
    let subnets = if addrs.is_empty() {
        Vec::new()
    } else {
        client_subnets(addrs, Family::V6, iface)
    };
    let classes = [Proto::Udp, Proto::Tcp].map(|proto| Class {
        family: Family::V6,
        iface,
        proto,
        dport: DNS_PORT,
        port: DNS_PORT,
        subnets: subnets.clone(),
        own: Vec::new(),
        redirect_reaches: false,
        portal_mark: Tri::Maybe,
    });
    let chains = [NAT_RULES, CONTENT_FILTER]
        .into_iter()
        .filter_map(|c| nat.chain(c));
    chains.flat_map(|c| &c.rules).find_map(|r| {
        let s = r.spec()?;
        let port = target_port(s)?;
        (port != "53" && classes.iter().any(|c| c.rule_match(s) != Tri::Never)).then(|| port.to_owned())
    })
}

/// The port (or ports) a DNAT or REDIRECT rule of the ip6 nat table sends to; `None` when it keeps
/// the port, or is another kind of rule.
fn target_port(s: &Spec) -> Option<&str> {
    let tg = s.target.as_ref()?;
    match tg.name.as_str() {
        "DNAT" => tg
            .opts
            .iter()
            .filter(|o| o.name == "--to-destination")
            .flat_map(|o| &o.args)
            .find_map(|d| match d.strip_prefix(':') {
                // Not an address such as `::1`.
                Some(port) if !port.contains(':') => Some(port),
                _ => d.split_once("]:").map(|(_, port)| port),
            }),
        "REDIRECT" => tg.opt("--to-ports")?.args.first().map(String::as_str),
        _ => None,
    }
}

/// Does every NEW packet of `queries` (protocol and destination port) arriving on `iface` from its
/// clients reach `hook` from the built-in chain `from` of a filter table, or meet a DROP or REJECT
/// on the way?
/// Where the IPv6 DNS reject sits first in a UniFi hook chain, this proves that nothing ahead of
/// the hook accepts the query instead. The walk is the redirect check's: conservative, memoised
/// and bounded; Picket's own jumps are skipped, except one to `PICKET-FWD` that may match (it
/// accepts granted destinations); an `ACCEPT` or unknown target that may match breaks the proof, and falling off the built-in chain (its policy) is not reaching the hook.
pub fn hook_reached(
    t: &Table,
    family: Family,
    iface: &str,
    subnets: &[IpNet],
    from: &str,
    hook: &str,
    queries: &[(Proto, u16)],
) -> bool {
    if from == hook {
        return t.has_chain(hook);
    }
    for &(proto, dport) in queries {
        let class = Class {
            family,
            iface,
            proto,
            port: dport,
            dport,
            subnets: subnets.to_vec(),
            own: Vec::new(),
            redirect_reaches: false,
            portal_mark: Tri::Maybe,
        };
        let mut w = Walk {
            memo: HashMap::new(),
            stack: Vec::new(),
            steps: MAX_WALK_STEPS,
        };
        if class.walk(t, from, Goal::Hook(hook), &mut w) != Outcome::Covered {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nat(rules: &str) -> Table {
        Table::parse(&format!(
            "-P PREROUTING ACCEPT\n-N HOOK\n-A PREROUTING -j HOOK\n{rules}"
        ))
        .unwrap()
    }

    fn addrs() -> Vec<IfAddr> {
        let a = |i: &str, ip: &str, p| IfAddr {
            ifname: i.into(),
            addr: ip.parse().unwrap(),
            prefix: p,
            stacked: false,
        };
        vec![
            a("lo", "127.0.0.1", 8),
            a("br0", "192.168.1.1", 24),
            a("br0", "fd00::1", 64),
            a("br10", "192.168.10.1", 24),
        ]
    }

    fn present(t: &Table, f: Family, ifs: &[&str], port: u16) -> bool {
        let ifs: Vec<String> = ifs.iter().map(|s| s.to_string()).collect();
        redirect_present(t, f, &ifs, port, &addrs())
    }

    const OK: &str = "-A HOOK -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination 192.168.1.1:5335\n\
-A HOOK -i br0 -p tcp -m tcp --dport 53 -j DNAT --to-destination 192.168.1.1:5335\n";

    #[test]
    fn both_protocols_and_every_interface() {
        assert!(present(&nat(OK), Family::V4, &["br0"], 5335));
        let udp_only = OK.lines().next().unwrap().to_string() + "\n";
        assert!(!present(&nat(&udp_only), Family::V4, &["br0"], 5335));
        assert!(!present(&nat(OK), Family::V4, &["br0", "br10"], 5335));
    }

    /// The rules as UniFi writes them for a WireGuard server and an IPsec tunnel. The tunnel's interface has
    /// no IPv4 address, and its DNS goes to a LAN's.
    #[test]
    fn a_vpns_redirect_is_proven() {
        let mut a = addrs();
        a.push(IfAddr {
            ifname: "wgsrv1".into(),
            addr: "198.51.100.1".parse().unwrap(),
            prefix: 24,
            stacked: false,
        });
        let rules = |to_site: &str| {
            [("wgsrv1", "198.51.100.1"), ("vti64", to_site)]
                .iter()
                .flat_map(|(i, to)| {
                    ["udp", "tcp"].map(|p| {
                        format!(
                            "-A HOOK -i {i} -p {p} -m {p} --dport 53 -m comment --comment 7 -j DNAT \
                             --to-destination {to}:5335\n"
                        )
                    })
                })
                .collect::<String>()
        };
        for (vpn, to_site, proven) in [
            ("wgsrv1", "192.168.1.1", true),
            ("vti64", "192.168.1.1", true),
            ("vti64", "192.168.7.1", false),
            ("vti65", "192.168.1.1", false),
        ] {
            let got = redirect_present(&nat(&rules(to_site)), Family::V4, &[vpn.into()], 5335, &a);
            assert_eq!(got, proven, "{vpn} to {to_site}");
        }
    }

    #[test]
    fn wrong_port_host_or_range_is_missing() {
        assert!(!present(&nat(OK), Family::V4, &["br0"], 5353));
        let elsewhere = OK.replace("192.168.1.1:5335", "1.1.1.1:5335");
        assert!(!present(&nat(&elsewhere), Family::V4, &["br0"], 5335));
        // Without a port the packet keeps port 53: right only for a listener on 53.
        let no_port = OK.replace("192.168.1.1:5335", "192.168.1.1");
        assert!(!present(&nat(&no_port), Family::V4, &["br0"], 5335));
        assert!(present(&nat(&no_port), Family::V4, &["br0"], 53));
        // Loopback doesn't count as one of the gateway's addresses for LAN clients.
        let lo = OK.replace("192.168.1.1:5335", "127.0.0.1:5335");
        assert!(!present(&nat(&lo), Family::V4, &["br0"], 5335));
        // A range could send some queries elsewhere.
        let range = OK.replace("192.168.1.1:5335", "192.168.1.1-192.168.1.2:5335");
        assert!(!present(&nat(&range), Family::V4, &["br0"], 5335));
        let ports = OK.replace("192.168.1.1:5335", "192.168.1.1:5335-5336");
        assert!(!present(&nat(&ports), Family::V4, &["br0"], 5335));
    }

    #[test]
    fn multiport_and_interface_wildcards() {
        let mp = "-A HOOK -i br+ -p udp -m multiport --dports 53,853 -j DNAT --to-destination 192.168.10.1:5335\n\
-A HOOK -i br+ -p tcp -m multiport --dports 1:100 -j DNAT --to-destination 192.168.10.1:5335\n";
        assert!(present(&nat(mp), Family::V4, &["br0", "br10"], 5335));
        // A multiport list that leaves out 53 doesn't match.
        let not53 = mp.replace("1:100", "54:100");
        assert!(!present(&nat(&not53), Family::V4, &["br0"], 5335));
    }

    #[test]
    fn a_nat_rule_that_moves_ipv6_dns_to_another_port_is_found() {
        let to = |rules: &str, addrs: &[IfAddr]| {
            let t = format!("-P PREROUTING ACCEPT\n-N {NAT_RULES}\n-N OTHER\n{rules}");
            dns6_moved_to(&Table::parse(&t).unwrap(), "br0", addrs)
        };
        let moved = |rule: &str| to(&format!("-A {NAT_RULES} {rule}\n"), &addrs());
        let found = Some("5353".to_owned());
        assert_eq!(
            moved("-i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::9]:5353"),
            found
        );
        assert_eq!(
            moved("-p tcp -m tcp --dport 1:100 -j DNAT --to-destination [fd00::9]:5353"),
            found
        );
        assert_eq!(
            moved("-i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353"),
            found
        );
        assert_eq!(
            moved("-i br0 -p udp -m udp --dport 53 -j DNAT --to-destination :5353"),
            found
        );
        let filtering = "-N DNSFILTER\n-A DNSFILTER -i br0 -p udp -m udp --dport 53 \
                         -m set --match-set dnsfilter6 src -j DNAT --to-destination [fd00::9]:1053\n";
        assert_eq!(to(filtering, &addrs()), Some("1053".to_owned()));
        // It may match some client only, or some destination.
        let some = "-s fd00::7/128 -d 2001:db8::53/128 -i br0 -p udp -m udp --dport 53";
        assert_eq!(
            moved(&format!("{some} -j DNAT --to-destination [fd00::9]:5353")),
            found
        );
        for keeps in [
            // The port stays, so the reject sees it.
            "-i br0 -p udp -m udp --dport 53 -j DNAT --to-destination fd00::9",
            "-i br0 -p udp -m udp --dport 53 -j DNAT --to-destination ::1",
            "-i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::9]:53",
            "-i br0 -p udp -m udp --dport 53 -j ACCEPT",
            // Another network, port, protocol or source.
            "-i br10 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::9]:5353",
            "-i br0 -p udp -m udp --dport 443 -j DNAT --to-destination [fd00::9]:5353",
            "-i br0 -p icmpv6 -j DNAT --to-destination [fd00::9]:5353",
            "-s fd01::/64 -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::9]:5353",
        ] {
            assert_eq!(moved(keeps), None, "{keeps}");
        }
        // Without addresses, any source may be the network's.
        let scoped = "-s fd01::/64 -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::9]:5353";
        assert_eq!(to(&format!("-A {NAT_RULES} {scoped}\n"), &[]), found);
        // A chain of UniFi's own.
        let own = "-A OTHER -p udp -m udp --dport 53 -m mark --mark 0x1/0x1 -j REDIRECT --to-ports 20201\n";
        assert_eq!(to(own, &addrs()), None);
    }

    #[test]
    fn ipv6_targets() {
        let v6 = "-A HOOK -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::1]:5335\n\
-A HOOK -i br0 -p tcp -m tcp --dport 53 -j DNAT --to-destination [fd00::1]:5335\n";
        assert!(present(&nat(v6), Family::V6, &["br0"], 5335));
        // A bare IPv6 address has no port: port 53 is kept.
        let bare = v6.replace("[fd00::1]:5335", "fd00::1");
        assert!(!present(&nat(&bare), Family::V6, &["br0"], 5335));
        assert!(present(&nat(&bare), Family::V6, &["br0"], 53));
        // An IPv4 address of the gateway doesn't count in ip6tables.
        assert!(!present(&nat(OK), Family::V6, &["br0"], 5335));
    }

    #[test]
    fn an_earlier_accept_or_destination_limited_dnat_breaks_the_proof() {
        let t = Table::parse(&format!(
            "-P PREROUTING ACCEPT\n-N HOOK\n-A PREROUTING -i br0 -j ACCEPT\n-A PREROUTING -j HOOK\n{OK}"
        ))
        .unwrap();
        assert!(!present(&t, Family::V4, &["br0"], 5335));
        // Queries to 8.8.8.8 would go to 1.1.1.1 unfiltered: the redirect doesn't cover them.
        let limited = format!(
            "-A HOOK -i br0 -d 8.8.8.8/32 -p udp -m udp --dport 53 -j DNAT --to-destination 1.1.1.1\n{OK}"
        );
        assert!(!present(&nat(&limited), Family::V4, &["br0"], 5335));
        // A rule for another interface doesn't matter.
        let other =
            format!("-A HOOK -i br10 -p udp -m udp --dport 53 -j DNAT --to-destination 1.1.1.1\n{OK}");
        assert!(present(&nat(&other), Family::V4, &["br0"], 5335));
    }

    /// A rule ahead of the redirect that may take some of its queries breaks the proof, and so does a
    /// redirect that takes only some.
    #[test]
    fn a_redirect_that_may_miss_queries_is_not_proven() {
        for ahead in [
            "-p all -j ACCEPT",
            "-p 0 -j ACCEPT",
            "-p 17 -j ACCEPT",
            "-p udp --dport 5353 -j ACCEPT",
            "-i br0 -g EMPTY",
            "-g EMPTY",
            "-p udp -m udp --sport 1024:65535 -j ACCEPT",
        ] {
            let t = nat(&format!("-N EMPTY\n-A HOOK {ahead}\n{OK}"));
            assert!(!present(&t, Family::V4, &["br0"], 5335), "{ahead}");
        }
        // A jump comes back, and another protocol is no matter.
        for ahead in ["-j EMPTY", "-p 1 -j ACCEPT", "! -p all -j ACCEPT"] {
            let t = nat(&format!("-N EMPTY\n-A HOOK {ahead}\n{OK}"));
            assert!(present(&t, Family::V4, &["br0"], 5335), "{ahead}");
        }
        for part in [
            "-d 198.51.100.0/24",
            "-s 192.168.1.0/25",
            "-o eth4",
            "-f",
            "--dport 53",
            "-m limit --limit 5/sec",
        ] {
            let t = nat(&OK.replace("-i br0", &format!("-i br0 {part}")));
            assert!(!present(&t, Family::V4, &["br0"], 5335), "{part}");
        }
        assert!(present(
            &nat(&OK.replace("-i br0", "-i br0 -d 0.0.0.0/0")),
            Family::V4,
            &["br0"],
            5335
        ));
        let to = |ports: &str| {
            let target = format!("REDIRECT --to-ports {ports}");
            nat(&OK.replace("DNAT --to-destination 192.168.1.1:5335", &target))
        };
        assert!(present(&to("5335-5335"), Family::V4, &["br0"], 5335));
        assert!(!present(&to("5335-5336"), Family::V4, &["br0"], 5335));
    }

    /// Runs `f` on a thread with a 2 MiB stack (a tokio worker's default) and fails if it
    /// overflows or takes longer than `limit`.
    fn bounded<T: Send + 'static>(limit: std::time::Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = tx.send(f());
            })
            .unwrap();
        rx.recv_timeout(limit)
            .expect("the walk overflowed its stack or ran too long")
    }

    #[test]
    fn long_runs_of_conditional_returns_do_not_overflow_the_stack() {
        // README "Untrusted input": a valid 10,000-rule chain mustn't crash the helper.
        let mut rules = String::new();
        for i in 0..10_000u32 {
            rules.push_str(&format!("-A HOOK -d 10.{}.{}.1/32 -j RETURN\n", i / 256, i % 256));
        }
        rules.push_str(OK);
        let t = nat(&rules);
        let ok = bounded(std::time::Duration::from_secs(20), move || {
            present(&t, Family::V4, &["br0"], 5335)
        });
        // Packets to those destinations return to PREROUTING undecided: not covered.
        assert!(!ok);
    }

    #[test]
    fn jump_fan_out_is_walked_once_per_chain() {
        // 14 chains, each jumping 6 times to the next: without memoisation 6^14 sub-walks.
        let mut text = String::from("-P PREROUTING ACCEPT\n");
        for i in 0..=14 {
            text.push_str(&format!("-N C{i}\n"));
        }
        text.push_str("-A PREROUTING -j C0\n");
        for i in 0..14 {
            for _ in 0..6 {
                text.push_str(&format!("-A C{i} -j C{}\n", i + 1));
            }
        }
        text.push_str("-A C14 -p udp -j LOG\n");
        text.push_str(&OK.replace("-A HOOK", "-A PREROUTING"));
        let t = Table::parse(&text).unwrap();
        let start = std::time::Instant::now();
        let ok = bounded(std::time::Duration::from_secs(20), move || {
            present(&t, Family::V4, &["br0"], 5335)
        });
        assert!(ok, "every packet falls back to PREROUTING's DNAT rules");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn every_walk_has_its_own_step_budget() {
        // One walk per redirect interface and protocol: a table that one walk covers within the
        // budget is proven however many interfaces share it (4 walks here, each over more than a
        // quarter of the budget).
        let mut rules = String::new();
        for i in 0..(MAX_WALK_STEPS as u32 / 3) {
            rules.push_str(&format!("-A HOOK -i br99 -j LOG --log-prefix p{i}\n"));
        }
        rules.push_str(OK);
        rules.push_str(&OK.replace("br0", "br10").replace("192.168.1.1", "192.168.10.1"));
        let t = nat(&rules);
        assert!(present(&t, Family::V4, &["br0", "br10"], 5335));
    }

    #[test]
    fn a_walk_over_its_budget_is_not_proven() {
        // More reachable rules than one walk's budget: not proven, so `redirect_missing`.
        let mut rules = String::new();
        for i in 0..1_000 {
            rules.push_str(&format!("-A HOOK -i br99 -j LOG --log-prefix p{i}\n"));
        }
        rules.push_str(OK);
        let t = nat(&rules);
        let ifs = ["br0".to_string()];
        let within = |steps| {
            redirect_coverage_within(&t, Family::V4, &ifs, 5335, &addrs(), &Ok(Marks::default()), steps)
                .iter()
                .all(|(_, c)| *c == Coverage::Redirect)
        };
        assert!(!within(1_000));
        // Within it, the same table is proven.
        assert!(within(1_010));
    }

    #[test]
    fn a_jump_cycle_is_never_covered() {
        let t = Table::parse(&format!(
            "-P PREROUTING ACCEPT\n-N A\n-N B\n-A PREROUTING -j A\n-A A -p udp -j B\n-A B -j A\n{}",
            OK.replace("-A HOOK", "-A PREROUTING")
        ))
        .unwrap();
        assert!(!present(&t, Family::V4, &["br0"], 5335));
    }

    #[test]
    fn link_local_clients_count_for_source_matches() {
        // edge-unifi.md §3: a client querying the gateway's link-local address from its own
        // link-local address must be redirected too.
        let mut a = addrs();
        a.push(IfAddr {
            ifname: "br0".into(),
            addr: "fe80::1".parse().unwrap(),
            prefix: 64,
            stacked: false,
        });
        let ifs = vec!["br0".to_string()];
        let v6 = "-A HOOK -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [fd00::1]:5335\n\
-A HOOK -i br0 -p tcp -m tcp --dport 53 -j DNAT --to-destination [fd00::1]:5335\n";
        assert!(redirect_present(&nat(v6), Family::V6, &ifs, 5335, &a));
        let scoped = v6.replace("-i br0", "-s fd00::/64 -i br0");
        assert!(!redirect_present(&nat(&scoped), Family::V6, &ifs, 5335, &a));
        // A rule for every source after the scoped one proves it again.
        assert!(redirect_present(
            &nat(&format!("{scoped}{v6}")),
            Family::V6,
            &ifs,
            5335,
            &a
        ));
    }

    #[test]
    fn redirect_target_to_the_listener_port_counts() {
        // REDIRECT is a DNAT to the incoming interface's own address.
        let r = "-A HOOK -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5335\n\
-A HOOK -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5335\n";
        assert!(present(&nat(r), Family::V4, &["br0"], 5335));
        assert!(!present(&nat(r), Family::V4, &["br0"], 5353));
    }

    #[test]
    fn redirect_needs_an_address_of_its_family_on_the_interface() {
        let r = "-A HOOK -p udp -m udp --dport 53 -j REDIRECT --to-ports 5335\n\
-A HOOK -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5335\n";
        let mut a = addrs();
        let on = |a: &[IfAddr], family, iface: &str| {
            redirect_present(&nat(r), family, &[iface.to_string()], 5335, a)
        };
        assert!(on(&a, Family::V6, "br0"));
        assert!(!on(&a, Family::V6, "br10"), "br10 has no IPv6 address");
        assert!(!on(&a, Family::V4, "br99"), "nor br99 any");
        // Whichever of several addresses it picks, the listener is there.
        a.push(IfAddr {
            ifname: "br0".into(),
            addr: "192.168.2.1".parse().unwrap(),
            prefix: 24,
            stacked: false,
        });
        assert!(on(&a, Family::V4, "br0"));
    }

    /// A `PICKET-FWD` jump that may take a network's query ahead of the IPv6 DNS reject's hook
    /// can accept it (a granted destination): the hook isn't proven reached. One for another
    /// network, or a jump to the reject itself, doesn't matter.
    #[test]
    fn an_accepting_picket_jump_ahead_of_the_hook_breaks_the_proof() {
        let table = |first: &str| {
            Table::parse(&format!(
                "-P FORWARD ACCEPT\n-N PICKET-FWD\n-N PICKET-DNS6\n-N HOOK\n{first}-A FORWARD -j HOOK\n\
-A HOOK -i br10 -j PICKET-DNS6\n-A PICKET-FWD -m set --match-set picket-g6 dst -j ACCEPT\n\
-A PICKET-FWD -j RETURN\n-A PICKET-DNS6 -j REJECT\n"
            ))
            .unwrap()
        };
        let subnets: Vec<IpNet> = vec!["2001:db8:10::/64".parse().unwrap(), "fe80::/64".parse().unwrap()];
        let queries = [(Proto::Udp, 53), (Proto::Tcp, 53), (Proto::Tcp, 853)];
        let reached = |t: &Table| hook_reached(t, Family::V6, "br10", &subnets, "FORWARD", "HOOK", &queries);
        assert!(reached(&table("")));
        assert!(!reached(&table("-A FORWARD -i br10 -j PICKET-FWD\n")));
        assert!(reached(&table("-A FORWARD -i br0 -j PICKET-FWD\n")));
        assert!(reached(&table("-A FORWARD -i br10 -j PICKET-DNS6\n")));
        // DNS over TLS is rejected there too: accepted earlier, it isn't.
        let accept = |m: &str| format!("-A FORWARD -i br10 {m} -j ACCEPT\n");
        assert!(!reached(&table(&accept("-p tcp -m tcp --dport 853"))));
        assert!(reached(&table(&accept("-p udp -m udp --dport 853"))));
        assert!(reached(&table(&accept("-p tcp -m tcp --dport 443"))));
        // A translated connection's first packet can match a DNAT state.
        assert!(!reached(&table(&accept("-m conntrack --ctstate DNAT"))));
        assert!(reached(&table(&accept(
            "-m conntrack --ctstate RELATED,ESTABLISHED"
        ))));
    }
}
