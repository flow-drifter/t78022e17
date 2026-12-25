//! Destination enforcement per network: two networks sharing one UniFi zone chain, each with its
//! own Object Manager block, an exception above the blocks and an overlapping deny below them,
//! in both address families. Each jump goes directly above its own network's block; a grant
//! never skips the deny below; an ordering Picket can't prove safe leaves the network without an
//! accepting jump; and every network and family reports its own state.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

mod common;

use std::collections::HashMap;
use std::net::IpAddr;

use common::*;
use ipnet::IpNet;
use picket_edge_helper::engine::Mode;
use picket_edge_helper::fake::FakeListSet;
use picket_edge_helper::ipset::{Elem, SetFamily, SetType};
use picket_edge_helper::iptables::model::{Spec, Table};
use picket_edge_helper::iptables::plan::chain_rules;
use picket_edge_helper::iptables::{ExecError, Family, TableName};
use picket_helper_api::FwMode;
use picket_helper_api::helper::{Conditions, FwNetwork};

const WAN: &str = "UBIOS_LAN_WAN_USER";
const FWD: &str = "PICKET-FWD";

/// The addresses of one family's scenario: each network's set-scoped or subnet-scoped block,
/// the exception host, the denied range around it and a destination outside it.
struct Fam {
    f: Family,
    /// The source set of br0's block and its member (br0's subnet).
    set: &'static str,
    set_family: SetFamily,
    br0_net: &'static str,
    br10_net: &'static str,
    br0_client: &'static str,
    br10_client: &'static str,
    exception: &'static str,
    denied_net: &'static str,
    denied_host: &'static str,
    other_host: &'static str,
}

const V4: Fam = Fam {
    f: Family::V4,
    set: "UBIOS_NET_br0",
    set_family: SetFamily::Inet,
    br0_net: "192.0.2.0/24",
    br10_net: "198.51.100.0/24",
    br0_client: "192.0.2.10",
    br10_client: "198.51.100.10",
    exception: "100.64.1.80",
    denied_net: "100.64.1.0/24",
    denied_host: "100.64.1.5",
    other_host: "100.64.2.5",
};

const V6: Fam = Fam {
    f: Family::V6,
    set: "UBIOS6_NET_br0",
    set_family: SetFamily::Inet6,
    br0_net: "2001:db8:1::/64",
    br10_net: "2001:db8:10::/64",
    br0_client: "2001:db8:1::10",
    br10_client: "2001:db8:10::10",
    exception: "2001:db8:ff::80",
    denied_net: "2001:db8:ff::/48",
    denied_host: "2001:db8:ff::5",
    other_host: "2001:db8:fe::5",
};

fn host(a: &str) -> String {
    let ip: IpAddr = a.parse().unwrap();
    format!("{}", IpNet::from(ip))
}

fn log(m: &str, id: &str) -> String {
    format!(
        "-A {WAN} {m}-m conntrack --ctstate NEW -m limit --limit 50/sec --limit-burst 100 -m comment --comment \"FIREWALL_POLICY {id}\" -j NFLOG --nflog-prefix \"[FIREWALL_POLICY-R-{}]\" --nflog-group 1\n",
        &id[..5]
    )
}

/// UniFi's zone chain for both networks. `between` goes between br0's block and br10's.
fn zone_chain(x: &Fam, between: &str) -> String {
    let br0 = format!("-m set --match-set {} src ", x.set);
    let br10 = format!("-s {} ", x.br10_net);
    let mut s = String::new();
    s.push_str(&format!(
        "-A {WAN} -d {} -p tcp -m tcp --dport 443 -m comment --comment \"FIREWALL_POLICY 10000 Allow partner\" -j ACCEPT\n",
        host(x.exception)
    ));
    s.push_str(&log(&br0, "20001 Block Home"));
    s.push_str(&format!(
        "-A {WAN} {br0}-m comment --comment \"FIREWALL_POLICY 20001 Block Home\" -j REJECT --reject-with icmp-port-unreachable\n"
    ));
    s.push_str(between);
    s.push_str(&log(&br10, "20002 Block IoT"));
    s.push_str(&format!(
        "-A {WAN} {br10}-m comment --comment \"FIREWALL_POLICY 20002 Block IoT\" -j REJECT --reject-with icmp-port-unreachable\n"
    ));
    s.push_str(&format!(
        "-A {WAN} -d {} -m comment --comment \"FIREWALL_POLICY 20003 Deny lab\" -j REJECT --reject-with icmp-port-unreachable\n",
        x.denied_net
    ));
    s.push_str(&log("", "30000 Block All"));
    s.push_str(&format!(
        "-A {WAN} -m comment --comment \"FIREWALL_POLICY 30000 Block All\" -j REJECT --reject-with icmp-port-unreachable\n"
    ));
    s.push_str(&format!(
        "-A {WAN} -m conntrack --ctstate INVALID -m comment --comment \"UBIOS invalid state drop\" -j DROP\n"
    ));
    s.push_str(&format!(
        "-A {WAN} -m comment --comment \"UBIOS default Internal-External allow\" -j ACCEPT\n"
    ));
    s
}

/// The Block All layout with the zone chain replaced by [`zone_chain`].
fn table(x: &Fam, between: &str) -> String {
    let base = fx(if x.f == Family::V4 {
        "filter-block-all-reject.rules"
    } else {
        "filter6-block-all-reject.rules"
    });
    let mut out: String = base
        .lines()
        .filter(|l| !l.starts_with(&format!("-A {WAN} ")))
        .map(|l| format!("{l}\n"))
        .collect();
    out.push_str(&zone_chain(x, between));
    out
}

/// A gateway with both families' scenario tables; `with_sets` puts br0's block sets in place.
fn gateway(between4: &str, between6: &str, with_sets: [bool; 2]) -> Env {
    let g = unifi("filter-block-all-reject.rules");
    for (x, between, with) in [(&V4, between4, with_sets[0]), (&V6, between6, with_sets[1])] {
        g.b.set_table(x.f, TableName::Filter, &table(x, between));
        if with {
            let (a, p) = x.br0_net.split_once('/').unwrap();
            g.b.put_set(
                x.set,
                SetType::HashNet,
                x.set_family,
                &[(Elem::net(a.parse().unwrap(), p.parse().unwrap()), false)],
            );
        }
    }
    g
}

fn net<'a>(c: &'a Conditions, iface: &str, f: Family) -> &'a FwNetwork {
    c.fw_networks
        .iter()
        .find(|n| n.interface == iface && n.family == f.label())
        .unwrap_or_else(|| panic!("{iface} {f:?} not in {:#?}", c.fw_networks))
}

/// A new connection, as the gateway's filter table decides it.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accept,
    Refuse,
}

struct Packet<'a> {
    iface: &'a str,
    src: IpAddr,
    dst: IpAddr,
    dport: u16,
}

/// A small evaluator for the rule shapes in these tables: interfaces, addresses, TCP ports,
/// source and destination sets, NEW connections. Anything else fails the test.
struct Eval<'a> {
    t: Table,
    sets: &'a HashMap<String, Vec<IpNet>>,
}

impl Eval<'_> {
    fn matches(&self, s: &Spec, p: &Packet<'_>) -> bool {
        let addr = |n: &Option<picket_edge_helper::iptables::model::Neg>, a: IpAddr| {
            n.as_ref().is_none_or(|n| {
                let net: IpNet = n
                    .val
                    .parse()
                    .unwrap_or_else(|_| IpNet::from(n.val.parse::<IpAddr>().unwrap()));
                net.contains(&a) != n.neg
            })
        };
        let in_if = s.in_if.as_ref().is_none_or(|n| {
            let hit = match n.val.strip_suffix('+') {
                Some(pre) => p.iface.starts_with(pre),
                None => n.val == p.iface,
            };
            hit != n.neg
        });
        let proto = s.proto.as_ref().is_none_or(|n| (n.val == "tcp") != n.neg);
        in_if
            && s.out_if.is_none()
            && proto
            && addr(&s.src, p.src)
            && addr(&s.dst, p.dst)
            && s.modules.iter().all(|m| match m.name.as_str() {
                "comment" | "limit" => true,
                "tcp" => m
                    .opts
                    .iter()
                    .all(|o| o.name == "--dport" && (o.args[0] == p.dport.to_string()) != o.neg),
                "udp" => false,
                "conntrack" | "state" => m
                    .opts
                    .iter()
                    .all(|o| o.args[0].split(',').any(|x| x == "NEW") != o.neg),
                "set" => m.opts.iter().all(|o| {
                    let a = if o.args[1] == "src" { p.src } else { p.dst };
                    let member = self
                        .sets
                        .get(&o.args[0])
                        .is_some_and(|v| v.iter().any(|n| n.contains(&a)));
                    member != o.neg
                }),
                other => panic!("no evaluator for module {other}"),
            })
    }

    /// `None`: the packet falls off the end of `chain` (or meets a RETURN).
    fn run(&self, chain: &str, p: &Packet<'_>) -> Option<Verdict> {
        let c = self.t.chain(chain).unwrap_or_else(|| panic!("no chain {chain}"));
        for r in &c.rules {
            let s = r.spec().expect("parsed rule");
            if !self.matches(s, p) {
                continue;
            }
            match s.target_name().expect("target") {
                "ACCEPT" => return Some(Verdict::Accept),
                "REJECT" | "DROP" => return Some(Verdict::Refuse),
                "RETURN" => return None,
                "NFLOG" | "LOG" => {}
                sub => {
                    if let Some(v) = self.run(sub, p) {
                        return Some(v);
                    }
                }
            }
        }
        None
    }
}

/// How the zone chain decides a new connection, with `granted` destinations in Picket's global
/// set (a DNS answer seen for them).
fn verdict(g: &Env, x: &Fam, granted: &[&str], iface: &str, src: &str, dst: &str, dport: u16) -> Verdict {
    let t = Table::parse(&g.b.table(x.f, TableName::Filter).render("filter", false)).unwrap();
    let global = x.f.global_set();
    let mut sets: HashMap<String, Vec<IpNet>> = HashMap::new();
    for (name, s) in &g.b.st().sets {
        if s.set_type == SetType::HashNet && s.family == x.set_family {
            let nets: Vec<IpNet> = s
                .members
                .keys()
                .filter(|e| !s.nomatch.contains(*e))
                .map(|e| {
                    let prefix = e.cidr.unwrap_or(if e.ip.is_ipv4() { 32 } else { 128 });
                    IpNet::new(e.ip, prefix).unwrap()
                })
                .collect();
            sets.insert(name.clone(), nets);
        }
    }
    sets.entry(x.set.into())
        .or_insert_with(|| vec![x.br0_net.parse().unwrap()]);
    sets.insert(
        global.into(),
        granted
            .iter()
            .map(|a| IpNet::from(a.parse::<IpAddr>().unwrap()))
            .collect(),
    );
    let p = Packet {
        iface,
        src: src.parse().unwrap(),
        dst: dst.parse().unwrap(),
        dport,
    };
    Eval { t, sets: &sets }
        .run(WAN, &p)
        .expect("the zone chain decides")
}

fn both_enforce() -> picket_helper_api::helper::ApplyRequest {
    req(&[("br0", FwMode::Enforce), ("br10", FwMode::Enforce)])
}

#[test]
fn two_networks_in_one_zone_get_their_own_jumps_and_keep_the_exception_and_the_later_deny() {
    let mut g = gateway("", "", [true, true]);
    let r = g.apply(&both_enforce());
    assert!(r.rules_ok, "{r:?}");
    assert!(r.conditions.fw_layout_unknown.is_empty(), "{:?}", r.conditions);
    for x in [&V4, &V6] {
        let rules = g.chain(x.f, WAN);
        // Each jump sits directly above its own network's block and its log rule, limited to the
        // block's own source scope; the exception runs first.
        let br0 = pos(
            &rules,
            &format!("-i br0 -m set --match-set {} src -j PICKET-FWD", x.set),
        );
        assert_eq!(br0 + 1, pos(&rules, "[FIREWALL_POLICY-R-20001]"), "{rules:#?}");
        let br10 = pos(&rules, &format!("-s {} -i br10 -j PICKET-FWD", x.br10_net));
        assert_eq!(br10 + 1, pos(&rules, "[FIREWALL_POLICY-R-20002]"), "{rules:#?}");
        assert!(pos(&rules, "Allow partner") < br0);
        // The later deny is re-checked for each network before PICKET-FWD can accept.
        let fwd = g.chain(x.f, FWD);
        let deny = format!("-d {} -i br0 -j RETURN", x.denied_net);
        assert!(fwd.contains(&deny), "{fwd:#?}");
        assert!(
            fwd.contains(&format!("-d {} -i br10 -j RETURN", x.denied_net)),
            "{fwd:#?}"
        );
        // br10's block, below br0's, may refuse routed br0 traffic too.
        assert!(
            fwd.contains(&format!("-s {} -i br0 -j RETURN", x.br10_net)),
            "{fwd:#?}"
        );
        assert_eq!(fwd[3..], chain_rules(x.f, FWD, &lan_pairs())[..], "{fwd:#?}");

        for (iface, client) in [("br0", x.br0_client), ("br10", x.br10_client)] {
            // The exception works without any grant.
            assert_eq!(
                verdict(&g, x, &[], iface, client, x.exception, 443),
                Verdict::Accept
            );
            // A destination from a DNS answer is permitted; one without is left to the block.
            assert_eq!(
                verdict(&g, x, &[x.other_host], iface, client, x.other_host, 443),
                Verdict::Accept
            );
            assert_eq!(
                verdict(&g, x, &[], iface, client, x.other_host, 443),
                Verdict::Refuse
            );
            // The denied destination stays blocked even after a DNS answer.
            assert_eq!(
                verdict(&g, x, &[x.denied_host], iface, client, x.denied_host, 443),
                Verdict::Refuse,
                "{iface} {:?}",
                x.f
            );
        }

        for iface in ["br0", "br10"] {
            let n = net(&r.conditions, iface, x.f);
            assert_eq!(n.state, "active", "{n:?}");
            assert_eq!(n.chain.as_deref(), Some(WAN));
            assert_eq!(n.reason, None);
        }
        assert_eq!(
            net(&r.conditions, "br0", x.f).block.as_deref(),
            Some("FIREWALL_POLICY 20001 Block Home")
        );
        assert_eq!(net(&r.conditions, "br0", x.f).guards, 2);
        assert_eq!(
            net(&r.conditions, "br10", x.f).block.as_deref(),
            Some("FIREWALL_POLICY 20002 Block IoT")
        );
        assert_eq!(net(&r.conditions, "br10", x.f).guards, 1);
    }
    // Idempotent: the jumps and guards read back as written.
    let n = g.restores();
    g.e.pass(Mode::Reassert);
    assert_eq!(g.restores(), n);
}

#[test]
fn a_monitor_network_gets_no_guards_and_off_removes_them() {
    let mut g = gateway("", "", [true, true]);
    g.apply(&req(&[("br0", FwMode::Monitor), ("br10", FwMode::Enforce)]));
    for x in [&V4, &V6] {
        let rules = g.chain(x.f, WAN);
        let br0 = pos(
            &rules,
            &format!("-i br0 -m set --match-set {} src -j PICKET-MON", x.set),
        );
        assert_eq!(br0 + 1, pos(&rules, "[FIREWALL_POLICY-R-20001]"));
        // Monitor never accepts: nothing to re-check for br0.
        let fwd = g.chain(x.f, FWD);
        assert_eq!(fwd, {
            let mut v = vec![format!("-d {} -i br10 -j RETURN", x.denied_net)];
            v.extend(chain_rules(x.f, FWD, &lan_pairs()));
            v
        });
    }
    g.apply(&req(&[("br0", FwMode::Monitor), ("br10", FwMode::Off)]));
    for x in [&V4, &V6] {
        assert_eq!(g.chain(x.f, FWD), chain_rules(x.f, FWD, &[ifn("br0")]));
        assert!(!g.chain(x.f, WAN).iter().any(|r| r.contains("br10")));
    }
}

#[test]
fn monitor_to_enforce_with_guards_does_not_emit_rules_repaired() {
    let mut g = gateway("", "", [true, true]);
    let r = g.apply(&req(&[("br0", FwMode::Monitor)]));
    assert_eq!(net(&r.conditions, "br0", Family::V4).guards, 2);
    let fwd_mon = g.chain(Family::V4, FWD);
    assert_eq!(fwd_mon, chain_rules(Family::V4, FWD, &[ifn("br0")]));
    let _ = g.take_events();

    // Monitor -> Enforce keeps pair_interfaces unchanged (`[br0]`), while adding br0's two guard
    // rules to PICKET-FWD: must rewrite PICKET-FWD without emitting rules_repaired.
    g.b.advance(std::time::Duration::from_secs(5));
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert_eq!(net(&r.conditions, "br0", Family::V4).guards, 2);
    assert!(
        g.chain(Family::V4, FWD).len() > fwd_mon.len(),
        "PICKET-FWD must have changed to include br0 guards"
    );
    assert!(
        g.take_events().repaired.is_none(),
        "monitor -> enforce adding guards must not emit rules_repaired"
    );

    // Enforce -> Monitor removes the guard rules from PICKET-FWD without emitting rules_repaired.
    g.b.advance(std::time::Duration::from_secs(5));
    let _ = g.apply(&req(&[("br0", FwMode::Monitor)]));
    assert_eq!(g.chain(Family::V4, FWD), fwd_mon);
    assert!(
        g.take_events().repaired.is_none(),
        "enforce -> monitor removing guards must not emit rules_repaired"
    );
}

#[test]
fn an_unprovable_rule_below_a_block_withholds_only_that_networks_grants() {
    // A RETURN below br0's block (above br10's): what follows it for br0's traffic can't be
    // proven, so br0 gets no accepting jump; br10 is unaffected.
    let ret = format!("-A {WAN} -p tcp -m tcp --dport 8443 -m comment --comment \"custom\" -j RETURN\n");
    let mut g = gateway(&ret, &ret, [true, true]);
    let r = g.apply(&both_enforce());
    assert_eq!(r.conditions.fw_layout_unknown, vec!["br0".to_string()]);
    for x in [&V4, &V6] {
        let rules = g.chain(x.f, WAN);
        assert!(!rules.iter().any(|r| r.contains("-i br0")), "{rules:#?}");
        assert!(
            rules.iter().any(|r| r.contains("-i br10 -j PICKET-FWD")),
            "{rules:#?}"
        );
        // No guard for br0 (its per-device set's rule is only ever reached by br0's traffic).
        assert!(
            !g.chain(x.f, FWD)
                .iter()
                .any(|r| r.contains("br0") && r.ends_with("-j RETURN"))
        );
        let n = net(&r.conditions, "br0", x.f);
        assert_eq!(n.state, "unavailable");
        assert!(n.reason.as_deref().is_some_and(|w| w.contains("RETURN")), "{n:?}");
        assert_eq!(net(&r.conditions, "br10", x.f).state, "active");
        // Nothing changes for br0: the block refuses what it refused before.
        assert_eq!(
            verdict(&g, x, &[x.other_host], "br0", x.br0_client, x.other_host, 443),
            Verdict::Refuse
        );
    }
    // Monitor accepts nothing, so the same layout is safe to count misses in.
    let r = g.apply(&req(&[("br0", FwMode::Monitor), ("br10", FwMode::Enforce)]));
    assert!(r.conditions.fw_layout_unknown.is_empty(), "{:?}", r.conditions);
    assert_eq!(net(&r.conditions, "br0", Family::V4).state, "active");
}

#[test]
fn an_unverified_block_is_reported_per_family() {
    // br0's block set is readable in IPv4 only. In IPv6 neither network can tell which rule is
    // its block: the unread set above br10's block may hold br10's subnet too.
    let mut g = gateway("", "", [true, false]);
    for mode in [FwMode::Enforce, FwMode::Monitor] {
        let r = g.apply(&req(&[("br0", mode), ("br10", FwMode::Enforce)]));
        assert_eq!(
            r.conditions.fw_layout_unknown,
            vec!["br0".to_string(), "br10".to_string()]
        );
        for iface in ["br0", "br10"] {
            assert_eq!(net(&r.conditions, iface, Family::V4).state, "active", "{mode:?}");
            let v6 = net(&r.conditions, iface, Family::V6);
            assert_eq!(v6.state, "unavailable", "{mode:?}");
            assert!(v6.reason.as_deref().is_some_and(|w| w.contains(V6.set)), "{v6:?}");
            assert!(
                !g.chain(Family::V6, WAN)
                    .iter()
                    .any(|r| r.contains(&format!("-i {iface}")))
            );
            assert!(
                g.chain(Family::V4, WAN)
                    .iter()
                    .any(|r| r.contains(&format!("-i {iface}")))
            );
        }
    }
    let r = g.apply(&req(&[("br0", FwMode::Off), ("br10", FwMode::Off)]));
    assert!(r.conditions.fw_networks.is_empty());
    assert!(r.conditions.fw_layout_unknown.is_empty());
}

#[test]
fn every_mode_without_a_block_leaves_unifi_to_decide() {
    let mut g = unifi("filter-default-allow.rules");
    let r = g.apply(&req(&[("br0", FwMode::Enforce), ("br10", FwMode::Monitor)]));
    for f in [Family::V4, Family::V6] {
        for iface in ["br0", "br10"] {
            let n = net(&r.conditions, iface, f);
            if f == Family::V4 {
                assert_eq!(n.state, "no_block", "{n:?}");
                assert_eq!(n.block.as_deref(), Some("UBIOS default Internal-External allow"));
            } else {
                // The IPv6 fixture keeps its Block All.
                assert_eq!(n.state, "active", "{n:?}");
            }
        }
    }
    let r = g.apply(&req(&[("br0", FwMode::Off), ("br10", FwMode::Off)]));
    assert!(r.conditions.fw_networks.is_empty());
    assert!(!g.chain(Family::V4, WAN).iter().any(|r| r.contains("PICKET")));
    // Disabled: every network reports unavailable, its jumps removed.
    let mut g = gateway("", "", [true, true]);
    g.apply(&both_enforce());
    g.e.disable();
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        for iface in ["br0", "br10"] {
            let n = net(&r.conditions, iface, x.f);
            assert_eq!(n.state, "unavailable");
            assert_eq!(n.reason.as_deref(), Some("helper disabled"));
        }
        assert!(!g.chain(x.f, WAN).iter().any(|r| r.contains("PICKET")));
    }
}

#[test]
fn a_network_is_not_active_while_its_guards_are_missing() {
    use picket_edge_helper::iptables::layout::Scopes;
    use picket_edge_helper::iptables::plan::{Want, plan};

    let mut g = gateway("", "", [true, true]);
    g.apply(&both_enforce());
    let x = &V4;
    let text = g.b.table(x.f, TableName::Filter).render("filter", false);
    let mut scopes = Scopes::default();
    scopes
        .subnets
        .insert("br0".into(), vec![x.br0_net.parse().unwrap()]);
    scopes
        .subnets
        .insert("br10".into(), vec![x.br10_net.parse().unwrap()]);
    scopes
        .sets
        .insert(x.set.into(), Ok(vec![x.br0_net.parse().unwrap()]));
    let ifs = vec![
        ("br0".to_string(), FwMode::Enforce),
        ("br10".to_string(), FwMode::Enforce),
    ];
    let want = Want {
        family: x.f,
        interfaces: &ifs,
        dns6: &[],
        dns6_block_dot: true,
        disabled: false,
        scopes: &scopes,
    };
    let p = plan(&Table::parse(&text).unwrap(), &want);
    assert!(p.restore.is_none() && p.all_ok());
    assert!(p.findings.iter().all(|f| f.state() == "active"));
    // The deny's guard gone (UniFi re-wrote PICKET-FWD, say): the jumps alone would let a grant
    // skip the deny, so neither network is active until the repair is read back.
    let guard = format!("-A {FWD} -d {} -i br0 -j RETURN\n", x.denied_net);
    assert!(text.contains(&guard));
    let p = plan(&Table::parse(&text.replace(&guard, "")).unwrap(), &want);
    assert!(p.findings.iter().all(|f| f.state() == "unavailable"));
    assert!(p.restore.is_some_and(|r| r.contains(&guard[3..])));
}

// ---- family-scoped failures -----------------------------------------------------------------

fn coverage<'a>(c: &'a Conditions, iface: &str, f: Family) -> &'a picket_helper_api::helper::DnsCoverage {
    c.dns_coverage
        .iter()
        .find(|d| d.interface == iface && d.family == f.label())
        .unwrap_or_else(|| panic!("{iface} {f:?} not in {:#?}", c.dns_coverage))
}

fn assert_states(c: &Conditions, f: Family, state: &str, reason: Option<&str>) {
    for iface in ["br0", "br10"] {
        let n = net(c, iface, f);
        assert_eq!(n.state, state, "{n:?}");
        assert_eq!(n.reason.as_deref(), reason, "{n:?}");
    }
}

/// Both networks enforce, with the IPv6 DNS reject on both, and an
/// Object Manager rule below IPv6's Block All only (an IPv6-only `shadowed_rules`).
fn with_reject() -> (Env, picket_helper_api::helper::ApplyRequest) {
    let g = gateway("", "", [true, true]);
    let six = format!(
        "{}-A {WAN} -d 2001:db8:ee::/48 -m comment --comment \"GEN_BLK_FP lab\" -j DROP\n",
        table(&V6, "")
    );
    g.b.set_table(Family::V6, TableName::Filter, &six);
    let mut r = both_enforce();
    r.redirect = vec![redirect()];
    (g, r)
}

#[test]
fn a_failed_filter_read_invalidates_only_that_family_until_a_read_succeeds() {
    let (mut g, req) = with_reject();
    let healthy = |c: &Conditions| {
        assert_states(c, Family::V4, "active", None);
        assert_states(c, Family::V6, "active", None);
        assert!(c.fw_layout_unknown.is_empty(), "{c:?}");
        assert_eq!(c.unifi_conflict, vec!["shadowed_rules".to_string()]);
        for iface in ["br0", "br10"] {
            let d = coverage(c, iface, Family::V6);
            assert_eq!(
                (d.coverage.as_str(), d.reason.as_deref()),
                ("reject", None),
                "{d:?}"
            );
        }
        assert!(c.local_dst.iter().any(|l| l.family == "ipv6"), "{c:?}");
    };
    healthy(&g.apply(&req).conditions);

    // The IPv6 filter table can't be read: nothing learned from it earlier is reported (its
    // places, guards, shadowed rules, local networks, the DNS reject), only why.
    g.b.st().save_fail = vec![(Family::V6, TableName::Filter)];
    let rep = g.e.pass(Mode::Reassert);
    let why = "the ipv6 filter table can't be read (exec_timeout)";
    assert!(!rep.rules_ok);
    let c = &rep.conditions;
    assert_states(c, Family::V4, "active", None);
    assert_states(c, Family::V6, "unavailable", Some(why));
    for iface in ["br0", "br10"] {
        let n = net(c, iface, Family::V6);
        assert_eq!(
            (n.block.as_deref(), n.guards, n.chain.as_deref()),
            (None, 0, None),
            "{n:?}"
        );
        let d = coverage(c, iface, Family::V6);
        assert_eq!(
            (d.coverage.as_str(), d.reason.as_deref()),
            ("missing", Some(why)),
            "{d:?}"
        );
    }
    assert_eq!(c.fw_layout_unknown, vec!["br0".to_string(), "br10".to_string()]);
    assert_eq!(
        c.redirect_missing,
        vec!["ipv4", "ipv6"],
        "IPv4 has no nat redirect here"
    );
    assert!(c.unifi_conflict.is_empty(), "{:?}", c.unifi_conflict);
    assert!(!c.local_dst.iter().any(|l| l.family == "ipv6"), "{c:?}");
    assert!(c.local_dst.iter().any(|l| l.family == "ipv4"), "{c:?}");
    // The same on every pass while it lasts.
    assert_eq!(&g.e.pass(Mode::Reassert).conditions, c);

    // Readable again: everything is proven afresh.
    g.b.st().save_fail.clear();
    healthy(&g.e.pass(Mode::Reassert).conditions);
}

#[test]
fn a_change_that_cant_be_verified_leaves_its_family_unavailable_until_read_back() {
    let mut g = gateway("", "", [true, true]);
    let r = g.apply(&both_enforce());
    for f in [Family::V4, Family::V6] {
        assert_states(&r.conditions, f, "active", None);
    }

    // UniFi rewrites IPv4 (Picket's jumps gone) and the repair's restore fails: it may have
    // been applied in part, so IPv4 reports nothing it read before it.
    g.b.set_table(Family::V4, TableName::Filter, &table(&V4, ""));
    g.b.push_restore_error(TableName::Filter, ExecError::Timeout);
    let rep = g.e.pass(Mode::Reassert);
    let why = "a change to the ipv4 filter table failed (exec_timeout) and may have been applied in part";
    assert_states(&rep.conditions, Family::V4, "unavailable", Some(why));
    assert_states(&rep.conditions, Family::V6, "active", None);
    assert!(!rep.rules_ok);
    // The next pass repairs it and reads it back.
    let rep = g.e.pass(Mode::Reassert);
    assert_states(&rep.conditions, Family::V4, "active", None);
    assert!(rep.rules_ok, "{:?}", rep.pending);

    // UniFi rewrites IPv6; the repair is written but can't be read back.
    g.b.set_table(Family::V6, TableName::Filter, &table(&V6, ""));
    g.b.st().fail_reads_after_restore = vec![(Family::V6, TableName::Filter)];
    let rep = g.e.pass(Mode::Reassert);
    let why = "the ipv6 filter table can't be read back after a change (exec_timeout)";
    assert_states(&rep.conditions, Family::V6, "unavailable", Some(why));
    assert_states(&rep.conditions, Family::V4, "active", None);
    assert_eq!(
        rep.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    g.b.st().save_fail.clear();
    let rep = g.e.pass(Mode::Reassert);
    for f in [Family::V4, Family::V6] {
        assert_states(&rep.conditions, f, "active", None);
    }
    assert!(rep.conditions.fw_layout_unknown.is_empty());
}

// ---- what a guard can and can't re-check ----------------------------------------------------

fn policy(id: u32, m: &str, target: &str) -> String {
    format!("-A {WAN} {m}-m comment --comment \"FIREWALL_POLICY {id} Custom\" -j {target}\n")
}

/// br0 gets no accepting jump and reports why; br10, whose block is above none of it, is active.
fn assert_br0_withheld(g: &Env, r: &picket_helper_api::helper::ApplyResponse, needle: &str) {
    for x in [&V4, &V6] {
        let n = net(&r.conditions, "br0", x.f);
        assert_eq!(n.state, "unavailable", "{n:?}");
        assert!(
            n.reason.as_deref().is_some_and(|w| w.contains(needle)),
            "{needle}: {n:?}"
        );
        let rules = g.chain(x.f, WAN);
        assert!(
            !rules
                .iter()
                .any(|r| r.contains("-i br0") && r.contains("-j PICKET")),
            "{rules:#?}"
        );
        assert!(
            !g.chain(x.f, FWD)
                .iter()
                .any(|r| r.contains("-i br0") && r.ends_with("-j RETURN"))
        );
        assert_eq!(net(&r.conditions, "br10", x.f).state, "active");
    }
    assert!(r.conditions.fw_layout_unknown.contains(&"br0".to_string()));
}

#[test]
fn a_deny_a_copy_cant_reproduce_withholds_the_networks_grants() {
    let deny = |x: &Fam, m: &str| {
        policy(
            20005,
            &format!("-d {} {m}", x.denied_net),
            "REJECT --reject-with icmp-port-unreachable",
        )
    };
    type Between<'a> = &'a dyn Fn(&Fam) -> String;
    let cases: [(Between<'_>, &str); 5] = [
        // A MARK below the block, then a deny on the mark: in PICKET-FWD, above the MARK, a copy
        // would never match.
        (
            &|x| {
                format!(
                    "-A {WAN} -j MARK --set-xmark 0x1/0xffffffff\n{}",
                    deny(x, "-m mark --mark 0x1 ")
                )
            },
            "target MARK",
        ),
        (
            &|_| format!("-A {WAN} -m connmark --mark 0x2 -j CONNMARK --set-xmark 0x2/0xffffffff\n"),
            "target CONNMARK",
        ),
        // A copy keeps its own random draws, rate or address history.
        (
            &|x| deny(x, "-m statistic --mode random --probability 0.50000000000 "),
            "the statistic match",
        ),
        (&|x| deny(x, "-m limit --limit 5/sec "), "the limit match"),
        (
            &|x| deny(x, "-m recent --rcheck --seconds 60 --name x "),
            "the recent match",
        ),
    ];
    for (between, needle) in cases {
        let mut g = gateway(&between(&V4), &between(&V6), [true, true]);
        let r = g.apply(&both_enforce());
        assert_br0_withheld(&g, &r, needle);
        // Monitor accepts nothing: it still counts what would miss.
        let r = g.apply(&req(&[("br0", FwMode::Monitor), ("br10", FwMode::Enforce)]));
        for f in [Family::V4, Family::V6] {
            assert_eq!(net(&r.conditions, "br0", f).state, "active", "{needle}");
        }
    }
}

#[test]
fn established_and_related_denies_below_the_block_are_re_checked() {
    // PICKET-FWD accepts established and related packets first: a deny of those below the
    // block gets a guard above that accept. One of only INVALID packets needs none.
    let b = |x: &Fam| {
        format!(
            "{}{}",
            policy(
                20006,
                &format!("-d {} -m conntrack --ctstate RELATED,ESTABLISHED ", x.denied_net),
                "REJECT --reject-with icmp-port-unreachable"
            ),
            policy(20007, "-m conntrack --ctstate INVALID ", "DROP")
        )
    };
    let mut g = gateway(&b(&V4), &b(&V6), [true, true]);
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        assert_eq!(net(&r.conditions, "br0", x.f).state, "active");
        let fwd = g.chain(x.f, FWD);
        let guard = format!(
            "-d {} -i br0 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
            x.denied_net
        );
        let accept = "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT";
        assert!(pos(&fwd, &guard) < pos(&fwd, accept), "{fwd:#?}");
        assert!(!fwd.iter().any(|r| r.contains("INVALID")), "{fwd:#?}");
        assert_eq!(net(&r.conditions, "br0", x.f).guards, 3);
    }
    let n = g.restores();
    g.e.pass(Mode::Reassert);
    assert_eq!(g.restores(), n, "the guards read back as written");
}

#[test]
fn only_a_unifi_policy_is_taken_for_a_networks_block() {
    // An untagged deny of everything from br10, above br10's own block: it may be a script's
    // quarantine rather than the network's block, so br10 has no place in either mode.
    let quarantine = format!("-A {WAN} -i br10 -m comment --comment \"quarantine\" -j DROP\n");
    let mut g = gateway(&quarantine, &quarantine, [true, true]);
    for mode in [FwMode::Enforce, FwMode::Monitor] {
        let r = g.apply(&req(&[("br0", FwMode::Enforce), ("br10", mode)]));
        assert_eq!(r.conditions.fw_layout_unknown, vec!["br10".to_string()]);
        for x in [&V4, &V6] {
            let n = net(&r.conditions, "br10", x.f);
            assert_eq!(n.state, "unavailable");
            assert!(
                n.reason
                    .as_deref()
                    .is_some_and(|w| w.contains("not a UniFi policy")),
                "{n:?}"
            );
            assert!(!g.chain(x.f, WAN).iter().any(|r| r.contains("-i br10 -j PICKET")));
            assert_eq!(net(&r.conditions, "br0", x.f).state, "active");
        }
    }

    // The same deny of all of br0's traffic below br0's block: an accept above it would skip
    // it, and no guard short of refusing every grant re-checks it.
    let quarantine = format!("-A {WAN} -i br0 -m comment --comment \"quarantine\" -j DROP\n");
    let mut g = gateway(&quarantine, &quarantine, [true, true]);
    let r = g.apply(&both_enforce());
    assert_br0_withheld(&g, &r, "not a UniFi policy");

    // A second UniFi policy blocking all of br0 is a block Picket stands in for, like the Block
    // All: no guard, and br0 stays active.
    let again = |x: &Fam| {
        format!(
            "-A {WAN} -m set --match-set {} src -m comment --comment \"FIREWALL_POLICY 20009 Block Home again\" -j REJECT --reject-with icmp-port-unreachable\n",
            x.set
        )
    };
    let mut g = gateway(&again(&V4), &again(&V6), [true, true]);
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        let n = net(&r.conditions, "br0", x.f);
        assert_eq!((n.state.as_str(), n.guards), ("active", 2), "{n:?}");
    }
    // So is a deny of everything, a policy or not (UniFi's own default deny, say).
    let default = format!("-A {WAN} -m comment --comment \"UBIOS default block\" -j DROP\n");
    let mut g = gateway(&default, &default, [true, true]);
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        let n = net(&r.conditions, "br0", x.f);
        assert_eq!((n.state.as_str(), n.guards), ("active", 2), "{n:?}");
    }
}

#[test]
fn several_source_sets_each_verified() {
    // br10's block names a set of its own; br0's block another. Unread, br10's set leaves br10
    // without a place (its block can't be told), while br0 re-checks that deny as it stands.
    let lab = |x: &Fam| {
        format!(
            "-A {WAN} -m set --match-set {}_lab src -m comment --comment \"FIREWALL_POLICY 20008 Block lab\" -j REJECT --reject-with icmp-port-unreachable\n",
            x.set
        )
    };
    let mut g = gateway(&lab(&V4), &lab(&V6), [true, true]);
    let lab_set = |x: &Fam| format!("{}_lab", x.set);
    for x in [&V4, &V6] {
        let (a, p) = x.br10_net.split_once('/').unwrap();
        let br0_ip: IpAddr = x.br0_client.parse().unwrap();
        let host_prefix = if br0_ip.is_ipv4() { 32 } else { 128 };
        g.b.put_set(
            &lab_set(x),
            SetType::HashNet,
            x.set_family,
            &[
                (Elem::net(a.parse().unwrap(), p.parse().unwrap()), false),
                (Elem::net(br0_ip, host_prefix), false),
            ],
        );
        g.b.st().list_fail.push(lab_set(x));
    }
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        let n = net(&r.conditions, "br10", x.f);
        assert_eq!(n.state, "unavailable", "{n:?}");
        assert!(n.reason.as_deref().is_some_and(|w| w.contains("_lab")), "{n:?}");
        assert_eq!(net(&r.conditions, "br0", x.f).state, "active");
        assert!(
            g.chain(x.f, FWD)
                .contains(&format!("-i br0 -m set --match-set {}_lab src -j RETURN", x.set))
        );
    }
    // Readable, holding br10's subnet: it is br10's block.
    g.b.st().list_fail.clear();
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        let n = net(&r.conditions, "br10", x.f);
        assert_eq!(n.state, "active", "{n:?}");
        assert_eq!(n.block.as_deref(), Some("FIREWALL_POLICY 20008 Block lab"));
        let rules = g.chain(x.f, WAN);
        assert_eq!(
            pos(
                &rules,
                &format!("-i br10 -m set --match-set {}_lab src -j PICKET-FWD", x.set)
            ) + 1,
            pos(&rules, "20008 Block lab"),
            "{rules:#?}"
        );
        // br0 keeps the guard for `_lab` so a br0 client listed in `_lab` cannot use a grant
        // to bypass `20008 Block lab`, while an unlisted br0 client can reach the granted host.
        assert!(
            g.chain(x.f, FWD)
                .contains(&format!("-i br0 -m set --match-set {}_lab src -j RETURN", x.set))
        );
        assert_eq!(
            verdict(&g, x, &[x.other_host], "br0", x.br0_client, x.other_host, 443),
            Verdict::Refuse
        );
        let unlisted = if x.f == Family::V4 {
            "192.0.2.11"
        } else {
            "2001:db8:1::11"
        };
        assert_eq!(
            verdict(&g, x, &[x.other_host], "br0", unlisted, x.other_host, 443),
            Verdict::Accept
        );
    }
}

/// A policy for single devices, by MAC address (a `hash:mac` set, or a `list:set` holding one),
/// covers no network: both networks keep their jumps. It runs before br10's jump by itself, and
/// br0, whose block is above it, re-checks it.
#[test]
fn a_block_for_single_devices_is_no_networks_block() {
    let devices = format!(
        "-A {WAN} -m set --match-set DEVICES src -m comment --comment \"FIREWALL_POLICY 20008 Block devices\" -j DROP\n"
    );
    for nested in [false, true] {
        let mut g = gateway(&devices, &devices, [true, true]);
        let macs = if nested { "DEVICES_mac" } else { "DEVICES" };
        g.b.st().list_sets.insert(
            macs.into(),
            FakeListSet {
                type_name: "hash:mac".into(),
                family: None,
                members: vec![],
                undecoded: 0,
            },
        );
        if nested {
            g.b.put_list_set("DEVICES", &[macs]);
        }
        let r = g.apply(&both_enforce());
        assert!(r.conditions.fw_layout_unknown.is_empty(), "{:?}", r.conditions);
        for x in [&V4, &V6] {
            for (iface, block) in [
                ("br0", "FIREWALL_POLICY 20001 Block Home"),
                ("br10", "FIREWALL_POLICY 20002 Block IoT"),
            ] {
                let n = net(&r.conditions, iface, x.f);
                assert_eq!(
                    (n.state.as_str(), n.block.as_deref()),
                    ("active", Some(block)),
                    "{n:?}"
                );
            }
            let fwd = g.chain(x.f, FWD);
            assert!(
                fwd.contains(&"-i br0 -m set --match-set DEVICES src -j RETURN".to_string()),
                "{fwd:#?}"
            );
        }
    }

    // A listed child that can't be read may hold br10's subnet, so br10 has no place.
    let mut g = gateway(&devices, &devices, [true, true]);
    g.b.put_list_set("DEVICES", &["DEVICES_gone"]);
    let r = g.apply(&both_enforce());
    for x in [&V4, &V6] {
        assert_eq!(net(&r.conditions, "br10", x.f).state, "unavailable");
    }
}

/// Inserts `line` into family `f`'s filter table directly below the rule containing `after`, as
/// an administrator's `iptables -I` would, leaving Picket's rules where they are.
fn insert_below(g: &Env, f: Family, after: &str, line: &str) {
    let text = g.b.table(f, TableName::Filter).render("filter", false);
    let mut out = String::new();
    for l in text.lines() {
        out.push_str(l);
        out.push('\n');
        if l.contains(after) && l.contains("-j REJECT") {
            out.push_str(line);
        }
    }
    assert_ne!(out, text);
    g.b.set_table(f, TableName::Filter, &out);
}

#[test]
fn rule_edits_between_passes_are_caught_up_at_the_next_pass_in_both_families() {
    let mut g = gateway("", "", [true, true]);
    g.apply(&both_enforce());
    // A new deny below br0's block: until the next pass runs the guard is absent (while the
    // previous pass's report stands); the next Reassert pass adds the guard so the deny holds
    // against a grant.
    for x in [&V4, &V6] {
        insert_below(
            &g,
            x.f,
            "20001 Block Home",
            &policy(
                20010,
                &format!("-d {} ", host(x.other_host)),
                "REJECT --reject-with icmp-port-unreachable",
            ),
        );
    }
    let rep = g.e.pass(Mode::Reassert);
    for x in [&V4, &V6] {
        let n = net(&rep.conditions, "br0", x.f);
        assert_eq!((n.state.as_str(), n.guards), ("active", 3), "{n:?}");
        assert_eq!(
            verdict(&g, x, &[x.other_host], "br0", x.br0_client, x.other_host, 443),
            Verdict::Refuse
        );
    }
    // A rule no guard can re-check: the pass removes br0's jumps from both families.
    for x in [&V4, &V6] {
        insert_below(
            &g,
            x.f,
            "20001 Block Home",
            &format!("-A {WAN} -j MARK --set-xmark 0x1/0xffffffff\n"),
        );
    }
    let rep = g.e.pass(Mode::Reassert);
    for x in [&V4, &V6] {
        assert_eq!(net(&rep.conditions, "br0", x.f).state, "unavailable");
        assert!(!g.chain(x.f, WAN).iter().any(|r| r.contains("-i br0")));
        assert_eq!(net(&rep.conditions, "br10", x.f).state, "active");
    }
}

#[test]
fn transient_address_failure_withholds_redirect_proof_but_keeps_recent_filter_scopes() {
    let mut g = gateway("", "", [true, true]);
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut request = both_enforce();
    request.redirect = vec![common::redirect()];
    let r = g.apply(&request);
    assert_eq!(net(&r.conditions, "br0", Family::V4).state, "active");
    assert!(
        r.conditions.redirect_missing.is_empty(),
        "redirect proof must be established before the address failure: {:?}",
        r.conditions
    );
    g.b.st().addr_fail = true;
    g.b.st().mono += std::time::Duration::from_secs(2);
    let r = g.e.pass(Mode::Reassert);
    for f in Family::BOTH {
        assert_eq!(net(&r.conditions, "br0", f).state, "active");
    }
    assert_eq!(r.conditions.redirect_missing, vec!["ipv4"]);
    g.b.st().mono += std::time::Duration::from_secs(180);
    let r = g.e.pass(Mode::Reassert);
    for f in Family::BOTH {
        assert_eq!(net(&r.conditions, "br0", f).state, "unavailable");
    }
}

/// The gateway's addresses can't be read for longer than they may be reused: a block scoped by
/// source is no longer verified against them (the subnets may have changed), in either family,
/// and no accepting jump stands on it; once a read succeeds the networks are active again.
#[test]
fn stale_addresses_never_verify_a_source_scoped_block() {
    let mut g = gateway("", "", [true, true]);
    let r = g.apply(&both_enforce());
    assert_eq!(net(&r.conditions, "br0", Family::V4).state, "active");
    g.b.st().addr_fail = true;
    g.b.st().mono += std::time::Duration::from_secs(200);
    g.e.pass(Mode::Reassert);
    let c = g.shared.snapshot().conditions;
    for f in [Family::V4, Family::V6] {
        let n = net(&c, "br0", f);
        assert_eq!(n.state, "unavailable", "{n:?}");
        assert!(
            n.reason.as_deref().is_some_and(|w| w.contains("addresses")),
            "{n:?}"
        );
        assert!(
            !g.chain(f, WAN)
                .iter()
                .any(|r| r.contains("-i br0") && r.contains(FWD)),
            "no accepting jump on stale scopes"
        );
    }
    g.b.st().addr_fail = false;
    g.b.st().mono += std::time::Duration::from_secs(61);
    g.e.pass(Mode::Reassert);
    let c = g.shared.snapshot().conditions;
    assert_eq!(net(&c, "br0", Family::V4).state, "active");
}

/// Documents and tests the filter-scope address cache boundaries:
/// - Redirect proof immediately withholds on a failed address read (0 s age).
/// - Filter scopes (source-scoped blocks and IPv6 DNS reject proofs) reuse cached addresses
///   through 180 s inclusive and become unverified at 181 s.
/// - Filter-only passes refresh addresses at the 60 s TTL and report `addresses:*` pending while
///   keeping cached scopes valid until 180 s.
#[test]
fn filter_scope_cache_180s_boundary_mixed_redirect_and_60s_ttl() {
    // 1. Exact 180 s inclusive boundary with mixed IPv4 redirect + IPv6 PICKET-DNS6 reject.
    let mut g = gateway("", "", [true, true]);
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut req = both_enforce();
    req.redirect = vec![common::redirect()];
    let r = g.apply(&req);
    assert_eq!(net(&r.conditions, "br0", Family::V4).state, "active");
    assert_eq!(net(&r.conditions, "br0", Family::V6).state, "active");
    assert!(r.conditions.redirect_missing.is_empty());
    assert!(
        r.conditions
            .dns_coverage
            .iter()
            .any(|d| d.interface == "br0" && d.family == "ipv6" && d.coverage == "reject"),
        "{:?}",
        r.conditions.dns_coverage
    );

    // At 0 s after failure: IPv4 redirect proof fails immediately, while filter scopes (both
    // source-scoped blocks and IPv6 reject coverage) remain valid.
    g.b.st().addr_fail = true;
    let r0 = g.e.pass(Mode::Reassert);
    assert_eq!(r0.conditions.redirect_missing, vec!["ipv4"]);
    assert_eq!(net(&r0.conditions, "br0", Family::V4).state, "active");
    assert_eq!(net(&r0.conditions, "br0", Family::V6).state, "active");
    assert!(
        r0.conditions
            .dns_coverage
            .iter()
            .any(|d| d.interface == "br0" && d.family == "ipv6" && d.coverage == "reject")
    );

    // At exact 180 s age (inclusive): filter scopes and IPv6 reject still valid.
    g.b.st().mono += std::time::Duration::from_secs(180);
    let r180 = g.e.pass(Mode::Reassert);
    assert_eq!(r180.conditions.redirect_missing, vec!["ipv4"]);
    assert_eq!(net(&r180.conditions, "br0", Family::V4).state, "active");
    assert_eq!(net(&r180.conditions, "br0", Family::V6).state, "active");
    assert!(
        r180.conditions
            .dns_coverage
            .iter()
            .any(|d| d.interface == "br0" && d.family == "ipv6" && d.coverage == "reject")
    );

    // At 181 s age (past 180 s max): filter scopes and IPv6 reject both become unverified.
    g.b.st().mono += std::time::Duration::from_secs(1);
    let r181 = g.e.pass(Mode::Reassert);
    assert_eq!(net(&r181.conditions, "br0", Family::V4).state, "unavailable");
    assert_eq!(net(&r181.conditions, "br0", Family::V6).state, "unavailable");
    assert!(
        r181.conditions
            .dns_coverage
            .iter()
            .any(|d| d.interface == "br0" && d.family == "ipv6" && d.coverage == "missing"),
        "{:?}",
        r181.conditions.dns_coverage
    );

    // 2. Filter-only 60 s ADDR_TTL path: no refresh before 60 s, attempted at 60 s.
    let mut g2 = gateway("", "", [true, true]);
    let r = g2.apply(&both_enforce());
    assert_eq!(net(&r.conditions, "br0", Family::V4).state, "active");
    g2.b.st().addr_fail = true;
    g2.b.st().mono += std::time::Duration::from_secs(59);
    let r59 = g2.e.pass(Mode::Reassert);
    assert!(
        !r59.pending.iter().any(|p| p.starts_with("addresses:")),
        "filter-only reassert must not refresh before 60 s TTL: {:?}",
        r59.pending
    );
    assert_eq!(net(&r59.conditions, "br0", Family::V4).state, "active");
    g2.b.st().mono += std::time::Duration::from_secs(1);
    let r60 = g2.e.pass(Mode::Reassert);
    assert!(
        r60.pending.iter().any(|p| p.starts_with("addresses:")),
        "filter-only reassert refreshes at 60 s TTL: {:?}",
        r60.pending
    );
    assert!(r60.rules_ok, "cached filter scopes stay valid within 180 s");
    assert_eq!(net(&r60.conditions, "br0", Family::V4).state, "active");
    g2.b.st().mono += std::time::Duration::from_secs(121);
    let r181 = g2.e.pass(Mode::Reassert);
    assert_eq!(net(&r181.conditions, "br0", Family::V4).state, "unavailable");
}
