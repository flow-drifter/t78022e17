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
use picket_api::edge_config::FwMode;
use picket_api::helper::{Conditions, FwNetwork};
use picket_edge_helper::engine::Mode;
use picket_edge_helper::ipset::{Elem, SetFamily, SetType};
use picket_edge_helper::iptables::model::{Spec, Table};
use picket_edge_helper::iptables::plan::chain_rules;
use picket_edge_helper::iptables::{Family, TableName};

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
    let (_, _, _, global) = x.f.sets();
    let mut sets: HashMap<String, Vec<IpNet>> = HashMap::new();
    sets.insert(x.set.into(), vec![x.br0_net.parse().unwrap()]);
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

fn both_enforce() -> picket_api::helper::ApplyRequest {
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
        assert_eq!(fwd[3..], chain_rules(x.f, FWD)[..], "{fwd:#?}");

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
            v.extend(chain_rules(x.f, FWD));
            v
        });
    }
    g.apply(&req(&[("br0", FwMode::Monitor), ("br10", FwMode::Off)]));
    for x in [&V4, &V6] {
        assert_eq!(g.chain(x.f, FWD), chain_rules(x.f, FWD));
        assert!(!g.chain(x.f, WAN).iter().any(|r| r.contains("br10")));
    }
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
        assert!(!g.chain(x.f, FWD).iter().any(|r| r.contains("br0")));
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
    use picket_edge_helper::iptables::Platform;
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
        platform: Platform::Unifi,
        interfaces: &ifs,
        dns6: &[],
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
