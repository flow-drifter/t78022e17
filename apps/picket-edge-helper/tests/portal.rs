//! UniFi's rule for guests who haven't signed in (mark 0x80000000), beside networks it can't
//! concern, and on the guest network itself.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

mod common;

use common::*;
use picket_edge_helper::engine::Mode;
use picket_edge_helper::iptables::exec::parse_ip_addr_json;
use picket_edge_helper::iptables::{Family, TableName};
use picket_helper_api::FwMode;
use picket_helper_api::helper::{AFTER_SIGN_IN, ApplyRequest, Conditions, RedirectCheck};
use std::time::Duration;

const RULE: &str = "-A UBIOS_PREROUTING_JUMP -m mark --mark 0x80000000/0x80000000 -j UBIOS_REDIRECTOR\n";

/// br10 is the guest network. The rule is the one of issue #2016, ahead of UniFi's NAT rules.
fn nat(f: Family, rule: &str, port: u16) -> String {
    let dnat = |iface: &str, to: &str| {
        ["udp", "tcp"]
            .map(|p| {
                format!(
                    "-A UBIOS_PREROUTING_USER_HOOK -i {iface} -p {p} -m {p} --dport 53 -j DNAT --to-destination {to}:{port}\n"
                )
            })
            .concat()
    };
    let (a, b) = match f {
        Family::V4 => ("192.0.2.1", "198.51.100.1"),
        Family::V6 => ("[2001:db8:1::1]", "[2001:db8:10::1]"),
    };
    format!(
        "-P PREROUTING ACCEPT\n-N UBIOS_PREROUTING_JUMP\n-N UBIOS_PREROUTING_USER_HOOK\n-N UBIOS_REDIRECTOR\n\
-A PREROUTING -j UBIOS_PREROUTING_JUMP\n{rule}-A UBIOS_PREROUTING_JUMP -j UBIOS_PREROUTING_USER_HOOK\n\
-A UBIOS_REDIRECTOR -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n\
-A UBIOS_REDIRECTOR -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 53\n{}{}",
        dnat("br0", a),
        dnat("br10", b)
    )
}

fn bridge(entry: &str, rules: &str, guests: &str) -> String {
    format!(
        "Bridge table: x\n\nBridge chain: {entry}, entries: {}, policy: ACCEPT\n{rules}\n\
Bridge chain: GUEST, entries: {}, policy: RETURN\n{guests}",
        rules.lines().count(),
        guests.lines().count()
    )
}

const JUMP: &str = "--logical-in br10 -j GUEST\n";
const GUESTS: &str = "-s 02:00:00:00:00:01 -j RETURN\n-j mark --mark-or 0x80000000 --mark-target ACCEPT\n";

fn gateway(rule: &str) -> Env {
    let g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    {
        let mut st = g.b.st();
        st.addrs = parse_ip_addr_json(
            br#"[{"ifname":"br0","addr_info":[{"local":"192.0.2.1","prefixlen":24},{"local":"2001:db8:1::1","prefixlen":64}]},
                 {"ifname":"br10","addr_info":[{"local":"198.51.100.1","prefixlen":24},{"local":"2001:db8:10::1","prefixlen":64}]}]"#,
        )
        .unwrap();
        st.bridge.insert("nat".into(), bridge("PREROUTING", JUMP, GUESTS));
        st.bridge.insert("filter".into(), bridge("INPUT", "", ""));
    }
    g.b.set_table(Family::V4, TableName::Nat, &nat(Family::V4, rule, 5335));
    for f in Family::BOTH {
        g.b.set_table(f, TableName::Raw, "-P PREROUTING ACCEPT\n");
        // Policy routing marks other bits.
        g.b.set_table(
            f,
            TableName::Mangle,
            "-P PREROUTING ACCEPT\n-A PREROUTING -j CONNMARK --restore-mark --nfmask 0x7e0000 --ctmask 0x7e0000\n\
-A PREROUTING -i br0 -j MARK --set-xmark 0x1a0000/0x7e0000\n",
        );
    }
    g
}

fn check(interfaces: &[&str], port: u16) -> ApplyRequest {
    ApplyRequest {
        redirect: vec![RedirectCheck {
            interfaces: interfaces.iter().map(|s| s.to_string()).collect(),
            port,
            ..Default::default()
        }],
        ..req(&[("br0", FwMode::Enforce)])
    }
}

/// `coverage` and `reason` of `iface`'s IPv4 redirect.
fn coverage(c: &Conditions, iface: &str) -> (String, Option<String>) {
    let mut found = c
        .dns_coverage
        .iter()
        .filter(|d| d.interface == iface && d.family == "ipv4");
    let d = found.next().unwrap();
    assert!(found.next().is_none(), "{c:?}");
    (d.coverage.clone(), d.reason.clone())
}

#[test]
fn a_guest_network_leaves_the_others_verified() {
    let mut g = gateway(RULE);
    let c = g.apply(&check(&["br0"], 5335)).conditions;
    assert_eq!(coverage(&c, "br0"), ("redirect".into(), None));
    assert!(c.redirect_missing.is_empty(), "{c:?}");
}

#[test]
fn the_guest_network_is_redirected_after_sign_in_without_an_alert() {
    let mut g = gateway(RULE);
    let c = g.apply(&check(&["br0", "br10"], 5335)).conditions;
    assert_eq!(coverage(&c, "br0"), ("redirect".into(), None));
    let (state, reason) = coverage(&c, "br10");
    assert_eq!(state, AFTER_SIGN_IN);
    assert!(reason.unwrap().contains("haven't signed in"));
    assert!(c.redirect_missing.is_empty(), "{c:?}");

    // Its own redirect missing is a gap like any other, and only its own.
    let t: String = nat(Family::V4, RULE, 5335)
        .lines()
        .filter(|l| !l.contains("-i br10"))
        .map(|l| format!("{l}\n"))
        .collect();
    g.b.set_table(Family::V4, TableName::Nat, &t);
    let c = g.e.pass(Mode::Reassert).conditions;
    assert_eq!(coverage(&c, "br0"), ("redirect".into(), None));
    assert_eq!(coverage(&c, "br10"), ("missing".into(), None));
    assert_eq!(c.redirect_missing, ["ipv4"]);
}

/// A port change is confirmed for both networks once their rules move, and conntrack is flushed.
#[test]
fn a_port_change_is_proven_beside_a_guest_network() {
    let mut g = gateway(RULE);
    g.apply(&check(&["br0", "br10"], 5335));
    let c = g.apply(&check(&["br0", "br10"], 5336)).conditions;
    assert_eq!(c.redirect_missing, ["ipv4"]);
    g.b.set_table(Family::V4, TableName::Nat, &nat(Family::V4, RULE, 5336));
    g.b.st().conntrack_flushes.clear();
    let c = g.e.pass(Mode::Reassert).conditions;
    assert!(c.redirect_missing.is_empty(), "{c:?}");
    assert!(
        c.dns_coverage
            .iter()
            .filter(|d| d.family == "ipv4")
            .all(|d| d.listener.is_some_and(|l| l.port == 5336) && !d.conntrack_pending),
        "{c:?}"
    );
    assert_eq!(g.b.st().conntrack_flushes.len(), 2);
}

#[test]
fn another_mark_or_mask_is_not_the_portals() {
    for mark in [
        "0x80000000",
        "0x80000000/0xffffffff",
        "0xc0000000/0xc0000000",
        "0x40000000/0x40000000",
        "0x0/0x80000000",
    ] {
        let mut g = gateway(&RULE.replace("0x80000000/0x80000000", mark));
        let c = g.apply(&check(&["br0"], 5335)).conditions;
        assert_eq!(coverage(&c, "br0"), ("missing".into(), None), "{mark}");
        assert!(g.b.st().bridge_reads.is_empty(), "{mark}");
    }
    // Negated, the rule takes every packet that doesn't carry the mark.
    let mut g = gateway(&RULE.replace("--mark ", "! --mark "));
    let c = g.apply(&check(&["br0"], 5335)).conditions;
    assert_eq!(coverage(&c, "br0"), ("missing".into(), None));
}

/// What else may set the bit, or can't be read, leaves every network unproven, with the reason.
#[test]
fn an_unknown_mark_stays_unproven() {
    let missing = |g: &mut Env, why: &str| {
        let c = g.apply(&check(&["br0"], 5335)).conditions;
        let (state, reason) = coverage(&c, "br0");
        assert_eq!(state, "missing", "{why}");
        assert!(
            reason.as_deref().unwrap().contains(why),
            "{reason:?} without {why}"
        );
        assert_eq!(c.redirect_missing, ["ipv4"]);
    };
    for (table, rule) in [
        (
            TableName::Mangle,
            "-j CONNMARK --restore-mark --nfmask 0xffffffff --ctmask 0xffffffff",
        ),
        (
            TableName::Mangle,
            "-i br0 -j MARK --set-xmark 0x80000000/0x80000000",
        ),
        (TableName::Raw, "-p udp -j NFQUEUE --queue-num 1"),
        // The raw table comes before conntrack: a first packet's state isn't NEW there.
        (
            TableName::Raw,
            "-m conntrack --ctstate INVALID -j MARK --set-xmark 0x80000000/0x80000000",
        ),
    ] {
        let mut g = gateway(RULE);
        for f in Family::BOTH {
            g.b.set_table(
                f,
                table,
                &format!("-P PREROUTING ACCEPT\n-N X\n-A PREROUTING -j X\n-A X {rule}\n"),
            );
        }
        missing(&mut g, rule);
        // The same rule for another interface doesn't matter.
        for f in Family::BOTH {
            g.b.set_table(
                f,
                table,
                &format!("-P PREROUTING ACCEPT\n-N X\n-A PREROUTING -i br10 -j X\n-A X {rule}\n"),
            );
        }
        let c = g.e.pass(Mode::Reassert).conditions;
        assert_eq!(coverage(&c, "br0"), ("redirect".into(), None), "{rule}");
    }

    let mut g = gateway(RULE);
    g.b.st()
        .bridge
        .insert("filter".into(), bridge("INPUT", "-j GUEST\n", GUESTS));
    missing(&mut g, "ebtables -j mark");
    let mut g = gateway(RULE);
    g.b.st().bridge.insert("nat".into(), bridge("PREROUTING", "", ""));
    missing(&mut g, "no ebtables rule was found");
    let mut g = gateway(RULE);
    g.b.st()
        .bridge
        .insert("nat".into(), "Bridge chain: PREROUTING\n".into());
    missing(&mut g, "ebtables nat table can't be read");
    let mut g = gateway(RULE);
    g.b.st().bridge.clear();
    missing(&mut g, "ebtables tables can't be read");
    for t in ["broute", "nat", "filter"] {
        let mut g = gateway(RULE);
        g.b.st().bridge_fail.push(t.into());
        missing(&mut g, "can't be read (exec_timeout)");
    }
    for t in [TableName::Raw, TableName::Mangle] {
        let mut g = gateway(RULE);
        g.b.st().save_fail = Family::BOTH.map(|f| (f, t)).to_vec();
        missing(&mut g, t.as_str());
        // iptables-nft-save, with success, for a table whose rules it can't show.
        let mut g = gateway(RULE);
        for f in Family::BOTH {
            g.b.set_table(f, t, "# Table `x' is incompatible, use 'nft' tool.\n");
        }
        missing(&mut g, "its built-in chain is missing");
    }
}

/// A removed redirect isn't taken for gone while who carries the mark can't be told: conntrack is
/// flushed only once UniFi's rule goes.
#[test]
fn a_removed_redirect_is_watched_past_an_unreadable_table() {
    let mut g = gateway(RULE);
    g.apply(&check(&["br0"], 5335));
    g.b.st().conntrack_flushes.clear();
    g.b.st().bridge_fail.push("nat".into());
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(g.b.st().conntrack_flushes.is_empty());
    g.b.set_table(Family::V4, TableName::Nat, "-P PREROUTING ACCEPT\n");
    g.e.pass(Mode::Reassert);
    assert_eq!(g.b.st().conntrack_flushes.len(), 1);
}

/// UniFi takes its rule away late (it was away or busy): the old port-53 connections are flushed
/// then all the same, as a client that keeps its socket stays on the old mapping otherwise.
#[test]
fn a_removed_redirect_is_flushed_when_unifi_removes_its_rule_late() {
    for (late, settled) in [(200, false), (300, true), (86_400, true)] {
        let late = Duration::from_secs(late);
        let mut g = gateway(RULE);
        g.apply(&check(&["br0"], 5335));
        g.b.st().conntrack_flushes.clear();
        g.apply(&req(&[("br0", FwMode::Enforce)]));
        g.b.advance(late);
        g.e.pass(Mode::Reassert);
        assert!(g.b.st().conntrack_flushes.is_empty(), "the rule is still there");
        assert_eq!(g.e.settled(), settled, "after {late:?}");
        g.b.set_table(Family::V4, TableName::Nat, "-P PREROUTING ACCEPT\n");
        g.e.pass(Mode::Reassert);
        g.e.pass(Mode::Reassert);
        assert_eq!(g.b.st().conntrack_flushes.len(), 1, "rule gone after {late:?}");
    }
}

/// A rule that only looks gone, as the bypass takes the queries before it or the network has no address for
/// a moment, ends no watch. A network that is gone does.
#[test]
fn a_removed_redirect_is_watched_through_the_bypass_and_a_lost_address() {
    let watched = || {
        let mut g = gateway(RULE);
        g.apply(&check(&["br0"], 5335));
        g.b.st().conntrack_flushes.clear();
        g.apply(&req(&[("br0", FwMode::Enforce)]));
        g
    };
    let flushed_once_gone = |g: &mut Env| {
        g.b.st().conntrack_flushes.clear();
        g.b.set_table(Family::V4, TableName::Nat, "-P PREROUTING ACCEPT\n");
        g.e.pass(Mode::Reassert);
        let flushes = g.b.st().conntrack_flushes.len();
        flushes == 1
    };
    let mut g = watched();
    for on in [true, false] {
        g.e.dns_bypass(on);
        g.e.pass(Mode::Reassert);
    }
    assert!(flushed_once_gone(&mut g), "after the bypass");

    for (secs, watched_still) in [(60, true), (300, false)] {
        let mut g = watched();
        let addrs = std::mem::take(&mut g.b.st().addrs);
        g.b.advance(Duration::from_secs(secs));
        g.e.pass(Mode::Reassert);
        g.b.st().addrs = addrs;
        g.e.pass(Mode::Reassert);
        assert_eq!(
            flushed_once_gone(&mut g),
            watched_still,
            "without an address for {secs} s"
        );
    }
}

/// The redirect stays known while a table can't be read: a network unbound in that time is still
/// watched, and flushed once its rule goes.
#[test]
fn an_undecided_pass_keeps_the_redirect_last_seen() {
    let mut g = gateway(RULE);
    g.apply(&check(&["br0"], 5335));
    g.b.st().conntrack_flushes.clear();
    g.b.st().bridge_fail.push("nat".into());
    g.e.pass(Mode::Reassert);
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(g.b.st().conntrack_flushes.is_empty());
    g.b.set_table(Family::V4, TableName::Nat, "-P PREROUTING ACCEPT\n");
    g.e.pass(Mode::Reassert);
    assert_eq!(g.b.st().conntrack_flushes.len(), 1);
}

/// Marked queries that may reach a port other than UniFi's resolver (an old Picket port, say)
/// leave the guest network unproven, so that port isn't released.
#[test]
fn the_guest_state_needs_the_marked_queries_to_reach_unifis_resolver() {
    for (target, state) in [
        ("REDIRECT --to-ports 53", AFTER_SIGN_IN),
        ("REDIRECT", AFTER_SIGN_IN),
        ("REDIRECT --to-ports 5334", "missing"),
        ("ACCEPT", "missing"),
    ] {
        let mut g = gateway(RULE);
        let t = nat(Family::V4, RULE, 5335).replace("REDIRECT --to-ports 53\n", &format!("{target}\n"));
        g.b.set_table(Family::V4, TableName::Nat, &t);
        let c = g.apply(&check(&["br0", "br10"], 5335)).conditions;
        assert_eq!(coverage(&c, "br0"), ("redirect".into(), None), "{target}");
        assert_eq!(coverage(&c, "br10").0, state, "{target}");
    }
}

/// `nat` with the rules of UniFi's chain for guests who haven't signed in cut to those `keep` picks.
fn nat_portal_chain(f: Family, port: u16, keep: impl Fn(&str) -> bool) -> String {
    nat(f, RULE, port)
        .lines()
        .filter(|l| !l.starts_with("-A UBIOS_REDIRECTOR") || keep(l))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// UniFi's chain for guests who haven't signed in is empty: their queries go on to Picket's
/// redirect, so everyone is redirected, and a port change is confirmed.
#[test]
fn an_empty_portal_chain_leaves_the_guest_network_redirected() {
    let mut g = gateway(RULE);
    let empty = |port| nat_portal_chain(Family::V4, port, |_| false);
    g.b.set_table(Family::V4, TableName::Nat, &empty(5335));
    let c = g.apply(&check(&["br0", "br10"], 5335)).conditions;
    assert_eq!(coverage(&c, "br0"), ("redirect".into(), None));
    assert_eq!(coverage(&c, "br10"), ("redirect".into(), None));
    assert!(c.redirect_missing.is_empty(), "{c:?}");

    // The rules still lead to the old port: nothing is confirmed.
    let c = g.apply(&check(&["br0", "br10"], 5336)).conditions;
    assert_eq!(coverage(&c, "br10").0, "missing");
    assert_eq!(c.redirect_missing, ["ipv4"]);
    g.b.set_table(Family::V4, TableName::Nat, &empty(5336));
    g.b.st().conntrack_flushes.clear();
    let c = g.e.pass(Mode::Reassert).conditions;
    assert_eq!(coverage(&c, "br10"), ("redirect".into(), None));
    assert!(c.redirect_missing.is_empty(), "{c:?}");
    assert!(
        c.dns_coverage
            .iter()
            .filter(|d| d.family == "ipv4")
            .all(|d| d.listener.is_some_and(|l| l.port == 5336) && !d.conntrack_pending),
        "{c:?}"
    );
    assert_eq!(g.b.st().conntrack_flushes.len(), 2);

    // UniFi's resolver takes the marked queries once the chain has its rules: flows are flushed.
    g.b.st().conntrack_flushes.clear();
    g.b.set_table(Family::V4, TableName::Nat, &nat(Family::V4, RULE, 5336));
    let c = g.e.pass(Mode::Reassert).conditions;
    assert_eq!(coverage(&c, "br10").0, AFTER_SIGN_IN);
    assert_eq!(g.b.st().conntrack_flushes.len(), 1);
}

/// Marked queries that go to UniFi over one protocol and to Picket over the other are in neither
/// state.
#[test]
fn a_portal_chain_for_one_protocol_leaves_the_guest_network_unproven() {
    for proto in ["udp", "tcp"] {
        let mut g = gateway(RULE);
        let t = nat_portal_chain(Family::V4, 5335, |l| l.contains(proto));
        g.b.set_table(Family::V4, TableName::Nat, &t);
        let c = g.apply(&check(&["br0", "br10"], 5335)).conditions;
        assert_eq!(coverage(&c, "br0"), ("redirect".into(), None), "{proto}");
        let (state, reason) = coverage(&c, "br10");
        assert_eq!(state, "missing", "{proto}");
        assert!(reason.unwrap().contains("Picket's port 5335"), "{proto}");
        assert_eq!(c.redirect_missing, ["ipv4"], "{proto}");
    }
}

/// With Picket's listener on port 53 too, a rule to that port may mean UniFi's resolver.
#[test]
fn a_listener_on_port_53_is_not_told_from_unifis_resolver() {
    let mut g = gateway(RULE);
    g.b.set_table(Family::V4, TableName::Nat, &nat(Family::V4, RULE, 53));
    let c = g.apply(&check(&["br0", "br10"], 53)).conditions;
    assert_eq!(coverage(&c, "br10").0, AFTER_SIGN_IN);
}

/// A rule that takes the mark off again ends what is known of the marked queries.
#[test]
fn the_guest_state_needs_the_mark_to_stay_on() {
    for (rule, state) in [
        ("MARK --set-xmark 0x0/0x80000000", "missing"),
        (
            "CONNMARK --restore-mark --nfmask 0xffffffff --ctmask 0x1",
            "missing",
        ),
        ("MARK --set-xmark 0x1/0x1", AFTER_SIGN_IN),
    ] {
        let mut g = gateway(RULE);
        let t = nat(Family::V4, RULE, 5335).replacen(
            "-A UBIOS_REDIRECTOR",
            &format!("-A UBIOS_REDIRECTOR -j {rule}\n-A UBIOS_REDIRECTOR"),
            1,
        );
        g.b.set_table(Family::V4, TableName::Nat, &t);
        let c = g.apply(&check(&["br0", "br10"], 5335)).conditions;
        assert_eq!(coverage(&c, "br0"), ("redirect".into(), None), "{rule}");
        assert_eq!(coverage(&c, "br10").0, state, "{rule}");
    }
}

/// A socket's mark may be copied before the rest of the rule is compared, and in any chain.
#[test]
fn a_copied_socket_mark_leaves_every_network_unproven() {
    let copy = "-m socket --nowildcard --restore-skmark -m mark --mark 0x80000000/0x80000000";
    for table in [TableName::Raw, TableName::Mangle, TableName::Nat] {
        let mut g = gateway(RULE);
        for f in Family::BOTH {
            let t = match table {
                TableName::Nat => format!("{}-A UBIOS_REDIRECTOR {copy}\n", nat(f, RULE, 5335)),
                _ => format!("-P PREROUTING ACCEPT\n-A PREROUTING {copy} -j ACCEPT\n"),
            };
            g.b.set_table(f, table, &t);
        }
        let c = g.apply(&check(&["br0", "br10"], 5335)).conditions;
        for i in ["br0", "br10"] {
            let (state, reason) = coverage(&c, i);
            assert_eq!(state, "missing", "{table:?}");
            assert!(reason.unwrap().contains("mark of a socket"), "{table:?}");
        }
    }
}

/// While the check is undecided, queries may go to UniFi's resolver: once it is proven again, their
/// flows are flushed, once.
#[test]
fn a_redirect_proven_again_after_an_undecided_pass_flushes() {
    let mut g = gateway(RULE);
    g.apply(&check(&["br0"], 5335));
    g.b.st().conntrack_flushes.clear();
    g.b.st().bridge_fail.push("nat".into());
    for _ in 0..2 {
        g.e.pass(Mode::Reassert);
        assert!(g.b.st().conntrack_flushes.is_empty());
    }
    g.b.st().bridge_fail.clear();
    for _ in 0..2 {
        let c = g.e.pass(Mode::Reassert).conditions;
        assert_eq!(coverage(&c, "br0"), ("redirect".into(), None));
        assert_eq!(g.b.st().conntrack_flushes.len(), 1);
    }
}

/// Nor can a pass tell where queries go that can't read the nat table or the gateway's addresses:
/// the same rules read again may have been gone in between.
#[test]
fn a_redirect_proven_again_after_a_failed_read_flushes() {
    let mut g = gateway(RULE);
    g.apply(&check(&["br0"], 5335));
    g.b.st().conntrack_flushes.clear();

    g.b.st().save_fail.push((Family::V4, TableName::Nat));
    g.e.pass(Mode::Reassert);
    assert!(g.b.st().conntrack_flushes.is_empty());
    g.b.st().save_fail.clear();
    for _ in 0..2 {
        g.e.pass(Mode::Reassert);
        let st = g.b.st();
        assert_eq!(st.conntrack_flushes.len(), 1, "once");
        assert_eq!(st.conntrack_flushes[0].0, Family::V4);
    }

    g.b.st().conntrack_flushes.clear();
    g.b.st().addr_fail = true;
    g.e.pass(Mode::Reassert);
    assert!(g.b.st().conntrack_flushes.is_empty());
    g.b.st().addr_fail = false;
    for _ in 0..2 {
        g.e.pass(Mode::Reassert);
        assert_eq!(g.b.st().conntrack_flushes.len(), 1, "once");
    }
}

/// When the portal goes, flows that UniFi's resolver answered are flushed.
#[test]
fn removing_the_portal_flushes_the_guest_networks_flows() {
    let mut g = gateway(RULE);
    g.apply(&check(&["br0", "br10"], 5335));
    g.b.st().conntrack_flushes.clear();
    g.b.set_table(Family::V4, TableName::Nat, &nat(Family::V4, "", 5335));
    let c = g.e.pass(Mode::Reassert).conditions;
    assert_eq!(coverage(&c, "br10"), ("redirect".into(), None));
    let flushed = std::mem::take(&mut g.b.st().conntrack_flushes);
    assert_eq!(flushed.len(), 1, "br10 alone: {flushed:?}");
}

/// A VLAN on a bridge may get packets the bridge's rules marked under the bridge's name.
#[test]
fn an_interface_on_another_device_stays_unproven() {
    let mut g = gateway(RULE);
    for a in &mut g.b.st().addrs {
        a.stacked = a.ifname == "br0";
    }
    let c = g.apply(&check(&["br0"], 5335)).conditions;
    let (state, reason) = coverage(&c, "br0");
    assert_eq!(state, "missing");
    assert!(reason.unwrap().contains("sits on another device"));
}

/// The reason names the rule, but doesn't grow with it: it is reported for every network.
#[test]
fn a_long_rule_is_cut_in_the_reason() {
    let mut g = gateway(RULE);
    let long = format!(
        "--among-src {} -j mark --mark-set 0x80000000 --mark-target ACCEPT\n",
        "02:00:00:00:00:01,".repeat(500)
    );
    g.b.st()
        .bridge
        .insert("filter".into(), bridge("INPUT", &long, ""));
    let c = g.apply(&check(&["br0"], 5335)).conditions;
    let reason = coverage(&c, "br0").1.unwrap();
    assert!(
        reason.contains("ebtables --among-src") && reason.len() < 300,
        "{reason}"
    );
}

/// Without the rule nothing more is read; with it, `ebtables` and IPv4's
/// tables, once a pass.
#[test]
fn the_extra_tables_are_read_only_beside_a_guest_network() {
    let extra = |g: &Env| {
        let st = g.b.st();
        let ip = st
            .saves
            .iter()
            .filter(|(_, t)| matches!(t, TableName::Raw | TableName::Mangle))
            .count();
        (st.bridge_reads.len(), ip)
    };
    // The start has looked for a rule an earlier run left in the mangle tables.
    let clear = |g: &Env| g.b.st().saves.clear();
    let mut g = gateway("");
    clear(&g);
    g.apply(&check(&["br0", "br10"], 5335));
    assert_eq!(extra(&g), (0, 0));
    let mut g = gateway(RULE);
    clear(&g);
    g.apply(&check(&["br0", "br10"], 5335));
    assert_eq!(extra(&g), (3, 2));
}
