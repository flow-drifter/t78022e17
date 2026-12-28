//! Jump placement and classification on recorded-style UniFi layouts
//! (edge-unifi.md §4, edge-firewall.md §4 "Jump placement"; build-and-test.md §4 stimuli).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::time::Duration;

use common::*;
use picket_edge_helper::engine::Mode;
use picket_edge_helper::ipset::{SetFamily, SetType};
use picket_edge_helper::iptables::nat::IfAddr;
use picket_edge_helper::iptables::plan::chain_rules;
use picket_edge_helper::iptables::{ExecError, Family, TableName};
use picket_edge_helper::rules::Desired;
use picket_helper_api::FwMode;
use picket_helper_api::helper::{ApplyRequest, CatchAllFinding, Conditions, RedirectCheck, RemoteNets};

const WAN: &str = "UBIOS_LAN_WAN_USER";

fn found(i: &str, family: &str, f: &str) -> CatchAllFinding {
    CatchAllFinding {
        interface: i.into(),
        family: family.into(),
        found: f.into(),
    }
}

fn found_both(i: &str, f: &str) -> Vec<CatchAllFinding> {
    vec![found(i, "ipv4", f), found(i, "ipv6", f)]
}

/// Picket's jumps sit together directly above `anchor` (the catch-all or its NFLOG rule).
fn assert_jumps_above(rules: &[String], anchor: &str) {
    let a = pos(rules, anchor);
    let fwd = pos(rules, "-i br0 -j PICKET-FWD");
    let mon = pos(rules, "-i br10 -j PICKET-MON");
    let mut js = [fwd, mon];
    js.sort();
    assert_eq!(js, [a - 2, a - 1], "{rules:#?}");
}

/// Nothing refuses the networks' traffic: the monitor network's jump sits directly above
/// `anchor`, and the enforce network gets no accepting jump (there is no block it could stand in
/// for).
fn assert_only_monitor_above(rules: &[String], anchor: &str) {
    assert_eq!(
        pos(rules, "-i br10 -j PICKET-MON") + 1,
        pos(rules, anchor),
        "{rules:#?}"
    );
    assert!(!rules.iter().any(|r| r.contains("PICKET-FWD")), "{rules:#?}");
}

/// The conditions without `local_dst`, which only reports UniFi's local networks (here: no set,
/// so unavailable) and is no finding about the layout.
/// The conditions the edge raises, without the per-network reports.
fn findings(c: &picket_helper_api::helper::Conditions) -> picket_helper_api::helper::Conditions {
    picket_helper_api::helper::Conditions {
        local_dst: vec![],
        fw_networks: vec![],
        dns_coverage: vec![],
        zone_chains: Default::default(),
        ..c.clone()
    }
}

#[test]
fn default_allow() {
    let mut g = unifi("filter-default-allow.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert_only_monitor_above(&rules, "UBIOS default Internal-External allow");
    // Only the enforce interface reports its catch-all (IPv6 uses block-all-reject here).
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv4", "allow")]);
    assert!(r.conditions.fw_layout_unknown.is_empty());
    assert!(r.conditions.unifi_conflict.is_empty());
    assert!(r.rules_ok);
    // Idempotent: a second pass writes nothing.
    let n = g.restores();
    g.e.pass(Mode::Reassert);
    assert_eq!(g.restores(), n);
}

#[test]
fn block_all_reject_is_the_required_layout() {
    let mut g = unifi("filter-block-all-reject.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    // Above the Block All's NFLOG rule, so UniFi logs only what Picket leaves to it.
    assert_jumps_above(&rules, "[FIREWALL_POLICY-R-30000]");
    assert!(
        pos(&rules, "Block IoT telemetry") < pos(&rules, "PICKET-FWD"),
        "UniFi's policies run first"
    );
    assert_eq!(findings(&r.conditions), Default::default());
    assert!(r.rules_ok);
    // IPv6 uses the same layout.
    assert_jumps_above(&g.chain(Family::V6, WAN), "[FIREWALL_POLICY-R-30000]");
}

#[test]
fn block_all_with_action_block_reports_drop() {
    let mut g = unifi("filter-block-all-drop.rules");
    let r = g.apply(&lan());
    assert_jumps_above(&g.chain(Family::V4, WAN), "[FIREWALL_POLICY-D-30000]");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv4", "drop")]);
}

#[test]
fn state_limited_block_all_gets_no_jump() {
    let mut g = unifi("filter-block-all-state-limited.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert!(!rules.iter().any(|x| x.contains("PICKET")), "{rules:#?}");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv4", "partial")]);
    // The monitor interface's jump has no place either; fw_catch_all is for enforce ones only.
    assert_eq!(r.conditions.fw_layout_unknown, vec!["br10".to_string()]);
    assert!(!r.rules_ok);
}

#[test]
fn earlier_broad_deny_is_a_shadowed_rules_conflict() {
    let mut g = unifi("filter-earlier-broad-deny.rules");
    let r = g.apply(&lan());
    assert_eq!(r.conditions.unifi_conflict, vec!["shadowed_rules".to_string()]);
    // The broad deny stays above Picket; the catch-all is UniFi's default, so only the monitor
    // network has a jump.
    let rules = g.chain(Family::V4, WAN);
    assert!(pos(&rules, "Block everything") < pos(&rules, "PICKET-MON"));
    assert!(!rules.iter().any(|r| r.contains("PICKET-FWD")), "{rules:#?}");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv4", "early")]);
}

#[test]
fn a_deny_dnat_new_connections_pass_is_no_shadowed_rules_conflict() {
    // `! --ctstate DNAT -j REJECT`: port-forwarded new connections pass it and reach Picket's jump,
    // so it doesn't shadow everything below (the same rule AC22 applied to accepts).
    let mut g = unifi("filter-negated-dnat-deny-above.rules");
    let r = g.apply(&lan());
    assert!(
        r.conditions.unifi_conflict.is_empty(),
        "{:?}",
        r.conditions.unifi_conflict
    );
    let rules = g.chain(Family::V4, WAN);
    assert!(pos(&rules, "Block all but port forwards") < pos(&rules, "PICKET-MON"));
    assert!(!rules.iter().any(|r| r.contains("PICKET-FWD")), "{rules:#?}");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv4", "allow")]);
}

#[test]
fn allow_all_above_block_all() {
    let mut g = unifi("filter-allow-all-above.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert_jumps_above(&rules, "[FIREWALL_POLICY-R-30000]");
    assert!(pos(&rules, "Allow All") < pos(&rules, "PICKET-FWD"));
    assert_eq!(findings(&r.conditions), Default::default());
}

#[test]
fn object_rules_below_block_all_are_shadowed() {
    let mut g = unifi("filter-objects-below-block-all.rules");
    g.b.put_set("GEN_BLK_FP_6741a2f0", SetType::HashNet, SetFamily::Inet, &[]);
    let r = g.apply(&lan());
    assert_eq!(r.conditions.unifi_conflict, vec!["shadowed_rules".to_string()]);
    assert_jumps_above(&g.chain(Family::V4, WAN), "[FIREWALL_POLICY-R-30000]");
    // The deny below the Block All is re-checked before PICKET-FWD can accept: a grant never
    // skips it. Only the enforce network gets the guard.
    let fwd = g.chain(Family::V4, "PICKET-FWD");
    assert_eq!(
        fwd[0],
        "-i br0 -m set --match-set GEN_BLK_FP_6741a2f0 src -j RETURN"
    );
    assert_eq!(fwd[1..], chain_rules(Family::V4, "PICKET-FWD", &lan_pairs())[..]);
}

#[test]
fn policy_landing_between_jump_and_catch_all_moves_the_jump() {
    // At start-up the surviving jump is above a policy UniFi added below it.
    let mut g = unifi("filter-policy-between-jump.rules");
    g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert_jumps_above(&rules, "[FIREWALL_POLICY-R-30000]");
    assert!(pos(&rules, "Block guest gaming") < pos(&rules, "PICKET-FWD"));
    assert_eq!(rules.iter().filter(|r| r.contains("PICKET-FWD")).count(), 1);
    let _ = g.take_events();

    // Later UniFi inserts another policy between the jumps and the Block All: an ACCEPT that
    // Picket's accepts would otherwise skip. The re-assert moves the jumps and reports it.
    let mut t = g.b.table(Family::V4, TableName::Filter);
    let c = t.chains.iter_mut().find(|c| c.name == WAN).unwrap();
    let at = c
        .rules
        .iter()
        .position(|(r, _)| r.contains("[FIREWALL_POLICY-R-30000]"))
        .unwrap();
    c.rules.insert(
        at,
        (
            "-p tcp -m tcp --dport 443 -m comment --comment \"FIREWALL_POLICY 10003 Allow HTTPS\" -j ACCEPT"
                .into(),
            0,
        ),
    );
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    g.b.advance(std::time::Duration::from_secs(2));
    let rep = g.e.pass(Mode::Reassert);
    let rules = g.chain(Family::V4, WAN);
    assert_jumps_above(&rules, "[FIREWALL_POLICY-R-30000]");
    assert!(pos(&rules, "Allow HTTPS") < pos(&rules, "PICKET-FWD"));
    assert!(
        rep.repaired.contains(&"moved4:br0".to_string()),
        "{:?}",
        rep.repaired
    );
    let ev = g.take_events().repaired.expect("rules_repaired");
    assert!(ev.missing.contains(&"moved4:br10".to_string()));
    assert!(ev.since_verified_ms >= 2000);
}

#[test]
fn unknown_layout_gets_no_jump() {
    let mut g = unifi("filter-unknown-layout.rules");
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    let t = g.b.table(Family::V4, TableName::Filter);
    assert!(
        t.chains
            .iter()
            .filter(|c| !c.name.starts_with("PICKET"))
            .flat_map(|c| &c.rules)
            .all(|(r, _)| !r.contains("PICKET"))
    );
    assert!(!r.rules_ok);
}

#[test]
fn zone_dispatch_without_an_interface_match_is_an_unknown_layout() {
    // A dispatch on a source set, with no `-i`, sends some of every interface's traffic to the
    // External zone's chain before br0's and br10's own jumps: neither has a place.
    let mut g = env(
        "filter-dispatch-without-interface.rules",
        "filter6-block-all-reject.rules",
    );
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET")));
    assert!(!r.rules_ok);
    // IPv6 has the usual layout and keeps its jumps.
    assert_jumps_above(&g.chain(Family::V6, WAN), "[FIREWALL_POLICY-R-30000]");
}

#[test]
fn a_zone_chain_rule_that_can_take_external_traffic_elsewhere_is_an_unknown_layout() {
    // edge-unifi.md §4 "Unrecognised layout": above the zone→External dispatch, br0's zone chain
    // sends one host's traffic, external destinations included, to another chain, which then
    // decides it without ever reaching Picket's jump.
    let mut g = env(
        "filter-zone-chain-diverts.rules",
        "filter6-block-all-reject.rules",
    );
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET")));
    assert!(!r.rules_ok);
    assert_jumps_above(&g.chain(Family::V6, WAN), "[FIREWALL_POLICY-R-30000]");
}

/// Picket placed no jump anywhere in `f`'s filter table for these families.
fn no_jumps(g: &Env, f: Family) -> bool {
    let t = g.b.table(f, TableName::Filter);
    t.chains
        .iter()
        .filter(|c| !c.name.starts_with("PICKET"))
        .flat_map(|c| &c.rules)
        .all(|(r, _)| !r.contains("PICKET"))
}

#[test]
fn a_return_above_the_zone_dispatch_is_an_unknown_layout() {
    // edge-unifi.md §4 "Unrecognised layout", fail closed: a plain RETURN at the top of
    // UBIOS_FORWARD_IN_USER sends every interface's packets back before their zone dispatch, so
    // they would never reach Picket's jump.
    let mut g = env(
        "filter-return-above-dispatch.rules",
        "filter6-block-all-reject.rules",
    );
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    assert!(no_jumps(&g, Family::V4));
    assert!(!r.rules_ok);
    assert_jumps_above(&g.chain(Family::V6, WAN), "[FIREWALL_POLICY-R-30000]");
}

#[test]
fn an_accept_above_one_interfaces_dispatch_makes_only_its_layout_unknown() {
    // An ACCEPT for br10 above its dispatch lets br10's new connections out past Picket; br0's
    // traffic never matches it. A RELATED,ESTABLISHED accept above both is harmless: only new
    // connections are checked (edge-firewall.md §2).
    let mut g = env(
        "filter-accept-above-dispatch.rules",
        "filter6-block-all-reject.rules",
    );
    let r = g.apply(&lan());
    assert_eq!(r.conditions.fw_layout_unknown, vec!["br10".to_string()]);
    let rules = g.chain(Family::V4, WAN);
    assert!(
        rules.iter().any(|x| x.contains("-i br0 -j PICKET-FWD")),
        "{rules:#?}"
    );
    assert!(!rules.iter().any(|x| x.contains("br10")), "{rules:#?}");
    assert!(!r.rules_ok);
}

#[test]
fn a_dnat_or_snat_state_accept_above_the_dispatch_can_take_new_connections() {
    // `--ctstate DNAT` (or SNAT) is a virtual state a NEW connection can also be in, so an ACCEPT
    // on it above the dispatch lets new connections out past Picket for every interface; only
    // INVALID, ESTABLISHED, RELATED and UNTRACKED leave NEW out (edge-unifi.md §4).
    let mut g = env(
        "filter-dnat-accept-above-dispatch.rules",
        "filter6-block-all-reject.rules",
    );
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    assert!(no_jumps(&g, Family::V4));
    assert!(!r.rules_ok);
}

#[test]
fn an_accept_or_return_above_the_zone_external_dispatch_is_an_unknown_layout() {
    // The second stage: in the zone chain, above the jump to the zone→External chain, an ACCEPT
    // for one host or a plain RETURN takes external traffic past Picket's jump.
    for f in [
        "filter-zone-accept-above-external.rules",
        "filter-zone-return-above-external.rules",
    ] {
        let mut g = env(f, "filter6-block-all-reject.rules");
        let r = g.apply(&lan());
        assert_eq!(
            r.conditions.fw_layout_unknown,
            vec!["br0".to_string(), "br10".to_string()],
            "{f}"
        );
        assert!(no_jumps(&g, Family::V4), "{f}");
        assert!(!r.rules_ok, "{f}");
        assert_jumps_above(&g.chain(Family::V6, WAN), "[FIREWALL_POLICY-R-30000]");
    }
}

#[test]
fn allow_policy_below_the_block_all_leaves_it_above_picket() {
    // The Block All is no longer the last policy: like an earlier broad deny it stays above
    // Picket (edge-unifi.md §4 "Earlier policies stay above Picket, broad denies included"; a
    // UniFi block is never overridden), the catch-all is UniFi's default, and both findings are
    // reported: `fw_catch_all: allow` (no Block All last) and `shadowed_rules` (the Allow below
    // never runs, and the deny above the jump leaves Picket nothing to accept).
    let mut g = unifi("filter-allow-below-block-all.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert_only_monitor_above(&rules, "UBIOS default Internal-External allow");
    assert!(pos(&rules, "30000 Block All\" -j REJECT") < pos(&rules, "PICKET-MON"));
    assert!(pos(&rules, "Allow HTTPS") < pos(&rules, "PICKET-MON"));
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv4", "allow")]);
    assert_eq!(r.conditions.unifi_conflict, vec!["shadowed_rules".to_string()]);
    assert!(r.conditions.fw_layout_unknown.is_empty());
    assert!(r.rules_ok);
}

/// With policies below it, a Block All is reported as `early` only when it is sure to refuse all the
/// network's traffic. Else the network counts as one without a block, as before.
#[test]
fn only_a_sure_block_all_above_other_policies_is_early() {
    let block = "-A UBIOS_LAN_WAN_USER -m comment --comment 00000001095216670480 -j REJECT --reject-with icmp-port-unreachable";
    let base = fx("ucgf-6.0.19/filter-allow-below-block-all-silent.rules");
    assert!(base.contains(block));
    let silent = || {
        ucgf(
            "filter-allow-below-block-all-silent.rules",
            "filter6-allow-below-block-all-silent.rules",
        )
    };
    let above = |rule: &str| format!("-A UBIOS_LAN_WAN_USER {rule}\n{block}");
    let long = format!("-m comment --comment \"{}\" -j ACCEPT", "x".repeat(20_000));
    for (rules, expected) in [
        (block.to_owned(), "early"),
        (
            block.replace("REJECT --reject-with icmp-port-unreachable", "DROP"),
            "early",
        ),
        // Nothing passes at these, or not from this network.
        (
            above("-p tcp --dport 25 -m comment --comment 00000001095216670479 -j DROP"),
            "early",
        ),
        (
            above("-i br99 -m comment --comment 00000001095216670479 -j ACCEPT"),
            "early",
        ),
        // An Allow above the block, or a rule that may let traffic pass or can't be read.
        (
            above("-m comment --comment 00000001095216670479 -j ACCEPT"),
            "allow",
        ),
        (
            above("-p tcp --dport 443 -m comment --comment 00000001095216670479 -j ACCEPT"),
            "allow",
        ),
        (above("-j RETURN"), "allow"),
        (above("-j UBIOS_LAN_LAN_USER"), "allow"),
        // A block that isn't complete, or no policy of UniFi's.
        (
            block.replace("-m comment", "-m conntrack --ctstate NEW -m comment"),
            "allow",
        ),
        (block.replace("00000001095216670480", "quarantine"), "allow"),
        (block.replace("-m comment", "-p tcp -m comment"), "allow"),
    ] {
        let mut g = silent();
        g.b.set_table(Family::V4, TableName::Filter, &base.replace(block, &rules));
        let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
        let v4: Vec<_> = r
            .conditions
            .fw_catch_all
            .iter()
            .filter(|f| f.family == "ipv4")
            .cloned()
            .collect();
        assert_eq!(v4, [found("br0", "ipv4", expected)], "{rules}");
        assert!(no_jumps(&g, Family::V4), "Enforce opens nothing: {rules}");
    }
    let mut g = silent();
    let mut t = g.b.table(Family::V4, TableName::Filter);
    let c = t.chains.iter_mut().find(|c| c.name == WAN).unwrap();
    c.rules.insert(0, (long, 0));
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    // Such a rule leaves no place at all.
    assert!(!r.conditions.fw_catch_all.iter().any(|f| f.family == "ipv4"));
    assert_eq!(r.conditions.fw_layout_unknown, ["br0"]);
}

#[test]
fn chain_ending_in_return_is_not_an_allow_catch_all() {
    let mut g = unifi("filter-ends-in-return.rules");
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    assert!(r.conditions.fw_catch_all.is_empty());
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET")));
}

#[test]
fn mode_change_replaces_the_jump_and_off_removes_it() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    g.apply(&req(&[("br0", FwMode::Monitor), ("br10", FwMode::Off)]));
    let rules = g.chain(Family::V4, WAN);
    assert!(rules.iter().any(|r| r == "-i br0 -j PICKET-MON"));
    assert!(
        !rules
            .iter()
            .any(|r| r.contains("PICKET-FWD") || r.contains("br10"))
    );
    assert_eq!(
        pos(&rules, "-i br0 -j PICKET-MON") + 1,
        pos(&rules, "[FIREWALL_POLICY-R-30000]")
    );
    // No interfaces at all: no jumps; chains and sets stay.
    let r = g.apply(&req(&[]));
    assert!(!g.chain(Family::V4, WAN).iter().any(|r| r.contains("PICKET")));
    assert!(!g.chain(Family::V4, "PICKET-FWD").is_empty());
    assert!(r.rules_ok);
}

#[test]
fn dnsfilter_chain_is_a_conflict() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-dnsfilter.rules"));
    let r = g.apply(&lan());
    assert_eq!(r.conditions.unifi_conflict, vec!["dnsfilter".to_string()]);
}

#[test]
fn over_long_rule_does_not_shift_the_jump() {
    let mut g = unifi("filter-block-all-reject.rules");
    // UniFi writes a policy whose line is over 16 KiB (a huge comment): unparsed, but it keeps its
    // position, so the jumps still land directly above the Block All's NFLOG rule.
    let mut t = g.b.table(Family::V4, TableName::Filter);
    let c = t.chains.iter_mut().find(|c| c.name == WAN).unwrap();
    let long = format!(
        "-m comment --comment \"FIREWALL_POLICY 9999 {}\" -p tcp -m tcp --dport 22 -j ACCEPT",
        "x".repeat(20_000)
    );
    c.rules.insert(0, (long, 0));
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    let r = g.apply(&lan());
    assert!(r.rules_ok, "{r:?}");
    let rules = g.chain(Family::V4, WAN);
    assert_jumps_above(&rules, "[FIREWALL_POLICY-R-30000]");
    assert!(rules[0].len() > 16 * 1024, "the long rule is untouched and first");
    let n = g.restores();
    g.e.pass(Mode::Reassert);
    assert_eq!(g.restores(), n, "stable");
}

#[test]
fn ambiguous_zone_dispatch_is_an_unknown_layout() {
    // Some of br0's traffic is sent to the Hotspot zone: not all of it reaches the chain the jump
    // would go in, so there is no place for it. br10 is unaffected.
    let mut g = ids("filter-default-allow.rules");
    let mut t = g.b.table(Family::V4, TableName::Filter);
    t.chains
        .iter_mut()
        .find(|c| c.name == "UBIOS_FORWARD_IN_USER")
        .unwrap()
        .rules
        .insert(0, ("-i br0 -s 192.0.2.128/25 -j UBIOS_HOTSPOT_IN_USER".into(), 0));
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    let r = g.apply(&lan());
    assert_eq!(r.conditions.fw_layout_unknown, vec!["br0".to_string()]);
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET-FWD")));
    assert!(
        g.chain(Family::V4, WAN)
            .iter()
            .any(|x| x == "-i br10 -j PICKET-MON")
    );
    // A zone chain that sends some of its traffic to a second zone→External chain.
    // Give br10 a routed IPv6 prefix so IPv6 layout findings apply to both interfaces in the zone.
    let mut g = ids("filter-default-allow.rules");
    g.b.st().addrs.push(picket_edge_helper::iptables::nat::IfAddr {
        ifname: "br10".into(),
        addr: "2001:db8:10::1".parse().expect("valid v6 addr"),
        prefix: 64,
        stacked: false,
    });
    let mut t = g.b.table(Family::V6, TableName::Filter);
    t.chains
        .iter_mut()
        .find(|c| c.name == "UBIOS_LAN_IN_USER")
        .unwrap()
        .rules
        .insert(
            0,
            (
                "-m set ! --match-set UBIOS_local_zoned_subnets dst -m set --match-set UBIOS_GRP_kids src -j UBIOS_HOTSPOT_WAN_USER".into(),
                0,
            ),
        );
    g.b.st().tables.insert((Family::V6, TableName::Filter), t);
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    assert!(!g.chain(Family::V6, WAN).iter().any(|x| x.contains("PICKET")));
}

#[test]
fn jumps_go_above_only_the_catch_alls_own_log_rule() {
    // Another policy's log rule directly above the Block All's NFLOG rule keeps logging what it
    // logged before: Picket's jumps go between the two.
    let mut g = unifi("filter-block-all-reject.rules");
    let mut t = g.b.table(Family::V4, TableName::Filter);
    let c = t.chains.iter_mut().find(|c| c.name == WAN).unwrap();
    let at = c
        .rules
        .iter()
        .position(|(r, _)| r.contains("[FIREWALL_POLICY-R-30000]"))
        .unwrap();
    c.rules.insert(
        at,
        (
            "-p tcp -m tcp --dport 22 -m comment --comment \"FIREWALL_POLICY 10002 Log SSH\" -j NFLOG --nflog-prefix \"[FIREWALL_POLICY-A-10002]\" --nflog-group 1".into(),
            0,
        ),
    );
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    let r = g.apply(&lan());
    assert!(r.rules_ok, "{r:?}");
    let rules = g.chain(Family::V4, WAN);
    assert_jumps_above(&rules, "[FIREWALL_POLICY-R-30000]");
    assert!(pos(&rules, "Log SSH") < pos(&rules, "PICKET-FWD"));
}

// ---- the second rendering (fixtures/unifi/id-tags) ---------------------------------------------

#[test]
fn ids_block_all_reject() {
    let mut g = ids("filter-block-all-reject.rules");
    let r = g.apply(&req(&[
        ("br0", FwMode::Enforce),
        ("br10", FwMode::Monitor),
        ("br20", FwMode::Off),
    ]));
    assert_eq!(findings(&r.conditions), Default::default());
    assert!(r.rules_ok, "{r:?}");
    for f in [Family::V4, Family::V6] {
        let rules = g.chain(f, WAN);
        // The tag is only in the comments; the NFLOG prefix names the zone pair.
        assert_jumps_above(&rules, "[LAN_WAN-R-30000]");
        assert!(pos(&rules, "[LAN_WAN-D-2]") < pos(&rules, "PICKET-FWD"));
        assert!(!rules.iter().any(|x| x.contains("br20")));
        assert!(
            !g.chain(f, "UBIOS_HOTSPOT_WAN_USER")
                .iter()
                .any(|x| x.contains("PICKET"))
        );
    }
    let n = g.restores();
    g.e.pass(Mode::Reassert);
    assert_eq!(g.restores(), n);
}

#[test]
fn ids_default_allow_and_the_hotspot_zone() {
    let mut g = ids("filter-default-allow.rules");
    let r = g.apply(&req(&[
        ("br0", FwMode::Enforce),
        ("br10", FwMode::Monitor),
        ("br20", FwMode::Enforce),
    ]));
    assert_eq!(
        r.conditions.fw_catch_all,
        vec![
            found("br0", "ipv4", "allow"),
            found("br20", "ipv4", "allow"),
            found("br0", "ipv6", "allow"),
        ]
    );
    assert_only_monitor_above(&g.chain(Family::V4, WAN), "UBIOS_DEFAULT_LAN_WAN");
    // The Guest zone has its own zone→External chain.
    g.apply(&req(&[("br20", FwMode::Monitor)]));
    let hs = g.chain(Family::V4, "UBIOS_HOTSPOT_WAN_USER");
    assert_eq!(hs[hs.len() - 2], "-i br20 -j PICKET-MON", "{hs:#?}");
    // The WAN zone has no zone→External chain, and an interface UniFi doesn't know has no zone.
    let r = g.apply(&req(&[("eth4", FwMode::Monitor), ("br99", FwMode::Monitor)]));
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br99".to_string(), "eth4".to_string()]
    );
}

/// A guest zone's internet chain: UniFi's jump to its portal follows the administrator's policies.
/// Enforce holds back there and says why in words of its own, whatever the block is: advice to add
/// or change one would only cut the guests off. Monitor accepts nothing and works.
#[test]
fn ids_the_guest_portal_holds_enforce_back() {
    let rules = fx("id-tags/filter-guest-portal.rules");
    let reject = "-j REJECT --reject-with icmp-port-unreachable\n-A UBIOS_HOTSPOT_WAN_USER -j";
    assert!(rules.contains(reject));
    let silent = rules.replace(reject, "-j DROP\n-A UBIOS_HOTSPOT_WAN_USER -j");
    let none: String = rules
        .lines()
        .filter(|l| !l.contains("6731c0de00000000000000fd"))
        .map(|l| format!("{l}\n"))
        .collect();
    let block = "00fd -j REJECT";
    let new_only = "00fd -m conntrack --ctstate NEW -j REJECT";
    assert!(rules.contains(block));
    let partial = rules.replace(block, new_only);
    for (block, text) in [
        ("Reject", rules),
        ("Block", silent),
        ("partial", partial),
        ("none", none),
    ] {
        let mut g = ids("filter-guest-portal.rules");
        for f in [Family::V4, Family::V6] {
            g.b.set_table(f, TableName::Filter, &text);
        }
        let r = g.apply(&req(&[("br20", FwMode::Enforce)]));
        assert_eq!(r.conditions.fw_networks.len(), 2);
        for n in &r.conditions.fw_networks {
            assert_eq!(n.state, "unavailable", "{block}");
            assert_eq!(
                n.reason.as_deref(),
                Some("UniFi's guest portal decides after its firewall policies, so Enforce can't work here"),
                "{block}"
            );
        }
        assert_eq!(
            r.conditions.fw_layout_unknown,
            vec!["br20".to_string()],
            "{block}"
        );
        assert!(r.conditions.fw_catch_all.is_empty(), "{block}: {r:?}");
        let hotspot = |g: &Env| g.chain(Family::V4, "UBIOS_HOTSPOT_WAN_USER");
        assert!(!hotspot(&g).iter().any(|x| x.contains("PICKET-FWD")), "{block}");

        // A block for some connection states has no place for Monitor on any network.
        let r = g.apply(&req(&[("br20", FwMode::Monitor)]));
        let placed = hotspot(&g).iter().any(|x| x.contains("PICKET-MON"));
        assert_eq!(placed, block != "partial", "{block}");
        assert_eq!(
            r.conditions.fw_layout_unknown.is_empty(),
            placed,
            "{block}: {r:?}"
        );
    }
}

#[test]
fn ids_block_all_drop() {
    let mut g = ids("filter-block-all-drop.rules");
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert_eq!(r.conditions.fw_catch_all, found_both("br0", "drop"));
    let rules = g.chain(Family::V4, WAN);
    assert_eq!(
        pos(&rules, "-i br0 -j PICKET-FWD") + 1,
        pos(&rules, "[LAN_WAN-D-30000]")
    );
}

#[test]
fn ids_state_limited_block_all() {
    let mut g = ids("filter-block-all-state-limited.rules");
    let r = g.apply(&lan());
    assert_eq!(r.conditions.fw_catch_all, found_both("br0", "partial"));
    assert_eq!(r.conditions.fw_layout_unknown, vec!["br10".to_string()]);
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET")));
}

#[test]
fn ids_shadowed_rules_and_allow_all() {
    for f in [
        "filter-earlier-broad-deny.rules",
        "filter-object-rules-below-block-all.rules",
    ] {
        let mut g = ids(f);
        g.b.put_set(
            "GEN_BLK_FP_6731c0de0000000000000010",
            SetType::HashNet,
            SetFamily::Inet,
            &[],
        );
        let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
        assert_eq!(
            r.conditions.unifi_conflict,
            vec!["shadowed_rules".to_string()],
            "{f}"
        );
        assert!(r.conditions.fw_catch_all.is_empty(), "{f}");
        let rules = g.chain(Family::V4, WAN);
        assert_eq!(
            pos(&rules, "-i br0 -j PICKET-FWD") + 1,
            pos(&rules, "[LAN_WAN-R-30000]"),
            "{f}"
        );
    }
    let mut g = ids("filter-allow-all-above-block-all.rules");
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert_eq!(findings(&r.conditions), Default::default());
    let rules = g.chain(Family::V4, WAN);
    assert!(pos(&rules, "6731c0de00000000000000fe") < pos(&rules, "PICKET-FWD"));
}

#[test]
fn ids_policy_between_jump_and_catch_all() {
    let mut g = ids("filter-policy-between-jump-and-catch-all.rules");
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    let rules = g.chain(Family::V4, WAN);
    let smtp = pos(&rules, "--dport 25");
    assert_eq!(rules[smtp + 1], "-i br0 -j PICKET-FWD", "{rules:#?}");
    assert!(rules[smtp + 2].contains("NFLOG"));
    assert_eq!(rules.iter().filter(|x| x.contains("PICKET-FWD")).count(), 1);
}

#[test]
fn ids_unknown_layout() {
    let mut g = ids("filter-unknown-layout.rules");
    let r = g.apply(&lan());
    assert_eq!(
        r.conditions.fw_layout_unknown,
        vec!["br0".to_string(), "br10".to_string()]
    );
    let t = g.b.table(Family::V4, TableName::Filter);
    assert!(
        t.chains
            .iter()
            .filter(|c| !c.name.starts_with("PICKET"))
            .flat_map(|c| &c.rules)
            .all(|(r, _)| !r.contains("PICKET"))
    );
}

fn ids_redirect(nat4: &str, interfaces: &[&str], port: u16) -> Vec<String> {
    let mut g = ids("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx(&format!("id-tags/{nat4}")));
    let r = ApplyRequest {
        redirect: vec![RedirectCheck {
            interfaces: interfaces.iter().map(|s| s.to_string()).collect(),
            port,
            ..Default::default()
        }],
        ..req(&[("br0", FwMode::Enforce)])
    };
    g.apply(&r).conditions.redirect_missing
}

#[test]
fn ids_redirect_check() {
    const PRESENT: &str = "nat-redirect-present.rules";
    assert!(ids_redirect(PRESENT, &["br0", "br10"], 5335).is_empty());
    // Only br0's UDP rule is left.
    assert_eq!(
        ids_redirect("nat-redirect-missing.rules", &["br0"], 5335),
        vec!["ipv4"]
    );
    // br0 to dnsmasq's port on the gateway; br10 to another host at the listener's port.
    for i in ["br0", "br10"] {
        assert_eq!(
            ids_redirect("nat-redirect-elsewhere.rules", &[i], 5335),
            vec!["ipv4"],
            "{i}"
        );
    }
    // A listener on another port: the rule doesn't target it.
    assert_eq!(ids_redirect(PRESENT, &["br0"], 5353), vec!["ipv4"]);
}

// ---- UCG-Fiber 6.0.19 fixtures reconstructed from issue #254 (fixtures/unifi/ucgf-6.0.19) -------

#[test]
fn ucgf_6019_block_all_reject_all_three_logging_modes() {
    let both_zones = req(&[("br0", FwMode::Enforce), ("br99", FwMode::Enforce)]);

    // Mode 1: logging=true, report_flow=true (2 commentless NFLOG rules above numeric REJECT;
    // IPv4 + IPv6 with nested UBIOS_FORWARD_USER_HOOK -> UBIOS_FORWARD_IN_USER and PICKET-DNS6),
    // plus list:set UBIOS_local_zoned_subnets loaded from ucgf-6.0.19/ipset-save.txt.
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    load_ipset_save(&g.b, &fx("ucgf-6.0.19/ipset-save.txt"));
    let mut with_dns6 = both_zones.clone();
    with_dns6.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into(), "br99".into()],
        port: 5335,
        ..Default::default()
    }];
    g.b.set_table(
        Family::V4,
        TableName::Nat,
        &fx("ucgf-6.0.19/nat-redirect-present.rules"),
    );
    let r = g.apply(&with_dns6);
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(findings(&r.conditions), Default::default());
    // The edge sees by its chain when a redirected network moves to another zone.
    let zone = |iface: &str| r.conditions.zone_chains.get(iface).map(String::as_str);
    assert_eq!(
        (zone("br0"), zone("br99")),
        (Some("UBIOS_LAN_IN_USER"), Some("UBIOS_DMZ_IN_USER"))
    );
    // Verify UBIOS_local_zoned_subnets (list:set) resolves both IPv4 and IPv6 local CIDRs.
    let local = &r.conditions.local_dst;
    assert_eq!(local.len(), 4, "{local:#?}");
    for iface in ["br0", "br99"] {
        let v4 = local
            .iter()
            .find(|l| l.interface == iface && l.family == "ipv4")
            .unwrap();
        assert_eq!(v4.set, "UBIOS_local_zoned_subnets");
        assert_eq!(v4.unavailable, None);
        assert_eq!(v4.nets, vec!["192.0.2.0/24", "198.51.100.0/24"]);
        let v6 = local
            .iter()
            .find(|l| l.interface == iface && l.family == "ipv6")
            .unwrap();
        assert_eq!(v6.set, "UBIOS_local_zoned_subnets");
        assert_eq!(v6.unavailable, None);
        assert_eq!(v6.nets, vec!["2001:db8:1::/64", "2001:db8:99::/64"]);
    }
    for f in [Family::V4, Family::V6] {
        let lan = g.chain(f, "UBIOS_LAN_WAN_USER");
        assert_eq!(
            pos(&lan, "-i br0 -j PICKET-FWD") + 1,
            pos(&lan, "[LAN_WAN-R-10000]"),
            "{f:?}: jump must sit above both commentless NFLOG rules: {lan:#?}"
        );
        let dmz = g.chain(f, "UBIOS_DMZ_WAN_USER");
        assert_eq!(
            pos(&dmz, "-i br99 -j PICKET-FWD") + 1,
            pos(&dmz, "[DMZ_WAN-R-10000]"),
            "{f:?}: {dmz:#?}"
        );
    }
    // IPv6 DNS reject still lands at the top of UBIOS_FORWARD_USER_HOOK above the nested jump to
    // UBIOS_FORWARD_IN_USER.
    let fwd_hook6 = g.chain(Family::V6, "UBIOS_FORWARD_USER_HOOK");
    assert!(pos(&fwd_hook6, "PICKET-DNS6") < pos(&fwd_hook6, "UBIOS_FORWARD_IN_USER"));
    let n = g.restores();
    g.e.pass(Mode::Reassert);
    assert_eq!(g.restores(), n, "idempotent");

    // Mode 2: logging=false, report_flow=true (1 commentless FIREWALL_POLICY;REJECT NFLOG).
    let mut g = ucgf(
        "filter-block-all-reject-flow-only.rules",
        "filter6-block-all-reject-flow-only.rules",
    );
    let r = g.apply(&both_zones);
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(findings(&r.conditions), Default::default());
    for f in [Family::V4, Family::V6] {
        let lan = g.chain(f, "UBIOS_LAN_WAN_USER");
        assert_eq!(
            pos(&lan, "-i br0 -j PICKET-FWD") + 1,
            pos(&lan, ";FIREWALL_POLICY;REJECT"),
            "{f:?}: {lan:#?}"
        );
        let dmz = g.chain(f, "UBIOS_DMZ_WAN_USER");
        assert_eq!(
            pos(&dmz, "-i br99 -j PICKET-FWD") + 1,
            pos(&dmz, ";FIREWALL_POLICY;REJECT"),
            "{f:?}: {dmz:#?}"
        );
    }

    // Mode 3: logging=false, report_flow=false (no NFLOG, no FIREWALL_POLICY tag anywhere).
    let mut g = ucgf(
        "filter-block-all-reject-silent.rules",
        "filter6-block-all-reject-silent.rules",
    );
    let r = g.apply(&both_zones);
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(findings(&r.conditions), Default::default());
    for f in [Family::V4, Family::V6] {
        let lan = g.chain(f, "UBIOS_LAN_WAN_USER");
        assert_eq!(
            pos(&lan, "-i br0 -j PICKET-FWD") + 1,
            pos(&lan, "-j REJECT"),
            "{f:?}: {lan:#?}"
        );
        let dmz = g.chain(f, "UBIOS_DMZ_WAN_USER");
        assert_eq!(
            pos(&dmz, "-i br99 -j PICKET-FWD") + 1,
            pos(&dmz, "-j REJECT"),
            "{f:?}: {dmz:#?}"
        );
    }
}

#[test]
fn ucgf_6019_default_allow_silent_drop_and_allow_below_block_all() {
    // Default Allow All (IPv4 + IPv6): predefined INVALID DROP isn't treated as Partial, and
    // jumps sit above the commentless PREDEF_FW_RULE NFLOG rule.
    let mut g = ucgf("filter-default-allow.rules", "filter6-default-allow.rules");
    let r = g.apply(&req(&[("br0", FwMode::Enforce), ("br99", FwMode::Enforce)]));
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(
        r.conditions.fw_catch_all,
        vec![
            found("br0", "ipv4", "allow"),
            found("br99", "ipv4", "allow"),
            found("br0", "ipv6", "allow"),
            found("br99", "ipv6", "allow"),
        ]
    );
    assert!(r.conditions.fw_layout_unknown.is_empty());
    assert!(r.conditions.unifi_conflict.is_empty());
    for f in [Family::V4, Family::V6] {
        for chain in ["UBIOS_LAN_WAN_USER", "UBIOS_DMZ_WAN_USER"] {
            let rules = g.chain(f, chain);
            assert!(!rules.iter().any(|r| r.contains("PICKET")), "{rules:#?}");
        }
    }
    // Monitor counts what would miss, directly above the default and its NFLOG rule.
    g.apply(&req(&[("br0", FwMode::Monitor), ("br99", FwMode::Monitor)]));
    for f in [Family::V4, Family::V6] {
        for (iface, chain) in [("br0", "UBIOS_LAN_WAN_USER"), ("br99", "UBIOS_DMZ_WAN_USER")] {
            let rules = g.chain(f, chain);
            assert_eq!(
                pos(&rules, &format!("-i {iface} -j PICKET-MON")) + 1,
                pos(&rules, ";PREDEF_FW_RULE;ACCEPT"),
                "{f:?} {chain}: {rules:#?}"
            );
            assert!(pos(&rules, "--ctstate INVALID") < pos(&rules, "PICKET-MON"));
        }
    }

    // Silent Block All (Drop) (IPv4 + IPv6): placed directly above DROP, reports fw_catch_all: drop.
    let mut g = ucgf(
        "filter-block-all-drop-silent.rules",
        "filter6-block-all-drop-silent.rules",
    );
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(r.conditions.fw_catch_all, found_both("br0", "drop"));
    assert!(r.conditions.unifi_conflict.is_empty());
    for f in [Family::V4, Family::V6] {
        let rules = g.chain(f, "UBIOS_LAN_WAN_USER");
        assert_eq!(
            pos(&rules, "-i br0 -j PICKET-FWD") + 1,
            pos(&rules, "00000001095216670481 -j DROP"),
            "{f:?}: {rules:#?}"
        );
    }

    // Silent Allow below Block All (IPv4 + IPv6): Block All is never overridden; jump goes above
    // predefined default with fw_catch_all: early and shadowed_rules.
    let mut g = ucgf(
        "filter-allow-below-block-all-silent.rules",
        "filter6-allow-below-block-all-silent.rules",
    );
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(r.conditions.fw_catch_all, found_both("br0", "early"));
    assert_eq!(r.conditions.unifi_conflict, vec!["shadowed_rules".to_string()]);
    for f in [Family::V4, Family::V6] {
        let rules = g.chain(f, "UBIOS_LAN_WAN_USER");
        assert!(
            !rules.iter().any(|r| r.contains("PICKET")),
            "Enforce must not install PICKET jumps on silent Allow below Block All ({f:?}): {rules:#?}"
        );
    }
    let r = g.apply(&req(&[("br0", FwMode::Monitor)]));
    assert!(r.rules_ok, "{r:?}");
    for f in [Family::V4, Family::V6] {
        let rules = g.chain(f, "UBIOS_LAN_WAN_USER");
        assert!(
            pos(&rules, "-j REJECT") < pos(&rules, "PICKET-MON"),
            "{f:?}: {rules:#?}"
        );
        assert!(
            pos(&rules, "--dport 443") < pos(&rules, "PICKET-MON"),
            "{f:?}: {rules:#?}"
        );
        assert_eq!(
            pos(&rules, "-i br0 -j PICKET-MON") + 1,
            pos(&rules, ";PREDEF_FW_RULE;ACCEPT"),
            "{f:?}: {rules:#?}"
        );
    }
}

#[test]
fn ucgf_6019_nat_prerouting_order_and_dnsfilter() {
    // Real UCG-Fiber *nat order: UBIOS_PREROUTING_USER_HOOK before UBIOS_WF_PRE_JUMP, with empty
    // :DNSFILTER and :UBIOS_DNSFILTER_JUMP left after disabling Content Filtering.
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    g.b.set_table(
        Family::V4,
        TableName::Nat,
        &fx("ucgf-6.0.19/nat-redirect-present.rules"),
    );
    let r = ApplyRequest {
        redirect: vec![RedirectCheck {
            interfaces: vec!["br0".into(), "br99".into()],
            port: 5335,
            ..Default::default()
        }],
        ..req(&[("br0", FwMode::Enforce), ("br99", FwMode::Enforce)])
    };
    let resp = g.apply(&r);
    assert!(resp.rules_ok, "{resp:?}");
    assert!(resp.conditions.redirect_missing.is_empty(), "{resp:?}");
    assert!(resp.conditions.unifi_conflict.is_empty(), "{resp:?}");

    // Content Filtering / Ad Blocking active: UBIOS_DNSFILTER_JUMP precedes
    // UBIOS_PREROUTING_USER_HOOK, causing both dnsfilter conflict and missing redirect.
    g.b.set_table(
        Family::V4,
        TableName::Nat,
        &fx("ucgf-6.0.19/nat-dnsfilter-active.rules"),
    );
    g.b.set_table(
        Family::V6,
        TableName::Nat,
        &fx("ucgf-6.0.19/nat6-dnsfilter-active.rules"),
    );
    let resp = g.apply(&r);
    assert_eq!(resp.conditions.unifi_conflict, vec!["dnsfilter".to_string()]);
    // The IPv6 table still holds DNAT rules for port 53, which get past the reject.
    assert_eq!(
        resp.conditions.redirect_missing,
        vec!["ipv4".to_string(), "ipv6".to_string()]
    );
}

#[test]
fn ipv4_only_interface_omits_ipv6_catch_all_until_global_ipv6_present() {
    // IPv4 has Block All Reject, IPv6 has Default Allow: an interface with only IPv4 + IPv6
    // link-local addresses must not emit an IPv6 fw_catch_all finding.
    let mut g = ucgf(
        "filter-block-all-reject-silent.rules",
        "filter6-default-allow.rules",
    );
    // Keep only IPv4 and link-local IPv6 addresses on br0.
    g.b.st().addrs.retain(|a| {
        a.ifname != "br0"
            || a.addr.is_ipv4()
            || matches!(a.addr, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local())
    });
    let enforce_br0 = req(&[("br0", FwMode::Enforce)]);
    let r = g.apply(&enforce_br0);
    assert!(r.rules_ok, "{r:?}");
    assert!(
        r.conditions.fw_catch_all.is_empty(),
        "IPv4-only interface must not report ipv6 catch-all: {:?}",
        r.conditions.fw_catch_all
    );

    // Once br0 gains a global IPv6 prefix, the IPv6 catch-all finding is reported.
    g.b.st().addrs.push(picket_edge_helper::iptables::nat::IfAddr {
        ifname: "br0".into(),
        addr: "2001:db8:1::1".parse().expect("valid v6 addr"),
        prefix: 64,
        stacked: false,
    });
    g.b.advance(std::time::Duration::from_secs(1));
    let r = g.apply(&enforce_br0);
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "ipv6", "allow")]);
}

#[test]
fn ipv4_only_interface_omits_ipv6_layout_unknown_until_global_ipv6_present() {
    // IPv4 has a valid zone-based layout, IPv6 has no zone->External jump: an interface with only
    // IPv4 + IPv6 link-local addresses must not raise fw_layout_unknown solely for IPv6.
    let mut g = ucgf(
        "filter-block-all-reject-silent.rules",
        "filter6-default-allow.rules",
    );
    let legacy_v6 = "*filter\n\
:INPUT ACCEPT [0:0]\n\
:FORWARD ACCEPT [0:0]\n\
:OUTPUT ACCEPT [0:0]\n\
:UBIOS_FORWARD_IN_USER - [0:0]\n\
:UBIOS_LAN_IN_USER - [0:0]\n\
-A UBIOS_FORWARD_IN_USER -i br0 -j UBIOS_LAN_IN_USER\n\
-A UBIOS_LAN_IN_USER -j RETURN\n\
COMMIT\n";
    g.b.set_table(Family::V6, TableName::Filter, legacy_v6);
    g.b.st().addrs.retain(|a| {
        a.ifname != "br0"
            || a.addr.is_ipv4()
            || matches!(a.addr, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local())
    });
    let monitor_br0 = req(&[("br0", FwMode::Monitor)]);
    let r = g.apply(&monitor_br0);
    assert!(r.ok, "{r:?}");
    assert!(
        r.conditions.fw_layout_unknown.is_empty(),
        "IPv4-only interface must not report fw_layout_unknown for IPv6: {:?}",
        r.conditions.fw_layout_unknown
    );

    // Once br0 gains a global IPv6 prefix, the unknown IPv6 layout is reported.
    g.b.st().addrs.push(picket_edge_helper::iptables::nat::IfAddr {
        ifname: "br0".into(),
        addr: "2001:db8:1::1".parse().expect("valid v6 addr"),
        prefix: 64,
        stacked: false,
    });
    g.b.advance(std::time::Duration::from_secs(1));
    let r = g.apply(&monitor_br0);
    assert!(r.ok, "{r:?}");
    assert_eq!(r.conditions.fw_layout_unknown, vec!["br0".to_string()]);
}

#[test]
fn redirect_transitions_and_dns_bypass_flush_conntrack() {
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    let nat_empty = "*nat\n:PREROUTING ACCEPT [0:0]\n:UBIOS_PREROUTING_USER_HOOK - [0:0]\n-A PREROUTING -j UBIOS_PREROUTING_USER_HOOK\nCOMMIT\n";
    let nat_5335 = fx("ucgf-6.0.19/nat-redirect-present.rules");
    let nat_5336 = nat_5335.replace("5335", "5336");
    g.b.set_table(Family::V4, TableName::Nat, nat_empty);

    // 1. Apply redirect before UniFi installs DNAT: not covered yet -> no conntrack flush.
    let mut r5335 = req(&[("br0", FwMode::Enforce)]);
    r5335.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into()],
        port: 5335,
        ..Default::default()
    }];
    g.apply(&r5335);
    assert!(g.b.st().conntrack_flushes.is_empty());

    // 2. UniFi installs DNAT for port 5335 -> coverage flips false->true -> flush br0 IPv4 subnet.
    g.b.set_table(Family::V4, TableName::Nat, &nat_5335);
    g.e.pass(Mode::Reassert);
    let flushes = std::mem::take(&mut g.b.st().conntrack_flushes);
    assert_eq!(flushes.len(), 1, "{flushes:?}");
    assert_eq!(flushes[0].0, Family::V4);
    assert_eq!(flushes[0].1, vec!["192.0.2.0/24".parse().unwrap()]);

    // 3. Repeated pass with unchanged redirect does not flush again.
    g.e.pass(Mode::Reassert);
    assert!(g.b.st().conntrack_flushes.is_empty());

    // 4. Redirect moves to port 5336 -> flushes conntrack.
    g.b.set_table(Family::V4, TableName::Nat, &nat_5336);
    let mut r5336 = req(&[("br0", FwMode::Enforce)]);
    r5336.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into()],
        port: 5336,
        ..Default::default()
    }];
    g.apply(&r5336);
    let flushes = std::mem::take(&mut g.b.st().conntrack_flushes);
    assert_eq!(flushes.len(), 1, "{flushes:?}");
    assert_eq!(flushes[0].0, Family::V4);

    // 5. Toggling dns-bypass on and off flushes conntrack on each transition.
    g.e.dns_bypass(true);
    assert!(!std::mem::take(&mut g.b.st().conntrack_flushes).is_empty());
    g.e.dns_bypass(false);
    assert!(!std::mem::take(&mut g.b.st().conntrack_flushes).is_empty());

    // 6. Unbinding while DNAT is still present waits until UniFi removes the DNAT rule, then flushes.
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(
        g.b.st().conntrack_flushes.is_empty(),
        "must not flush before DNAT rule is removed"
    );
    g.b.set_table(Family::V4, TableName::Nat, nat_empty);
    g.e.pass(Mode::Reassert);
    let flushes = std::mem::take(&mut g.b.st().conntrack_flushes);
    assert_eq!(flushes.len(), 1, "{flushes:?}");
    assert_eq!(flushes[0].0, Family::V4);
    assert_eq!(flushes[0].1, vec!["192.0.2.0/24".parse().unwrap()]);
}

/// Its clients are in the networks behind it, not in one of its own.
#[test]
fn a_tunnels_redirect_flushes_the_networks_behind_it() {
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    let nat = |dnat: &str| {
        format!(
            "*nat
:PREROUTING ACCEPT [0:0]
:UBIOS_PREROUTING_USER_HOOK - [0:0]
-A PREROUTING -j              UBIOS_PREROUTING_USER_HOOK
{dnat}COMMIT
"
        )
    };
    let dnat = ["udp", "tcp"].map(|p| {
        format!(
            "-A UBIOS_PREROUTING_USER_HOOK -i vti64 -p {p} -m {p} --dport 53 -j DNAT --to-destination              192.0.2.1:5335
"
        )
    });
    let nets = vec!["203.0.113.1/24".to_string()];
    let flushed = vec![(Family::V4, vec!["203.0.113.0/24".parse().unwrap()])];
    let mut r = req(&[("br0", FwMode::Enforce)]);
    r.redirect = vec![RedirectCheck {
        interfaces: vec!["vti64".into()],
        port: 5335,
        remote: vec![RemoteNets {
            interface: "vti64".into(),
            nets,
        }],
    }];
    g.b.set_table(Family::V4, TableName::Nat, &nat(&dnat.concat()));
    let resp = g.apply(&r);
    assert!(resp.conditions.redirect_missing.is_empty(), "{resp:?}");
    assert_eq!(std::mem::take(&mut g.b.st().conntrack_flushes), flushed);

    // Still known when UniFi removes the rule after the redirect was given up.
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    g.b.set_table(Family::V4, TableName::Nat, &nat(""));
    g.e.pass(Mode::Reassert);
    assert_eq!(std::mem::take(&mut g.b.st().conntrack_flushes), flushed);

    r.redirect[0].remote[0].interface = "vti65".into();
    assert!(Desired::from_request(&r).is_err());
}

#[test]
fn conntrack_flush_retries_missing_subnets_and_failures_until_it_works() {
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    let nat_5335 = fx("ucgf-6.0.19/nat-redirect-present.rules");
    let nat_5336 = nat_5335.replace("5335", "5336");
    let nat_5337 = nat_5335.replace("5335", "5337");

    // 1. The redirect's first proof flushes the network's client subnet.
    g.b.set_table(Family::V4, TableName::Nat, &nat_5335);
    let mut r = req(&[("br0", FwMode::Enforce)]);
    r.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into()],
        port: 5335,
        ..Default::default()
    }];
    let br0 = || vec![(Family::V4, vec!["192.0.2.0/24".parse().unwrap()])];
    let resp = g.apply(&r);
    assert!(resp.conditions.dns_coverage.iter().all(|d| !d.conntrack_pending));
    assert_eq!(std::mem::take(&mut g.b.st().conntrack_flushes), br0());

    // 2. Port move where `conntrack` fails marks `conntrack_pending`, stays unsettled, and retries.
    g.b.set_table(Family::V4, TableName::Nat, &nat_5336);
    g.b.st()
        .conntrack_errors
        .push_back(ExecError::Permission("test".into()));
    r.redirect[0].port = 5336;
    let resp = g.apply(&r);
    assert!(!g.e.settled(), "pending conntrack flush keeps 2 s retry cadence");
    assert!(
        resp.pending.iter().any(|p| p == "conntrack4:br0:permission"),
        "{:?}",
        resp.pending
    );
    let v4 = resp
        .conditions
        .dns_coverage
        .iter()
        .find(|d| d.interface == "br0" && d.family == "ipv4")
        .unwrap();
    assert_eq!(v4.coverage, "redirect");
    assert!(v4.conntrack_pending, "IPv4 flush failed and must remain pending");
    assert!(g.b.st().conntrack_flushes.is_empty());

    // Next pass retries and clears `conntrack_pending`.
    let rep = g.e.pass(Mode::Reassert);
    assert!(g.e.settled(), "pending={:?}", rep.pending);
    assert!(rep.conditions.dns_coverage.iter().all(|d| !d.conntrack_pending));
    assert_eq!(std::mem::take(&mut g.b.st().conntrack_flushes), br0());

    // A flush that hangs ends the pass's flushes: the other family's, which the bypass needs too,
    // isn't tried until the next one.
    g.b.st().conntrack_errors.push_back(ExecError::Timeout);
    g.e.dns_bypass(true);
    assert!(g.b.st().conntrack_flushes.is_empty());
    g.e.pass(Mode::Reassert);
    assert_eq!(std::mem::take(&mut g.b.st().conntrack_flushes).len(), 2);
    g.e.dns_bypass(false);
    g.b.set_table(Family::V4, TableName::Nat, &nat_5337);
    r.redirect[0].port = 5337;
    g.apply(&r);
    g.b.st().conntrack_flushes.clear();

    // 3. Missing client subnet on a redirected interface (e.g. DNAT hits gateway IP on another
    //    link while br10 has no subnet yet) keeps `conntrack_pending` until subnet appears.
    let nat_br10 = nat_5336.replace("-i br0", "-i br10");
    g.b.set_table(Family::V4, TableName::Nat, &nat_br10);
    let mut r_br10 = req(&[("br0", FwMode::Enforce)]);
    r_br10.redirect = vec![RedirectCheck {
        interfaces: vec!["br10".into()],
        port: 5336,
        ..Default::default()
    }];
    let resp = g.apply(&r_br10);
    assert!(!g.e.settled());
    assert!(
        resp.pending.iter().any(|p| p == "conntrack4:br10:no_subnets"),
        "{:?}",
        resp.pending
    );
    let d_br10 = resp
        .conditions
        .dns_coverage
        .iter()
        .find(|d| d.interface == "br10" && d.family == "ipv4")
        .unwrap();
    assert_eq!(d_br10.coverage, "redirect");
    assert!(d_br10.conntrack_pending);
    // Removing br0's DNAT rule flushed br0, while br10 (missing subnet) could not flush yet.
    let flushes = std::mem::take(&mut g.b.st().conntrack_flushes);
    assert_eq!(flushes, vec![(Family::V4, vec!["192.0.2.0/24".parse().unwrap()])]);

    // Once br10's subnet appears, the next pass flushes it and clears `conntrack_pending`.
    g.b.st().addrs.push(IfAddr {
        ifname: "br10".into(),
        addr: "198.51.100.1".parse().unwrap(),
        prefix: 24,
        stacked: false,
    });
    let rep = g.e.pass(Mode::Reassert);
    assert!(
        rep.conditions
            .dns_coverage
            .iter()
            .find(|d| d.interface == "br10" && d.family == "ipv4")
            .is_some_and(|d| !d.conntrack_pending)
    );
    assert_eq!(
        std::mem::take(&mut g.b.st().conntrack_flushes),
        vec![(Family::V4, vec!["198.51.100.0/24".parse().unwrap()])]
    );

    // 4. A flush that keeps failing stays pending past 180 s: a client that keeps using its socket
    //    renews the old mapping. It says so, and is then tried once a minute.
    g.b.st().conntrack_flushes.clear();
    g.b.set_table(Family::V4, TableName::Nat, &nat_5337);
    g.b.st().conntrack_fail = true;
    r.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into()],
        port: 5337,
        ..Default::default()
    }];
    let v4 = |c: &Conditions| {
        let d = c
            .dns_coverage
            .iter()
            .find(|d| d.interface == "br0" && d.family == "ipv4");
        let d = d.unwrap();
        assert_eq!(d.coverage, "redirect");
        (d.conntrack_pending, d.reason.clone())
    };
    assert_eq!(v4(&g.apply(&r).conditions), (true, None));
    g.b.advance(Duration::from_secs(179));
    assert_eq!(v4(&g.e.pass(Mode::Reassert).conditions), (true, None));
    assert!(!g.e.settled());
    g.b.advance(Duration::from_secs(2));
    let (pending, reason) = v4(&g.e.pass(Mode::Reassert).conditions);
    assert!(pending);
    assert!(reason.unwrap().contains("exec_timeout"));
    g.b.st().conntrack_fail = false;
    g.b.advance(Duration::from_secs(59));
    let c = g.e.pass(Mode::Reassert).conditions;
    assert!(v4(&c).0 && v4(&c).1.is_some(), "not tried again yet");
    assert!(g.e.settled(), "it doesn't keep the short interval");
    g.b.advance(Duration::from_secs(1));
    assert_eq!(v4(&g.e.pass(Mode::Reassert).conditions), (false, None));
    assert_eq!(
        std::mem::take(&mut g.b.st().conntrack_flushes),
        vec![
            (Family::V4, vec!["192.0.2.0/24".parse().unwrap()]),
            (Family::V4, vec!["198.51.100.0/24".parse().unwrap()]),
        ],
        "br10's too, whose redirect went in the same apply"
    );

    // While the redirect itself is missing, a failing flush isn't given as the reason.
    g.b.set_table(
        Family::V4,
        TableName::Nat,
        "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",
    );
    g.b.st().conntrack_fail = true;
    g.e.pass(Mode::Reassert);
    g.b.advance(Duration::from_secs(181));
    let c = g.e.pass(Mode::Reassert).conditions;
    let d = c.dns_coverage.iter().find(|d| d.family == "ipv4").unwrap();
    assert_eq!(
        (d.coverage.as_str(), d.conntrack_pending, &d.reason),
        ("missing", true, &None)
    );
    g.b.st().conntrack_fail = false;
    g.b.advance(Duration::from_secs(60));
    g.e.pass(Mode::Reassert);
    g.b.st().conntrack_flushes.clear();

    // 5. An interface without a client subnet for 180 s is given up: nothing there can be flushed,
    //    nor routed an answer.
    g.b.st().addrs.retain(|a| a.ifname != "br0");
    g.b.set_table(Family::V4, TableName::Nat, &nat_5336);
    r.redirect[0].port = 5336;
    g.b.st().addrs.push(IfAddr {
        ifname: "br20".into(),
        addr: "192.0.2.1".parse().unwrap(),
        prefix: 24,
        stacked: false,
    });
    assert_eq!(v4(&g.apply(&r).conditions), (true, None));
    g.b.advance(Duration::from_secs(179));
    assert_eq!(v4(&g.e.pass(Mode::Reassert).conditions), (true, None));
    g.b.advance(Duration::from_secs(1));
    assert_eq!(v4(&g.e.pass(Mode::Reassert).conditions), (false, None));
    assert!(g.b.st().conntrack_flushes.is_empty());
}

/// Every network's IPv6 clients share the link-local prefix, so their flows are told apart by the
/// gateway address that answers them: the network's own, never one another interface holds too.
#[test]
fn link_local_clients_are_flushed_by_the_address_that_answers_them() {
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    let addr = |ifname: &str, addr: &str| IfAddr {
        ifname: ifname.into(),
        addr: addr.parse().unwrap(),
        prefix: 64,
        stacked: false,
    };
    g.b.st().addrs = vec![
        addr("br0", "2001:db8:1::1"),
        addr("br0", "fe80::1"),
        addr("br0", "fe80::a"),
        addr("br10", "2001:db8:10::1"),
        addr("br10", "fe80::1"),
    ];
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    g.e.dns_bypass(true);
    assert_eq!(
        g.b.st().conntrack_flushes,
        vec![(Family::V6, vec!["2001:db8:1::/64".parse().unwrap()])]
    );
    let own: Vec<std::net::IpAddr> = ["2001:db8:1::1", "fe80::a"].map(|a| a.parse().unwrap()).into();
    assert_eq!(g.b.st().conntrack_answering, vec![own]);
}
