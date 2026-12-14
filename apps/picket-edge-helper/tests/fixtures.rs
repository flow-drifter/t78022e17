//! Jump placement and classification on recorded-style UniFi layouts and a Debian host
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

use common::*;
use picket_api::edge_config::FwMode;
use picket_api::helper::{ApplyRequest, CatchAllFinding, RedirectCheck};
use picket_edge_helper::engine::Mode;
use picket_edge_helper::ipset::{SetFamily, SetType};
use picket_edge_helper::iptables::plan::chain_rules;
use picket_edge_helper::iptables::{Family, Platform, TableName};

const WAN: &str = "UBIOS_LAN_WAN_USER";

fn found(i: &str, f: &str) -> CatchAllFinding {
    CatchAllFinding {
        interface: i.into(),
        found: f.into(),
    }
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
fn findings(c: &picket_api::helper::Conditions) -> picket_api::helper::Conditions {
    picket_api::helper::Conditions {
        local_dst: vec![],
        fw_networks: vec![],
        dns_coverage: vec![],
        ..c.clone()
    }
}

#[test]
fn default_allow() {
    let mut g = unifi("filter-default-allow.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert_only_monitor_above(&rules, "UBIOS default Internal-External allow");
    // Only the enforce interface reports its catch-all.
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "allow")]);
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
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "drop")]);
}

#[test]
fn state_limited_block_all_gets_no_jump() {
    let mut g = unifi("filter-block-all-state-limited.rules");
    let r = g.apply(&lan());
    let rules = g.chain(Family::V4, WAN);
    assert!(!rules.iter().any(|x| x.contains("PICKET")), "{rules:#?}");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "partial")]);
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
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "allow")]);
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
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "allow")]);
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
    assert!(ev.gap_ms >= 2000);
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
        Platform::Unifi,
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
        Platform::Unifi,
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
        Platform::Unifi,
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
        Platform::Unifi,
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
        Platform::Unifi,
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
        let mut g = env(Platform::Unifi, f, "filter6-block-all-reject.rules");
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
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "allow")]);
    assert_eq!(r.conditions.unifi_conflict, vec!["shadowed_rules".to_string()]);
    assert!(r.conditions.fw_layout_unknown.is_empty());
    assert!(r.rules_ok);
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
fn debian_forward_with_final_reject() {
    let mut g = env(
        Platform::Debian,
        "filter-debian-final-reject.rules",
        "filter-debian-final-reject.rules",
    );
    let r = g.apply(&req(&[("eth1", FwMode::Enforce)]));
    for f in [Family::V4, Family::V6] {
        let rules = g.chain(f, "FORWARD");
        assert_eq!(
            rules.last().unwrap(),
            "-j REJECT --reject-with icmp-port-unreachable"
        );
        assert_eq!(rules[rules.len() - 2], "-i eth1 -j PICKET-FWD");
    }
    assert_eq!(findings(&r.conditions), Default::default());
    assert!(r.rules_ok);
}

#[test]
fn debian_without_final_rule_reports_policy() {
    let mut g = env(
        Platform::Debian,
        "filter-debian-final-reject.rules",
        "filter-debian-final-reject.rules",
    );
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        "-P FORWARD ACCEPT\n-A FORWARD -i eth0 -o eth1 -j ACCEPT\n",
    );
    let r = g.apply(&req(&[("eth1", FwMode::Enforce)]));
    // The chain policy accepts: nothing for an accepting jump to stand in for.
    assert!(
        !g.chain(Family::V4, "FORWARD")
            .iter()
            .any(|r| r.contains("PICKET"))
    );
    assert_eq!(r.conditions.fw_catch_all, vec![found("eth1", "allow")]);
    // Monitor still counts what would miss, last in the chain.
    g.apply(&req(&[("eth1", FwMode::Monitor)]));
    assert_eq!(
        g.chain(Family::V4, "FORWARD").last().unwrap(),
        "-i eth1 -j PICKET-MON"
    );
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
    let mut g = ids("filter-default-allow.rules");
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
        vec![found("br0", "allow"), found("br20", "allow")]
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

#[test]
fn ids_block_all_drop() {
    let mut g = ids("filter-block-all-drop.rules");
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "drop")]);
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
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "partial")]);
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

#[test]
fn ids_debian_drop_policy_with_final_reject() {
    let f = "id-tags/debian-forward-reject.rules";
    let mut g = env(Platform::Debian, f, f);
    let r = g.apply(&req(&[("ens4", FwMode::Enforce)]));
    assert_eq!(findings(&r.conditions), Default::default());
    for fam in [Family::V4, Family::V6] {
        let rules = g.chain(fam, "FORWARD");
        assert_eq!(rules[rules.len() - 2], "-i ens4 -j PICKET-FWD");
        assert!(rules[rules.len() - 1].contains("REJECT"));
    }
}

fn ids_redirect(nat4: &str, nat6: &str, interfaces: &[&str], ipv6: bool, port: u16) -> Vec<String> {
    let mut g = ids("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx(&format!("id-tags/{nat4}")));
    g.b.set_table(Family::V6, TableName::Nat, &fx(&format!("id-tags/{nat6}")));
    let r = ApplyRequest {
        redirect: vec![RedirectCheck {
            interfaces: interfaces.iter().map(|s| s.to_string()).collect(),
            port,
            addr: None,
            ipv6,
            ipv6_listener: None,
        }],
        ..req(&[("br0", FwMode::Enforce)])
    };
    g.apply(&r).conditions.redirect_missing
}

#[test]
fn ids_redirect_check() {
    const P4: &str = "nat-redirect-present.rules";
    const P6: &str = "nat6-redirect-present.rules";
    assert!(ids_redirect(P4, P6, &["br0"], true, 5335).is_empty());
    // IPv6 covers only br0 in this rendering.
    assert_eq!(ids_redirect(P4, P6, &["br0", "br10"], true, 5335), vec!["ipv6"]);
    assert!(ids_redirect(P4, P6, &["br0", "br10"], false, 5335).is_empty());
    // Only br0's UDP rule is left.
    assert_eq!(
        ids_redirect("nat-redirect-missing.rules", P6, &["br0"], true, 5335),
        vec!["ipv4"]
    );
    // br0 to dnsmasq's port on the gateway; br10 to another host at the listener's port.
    for i in ["br0", "br10"] {
        assert_eq!(
            ids_redirect("nat-redirect-elsewhere.rules", P6, &[i], false, 5335),
            vec!["ipv4"],
            "{i}"
        );
    }
    // A listener on another port: neither family's rule targets it.
    assert_eq!(ids_redirect(P4, P6, &["br0"], true, 5353), vec!["ipv4", "ipv6"]);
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
        addr: None,
        ipv6: false,
        ipv6_listener: None,
    }];
    g.b.set_table(
        Family::V4,
        TableName::Nat,
        &fx("ucgf-6.0.19/nat-redirect-present.rules"),
    );
    let r = g.apply(&with_dns6);
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(findings(&r.conditions), Default::default());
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
        vec![found("br0", "allow"), found("br99", "allow")]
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
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "drop")]);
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
    // predefined default with fw_catch_all: allow and shadowed_rules.
    let mut g = ucgf(
        "filter-allow-below-block-all-silent.rules",
        "filter6-allow-below-block-all-silent.rules",
    );
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(r.conditions.fw_catch_all, vec![found("br0", "allow")]);
    assert_eq!(r.conditions.unifi_conflict, vec!["shadowed_rules".to_string()]);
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
    g.b.set_table(
        Family::V6,
        TableName::Nat,
        &fx("ucgf-6.0.19/nat6-redirect-present.rules"),
    );
    let r = ApplyRequest {
        redirect: vec![RedirectCheck {
            interfaces: vec!["br0".into(), "br99".into()],
            port: 5335,
            addr: None,
            ipv6: true,
            ipv6_listener: None,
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
    assert_eq!(
        resp.conditions.redirect_missing,
        vec!["ipv4".to_string(), "ipv6".to_string()]
    );
}
