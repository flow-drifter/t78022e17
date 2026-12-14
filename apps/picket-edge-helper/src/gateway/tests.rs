//! The gateway driver on the in-memory backend: synthetic UniFi tables (no gateway's recorded
//! rules), both families.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::fake::FakeBackend;

/// The gateway's way to External with a Block All, in IPv4 (from [`layout`]'s tests) and IPv6.
fn v4() -> String {
    include_str!("../../../../fixtures/unifi/filter-gateway-output-block-all.rules").to_owned()
}

fn v6() -> String {
    v4().replace("198.51.100.7/32", "2001:db8::7/128")
        .replace("icmp-port-unreachable", "icmp6-port-unreachable")
}

struct Net(AtomicBool);

impl Prober for Net {
    fn reachable(&self, _: SocketAddr) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn backend() -> FakeBackend {
    let b = FakeBackend::new();
    b.set_table(Family::V4, TableName::Filter, &v4());
    b.set_table(Family::V6, TableName::Filter, &v6());
    let mut st = b.st();
    st.uplinks.insert(Family::V4, vec!["eth4".into()]);
    st.uplinks.insert(Family::V6, vec!["eth4".into()]);
    drop(st);
    b
}

fn req(mode: GatewayMode) -> GatewayRequest {
    GatewayRequest {
        mode,
        protect: vec![
            picket_api::gateway::Protected {
                net: "192.0.2.10".into(),
                proto: Some("tcp".into()),
                port: Some(8443),
                why: "core".into(),
            },
            picket_api::gateway::Protected {
                net: "::/0".into(),
                proto: Some("udp".into()),
                port: Some(123),
                why: "time".into(),
            },
        ],
        management: vec!["192.0.2.10:8443".parse().unwrap()],
    }
}

const CHAIN: &str = "UBIOS_LOCAL_WAN_USER";

/// The chain's rules, Picket's jump marked.
fn rules(b: &FakeBackend, f: Family) -> Vec<String> {
    b.rules(f, CHAIN)
}

fn jump_above_block(b: &FakeBackend, f: Family) -> bool {
    let r = rules(b, f);
    let j = r.iter().position(|x| x.contains("-j PICKET-GW"));
    let block = r
        .iter()
        .position(|x| x.contains("Block All") && x.contains("-j REJECT"));
    // Directly above the block's log rule.
    matches!((j, block), (Some(j), Some(k)) if j + 2 == k)
}

fn no_picket(b: &FakeBackend, f: Family) -> bool {
    let t = b.table(f, TableName::Filter);
    t.chain(layout::GW).is_none() && !rules(b, f).iter().any(|x| x.contains("PICKET-GW"))
}

#[test]
fn enforce_places_grants_above_the_block_in_both_families() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let s = d.pass(&b, &net, Some(&req(GatewayMode::Enforce)), false);
    assert_eq!(s.state, state::ENFORCING, "{s:#?}");
    for f in Family::BOTH {
        assert!(jump_above_block(&b, f), "{f:?}: {:#?}", rules(&b, f));
        let gw = b.rules(f, layout::GW);
        assert!(
            gw.iter()
                .any(|r| r.contains(&format!("--match-set {} dst", set_name(f))) && r.ends_with("-j ACCEPT"))
        );
        assert!(gw.last().unwrap().contains(plan::MISS));
    }
    assert!(
        b.rules(Family::V4, layout::GW)
            .iter()
            .any(|r| r.contains("192.0.2.10/32") && r.contains("8443"))
    );
    assert!(
        !b.rules(Family::V6, layout::GW)
            .iter()
            .any(|r| r.contains("192.0.2.10"))
    );
    assert!(
        b.rules(Family::V6, layout::GW)
            .iter()
            .any(|r| r.contains("--dport 123"))
    );
    // Forwarded traffic never meets the gateway's chain or sets.
    for f in Family::BOTH {
        for c in ["FORWARD", "UBIOS_LAN_WAN_USER"] {
            assert!(
                !b.rules(f, c)
                    .iter()
                    .any(|r| r.contains("PICKET-GW") || r.contains("picket-gw"))
            );
        }
    }
    // A second pass changes nothing.
    let n = b.st().restores.len();
    assert_eq!(
        d.pass(&b, &net, Some(&req(GatewayMode::Enforce)), false).state,
        state::ENFORCING
    );
    assert_eq!(b.st().restores.len(), n, "nothing rewritten");
}

#[test]
fn monitor_opens_nothing_and_off_takes_everything_out() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let s = d.pass(&b, &net, Some(&req(GatewayMode::Monitor)), false);
    assert_eq!(s.state, state::MONITORING);
    for f in Family::BOTH {
        assert!(jump_above_block(&b, f));
        assert!(
            b.rules(f, layout::GW).iter().all(|r| !r.ends_with("ACCEPT")),
            "{:#?}",
            b.rules(f, layout::GW)
        );
    }
    let s = d.pass(&b, &net, Some(&req(GatewayMode::Off)), false);
    assert_eq!(s.state, state::OFF);
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    // No request at all is off.
    assert_eq!(d.pass(&b, &net, None, false).state, state::OFF);
}

#[test]
fn a_family_without_a_verified_block_is_unavailable_never_claimed() {
    let b = backend();
    b.set_table(
        Family::V6,
        TableName::Filter,
        &v6()
            .replace("FIREWALL_POLICY 30000 Block All", "someone's block")
            .replace("[FIREWALL_POLICY-R-30000]", "theirs"),
    );
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let s = d.pass(&b, &net, Some(&req(GatewayMode::Enforce)), false);
    assert_eq!(s.state, state::UNAVAILABLE);
    assert_eq!(s.families[0].state, "verified");
    assert_eq!(s.families[1].state, "no_block");
    assert!(
        s.reasons.iter().any(|r| r.starts_with("ipv6:")),
        "{:?}",
        s.reasons
    );
    assert!(jump_above_block(&b, Family::V4));
    assert!(no_picket(&b, Family::V6));
}

#[test]
fn grants_follow_the_uplinks_and_an_uncovered_one_takes_them_out() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    // Failover to an uplink no block covers: nothing of Picket's stays in the path.
    b.st().uplinks.insert(Family::V4, vec!["ppp0".into()]);
    let s = d.pass(&b, &net, Some(&r), false);
    assert_eq!(s.state, state::UNAVAILABLE);
    assert!(
        s.reasons.iter().any(|x| x.contains("uplink ppp0")),
        "{:?}",
        s.reasons
    );
    assert!(no_picket(&b, Family::V4));
    assert!(jump_above_block(&b, Family::V6), "the other family keeps its own");
    // Back: placed again without anyone asking.
    b.st().uplinks.insert(Family::V4, vec!["eth4".into()]);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    assert!(jump_above_block(&b, Family::V4));
}

#[test]
fn a_reprovisioned_table_is_repaired() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    d.pass(&b, &net, Some(&r), false);
    // UniFi rewrites the table: the jump and the chain are gone.
    b.set_table(Family::V4, TableName::Filter, &v4());
    assert!(no_picket(&b, Family::V4));
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    assert!(jump_above_block(&b, Family::V4));
    // A policy added above the block: the jump moves back directly above it.
    let mut t = b.table(Family::V4, TableName::Filter).render("filter", false);
    t = t.replace(
        "-A UBIOS_LOCAL_WAN_USER -o eth4 -j PICKET-GW",
        "-A UBIOS_LOCAL_WAN_USER -o eth4 -j PICKET-GW\n-A UBIOS_LOCAL_WAN_USER -d 198.51.100.9/32 -m comment --comment \"FIREWALL_POLICY 20002 Deny\" -j REJECT",
    );
    b.set_table(Family::V4, TableName::Filter, &t);
    assert!(!jump_above_block(&b, Family::V4));
    d.pass(&b, &net, Some(&r), false);
    assert!(jump_above_block(&b, Family::V4));
}

#[test]
fn a_failed_table_read_cannot_disarm_the_management_watchdog() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    net.0.store(false, Ordering::SeqCst);
    b.st().save_fail = Family::BOTH.into_iter().map(|f| (f, TableName::Filter)).collect();
    for _ in 0..3 {
        b.advance(watchdog::EVERY);
        d.pass(&b, &net, Some(&r), false);
    }
    b.st().save_fail.clear();
    net.0.store(true, Ordering::SeqCst);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ROLLED_BACK);
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
}

#[test]
fn enforce_needs_management_before_and_rolls_back_when_it_goes() {
    let b = backend();
    let net = Net(AtomicBool::new(false));
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    // Unreachable before: nothing placed.
    let s = d.pass(&b, &net, Some(&r), false);
    assert_eq!(s.state, state::UNAVAILABLE);
    assert!(
        s.reasons.iter().any(|x| x.contains("before Enforce")),
        "{:?}",
        s.reasons
    );
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    // Reachable: placed and watched.
    net.0.store(true, Ordering::SeqCst);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    // Management goes: three missed checks, five seconds apart, then the rules go.
    net.0.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        b.advance(watchdog::EVERY);
        assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    }
    b.advance(Duration::from_secs(1));
    assert_eq!(
        d.pass(&b, &net, Some(&r), false).state,
        state::ENFORCING,
        "not due yet"
    );
    b.advance(watchdog::EVERY);
    let s = d.pass(&b, &net, Some(&r), false);
    assert_eq!(s.state, state::ROLLED_BACK, "{s:#?}");
    assert!(s.watchdog.rolled_back_ms.is_some());
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    // Management back: the rollback holds, across a restart too.
    net.0.store(true, Ordering::SeqCst);
    b.advance(watchdog::EVERY);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ROLLED_BACK);
    let mut restarted = Driver::default();
    assert_eq!(
        restarted.pass(&b, &net, Some(&r), false).state,
        state::ROLLED_BACK
    );
    assert!(no_picket(&b, Family::V4));
    // Changes to the derived settings cannot re-arm Enforce.
    let mut changed = r.clone();
    changed.management.push("192.0.2.11:443".parse().unwrap());
    assert_eq!(
        restarted.pass(&b, &net, Some(&changed), false).state,
        state::ROLLED_BACK
    );
    let monitor = req(GatewayMode::Monitor);
    assert_eq!(
        restarted.pass(&b, &net, Some(&monitor), true).state,
        state::UNAVAILABLE
    );
    assert_eq!(
        restarted.pass(&b, &net, Some(&changed), false).state,
        state::ROLLED_BACK
    );
    assert_eq!(
        restarted.pass(&b, &net, Some(&monitor), false).state,
        state::MONITORING
    );
    assert_eq!(
        restarted.pass(&b, &net, Some(&changed), false).state,
        state::ENFORCING
    );
    assert!(jump_above_block(&b, Family::V4));
    assert!(
        !b.st().files.contains_key(LATCH_FILE),
        "the rollback is forgotten"
    );
}

/// A helper restarted after a rollback, with management back, keeps the rollback through the
/// passes before the edge's first request and through that request when it repeats the
/// rolled-back setting. A temporary Off cannot re-arm Enforce either.
#[test]
fn a_rollback_survives_a_restart_before_the_edges_first_request() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
    net.0.store(false, Ordering::SeqCst);
    for _ in 0..watchdog::FAIL_AFTER {
        b.advance(watchdog::EVERY);
        d.pass(&b, &net, Some(&r), false);
    }
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ROLLED_BACK);
    assert!(b.st().files.contains_key(LATCH_FILE));
    // Restarted with management back: no request yet.
    net.0.store(true, Ordering::SeqCst);
    let mut restarted = Driver::default();
    for _ in 0..3 {
        b.advance(PASS_EVERY);
        let s = restarted.pass(&b, &net, None, false);
        assert_eq!(s.state, state::ROLLED_BACK, "{s:#?}");
        assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    }
    assert!(b.st().files.contains_key(LATCH_FILE), "kept until a request");
    // The edge's first request repeats the setting: still rolled back, nothing placed.
    for _ in 0..3 {
        b.advance(PASS_EVERY);
        assert_eq!(
            restarted.pass(&b, &net, Some(&r), false).state,
            state::ROLLED_BACK
        );
    }
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    // Off still removes all rules, but is no substitute for a verified Monitor pass.
    let off = GatewayRequest::default();
    assert_eq!(restarted.pass(&b, &net, Some(&off), false).state, state::OFF);
    assert!(b.st().files.contains_key(LATCH_FILE));
    assert_eq!(
        restarted.pass(&b, &net, Some(&r), false).state,
        state::ROLLED_BACK
    );
}

#[test]
fn the_emergency_switch_and_unreadable_tables_leave_nothing_in_place() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    d.pass(&b, &net, Some(&r), false);
    let s = d.pass(&b, &net, Some(&r), true);
    assert_eq!(s.state, state::UNAVAILABLE);
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    // An unreadable rule on the way: the jump goes.
    d.pass(&b, &net, Some(&r), false);
    let mut t = b.table(Family::V4, TableName::Filter).render("filter", false);
    t = t.replace("-o eth4 -m comment", "! -o br0 -m comment");
    b.set_table(Family::V4, TableName::Filter, &t);
    let s = d.pass(&b, &net, Some(&r), false);
    assert_eq!(s.families[0].state, "unavailable");
    assert!(no_picket(&b, Family::V4));
    // No default route: unknown uplinks.
    b.st().uplinks.clear();
    let s = d.pass(&b, &net, Some(&r), false);
    assert!(
        s.reasons.iter().any(|x| x.contains("no default route")),
        "{:?}",
        s.reasons
    );
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
}

#[test]
fn default_routes_parse() {
    let json = br#"[{"dst":"default","gateway":"203.0.113.1","dev":"eth4","flags":[]},
        {"type":"unreachable","dst":"default","flags":[]},
        {"dst":"default","dev":"ppp0","table":"201","flags":[]},
        {"dst":"default","dev":"eth4","table":"202","flags":[]}]"#;
    assert_eq!(parse_default_routes(json).unwrap(), vec!["eth4", "ppp0"]);
    assert!(parse_default_routes(b"nope").is_err());
}

#[test]
fn a_single_routed_family_can_pass_preflight_without_claiming_the_other() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let mut mode = req(GatewayMode::Enforce);
    assert_eq!(d.pass(&b, &net, Some(&mode), false).state, state::ENFORCING);
    b.st().uplinks.remove(&Family::V6);
    mode.mode = GatewayMode::Monitor;
    let s = d.pass(&b, &net, Some(&mode), false);
    assert_eq!(s.state, state::MONITORING);
    assert_eq!(s.families[1].state, "off");
    assert!(no_picket(&b, Family::V6));
    mode.mode = GatewayMode::Enforce;
    assert_eq!(d.pass(&b, &net, Some(&mode), false).state, state::ENFORCING);
    b.st().uplinks.clear();
    assert_eq!(d.pass(&b, &net, Some(&mode), false).state, state::UNAVAILABLE);
    assert!(super::parse_default_routes(br#"[{"dst":"default","nexthops":[]}]"#).is_err());
}

/// Off is reported only once both families read back without Picket's rules: a failed removal
/// says so, and the next pass retries it.
#[test]
fn off_is_claimed_only_once_the_removal_is_read_back() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    assert_eq!(
        d.pass(&b, &net, Some(&req(GatewayMode::Enforce)), false).state,
        state::ENFORCING
    );
    b.st().restore_errors.push_back(ExecError::Timeout);
    let off = req(GatewayMode::Off);
    let s = d.pass(&b, &net, Some(&off), false);
    assert_eq!(s.state, state::UNAVAILABLE, "{s:#?}");
    assert!(
        s.reasons.iter().any(|r| r.contains("isn't confirmed in ipv4")),
        "{:?}",
        s.reasons
    );
    assert!(!no_picket(&b, Family::V4));
    let s = d.pass(&b, &net, Some(&off), false);
    assert_eq!(s.state, state::OFF, "{s:#?}");
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
}

/// Brings `d` to Enforce and then loses management until the watchdog rolls back; `before` runs
/// just before the pass that rolls back.
fn roll_back(b: &FakeBackend, net: &Net, d: &mut Driver, before: impl FnOnce()) -> GatewayStatus {
    let r = req(GatewayMode::Enforce);
    net.0.store(true, Ordering::SeqCst);
    assert_eq!(d.pass(b, net, Some(&r), false).state, state::ENFORCING);
    net.0.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        b.advance(watchdog::EVERY);
        assert_eq!(d.pass(b, net, Some(&r), false).state, state::ENFORCING);
    }
    b.advance(watchdog::EVERY);
    before();
    d.pass(b, net, Some(&r), false)
}

/// A rollback whose removal fails says the rules may still be in place, and the next pass takes
/// them out.
#[test]
fn a_rollback_whose_removal_fails_says_so() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let s = roll_back(&b, &net, &mut d, || {
        // The watchdog's own removal of the IPv4 rules fails.
        b.st().restore_errors.push_back(ExecError::Timeout);
    });
    assert_eq!(s.state, state::UNAVAILABLE, "{s:#?}");
    assert!(s.watchdog.rolled_back_ms.is_some());
    assert!(
        s.reasons.iter().any(|r| r.contains("isn't confirmed in ipv4")),
        "{:?}",
        s.reasons
    );
    let s = d.pass(&b, &net, Some(&req(GatewayMode::Enforce)), false);
    assert_eq!(s.state, state::ROLLED_BACK);
    assert!(
        !s.reasons.iter().any(|r| r.contains("isn't confirmed")),
        "{:?}",
        s.reasons
    );
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
}

/// A rollback that can't be written to `gateway.json` is reported and written once the disk
/// takes it, so a restart still holds it.
#[test]
fn a_rollback_that_cant_be_saved_is_retried_and_reported() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    let mut d = Driver::default();
    let s = roll_back(&b, &net, &mut d, || b.st().write_fail = true);
    assert_eq!(s.state, state::ROLLED_BACK);
    assert!(
        s.reasons.iter().any(|r| r.contains("isn't saved")),
        "{:?}",
        s.reasons
    );
    assert!(!b.st().files.contains_key(LATCH_FILE));
    b.st().write_fail = false;
    net.0.store(true, Ordering::SeqCst);
    let r = req(GatewayMode::Enforce);
    let s = d.pass(&b, &net, Some(&r), false);
    assert!(
        !s.reasons.iter().any(|r| r.contains("isn't saved")),
        "{:?}",
        s.reasons
    );
    assert!(b.st().files.contains_key(LATCH_FILE));
    let mut restarted = Driver::default();
    assert_eq!(
        restarted.pass(&b, &net, Some(&r), false).state,
        state::ROLLED_BACK
    );
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
}

/// A `gateway.json` that can't be read may hold a rollback: Enforce waits for a verified
/// Monitor pass.
#[test]
fn an_unreadable_rollback_record_holds_enforce_back() {
    let b = backend();
    let net = Net(AtomicBool::new(true));
    b.st().files.insert(LATCH_FILE.into(), b"{not json".to_vec());
    let mut d = Driver::default();
    let r = req(GatewayMode::Enforce);
    let s = d.pass(&b, &net, Some(&r), false);
    assert_eq!(s.state, state::ROLLED_BACK, "{s:#?}");
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    assert_eq!(
        d.pass(&b, &net, Some(&req(GatewayMode::Monitor)), false).state,
        state::MONITORING
    );
    assert_eq!(d.pass(&b, &net, Some(&r), false).state, state::ENFORCING);
}

/// On the gateway's own thread: the status a request settles on is that request's (never the
/// one before it), and once a pass that saw `disable` settles, nothing of Picket's is left.
#[test]
fn answers_wait_for_the_pass_that_saw_them() {
    let b = std::sync::Arc::new(backend());
    let shared = crate::shared::Shared::new();
    {
        let (gb, gs): (std::sync::Arc<dyn Backend>, _) = (b.clone(), shared.clone());
        std::thread::spawn(move || run(gb, gs, Box::new(Net(AtomicBool::new(true)))));
    }
    let wait = Duration::from_secs(20);
    let n = shared.gateway.set(req(GatewayMode::Monitor));
    assert!(shared.gateway.settle(n, wait));
    assert_eq!(shared.gateway.status().state, state::MONITORING);
    let n = shared.gateway.set(req(GatewayMode::Enforce));
    assert!(shared.gateway.settle(n, wait));
    assert_eq!(shared.gateway.status().state, state::ENFORCING);
    assert!(jump_above_block(&b, Family::V4));
    // The same request again: already settled.
    let again = shared.gateway.set(req(GatewayMode::Enforce));
    assert_eq!(again, n);
    shared.update(|s| s.conditions.helper_disabled = true);
    let n = shared.gateway.kick();
    assert!(shared.gateway.settle(n, wait));
    assert!(Family::BOTH.into_iter().all(|f| no_picket(&b, f)));
    // A pass that never comes: not settled.
    assert!(!shared.gateway.settle(u64::MAX, Duration::from_millis(10)));
}
