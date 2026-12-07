//! The helper's state machine against the fake backend (edge-firewall.md §2, §4, §5;
//! edge-unifi.md §3–§5).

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

use std::sync::Arc;
use std::time::Duration;

use common::*;
use picket_api::edge_config::FwMode;
use picket_api::helper::{ApplyRequest, sets};
use picket_edge_helper::backend::{Backend, SetOp};
use picket_edge_helper::engine::{Engine, Mode, SETS};
use picket_edge_helper::fake::FakeBackend;
use picket_edge_helper::ipset::Elem;
use picket_edge_helper::iptables::layout::{DNS6, FWD, MON};
use picket_edge_helper::iptables::plan::chain_rules;
use picket_edge_helper::iptables::{ExecError, Family, Platform, TableName};
use picket_edge_helper::rules::{RULES_FILE, RulesFile, STATIC_MAX};
use picket_edge_helper::shared::Shared;
use picket_edge_helper::snapshot::{self, SNAP_FILE};

const WAN: &str = "UBIOS_LAN_WAN_USER";

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

// ---- start-up ----------------------------------------------------------------------------------

#[test]
fn startup_creates_sets_and_chains() {
    let g = unifi("filter-block-all-reject.rules");
    assert_eq!(g.b.st().created.len(), 8);
    for d in &SETS {
        let h = g.b.ipset_header(d.name).unwrap().unwrap();
        assert_eq!(h.maxelem, Some(d.maxelem));
    }
    let h = g.b.ipset_header(sets::PICKET4).unwrap().unwrap();
    assert_eq!(
        (h.type_name.as_str(), h.timeout, h.maxelem),
        ("hash:net,net", Some(300), Some(262_144))
    );
    assert_eq!(
        g.b.ipset_header(sets::PICKET_G6).unwrap().unwrap().type_name,
        "hash:ip"
    );
    assert_eq!(g.b.ipset_header(sets::STATIC4).unwrap().unwrap().timeout, None);
    for f in [Family::V4, Family::V6] {
        assert_eq!(g.chain(f, FWD), chain_rules(f, FWD));
        assert_eq!(g.chain(f, MON), chain_rules(f, MON));
    }
    assert_eq!(
        g.chain(Family::V6, FWD)[4],
        "-m set --match-set picket6 src,dst -j ACCEPT"
    );
}

#[test]
fn startup_while_disabled_creates_no_set_and_no_rule() {
    let b = Arc::new(FakeBackend::new());
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    let file = RulesFile {
        version: 1,
        disabled: true,
        apply: Some(lan()),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    snapshot_with(&b, &[(sets::PICKET4, Some("192.168.1.10"), "1.1.1.1", 300)]);
    let mut e = Engine::new(b.clone(), Shared::new(), Platform::Unifi);
    let rep = e.startup();
    assert!(b.st().sets.is_empty());
    assert!(b.st().restores.is_empty());
    assert!(
        !b.st().files.contains_key(SNAP_FILE),
        "the snapshot is deleted either way"
    );
    assert!(rep.conditions.helper_disabled);
    assert!(!rep.rules_ok);
    // Re-asserts while disabled repair nothing either.
    e.pass(Mode::Reassert);
    assert!(b.st().sets.is_empty());
    assert!(b.st().restores.is_empty());
}

#[test]
fn temporary_files_are_deleted_at_start() {
    let b = Arc::new(FakeBackend::new());
    b.st().files.insert("rules.json.tmp".into(), b"x".to_vec());
    b.st().files.insert("snap.json.tmp".into(), b"x".to_vec());
    Engine::new(b.clone(), Shared::new(), Platform::Debian).startup();
    assert!(b.st().files.is_empty());
}

#[test]
fn oversized_rules_json_is_not_trusted() {
    let b = Arc::new(FakeBackend::new());
    let statics: Vec<String> = (0..=STATIC_MAX)
        .map(|i| format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255))
        .collect();
    let file = RulesFile {
        version: 1,
        disabled: false,
        apply: Some(ApplyRequest {
            always_reachable: statics,
            ..lan()
        }),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    let mut e = Engine::new(b.clone(), Shared::new(), Platform::Debian);
    e.startup();
    assert!(e.desired().static4.is_empty());
    assert!(b.members(sets::STATIC4).is_empty());
}

// ---- snapshot ----------------------------------------------------------------------------------

/// Writes a snapshot at the backend's current time holding these entries.
fn snapshot_with(b: &Arc<FakeBackend>, entries: &[(&'static str, Option<&str>, &str, u32)]) {
    let tmp = FakeBackend::new();
    for d in &SETS {
        tmp.ipset_create(&d.spec()).unwrap();
    }
    for (set, src, dst, t) in entries {
        let elem = match src {
            Some(s) => Elem::host_pair(ip(s), ip(dst)),
            None => Elem::ip(ip(dst)),
        };
        assert!(
            tmp.ipset_add(&[SetOp {
                set,
                elem,
                timeout: Some(*t)
            }])[0]
                .is_ok()
        );
    }
    tmp.st().wall_ms = b.st().wall_ms;
    snapshot::write(&tmp).unwrap();
    let bytes = tmp.st().files[SNAP_FILE].clone();
    b.st().files.insert(SNAP_FILE.into(), bytes);
}

fn boot(b: &Arc<FakeBackend>) -> Engine<FakeBackend> {
    let mut e = Engine::new(b.clone(), Shared::new(), Platform::Debian);
    e.startup();
    e
}

#[test]
fn snapshot_restored_after_reboot_with_elapsed_time() {
    let b = Arc::new(FakeBackend::new());
    snapshot_with(
        &b,
        &[
            (sets::PICKET4, Some("192.168.1.10"), "93.184.216.34", 300),
            (sets::PICKET_G4, None, "1.1.1.1", 100),
            (sets::PICKET6, Some("fd00::10"), "2001:db8::1", 40),
            (sets::PICKET_G6, None, "2001:db8::2", 30),
        ],
    );
    // 20 s of downtime by the clock, uptime 35 s (the larger counts), as after a reboot.
    b.st().wall_ms += 20_000;
    b.st().uptime = Some(Duration::from_secs(35));
    boot(&b);
    assert_eq!(
        b.members(sets::PICKET4),
        vec![(
            Elem::host_pair(ip("192.168.1.10"), ip("93.184.216.34")),
            Some(265)
        )]
    );
    assert_eq!(
        b.members(sets::PICKET_G4),
        vec![(Elem::ip(ip("1.1.1.1")), Some(65))]
    );
    assert_eq!(
        b.members(sets::PICKET6),
        vec![(Elem::host_pair(ip("fd00::10"), ip("2001:db8::1")), Some(5))]
    );
    assert!(
        b.members(sets::PICKET_G6).is_empty(),
        "less than 1 s left: skipped"
    );
    assert!(!b.st().files.contains_key(SNAP_FILE));
}

#[test]
fn snapshot_uses_clock_difference_when_larger_and_never_adds_time() {
    let b = Arc::new(FakeBackend::new());
    snapshot_with(&b, &[(sets::PICKET_G4, None, "1.1.1.1", 100)]);
    b.st().wall_ms += 60_000;
    b.st().uptime = Some(Duration::from_secs(10));
    boot(&b);
    assert_eq!(
        b.members(sets::PICKET_G4),
        vec![(Elem::ip(ip("1.1.1.1")), Some(40))]
    );
    let b = Arc::new(FakeBackend::new());
    snapshot_with(&b, &[(sets::PICKET_G4, None, "1.1.1.1", 100)]);
    b.st().uptime = Some(Duration::ZERO);
    boot(&b);
    assert_eq!(
        b.members(sets::PICKET_G4),
        vec![(Elem::ip(ip("1.1.1.1")), Some(100))],
        "never more than at stop"
    );
}

#[test]
fn snapshot_not_restored_when_clock_is_earlier() {
    let b = Arc::new(FakeBackend::new());
    snapshot_with(&b, &[(sets::PICKET_G4, None, "1.1.1.1", 100)]);
    b.st().wall_ms -= 5_000;
    boot(&b);
    assert!(b.members(sets::PICKET_G4).is_empty());
    assert!(!b.st().files.contains_key(SNAP_FILE));
}

#[test]
fn snapshot_not_restored_after_a_helper_restart() {
    // The kernel's sets survived (a helper restart, not a reboot): they are newer.
    let b = Arc::new(FakeBackend::new());
    for d in &SETS {
        b.ipset_create(&d.spec()).unwrap();
    }
    snapshot_with(&b, &[(sets::PICKET_G4, None, "1.1.1.1", 100)]);
    boot(&b);
    assert!(b.members(sets::PICKET_G4).is_empty());
    assert!(!b.st().files.contains_key(SNAP_FILE), "deleted either way");
}

#[test]
fn snapshot_entries_keep_ageing_while_the_restore_runs() {
    // edge-firewall.md §4 "Restore": each entry is added with what is left of its timeout when
    // it is added, so time spent restoring neither extends later entries nor brings back those
    // that ran out meanwhile. 2,000 entries are four batches; each takes 3 s here.
    let b = Arc::new(FakeBackend::new());
    let dsts: Vec<String> = (0..2000u32)
        .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
        .collect();
    let entries: Vec<(&'static str, Option<&str>, &str, u32)> = dsts
        .iter()
        .enumerate()
        .map(|(i, d)| (sets::PICKET_G4, None, d.as_str(), if i >= 1900 { 15 } else { 30 }))
        .collect();
    snapshot_with(&b, &entries);
    b.st().wall_ms += 10_000;
    b.st().uptime = Some(Duration::from_secs(5));
    b.st().add_ctl_delay = Duration::from_secs(3);
    boot(&b);
    b.st().add_ctl_delay = Duration::ZERO;
    let m = b.members(sets::PICKET_G4);
    // 12 s after the restore began, 22 s after writing: every 30 s entry has 8 s left, whichever
    // batch it was in; the 15 s ones in the last batch had run out before it was added.
    assert_eq!(m.len(), 1900);
    assert!(m.iter().all(|(_, t)| *t == Some(8)), "{:?}", &m[1800..]);
}

#[test]
fn shutdown_writes_remaining_timeouts() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.ipset_add(&[SetOp {
        set: sets::PICKET_G4,
        elem: Elem::ip(ip("9.9.9.9")),
        timeout: Some(120),
    }]);
    g.b.advance(Duration::from_secs(20));
    g.e.shutdown();
    let snap: serde_json::Value = serde_json::from_slice(&g.b.st().files[SNAP_FILE]).unwrap();
    assert_eq!(snap["version"], 1);
    assert_eq!(snap["written_at_ms"], g.b.wall_ms());
    let g4 = snap["sets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["set"] == "picket-g4")
        .unwrap();
    assert_eq!(g4["entries"], serde_json::json!([[null, "9.9.9.9", 100]]));
}

// ---- apply ---------------------------------------------------------------------------------------

#[test]
fn apply_makes_static_and_exempt_sets_match_exactly() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = vec![
        "192.168.1.5".into(),
        "10.0.0.0/8".into(),
        "0.0.0.0/0".into(),
        "fd00::/8".into(),
    ];
    r.exempt = vec!["192.168.1.50/32".into()];
    let resp = g.apply(&r);
    assert!(resp.ok && resp.rules_ok, "{resp:?}");
    let s4: Vec<String> =
        g.b.members(sets::STATIC4)
            .iter()
            .map(|(e, _)| format!("{}/{}", e.ip, e.cidr.unwrap()))
            .collect();
    assert_eq!(
        s4,
        vec!["0.0.0.0/1", "10.0.0.0/8", "128.0.0.0/1", "192.168.1.5/32"]
    );
    assert_eq!(g.b.members(sets::STATIC6).len(), 1);
    assert_eq!(g.b.members(sets::EXEMPT4).len(), 1);
    // Unlisted entries are deleted.
    r.always_reachable = vec!["10.0.0.0/8".into()];
    r.exempt = vec![];
    g.apply(&r);
    assert_eq!(g.b.members(sets::STATIC4).len(), 1);
    assert!(g.b.members(sets::STATIC6).is_empty());
    assert!(g.b.members(sets::EXEMPT4).is_empty());
    // Persisted in normalised form.
    let file: RulesFile = serde_json::from_slice(&g.b.st().files[RULES_FILE]).unwrap();
    assert_eq!(
        file.apply.unwrap().always_reachable,
        vec!["10.0.0.0/8".to_string()]
    );
}

fn nets(b: &FakeBackend, set: &str) -> Vec<String> {
    b.members(set)
        .iter()
        .map(|(e, _)| format!("{}/{}", e.ip, e.cidr.unwrap()))
        .collect()
}

/// #175: an exemption replaced by another keeps the set's entry count. A read of the set that
/// fails during that `apply` must not let the next pass take the matching count for matching
/// members: the set stays pending, and is compared at every pass, until a comparison succeeds.
#[test]
fn a_failed_read_keeps_a_replaced_exemption_pending_until_the_members_are_compared() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.exempt = vec!["192.168.1.50/32".into()];
    r.always_reachable = vec!["10.0.0.0/8".into()];
    assert!(g.apply(&r).rules_ok);
    assert_eq!(nets(&g.b, sets::EXEMPT4), ["192.168.1.50/32"]);

    // The exemption is replaced by another (one member before, one after) while the set can't
    // be read.
    g.b.st().list_fail.push(sets::EXEMPT4.into());
    r.exempt = vec!["192.168.1.60/32".into()];
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .iter()
            .any(|p| p.starts_with("entries:picket-exempt4:")),
        "{resp:?}"
    );
    assert_eq!(
        nets(&g.b, sets::EXEMPT4),
        ["192.168.1.50/32"],
        "the old one is still in"
    );

    // The next re-assert still can't read it: not healthy, though the count matches.
    g.b.advance(Duration::from_secs(2));
    let rep = g.e.pass(Mode::Reassert);
    assert!(!rep.rules_ok, "{rep:?}");
    assert!(!g.shared.snapshot().rules_ok);

    // Once the read works, the very next pass (not the next full check) replaces the member.
    g.b.st().list_fail.clear();
    g.b.advance(Duration::from_secs(2));
    let rep = g.e.pass(Mode::Reassert);
    assert_eq!(nets(&g.b, sets::EXEMPT4), ["192.168.1.60/32"]);
    assert!(rep.rules_ok, "{rep:?}");
    assert!(g.shared.snapshot().rules_ok);
}

/// #175, the write side: a replacement whose add and delete both fail leaves the count as it
/// was. The set is compared again at the next pass.
#[test]
fn a_failed_write_keeps_a_replaced_static_entry_pending_until_it_lands() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = vec!["10.0.0.0/8".into()];
    assert!(g.apply(&r).rules_ok);
    g.b.st().ctl_write_fail.push(sets::STATIC4.into());
    r.always_reachable = vec!["172.16.0.0/12".into()];
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert_eq!(nets(&g.b, sets::STATIC4), ["10.0.0.0/8"]);
    g.b.st().ctl_write_fail.clear();
    g.b.advance(Duration::from_secs(2));
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{rep:?}");
    assert_eq!(nets(&g.b, sets::STATIC4), ["172.16.0.0/12"]);
}

/// The count shortcut still saves the listing once the members were compared: between full
/// checks a set whose count matches isn't listed, and the full check comes a minute after the
/// last comparison that succeeded.
#[test]
fn a_compared_set_is_listed_again_only_at_the_full_check() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.exempt = vec!["192.168.1.50/32".into()];
    assert!(g.apply(&r).rules_ok);
    // A member swapped behind the helper's back keeps the count: found at the full check.
    g.b.st().sets.get_mut(sets::EXEMPT4).unwrap().members.clear();
    g.b.ipset_add(&[SetOp {
        set: sets::EXEMPT4,
        elem: net("192.168.1.99/32"),
        timeout: None,
    }]);
    g.b.advance(Duration::from_secs(2));
    assert!(g.e.pass(Mode::Reassert).rules_ok);
    assert_eq!(nets(&g.b, sets::EXEMPT4), ["192.168.1.99/32"], "not listed yet");
    g.b.advance(Duration::from_secs(60));
    assert!(g.e.pass(Mode::Reassert).rules_ok);
    assert_eq!(nets(&g.b, sets::EXEMPT4), ["192.168.1.50/32"]);
}

#[test]
fn invalid_apply_is_rejected_and_not_persisted() {
    let mut g = unifi("filter-block-all-reject.rules");
    let before = g.b.st().files.get(RULES_FILE).cloned();
    for bad in [
        req(&[("br0+", FwMode::Enforce)]),
        req(&[("br0 -j ACCEPT", FwMode::Enforce)]),
        ApplyRequest {
            always_reachable: vec!["10.0.0.0/33".into()],
            ..lan()
        },
    ] {
        let e = g.e.apply(&bad).unwrap_err();
        assert_eq!(e.code, "invalid");
    }
    assert_eq!(g.b.st().files.get(RULES_FILE).cloned(), before);
}

#[test]
fn unlisted_jumps_are_deleted() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    // A stray jump to Picket's chain elsewhere (an older config, or by hand).
    let mut t = g.b.table(Family::V4, TableName::Filter);
    t.chains
        .iter_mut()
        .find(|c| c.name == "UBIOS_LAN_LAN_USER")
        .unwrap()
        .rules
        .insert(0, ("-i br5 -j PICKET-FWD".into(), 0));
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    let all: Vec<String> =
        g.b.table(Family::V4, TableName::Filter)
            .chains
            .iter()
            .flat_map(|c| c.rules.iter().map(|r| r.0.clone()))
            .collect();
    assert_eq!(
        all.iter().filter(|r| r.contains("-j PICKET-")).count(),
        1,
        "{all:#?}"
    );
}

// ---- disable / enable ----------------------------------------------------------------------------

#[test]
fn disable_removes_jumps_keeps_sets_and_chains_and_survives_restart() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let _ = g.take_events();
    let r = g.e.disable();
    assert!(r.conditions.helper_disabled && !r.rules_ok);
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET")));
    assert!(!g.chain(Family::V6, WAN).iter().any(|x| x.contains("PICKET")));
    assert_eq!(g.chain(Family::V4, FWD), chain_rules(Family::V4, FWD));
    assert_eq!(g.b.st().sets.len(), 8);
    assert!(
        g.take_events().conditions.unwrap().helper_disabled,
        "conditions sent on disable"
    );
    // A second disable sends conditions again.
    g.e.disable();
    assert!(g.take_events().conditions.is_some());
    // UniFi re-provisions: nothing is repaired; apply doesn't add jumps either.
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    g.e.pass(Mode::Reassert);
    g.apply(&lan());
    assert!(!g.chain(Family::V4, WAN).iter().any(|x| x.contains("PICKET")));
    assert!(g.take_events().repaired.is_none());
    // The flag survives a restart.
    let file: RulesFile = serde_json::from_slice(&g.b.st().files[RULES_FILE]).unwrap();
    assert!(file.disabled);
    let mut e2 = Engine::new(g.b.clone(), Shared::new(), Platform::Unifi);
    assert!(e2.startup().conditions.helper_disabled);
    // Enable re-adds the jumps (the chains came back too).
    let r = e2.enable();
    assert!(r.rules_ok && !r.conditions.helper_disabled, "{r:?}");
    assert!(
        g.chain(Family::V4, WAN)
            .iter()
            .any(|x| x == "-i br0 -j PICKET-FWD")
    );
}

#[test]
fn enable_after_disabled_boot_reports_created_sets() {
    let b = Arc::new(FakeBackend::new());
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    let file = RulesFile {
        version: 1,
        disabled: true,
        apply: Some(lan()),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    let shared = Shared::new();
    let m = shared.subscribe();
    let mut e = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
    e.startup();
    e.enable();
    let ev = m.take().repaired.expect("rules_repaired");
    let mut sets_: Vec<String> = ev.recreated_sets.clone();
    sets_.sort();
    assert_eq!(sets_, vec!["picket-g4", "picket-g6", "picket4", "picket6"]);
}

// ---- re-assert -----------------------------------------------------------------------------------

#[test]
fn reprovisioning_is_repaired_and_reported() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let _ = g.take_events();
    // UniFi rewrites its chains (our chains survive, the jumps are gone).
    let mut t = g.b.table(Family::V4, TableName::Filter);
    for c in &mut t.chains {
        c.rules.retain(|(r, _)| !r.contains("-j PICKET-"));
    }
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    g.b.advance(Duration::from_millis(1500));
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok);
    let ev = g.take_events().repaired.expect("rules_repaired");
    let mut missing = ev.missing.clone();
    missing.sort();
    assert_eq!(missing, vec!["jump4:br0", "jump4:br10"]);
    assert!(ev.recreated_sets.is_empty());
    assert_eq!(ev.gap_ms, 1500);
    assert!(g.shared.snapshot().last_repair.is_some());
}

#[test]
fn wiped_table_and_lost_set_are_recreated() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let _ = g.take_events();
    // A full rewrite drops our chains too, and the unreferenced set is cleaned up.
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    g.b.ipset_add(&[SetOp {
        set: sets::PICKET4,
        elem: Elem::host_pair(ip("192.168.1.2"), ip("1.1.1.1")),
        timeout: Some(100),
    }]);
    g.b.destroy_behind_back(sets::PICKET4);
    g.b.advance(Duration::from_secs(2));
    g.e.pass(Mode::Reassert);
    let ev = g.take_events().repaired.expect("rules_repaired");
    assert_eq!(ev.recreated_sets, vec!["picket4".to_string()]);
    for x in [
        "set:picket4",
        "chain4:PICKET-FWD",
        "chain4:PICKET-MON",
        "jump4:br0",
    ] {
        assert!(ev.missing.contains(&x.to_string()), "{x} in {:?}", ev.missing);
    }
    assert!(g.b.members(sets::PICKET4).is_empty(), "recreated empty");
    assert_eq!(g.chain(Family::V4, FWD), chain_rules(Family::V4, FWD));
}

#[test]
fn lock_timeout_is_retried_at_the_next_reassert() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.push_restore_error(ExecError::LockTimeout);
    let r = g.apply(&lan());
    assert!(r.ok);
    assert!(!r.rules_ok);
    assert!(
        r.pending.contains(&"restore4:lock_timeout".to_string()),
        "{:?}",
        r.pending
    );
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{:?}", rep.pending);
    assert!(
        g.chain(Family::V4, WAN)
            .iter()
            .any(|x| x == "-i br0 -j PICKET-FWD")
    );
}

#[test]
fn lock_permission_error_is_not_a_timeout() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.push_restore_error(ExecError::LockPermission(
        "Fatal: can't open lock file /run/xtables.lock: Permission denied".into(),
    ));
    let r = g.apply(&lan());
    assert!(
        r.pending.contains(&"restore4:lock_permission".to_string()),
        "{:?}",
        r.pending
    );
    assert!(!r.pending.iter().any(|p| p.contains("lock_timeout")));
    assert!(
        g.shared
            .snapshot()
            .pending
            .contains(&"restore4:lock_permission".to_string())
    );
}

// ---- counters ------------------------------------------------------------------------------------

#[test]
fn reject_counters_grow_per_client_and_restart_from_zero() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let last = chain_rules(Family::V4, FWD).len() - 1;
    g.b.set_counter(Family::V4, FWD, last, 10);
    g.b.set_counter(Family::V6, MON, chain_rules(Family::V6, MON).len() - 1, 3);
    g.e.pass(Mode::Reassert);
    let take = |g: &Env, uid| g.shared.counters.lock().unwrap().take_growth(uid);
    assert_eq!(take(&g, 1000), (10, 3));
    g.b.set_counter(Family::V4, FWD, last, 25);
    g.e.pass(Mode::Reassert);
    assert_eq!(take(&g, 1000), (15, 0));
    // The chain is rewritten (wiped by UniFi): the re-added rule counts from zero.
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    g.e.pass(Mode::Reassert);
    g.b.set_counter(Family::V4, FWD, last, 4);
    g.e.pass(Mode::Reassert);
    assert_eq!(take(&g, 1000), (4, 0));
}

#[test]
fn set_at_eighty_percent_raises_set_full() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let _ = g.take_events();
    // Shrink picket-g4 to 10 for the test, then fill 8.
    g.b.st().sets.get_mut(sets::PICKET_G4).unwrap().maxelem = 10;
    let ops: Vec<SetOp> = (1..=8)
        .map(|i| SetOp {
            set: sets::PICKET_G4,
            elem: Elem::ip(ip(&format!("1.1.1.{i}"))),
            timeout: Some(100),
        })
        .collect();
    g.b.ipset_add(&ops);
    // The set no longer matches its definition (maxelem): the helper reports it rather than
    // replacing a referenced set.
    let rep = g.e.pass(Mode::Reassert);
    assert!(
        rep.pending
            .iter()
            .any(|p| p.starts_with("set:picket-g4:incompatible")),
        "{:?}",
        rep.pending
    );
}

#[test]
fn set_full_event_from_fill() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let _ = g.take_events();
    let n = (sets::MAXELEM as u64 * 4).div_ceil(5) as u32; // 80 %, rounded up
    let ops: Vec<SetOp> = (0..n)
        .map(|i| SetOp {
            set: sets::PICKET_G4,
            elem: Elem::ip(std::net::Ipv4Addr::from(0x0b00_0000 + i).into()),
            timeout: Some(100),
        })
        .collect();
    g.b.ipset_add(&ops);
    g.e.pass(Mode::Reassert);
    let p = g.take_events();
    assert!(p.set_full.contains("picket-g4"), "{p:?}");
    let s = g.shared.snapshot().sets;
    assert_eq!(
        s.iter().find(|x| x.name == "picket-g4").unwrap().entries,
        n as u64
    );
    // Edge-triggered: not again while it stays high.
    g.e.pass(Mode::Reassert);
    assert!(g.take_events().set_full.is_empty());
}

// ---- redirect ------------------------------------------------------------------------------------

fn with_nat(nat4: &str, nat6: &str, ipv6: bool) -> Vec<String> {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx(nat4));
    g.b.set_table(Family::V6, TableName::Nat, &fx(nat6));
    let mut r = lan();
    r.redirect = Some(redirect(ipv6));
    g.apply(&r).conditions.redirect_missing
}

#[test]
fn redirect_present_and_missing() {
    assert!(with_nat("nat-redirect-present.rules", "nat6-redirect-present.rules", true).is_empty());
    assert_eq!(
        with_nat("nat-redirect-missing.rules", "nat6-redirect-present.rules", true),
        vec!["ipv4"]
    );
    assert_eq!(
        with_nat("nat-redirect-present.rules", "nat6-redirect-missing.rules", true),
        vec!["ipv6"]
    );
    // With ipv6: false only IPv4 is checked.
    assert!(with_nat("nat-redirect-present.rules", "nat6-redirect-missing.rules", false).is_empty());
}

#[test]
fn redirect_aimed_elsewhere_is_missing() {
    assert_eq!(
        with_nat(
            "nat-redirect-elsewhere.rules",
            "nat6-redirect-present.rules",
            true
        ),
        vec!["ipv4"]
    );
}

#[test]
fn redirect_shadowing_in_both_directions() {
    // An earlier DNAT to another resolver shadows the correct rule: missing.
    assert_eq!(
        with_nat("nat-redirect-shadowed.rules", "nat6-redirect-present.rules", true),
        vec!["ipv4"]
    );
    // A wrong rule after the correct one is shadowed by it: present.
    assert!(
        with_nat(
            "nat-redirect-shadowing.rules",
            "nat6-redirect-present.rules",
            true
        )
        .is_empty()
    );
}

#[test]
fn redirect_source_matches_are_honoured() {
    assert_eq!(
        with_nat(
            "nat-redirect-source-limited.rules",
            "nat6-redirect-present.rules",
            true
        ),
        vec!["ipv4"]
    );
    assert!(
        with_nat(
            "nat-redirect-subnet-scoped.rules",
            "nat6-redirect-present.rules",
            true
        )
        .is_empty()
    );
    // IPv6 rules scoped to the networks' prefixes miss link-local clients (br0 holds fe80::1/64;
    // edge-unifi.md §3).
    assert_eq!(
        with_nat(
            "nat-redirect-subnet-scoped.rules",
            "nat6-redirect-subnet-scoped.rules",
            true
        ),
        vec!["ipv6"]
    );
}

#[test]
fn redirect_check_of_a_fanned_out_nat_table_is_quick() {
    // 12 chains each jumping 6 times to the next (README "Untrusted input": never stalls).
    let start = std::time::Instant::now();
    assert!(
        with_nat(
            "nat-redirect-jump-fan-out.rules",
            "nat6-redirect-present.rules",
            true
        )
        .is_empty()
    );
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
}

#[test]
fn ipv6_dns_reject_installed_with_ipv6_false() {
    let mut g = unifi("filter-block-all-reject.rules");
    // UniFi's hook chains in ip6tables.
    let mut six = fx("filter6-block-all-reject.rules");
    six.push_str("-A UBIOS_INPUT_USER_HOOK -p udp -m udp --dport 67 -j ACCEPT\n");
    g.b.set_table(Family::V6, TableName::Filter, &six);
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = Some(redirect(false));
    let resp = g.apply(&r);
    assert!(resp.rules_ok, "{resp:?}");
    assert_eq!(g.chain(Family::V6, DNS6), chain_rules(Family::V6, DNS6));
    let input = g.chain(Family::V6, "UBIOS_INPUT_USER_HOOK");
    assert_eq!(input.len(), 5);
    assert!(
        input[..4].iter().all(|x| x.ends_with("-j PICKET-DNS6")),
        "first in the hook: {input:#?}"
    );
    let fwd = g.chain(Family::V6, "UBIOS_FORWARD_USER_HOOK");
    assert_eq!(fwd.len(), 6);
    assert!(fwd.contains(&"-i br0 -p tcp -m tcp --dport 853 -j PICKET-DNS6".to_string()));
    assert!(
        !g.b.table(Family::V4, TableName::Filter)
            .chains
            .iter()
            .any(|c| c.name == DNS6)
    );
    // UniFi puts a rule first: the reject jumps move back to the top.
    let mut t = g.b.table(Family::V6, TableName::Filter);
    t.chains
        .iter_mut()
        .find(|c| c.name == "UBIOS_INPUT_USER_HOOK")
        .unwrap()
        .rules
        .insert(0, ("-j ACCEPT".into(), 0));
    g.b.st().tables.insert((Family::V6, TableName::Filter), t);
    g.e.pass(Mode::Reassert);
    let input = g.chain(Family::V6, "UBIOS_INPUT_USER_HOOK");
    assert!(
        input[..4].iter().all(|x| x.ends_with("-j PICKET-DNS6")),
        "{input:#?}"
    );
    // Back to ipv6: true: the reject and its chain go.
    r.redirect = Some(redirect(true));
    g.apply(&r);
    assert!(
        !g.b.table(Family::V6, TableName::Filter)
            .chains
            .iter()
            .any(|c| c.name == DNS6)
    );
    assert!(
        !g.chain(Family::V6, "UBIOS_INPUT_USER_HOOK")
            .iter()
            .any(|x| x.contains("PICKET"))
    );
}

#[test]
fn dns6_reject_stays_above_the_firewall_jump_on_debian() {
    // edge-firewall.md §2, §4: on a Debian FORWARD holding only its final REJECT, the IPv6 DNS
    // reject and the firewall jump are adjacent; a PICKET-FWD jump moved above them would
    // accept DNS to a granted or static destination before the reject. Re-assert repairs it.
    let b = Arc::new(FakeBackend::new());
    for f in Family::BOTH {
        b.set_table(
            f,
            TableName::Filter,
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A FORWARD -j REJECT\n",
        );
    }
    let shared = Shared::new();
    let events = shared.subscribe();
    let mut e = Engine::new(b.clone(), shared, Platform::Debian);
    e.startup();
    let mut r = req(&[("eth1", FwMode::Enforce)]);
    r.redirect = Some(picket_api::helper::RedirectCheck {
        interfaces: vec!["eth1".into()],
        port: 5335,
        ipv6: false,
    });
    assert!(e.apply(&r).unwrap().rules_ok);
    let fwd = b.rules(Family::V6, "FORWARD");
    assert!(fwd[..3].iter().all(|x| x.ends_with("-j PICKET-DNS6")), "{fwd:#?}");
    assert_eq!(fwd[3], "-i eth1 -j PICKET-FWD");
    let _ = events.take();
    // The firewall jump lands first, behind the helper's back.
    let mut t = b.table(Family::V6, TableName::Filter);
    let c = t.chains.iter_mut().find(|c| c.name == "FORWARD").unwrap();
    let j = c.rules.remove(3);
    c.rules.insert(0, j);
    b.st().tables.insert((Family::V6, TableName::Filter), t);
    b.advance(Duration::from_secs(2));
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{rep:?}");
    assert!(
        rep.repaired.contains(&"moved-dns6:eth1".to_string()),
        "{:?}",
        rep.repaired
    );
    let fwd = b.rules(Family::V6, "FORWARD");
    assert!(fwd[..3].iter().all(|x| x.ends_with("-j PICKET-DNS6")), "{fwd:#?}");
    assert_eq!(fwd[3], "-i eth1 -j PICKET-FWD");
    assert!(events.take().repaired.is_some());
}

#[test]
fn unchanged_rules_are_not_rewritten() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    g.b.st().files.insert(RULES_FILE.into(), b"sentinel".to_vec());
    // Same rules again: no write (the sentinel stays).
    g.apply(&lan());
    assert_eq!(g.b.st().files[RULES_FILE], b"sentinel");
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert_ne!(g.b.st().files[RULES_FILE], b"sentinel");
}

#[test]
fn nat_read_failure_is_pending_but_not_a_rules_problem() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    g.b.set_table(Family::V6, TableName::Nat, &fx("nat6-redirect-present.rules"));
    let mut r = lan();
    r.redirect = Some(redirect(true));
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    g.b.st().save_fail = vec![(Family::V4, TableName::Nat), (Family::V6, TableName::Nat)];
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{:?}", rep.pending);
    assert!(
        rep.pending.contains(&"nat4:exec_timeout".to_string()),
        "{:?}",
        rep.pending
    );
    // The last known redirect state holds rather than flapping.
    assert!(rep.conditions.redirect_missing.is_empty());
}

// ---- persistence, restarts and the redirect check's addresses ------------------------------------

#[test]
fn failed_rules_write_is_retried_at_each_reassert() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.st().write_fail = true;
    let r = g.apply(&lan());
    assert!(r.ok && r.rules_ok, "{r:?}");
    assert!(r.pending.contains(&"persist".to_string()), "{:?}", r.pending);
    assert!(!g.b.st().files.contains_key(RULES_FILE));
    // Still failing: still pending, and `status` says so.
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.pending.contains(&"persist".to_string()), "{:?}", rep.pending);
    assert!(rep.rules_ok, "the kernel objects are all in place");
    assert!(g.shared.snapshot().pending.contains(&"persist".to_string()));
    // The disk recovers: the next re-assert writes the file.
    g.b.st().write_fail = false;
    let rep = g.e.pass(Mode::Reassert);
    assert!(!rep.pending.iter().any(|p| p == "persist"), "{:?}", rep.pending);
    let file: RulesFile = serde_json::from_slice(&g.b.st().files[RULES_FILE]).unwrap();
    assert_eq!(file.apply.unwrap().interfaces.len(), 2);
    // A `disable` whose write fails is retried too, so the flag still survives a restart.
    g.b.st().write_fail = true;
    assert!(g.e.disable().pending.contains(&"persist".to_string()));
    g.b.st().write_fail = false;
    g.e.pass(Mode::Reassert);
    let file: RulesFile = serde_json::from_slice(&g.b.st().files[RULES_FILE]).unwrap();
    assert!(file.disabled);
}

#[test]
fn rules_json_is_applied_at_start_after_a_reboot() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = vec!["192.0.2.10".into(), "0.0.0.0/0".into()];
    r.exempt = vec!["fd00::5".into()];
    g.apply(&r);
    let saved = g.b.st().files[RULES_FILE].clone();
    // A reboot: UniFi's tables without Picket's chains or jumps, and no sets.
    let b = Arc::new(FakeBackend::new());
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    b.set_table(
        Family::V6,
        TableName::Filter,
        &fx("filter6-block-all-reject.rules"),
    );
    b.st().files.insert(RULES_FILE.into(), saved);
    let mut e = Engine::new(b.clone(), Shared::new(), Platform::Unifi);
    let rep = e.startup();
    assert!(rep.rules_ok, "{:?}", rep.pending);
    for f in [Family::V4, Family::V6] {
        let rules = b.rules(f, WAN);
        assert!(rules.contains(&"-i br0 -j PICKET-FWD".to_string()), "{rules:#?}");
        assert!(rules.contains(&"-i br10 -j PICKET-MON".to_string()));
    }
    assert_eq!(b.members(sets::STATIC4).len(), 3);
    assert_eq!(b.members(sets::EXEMPT6).len(), 1);
}

#[test]
fn lost_static_set_is_recreated_and_refilled() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = vec!["10.0.0.0/8".into(), "192.0.2.10".into()];
    g.apply(&r);
    let _ = g.take_events();
    g.b.destroy_behind_back(sets::STATIC4);
    g.b.advance(Duration::from_secs(2));
    g.e.pass(Mode::Reassert);
    let ev = g.take_events().repaired.expect("rules_repaired");
    assert!(ev.missing.contains(&"set:picket-static4".to_string()), "{ev:?}");
    assert!(
        ev.recreated_sets.is_empty(),
        "only timed sets are re-sent by the edge"
    );
    assert_eq!(
        g.b.members(sets::STATIC4).len(),
        2,
        "the helper refills it itself"
    );
}

#[test]
fn timed_set_first_created_after_startup_is_named_in_recreated_sets() {
    // edge-firewall.md §4 "Re-assert": a missing set is recreated empty and named in
    // `recreated_sets`, also when creating it failed at start-up, so the edge re-sends its
    // entries for it now rather than at its 10-minute reconcile.
    let b = Arc::new(FakeBackend::new());
    b.st().create_fail = vec![sets::PICKET4.into()];
    let shared = Shared::new();
    let events = shared.subscribe();
    let mut e = Engine::new(b.clone(), shared, Platform::Debian);
    let rep = e.startup();
    assert!(
        rep.pending.contains(&"set:picket4:netlink_timeout".to_string()),
        "{:?}",
        rep.pending
    );
    let _ = events.take();
    b.st().create_fail.clear();
    b.advance(Duration::from_secs(2));
    let rep = e.pass(Mode::Reassert);
    assert_eq!(rep.recreated, vec!["picket4".to_string()]);
    let ev = events.take().repaired.expect("rules_repaired");
    assert_eq!(ev.recreated_sets, vec!["picket4".to_string()]);
    // Seen in place from now on: an ordinary pass names nothing.
    assert!(e.pass(Mode::Reassert).recreated.is_empty());
}

#[test]
fn corrupt_rules_and_snapshot_files_are_survived() {
    let b = Arc::new(FakeBackend::new());
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    b.st().files.insert(RULES_FILE.into(), b"{not json".to_vec());
    let wall = b.st().wall_ms;
    let snap = format!(
        r#"{{"version":1,"written_at_ms":{wall},"sets":[{{"set":"picket4","entries":[["192.168.1.10","1.1.1.1",300],[null,5]]}}]}}"#
    );
    b.st().files.insert(SNAP_FILE.into(), snap.into_bytes());
    let mut e = Engine::new(b.clone(), Shared::new(), Platform::Unifi);
    let rep = e.startup();
    assert!(
        e.desired().interfaces.is_empty(),
        "no rules from a corrupt rules.json"
    );
    assert!(rep.rules_ok, "{:?}", rep.pending);
    // What parsed before the malformed entry is restored; the snapshot is deleted either way.
    assert_eq!(b.members(sets::PICKET4).len(), 1);
    assert!(!b.st().files.contains_key(SNAP_FILE));
}

#[test]
fn snapshot_leaves_out_members_picket_never_adds() {
    let mut g = unifi("filter-block-all-reject.rules");
    let wide = Elem {
        ip: ip("10.9.0.0"),
        cidr: Some(24),
        ip2: Some(ip("1.1.1.1")),
        cidr2: Some(32),
    };
    for elem in [wide, Elem::host_pair(ip("192.168.1.10"), ip("1.1.1.1"))] {
        assert!(
            g.b.ipset_add(&[SetOp {
                set: sets::PICKET4,
                elem,
                timeout: Some(100)
            }])[0]
                .is_ok()
        );
    }
    g.e.shutdown();
    let snap: serde_json::Value = serde_json::from_slice(&g.b.st().files[SNAP_FILE]).unwrap();
    let p4 = snap["sets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["set"] == "picket4")
        .unwrap();
    assert_eq!(
        p4["entries"],
        serde_json::json!([["192.168.1.10", "1.1.1.1", 100]])
    );
}

#[test]
fn disable_removes_the_ipv6_dns_reject_too() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = Some(redirect(false));
    g.apply(&r);
    let hooks = ["UBIOS_INPUT_USER_HOOK", "UBIOS_FORWARD_USER_HOOK"];
    for h in hooks {
        assert!(
            g.chain(Family::V6, h)
                .iter()
                .any(|x| x.ends_with("-j PICKET-DNS6"))
        );
    }
    g.e.disable();
    for h in hooks {
        assert!(
            !g.chain(Family::V6, h).iter().any(|x| x.contains("PICKET")),
            "{h}"
        );
    }
    assert_eq!(
        g.chain(Family::V6, DNS6),
        chain_rules(Family::V6, DNS6),
        "the chain stays"
    );
    g.e.enable();
    for h in hooks {
        assert!(
            g.chain(Family::V6, h)
                .iter()
                .any(|x| x.ends_with("-j PICKET-DNS6"))
        );
    }
}

#[test]
fn gateway_addresses_are_cached_between_redirect_checks() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    g.b.set_table(Family::V6, TableName::Nat, &fx("nat6-redirect-present.rules"));
    let mut r = lan();
    r.redirect = Some(redirect(true));
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    let reads = g.b.st().addr_reads;
    // The 2 s checks reuse the addresses for a minute.
    for _ in 0..20 {
        g.b.advance(Duration::from_secs(2));
        assert!(g.e.pass(Mode::Reassert).conditions.redirect_missing.is_empty());
    }
    assert_eq!(g.b.st().addr_reads, reads);
    g.b.advance(Duration::from_secs(25));
    g.e.pass(Mode::Reassert);
    assert_eq!(g.b.st().addr_reads, reads + 1, "re-read after a minute");
    // The gateway is renumbered and the rule follows: the stale addresses would call it
    // missing, so they are read again before the redirect is reported.
    let nat = fx("nat-redirect-present.rules").replace("192.0.2.1:", "192.0.2.254:");
    g.b.set_table(Family::V4, TableName::Nat, &nat);
    for a in g.b.st().addrs.iter_mut() {
        if a.addr == ip("192.0.2.1") {
            a.addr = ip("192.0.2.254");
        }
    }
    g.b.advance(Duration::from_secs(12));
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.conditions.redirect_missing.is_empty(), "{:?}", rep.conditions);
    assert_eq!(g.b.st().addr_reads, reads + 2);
    // A rule that is really gone doesn't make every 2 s check re-read them.
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-missing.rules"));
    for _ in 0..4 {
        g.b.advance(Duration::from_secs(2));
        assert_eq!(g.e.pass(Mode::Reassert).conditions.redirect_missing, vec!["ipv4"]);
    }
    assert_eq!(g.b.st().addr_reads, reads + 2);
}

// ---- UniFi's local networks (issue #47) ------------------------------------------------------

use picket_api::helper::{LocalDst, MAX_LOCAL_DST_NETS};
use picket_edge_helper::ipset::{SetFamily, SetType};

const LOCAL4: &str = "UBIOS_local_zoned_subnets";
const LOCAL6: &str = "UBIOS6_local_zoned_subnets";

fn net(s: &str) -> Elem {
    let (a, l) = s.split_once('/').unwrap();
    Elem::net(ip(a), l.parse().unwrap())
}

fn put(b: &FakeBackend, name: &str, t: SetType, fam: SetFamily, members: &[(&str, bool)]) {
    let m: Vec<(Elem, bool)> = members.iter().map(|(s, n)| (net(s), *n)).collect();
    b.put_set(name, t, fam, &m);
}

/// UniFi's two sets: the NAS VLAN, a routed network no gateway interface is on, IPv6.
fn local_sets(b: &FakeBackend) {
    put(
        b,
        LOCAL4,
        SetType::HashNet,
        SetFamily::Inet,
        &[
            ("192.168.20.0/24", false),
            ("10.99.0.0/16", false),
            ("192.168.1.0/24", false),
        ],
    );
    put(
        b,
        LOCAL6,
        SetType::HashNet,
        SetFamily::Inet6,
        &[("fd00:20::/64", false)],
    );
}

fn local_of<'a>(c: &'a [LocalDst], iface: &str, family: &str) -> &'a LocalDst {
    c.iter()
        .find(|l| l.interface == iface && l.family == family)
        .unwrap_or_else(|| panic!("no {iface} {family} in {c:#?}"))
}

#[test]
fn unifi_local_networks_are_reported_per_enforce_interface_and_family() {
    let mut g = unifi("filter-block-all-reject.rules");
    local_sets(&g.b);
    let r = g.apply(&lan());
    assert!(r.rules_ok, "{r:?}");
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    let v4 = local_of(&c, "br0", "ipv4");
    assert_eq!(v4.set, LOCAL4);
    assert_eq!(v4.unavailable, None);
    assert_eq!(v4.nets, vec!["10.99.0.0/16", "192.168.1.0/24", "192.168.20.0/24"]);
    let v6 = local_of(&c, "br0", "ipv6");
    assert_eq!(
        (v6.set.as_str(), v6.nets.clone()),
        (LOCAL6, vec!["fd00:20::/64".to_string()])
    );
    // br10 monitors: nothing Picket blocks there, so nothing to exclude.
    assert_eq!(c.len(), 2, "{c:#?}");
    // The same snapshot goes out with the helper's conditions.
    assert_eq!(g.shared.snapshot().conditions.local_dst, c);
}

#[test]
fn local_network_edits_show_at_the_next_pass() {
    let mut g = unifi("filter-block-all-reject.rules");
    local_sets(&g.b);
    g.apply(&lan());
    g.take_events();
    put(
        &g.b,
        LOCAL4,
        SetType::HashNet,
        SetFamily::Inet,
        &[("192.168.30.0/24", false)],
    );
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(local_of(&c, "br0", "ipv4").nets, vec!["192.168.30.0/24"]);
    let ev = g.take_events();
    assert!(ev.conditions.is_some(), "a change is published");
}

#[test]
fn unusable_local_sets_are_reported_and_never_partly_used() {
    let big: Vec<String> = (0..=MAX_LOCAL_DST_NETS)
        .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
        .collect();
    let big: Vec<(&str, bool)> = big.iter().map(|s| (s.as_str(), false)).collect();
    type Make<'a> = Box<dyn Fn(&FakeBackend) + 'a>;
    let cases: Vec<(&str, Make<'_>)> = vec![
        (
            "nomatch",
            Box::new(|b| {
                put(
                    b,
                    LOCAL4,
                    SetType::HashNet,
                    SetFamily::Inet,
                    &[("192.168.0.0/16", false), ("192.168.20.0/24", true)],
                );
            }),
        ),
        (
            "set_type:hash:net,net",
            Box::new(|b| {
                b.put_set(
                    LOCAL4,
                    SetType::HashNetNet,
                    SetFamily::Inet,
                    &[(Elem::host_pair(ip("192.168.20.1"), ip("10.0.0.1")), false)],
                );
            }),
        ),
        (
            "family",
            Box::new(|b| {
                put(
                    b,
                    LOCAL4,
                    SetType::HashNet,
                    SetFamily::Inet6,
                    &[("fd00::/64", false)],
                )
            }),
        ),
        ("read:no_set", Box::new(|_| {})),
        (
            "too_large",
            Box::new(move |b| put(b, LOCAL4, SetType::HashNet, SetFamily::Inet, &big)),
        ),
    ];
    for (want, make) in cases {
        let mut g = unifi("filter-block-all-reject.rules");
        make(&g.b);
        g.apply(&lan());
        let c = g.e.pass(Mode::Reassert).conditions.local_dst;
        let v4 = local_of(&c, "br0", "ipv4");
        assert_eq!(v4.unavailable.as_deref(), Some(want), "{v4:?}");
        assert!(v4.nets.is_empty(), "{want}: {v4:?}");
    }
}

#[test]
fn an_unguarded_jump_into_the_external_chain_makes_local_networks_unavailable() {
    let t = format!(
        "{}-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_ADDRv4_Internal dst -j {WAN}\n",
        fx("filter-block-all-reject.rules")
    );
    let mut g = env(
        Platform::Unifi,
        "filter-block-all-reject.rules",
        "filter6-block-all-reject.rules",
    );
    g.b.set_table(Family::V4, TableName::Filter, &t);
    local_sets(&g.b);
    g.apply(&lan());
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    let v4 = local_of(&c, "br0", "ipv4");
    assert!(
        v4.unavailable
            .as_deref()
            .is_some_and(|u| u.starts_with("layout:")),
        "{v4:?}"
    );
    assert!(v4.nets.is_empty());
    // IPv6 has its own table and keeps its snapshot.
    assert_eq!(local_of(&c, "br0", "ipv6").unavailable, None);
}

#[test]
fn a_table_that_can_not_be_read_drops_that_familys_local_networks() {
    let mut g = unifi("filter-block-all-reject.rules");
    local_sets(&g.b);
    g.apply(&lan());
    assert_eq!(g.e.pass(Mode::Reassert).conditions.local_dst.len(), 2);
    g.b.st().save_fail.push((Family::V4, TableName::Filter));
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 1, "{c:#?}");
    assert_eq!(c[0].family, "ipv6");
}

/// A write whose read-back fails leaves the table unknown: that family's local networks go
/// until a read succeeds again, rather than resting on the read from before the write.
#[test]
fn a_failed_read_back_after_a_write_drops_that_familys_local_networks() {
    let mut g = unifi("filter-block-all-reject.rules");
    local_sets(&g.b);
    g.apply(&lan());
    assert_eq!(g.e.pass(Mode::Reassert).conditions.local_dst.len(), 2);
    // UniFi rewrote the table without Picket's objects: the pass writes them back, and the read
    // that should verify the write fails.
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    g.b.st().fail_reads_after_restore.push(Family::V4);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 1, "{c:#?}");
    assert_eq!(c[0].family, "ipv6");
    g.b.st().save_fail.clear();
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 2, "back once a read succeeds: {c:#?}");
}

/// A restore that fails (here killed at its deadline) may still have committed, so the table is
/// unknown too: that family's local networks go until a later pass reads the table.
#[test]
fn a_failed_restore_drops_that_familys_local_networks() {
    let mut g = unifi("filter-block-all-reject.rules");
    local_sets(&g.b);
    g.apply(&lan());
    assert_eq!(g.e.pass(Mode::Reassert).conditions.local_dst.len(), 2);
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    g.b.push_restore_error(ExecError::Timeout);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 1, "{c:#?}");
    assert_eq!(c[0].family, "ipv6");
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 2, "back once a write is verified: {c:#?}");
}

#[test]
fn debian_reports_no_local_networks() {
    let mut g = env(
        Platform::Debian,
        "filter-debian-final-reject.rules",
        "filter-debian-final-reject.rules",
    );
    local_sets(&g.b);
    g.apply(&lan());
    assert!(g.e.pass(Mode::Reassert).conditions.local_dst.is_empty());
}

#[test]
fn list_set_local_networks_resolve_per_family() {
    // Live UCG-Fiber 6.0.19 layout: both IPv4 and IPv6 match `UBIOS_local_zoned_subnets`, a
    // `list:set` wrapping `UBIOS4local_zoned_subnets` (inet) and `UBIOS6local_zoned_subnets`
    // (inet6).
    let mut g = ucgf(
        "filter-block-all-reject-log-and-flow.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    put(
        &g.b,
        "UBIOS4local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet,
        &[("192.0.2.0/24", false), ("198.51.100.0/24", false)],
    );
    put(
        &g.b,
        "UBIOS6local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet6,
        &[("2001:db8:99::/64", false)],
    );
    g.b.put_list_set(
        "UBIOS_local_zoned_subnets",
        &["UBIOS4local_zoned_subnets", "UBIOS6local_zoned_subnets"],
    );
    let r = g.apply(&req(&[("br0", FwMode::Enforce), ("br99", FwMode::Monitor)]));
    assert!(r.rules_ok, "{r:?}");
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    let v4 = local_of(&c, "br0", "ipv4");
    assert_eq!(v4.set, "UBIOS_local_zoned_subnets");
    assert_eq!(v4.unavailable, None);
    assert_eq!(v4.nets, vec!["192.0.2.0/24", "198.51.100.0/24"]);
    let v6 = local_of(&c, "br0", "ipv6");
    assert_eq!(v6.set, "UBIOS_local_zoned_subnets");
    assert_eq!(v6.unavailable, None);
    assert_eq!(v6.nets, vec!["2001:db8:99::/64"]);
    assert_eq!(c.len(), 2, "{c:#?}");

    // Nested list:set (2 levels deep) and diamond-shaped DAG (shared child reached through two
    // branches) resolve cleanly without false cycle errors or duplicate networks.
    put(
        &g.b,
        "UBIOS4extra",
        SetType::HashNet,
        SetFamily::Inet,
        &[("192.0.2.0/24", false), ("203.0.113.0/24", false)],
    );
    g.b.put_list_set("UBIOS_inner_a", &["UBIOS4local_zoned_subnets", "UBIOS4extra"]);
    g.b.put_list_set("UBIOS_inner_b", &["UBIOS4extra"]);
    g.b.put_list_set(
        "UBIOS_local_zoned_subnets",
        &["UBIOS_inner_a", "UBIOS_inner_b", "UBIOS6local_zoned_subnets"],
    );
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    let v4 = local_of(&c, "br0", "ipv4");
    assert_eq!(v4.unavailable, None);
    assert_eq!(v4.nets, vec!["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]);
    assert_eq!(local_of(&c, "br0", "ipv6").nets, vec!["2001:db8:99::/64"]);
}

#[test]
fn list_set_local_networks_fail_closed_on_unusable_children_cycles_and_limits() {
    use picket_edge_helper::fake::FakeListSet;
    use picket_edge_helper::ipset::SetHeader;

    // 1. A `nomatch` entry in the IPv4 child fails IPv4 closed while IPv6 still succeeds.
    let mut g = ucgf(
        "filter-block-all-reject-flow-only.rules",
        "filter6-block-all-reject-log-and-flow.rules",
    );
    put(
        &g.b,
        "UBIOS4local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet,
        &[("192.0.2.0/24", false), ("192.0.2.128/25", true)],
    );
    put(
        &g.b,
        "UBIOS6local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet6,
        &[("2001:db8:99::/64", false)],
    );
    g.b.put_list_set(
        "UBIOS_local_zoned_subnets",
        &["UBIOS4local_zoned_subnets", "UBIOS6local_zoned_subnets"],
    );
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("nomatch")
    );
    assert!(local_of(&c, "br0", "ipv4").nets.is_empty());
    assert_eq!(local_of(&c, "br0", "ipv6").unavailable, None);
    assert_eq!(local_of(&c, "br0", "ipv6").nets, vec!["2001:db8:99::/64"]);

    // 1b. A `nomatch` flag directly on a `list:set` member fails closed for both families.
    put(
        &g.b,
        "UBIOS4local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet,
        &[("192.0.2.0/24", false)],
    );
    g.b.st().list_sets.insert(
        "UBIOS_local_zoned_subnets".into(),
        FakeListSet {
            type_name: "list:set".into(),
            family: None,
            members: vec![
                ("UBIOS4local_zoned_subnets".into(), true),
                ("UBIOS6local_zoned_subnets".into(), false),
            ],
            undecoded: 0,
        },
    );
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("nomatch")
    );
    assert_eq!(
        local_of(&c, "br0", "ipv6").unavailable.as_deref(),
        Some("nomatch")
    );

    // 2. Family-agnostic unsupported child set (e.g. hash:mac) fails closed for BOTH families
    // (with a clean IPv4 sibling so IPv4 is not masked by `nomatch`).
    g.b.st().list_sets.insert(
        "UBIOS_mac_child".into(),
        FakeListSet {
            type_name: "hash:mac".into(),
            family: None,
            members: vec![],
            undecoded: 0,
        },
    );
    g.b.put_list_set(
        "UBIOS_local_zoned_subnets",
        &["UBIOS4local_zoned_subnets", "UBIOS_mac_child"],
    );
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("set_type:hash:mac")
    );
    assert_eq!(
        local_of(&c, "br0", "ipv6").unavailable.as_deref(),
        Some("set_type:hash:mac")
    );

    // 3. Missing child set fails closed with read:no_set.
    g.b.put_list_set("UBIOS_local_zoned_subnets", &["UBIOS_missing_child"]);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("read:no_set")
    );

    // 4. Undecodable list:set member fails closed.
    g.b.st().list_sets.insert(
        "UBIOS_local_zoned_subnets".into(),
        FakeListSet {
            type_name: "list:set".into(),
            family: None,
            members: vec![("UBIOS6local_zoned_subnets".into(), false)],
            undecoded: 1,
        },
    );
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv6").unavailable.as_deref(),
        Some("undecodable")
    );

    // 5. Cycle in list:set fails closed with list_cycle.
    g.b.put_list_set("UBIOS_local_zoned_subnets", &["UBIOS_cycle_b"]);
    g.b.put_list_set("UBIOS_cycle_b", &["UBIOS_local_zoned_subnets"]);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("list_cycle")
    );

    // 6. Exact nesting depth boundary: 4 list:set levels (root -> L1 -> L2 -> L3 -> leaf) pass;
    // a 5th list:set level (L4) fails closed with list_depth.
    g.b.put_list_set("UBIOS_local_zoned_subnets", &["L1"]);
    g.b.put_list_set("L1", &["L2"]);
    g.b.put_list_set("L2", &["L3"]);
    g.b.put_list_set("L3", &["UBIOS6local_zoned_subnets"]);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(local_of(&c, "br0", "ipv6").unavailable, None);
    assert_eq!(local_of(&c, "br0", "ipv6").nets, vec!["2001:db8:99::/64"]);

    g.b.put_list_set("L3", &["L4"]);
    g.b.put_list_set("L4", &["UBIOS6local_zoned_subnets"]);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv6").unavailable.as_deref(),
        Some("list_depth")
    );

    // 7. Exact member-count boundary: 64 distinct child sets pass; 65 fail closed with too_large.
    let names64: Vec<String> = (0..64).map(|i| format!("UBIOS4m{i}")).collect();
    for (i, n) in names64.iter().enumerate() {
        let net = format!("10.9.{i}.0/24");
        put(&g.b, n, SetType::HashNet, SetFamily::Inet, &[(&net, false)]);
    }
    let refs64: Vec<&str> = names64.iter().map(String::as_str).collect();
    g.b.put_list_set("UBIOS_local_zoned_subnets", &refs64);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(local_of(&c, "br0", "ipv4").unavailable, None);
    assert_eq!(local_of(&c, "br0", "ipv4").nets.len(), 64);

    put(
        &g.b,
        "UBIOS4m64",
        SetType::HashNet,
        SetFamily::Inet,
        &[("10.9.64.0/24", false)],
    );
    let mut refs65 = refs64;
    refs65.push("UBIOS4m64");
    g.b.put_list_set("UBIOS_local_zoned_subnets", &refs65);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("too_large")
    );

    // 8. Exact network-count boundary across child sets: MAX_LOCAL_DST_NETS passes; +1 fails closed.
    let half = MAX_LOCAL_DST_NETS / 2;
    let first: Vec<String> = (0..half)
        .map(|i| format!("10.1.{}.{}/32", i / 256, i % 256))
        .collect();
    let second_exact: Vec<String> = (0..(MAX_LOCAL_DST_NETS - half))
        .map(|i| format!("10.2.{}.{}/32", i / 256, i % 256))
        .collect();
    let f_ref: Vec<(&str, bool)> = first.iter().map(|s| (s.as_str(), false)).collect();
    let s_exact_ref: Vec<(&str, bool)> = second_exact.iter().map(|s| (s.as_str(), false)).collect();
    put(&g.b, "UBIOS4a", SetType::HashNet, SetFamily::Inet, &f_ref);
    put(&g.b, "UBIOS4b", SetType::HashNet, SetFamily::Inet, &s_exact_ref);
    g.b.put_list_set("UBIOS_local_zoned_subnets", &["UBIOS4a", "UBIOS4b"]);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(local_of(&c, "br0", "ipv4").unavailable, None);
    assert_eq!(local_of(&c, "br0", "ipv4").nets.len(), MAX_LOCAL_DST_NETS);

    let mut second_over = second_exact;
    second_over.push("10.3.0.1/32".into());
    let s_over_ref: Vec<(&str, bool)> = second_over.iter().map(|s| (s.as_str(), false)).collect();
    put(&g.b, "UBIOS4b", SetType::HashNet, SetFamily::Inet, &s_over_ref);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("too_large")
    );
    assert!(local_of(&c, "br0", "ipv4").nets.is_empty());

    // 9. Header change between `ipset_header` and `ipset_list_sets` (set recreated as another
    // type mid-read) fails closed.
    g.b.put_list_set("UBIOS_local_zoned_subnets", &["UBIOS4local_zoned_subnets"]);
    g.b.st().list_header_override.insert(
        "UBIOS_local_zoned_subnets".into(),
        SetHeader {
            name: "UBIOS_local_zoned_subnets".into(),
            type_name: "hash:net".into(),
            family: Some(SetFamily::Inet),
            revision: 0,
            maxelem: Some(65536),
            elements: Some(1),
            references: Some(1),
            timeout: None,
            undecoded: 0,
        },
    );
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(
        local_of(&c, "br0", "ipv4").unavailable.as_deref(),
        Some("set_type:hash:net")
    );
}

// ---- static and exempt capacity replacements (issue #153 item 100) ---------------------------

#[test]
fn replacing_entries_in_full_static_and_exempt_sets_succeeds_in_one_apply() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut statics: Vec<String> = (0..STATIC_MAX)
        .map(|i| format!("10.{}.{}.{}/32", (i >> 16) & 255, (i >> 8) & 255, i & 255))
        .collect();
    let mut exempts: Vec<String> = (0..STATIC_MAX)
        .map(|i| format!("100.64.{}.{}/32", (i >> 8) & 255, i & 255))
        .collect();
    let mut r = lan();
    r.always_reachable = statics.clone();
    r.exempt = exempts.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    assert_eq!(g.b.members(sets::EXEMPT4).len(), STATIC_MAX as usize);

    // Replace entries in both full sets (1 in static4, 5 in exempt4): must complete in the same
    // apply pass without waiting for a re-assert.
    statics[0] = "198.51.100.1/32".into();
    for (slot, dst) in exempts.iter_mut().take(5).enumerate() {
        *dst = format!("203.0.113.{}/32", slot + 1);
    }
    r.always_reachable = statics;
    r.exempt = exempts;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");

    for (set, requested) in [(sets::STATIC4, &r.always_reachable), (sets::EXEMPT4, &r.exempt)] {
        let mut expected: Vec<_> = requested.iter().map(|addr| (net(addr), None)).collect();
        expected.sort_unstable();
        let mut installed = g.b.members(set);
        installed.sort_unstable();
        assert_eq!(installed, expected, "{set}");
    }
}

#[test]
fn static_sync_preserves_order_and_retries_only_eligible_set_full_entries() {
    use picket_edge_helper::fake::CtlLog;
    use picket_edge_helper::ipset::IpsetError;
    use picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL;

    let mut g = unifi("filter-block-all-reject.rules");
    let take_log = |b: &FakeBackend| -> Vec<CtlLog> {
        let mut st = b.st();
        let all = std::mem::take(st.ctl_log.get_or_insert_with(Vec::new));
        all.into_iter()
            .filter(|c| match c {
                CtlLog::Add { set, .. } | CtlLog::Del { set, .. } => *set == sets::STATIC4,
            })
            .collect()
    };
    let has = |b: &FakeBackend, cidr: &str| {
        let want = net(cidr);
        b.members(sets::STATIC4).iter().any(|(e, _)| *e == want)
    };
    g.b.st().ctl_log = Some(Vec::new());

    // 1. Non-full replacement preserves add-before-delete (no coverage gap while deleting).
    let mut r = lan();
    r.always_reachable = vec!["10.0.0.0/24".into()];
    assert!(g.apply(&r).rules_ok);
    take_log(&g.b);

    r.always_reachable = vec!["10.0.0.0/16".into()];
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let calls = take_log(&g.b);
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(
        calls[0],
        CtlLog::Add {
            set: sets::STATIC4,
            elems: vec![net("10.0.0.0/16")],
        }
    );
    match &calls[1] {
        CtlLog::Del { elems, before, .. } => {
            assert_eq!(elems, &vec![net("10.0.0.0/24")]);
            assert!(
                before.contains(&net("10.0.0.0/16")),
                "new CIDR must already be active before the old one is deleted"
            );
        }
        other => panic!("expected Del, got {other:?}"),
    }
    assert_eq!(nets(&g.b, sets::STATIC4), ["10.0.0.0/16"]);

    // 2. Partial capacity: 2 entries fit before deletion; 3 hit set_full and only those 3 retry.
    let base: Vec<String> = (0..STATIC_MAX - 2)
        .map(|i| format!("10.{}.{}.{}/32", (i >> 16) & 255, (i >> 8) & 255, i & 255))
        .collect();
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);
    take_log(&g.b);

    let mut current = base[3..].to_vec();
    let new_five = [
        "198.51.100.1/32",
        "198.51.100.2/32",
        "198.51.100.3/32",
        "198.51.100.4/32",
        "198.51.100.5/32",
    ];
    current.extend(new_five.iter().map(|s| (*s).to_string()));
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let calls = take_log(&g.b);
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(
        calls[0],
        CtlLog::Add {
            set: sets::STATIC4,
            elems: new_five.iter().map(|s| net(s)).collect(),
        }
    );
    match &calls[1] {
        CtlLog::Del { elems, before, .. } => {
            assert_eq!(elems.len(), 3);
            assert!(before.contains(&net("198.51.100.1/32")));
            assert!(before.contains(&net("198.51.100.2/32")));
            assert!(!before.contains(&net("198.51.100.3/32")));
        }
        other => panic!("expected Del, got {other:?}"),
    }
    assert_eq!(
        calls[2],
        CtlLog::Add {
            set: sets::STATIC4,
            elems: vec![
                net("198.51.100.3/32"),
                net("198.51.100.4/32"),
                net("198.51.100.5/32"),
            ],
        }
    );
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    for cidr in new_five {
        assert!(has(&g.b, cidr), "{cidr} missing");
    }

    // 3. Full set with partial deletion success + persistent timeout (survives fresh-socket probe):
    // the first deletion frees a slot that the retried set_full addition uses immediately, while
    // the unresolved deletion remains visibly pending until the next re-assert.
    let old_a = current[0].clone();
    let old_b = current[1].clone();
    current[0] = "198.51.100.10/32".into();
    current[1] = "198.51.100.11/32".into();
    g.b.st().del_ctl_faults.push_back((1, IpsetError::Timeout));
    g.b.st().del_ctl_faults.push_back((0, IpsetError::Timeout));
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    let calls = take_log(&g.b);
    assert_eq!(
        calls.len(),
        4,
        "initial add + initial del + immediate refill add + 1 fresh-socket del probe: {calls:?}"
    );
    assert_eq!(
        calls[2],
        CtlLog::Add {
            set: sets::STATIC4,
            elems: vec![net("198.51.100.10/32")],
        },
        "freed slot must be refilled immediately before the retry del runs"
    );
    assert!(
        matches!(calls[3], CtlLog::Del { ref elems, .. } if elems == &vec![net(&old_b)]),
        "retry del runs after immediate refill: {calls:?}"
    );
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    assert!(!has(&g.b, &old_a), "confirmed deletion removed {old_a}");
    assert!(has(&g.b, "198.51.100.10/32"), "retried add filled the freed slot");
    assert!(has(&g.b, &old_b), "timed-out deletion left {old_b}");
    assert!(
        !has(&g.b, "198.51.100.11/32"),
        "second add still blocked until {old_b} goes"
    );

    // Next pass completes the unresolved deletion and second addition.
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert!(!has(&g.b, &old_b));
    assert!(has(&g.b, "198.51.100.11/32"));
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    take_log(&g.b);

    // 4. One eligible set_full addition + two deletions where one succeeds and one persistently
    // times out: the addition succeeds on retry, yet the unresolved deletion stays visibly pending.
    let old_c = current[2].clone();
    let old_d = current[3].clone();
    current.remove(3);
    current[2] = "198.51.100.20/32".into();
    g.b.st().del_ctl_faults.push_back((1, IpsetError::Timeout));
    g.b.st().del_ctl_faults.push_back((0, IpsetError::Timeout));
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    assert!(!has(&g.b, &old_c));
    assert!(has(&g.b, &old_d));
    assert!(has(&g.b, "198.51.100.20/32"));
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert!(!has(&g.b, &old_d));
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize - 1);

    // Refill to STATIC_MAX for cases 5a, 5b, and 6.
    current.push(old_d);
    r.always_reachable = current.clone();
    assert!(g.apply(&r).rules_ok);
    take_log(&g.b);

    // 5a. Mixed initial add failure (one real set_full + one non-transport kernel error): every
    // add was attempted, so deletions free space, ONLY the set_full entry retries, and the kernel
    // error stays pending.
    let old_e = current[4].clone();
    let old_f = current[5].clone();
    current[4] = "198.51.100.30/32".into();
    current[5] = "198.51.100.31/32".into();
    g.b.st().add_ctl_faults.push_back((
        1,
        IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_ELEM),
    ));
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:kernel_error_4353".to_string()),
        "{resp:?}"
    );
    let calls = take_log(&g.b);
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(
        calls[2],
        CtlLog::Add {
            set: sets::STATIC4,
            elems: vec![net("198.51.100.30/32")],
        }
    );
    assert!(!has(&g.b, &old_e) && !has(&g.b, &old_f));
    assert!(has(&g.b, "198.51.100.30/32"));
    assert!(!has(&g.b, "198.51.100.31/32"));
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert!(has(&g.b, "198.51.100.31/32"));
    take_log(&g.b);

    // 5b. Full-set mixed initial add failure with a transport interruption (`set_full` + `Timeout`):
    // replacements sort before unrelated adds; an obsolete entry overlapping the transport-failed
    // CIDR is preserved, while a disjoint obsolete revocation proceeds immediately and frees a
    // slot for the verified `set_full` add (which in turn unlocks its own obsolete entry).
    let old_overlap_ok = current[2].clone(); // `198.51.100.20/32`, replaced by `198.51.100.16/29` (index 0 -> real set_full)
    let old_disjoint = current[3].clone(); // `10.0.0.x/32`, disjoint obsolete entry
    let old_overlap = current[5].clone(); // `198.51.100.31/32`, replaced by `198.51.100.24/29` (index 1 -> Timeout)
    current[2] = "198.51.100.16/29".into();
    current[3] = "198.51.100.21/32".into(); // unrelated add (index 2 -> also cut by Timeout)
    current[5] = "198.51.100.24/29".into();
    g.b.st().add_ctl_faults.push_back((1, IpsetError::Timeout));
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    let calls = take_log(&g.b);
    assert_eq!(
        calls.len(),
        4,
        "initial add + disjoint del + immediate refill for verified set_full add + unlocked del: {calls:?}"
    );
    match &calls[1] {
        CtlLog::Del { elems, .. } => assert_eq!(
            elems,
            &vec![net(&old_disjoint)],
            "only disjoint obsolete entry may be deleted before replacements land"
        ),
        other => panic!("expected Del, got {other:?}"),
    }
    assert_eq!(
        calls[2],
        CtlLog::Add {
            set: sets::STATIC4,
            elems: vec![net("198.51.100.16/29")],
        }
    );
    match &calls[3] {
        CtlLog::Del { elems, .. } => assert_eq!(
            elems,
            &vec![net(&old_overlap_ok)],
            "installing verified set_full replacement unlocks its own obsolete entry"
        ),
        other => panic!("expected Del, got {other:?}"),
    }
    assert!(
        !has(&g.b, &old_disjoint),
        "disjoint revocation converged immediately"
    );
    assert!(
        has(&g.b, "198.51.100.16/29") && !has(&g.b, &old_overlap_ok),
        "verified set_full replacement refilled freed slot and cleaned its old entry"
    );
    assert!(
        has(&g.b, &old_overlap),
        "overlapping replacement coverage preserved while its replacement timed out"
    );
    assert!(!has(&g.b, "198.51.100.24/29"));
    assert!(!has(&g.b, "198.51.100.21/32"));

    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert!(!has(&g.b, &old_overlap));
    assert!(has(&g.b, "198.51.100.16/29"));
    assert!(has(&g.b, "198.51.100.24/29"));
    assert!(has(&g.b, "198.51.100.21/32"));
    take_log(&g.b);

    // 6. When zero deletions succeed (persistent outage), set_full additions are not retried; when
    // no deletions exist and set_full occurs, set_full is preserved in pending.
    let old_g = current[6].clone();
    current[6] = "198.51.100.40/32".into();
    g.b.st().del_ctl_faults.push_back((0, IpsetError::Timeout));
    g.b.st().del_ctl_faults.push_back((0, IpsetError::Timeout));
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    assert_eq!(
        take_log(&g.b).len(),
        3,
        "initial add + initial del + 1 fresh-socket del probe; must not retry set_full add"
    );
    assert!(has(&g.b, &old_g));
    assert!(!has(&g.b, "198.51.100.40/32"));

    // Reset to a small set and test set_full with no deletions at all.
    r.always_reachable = vec!["10.3.0.1/32".into()];
    assert!(g.apply(&r).rules_ok);
    take_log(&g.b);
    g.b.st()
        .add_ctl_faults
        .push_back((0, IpsetError::Kernel(IPSET_ERR_HASH_FULL)));
    r.always_reachable = vec!["10.3.0.1/32".into(), "10.5.0.1/32".into()];
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:set_full".to_string()),
        "{resp:?}"
    );
    assert_eq!(take_log(&g.b).len(), 1);
    assert_eq!(nets(&g.b, sets::STATIC4), ["10.3.0.1/32"]);
}

#[test]
fn static_and_exempt_add_transport_interruption_preserves_coverage_and_converges() {
    use picket_edge_helper::fake::CtlLog;
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // Build preexisting static/exempt entries containing BOTH:
    // - overlapping (dependent) CIDRs whose replacements are wider `/24`s (64 in chunk 0 that
    //   succeed, plus 86/36 in later chunks that hit repeated transport failures), and
    // - independent (disjoint) obsolete revocations that share NO address with any unadded CIDR.
    let old_static_ok: Vec<String> = (0..64u32).map(|i| format!("10.1.{i}.1/32")).collect();
    let old_static_dep: Vec<String> = (64..150u32).map(|i| format!("10.1.{i}.1/32")).collect();
    let old_static_indep: Vec<String> = (0..10u32).map(|i| format!("192.0.2.{i}/32")).collect();
    let new_static: Vec<String> = (0..150u32).map(|i| format!("10.1.{i}.0/24")).collect();

    let old_exempt_ok: Vec<String> = (0..64u32).map(|i| format!("100.64.{i}.1/32")).collect();
    let old_exempt_dep: Vec<String> = (64..100u32).map(|i| format!("100.64.{i}.1/32")).collect();
    let old_exempt_indep: Vec<String> = (0..10u32).map(|i| format!("198.51.100.{i}/32")).collect();
    let new_exempt: Vec<String> = (0..100u32).map(|i| format!("100.64.{i}.0/24")).collect();

    let mut r = lan();
    r.always_reachable = old_static_ok
        .iter()
        .chain(&old_static_dep)
        .chain(&old_static_indep)
        .cloned()
        .collect();
    r.exempt = old_exempt_ok
        .iter()
        .chain(&old_exempt_dep)
        .chain(&old_exempt_indep)
        .cloned()
        .collect();
    assert!(g.apply(&r).rules_ok);

    // Pass 1: interrupt multi-chunk additions after chunk 0 (64 entries) on both sets.
    // Independent revocations AND old entries whose overlapping replacements ALREADY succeeded
    // converge immediately, while dependent entries overlapping unadded CIDRs stay active.
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.add_ctl_faults.push_back((64, IpsetError::Timeout));
        st.add_ctl_faults
            .push_back((64, IpsetError::Io("broken pipe".into())));
    }
    r.always_reachable = new_static.clone();
    r.exempt = new_exempt.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    assert!(
        resp.pending
            .contains(&"entries:picket-exempt4:netlink_io".to_string()),
        "{resp:?}"
    );
    let s4_mid: Vec<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(s4_mid.len(), 64 + 86);
    for cidr in &old_static_dep {
        assert!(
            s4_mid.contains(&net(cidr)),
            "lost dependent static coverage for {cidr}"
        );
    }
    for cidr in old_static_ok.iter().chain(&old_static_indep) {
        assert!(
            !s4_mid.contains(&net(cidr)),
            "obsolete/independent static {cidr} must be revoked"
        );
    }
    let e4_mid: Vec<_> = g.b.members(sets::EXEMPT4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(e4_mid.len(), 64 + 36);
    for cidr in &old_exempt_dep {
        assert!(
            e4_mid.contains(&net(cidr)),
            "lost dependent exempt coverage for {cidr}"
        );
    }
    for cidr in old_exempt_ok.iter().chain(&old_exempt_indep) {
        assert!(
            !e4_mid.contains(&net(cidr)),
            "obsolete/independent exempt {cidr} must be revoked"
        );
    }

    // Pass 2 (repeated add transport failure): also revoke one already-installed independent
    // entry (`10.1.0.0/24` / `100.64.0.0/24`) while remaining adds fail at index 0 again.
    // Dependent coverage MUST stay intact while the newly revoked independent entries converge!
    r.always_reachable = new_static[1..].to_vec();
    r.exempt = new_exempt[1..].to_vec();
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    let s4_mid2: Vec<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        !s4_mid2.contains(&net("10.1.0.0/24")),
        "new independent static revocation must converge"
    );
    for cidr in &old_static_dep {
        assert!(
            s4_mid2.contains(&net(cidr)),
            "dependent static coverage preserved across repeated add failure"
        );
    }
    let e4_mid2: Vec<_> = g.b.members(sets::EXEMPT4).into_iter().map(|(e, _)| e).collect();
    assert!(
        !e4_mid2.contains(&net("100.64.0.0/24")),
        "new independent exempt revocation must converge"
    );
    for cidr in &old_exempt_dep {
        assert!(
            e4_mid2.contains(&net(cidr)),
            "dependent exempt coverage preserved across repeated add failure"
        );
    }

    // Pass 3 (healthy): adds remaining 86 / 36 replacements first, then deletes deferred dependent entries.
    g.b.st().ctl_log = Some(Vec::new());
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    for (set, expected_add, want_list) in [
        (sets::STATIC4, 86usize, &r.always_reachable),
        (sets::EXEMPT4, 36usize, &r.exempt),
    ] {
        let calls: Vec<_> = log
            .iter()
            .filter(|c| match c {
                CtlLog::Add { set: s, .. } | CtlLog::Del { set: s, .. } => *s == set,
            })
            .collect();
        assert_eq!(calls.len(), 2, "{set}: {calls:?}");
        match calls[0] {
            CtlLog::Add { elems, .. } => assert_eq!(elems.len(), expected_add),
            other => panic!("expected Add, got {other:?}"),
        }
        match calls[1] {
            CtlLog::Del { before, .. } => {
                for cidr in want_list {
                    assert!(
                        before.contains(&net(cidr)),
                        "{set}: replacement {cidr} must be present before deleting dependent old entries"
                    );
                }
            }
            other => panic!("expected Del, got {other:?}"),
        }
        let mut installed = g.b.members(set);
        installed.sort_unstable();
        let mut expected: Vec<_> = want_list.iter().map(|c| (net(c), None)).collect();
        expected.sort_unstable();
        assert_eq!(installed, expected, "{set}");
    }
}

#[test]
fn static_and_exempt_interrupted_delete_recovers_promptly_and_reports_persistent_outage() {
    use picket_edge_helper::fake::CtlLog;
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    let initial_static: Vec<String> = (0..150u32).map(|i| format!("10.2.0.{i}/32")).collect();
    let initial_exempt: Vec<String> = (0..100u32).map(|i| format!("100.64.2.{i}/32")).collect();

    let mut r = lan();
    r.always_reachable = initial_static.clone();
    r.exempt = initial_exempt.clone();
    assert!(g.apply(&r).rules_ok);

    // 1. Multi-hop transient transport interruptions in the middle of STATIC4's multi-chunk
    //    deletions (150 entries: chunk 0 succeeds, chunk 1 hits Timeout, fresh socket deletes 64
    //    more then hits Io, second fresh socket finishes remaining 22) complete promptly in ONE
    //    apply pass without re-sending already-deleted entries.
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        st.del_ctl_faults
            .push_back((64, IpsetError::Io("broken pipe".into())));
    }
    r.always_reachable = Vec::new();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    assert!(g.b.members(sets::STATIC4).is_empty());
    let log = g.b.st().ctl_log.take().unwrap();
    let s4_dels: Vec<usize> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Del {
                set: sets::STATIC4,
                elems,
                ..
            } => Some(elems.len()),
            _ => None,
        })
        .collect();
    assert_eq!(s4_dels, vec![150, 86, 22]);

    // 2. Single transient transport interruption on EXEMPT4 (100 entries: 64 succeed then Timeout)
    //    recovers the remaining 36 promptly in ONE apply pass.
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
    }
    r.exempt = Vec::new();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    assert!(g.b.members(sets::EXEMPT4).is_empty());
    let log = g.b.st().ctl_log.take().unwrap();
    let e4_dels: Vec<usize> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Del {
                set: sets::EXEMPT4,
                elems,
                ..
            } => Some(elems.len()),
            _ => None,
        })
        .collect();
    assert_eq!(e4_dels, vec![100, 36]);

    // 3. Persistent delete outage after partial chunk progress: stops immediately after 1
    //    fresh-socket probe, stays visibly pending (no silent success), and converges on the next
    //    2 s Reassert pass once healthy.
    r.always_reachable = initial_static.clone();
    assert!(g.apply(&r).rules_ok);
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = Vec::new();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    let log = g.b.st().ctl_log.take().unwrap();
    let dels: Vec<usize> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Del {
                set: sets::STATIC4,
                elems,
                ..
            } => Some(elems.len()),
            _ => None,
        })
        .collect();
    assert_eq!(
        dels,
        vec![150, 86],
        "must stop after 1 zero-progress fresh-socket probe"
    );
    assert_eq!(g.b.members(sets::STATIC4).len(), 86);

    // Outage clears -> next pass (2 s Reassert) revokes remaining 86 entries and clears pending.
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert!(g.b.members(sets::STATIC4).is_empty());
}

#[test]
fn static_and_exempt_full_set_refills_immediately_after_each_delete_round() {
    use picket_edge_helper::fake::CtlLog;
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    let mut current: Vec<String> = (0..STATIC_MAX)
        .map(|i| format!("10.{}.{}.{}/32", (i >> 16) & 255, (i >> 8) & 255, i & 255))
        .collect();
    let mut r = lan();
    r.always_reachable = current.clone();
    assert!(g.apply(&r).rules_ok);

    // 1. Replace 150 entries in a full set while multi-chunk deletes fail after 64 and 64 again:
    //    verified set_full replacements refill IMMEDIATELY after each deletion round (64, 64, 22)
    //    rather than waiting for all delete retries to finish.
    for (i, slot) in current.iter_mut().enumerate().take(150) {
        *slot = format!("198.51.100.{i}/32");
    }
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.del_ctl_delay = Duration::from_secs(1);
        st.add_ctl_delay = Duration::from_millis(100);
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        st.del_ctl_faults
            .push_back((64, IpsetError::Io("broken pipe".into())));
    }
    let t0 = g.b.mono();
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    assert!(
        g.b.mono() > t0,
        "fake clock advanced across interleaved del/refill rounds"
    );
    let log = g.b.st().ctl_log.take().unwrap();
    let summary: Vec<(&'static str, usize)> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Add {
                set: sets::STATIC4,
                elems,
            } => Some(("add", elems.len())),
            CtlLog::Del {
                set: sets::STATIC4,
                elems,
                ..
            } => Some(("del", elems.len())),
            _ => None,
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("add", 150),
            ("del", 150),
            ("add", 64),
            ("del", 86),
            ("add", 64),
            ("del", 22),
            ("add", 22),
        ],
        "each deletion round must immediately refill the slots it freed"
    );
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    // 2. Transient refill transport error after round-0 delete MUST NOT lose those entries:
    //    once round-1 deletes finish, all 150 refill entries are added and the pass succeeds.
    for (i, slot) in current.iter_mut().enumerate().take(150) {
        *slot = format!("203.0.113.{i}/32");
    }
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.del_ctl_delay = Duration::ZERO;
        st.add_ctl_delay = Duration::ZERO;
        // Initial add (150) has no injected fault -> hits real set_full; then round-0 del frees 64
        // and hits Timeout; then round-0 immediate refill hits Timeout on entry 0 (leaving all 64
        // slots unfilled and all 150 entries intact); then round-1 del frees 86; final refill adds 150.
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        // Consume nothing on initial add (pass None? FakeBackend pops front on any non-empty add,
        // so inject 150 -> let's fail chunk 0 of the refill by letting initial add consume (150, ...)?
        // Better: inject a 0-offset fault ONLY on the refill via a 2-round test where initial add has
        // 150 real set_full and refill fails via `add_ctl_faults` only after we set it — actually
        // `(150, Timeout)` on initial add still processes all 150 as real `set_full`! Check `fake.rs`:
        // `split = 150.min(150) = 150`, `ops.len() - split = 0`, so initial add gets 150 real `set_full`
        // and consumes slot 0 of `add_ctl_faults`, leaving slot 1 `(0, Timeout)` for the round-0 refill!
        st.add_ctl_faults.push_back((150, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = current.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    let summary: Vec<(&'static str, usize)> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Add {
                set: sets::STATIC4,
                elems,
            } => Some(("add", elems.len())),
            CtlLog::Del {
                set: sets::STATIC4,
                elems,
                ..
            } => Some(("del", elems.len())),
            _ => None,
        })
        .collect();
    assert_eq!(
        summary,
        vec![("add", 150), ("del", 150), ("add", 64), ("del", 86), ("add", 150)],
        "transient refill failure must retain unfilled slots and entries for the final refill"
    );
    let mut installed = g.b.members(sets::STATIC4);
    installed.sort_unstable();
    let mut expected: Vec<_> = current.iter().map(|c| (net(c), None)).collect();
    expected.sort_unstable();
    assert_eq!(installed, expected);

    // 3. Persistent total outage (add fails with Timeout AND disjoint del fails with Timeout):
    //    stops after a single fresh-socket del attempt instead of repeating timeouts, and reports pending.
    r.always_reachable = vec!["10.9.0.1/32".into()];
    assert!(g.apply(&r).rules_ok);
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = vec!["198.51.100.99/32".into()];
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    let log = g.b.st().ctl_log.take().unwrap();
    let summary: Vec<(&'static str, usize)> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Add {
                set: sets::STATIC4,
                elems,
            } => Some(("add", elems.len())),
            CtlLog::Del {
                set: sets::STATIC4,
                elems,
                ..
            } => Some(("del", elems.len())),
            _ => None,
        })
        .collect();
    assert_eq!(
        summary,
        vec![("add", 1), ("del", 1)],
        "must not stack a second del timeout after add already failed on transport"
    );
    // Remaining unused fault cleaned up before next check.
    g.b.st().del_ctl_faults.clear();
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert_eq!(nets(&g.b, sets::STATIC4), ["198.51.100.99/32"]);
}

#[test]
fn successful_refills_can_unlock_more_delete_rounds_than_the_transport_retry_limit() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    let mut entries: Vec<String> = (1..=4).map(|n| format!("10.{n}.0.0/24")).collect();
    entries.push("192.0.2.1/32".into());
    for i in 0..(STATIC_MAX as usize - 5) {
        entries.push(format!("10.10.{}.{}/32", i >> 8, i & 255));
    }
    r.always_reachable = entries;
    assert!(g.apply(&r).rules_ok);

    r.always_reachable.remove(4);
    for (i, entry) in r.always_reachable[..4].iter_mut().enumerate() {
        *entry = format!("10.{}.0.1/32", i + 1);
    }
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    let desired = r.always_reachable.iter().map(|cidr| net(cidr)).collect();
    assert_eq!(installed.len(), r.always_reachable.len());
    assert_eq!(installed, desired);
}

#[test]
fn full_set_prefers_disjoint_deletes_recomputes_refill_deps_and_single_swaps_when_unavoidable() {
    use picket_edge_helper::fake::CtlLog;
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // Build a full set of STATIC_MAX entries:
    // - slots 0..2: overlapping candidates `10.1.0.1/32`, `10.2.0.1/32`
    // - slots 2..4: disjoint revocation candidates `192.0.2.1/32`, `192.0.2.2/32`
    // - remaining slots: `10.10.x.y/32`
    let mut base: Vec<String> = vec![
        "10.1.0.1/32".into(),
        "10.2.0.1/32".into(),
        "192.0.2.1/32".into(),
        "192.0.2.2/32".into(),
    ];
    for i in 0..(STATIC_MAX as usize - 4) {
        base.push(format!("10.{}.{}.{}/32", 10 + (i >> 16), (i >> 8) & 255, i & 255));
    }
    let mut r = lan();
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);

    // 1. Full set with BOTH disjoint revocations and overlapping replacements:
    //    disjoint revocations MUST run first, refill adds the overlapping replacements into those
    //    freed slots BEFORE the old overlapping CIDRs are deleted (zero coverage gap!).
    let mut want1 = base.clone();
    want1.remove(3); // revoke 192.0.2.2/32 (disjoint)
    want1.remove(2); // revoke 192.0.2.1/32 (disjoint)
    want1[0] = "10.1.0.0/24".into(); // overlaps 10.1.0.1/32
    want1[1] = "10.2.0.0/24".into(); // overlaps 10.2.0.1/32
    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = want1.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    let s4_calls: Vec<_> = log
        .iter()
        .filter(|c| match c {
            CtlLog::Add { set, .. } | CtlLog::Del { set, .. } => *set == sets::STATIC4,
        })
        .collect();
    assert_eq!(
        s4_calls.len(),
        4,
        "initial add (set_full) -> disjoint del -> refill overlapping adds -> delete old overlapping: {s4_calls:?}"
    );
    match s4_calls[1] {
        CtlLog::Del { elems, .. } => assert_eq!(
            elems,
            &vec![net("192.0.2.1/32"), net("192.0.2.2/32")],
            "disjoint revocations must run before overlapping deletions"
        ),
        other => panic!("expected disjoint Del, got {other:?}"),
    }
    match s4_calls[3] {
        CtlLog::Del { elems, before, .. } => {
            assert_eq!(elems, &vec![net("10.1.0.1/32"), net("10.2.0.1/32")]);
            assert!(before.contains(&net("10.1.0.0/24")));
            assert!(before.contains(&net("10.2.0.0/24")));
        }
        other => panic!("expected overlapping Del after refill, got {other:?}"),
    }

    // 2. Delayed/partial refill outcome recomputes dependencies before issuing later deletes:
    //    refill back to full with 2 disjoint revocations + 2 overlapping replacements (`10.1.0.0/16`,
    //    `10.2.0.0/16`). Refill installs `10.1.0.0/16` (index 0) and hits persistent Timeout on
    //    `10.2.0.0/16` (index 1). MUST delete `10.1.0.0/24` (replacement succeeded!) while
    //    PRESERVING `10.2.0.0/24` (replacement failed!).
    let mut full2 = want1.clone();
    full2.push("192.0.2.10/32".into());
    full2.push("192.0.2.11/32".into());
    r.always_reachable = full2.clone();
    assert!(g.apply(&r).rules_ok);

    let mut want2 = full2.clone();
    want2.pop(); // revoke 192.0.2.11/32 (disjoint)
    want2.pop(); // revoke 192.0.2.10/32 (disjoint)
    want2[0] = "10.1.0.0/16".into(); // overlaps 10.1.0.0/24
    want2[1] = "10.2.0.0/16".into(); // overlaps 10.2.0.0/24
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        // Slot 0: initial add (2 items, full set -> real set_full, consumed via at=2).
        // Slot 1: first refill after disjoint dels -> index 0 (10.1.0.0/16) succeeds, index 1
        //         (10.2.0.0/16) hits Timeout!
        // Slot 2: follow-up refill after deleting 10.1.0.0/24 -> 10.2.0.0/16 hits Timeout again.
        st.add_ctl_faults.push_back((2, IpsetError::Timeout));
        st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = want2.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    let members: Vec<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(!members.contains(&net("192.0.2.10/32")));
    assert!(!members.contains(&net("192.0.2.11/32")));
    assert!(members.contains(&net("10.1.0.0/16")), "first replacement landed");
    assert!(
        !members.contains(&net("10.1.0.0/24")),
        "old entry whose replacement landed must be cleaned up"
    );
    assert!(
        members.contains(&net("10.2.0.0/24")),
        "old entry whose replacement failed refill must stay preserved"
    );
    assert!(!members.contains(&net("10.2.0.0/16")));

    // Healthy re-assert finishes installing 10.2.0.0/16 before deleting 10.2.0.0/24.
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    let members: Vec<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(members.contains(&net("10.2.0.0/16")));
    assert!(!members.contains(&net("10.2.0.0/24")));

    // 3. Unavoidable single swap when full with ZERO disjoint deletions:
    //    fill back to STATIC_MAX, replace BOTH `10.1.0.0/16 -> 10.1.0.0/20` and
    //    `10.2.0.0/16 -> 10.2.0.0/20`. Must swap 1-for-1 (`Del(1) -> Add(1) -> Del(1) -> Add(1)`)
    //    rather than deleting both overlapping CIDRs simultaneously.
    let mut full3 = want2;
    full3.push("192.0.2.20/32".into());
    full3.push("192.0.2.21/32".into());
    r.always_reachable = full3.clone();
    assert!(g.apply(&r).rules_ok);

    let mut want3 = full3.clone();
    want3[0] = "10.1.0.0/20".into();
    want3[1] = "10.2.0.0/20".into();
    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = want3.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    let summary: Vec<(&'static str, usize)> = log
        .iter()
        .filter_map(|c| match c {
            CtlLog::Add {
                set: sets::STATIC4,
                elems,
            } => Some(("add", elems.len())),
            CtlLog::Del {
                set: sets::STATIC4,
                elems,
                ..
            } => Some(("del", elems.len())),
            _ => None,
        })
        .collect();
    assert_eq!(
        summary,
        vec![("add", 2), ("del", 1), ("add", 1), ("del", 1), ("add", 1)],
        "full set with only overlapping replacements must single-swap 1-for-1"
    );

    // 4. Single swap stops immediately if the first refill fails persistently on transport (both
    //    initial attempt and retry time out), preserving the second overlapping entry intact.
    let mut want4 = want3;
    want4[0] = "10.1.0.0/22".into();
    want4[1] = "10.2.0.0/22".into();
    {
        let mut st = g.b.st();
        st.ctl_log = Some(Vec::new());
        st.add_ctl_faults.push_back((2, IpsetError::Timeout)); // initial add hits real set_full
        st.add_ctl_faults.push_back((0, IpsetError::Timeout)); // first swap refill attempt 1 hits Timeout
        st.add_ctl_faults.push_back((0, IpsetError::Timeout)); // first swap refill retry hits Timeout
    }
    r.always_reachable = want4;
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    let members: Vec<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        members.contains(&net("10.2.0.0/20")),
        "second overlapping entry must stay preserved when first swap refill fails"
    );
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    let members: Vec<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(members.contains(&net("10.1.0.0/22")));
    assert!(members.contains(&net("10.2.0.0/22")));
    assert!(!members.contains(&net("10.2.0.0/20")));
}

#[test]
fn full_set_spare_slot_prefers_unlocking_replacement_over_unrelated_add_for_v4_and_v6() {
    use picket_edge_helper::fake::CtlLog;

    // 1. IPv4: 1 disjoint revocation frees 1 spare slot; unrelated `1.1.1.1/32` sorts before
    //    overlapping replacements `10.20.0.1/32..10.22.0.1/32`, yet the spare slot MUST install
    //    each unlocking replacement first so every old overlapping `/24` is deleted only AFTER
    //    its replacement is present, with zero single-swaps.
    let mut g = unifi("filter-block-all-reject.rules");
    let mut base4: Vec<String> = vec![
        "10.20.0.0/24".into(),
        "10.21.0.0/24".into(),
        "10.22.0.0/24".into(),
        "192.0.2.1/32".into(),
    ];
    for i in 0..(STATIC_MAX as usize - 4) {
        base4.push(format!("10.10.{}.{}/32", (i >> 8) & 255, i & 255));
    }
    let mut r = lan();
    r.always_reachable = base4.clone();
    assert!(g.apply(&r).rules_ok);

    let mut want4 = base4;
    want4[0] = "10.20.0.1/32".into();
    want4[1] = "10.21.0.1/32".into();
    want4[2] = "10.22.0.1/32".into();
    want4[3] = "1.1.1.1/32".into(); // unrelated, sorts first
    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = want4;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    let s4_calls: Vec<_> = log
        .iter()
        .filter(|c| match c {
            CtlLog::Add { set, .. } | CtlLog::Del { set, .. } => *set == sets::STATIC4,
        })
        .collect();
    // Initial add (4, set_full) -> disjoint del (192.0.2.1/32) -> 3x (unlocking add -> safe del)
    // -> final unrelated add (1.1.1.1/32).
    assert_eq!(
        s4_calls.len(),
        9,
        "expected exact 9 chained ops, got {s4_calls:?}"
    );
    let expected_pairs = [
        ("10.20.0.1/32", "10.20.0.0/24"),
        ("10.21.0.1/32", "10.21.0.0/24"),
        ("10.22.0.1/32", "10.22.0.0/24"),
    ];
    for (idx, (repl, old)) in expected_pairs.iter().enumerate() {
        let add_call = s4_calls[2 + idx * 2];
        let del_call = s4_calls[3 + idx * 2];
        match add_call {
            CtlLog::Add { elems, .. } => assert_eq!(elems, &vec![net(repl)]),
            other => panic!("expected unlocking Add({repl}), got {other:?}"),
        }
        match del_call {
            CtlLog::Del { elems, before, .. } => {
                assert_eq!(elems, &vec![net(old)]);
                assert!(
                    before.contains(&net(repl)),
                    "{repl} must already be installed before deleting {old}"
                );
            }
            other => panic!("expected safe Del({old}), got {other:?}"),
        }
    }
    match s4_calls[8] {
        CtlLog::Add { elems, .. } => assert_eq!(elems, &vec![net("1.1.1.1/32")]),
        other => panic!("expected unrelated 1.1.1.1/32 last, got {other:?}"),
    }

    // 2. IPv6: same spare-slot preference on STATIC6 with unrelated `2001:db8:1::1/128` sorting
    //    before overlapping replacements `2001:db8:20::1/128` and `2001:db8:21::1/128`.
    let mut base6: Vec<String> = vec![
        "2001:db8:20::/64".into(),
        "2001:db8:21::/64".into(),
        "2001:db8:ffff::1/128".into(),
    ];
    for i in 0..(STATIC_MAX as usize - 3) {
        base6.push(format!("2001:db8:10:{:x}::1/128", i));
    }
    r.always_reachable = base6.clone();
    assert!(g.apply(&r).rules_ok);

    let mut want6 = base6;
    want6[0] = "2001:db8:20::1/128".into();
    want6[1] = "2001:db8:21::1/128".into();
    want6[2] = "2001:db8:1::1/128".into(); // unrelated, sorts first
    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = want6;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    let s6_calls: Vec<_> = log
        .iter()
        .filter(|c| match c {
            CtlLog::Add { set, .. } | CtlLog::Del { set, .. } => *set == sets::STATIC6,
        })
        .collect();
    assert_eq!(
        s6_calls.len(),
        7,
        "expected exact 7 chained IPv6 ops, got {s6_calls:?}"
    );
    for (idx, (repl, old)) in [
        ("2001:db8:20::1/128", "2001:db8:20::/64"),
        ("2001:db8:21::1/128", "2001:db8:21::/64"),
    ]
    .iter()
    .enumerate()
    {
        match s6_calls[2 + idx * 2] {
            CtlLog::Add { elems, .. } => assert_eq!(elems, &vec![net(repl)]),
            other => panic!("expected unlocking IPv6 Add({repl}), got {other:?}"),
        }
        match s6_calls[3 + idx * 2] {
            CtlLog::Del { elems, before, .. } => {
                assert_eq!(elems, &vec![net(old)]);
                assert!(
                    before.contains(&net(repl)),
                    "{repl} must already be installed before deleting {old}"
                );
            }
            other => panic!("expected safe IPv6 Del({old}), got {other:?}"),
        }
    }
    match s6_calls[6] {
        CtlLog::Add { elems, .. } => assert_eq!(elems, &vec![net("2001:db8:1::1/128")]),
        other => panic!("expected unrelated IPv6 add last, got {other:?}"),
    }
}

#[test]
fn full_set_every_swap_above_256_immediately_unlocks_newly_safe_deletes() {
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // Build a full set of STATIC_MAX entries with ZERO disjoint revocations:
    // - 2 adjacent `/24`s (`10.0.0.0/24`, `10.0.1.0/24`) merged into a single `10.0.0.0/23`
    // - 350 (> 256!) overlapping `/24`s (`10.1.x.0/24` and `10.2.y.0/24`) replaced 1-for-1
    //   with `/32`s (`10.1.x.1/32` and `10.2.y.1/32`)
    // - remaining stable entries fill STATIC_MAX
    const EXTRA: usize = 350;
    let mut base: Vec<String> = vec!["10.0.0.0/24".into(), "10.0.1.0/24".into()];
    for i in 0..EXTRA {
        base.push(format!("10.{}.{}.0/24", 1 + (i >> 8), i & 255));
    }
    for i in 0..(STATIC_MAX as usize - 2 - EXTRA) {
        base.push(format!("10.{}.{}.{}/32", 10 + (i >> 16), (i >> 8) & 255, i & 255));
    }
    let mut r = lan();
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);

    // Replace the 2 `/24`s with 1 `/23` + 1 unrelated `1.1.1.1/32` (sorts first!) and replace all
    // 350 overlapping `/24`s with `/32`s. Total pending refill adds = 352 (> 256!).
    let mut want = base;
    want[0] = "10.0.0.0/23".into();
    want[1] = "1.1.1.1/32".into();
    for i in 0..EXTRA {
        want[2 + i] = format!("10.{}.{}.1/32", 1 + (i >> 8), i & 255);
    }

    // Inject a refill transport failure after swap #1 (`10.0.0.0/23`) plus 3 chained safe refills
    // (`10.1.0.1/32`, `10.1.1.1/32`, `10.1.2.1/32`):
    // - Slot 0: initial add (352 items) hits real `set_full` (at=352 leaves 0 injected errors)
    // - Slot 1: swap #1 refill installs `10.0.0.0/23` (at=1 succeeds) -> MUST IMMEDIATELY unlock
    //           `10.0.1.0/24` on swap #1 even with 351 > 256 pending adds!
    // - Slots 2..4: safe refills after `10.0.1.0/24`, `10.1.0.0/24`, `10.1.1.0/24` each succeed
    // - Slot 5: refill #5 fails with Timeout, halting BEFORE `10.1.3.0/24` is touched.
    {
        let mut st = g.b.st();
        st.add_ctl_faults.push_back((352, IpsetError::Timeout));
        st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = want.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        installed.contains(&net("10.0.0.0/23")),
        "swap #1 replacement landed"
    );
    assert!(!installed.contains(&net("10.0.0.0/24")));
    assert!(
        !installed.contains(&net("10.0.1.0/24")),
        "10.0.1.0/24 must unlock immediately after swap #1 even above 256 pending adds"
    );
    assert!(
        !installed.contains(&net("1.1.1.1/32")),
        "unrelated 1.1.1.1/32 must wait behind unlocking replacements"
    );
    for i in 0..3 {
        assert!(installed.contains(&net(&format!("10.1.{i}.1/32"))));
        assert!(!installed.contains(&net(&format!("10.1.{i}.0/24"))));
    }
    for i in 3..EXTRA {
        assert!(
            installed.contains(&net(&format!("10.{}.{}.0/24", 1 + (i >> 8), i & 255))),
            "remaining overlapping entries must stay intact after refill #5 timeout"
        );
    }

    // Next Reassert converges all remaining entries cleanly (including `1.1.1.1/32`).
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    let expected: std::collections::HashSet<_> = want.iter().map(|c| net(c)).collect();
    assert_eq!(installed, expected);
}

#[test]
fn full_set_65536_one_for_one_replacements_end_to_end_v4_and_v6() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    let n = STATIC_MAX as usize;

    // 1. IPv4 full set (65,536 entries) -> 65,536 one-for-one overlapping replacements (0 spare
    //    slots) through normal `Engine::apply`.
    let old_v4: Vec<String> = (0..n)
        .map(|i| format!("10.{}.{}.0/25", (i >> 8) & 255, i & 255))
        .collect();
    let new_v4: Vec<String> = (0..n)
        .map(|i| format!("10.{}.{}.1/32", (i >> 8) & 255, i & 255))
        .collect();
    r.always_reachable = old_v4;
    assert!(g.apply(&r).rules_ok);
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_add_ops = 0;
        st.ctl_del_calls = 0;
        st.ctl_del_ops = 0;
    }
    r.always_reachable = new_v4.clone();
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    {
        let st = g.b.st();
        assert_eq!(
            st.ctl_add_calls,
            1 + n,
            "1 initial add batch + {n} single refills"
        );
        assert_eq!(
            st.ctl_add_ops,
            2 * n,
            "each replacement attempted once initially + once on refill"
        );
        assert_eq!(st.ctl_del_calls, n, "exact 1-for-1 delete count");
        assert_eq!(st.ctl_del_ops, n);
    }
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(installed.len(), n);
    assert!(installed.contains(&net("10.0.0.1/32")));
    assert!(installed.contains(&net("10.255.255.1/32")));
    assert!(!installed.contains(&net("10.0.0.0/25")));

    // 2. IPv4 full set with 1 disjoint revocation + 65,535 overlapping replacements + 1 unrelated
    //    add sorting first: chains all 65,535 safely via spare-slot preference without single-swaps.
    let mut chain_base = new_v4;
    chain_base[n - 1] = "192.0.2.1/32".into();
    r.always_reachable = chain_base;
    assert!(g.apply(&r).rules_ok);
    let mut chain_want: Vec<String> = (0..(n - 1))
        .map(|i| format!("10.{}.{}.0/25", (i >> 8) & 255, i & 255))
        .collect();
    chain_want.push("1.1.1.1/32".into());
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_add_ops = 0;
        st.ctl_del_calls = 0;
        st.ctl_del_ops = 0;
    }
    r.always_reachable = chain_want;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    {
        let st = g.b.st();
        assert_eq!(st.ctl_add_calls, 1 + n);
        assert_eq!(st.ctl_add_ops, 2 * n);
        assert_eq!(st.ctl_del_calls, n);
        assert_eq!(st.ctl_del_ops, n);
    }
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(installed.len(), n);
    assert!(installed.contains(&net("1.1.1.1/32")));
    assert!(installed.contains(&net("10.0.0.0/25")));
    assert!(!installed.contains(&net("192.0.2.1/32")));

    // 3. IPv6 full set (65,536 entries) -> 65,536 one-for-one overlapping replacements in STATIC6.
    let old_v6: Vec<String> = (0..n).map(|i| format!("2001:db8:0:{i:x}::/64")).collect();
    let new_v6: Vec<String> = (0..n).map(|i| format!("2001:db8:0:{i:x}::1/128")).collect();
    r.always_reachable = old_v6;
    assert!(g.apply(&r).rules_ok);
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_add_ops = 0;
        st.ctl_del_calls = 0;
        st.ctl_del_ops = 0;
    }
    r.always_reachable = new_v6;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    {
        let st = g.b.st();
        assert_eq!(st.ctl_add_calls, 1 + n);
        assert_eq!(st.ctl_add_ops, 2 * n);
        assert_eq!(st.ctl_del_calls, n);
        assert_eq!(st.ctl_del_ops, n);
    }
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC6).into_iter().map(|(e, _)| e).collect();
    assert_eq!(installed.len(), n);
    assert!(installed.contains(&net("2001:db8:0:0::1/128")));
    assert!(installed.contains(&net("2001:db8:0:ffff::1/128")));
    assert!(!installed.contains(&net("2001:db8:0:0::/64")));
}

#[test]
fn full_set_nested_ipv6_replacement_end_to_end() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    // 127 nested IPv6 prefixes (`::/1 .. ::/127`) overlapping 16,384 leaf `/128`s inside `::/114`
    // (~1.87 million pairwise overlaps) replaced cleanly through normal `Engine::apply` on a full
    // 65,536-entry set.
    let n = STATIC_MAX as usize;
    let nested = 127usize;
    let leaves = 16_384usize;
    let stable = n - nested - leaves;

    let mut base: Vec<String> = Vec::with_capacity(n);
    for i in 0..leaves {
        base.push(format!("::{i:x}/128"));
    }
    for i in 0..nested {
        base.push(format!("fc00:ffff::{i:x}/128"));
    }
    for i in 0..stable {
        base.push(format!("fc00:1000:{:x}::{:x}/128", i >> 8, i & 255));
    }
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);

    // Replace the 127 disjoint `fc00:ffff::` entries + 16,384 `::0..::3fff` leaves with 127
    // nested prefixes (`::/1 .. ::/127`) plus 16,384 new disjoint `fc00:2000::` `/128`s.
    let mut want: Vec<String> = Vec::with_capacity(n);
    for len in 1..=nested {
        want.push(format!("::/{len}"));
    }
    for i in 0..leaves {
        want.push(format!("fc00:2000::{i:x}/128"));
    }
    want.extend_from_slice(&base[(leaves + nested)..]);
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_add_ops = 0;
        st.ctl_del_calls = 0;
        st.ctl_del_ops = 0;
    }
    r.always_reachable = want;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC6).into_iter().map(|(e, _)| e).collect();
    assert_eq!(installed.len(), n);
    assert!(installed.contains(&net("::/1")));
    assert!(installed.contains(&net("::/127")));
    assert!(!installed.contains(&net("::0/128")));
    assert!(installed.contains(&net("fc00:2000::0/128")));
}

#[test]
fn full_set_multi_spare_slot_reevaluates_refill_priority_after_ack() {
    use picket_edge_helper::fake::CtlLog;

    let mut g = unifi("filter-block-all-reject.rules");
    // Full set with 2 disjoint revocations (creating 2 spare slots!) + two 2-blocker overlapping
    // replacements:
    // - `10.0.0.0/16` replaced by `10.0.0.0/24` (a0) and `10.0.200.0/24` (a3, sorts LAST!)
    // - `10.1.0.0/24` replaced by `10.1.0.0/25` (a1) and `10.1.0.128/25` (a2, sort BETWEEN a0 & a3!)
    // Installing `10.0.0.0/24` promotes `10.0.200.0/24` to DirectUnlock; re-evaluating priority
    // after ACK must use spare slot #2 for `10.0.200.0/24` (unlocking `10.0.0.0/16` with ZERO
    // single-swaps) rather than batching `[10.0.0.0/24, 10.1.0.0/25]` and unlocking neither!
    let mut base: Vec<String> = vec![
        "10.0.0.0/16".into(),
        "10.1.0.0/24".into(),
        "192.0.2.1/32".into(),
        "192.0.2.2/32".into(),
    ];
    for i in 0..(STATIC_MAX as usize - 4) {
        base.push(format!("10.{}.{}.{}/32", 10 + (i >> 16), (i >> 8) & 255, i & 255));
    }
    let mut r = lan();
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);

    let mut want = base;
    want[0] = "10.0.0.0/24".into();
    want[1] = "10.0.200.0/24".into();
    want[2] = "10.1.0.0/25".into();
    want[3] = "10.1.0.128/25".into();

    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = want;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let log = g.b.st().ctl_log.take().unwrap();
    let s4_calls: Vec<_> = log
        .iter()
        .filter(|c| match c {
            CtlLog::Add { set, .. } | CtlLog::Del { set, .. } => *set == sets::STATIC4,
        })
        .collect();
    // 0: initial add (4, set_full)
    // 1: disjoint del [192.0.2.1/32, 192.0.2.2/32] -> 2 spare slots
    // 2: refill #1 sends ONLY [10.0.0.0/24] (1 progress add) -> promotes 10.0.200.0/24 to DirectUnlock!
    // 3: refill #2 sends [10.0.200.0/24] (DirectUnlock!) -> unlocks 10.0.0.0/16!
    // 4: safe del [10.0.0.0/16] (with BOTH replacements already installed!) -> 1 spare slot
    assert!(s4_calls.len() >= 5, "{s4_calls:?}");
    match s4_calls[2] {
        CtlLog::Add { elems, .. } => assert_eq!(
            elems,
            &vec![net("10.0.0.0/24")],
            "must send 1 progress add before re-evaluating priority"
        ),
        other => panic!("expected Add(10.0.0.0/24), got {other:?}"),
    }
    match s4_calls[3] {
        CtlLog::Add { elems, .. } => assert_eq!(
            elems,
            &vec![net("10.0.200.0/24")],
            "re-evaluated priority must use slot #2 for newly promoted DirectUnlock add"
        ),
        other => panic!("expected Add(10.0.200.0/24), got {other:?}"),
    }
    match s4_calls[4] {
        CtlLog::Del { elems, before, .. } => {
            assert_eq!(elems, &vec![net("10.0.0.0/16")]);
            assert!(before.contains(&net("10.0.0.0/24")));
            assert!(before.contains(&net("10.0.200.0/24")));
        }
        other => panic!("expected safe Del(10.0.0.0/16), got {other:?}"),
    }
}

#[test]
fn full_set_persistent_refill_transport_budget_caps_retries_while_disjoint_dels_finish() {
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    let mut base: Vec<String> = (0..STATIC_MAX)
        .map(|i| format!("10.{}.{}.{}/32", (i >> 16) & 255, (i >> 8) & 255, i & 255))
        .collect();
    let mut r = lan();
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);

    // 1. Recurring partial refill transport timeouts (1 entry resolves per timeout across 100
    //    replacements): persistent refill failure budget MUST cap total refill attempts to
    //    MAX_STATIC_DEL_RETRIES + 1 (4) rather than retrying 100 times quadratically, while
    //    disjoint deletions finish productively and the pass stays visibly pending.
    for (i, slot) in base.iter_mut().enumerate().take(100) {
        *slot = format!("198.51.100.{i}/32");
    }
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_add_ops = 0;
        st.ctl_del_calls = 0;
        // Slot 0: initial add (100, full set -> real set_full via at=100).
        // Slots 1..10: recurring partial timeouts installing only 1 entry per call.
        st.add_ctl_faults.push_back((100, IpsetError::Timeout));
        for _ in 0..10 {
            st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        }
    }
    r.always_reachable = base.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "{resp:?}"
    );
    {
        let st = g.b.st();
        assert_eq!(
            st.ctl_add_calls, 5,
            "1 initial add + at most 4 transport-failing refill rounds across the pass"
        );
        assert!(
            st.ctl_add_ops <= 100 + 4 * 100,
            "refill submissions must stay linearly bounded: {}",
            st.ctl_add_ops
        );
        assert_eq!(st.ctl_del_calls, 1, "all 100 disjoint deletes ran productively");
    }
    g.b.st().add_ctl_faults.clear();
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");

    // 2. Persistent zero-progress refill timeouts across multiple delete chunks: disjoint deletes
    //    continue across all chunks while refill stops after its bounded probe (not once per
    //    delete chunk).
    for (i, slot) in base.iter_mut().enumerate().take(200) {
        *slot = format!("203.0.113.{i}/32");
    }
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_del_calls = 0;
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        st.del_ctl_faults.push_back((64, IpsetError::Timeout));
        st.add_ctl_faults.push_back((200, IpsetError::Timeout)); // initial full set_full
        for _ in 0..6 {
            st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        }
    }
    r.always_reachable = base.clone();
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    {
        let st = g.b.st();
        assert_eq!(
            st.ctl_del_calls, 4,
            "disjoint deletes must still run productively across all 4 chunks"
        );
        assert_eq!(
            st.ctl_add_calls, 3,
            "1 initial add + 2 zero-progress refill probes must exhaust refill budget across chunks"
        );
    }
    // All 200 obsolete disjoint entries were revoked despite the refill outage.
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize - 200);
    g.b.st().add_ctl_faults.clear();
    g.b.st().del_ctl_faults.clear();
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
}

#[test]
fn full_set_simultaneous_hit_full_and_transport_timeout_blocks_swaps_and_caps_budget() {
    use std::sync::Arc;

    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // Full set with 3 disjoint revocations + 3 overlapping replacements:
    // - 10.1.0.0/24 -> 10.1.0.0/16 (a0)
    // - 10.2.0.0/24 -> 10.2.0.0/16 (a1)
    // - 10.3.0.0/24 -> 10.3.0.0/16 (a2)
    // After the 3 disjoint deletes free 3 slots, an external writer fills 2 slots so only 1 slot
    // remains; refill batch [a0, a1, a2] then gets mixed results in ONE call:
    //   a0 -> Ok (unlocks 10.1.0.0/24!), a1 -> set_full (hit_full), a2 -> Timeout (transport).
    // Verify:
    // 1. Disjoint/unlocked deletion of 10.1.0.0/24 STILL finishes productively.
    // 2. Simultaneous `hit_full` + `Timeout` records `refill_transport_error` and charges retry
    //    budget, so `run_single_swap_step` refuses to delete 10.2.0.0/24 or 10.3.0.0/24.
    // 3. Repeated `hit_full` + `Timeout` exhausts the bounded retry budget without looping.
    let mut base: Vec<String> = vec![
        "192.0.2.1/32".into(),
        "192.0.2.2/32".into(),
        "192.0.2.3/32".into(),
        "10.1.0.0/24".into(),
        "10.2.0.0/24".into(),
        "10.3.0.0/24".into(),
    ];
    for i in 0..(STATIC_MAX as usize - 6) {
        base.push(format!("10.{}.{}.{}/32", 20 + (i >> 16), (i >> 8) & 255, i & 255));
    }
    let mut r = lan();
    r.always_reachable = base.clone();
    assert!(g.apply(&r).rules_ok);

    let mut want = base;
    want[0] = "198.51.100.1/32".into();
    want[1] = "198.51.100.2/32".into();
    want[2] = "198.51.100.3/32".into();
    want[3] = "10.1.0.0/16".into();
    want[4] = "10.2.0.0/16".into();
    want[5] = "10.3.0.0/16".into();

    let b_hook = Arc::clone(&g.b);
    let mut injected = false;
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_del_calls = 0;
        // Slot 0: initial full-set add (6 entries, real set_full via at=6).
        // Slot 1: refill batch [a0, a1, a2] -> a0 Ok, a1 set_full, a2 Timeout!
        // Slot 2+: refill [a1] after deleting unlocked 10.1.0.0/24 -> hits Timeout at index 0.
        st.add_ctl_faults.push_back((6, IpsetError::Timeout));
        st.add_ctl_faults.push_back((2, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.on_del_ctl_chunk = Some(Box::new(move |_| {
            if !injected {
                injected = true;
                // Fill 2 of the 3 freed slots so only 1 free slot remains for refill [a0, a1, a2].
                let extra = [
                    SetOp {
                        set: sets::STATIC4,
                        elem: net("203.0.113.201/32"),
                        timeout: None,
                    },
                    SetOp {
                        set: sets::STATIC4,
                        elem: net("203.0.113.202/32"),
                        timeout: None,
                    },
                ];
                assert!(b_hook.ipset_add(&extra).iter().all(Result::is_ok));
            }
        }));
    }
    r.always_reachable = want;
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "simultaneous hit_full + transport error must report netlink_timeout: {resp:?}"
    );
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    // 10.1.0.0/16 landed AND its unlocked old entry 10.1.0.0/24 was deleted productively.
    assert!(installed.contains(&net("10.1.0.0/16")));
    assert!(!installed.contains(&net("10.1.0.0/24")));
    // Unreplaced overlapping entries MUST remain covered (no single-swap after ambiguous refill!).
    assert!(
        installed.contains(&net("10.2.0.0/24")),
        "10.2.0.0/24 coverage must not be deleted after simultaneous hit_full + transport failure"
    );
    assert!(
        installed.contains(&net("10.3.0.0/24")),
        "10.3.0.0/24 coverage must not be deleted after simultaneous hit_full + transport failure"
    );
    assert!(
        g.b.st().ctl_add_calls <= 3,
        "retry budget must stay bounded: {} calls",
        g.b.st().ctl_add_calls
    );

    // Clear faults/external entries and confirm clean recovery on next pass.
    {
        let mut st = g.b.st();
        st.on_del_ctl_chunk = None;
        st.add_ctl_faults.clear();
    }
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    let final_members: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(final_members.len(), STATIC_MAX as usize);
    assert!(final_members.contains(&net("10.2.0.0/16")));
    assert!(final_members.contains(&net("10.3.0.0/16")));
    assert!(!final_members.contains(&net("10.2.0.0/24")));

    // Part B: even if a subsequent refill round succeeds on a subset (`10.2.0.0/16` -> `10.2.0.0/24`
    // swapped via unlocked delete) while another earlier-timed-out entry (`10.3.0.0/24`) remains
    // pending and hits `set_full`, the pass MUST NOT erase the earlier transport error or run an
    // overlapping single-swap deletion on `10.3.0.0/16`.
    let mut next_want = r.always_reachable.clone();
    next_want[0] = "192.0.2.11/32".into();
    next_want[1] = "192.0.2.12/32".into();
    next_want[2] = "192.0.2.13/32".into();
    next_want[3] = "10.1.0.0/24".into();
    next_want[4] = "10.2.0.0/24".into();
    next_want[5] = "10.3.0.0/24".into();
    let b_hook2 = Arc::clone(&g.b);
    let mut del_calls_b = 0usize;
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.add_ctl_faults.push_back((6, IpsetError::Timeout)); // initial full add
        st.add_ctl_faults.push_back((2, IpsetError::Timeout)); // [a0 Ok, a1 set_full, a2 Timeout]
        st.on_del_ctl_chunk = Some(Box::new(move |_| {
            del_calls_b += 1;
            if del_calls_b == 1 {
                // Fill 2 of 3 freed slots so refill #1 gets [a0 Ok, a1 set_full, a2 Timeout].
                let extra = [
                    SetOp {
                        set: sets::STATIC4,
                        elem: net("203.0.113.211/32"),
                        timeout: None,
                    },
                    SetOp {
                        set: sets::STATIC4,
                        elem: net("203.0.113.212/32"),
                        timeout: None,
                    },
                ];
                assert!(b_hook2.ipset_add(&extra).iter().all(Result::is_ok));
            } else if del_calls_b == 3 {
                // After unlocked 10.2.0.0/16 deletes, re-occupy its slot so `a2` hits `set_full`.
                let extra = [SetOp {
                    set: sets::STATIC4,
                    elem: net("203.0.113.213/32"),
                    timeout: None,
                }];
                assert!(b_hook2.ipset_add(&extra).iter().all(Result::is_ok));
            }
        }));
    }
    r.always_reachable = next_want;
    let resp2 = g.apply(&r);
    assert!(!resp2.rules_ok, "{resp2:?}");
    assert!(
        resp2
            .pending
            .contains(&"entries:picket-static4:netlink_timeout".to_string()),
        "partial later refill success must not hide earlier transport error on still-pending add: {resp2:?}"
    );
    let installed2: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(installed2.contains(&net("10.1.0.0/24")));
    assert!(installed2.contains(&net("10.2.0.0/24")));
    assert!(
        installed2.contains(&net("10.3.0.0/16")),
        "unreplaced 10.3.0.0/16 must not be single-swapped after earlier refill transport failure"
    );
    g.b.st().on_del_ctl_chunk = None;
    let rep2 = g.e.pass(Mode::Reassert);
    assert!(rep2.rules_ok && rep2.pending.is_empty(), "{rep2:?}");
}

#[test]
fn referenced_incompatible_oversized_static_set_stays_bounded_and_preserves_coverage() {
    // 1. Referenced incompatible `picket-static6` with `maxelem = 262_144` and `131,073` existing
    //    entries: `check_set` reports `set:picket-static6:incompatible`, `sync_static` skips
    //    listing/allocating/mutating it (preserving all 131,073 entries), while healthy sibling
    //    `picket-static4` still converges cleanly.
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = vec!["198.51.100.1/32".into(), "2001:db8::1/128".into()];
    assert!(g.apply(&r).rules_ok);

    let oversize_count = 2 * STATIC_MAX as usize + 1; // 131,073 entries
    {
        let mut st = g.b.st();
        let big = st.sets.get_mut(sets::STATIC6).unwrap();
        big.maxelem = 262_144;
        big.members.clear();
        for i in 0..oversize_count {
            let ip =
                std::net::Ipv6Addr::new(0x2001, 0x0db8, (i >> 16) as u16, (i & 0xffff) as u16, 0, 0, 0, 1);
            big.members.insert(Elem::net(ip.into(), 128), None);
        }
        st.ctl_add_calls = 0;
        st.ctl_del_calls = 0;
        st.ctl_log = Some(Vec::new());
    }
    r.always_reachable = vec!["198.51.100.2/32".into(), "2001:db8:ffff::1/128".into()];
    let resp = g.apply(&r);
    assert!(!resp.rules_ok, "{resp:?}");
    assert!(
        resp.pending
            .contains(&"set:picket-static6:incompatible".to_string()),
        "incompatible referenced set must stay visibly pending: {resp:?}"
    );
    assert_eq!(
        g.b.members(sets::STATIC6).len(),
        oversize_count,
        "oversized referenced incompatible set must keep all existing coverage untouched"
    );
    let log = g.b.st().ctl_log.take().unwrap();
    assert!(
        !log.iter().any(|c| match c {
            picket_edge_helper::fake::CtlLog::Add { set, .. }
            | picket_edge_helper::fake::CtlLog::Del { set, .. } => *set == sets::STATIC6,
        }),
        "must not allocate or send ops for incompatible referenced set"
    );
    assert_eq!(
        nets(&g.b, sets::STATIC4),
        ["198.51.100.2/32"],
        "healthy sibling static4 still converges cleanly"
    );

    // 2. Compatible set whose header reports `elements == STATIC_MAX` (passing the pre-list fill
    //    check) while the live listing streams `STATIC_MAX + 1` rows: `sync_static` hits the
    //    callback `cut` guard at `STATIC_MAX`, reports `entries:picket-static6:too_many`, and
    //    deletes ZERO entries (never removes unrelated coverage from a truncated listing).
    let over_one = STATIC_MAX as usize + 1;
    {
        let mut st = g.b.st();
        let s = st.sets.get_mut(sets::STATIC6).unwrap();
        s.maxelem = STATIC_MAX;
        let keep: std::collections::BTreeMap<_, _> =
            s.members.iter().take(over_one).map(|(k, v)| (*k, *v)).collect();
        s.members = keep;
        st.header_elements_override
            .insert(sets::STATIC6.into(), STATIC_MAX);
        st.ctl_log = Some(Vec::new());
    }
    let rep = g.e.pass(Mode::Reassert);
    assert!(!rep.rules_ok, "{rep:?}");
    assert!(
        rep.pending
            .contains(&"entries:picket-static6:too_many".to_string()),
        "overflowing listing must report bounded too_many: {rep:?}"
    );
    assert_eq!(
        g.b.members(sets::STATIC6).len(),
        over_one,
        "truncated listing must never delete unrelated coverage"
    );
    let log2 = g.b.st().ctl_log.take().unwrap();
    assert!(
        !log2.iter().any(|c| match c {
            picket_edge_helper::fake::CtlLog::Add { set, .. }
            | picket_edge_helper::fake::CtlLog::Del { set, .. } => *set == sets::STATIC6,
        }),
        "truncated listing must never mutate STATIC6: {log2:?}"
    );
}

#[test]
fn full_set_one_covering_prefix_replaced_by_65536_hosts_batches_adds() {
    let mut g = unifi("filter-block-all-reject.rules");
    // Full STATIC4 (65,536 entries): 1 covering prefix `10.0.0.0/16` + 65,535 disjoint old entries.
    // Replace with all 65,536 `/32` hosts covering `10.0.0.0/16`. Independent `Progress` adds must
    // batch into ONE refill call (65,535 hosts) + ONE final swap add instead of 65,536 single calls!
    let n = STATIC_MAX as usize;
    let mut base: Vec<String> = Vec::with_capacity(n);
    base.push("10.0.0.0/16".into());
    for i in 0..(n - 1) {
        base.push(format!("198.18.{}.{}/32", (i >> 8) & 255, i & 255));
    }
    let mut r = lan();
    r.always_reachable = base;
    assert!(g.apply(&r).rules_ok);

    let want: Vec<String> = (0..n)
        .map(|i| format!("10.0.{}.{}/32", (i >> 8) & 255, i & 255))
        .collect();
    {
        let mut st = g.b.st();
        st.ctl_add_calls = 0;
        st.ctl_del_calls = 0;
    }
    r.always_reachable = want;
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");
    let add_calls = g.b.st().ctl_add_calls;
    assert!(
        add_calls <= 4,
        "replacing 1 covering prefix with 65,536 hosts must batch independent adds (got {add_calls} calls)"
    );
    let installed: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(installed.len(), n);
    assert!(!installed.contains(&net("10.0.0.0/16")));
    assert!(installed.contains(&net("10.0.0.0/32")));
    assert!(installed.contains(&net("10.0.255.255/32")));
}

#[test]
fn static_sync_fails_closed_on_undecoded_rows_and_retries_cleanly() {
    use picket_edge_helper::ipset::SetHeader;

    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = vec!["10.20.0.0/24".into(), "10.21.0.0/24".into()];
    assert!(g.apply(&r).rules_ok);

    // Override `ipset_list` header with `undecoded = 1` while replacing `10.21.0.0/24` with
    // `10.22.0.0/24` (keeping the member count at 2): helper MUST NOT diff/delete or cache
    // `static_checked` from an incomplete listing, so reassert reconciles without a count mismatch.
    let mut hdr = g.b.ipset_header(sets::STATIC4).unwrap().unwrap();
    hdr.undecoded = 1;
    {
        let mut st = g.b.st();
        st.list_header_override.insert(sets::STATIC4.into(), hdr);
        st.ctl_log = Some(Vec::new());
    }
    r.always_reachable = vec!["10.20.0.0/24".into(), "10.22.0.0/24".into()];
    let rep = g.apply(&r);
    assert!(!rep.rules_ok, "{rep:?}");
    assert!(
        rep.pending
            .contains(&"entries:picket-static4:undecoded".to_string()),
        "incomplete listing must be reported pending: {rep:?}"
    );
    assert_eq!(
        nets(&g.b, sets::STATIC4),
        ["10.20.0.0/24", "10.21.0.0/24"],
        "incomplete listing must leave existing static entries untouched"
    );
    assert!(g.b.st().ctl_log.take().unwrap().is_empty());

    // Once listing decodes cleanly, the uncached follow-up pass reconciles immediately despite
    // equal installed and desired member counts (2 == 2).
    g.b.st().list_header_override.remove(sets::STATIC4);
    let rep2 = g.e.pass(Mode::Reassert);
    assert!(rep2.rules_ok && rep2.pending.is_empty(), "{rep2:?}");
    assert_eq!(nets(&g.b, sets::STATIC4), ["10.20.0.0/24", "10.22.0.0/24"]);
    let _: SetHeader = g.b.ipset_header(sets::STATIC4).unwrap().unwrap();
}

fn fill_static4(reserved: usize) -> Vec<String> {
    let n = STATIC_MAX as usize - reserved;
    (0..n)
        .map(|i| format!("198.18.{}.{}/32", (i >> 8) & 255, i & 255))
        .collect()
}

#[test]
fn static_sync_initial_adds_prioritize_replacements_before_unrelated_when_one_slot_free() {
    use picket_edge_helper::fake::CtlLog;

    let mut g = unifi("filter-block-all-reject.rules");
    // Fill STATIC4 to `STATIC_MAX - 1` (exactly 1 spare slot out of 65,536).
    let filler = fill_static4(2);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable.push("10.0.0.0/24".into());
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize - 1);

    // Replace `10.0.0.0/24` with `10.0.0.1/32` AND add unrelated `1.1.1.1/32` (sorts earlier!).
    // `10.0.0.1/32` MUST occupy the spare slot BEFORE `10.0.0.0/24` is deleted, with zero gap.
    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = filler;
    r.always_reachable.push("1.1.1.1/32".into());
    r.always_reachable.push("10.0.0.1/32".into());
    let rep = g.apply(&r);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    assert!(
        g.b.members(sets::STATIC4)
            .iter()
            .any(|(e, _)| *e == net("1.1.1.1/32"))
    );
    assert!(
        g.b.members(sets::STATIC4)
            .iter()
            .any(|(e, _)| *e == net("10.0.0.1/32"))
    );
    assert!(
        !g.b.members(sets::STATIC4)
            .iter()
            .any(|(e, _)| *e == net("10.0.0.0/24"))
    );
    let log = g.b.st().ctl_log.take().unwrap();
    let del_before = log
        .iter()
        .find_map(|c| match c {
            CtlLog::Del { elems, before, .. } if elems.contains(&net("10.0.0.0/24")) => Some(before),
            _ => None,
        })
        .expect("old prefix deleted");
    assert!(
        del_before.contains(&net("10.0.0.1/32")),
        "replacement add must already be installed in the set before deleting old prefix"
    );
}

#[test]
fn static_sync_refill_prefers_completable_replacement_group_over_earlier_larger_group() {
    use picket_edge_helper::fake::CtlLog;

    let mut g = unifi("filter-block-all-reject.rules");
    // Fill STATIC4 completely (`STATIC_MAX`), reserving 6 slots for:
    // - 2 disjoint old entries (`198.19.0.1/32`, `198.19.0.2/32`) -> freeing 2 slots
    // - Group A (`10.0.0.0/24`, sorts earlier): replaced by 3 entries (`dep == 3`, does not fit in 2)
    // - Group B (`10.1.0.0/24`, `/25`, `/26`): all 3 cover `10.1.0.1/32` & `10.1.0.2/32` (`dep == 2`,
    //   so `direct_unlock_adds` is empty; installing Group B's 2 adds unlocks all 3 dels -> 3 free
    //   slots -> Group A finishes without any swap coverage gap!).
    let filler = fill_static4(6);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable.extend([
        "10.0.0.0/24".into(),
        "10.1.0.0/24".into(),
        "10.1.0.0/25".into(),
        "10.1.0.0/26".into(),
        "198.19.0.1/32".into(),
        "198.19.0.2/32".into(),
    ]);
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = filler;
    r.always_reachable.extend([
        "10.0.0.1/32".into(),
        "10.0.0.2/32".into(),
        "10.0.0.3/32".into(),
        "10.1.0.1/32".into(),
        "10.1.0.2/32".into(),
    ]);
    let rep = g.apply(&r);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize - 1);

    // Every overlapping deletion's `before` snapshot must already contain all of its
    // replacements (verifies actual installation before deletion, not mere add submission!).
    let log = g.b.st().ctl_log.take().unwrap();
    let del_before = |cidr: &str| {
        log.iter()
            .find_map(|c| match c {
                CtlLog::Del { elems, before, .. } if elems.contains(&net(cidr)) => Some(before),
                _ => None,
            })
            .unwrap()
    };
    for old_b in ["10.1.0.0/24", "10.1.0.0/25", "10.1.0.0/26"] {
        let before = del_before(old_b);
        assert!(before.contains(&net("10.1.0.1/32")));
        assert!(before.contains(&net("10.1.0.2/32")));
    }
    let before_a = del_before("10.0.0.0/24");
    assert!(before_a.contains(&net("10.0.0.1/32")));
    assert!(before_a.contains(&net("10.0.0.2/32")));
    assert!(before_a.contains(&net("10.0.0.3/32")));
}

#[test]
fn static_sync_single_swap_restores_deleted_prefix_on_definitive_add_rejection() {
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // Full STATIC4 (`STATIC_MAX`): filler + `10.0.0.0/24` + `10.1.0.0/24`.
    // Replace `10.0.0.0/24` -> `10.0.0.1/32` and `10.1.0.0/24` -> `10.1.0.1/32`.
    // Inject definitive `Kernel(22)` on the first swap add (`10.0.0.1/32`); old `10.0.0.0/24`
    // MUST be restored immediately before the freed slot can be spent on `10.1.0.1/32`.
    let filler = fill_static4(2);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable
        .extend(["10.0.0.0/24".into(), "10.1.0.0/24".into()]);
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    {
        let mut st = g.b.st();
        // Call 0 (initial add on full set) fails `set_full`; call 1 (swap replacement add) hits `Kernel(22)`.
        st.add_ctl_faults.push_back((
            0,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
    }
    r.always_reachable = filler;
    r.always_reachable
        .extend(["10.0.0.1/32".into(), "10.1.0.1/32".into()]);
    let rep = g.apply(&r);
    assert!(!rep.rules_ok, "{rep:?}");
    let members: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(members.len(), STATIC_MAX as usize);
    assert!(
        members.contains(&net("10.0.0.0/24")),
        "definitively rejected swap must restore old prefix immediately"
    );
    assert!(
        members.contains(&net("10.1.0.0/24")),
        "second prefix must remain intact after rollback stops the swap loop"
    );
    assert!(!members.contains(&net("10.0.0.1/32")));
    assert!(!members.contains(&net("10.1.0.1/32")));
}

#[test]
fn static_sync_bounds_pass_wide_delete_transport_retries_without_bounding_clean_swaps() {
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // 1. 10 clean overlapping single swaps on a full set with zero delete transport faults
    //    complete in one pass (clean swaps are not charged against the transport-retry bound).
    let n = 10usize;
    let filler = fill_static4(n);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable
        .extend((0..n).map(|i| format!("10.30.{i}.0/24")));
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    r.always_reachable = filler.clone();
    r.always_reachable
        .extend((0..n).map(|i| format!("10.30.{i}.0/25")));
    let clean = g.apply(&r);
    assert!(
        clean.rules_ok && clean.pending.is_empty(),
        "clean swaps must not be capped by the transport-retry bound: {clean:?}"
    );
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    // 2. When each overlapping swap's first delete hits a 5 s transport timeout and its retry
    //    succeeds, the pass-wide delete retry cap (6 failed deletes / 30 s) stops further swaps
    //    after 5 completed swaps + 1 capped failure (11 delete calls instead of 20), keeping
    //    every slot filled with zero dropped coverage.
    {
        let mut st = g.b.st();
        st.ctl_del_calls = 0;
        st.del_ctl_delay = Duration::from_secs(5);
        for _ in 0..n {
            // Even call fails at index 0 (`Timeout`); odd call (`at = 1` on 1-op batch) succeeds.
            st.del_ctl_faults.push_back((0, IpsetError::Timeout));
            st.del_ctl_faults.push_back((1, IpsetError::Timeout));
        }
    }
    let t0 = g.b.mono();
    r.always_reachable = filler;
    r.always_reachable
        .extend((0..n).map(|i| format!("10.30.{i}.0/26")));
    let bounded = g.apply(&r);
    let elapsed = g.b.mono() - t0;
    assert!(!bounded.rules_ok, "{bounded:?}");
    assert_eq!(
        g.b.st().ctl_del_calls,
        11,
        "must stop at the 6th failed delete (5 retried swaps + 1 capped fail) instead of running all 10"
    );
    assert_eq!(elapsed, Duration::from_secs(55));
    assert_eq!(
        g.b.members(sets::STATIC4).len(),
        STATIC_MAX as usize,
        "every succeeded swap delete must be refilled and untouched prefixes preserved"
    );
}

#[test]
fn static_sync_single_swap_retries_transient_transport_error_on_final_replacement() {
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // Full STATIC4 (`STATIC_MAX`) with 2 overlapping prefixes to replace
    // (`10.0.0.0/24` -> `10.0.0.1/32` and `10.1.0.0/24` -> `10.1.0.1/32`).
    // When swap 1's first replacement add hits a transient Timeout and its retry succeeds,
    // `refill_transport_error` must clear so swap 2 also completes in the same pass!
    let filler = fill_static4(2);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable
        .extend(["10.0.0.0/24".into(), "10.1.0.0/24".into()]);
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    {
        let mut st = g.b.st();
        // Call 0 (initial add on full set): real set_full; call 1 (swap 1 add): transient Timeout;
        // call 2 (retry of swap 1 add): succeeds; call 3 (swap 2 add): transient Timeout;
        // call 4 (retry of swap 2 add): succeeds! Each swap gets its own no-progress retry count.
        st.add_ctl_faults.push_back((
            2,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.add_ctl_faults.push_back((1, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.ctl_del_calls = 0;
    }
    r.always_reachable = filler;
    r.always_reachable
        .extend(["10.0.0.1/32".into(), "10.1.0.1/32".into()]);
    let rep = g.apply(&r);
    assert!(
        rep.rules_ok && rep.pending.is_empty(),
        "transient timeout on swap 1 replacement must recover and let swap 2 complete in the same pass: {rep:?}"
    );
    assert_eq!(
        g.b.st().ctl_del_calls,
        2,
        "must execute one delete per swap without repeating swap 1's delete"
    );
    let members: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert_eq!(members.len(), STATIC_MAX as usize);
    assert!(members.contains(&net("10.0.0.1/32")));
    assert!(members.contains(&net("10.1.0.1/32")));
    assert!(!members.contains(&net("10.0.0.0/24")));
    assert!(!members.contains(&net("10.1.0.0/24")));
}

#[test]
fn static_sync_initial_and_refill_prefer_completable_ancestor_only_group_over_partial_earlier_group() {
    use picket_edge_helper::fake::CtlLog;

    let mut g = unifi("filter-block-all-reject.rules");
    // Part 1 (initial spare slots = 2, `STATIC_MAX - 2` occupied):
    // - Group A (`10.0.0.0/24`, sorts earlier): needs 3 hosts (`10.0.0.1..=3/32`), does NOT fit in 2 slots.
    // - Group B (`10.1.0.0/26`, `/27`, `/28`): needs 2 wider ancestor adds (`10.1.0.0/24`, `/25`),
    //   which DO fit in 2 slots and unlock 3 deletions so Group A completes with zero coverage gap!
    let filler = fill_static4(6);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable.extend([
        "10.0.0.0/24".into(),
        "10.1.0.0/26".into(),
        "10.1.0.0/27".into(),
        "10.1.0.0/28".into(),
    ]);
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize - 2);

    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = filler.clone();
    r.always_reachable.extend([
        "10.0.0.1/32".into(),
        "10.0.0.2/32".into(),
        "10.0.0.3/32".into(),
        "10.1.0.0/24".into(),
        "10.1.0.0/25".into(),
    ]);
    let rep = g.apply(&r);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");

    let log = g.b.st().ctl_log.take().unwrap();
    let check_coverage = |log: &[CtlLog]| {
        let del_before = |cidr: &str| {
            log.iter()
                .find_map(|c| match c {
                    CtlLog::Del { elems, before, .. } if elems.contains(&net(cidr)) => Some(before),
                    _ => None,
                })
                .unwrap()
        };
        for old_b in ["10.1.0.0/26", "10.1.0.0/27", "10.1.0.0/28"] {
            let before = del_before(old_b);
            assert!(before.contains(&net("10.1.0.0/24")));
            assert!(before.contains(&net("10.1.0.0/25")));
        }
        let before_a = del_before("10.0.0.0/24");
        assert!(before_a.contains(&net("10.0.0.1/32")));
        assert!(before_a.contains(&net("10.0.0.2/32")));
        assert!(before_a.contains(&net("10.0.0.3/32")));
    };
    check_coverage(&log);

    // Part 2 (refill path on a completely full `STATIC_MAX` set):
    // 2 disjoint deletions (`198.19.0.1/32`, `198.19.0.2/32`) free 2 slots during refill; the
    // refill planner MUST pick Group B's 2 ancestor adds over partially filling Group A's 3 host
    // adds, unlocking Group B's 3 dels so Group A also completes with zero coverage gap!
    r.always_reachable = filler.clone();
    r.always_reachable.extend([
        "10.0.0.0/24".into(),
        "10.1.0.0/26".into(),
        "10.1.0.0/27".into(),
        "10.1.0.0/28".into(),
        "198.19.0.1/32".into(),
        "198.19.0.2/32".into(),
    ]);
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = filler;
    r.always_reachable.extend([
        "10.0.0.1/32".into(),
        "10.0.0.2/32".into(),
        "10.0.0.3/32".into(),
        "10.1.0.0/24".into(),
        "10.1.0.0/25".into(),
    ]);
    let rep2 = g.apply(&r);
    assert!(rep2.rules_ok && rep2.pending.is_empty(), "{rep2:?}");
    let log2 = g.b.st().ctl_log.take().unwrap();
    check_coverage(&log2);
}

#[test]
fn static_sync_shares_pass_wide_delete_retry_budget_across_all_sets() {
    use picket_edge_helper::ipset::IpsetError;

    let mut g = unifi("filter-block-all-reject.rules");
    // 1. Overlapping swaps across STATIC4 and EXEMPT4 share the single 6-retry / 30 s budget.
    let n = 5usize;
    let filler = fill_static4(n);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable
        .extend((0..n).map(|i| format!("10.40.{i}.0/24")));
    r.exempt = filler.clone();
    r.exempt.extend((0..n).map(|i| format!("10.41.{i}.0/24")));
    assert!(g.apply(&r).rules_ok);

    {
        let mut st = g.b.st();
        st.ctl_del_calls = 0;
        st.del_ctl_delay = Duration::from_secs(5);
        for _ in 0..(2 * n) {
            st.del_ctl_faults.push_back((0, IpsetError::Timeout));
            st.del_ctl_faults.push_back((1, IpsetError::Timeout));
        }
    }
    r.always_reachable = filler.clone();
    r.always_reachable
        .extend((0..n).map(|i| format!("10.40.{i}.0/25")));
    r.exempt = filler.clone();
    r.exempt.extend((0..n).map(|i| format!("10.41.{i}.0/25")));
    let bounded = g.apply(&r);
    assert!(!bounded.rules_ok, "{bounded:?}");
    // Total failed delete attempts across BOTH sets must share the single 6-retry / 30 s budget:
    // STATIC4 consumes 5 retries (10 calls), EXEMPT4 hits the 6th failed delete on its 1st swap (call 11) and stops!
    assert_eq!(
        g.b.st().ctl_del_calls,
        11,
        "retry budget must be shared across all static/exempt sets in a pass"
    );

    // 2. When STATIC4 exhausts the pass-wide delete budget (6 failures / 30 s), EXEMPT4 MUST NOT
    //    start a new ready-delete round at all (0 delete calls on EXEMPT4) and must report pending!
    let mut g2 = unifi("filter-block-all-reject.rules");
    let filler6 = fill_static4(6);
    let mut r2 = lan();
    r2.always_reachable = filler6.clone();
    r2.always_reachable
        .extend((0..6usize).map(|i| format!("10.42.{i}.0/24")));
    r2.exempt = vec!["10.43.0.1/32".into(), "10.43.0.2/32".into()];
    assert!(g2.apply(&r2).rules_ok);
    {
        let mut st = g2.b.st();
        st.ctl_del_calls = 0;
        st.del_ctl_delay = Duration::from_secs(5);
        for _ in 0..6 {
            st.del_ctl_faults.push_back((0, IpsetError::Timeout));
            st.del_ctl_faults.push_back((1, IpsetError::Timeout));
        }
    }
    r2.always_reachable = filler6;
    r2.always_reachable
        .extend((0..6usize).map(|i| format!("10.42.{i}.0/25")));
    r2.exempt = vec!["10.43.0.1/32".into()]; // 1 ready (disjoint) deletion on EXEMPT4
    let bounded2 = g2.apply(&r2);
    assert!(!bounded2.rules_ok, "{bounded2:?}");
    assert_eq!(
        g2.b.st().ctl_del_calls,
        11,
        "EXEMPT4 must not start a ready-delete round once STATIC4 already exhausted the pass-wide budget"
    );
    assert!(
        bounded2
            .pending
            .iter()
            .any(|p| p.starts_with(&format!("entries:{}:", sets::EXEMPT4))),
        "skipped EXEMPT4 ready deletions must remain reported in pending: {:?}",
        bounded2.pending
    );
    let exempt_members: Vec<_> = g2.b.members(sets::EXEMPT4).into_iter().map(|(e, _)| e).collect();
    assert!(
        exempt_members.contains(&net("10.43.0.2/32")),
        "EXEMPT4 ready deletion must be deferred to the next pass rather than exceeding budget"
    );
}

#[test]
fn static_sync_retains_and_retries_failed_swap_rollback_until_recovered_or_policy_changes() {
    use picket_edge_helper::ipset::IpsetError;

    // Case 1: Swap replacement gets a definitive kernel rejection AND immediate rollback times out.
    // Engine must retain the deleted old CIDR and restore it on the next pass once the socket
    // recovers while the replacement is still rejected.
    let mut g = unifi("filter-block-all-reject.rules");
    let filler = fill_static4(1);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable.push("10.50.0.0/24".into());
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    {
        let mut st = g.b.st();
        // Call 0 (initial add on full set): set_full; call 1 (swap replacement): definitive
        // kernel rejection; call 2 (immediate rollback of 10.50.0.0/24): transient Timeout!
        st.add_ctl_faults.push_back((
            1,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = filler.clone();
    r.always_reachable.push("10.50.0.1/32".into());
    let p1 = g.apply(&r);
    assert!(!p1.rules_ok, "{p1:?}");
    assert!(
        p1.pending
            .iter()
            .any(|p| p.contains("swap_restore:netlink_timeout")),
        "failed rollback must be reported in pending: {:?}",
        p1.pending
    );
    let members_after_p1: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(!members_after_p1.contains(&net("10.50.0.0/24")));
    assert!(!members_after_p1.contains(&net("10.50.0.1/32")));

    // Pass 2: replacement `10.50.0.1/32` is STILL definitively rejected, control socket recovered ->
    // engine MUST restore the retained `10.50.0.0/24` and clear pending restore.
    g.b.st().add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
    let p2 = g.e.pass(Mode::Reassert);
    assert!(!p2.rules_ok, "{p2:?}");
    let members_after_p2: std::collections::HashSet<_> =
        g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        members_after_p2.contains(&net("10.50.0.0/24")),
        "retained old CIDR must be restored on the next pass once rollback write succeeds"
    );

    // Case 2: If desired policy drops the rejected replacement before Pass 2, the pending restore
    // is discarded without re-adding the stale old CIDR.
    let mut g2 = unifi("filter-block-all-reject.rules");
    let mut r2 = lan();
    r2.always_reachable = filler.clone();
    r2.always_reachable.push("10.51.0.0/24".into());
    assert!(g2.apply(&r2).rules_ok);
    {
        let mut st = g2.b.st();
        st.add_ctl_faults.push_back((
            1,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r2.always_reachable = filler.clone();
    r2.always_reachable.push("10.51.0.1/32".into());
    assert!(!g2.apply(&r2).rules_ok);

    // Policy now removes `10.51.0.1/32` completely: `10.51.0.0/24` must NOT be restored.
    r2.always_reachable = filler;
    let p_drop = g2.apply(&r2);
    assert!(p_drop.rules_ok && p_drop.pending.is_empty(), "{p_drop:?}");
    let members2: std::collections::HashSet<_> =
        g2.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(!members2.contains(&net("10.51.0.0/24")));
}

#[test]
fn static_sync_retains_swap_on_timeout_avoids_blind_restore_on_unknown_outcome_and_reserves_slot() {
    use picket_edge_helper::ipset::IpsetError;

    let filler = fill_static4(1);

    // 1. Swap replacement retries BOTH time out -> retain `{old, replacement}` for the next pass.
    //    On Pass 2, another `Timeout` (unknown outcome!) must NOT blindly restore `old`; only a
    //    confirmed definitive rejection restores `old`.
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable.push("10.52.0.0/24".into());
    assert!(g.apply(&r).rules_ok);
    {
        let mut st = g.b.st();
        // Initial add hits full; swap replacement attempt 1 & retry 2 BOTH time out.
        st.add_ctl_faults.push_back((
            1,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r.always_reachable = filler.clone();
    r.always_reachable.push("10.52.0.1/32".into());
    assert!(!g.apply(&r).rules_ok);
    let m1: std::collections::HashSet<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(!m1.contains(&net("10.52.0.0/24")));
    assert!(!m1.contains(&net("10.52.0.1/32")));

    // Pass 2: replacement times out again (unknown outcome — may have committed with lost ACK!).
    // Helper MUST NOT re-add the revoked `10.52.0.0/24` while replacement outcome is unknown.
    g.b.st().add_ctl_faults.push_back((0, IpsetError::Timeout));
    let p2 = g.e.pass(Mode::Reassert);
    assert!(!p2.rules_ok, "{p2:?}");
    let m2: std::collections::HashSet<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        !m2.contains(&net("10.52.0.0/24")),
        "unknown transport/timeout replacement outcome must not blindly re-add revoked old CIDR"
    );

    // Pass 3: replacement now gets a CONFIRMED definitive kernel rejection -> helper restores old!
    g.b.st().add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
    let p3 = g.e.pass(Mode::Reassert);
    assert!(!p3.rules_ok, "{p3:?}");
    let m3: std::collections::HashSet<_> = g.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        m3.contains(&net("10.52.0.0/24")),
        "confirmed definitive rejection after prior swap timeout must restore retained old CIDR"
    );

    // 2. Slot reservation: when a pending swap restore holds the only free slot and fails to
    //    restore on Pass 2 while another rejected supernet protects the remaining old prefixes
    //    from deletion, an unrelated addition MUST NOT steal that slot; on Pass 3, once the socket
    //    recovers, the retained old CIDR restores into the preserved slot.
    let filler3 = fill_static4(3);
    let mut g2 = unifi("filter-block-all-reject.rules");
    let mut r2 = lan();
    r2.always_reachable = filler3.clone();
    r2.always_reachable.push("10.54.0.0/24".into());
    r2.always_reachable.push("10.54.2.0/25".into());
    r2.always_reachable.push("10.54.2.128/25".into());
    assert!(g2.apply(&r2).rules_ok);
    assert_eq!(g2.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    {
        let mut st = g2.b.st();
        st.add_ctl_faults.push_back((
            1,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r2.always_reachable = filler3.clone();
    r2.always_reachable.push("10.54.0.1/32".into());
    r2.always_reachable.push("10.54.2.0/25".into());
    r2.always_reachable.push("10.54.2.128/25".into());
    assert!(!g2.apply(&r2).rules_ok);
    assert_eq!(g2.b.members(sets::STATIC4).len(), STATIC_MAX as usize - 1);

    // Pass 2 (65,536 desired): `10.54.0.1/32` is still rejected and `10.54.0.0/24` restore times
    // out again; NEITHER another replacement group (`10.54.2.0/24` overlapping both `/25`s) NOR
    // unrelated `10.55.0.1/32` may consume the 1 reserved free slot!
    {
        let mut st = g2.b.st();
        // Call 0 (`pre_settle` for 10.54.0.1/32): Kernel(22); call 1 (`pre_settle` restore of
        // 10.54.0.0/24): Timeout. Neither `10.54.2.0/24` nor `10.55.0.1/32` may be submitted
        // into the reserved slot.
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r2.always_reachable = filler3.clone();
    r2.always_reachable.push("10.54.0.1/32".into());
    r2.always_reachable.push("10.54.2.0/24".into());
    r2.always_reachable.push("10.55.0.1/32".into());
    assert!(!g2.apply(&r2).rules_ok);
    let m_res: std::collections::HashSet<_> =
        g2.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        !m_res.contains(&net("10.54.2.0/24")),
        "other replacement groups must not consume the slot reserved for a pending swap restore"
    );
    assert!(
        !m_res.contains(&net("10.55.0.1/32")),
        "unrelated addition must not consume the slot reserved for a pending swap restore"
    );

    // Pass 3: socket recovers (`10.54.0.1/32` and `10.54.2.0/24` rejected) -> `10.54.0.0/24`
    // restores into the preserved slot ahead of both `10.54.2.0/24` and `10.55.0.1/32`.
    {
        let mut st = g2.b.st();
        // Call 0 (`pre_settle` for 10.54.0.1/32): Kernel(22); call 1 (`pre_settle` restore of
        // 10.54.0.0/24): Ok (consumes the reserved slot); call 2 (10.54.2.0/24 + 10.55.0.1/32):
        // 10.54.2.0/24 Kernel(22) keeps both `/25`s protected so set stays full at 65,536.
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.add_ctl_faults.push_back((usize::MAX, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
    }
    assert!(!g2.e.pass(Mode::Reassert).rules_ok);
    let m_restored: std::collections::HashSet<_> =
        g2.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        m_restored.contains(&net("10.54.0.0/24")),
        "retained old CIDR must restore into its reserved slot once rollback write succeeds"
    );
    assert!(!m_restored.contains(&net("10.55.0.1/32")));

    // 3. When the replacement had committed with a lost ACK (present on the next fresh listing),
    //    pruning discards the pending restore and NEVER re-adds the revoked old CIDR.
    let mut g3 = unifi("filter-block-all-reject.rules");
    let mut r3 = lan();
    r3.always_reachable = filler.clone();
    r3.always_reachable.push("10.56.0.0/24".into());
    assert!(g3.apply(&r3).rules_ok);
    {
        let mut st = g3.b.st();
        st.add_ctl_faults.push_back((
            1,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r3.always_reachable = filler;
    r3.always_reachable.push("10.56.0.1/32".into());
    assert!(!g3.apply(&r3).rules_ok);
    // Simulate the replacement having committed in the kernel before the lost ACK.
    assert!(
        g3.b.ipset_add_ctl(&[picket_edge_helper::backend::SetOp {
            set: sets::STATIC4,
            elem: net("10.56.0.1/32"),
            timeout: None,
        }])[0]
            .is_ok()
    );
    let p_fresh = g3.e.pass(Mode::Reassert);
    assert!(p_fresh.rules_ok && p_fresh.pending.is_empty(), "{p_fresh:?}");
    let m_fresh: std::collections::HashSet<_> =
        g3.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(m_fresh.contains(&net("10.56.0.1/32")));
    assert!(
        !m_fresh.contains(&net("10.56.0.0/24")),
        "fresh listing showing replacement present must drop pending restore without re-adding old CIDR"
    );
}

#[test]
fn full_set_swap_prefers_slot_freeing_consolidation_before_split() {
    use picket_edge_helper::fake::CtlLog;

    let mut g = unifi("filter-block-all-reject.rules");
    // Full set: `10.0.0.0/24` (to split into 2 hosts) + `10.1.0.0/26`, `/27`, `/28` (to merge
    // into `10.1.0.0/24`) + filler = STATIC_MAX.
    let filler = fill_static4(4);
    let mut r = lan();
    r.always_reachable = filler.clone();
    r.always_reachable.push("10.0.0.0/24".into());
    r.always_reachable.push("10.1.0.0/26".into());
    r.always_reachable.push("10.1.0.64/27".into());
    r.always_reachable.push("10.1.0.96/28".into());
    assert!(g.apply(&r).rules_ok);
    assert_eq!(g.b.members(sets::STATIC4).len(), STATIC_MAX as usize);

    g.b.st().ctl_log = Some(Vec::new());
    r.always_reachable = filler;
    r.always_reachable.push("10.0.0.1/32".into());
    r.always_reachable.push("10.0.0.2/32".into());
    r.always_reachable.push("10.1.0.0/24".into());
    let resp = g.apply(&r);
    assert!(resp.rules_ok && resp.pending.is_empty(), "{resp:?}");

    let log = g.b.st().ctl_log.take().unwrap();
    let mut del_10_0_before: Option<std::collections::HashSet<_>> = None;
    let mut first_del: Option<picket_edge_helper::ipset::Elem> = None;
    for entry in &log {
        if let CtlLog::Del {
            set, elems, before, ..
        } = entry
            && *set == sets::STATIC4
        {
            if first_del.is_none() {
                first_del = elems.first().copied();
            }
            if elems.contains(&net("10.0.0.0/24")) {
                del_10_0_before = Some(before.iter().copied().collect());
            }
        }
    }
    assert_ne!(
        first_del,
        Some(net("10.0.0.0/24")),
        "must swap one of the 10.1.0.0 consolidation prefixes first, not 10.0.0.0/24"
    );
    let before = del_10_0_before.expect("10.0.0.0/24 must be deleted once both hosts are installed");
    assert!(
        before.contains(&net("10.0.0.1/32")) && before.contains(&net("10.0.0.2/32")),
        "both 10.0.0.1/32 and 10.0.0.2/32 must be installed before deleting 10.0.0.0/24"
    );
}

#[test]
fn swap_retains_recovery_for_unknown_delete_partial_split_and_priority_refill_continuation() {
    use picket_edge_helper::ipset::IpsetError;

    let filler1 = fill_static4(1);

    // 1. Unknown swap-delete outcome: kernel actually deletes `10.60.0.0/24`, but the helper sees
    //    transport timeouts (`freed == 0 && !single.is_empty()`). Pass 2's fresh listing sees
    //    `10.60.0.0/24` absent; when `10.60.0.1/32` is definitively rejected, helper restores
    //    `10.60.0.0/24`!
    let mut g1 = unifi("filter-block-all-reject.rules");
    let mut r1 = lan();
    r1.always_reachable = filler1.clone();
    r1.always_reachable.push("10.60.0.0/24".into());
    assert!(g1.apply(&r1).rules_ok);
    {
        let mut st = g1.b.st();
        // Initial add hits full; swap delete attempt 1 & retry 2 fail with Timeout!
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r1.always_reachable = filler1.clone();
    r1.always_reachable.push("10.60.0.1/32".into());
    assert!(!g1.apply(&r1).rules_ok);
    g1.b.st().del_ctl_faults.clear();
    // Simulate kernel having applied the delete despite lost ACK.
    assert!(
        g1.b.ipset_del_ctl(&[picket_edge_helper::backend::SetOp {
            set: sets::STATIC4,
            elem: net("10.60.0.0/24"),
            timeout: None,
        }])[0]
            .is_ok()
    );
    // Pass 2: replacement `10.60.0.1/32` gets definitive Kernel(22) -> helper restores `10.60.0.0/24`.
    g1.b.st().add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
    assert!(!g1.e.pass(Mode::Reassert).rules_ok);
    let m1: std::collections::HashSet<_> = g1.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        m1.contains(&net("10.60.0.0/24")),
        "unknown swap-delete outcome must retain old CIDR and restore it when replacement is rejected"
    );

    // 2. Partial 1-for-2 swap recovery: full set holds filler + `10.61.0.0/24` + `10.61.9.0/24`.
    //    In Pass 1, disjoint delete of `10.61.9.0/24` fails definitively (`Kernel(1)`), keeping the
    //    set full so the engine performs a partial 1-for-2 swap: deletes `10.61.0.0/24` and
    //    installs `10.61.0.1/32`, leaving `10.61.0.2/32` pending (`set_full`). In Pass 2,
    //    `10.61.0.2/32` is definitively rejected (`Kernel(22)`) and `10.61.9.0/24` deletes cleanly
    //    -> engine MUST restore `10.61.0.0/24` into the freed slot!
    let filler2 = fill_static4(2);
    let mut g_part = unifi("filter-block-all-reject.rules");
    let mut r_part = lan();
    r_part.always_reachable = filler2.clone();
    r_part.always_reachable.push("10.61.0.0/24".into());
    r_part.always_reachable.push("10.61.9.0/24".into());
    assert!(g_part.apply(&r_part).rules_ok);
    assert_eq!(g_part.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    g_part.b.st().del_ctl_faults.push_back((0, IpsetError::Kernel(1)));
    r_part.always_reachable = filler2;
    r_part.always_reachable.push("10.61.0.1/32".into());
    r_part.always_reachable.push("10.61.0.2/32".into());
    assert!(!g_part.apply(&r_part).rules_ok);
    let m_p1: std::collections::HashSet<_> = g_part
        .b
        .members(sets::STATIC4)
        .into_iter()
        .map(|(e, _)| e)
        .collect();
    assert!(!m_p1.contains(&net("10.61.0.0/24")));
    assert!(m_p1.contains(&net("10.61.0.1/32")));
    assert!(!m_p1.contains(&net("10.61.0.2/32")));
    assert!(m_p1.contains(&net("10.61.9.0/24")));

    // Pass 2: `10.61.0.2/32` gets definitive `Kernel(22)` in `pre_settle` (set still full, so
    // immediate restore hits `set_full` and reserves 1 slot); then disjoint delete removes
    // `10.61.9.0/24` and `settle_pending_swap_restores` restores `10.61.0.0/24`!
    g_part
        .b
        .st()
        .add_ctl_faults
        .push_back((0, IpsetError::Kernel(22)));
    assert!(!g_part.e.pass(Mode::Reassert).rules_ok);
    let m_p2: std::collections::HashSet<_> = g_part
        .b
        .members(sets::STATIC4)
        .into_iter()
        .map(|(e, _)| e)
        .collect();
    assert!(
        m_p2.contains(&net("10.61.0.0/24")),
        "partial 1-for-2 swap must retain old /24 and restore it if the second host is rejected"
    );

    // 3. Priority refill continuation: after a retained swap replacement is pending on a full set,
    //    2 disjoint deletes free 2 slots (`dels_empty == true`) with 1 priority replacement + 1
    //    unrelated add pending -> BOTH must install in the same pass!
    let filler2b = fill_static4(2);
    let mut g3 = unifi("filter-block-all-reject.rules");
    let mut r3 = lan();
    r3.always_reachable = filler2b.clone();
    r3.always_reachable.push("10.62.0.0/24".into());
    r3.always_reachable.push("10.62.9.1/32".into());
    assert!(g3.apply(&r3).rules_ok);
    // Pass 1: swap `10.62.0.0/24` -> `10.62.0.1/32`, times out on replacement so it stays retained
    // while `10.62.9.1/32` stays in the set.
    {
        let mut st = g3.b.st();
        st.add_ctl_faults.push_back((
            1,
            IpsetError::Kernel(picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL),
        ));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    r3.always_reachable = filler2b.clone();
    r3.always_reachable.push("10.62.0.1/32".into());
    r3.always_reachable.push("10.62.9.1/32".into());
    assert!(!g3.apply(&r3).rules_ok);
    // Fill the 1 freed slot externally with another old disjoint entry so Pass 2 starts full (0 spare
    // slots) and must free 2 slots via 2 disjoint deletes before refilling!
    assert!(
        g3.b.ipset_add_ctl(&[picket_edge_helper::backend::SetOp {
            set: sets::STATIC4,
            elem: net("10.62.9.2/32"),
            timeout: None,
        }])[0]
            .is_ok()
    );
    assert_eq!(g3.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    // Pass 2: drop BOTH `10.62.9.1/32` and `10.62.9.2/32` (2 disjoint deletes) and add retained
    // `10.62.0.1/32` + unrelated `10.62.8.1/32`. `pre_settle` hits `set_full` (0 spare slots),
    // disjoint deletes free 2 slots (`dels_empty == true`), priority batch installs `10.62.0.1/32`
    // (releasing its reserved slot), and refill MUST continue to install `10.62.8.1/32` in the same pass!
    r3.always_reachable = filler2b;
    r3.always_reachable.push("10.62.0.1/32".into());
    r3.always_reachable.push("10.62.8.1/32".into());
    let p_cont = g3.apply(&r3);
    assert!(p_cont.rules_ok && p_cont.pending.is_empty(), "{p_cont:?}");
    let m3: std::collections::HashSet<_> = g3.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(m3.contains(&net("10.62.0.1/32")));
    assert!(
        m3.contains(&net("10.62.8.1/32")),
        "refill must continue after priority batch frees remaining slot when dels_empty"
    );
}

#[test]
fn rollback_slot_reservations_protect_rejected_groups_and_report_deferred_adds() {
    use picket_edge_helper::ipset::IpsetError;
    use picket_edge_helper::ipset::proto::IPSET_ERR_HASH_FULL;

    // 1. Rollback-only group (definitive rejection + timed-out rollback) must keep its 1 free slot
    //    reserved against its own remaining sibling replacement.
    let filler3 = fill_static4(3);
    let mut g1 = unifi("filter-block-all-reject.rules");
    let mut r1 = lan();
    r1.always_reachable = filler3.clone();
    r1.always_reachable.push("10.71.0.0/24".into());
    r1.always_reachable.push("10.71.8.1/32".into());
    r1.always_reachable.push("10.71.8.2/32".into());
    assert!(g1.apply(&r1).rules_ok);
    assert_eq!(g1.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    // Pass 1: fail the 2 disjoint deletes (`10.71.8.1/32`, `10.71.8.2/32`) with Kernel(1) so the
    // set stays full at 65,536 while the 1-for-3 swap replaces `10.71.0.0/24` with `10.71.0.1/32`
    // and leaves `[10.71.0.128/25, 10.71.0.160/28]` pending in `pending_swap_restores`.
    g1.b.st().del_ctl_faults.push_back((0, IpsetError::Kernel(1)));
    r1.always_reachable = filler3.clone();
    r1.always_reachable.push("10.71.0.1/32".into());
    r1.always_reachable.push("10.71.0.128/25".into());
    r1.always_reachable.push("10.71.0.160/28".into());
    assert!(!g1.apply(&r1).rules_ok);
    assert_eq!(g1.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    // Remove `10.71.8.1/32` externally and keep `10.71.8.2/32` in desired (dropping 1 filler) so
    // Pass 2 starts with `spare_slots == 1` and zero deletions.
    assert!(
        g1.b.ipset_del_ctl(&[picket_edge_helper::backend::SetOp {
            set: sets::STATIC4,
            elem: net("10.71.8.1/32"),
            timeout: None,
        }])[0]
            .is_ok()
    );
    r1.always_reachable = filler3[..filler3.len() - 1].to_vec();
    r1.always_reachable.push("10.71.8.2/32".into());
    r1.always_reachable.push("10.71.0.1/32".into());
    r1.always_reachable.push("10.71.0.128/25".into());
    r1.always_reachable.push("10.71.0.160/28".into());
    // Pass 2: `10.71.0.128/25` is definitively rejected (`Kernel(22)`) and rollback of
    // `10.71.0.0/24` times out; also fail deletion of the dropped filler so spare_slots stays 1.
    // Sibling `10.71.0.160/28` must NOT steal the 1 reserved free slot!
    {
        let mut st = g1.b.st();
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.add_ctl_faults.push_back((0, IpsetError::Timeout));
        st.del_ctl_faults.push_back((0, IpsetError::Kernel(1)));
    }
    assert!(!g1.apply(&r1).rules_ok);
    let m1: std::collections::HashSet<_> = g1.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        !m1.contains(&net("10.71.0.160/28")),
        "sibling replacement of a definitively rejected group must not consume its rollback slot"
    );
    assert_eq!(m1.len(), STATIC_MAX as usize - 1, "rollback slot must stay free");
    // Pass 3: `10.71.0.128/25` still rejected, transport recovered -> `10.71.0.0/24` restores!
    g1.b.st().add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
    assert!(!g1.e.pass(Mode::Reassert).rules_ok);
    let m1_after: std::collections::HashSet<_> =
        g1.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        m1_after.contains(&net("10.71.0.0/24")),
        "old prefix must restore into its preserved rollback slot once transport recovers"
    );

    // 2. Priority refill for group A (`[10.72.0.2/32, 10.72.0.3/32]`) must never consume group B's
    //    reserved rollback slot when 2 disjoint deletions free 2 slots.
    let filler5 = fill_static4(5);
    let mut g2 = unifi("filter-block-all-reject.rules");
    let mut r2 = lan();
    r2.always_reachable = filler5.clone();
    r2.always_reachable.push("10.72.0.0/24".into());
    r2.always_reachable.push("10.72.1.0/24".into());
    r2.always_reachable.push("10.72.9.1/32".into());
    r2.always_reachable.push("10.72.9.2/32".into());
    r2.always_reachable.push("10.72.9.3/32".into());
    assert!(g2.apply(&r2).rules_ok);
    assert_eq!(g2.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    // Pass 1: fail the 3 disjoint deletes (`10.72.9.1..=3`) with Kernel(1) so the set stays full
    // at 65,536 while partial swaps replace `10.72.0.0/24` -> `10.72.0.1/32` (leaving 2 hosts
    // pending) and `10.72.1.0/24` -> `10.72.1.1/32` (leaving `10.72.1.2/32` pending).
    g2.b.st().del_ctl_faults.push_back((0, IpsetError::Kernel(1)));
    r2.always_reachable = filler5;
    r2.always_reachable.push("10.72.0.1/32".into());
    r2.always_reachable.push("10.72.0.2/32".into());
    r2.always_reachable.push("10.72.0.3/32".into());
    r2.always_reachable.push("10.72.1.1/32".into());
    r2.always_reachable.push("10.72.1.2/32".into());
    assert!(!g2.apply(&r2).rules_ok);
    assert_eq!(g2.b.members(sets::STATIC4).len(), STATIC_MAX as usize);
    // Pass 2: let ONLY 2 of the 3 disjoint deletes succeed (`10.72.9.1/32` & `10.72.9.2/32`; index
    // 2 `10.72.9.3/32` fails with Kernel(1)). In `pre_settle`: calls 0 & 1 (`10.72.0.2/32`,
    // `10.72.0.3/32`) hit real `set_full`; call 2 (`10.72.1.2/32`) gets definitive `Kernel(22)`,
    // and call 3 (immediate rollback of `10.72.1.0/24`) hits real `set_full`. Then 2 disjoint
    // deletes free 2 slots: group A may consume at most 1 slot, leaving the 2nd slot for
    // `settle_one_pending_restore` to restore `10.72.1.0/24`!
    {
        let mut st = g2.b.st();
        st.add_ctl_faults.push_back((usize::MAX, IpsetError::Timeout));
        st.add_ctl_faults.push_back((usize::MAX, IpsetError::Timeout));
        st.add_ctl_faults.push_back((0, IpsetError::Kernel(22)));
        st.del_ctl_faults.push_back((2, IpsetError::Kernel(1)));
    }
    assert!(!g2.e.pass(Mode::Reassert).rules_ok);
    let m2: std::collections::HashSet<_> = g2.b.members(sets::STATIC4).into_iter().map(|(e, _)| e).collect();
    assert!(
        m2.contains(&net("10.72.1.0/24")),
        "group A priority refill must leave group B's reserved rollback slot so 10.72.1.0/24 restores"
    );
    assert!(
        m2.contains(&net("10.72.0.2/32")) ^ m2.contains(&net("10.72.0.3/32")),
        "group A should advance by only its own 1 slot"
    );

    // 3. Deferred ordinary adds with no deletions must never report `rules_ok == true` even when
    //    `set_full` occurred only in `pre_settle` (e.g. concurrent writer) and `update_static_members`
    //    itself saw no write error.
    let filler2 = fill_static4(2);
    let mut g3 = unifi("filter-block-all-reject.rules");
    let mut r3 = lan();
    r3.always_reachable = filler2.clone();
    r3.always_reachable.push("10.73.0.0/24".into());
    r3.always_reachable.push("10.73.9.1/32".into());
    assert!(g3.apply(&r3).rules_ok);
    // Pass 1: fail disjoint delete of `10.73.9.1/32` so 1-for-2 swap replaces `10.73.0.0/24` with
    // `10.73.0.1/32` and leaves `10.73.0.2/32` pending in `pending_swap_restores`.
    g3.b.st().del_ctl_faults.push_back((0, IpsetError::Kernel(1)));
    r3.always_reachable = filler2.clone();
    r3.always_reachable.push("10.73.0.1/32".into());
    r3.always_reachable.push("10.73.0.2/32".into());
    assert!(!g3.apply(&r3).rules_ok);
    // Remove `10.73.9.1/32` and 1 filler externally so `have` has 65,534 entries (`del_cidrs` is
    // empty!) while `want` has `10.73.0.2/32` (retained) + `10.73.8.1/32` (ordinary).
    assert!(
        g3.b.ipset_del_ctl(&[
            picket_edge_helper::backend::SetOp {
                set: sets::STATIC4,
                elem: net("10.73.9.1/32"),
                timeout: None,
            },
            picket_edge_helper::backend::SetOp {
                set: sets::STATIC4,
                elem: net(filler2.last().unwrap()),
                timeout: None,
            },
        ])
        .into_iter()
        .all(|r| r.is_ok())
    );
    // Pass 2: inject `set_full` ONLY on `pre_settle`'s recovery add (`10.73.0.2/32`), simulating a
    // concurrent writer filling the set right after listing; `spare_slots` drops to 0, ordinary add
    // `10.73.8.1/32` is deferred with zero deletions and zero errors in `update_static_members`.
    g3.b.st()
        .add_ctl_faults
        .push_back((0, IpsetError::Kernel(IPSET_ERR_HASH_FULL)));
    r3.always_reachable = filler2[..filler2.len() - 1].to_vec();
    r3.always_reachable.push("10.73.0.1/32".into());
    r3.always_reachable.push("10.73.0.2/32".into());
    r3.always_reachable.push("10.73.8.1/32".into());
    let p3 = g3.apply(&r3);
    assert!(
        !p3.rules_ok && p3.pending.iter().any(|p| p.contains("deferred_adds")),
        "deferred ordinary additions must keep rules_ok false: {p3:?}"
    );
}
