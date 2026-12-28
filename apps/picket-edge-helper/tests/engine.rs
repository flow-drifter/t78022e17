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
use picket_edge_helper::backend::{Backend, SetOp, kernel_set};
use picket_edge_helper::engine::{Engine, Mode, kernel_sets};
use picket_edge_helper::fake::FakeBackend;
use picket_edge_helper::ipset::{CreateSpec, Elem};
use picket_edge_helper::iptables::layout::{DNS6, FWD, MON};
use picket_edge_helper::iptables::nat::IfAddr;
use picket_edge_helper::iptables::plan::chain_rules;
use picket_edge_helper::iptables::{ExecError, Family, TableName};
use picket_edge_helper::rules::{RULES_FILE, RulesFile};
use picket_edge_helper::shared::Shared;
use picket_edge_helper::snapshot::{self, SNAP_FILE};
use picket_helper_api::FwMode;
use picket_helper_api::helper::{IfName, RedirectCheck, sets};

const WAN: &str = "UBIOS_LAN_WAN_USER";

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

// ---- start-up ----------------------------------------------------------------------------------

#[test]
fn startup_creates_sets_and_chains() {
    let mut g = unifi("filter-block-all-reject.rules");
    // Without rules only the global sets: per-device ones belong to protected interfaces.
    assert_eq!(g.b.st().created.len(), 2);
    for (d, i) in kernel_sets(&[]) {
        assert!(i.is_none());
        let h = g.b.ipset_header(d.name).unwrap().unwrap();
        assert_eq!(h.maxelem, Some(d.maxelem));
    }
    assert!(g.b.ipset_header(sets::PICKET4).unwrap().is_none());
    assert_eq!(
        g.b.ipset_header(sets::PICKET_G6).unwrap().unwrap().type_name,
        "hash:ip"
    );
    g.apply(&lan());
    // One per-device set per protected interface and family.
    for iface in ["br0", "br10"] {
        for v4 in [true, false] {
            let h = g.b.ipset_header(&pair(v4, iface)).unwrap().unwrap();
            assert_eq!(
                (h.type_name.as_str(), h.timeout, h.maxelem),
                ("hash:net,net", Some(300), Some(262_144))
            );
        }
    }
    assert!(
        g.b.ipset_header(sets::PICKET4).unwrap().is_none(),
        "no set for every interface"
    );
    for f in [Family::V4, Family::V6] {
        assert_eq!(g.chain(f, FWD), chain_rules(f, FWD, &lan_pairs()));
        assert_eq!(g.chain(f, MON), chain_rules(f, MON, &lan_pairs()));
    }
    assert_eq!(
        g.chain(Family::V6, FWD)[2..4],
        [
            "-i br0 -m set --match-set picket6-br0 src,dst -j ACCEPT",
            "-i br10 -m set --match-set picket6-br10 src,dst -j ACCEPT",
        ]
    );
}

#[test]
fn per_device_sets_follow_the_protected_interfaces() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    g.b.ipset_add(&[SetOp {
        ingress: Some(ifn("br10")),
        set: sets::PICKET4,
        elem: Elem::host_pair(ip("192.168.10.5"), ip("1.1.1.1")),
        timeout: Some(100),
    }]);
    assert_eq!(g.b.members(&pair(true, "br10")).len(), 1);
    assert!(
        g.b.members(&pair(true, "br0")).is_empty(),
        "only br10's set holds it"
    );
    // br10 goes off: its chain rules go, then its sets with whatever they held.
    let r = g.apply(&req(&[("br0", FwMode::Enforce), ("br10", FwMode::Off)]));
    assert!(r.rules_ok, "{r:?}");
    for v4 in [true, false] {
        assert!(g.b.ipset_header(&pair(v4, "br10")).unwrap().is_none());
        assert!(g.b.ipset_header(&pair(v4, "br0")).unwrap().is_some());
    }
    assert_eq!(
        g.chain(Family::V4, FWD),
        chain_rules(Family::V4, FWD, &[ifn("br0")])
    );
    // Back to monitor: a fresh, empty set; the entry it had doesn't come back. A newly
    // protected interface's set isn't a recreated one: the edge has nothing to re-send for it.
    let _ = g.take_events();
    g.apply(&lan());
    assert!(g.b.members(&pair(true, "br10")).is_empty());
    assert!(
        g.take_events()
            .repaired
            .is_none_or(|r| r.recreated_sets.is_empty())
    );
    // An entry for an interface without a set is refused, never put in another one's.
    let r = g.b.ipset_add(&[SetOp {
        ingress: Some(ifn("br20")),
        set: sets::PICKET4,
        elem: Elem::host_pair(ip("192.168.10.5"), ip("1.1.1.1")),
        timeout: Some(100),
    }]);
    assert!(r[0].as_ref().is_err_and(|e| e.is_no_set()));
}

#[test]
fn reactivating_an_interface_after_interrupted_cleanup_starts_empty() {
    let mut g = unifi("filter-block-all-reject.rules");
    assert!(g.apply(&lan()).rules_ok);
    for iface in ["br0", "br10"] {
        assert!(
            g.b.ipset_add(&[SetOp {
                ingress: Some(ifn(iface)),
                set: sets::PICKET4,
                elem: Elem::host_pair(ip("192.0.2.8"), ip("203.0.113.1")),
                timeout: Some(100),
            }])[0]
                .is_ok()
        );
    }

    // A crash after saving the new policy but before removing the old kernel sets.
    let file = RulesFile {
        version: RulesFile::VERSION,
        disabled: false,
        dns_bypass: false,
        apply: Some(req(&[("br0", FwMode::Enforce)])),
    };
    g.b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    let mut restarted = Engine::new(g.b.clone(), Shared::new());
    restarted.startup().unwrap();
    assert!(restarted.apply(&lan()).unwrap().rules_ok);
    assert_eq!(g.b.members(&pair(true, "br0")).len(), 1);
    assert!(g.b.members(&pair(true, "br10")).is_empty());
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
        version: RulesFile::VERSION,
        disabled: true,
        dns_bypass: false,
        apply: Some(lan()),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    snapshot_with(&b, &[(sets::PICKET4, Some("192.168.1.10"), "1.1.1.1", 300)]);
    let mut e = Engine::new(b.clone(), Shared::new());
    let rep = e.startup().unwrap();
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
    Engine::new(b.clone(), Shared::new()).startup().unwrap();
    assert!(b.st().files.is_empty());
}

/// A failed read isn't a missing file: the start ends with the firewall and `rules.json` as they were,
/// so the next one still knows that the owner disabled the helper.
#[test]
fn a_failed_read_of_rules_json_ends_the_start_and_keeps_the_file() {
    let mut g = unifi("filter-block-all-reject.rules");
    assert!(g.apply(&lan()).rules_ok);
    g.e.disable();
    let files = g.b.st().files.clone();
    g.b.st().read_fail = true;
    let mut e = Engine::new(g.b.clone(), Shared::new());
    e.startup().unwrap_err();
    e.redirects_left().unwrap_err();
    let left = Engine::new(g.b.clone(), Shared::new()).remove();
    assert!(left.iter().any(|l| l.contains("rules.json")), "{left:?}");
    assert_eq!(g.b.st().files, files);

    g.b.st().read_fail = false;
    let mut e = Engine::new(g.b.clone(), Shared::new());
    assert!(e.startup().unwrap().conditions.helper_disabled);
}

#[test]
fn oversized_rules_json_is_not_trusted() {
    let b = Arc::new(FakeBackend::new());
    let many: Vec<(String, FwMode)> = (0..=picket_edge_helper::rules::MAX_INTERFACES)
        .map(|i| (format!("br{i}"), FwMode::Enforce))
        .collect();
    let many: Vec<(&str, FwMode)> = many.iter().map(|(n, m)| (n.as_str(), *m)).collect();
    let file = RulesFile {
        version: RulesFile::VERSION,
        disabled: false,
        dns_bypass: false,
        apply: Some(req(&many)),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    let mut e = Engine::new(b.clone(), Shared::new());
    e.startup().unwrap();
    assert!(e.desired().interfaces.is_empty());
}

// ---- snapshot ----------------------------------------------------------------------------------

/// Writes a snapshot at the backend's current time holding these entries.
/// Writes a snapshot holding these entries; the per-device ones as granted on br0.
fn snapshot_with(b: &Arc<FakeBackend>, entries: &[(&'static str, Option<&str>, &str, u32)]) {
    let tmp = FakeBackend::new();
    create_sets(&tmp, &[ifn("br0")]);
    for (set, src, dst, t) in entries {
        let elem = match src {
            Some(s) => Elem::host_pair(ip(s), ip(dst)),
            None => Elem::ip(ip(dst)),
        };
        assert!(
            tmp.ipset_add(&[SetOp {
                ingress: src.map(|_| ifn("br0")),
                set,
                elem,
                timeout: Some(*t)
            }])[0]
                .is_ok()
        );
    }
    tmp.st().wall_ms = b.st().wall_ms;
    snapshot::write(&tmp, &[ifn("br0")]).unwrap();
    let bytes = tmp.st().files[SNAP_FILE].clone();
    b.st().files.insert(SNAP_FILE.into(), bytes);
}

/// Creates every kernel set of Picket's for these protected interfaces.
fn create_sets(b: &FakeBackend, pairs: &[IfName]) {
    for (d, i) in kernel_sets(pairs) {
        b.ipset_create(&CreateSpec {
            name: kernel_set(d.name, i.as_ref()).into_owned(),
            ..d.spec()
        })
        .unwrap();
    }
}

/// Saved rules protecting br0, as before a reboot.
fn rules_on_br0(b: &Arc<FakeBackend>) {
    let file = RulesFile {
        version: RulesFile::VERSION,
        disabled: false,
        dns_bypass: false,
        apply: Some(req(&[("br0", FwMode::Enforce)])),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
}

fn boot(b: &Arc<FakeBackend>) -> Engine<FakeBackend> {
    let mut e = Engine::new(b.clone(), Shared::new());
    e.startup().unwrap();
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
    rules_on_br0(&b);
    boot(&b);
    assert_eq!(
        b.members(&pair(true, "br0")),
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
        b.members(&pair(false, "br0")),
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
    create_sets(&b, &[ifn("br0")]);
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

/// A backend with Picket's sets, holding a snapshot of `n` global IPv4 entries with `t` seconds
/// left, as after a reboot with `uptime` s.
fn restore_env(n: u32, t: u32, uptime: u64) -> Arc<FakeBackend> {
    let b = Arc::new(FakeBackend::new());
    let dsts: Vec<String> = (0..n).map(|i| format!("10.0.{}.{}", i / 256, i % 256)).collect();
    let entries: Vec<(&'static str, Option<&str>, &str, u32)> = dsts
        .iter()
        .map(|d| (sets::PICKET_G4, None, d.as_str(), t))
        .collect();
    snapshot_with(&b, &entries);
    create_sets(&b, &[ifn("br0")]);
    b.st().uptime = Some(Duration::from_secs(uptime));
    b
}

#[test]
fn snapshot_retries_entries_a_transport_failure_left_unsent() {
    // 600 entries are two batches; the first breaks after 100 entries, and the rest of it lands
    // on the retry.
    let b = restore_env(600, 30, 0);
    b.st().add_ctl_cuts.push_back(100);
    let r = snapshot::restore(&*b, &[(sets::PICKET_G4, None)]).unwrap();
    assert_eq!((r.restored, r.skipped, r.failed), (600, 0, 0));
    assert_eq!(b.members(sets::PICKET_G4).len(), 600);
}

#[test]
fn snapshot_retry_skips_entries_that_ran_out_meanwhile() {
    // 5 s elapsed at the start; the failed attempt takes 8 s, so the 12 s entry has run out by
    // the retry and the 30 s one is added with 17 s (9 s once the retry's own 8 s have passed).
    let b = Arc::new(FakeBackend::new());
    snapshot_with(
        &b,
        &[
            (sets::PICKET_G4, None, "1.1.1.1", 30),
            (sets::PICKET_G4, None, "2.2.2.2", 12),
        ],
    );
    create_sets(&b, &[ifn("br0")]);
    b.st().uptime = Some(Duration::from_secs(5));
    b.st().add_ctl_delay = Duration::from_secs(8);
    b.st().add_ctl_cuts.push_back(0);
    let r = snapshot::restore(&*b, &[(sets::PICKET_G4, None)]).unwrap();
    assert_eq!((r.restored, r.skipped, r.failed), (1, 1, 0));
    assert_eq!(
        b.members(sets::PICKET_G4),
        vec![(Elem::ip(ip("1.1.1.1")), Some(9))]
    );
}

#[test]
fn snapshot_persistent_transport_failure_is_reported_once() {
    // Every add times out: the first batch is tried twice, the second (after the retry failed)
    // once, and all entries are reported failed.
    let b = restore_env(600, 300, 0);
    b.st().ctl_write_fail.push(sets::PICKET_G4.into());
    b.st().add_ctl_delay = Duration::from_secs(1);
    let start = b.mono();
    let r = snapshot::restore(&*b, &[(sets::PICKET_G4, None)]).unwrap();
    assert_eq!((r.restored, r.skipped, r.failed), (0, 0, 600));
    assert_eq!(b.mono() - start, Duration::from_secs(3), "three add calls");
    assert!(b.members(sets::PICKET_G4).is_empty());
}

#[test]
fn shutdown_writes_remaining_timeouts() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.ipset_add(&[SetOp {
        ingress: None,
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
fn invalid_apply_is_rejected_and_not_persisted() {
    let mut g = unifi("filter-block-all-reject.rules");
    let before = g.b.st().files.get(RULES_FILE).cloned();
    for bad in [
        req(&[("br0+", FwMode::Enforce)]),
        req(&[("br0 -j ACCEPT", FwMode::Enforce)]),
        req(&[("br0", FwMode::Enforce), ("br0", FwMode::Monitor)]),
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
    assert_eq!(
        g.chain(Family::V4, FWD),
        chain_rules(Family::V4, FWD, &lan_pairs())
    );
    assert_eq!(g.b.st().sets.len(), 6);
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
    let mut e2 = Engine::new(g.b.clone(), Shared::new());
    assert!(e2.startup().unwrap().conditions.helper_disabled);
    // Enable re-adds the jumps (the chains came back too).
    let r = e2.enable();
    assert!(r.rules_ok && !r.conditions.helper_disabled, "{r:?}");
    assert!(
        g.chain(Family::V4, WAN)
            .iter()
            .any(|x| x == "-i br0 -j PICKET-FWD")
    );
}

/// `remove` puts both tables back as UniFi left them, from any state the service stopped in, and
/// touches no other rule or set.
#[test]
fn remove_leaves_only_what_was_there_before() {
    let mut g = unifi("filter-block-all-reject.rules");
    let guard = "*nat\n:PREROUTING ACCEPT [0:0]\n:PICKET-EGRESS-NAT - [0:0]\n\
                 -A PICKET-EGRESS-NAT -j RETURN\nCOMMIT\n";
    for f in Family::BOTH {
        g.b.set_table(f, TableName::Nat, guard);
    }
    let filter_before = fx("filter-block-all-reject.rules");
    let clean = FakeBackend::new();
    clean.set_table(Family::V4, TableName::Filter, &filter_before);
    let clean = clean.save(Family::V4, TableName::Filter).unwrap();
    let nat = g.b.save(Family::V4, TableName::Nat).unwrap();
    let foreign = g.b.st().sets.keys().filter(|n| !n.starts_with("picket")).count();
    assert!(g.apply(&lan()).rules_ok);
    g.e.dns_bypass(true);
    assert_ne!(g.b.save(Family::V4, TableName::Nat).unwrap(), nat);
    let rules = g.b.st().files[RULES_FILE].clone();

    for run in 0..2 {
        let left = Engine::new(g.b.clone(), Shared::new()).remove();
        assert_eq!(left, Vec::<String>::new(), "run {run}");
        assert_eq!(g.b.save(Family::V4, TableName::Filter).unwrap(), clean);
        for f in Family::BOTH {
            assert!(!g.b.save(f, TableName::Filter).unwrap().contains("PICKET"));
            assert_eq!(g.b.save(f, TableName::Nat).unwrap(), nat);
        }
        assert_eq!(g.b.st().sets.len(), foreign);
    }
    assert_eq!(
        g.b.st().files[RULES_FILE],
        rules,
        "the state directory is only read"
    );
}

/// UniFi's redirects are seen in the kernel although the bypass skips them.
#[test]
fn redirects_to_the_edge_are_seen_behind_the_bypass_until_they_go() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into()],
        port: 5335,
        ..Default::default()
    }];
    g.apply(&r);
    g.b.st().addrs = vec![IfAddr {
        ifname: "br0".into(),
        addr: ip("192.168.1.1"),
        prefix: 24,
        stacked: false,
    }];
    let left = |b: &Arc<FakeBackend>| {
        Engine::new(b.clone(), Shared::new())
            .redirects_left()
            .map(|r| r.len())
    };
    let nat = |to: &str| {
        format!(
            "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination {to}\nCOMMIT\n"
        )
    };
    g.b.set_table(Family::V4, TableName::Nat, &nat("192.168.1.1:5335"));
    g.e.dns_bypass(true);
    assert_eq!(left(&g.b), Ok(1));
    // The port it is moving away from.
    g.b.set_table(Family::V4, TableName::Nat, &nat("192.168.1.1:5336"));
    assert_eq!(left(&g.b), Ok(1));
    // Another DNS server's doesn't hide it.
    let two = nat("192.168.1.1:5337").replace(
        "COMMIT",
        "-A PREROUTING -i br2 -p udp -m udp --dport 53 -j DNAT --to-destination 192.168.1.1:5335\nCOMMIT",
    );
    g.b.set_table(Family::V4, TableName::Nat, &two);
    assert_eq!(left(&g.b), Ok(2));
    g.b.set_table(Family::V4, TableName::Nat, &nat("192.168.1.1:5336"));
    // Also once the edge has given its redirects up.
    g.apply(&lan());
    assert_eq!(left(&g.b), Ok(1));
    g.b.st().save_fail = vec![(Family::V4, TableName::Nat)];
    left(&g.b).unwrap_err();
    g.b.st().save_fail.clear();
    // UniFi's web filter keeps its own redirect for good.
    let own = "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p udp -m udp --dport 53 -j REDIRECT --to-ports 20201\nCOMMIT\n";
    g.b.set_table(Family::V4, TableName::Nat, own);
    assert_eq!(left(&g.b), Ok(0));
    // So does its content filter, to a listener on the gateway.
    g.b.st().addrs.push(IfAddr {
        ifname: "lo".into(),
        addr: ip("127.0.0.1"),
        prefix: 8,
        stacked: false,
    });
    let filter = fx("ucgf-6.0.19/nat-dnsfilter-active.rules");
    assert!(filter.contains("--to-destination 127.0.0.1:1053"));
    g.b.set_table(Family::V4, TableName::Nat, &filter);
    assert_eq!(left(&g.b), Ok(0));
    // Somebody else's redirect is no reason to wait.
    g.b.set_table(Family::V4, TableName::Nat, &nat("192.168.1.9:5335"));
    assert_eq!(left(&g.b), Ok(0));
}

/// A redirect to one of the edge's own ports counts as one to it, also without an address.
#[test]
fn a_port_redirect_to_the_edge_is_seen_until_it_goes() {
    let mut g = unifi("filter-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into()],
        port: 5335,
        ..Default::default()
    }];
    g.apply(&r);
    let mut left = |port: u16| {
        let nat = format!(
            "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports {port}\nCOMMIT\n"
        );
        g.b.set_table(Family::V4, TableName::Nat, &nat);
        g.e.redirects_left().map(|r| r.len())
    };
    assert_eq!(left(5335), Ok(1));
    assert_eq!(left(20201), Ok(0));
}

#[test]
fn remove_says_what_it_could_not_take_out() {
    let mut g = unifi("filter-block-all-reject.rules");
    assert!(g.apply(&lan()).rules_ok);
    for _ in 0..8 {
        g.b.push_restore_error(TableName::Filter, ExecError::Timeout);
    }
    let left = Engine::new(g.b.clone(), Shared::new()).remove();
    assert!(!left.is_empty());
    g.b.st().restore_errors.clear();
    let again = Engine::new(g.b.clone(), Shared::new()).remove();
    assert_eq!(again, Vec::<String>::new());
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
        version: RulesFile::VERSION,
        disabled: true,
        dns_bypass: false,
        apply: Some(lan()),
    };
    b.st()
        .files
        .insert(RULES_FILE.into(), serde_json::to_vec(&file).unwrap());
    let shared = Shared::new();
    let m = shared.subscribe();
    let mut e = Engine::new(b.clone(), shared.clone());
    e.startup().unwrap();
    e.enable();
    let ev = m.take().repaired.expect("rules_repaired");
    let mut sets_: Vec<String> = ev.recreated_sets.clone();
    sets_.sort();
    assert_eq!(
        sets_,
        vec!["picket-g4", "picket-g6", "picket4", "picket6"],
        "each once"
    );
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
    assert_eq!(ev.since_verified_ms, 1500);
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
        ingress: Some(ifn("br0")),
        set: sets::PICKET4,
        elem: Elem::host_pair(ip("192.168.1.2"), ip("1.1.1.1")),
        timeout: Some(100),
    }]);
    g.b.destroy_behind_back(&pair(true, "br0"));
    g.b.advance(Duration::from_secs(2));
    g.e.pass(Mode::Reassert);
    let ev = g.take_events().repaired.expect("rules_repaired");
    assert_eq!(ev.recreated_sets, vec!["picket4".to_string()]);
    for x in [
        "set:picket4-br0",
        "chain4:PICKET-FWD",
        "chain4:PICKET-MON",
        "jump4:br0",
    ] {
        assert!(ev.missing.contains(&x.to_string()), "{x} in {:?}", ev.missing);
    }
    assert!(g.b.members(&pair(true, "br0")).is_empty(), "recreated empty");
    assert_eq!(
        g.chain(Family::V4, FWD),
        chain_rules(Family::V4, FWD, &lan_pairs())
    );
}

#[test]
fn lock_timeout_is_retried_at_the_next_reassert() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.push_restore_error(TableName::Filter, ExecError::LockTimeout);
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
    g.b.push_restore_error(
        TableName::Filter,
        ExecError::LockPermission("Fatal: can't open lock file /run/xtables.lock: Permission denied".into()),
    );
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
    let last = chain_rules(Family::V4, FWD, &lan_pairs()).len() - 1;
    g.b.set_counter(Family::V4, FWD, last, 10);
    g.b.set_counter(
        Family::V6,
        MON,
        chain_rules(Family::V6, MON, &lan_pairs()).len() - 1,
        3,
    );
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
            ingress: None,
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
            ingress: None,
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

fn with_nat(nat4: &str) -> Vec<String> {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx(nat4));
    let mut r = lan();
    r.redirect = vec![redirect()];
    g.apply(&r).conditions.redirect_missing
}

#[test]
fn redirect_present_and_missing() {
    assert!(with_nat("nat-redirect-present.rules").is_empty());
    assert_eq!(with_nat("nat-redirect-missing.rules"), vec!["ipv4"]);
}

#[test]
fn redirect_aimed_elsewhere_is_missing() {
    assert_eq!(with_nat("nat-redirect-elsewhere.rules"), vec!["ipv4"]);
}

#[test]
fn redirect_shadowing_in_both_directions() {
    // An earlier DNAT to another resolver shadows the correct rule: missing.
    assert_eq!(with_nat("nat-redirect-shadowed.rules"), vec!["ipv4"]);
    // A wrong rule after the correct one is shadowed by it: present.
    assert!(with_nat("nat-redirect-shadowing.rules").is_empty());
}

#[test]
fn redirect_source_matches_are_honoured() {
    assert_eq!(with_nat("nat-redirect-source-limited.rules"), vec!["ipv4"]);
    assert!(with_nat("nat-redirect-subnet-scoped.rules").is_empty());
}

#[test]
fn redirect_check_of_a_fanned_out_nat_table_is_quick() {
    // 12 chains each jumping 6 times to the next (README "Untrusted input": never stalls).
    let start = std::time::Instant::now();
    assert!(with_nat("nat-redirect-jump-fan-out.rules").is_empty());
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
}

#[test]
fn ipv6_dns_is_rejected_on_every_redirected_network() {
    let mut g = unifi("filter-block-all-reject.rules");
    // UniFi's hook chains in ip6tables.
    let mut six = fx("filter6-block-all-reject.rules");
    six.push_str("-A UBIOS_INPUT_USER_HOOK -p udp -m udp --dport 67 -j ACCEPT\n");
    g.b.set_table(Family::V6, TableName::Filter, &six);
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    let resp = g.apply(&r);
    assert!(resp.rules_ok, "{resp:?}");
    assert_eq!(g.chain(Family::V6, DNS6), chain_rules(Family::V6, DNS6, &[]));
    let input = g.chain(Family::V6, "UBIOS_INPUT_USER_HOOK");
    assert_eq!(input.len(), 5);
    assert!(
        input[..4].iter().all(|x| x.ends_with("-j PICKET-DNS6")),
        "first in the hook: {input:#?}"
    );
    let fwd = g.chain(Family::V6, "UBIOS_FORWARD_USER_HOOK");
    assert_eq!(fwd.len(), 6);
    assert!(
        fwd.contains(&"-i br0 -p tcp -m tcp --dport 853 -j PICKET-DNS6".to_string()),
        "IPv6 :853 must stay blocked by PICKET-DNS6 by default (fail-closed): {fwd:#?}"
    );
    // When UniFi's managed PicketEdge:DNS-Ext:* policies handle :853 (`unifi_dot_managed: true`),
    // PICKET-DNS6 omits :853/tcp so admin DoT ALLOW rules work identically on IPv4 and IPv6,
    // while keeping :53 rejects and full IPv6 coverage intact.
    r.unifi_dot_managed = true;
    let resp = g.apply(&r);
    assert!(resp.rules_ok, "{resp:?}");
    assert!(resp.conditions.redirect_missing.is_empty(), "{resp:?}");
    let fwd_managed = g.chain(Family::V6, "UBIOS_FORWARD_USER_HOOK");
    assert_eq!(fwd_managed.len(), 4);
    assert!(
        !fwd_managed.iter().any(|x| x.contains("--dport 853")),
        "IPv6 :853 must be omitted when unifi_dot_managed is true: {fwd_managed:#?}"
    );
    // Reverting unifi_dot_managed to false restores :853/tcp fail-closed protection immediately.
    r.unifi_dot_managed = false;
    let resp = g.apply(&r);
    assert!(resp.rules_ok, "{resp:?}");
    let fwd_restored = g.chain(Family::V6, "UBIOS_FORWARD_USER_HOOK");
    assert_eq!(fwd_restored.len(), 6);
    assert!(fwd_restored.contains(&"-i br0 -p tcp -m tcp --dport 853 -j PICKET-DNS6".to_string()));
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
    // No redirected network any more: the reject and its chain go.
    r.redirect.clear();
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

/// The kind of refusal decides whether a client asks its next DNS server. A chain that an earlier
/// helper left with another kind is replaced after an update, in one write.
#[test]
fn the_ipv6_reject_answers_port_unreachable_and_replaces_another_kind() {
    let want = [
        "-p tcp -j REJECT --reject-with tcp-reset",
        "-j REJECT --reject-with icmp6-port-unreachable",
    ];
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    g.apply(&r);
    assert_eq!(g.chain(Family::V6, DNS6), want);

    let mut t = g.b.table(Family::V6, TableName::Filter);
    let old = t.chains.iter_mut().find(|c| c.name == DNS6).unwrap();
    old.rules[1].0 = "-j REJECT --reject-with icmp6-adm-prohibited".into();
    g.b.st().tables.insert((Family::V6, TableName::Filter), t);
    g.b.st().restores.clear();
    g.e = Engine::new(g.b.clone(), Shared::new());
    g.e.startup().unwrap();
    let resp = g.apply(&r);
    assert!(resp.rules_ok, "{resp:?}");
    assert!(resp.conditions.redirect_missing.is_empty(), "{resp:?}");
    assert_eq!(g.chain(Family::V6, DNS6), want);
    let writes = g.b.st().restores.len();
    assert_eq!(writes, 1);
}

/// The reject matches port 53 in the filter table: a NAT rule that moves the queries to another port
/// comes first, so they get past it. That network alone is reported, until the rule is gone.
#[test]
fn a_nat_rule_that_moves_ipv6_dns_past_the_reject_is_reported() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let nat6 = |rules: &str| {
        format!(
            "-P PREROUTING ACCEPT\n-N UBIOS_PREROUTING_USER_HOOK\n\
             -A PREROUTING -j UBIOS_PREROUTING_USER_HOOK\n{rules}"
        )
    };
    let rule = "-A UBIOS_PREROUTING_USER_HOOK -i br10 -p udp -m udp --dport 53 -j DNAT --to-destination [2001:db8:10::9]:5353\n";
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());

    g.b.set_table(Family::V6, TableName::Nat, &nat6(rule));
    let c = g.e.pass(Mode::Reassert).conditions;
    assert_eq!(c.redirect_missing, ["ipv6"]);
    let v6 = |i: &str| {
        let d = c
            .dns_coverage
            .iter()
            .find(|d| d.interface == i && d.family == "ipv6");
        d.unwrap().clone()
    };
    assert_eq!(v6("br0").coverage, "reject");
    assert_eq!(v6("br10").coverage, "missing");
    assert!(v6("br10").reason.unwrap().contains("port 5353"));

    g.b.set_table(Family::V6, TableName::Nat, &nat6(""));
    assert!(g.e.pass(Mode::Reassert).conditions.redirect_missing.is_empty());
}

/// Connections that such a NAT rule moved are flushed once it is gone, also if the table couldn't be read
/// in between, and once only. So are those of a network that no longer gets the reject.
#[test]
fn ipv6_dns_connections_are_flushed_once_no_nat_rule_moves_them() {
    let nat6 = |rules: &str| {
        format!(
            "-P PREROUTING ACCEPT\n-N UBIOS_PREROUTING_USER_HOOK\n\
             -A PREROUTING -j UBIOS_PREROUTING_USER_HOOK\n{rules}"
        )
    };
    let rule = |i: &str| {
        format!("-A UBIOS_PREROUTING_USER_HOOK -i {i} -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n")
    };
    let flushed = |g: &Env| -> Vec<String> {
        let all = std::mem::take(&mut g.b.st().conntrack_flushes);
        let v6 = all.into_iter().filter(|(f, _)| *f == Family::V6);
        v6.flat_map(|(_, nets)| nets).map(|n| n.to_string()).collect()
    };
    let unreadable = vec![(Family::V6, TableName::Nat)];
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    g.apply(&r);
    g.b.st().conntrack_flushes.clear();

    for unread_between in [false, true] {
        g.b.set_table(Family::V6, TableName::Nat, &nat6(&rule("br10")));
        for _ in 0..2 {
            g.e.pass(Mode::Reassert);
            assert!(flushed(&g).is_empty(), "still moved");
        }
        g.b.set_table(Family::V6, TableName::Nat, &nat6(""));
        if unread_between {
            g.b.st().save_fail = unreadable.clone();
            g.e.pass(Mode::Reassert);
            assert!(flushed(&g).is_empty(), "can't be told");
            g.b.st().save_fail.clear();
        }
        g.e.pass(Mode::Reassert);
        assert_eq!(flushed(&g), ["2001:db8:10::/64"], "unread: {unread_between}");
        g.e.pass(Mode::Reassert);
        assert!(flushed(&g).is_empty(), "once");
        assert!(g.e.settled());
    }

    // One that fails is reported, and tried again.
    g.b.set_table(Family::V6, TableName::Nat, &nat6(&rule("br10")));
    g.e.pass(Mode::Reassert);
    g.b.set_table(Family::V6, TableName::Nat, &nat6(""));
    for fails in [true, false] {
        g.b.st().conntrack_fail = fails;
        let c = g.e.pass(Mode::Reassert).conditions;
        let waits = c.dns_coverage.iter().filter(|d| d.conntrack_pending);
        let waits: Vec<_> = waits.map(|d| (d.interface.as_str(), d.family.as_str())).collect();
        assert_eq!(waits == [("br10", "ipv6")], fails, "{waits:?}");
    }
    flushed(&g);

    // A network without IPv6 leaves nothing pending.
    g.b.set_table(Family::V6, TableName::Nat, &nat6(&rule("br10")));
    g.e.pass(Mode::Reassert);
    let addrs = g.b.st().addrs.clone();
    g.b.st().addrs.retain(|a| a.addr.is_ipv4());
    g.b.set_table(Family::V6, TableName::Nat, &nat6(""));
    let rep = g.e.pass(Mode::Reassert);
    assert!(
        flushed(&g).is_empty() && rep.pending.is_empty(),
        "{:?}",
        rep.pending
    );
    g.b.st().addrs = addrs;

    // The network leaves the check, alone and with every other one.
    for left in [vec!["br0".to_owned()], vec![]] {
        r.redirect = vec![redirect()];
        g.apply(&r);
        g.b.set_table(Family::V6, TableName::Nat, &nat6(&rule("br10")));
        g.e.pass(Mode::Reassert);
        flushed(&g);
        r.redirect[0].interfaces.clone_from(&left);
        if left.is_empty() {
            r.redirect.clear();
        }
        g.apply(&r);
        assert_eq!(flushed(&g), ["2001:db8:10::/64"], "left: {left:?}");
    }
}

/// Removes the first rule of `chain` in the IPv6 filter table that contains `part`.
fn remove_v6_rule(g: &Env, chain: &str, part: &str) {
    let mut t = g.b.table(Family::V6, TableName::Filter);
    let rules = &mut t.chains.iter_mut().find(|c| c.name == chain).unwrap().rules;
    let i = rules.iter().position(|(r, _)| r.contains(part)).unwrap();
    rules.remove(i);
    g.b.st().tables.insert((Family::V6, TableName::Filter), t);
}

#[test]
fn a_requested_ipv6_dot_reject_is_not_a_repair() {
    const DOT: &str = "--dport 853";
    let (input, forward) = ("UBIOS_INPUT_USER_HOOK", "UBIOS_FORWARD_USER_HOOK");
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    // What the edge asks for while it runs, restarts and verifies the UniFi policies again.
    for managed in [true, false, true, false, false] {
        r.unifi_dot_managed = managed;
        assert!(g.apply(&r).rules_ok);
        let fwd = g.chain(Family::V6, forward);
        assert_eq!(fwd.iter().any(|x| x.contains(DOT)), !managed, "{fwd:#?}");
        let ev = g.take_events().repaired;
        assert!(ev.is_none(), "unifi_dot_managed {managed}: {ev:?}");
    }

    let repaired = |g: &mut Env| g.take_events().repaired.map(|ev| ev.missing);
    let moved = Some(vec!["moved-dns6:br0".to_string()]);
    // Something else removes the DoT jump, or a port-53 one, while the request stays the same.
    for (chain, part) in [(forward, DOT), (input, "--dport 53")] {
        remove_v6_rule(&g, chain, part);
        g.e.pass(Mode::Reassert);
        assert_eq!(repaired(&mut g), moved, "{chain} {part}");
        g.e.pass(Mode::Reassert);
        assert_eq!(repaired(&mut g), None, "{chain} {part}");
    }

    // A port-53 jump removed by something else counts, also when the request changes in the same
    // pass, in either direction.
    for (managed, chain) in [(true, input), (false, input), (true, forward), (false, forward)] {
        remove_v6_rule(&g, chain, "--dport 53");
        r.unifi_dot_managed = managed;
        assert!(g.apply(&r).rules_ok);
        assert_eq!(repaired(&mut g), moved, "unifi_dot_managed {managed}, {chain}");
    }
}

#[test]
fn a_dot_reject_added_after_a_failed_write_is_not_a_repair() {
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![redirect()];
    r.unifi_dot_managed = true;
    assert!(g.apply(&r).rules_ok);
    r.unifi_dot_managed = false;
    g.b.push_restore_error(TableName::Filter, ExecError::Timeout);
    assert!(!g.apply(&r).rules_ok);
    g.e.pass(Mode::Reassert);
    assert!(g.shared.snapshot().rules_ok);
    assert!(g.take_events().repaired.is_none());
}

#[test]
fn a_jump_removed_while_the_dot_reject_is_added_is_a_repair() {
    let (input, forward) = ("UBIOS_INPUT_USER_HOOK", "UBIOS_FORWARD_USER_HOOK");
    let moved = Some(vec!["moved-dns6:br0".to_string()]);
    for (chain, rule) in [
        (input, "-i br0 -p udp -m udp --dport 53 -j PICKET-DNS6"),
        (forward, "-i br0 -p tcp -m tcp --dport 853 -j PICKET-DNS6"),
    ] {
        let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
        let mut r = lan();
        r.redirect = vec![redirect()];
        r.unifi_dot_managed = true;
        assert!(g.apply(&r).rules_ok);
        r.unifi_dot_managed = false;
        // Removed between the write and its read-back: the same pass puts it back.
        g.b.st()
            .change_after_restore
            .push((Family::V6, format!("*filter\n-D {chain} {rule}\nCOMMIT\n")));
        assert!(g.apply(&r).rules_ok);
        assert!(g.b.st().change_after_restore.is_empty());
        assert_eq!(g.take_events().repaired.map(|ev| ev.missing), moved, "{rule}");

        // Removed after a write whose read-back failed: the next pass puts it back.
        r.unifi_dot_managed = true;
        assert!(g.apply(&r).rules_ok);
        r.unifi_dot_managed = false;
        g.b.st().fail_reads_after_restore = vec![(Family::V6, TableName::Filter)];
        assert!(!g.apply(&r).rules_ok);
        g.b.st().save_fail.clear();
        remove_v6_rule(&g, chain, rule);
        g.e.pass(Mode::Reassert);
        assert_eq!(g.take_events().repaired.map(|ev| ev.missing), moved, "{rule}");
    }
}

#[test]
fn chain_tampering_is_a_repair_when_the_request_changes_too() {
    let one = req(&[("br0", FwMode::Enforce)]);
    let repaired = |g: &mut Env| g.take_events().repaired.map(|ev| ev.missing);
    let fwd = Some(vec![
        "chain4:PICKET-FWD".to_string(),
        "chain6:PICKET-FWD".to_string(),
    ]);
    // What something else does to PICKET-FWD before the edge asks for a second interface.
    type Tamper = fn(&mut Vec<(String, u64)>);
    let flush: Tamper = |rules| rules.clear();
    let extra: Tamper = |rules| rules.push(("-j ACCEPT".into(), 0));
    for (tamper, expected) in [(None, None), (Some(flush), fwd.clone()), (Some(extra), fwd)] {
        let mut g = unifi("filter-block-all-reject.rules");
        assert!(g.apply(&one).rules_ok);
        if let Some(tamper) = tamper {
            for f in Family::BOTH {
                let mut t = g.b.table(f, TableName::Filter);
                tamper(&mut t.chains.iter_mut().find(|c| c.name == FWD).unwrap().rules);
                g.b.st().tables.insert((f, TableName::Filter), t);
            }
        }
        assert!(g.apply(&lan()).rules_ok);
        for f in Family::BOTH {
            assert_eq!(g.chain(f, FWD), chain_rules(f, FWD, &lan_pairs()));
        }
        assert_eq!(repaired(&mut g), expected);
        // Back to one interface, with nothing tampered.
        assert!(g.apply(&one).rules_ok);
        assert_eq!(repaired(&mut g), None);
    }
}

#[test]
fn a_verified_dot_jump_removed_after_a_failed_write_is_a_repair() {
    const DOT: &str = "-i br0 -p tcp -m tcp --dport 853 -j PICKET-DNS6";
    let forward = "UBIOS_FORWARD_USER_HOOK";
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    let mut red = redirect();
    red.interfaces = vec!["br0".into()];
    r.redirect = vec![red.clone()];
    assert!(g.apply(&r).rules_ok);
    r.unifi_dot_managed = true;
    assert!(g.apply(&r).rules_ok);
    // Something else brings the dropped jump back, so it is there when it is wanted again.
    g.b.restore(Family::V6, &format!("*filter\n-I {forward} 1 {DOT}\nCOMMIT\n"))
        .unwrap();
    r.unifi_dot_managed = false;
    red.interfaces.push("br10".into());
    r.redirect = vec![red];
    g.b.push_restore_error(TableName::Filter, ExecError::LockTimeout);
    assert!(!g.apply(&r).rules_ok);
    remove_v6_rule(&g, forward, DOT);
    g.e.pass(Mode::Reassert);
    let missing = g.take_events().repaired.map(|ev| ev.missing);
    assert_eq!(missing, Some(vec!["moved-dns6:br0".to_string()]));
}

#[test]
fn a_dot_reject_added_after_its_removal_was_not_read_back_is_not_a_repair() {
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).rules_ok);
    r.unifi_dot_managed = true;
    g.b.st().fail_reads_after_restore = vec![(Family::V6, TableName::Filter)];
    assert!(!g.apply(&r).rules_ok);
    g.b.st().save_fail.clear();
    r.unifi_dot_managed = false;
    assert!(g.apply(&r).rules_ok);
    let ev = g.take_events().repaired;
    assert!(ev.is_none(), "{ev:?}");
}

#[test]
fn a_jump_removed_while_the_dot_reject_is_dropped_is_a_repair() {
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).rules_ok);
    r.unifi_dot_managed = true;
    let change = "*filter\n-D UBIOS_INPUT_USER_HOOK -i br0 -p udp -m udp --dport 53 -j PICKET-DNS6\nCOMMIT\n";
    g.b.st()
        .change_after_restore
        .push((Family::V6, change.to_string()));
    assert!(g.apply(&r).rules_ok);
    let missing = g.take_events().repaired.map(|ev| ev.missing);
    assert_eq!(missing, Some(vec!["moved-dns6:br0".to_string()]));
}

#[test]
fn a_dot_jump_moved_after_its_removal_failed_is_a_repair() {
    let forward = "UBIOS_FORWARD_USER_HOOK";
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).rules_ok);
    r.unifi_dot_managed = true;
    g.b.push_restore_error(TableName::Filter, ExecError::LockTimeout);
    assert!(!g.apply(&r).rules_ok);
    remove_v6_rule(&g, forward, "-i br0 -p tcp -m tcp --dport 853");
    r.unifi_dot_managed = false;
    assert!(g.apply(&r).rules_ok);
    let missing = g.take_events().repaired.map(|ev| ev.missing);
    assert_eq!(missing, Some(vec!["moved-dns6:br0".to_string()]));
}

#[test]
fn a_dns6_chain_flushed_while_disabled_is_a_repair_after_a_bypass() {
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).rules_ok);
    // Disabling keeps the chain, so the bypass doesn't remove it.
    g.e.disable();
    g.e.dns_bypass(true);
    g.apply(&r);
    g.e.dns_bypass(false);
    remove_v6_rule(&g, DNS6, "");
    assert!(g.e.enable().rules_ok);
    let missing = g.take_events().repaired.map(|ev| ev.missing);
    assert_eq!(missing, Some(vec!["chain6:PICKET-DNS6".to_string()]));
}

#[test]
fn removing_the_ipv6_dns_reject_for_a_bypass_is_not_a_repair() {
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).rules_ok);
    g.e.dns_bypass(true);
    g.e.dns_bypass(false);
    assert_eq!(g.chain(Family::V6, DNS6), chain_rules(Family::V6, DNS6, &[]));
    let ev = g.take_events().repaired;
    assert!(ev.is_none(), "{ev:?}");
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
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    g.b.st().save_fail = vec![(Family::V4, TableName::Nat), (Family::V6, TableName::Nat)];
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{:?}", rep.pending);
    assert!(
        rep.pending.contains(&"nat4:exec_timeout".to_string()),
        "{:?}",
        rep.pending
    );
    // Nothing read in this pass proves a redirect, nor that no NAT rule sends IPv6 queries past the
    // reject: each family is reported missing, with why, never with its last result.
    assert_eq!(rep.conditions.redirect_missing, vec!["ipv4", "ipv6"]);
    for d in &rep.conditions.dns_coverage {
        assert_eq!(d.coverage, "missing", "{d:?}");
        let why = format!("the {} nat table can't be read (exec_timeout)", d.family);
        assert_eq!(d.reason.as_deref(), Some(why.as_str()), "{d:?}");
    }
    // Only IPv6 failing: IPv4 is proven again.
    g.b.st().save_fail = vec![(Family::V6, TableName::Nat)];
    let rep = g.e.pass(Mode::Reassert);
    assert_eq!(rep.conditions.redirect_missing, vec!["ipv6"]);
    g.b.st().save_fail = vec![(Family::V4, TableName::Nat), (Family::V6, TableName::Nat)];
    // A new listener while the nat table can't be read is never taken as verified.
    let mut moved = r.clone();
    moved.redirect[0].port = 5353;
    assert_eq!(g.apply(&moved).conditions.redirect_missing, vec!["ipv4", "ipv6"]);
    // Recovery: readable again, the redirect (to the old port) is proven for the old listener.
    g.b.st().save_fail.clear();
    let c = g.apply(&r).conditions;
    assert!(c.redirect_missing.is_empty(), "{c:?}");
    assert!(c.dns_coverage.iter().all(|d| d.reason.is_none()), "{c:?}");
}

#[test]
fn a_failed_address_read_immediately_withholds_redirect_proof() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    g.b.st().addr_fail = true;
    // Keep the same clock tick: freshness requires a successful read.
    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.pending.contains(&"addresses:exec_timeout".to_string()));
    assert_eq!(rep.conditions.redirect_missing, vec!["ipv4"]);
    for d in rep.conditions.dns_coverage.iter().filter(|d| d.family == "ipv4") {
        assert_eq!(
            d.reason.as_deref(),
            Some("the gateway's addresses can't be read (the last read is 0 s old)")
        );
    }
    g.b.st().addr_fail = false;
    g.b.advance(Duration::from_secs(10));
    assert!(g.e.pass(Mode::Reassert).conditions.redirect_missing.is_empty());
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
    g.apply(&lan());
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
    let mut e = Engine::new(b.clone(), Shared::new());
    let rep = e.startup().unwrap();
    assert!(rep.rules_ok, "{:?}", rep.pending);
    for f in [Family::V4, Family::V6] {
        let rules = b.rules(f, WAN);
        assert!(rules.contains(&"-i br0 -j PICKET-FWD".to_string()), "{rules:#?}");
        assert!(rules.contains(&"-i br10 -j PICKET-MON".to_string()));
    }
}

#[test]
fn timed_set_first_created_after_startup_is_named_in_recreated_sets() {
    // edge-firewall.md §4 "Re-assert": a missing set is recreated empty and named in
    // `recreated_sets`, also when creating it failed at start-up, so the edge re-sends its
    // entries for it now rather than at its 10-minute reconcile.
    let b = Arc::new(FakeBackend::new());
    rules_on_br0(&b);
    b.st().create_fail = vec![pair(true, "br0")];
    let shared = Shared::new();
    let events = shared.subscribe();
    let mut e = Engine::new(b.clone(), shared);
    let rep = e.startup().unwrap();
    assert!(
        rep.pending
            .contains(&"set:picket4-br0:netlink_timeout".to_string()),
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
        r#"{{"version":1,"written_at_ms":{wall},"sets":[{{"set":"picket-g4","entries":[[null,"1.1.1.1",300],[null,5]]}}]}}"#
    );
    b.st().files.insert(SNAP_FILE.into(), snap.into_bytes());
    let mut e = Engine::new(b.clone(), Shared::new());
    let rep = e.startup().unwrap();
    assert!(
        e.desired().interfaces.is_empty(),
        "no rules from a corrupt rules.json"
    );
    assert!(rep.rules_ok, "{:?}", rep.pending);
    // What parsed before the malformed entry is restored; the snapshot is deleted either way.
    assert_eq!(b.members(sets::PICKET_G4).len(), 1);
    assert!(!b.st().files.contains_key(SNAP_FILE));
}

#[test]
fn snapshot_leaves_out_members_picket_never_adds() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.apply(&lan());
    let wide = Elem {
        ip: ip("10.9.0.0"),
        cidr: Some(24),
        ip2: Some(ip("1.1.1.1")),
        cidr2: Some(32),
    };
    for elem in [wide, Elem::host_pair(ip("192.168.1.10"), ip("1.1.1.1"))] {
        assert!(
            g.b.ipset_add(&[SetOp {
                ingress: Some(ifn("br0")),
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
        .find(|s| s["set"] == "picket4" && s["ingress"] == "br0")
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
    r.redirect = vec![redirect()];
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
        chain_rules(Family::V6, DNS6, &[]),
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
fn a_wildcard_redirect_loses_coverage_when_its_target_leaves_the_gateway() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    let reads = g.b.st().addr_reads;
    for a in g.b.st().addrs.iter_mut() {
        if a.addr == ip("192.0.2.1") {
            a.addr = ip("192.0.2.254");
        }
    }
    g.b.advance(Duration::from_secs(2));
    assert_eq!(g.e.pass(Mode::Reassert).conditions.redirect_missing, vec!["ipv4"]);
    assert_eq!(g.b.st().addr_reads, reads + 1);
    let nat = fx("nat-redirect-present.rules").replace("192.0.2.1:", "192.0.2.254:");
    g.b.set_table(Family::V4, TableName::Nat, &nat);
    g.b.advance(Duration::from_secs(2));
    assert!(g.e.pass(Mode::Reassert).conditions.redirect_missing.is_empty());
    assert_eq!(g.b.st().addr_reads, reads + 2);
}

// ---- UniFi's local networks (issue #47) ------------------------------------------------------

use picket_edge_helper::ipset::{SetFamily, SetType};
use picket_helper_api::helper::{LocalDst, MAX_LOCAL_DST_NETS};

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
    let mut g = env("filter-block-all-reject.rules", "filter6-block-all-reject.rules");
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
    g.b.st()
        .fail_reads_after_restore
        .push((Family::V4, TableName::Filter));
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
    g.b.push_restore_error(TableName::Filter, ExecError::Timeout);
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 1, "{c:#?}");
    assert_eq!(c[0].family, "ipv6");
    let c = g.e.pass(Mode::Reassert).conditions.local_dst;
    assert_eq!(c.len(), 2, "back once a write is verified: {c:#?}");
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
            memsize: None,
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

// ---- per-network checks, DNSFILTER reads and the local DNS bypass (#729 §5) -------------------

/// Each interface reports its own coverage: IPv4's redirect and IPv6's reject.
#[test]
fn each_network_reports_its_redirect_and_ipv6_reject() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    let c = g.apply(&r).conditions;
    let of = |c: &picket_helper_api::helper::Conditions, i: &str, f: &str| {
        let d = c.dns_coverage.iter().find(|d| d.interface == i && d.family == f);
        let d = d.unwrap();
        (d.coverage.clone(), d.listener.map(|l| l.port))
    };
    // A proven redirect names the listener it reaches, so the edge never takes it for another.
    for i in ["br0", "br10"] {
        assert_eq!(of(&c, i, "ipv4"), ("redirect".into(), Some(5335)), "{i}");
        assert_eq!(of(&c, i, "ipv6"), ("reject".into(), None), "{i}");
    }
    // Another port: the redirects in place reach the old one. The reject stays.
    r.redirect[0].port = 5300;
    let c = g.apply(&r).conditions;
    assert_eq!(of(&c, "br0", "ipv4"), ("missing".into(), None));
    assert_eq!(of(&c, "br0", "ipv6"), ("reject".into(), None));
    // An interface in two checks is refused whole.
    r.redirect.push(redirect());
    assert!(g.e.apply(&r).is_err());
}

/// A nat table that can't be read keeps what its last read found: a DNSFILTER conflict is not
/// cleared, and the family's coverage says why it is unverified.
#[test]
fn a_failed_nat_read_keeps_the_dnsfilter_finding() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-dnsfilter.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    let c = g.apply(&r).conditions;
    assert!(c.unifi_conflict.contains(&"dnsfilter".to_string()), "{c:?}");
    g.b.st().save_fail.push((Family::V4, TableName::Nat));
    g.e.pass(Mode::Reassert);
    let c = g.shared.snapshot().conditions;
    assert!(c.unifi_conflict.contains(&"dnsfilter".to_string()), "kept: {c:?}");
    let d = c
        .dns_coverage
        .iter()
        .find(|d| d.family == "ipv4" && d.interface == "br0")
        .unwrap();
    assert_eq!(d.coverage, "missing");
    assert!(
        d.reason.as_deref().is_some_and(|w| w.contains("nat table")),
        "{d:?}"
    );
    // Read again, and DNSFILTER gone: cleared.
    g.b.st().save_fail.clear();
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    g.e.pass(Mode::Reassert);
    assert!(
        !g.shared
            .snapshot()
            .conditions
            .unifi_conflict
            .contains(&"dnsfilter".to_string())
    );
}

/// `dns-bypass on` puts port-53 traffic past every nat rule in both families, so no redirect is
/// proven, and stays across a restart; `off` removes it and the redirect is proven again.
#[test]
fn the_local_dns_bypass_skips_every_redirect_until_off() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    let a = g.e.dns_bypass(true);
    assert!(a.conditions.dns_bypass);
    assert_eq!(a.conditions.redirect_missing, vec!["ipv4", "ipv6"]);
    assert!(
        a.conditions
            .dns_coverage
            .iter()
            .all(|d| d.reason.as_deref().is_some_and(|w| w.contains("bypass"))),
        "{:?}",
        a.conditions.dns_coverage
    );
    for f in [Family::V4, Family::V6] {
        let t = g.b.table(f, TableName::Nat);
        let pre = t.chains.iter().find(|c| c.name == "PREROUTING").unwrap();
        assert_eq!(pre.rules[0].0, "-j PICKET-DNSBYPASS", "first in {f:?}");
        let bypass = t.chains.iter().find(|c| c.name == "PICKET-DNSBYPASS").unwrap();
        assert_eq!(bypass.rules.len(), 2);

        let ft = g.b.table(f, TableName::Filter);
        let input = ft.chains.iter().find(|c| c.name == "INPUT").unwrap();
        assert!(
            input.rules.iter().any(|r| r.0 == "-i br0 -j PICKET-DNSBYPASS"),
            "missing br0 INPUT bypass in {f:?}: {:?}",
            input.rules
        );
        assert!(
            !input
                .rules
                .iter()
                .any(|r| r.0 == "-j PICKET-DNSBYPASS" || r.0.contains("eth4")),
            "INPUT must never install unconditional or WAN bypass in {f:?}: {:?}",
            input.rules
        );
        let fwd = ft.chains.iter().find(|c| c.name == "FORWARD").unwrap();
        assert!(
            !fwd.rules.iter().any(|r| r.0.contains("PICKET-DNSBYPASS")),
            "FORWARD must never install unconditional bypass in {f:?}: {:?}",
            fwd.rules
        );
        let lan_wan = ft.chains.iter().find(|c| c.name == "UBIOS_LAN_WAN_USER").unwrap();
        assert_eq!(
            lan_wan.rules[0].0, "-j PICKET-DNSBYPASS",
            "first in {f:?} LAN->WAN"
        );
        let fbypass = ft.chains.iter().find(|c| c.name == "PICKET-DNSBYPASS").unwrap();
        assert_eq!(fbypass.rules.len(), 2);
    }
    // Something put above it moves it back to the top; nothing is duplicated.
    let mut t = g.b.table(Family::V4, TableName::Nat);
    t.chains
        .iter_mut()
        .find(|c| c.name == "PREROUTING")
        .unwrap()
        .rules
        .insert(0, ("-j UBIOS_PREROUTING_JUMP".into(), 0));
    g.b.st().tables.insert((Family::V4, TableName::Nat), t);
    g.e.pass(Mode::Reassert);
    let t = g.b.table(Family::V4, TableName::Nat);
    let pre = t.chains.iter().find(|c| c.name == "PREROUTING").unwrap();
    assert_eq!(pre.rules[0].0, "-j PICKET-DNSBYPASS");
    assert_eq!(pre.rules.iter().filter(|r| r.0.contains("DNSBYPASS")).count(), 1);
    // Persisted: a restarted helper loads and re-enforces the saved DNS bypass.
    let file: RulesFile = serde_json::from_slice(&g.b.st().files.get(RULES_FILE).cloned().unwrap()).unwrap();
    assert!(file.dns_bypass);
    // Wipe the in-table bypass chains to verify startup restores them from RULES_FILE.
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    g.b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    g.b.set_table(
        Family::V6,
        TableName::Filter,
        &fx("filter6-block-all-reject.rules"),
    );
    let mut restarted = Engine::new(g.b.clone(), Shared::new());
    let rep = restarted.startup().unwrap();
    assert!(rep.conditions.dns_bypass, "{:?}", rep.conditions);
    assert_eq!(rep.conditions.redirect_missing, vec!["ipv4", "ipv6"]);
    for f in [Family::V4, Family::V6] {
        for tbl in [TableName::Nat, TableName::Filter] {
            assert!(
                g.b.table(f, tbl)
                    .chains
                    .iter()
                    .any(|c| c.name == "PICKET-DNSBYPASS"),
                "restarted helper did not re-install PICKET-DNSBYPASS in {f:?} {tbl:?}"
            );
        }
    }
    let a = restarted.dns_bypass(false);
    assert!(!a.conditions.dns_bypass);
    assert!(a.conditions.redirect_missing.is_empty(), "{:?}", a.conditions);
    for f in [Family::V4, Family::V6] {
        for tbl in [TableName::Nat, TableName::Filter] {
            assert!(
                !g.b.table(f, tbl).chains.iter().any(
                    |c| c.name == "PICKET-DNSBYPASS" || c.rules.iter().any(|r| r.0.contains("DNSBYPASS"))
                ),
                "leftover bypass in {f:?} {tbl:?}"
            );
        }
    }
}

/// `dns-bypass off` whose removal fails in filter and nat tables is retried at the very next pass,
/// not a minute later, even with no redirect to check.
#[test]
fn a_failed_bypass_removal_is_retried_at_the_next_pass() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    g.apply(&lan());
    g.e.dns_bypass(true);
    let has_bypass = |g: &Env, f: Family, tbl: TableName| {
        g.b.table(f, tbl)
            .chains
            .iter()
            .any(|c| c.name == "PICKET-DNSBYPASS" || c.rules.iter().any(|r| r.0.contains("DNSBYPASS")))
    };
    assert!(has_bypass(&g, Family::V4, TableName::Nat) && has_bypass(&g, Family::V6, TableName::Nat));
    assert!(has_bypass(&g, Family::V4, TableName::Filter) && has_bypass(&g, Family::V6, TableName::Filter));
    // Every filter and nat bypass restore of this pass fails (2 filter + 2 nat).
    for tbl in [TableName::Filter, TableName::Nat] {
        for _ in 0..2 {
            g.b.push_restore_error(tbl, ExecError::Timeout);
        }
    }
    let a = g.e.dns_bypass(false);
    assert!(
        a.pending.iter().any(|p| p.starts_with("bypass")),
        "{:?}",
        a.pending
    );
    assert!(has_bypass(&g, Family::V4, TableName::Nat) || has_bypass(&g, Family::V6, TableName::Nat));
    assert!(has_bypass(&g, Family::V4, TableName::Filter) || has_bypass(&g, Family::V6, TableName::Filter));
    g.e.pass(Mode::Reassert);
    assert!(!has_bypass(&g, Family::V4, TableName::Nat) && !has_bypass(&g, Family::V6, TableName::Nat));
    assert!(!has_bypass(&g, Family::V4, TableName::Filter) && !has_bypass(&g, Family::V6, TableName::Filter));
}

/// While the bypass is wanted, neither a redirect nor an IPv6 reject read back in place (when
/// bypass insertion fails) is reported as coverage.
#[test]
fn no_redirect_is_reported_while_the_bypass_is_wanted() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    assert!(g.apply(&r).conditions.redirect_missing.is_empty());
    for tbl in [TableName::Filter, TableName::Nat] {
        for _ in 0..2 {
            g.b.push_restore_error(tbl, ExecError::Timeout);
        }
    }
    let a = g.e.dns_bypass(true);
    assert!(
        a.pending.iter().any(|p| p.starts_with("bypass")),
        "{:?}",
        a.pending
    );
    assert!(
        a.conditions
            .dns_coverage
            .iter()
            .all(|d| d.coverage == "missing" && d.reason.as_deref().is_some_and(|w| w.contains("bypass"))),
        "{:?}",
        a.conditions.dns_coverage
    );
}

/// The bypass opens DNS on the interfaces the edge serves, but never on one that UniFi has as a WAN,
/// even if a request names it; and rules changed in its chain are put right.
#[test]
fn the_bypass_opens_only_lan_interfaces_and_keeps_its_rules() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(
        Family::V6,
        TableName::Filter,
        &fx("ucgf-6.0.19/filter6-block-all-reject-flow-only.rules"),
    );
    let mut r = req(&[
        ("br0", FwMode::Enforce),
        ("br55", FwMode::Enforce),
        ("eth4", FwMode::Monitor),
    ]);
    r.redirect = vec![RedirectCheck {
        interfaces: vec!["br0".into(), "br66".into(), "eth4".into()],
        port: 5335,
        ..Default::default()
    }];
    g.apply(&r);
    g.e.dns_bypass(true);
    let rules = |chain: &str| -> Vec<String> {
        let t = g.b.table(Family::V6, TableName::Filter);
        let c = t.chains.iter().find(|c| c.name == chain).unwrap();
        c.rules.iter().map(|r| r.0.clone()).collect()
    };
    let input = rules("INPUT");
    for lan in ["br0", "br55", "br66"] {
        assert!(
            input.contains(&format!("-i {lan} -j PICKET-DNSBYPASS")),
            "{lan}: {input:?}"
        );
    }
    assert!(!input.iter().any(|r| r.contains("eth4")), "{input:?}");

    let good = rules("PICKET-DNSBYPASS");
    assert_eq!(good.len(), 2, "{good:?}");
    let saved = g.b.table(Family::V6, TableName::Filter).render("filter", false);
    let changed = saved.replace(
        &format!("-A PICKET-DNSBYPASS {}\n", good[0]),
        "-A PICKET-DNSBYPASS -p udp -m udp --dport 5353 -j ACCEPT\n",
    );
    assert_ne!(changed, saved);
    g.b.set_table(Family::V6, TableName::Filter, &changed);
    g.e.pass(Mode::Reassert);
    let t = g.b.table(Family::V6, TableName::Filter);
    let c = t.chains.iter().find(|c| c.name == "PICKET-DNSBYPASS").unwrap();
    assert_eq!(c.rules.iter().map(|r| r.0.clone()).collect::<Vec<_>>(), good);
}

/// `dns-bypass on` installs scoped `PICKET-DNSBYPASS` jumps in filter `INPUT` (per non-WAN
/// interface) and non-WAN zone→External chains (`UBIOS_LAN_WAN_USER`, `UBIOS_DMZ_WAN_USER`),
/// suspends `PICKET-DNS6`, never accepts WAN (`eth4`) or inter-VLAN (`UBIOS_DMZ_LAN_USER`) `:53`,
/// and clears IPv6 `reject` coverage until `dns-bypass off`.
#[test]
fn dns_bypass_bypasses_ipv6_reject_and_filter_dns_blocks() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(
        Family::V6,
        TableName::Filter,
        &fx("ucgf-6.0.19/filter6-block-all-reject-flow-only.rules"),
    );
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = lan();
    r.redirect = vec![redirect()];
    let before = g.apply(&r);
    assert!(
        before
            .conditions
            .dns_coverage
            .iter()
            .any(|d| d.family == "ipv6" && d.coverage == "reject"),
        "{:?}",
        before.conditions.dns_coverage
    );
    let on = g.e.dns_bypass(true);
    assert!(on.conditions.dns_bypass);
    assert!(
        on.conditions
            .dns_coverage
            .iter()
            .all(|d| d.coverage == "missing" && d.reason.as_deref().is_some_and(|w| w.contains("bypass"))),
        "{:?}",
        on.conditions.dns_coverage
    );
    let v6 = g.b.table(Family::V6, TableName::Filter);
    let input = v6.chains.iter().find(|c| c.name == "INPUT").unwrap();
    assert!(input.rules.iter().any(|r| r.0 == "-i br0 -j PICKET-DNSBYPASS"));
    assert!(input.rules.iter().any(|r| r.0 == "-i br99 -j PICKET-DNSBYPASS"));
    assert!(
        !input
            .rules
            .iter()
            .any(|r| r.0.contains("eth4") || r.0 == "-j PICKET-DNSBYPASS")
    );
    for untouched in [
        "FORWARD",
        "UBIOS_WAN_IN_USER",
        "UBIOS_WAN_LAN_USER",
        "UBIOS_WAN_WAN_USER",
        "UBIOS_DMZ_LAN_USER",
        "UBIOS_LAN_DMZ_USER",
        "UBIOS_LAN_LAN_USER",
    ] {
        let c = v6.chains.iter().find(|c| c.name == untouched).unwrap();
        assert!(
            !c.rules.iter().any(|r| r.0.contains("PICKET-DNSBYPASS")),
            "chain {untouched} must never be opened by dns-bypass: {:?}",
            c.rules
        );
    }
    for ext in ["UBIOS_LAN_WAN_USER", "UBIOS_DMZ_WAN_USER"] {
        let c = v6.chains.iter().find(|c| c.name == ext).unwrap();
        assert_eq!(
            c.rules[0].0, "-j PICKET-DNSBYPASS",
            "expected bypass first in {ext}"
        );
    }
    assert!(
        !v6.chains.iter().any(|c| c.name == DNS6),
        "PICKET-DNS6 must be suspended while dns-bypass is on"
    );

    let off = g.e.dns_bypass(false);
    assert!(!off.conditions.dns_bypass);
    assert!(
        off.conditions
            .dns_coverage
            .iter()
            .any(|d| d.family == "ipv6" && d.coverage == "reject"),
        "{:?}",
        off.conditions.dns_coverage
    );
    let v6_after = g.b.table(Family::V6, TableName::Filter);
    assert!(
        !v6_after
            .chains
            .iter()
            .any(|c| c.name == "PICKET-DNSBYPASS" || c.rules.iter().any(|r| r.0.contains("PICKET-DNSBYPASS")))
    );
}

/// A UniFi DPI DoH/DoT policy (`-m dpi32 --cat-app ...`) with NFLOG ordered above a
/// network-specific `Block All` keeps `Enforce` mode active; placing the same `dpi32` policy below
/// the network's block causes `Enforce` mode to withhold its jump (cannot copy `dpi32` into guards).
#[test]
fn dpi32_policy_above_network_block_keeps_enforce_active_and_below_withholds() {
    let base = fx("filter-block-all-reject.rules");
    let dpi_nflog = "-A UBIOS_LAN_WAN_USER -m dpi32 --cat-app 20,197 --cat-app 20,199 -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix \"00000000-0000-4000-8000-000000000009;FIREWALL_POLICY;REJECT\" --nflog-group 1 --nflog-threshold 16\n";
    let dpi_reject = "-A UBIOS_LAN_WAN_USER -m dpi32 --cat-app 20,197 --cat-app 20,199 -m comment --comment 00000001095216670480 -j REJECT --reject-with icmp-port-unreachable\n";
    let net_block_log = "-A UBIOS_LAN_WAN_USER -s 192.0.2.0/24 -m conntrack --ctstate NEW -m limit --limit 50/sec --limit-burst 100 -m comment --comment \"FIREWALL_POLICY 20000 Block Net\" -j NFLOG --nflog-prefix \"[FIREWALL_POLICY-R-20000]\" --nflog-group 1\n";
    let net_block = "-A UBIOS_LAN_WAN_USER -s 192.0.2.0/24 -m comment --comment \"FIREWALL_POLICY 20000 Block Net\" -j REJECT --reject-with icmp-port-unreachable\n";

    let insert_before_catchall = |extra: &str| {
        let needle = "-A UBIOS_LAN_WAN_USER -m conntrack --ctstate NEW -m limit --limit 50/sec --limit-burst 100 -m comment --comment \"FIREWALL_POLICY 30000 Block All\"";
        assert!(base.contains(needle));
        base.replacen(needle, &format!("{extra}{needle}"), 1)
    };

    let above_table = insert_before_catchall(&format!("{dpi_nflog}{dpi_reject}{net_block_log}{net_block}"));
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(Family::V4, TableName::Filter, &above_table);
    g.b.st().addrs.retain(|a| a.ifname != "br10");
    g.b.st().addrs.push(picket_edge_helper::iptables::nat::IfAddr {
        ifname: "br10".into(),
        addr: "192.0.2.1".parse().unwrap(),
        prefix: 24,
        stacked: false,
    });
    let r = req(&[("br10", FwMode::Enforce)]);
    let resp = g.apply(&r);
    let net = resp
        .conditions
        .fw_networks
        .iter()
        .find(|n| n.interface == "br10" && n.family == "ipv4")
        .unwrap();
    assert_eq!(net.state, "active", "{net:?}");
    assert_eq!(
        net.block.as_deref(),
        Some("FIREWALL_POLICY 20000 Block Net"),
        "{net:?}"
    );
    assert!(
        resp.conditions.fw_layout_unknown.is_empty(),
        "{:?}",
        resp.conditions
    );

    let below_table = insert_before_catchall(&format!("{net_block_log}{net_block}{dpi_nflog}{dpi_reject}"));
    g.b.set_table(Family::V4, TableName::Filter, &below_table);
    let resp_below = g.apply(&r);
    let net_below = resp_below
        .conditions
        .fw_networks
        .iter()
        .find(|n| n.interface == "br10" && n.family == "ipv4")
        .unwrap();
    assert_eq!(net_below.state, "unavailable", "{net_below:?}");
    assert!(
        net_below
            .reason
            .as_deref()
            .is_some_and(|why| why.contains("dpi32")),
        "{net_below:?}"
    );
}

/// A network with a redirect but no destination mode still gets its IPv6 DNS reject proven
/// against its own sources: the scopes the proof walks hold its subnets too.
#[test]
fn a_redirect_only_network_gets_its_ipv6_reject_proven() {
    let mut g = unifi("filter-block-all-reject.rules");
    g.b.set_table(
        Family::V6,
        TableName::Filter,
        &fx("filter6-block-all-reject.rules"),
    );
    g.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
    let mut r = req(&[("br0", FwMode::Enforce)]);
    r.redirect = vec![picket_helper_api::helper::RedirectCheck {
        interfaces: vec!["br10".into()],
        ..redirect()
    }];
    let c = g.apply(&r).conditions;
    let d = c
        .dns_coverage
        .iter()
        .find(|d| d.interface == "br10" && d.family == "ipv6")
        .unwrap();
    assert_eq!(d.coverage, "reject", "{d:?}");
}

#[test]
fn intentional_policy_change_does_not_emit_rules_repaired() {
    let mut g = unifi("filter-block-all-reject.rules");
    // Initial empty policy establishes baseline PICKET-FWD and PICKET-MON chains.
    g.apply(&req(&[]));
    let _ = g.take_events();

    // Off -> Monitor rewrites PICKET-FWD and PICKET-MON with per-interface pair rules: not a repair.
    g.b.advance(Duration::from_secs(5));
    let r = g.apply(&req(&[("br0", FwMode::Monitor)]));
    assert!(r.rules_ok, "{r:?}");
    assert!(
        g.take_events().repaired.is_none(),
        "off -> monitor policy change must not emit rules_repaired"
    );

    // Monitor -> Enforce may add guard rules to PICKET-FWD: not a repair.
    g.b.advance(Duration::from_secs(5));
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(r.rules_ok, "{r:?}");
    assert!(
        g.take_events().repaired.is_none(),
        "monitor -> enforce policy change must not emit rules_repaired"
    );

    // Enforce -> Off removes per-interface pair rules and guards: not a repair.
    g.b.advance(Duration::from_secs(5));
    let r = g.apply(&req(&[]));
    assert!(r.rules_ok, "{r:?}");
    assert!(
        g.take_events().repaired.is_none(),
        "enforce -> off policy change must not emit rules_repaired"
    );

    // External tampering on a chain whose desired body did not change is still reported on apply,
    // including across a Monitor -> Enforce switch that adds no guard rules.
    let mon = req(&[("br0", FwMode::Monitor)]);
    g.apply(&mon);
    let _ = g.take_events();
    let mut t = g.b.table(Family::V4, TableName::Filter);
    if let Some(c) = t.chains.iter_mut().find(|c| c.name == "PICKET-MON") {
        c.rules.clear();
    }
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    g.b.advance(Duration::from_secs(2));
    g.apply(&mon);
    let ev = g
        .take_events()
        .repaired
        .expect("genuine external chain wipe must still report rules_repaired on apply");
    assert!(ev.missing.iter().any(|m| m == "chain4:PICKET-MON"), "{ev:?}");

    let mut t = g.b.table(Family::V4, TableName::Filter);
    if let Some(c) = t.chains.iter_mut().find(|c| c.name == "PICKET-FWD") {
        c.rules.clear();
    }
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);
    g.b.advance(Duration::from_secs(2));
    g.apply(&req(&[("br0", FwMode::Enforce)]));
    let ev = g.take_events().repaired.expect(
        "external PICKET-FWD wipe must still report rules_repaired when Monitor -> Enforce adds no guards",
    );
    assert!(ev.missing.iter().any(|m| m == "chain4:PICKET-FWD"), "{ev:?}");
}

#[test]
fn set_creation_during_apply_after_prior_failure_or_no_set_emits_recreated_sets() {
    use picket_edge_helper::fast::{self, Job};
    use picket_helper_api::helper::SetEntry;

    let mut g = unifi("filter-block-all-reject.rules");

    // 1. Clean initial creation of per-interface sets emits no rules_repaired.
    let r = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(r.rules_ok, "{r:?}");
    assert!(
        g.take_events().repaired.is_none(),
        "initial set creation must not emit rules_repaired"
    );

    // 2. If creating a newly protected interface's set fails on Apply, a later Apply that
    // creates it must report it in recreated_sets so the edge knows to catch up.
    g.b.st().create_fail.push(pair(true, "br10"));
    let r = g.apply(&lan());
    assert!(!r.rules_ok, "{r:?}");
    let _ = g.take_events();

    g.b.st().create_fail.clear();
    let r = g.apply(&lan());
    assert!(r.rules_ok, "{r:?}");
    let ev = g
        .take_events()
        .repaired
        .expect("apply after prior create failure must emit rules_repaired");
    assert!(
        ev.recreated_sets.iter().any(|s| s == sets::PICKET4),
        "expected picket4 in recreated_sets: {ev:?}"
    );
    assert!(
        !ev.recreated_sets.iter().any(|s| s == sets::PICKET6),
        "healthy set family must not be marked recreated: {ev:?}"
    );

    // 3. Fast-path ensure hitting no_set before Apply creates the interface's set also causes
    // that Apply to emit recreated_sets for that set.
    let (eng_tx, _eng_rx) = std::sync::mpsc::sync_channel(8);
    let fast = fast::spawn(Arc::clone(&g.b), Arc::clone(&g.shared), eng_tx).unwrap();
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    fast.submit(Job::Ensure(
        vec![SetEntry {
            set: sets::PICKET4.into(),
            src: Some(ip("192.168.20.5")),
            dst: ip("1.1.1.1"),
            timeout_s: 60,
            ingress: Some(ifn("br20")),
        }],
        reply_tx,
    ))
    .unwrap();
    let ens = reply_rx.blocking_recv().unwrap();
    assert!(!ens.ok);
    assert_eq!(ens.failed[0].reason, "no_set");

    let r = g.apply(&req(&[
        ("br0", FwMode::Enforce),
        ("br10", FwMode::Monitor),
        ("br20", FwMode::Monitor),
    ]));
    assert!(r.ok, "{r:?}");
    let ev = g
        .take_events()
        .repaired
        .expect("apply creating a set after fast-path no_set must emit rules_repaired");
    assert!(
        ev.recreated_sets.iter().any(|s| s == sets::PICKET4),
        "expected picket4 in recreated_sets: {ev:?}"
    );
    assert!(
        !ev.recreated_sets.iter().any(|s| s == sets::PICKET6),
        "set family without prior no_set must not be marked recreated: {ev:?}"
    );

    // 4. Late fast-path no_set recorded AFTER Apply already created the set still emits
    // recreated_sets on the next pass (SetCheck::Ok), never dropping the notice.
    g.shared.record_no_set("picket4-br20");
    g.e.pass(Mode::Reassert);
    let ev = g
        .take_events()
        .repaired
        .expect("late fast-path no_set must emit rules_repaired on the next pass");
    assert!(
        ev.recreated_sets.iter().any(|s| s == sets::PICKET4),
        "expected picket4 in recreated_sets: {ev:?}"
    );
}

#[test]
fn refused_apply_preserves_existing_conditions() {
    let mut g = unifi("filter-block-all-reject.rules");
    local_sets(&g.b);
    let r1 = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(r1.ok && r1.rules_ok, "{r1:?}");
    assert!(
        !r1.conditions.fw_networks.is_empty(),
        "live conditions populated before refusal"
    );

    // Strand picket4-br10 referenced by a rule so resetting it before enabling br10 fails EBUSY.
    g.b.ipset_create(&CreateSpec {
        name: pair(true, "br10"),
        set_type: SetType::HashNetNet,
        family: SetFamily::Inet,
        revision: 0,
        timeout: Some(300),
        maxelem: 262_144,
    })
    .unwrap();
    let mut t = g.b.table(Family::V4, TableName::Filter);
    t.chains.iter_mut().find(|c| c.name == FWD).unwrap().rules.push((
        format!(
            "-i br10 -m set --match-set {} src,dst -j ACCEPT",
            pair(true, "br10")
        ),
        0,
    ));
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);

    let refused = g.apply(&lan());
    assert!(!refused.ok, "apply must be refused when reset fails: {refused:?}");
    assert!(
        refused
            .pending
            .iter()
            .any(|p| p.starts_with("reset:picket4-br10:")),
        "{refused:?}"
    );
    assert_eq!(
        refused.conditions, r1.conditions,
        "refused apply must return live conditions instead of zeroed defaults"
    );
}

#[test]
fn removing_and_readding_network_while_disabled_succeeds_and_retires_sets() {
    let mut g = unifi("filter-block-all-reject.rules");
    let r = g.apply(&lan());
    assert!(r.rules_ok, "{r:?}");
    g.b.ipset_add(&[SetOp {
        ingress: Some(ifn("br10")),
        set: sets::PICKET4,
        elem: Elem::host_pair(ip("192.168.10.5"), ip("1.1.1.1")),
        timeout: Some(120),
    }]);
    assert_eq!(g.b.members(&pair(true, "br10")).len(), 1);

    let dis = g.e.disable();
    assert!(dis.conditions.helper_disabled);

    // Removing br10 while disabled strips its rules from PICKET-FWD/PICKET-MON and destroys its sets.
    let removed = g.apply(&req(&[("br0", FwMode::Enforce)]));
    assert!(removed.ok && removed.pending.is_empty(), "{removed:?}");
    assert!(g.b.ipset_header(&pair(true, "br10")).unwrap().is_none());
    assert!(g.b.ipset_header(&pair(false, "br10")).unwrap().is_none());
    for f in [Family::V4, Family::V6] {
        for c in [FWD, MON] {
            assert!(
                !g.chain(f, c).iter().any(|r| r.contains("br10")),
                "disabled removal must strip br10 from {f:?} {c}: {:?}",
                g.chain(f, c)
            );
        }
    }

    // Re-adding br10 while disabled and then re-enabling must succeed without spurious chain
    // repairs (missing is empty; recreated_sets reports the newly created pair set families).
    let readded = g.apply(&lan());
    assert!(readded.ok && readded.pending.is_empty(), "{readded:?}");
    let _ = g.take_events();
    let en = g.e.enable();
    assert!(en.ok && en.rules_ok, "{en:?}");
    let ev = g
        .take_events()
        .repaired
        .expect("enabling after br10 sets were destroyed reports recreated_sets");
    assert!(
        ev.missing.is_empty(),
        "enable after disabled remove/re-add must not emit spurious chain repairs: {ev:?}"
    );
    let mut recreated = ev.recreated_sets.clone();
    recreated.sort();
    assert_eq!(recreated, vec!["picket4", "picket6"]);

    // Restarting while disabled with a stranded br10 rule in PICKET-FWD/PICKET-MON and applying a
    // policy without br10 also strips the stranded rules and destroys br10's sets.
    g.e.disable();
    let shared2 = Shared::new();
    let mut e2 = Engine::new(Arc::clone(&g.b), shared2);
    e2.startup().unwrap();
    let r2 = e2.apply(&req(&[("br0", FwMode::Enforce)])).unwrap();
    assert!(r2.ok && r2.pending.is_empty(), "{r2:?}");
    assert!(g.b.ipset_header(&pair(true, "br10")).unwrap().is_none());
    assert!(g.b.ipset_header(&pair(false, "br10")).unwrap().is_none());
}

#[test]
fn duplicate_accepting_jump_above_deny_repairs_and_reports_moved() {
    let mut g = unifi("filter-block-all-reject.rules");
    let r = g.apply(&lan());
    assert!(r.rules_ok, "{r:?}");
    let _ = g.take_events();

    // Inject a duplicate accepting jump for br0 at the top of UBIOS_LAN_WAN_USER, above the
    // network's legitimate placement and any earlier deny rules.
    let mut t = g.b.table(Family::V4, TableName::Filter);
    t.chains
        .iter_mut()
        .find(|c| c.name == WAN)
        .unwrap()
        .rules
        .insert(0, ("-i br0 -j PICKET-FWD".into(), 0));
    g.b.st().tables.insert((Family::V4, TableName::Filter), t);

    let rep = g.e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{rep:?}");
    let wan_rules = g.chain(Family::V4, WAN);
    let count = wan_rules
        .iter()
        .filter(|r| r.contains("-i br0") && r.ends_with("-j PICKET-FWD"))
        .count();
    assert_eq!(count, 1, "duplicate jump must be removed: {wan_rules:#?}");
    let ev = g
        .take_events()
        .repaired
        .expect("removing duplicate accepting jump must emit rules_repaired");
    assert!(
        ev.missing.iter().any(|m| m == "moved4:br0"),
        "expected moved4:br0 repair detail: {ev:?}"
    );
}
