//! The rule that copies the first packets of connections for the reader of names
//! (`copies.rs`): there while a connection to the helper wants it, and never at a cost.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

mod common;

use std::time::Duration;

use common::{Env, env};
use picket_edge_helper::copies::NAMES;
use picket_edge_helper::engine::Mode;
use picket_edge_helper::fake::FakeTable;
use picket_edge_helper::iptables::{ExecError, Family, TableName};

const FILTER: &str = "filter-block-all-reject.rules";
const FILTER6: &str = "filter6-block-all-reject.rules";
/// UniFi's own use of the chain, which stays as it is.
const UNIFI: &str = "*mangle\n:PREROUTING ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_FORWARD_TCPMSS - [0:0]\n\
                     -A POSTROUTING -j UBIOS_FORWARD_TCPMSS\n-A UBIOS_FORWARD_TCPMSS -o eth4 -j MARK --set-xmark 0x1/0x1\nCOMMIT\n";
const JUMP: &str = "-m addrtype ! --src-type LOCAL -j PICKET-NAMES";

fn gateway() -> Env {
    let e = env(FILTER, FILTER6);
    for f in Family::BOTH {
        e.b.set_table(f, TableName::Mangle, UNIFI);
    }
    e
}

fn mangle(e: &Env, f: Family) -> FakeTable {
    e.b.table(f, TableName::Mangle)
}

/// `POSTROUTING`'s rules, and those of Picket's chain, if it is there.
fn found(e: &Env, f: Family) -> (Vec<String>, Option<Vec<String>>) {
    let rules = |c: &str| {
        mangle(e, f)
            .chain(c)
            .map(|c| c.rules.iter().map(|r| r.0.clone()).collect::<Vec<_>>())
    };
    (rules("POSTROUTING").unwrap(), rules(NAMES))
}

fn assert_there(e: &Env) {
    for f in Family::BOTH {
        let (hook, ours) = found(e, f);
        assert_eq!(hook, [JUMP, "-j UBIOS_FORWARD_TCPMSS"], "{f:?}");
        let ours = ours.unwrap();
        assert_eq!(ours.len(), 2);
        assert!(
            ours.iter()
                .all(|r| r.contains("--connbytes 1:10 ") && r.ends_with("-j NFLOG --nflog-group 880")),
            "{ours:?}"
        );
    }
}

fn assert_gone(e: &Env) {
    for f in Family::BOTH {
        assert_eq!(
            found(e, f),
            (vec!["-j UBIOS_FORWARD_TCPMSS".to_owned()], None),
            "{f:?}"
        );
    }
}

#[test]
fn it_is_there_while_wanted_and_comes_back() {
    let mut e = gateway();
    e.e.pass(Mode::Reassert);
    assert_gone(&e);
    let wanted = e.shared.want_copies();
    let rep = e.e.pass(Mode::Reassert);
    assert_there(&e);
    assert_eq!(rep.repaired, Vec::<String>::new());

    let writes = |e: &Env| e.b.st().restores.len();
    let before = writes(&e);
    e.e.pass(Mode::Reassert);
    assert_eq!(writes(&e), before, "in place, nothing is written");

    // UniFi writes its own table back, and somebody adds other jumps and changes a rule.
    e.b.set_table(Family::V4, TableName::Mangle, UNIFI);
    let broken = format!(
        "*mangle\n:FORWARD ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_FORWARD_TCPMSS - [0:0]\n:{NAMES} - [0:0]\n\
         -A FORWARD -j {NAMES}\n-A POSTROUTING {JUMP}\n-A POSTROUTING -j UBIOS_FORWARD_TCPMSS\n-A POSTROUTING {JUMP}\n\
         -A {NAMES} -j ACCEPT\nCOMMIT\n"
    );
    e.b.set_table(Family::V6, TableName::Mangle, &broken);
    e.e.pass(Mode::Reassert);
    assert_there(&e);

    drop(wanted);
    e.e.pass(Mode::Reassert);
    assert_gone(&e);
    let reads = |e: &Env| {
        e.b.st()
            .saves
            .iter()
            .filter(|(_, t)| *t == TableName::Mangle)
            .count()
    };
    let before = reads(&e);
    e.e.pass(Mode::Reassert);
    assert_eq!(reads(&e), before, "off, the table isn't even read");
}

#[test]
fn it_never_switches_the_kernels_counting_on() {
    let mut e = gateway();
    let _wanted = e.shared.want_copies();
    e.b.st().conntrack_accounting = false;
    e.e.pass(Mode::Reassert);
    assert_gone(&e);
    e.b.st().conntrack_accounting = true;
    e.e.pass(Mode::Reassert);
    assert_there(&e);
    e.b.st().conntrack_accounting = false;
    e.e.pass(Mode::Reassert);
    assert_gone(&e);
}

#[test]
fn disabling_the_helper_and_removing_it_take_the_rule_away() {
    let mut e = gateway();
    let wanted = e.shared.want_copies();
    e.e.pass(Mode::Reassert);
    e.e.disable();
    assert_gone(&e);
    e.e.enable();
    assert_there(&e);
    // The service was killed: the uninstall runs in a process of its own.
    drop(wanted);
    let mut left =
        picket_edge_helper::engine::Engine::new(e.b.clone(), picket_edge_helper::shared::Shared::new());
    assert_eq!(left.remove(), Vec::<String>::new());
    assert_gone(&e);
}

/// What an earlier run left goes at the start, and a table that can't be read is no fault of the
/// firewall's.
#[test]
fn a_failure_is_tried_again_and_isnt_the_firewalls() {
    let mut e = gateway();
    let wanted = e.shared.want_copies();
    e.b.st().save_fail.push((Family::V6, TableName::Mangle));
    let rep = e.e.pass(Mode::Reassert);
    assert!(rep.pending.is_empty() && rep.rules_ok, "{rep:?}");
    assert!(
        e.e.settled(),
        "the firewall's passes don't come more often for it"
    );
    e.b.st().save_fail.clear();
    e.e.pass(Mode::Reassert);
    assert_there(&e);

    drop(wanted);
    let shared = picket_edge_helper::shared::Shared::new();
    picket_edge_helper::engine::Engine::new(e.b.clone(), shared)
        .startup()
        .unwrap();
    assert_gone(&e);
}

/// Every rule that keeps all packets from the jump is noticed, and none that doesn't.
#[test]
fn a_rule_that_takes_every_packet_first_is_noticed() {
    let with = |chains: &str, before: &str| {
        let mut e = gateway();
        let _wanted = e.shared.want_copies();
        e.e.pass(Mode::Reassert);
        let ours = mangle(&e, Family::V4).chain(NAMES).unwrap().rules.clone();
        let ours: String = ours.iter().map(|r| format!("-A {NAMES} {}\n", r.0)).collect();
        let text = format!(
            "*mangle\n:POSTROUTING ACCEPT [0:0]\n:{NAMES} - [0:0]\n:X - [0:0]\n:Y - [0:0]\n{chains}{before}\
             -A POSTROUTING {JUMP}\n{ours}COMMIT\n"
        );
        e.b.set_table(Family::V4, TableName::Mangle, &text);
        e.e.pass(Mode::Reassert);
        found(&e, Family::V4).0[0] == JUMP
    };
    for (chains, before) in [
        ("", "-A POSTROUTING -j ACCEPT\n"),
        ("", "-A POSTROUTING -j RETURN\n"),
        ("", "-A POSTROUTING -m comment --comment all -j ACCEPT\n"),
        ("", "-A POSTROUTING -g X\n"),
        ("-A X -j Y\n-A Y -j ACCEPT\n", "-A POSTROUTING -j X\n"),
        (
            "-A X -g Y\n-A X -j RETURN\n-A Y -j ACCEPT\n",
            "-A POSTROUTING -j X\n",
        ),
    ] {
        assert!(with(chains, before), "{chains}{before}");
    }
    for (chains, before) in [
        ("", "-A POSTROUTING -o eth4 -j ACCEPT\n"),
        ("", "-A POSTROUTING -j MARK --set-xmark 0x1/0x1\n"),
        ("-A X -j RETURN\n-A X -j ACCEPT\n", "-A POSTROUTING -j X\n"),
        ("-A X -g Y\n-A X -j ACCEPT\n", "-A POSTROUTING -j X\n"),
        ("-A X -j X\n", "-A POSTROUTING -j X\n"),
        (
            "-A X -o eth4 -j RETURN\n-A X -j ACCEPT\n",
            "-A POSTROUTING -j X\n",
        ),
        ("-A X -o eth4 -g Y\n-A X -j ACCEPT\n", "-A POSTROUTING -j X\n"),
    ] {
        assert!(!with(chains, before), "{chains}{before}");
    }
}

/// Another program that puts its rule first after each of ours: the state says so, and the rules
/// don't move past each other at every pass.
#[test]
fn two_programs_dont_move_their_rules_past_each_other_at_every_pass() {
    let mut e = gateway();
    let _wanted = e.shared.want_copies();
    e.e.pass(Mode::Reassert);
    let other_first_in = |e: &Env, f: Family| {
        let mut st = e.b.st();
        let t = st.tables.get_mut(&(f, TableName::Mangle)).unwrap();
        let c = t.chains.iter_mut().find(|c| c.name == "POSTROUTING").unwrap();
        c.rules.retain(|r| r.0 != "-j ACCEPT");
        c.rules.insert(0, ("-j ACCEPT".into(), 0));
    };
    let other_first = |e: &Env| other_first_in(e, Family::V6);
    let writes = |e: &Env| e.b.st().restores.len();
    // The other program comes to IPv4 first, and the helper looks in between.
    other_first_in(&e, Family::V4);
    e.e.pass(Mode::Reassert);
    assert_eq!(found(&e, Family::V4).0[0], JUMP);
    // A move that fails, as the lock is held, isn't one.
    other_first(&e);
    e.b.st()
        .restore_errors
        .push_back((TableName::Mangle, ExecError::LockTimeout));
    e.e.pass(Mode::Reassert);
    assert_eq!(found(&e, Family::V6).0[0], "-j ACCEPT");
    let before = writes(&e);
    e.e.pass(Mode::Reassert);
    assert_eq!(writes(&e), before + 1, "back in front, once");
    assert_eq!(found(&e, Family::V6).0[0], JUMP);
    for _ in 0..5 {
        other_first(&e);
        e.b.advance(Duration::from_secs(10));
        e.e.pass(Mode::Reassert);
    }
    assert_eq!(writes(&e), before + 1, "and not again");
    assert_eq!(found(&e, Family::V6).0[0], "-j ACCEPT");
    e.b.advance(Duration::from_secs(600));
    e.e.pass(Mode::Reassert);
    assert_eq!(writes(&e), before + 2);
    assert_eq!(found(&e, Family::V6).0[0], JUMP);
}

/// A stop doesn't wait for the connection that wants the rule.
#[test]
fn a_stop_takes_the_rule_away_itself() {
    let mut e = gateway();
    let _wanted = e.shared.want_copies();
    e.e.pass(Mode::Reassert);
    assert_there(&e);
    e.e.shutdown();
    assert_gone(&e);
}
