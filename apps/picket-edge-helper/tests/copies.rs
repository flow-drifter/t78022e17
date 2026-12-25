//! The rule that copies the first packets of connections for the reader of names
//! (`copies.rs`): there while a connection to the helper wants it, and never at a cost.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

mod common;

use common::{Env, env};
use picket_edge_helper::copies::NAMES;
use picket_edge_helper::engine::Mode;
use picket_edge_helper::fake::FakeTable;
use picket_edge_helper::iptables::{Family, TableName};

const FILTER: &str = "filter-block-all-reject.rules";
const FILTER6: &str = "filter6-block-all-reject.rules";
/// UniFi's own use of the chain, which stays as it is.
const UNIFI: &str = "*mangle\n:PREROUTING ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:UBIOS_FORWARD_TCPMSS - [0:0]\n\
                     -A FORWARD -j UBIOS_FORWARD_TCPMSS\n-A UBIOS_FORWARD_TCPMSS -o eth4 -j MARK --set-xmark 0x1/0x1\nCOMMIT\n";
const JUMP: &str = "-j PICKET-NAMES";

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

/// `FORWARD`'s rules, and those of Picket's chain, if it is there.
fn found(e: &Env, f: Family) -> (Vec<String>, Option<Vec<String>>) {
    let rules = |c: &str| {
        mangle(e, f)
            .chain(c)
            .map(|c| c.rules.iter().map(|r| r.0.clone()).collect::<Vec<_>>())
    };
    (rules("FORWARD").unwrap(), rules(NAMES))
}

fn assert_there(e: &Env) {
    for f in Family::BOTH {
        let (forward, ours) = found(e, f);
        assert_eq!(forward, [JUMP, "-j UBIOS_FORWARD_TCPMSS"], "{f:?}");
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

    // UniFi writes its own table back, and somebody adds a second jump and changes a rule.
    e.b.set_table(Family::V4, TableName::Mangle, UNIFI);
    let broken = format!(
        "*mangle\n:FORWARD ACCEPT [0:0]\n:UBIOS_FORWARD_TCPMSS - [0:0]\n:{NAMES} - [0:0]\n-A FORWARD {JUMP}\n\
         -A FORWARD -j UBIOS_FORWARD_TCPMSS\n-A FORWARD {JUMP}\n-A {NAMES} -j ACCEPT\nCOMMIT\n"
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
    picket_edge_helper::engine::Engine::new(e.b.clone(), shared).startup();
    assert_gone(&e);
}
