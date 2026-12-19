//! The firewall ensure point's allocations for an answer whose entry the kernel already holds
//! (edge-firewall.md §3; #133): the usual answer on a busy edge. A profile with
//! `firewall.confirm_before_answer` must cost that answer nothing more: no extra allocation, no
//! wait, no helper round trip. Whether the client's path is one the rules decide is only worked
//! out for a key that isn't known to be held, and that lookup allocates nothing either
//! (`LocalNets::contains` borrows the interface name).
//!
//! **Metric and method** as in `alloc.rs`: allocation operations (allocations plus
//! reallocations), in a binary of its own since the counting allocator is global, the client on
//! a current-thread runtime and each measured call polled once, synchronously, so no other task
//! runs inside a measurement; the least of 7 runs, repeated over 40 ms ([`least`]).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod helperkit;

use std::alloc::System;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt as _;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

use picket_api::edge_config::{EdgeConfig, NetworkFirewall};
use picket_edge::allows::AllowsStore;
use picket_edge::clock::Clock;
use picket_edge::conditions::Conditions;
use picket_edge::dns::interfaces::{Interfaces, Table};
use picket_edge::dns::profiles::DeviceKey;
use picket_edge::dns::{FwAddr, FwOutcome, FwRequest};
use picket_edge::firewall::{FwClient, FwTuning};
use picket_edge::logs::LogProducer;
use picket_edge::neighbours::Neighbours;

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The most allocation operations the ensure point may make for one address whose key is held:
/// the key list (the device's addresses, then the keys). Measured at 2.
const HELD_KEY_CEILING: usize = 2;

/// The least count over 7 runs, in each of 40 rounds a millisecond apart. The helper engine runs
/// on threads of its own, and what they allocate while they finish the setup's requests counts
/// too (the allocator is the process's): spread over 40 ms, the least is this path's own. (A
/// count per thread would need an allocator written here, and the workspace forbids `unsafe`.)
fn least<R>(mut f: impl FnMut() -> R) -> usize {
    let mut least = usize::MAX;
    for round in 0..40 {
        if round > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        for _ in 0..7 {
            let reg = Region::new(GLOBAL);
            let r = f();
            let s = reg.change();
            drop(r);
            least = least.min(s.allocations + s.reallocations);
        }
    }
    least
}

fn confirming() -> NetworkFirewall {
    NetworkFirewall {
        confirm_before_answer: true,
        ..NetworkFirewall::default()
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A client of the real helper engine with one answer's entry confirmed in the kernel's set.
struct Held {
    _h: helperkit::Helper,
    _dir: tempfile::TempDir,
    c: Arc<FwClient>,
    client: IpAddr,
    device: DeviceKey,
    addrs: [FwAddr; 1],
}

impl Held {
    async fn start() -> Held {
        let h = helperkit::start();
        let dir = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let mut table = Table::default();
        table.names.insert(2, Arc::from("br0"));
        table.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        table.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        let c = FwClient::new(
            FwTuning {
                socket: h.path.clone(),
                ..FwTuning::default()
            },
            Neighbours::new(),
            Interfaces::simulated(table),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&dir.path().join("allows.json"), logs),
        );
        tokio::spawn(Arc::clone(&c).run_control());
        tokio::spawn(Arc::clone(&c).run_fast());
        let assignments = picket_edge::testkit::assignments(picket_api::unifi::Assignment {
            networks: vec![picket_api::unifi::NetworkAssignment {
                id: "lan".into(),
                subnets: vec!["192.168.1.1/24".into()],
                ..Default::default()
            }],
            ..Default::default()
        });
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {
                "networks": [{"network": "lan", "destination": "enforce"}],
            },
            "firewall": {
                "ack_wait_ms": 2000,
            },
        }))
        .unwrap();
        c.prepare(&cfg).await.unwrap();
        c.config_active(&cfg, &assignments);
        let client: IpAddr = "192.168.1.10".parse().unwrap();
        let s = Held {
            c,
            client,
            device: DeviceKey::Addr(client),
            addrs: [FwAddr {
                ip: "93.184.216.34".parse().unwrap(),
                client_ttl: 300,
            }],
            _dir: dir,
            _h: h,
        };
        // The first answer waits for the helper (once its fast connection is up) and is
        // confirmed: the entry is in the kernel's set.
        let mut first = None;
        for _ in 0..200 {
            let o = s.c.ensure(&s.req(&confirming())).await;
            if o.refusal.is_none() {
                first = Some(o);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let first = first.expect("the helper confirms the entry");
        assert!(!first.late);
        assert!(s._h.has("picket4-br0", Some("192.168.1.10"), "93.184.216.34"));
        // From then on the answer needs nothing: it returns without waiting, whichever profile.
        for fw in [NetworkFirewall::default(), confirming()] {
            for _ in 0..3 {
                assert_eq!(s.ask(&fw), Some(FwOutcome::default()));
            }
        }
        s
    }

    fn req<'a>(&'a self, firewall: &'a NetworkFirewall) -> FwRequest<'a> {
        FwRequest {
            client: self.client,
            ingress: None,
            device: &self.device,
            profile: "p",
            firewall,
            addrs: &self.addrs,
            ttl_cap: None,
        }
    }

    /// One answer, polled once: `None` if it had to wait.
    fn ask(&self, firewall: &NetworkFirewall) -> Option<FwOutcome> {
        self.c.ensure(&self.req(firewall)).now_or_never()
    }
}

#[test]
fn confirming_costs_an_answer_whose_entry_is_held_no_allocation() {
    runtime().block_on(async {
        let s = Held::start().await;
        let without = least(|| s.ask(&NetworkFirewall::default()));
        let with = least(|| s.ask(&confirming()));
        assert!(
            without <= HELD_KEY_CEILING,
            "a held key costs {without} allocation operations, over the budget of {HELD_KEY_CEILING}"
        );
        assert_eq!(
            with, without,
            "confirm_before_answer adds allocations for a key the kernel holds"
        );
    });
}

/// The time one answer spends at the ensure point when its entry is held, with and without
/// `confirm_before_answer`: the least of 9 rounds of 200,000 calls each, the two taking turns.
/// A measurement, not a check (decision 0050 has the figures): run it by hand,
/// `cargo test --release -p picket-edge --test fw_alloc -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, run by hand on a release build"]
fn the_time_a_held_key_costs_with_and_without_confirming() {
    const CALLS: u32 = 200_000;
    runtime().block_on(async {
        let s = Held::start().await;
        let round = |fw: &NetworkFirewall| {
            let t = Instant::now();
            for _ in 0..CALLS {
                std::hint::black_box(s.ask(std::hint::black_box(fw)));
            }
            t.elapsed().as_nanos() / u128::from(CALLS)
        };
        let (plain, strict) = (NetworkFirewall::default(), confirming());
        let (mut without, mut with) = (u128::MAX, u128::MAX);
        for _ in 0..9 {
            without = without.min(round(&plain));
            with = with.min(round(&strict));
        }
        println!("held key, per answer: {without} ns without confirm_before_answer, {with} ns with");
    });
}
