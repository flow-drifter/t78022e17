//! What an ack costs when its source has many other flights pending: an answer with many address
//! hints has one flight for each.

use super::confirm::manual;
use super::*;
use futures_util::FutureExt as _;

const FLIGHTS: u32 = 12_000;

/// Has `FLIGHTS` flights pending, from one source in one answer or each from a source of its own,
/// then acks them all, every other one failed. Returns how long the acks took.
fn ack_all(one_source: bool) -> Duration {
    let (c, mut rx, _d) = manual();
    let source = |i: u32| ip4(0x0a01_0000 + if one_source { 0 } else { i });
    let mac = |i: u32| {
        let [.., a, b] = if one_source { 0 } else { i }.to_be_bytes();
        [0x02, 0, 0, 0, a, b]
    };
    let addrs: Vec<FwAddr> = (0..FLIGHTS)
        .map(|i| FwAddr {
            ip: ip4(0x6400_0000 + i),
            client_ttl: 600,
        })
        .collect();
    let sources = if one_source { 1 } else { FLIGHTS };
    c.neighbours
        .replace(&(0..sources).map(|i| (source(i), mac(i))).collect::<Vec<_>>());
    let firewall = ProfileFirewall::default();
    for (i, addrs) in (0..).zip(addrs.chunks((FLIGHTS / sources) as usize)) {
        // Dropped while it waits: its flights stay until their acks.
        let answer = c
            .ensure(&FwRequest {
                client: source(i),
                ingress: None,
                device: &DeviceKey::Mac(mac(i)),
                profile: "p",
                firewall: &firewall,
                addrs,
                ttl_cap: None,
            })
            .now_or_never();
        assert!(answer.is_none(), "the answer waits for its acks");
    }
    let ops: Vec<Op> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert_eq!(ops.len(), FLIGHTS as usize);
    assert_eq!(c.inflight().len(), FLIGHTS as usize);

    let start = Instant::now();
    for (i, op) in ops.into_iter().enumerate() {
        let res = if i % 2 == 0 {
            OpResult::Ok
        } else {
            OpResult::Unreachable
        };
        c.complete(op, &res);
    }
    let took = start.elapsed();

    assert_eq!(c.shadow().map.len(), FLIGHTS as usize / 2, "the acked ones");
    let inf = c.inflight();
    assert!(inf.is_empty() && inf.by_src.is_empty(), "nothing is left behind");
    took
}

/// The acks of one source's flights cost what those of as many unrelated sources' do: none visits
/// the source's other flights. Scanning them made the first many times dearer, so the bound
/// is wide, and the best of a few runs counts: other work on the machine doesn't matter.
#[tokio::test]
async fn an_acks_work_does_not_grow_with_its_sources_other_flights() {
    let best = |one_source| (0..3).map(|_| ack_all(one_source)).min().unwrap();
    let (one, many) = (best(true), best(false));
    assert!(
        one < many * 4,
        "{FLIGHTS} acks from one source took {one:?}, from a source each {many:?}"
    );
}
