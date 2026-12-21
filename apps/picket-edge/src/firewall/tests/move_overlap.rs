//! A neighbour event or another answer reconciles a key while a DNS answer's `ensure` for it
//! awaits its ack, finds the key's entry past its expiry, and queues a `delete` for it. The
//! helper applies that `delete` after the answer's `ensure`, so the kernel ends without the entry
//! the answer's ack records. The answer must leave only once the kernel holds what the map
//! records for it: its ack is followed by a correction, and the answer waits for that one.
//!
//! The test holds the fast queue and plays the helper ([`super::allow_overlap::Helper`]).

use super::allow_overlap::{Helper, setup};
use super::*;

use futures_util::FutureExt as _;

/// What queues the `delete` behind the answer's `ensure`.
#[derive(Clone, Copy, Debug)]
enum Trigger {
    /// A neighbour event for the address's own device.
    Neighbour,
    /// Another answer for the key from the same device, which joins the first one's flight.
    Answer,
}

/// How long the key's entry has left ([`lapsing`]): far more than a test step takes, so it
/// lapses only when the test moves the clock on.
const LEFT: u64 = 30;

/// The key's entry lapses in [`LEFT`] seconds, and the kernel may lack it (its set is being
/// refilled, say), so an answer for it sends its own `ensure` and waits for that one.
fn lapsing(c: &FwClient, k: &FwKey) {
    let now = c.now_s();
    let mut sh = c.shadow();
    let e = *sh.get(k).expect("the map holds the key");
    sh.set_exps(k, now + LEFT, e.dns_owner, 0, None, now);
    sh.unconfirm(k);
}

/// The device's grants are at their cap, so neither answer's grant is recorded and only the
/// entry keeps the key's DNS access: a reconcile past its expiry deletes it. The grants fill
/// the other address family, so no address of the device is backfilled with them.
fn grants_full(c: &FwClient, mac: Mac) {
    let mut sh = c.shadow();
    for i in 0..shadow::MAX_GRANTS_PER_DEVICE {
        let dst = IpAddr::V6(std::net::Ipv6Addr::from((0x2001_0db8_u128 << 96) | i as u128));
        assert!(sh.grant(mac, SetId::P6, dst, u64::MAX));
    }
}

/// The answer's own device: a neighbour event or a second answer finds the entry past its
/// expiry and deletes it while the first answer's `ensure` is out.
#[tokio::test]
async fn a_delete_queued_behind_an_answers_ensure_by_its_own_device_is_corrected() {
    for trigger in [Trigger::Neighbour, Trigger::Answer] {
        let a = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        let (c, mut h, _d) = setup(ip, a);
        grants_full(&c, a);
        let mut first = Box::pin(ensure_mac(&c, ip, a, k.dst, 60));
        assert!((&mut first).now_or_never().is_none());
        assert_eq!(h.ack(&c), 1);
        let out = first.await;
        assert!(!out.servfail() && !out.late, "{trigger:?}: {out:?}");
        lapsing(&c, &k);
        let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
        assert!((&mut answer).now_or_never().is_none());
        c.skew_s.fetch_add(LEFT + 1, Relaxed);
        let mut second = None;
        match trigger {
            Trigger::Neighbour => c.neighbour_event(NeighbourEvent::Gained { mac: a, ip }),
            Trigger::Answer => {
                let mut s = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
                assert!((&mut s).now_or_never().is_none());
                second = Some(s);
            }
        }
        let ops = h.take();
        assert_eq!(ops.len(), 2, "{trigger:?}: the answer's ensure, then the delete");
        assert!(ops[0].kind == OpKind::Ensure && ops[0].record.is_some());
        assert!(ops[1].kind == OpKind::Delete && ops[1].key == k);
        h.apply(&c, ops);
        assert!(
            (&mut answer).now_or_never().is_none(),
            "{trigger:?}: the answer left before the kernel held what the map records"
        );
        assert_eq!(h.ack(&c), 1, "{trigger:?}: one correction");
        let out = answer.await;
        assert!(!out.servfail() && !out.late, "{trigger:?}: {out:?}");
        if let Some(s) = second {
            let out = s.await;
            assert!(!out.servfail() && !out.late, "{trigger:?}: {out:?}");
        }
        h.agrees(&c, &k);
        assert_eq!(c.shadow().get(&k).unwrap().dns_owner, Some(owner_of_mac(&a)));
        assert!(c.inflight().is_empty());
        assert_eq!(c.shadow().pending_total(), 0);
    }
}

/// First discovery: the address's device adopts the flight of an answer made before the table
/// had the address, and the entry, past its expiry, is deleted. The adopted answer waits for the
/// correction too.
#[tokio::test]
async fn a_delete_queued_behind_an_adopted_answers_ensure_is_corrected() {
    let a = [0x02, 0, 0, 0, 0, 1];
    let k = pkey("192.168.1.10", "100.100.100.100");
    let ip = k.src.unwrap();
    let dst = k.dst.to_string();
    let (c, rx, _d) = super::confirm::manual();
    let mut h = Helper {
        rx,
        kernel: HashMap::new(),
    };
    let fw = ProfileFirewall::default();
    let mut first = Box::pin(ensure(&c, &fw, &dst, 60));
    assert!((&mut first).now_or_never().is_none());
    assert_eq!(h.ack(&c), 1);
    let out = first.await;
    assert!(!out.servfail() && !out.late, "{out:?}");
    assert_eq!(c.shadow().get(&k).unwrap().dns_owner, None);
    lapsing(&c, &k);
    let mut answer = Box::pin(ensure(&c, &fw, &dst, 600));
    assert!((&mut answer).now_or_never().is_none());
    c.skew_s.fetch_add(LEFT + 1, Relaxed);
    c.neighbours.replace(&[(ip, a)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
    let ops = h.take();
    assert_eq!(ops.len(), 2, "the answer's ensure, then the delete");
    assert!(ops[0].kind == OpKind::Ensure && ops[0].record.is_some());
    assert!(ops[1].kind == OpKind::Delete && ops[1].key == k);
    h.apply(&c, ops);
    assert!(
        (&mut answer).now_or_never().is_none(),
        "the adopted answer left before the kernel held what the map records"
    );
    assert_eq!(h.ack(&c), 1, "one correction");
    let out = answer.await;
    assert!(!out.servfail() && !out.late, "{out:?}");
    h.agrees(&c, &k);
    assert_eq!(c.shadow().get(&k).unwrap().dns_owner, Some(owner_of_mac(&a)));
    assert!(c.inflight().is_empty());
    assert_eq!(c.shadow().pending_total(), 0);
}

/// Control: a neighbour event that keeps the entry queues nothing behind the answer's `ensure`,
/// which leaves with its own ack.
#[tokio::test]
async fn a_neighbour_event_that_keeps_the_entry_leaves_the_answer_to_its_own_ack() {
    let a = [0x02, 0, 0, 0, 0, 1];
    let k = pkey("192.168.1.50", "100.100.100.100");
    let ip = k.src.unwrap();
    let (c, mut h, _d) = setup(ip, a);
    grants_full(&c, a);
    let mut first = Box::pin(ensure_mac(&c, ip, a, k.dst, 60));
    assert!((&mut first).now_or_never().is_none());
    assert_eq!(h.ack(&c), 1);
    assert!(!first.await.servfail());
    c.shadow().unconfirm(&k);
    let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
    assert!((&mut answer).now_or_never().is_none());
    c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
    let ops = h.take();
    assert_eq!(ops.len(), 1, "the answer's ensure alone");
    h.apply(&c, ops);
    let out = (&mut answer)
        .now_or_never()
        .expect("the answer leaves with its own ack");
    assert!(!out.servfail() && !out.late, "{out:?}");
    assert_eq!(h.ack(&c), 0, "nothing follows");
    h.agrees(&c, &k);
}
