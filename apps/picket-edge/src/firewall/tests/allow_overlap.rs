//! An IP allow changed while a DNS answer's `ensure` for the same key awaits its ack. The helper
//! applies ops in the order they were queued, so the kernel ends with the later op's expiry.
//! Whichever goes first, the shadow map must end up recording what the kernel holds, and the
//! answer must leave only once the kernel holds what the map records for it.
//!
//! The test holds the fast queue and plays the helper: [`Helper::ack`] applies each op to a model
//! of the kernel (an `ensure` sets the entry's timeout outright, as `ipset add -exist` does) and
//! acks it. Nothing depends on how long a step takes: an answer or a grant "waits" while its
//! future isn't ready when polled.

use super::*;

use futures_util::FutureExt as _;

/// A client whose fast queue the test holds, and `ip` seen with `mac`.
pub(super) fn setup(ip: IpAddr, mac: Mac) -> (Arc<FwClient>, Helper, tempfile::TempDir) {
    let (c, rx, d) = super::confirm::manual();
    c.view.store(Arc::new(View {
        ack_wait_ms: 3000,
        modes: [("br0".to_string(), FwMode::Enforce)].into_iter().collect(),
        ..View::default()
    }));
    c.neighbours.replace(&[(ip, mac)]);
    c.neighbour_event(NeighbourEvent::Gained { mac, ip });
    let helper = Helper {
        rx,
        kernel: HashMap::new(),
    };
    (c, helper, d)
}

/// The helper and the kernel's entries (absolute expiry, the client's seconds).
pub(super) struct Helper {
    pub(super) rx: mpsc::Receiver<Op>,
    pub(super) kernel: HashMap<FwKey, u64>,
}

impl Helper {
    /// The ops queued so far, not yet applied.
    pub(super) fn take(&mut self) -> Vec<Op> {
        std::iter::from_fn(|| self.rx.try_recv().ok()).collect()
    }

    /// Applies `ops` in order and acks each.
    pub(super) fn apply(&mut self, c: &FwClient, ops: Vec<Op>) {
        for op in ops {
            match op.kind {
                OpKind::Ensure => {
                    self.kernel.insert(op.key, c.now_s() + u64::from(op.timeout_s));
                }
                OpKind::Delete => {
                    self.kernel.remove(&op.key);
                }
            }
            c.complete(op, &OpResult::Ok);
        }
    }

    /// Applies and acks every op queued, those its acks queue included; returns how many.
    pub(super) fn ack(&mut self, c: &FwClient) -> usize {
        let mut n = 0;
        loop {
            let ops = self.take();
            if ops.is_empty() {
                return n;
            }
            n += ops.len();
            self.apply(c, ops);
        }
    }

    /// The map records what the kernel holds for `k`, and knows it is held (within the second
    /// the two count in).
    pub(super) fn agrees(&self, c: &FwClient, k: &FwKey) {
        let e = c.shadow().get(k).copied().expect("the map holds the key");
        let held = *self.kernel.get(k).expect("the kernel holds the key");
        assert!(
            e.exp().abs_diff(held) <= 1,
            "the map records {} but the kernel holds {held}",
            e.exp()
        );
        assert!(!e.unconfirmed && e.ext == 0, "{e:?}");
    }
}

fn text(mac: &Mac) -> String {
    crate::neighbours::format_mac(mac)
}

/// A grant queued behind an answer's `ensure` for the same key lands last: the answer's ack
/// is followed by a correction, and the answer leaves with the correction's ack. Allows
/// shorter and longer than the answer's expiry.
#[tokio::test]
async fn an_allow_granted_behind_an_answers_ensure_is_corrected_before_the_answer_leaves() {
    for secs in [60, 3600] {
        let a = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        let (a_text, addrs) = (text(&a), [ip]);
        let (c, mut h, _d) = setup(ip, a);
        let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
        assert!((&mut answer).now_or_never().is_none());
        let mut grant = Box::pin(c.grant_allow(&a_text, &addrs, k.dst, secs));
        assert!((&mut grant).now_or_never().is_none());
        let ops = h.take();
        assert_eq!(ops.len(), 2, "the answer's ensure, then the allow's");
        assert!(ops[0].record.is_some() && ops[1].record.is_none());
        let start = c.now_s();
        let allow = start + secs;
        h.apply(&c, ops);
        assert!(
            h.kernel[&k].abs_diff(allow) <= 1,
            "{secs}: the kernel holds the allow's expiry"
        );
        assert_eq!(grant.await, Ok(vec![k]));
        assert!(c.holds_allow(&a_text, &k));
        assert!(
            (&mut answer).now_or_never().is_none(),
            "{secs}: the answer left before the kernel held what the map records"
        );
        assert_eq!(h.ack(&c), 1, "{secs}: one correction");
        let out = answer.await;
        assert!(!out.servfail() && !out.late, "{secs}: {out:?}");
        h.agrees(&c, &k);
        assert!(
            h.kernel[&k] >= start + secs.max(600),
            "{secs}: the longer of the two"
        );
        assert!(c.inflight().is_empty());
        assert_eq!(c.shadow().pending_total(), 0);
    }
}

/// The other order: an answer whose `ensure` goes out behind a grant's carries the allow's
/// expiry too, so its own ack settles it.
#[tokio::test]
async fn an_answer_behind_an_allow_grant_needs_no_correction() {
    for secs in [60, 3600] {
        let a = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        let (a_text, addrs) = (text(&a), [ip]);
        let (c, mut h, _d) = setup(ip, a);
        let start = c.now_s();
        let mut grant = Box::pin(c.grant_allow(&a_text, &addrs, k.dst, secs));
        assert!((&mut grant).now_or_never().is_none());
        let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
        assert!((&mut answer).now_or_never().is_none());
        assert_eq!(h.ack(&c), 2, "{secs}: the two ensures, nothing more");
        assert_eq!(grant.await, Ok(vec![k]));
        let out = answer.await;
        assert!(!out.servfail() && !out.late, "{secs}: {out:?}");
        h.agrees(&c, &k);
        assert!(
            h.kernel[&k] >= start + secs.max(600),
            "{secs}: the longer of the two"
        );
    }
}

/// A re-time that lengthens an allow, but to less than an answer in flight for the key wants,
/// is corrected after the answer's ack too.
#[tokio::test]
async fn an_allow_retimed_behind_an_answers_ensure_is_corrected_before_the_answer_leaves() {
    let a = [0x02, 0, 0, 0, 0, 1];
    let k = pkey("192.168.1.50", "100.100.100.100");
    let ip = k.src.unwrap();
    let (a_text, addrs) = (text(&a), [ip]);
    let (c, mut h, _d) = setup(ip, a);
    let mut grant = Box::pin(c.grant_allow(&a_text, &addrs, k.dst, 30));
    assert!((&mut grant).now_or_never().is_none());
    assert_eq!(h.ack(&c), 1);
    let keys = grant.await.unwrap();
    // The allow's entry isn't known to be in the kernel (as after a refused re-send), so the
    // answer sends its own `ensure` and waits for it.
    c.shadow().unconfirm(&k);
    let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
    assert!((&mut answer).now_or_never().is_none());
    c.retime_allow(&a_text, &keys, 120);
    let ops = h.take();
    assert_eq!(ops.len(), 2, "the answer's ensure, then the re-time's");
    h.apply(&c, ops);
    assert!(
        (&mut answer).now_or_never().is_none(),
        "the answer left before the kernel held what the map records"
    );
    assert_eq!(h.ack(&c), 1, "one correction");
    let out = answer.await;
    assert!(!out.servfail() && !out.late, "{out:?}");
    h.agrees(&c, &k);
    // The allow ends first; the answer's expiry stays.
    c.skew_s.store(121, Relaxed);
    assert!(!c.holds_allow(&a_text, &k));
    assert!(c.live_exp(&k).is_some_and(|e| e.abs_diff(h.kernel[&k]) <= 1));
}

/// Controls: an answer alone, and an allow for another key while the answer's `ensure` is out,
/// leave with the answer's own ack and queue nothing more.
#[tokio::test]
async fn an_answer_without_an_overlapping_allow_leaves_with_its_own_ack() {
    let a = [0x02, 0, 0, 0, 0, 1];
    let k = pkey("192.168.1.50", "100.100.100.100");
    let other = pkey("192.168.1.50", "100.100.100.101");
    let ip = k.src.unwrap();
    let (a_text, addrs) = (text(&a), [ip]);
    for overlap_elsewhere in [false, true] {
        let (c, mut h, _d) = setup(ip, a);
        let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
        assert!((&mut answer).now_or_never().is_none());
        let mut grant = None;
        if overlap_elsewhere {
            let mut g = Box::pin(c.grant_allow(&a_text, &addrs, other.dst, 60));
            assert!((&mut g).now_or_never().is_none());
            grant = Some(g);
        }
        let ops = h.take();
        assert_eq!(ops.len(), 1 + usize::from(overlap_elsewhere));
        h.apply(&c, ops);
        let out = (&mut answer)
            .now_or_never()
            .expect("the answer leaves with its own ack");
        assert!(!out.servfail() && !out.late, "{out:?}");
        assert_eq!(h.ack(&c), 0, "nothing follows");
        h.agrees(&c, &k);
        if let Some(g) = grant {
            assert_eq!(g.await, Ok(vec![other]));
            h.agrees(&c, &other);
        }
    }
}

/// A short allow granted behind an answer's `ensure` lapses before the answer's ack comes (the
/// ack can take up to the request timeout, longer than the prune's tolerance). A prune meanwhile
/// keeps the entry, with the grant's tag, while the answer's `ensure` is out: the ack finds the
/// tag and is followed by a correction, and the answer leaves with the correction's ack.
#[tokio::test]
async fn a_later_ops_lapsed_entry_outlives_a_prune_until_the_answers_ack_is_corrected() {
    let a = [0x02, 0, 0, 0, 0, 1];
    let k = pkey("192.168.1.50", "100.100.100.100");
    let ip = k.src.unwrap();
    let (a_text, addrs) = (text(&a), [ip]);
    let (c, mut h, _d) = setup(ip, a);
    let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
    assert!((&mut answer).now_or_never().is_none());
    let mut grant = Box::pin(c.grant_allow(&a_text, &addrs, k.dst, 1));
    assert!((&mut grant).now_or_never().is_none());
    let ops = h.take();
    assert_eq!(ops.len(), 2, "the answer's ensure, then the allow's");
    assert!(ops[0].record.is_some() && ops[1].record.is_none());
    let tag = ops[1].tag;
    assert_ne!(tag, 0);
    // The allow lapsed more than the prune's tolerance ago, before the batch's reply.
    c.skew_s.fetch_add(1 + RECONCILE_SLACK + 1, Relaxed);
    c.prune();
    assert_eq!(
        c.shadow().get(&k).map(|e| e.ext),
        Some(tag),
        "the entry and its tag stay while the answer's ensure is out"
    );
    h.apply(&c, ops);
    assert!(
        (&mut answer).now_or_never().is_none(),
        "the answer left before the kernel held what the map records"
    );
    assert_eq!(h.ack(&c), 1, "one correction");
    let out = answer.await;
    assert!(!out.servfail() && !out.late, "{out:?}");
    drop(grant);
    h.agrees(&c, &k);
    assert!(h.kernel[&k] >= c.now_s() + 600, "the answer's expiry");
    assert!(c.inflight().is_empty());
    assert_eq!(c.shadow().pending_total(), 0);
}

/// Control: an address-scoped answer's `ensure` for a key whose lapsed entry wasn't pruned yet
/// (no device is known for the address, so nothing reconciles it first) tags that entry itself.
/// A prune before its ack keeps the entry, and the answer leaves with its own ack.
#[tokio::test]
async fn an_answers_own_tag_on_a_lapsed_entry_needs_no_correction_after_a_prune() {
    let k = pkey("192.168.1.10", "100.100.100.100");
    let (c, rx, _d) = super::confirm::manual();
    let mut h = Helper {
        rx,
        kernel: HashMap::new(),
    };
    {
        let now = c.now_s();
        let owner = DeviceKey::Addr(k.src.unwrap()).with_text(owner_of);
        c.shadow().upsert_dns(k, now + 1, owner, None, now);
    }
    c.skew_s.fetch_add(2, Relaxed);
    let fw = ProfileFirewall::default();
    let mut answer = Box::pin(ensure(&c, &fw, "100.100.100.100", 600));
    assert!((&mut answer).now_or_never().is_none());
    let ops = h.take();
    assert_eq!(ops.len(), 1, "the answer's ensure alone");
    assert!(ops[0].tag != 0 && c.shadow().get(&k).is_some_and(|e| e.ext == ops[0].tag));
    // The helper applies the `ensure` at once; its reply comes after the prune.
    h.kernel.insert(k, c.now_s() + u64::from(ops[0].timeout_s));
    c.skew_s.fetch_add(RECONCILE_SLACK + 1, Relaxed);
    c.prune();
    assert!(
        c.shadow().get(&k).is_some(),
        "kept while the answer's ensure is out"
    );
    for op in ops {
        c.complete(op, &OpResult::Ok);
    }
    let out = (&mut answer)
        .now_or_never()
        .expect("the answer leaves with its own ack");
    assert!(!out.servfail() && !out.late, "{out:?}");
    assert_eq!(h.ack(&c), 0, "nothing follows");
    h.agrees(&c, &k);
    assert!(c.inflight().is_empty());
    assert_eq!(c.shadow().pending_total(), 0);
}
