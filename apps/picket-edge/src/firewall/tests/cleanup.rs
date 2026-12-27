//! Ops that don't reach the kernel. A `delete` or shortening `ensure` the helper fails, or the full
//! fast queue refuses, leaves the kernel holding an entry for longer than the shadow map says;
//! any other `ensure` that no answer waits for leaves it without the entry, or with a shorter
//! one. A reconcile follows once the queue drains, without waiting for the periodic one, and
//! repeats no more often than `drop_reconcile_every` while the failure persists.
//!
//! The fake helper's dump stands for the kernel: it lists what the test says the kernel holds.

use super::*;

use futures_util::FutureExt as _;

/// How far apart reconciles asked for on account of failed or refused ops run here.
const EVERY: Duration = Duration::from_millis(200);
const T: Duration = Duration::from_secs(20);
const MAC: Mac = [0x02, 0, 0, 0, 0, 1];

fn device() -> String {
    crate::neighbours::format_mac(&MAC)
}

/// A started client, its device's 10-minute IP allow on `k` acked, and the kernel holding it.
async fn granted(f: &Fake, k: FwKey) -> Arc<FwClient> {
    let (c, _ctl) = client_t(&f.path, |t| t.drop_reconcile_every = EVERY);
    ready(&c).await;
    // The start-up reconciles (after seeding, and once the clock counts as synchronised) are
    // done: none compares the test's entry halfway.
    let started = || c.fast_up.load(Relaxed) && c.reconcile_asked.load(Relaxed) >= 2 && !c.reconcile_due();
    assert!(until(T, started).await, "connected, start-up reconciles done");
    let ip = k.src.unwrap();
    c.neighbours.replace(&[(ip, MAC)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: MAC, ip });
    assert_eq!(c.grant_allow(&device(), &[ip], k.dst, 600).await, Ok(vec![k]));
    f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(600)]);
    c
}

/// The helper fails every op for `k` (`None`: none).
fn failing(f: &Fake, k: Option<&FwKey>) {
    let fail = k.map(|k| (k.dst, "permission".to_owned()));
    f.st().fail_dst = fail.into_iter().collect();
}

/// The ensures (`true`) or deletes the helper got for `k`.
fn count(f: &Fake, k: &FwKey, ensure: bool) -> usize {
    ops_on(f, k).iter().filter(|(e, _)| *e == ensure).count()
}

/// While the helper keeps failing it, the op is sent again, a reconcile at a time.
async fn retried_within_bounds(f: &Fake, k: &FwKey, ensure: bool) {
    let first = count(f, k, ensure);
    assert!(
        until(T, || count(f, k, ensure) >= first + 2).await,
        "sent again without a periodic reconcile: {:?}",
        ops_on(f, k)
    );
    let before = count(f, k, ensure);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let sent = count(f, k, ensure) - before;
    // One pass at once, then one per `EVERY`, and one under way.
    let most = 7;
    assert!(sent <= most, "{sent} in a second: {:?}", ops_on(f, k));
}

/// The helper takes the next op for `k`; returns once it has got one.
async fn recovers(f: &Fake, k: &FwKey, ensure: bool) {
    // Under one lock: an op the helper gets after this succeeds, and counts as the next.
    let before = {
        let mut g = f.st();
        g.fail_dst.clear();
        g.log
            .iter()
            .filter(|(e, x)| *e == ensure && x.src == k.src && x.dst == k.dst)
            .count()
    };
    assert!(
        until(T, || count(f, k, ensure) > before).await,
        "{:?}",
        ops_on(f, k)
    );
}

/// Nothing more goes out for `k` and no reconcile is due; returns the ops the helper got for it.
async fn settled(f: &Fake, c: &FwClient, k: &FwKey) -> Vec<(bool, u32)> {
    let end = Instant::now() + T;
    let mut last = ops_on(f, k).len();
    loop {
        tokio::time::sleep(EVERY * 3).await;
        let now = ops_on(f, k).len();
        let asked = c.dropped.load(Relaxed) || c.compare_due.load(Relaxed);
        if now == last && !asked && !c.reconcile_due() {
            return ops_on(f, k);
        }
        assert!(Instant::now() < end, "still sending: {:?}", ops_on(f, k));
        last = now;
    }
}

/// A revoke's `delete` the helper fails: the map lets the key go at once, and the kernel's
/// entry is deleted once the helper takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_the_helper_fails_is_sent_again_until_it_lands() {
    let f = fake(Duration::ZERO);
    let k = pkey("192.168.1.50", "100.64.1.1");
    let c = granted(&f, k).await;
    failing(&f, Some(&k));
    c.revoke_allow(&device(), &[k]);
    assert!(until(T, || count(&f, &k, false) >= 1).await);
    assert!(c.shadow().get(&k).is_none() && !c.holds_allow(&device(), &k));
    retried_within_bounds(&f, &k, false).await;
    recovers(&f, &k, false).await;
    f.st().dump.clear();
    let ops = settled(&f, &c, &k).await;
    assert!(ops.last().is_some_and(|(e, _)| !e), "{ops:?}");
    assert!(c.shadow().get(&k).is_none());
}

/// A grant made while a failed removal is still being retried stands: the retries don't take
/// it away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_grant_outlasts_a_failed_removal() {
    let f = fake(Duration::ZERO);
    let k = pkey("192.168.1.50", "100.64.1.2");
    let c = granted(&f, k).await;
    failing(&f, Some(&k));
    c.revoke_allow(&device(), &[k]);
    assert!(
        until(T, || count(&f, &k, false) >= 2).await,
        "{:?}",
        ops_on(&f, &k)
    );
    failing(&f, None);
    let ip = k.src.unwrap();
    assert_eq!(c.grant_allow(&device(), &[ip], k.dst, 1200).await, Ok(vec![k]));
    f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(1200)]);
    let ops = settled(&f, &c, &k).await;
    assert!(ops.last().is_some_and(|(e, t)| *e && *t >= 1100), "{ops:?}");
    let now = c.now_s();
    assert!(c.shadow().get(&k).is_some_and(|e| e.held(now + 1100)));
    assert!(c.holds_allow(&device(), &k));
}

/// A re-time's shortening `ensure` the helper fails: the map keeps the shorter expiry
/// (unconfirmed), and the kernel's entry is shortened once the helper takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shortening_the_helper_fails_is_sent_again_until_it_lands() {
    let f = fake(Duration::ZERO);
    let k = pkey("192.168.1.50", "100.64.1.3");
    let c = granted(&f, k).await;
    let granted_ensures = count(&f, &k, true);
    failing(&f, Some(&k));
    c.retime_allow(&device(), &[k], 60);
    assert!(until(T, || count(&f, &k, true) > granted_ensures).await);
    let now = c.now_s();
    let shortened = || matches!(c.shadow().get(&k), Some(e) if e.exp() <= now + 61 && e.unconfirmed);
    assert!(until(T, shortened).await, "{:?}", c.shadow().get(&k));
    retried_within_bounds(&f, &k, true).await;
    recovers(&f, &k, true).await;
    f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(60)]);
    let ops = settled(&f, &c, &k).await;
    assert!(ops.last().is_some_and(|(e, t)| *e && *t <= 61), "{ops:?}");
    assert!(c.shadow().get(&k).is_some_and(|e| !e.unconfirmed && e.ext == 0));
}

/// Fills the fast queue while the helper holds one request; the queue drains as soon as the
/// returned pause is released.
async fn saturate_held(c: &FwClient, f: &Fake) -> Arc<Notify> {
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    let filler = pkey("10.255.0.1", "13.0.0.0");
    let first = FwClient::op(OpKind::Ensure, filler, 60, None);
    assert!(c.fast_tx.try_send(first).is_ok());
    assert!(until(T, || !ops_on(f, &filler).is_empty()).await);
    fill(c);
    pause
}

/// The same cleanup refused by the full queue, which drains at once (usually within the second
/// the map changed the key): a reconcile follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleanup_the_full_queue_refused_lands_once_it_drains() {
    for shorten in [false, true] {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.64.1.4");
        let c = granted(&f, k).await;
        let sent = ops_on(&f, &k).len();
        let pause = saturate_held(&c, &f).await;
        if shorten {
            c.retime_allow(&device(), &[k], 60);
            assert!(c.shadow().get(&k).is_some_and(|e| e.unconfirmed));
        } else {
            c.revoke_allow(&device(), &[k]);
            assert!(c.shadow().get(&k).is_none());
        }
        assert_eq!(ops_on(&f, &k).len(), sent, "refused, not sent");
        pause.notify_one();
        assert!(
            until(T, || ops_on(&f, &k).len() > sent).await,
            "{shorten}: a reconcile follows the refused op"
        );
        f.st().dump.insert(
            sets::PICKET4.into(),
            if shorten { vec![k.entry(60)] } else { vec![] },
        );
        let ops = settled(&f, &c, &k).await;
        let last = ops.last().copied();
        if shorten {
            assert!(last.is_some_and(|(e, t)| e && t <= 61), "{ops:?}");
            assert!(c.shadow().get(&k).is_some_and(|e| !e.unconfirmed && e.ext == 0));
        } else {
            assert!(last.is_some_and(|(e, _)| !e), "{ops:?}");
            assert!(c.shadow().get(&k).is_none());
        }
    }
}

/// Fills the fast queue (nothing takes from it).
fn fill(c: &FwClient) {
    let filler = pkey("10.255.0.1", "13.0.0.0");
    for i in 0.. {
        let key = FwKey {
            dst: ip4(0x0d00_0000 + i),
            ..filler
        };
        let op = FwClient::op(OpKind::Delete, key, 1, None);
        if c.fast_tx.try_send(op).is_err() {
            return;
        }
    }
}

/// A shortening that missed the kernel (the helper failed it, the connection was lost with it,
/// or the full queue refused it) is compared by the reconcile that follows even when that
/// starts within the second the map changed the key, which a reconcile otherwise skips.
#[tokio::test]
async fn a_shortening_that_missed_the_kernel_is_compared_by_a_reconcile_at_once() {
    let missed = [
        Some(OpResult::Failed("permission".into())),
        Some(OpResult::Unreachable),
        None,
    ];
    for res in missed {
        let (c, mut rx, _d) = super::confirm::manual();
        let k = pkey("192.168.1.10", "100.64.1.5");
        let start = c.now_s();
        c.shadow().upsert(k, 0, Some(start + 600), 1, start);
        if res.is_none() {
            fill(&c);
        }
        c.set_allow(&[k], Some(60));
        if let Some(res) = &res {
            let op = rx.recv().await.unwrap();
            assert!(op.key == k && op.shortening);
            c.complete(op, res);
        }
        let sh = c.shadow();
        let kernel = [(SetId::P4, vec![(k, 600)])];
        let d = reconcile_diff(&sh, &kernel, c.now_s(), start, &Default::default());
        let shortened: Vec<FwKey> = d.shortenings.iter().map(|(k, _)| *k).collect();
        assert_eq!(shortened, [k], "{res:?}");
    }
}

/// A correction that lowers the kernel's entry is cleanup too: after a removal and then the
/// correction for the answer whose `ensure` was out both fail, a reconcile compares the key
/// even within the second the answer's ack recorded it.
#[tokio::test]
async fn a_correction_failing_after_a_failed_removal_is_compared_by_a_reconcile_at_once() {
    let (c, mut rx, _d) = super::confirm::manual();
    let k = pkey("192.168.1.10", "100.64.1.6");
    let start = c.now_s();
    {
        let mut sh = c.shadow();
        sh.upsert(k, 0, Some(start + 600), 1, start);
        sh.unconfirm(&k);
    }
    let fw = ProfileFirewall::default();
    let mut answer = Box::pin(ensure(&c, &fw, "100.64.1.6", 60));
    assert!((&mut answer).now_or_never().is_none());
    // The allow ends: its delete goes out behind the answer's `ensure`, which carries the
    // allow's 600 s.
    c.set_allow(&[k], None);
    let (sent, delete) = (rx.recv().await.unwrap(), rx.recv().await.unwrap());
    assert!(sent.record.is_some() && sent.timeout_s >= 590);
    assert_eq!(delete.kind, OpKind::Delete);
    c.complete(sent, &OpResult::Ok);
    let fix = rx.recv().await.unwrap();
    assert!(
        fix.record.is_some() && fix.shortening,
        "the correction lowers the entry"
    );
    let failed = OpResult::Failed("permission".into());
    c.complete(delete, &failed);
    // A reconcile ran while the correction was out.
    c.compare_due.store(false, Relaxed);
    c.complete(fix, &failed);
    assert!(
        c.compare_due.load(Relaxed),
        "a reconcile is due once the queue drains"
    );
    let sh = c.shadow();
    let kernel = [(SetId::P4, vec![(k, 600)])];
    let d = reconcile_diff(&sh, &kernel, c.now_s(), start, &Default::default());
    let shortened: Vec<FwKey> = d.shortenings.iter().map(|(k, _)| *k).collect();
    assert_eq!(shortened, [k]);
}

/// A refusal wakes a fast task that has drained the queue and waits for the next op: the
/// reconcile doesn't wait for unrelated work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_after_the_queue_drained_asks_for_a_reconcile_at_once() {
    let f = fake(Duration::ZERO);
    let k = pkey("192.168.1.50", "100.64.1.7");
    let c = granted(&f, k).await;
    settled(&f, &c, &k).await;
    let asked = c.reconcile_asked.load(Relaxed);
    {
        let mut out = Outbox::new(&c);
        out.refuse(FwClient::op(OpKind::Delete, k, 1, None));
    }
    assert!(
        until(T, || c.reconcile_asked.load(Relaxed) > asked).await,
        "no reconcile was asked for"
    );
}

/// An `ensure` that opens an entry or makes it longer and doesn't land leaves the kernel without
/// it: a reconcile compares the key even within the second the map changed it. One asks for that
/// reconcile where the connection stays, unless the set is full or gone: another pass would only
/// be refused again.
#[tokio::test]
async fn an_ensure_that_does_not_land_is_compared_by_a_reconcile_at_once() {
    let failed = |why: &str| OpResult::Failed(why.into());
    for (res, asks) in [
        (OpResult::Unreachable, false),
        (failed("permission"), true),
        (failed("set_full"), false),
        (failed(error_code::NO_SET), false),
    ] {
        for held in [None, Some(60_u32)] {
            let (c, mut rx, _d) = super::confirm::manual();
            let k = pkey("192.168.1.10", "100.64.1.9");
            let start = c.now_s();
            c.shadow().upsert(k, 0, Some(start + 60), 1, start);
            c.set_allow(&[k], Some(start + 600));
            let op = rx.try_recv().unwrap();
            assert!(op.kind == OpKind::Ensure && op.record.is_none() && !op.shortening);
            c.complete(op, &res);
            assert_eq!(c.compare_due.load(Relaxed), asks, "{res:?}");
            let kernel = [(SetId::P4, held.map(|s| (k, s)).into_iter().collect())];
            let d = reconcile_diff(&c.shadow(), &kernel, start, start, &Default::default());
            assert_eq!(d.short, [k], "{res:?}, held {held:?}");
        }
    }
}

/// The same through the helper: an extension is lost with the fast connection, or refused, and is
/// sent again without a periodic reconcile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_that_does_not_land_is_sent_again() {
    for lost in [true, false] {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.64.1.10");
        let c = granted(&f, k).await;
        let sent = count(&f, &k, true);
        if lost {
            f.st().drop_ensure = true;
        } else {
            failing(&f, Some(&k));
        }
        c.set_allow(&[k], Some(1200));
        if !lost {
            retried_within_bounds(&f, &k, true).await;
            recovers(&f, &k, true).await;
        }
        assert!(until(T, || count(&f, &k, true) > sent).await, "lost: {lost}");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(1200)]);
        let ops = settled(&f, &c, &k).await;
        assert!(ops.last().is_some_and(|(e, s)| *e && *s > 1100), "{ops:?}");
    }
}

/// A forced re-send after an address move brings the key back to its new owner's expiry, which
/// can match what the map held while the kernel holds the previous owner's longer one (its
/// answer's `ensure` was out). Such a re-send is cleanup: when the helper fails it, and the one
/// the previous owner's stale ack queues, a reconcile follows and compares the key even within
/// the second the map changed it.
#[tokio::test]
async fn a_forced_re_send_after_an_address_move_that_fails_is_compared_by_a_reconcile_at_once() {
    let (c, mut rx, _d) = super::confirm::manual();
    let (a, b) = (MAC, [0x02, 0, 0, 0, 0, 2]);
    let k = pkey("192.168.1.50", "100.64.1.8");
    let ip = k.src.unwrap();
    c.neighbours.replace(&[(ip, a)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
    let start = c.now_s();
    let mut first = Box::pin(ensure_mac(&c, ip, a, k.dst, 60));
    assert!((&mut first).now_or_never().is_none());
    let op = rx.try_recv().unwrap();
    c.complete(op, &OpResult::Ok);
    assert!(!first.await.servfail());
    // The kernel may lack the entry (its set is being refilled, say): a's next answer sends its
    // own, longer `ensure`, which the helper applies.
    c.shadow().unconfirm(&k);
    let mut answer = Box::pin(ensure_mac(&c, ip, a, k.dst, 600));
    assert!((&mut answer).now_or_never().is_none());
    let sent = rx.try_recv().unwrap();
    assert!(sent.record.is_some() && sent.timeout_s >= 700);
    // b answered for the same destination elsewhere: its grant ends with the map's entry.
    let exp = c.live_exp(&k).unwrap();
    assert!(c.shadow().grant(b, SetId::P4, k.dst, exp));
    // The address moves to b: a's flight is revoked, and the key is re-sent with b's expiry.
    c.neighbours.replace(&[(ip, b)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
    let resend = rx.try_recv().unwrap();
    assert!(resend.kind == OpKind::Ensure && resend.key == k && resend.record.is_none());
    assert_eq!(c.live_exp(&k), Some(exp), "the map's expiry is unchanged");
    assert!(resend.shortening, "the kernel may hold a's longer expiry");
    assert!(rx.try_recv().is_err());
    // a's ack is stale: the key is re-sent once more.
    c.complete(sent, &OpResult::Ok);
    let again = rx.try_recv().unwrap();
    assert!(again.kind == OpKind::Ensure && again.key == k && again.record.is_none() && again.shortening);
    drop(answer);
    let failed = OpResult::Failed("permission".into());
    c.complete(resend, &failed);
    c.complete(again, &failed);
    assert!(
        c.compare_due.load(Relaxed),
        "a reconcile is due once the queue drains"
    );
    let sh = c.shadow();
    let kernel = [(SetId::P4, vec![(k, 720)])];
    let d = reconcile_diff(&sh, &kernel, c.now_s(), start, &Default::default());
    let shortened: Vec<FwKey> = d.shortenings.iter().map(|(k, _)| *k).collect();
    assert_eq!(shortened, [k]);
}

/// An address leaves device a, whose answer's `ensure` (720 s) for a key is out, for device b. The
/// map holds no entry for the key, or a's shorter one ([`moved_from`]). b holds a grant of `left` seconds for the key's destination (`None`: none)
/// and one for another destination, whose key nothing is out for.
struct Move {
    c: Arc<FwClient>,
    rx: mpsc::Receiver<Op>,
    _d: tempfile::TempDir,
    k: FwKey,
    unrelated: FwKey,
    /// The ops queued, in order: a's `ensure` first.
    ops: Vec<Op>,
}

const B: Mac = [0x02, 0, 0, 0, 0, 2];

/// A move without an entry for the key. `retaken`: b's own answer takes a's flight over before
/// the neighbour event.
fn moved(left: Option<u64>, retaken: bool) -> Move {
    moved_from(None, left, retaken)
}

/// [`moved`], the map holding a's unconfirmed entry (its set is being refilled, say) with `held`
/// seconds left.
fn moved_from(held: Option<u64>, left: Option<u64>, retaken: bool) -> Move {
    let (c, mut rx, d) = super::confirm::manual();
    let k = pkey("192.168.1.50", "100.64.1.9");
    let unrelated = pkey("192.168.1.50", "100.64.1.10");
    let ip = k.src.unwrap();
    c.neighbours.replace(&[(ip, MAC)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: MAC, ip });
    let now = c.now_s();
    if let Some(held) = held {
        unconfirmed(&c, k, now, held);
    }
    let answer = ensure_mac(&c, ip, MAC, k.dst, 600).now_or_never();
    assert!(answer.is_none(), "a's answer waits");
    let exp = c.shadow().get(&k).map(shadow::Entry::exp);
    assert_eq!(exp, held.map(|h| now + h), "the entry is as it was");
    if let Some(left) = left {
        assert!(c.shadow().grant(B, k.set, k.dst, now + left));
    }
    assert!(c.shadow().grant(B, k.set, unrelated.dst, now + 60));
    c.neighbours.replace(&[(ip, B)]);
    if retaken {
        let answer = ensure_mac(&c, ip, B, k.dst, 30).now_or_never();
        assert!(answer.is_none(), "b's answer waits on the flight");
    }
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    let ops: Vec<Op> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert!(ops[0].key == k && ops[0].record.is_some() && ops[0].timeout_s >= 700);
    Move {
        c,
        rx,
        _d: d,
        k,
        unrelated,
        ops,
    }
}

/// Device a's entry for `k`, which the kernel may lack, with `held` seconds left at `now`.
fn unconfirmed(c: &FwClient, k: FwKey, now: u64, held: u64) {
    let mut sh = c.shadow();
    sh.upsert(k, now + held, None, owner_of(&device()), now);
    sh.unconfirm(&k);
}

impl Move {
    /// The connection drops with every op queued so far.
    fn lose(&mut self) {
        let mut ops = std::mem::take(&mut self.ops);
        ops.extend(std::iter::from_fn(|| self.rx.try_recv().ok()));
        for op in ops {
            self.c.complete(op, &OpResult::Unreachable);
        }
        assert!(self.rx.try_recv().is_err(), "nothing follows a lost op");
    }

    /// The second the map last changed the key.
    fn changed(&self) -> u64 {
        u64::from(self.c.shadow().get(&self.k).unwrap().changed)
    }

    /// What a reconcile whose dump began at `start` finds with `kernel` left on the key, and the
    /// unrelated key as the map has it.
    fn diff(&self, start: u64, kernel: u32) -> Diff {
        let flights = self.c.inflight().keys().copied().collect();
        let mut held = vec![(self.k, kernel)];
        if self.c.live_exp(&self.unrelated).is_some() {
            held.push((self.unrelated, 60));
        }
        let dump = [(SetId::P4, held)];
        reconcile_diff(&self.c.shadow(), &dump, self.c.now_s(), start, &flights)
    }
}

/// An address moves while the previous owner's `ensure` for a key the map doesn't hold is out,
/// and the new owner's shorter grant is backfilled behind it. The helper applies the first
/// `ensure` and the connection drops before any reply: the kernel holds the previous owner's
/// longer expiry, and a reconcile that starts within the second the backfill changed the key
/// brings it back to the new owner's. An unrelated key backfilled with it is left alone if the
/// kernel has it, and sent again if not.
#[tokio::test]
async fn a_backfill_lost_behind_the_previous_owners_ensure_is_compared_by_a_reconcile_at_once() {
    for retaken in [false, true] {
        let mut m = moved(Some(60), retaken);
        let exp = m.c.live_exp(&m.k).expect("b's grant is backfilled");
        let start = m.changed();
        assert_eq!(m.ops.len(), if retaken { 3 } else { 4 }, "{retaken}");
        let unrelated = m.ops.iter().find(|op| op.key == m.unrelated).unwrap();
        assert!(!unrelated.shortening, "nothing was out for the unrelated key");
        m.lose();
        assert!(m.c.inflight().is_empty());
        let d = m.diff(start, 720);
        assert_eq!(d.shortenings, [(m.k, exp)], "retaken: {retaken}");
        assert_eq!((d.longer, d.unknown, d.missing), (1, 0, 0), "{d:?}");
        let empty = [(SetId::P4, vec![])];
        let d = reconcile_diff(&m.c.shadow(), &empty, m.c.now_s(), start, &Default::default());
        assert!(d.short.contains(&m.unrelated), "{d:?}");
    }
}

/// Controls for the same move: a backfill the helper takes leaves nothing to compare, and with
/// no grant to replace it the previous owner's entry is deleted as unknown.
#[tokio::test]
async fn a_landed_backfill_and_a_move_without_a_grant_need_no_shortening() {
    let mut m = moved(Some(60), false);
    let mut ops: VecDeque<Op> = std::mem::take(&mut m.ops).into();
    while let Some(op) = ops.pop_front().or_else(|| m.rx.try_recv().ok()) {
        m.c.complete(op, &OpResult::Ok);
    }
    let now = m.c.now_s();
    assert!(m.c.shadow().get(&m.k).is_some_and(|e| e.held(now + 1)));
    assert_eq!(m.diff(now + 1, 60), Diff::default());

    let mut m = moved(None, false);
    let start = m.c.now_s();
    m.lose();
    assert!(m.c.shadow().get(&m.k).is_none());
    let d = m.diff(start, 720);
    assert_eq!((d.deletes, d.shortenings), (vec![m.k], vec![]));
}

/// What the new owner is granted, or loses, after the lost backfill decides: neither the
/// reconcile nor a shortening it already queued goes back to the backfill's expiry.
#[tokio::test]
async fn a_later_change_outranks_a_lost_backfills_cleanup() {
    // b asks again: the key is its answer's while that is out, and changed since the dump began
    // once it is acked.
    let mut m = moved(Some(60), false);
    let ip = m.k.src.unwrap();
    let max_exp = m.c.live_exp(&m.k).unwrap();
    let start = m.changed();
    m.lose();
    let answer = ensure_mac(&m.c, ip, B, m.k.dst, 1200).now_or_never();
    assert!(answer.is_none(), "b's answer waits");
    assert_eq!(m.diff(start, 720), Diff::default(), "in flight");
    let op = m.rx.try_recv().unwrap();
    m.c.complete(op, &OpResult::Ok);
    assert!(m.c.live_exp(&m.k).is_some_and(|e| e > start + 1200));
    assert_eq!(m.diff(start, 720), Diff::default(), "changed since");
    let stale = BulkOp::Shorten { key: m.k, max_exp };
    let now = m.c.now_s();
    let (op, _reply) =
        m.c.build_bulk_op(&mut m.c.shadow(), &m.c.inflight(), stale, now)
            .unwrap();
    assert!(op.kind == OpKind::Ensure && op.timeout_s > 1200 && !op.shortening);

    // The address moves on to a device with no grant: the key goes.
    let mut m = moved(Some(60), false);
    m.lose();
    let start = m.c.now_s();
    let next = [0x02, 0, 0, 0, 0, 3];
    m.c.neighbours.replace(&[(ip, next)]);
    m.c.neighbour_event(NeighbourEvent::Gained { mac: next, ip });
    m.lose();
    assert!(m.c.shadow().get(&m.k).is_none());
    let d = m.diff(start, 720);
    assert_eq!((d.deletes, d.shortenings), (vec![m.k], vec![]));
}

/// A change made while the backfill is still queued, and lost with it: the reconcile compares the
/// key although the change is newer, since the kernel may hold more or less than it, and sends
/// what the change wants, never the backfill's expiry.
#[tokio::test]
async fn a_change_lost_with_the_backfill_it_replaced_is_what_a_reconcile_sends() {
    for (secs, longer) in [(300, 1), (1200, 0)] {
        let mut m = moved(Some(60), false);
        let start = m.changed();
        m.c.set_allow(&[m.k], Some(secs));
        let exp = m.c.live_exp(&m.k).unwrap();
        assert!(exp >= start + secs);
        m.lose();
        let d = m.diff(start, 720);
        assert_eq!((d.longer, d.missing, d.unknown), (longer, 1 - longer, 0), "{d:?}");
        let shortened: Vec<FwKey> = d.shortenings.iter().map(|(k, _)| *k).collect();
        assert_eq!([d.short, shortened].concat(), [m.k]);
        assert_eq!(m.c.live_exp(&m.k), Some(exp));
    }
}

/// The backfill is lost, and a longer grant queued behind it then lands: a reconcile whose dump
/// began before that, and shows the key as it was, leaves the confirmed key alone. One that
/// begins later compares it as usual.
#[tokio::test]
async fn a_grant_acked_after_a_lost_backfill_is_not_judged_by_an_older_dump() {
    let mut m = moved(Some(60), false);
    let start = m.changed();
    m.c.set_allow(&[m.k], Some(1200));
    let grant = m.rx.try_recv().unwrap();
    assert!(grant.key == m.k && !grant.shortening);
    m.lose();
    assert_eq!(m.changed(), 0, "the lost backfill leaves the key to be compared");
    m.c.complete(grant, &OpResult::Ok);
    let e = *m.c.shadow().get(&m.k).unwrap();
    assert!(e.held(start + 1200), "{e:?}");
    assert_eq!(m.diff(start, 720), Diff::default());
    assert!(m.diff(m.c.now_s() + 1, 720).short.contains(&m.k));
}

/// Only an ack for the expiry the map still records settles a key left to be compared: a replay
/// that lowers the allow while a reconcile's longer shortening is out sends nothing and leaves
/// the key to the reconcile after it, which the shortening's ack doesn't keep from comparing it.
#[tokio::test]
async fn an_ack_for_more_than_a_replayed_allow_leaves_the_key_to_the_reconcile() {
    let (c, mut rx, _d) = super::confirm::manual();
    let k = pkey("192.168.1.50", "100.64.1.11");
    let ip = k.src.unwrap();
    c.neighbours.replace(&[(ip, MAC)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: MAC, ip });
    c.interfaces.set(crate::dns::interfaces::Table::default());
    let now = c.now_s();
    let max_exp = now + 420;
    let (op, _reply) = {
        let mut sh = c.shadow();
        sh.upsert(k, 0, Some(max_exp), owner_of(&device()), now);
        sh.mark_seeded(&k);
        c.build_bulk_op(&mut sh, &c.inflight(), BulkOp::Shorten { key: k, max_exp }, now)
            .unwrap()
    };
    assert!(op.shortening && op.until == max_exp);
    let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 60);
    stored.device = device();
    stored.source_addr = ip.to_string();
    stored.target = k.dst.to_string();
    stored.addresses = vec![ip.to_string()];
    c.allows.upsert(stored).unwrap();
    assert!(c.replay_allows());
    let exp = c.live_exp(&k).unwrap();
    assert!(exp <= now + 90, "the replay lowers the allow");
    assert!(rx.try_recv().is_err(), "and sends nothing");
    let start = c.now_s();
    c.complete(op, &OpResult::Ok);
    let dump = [(SetId::P4, vec![(k, 420)])];
    let d = reconcile_diff(&c.shadow(), &dump, c.now_s(), start, &Default::default());
    assert_eq!(d.shortenings, [(k, exp)]);
}

/// Nor does the ack of an `ensure` queued before the key was removed: the entry made again since
/// (from a start-up dump, say) is compared even when it has the same expiry, as the removal's
/// `delete` reaches the kernel after that `ensure`.
#[tokio::test]
async fn an_ack_from_before_a_removal_leaves_the_entry_made_since_to_the_reconcile() {
    let (c, mut rx, _d) = super::confirm::manual();
    let k = pkey("192.168.1.50", "100.64.1.12");
    let now = c.now_s();
    let seed = |allow_exp| {
        let mut sh = c.shadow();
        sh.upsert(k, 0, Some(allow_exp), 1, now);
        sh.mark_seeded(&k);
    };
    seed(now + 60);
    c.set_allow(&[k], Some(300));
    let exp = c.live_exp(&k).unwrap();
    c.set_allow(&[k], None);
    seed(exp);
    let (ensure, delete) = (rx.try_recv().unwrap(), rx.try_recv().unwrap());
    assert!(ensure.until == exp && delete.kind == OpKind::Delete);
    let start = c.now_s();
    c.complete(ensure, &OpResult::Ok);
    c.complete(delete, &OpResult::Ok);
    let dump = [(SetId::P4, vec![])];
    let d = reconcile_diff(&c.shadow(), &dump, c.now_s(), start, &Default::default());
    assert_eq!(d.short, [k], "the kernel lacks it");
}

/// The map holds the previous owner's entry (180 s) while that owner's longer `ensure` is out, and
/// the new owner's answer comes before the neighbour event: it brings the entry to its own grant,
/// a longer one with a plain `ensure`, an equal one with none, and takes the flight over. With
/// the replies lost, a reconcile that starts within the second the key changed brings the kernel
/// back to the new owner's expiry, as it does after a shorter grant's shortening is lost.
#[tokio::test]
async fn a_takeover_of_an_existing_entry_lost_with_its_ensure_is_compared_by_a_reconcile_at_once() {
    // What goes out for the key behind the first `ensure`: whether each op is a shortening.
    let cases: [(u64, &[bool]); 3] = [(240, &[false]), (180, &[]), (165, &[true])];
    for (left, behind) in cases {
        let mut m = moved_from(Some(180), Some(left), true);
        {
            let inflight = m.c.inflight();
            let f = inflight.get(&m.k).unwrap();
            assert!(
                !f.revoked && f.generation == 1,
                "{left}: taken over before the event"
            );
            assert_eq!(f.dns_owner, Some(owner_of_mac(&B)));
        }
        let ops = m.ops.iter().skip(1).filter(|op| op.key == m.k);
        let sent: Vec<bool> = ops.map(|op| op.shortening).collect();
        assert_eq!(sent, behind, "{left}");
        let exp = m.c.live_exp(&m.k).unwrap();
        let start = m.changed();
        assert_eq!(m.diff(start, 720), Diff::default(), "{left}: in flight");
        m.lose();
        assert!(m.c.inflight().is_empty());
        let d = m.diff(start, 720);
        assert_eq!(d.shortenings, [(m.k, exp)], "{left}");
        assert_eq!((d.longer, d.unknown, d.missing), (1, 0, 0), "{left}: {d:?}");
        let left = u32::try_from(exp - m.c.now_s()).unwrap();
        assert_eq!(m.diff(start, left), Diff::default(), "within the tolerance");
    }
}

/// The same takeover with the replies delivered: the new owner's answer waits for the correction
/// that follows the first ack, and a longer grant made meanwhile is what that correction carries.
/// Neither the first ack nor an older dump takes the grant back.
#[tokio::test]
async fn a_takeover_of_an_existing_entry_waits_for_its_correction_and_keeps_a_later_grant() {
    for (left, later) in [(240, None), (180, None), (240, Some(1200)), (180, Some(1200))] {
        let mut m = moved_from(Some(180), Some(left), true);
        let start = m.changed();
        let waits = m.c.inflight().get(&m.k).unwrap().tx.subscribe();
        if later.is_some() {
            m.c.set_allow(&[m.k], later);
        }
        let exp = m.c.live_exp(&m.k).unwrap();
        assert!(later.is_none_or(|secs| exp >= start + secs));
        let mut ops = std::mem::take(&mut m.ops);
        ops.extend(std::iter::from_fn(|| m.rx.try_recv().ok()));
        for op in ops {
            m.c.complete(op, &OpResult::Ok);
        }
        let fix = m.rx.try_recv().unwrap();
        assert!(fix.key == m.k && fix.record.is_some() && fix.shortening);
        assert_eq!(fix.record.unwrap().sent_exp, exp, "{left} {later:?}");
        assert!(m.rx.try_recv().is_err(), "one correction");
        assert!(waits.borrow().is_none(), "the answer waits for it");
        assert!(!m.c.shadow().get(&m.k).unwrap().held(exp));
        assert_eq!(m.diff(start, 720), Diff::default(), "in flight");
        m.c.complete(fix, &OpResult::Ok);
        let res = waits.borrow().clone().expect("the correction's ack settles it");
        assert!(res.result == OpResult::Ok && res.generation == 1);
        assert!(m.c.shadow().get(&m.k).unwrap().held(exp));
        assert_eq!(m.c.live_exp(&m.k), Some(exp));
        assert!(m.c.inflight().is_empty());
        assert_eq!(m.diff(start, 720), Diff::default(), "changed since");
    }
}

/// A longer grant queued behind the takeover whose replies are lost: once acked it isn't judged by
/// a dump begun before, and lost as well it is what the reconcile sends.
#[tokio::test]
async fn a_grant_behind_a_lost_takeover_of_an_existing_entry_stands() {
    for (left, acked) in [(240, true), (180, true), (240, false), (180, false)] {
        let mut m = moved_from(Some(180), Some(left), true);
        let start = m.changed();
        m.c.set_allow(&[m.k], Some(1200));
        let grant = m.rx.try_recv().unwrap();
        assert!(grant.key == m.k && !grant.shortening);
        let exp = m.c.live_exp(&m.k).unwrap();
        m.lose();
        let res = if acked {
            OpResult::Ok
        } else {
            OpResult::Unreachable
        };
        m.c.complete(grant, &res);
        assert_eq!(m.c.live_exp(&m.k), Some(exp));
        assert_eq!(m.c.shadow().get(&m.k).unwrap().held(start + 1200), acked);
        let d = m.diff(start, 720);
        if acked {
            assert_eq!(d, Diff::default(), "{left}");
        } else {
            assert_eq!((d.short, d.shortenings), (vec![m.k], vec![]), "{left}");
        }
    }
}

/// Nothing was out for the key when the new owner's answer comes. A longer grant's `ensure`, lost,
/// leaves the key to be compared, even with a dump begun within the second it changed. Control:
/// an equal grant sends none, and the answer's own lost `ensure` leaves the key changed when it
/// was: the device asks again.
#[tokio::test]
async fn an_existing_entry_with_nothing_out_at_the_move_is_compared_if_its_grants_ensure_is_lost() {
    for (left, compared) in [(240, true), (180, false)] {
        let (c, mut rx, _d) = super::confirm::manual();
        let k = pkey("192.168.1.50", "100.64.1.13");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, MAC)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: MAC, ip });
        let now = c.now_s();
        unconfirmed(&c, k, now, 180);
        assert!(c.shadow().grant(B, k.set, k.dst, now + left));
        c.neighbours.replace(&[(ip, B)]);
        let answer = ensure_mac(&c, ip, B, k.dst, 30).now_or_never();
        assert!(answer.is_none(), "b's answer waits on its own `ensure`");
        c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
        let start = u64::from(c.shadow().get(&k).unwrap().changed);
        while let Ok(op) = rx.try_recv() {
            assert!(!op.shortening);
            c.complete(op, &OpResult::Unreachable);
        }
        assert!(c.inflight().is_empty());
        assert_eq!(c.live_exp(&k), Some(now + left));
        let dump = [(SetId::P4, vec![(k, 720)])];
        let d = reconcile_diff(&c.shadow(), &dump, c.now_s(), start, &Default::default());
        let expected = if compared { vec![(k, now + left)] } else { vec![] };
        assert_eq!(d.shortenings, expected, "{left}");
    }
}

/// An address moves from a to b, which is given an IP allow a had there, and is back with a before
/// the helper has answered. b's grant is taken back, and a's allow doesn't return with the address:
/// it ended there with the move, so nothing would end the entry when that allow is revoked.
#[tokio::test]
async fn a_grant_taken_back_gives_no_other_device_its_ended_allow() {
    for res in [OpResult::Ok, OpResult::Failed("permission".into())] {
        let (c, mut rx, _d) = super::confirm::manual();
        let k = pkey("192.168.1.50", "100.64.1.14");
        let ip = k.src.unwrap();
        let there = [ip];
        let text = |mac: &Mac| crate::neighbours::format_mac(mac);
        let (a, b) = (text(&MAC), text(&B));
        c.neighbours.replace(&[(ip, MAC)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: MAC, ip });
        let mut first = Box::pin(c.grant_allow(&a, &there, k.dst, 3600));
        assert!((&mut first).now_or_never().is_none());
        c.complete(rx.try_recv().unwrap(), &OpResult::Ok);
        first.await.unwrap();

        c.neighbours.replace(&[(ip, B)]);
        let mut second = Box::pin(c.grant_allow(&b, &there, k.dst, 1200));
        assert!((&mut second).now_or_never().is_none());
        c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
        c.revoke_allow(&a, &[k]);
        c.neighbours.replace(&[(ip, MAC)]);
        let mut last = None;
        let mut take = |rx: &mut mpsc::Receiver<Op>, res: &OpResult| {
            while let Ok(op) = rx.try_recv() {
                last = Some(op.kind);
                c.complete(op, res);
            }
        };
        take(&mut rx, &res);
        assert_eq!(second.await.is_err(), res != OpResult::Ok);
        c.neighbour_event(NeighbourEvent::Gained { mac: MAC, ip });
        take(&mut rx, &OpResult::Ok);
        assert_eq!(c.live_exp(&k), None, "{res:?}");
        assert_eq!(last, Some(OpKind::Delete), "{res:?}");
    }
}
