//! Cleanup that doesn't reach the kernel: a `delete` or shortening `ensure` the helper fails, or
//! the full fast queue refuses, leaves the kernel holding an entry for longer than the shadow
//! map says. A reconcile follows once the queue drains, without waiting for the periodic one,
//! and repeats no more often than `drop_reconcile_every` while the failure persists.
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
        let asked = c.dropped.load(Relaxed) || c.cleanup_failed.load(Relaxed);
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
    c.cleanup_failed.store(false, Relaxed);
    c.complete(fix, &failed);
    assert!(
        c.cleanup_failed.load(Relaxed),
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

/// A forced re-send after an address move brings the key back to its new owner's expiry, which
/// can match what the map held while the kernel holds the previous owner's longer one (its
/// answer's `ensure` was out). Such a re-send is cleanup: when the helper fails it, and the one
/// the previous owner's stale ack queues, a reconcile follows and compares the key even within
/// the second the map changed it.
#[tokio::test]
async fn a_forced_re_send_after_an_address_move_that_fails_is_compared_by_a_reconcile_at_once() {
    let (c, mut rx, _d) = super::confirm::manual();
    c.view.store(Arc::new(View {
        ack_wait_ms: 3000,
        modes: [("br0".to_string(), FwMode::Enforce)].into_iter().collect(),
        ..View::default()
    }));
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
    assert!(again.key == k && again.record.is_none() && again.shortening);
    drop(answer);
    let failed = OpResult::Failed("permission".into());
    c.complete(resend, &failed);
    c.complete(again, &failed);
    assert!(
        c.cleanup_failed.load(Relaxed),
        "a reconcile is due once the queue drains"
    );
    let sh = c.shadow();
    let kernel = [(SetId::P4, vec![(k, 720)])];
    let d = reconcile_diff(&sh, &kernel, c.now_s(), start, &Default::default());
    let shortened: Vec<FwKey> = d.shortenings.iter().map(|(k, _)| *k).collect();
    assert_eq!(shortened, [k]);
}
