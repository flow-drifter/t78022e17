//! `confirm_before_answer` (#133) at the ensure point: an answer on a path the rules decide
//! leaves only once every entry it needs is acked for as long as the client holds the answer.
//! Each test that leaves the helper running ends with [`quiet`]: no flight, tag or reservation
//! is left behind.
//!
//! Nothing here depends on how long a step takes. An answer "waits" while the fake helper holds
//! an ack ([`FakeState::pause_ensure`]) or the test holds the op itself ([`manual`]); it "doesn't
//! wait" when its future is ready the first time it is polled; a reconcile has "run" by the
//! client's own count ([`reconciled`]).

use super::*;

use crate::dns::interfaces::Table;
use futures_util::FutureExt as _;
use picket_api::helper::LocalDst;

const T: Duration = Duration::from_secs(5);

fn strict() -> ProfileFirewall {
    ProfileFirewall {
        confirm_before_answer: true,
        ..ProfileFirewall::default()
    }
}

fn plain() -> ProfileFirewall {
    ProfileFirewall::default()
}

/// What an answer got: (`added`, `late`, `refusal`).
fn got(o: &FwOutcome) -> (u32, bool, Option<FwRefusal>) {
    (o.added, o.late, o.refusal)
}

async fn up(c: &FwClient) {
    assert!(
        until(T, || c.fast_up.load(Relaxed)).await,
        "the fast connection is up"
    );
}

/// Every reconcile asked for so far has run, and none runs until the next is asked for. Two are
/// asked for at startup: after seeding, and once the clock counts as synchronised.
async fn reconciled(c: &FwClient) {
    assert!(
        until(T, || c.reconcile_asked.load(Relaxed) >= 2 && !c.reconcile_due()).await,
        "reconciles asked for: {}, served: {}",
        c.reconcile_asked.load(Relaxed),
        c.reconcile_served.load(Relaxed)
    );
}

/// `cfg` live on a seeded client with the fast connection up and no reconcile due: the fake's
/// dump doesn't list what a test adds, so a pass that began in the middle of a test would find
/// the test's entry missing.
async fn started_with(c: &FwClient, cfg: &EdgeConfig) {
    c.prepare(cfg).await.unwrap();
    c.config_active(cfg);
    assert!(until(T, || c.seeded.load(Relaxed)).await, "seeded");
    up(c).await;
    reconciled(c).await;
}

async fn started(c: &FwClient) {
    started_with(c, &cfg(1000)).await;
}

/// Nothing is left behind: no flight, no entry with an `ensure` out, no reservation.
async fn quiet(c: &FwClient) {
    let state = || {
        let flights = c.inflight().len();
        let sh = c.shadow();
        (flights, sh.tagged(), sh.pending_total())
    };
    assert!(
        until(T, || state() == (0, 0, 0)).await,
        "(flights, tagged entries, reservations) left: {:?}",
        state()
    );
}

/// An answer for `dst` from `client`, a device known by its address alone.
async fn ensure_from(c: &FwClient, client: &str, fw: &ProfileFirewall, dst: &str, ttl: u32) -> FwOutcome {
    let client: IpAddr = client.parse().unwrap();
    let dev = DeviceKey::Addr(client);
    let addrs = [FwAddr {
        ip: dst.parse().unwrap(),
        client_ttl: ttl,
    }];
    c.ensure(&FwRequest {
        client,
        device: &dev,
        profile: "p",
        firewall: fw,
        addrs: &addrs,
    })
    .await
}

fn spawn_ensure(
    c: &Arc<FwClient>,
    fw: ProfileFirewall,
    dst: &'static str,
    ttl: u32,
) -> tokio::task::JoinHandle<FwOutcome> {
    let c = Arc::clone(c);
    tokio::spawn(async move { ensure(&c, &fw, dst, ttl).await })
}

/// A client without its tasks: the test takes the ops from the fast queue and completes them.
fn manual() -> (Arc<FwClient>, mpsc::Receiver<Op>, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
    let c = FwClient::new(
        FwTuning::default(),
        Neighbours::new(),
        Interfaces::new(),
        Conditions::new(logs.clone()),
        logs.clone(),
        Clock::fixed(true),
        AllowsStore::load(&d.path().join("allows.json"), logs),
    );
    c.set_needed(true);
    c.view.store(Arc::new(View::of(&cfg(3000))));
    c.fast_up.store(true, Relaxed);
    let rx = c.fast_rx.lock().unwrap().take().unwrap();
    (c, rx, d)
}

/// Fills the fast queue (nothing takes from it).
fn fill_queue(c: &FwClient) {
    let mut i = 0;
    while c
        .fast_tx
        .try_send(FwClient::op(
            OpKind::Delete,
            FwKey {
                set: SetId::P4,
                src: Some("10.255.0.1".parse().unwrap()),
                dst: ip4(0x0d00_0000 + i),
            },
            1,
            None,
        ))
        .is_ok()
    {
        i += 1;
    }
}

// ---------------------------------------------------------------------------------------------
// The acceptance list: timely success, a confirmed entry reused, the deadline, a late ack and the
// retry, the helper's refusal, capacity, the helper away, several addresses.

#[tokio::test]
async fn a_confirmed_answer_leaves_once_acked_and_a_held_entry_needs_nothing() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let o = ensure(&c, &strict(), "1.1.1.1", 300).await;
    assert_eq!(got(&o), (1, false, None));
    assert!(
        c.shadow()
            .get(&pkey("192.168.1.10", "1.1.1.1"))
            .unwrap()
            .held(c.now_s() + 300)
    );
    // The entry is held for as long as the client holds the next answer: nothing is asked.
    let before = f.ensures.load(Relaxed);
    for ttl in [300, 60, 400] {
        let o = ensure(&c, &strict(), "1.1.1.1", ttl).await;
        assert_eq!(got(&o), (0, false, None), "ttl {ttl}");
    }
    assert_eq!(f.ensures.load(Relaxed), before, "no ensure for a held key");
    quiet(&c).await;
}

#[tokio::test]
async fn a_late_ack_refuses_the_confirmed_answer_and_a_retry_uses_the_entry() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started_with(&c, &cfg(50)).await;
    // The helper holds its ack for longer than the edge waits (`ack_wait_ms` is 50 here).
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    let k = pkey("192.168.1.10", "2.2.2.2");
    let o = ensure(&c, &strict(), "2.2.2.2", 300).await;
    assert_eq!(got(&o), (0, false, Some(FwRefusal::AckTimeout)));
    assert!(
        c.live_exp(&k).is_none(),
        "refused at the deadline, before the ack"
    );
    // Any other answer leaves at the same deadline, counted late.
    let o = ensure(&c, &plain(), "2.2.2.3", 300).await;
    assert_eq!(got(&o), (0, true, None));
    // The write completes after the SERVFAIL and is recorded as for any answer: nothing is
    // taken back, and the retry finds the entry.
    assert!(until(T, || ops_on(&f, &k).len() == 1).await);
    pause.notify_one();
    assert!(until(T, || c.live_exp(&k).is_some()).await);
    quiet(&c).await;
    let before = f.ensures.load(Relaxed);
    let o = ensure(&c, &strict(), "2.2.2.2", 300).await;
    assert_eq!(got(&o), (0, false, None));
    assert_eq!(
        f.ensures.load(Relaxed),
        before,
        "the retry needs nothing from the helper"
    );
}

#[tokio::test]
async fn an_entry_the_helper_refuses_or_the_set_cant_take_refuses_the_confirmed_answer() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    // The helper refuses the entry for a reason of its own: the record carries its word.
    f.st().fail_dst = vec![("5.5.5.5".parse().unwrap(), "no_set".into())];
    let o = ensure(&c, &strict(), "5.5.5.5", 300).await;
    assert_eq!(got(&o), (0, false, Some(FwRefusal::HelperError)));
    assert_eq!(o.helper.as_deref(), Some("no_set"));
    let o = ensure(&c, &plain(), "5.5.5.5", 300).await;
    assert_eq!(got(&o), (0, false, None), "other answers leave as before");
    assert_eq!(o.helper, None);
    // The helper says the set is full: refused whatever `on_full` says (`reply_anyway` here).
    assert_eq!(strict().on_full, OnFull::ReplyAnyway);
    let o = ensure(&c, &strict(), "9.9.9.9", 300).await;
    assert_eq!(got(&o), (0, false, Some(FwRefusal::SetFull)));
    let o = ensure(&c, &plain(), "9.9.9.9", 300).await;
    assert_eq!(got(&o), (0, false, None));
    // The client's share is used up: the entry isn't admitted, and nothing is sent.
    {
        let now = c.now_s();
        let owner = DeviceKey::Addr("192.168.1.10".parse().unwrap()).with_text(owner_of);
        let mut sh = c.shadow();
        for i in 0..SHARE {
            let other = FwKey {
                set: SetId::P4,
                src: Some("192.168.1.10".parse().unwrap()),
                dst: ip4(0x0a00_0000 + i),
            };
            sh.upsert_dns(other, now + 600, owner, None, now);
        }
    }
    let before = f.ensures.load(Relaxed);
    let o = ensure(&c, &strict(), "6.6.6.6", 300).await;
    assert_eq!(got(&o), (0, false, Some(FwRefusal::SetFull)));
    let o = ensure(&c, &plain(), "6.6.6.6", 300).await;
    assert_eq!(got(&o), (0, false, None));
    assert_eq!(f.ensures.load(Relaxed), before);
    quiet(&c).await;
}

#[tokio::test]
async fn with_the_helper_away_a_confirmed_answer_is_refused_without_waiting() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    f.stop();
    // The first op finds the connection closed.
    let o = ensure(&c, &strict(), "3.3.3.3", 300).await;
    assert_eq!(got(&o), (0, false, Some(FwRefusal::HelperUnreachable)));
    assert!(until(T, || !c.fast_up.load(Relaxed)).await);
    // From then on nothing is waited for: the answer is there the first time it is asked for.
    let o = ensure(&c, &strict(), "3.3.3.4", 300)
        .now_or_never()
        .expect("refused without waiting");
    assert_eq!(got(&o), (0, false, Some(FwRefusal::HelperUnreachable)));
    // Any other answer leaves, late.
    let o = ensure(&c, &plain(), "3.3.3.5", 300).await;
    assert_eq!(got(&o), (0, true, None));
    // The helper is back: the retry is confirmed.
    f.restart();
    up(&c).await;
    let o = ensure(&c, &strict(), "3.3.3.4", 300).await;
    assert_eq!((o.late, o.refusal), (false, None));
    // (The reconcile after the reconnect may re-send the key first.)
    assert!(
        until(T, || {
            let now = c.now_s();
            c.shadow()
                .get(&pkey("192.168.1.10", "3.3.3.4"))
                .is_some_and(|e| e.held(now + 290))
        })
        .await
    );
    quiet(&c).await;
}

#[tokio::test]
async fn one_address_of_several_that_isnt_confirmed_refuses_the_answer() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    f.st().fail_dst = vec![("5.5.5.6".parse().unwrap(), "busy".into())];
    let client: IpAddr = "192.168.1.10".parse().unwrap();
    let dev = DeviceKey::Addr(client);
    let addrs = ["7.7.7.1", "5.5.5.6", "7.7.7.2"].map(|ip| FwAddr {
        ip: ip.parse().unwrap(),
        client_ttl: 300,
    });
    let ask = |fw: ProfileFirewall| {
        let (c, dev) = (Arc::clone(&c), dev.clone());
        async move {
            c.ensure(&FwRequest {
                client,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &addrs,
            })
            .await
        }
    };
    let o = ask(strict()).await;
    assert_eq!(got(&o), (2, false, Some(FwRefusal::HelperError)));
    // The entries that were acked stay: nothing is rolled back, and they serve the retry.
    for dst in ["7.7.7.1", "7.7.7.2"] {
        assert!(c.live_exp(&pkey("192.168.1.10", dst)).is_some(), "{dst}");
    }
    assert!(c.live_exp(&pkey("192.168.1.10", "5.5.5.6")).is_none());
    let o = ask(plain()).await;
    assert_eq!(
        got(&o),
        (0, false, None),
        "another answer leaves with what it got"
    );
    f.st().fail_dst.clear();
    let before = f.entries.load(Relaxed);
    let o = ask(strict()).await;
    assert_eq!(got(&o), (1, false, None));
    assert_eq!(
        f.entries.load(Relaxed),
        before + 1,
        "only the missing entry is sent"
    );
    quiet(&c).await;
}

// ---------------------------------------------------------------------------------------------
// Extensions and the tag of the last `ensure` queued for a key.

#[tokio::test]
async fn an_extension_is_awaited_and_a_refused_one_keeps_the_old_expiry() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let k = pkey("192.168.1.10", "4.4.4.4");
    assert_eq!(got(&ensure(&c, &strict(), "4.4.4.4", 60).await), (1, false, None));
    let old = c.live_exp(&k).unwrap();
    // The client holds the next answer longer than the kernel holds the entry: the extension
    // is sent and awaited, and goes into the map only with its ack.
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    let ans = spawn_ensure(&c, strict(), "4.4.4.4", 600);
    // The helper has the extension and holds its ack.
    assert!(until(T, || ops_on(&f, &k).len() == 2).await);
    assert!(!ans.is_finished(), "the answer waits for the extension's ack");
    assert_eq!(c.live_exp(&k), Some(old), "nothing is recorded before the ack");
    pause.notify_one();
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    let held = c.live_exp(&k).unwrap();
    assert!(held >= old + 500, "{old} -> {held}");
    quiet(&c).await;
    // A refused extension refuses the answer and leaves the expiry the kernel has.
    f.st().fail_dst = vec![(k.dst, "busy".into())];
    let o = ensure(&c, &strict(), "4.4.4.4", 3000).await;
    assert_eq!(got(&o), (0, false, Some(FwRefusal::HelperError)));
    assert_eq!(c.shadow().get(&k).map(|e| e.exp()), Some(held));
    // The key counts as absent until an `ensure` for it is acked, as after any failure.
    f.st().fail_dst.clear();
    assert_eq!(got(&ensure(&c, &strict(), "4.4.4.4", 60).await), (1, false, None));
    quiet(&c).await;
}

#[tokio::test]
async fn an_extension_another_answer_sent_isnt_trusted_before_its_ack() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let k = pkey("192.168.1.10", "4.4.4.5");
    assert_eq!(got(&ensure(&c, &plain(), "4.4.4.5", 60).await), (1, false, None));
    quiet(&c).await;
    // An ordinary answer extends fire-and-forget: the map has the new expiry at once, the
    // kernel only once the helper gets to it.
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    assert_eq!(got(&ensure(&c, &plain(), "4.4.4.5", 600).await), (0, false, None));
    assert!(c.live_exp(&k).unwrap() >= c.now_s() + 700);
    assert!(until(T, || ops_on(&f, &k).len() == 2).await);
    // An answer that must be confirmed doesn't take the map's word: it sends its own `ensure`
    // (queued behind the extension) and waits for that ack.
    let ans = spawn_ensure(&c, strict(), "4.4.4.5", 300);
    assert!(until(T, || c.inflight().contains_key(&k)).await);
    assert_eq!(ops_on(&f, &k).len(), 2, "its `ensure` waits behind the held one");
    assert!(!ans.is_finished());
    pause.notify_one();
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    assert_eq!(ops_on(&f, &k).len(), 3);
    quiet(&c).await;
}

#[tokio::test]
async fn an_older_ack_doesnt_vouch_for_an_extension_the_full_queue_refused() {
    let (c, mut rx, _d) = manual();
    let k = pkey("192.168.1.10", "4.4.4.6");
    {
        let now = c.now_s();
        let owner = DeviceKey::Addr(k.src.unwrap()).with_text(owner_of);
        c.shadow().upsert_dns(k, now + 100, owner, None, now);
    }
    // 1. A refresh is queued.
    assert_eq!(got(&ensure(&c, &plain(), "4.4.4.6", 60).await), (0, false, None));
    let op1 = rx.recv().await.unwrap();
    assert!(op1.kind == OpKind::Ensure && op1.record.is_none() && op1.tag != 0);
    let first = op1.tag;
    // 2. A longer one is in the map already when the full queue refuses it.
    fill_queue(&c);
    assert_eq!(got(&ensure(&c, &plain(), "4.4.4.6", 600).await), (0, false, None));
    assert!(
        c.dropped.load(Relaxed),
        "a reconcile is due once the queue drains"
    );
    assert!(c.shadow().get(&k).unwrap().unconfirmed);
    // More are refused than there are tags: none takes one, so none can come round to the
    // tag of the op that is out.
    for _ in 0..70_000 {
        let mut q = Outbox::new(&c);
        let mut sh = c.shadow();
        let now = c.now_s();
        q.ensure(&mut sh, k, now + 700, now);
    }
    assert_eq!(c.shadow().get(&k).unwrap().ext, shadow::REFUSED);
    // 3. The older op's ack confirms the key, as any ack does, but not what the map says.
    c.complete(op1, &OpResult::Ok);
    let e = *c.shadow().get(&k).unwrap();
    assert!(!e.unconfirmed && e.exp() >= c.now_s() + 700);
    assert!(!e.held(c.now_s() + 300), "the kernel got only the older expiry");
    while rx.try_recv().is_ok() {}
    // An answer that must be confirmed sends its own `ensure` and waits for it.
    let ans = spawn_ensure(&c, strict(), "4.4.4.6", 300);
    let op3 = rx.recv().await.unwrap();
    assert!(op3.kind == OpKind::Ensure && op3.record.is_some());
    assert_eq!(op3.tag, first + 1, "the refused ops used no tags");
    assert!(!ans.is_finished());
    c.complete(op3, &OpResult::Ok);
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    assert!(c.shadow().get(&k).unwrap().held(c.now_s() + 300));
    quiet(&c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_the_full_queue_refused_are_reconciled_once_it_drains() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let k = pkey("192.168.1.10", "4.4.4.7");
    assert_eq!(got(&ensure(&c, &plain(), "4.4.4.7", 60).await), (1, false, None));
    saturate(&c, &f).await;
    let dumps = f.st().dumps;
    // The extension is in the map; the kernel never gets it.
    assert_eq!(got(&ensure(&c, &plain(), "4.4.4.7", 600).await), (0, false, None));
    assert!(c.shadow().get(&k).unwrap().unconfirmed);
    assert_eq!(ops_on(&f, &k).len(), 1);
    // The queue drains: a reconcile compares the two (the fake's dump is empty) and re-sends.
    f.st().delay = Duration::ZERO;
    assert!(
        until(Duration::from_secs(20), || f.st().dumps >= dumps + 4).await,
        "a reconcile follows the refused op"
    );
    assert!(
        until(T, || {
            let now = c.now_s();
            c.shadow().get(&k).is_some_and(|e| e.held(now + 600))
        })
        .await
    );
    assert!(ops_on(&f, &k).last().is_some_and(|(e, t)| *e && *t >= 700));
}

#[tokio::test]
async fn ops_the_queue_refused_are_failed_even_when_their_caller_panics() {
    let (c, _rx, _d) = manual();
    fill_queue(&c);
    let k = pkey("192.168.1.10", "4.4.4.8");
    let (tx, wrx) = watch::channel(None);
    let now = c.now_s();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut q = Outbox::new(&c);
        let mut sh = c.shadow();
        let mut inf = c.inflight();
        inf.insert(
            k,
            Flight {
                tx,
                want: now + 420,
                dns_owner: None,
                revoked: false,
                correct: false,
                owner: 1,
                reserved: true,
                generation: 0,
                seen: None,
                undercut: false,
            },
        );
        sh.reserve(1, k.set);
        let mut op = FwClient::op(OpKind::Ensure, k, 420, None);
        op.record = Some(Record {
            dns_exp: now + 420,
            dns_owner: None,
            owner: 1,
            sent_exp: now + 420,
            reserved: true,
        });
        q.push(&mut sh, op);
        panic!("between the push and the end of the scope");
    }));
    assert!(r.is_err());
    // The flight ended and its reservation went: later answers aren't left waiting on it.
    assert!(c.inflight().is_empty());
    assert_eq!(c.shadow().pending_total(), 0);
    assert!(matches!(
        wrx.borrow().as_ref().map(|r| &r.result),
        Some(OpResult::Unreachable)
    ));
    assert!(c.dropped.load(Relaxed));
}

// ---------------------------------------------------------------------------------------------
// Flights.

#[tokio::test]
async fn a_joiner_that_needs_a_longer_expiry_waits_for_an_ensure_that_carries_it() {
    let (c, mut rx, _d) = manual();
    let k = pkey("192.168.1.10", "4.4.4.9");
    // An ordinary answer's `ensure` is out, for a short TTL.
    let a = spawn_ensure(&c, plain(), "4.4.4.9", 60);
    let op1 = rx.recv().await.unwrap();
    assert!(op1.record.is_some() && op1.timeout_s <= 181);
    // An answer the client holds for longer joins the flight.
    let b = spawn_ensure(&c, strict(), "4.4.4.9", 600);
    assert!(
        until(T, || c
            .inflight()
            .get(&k)
            .is_some_and(|f| f.tx.receiver_count() >= 2))
        .await
    );
    c.complete(op1, &OpResult::Ok);
    assert_eq!(got(&a.await.unwrap()), (1, false, None));
    // The flight's ack carried less than the joiner needs. The extension that follows it is
    // fire-and-forget; the joiner looks at the key again and sends an `ensure` of its own.
    let op2 = rx.recv().await.unwrap();
    assert!(op2.kind == OpKind::Ensure && op2.record.is_none());
    let op3 = rx.recv().await.unwrap();
    assert!(op3.kind == OpKind::Ensure && op3.record.is_some() && op3.timeout_s >= 719);
    assert!(!b.is_finished());
    c.complete(op2, &OpResult::Ok);
    // The extension's ack settles no flight: the joiner's own is still out, with it waiting.
    assert!(c.inflight().get(&k).is_some_and(|f| f.tx.receiver_count() == 1));
    assert!(!c.shadow().get(&k).unwrap().held(c.now_s() + 601));
    assert!(!b.is_finished(), "it waits for its own ensure, the last queued");
    c.complete(op3, &OpResult::Ok);
    assert_eq!(got(&b.await.unwrap()), (1, false, None));
    assert!(c.shadow().get(&k).unwrap().held(c.now_s() + 600));
    quiet(&c).await;
}

#[tokio::test]
async fn an_ordinary_answer_joins_a_confirming_flight_and_is_never_refused_for_it() {
    let (c, mut rx, _d) = manual();
    let k = pkey("192.168.1.10", "4.4.5.0");
    let a = spawn_ensure(&c, strict(), "4.4.5.0", 300);
    let op1 = rx.recv().await.unwrap();
    let b = spawn_ensure(&c, plain(), "4.4.5.0", 300);
    assert!(
        until(T, || c
            .inflight()
            .get(&k)
            .is_some_and(|f| f.tx.receiver_count() >= 2))
        .await
    );
    c.complete(op1, &OpResult::Failed("busy".into()));
    assert_eq!(got(&a.await.unwrap()), (0, false, Some(FwRefusal::HelperError)));
    assert_eq!(got(&b.await.unwrap()), (0, false, None));
    quiet(&c).await;
}

#[tokio::test]
async fn a_cancelled_confirmed_answer_leaves_nothing_behind() {
    let f = fake(Duration::from_millis(200));
    let c = client(&f.path);
    started(&c).await;
    let k = pkey("192.168.1.10", "4.4.5.1");
    let ans = spawn_ensure(&c, strict(), "4.4.5.1", 300);
    assert!(until(T, || c.inflight().contains_key(&k)).await);
    ans.abort();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort test process/task teardown"
    )]
    let _ = ans.await;
    assert!(until(T, || c.live_exp(&k).is_some()).await);
    quiet(&c).await;
    let before = f.ensures.load(Relaxed);
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.1", 300).await),
        (0, false, None)
    );
    assert_eq!(f.ensures.load(Relaxed), before);
}

#[tokio::test]
async fn an_address_that_moves_mid_wait_refuses_the_confirmed_answer() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
    let k = pkey("192.168.1.50", "100.100.100.101");
    let ip = k.src.unwrap();
    c.neighbours.replace(&[(ip, a)]);
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    let device = DeviceKey::Mac(a);
    let fw = strict();
    let addrs = [FwAddr {
        ip: k.dst,
        client_ttl: 300,
    }];
    let req = FwRequest {
        client: ip,
        device: &device,
        profile: "p",
        firewall: &fw,
        addrs: &addrs,
    };
    let (out, ()) = tokio::join!(c.ensure(&req), async {
        assert!(until(T, || !ops_on(&f, &k).is_empty()).await);
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        pause.notify_one();
    });
    assert_eq!(got(&out), (0, false, Some(FwRefusal::AddressChanged)));
    assert!(c.live_exp(&k).is_none(), "the old device's entry isn't recorded");
    quiet(&c).await;
}

// ---------------------------------------------------------------------------------------------
// Repairs: a recreated set, a key the reconcile finds missing.

#[tokio::test]
async fn a_recreated_set_makes_confirmed_answers_wait_for_an_ensure() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let k = pkey("192.168.1.10", "4.4.5.2");
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.2", 300).await),
        (1, false, None)
    );
    quiet(&c).await;
    // The helper holds the re-send that follows.
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    f.event(
        kind::RULES_REPAIRED,
        serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
    );
    assert!(until(T, || c.shadow().get(&k).is_some_and(|e| e.unconfirmed)).await);
    let ans = spawn_ensure(&c, strict(), "4.4.5.2", 300);
    assert!(until(T, || c.inflight().contains_key(&k)).await);
    assert!(!ans.is_finished());
    pause.notify_one();
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    quiet(&c).await;
}

#[tokio::test]
async fn a_key_the_reconcile_finds_missing_is_unconfirmed_until_its_resend_is_acked() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let k = pkey("192.168.1.10", "4.4.5.3");
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.3", 300).await),
        (1, false, None)
    );
    quiet(&c).await;
    c.shadow().map.get_mut(&k).unwrap().changed = 0;
    // The kernel lost the key (the fake's dump is empty). The helper holds the re-send.
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    c.reconcile_soon();
    assert!(
        until(T, || c.shadow().get(&k).is_some_and(|e| e.unconfirmed)).await,
        "the missing key is unconfirmed, not just re-sent"
    );
    let ans = spawn_ensure(&c, strict(), "4.4.5.3", 300);
    assert!(until(T, || c.inflight().contains_key(&k)).await);
    assert!(!ans.is_finished());
    pause.notify_one();
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    quiet(&c).await;
}

// ---------------------------------------------------------------------------------------------
// Temporary IP allows.

#[tokio::test]
async fn a_temporary_allow_covers_a_confirmed_answer_until_it_is_revoked() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    started(&c).await;
    let src: IpAddr = "192.168.1.10".parse().unwrap();
    let (k, k2) = (pkey("192.168.1.10", "4.4.5.4"), pkey("192.168.1.10", "4.4.5.5"));
    for key in [k, k2] {
        let keys = c
            .grant_allow("192.168.1.10", &[src], key.dst, 3600)
            .await
            .unwrap();
        assert_eq!(keys, vec![key]);
    }
    quiet(&c).await;
    // The allow's entry is acked for longer than the client holds the answer.
    let before = f.ensures.load(Relaxed);
    let from = c.now_s();
    let o = ensure(&c, &strict(), "4.4.5.4", 300).await;
    let to = c.now_s();
    assert_eq!(got(&o), (0, false, None));
    assert_eq!(f.ensures.load(Relaxed), before);
    // The allow is revoked. A key no answer used goes; the other keeps its DNS expiry: the
    // answer's TTL, the grace (120 s) and a confirming profile's second from when it was asked
    // for.
    c.set_allow(&[k, k2], None);
    assert!(c.live_exp(&k2).is_none());
    let exp = c.live_exp(&k).unwrap();
    assert!(
        (from + 421..=to + 421).contains(&exp),
        "{exp}, asked for in {from}..={to}"
    );
    quiet(&c).await;
    let before = f.ensures.load(Relaxed);
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.4", 300).await),
        (0, false, None)
    );
    assert_eq!(f.ensures.load(Relaxed), before, "held by the DNS expiry");
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.5", 300).await),
        (1, false, None)
    );
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.4", 3000).await),
        (1, false, None)
    );
    quiet(&c).await;
}

// ---------------------------------------------------------------------------------------------
// Startup.

#[tokio::test]
async fn before_seeding_confirmed_answers_work_once_the_fast_connection_is_up() {
    let f = fake(Duration::ZERO);
    let hold = Arc::new(Notify::new());
    f.st().pause_dump = Some(Arc::clone(&hold));
    // The kernel holds the key from before the restart, with 30 seconds left, and another.
    let (k, other) = (pkey("192.168.1.10", "4.4.5.6"), pkey("192.168.1.10", "4.4.5.9"));
    f.st()
        .dump
        .insert(sets::PICKET4.into(), vec![k.entry(30), other.entry(30)]);
    let c = client(&f.path);
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    up(&c).await;
    assert!(!c.seeded.load(Relaxed), "the dump is still out");
    assert_eq!(
        got(&ensure(&c, &strict(), "4.4.5.6", 300).await),
        (1, false, None)
    );
    assert!(!c.seeded.load(Relaxed));
    let confirmed = c.live_exp(&k).unwrap();
    // The dump arrives with the older state: it seeds the key the map lacks, and leaves the
    // one an answer was confirmed for since as it is, also when the client's MAC was learned
    // in between (seeding would take the dump's expiry for a key it has another owner for).
    c.neighbours.replace(&[(k.src.unwrap(), [0x02, 0, 0, 0, 0, 9])]);
    f.st().pause_dump = None;
    hold.notify_waiters();
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    reconciled(&c).await;
    assert!(c.live_exp(&other).is_some());
    assert_eq!(c.live_exp(&k), Some(confirmed));
    assert!(
        ops_on(&f, &k).iter().all(|(ensure, t)| *ensure && *t >= 400),
        "never cut back to the dump's: {:?}",
        ops_on(&f, &k)
    );
    quiet(&c).await;
    assert!(c.shadow().get(&k).unwrap().held(c.now_s() + 301));
}

/// A key the edge takes out of the map while the seed's dumps are out (an allow revoked, a grant
/// undone: changes can run before the seed) stays out, though the dumps, taken before, list it
/// (#134): the seed doesn't put it back, and the reconcile after seeding deletes it from the
/// kernel.
#[tokio::test]
async fn a_key_removed_while_the_dumps_are_out_stays_out() {
    let f = fake(Duration::ZERO);
    let hold = Arc::new(Notify::new());
    f.st().pause_dump = Some(Arc::clone(&hold));
    let k = pkey("192.168.1.10", "4.4.5.6");
    // The dumps list the key: the kernel's state before the revoke.
    f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(600)]);
    let c = client(&f.path);
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    up(&c).await;
    let (m, x) = ([0x02, 0, 0, 0, 0, 1], k.src.unwrap());
    c.neighbours.replace(&[(x, m)]);
    let m_text = crate::neighbours::format_mac(&m);
    assert!(until(T, || f.st().dumps_held > 0).await, "the dump is out");
    let keys = c.grant_allow(&m_text, &[x], k.dst, 600).await.unwrap();
    assert_eq!(keys, [k]);
    c.release_allow(&m_text, &keys);
    assert!(c.live_exp(&k).is_none());
    assert!(!c.seeded.load(Relaxed), "the dump is still out");
    f.st().pause_dump = None;
    hold.notify_waiters();
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    reconciled(&c).await;
    assert!(
        c.live_exp(&k).is_none(),
        "the seed put it back: {:?}",
        c.shadow().get(&k)
    );
    assert!(
        ops_on(&f, &k).last().is_some_and(|(ensure, _)| !ensure),
        "{:?}",
        ops_on(&f, &k)
    );
    quiet(&c).await;
}

/// A revoke of a key the map never held (its kernel entry is from before the restart), released
/// or revoked, keeps the seed from taking the entry in (#134), through a seed that fails (the
/// helper went away while its dump was out) to the one retried on the next connection: the
/// reconcile after it deletes the entry. A re-time (no revoke) keeps nothing out, and the
/// kernel's other entries are taken in.
#[tokio::test]
async fn a_revoked_key_the_map_never_held_stays_out_of_a_retried_seed() {
    let f = fake(Duration::ZERO);
    let hold = Arc::new(Notify::new());
    f.st().pause_dump = Some(Arc::clone(&hold));
    let (k, k2, other) = (
        pkey("192.168.1.10", "4.4.5.6"),
        pkey("192.168.1.10", "4.4.5.7"),
        pkey("192.168.1.10", "4.4.5.9"),
    );
    f.st().dump.insert(
        sets::PICKET4.into(),
        vec![k.entry(600), k2.entry(600), other.entry(600)],
    );
    let c = client(&f.path);
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    assert!(until(T, || f.st().dumps_held > 0).await, "the dump is out");
    c.release_allow("192.168.1.10", &[k]);
    c.revoke_allow("192.168.1.10", &[k2]);
    c.retime_allow("192.168.1.10", &[other], 60);
    assert!(c.shadow().get(&k).is_none());
    // The helper goes away with the dump out: that seed fails.
    let held = f.st().dumps_held;
    f.stop();
    f.restart();
    assert!(until(T, || f.st().dumps_held > held).await, "a seed is retried");
    assert!(!c.seeded.load(Relaxed));
    f.st().pause_dump = None;
    hold.notify_waiters();
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    reconciled(&c).await;
    for k in [k, k2] {
        assert!(
            c.live_exp(&k).is_none(),
            "the seed took it in: {:?}",
            c.shadow().get(&k)
        );
        assert!(
            until(T, || ops_on(&f, &k).last().is_some_and(|(ensure, _)| !ensure)).await,
            "{:?}",
            ops_on(&f, &k)
        );
    }
    assert!(c.live_exp(&other).is_some());
    quiet(&c).await;
}

/// Past the bound of revocations kept for the seed in one set ([`shadow::MAX_UNSEEDED_REVOCATIONS`]),
/// the seed takes in none of that set's kernel entries the map lacks (#134: none of them can be
/// told from a revoked one); another set's are taken in, and an entry the map holds live (a grant
/// made while the dump was out) stays as the map has it.
#[tokio::test]
async fn past_the_bound_a_sets_seed_takes_in_only_what_the_map_holds() {
    let f = fake(Duration::ZERO);
    let hold = Arc::new(Notify::new());
    f.st().pause_dump = Some(Arc::clone(&hold));
    let row4 = pkey("192.168.1.10", "4.4.5.6");
    let row6 = FwKey {
        set: SetId::P6,
        src: Some("fd00::10".parse().unwrap()),
        dst: "2001:db8::6".parse().unwrap(),
    };
    f.st().dump.insert(sets::PICKET4.into(), vec![row4.entry(600)]);
    f.st().dump.insert(sets::PICKET6.into(), vec![row6.entry(600)]);
    let c = client(&f.path);
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    up(&c).await;
    assert!(until(T, || f.st().dumps_held > 0).await, "the dump is out");
    let (m, x) = ([0x02, 0, 0, 0, 0, 1], "192.168.1.20".parse::<IpAddr>().unwrap());
    c.neighbours.replace(&[(x, m)]);
    let m_text = crate::neighbours::format_mac(&m);
    let live = c
        .grant_allow(&m_text, &[x], "4.4.5.7".parse().unwrap(), 600)
        .await
        .unwrap()[0];
    let many: Vec<FwKey> = (0..=shadow::MAX_UNSEEDED_REVOCATIONS as u32)
        .map(|i| FwKey {
            set: SetId::P4,
            src: Some(IpAddr::from((0x0a00_0000 | i).to_be_bytes())),
            dst: "4.4.4.4".parse().unwrap(),
        })
        .collect();
    c.release_allow("10.0.0.1", &many);
    f.st().pause_dump = None;
    hold.notify_waiters();
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    reconciled(&c).await;
    assert!(c.live_exp(&row4).is_none(), "{:?}", c.shadow().get(&row4));
    assert!(c.live_exp(&row6).is_some(), "another set's entry is taken in");
    assert!(c.holds_allow(&m_text, &live), "the live grant stays");
    quiet(&c).await;
}

/// An address that moves to another device before the seed takes, with it, the old device's
/// stored allow's key on it, though the map never held the key (#134): the seed doesn't take
/// the kernel's entry for it in, and the reconcile after it deletes it.
#[tokio::test]
async fn a_move_before_the_seed_keeps_the_old_devices_allow_out_of_it() {
    let f = fake(Duration::ZERO);
    let hold = Arc::new(Notify::new());
    f.st().pause_dump = Some(Arc::clone(&hold));
    let k = pkey("192.168.1.10", "4.4.5.6");
    let x = k.src.unwrap();
    f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(600)]);
    let c = client(&f.path);
    let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
    stored.device = crate::neighbours::format_mac(&a);
    stored.target = k.dst.to_string();
    stored.addresses = vec![x.to_string()];
    c.allows.upsert(stored).unwrap();
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    assert!(until(T, || f.st().dumps_held > 0).await, "the dump is out");
    c.neighbours.replace(&[(x, a)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
    c.neighbours.replace(&[(x, b)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
    assert!(c.shadow().get(&k).is_none());
    assert!(
        c.allows.list()[0].addresses.is_empty(),
        "the stored allow drops it"
    );
    f.st().pause_dump = None;
    hold.notify_waiters();
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    reconciled(&c).await;
    assert!(
        c.live_exp(&k).is_none(),
        "the seed took it in: {:?}",
        c.shadow().get(&k)
    );
    quiet(&c).await;
}

/// The same for a device known by an address or by a client's name, on IPv4 and IPv6 (#134): a
/// move of an address their stored allow lists to a device the table names ends their keys on
/// it ([`FwClient::reconcile_key`]: an allow serves its own device only), so the seed leaves
/// the kernel's entries for them out. The new owner's own allow on the address is taken in.
#[tokio::test]
async fn a_move_before_the_seed_keeps_any_identitys_allow_out_of_it() {
    let f = fake(Duration::ZERO);
    let hold = Arc::new(Notify::new());
    f.st().pause_dump = Some(Arc::clone(&hold));
    let (x4, x6): (IpAddr, IpAddr) = ("192.168.1.10".parse().unwrap(), "fd00::10".parse().unwrap());
    let (t4, t6, own): (IpAddr, IpAddr, IpAddr) = (
        "4.4.5.6".parse().unwrap(),
        "2001:db8::6".parse().unwrap(),
        "4.4.5.7".parse().unwrap(),
    );
    let key = |src: IpAddr, dst: IpAddr| FwKey {
        set: SetId::pair(dst.is_ipv4()),
        src: Some(src),
        dst,
    };
    let (by_addr, by_name, owned) = (key(x4, t4), key(x6, t6), key(x4, own));
    f.st()
        .dump
        .insert(sets::PICKET4.into(), vec![by_addr.entry(600), owned.entry(600)]);
    f.st().dump.insert(sets::PICKET6.into(), vec![by_name.entry(600)]);
    let c = client(&f.path);
    let m = [0x02, 0, 0, 0, 0, 0x0b];
    let stored = |id: &str, device: &str, x: IpAddr, dst: IpAddr| {
        let mut a = crate::allows::tests::allow(id, picket_api::logs::AllowKind::Ip, 600);
        a.device = device.into();
        a.source_addr = x.to_string();
        a.target = dst.to_string();
        a.addresses = vec![x.to_string()];
        a
    };
    c.allows.upsert(stored("a-1", "192.168.1.10", x4, t4)).unwrap();
    c.allows.upsert(stored("a-2", "lab", x6, t6)).unwrap();
    c.allows
        .upsert(stored("a-3", &crate::neighbours::format_mac(&m), x4, own))
        .unwrap();
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    assert!(until(T, || f.st().dumps_held > 0).await, "the dump is out");
    c.neighbours.replace(&[(x4, m), (x6, m)]);
    for ip in [x4, x6] {
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip });
    }
    // Noted for the seed, whoever's allow it was, but not the new owner's own.
    {
        let sh = c.shadow();
        assert!(sh.unseeded_revoked(&by_addr) && sh.unseeded_revoked(&by_name));
        assert!(!sh.unseeded_revoked(&owned));
    }
    f.st().pause_dump = None;
    hold.notify_waiters();
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    reconciled(&c).await;
    for k in [by_addr, by_name] {
        assert!(
            c.live_exp(&k).is_none(),
            "the seed took it in: {:?}",
            c.shadow().get(&k)
        );
    }
    assert!(c.live_exp(&owned).is_some(), "the new owner's own");
    quiet(&c).await;
}

/// The seed takes a kernel entry a stored IP allow covers in only where one read of the table
/// names, for the key's address, the device all those allows are of (#134): the entry is then
/// attributed to that device by the same read. Not where the table names another device (the
/// address moved, its event still to come), nor where it names none (the address absent, or
/// out of the table and last seen with another device): a DNS grant nobody owns would serve
/// whoever holds the address next. Whatever the stored allows' devices' identity (a MAC, an
/// address, a client's name), on IPv4 and IPv6; a key two devices' allows cover is left out; a
/// destination one address's key shares with a key of another stays theirs. An entry no stored
/// allow covers is taken in as before; a move after the read doesn't change what the read
/// decided; the late events of the moves don't put back what was left out.
#[tokio::test]
async fn the_seed_takes_in_a_stored_allows_entry_only_for_its_own_device() {
    let f = fake(Duration::ZERO);
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    let key = |src: &str, dst: &str| {
        let dst = ip(dst);
        FwKey {
            set: SetId::pair(dst.is_ipv4()),
            src: Some(ip(src)),
            dst,
        }
    };
    let (b, m) = ([0x02, 0, 0, 0, 0, 0x0b], [0x02, 0, 0, 0, 0, 0x0d]);
    let (b_text, m_text) = (
        crate::neighbours::format_mac(&b),
        crate::neighbours::format_mac(&m),
    );
    // (key, the stored allows' devices covering it, taken in?)
    let rows: Vec<(FwKey, Vec<&str>, bool)> = vec![
        // The table names m: another device's allow, whatever its identity, is left out.
        (key("192.168.1.10", "4.4.5.1"), vec![&b_text], false),
        (key("192.168.1.10", "4.4.5.2"), vec!["192.168.1.10"], false),
        (key("fd00::10", "2001:db8::3"), vec!["lab"], false),
        (key("192.168.1.10", "4.4.5.6"), vec![&m_text, &b_text], false),
        // m's own, an entry no allow covers, and one sharing a destination with b's above.
        (key("192.168.1.10", "4.4.5.4"), vec![&m_text], true),
        (key("192.168.1.10", "4.4.5.5"), vec![], true),
        (key("192.168.1.11", "4.4.5.1"), vec![], true),
        // No device in the table: no stored allow's entry is taken in.
        (key("192.168.1.19", "4.4.5.7"), vec!["192.168.1.19"], false),
        (key("fd00::19", "2001:db8::8"), vec!["lab"], false),
        (key("192.168.1.20", "4.4.5.9"), vec![&b_text], false),
        (key("192.168.1.21", "4.4.5.10"), vec![], true),
        // Out of the table, last seen with m.
        (key("192.168.1.18", "4.4.5.8"), vec![&b_text], false),
        // The table names m when read; the address moves to b just after.
        (key("192.168.1.13", "4.4.5.13"), vec![&m_text], true),
    ];
    let dump = |v4: bool| -> Vec<_> {
        rows.iter()
            .filter(|(k, _, _)| k.dst.is_ipv4() == v4)
            .map(|(k, _, _)| k.entry(600))
            .collect()
    };
    f.st().dump.insert(sets::PICKET4.into(), dump(true));
    f.st().dump.insert(sets::PICKET6.into(), dump(false));
    let c = client(&f.path);
    for (i, (k, devices, _)) in rows.iter().enumerate() {
        for (j, device) in devices.iter().enumerate() {
            let mut a =
                crate::allows::tests::allow(&format!("a-{i}-{j}"), picket_api::logs::AllowKind::Ip, 600);
            a.device = (*device).into();
            a.source_addr = k.src.unwrap().to_string();
            a.target = k.dst.to_string();
            a.addresses = vec![k.src.unwrap().to_string()];
            c.allows.upsert(a).unwrap();
        }
    }
    let (x8, x13) = (ip("192.168.1.18"), ip("192.168.1.13"));
    c.neighbours.replace(&[(x8, m)]);
    assert_eq!(c.owner_mac(&x8), Some(m));
    let table = [
        (ip("192.168.1.10"), m),
        (ip("fd00::10"), m),
        (ip("192.168.1.11"), m),
        (x13, m),
    ];
    c.neighbours.replace(&table);
    let moved = rows.last().unwrap().0;
    let n = Arc::clone(&c.neighbours);
    *c.seed_read_hook.lock().unwrap() = Some(Box::new(move |k: &FwKey| {
        if *k == moved {
            let mut t = table.to_vec();
            t[3] = (x13, b);
            n.replace(&t);
        }
    }));
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    let check = |stage: &str| {
        for (k, _, taken) in &rows {
            assert_eq!(
                c.live_exp(k).is_some(),
                *taken,
                "{stage}: {k:?} {:?}",
                c.shadow().get(k)
            );
        }
    };
    check("seeded");
    // Attributed by the same read: the moved address's entry is m's.
    assert_eq!(c.shadow().get(&moved).unwrap().dns_owner, Some(owner_of_mac(&m)));
    reconciled(&c).await;
    // The moves' events, late: what was left out stays out, but for m's own DNS grant for the
    // destination it shares with b's key (taken in on m's other address), which m's addresses
    // all get.
    for (x, mac) in [(ip("192.168.1.10"), m), (ip("fd00::10"), m)] {
        c.neighbour_event(NeighbourEvent::Gained { mac, ip: x });
    }
    let shared = rows[0].0;
    for (k, _, taken) in &rows {
        if *taken {
            continue;
        }
        let e = c.shadow().get(k).copied();
        if *k == shared {
            assert!(
                e.is_some_and(|e| e.allow_owner.is_none() && e.dns_owner == Some(owner_of_mac(&m))),
                "late: {k:?} {e:?}"
            );
        } else {
            assert!(c.live_exp(k).is_none(), "late: {k:?} {e:?}");
        }
    }
    quiet(&c).await;
}

#[tokio::test]
async fn before_seeding_with_the_helper_away_confirmed_answers_are_refused_without_waiting() {
    let f = fake(Duration::ZERO);
    f.stop();
    let c = client(&f.path);
    c.prepare(&cfg(1000)).await.unwrap();
    c.config_active(&cfg(1000));
    let o = ensure(&c, &strict(), "4.4.5.7", 300)
        .now_or_never()
        .expect("refused without waiting");
    assert_eq!(got(&o), (0, false, Some(FwRefusal::HelperUnreachable)));
    assert_eq!(got(&ensure(&c, &plain(), "4.4.5.8", 300).await), (0, true, None));
    f.restart();
    up(&c).await;
    let o = ensure(&c, &strict(), "4.4.5.7", 300).await;
    assert_eq!((o.late, o.refusal), (false, None));
}

// ---------------------------------------------------------------------------------------------
// Which answers must be confirmed.

/// br0 enforces (192.168.1.0/24, and the edge's 192.168.1.1), br1 monitors (192.168.2.0/24), br2
/// is off (192.168.3.0/24), br3 isn't protected (192.168.4.0/24). Link-local networks sit on
/// br1 and br3 only, so the table would put a link-local client on an interface that doesn't
/// enforce.
fn table() -> Table {
    let names = [(2, "br0"), (3, "br1"), (4, "br2"), (5, "br3")];
    let nets = [
        ("192.168.1.0/24", 2),
        ("192.168.2.0/24", 3),
        ("192.168.3.0/24", 4),
        ("192.168.4.0/24", 5),
        ("169.254.0.0/16", 3),
        ("fe80::/64", 3),
        ("fe80::/64", 5),
    ];
    Table {
        names: names.iter().map(|(i, n)| (*i, Arc::from(*n))).collect(),
        addrs: [("192.168.1.1", 2), ("192.168.2.1", 3)]
            .iter()
            .map(|(a, i)| (a.parse().unwrap(), *i))
            .collect(),
        nets: nets.iter().map(|(n, i)| (n.parse().unwrap(), *i)).collect(),
        ..Table::default()
    }
}

fn matrix_cfg() -> EdgeConfig {
    serde_json::from_value(serde_json::json!({
        "firewall": {
            "interfaces": [
                {"name": "br0", "mode": "enforce"},
                {"name": "br1", "mode": "monitor"},
                {"name": "br2", "mode": "off"},
            ],
            "exempt_sources": ["192.168.1.200/32"],
            "always_reachable": ["203.0.113.0/24"],
            "ack_wait_ms": 30,
        },
    }))
    .unwrap()
}

/// With the helper away every entry fails, so an answer is refused exactly when it must be
/// confirmed and the client couldn't reach the address without the entry.
#[tokio::test]
async fn only_answers_on_a_path_the_rules_decide_must_be_confirmed() {
    let f = fake(Duration::ZERO);
    f.stop();
    let c = client(&f.path);
    c.interfaces.set(table());
    c.prepare(&matrix_cfg()).await.unwrap();
    c.config_active(&matrix_cfg());
    // UniFi's local networks behind br0, from the helper's last report.
    c.state.rcu(|cur| {
        let mut st = HelperState::clone(cur);
        st.local_dst = LocalNets::of(&[LocalDst {
            interface: "br0".into(),
            family: "ipv4".into(),
            set: "UBIOS_ALL_NETv4_br0".into(),
            nets: vec!["192.168.50.0/24".into()],
            unavailable: None,
        }]);
        st
    });
    assert!(!c.state.load().connected);
    let refused = Some(FwRefusal::HelperUnreachable);
    let cases: &[(&str, &str, &str, Option<FwRefusal>)] = &[
        ("an enforcing interface", "192.168.1.10", "8.8.0.1", refused),
        ("a monitoring interface", "192.168.2.10", "8.8.0.2", None),
        ("an interface that is off", "192.168.3.10", "8.8.0.3", None),
        ("an interface without rules", "192.168.4.10", "8.8.0.4", None),
        ("an unknown interface", "10.9.9.9", "8.8.0.5", refused),
        ("a link-local client", "169.254.7.7", "8.8.0.6", refused),
        ("a link-local IPv6 client", "fe80::7", "2001:db8::6", refused),
        ("an exempt client", "192.168.1.200", "8.8.0.7", None),
        (
            "a always_reachable destination",
            "192.168.1.10",
            "203.0.113.9",
            None,
        ),
        ("a local destination", "192.168.1.10", "192.168.50.9", None),
        (
            "a local destination, unknown interface",
            "10.9.9.9",
            "192.168.50.9",
            None,
        ),
        ("the edge's own address", "192.168.1.10", "192.168.1.1", None),
        ("loopback", "192.168.1.10", "127.0.0.1", None),
    ];
    for (what, client, dst, want) in cases {
        let o = ensure_from(&c, client, &strict(), dst, 300).await;
        assert_eq!(o.refusal, *want, "{what}");
        assert_eq!(o.late, want.is_none(), "{what}: it leaves without the ack");
        // A profile that doesn't ask for confirmation never refuses for it.
        let o = ensure_from(&c, client, &plain(), dst, 300).await;
        assert_eq!(got(&o), (0, true, None), "{what}, no confirmation");
    }
    // The same view decides IP allows, except that a local network counts there only while
    // the helper is connected.
    let v = c.view.load();
    assert_eq!(
        c.enforced_path(&v, "192.168.1.10".parse().unwrap()),
        Some(Some(Arc::from("br0")))
    );
    assert_eq!(c.enforced_path(&v, "169.254.7.7".parse().unwrap()), Some(None));
    assert_eq!(c.enforced_path(&v, "192.168.2.10".parse().unwrap()), None);
    let at = "192.168.1.10".parse().unwrap();
    let dev = crate::dns::profiles::DeviceKey::Addr(at);
    assert!(c.ip_blocked(at, &dev, "192.168.50.9".parse().unwrap()));
    assert!(!c.ip_blocked(at, &dev, "203.0.113.9".parse().unwrap()));
    // A profile that adds no entries, and a config without the firewall: nothing happens.
    let off = ProfileFirewall {
        add_entries: false,
        ..strict()
    };
    let o = ensure_from(&c, "192.168.1.10", &off, "8.8.0.8", 300).await;
    assert_eq!(o, FwOutcome::default());
    let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    let c = client(&f.path);
    c.interfaces.set(table());
    c.prepare(&none).await.unwrap();
    c.config_active(&none);
    assert!(!c.needed());
    let o = ensure_from(&c, "192.168.1.10", &strict(), "8.8.0.9", 300).await;
    assert_eq!(o, FwOutcome::default());
}

// ---------------------------------------------------------------------------------------------
// Entries the client doesn't depend on, reconciles for refused ops, an ack from before a set
// was recreated.

/// A confirming answer waits only for entries the client depends on: an address the rules let
/// it reach anyway (`always_reachable` here) is extended as for any other answer.
#[tokio::test]
async fn a_confirming_answer_doesnt_wait_for_an_entry_the_client_doesnt_depend_on() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    c.interfaces.set(table());
    let mut cfg = matrix_cfg();
    cfg.firewall.ack_wait_ms = 5000;
    started_with(&c, &cfg).await;
    // Both entries are in the kernel, for a short answer.
    for dst in ["203.0.113.9", "8.8.1.1"] {
        assert_eq!(got(&ensure(&c, &plain(), dst, 60).await), (1, false, None));
    }
    quiet(&c).await;
    // A longer answer needs both extended, and the helper holds its next ack.
    let pause = Arc::new(Notify::new());
    f.st().pause_ensure = Some(Arc::clone(&pause));
    let o = ensure(&c, &strict(), "203.0.113.9", 3000)
        .now_or_never()
        .expect("no wait for an address in always_reachable");
    assert_eq!(got(&o), (0, false, None));
    let k = pkey("192.168.1.10", "8.8.1.1");
    let ans = spawn_ensure(&c, strict(), "8.8.1.1", 3000);
    assert!(until(T, || c.inflight().contains_key(&k)).await);
    assert!(
        !ans.is_finished(),
        "the address the client depends on is waited for"
    );
    pause.notify_one();
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    quiet(&c).await;
}

/// Ops the full queue refused ask for a reconcile once the queue has drained, the next no
/// sooner than `drop_reconcile_every` after: a reconcile's own re-sends fill the queue, and what
/// is refused meanwhile would ask for another at once.
#[tokio::test]
async fn reconciles_for_refused_ops_keep_their_distance() {
    const EVERY: Duration = Duration::from_millis(400);
    let f = fake(Duration::ZERO);
    let (c, _ctl) = client_t(&f.path, |t| t.drop_reconcile_every = EVERY);
    started(&c).await;
    // The fast task looks at what was refused each time it has emptied the queue.
    let through = |n: u32| {
        let (tx, rx) = oneshot::channel();
        let key = FwKey {
            set: SetId::P4,
            src: Some("10.255.0.1".parse().unwrap()),
            dst: ip4(0x0d00_0000 + n),
        };
        assert!(
            c.fast_tx
                .try_send(FwClient::op(OpKind::Delete, key, 1, Some(tx)))
                .is_ok()
        );
        rx
    };
    let asked = c.reconcile_asked.load(Relaxed);
    let first = Instant::now();
    c.dropped.store(true, Relaxed);
    through(1).await.unwrap();
    assert!(
        until(T, || c.reconcile_asked.load(Relaxed) == asked + 1).await,
        "the first is asked for at once"
    );
    reconciled(&c).await;
    c.dropped.store(true, Relaxed);
    through(2).await.unwrap();
    assert!(
        until(T, || c.reconcile_asked.load(Relaxed) == asked + 2).await,
        "the next is asked for too"
    );
    assert!(
        first.elapsed() >= EVERY,
        "{:?} after the first: sooner than {EVERY:?}",
        first.elapsed()
    );
    assert!(!c.dropped.load(Relaxed));
    reconciled(&c).await;
}

/// The helper's acks and its `rules_repaired` come on different connections: an `ensure` the
/// helper applied before it recreated the set can be acked, as the edge sees it, after the
/// event. That ack vouches for nothing: the entry went with the old set.
#[tokio::test]
async fn an_ack_from_before_a_set_was_recreated_doesnt_confirm_the_key() {
    let (c, mut rx, _d) = manual();
    let k = pkey("192.168.1.10", "4.4.6.1");
    let ans = spawn_ensure(&c, strict(), "4.4.6.1", 300);
    let op1 = rx.recv().await.unwrap();
    c.handle_event(Frame {
        kind: kind::RULES_REPAIRED.into(),
        id: None,
        data: serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
    });
    c.complete(op1, &OpResult::Ok);
    // The entry is recorded, unconfirmed, and sent again. The answer isn't confirmed by that
    // ack: it sends an `ensure` of its own, queued after the recreation, and waits for it.
    let op2 = rx.recv().await.unwrap();
    assert!(op2.kind == OpKind::Ensure && op2.record.is_none());
    let op3 = rx.recv().await.unwrap();
    assert!(op3.kind == OpKind::Ensure && op3.record.is_some());
    assert!(c.shadow().get(&k).unwrap().unconfirmed);
    assert!(!ans.is_finished());
    c.complete(op2, &OpResult::Ok);
    assert!(!c.shadow().get(&k).unwrap().held(c.now_s() + 301));
    c.complete(op3, &OpResult::Ok);
    assert_eq!(got(&ans.await.unwrap()), (1, false, None));
    assert!(c.shadow().get(&k).unwrap().held(c.now_s() + 301));
    quiet(&c).await;
}
