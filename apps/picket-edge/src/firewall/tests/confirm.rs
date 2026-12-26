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
    if !c.interfaces.available() {
        c.interfaces.set(br0_table());
    }
    c.config_active(cfg, &matrix_assignments());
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
        ingress: None,
        device: &dev,
        profile: "p",
        firewall: fw,
        addrs: &addrs,
        ttl_cap: None,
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
pub(super) fn manual() -> (Arc<FwClient>, mpsc::Receiver<Op>, tempfile::TempDir) {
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
    let c_cfg = cfg(3000);
    c.view.store(Arc::new(View::with(&c_cfg, &lan_ingress(&c_cfg))));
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
                ingress: IfName::new("br0"),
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
                ingress: IfName::new("br0"),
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
                ingress: None,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &addrs,
                ttl_cap: None,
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
                undercut: false,
            },
            None,
            false,
        );
        sh.reserve(1, k.set);
        let mut op = FwClient::op(OpKind::Ensure, k, 420, None);
        op.record = Some(Record {
            dns_exp: now + 420,
            dns_owner: None,
            owner: 1,
            sent_exp: now + 420,
            dns_timeout_s: 420,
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
        ingress: None,
        device: &device,
        profile: "p",
        firewall: &fw,
        addrs: &addrs,
        ttl_cap: None,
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
        serde_json::json!({"missing": ["set picket4"], "since_verified_ms": 5, "recreated_sets": ["picket4"]}),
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
    activate_br0(&c, &cfg(1000));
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

#[tokio::test]
async fn before_seeding_with_the_helper_away_confirmed_answers_are_refused_without_waiting() {
    let f = fake(Duration::ZERO);
    f.stop();
    let c = client(&f.path);
    c.prepare(&cfg(1000)).await.unwrap();
    activate_br0(&c, &cfg(1000));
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
        addrs: [("192.168.1.1", 2), ("192.168.2.1", 3), ("192.168.3.1", 4)]
            .iter()
            .map(|(a, i)| (a.parse().unwrap(), *i))
            .collect(),
        nets: nets.iter().map(|(n, i)| (n.parse().unwrap(), *i)).collect(),
        ..Table::default()
    }
}

fn matrix_assignments() -> Assignments {
    let net = |id: &str, subnet: &str| picket_api::unifi::NetworkAssignment {
        id: id.into(),
        subnets: vec![subnet.into()],
        ..Default::default()
    };
    let all = Assignments::default();
    all.store(Some(crate::assignment::Held {
        lease: Default::default(),
        assignment: Arc::new(picket_api::unifi::Assignment {
            networks: vec![
                net("lan", "192.168.1.1/24"),
                net("iot", "192.168.2.1/24"),
                net("guest", "192.168.3.1/24"),
            ],
            ..Default::default()
        }),
        paired: Default::default(),
        boot_expires: None,
    }));
    all
}

fn matrix_cfg() -> EdgeConfig {
    serde_json::from_value(serde_json::json!({
        "unifi": {
            "networks": [
                {"network": "lan", "destination": "enforce"},
                {"network": "iot", "destination": "monitor"},
                {"network": "guest", "destination": "off"},
            ],
        },
        "firewall": {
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
    c.config_active(&matrix_cfg(), &matrix_assignments());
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
    // A client whose interface can't be told (two are protected) gets no entry: one that must
    // be confirmed is refused for that, whatever the helper does.
    let withheld = Some(FwRefusal::AddressChanged);
    // The last field: whether an entry is sent at all. It goes to the protected interface the
    // client is on (br0 or br1); a client on one that isn't protected needs none.
    let cases: &[(&str, &str, &str, Option<FwRefusal>, bool)] = &[
        ("an enforcing interface", "192.168.1.10", "8.8.0.1", refused, true),
        ("a monitoring interface", "192.168.2.10", "8.8.0.2", None, true),
        ("an interface that is off", "192.168.3.10", "8.8.0.3", None, false),
        (
            "an interface without rules",
            "192.168.4.10",
            "8.8.0.4",
            None,
            false,
        ),
        ("an unknown interface", "10.9.9.9", "8.8.0.5", withheld, false),
        ("a link-local client", "169.254.7.7", "8.8.0.6", withheld, false),
        (
            "a link-local IPv6 client",
            "fe80::7",
            "2001:db8::6",
            withheld,
            false,
        ),
        ("a local destination", "192.168.1.10", "192.168.50.9", None, true),
        (
            "a local destination, unknown interface",
            "10.9.9.9",
            "192.168.50.9",
            None,
            false,
        ),
        (
            "the edge's own address",
            "192.168.1.10",
            "192.168.1.1",
            None,
            true,
        ),
        ("loopback", "192.168.1.10", "127.0.0.1", None, true),
    ];
    for (what, client, dst, want, sent) in cases {
        let o = ensure_from(&c, client, &strict(), dst, 300).await;
        assert_eq!(o.refusal, *want, "{what}");
        assert_eq!(
            o.late,
            want.is_none() && *sent,
            "{what}: it leaves without the ack"
        );
        // A profile that doesn't ask for confirmation never refuses for it; an entry not sent
        // has no ack to be late for.
        let o = ensure_from(&c, client, &plain(), dst, 300).await;
        assert_eq!(got(&o), (0, *sent, None), "{what}, no confirmation");
    }
    // The same view decides IP allows, except that a local network counts there only while
    // the helper is connected.
    let v = c.view.load();
    let path = |ip: &str| c.enforced_path(&v, c.scope_of(&v, ip.parse().unwrap(), None, None));
    assert_eq!(path("192.168.1.10"), Some(IfName::new("br0")));
    assert_eq!(path("169.254.7.7"), Some(None));
    assert_eq!(path("192.168.2.10"), None);
    assert!(c.ip_blocked(
        &["192.168.1.10".parse().unwrap()],
        "192.168.50.9".parse().unwrap()
    ));
    // A dual-stack device: its addresses in the destination's family decide, and one with none
    // there has nothing to lift (#134 item 84).
    let (v4c, v6c): (IpAddr, IpAddr) = ("192.168.1.10".parse().unwrap(), "fe80::10".parse().unwrap());
    let dst6: IpAddr = "2001:db8:99::9".parse().unwrap();
    assert!(!c.ip_blocked(&[v4c], dst6));
    assert!(c.ip_blocked(&[v4c, v6c], dst6));
    assert!(c.ip_blocked(&[v6c, v4c], "192.168.50.9".parse().unwrap()));
    assert!(!c.ip_blocked(&[v6c], "192.168.50.9".parse().unwrap()));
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
    c.config_active(&none, &Assignments::default());
    assert!(!c.needed());
    let o = ensure_from(&c, "192.168.1.10", &strict(), "8.8.0.9", 300).await;
    assert_eq!(o, FwOutcome::default());
}

/// Issue #133 only fails closed for interface-restricted DNS listeners. Across an interface
/// refresh failure, firewall confirmation preserves baseline known interface classification
/// (so known monitor/off/unprotected clients are not falsely refused) and own-IP exclusions,
/// keeps the unknown-client and link-local fallback enforced, and updates cleanly after recovery.
#[tokio::test]
async fn refresh_failure_preserves_known_firewall_classification_and_recovers() {
    let f = fake(Duration::ZERO);
    f.stop();
    let refused = Some(FwRefusal::HelperUnreachable);
    let withheld = Some(FwRefusal::AddressChanged);

    // Before the first successful interface read, no network can be resolved to an interface yet,
    // so the view stays unresolved and leaves the helper's rules alone.
    let never_read = client(&f.path);
    never_read.prepare(&matrix_cfg()).await.unwrap();
    never_read.config_active(&matrix_cfg(), &matrix_assignments());
    assert!(never_read.view().unresolved);
    assert_eq!(
        ensure_from(&never_read, "192.168.2.10", &strict(), "8.8.0.2", 300)
            .await
            .refusal,
        None
    );

    // After a successful read, populate local_dst for br0 and simulate a failed refresh.
    let c = client(&f.path);
    c.interfaces.set(table());
    c.prepare(&matrix_cfg()).await.unwrap();
    c.config_active(&matrix_cfg(), &matrix_assignments());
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

    c.interfaces.mark_unavailable();
    assert!(!c.interfaces.available());
    assert_eq!(c.interfaces.name_of(2), None);
    assert_eq!(c.interfaces.interface_of("192.168.1.1".parse().unwrap()), None);

    // Known non-enforcing clients stay non-enforcing; known enforcing client keeps its own-IP
    // and LAN-local exclusions; unknown and link-local clients still fall back to enforced.
    let during_failure: &[(&str, &str, &str, Option<FwRefusal>)] = &[
        ("enforcing br0 external", "192.168.1.10", "8.8.0.1", refused),
        (
            "enforcing br0 own IP excluded",
            "192.168.1.10",
            "192.168.1.1",
            None,
        ),
        (
            "enforcing br0 LAN-local dst",
            "192.168.1.10",
            "192.168.50.9",
            None,
        ),
        ("monitor br1 stays non-enforcing", "192.168.2.10", "8.8.0.2", None),
        ("off br2 stays non-enforcing", "192.168.3.10", "8.8.0.3", None),
        (
            "unprotected br3 stays non-enforcing",
            "192.168.4.10",
            "8.8.0.4",
            None,
        ),
        (
            "unknown client fallback stays enforced",
            "10.9.9.9",
            "8.8.0.5",
            withheld,
        ),
        (
            "link-local fallback stays enforced",
            "169.254.7.7",
            "8.8.0.6",
            withheld,
        ),
    ];
    for (what, src, dst, want) in during_failure {
        let o = ensure_from(&c, src, &strict(), dst, 300).await;
        assert_eq!(o.refusal, *want, "{what}");
    }

    // Recovery swaps 192.168.2.0/24 onto enforcing br0 (own IP 192.168.2.1) and 192.168.1.0/24
    // onto monitoring br1: firewall classification and own-IP exclusion follow the fresh table.
    let recovered = Table {
        names: [(2, Arc::from("br0")), (3, Arc::from("br1"))]
            .into_iter()
            .collect(),
        addrs: [("192.168.2.1".parse().unwrap(), 2)].into_iter().collect(),
        nets: vec![
            ("192.168.2.0/24".parse().unwrap(), 2),
            ("192.168.1.0/24".parse().unwrap(), 3),
        ],
        ..Table::default()
    };
    c.interfaces.set(recovered);
    assert!(c.interfaces.available());
    assert_eq!(
        ensure_from(&c, "192.168.2.10", &strict(), "8.8.0.10", 300)
            .await
            .refusal,
        refused
    );
    assert_eq!(
        ensure_from(&c, "192.168.2.10", &strict(), "192.168.2.1", 300)
            .await
            .refusal,
        None
    );
    assert_eq!(
        ensure_from(&c, "192.168.2.10", &strict(), "192.168.1.1", 300)
            .await
            .refusal,
        refused
    );
    assert_eq!(
        ensure_from(&c, "192.168.1.10", &strict(), "8.8.0.11", 300)
            .await
            .refusal,
        None
    );
}

// ---------------------------------------------------------------------------------------------
// Entries the client doesn't depend on, reconciles for refused ops, an ack from before a set
// was recreated.

/// A confirming answer waits only for entries the client depends on: an address the rules let
/// it reach anyway (one of UniFi's local networks here) is extended as for any other answer.
#[tokio::test]
async fn a_confirming_answer_doesnt_wait_for_an_entry_the_client_doesnt_depend_on() {
    let f = fake(Duration::ZERO);
    f.st().local_dst = vec![LocalDst {
        interface: "br0".into(),
        family: "ipv4".into(),
        set: "UBIOS_ALL_NETv4_br0".into(),
        nets: vec!["203.0.113.0/24".into()],
        unavailable: None,
    }];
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
        .expect("no wait for an address in a local network");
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
            ingress: IfName::new("br0"),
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
        data: serde_json::json!({"missing": ["set picket4"], "since_verified_ms": 5, "recreated_sets": ["picket4"]}),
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

/// Two networks in `enforce`, and whether answers on each open entries for every device.
fn global_cfg(a: bool, b: bool) -> EdgeConfig {
    let net = |id: &str, on: bool| {
        serde_json::json!({"network": id, "destination": "enforce", "add_entries": on,
                           "granularity": "global"})
    };
    serde_json::from_value(serde_json::json!({
        "unifi": {"networks": [net("a", a), net("b", b)]},
        "firewall": {"ack_wait_ms": 3000},
    }))
    .unwrap()
}

fn for_every_device() -> ProfileFirewall {
    ProfileFirewall {
        granularity: FwGranularity::Global,
        ..strict()
    }
}

/// Entries for every device close once no network's answers open any, also those an earlier run left,
/// and stay while one network's still do.
#[tokio::test]
async fn entries_for_every_device_close_with_the_last_network_that_opens_them() {
    let f = fake(Duration::ZERO);
    let key = |dst: &str| FwKey {
        set: SetId::G4,
        src: None,
        dst: dst.parse().unwrap(),
        ingress: None,
    };
    let (left, dst) = (key("100.100.100.100"), key("100.100.100.101"));
    f.st().dump.insert(sets::PICKET_G4.into(), vec![left.entry(300)]);
    let c = client(&f.path);
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let mut tbl = crate::dns::interfaces::Table::default();
    for (link, name, net) in [(2, "br0", 1), (3, "br2", 2)] {
        tbl.names.insert(link, Arc::from(name));
        tbl.addrs.insert(ip(&format!("192.168.{net}.1")), link);
        tbl.nets
            .push((format!("192.168.{net}.0/24").parse().unwrap(), link));
    }
    c.interfaces.set(tbl);
    let mut a = crate::testkit::assignment("lan", vec![]);
    a.networks = [("a", "192.168.1.1/24"), ("b", "192.168.2.1/24")]
        .map(|(id, net)| picket_api::unifi::NetworkAssignment {
            id: id.into(),
            subnets: vec![net.into()],
            profile: Some("lan".into()),
            ..Default::default()
        })
        .into();
    let assigned = crate::testkit::assignments(a);
    let (cfg, global) = (global_cfg, for_every_device());
    c.prepare(&cfg(true, true)).await.unwrap();
    c.config_active(&cfg(true, true), &assigned);
    assert_eq!(
        ensure_from(&c, "192.168.1.10", &global, "100.100.100.101", 300)
            .await
            .refusal,
        None
    );
    assert!(c.live_exp(&left).is_some() && c.live_exp(&dst).is_some());

    let gone = |k: FwKey| f.st().deleted.iter().any(|e| e.dst == k.dst);
    c.config_active(&cfg(false, true), &assigned);
    assert!(
        c.live_exp(&left).is_some() && c.live_exp(&dst).is_some(),
        "b's still open them"
    );
    c.config_active(&cfg(false, false), &assigned);
    assert!(until(Duration::from_secs(5), || gone(left) && gone(dst)).await);
    assert!(c.live_exp(&left).is_none() && c.live_exp(&dst).is_none());
    // One about to go live lets its first answers in, also if a network moves meanwhile.
    c.prepare(&cfg(true, false)).await.unwrap();
    assert!(!c.closed_to_answers(&dst));
    c.set_unifi_dot_managed(true);
    assert!(!c.closed_to_answers(&dst));
    c.config_active(&cfg(false, false), &assigned);
    // An answer that began before it.
    assert_eq!(
        ensure_from(&c, "192.168.1.10", &global, "100.100.100.101", 300)
            .await
            .refusal,
        None
    );
    assert!(c.live_exp(&dst).is_none());
}

/// What an earlier run left closes also while no assignment says where the networks are, which keeps the
/// policy from the helper.
#[tokio::test]
async fn entries_for_every_device_close_without_an_assignment() {
    let f = fake(Duration::ZERO);
    let left = FwKey {
        set: SetId::G4,
        src: None,
        dst: "100.100.100.100".parse().unwrap(),
        ingress: None,
    };
    f.st().dump.insert(sets::PICKET_G4.into(), vec![left.entry(300)]);
    let c = client(&f.path);
    c.interfaces.set(table());
    c.prepare(&global_cfg(false, false)).await.unwrap();
    c.config_active(&global_cfg(false, false), &Assignments::default());
    assert!(c.view().unresolved);
    let gone = || f.st().deleted.iter().any(|e| e.dst == left.dst);
    assert!(until(Duration::from_secs(5), gone).await);
    assert!(c.live_exp(&left).is_none());
}

/// An answer whose entry is on its way as entries are turned off goes without it, and isn't refused,
/// whether or not it must be confirmed, nor if the helper's word comes too late. It is refused if only
/// their scope changes: it needs another one. So is one whose query began before that.
#[tokio::test]
async fn an_answer_in_flight_as_entries_are_turned_off_is_not_refused() {
    let cases = [
        (FwGranularity::Global, false, false, false),
        (FwGranularity::Global, true, false, false),
        (FwGranularity::Global, true, false, true),
        (FwGranularity::PerDevice, false, false, false),
        (FwGranularity::PerDevice, true, false, false),
        (FwGranularity::PerDevice, true, false, true),
        (FwGranularity::Global, false, true, false),
        (FwGranularity::Global, true, true, false),
    ];
    for (granularity, confirm_before_answer, still_on, late) in cases {
        let case =
            format!("{granularity:?}, confirmed: {confirm_before_answer}, on: {still_on}, late: {late}");
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        c.interfaces.set(table());
        let networks = matrix_assignments();
        let cfg = |add_entries: bool, granularity: FwGranularity| -> EdgeConfig {
            serde_json::from_value(serde_json::json!({
                "unifi": {"networks": [{"network": "lan", "destination": "enforce",
                                        "add_entries": add_entries, "granularity": granularity}]},
                "firewall": {"ack_wait_ms": if late { 300 } else { 5000 }},
            }))
            .unwrap()
        };
        c.prepare(&cfg(true, granularity)).await.unwrap();
        c.config_active(&cfg(true, granularity), &networks);
        assert!(until(Duration::from_secs(5), || c.fast_up.load(Relaxed)).await);
        let fw = ProfileFirewall {
            granularity,
            confirm_before_answer,
            ..ProfileFirewall::default()
        };
        let ack = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&ack));
        let c2 = Arc::clone(&c);
        let answer =
            tokio::spawn(async move { ensure_from(&c2, "192.168.1.10", &fw, "100.100.100.101", 300).await });
        assert!(until(Duration::from_secs(5), || !f.st().ensured.is_empty()).await);
        let k = *c.inflight().keys().next().unwrap();
        assert_eq!(k.set.is_pair(), granularity == FwGranularity::PerDevice);
        c.config_active(&cfg(still_on, FwGranularity::PerDevice), &networks);
        if !late {
            ack.notify_one();
        }
        assert_eq!(answer.await.unwrap().refusal.is_some(), still_on, "{case}");
        ack.notify_one();
        let gone = || f.st().deleted.iter().any(|e| e.dst == k.dst);
        assert!(until(Duration::from_secs(5), gone).await, "{case}");
        assert!(c.live_exp(&k).is_none(), "{case}");

        let began_before = ensure_from(&c, "192.168.1.10", &fw, "100.100.100.102", 300).await;
        assert_eq!(began_before.refusal.is_some(), still_on, "{case}");
    }
}
