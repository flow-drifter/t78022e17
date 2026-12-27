//! Generated sequences of what changes one firewall entry: answers, IP allows granted, re-timed and
//! revoked, an address that moves (the watch hearing of it at once or later), a helper that takes ops,
//! refuses them or goes away with their replies, reconciles whose dump is older than what follows,
//! and time. The other files here take one order of two or three of these; this one takes any.
//!
//! The test holds the fast queue and plays the helper and the kernel, so a sequence depends on its
//! seed alone. Whatever happened, once the queue has drained (and, where an op was lost or refused,
//! after the reconciles that follow):
//!
//! * the map and the kernel hold the same entries for the same time;
//! * nothing is open for longer than an answer or an allow of the address's present device asked
//!   for (already after the reconcile that follows a lost op at once);
//! * what an answer that left had been given is still open.

use super::*;

use std::collections::HashSet;

use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;

const DEVICES: [Mac; 3] = [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]];
const ADDRESSES: [&str; 2] = ["192.168.1.50", "192.168.1.51"];
const TARGETS: [&str; 2] = ["100.64.1.1", "100.64.1.2"];
/// Far enough apart that no two are taken for each other within [`SLACK`].
const SECONDS: [u32; 4] = [30, 300, 1200, 3600];
/// What a reconcile leaves alone, and the whole seconds a sequence itself may take.
const SLACK: u64 = RECONCILE_SLACK + 3;

/// A small generator (splitmix64): a sequence is the same on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

fn pkey_of(src: IpAddr, dst: IpAddr) -> FwKey {
    pkey(&src.to_string(), &dst.to_string())
}

/// An answer given to `mac` at `ip`.
struct Asked {
    mac: Mac,
    ip: IpAddr,
    dst: IpAddr,
    ttl: u64,
    at: u64,
    /// Until it left.
    waits: Option<BoxFuture<'static, FwOutcome>>,
    /// The latest an entry for it may run: its lifetime counts from when its op goes out.
    most: u64,
    /// The least, once it left with its entry confirmed.
    least: u64,
}

/// A grant whose caller still waits, and the allow it replaced.
struct Granting {
    of: (Mac, FwKey),
    exp: u64,
    before: Option<u64>,
    waits: BoxFuture<'static, Result<Vec<FwKey>, String>>,
}

/// What the kernel holds, with the seconds each entry has left.
type Dump = Vec<(SetId, Vec<(FwKey, u32)>)>;

struct World {
    c: Arc<FwClient>,
    rx: mpsc::Receiver<Op>,
    _d: tempfile::TempDir,
    rng: Rng,
    /// The kernel's entries, by when they end.
    kernel: HashMap<FwKey, u64>,
    /// Who has each address, and the moves the watch hasn't told of yet.
    owners: HashMap<IpAddr, Mac>,
    unheard: Vec<NeighbourEvent>,
    asked: Vec<Asked>,
    granting: Vec<Granting>,
    /// The allows in force, by when they end.
    allows: HashMap<(Mac, FwKey), u64>,
    /// A reconcile's dump, and when it began.
    dump: Option<(u64, Dump)>,
    /// The helper may refuse ops and go away.
    lossy: bool,
    /// An op was lost or refused: a reconcile follows once the queue has drained.
    lost: bool,
    /// The keys an answer's own `ensure` changed in the kernel with its reply lost.
    unanswered: HashSet<FwKey>,
    steps: Vec<String>,
}

impl World {
    fn new(seed: u64, lossy: bool) -> World {
        let (c, rx, d) = super::confirm::manual();
        let mut w = World {
            c,
            rx,
            _d: d,
            rng: Rng(seed),
            kernel: HashMap::new(),
            owners: HashMap::new(),
            unheard: Vec::new(),
            asked: Vec::new(),
            granting: Vec::new(),
            allows: HashMap::new(),
            dump: None,
            lossy,
            lost: false,
            unanswered: HashSet::new(),
            steps: Vec::new(),
        };
        for (ip, mac) in ADDRESSES.iter().zip(DEVICES) {
            w.owners.insert(ip.parse().unwrap(), mac);
        }
        w.table();
        for (&ip, &mac) in &w.owners {
            w.c.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
        w
    }

    fn table(&self) {
        let rows: Vec<(IpAddr, Mac)> = self.owners.iter().map(|(ip, mac)| (*ip, *mac)).collect();
        self.c.neighbours.replace(&rows);
    }

    fn key(&mut self) -> FwKey {
        let (src, dst) = (self.rng.pick(&ADDRESSES), self.rng.pick(&TARGETS));
        pkey(src, dst)
    }

    /// One random change.
    fn step(&mut self) {
        let kinds = if self.lossy { 12 } else { 10 };
        let k = self.key();
        let (ip, dst) = (k.src.unwrap(), k.dst);
        let mac = self.owners[&ip];
        let secs = u64::from(self.rng.pick(&SECONDS));
        let said = match self.rng.below(kinds) {
            0 | 1 => {
                self.answer(mac, ip, dst, secs);
                format!("answer {ip} {dst} {secs}")
            }
            2 => {
                self.grant(mac, k, secs);
                format!("allow {ip} {dst} {secs}")
            }
            3 => {
                let exp = self.c.now_s() + secs;
                if let Some(allow) = self.allows.get_mut(&(mac, k)) {
                    *allow = exp;
                    self.c
                        .retime_allow(&crate::neighbours::format_mac(&mac), &[k], secs);
                }
                format!("retime {ip} {dst} {secs}")
            }
            4 => {
                self.c.revoke_allow(&crate::neighbours::format_mac(&mac), &[k]);
                self.allows.remove(&(mac, k));
                format!("revoke {ip} {dst}")
            }
            5 => {
                let to = self.rng.pick(&DEVICES);
                let later = self.rng.below(3) == 0;
                self.moves(ip, to, later);
                format!("{ip} moves to {} (heard later: {later})", to[5])
            }
            6 => {
                let n = 1 + self.rng.below(3);
                self.apply(n);
                format!("helper takes {n}")
            }
            7 => {
                let s = match self.rng.below(4) {
                    0 | 1 => 1,
                    2 => 400,
                    // So that the next second ends an entry, whatever is out for it then.
                    _ => self
                        .kernel
                        .values()
                        .min()
                        .map_or(1, |exp| exp.saturating_sub(self.c.now_s() + 1)),
                };
                if s > 1 {
                    // Nothing waits that long in the queue.
                    self.apply(usize::MAX);
                }
                self.pass(s);
                format!("{s} s pass")
            }
            8 => {
                self.reconcile_step();
                "half a reconcile".into()
            }
            9 => {
                self.c.prune();
                self.hear();
                "prune, moves heard of".into()
            }
            10 => {
                let reached = self.rng.below(4);
                self.lose(reached);
                format!("the helper goes after {reached} ops")
            }
            _ => {
                if let Ok(op) = self.rx.try_recv() {
                    self.c.complete(op, &OpResult::Failed("permission".into()));
                    self.lost = true;
                }
                "the helper refuses one".into()
            }
        };
        self.steps.push(said);
        self.poll();
    }

    fn answer(&mut self, mac: Mac, ip: IpAddr, dst: IpAddr, ttl: u64) {
        let c = Arc::clone(&self.c);
        let secs = u32::try_from(ttl).unwrap();
        self.asked.push(Asked {
            mac,
            ip,
            dst,
            ttl,
            at: self.c.now_s(),
            waits: Some(async move { ensure_mac(&c, ip, mac, dst, secs).await }.boxed()),
            most: 0,
            least: 0,
        });
    }

    fn grant(&mut self, mac: Mac, k: FwKey, secs: u64) {
        let c = Arc::clone(&self.c);
        let exp = c.now_s() + secs;
        let waits = async move {
            let device = crate::neighbours::format_mac(&mac);
            c.grant_allow(&device, &[k.src.unwrap()], k.dst, secs).await
        };
        self.granting.push(Granting {
            of: (mac, k),
            exp,
            before: self.allows.insert((mac, k), exp),
            waits: waits.boxed(),
        });
    }

    fn moves(&mut self, ip: IpAddr, to: Mac, later: bool) {
        // The table shows where an address is, not where it was between two looks.
        self.hear();
        if self.owners.insert(ip, to) == Some(to) {
            return;
        }
        self.table();
        // An allow is its device's: it doesn't come back with the address.
        self.allows.retain(|(_, k), _| k.src != Some(ip));
        self.unheard.push(NeighbourEvent::Gained { mac: to, ip });
        if !later {
            self.hear();
        }
    }

    fn hear(&mut self) {
        for ev in std::mem::take(&mut self.unheard) {
            self.c.neighbour_event(ev);
        }
    }

    fn pass(&mut self, secs: u64) {
        self.c.skew_s.fetch_add(secs, Relaxed);
        let now = self.c.now_s();
        self.kernel.retain(|_, exp| *exp > now);
        self.allows.retain(|_, exp| *exp > now);
    }

    /// The helper takes up to `n` of the ops queued, as the fast task sends them.
    fn apply(&mut self, n: usize) -> usize {
        for done in 0..n {
            let Ok(op) = self.rx.try_recv() else { return done };
            let mut held = VecDeque::from([op]);
            while let Some(op) = held.pop_front() {
                for op in self.sent(op, &mut held) {
                    self.reaches_the_kernel(&op);
                    self.c.complete(op, &OpResult::Ok);
                }
            }
            self.poll();
        }
        n
    }

    fn sent(&self, op: Op, held: &mut VecDeque<Op>) -> Vec<Op> {
        match op.kind {
            OpKind::Ensure => self.c.prepare_ensure_batch(vec![op], held),
            OpKind::Delete => vec![op],
        }
    }

    fn reaches_the_kernel(&mut self, op: &Op) {
        let (src, dst) = (op.key.src.unwrap(), op.key.dst);
        self.steps
            .push(format!("  kernel: {:?} {src} {dst} {}", op.kind, op.timeout_s));
        match op.kind {
            OpKind::Ensure => self
                .kernel
                .insert(op.key, self.c.now_s() + u64::from(op.timeout_s)),
            OpKind::Delete => self.kernel.remove(&op.key),
        };
    }

    /// The connection ends: the first `reached` of the ops queued changed the kernel, and nobody hears
    /// which.
    fn lose(&mut self, reached: usize) {
        let mut ops: Vec<Op> = std::iter::from_fn(|| self.rx.try_recv().ok()).collect();
        self.lost |= !ops.is_empty();
        let rest = ops.split_off(reached.min(ops.len()));
        for op in ops {
            let mut held = VecDeque::from([op]);
            while let Some(op) = held.pop_front() {
                for op in self.sent(op, &mut held) {
                    self.reaches_the_kernel(&op);
                    if op.record.is_some() {
                        self.unanswered.insert(op.key);
                    }
                    self.c.complete(op, &OpResult::Unreachable);
                }
            }
        }
        for op in rest {
            self.c.complete(op, &OpResult::Unreachable);
        }
    }

    /// A reconcile begins (its dump), or the one begun compares its dump with the map as it is now.
    fn reconcile_step(&mut self) {
        // The client's seconds also pass by themselves: a busy machine can end an entry just now.
        self.pass(0);
        let now = self.c.now_s();
        let Some((start, dump)) = self.dump.take() else {
            let entries = |(k, exp): (&FwKey, &u64)| (*k, u32::try_from(exp.saturating_sub(now)).unwrap());
            let dump = self.kernel.iter().map(entries).collect();
            self.dump = Some((now, vec![(SetId::P4, dump)]));
            return;
        };
        let mut sh = self.c.shadow();
        let flights = self.c.inflight();
        let d = reconcile_diff(&sh, &dump, now, start, &flights.keys().copied().collect());
        for k in &d.short {
            sh.unconfirm(k);
        }
        let deletes = d.deletes.into_iter().map(BulkOp::Delete);
        let shorten = |(key, max_exp)| BulkOp::Shorten { key, max_exp };
        let ops = deletes
            .chain(d.shortenings.into_iter().map(shorten))
            .chain(d.short.into_iter().map(BulkOp::Ensure));
        for op in ops {
            if let Some((op, _reply)) = self.c.build_bulk_op(&mut sh, &flights, op, now) {
                assert!(self.c.fast_tx.try_send(op).is_ok());
            }
        }
    }

    /// Everything that waited goes on as far as it can.
    fn poll(&mut self) {
        let now = self.c.now_s();
        let grace = u64::from(ProfileFirewall::default().grace_s);
        for a in &mut self.asked {
            let Some(waits) = &mut a.waits else { continue };
            a.most = now + a.ttl + grace;
            let Some(out) = waits.now_or_never() else { continue };
            a.waits = None;
            // An answer whose entry the helper refused leaves without it, and doesn't say so: the map
            // then counts none for it, though an allow may hold the pair open meanwhile.
            let held = |exp: &u64| exp + SLACK >= a.at + a.ttl;
            let k = pkey_of(a.ip, a.dst);
            let given = !self.lossy
                || self.kernel.get(&k).is_some_and(held)
                    && self.c.shadow().live(&k, now).is_some_and(|e| held(&e.dns_exp));
            if !out.servfail() && !out.late && given {
                a.least = a.at + a.ttl;
            }
        }
        for g in std::mem::take(&mut self.granting) {
            let mut g = g;
            match (&mut g.waits).now_or_never() {
                None => self.granting.push(g),
                Some(Ok(_)) => {}
                // It gives back what it replaced, unless another change came meanwhile.
                Some(Err(_)) if self.allows.get(&g.of) == Some(&g.exp) => match g.before {
                    Some(exp) => {
                        self.allows.insert(g.of, exp);
                    }
                    None => {
                        self.allows.remove(&g.of);
                    }
                },
                Some(Err(_)) => {}
            }
        }
    }

    /// The helper works again, all is heard of and taken; then nothing may be left wrong.
    fn settle(&mut self) {
        self.hear();
        self.poll();
        self.apply(usize::MAX);
        if self.dump.is_some() {
            self.reconcile_step();
            self.apply(usize::MAX);
        }
        if std::mem::take(&mut self.lost) {
            self.reconcile_step();
            self.reconcile_step();
            self.apply(usize::MAX);
            let unanswered = std::mem::take(&mut self.unanswered);
            if !unanswered.is_empty() {
                self.check(&unanswered);
                self.pass(1);
                self.reconcile_step();
                self.reconcile_step();
                self.apply(usize::MAX);
            }
        }
        self.steps.push("settled".into());
        assert!(self.c.inflight().is_empty(), "{:#?}", self.steps);
        assert!(self.asked.iter().all(|a| a.waits.is_none()) && self.granting.is_empty());
        assert_eq!(self.c.shadow().pending_total(), 0, "{:#?}", self.steps);
        self.check(&HashSet::new());
    }

    /// The kernel may still hold the keys of `longer` for longer than the map, but no longer than was
    /// asked for.
    fn check(&self, longer: &HashSet<FwKey>) {
        let now = self.c.now_s();
        for (src, dst) in ADDRESSES.iter().flat_map(|a| TARGETS.map(|t| (a, t))) {
            let k = pkey(src, dst);
            let mac = self.owners[&k.src.unwrap()];
            let kernel = self.kernel.get(&k).map_or(now, |exp| *exp);
            let map = self.c.live_exp(&k).unwrap_or(now);
            let mine = self.asked.iter().filter(|a| (a.mac, a.dst) == (mac, k.dst));
            let answers = mine.clone().map(|a| a.most).max().unwrap_or(0);
            let allow = self.allows.get(&(mac, k)).copied().unwrap_or(0);
            let here = mine.filter(|a| Some(a.ip) == k.src);
            let least = here.map(|a| a.least).max().unwrap_or(0).max(allow);
            let what = format!(
                "{src} -> {dst}, seconds from now: kernel {}, map {}; {:#?}",
                kernel.saturating_sub(now),
                map.saturating_sub(now),
                self.steps
            );
            let may_differ = kernel > map && longer.contains(&k);
            assert!(
                may_differ || kernel.abs_diff(map) <= SLACK,
                "the map is wrong: {what}"
            );
            assert!(
                kernel <= answers.max(allow).max(now) + SLACK,
                "open too long: {what}"
            );
            assert!(kernel + SLACK >= least, "closed too early: {what}");
        }
    }
}

/// Without a lost or refused op nothing needs a reconcile to be right.
#[tokio::test(start_paused = true)]
async fn any_order_of_changes_leaves_the_kernel_as_the_map() {
    all(0..400, false).await;
    // An address comes back while the grant of the device that had it meanwhile is under way.
    all(1832..1833, false).await;
}

/// With them, the reconcile that follows at once closes what must be closed and opens what is
/// missing, also within the second of the last change. Only an answer's own `ensure` whose reply is
/// lost waits for one a second later (its device asks again).
#[tokio::test(start_paused = true)]
async fn any_order_of_changes_and_lost_ops_is_put_right_by_reconciles() {
    all(1000..1400, true).await;
    // The helper refuses an answer's entry while an allow holds the pair open, which then ends.
    all(18348..18349, true).await;
}

async fn all(seeds: std::ops::Range<u64>, lossy: bool) {
    // Each future is polled where the test says, however many polls that makes.
    let run = async { seeds.for_each(|seed| run(seed, lossy)) };
    tokio::task::unconstrained(run).await;
}

fn run(seed: u64, lossy: bool) {
    let mut w = World::new(seed, lossy);
    w.steps.push(format!("seed {seed}"));
    for _ in 0..4 {
        for _ in 0..12 {
            w.step();
        }
        w.settle();
    }
}
