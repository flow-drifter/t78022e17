//! Cold lookups under a failing or slow drive (#120; docs/decisions/0031).
//!
//! A cold lookup reads a page from the SSD in a blocking thread. The drive can be gone, slow
//! (spinning up, dying) or return errors, and none of that may hold up DNS or grow without bound:
//!
//! - **Bounded concurrency** ([`ReadGate`]): at most [`COLD_SLOTS`] reads run at once. A read
//!   that outlives its query keeps its slot until the kernel returns, so a stalled drive fills
//!   the slots, and once one of those reads has gone on for a second since its query left,
//!   later queries skip the cold stage at once instead of queueing behind it.
//! - **Bounded latency** ([`ColdBudget`]): one query waits at most [`QUERY_BUDGET`] on cold
//!   reads over all its ladder passes (the name, each CNAME, each address). Once that is spent,
//!   the query makes no more cold reads.
//! - **Refused, visibly** (docs/decisions/0031): a name that couldn't be checked, and that nothing
//!   else decides, gets SERVFAIL; the query's record lists the bundle in `cold_unchecked`, and [`ColdHealth`] holds the
//!   `cold_unchecked` condition for the bundle with the reason, so the hello and heartbeats say
//!   which bundle's cold part isn't being enforced and why.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use picket_api::session::condition_kind;

use crate::bundles::pages::{Gated, ReadGate};
use crate::conditions::Conditions;
use std::sync::PoisonError;

/// Most cold page reads in flight (each occupies a blocking thread).
pub const COLD_SLOTS: usize = 16;
/// The longest one query waits on cold reads, over all its ladder passes. A read from a healthy
/// SSD takes a few milliseconds, and up to about a second when many programs write to the drive. A
/// name that couldn't be read is refused, so waiting for such a read is better; a drive that needs
/// longer is spinning up or failing.
pub const QUERY_BUDGET: Duration = Duration::from_millis(1500);
/// A wait for cold reads counts as slow from here on (`cold.slow`): long before names are refused.
pub const SLOW: Duration = Duration::from_millis(250);
/// How long after the last unchecked lookup a bundle's `cold_unchecked` condition holds.
pub const HOLD: Duration = Duration::from_secs(120);
/// Most bundles tracked (the config's bundles; README §2 Bounded).
const MAX_TRACKED: usize = 256;

/// Why a cold lookup went unchecked, most telling first: within one episode a bundle's
/// condition names the first of these that occurred, and never steps back, so its detail
/// doesn't flap between causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Miss {
    /// The cold part isn't loaded: no usable SSD now.
    NotLoaded,
    /// A page file is missing, cut short or fails its checksum; it is being fetched again.
    BadFile,
    /// The drive returned an error for a read.
    ReadError,
    /// The reads didn't finish within the query's budget.
    Slow,
    /// Every read slot was taken (by reads of a stalled drive, or by more queries than the
    /// drive serves in time).
    Busy,
}

impl Miss {
    /// The condition detail's `reason`.
    pub fn as_str(self) -> &'static str {
        match self {
            Miss::NotLoaded => "storage_unavailable",
            Miss::BadFile => "page_file_bad",
            Miss::ReadError => "read_error",
            Miss::Slow => "slow",
            Miss::Busy => "busy",
        }
    }
}

/// The time one query may still wait on cold reads.
pub struct ColdBudget<'a> {
    pub cold: &'a Cold,
    left_us: AtomicU64,
}

impl<'a> ColdBudget<'a> {
    pub fn new(cold: &'a Cold) -> Self {
        Self {
            cold,
            left_us: AtomicU64::new(picket_api::duration::as_micros_u64(cold.budget)),
        }
    }

    /// How long this query has waited on cold reads.
    pub fn spent(&self) -> Duration {
        self.cold.budget.saturating_sub(self.left())
    }

    fn left(&self) -> Duration {
        Duration::from_micros(self.left_us.load(Relaxed))
    }

    /// Runs one cold read `f` within what is left of the budget.
    pub async fn read<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> Result<T, Miss> {
        let left = self.left();
        if left.is_zero() {
            return Err(Miss::Slow);
        }
        let start = Instant::now();
        let out = self.cold.gate.run(left, f).await;
        let spent = picket_api::duration::as_micros_u64(start.elapsed());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closure always returns Some; try_update cannot fail"
        )]
        let _ = self
            .left_us
            .try_update(Relaxed, Relaxed, |l| Some(l.saturating_sub(spent)));
        match out {
            Gated::Done(v) => Ok(v),
            Gated::Slow => {
                // Nothing more for this query: a second read would wait on the same drive.
                self.left_us.store(0, Relaxed);
                Err(Miss::Slow)
            }
            Gated::Busy => Err(Miss::Busy),
            Gated::Failed => Err(Miss::ReadError),
        }
    }
}

/// The cold stage's shared state: the read gate, the budget and the bundles' health.
pub struct Cold {
    pub gate: Arc<ReadGate>,
    pub budget: Duration,
    pub health: ColdHealth,
}

impl Cold {
    /// `stall_floor`: [`crate::bundles::pages::STALL_FLOOR`].
    pub fn new(
        conditions: Arc<Conditions>,
        budget: Duration,
        hold: Duration,
        stall_floor: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            gate: ReadGate::with_floor(COLD_SLOTS, stall_floor),
            budget,
            health: ColdHealth {
                conditions,
                hold,
                tracked: AtomicUsize::new(0),
                map: Mutex::new(Tracked::default()),
            },
        })
    }

    /// Ends the conditions whose episode is over, until shutdown.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let every = (self.health.hold / 4).max(Duration::from_millis(50));
        loop {
            tokio::time::sleep(every).await;
            self.health.sweep(None, Instant::now());
        }
    }
}

struct Episode {
    reason: Miss,
    last: Instant,
    /// The bundle's cold part isn't loaded (the bundle manager says so): holds until it is.
    not_loaded: bool,
}

#[derive(Default)]
struct Tracked {
    episodes: HashMap<Arc<str>, Episode>,
    /// The active bundles as of the last [`ColdHealth::sync`]; `None` before the first.
    active: Option<HashSet<Arc<str>>>,
}

/// Which bundles' cold lookups go unchecked now, as the `cold_unchecked` condition (key: the
/// bundle; detail: `{"reason": …}`, [`Miss::as_str`]).
///
/// A bundle's condition appears with its first unchecked lookup, or when its cold part isn't
/// loaded. It clears when a part that wasn't loaded is, when no lookup went unchecked for
/// [`HOLD`] (with the part loaded), or when the bundle is no longer active; a lookup that went
/// unchecked in a bundle that left since (a query that began before the swap) starts nothing.
/// Every change of a condition is a spooled record, so this is bounded per bundle: one
/// appearance, at most four changes of reason (each to a more telling one) and one clearing
/// per episode.
///
/// The callers leave out what isn't a fault: on an edge with nowhere to keep cold parts by its
/// configuration (no SSD), a cold part that isn't loaded is how it runs, and neither
/// [`Self::note`] nor [`Self::sync`] is told of it.
pub struct ColdHealth {
    conditions: Arc<Conditions>,
    hold: Duration,
    /// `map`'s length, so a healthy data path never takes the lock.
    tracked: AtomicUsize,
    map: Mutex<Tracked>,
}

impl ColdHealth {
    fn lock(&self) -> std::sync::MutexGuard<'_, Tracked> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn publish(&self, bundle: &str, reason: Miss) {
        self.conditions.set(
            condition_kind::COLD_UNCHECKED,
            Some(bundle),
            Some(serde_json::json!({"reason": reason.as_str()})),
        );
    }

    /// A cold lookup in `bundle` went unchecked.
    pub fn note(&self, bundle: &Arc<str>, miss: Miss) {
        self.note_at(bundle, miss, Instant::now());
    }

    fn note_at(&self, bundle: &Arc<str>, miss: Miss, now: Instant) {
        let mut g = self.lock();
        if g.active.as_ref().is_some_and(|a| !a.contains(bundle)) {
            // The bundle left with a swap since the query began: its condition ended there.
            return;
        }
        let g = &mut g.episodes;
        let room = g.len() < MAX_TRACKED;
        match g.get_mut(bundle) {
            Some(e) => {
                e.last = now;
                if miss < e.reason {
                    e.reason = miss;
                    self.publish(bundle, miss);
                }
            }
            None if room => {
                g.insert(
                    Arc::clone(bundle),
                    Episode {
                        reason: miss,
                        last: now,
                        not_loaded: false,
                    },
                );
                self.tracked.store(g.len(), Relaxed);
                self.publish(bundle, miss);
            }
            None => {}
        }
    }

    /// The bundle manager's view after a swap: `active` lists every active bundle with whether
    /// its cold part is wanted but not loaded. A bundle that left ends its condition at once.
    pub fn sync(&self, active: &[(Arc<str>, bool)]) {
        self.sync_at(active, Instant::now());
    }

    fn sync_at(&self, active: &[(Arc<str>, bool)], now: Instant) {
        let mut tracked = self.lock();
        tracked.active = Some(active.iter().map(|(b, _)| Arc::clone(b)).collect());
        let g = &mut tracked.episodes;
        let mut loaded_again = Vec::new();
        for (bundle, not_loaded) in active {
            let room = g.len() < MAX_TRACKED;
            match g.get_mut(bundle) {
                Some(e) => {
                    if e.not_loaded && !*not_loaded {
                        // Loaded again: what kept its lookups unchecked is over.
                        loaded_again.push(Arc::clone(bundle));
                    }
                    e.not_loaded = *not_loaded;
                    if *not_loaded && Miss::NotLoaded < e.reason {
                        e.reason = Miss::NotLoaded;
                        self.publish(bundle, Miss::NotLoaded);
                    }
                }
                None if *not_loaded && room => {
                    g.insert(
                        Arc::clone(bundle),
                        Episode {
                            reason: Miss::NotLoaded,
                            last: now,
                            not_loaded: true,
                        },
                    );
                    self.publish(bundle, Miss::NotLoaded);
                }
                None => {}
            }
        }
        for b in loaded_again {
            g.remove(&b);
            self.conditions.clear(condition_kind::COLD_UNCHECKED, Some(&b));
        }
        self.tracked.store(g.len(), Relaxed);
        drop(tracked);
        self.sweep(Some(&|b| active.iter().any(|(a, _)| &**a == b)), now);
    }

    /// Ends the episodes that are over: quiet for `hold` with the cold part loaded, or (with
    /// `active`) of a bundle that isn't active any more.
    pub fn sweep(&self, active: Option<&dyn Fn(&str) -> bool>, now: Instant) {
        if self.tracked.load(Relaxed) == 0 {
            return;
        }
        let mut g = self.lock();
        let g = &mut g.episodes;
        let over: Vec<Arc<str>> = g
            .iter()
            .filter(|(b, e)| {
                active.is_some_and(|a| !a(b))
                    || (!e.not_loaded && now.saturating_duration_since(e.last) >= self.hold)
            })
            .map(|(b, _)| Arc::clone(b))
            .collect();
        for b in over {
            g.remove(&b);
            self.conditions.clear(condition_kind::COLD_UNCHECKED, Some(&b));
        }
        self.tracked.store(g.len(), Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cold(budget_ms: u64, hold_ms: u64) -> (Arc<Cold>, Arc<Conditions>) {
        let (producer, rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        // The records go nowhere; the receiver lives as long as the test.
        Box::leak(Box::new(rx));
        let conditions = Conditions::new(producer);
        (
            Cold::new(
                Arc::clone(&conditions),
                Duration::from_millis(budget_ms),
                Duration::from_millis(hold_ms),
                Duration::ZERO,
            ),
            conditions,
        )
    }

    fn reason(c: &Conditions, bundle: &str) -> Option<String> {
        c.snapshot()
            .into_iter()
            .find(|x| x.kind == condition_kind::COLD_UNCHECKED && x.key.as_deref() == Some(bundle))
            .map(|x| x.detail.unwrap()["reason"].as_str().unwrap().to_owned())
    }

    #[test]
    fn a_bundles_condition_names_the_most_telling_reason_and_ends_after_a_quiet_hold() {
        let (cold, c) = cold(250, 1000);
        let h = &cold.health;
        let b: Arc<str> = "block".into();
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        assert_eq!(reason(&c, "block"), None);
        h.note_at(&b, Miss::Slow, at(0));
        assert_eq!(reason(&c, "block").as_deref(), Some("slow"));
        // A more telling reason replaces it; a lesser one later doesn't bring the old one back.
        h.note_at(&b, Miss::BadFile, at(1));
        h.note_at(&b, Miss::Busy, at(2));
        h.note_at(&b, Miss::Slow, at(3));
        assert_eq!(reason(&c, "block").as_deref(), Some("page_file_bad"));
        // It holds while lookups keep going unchecked, and ends `hold` after the last one.
        h.note_at(&b, Miss::Slow, at(900));
        h.sweep(None, at(1800));
        assert!(reason(&c, "block").is_some());
        h.sweep(None, at(1900));
        assert_eq!(reason(&c, "block"), None);
        // A new episode starts from its own first reason.
        h.note_at(&b, Miss::Busy, at(2000));
        assert_eq!(reason(&c, "block").as_deref(), Some("busy"));
    }

    #[test]
    fn a_part_that_isnt_loaded_holds_its_condition_and_an_unloaded_bundle_ends_it() {
        let (cold, c) = cold(250, 1000);
        let h = &cold.health;
        let (a, b): (Arc<str>, Arc<str>) = ("a".into(), "b".into());
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        h.sync_at(&[(Arc::clone(&a), true), (Arc::clone(&b), false)], at(0));
        assert_eq!(reason(&c, "a").as_deref(), Some("storage_unavailable"));
        assert_eq!(reason(&c, "b"), None);
        // No lookup needed: it holds for as long as the part isn't loaded.
        h.sweep(None, at(3600));
        assert_eq!(reason(&c, "a").as_deref(), Some("storage_unavailable"));
        // Loaded again: cleared.
        h.sync_at(&[(Arc::clone(&a), false), (Arc::clone(&b), false)], at(3601));
        assert_eq!(reason(&c, "a"), None);
        // A bundle that leaves the config takes its condition with it at once.
        h.note_at(&b, Miss::ReadError, at(3602));
        assert_eq!(reason(&c, "b").as_deref(), Some("read_error"));
        h.sync_at(&[(Arc::clone(&a), false)], at(3603));
        assert_eq!(reason(&c, "b"), None);
        // A query that began before that swap finds its lookup unchecked: `b` isn't active any
        // more, so nothing starts for it.
        h.note_at(&b, Miss::ReadError, at(3604));
        assert_eq!(reason(&c, "b"), None);
        h.note_at(&a, Miss::Slow, at(3604));
        assert_eq!(reason(&c, "a").as_deref(), Some("slow"));
    }

    /// A query that waits as long as its reads take: only a hang uses this up.
    fn patient(cold: &Cold) -> ColdBudget<'_> {
        ColdBudget {
            cold,
            left_us: AtomicU64::new(60_000_000),
        }
    }

    /// Polls until no read is in flight.
    async fn drained(cold: &Cold) {
        for _ in 0..2000 {
            if cold.gate.in_flight() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{} reads still in flight", cold.gate.in_flight());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_query_waits_on_cold_reads_for_its_budget_and_no_longer() {
        let (cold, _c) = cold(100, 1000);
        // One that ends takes its own time of the budget, not the rest.
        let budget = patient(&cold);
        assert_eq!(budget.read(|| 7).await, Ok(7));
        assert_eq!(budget.read(|| 8).await, Ok(8));
        let budget = ColdBudget::new(&cold);
        // A read that doesn't return in time: the query goes on.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        assert_eq!(
            budget
                .read(move || {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test synchronization channel where peer may already have exited"
                    )]
                    let _ = rx.recv();
                })
                .await,
            Err(Miss::Slow)
        );
        assert_eq!(cold.gate.in_flight(), 1);
        // It makes no more cold reads: the next one starts no thread.
        let started = Arc::new(AtomicUsize::new(0));
        let st = Arc::clone(&started);
        let again = budget
            .read(move || {
                st.fetch_add(1, Relaxed);
            })
            .await;
        assert_eq!(again, Err(Miss::Slow));
        assert_eq!(started.load(Relaxed), 0);
        assert_eq!(cold.gate.in_flight(), 1);
        // Another query has its own budget; the abandoned read still holds its slot.
        assert_eq!(patient(&cold).read(|| 2).await, Ok(2));
        assert_eq!(cold.gate.in_flight(), 1);
        drop(tx);
        drained(&cold).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_drive_fills_the_slots_and_later_queries_start_no_read() {
        let (cold, _c) = cold(50, 1000);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        // Every slot taken by a read that never returns.
        let mut waits = Vec::new();
        for _ in 0..COLD_SLOTS {
            let (cold, rx) = (Arc::clone(&cold), Arc::clone(&rx));
            waits.push(tokio::spawn(async move {
                ColdBudget::new(&cold)
                    .read(move || {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "test synchronization channel where peer may already have exited"
                        )]
                        let _ = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
                    })
                    .await
            }));
        }
        for w in waits {
            assert_eq!(w.await.unwrap(), Err(Miss::Slow));
        }
        assert_eq!(cold.gate.in_flight(), COLD_SLOTS);
        // The next queries are turned away, and none of their reads starts.
        let started = Arc::new(AtomicUsize::new(0));
        for _ in 0..100 {
            let st = Arc::clone(&started);
            let out = ColdBudget::new(&cold)
                .read(move || {
                    st.fetch_add(1, Relaxed);
                })
                .await;
            assert_eq!(out, Err(Miss::Busy));
        }
        assert_eq!(started.load(Relaxed), 0);
        assert_eq!(cold.gate.in_flight(), COLD_SLOTS);
        // The drive answers again: the slots come back and reads work.
        drop(tx);
        drained(&cold).await;
        assert_eq!(patient(&cold).read(|| 3).await, Ok(3));
    }
}
