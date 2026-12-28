//! How many queries an upstream gets at once. While a place is free, a query takes it at once. When all are
//! taken, each one that gets free goes to the query whose device has the fewest queries in flight at that
//! moment: a few devices whose questions stay unanswered can hold many places, but not the queue. While some
//! device floods, each may take a place only while at least as many are free as it has queries in flight. Some
//! so stay free for the others, who would wait for the flood's places otherwise: unanswered queries that began
//! together give them back together too, after two seconds.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;
use tokio::time::{Duration, Instant};

/// A refresh leaves this part of the places to the others: one of so many.
const REFRESH_LEAVES: usize = 16;
/// A device with more than this many in flight floods: half of what it may have by default, and more than the
/// devices of a home that wakes at once.
const FLOOD: u32 = 32;
/// How long a flood counts after its last such query: longer than all its queries can take to end.
const FLOOD_LASTS: Duration = Duration::from_secs(4);
/// What a second attempt counts more than a first. It waits behind those of any device that isn't flooding,
/// or it would take places from queries that have none yet, for an answer that may be on its way.
const HEDGE: u32 = 32;

/// How a query waits for an upstream.
#[derive(Clone, Debug, Default)]
pub struct Asker {
    /// While the group is down it fails at once instead of waiting for an upstream.
    pub fail_fast: bool,
    /// How many queries its device has in flight, as the device limiter counts them. None for the edge's
    /// own, such as a provider's host name.
    pub inflight: Arc<AtomicU32>,
    /// What counts on top of that.
    pub behind: u32,
}

impl Asker {
    /// A refresh in the background: nobody waits for it.
    pub fn refresh() -> Self {
        Self {
            behind: u32::MAX,
            ..Self::default()
        }
    }

    fn is_refresh(&self) -> bool {
        self.behind == u32::MAX
    }

    /// Its turn comes behind the first attempts of any device that isn't flooding.
    pub fn is_late(&self) -> bool {
        self.turn() > FLOOD
    }

    pub fn hedge(&self) -> Self {
        Self {
            behind: self.behind.saturating_add(HEDGE),
            ..self.clone()
        }
    }

    /// Whose turn it is when places are scarce: the lowest first.
    pub fn turn(&self) -> u32 {
        self.inflight.load(Relaxed).saturating_add(self.behind)
    }
}

struct Waiting {
    id: u64,
    asker: Asker,
    ready: oneshot::Sender<Place>,
}

struct State {
    limit: usize,
    taken: usize,
    flood_until: Option<Instant>,
    next_id: u64,
    /// In the order they came, so by their ids too.
    waiting: VecDeque<Waiting>,
}

pub struct Places(Mutex<State>);

impl Places {
    pub fn new(places: usize) -> Arc<Self> {
        Arc::new(Self(Mutex::new(State {
            limit: places,
            taken: 0,
            flood_until: None,
            next_id: 0,
            waiting: VecDeque::new(),
        })))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn limit(&self) -> usize {
        self.lock().limit
    }

    /// Sets how many there are, as a server may allow more or fewer.
    pub fn resize(self: &Arc<Self>, places: usize) {
        let mut g = self.lock();
        if g.limit != places {
            g.limit = places;
            g.give(self);
        }
    }

    /// Waits for a place. Dropping the future leaves the queue.
    pub async fn take(self: &Arc<Self>, asker: Asker) -> Place {
        let (ready, place) = oneshot::channel();
        let id = {
            let mut g = self.lock();
            if asker.inflight.load(Relaxed) > FLOOD {
                g.flood_until = Some(Instant::now() + FLOOD_LASTS);
            }
            if g.has_place_for(&asker) {
                g.taken += 1;
                return Place(Some(Arc::clone(self)));
            }
            let id = g.next_id;
            g.next_id += 1;
            g.waiting.push_back(Waiting { id, asker, ready });
            id
        };
        let _leave = Leave { places: self, id };
        // Only this future takes its entry out without a place.
        place.await.unwrap_or(Place(None))
    }
}

impl State {
    fn has_place_for(&self, asker: &Asker) -> bool {
        let free = self.limit.saturating_sub(self.taken);
        let needed = if asker.is_refresh() {
            self.limit / REFRESH_LEAVES + 1
        } else if self.flood_until.is_some_and(|t| Instant::now() < t) {
            // Never more than half, or one with more in flight than there are places would get none.
            (asker.turn() as usize).clamp(1, (self.limit / 2).max(1))
        } else {
            1
        };
        free >= needed
    }

    /// Gives the free places to those that wait.
    fn give(&mut self, places: &Arc<Places>) {
        while self.taken < self.limit {
            let first = (self.waiting.iter().enumerate()).min_by_key(|(_, w)| w.asker.turn());
            let at = first
                .filter(|(_, w)| self.has_place_for(&w.asker))
                .map(|(at, _)| at);
            let Some(next) = at.and_then(|at| self.waiting.remove(at)) else {
                return;
            };
            match next.ready.send(Place(Some(Arc::clone(places)))) {
                Ok(()) => self.taken += 1,
                // It gave up just now.
                Err(mut place) => place.0 = None,
            }
        }
    }
}

/// Takes a query that gave up out of the queue.
struct Leave<'a> {
    places: &'a Places,
    id: u64,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        let waiting = &mut self.places.lock().waiting;
        if let Ok(at) = waiting.binary_search_by_key(&self.id, |w| w.id) {
            waiting.remove(at);
        }
    }
}

/// One place, given on when dropped.
pub struct Place(Option<Arc<Places>>);

impl Drop for Place {
    fn drop(&mut self) {
        let Some(places) = self.0.take() else { return };
        let mut g = places.lock();
        g.taken -= 1;
        g.give(&places);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    fn asker_of(inflight: Arc<AtomicU32>) -> Asker {
        Asker {
            inflight,
            ..Asker::default()
        }
    }

    fn device(inflight: u32) -> (Arc<AtomicU32>, Asker) {
        let n = Arc::new(AtomicU32::new(inflight));
        (Arc::clone(&n), asker_of(n))
    }

    #[test]
    fn a_flooding_device_a_second_attempt_and_a_refresh_come_late() {
        for (inflight, late) in [(0, false), (FLOOD, false), (FLOOD + 1, true)] {
            assert_eq!(device(inflight).1.is_late(), late, "{inflight}");
        }
        assert!(device(1).1.hedge().is_late());
        assert!(Asker::refresh().is_late());
    }

    #[test]
    fn a_free_place_goes_to_the_device_with_the_fewest_queries() {
        let places = Places::new(2);
        let (busy, busy_asker) = device(30);
        let held: Vec<Place> = (0..2)
            .map(|_| places.take(busy_asker.clone()).now_or_never().unwrap())
            .collect();
        let mut more = Box::pin(places.take(busy_asker));
        let mut refresh = Box::pin(places.take(Asker::refresh()));
        let (_, one) = device(1);
        let mut one = Box::pin(places.take(one));
        let mut gone = Box::pin(places.take(Asker::default()));
        assert!((&mut more).now_or_never().is_none());
        assert!((&mut refresh).now_or_never().is_none());
        assert!((&mut one).now_or_never().is_none());
        assert!((&mut gone).now_or_never().is_none());
        // A query that gives up leaves the queue.
        drop(gone);
        let mut held = held.into_iter();
        drop(held.next());
        assert!((&mut more).now_or_never().is_none());
        let one = (&mut one).now_or_never().expect("the next free place");
        // What counts is how many the device has now, not when it came.
        let (_, two) = device(2);
        let mut two = Box::pin(places.take(two));
        assert!((&mut two).now_or_never().is_none());
        busy.store(1, Relaxed);
        drop(one);
        let more = (&mut more).now_or_never().expect("the fewest now");
        // A place given to a query that gives up before it takes it goes on.
        drop(more);
        drop(two);
        assert!((&mut refresh).now_or_never().is_some());
        // More places than before are given out at once.
        let mut held: Vec<Place> = held.collect();
        held.push(
            places
                .take(Asker::default())
                .now_or_never()
                .expect("a free place"),
        );
        let mut last = Box::pin(places.take(Asker::refresh()));
        assert!((&mut last).now_or_never().is_none());
        places.resize(3);
        assert!((&mut last).now_or_never().is_some());
        drop(held);
        assert_eq!(places.lock().taken, 0);
        assert!(places.lock().waiting.is_empty());
    }

    use tokio::time::{sleep, timeout};

    const ATTEMPT: Duration = Duration::from_secs(2);

    /// A query of a device: waits for a place, then for `answer`, at most [`ATTEMPT`] in all. Returns how
    /// long it waited for its place, if it got its answer.
    async fn query(
        places: &Arc<Places>,
        device: &Arc<AtomicU32>,
        asker: Asker,
        answer: Duration,
    ) -> Option<Duration> {
        device.fetch_add(1, Relaxed);
        let start = Instant::now();
        let waited = timeout(ATTEMPT, async {
            let _place = places.take(asker).await;
            let waited = start.elapsed();
            // flaky-ok: the clock is paused
            sleep(answer).await;
            waited
        });
        let waited = waited.await.ok();
        device.fetch_sub(1, Relaxed);
        waited
    }

    /// `devices` keep 64 queries each waiting for answers that never come, all in step or (`apart`) not. Returns
    /// the longest that a query of another device waits for its place meanwhile, which asks `page` names at once.
    async fn longest_wait_beside_unanswered(
        places: usize,
        devices: usize,
        apart: bool,
        page: usize,
        asker: fn(&Arc<AtomicU32>) -> Asker,
    ) -> Duration {
        let places = Places::new(places);
        let devices: Vec<Arc<AtomicU32>> = (0..devices).map(|_| Arc::default()).collect();
        for i in 0..devices.len() * 64 {
            let device = Arc::clone(&devices[i % devices.len()]);
            let places = Arc::clone(&places);
            tokio::spawn(async move {
                // flaky-ok: the clock is paused
                sleep(Duration::from_millis(if apart {
                    i as u64 * 7 % 2_000
                } else {
                    0
                }))
                .await;
                loop {
                    query(&places, &device, asker(&device), Duration::MAX).await;
                    // All that end together are gone before the next ones come.
                    // flaky-ok: the clock is paused
                    sleep(Duration::from_millis(1)).await;
                }
            });
        }
        let other = Arc::default();
        let mut longest = Duration::ZERO;
        // flaky-ok: the clock is paused
        sleep(ATTEMPT * 2).await;
        for _ in 0..25 {
            let names = (0..page).map(|_| query(&places, &other, asker(&other), Duration::from_millis(20)));
            for waited in futures_util::future::join_all(names).await {
                longest = longest.max(waited.unwrap_or(ATTEMPT));
            }
            // flaky-ok: the clock is paused
            sleep(Duration::from_millis(100)).await;
        }
        longest
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_queries_of_some_devices_leave_the_others_their_places() {
        let by_device = |device: &Arc<AtomicU32>| asker_of(Arc::clone(device));
        for (places, devices, apart, page) in [
            (512, 8, false, 1),
            (512, 12, false, 1),
            (512, 12, true, 10),
            (128, 2, false, 10),
            (128, 4, false, 1),
            (128, 4, true, 10),
        ] {
            let ordered = longest_wait_beside_unanswered(places, devices, apart, page, by_device).await;
            assert!(
                ordered < Duration::from_millis(100),
                "{places} places, {devices} devices, apart: {apart}, {page} names: {ordered:?}"
            );
        }
        let as_they_came = longest_wait_beside_unanswered(512, 12, true, 1, |_| Asker::default()).await;
        assert!(as_they_came > Duration::from_millis(500), "{as_they_came:?}");
    }

    /// A second attempt waits behind the first ones of other devices, but not behind a flood.
    #[test]
    fn second_attempts_come_after_first_ones() {
        let now = |n: u32| (device(n).1.turn(), device(n).1.hedge().turn());
        assert!(now(1).1 > now(30).0);
        assert!(now(1).1 < now(64).0);
    }

    /// In a flood a device takes a place only while as many are free as it has queries in flight, so a page
    /// load finds some. Without one, all are taken, but for those that a refresh leaves.
    #[test]
    fn a_flood_leaves_places_to_the_others() {
        for (places, one, taken) in [
            (128, device(30).1, 128),
            (128, device(64).1, 65),
            (128, Asker::refresh(), 120),
            // More queries in flight than places.
            (128, device(200).1, 65),
            (3, device(64).1, 3),
            (1, device(64).1.hedge(), 1),
        ] {
            let places = Places::new(places);
            let held: Vec<Place> = std::iter::from_fn(|| places.take(one.clone()).now_or_never()).collect();
            assert_eq!(held.len(), taken, "{one:?}");
        }
    }

    /// All devices of a busy home ask at once, and an answer takes 200 ms.
    #[tokio::test(start_paused = true)]
    async fn many_devices_that_ask_at_once_all_get_their_answers() {
        let places = Places::new(512);
        let devices: Vec<Arc<AtomicU32>> = (0..100).map(|_| Arc::default()).collect();
        let queries = devices.iter().flat_map(|device| {
            (0..30).map(|_| {
                query(
                    &places,
                    device,
                    asker_of(Arc::clone(device)),
                    Duration::from_millis(200),
                )
            })
        });
        let answered = futures_util::future::join_all(queries).await;
        assert_eq!(answered.iter().flatten().count(), 3_000);
    }
}
