//! Cache-or-upstream resolution (edge.md §6, §8): coalescing of identical in-flight queries
//! (qname, qtype, qclass, upstream DO, CD, group with its generation: the cache key), cache
//! inserts, prefetch and the optimistic refresh. A query never joins work started for an older
//! generation of its group (servers a config changed or removed), nor work started before the
//! last cache flush (issue #174): in-flight work is keyed by the cache key and the flush epoch it
//! started in, and its answer is cached only if no flush came since ([`DnsCache::insert`]).
//!
//! The coalesced work runs in a task of its own, so a client that goes away never cancels it for
//! the others; every waiter gets the same answer. Coalesced work never withholds an upstream's
//! stale (EDE 3) answer: each waiter that set DO retries on its own when it gets one (edge.md §7
//! step 3).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

use tokio::sync::watch;

use picket_wire::{CacheValue, WireName};

use super::cache::{CacheKey, DnsCache, Entry, KeyRef, RefreshGuard};
use super::limits::has_room;
use super::trace::Trace;
use super::upstream::places::Asker;
use super::upstream::{Cause, Failure, Group, ResolveRequest, UpstreamPool};
use std::sync::PoisonError;

/// Most distinct resolutions at once, among them refreshes and those that nobody waits for any more. When few
/// places are left, a device may have no more queries in flight than those, and refreshes come another time.
pub const MAX_INFLIGHT: u32 = 4096;

/// A fresh upstream answer.
#[derive(Debug)]
pub struct Fetched {
    pub entry: Arc<Entry>,
    pub rtt_ms: u32,
}

pub type FetchResult = Result<Arc<Fetched>, Failure>;

/// Work in flight: the cache key, the flush epoch the work started in, whether it fails fast and whether its
/// turn comes late. A query that fails fast never waits for one that doesn't, nor a quiet device's for a
/// refresh or for one of a device with many in flight.
type FlightKey = (CacheKey, u64, bool, bool);

/// The resolver.
pub struct Resolver {
    pub cache: DnsCache,
    pub pool: Arc<UpstreamPool>,
    inflight: Mutex<HashMap<FlightKey, watch::Receiver<Option<FetchResult>>>>,
}

impl Resolver {
    pub fn new(cache: DnsCache, pool: Arc<UpstreamPool>) -> Arc<Self> {
        Arc::new(Self {
            cache,
            pool,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    fn request(key: &CacheKey, group: Arc<Group>, exclude: Option<Arc<str>>, asker: Asker) -> ResolveRequest {
        ResolveRequest {
            group,
            qname: name_of(key).unwrap_or_else(WireName::root),
            qtype: key.qtype,
            qclass: key.qclass,
            do_up: key.do_up,
            cd: key.cd,
            reject_stale: exclude.is_some(),
            exclude,
            asker,
        }
    }

    /// Resolves `key` upstream through `group` (the one whose generation the key names) for work
    /// started in flush epoch `epoch`, caching the answer.
    async fn run(
        self: &Arc<Self>,
        key: &CacheKey,
        epoch: u64,
        group: Arc<Group>,
        exclude: Option<Arc<str>>,
        asker: Asker,
        trace: Trace<'_>,
    ) -> FetchResult {
        let req = Self::request(key, group, exclude, asker);
        let r = self.pool.resolve_traced(&req, trace).await?;
        #[expect(
            clippy::disallowed_methods,
            reason = "CacheValue::new records wall-clock fetch time as SystemTime"
        )]
        let value = CacheValue::new(r.answer, SystemTime::now(), Instant::now());
        let entry = Arc::new(Entry::new(value, r.upstream, epoch));
        self.cache.insert(key.clone(), Arc::clone(&entry));
        Ok(Arc::new(Fetched {
            entry,
            rtt_ms: u32::try_from(r.rtt.as_millis()).unwrap_or(u32::MAX),
        }))
    }

    /// Resolves `key` upstream through `group`, as the query's snapshot holds it (#153 §3.6),
    /// joining identical work in flight since the last flush (the key names the group's
    /// generation).
    pub async fn fetch(self: &Arc<Self>, key: &KeyRef<'_>, group: &Arc<Group>) -> FetchResult {
        self.fetch_traced(key, group, Asker::default(), Trace::default())
            .await
    }

    pub(super) async fn fetch_traced(
        self: &Arc<Self>,
        key: &KeyRef<'_>,
        group: &Arc<Group>,
        asker: Asker,
        trace: Trace<'_>,
    ) -> FetchResult {
        let span = trace.begin("resolution", Some(&group.id));
        let attempts = span.children();
        let mut detached = None;
        let (fail_fast, late) = (asker.fail_fast, asker.is_late());
        let owned: FlightKey = (key.to_owned(), self.cache.epoch(), fail_fast, late);
        let waiting = {
            let mut map = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rx) = map.get(&owned) {
                span.attr(|s| s.role = Some("shared_wait".into()));
                Some(rx.clone())
            } else if !has_room(
                asker.turn(),
                map.len().try_into().unwrap_or(u32::MAX),
                MAX_INFLIGHT,
            ) {
                None
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(owned.clone(), rx.clone());
                let me = Arc::clone(self);
                let k = owned.clone();
                let g = Arc::clone(group);
                detached = attempts.detached();
                let capture = detached.clone();
                tokio::spawn(async move {
                    // Removed however the task ends, a panic included, so a key never stays
                    // stuck in flight.
                    struct Done(Arc<Resolver>, FlightKey);
                    impl Drop for Done {
                        fn drop(&mut self) {
                            self.0
                                .inflight
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .remove(&self.1);
                        }
                    }
                    let _done = Done(Arc::clone(&me), k.clone());
                    let r = me
                        .run(&k.0, k.1, g, None, asker, Trace::root(capture.as_deref()))
                        .await;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = tx.send(Some(r));
                });
                Some(rx)
            }
        };
        let result = match waiting {
            None => Err(Failure { cause: Cause::Busy }),
            Some(mut rx) => {
                let r = rx.wait_for(|v| v.is_some()).await.ok().and_then(|v| v.clone());
                if let Some(capture) = detached {
                    attempts.append_attempts(&capture);
                }
                r.unwrap_or(Err(Failure {
                    cause: Cause::Timeout,
                }))
            }
        };
        span.end(result.as_ref().map_or_else(|e| e.cause.as_str(), |_| "answer"));
        result
    }

    pub(super) async fn fetch_fresh_traced(
        self: &Arc<Self>,
        key: &KeyRef<'_>,
        group: &Arc<Group>,
        exclude: Arc<str>,
        asker: Asker,
        trace: Trace<'_>,
    ) -> FetchResult {
        let span = trace.begin("resolution", Some(&group.id));
        span.attr(|s| s.role = Some("stale_retry".into()));
        let result = self
            .run(
                &key.to_owned(),
                self.cache.epoch(),
                Arc::clone(group),
                Some(exclude),
                asker,
                span.children(),
            )
            .await;
        span.end(result.as_ref().map_or_else(|e| e.cause.as_str(), |_| "answer"));
        result
    }

    /// Refreshes `key` through `group` in the background (prefetch, optimistic refresh), holding
    /// the entry's refresh slot until the refresh ends, whatever its outcome (edge.md §8).
    pub fn refresh(self: &Arc<Self>, key: CacheKey, group: Arc<Group>, slot: RefreshGuard) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let _slot = slot;
            let k = KeyRef {
                name: &key.name,
                qtype: key.qtype,
                qclass: key.qclass,
                do_up: key.do_up,
                cd: key.cd,
                group: &key.group,
                generation: key.generation,
            };
            let asker = Asker::refresh();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort background cache refresh"
            )]
            let _ = me.fetch_traced(&k, &group, asker, Trace::default()).await;
        });
    }
}

fn name_of(key: &CacheKey) -> Option<WireName> {
    // The key holds a name this crate wrote from a checked query or answer.
    let mut labels: smallvec::SmallVec<[&[u8]; 16]> = smallvec::SmallVec::new();
    let mut at = 0usize;
    loop {
        let len = usize::from(*key.name.get(at)?);
        if len == 0 {
            break;
        }
        labels.push(key.name.get(at + 1..at + 1 + len)?);
        at += 1 + len;
    }
    WireName::from_labels(labels).ok()
}
