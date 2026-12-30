//! The DNS cache (edge.md §8): a byte-bounded S3-FIFO (`quick_cache` with a byte weigher,
//! default 8 MiB) of validated wire answers.
//!
//! - **Key:** (qname lowercase, qtype, qclass, upstream DO, CD, upstream group). The client's DO
//!   isn't in it, so one signed answer serves clients with and without DO. The group is its id
//!   plus its generation, which changes whenever the group's upstreams or their settings change
//!   ([`super::upstream::Group::generation`]), so answers from servers a config removed are never served
//!   or joined again (edge.md §6, §8, §13); they age out of the cache.
//! - **Value:** picket-wire's [`CacheValue`] (both encoded copies, TTL offsets, facts) plus the
//!   answer's `answer` log record, shared with every buffered `q` record that references it.
//! - Profile-independent: filtering runs per query. Negative answers cache per RFC 2308; answers
//!   that may not be cached (TC, EDE 3 or 19, other rcodes, TTL 0) aren't inserted; one that is
//!   the upstream's current word all the same removes the older entry ([`DnsCache::insert`]).
//! - Expired entries stay until evicted or [`CacheSettings::stale_max_s`] past expiry, for
//!   optimistic serving (positive answers only) and for stale answers when every upstream fails
//!   (RFC 8767), negative ones included: an NXDOMAIN with EDE 19 (RFC 8914 §4.20), anything else
//!   with EDE 3. A DO client never gets a stale answer.
//! - **Prefetch:** an entry with `prefetch_min_hits` hits served during its last 10 % of TTL is
//!   refreshed in the background.
//! - **Background refreshes** (prefetch, the optimistic refresh) run one at a time per entry
//!   ([`Entry::try_refresh`]); the flag clears when the refresh ends however it ends, so a failed
//!   or uncacheable refresh doesn't pin the entry (AdGuard Home's `cache_optimistic` refreshes
//!   on each stale serve, single-flighted per key).
//! - **Flush** (`flush.dns`, issue #174): the cache's flush epoch ([`DnsCache::epoch`]) advances,
//!   then the entries go. Every entry carries the epoch its upstream work started in: one from
//!   an older epoch is never inserted and, if it raced in while the flush ran, is a miss. Work
//!   in flight is never joined across a flush ([`super::resolve`]), so an answer the operator
//!   flushed can't come back from a lookup that started before the flush. picket-lookup's RAM
//!   tier flushes the same way.

use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicU32, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::time::Instant;

use arc_swap::ArcSwap;
use quick_cache::{Equivalent, Weighter};
use smallvec::SmallVec;

use picket_api::edge_config::CacheSettings;
use picket_wire::types::rcode;
use picket_wire::{CacheValue, NameRef};

use crate::logs::{Answer, AnswerSlot};

/// The cache key (edge.md §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheKey {
    /// Lowercase wire name.
    pub name: SmallVec<[u8; 32]>,
    pub qtype: u16,
    pub qclass: u16,
    pub do_up: bool,
    pub cd: bool,
    pub group: Arc<str>,
    /// The group's generation.
    pub generation: u64,
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, h: &mut H) {
        KeyRef {
            name: &self.name,
            qtype: self.qtype,
            qclass: self.qclass,
            do_up: self.do_up,
            cd: self.cd,
            group: &self.group,
            generation: self.generation,
        }
        .hash(h)
    }
}

/// A borrowed key: looks entries up without building an owned key (no allocation).
#[derive(Clone, Copy, Debug)]
pub struct KeyRef<'a> {
    pub name: &'a [u8],
    pub qtype: u16,
    pub qclass: u16,
    pub do_up: bool,
    pub cd: bool,
    pub group: &'a str,
    pub generation: u64,
}

impl Hash for KeyRef<'_> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.name.hash(h);
        self.qtype.hash(h);
        self.qclass.hash(h);
        self.do_up.hash(h);
        self.cd.hash(h);
        self.group.hash(h);
        self.generation.hash(h);
    }
}

impl Equivalent<CacheKey> for KeyRef<'_> {
    fn equivalent(&self, k: &CacheKey) -> bool {
        self.qtype == k.qtype
            && self.qclass == k.qclass
            && self.do_up == k.do_up
            && self.cd == k.cd
            && self.generation == k.generation
            && self.name == k.name.as_slice()
            && self.group == &*k.group
    }
}

impl<'a> KeyRef<'a> {
    pub fn new(
        name: NameRef<'a>,
        qtype: u16,
        qclass: u16,
        do_up: bool,
        cd: bool,
        group: &'a str,
        generation: u64,
    ) -> Self {
        Self {
            name: name.wire(),
            qtype,
            qclass,
            do_up,
            cd,
            group,
            generation,
        }
    }

    pub fn to_owned(&self) -> CacheKey {
        CacheKey {
            name: SmallVec::from_slice(self.name),
            qtype: self.qtype,
            qclass: self.qclass,
            do_up: self.do_up,
            cd: self.cd,
            group: self.group.into(),
            generation: self.generation,
        }
    }
}

/// One cached (or just fetched) upstream answer.
#[derive(Debug)]
pub struct Entry {
    pub value: CacheValue,
    /// The `answer` record, or `None` when it was over 4 KiB (never sent).
    pub answer: Option<Arc<Answer>>,
    pub upstream: Arc<str>,
    /// Hits served during the last 10 % of the TTL.
    late_hits: AtomicU32,
    /// A background refresh (prefetch or optimistic) of this entry is in flight.
    refreshing: AtomicBool,
    weight: u32,
    /// The cache's flush epoch when the upstream work for this answer started.
    epoch: u64,
}

impl Entry {
    /// An entry for `value` from `upstream`, fetched by work that started in flush epoch `epoch`
    /// ([`DnsCache::epoch`]).
    pub fn new(value: CacheValue, upstream: Arc<str>, epoch: u64) -> Self {
        let answer = Answer::new(bytes::Bytes::copy_from_slice(value.wire()));
        let weight = value
            .weight()
            .saturating_add(answer.as_ref().map_or(0, |a| a.wire.len() + 64))
            .saturating_add(std::mem::size_of::<Entry>());
        let weight = u32::try_from(weight).unwrap_or(u32::MAX);
        Self {
            value,
            answer,
            upstream,
            late_hits: AtomicU32::new(0),
            refreshing: AtomicBool::new(false),
            weight,
            epoch,
        }
    }

    /// What a `q` record carries for this answer.
    pub fn slot(&self) -> AnswerSlot {
        match &self.answer {
            Some(a) => AnswerSlot::Attached(Arc::clone(a)),
            None => AnswerSlot::Oversized,
        }
    }

    pub fn ttl(&self) -> u32 {
        self.value.ttl().unwrap_or(0)
    }

    /// The entry's age at `now` in whole seconds, while it may still be served: within its TTL,
    /// or less than `stale_max_s` past it.
    pub fn servable_age(&self, now: Instant, stale_max_s: u32) -> Option<u32> {
        let age = self.value.age_s(now);
        (u64::from(age) < u64::from(self.ttl()) + u64::from(stale_max_s)).then_some(age)
    }

    /// Counts a hit served `elapsed` after the answer arrived; true when the entry is due for a
    /// prefetch: `min_hits` hits during the last 10 % of its TTL (edge.md §8). The caller then
    /// starts one with [`Self::try_refresh`].
    pub fn note_hit(&self, elapsed: std::time::Duration, min_hits: u32) -> bool {
        let ttl_ms = u128::from(self.ttl()) * 1000;
        if ttl_ms == 0 || elapsed.as_millis() * 10 < ttl_ms * 9 {
            return false;
        }
        let hits = self.late_hits.fetch_add(1, Relaxed).saturating_add(1);
        hits >= min_hits
    }

    /// Claims this entry's one background refresh slot; `None` while a refresh is in flight. The
    /// slot is given back when the guard drops, when the refresh ends.
    pub fn try_refresh(self: &Arc<Self>) -> Option<RefreshGuard> {
        (!self.refreshing.swap(true, AcqRel)).then(|| RefreshGuard(Arc::clone(self)))
    }
}

/// An entry's background refresh in flight ([`Entry::try_refresh`]).
#[derive(Debug)]
pub struct RefreshGuard(Arc<Entry>);

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.0.refreshing.store(false, Release);
    }
}

#[derive(Clone, Copy, Default)]
struct ByBytes;

impl Weighter<CacheKey, Arc<Entry>> for ByBytes {
    fn weight(&self, k: &CacheKey, v: &Arc<Entry>) -> u64 {
        u64::from(v.weight) + k.name.len() as u64 + k.group.len() as u64 + 64
    }
}

/// What a lookup found.
#[derive(Debug)]
pub enum Lookup {
    /// Within its TTL; `age` in whole seconds.
    Fresh {
        entry: Arc<Entry>,
        age: u32,
    },
    /// Past its TTL but within `stale_max`: servable optimistically or after failures.
    Expired {
        entry: Arc<Entry>,
        age: u32,
    },
    Miss,
}

/// The cache.
pub struct DnsCache {
    cache: quick_cache::sync::Cache<CacheKey, Arc<Entry>, ByBytes>,
    settings: ArcSwap<CacheSettings>,
    /// Advanced by every flush.
    epoch: AtomicU64,
}

const MIB: u64 = 1 << 20;

/// The share of the cache for answers asked for again; new ones have the rest. With
/// `quick_cache`'s own 0.97, a full cache drops a new answer before its second question: a dropped
/// answer that is fetched again counts as asked for again, and takes its room from the new ones.
/// 0.85 keeps most new answers even after many dropped ones came back, for at most 1 point of the
/// hit rate of popular names (`docs/benchmarks/cache-new-names.md`).
const HOT_SHARE: f64 = 0.85;

impl DnsCache {
    #[expect(clippy::expect_used, reason = "build fails only without a weight capacity")]
    pub fn new(settings: CacheSettings) -> Self {
        let cap = u64::from(settings.size_mib.max(1)) * MIB;
        let options = quick_cache::OptionsBuilder::new()
            .estimated_items_capacity((cap / 1024) as usize)
            .weight_capacity(cap)
            .hot_allocation(HOT_SHARE)
            .build()
            .expect("a weight capacity is set");
        Self {
            cache: quick_cache::sync::Cache::with_options(
                options,
                ByBytes,
                Default::default(),
                Default::default(),
            ),
            settings: ArcSwap::from_pointee(settings),
            epoch: AtomicU64::new(0),
        }
    }

    /// The flush epoch: work that starts now stamps its entry with it ([`Entry::new`]).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Acquire)
    }

    pub fn settings(&self) -> Arc<CacheSettings> {
        self.settings.load_full()
    }

    /// Applies new settings (the size is changed in place; entries stay).
    pub fn configure(&self, s: CacheSettings) {
        let old = self.settings.load();
        if old.size_mib != s.size_mib {
            self.cache.set_capacity(u64::from(s.size_mib.max(1)) * MIB);
        }
        self.settings.store(Arc::new(s));
    }

    /// Looks `key` up at `now`. An entry past its TTL is servable while within `stale_max_s` (the
    /// caller's: a query's from the runtime its snapshot holds, #153 §3.6), and dropped after.
    pub fn get(&self, key: &KeyRef<'_>, now: Instant, stale_max_s: u32) -> Lookup {
        let Some(entry) = self.cache.get(key) else {
            return Lookup::Miss;
        };
        self.classify_entry(key, entry, self.epoch(), now, stale_max_s)
    }

    fn classify_entry(
        &self,
        key: &KeyRef<'_>,
        entry: Arc<Entry>,
        epoch: u64,
        now: Instant,
        stale_max_s: u32,
    ) -> Lookup {
        if entry.epoch == epoch
            && let Some(age) = entry.servable_age(now, stale_max_s)
        {
            return if age < entry.ttl() {
                Lookup::Fresh { entry, age }
            } else {
                Lookup::Expired { entry, age }
            };
        }
        // A flush or refresh can replace the entry between reading it and deciding to evict it.
        self.cache.remove_if(key, |current| Arc::ptr_eq(current, &entry));
        Lookup::Miss
    }

    /// Takes a new answer from work started since the last flush: one that may be cached replaces
    /// the entry. One that may not (TTL 0, a denial without an SOA) removes the entry it is newer
    /// than, which would otherwise be served stale until `stale_max_s`. An error says nothing
    /// about the entry, and an upstream's stale answer nothing newer: both leave it.
    pub fn insert(&self, key: CacheKey, entry: Arc<Entry>) {
        if entry.epoch != self.epoch() {
            return;
        }
        if entry.value.is_cacheable() {
            self.cache.insert(key, entry);
        } else if matches!(entry.value.rcode(), rcode::NOERROR | rcode::NXDOMAIN)
            && !entry.value.facts().stale
        {
            self.cache.remove_if(&key, |old| {
                old.value.received_mono() <= entry.value.received_mono()
            });
        }
    }

    /// `flush.dns`: the epoch first, so work in flight can't insert after the entries go.
    pub fn flush(&self) {
        self.epoch.fetch_add(1, AcqRel);
        self.cache.clear();
    }

    pub fn len(&self) -> usize {
        self.cache.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cache.len() == 0
    }

    pub fn weight(&self) -> u64 {
        self.cache.weight()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `www.example. 300 IN A 192.0.2.1`, as a logged answer.
    fn value(received: Instant) -> CacheValue {
        let mut w = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        w.extend_from_slice(b"\x03www\x07example\x00\x00\x01\x00\x01");
        w.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, 1]);
        CacheValue::from_logged_wire(&w, std::time::SystemTime::now(), received).unwrap()
    }

    /// Two keys can have the same hash, so the comparison alone keeps an answer from another question.
    #[test]
    fn a_key_equals_only_the_same_question() {
        let (name, other) = (b"\x01a\x04test\x00", b"\x01b\x04test\x00");
        let key = KeyRef {
            name,
            qtype: 1,
            qclass: 1,
            do_up: false,
            cd: false,
            group: "g",
            generation: 0,
        };
        assert!(key.equivalent(&key.to_owned()));
        for differs in [
            KeyRef { name: other, ..key },
            KeyRef { qtype: 28, ..key },
            KeyRef { qclass: 3, ..key },
            KeyRef { do_up: true, ..key },
            KeyRef { cd: true, ..key },
            KeyRef { group: "h", ..key },
            KeyRef { generation: 1, ..key },
        ] {
            assert!(!key.equivalent(&differs.to_owned()), "{differs:?}");
        }
    }

    /// Issue #174: an entry from work that started before a flush, inserted while the flush ran,
    /// is a miss and is removed when read, so it stops counting toward the cache's size; a
    /// current entry under the same key is kept.
    #[test]
    fn an_entry_from_before_a_flush_is_removed_when_read() {
        let c = DnsCache::new(CacheSettings::default());
        let name = picket_wire::QName::from_text("www.example").unwrap();
        let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", 0);
        let old = Arc::new(Entry::new(value(Instant::now()), "up".into(), c.epoch()));
        c.flush();
        // The race: the epoch was checked before the flush, the insert landed after its clear.
        c.cache.insert(key.to_owned(), old);
        assert_eq!(c.len(), 1);
        assert!(matches!(c.get(&key, Instant::now(), 0), Lookup::Miss));
        assert_eq!((c.len(), c.weight()), (0, 0));
        // An entry from the current epoch is inserted and found.
        c.insert(
            key.to_owned(),
            Arc::new(Entry::new(value(Instant::now()), "up".into(), c.epoch())),
        );
        assert!(matches!(c.get(&key, Instant::now(), 0), Lookup::Fresh { .. }));
        assert_eq!(c.len(), 1);
    }

    /// Issue #142: a lookup that read an entry from before two flushes removes only that entry,
    /// not a replacement a newer lookup inserted after the second flush.
    #[test]
    fn an_older_lookup_leaves_a_newer_replacement_after_successive_flushes() {
        let c = DnsCache::new(CacheSettings::default());
        let name = picket_wire::QName::from_text("www.example").unwrap();
        let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", 0);
        let old = Arc::new(Entry::new(value(Instant::now()), "old".into(), c.epoch()));
        c.flush();
        // Inserted while the first flush ran; the older lookup reads it and sees epoch 1.
        c.cache.insert(key.to_owned(), Arc::clone(&old));
        let read = c.cache.get(&key).unwrap();
        let epoch = c.epoch();
        assert_ne!(read.epoch, epoch);
        // Before it removes what it read, another flush runs and a newer lookup replaces it.
        c.flush();
        let new = Arc::new(Entry::new(value(Instant::now()), "new".into(), c.epoch()));
        c.insert(key.to_owned(), Arc::clone(&new));
        let now = Instant::now();
        assert!(matches!(
            c.classify_entry(&key, read, epoch, now, 0),
            Lookup::Miss
        ));
        assert!(matches!(c.get(&key, now, 0), Lookup::Fresh { entry, .. } if Arc::ptr_eq(&entry, &new)));
    }

    /// An expired lookup past `stale_max` removes the entry it read, not a refreshed replacement.
    #[test]
    fn a_lapsed_read_leaves_a_refreshed_replacement() {
        let c = DnsCache::new(CacheSettings::default());
        let name = picket_wire::QName::from_text("www.example").unwrap();
        let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", 0);
        let received = Instant::now();
        let old = Arc::new(Entry::new(value(received), "old".into(), c.epoch()));
        let now = received + std::time::Duration::from_secs(u64::from(old.ttl()) + 1);
        c.insert(key.to_owned(), old);
        let read = c.cache.get(&key).unwrap();
        let epoch = c.epoch();
        let new = Arc::new(Entry::new(value(now), "new".into(), epoch));
        c.insert(key.to_owned(), Arc::clone(&new));
        assert!(matches!(
            c.classify_entry(&key, read, epoch, now, 0),
            Lookup::Miss
        ));
        assert!(matches!(c.get(&key, now, 0), Lookup::Fresh { entry, .. } if Arc::ptr_eq(&entry, &new)));
    }

    /// A full cache keeps a new answer until its second question, also after dropped answers came
    /// back and took their room from the new ones.
    #[test]
    fn a_full_cache_keeps_a_new_answer_for_its_second_question() {
        // Large enough that a shard has room for several new answers, however many cores there are.
        let c = DnsCache::new(CacheSettings {
            size_mib: 64,
            ..CacheSettings::default()
        });
        let now = Instant::now();
        let entry = Arc::new(Entry::new(value(now), "up".into(), c.epoch()));
        // Looks a name up as the resolver does: a miss is fetched and inserted.
        let ask = |i: usize| {
            let name = picket_wire::QName::from_text(&format!("n{i}.example")).unwrap();
            let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", 0);
            let hit = matches!(c.get(&key, now, 0), Lookup::Fresh { .. });
            if !hit {
                c.insert(key.to_owned(), Arc::clone(&entry));
            }
            hit
        };
        // Full of names asked once: the last ones are still new, those before them dropped.
        let mut asked = 0;
        while asked < 2 * c.len().max(1000) {
            ask(asked);
            asked += 1;
        }
        let full = c.len();
        let dropped = asked - full * 3 / 10;
        let back = (dropped - full / 25..dropped).filter(|i| !ask(*i)).count();
        assert!(back > full / 30, "{back} of {full} came back");

        let new = asked..asked + 50;
        assert_eq!(new.clone().filter(|i| ask(*i)).count(), 0);
        assert_eq!(new.filter(|i| ask(*i)).count(), 50);
    }

    /// #153 §3.6: how long an expired entry stays servable is the caller's `stale_max_s` (a
    /// query's, from the runtime its snapshot holds), not the setting the cache has now.
    #[test]
    fn an_expired_entry_is_servable_within_the_callers_stale_max() {
        let c = DnsCache::new(CacheSettings::default());
        let name = picket_wire::QName::from_text("www.example").unwrap();
        let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", 0);
        c.insert(
            key.to_owned(),
            Arc::new(Entry::new(value(Instant::now()), "up".into(), c.epoch())),
        );
        // Past its 300 s TTL.
        let later = Instant::now() + std::time::Duration::from_secs(301);
        assert!(matches!(c.get(&key, later, 10), Lookup::Expired { .. }));
        // The cache's own setting (a day) doesn't keep it: the caller's 0 drops it.
        assert_eq!(c.settings().stale_max_s, 86_400);
        assert!(matches!(c.get(&key, later, 0), Lookup::Miss));
        assert!(c.is_empty());
    }

    /// An entry is servable until `stale_max_s` past its 300 s TTL, and no longer at that instant.
    #[test]
    fn an_entry_is_servable_until_the_stale_deadline() {
        let received = Instant::now();
        let entry = Entry::new(value(received), "up".into(), 0);
        let age = |ms, stale_max_s| {
            entry.servable_age(received + std::time::Duration::from_millis(ms), stale_max_s)
        };
        assert_eq!(age(299_999, 0), Some(299), "within the TTL");
        assert_eq!(age(300_000, 0), None, "no stale window");
        assert_eq!(age(300_000, 10), Some(300));
        assert_eq!(age(309_999, 10), Some(309), "the window's last moment");
        assert_eq!(age(310_000, 10), None, "at the deadline");
        assert_eq!(age(400_000, 10), None, "past it");
    }

    /// An answer for `www.example. IN A`: `rcode`, an address with the TTL `ttl` if given, and an
    /// OPT with EDE 3 (Stale Answer) if `stale`.
    fn answer(rcode: u8, ttl: Option<u32>, stale: bool, received: Instant) -> CacheValue {
        let (an, ar) = (u8::from(ttl.is_some()), u8::from(stale));
        let mut w = vec![0, 1, 0x81, 0x80 | rcode, 0, 1, 0, an, 0, 0, 0, ar];
        w.extend_from_slice(b"\x03www\x07example\x00\x00\x01\x00\x01");
        if let Some(ttl) = ttl {
            w.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
            w.extend_from_slice(&ttl.to_be_bytes());
            w.extend_from_slice(&[0, 4, 192, 0, 2, 9]);
        }
        if stale {
            w.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 15, 0, 2, 0, 3]);
        }
        CacheValue::from_logged_wire(&w, std::time::SystemTime::now(), received).unwrap()
    }

    /// Issue #2500: a new answer that can't be cached takes the old entry away, so an expired
    /// record isn't served again and again. Only the upstream's own word does: not a SERVFAIL,
    /// not its stale answer, not an answer older than the entry or from before a flush.
    #[test]
    fn an_answer_that_cannot_be_cached_removes_the_older_entry() {
        let name = picket_wire::QName::from_text("www.example").unwrap();
        let key = KeyRef::new(name.as_name(), 1, 1, false, false, "g", 0);
        let then = Instant::now();
        let later = then + std::time::Duration::from_secs(301);
        // (what, the new answer, whether a flush came since its work started, the entry stays)
        let cases = [
            ("TTL 0", answer(0, Some(0), false, later), false, false),
            (
                "NXDOMAIN without an SOA",
                answer(3, None, false, later),
                false,
                false,
            ),
            (
                "NODATA without an SOA",
                answer(0, None, false, later),
                false,
                false,
            ),
            ("SERVFAIL", answer(2, None, false, later), false, true),
            ("a stale answer", answer(0, Some(30), true, later), false, true),
            ("from before a flush", answer(3, None, false, later), true, true),
            ("older than the entry", answer(3, None, false, then), false, true),
        ];
        for (what, new, flushed, stays) in cases {
            assert!(!new.is_cacheable(), "{what}");
            let c = DnsCache::new(CacheSettings::default());
            let started = c.epoch();
            if flushed {
                c.flush();
            }
            let received = if what == "older than the entry" {
                later
            } else {
                then
            };
            c.insert(
                key.to_owned(),
                Arc::new(Entry::new(value(received), "up".into(), c.epoch())),
            );
            c.insert(key.to_owned(), Arc::new(Entry::new(new, "up".into(), started)));
            assert_eq!(c.len(), usize::from(stays), "{what}");
        }
    }
}
