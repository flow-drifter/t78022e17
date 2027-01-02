//! The edge's RAM tier (edge.md §10, providers.md §4 "Verdict cache"): S3-FIFO (`quick_cache`)
//! with a byte weigher, at most `cache.max_mib`. Each entry holds the result, `obtained_at`, the
//! `cache_generation` it was obtained under and the flush epoch; expiry is computed at each read
//! from the provider's current TTLs, so an edited TTL applies at once. Hits don't extend it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use picket_api::edge_config::VerdictCacheSettings;
use picket_api::time::Timestamp;
use quick_cache::sync::Cache;
use quick_cache::{DefaultHashBuilder, Lifecycle, OptionsBuilder, Weighter};
use tokio::time::Instant;

use super::outcome::{ErrorKind, StoredVerdict};

/// The TTL cap (providers.md §4): 30 days.
pub const TTL_CAP: Duration = Duration::from_secs(30 * 86_400);
/// A hard cap on `cache.max_mib` (README §2 "Bounded", "Untrusted input": core is untrusted as
/// the edge sees it). 32 times the default of 2 MiB and 4 times an edge's default
/// `verdict_budget_mib` (core.md §4), so no config core means is refused, while a broken or
/// hostile one can't size one provider's tier past it.
pub const MAX_RAM_MIB: u32 = 64;
/// Bytes per entry beyond its key's text and its value, so that a tier filled at its size stays
/// within `max_mib`: the key's pointer and length (16), the slot's hash, state and links (24), its
/// part of the slots kept spare (up to 28), the hash table and the memory of dropped keys (up to
/// about 20), and rounding. Measured in `docs/benchmarks/cache-new-names.md`. The tables keep
/// their size when the tier is emptied or made smaller.
const ENTRY_OVERHEAD: usize = 92;
/// The two counters in front of a reason's text.
const REASON_OVERHEAD: usize = 16;
/// The share of the tier for results asked for again; new ones have the rest. As in the edge's
/// DNS cache, `quick_cache`'s own 0.97 lets a full tier drop a new result before its second use:
/// a dropped one that comes back takes its room from the new ones
/// (`docs/benchmarks/cache-new-names.md`).
const HOT_SHARE: f64 = 0.85;

/// What an entry holds.
#[derive(Clone, Debug, PartialEq)]
pub enum RamResult {
    Verdict(StoredVerdict),
    /// An error from a call, cached for `error_ttl_s` (edge only).
    Error(ErrorKind),
}

#[derive(Clone, Debug)]
pub(crate) struct RamEntry {
    pub result: RamResult,
    /// When the provider answered (wall clock, for logs and verdict-set activation).
    pub obtained_at: Timestamp,
    /// The same moment on the monotonic clock, for expiry.
    pub obtained_mono: Instant,
    pub gen_key: u64,
    pub epoch: u64,
}

/// The TTL of a result under the current settings, capped at 30 days.
pub fn ttl_for(c: &VerdictCacheSettings, result: &RamResult) -> Duration {
    let s = match result {
        RamResult::Verdict(StoredVerdict::Block { .. }) => c.block_ttl_s,
        RamResult::Verdict(StoredVerdict::Clean) => c.clean_ttl_s,
        RamResult::Verdict(StoredVerdict::Unknown) => c.unknown_ttl_s,
        RamResult::Error(_) => c.error_ttl_s,
    };
    Duration::from_secs(u64::from(s)).min(TTL_CAP)
}

#[derive(Clone, Copy, Debug, Default)]
struct ByteWeighter;

impl Weighter<Box<str>, RamEntry> for ByteWeighter {
    fn weight(&self, key: &Box<str>, val: &RamEntry) -> u64 {
        let reason = match &val.result {
            RamResult::Verdict(StoredVerdict::Block { reason, .. }) => {
                reason.len().saturating_add(REASON_OVERHEAD)
            }
            _ => 0,
        };
        let bytes = key
            .len()
            .saturating_add(std::mem::size_of::<RamEntry>())
            .saturating_add(reason)
            .saturating_add(ENTRY_OVERHEAD);
        u64::try_from(bytes).unwrap_or(u64::MAX).max(1)
    }
}

#[derive(Clone, Debug, Default)]
struct EvictionCounter(Arc<AtomicU64>);

impl Lifecycle<Box<str>, RamEntry> for EvictionCounter {
    type RequestState = ();

    fn on_evict(&self, _: &mut (), _: Box<str>, _: RamEntry) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// What a read found.
pub(crate) enum RamLookup {
    Verdict {
        verdict: StoredVerdict,
        obtained_at: Timestamp,
    },
    Error(ErrorKind),
    Miss,
}

pub(crate) struct RamTier {
    cache: Cache<Box<str>, RamEntry, ByteWeighter, DefaultHashBuilder, EvictionCounter>,
    evictions: Arc<AtomicU64>,
    capacity: AtomicU64,
}

/// `max_mib` in bytes, at most [`MAX_RAM_MIB`].
fn capacity_bytes(c: &VerdictCacheSettings) -> u64 {
    u64::from(c.max_mib.min(MAX_RAM_MIB)) * 1024 * 1024
}

impl RamTier {
    #[expect(clippy::expect_used, reason = "build fails only without a weight capacity")]
    pub fn new(c: &VerdictCacheSettings) -> Self {
        let bytes = capacity_bytes(c);
        let evictions = Arc::new(AtomicU64::new(0));
        // An estimate for sizing the shards: ~128 bytes an entry.
        let items = usize::try_from(bytes / 128).unwrap_or(usize::MAX).max(64);
        let options = OptionsBuilder::new()
            .estimated_items_capacity(items)
            .weight_capacity(bytes.max(1))
            .hot_allocation(HOT_SHARE)
            .build()
            .expect("a weight capacity is set");
        let cache = Cache::with_options(
            options,
            ByteWeighter,
            DefaultHashBuilder::default(),
            EvictionCounter(evictions.clone()),
        );
        Self {
            cache,
            evictions,
            capacity: AtomicU64::new(bytes),
        }
    }

    /// Applies a new `max_mib` in place (evicting down to it).
    pub fn set_capacity(&self, c: &VerdictCacheSettings) {
        let bytes = capacity_bytes(c);
        if self.capacity.swap(bytes, Ordering::Relaxed) != bytes {
            self.cache.set_capacity(bytes.max(1));
            if bytes == 0 {
                self.cache.clear();
            }
        }
    }

    /// Reads `name`. Entries of another generation or flush epoch, and expired ones, are misses
    /// and are dropped.
    pub fn get(
        &self,
        name: &str,
        c: &VerdictCacheSettings,
        gen_key: u64,
        epoch: u64,
        now: Instant,
    ) -> RamLookup {
        let Some(e) = self.cache.get(name) else {
            return RamLookup::Miss;
        };
        let live = e.gen_key == gen_key && e.epoch == epoch && now < e.obtained_mono + ttl_for(c, &e.result);
        if !live {
            let stamp = e.obtained_mono;
            self.cache.remove_if(name, |v| v.obtained_mono == stamp);
            return RamLookup::Miss;
        }
        match e.result {
            RamResult::Verdict(verdict) => RamLookup::Verdict {
                verdict,
                obtained_at: e.obtained_at,
            },
            RamResult::Error(kind) => RamLookup::Error(kind),
        }
    }

    /// Stores a result; a TTL of 0 stores nothing (providers.md §4 "Expiry").
    pub fn insert(&self, name: &str, entry: RamEntry, c: &VerdictCacheSettings) {
        if ttl_for(c, &entry.result).is_zero() || self.capacity.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.cache.insert(name.into(), entry);
    }

    pub fn clear(&self) {
        self.cache.clear();
    }

    /// Verdict-set activation (edge.md §10): drops each entry whose name `held_at` says the new
    /// head holds a record for, obtained at or after the entry. Entries are read one at a time,
    /// each under its shard's read lock only for the copy, so `held_at` runs with no lock held
    /// (it may read a page) and lookups go on meanwhile; an entry replaced since it was read
    /// stays. Returns how many were dropped.
    pub fn drop_superseded(&self, mut held_at: impl FnMut(&str) -> Option<Timestamp>) -> usize {
        let mut drop = Vec::new();
        for (name, e) in self.cache.iter() {
            if held_at(&name).is_some_and(|at| e.obtained_at <= at) {
                drop.push((name, e.obtained_mono, e.obtained_at));
            }
        }
        drop.into_iter()
            .filter(|(name, mono, at)| {
                self.cache
                    .remove_if(&**name, |v| v.obtained_mono == *mono && v.obtained_at == *at)
                    .is_some()
            })
            .count()
    }

    /// The byte capacity in force.
    #[cfg(test)]
    pub fn capacity(&self) -> u64 {
        self.capacity.load(Ordering::Relaxed)
    }

    /// The most the cache's own tables take, without the names they point to: from 64 slots on it
    /// grows by up to a quarter at a time, and doesn't report the spare ones.
    #[cfg(test)]
    pub fn table_bytes(&self) -> usize {
        let used = self.cache.memory_used();
        used.total() + used.entries / 4
    }

    pub fn len(&self) -> u64 {
        u64::try_from(self.cache.len()).unwrap_or(u64::MAX)
    }

    pub fn bytes(&self) -> u64 {
        self.cache.weight()
    }

    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }
}
