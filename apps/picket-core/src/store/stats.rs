//! Relaxed process-wide store counters for profiling and regression tests.
//!
//! Every counter is a single relaxed atomic increment on cold or coarse boundaries (blocks,
//! filters, seek-cache outcomes, entry-source calls, key-set lookups, and work-DB queries),
//! adding negligible overhead while letting benchmarks and tests prove scaling invariants.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// A point-in-time snapshot of the store counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct StoreStats {
    pub block_reads: u64,
    pub block_inflates: u64,
    pub block_cache_hits: u64,
    pub block_cache_misses: u64,
    pub id_chunk_reads: u64,
    pub id_chunk_cache_hits: u64,
    pub id_chunk_cache_misses: u64,
    pub seek_cache_hits: u64,
    pub seek_cache_misses: u64,
    pub seek_cache_evictions: u64,
    pub filter_probes: u64,
    pub filter_hits: u64,
    pub at_key_calls: u64,
    pub keys_between_calls: u64,
    pub order_page_calls: u64,
    pub kv_get_calls: u64,
    pub kv_block_reads: u64,
    pub kv_block_cache_hits: u64,
    pub kv_block_cache_misses: u64,
    /// Number of open `WorkDb::with` accesses (each callback may execute one or more SQL statements).
    pub workdb_queries: u64,
}

static BLOCK_READS: AtomicU64 = AtomicU64::new(0);
static BLOCK_INFLATES: AtomicU64 = AtomicU64::new(0);
static BLOCK_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static BLOCK_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static ID_CHUNK_READS: AtomicU64 = AtomicU64::new(0);
static ID_CHUNK_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static ID_CHUNK_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static SEEK_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static SEEK_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static SEEK_CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static FILTER_PROBES: AtomicU64 = AtomicU64::new(0);
static FILTER_HITS: AtomicU64 = AtomicU64::new(0);
static AT_KEY_CALLS: AtomicU64 = AtomicU64::new(0);
static KEYS_BETWEEN_CALLS: AtomicU64 = AtomicU64::new(0);
static ORDER_PAGE_CALLS: AtomicU64 = AtomicU64::new(0);
static KV_GET_CALLS: AtomicU64 = AtomicU64::new(0);
static KV_BLOCK_READS: AtomicU64 = AtomicU64::new(0);
static KV_BLOCK_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static KV_BLOCK_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static WORKDB_QUERIES: AtomicU64 = AtomicU64::new(0);

impl StoreStats {
    /// Captures the current relaxed counter values.
    pub fn snapshot() -> StoreStats {
        StoreStats {
            block_reads: BLOCK_READS.load(Ordering::Relaxed),
            block_inflates: BLOCK_INFLATES.load(Ordering::Relaxed),
            block_cache_hits: BLOCK_CACHE_HITS.load(Ordering::Relaxed),
            block_cache_misses: BLOCK_CACHE_MISSES.load(Ordering::Relaxed),
            id_chunk_reads: ID_CHUNK_READS.load(Ordering::Relaxed),
            id_chunk_cache_hits: ID_CHUNK_CACHE_HITS.load(Ordering::Relaxed),
            id_chunk_cache_misses: ID_CHUNK_CACHE_MISSES.load(Ordering::Relaxed),
            seek_cache_hits: SEEK_CACHE_HITS.load(Ordering::Relaxed),
            seek_cache_misses: SEEK_CACHE_MISSES.load(Ordering::Relaxed),
            seek_cache_evictions: SEEK_CACHE_EVICTIONS.load(Ordering::Relaxed),
            filter_probes: FILTER_PROBES.load(Ordering::Relaxed),
            filter_hits: FILTER_HITS.load(Ordering::Relaxed),
            at_key_calls: AT_KEY_CALLS.load(Ordering::Relaxed),
            keys_between_calls: KEYS_BETWEEN_CALLS.load(Ordering::Relaxed),
            order_page_calls: ORDER_PAGE_CALLS.load(Ordering::Relaxed),
            kv_get_calls: KV_GET_CALLS.load(Ordering::Relaxed),
            kv_block_reads: KV_BLOCK_READS.load(Ordering::Relaxed),
            kv_block_cache_hits: KV_BLOCK_CACHE_HITS.load(Ordering::Relaxed),
            kv_block_cache_misses: KV_BLOCK_CACHE_MISSES.load(Ordering::Relaxed),
            workdb_queries: WORKDB_QUERIES.load(Ordering::Relaxed),
        }
    }

    /// The delta from `earlier` to `self`.
    pub fn since(self, earlier: StoreStats) -> StoreStats {
        StoreStats {
            block_reads: self.block_reads.saturating_sub(earlier.block_reads),
            block_inflates: self.block_inflates.saturating_sub(earlier.block_inflates),
            block_cache_hits: self.block_cache_hits.saturating_sub(earlier.block_cache_hits),
            block_cache_misses: self.block_cache_misses.saturating_sub(earlier.block_cache_misses),
            id_chunk_reads: self.id_chunk_reads.saturating_sub(earlier.id_chunk_reads),
            id_chunk_cache_hits: self
                .id_chunk_cache_hits
                .saturating_sub(earlier.id_chunk_cache_hits),
            id_chunk_cache_misses: self
                .id_chunk_cache_misses
                .saturating_sub(earlier.id_chunk_cache_misses),
            seek_cache_hits: self.seek_cache_hits.saturating_sub(earlier.seek_cache_hits),
            seek_cache_misses: self.seek_cache_misses.saturating_sub(earlier.seek_cache_misses),
            seek_cache_evictions: self
                .seek_cache_evictions
                .saturating_sub(earlier.seek_cache_evictions),
            filter_probes: self.filter_probes.saturating_sub(earlier.filter_probes),
            filter_hits: self.filter_hits.saturating_sub(earlier.filter_hits),
            at_key_calls: self.at_key_calls.saturating_sub(earlier.at_key_calls),
            keys_between_calls: self.keys_between_calls.saturating_sub(earlier.keys_between_calls),
            order_page_calls: self.order_page_calls.saturating_sub(earlier.order_page_calls),
            kv_get_calls: self.kv_get_calls.saturating_sub(earlier.kv_get_calls),
            kv_block_reads: self.kv_block_reads.saturating_sub(earlier.kv_block_reads),
            kv_block_cache_hits: self
                .kv_block_cache_hits
                .saturating_sub(earlier.kv_block_cache_hits),
            kv_block_cache_misses: self
                .kv_block_cache_misses
                .saturating_sub(earlier.kv_block_cache_misses),
            workdb_queries: self.workdb_queries.saturating_sub(earlier.workdb_queries),
        }
    }
}

pub(crate) fn inc_block_read() {
    BLOCK_READS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_block_inflate() {
    BLOCK_INFLATES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_block_cache_hit() {
    BLOCK_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_block_cache_miss() {
    BLOCK_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_id_chunk_read() {
    ID_CHUNK_READS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_id_chunk_cache_hit() {
    ID_CHUNK_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_id_chunk_cache_miss() {
    ID_CHUNK_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_seek_cache_hit() {
    SEEK_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_seek_cache_miss() {
    SEEK_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_seek_cache_eviction() {
    SEEK_CACHE_EVICTIONS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_filter_probe() {
    FILTER_PROBES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_filter_hit() {
    FILTER_HITS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_at_key_call() {
    AT_KEY_CALLS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_keys_between_call() {
    KEYS_BETWEEN_CALLS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_order_page_call() {
    ORDER_PAGE_CALLS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_kv_get_call() {
    KV_GET_CALLS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_kv_block_read() {
    KV_BLOCK_READS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_kv_block_cache_hit() {
    KV_BLOCK_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_kv_block_cache_miss() {
    KV_BLOCK_CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_workdb_query() {
    WORKDB_QUERIES.fetch_add(1, Ordering::Relaxed);
}
