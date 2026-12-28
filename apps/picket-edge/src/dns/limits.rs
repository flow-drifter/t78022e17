//! Per-device limits (edge.md §16): `limits.client_qps` (default 100) as a token bucket whose
//! burst is sized for page loads (hundreds of queries), and `limits.client_inflight` (default 64)
//! queries in flight. A query over either gets REFUSED, isn't logged, and counts as `rejected`.
//!
//! The table is bounded: sharded, each shard holding at most [`MAX_DEVICES_PER_SHARD`] devices;
//! a full shard first drops devices idle with nothing in flight, sweeping its table at most once
//! per [`SWEEP_EVERY`] (a scan under the shard's lock, so spoofed-source churn can't make every
//! packet pay for one). While it is still full, new
//! devices share the shard's one overflow bucket, under the same per-device limits: a flood of
//! new sources (address churn) can neither lock the devices already in the table out nor get
//! unlimited admission (README §2 "Bounded": each client gets a capped share). The overflow
//! bucket is a policy choice (flagged for the owner): new devices that land in a saturated shard
//! share one device's limits until idle devices age out.
//!
//! A query that the pipeline refuses whatever the limits say (its source gets no profile) takes no
//! place in the table: its address is easily forged, and thousands of them would fill it. Only a DoH
//! POST does, which is admitted before its body is read; its source has made a TLS connection. All
//! refused queries' log records share one budget, `client_qps` with one device's burst
//! ([`DeviceLimiter::log_refusal`]).

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::profiles::DeviceKey;
use std::sync::PoisonError;

const SHARDS: usize = 16;
pub const MAX_DEVICES_PER_SHARD: usize = 1024;
/// Burst = this many seconds of `client_qps`, at least [`MIN_BURST`].
pub const BURST_SECONDS: u32 = 5;
pub const MIN_BURST: u32 = 300;
const IDLE_DROP: Duration = Duration::from_secs(120);
/// A full shard's table is swept for idle devices at most this often.
pub const SWEEP_EVERY: Duration = Duration::from_secs(1);

struct Bucket {
    tokens: f64,
    last: Instant,
    /// Shared with the queries that wait for an upstream ([`super::upstream::places`]).
    inflight: Arc<AtomicU32>,
}

impl Bucket {
    fn full(burst: f64, now: Instant) -> Self {
        Bucket {
            tokens: burst,
            last: now,
            inflight: Arc::default(),
        }
    }

    /// Refills at `qps` up to `burst`.
    fn refill(&mut self, qps: u32, burst: f64, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * f64::from(qps)).min(burst);
        self.last = now;
    }

    /// Refills, then takes one token and one in-flight slot.
    fn take(&mut self, qps: u32, burst: f64, inflight: u32, now: Instant) -> Result<Slot, Over> {
        self.refill(qps, burst, now);
        if self.inflight.load(Relaxed) >= inflight {
            return Err(Over::Inflight);
        }
        if self.tokens < 1.0 {
            return Err(Over::Qps);
        }
        self.tokens -= 1.0;
        self.inflight.fetch_add(1, Relaxed);
        Ok(Slot(Arc::clone(&self.inflight)))
    }
}

struct Shard {
    devices: HashMap<DeviceKey, Bucket>,
    /// Shared by new devices while the shard is full.
    overflow: Bucket,
    /// When the full table may next be swept.
    next_sweep: Option<Instant>,
    /// Sweeps of the full table so far.
    sweeps: u64,
}

/// Why a query was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    Qps,
    Inflight,
}

/// The burst that goes with `qps`.
fn burst(qps: u32) -> f64 {
    f64::from(qps.saturating_mul(BURST_SECONDS).max(MIN_BURST))
}

/// The most queries of all devices together that may wait for upstreams, over all sockets and protocols. One
/// takes some 9 KB while it waits, and each of its attempts some 7 KB more.
pub const MAX_WAITING: u32 = 4096;

/// More than this many count as this many: a device that may have thousands gets most of the places when it is
/// alone, and refreshes stop when only these are left.
const MANY: u32 = 1024;

/// Whether a query of a device with `inflight` may be one more of `most` that wait. When few places are left, it
/// may have no more in flight than those: the devices with the most are refused first.
pub fn has_room(inflight: u32, waiting: u32, most: u32) -> bool {
    inflight.min(MANY) <= most.saturating_sub(waiting)
}

pub struct DeviceLimiter {
    shards: Vec<Mutex<Shard>>,
    /// The queries of all devices that wait for upstreams.
    waiting: AtomicU32,
    /// The log records of refused queries, of all sources together.
    refusals: Mutex<Bucket>,
    hasher: std::collections::hash_map::RandomState,
}

/// Holds one in-flight slot; released on drop.
pub struct Slot(Arc<AtomicU32>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// A query that waits for upstreams; no longer when dropped.
pub struct Waits<'a>(&'a AtomicU32);

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Default for DeviceLimiter {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            shards: (0..SHARDS)
                .map(|_| {
                    Mutex::new(Shard {
                        devices: HashMap::new(),
                        overflow: Bucket::full(f64::from(MIN_BURST), now),
                        next_sweep: None,
                        sweeps: 0,
                    })
                })
                .collect(),
            waiting: AtomicU32::default(),
            refusals: Mutex::new(Bucket::full(f64::from(MIN_BURST), now)),
            hasher: Default::default(),
        }
    }
}

impl DeviceLimiter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn index(&self, k: &DeviceKey) -> usize {
        usize::try_from(self.hasher.hash_one(k) % SHARDS as u64).unwrap_or(0)
    }

    fn shard(&self, k: &DeviceKey) -> &Mutex<Shard> {
        &self.shards[self.index(k)]
    }

    /// Admits one query from `key` under `qps` and `inflight`, or says which limit it is over.
    pub fn admit(&self, key: DeviceKey, qps: u32, inflight: u32, now: Instant) -> Result<Slot, Over> {
        let burst = burst(qps);
        let i = self.index(&key);
        let mut g = self.shards[i].lock().unwrap_or_else(PoisonError::into_inner);
        if !g.devices.contains_key(&key) && g.devices.len() >= MAX_DEVICES_PER_SHARD {
            if g.next_sweep.is_none_or(|t| now >= t) {
                g.next_sweep = Some(now + SWEEP_EVERY);
                g.sweeps += 1;
                g.devices.retain(|_, b| {
                    b.inflight.load(Relaxed) > 0 || now.saturating_duration_since(b.last) < IDLE_DROP
                });
            }
            if g.devices.len() >= MAX_DEVICES_PER_SHARD {
                // Still full: the new device shares the shard's overflow bucket, never unlimited.
                return g.overflow.take(qps, burst, inflight, now);
            }
        }
        // Clones the key only for a device new to the table.
        let b = match g.devices.get_mut(&key) {
            Some(b) => b,
            None => g.devices.entry(key.clone()).or_insert(Bucket::full(burst, now)),
        };
        b.take(qps, burst, inflight, now)
    }

    /// Lets a query of a device with `inflight` wait for upstreams, unless too many do.
    pub fn wait(&self, inflight: u32) -> Option<Waits<'_>> {
        has_room(inflight, self.waiting.load(Relaxed), MAX_WAITING).then(|| {
            self.waiting.fetch_add(1, Relaxed);
            Waits(&self.waiting)
        })
    }

    /// How many queries `key` has in flight, now and later.
    pub fn inflight(&self, key: &DeviceKey) -> Arc<AtomicU32> {
        let g = self.shard(key).lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&g.devices.get(key).unwrap_or(&g.overflow).inflight)
    }

    /// Whether any device has a query in flight.
    pub fn busy(&self) -> bool {
        self.shards.iter().any(|s| {
            let g = s.lock().unwrap_or_else(PoisonError::into_inner);
            let mut all = g.devices.values().chain([&g.overflow]);
            all.any(|b| b.inflight.load(Relaxed) > 0)
        })
    }

    /// Whether one more refused query may be logged, all sources together: `qps` of them, with
    /// the burst that goes with it.
    pub fn log_refusal(&self, qps: u32, now: Instant) -> bool {
        let mut b = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        b.refill(qps, burst(qps), now);
        let logged = b.tokens >= 1.0;
        if logged {
            b.tokens -= 1.0;
        }
        logged
    }

    /// Sweeps of full shards so far (each at most once per [`SWEEP_EVERY`]).
    pub fn sweeps(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).sweeps)
            .sum()
    }

    pub fn devices(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).devices.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(n: u8) -> DeviceKey {
        DeviceKey::Mac([0xaa, 0, 0, 0, 0, n])
    }

    #[test]
    fn qps_bucket_with_page_load_burst() {
        let l = DeviceLimiter::new();
        let t0 = Instant::now();
        let mut ok = 0;
        let mut held = vec![];
        for _ in 0..1000 {
            match l.admit(k(1), 100, 10_000, t0) {
                Ok(s) => {
                    ok += 1;
                    held.push(s);
                }
                Err(e) => assert_eq!(e, Over::Qps),
            }
        }
        assert_eq!(ok, 500, "burst = 5 s of qps");
        // Refill at 100/s.
        let t1 = t0 + Duration::from_millis(100);
        assert!(l.admit(k(1), 100, 10_000, t1).is_ok());
        // Other devices are independent.
        assert!(l.admit(k(2), 100, 10_000, t0).is_ok());
    }

    /// The log records of refused queries share one budget, which refills by itself, also under a
    /// low `client_qps`, and takes nothing from the devices.
    #[test]
    fn refusals_share_one_log_budget() {
        for (qps, burst) in [(100, 500), (1, 300)] {
            let l = DeviceLimiter::new();
            let t0 = Instant::now() + Duration::from_secs(600);
            let logged = |t: Instant| (0..5000).filter(|_| l.log_refusal(qps, t)).count();
            assert_eq!(logged(t0), burst, "{qps} a second");
            assert_eq!(logged(t0), 0);
            assert_eq!(logged(t0 + Duration::from_secs(2)), 2 * qps as usize);
            assert_eq!(l.devices(), 0);
            assert!(l.admit(k(1), qps, 64, t0).is_ok());
        }
    }

    /// D10: a full table never admits new devices without limits: address churn shares each
    /// shard's overflow bucket, and devices already in the table keep their own buckets.
    #[test]
    fn a_full_table_limits_new_devices_through_a_shared_bucket() {
        let l = DeviceLimiter::new();
        let t0 = Instant::now();
        let key = |i: u32| DeviceKey::Addr(std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(i))));
        let mut held = vec![];
        let mut ok = 0usize;
        let n = 4 * (SHARDS * MAX_DEVICES_PER_SHARD) as u32;
        for i in 0..n {
            if let Ok(s) = l.admit(key(i), 100, 10_000, t0) {
                ok += 1;
                held.push(s);
            }
        }
        let burst = (100 * BURST_SECONDS).max(MIN_BURST) as usize;
        assert!(
            ok <= SHARDS * MAX_DEVICES_PER_SHARD + SHARDS * burst,
            "{ok} of {n} churned sources admitted"
        );
        assert_eq!(l.devices(), SHARDS * MAX_DEVICES_PER_SHARD);
        // A device already in the table still has its own bucket.
        assert!(l.admit(key(0), 100, 10_000, t0).is_ok());
        // Overflow slots are given back on drop.
        drop(held);
        assert!(
            l.admit(key(n + 1), 100, 10_000, t0 + Duration::from_secs(10))
                .is_ok()
        );
    }

    /// ER8 (README §2 Bounded): while a shard is full, unknown devices (spoofed-source churn) go
    /// to the overflow bucket without each scanning the shard's table under its lock: a full shard
    /// is swept at most about once a second, and a sweep still frees idle devices' entries.
    #[test]
    fn a_full_shard_is_swept_at_most_once_a_second() {
        let l = DeviceLimiter::new();
        let t0 = Instant::now();
        let key = |i: u32| DeviceKey::Addr(std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(i))));
        let n = (SHARDS * MAX_DEVICES_PER_SHARD) as u32;
        let mut held = vec![];
        let mut i = 0;
        while l.devices() < SHARDS * MAX_DEVICES_PER_SHARD {
            if let Ok(s) = l.admit(key(i), 100, 10_000, t0) {
                held.push(s);
            }
            i += 1;
        }
        let before = l.sweeps();
        // Churn: thousands of unknown devices within the same second.
        for j in 0..4 * n {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "filling admission budget; capacity rejection is expected"
            )]
            let _ = l.admit(
                key(i + j),
                100,
                10_000,
                t0 + Duration::from_millis(u64::from(j % 900)),
            );
        }
        let during = l.sweeps() - before;
        assert!(
            during <= SHARDS as u64,
            "{during} sweeps of full shards within a second"
        );
        // Later, with every device idle long enough, a sweep frees entries for new devices.
        drop(held);
        let later = t0 + IDLE_DROP + Duration::from_secs(2);
        assert!(l.admit(key(u32::MAX), 100, 10_000, later).is_ok());
        assert!(
            l.devices() < SHARDS * MAX_DEVICES_PER_SHARD,
            "idle devices dropped"
        );
    }

    /// The sweep of a full table drops only devices that are idle: neither one with a query in flight
    /// nor one seen lately starts again with fresh limits.
    #[test]
    fn a_sweep_keeps_busy_and_recent_devices() {
        let l = DeviceLimiter::new();
        let t0 = Instant::now();
        let key = |i: u32| DeviceKey::Addr(std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(i))));
        let later = t0 + IDLE_DROP + Duration::from_secs(1);
        let recent = later - IDLE_DROP + Duration::from_millis(1);
        let has = |k: &DeviceKey| l.shard(k).lock().unwrap().devices.contains_key(k);
        let (busy, seen, idle) = (key(0), key(1), key(2));
        let _slot = l.admit(busy.clone(), 100, 1, t0).unwrap();
        drop(l.admit(seen.clone(), 100, 1, recent).unwrap());
        drop(l.admit(idle.clone(), 100, 1, t0).unwrap());
        let mut i = 3;
        while l.devices() < SHARDS * MAX_DEVICES_PER_SHARD {
            drop(l.admit(key(i), 100, 1, t0));
            i += 1;
        }
        // New devices in every shard: each full one is swept.
        let before = l.sweeps();
        for j in 0..1000 {
            drop(l.admit(key(i + j), 100, 1, later));
        }
        assert_eq!(l.sweeps() - before, SHARDS as u64, "every shard once");
        assert!(has(&busy) && has(&seen) && !has(&idle));
        assert_eq!(l.admit(busy, 100, 1, later).err(), Some(Over::Inflight));
    }

    #[test]
    fn inflight_limit_releases_on_drop() {
        let l = DeviceLimiter::new();
        let t0 = Instant::now();
        let slots: Vec<Slot> = (0..64).map(|_| l.admit(k(1), 100, 64, t0).unwrap()).collect();
        assert_eq!(l.admit(k(1), 100, 64, t0).err(), Some(Over::Inflight));
        drop(slots);
        assert!(l.admit(k(1), 100, 64, t0).is_ok());
    }

    /// Past the limit of all devices together, the ones with the most queries are refused first.
    #[test]
    fn the_last_places_go_to_devices_with_few_queries() {
        let l = DeviceLimiter::new();
        let t0 = Instant::now();
        let mut held = vec![];
        for i in 0..64 {
            for _ in 0..64 {
                let slot = l.admit(k(i), 100, 64, t0).unwrap();
                held.extend(l.wait(l.inflight(&k(i)).load(Relaxed)).map(|w| (w, slot)));
            }
        }
        let waiting = u32::try_from(held.len()).unwrap();
        assert!((MAX_WAITING - 64..MAX_WAITING).contains(&waiting), "{waiting}");
        assert!(l.wait(64).is_none());
        // Another device still gets one, and nobody when all are taken.
        assert!(l.wait(1).is_some());
        assert!(!has_room(1, MAX_WAITING, MAX_WAITING));
        drop(held);
        assert!(l.wait(64).is_some());
        assert_eq!(l.waiting.load(Relaxed), 0);
    }
}
