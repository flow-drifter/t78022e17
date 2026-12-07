//! Paged `dump` (edge-firewall.md §4): one page of a timed set's entries with their remaining
//! timeouts, at most `limit` (≤ 4,096) per page.
//!
//! The first page lists the set from the kernel once and keeps a compact copy (12 bytes per
//! IPv4 host, 16 per IPv4 pair, 24 per IPv6 host, 40 per IPv6 pair: 10 MiB for a full `picket6`,
//! storing an unaligned 8-byte nanosecond expiry per row so half-second rounding matches exact
//! `Duration` elapsed time with no overflow side table); later pages are cut from that copy,
//! each entry's timeout aged from its observation time during listing, so every page reports what
//! is left **as of that page**, and entries that expired in between are left out. At most
//! [`MAX_SNAPSHOTS`] copies exist at once, kept or still being listed (≤ 20 MiB for two full
//! `picket6` copies against the helper's `MemoryMax=64M`; README "Bounded"): a first page takes a
//! slot before it lists the set, evicting the least recently used kept copy, and is refused as
//! `busy` if every slot holds a listing in progress. Each copy is sized from the set's header up
//! front, so it isn't built by doubling. A copy is dropped after [`CURSOR_TTL`] without use or
//! when its last page is served. A cursor the helper no longer holds gets `cursor_expired`, and
//! the edge restarts its dump. Members Picket can't have added (wider prefixes than `/32` or
//! `/128`) are deleted on the way.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_api::helper::{
    DumpEntry, DumpRequest, DumpResponse, HelperError, MAX_DUMP_LIMIT, error_code, sets,
};

use crate::backend::{Backend, SetOp};
use crate::ipset::{Elem, IpsetError};
use crate::shared::Shared;

pub const MAX_SNAPSHOTS: usize = 2;
pub const CURSOR_TTL: Duration = Duration::from_secs(120);
const MAX_CURSOR_LEN: usize = 48;

/// Nanosecond expiry timestamp relative to the row's epoch origin (`0` = permanent), stored as
/// unaligned bytes so 4-byte IPv4 host rows (`V4`) take 12 bytes instead of being padded to 16.
#[derive(Clone, Copy)]
struct ExpiryNs([u8; 8]);

impl ExpiryNs {
    const PERMANENT: Self = Self(0u64.to_ne_bytes());

    fn from_u64(ns: u64) -> Self {
        Self(ns.to_ne_bytes())
    }

    fn get(self) -> u64 {
        u64::from_ne_bytes(self.0)
    }
}

/// Compact rows: addresses and nanosecond expiries as byte arrays so no variant carries alignment
/// padding (`V4` = 12 B, `V4Pair` = 16 B, `V6` = 24 B, `V6Pair` = 40 B; a `(u128, u128, u64)`
/// would take 48 B due to `u128`'s 16-byte alignment).
enum Rows {
    V4Pair(Vec<([u8; 4], [u8; 4], ExpiryNs)>),
    V4(Vec<([u8; 4], ExpiryNs)>),
    V6Pair(Vec<([u8; 16], [u8; 16], ExpiryNs)>),
    V6(Vec<([u8; 16], ExpiryNs)>),
}

/// Pushes within `cap`, growing by an eighth rather than doubling when the reservation made
/// from the header falls short (entries added while listing).
fn push<T>(v: &mut Vec<T>, x: T, cap: usize) {
    if v.len() == v.capacity() {
        let room = cap.saturating_sub(v.len()).max(1);
        v.reserve_exact((v.capacity() / 8).max(1024).min(room));
    }
    v.push(x);
}

impl Rows {
    fn new(set: &str, reserve: usize) -> Rows {
        match set {
            sets::PICKET4 => Rows::V4Pair(Vec::with_capacity(reserve)),
            sets::PICKET6 => Rows::V6Pair(Vec::with_capacity(reserve)),
            sets::PICKET_G4 => Rows::V4(Vec::with_capacity(reserve)),
            _ => Rows::V6(Vec::with_capacity(reserve)),
        }
    }
    fn len(&self) -> usize {
        match self {
            Rows::V4Pair(v) => v.len(),
            Rows::V4(v) => v.len(),
            Rows::V6Pair(v) => v.len(),
            Rows::V6(v) => v.len(),
        }
    }
    /// Heap bytes held.
    fn bytes(&self) -> usize {
        fn of<T>(v: &Vec<T>) -> usize {
            v.capacity() * std::mem::size_of::<T>()
        }
        match self {
            Rows::V4Pair(v) => of(v),
            Rows::V4(v) => of(v),
            Rows::V6Pair(v) => of(v),
            Rows::V6(v) => of(v),
        }
    }
    fn get(&self, i: usize) -> (Option<IpAddr>, IpAddr, ExpiryNs) {
        match self {
            Rows::V4Pair(v) => {
                let (s, d, t) = v[i];
                (Some(Ipv4Addr::from(s).into()), Ipv4Addr::from(d).into(), t)
            }
            Rows::V4(v) => (None, Ipv4Addr::from(v[i].0).into(), v[i].1),
            Rows::V6Pair(v) => {
                let (s, d, t) = v[i];
                (Some(Ipv6Addr::from(s).into()), Ipv6Addr::from(d).into(), t)
            }
            Rows::V6(v) => (None, Ipv6Addr::from(v[i].0).into(), v[i].1),
        }
    }
}

/// Sentinel in [`ExpiryNs`] for a permanent entry (`timeout == 0`).
const PERMANENT: u64 = 0;
const NS_PER_SEC: u128 = 1_000_000_000;
const HALF_SEC_MINUS_1_NS: u128 = 499_999_999;
/// Start a new epoch origin once observations span ~316.9 years from the current origin.
/// `EPOCH_SPAN_NS + u32::MAX * NS_PER_SEC <= u64::MAX` (~584.5 years), so every `u32` timeout
/// (including `u32::MAX` seconds, ~136.1 years) fits inline in `u64` nanoseconds with no overflow
/// side table.
const EPOCH_SPAN_NS: u128 = 10_000_000_000_000_000_000;

const _: () = {
    assert!(std::mem::size_of::<ExpiryNs>() == 8);
    assert!(std::mem::size_of::<([u8; 4], ExpiryNs)>() == 12);
    assert!(std::mem::size_of::<([u8; 4], [u8; 4], ExpiryNs)>() == 16);
    assert!(std::mem::size_of::<([u8; 16], ExpiryNs)>() == 24);
    assert!(std::mem::size_of::<([u8; 16], [u8; 16], ExpiryNs)>() == 40);
    assert!(EPOCH_SPAN_NS + (u32::MAX as u128) * NS_PER_SEC <= u64::MAX as u128);
};

/// Exact per-row expiry encoding backed by each row's 8-byte [`ExpiryNs`] field.
///
/// Timed rows store `(observed_at - epoch_origin).as_nanos() + timeout_s * 1_000_000_000` inline
/// as `u64` nanoseconds (`>= 1_000_000_000`). Permanent rows store `0`. A single epoch covers
/// ~316.9 years of capture span; captures spanning longer start a new epoch origin so every `u32`
/// timeout remains exact inline with zero overflow allocations.
struct ExpiryIndex {
    /// `(first_row_index, epoch_origin)`, strictly increasing in `first_row_index`.
    epochs: Vec<(usize, Duration)>,
}

impl ExpiryIndex {
    fn new() -> Self {
        Self { epochs: Vec::new() }
    }

    fn encode(&mut self, row_idx: usize, timeout_s: u32, obs: Duration) -> ExpiryNs {
        if timeout_s == 0 {
            return ExpiryNs::PERMANENT;
        }
        let origin = match self.epochs.last() {
            Some(&(_, orig))
                if obs
                    .checked_sub(orig)
                    .is_some_and(|d| d.as_nanos() < EPOCH_SPAN_NS) =>
            {
                orig
            }
            _ => {
                if self.epochs.is_empty() {
                    self.epochs.reserve_exact(1);
                }
                self.epochs.push((row_idx, obs));
                obs
            }
        };
        let obs_ns = obs.saturating_sub(origin).as_nanos();
        let exp_ns = obs_ns + u128::from(timeout_s) * NS_PER_SEC;
        // Guaranteed in range by the compile-time assertion above.
        ExpiryNs::from_u64(u64::try_from(exp_ns).unwrap_or(u64::MAX))
    }

    fn bytes(&self) -> usize {
        self.epochs.capacity() * std::mem::size_of::<(usize, Duration)>()
    }

    fn epoch_for(&self, offset: usize) -> usize {
        self.epochs
            .partition_point(|&(idx, _)| idx <= offset)
            .saturating_sub(1)
    }

    /// Remaining whole seconds as of monotonic `now >= obs` (exact nanosecond equivalent of
    /// `timeout_s.saturating_sub(((now - obs).as_millis() + 500) / 1000)`), or `None` if a timed
    /// row has expired. Permanent rows return `Some(0)`.
    fn remaining(
        &self,
        row_idx: usize,
        stored: ExpiryNs,
        now: Duration,
        epoch_idx: &mut usize,
    ) -> Option<u32> {
        let exp_ns = stored.get();
        if exp_ns == PERMANENT {
            return Some(0);
        }
        while self
            .epochs
            .get(*epoch_idx + 1)
            .is_some_and(|&(idx, _)| idx <= row_idx)
        {
            *epoch_idx += 1;
        }
        let origin = self.epochs.get(*epoch_idx).map_or(now, |&(_, o)| o);
        let now_ns = now.saturating_sub(origin).as_nanos();
        let rem_ns = u128::from(exp_ns).saturating_sub(now_ns);
        let left = u32::try_from(rem_ns.saturating_add(HALF_SEC_MINUS_1_NS) / NS_PER_SEC).unwrap_or(u32::MAX);
        (left > 0).then_some(left)
    }
}

struct Snap {
    id: u64,
    set: &'static str,
    incarnation: u64,
    used: Duration,
    rows: Rows,
    expiry: ExpiryIndex,
    /// Held true from snapshot publication until the server finishes writing the page response
    /// (`DumpGate::commit`), preventing concurrent first-page dumps from evicting a cursor before
    /// its reply guard finishes.
    pinned: bool,
}

#[derive(Default)]
pub struct DumpStore {
    snaps: Vec<Snap>,
    next_id: u64,
    /// First pages listing their set right now; each holds a slot.
    listing: usize,
}

impl DumpStore {
    /// Heap bytes held by the kept copies.
    pub fn bytes(&self) -> usize {
        self.snaps.iter().map(|s| s.rows.bytes() + s.expiry.bytes()).sum()
    }
}

/// A slot taken for a listing in progress: handed to the kept copy, or given back when dropped
/// (the listing failed).
struct Listing<'a> {
    store: &'a Mutex<DumpStore>,
    held: bool,
}

impl Listing<'_> {
    /// The slot now belongs to the copy about to be kept in `st` (under the store's lock, so no
    /// other listing can take it in between).
    fn into_kept(mut self, st: &mut DumpStore) {
        st.listing = st.listing.saturating_sub(1);
        self.held = false;
    }

    /// Releases the listing slot while already holding `st` (avoids re-locking `store` on drop).
    fn release(mut self, st: &mut DumpStore) {
        st.listing = st.listing.saturating_sub(1);
        self.held = false;
    }
}

impl Drop for Listing<'_> {
    fn drop(&mut self) {
        if self.held {
            let mut st = lock(self.store);
            st.listing = st.listing.saturating_sub(1);
        }
    }
}

/// Takes a slot for a new listing: expired copies go, then the least recently used kept ones
/// until there is room; with every slot holding a listing in progress, `busy`. Checks `deadline`
/// and `cancelled` (including peer hangup probe) under the store lock before evicting kept
/// snapshots or reserving a slot.
fn reserve<'a, B: Backend + ?Sized>(
    store: &'a Mutex<DumpStore>,
    b: &B,
    ctl: DumpCtl<'_>,
) -> Result<Listing<'a>, HelperError> {
    let mut st = lock(store);
    if ctl.stopped(b) {
        return Err(deadline_exceeded_error());
    }
    let now = b.mono();
    st.snaps
        .retain(|s| s.pinned || now.saturating_sub(s.used) < CURSOR_TTL);
    while st.snaps.len() + st.listing >= MAX_SNAPSHOTS {
        let Some(i) = st
            .snaps
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.pinned)
            .min_by_key(|(_, s)| s.used)
            .map(|(i, _)| i)
        else {
            break;
        };
        st.snaps.remove(i);
    }
    if st.snaps.len() + st.listing >= MAX_SNAPSHOTS {
        return Err(HelperError {
            code: error_code::BUSY.into(),
            message: "every dump slot is busy; retry".into(),
            set_incarnation: None,
        });
    }
    st.listing += 1;
    Ok(Listing { store, held: true })
}

fn invalid(m: impl Into<String>) -> HelperError {
    HelperError {
        code: error_code::INVALID.into(),
        message: m.into(),
        set_incarnation: None,
    }
}

fn lock(m: &Mutex<DumpStore>) -> std::sync::MutexGuard<'_, DumpStore> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Most members Picket never adds that one dump deletes; if more exist, the dump deletes this
/// capped batch and fails so the caller retries until cleanup completes.
const MAX_FOREIGN: usize = 4096;
/// Maximum bounded fresh-socket retries for transport-interrupted foreign-member cleanup.
const MAX_FOREIGN_DEL_RETRIES: usize = 3;
/// Absolute per-request monotonic budget covering protocol dispatch, blocking-pool wait, shared
/// `ctl` lock acquisition, header read, socket setup, listing, every foreign-member cleanup
/// datagram/retry, and final header confirmation. The edge's `dump` request timeout is 10 s;
/// keeping the helper's hard deadline at 8 s preserves headroom for framing and guarantees a slow
/// or failing single-set cleanup fails closed with `HelperError` (isolating that set) instead of
/// breaching the edge's RPC deadline and dropping control.
pub const DUMP_REQUEST_BUDGET: Duration = Duration::from_secs(8);

/// Coordinated cancellation and cursor-publication gate shared between an async caller and its
/// blocking `dump` worker.
///
/// Both cancellation checks at publication and cursor rollback run under the [`DumpStore`] mutex,
/// eliminating any TOCTOU window between caller timeout/disconnect and snapshot publication.
/// An optional synchronous peer-hangup probe detects read-half closes (`SHUT_RD`) even under
/// full Unix-socket reply backpressure before foreign-member cleanup or cursor publication runs.
#[derive(Default)]
pub struct DumpGate {
    cancelled: AtomicBool,
    /// Snapshot ID published to `DumpStore` by this request (`0` = none published).
    published_id: AtomicU64,
    /// Optional non-blocking peer-hangup probe (e.g. zero-byte `send` on a dup'd socket fd).
    peer_gone: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl DumpGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_peer_probe(peer_gone: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            published_id: AtomicU64::new(0),
            peer_gone: Some(peer_gone),
        }
    }

    pub fn flag(&self) -> &AtomicBool {
        &self.cancelled
    }

    /// Returns `true` if cancellation was already requested or the peer probe reports hangup
    /// (latching `cancelled = true` so inner backend calls observe cancellation too).
    pub fn is_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::Acquire) {
            return true;
        }
        if self.peer_gone.as_ref().is_some_and(|probe| probe()) {
            self.cancelled.store(true, Ordering::Release);
            return true;
        }
        false
    }

    /// Atomically marks the dump cancelled under `store`'s lock and removes any snapshot cursor
    /// already published by this request. Idempotent.
    pub fn cancel_and_release(&self, store: &Mutex<DumpStore>) {
        let mut st = lock(store);
        self.cancelled.store(true, Ordering::Release);
        let id = self.published_id.swap(0, Ordering::AcqRel);
        if id != 0 {
            st.snaps.retain(|s| s.id != id);
        }
    }

    /// Disarms rollback and unpins the published snapshot once the dump response has been written
    /// to the peer, allowing normal LRU eviction thereafter.
    pub fn commit(&self, store: &Mutex<DumpStore>) {
        let mut st = lock(store);
        let id = self.published_id.swap(0, Ordering::AcqRel);
        if id != 0
            && let Some(snap) = st.snaps.iter_mut().find(|s| s.id == id)
        {
            snap.pinned = false;
        }
    }
}

fn stop_requested<B: Backend + ?Sized>(
    b: &B,
    deadline: Option<Duration>,
    cancelled: Option<&AtomicBool>,
) -> bool {
    cancelled.is_some_and(|c| c.load(Ordering::Acquire)) || deadline.is_some_and(|limit| b.mono() >= limit)
}

pub(crate) fn deadline_exceeded_error() -> HelperError {
    HelperError {
        code: error_code::INTERNAL.into(),
        message: "dump request deadline exceeded".into(),
        set_incarnation: None,
    }
}

fn set_recreated_error() -> HelperError {
    HelperError {
        code: error_code::CURSOR_EXPIRED.into(),
        message: "set recreated during dump; restart the dump".into(),
        set_incarnation: None,
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

struct ForeignCleanup {
    deleted: usize,
    failed: usize,
    first_error: Option<String>,
    only_missing_set: bool,
}

fn apply_foreign_del_results(
    ops: &mut Vec<SetOp>,
    results: Vec<Result<(), IpsetError>>,
    is_retry: bool,
    cleanup: &mut ForeignCleanup,
) -> (usize, Option<String>) {
    let mut iter = results.into_iter();
    let mut resolved = 0usize;
    let mut transport_err: Option<String> = None;
    ops.retain(|_| match iter.next() {
        Some(Ok(())) => {
            cleanup.deleted += 1;
            resolved += 1;
            false
        }
        Some(Err(e)) if is_retry && e.is_not_exist() => {
            // The initial send removed the member before its ACK was lost; member-absent on
            // retry means the wide-prefix entry is already gone.
            cleanup.deleted += 1;
            resolved += 1;
            false
        }
        Some(Err(e)) if !e.is_transport() => {
            cleanup.only_missing_set &= e.is_no_set();
            cleanup.failed += 1;
            cleanup.first_error.get_or_insert_with(|| e.reason());
            resolved += 1;
            false
        }
        Some(Err(e)) => {
            transport_err.get_or_insert_with(|| e.reason());
            true
        }
        None => {
            transport_err.get_or_insert_with(|| "short_batch".into());
            true
        }
    });
    (resolved, transport_err)
}

/// Deletes omitted wider-prefix members with exact result-length accounting and bounded
/// fresh-socket recovery for transport-interrupted chunks while `stopped()` remains false.
fn delete_foreign_with(
    mut ops: Vec<SetOp>,
    mut stopped: impl FnMut() -> bool,
    mut del: impl FnMut(&[SetOp]) -> Vec<Result<(), IpsetError>>,
) -> ForeignCleanup {
    let mut cleanup = ForeignCleanup {
        deleted: 0,
        failed: 0,
        first_error: None,
        only_missing_set: true,
    };
    let mut retries = 0usize;

    while !ops.is_empty() {
        if stopped() {
            cleanup.only_missing_set = false;
            cleanup.failed += ops.len();
            cleanup
                .first_error
                .get_or_insert_with(|| IpsetError::Timeout.reason());
            break;
        }
        let results = del(&ops);
        let (resolved, transport_err) =
            apply_foreign_del_results(&mut ops, results, retries > 0, &mut cleanup);
        if ops.is_empty() {
            break;
        }
        let is_stopped = stopped();
        let stop_retry = (retries > 0 && resolved == 0) || retries >= MAX_FOREIGN_DEL_RETRIES || is_stopped;
        if stop_retry {
            cleanup.only_missing_set = false;
            cleanup.failed += ops.len();
            let reason = transport_err.or_else(|| is_stopped.then(|| IpsetError::Timeout.reason()));
            if let Some(reason) = reason {
                cleanup.first_error.get_or_insert(reason);
            }
            break;
        }
        retries += 1;
    }
    cleanup
}

fn cleanup_foreign<B: Backend + ?Sized>(
    b: &B,
    set: &'static str,
    inc_before: u64,
    foreign: Vec<Elem>,
    foreign_over: usize,
    ctl: DumpCtl<'_>,
) -> Result<(), HelperError> {
    if foreign.is_empty() {
        return Ok(());
    }
    if ctl.stopped(b) {
        return Err(deadline_exceeded_error());
    }
    if ctl.recreated(set, inc_before) {
        return Err(set_recreated_error());
    }
    let ops: Vec<SetOp> = foreign
        .into_iter()
        .map(|elem| SetOp {
            set,
            elem,
            timeout: None,
        })
        .collect();
    let allow_send = || !ctl.stopped(b) && !ctl.recreated(set, inc_before);
    let cleanup = delete_foreign_with(
        ops,
        || !allow_send(),
        |batch| b.ipset_del_ctl_guarded(batch, ctl.deadline, ctl.cancelled, &allow_send),
    );
    if cleanup.failed > 0 {
        if ctl.recreated(set, inc_before) {
            return Err(set_recreated_error());
        }
        let reason = cleanup.first_error.as_deref().unwrap_or("unknown");
        tracing::warn!(
            set,
            deleted = cleanup.deleted,
            failed = cleanup.failed,
            remaining_capped = foreign_over,
            error = reason,
            "dump: failed to delete members with a wider prefix than Picket adds"
        );
        // A deletion can race with set replacement. Only a fresh header within the request
        // deadline can confirm absence, and an intervening recreation still yields cursor_expired.
        let missing = cleanup.only_missing_set
            && !ctl.stopped(b)
            && matches!(b.ipset_header_before(set, ctl.deadline, ctl.cancelled), Ok(None));
        if ctl.recreated(set, inc_before) {
            return Err(set_recreated_error());
        }
        let (code, set_incarnation) = if missing {
            (error_code::NO_SET, Some(inc_before))
        } else {
            (error_code::INTERNAL, None)
        };
        return Err(HelperError {
            code: code.into(),
            message: format!(
                "failed to delete {} wide-prefix members from {set}: {reason}",
                cleanup.failed
            ),
            set_incarnation,
        });
    }
    if foreign_over > 0 {
        tracing::warn!(
            set,
            deleted = cleanup.deleted,
            remaining = foreign_over,
            "dump: wide-prefix cleanup hit per-dump cap; retry dump"
        );
        return Err(HelperError {
            code: error_code::INTERNAL.into(),
            message: format!(
                "deleted {} wide-prefix members from {set}; {foreign_over} more remain, retry dump",
                cleanup.deleted
            ),
            set_incarnation: None,
        });
    }
    tracing::warn!(
        set,
        deleted = cleanup.deleted,
        "dump: deleted members with a wider prefix than Picket adds"
    );
    Ok(())
}

/// Is this a member Picket can have added: host addresses only (`/32` or `/128` members of
/// `hash:net,net`; `hash:ip` lists no prefix)?
pub fn is_host_member(e: &Elem) -> bool {
    let host = |ip: &IpAddr, c: Option<u8>| c.is_none_or(|c| c == if ip.is_ipv4() { 32 } else { 128 });
    host(&e.ip, e.cidr) && e.ip2.as_ref().is_none_or(|ip2| host(ip2, e.cidr2))
}

struct ListAcc {
    rows: Rows,
    expiry: ExpiryIndex,
    cap: usize,
    over: usize,
    foreign: Vec<Elem>,
    foreign_over: usize,
}

impl ListAcc {
    fn record(&mut self, m: crate::ipset::Member, obs: Duration) {
        if !is_host_member(&m.elem) {
            if self.foreign.len() < MAX_FOREIGN {
                self.foreign.push(m.elem);
            } else {
                self.foreign_over += 1;
            }
            return;
        }
        if self.rows.len() >= self.cap {
            self.over += 1;
            return;
        }
        let t = m.timeout.unwrap_or(0);
        let row_idx = self.rows.len();
        match (&mut self.rows, m.elem.ip, m.elem.ip2) {
            (Rows::V4Pair(v), IpAddr::V4(s), Some(IpAddr::V4(d))) => {
                let stored = self.expiry.encode(row_idx, t, obs);
                push(v, (s.octets(), d.octets(), stored), self.cap);
            }
            (Rows::V6Pair(v), IpAddr::V6(s), Some(IpAddr::V6(d))) => {
                let stored = self.expiry.encode(row_idx, t, obs);
                push(v, (s.octets(), d.octets(), stored), self.cap);
            }
            (Rows::V4(v), IpAddr::V4(d), None) => {
                let stored = self.expiry.encode(row_idx, t, obs);
                push(v, (d.octets(), stored), self.cap);
            }
            (Rows::V6(v), IpAddr::V6(d), None) => {
                let stored = self.expiry.encode(row_idx, t, obs);
                push(v, (d.octets(), stored), self.cap);
            }
            _ => {}
        }
    }
}

/// Lists `set` from the kernel into compact rows, encoding each row's exact expiry from the
/// pre-syscall monotonic observation lower bound stamped by the netlink transport (tightly
/// bracketed against syscall return within `MAX_OBSERVATION_SKEW`, rejecting stalled captures
/// instead of returning mis-aged snapshots) so post-encode dequeue, decode, callback, and paging
/// delays never overstate remaining lifetime while header reads and other prior waits never
/// over-age rows.
/// Members with a wider prefix (added by hand) are left out and deleted: they would allow whole
/// ranges, the edge can't express them in a `delete`, and the reconcile never adopts what it
/// didn't add (edge-firewall.md §3).
fn take_with_deadline<B: Backend + ?Sized>(
    b: &B,
    set: &'static str,
    inc_before: u64,
    ctl: DumpCtl<'_>,
) -> Result<(Rows, ExpiryIndex), HelperError> {
    if ctl.stopped(b) {
        return Err(deadline_exceeded_error());
    }
    let cap = sets::MAXELEM as usize;
    // Sized from the header (expired entries not yet collected included), so the copy isn't
    // built by doubling; a failed header read just starts small unless the request deadline
    // already elapsed or cancellation fired.
    let expect = match b.ipset_header_before(set, ctl.deadline, ctl.cancelled) {
        Ok(Some(h)) => (h.elements.unwrap_or(0) as usize).min(cap),
        Err(e) if ctl.stopped(b) => {
            return Err(HelperError {
                code: error_code::INTERNAL.into(),
                message: e.to_string(),
                set_incarnation: None,
            });
        }
        _ => 0,
    };
    if ctl.stopped(b) {
        return Err(deadline_exceeded_error());
    }
    let mut acc = ListAcc {
        rows: Rows::new(set, expect),
        expiry: ExpiryIndex::new(),
        cap,
        over: 0,
        foreign: Vec::new(),
        foreign_over: 0,
    };
    let res = b.ipset_list_observed_before(set, ctl.deadline, ctl.cancelled, &mut |m, obs| {
        acc.record(m, obs);
    });
    if acc.over > 0 {
        tracing::warn!(
            set,
            over = acc.over,
            "dump: set holds more entries than maxelem; the rest are left out"
        );
    }
    match res {
        Ok(_) => {}
        Err(e) if e.is_no_set() => {
            if ctl.recreated(set, inc_before) {
                return Err(set_recreated_error());
            }
            return Err(HelperError {
                code: error_code::NO_SET.into(),
                message: format!("no set {set}"),
                set_incarnation: Some(inc_before),
            });
        }
        Err(e) => {
            return Err(HelperError {
                code: error_code::INTERNAL.into(),
                message: e.to_string(),
                set_incarnation: None,
            });
        }
    }
    if ctl.recreated(set, inc_before) {
        return Err(set_recreated_error());
    }
    cleanup_foreign(b, set, inc_before, acc.foreign, acc.foreign_over, ctl)?;
    Ok((acc.rows, acc.expiry))
}

fn parse_cursor(c: &str) -> Option<(u64, usize)> {
    if c.len() > MAX_CURSOR_LEN {
        return None;
    }
    let (id, off) = c.split_once('.')?;
    Some((id.parse().ok()?, off.parse().ok()?))
}

fn slice_rows(
    rows: &Rows,
    expiry: &ExpiryIndex,
    offset: usize,
    limit: usize,
    now: Duration,
) -> (Vec<DumpEntry>, usize) {
    let mut entries = Vec::with_capacity(limit.min(rows.len().saturating_sub(offset)));
    let mut i = offset;
    let mut epoch_idx = expiry.epoch_for(offset);
    while i < rows.len() && entries.len() < limit {
        let (src, dst, stored) = rows.get(i);
        let row_idx = i;
        i += 1;
        let Some(left) = expiry.remaining(row_idx, stored, now, &mut epoch_idx) else {
            continue; // expired since observation
        };
        entries.push(DumpEntry {
            src,
            dst,
            timeout_s: left,
        });
    }
    (entries, i)
}

#[derive(Clone, Copy, Default)]
struct DumpCtl<'a> {
    deadline: Option<Duration>,
    cancelled: Option<&'a AtomicBool>,
    gate: Option<&'a DumpGate>,
    shared: Option<&'a Shared>,
}

impl<'a> DumpCtl<'a> {
    fn stopped<B: Backend + ?Sized>(&self, b: &B) -> bool {
        self.gate.is_some_and(DumpGate::is_cancelled) || stop_requested(b, self.deadline, self.cancelled)
    }

    fn incarnation(&self, set: &'static str) -> u64 {
        self.shared.map_or(1, |s| s.set_incarnation(set))
    }

    fn recreated(&self, set: &'static str, expected: u64) -> bool {
        self.shared
            .is_some_and(|s| !s.set_incarnation_stable(set, expected))
    }

    fn check_page<B: Backend + ?Sized>(
        &self,
        b: &B,
        set: &'static str,
        expected_inc: u64,
    ) -> Result<(), HelperError> {
        if self.stopped(b) {
            return Err(deadline_exceeded_error());
        }
        if self.recreated(set, expected_inc) {
            return Err(set_recreated_error());
        }
        Ok(())
    }
}

/// Serves one `dump` page. Blocking (the first page lists the set from the kernel within
/// [`DUMP_REQUEST_BUDGET`]).
pub fn page<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    req: &DumpRequest,
) -> Result<DumpResponse, HelperError> {
    let deadline = b.mono().saturating_add(DUMP_REQUEST_BUDGET);
    page_before_inner(
        store,
        b,
        req,
        DumpCtl {
            deadline: Some(deadline),
            cancelled: None,
            gate: None,
            shared: None,
        },
    )
}

/// Serves one `dump` page bounded by a pre-captured absolute monotonic `deadline` (from protocol
/// dispatch) and an optional cancellation flag.
pub fn page_before<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    req: &DumpRequest,
    deadline: Option<Duration>,
    cancelled: Option<&AtomicBool>,
) -> Result<DumpResponse, HelperError> {
    page_before_inner(
        store,
        b,
        req,
        DumpCtl {
            deadline,
            cancelled,
            gate: None,
            shared: None,
        },
    )
}

/// Serves one `dump` page with a [`DumpGate`] so cancellation checks and snapshot publication
/// serialize under the [`DumpStore`] mutex, enabling race-free cursor rollback on caller timeout
/// or response-write failure.
pub fn page_before_gated<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    req: &DumpRequest,
    deadline: Option<Duration>,
    gate: &DumpGate,
) -> Result<DumpResponse, HelperError> {
    page_before_inner(
        store,
        b,
        req,
        DumpCtl {
            deadline,
            cancelled: Some(gate.flag()),
            gate: Some(gate),
            shared: None,
        },
    )
}

/// Serves one `dump` page bound to [`Shared`]'s timed-set incarnation counters and a [`DumpGate`].
pub fn page_before_gated_shared<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    shared: &Shared,
    req: &DumpRequest,
    deadline: Option<Duration>,
    gate: &DumpGate,
) -> Result<DumpResponse, HelperError> {
    page_before_inner(
        store,
        b,
        req,
        DumpCtl {
            deadline,
            cancelled: Some(gate.flag()),
            gate: Some(gate),
            shared: Some(shared),
        },
    )
}

fn page_first_inner<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    set: &'static str,
    limit: usize,
    ctl: DumpCtl<'_>,
) -> Result<DumpResponse, HelperError> {
    let inc_before = ctl.incarnation(set);
    // The slot is taken before the listing, so copies being built count too.
    let slot = reserve(store, b, ctl)?;
    let (rows, expiry) = take_with_deadline(b, set, inc_before, ctl)?;

    // Acquire the store lock before slicing and publishing so a concurrent caller timeout,
    // set recreation, or `DumpGate::cancel_and_release` serializes with publication and slicing.
    let mut st = lock(store);
    if let Err(e) = ctl.check_page(b, set, inc_before) {
        drop(rows);
        drop(expiry);
        slot.release(&mut st);
        return Err(e);
    }
    let now = b.mono();
    let (entries, next_off) = slice_rows(&rows, &expiry, 0, limit, now);
    if let Err(e) = ctl.check_page(b, set, inc_before) {
        drop(rows);
        drop(expiry);
        slot.release(&mut st);
        return Err(e);
    }
    let next_cursor = if next_off < rows.len() {
        slot.into_kept(&mut st);
        st.snaps
            .retain(|s| s.pinned || now.saturating_sub(s.used) < CURSOR_TTL);
        st.next_id = st.next_id.wrapping_add(1);
        if st.next_id == 0 {
            st.next_id = 1;
        }
        let id = st.next_id;
        st.snaps.push(Snap {
            id,
            set,
            incarnation: inc_before,
            used: now,
            rows,
            expiry,
            pinned: ctl.gate.is_some(),
        });
        if let Some(g) = ctl.gate {
            g.published_id.store(id, Ordering::Release);
        }
        Some(format!("{id}.{next_off}"))
    } else {
        drop(rows);
        drop(expiry);
        slot.release(&mut st);
        None
    };
    Ok(DumpResponse {
        entries,
        next_cursor,
        sampled_at_ms: Some(duration_ms(now)),
        set_incarnation: Some(inc_before),
    })
}

fn page_cursor_inner<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    set: &'static str,
    cursor: &str,
    limit: usize,
    ctl: DumpCtl<'_>,
) -> Result<DumpResponse, HelperError> {
    let (id, off) = parse_cursor(cursor).ok_or_else(|| invalid("malformed cursor"))?;
    let mut st = lock(store);
    if ctl.stopped(b) {
        st.snaps.retain(|s| s.pinned || !(s.id == id && s.set == set));
        return Err(deadline_exceeded_error());
    }
    let now = b.mono();
    st.snaps
        .retain(|s| s.pinned || now.saturating_sub(s.used) < CURSOR_TTL);
    let Some(pos) = st.snaps.iter().position(|s| s.id == id && s.set == set) else {
        return Err(HelperError {
            code: error_code::CURSOR_EXPIRED.into(),
            message: "cursor expired; restart the dump".into(),
            set_incarnation: None,
        });
    };
    if st.snaps[pos].pinned {
        return Err(HelperError {
            code: error_code::BUSY.into(),
            message: "dump cursor response still in flight; retry".into(),
            set_incarnation: None,
        });
    }
    let snap_inc = st.snaps[pos].incarnation;
    if ctl.recreated(set, snap_inc) {
        st.snaps.remove(pos);
        return Err(set_recreated_error());
    }
    let (entries, next_off) = {
        let snap = &st.snaps[pos];
        slice_rows(&snap.rows, &snap.expiry, off, limit, now)
    };
    if let Err(e) = ctl.check_page(b, set, snap_inc) {
        st.snaps.remove(pos);
        return Err(e);
    }
    let snap_len = st.snaps[pos].rows.len();
    st.snaps[pos].used = now;
    let next_cursor = if next_off < snap_len {
        if let Some(g) = ctl.gate {
            st.snaps[pos].pinned = true;
            g.published_id.store(id, Ordering::Release);
        }
        Some(format!("{id}.{next_off}"))
    } else {
        st.snaps.remove(pos);
        None
    };
    Ok(DumpResponse {
        entries,
        next_cursor,
        sampled_at_ms: Some(duration_ms(now)),
        set_incarnation: Some(snap_inc),
    })
}

fn page_before_inner<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    req: &DumpRequest,
    ctl: DumpCtl<'_>,
) -> Result<DumpResponse, HelperError> {
    if ctl.stopped(b) {
        return Err(deadline_exceeded_error());
    }
    let set = sets::TIMED
        .iter()
        .copied()
        .find(|s| *s == req.set)
        .ok_or_else(|| invalid("dump reaches only the four timed sets"))?;
    if req.limit == 0 {
        return Err(invalid("limit must be at least 1"));
    }
    let limit = req.limit.min(MAX_DUMP_LIMIT) as usize;
    match &req.cursor {
        None => page_first_inner(store, b, set, limit, ctl),
        Some(c) => page_cursor_inner(store, b, set, c, limit, ctl),
    }
}

#[cfg(test)]
fn page_with_budget<B: Backend + ?Sized>(
    store: &Mutex<DumpStore>,
    b: &B,
    req: &DumpRequest,
    budget: Option<Duration>,
) -> Result<DumpResponse, HelperError> {
    let deadline = budget.map(|d| b.mono().saturating_add(d));
    page_before(store, b, req, deadline, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeBackend;
    use crate::ipset::{CreateSpec, SetFamily, SetType};

    fn setup(n: u32) -> FakeBackend {
        let b = FakeBackend::new();
        b.ipset_create(&CreateSpec {
            name: "picket4".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let ops: Vec<SetOp> = (0..n)
            .map(|i| SetOp {
                set: "picket4",
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 1, 10).into(),
                    Ipv4Addr::from(0x0a00_0000 + i).into(),
                ),
                // Entry i lives 10 + i seconds.
                timeout: Some(10 + i),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        b
    }

    fn req(cursor: Option<String>, limit: u32) -> DumpRequest {
        DumpRequest {
            set: "picket4".into(),
            cursor,
            limit,
        }
    }

    #[test]
    fn fake_list_accounts_for_time_spent_in_a_previous_callback() {
        let b = setup(2);
        let mut timeouts = Vec::new();
        b.ipset_list("picket4", &mut |member| {
            timeouts.push(member.timeout);
            b.advance(Duration::from_secs(2));
        })
        .unwrap();
        assert_eq!(timeouts, [Some(10), Some(9)]);
    }

    #[test]
    fn pages_age_timeouts_and_drop_expired() {
        let b = setup(100);
        let store = Mutex::new(DumpStore::default());
        let p1 = page(&store, &b, &req(None, 40)).unwrap();
        assert_eq!(p1.entries.len(), 40);
        let first_t: Vec<u32> = p1.entries.iter().map(|e| e.timeout_s).collect();
        assert!(first_t.iter().all(|t| (10..110).contains(t)));
        // 30 s later the next page reports what is left now; entries with ≤ 30 s are gone.
        b.advance(Duration::from_secs(30));
        let p2 = page(&store, &b, &req(p1.next_cursor.clone(), 40)).unwrap();
        for e in &p2.entries {
            let IpAddr::V4(d) = e.dst else { panic!() };
            let i = u32::from(d) - 0x0a00_0000;
            assert_eq!(
                e.timeout_s,
                10 + i - 30,
                "timeout as of this page, not the listing"
            );
        }
        let mut all = p1.entries.len() + p2.entries.len();
        let mut cur = p2.next_cursor;
        while let Some(c) = cur {
            let p = page(&store, &b, &req(Some(c), 40)).unwrap();
            assert!(p.entries.len() <= 40);
            all += p.entries.len();
            cur = p.next_cursor;
        }
        // The first 40 were served before the clock moved; among the other 60, those with
        // 10 + i ≤ 30 (i ≤ 20) expired — none of them, as i ≥ 40 there.
        assert_eq!(all, 100);
        // The last page removed the copy: its cursor is gone.
        assert!(store.lock().unwrap().snaps.is_empty());
    }

    #[test]
    fn limit_is_capped_and_validated() {
        let b = setup(5000);
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 100_000)).unwrap();
        assert_eq!(p.entries.len(), MAX_DUMP_LIMIT as usize);
        assert!(p.next_cursor.is_some());
        assert_eq!(page(&store, &b, &req(None, 0)).unwrap_err().code, "invalid");
        let bad = DumpRequest {
            set: "picket-static4".into(),
            cursor: None,
            limit: 10,
        };
        assert_eq!(page(&store, &b, &bad).unwrap_err().code, "invalid");
        let p = page(&store, &b, &req(Some("999.0".into()), 10)).unwrap_err();
        assert_eq!(p.code, "cursor_expired");
    }

    #[test]
    fn members_picket_never_adds_are_left_out_and_deleted() {
        // A /24 pair (added by hand): the edge can neither see nor delete it, and it would
        // allow a whole range, so the dump drops it from the set.
        let b = setup(3);
        let wide = Elem {
            ip: Ipv4Addr::new(10, 9, 0, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
            cidr2: Some(32),
        };
        let narrow_dst = Elem {
            cidr2: Some(16),
            ..Elem::host_pair(
                Ipv4Addr::new(192, 168, 1, 10).into(),
                Ipv4Addr::new(8, 8, 0, 0).into(),
            )
        };
        let ops: Vec<SetOp> = [wide, narrow_dst]
            .into_iter()
            .map(|elem| SetOp {
                set: "picket4",
                elem,
                timeout: Some(100),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 100)).unwrap();
        assert_eq!(p.entries.len(), 3);
        assert!(
            p.entries
                .iter()
                .all(|e| e.src == Some(Ipv4Addr::new(192, 168, 1, 10).into()))
        );
        assert!(
            !p.entries
                .iter()
                .any(|e| e.dst == IpAddr::from(Ipv4Addr::new(8, 8, 0, 0)))
        );
        let left = b.members("picket4");
        assert_eq!(left.len(), 3);
        assert!(
            left.iter()
                .all(|(e, _)| e.cidr == Some(32) && e.cidr2 == Some(32))
        );
    }

    #[test]
    fn a_full_ipv6_pair_copy_stays_compact() {
        // README "Bounded", MemoryMax=64M: a full picket6 copy is 40 bytes a row (32-byte pair +
        // 8-byte nanosecond expiry = 10 MiB; ≤ 20 MiB for MAX_SNAPSHOTS = 2), with no
        // over-allocation or overflow side table.
        let b = FakeBackend::new();
        b.ipset_create(&CreateSpec {
            name: "picket6".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet6,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        })
        .unwrap();
        let ops: Vec<SetOp> = (0..sets::MAXELEM as u128)
            .map(|i| SetOp {
                set: "picket6",
                elem: Elem::host_pair(
                    Ipv6Addr::from(0xfd00_u128 << 112 | i).into(),
                    Ipv6Addr::from(0x2001_0db8_u128 << 96 | i).into(),
                ),
                timeout: Some(300),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        drop(ops);
        let store = Mutex::new(DumpStore::default());
        let r = DumpRequest {
            set: "picket6".into(),
            cursor: None,
            limit: 10,
        };
        let p = page(&store, &b, &r).unwrap();
        assert_eq!(p.entries.len(), 10);
        let st = store.lock().unwrap();
        let bytes = st.bytes();
        assert_eq!(st.snaps[0].expiry.epochs.len(), 1);
        assert!(
            bytes <= sets::MAXELEM as usize * 40 + 64 * 1024,
            "{bytes} bytes for a full IPv6 pair set"
        );
    }

    #[test]
    fn listings_in_progress_take_a_slot() {
        // At most MAX_SNAPSHOTS copies exist at once, kept or still being listed: a first page
        // that finds every slot taken by a listing is refused as busy, not listed.
        let b = setup(10);
        let store = Mutex::new(DumpStore::default());
        let held: Vec<_> = (0..MAX_SNAPSHOTS)
            .map(|_| reserve(&store, &b, DumpCtl::default()).unwrap())
            .collect();
        assert_eq!(page(&store, &b, &req(None, 2)).unwrap_err().code, "busy");
        drop(held);
        assert!(page(&store, &b, &req(None, 2)).is_ok());
        // A kept copy gives way to a new listing (least recently used first).
        for _ in 0..MAX_SNAPSHOTS + 1 {
            page(&store, &b, &req(None, 2)).unwrap();
        }
        assert_eq!(store.lock().unwrap().snaps.len(), MAX_SNAPSHOTS);
    }

    #[test]
    fn idle_cursor_expires_and_slots_are_bounded() {
        let b = setup(10);
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 2)).unwrap();
        b.advance(CURSOR_TTL + Duration::from_secs(1));
        assert_eq!(
            page(&store, &b, &req(p.next_cursor, 2)).unwrap_err().code,
            "cursor_expired"
        );
        for _ in 0..5 {
            page(&store, &b, &req(None, 2)).unwrap();
        }
        assert!(store.lock().unwrap().snaps.len() <= MAX_SNAPSHOTS);
    }

    #[test]
    fn delays_before_and_after_observation_age_rows_from_observation_time() {
        let b = FakeBackend::new();
        b.ipset_create(&CreateSpec {
            name: "picket4".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        // Entries i=0..10 expire at T0 + 36 + 2*i.
        let mut ops: Vec<SetOp> = (0..10u32)
            .map(|i| SetOp {
                set: "picket4",
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 1, 10).into(),
                    Ipv4Addr::from(0x0a00_0000 + i).into(),
                ),
                timeout: Some(36 + 2 * i),
            })
            .collect();
        // Plus one wide-prefix foreign member deleted after ipset_list (triggering del_ctl_delay).
        ops.push(SetOp {
            set: "picket4",
            elem: Elem {
                ip: Ipv4Addr::new(203, 0, 113, 0).into(),
                cidr: Some(24),
                ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
                cidr2: Some(32),
            },
            timeout: Some(300),
        });
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));

        // 20 s header delay + 10 s pre-list delay (30 s before observation), 1 s per row across
        // 11 members (host rows i=0..=9 observed at T0+30..T0+39, foreign at T0+40), plus 5 s
        // post-list and 2 s foreign-delete delay (page 1 served at T0+47).
        // Aging from before header would subtract 47 s from every row's observed timeout (6..15 s)
        // and drop all 10 live rows; aging from each row's observation keeps i=6..=9 live with
        // their exact remaining lifetimes (1, 3, 5, 7 s) and drops i=0..=5 (expired by T0+47).
        {
            let mut st = b.st();
            st.header_delay = Duration::from_secs(20);
            st.list_before_delay = Duration::from_secs(10);
            st.list_per_row_delay = Duration::from_secs(1);
            st.list_after_delay = Duration::from_secs(5);
            st.del_ctl_delay = Duration::from_secs(2);
        }

        let store = Mutex::new(DumpStore::default());
        let p1 = page_with_budget(&store, &b, &req(None, 2), None).unwrap();
        assert_eq!(
            p1.entries
                .iter()
                .map(|e| (e.dst, e.timeout_s))
                .collect::<Vec<_>>(),
            vec![
                (IpAddr::from(Ipv4Addr::from(0x0a00_0006)), 1),
                (IpAddr::from(Ipv4Addr::from(0x0a00_0007)), 3),
            ]
        );
        assert!(p1.next_cursor.is_some());

        // Clear delays and read page 2 one second later (T0+48): i=8,9 have 4 and 6 s left.
        {
            let mut st = b.st();
            st.header_delay = Duration::ZERO;
            st.list_before_delay = Duration::ZERO;
            st.list_per_row_delay = Duration::ZERO;
            st.list_after_delay = Duration::ZERO;
            st.del_ctl_delay = Duration::ZERO;
        }
        b.advance(Duration::from_secs(1));
        let p2 = page(&store, &b, &req(p1.next_cursor, 4)).unwrap();
        assert_eq!(
            p2.entries
                .iter()
                .map(|e| (e.dst, e.timeout_s))
                .collect::<Vec<_>>(),
            vec![
                (IpAddr::from(Ipv4Addr::from(0x0a00_0008)), 4),
                (IpAddr::from(Ipv4Addr::from(0x0a00_0009)), 6),
            ]
        );
        assert!(p2.next_cursor.is_none());
    }

    #[test]
    fn multiple_sets_post_capture_use_time_and_bounded_memory() {
        use std::sync::Arc;

        let b = Arc::new(setup(20)); // picket4: timeouts 10..30 s
        b.ipset_create(&CreateSpec {
            name: "picket6".into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet6,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        b.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let v6_ops: Vec<SetOp> = (0..20u128)
            .map(|i| SetOp {
                set: "picket6",
                elem: Elem::host_pair(
                    Ipv6Addr::from(0xfd00_u128 << 112 | i).into(),
                    Ipv6Addr::from(0x2001_0db8_u128 << 96 | i).into(),
                ),
                timeout: Some(10 + i as u32),
            })
            .collect();
        let g4_ops: Vec<SetOp> = (0..6u32)
            .map(|i| SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::from(0x0b00_0000 + i).into()),
                timeout: Some(250),
            })
            .collect();
        assert!(b.ipset_add(&v6_ops).iter().all(|r| r.is_ok()));
        assert!(b.ipset_add(&g4_ops).iter().all(|r| r.is_ok()));

        // Part 1: Multiple sets — dump picket4 (dump_x) at T0, then dump picket6 (dump_a) whose
        // capture finishes 15 s after observation while dump_x is refreshed at +5 s.
        // dump_a's page 1 ages by 15 s, its `used` is recorded at +15 s, and a third dump of
        // picket-g4 evicts dump_x (used at +5 s) rather than dump_a (used at +15 s).
        let store = Arc::new(Mutex::new(DumpStore::default()));
        let dump_x = page(&store, &*b, &req(None, 2)).unwrap();
        let x_cursor = dump_x.next_cursor.expect("first picket4 page must have a cursor");
        let refresh_x = x_cursor.clone();
        let hook_store = store.clone();
        b.st().on_list_after = Some(Box::new(move |fb: &FakeBackend| {
            fb.advance(Duration::from_secs(5));
            page(&hook_store, fb, &req(Some(refresh_x.clone()), 2)).unwrap();
            fb.advance(Duration::from_secs(10));
        }));
        let req6 = DumpRequest {
            set: "picket6".into(),
            cursor: None,
            limit: 2,
        };
        let dump_a = page_with_budget(&store, &*b, &req6, None).unwrap();
        assert_eq!(dump_a.entries.len(), 2);
        assert_eq!(dump_a.entries[0].timeout_s, 1);
        assert_eq!(dump_a.entries[1].timeout_s, 2);

        let req_g4 = DumpRequest {
            set: "picket-g4".into(),
            cursor: None,
            limit: 2,
        };
        let _dump_c = page(&store, &*b, &req_g4).unwrap();
        let resume_a = DumpRequest {
            cursor: Some(dump_a.next_cursor.expect("first picket6 page must have a cursor")),
            ..req6
        };
        let a2 = page(&store, &*b, &resume_a).unwrap();
        assert_eq!(a2.entries.len(), 2);
        assert!(a2.entries[0].dst > dump_a.entries[1].dst);
        assert_eq!(
            page(&store, &*b, &req(Some(x_cursor), 2)).unwrap_err().code,
            error_code::CURSOR_EXPIRED,
        );

        // Part 2: Header delay exceeding CURSOR_TTL (125 s) + 3 s post-observation delay:
        // rows observed at T+125 s only age by the 3 s after observation, and `used` is recorded
        // post-capture so page 2 remains valid 10 s later.
        let store2 = Mutex::new(DumpStore::default());
        {
            let mut st = b.st();
            st.header_delay = CURSOR_TTL + Duration::from_secs(5);
            st.list_after_delay = Duration::from_secs(3);
        }
        let p1 = page_with_budget(&store2, &*b, &req_g4, None).unwrap();
        // g4 entries were added at T0 with 250 s; 15 s elapsed in Part 1, then 125 s header
        // delay => observed with 110 s left, aged 3 s after observation => 107 s.
        assert_eq!(p1.entries.len(), 2);
        assert_eq!(p1.entries[0].timeout_s, 107);
        {
            let mut st = b.st();
            st.header_delay = Duration::ZERO;
            st.list_after_delay = Duration::ZERO;
        }
        b.advance(Duration::from_secs(10));
        let p2 = page(
            &store2,
            &*b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: Some(p1.next_cursor.expect("first picket-g4 page must have a cursor")),
                limit: 2,
            },
        )
        .unwrap();
        assert_eq!(p2.entries.len(), 2);
        assert!(p2.entries[0].dst > p1.entries[1].dst);
        assert_eq!(p2.entries[0].timeout_s, 97);

        // Part 3: Slow streaming across 2500 rows with 100 ms spacing stores exact per-row
        // nanosecond expiries inline in each row's 8-byte slot with one epoch and exact byte
        // accounting.
        let slow = FakeBackend::new();
        slow.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(600),
            maxelem: 262_144,
        })
        .unwrap();
        let n = 2500u32;
        let ops: Vec<SetOp> = (0..n)
            .map(|i| SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::from(0x0c00_0000 + i).into()),
                timeout: Some(500),
            })
            .collect();
        assert!(slow.ipset_add(&ops).iter().all(|r| r.is_ok()));
        slow.st().list_per_row_delay = Duration::from_millis(100);
        let store3 = Mutex::new(DumpStore::default());
        let first = page_with_budget(&store3, &slow, &req_g4, None).unwrap();
        assert_eq!(first.entries.len(), 2);
        // Row 0 observed at T0 with 500 s; page 1 served at T0 + 249.9 s => 250 s remaining.
        assert_eq!(first.entries[0].timeout_s, 250);
        {
            let st = store3.lock().unwrap();
            let snap = &st.snaps[0];
            assert_eq!(snap.expiry.epochs.len(), 1);
            assert_eq!(st.bytes(), snap.rows.bytes() + snap.expiry.bytes());
        }
        // Page all the way to the tail (observed near T0+249.9 s) and confirm late rows also
        // report ~250 s left (not over-aged by 250 s).
        let mut cur = first.next_cursor;
        let mut last_entries = Vec::new();
        let mut total = first.entries.len();
        while let Some(c) = cur {
            let p = page(
                &store3,
                &slow,
                &DumpRequest {
                    set: "picket-g4".into(),
                    cursor: Some(c),
                    limit: 500,
                },
            )
            .unwrap();
            total += p.entries.len();
            last_entries = p.entries;
            cur = p.next_cursor;
        }
        assert_eq!(total, n as usize);
        let tail_t = last_entries.last().unwrap().timeout_s;
        assert!((249..=251).contains(&tail_t), "tail row timeout_s = {tail_t}");
    }

    #[test]
    fn exact_per_row_expiry_across_1026_rows_one_second_apart() {
        // 1,026 rows observed 1 s apart, all expiring at T0 + 1,026 s.
        // Page 1 at T0 + 1,025 s has exactly 1 s left on every single row; none may be dropped.
        let make_backend = || {
            let b = FakeBackend::new();
            b.ipset_create(&CreateSpec {
                name: "picket-g4".into(),
                set_type: SetType::HashIp,
                family: SetFamily::Inet,
                revision: 0,
                timeout: Some(1200),
                maxelem: 262_144,
            })
            .unwrap();
            let ops: Vec<SetOp> = (0..1026u32)
                .map(|i| SetOp {
                    set: "picket-g4",
                    elem: Elem::ip(Ipv4Addr::from(0x0d00_0000 + i).into()),
                    timeout: Some(1026),
                })
                .collect();
            assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
            b.st().list_per_row_delay = Duration::from_secs(1);
            b
        };

        // Single first page covering all 1,026 rows at T0 + 1,025 s.
        let b = make_backend();
        let store = Mutex::new(DumpStore::default());
        let p1 = page_with_budget(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 2000,
            },
            None,
        )
        .unwrap();
        assert_eq!(
            p1.entries.len(),
            1026,
            "every row has 1 s left and must stay live"
        );
        assert!(p1.entries.iter().all(|e| e.timeout_s == 1));
        assert!(p1.next_cursor.is_none());

        // Multi-page rounding boundary: +499 ms keeps all remaining rows at 1 s; +500 ms expires
        // all remaining rows together (matching `(elapsed_ms + 500) / 1000` half-up rounding).
        let b_live = make_backend();
        let store_live = Mutex::new(DumpStore::default());
        let first = page_with_budget(
            &store_live,
            &b_live,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 500,
            },
            None,
        )
        .unwrap();
        assert_eq!(first.entries.len(), 500);
        assert!(first.entries.iter().all(|e| e.timeout_s == 1));
        {
            let st = store_live.lock().unwrap();
            assert_eq!(st.snaps[0].expiry.epochs.len(), 1);
        }
        b_live.advance(Duration::from_millis(499));
        let mut total = first.entries.len();
        let mut cur = first.next_cursor;
        while let Some(c) = cur {
            let p = page(
                &store_live,
                &b_live,
                &DumpRequest {
                    set: "picket-g4".into(),
                    cursor: Some(c),
                    limit: 500,
                },
            )
            .unwrap();
            assert!(p.entries.iter().all(|e| e.timeout_s == 1));
            total += p.entries.len();
            cur = p.next_cursor;
        }
        assert_eq!(total, 1026);

        let b_exp = make_backend();
        let store_exp = Mutex::new(DumpStore::default());
        let first = page_with_budget(
            &store_exp,
            &b_exp,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 500,
            },
            None,
        )
        .unwrap();
        b_exp.advance(Duration::from_millis(500));
        let rest = page(
            &store_exp,
            &b_exp,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: first.next_cursor,
                limit: 1000,
            },
        )
        .unwrap();
        assert!(rest.entries.is_empty());
        assert!(rest.next_cursor.is_none());
    }

    /// Independent `Duration` reference for per-row half-second aging:
    /// `timeout_s.saturating_sub(((now - obs).as_millis() + 500) / 1000)`.
    fn ref_remaining(obs: Duration, timeout_s: u32, now: Duration) -> Option<u32> {
        if timeout_s == 0 {
            return Some(0);
        }
        let elapsed_s = u32::try_from((now.saturating_sub(obs).as_millis() + 500) / 1000).unwrap_or(u32::MAX);
        let left = timeout_s.saturating_sub(elapsed_s);
        (left > 0).then_some(left)
    }

    #[test]
    fn submillisecond_rounding_matches_duration_reference() {
        use picket_api::helper::MAX_TIMEOUT_S;

        // 1. Direct regression case: timeout = 1 s, obs = epoch + 0.900 ms,
        //    page now = epoch + 500.100 ms => true elapsed = 499.200 ms < 500 ms => live (1 s).
        //    Truncating obs and now independently to whole ms would give 500 ms - 0 ms = 500 ms
        //    and wrongly expire the row.
        let epoch = Duration::new(100, 123_456_789);
        let obs = epoch + Duration::from_micros(900);
        let page_now = epoch + Duration::from_micros(500_100);
        let mut idx = ExpiryIndex::new();
        let _s0 = idx.encode(0, 10, epoch);
        let s1 = idx.encode(1, 1, obs);
        let mut epoch_idx = idx.epoch_for(1);
        assert_eq!(
            idx.remaining(1, s1, page_now, &mut epoch_idx),
            Some(1),
            "499.200 ms elapsed must remain live"
        );
        assert_eq!(
            idx.remaining(1, s1, page_now, &mut epoch_idx),
            ref_remaining(obs, 1, page_now)
        );
        // Exact single-nanosecond boundary around 500 ms:
        for (delta, want) in [
            (Duration::from_nanos(499_999_999), Some(1)),
            (Duration::from_nanos(500_000_000), None),
            (Duration::from_nanos(500_000_001), None),
        ] {
            let now = obs + delta;
            assert_eq!(idx.remaining(1, s1, now, &mut epoch_idx), want);
            assert_eq!(ref_remaining(obs, 1, now), want);
        }

        // 2. Exhaustive grid comparing ExpiryIndex against the independent Duration reference
        //    across fractional origins, fractional observation offsets, and elapsed deltas
        //    below, at, and above 500 ms.
        let origins = [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::new(42, 123_456_789),
            Duration::new(999, 999_999_999),
            Duration::new(10_000_000_000, 500_000_001),
        ];
        let obs_offsets = [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_micros(900),
            Duration::from_nanos(999_999),
            Duration::from_nanos(499_999_999),
            Duration::from_nanos(500_000_000),
            Duration::from_nanos(500_000_001),
            Duration::from_nanos(999_999_999),
            Duration::new(1, 500_900_000),
        ];
        let elapsed_deltas = [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_millis(499),
            Duration::from_micros(499_200),
            Duration::from_nanos(499_999_000),
            Duration::from_nanos(499_999_999),
            Duration::from_nanos(500_000_000),
            Duration::from_nanos(500_000_001),
            Duration::from_micros(500_100),
            Duration::from_nanos(999_999_999),
            Duration::new(1, 499_999_999),
            Duration::new(1, 500_000_000),
            Duration::new(1, 500_000_001),
        ];
        let timeouts = [0, 1, 2, 10, MAX_TIMEOUT_S, 4_294_967, u32::MAX];

        for &origin in &origins {
            let mut idx = ExpiryIndex::new();
            let mut rows = Vec::new();
            // Anchor epoch at `origin` with fractional nanoseconds.
            let anchor = idx.encode(0, 100, origin);
            rows.push((0usize, origin, 100u32, anchor));
            for &off in &obs_offsets {
                let row_obs = origin + off;
                for &t in &timeouts {
                    let row_idx = rows.len();
                    let stored = idx.encode(row_idx, t, row_obs);
                    rows.push((row_idx, row_obs, t, stored));
                }
            }
            assert_eq!(idx.epochs.len(), 1);
            for &delta in &elapsed_deltas {
                let mut e_idx = idx.epoch_for(0);
                for &(row_idx, row_obs, t, stored) in &rows {
                    let now = row_obs + delta;
                    let got = idx.remaining(row_idx, stored, now, &mut e_idx);
                    let want = ref_remaining(row_obs, t, now);
                    assert_eq!(
                        got, want,
                        "mismatch for origin={origin:?} obs={row_obs:?} t={t} delta={delta:?}"
                    );
                }
            }
        }

        // 3. End-to-end dump::page test for the exact 0.900 ms / 500.100 ms case and the
        //    single-nanosecond 499_999_999 ns vs 500_000_000 ns transition on page 2.
        let make_subms_backend = || {
            let b = FakeBackend::new();
            b.advance(Duration::new(100, 123_456_789));
            b.ipset_create(&CreateSpec {
                name: "picket-g4".into(),
                set_type: SetType::HashIp,
                family: SetFamily::Inet,
                revision: 0,
                timeout: Some(300),
                maxelem: 262_144,
            })
            .unwrap();
            let ops = [
                // Row 0 observed at epoch with 10 s -> aged 500.100 ms -> 9 s on page 1.
                SetOp {
                    set: "picket-g4",
                    elem: Elem::ip(Ipv4Addr::new(10, 0, 0, 1).into()),
                    timeout: Some(10),
                },
                // Row 1 observed at epoch + 900 us with 1 s -> aged 499.200 ms -> stays live (1 s).
                SetOp {
                    set: "picket-g4",
                    elem: Elem::ip(Ipv4Addr::new(10, 0, 0, 2).into()),
                    timeout: Some(1),
                },
            ];
            assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
            let mut st = b.st();
            st.list_per_row_delay = Duration::from_micros(900);
            st.list_after_delay = Duration::from_micros(499_200);
            drop(st);
            b
        };

        // Full page 1 at epoch + 500.100 ms keeps row 1 live with 1 s left.
        let b = make_subms_backend();
        let store = Mutex::new(DumpStore::default());
        let p = page(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(
            p.entries.iter().map(|e| (e.dst, e.timeout_s)).collect::<Vec<_>>(),
            vec![
                (IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)), 9),
                (IpAddr::from(Ipv4Addr::new(10, 0, 0, 2)), 1),
            ]
        );

        // Page 2 at obs_1 + 499_999_999 ns stays live; at obs_1 + 500_000_000 ns expires.
        for (extra_ns, expect_live) in [(799_999u64, true), (800_000u64, false)] {
            let b = make_subms_backend();
            let store = Mutex::new(DumpStore::default());
            let p1 = page(
                &store,
                &b,
                &DumpRequest {
                    set: "picket-g4".into(),
                    cursor: None,
                    limit: 1,
                },
            )
            .unwrap();
            assert_eq!(p1.entries[0].timeout_s, 9);
            {
                let mut st = b.st();
                st.list_per_row_delay = Duration::ZERO;
                st.list_after_delay = Duration::ZERO;
            }
            b.advance(Duration::from_nanos(extra_ns));
            let p2 = page(
                &store,
                &b,
                &DumpRequest {
                    set: "picket-g4".into(),
                    cursor: p1.next_cursor,
                    limit: 10,
                },
            )
            .unwrap();
            if expect_live {
                assert_eq!(p2.entries.len(), 1);
                assert_eq!(p2.entries[0].timeout_s, 1);
            } else {
                assert!(p2.entries.is_empty());
            }
            assert!(p2.next_cursor.is_none());
        }
    }

    #[test]
    fn expiry_boundaries_permanent_max_timeout_u32_max_and_long_capture() {
        use picket_api::helper::MAX_TIMEOUT_S;

        // 1. Unit boundary proofs on ExpiryIndex against ref_remaining:
        //    - permanent (0) stays Some(0) across arbitrary elapsed time
        //    - MAX_TIMEOUT_S, 4_294_967 s, and u32::MAX s all stay inline with exact ns precision
        //    - EPOCH_SPAN_NS - 1 ns stays in the current epoch; EPOCH_SPAN_NS starts a new epoch
        //    - multi-century capture with fractional origins stays exact across epoch switches
        let origin = Duration::new(1000, 333_333_333);
        let span_minus_1 = Duration::new(
            u64::try_from((EPOCH_SPAN_NS - 1) / NS_PER_SEC).unwrap(),
            u32::try_from((EPOCH_SPAN_NS - 1) % NS_PER_SEC).unwrap(),
        );
        let span_exact = Duration::new(
            u64::try_from(EPOCH_SPAN_NS / NS_PER_SEC).unwrap(),
            u32::try_from(EPOCH_SPAN_NS % NS_PER_SEC).unwrap(),
        );
        let mut idx = ExpiryIndex::new();
        let obs0 = origin;
        let obs1 = origin + Duration::from_nanos(777_777);
        let obs2 = origin + Duration::from_secs(1) + Duration::from_nanos(999_999);
        let obs3 = origin + span_minus_1;
        let obs4 = origin + span_exact;
        let obs5 = obs4 + span_exact + Duration::from_nanos(444_444);

        let entries = [
            (0usize, obs0, 0u32, idx.encode(0, 0, obs0)),
            (1, obs0, MAX_TIMEOUT_S, idx.encode(1, MAX_TIMEOUT_S, obs0)),
            (2, obs1, 4_294_967, idx.encode(2, 4_294_967, obs1)),
            (3, obs2, u32::MAX, idx.encode(3, u32::MAX, obs2)),
            // Upper seam of epoch 0: obs_rel = EPOCH_SPAN_NS - 1 with u32::MAX timeout still fits
            // inline in u64 without switching epochs.
            (4, obs3, u32::MAX, idx.encode(4, u32::MAX, obs3)),
            // Exact EPOCH_SPAN_NS starts epoch 1.
            (5, obs4, MAX_TIMEOUT_S, idx.encode(5, MAX_TIMEOUT_S, obs4)),
            // Second > 316.9-year jump starts epoch 2.
            (6, obs5, u32::MAX, idx.encode(6, u32::MAX, obs5)),
        ];
        assert_eq!(entries[0].3.get(), PERMANENT);
        assert_eq!(idx.epochs.len(), 3);
        assert_eq!(idx.epochs[0], (1, obs0));
        assert_eq!(idx.epochs[1], (5, obs4));
        assert_eq!(idx.epochs[2], (6, obs5));

        // Verify single-nanosecond boundary parity against ref_remaining for every entry and
        // arbitrary page start offsets across epoch boundaries.
        for start_off in 0..entries.len() {
            for delta in [
                Duration::ZERO,
                Duration::from_nanos(499_999_999),
                Duration::from_nanos(500_000_000),
                Duration::from_nanos(500_000_001),
                Duration::from_secs(86_400 * 100),
            ] {
                let mut e_idx = idx.epoch_for(start_off);
                for &(row_idx, obs, t, stored) in &entries[start_off..] {
                    let now = obs + delta;
                    assert_eq!(
                        idx.remaining(row_idx, stored, now, &mut e_idx),
                        ref_remaining(obs, t, now),
                        "start={start_off} row={row_idx} t={t} delta={delta:?}"
                    );
                }
            }
        }
        // Shared page clock across the 1 ns epoch-0 / epoch-1 seam (row 4 at EPOCH_SPAN_NS - 1 ns,
        // row 5 at EPOCH_SPAN_NS): at obs4 + 499_999_999 ns, row 4 has elapsed 500_000_000 ns
        // (rounds to 1 s) while row 5 has elapsed 499_999_999 ns (rounds to 0 s).
        for now in [
            obs4 + Duration::from_nanos(499_999_998),
            obs4 + Duration::from_nanos(499_999_999),
            obs4 + Duration::from_nanos(500_000_000),
        ] {
            let mut e_idx = idx.epoch_for(0);
            for &(row_idx, obs, t, stored) in &entries[..6] {
                assert_eq!(
                    idx.remaining(row_idx, stored, now, &mut e_idx),
                    ref_remaining(obs, t, now),
                    "cross-epoch shared now={now:?} row={row_idx}"
                );
            }
        }
        // Extreme future timestamp (Duration::MAX): timed rows expire cleanly, permanent stays 0.
        let mut e_idx = idx.epoch_for(0);
        assert_eq!(idx.remaining(0, entries[0].3, Duration::MAX, &mut e_idx), Some(0));
        assert_eq!(idx.remaining(1, entries[1].3, Duration::MAX, &mut e_idx), None);
        assert_eq!(idx.remaining(6, entries[6].3, Duration::MAX, &mut e_idx), None);

        // 2. End-to-end dump::page proof combining > 49.71-day timeout, permanent (0), and a
        //    51-day capture span — all inline in a single epoch with exact byte accounting.
        let b = FakeBackend::new();
        b.advance(Duration::new(500, 900_000));
        b.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let life_s = 55 * 86_400u32 + 100;
        let ops = [
            SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(10, 0, 0, 1).into()),
                timeout: Some(life_s),
            },
            SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(10, 0, 0, 2).into()),
                timeout: Some(0),
            },
            SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(10, 0, 0, 3).into()),
                timeout: Some(life_s),
            },
            SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(10, 0, 0, 4).into()),
                timeout: Some(life_s),
            },
        ];
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        b.st().list_per_row_delay = Duration::from_secs(17 * 86_400);
        let store = Mutex::new(DumpStore::default());
        let expect_p1 = 4 * 86_400u32 + 100;
        let p1 = page_with_budget(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 2,
            },
            None,
        )
        .unwrap();
        assert_eq!(
            p1.entries.iter().map(|e| e.timeout_s).collect::<Vec<_>>(),
            vec![expect_p1, 0]
        );
        {
            let st = store.lock().unwrap();
            let snap = &st.snaps[0];
            assert_eq!(snap.expiry.epochs.len(), 1);
            assert_eq!(st.bytes(), snap.rows.bytes() + snap.expiry.bytes());
        }
        b.advance(Duration::from_secs(10));
        let p2 = page(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: p1.next_cursor,
                limit: 2,
            },
        )
        .unwrap();
        assert_eq!(
            p2.entries.iter().map(|e| e.timeout_s).collect::<Vec<_>>(),
            vec![expect_p1 - 10, expect_p1 - 10]
        );
        assert!(p2.next_cursor.is_none());
    }

    #[test]
    fn concurrent_first_pages_never_return_cursor_expired() {
        use std::sync::{Arc, Barrier};

        let b = Arc::new(setup(20));
        b.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let ops: Vec<SetOp> = (0..20u32)
            .map(|i| SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::from(0x0b00_0000 + i).into()),
                timeout: Some(60 + i),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));

        let store = Arc::new(Mutex::new(DumpStore::default()));
        let threads = 6;
        let iters = 150;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let (b, store, barrier) = (b.clone(), store.clone(), barrier.clone());
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for iter in 0..iters {
                    let set = if (tid + iter) % 2 == 0 {
                        "picket4"
                    } else {
                        "picket-g4"
                    };
                    let r = DumpRequest {
                        set: set.into(),
                        cursor: None,
                        limit: 2,
                    };
                    match page(&store, &*b, &r) {
                        Ok(resp) => {
                            assert_eq!(resp.entries.len(), 2);
                            assert!(resp.next_cursor.is_some());
                        }
                        Err(e) => {
                            assert_eq!(
                                e.code,
                                error_code::BUSY,
                                "first page must succeed or report busy, never {e:?}"
                            );
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let st = store.lock().unwrap();
        assert_eq!(st.listing, 0);
        assert!(st.snaps.len() <= MAX_SNAPSHOTS);
    }

    #[test]
    fn list_decode_and_callback_delays_never_overstate_remaining_lifetime() {
        // 1. Multi-member datagrams with header delay, pre-list network wait, inter-datagram wait,
        //    and user-space decode delay: header/network waits are NOT charged, while decode delay
        //    after datagram receipt IS charged so page 1 never overstates remaining lifetime.
        let b = FakeBackend::new();
        b.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        })
        .unwrap();
        let ops: Vec<SetOp> = (0..8u32)
            .map(|i| SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::from(0x0a10_0000 + i).into()),
                timeout: Some(50),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));

        {
            let mut st = b.st();
            st.header_delay = Duration::from_secs(20); // T0+20 (not charged)
            st.list_before_delay = Duration::from_secs(10); // T0+30: dgram 0 snapshotted (20 s)
            st.list_dgram_rows = 4;
            st.list_decode_delay = Duration::from_secs(3); // T0+33 after dgram 0, T0+38 after dgram 1
            st.list_per_row_delay = Duration::from_secs(2); // T0+35: dgram 1 snapshotted (15 s)
        }
        let store = Mutex::new(DumpStore::default());
        let p = page_with_budget(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 16,
            },
            None,
        )
        .unwrap();
        // Page served at T0+38 s: true remaining lifetime is 50 - 38 = 12 s for every entry.
        assert_eq!(p.entries.len(), 8);
        assert!(
            p.entries.iter().all(|e| e.timeout_s == 12),
            "decode delay must be charged so lifetimes are never overstated: {:?}",
            p.entries
        );

        // 2. A 1 s entry whose decode takes 500 ms expires on page 1 rather than appearing live.
        let b_exp = FakeBackend::new();
        b_exp
            .ipset_create(&CreateSpec {
                name: "picket-g4".into(),
                set_type: SetType::HashIp,
                family: SetFamily::Inet,
                revision: 0,
                timeout: Some(300),
                maxelem: sets::MAXELEM,
            })
            .unwrap();
        assert!(
            b_exp.ipset_add(&[SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(10, 20, 0, 1).into()),
                timeout: Some(1),
            }])[0]
                .is_ok()
        );
        b_exp.st().list_decode_delay = Duration::from_millis(500);
        let store_exp = Mutex::new(DumpStore::default());
        let p_exp = page(
            &store_exp,
            &b_exp,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 10,
            },
        )
        .unwrap();
        assert!(p_exp.entries.is_empty());

        // 3. Within a multi-row datagram, callback delay on row 0 does not push later rows'
        //    observation stamps forward past the datagram's receipt timestamp.
        let b_cb = setup(4);
        b_cb.st().list_dgram_rows = 3;
        let t0 = b_cb.mono();
        let mut seen = Vec::new();
        b_cb.ipset_list_observed("picket4", &mut |m, obs| {
            seen.push((m.timeout, obs));
            if seen.len() == 1 {
                b_cb.advance(Duration::from_secs(2));
            }
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![
                (Some(10), t0),
                (Some(11), t0),
                (Some(12), t0),
                // Datagram 2 starts after row 0's 2 s callback delay => observed at t0+2 s with 11 s.
                (Some(11), t0 + Duration::from_secs(2)),
            ]
        );
    }

    #[test]
    fn foreign_cleanup_failures_and_cap_fail_closed_without_saving_cursor() {
        use crate::fake::CtlLog;

        let make_wide = |i: u32| Elem {
            ip: Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
            cidr2: Some(32),
        };
        let add_foreign = |b: &FakeBackend, count: u32| {
            let ops: Vec<SetOp> = (0..count)
                .map(|i| SetOp {
                    set: "picket4",
                    elem: make_wide(i),
                    timeout: Some(300),
                })
                .collect();
            assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        };

        // 1. Unit accounting check on `delete_foreign_with`: short batch and oversized result vec
        //    never underflow or miscount deleted vs failed.
        let dummy_ops: Vec<SetOp> = (0..4)
            .map(|i| SetOp {
                set: "picket4",
                elem: make_wide(i),
                timeout: None,
            })
            .collect();
        let short = delete_foreign_with(
            dummy_ops.clone(),
            || false,
            |batch| {
                if batch.len() == 4 {
                    vec![Ok(()), Ok(())] // 2 missing entries -> short_batch
                } else {
                    vec![] // fresh-socket retry makes zero progress -> stop
                }
            },
        );
        assert_eq!(short.deleted, 2);
        assert_eq!(short.failed, 2);
        assert_eq!(short.first_error.as_deref(), Some("short_batch"));
        assert!(!short.only_missing_set);

        let mixed = delete_foreign_with(
            dummy_ops.clone(),
            || false,
            |_| {
                vec![
                    Err(IpsetError::Kernel(1)),
                    Err(IpsetError::Kernel(2)),
                    Ok(()),
                    Ok(()),
                ]
            },
        );
        assert_eq!(mixed.failed, 2);
        assert!(!mixed.only_missing_set);

        let missing = delete_foreign_with(
            dummy_ops.clone(),
            || false,
            |ops| vec![Err(IpsetError::Kernel(2)); ops.len()],
        );
        assert!(missing.only_missing_set);

        let over_err = delete_foreign_with(dummy_ops, || false, |_| vec![Err(IpsetError::Kernel(1)); 10]);
        assert_eq!(over_err.deleted, 0);
        assert_eq!(over_err.failed, 4);
        assert_eq!(over_err.first_error.as_deref(), Some("permission"));

        // 2. Transient transport failure mid-cleanup recovers on a fresh socket and succeeds.
        let b = setup(3);
        add_foreign(&b, 100);
        {
            let mut st = b.st();
            st.del_ctl_faults.push_back((64, IpsetError::Timeout));
            st.ctl_log = Some(Vec::new());
        }
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 2)).unwrap();
        assert_eq!(p.entries.len(), 2);
        assert!(p.next_cursor.is_some());
        assert_eq!(b.members("picket4").len(), 3, "all 100 foreign entries deleted");
        let log = b.st().ctl_log.take().unwrap();
        assert_eq!(log.len(), 2);
        match &log[1] {
            CtlLog::Del { elems, .. } => assert_eq!(elems.len(), 36),
            other => panic!("expected Del, got {other:?}"),
        }

        // 3. Persistent cleanup outage fails closed: returns INTERNAL, releases slot, saves NO
        //    snapshot or cursor, and later healthy dump cleans up remaining foreign members.
        let b = setup(3);
        add_foreign(&b, 4);
        {
            let mut st = b.st();
            st.del_ctl_faults.push_back((1, IpsetError::Timeout));
            st.del_ctl_faults.push_back((0, IpsetError::Timeout));
            st.ctl_log = Some(Vec::new());
        }
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 2)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        {
            let st = store.lock().unwrap();
            assert_eq!(st.listing, 0);
            assert!(
                st.snaps.is_empty(),
                "failed cleanup must not save a partial cursor"
            );
            assert_eq!(st.bytes(), 0);
        }
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 2);
        assert_eq!(b.members("picket4").len(), 3 + 3);

        // Transport recovers: fresh dump cleans up the remaining 3 foreign entries and succeeds.
        let p1 = page(&store, &b, &req(None, 2)).unwrap();
        assert_eq!(p1.entries.len(), 2);
        assert!(p1.next_cursor.is_some());
        assert_eq!(b.members("picket4").len(), 3);

        // Both a permission error and ENOENT with a still-present set must reach the caller.
        for errno in [1, 2] {
            let b = setup(3);
            add_foreign(&b, 2);
            {
                let mut st = b.st();
                st.del_ctl_faults.push_back((1, IpsetError::Kernel(errno)));
                st.ctl_log = Some(Vec::new());
            }
            let store = Mutex::new(DumpStore::default());
            let err = page(&store, &b, &req(None, 2)).unwrap_err();
            assert_eq!(err.code, error_code::INTERNAL);
            assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 1);
            assert!(store.lock().unwrap().snaps.is_empty());
        }

        // 5. Foreign count exceeding MAX_FOREIGN deletes a bounded MAX_FOREIGN batch, fails closed
        //    with no saved cursor, and the next dump deletes the rest and succeeds.
        let b = setup(3);
        add_foreign(&b, MAX_FOREIGN as u32 + 5);
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 2)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        {
            let st = store.lock().unwrap();
            assert_eq!(st.listing, 0);
            assert!(st.snaps.is_empty());
            assert_eq!(st.bytes(), 0);
        }
        assert_eq!(b.members("picket4").len(), 3 + 5);
        let p = page(&store, &b, &req(None, 10)).unwrap();
        assert_eq!(p.entries.len(), 3);
        assert!(p.next_cursor.is_none());
        assert_eq!(b.members("picket4").len(), 3);
    }

    #[test]
    fn foreign_cleanup_respects_end_to_end_request_budget_and_fails_closed() {
        let make_wide = |i: u32| Elem {
            ip: Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
            cidr2: Some(32),
        };
        let add_foreign = |b: &FakeBackend, count: u32| {
            let ops: Vec<SetOp> = (0..count)
                .map(|i| SetOp {
                    set: "picket4",
                    elem: make_wide(i),
                    timeout: Some(300),
                })
                .collect();
            assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        };

        // 1. Slow successful list (6 s) + 5 s timeout on initial delete: clamped to the remaining
        //    2 s of DUMP_REQUEST_BUDGET (8 s total, inside edge's 10 s RPC timeout), fails closed
        //    without saving a cursor or leaking a listing slot, and leaves other sets healthy.
        let b = setup(3);
        b.ipset_create(&CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        })
        .unwrap();
        assert!(
            b.ipset_add(&[SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(8, 8, 8, 8).into()),
                timeout: Some(120),
            }])[0]
                .is_ok()
        );
        add_foreign(&b, 100);
        {
            let mut st = b.st();
            st.list_before_delay = Duration::from_secs(6);
            st.del_ctl_delay = Duration::from_secs(5);
            st.del_ctl_faults.push_back((64, IpsetError::Timeout));
            st.ctl_log = Some(Vec::new());
        }
        let t0 = b.mono();
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 2)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(
            b.mono() - t0,
            DUMP_REQUEST_BUDGET,
            "slow list + initial delete timeout must clamp to absolute 8 s deadline"
        );
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 1);
        {
            let st = store.lock().unwrap();
            assert_eq!(st.listing, 0);
            assert!(st.snaps.is_empty());
        }
        assert_eq!(b.members("picket4").len(), 3 + 36);

        // Other timed set dumps cleanly with no leaked slot.
        {
            let mut st = b.st();
            st.list_before_delay = Duration::ZERO;
            st.del_ctl_delay = Duration::ZERO;
        }
        let g4 = page(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(g4.entries.len(), 1);

        // Next healthy dump of picket4 cleans the remaining 36 entries and succeeds.
        let p = page(&store, &b, &req(None, 10)).unwrap();
        assert_eq!(p.entries.len(), 3);
        assert_eq!(b.members("picket4").len(), 3);

        // 2. Multi-chunk cleanup datagrams hitting absolute deadline mid-cleanup (5.5 s list +
        //    1 s per 64-entry cleanup chunk ACK wait across 200 entries -> chunks 0 and 1 ack by
        //    7.5 s, chunk 2 is sent at 7.5 s and its ACK wait hits the 8.0 s deadline so chunk 2
        //    may have applied in the kernel while chunk 3 (the remaining 8 entries) is never sent;
        //    fails closed with no published cursor).
        let b = setup(3);
        add_foreign(&b, 200);
        {
            let mut st = b.st();
            st.list_before_delay = Duration::from_millis(5500);
            st.del_ctl_chunk_delay = Duration::from_secs(1);
            st.ctl_log = Some(Vec::new());
        }
        let t0 = b.mono();
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 10)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(b.mono() - t0, DUMP_REQUEST_BUDGET);
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 1);
        assert_eq!(
            b.members("picket4").len(),
            3 + (200 - 192),
            "chunk 2 sent at 7.5 s may apply before ACK timeout at 8 s, while chunk 3 (8 entries) must never be sent"
        );
        {
            let st = store.lock().unwrap();
            assert_eq!(st.listing, 0);
            assert!(st.snaps.is_empty());
        }

        // 3. Late final header confirmation (6 s list + 1.5 s ENOENT delete + 5 s stalled final
        //    header): clamped to 8.0 s, returns INTERNAL (never NO_SET and never exceeds deadline).
        let b = setup(3);
        add_foreign(&b, 2);
        {
            let mut st = b.st();
            st.header_delays.push_back(Duration::ZERO); // initial sizing header
            st.header_delays.push_back(Duration::from_secs(5)); // late final confirmation header
            st.list_before_delay = Duration::from_secs(6);
            st.del_ctl_delay = Duration::from_millis(1500);
            st.del_ctl_faults.push_back((0, IpsetError::Kernel(2)));
        }
        let t0 = b.mono();
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 10)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(b.mono() - t0, DUMP_REQUEST_BUDGET);
        {
            let st = store.lock().unwrap();
            assert_eq!(st.listing, 0);
            assert!(st.snaps.is_empty());
        }

        // 4. Socket setup/reopen delay exceeding deadline stops at 8.0 s with clean slot.
        let b = setup(3);
        {
            let mut st = b.st();
            st.ctl_socket_open = false;
            st.ctl_open_delay = Duration::from_secs(9);
        }
        let t0 = b.mono();
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 10)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(b.mono() - t0, DUMP_REQUEST_BUDGET);
        assert_eq!(store.lock().unwrap().listing, 0);

        // 5. Healthy slow list (6 s) + healthy fast one-shot foreign cleanup (10 ms) succeeds.
        let b = setup(3);
        add_foreign(&b, 10);
        {
            let mut st = b.st();
            st.list_before_delay = Duration::from_secs(6);
            st.del_ctl_delay = Duration::from_millis(10);
        }
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 10)).unwrap();
        assert_eq!(p.entries.len(), 3);
        assert_eq!(b.members("picket4").len(), 3);

        // 6. Fast transport error (100 ms) well within DUMP_REQUEST_BUDGET recovers on a fresh
        //    socket in one dump request.
        let b = setup(3);
        add_foreign(&b, 100);
        {
            let mut st = b.st();
            st.del_ctl_delay = Duration::from_millis(100);
            st.del_ctl_faults
                .push_back((64, IpsetError::Io("broken pipe".into())));
            st.ctl_log = Some(Vec::new());
        }
        let store = Mutex::new(DumpStore::default());
        let p = page(&store, &b, &req(None, 2)).unwrap();
        assert_eq!(p.entries.len(), 2);
        assert!(p.next_cursor.is_some());
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 2);
        assert_eq!(b.members("picket4").len(), 3);
    }

    #[test]
    fn dump_enforces_end_to_end_deadline_across_queue_delay_ctl_lock_and_cancellation() {
        let make_wide = |i: u32| Elem {
            ip: Ipv4Addr::new(10, 9, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
            cidr2: Some(24),
        };
        let add_foreign = |b: &FakeBackend, count: u32| {
            let ops: Vec<SetOp> = (0..count)
                .map(|i| SetOp {
                    set: "picket4",
                    elem: make_wide(i),
                    timeout: Some(300),
                })
                .collect();
            assert!(b.ipset_add(&ops).iter().all(|r| r.is_ok()));
        };

        // 1. Pre-expired deadline (request sat in blocking queue past budget): fails closed with
        //    INTERNAL without touching DumpStore (existing cursor stays intact), calling ctl, or
        //    running foreign-member cleanup.
        let b = setup(3);
        add_foreign(&b, 4);
        let store = Mutex::new(DumpStore::default());
        let g4_spec = CreateSpec {
            name: "picket-g4".into(),
            set_type: SetType::HashIp,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        };
        b.ipset_create(&g4_spec).unwrap();
        assert!(
            b.ipset_add(&[
                SetOp {
                    set: "picket-g4",
                    elem: Elem::ip(Ipv4Addr::new(8, 8, 8, 8).into()),
                    timeout: Some(120),
                },
                SetOp {
                    set: "picket-g4",
                    elem: Elem::ip(Ipv4Addr::new(8, 8, 4, 4).into()),
                    timeout: Some(120),
                },
            ])
            .iter()
            .all(|r| r.is_ok())
        );
        let g4_p1 = page(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: None,
                limit: 1,
            },
        )
        .unwrap();
        assert!(g4_p1.next_cursor.is_some());

        let dispatched_at = b.mono();
        let deadline = dispatched_at + DUMP_REQUEST_BUDGET;
        b.advance(DUMP_REQUEST_BUDGET); // queued for full 8 s before worker starts
        b.st().ctl_deadline_calls = 0;
        let err = page_before(&store, &b, &req(None, 10), Some(deadline), None).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(
            b.st().ctl_deadline_calls,
            0,
            "expired queued dump must not touch ctl"
        );
        assert_eq!(b.members("picket4").len(), 3 + 4, "no foreign cleanup applied");
        assert_eq!(store.lock().unwrap().listing, 0);
        // Existing sibling snapshot stays intact (was not evicted by the expired request).
        let g4_p2 = page(
            &store,
            &b,
            &DumpRequest {
                set: "picket-g4".into(),
                cursor: g4_p1.next_cursor,
                limit: 1,
            },
        )
        .unwrap();
        assert_eq!(g4_p2.entries.len(), 1);

        // 2. Partial queue delay (6 s before starting) + 5 s delete timeout: total elapsed from
        //    dispatch clamps to exact 8 s DUMP_REQUEST_BUDGET.
        let b = setup(3);
        add_foreign(&b, 10);
        {
            let mut st = b.st();
            st.del_ctl_delay = Duration::from_secs(5);
            st.del_ctl_faults.push_back((0, IpsetError::Timeout));
        }
        let t0 = b.mono();
        let deadline = t0 + DUMP_REQUEST_BUDGET;
        b.advance(Duration::from_secs(6));
        let store = Mutex::new(DumpStore::default());
        let err = page_before(&store, &b, &req(None, 10), Some(deadline), None).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(b.mono() - t0, DUMP_REQUEST_BUDGET);
        assert_eq!(store.lock().unwrap().listing, 0);

        // 3. Shared `ctl` lock contention eats into the same absolute deadline:
        //    6 s ctl lock wait on initial header + 5 s delete timeout clamps at exact 8 s;
        //    9 s ctl lock wait fails immediately at 8 s with 0 socket opens and 0 deletions.
        let b = setup(3);
        add_foreign(&b, 4);
        {
            let mut st = b.st();
            st.ctl_lock_delays.push_back(Duration::from_secs(6));
            st.del_ctl_delay = Duration::from_secs(5);
            st.del_ctl_faults.push_back((0, IpsetError::Timeout));
        }
        let t0 = b.mono();
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 10)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(b.mono() - t0, DUMP_REQUEST_BUDGET);
        assert_eq!(store.lock().unwrap().listing, 0);

        let b = setup(3);
        add_foreign(&b, 4);
        {
            let mut st = b.st();
            st.ctl_socket_open = false;
            st.ctl_socket_opens = 0;
            st.ctl_lock_delay = Duration::from_secs(9);
        }
        let t0 = b.mono();
        let store = Mutex::new(DumpStore::default());
        let err = page(&store, &b, &req(None, 10)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(b.mono() - t0, DUMP_REQUEST_BUDGET);
        assert_eq!(
            b.st().ctl_socket_opens,
            0,
            "ctl lock timeout must abort before opening netlink socket"
        );
        assert_eq!(b.members("picket4").len(), 3 + 4);
        assert_eq!(store.lock().unwrap().listing, 0);

        // 4. Cancellation triggered right after listing stops cleanup cleanly with zero foreign
        //    deletes applied and zero leaked DumpStore slots.
        let b = setup(3);
        add_foreign(&b, 5);
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&cancelled);
        {
            let mut st = b.st();
            st.ctl_log = Some(Vec::new());
            st.on_list_after = Some(Box::new(move |_| {
                flag.store(true, Ordering::Release);
            }));
        }
        let store = Mutex::new(DumpStore::default());
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err = page_before(&store, &b, &req(None, 10), Some(deadline), Some(&cancelled)).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert!(
            b.st().ctl_log.as_ref().unwrap().is_empty(),
            "cancelled worker must not apply foreign deletions after timeout"
        );
        assert_eq!(b.members("picket4").len(), 3 + 5);
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());

        // 5. Cancellation mid-delete-cleanup stops after chunk 0 (never applies chunks 1..3),
        //    returns INTERNAL, and leaves DumpStore clean with zero leaked slots.
        let b = setup(3);
        add_foreign(&b, 200);
        let gate = std::sync::Arc::new(DumpGate::new());
        let gate_hook = std::sync::Arc::clone(&gate);
        {
            let mut st = b.st();
            st.on_del_ctl_chunk = Some(Box::new(move |chunk_idx| {
                if chunk_idx == 0 {
                    gate_hook.flag().store(true, Ordering::Release);
                }
            }));
        }
        let store = Mutex::new(DumpStore::default());
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err = page_before_gated(&store, &b, &req(None, 2), Some(deadline), &gate).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert_eq!(
            b.members("picket4").len(),
            3 + (200 - 64),
            "cancellation mid-cleanup must stop before applying chunk 1"
        );
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());

        // 6. Synchronized publication rollback and pinning via DumpGate:
        //    (a) two later first-page dumps must NOT evict a published cursor while its response
        //        guard is still active (pinned), and once both slots are pinned a third returns BUSY;
        //    (b) committing unpins the cursor so page 2 succeeds;
        //    (c) cancelling before commit immediately removes that cursor under the DumpStore lock.
        let b = setup(6);
        let store = Mutex::new(DumpStore::default());
        let gate1 = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let p1 = page_before_gated(&store, &b, &req(None, 2), Some(deadline), &gate1).unwrap();
        assert!(p1.next_cursor.is_some());
        assert_eq!(store.lock().unwrap().snaps.len(), 1);

        // Two later unpinned first-pages take slot 2 and evict each other, never evicting pinned p1!
        let _later_a = page(&store, &b, &req(None, 2)).unwrap();
        let _later_b = page(&store, &b, &req(None, 2)).unwrap();
        assert_eq!(store.lock().unwrap().snaps.len(), MAX_SNAPSHOTS);
        assert!(
            store.lock().unwrap().snaps.iter().any(|s| s.pinned),
            "pinned cursor must survive two later first-page dumps"
        );
        // Pinning slot 2 as well causes a further first-page dump to return BUSY (no pinned eviction).
        let gate2 = DumpGate::new();
        let p2_pinned = page_before_gated(&store, &b, &req(None, 2), Some(deadline), &gate2).unwrap();
        assert!(p2_pinned.next_cursor.is_some());
        assert_eq!(
            page(&store, &b, &req(None, 2)).unwrap_err().code,
            error_code::BUSY
        );
        // Commit gate1 -> unpinned; page 2 with p1's cursor still succeeds!
        gate1.commit(&store);
        let p1_next = page(&store, &b, &req(p1.next_cursor, 2)).unwrap();
        assert_eq!(p1_next.entries.len(), 2);

        // Cancelling gate2 immediately removes its pinned snapshot under the store lock.
        gate2.cancel_and_release(&store);
        assert_eq!(
            page(&store, &b, &req(p2_pinned.next_cursor, 2)).unwrap_err().code,
            error_code::CURSOR_EXPIRED
        );
    }

    #[test]
    fn incarnation_binding_and_peer_probe_gate_fail_closed() {
        let add_foreign = |b: &FakeBackend, n: u32| {
            let ops: Vec<SetOp> = (0..n)
                .map(|i| SetOp {
                    set: "picket4",
                    elem: Elem {
                        ip: Ipv4Addr::new(10, 210, (i / 256) as u8, (i % 256) as u8).into(),
                        cidr: Some(24),
                        ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
                        cidr2: Some(32),
                    },
                    timeout: Some(100),
                })
                .collect();
            assert!(b.ipset_add(&ops).iter().all(Result::is_ok));
        };

        // 1. Set incarnation bumped during listing rejects first page with CURSOR_EXPIRED,
        //    skips foreign cleanup, and leaks no snapshot or listing slot.
        let b = setup(6);
        b.advance(Duration::from_millis(2_500));
        add_foreign(&b, 3);
        let shared = Shared::new();
        let shared_hook = Arc::clone(&shared);
        {
            let mut st = b.st();
            st.ctl_log = Some(Vec::new());
            st.on_list_after = Some(Box::new(move |_| {
                shared_hook.bump_set_incarnation(sets::PICKET4);
                shared_hook.bump_set_incarnation(sets::PICKET4);
            }));
        }
        let store = Mutex::new(DumpStore::default());
        let gate = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err =
            page_before_gated_shared(&store, &b, &shared, &req(None, 2), Some(deadline), &gate).unwrap_err();
        assert_eq!(err.code, error_code::CURSOR_EXPIRED);
        assert!(
            b.st().ctl_log.as_ref().unwrap().is_empty(),
            "recreated set during listing must skip foreign cleanup on the new incarnation"
        );
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());

        // 2. Successful Page 1 carries exact `sampled_at_ms` and `set_incarnation`, and an
        //    incarnation bump before Page 2 evicts the stale cursor with CURSOR_EXPIRED.
        let b = setup(6);
        b.advance(Duration::from_millis(1_250));
        let shared = Shared::new();
        let expected_inc = shared.bump_set_incarnation(sets::PICKET4);
        let store = Mutex::new(DumpStore::default());
        let gate1 = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let p1 =
            page_before_gated_shared(&store, &b, &shared, &req(None, 2), Some(deadline), &gate1).unwrap();
        assert_eq!(p1.sampled_at_ms, Some(duration_ms(b.mono())));
        assert_eq!(p1.set_incarnation, Some(expected_inc));
        assert!(p1.next_cursor.is_some());
        gate1.commit(&store);

        shared.bump_set_incarnation(sets::PICKET4);
        let gate2 = DumpGate::new();
        let p2_err = page_before_gated_shared(
            &store,
            &b,
            &shared,
            &req(p1.next_cursor, 2),
            Some(deadline),
            &gate2,
        )
        .unwrap_err();
        assert_eq!(p2_err.code, error_code::CURSOR_EXPIRED);
        assert!(
            store.lock().unwrap().snaps.is_empty(),
            "stale cursor must be evicted when set incarnation advances"
        );

        // 3. Synchronous peer-hangup probe on DumpGate cancels before cleanup_foreign runs
        //    even if `cancelled` was not set externally (models silent-epoll SHUT_RD).
        let b = setup(3);
        add_foreign(&b, 4);
        let peer_gone = Arc::new(AtomicBool::new(false));
        let probe_flag = Arc::clone(&peer_gone);
        let gate = DumpGate::with_peer_probe(Arc::new(move || probe_flag.load(Ordering::Acquire)));
        let hook_flag = Arc::clone(&peer_gone);
        {
            let mut st = b.st();
            st.ctl_log = Some(Vec::new());
            st.on_list_after = Some(Box::new(move |_| {
                hook_flag.store(true, Ordering::Release);
            }));
        }
        let store = Mutex::new(DumpStore::default());
        let shared = Shared::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err =
            page_before_gated_shared(&store, &b, &shared, &req(None, 10), Some(deadline), &gate).unwrap_err();
        assert_eq!(err.code, error_code::INTERNAL);
        assert!(gate.flag().load(Ordering::Acquire));
        assert!(
            b.st().ctl_log.as_ref().unwrap().is_empty(),
            "peer hangup probe must abort before cleanup_foreign"
        );
        assert_eq!(b.members("picket4").len(), 3 + 4);
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());
    }

    #[test]
    fn stale_foreign_cleanup_never_deletes_from_replacement_set_before_or_on_retry() {
        let wide_elem = |i: u32| Elem {
            ip: Ipv4Addr::new(10, 220, (i / 256) as u8, (i % 256) as u8).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
            cidr2: Some(32),
        };
        let recreate_with = |b: &FakeBackend, shared: &Shared, keep: Elem| {
            shared.bump_set_incarnation(sets::PICKET4);
            b.destroy_behind_back(sets::PICKET4);
            b.ipset_create(&CreateSpec {
                name: sets::PICKET4.into(),
                set_type: SetType::HashNetNet,
                family: SetFamily::Inet,
                revision: 0,
                timeout: Some(300),
                maxelem: 262_144,
            })
            .unwrap();
            shared.bump_set_incarnation(sets::PICKET4);
            assert!(
                b.ipset_add(&[SetOp {
                    set: sets::PICKET4,
                    elem: keep,
                    timeout: Some(300),
                }])
                .iter()
                .all(Result::is_ok)
            );
        };

        // 1. Recreation happens AFTER dump's pre-cleanup check, right before `ipset_del_ctl_guarded`
        //    acquires the control lock. Replacement set contains the exact same wide-prefix member;
        //    guarded delete MUST abort under ctl serialization with zero deletes submitted.
        let b = setup(2);
        let shared = Shared::new();
        let target_elem = wide_elem(0);
        assert!(
            b.ipset_add(&[SetOp {
                set: sets::PICKET4,
                elem: target_elem,
                timeout: Some(300),
            }])
            .iter()
            .all(Result::is_ok)
        );
        let shared_hook = Arc::clone(&shared);
        {
            let mut st = b.st();
            st.ctl_del_calls = 0;
            st.ctl_log = Some(Vec::new());
            st.del_ctl_before_acquire_hooks
                .push_back(Box::new(move |backend| {
                    recreate_with(backend, &shared_hook, target_elem);
                }));
        }
        let store = Mutex::new(DumpStore::default());
        let gate = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err =
            page_before_gated_shared(&store, &b, &shared, &req(None, 10), Some(deadline), &gate).unwrap_err();
        assert_eq!(err.code, error_code::CURSOR_EXPIRED);
        assert_eq!(
            b.st().ctl_del_calls,
            0,
            "guarded delete must abort under ctl lock before sending into replacement set"
        );
        assert!(b.st().ctl_log.as_ref().unwrap().is_empty());
        assert_eq!(
            b.members(sets::PICKET4).len(),
            1,
            "replacement set member must remain untouched"
        );
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());

        // 2. Recreation happens mid-cleanup after chunk 0 (with a transport fault on op 64 that
        //    would otherwise trigger retry of ops 64..140). Retry/next chunk MUST abort under ctl
        //    serialization without deleting the replacement set's member and return CURSOR_EXPIRED.
        let b = Arc::new(setup(2));
        let shared = Shared::new();
        let foreign_ops: Vec<SetOp> = (0..140u32)
            .map(|i| SetOp {
                set: sets::PICKET4,
                elem: wide_elem(i),
                timeout: Some(300),
            })
            .collect();
        assert!(b.ipset_add(&foreign_ops).iter().all(Result::is_ok));
        let replacement_member = wide_elem(70);
        let b_hook = Arc::clone(&b);
        let shared_hook = Arc::clone(&shared);
        {
            let mut st = b.st();
            st.ctl_del_calls = 0;
            // Transport error at op 64 forces a retry after chunk 0 succeeds on inc 1.
            st.del_ctl_faults.push_back((64, IpsetError::Timeout));
            st.on_del_ctl_chunk = Some(Box::new(move |chunk_idx| {
                if chunk_idx == 0 {
                    recreate_with(&b_hook, &shared_hook, replacement_member);
                }
            }));
        }
        let store = Mutex::new(DumpStore::default());
        let gate = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err = page_before_gated_shared(&store, &*b, &shared, &req(None, 10), Some(deadline), &gate)
            .unwrap_err();
        assert_eq!(err.code, error_code::CURSOR_EXPIRED);
        assert_eq!(
            b.st().ctl_del_calls,
            1,
            "only the initial pre-recreation batch may enter ctl; retry must not touch replacement set"
        );
        assert_eq!(
            b.members(sets::PICKET4),
            vec![(replacement_member, Some(300))],
            "replacement set member must survive stale cleanup retry"
        );
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());

        // 3. Recreation happens right AFTER batch 0 hits a transport fault and BEFORE retry 1
        //    acquires the control lock (even after passing `delete_foreign_with`'s outer check).
        //    Retry 1 MUST abort under ctl serialization without deleting the replacement member.
        let b = setup(2);
        let shared = Shared::new();
        let e0 = wide_elem(10);
        let e1 = wide_elem(11);
        assert!(
            b.ipset_add(&[
                SetOp {
                    set: sets::PICKET4,
                    elem: e0,
                    timeout: Some(300),
                },
                SetOp {
                    set: sets::PICKET4,
                    elem: e1,
                    timeout: Some(300),
                },
            ])
            .iter()
            .all(Result::is_ok)
        );
        let shared_hook = Arc::clone(&shared);
        {
            let mut st = b.st();
            st.ctl_del_calls = 0;
            // Attempt 0 deletes `e0` and fails `e1` with a transport timeout, triggering retry 1.
            st.del_ctl_faults.push_back((1, IpsetError::Timeout));
            st.del_ctl_before_acquire_hooks.push_back(Box::new(|_| {}));
            st.del_ctl_before_acquire_hooks
                .push_back(Box::new(move |backend| {
                    recreate_with(backend, &shared_hook, e1);
                }));
        }
        let store = Mutex::new(DumpStore::default());
        let gate = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err =
            page_before_gated_shared(&store, &b, &shared, &req(None, 10), Some(deadline), &gate).unwrap_err();
        assert_eq!(err.code, error_code::CURSOR_EXPIRED);
        assert_eq!(
            b.st().ctl_del_calls,
            1,
            "retry 1 must abort under ctl lock before recording or applying deletes into replacement set"
        );
        assert_eq!(
            b.members(sets::PICKET4),
            vec![(e1, Some(300))],
            "replacement set member must survive stale transport-retry cleanup"
        );
        assert_eq!(store.lock().unwrap().listing, 0);
        assert!(store.lock().unwrap().snaps.is_empty());
    }

    #[test]
    fn no_set_preserves_observed_incarnation_and_intervening_recreation_returns_cursor_expired() {
        let wide = Elem {
            ip: Ipv4Addr::new(10, 99, 0, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
            cidr2: Some(24),
        };
        let req = DumpRequest {
            set: sets::PICKET4.into(),
            cursor: None,
            limit: 10,
        };

        // 1. Legitimate absence during list preserves `set_incarnation: Some(inc_before)`.
        let b = FakeBackend::new();
        let shared = Shared::new();
        let inc_a = shared.bump_set_incarnation(sets::PICKET4);
        let inc_b = shared.bump_set_incarnation(sets::PICKET4);
        assert!(inc_b > inc_a);
        let store = Mutex::new(DumpStore::default());
        let gate = DumpGate::new();
        let deadline = b.mono() + DUMP_REQUEST_BUDGET;
        let err = page_before_gated_shared(&store, &b, &shared, &req, Some(deadline), &gate).unwrap_err();
        assert_eq!(err.code, error_code::NO_SET);
        assert_eq!(err.set_incarnation, Some(inc_b));

        // 2. Intervening recreation during list `no_set` lookup returns `cursor_expired` instead of
        //    stale `no_set`.
        let shared_hook = Arc::clone(&shared);
        b.st().on_list_no_set = Some(Box::new(move |_| {
            shared_hook.bump_set_incarnation(sets::PICKET4);
        }));
        let err_rec = page_before_gated_shared(&store, &b, &shared, &req, Some(deadline), &gate).unwrap_err();
        assert_eq!(err_rec.code, error_code::CURSOR_EXPIRED);
        assert_eq!(err_rec.set_incarnation, None);

        // 3. Legitimate absence confirmed in `cleanup_foreign` preserves `set_incarnation: Some(inc)`.
        let b2 = setup(1);
        assert!(
            b2.ipset_add(&[SetOp {
                set: sets::PICKET4,
                elem: wide,
                timeout: Some(300),
            }])
            .iter()
            .all(Result::is_ok)
        );
        let inc_c = shared.set_incarnation(sets::PICKET4);
        b2.st()
            .del_ctl_before_acquire_hooks
            .push_back(Box::new(|backend| {
                backend.destroy_behind_back(sets::PICKET4);
            }));
        let err_cleanup = page_before_gated_shared(
            &store,
            &b2,
            &shared,
            &req,
            Some(b2.mono() + DUMP_REQUEST_BUDGET),
            &gate,
        )
        .unwrap_err();
        assert_eq!(err_cleanup.code, error_code::NO_SET);
        assert_eq!(err_cleanup.set_incarnation, Some(inc_c));

        // 4. Intervening recreation during `cleanup_foreign` header confirmation returns
        //    `cursor_expired` instead of stale `no_set`.
        let b3 = setup(1);
        assert!(
            b3.ipset_add(&[SetOp {
                set: sets::PICKET4,
                elem: wide,
                timeout: Some(300),
            }])
            .iter()
            .all(Result::is_ok)
        );
        let shared_hdr = Arc::clone(&shared);
        {
            let mut st = b3.st();
            st.del_ctl_before_acquire_hooks.push_back(Box::new(|backend| {
                backend.destroy_behind_back(sets::PICKET4);
            }));
            st.on_header_missing = Some(Box::new(move |_| {
                shared_hdr.bump_set_incarnation(sets::PICKET4);
            }));
        }
        let err_hdr_rec = page_before_gated_shared(
            &store,
            &b3,
            &shared,
            &req,
            Some(b3.mono() + DUMP_REQUEST_BUDGET),
            &gate,
        )
        .unwrap_err();
        assert_eq!(err_hdr_rec.code, error_code::CURSOR_EXPIRED);
        assert_eq!(err_hdr_rec.set_incarnation, None);
    }

    #[test]
    fn in_progress_set_replacement_invalidates_dump_even_before_guard_drops() {
        let b = setup(3);
        let shared = Shared::new();
        let store = Mutex::new(DumpStore::default());
        let gate = DumpGate::new();
        let req = req(None, 2);

        // Start a set replacement (`inc 0 -> 1`, `set_replacing == 1`). A dump observing `inc == 1`
        // while replacement is still active MUST fail with `cursor_expired` instead of publishing
        // a pre-destroy snapshot, even before the replacement finishes or aborts.
        let guard = shared.begin_set_replacement(sets::PICKET4);
        let inc_during = shared.set_incarnation(sets::PICKET4);
        b.st().on_list_after = Some(Box::new(|backend| {
            backend.destroy_behind_back(sets::PICKET4);
        }));
        let err = page_before_gated_shared(
            &store,
            &b,
            &shared,
            &req,
            Some(b.mono() + DUMP_REQUEST_BUDGET),
            &gate,
        )
        .unwrap_err();
        assert_eq!(err.code, error_code::CURSOR_EXPIRED);
        assert!(store.lock().unwrap().snaps.is_empty());

        // Dropping the replacement guard (completion or abort) advances the incarnation again
        // and clears `set_replacing`; recreating the set lets subsequent dumps succeed cleanly.
        drop(guard);
        let inc_after = shared.set_incarnation(sets::PICKET4);
        assert!(inc_after > inc_during);
        b.ipset_create(&CreateSpec {
            name: sets::PICKET4.into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: 262_144,
        })
        .unwrap();
        let ok = page_before_gated_shared(
            &store,
            &b,
            &shared,
            &req,
            Some(b.mono() + DUMP_REQUEST_BUDGET),
            &gate,
        )
        .unwrap();
        assert_eq!(ok.set_incarnation, Some(inc_after));
        assert!(ok.entries.is_empty());
    }

    #[test]
    fn retried_foreign_delete_treats_not_exist_as_resolved_but_keeps_other_errors() {
        let make_ops = || {
            vec![
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem {
                        ip: Ipv4Addr::new(10, 0, 0, 0).into(),
                        cidr: Some(24),
                        ip2: Some(Ipv4Addr::new(1, 1, 1, 1).into()),
                        cidr2: Some(32),
                    },
                    timeout: None,
                },
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem {
                        ip: Ipv4Addr::new(10, 0, 1, 0).into(),
                        cidr: Some(24),
                        ip2: Some(Ipv4Addr::new(1, 1, 1, 2).into()),
                        cidr2: Some(32),
                    },
                    timeout: None,
                },
            ]
        };

        // Attempt 0 hits Timeout (lost ACK after kernel deleted member 0); retry gets
        // IPSET_ERR_EXIST for member 0 and Ok for member 1 -> both resolved cleanly.
        let mut attempts = 0usize;
        let ok = delete_foreign_with(
            make_ops(),
            || false,
            |batch| {
                attempts += 1;
                if attempts == 1 {
                    vec![Err(IpsetError::Timeout); batch.len()]
                } else {
                    vec![
                        Err(IpsetError::Kernel(crate::ipset::proto::IPSET_ERR_EXIST)),
                        Ok(()),
                    ]
                }
            },
        );
        assert_eq!(ok.deleted, 2);
        assert_eq!(ok.failed, 0);
        assert_eq!(ok.first_error, None);

        // Permission and missing-set errors on retry still fail cleanup.
        let mut perm_attempts = 0usize;
        let perm = delete_foreign_with(
            make_ops(),
            || false,
            |batch| {
                perm_attempts += 1;
                if perm_attempts == 1 {
                    vec![Err(IpsetError::Timeout); batch.len()]
                } else {
                    vec![Err(IpsetError::Kernel(1)), Err(IpsetError::Kernel(2))]
                }
            },
        );
        assert_eq!(perm.deleted, 0);
        assert_eq!(perm.failed, 2);
        assert!(!perm.only_missing_set);
        assert_eq!(perm.first_error.as_deref(), Some("permission"));
    }
}
