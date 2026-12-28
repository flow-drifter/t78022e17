//! Temporary allows and the bypass API (edge.md §12; api.md §6; browser-extension.md).
//!
//! - **Bypass API** on listeners with `"api": true` (DoH listeners): `GET`, `PUT` and `PATCH`
//!   `/v1/temporary-allows`. Every request must carry `X-Picket-Client: extension`; one with an
//!   `Origin` other than `chrome-extension://…` or `moz-extension://…` is refused, preflights are
//!   refused and no CORS header is ever sent. The caller is the device its source address belongs
//!   to; allows and limits are per device.
//! - **DNS allows** name a `block_id` from the device's recent-blocks ring (else 409); **IP
//!   allows** an IP that counts as blocked for the device (else 409), granted through the normal
//!   firewall path (a per-client pair whatever the granularity, expanded across the device's
//!   addresses, acked by the helper within 2 s, else 503 and nothing recorded).
//! - **Governing profiles:** the profile each of the device's addresses gets without a profile in
//!   the URL, plus for a DNS allow the profile stored with its block. Each must have
//!   `temporary_allows.self_service: true` and a non-zero `max_duration` (and `ips` for an IP
//!   allow), else 403; the smallest `max_duration` applies. Revoking is always allowed.
//! - A request is all or nothing; the error's `index` names the entry. Entries naming the same
//!   allow (by id, block or target) are taken once when they agree and refused (400) when they
//!   don't, before any limit is checked. Changes go to `allows.json` in one write and to the log
//!   as `allow` records (`security` class). The firewall steps that need the helper's ack (new
//!   and extended IP allows) come first and are undone to their previous expiries if anything
//!   fails; shortenings and revocations follow the write.
//! - **Bounded:** a request is admitted by the device's limits, a `PUT`/`PATCH` before its body is
//!   read (else 429); a change may leave the device with at most [`MAX_PER_DEVICE`] live allows,
//!   unless it adds none (else `503 limit`); a body is charged to its source's and the total
//!   body budget as DoH bodies are (else 503), and at most [`MAX_WAITING`] changes
//!   ([`MAX_WAITING_PER_DEVICE`] per device) wait for their turn (else 503). Once its body is
//!   read a change runs to its end in its own task, so a request that goes away mid-change (a
//!   stream reset) leaves the allow either recorded with its firewall entries or neither.
//! - **Durations:** `max_duration` is bounded at activation to 1 minute – 72 hours (or 0 to
//!   deny, [`crate::dns::runtime::bounds::BYPASS_MAX_DURATION_S`]), as core's validation is; every
//!   time sum is checked. A DNS
//!   allow that would end while browsers may still use its block's cached answer (the block's
//!   hold plus the reload margin, [`earliest_end`]) is refused, `403 too_short`, whether the
//!   request or the governing `max_duration` is short, rather than shortened behind a countdown
//!   that can't work (#50); an older block whose hold has mostly passed fits a shorter allow.
//! - After each config activation every allow is checked again, and a device's allows when it
//!   gains an address: one its governing profiles no longer permit is revoked (`via: config`),
//!   one that ends past now + their smallest `max_duration` is shortened (`via: config`). A
//!   re-check needs a synchronised clock (README §2 Clocks); one skipped meanwhile runs once the
//!   clock syncs, and neighbour events the re-check task missed (its channel overflowed) are made
//!   up by a full re-check that also expands IP allows to each device's current addresses (an
//!   allow that must be both shortened and expanded gets both). The re-check's changes, address
//!   expansions included, hold in memory even when `allows.json` can't be written, so a later
//!   revocation removes every address the memory lists; the write is retried until it lands
//!   ([`AllowsStore::commit_held`]).
//! - **Grants from core** (UI need A-26; the config object's `granted_allows`, [`Bypass::grant`]):
//!   a DNS allow core asks for, made once under the grant's id (`via: core`) for the device whose
//!   MAC the grant names, at whatever address it has now. While the device is away the grant waits, until
//!   it expires or core withdraws it. The allow is bounded as a bypass request would be by the
//!   governing profiles (`temporary_allows.self_service`, `max_duration` shortening or denying it)
//!   and by [`crate::allows::MAX_ALLOWS`]; a refusal is a code in `applied.grants`. A grant needs
//!   no block in the ring (core checked the logged block) and is never refused as too short.
//! - The recent-blocks ring answers the extension's DoH probes ([`RingHook`]).

pub mod ring;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;

use jiff::SignedDuration;
use picket_api::bypass::{AllowEntry, AllowView, BypassError, BypassErrorDetail};
use picket_api::edge_config::{GRANT_MADE, GrantedAllow};
use picket_api::logs::{AllowAction, AllowKind, Proto};
use picket_api::time::Timestamp;
use picket_wire::reply;
use picket_wire::types::{rcode, rtype};
use picket_wire::{EdeOption, NameRef, Query, Transport, WireName};

use crate::allows::{AllowsStore, StoredAllow};
use crate::clock::Clock;
use crate::dns::assigned::with_awaited_networks;
use crate::dns::interfaces::{Interfaces, LocalMembership, Snapshot, Table};
use crate::dns::profiles::DeviceKey;
use crate::dns::runtime::{DnsRuntime, ProfileRt, bounds};
use crate::dns::{BlockNote, RecentBlocks};
use crate::edge::{ActiveState, Edge};
use crate::firewall::FwClient;
use crate::firewall::shadow::{FwKey, SetId};
use crate::neighbours::Neighbours;
use ring::{Entry, Ring, Source};
use std::sync::PoisonError;

/// The bypass API's path.
pub const PATH: &str = "/v1/temporary-allows";
/// Largest request body.
pub const MAX_BODY: usize = 64 << 10;
/// Most entries in one request.
pub const MAX_ENTRIES: usize = 256;
/// Most live allows one device can bring itself to. Those core granted it count too, but core may go
/// above.
pub const MAX_PER_DEVICE: usize = 256;
/// Most allows returned in one `GET`, `PUT` or `PATCH` response (well under the extension's 1 MiB
/// response cap and above `MAX_ENTRIES` so every newly changed entry fits in a `PUT`/`PATCH` reply).
pub const PAGE_MAX: usize = 500;
/// A body must arrive within this.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Most changes waiting for their turn, all devices together (policy choice).
pub const MAX_WAITING: usize = 64;
/// Most changes one device has waiting (policy choice).
pub const MAX_WAITING_PER_DEVICE: usize = 4;
/// Initial delay before retrying a connected-helper ack timeout during IP allow expansion.
const TIMEOUT_RETRY_BASE: Duration = Duration::from_secs(2);
/// Maximum delay between consecutive timeout-driven expansion retries.
const TIMEOUT_RETRY_MAX: Duration = Duration::from_secs(30);
/// Most timeout-driven retries in one spell of timeouts: from a grant that timed out until a retry
/// has nothing left to do, or this many have run.
const MAX_TIMEOUT_RETRIES: u32 = 4;

/// Bounded exponential-backoff retry state for IP allow expansions whose helper ack timed out
/// while the helper stayed connected (so `helper_ready_epoch` does not advance).
#[derive(Clone, Copy, Debug)]
struct TimeoutRetry {
    /// Earliest helper readiness epoch observed when this timeout-retry cycle began.
    epoch: u64,
    /// Next scheduled retry instant.
    next_at: tokio::time::Instant,
    /// Number of consecutive timeout retries scheduled in this cycle (capped at [`MAX_TIMEOUT_RETRIES`]).
    attempts: u32,
    /// True while `run_rechecks` has an armed timer for this retry; cleared when claimed so the
    /// retry pass can advance backoff on another timeout or reset on clean completion.
    armed: bool,
}

/// Bypass state: the recent-blocks ring and serialized allow operations.
pub struct Bypass {
    pub ring: Ring,
    /// Allow changes run one at a time (they read, check and write `allows.json`).
    ops: tokio::sync::Mutex<()>,
    /// Changes waiting for `ops`, by device.
    waiting: Arc<Mutex<HashMap<String, usize>>>,
    /// A re-check was skipped ([`Self::may_judge`]): a full one runs once the allows can be judged.
    skipped: AtomicBool,
    /// An update's trial hasn't compared its policy with the one handed over yet: it may run
    /// without what permits the allows, and a rollback must find them.
    on_hold: AtomicBool,
    /// Ensures one bounded startup catch-up runs once policy (`active().dns`), a synchronised
    /// clock, and a fresh complete interface inventory (`has_fresh_complete_local_table()`) are
    /// all ready, covering restored allows whose device gained addresses before `run_rechecks`
    /// subscribed or before policy activation.
    startup_catch_up: AtomicBool,
    /// At least one IP allow source expansion was skipped while policy was inactive or
    /// local-address membership was uncertain (truncated, stale, or never loaded): bounded O(1)
    /// marker so `run_rechecks` runs a `Scope::CatchUp` once clock, policy, and a fresh complete
    /// interface table are ready. Also set while an allow waits for its device's network to get
    /// its address.
    deferred_expansion: AtomicBool,
    /// At least one IP allow source expansion failed due to temporary firewall helper
    /// unavailability/capacity while the helper was needed: bounded O(1) marker storing the
    /// earliest helper readiness epoch observed among still-outstanding deferred expansions
    /// (compared with wrap-safe serial-number ordering) so `run_rechecks` retries once on a real
    /// helper readiness/recovery transition without busy retries or starving earlier siblings.
    deferred_helper_epoch: Mutex<Option<u64>>,
    /// Bounded exponential-backoff retry state for IP allow expansions whose helper ack timed out
    /// while the helper stayed connected.
    deferred_timeout_retry: Mutex<Option<TimeoutRetry>>,
    /// Wakes `run_rechecks` when policy activates or readiness recovers while a catch-up or held
    /// replay is pending.
    deferred_retry: tokio::sync::Notify,
    /// Count of `Scope::CatchUp` re-checks completed by `run_rechecks` (unit tests).
    #[cfg(test)]
    catchups_completed: std::sync::atomic::AtomicU64,
    /// Count of serialized allow replays completed by `run_rechecks` (unit tests).
    #[cfg(test)]
    replays_completed: std::sync::atomic::AtomicU64,
    /// Seconds added to the wall clock for deterministic unit tests (0 in production).
    #[cfg(test)]
    clock_skew_s: std::sync::atomic::AtomicI64,
    /// Overrides [`TIMEOUT_RETRY_BASE`] in milliseconds for fast deterministic unit tests (0 uses default).
    #[cfg(test)]
    timeout_retry_base_ms: std::sync::atomic::AtomicU64,
}

/// What a re-check covers (edge.md §12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope<'a> {
    /// Every allow against the config just activated.
    All,
    /// One device's allows (it gained an address), its IP allows expanded to its addresses.
    Device(&'a str),
    /// Every allow, each MAC device's IP allows expanded to its current addresses: events may
    /// have been missed (a re-check skipped on an unsynchronised clock, neighbour events lost).
    CatchUp,
}

/// Outcome of attempting to expand one IP allow to one candidate source address.
enum SourceGrantOutcome {
    Granted {
        addr: IpAddr,
        keys: Vec<FwKey>,
        capped_end: Timestamp,
    },
    DeferredInventory,
    DeferredPolicy,
    DeferredHelper(u64),
    DeferredTimeout(u64),
    PolicyDisabled,
    SkippedClock,
    Refused(String),
}

/// Aggregated outcomes of concurrently expanding an IP allow across candidate source addresses.
struct ExpandOutcomes {
    newly_granted: Vec<(IpAddr, Vec<FwKey>, Timestamp)>,
    deferred_inv: bool,
    deferred_helper: Option<u64>,
    deferred_timeout: Option<u64>,
    policy_disabled: bool,
    skipped_clock: bool,
}

/// Newly granted addresses and keys retained when settling one expanded IP allow.
struct RetainedExpansion {
    added_addrs: Vec<String>,
    added_keys: Vec<FwKey>,
}

/// Tracks an IP allow whose newly expanded source addresses were provisionally staged in
/// `changes` during a re-check, so they are revalidated immediately before `allows.commit_held`.
struct ProvisionalExpansion {
    allow_id: String,
    device: String,
    original: StoredAllow,
    added_addrs: Vec<String>,
    added_keys: Vec<FwKey>,
}

/// Cached governing-policy evaluation for one allow expansion pass, reused across per-source
/// checks as long as neither the active DNS runtime, the interface table, the neighbour table
/// snapshot nor the UniFi assignment (#729) changed.
struct CachedPolicy<'a> {
    rt: &'a Arc<DnsRuntime>,
    table: &'a Arc<Table>,
    snap: &'a Arc<crate::neighbours::NeighbourMap>,
    held: Option<Arc<crate::assignment::Held>>,
    lim: Limits,
}

/// The same assignment (or none) both times.
fn same_held(a: Option<&Arc<crate::assignment::Held>>, b: Option<&Arc<crate::assignment::Held>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

#[cfg(test)]
tokio::task_local! {
    /// Called with the allow and the source right before each source's own check, in the re-check
    /// a test runs within it.
    static BEFORE_SOURCE_GRANT: Box<dyn Fn(&str, IpAddr) + Send + Sync>;
}

#[cfg(test)]
fn before_source_grant(allow_id: &str, src: IpAddr) {
    // Unset in every re-check a test doesn't hook.
    let (Ok(()) | Err(_)) = BEFORE_SOURCE_GRANT.try_with(|f| f(allow_id, src));
}

/// Accumulated state across one `recheck` scan.
#[derive(Default)]
struct RecheckAcc {
    revoke: Vec<StoredAllow>,
    changes: Vec<(StoredAllow, Option<AllowAction>)>,
    granted: DeviceKeys,
    provisional: Vec<ProvisionalExpansion>,
    any_timeout: bool,
}

/// Next control-flow action after settling an allow's expansion pass.
enum SettlementAction {
    Continue(Option<RetainedExpansion>),
    Revoke,
    Break,
}

/// A change's place in the queue for `ops`, given back on drop.
struct Waiting {
    map: Arc<Mutex<HashMap<String, usize>>>,
    device: String,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut g = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = g.get_mut(&self.device) {
            *n -= 1;
            if *n == 0 {
                g.remove(&self.device);
            }
        }
    }
}

/// A refusal: status, code and message, and the entry it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub index: Option<usize>,
}

impl Refusal {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>, index: Option<usize>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            index,
        }
    }
}

fn json_response<T: serde::Serialize>(status: StatusCode, v: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(v).unwrap_or_default();
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}

fn refusal_response(r: &Refusal) -> Response<Full<Bytes>> {
    json_response(
        r.status,
        &BypassError {
            error: BypassErrorDetail {
                code: r.code.into(),
                message: r.message.clone(),
                index: r.index,
            },
        },
    )
}

/// Browser protection: no CORS, no preflight, the extension header, an extension origin.
fn check_browser(req: &Request<Incoming>) -> Result<(), Refusal> {
    if req.method() == Method::OPTIONS {
        return Err(Refusal::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "preflight refused",
            None,
        ));
    }
    let ext = req
        .headers()
        .get(picket_api::bypass::CLIENT_HEADER)
        .is_some_and(|v| {
            v.as_bytes()
                .eq_ignore_ascii_case(picket_api::bypass::CLIENT_HEADER_VALUE.as_bytes())
        });
    if !ext {
        return Err(Refusal::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "X-Picket-Client: extension is required",
            None,
        ));
    }
    if let Some(o) = req.headers().get(header::ORIGIN) {
        let ok = o.to_str().is_ok_and(|s| {
            let s = s.to_ascii_lowercase();
            s.starts_with("chrome-extension://") || s.starts_with("moz-extension://")
        });
        if !ok {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "origin refused",
                None,
            ));
        }
    }
    Ok(())
}

/// Unix seconds.
fn unix(t: Timestamp) -> i64 {
    t.as_second()
}

fn view(a: &StoredAllow, retry_after: Option<u64>) -> AllowView {
    AllowView {
        allow_id: a.allow_id.clone(),
        kind: a.kind,
        target: a.target.clone(),
        subdomains: a.subdomains,
        expires_at: unix(a.expires_at),
        retry_after_s: retry_after,
    }
}

/// How long before an allow's `expires_at` its reload must happen at the latest: room for the
/// reload and the extension's second attempt 2 s later while the allow still holds
/// ([`picket_api::edge_config::RELOAD_BEFORE_EXPIRY_S`]).
pub const RETRY_BEFORE_EXPIRY_S: i64 = 5;
const _: () = assert!(RETRY_BEFORE_EXPIRY_S.unsigned_abs() == RELOAD_BEFORE_EXPIRY_S_U);

/// The earliest a DNS allow of a block recorded at `block_time` with `ttl` may end (#50): the
/// end of the block's hold (a browser may use its cached block answer until then), plus the
/// reload margin. `None` once the hold has ended (a reload now gets the fresh answer), or for an
/// allow without its block's time and TTL.
///
/// Counted from the block's whole second, as `expires_at` is whole seconds: an allow of
/// [`picket_api::edge_config::min_allow_for_block_s`] asked in the block's own second then
/// fits, and the result is a whole second a caller can ask for. The hold's slack past the TTL
/// covers the fraction.
pub fn earliest_end(block_time: Option<Timestamp>, ttl: Option<u32>, now: Timestamp) -> Option<Timestamp> {
    let (t, ttl) = (block_time?, ttl?);
    let t = Timestamp::from_second(t.as_second()).unwrap_or(t);
    let hold = SignedDuration::from_secs(i64::try_from(ring::hold_s(ttl)).unwrap_or(i64::MAX));
    let hold_end = picket_api::time::saturating_add(t, hold);
    (hold_end > now)
        .then(|| picket_api::time::saturating_add(hold_end, SignedDuration::from_secs(RETRY_BEFORE_EXPIRY_S)))
}

/// Whole seconds from `now` to `t`, rounded up.
fn secs_ceil(t: Timestamp, now: Timestamp) -> u64 {
    let d = t - now;
    let s = d.as_secs() + i64::from(d.subsec_nanos() > 0);
    u64::try_from(s).unwrap_or(0)
}

/// The refusal of a DNS allow that would end before its block's cached answer expires (#50):
/// `403 too_short`, saying how long it would need, and whether the request or the governing
/// profiles' `max_duration` is what is short. Nothing is recorded or counted against limits.
fn too_short(earliest: Timestamp, max_end: Timestamp, ttl: u32, now: Timestamp, index: usize) -> Refusal {
    let need = secs_ceil(earliest, now);
    let message = if max_end < earliest {
        let max = secs_ceil(max_end, now);
        format!(
            "browsers may use this block's cached answer (block TTL {ttl} s) for {} s more, past \
             the longest allow this device's profiles permit ({max} s): ask again in {} s, or \
             have the profile's temporary_allows.max_duration raised or block_response.ttl lowered",
            need.saturating_sub(RELOAD_BEFORE_EXPIRY_S_U),
            need.saturating_sub(max)
        )
    } else {
        format!(
            "the allow would end before browsers stop using this block's cached answer (block \
             TTL {ttl} s): ask for at least {need} s"
        )
    };
    Refusal::new(StatusCode::FORBIDDEN, "too_short", message, Some(index))
}

const RELOAD_BEFORE_EXPIRY_S_U: u64 = picket_api::edge_config::RELOAD_BEFORE_EXPIRY_S;

/// `retry_after_s` (edge.md §12): `max(0, block_time + hold − now)` for a DNS allow,
/// `hold = max(65 s, block TTL + 5 s)` ([`ring::hold_s`]), but never later than
/// [`RETRY_BEFORE_EXPIRY_S`] before the allow expires; 0 for an IP allow. The API creates or
/// re-times a DNS allow only when it outlasts the hold by that margin ([`earliest_end`], #50),
/// so the bound applies only to an allow a config re-check shortened, which reports no
/// `retry_after_s`.
pub fn retry_after(a: &StoredAllow, now: Timestamp) -> u64 {
    if a.kind == AllowKind::Ip {
        return 0;
    }
    let (Some(t), Some(ttl)) = (a.block_time, a.block_ttl) else {
        return 0;
    };
    let hold = SignedDuration::from_secs(i64::try_from(ring::hold_s(ttl)).unwrap_or(i64::MAX));
    let end = picket_api::time::saturating_add(t, hold);
    let latest =
        picket_api::time::saturating_add(a.expires_at, SignedDuration::from_secs(-RETRY_BEFORE_EXPIRY_S));
    u64::try_from((end.min(latest) - now).as_secs()).unwrap_or(0)
}

/// The labels of a wire name.
fn wire_labels(w: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&len) = w.get(i) {
        if len == 0 {
            break;
        }
        let start = i + 1;
        let end = start + usize::from(len);
        let Some(l) = w.get(start..end) else { break };
        out.push(l);
        i = end;
    }
    out
}

/// The log text of a wire name (api.md §5 escaping).
pub fn wire_text(w: &[u8]) -> Option<String> {
    WireName::from_labels(wire_labels(w)).ok().map(|n| n.log_text())
}

/// The address a reverse-lookup name names (`in-addr.arpa`, `ip6.arpa`), for the extension's PTR
/// probe (edge.md §12). Labels are most specific first.
pub fn reverse_ip(labels: &[&[u8]]) -> Option<IpAddr> {
    let lower: Vec<Vec<u8>> = labels.iter().map(|l| l.to_ascii_lowercase()).collect();
    let n = lower.len();
    if n == 6 && lower[4] == b"in-addr" && lower[5] == b"arpa" {
        let mut o = [0u8; 4];
        for (i, l) in lower[..4].iter().enumerate() {
            if l.is_empty()
                || l.len() > 3
                || !l.iter().all(u8::is_ascii_digit)
                || (l.len() > 1 && l[0] == b'0')
            {
                return None;
            }
            let v: u16 = std::str::from_utf8(l).ok()?.parse().ok()?;
            o[3 - i] = u8::try_from(v).ok()?;
        }
        return Some(IpAddr::from(o));
    }
    if n == 34 && lower[32] == b"ip6" && lower[33] == b"arpa" {
        let mut v: u128 = 0;
        for l in lower[..32].iter().rev() {
            if l.len() != 1 {
                return None;
            }
            let d = char::from(l[0]).to_digit(16)?;
            v = (v << 4) | u128::from(d);
        }
        return Some(IpAddr::from(std::net::Ipv6Addr::from(v)));
    }
    None
}

/// The device's addresses: every address its MAC holds, plus the source address, without one
/// another device holds too ([`held_by_other`]).
fn device_addrs(neighbours: &Neighbours, key: &DeviceKey, src: IpAddr) -> Vec<IpAddr> {
    let mut v = match key {
        DeviceKey::Mac(m) => neighbours.addresses_of(m),
        _ => vec![],
    };
    let s = src.to_canonical();
    if !v.contains(&s) {
        v.push(s);
    }
    let snap = neighbours.snapshot();
    v.retain(|ip| !held_by_other(&snap, key, *ip));
    v
}

/// An IP grant is scoped to the device's unique link. A different MAC
/// on another link does not own that grant. Without a verified MAC we
/// cannot grant access to an address held by any neighbour.
fn held_by_other(snap: &crate::neighbours::NeighbourMap, key: &DeviceKey, ip: IpAddr) -> bool {
    let mine = match key {
        DeviceKey::Mac(m) => Some(*m),
        DeviceKey::Addr(_) => None,
    };
    let ip = ip.to_canonical();
    let links = snap.links_of(&ip);
    if links.is_empty() {
        return snap.by_ip.get(&ip).is_some_and(|m| Some(*m) != mine);
    }
    links.iter().filter(|(_, m)| Some(*m) == mine).count() != 1
}

/// An address with the link it is the device's on, where known.
pub(crate) type Scoped = (IpAddr, Option<u32>);

/// The addresses a device's profiles are judged at: each its MAC holds, on every link the
/// neighbour table holds it there (an address can be another device on another link, and a
/// link-local one is on every link), plus the source on the link it came in on.
pub(crate) fn policy_addrs(
    snap: &crate::neighbours::NeighbourMap,
    key: &DeviceKey,
    src: Option<Scoped>,
) -> Vec<Scoped> {
    let mut v: Vec<Scoped> = Vec::new();
    if let DeviceKey::Mac(m) = key
        && let Some(ips) = snap.by_mac.get(m)
    {
        for ip in ips {
            let before = v.len();
            v.extend(
                snap.links_of(ip)
                    .iter()
                    .filter(|(_, x)| x == m)
                    .map(|&(l, _)| (*ip, Some(l))),
            );
            if v.len() == before {
                v.push((*ip, None));
            }
        }
    }
    if let Some((ip, l)) = src {
        let ip = ip.to_canonical();
        if !v.iter().any(|&(x, xl)| x == ip && (l.is_none() || xl == l)) {
            v.push((ip, l));
        }
    }
    v
}

/// The ordinary profiles resolved across a device's addresses.
///
/// Preserves every resolved ordinary profile across multi-homed addresses even when another
/// address lacks one (for example a `None` / named-only network), while distinguishing unresolved
/// device identity (no verified MAC) from legitimate named-only access.
#[derive(Clone, Debug, Default)]
struct Governing {
    profiles: Vec<Arc<ProfileRt>>,
    missing_identity: bool,
    any_missing_ordinary: bool,
}

/// The governing ordinary profiles of a device's allows across every address in `addrs`.
/// Only a device with a MAC verified at each address (on its link) has any: an address alone
/// never carries an allow, so none passes to the next device to hold it.
fn governing(
    edge: &Edge,
    active: &crate::edge::ActiveState,
    ifs: &Snapshot,
    rt: &DnsRuntime,
    key: &DeviceKey,
    addrs: &[Scoped],
) -> Governing {
    let DeviceKey::Mac(mac) = key else {
        return Governing {
            profiles: Vec::new(),
            missing_identity: true,
            any_missing_ordinary: true,
        };
    };
    if addrs.is_empty() {
        return Governing {
            profiles: Vec::new(),
            missing_identity: true,
            any_missing_ordinary: true,
        };
    }
    let mut out = Governing::default();
    for &(a, link) in addrs {
        match crate::dns::assigned::ordinary_profile_in(edge, active, ifs, rt, a, link, *mac)
            .and_then(|p| rt.profile(&p))
        {
            Some(pr) => {
                if !out.profiles.iter().any(|x| x.id == pr.id) {
                    out.profiles.push(Arc::clone(pr));
                }
            }
            None => out.any_missing_ordinary = true,
        }
    }
    out
}

/// The profiles governing allow `kind` of device `key` (all ordinary profiles across `addrs` plus,
/// for a DNS allow, the profile whose block it lifts). Preserves every applicable ordinary profile
/// so a `None` / named-only network can never discard another network's denial.
#[expect(
    clippy::too_many_arguments,
    reason = "evaluates governing allow profiles against one captured ActiveState snapshot"
)]
fn allow_profiles(
    edge: &Edge,
    active: &crate::edge::ActiveState,
    ifs: &Snapshot,
    rt: &DnsRuntime,
    key: &DeviceKey,
    addrs: &[Scoped],
    gov: &Governing,
    kind: AllowKind,
    profile: Option<&str>,
) -> Result<Vec<Arc<ProfileRt>>, &'static str> {
    if gov.missing_identity {
        return Err("no profile admits this device");
    }
    let profile = profile.filter(|_| kind == AllowKind::Dns);
    let lifted = match profile {
        Some(p) => Some(rt.profile(p).ok_or("the block's profile no longer exists")?),
        None => None,
    };
    if let Some(p) = profile {
        let ok = matches!(key, DeviceKey::Mac(m)
            if addrs.iter().any(|&(ip, l)| crate::dns::assigned::authorised_in(edge, active, ifs, rt, ip, l, *m, p)));
        if !ok {
            return Err("this device may not use the block's profile");
        }
    }
    if lifted.is_none() && gov.any_missing_ordinary {
        return Err("no profile admits this device");
    }
    let mut out = gov.profiles.clone();
    if let Some(p) = lifted
        && !out.iter().any(|x| x.id == p.id)
    {
        out.push(Arc::clone(p));
    }
    if out.is_empty() {
        return Err("no profile admits this device");
    }
    Ok(out)
}

/// The limits governing profiles allow: the smallest `max_duration`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    max_duration: u64,
}

/// Checks the profiles permit a `kind` allow and returns the smallest `max_duration`.
fn limits(profiles: &[&ProfileRt], kind: AllowKind) -> Option<Limits> {
    if profiles.is_empty() {
        return None;
    }
    let mut l = Limits {
        max_duration: u64::MAX,
    };
    for p in profiles {
        let b = &p.cfg.temporary_allows;
        let max_s = b.max_duration.as_secs();
        if !b.self_service || max_s < bounds::BYPASS_MIN_DURATION_S || (kind == AllowKind::Ip && !b.ips) {
            return None;
        }
        l.max_duration = l.max_duration.min(max_s);
    }
    Some(l)
}

/// `now` plus `secs` (bounded to [`bounds::BYPASS_MAX_DURATION_S`]), never past the end of the
/// timestamp range (9999-12-30T22:00:00.999999999Z).
fn ends_by(now: Timestamp, secs: u64) -> Timestamp {
    let secs = secs.min(bounds::BYPASS_MAX_DURATION_S);
    let d = SignedDuration::from_secs(i64::try_from(secs).unwrap_or(i64::MAX));
    picket_api::time::saturating_add(now, d)
}

/// Whole seconds from `now` to `end` (an allow's firewall timeout, never outliving `end`), or
/// `None` when less than one second remains.
fn secs_left(end: Timestamp, now: Timestamp) -> Option<u64> {
    u64::try_from((end - now).as_secs()).ok().filter(|&s| s >= 1)
}

/// What the policy says now of an allow ([`evaluate_allow_policy`]).
struct Judged {
    /// The device's addresses the allow may be open for.
    current: Vec<IpAddr>,
    /// The limits it holds under, or `None` when it isn't permitted.
    lim: Option<Limits>,
    /// The device's addresses whose subnet its network lacks ([`with_awaited_networks`]).
    late: Vec<IpAddr>,
    /// The next interface table can say more.
    waits: bool,
    /// The interface table it was judged by.
    table: Arc<Table>,
}

impl Judged {
    /// Closes what is open under `n` for an address whose subnet is missing, and takes it off `n`,
    /// so no replay opens it: it is granted again, as one the device gains, once that is read.
    fn close_late(&self, edge: &Edge, n: &mut StoredAllow) {
        let is_late = |x: &String| x.parse().is_ok_and(|ip| self.late.contains(&ip));
        if n.kind != AllowKind::Ip || !n.addresses.iter().any(is_late) {
            return;
        }
        let mut closed = n.clone();
        closed.addresses.retain(is_late);
        edge.fw.revoke_allow(&n.device, &allow_keys(&closed));
        n.addresses.retain(|x| !is_late(x));
    }
}

/// Whether an allow that `judged` doesn't permit waits for its device instead of ending. A device
/// is judged by its MAC on its link. With no neighbour entry of its own (it is asleep or away, or
/// the table isn't read yet) or no interface known at all (a restart) it can't be: the allow waits
/// for the device's own neighbour event, or its end. Its queries are refused meanwhile. Without an
/// assignment that grants, no allow waits.
fn waits_for_its_device(
    edge: &Edge,
    judged: &Judged,
    snap: &crate::neighbours::NeighbourMap,
    mac: Option<crate::neighbours::Mac>,
) -> bool {
    let unseen = |m| !snap.by_mac.contains_key(&m) || !edge.neighbours.snapshot().by_mac.contains_key(&m);
    mac.is_some_and(|m| judged.table.addrs.is_empty() || unseen(m))
        && crate::assignment::in_use(edge).is_some()
}

/// Judges `a` by a live runtime, neighbour snapshot and the last interface table. Networks and
/// subnets of the device that table lacks, but may still get, are judged as if they were there; an
/// address on one isn't in `current`.
#[expect(
    clippy::too_many_arguments,
    reason = "evaluates temporary allow policy against one captured ActiveState snapshot"
)]
fn evaluate_allow_policy(
    edge: &Edge,
    active: &crate::edge::ActiveState,
    rt: &DnsRuntime,
    a: &StoredAllow,
    key: &DeviceKey,
    mac: Option<crate::neighbours::Mac>,
    src: Option<IpAddr>,
    snap: &crate::neighbours::NeighbourMap,
) -> Judged {
    let (ifs, seen) = edge.dns.interfaces.snapshot_and_seen();
    let mut out = Judged {
        current: src.into_iter().collect(),
        lim: None,
        late: Vec::new(),
        waits: false,
        table: Arc::clone(ifs.last_table()),
    };
    // An address alone never carries an allow.
    let Some(mac) = mac else {
        return out;
    };
    let owned = policy_addrs(snap, key, None);
    out.current = snap
        .by_mac
        .get(&mac)
        .map(|s| {
            s.iter()
                .copied()
                .filter(|ip| !held_by_other(snap, key, *ip))
                .collect()
        })
        .unwrap_or_default();
    let listed: Vec<IpAddr> = a.addresses.iter().filter_map(|x| x.parse().ok()).collect();
    let was: Vec<IpAddr> = listed.iter().copied().chain(src).collect();
    let awaited = edge
        .assignment
        .held_in(active)
        .and_then(|h| with_awaited_networks(edge, &ifs, &seen, &h.assignment, &owned, &was));
    if let Some((_, late)) = &awaited {
        out.waits = true;
        let placed = |ip: IpAddr| {
            owned.iter().any(|&(x, l)| {
                x == ip
                    && crate::dns::assigned::ordinary_profile_in(edge, active, &ifs, rt, ip, l, mac).is_some()
            })
        };
        out.current.retain(|ip| placed(*ip));
        out.late = late.iter().copied().filter(|ip| !placed(*ip)).collect();
    }
    let judged = awaited.as_ref().map_or(&ifs, |(next, _)| next);
    let gov_addrs: Vec<Scoped> = if !owned.is_empty() {
        owned
    } else if !listed.is_empty() {
        listed.into_iter().map(|ip| (ip, None)).collect()
    } else {
        src.map(|ip| (ip, None)).into_iter().collect()
    };
    let limits_at = |addrs: &[Scoped]| {
        let gov = governing(edge, active, judged, rt, key, addrs);
        // A DNS allow holds only while its device may still use the profile
        // it was made under, at one of its addresses (#729).
        allow_profiles(
            edge,
            active,
            judged,
            rt,
            key,
            addrs,
            &gov,
            a.kind,
            a.profile.as_deref(),
        )
        .ok()
        .and_then(|profs| limits(&profs.iter().map(|p| &**p).collect::<Vec<_>>(), a.kind))
    };
    // An address without its subnet permits nothing by itself: the others must.
    let others = awaited
        .as_ref()
        .filter(|(_, late)| !late.is_empty())
        .map(|(_, late)| {
            let mut v = gov_addrs.clone();
            v.retain(|(ip, _)| !late.contains(ip));
            v
        });
    if others.is_none_or(|o| limits_at(&o).is_some()) {
        out.lim = limits_at(&gov_addrs);
    }
    out
}

/// Re-times `device`'s IP allow on `keys` to end at `end`, reckoned on `now` rather than when the
/// change was decided (grants, acks and a store write can come between), or ends it if less than
/// one second remains.
fn retime_to(edge: &Edge, device: &str, keys: &[FwKey], end: Timestamp, now: Timestamp) {
    match secs_left(end, now) {
        Some(secs) => edge.fw.retime_allow(device, keys, secs),
        None => edge.fw.revoke_allow(device, keys),
    }
}

/// [`crate::allows::AllowsStore::note_opening`] off the async worker threads.
async fn note_opening(
    edge: &Edge,
    device: &str,
    pairs: Vec<(IpAddr, IpAddr)>,
    hold: bool,
) -> Result<(), String> {
    let (allows, device) = (Arc::clone(&edge.allows), device.to_owned());
    let noted = tokio::task::spawn_blocking(move || allows.note_opening(&device, &pairs, hold)).await;
    if hold && edge.allows.dirty() {
        edge.allows.spawn_flush();
    }
    noted
        .map_err(crate::diag::cap)?
        .map_err(|e| crate::diag::cap_chain(&e))
}

/// The refusal of a change that `allows.json` didn't take.
fn unstored(e: String) -> Refusal {
    let full = e.contains("allow store full") || e.contains("persistence limit");
    let code = if full { "limit" } else { "storage" };
    Refusal::new(StatusCode::SERVICE_UNAVAILABLE, code, e, None)
}

/// Stored allows follow the device. The firewall finds the actual interfaces
/// when revoking or re-timing their keys, and verifies placement on replay.
pub fn allow_keys(a: &StoredAllow) -> Vec<FwKey> {
    let Ok(dst) = a.target.parse::<IpAddr>() else {
        return vec![];
    };
    let srcs = a.addresses.iter().filter_map(|src| src.parse().ok());
    srcs.filter_map(|src| allow_key(src, dst)).collect()
}

pub(crate) fn allow_key(src: IpAddr, dst: IpAddr) -> Option<FwKey> {
    let src = src.to_canonical();
    let dst = dst.to_canonical();
    (src.is_ipv4() == dst.is_ipv4()).then_some(FwKey {
        set: SetId::pair(dst.is_ipv4()),
        src: Some(src),
        dst,
        ingress: None,
    })
}

fn new_allow_id() -> String {
    format!("a-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
}

/// Wrap-safe serial-number ordering for 64-bit helper readiness epochs: returns `true` iff `a`
/// strictly precedes `b` within half the `u64` generation space.
fn epoch_earlier(a: u64, b: u64) -> bool {
    a.wrapping_sub(b).cast_signed() < 0
}

fn earliest_epoch(a: u64, b: u64) -> u64 {
    if epoch_earlier(a, b) { a } else { b }
}

/// One planned change.
enum Plan {
    Create(Box<StoredAllow>),
    Retime {
        old: Box<StoredAllow>,
        new: Box<StoredAllow>,
    },
    Revoke(Box<StoredAllow>),
}

/// One IP allow grant already acknowledged by the firewall during [`Bypass::change_paged`], kept
/// until commit succeeds (for rollback on refusal, or lowering, acknowledged before the write, if
/// `max_duration` tightened).
struct BatchGrant {
    allow_id: String,
    undo: crate::firewall::AllowGrantUndo,
    granted_end: Timestamp,
}

struct PartitionedPlans {
    upserts: Vec<(StoredAllow, AllowAction)>,
    ends: Vec<StoredAllow>,
    shortened: Vec<StoredAllow>,
    fresh: Vec<String>,
}

/// One `PUT`/`PATCH` reply: a page of active allows plus whether later allows were omitted.
pub struct ChangePage {
    pub allows: Vec<AllowView>,
    pub truncated: bool,
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(u8::try_from((hi << 4) | lo).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_list_query(query: Option<&str>) -> Result<(usize, Option<String>), Refusal> {
    let mut limit = PAGE_MAX;
    let mut cursor: Option<String> = None;
    let Some(q) = query.filter(|s| !s.is_empty()) else {
        return Ok((limit, cursor));
    };
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        match k {
            "limit" => {
                let n: usize = v.parse().map_err(|_| {
                    Refusal::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        format!("limit must be an integer between 1 and {PAGE_MAX}"),
                        None,
                    )
                })?;
                if n == 0 || n > PAGE_MAX {
                    return Err(Refusal::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        format!("limit must be between 1 and {PAGE_MAX}"),
                        None,
                    ));
                }
                limit = n;
            }
            "cursor" => {
                let decoded = percent_decode(v)
                    .ok_or_else(|| Refusal::new(StatusCode::BAD_REQUEST, "invalid", "bad cursor", None))?;
                if decoded.is_empty()
                    || decoded.len() > 128
                    || decoded.bytes().any(|b| !(0x21..=0x7e).contains(&b))
                {
                    return Err(Refusal::new(
                        StatusCode::BAD_REQUEST,
                        "invalid",
                        "bad cursor",
                        None,
                    ));
                }
                cursor = Some(decoded);
            }
            _ => {}
        }
    }
    Ok((limit, cursor))
}

struct EntryPlanCtx<'a> {
    edge: &'a Edge,
    active_state: &'a ActiveState,
    rt: &'a DnsRuntime,
    key: &'a DeviceKey,
    src: IpAddr,
    text: &'a str,
    device: &'a crate::dns::profiles::Device,
    device_name: &'a Option<String>,
    addrs: &'a [IpAddr],
    gov_addrs: &'a [Scoped],
    gov: &'a Governing,
    mine: &'a [StoredAllow],
    now: Timestamp,
}

fn find_existing_allow<'a>(
    mine: &'a [StoredAllow],
    e: &AllowEntry,
    i: usize,
    past: bool,
    block_profile: Option<&str>,
    block_target: Option<&str>,
) -> Result<Option<&'a StoredAllow>, Refusal> {
    if let Some(id) = &e.allow_id {
        let found = mine.iter().find(|a| a.allow_id == *id);
        if found.is_none() && !past {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "not_found",
                "no such allow",
                Some(i),
            ));
        }
        return Ok(found);
    }
    if let Some(bid) = &e.block_id {
        return Ok(mine.iter().find(|a| {
            a.kind == AllowKind::Dns
                && block_profile.is_none_or(|p| a.profile.as_deref() == Some(p))
                && (a.block_id.as_deref() == Some(bid.as_str())
                    || block_target.is_some_and(|t| a.target == t))
        }));
    }
    if let Some(ip) = &e.ip {
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| Refusal::new(StatusCode::BAD_REQUEST, "invalid", "bad ip", Some(i)))?;
        let t = ip.to_canonical().to_string();
        return Ok(mine.iter().find(|a| a.kind == AllowKind::Ip && a.target == t));
    }
    Err(Refusal::new(
        StatusCode::BAD_REQUEST,
        "invalid",
        "an entry needs block_id, ip or allow_id",
        Some(i),
    ))
}

fn entry_identity(
    existing: Option<&StoredAllow>,
    e: &AllowEntry,
    i: usize,
    block_profile: Option<&str>,
    block_target: Option<&str>,
) -> String {
    match (existing, &e.allow_id, &e.block_id, &e.ip) {
        (Some(x), ..) => format!("id:{}", x.allow_id),
        (None, Some(id), ..) => format!("id:{id}"),
        (None, None, Some(bid), _) => match block_target {
            Some(t) => format!("dns:{}:{t}", block_profile.unwrap_or_default()),
            None => format!("block:{bid}"),
        },
        (None, None, None, Some(ip)) => match ip.parse::<IpAddr>() {
            Ok(x) => format!("ip:{}", x.to_canonical()),
            Err(_) => format!("ip:{ip}"),
        },
        (None, None, None, None) => format!("entry:{i}"),
    }
}

fn check_min_duration(
    now: Timestamp,
    end: Timestamp,
    existing: Option<&StoredAllow>,
    i: usize,
) -> Result<(), Refusal> {
    // Whole-second API: a client asking for 60 s sends `edge_now_s + 60`. Normalize to whole
    // seconds and allow a small margin for `Date` header truncation and HTTP transport delay,
    // while still refusing sub-minute requests.
    const MIN_DURATION_TOLERANCE_S: i64 = 5;
    let min_s = now
        .as_second()
        .saturating_add(i64::try_from(bounds::BYPASS_MIN_DURATION_S).unwrap_or(60))
        .saturating_sub(MIN_DURATION_TOLERANCE_S);
    if end.as_second() < min_s && existing.is_none_or(|x| end != x.expires_at) {
        return Err(Refusal::new(
            StatusCode::FORBIDDEN,
            "too_short",
            format!(
                "temporary allows must be at least {} s",
                bounds::BYPASS_MIN_DURATION_S
            ),
            Some(i),
        ));
    }
    Ok(())
}

fn build_new_allow(
    ctx: &EntryPlanCtx<'_>,
    e: &AllowEntry,
    i: usize,
    kind_: AllowKind,
    block: Option<&Entry>,
    governing: Option<(Timestamp, Timestamp, u32)>,
    end: Timestamp,
) -> Result<StoredAllow, Refusal> {
    match (kind_, block, &e.ip) {
        (AllowKind::Dns, Some(b), _) => {
            let target = wire_text(&b.name).ok_or_else(|| {
                Refusal::new(
                    StatusCode::CONFLICT,
                    "no_block",
                    "the block's name can't be read",
                    Some(i),
                )
            })?;
            Ok(StoredAllow {
                allow_id: new_allow_id(),
                kind: AllowKind::Dns,
                device: ctx.text.to_owned(),
                device_name: ctx.device_name.clone(),
                source_addr: ctx.src.to_string(),
                target,
                subdomains: Some(e.subdomains.unwrap_or(false)),
                block_id: Some(b.block_id().to_owned()),
                profile: Some(b.profile.to_string()),
                block_time: Some(governing.map_or(b.time(ctx.now), |g| g.1)),
                block_ttl: Some(governing.map_or(b.response.ttl, |g| g.2)),
                addresses: vec![],
                created_at: ctx.now,
                expires_at: end,
                extra: Default::default(),
            })
        }
        (AllowKind::Ip, _, Some(ip)) => {
            let ip: IpAddr = ip
                .parse::<IpAddr>()
                .map_err(|_| Refusal::new(StatusCode::BAD_REQUEST, "invalid", "bad ip", Some(i)))?
                .to_canonical();
            if !allowable_ip(ip, &ctx.edge.dns.interfaces) {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    "not_blocked",
                    "not a unicast address of another host",
                    Some(i),
                ));
            }
            if !ctx.addrs.contains(&ctx.src.to_canonical()) {
                return Err(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "another device holds this address too",
                    Some(i),
                ));
            }
            if !ctx.edge.fw.ip_blocked_for(ctx.addrs, ip, ctx.device.mac) {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    "not_blocked",
                    "nothing to lift: Picket doesn't block this IP for this device",
                    Some(i),
                ));
            }
            Ok(StoredAllow {
                allow_id: new_allow_id(),
                kind: AllowKind::Ip,
                device: ctx.text.to_owned(),
                device_name: ctx.device_name.clone(),
                source_addr: ctx.src.to_string(),
                target: ip.to_string(),
                subdomains: None,
                block_id: None,
                profile: None,
                block_time: None,
                block_ttl: None,
                addresses: ctx.addrs.iter().map(ToString::to_string).collect(),
                created_at: ctx.now,
                expires_at: end,
                extra: Default::default(),
            })
        }
        _ => Err(Refusal::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "an entry needs block_id or ip",
            Some(i),
        )),
    }
}

fn build_change_page(active: &[StoredAllow], fresh: &[String], now: Timestamp) -> ChangePage {
    if active.len() <= PAGE_MAX {
        let allows = active
            .iter()
            .map(|a| view(a, fresh.contains(&a.allow_id).then(|| retry_after(a, now))))
            .collect();
        return ChangePage {
            allows,
            truncated: false,
        };
    }
    let mut page: Vec<AllowView> = Vec::with_capacity(PAGE_MAX);
    for a in active {
        if fresh.contains(&a.allow_id) && page.len() < PAGE_MAX {
            page.push(view(a, Some(retry_after(a, now))));
        }
    }
    for a in active {
        if page.len() >= PAGE_MAX {
            break;
        }
        if !fresh.contains(&a.allow_id) {
            page.push(view(a, None));
        }
    }
    ChangePage {
        allows: page,
        truncated: true,
    }
}

impl Bypass {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ring: Ring::default(),
            ops: tokio::sync::Mutex::new(()),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            skipped: AtomicBool::new(false),
            on_hold: AtomicBool::new(false),
            startup_catch_up: AtomicBool::new(true),
            deferred_expansion: AtomicBool::new(false),
            deferred_helper_epoch: Mutex::new(None),
            deferred_timeout_retry: Mutex::new(None),
            deferred_retry: tokio::sync::Notify::new(),
            #[cfg(test)]
            catchups_completed: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            replays_completed: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            clock_skew_s: std::sync::atomic::AtomicI64::new(0),
            #[cfg(test)]
            timeout_retry_base_ms: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn now(&self) -> Timestamp {
        #[cfg(test)]
        {
            let skew = self.clock_skew_s.load(Ordering::SeqCst);
            picket_api::time::saturating_add(Timestamp::now(), SignedDuration::from_secs(skew))
        }
        #[cfg(not(test))]
        {
            Timestamp::now()
        }
    }

    /// A place in the queue for `ops`, or `None` when it is full (in total or for the device).
    fn queue(&self, device: &str) -> Option<Waiting> {
        let mut g = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = g.values().sum();
        let mine = g.get(device).copied().unwrap_or(0);
        if total >= MAX_WAITING || mine >= MAX_WAITING_PER_DEVICE {
            return None;
        }
        *g.entry(device.to_owned()).or_default() += 1;
        Some(Waiting {
            map: Arc::clone(&self.waiting),
            device: device.to_owned(),
        })
    }

    /// Serves one bypass API request.
    pub async fn handle_http(
        self: &Arc<Self>,
        edge: &Arc<Edge>,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Response<Full<Bytes>> {
        if let Err(r) = check_browser(&req) {
            return refusal_response(&r);
        }
        // Only looked at: the active state (its bundles) isn't held across the body read and the
        // queue, as a swap waits for the parts it replaces to be freed. A change reads the runtime
        // itself once it has its turn.
        if edge.active().dns.is_none() {
            return refusal_response(&Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "no config is active",
                None,
            ));
        }
        let src = peer.ip().to_canonical();
        // A link-local peer is only itself on the link it came in on.
        let ingress = crate::dns::assigned::peer_ingress(&peer);
        let key = crate::dns::assigned::identity(edge, src, ingress).2;
        // The device's limits, before a body is read as for DoH bodies.
        let slot = match crate::dns::pipeline::admit_early(edge, peer) {
            Ok(s) => s,
            Err(_) => {
                edge.metrics
                    .rejected
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut r = refusal_response(&Refusal::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "busy",
                    "over this device's limits",
                    None,
                ));
                r.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
                return r;
            }
        };
        match *req.method() {
            Method::GET => {
                let (limit, cursor) = match parse_list_query(req.uri().query()) {
                    Ok(q) => q,
                    Err(r) => return refusal_response(&r),
                };
                let now = Timestamp::now();
                let text = key.text();
                let stored = edge.allows.snapshot();
                let mut active: Vec<&StoredAllow> = stored
                    .allows
                    .iter()
                    .filter(|a| a.device == text && (!edge.clock.synced() || !a.over(now)))
                    .collect();
                active.sort_by(|a, b| a.allow_id.cmp(&b.allow_id));
                let iter = active
                    .into_iter()
                    .filter(|a| cursor.as_deref().is_none_or(|c| a.allow_id.as_str() > c));
                let mut page: Vec<AllowView> = Vec::with_capacity(limit);
                let mut has_more = false;
                for a in iter {
                    if page.len() == limit {
                        has_more = true;
                        break;
                    }
                    page.push(view(a, None));
                }
                let mut r = json_response(StatusCode::OK, &page);
                if has_more
                    && let Some(last) = page.last()
                    && let Ok(val) = header::HeaderValue::from_str(&last.allow_id)
                {
                    r.headers_mut().insert(
                        header::HeaderName::from_static(picket_api::bypass::NEXT_CURSOR_HEADER),
                        val,
                    );
                    r.headers_mut().insert(
                        header::HeaderName::from_static(picket_api::bypass::TRUNCATED_HEADER),
                        header::HeaderValue::from_static("true"),
                    );
                }
                r
            }
            Method::PUT | Method::PATCH => {
                let put = req.method() == Method::PUT;
                let charge = edge.dns.listeners.shares.body(key.clone());
                let (body, charge) = match read_body(req, charge).await {
                    Ok(b) => b,
                    Err(r) => return refusal_response(&r),
                };
                let entries: Vec<AllowEntry> = match parse_entries(&body) {
                    Ok(e) => e,
                    Err(r) => return refusal_response(&r),
                };
                drop(body);
                let Some(place) = self.queue(&key.text()) else {
                    return refusal_response(&Refusal::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "busy",
                        "too many changes waiting",
                        None,
                    ));
                };
                // The change runs to its end whatever happens to this request (edge.md §12: an
                // allow is recorded with its firewall entries, or neither).
                let (me, edge2) = (Arc::clone(self), Arc::clone(edge));
                let job = tokio::spawn(async move {
                    let r = me
                        .change_paged(&edge2, &key, (src, ingress), entries, put, "extension")
                        .await;
                    drop((place, charge, slot));
                    r
                });
                match job.await {
                    Ok(Ok(page)) => {
                        let mut r = json_response(StatusCode::OK, &page.allows);
                        if page.truncated {
                            r.headers_mut().insert(
                                header::HeaderName::from_static(picket_api::bypass::TRUNCATED_HEADER),
                                header::HeaderValue::from_static("true"),
                            );
                        }
                        r
                    }
                    Ok(Err(r)) => refusal_response(&r),
                    Err(e) => refusal_response(&Refusal::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        crate::diag::cap(e),
                        None,
                    )),
                }
            }
            _ => {
                let mut r = refusal_response(&Refusal::new(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "method_not_allowed",
                    "GET, PUT or PATCH",
                    None,
                ));
                r.headers_mut()
                    .insert(header::ALLOW, header::HeaderValue::from_static("GET, PUT, PATCH"));
                r
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "resolves one allow plan's limits against the captured active state and device addresses"
    )]
    fn resolve_plan_limits(
        edge: &Edge,
        live_active: &ActiveState,
        live_rt: &DnsRuntime,
        key: &DeviceKey,
        live_addrs: &[Scoped],
        live_gov: &Governing,
        a: &StoredAllow,
        entry: Option<usize>,
    ) -> Result<Limits, Refusal> {
        let profs = allow_profiles(
            edge,
            live_active,
            &edge.dns.interfaces.snapshot(),
            live_rt,
            key,
            live_addrs,
            live_gov,
            a.kind,
            a.profile.as_deref(),
        )
        .map_err(|why| Refusal::new(StatusCode::FORBIDDEN, "forbidden", why, entry))?;
        let profs: Vec<&ProfileRt> = profs.iter().map(|p| &**p).collect();
        limits(&profs, a.kind).ok_or_else(|| {
            Refusal::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "self-service temporary allows are disabled in a governing profile",
                entry,
            )
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "target/expiry gate needs live edge, ring key, plan, grant snapshots, limits, and entry index"
    )]
    fn recheck_plan_target_and_expiry(
        &self,
        edge: &Edge,
        key: &DeviceKey,
        a: &mut StoredAllow,
        prev: Option<&StoredAllow>,
        granted: &[BatchGrant],
        lim: Limits,
        check_now: Timestamp,
        entry: Option<usize>,
    ) -> Result<(), Refusal> {
        let max_end = ends_by(check_now, lim.max_duration);
        if a.expires_at > max_end {
            a.shorten(max_end, check_now);
        }
        if a.kind == AllowKind::Dns {
            let others = WireName::from_text(&a.target)
                .map(|w| {
                    self.ring
                        .name_blocks(key, w.wire(), a.profile.as_deref(), check_now)
                })
                .unwrap_or_default();
            let governing = std::iter::once((a.block_time, a.block_ttl))
                .chain(others.into_iter().map(|(t, l)| (Some(t), Some(l))))
                .filter_map(|(bt, ttl)| Some((earliest_end(bt, ttl, check_now)?, bt?, ttl?)))
                .max_by_key(|(e, _, _)| *e);
            if let Some((earliest, bt, ttl)) = governing {
                a.block_time = Some(bt);
                a.block_ttl = Some(ttl);
                if a.expires_at < earliest {
                    return Err(too_short(earliest, max_end, ttl, check_now, entry.unwrap_or(0)));
                }
            }
            return Ok(());
        }
        let Ok(ip) = a.target.parse::<IpAddr>() else {
            return Ok(());
        };
        let ip = ip.to_canonical();
        let batch_grant = granted.iter().find(|g| g.allow_id == a.allow_id);
        let exempt_shortening = match (prev, batch_grant) {
            (Some(old), Some(g)) => {
                let new_remaining_s = secs_left(a.expires_at, check_now).unwrap_or(0);
                a.expires_at < old.expires_at
                    && g.undo
                        .is_strict_allow_shortening(edge.fw.now_s(), new_remaining_s)
            }
            (Some(old), None) => a.expires_at < old.expires_at,
            (None, _) => false,
        };
        if !exempt_shortening && !allowable_ip(ip, &edge.dns.interfaces) {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "not_blocked",
                "not a unicast address of another host",
                entry,
            ));
        }
        if prev.is_none_or(|o| a.expires_at >= o.expires_at) && secs_left(a.expires_at, check_now).is_none() {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "firewall",
                "the firewall didn't take the allow: its end came before the firewall could take it",
                entry,
            ));
        }
        Ok(())
    }

    /// Checks that `plans` leave `device` within [`MAX_PER_DEVICE`], unless they add none, and the edge
    /// within its shared capacity (`MAX_ALLOWS`), failing with `503 limit` before issuing firewall
    /// grants or writing disk.
    fn check_capacity(
        edge: &Edge,
        device: &str,
        plans: &[Plan],
        now: Timestamp,
        fallback_entry: Option<usize>,
    ) -> Result<(), Refusal> {
        let stored = edge.allows.snapshot();
        let own: std::collections::HashSet<&str> = stored
            .allows
            .iter()
            .filter(|a| a.device == device && !a.over(now))
            .map(|a| a.allow_id.as_str())
            .collect();
        let made = plans.iter().filter(|p| matches!(p, Plan::Create(_))).count();
        let ended = plans
            .iter()
            .filter(|p| matches!(p, Plan::Revoke(a) if own.contains(a.allow_id.as_str())))
            .count();
        let full = |message| {
            Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "limit",
                message,
                fallback_entry,
            ))
        };
        if made > ended && own.len() + made - ended > MAX_PER_DEVICE {
            return full(format!(
                "a device can have {MAX_PER_DEVICE} temporary allows at a time, and this one has {}",
                own.len()
            ));
        }
        if (stored.allows.len() + made).saturating_sub(ended) > crate::allows::MAX_ALLOWS {
            return full("the edge reached its temporary-allow capacity".into());
        }
        Ok(())
    }

    /// Re-checks live clock sync, active policy/limits (`max_duration`), DNS block hold
    /// (`earliest_end`) and IP destination locality/inventory across every non-revoke plan in a
    /// [`Self::change_paged`] batch right before a grant or commit.
    #[expect(
        clippy::too_many_arguments,
        reason = "live batch re-check over the active change's plans and device context"
    )]
    fn recheck_live_batch_policy(
        &self,
        edge: &Edge,
        key: &DeviceKey,
        src: Scoped,
        plans: &mut [Plan],
        plan_entries: &[Option<usize>],
        granted: &[BatchGrant],
        fallback_entry: Option<usize>,
    ) -> Result<Timestamp, Refusal> {
        if !edge.clock.synced() {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "clock",
                "the edge's clock isn't synchronised yet",
                fallback_entry,
            ));
        }
        let live_active = edge.active();
        let Some(live_rt) = live_active.dns.clone() else {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "no config is active",
                fallback_entry,
            ));
        };
        let check_now = self.now();
        let live_addrs = policy_addrs(&edge.neighbours.snapshot(), key, Some(src));
        let live_gov = governing(
            edge,
            &live_active,
            &edge.dns.interfaces.snapshot(),
            &live_rt,
            key,
            &live_addrs,
        );
        for (p, &entry) in plans.iter_mut().zip(plan_entries) {
            let (a, prev): (&mut StoredAllow, Option<&StoredAllow>) = match p {
                Plan::Create(a) => (a, None),
                Plan::Retime { old, new } => (new, Some(old)),
                Plan::Revoke(_) => continue,
            };
            let lim = Self::resolve_plan_limits(
                edge,
                &live_active,
                &live_rt,
                key,
                &live_addrs,
                &live_gov,
                a,
                entry,
            )?;
            self.recheck_plan_target_and_expiry(edge, key, a, prev, granted, lim, check_now, entry)?;
        }
        if granted.iter().any(|g| !edge.fw.undo_still_held(&g.undo)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "the device's address moved while the allow was being granted",
                fallback_entry,
            ));
        }
        Ok(check_now)
    }

    /// [`Self::change_paged`] as tests call it: the device's allows after the change (first page).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    #[expect(
        clippy::too_many_arguments,
        reason = "one allow change: the device, its entries and where the change came from"
    )]
    pub async fn change(
        &self,
        edge: &Edge,
        _rt: &DnsRuntime,
        key: &DeviceKey,
        src: Scoped,
        entries: Vec<AllowEntry>,
        put: bool,
        via: &str,
    ) -> Result<Vec<AllowView>, Refusal> {
        self.change_paged(edge, key, src, entries, put, via)
            .await
            .map(|p| p.allows)
    }

    /// Plans what one entry of a change does.
    fn plan_change_entry(
        &self,
        ctx: &EntryPlanCtx<'_>,
        e: &AllowEntry,
        i: usize,
        seen: &mut HashMap<String, (bool, i64, Option<bool>)>,
        touched: &mut Vec<String>,
    ) -> Result<Option<Plan>, Refusal> {
        let past = e.expires_at <= ctx.now.as_second();
        let ring_block: Option<Entry> = e
            .block_id
            .as_ref()
            .and_then(|bid| self.ring.find_id(ctx.key, bid));
        let block_target = ring_block.as_ref().and_then(|b| wire_text(&b.name));
        let ring_profile = ring_block.as_ref().map(|b| &*b.profile);
        let existing = find_existing_allow(ctx.mine, e, i, past, ring_profile, block_target.as_deref())?;
        let ident = entry_identity(existing, e, i, ring_profile, block_target.as_deref());
        let sig = (
            past,
            if past { 0 } else { e.expires_at },
            if past { None } else { e.subdomains },
        );
        match seen.get(&ident) {
            Some(prev) if *prev == sig => return Ok(None),
            Some(_) => {
                return Err(Refusal::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "two entries name the same allow differently",
                    Some(i),
                ));
            }
            None => {
                seen.insert(ident, sig);
            }
        }
        if let Some(x) = existing {
            touched.push(x.allow_id.clone());
        }
        if past {
            return Ok(existing.map(|x| Plan::Revoke(Box::new(x.clone()))));
        }
        let kind_ = existing.map(|x| x.kind).unwrap_or(if e.ip.is_some() {
            AllowKind::Ip
        } else {
            AllowKind::Dns
        });
        let block: Option<Entry> = match (existing, &e.block_id) {
            (None, Some(_)) => Some(ring_block.ok_or_else(|| {
                Refusal::new(
                    StatusCode::CONFLICT,
                    "no_block",
                    "nothing to lift: no such block for this device",
                    Some(i),
                )
            })?),
            _ => None,
        };
        let block_profile = block
            .as_ref()
            .map(|b| b.profile.to_string())
            .or_else(|| existing.and_then(|x| x.profile.clone()));
        let profs = allow_profiles(
            ctx.edge,
            ctx.active_state,
            &ctx.edge.dns.interfaces.snapshot(),
            ctx.rt,
            ctx.key,
            ctx.gov_addrs,
            ctx.gov,
            kind_,
            block_profile.as_deref(),
        )
        .map_err(|why| Refusal::new(StatusCode::FORBIDDEN, "forbidden", why, Some(i)))?;
        let prof_refs: Vec<&ProfileRt> = profs.iter().map(|p| &**p).collect();
        let lim = limits(&prof_refs, kind_).ok_or_else(|| {
            Refusal::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "self-service temporary allows are disabled in a governing profile",
                Some(i),
            )
        })?;
        let max_end = ends_by(ctx.now, lim.max_duration);
        let want = Timestamp::from_second(e.expires_at).unwrap_or(max_end);
        let end = want.min(max_end);
        check_min_duration(ctx.now, end, existing, i)?;
        let governing = self.check_dns_block_hold(
            ctx.key,
            kind_,
            block.as_ref(),
            existing,
            block_profile.as_deref(),
            ctx.now,
            end,
            max_end,
            i,
        )?;
        match existing {
            Some(x) => {
                if x.kind == AllowKind::Ip
                    && let Ok(ip) = x.target.parse::<IpAddr>().map(|ip| ip.to_canonical())
                    && !retime_ip_allowed(x.expires_at, end, ip, &ctx.edge.dns.interfaces)
                {
                    return Err(Refusal::new(
                        StatusCode::CONFLICT,
                        "not_blocked",
                        "not a unicast address of another host",
                        Some(i),
                    ));
                }
                let mut n = x.clone();
                if n.expires_at != end {
                    n.expires_at = end;
                    n.created_at = ctx.now;
                }
                if let Some((_, t, l)) = governing {
                    n.block_time = Some(t);
                    n.block_ttl = Some(l);
                }
                if let Some(s) = e.subdomains
                    && n.kind == AllowKind::Dns
                {
                    n.subdomains = Some(s);
                }
                Ok(Some(Plan::Retime {
                    old: Box::new(x.clone()),
                    new: Box::new(n),
                }))
            }
            None => Ok(Some(Plan::Create(Box::new(build_new_allow(
                ctx,
                e,
                i,
                kind_,
                block.as_ref(),
                governing,
                end,
            )?)))),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "computes longest cached block hold across ring entries for one DNS allow entry"
    )]
    fn check_dns_block_hold(
        &self,
        key: &DeviceKey,
        kind_: AllowKind,
        block: Option<&Entry>,
        existing: Option<&StoredAllow>,
        block_profile: Option<&str>,
        now: Timestamp,
        end: Timestamp,
        max_end: Timestamp,
        i: usize,
    ) -> Result<Option<(Timestamp, Timestamp, u32)>, Refusal> {
        if kind_ != AllowKind::Dns {
            return Ok(None);
        }
        let (bt, ttl) = match (block, existing) {
            (Some(b), _) => (Some(b.time(now)), Some(b.response.ttl)),
            (None, Some(x)) => (x.block_time, x.block_ttl),
            (None, None) => (None, None),
        };
        let others = match (block, existing) {
            (Some(b), _) => self.ring.name_blocks(key, &b.name, block_profile, now),
            (None, Some(x)) => WireName::from_text(&x.target)
                .map(|w| self.ring.name_blocks(key, w.wire(), block_profile, now))
                .unwrap_or_default(),
            (None, None) => vec![],
        };
        let governing = std::iter::once((bt, ttl))
            .chain(others.into_iter().map(|(t, l)| (Some(t), Some(l))))
            .filter_map(|(bt, ttl)| Some((earliest_end(bt, ttl, now)?, bt?, ttl?)))
            .max_by_key(|(e, _, _)| *e);
        if let Some((earliest, _, ttl)) = governing
            && end < earliest
        {
            return Err(too_short(earliest, max_end, ttl, now, i));
        }
        Ok(governing)
    }

    async fn apply_batch_ip_grants(
        &self,
        edge: &Edge,
        key: &DeviceKey,
        src: Scoped,
        text: &str,
        plans: &mut [Plan],
        plan_entries: &[Option<usize>],
    ) -> Result<Vec<BatchGrant>, Refusal> {
        let needs_grant = |plan: &Plan| match plan {
            Plan::Create(a) => a.kind == AllowKind::Ip,
            Plan::Retime { old, new } => new.kind == AllowKind::Ip && new.expires_at >= old.expires_at,
            Plan::Revoke(_) => false,
        };
        let opening: Vec<(IpAddr, IpAddr)> = plans
            .iter()
            .filter(|p| needs_grant(p))
            .flat_map(|p| match p {
                Plan::Create(a) | Plan::Retime { new: a, .. } => allow_keys(a),
                Plan::Revoke(_) => Vec::new(),
            })
            .filter_map(|k| Some((k.src?, k.dst)))
            .collect();
        note_opening(edge, text, opening, false).await.map_err(unstored)?;
        let mut granted: Vec<BatchGrant> = Vec::new();
        for idx in 0..plans.len() {
            if !needs_grant(&plans[idx]) {
                continue;
            }
            let entry = plan_entries[idx];
            let check_now =
                match self.recheck_live_batch_policy(edge, key, src, plans, plan_entries, &granted, entry) {
                    Ok(now) => now,
                    Err(refusal) => {
                        undo_grants(edge, &granted);
                        return Err(refusal);
                    }
                };
            let (allow_id, target, addrs_text, expires_at) = match &plans[idx] {
                Plan::Create(a) => (
                    a.allow_id.clone(),
                    a.target.clone(),
                    a.addresses.clone(),
                    a.expires_at,
                ),
                Plan::Retime { old, new } if new.expires_at >= old.expires_at => (
                    new.allow_id.clone(),
                    new.target.clone(),
                    new.addresses.clone(),
                    new.expires_at,
                ),
                _ => continue,
            };
            let Ok(ip) = target.parse::<IpAddr>() else {
                continue;
            };
            let Some(secs) = secs_left(expires_at, check_now) else {
                undo_grants(edge, &granted);
                return Err(Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "firewall",
                    "the firewall didn't take the allow: its end came before the firewall could take it",
                    entry,
                ));
            };
            let addrs: Vec<IpAddr> = addrs_text.iter().filter_map(|s| s.parse().ok()).collect();
            match edge
                .fw
                .grant_allow_checked_with_undo(text, &addrs, ip.to_canonical(), secs)
                .await
            {
                Ok(undo) => granted.push(BatchGrant {
                    allow_id,
                    undo,
                    granted_end: expires_at,
                }),
                Err(err) => {
                    undo_grants(edge, &granted);
                    return Err(Refusal::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "firewall",
                        format!("the firewall didn't take the allow: {}", err.into_message()),
                        entry,
                    ));
                }
            }
        }
        if !granted.is_empty()
            && let Err(refusal) =
                self.recheck_live_batch_policy(edge, key, src, plans, plan_entries, &granted, None)
        {
            undo_grants(edge, &granted);
            return Err(refusal);
        }
        Ok(granted)
    }

    async fn shorten_capped_ip_grants(
        &self,
        edge: &Edge,
        plans: &[Plan],
        plan_entries: &[Option<usize>],
        granted: &mut [BatchGrant],
    ) -> Result<std::collections::HashSet<String>, Refusal> {
        let mut confirmed_short = std::collections::HashSet::new();
        for gi in 0..granted.len() {
            let Some((end, entry)) = plans.iter().zip(plan_entries).find_map(|(p, &entry)| match p {
                Plan::Create(a) | Plan::Retime { new: a, .. } if a.allow_id == granted[gi].allow_id => {
                    Some((a.expires_at, entry))
                }
                _ => None,
            }) else {
                continue;
            };
            if end >= granted[gi].granted_end {
                continue;
            }
            let secs = secs_left(end, self.now());
            if let Err(err) = edge.fw.shorten_granted_allow(&mut granted[gi].undo, secs).await {
                undo_grants(edge, granted);
                return Err(Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "firewall",
                    format!(
                        "the firewall didn't take the allow's shorter end: {}",
                        err.into_message()
                    ),
                    entry,
                ));
            }
            confirmed_short.insert(granted[gi].allow_id.clone());
        }
        Ok(confirmed_short)
    }

    fn prune_moved_mac_ip_grants(edge: &Edge, text: &str, plans: &mut [Plan], granted: &mut [BatchGrant]) {
        let Some(m) = crate::neighbours::parse_mac(text) else {
            return;
        };
        for p in plans.iter_mut() {
            if let Plan::Create(a) | Plan::Retime { new: a, .. } = p
                && a.kind == AllowKind::Ip
            {
                drop_others_addresses(edge, a, &m, &edge.neighbours.snapshot());
            }
        }
        let listed: std::collections::HashSet<FwKey> = plans
            .iter()
            .filter_map(|p| match p {
                Plan::Create(a) | Plan::Retime { new: a, .. } => Some(allow_keys(a)),
                Plan::Revoke(_) => None,
            })
            .flatten()
            .collect();
        for g in granted {
            let moved = g.undo.retain_keys(|k| listed.contains(&k.unscoped()));
            edge.fw.revoke_allow(text, &moved);
        }
    }

    fn partition_change_plans(
        plans: Vec<Plan>,
        confirmed_short: &std::collections::HashSet<String>,
        granted: &[BatchGrant],
    ) -> PartitionedPlans {
        let mut upserts: Vec<(StoredAllow, AllowAction)> = Vec::new();
        let mut ends: Vec<StoredAllow> = Vec::new();
        let mut shortened: Vec<StoredAllow> = Vec::new();
        let mut fresh: Vec<String> = Vec::new();
        for p in plans {
            match p {
                Plan::Create(a) => {
                    fresh.push(a.allow_id.clone());
                    if a.kind == AllowKind::Ip
                        && !confirmed_short.contains(&a.allow_id)
                        && granted
                            .iter()
                            .any(|g| g.allow_id == a.allow_id && a.expires_at < g.granted_end)
                    {
                        shortened.push((*a).clone());
                    }
                    upserts.push((*a, AllowAction::Created));
                }
                Plan::Retime { old, new } => {
                    fresh.push(new.allow_id.clone());
                    if new.kind == AllowKind::Ip
                        && !confirmed_short.contains(&new.allow_id)
                        && (new.expires_at < old.expires_at
                            || granted
                                .iter()
                                .any(|g| g.allow_id == new.allow_id && new.expires_at < g.granted_end))
                    {
                        shortened.push((*new).clone());
                    }
                    upserts.push((*new, AllowAction::Changed));
                }
                Plan::Revoke(a) => ends.push(*a),
            }
        }
        PartitionedPlans {
            upserts,
            ends,
            shortened,
            fresh,
        }
    }

    /// Creates, re-times and revokes `device`'s allows (`PATCH`; `PUT` also revokes every allow
    /// it leaves out). All or nothing. Returns up to [`PAGE_MAX`] active allows (always including
    /// every entry created or re-timed by this request) and whether later allows were omitted.
    pub async fn change_paged(
        &self,
        edge: &Edge,
        key: &DeviceKey,
        (src, ingress): Scoped,
        entries: Vec<AllowEntry>,
        put: bool,
        via: &str,
    ) -> Result<ChangePage, Refusal> {
        let _g = self.ops.lock().await;
        if !edge.clock.synced() {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "clock",
                "the edge's clock isn't synchronised yet",
                None,
            ));
        }
        let active_state = edge.active();
        let Some(active_rt) = active_state.dns.clone() else {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "no config is active",
                None,
            ));
        };
        let rt = &*active_rt;
        let (_, device, current) = crate::dns::assigned::identity(edge, src, ingress);
        if current != *key {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "the request's address belongs to another device now",
                None,
            ));
        }
        let now = self.now();
        let text = key.text();
        let addrs = device_addrs(&edge.neighbours, key, src);
        let mine: Vec<StoredAllow> = edge
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| a.device == text && !a.over(now))
            .cloned()
            .collect();
        let gov_addrs = policy_addrs(&edge.neighbours.snapshot(), key, Some((src, ingress)));
        let gov = governing(
            edge,
            &active_state,
            &edge.dns.interfaces.snapshot(),
            rt,
            key,
            &gov_addrs,
        );
        let device_name = device.log_name();
        let plan_ctx = EntryPlanCtx {
            edge,
            active_state: &active_state,
            rt,
            key,
            src,
            text: &text,
            device: &device,
            device_name: &device_name,
            addrs: &addrs,
            gov_addrs: &gov_addrs,
            gov: &gov,
            mine: &mine,
            now,
        };
        let mut plans: Vec<Plan> = Vec::new();
        let mut plan_entries: Vec<Option<usize>> = Vec::new();
        let mut touched: Vec<String> = Vec::new();
        let mut seen: HashMap<String, (bool, i64, Option<bool>)> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            if let Some(plan) = self.plan_change_entry(&plan_ctx, e, i, &mut seen, &mut touched)? {
                plans.push(plan);
                plan_entries.push(Some(i));
            }
        }
        drop(active_state);
        if put {
            for a in &mine {
                if !touched.contains(&a.allow_id) {
                    plans.push(Plan::Revoke(Box::new(a.clone())));
                    plan_entries.push(None);
                }
            }
        }
        // Once for the batch: everything else that adds allows waits for `ops`, held to its end.
        Self::check_capacity(edge, &text, &plans, now, entries.len().checked_sub(1))?;
        let mut granted = self
            .apply_batch_ip_grants(edge, key, (src, ingress), &text, &mut plans, &plan_entries)
            .await?;
        Self::prune_moved_mac_ip_grants(edge, &text, &mut plans, &mut granted);
        let confirmed_short = self
            .shorten_capped_ip_grants(edge, &plans, &plan_entries, &mut granted)
            .await?;
        let PartitionedPlans {
            mut upserts,
            ends,
            mut shortened,
            fresh,
        } = Self::partition_change_plans(plans, &confirmed_short, &granted);
        let allows = Arc::clone(&edge.allows);
        let ids: Vec<String> = ends.iter().map(|a| a.allow_id.clone()).collect();
        let via2 = via.to_owned();
        let ups = upserts.clone();
        let r = tokio::task::spawn_blocking(move || allows.commit(&ups, &ids, AllowAction::Revoked, &via2))
            .await
            .map_err(crate::diag::cap)
            .and_then(|r| r.map_err(|e| crate::diag::cap_chain(&e)));
        if let Err(e) = r {
            // What the note above says of them stays until the firewall is seen without them.
            undo_grants(edge, &granted);
            return Err(unstored(e));
        }
        drop_moved_after_write(edge, upserts.iter_mut().map(|(a, _)| a));
        drop_moved_after_write(edge, shortened.iter_mut());
        for a in &ends {
            if a.kind == AllowKind::Ip {
                edge.fw.revoke_allow(&a.device, &allow_keys(a));
            }
        }
        let now_retime = self.now();
        for a in &shortened {
            retime_to(edge, &a.device, &allow_keys(a), a.expires_at, now_retime);
        }
        let now = self.now();
        let mut active: Vec<StoredAllow> = edge
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| a.device == text && !a.over(now))
            .cloned()
            .collect();
        active.sort_by(|a, b| a.allow_id.cmp(&b.allow_id));
        Ok(build_change_page(&active, &fresh, now))
    }

    /// Ends allows (core's revoke list, the CLI): each held one ends with an `allow` record
    /// (`action: revoked`), and IP allows' set entries follow at once, keeping any live DNS
    /// grant. Unknown ids are ignored. They end even if `allows.json` can't be written; the error
    /// says when a restart would bring them back, until the retried write lands.
    pub async fn revoke(&self, edge: &Edge, ids: &[String], via: &str) -> anyhow::Result<Vec<StoredAllow>> {
        let _g = self.ops.lock().await;
        let allows = Arc::clone(&edge.allows);
        let ids = ids.to_vec();
        let via = via.to_owned();
        let ended = tokio::task::spawn_blocking(move || allows.end(&ids, AllowAction::Revoked, &via)).await?;
        for a in &ended {
            if a.kind == AllowKind::Ip {
                edge.fw.revoke_allow(&a.device, &allow_keys(a));
            }
        }
        if edge.allows.dirty() {
            edge.allows.spawn_flush();
        }
        if edge.allows.stale() {
            anyhow::bail!(
                "a revoked allow has ended, but allows.json can be neither written nor moved: \
                 a restart brings the allow back until that works again (it is retried)"
            );
        }
        Ok(ended)
    }

    /// Ends the allows that are [over](StoredAllow::over) by the synchronised clock. An IP allow's firewall entry
    /// has a timeout of its own, by the monotonic clock: if the wall clock stepped forward past the
    /// end, the entry closes here, unless another of the device's allows still opens it.
    pub async fn end_expired(&self, edge: &Edge) -> anyhow::Result<()> {
        // In turn with the changes, so none extends an allow meanwhile.
        let _g = self.ops.lock().await;
        if !edge.clock.synced() {
            return Ok(());
        }
        // An IP allow not before the helper has told what is open: an entry whose allow is gone by then
        // would count as a DNS answer's. An allow past its end grants nothing meanwhile.
        let told = !edge.fw.needed() || edge.fw.seeded();
        let now = self.now();
        let ends = move |a: &StoredAllow| (told || a.kind == AllowKind::Dns) && a.over(now);
        let stored = edge.allows.snapshot();
        let (ended, kept): (Vec<_>, Vec<_>) = stored
            .allows
            .iter()
            .filter(|a| a.kind == AllowKind::Ip)
            .partition(|a| ends(a));
        for a in ended {
            let mut keys = allow_keys(a);
            keys.retain(|k| {
                !kept
                    .iter()
                    .any(|o| o.device == a.device && allow_keys(o).contains(k))
            });
            edge.fw.revoke_allow(&a.device, &keys);
        }
        let allows = Arc::clone(&edge.allows);
        tokio::task::spawn_blocking(move || allows.expire(ends)).await?;
        if edge.allows.dirty() {
            edge.allows.spawn_flush();
        }
        Ok(())
    }

    /// Judges one grant of core's, before anything is written: the allow to make, `Some(Ok(None))`
    /// when `existing` holds it already, a refusal code, or `None` to leave it open: it has expired; its
    /// device is away, or the policy refuses it at another address than the one it asked from; or the
    /// active policy refuses or shortens it while another config is `waiting` to be activated, under
    /// which core made it.
    #[expect(
        clippy::too_many_arguments,
        reason = "judges one grant against one captured ActiveState snapshot"
    )]
    fn evaluate_single_grant(
        edge: &Edge,
        active_state: &crate::edge::ActiveState,
        rt: &DnsRuntime,
        g: &GrantedAllow,
        now: Timestamp,
        existing: &[StoredAllow],
        made_count: usize,
        waiting: bool,
    ) -> Option<Result<Option<StoredAllow>, &'static str>> {
        if existing.iter().any(|a| a.allow_id == g.id) {
            return Some(Ok(None));
        }
        let expires = Timestamp::from_second(g.expires_at).ok().filter(|t| *t > now)?;
        // Core's clock may have been ahead when it was asked for.
        let expires = expires.min(ends_by(now, g.duration_s));
        let named = !g.id.is_empty() && g.id.len() <= 64 && WireName::from_text(&g.target).is_ok();
        let src = match g.source_addr.parse::<IpAddr>() {
            Ok(ip) if named && g.duration_s > 0 => ip.to_canonical(),
            _ => return Some(Err("invalid")),
        };
        // By its MAC, as stored allows are kept: another device may have the address by now.
        let Some(key @ DeviceKey::Mac(mac)) = g.device.as_deref().and_then(DeviceKey::parse) else {
            return Some(Err("unknown_device"));
        };
        let text = key.text();
        let mut a = StoredAllow {
            allow_id: g.id.clone(),
            kind: AllowKind::Dns,
            device_name: Some(text.clone()),
            device: text,
            source_addr: src.to_string(),
            target: g.target.clone(),
            subdomains: Some(g.subdomains),
            block_id: g.block_id.clone(),
            profile: g.profile.clone(),
            block_time: g.block_time.and_then(|t| Timestamp::from_second(t).ok()),
            block_ttl: None,
            addresses: vec![],
            created_at: now,
            expires_at: expires,
            extra: Default::default(),
        };
        // As the re-check will judge it.
        let snap = edge.neighbours.snapshot();
        let judged = evaluate_allow_policy(edge, active_state, rt, &a, &key, Some(mac), None, &snap);
        let Some(lim) = judged.lim else {
            // Final only where the device asked from, with every interface read: it may be back, or
            // a network may still come up.
            let link = g.link.filter(|&l| l != 0);
            let there = policy_addrs(&snap, &key, None)
                .iter()
                .any(|&(ip, l)| ip == src && (link.is_none() || l.is_none() || l == link));
            let known = there && !judged.waits && !judged.table.addrs.is_empty();
            return (known && !waiting).then_some(Err("bypass_off"));
        };
        let ends = ends_by(now, lim.max_duration);
        if waiting && ends < expires {
            return None;
        }
        if existing.len() + made_count >= crate::allows::MAX_ALLOWS {
            return Some(Err("limit"));
        }
        a.expires_at = expires.min(ends);
        Some(Ok(Some(a)))
    }

    /// Makes the allows core grants (module docs) that the edge holds none for yet (`via: core`),
    /// in one write, or one at a time when together they don't fit the store. Returns what became
    /// of each grant acted on: `made` (also for one made before: its id is an allow) or a refusal
    /// code (`invalid`, `unknown_device`, `bypass_off`, `limit`). A grant past its expiry that the
    /// edge holds no allow for is left out (core stops listing it). An `Err` (no synchronised
    /// clock, no active config, no usable UniFi assignment, the write failed) reports nothing: the
    /// grants are tried again with the next object, and one saved already counts as `made` then.
    /// A grant whose device is away, or whose policy forbids it at another address than the one it
    /// asked from, is left out as well.
    ///
    /// Core judged the grants by `config`, the one its manifest names. While the edge still runs
    /// another, or holds another UniFi assignment than the one it names, a grant that the running policy
    /// refuses or would shorten is left out as well, and
    /// judged again once both are in use. At its expiry it ends in either case.
    pub async fn grant(
        &self,
        edge: &Edge,
        grants: &[GrantedAllow],
        config: Option<&str>,
    ) -> anyhow::Result<Vec<(String, String)>> {
        let _g = self.ops.lock().await;
        if !edge.clock.synced() {
            anyhow::bail!("the edge's clock isn't synchronised yet");
        }
        let active_state = edge.active();
        let Some(rt) = active_state.dns.clone() else {
            anyhow::bail!("no config is active");
        };
        if let Err((why, _)) = edge.assignment.checked_in(
            active_state.assignment.as_deref(),
            rt.config.unifi.generation(),
            active_state.config_version.as_deref(),
            edge.clock.synced(),
            crate::assignment::Now::read(),
        ) {
            anyhow::bail!("no usable UniFi assignment ({why})");
        }
        let waiting = config.is_some_and(|c| active_state.config_version.as_deref() != Some(c))
            || edge.assignment.is_outdated();
        let now = Timestamp::now();
        let all = edge.allows.list();
        let mut out: Vec<(String, String)> = Vec::new();
        let mut made: Vec<StoredAllow> = Vec::new();
        for g in grants.iter().take(picket_api::edge_config::MAX_GRANTED_ALLOWS) {
            let Some(res) =
                Self::evaluate_single_grant(edge, &active_state, &rt, g, now, &all, made.len(), waiting)
            else {
                continue;
            };
            match res {
                Ok(Some(stored)) => {
                    made.push(stored);
                    out.push((g.id.clone(), GRANT_MADE.into()));
                }
                Ok(None) => out.push((g.id.clone(), GRANT_MADE.into())),
                Err(code) => out.push((g.id.clone(), code.to_string())),
            }
        }
        drop(active_state);
        if !made.is_empty() {
            let allows = Arc::clone(&edge.allows);
            let ups: Vec<(StoredAllow, AllowAction)> =
                made.into_iter().map(|a| (a, AllowAction::Created)).collect();
            let res = tokio::task::spawn_blocking(move || {
                match allows.commit(&ups, &[], AllowAction::Revoked, "core") {
                    Ok(_) => Ok(Vec::new()),
                    Err(e) if crate::allows::is_persistence_limit(&e) => {
                        // Fall back to committing one-by-one so earlier grants that still fit
                        // succeed while overflowing ones get an explicit `limit` refusal instead
                        // of retrying forever.
                        let mut refused = Vec::new();
                        for pair in ups {
                            let id = pair.0.allow_id.clone();
                            match allows.commit(&[pair], &[], AllowAction::Revoked, "core") {
                                Ok(_) => {}
                                Err(e2) if crate::allows::is_persistence_limit(&e2) => {
                                    refused.push(id);
                                }
                                Err(e2) => return Err(e2),
                            }
                        }
                        Ok(refused)
                    }
                    Err(e) => Err(e),
                }
            })
            .await??;
            for id in res {
                if let Some(entry) = out.iter_mut().find(|(gid, _)| gid == &id) {
                    entry.1 = "limit".into();
                }
            }
        }
        Ok(out)
    }

    /// Checks every active allow against the active config (edge.md §12 "After each config
    /// activation").
    pub async fn recheck_all(&self, edge: &Edge) {
        self.recheck(edge, Scope::All).await;
        self.notify_policy_ready();
    }

    /// Wakes `run_rechecks` when policy becomes active so a pending startup/deferred catch-up or
    /// held startup replay runs once policy, clock, and a fresh complete interface inventory are
    /// all ready.
    pub(crate) fn notify_policy_ready(&self) {
        self.deferred_retry.notify_one();
    }

    fn deferred_helper_epoch(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.deferred_helper_epoch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn deferred_timeout_retry(&self) -> std::sync::MutexGuard<'_, Option<TimeoutRetry>> {
        self.deferred_timeout_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn timeout_retry_base(&self) -> Duration {
        #[cfg(test)]
        {
            let ms = self.timeout_retry_base_ms.load(Ordering::SeqCst);
            if ms > 0 {
                return Duration::from_millis(ms);
            }
        }
        TIMEOUT_RETRY_BASE
    }

    fn timeout_retry_max(&self) -> Duration {
        let base = self.timeout_retry_base();
        base.saturating_mul(16).min(TIMEOUT_RETRY_MAX)
    }

    fn take_ready_catch_up(&self, edge: &Edge) -> bool {
        if !edge.clock.synced()
            || edge.active().dns.is_none()
            || !edge.dns.interfaces.has_fresh_complete_local_table()
        {
            return false;
        }
        let startup = self.startup_catch_up.swap(false, Ordering::SeqCst);
        let deferred = self.deferred_expansion.swap(false, Ordering::SeqCst);
        let helper_deferred = {
            let mut g = self.deferred_helper_epoch();
            if !edge.fw.needed() {
                *g = None;
                *self.deferred_timeout_retry() = None;
                false
            } else if let Some(since) = *g
                && edge.fw.helper_grant_ready()
                && epoch_earlier(since, edge.fw.helper_ready_epoch())
            {
                *g = None;
                *self.deferred_timeout_retry() = None;
                true
            } else {
                false
            }
        };
        let expansion = if !edge.fw.needed() {
            edge.fw.take_expansion_catch_up();
            false
        } else if edge.fw.helper_grant_ready() {
            edge.fw.take_expansion_catch_up()
        } else {
            false
        };
        startup || deferred || helper_deferred || expansion
    }

    fn next_timeout_retry_deadline(&self, edge: &Edge) -> Option<tokio::time::Instant> {
        let mut g = self.deferred_timeout_retry();
        if !edge.fw.needed() {
            *g = None;
            return None;
        }
        if !edge.clock.synced()
            || edge.active().dns.is_none()
            || !edge.dns.interfaces.has_fresh_complete_local_table()
            || !edge.fw.helper_grant_ready()
        {
            return None;
        }
        g.filter(|r| r.armed).map(|r| r.next_at)
    }

    fn take_due_timeout_retry(&self, edge: &Edge) -> bool {
        if !edge.clock.synced()
            || edge.active().dns.is_none()
            || !edge.dns.interfaces.has_fresh_complete_local_table()
            || !edge.fw.needed()
            || !edge.fw.helper_grant_ready()
        {
            return false;
        }
        let mut g = self.deferred_timeout_retry();
        if let Some(r) = g.as_mut()
            && r.armed
            && r.next_at <= tokio::time::Instant::now()
        {
            r.armed = false;
            return true;
        }
        false
    }

    fn record_deferred_timeout_expansion(&self, edge: &Edge, seen_epoch: u64) {
        // Also record helper readiness epoch so a later disconnect/reconnect recovery wakes
        // immediately even after bounded timeout retries have exhausted.
        self.record_deferred_helper_expansion(edge, seen_epoch);
        let base = self.timeout_retry_base();
        let max_delay = self.timeout_retry_max();
        let now = tokio::time::Instant::now();
        let should_notify = {
            let mut g = self.deferred_timeout_retry();
            match *g {
                Some(prev) if prev.epoch == seen_epoch && prev.armed => false,
                Some(prev) if prev.epoch == seen_epoch && prev.attempts >= MAX_TIMEOUT_RETRIES => false,
                Some(prev) if prev.epoch == seen_epoch => {
                    let attempts = prev.attempts + 1;
                    let shift = (attempts - 1).min(16);
                    let delay = base.saturating_mul(1u32 << shift).min(max_delay);
                    *g = Some(TimeoutRetry {
                        epoch: earliest_epoch(prev.epoch, seen_epoch),
                        next_at: now + delay,
                        attempts,
                        armed: true,
                    });
                    true
                }
                _ => {
                    *g = Some(TimeoutRetry {
                        epoch: seen_epoch,
                        next_at: now + base,
                        attempts: 1,
                        armed: true,
                    });
                    true
                }
            }
        };
        if should_notify {
            self.deferred_retry.notify_one();
        }
    }

    #[cfg(test)]
    pub(crate) fn deferred_helper_epoch_for_test(&self) -> Option<u64> {
        *self.deferred_helper_epoch()
    }

    #[cfg(test)]
    pub(crate) fn catchups_completed_for_test(&self) -> u64 {
        self.catchups_completed.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn replays_completed_for_test(&self) -> u64 {
        self.replays_completed.load(Ordering::SeqCst)
    }

    /// Notes that expanding an IP allow had to wait, so `run_rechecks` catches up once the clock,
    /// the policy and a fresh, complete interface table are ready.
    fn record_deferred_expansion(&self, edge: &Edge) {
        self.deferred_expansion.store(true, Ordering::SeqCst);
        // If clock, policy, and a fresh, complete inventory became ready between observing
        // unreadiness and storing the flag, wake `run_rechecks` once so recovery is never missed.
        if edge.clock.synced()
            && edge.active().dns.is_some()
            && edge.dns.interfaces.has_fresh_complete_local_table()
        {
            self.deferred_retry.notify_one();
        }
    }

    /// [`evaluate_allow_policy`], judged again at the next interface table if that can say more.
    #[expect(
        clippy::too_many_arguments,
        reason = "evaluates temporary allow policy against one captured ActiveState snapshot"
    )]
    fn judge(
        &self,
        edge: &Edge,
        active: &crate::edge::ActiveState,
        rt: &DnsRuntime,
        a: &StoredAllow,
        key: &DeviceKey,
        mac: Option<crate::neighbours::Mac>,
        src: Option<IpAddr>,
        snap: &crate::neighbours::NeighbourMap,
    ) -> Judged {
        let judged = evaluate_allow_policy(edge, active, rt, a, key, mac, src, snap);
        if judged.waits && judged.lim.is_some() {
            self.defer_to_next_table(edge, &judged.table);
        }
        judged
    }

    /// Has the next complete interface table run a catch-up, for an allow `judged` couldn't decide.
    /// Judging that table again tells nothing new, so only one read meanwhile wakes the re-checks
    /// now.
    fn defer_to_next_table(&self, edge: &Edge, judged: &Arc<Table>) {
        self.deferred_expansion.store(true, Ordering::SeqCst);
        if !Arc::ptr_eq(edge.dns.interfaces.snapshot().last_table(), judged) {
            self.deferred_retry.notify_one();
        }
    }

    fn record_deferred_helper_expansion(&self, edge: &Edge, seen_epoch: u64) {
        let earliest = {
            let mut g = self.deferred_helper_epoch();
            let e = match *g {
                Some(prev) => earliest_epoch(prev, seen_epoch),
                None => seen_epoch,
            };
            *g = Some(e);
            e
        };
        // Only wake immediately if a real helper readiness/recovery transition advanced the epoch
        // strictly past `earliest` (closing the race between a failed grant and storing the
        // marker, and preventing a later failure at a newer epoch from starving an earlier
        // healthy sibling). Never wakes while the helper remains unavailable or unchanged.
        if edge.clock.synced()
            && edge.active().dns.is_some()
            && edge.dns.interfaces.has_fresh_complete_local_table()
            && edge.fw.needed()
            && edge.fw.helper_grant_ready()
            && epoch_earlier(earliest, edge.fw.helper_ready_epoch())
        {
            self.deferred_retry.notify_one();
        }
    }

    /// Checks one device's allows (it gained an address), and expands its IP allows to it.
    pub async fn recheck_device(&self, edge: &Edge, device: &str) {
        self.recheck(edge, Scope::Device(device)).await;
    }

    #[cfg(test)]
    async fn recheck_device_with_source_hook(
        &self,
        edge: &Edge,
        device: &str,
        hook: impl Fn(&str, IpAddr) + Send + Sync + 'static,
    ) {
        BEFORE_SOURCE_GRANT
            .scope(Box::new(hook), self.recheck(edge, Scope::Device(device)))
            .await;
    }

    #[cfg(test)]
    async fn recheck_catch_up_with_source_hook(
        &self,
        edge: &Edge,
        hook: impl Fn(&str, IpAddr) + Send + Sync + 'static,
    ) {
        BEFORE_SOURCE_GRANT
            .scope(Box::new(hook), self.recheck(edge, Scope::CatchUp))
            .await;
    }

    /// A stored allow's device: its key and MAC. `None` for a text naming neither a MAC nor an
    /// address: no device holds such an allow.
    fn device_key_and_mac(device: &str) -> Option<(DeviceKey, Option<crate::neighbours::Mac>)> {
        let key = DeviceKey::parse(device)?;
        let mac = match key {
            DeviceKey::Mac(m) => Some(m),
            DeviceKey::Addr(_) => None,
        };
        Some((key, mac))
    }

    /// Whether allows can be judged now, to end, change or extend them: the clock is synchronised
    /// and no trial holds them.
    fn may_judge(&self, edge: &Edge) -> bool {
        edge.clock.synced() && !self.on_hold.load(Ordering::SeqCst)
    }

    /// Keeps every allow as it is, from before the edge's tasks start until [`Self::release`].
    pub(crate) fn hold(&self) {
        self.on_hold.store(true, Ordering::SeqCst);
    }

    /// Ends [`Self::hold`]. Every allow has been judged when this returns; what was skipped beside
    /// that is made up for.
    pub(crate) async fn release(&self, edge: &Edge) {
        self.on_hold.store(false, Ordering::SeqCst);
        self.recheck_all(edge).await;
    }

    fn may_judge_or_mark_skipped(&self, edge: &Edge) -> bool {
        if self.may_judge(edge) {
            return true;
        }
        self.skipped.store(true, Ordering::SeqCst);
        // Possible in between: the task that makes up for it may have looked before the flag was
        // set. All the flags are SeqCst ([`Clock::synced`]), so either this load sees the change
        // or that task's swap sees `skipped`.
        self.may_judge(edge)
    }

    fn expand_candidates(edge: &Edge, allow: &StoredAllow, current: &[IpAddr], ip: IpAddr) -> Vec<IpAddr> {
        // A listed address whose entry the device no longer holds is granted again: its entry was
        // taken while the address was another device's, and a write that would have stopped
        // listing it failed.
        let in_use = edge.fw.needed();
        current
            .iter()
            .filter(|x| {
                if x.is_ipv4() != ip.is_ipv4() {
                    return false;
                }
                if !allow.addresses.contains(&x.to_string()) {
                    return true;
                }
                let k = FwKey {
                    set: SetId::pair(ip.is_ipv4()),
                    src: Some(x.to_canonical()),
                    dst: ip,
                    ingress: None,
                };
                in_use && !edge.fw.holds_allow(&allow.device, &k)
            })
            .copied()
            .collect()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "per-source grant check requires allow context, device identity and destination"
    )]
    async fn grant_single_expanded_source(
        &self,
        edge: &Edge,
        allow: &StoredAllow,
        key: &DeviceKey,
        mac: crate::neighbours::Mac,
        src: Option<IpAddr>,
        dst: IpAddr,
        x: IpAddr,
        cached: &CachedPolicy<'_>,
    ) -> SourceGrantOutcome {
        #[cfg(test)]
        before_source_grant(&allow.allow_id, x);
        if !self.may_judge_or_mark_skipped(edge) {
            return SourceGrantOutcome::SkippedClock;
        }
        let live_active = edge.active();
        let Some(live_rt) = live_active.dns.clone() else {
            return SourceGrantOutcome::DeferredPolicy;
        };
        let live_snap = edge.neighbours.snapshot();
        if !live_snap.by_mac.get(&mac).is_some_and(|s| s.contains(&x)) {
            return SourceGrantOutcome::Refused("the device's address changed owner".to_owned());
        }
        let live_lim = if Arc::ptr_eq(&live_rt, cached.rt)
            && Arc::ptr_eq(edge.dns.interfaces.snapshot().last_table(), cached.table)
            && Arc::ptr_eq(&live_snap, cached.snap)
            && same_held(
                edge.assignment.held_in(&live_active).as_ref(),
                cached.held.as_ref(),
            ) {
            cached.lim
        } else {
            let live = self.judge(
                edge,
                &live_active,
                &live_rt,
                allow,
                key,
                Some(mac),
                src,
                &live_snap,
            );
            let Some(lim) = live.lim else {
                return SourceGrantOutcome::PolicyDisabled;
            };
            if live.waits && !live.current.contains(&x) {
                return SourceGrantOutcome::Refused("the address is on no network the edge has".to_owned());
            }
            lim
        };
        drop(live_active);
        let live_now = self.now();
        let live_end = allow.expires_at.min(ends_by(live_now, live_lim.max_duration));
        let Some(secs) = secs_left(live_end, live_now) else {
            return SourceGrantOutcome::Refused("allow expired before grant".to_owned());
        };
        match edge.dns.interfaces.local_membership(dst) {
            LocalMembership::NotLocal => {}
            LocalMembership::Uncertain => return SourceGrantOutcome::DeferredInventory,
            LocalMembership::Local => {
                return SourceGrantOutcome::Refused("not a unicast address of another host".to_owned());
            }
        }
        let helper_epoch = edge.fw.helper_ready_epoch();
        if !edge.fw.needed() {
            return SourceGrantOutcome::Refused("the firewall isn't in use".to_owned());
        }
        if !edge.fw.helper_grant_ready() {
            return SourceGrantOutcome::DeferredHelper(helper_epoch);
        }
        match edge.fw.grant_allow_checked(&allow.device, &[x], dst, secs).await {
            Ok(keys) => SourceGrantOutcome::Granted {
                addr: x,
                keys,
                capped_end: live_end,
            },
            Err(crate::firewall::AllowGrantError::Retryable(e)) => {
                tracing::debug!(
                    "allow {}: helper unavailable expanding to a source address: {e}",
                    allow.allow_id
                );
                SourceGrantOutcome::DeferredHelper(helper_epoch)
            }
            Err(crate::firewall::AllowGrantError::TimedOut(e)) => {
                tracing::debug!(
                    "allow {}: helper ack timed out expanding to a source address: {e}",
                    allow.allow_id
                );
                SourceGrantOutcome::DeferredTimeout(helper_epoch)
            }
            Err(crate::firewall::AllowGrantError::Permanent(e)) => SourceGrantOutcome::Refused(e),
        }
    }

    fn collect_source_outcomes(allow_id: &str, results: Vec<SourceGrantOutcome>) -> ExpandOutcomes {
        let mut out = ExpandOutcomes {
            newly_granted: Vec::new(),
            deferred_inv: false,
            deferred_helper: None,
            deferred_timeout: None,
            policy_disabled: false,
            skipped_clock: false,
        };
        for outcome in results {
            match outcome {
                SourceGrantOutcome::Granted {
                    addr,
                    keys,
                    capped_end,
                } => out.newly_granted.push((addr, keys, capped_end)),
                SourceGrantOutcome::DeferredInventory | SourceGrantOutcome::DeferredPolicy => {
                    out.deferred_inv = true;
                }
                SourceGrantOutcome::DeferredHelper(epoch) => {
                    out.deferred_helper = Some(
                        out.deferred_helper
                            .map_or(epoch, |prev| earliest_epoch(prev, epoch)),
                    );
                }
                SourceGrantOutcome::DeferredTimeout(epoch) => {
                    out.deferred_timeout = Some(
                        out.deferred_timeout
                            .map_or(epoch, |prev| earliest_epoch(prev, epoch)),
                    );
                }
                SourceGrantOutcome::PolicyDisabled => out.policy_disabled = true,
                SourceGrantOutcome::SkippedClock => out.skipped_clock = true,
                SourceGrantOutcome::Refused(e) => {
                    tracing::debug!("allow {allow_id}: not expanded to a source address: {e}");
                }
            }
        }
        out
    }

    fn device_keys_of(device: &str, entries: &[(IpAddr, Vec<FwKey>, Timestamp)]) -> DeviceKeys {
        entries
            .iter()
            .flat_map(|(_, keys, _)| keys.iter().map(|&k| (device.to_owned(), k)))
            .collect()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "settlement retention updates allow addresses, expiry, flags, and granted keys together"
    )]
    fn retain_valid_expanded_grants(
        edge: &Edge,
        n: &mut StoredAllow,
        mac: crate::neighbours::Mac,
        post_snap: &crate::neighbours::NeighbourMap,
        newly_granted: Vec<(IpAddr, Vec<FwKey>, Timestamp)>,
        shortened: &mut bool,
        expanded: &mut bool,
        granted: &mut DeviceKeys,
    ) -> RetainedExpansion {
        let mut allow_granted: DeviceKeys = Vec::new();
        let mut invalidated: DeviceKeys = Vec::new();
        let mut retained = RetainedExpansion {
            added_addrs: Vec::new(),
            added_keys: Vec::new(),
        };
        for (addr, keys, capped_end) in newly_granted {
            let still_owned = post_snap.by_mac.get(&mac).is_some_and(|s| s.contains(&addr))
                && edge.fw.keys_held_on_link(mac, &keys, post_snap);
            if !still_owned {
                invalidated.extend(keys.into_iter().map(|k| (n.device.clone(), k)));
                continue;
            }
            retained.added_keys.extend(&keys);
            allow_granted.extend(keys.into_iter().map(|k| (n.device.clone(), k)));
            let addr_text = addr.to_string();
            if !n.addresses.contains(&addr_text) {
                n.addresses.push(addr_text.clone());
                retained.added_addrs.push(addr_text);
            }
            // The allow keeps its expiry (already capped by the live policy): a timeout retry
            // grants without `ops`, so a change may have extended it meanwhile. The commit
            // re-times every key it lists, this one included, to that expiry.
            if capped_end != n.expires_at {
                *shortened = true;
            }
            *expanded = true;
        }
        if !invalidated.is_empty() {
            revoke_each(edge, &invalidated);
        }
        granted.extend(allow_granted);
        retained
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "settlement re-check validates clock, policy, expiry, locality, and ownership for one allow"
    )]
    fn settle_expanded_allow(
        &self,
        edge: &Edge,
        n: &mut StoredAllow,
        key: &DeviceKey,
        mac: crate::neighbours::Mac,
        src: Option<IpAddr>,
        outcomes: ExpandOutcomes,
        shortened: &mut bool,
        expanded: &mut bool,
        granted: &mut DeviceKeys,
        any_timeout: &mut bool,
    ) -> SettlementAction {
        // Settlement re-check BEFORE adding newly acked addresses to `n.addresses` or committing:
        // awaiting helper acks can span clock unsync, policy deactivation/disable/tightening,
        // allow expiry, destination locality/inventory changes, or source ownership moves.
        if outcomes.skipped_clock || !edge.clock.synced() {
            self.skipped.store(true, Ordering::SeqCst);
            if !edge.clock.synced() {
                revoke_each(edge, &Self::device_keys_of(&n.device, &outcomes.newly_granted));
                return SettlementAction::Break;
            }
            self.deferred_retry.notify_one();
        }
        let post_active = edge.active();
        let Some(post_rt) = post_active.dns.clone() else {
            revoke_each(edge, &Self::device_keys_of(&n.device, &outcomes.newly_granted));
            self.record_deferred_expansion(edge);
            return SettlementAction::Break;
        };
        let post_snap = edge.neighbours.snapshot();
        let post = self.judge(edge, &post_active, &post_rt, n, key, Some(mac), src, &post_snap);
        let post_lim = post.lim.filter(|_| !outcomes.policy_disabled);
        let revoked = post_lim.is_none();
        if let Some(post_lim) = post_lim {
            let post_max_end = ends_by(self.now(), post_lim.max_duration);
            if n.expires_at > post_max_end {
                n.shorten(post_max_end, self.now());
                *shortened = true;
            }
        }
        if revoked {
            revoke_each(edge, &Self::device_keys_of(&n.device, &outcomes.newly_granted));
            return SettlementAction::Revoke;
        }
        post.close_late(edge, n);
        if secs_left(n.expires_at, self.now()).is_none() {
            revoke_each(edge, &Self::device_keys_of(&n.device, &outcomes.newly_granted));
            return SettlementAction::Continue(None);
        }
        match expand_ip_allow_eligibility(&n.target, &edge.dns.interfaces) {
            ExpandEligibility::Disallowed => {
                revoke_each(edge, &Self::device_keys_of(&n.device, &outcomes.newly_granted));
                SettlementAction::Continue(None)
            }
            ExpandEligibility::DeferredUncertain(_) => {
                revoke_each(edge, &Self::device_keys_of(&n.device, &outcomes.newly_granted));
                self.record_deferred_expansion(edge);
                SettlementAction::Continue(None)
            }
            ExpandEligibility::Allowed(_) => {
                let retained = Self::retain_valid_expanded_grants(
                    edge,
                    n,
                    mac,
                    &post_snap,
                    outcomes.newly_granted,
                    shortened,
                    expanded,
                    granted,
                );
                post.close_late(edge, n);
                if outcomes.deferred_inv {
                    self.record_deferred_expansion(edge);
                }
                if let Some(epoch) = outcomes.deferred_helper {
                    self.record_deferred_helper_expansion(edge, epoch);
                }
                if let Some(epoch) = outcomes.deferred_timeout {
                    *any_timeout = true;
                    self.record_deferred_timeout_expansion(edge, epoch);
                }
                let retained = (!retained.added_keys.is_empty()).then_some(retained);
                SettlementAction::Continue(retained)
            }
        }
    }

    /// Notes what the IP allows among `allows` may open on their devices' new addresses, in one write for
    /// each device. [`Self::grant_new_sources`] then finds it noted; what this couldn't note, it notes itself.
    async fn note_expansions(&self, edge: &Edge, allows: &[StoredAllow]) {
        if !edge.fw.needed() || !edge.fw.helper_grant_ready() {
            return;
        }
        let (now, snap) = (self.now(), edge.neighbours.snapshot());
        let mut opening: HashMap<&str, Vec<(IpAddr, IpAddr)>> = HashMap::new();
        for a in allows.iter().filter(|a| a.kind == AllowKind::Ip && !a.over(now)) {
            let mac = crate::neighbours::parse_mac(&a.device);
            let Some(current) = mac.and_then(|m| snap.by_mac.get(&m)) else {
                continue;
            };
            let ExpandEligibility::Allowed(ip) = expand_ip_allow_eligibility(&a.target, &edge.dns.interfaces)
            else {
                continue;
            };
            let current: Vec<IpAddr> = current.iter().copied().collect();
            let added = Self::expand_candidates(edge, a, &current, ip);
            if added.is_empty() {
                continue;
            }
            let pairs = added.iter().map(|x| (x.to_canonical(), ip));
            opening.entry(&a.device).or_default().extend(pairs);
        }
        for (device, pairs) in opening {
            if let Err(e) = note_opening(edge, device, pairs, true).await {
                tracing::debug!("{device}: {e}");
            }
        }
    }

    /// Grants the IP allow `n` (to `ip`) on its device's `current` addresses it doesn't list yet,
    /// and awaits the helper's acks. `None`: nothing to grant.
    #[expect(
        clippy::too_many_arguments,
        reason = "per-source grants need the allow, device identity and destination"
    )]
    async fn grant_new_sources(
        &self,
        edge: &Edge,
        n: &StoredAllow,
        key: &DeviceKey,
        mac: crate::neighbours::Mac,
        src: Option<IpAddr>,
        ip: IpAddr,
        current: &[IpAddr],
        cached: &CachedPolicy<'_>,
    ) -> Option<ExpandOutcomes> {
        let added = Self::expand_candidates(edge, n, current, ip);
        if added.is_empty() || secs_left(n.expires_at, self.now()).is_none() {
            return None;
        }
        let helper_epoch = edge.fw.helper_ready_epoch();
        if edge.fw.needed() && !edge.fw.helper_grant_ready() {
            let deferred = vec![SourceGrantOutcome::DeferredHelper(helper_epoch)];
            return Some(Self::collect_source_outcomes(&n.allow_id, deferred));
        }
        // Before any opens: this may run without `ops`, and the allow may end before it lists them.
        if edge.fw.needed() {
            let opening = added.iter().map(|x| (x.to_canonical(), ip.to_canonical()));
            if let Err(e) = note_opening(edge, &n.device, opening.collect(), true).await {
                tracing::warn!("allow {}: {e}", n.allow_id);
                let deferred = vec![SourceGrantOutcome::DeferredTimeout(helper_epoch)];
                return Some(Self::collect_source_outcomes(&n.allow_id, deferred));
            }
        }
        // It may have ended or been shortened during that.
        let stored = edge.allows.snapshot();
        let stored = stored.allows.iter().find(|a| a.allow_id == n.allow_id)?;
        let mut n = n.clone();
        n.expires_at = n.expires_at.min(stored.expires_at);
        let n = &n;
        let results = futures_util::future::join_all(
            added
                .iter()
                .map(|&x| self.grant_single_expanded_source(edge, n, key, mac, src, ip, x, cached)),
        )
        .await;
        Some(Self::collect_source_outcomes(&n.allow_id, results))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "expands one IP allow to current device addresses with live grant-time and settlement checks"
    )]
    async fn expand_ip_allow(
        &self,
        edge: &Edge,
        n: &mut StoredAllow,
        key: &DeviceKey,
        mac: crate::neighbours::Mac,
        src: Option<IpAddr>,
        current: &[IpAddr],
        cached: &CachedPolicy<'_>,
        shortened: &mut bool,
        expanded: &mut bool,
        granted: &mut DeviceKeys,
        any_timeout: &mut bool,
    ) -> SettlementAction {
        drop_others_addresses(edge, n, &mac, cached.snap);
        match expand_ip_allow_eligibility(&n.target, &edge.dns.interfaces) {
            ExpandEligibility::Allowed(ip) => {
                let Some(outcomes) = self
                    .grant_new_sources(edge, n, key, mac, src, ip, current, cached)
                    .await
                else {
                    return SettlementAction::Continue(None);
                };
                self.settle_expanded_allow(
                    edge,
                    n,
                    key,
                    mac,
                    src,
                    outcomes,
                    shortened,
                    expanded,
                    granted,
                    any_timeout,
                )
            }
            ExpandEligibility::DeferredUncertain(ip) => {
                if secs_left(n.expires_at, self.now()).is_some()
                    && !Self::expand_candidates(edge, n, current, ip).is_empty()
                {
                    self.record_deferred_expansion(edge);
                }
                SettlementAction::Continue(None)
            }
            ExpandEligibility::Disallowed => SettlementAction::Continue(None),
        }
    }

    fn drop_invalidated_provisional(
        edge: &Edge,
        p: &ProvisionalExpansion,
        changes: &mut Vec<(StoredAllow, Option<AllowAction>)>,
        granted: &mut DeviceKeys,
    ) {
        let keys: DeviceKeys = p.added_keys.iter().map(|&k| (p.device.clone(), k)).collect();
        revoke_each(edge, &keys);
        let drop_set: std::collections::HashSet<FwKey> = p.added_keys.iter().copied().collect();
        granted.retain(|(d, k)| !(d == &p.device && drop_set.contains(k)));
        if let Some(pos) = changes.iter().position(|(n, _)| n.allow_id == p.allow_id) {
            let (n, action) = &mut changes[pos];
            if !p.added_addrs.is_empty() {
                n.addresses.retain(|a| !p.added_addrs.contains(a));
            }
            if action.is_none() && n.addresses == p.original.addresses {
                changes.remove(pos);
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "per-allow provisional revalidation checks live policy, expiry, and locality before commit"
    )]
    fn revalidate_one_provisional_expansion(
        &self,
        edge: &Edge,
        live_active: &crate::edge::ActiveState,
        live_rt: &DnsRuntime,
        snap: &crate::neighbours::NeighbourMap,
        now: Timestamp,
        p: &ProvisionalExpansion,
        revoke: &mut Vec<StoredAllow>,
        changes: &mut Vec<(StoredAllow, Option<AllowAction>)>,
        granted: &mut DeviceKeys,
    ) {
        let Some(pos) = changes.iter().position(|(n, _)| n.allow_id == p.allow_id) else {
            return;
        };
        let src = changes[pos].0.source_addr.parse::<IpAddr>().ok();
        let judged = Self::device_key_and_mac(&changes[pos].0.device)
            .map(|(key, mac)| self.judge(edge, live_active, live_rt, &changes[pos].0, &key, mac, src, snap));
        let lim = judged.as_ref().and_then(|j| j.lim);
        let Some(lim) = lim else {
            Self::drop_invalidated_provisional(edge, p, changes, granted);
            if let Some(cur_pos) = changes.iter().position(|(n, _)| n.allow_id == p.allow_id) {
                changes.remove(cur_pos);
            }
            if !revoke.iter().any(|r| r.allow_id == p.allow_id) {
                revoke.push(p.original.clone());
            }
            return;
        };
        let max_end = ends_by(now, lim.max_duration);
        if changes[pos].0.expires_at > max_end {
            changes[pos].0.shorten(max_end, now);
            changes[pos].1 = Some(AllowAction::Changed);
        }
        if secs_left(changes[pos].0.expires_at, now).is_none() {
            Self::drop_invalidated_provisional(edge, p, changes, granted);
            return;
        }
        if let Some(j) = &judged {
            j.close_late(edge, &mut changes[pos].0);
        }
        match expand_ip_allow_eligibility(&changes[pos].0.target, &edge.dns.interfaces) {
            ExpandEligibility::Allowed(_) => {}
            ExpandEligibility::Disallowed => {
                Self::drop_invalidated_provisional(edge, p, changes, granted);
            }
            ExpandEligibility::DeferredUncertain(_) => {
                Self::drop_invalidated_provisional(edge, p, changes, granted);
                self.record_deferred_expansion(edge);
            }
        }
    }

    fn revalidate_provisional_expansions(
        &self,
        edge: &Edge,
        revoke: &mut Vec<StoredAllow>,
        changes: &mut Vec<(StoredAllow, Option<AllowAction>)>,
        granted: &mut DeviceKeys,
        provisional: Vec<ProvisionalExpansion>,
    ) {
        if provisional.is_empty() {
            return;
        }
        if !self.may_judge_or_mark_skipped(edge) {
            for p in &provisional {
                Self::drop_invalidated_provisional(edge, p, changes, granted);
            }
            return;
        }
        let live_active = edge.active();
        let Some(live_rt) = live_active.dns.clone() else {
            for p in &provisional {
                Self::drop_invalidated_provisional(edge, p, changes, granted);
            }
            self.record_deferred_expansion(edge);
            return;
        };
        let now = self.now();
        let snap = edge.neighbours.snapshot();
        for p in &provisional {
            self.revalidate_one_provisional_expansion(
                edge,
                &live_active,
                &live_rt,
                &snap,
                now,
                p,
                revoke,
                changes,
                granted,
            );
        }
    }

    async fn commit_recheck_changes(
        &self,
        edge: &Edge,
        mut revoke: Vec<StoredAllow>,
        mut changes: Vec<(StoredAllow, Option<AllowAction>)>,
        mut granted: DeviceKeys,
        provisional: Vec<ProvisionalExpansion>,
    ) {
        self.revalidate_provisional_expansions(edge, &mut revoke, &mut changes, &mut granted, provisional);
        if revoke.is_empty() && changes.is_empty() {
            return;
        }
        // An address that moved while grants were awaited isn't listed again (the firewall took
        // it off the stored allow as it moved), and a key just granted to it goes again, so its
        // new owner doesn't get this device's allow (edge-firewall.md §1).
        for (n, _) in &mut changes {
            if let Some(m) = crate::neighbours::parse_mac(&n.device)
                && n.kind == AllowKind::Ip
            {
                drop_others_addresses(edge, n, &m, &edge.neighbours.snapshot());
            }
        }
        // By device too: in a catch-up, another device's allow can list the same key.
        let listed: std::collections::HashSet<(&str, FwKey)> = changes
            .iter()
            .flat_map(|(n, _)| allow_keys(n).into_iter().map(move |k| (n.device.as_str(), k)))
            .collect();
        let (granted, moved): (DeviceKeys, DeviceKeys) = granted
            .into_iter()
            .partition(|(d, k)| listed.contains(&(d.as_str(), k.unscoped())));
        revoke_each(edge, &moved);
        // Every change takes effect whether or not allows.json takes it, address expansions
        // included (their kernel entries exist already): the memory stays authoritative, so a
        // later revocation removes every address it lists, and the write is retried until it
        // lands (edge.md §12).
        let allows = Arc::clone(&edge.allows);
        let ids: Vec<String> = revoke.iter().map(|a| a.allow_id.clone()).collect();
        let ups = changes.clone();
        let r = tokio::task::spawn_blocking(move || {
            allows.commit_held(&ups, &ids, AllowAction::Revoked, "config")
        })
        .await;
        let failed = match r {
            Ok(Ok((_, true))) => None,
            Ok(Ok((_, false))) => {
                edge.allows.spawn_flush();
                None
            }
            Ok(Err(e)) => Some(crate::diag::cap_chain(&e)),
            Err(e) => Some(crate::diag::cap(e)),
        };
        if let Some(e) = failed {
            tracing::warn!("re-checking temporary allows: {e}");
            // Nothing recorded: the new addresses' entries go again.
            revoke_each(edge, &granted);
            return;
        }
        drop_moved_after_write(edge, changes.iter_mut().map(|(a, _)| a));
        for a in &revoke {
            if a.kind == AllowKind::Ip {
                edge.fw.revoke_allow(&a.device, &allow_keys(a));
            }
        }
        let now_retime = self.now();
        for (a, action) in &changes {
            if a.kind == AllowKind::Ip && action.is_some() {
                retime_to(edge, &a.device, &allow_keys(a), a.expires_at, now_retime);
            }
        }
    }

    /// Evaluates one allow during `recheck`; returns `false` when the scan must
    /// stop early (clock unsynced or active DNS policy removed).
    async fn recheck_single_allow(
        &self,
        edge: &Edge,
        scope: Scope<'_>,
        a: StoredAllow,
        acc: &mut RecheckAcc,
    ) -> bool {
        // Re-read clock sync, active policy, and wall clock per entry so earlier helper ack
        // waits never apply stale policy, stale max_duration, or stale expiry calculations.
        if !self.may_judge_or_mark_skipped(edge) {
            return false;
        }
        let active = edge.active();
        let Some(rt) = active.dns.clone() else {
            if scope != Scope::All {
                self.record_deferred_expansion(edge);
            }
            return false;
        };
        let now = self.now();
        let Some((key, mac)) = Self::device_key_and_mac(&a.device) else {
            acc.revoke.push(a);
            return true;
        };
        let src = a.source_addr.parse::<IpAddr>().ok();
        let snap = edge.neighbours.snapshot();
        let held = edge.assignment.held_in(&active);
        let judged = self.judge(edge, &active, &rt, &a, &key, mac, src, &snap);
        drop(active);
        let Some(l) = judged.lim else {
            // Judged without the clock, perhaps: then that is no reason to end it.
            if !self.may_judge_or_mark_skipped(edge) {
                return false;
            }
            if waits_for_its_device(edge, &judged, &snap, mac) {
                if judged.table.addrs.is_empty() {
                    self.defer_to_next_table(edge, &judged.table);
                }
                return true;
            }
            acc.revoke.push(a);
            return true;
        };
        // Only now, as the clock may have just stepped past its end and be set back: one that isn't
        // permitted goes above, since nothing may check it again.
        if a.over(now) {
            return true;
        }
        let mut n = a.clone();
        judged.close_late(edge, &mut n);
        let mut expanded = false;
        let max_end = ends_by(now, l.max_duration);
        let mut shortened = a.expires_at > max_end;
        if shortened {
            n.shorten(max_end, now);
        }
        let mut retained = None;
        if a.kind == AllowKind::Ip
            && scope != Scope::All
            && let Some(m) = mac
        {
            let cached = CachedPolicy {
                rt: &rt,
                table: &judged.table,
                snap: &snap,
                held,
                lim: l,
            };
            match self
                .expand_ip_allow(
                    edge,
                    &mut n,
                    &key,
                    m,
                    src,
                    &judged.current,
                    &cached,
                    &mut shortened,
                    &mut expanded,
                    &mut acc.granted,
                    &mut acc.any_timeout,
                )
                .await
            {
                SettlementAction::Continue(r) => retained = r,
                SettlementAction::Revoke => {
                    acc.revoke.push(a);
                    return true;
                }
                SettlementAction::Break => return false,
            }
        }
        Self::stage_change(acc, &a, n, retained, shortened, expanded);
        true
    }

    /// Stages the re-checked allow `n` (stored as `a`) for the commit, if it changed.
    fn stage_change(
        acc: &mut RecheckAcc,
        a: &StoredAllow,
        n: StoredAllow,
        retained: Option<RetainedExpansion>,
        shortened: bool,
        expanded: bool,
    ) {
        if let Some(r) = retained {
            acc.provisional.push(ProvisionalExpansion {
                allow_id: n.allow_id.clone(),
                device: n.device.clone(),
                original: a.clone(),
                added_addrs: r.added_addrs,
                added_keys: r.added_keys,
            });
        }
        if shortened {
            acc.changes.push((n, Some(AllowAction::Changed)));
        } else if expanded || n.addresses != a.addresses {
            acc.changes.push((n, None));
        }
    }

    /// Retries the IP allow expansions a connected helper's ack timeout deferred. Unlike a
    /// catch-up, it holds `ops` only to settle and record each allow, never while it awaits the
    /// helper's acks, so a slow helper doesn't hold up other changes (#225).
    async fn retry_timed_out_expansions(&self, edge: &Edge) {
        let ids: Vec<String> = edge
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| a.kind == AllowKind::Ip && crate::neighbours::parse_mac(&a.device).is_some())
            .map(|a| a.allow_id.clone())
            .collect();
        for id in &ids {
            if !self.retry_allow_expansion(edge, id).await {
                break;
            }
        }
        // No other retry follows: nothing timed out, or that was the last one allowed. This spell of
        // timeouts is over, and one that starts later has its own retries. Only here, so that no
        // retry of this spell starts the next, whatever else the helper answers meanwhile.
        let mut g = self.deferred_timeout_retry();
        if g.is_some_and(|r| !r.armed) {
            *g = None;
        }
    }

    /// One allow of [`Self::retry_timed_out_expansions`], as stored now: grants its new sources
    /// without `ops`, then, holding `ops`, settles them against the allow as stored by then (a
    /// change may have ended, shortened or expanded it meanwhile) and commits. `false` stops the
    /// pass.
    async fn retry_allow_expansion(&self, edge: &Edge, id: &str) -> bool {
        let Some(a) = edge
            .allows
            .snapshot()
            .allows
            .iter()
            .find(|x| x.allow_id == id)
            .cloned()
        else {
            return true;
        };
        let mac = match crate::neighbours::parse_mac(&a.device) {
            Some(m) if a.kind == AllowKind::Ip => m,
            _ => return true,
        };
        if !self.may_judge_or_mark_skipped(edge) {
            return false;
        }
        let active = edge.active();
        let Some(rt) = active.dns.clone() else {
            self.record_deferred_expansion(edge);
            return false;
        };
        let key = DeviceKey::Mac(mac);
        let src = a.source_addr.parse::<IpAddr>().ok();
        let snap = edge.neighbours.snapshot();
        let held = edge.assignment.held_in(&active);
        // An allow the policy no longer permits is left to the re-check that follows the change.
        let judged = self.judge(edge, &active, &rt, &a, &key, Some(mac), src, &snap);
        let Some(lim) = judged.lim else {
            return true;
        };
        let current = judged.current;
        drop(active);
        let ip = match expand_ip_allow_eligibility(&a.target, &edge.dns.interfaces) {
            ExpandEligibility::Allowed(ip) => ip,
            ExpandEligibility::DeferredUncertain(_) => {
                self.record_deferred_expansion(edge);
                return true;
            }
            ExpandEligibility::Disallowed => return true,
        };
        let cached = CachedPolicy {
            rt: &rt,
            table: &judged.table,
            snap: &snap,
            held,
            lim,
        };
        let Some(outcomes) = self
            .grant_new_sources(edge, &a, &key, mac, src, ip, &current, &cached)
            .await
        else {
            return true;
        };
        let _g = self.ops.lock().await;
        let stored = edge.allows.snapshot();
        let stored_a = stored.allows.iter().find(|x| x.allow_id == id).cloned();
        // What was tried and no allow of the device lists goes: all of it if the allow ended
        // meanwhile, else what wasn't granted. A request for the same destination that failed after
        // this one may have put this one's entry back.
        let ours = stored.allows.iter().filter(|x| x.device == a.device);
        let mut kept: std::collections::HashSet<FwKey> = ours.flat_map(allow_keys).collect();
        if stored_a.is_some() {
            let granted = Self::device_keys_of(&a.device, &outcomes.newly_granted);
            kept.extend(granted.iter().map(|(_, k)| k.unscoped()));
        }
        let mut tried = allow_keys(&StoredAllow {
            addresses: current.iter().map(ToString::to_string).collect(),
            ..a.clone()
        });
        tried.retain(|k| !kept.contains(k));
        edge.fw.revoke_allow(&a.device, &tried);
        let Some(stored_a) = stored_a else {
            return true;
        };
        let mut n = stored_a.clone();
        let mut acc = RecheckAcc::default();
        let (mut shortened, mut expanded) = (false, false);
        match self.settle_expanded_allow(
            edge,
            &mut n,
            &key,
            mac,
            src,
            outcomes,
            &mut shortened,
            &mut expanded,
            &mut acc.granted,
            &mut acc.any_timeout,
        ) {
            SettlementAction::Continue(retained) => {
                Self::stage_change(&mut acc, &stored_a, n, retained, shortened, expanded);
            }
            SettlementAction::Revoke => acc.revoke.push(stored_a),
            SettlementAction::Break => return false,
        }
        self.commit_recheck_changes(edge, acc.revoke, acc.changes, acc.granted, acc.provisional)
            .await;
        true
    }

    /// Closes the firewall entries of every IP allow the policy doesn't permit now, above all as no
    /// assignment grants, and keeps the allows. For a clock that isn't synchronised: an allow's
    /// own end can't be judged by it, but whether it is permitted can. The catch-up once the clock
    /// syncs opens again what is still permitted, and ends the rest.
    fn close_unpermitted(&self, edge: &Edge) {
        let active = edge.active();
        let snap = edge.neighbours.snapshot();
        let permitted = |a: &StoredAllow| {
            let Some(rt) = &active.dns else {
                // A trial whose config isn't loaded yet: the previous release permitted it.
                return edge.clock.synced();
            };
            let Some((key, mac)) = Self::device_key_and_mac(&a.device) else {
                return false;
            };
            let src = a.source_addr.parse().ok();
            let judged = self.judge(edge, &active, rt, a, &key, mac, src, &snap);
            let Some(l) = &judged.lim else {
                // Without the clock nothing stays open that isn't known to be permitted.
                return edge.clock.synced() && waits_for_its_device(edge, &judged, &snap, mac);
            };
            // The addresses that can't be judged yet close; the allow still lists them.
            judged.close_late(edge, &mut a.clone());
            // One that runs longer than is permitted now opens again once it is shortened.
            !edge.clock.synced() || a.expires_at <= ends_by(self.now(), l.max_duration)
        };
        let mut closed = 0_usize;
        for a in &edge.allows.snapshot().allows {
            if a.kind != AllowKind::Ip || permitted(a) {
                continue;
            }
            let mut keys = allow_keys(a);
            keys.retain(|k| edge.fw.holds_allow(&a.device, k));
            if !keys.is_empty() {
                edge.fw.revoke_allow(&a.device, &keys);
                closed += 1;
            }
        }
        if closed > 0 {
            tracing::warn!(
                "{closed} temporary IP allows aren't permitted now, but can't be judged for good yet (no \
                 synchronised clock, or an update on trial): closed until they are"
            );
        }
    }

    async fn recheck(&self, edge: &Edge, scope: Scope<'_>) {
        let only = match scope {
            Scope::Device(d) => Some(d),
            Scope::All | Scope::CatchUp => None,
        };
        // Take `ops` FIRST so clock sync and active policy are read once this re-check has its
        // turn rather than reused from before queuing behind an earlier change or helper ack wait.
        let _g = self.ops.lock().await;
        // README §2 Clocks: expiries are wall-clock times. Remembered, so the task that follows
        // the clock runs a full re-check once it syncs.
        // Meanwhile nothing stays open that isn't permitted.
        if !self.may_judge_or_mark_skipped(edge) {
            self.close_unpermitted(edge);
            return;
        }
        if edge.active().dns.is_none() {
            if scope != Scope::All {
                self.record_deferred_expansion(edge);
            }
            return;
        }
        if scope == Scope::CatchUp {
            // A full catch-up visits every active allow at the current helper epoch; clear any
            // earlier marker now so healthy completions don't leave a stale epoch behind while
            // any allow that still fails records its fresh epoch below.
            *self.deferred_helper_epoch() = None;
        }
        let mut allows = edge.allows.list();
        allows.retain(|a| only.is_none_or(|d| d == a.device));
        if scope != Scope::All {
            self.note_expansions(edge, &allows).await;
        }
        let mut acc = RecheckAcc::default();
        let mut completed_full_scan = true;
        for a in allows {
            if !self.recheck_single_allow(edge, scope, a, &mut acc).await {
                completed_full_scan = false;
                break;
            }
        }
        if !completed_full_scan && !self.may_judge(edge) {
            self.close_unpermitted(edge);
        }
        if scope == Scope::CatchUp && completed_full_scan && !acc.any_timeout {
            *self.deferred_timeout_retry() = None;
        }
        if acc.revoke.is_empty() && acc.changes.is_empty() {
            return;
        }
        self.commit_recheck_changes(edge, acc.revoke, acc.changes, acc.granted, acc.provisional)
            .await;
    }

    fn take_skipped_or_ready(&self, edge: &Edge) -> bool {
        let skipped = self.may_judge(edge) && self.skipped.swap(false, Ordering::SeqCst);
        let ready = self.take_ready_catch_up(edge);
        skipped || ready
    }

    async fn handle_recheck_neighbour_event(
        &self,
        edge: &Edge,
        rx: &mut tokio::sync::broadcast::Receiver<crate::neighbours::NeighbourEvent>,
        r: Result<crate::neighbours::NeighbourEvent, tokio::sync::broadcast::error::RecvError>,
    ) -> bool {
        use tokio::sync::broadcast::error::RecvError;

        match r {
            Ok(
                crate::neighbours::NeighbourEvent::Gained { mac, ip }
                | crate::neighbours::NeighbourEvent::LinkChanged { mac, ip },
            ) => {
                let text = crate::neighbours::format_mac(&mac);
                if edge.allows.snapshot().allows.iter().any(|a| a.device == text) {
                    self.recheck_device(edge, &text).await;
                }
                // A device known by its address alone loses its allows to the device there now.
                let addr = ip.to_canonical().to_string();
                if edge.allows.snapshot().allows.iter().any(|a| a.device == addr) {
                    self.recheck_device(edge, &addr).await;
                }
                false
            }
            Ok(_) => false,
            Err(RecvError::Lagged(n)) => {
                tracing::warn!("{n} neighbour events missed: re-checking every temporary allow");
                true
            }
            Err(RecvError::Closed) => {
                *rx = edge.neighbours.subscribe();
                false
            }
        }
    }

    async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
        if let Some(d) = deadline {
            tokio::time::sleep_until(d).await;
        }
    }

    fn handle_watch_ready<T>(
        &self,
        edge: &Edge,
        rx: &mut tokio::sync::watch::Receiver<T>,
        open: &mut bool,
        res: Result<(), tokio::sync::watch::error::RecvError>,
    ) -> bool {
        *open = res.is_ok();
        if *open {
            let _ = rx.borrow_and_update();
        }
        // Without a synchronised clock there is no catch-up, but what is open may not be permitted by
        // the new interfaces, or be known only now (what the last run left).
        *open && (!self.may_judge(edge) || self.take_ready_catch_up(edge))
    }

    /// Runs a requested startup replay of committed IP allows in turn with allow changes, only
    /// once clock, active policy, and a fresh complete interface inventory are all ready and any
    /// pending startup/clock-skipped policy catch-up has already reconciled restored allows.
    async fn replay_in_turn(&self, edge: &Edge) -> bool {
        let _g = self.ops.lock().await;
        if !edge.clock.synced()
            || edge.active().dns.is_none()
            || !edge.dns.interfaces.has_fresh_complete_local_table()
            || self.startup_catch_up.load(Ordering::SeqCst)
            || self.skipped.load(Ordering::SeqCst)
            || (edge.fw.needed() && edge.fw.has_expansion_catch_up())
        {
            return false;
        }
        if !edge.fw.replay() {
            return false;
        }
        #[cfg(test)]
        self.replays_completed.fetch_add(1, Ordering::SeqCst);
        true
    }

    /// The re-checks that follow events (edge.md §12): a device's allows when it gains an
    /// address; one bounded startup catch-up once policy, a synchronised clock, and a fresh
    /// complete interface inventory are all ready; serialized startup allow replay after policy
    /// and complete inventory are ready; a full catch-up when neighbour events were missed (the
    /// channel overflowed), when the clock syncs after a re-check was skipped, when a fresh
    /// complete interface inventory or policy activation recovers after deferral, and on real
    /// firewall helper readiness/recovery after temporary helper unavailability.
    pub async fn run_rechecks(self: Arc<Self>, edge: Arc<Edge>) -> anyhow::Result<()> {
        let mut rx = edge.neighbours.subscribe();
        let mut clock = edge.clock.subscribe();
        let mut inv = edge.dns.interfaces.subscribe_complete_inventory();
        let mut helper = edge.fw.subscribe_helper_ready();
        // A re-check skipped or deferred before this task subscribed, or the one bounded startup
        // catch-up when clock, policy, and a fresh complete interface inventory are already ready.
        // Before the clock syncs, what the last run left open is judged now, or once the helper tells.
        let mut catch_up = self.take_skipped_or_ready(&edge) || !self.may_judge(&edge);
        let mut replay_held = false;
        let mut clock_open = true;
        let mut inv_open = true;
        let mut helper_open = true;
        loop {
            if catch_up {
                self.recheck(&edge, Scope::CatchUp).await;
                #[cfg(test)]
                self.catchups_completed.fetch_add(1, Ordering::SeqCst);
            }
            if replay_held {
                replay_held = !self.replay_in_turn(&edge).await;
            }
            let timeout_deadline = self.next_timeout_retry_deadline(&edge);
            catch_up = tokio::select! {
                () = Self::sleep_until_opt(timeout_deadline), if timeout_deadline.is_some() => {
                    let due = self.take_due_timeout_retry(&edge);
                    let ready = self.take_ready_catch_up(&edge);
                    if due && !ready {
                        self.retry_timed_out_expansions(&edge).await;
                    }
                    ready
                }
                r = rx.recv() => self.handle_recheck_neighbour_event(&edge, &mut rx, r).await,
                r = clock.changed(), if clock_open => {
                    clock_open = r.is_ok();
                    clock_open && *clock.borrow_and_update() && self.take_skipped_or_ready(&edge)
                }
                r = inv.changed(), if inv_open => {
                    self.handle_watch_ready(&edge, &mut inv, &mut inv_open, r)
                }
                r = helper.changed(), if helper_open => {
                    self.handle_watch_ready(&edge, &mut helper, &mut helper_open, r)
                }
                _ = self.deferred_retry.notified() => self.take_skipped_or_ready(&edge),
                () = edge.fw.wait_replay(), if !replay_held => {
                    replay_held = true;
                    self.take_ready_catch_up(&edge)
                }
            };
        }
    }
}

/// The stored allow follows the device. Its firewall entries are tied to links.
/// Check those entries even if the address is still valid on a different link.
fn drop_others_addresses(
    edge: &Edge,
    n: &mut StoredAllow,
    m: &crate::neighbours::Mac,
    map: &crate::neighbours::NeighbourMap,
) {
    edge.fw.revoke_moved(&n.device, &allow_keys(n));
    let dst = n.target.parse::<IpAddr>().ok();
    n.addresses.retain(|x| {
        owned_by_or_unknown_in(edge, map, x, m)
            || owned_by_or_unknown(edge, x, m)
            || dst
                .and_then(|ip| allow_key(x.parse().ok()?, ip))
                .is_some_and(|k| edge.fw.holds_allow(&n.device, &k))
    });
}

/// Keys, each with the device (its allow's `device`) it was granted to.
type DeviceKeys = Vec<(String, FwKey)>;

/// Ends the IP allow on each key for the device it was granted to.
fn revoke_each(edge: &Edge, keys: &[(String, FwKey)]) {
    let mut by_device: HashMap<&str, Vec<FwKey>> = HashMap::new();
    for (device, k) in keys {
        by_device.entry(device.as_str()).or_default().push(*k);
    }
    for (device, keys) in by_device {
        edge.fw.revoke_allow(device, &keys);
    }
}

/// Whether the address `x` (text) belongs to the device `m`, or to no device known: an IP allow
/// keeps listing it (an address that aged out of the neighbour table with no move seen stays
/// listed, as does one whose records disagree: a dispute is no proof of a move). One another
/// device holds, in the table or as the owner the firewall last saw for it once it aged out, is
/// that device's, unless the table also has it as `m`'s on a link of its own: on overlapping
/// networks each link's device keeps the address there (#729).
fn owned_by_or_unknown(edge: &Edge, x: &str, m: &crate::neighbours::Mac) -> bool {
    owned_by_or_unknown_in(edge, &edge.neighbours.snapshot(), x, m)
}

/// [`owned_by_or_unknown`] against a snapshot of the neighbour table.
fn owned_by_or_unknown_in(
    edge: &Edge,
    map: &crate::neighbours::NeighbourMap,
    x: &str,
    m: &crate::neighbours::Mac,
) -> bool {
    x.parse::<IpAddr>().ok().is_none_or(|ip| {
        map.links_of(&ip).iter().any(|(_, on)| on == m)
            || edge
                .fw
                .owner_mac_in(map, &ip)
                .is_none_or(|o| o == *m || crate::firewall::is_disputed(&o))
    })
}

/// Takes an address that moved to another device after the ownership filter ran, but before the
/// write landed, off the IP allows just written (`allows`, updated to match): the firewall's move
/// handling may have looked for allows listing it before the write, and the write put back the
/// copy that still listed it. A move after this check finds the written allows itself
/// (edge-firewall.md §1). The address's keys lose the allow, as in the filter.
fn drop_moved_after_write<'a>(edge: &Edge, allows: impl IntoIterator<Item = &'a mut StoredAllow>) {
    for a in allows {
        let Some(m) = crate::neighbours::parse_mac(&a.device) else {
            continue;
        };
        if a.kind != AllowKind::Ip {
            continue;
        }
        edge.fw.revoke_moved(&a.device, &allow_keys(a));
        let (kept, moved): (Vec<String>, Vec<String>) = a
            .addresses
            .iter()
            .cloned()
            .partition(|x| owned_by_or_unknown(edge, x, &m));
        if moved.is_empty() {
            continue;
        }
        for x in &moved {
            edge.allows.remove_address_held(std::slice::from_ref(&*a), x);
        }
        let gone = StoredAllow {
            addresses: moved,
            ..a.clone()
        };
        edge.fw.revoke_allow(&a.device, &allow_keys(&gone));
        a.addresses = kept;
    }
}

/// Puts back the IP allows a failed request granted using the exact pre-grant monotonic shadow
/// snapshots captured when each grant was issued: newly added entries are deleted, previously
/// held entries return to their exact monotonic expiries (immune to wall-clock jumps), and
/// superseding revokes, newer grants, confirmed ownership moves, and live DNS permissions are
/// preserved (edge-firewall.md §1).
fn undo_grants(edge: &Edge, granted: &[BatchGrant]) {
    for g in granted.iter().rev() {
        edge.fw.undo_granted_allow(&g.undo);
    }
}

/// True when an existing IP allow targeting `ip` may be retimed to `new_expires`: shortening
/// (`new_expires < old_expires`) is always preserved even under local-address uncertainty, whereas
/// extending or re-granting (`new_expires >= old_expires`) fails closed unless `ip` is still
/// verified non-local via [`allowable_ip`].
fn retime_ip_allowed(
    old_expires: Timestamp,
    new_expires: Timestamp,
    ip: IpAddr,
    interfaces: &Interfaces,
) -> bool {
    new_expires < old_expires || allowable_ip(ip, interfaces)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpandEligibility {
    Allowed(IpAddr),
    DeferredUncertain(IpAddr),
    Disallowed,
}

pub(crate) fn expand_ip_allow_eligibility(target: &str, interfaces: &Interfaces) -> ExpandEligibility {
    let Ok(ip) = target.parse::<IpAddr>() else {
        return ExpandEligibility::Disallowed;
    };
    let ip = ip.to_canonical();
    if !unicast(ip) {
        return ExpandEligibility::Disallowed;
    }
    match interfaces.local_membership(ip) {
        LocalMembership::NotLocal => ExpandEligibility::Allowed(ip),
        LocalMembership::Uncertain => ExpandEligibility::DeferredUncertain(ip),
        LocalMembership::Local => ExpandEligibility::Disallowed,
    }
}

/// Returns the canonical target IP when an existing IP allow may be expanded to additional source
/// addresses of the device during a re-check, failing closed when local membership is uncertain or
/// known local.
#[cfg(test)]
fn may_expand_ip_allow(target: &str, interfaces: &Interfaces) -> Option<IpAddr> {
    match expand_ip_allow_eligibility(target, interfaces) {
        ExpandEligibility::Allowed(ip) => Some(ip),
        ExpandEligibility::DeferredUncertain(_) | ExpandEligibility::Disallowed => None,
    }
}

/// True for an IP an allow may name (edge.md §12): unicast, and known not to be the edge itself.
/// Fails closed if the local address table exceeded its cap so non-membership is uncertain. The
/// `PATCH` check and the extension's PTR probe share it, so the probe never reports a firewall
/// block the API would refuse to lift.
pub fn allowable_ip(ip: IpAddr, interfaces: &Interfaces) -> bool {
    let ip = ip.to_canonical();
    unicast(ip) && interfaces.local_membership(ip) == LocalMembership::NotLocal
}

/// True for a unicast destination IP that is not known to be one of the edge's own addresses.
/// Used by firewall answer confirmation so an oversized local-address dump never skips confirming
/// external DNS answers.
pub(crate) fn firewall_target_ip(ip: IpAddr, interfaces: &Interfaces) -> bool {
    let ip = ip.to_canonical();
    unicast(ip) && interfaces.local_membership(ip) != LocalMembership::Local
}

/// True for a unicast address (not unspecified, loopback, multicast or broadcast).
fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_unspecified() || v.is_loopback() || v.is_multicast() || v.is_broadcast()),
        IpAddr::V6(v) => !(v.is_unspecified() || v.is_loopback() || v.is_multicast()),
    }
}

fn over_budget() -> Refusal {
    Refusal::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "busy",
        "too many request bodies in flight",
        None,
    )
}

/// Reads a body (at most [`MAX_BODY`], within [`BODY_TIMEOUT`]), charging it to `charge` (its
/// source's and the total body budget, as DoH bodies are: the declared size at once, else as it
/// arrives). Returns the body and the charge, which the caller holds until the change is done.
async fn read_body(
    req: Request<Incoming>,
    mut charge: crate::dns::listeners::share::BodyCharge,
) -> Result<(Vec<u8>, crate::dns::listeners::share::BodyCharge), Refusal> {
    let too_large = || Refusal::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "body too large", None);
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_BODY as u64) {
        return Err(too_large());
    }
    if let Some(n) = declared
        && !charge.add(usize::try_from(n).unwrap_or(usize::MAX))
    {
        return Err(over_budget());
    }
    let mut body = req.into_body();
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + BODY_TIMEOUT;
    loop {
        let f = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => {
                return Err(Refusal::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "timeout",
                    "body too slow",
                    None,
                ));
            }
            Ok(None) => break,
            Ok(Some(Err(_))) => {
                return Err(Refusal::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "body unreadable",
                    None,
                ));
            }
            Ok(Some(Ok(f))) => f,
        };
        let Ok(d) = f.into_data() else { continue };
        let len = out.len().saturating_add(d.len());
        if len > MAX_BODY || declared.is_some_and(|n| len as u64 > n) {
            return Err(too_large());
        }
        if declared.is_none() && !charge.add(d.len()) {
            return Err(over_budget());
        }
        out.extend_from_slice(&d);
    }
    Ok((out, charge))
}

/// Parses a `PUT`/`PATCH` body: a JSON array of entries (fuzzed: the extension is untrusted).
pub fn parse_entries(body: &[u8]) -> Result<Vec<AllowEntry>, Refusal> {
    if body.len() > MAX_BODY {
        return Err(Refusal::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "body too large",
            None,
        ));
    }
    let v: Vec<AllowEntry> = serde_json::from_slice(body).map_err(|e| {
        Refusal::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            crate::convergence::json_error(&e),
            None,
        )
    })?;
    if v.len() > MAX_ENTRIES {
        return Err(Refusal::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "too many entries",
            None,
        ));
    }
    for (i, e) in v.iter().enumerate() {
        let named = [e.block_id.is_some(), e.ip.is_some(), e.allow_id.is_some()]
            .iter()
            .filter(|x| **x)
            .count();
        let ok_len = e.block_id.as_ref().is_none_or(|s| s.len() <= 64)
            && e.ip.as_ref().is_none_or(|s| s.len() <= 64)
            && e.allow_id.as_ref().is_none_or(|s| s.len() <= 64);
        if named != 1 || !ok_len {
            return Err(Refusal::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "an entry names exactly one of block_id, ip and allow_id",
                Some(i),
            ));
        }
    }
    Ok(v)
}

/// The data path's recent-blocks hook (edge.md §12).
pub struct RingHook {
    pub bypass: Arc<Bypass>,
    pub fw: Arc<FwClient>,
    /// The device's other addresses, for a PTR probe from a dual-stack device.
    pub neighbours: Arc<Neighbours>,
    /// The edge's own addresses: no IP allow names them, so no PTR probe reports them.
    pub interfaces: Arc<Interfaces>,
    pub allows: Arc<AllowsStore>,
    pub clock: Arc<Clock>,
    /// The data path's temporary-allow index: a probe reuses it rather than rebuilding it.
    pub allow_index: Arc<crate::dns::AllowIndexCache>,
}

impl RingHook {
    fn allowed(&self, device: &DeviceKey, profile: &str, name: NameRef<'_>) -> bool {
        use crate::dns::filter::TempAllows as _;
        let idx = self.allow_index.get(&self.allows, &self.clock);
        idx.find(device, profile, name).is_some()
    }
}

impl RecentBlocks for RingHook {
    fn extension_probe(
        &self,
        device: &DeviceKey,
        client: IpAddr,
        query: &Query,
        _msg: &[u8],
        profile: &str,
    ) -> Option<Vec<u8>> {
        let to = query.reply_to(Transport::of_proto(Proto::Doh), u16::MAX);
        let qn = query.qname();
        let mut buf = vec![0u8; 4096];
        let hit = self
            .bypass
            .ring
            .find_name(device, profile, qn.wire())
            .filter(|e| e.at.elapsed() < Duration::from_secs(e.hold_s()))
            .filter(|_| !self.allowed(device, profile, qn.as_name()));
        let r = if let Some(e) = hit {
            // A hit answers as that block did: EDE 15 with its EXTRA-TEXT.
            match &e.source {
                Source::Bundle { bundle, head } => {
                    let short = picket_api::ids::short_id(head);
                    let ede = EdeOption::blocked_by_bundle(bundle, short, e.block_id());
                    reply::write_block(&mut buf, &to, &e.response, ede)
                }
                Source::Lookup { provider, verdict } => {
                    let ede = EdeOption::blocked_by_lookup(provider, verdict, e.block_id());
                    reply::write_block(&mut buf, &to, &e.response, ede)
                }
            }
        } else if query.qtype == rtype::PTR
            && let Some(ip) = reverse_ip(&qn.labels().collect::<Vec<_>>())
            && allowable_ip(ip, &self.interfaces)
            && {
                let addrs = device_addrs(&self.neighbours, device, client);
                addrs.contains(&client.to_canonical())
                    && self.fw.ip_blocked_for(
                        &addrs,
                        ip,
                        match device {
                            DeviceKey::Mac(m) => Some(*m),
                            _ => None,
                        },
                    )
            }
        {
            // Only an IP a `PATCH` would accept (edge.md §12): the extension then never shows a
            // firewall block page for a loopback, multicast or edge address it can't lift.
            reply::write_rcode(&mut buf, &to, rcode::NXDOMAIN, &[EdeOption::firewall()])
        } else {
            // A miss: NOERROR with no records and no EDE; nothing else happens.
            reply::write_rcode(&mut buf, &to, rcode::NOERROR, &[])
        };
        let r = r.ok()?;
        buf.truncate(r.len);
        Some(buf)
    }

    fn record_block(&self, device: &DeviceKey, note: &BlockNote<'_>) {
        self.bypass.ring.record(device, note);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Instant;

    /// Golden (F11: the bypass API's `expires_at` in Unix seconds; plan §5 step 1, unchanged
    /// after the move to jiff).
    #[test]
    fn golden_unix_seconds() {
        use picket_api::time::golden::{ROWS, ts_from_nanos};
        for r in ROWS {
            assert_eq!(unix(ts_from_nanos(r.nanos)), r.unix_s, "{}", r.name);
        }
    }

    #[test]
    fn reverse_names() {
        let l = |s: &str| s.split('.').map(|x| x.as_bytes().to_vec()).collect::<Vec<_>>();
        let r = |s: &str| {
            let v = l(s);
            reverse_ip(&v.iter().map(Vec::as_slice).collect::<Vec<_>>())
        };
        assert_eq!(
            r("100.100.100.100.in-addr.arpa"),
            Some("100.100.100.100".parse().unwrap())
        );
        assert_eq!(r("4.3.2.1.IN-ADDR.ARPA"), Some("1.2.3.4".parse().unwrap()));
        assert_eq!(r("256.3.2.1.in-addr.arpa"), None);
        assert_eq!(r("03.3.2.1.in-addr.arpa"), None);
        assert_eq!(r("3.2.1.in-addr.arpa"), None);
        let nibbles: Vec<String> = format!(
            "{:032x}",
            u128::from("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap())
        )
        .chars()
        .rev()
        .map(|c| c.to_string())
        .collect();
        let v6 = format!("{}.ip6.arpa", nibbles.join("."));
        assert_eq!(r(&v6), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(r("x.0.ip6.arpa"), None);
    }

    #[test]
    fn the_change_queue_is_bounded_in_total_and_per_device() {
        let b = Bypass::new();
        let mine: Vec<Waiting> = (0..MAX_WAITING_PER_DEVICE)
            .map(|_| b.queue("aa:bb:cc:dd:ee:01").unwrap())
            .collect();
        assert!(b.queue("aa:bb:cc:dd:ee:01").is_none(), "per device");
        let mut others = Vec::new();
        for i in 0..2 * MAX_WAITING {
            match b.queue(&format!("10.0.0.{i}")) {
                Some(w) => others.push(w),
                None => break,
            }
        }
        assert_eq!(mine.len() + others.len(), MAX_WAITING, "in total");
        drop(mine);
        assert!(b.queue("aa:bb:cc:dd:ee:01").is_some(), "places come back");
    }

    #[test]
    fn entries_parse_strictly() {
        assert!(parse_entries(br#"[{"block_id":"abcdefgh","expires_at":1}]"#).is_ok());
        assert!(parse_entries(br#"[{"ip":"1.2.3.4","block_id":"x","expires_at":1}]"#).is_err());
        assert!(parse_entries(br#"[{"expires_at":1}]"#).is_err());
        assert!(parse_entries(b"{").is_err());
        let many = format!(
            "[{}]",
            vec![r#"{"ip":"1.2.3.4","expires_at":1}"#; MAX_ENTRIES + 1].join(",")
        );
        assert!(parse_entries(many.as_bytes()).is_err());
    }

    #[test]
    fn retry_after_waits_out_the_hold() {
        let now = Timestamp::now();
        let mut a = crate::allows::tests::allow("a", AllowKind::Dns, 3600);
        a.block_time = Some(now - jiff::SignedDuration::from_secs(10));
        a.block_ttl = Some(10);
        assert_eq!(retry_after(&a, now), 55, "hold = max(65, ttl + 5)");
        a.block_ttl = Some(300);
        assert_eq!(retry_after(&a, now), 295);
        a.block_time = Some(now - jiff::SignedDuration::from_secs(400));
        assert_eq!(retry_after(&a, now), 0);
        // A block TTL about as long as the allow: the reload comes 5 s before the allow ends.
        a.block_time = Some(now - jiff::SignedDuration::from_secs(1));
        a.block_ttl = Some(898);
        a.expires_at = now + jiff::SignedDuration::from_secs(900);
        assert_eq!(retry_after(&a, now), 895, "bounded by expires_at − 5 s");
        a.expires_at = now + jiff::SignedDuration::from_secs(3);
        assert_eq!(retry_after(&a, now), 0, "too late to wait: reload now");
        let ip = crate::allows::tests::allow("b", AllowKind::Ip, 3600);
        assert_eq!(retry_after(&ip, now), 0);
    }

    /// #50: a DNS allow may end no earlier than its block's hold plus the reload margin; an
    /// older block's remaining hold may already fit a short allow, and one whose hold ended
    /// constrains nothing.
    #[test]
    fn earliest_end_is_the_rest_of_the_hold_plus_the_reload_margin() {
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let ago = |s: i64| Some(now - SignedDuration::from_secs(s));
        let at = |s: i64| Some(now + SignedDuration::from_secs(s));
        // A fresh 600 s block: 605 s hold + 5 s, past a 5 min maximum.
        assert_eq!(earliest_end(ago(0), Some(600), now), at(610));
        assert!(earliest_end(ago(0), Some(600), now) > at(300));
        // The same block 400 s later: 210 s left, so a 5 min allow fits.
        assert_eq!(earliest_end(ago(400), Some(600), now), at(210));
        // Short TTLs hold 65 s.
        assert_eq!(earliest_end(ago(10), Some(10), now), at(60));
        // Hold over: no constraint. No recorded block: none either.
        assert_eq!(earliest_end(ago(605), Some(600), now), None);
        assert_eq!(earliest_end(None, Some(600), now), None);
        assert_eq!(earliest_end(ago(0), None, now), None);
        // The longest TTL the edge serves fits the extension's shortest choice (15 min).
        let ttl = crate::dns::runtime::bounds::BLOCK_TTL_S;
        assert_eq!(earliest_end(ago(0), Some(ttl), now), at(900));
        assert_eq!(
            picket_api::edge_config::min_allow_for_block_s(ttl),
            900,
            "core's profile check agrees"
        );
        assert_eq!(picket_api::edge_config::min_allow_for_block_s(10), 70);
        assert_eq!(
            picket_api::edge_config::min_allow_for_block_s(86_400),
            900,
            "capped"
        );
    }

    /// `expires_at` is whole seconds: the advertised minimum, asked later in the block's own
    /// second, fits, and a refusal's advice is a whole number of seconds that a caller adding it
    /// to the current Unix second can use.
    #[test]
    fn whole_second_expiries_meet_the_minimum_and_the_advice() {
        let block = Timestamp::from_second(1_000).unwrap() + SignedDuration::from_millis(250);
        let now = Timestamp::from_second(1_000).unwrap() + SignedDuration::from_millis(500);
        let ttl = crate::dns::runtime::bounds::BLOCK_TTL_S;
        let min = i64::try_from(picket_api::edge_config::min_allow_for_block_s(ttl)).unwrap();
        let asked = Timestamp::from_second(now.as_second() + min).unwrap();
        let earliest = earliest_end(Some(block), Some(ttl), now).unwrap();
        assert!(asked >= earliest, "{asked} < {earliest}");
        let block = Timestamp::from_second(100).unwrap() + SignedDuration::from_millis(500);
        let now = Timestamp::from_second(100).unwrap() + SignedDuration::from_millis(600);
        let earliest = earliest_end(Some(block), Some(600), now).unwrap();
        assert_eq!(earliest.subsec_nanosecond(), 0);
        let r = too_short(earliest, now + SignedDuration::from_secs(3600), 600, now, 0);
        let need: i64 = r.message.rsplit(' ').nth(1).unwrap().parse().unwrap();
        assert!(
            Timestamp::from_second(now.as_second() + need).unwrap() >= earliest,
            "{}",
            r.message
        );
    }

    #[test]
    fn a_too_short_refusal_says_what_is_short() {
        let now = Timestamp::now();
        let at = |s: i64| now + SignedDuration::from_secs(s);
        let r = too_short(at(610), at(300), 600, now, 0);
        assert_eq!(
            (r.status, r.code, r.index),
            (StatusCode::FORBIDDEN, "too_short", Some(0))
        );
        assert!(r.message.contains("605 s more"), "{}", r.message);
        assert!(r.message.contains("(300 s)"), "{}", r.message);
        assert!(r.message.contains("ask again in 310 s"), "{}", r.message);
        let r = too_short(at(610), at(3600), 600, now, 1);
        assert!(r.message.ends_with("ask for at least 610 s"), "{}", r.message);
    }

    /// The edge's longest block TTL fits a 15 min allow made right after the block: the hold
    /// ends before the reload deadline, so the reload finds the cached block answer expired.
    #[test]
    fn longest_block_ttl_fits_a_15_min_allow() {
        let ttl = crate::dns::runtime::bounds::BLOCK_TTL_S;
        let hold = i64::try_from(ring::hold_s(ttl)).unwrap();
        assert!(hold + RETRY_BEFORE_EXPIRY_S <= 15 * 60, "hold {hold}");
        let now = Timestamp::now();
        let mut a = crate::allows::tests::allow("a", AllowKind::Dns, 900);
        a.block_time = Some(now);
        a.block_ttl = Some(ttl);
        a.expires_at = now + SignedDuration::from_secs(900);
        assert_eq!(
            retry_after(&a, now),
            ring::hold_s(ttl),
            "not cut short by expires_at"
        );
    }

    /// An allow's end and a block's hold stop at the end of the timestamp range
    /// (9999-12-30T22:00:00.999999999Z), where `+` would panic.
    #[test]
    fn times_saturate_at_the_range_end() {
        let near_end = Timestamp::MAX - SignedDuration::from_secs(10);
        assert_eq!(ends_by(near_end, 3600), Timestamp::MAX);
        let now = Timestamp::now();
        assert_eq!(ends_by(now, 60), now + SignedDuration::from_secs(60));
        let mut a = crate::allows::tests::allow("a", AllowKind::Dns, 3600);
        a.block_time = Some(near_end);
        a.block_ttl = Some(300);
        a.expires_at = Timestamp::MAX;
        // The hold saturates at the range end; the allow's end, 5 s earlier, bounds it.
        assert_eq!(retry_after(&a, near_end), 5);
    }

    #[test]
    fn uncertain_local_table_blocks_ip_allow_extension_and_expansion_but_preserves_shortening() {
        use crate::dns::interfaces::Table;

        let own4: IpAddr = "192.168.1.1".parse().unwrap();
        let ext4: IpAddr = "93.184.216.34".parse().unwrap();
        let ext6: IpAddr = "2001:db8::42".parse().unwrap();
        let mapped_ext4: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
        let now = Timestamp::now();
        let old_end = now + SignedDuration::from_secs(600);
        let shorter = now + SignedDuration::from_secs(300);
        let longer = now + SignedDuration::from_secs(1200);

        let table = || {
            let mut t = Table::default();
            t.names.insert(2, Arc::from("br0"));
            t.addrs.insert(own4, 2);
            t
        };

        let ifs = Interfaces::with_manual_clock();
        // Healthy complete table: verified non-local IP allows extension and source expansion.
        ifs.set_with_local_uncertainty(table(), false);
        assert!(retime_ip_allowed(old_end, shorter, ext4, &ifs));
        assert!(retime_ip_allowed(old_end, old_end, ext4, &ifs));
        assert!(retime_ip_allowed(old_end, longer, ext4, &ifs));
        assert_eq!(may_expand_ip_allow("93.184.216.34", &ifs), Some(ext4));
        assert_eq!(may_expand_ip_allow("::ffff:93.184.216.34", &ifs), Some(ext4));
        assert_eq!(may_expand_ip_allow("2001:db8::42", &ifs), Some(ext6));
        // Known local address: shortening preserved, extension and expansion refused.
        assert!(retime_ip_allowed(old_end, shorter, own4, &ifs));
        assert!(!retime_ip_allowed(old_end, old_end, own4, &ifs));
        assert!(!retime_ip_allowed(old_end, longer, own4, &ifs));
        assert_eq!(may_expand_ip_allow("192.168.1.1", &ifs), None);

        // Local-address overflow (`LocalMembership::Uncertain`): shortening preserved,
        // duration extensions, equal-expiry re-grants, and source expansions fail closed.
        ifs.set_with_local_uncertainty(table(), true);
        for ip in [ext4, ext6, mapped_ext4, own4] {
            assert!(
                retime_ip_allowed(old_end, shorter, ip, &ifs),
                "shortening must stay allowed under uncertainty for {ip}"
            );
            assert!(
                !retime_ip_allowed(old_end, old_end, ip, &ifs),
                "equal-expiry re-grant must fail closed under uncertainty for {ip}"
            );
            assert!(
                !retime_ip_allowed(old_end, longer, ip, &ifs),
                "duration extension must fail closed under uncertainty for {ip}"
            );
        }
        assert_eq!(may_expand_ip_allow("93.184.216.34", &ifs), None);
        assert_eq!(may_expand_ip_allow("::ffff:93.184.216.34", &ifs), None);
        assert_eq!(may_expand_ip_allow("2001:db8::42", &ifs), None);
        assert_eq!(may_expand_ip_allow("not-an-ip", &ifs), None);
    }

    /// Helper for invoking `Bypass::change` from offline unit tests in one place.
    async fn apply_change(
        bypass: &Bypass,
        edge: &Arc<Edge>,
        rt: &DnsRuntime,
        key: &DeviceKey,
        src: IpAddr,
        entries: Vec<AllowEntry>,
        put: bool,
    ) -> Result<Vec<AllowView>, Refusal> {
        bypass
            .change(edge, rt, key, (src, None), entries, put, "extension")
            .await
    }

    fn test_bypass_cfg(bypass_enabled: bool, enforce_br0: bool) -> picket_api::edge_config::EdgeConfig {
        use std::collections::BTreeMap;

        use picket_api::duration::DurationStr;
        use picket_api::edge_config::{EdgeConfig, FwMode, Profile, TemporaryAllows};
        use picket_api::unifi_nat::AppliedNetwork;

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "lan".into(),
            Profile {
                temporary_allows: TemporaryAllows {
                    self_service: bypass_enabled,
                    max_duration: DurationStr::hours(1),
                    ips: bypass_enabled,
                },
                ..Default::default()
            },
        );
        EdgeConfig {
            profiles,
            unifi: picket_api::edge_config::UnifiConfig {
                controller: Some(picket_api::unifi::ControllerConfig {
                    generation: crate::testkit::GENERATION.into(),
                    ..Default::default()
                }),
                networks: if enforce_br0 {
                    vec![AppliedNetwork {
                        network: crate::testkit::NETWORK.into(),
                        destination: FwMode::Enforce,
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
            },
            ..Default::default()
        }
    }

    fn build_offline_test_edge(
        cfg: &picket_api::edge_config::EdgeConfig,
    ) -> (tempfile::TempDir, Arc<Edge>, Arc<Bypass>, Arc<DnsRuntime>) {
        build_offline_test_edge_with_fw_tuning(cfg, Default::default())
    }

    pub(crate) fn build_offline_test_edge_with_fw_tuning(
        cfg: &picket_api::edge_config::EdgeConfig,
        fw_tuning: crate::firewall::FwTuning,
    ) -> (tempfile::TempDir, Arc<Edge>, Arc<Bypass>, Arc<DnsRuntime>) {
        use crate::allows::AllowsStore;
        use crate::clock::Clock;
        use crate::conditions::Conditions;
        use crate::convergence::{ConfigActivator, DefaultRequests};
        use crate::edge::{ConvergenceStatus, SessionStatus};
        use crate::hooks::Hooks;
        use crate::local_config::LocalConfig;
        use crate::logs::shipper::LogControl;
        use crate::logs::{DropCounters, LogProducer};
        use crate::metrics::Metrics;
        use crate::neighbours::Neighbours;
        use crate::paths::DataLayout;
        use crate::state::StateStore;
        use crate::storage::Storage;
        use crate::supervisor::Supervisor;
        use crate::systemd::Watchdog;

        let dir = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(dir.path());
        let state = Arc::new(StateStore::load_or_reset(&layout.state_json()).unwrap());
        let identity = crate::identity::load_or_create(&layout).unwrap();
        let (logs, _logs_rx) = LogProducer::new("test-boot".into(), Arc::new(DropCounters::default()));
        let metrics = Metrics::new();
        let conditions = Conditions::new(logs.clone());
        let secrets = crate::secrets::EdgeSecrets::new(
            crate::identity::load_or_create_secrets_keys(&layout).unwrap(),
            false,
            Arc::clone(&conditions),
        );
        let clock = Clock::fixed(true);
        let storage = Storage::new(
            layout.clone(),
            None,
            Default::default(),
            Arc::clone(&conditions),
            Arc::clone(&clock),
        );
        let allows = AllowsStore::load(&layout.allows_json(), logs.clone());
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (supervisor, _fatal_rx) = Supervisor::new(
            logs.clone(),
            Arc::clone(&metrics),
            shutdown_rx,
            Default::default(),
        );
        let dns = crate::dns::Dns::new(
            Arc::clone(&metrics),
            Arc::clone(&conditions),
            logs.clone(),
            Default::default(),
            Default::default(),
            crate::dns::interfaces::Interfaces::new(),
        );
        let neighbours = Neighbours::new();
        let fw = crate::firewall::FwClient::new(
            fw_tuning,
            Arc::clone(&neighbours),
            Arc::clone(&dns.interfaces),
            Arc::clone(&conditions),
            logs.clone(),
            Arc::clone(&clock),
            Arc::clone(&allows),
        );
        let bundles = crate::bundles::BundleManager::new(Arc::clone(&metrics), Default::default());
        let bypass = Bypass::new();
        let hooks = Hooks::new(Box::new(ConfigActivator), Box::new(DefaultRequests));
        let rt = Arc::new(DnsRuntime::build(Arc::new(cfg.clone())).unwrap());
        let edge = Arc::new(Edge {
            closed: false,
            boot: "test-boot".into(),
            started: Instant::now(),
            config_path: dir.path().join("edge.json"),
            firmware: None,
            local: LocalConfig::default(),
            layout,
            runtime_dir: dir.path().to_path_buf(),
            identity,
            state,
            logs,
            log_control: Arc::new(LogControl::default()),
            metrics,
            conditions,
            external_health: crate::external_health::ExternalHealthStore::new(),
            ap_guard: crate::ap_guard::ApGuard::new(),
            clock,
            storage,
            allows,
            neighbours,
            core: arc_swap::ArcSwapOption::empty(),
            bundles,
            fw,
            bypass: Arc::clone(&bypass),
            controller: crate::controller::Controller::new(),
            assignment: Default::default(),
            origins: Default::default(),
            admin: crate::admin::AdminRegistry::new(),
            hooks,
            dns,
            watchdog: Watchdog::new(),
            supervisor,
            active: arc_swap::ArcSwap::from_pointee(active(Arc::clone(&rt))),
            publication_seq: std::sync::atomic::AtomicU64::new(1),
            session: arc_swap::ArcSwap::from_pointee(SessionStatus::new(
                crate::edge::CoreState::NotSetUp,
                None,
            )),
            convergence: arc_swap::ArcSwap::from_pointee(ConvergenceStatus::default()),
            fetch_now: Arc::new(tokio::sync::Notify::new()),
            heartbeat_now: Arc::new(tokio::sync::Notify::new()),
            reported_networks: Default::default(),
            guard: Arc::new(arc_swap::ArcSwapOption::empty()),
            secrets,
            update_result: None,
            stopping: Arc::new(AtomicBool::new(false)),
        });
        // br0's network, its clients under profile `lan`.
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        crate::testkit::hold(&edge, a, CONFIG);
        (dir, edge, bypass, rt)
    }

    /// The config the offline edge's assignment is paired with.
    const CONFIG: &str = "config";

    /// An active state serving `rt`.
    pub(crate) fn active(rt: Arc<DnsRuntime>) -> crate::edge::ActiveState {
        crate::edge::ActiveState {
            config: Some(Arc::new(crate::desired::Desired::from_policy(
                (*rt.config).clone(),
            ))),
            dns: Some(rt),
            config_version: Some(CONFIG.into()),
            ..Default::default()
        }
    }

    /// Neighbour entries on br0.
    pub(crate) fn on_br0<const N: usize>(
        entries: &[(IpAddr, crate::neighbours::Mac); N],
    ) -> [(IpAddr, crate::neighbours::Mac, u32); N] {
        entries.map(|(ip, mac)| (ip, mac, 2))
    }

    fn br0_table() -> crate::dns::interfaces::Table {
        let mut tbl = crate::dns::interfaces::Table::default();
        let own4: IpAddr = "192.168.1.1".parse().unwrap();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert(own4, 2);
        tbl.nets.push((ipnet::IpNet::new(own4, 24).unwrap().trunc(), 2));
        tbl
    }

    fn br0_ingress(edge: &Edge, cfg: &picket_api::edge_config::EdgeConfig) -> crate::network_dns::Ingress {
        let held = edge.assignment.held();
        crate::network_dns::ingress(cfg, held.as_ref().map(|h| h.assignment.as_ref()), &br0_table())
    }

    /// A change whose source address moved to another device while it waited for its turn is
    /// refused, rather than made for the device it came from with the new owner's address
    /// (#134 item 85).
    #[tokio::test]
    async fn a_change_from_an_address_that_moved_meanwhile_is_refused() {
        let cfg = test_bypass_cfg(true, false);
        let (_dir, edge, bypass, rt) = build_offline_test_edge(&cfg);
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        // The request came from mac1; by its turn the address is mac2's.
        edge.neighbours.replace_on(&on_br0(&[(src, mac2)]));
        let end = Timestamp::now().as_second() + 600;
        let entry = AllowEntry {
            allow_id: None,
            block_id: None,
            ip: Some("93.184.216.34".into()),
            subdomains: None,
            expires_at: end,
        };
        for put in [false, true] {
            let err = apply_change(
                &bypass,
                &edge,
                &rt,
                &DeviceKey::Mac(mac1),
                src,
                vec![entry.clone()],
                put,
            )
            .await
            .unwrap_err();
            assert_eq!(
                (err.status, err.code),
                (StatusCode::FORBIDDEN, "forbidden"),
                "put={put}"
            );
            assert!(edge.allows.list().is_empty());
        }
        // The same request from the address's owner gets past that check (this edge's
        // firewall doesn't enforce, so there is nothing to lift).
        let err = apply_change(
            &bypass,
            &edge,
            &rt,
            &DeviceKey::Mac(mac2),
            src,
            vec![entry],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!((err.code, err.index), ("not_blocked", Some(0)));
    }

    /// Shorter than a minute is refused, with 5 s for the way here. An allow may keep its end.
    #[test]
    fn an_allow_lasts_at_least_a_minute() {
        let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let end = |s: i64| now + SignedDuration::from_secs(s);
        assert!(check_min_duration(now, end(55), None, 0).is_ok());
        let e = check_min_duration(now, end(54), None, 3).unwrap_err();
        assert_eq!((e.code, e.index), ("too_short", Some(3)));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let old = test_ip_allow("a", "aa:bb:cc:dd:ee:01", ip, ip, now, 30);
        assert!(check_min_duration(now, end(30), Some(&old), 0).is_ok());
        assert!(check_min_duration(now, end(31), Some(&old), 0).is_err());
    }

    /// The allows a batch would open count as one, less those it ends, toward the edge's capacity and
    /// the device's.
    #[tokio::test]
    async fn the_capacities_count_what_a_batch_opens_and_ends() {
        let (_dir, edge, _bypass, _rt) = build_offline_test_edge(&test_bypass_cfg(true, false));
        let now = Timestamp::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let (own, other) = ("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02");
        let allow = |device: &str, id: String| test_ip_allow(&id, device, ip, ip, now, 3600);
        let create = |id: &str| Plan::Create(Box::new(allow(own, id.into())));
        let revoke = |id: &str| Plan::Revoke(Box::new(allow(own, id.into())));
        let code = |plans: &[Plan]| {
            Bypass::check_capacity(&edge, own, plans, now, Some(1)).map_err(|e| (e.code, e.index))
        };
        let hold = |device: &str, n: usize| {
            let mut all: Vec<_> = (0..n).map(|i| allow(device, format!("o{i}"))).collect();
            all.push(allow(own, "a1".into()));
            crate::allows::tests::hold(&edge.allows, all);
        };
        let over = Err(("limit", Some(1)));
        for (device, others) in [(other, crate::allows::MAX_ALLOWS - 2), (own, MAX_PER_DEVICE - 2)] {
            hold(device, others);
            assert_eq!(code(&[create("n1")]), Ok(()), "the last one that fits");
            assert_eq!(code(&[create("n1"), create("n2")]), over);
            assert_eq!(code(&[revoke("a1"), create("n1"), create("n2")]), Ok(()));
            // One that has ended already makes no room.
            assert_eq!(code(&[revoke("gone"), create("n1"), create("n2")]), over);
        }
        // One past its end, not yet taken off the list, takes no room of the device's.
        let mut all = edge.allows.list();
        all[0].expires_at = now;
        crate::allows::tests::hold(&edge.allows, all);
        assert_eq!(code(&[create("n1"), create("n2")]), Ok(()));
    }

    /// A stored IP allow keeps listing an address its device still holds on a link of its own,
    /// whichever device the table names for the address last (overlapping networks, #729); one
    /// the device holds on no link is another device's.
    #[tokio::test]
    async fn an_address_the_device_holds_on_its_own_link_stays_listed() {
        let cfg = test_bypass_cfg(true, false);
        let (_dir, edge, _bypass, _rt) = build_offline_test_edge(&cfg);
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let mac3 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:03").unwrap();
        let src = "192.168.1.10";
        let ip: IpAddr = src.parse().unwrap();
        edge.neighbours.replace_on(&[(ip, mac1, 2), (ip, mac2, 3)]);
        assert!(owned_by_or_unknown(&edge, src, &mac1));
        assert!(owned_by_or_unknown(&edge, src, &mac2));
        assert!(!owned_by_or_unknown(&edge, src, &mac3));
        edge.neighbours.replace_on(&[(ip, mac2, 3)]);
        assert!(!owned_by_or_unknown(&edge, src, &mac1));
    }

    #[tokio::test]
    async fn existing_ip_allows_under_local_overflow_preserve_shorten_and_revoke_while_blocking_extend_and_expand()
     {
        let cfg_on = test_bypass_cfg(true, false);
        let cfg_off = test_bypass_cfg(false, false);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg_on);
        let rt_off = Arc::new(DnsRuntime::build(Arc::new(cfg_off)).unwrap());

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src1_new: IpAddr = "192.168.1.20".parse().unwrap();
        let src2_moved: IpAddr = "192.168.1.30".parse().unwrap();
        let target_ip = "93.184.216.34";

        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src1_new, mac1), (src2_moved, mac2)]));
        // Simulate local-address overflow (`LocalMembership::Uncertain`).
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let make_stored = |id: &str, dur_s: i64, addrs: &[&str]| StoredAllow {
            allow_id: id.into(),
            kind: AllowKind::Ip,
            device: "aa:bb:cc:dd:ee:01".into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: target_ip.into(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: addrs.iter().map(|s| (*s).to_owned()).collect(),
            created_at: now,
            expires_at: now + SignedDuration::from_secs(dur_s),
            extra: Default::default(),
        };

        let existing = make_stored("a-000000000001", 600, &["192.168.1.10"]);
        edge.allows.upsert(existing.clone()).unwrap();
        let key = DeviceKey::Mac(mac1);

        // 1. Duration extension and equal-expiry re-grant are refused with 409 `not_blocked`.
        for (label, want_exp) in [
            ("duration extension", existing.expires_at.as_second() + 600),
            ("equal-expiry re-grant", existing.expires_at.as_second()),
        ] {
            let err = apply_change(
                &bypass,
                &edge,
                &rt_on,
                &key,
                src1,
                vec![AllowEntry {
                    allow_id: Some(existing.allow_id.clone()),
                    block_id: None,
                    ip: None,
                    subdomains: None,
                    expires_at: want_exp,
                }],
                false,
            )
            .await
            .unwrap_err();
            assert_eq!(
                (err.status, err.code, err.index),
                (StatusCode::CONFLICT, "not_blocked", Some(0)),
                "{label} must fail closed under local-address overflow"
            );
            assert_eq!(edge.allows.list(), vec![existing.clone()]);
        }

        // 2. Shortening an existing IP allow stays permitted under local-address overflow.
        let shorter_exp = existing.expires_at.as_second() - 300;
        let views = apply_change(
            &bypass,
            &edge,
            &rt_on,
            &key,
            src1,
            vec![AllowEntry {
                allow_id: Some(existing.allow_id.clone()),
                block_id: None,
                ip: None,
                subdomains: None,
                expires_at: shorter_exp,
            }],
            false,
        )
        .await
        .expect("shortening must remain allowed under local-address overflow");
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].expires_at, shorter_exp);
        assert_eq!(edge.allows.list()[0].expires_at.as_second(), shorter_exp);

        // 3. Revocations via past expiry, PUT omission, and `Bypass::revoke` stay permitted.
        let views = apply_change(
            &bypass,
            &edge,
            &rt_on,
            &key,
            src1,
            vec![AllowEntry {
                allow_id: Some(existing.allow_id.clone()),
                block_id: None,
                ip: None,
                subdomains: None,
                expires_at: now.as_second() - 10,
            }],
            false,
        )
        .await
        .expect("past-expiry revoke must remain allowed under overflow");
        assert!(views.is_empty());
        assert!(edge.allows.list().is_empty());

        edge.allows.upsert(existing.clone()).unwrap();
        let views = apply_change(&bypass, &edge, &rt_on, &key, src1, vec![], true)
            .await
            .expect("PUT omission revoke must remain allowed under overflow");
        assert!(views.is_empty());
        assert!(edge.allows.list().is_empty());

        edge.allows.upsert(existing.clone()).unwrap();
        let ended = bypass
            .revoke(&edge, std::slice::from_ref(&existing.allow_id), "core")
            .await
            .expect("Bypass::revoke must remain allowed under overflow");
        assert_eq!(ended.len(), 1);
        assert!(edge.allows.list().is_empty());

        // #2518: with an allows.json that can be neither written nor moved, it ends all the same.
        // The error keeps core's request open, also when core asks again, until the file is right.
        edge.allows.upsert(existing.clone()).unwrap();
        let file = edge.layout.allows_json();
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        std::fs::create_dir_all(file.with_extension("json.bad").join("x")).unwrap();
        for _ in 0..2 {
            let r = bypass
                .revoke(&edge, std::slice::from_ref(&existing.allow_id), "core")
                .await;
            assert!(r.unwrap_err().to_string().contains("allows.json"));
            assert!(edge.allows.list().is_empty());
        }
        std::fs::remove_dir(&file).unwrap();
        edge.allows.flush().unwrap();
        assert!(bypass.revoke(&edge, &[], "core").await.unwrap().is_empty());

        // 4. `Bypass::recheck_device` under local-address overflow still drops moved addresses
        // and shortens over-long grants, while preventing source expansion to `192.168.1.20`.
        let overlong = make_stored("a-000000000002", 7200, &["192.168.1.10", "192.168.1.30"]);
        edge.allows.upsert(overlong.clone()).unwrap();
        bypass.recheck_device(&edge, "aa:bb:cc:dd:ee:01").await;
        let after_recheck = edge.allows.list();
        assert_eq!(after_recheck.len(), 1);
        assert_eq!(
            after_recheck[0].addresses,
            vec!["192.168.1.10".to_owned()],
            "moved address must be dropped and new device address must NOT be expanded under overflow"
        );
        assert!(
            after_recheck[0].expires_at < overlong.expires_at,
            "policy shortening must still apply under overflow"
        );

        // 5. `Bypass::recheck_all` still revokes grants when policy disables bypass under overflow.
        edge.active.store(Arc::new(active(Arc::clone(&rt_off))));
        bypass.recheck_all(&edge).await;
        assert!(
            edge.allows.list().is_empty(),
            "policy revocation must still apply under overflow"
        );

        // 6. Once local-address uncertainty clears, duration extension passes the `not_blocked`
        // gate (reaching the firewall grant step rather than failing with 409 `not_blocked`).
        edge.active.store(Arc::new(active(Arc::clone(&rt_on))));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.allows.upsert(existing.clone()).unwrap();
        let err = apply_change(
            &bypass,
            &edge,
            &rt_on,
            &key,
            src1,
            vec![AllowEntry {
                allow_id: Some(existing.allow_id.clone()),
                block_id: None,
                ip: None,
                subdomains: None,
                expires_at: existing.expires_at.as_second() + 600,
            }],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.status, err.code),
            (StatusCode::SERVICE_UNAVAILABLE, "firewall"),
            "with uncertainty cleared, extension must pass the not_blocked check to the firewall step"
        );
    }

    #[tokio::test]
    async fn mid_batch_overflow_during_helper_ack_rolls_back_and_blocks_extra_grant() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let ip_shorten: IpAddr = "93.184.216.10".parse().unwrap();
        let ip_ext1: IpAddr = "93.184.216.11".parse().unwrap();
        let ip_eq2: IpAddr = "93.184.216.12".parse().unwrap();
        let new_ip1: IpAddr = "93.184.216.34".parse().unwrap();
        let new_ip2: IpAddr = "93.184.216.35".parse().unwrap();
        let pair_key = |dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src1),
            dst,
        };

        edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let make_stored = |id: &str, target: IpAddr, dur_s: i64| StoredAllow {
            allow_id: id.into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: target.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(dur_s),
            extra: Default::default(),
        };

        // Seed three pre-existing active IP allows and install their shadow/backend entries.
        let a_shorten = make_stored("a-000000000010", ip_shorten, 1800);
        let a_ext1 = make_stored("a-000000000011", ip_ext1, 600);
        let a_eq2 = make_stored("a-000000000012", ip_eq2, 600);
        for (a, dur) in [(&a_shorten, 1800u64), (&a_ext1, 600), (&a_eq2, 600)] {
            edge.allows.upsert(a.clone()).unwrap();
            let fw = Arc::clone(&edge.fw);
            let dst: IpAddr = a.target.parse().unwrap();
            let seed_task = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst, dur).await });
            let op = backend.recv().await.unwrap();
            assert!(op.is_ensure());
            assert_eq!(op.key(), pair_key(dst));
            op.ack_ok();
            seed_task.await.unwrap().unwrap();
        }
        let orig_shorten_exp = edge.fw.shadow_allow_exp_for_test(&pair_key(ip_shorten)).unwrap();
        let orig_ext1_exp = edge.fw.shadow_allow_exp_for_test(&pair_key(ip_ext1)).unwrap();
        let orig_eq2_exp = edge.fw.shadow_allow_exp_for_test(&pair_key(ip_eq2)).unwrap();
        let key = DeviceKey::Mac(mac1);

        // 1. Mixed batch `[shorten existing, new IP 1, new IP 2]`: publish local-address overflow
        // while awaiting IP 1's helper ack. Entry 2 MUST be refused with 409 `not_blocked` at
        // index 2, issue NO backend grant for IP 2, roll back IP 1 in shadow and backend, and
        // leave storage untouched (including the mixed shortening).
        let before_storage = edge.allows.list();
        let (b1, e1, r1, k1) = (
            Arc::clone(&bypass),
            Arc::clone(&edge),
            Arc::clone(&rt_on),
            key.clone(),
        );
        let shorten_id = a_shorten.allow_id.clone();
        let change_task = tokio::spawn(async move {
            apply_change(
                &b1,
                &e1,
                &r1,
                &k1,
                src1,
                vec![
                    AllowEntry {
                        allow_id: Some(shorten_id),
                        block_id: None,
                        ip: None,
                        subdomains: None,
                        expires_at: now.as_second() + 900,
                    },
                    AllowEntry {
                        allow_id: None,
                        block_id: None,
                        ip: Some(new_ip1.to_string()),
                        subdomains: None,
                        expires_at: now.as_second() + 600,
                    },
                    AllowEntry {
                        allow_id: None,
                        block_id: None,
                        ip: Some(new_ip2.to_string()),
                        subdomains: None,
                        expires_at: now.as_second() + 600,
                    },
                ],
                false,
            )
            .await
        });

        let op1 = backend.recv().await.unwrap();
        assert!(op1.is_ensure());
        assert_eq!(op1.key(), pair_key(new_ip1));
        // Publish local-address overflow between Grant 1 and Grant 2.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        op1.ack_ok();

        let err = change_task.await.unwrap().unwrap_err();
        assert_eq!(
            (err.status, err.code, err.message.as_str(), err.index),
            (
                StatusCode::CONFLICT,
                "not_blocked",
                "not a unicast address of another host",
                Some(1),
            )
        );
        // Rollback MUST delete Entry 1's key and NEVER issue an Ensure for Entry 2.
        let rollback = backend.recv().await.unwrap();
        assert!(rollback.is_delete(), "new grant must roll back via delete");
        assert_eq!(rollback.key(), pair_key(new_ip1));
        rollback.ack_ok();
        assert!(
            backend.try_recv().is_err(),
            "no extra backend grant may be issued for new_ip2"
        );
        assert!(!edge.fw.holds_allow(dev, &pair_key(new_ip1)));
        assert!(!edge.fw.holds_allow(dev, &pair_key(new_ip2)));
        assert_eq!(edge.fw.shadow_allow_exp_for_test(&pair_key(new_ip1)), None);
        assert_eq!(edge.fw.shadow_allow_exp_for_test(&pair_key(new_ip2)), None);
        assert_eq!(
            edge.fw.shadow_allow_exp_for_test(&pair_key(ip_shorten)),
            Some(orig_shorten_exp)
        );
        assert_eq!(edge.allows.list(), before_storage);

        // 2. Batch `[extend existing 1, equal-expiry regrant existing 2]`: publish overflow during
        // existing 1's extension ack. Entry 1 (index 1) MUST be refused with 409 `not_blocked`,
        // existing 1 MUST roll back to its prior expiry in shadow and backend, existing 2 MUST NOT
        // reach the backend, and storage MUST remain untouched.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let (b2, e2, r2, k2) = (
            Arc::clone(&bypass),
            Arc::clone(&edge),
            Arc::clone(&rt_on),
            key.clone(),
        );
        let ext1_id = a_ext1.allow_id.clone();
        let eq2_id = a_eq2.allow_id.clone();
        let ext1_new_exp = a_ext1.expires_at.as_second() + 600;
        let eq2_same_exp = a_eq2.expires_at.as_second();
        let change_task = tokio::spawn(async move {
            apply_change(
                &b2,
                &e2,
                &r2,
                &k2,
                src1,
                vec![
                    AllowEntry {
                        allow_id: Some(ext1_id),
                        block_id: None,
                        ip: None,
                        subdomains: None,
                        expires_at: ext1_new_exp,
                    },
                    AllowEntry {
                        allow_id: Some(eq2_id),
                        block_id: None,
                        ip: None,
                        subdomains: None,
                        expires_at: eq2_same_exp,
                    },
                ],
                false,
            )
            .await
        });

        let op_ext = backend.recv().await.unwrap();
        assert!(op_ext.is_ensure());
        assert_eq!(op_ext.key(), pair_key(ip_ext1));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        op_ext.ack_ok();

        let err = change_task.await.unwrap().unwrap_err();
        assert_eq!(
            (err.status, err.code, err.message.as_str(), err.index),
            (
                StatusCode::CONFLICT,
                "not_blocked",
                "not a unicast address of another host",
                Some(0),
            )
        );
        // Rollback MUST retime existing 1 back down to its prior expiry, with NO op for eq2.
        let rollback_ext = backend.recv().await.unwrap();
        assert!(rollback_ext.is_ensure());
        assert_eq!(rollback_ext.key(), pair_key(ip_ext1));
        assert!(
            rollback_ext.timeout_s() <= 605,
            "extension rollback must restore prior expiry, got {} s",
            rollback_ext.timeout_s()
        );
        rollback_ext.ack_ok();
        assert!(
            backend.try_recv().is_err(),
            "no extra backend grant may be issued for equal-expiry regrant eq2"
        );
        let restored_ext1_exp = edge.fw.shadow_allow_exp_for_test(&pair_key(ip_ext1)).unwrap();
        assert!(
            restored_ext1_exp <= orig_ext1_exp + 2,
            "shadow expiry must be rolled back (got {restored_ext1_exp}, orig {orig_ext1_exp})"
        );
        assert_eq!(
            edge.fw.shadow_allow_exp_for_test(&pair_key(ip_eq2)),
            Some(orig_eq2_exp)
        );
        assert_eq!(edge.allows.list(), before_storage);

        // 3. Batch `[new IP 1, extend existing 1]`: publish overflow during new IP 1's ack.
        // Live batch recheck catches the invalidated entry, rolls back new IP 1, and issues no
        // backend grant for existing 1.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let (b3, e3, r3, k3) = (
            Arc::clone(&bypass),
            Arc::clone(&edge),
            Arc::clone(&rt_on),
            key.clone(),
        );
        let ext1_id = a_ext1.allow_id.clone();
        let change_task = tokio::spawn(async move {
            apply_change(
                &b3,
                &e3,
                &r3,
                &k3,
                src1,
                vec![
                    AllowEntry {
                        allow_id: None,
                        block_id: None,
                        ip: Some(new_ip1.to_string()),
                        subdomains: None,
                        expires_at: now.as_second() + 600,
                    },
                    AllowEntry {
                        allow_id: Some(ext1_id),
                        block_id: None,
                        ip: None,
                        subdomains: None,
                        expires_at: ext1_new_exp,
                    },
                ],
                false,
            )
            .await
        });

        let op_new = backend.recv().await.unwrap();
        assert!(op_new.is_ensure());
        assert_eq!(op_new.key(), pair_key(new_ip1));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        op_new.ack_ok();

        let err = change_task.await.unwrap().unwrap_err();
        assert_eq!(
            (err.status, err.code, err.message.as_str(), err.index),
            (
                StatusCode::CONFLICT,
                "not_blocked",
                "not a unicast address of another host",
                Some(0),
            )
        );
        let rollback_new = backend.recv().await.unwrap();
        assert!(rollback_new.is_delete());
        assert_eq!(rollback_new.key(), pair_key(new_ip1));
        rollback_new.ack_ok();
        assert!(
            backend.try_recv().is_err(),
            "no extra backend grant may be issued for extended existing 1"
        );
        assert!(!edge.fw.holds_allow(dev, &pair_key(new_ip1)));
        assert_eq!(edge.allows.list(), before_storage);

        // 4. While overflow remains active, standalone shortening and revocation still succeed.
        let shorter = now.as_second() + 900;
        let views = apply_change(
            &bypass,
            &edge,
            &rt_on,
            &key,
            src1,
            vec![
                AllowEntry {
                    allow_id: Some(a_shorten.allow_id.clone()),
                    block_id: None,
                    ip: None,
                    subdomains: None,
                    expires_at: shorter,
                },
                AllowEntry {
                    allow_id: Some(a_eq2.allow_id.clone()),
                    block_id: None,
                    ip: None,
                    subdomains: None,
                    expires_at: now.as_second() - 10,
                },
            ],
            false,
        )
        .await
        .expect("shortening and revoking must still succeed while overflow is active");
        assert_eq!(views.len(), 2);
        let mut saw_delete_eq2 = false;
        let mut saw_retime_shorten = false;
        while let Ok(op) = backend.try_recv() {
            if op.is_delete() && op.key() == pair_key(ip_eq2) {
                saw_delete_eq2 = true;
            } else if op.is_ensure() && op.key() == pair_key(ip_shorten) && op.timeout_s() <= 905 {
                saw_retime_shorten = true;
            }
            op.ack_ok();
        }
        assert!(saw_delete_eq2, "revoked allow must be deleted from backend");
        assert!(saw_retime_shorten, "shortened allow must be retimed in backend");
        assert!(!edge.fw.holds_allow(dev, &pair_key(ip_eq2)));
    }

    #[tokio::test]
    async fn mid_recheck_overflow_during_helper_ack_blocks_subsequent_source_expansion_while_preserving_shorten_and_drop()
     {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src1_new: IpAddr = "192.168.1.20".parse().unwrap();
        let src2_moved: IpAddr = "192.168.1.30".parse().unwrap();
        let dst1: IpAddr = "93.184.216.41".parse().unwrap();
        let dst2: IpAddr = "93.184.216.42".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        };

        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src1_new, mac1), (src2_moved, mac2)]));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let a1 = StoredAllow {
            allow_id: "a-000000000041".into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: dst1.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(600),
            extra: Default::default(),
        };
        let a2 = StoredAllow {
            allow_id: "a-000000000042".into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: dst2.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string(), src2_moved.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(7200),
            extra: Default::default(),
        };
        edge.allows.upsert(a1.clone()).unwrap();
        edge.allows.upsert(a2.clone()).unwrap();

        // Seed existing `src1` firewall entries for both allows so `lacks(src1)` is false and
        // only `src1_new` is expanded.
        for (dst, dur) in [(dst1, 600u64), (dst2, 7200)] {
            let fw = Arc::clone(&edge.fw);
            let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst, dur).await });
            let op = backend.recv().await.unwrap();
            assert_eq!(op.key(), pair_key(src1, dst));
            op.ack_ok();
            t.await.unwrap().unwrap();
        }

        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let recheck_task = tokio::spawn(async move { b.recheck_device(&e, dev).await });

        // Barrier on Allow 1's expansion to `src1_new`: publish local-address overflow before
        // acking Allow 1's expansion!
        let op1 = backend.recv().await.unwrap();
        assert!(op1.is_ensure());
        assert_eq!(op1.key(), pair_key(src1_new, dst1));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        op1.ack_ok();

        recheck_task.await.unwrap();

        // Drain emitted backend ops: settlement compensates `src1_new -> dst1` with `Delete`,
        // Allow 2's shortening retimes `src1 -> dst2`, and NO backend expansion grant may ever be
        // emitted for `src1_new -> dst2`.
        let mut saw_dst1_comp_delete = false;
        let mut saw_dst2_shorten = false;
        while let Ok(op) = backend.try_recv() {
            assert_ne!(
                op.key(),
                pair_key(src1_new, dst2),
                "post-overflow allow must NOT emit a backend expansion grant for src1_new"
            );
            if op.is_delete() && op.key() == pair_key(src1_new, dst1) {
                saw_dst1_comp_delete = true;
            }
            if op.is_ensure() && op.key() == pair_key(src1, dst2) && op.timeout_s() <= 3605 {
                saw_dst2_shorten = true;
            }
            op.ack_ok();
        }
        assert!(
            saw_dst1_comp_delete,
            "mid-ack overflow must compensate allow 1's newly granted key at settlement"
        );
        assert!(
            saw_dst2_shorten,
            "overlong allow 2 must still be shortened in backend"
        );
        assert!(!edge.fw.holds_allow(dev, &pair_key(src1_new, dst1)));
        assert!(!edge.fw.holds_allow(dev, &pair_key(src1_new, dst2)));
        assert!(bypass.deferred_expansion.load(Ordering::SeqCst));

        let stored = edge.allows.list();
        let s1 = stored.iter().find(|a| a.allow_id == a1.allow_id).unwrap();
        let s2 = stored.iter().find(|a| a.allow_id == a2.allow_id).unwrap();
        assert_eq!(
            s1.addresses,
            vec![src1.to_string()],
            "compensated grant must not be persisted on allow 1"
        );
        assert_eq!(
            s2.addresses,
            vec![src1.to_string()],
            "moved address must still be dropped while new source expansion is blocked"
        );
        assert!(
            s2.expires_at < a2.expires_at,
            "policy shortening must still apply to allow 2 after mid-recheck overflow"
        );
    }

    #[tokio::test]
    async fn stale_and_never_loaded_interfaces_fail_closed_for_grants_while_preserving_shorten_and_revoke() {
        let cfg_on = test_bypass_cfg(true, false);
        let cfg_off = test_bypass_cfg(false, false);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg_on);
        let rt_off = Arc::new(DnsRuntime::build(Arc::new(cfg_off)).unwrap());

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src1_new: IpAddr = "192.168.1.20".parse().unwrap();
        let target_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let own4: IpAddr = "192.168.1.1".parse().unwrap();
        let key = DeviceKey::Mac(mac1);
        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src1_new, mac1)]));

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let make_stored = |id: &str, dur_s: i64| StoredAllow {
            allow_id: id.into(),
            kind: AllowKind::Ip,
            device: "aa:bb:cc:dd:ee:01".into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: target_ip.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(dur_s),
            extra: Default::default(),
        };

        // Never loaded: nothing tells which device the request came from.
        let entry = AllowEntry {
            allow_id: None,
            block_id: None,
            ip: Some(target_ip.to_string()),
            subdomains: None,
            expires_at: now.as_second() + 600,
        };
        let err = apply_change(&bypass, &edge, &rt_on, &key, src1, vec![entry], false)
            .await
            .unwrap_err();
        assert_eq!((err.status, err.code), (StatusCode::FORBIDDEN, "forbidden"));
        // Stale: the last table still places the device, and tells its own addresses.
        {
            let phase = "stale_complete";
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.dns.interfaces.mark_unavailable();
            assert!(edge.dns.interfaces.is_local(own4));
            assert!(!firewall_target_ip(own4, &edge.dns.interfaces));
            assert!(
                firewall_target_ip(target_ip, &edge.dns.interfaces),
                "{phase}: firewall confirmation contract must still accept external targets"
            );
            assert!(
                !allowable_ip(target_ip, &edge.dns.interfaces),
                "{phase}: allowable_ip must fail closed on uncertain/stale inventory"
            );

            // New IP allow creation fails closed with 409 `not_blocked`.
            let err = apply_change(
                &bypass,
                &edge,
                &rt_on,
                &key,
                src1,
                vec![AllowEntry {
                    allow_id: None,
                    block_id: None,
                    ip: Some(target_ip.to_string()),
                    subdomains: None,
                    expires_at: now.as_second() + 600,
                }],
                false,
            )
            .await
            .unwrap_err();
            assert_eq!(
                (err.status, err.code, err.index),
                (StatusCode::CONFLICT, "not_blocked", Some(0)),
                "{phase}: new IP grant must fail closed"
            );

            // Existing allow: equal-expiry re-grant and extension fail closed; shortening &
            // revocation stay permitted.
            let existing = make_stored("a-000000000051", 600);
            edge.allows.upsert(existing.clone()).unwrap();
            for want_exp in [
                existing.expires_at.as_second(),
                existing.expires_at.as_second() + 300,
            ] {
                let err = apply_change(
                    &bypass,
                    &edge,
                    &rt_on,
                    &key,
                    src1,
                    vec![AllowEntry {
                        allow_id: Some(existing.allow_id.clone()),
                        block_id: None,
                        ip: None,
                        subdomains: None,
                        expires_at: want_exp,
                    }],
                    false,
                )
                .await
                .unwrap_err();
                assert_eq!(
                    (err.status, err.code, err.index),
                    (StatusCode::CONFLICT, "not_blocked", Some(0)),
                    "{phase}: re-grant/extension must fail closed"
                );
            }

            // Source expansion in `recheck_device` fails closed while recording deferred catch-up.
            bypass.deferred_expansion.store(false, Ordering::SeqCst);
            bypass.recheck_device(&edge, "aa:bb:cc:dd:ee:01").await;
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);
            assert!(bypass.deferred_expansion.load(Ordering::SeqCst));

            // Shortening remains permitted.
            let shorter = existing.expires_at.as_second() - 300;
            let views = apply_change(
                &bypass,
                &edge,
                &rt_on,
                &key,
                src1,
                vec![AllowEntry {
                    allow_id: Some(existing.allow_id.clone()),
                    block_id: None,
                    ip: None,
                    subdomains: None,
                    expires_at: shorter,
                }],
                false,
            )
            .await
            .expect("shortening must remain allowed on stale/never-loaded inventory");
            assert_eq!(views[0].expires_at, shorter);

            // Revocation remains permitted.
            let ended = bypass
                .revoke(&edge, std::slice::from_ref(&existing.allow_id), "core")
                .await
                .expect("revocation must remain allowed");
            assert_eq!(ended.len(), 1);
            assert!(edge.allows.list().is_empty());
        }

        // Policy disable revocation stays independent of deferred expansion under stale inventory.
        edge.allows.upsert(make_stored("a-000000000052", 600)).unwrap();
        edge.active.store(Arc::new(active(Arc::clone(&rt_off))));
        bypass.recheck_all(&edge).await;
        assert!(edge.allows.list().is_empty());
    }

    #[tokio::test]
    async fn per_source_membership_check_independently_blocks_single_allow_source_grant() {
        for (label, use_overflow) in [("overflow", true), ("stale_unavailable", false)] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");

            let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
            let dev = "aa:bb:cc:dd:ee:01";
            let src_existing: IpAddr = "192.168.1.10".parse().unwrap();
            let src_a: IpAddr = "192.168.1.21".parse().unwrap();
            let src_b: IpAddr = "192.168.1.22".parse().unwrap();
            let dst1: IpAddr = "93.184.216.61".parse().unwrap();
            let pair_key = |src: IpAddr| FwKey {
                set: SetId::P4,
                ingress: picket_api::helper::IfName::new("br0"),
                src: Some(src),
                dst: dst1,
            };

            edge.neighbours
                .replace_on(&on_br0(&[(src_existing, mac1), (src_a, mac1), (src_b, mac1)]));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let allow = StoredAllow {
                allow_id: "a-000000000061".into(),
                kind: AllowKind::Ip,
                device: dev.into(),
                device_name: None,
                source_addr: src_existing.to_string(),
                target: dst1.to_string(),
                subdomains: None,
                block_id: None,
                profile: None,
                block_time: None,
                block_ttl: None,
                addresses: vec![src_existing.to_string()],
                created_at: now,
                expires_at: now + SignedDuration::from_secs(600),
                extra: Default::default(),
            };
            edge.allows.upsert(allow.clone()).unwrap();

            // Seed existing `src_existing -> dst1` so candidate selection selects ONLY `[src_a, src_b]`.
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src_existing], dst1, 600).await });
                let op = backend.recv().await.unwrap();
                assert_eq!(op.key(), pair_key(src_existing));
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            // Flip membership uncertainty AFTER allow-level `expand_ip_allow_eligibility` and
            // candidate selection succeeded for this SAME allow, immediately before `src_b`'s
            // per-source check. Removing the per-source check inside `join_all` would immediately
            // submit an `Ensure` for `src_b` and fail this test!
            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let recheck_task = tokio::spawn(async move {
                let e_hook = Arc::clone(&e);
                b.recheck_device_with_source_hook(&e, dev, move |allow_id, src| {
                    assert_eq!(allow_id, "a-000000000061");
                    if src == src_b {
                        if use_overflow {
                            e_hook
                                .dns
                                .interfaces
                                .set_with_local_uncertainty(br0_table(), true);
                        } else {
                            e_hook.dns.interfaces.mark_unavailable();
                        }
                    }
                })
                .await;
            });

            // `src_a` (checked before the flip) emits its `Ensure`; `src_b` must emit NONE.
            let op_a = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{label}: timed out waiting for first source grant Ensure for {:?}",
                        pair_key(src_a)
                    )
                })
                .unwrap();
            assert!(op_a.is_ensure());
            assert_eq!(op_a.key(), pair_key(src_a));
            op_a.ack_ok();

            recheck_task.await.unwrap();

            let mut saw_a_comp_delete = false;
            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key(),
                    pair_key(src_b),
                    "{label}: per-source check must prevent Ensure for src_b after candidate selection"
                );
                if op.is_delete() && op.key() == pair_key(src_a) {
                    saw_a_comp_delete = true;
                }
                op.ack_ok();
            }
            assert!(
                saw_a_comp_delete,
                "{label}: settlement under uncertain inventory must compensate src_a with Delete"
            );
            assert!(
                !edge.fw.holds_allow(dev, &pair_key(src_a)),
                "{label}: compensated source must not remain held in firewall"
            );
            assert!(
                !edge.fw.holds_allow(dev, &pair_key(src_b)),
                "{label}: blocked source must not be held in firewall"
            );
            let stored = edge.allows.list();
            assert_eq!(
                stored[0].addresses,
                vec![src_existing.to_string()],
                "{label}: uncertain settlement must not persist src_a or src_b"
            );
            assert!(
                bypass.deferred_expansion.load(Ordering::SeqCst),
                "{label}: per-source uncertain refusal must schedule deferred catch-up"
            );
        }
    }

    #[tokio::test]
    async fn deferred_expansion_catches_up_on_complete_inventory_recovery_rechecking_ownership_and_policy_without_busy_loop()
     {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_a: IpAddr = "192.168.1.20".parse().unwrap();
        let src_moved: IpAddr = "192.168.1.25".parse().unwrap();
        let src_kept: IpAddr = "192.168.1.26".parse().unwrap();
        let dst1: IpAddr = "93.184.216.71".parse().unwrap();
        let dst_now_local: IpAddr = "93.184.216.72".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        };

        // Start healthy, seed initial allow `src1 -> dst1`, then spawn `run_rechecks`.
        edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let a1 = StoredAllow {
            allow_id: "a-000000000071".into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: dst1.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(1800),
            extra: Default::default(),
        };
        edge.allows.upsert(a1.clone()).unwrap();
        {
            let fw = Arc::clone(&edge.fw);
            let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
            let op = backend.recv().await.unwrap();
            assert_eq!(op.key(), pair_key(src1, dst1));
            op.ack_ok();
            t.await.unwrap().unwrap();
        }

        let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        // Policy, clock, and fresh complete inventory are all ready at startup: the one bounded
        // startup catch-up runs immediately and emits zero redundant grants for already-held `src1`.
        tokio::time::timeout(Duration::from_secs(2), async {
            while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("initial startup catch-up must complete");
        assert!(backend.try_recv().is_err());
        assert!(!bypass.startup_catch_up.load(Ordering::SeqCst));

        // 1. Under local-address overflow, `mac1` gains `src_a`. Neighbour event skips expansion
        // and records deferred catch-up without emitting any backend Ensure or busy-looping.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src_a, mac1)]));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !bypass.deferred_expansion.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("neighbour event under overflow must record deferred expansion");
        assert!(backend.try_recv().is_err());
        assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 1);

        // Further truncated or failed refreshes must NOT trigger catch-up (no busy loop).
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        edge.dns.interfaces.mark_unavailable();
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 1);
        assert!(backend.try_recv().is_err());

        // 2. Complete inventory recovers -> `run_rechecks` executes ONE catch-up and expands
        // `src_a -> dst1`.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("complete inventory recovery must trigger deferred expansion")
            .unwrap();
        assert!(op.is_ensure());
        assert_eq!(op.key(), pair_key(src_a, dst1));
        op.ack_ok();
        tokio::time::timeout(Duration::from_secs(2), async {
            while bypass.catchups_completed.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("catch-up must complete");
        assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
        assert!(edge.fw.holds_allow(dev, &pair_key(src_a, dst1)));
        assert!(edge.allows.list()[0].addresses.contains(&src_a.to_string()));

        // Subsequent healthy refreshes do NOT re-run catch-up when nothing is deferred.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 2);

        // 3. Ownership move + policy tightening + newly-local target before recovery:
        // Add a second allow targeting `dst_now_local`, mark inventory stale-complete, let `mac1`
        // gain `src_moved` and `src_kept` (deferred), then before complete recovery:
        // - move `src_moved` to `mac2`,
        // - tighten `max_duration` to 300s,
        // - include `dst_now_local` in the recovered local interface table.
        let a2 = StoredAllow {
            allow_id: "a-000000000072".into(),
            target: dst_now_local.to_string(),
            addresses: vec![src1.to_string()],
            ..a1.clone()
        };
        edge.allows.upsert(a2.clone()).unwrap();
        {
            let fw = Arc::clone(&edge.fw);
            let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst_now_local, 1800).await });
            let op = backend.recv().await.unwrap();
            assert_eq!(op.key(), pair_key(src1, dst_now_local));
            op.ack_ok();
            t.await.unwrap().unwrap();
        }

        edge.dns.interfaces.mark_unavailable();
        edge.neighbours.replace_on(&on_br0(&[
            (src1, mac1),
            (src_a, mac1),
            (src_moved, mac1),
            (src_kept, mac1),
        ]));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !bypass.deferred_expansion.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stale-complete neighbour event must defer expansion");

        // Move `src_moved` to `mac2` and tighten policy `max_duration` to 300s BEFORE recovery.
        edge.neighbours.replace_on(&on_br0(&[
            (src1, mac1),
            (src_a, mac1),
            (src_moved, mac2),
            (src_kept, mac1),
        ]));
        let mut cfg_short = test_bypass_cfg(true, true);
        cfg_short
            .profiles
            .get_mut("lan")
            .unwrap()
            .temporary_allows
            .max_duration = picket_api::duration::DurationStr::secs(300);
        let rt_short = Arc::new(DnsRuntime::build(Arc::new(cfg_short)).unwrap());
        edge.active.store(Arc::new(active(rt_short)));

        // Recover with a complete table where `dst_now_local` is now one of the edge's own IPs!
        let mut recovered_tbl = br0_table();
        recovered_tbl.addrs.insert(dst_now_local, 2);
        edge.dns
            .interfaces
            .set_with_local_uncertainty(recovered_tbl, false);

        // Expect `src_kept -> dst1` granted with shortened timeout (<= 305s); NEVER `src_moved`
        // and NEVER any expansion for `dst_now_local`.
        let mut saw_kept = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while bypass.catchups_completed.load(Ordering::SeqCst) < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for third catch-up"
            );
            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key().src,
                    Some(src_moved),
                    "moved source address must NOT be granted during catch-up"
                );
                if op.key().dst == dst_now_local && op.key().src != Some(src1) {
                    panic!(
                        "newly local target must NOT be expanded during catch-up: {:?}",
                        op.key()
                    );
                }
                if op.is_ensure() && op.key() == pair_key(src_kept, dst1) {
                    assert!(
                        op.timeout_s() <= 305,
                        "catch-up grant must obey tightened max_duration policy (got {}s)",
                        op.timeout_s()
                    );
                    saw_kept = true;
                }
                op.ack_ok();
            }
            tokio::task::yield_now().await;
        }
        while let Ok(op) = backend.try_recv() {
            assert_ne!(op.key().src, Some(src_moved));
            assert!(op.key().dst != dst_now_local || op.key().src == Some(src1));
            op.ack_ok();
        }
        assert!(saw_kept, "still-owned src_kept must be expanded on catch-up");
        assert!(!edge.fw.holds_allow(dev, &pair_key(src_moved, dst1)));
        assert!(!edge.fw.holds_allow(dev, &pair_key(src_kept, dst_now_local)));
        assert!(
            !bypass.deferred_expansion.load(Ordering::SeqCst),
            "known-local target must not re-arm deferred_expansion or busy-loop"
        );

        // 4. Policy disable before recovery revokes instead of expanding.
        let src_final: IpAddr = "192.168.1.27".parse().unwrap();
        edge.dns.interfaces.mark_unavailable();
        edge.neighbours.replace_on(&on_br0(&[
            (src1, mac1),
            (src_a, mac1),
            (src_kept, mac1),
            (src_final, mac1),
        ]));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !bypass.deferred_expansion.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("third deferral recorded");
        let rt_off = Arc::new(DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap());
        edge.active.store(Arc::new(active(rt_off)));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            while bypass.catchups_completed.load(Ordering::SeqCst) < 4 {
                while let Ok(op) = backend.try_recv() {
                    assert!(
                        !op.is_ensure() || op.key().src != Some(src_final),
                        "disabled policy must revoke rather than expand src_final"
                    );
                    op.ack_ok();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("policy-disabled catch-up completes");
        assert!(edge.allows.list().is_empty());
        assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));

        rechecks_task.abort();
    }

    #[tokio::test]
    async fn startup_catch_up_expands_restored_allows_for_both_readiness_orders_without_redundant_grants_or_busy_loop()
     {
        use crate::edge::ActiveState;
        use std::collections::HashSet;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_pre_sub: IpAddr = "192.168.1.20".parse().unwrap();
        let src_pre_pol: IpAddr = "192.168.1.21".parse().unwrap();
        let dst1: IpAddr = "93.184.216.81".parse().unwrap();
        let pair_key = |src: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst: dst1,
        };

        for (label, policy_first) in [
            ("policy_first_then_inventory", true),
            ("inventory_first_then_policy", false),
        ] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");

            // Start with inactive policy (`dns: None`) and unloaded interface inventory, matching
            // real process startup before config activation and initial netlink refresh.
            edge.active.store(Arc::new(ActiveState::default()));
            assert!(!edge.dns.interfaces.has_fresh_complete_local_table());

            // Restored allow lists `src1`, while `neighbours` ALREADY saw `src_pre_sub` before
            // `run_rechecks` subscribed!
            edge.neighbours.replace(&[(src1, mac1), (src_pre_sub, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let restored = StoredAllow {
                allow_id: "a-000000000081".into(),
                kind: AllowKind::Ip,
                device: dev.into(),
                device_name: None,
                source_addr: src1.to_string(),
                target: dst1.to_string(),
                subdomains: None,
                block_id: None,
                profile: None,
                block_time: None,
                block_ttl: None,
                addresses: vec![src1.to_string()],
                created_at: now,
                expires_at: now + SignedDuration::from_secs(1800),
                extra: Default::default(),
            };
            edge.allows.upsert(restored).unwrap();
            // Seed already-held `src1 -> dst1` in firewall (e.g., seeded from helper) so startup
            // catch-up must NOT emit a redundant Ensure for `src1`.
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                let op = backend.recv().await.unwrap();
                assert_eq!(op.key(), pair_key(src1));
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_pre_sub, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.catchups_completed.load(Ordering::SeqCst),
                0,
                "{label}: neither policy nor inventory ready yet"
            );
            assert!(backend.try_recv().is_err());

            if policy_first {
                // Pre-policy gain arrives while `dns == None`.
                edge.neighbours.replace_on(&on_br0(&[
                    (src1, mac1),
                    (src_pre_sub, mac1),
                    (src_pre_pol, mac1),
                ]));
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 0);
                assert!(backend.try_recv().is_err());

                // 1) Policy activates first (via `active.store` + `recheck_all`). Inventory is
                // still unloaded/truncated/failed -> NO catch-up yet and NO busy loop!
                edge.active.store(Arc::new(active(Arc::clone(&rt_on))));
                bypass.recheck_all(&edge).await;
                edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
                edge.dns.interfaces.mark_unavailable();
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(
                    bypass.catchups_completed.load(Ordering::SeqCst),
                    0,
                    "{label}: incomplete/failed inventory must not trigger startup catch-up"
                );
                assert!(bypass.startup_catch_up.load(Ordering::SeqCst));
                assert!(backend.try_recv().is_err());

                // 2) Complete inventory arrives second -> triggers ONE startup catch-up.
                edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            } else {
                // 1) Complete inventory arrives first while `dns == None` -> must NOT consume
                // `startup_catch_up` or run prematurely.
                edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(
                    bypass.catchups_completed.load(Ordering::SeqCst),
                    0,
                    "{label}: inventory alone without policy must not run startup catch-up"
                );
                assert!(bypass.startup_catch_up.load(Ordering::SeqCst));
                assert!(backend.try_recv().is_err());

                // Pre-policy gain while inventory is already complete but `dns == None`.
                edge.neighbours.replace_on(&on_br0(&[
                    (src1, mac1),
                    (src_pre_sub, mac1),
                    (src_pre_pol, mac1),
                ]));
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 0);
                assert!(backend.try_recv().is_err());

                // 2) Policy activates second -> `recheck_all` wakes `run_rechecks` for ONE catch-up.
                edge.active.store(Arc::new(active(Arc::clone(&rt_on))));
                bypass.recheck_all(&edge).await;
            }

            // Collect ONLY grants for `src_pre_sub` and `src_pre_pol` (never redundant `src1`).
            let mut granted_srcs = HashSet::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label}: timed out waiting for startup catch-up"
                );
                while let Ok(op) = backend.try_recv() {
                    assert!(op.is_ensure(), "{label}: unexpected non-ensure op");
                    let src = op.key().src.expect("pair key has src");
                    assert_ne!(
                        src, src1,
                        "{label}: already-covered src1 must NOT get a redundant Ensure"
                    );
                    assert_eq!(op.key().dst, dst1);
                    assert!(granted_srcs.insert(src), "{label}: duplicate Ensure for {src}");
                    op.ack_ok();
                }
                tokio::task::yield_now().await;
            }
            assert!(
                backend.try_recv().is_err(),
                "{label}: no stray backend ops after startup catch-up"
            );
            assert_eq!(
                granted_srcs,
                HashSet::from([src_pre_sub, src_pre_pol]),
                "{label}: both pre-subscription and pre-policy gains must be expanded"
            );
            assert!(!bypass.startup_catch_up.load(Ordering::SeqCst));
            assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            let stored_addrs: HashSet<String> = edge.allows.list()[0].addresses.iter().cloned().collect();
            assert_eq!(
                stored_addrs,
                HashSet::from([src1.to_string(), src_pre_sub.to_string(), src_pre_pol.to_string()]),
                "{label}: stored allow must list all three owned addresses"
            );

            // Subsequent healthy refreshes and policy re-checks must NOT re-run catch-up.
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            bypass.recheck_all(&edge).await;
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.catchups_completed.load(Ordering::SeqCst),
                1,
                "{label}: startup catch-up must run exactly once"
            );
            assert!(backend.try_recv().is_err());

            rechecks_task.abort();
        }
    }

    #[tokio::test]
    async fn startup_catch_up_respects_policy_changes_ownership_moves_and_mid_catchup_membership_checks() {
        use crate::edge::ActiveState;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_moved: IpAddr = "192.168.1.25".parse().unwrap();
        let src_kept: IpAddr = "192.168.1.26".parse().unwrap();
        let dst1: IpAddr = "93.184.216.91".parse().unwrap();
        let dst2: IpAddr = "93.184.216.92".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        };

        // 1. Stale policy (shortened `max_duration`), ownership move (`src_moved -> mac2`), and
        // newly-local target (`dst2`) before startup readiness.
        {
            let mut cfg_short = test_bypass_cfg(true, true);
            cfg_short
                .profiles
                .get_mut("lan")
                .unwrap()
                .temporary_allows
                .max_duration = picket_api::duration::DurationStr::secs(300);
            let (_dir, edge, bypass, rt_short) = build_offline_test_edge(&cfg_short);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg_short, &br0_ingress(&edge, &cfg_short))
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));

            // Before `run_rechecks` subscribes, `mac1` had `src_moved` and `src_kept`; before
            // readiness, `src_moved` moves to `mac2`.
            edge.neighbours
                .replace(&[(src1, mac1), (src_moved, mac1), (src_kept, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let a1 = StoredAllow {
                allow_id: "a-000000000091".into(),
                kind: AllowKind::Ip,
                device: dev.into(),
                device_name: None,
                source_addr: src1.to_string(),
                target: dst1.to_string(),
                subdomains: None,
                block_id: None,
                profile: None,
                block_time: None,
                block_ttl: None,
                addresses: vec![src1.to_string()],
                created_at: now,
                expires_at: now + SignedDuration::from_secs(1800),
                extra: Default::default(),
            };
            let a2 = StoredAllow {
                allow_id: "a-000000000092".into(),
                target: dst2.to_string(),
                ..a1.clone()
            };
            edge.allows.upsert(a1).unwrap();
            edge.allows.upsert(a2).unwrap();
            for dst in [dst1, dst2] {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst, 1800).await });
                let op = backend.recv().await.unwrap();
                assert_eq!(op.key(), pair_key(src1, dst));
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_moved, mac1), (src_kept, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::task::yield_now().await;

            // Ownership moves before policy + inventory readiness.
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_moved, mac2), (src_kept, mac1)]));

            // Activate tightened policy + complete inventory where `dst2` is local.
            let mut tbl = br0_table();
            tbl.addrs.insert(dst2, 2);
            edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
            edge.active.store(Arc::new(active(rt_short)));
            bypass.notify_policy_ready();

            let mut saw_kept = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                assert!(tokio::time::Instant::now() < deadline);
                while let Ok(op) = backend.try_recv() {
                    assert_ne!(
                        op.key().src,
                        Some(src_moved),
                        "moved source must NOT be granted on startup catch-up"
                    );
                    assert!(
                        op.key().dst != dst2 || op.key().src == Some(src1),
                        "newly-local target must NOT be expanded on startup catch-up"
                    );
                    if op.is_ensure() && op.key() == pair_key(src_kept, dst1) {
                        assert!(
                            op.timeout_s() <= 305,
                            "startup catch-up must apply shortened max_duration (got {}s)",
                            op.timeout_s()
                        );
                        saw_kept = true;
                    }
                    op.ack_ok();
                }
                tokio::task::yield_now().await;
            }
            while let Ok(op) = backend.try_recv() {
                assert_ne!(op.key().src, Some(src_moved));
                assert!(op.key().dst != dst2 || op.key().src == Some(src1));
                op.ack_ok();
            }
            assert!(
                saw_kept,
                "still-owned src_kept must be expanded on startup catch-up"
            );
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_moved, dst1)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_kept, dst2)));
            assert!(!bypass.startup_catch_up.load(Ordering::SeqCst));
            assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            rechecks_task.abort();
        }

        // 2. Policy disabled before startup readiness revokes restored allow with zero grants.
        {
            let cfg_off = test_bypass_cfg(false, true);
            let (_dir, edge, bypass, rt_off) = build_offline_test_edge(&cfg_off);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg_off, &br0_ingress(&edge, &cfg_off))
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours.replace(&[(src1, mac1), (src_kept, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(StoredAllow {
                    allow_id: "a-000000000093".into(),
                    kind: AllowKind::Ip,
                    device: dev.into(),
                    device_name: None,
                    source_addr: src1.to_string(),
                    target: dst1.to_string(),
                    subdomains: None,
                    block_id: None,
                    profile: None,
                    block_time: None,
                    block_ttl: None,
                    addresses: vec![src1.to_string()],
                    created_at: now,
                    expires_at: now + SignedDuration::from_secs(1800),
                    extra: Default::default(),
                })
                .unwrap();

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_kept, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::task::yield_now().await;

            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.active.store(Arc::new(active(rt_off)));
            bypass.notify_policy_ready();

            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                    while let Ok(op) = backend.try_recv() {
                        assert!(
                            !op.is_ensure(),
                            "disabled policy on startup catch-up must emit zero Ensure grants"
                        );
                        op.ack_ok();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("disabled startup catch-up completes");
            assert!(edge.allows.list().is_empty());
            assert!(!bypass.startup_catch_up.load(Ordering::SeqCst));
            assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            rechecks_task.abort();
        }

        // 3. Mid-startup-catch-up uncertainty:
        //    (a) Overflow during Allow 1's grant blocks Allow 2 and re-arms `deferred_expansion`,
        //        then complete inventory recovery expands Allow 2 cleanly;
        //    (b) Per-source membership check inside `Scope::CatchUp` blocks `src_b` after `src_a`
        //        even within the same allow and re-arms `deferred_expansion`.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours.replace(&[(src1, mac1), (src_kept, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let a1 = StoredAllow {
                allow_id: "a-000000000094".into(),
                kind: AllowKind::Ip,
                device: dev.into(),
                device_name: None,
                source_addr: src1.to_string(),
                target: dst1.to_string(),
                subdomains: None,
                block_id: None,
                profile: None,
                block_time: None,
                block_ttl: None,
                addresses: vec![src1.to_string()],
                created_at: now,
                expires_at: now + SignedDuration::from_secs(1800),
                extra: Default::default(),
            };
            let a2 = StoredAllow {
                allow_id: "a-000000000095".into(),
                target: dst2.to_string(),
                ..a1.clone()
            };
            edge.allows.upsert(a1).unwrap();
            edge.allows.upsert(a2).unwrap();
            for dst in [dst1, dst2] {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst, 1800).await });
                let op = backend.recv().await.unwrap();
                assert_eq!(op.key(), pair_key(src1, dst));
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_kept, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::task::yield_now().await;

            edge.active.store(Arc::new(active(Arc::clone(&rt_on))));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // First allow's startup expansion reaches backend; flip inventory to overflow BEFORE
            // acking so the second allow in the same startup catch-up fails closed and re-arms
            // `deferred_expansion`.
            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("first allow startup expansion")
                .unwrap();
            assert!(op1.is_ensure());
            let first_dst = op1.key().dst;
            let second_dst = if first_dst == dst1 { dst2 } else { dst1 };
            assert_eq!(op1.key().src, Some(src_kept));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
            op1.ack_ok();

            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("first startup catch-up completes");
            let mut saw_first_comp_delete = false;
            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key(),
                    pair_key(src_kept, second_dst),
                    "second allow must NOT emit Ensure after mid-startup-catch-up overflow"
                );
                assert!(op.is_delete() && op.key() == pair_key(src_kept, first_dst));
                saw_first_comp_delete = true;
                op.ack_ok();
            }
            assert!(
                saw_first_comp_delete,
                "mid-ack overflow must compensate first allow's newly granted key"
            );
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_kept, first_dst)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_kept, second_dst)));
            assert!(
                bypass.deferred_expansion.load(Ordering::SeqCst),
                "blocked allows must re-arm deferred_expansion"
            );

            // Complete inventory recovers -> follow-up catch-up expands BOTH allows cleanly.
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            let mut recovered_dsts = Vec::new();
            for _ in 0..2 {
                let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("recovery catch-up expands deferred allow")
                    .unwrap();
                assert!(op.is_ensure());
                assert_eq!(op.key().src, Some(src_kept));
                recovered_dsts.push(op.key().dst);
                op.ack_ok();
            }
            assert!(recovered_dsts.contains(&first_dst));
            assert!(recovered_dsts.contains(&second_dst));
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("recovery catch-up completes");
            assert!(edge.fw.holds_allow(dev, &pair_key(src_kept, first_dst)));
            assert!(edge.fw.holds_allow(dev, &pair_key(src_kept, second_dst)));
            assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            rechecks_task.abort();

            // Direct `Scope::CatchUp` per-source check test: flip uncertainty between `src_a` and
            // `src_b` inside a single allow's catch-up.
            let src_a: IpAddr = "192.168.1.31".parse().unwrap();
            let src_b: IpAddr = "192.168.1.32".parse().unwrap();
            edge.neighbours.replace_on(&on_br0(&[
                (src1, mac1),
                (src_kept, mac1),
                (src_a, mac1),
                (src_b, mac1),
            ]));
            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let catchup_task = tokio::spawn(async move {
                let e_hook = Arc::clone(&e);
                b.recheck_catch_up_with_source_hook(&e, move |_allow_id, src| {
                    if src == src_b {
                        e_hook.dns.interfaces.mark_unavailable();
                    }
                })
                .await;
            });
            let op_a = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("src_a emits Ensure before flip")
                .unwrap();
            assert_eq!(op_a.key().src, Some(src_a));
            op_a.ack_ok();
            catchup_task.await.unwrap();
            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key().src,
                    Some(src_b),
                    "Scope::CatchUp per-source membership check must block src_b"
                );
                op.ack_ok();
            }
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_b, dst1)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_b, dst2)));
            assert!(bypass.deferred_expansion.load(Ordering::SeqCst));
        }
    }

    fn test_ip_allow(
        id: &str,
        dev: &str,
        src: IpAddr,
        dst: IpAddr,
        now: Timestamp,
        dur_s: i64,
    ) -> StoredAllow {
        StoredAllow {
            allow_id: id.into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src.to_string(),
            target: dst.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(dur_s),
            extra: Default::default(),
        }
    }

    fn short_bypass_runtime(secs: u64) -> Arc<DnsRuntime> {
        let mut cfg = test_bypass_cfg(true, true);
        cfg.profiles.get_mut("lan").unwrap().temporary_allows.max_duration =
            picket_api::duration::DurationStr::secs(secs);
        Arc::new(DnsRuntime::build(Arc::new(cfg)).unwrap())
    }

    fn v4_pair_key(src: IpAddr, dst: IpAddr) -> FwKey {
        FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        }
    }

    async fn seed_initial_grants(
        edge: &Edge,
        backend: &mut crate::firewall::ManualFastBackend,
        dev: &str,
        src: IpAddr,
        grants: &[(IpAddr, u64)],
    ) {
        for &(dst, dur) in grants {
            let fw = Arc::clone(&edge.fw);
            let dev = dev.to_owned();
            let t = tokio::spawn(async move { fw.grant_allow(&dev, &[src], dst, dur).await });
            let op = backend.recv().await.unwrap();
            assert_eq!(op.key(), v4_pair_key(src, dst));
            op.ack_ok();
            t.await.unwrap().unwrap();
        }
    }

    async fn queue_device_recheck_behind_ops<'a>(
        edge: &'a Arc<Edge>,
        bypass: &'a Arc<Bypass>,
        dev: &'static str,
    ) -> (tokio::sync::MutexGuard<'a, ()>, tokio::task::JoinHandle<()>) {
        let guard = bypass.ops.lock().await;
        let queued_notify = Arc::new(tokio::sync::Notify::new());
        let (b, e, qn) = (Arc::clone(bypass), Arc::clone(edge), Arc::clone(&queued_notify));
        let recheck_task = tokio::spawn(async move {
            qn.notify_one();
            b.recheck_device(&e, dev).await;
        });
        queued_notify.notified().await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        (guard, recheck_task)
    }

    async fn assert_queued_recheck_rereads_tighten_disable_and_unsync() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst1: IpAddr = "93.184.216.131".parse().unwrap();

        let setup = || async {
            let cfg = test_bypass_cfg(true, true);
            let (dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-queued", dev, src1, dst1, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src1, &[(dst1, 1800)]).await;
            (dir, edge, bypass, backend, now)
        };

        // (a) Policy tightens max_duration while queued behind `ops`.
        {
            let (_dir, edge, bypass, mut backend, now) = setup().await;
            let (guard, recheck_task) = queue_device_recheck_behind_ops(&edge, &bypass, dev).await;
            edge.active.store(Arc::new(active(short_bypass_runtime(240))));
            drop(guard);

            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("tightened expansion emits Ensure")
                .unwrap();
            assert!(op.is_ensure());
            assert_eq!(op.key(), v4_pair_key(src_new, dst1));
            assert!(
                op.timeout_s() <= 245,
                "queued recheck must obey newly activated 240s max_duration, got {}s",
                op.timeout_s()
            );
            op.ack_ok();
            recheck_task.await.unwrap();
            while let Ok(op) = backend.try_recv() {
                if op.is_ensure() {
                    assert!(op.timeout_s() <= 245);
                }
                op.ack_ok();
            }
            assert!(edge.allows.list()[0].expires_at <= now + SignedDuration::from_secs(245));
        }

        // (b) Policy disables bypass while queued behind `ops`.
        {
            let (_dir, edge, bypass, mut backend, _now) = setup().await;
            let (guard, recheck_task) = queue_device_recheck_behind_ops(&edge, &bypass, dev).await;
            let rt_off = Arc::new(DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap());
            edge.active.store(Arc::new(active(rt_off)));
            drop(guard);

            recheck_task.await.unwrap();
            while let Ok(op) = backend.try_recv() {
                assert!(
                    !op.is_ensure(),
                    "disabled policy while queued must emit ZERO Ensure grants"
                );
                op.ack_ok();
            }
            assert!(edge.allows.list().is_empty());
        }

        // (c) Clock unsyncs while queued behind `ops`.
        {
            let (_dir, edge, bypass, mut backend, _now) = setup().await;
            let (guard, recheck_task) = queue_device_recheck_behind_ops(&edge, &bypass, dev).await;
            edge.clock.set(false);
            drop(guard);

            recheck_task.await.unwrap();
            // No lease can be judged then: what was open closes, and nothing opens.
            let op = backend.try_recv().expect("the open entry closes");
            assert!(op.is_delete() && op.key() == v4_pair_key(src1, dst1));
            op.ack_ok();
            assert!(backend.try_recv().is_err(), "nothing opens");
            assert!(
                bypass.skipped.load(Ordering::SeqCst),
                "unsynced clock while queued must arm skipped flag"
            );
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);
        }
    }

    async fn start_two_allow_catchup_at_first_barrier(
        a2_dur: i64,
    ) -> (
        tempfile::TempDir,
        Arc<Edge>,
        Arc<Bypass>,
        crate::firewall::ManualFastBackend,
        tokio::task::JoinHandle<()>,
        crate::firewall::ManualFastOp,
        IpAddr,
        IpAddr,
    ) {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst1: IpAddr = "93.184.216.131".parse().unwrap();
        let dst2: IpAddr = "93.184.216.132".parse().unwrap();

        let cfg = test_bypass_cfg(true, true);
        let (dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-mid-1", dev, src1, dst1, now, 1800))
            .unwrap();
        edge.allows
            .upsert(test_ip_allow("a-mid-2", dev, src1, dst2, now, a2_dur))
            .unwrap();
        seed_initial_grants(
            &edge,
            &mut backend,
            dev,
            src1,
            &[(dst1, 1800), (dst2, a2_dur as u64)],
        )
        .await;

        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let recheck_task = tokio::spawn(async move { b.recheck(&e, Scope::CatchUp).await });
        let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("first allow emits Ensure")
            .unwrap();
        assert!(op1.is_ensure());
        let first_dst = op1.key().dst;
        let second_dst = if first_dst == dst1 { dst2 } else { dst1 };
        (
            dir,
            edge,
            bypass,
            backend,
            recheck_task,
            op1,
            first_dst,
            second_dst,
        )
    }

    async fn assert_mid_wait_multi_allow_rereads_state() {
        let dev = "aa:bb:cc:dd:ee:01";
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst1: IpAddr = "93.184.216.131".parse().unwrap();
        let dst2: IpAddr = "93.184.216.132".parse().unwrap();

        // (a) Policy tightens + wall clock advances across earlier allow's ack wait.
        {
            let (_dir, edge, bypass, mut backend, recheck_task, op1, first_dst, second_dst) =
                start_two_allow_catchup_at_first_barrier(1800).await;
            bypass.clock_skew_s.store(100, Ordering::SeqCst);
            edge.active.store(Arc::new(active(short_bypass_runtime(200))));
            op1.ack_ok();

            let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("second allow emits Ensure with tightened policy")
                .unwrap();
            assert!(op2.is_ensure());
            assert_eq!(op2.key(), v4_pair_key(src_new, second_dst));
            assert!(
                op2.timeout_s() <= 205,
                "second allow must re-read tightened 200s max_duration after earlier ack, got {}s",
                op2.timeout_s()
            );
            op2.ack_ok();
            recheck_task.await.unwrap();
            let mut saw_first_retime = false;
            while let Ok(op) = backend.try_recv() {
                if op.is_ensure() && op.key() == v4_pair_key(src_new, first_dst) && op.timeout_s() <= 205 {
                    saw_first_retime = true;
                }
                op.ack_ok();
            }
            assert!(
                saw_first_retime,
                "first allow must also be retimed down after mid-wait policy tightening"
            );
        }

        // (b) Policy disables across earlier allow's ack wait.
        {
            let (_dir, edge, _bypass, mut backend, recheck_task, op1, first_dst, _second_dst) =
                start_two_allow_catchup_at_first_barrier(1800).await;
            let rt_off = Arc::new(DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap());
            edge.active.store(Arc::new(active(rt_off)));
            op1.ack_ok();
            recheck_task.await.unwrap();
            let mut saw_first_delete = false;
            while let Ok(op) = backend.try_recv() {
                assert!(
                    !op.is_ensure(),
                    "mid-wait policy disable must NOT emit any Ensure for second allow"
                );
                if op.is_delete() && op.key() == v4_pair_key(src_new, first_dst) {
                    saw_first_delete = true;
                }
                op.ack_ok();
            }
            assert!(
                saw_first_delete,
                "mid-wait policy disable must revoke first allow's newly granted key"
            );
            assert!(edge.allows.list().is_empty());
        }

        // The same across the second allow's: both new keys go.
        {
            let (_dir, edge, _bypass, mut backend, recheck_task, op1, first_dst, second_dst) =
                start_two_allow_catchup_at_first_barrier(1800).await;
            op1.ack_ok();
            let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("second allow emits Ensure")
                .unwrap();
            let rt_off = DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap();
            edge.active.store(Arc::new(active(Arc::new(rt_off))));
            op2.ack_ok();
            recheck_task.await.unwrap();
            for dst in [first_dst, second_dst] {
                assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, dst)));
            }
            assert!(edge.allows.list().is_empty());
        }

        // (c) Second allow expires across earlier allow's ack wait.
        {
            let (_dir, edge, bypass, mut backend, recheck_task, op1, _first_dst, second_dst) =
                start_two_allow_catchup_at_first_barrier(120).await;
            bypass.clock_skew_s.store(150, Ordering::SeqCst);
            op1.ack_ok();
            if second_dst == dst2 {
                recheck_task.await.unwrap();
                assert!(
                    backend.try_recv().is_err(),
                    "expired second allow must emit ZERO Ensure grants after earlier wait"
                );
                assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, dst2)));
            } else {
                let op2 = backend.recv().await.unwrap();
                assert_eq!(op2.key(), v4_pair_key(src_new, dst1));
                assert!(op2.timeout_s() <= 1655);
                op2.ack_ok();
                recheck_task.await.unwrap();
            }
        }

        // (d) Clock loses sync across earlier allow's ack wait.
        {
            let (_dir, edge, bypass, mut backend, recheck_task, op1, first_dst, second_dst) =
                start_two_allow_catchup_at_first_barrier(1800).await;
            edge.clock.set(false);
            op1.ack_ok();
            recheck_task.await.unwrap();
            let mut saw_first_comp_delete = false;
            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key(),
                    v4_pair_key(src_new, second_dst),
                    "mid-wait clock unsync must prevent Ensure for second allow"
                );
                // Those open before close too: no lease can be judged without the clock.
                assert!(op.is_delete());
                saw_first_comp_delete |= op.key() == v4_pair_key(src_new, first_dst);
                op.ack_ok();
            }
            assert!(
                saw_first_comp_delete,
                "mid-wait clock unsync must compensate first allow's newly granted key"
            );
            assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, first_dst)));
            assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, second_dst)));
            assert!(bypass.skipped.load(Ordering::SeqCst));
        }
    }

    async fn assert_per_source_grant_time_checks() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_a: IpAddr = "192.168.1.31".parse().unwrap();
        let src_b: IpAddr = "192.168.1.32".parse().unwrap();
        let src_c: IpAddr = "192.168.1.33".parse().unwrap();
        let dst1: IpAddr = "93.184.216.131".parse().unwrap();

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src_a, mac1), (src_b, mac1)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-persrc", dev, src1, dst1, now, 1800))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev, src1, &[(dst1, 1800)]).await;

        // Move `src_b` to `mac2` right before `src_b`'s grant-time check -> `src_b` blocked!
        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let t = tokio::spawn(async move {
            let e_hook = Arc::clone(&e);
            b.recheck_catch_up_with_source_hook(&e, move |_id, src| {
                if src == src_b {
                    e_hook
                        .neighbours
                        .replace_on(&on_br0(&[(src1, mac1), (src_a, mac1), (src_b, mac2)]));
                }
            })
            .await;
        });
        let op_a = backend.recv().await.unwrap();
        assert_eq!(op_a.key(), v4_pair_key(src_a, dst1));
        op_a.ack_ok();
        t.await.unwrap();
        assert!(backend.try_recv().is_err());
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_b, dst1)));

        // Tighten `max_duration` to 180s right before `src_c`'s grant-time check -> `src_c`
        // granted with <= 185s TTL!
        edge.neighbours.replace_on(&on_br0(&[
            (src1, mac1),
            (src_a, mac1),
            (src_b, mac2),
            (src_c, mac1),
        ]));
        let rt_180 = short_bypass_runtime(180);
        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let t = tokio::spawn(async move {
            let e_hook = Arc::clone(&e);
            b.recheck_catch_up_with_source_hook(&e, move |_id, src| {
                if src == src_c {
                    e_hook.active.store(Arc::new(active(Arc::clone(&rt_180))));
                }
            })
            .await;
        });
        let op_c = backend.recv().await.unwrap();
        assert_eq!(op_c.key(), v4_pair_key(src_c, dst1));
        assert!(
            op_c.timeout_s() <= 185,
            "grant-time policy re-read must clamp src_c TTL to <= 185s, got {}s",
            op_c.timeout_s()
        );
        op_c.ack_ok();
        t.await.unwrap();
        while let Ok(op) = backend.try_recv() {
            op.ack_ok();
        }
    }

    #[tokio::test]
    async fn queued_recheck_and_mid_wait_entries_reread_policy_clock_and_remaining_lifetime_at_grant_time() {
        assert_queued_recheck_rereads_tighten_disable_and_unsync().await;
        assert_mid_wait_multi_allow_rereads_state().await;
        assert_per_source_grant_time_checks().await;
    }

    async fn assert_startup_replay_waits_for_readiness_order(label: &str, policy_first: bool) {
        use crate::edge::ActiveState;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_pre_sub: IpAddr = "192.168.1.20".parse().unwrap();
        let dst_ext: IpAddr = "93.184.216.141".parse().unwrap();
        let dst_local: IpAddr = "93.184.216.142".parse().unwrap();

        let mut cfg_short = test_bypass_cfg(true, true);
        cfg_short
            .profiles
            .get_mut("lan")
            .unwrap()
            .temporary_allows
            .max_duration = picket_api::duration::DurationStr::secs(300);
        let (_dir, edge, bypass, rt_short) = build_offline_test_edge(&cfg_short);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg_short, &br0_ingress(&edge, &cfg_short))
            .expect("manual backend available");
        edge.active.store(Arc::new(ActiveState::default()));
        edge.neighbours
            .replace_on(&on_br0(&[(src1, mac1), (src_pre_sub, mac1)]));

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-replay-keep", dev, src1, dst_ext, now, 1800))
            .unwrap();
        edge.allows
            .upsert(test_ip_allow("a-replay-local", dev, src1, dst_local, now, 1800))
            .unwrap();

        let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        // Helper finishes seeding and requests startup replay BEFORE policy or complete inventory
        // is ready!
        edge.fw.request_replay();
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            bypass.replays_completed.load(Ordering::SeqCst),
            0,
            "{label}: replay must wait until policy and complete inventory are ready"
        );
        assert!(
            backend.try_recv().is_err(),
            "{label}: no premature replay Ensure before readiness"
        );

        let make_complete_tbl = || {
            let mut t = br0_table();
            t.addrs.insert(dst_local, 2);
            t
        };

        if policy_first {
            edge.active.store(Arc::new(active(Arc::clone(&rt_short))));
            bypass.recheck_all(&edge).await;
            edge.dns
                .interfaces
                .set_with_local_uncertainty(make_complete_tbl(), true);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.replays_completed.load(Ordering::SeqCst),
                0,
                "{label}: truncated inventory must hold replay"
            );
            assert!(backend.try_recv().is_err());
            edge.dns
                .interfaces
                .set_with_local_uncertainty(make_complete_tbl(), false);
        } else {
            edge.dns
                .interfaces
                .set_with_local_uncertainty(make_complete_tbl(), false);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.replays_completed.load(Ordering::SeqCst),
                0,
                "{label}: complete inventory without active policy must hold replay"
            );
            assert!(backend.try_recv().is_err());
            edge.active.store(Arc::new(active(Arc::clone(&rt_short))));
            bypass.recheck_all(&edge).await;
        }

        // Once both are ready, startup catch-up runs FIRST (shortening to <= 300s and expanding
        // `src_pre_sub`), THEN replay runs SECOND (replaying only surviving shortened non-local
        // allows, NEVER `dst_local` and NEVER 1800s!).
        let drain_and_check = |backend: &mut crate::firewall::ManualFastBackend| {
            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key().dst,
                    dst_local,
                    "{label}: known-local allow target must NEVER be replayed or expanded"
                );
                if op.is_ensure() {
                    assert!(
                        op.timeout_s() <= 305,
                        "{label}: replay/expansion must use shortened 300s expiry, got {}s for {:?}",
                        op.timeout_s(),
                        op.key()
                    );
                }
                op.ack_ok();
            }
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while bypass.catchups_completed.load(Ordering::SeqCst) < 1
            || bypass.replays_completed.load(Ordering::SeqCst) < 1
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{label}: timed out waiting for startup catch-up + replay"
            );
            drain_and_check(&mut backend);
            tokio::task::yield_now().await;
        }
        drain_and_check(&mut backend);
        assert!(edge.fw.holds_allow(dev, &v4_pair_key(src1, dst_ext)));
        assert!(edge.fw.holds_allow(dev, &v4_pair_key(src_pre_sub, dst_ext)));
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst_local)));
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_pre_sub, dst_local)));
        rechecks_task.abort();
    }

    async fn assert_disabled_policy_revokes_before_startup_replay() {
        use crate::edge::ActiveState;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst_ext: IpAddr = "93.184.216.141".parse().unwrap();

        let cfg_off = test_bypass_cfg(false, true);
        let (_dir, edge, bypass, rt_off) = build_offline_test_edge(&cfg_off);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg_off, &br0_ingress(&edge, &cfg_off))
            .expect("manual backend available");
        edge.active.store(Arc::new(ActiveState::default()));
        edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-replay-revoked", dev, src1, dst_ext, now, 1800))
            .unwrap();

        let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        edge.fw.request_replay();
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert!(backend.try_recv().is_err());

        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.active.store(Arc::new(active(rt_off)));
        bypass.notify_policy_ready();

        tokio::time::timeout(Duration::from_secs(2), async {
            while bypass.replays_completed.load(Ordering::SeqCst) < 1 {
                while let Ok(op) = backend.try_recv() {
                    assert!(
                        !op.is_ensure(),
                        "revoked allow must NEVER be replayed by startup helper replay"
                    );
                    op.ack_ok();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("replay finishes after revocation");
        assert!(edge.allows.list().is_empty());
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst_ext)));
        rechecks_task.abort();
    }

    #[tokio::test]
    async fn startup_helper_replay_waits_for_both_readiness_orders_and_replays_only_surviving_shortened_non_local_allows()
     {
        assert_startup_replay_waits_for_readiness_order("replay_policy_first_then_inventory", true).await;
        assert_startup_replay_waits_for_readiness_order("replay_inventory_first_then_policy", false).await;
        assert_disabled_policy_revokes_before_startup_replay().await;
    }

    #[tokio::test]
    async fn startup_expansion_survives_temporarily_unavailable_helper_and_recovers_without_busy_retries() {
        use crate::edge::ActiveState;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.25".parse().unwrap();
        let src_moved: IpAddr = "192.168.1.26".parse().unwrap();
        let dst1: IpAddr = "93.184.216.151".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        };

        // 1. Helper disconnected at startup (`set_connected(false)`) when policy & complete
        //    inventory become ready: startup catch-up still enforces shortening immediately,
        //    re-arms bounded `deferred_helper_expansion` without busy retries while down, and
        //    expands + persists `src_new` once helper reconnects!
        {
            let mut cfg_short = test_bypass_cfg(true, true);
            cfg_short
                .profiles
                .get_mut("lan")
                .unwrap()
                .temporary_allows
                .max_duration = picket_api::duration::DurationStr::secs(600);
            let (_dir, edge, bypass, rt_short) = build_offline_test_edge(&cfg_short);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg_short, &br0_ingress(&edge, &cfg_short))
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours.replace(&[(src1, mac1), (src_new, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(StoredAllow {
                    allow_id: "a-helper-down".into(),
                    kind: AllowKind::Ip,
                    device: dev.into(),
                    device_name: None,
                    source_addr: src1.to_string(),
                    target: dst1.to_string(),
                    subdomains: None,
                    block_id: None,
                    profile: None,
                    block_time: None,
                    block_ttl: None,
                    addresses: vec![src1.to_string()],
                    created_at: now,
                    expires_at: now + SignedDuration::from_secs(1800),
                    extra: Default::default(),
                })
                .unwrap();
            // Seed already-held `src1 -> dst1`, then mark helper disconnected!
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                let op = backend.recv().await.unwrap();
                op.ack_ok();
                t.await.unwrap().unwrap();
            }
            backend.set_connected(false);

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.active.store(Arc::new(active(rt_short)));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // Startup catch-up runs once: shortens `expires_at` to <= 605s, does NOT lose
            // unpersisted `src_new`, and arms `deferred_helper_expansion`.
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                    while let Ok(op) = backend.try_recv() {
                        assert_ne!(op.key(), pair_key(src_new, dst1));
                        op.ack_ok();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("startup catch-up runs while helper is down");
            while let Ok(op) = backend.try_recv() {
                assert_ne!(op.key(), pair_key(src_new, dst1));
                op.ack_ok();
            }
            assert!(!bypass.startup_catch_up.load(Ordering::SeqCst));
            assert!(
                bypass.deferred_helper_epoch_for_test().is_some(),
                "unavailable helper must re-arm deferred_helper_epoch for unpersisted src_new"
            );
            assert!(edge.allows.list()[0].expires_at <= now + SignedDuration::from_secs(605));
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);

            // Repeated inventory refreshes and `recheck_all` while helper stays down must NOT
            // busy-retry!
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            bypass.recheck_all(&edge).await;
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.catchups_completed.load(Ordering::SeqCst),
                1,
                "must NOT busy-retry while helper remains disconnected"
            );
            assert!(backend.try_recv().is_err());

            // Helper reconnects (`set_connected(true)`) -> triggers ONE recovery catch-up!
            backend.set_connected(true);
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("helper recovery must expand unpersisted src_new")
                .unwrap();
            assert!(op.is_ensure());
            assert_eq!(op.key(), pair_key(src_new, dst1));
            assert!(op.timeout_s() <= 605);
            op.ack_ok();

            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("helper recovery catch-up completes");
            assert!(bypass.deferred_helper_epoch_for_test().is_none());
            assert!(edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert!(edge.allows.list()[0].addresses.contains(&src_new.to_string()));

            // Subsequent low-fill status reports and inventory refreshes do NOT trigger extra catch-ups.
            edge.fw.note_fill_for_test(&[picket_api::helper::SetStatus {
                name: "picket4".into(),
                entries: 10,
                max: 100,
            }]);
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 2);
            rechecks_task.abort();
        }

        // 2. Helper connected at startup, fails transiently mid-grant (`ack_failed("set_full")`),
        //    does NOT busy-retry on unrelated refreshes or unchanged high-fill status reports;
        //    then before recovery `src_moved` moves to `mac2`, policy tightens to 240s, and
        //    inventory goes stale -> real production `note_fill` reports capacity recovery while
        //    inventory is stale (waits!) -> inventory recovers -> expands ONLY still-owned
        //    `src_new` with <= 245s TTL!
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours
                .replace(&[(src1, mac1), (src_new, mac1), (src_moved, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(StoredAllow {
                    allow_id: "a-helper-transient".into(),
                    kind: AllowKind::Ip,
                    device: dev.into(),
                    device_name: None,
                    source_addr: src1.to_string(),
                    target: dst1.to_string(),
                    subdomains: None,
                    block_id: None,
                    profile: None,
                    block_time: None,
                    block_ttl: None,
                    addresses: vec![src1.to_string()],
                    created_at: now,
                    expires_at: now + SignedDuration::from_secs(1800),
                    extra: Default::default(),
                })
                .unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                let op = backend.recv().await.unwrap();
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1), (src_moved, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.active.store(Arc::new(active(Arc::new(
                DnsRuntime::build(Arc::new(cfg)).unwrap(),
            ))));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // Fail both startup expansion attempts transiently (one via `ack_failed("set_full")`,
            // one via `ack_unreachable`).
            for _ in 0..2 {
                let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("startup expansion op")
                    .unwrap();
                assert!(op.is_ensure());
                if op.key().src == Some(src_new) {
                    op.ack_failed("set_full");
                } else {
                    op.ack_unreachable();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("failed startup catch-up completes");
            // Drain undo `Delete` ops emitted by `grant_allow`'s rollback (must see zero `Ensure`s).
            while let Ok(op) = backend.try_recv() {
                assert!(op.is_delete(), "only undo Delete ops may follow failed grants");
                op.ack_ok();
            }
            assert!(bypass.deferred_helper_epoch_for_test().is_some());
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);

            // Unrelated inventory refresh and unchanged high-fill status reports must NOT busy-retry!
            edge.fw.note_fill_for_test(&[picket_api::helper::SetStatus {
                name: "picket4".into(),
                entries: 95,
                max: 100,
            }]);
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 1);
            assert!(backend.try_recv().is_err());

            // Move `src_moved -> mac2`, tighten policy to 240s, mark inventory unavailable, then
            // report real capacity recovery via `note_fill` while inventory is unavailable (must
            // wait for inventory without losing the deferred marker!).
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1), (src_moved, mac2)]));
            let mut cfg_240 = test_bypass_cfg(true, true);
            cfg_240
                .profiles
                .get_mut("lan")
                .unwrap()
                .temporary_allows
                .max_duration = picket_api::duration::DurationStr::secs(240);
            edge.active.store(Arc::new(active(Arc::new(
                DnsRuntime::build(Arc::new(cfg_240)).unwrap(),
            ))));
            edge.dns.interfaces.mark_unavailable();
            edge.fw.note_fill_for_test(&[picket_api::helper::SetStatus {
                name: "picket4".into(),
                entries: 50,
                max: 100,
            }]);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.catchups_completed.load(Ordering::SeqCst),
                1,
                "helper recovery during stale inventory must wait without consuming deferred flag"
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_some());
            assert!(backend.try_recv().is_err());

            // Complete inventory recovers -> runs ONE catch-up expanding ONLY `src_new` with
            // <= 245s TTL (never `src_moved`)!
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("recovery catch-up expands src_new")
                .unwrap();
            assert!(op.is_ensure());
            assert_eq!(op.key(), pair_key(src_new, dst1));
            assert!(
                op.timeout_s() <= 245,
                "recovery catch-up must apply tightened 240s policy, got {}s",
                op.timeout_s()
            );
            op.ack_ok();
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 2 {
                    while let Ok(extra) = backend.try_recv() {
                        assert_ne!(extra.key().src, Some(src_moved));
                        extra.ack_ok();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("second catch-up completes");
            assert!(bypass.deferred_helper_epoch_for_test().is_none());
            assert!(edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_moved, dst1)));
            assert!(edge.allows.list()[0].addresses.contains(&src_new.to_string()));
            assert!(!edge.allows.list()[0].addresses.contains(&src_moved.to_string()));
            rechecks_task.abort();
        }
    }

    /// Deferred helper recovery preserves the earliest outstanding helper epoch with wrap-safe
    /// ordering across entries and sources (never overwritten by a later failure at a newer epoch)
    /// so healthy siblings are never starved and quiet periods produce zero busy retries.
    #[tokio::test]
    async fn deferred_helper_preserves_earliest_epoch_across_entries_sources_and_wrap() {
        use crate::edge::ActiveState;
        use picket_api::helper::SetStatus;

        assert!(epoch_earlier(u64::MAX, 0));
        assert!(!epoch_earlier(0, u64::MAX));
        assert!(!epoch_earlier(42, 42));
        assert_eq!(earliest_epoch(u64::MAX, 0), u64::MAX);
        assert_eq!(earliest_epoch(0, u64::MAX), u64::MAX);
        assert_eq!(earliest_epoch(u64::MAX - 2, 1), u64::MAX - 2);

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let dev = "aa:bb:cc:dd:ee:41";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_a: IpAddr = "192.168.1.21".parse().unwrap();
        let src_b: IpAddr = "192.168.1.22".parse().unwrap();
        let dst1: IpAddr = "93.184.216.141".parse().unwrap();
        let dst2: IpAddr = "93.184.216.142".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        };
        let make_allow = |id: &str, dst: IpAddr, now: Timestamp| StoredAllow {
            allow_id: id.into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: dst.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(1800),
            extra: Default::default(),
        };

        // 1. Intervening epoch advance across two entries (wrapping `u64::MAX -> 0`):
        //    Allow 1 fails at `u64::MAX`; capacity recovers (epoch -> 0) before Allow 2 fails at
        //    `0`. Earliest epoch (`u64::MAX`) is preserved, waking ONCE so healthy Allow 1
        //    succeeds while still-failing Allow 2 records `0` with zero quiet-period retries.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours.replace(&[(src1, mac1), (src_a, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-first", dst1, now)).unwrap();
            edge.allows.upsert(make_allow("a-second", dst2, now)).unwrap();
            for dst in [dst1, dst2] {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }
            edge.fw.set_helper_ready_epoch_for_test(u64::MAX);

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_a, mac1)]));
            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.active.store(Arc::new(active(rt_on)));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // First entry (`dst1`) samples `u64::MAX`. While its ack is held, real `note_fill`
            // capacity recovery wraps the helper epoch `u64::MAX -> 0`!
            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("first entry op")
                .unwrap();
            assert!(op1.is_ensure());
            let first_dst = op1.key().dst;
            let second_dst = if first_dst == dst1 { dst2 } else { dst1 };
            edge.fw.note_fill_for_test(&[SetStatus {
                name: "picket4".into(),
                entries: 95,
                max: 100,
            }]);
            edge.fw.note_fill_for_test(&[SetStatus {
                name: "picket4".into(),
                entries: 50,
                max: 100,
            }]);
            assert_eq!(edge.fw.helper_ready_epoch(), 0);
            op1.ack_failed("set_full");

            // Drain undo Delete for first entry, then receive second entry's Ensure (sampled at
            // epoch 0) and fail it too!
            let op2 = loop {
                let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("second entry op")
                    .unwrap();
                if op.is_delete() {
                    op.ack_ok();
                    continue;
                }
                assert_eq!(op.key().dst, second_dst);
                break op;
            };
            op2.ack_failed("set_full");

            // CatchUp #1 preserves `Some(u64::MAX)` and IMMEDIATELY wakes CatchUp #2 so the
            // healthy first sibling succeeds while the second still fails at epoch 0.
            let mut saw_first_retry = false;
            let mut saw_second_retry = false;
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 2 {
                    match backend.try_recv() {
                        Ok(op) if op.is_delete() => op.ack_ok(),
                        Ok(op) if op.is_ensure() && op.key().dst == first_dst => {
                            saw_first_retry = true;
                            op.ack_ok();
                        }
                        Ok(op) if op.is_ensure() && op.key().dst == second_dst => {
                            saw_second_retry = true;
                            op.ack_failed("set_full");
                        }
                        Ok(op) => op.ack_ok(),
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await
            .expect("second catch-up completes and rescues healthy sibling");
            while let Ok(op) = backend.try_recv() {
                assert!(op.is_delete());
                op.ack_ok();
            }
            assert!(saw_first_retry && saw_second_retry);
            assert!(edge.fw.holds_allow(dev, &pair_key(src_a, first_dst)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_a, second_dst)));
            assert_eq!(bypass.deferred_helper_epoch_for_test(), Some(0));

            // Quiet period + unchanged high status report -> ZERO retries!
            edge.fw.note_fill_for_test(&[SetStatus {
                name: "picket4".into(),
                entries: 95,
                max: 100,
            }]);
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 2);
            assert!(backend.try_recv().is_err());

            // Real capacity recovery (epoch 0 -> 1) retries ONCE and expands second sibling.
            edge.fw.note_fill_for_test(&[SetStatus {
                name: "picket4".into(),
                entries: 40,
                max: 100,
            }]);
            let op3 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("third catch-up expands second sibling")
                .unwrap();
            assert!(op3.is_ensure());
            assert_eq!(op3.key(), pair_key(src_a, second_dst));
            op3.ack_ok();
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 3 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("third catch-up completes");
            assert!(bypass.deferred_helper_epoch_for_test().is_none());
            assert!(edge.fw.holds_allow(dev, &pair_key(src_a, second_dst)));
            rechecks_task.abort();
        }

        // 2. Intervening epoch advance across two sources (`src_a`, `src_b`) of ONE allow,
        //    wrapping `u64::MAX -> 0`: `SourceGrantOutcome::DeferredHelper` combining preserves
        //    earliest epoch `u64::MAX` rather than overwriting it with `0`.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_a, mac1), (src_b, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-multisrc", dst1, now)).unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }
            edge.fw.set_helper_ready_epoch_for_test(u64::MAX);

            let seen_first = Arc::new(AtomicBool::new(false));
            let (b, e, e_hook, sf) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&edge),
                Arc::clone(&seen_first),
            );
            let task = tokio::spawn(async move {
                b.recheck_catch_up_with_source_hook(&e, move |_, _| {
                    // Advance epoch `u64::MAX -> 0` between the two source futures!
                    if sf.swap(true, Ordering::SeqCst) {
                        e_hook.fw.note_fill_for_test(&[SetStatus {
                            name: "picket4".into(),
                            entries: 95,
                            max: 100,
                        }]);
                        e_hook.fw.note_fill_for_test(&[SetStatus {
                            name: "picket4".into(),
                            entries: 50,
                            max: 100,
                        }]);
                    }
                })
                .await;
            });
            for _ in 0..2 {
                let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("source expansion op")
                    .unwrap();
                assert!(op.is_ensure());
                op.ack_failed("set_full");
            }
            task.await.unwrap();
            while let Ok(op) = backend.try_recv() {
                assert!(op.is_delete());
                op.ack_ok();
            }
            assert_eq!(edge.fw.helper_ready_epoch(), 0);
            assert_eq!(
                bypass.deferred_helper_epoch_for_test(),
                Some(u64::MAX),
                "combining DeferredHelper across sources must keep earliest epoch across wrap"
            );
            assert!(
                bypass.take_ready_catch_up(&edge),
                "earliest epoch u64::MAX < current epoch 0 must wake catch-up immediately"
            );
        }
    }

    /// Expansion settlement re-checks destination locality/inventory, per-source ownership, clock
    /// sync, expiry, and governing policy AFTER awaiting helper acks and BEFORE persisting
    /// `n.addresses`, compensating ONLY invalidated new keys while leaving sibling grants intact.
    #[tokio::test]
    async fn expansion_settlement_rechecks_locality_inventory_ownership_clock_expiry_and_policy_while_ack_held()
     {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:51").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:52").unwrap();
        let dev = "aa:bb:cc:dd:ee:51";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.25".parse().unwrap();
        let src_sib: IpAddr = "192.168.1.26".parse().unwrap();
        let dst1: IpAddr = "93.184.216.151".parse().unwrap();
        let dst_sib: IpAddr = "93.184.216.152".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src),
            dst,
        };
        let make_allow = |id: &str, dst: IpAddr, now: Timestamp, dur_s: i64| StoredAllow {
            allow_id: id.into(),
            kind: AllowKind::Ip,
            device: dev.into(),
            device_name: None,
            source_addr: src1.to_string(),
            target: dst.to_string(),
            subdomains: None,
            block_id: None,
            profile: None,
            block_time: None,
            block_ttl: None,
            addresses: vec![src1.to_string()],
            created_at: now,
            expires_at: now + SignedDuration::from_secs(dur_s),
            extra: Default::default(),
        };

        // 1. Destination turns known-local while ack is held -> compensated (`Delete`), NOT
        //    stored, NOT deferred; sibling allow remains completely untouched.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-loc", dst1, now, 1800)).unwrap();
            edge.allows
                .upsert(make_allow("a-sib", dst_sib, now, 1800))
                .unwrap();
            for (s, d) in [(src1, dst1), (src1, dst_sib), (src_new, dst_sib)] {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[s], d, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }
            // Mark `a-sib` as already listing `src_new` so only `a-loc` expands.
            let mut sib = edge
                .allows
                .list()
                .into_iter()
                .find(|a| a.allow_id == "a-sib")
                .unwrap();
            sib.addresses.push(src_new.to_string());
            edge.allows.upsert(sib).unwrap();

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("dst1 expansion ensure")
                .unwrap();
            assert!(op.is_ensure() && op.key() == pair_key(src_new, dst1));
            // Flip `dst1` to a known-local interface address WHILE its ack is held!
            let mut tbl = br0_table();
            tbl.addrs.insert(dst1, 2);
            edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
            op.ack_ok();
            task.await.unwrap();

            let comp = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("invalidated local grant must be compensated with Delete")
                .unwrap();
            assert!(comp.is_delete() && comp.key() == pair_key(src_new, dst1));
            comp.ack_ok();
            assert!(backend.try_recv().is_err());
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert!(edge.fw.holds_allow(dev, &pair_key(src_new, dst_sib)));
            assert!(edge.fw.holds_allow(dev, &pair_key(src1, dst1)));
            let stored = edge
                .allows
                .list()
                .into_iter()
                .find(|a| a.allow_id == "a-loc")
                .unwrap();
            assert_eq!(stored.addresses, vec![src1.to_string()]);
            assert!(
                !bypass.deferred_expansion.load(Ordering::SeqCst),
                "known-local target must NOT arm deferred expansion"
            );
        }

        // 2. Inventory turns unavailable OR truncated while ack is held -> compensated (`Delete`),
        //    NOT stored, armed for bounded recovery -> fresh complete inventory recovers via
        //    `run_rechecks`!
        for truncated in [false, true] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-unc", dst1, now, 1800)).unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("ensure before inventory flip")
                .unwrap();
            assert!(op.is_ensure() && op.key() == pair_key(src_new, dst1));
            if truncated {
                edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
            } else {
                edge.dns.interfaces.mark_unavailable();
            }
            op.ack_ok();
            task.await.unwrap();

            let comp = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("uncertain settlement must compensate with Delete")
                .unwrap();
            assert!(comp.is_delete() && comp.key() == pair_key(src_new, dst1));
            comp.ack_ok();
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);
            assert!(bypass.deferred_expansion.load(Ordering::SeqCst));

            // Clear startup_catch_up so recovery is proven to come from `deferred_expansion`.
            bypass.startup_catch_up.store(false, Ordering::SeqCst);
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            let rec = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("complete inventory recovery must expand deferred allow")
                .unwrap();
            assert!(rec.is_ensure() && rec.key() == pair_key(src_new, dst1));
            rec.ack_ok();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !edge.allows.list()[0].addresses.contains(&src_new.to_string()) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("recovery persists src_new");
            assert!(edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            rechecks.abort();
        }

        // 3. Source `src_new` moves to `mac2` while acks are held alongside valid sibling source
        //    `src_sib` on the same allow -> ONLY `src_new` is compensated, `src_sib` is retained!
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1), (src_sib, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-move", dst1, now, 1800)).unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });
            let op_a = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .unwrap()
                .unwrap();
            let op_b = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(op_a.is_ensure() && op_b.is_ensure());
            // Move `src_new -> mac2` while BOTH acks are held; keep `src_sib` on `mac1`!
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac2), (src_sib, mac1)]));
            op_a.ack_ok();
            op_b.ack_ok();
            task.await.unwrap();

            let comp = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("moved source must be compensated with Delete")
                .unwrap();
            assert!(comp.is_delete() && comp.key() == pair_key(src_new, dst1));
            comp.ack_ok();
            assert!(backend.try_recv().is_err());
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert!(edge.fw.holds_allow(dev, &pair_key(src_sib, dst1)));
            assert!(edge.fw.holds_allow(dev, &pair_key(src1, dst1)));
            let addrs = edge.allows.list()[0].addresses.clone();
            assert!(addrs.contains(&src_sib.to_string()));
            assert!(!addrs.contains(&src_new.to_string()));
        }

        // 4. Clock unsyncs while ack is held -> compensated, NOT stored, `skipped` armed ->
        //    re-syncing clock recovers via `run_rechecks`.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-clk", dst1, now, 1800)).unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .unwrap()
                .unwrap();
            edge.clock.set(false);
            op.ack_ok();
            task.await.unwrap();

            let comp = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("clock unsync at settlement must compensate with Delete")
                .unwrap();
            assert!(comp.is_delete() && comp.key() == pair_key(src_new, dst1));
            comp.ack_ok();
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            let closed = backend
                .try_recv()
                .expect("no lease can be judged: src1 closes too");
            assert!(closed.is_delete() && closed.key() == pair_key(src1, dst1));
            closed.ack_ok();
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);
            assert!(bypass.skipped.load(Ordering::SeqCst));

            bypass.startup_catch_up.store(false, Ordering::SeqCst);
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.clock.set(true);
            let mut opened = Vec::new();
            for _ in 0..2 {
                let rec = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("clock re-sync must open src1 again and recover the expansion")
                    .unwrap();
                assert!(rec.is_ensure());
                opened.push(rec.key().src);
                rec.ack_ok();
            }
            opened.sort_unstable();
            assert_eq!(opened, [Some(src1), Some(src_new)]);
            tokio::time::timeout(Duration::from_secs(2), async {
                while !edge.allows.list()[0].addresses.contains(&src_new.to_string()) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("clock recovery persists src_new");
            rechecks.abort();
        }

        // 5. Allow expires while ack is held -> compensated (`Delete`), NOT stored, NOT deferred.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-exp", dst1, now, 60)).unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 60).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .unwrap()
                .unwrap();
            bypass.clock_skew_s.store(120, Ordering::SeqCst);
            op.ack_ok();
            task.await.unwrap();

            let comp = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("expired settlement must compensate with Delete")
                .unwrap();
            assert!(comp.is_delete() && comp.key() == pair_key(src_new, dst1));
            comp.ack_ok();
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);
            assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            assert!(bypass.deferred_helper_epoch_for_test().is_none());
        }

        // 6. Policy disables OR tightens `max_duration` while ack is held.
        for disable in [true, false] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows.upsert(make_allow("a-pol", dst1, now, 1800)).unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                backend.recv().await.unwrap().ack_ok();
                t.await.unwrap().unwrap();
            }

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });
            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(op.is_ensure() && op.key() == pair_key(src_new, dst1));
            let mut next_cfg = test_bypass_cfg(true, true);
            if disable {
                next_cfg.profiles.get_mut("lan").unwrap().temporary_allows.ips = false;
            } else {
                next_cfg
                    .profiles
                    .get_mut("lan")
                    .unwrap()
                    .temporary_allows
                    .max_duration = picket_api::duration::DurationStr::secs(180);
            }
            edge.active.store(Arc::new(active(Arc::new(
                DnsRuntime::build(Arc::new(next_cfg)).unwrap(),
            ))));
            op.ack_ok();
            task.await.unwrap();

            if disable {
                let mut deleted = Vec::new();
                while let Ok(d) = backend.try_recv() {
                    assert!(d.is_delete());
                    deleted.push(d.key());
                    d.ack_ok();
                }
                assert!(deleted.contains(&pair_key(src_new, dst1)));
                assert!(deleted.contains(&pair_key(src1, dst1)));
                assert!(edge.allows.list().is_empty());
                assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            } else {
                let mut retimed = Vec::new();
                while let Ok(r) = backend.try_recv() {
                    assert!(r.is_ensure());
                    assert!(
                        r.timeout_s() <= 185,
                        "tightened policy at settlement must retime down to <= 185s, got {}s",
                        r.timeout_s()
                    );
                    retimed.push(r.key());
                    r.ack_ok();
                }
                assert!(retimed.contains(&pair_key(src_new, dst1)));
                assert!(retimed.contains(&pair_key(src1, dst1)));
                let stored = &edge.allows.list()[0];
                assert!(stored.addresses.contains(&src_new.to_string()));
                assert!(stored.expires_at <= now + SignedDuration::from_secs(185));
            }
        }
    }

    /// Direct multi-entry `Bypass::change` enforces live `max_duration`, policy disable, and
    /// destination locality/inventory at grant and commit gates, preserving transactional rollback
    /// on refusal while retiming earlier granted keys when `max_duration` tightens within permitted
    /// limits.
    #[tokio::test]
    async fn direct_multi_entry_change_enforces_live_duration_policy_and_locality_at_grant_and_commit() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:61").unwrap();
        let dev = "aa:bb:cc:dd:ee:61";
        let key = DeviceKey::Mac(mac1);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst1: IpAddr = "93.184.216.161".parse().unwrap();
        let dst2: IpAddr = "93.184.216.162".parse().unwrap();
        let pair_key = |dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src1),
            dst,
        };
        let ip_entry = |dst: IpAddr, expires_at: i64| AllowEntry {
            allow_id: None,
            block_id: None,
            ip: Some(dst.to_string()),
            expires_at,
            subdomains: None,
        };
        let make_rt = |ips: bool, max_dur_s: u64| {
            let mut cfg = test_bypass_cfg(true, true);
            let ta = &mut cfg.profiles.get_mut("lan").unwrap().temporary_allows;
            ta.ips = ips;
            ta.max_duration = picket_api::duration::DurationStr::secs(max_dur_s);
            Arc::new(DnsRuntime::build(Arc::new(cfg)).unwrap())
        };

        // 1. Tightened `max_duration` while Entry 0's ack is held (still permitted!) -> Entry 1 is
        //    granted at tightened 240s, both commit at <= 245s, Entry 0 is retimed down in the
        //    firewall, acknowledged before the change returns.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let end_s = now.as_second() + 1800;

            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            let req = tokio::spawn(async move {
                b.change(
                    &e,
                    &rt,
                    &k,
                    (src1, None),
                    vec![ip_entry(dst1, end_s), ip_entry(dst2, end_s)],
                    false,
                    "extension",
                )
                .await
            });
            let op0 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Entry 0 Ensure")
                .unwrap();
            assert!(op0.is_ensure() && op0.key() == pair_key(dst1));
            assert!(op0.timeout_s() > 1700);
            edge.active.store(Arc::new(active(make_rt(true, 240))));
            op0.ack_ok();

            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Entry 1 Ensure")
                .unwrap();
            assert!(op1.is_ensure() && op1.key() == pair_key(dst2));
            assert!(
                op1.timeout_s() <= 245,
                "Entry 1 must use tightened 240s max_duration, got {}s",
                op1.timeout_s()
            );
            op1.ack_ok();

            // Entry 0's acknowledged 1800s grant is lowered before the change returns, and the
            // change waits for the helper's ack of that shortening (issue #226).
            let mut req = req;
            let retime = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Entry 0 must be retimed down before the change returns")
                .unwrap();
            assert!(retime.is_ensure() && retime.key() == pair_key(dst1));
            assert!(
                retime.timeout_s() <= 245,
                "Entry 0 retime must lower TTL to <= 245s, got {}s",
                retime.timeout_s()
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(200), &mut req)
                    .await
                    .is_err(),
                "the change must not return before the helper acknowledges the shortening"
            );
            assert!(
                edge.allows.list().is_empty(),
                "nothing is stored before the shortening is acknowledged"
            );
            retime.ack_ok();
            let views = req.await.unwrap().expect("tightened batch succeeds");
            assert_eq!(views.len(), 2);
            assert!(
                backend.try_recv().is_err(),
                "an acknowledged shortening is not sent again after the write"
            );
            for a in edge.allows.list() {
                assert!(a.expires_at <= now + SignedDuration::from_secs(245));
            }
        }

        // 1b. As 1, but the helper refuses Entry 0's shortening -> the batch is refused `503
        //     firewall`, both grants are rolled back, storage stays empty (issue #226).
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
            let end_s = Timestamp::now().as_second() + 1800;

            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            let req = tokio::spawn(async move {
                b.change(
                    &e,
                    &rt,
                    &k,
                    (src1, None),
                    vec![ip_entry(dst1, end_s), ip_entry(dst2, end_s)],
                    false,
                    "extension",
                )
                .await
            });
            let op0 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Entry 0 Ensure")
                .unwrap();
            assert!(op0.is_ensure() && op0.key() == pair_key(dst1));
            edge.active.store(Arc::new(active(make_rt(true, 240))));
            op0.ack_ok();
            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Entry 1 Ensure")
                .unwrap();
            assert!(op1.is_ensure() && op1.key() == pair_key(dst2));
            op1.ack_ok();
            let retime = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Entry 0 shortening")
                .unwrap();
            assert!(retime.is_ensure() && retime.key() == pair_key(dst1) && retime.timeout_s() <= 245);
            retime.ack_failed("boom");

            let err = req
                .await
                .unwrap()
                .expect_err("unconfirmed shortening must refuse the batch");
            assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(err.code, "firewall");
            let mut undone = Vec::new();
            for _ in 0..2 {
                let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("rollback Delete")
                    .unwrap();
                assert!(op.is_delete(), "rollback must delete the new pairs");
                undone.push(op.key());
                op.ack_ok();
            }
            assert!(undone.contains(&pair_key(dst1)) && undone.contains(&pair_key(dst2)));
            assert!(edge.allows.list().is_empty());
            assert!(!edge.fw.holds_allow(dev, &pair_key(dst1)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(dst2)));
        }

        // 2. Commit-gate refusal while the LAST IP entry's ack is held:
        //    `zero_duration`, `disable_policy`, `turn_local`, `turn_uncertain` all roll back
        //    transactionally with unchanged storage.
        for case in ["zero_duration", "disable_policy", "turn_local", "turn_uncertain"] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let end_s = now.as_second() + 1800;

            let before_ids: Vec<String> = edge.allows.list().into_iter().map(|a| a.allow_id).collect();

            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            let req = tokio::spawn(async move {
                b.change(
                    &e,
                    &rt,
                    &k,
                    (src1, None),
                    vec![ip_entry(dst1, end_s)],
                    false,
                    "extension",
                )
                .await
            });
            let op0 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("single IP entry Ensure")
                .unwrap();
            assert!(op0.is_ensure() && op0.key() == pair_key(dst1));

            match case {
                "zero_duration" => {
                    edge.active.store(Arc::new(active(make_rt(true, 0))));
                }
                "disable_policy" => {
                    edge.active.store(Arc::new(active(make_rt(false, 3600))));
                }
                "turn_local" => {
                    let mut tbl = br0_table();
                    tbl.addrs.insert(dst1, 2);
                    edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
                }
                "turn_uncertain" => {
                    edge.dns.interfaces.mark_unavailable();
                }
                _ => unreachable!(),
            }
            op0.ack_ok();

            let err = req
                .await
                .unwrap()
                .expect_err("commit gate must refuse invalidated batch");
            match case {
                "zero_duration" | "disable_policy" => {
                    assert_eq!(err.status, StatusCode::FORBIDDEN);
                    assert_eq!(err.code, "forbidden");
                }
                "turn_local" | "turn_uncertain" => {
                    assert_eq!(err.status, StatusCode::CONFLICT);
                    assert_eq!(err.code, "not_blocked");
                }
                _ => unreachable!(),
            }
            let undo = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("commit-gate refusal must roll back granted key")
                .unwrap();
            assert!(undo.is_delete() && undo.key() == pair_key(dst1));
            undo.ack_ok();
            assert!(!edge.fw.holds_allow(dev, &pair_key(dst1)));
            let after_ids: Vec<String> = edge.allows.list().into_iter().map(|a| a.allow_id).collect();
            assert_eq!(after_ids, before_ids, "storage must stay unchanged for {case}");
        }
    }

    /// Grants a later re-check capped are shortened one after another, each from the committed
    /// end as it stands when its shortening is sent: a key whose turn comes after earlier acks
    /// took time gets only what is left, and one whose end has passed by then is deleted
    /// (issue #247).
    #[tokio::test]
    async fn sequential_post_cap_shortenings_measure_each_key_from_the_committed_end() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:62").unwrap();
        let dev = "aa:bb:cc:dd:ee:62";
        let key = DeviceKey::Mac(mac1);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dsts: [IpAddr; 3] = [
            "93.184.216.171".parse().unwrap(),
            "93.184.216.172".parse().unwrap(),
            "93.184.216.173".parse().unwrap(),
        ];
        let pair_key = |dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(src1),
            dst,
        };
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let end_s = now.as_second() + 1800;
        let entries = dsts
            .iter()
            .map(|dst| AllowEntry {
                allow_id: None,
                block_id: None,
                ip: Some(dst.to_string()),
                expires_at: end_s,
                subdomains: None,
            })
            .collect();

        let (b, e, rt, k) = (Arc::clone(&bypass), Arc::clone(&edge), Arc::clone(&rt_on), key);
        let req = tokio::spawn(async move {
            b.change(&e, &rt, &k, (src1, None), entries, false, "extension")
                .await
        });
        let mut recv = async || {
            tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("helper op")
                .unwrap()
        };
        // All three are granted at 1800s; `max_duration` tightens to 240s while the last ack is
        // held, so the re-check caps every grant.
        for (i, dst) in dsts.iter().enumerate() {
            let op = recv().await;
            assert!(op.is_ensure() && op.key() == pair_key(*dst) && op.timeout_s() > 1700);
            if i == dsts.len() - 1 {
                let mut tight = test_bypass_cfg(true, true);
                tight
                    .profiles
                    .get_mut("lan")
                    .unwrap()
                    .temporary_allows
                    .max_duration = picket_api::duration::DurationStr::secs(240);
                edge.active.store(Arc::new(active(Arc::new(
                    DnsRuntime::build(Arc::new(tight)).unwrap(),
                ))));
            }
            op.ack_ok();
        }

        // The first shortening's ack takes 100s: the second key gets the ~140s left, not 240s.
        let s0 = recv().await;
        assert!(s0.is_ensure() && s0.key() == pair_key(dsts[0]) && s0.timeout_s() <= 245);
        bypass.clock_skew_s.store(100, Ordering::SeqCst);
        s0.ack_ok();
        let s1 = recv().await;
        assert!(s1.is_ensure() && s1.key() == pair_key(dsts[1]));
        assert!(
            s1.timeout_s() <= 145,
            "a later key must not outlast the committed end, got {}s",
            s1.timeout_s()
        );
        // The second ack takes until past the committed end: the third key is deleted.
        bypass.clock_skew_s.store(300, Ordering::SeqCst);
        s1.ack_ok();
        let s2 = recv().await;
        assert!(
            s2.is_delete() && s2.key() == pair_key(dsts[2]),
            "a key whose committed end has passed is deleted"
        );
        s2.ack_ok();

        req.await.unwrap().expect("tightened batch succeeds");
        assert!(
            backend.try_recv().is_err(),
            "nothing is shortened again after the write"
        );
        assert!(!edge.fw.holds_allow(dev, &pair_key(dsts[2])));
        let stored = edge.allows.list();
        assert_eq!(stored.len(), 3);
        for a in &stored {
            assert!(a.expires_at <= now + SignedDuration::from_secs(245));
        }
    }

    /// Transactional batch rollback uses the exact pre-grant monotonic shadow snapshot:
    /// 1) Extending a stored IP allow whose shadow pair was missing deletes the newly installed
    ///    pair on rollback rather than restoring it to the stored expiry.
    /// 2) Extending an existing live shadow pair preserves its monotonic expiry on rollback even
    ///    if the wall clock jumps past `old.expires_at` before refusal.
    #[tokio::test]
    async fn batch_rollback_deletes_missing_shadow_pair_and_preserves_monotonic_expiry_on_clock_step() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:72").unwrap();
        let dev = "aa:bb:cc:dd:ee:72";
        let key = DeviceKey::Mac(mac1);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst1: IpAddr = "93.184.216.175".parse().unwrap();
        let dst2: IpAddr = "93.184.216.176".parse().unwrap();

        // 1. Stored IP allow lists `src1` with NO live shadow entry -> extension installs it ->
        //    commit-gate refusal MUST Delete the newly installed pair.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-missing-shadow", dev, src1, dst1, now, 600))
                .unwrap();
            assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst1)));

            let entry = AllowEntry {
                allow_id: Some("a-missing-shadow".into()),
                block_id: None,
                ip: None,
                expires_at: now.as_second() + 1800,
                subdomains: None,
            };
            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            let req = tokio::spawn(async move {
                b.change(&e, &rt, &k, (src1, None), vec![entry], false, "extension")
                    .await
            });

            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("extension Ensure")
                .unwrap();
            assert!(op.is_ensure() && op.key() == v4_pair_key(src1, dst1));
            edge.dns.interfaces.mark_unavailable();
            op.ack_ok();

            let err = req.await.unwrap().expect_err("commit gate must refuse");
            assert_eq!(err.status, StatusCode::CONFLICT);
            let undo = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("rollback must emit Delete for previously absent shadow pair")
                .unwrap();
            assert!(undo.is_delete() && undo.key() == v4_pair_key(src1, dst1));
            undo.ack_ok();
            assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst1)));
        }

        // 2. Stored IP allow HAS a live 1800s monotonic shadow entry -> extension granted ->
        //    wall clock steps +7200s past `old.expires_at` and unsyncs -> commit gate refuses
        //    503 clock -> rollback restores monotonic ~1800s expiry (NOT Delete!).
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-live-shadow", dev, src1, dst2, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src1, &[(dst2, 1800)]).await;

            let entry = AllowEntry {
                allow_id: Some("a-live-shadow".into()),
                block_id: None,
                ip: None,
                expires_at: now.as_second() + 3000,
                subdomains: None,
            };
            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            let req = tokio::spawn(async move {
                b.change(&e, &rt, &k, (src1, None), vec![entry], false, "extension")
                    .await
            });

            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("extension Ensure")
                .unwrap();
            assert!(op.is_ensure() && op.key() == v4_pair_key(src1, dst2));
            // Wall clock jumps +7200s past `old.expires_at` AND unsyncs!
            bypass.clock_skew_s.store(7200, Ordering::SeqCst);
            edge.clock.set(false);
            op.ack_ok();

            let err = req.await.unwrap().expect_err("unsynced clock must refuse");
            assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(err.code, "clock");
            let undo = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("rollback must emit restoring Ensure using monotonic time")
                .unwrap();
            assert!(
                undo.is_ensure() && undo.key() == v4_pair_key(src1, dst2),
                "wall-clock step must NOT turn rollback into Delete"
            );
            assert!(
                (1700..=1805).contains(&undo.timeout_s()),
                "restored monotonic TTL must remain ~1800s, got {}s",
                undo.timeout_s()
            );
            undo.ack_ok();
            assert!(edge.fw.holds_allow(dev, &v4_pair_key(src1, dst2)));
        }
    }

    /// Connected-helper grant ack timeout (`AllowGrantError::TimedOut`, unchanged
    /// `helper_ready_epoch`) schedules bounded exponential-backoff expansion retries:
    /// 1) A transient timeout recovers on the backoff retry without any epoch bump.
    /// 2) Persistent timeouts stop after `MAX_TIMEOUT_RETRIES` (no busy loop).
    #[tokio::test(start_paused = true)]
    async fn connected_helper_ack_timeout_retries_with_bounded_backoff_and_stops_at_cap() {
        use tokio::time::Instant;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:73").unwrap();
        let dev = "aa:bb:cc:dd:ee:73";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst1: IpAddr = "93.184.216.177".parse().unwrap();

        // 1. Transient timeout recovers on backoff retry without advancing helper_ready_epoch.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge_with_fw_tuning(
                &cfg,
                crate::firewall::FwTuning {
                    allow_ack: Duration::from_millis(35),
                    ..crate::firewall::FwTuning::default()
                },
            );
            bypass.timeout_retry_base_ms.store(20, Ordering::SeqCst);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.mark_unavailable();
            edge.neighbours.replace(&[(src1, mac1), (src_new, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-timeout-rec", dev, src1, dst1, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src1, &[(dst1, 1800)]).await;

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            let ep_before = edge.fw.helper_ready_epoch();
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // Attempt 1: hold Ensure past allow_ack (35ms) without acking -> TimedOut.
            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("attempt 1 Ensure")
                .unwrap();
            assert!(op1.is_ensure() && op1.key() == v4_pair_key(src_new, dst1));
            // Wait for attempt 1's rollback Delete (proves timeout fired) and ack Delete.
            let undo1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("attempt 1 timeout undo Delete")
                .unwrap();
            assert!(undo1.is_delete() && undo1.key() == v4_pair_key(src_new, dst1));
            undo1.ack_ok();
            drop(op1);
            assert_eq!(edge.fw.helper_ready_epoch(), ep_before, "helper stayed connected");

            // Backoff retry arrives without any helper_ready_epoch bump -> ack it!
            let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("bounded backoff retry Ensure")
                .unwrap();
            assert!(op2.is_ensure() && op2.key() == v4_pair_key(src_new, dst1));
            assert_eq!(edge.fw.helper_ready_epoch(), ep_before);
            op2.ack_ok();

            let listed = || edge.allows.list()[0].addresses.contains(&src_new.to_string());
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline && !(listed() && bypass.deferred_timeout_retry().is_none()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(listed());
            assert_eq!(
                bypass.catchups_completed_for_test(),
                1,
                "the retry expands the allow without a catch-up"
            );
            assert!(edge.fw.holds_allow(dev, &v4_pair_key(src_new, dst1)));
            assert!(bypass.deferred_timeout_retry().is_none());
            rechecks.abort();
        }

        // 2. Persistent timeouts stop after MAX_TIMEOUT_RETRIES (no busy loop).
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge_with_fw_tuning(
                &cfg,
                crate::firewall::FwTuning {
                    allow_ack: Duration::from_millis(15),
                    ..crate::firewall::FwTuning::default()
                },
            );
            bypass.timeout_retry_base_ms.store(10, Ordering::SeqCst);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.mark_unavailable();
            edge.neighbours.replace(&[(src1, mac1), (src_new, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-timeout-cap", dev, src1, dst1, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src1, &[(dst1, 1800)]).await;

            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            let ensures = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let seen = Arc::clone(&ensures);
            let drain = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Some(op) = backend.recv().await {
                    if op.is_delete() {
                        op.ack_ok();
                    } else {
                        seen.fetch_add(1, Ordering::SeqCst);
                        held.push(op);
                    }
                }
                held
            });
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // The startup catch-up's attempt, then one per retry.
            let expected = u64::from(1 + MAX_TIMEOUT_RETRIES);
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && ensures.load(Ordering::SeqCst) < expected {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(ensures.load(Ordering::SeqCst), expected);
            tokio::time::sleep(Duration::from_millis(220)).await;
            assert_eq!(
                ensures.load(Ordering::SeqCst),
                expected,
                "retries must stop after MAX_TIMEOUT_RETRIES without a helper epoch change"
            );
            assert_eq!(bypass.catchups_completed_for_test(), 1);
            rechecks.abort();
            drain.abort();
        }
    }

    /// Used-up retries end one spell of timeouts, not every later one: a helper that recovers and
    /// then misses one ack has it asked for again. Within a spell the limit holds, also for a
    /// helper that answers some requests.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_after_used_up_retries_is_retried_again() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:78").unwrap();
        let dev = "aa:bb:cc:dd:ee:78";
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (src, src_new, src_later) = (ip("192.168.1.10"), ip("192.168.1.20"), ip("192.168.1.30"));
        let never = [ip("93.184.216.190"), ip("93.184.216.191")];
        let sometimes = ip("93.184.216.192");
        let ids = [
            ("a-never", never[0]),
            ("b-never", never[1]),
            ("c-sometimes", sometimes),
        ];
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt_on) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_millis(35),
                ..crate::firewall::FwTuning::default()
            },
        );
        bypass.timeout_retry_base_ms.store(20, Ordering::SeqCst);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.mark_unavailable();
        edge.neighbours.replace(&[(src, mac), (src_new, mac)]);
        let now = Timestamp::now();
        for (id, dst) in ids {
            edge.allows
                .upsert(test_ip_allow(id, dev, src, dst, now, 1800))
                .unwrap();
        }
        seed_initial_grants(&edge, &mut backend, dev, src, &ids.map(|(_, dst)| (dst, 1800))).await;
        edge.neighbours.replace_on(&on_br0(&[(src, mac), (src_new, mac)]));

        // The helper: slow, it answers one request in the spell. Recovered, it misses only the first
        // request for each entry.
        let recovered = Arc::new(AtomicBool::new(false));
        let asked: Arc<Mutex<HashMap<(bool, crate::firewall::shadow::FwKey), u32>>> = Arc::default();
        let helper = tokio::spawn({
            let (recovered, asked) = (Arc::clone(&recovered), Arc::clone(&asked));
            async move {
                let mut unanswered = Vec::new();
                while let Some(op) = backend.recv().await {
                    let well = recovered.load(Ordering::SeqCst);
                    let n = op.is_ensure().then(|| {
                        let mut asked = asked.lock().unwrap();
                        let n = asked.entry((well, op.key())).or_default();
                        *n += 1;
                        *n
                    });
                    let answer = match n {
                        None => true,
                        Some(n) if well => n > 1,
                        Some(n) => n == 4 && op.key().dst == sometimes,
                    };
                    if answer {
                        op.ack_ok();
                    } else {
                        unanswered.push(op);
                    }
                }
            }
        });
        let times = |well: bool, src: IpAddr, dst: IpAddr| {
            let asked = asked.lock().unwrap();
            asked.get(&(well, v4_pair_key(src, dst))).copied().unwrap_or(0)
        };
        let listed = |id: &str, a: IpAddr| {
            let allows = edge.allows.list();
            allows
                .iter()
                .any(|x| x.allow_id == id && x.addresses.contains(&a.to_string()))
        };
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

        // The spell: the first attempt and every retry. On a paused clock these waits take no time,
        // and nothing due within them is left out.
        tokio::time::sleep(Duration::from_secs(10)).await; // flaky-ok: paused clock
        for dst in never {
            assert_eq!(times(false, src_new, dst), 1 + MAX_TIMEOUT_RETRIES);
        }
        assert_eq!(times(false, src_new, sometimes), 4);
        assert_eq!(ids.map(|(id, _)| listed(id, src_new)), [false, false, true]);

        // The device gains another address once the helper is well again.
        recovered.store(true, Ordering::SeqCst);
        edge.neighbours
            .replace_on(&on_br0(&[(src, mac), (src_new, mac), (src_later, mac)]));
        tokio::time::sleep(Duration::from_secs(10)).await; // flaky-ok: paused clock
        for (id, dst) in ids {
            assert!(listed(id, src_new) && listed(id, src_later), "{id}");
            assert_eq!(times(true, src_later, dst), 2, "{id}");
        }
        assert_eq!(bypass.catchups_completed_for_test(), 1, "no catch-up helped");
        rechecks.abort();
        helper.abort();
    }

    /// A timeout-driven expansion retry doesn't hold `ops` while it awaits a slow helper's ack:
    /// another device's revocation completes meanwhile, and the retried allow still gains its
    /// new address once the ack comes (#225).
    #[tokio::test]
    async fn timeout_retry_awaits_slow_ack_without_holding_up_another_devices_revocation() {
        let mac_a = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:75").unwrap();
        let dev_a = "aa:bb:cc:dd:ee:75";
        let mac_b = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:76").unwrap();
        let dev_b = "aa:bb:cc:dd:ee:76";
        let src_a: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let src_b: IpAddr = "192.168.1.30".parse().unwrap();
        let dst_a: IpAddr = "93.184.216.180".parse().unwrap();
        let dst_b: IpAddr = "93.184.216.181".parse().unwrap();

        let cfg = test_bypass_cfg(true, true);
        // An ack wait far longer than the revocation may take.
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_secs(30),
                ..crate::firewall::FwTuning::default()
            },
        );
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours
            .replace_on(&on_br0(&[(src_a, mac_a), (src_new, mac_a), (src_b, mac_b)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-slow", dev_a, src_a, dst_a, now, 1800))
            .unwrap();
        edge.allows
            .upsert(test_ip_allow("b-other", dev_b, src_b, dst_b, now, 1800))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev_a, src_a, &[(dst_a, 1800)]).await;
        seed_initial_grants(&edge, &mut backend, dev_b, src_b, &[(dst_b, 1800)]).await;

        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let retry = tokio::spawn(async move { b.retry_timed_out_expansions(&e).await });
        let slow = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("the retry's Ensure")
            .unwrap();
        assert!(slow.is_ensure() && slow.key() == v4_pair_key(src_new, dst_a));
        assert_eq!(closing_after_restart(&edge), [(src_new, dst_a)]);

        // The slow ack is still outstanding: device B revokes its allow.
        let revoked = tokio::time::timeout(
            Duration::from_secs(2),
            bypass.change(
                &edge,
                &rt_on,
                &DeviceKey::Mac(mac_b),
                (src_b, None),
                vec![],
                true,
                "extension",
            ),
        )
        .await
        .expect("another device's revocation must not wait for the retry's ack")
        .expect("revocation succeeds");
        assert!(revoked.is_empty());
        assert!(edge.allows.list().iter().all(|a| a.allow_id != "b-other"));
        let del = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("the revocation's Delete")
            .unwrap();
        assert!(del.is_delete() && del.key() == v4_pair_key(src_b, dst_b));
        del.ack_ok();
        assert!(!edge.fw.holds_allow(dev_b, &v4_pair_key(src_b, dst_b)));
        assert_eq!(closing_after_restart(&edge), [(src_new, dst_a), (src_b, dst_b)]);

        slow.ack_ok();
        tokio::time::timeout(Duration::from_secs(2), retry)
            .await
            .expect("the retry finishes once acked")
            .unwrap();
        let a = edge
            .allows
            .list()
            .into_iter()
            .find(|a| a.allow_id == "a-slow")
            .unwrap();
        assert!(a.addresses.contains(&src_new.to_string()));
        assert!(edge.fw.holds_allow(dev_a, &v4_pair_key(src_new, dst_a)));
        assert_eq!(
            closing_after_restart(&edge),
            [(src_b, dst_b)],
            "the allow lists it"
        );
    }

    /// A device's new address opens for all of its IP allows after a single write.
    #[tokio::test]
    async fn a_new_address_is_noted_for_all_of_a_devices_allows_at_once() {
        let dev = "aa:bb:cc:dd:ee:77";
        let mac = crate::neighbours::parse_mac(dev).unwrap();
        let (src, src_new): (IpAddr, IpAddr) =
            ("192.168.1.10".parse().unwrap(), "192.168.1.20".parse().unwrap());
        let dsts: Vec<IpAddr> = (131..135)
            .map(|n| format!("93.184.216.{n}").parse().unwrap())
            .collect();
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_secs(30),
                ..crate::firewall::FwTuning::default()
            },
        );
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac), (src_new, mac)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        for dst in &dsts {
            edge.allows
                .upsert(test_ip_allow(&format!("a-{dst}"), dev, src, *dst, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src, &[(*dst, 1800)]).await;
        }
        let want: std::collections::HashSet<_> = dsts.iter().map(|d| (src_new, *d)).collect();
        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let recheck = tokio::spawn(async move { b.recheck_device(&e, dev).await });
        // Each write puts a new file in its place.
        let file =
            || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(edge.layout.allows_json()).unwrap());
        let mut noted = None;
        for _ in &dsts {
            let op = tokio::time::timeout(Duration::from_secs(10), backend.recv())
                .await
                .expect("the new address opens")
                .unwrap();
            assert!(op.is_ensure() && want.contains(&(src_new, op.key().dst)));
            assert_eq!(
                closing_after_restart(&edge)
                    .into_iter()
                    .collect::<std::collections::HashSet<_>>(),
                want
            );
            assert_eq!(*noted.get_or_insert_with(file), file(), "a single write");
            op.ack_ok();
        }
        recheck.await.unwrap();
        assert!(closing_after_restart(&edge).is_empty(), "the allows list it");
    }

    /// What `allows.json` says must still be closed.
    fn closing_after_restart(edge: &Edge) -> Vec<(IpAddr, IpAddr)> {
        let logs = crate::logs::LogProducer::new("b".into(), Arc::default()).0;
        let stored = crate::allows::AllowsStore::load(&edge.layout.allows_json(), logs).snapshot();
        stored.closing.iter().map(|c| (c.src, c.dst)).collect()
    }

    /// An allow that ends while the entry of its new address is on its way: a start before the delete
    /// lands takes that entry for no DNS answer's.
    #[tokio::test]
    async fn an_entry_opened_for_an_allow_that_ended_meanwhile_is_remembered() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:78").unwrap();
        let dev = "aa:bb:cc:dd:ee:78";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst: IpAddr = "93.184.216.183".parse().unwrap();
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_secs(30),
                ..crate::firewall::FwTuning::default()
            },
        );
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac), (src_new, mac)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-1", dev, src, dst, now, 1800))
            .unwrap();
        // Nothing can open yet, so nothing is noted.
        bypass.retry_timed_out_expansions(&edge).await;
        assert!(closing_after_restart(&edge).is_empty());
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let retry = tokio::spawn(async move { b.retry_timed_out_expansions(&e).await });
        let wait = Duration::from_secs(5);
        let ensure = tokio::time::timeout(wait, backend.recv()).await.unwrap().unwrap();
        assert!(ensure.is_ensure() && ensure.key() == v4_pair_key(src_new, dst));
        assert_eq!(
            bypass.revoke(&edge, &["a-1".into()], "core").await.unwrap().len(),
            1
        );
        ensure.ack_ok();
        tokio::time::timeout(wait, retry).await.unwrap().unwrap();
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, dst)));
        // No delete reached the helper yet.
        let mut left = closing_after_restart(&edge);
        left.sort();
        assert_eq!(left, [(src, dst), (src_new, dst)]);
    }

    /// An allow that ends while its new address is being noted opens nothing there.
    #[tokio::test]
    async fn an_allow_that_ends_while_its_new_address_is_noted_opens_nothing() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:7a").unwrap();
        let dev = "aa:bb:cc:dd:ee:7a";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst: IpAddr = "93.184.216.185".parse().unwrap();
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac), (src_new, mac)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-1", dev, src, dst, now, 1800))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
        let mut retry = std::pin::pin!(bypass.retry_timed_out_expansions(&edge));
        {
            let _blocked = crate::allows::tests::block(&edge.allows);
            // Up to the wait for the note.
            assert!(futures_util::FutureExt::now_or_never(retry.as_mut()).is_none());
            assert!(backend.try_recv().is_err());
            crate::allows::tests::hold(&edge.allows, vec![]);
        }
        tokio::time::timeout(Duration::from_secs(5), retry).await.unwrap();
        assert!(backend.try_recv().is_err(), "nothing went to the helper");
        assert_eq!(closing_after_restart(&edge), [(src_new, dst)]);
    }

    /// The same for a new allow that the firewall took and the file didn't, and a note that can't be
    /// written opens nothing.
    #[tokio::test]
    async fn a_new_allows_entry_is_noted_before_it_opens() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:79").unwrap();
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "93.184.216.184".parse().unwrap();
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_secs(30),
                ..crate::firewall::FwTuning::default()
            },
        );
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac)]));
        let change = || {
            let (b, e, rt) = (Arc::clone(&bypass), Arc::clone(&edge), Arc::clone(&rt));
            tokio::spawn(async move {
                let end = unix(Timestamp::now()) + 600;
                let entry = serde_json::json!({"ip": dst.to_string(), "expires_at": end});
                let entries = vec![serde_json::from_value(entry).unwrap()];
                let key = DeviceKey::Mac(mac);
                b.change(&e, &rt, &key, (src, None), entries, false, "extension")
                    .await
            })
        };
        let wait = Duration::from_secs(5);
        let path = edge.layout.allows_json();
        let asked = change();
        let ensure = tokio::time::timeout(wait, backend.recv()).await.unwrap().unwrap();
        assert_eq!(closing_after_restart(&edge), [(src, dst)]);
        // From now on the file takes no writes, not even root's.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("x")).unwrap();
        ensure.ack_ok();
        let refused = tokio::time::timeout(wait, asked)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, "storage");
        assert_eq!(edge.allows.snapshot().closing.len(), 1);
        let delete = tokio::time::timeout(wait, backend.recv()).await.unwrap().unwrap();
        assert!(delete.is_delete());
        delete.ack_ok();

        // Another destination: nothing goes to the helper without the note.
        edge.allows
            .settle(&edge.allows.snapshot(), &std::collections::HashSet::new())
            .unwrap_err();
        std::fs::remove_dir_all(&path).unwrap();
        edge.allows
            .settle(&edge.allows.snapshot(), &std::collections::HashSet::new())
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("x")).unwrap();
        let refused = tokio::time::timeout(wait, change())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, "storage");
        assert!(backend.try_recv().is_err());
    }

    /// A change that extends the allow while a timeout retry awaits its slow ack keeps its
    /// expiry: the retry's settlement re-times the new key to it rather than shortening the
    /// allow back to the expiry the retry granted with.
    #[tokio::test]
    async fn timeout_retry_keeps_an_extension_committed_while_it_waits() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:77").unwrap();
        let dev = "aa:bb:cc:dd:ee:77";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst: IpAddr = "93.184.216.182".parse().unwrap();

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_secs(30),
                ..crate::firewall::FwTuning::default()
            },
        );
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac), (src_new, mac)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-ext", dev, src, dst, now, 600))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 600)]).await;

        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let retry = tokio::spawn(async move { b.retry_timed_out_expansions(&e).await });
        let slow = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("the retry's Ensure")
            .unwrap();
        assert!(slow.is_ensure() && slow.key() == v4_pair_key(src_new, dst));

        // The device extends the allow while the retry's ack is outstanding.
        let extended = now.as_second() + 1800;
        let entry = AllowEntry {
            allow_id: Some("a-ext".into()),
            block_id: None,
            ip: None,
            expires_at: extended,
            subdomains: None,
        };
        let (b, e, rt) = (Arc::clone(&bypass), Arc::clone(&edge), Arc::clone(&rt_on));
        let change = tokio::spawn(async move {
            b.change(
                &e,
                &rt,
                &DeviceKey::Mac(mac),
                (src, None),
                vec![entry],
                false,
                "extension",
            )
            .await
        });
        while !change.is_finished() {
            if let Ok(Some(op)) = tokio::time::timeout(Duration::from_millis(50), backend.recv()).await {
                op.ack_ok();
            }
        }
        change.await.unwrap().expect("the extension succeeds");
        let stored = |id: &str| edge.allows.list().into_iter().find(|a| a.allow_id == id).unwrap();
        assert_eq!(stored("a-ext").expires_at.as_second(), extended);

        slow.ack_ok();
        let settle = async {
            while !retry.is_finished() {
                if let Ok(Some(op)) = tokio::time::timeout(Duration::from_millis(50), backend.recv()).await {
                    op.ack_ok();
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(2), settle)
            .await
            .expect("the retry finishes once acked");
        let a = stored("a-ext");
        assert_eq!(a.expires_at.as_second(), extended, "the extension stays");
        assert!(a.addresses.contains(&src_new.to_string()));
        let (old_key, new_key) = (v4_pair_key(src, dst), v4_pair_key(src_new, dst));
        let (old_exp, new_exp) = (
            edge.fw.live_exp(&old_key).unwrap(),
            edge.fw.live_exp(&new_key).unwrap(),
        );
        assert!(
            old_exp.abs_diff(new_exp) <= 1,
            "both keys follow the extension: {old_exp} vs {new_exp}"
        );
        assert!(edge.fw.holds_allow(dev, &new_key));
    }

    /// A retry opens an address the allow doesn't list yet. Meanwhile the allow ends, and the device
    /// asks for the destination again. Both requests fail, the newer one last: it puts back what it
    /// found, the ended allow's entry, which no later revoke would name. The retry closes it.
    #[tokio::test]
    async fn an_address_a_retry_tried_in_vain_does_not_stay_open_for_an_ended_allow() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:79").unwrap();
        let dev = "aa:bb:cc:dd:ee:79";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst: IpAddr = "93.184.216.184".parse().unwrap();
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge_with_fw_tuning(
            &cfg,
            crate::firewall::FwTuning {
                allow_ack: Duration::from_secs(30),
                ..crate::firewall::FwTuning::default()
            },
        );
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac), (src_new, mac)]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-old", dev, src, dst, now, 1800))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
        let (old_key, new_key) = (v4_pair_key(src, dst), v4_pair_key(src_new, dst));

        let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
        let retry = tokio::spawn(async move { b.retry_timed_out_expansions(&e).await });
        let tried = backend.recv().await.unwrap();
        assert!(tried.is_ensure() && tried.key() == new_key);

        bypass.revoke(&edge, &["a-old".into()], "core").await.unwrap();
        let closed = backend.recv().await.unwrap();
        assert!(closed.is_delete() && closed.key() == old_key);
        closed.ack_ok();

        let entry = AllowEntry {
            allow_id: None,
            block_id: None,
            ip: Some(dst.to_string()),
            expires_at: now.as_second() + 900,
            subdomains: None,
        };
        let (b, e, rt) = (Arc::clone(&bypass), Arc::clone(&edge), Arc::clone(&rt_on));
        let again = tokio::spawn(async move {
            let key = DeviceKey::Mac(mac);
            b.change(&e, &rt, &key, (src, None), vec![entry], false, "extension")
                .await
        });
        let mut asked = Vec::new();
        while asked.len() < 2 {
            let op = backend.recv().await.unwrap();
            assert!(op.is_ensure());
            asked.push(op);
        }
        // The retry takes its failure first, and then waits for its turn behind the newer request.
        tried.ack_failed("permission");
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(!retry.is_finished() && !again.is_finished());
        for op in asked {
            op.ack_failed("permission");
        }
        while !(retry.is_finished() && again.is_finished()) {
            if let Ok(Some(op)) = tokio::time::timeout(Duration::from_millis(20), backend.recv()).await {
                op.ack_ok();
            }
        }
        assert!(again.await.unwrap().is_err());
        retry.await.unwrap();
        assert!(edge.allows.list().is_empty());
        for k in [old_key, new_key] {
            assert_eq!(edge.fw.live_exp(&k), None, "{k:?}");
        }
    }

    /// In a multi-allow re-check, an earlier allow provisionally settled into `changes` is
    /// revalidated immediately before `allows.commit_held`: if its destination becomes local or
    /// interface inventory becomes uncertain while a subsequent allow awaits its ack, the earlier
    /// allow's newly granted key is revoked and omitted from storage.
    #[tokio::test]
    async fn multi_allow_recheck_revalidates_earlier_provisional_expansion_before_commit() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:74").unwrap();
        let dev = "aa:bb:cc:dd:ee:74";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst_a: IpAddr = "93.184.216.178".parse().unwrap();
        let dst_b: IpAddr = "93.184.216.179".parse().unwrap();

        for make_uncertain in [false, true] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours
                .replace_on(&on_br0(&[(src1, mac1), (src_new, mac1)]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-prov-1", dev, src1, dst_a, now, 1800))
                .unwrap();
            edge.allows
                .upsert(test_ip_allow("a-prov-2", dev, src1, dst_b, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src1, &[(dst_a, 1800), (dst_b, 1800)]).await;

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let task = tokio::spawn(async move { b.recheck_device(&e, dev).await });

            // Allow 1 expands and settles provisionally.
            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("first allow expansion Ensure")
                .unwrap();
            assert!(op1.is_ensure() && op1.key().src == Some(src_new));
            let first_dst = op1.key().dst;
            op1.ack_ok();

            // Allow 2 starts expanding; mutate interfaces while Allow 2's ack is in flight.
            let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("second allow expansion Ensure")
                .unwrap();
            assert!(op2.is_ensure() && op2.key().src == Some(src_new));
            let second_dst = op2.key().dst;
            assert_ne!(first_dst, second_dst);

            if make_uncertain {
                edge.dns.interfaces.mark_unavailable();
            } else {
                let mut tbl = br0_table();
                tbl.addrs.insert(first_dst, 2);
                edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
            }
            op2.ack_ok();
            task.await.unwrap();

            let mut deleted = Vec::new();
            while let Ok(d) = backend.try_recv() {
                assert!(d.is_delete(), "expected rollback Delete, got Ensure");
                deleted.push(d.key());
                d.ack_ok();
            }
            assert!(
                deleted.contains(&v4_pair_key(src_new, first_dst)),
                "earlier provisional expansion must be revoked before commit"
            );
            assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, first_dst)));

            let first_allow = edge
                .allows
                .list()
                .into_iter()
                .find(|a| a.target == first_dst.to_string())
                .unwrap();
            let second_allow = edge
                .allows
                .list()
                .into_iter()
                .find(|a| a.target == second_dst.to_string())
                .unwrap();
            assert!(!first_allow.addresses.contains(&src_new.to_string()));
            if make_uncertain {
                assert!(!second_allow.addresses.contains(&src_new.to_string()));
                assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src_new, second_dst)));
                assert!(bypass.deferred_expansion.load(Ordering::SeqCst));
            } else {
                assert!(second_allow.addresses.contains(&src_new.to_string()));
                assert!(edge.fw.holds_allow(dev, &v4_pair_key(src_new, second_dst)));
                assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            }
        }
    }

    /// The final batch gate re-reads `self.ring` for DNS plans:
    /// 1) If a newer block with a longer hold is recorded while awaiting an IP allow's helper ack
    ///    and `max_duration` tightens so the capped expiry no longer covers it, the batch refuses
    ///    `403 too_short` and rolls back the acknowledged IP grant.
    /// 2) If the capped expiry still covers the newer block's hold, the committed DNS allow updates
    ///    its stored `block_time`/`block_ttl` (and `retry_after_s`) to match the newer block.
    #[tokio::test]
    async fn final_batch_gate_rereads_ring_for_newer_longer_dns_block() {
        use crate::dns::BlockSource;
        use picket_api::edge_config::BlockResponse;
        use picket_api::logs::Stage;
        use picket_wire::QName;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:75").unwrap();
        let key = DeviceKey::Mac(mac1);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst1: IpAddr = "93.184.216.185".parse().unwrap();
        let name = QName::from_text("blocked.example").unwrap();
        let bundle: Arc<str> = "b".into();
        let head: Arc<str> = "0".repeat(64).into();
        let prof: Arc<str> = "lan".into();

        for tighten_too_short in [true, false] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));

            // Initial block with short 10s TTL.
            let br_short = BlockResponse {
                ttl: 10,
                ..BlockResponse::default()
            };
            bypass.ring.record(
                &key,
                &BlockNote {
                    block_id: "blk00001",
                    name: name.as_name(),
                    stage: Stage::Query,
                    target: None,
                    source: BlockSource::Bundle {
                        bundle: &bundle,
                        head: &head,
                    },
                    response: &br_short,
                    profile: &prof,
                },
            );
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let entries = vec![
                AllowEntry {
                    allow_id: None,
                    block_id: None,
                    ip: Some(dst1.to_string()),
                    expires_at: now.as_second() + 1800,
                    subdomains: None,
                },
                AllowEntry {
                    allow_id: None,
                    block_id: Some("blk00001".into()),
                    ip: None,
                    expires_at: now.as_second() + 1800,
                    subdomains: Some(false),
                },
            ];

            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            let req = tokio::spawn(async move {
                b.change(&e, &rt, &k, (src1, None), entries, false, "extension")
                    .await
            });

            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("IP entry Ensure")
                .unwrap();
            assert!(op.is_ensure() && op.key() == v4_pair_key(src1, dst1));

            // While IP ack is held: record a newer block for the same name with 400s TTL, and
            // optionally tighten `max_duration` to 300s (too short for the 400s block hold!).
            let br_long = BlockResponse {
                ttl: 400,
                ..BlockResponse::default()
            };
            bypass.ring.record(
                &key,
                &BlockNote {
                    block_id: "blk00002",
                    name: name.as_name(),
                    stage: Stage::Query,
                    target: None,
                    source: BlockSource::Bundle {
                        bundle: &bundle,
                        head: &head,
                    },
                    response: &br_long,
                    profile: &prof,
                },
            );
            if tighten_too_short {
                let mut tight = test_bypass_cfg(true, true);
                tight
                    .profiles
                    .get_mut("lan")
                    .unwrap()
                    .temporary_allows
                    .max_duration = picket_api::duration::DurationStr::secs(300);
                edge.active.store(Arc::new(active(Arc::new(
                    DnsRuntime::build(Arc::new(tight)).unwrap(),
                ))));
            }
            op.ack_ok();

            let res = req.await.unwrap();
            if tighten_too_short {
                let err = res.expect_err("newer longer block must refuse batch as too_short");
                assert_eq!(err.status, StatusCode::FORBIDDEN);
                assert_eq!(err.code, "too_short");
                let undo = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                    .await
                    .expect("rollback Delete for acknowledged IP allow")
                    .unwrap();
                assert!(undo.is_delete() && undo.key() == v4_pair_key(src1, dst1));
                undo.ack_ok();
                assert!(edge.allows.list().is_empty());
            } else {
                let views = res.expect("batch still covers newer 400s hold");
                assert_eq!(views.len(), 2);
                let dns_allow = edge
                    .allows
                    .list()
                    .into_iter()
                    .find(|a| a.kind == AllowKind::Dns)
                    .unwrap();
                assert_eq!(
                    dns_allow.block_ttl,
                    Some(400),
                    "stored block_ttl must refresh to newer governing block"
                );
            }
        }
    }

    /// Extending a stored IP allow whose shadow pair was missing installs that pair; if inventory
    /// turns uncertain AND `max_duration` tightens below `old.expires_at` while awaiting the ack,
    /// the final gate must NOT treat it as a locality-exempt shortening — it refuses `409` and
    /// deletes the newly installed pair.
    #[tokio::test]
    async fn shortened_retime_that_installed_missing_pair_refuses_and_deletes_under_uncertain_inventory() {
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:76").unwrap();
        let dev = "aa:bb:cc:dd:ee:76";
        let key = DeviceKey::Mac(mac1);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst1: IpAddr = "93.184.216.186".parse().unwrap();

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));

        // Stored allow expires in 1800s, with NO live shadow pair.
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-missing-shorten", dev, src1, dst1, now, 1800))
            .unwrap();
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst1)));

        let entry = AllowEntry {
            allow_id: Some("a-missing-shorten".into()),
            block_id: None,
            ip: None,
            expires_at: now.as_second() + 2400,
            subdomains: None,
        };
        let (b, e, rt, k) = (
            Arc::clone(&bypass),
            Arc::clone(&edge),
            Arc::clone(&rt_on),
            key.clone(),
        );
        let req = tokio::spawn(async move {
            b.change(&e, &rt, &k, (src1, None), vec![entry], false, "extension")
                .await
        });

        let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("extension Ensure installs missing pair")
            .unwrap();
        assert!(op.is_ensure() && op.key() == v4_pair_key(src1, dst1));

        // While ack held: inventory turns uncertain AND max_duration tightens to 600s (< 1800s).
        edge.dns.interfaces.mark_unavailable();
        let mut tight = test_bypass_cfg(true, true);
        tight
            .profiles
            .get_mut("lan")
            .unwrap()
            .temporary_allows
            .max_duration = picket_api::duration::DurationStr::secs(600);
        edge.active.store(Arc::new(active(Arc::new(
            DnsRuntime::build(Arc::new(tight)).unwrap(),
        ))));
        op.ack_ok();

        let err = req.await.unwrap().expect_err(
            "newly installed pair under uncertain inventory must refuse even when capped below old expiry",
        );
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "not_blocked");
        let undo = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("rollback Delete for newly installed pair")
            .unwrap();
        assert!(undo.is_delete() && undo.key() == v4_pair_key(src1, dst1));
        undo.ack_ok();
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst1)));
    }

    /// A stored allow whose firewall pair held only short DNS coverage (not a live temporary
    /// allow for the same owner) must NOT take the shortening exemption even when a tightened
    /// `max_duration` caps the new expiry below the stored allow's old expiry. Conversely, a true
    /// shortening of a live confirmed same-owner temporary allow stays permitted under uncertain
    /// inventory.
    #[tokio::test]
    async fn shortening_exemption_uses_pre_grant_live_allow_not_dns_only_coverage() {
        use crate::dns::{FwAddr, FwRequest};

        use picket_api::edge_config::NetworkFirewall;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:77").unwrap();
        let dev = "aa:bb:cc:dd:ee:77";
        let key = DeviceKey::Mac(mac1);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst_dns: IpAddr = "93.184.216.187".parse().unwrap();
        let dst_allow: IpAddr = "93.184.216.188".parse().unwrap();

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src1, mac1)]));

        // Case 1: `dst_dns` has ONLY 60s DNS coverage in shadow, while stored allow says 1800s.
        let fw_cfg = NetworkFirewall {
            grace_s: 0,
            confirm_before_answer: false,
            ..NetworkFirewall::default()
        };
        let dns_task = tokio::spawn({
            let fw = Arc::clone(&edge.fw);
            let k = key.clone();
            async move {
                fw.ensure(&FwRequest {
                    client: src1,
                    ingress: None,
                    device: &k,
                    profile: "lan",
                    firewall: &fw_cfg,
                    addrs: &[FwAddr {
                        ip: dst_dns,
                        client_ttl: 60,
                    }],
                    ttl_cap: None,
                })
                .await
            }
        });
        let dns_op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("DNS ensure for dst_dns")
            .unwrap();
        assert!(dns_op.is_ensure() && dns_op.key() == v4_pair_key(src1, dst_dns));
        dns_op.ack_ok();
        let _ = dns_task.await.unwrap();
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst_dns)));

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-dns-only", dev, src1, dst_dns, now, 1800))
            .unwrap();

        let entry1 = AllowEntry {
            allow_id: Some("a-dns-only".into()),
            block_id: None,
            ip: None,
            expires_at: now.as_second() + 2400,
            subdomains: None,
        };
        let req1 = tokio::spawn({
            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            async move {
                b.change(&e, &rt, &k, (src1, None), vec![entry1], false, "extension")
                    .await
            }
        });
        let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("extension Ensure over DNS-only pair")
            .unwrap();
        assert!(op1.is_ensure() && op1.key() == v4_pair_key(src1, dst_dns));

        edge.dns.interfaces.mark_unavailable();
        let mut tight = test_bypass_cfg(true, true);
        tight
            .profiles
            .get_mut("lan")
            .unwrap()
            .temporary_allows
            .max_duration = picket_api::duration::DurationStr::secs(600);
        let rt_tight = Arc::new(DnsRuntime::build(Arc::new(tight)).unwrap());
        edge.active.store(Arc::new(active(Arc::clone(&rt_tight))));
        op1.ack_ok();

        let err1 = req1.await.unwrap().expect_err(
            "replacing DNS-only coverage with a 600s temporary allow under uncertain inventory must fail closed",
        );
        assert_eq!(err1.status, StatusCode::CONFLICT);
        assert_eq!(err1.code, "not_blocked");
        let undo1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("rollback restores 60s DNS-only entry")
            .unwrap();
        assert!(undo1.is_ensure() && undo1.key() == v4_pair_key(src1, dst_dns));
        assert!(undo1.timeout_s() <= 60);
        undo1.ack_ok();
        assert!(!edge.fw.holds_allow(dev, &v4_pair_key(src1, dst_dns)));

        // Case 2: `dst_allow` already holds a confirmed live temporary allow of 1800s for `dev`;
        // tightening `max_duration` to 600s under uncertain inventory is a true shortening.
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.active.store(Arc::new(active(Arc::clone(&rt_on))));
        let seed_task = tokio::spawn({
            let fw = Arc::clone(&edge.fw);
            async move { fw.grant_allow_checked(dev, &[src1], dst_allow, 1800).await }
        });
        let seed_op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("seed 1800s temporary allow")
            .unwrap();
        seed_op.ack_ok();
        seed_task.await.unwrap().unwrap();
        edge.allows
            .upsert(test_ip_allow("a-live-allow", dev, src1, dst_allow, now, 1800))
            .unwrap();

        let entry2 = AllowEntry {
            allow_id: Some("a-live-allow".into()),
            block_id: None,
            ip: None,
            expires_at: now.as_second() + 2400,
            subdomains: None,
        };
        let req2 = tokio::spawn({
            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt_on),
                key.clone(),
            );
            async move {
                b.change(&e, &rt, &k, (src1, None), vec![entry2], false, "extension")
                    .await
            }
        });
        let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("extension Ensure over live temporary allow")
            .unwrap();
        edge.dns.interfaces.mark_unavailable();
        edge.active.store(Arc::new(active(Arc::clone(&rt_tight))));
        op2.ack_ok();

        // The acknowledged 2400s extension is lowered to the capped 600s, and that shortening
        // acknowledged, before the change returns (issue #226).
        let retime_op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("retime lowers entry to capped 600s before the change returns")
            .unwrap();
        assert!(retime_op.is_ensure() && retime_op.key() == v4_pair_key(src1, dst_allow));
        assert!(retime_op.timeout_s() <= 600);
        retime_op.ack_ok();
        req2.await
            .unwrap()
            .expect("true shortening of confirmed live same-owner temporary allow must stay permitted");
    }

    #[tokio::test]
    async fn grant_waits_for_usable_assignment() {
        use picket_api::edge_config::GrantedAllow;
        use picket_api::unifi::AssignmentLease;

        let cfg = test_bypass_cfg(true, false);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:11").unwrap();
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac1)]));

        // Expire the held assignment lease so assignment::checked_in fails.
        let now = Timestamp::now().as_second();
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        edge.assignment.store(Some(crate::assignment::Held {
            lease: AssignmentLease {
                id: "expired".into(),
                observed_at: now - 7200,
                expires_at: now - 10,
                read_id: None,
            },
            assignment: Arc::new(a.clone()),
            paired: crate::assignment::Paired::with(CONFIG),
            boot_expires: None,
        }));

        let g = GrantedAllow {
            id: "g-000000000001".into(),
            source_addr: src.to_string(),
            link: Some(2),
            device: Some(crate::neighbours::format_mac(&mac1)),
            target: "ads.example".into(),
            subdomains: false,
            block_id: Some("blk00001".into()),
            profile: Some("lan".into()),
            block_time: Some(now - 5),
            expires_at: now + 1800,
            duration_s: 1800,
        };

        let err = bypass
            .grant(&edge, std::slice::from_ref(&g), None)
            .await
            .expect_err("grant must bail instead of refusing when assignment is unusable");
        assert!(err.to_string().contains("assignment"), "{err}");
        assert!(
            edge.allows.list().is_empty(),
            "no allow created while assignment unusable"
        );

        // Once a valid assignment lease is restored, the same grant succeeds.
        crate::testkit::hold(&edge, a, CONFIG);
        let results = bypass.grant(&edge, &[g], None).await.expect("grant succeeds");
        assert_eq!(
            results,
            vec![(
                "g-000000000001".to_string(),
                picket_api::edge_config::GRANT_MADE.to_string()
            )]
        );
        assert_eq!(edge.allows.list().len(), 1);
    }

    /// How a lease stops granting while the lease check is busy saving.
    #[derive(Clone, Copy, Debug)]
    enum Stops {
        /// The lease it saw granting ends.
        Ends,
        /// That lease ends and the assignment is dropped.
        Dropped,
        /// It saw one that had ended; another comes, grants and ends.
        AnotherEnds,
    }

    /// An allow goes as soon as the lease check is free again, however its lease ended while the
    /// check waited for the disk: neither a full check later nor never. The time is paused, so what
    /// passes is only what the check sleeps.
    #[tokio::test(start_paused = true)]
    async fn a_lease_that_ends_during_a_save_ends_its_allows_at_once() {
        use crate::assignment::{Held, Now, Paired};
        for how in [Stops::Ends, Stops::Dropped, Stops::AnotherEnds] {
            let (_dir, edge, _bypass, _rt) = build_offline_test_edge(&test_bypass_cfg(true, false));
            // The assignment the edge was built with has been noticed.
            edge.assignment.changed.notified().await;
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let src: IpAddr = "192.168.1.10".parse().unwrap();
            let dst: IpAddr = "203.0.113.7".parse().unwrap();
            edge.allows
                .upsert(test_ip_allow("a-1", "aa:bb:cc:dd:ee:11", src, dst, now, 3600))
                .unwrap();
            let first = edge.assignment.held().unwrap();
            let grants_at = |wall: i64| {
                let at = Now { wall, ..Now::read() };
                edge.assignment
                    .usable(Some(&first.assignment.generation), Some(CONFIG), true, at)
                    .is_ok()
            };
            // Judged some seconds past its end, so that the end isn't the check's next moment.
            let first_ended = first.lease.expires_at + 5;
            if matches!(how, Stops::AnotherEnds) {
                assert!(!grants_at(first_ended));
            }

            // Another save holds `state.json` as the check saves what it just saw.
            let (release, released) = std::sync::mpsc::channel::<()>();
            let (locked, is_locked) = tokio::sync::oneshot::channel();
            let state = Arc::clone(&edge.state);
            let save = tokio::task::spawn_blocking(move || {
                state.update(|_| {
                    locked.send(()).unwrap();
                    released.recv().unwrap();
                })
            });
            is_locked.await.unwrap();
            let check = tokio::spawn(crate::assignment::run(Arc::clone(&edge)));
            edge.heartbeat_now.notified().await;

            match how {
                Stops::Ends => assert!(!grants_at(first_ended)),
                Stops::Dropped => {
                    assert!(!grants_at(first_ended));
                    edge.assignment.store(None);
                }
                Stops::AnotherEnds => {
                    let mut lease = first.lease.clone();
                    lease.id = "another".into();
                    lease.expires_at = first_ended + 3600;
                    edge.assignment.store(Some(Held {
                        lease,
                        assignment: Arc::clone(&first.assignment),
                        paired: Paired::with(CONFIG),
                        boot_expires: None,
                    }));
                    assert!(grants_at(first_ended), "it grants");
                    assert!(!grants_at(first_ended + 3605));
                }
            }
            assert_eq!(edge.allows.list().len(), 1, "{how:?}: the check is still busy");
            release.send(()).unwrap();
            save.await.unwrap().unwrap();
            // Paused time stands still while a save runs, so this is the check's own sleep alone.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(
                edge.allows.list().is_empty(),
                "{how:?}: the allow outlives its lease"
            );
            check.abort();
        }
    }

    /// An allow the clock has stepped past goes once it isn't permitted: the clock set back would
    /// bring it to life again with nothing left to end it.
    #[tokio::test]
    async fn a_recheck_ends_an_allow_the_clock_stepped_past_once_it_is_not_permitted() {
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&test_bypass_cfg(true, false));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "203.0.113.7".parse().unwrap();
        let past = test_ip_allow("a-1", "aa:bb:cc:dd:ee:11", src, dst, now, -5);
        edge.allows.upsert(past).unwrap();
        let stored = || edge.allows.snapshot().allows.len();
        bypass.recheck_all(&edge).await;
        assert_eq!(stored(), 1, "with an assignment, the allow's own end takes it");
        edge.assignment.store(None);
        bypass.recheck_all(&edge).await;
        assert_eq!(stored(), 0);

        // The assignment grants, but the policy allows its device none.
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&test_bypass_cfg(false, false));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:11").unwrap();
        edge.neighbours.replace_on(&on_br0(&[(src, mac)]));
        let past = test_ip_allow("a-1", "aa:bb:cc:dd:ee:11", src, dst, now, -5);
        edge.allows.upsert(past).unwrap();
        bypass.recheck_all(&edge).await;
        assert!(edge.allows.list().is_empty());
    }

    /// While the clock isn't synchronised, an IP allow's firewall entry is open only as long as an
    /// assignment permits it: closed at once when none grants any more, open again once the clock
    /// is back and the allow is still permitted, and ended if it isn't.
    #[tokio::test]
    async fn an_ip_allow_closes_with_its_assignment_while_the_clock_is_unsynchronised() {
        use crate::assignment::{Held, Now, Paired};
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let dev = "aa:bb:cc:dd:ee:01";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "93.184.216.131".parse().unwrap();
        edge.neighbours
            .replace_on(&on_br0(&[(src, crate::neighbours::parse_mac(dev).unwrap())]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-1", dev, src, dst, now, 1800))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
        let key = v4_pair_key(src, dst);
        // The same assignment, its lease resting on a controller read of this boot or not.
        let first = edge.assignment.held().unwrap();
        let hold = |boot_expires: Option<i64>| {
            edge.assignment.store(Some(Held {
                lease: first.lease.clone(),
                assignment: Arc::clone(&first.assignment),
                paired: Paired::with(CONFIG),
                boot_expires,
            }));
        };
        let lease_check = tokio::spawn(crate::assignment::run(Arc::clone(&edge)));
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        let next = async |backend: &mut crate::firewall::ManualFastBackend, what: &str| {
            let op = tokio::time::timeout(Duration::from_secs(10), backend.recv())
                .await
                .unwrap_or_else(|_| panic!("{what}"))
                .unwrap();
            assert_eq!(op.key(), key, "{what}");
            op
        };

        // A lease that can't be judged without the wall clock.
        edge.heartbeat_now.notified().await;
        edge.clock.set(false);
        let op = next(&mut backend, "closed as the lease can't be judged").await;
        assert!(op.is_delete());
        op.ack_ok();
        assert!(!edge.fw.holds_allow(dev, &key));
        assert_eq!(edge.allows.list().len(), 1, "the allow itself stays");
        edge.clock.set(true);
        let op = next(&mut backend, "open again once the clock is back").await;
        assert!(op.is_ensure() && op.timeout_s() <= 1800);
        op.ack_ok();
        // The catch-up that opened it has settled.
        drop(bypass.ops.lock().await);

        // One that the boot clock judges: open until it ends by that.
        hold(Some(Now::read().boot + 3600));
        edge.clock.set(false);
        bypass.recheck_all(&edge).await;
        assert!(backend.try_recv().is_err(), "still permitted");
        assert!(edge.fw.holds_allow(dev, &key));
        // Nothing says whether it permits an allow of a device that is away.
        edge.neighbours.replace_on(&[]);
        bypass.recheck_all(&edge).await;
        let op = backend.try_recv().expect("its device is away: it closes");
        assert!(op.is_delete() && op.key() == key);
        op.ack_ok();
        edge.neighbours
            .replace_on(&on_br0(&[(src, crate::neighbours::parse_mac(dev).unwrap())]));
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
        hold(Some(0));
        let op = next(&mut backend, "closed as the lease ends").await;
        assert!(op.is_delete());
        op.ack_ok();

        // No assignment once the clock is back: it ends.
        edge.assignment.store(None);
        edge.clock.set(true);
        bypass.recheck_all(&edge).await;
        assert!(edge.allows.list().is_empty());
        assert!(backend.try_recv().is_err(), "nothing opens again");
        lease_check.abort();
        rechecks.abort();
    }

    /// Started before the clock is synchronised, the edge closes what its last run left open as soon
    /// as the helper tells it: no assignment can be judged yet.
    #[tokio::test]
    async fn what_the_last_run_left_open_closes_while_the_clock_was_never_synchronised() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let dev = "aa:bb:cc:dd:ee:01";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "93.184.216.131".parse().unwrap();
        edge.neighbours
            .replace_on(&on_br0(&[(src, crate::neighbours::parse_mac(dev).unwrap())]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(test_ip_allow("a-1", dev, src, dst, now, 1800))
            .unwrap();
        edge.clock.set(false);
        edge.active.store(Arc::default());
        // Told before the re-checks start, then while they run.
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        for told in ["before", "after"] {
            if told == "after" {
                seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
                backend.set_connected(true);
            }
            let op = tokio::time::timeout(Duration::from_secs(10), backend.recv())
                .await
                .unwrap_or_else(|_| panic!("told {told}: it closes"))
                .unwrap();
            assert!(op.is_delete() && op.key() == v4_pair_key(src, dst), "{told}");
            op.ack_ok();
        }
        assert_eq!(edge.allows.list().len(), 1, "the allow itself stays");
        rechecks.abort();
    }

    /// A clock that stepped past an IP allow's end closes its firewall entry with it, but not one
    /// that another allow of the device still opens. A name's allow has none, and ends at once.
    #[tokio::test]
    async fn an_ip_allow_the_clock_stepped_past_closes_as_it_ends() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        let dev = "aa:bb:cc:dd:ee:01";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let (alone, shared): (IpAddr, IpAddr) = (
            "93.184.216.131".parse().unwrap(),
            "93.184.216.132".parse().unwrap(),
        );
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        for (id, dst, secs) in [("a-1", alone, 1800), ("a-2", shared, 1800), ("a-3", shared, 7200)] {
            edge.allows
                .upsert(test_ip_allow(id, dev, src, dst, now, secs))
                .unwrap();
        }
        edge.allows
            .upsert(crate::allows::tests::allow("a-name", AllowKind::Dns, 1800))
            .unwrap();
        seed_initial_grants(&edge, &mut backend, dev, src, &[(alone, 1800), (shared, 7200)]).await;
        edge.fw.set_seeded_for_test(true);
        bypass.end_expired(&edge).await.unwrap();
        assert_eq!(edge.allows.list().len(), 4);

        bypass.clock_skew_s.store(3600, Ordering::SeqCst);
        edge.fw.set_seeded_for_test(false);
        bypass.end_expired(&edge).await.unwrap();
        let left = edge.allows.list();
        assert_eq!(
            left.iter().map(|a| &*a.allow_id).collect::<Vec<_>>(),
            ["a-1", "a-2", "a-3"],
            "an IP allow not before the helper told what is open"
        );
        edge.fw.set_seeded_for_test(true);
        bypass.end_expired(&edge).await.unwrap();
        let op = backend.try_recv().expect("the ended allow's entry closes");
        assert!(op.is_delete() && op.key() == v4_pair_key(src, alone));
        op.ack_ok();
        assert!(backend.try_recv().is_err(), "the other stays");
        assert!(edge.fw.holds_allow(dev, &v4_pair_key(src, shared)));
        let left = edge.allows.list();
        assert_eq!(left.iter().map(|a| &*a.allow_id).collect::<Vec<_>>(), ["a-3"]);
    }

    /// What was made or extended while the clock was two days ahead ends once it is right: a stored
    /// end days away would keep it open. A small step ends nothing.
    #[tokio::test]
    async fn an_allow_made_while_the_clock_was_ahead_ends_once_it_is_right() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        let dev = "aa:bb:cc:dd:ee:01";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let mac = crate::neighbours::parse_mac(dev).unwrap();
        edge.neighbours.replace_on(&on_br0(&[(src, mac)]));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), true);
        let (made, moved, near): (IpAddr, IpAddr, IpAddr) = (
            "93.184.216.131".parse().unwrap(),
            "93.184.216.132".parse().unwrap(),
            "93.184.216.133".parse().unwrap(),
        );
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let days = 2 * 86_400;
        let at = |s: i64| now + SignedDuration::from_secs(s);
        let ip = |id: &str, dst, from: i64, secs| test_ip_allow(id, dev, src, dst, at(from), secs);
        let name = |id: &str, from: i64, to: i64| StoredAllow {
            device: dev.into(),
            source_addr: src.to_string(),
            profile: Some("lan".into()),
            created_at: at(from),
            expires_at: at(to),
            ..crate::allows::tests::allow(id, AllowKind::Dns, 0)
        };
        for a in [
            ip("a-made", made, days, 3600),
            ip("a-moved", moved, 0, days + 7200),
            ip("a-near", near, 30, 3600),
            name("a-name", days, days + 3600),
            name("a-longer", 0, days + 1800),
        ] {
            edge.allows.upsert(a).unwrap();
        }
        seed_initial_grants(&edge, &mut backend, dev, src, &[(made, 3600), (near, 3600)]).await;
        edge.fw.set_seeded_for_test(true);

        // The clock is ahead: of those made before, one gets an earlier end and one a later.
        bypass.clock_skew_s.store(days, Ordering::SeqCst);
        let entry = |id: &str| AllowEntry {
            allow_id: Some(id.into()),
            block_id: None,
            ip: None,
            subdomains: None,
            expires_at: at(days + 3000).as_second(),
        };
        let entries = vec![entry("a-moved"), entry("a-longer")];
        apply_change(&bypass, &edge, &rt, &DeviceKey::Mac(mac), src, entries, false)
            .await
            .unwrap();
        assert_eq!(edge.allows.list().len(), 5);

        bypass.clock_skew_s.store(0, Ordering::SeqCst);
        bypass.end_expired(&edge).await.unwrap();
        let left = edge.allows.list();
        assert_eq!(left.iter().map(|a| &*a.allow_id).collect::<Vec<_>>(), ["a-near"]);
        let op = backend.try_recv().expect("its firewall entry closes");
        assert!(op.is_delete() && op.key() == v4_pair_key(src, made));
        op.ack_ok();
        assert!(backend.try_recv().is_err(), "the other stays");
        assert!(edge.fw.holds_allow(dev, &v4_pair_key(src, near)));
    }

    /// A maximum that drops while a change waits for the firewall caps the allow by the clock of
    /// then: if that was ahead, the allow ends once it is right.
    #[tokio::test]
    async fn an_allow_capped_while_the_clock_was_ahead_ends_once_it_is_right() {
        let cfg = test_bypass_cfg(true, false);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let key = DeviceKey::Mac(crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap());
        let now = Timestamp::now();
        let ahead = now + SignedDuration::from_hours(2);
        let lim = || Limits { max_duration: 3600 };
        for (clock, over) in [(ahead, true), (now, false)] {
            let mut a = crate::allows::tests::allow("a-1", AllowKind::Dns, 6 * 3600);
            let prev = a.clone();
            bypass
                .recheck_plan_target_and_expiry(&edge, &key, &mut a, Some(&prev), &[], lim(), clock, None)
                .unwrap();
            assert_eq!(a.expires_at, clock + SignedDuration::from_hours(1));
            assert_eq!(a.over(now), over);
        }
    }

    /// Holding allows back opens nothing longer: one whose time runs out or that is withdrawn closes
    /// and ends at once, and what the helper tells of later closes too if nothing permits it.
    #[tokio::test]
    async fn an_allow_on_hold_still_expires_and_is_withdrawn() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        edge.fw.set_seeded_for_test(true);
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        let dev = "aa:bb:cc:dd:ee:01";
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        edge.neighbours
            .replace_on(&on_br0(&[(src, crate::neighbours::parse_mac(dev).unwrap())]));
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let dsts: Vec<IpAddr> = (131..134)
            .map(|n| format!("93.184.216.{n}").parse().unwrap())
            .collect();
        // The last two still run for less than the hour that is permitted once 20 minutes passed.
        for (dst, secs) in dsts.iter().zip([600, 4000, 4000]) {
            edge.allows
                .upsert(test_ip_allow(&format!("a-{dst}"), dev, src, *dst, now, secs))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src, &[(*dst, 7200)]).await;
        }
        bypass.hold();
        let mut closed = |dst: IpAddr, why: &str| {
            let op = backend.try_recv().unwrap_or_else(|_| panic!("{why}: it closes"));
            assert!(op.is_delete() && op.key() == v4_pair_key(src, dst), "{why}");
            op.ack_ok();
        };

        bypass.clock_skew_s.store(1200, Ordering::SeqCst);
        bypass.end_expired(&edge).await.unwrap();
        closed(dsts[0], "its time ran out");
        bypass
            .revoke(&edge, &[format!("a-{}", dsts[1])], "core")
            .await
            .unwrap();
        closed(dsts[1], "withdrawn");
        let left = edge.allows.list();
        assert_eq!(
            left.iter().map(|a| a.target.clone()).collect::<Vec<_>>(),
            [dsts[2].to_string()]
        );

        // The first check is over before the helper tells what is open.
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        tokio::time::timeout(Duration::from_secs(10), async {
            while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first check");
        assert!(backend.try_recv().is_err(), "permitted");
        // A healthy trial closes nothing: not before its config is loaded, nor for a device that
        // is asleep.
        let running = edge.active();
        edge.active.store(Arc::default());
        bypass.recheck_all(&edge).await;
        assert!(backend.try_recv().is_err(), "no config yet");
        edge.active.store(running);
        edge.neighbours.replace_on(&[]);
        bypass.recheck_all(&edge).await;
        assert!(backend.try_recv().is_err(), "asleep");
        // A policy that permits only shorter ones: it closes until it is shortened.
        edge.neighbours
            .replace_on(&on_br0(&[(src, crate::neighbours::parse_mac(dev).unwrap())]));
        let running = edge.active();
        edge.active.store(Arc::new(active(short_bypass_runtime(60))));
        bypass.recheck_all(&edge).await;
        let op = backend
            .try_recv()
            .expect("it runs longer than is permitted: it closes");
        assert!(op.is_delete() && op.key() == v4_pair_key(src, dsts[2]));
        op.ack_ok();
        edge.active.store(running);
        seed_initial_grants(&edge, &mut backend, dev, src, &[(dsts[2], 7200)]).await;
        edge.assignment.slot().store(None);
        backend.set_connected(true);
        let op = tokio::time::timeout(Duration::from_secs(10), backend.recv())
            .await
            .expect("told by the helper, and nothing permits it: it closes")
            .unwrap();
        assert!(op.is_delete() && op.key() == v4_pair_key(src, dsts[2]));
        op.ack_ok();
        assert_eq!(edge.allows.list().len(), 1, "it doesn't end");
        rechecks.abort();
    }

    /// Until a trial has compared its policy no allow ends, though an entry that nothing permits
    /// closes. Released, they are judged: opened again, or ended.
    #[tokio::test]
    async fn allows_on_hold_close_but_end_only_once_released() {
        for permitted in [true, false] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            let dev = "aa:bb:cc:dd:ee:01";
            let src: IpAddr = "192.168.1.10".parse().unwrap();
            let dst: IpAddr = "93.184.216.131".parse().unwrap();
            edge.neighbours
                .replace_on(&on_br0(&[(src, crate::neighbours::parse_mac(dev).unwrap())]));
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(test_ip_allow("a-1", dev, src, dst, now, 1800))
                .unwrap();
            seed_initial_grants(&edge, &mut backend, dev, src, &[(dst, 1800)]).await;
            let assignment = edge.assignment.slot().load();
            edge.assignment.slot().store(None);

            bypass.hold();
            bypass.recheck_all(&edge).await;
            let op = backend.try_recv().expect("nothing permits it: it closes");
            assert!(op.is_delete() && op.key() == v4_pair_key(src, dst));
            op.ack_ok();
            assert_eq!(edge.allows.list().len(), 1, "it doesn't end");

            if permitted {
                edge.assignment.slot().store(assignment);
            }
            // Released while the re-checks already wait, as in a trial.
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::time::timeout(Duration::from_secs(10), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the first check");
            assert!(backend.try_recv().is_err() && edge.allows.list().len() == 1);
            let judged = async {
                bypass.release(&edge).await;
                assert_eq!(edge.allows.list().len(), usize::from(permitted), "judged at once");
                if permitted {
                    let op = backend.recv().await.unwrap();
                    assert!(op.is_ensure() && op.key() == v4_pair_key(src, dst));
                    op.ack_ok();
                }
            };
            tokio::time::timeout(Duration::from_secs(10), judged)
                .await
                .unwrap_or_else(|_| panic!("permitted {permitted}: judged once released"));
            rechecks.abort();
        }
    }

    #[tokio::test]
    async fn lifting_same_block_id_under_second_profile_keeps_first_profile_allow() {
        use crate::dns::BlockSource;
        use picket_api::duration::DurationStr;
        use picket_api::edge_config::{BlockResponse, Profile, TemporaryAllows};
        use picket_api::logs::Stage;
        use picket_wire::QName;

        let mut cfg = test_bypass_cfg(true, false);
        cfg.profiles.insert(
            "adults".into(),
            Profile {
                temporary_allows: TemporaryAllows {
                    self_service: true,
                    max_duration: DurationStr::hours(1),
                    ips: true,
                },
                ..Default::default()
            },
        );
        let (_dir, edge, bypass, rt) = build_offline_test_edge(&cfg);
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:12").unwrap();
        let dev = "aa:bb:cc:dd:ee:12";
        let key = DeviceKey::Mac(mac1);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours.replace_on(&on_br0(&[(src, mac1)]));

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        // Existing allow under profile "lan" with block_id "blk12345".
        let existing = StoredAllow {
            allow_id: "a-lan-existing".into(),
            kind: AllowKind::Dns,
            device: dev.into(),
            device_name: None,
            source_addr: src.to_string(),
            target: "first.example".into(),
            subdomains: Some(false),
            profile: Some("lan".into()),
            created_at: now,
            expires_at: now + SignedDuration::from_secs(1800),
            block_id: Some("blk12345".into()),
            block_time: Some(now - SignedDuration::from_secs(10)),
            block_ttl: Some(10),
            addresses: vec![],
            extra: Default::default(),
        };
        edge.allows.upsert(existing.clone()).unwrap();

        // Device is now assigned profile "adults" and encounters the same block_id "blk12345".
        let mut a = crate::testkit::assignment("adults", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        crate::testkit::hold(&edge, a, CONFIG);

        let bundle: Arc<str> = "block-common".into();
        let head: Arc<str> = "0".repeat(64).into();
        let prof_adults: Arc<str> = "adults".into();
        let br = BlockResponse {
            ttl: 10,
            ..BlockResponse::default()
        };
        let qn = QName::from_text("second.example").unwrap();
        bypass.ring.record(
            &key,
            &BlockNote {
                block_id: "blk12345",
                name: qn.as_name(),
                stage: Stage::Query,
                target: None,
                source: BlockSource::Bundle {
                    bundle: &bundle,
                    head: &head,
                },
                response: &br,
                profile: &prof_adults,
            },
        );

        let entry = AllowEntry {
            allow_id: None,
            block_id: Some("blk12345".into()),
            ip: None,
            expires_at: now.as_second() + 1200,
            subdomains: Some(false),
        };
        let views = bypass
            .change(&edge, &rt, &key, (src, Some(2)), vec![entry], false, "extension")
            .await
            .expect("lifting block_id under second profile creates separate allow");
        assert_eq!(views.len(), 2, "must return both profiles' allows: {views:?}");
        assert!(views.iter().any(|v| v.allow_id == existing.allow_id));
        assert!(
            views
                .iter()
                .any(|v| v.allow_id != existing.allow_id && v.target == "second.example")
        );

        let all = edge.allows.list();
        assert_eq!(all.len(), 2, "must keep both profiles' allows: {all:?}");
        let lan_allow = all.iter().find(|x| x.allow_id == existing.allow_id).unwrap();
        assert_eq!(lan_allow.profile.as_deref(), Some("lan"));
        assert_eq!(lan_allow.target, "first.example");
        assert_eq!(lan_allow.expires_at, existing.expires_at);
        let adults_allow = all
            .iter()
            .find(|x| x.profile.as_deref() == Some("adults"))
            .unwrap();
        assert_eq!(adults_allow.target, "second.example");
        assert_eq!(adults_allow.block_id.as_deref(), Some("blk12345"));
    }

    #[tokio::test]
    async fn extension_probe_matches_profile_and_refuses_shared_client_ip_allow() {
        use crate::dns::{BlockSource, RecentBlocks as _};
        use picket_api::edge_config::BlockResponse;
        use picket_api::logs::Stage;
        use picket_wire::QName;

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let _backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:13").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:14").unwrap();
        let src_other: IpAddr = "192.168.1.10".parse().unwrap();
        let src_own: IpAddr = "192.168.1.11".parse().unwrap();
        // mac1 holds src_own on br0; mac2 holds src_other on br0.
        edge.neighbours
            .replace_on(&on_br0(&[(src_other, mac2), (src_own, mac1)]));

        let key1 = DeviceKey::Mac(mac1);
        let bundle: Arc<str> = "block-common".into();
        let head: Arc<str> = "0".repeat(64).into();
        let prof_guest: Arc<str> = "guest".into();
        let prof_lan: Arc<str> = "lan".into();
        let br = BlockResponse {
            ttl: 60,
            ..BlockResponse::default()
        };
        let qn = QName::from_text("blocked.example").unwrap();
        bypass.ring.record(
            &key1,
            &BlockNote {
                block_id: "gst11111",
                name: qn.as_name(),
                stage: Stage::Query,
                target: None,
                source: BlockSource::Bundle {
                    bundle: &bundle,
                    head: &head,
                },
                response: &br,
                profile: &prof_guest,
            },
        );

        let hook = RingHook {
            bypass: Arc::clone(&bypass),
            fw: Arc::clone(&edge.fw),
            neighbours: Arc::clone(&edge.neighbours),
            interfaces: Arc::clone(&edge.dns.interfaces),
            allows: Arc::clone(&edge.allows),
            clock: Arc::clone(&edge.clock),
            allow_index: Arc::clone(&edge.dns.allow_index),
        };

        let make_query = |name: &str, qtype: u16| -> (Vec<u8>, Query) {
            let n = QName::from_text(name).unwrap();
            let mut buf = [0u8; 512];
            let len = picket_wire::upstream::write_query(
                &mut buf,
                n.as_name(),
                qtype,
                picket_wire::types::class::IN,
                &picket_wire::upstream::QueryParams {
                    id: 0x1234,
                    cd: false,
                    do_bit: false,
                    pad: false,
                },
            )
            .unwrap();
            let msg = buf[..len].to_vec();
            let q = picket_wire::check_query(&msg).unwrap();
            (msg, q)
        };

        // 1. Probing under "lan" must NOT return the ring entry recorded under "guest".
        let (msg, q) = make_query("blocked.example", rtype::A);
        let miss = hook.extension_probe(&key1, src_own, &q, &msg, &prof_lan).unwrap();
        assert_eq!(miss[3] & 0x0f, rcode::NOERROR as u8);
        assert_eq!(u16::from_be_bytes([miss[6], miss[7]]), 0, "miss has no answers");
        assert!(
            !miss.windows(8).any(|w| w == b"gst11111"),
            "miss must not carry guest profile's block_id"
        );

        // Probing under "guest" DOES hit the "guest" ring entry (carrying its EDE block_id).
        let hit = hook
            .extension_probe(&key1, src_own, &q, &msg, &prof_guest)
            .unwrap();
        assert!(
            hit.windows(8).any(|w| w == b"gst11111"),
            "matching profile probe includes EDE block_id"
        );

        // 2. PTR probe for an external IP when `client` (`src_other`) is NOT in `mac1`'s
        // addresses must NOT advertise a firewall block (NOERROR miss, not NXDOMAIN).
        let (ptr_msg, ptr_q) = make_query("93.100.51.198.in-addr.arpa", rtype::PTR);
        let refused_ptr = hook
            .extension_probe(&key1, src_other, &ptr_q, &ptr_msg, &prof_lan)
            .unwrap();
        assert_eq!(
            refused_ptr[3] & 0x0f,
            rcode::NOERROR as u8,
            "PTR probe from non-owned client IP must miss"
        );
        // From `src_own` (owned by `mac1` on enforcing br0), the same PTR probe reports NXDOMAIN.
        let blocked_ptr = hook
            .extension_probe(&key1, src_own, &ptr_q, &ptr_msg, &prof_lan)
            .unwrap();
        assert_eq!(
            blocked_ptr[3] & 0x0f,
            rcode::NXDOMAIN as u8,
            "PTR probe from owned client IP on enforcing interface reports firewall block"
        );
    }

    /// An edge with two networks of the same subnet: `lan` on link 2 and `guest` on link 3, each with
    /// its own profile.
    fn overlapping_networks() -> (tempfile::TempDir, Arc<Edge>, Arc<Bypass>) {
        use picket_api::duration::DurationStr;
        use picket_api::edge_config::{Profile, TemporaryAllows};
        use picket_api::unifi::{Assignment, NetworkAssignment};

        let mut cfg = test_bypass_cfg(true, false);
        cfg.profiles.insert(
            "guest".into(),
            Profile {
                temporary_allows: TemporaryAllows {
                    self_service: true,
                    max_duration: DurationStr::hours(1),
                    ips: true,
                },
                ..Default::default()
            },
        );
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);

        // Two networks (br0=link 2 -> lan, br10=link 3 -> guest) sharing 192.168.1.0/24 and fe80::/64
        // (with distinct gateway addresses so each link maps to its own network).
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.names.insert(3, Arc::from("br10"));
        let gw_br0: IpAddr = "192.168.1.1".parse().unwrap();
        let gw_br10: IpAddr = "192.168.1.254".parse().unwrap();
        let net4 = ipnet::IpNet::new(gw_br0, 24).unwrap().trunc();
        tbl.addrs.insert(gw_br0, 2);
        tbl.addrs.insert(gw_br10, 3);
        tbl.nets.push((net4, 2));
        tbl.nets.push((net4, 3));
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);

        let a = Assignment {
            site: "default".into(),
            generation: crate::testkit::GENERATION.into(),
            adoption_known: true,
            networks: vec![
                NetworkAssignment {
                    id: "lan".into(),
                    subnets: vec!["192.168.1.1/24".into()],
                    profile: Some("lan".into()),
                    ..Default::default()
                },
                NetworkAssignment {
                    id: "guest".into(),
                    subnets: vec!["192.168.1.254/24".into()],
                    profile: Some("guest".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        crate::testkit::hold(&edge, a, CONFIG);
        (_dir, edge, bypass)
    }

    /// A grant goes by the device's MAC. While it is away or may be back at the address it asked from,
    /// nothing is final, and no other device gets the allow.
    #[tokio::test]
    async fn a_grant_waits_for_its_device_and_goes_to_no_other() {
        use picket_api::edge_config::GrantedAllow;
        let mac = |n: u8| crate::neighbours::parse_mac(&format!("aa:bb:cc:dd:ee:{n}")).unwrap();
        let (own, other) = (mac(21), mac(22));
        let (asked, elsewhere): (IpAddr, IpAddr) =
            ("192.168.1.10".parse().unwrap(), "192.168.1.20".parse().unwrap());
        let now = Timestamp::now().as_second();
        let grant = |profile: &str| GrantedAllow {
            id: "g-000000000001".into(),
            source_addr: asked.to_string(),
            link: Some(2),
            device: Some(crate::neighbours::format_mac(&own)),
            target: "ads.example".into(),
            profile: Some(profile.into()),
            block_time: Some(now - 5),
            expires_at: now + 1800,
            duration_s: 1800,
            ..Default::default()
        };
        let (_dir, edge, bypass) = overlapping_networks();
        let judge = async |table: &[(IpAddr, crate::neighbours::Mac, u32)], g: GrantedAllow| {
            edge.neighbours.replace_on(table);
            let done = bypass.grant(&edge, &[g], None).await.unwrap();
            done.first().map(|(_, what)| what.clone())
        };
        for (away, table) in [
            ("nobody has the address", vec![]),
            ("another device has it", vec![(asked, other, 2)]),
            (
                "another device has it on the other network",
                vec![(asked, other, 3)],
            ),
            // `lan`'s profile isn't given there.
            (
                "it is on the other network",
                vec![(asked, own, 3), (asked, other, 2)],
            ),
        ] {
            assert_eq!(judge(&table, grant("lan")).await, None, "{away}");
            assert!(edge.allows.list().is_empty(), "{away}");
        }
        // It expired meanwhile: core ends it.
        let mut late = grant("lan");
        late.expires_at = now - 1;
        assert_eq!(judge(&[(asked, own, 2)], late).await, None);
        // Where it asked from, what the policy says is final.
        let refused = judge(&[(asked, own, 2)], grant("guest")).await;
        assert_eq!(refused.as_deref(), Some("bypass_off"));
        assert!(edge.allows.list().is_empty());

        // Back at another address, its old one taken: made for its MAC, once, with the end asked for.
        for _ in 0..2 {
            let made = judge(&[(elsewhere, own, 2), (asked, other, 2)], grant("lan")).await;
            assert_eq!(made.as_deref(), Some(picket_api::edge_config::GRANT_MADE));
            let all = edge.allows.list();
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].device, crate::neighbours::format_mac(&own));
            assert_eq!(all[0].expires_at.as_second(), now + 1800);
        }
    }

    /// An allow lasts no longer than it was asked for, though core's clock was hours ahead then: made at
    /// once, or later when its device is back. One made late with right clocks keeps its end.
    #[tokio::test]
    async fn a_grant_lasts_no_longer_than_it_was_asked_for() {
        use picket_api::edge_config::GrantedAllow;
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:21").unwrap();
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        for (what, away, left) in [
            ("ahead", false, 10 * 3600 + 900),
            ("ahead, the device away at first", true, 10 * 3600 + 900),
            ("right", false, 900),
            ("right, made after ten of its minutes", true, 300),
        ] {
            let (_dir, edge, bypass) = overlapping_networks();
            let from = Timestamp::now().as_second();
            let g = GrantedAllow {
                id: "g-000000000001".into(),
                source_addr: src.to_string(),
                device: Some(crate::neighbours::format_mac(&mac)),
                target: "ads.example".into(),
                profile: Some("lan".into()),
                expires_at: from + left,
                duration_s: 900,
                ..Default::default()
            };
            if away {
                let done = bypass.grant(&edge, std::slice::from_ref(&g), None).await.unwrap();
                assert!(done.is_empty() && edge.allows.list().is_empty(), "{what}");
            }
            edge.neighbours.replace_on(&[(src, mac, 2)]);
            bypass.grant(&edge, &[g], None).await.unwrap();
            let to = Timestamp::now().as_second();
            let end = edge.allows.list()[0].expires_at.as_second();
            let want = (from + left).min(from + 900)..=(from + left).min(to + 900);
            assert!(want.contains(&end), "{what}: {end} not in {want:?}");
        }
    }

    #[tokio::test]
    async fn grant_lifts_block_for_link_local_and_overlapping_subnet_using_recorded_link() {
        use picket_api::edge_config::GrantedAllow;
        let (_dir, edge, bypass) = overlapping_networks();

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:21").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:22").unwrap();
        let shared4: IpAddr = "192.168.1.10".parse().unwrap();
        let shared_ll: IpAddr = "fe80::10".parse().unwrap();
        edge.neighbours.replace_on(&[
            (shared4, mac1, 2),
            (shared4, mac2, 3),
            (shared_ll, mac1, 2),
            (shared_ll, mac2, 3),
        ]);

        let now = Timestamp::now().as_second();
        let g_ll = GrantedAllow {
            id: "g-000000000010".into(),
            source_addr: shared_ll.to_string(),
            link: Some(2),
            device: Some(crate::neighbours::format_mac(&mac1)),
            target: "ll.example".into(),
            subdomains: false,
            block_id: None,
            profile: Some("lan".into()),
            block_time: Some(now - 5),
            expires_at: now + 1800,
            duration_s: 1800,
        };
        let g_overlap = GrantedAllow {
            id: "g-000000000011".into(),
            source_addr: shared4.to_string(),
            link: Some(3),
            device: Some(crate::neighbours::format_mac(&mac2)),
            target: "overlap.example".into(),
            subdomains: false,
            block_id: None,
            profile: Some("guest".into()),
            block_time: Some(now - 5),
            expires_at: now + 1800,
            duration_s: 1800,
        };
        let g_no_link = GrantedAllow {
            id: "g-000000000012".into(),
            source_addr: shared4.to_string(),
            link: None,
            device: None,
            target: "ambiguous.example".into(),
            subdomains: false,
            block_id: None,
            profile: Some("lan".into()),
            block_time: Some(now - 5),
            expires_at: now + 1800,
            duration_s: 1800,
        };

        let res = bypass
            .grant(&edge, &[g_ll, g_overlap, g_no_link], None)
            .await
            .expect("grant batch runs");
        assert_eq!(
            res[0],
            (
                "g-000000000010".into(),
                picket_api::edge_config::GRANT_MADE.into()
            )
        );
        assert_eq!(
            res[1],
            (
                "g-000000000011".into(),
                picket_api::edge_config::GRANT_MADE.into()
            )
        );
        assert_ne!(
            res[2].1,
            picket_api::edge_config::GRANT_MADE,
            "grant without link on overlapping subnet must refuse"
        );

        let all = edge.allows.list();
        assert_eq!(all.len(), 2, "{all:?}");
        let a_ll = all.iter().find(|x| x.allow_id == "g-000000000010").unwrap();
        assert_eq!(a_ll.device, "aa:bb:cc:dd:ee:21");
        assert_eq!(a_ll.profile.as_deref(), Some("lan"));
        let a_ov = all.iter().find(|x| x.allow_id == "g-000000000011").unwrap();
        assert_eq!(a_ov.device, "aa:bb:cc:dd:ee:22");
        assert_eq!(a_ov.profile.as_deref(), Some("guest"));
    }

    #[tokio::test]
    async fn recheck_keeps_dns_allow_alive_on_overlapping_subnets() {
        use picket_api::duration::DurationStr;
        use picket_api::edge_config::{Profile, TemporaryAllows};
        use picket_api::unifi::{Assignment, NetworkAssignment};

        let mut cfg = test_bypass_cfg(true, false);
        cfg.profiles.insert(
            "guest".into(),
            Profile {
                temporary_allows: TemporaryAllows {
                    self_service: true,
                    max_duration: DurationStr::hours(1),
                    ips: true,
                },
                ..Default::default()
            },
        );
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);

        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.names.insert(3, Arc::from("br10"));
        let net4: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        tbl.addrs.insert("192.168.1.254".parse().unwrap(), 3);
        tbl.nets.push((net4, 2));
        tbl.nets.push((net4, 3));
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);

        let a = Assignment {
            site: "default".into(),
            generation: crate::testkit::GENERATION.into(),
            adoption_known: true,
            networks: vec![
                NetworkAssignment {
                    id: "lan".into(),
                    subnets: vec!["192.168.1.1/24".into()],
                    profile: Some("lan".into()),
                    ..Default::default()
                },
                NetworkAssignment {
                    id: "guest".into(),
                    subnets: vec!["192.168.1.254/24".into()],
                    profile: Some("guest".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        crate::testkit::hold(&edge, a, CONFIG);

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:31").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:32").unwrap();
        let shared: IpAddr = "192.168.1.10".parse().unwrap();
        // mac2 is listed last so by_ip[shared] == mac2, while mac1 still holds shared on link 2.
        edge.neighbours
            .replace_on(&[(shared, mac1, 2), (shared, mac2, 3)]);

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        edge.allows
            .upsert(StoredAllow {
                allow_id: "a-overlap-dns".into(),
                kind: AllowKind::Dns,
                device: "aa:bb:cc:dd:ee:31".into(),
                device_name: None,
                source_addr: shared.to_string(),
                target: "keep.example".into(),
                subdomains: Some(false),
                profile: Some("lan".into()),
                created_at: now,
                expires_at: now + SignedDuration::from_secs(1800),
                block_id: None,
                block_time: None,
                block_ttl: None,
                addresses: vec![],
                extra: Default::default(),
            })
            .unwrap();

        bypass.recheck(&edge, Scope::All).await;
        assert!(
            edge.allows.list().iter().any(|x| x.allow_id == "a-overlap-dns"),
            "DNS allow for mac1 on link 2 must survive recheck even when mac2 owns shared IP on link 3"
        );
    }

    /// The LAN of `br0_table`, and an IoT network no table here has.
    fn lan_and_iot(lan: Option<&str>, iot: Option<&str>) -> picket_api::unifi::Assignment {
        let net = |id: &str, subnet: &str, profile: Option<&str>| picket_api::unifi::NetworkAssignment {
            id: id.into(),
            subnets: vec![subnet.into()],
            profile: profile.map(Into::into),
            ..Default::default()
        };
        picket_api::unifi::Assignment {
            site: "default".into(),
            generation: crate::testkit::GENERATION.into(),
            adoption_known: true,
            networks: vec![
                net("lan", "192.168.1.1/24", lan),
                net("iot", "192.168.20.1/24", iot),
            ],
            ..Default::default()
        }
    }

    /// Loopback, and what `on_br0` adds.
    fn table_without_br0(on_br0: &[&str]) -> crate::dns::interfaces::Table {
        let mut t = crate::testkit::link_table("lo");
        t.names.insert(2, Arc::from("br0"));
        for n in on_br0 {
            let n: ipnet::IpNet = n.parse().unwrap();
            t.addrs.insert(n.addr(), 2);
            t.nets.push((n.trunc(), 2));
        }
        t
    }

    /// An allow of `aa:bb:cc:dd:ee:41`, made at 192.168.1.10 under `lan`.
    fn waiting_allow(kind: AllowKind) -> StoredAllow {
        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let ip = kind == AllowKind::Ip;
        StoredAllow {
            allow_id: "a-000000000041".into(),
            kind,
            device: "aa:bb:cc:dd:ee:41".into(),
            device_name: None,
            source_addr: "192.168.1.10".into(),
            target: if ip { "93.184.216.41" } else { "keep.example" }.into(),
            subdomains: None,
            block_id: None,
            profile: (!ip).then(|| "lan".into()),
            block_time: None,
            block_ttl: None,
            addresses: if ip { vec!["192.168.1.10".into()] } else { vec![] },
            created_at: now,
            expires_at: now + SignedDuration::from_secs(1800),
            extra: Default::default(),
        }
    }

    /// The allow of `kind` after a re-check of its device, seen at `at` on br0, under `a`, once
    /// `tables` were read; `None` if it ended.
    async fn after_recheck(
        kind: AllowKind,
        a: picket_api::unifi::Assignment,
        at: &[&str],
        tables: Vec<crate::dns::interfaces::Table>,
    ) -> Option<StoredAllow> {
        let mut cfg = test_bypass_cfg(true, false);
        let lan = cfg.profiles.get_mut("lan").unwrap();
        lan.temporary_allows.max_duration = picket_api::duration::DurationStr::minutes(5);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        crate::testkit::hold(&edge, a, CONFIG);
        for t in tables {
            edge.dns.interfaces.set(t);
        }
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let seen: Vec<_> = at.iter().map(|ip| (ip.parse().unwrap(), mac, 2)).collect();
        edge.neighbours.replace_on(&seen);
        edge.allows.upsert(waiting_allow(kind)).unwrap();
        bypass.recheck_all(&edge).await;
        edge.allows.list().pop()
    }

    /// An allow its assignment permits waits while its device's network has no address yet, whatever
    /// else the table holds: also when only a link-local address or one of a delegated prefix is
    /// known (#1920). Its profile's `max_duration` holds meanwhile.
    #[tokio::test]
    async fn an_allow_waits_for_its_networks_first_address() {
        for kind in [AllowKind::Dns, AllowKind::Ip] {
            for at in [
                &["192.168.1.10"][..],
                &["fe80::10"],
                &["192.168.1.10", "fe80::10"],
                &["192.168.1.10", "fe80::10", "2001:db8:1::10"],
            ] {
                for on_br0 in [&[][..], &["fe80::1/64"]] {
                    let mut a = lan_and_iot(Some("lan"), None);
                    a.networks[0].ipv6_pd = true;
                    let kept = after_recheck(kind, a, at, vec![table_without_br0(on_br0)]).await;
                    let kept = kept.unwrap_or_else(|| panic!("{kind:?} at {at:?}, br0 with {on_br0:?}"));
                    // Made for half an hour, now for five minutes at most.
                    assert!(kept.expires_at < waiting_allow(kind).expires_at - SignedDuration::from_mins(20));
                }
            }
        }
    }

    /// Only an allow the assignment permits waits, and only for a network whose address was in no
    /// table yet.
    #[tokio::test]
    async fn an_allow_that_is_not_waiting_for_its_network_ends() {
        let lan = || lan_and_iot(Some("lan"), None);
        let early = || table_without_br0(&[]);
        // The device's address is also in a wider network, which gives it nothing.
        let mut overlap = lan();
        overlap.networks[1].subnets = vec!["192.168.0.1/16".into()];
        for kind in [AllowKind::Dns, AllowKind::Ip] {
            for (why, a, at, tables) in [
                (
                    "the network's address went away",
                    lan(),
                    "192.168.1.10",
                    vec![br0_table(), early()],
                ),
                (
                    "the network has no profile now",
                    lan_and_iot(None, None),
                    "192.168.1.10",
                    vec![early()],
                ),
                (
                    "the device is on a network that gives it nothing",
                    lan(),
                    "192.168.20.10",
                    vec![early()],
                ),
                (
                    "two networks have the address",
                    overlap.clone(),
                    "192.168.1.10",
                    vec![early()],
                ),
                (
                    "no network has the address",
                    lan(),
                    "192.168.30.10",
                    vec![early()],
                ),
                (
                    "no network has the address, whatever its link-local one",
                    lan(),
                    "192.168.30.10 fe80::10",
                    vec![early()],
                ),
                (
                    "nor its global one",
                    lan(),
                    "2001:db8:30::10 fe80::10",
                    vec![early()],
                ),
                (
                    "the link has another network's address",
                    lan(),
                    "192.168.1.10",
                    vec![table_without_br0(&["192.168.30.1/24"])],
                ),
            ] {
                let after = after_recheck(kind, a, &at.split(' ').collect::<Vec<_>>(), tables).await;
                assert!(after.is_none(), "{kind:?}: {why}");
            }
        }
    }

    /// A device on br0 and on a link that has no address yet: its allow waits only if both
    /// networks permit it, also once br0's was read. It ends if nothing tells which network the
    /// other link is on.
    #[tokio::test]
    async fn an_allow_waits_only_if_every_awaited_network_permits_it() {
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let (early, br0_read) = (&[][..], &["192.168.1.1/24"][..]);
        let (prefix, shared) = (&["2001:db8:20::1/64"][..], &["192.168.20.1/24"][..]);
        for (why, on_br0, iot, overlap, on_iot, kept) in [
            ("both permit it", early, "lan", false, early, true),
            ("both permit it, one read", br0_read, "lan", false, early, true),
            ("one permits none", early, "strict", false, early, false),
            (
                "the one not read permits none",
                br0_read,
                "strict",
                false,
                early,
                false,
            ),
            ("one link fits two networks", early, "strict", true, early, false),
            (
                "one link has its delegated prefix only",
                early,
                "strict",
                false,
                prefix,
                false,
            ),
            (
                "one link's gateway is on another too",
                early,
                "strict",
                false,
                shared,
                false,
            ),
        ] {
            let mut cfg = test_bypass_cfg(true, false);
            cfg.profiles.insert("strict".into(), Default::default());
            let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
            let mut a = lan_and_iot(Some("lan"), Some(iot));
            if overlap {
                let mut wide = a.networks[1].clone();
                wide.id = "wide".into();
                wide.subnets = vec!["192.168.16.1/20".into()];
                a.networks.push(wide);
            }
            crate::testkit::hold(&edge, a, CONFIG);
            let mut table = table_without_br0(on_br0);
            for n in on_iot {
                let n: ipnet::IpNet = n.parse().unwrap();
                table.addrs.insert(n.addr(), 3);
                table.nets.push((n.trunc(), 3));
                if n.addr().is_ipv4() {
                    table.shared.insert(n.addr());
                }
            }
            edge.dns.interfaces.set(table);
            edge.neighbours.replace_on(&[
                ("192.168.1.10".parse().unwrap(), mac, 2),
                ("192.168.20.10".parse().unwrap(), mac, 3),
            ]);
            // A grant of core's is judged as the re-check judges the allow.
            let a = waiting_allow(AllowKind::Dns);
            let g = picket_api::edge_config::GrantedAllow {
                id: a.allow_id.clone(),
                source_addr: a.source_addr.clone(),
                link: Some(2),
                device: Some(a.device.clone()),
                target: a.target.clone(),
                profile: a.profile.clone(),
                expires_at: a.expires_at.as_second(),
                duration_s: 1800,
                ..Default::default()
            };
            bypass.grant(&edge, &[g], None).await.unwrap();
            assert_eq!(!edge.allows.list().is_empty(), kept, "a grant: {why}");
            edge.allows.upsert(a).unwrap();
            bypass.recheck_all(&edge).await;
            assert_eq!(!edge.allows.list().is_empty(), kept, "{why}");
        }
    }

    /// br0 with its gateway and delegated `prefixes`.
    fn br0_with(prefixes: &[&str]) -> Table {
        let mut t = br0_table();
        t.nets.extend(prefixes.iter().map(|p| (p.parse().unwrap(), 2)));
        t
    }

    /// Runs a catch-up and acknowledges what it grants: the source addresses.
    async fn catch_up_granting(
        edge: &Arc<Edge>,
        bypass: &Arc<Bypass>,
        backend: &mut crate::firewall::ManualFastBackend,
        before_ack: impl Fn(),
    ) -> Vec<IpAddr> {
        let mut granted = vec![];
        let run = bypass.recheck(edge, Scope::CatchUp);
        tokio::pin!(run);
        loop {
            tokio::select! {
                biased;
                op = backend.recv() => {
                    let op = op.unwrap();
                    if op.is_ensure() {
                        granted.extend(op.key().src);
                        before_ack();
                    }
                    op.ack_ok();
                }
                () = &mut run => return granted,
            }
        }
    }

    /// An IP allow stays while its device has an address of a delegated prefix the table lacks
    /// (#1935), if another address of it on that link permits it. Nothing is open for the address
    /// meanwhile, new addresses still get their entry, and it gets its own again once the prefix is
    /// read.
    #[tokio::test]
    async fn an_ip_allow_stays_while_a_delegated_prefix_is_missing() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].ipv6_pd = true;
        crate::testkit::hold(&edge, a, CONFIG);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (v4, old, new) = (ip("192.168.1.10"), ip("2001:db8:1::10"), ip("2001:db8:2::10"));
        edge.allows
            .upsert(StoredAllow {
                target: "2606:4700::41".into(),
                addresses: vec![],
                ..waiting_allow(AllowKind::Ip)
            })
            .unwrap();
        let listed = || {
            let a = edge.allows.list().pop().expect("the allow stays");
            a.addresses.iter().map(|x| ip(x)).collect::<Vec<_>>()
        };
        let open = |src: IpAddr| {
            let key = FwKey {
                set: SetId::P6,
                ingress: picket_api::helper::IfName::new("br0"),
                src: Some(src),
                dst: ip("2606:4700::41"),
            };
            edge.fw.holds_allow("aa:bb:cc:dd:ee:41", &key)
        };

        edge.neighbours.replace_on(&on_br0(&[(v4, mac), (old, mac)]));
        edge.dns.interfaces.set(br0_with(&["2001:db8:1::/64"]));
        assert_eq!(
            catch_up_granting(&edge, &bypass, &mut backend, || {}).await,
            [old]
        );
        assert!(open(old));

        // The prefix goes while the clock isn't synchronised, under a lease the boot clock judges:
        // the entry closes, and the allow still lists its address.
        let h = edge.assignment.held().unwrap();
        edge.assignment.store(Some(crate::assignment::Held {
            lease: h.lease.clone(),
            assignment: Arc::clone(&h.assignment),
            paired: h.paired.clone(),
            boot_expires: Some(i64::MAX),
        }));
        edge.clock.set(false);
        bypass.recheck_all(&edge).await;
        assert!(open(old), "still permitted");
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        // It has checked once, and follows the tables from now on.
        tokio::time::timeout(Duration::from_secs(10), async {
            while bypass.catchups_completed_for_test() < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first check");
        assert!(open(old));
        edge.dns.interfaces.set(br0_with(&[]));
        let op = tokio::time::timeout(Duration::from_secs(10), backend.recv())
            .await
            .expect("the new table is judged")
            .unwrap();
        assert!(op.is_delete() && op.key().src == Some(old));
        op.ack_ok();
        assert!(listed() == [old] && !open(old));
        rechecks.abort();
        assert!(rechecks.await.unwrap_err().is_cancelled());
        edge.clock.set(true);

        // The prefix goes: so does the address's entry, not the allow.
        edge.dns.interfaces.set(br0_with(&[]));
        assert!(
            catch_up_granting(&edge, &bypass, &mut backend, || {})
                .await
                .is_empty()
        );
        assert!(listed().is_empty() && !open(old));
        assert!(bypass.deferred_expansion.load(Ordering::SeqCst), "judged again");

        // Another prefix comes. The device has an address there, and still its old one.
        edge.neighbours
            .replace_on(&on_br0(&[(v4, mac), (old, mac), (new, mac)]));
        edge.dns.interfaces.set(br0_with(&["2001:db8:2::/64"]));
        assert_eq!(
            catch_up_granting(&edge, &bypass, &mut backend, || {}).await,
            [new]
        );
        assert_eq!(listed(), [new]);

        // That prefix goes too, while the grant of a third address awaits its ack.
        let third = ip("2001:db8:3::10");
        edge.neighbours
            .replace_on(&on_br0(&[(v4, mac), (old, mac), (new, mac), (third, mac)]));
        edge.dns
            .interfaces
            .set(br0_with(&["2001:db8:2::/64", "2001:db8:3::/64"]));
        let gone = || edge.dns.interfaces.set(br0_with(&["2001:db8:3::/64"]));
        assert_eq!(
            catch_up_granting(&edge, &bypass, &mut backend, gone).await,
            [third]
        );
        assert_eq!(listed(), [third]);
        assert!(!open(new) && open(third));

        // A table that may lack local addresses holds up new grants, not closing what is late.
        let fourth = ip("2001:db8:1::11");
        edge.dns
            .interfaces
            .set(br0_with(&["2001:db8:1::/64", "2001:db8:3::/64"]));
        edge.neighbours
            .replace_on(&on_br0(&[(v4, mac), (fourth, mac), (third, mac)]));
        let partial = || {
            let t = br0_with(&["2001:db8:1::/64"]);
            edge.dns.interfaces.set_with_local_uncertainty(t, true);
        };
        assert_eq!(
            catch_up_granting(&edge, &bypass, &mut backend, partial).await,
            [fourth]
        );
        assert!(!open(third) && !open(fourth) && listed().is_empty());
        edge.neighbours
            .replace_on(&on_br0(&[(v4, mac), (old, mac), (new, mac), (third, mac)]));

        // The old ones are back.
        edge.dns
            .interfaces
            .set(br0_with(&["2001:db8:1::/64", "2001:db8:2::/64"]));
        let mut again = catch_up_granting(&edge, &bypass, &mut backend, || {}).await;
        again.sort_unstable();
        assert_eq!(again, [old, new]);
        assert!(open(old) && open(new));
    }

    /// An address without its prefix that shows up while another one's grant awaits the helper
    /// doesn't end the allow either.
    #[tokio::test]
    async fn an_address_without_its_prefix_during_a_grant_ends_no_allow() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].ipv6_pd = true;
        crate::testkit::hold(&edge, a, CONFIG);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let v4: IpAddr = "192.168.1.10".parse().unwrap();
        edge.neighbours.replace_on(&on_br0(&[(v4, mac)]));
        edge.dns.interfaces.set(br0_with(&[]));
        edge.allows
            .upsert(StoredAllow {
                addresses: vec![],
                ..waiting_allow(AllowKind::Ip)
            })
            .unwrap();
        let late = || {
            let v6 = "2001:db8:1::10".parse().unwrap();
            edge.neighbours.replace_on(&on_br0(&[(v4, mac), (v6, mac)]));
        };
        assert_eq!(catch_up_granting(&edge, &bypass, &mut backend, late).await, [v4]);
        let a = edge.allows.list().pop().expect("the allow stays");
        assert_eq!(a.addresses, [v4.to_string()]);
    }

    /// A grant whose address loses its prefix while the helper is asked doesn't stay open.
    #[tokio::test]
    async fn a_grant_ends_when_its_prefix_goes_before_the_ack() {
        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].ipv6_pd = true;
        crate::testkit::hold(&edge, a, CONFIG);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend available");
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let v6: IpAddr = "2001:db8:1::10".parse().unwrap();
        edge.neighbours
            .replace_on(&on_br0(&[("192.168.1.10".parse().unwrap(), mac), (v6, mac)]));
        edge.dns.interfaces.set(br0_with(&["2001:db8:1::/64"]));
        // Listed, but its entry is gone: granted again.
        edge.allows
            .upsert(StoredAllow {
                target: "2606:4700::41".into(),
                addresses: vec![v6.to_string()],
                ..waiting_allow(AllowKind::Ip)
            })
            .unwrap();
        let gone = || edge.dns.interfaces.set(br0_with(&[]));
        assert_eq!(catch_up_granting(&edge, &bypass, &mut backend, gone).await, [v6]);
        let a = edge.allows.list().pop().expect("the allow stays");
        assert!(a.addresses.is_empty());
        let key = FwKey {
            set: SetId::P6,
            ingress: picket_api::helper::IfName::new("br0"),
            src: Some(v6),
            dst: "2606:4700::41".parse().unwrap(),
        };
        assert!(!edge.fw.holds_allow("aa:bb:cc:dd:ee:41", &key));
        assert!(bypass.deferred_expansion.load(Ordering::SeqCst), "judged again");
        edge.dns.interfaces.set(br0_with(&["2001:db8:1::/64"]));
        assert_eq!(catch_up_granting(&edge, &bypass, &mut backend, || {}).await, [v6]);
    }

    /// An address without its subnet can't be what permits a DNS allow, and a connected prefix that
    /// isn't a /64 places none.
    #[tokio::test]
    async fn only_a_placed_address_permits_an_allow() {
        // br0 has both networks. Only IoT gives `lan`, and only at its subnet not read yet.
        let mut a = lan_and_iot(None, Some("lan"));
        a.networks[1].subnets.push("fd00:20::1/64".into());
        let mut both = br0_table();
        both.addrs.insert("192.168.20.1".parse().unwrap(), 2);
        both.nets.push(("192.168.20.0/24".parse().unwrap(), 2));
        let at = ["192.168.1.10", "fd00:20::10"];
        assert!(
            after_recheck(AllowKind::Dns, a.clone(), &at, vec![both.clone()])
                .await
                .is_none()
        );
        // Nor does it wait where both permit it: the device has no address on IoT.
        a.networks[0].profile = Some("lan".into());
        assert!(after_recheck(AllowKind::Ip, a, &at, vec![both]).await.is_none());

        // One missing address fits another network too, though its /24 would be LAN's.
        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].subnets.push("192.168.30.1/24".into());
        a.networks[1].subnets = vec!["192.168.30.129/25".into()];
        let at = ["192.168.1.10", "192.168.30.10", "192.168.30.200"];
        let after = after_recheck(AllowKind::Ip, a, &at, vec![br0_table()]).await;
        assert!(after.is_none());

        // A connected /64 places no address on a network without prefix delegation.
        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].subnets.push("2001:db8:1::1/63".into());
        let at = ["2001:db8:1:1::10", "2001:db8:1::10"];
        let table = br0_with(&["2001:db8:1:1::/64"]);
        assert!(after_recheck(AllowKind::Ip, a, &at, vec![table]).await.is_none());

        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].ipv6_pd = true;
        for at in [
            &["2001:db8:1::10", "2001:db8:1:0:1::10"][..],
            &["fe80::10", "2001:db8:1::10", "2001:db8:1:0:1::10"],
        ] {
            let table = br0_with(&["2001:db8:1::/80"]);
            let after = after_recheck(AllowKind::Ip, a.clone(), at, vec![table]).await;
            assert!(after.is_none(), "{at:?}");
        }
    }

    /// An address without its subnet on one link takes nothing from the same address on another.
    #[tokio::test]
    async fn an_address_missing_its_subnet_on_one_link_still_counts_on_another() {
        let cfg = {
            let mut c = test_bypass_cfg(true, false);
            c.profiles.insert("other".into(), c.profiles["lan"].clone());
            c
        };
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&cfg);
        let mut a = lan_and_iot(Some("lan"), Some("other"));
        a.networks[0].ipv6_pd = true;
        a.networks[1].subnets.push("2001:db8:1::1/64".into());
        crate::testkit::hold(&edge, a, CONFIG);
        let mut t = br0_with(&["2001:db8:1::/64"]);
        t.addrs.insert("192.168.20.1".parse().unwrap(), 3);
        t.nets.push(("192.168.20.0/24".parse().unwrap(), 3));
        edge.dns.interfaces.set(t);
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let v6: IpAddr = "2001:db8:1::10".parse().unwrap();
        edge.neighbours.replace_on(&[
            (v6, mac, 2),
            (v6, mac, 3),
            ("192.168.20.10".parse().unwrap(), mac, 3),
        ]);
        edge.allows.upsert(waiting_allow(AllowKind::Dns)).unwrap();
        bypass.recheck_all(&edge).await;
        assert_eq!(edge.allows.list().len(), 1);
        // An IP allow is stored without links: the address can't wait on one and count on another.
        edge.allows
            .upsert(StoredAllow {
                allow_id: "a-000000000042".into(),
                addresses: vec![v6.to_string()],
                ..waiting_allow(AllowKind::Ip)
            })
            .unwrap();
        bypass.recheck_all(&edge).await;
        assert!(edge.allows.list().iter().all(|a| a.kind == AllowKind::Dns));
    }

    /// A UniFi device is judged by its tag on any network, so its address needs no prefix.
    #[tokio::test]
    async fn a_tagged_devices_address_needs_no_prefix() {
        let mut a = lan_and_iot(None, None);
        a.networks[0].ipv6_pd = true;
        a.devices.push(picket_api::unifi::DeviceAssignment {
            mac: "aa:bb:cc:dd:ee:41".into(),
            adoption: picket_api::unifi::Adoption::Adopted,
            is_gateway: false,
            profiles: vec!["lan".into()],
            allowed: vec![],
        });
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&test_bypass_cfg(true, false));
        crate::testkit::hold(&edge, a, CONFIG);
        edge.dns.interfaces.set(br0_with(&[]));
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let gua = "2001:db8:1::10";
        edge.neighbours.replace_on(&on_br0(&[
            ("192.168.1.10".parse().unwrap(), mac),
            (gua.parse().unwrap(), mac),
        ]));
        edge.allows
            .upsert(StoredAllow {
                addresses: vec![gua.into()],
                ..waiting_allow(AllowKind::Ip)
            })
            .unwrap();
        bypass.recheck_all(&edge).await;
        let a = edge.allows.list().pop().expect("the allow stays");
        assert_eq!(a.addresses, [gua]);
    }

    /// An IP allow waits for a second listed subnet of the link's network too, unless its gateway
    /// address was there and went away.
    #[tokio::test]
    async fn an_ip_allow_waits_for_its_networks_second_subnet() {
        let mut a = lan_and_iot(Some("lan"), None);
        a.networks[0].subnets.push("fd00:1::1/64".into());
        let at = ["192.168.1.10", "fd00:1::10"];
        let after = after_recheck(AllowKind::Ip, a.clone(), &at, vec![br0_table()]).await;
        assert!(after.is_some(), "not read yet");
        let mut both = br0_table();
        both.addrs.insert("fd00:1::1".parse().unwrap(), 2);
        both.nets.push(("fd00:1::/64".parse().unwrap(), 2));
        let after = after_recheck(AllowKind::Ip, a, &at, vec![both, br0_table()]).await;
        assert!(after.is_none(), "gone");
    }

    /// An address of a missing prefix keeps no allow that its device's other addresses, or the
    /// network of its link, don't permit.
    #[tokio::test]
    async fn a_missing_prefix_keeps_no_allow_the_device_may_not_have() {
        let gua = "2001:db8:1::10";
        let (v4_gua, ll_gua) = (["192.168.1.10", gua], ["fe80::10", gua]);
        let pd = |lan: Option<&str>, iot: Option<&str>| {
            let mut a = lan_and_iot(lan, iot);
            a.networks[0].ipv6_pd = true;
            a
        };
        // br0 also holds the IoT network, so nothing tells whose prefix is missing.
        let two_networks = || {
            let mut t = br0_table();
            t.addrs.insert("192.168.20.1".parse().unwrap(), 2);
            t.nets.push(("192.168.20.0/24".parse().unwrap(), 2));
            t
        };
        // The prefix is another link's.
        let elsewhere = || {
            let mut t = br0_table();
            t.nets.push(("2001:db8:1::/64".parse().unwrap(), 3));
            t
        };
        // A DNS allow needs only one address that permits it: here none does.
        let unlisted = ["192.168.30.10", gua];
        let after = after_recheck(
            AllowKind::Dns,
            pd(Some("lan"), None),
            &unlisted,
            vec![br0_table()],
        )
        .await;
        assert!(after.is_none(), "no address on the network");
        let ip = AllowKind::Ip;
        for (why, kept, a, at, table) in [
            (
                "its IPv4 address permits it",
                true,
                pd(Some("lan"), None),
                &v4_gua[..],
                br0_table(),
            ),
            (
                "its link-local one does",
                true,
                pd(Some("lan"), None),
                &ll_gua[..],
                br0_table(),
            ),
            (
                "no address of its own permits it",
                false,
                pd(Some("lan"), None),
                &[gua][..],
                br0_table(),
            ),
            (
                "its network has no profile",
                false,
                pd(None, None),
                &v4_gua[..],
                br0_table(),
            ),
            (
                "no delegated prefix here",
                false,
                lan_and_iot(Some("lan"), None),
                &v4_gua[..],
                br0_table(),
            ),
            (
                "two networks on the link",
                false,
                pd(Some("lan"), None),
                &v4_gua[..],
                two_networks(),
            ),
            (
                "another link's prefix",
                false,
                pd(Some("lan"), None),
                &v4_gua[..],
                elsewhere(),
            ),
        ] {
            let after = after_recheck(ip, a, at, vec![table]).await;
            assert_eq!(after.is_some(), kept, "{why}");
        }
    }

    /// The re-check task judges a waiting allow once for each table read, not in a loop, and ends
    /// it when the network's address shows the device may no longer use the profile.
    #[tokio::test]
    async fn a_waiting_allow_is_judged_by_each_new_table_without_a_busy_loop() {
        let (_dir, edge, bypass, _rt) = build_offline_test_edge(&test_bypass_cfg(true, false));
        crate::testkit::hold(&edge, lan_and_iot(Some("lan"), None), CONFIG);
        edge.dns.interfaces.set(table_without_br0(&[]));
        edge.allows.upsert(waiting_allow(AllowKind::Dns)).unwrap();
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let catch_ups = |n: u64| {
            let bypass = Arc::clone(&bypass);
            async move {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while bypass.catchups_completed.load(Ordering::SeqCst) < n {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the catch-up runs");
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), n);
            }
        };
        let task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        catch_ups(1).await;

        // The device is seen, by its own neighbour event.
        edge.neighbours
            .replace_on(&on_br0(&[("192.168.1.10".parse().unwrap(), mac)]));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !bypass.deferred_expansion.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the allow waits");
        catch_ups(1).await;
        edge.dns.interfaces.set(table_without_br0(&[]));
        catch_ups(2).await;
        assert_eq!(edge.allows.list().len(), 1);

        // The network's address comes: the allow is judged for good.
        edge.dns.interfaces.set(br0_table());
        catch_ups(3).await;
        assert_eq!(edge.allows.list().len(), 1);
        assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
        crate::testkit::hold(&edge, lan_and_iot(None, None), CONFIG);
        bypass.recheck_all(&edge).await;
        assert!(edge.allows.list().is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn other_profiles_cached_block_does_not_cause_too_short() {
        use crate::dns::BlockSource;
        use picket_api::edge_config::BlockResponse;
        use picket_api::logs::Stage;
        use picket_wire::QName;

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, rt) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &br0_ingress(&edge, &cfg))
            .expect("manual backend");
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:41").unwrap();
        let key = DeviceKey::Mac(mac1);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "93.184.216.191".parse().unwrap();
        edge.neighbours.replace_on(&on_br0(&[(src, mac1)]));

        let bundle: Arc<str> = "block-common".into();
        let head: Arc<str> = "0".repeat(64).into();
        let prof_lan: Arc<str> = "lan".into();
        let prof_other: Arc<str> = "other".into();
        let qn = QName::from_text("ads.example").unwrap();
        let br_short = BlockResponse {
            ttl: 10,
            ..BlockResponse::default()
        };
        let br_long = BlockResponse {
            ttl: 600,
            ..BlockResponse::default()
        };

        // 1. Standalone DNS allow under "lan": a 600s block cached under "other" must not cause
        // too_short for a 120s allow under "lan" (whose own block has a 10s TTL / 65s hold).
        bypass.ring.record(
            &key,
            &BlockNote {
                block_id: "lan00001",
                name: qn.as_name(),
                stage: Stage::Query,
                target: None,
                source: BlockSource::Bundle {
                    bundle: &bundle,
                    head: &head,
                },
                response: &br_short,
                profile: &prof_lan,
            },
        );
        bypass.ring.record(
            &key,
            &BlockNote {
                block_id: "oth00001",
                name: qn.as_name(),
                stage: Stage::Query,
                target: None,
                source: BlockSource::Bundle {
                    bundle: &bundle,
                    head: &head,
                },
                response: &br_long,
                profile: &prof_other,
            },
        );

        let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let views = bypass
            .change(
                &edge,
                &rt,
                &key,
                (src, Some(2)),
                vec![AllowEntry {
                    allow_id: None,
                    block_id: Some("lan00001".into()),
                    ip: None,
                    expires_at: now.as_second() + 120,
                    subdomains: Some(false),
                }],
                false,
                "extension",
            )
            .await
            .expect("other profile's 600s block must not cause too_short");
        assert_eq!(views.len(), 1);
        let allow_id = views[0].allow_id.clone();

        // 2. Mid-batch recheck: while awaiting an IP allow ack, another profile's 600s block for
        // the same name arrives in the ring; the batch must still succeed for "lan".
        let entries = vec![
            AllowEntry {
                allow_id: None,
                block_id: None,
                ip: Some(dst.to_string()),
                expires_at: now.as_second() + 180,
                subdomains: None,
            },
            AllowEntry {
                allow_id: Some(allow_id),
                block_id: None,
                ip: None,
                expires_at: now.as_second() + 180,
                subdomains: None,
            },
        ];
        let req = tokio::spawn({
            let (b, e, rt, k) = (
                Arc::clone(&bypass),
                Arc::clone(&edge),
                Arc::clone(&rt),
                key.clone(),
            );
            async move {
                b.change(&e, &rt, &k, (src, Some(2)), entries, false, "extension")
                    .await
            }
        });
        let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
            .await
            .expect("IP Ensure")
            .unwrap();
        bypass.ring.record(
            &key,
            &BlockNote {
                block_id: "oth00002",
                name: qn.as_name(),
                stage: Stage::Query,
                target: None,
                source: BlockSource::Bundle {
                    bundle: &bundle,
                    head: &head,
                },
                response: &br_long,
                profile: &prof_other,
            },
        );
        op.ack_ok();
        let batch_views = req
            .await
            .unwrap()
            .expect("other profile's mid-batch block must not fail recheck_plan_target_and_expiry");
        assert_eq!(batch_views.len(), 2);
    }

    #[tokio::test]
    async fn network_move_during_allow_grant_rolls_back_and_refuses() {
        use picket_api::duration::DurationStr;
        use picket_api::edge_config::{FwMode, Profile, TemporaryAllows};
        use picket_api::unifi::{Assignment, NetworkAssignment};
        use picket_api::unifi_nat::AppliedNetwork;

        for dest_bypass_enabled in [false, true] {
            let mut cfg = test_bypass_cfg(true, true);
            cfg.profiles.insert(
                "guest".into(),
                Profile {
                    temporary_allows: TemporaryAllows {
                        self_service: dest_bypass_enabled,
                        max_duration: DurationStr::secs(300),
                        ips: dest_bypass_enabled,
                    },
                    ..Default::default()
                },
            );
            cfg.unifi.networks.push(AppliedNetwork {
                network: "guest".into(),
                destination: FwMode::Enforce,
                ..Default::default()
            });

            let (_dir, edge, bypass, rt) = build_offline_test_edge(&cfg);
            let make_tbl = || {
                let mut tbl = crate::dns::interfaces::Table::default();
                tbl.names.insert(2, Arc::from("br0"));
                tbl.names.insert(3, Arc::from("br10"));
                let net4: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
                tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
                tbl.addrs.insert("192.168.1.254".parse().unwrap(), 3);
                tbl.nets.push((net4, 2));
                tbl.nets.push((net4, 3));
                tbl
            };
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);

            let a = Assignment {
                site: "default".into(),
                generation: crate::testkit::GENERATION.into(),
                adoption_known: true,
                networks: vec![
                    NetworkAssignment {
                        id: crate::testkit::NETWORK.into(),
                        subnets: vec!["192.168.1.1/24".into()],
                        profile: Some("lan".into()),
                        ..Default::default()
                    },
                    NetworkAssignment {
                        id: "guest".into(),
                        subnets: vec!["192.168.1.254/24".into()],
                        profile: Some("guest".into()),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            };
            let ingress = crate::network_dns::ingress(&cfg, Some(&a), &make_tbl());
            crate::testkit::hold(&edge, a, CONFIG);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg, &ingress)
                .expect("manual backend");

            let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:51").unwrap();
            let dev = "aa:bb:cc:dd:ee:51";
            let key = DeviceKey::Mac(mac1);
            let src: IpAddr = "192.168.1.10".parse().unwrap();
            let dst: IpAddr = "93.184.216.192".parse().unwrap();
            edge.neighbours.replace_on(&[(src, mac1, 2)]);

            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let entry = AllowEntry {
                allow_id: None,
                block_id: None,
                ip: Some(dst.to_string()),
                expires_at: now.as_second() + 1800,
                subdomains: None,
            };
            let req = tokio::spawn({
                let (b, e, rt, k) = (
                    Arc::clone(&bypass),
                    Arc::clone(&edge),
                    Arc::clone(&rt),
                    key.clone(),
                );
                async move {
                    b.change(&e, &rt, &k, (src, Some(2)), vec![entry], false, "extension")
                        .await
                }
            });

            let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("Ensure on br0")
                .unwrap();
            assert!(op.is_ensure() && op.key() == v4_pair_key(src, dst));

            // While awaiting br0's ack, the device moves with the SAME IP from br0 (link 2) to
            // br10 (link 3).
            edge.neighbours.replace_on(&[(src, mac1, 3)]);
            op.ack_ok();

            let err = req
                .await
                .unwrap()
                .expect_err("same-IP move to another network during allow grant must refuse");
            assert!(
                matches!(err.status, StatusCode::FORBIDDEN | StatusCode::CONFLICT),
                "dest_bypass_enabled={dest_bypass_enabled}: {err:?}"
            );
            let undo = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("rollback Delete on br0")
                .unwrap();
            assert!(undo.is_delete() && undo.key() == v4_pair_key(src, dst));
            undo.ack_ok();
            assert!(
                edge.allows.list().is_empty(),
                "no allow committed after network move (dest_bypass_enabled={dest_bypass_enabled})"
            );
            assert!(
                !edge.fw.holds_allow(dev, &v4_pair_key(src, dst)),
                "br0 allow must be retired"
            );
        }
    }

    #[tokio::test]
    async fn none_network_does_not_bypass_restrictive_governing_profile() {
        use picket_api::edge_config::{Profile, TemporaryAllows};
        use picket_api::unifi::{Assignment, ClientAssignment, NetworkAssignment};

        let mut cfg = test_bypass_cfg(false, false);
        cfg.profiles.clear();
        cfg.profiles.insert(
            "restrictive".into(),
            Profile {
                dns_name: "restrictive".into(),
                temporary_allows: TemporaryAllows {
                    self_service: false,
                    max_duration: picket_api::duration::DurationStr::secs(0),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        cfg.profiles.insert(
            "named_ok".into(),
            Profile {
                dns_name: "named-ok".into(),
                temporary_allows: TemporaryAllows {
                    self_service: true,
                    max_duration: picket_api::duration::DurationStr::hours(1),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let (_dir, edge, _bypass, rt) = build_offline_test_edge(&cfg);
        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:99").unwrap();
        let ip_restrictive: IpAddr = "192.168.10.5".parse().unwrap();
        let ip_none_net: IpAddr = "192.168.20.5".parse().unwrap();

        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.names.insert(3, Arc::from("br10"));
        let gw_r: IpAddr = "192.168.10.1".parse().unwrap();
        let gw_n: IpAddr = "192.168.20.1".parse().unwrap();
        tbl.addrs.insert(gw_r, 2);
        tbl.addrs.insert(gw_n, 3);
        tbl.nets.push((ipnet::IpNet::new(gw_r, 24).unwrap().trunc(), 2));
        tbl.nets.push((ipnet::IpNet::new(gw_n, 24).unwrap().trunc(), 3));
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
        edge.neighbours
            .replace_on(&[(ip_restrictive, mac1, 2), (ip_none_net, mac1, 3)]);

        let a = Assignment {
            site: "default".into(),
            generation: crate::testkit::GENERATION.into(),
            adoption_known: true,
            networks: vec![
                NetworkAssignment {
                    id: "net-restrictive".into(),
                    subnets: vec!["192.168.10.1/24".into()],
                    profile: Some("restrictive".into()),
                    ..Default::default()
                },
                NetworkAssignment {
                    id: "net-none".into(),
                    subnets: vec!["192.168.20.1/24".into()],
                    profile: Some(picket_api::unifi::NONE_PROFILE.into()),
                    additional: vec!["named_ok".into()],
                    ..Default::default()
                },
            ],
            clients: vec![ClientAssignment {
                mac: "aa:bb:cc:dd:ee:99".into(),
                profiles: vec![],
                allowed: vec!["named_ok".into()],
            }],
            ..Default::default()
        };
        crate::testkit::hold(&edge, a, CONFIG);

        let active = edge.active();
        let addrs: Vec<Scoped> = vec![(ip_restrictive, Some(2)), (ip_none_net, Some(3))];
        let key = DeviceKey::Mac(mac1);
        let gov = governing(&edge, &active, &edge.dns.interfaces.snapshot(), &rt, &key, &addrs);
        assert!(!gov.missing_identity);
        assert!(gov.any_missing_ordinary, "net-none lacks an ordinary profile");
        assert!(
            gov.profiles.iter().any(|p| p.id.as_ref() == "restrictive"),
            "ordinary profile from restrictive network must be preserved"
        );
        let profs = allow_profiles(
            &edge,
            &active,
            &edge.dns.interfaces.snapshot(),
            &rt,
            &key,
            &addrs,
            &gov,
            AllowKind::Dns,
            Some("named_ok"),
        )
        .expect("named_ok is authorised");
        assert!(
            profs.iter().any(|p| p.id.as_ref() == "restrictive"),
            "restrictive profile must remain in governing set"
        );
        let prof_refs: Vec<&ProfileRt> = profs.iter().map(|p| &**p).collect();
        assert!(
            limits(&prof_refs, AllowKind::Dns).is_none(),
            "restrictive network denial must not be bypassed by None network"
        );
    }
}
