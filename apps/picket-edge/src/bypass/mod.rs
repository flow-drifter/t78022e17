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
//!   `temporary_allows.self_service: self` (and `ips` for an IP allow), else 403; the smallest `max_duration`,
//!   `max_active` and `rate_per_hour` apply. Revoking is always allowed.
//! - A request is all or nothing; the error's `index` names the entry. Entries naming the same
//!   allow (by id, block or target) are taken once when they agree and refused (400) when they
//!   don't, before any limit is checked. Changes go to `allows.json` in one write and to the log
//!   as `allow` records (`security` class). The firewall steps that need the helper's ack (new
//!   and extended IP allows) come first and are undone to their previous expiries if anything
//!   fails; shortenings and revocations follow the write.
//! - **Bounded** (README §2; edge.md §16, §17): a `PUT`/`PATCH` is admitted by the device's
//!   limits before its body is read (else 429), its body is charged to its source's and the total
//!   body budget as DoH bodies are (else 503), and at most [`MAX_WAITING`] changes
//!   ([`MAX_WAITING_PER_DEVICE`] per device) wait for their turn (else 503). Once its body is
//!   read a change runs to its end in its own task, so a request that goes away mid-change (a
//!   stream reset) leaves the allow either recorded with its firewall entries or neither.
//! - **Durations:** `max_duration` is bounded at activation to 24 days, within the longest
//!   timeout a firewall entry can hold ([`crate::dns::runtime::bounds::BYPASS_MAX_DURATION_S`];
//!   ~24.8 days: an IP allow outliving its kernel entry would lapse unseen), as core's
//!   validation is; every time sum is checked. A DNS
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
//!   a DNS allow core asks for, made once under the grant's id (`via: core`) for the device the
//!   blocked query's address belongs to now, bounded as a bypass request would be by the
//!   governing profiles (`temporary_allows.self_service`, the smallest `max_active`, `max_duration` shortening it)
//!   and by [`crate::allows::MAX_ALLOWS`]; a refusal is a code in `applied.grants`. A grant needs
//!   no block in the ring (core checked the logged block) and is never refused as too short.
//! - The recent-blocks ring answers the extension's DoH probes ([`RingHook`]).

pub mod ring;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
use crate::dns::interfaces::{Interfaces, LocalMembership};
use crate::dns::profiles::{Choice, DeviceKey};
use crate::dns::runtime::{DnsRuntime, ProfileRt, bounds};
use crate::dns::{BlockNote, RecentBlocks};
use crate::edge::Edge;
use crate::firewall::FwClient;
use crate::firewall::shadow::{FwKey, SetId};
use ring::{Entry, Ring, Source};

/// The bypass API's path.
pub const PATH: &str = "/v1/temporary-allows";
/// Largest request body.
pub const MAX_BODY: usize = 64 << 10;
/// Most entries in one request.
pub const MAX_ENTRIES: usize = 256;
/// A body must arrive within this.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Most devices whose request rate is tracked (README §2 Bounded).
const MAX_RATE_DEVICES: usize = 65_536;
/// Most changes waiting for their turn, all devices together (policy choice).
pub const MAX_WAITING: usize = 64;
/// Most changes one device has waiting (policy choice).
pub const MAX_WAITING_PER_DEVICE: usize = 4;

/// Bypass state: the ring and the per-device request rates.
pub struct Bypass {
    pub ring: Ring,
    rates: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Allow changes run one at a time (they read, check and write `allows.json`).
    ops: tokio::sync::Mutex<()>,
    /// Changes waiting for `ops`, by device.
    waiting: Arc<Mutex<HashMap<String, usize>>>,
    /// A re-check was skipped on an unsynchronised clock: a full one runs once it syncs.
    skipped: AtomicBool,
    /// Ensures one bounded startup catch-up runs once policy (`active().dns`), a synchronised
    /// clock, and a fresh complete interface inventory (`has_fresh_complete_local_table()`) are
    /// all ready, covering restored allows whose device gained addresses before `run_rechecks`
    /// subscribed or before policy activation.
    startup_catch_up: AtomicBool,
    /// At least one IP allow source expansion was skipped while policy was inactive or
    /// local-address membership was uncertain (truncated, stale, or never loaded): bounded O(1)
    /// marker so `run_rechecks` runs a `Scope::CatchUp` once clock, policy, and a fresh complete
    /// interface table are ready.
    deferred_expansion: AtomicBool,
    /// At least one IP allow source expansion failed due to temporary firewall helper
    /// unavailability/capacity while the helper was needed: bounded O(1) marker paired with
    /// [`Self::deferred_helper_epoch`] so `run_rechecks` retries once on a real helper
    /// readiness/recovery transition without busy retries.
    deferred_helper_expansion: AtomicBool,
    /// Helper readiness epoch observed when [`Self::deferred_helper_expansion`] was armed.
    deferred_helper_epoch: AtomicU64,
    /// Wakes `run_rechecks` when policy activates or readiness recovers while a catch-up or held
    /// replay is pending.
    deferred_retry: tokio::sync::Notify,
    /// Neighbour events the event re-checks have finished with, the re-check each started
    /// included: a test's checkpoint that none it caused is still to come.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub events_handled: std::sync::atomic::AtomicU64,
    /// Count of `Scope::CatchUp` re-checks completed by `run_rechecks` (unit tests).
    #[cfg(test)]
    catchups_completed: AtomicU64,
    /// Count of serialized allow replays completed by `run_rechecks` (unit tests).
    #[cfg(test)]
    replays_completed: AtomicU64,
    /// Seconds added to the wall clock for deterministic unit tests (0 in production).
    #[cfg(test)]
    clock_skew_s: std::sync::atomic::AtomicI64,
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

/// A change's place in the queue for `ops`, given back on drop.
struct Waiting {
    map: Arc<Mutex<HashMap<String, usize>>>,
    device: String,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut g = self.map.lock().unwrap_or_else(|p| p.into_inner());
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
            "browsers may use this block's cached answer (block TTL {ttl} s) for {} s more, past              the longest allow this device's profiles permit ({max} s): ask again in {} s, or              have the profile's temporary_allows.max_duration raised or block_response.ttl lowered",
            need.saturating_sub(RELOAD_BEFORE_EXPIRY_S_U),
            need.saturating_sub(max)
        )
    } else {
        format!(
            "the allow would end before browsers stop using this block's cached answer (block              TTL {ttl} s): ask for at least {need} s"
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

/// The device's addresses: every address its MAC holds, plus the source address.
fn device_addrs(edge: &Edge, key: &DeviceKey, src: IpAddr) -> Vec<IpAddr> {
    let mut v = match key {
        DeviceKey::Mac(m) => edge.neighbours.addresses_of(m),
        _ => vec![],
    };
    let s = src.to_canonical();
    if !v.contains(&s) {
        v.push(s);
    }
    v
}

/// The governing profiles of a device's allows (edge.md §12): the profile each of its addresses
/// gets without a profile in the URL (steps 2 and 3 of §5). `None` when no profile admits one.
fn governing(rt: &DnsRuntime, key: &DeviceKey, addrs: &[IpAddr]) -> Option<Vec<Arc<ProfileRt>>> {
    let mac = match key {
        DeviceKey::Mac(m) => Some(*m),
        _ => None,
    };
    let mut out: Vec<Arc<ProfileRt>> = Vec::new();
    for a in addrs {
        let d = rt.device(*a, mac);
        match rt.choose(None, &d) {
            Choice::Profile(p) => {
                let pr = rt.profile(&p)?;
                if !out.iter().any(|x| x.id == pr.id) {
                    out.push(Arc::clone(pr));
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The limits governing profiles allow: the smallest of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    max_duration: u64,
    max_active: u32,
    rate_per_hour: u32,
}

/// Checks the profiles permit a `kind` allow and returns the smallest limits.
fn limits(profiles: &[&ProfileRt], kind: AllowKind) -> Option<Limits> {
    if profiles.is_empty() {
        return None;
    }
    let mut l = Limits {
        max_duration: u64::MAX,
        max_active: u32::MAX,
        rate_per_hour: u32::MAX,
    };
    for p in profiles {
        let b = &p.cfg.temporary_allows;
        if !b.self_service || (kind == AllowKind::Ip && !b.ips) {
            return None;
        }
        l.max_duration = l.max_duration.min(b.max_duration.as_secs());
        l.max_active = l.max_active.min(b.max_active);
        l.rate_per_hour = l.rate_per_hour.min(b.rate_per_hour);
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

/// Evaluates the current governing profiles and limits for `a` against a live runtime and
/// neighbour snapshot, returning `(current_device_addrs, governing_limits)`.
fn evaluate_allow_policy(
    rt: &DnsRuntime,
    a: &StoredAllow,
    key: &DeviceKey,
    mac: Option<crate::neighbours::Mac>,
    src: Option<IpAddr>,
    snap: &crate::neighbours::NeighbourMap,
) -> (Vec<IpAddr>, Option<Limits>) {
    let current: Vec<IpAddr> = match mac {
        Some(m) => snap
            .by_mac
            .get(&m)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default(),
        None => src.into_iter().collect(),
    };
    let listed: Vec<IpAddr> = a.addresses.iter().filter_map(|x| x.parse().ok()).collect();
    let gov_addrs: Vec<IpAddr> = if !current.is_empty() {
        current.clone()
    } else if !listed.is_empty() {
        listed
    } else {
        src.into_iter().collect()
    };
    let gov = governing(rt, key, &gov_addrs);
    let mut profs: Vec<Arc<ProfileRt>> = gov.unwrap_or_default();
    let mut ok = !profs.is_empty();
    if a.kind == AllowKind::Dns
        && let Some(p) = &a.profile
    {
        match rt.profile(p) {
            Some(pr) => {
                if !profs.iter().any(|x| x.id == pr.id) {
                    profs.push(Arc::clone(pr));
                }
            }
            None => ok = false,
        }
    }
    let refs: Vec<&ProfileRt> = profs.iter().map(|p| &**p).collect();
    let lim = if ok { limits(&refs, a.kind) } else { None };
    (current, lim)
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

/// The firewall keys of a stored IP allow: a pair per device address it lists (its source
/// address among them at creation; an address that moved to another device is dropped from the
/// list, edge-firewall.md §1).
pub fn allow_keys(a: &StoredAllow) -> Vec<FwKey> {
    let Ok(ip) = a.target.parse::<IpAddr>() else {
        return vec![];
    };
    let ip = ip.to_canonical();
    let srcs: Vec<IpAddr> = a.addresses.iter().filter_map(|s| s.parse().ok()).collect();
    srcs.into_iter()
        .map(|s: IpAddr| s.to_canonical())
        .filter(|s| s.is_ipv4() == ip.is_ipv4())
        .map(|s| FwKey {
            set: SetId::pair(ip.is_ipv4()),
            src: Some(s),
            dst: ip,
        })
        .collect()
}

fn new_allow_id() -> String {
    format!("a-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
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

impl Bypass {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ring: Ring::default(),
            rates: Mutex::new(HashMap::new()),
            ops: tokio::sync::Mutex::new(()),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            skipped: AtomicBool::new(false),
            startup_catch_up: AtomicBool::new(true),
            deferred_expansion: AtomicBool::new(false),
            deferred_helper_expansion: AtomicBool::new(false),
            deferred_helper_epoch: AtomicU64::new(0),
            deferred_retry: tokio::sync::Notify::new(),
            #[cfg(feature = "testkit")]
            events_handled: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            catchups_completed: AtomicU64::new(0),
            #[cfg(test)]
            replays_completed: AtomicU64::new(0),
            #[cfg(test)]
            clock_skew_s: std::sync::atomic::AtomicI64::new(0),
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
        let mut g = self.waiting.lock().unwrap_or_else(|p| p.into_inner());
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

    /// Requests in the last hour by `device`, after pruning older ones.
    fn rate_count(&self, device: &str) -> usize {
        let mut g = self.rates.lock().unwrap_or_else(|p| p.into_inner());
        let Some(q) = g.get_mut(device) else { return 0 };
        while q
            .front()
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(3600))
        {
            q.pop_front();
        }
        q.len()
    }

    fn rate_add(&self, device: &str, n: usize) {
        let mut g = self.rates.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() >= MAX_RATE_DEVICES && !g.contains_key(device) {
            g.retain(|_, q| q.back().is_some_and(|t| t.elapsed() < Duration::from_secs(3600)));
            if g.len() >= MAX_RATE_DEVICES {
                return;
            }
        }
        let q = g.entry(device.to_owned()).or_default();
        let now = Instant::now();
        for _ in 0..n.min(10_000) {
            q.push_back(now);
        }
        while q.len() > 10_000 {
            q.pop_front();
        }
    }

    /// Serves one bypass API request (api.md §6).
    pub async fn handle_http(
        self: &Arc<Self>,
        edge: &Arc<Edge>,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Response<Full<Bytes>> {
        // Browser protection: no CORS, no preflight, the extension header, an extension origin.
        if req.method() == Method::OPTIONS {
            return refusal_response(&Refusal::new(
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
            return refusal_response(&Refusal::new(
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
                return refusal_response(&Refusal::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "origin refused",
                    None,
                ));
            }
        }
        // The runtime only: the active state (its bundles) isn't held across the body read and
        // the queue, as a swap waits for the parts it replaces to be freed (bundles.md §6).
        let Some(rt) = edge.active().dns.clone() else {
            return refusal_response(&Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "no config is active",
                None,
            ));
        };
        let src = peer.ip().to_canonical();
        let device = rt.device(src, edge.neighbours.mac_of(&src));
        let key = rt.clients.key(&device);
        match *req.method() {
            Method::GET => {
                let now = Timestamp::now();
                let text = key.text();
                let list: Vec<AllowView> = edge
                    .allows
                    .list()
                    .iter()
                    .filter(|a| a.device == text && (!edge.clock.synced() || a.expires_at > now))
                    .map(|a| view(a, None))
                    .collect();
                json_response(StatusCode::OK, &list)
            }
            Method::PUT | Method::PATCH => {
                let put = req.method() == Method::PUT;
                // The device's limits before its body is read (edge.md §16), as for DoH bodies.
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
                let charge = edge
                    .dns
                    .listeners
                    .shares
                    .body(crate::dns::listeners::share::source_key(edge, src));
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
                    let r = me.change(&edge2, &rt, &key, src, entries, put, "extension").await;
                    drop((place, charge, slot));
                    r
                });
                match job.await {
                    Ok(Ok(v)) => json_response(StatusCode::OK, &v),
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

    /// Creates, re-times and revokes `device`'s allows (`PATCH`; `PUT` also revokes every allow
    /// it leaves out). All or nothing. Returns the device's allows after the change.
    #[expect(
        clippy::too_many_arguments,
        reason = "one allow change: the device, its entries and where the change came from"
    )]
    pub async fn change(
        &self,
        edge: &Edge,
        _rt: &DnsRuntime,
        key: &DeviceKey,
        src: IpAddr,
        entries: Vec<AllowEntry>,
        put: bool,
        via: &str,
    ) -> Result<Vec<AllowView>, Refusal> {
        let _g = self.ops.lock().await;
        if !edge.clock.synced() {
            // Expiry times are wall-clock times (README §2 Clocks).
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "clock",
                "the edge's clock isn't synchronised yet",
                None,
            ));
        }
        // Read active policy and wall clock once this change holds `ops`, never reusing a
        // pre-lock policy snapshot from before queuing behind an earlier change/ack.
        let Some(active_rt) = edge.active().dns.clone() else {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "no config is active",
                None,
            ));
        };
        let rt = &*active_rt;
        let now = self.now();
        let text = key.text();
        let addrs = device_addrs(edge, key, src);
        let mine: Vec<StoredAllow> = edge
            .allows
            .list()
            .into_iter()
            .filter(|a| a.device == text && a.expires_at > now)
            .collect();
        let gov = governing(rt, key, &addrs);
        let device_name = rt.clients.log_name(&rt.device(src, edge.neighbours.mac_of(&src)));
        let mut plans: Vec<Plan> = Vec::new();
        let mut plan_entries: Vec<Option<usize>> = Vec::new();
        let mut touched: Vec<String> = Vec::new();
        let mut counted = 0usize;
        let mut lim_all: Option<Limits> = None;
        // Entries naming the same allow, by its identity: (past, expires_at, subdomains).
        let mut seen: HashMap<String, (bool, i64, Option<bool>)> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            let past = e.expires_at <= now.as_second();
            // The block a `block_id` names in the device's ring.
            let ring_block: Option<Entry> = e.block_id.as_ref().and_then(|bid| self.ring.find_id(key, bid));
            let block_target = ring_block.as_ref().and_then(|b| wire_text(&b.name));
            // Which allow it names: by id, or by target (api.md §6).
            let existing: Option<&StoredAllow> = if let Some(id) = &e.allow_id {
                let found = mine.iter().find(|a| a.allow_id == *id);
                if found.is_none() && !past {
                    return Err(Refusal::new(
                        StatusCode::CONFLICT,
                        "not_found",
                        "no such allow",
                        Some(i),
                    ));
                }
                found
            } else if let Some(bid) = &e.block_id {
                mine.iter().find(|a| {
                    a.kind == AllowKind::Dns
                        && (a.block_id.as_deref() == Some(bid.as_str())
                            || block_target.as_deref().is_some_and(|t| a.target == t))
                })
            } else if let Some(ip) = &e.ip {
                let ip: IpAddr = ip
                    .parse()
                    .map_err(|_| Refusal::new(StatusCode::BAD_REQUEST, "invalid", "bad ip", Some(i)))?;
                let t = ip.to_canonical().to_string();
                mine.iter().find(|a| a.kind == AllowKind::Ip && a.target == t)
            } else {
                return Err(Refusal::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    "an entry needs block_id, ip or allow_id",
                    Some(i),
                ));
            };
            // The same allow named twice counts once when the entries agree, and is refused
            // when they don't (so no limit counts it twice).
            let ident = match (existing, &e.allow_id, &e.block_id, &e.ip) {
                (Some(x), ..) => format!("id:{}", x.allow_id),
                (None, Some(id), ..) => format!("id:{id}"),
                (None, None, Some(bid), _) => match &block_target {
                    Some(t) => format!("dns:{t}"),
                    None => format!("block:{bid}"),
                },
                (None, None, None, Some(ip)) => match ip.parse::<IpAddr>() {
                    Ok(x) => format!("ip:{}", x.to_canonical()),
                    Err(_) => format!("ip:{ip}"),
                },
                (None, None, None, None) => format!("entry:{i}"),
            };
            let sig = (
                past,
                if past { 0 } else { e.expires_at },
                if past { None } else { e.subdomains },
            );
            match seen.get(&ident) {
                Some(prev) if *prev == sig => continue,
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
                // A past expiry revokes; revoking is always allowed.
                if let Some(x) = existing {
                    plans.push(Plan::Revoke(Box::new(x.clone())));
                    plan_entries.push(Some(i));
                }
                continue;
            }
            let kind_ = existing.map(|x| x.kind).unwrap_or(if e.ip.is_some() {
                AllowKind::Ip
            } else {
                AllowKind::Dns
            });
            // A new DNS allow's block, from the device's ring.
            let block: Option<Entry> = match (existing, &e.block_id) {
                (None, Some(_)) => Some(ring_block.clone().ok_or_else(|| {
                    Refusal::new(
                        StatusCode::CONFLICT,
                        "no_block",
                        "nothing to lift: no such block for this device",
                        Some(i),
                    )
                })?),
                _ => None,
            };
            let gov = gov.as_ref().ok_or_else(|| {
                Refusal::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "no profile admits this device",
                    Some(i),
                )
            })?;
            let mut profs: Vec<&ProfileRt> = gov.iter().map(|p| &**p).collect();
            let block_profile = block
                .as_ref()
                .map(|b| b.profile.to_string())
                .or_else(|| existing.and_then(|x| x.profile.clone()));
            let stored_prof;
            if kind_ == AllowKind::Dns
                && let Some(bp) = &block_profile
            {
                stored_prof = rt.profile(bp).cloned();
                match &stored_prof {
                    Some(p) => {
                        if !profs.iter().any(|x| x.id == p.id) {
                            profs.push(p);
                        }
                    }
                    None => {
                        return Err(Refusal::new(
                            StatusCode::FORBIDDEN,
                            "forbidden",
                            "the block's profile no longer exists",
                            Some(i),
                        ));
                    }
                }
            }
            let lim = limits(&profs, kind_).ok_or_else(|| {
                Refusal::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "self-service temporary allows are disabled in a governing profile",
                    Some(i),
                )
            })?;
            lim_all = Some(match lim_all {
                None => lim,
                Some(l) => Limits {
                    max_duration: l.max_duration.min(lim.max_duration),
                    max_active: l.max_active.min(lim.max_active),
                    rate_per_hour: l.rate_per_hour.min(lim.rate_per_hour),
                },
            });
            let max_end = ends_by(now, lim.max_duration);
            let want = Timestamp::from_second(e.expires_at).unwrap_or(max_end);
            let end = want.min(max_end);
            // A DNS allow must outlast its block's cached answer (#50): one that ends sooner
            // would meet the cached block at reload, behind a countdown that says it will work.
            // The block whose cached answer lasts longest: (earliest allowed end, time, TTL).
            let mut governing: Option<(Timestamp, Timestamp, u32)> = None;
            if kind_ == AllowKind::Dns {
                let (bt, ttl) = match (&block, existing) {
                    (Some(b), _) => (Some(b.wall), Some(b.response.ttl)),
                    (None, Some(x)) => (x.block_time, x.block_ttl),
                    (None, None) => (None, None),
                };
                // Browsers may keep any block answer the ring still holds for the name, which
                // can be a later block than the one the request names (another bundle head or
                // rule) with a longer hold. The one whose hold ends last governs: the check and
                // the stored countdown (`retry_after_s`) both use it.
                let others = match (&block, existing) {
                    (Some(b), _) => self.ring.name_blocks(key, &b.name),
                    (None, Some(x)) => WireName::from_text(&x.target)
                        .map(|w| self.ring.name_blocks(key, w.wire()))
                        .unwrap_or_default(),
                    (None, None) => vec![],
                };
                governing = std::iter::once((bt, ttl))
                    .chain(others.into_iter().map(|(t, l)| (Some(t), Some(l))))
                    .filter_map(|(bt, ttl)| Some((earliest_end(bt, ttl, now)?, bt?, ttl?)))
                    .max_by_key(|(e, _, _)| *e);
                if let Some((earliest, _, ttl)) = governing
                    && end < earliest
                {
                    return Err(too_short(earliest, max_end, ttl, now, i));
                }
            }
            counted += 1;
            match existing {
                Some(x) => {
                    if x.kind == AllowKind::Ip
                        && let Ok(ip) = x.target.parse::<IpAddr>().map(|ip| ip.to_canonical())
                        && !retime_ip_allowed(x.expires_at, end, ip, &edge.dns.interfaces)
                    {
                        return Err(Refusal::new(
                            StatusCode::CONFLICT,
                            "not_blocked",
                            "not a unicast address of another host",
                            Some(i),
                        ));
                    }
                    let mut n = x.clone();
                    n.expires_at = end;
                    if let Some((_, t, l)) = governing {
                        n.block_time = Some(t);
                        n.block_ttl = Some(l);
                    }
                    if let Some(s) = e.subdomains
                        && n.kind == AllowKind::Dns
                    {
                        n.subdomains = Some(s);
                    }
                    plans.push(Plan::Retime {
                        old: Box::new(x.clone()),
                        new: Box::new(n),
                    });
                    plan_entries.push(Some(i));
                }
                None => {
                    let a = match (kind_, &block, &e.ip) {
                        (AllowKind::Dns, Some(b), _) => {
                            let target = wire_text(&b.name).ok_or_else(|| {
                                Refusal::new(
                                    StatusCode::CONFLICT,
                                    "no_block",
                                    "the block's name can't be read",
                                    Some(i),
                                )
                            })?;
                            StoredAllow {
                                allow_id: new_allow_id(),
                                kind: AllowKind::Dns,
                                device: text.clone(),
                                device_name: device_name.clone(),
                                source_addr: src.to_string(),
                                target,
                                subdomains: Some(e.subdomains.unwrap_or(false)),
                                block_id: Some(b.block_id().to_owned()),
                                profile: Some(b.profile.to_string()),
                                block_time: Some(governing.map_or(b.wall, |g| g.1)),
                                block_ttl: Some(governing.map_or(b.response.ttl, |g| g.2)),
                                addresses: vec![],
                                created_at: now,
                                expires_at: end,
                                extra: Default::default(),
                            }
                        }
                        (AllowKind::Ip, _, Some(ip)) => {
                            let ip: IpAddr = ip
                                .parse::<IpAddr>()
                                .map_err(|_| {
                                    Refusal::new(StatusCode::BAD_REQUEST, "invalid", "bad ip", Some(i))
                                })?
                                .to_canonical();
                            if !allowable_ip(ip, &edge.dns.interfaces) {
                                return Err(Refusal::new(
                                    StatusCode::CONFLICT,
                                    "not_blocked",
                                    "not a unicast address of another host",
                                    Some(i),
                                ));
                            }
                            if !edge.fw.ip_blocked(src, ip) {
                                return Err(Refusal::new(
                                    StatusCode::CONFLICT,
                                    "not_blocked",
                                    "nothing to lift: Picket doesn't block this IP for this device",
                                    Some(i),
                                ));
                            }
                            StoredAllow {
                                allow_id: new_allow_id(),
                                kind: AllowKind::Ip,
                                device: text.clone(),
                                device_name: device_name.clone(),
                                source_addr: src.to_string(),
                                target: ip.to_string(),
                                subdomains: None,
                                block_id: None,
                                profile: None,
                                block_time: None,
                                block_ttl: None,
                                addresses: addrs.iter().map(|a| a.to_string()).collect(),
                                created_at: now,
                                expires_at: end,
                                extra: Default::default(),
                            }
                        }
                        _ => {
                            return Err(Refusal::new(
                                StatusCode::BAD_REQUEST,
                                "invalid",
                                "an entry needs block_id or ip",
                                Some(i),
                            ));
                        }
                    };
                    plans.push(Plan::Create(Box::new(a)));
                    plan_entries.push(Some(i));
                }
            }
        }
        if put {
            for a in &mine {
                if !touched.contains(&a.allow_id) {
                    plans.push(Plan::Revoke(Box::new(a.clone())));
                    plan_entries.push(None);
                }
            }
        }
        // Limits (edge.md §12): every entry a request creates or re-times counts against
        // `rate_per_hour`; the device's active allows after it against `max_active`.
        if let Some(l) = lim_all {
            if self.rate_count(&text) + counted > l.rate_per_hour as usize {
                return Err(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "rate_limited",
                    "rate_per_hour reached",
                    None,
                ));
            }
            let revoked = plans.iter().filter(|p| matches!(p, Plan::Revoke(_))).count();
            let created = plans.iter().filter(|p| matches!(p, Plan::Create(_))).count();
            if (mine.len() + created).saturating_sub(revoked) > l.max_active as usize {
                let idx = entries.len().checked_sub(1);
                return Err(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "max_active",
                    "max_active reached",
                    idx,
                ));
            }
        }
        // The firewall steps that need the helper's ack come first: new and extended IP allows.
        // If one fails (or the write after them does), each is put back as it was: a new one's
        // entries removed, an extended one's back at its previous expiry (all or nothing).
        // Shortenings and revocations can't fail the request and follow the write.
        let mut granted: Vec<(Vec<FwKey>, Option<StoredAllow>)> = Vec::new();
        for (p, &entry) in plans.iter_mut().zip(&plan_entries) {
            let (a, prev): (&mut StoredAllow, Option<&StoredAllow>) = match p {
                Plan::Create(a) => (a, None),
                Plan::Retime { old, new } => (new, Some(old)),
                Plan::Revoke(_) => continue,
            };
            if a.kind != AllowKind::Ip || prev.is_some_and(|o| a.expires_at < o.expires_at) {
                continue;
            }
            let Ok(ip) = a.target.parse::<IpAddr>().map(|ip| ip.to_canonical()) else {
                continue;
            };
            // Re-check clock sync, active policy/max_duration, current remaining lifetime, and
            // local membership immediately before issuing each new, equal-expiry re-grant, or
            // extended IP grant: awaiting an earlier helper ack in this batch can span a config
            // activation, clock change, expiry, or interface refresh. Fail closed, roll back
            // prior grants in the batch, keep storage unchanged, and issue no backend grant.
            if !edge.clock.synced() {
                undo_grants(edge, &text, &granted, self.now());
                return Err(Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "clock",
                    "the edge's clock isn't synchronised yet",
                    entry,
                ));
            }
            let Some(grant_rt) = edge.active().dns.clone() else {
                undo_grants(edge, &text, &granted, self.now());
                return Err(Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "no config is active",
                    entry,
                ));
            };
            let grant_addrs = device_addrs(edge, key, src);
            let grant_gov = governing(&grant_rt, key, &grant_addrs);
            let grant_lim = grant_gov.as_ref().and_then(|g| {
                let refs: Vec<&ProfileRt> = g.iter().map(|p| &**p).collect();
                limits(&refs, AllowKind::Ip)
            });
            let Some(grant_lim) = grant_lim else {
                undo_grants(edge, &text, &granted, self.now());
                return Err(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "self-service temporary allows are disabled in a governing profile",
                    entry,
                ));
            };
            let grant_now = self.now();
            a.expires_at = a.expires_at.min(ends_by(grant_now, grant_lim.max_duration));
            if prev.is_some_and(|o| a.expires_at < o.expires_at) {
                continue;
            }
            let Some(secs) = secs_left(a.expires_at, grant_now) else {
                undo_grants(edge, &text, &granted, grant_now);
                return Err(Refusal::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "firewall",
                    "the firewall didn't take the allow: its end came before the firewall could take it",
                    entry,
                ));
            };
            if !allowable_ip(ip, &edge.dns.interfaces) {
                undo_grants(edge, &text, &granted, grant_now);
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    "not_blocked",
                    "not a unicast address of another host",
                    entry,
                ));
            }
            let addrs: Vec<IpAddr> = a.addresses.iter().filter_map(|s| s.parse().ok()).collect();
            match edge.fw.grant_allow(&text, &addrs, ip, secs).await {
                Ok(keys) => granted.push((keys, prev.cloned())),
                Err(reason) => {
                    undo_grants(edge, &text, &granted, self.now());
                    return Err(Refusal::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "firewall",
                        format!("the firewall didn't take the allow: {reason}"),
                        entry,
                    ));
                }
            }
        }
        // An address that moved to another device while the grants were awaited isn't listed
        // again (the firewall took it off the stored allow as it moved, and an extension's copy
        // was made before that), and a key just granted to it goes again, so its new owner
        // doesn't get this device's allow (edge-firewall.md §1). As the re-check does.
        if let Some(m) = crate::neighbours::parse_mac(&text) {
            for p in &mut plans {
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
            for (keys, _) in &mut granted {
                let (kept, moved): (Vec<FwKey>, Vec<FwKey>) =
                    keys.drain(..).partition(|k| listed.contains(k));
                edge.fw.revoke_allow(&text, &moved);
                *keys = kept;
            }
        }
        // One write for every change, then the records.
        let mut upserts: Vec<(StoredAllow, AllowAction)> = Vec::new();
        let mut ends: Vec<StoredAllow> = Vec::new();
        let mut shortened: Vec<StoredAllow> = Vec::new();
        let mut fresh: Vec<String> = Vec::new();
        for p in plans {
            match p {
                Plan::Create(a) => {
                    fresh.push(a.allow_id.clone());
                    upserts.push((*a, AllowAction::Created));
                }
                Plan::Retime { old, new } => {
                    fresh.push(new.allow_id.clone());
                    if new.kind == AllowKind::Ip && new.expires_at < old.expires_at {
                        shortened.push((*new).clone());
                    }
                    upserts.push((*new, AllowAction::Changed));
                }
                Plan::Revoke(a) => ends.push(*a),
            }
        }
        let allows = Arc::clone(&edge.allows);
        let ids: Vec<String> = ends.iter().map(|a| a.allow_id.clone()).collect();
        let via2 = via.to_owned();
        let ups = upserts.clone();
        let r = tokio::task::spawn_blocking(move || allows.commit(&ups, &ids, AllowAction::Revoked, &via2))
            .await
            .map_err(crate::diag::cap)
            .and_then(|r| r.map_err(|e| crate::diag::cap_chain(&e)));
        if let Err(e) = r {
            undo_grants(edge, &text, &granted, self.now());
            return Err(Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "storage", e, None));
        }
        drop_moved_after_write(edge, upserts.iter_mut().map(|(a, _)| a));
        drop_moved_after_write(edge, shortened.iter_mut());
        for a in &ends {
            if a.kind == AllowKind::Ip {
                edge.fw.revoke_allow(&a.device, &allow_keys(a));
            }
        }
        // A shortened allow lowers its entries' expiry (edge-firewall.md §3).
        let now_retime = self.now();
        for a in &shortened {
            retime_to(edge, &a.device, &allow_keys(a), a.expires_at, now_retime);
        }
        self.rate_add(&text, counted);
        let now = self.now();
        Ok(edge
            .allows
            .list()
            .iter()
            .filter(|a| a.device == text && a.expires_at > now)
            .map(|a| view(a, fresh.contains(&a.allow_id).then(|| retry_after(a, now))))
            .collect())
    }

    /// Ends allows (core's revoke list, the CLI): each held one ends with an `allow` record
    /// (`action: revoked`), and IP allows' set entries follow at once, keeping any live DNS
    /// grant. Unknown ids are ignored.
    pub async fn revoke(&self, edge: &Edge, ids: &[String], via: &str) -> anyhow::Result<Vec<StoredAllow>> {
        let _g = self.ops.lock().await;
        let allows = Arc::clone(&edge.allows);
        let ids = ids.to_vec();
        let via = via.to_owned();
        let ended =
            tokio::task::spawn_blocking(move || allows.end(&ids, AllowAction::Revoked, &via)).await??;
        for a in &ended {
            if a.kind == AllowKind::Ip {
                edge.fw.revoke_allow(&a.device, &allow_keys(a));
            }
        }
        Ok(ended)
    }

    /// Makes the allows core grants (module docs) that the edge holds none for yet, in one write
    /// (`via: core`). Returns what became of each grant acted on: `made` (also for one made
    /// before: its id is an allow) or a refusal code (`invalid`, `unknown_device`, `bypass_off`,
    /// `max_active`, `limit`). A grant past its expiry is left out (core stops listing it). An
    /// `Err` (no synchronised clock, no active config, the write failed) records nothing: the
    /// grants are tried again with the next object.
    pub async fn grant(&self, edge: &Edge, grants: &[GrantedAllow]) -> anyhow::Result<Vec<(String, String)>> {
        let _g = self.ops.lock().await;
        if !edge.clock.synced() {
            anyhow::bail!("the edge's clock isn't synchronised yet");
        }
        let Some(rt) = edge.active().dns.clone() else {
            anyhow::bail!("no config is active");
        };
        let now = Timestamp::now();
        let all = edge.allows.list();
        let mut out: Vec<(String, String)> = Vec::new();
        let mut made: Vec<StoredAllow> = Vec::new();
        for g in grants.iter().take(picket_api::edge_config::MAX_GRANTED_ALLOWS) {
            if all.iter().any(|a| a.allow_id == g.id) {
                out.push((g.id.clone(), GRANT_MADE.into()));
                continue;
            }
            let Some(expires) = Timestamp::from_second(g.expires_at).ok().filter(|t| *t > now) else {
                continue;
            };
            let refuse = |code: &str| (g.id.clone(), code.to_string());
            let src = match g.source_addr.parse::<IpAddr>() {
                Ok(ip) if !g.id.is_empty() && g.id.len() <= 64 && WireName::from_text(&g.target).is_ok() => {
                    ip.to_canonical()
                }
                _ => {
                    out.push(refuse("invalid"));
                    continue;
                }
            };
            let device = rt.device(src, edge.neighbours.mac_of(&src));
            let key = rt.clients.key(&device);
            let name = rt.clients.log_name(&device);
            if g.device.as_ref().is_some_and(|d| name.as_ref() != Some(d)) {
                out.push(refuse("unknown_device"));
                continue;
            }
            let text = key.text();
            let addrs = device_addrs(edge, &key, src);
            let Some(gov) = governing(&rt, &key, &addrs) else {
                out.push(refuse("bypass_off"));
                continue;
            };
            let mut profs: Vec<Arc<ProfileRt>> = gov;
            if let Some(bp) = &g.profile {
                match rt.profile(bp) {
                    Some(p) if profs.iter().any(|x| x.id == p.id) => {}
                    Some(p) => profs.push(Arc::clone(p)),
                    None => {
                        out.push(refuse("bypass_off"));
                        continue;
                    }
                }
            }
            let refs: Vec<&ProfileRt> = profs.iter().map(|p| &**p).collect();
            let Some(lim) = limits(&refs, AllowKind::Dns) else {
                out.push(refuse("bypass_off"));
                continue;
            };
            let active = all
                .iter()
                .chain(made.iter())
                .filter(|a| a.device == text && a.expires_at > now)
                .count();
            if active >= lim.max_active as usize {
                out.push(refuse("max_active"));
                continue;
            }
            if all.len() + made.len() >= crate::allows::MAX_ALLOWS {
                out.push(refuse("limit"));
                continue;
            }
            made.push(StoredAllow {
                allow_id: g.id.clone(),
                kind: AllowKind::Dns,
                device: text,
                device_name: name,
                source_addr: src.to_string(),
                target: g.target.clone(),
                subdomains: Some(g.subdomains),
                block_id: g.block_id.clone(),
                profile: g.profile.clone(),
                block_time: g.block_time.and_then(|t| Timestamp::from_second(t).ok()),
                block_ttl: None,
                addresses: vec![],
                created_at: now,
                expires_at: expires.min(ends_by(now, lim.max_duration)),
                extra: Default::default(),
            });
            out.push((g.id.clone(), GRANT_MADE.into()));
        }
        if !made.is_empty() {
            let allows = Arc::clone(&edge.allows);
            let ups: Vec<(StoredAllow, AllowAction)> =
                made.into_iter().map(|a| (a, AllowAction::Created)).collect();
            tokio::task::spawn_blocking(move || allows.commit(&ups, &[], AllowAction::Revoked, "core"))
                .await??;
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

    fn take_ready_catch_up(&self, edge: &Edge) -> bool {
        if !edge.clock.synced()
            || edge.active().dns.is_none()
            || !edge.dns.interfaces.has_fresh_complete_local_table()
        {
            return false;
        }
        let startup = self.startup_catch_up.swap(false, Ordering::SeqCst);
        let deferred = self.deferred_expansion.swap(false, Ordering::SeqCst);
        let helper_deferred = if !edge.fw.needed() {
            self.deferred_helper_expansion.store(false, Ordering::SeqCst);
            false
        } else if edge.fw.helper_grant_ready()
            && edge.fw.helper_ready_epoch() != self.deferred_helper_epoch.load(Ordering::SeqCst)
        {
            self.deferred_helper_expansion.swap(false, Ordering::SeqCst)
        } else {
            false
        };
        startup || deferred || helper_deferred
    }

    /// Checks one device's allows (it gained an address), and expands its IP allows to it.
    /// Counts a neighbour event the event re-checks have finished with (tests).
    fn event_handled(&self) {
        #[cfg(feature = "testkit")]
        self.events_handled.fetch_add(1, Ordering::SeqCst);
    }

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

    fn record_deferred_helper_expansion(&self, edge: &Edge, seen_epoch: u64) {
        self.deferred_helper_epoch.store(seen_epoch, Ordering::SeqCst);
        self.deferred_helper_expansion.store(true, Ordering::SeqCst);
        // Only wake immediately if a real helper readiness/recovery transition advanced the epoch
        // AFTER `seen_epoch` (closing the race between a failed grant and storing the flag);
        // never wakes while the helper remains unavailable or unchanged (no busy retries).
        if edge.clock.synced()
            && edge.active().dns.is_some()
            && edge.dns.interfaces.has_fresh_complete_local_table()
            && edge.fw.needed()
            && edge.fw.helper_grant_ready()
            && edge.fw.helper_ready_epoch() != seen_epoch
        {
            self.deferred_retry.notify_one();
        }
    }

    pub async fn recheck_device(&self, edge: &Edge, device: &str) {
        self.recheck(edge, Scope::Device(device)).await;
    }

    #[cfg(test)]
    async fn recheck_device_with_source_hook(
        &self,
        edge: &Edge,
        device: &str,
        on_before_source_grant: impl Fn(&str, IpAddr),
    ) {
        self.recheck_with_source_hook(edge, Scope::Device(device), on_before_source_grant)
            .await;
    }

    #[cfg(test)]
    async fn recheck_catch_up_with_source_hook(
        &self,
        edge: &Edge,
        on_before_source_grant: impl Fn(&str, IpAddr),
    ) {
        self.recheck_with_source_hook(edge, Scope::CatchUp, on_before_source_grant)
            .await;
    }

    async fn recheck(&self, edge: &Edge, scope: Scope<'_>) {
        self.recheck_with_source_hook(edge, scope, |_, _| {}).await;
    }

    async fn recheck_with_source_hook(
        &self,
        edge: &Edge,
        scope: Scope<'_>,
        on_before_source_grant: impl Fn(&str, IpAddr),
    ) {
        enum SourceGrantOutcome {
            Granted {
                addr: IpAddr,
                keys: Vec<FwKey>,
                capped_end: Timestamp,
            },
            DeferredInventory,
            DeferredPolicy,
            DeferredHelper(u64),
            PolicyDisabled,
            SkippedClock,
            Refused(IpAddr, String),
        }

        let only = match scope {
            Scope::Device(d) => Some(d),
            Scope::All | Scope::CatchUp => None,
        };
        let expand = scope != Scope::All;
        // Take `ops` FIRST so clock sync and active policy are read once this re-check has its
        // turn rather than reused from before queuing behind an earlier change or helper ack wait.
        let _g = self.ops.lock().await;
        // README §2 Clocks: expiries are wall-clock times. Remembered, so the task that follows
        // the clock runs a full re-check once it syncs.
        if !edge.clock.synced() {
            self.skipped.store(true, Ordering::SeqCst);
            // Synced in between: the clock task may have looked before the flag was set. Both
            // flags are SeqCst ([`Clock::synced`]), so either this load sees the sync or that
            // task's swap sees `skipped`.
            if !edge.clock.synced() {
                return;
            }
        }
        if edge.active().dns.is_none() {
            if scope != Scope::All {
                self.record_deferred_expansion(edge);
            }
            return;
        }
        let mut revoke: Vec<StoredAllow> = Vec::new();
        // Changed allows: shortened (logged `changed`, `via: config`) or expanded to the
        // device's new addresses (no record: `allow` records carry no addresses), or both.
        let mut changes: Vec<(StoredAllow, Option<AllowAction>)> = Vec::new();
        // Keys this re-check granted to new addresses, with the device each was granted to (put
        // back if nothing records them). A catch-up re-checks every device's allows.
        let mut granted: DeviceKeys = Vec::new();
        for a in edge.allows.list() {
            if only.is_some_and(|d| d != a.device) {
                continue;
            }
            // Re-read clock sync, active policy, and wall clock per entry so earlier helper ack
            // waits never apply stale policy, stale max_duration, or stale expiry calculations.
            if !edge.clock.synced() {
                self.skipped.store(true, Ordering::SeqCst);
                if !edge.clock.synced() {
                    break;
                }
            }
            let Some(rt) = edge.active().dns.clone() else {
                if scope != Scope::All {
                    self.record_deferred_expansion(edge);
                }
                break;
            };
            let now = self.now();
            if a.expires_at <= now {
                continue;
            }
            let (key, mac) = match crate::neighbours::parse_mac(&a.device) {
                Some(m) => (DeviceKey::Mac(m), Some(m)),
                None => match a.device.parse::<IpAddr>() {
                    Ok(ip) => (DeviceKey::Addr(ip), None),
                    Err(_) => (DeviceKey::Client(a.device.as_str().into()), None),
                },
            };
            let src = a.source_addr.parse::<IpAddr>().ok();
            // One snapshot of the table for this allow's initial policy/candidate check; each
            // individual grant re-checks fresh ownership, policy, remaining lifetime, and local
            // membership right at grant time.
            let snap = edge.neighbours.snapshot();
            let (current, lim) = evaluate_allow_policy(&rt, &a, &key, mac, src, &snap);
            match lim {
                Some(l) => {
                    let mut n = a.clone();
                    let mut expanded = false;
                    let max_end = ends_by(now, l.max_duration);
                    let mut shortened = a.expires_at > max_end;
                    if shortened {
                        n.expires_at = max_end;
                    }
                    // In a device or catch-up re-check, an IP allow also covers the device's
                    // current addresses, shortened or not (edge.md §12: both apply at once).
                    // Addresses another device holds now stop being listed (the firewall deletes
                    // their entries as the address moves); only the device's current addresses
                    // are added, each once its entries are granted, with the allow's (possibly
                    // shortened) expiry.
                    if a.kind == AllowKind::Ip
                        && expand
                        && let Some(m) = mac
                    {
                        drop_others_addresses(edge, &mut n, &m, &snap);
                        match expand_ip_allow_eligibility(&n.target, &edge.dns.interfaces) {
                            ExpandEligibility::Allowed(ip) => {
                                // A listed address whose entry the device no longer holds is
                                // granted again: its entry was taken while the address was another
                                // device's, and a write that would have stopped listing it failed.
                                let in_use = edge.fw.needed();
                                let lacks = |x: &IpAddr| {
                                    let k = FwKey {
                                        set: SetId::pair(ip.is_ipv4()),
                                        src: Some(x.to_canonical()),
                                        dst: ip,
                                    };
                                    in_use && !edge.fw.holds_allow(&n.device, &k)
                                };
                                let added: Vec<IpAddr> = current
                                    .iter()
                                    .filter(|x| {
                                        x.is_ipv4() == ip.is_ipv4()
                                            && (!n.addresses.contains(&x.to_string()) || lacks(x))
                                    })
                                    .copied()
                                    .collect();
                                if !added.is_empty() && secs_left(n.expires_at, self.now()).is_some() {
                                    // One grant per address, all at once: each source re-checks
                                    // live clock, active policy/max_duration, remaining lifetime,
                                    // ownership, local membership, and helper readiness right at
                                    // grant time.
                                    let device = n.device.as_str();
                                    let allow_id = n.allow_id.as_str();
                                    let base_expires = n.expires_at;
                                    let allow_ref = &n;
                                    let key_ref = &key;
                                    let hook = &on_before_source_grant;
                                    let results = futures_util::future::join_all(added.iter().map(|&x| {
                                        async move {
                                            hook(allow_id, x);
                                            if !edge.clock.synced() {
                                                self.skipped.store(true, Ordering::SeqCst);
                                                if !edge.clock.synced() {
                                                    return SourceGrantOutcome::SkippedClock;
                                                }
                                            }
                                            let Some(live_rt) = edge.active().dns.clone() else {
                                                return SourceGrantOutcome::DeferredPolicy;
                                            };
                                            let live_snap = edge.neighbours.snapshot();
                                            if !live_snap.by_mac.get(&m).is_some_and(|s| s.contains(&x)) {
                                                return SourceGrantOutcome::Refused(
                                                    x,
                                                    "the device's address changed owner".to_owned(),
                                                );
                                            }
                                            let (_, Some(live_lim)) = evaluate_allow_policy(
                                                &live_rt,
                                                allow_ref,
                                                key_ref,
                                                Some(m),
                                                src,
                                                &live_snap,
                                            ) else {
                                                return SourceGrantOutcome::PolicyDisabled;
                                            };
                                            let live_now = self.now();
                                            let live_end = base_expires
                                                .min(ends_by(live_now, live_lim.max_duration));
                                            let Some(secs) = secs_left(live_end, live_now) else {
                                                return SourceGrantOutcome::Refused(
                                                    x,
                                                    "allow expired before grant".to_owned(),
                                                );
                                            };
                                            match edge.dns.interfaces.local_membership(ip) {
                                                LocalMembership::NotLocal => {}
                                                LocalMembership::Uncertain => {
                                                    return SourceGrantOutcome::DeferredInventory;
                                                }
                                                LocalMembership::Local => {
                                                    return SourceGrantOutcome::Refused(
                                                        x,
                                                        "not a unicast address of another host".to_owned(),
                                                    );
                                                }
                                            }
                                            let helper_epoch = edge.fw.helper_ready_epoch();
                                            if !edge.fw.needed() {
                                                return SourceGrantOutcome::Refused(
                                                    x,
                                                    "the firewall isn't in use".to_owned(),
                                                );
                                            }
                                            if !edge.fw.helper_grant_ready() {
                                                return SourceGrantOutcome::DeferredHelper(helper_epoch);
                                            }
                                            match edge
                                                .fw
                                                .grant_allow_checked(device, &[x], ip, secs)
                                                .await
                                            {
                                                Ok(keys) => SourceGrantOutcome::Granted {
                                                    addr: x,
                                                    keys,
                                                    capped_end: live_end,
                                                },
                                                Err(crate::firewall::AllowGrantError::Retryable(e)) => {
                                                    tracing::debug!(
                                                        "allow {allow_id}: helper unavailable expanding to {x}: {e}"
                                                    );
                                                    SourceGrantOutcome::DeferredHelper(helper_epoch)
                                                }
                                                Err(crate::firewall::AllowGrantError::Permanent(e)) => {
                                                    SourceGrantOutcome::Refused(x, e)
                                                }
                                            }
                                        }
                                    }))
                                    .await;
                                    let mut allow_granted: DeviceKeys = Vec::new();
                                    let mut deferred_inv = false;
                                    let mut deferred_helper: Option<u64> = None;
                                    let mut policy_disabled = false;
                                    for outcome in results {
                                        match outcome {
                                            SourceGrantOutcome::Granted {
                                                addr,
                                                keys,
                                                capped_end,
                                            } => {
                                                allow_granted
                                                    .extend(keys.into_iter().map(|k| (n.device.clone(), k)));
                                                if !n.addresses.contains(&addr.to_string()) {
                                                    n.addresses.push(addr.to_string());
                                                }
                                                if capped_end < n.expires_at {
                                                    n.expires_at = capped_end;
                                                    shortened = true;
                                                }
                                                expanded = true;
                                            }
                                            SourceGrantOutcome::DeferredInventory
                                            | SourceGrantOutcome::DeferredPolicy => {
                                                deferred_inv = true;
                                            }
                                            SourceGrantOutcome::DeferredHelper(epoch) => {
                                                deferred_helper = Some(
                                                    deferred_helper.map_or(epoch, |prev| prev.max(epoch)),
                                                );
                                            }
                                            SourceGrantOutcome::PolicyDisabled => {
                                                policy_disabled = true;
                                            }
                                            SourceGrantOutcome::SkippedClock => {}
                                            SourceGrantOutcome::Refused(x, e) => {
                                                tracing::debug!(
                                                    "allow {}: not expanded to {x}: {e}",
                                                    n.allow_id
                                                );
                                            }
                                        }
                                    }
                                    // Re-check live policy after awaiting source acks so a policy
                                    // disable or tightening mid-allow revokes/shortens cleanly and
                                    // never arms a deferred retry for a revoked allow.
                                    let mut revoked_mid_expand = policy_disabled;
                                    if !revoked_mid_expand && !allow_granted.is_empty() {
                                        let post_snap = edge.neighbours.snapshot();
                                        if let Some(post_rt) = edge.active().dns.clone() {
                                            match evaluate_allow_policy(
                                                &post_rt,
                                                &n,
                                                &key,
                                                Some(m),
                                                src,
                                                &post_snap,
                                            )
                                            .1
                                            {
                                                None => revoked_mid_expand = true,
                                                Some(post_lim) => {
                                                    let post_max_end =
                                                        ends_by(self.now(), post_lim.max_duration);
                                                    if n.expires_at > post_max_end {
                                                        n.expires_at = post_max_end;
                                                        shortened = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if revoked_mid_expand {
                                        revoke_each(edge, &allow_granted);
                                        revoke.push(a);
                                        continue;
                                    }
                                    granted.extend(allow_granted);
                                    if deferred_inv {
                                        self.record_deferred_expansion(edge);
                                    }
                                    if let Some(epoch) = deferred_helper {
                                        self.record_deferred_helper_expansion(edge, epoch);
                                    }
                                }
                            }
                            ExpandEligibility::DeferredUncertain(ip) => {
                                // Only schedule catch-up when this active allow actually has at
                                // least one same-family candidate address that would be expanded.
                                let in_use = edge.fw.needed();
                                let lacks = |x: &IpAddr| {
                                    let k = FwKey {
                                        set: SetId::pair(ip.is_ipv4()),
                                        src: Some(x.to_canonical()),
                                        dst: ip,
                                    };
                                    in_use && !edge.fw.holds_allow(&n.device, &k)
                                };
                                let has_pending = secs_left(n.expires_at, self.now()).is_some()
                                    && current.iter().any(|x| {
                                        x.is_ipv4() == ip.is_ipv4()
                                            && (!n.addresses.contains(&x.to_string()) || lacks(x))
                                    });
                                if has_pending {
                                    self.record_deferred_expansion(edge);
                                }
                            }
                            ExpandEligibility::Disallowed => {}
                        }
                    }
                    if shortened {
                        changes.push((n, Some(AllowAction::Changed)));
                    } else if expanded || n.addresses != a.addresses {
                        changes.push((n, None));
                    }
                }
                None => revoke.push(a),
            }
        }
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
            .partition(|(d, k)| listed.contains(&(d.as_str(), *k)));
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
        use tokio::sync::broadcast::error::RecvError;
        let mut rx = edge.neighbours.subscribe();
        let mut clock = edge.clock.subscribe();
        let mut inv = edge.dns.interfaces.subscribe_complete_inventory();
        let mut helper = edge.fw.subscribe_helper_ready();
        // A re-check skipped or deferred before this task subscribed, or the one bounded startup
        // catch-up when clock, policy, and a fresh complete interface inventory are already ready.
        let mut catch_up = {
            let skipped = edge.clock.synced() && self.skipped.swap(false, Ordering::SeqCst);
            let ready = self.take_ready_catch_up(&edge);
            skipped || ready
        };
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
            catch_up = tokio::select! {
                r = rx.recv() => {
                    let catch_up = match r {
                        Ok(crate::neighbours::NeighbourEvent::Gained { mac, .. }) => {
                            let text = crate::neighbours::format_mac(&mac);
                            if edge.allows.list().iter().any(|a| a.device == text) {
                                self.recheck_device(&edge, &text).await;
                            }
                            false
                        }
                        Ok(_) => false,
                        Err(RecvError::Lagged(n)) => {
                            tracing::warn!("{n} neighbour events missed: re-checking every temporary allow");
                            true
                        }
                        Err(RecvError::Closed) => {
                            rx = edge.neighbours.subscribe();
                            false
                        }
                    };
                    self.event_handled();
                    catch_up
                }
                r = clock.changed(), if clock_open => {
                    clock_open = r.is_ok();
                    if clock_open && *clock.borrow_and_update() {
                        let skipped = self.skipped.swap(false, Ordering::SeqCst);
                        let ready = self.take_ready_catch_up(&edge);
                        skipped || ready
                    } else {
                        false
                    }
                }
                r = inv.changed(), if inv_open => {
                    inv_open = r.is_ok();
                    if inv_open {
                        let _ = *inv.borrow_and_update();
                    }
                    inv_open && self.take_ready_catch_up(&edge)
                }
                r = helper.changed(), if helper_open => {
                    helper_open = r.is_ok();
                    if helper_open {
                        let _ = *helper.borrow_and_update();
                    }
                    helper_open && self.take_ready_catch_up(&edge)
                }
                _ = self.deferred_retry.notified() => {
                    self.take_ready_catch_up(&edge)
                }
                () = edge.fw.wait_replay(), if !replay_held => {
                    replay_held = true;
                    self.take_ready_catch_up(&edge)
                }
            };
        }
    }
}

/// Drops from the IP allow `n` (of the device `m`) the addresses another device owns, and ends
/// `n`'s device's allow on them: the move's own cleanup may not have run (its event lost), and a
/// later revoke of the allow, which no longer lists them, would not find their entries. The
/// revoke touches only that device's own allow (edge.md §12).
fn drop_others_addresses(
    edge: &Edge,
    n: &mut StoredAllow,
    m: &crate::neighbours::Mac,
    map: &crate::neighbours::NeighbourMap,
) {
    let gone: Vec<String> = n
        .addresses
        .iter()
        .filter(|x| !owned_by_or_unknown_in(edge, map, x, m))
        .cloned()
        .collect();
    if gone.is_empty() {
        return;
    }
    // The snapshot only picks the candidates: the firewall checks each again as it revokes it
    // (under its lock, as a move's cleanup checks), and one that is the device's again by then
    // stays listed and covered. One without a key (another family) is checked on the table now.
    let keys = allow_keys(&StoredAllow {
        addresses: gone.clone(),
        ..n.clone()
    });
    let moved: Vec<IpAddr> = edge
        .fw
        .revoke_moved(&n.device, &keys)
        .iter()
        .filter_map(|k| k.src)
        .collect();
    let dropped: std::collections::HashSet<String> = gone
        .into_iter()
        .filter(|x| match x.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
            Ok(ip) if keys.iter().any(|k| k.src == Some(ip)) => moved.contains(&ip),
            _ => !owned_by_or_unknown(edge, x, m),
        })
        .collect();
    n.addresses.retain(|x| !dropped.contains(x));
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
/// that device's (edge-firewall.md §1).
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
    x.parse::<IpAddr>()
        .ok()
        .and_then(|ip| edge.fw.owner_mac_in(map, &ip))
        .is_none_or(|o| o == *m || crate::firewall::is_disputed(&o))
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

/// Puts back the IP allows a failed request granted: a new allow's entries lose its expiry
/// (removed unless a DNS grant keeps them), an extended one's go back to its previous expiry
/// (and keys it newly covered lose the allow). A key on an address that moved to another device
/// (`device` is the request's) loses the allow too, rather than getting the previous expiry back
/// under its new owner (edge-firewall.md §1); one whose ownership is only disputed gets it back.
fn undo_grants(edge: &Edge, device: &str, granted: &[(Vec<FwKey>, Option<StoredAllow>)], now: Timestamp) {
    let still_held = |k: &FwKey| k.src.is_none_or(|ip| edge.fw.device_keeps(device, &ip));
    for (keys, prev) in granted {
        match prev {
            None => edge.fw.revoke_allow(device, keys),
            Some(old) => {
                let had = allow_keys(old);
                let (kept, added): (Vec<FwKey>, Vec<FwKey>) =
                    keys.iter().partition(|k| had.contains(k) && still_held(k));
                retime_to(edge, device, &kept, old.expires_at, now);
                edge.fw.revoke_allow(device, &added);
            }
        }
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
    /// The edge's own addresses: no IP allow names them, so no PTR probe reports them.
    pub interfaces: Arc<Interfaces>,
    pub allows: Arc<AllowsStore>,
    pub clock: Arc<Clock>,
}

impl RingHook {
    fn allowed(&self, device: &DeviceKey, name: NameRef<'_>) -> bool {
        let idx =
            crate::dns::filter::AllowIndex::build(&self.allows.snapshot(), Some(Arc::clone(&self.clock)));
        crate::dns::filter::TempAllows::find(&idx, device, name).is_some()
    }
}

impl RecentBlocks for RingHook {
    fn extension_probe(
        &self,
        device: &DeviceKey,
        client: IpAddr,
        query: &Query,
        _msg: &[u8],
    ) -> Option<Vec<u8>> {
        let to = query.reply_to(Transport::of_proto(Proto::Doh), u16::MAX);
        let qn = query.qname();
        let mut buf = vec![0u8; 4096];
        let hit = self
            .bypass
            .ring
            .find_name(device, qn.wire())
            .filter(|e| e.at.elapsed() < Duration::from_secs(e.hold_s()))
            .filter(|_| !self.allowed(device, qn.as_name()));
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
            && self.fw.ip_blocked(client, ip)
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
        bypass.change(edge, rt, key, src, entries, put, "extension").await
    }

    fn test_bypass_cfg(bypass_enabled: bool, enforce_br0: bool) -> picket_api::edge_config::EdgeConfig {
        use std::collections::BTreeMap;

        use picket_api::duration::DurationStr;
        use picket_api::edge_config::{
            EdgeConfig, FirewallConfig, FwInterface, FwMode, Profile, TemporaryAllows,
        };

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "lan".into(),
            Profile {
                temporary_allows: TemporaryAllows {
                    self_service: bypass_enabled,
                    max_duration: DurationStr::hours(1),
                    ips: bypass_enabled,
                    max_active: 10,
                    rate_per_hour: 50,
                },
                ..Default::default()
            },
        );
        EdgeConfig {
            default_profile: Some("lan".into()),
            profiles,
            firewall: FirewallConfig {
                interfaces: if enforce_br0 {
                    vec![FwInterface {
                        name: "br0".into(),
                        mode: FwMode::Enforce,
                    }]
                } else {
                    vec![]
                },
                ..Default::default()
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
        use crate::edge::{ActiveState, ConvergenceStatus, SessionStatus};
        use crate::hooks::Hooks;
        use crate::local_config::LocalConfig;
        use crate::logs::shipper::LogControl;
        use crate::logs::{DropCounters, LogProducer};
        use crate::metrics::Metrics;
        use crate::neighbours::Neighbours;
        use crate::paths::{DataLayout, HostPlatform};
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
            HostPlatform::Debian,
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
            boot: "test-boot".into(),
            started: Instant::now(),
            platform: HostPlatform::Debian,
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
            clock,
            storage,
            allows,
            neighbours,
            core: arc_swap::ArcSwapOption::empty(),
            bundles,
            fw,
            bypass: Arc::clone(&bypass),
            admin: crate::admin::AdminRegistry::new(),
            hooks,
            dns,
            watchdog: Watchdog::new(),
            supervisor,
            active: arc_swap::ArcSwap::from_pointee(ActiveState {
                dns: Some(Arc::clone(&rt)),
                ..Default::default()
            }),
            publication_seq: std::sync::atomic::AtomicU64::new(1),
            session: arc_swap::ArcSwap::from_pointee(SessionStatus::new(
                crate::edge::CoreState::NotSetUp,
                None,
            )),
            convergence: arc_swap::ArcSwap::from_pointee(ConvergenceStatus::default()),
            fetch_now: Arc::new(tokio::sync::Notify::new()),
            heartbeat_now: tokio::sync::Notify::new(),
            secrets,
            stopping: Arc::new(AtomicBool::new(false)),
        });
        (dir, edge, bypass, rt)
    }

    fn br0_table() -> crate::dns::interfaces::Table {
        let mut tbl = crate::dns::interfaces::Table::default();
        let own4: IpAddr = "192.168.1.1".parse().unwrap();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert(own4, 2);
        tbl.nets.push((ipnet::IpNet::new(own4, 24).unwrap().trunc(), 2));
        tbl
    }

    #[tokio::test]
    async fn existing_ip_allows_under_local_overflow_preserve_shorten_and_revoke_while_blocking_extend_and_expand()
     {
        use crate::edge::ActiveState;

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
            .replace(&[(src1, mac1), (src1_new, mac1), (src2_moved, mac2)]);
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
        edge.active.store(Arc::new(ActiveState {
            dns: Some(Arc::clone(&rt_off)),
            ..Default::default()
        }));
        bypass.recheck_all(&edge).await;
        assert!(
            edge.allows.list().is_empty(),
            "policy revocation must still apply under overflow"
        );

        // 6. Once local-address uncertainty clears, duration extension passes the `not_blocked`
        // gate (reaching the firewall grant step rather than failing with 409 `not_blocked`).
        edge.active.store(Arc::new(ActiveState {
            dns: Some(Arc::clone(&rt_on)),
            ..Default::default()
        }));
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
            .enable_manual_backend_for_test(&cfg)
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
            src: Some(src1),
            dst,
        };

        edge.neighbours.replace(&[(src1, mac1)]);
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
                Some(2),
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
                Some(1),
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
        // Entry 1 (strict extension) MUST be refused at index 1, roll back new IP 1, and issue no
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
                Some(1),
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
            .enable_manual_backend_for_test(&cfg)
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
            src: Some(src),
            dst,
        };

        edge.neighbours
            .replace(&[(src1, mac1), (src1_new, mac1), (src2_moved, mac2)]);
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

        // Drain emitted backend ops: Allow 2's shortening may retime `src1 -> dst2`, but NO
        // backend expansion grant may ever be emitted for `src1_new -> dst2`.
        let mut saw_dst2_shorten = false;
        while let Ok(op) = backend.try_recv() {
            assert_ne!(
                op.key(),
                pair_key(src1_new, dst2),
                "post-overflow allow must NOT emit a backend expansion grant for src1_new"
            );
            if op.is_ensure() && op.key() == pair_key(src1, dst2) && op.timeout_s() <= 3605 {
                saw_dst2_shorten = true;
            }
            op.ack_ok();
        }
        assert!(
            saw_dst2_shorten,
            "overlong allow 2 must still be shortened in backend"
        );
        assert!(edge.fw.holds_allow(dev, &pair_key(src1_new, dst1)));
        assert!(!edge.fw.holds_allow(dev, &pair_key(src1_new, dst2)));

        let stored = edge.allows.list();
        let s1 = stored.iter().find(|a| a.allow_id == a1.allow_id).unwrap();
        let s2 = stored.iter().find(|a| a.allow_id == a2.allow_id).unwrap();
        assert_eq!(s1.addresses, vec![src1.to_string(), src1_new.to_string()]);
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
        use crate::edge::ActiveState;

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
        edge.neighbours.replace(&[(src1, mac1), (src1_new, mac1)]);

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

        // Check both never-loaded (`NeverLoaded`) AND stale-complete (`mark_unavailable()` with
        // `local_addrs_truncated == false`) inventories.
        for (phase, prepare_stale) in [("never_loaded", false), ("stale_complete", true)] {
            if prepare_stale {
                edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
                edge.dns.interfaces.mark_unavailable();
                assert!(!edge.dns.interfaces.local_addrs_uncertain());
                assert!(edge.dns.interfaces.is_local(own4));
                assert!(!firewall_target_ip(own4, &edge.dns.interfaces));
            }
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
        edge.active.store(Arc::new(ActiveState {
            dns: Some(Arc::clone(&rt_off)),
            ..Default::default()
        }));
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
                .enable_manual_backend_for_test(&cfg)
                .expect("manual backend available");

            let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
            let dev = "aa:bb:cc:dd:ee:01";
            let src_existing: IpAddr = "192.168.1.10".parse().unwrap();
            let src_a: IpAddr = "192.168.1.21".parse().unwrap();
            let src_b: IpAddr = "192.168.1.22".parse().unwrap();
            let dst1: IpAddr = "93.184.216.61".parse().unwrap();
            let pair_key = |src: IpAddr| FwKey {
                set: SetId::P4,
                src: Some(src),
                dst: dst1,
            };

            edge.neighbours
                .replace(&[(src_existing, mac1), (src_a, mac1), (src_b, mac1)]);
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
            let op_a = backend.recv().await.unwrap();
            assert!(op_a.is_ensure());
            assert_eq!(op_a.key(), pair_key(src_a));
            op_a.ack_ok();

            recheck_task.await.unwrap();

            while let Ok(op) = backend.try_recv() {
                assert_ne!(
                    op.key(),
                    pair_key(src_b),
                    "{label}: per-source check must prevent Ensure for src_b after candidate selection"
                );
                op.ack_ok();
            }
            assert!(edge.fw.holds_allow(dev, &pair_key(src_a)));
            assert!(
                !edge.fw.holds_allow(dev, &pair_key(src_b)),
                "{label}: blocked source must not be held in firewall"
            );
            let stored = edge.allows.list();
            assert_eq!(
                stored[0].addresses,
                vec![src_existing.to_string(), src_a.to_string()],
                "{label}: only pre-flip source may be recorded on the allow"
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
        use crate::edge::ActiveState;

        let cfg = test_bypass_cfg(true, true);
        let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg)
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
            src: Some(src),
            dst,
        };

        // Start healthy, seed initial allow `src1 -> dst1`, then spawn `run_rechecks`.
        edge.neighbours.replace(&[(src1, mac1)]);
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
        edge.neighbours.replace(&[(src1, mac1), (src_a, mac1)]);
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
        edge.neighbours
            .replace(&[(src1, mac1), (src_a, mac1), (src_moved, mac1), (src_kept, mac1)]);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !bypass.deferred_expansion.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stale-complete neighbour event must defer expansion");

        // Move `src_moved` to `mac2` and tighten policy `max_duration` to 300s BEFORE recovery.
        edge.neighbours
            .replace(&[(src1, mac1), (src_a, mac1), (src_moved, mac2), (src_kept, mac1)]);
        let mut cfg_short = test_bypass_cfg(true, true);
        cfg_short
            .profiles
            .get_mut("lan")
            .unwrap()
            .temporary_allows
            .max_duration = picket_api::duration::DurationStr::secs(300);
        let rt_short = Arc::new(DnsRuntime::build(Arc::new(cfg_short)).unwrap());
        edge.active.store(Arc::new(ActiveState {
            dns: Some(rt_short),
            ..Default::default()
        }));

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
        edge.neighbours
            .replace(&[(src1, mac1), (src_a, mac1), (src_kept, mac1), (src_final, mac1)]);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !bypass.deferred_expansion.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("third deferral recorded");
        let rt_off = Arc::new(DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap());
        edge.active.store(Arc::new(ActiveState {
            dns: Some(rt_off),
            ..Default::default()
        }));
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
                .enable_manual_backend_for_test(&cfg)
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
                edge.neighbours
                    .replace(&[(src1, mac1), (src_pre_sub, mac1), (src_pre_pol, mac1)]);
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 0);
                assert!(backend.try_recv().is_err());

                // 1) Policy activates first (via `active.store` + `recheck_all`). Inventory is
                // still unloaded/truncated/failed -> NO catch-up yet and NO busy loop!
                edge.active.store(Arc::new(ActiveState {
                    dns: Some(Arc::clone(&rt_on)),
                    ..Default::default()
                }));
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
                edge.neighbours
                    .replace(&[(src1, mac1), (src_pre_sub, mac1), (src_pre_pol, mac1)]);
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 0);
                assert!(backend.try_recv().is_err());

                // 2) Policy activates second -> `recheck_all` wakes `run_rechecks` for ONE catch-up.
                edge.active.store(Arc::new(ActiveState {
                    dns: Some(Arc::clone(&rt_on)),
                    ..Default::default()
                }));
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
                .enable_manual_backend_for_test(&cfg_short)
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

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::task::yield_now().await;

            // Ownership moves before policy + inventory readiness.
            edge.neighbours
                .replace(&[(src1, mac1), (src_moved, mac2), (src_kept, mac1)]);

            // Activate tightened policy + complete inventory where `dst2` is local.
            let mut tbl = br0_table();
            tbl.addrs.insert(dst2, 2);
            edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt_short),
                ..Default::default()
            }));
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
                .enable_manual_backend_for_test(&cfg_off)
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

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::task::yield_now().await;

            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt_off),
                ..Default::default()
            }));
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
                .enable_manual_backend_for_test(&cfg)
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

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            tokio::task::yield_now().await;

            edge.active.store(Arc::new(ActiveState {
                dns: Some(Arc::clone(&rt_on)),
                ..Default::default()
            }));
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
            assert!(
                backend.try_recv().is_err(),
                "second allow must NOT emit Ensure after mid-startup-catch-up overflow"
            );
            assert!(edge.fw.holds_allow(dev, &pair_key(src_kept, first_dst)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_kept, second_dst)));
            assert!(
                bypass.deferred_expansion.load(Ordering::SeqCst),
                "blocked second allow must re-arm deferred_expansion"
            );

            // Complete inventory recovers -> follow-up catch-up expands the remaining allow.
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("recovery catch-up expands blocked allow")
                .unwrap();
            assert!(op2.is_ensure());
            assert_eq!(op2.key(), pair_key(src_kept, second_dst));
            op2.ack_ok();
            tokio::time::timeout(Duration::from_secs(2), async {
                while bypass.catchups_completed.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("recovery catch-up completes");
            assert!(!bypass.deferred_expansion.load(Ordering::SeqCst));
            rechecks_task.abort();

            // Direct `Scope::CatchUp` per-source check test: flip uncertainty between `src_a` and
            // `src_b` inside a single allow's catch-up.
            let src_a: IpAddr = "192.168.1.31".parse().unwrap();
            let src_b: IpAddr = "192.168.1.32".parse().unwrap();
            edge.neighbours
                .replace(&[(src1, mac1), (src_kept, mac1), (src_a, mac1), (src_b, mac1)]);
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

    #[tokio::test]
    async fn queued_recheck_and_mid_wait_entries_reread_policy_clock_and_remaining_lifetime_at_grant_time() {
        use crate::edge::ActiveState;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let mac2 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:02").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.20".parse().unwrap();
        let dst1: IpAddr = "93.184.216.131".parse().unwrap();
        let dst2: IpAddr = "93.184.216.132".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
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
        let short_runtime = |secs: u64| {
            let mut cfg = test_bypass_cfg(true, true);
            cfg.profiles.get_mut("lan").unwrap().temporary_allows.max_duration =
                picket_api::duration::DurationStr::secs(secs);
            Arc::new(DnsRuntime::build(Arc::new(cfg)).unwrap())
        };

        // 1. Changes while a re-check is queued behind `bypass.ops`:
        //    (a) policy tightens max_duration; (b) policy disables bypass; (c) clock unsyncs.
        for case in [
            "tighten_while_queued",
            "disable_while_queued",
            "unsync_while_queued",
        ] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg)
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace(&[(src1, mac1), (src_new, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(make_allow("a-queued", dst1, now, 1800))
                .unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                let op = backend.recv().await.unwrap();
                assert_eq!(op.key(), pair_key(src1, dst1));
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            // Hold `bypass.ops` and queue `recheck_device` behind it.
            let guard = bypass.ops.lock().await;
            let queued_notify = Arc::new(tokio::sync::Notify::new());
            let (b, e, qn) = (Arc::clone(&bypass), Arc::clone(&edge), Arc::clone(&queued_notify));
            let recheck_task = tokio::spawn(async move {
                qn.notify_one();
                b.recheck_device(&e, dev).await;
            });
            queued_notify.notified().await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }

            // Mutate active policy or clock sync WHILE `recheck_device` is queued on `ops`.
            match case {
                "tighten_while_queued" => {
                    edge.active.store(Arc::new(ActiveState {
                        dns: Some(short_runtime(240)),
                        ..Default::default()
                    }));
                }
                "disable_while_queued" => {
                    let rt_off = Arc::new(DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap());
                    edge.active.store(Arc::new(ActiveState {
                        dns: Some(rt_off),
                        ..Default::default()
                    }));
                }
                "unsync_while_queued" => {
                    edge.clock.set(false);
                }
                _ => unreachable!(),
            }
            drop(guard);

            match case {
                "tighten_while_queued" => {
                    let op = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                        .await
                        .expect("tightened expansion emits Ensure")
                        .unwrap();
                    assert!(op.is_ensure());
                    assert_eq!(op.key(), pair_key(src_new, dst1));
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
                "disable_while_queued" => {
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
                "unsync_while_queued" => {
                    recheck_task.await.unwrap();
                    assert!(
                        backend.try_recv().is_err(),
                        "unsynced clock while queued must emit zero backend ops"
                    );
                    assert!(
                        bypass.skipped.load(Ordering::SeqCst),
                        "unsynced clock while queued must arm skipped flag"
                    );
                    assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);
                }
                _ => unreachable!(),
            }
        }

        // 2. Changes across an earlier allow's helper ack wait inside one multi-allow re-check:
        //    (a) policy tightens + wall clock advances; (b) policy disables; (c) Allow 2 expires;
        //    (d) clock loses sync.
        for case in [
            "tighten_and_advance_mid_wait",
            "disable_mid_wait",
            "expire_second_mid_wait",
            "unsync_mid_wait",
        ] {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg)
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.neighbours.replace(&[(src1, mac1), (src_new, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let a1 = make_allow("a-mid-1", dst1, now, 1800);
            let a2_dur = if case == "expire_second_mid_wait" {
                120
            } else {
                1800
            };
            let a2 = make_allow("a-mid-2", dst2, now, a2_dur);
            edge.allows.upsert(a1).unwrap();
            edge.allows.upsert(a2).unwrap();
            for (dst, dur) in [(dst1, 1800u64), (dst2, a2_dur as u64)] {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst, dur).await });
                let op = backend.recv().await.unwrap();
                assert_eq!(op.key(), pair_key(src1, dst));
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let recheck_task = tokio::spawn(async move { b.recheck(&e, Scope::CatchUp).await });

            // Barrier on first allow's expansion to `src_new`.
            let op1 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                .await
                .expect("first allow emits Ensure")
                .unwrap();
            assert!(op1.is_ensure());
            let first_dst = op1.key().dst;
            let second_dst = if first_dst == dst1 { dst2 } else { dst1 };

            match case {
                "tighten_and_advance_mid_wait" => {
                    bypass.clock_skew_s.store(100, Ordering::SeqCst);
                    edge.active.store(Arc::new(ActiveState {
                        dns: Some(short_runtime(200)),
                        ..Default::default()
                    }));
                    op1.ack_ok();

                    let op2 = tokio::time::timeout(Duration::from_secs(2), backend.recv())
                        .await
                        .expect("second allow emits Ensure with tightened policy")
                        .unwrap();
                    assert!(op2.is_ensure());
                    assert_eq!(op2.key(), pair_key(src_new, second_dst));
                    assert!(
                        op2.timeout_s() <= 205,
                        "second allow must re-read tightened 200s max_duration after earlier ack, got {}s",
                        op2.timeout_s()
                    );
                    op2.ack_ok();
                    recheck_task.await.unwrap();
                    let mut saw_first_retime = false;
                    while let Ok(op) = backend.try_recv() {
                        if op.is_ensure() && op.key() == pair_key(src_new, first_dst) && op.timeout_s() <= 205
                        {
                            saw_first_retime = true;
                        }
                        op.ack_ok();
                    }
                    assert!(
                        saw_first_retime,
                        "first allow must also be retimed down after mid-wait policy tightening"
                    );
                }
                "disable_mid_wait" => {
                    let rt_off = Arc::new(DnsRuntime::build(Arc::new(test_bypass_cfg(false, true))).unwrap());
                    edge.active.store(Arc::new(ActiveState {
                        dns: Some(rt_off),
                        ..Default::default()
                    }));
                    op1.ack_ok();
                    recheck_task.await.unwrap();
                    let mut saw_first_delete = false;
                    while let Ok(op) = backend.try_recv() {
                        assert!(
                            !op.is_ensure(),
                            "mid-wait policy disable must NOT emit any Ensure for second allow"
                        );
                        if op.is_delete() && op.key() == pair_key(src_new, first_dst) {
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
                "expire_second_mid_wait" => {
                    // Advance wall clock by +150s so whichever 120s allow comes second is expired
                    // (ensure dst2 is second; if dst2 happened to come first, dst1 is still long so
                    // assert dst2 specifically only when dst2 is second, or seed dst2 later via
                    // allow_id ordering).
                    bypass.clock_skew_s.store(150, Ordering::SeqCst);
                    op1.ack_ok();
                    if second_dst == dst2 {
                        recheck_task.await.unwrap();
                        assert!(
                            backend.try_recv().is_err(),
                            "expired second allow must emit ZERO Ensure grants after earlier wait"
                        );
                        assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, dst2)));
                    } else {
                        // Drain remaining long allow if iteration visited dst2 first.
                        let op2 = backend.recv().await.unwrap();
                        assert_eq!(op2.key(), pair_key(src_new, dst1));
                        assert!(op2.timeout_s() <= 1655);
                        op2.ack_ok();
                        recheck_task.await.unwrap();
                    }
                }
                "unsync_mid_wait" => {
                    edge.clock.set(false);
                    op1.ack_ok();
                    recheck_task.await.unwrap();
                    assert!(
                        backend.try_recv().is_err(),
                        "mid-wait clock unsync must prevent Ensure for second allow"
                    );
                    assert!(!edge.fw.holds_allow(dev, &pair_key(src_new, second_dst)));
                    assert!(bypass.skipped.load(Ordering::SeqCst));
                }
                _ => unreachable!(),
            }
        }

        // 3. Per-source grant-time checks inside a single allow: fresh ownership move, <1s
        //    remaining lifetime, and policy tightening right before `src_b`.
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg)
                .expect("manual backend available");
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            let src_a: IpAddr = "192.168.1.31".parse().unwrap();
            let src_b: IpAddr = "192.168.1.32".parse().unwrap();
            let src_c: IpAddr = "192.168.1.33".parse().unwrap();
            edge.neighbours
                .replace(&[(src1, mac1), (src_a, mac1), (src_b, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(make_allow("a-persrc", dst1, now, 1800))
                .unwrap();
            {
                let fw = Arc::clone(&edge.fw);
                let t = tokio::spawn(async move { fw.grant_allow(dev, &[src1], dst1, 1800).await });
                let op = backend.recv().await.unwrap();
                op.ack_ok();
                t.await.unwrap().unwrap();
            }

            // Move `src_b` to `mac2` right before `src_b`'s grant-time check -> `src_b` blocked!
            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let t = tokio::spawn(async move {
                let e_hook = Arc::clone(&e);
                b.recheck_catch_up_with_source_hook(&e, move |_id, src| {
                    if src == src_b {
                        e_hook
                            .neighbours
                            .replace(&[(src1, mac1), (src_a, mac1), (src_b, mac2)]);
                    }
                })
                .await;
            });
            let op_a = backend.recv().await.unwrap();
            assert_eq!(op_a.key(), pair_key(src_a, dst1));
            op_a.ack_ok();
            t.await.unwrap();
            assert!(backend.try_recv().is_err());
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_b, dst1)));

            // Tighten `max_duration` to 180s right before `src_c`'s grant-time check -> `src_c`
            // granted with <= 185s TTL!
            edge.neighbours
                .replace(&[(src1, mac1), (src_a, mac1), (src_b, mac2), (src_c, mac1)]);
            let rt_180 = short_runtime(180);
            let (b, e) = (Arc::clone(&bypass), Arc::clone(&edge));
            let t = tokio::spawn(async move {
                let e_hook = Arc::clone(&e);
                b.recheck_catch_up_with_source_hook(&e, move |_id, src| {
                    if src == src_c {
                        e_hook.active.store(Arc::new(ActiveState {
                            dns: Some(Arc::clone(&rt_180)),
                            ..Default::default()
                        }));
                    }
                })
                .await;
            });
            let op_c = backend.recv().await.unwrap();
            assert_eq!(op_c.key(), pair_key(src_c, dst1));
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
    }

    #[tokio::test]
    async fn startup_helper_replay_waits_for_both_readiness_orders_and_replays_only_surviving_shortened_non_local_allows()
     {
        use crate::edge::ActiveState;

        let mac1 = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        let dev = "aa:bb:cc:dd:ee:01";
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_pre_sub: IpAddr = "192.168.1.20".parse().unwrap();
        let dst_ext: IpAddr = "93.184.216.141".parse().unwrap();
        let dst_local: IpAddr = "93.184.216.142".parse().unwrap();
        let pair_key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
        };

        for (label, policy_first) in [
            ("replay_policy_first_then_inventory", true),
            ("replay_inventory_first_then_policy", false),
        ] {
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
                .enable_manual_backend_for_test(&cfg_short)
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours.replace(&[(src1, mac1), (src_pre_sub, mac1)]);

            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            let a_keep = StoredAllow {
                allow_id: "a-replay-keep".into(),
                kind: AllowKind::Ip,
                device: dev.into(),
                device_name: None,
                source_addr: src1.to_string(),
                target: dst_ext.to_string(),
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
            let a_local = StoredAllow {
                allow_id: "a-replay-local".into(),
                target: dst_local.to_string(),
                ..a_keep.clone()
            };
            edge.allows.upsert(a_keep).unwrap();
            edge.allows.upsert(a_local).unwrap();

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }

            // Helper finishes seeding and requests startup replay BEFORE policy or complete
            // inventory is ready!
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
                edge.active.store(Arc::new(ActiveState {
                    dns: Some(Arc::clone(&rt_short)),
                    ..Default::default()
                }));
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

                edge.active.store(Arc::new(ActiveState {
                    dns: Some(Arc::clone(&rt_short)),
                    ..Default::default()
                }));
                bypass.recheck_all(&edge).await;
            }

            // Once both are ready, startup catch-up runs FIRST (shortening to <= 300s and
            // expanding `src_pre_sub`), THEN replay runs SECOND (replaying only surviving
            // shortened non-local allows, NEVER `dst_local` and NEVER 1800s!).
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while bypass.catchups_completed.load(Ordering::SeqCst) < 1
                || bypass.replays_completed.load(Ordering::SeqCst) < 1
            {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label}: timed out waiting for startup catch-up + replay"
                );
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
                tokio::task::yield_now().await;
            }
            while let Ok(op) = backend.try_recv() {
                assert_ne!(op.key().dst, dst_local);
                if op.is_ensure() {
                    assert!(op.timeout_s() <= 305);
                }
                op.ack_ok();
            }
            assert!(edge.fw.holds_allow(dev, &pair_key(src1, dst_ext)));
            assert!(edge.fw.holds_allow(dev, &pair_key(src_pre_sub, dst_ext)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src1, dst_local)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_pre_sub, dst_local)));
            rechecks_task.abort();
        }

        // Disabled policy + early startup replay -> startup catch-up revokes allow BEFORE replay
        // runs, so ZERO Ensure grants are ever emitted!
        {
            let cfg_off = test_bypass_cfg(false, true);
            let (_dir, edge, bypass, rt_off) = build_offline_test_edge(&cfg_off);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg_off)
                .expect("manual backend available");
            edge.active.store(Arc::new(ActiveState::default()));
            edge.neighbours.replace(&[(src1, mac1)]);
            let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
            edge.allows
                .upsert(StoredAllow {
                    allow_id: "a-replay-revoked".into(),
                    kind: AllowKind::Ip,
                    device: dev.into(),
                    device_name: None,
                    source_addr: src1.to_string(),
                    target: dst_ext.to_string(),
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

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.fw.request_replay();
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(backend.try_recv().is_err());

            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt_off),
                ..Default::default()
            }));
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
            assert!(!edge.fw.holds_allow(dev, &pair_key(src1, dst_ext)));
            rechecks_task.abort();
        }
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
                .enable_manual_backend_for_test(&cfg_short)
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

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt_short),
                ..Default::default()
            }));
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
                bypass.deferred_helper_expansion.load(Ordering::SeqCst),
                "unavailable helper must re-arm deferred_helper_expansion for unpersisted src_new"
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
            assert!(!bypass.deferred_helper_expansion.load(Ordering::SeqCst));
            assert!(edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert!(edge.allows.list()[0].addresses.contains(&src_new.to_string()));

            // Subsequent helper bumps/refreshes do NOT trigger extra catch-ups.
            backend.notify_recovered();
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 2);
            rechecks_task.abort();
        }

        // 2. Helper connected at startup, fails transiently mid-grant (`ack_failed("set_full")`),
        //    does NOT busy-retry on unrelated refreshes while epoch is unchanged; then before
        //    recovery `src_moved` moves to `mac2`, policy tightens to 240s, and inventory goes
        //    stale -> helper recovers while inventory stale (waits!) -> inventory recovers ->
        //    expands ONLY still-owned `src_new` with <= 245s TTL!
        {
            let cfg = test_bypass_cfg(true, true);
            let (_dir, edge, bypass, _rt_on) = build_offline_test_edge(&cfg);
            let mut backend = edge
                .fw
                .enable_manual_backend_for_test(&cfg)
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

            let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.active.store(Arc::new(ActiveState {
                dns: Some(Arc::new(DnsRuntime::build(Arc::new(cfg)).unwrap())),
                ..Default::default()
            }));
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);

            // Fail both startup expansion attempts transiently (one via `ack_failed`, one via
            // `ack_unreachable`).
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
            assert!(bypass.deferred_helper_expansion.load(Ordering::SeqCst));
            assert_eq!(edge.allows.list()[0].addresses, vec![src1.to_string()]);

            // Unrelated inventory refresh while helper epoch has NOT advanced must NOT busy-retry!
            edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(bypass.catchups_completed.load(Ordering::SeqCst), 1);
            assert!(backend.try_recv().is_err());

            // Move `src_moved -> mac2`, tighten policy to 240s, mark inventory unavailable, then
            // signal helper recovery while inventory is unavailable (must wait for inventory!).
            edge.neighbours
                .replace(&[(src1, mac1), (src_new, mac1), (src_moved, mac2)]);
            let mut cfg_240 = test_bypass_cfg(true, true);
            cfg_240
                .profiles
                .get_mut("lan")
                .unwrap()
                .temporary_allows
                .max_duration = picket_api::duration::DurationStr::secs(240);
            edge.active.store(Arc::new(ActiveState {
                dns: Some(Arc::new(DnsRuntime::build(Arc::new(cfg_240)).unwrap())),
                ..Default::default()
            }));
            edge.dns.interfaces.mark_unavailable();
            backend.notify_recovered();
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                bypass.catchups_completed.load(Ordering::SeqCst),
                1,
                "helper recovery during stale inventory must wait without consuming deferred flag"
            );
            assert!(bypass.deferred_helper_expansion.load(Ordering::SeqCst));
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
            assert!(!bypass.deferred_helper_expansion.load(Ordering::SeqCst));
            assert!(edge.fw.holds_allow(dev, &pair_key(src_new, dst1)));
            assert!(!edge.fw.holds_allow(dev, &pair_key(src_moved, dst1)));
            assert!(edge.allows.list()[0].addresses.contains(&src_new.to_string()));
            assert!(!edge.allows.list()[0].addresses.contains(&src_moved.to_string()));
            rechecks_task.abort();
        }
    }
}
