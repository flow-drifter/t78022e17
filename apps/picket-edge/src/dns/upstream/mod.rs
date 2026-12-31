//! The upstream pool (edge.md §6, §7): one actor per upstream (its transport, RTT statistics,
//! in-flight count and circuit breaker), groups with their strategy, and resolution: selection,
//! hedging, retries on another upstream, validation and scrubbing with picket-wire, and the
//! `upstream_down` condition.
//!
//! - **Selection:** `fastest` is power-of-two-choices on EWMA RTT and in-flight count; `failover`
//!   takes the first healthy upstream in order.
//! - **Hedge:** if no answer arrives by the upstream's p90 RTT (bounded to 50–250 ms), the query
//!   also goes to a different upstream and the first valid answer wins.
//! - **Failure:** a timeout, a transport error, an invalid answer or (owner decision S6) an answer
//!   with TC set over a stream (TCP, DoT, DoH, or a UDP upstream's TCP retry) fails the
//!   attempt; the query moves to another upstream. An answer
//!   carrying EDE 3 is a failure only for a caller that must not get stale data (a client that set
//!   DO, edge.md §7 step 3), and doesn't count against health.
//! - **Health** is passive (only timeouts, transport errors and malformed answers count) plus a
//!   breaker per upstream. An answer refused for its size alone
//!   (TC over a stream, a domain's records that don't fit 65,535 bytes; [`Invalid::Encode`], the
//!   same once Picket has written them again; [`Invalid::TooManyRecords`], too many records in a
//!   section; [`Invalid::RrsetTooLarge`], an RRset over `limits.max_rrset_records`;
//!   [`Invalid::TooManyHints`], more address hints than are checked) or for one domain's data (a
//!   record whose data isn't in its type's format, a valid record the edge can't decode;
//!   [`Invalid::leaves_upstream_unjudged`]) fails the
//!   attempt (counted as invalid, the query moving on) without judging the upstream: the breaker is
//!   left as it was (no failure, so one large domain can't take a single-upstream group down; no
//!   success, so a refused reply never erases earlier failures or closes a half-open breaker), and
//!   a probe slot the attempt held goes back. So does an attempt refused while the transport backs
//!   off from a failed connect (that connect already counted), and a timeout that says no more
//!   about the upstream than is known already ([`Breaker::timed_out`]). With every breaker of a group
//!   open, a query is refused only when it fails fast ([`places::Asker::fail_fast`]). A
//!   group whose upstreams are all unhealthy for 30 s holds `upstream_down` (key: the group). An
//!   upstream is healthy while its breaker is closed:
//!   a half-open one takes a query as its probe but counts as unhealthy until that probe
//!   succeeds, so a dead group no query reaches still holds `upstream_down` (a reading of
//!   edge.md §6, flagged for the owner).
//! - Configuration updates keep the actors (and their connections) of unchanged upstreams. A
//!   group whose upstreams or their settings changed, or whose answers' limit
//!   (`limits.max_rrset_records`) did, gets a new generation, which the cache and coalescing keys
//!   carry (edge.md §8), so its old servers' answers are never reused.
//! - A resolution names its group's generation (its cache key's): while a query's snapshot holds
//!   that generation's group (#153 §3.6, [`crate::dns::services::Services`]), it is resolved by
//!   that group's upstreams, so a cache miss held across a config swap uses the old upstreams
//!   throughout.
//! - **Routes** (#66): a group with a proxy dials its members (DoT and DoH only) through it
//!   ([`route`]). A routed member's actor is keyed by (upstream, group), so the same upstream in
//!   two groups with different routes, or in a routed group and a direct one, has its own
//!   connections, breaker and RTT statistics: health stays scoped to the route. A group's route
//!   is part of its generation. A group naming a proxy the config doesn't define, or a plain
//!   member, is refused: its queries fail, never go direct.

pub mod doh;
pub mod places;
pub mod route;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod stall_tests;
pub mod stream;
pub mod tls;
pub mod transport;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{
    AtomicBool, AtomicU32, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use futures_util::stream::{FuturesUnordered, StreamExt};

use picket_api::edge_config::{
    EdgeConfig, GroupStrategy, Proxy, Upstream as UpstreamCfg, UpstreamGroup as GroupCfg,
};
use picket_api::session::condition_kind;
use picket_wire::{AnswerLimits, Invalid, ScrubbedAnswer, SentQuery, WireName};

use super::trace::Trace;
use crate::conditions::Conditions;
use crate::metrics::{Metrics, UpstreamCounters};
use places::Asker;
use std::sync::PoisonError;
use transport::{Endpoint, Transport, TxError};

/// Most upstreams and groups read from a config (README §2 Bounded).
pub const MAX_UPSTREAMS: usize = picket_api::edge_limits::UPSTREAMS;
pub const MAX_GROUP_SIZE: usize = picket_api::edge_limits::GROUP_UPSTREAMS;
/// Most members of routed groups, each an actor of its own (#66).
pub const MAX_ROUTED_MEMBERS: usize = picket_api::edge_limits::ROUTED_MEMBERS;
/// One attempt's longest wait.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2_000);
/// The longest one resolution takes, retries and hedges included.
pub const RESOLVE_BUDGET: Duration = Duration::from_millis(3_500);
/// Hedge bounds (edge.md §6).
pub const HEDGE_MIN: Duration = Duration::from_millis(50);
pub const HEDGE_MAX: Duration = Duration::from_millis(250);
/// A group unhealthy this long holds `upstream_down` (edge.md §6).
pub const DOWN_AFTER: Duration = Duration::from_secs(30);
/// Consecutive failures that open an upstream's breaker.
pub const BREAKER_FAILURES: u32 = 3;
const BREAKER_OPEN_MIN: Duration = Duration::from_secs(5);
const BREAKER_OPEN_MAX: Duration = Duration::from_secs(60);
/// The longest an open breaker refuses queries that fail fast while its whole group is down: when
/// all of them do, DNS must still come back soon after the upstreams do. The others aren't refused then.
const BREAKER_OPEN_GROUP_DOWN: Duration = Duration::from_secs(2);
const RTT_SAMPLES: usize = 128;

/// The last upstream failure, as the EDE `cause=` token names it (edge.md §4 EDE).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cause {
    Timeout,
    Invalid,
    /// An upstream's stale answer, withheld from a client that set DO.
    Stale,
    Connect,
    /// Every upstream unhealthy.
    Down,
    /// Too many queries wait already.
    Busy,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Cause::Timeout => "timeout",
            Cause::Invalid => "invalid",
            Cause::Stale => "stale",
            Cause::Connect => "connect",
            Cause::Down => "down",
            Cause::Busy => "busy",
        }
    }
}

/// RTT statistics: an EWMA and recent-sample percentiles.
struct RttStats {
    ewma_us: AtomicU64,
    p90_us: AtomicU64,
    p99_us: AtomicU64,
    samples: Mutex<(VecDeque<u32>, u32)>,
}

impl RttStats {
    fn new() -> Self {
        Self {
            ewma_us: AtomicU64::new(0),
            p90_us: AtomicU64::new(0),
            p99_us: AtomicU64::new(0),
            samples: Mutex::new((VecDeque::with_capacity(RTT_SAMPLES), 0)),
        }
    }

    fn record(&self, rtt: Duration) {
        let us32 = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX);
        let us = u64::from(us32);
        let old = self.ewma_us.load(Relaxed);
        let new = if old == 0 { us } else { (old * 7 + us) / 8 };
        self.ewma_us.store(new.max(1), Relaxed);
        let mut g = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        if g.0.len() == RTT_SAMPLES {
            g.0.pop_front();
        }
        g.0.push_back(us32);
        g.1 = g.1.wrapping_add(1);
        if g.1 % 16 == 1 || g.0.len() < 16 {
            let mut v: Vec<u32> = g.0.iter().copied().collect();
            v.sort_unstable();
            let pct = |p: usize| v[(v.len() * p / 100).min(v.len() - 1)];
            self.p90_us.store(u64::from(pct(90)), Relaxed);
            self.p99_us.store(u64::from(pct(99)), Relaxed);
        }
    }

    fn p90(&self) -> Option<Duration> {
        match self.p90_us.load(Relaxed) {
            0 => None,
            us => Some(Duration::from_micros(us)),
        }
    }

    fn p99(&self) -> Option<Duration> {
        match self.p99_us.load(Relaxed) {
            0 => None,
            us => Some(Duration::from_micros(us)),
        }
    }
}

#[derive(Debug)]
struct BreakerState {
    failures: u32,
    open_until: Option<Instant>,
    open_for: Duration,
    probing: bool,
    /// When the last valid answer came.
    last_success: Option<Instant>,
    /// When the last failure was counted.
    last_failure: Option<Instant>,
}

impl BreakerState {
    /// Open with its time (at most `longest`) up and its probe slot free.
    fn half_open(&self, until: Instant, now: Instant, longest: Duration) -> bool {
        now + self.open_for.saturating_sub(longest) >= until && !self.probing
    }

    fn fail(&mut self, now: Instant) {
        self.last_failure = Some(now);
        self.failures = self.failures.saturating_add(1);
        if self.probing || self.open_until.is_some() {
            if self.probing {
                self.open_for = (self.open_for * 2).min(BREAKER_OPEN_MAX);
            }
            self.open_until = Some(now + self.open_for);
            self.probing = false;
        } else if self.failures >= BREAKER_FAILURES {
            self.open_until = Some(now + self.open_for);
        }
    }
}

/// The circuit breaker of one upstream.
struct Breaker(Mutex<BreakerState>);

impl Breaker {
    fn new() -> Self {
        Breaker(Mutex::new(BreakerState {
            failures: 0,
            open_until: None,
            open_for: BREAKER_OPEN_MIN,
            probing: false,
            last_success: None,
            last_failure: None,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BreakerState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Healthy (edge.md §6 Health: `upstream_down`, `status`): closed. An open breaker whose time
    /// is up stays unhealthy until its probe succeeds: health is passive (README §2), so only a
    /// query's answer shows the upstream works again, and the open time (5–60 s) never resets the
    /// group's 30 s `upstream_down` timer.
    fn healthy(&self) -> bool {
        self.lock().open_until.is_none()
    }

    /// May take a query now: closed, or open with its time up and its probe slot free
    /// (half-open, one probe). `longest` bounds the open time.
    fn selectable(&self, now: Instant, longest: Duration) -> bool {
        let g = self.lock();
        g.open_until.is_none_or(|t| g.half_open(t, now, longest))
    }

    /// Admits a query: `Some(false)` while closed, `Some(true)` taking the half-open probe slot,
    /// `None` while open (or another probe runs). `longest` bounds the open time.
    fn admit(&self, now: Instant, longest: Duration) -> Option<bool> {
        let mut g = self.lock();
        match g.open_until {
            None => Some(false),
            Some(t) if g.half_open(t, now, longest) => {
                g.probing = true;
                Some(true)
            }
            Some(_) => None,
        }
    }

    fn success(&self) {
        let mut g = self.lock();
        g.last_success = Some(Instant::now());
        g.failures = 0;
        g.open_until = None;
        g.open_for = BREAKER_OPEN_MIN;
        g.probing = false;
    }

    fn failure(&self, now: Instant) {
        self.lock().fail(now);
    }

    /// Judges an attempt that began at `started` and timed out at `now`; false when it says
    /// nothing new about the upstream and isn't counted. A name whose own servers don't answer
    /// times out at a working upstream too, so a timeout doesn't count when the upstream gave a
    /// valid answer since the attempt began, and attempts that overlap in time count once: one
    /// page naming many such hosts mustn't open the breaker for every other name. A silent
    /// upstream still opens it, by three timeouts one after another.
    fn timed_out(&self, started: Instant, now: Instant) -> bool {
        let mut g = self.lock();
        let known = g.last_success.max(g.last_failure).is_some_and(|t| t > started);
        if !known {
            g.fail(now);
        }
        !known
    }

    /// Releases a probe slot that ended without a verdict (a cancelled attempt).
    fn release_probe(&self) {
        self.lock().probing = false;
    }
}

/// Owns admission from selection onward. Dropping an unjudged probe releases its slot, even
/// when a losing hedge is cancelled before its first poll.
struct ProbeGuard {
    u: Arc<Upstream>,
    active: bool,
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if self.active {
            self.u.breaker.release_probe();
        }
    }
}

/// One upstream's actor.
pub struct Upstream {
    pub id: Arc<str>,
    pub cfg: UpstreamCfg,
    /// The proxy it is dialed through (its group's route); `None`: direct.
    route: Option<Arc<route::Route>>,
    transport: Arc<Transport>,
    rtt: RttStats,
    breaker: Breaker,
    inflight: AtomicU32,
    /// At most one hedged-out attempt runs to completion in the background per upstream so
    /// silently blackholed upstreams time out and open their breaker without unbounded tasks.
    monitor_active: AtomicBool,
    pub counters: Arc<UpstreamCounters>,
}

impl Upstream {
    /// `route`: the group it is a member of and that group's proxy, for a routed member.
    fn new(
        id: &str,
        cfg: &UpstreamCfg,
        metrics: &Metrics,
        route: Option<(&str, &Arc<route::Route>)>,
    ) -> anyhow::Result<Arc<Self>> {
        // A routed member's counters are its route's own (#66): `<upstream>@<group>` in the
        // heartbeat's `upstream` map, so its RTT, errors and invalid answers never mix with the
        // same upstream reached directly or through another group.
        let counters = metrics.upstream.get(&metric_key(id, route.map(|(g, _)| g)));
        let route = route.map(|(_, r)| Arc::clone(r));
        let ep = Endpoint {
            protocol: cfg.protocol,
            ip: cfg.ip,
            port: cfg.port,
            tls_host: cfg.tls_host.clone(),
            trust_store: cfg.trust_store.clone(),
            mozilla_roots: cfg.mozilla_roots,
            path: cfg.path.clone(),
        };
        Ok(Arc::new(Self {
            id: id.into(),
            cfg: cfg.clone(),
            transport: Transport::routed(&ep, route.clone(), true)?,
            route,
            rtt: RttStats::new(),
            breaker: Breaker::new(),
            inflight: AtomicU32::new(0),
            monitor_active: AtomicBool::new(false),
            counters,
        }))
    }

    /// Its breaker is closed ([`Breaker::healthy`]).
    pub fn healthy(&self) -> bool {
        self.breaker.healthy()
    }

    pub fn encrypted(&self) -> bool {
        self.cfg.protocol.is_encrypted()
    }

    fn score(&self) -> u64 {
        let rtt = match self.rtt.ewma_us.load(Relaxed) {
            0 => u64::try_from((HEDGE_MAX / 2).as_micros()).unwrap_or(125_000),
            v => v,
        };
        rtt.saturating_mul(u64::from(self.inflight.load(Relaxed)) + 1)
    }

    fn hedge_after(&self) -> Duration {
        self.rtt
            .p90()
            .unwrap_or(HEDGE_MAX / 2)
            .clamp(HEDGE_MIN, HEDGE_MAX)
    }
}

/// `udp`/`tcp` upstreams only to private or loopback IPs (edge.md §6).
pub fn plain_allowed(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || picket_wire::reverse::is_private(ip)
}

/// One group.
pub struct Group {
    pub id: Arc<str>,
    pub upstreams: Vec<Arc<Upstream>>,
    pub strategy: GroupStrategy,
    pub optimistic: bool,
    /// All encrypted (DoT/DoH): queries set DO=1 (edge.md §6).
    pub encrypted: bool,
    /// Changes whenever the group's upstreams, or any of their settings, or `max_rrset`,
    /// change: part of the cache and coalescing keys.
    pub generation: u64,
    /// `limits.max_rrset_records` for its answers (0: no per-RRset limit).
    pub max_rrset: u32,
}

/// What a resolution asks for.
#[derive(Clone)]
pub struct ResolveRequest {
    /// The group as the query's snapshot holds it (#153 §3.6): a configuration that replaces it
    /// meanwhile changes nothing of this resolution.
    pub group: Arc<Group>,
    pub qname: WireName,
    pub qtype: u16,
    pub qclass: u16,
    /// The upstream DO (edge.md §6).
    pub do_up: bool,
    pub cd: bool,
    /// Don't use this upstream (a DO client retrying after its stale answer).
    pub exclude: Option<Arc<str>>,
    /// An answer carrying EDE 3 fails its upstream (for a client that set DO).
    pub reject_stale: bool,
    pub asker: Asker,
}

/// A checked and scrubbed upstream answer.
pub struct Resolved {
    pub answer: ScrubbedAnswer,
    pub upstream: Arc<str>,
    pub rtt: Duration,
}

/// Why no upstream answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub cause: Cause,
}

#[derive(Clone, Copy)]
enum AttemptKind {
    Primary,
    Retry,
    Hedge,
}

impl AttemptKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Retry => "retry",
            Self::Hedge => "hedge",
        }
    }
}

enum Attempt {
    Ok(Box<Resolved>),
    Fail(Arc<Upstream>, Cause),
    /// Failed the query without judging the upstream: its breaker is untouched, and a probe slot
    /// the attempt held is given back.
    Unjudged(Arc<Upstream>, Cause),
}

/// Group → its upstreams' settings (sorted by id), its route's proxy, its `max_rrset` and its
/// generation.
type GroupGens = HashMap<String, (Vec<(String, UpstreamCfg)>, Option<Proxy>, u32, u64)>;

/// An upstream actor's identity: the upstream, and for a routed member its group (#66).
type MemberKey = (String, Option<String>);

/// A member's key in the heartbeat's `upstream` map: its upstream's id, or
/// `<upstream>@<group>` for a routed member (#66).
fn metric_key(id: &str, group: Option<&str>) -> String {
    match group {
        None => id.to_owned(),
        Some(g) => format!("{id}@{g}"),
    }
}

/// The pool.
pub struct UpstreamPool {
    upstreams: ArcSwap<HashMap<MemberKey, Arc<Upstream>>>,
    /// The proxies groups route through.
    pub routes: route::Routes,
    /// Sender-specific kernel route checker (direct destination IP or proxy next-hop IP).
    pub route_selector: Arc<picket_proxy::RouteSelector>,
    groups: ArcSwap<HashMap<String, Arc<Group>>>,
    metrics: Arc<Metrics>,
    conditions: Arc<Conditions>,
    /// Group → when it became all-unhealthy.
    down_since: Mutex<HashMap<String, Instant>>,
    /// Group → its upstreams' settings (sorted by id), its `max_rrset` and its generation.
    gens: Mutex<GroupGens>,
    next_gen: AtomicU64,
    /// Attempt timeout (tests shorten it).
    pub attempt_timeout: Duration,
    pub budget: Duration,
    /// How long a group stays all-unhealthy before `upstream_down` (30 s; tests shorten it).
    pub down_after: Duration,
}

impl UpstreamPool {
    pub fn new(metrics: Arc<Metrics>, conditions: Arc<Conditions>) -> Arc<Self> {
        Self::with_route_selector(metrics, conditions, picket_proxy::RouteSelector::system())
    }

    pub fn with_route_selector(
        metrics: Arc<Metrics>,
        conditions: Arc<Conditions>,
        route_selector: Arc<picket_proxy::RouteSelector>,
    ) -> Arc<Self> {
        Arc::new(Self {
            upstreams: ArcSwap::from_pointee(HashMap::new()),
            groups: ArcSwap::from_pointee(HashMap::new()),
            routes: route::Routes::new(Arc::clone(&conditions)),
            route_selector,
            metrics,
            conditions,
            down_since: Mutex::new(HashMap::new()),
            gens: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
            attempt_timeout: ATTEMPT_TIMEOUT,
            budget: RESOLVE_BUDGET,
            down_after: DOWN_AFTER,
        })
    }

    /// Checks this edge's kernel route to `u`'s next hop (proxy address if routed, else upstream IP).
    pub fn route_status(&self, u: &Upstream) -> picket_proxy::RouteStatus {
        match &u.route {
            Some(r) => self.route_selector.check_proxy(r.address().ip(), true),
            None => self.route_selector.check(u.cfg.ip),
        }
    }

    /// Confirmed-unreachable route skip explanations by heartbeat metric key (`<upstream>` or `<upstream>@<group>`).
    pub fn route_skip_reasons(&self) -> HashMap<String, String> {
        self.upstreams
            .load()
            .iter()
            .filter_map(|((id, group), u)| {
                self.route_status(u)
                    .skip_reason()
                    .map(|r| (metric_key(id, group.as_deref()), r.description().to_string()))
            })
            .collect()
    }

    /// The answer limits for a group's upstream answers: its per-RRset limit.
    fn answer_limits(max: u32) -> AnswerLimits {
        AnswerLimits {
            // Past u16 is past the section bound anyway.
            max_rrset: (max != 0).then(|| u16::try_from(max).unwrap_or(u16::MAX)),
        }
    }

    /// Applies a config: unchanged upstreams keep their actor. Returns warnings for items it
    /// refused (a plain upstream to a public IP, a group mixing plain and encrypted upstreams or
    /// naming an unknown one).
    pub fn configure(&self, cfg: &EdgeConfig) -> Vec<String> {
        let mut warnings = vec![];
        let max_rrset = cfg.limits.max_rrset_records;
        self.routes.configure(&cfg.proxies);
        let old = self.upstreams.load_full();
        let mut next: HashMap<MemberKey, Arc<Upstream>> = HashMap::new();
        for (id, u) in cfg.upstreams.iter().take(MAX_UPSTREAMS) {
            if !u.protocol.is_encrypted() && !plain_allowed(u.ip) {
                warnings.push(format!(
                    "upstream {id}: {:?} only to private or loopback IPs",
                    u.protocol
                ));
                continue;
            }
            if u.port == 0 {
                warnings.push(format!("upstream {id}: port 0"));
                continue;
            }
            let key = (id.clone(), None);
            if let Some(o) = old.get(&key).filter(|o| o.cfg == *u) {
                next.insert(key, Arc::clone(o));
                continue;
            }
            match Upstream::new(id, u, &self.metrics, None) {
                Ok(up) => {
                    next.insert(key, up);
                }
                Err(e) => warnings.push(format!("upstream {id}: {}", crate::diag::cap_chain(&e))),
            }
        }
        let mut groups = HashMap::new();
        let mut gens = self.gens.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next_gens = HashMap::new();
        let mut routed = 0usize;
        for (gid, g) in &cfg.upstream_groups {
            let route = match &g.proxy {
                None => None,
                Some(p) => match self.routes.get(p) {
                    Some(r) => Some(r),
                    None => {
                        warnings.push(format!("group {gid}: proxy {p} isn't in the config: refused"));
                        continue;
                    }
                },
            };
            let Some(ups) = self.group_members(
                gid,
                g,
                route.as_ref(),
                &old,
                &mut next,
                &mut routed,
                &mut warnings,
            ) else {
                continue;
            };
            let enc = ups.iter().filter(|u| u.encrypted()).count();
            let mut members: Vec<(String, UpstreamCfg)> =
                ups.iter().map(|u| (u.id.to_string(), u.cfg.clone())).collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            // The route is part of the generation: answers through one proxy are never served for
            // the group through another, or direct (the cache and coalescing keys, #66).
            let proxy = g.proxy.as_ref().and_then(|p| cfg.proxies.get(p)).cloned();
            let generation = match gens.remove(gid) {
                Some((m, p, r, generation)) if m == members && p == proxy && r == max_rrset => generation,
                _ => self.next_gen.fetch_add(1, Relaxed),
            };
            groups.insert(
                gid.clone(),
                Arc::new(Group {
                    id: gid.as_str().into(),
                    encrypted: !ups.is_empty() && enc == ups.len(),
                    upstreams: ups,
                    strategy: g.strategy,
                    optimistic: g.optimistic,
                    generation,
                    max_rrset,
                }),
            );
            next_gens.insert(gid.clone(), (members, proxy, max_rrset, generation));
        }
        *gens = next_gens;
        drop(gens);
        self.upstreams.store(Arc::new(next));
        // Retired members keep their running totals, so one the config restores carries on from
        // them, until they would leave the next config's members no room in the map (#298).
        let live = self.metric_keys();
        self.metrics.upstream.retain_past(
            crate::metrics::MAX_KEYS - MAX_UPSTREAMS - MAX_ROUTED_MEMBERS,
            |k| live.contains(k),
        );
        // A snapshot holding the groups this replaces resolves with them to its end.
        self.groups.store(Arc::new(groups));
        // Groups that are gone hold no condition.
        let gone: Vec<String> = {
            let mut d = self.down_since.lock().unwrap_or_else(PoisonError::into_inner);
            let groups = self.groups.load();
            let gone: Vec<String> = d.keys().filter(|g| !groups.contains_key(*g)).cloned().collect();
            d.retain(|g, _| groups.contains_key(g));
            gone
        };
        for g in gone {
            self.conditions.clear(condition_kind::UPSTREAM_DOWN, Some(&g));
        }
        warnings
    }

    /// Group `gid`'s members, each through `route` when it has one (made, or kept from `old`,
    /// and added to `next`). `None` when the group is refused: an unknown member is left out, but
    /// a plain member through a route, more routed members than [`MAX_ROUTED_MEMBERS`], or plain
    /// and encrypted members mixed refuse it, as core does on save.
    #[expect(clippy::too_many_arguments, reason = "the configure pass's own state")]
    fn group_members(
        &self,
        gid: &str,
        g: &GroupCfg,
        route: Option<&Arc<route::Route>>,
        old: &HashMap<MemberKey, Arc<Upstream>>,
        next: &mut HashMap<MemberKey, Arc<Upstream>>,
        routed: &mut usize,
        warnings: &mut Vec<String>,
    ) -> Option<Vec<Arc<Upstream>>> {
        let mut ups: Vec<Arc<Upstream>> = vec![];
        for uid in g.upstreams.iter().take(MAX_GROUP_SIZE) {
            if ups.iter().any(|x| *x.id == **uid) {
                continue;
            }
            let Some(direct) = next.get(&(uid.clone(), None)).cloned() else {
                warnings.push(format!("group {gid}: upstream {uid} isn't usable"));
                continue;
            };
            let Some(route) = route else {
                ups.push(direct);
                continue;
            };
            if !direct.encrypted() {
                warnings.push(format!(
                    "group {gid} routes plain upstream {uid} through proxy {}: refused",
                    route.id()
                ));
                return None;
            }
            *routed += 1;
            if *routed > MAX_ROUTED_MEMBERS {
                warnings.push(format!(
                    "group {gid}: more than {MAX_ROUTED_MEMBERS} members of routed groups: refused"
                ));
                return None;
            }
            let key = (uid.clone(), Some(gid.to_owned()));
            let kept = old
                .get(&key)
                .filter(|o| o.cfg == direct.cfg && o.route.as_ref().is_some_and(|r| Arc::ptr_eq(r, route)));
            let made = match kept {
                Some(o) => Ok(Arc::clone(o)),
                None => Upstream::new(uid, &direct.cfg, &self.metrics, Some((gid, route))),
            };
            match made {
                Ok(up) => {
                    next.insert(key, Arc::clone(&up));
                    ups.push(up);
                }
                Err(e) => warnings.push(format!(
                    "group {gid}: upstream {uid}: {}",
                    crate::diag::cap_chain(&e)
                )),
            }
        }
        let enc = ups.iter().filter(|u| u.encrypted()).count();
        if enc != 0 && enc != ups.len() {
            // core refuses such a group on save (core.md §2); so does the edge.
            warnings.push(format!(
                "group {gid} mixes plain and encrypted upstreams: refused"
            ));
            return None;
        }
        Some(ups)
    }

    /// The `upstream` keys of the members the config runs now: the heartbeat reports only these,
    /// so retired ids never crowd them out at core (#298).
    pub fn metric_keys(&self) -> HashSet<String> {
        self.upstreams
            .load()
            .keys()
            .map(|(id, group)| metric_key(id, group.as_deref()))
            .collect()
    }

    pub fn group(&self, id: &str) -> Option<Arc<Group>> {
        self.groups.load().get(id).cloned()
    }

    /// Every group now (a snapshot's, #153 §3.6).
    pub fn groups(&self) -> Arc<HashMap<String, Arc<Group>>> {
        self.groups.load_full()
    }

    pub fn group_ids(&self) -> Vec<String> {
        self.groups.load().keys().cloned().collect()
    }

    /// True when every upstream of the group is unhealthy or confirmed unroutable (or it has none).
    #[cfg(feature = "testkit")]
    pub fn group_down(&self, id: &str) -> bool {
        match self.group(id) {
            Some(g) => self.all_down(&g),
            None => true,
        }
    }

    /// Every upstream of `g` is unhealthy or confirmed unroutable.
    pub(super) fn all_down(&self, g: &Group) -> bool {
        g.upstreams
            .iter()
            .all(|u| !u.healthy() || self.route_status(u).is_confirmed_unreachable())
    }

    /// One health pass for `upstream_down`: call about every second and on route invalidation.
    pub fn check_health(&self) {
        let groups = self.groups.load_full();
        let now = Instant::now();
        let mut set = vec![];
        let mut clear = vec![];
        {
            let mut d = self.down_since.lock().unwrap_or_else(PoisonError::into_inner);
            for (id, g) in groups.iter() {
                if self.all_down(g) {
                    let since = *d.entry(id.clone()).or_insert(now);
                    if now.duration_since(since) >= self.down_after {
                        set.push(id.clone());
                    }
                } else if d.remove(id).is_some() {
                    clear.push(id.clone());
                }
            }
        }
        for id in set {
            self.conditions
                .set(condition_kind::UPSTREAM_DOWN, Some(&id), None);
        }
        for id in clear {
            self.conditions.clear(condition_kind::UPSTREAM_DOWN, Some(&id));
        }
    }

    /// Picks an upstream the query hasn't tried and admits it. Confirmed-unreachable upstreams
    /// are skipped without dialing or touching their breakers; unknown routes are preserved.
    /// While the whole group is down its breakers' open times are cut to
    /// [`BREAKER_OPEN_GROUP_DOWN`], and a query that needn't fail fast is admitted all the same: names
    /// whose own servers are silent open a breaker too, and nothing better is left to ask.
    fn pick(&self, req: &ResolveRequest, tried: &HashSet<Arc<str>>, now: Instant) -> Option<ProbeGuard> {
        let (g, exclude) = (&*req.group, req.exclude.as_ref());
        let choose = |open: bool, longest: Duration| {
            let candidates: smallvec::SmallVec<[&Arc<Upstream>; 8]> = g
                .upstreams
                .iter()
                .filter(|u| {
                    !tried.contains(&u.id)
                        && exclude != Some(&u.id)
                        && !self.route_status(u).is_confirmed_unreachable()
                        && (open || u.breaker.selectable(now, longest))
                })
                .collect();
            Self::choose(g.strategy, candidates, |u| {
                u.breaker.admit(now, longest).or(open.then_some(false))
            })
        };
        choose(false, BREAKER_OPEN_MAX).or_else(|| {
            if !self.all_down(g) {
                return None;
            }
            // First one that is due for a probe: it may work again.
            let due = choose(false, BREAKER_OPEN_GROUP_DOWN);
            if req.asker.fail_fast {
                return due;
            }
            due.or_else(|| choose(true, BREAKER_OPEN_GROUP_DOWN))
        })
    }

    /// Chooses among `candidates` by `strategy` until `admit` takes one, dropping each it refuses.
    fn choose(
        strategy: GroupStrategy,
        mut candidates: smallvec::SmallVec<[&Arc<Upstream>; 8]>,
        mut admit: impl FnMut(&Upstream) -> Option<bool>,
    ) -> Option<ProbeGuard> {
        loop {
            let i = match strategy {
                GroupStrategy::Failover => 0,
                GroupStrategy::Fastest => match candidates.len() {
                    0 | 1 => 0,
                    n => {
                        let a = rand::random_range(0..n);
                        let mut b = rand::random_range(0..n - 1);
                        if b >= a {
                            b += 1;
                        }
                        if candidates[a].score() <= candidates[b].score() {
                            a
                        } else {
                            b
                        }
                    }
                },
            };
            let chosen = *candidates.get(i)?;
            if let Some(probe) = admit(chosen) {
                return Some(ProbeGuard {
                    u: Arc::clone(chosen),
                    active: probe,
                });
            }
            candidates.remove(i);
        }
    }
}

struct MonitorGuard(Arc<Upstream>);

impl Drop for MonitorGuard {
    fn drop(&mut self) {
        self.0.monitor_active.store(false, Release);
    }
}

type AttemptFut = Pin<Box<dyn Future<Output = Attempt> + Send + 'static>>;

/// An in-flight upstream attempt paired with its query-local trace span. When a hedge wins, the
/// query's span ends immediately while the owned `'static` attempt future can be detached to
/// observe whether the losing primary was merely slow or silently blackholed.
struct InFlight<'a> {
    u: Arc<Upstream>,
    span: Option<super::trace::Span<'a>>,
    fut: Option<AttemptFut>,
}

impl Future for InFlight<'_> {
    type Output = Attempt;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(fut) = self.fut.as_mut() else {
            return Poll::Pending;
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(r) => {
                self.fut = None;
                if let Some(span) = self.span.take() {
                    span.end(match &r {
                        Attempt::Ok(_) => "answer",
                        Attempt::Fail(_, cause) | Attempt::Unjudged(_, cause) => cause.as_str(),
                    });
                }
                Poll::Ready(r)
            }
        }
    }
}

impl UpstreamPool {
    fn start_attempt<'a>(
        &self,
        guard: ProbeGuard,
        req: &ResolveRequest,
        kind: AttemptKind,
        limits: &AnswerLimits,
        trace: Trace<'a>,
    ) -> InFlight<'a> {
        let u = Arc::clone(&guard.u);
        let span = trace.begin("upstream_attempt", Some(&u.id));
        span.attr(|s| s.role = Some(kind.as_str().into()));
        let qname = req.qname.clone();
        let qtype = req.qtype;
        let qclass = req.qclass;
        let do_up = req.do_up;
        let cd = req.cd;
        let reject_stale = req.reject_stale;
        let limits = *limits;
        let attempt_timeout = self.attempt_timeout;
        let hedge = matches!(kind, AttemptKind::Hedge);
        let asker = if hedge {
            req.asker.hedge()
        } else {
            req.asker.clone()
        };
        let fut: AttemptFut = Box::pin(Self::run_attempt(
            guard,
            qname,
            qtype,
            qclass,
            do_up,
            cd,
            reject_stale,
            asker,
            hedge,
            limits,
            attempt_timeout,
        ));
        InFlight {
            u,
            span: Some(span),
            fut: Some(fut),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "owned query inputs for detachable attempt"
    )]
    async fn run_attempt(
        mut guard: ProbeGuard,
        qname: WireName,
        qtype: u16,
        qclass: u16,
        do_up: bool,
        cd: bool,
        reject_stale: bool,
        asker: Asker,
        hedge: bool,
        limits: AnswerLimits,
        attempt_timeout: Duration,
    ) -> Attempt {
        let u = Arc::clone(&guard.u);
        let r = Self::attempt_inner(
            u,
            &qname,
            qtype,
            qclass,
            do_up,
            cd,
            reject_stale,
            asker,
            hedge,
            &limits,
            attempt_timeout,
        )
        .await;
        // An attempt that judged the upstream reset the breaker's probe (success or failure); an
        // unjudged one leaves the guard to give the slot back.
        guard.active = guard.active && matches!(r, Attempt::Unjudged(..));
        r
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "owned query inputs for detachable attempt"
    )]
    async fn attempt_inner(
        u: Arc<Upstream>,
        qname: &WireName,
        qtype: u16,
        qclass: u16,
        do_up: bool,
        cd: bool,
        reject_stale: bool,
        asker: Asker,
        hedge: bool,
        limits: &AnswerLimits,
        attempt_timeout: Duration,
    ) -> Attempt {
        u.counters.queries.fetch_add(1, Relaxed);
        if hedge {
            u.counters.hedges.fetch_add(1, Relaxed);
        }
        u.inflight.fetch_add(1, Relaxed);
        struct Dec(Arc<Upstream>);
        impl Drop for Dec {
            fn drop(&mut self) {
                self.0.inflight.fetch_sub(1, Relaxed);
            }
        }
        let _dec = Dec(Arc::clone(&u));
        let pad = u.transport.encrypted();
        let mut buf = [0u8; 512];
        let params = picket_wire::upstream::QueryParams {
            id: 0,
            cd,
            do_bit: do_up,
            pad,
        };
        let n = match picket_wire::upstream::write_query(&mut buf, qname.as_name(), qtype, qclass, &params) {
            Ok(n) => n,
            Err(_) => return Attempt::Unjudged(u, Cause::Invalid),
        };
        let start = Instant::now();
        let raw = u
            .transport
            .query_leg(&buf[..n], attempt_timeout, u.rtt.p99(), asker)
            .await;
        let rtt = start.elapsed();
        let (raw, stream_leg) = match raw {
            Ok(r) => r,
            Err(e) => {
                let now = Instant::now();
                let judged = match e {
                    TxError::Timeout => u.breaker.timed_out(start, now),
                    // The query that began the failed connect counted it, unless it had given up.
                    TxError::BackingOff => false,
                    TxError::Connect(_) | TxError::Transport(_) | TxError::TooLarge | TxError::Mismatch => {
                        u.breaker.failure(now);
                        true
                    }
                };
                u.counters.errors.fetch_add(1, Relaxed);
                let cause = match e {
                    TxError::Timeout => Cause::Timeout,
                    TxError::Mismatch | TxError::TooLarge => {
                        u.counters
                            .invalid
                            .get(if e == TxError::Mismatch {
                                Invalid::QuestionMismatch.reason()
                            } else {
                                Invalid::TooLarge.reason()
                            })
                            .fetch_add(1, Relaxed);
                        Cause::Invalid
                    }
                    TxError::Connect(_) | TxError::Transport(_) | TxError::BackingOff => Cause::Connect,
                };
                return if judged {
                    Attempt::Fail(u, cause)
                } else {
                    Attempt::Unjudged(u, cause)
                };
            }
        };
        if stream_leg && picket_wire::answer::is_truncated_response(&raw, 0) {
            // Owner decision S6: TC over a stream fails the attempt, a UDP upstream's TCP retry
            // included; the query moves to another upstream. A domain's records that don't fit a
            // message say nothing about the upstream, so its health stays as it was.
            u.counters.invalid.get("tc_stream").fetch_add(1, Relaxed);
            return Attempt::Unjudged(u, Cause::Invalid);
        }
        let sent = SentQuery {
            id: 0,
            qname: qname.as_name(),
            qtype,
            qclass,
        };
        match picket_wire::check_answer(&raw, &sent, limits) {
            Ok(a) => {
                for (reason, n) in a.removed.labelled() {
                    if n > 0 {
                        u.counters.scrubbed.get(reason).fetch_add(u64::from(n), Relaxed);
                    }
                }
                u.rtt.record(rtt);
                u.counters
                    .rtt_ms
                    .record_ms_from_us(picket_api::duration::as_micros_u64(rtt));
                u.breaker.success();
                if reject_stale && a.facts.stale {
                    return Attempt::Fail(u, Cause::Stale);
                }
                Attempt::Ok(Box::new(Resolved {
                    answer: a,
                    upstream: Arc::clone(&u.id),
                    rtt,
                }))
            }
            Err(inv) => {
                u.counters.invalid.get(inv.reason()).fetch_add(1, Relaxed);
                if inv.leaves_upstream_unjudged() {
                    // Refused for its size (issue #16) or for one domain's data (not in its
                    // type's format, a type the edge can't decode, its alias chain), not shown
                    // broken: no health signal.
                    return Attempt::Unjudged(u, Cause::Invalid);
                }
                u.breaker.failure(Instant::now());
                Attempt::Fail(u, Cause::Invalid)
            }
        }
    }

    /// Resolves through the group: selection, hedging, retries on another upstream (edge.md §6,
    /// §7). Never waits past [`Self::budget`].
    pub async fn resolve(&self, req: &ResolveRequest) -> Result<Resolved, Failure> {
        self.resolve_traced(req, Trace::default()).await
    }

    pub(super) async fn resolve_traced(
        &self,
        req: &ResolveRequest,
        trace: Trace<'_>,
    ) -> Result<Resolved, Failure> {
        let g = &req.group;
        let limits = Self::answer_limits(g.max_rrset);
        let deadline = tokio::time::Instant::now() + self.budget;
        let mut tried: HashSet<Arc<str>> = HashSet::new();
        let mut last: Option<Cause> = None;
        let mut inflight = FuturesUnordered::new();
        let mut hedged = false;
        let first = self.pick(req, &tried, Instant::now());
        let Some(first) = first else {
            return Err(Failure { cause: Cause::Down });
        };
        tried.insert(Arc::clone(&first.u.id));
        let hedge_at = tokio::time::Instant::now() + first.u.hedge_after();
        inflight.push(self.start_attempt(first, req, AttemptKind::Primary, &limits, trace));
        loop {
            let can_hedge = !hedged && inflight.len() == 1;
            tokio::select! {
                r = inflight.next() => {
                    match r {
                        Some(Attempt::Ok(res)) => {
                            // Detach at most one losing attempt per upstream so silently dropped
                            // upstreams still hit ATTEMPT_TIMEOUT and open their circuit breaker,
                            // while transiently slow upstreams finish and record their real RTT.
                            for mut rem in inflight {
                                drop(rem.span.take());
                                let Some(fut) = rem.fut.take() else { continue };
                                let u = rem.u;
                                if u.monitor_active
                                    .compare_exchange(false, true, AcqRel, Acquire)
                                    .is_ok()
                                {
                                    tokio::spawn(async move {
                                        let _guard = MonitorGuard(u);
                                        let _ = fut.await;
                                    });
                                }
                            }
                            return Ok(*res);
                        }
                        Some(Attempt::Fail(_u, cause) | Attempt::Unjudged(_u, cause)) => {
                            last = Some(cause);
                            if inflight.is_empty() {
                                match self.pick(req, &tried, Instant::now()) {
                                    Some(next) => {
                                        tried.insert(Arc::clone(&next.u.id));
                                        inflight.push(self.start_attempt(
                                            next,
                                            req,
                                            AttemptKind::Retry,
                                            &limits,
                                            trace,
                                        ));
                                    }
                                    None => return Err(Failure { cause: last.unwrap_or(Cause::Down) }),
                                }
                            }
                        }
                        None => return Err(Failure { cause: last.unwrap_or(Cause::Down) }),
                    }
                }
                _ = tokio::time::sleep_until(hedge_at), if can_hedge => {
                    hedged = true;
                    if let Some(next) = self.pick(req, &tried, Instant::now()) {
                        tried.insert(Arc::clone(&next.u.id));
                        inflight.push(self.start_attempt(next, req, AttemptKind::Hedge, &limits, trace));
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    drop(inflight);
                    trace.budget_expired();
                    return Err(Failure { cause: last.unwrap_or(Cause::Timeout) });
                }
            }
        }
    }

    /// The upstream ids and their health, for `status`.
    pub fn status(&self) -> serde_json::Value {
        let ups = self.upstreams.load();
        let mut v: Vec<serde_json::Value> = ups
            .iter()
            .map(|((_, group), u)| {
                serde_json::json!({
                    "id": &*u.id,
                    "group": group,
                    "proxy": u.route.as_ref().map(|r| r.id()),
                    "protocol": u.cfg.protocol,
                    "ip": u.cfg.ip,
                    "port": u.cfg.port,
                    "healthy": u.healthy(),
                    "route_skipped": self.route_status(u).skip_reason().map(|r| r.code()),
                    "inflight": u.inflight.load(Relaxed),
                    "rtt_ewma_us": u.rtt.ewma_us.load(Relaxed),
                })
            })
            .collect();
        v.sort_by(|a, b| {
            (a["id"].as_str(), a["group"].as_str()).cmp(&(b["id"].as_str(), b["group"].as_str()))
        });
        serde_json::Value::Array(v)
    }
}

/// The upstream DO for a query (edge.md §6): 1 to an encrypted group; the client's DO for a plain
/// group and for a forward zone's queries.
pub fn upstream_do(group_encrypted: bool, via_zone: bool, client_do: bool) -> bool {
    if via_zone || !group_encrypted {
        client_do
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::limits::DeviceLimiter;
    use crate::dns::profiles::DeviceKey;

    #[test]
    fn breaker_opens_after_failures_and_probes_once() {
        let b = Breaker::new();
        let t0 = Instant::now();
        assert!(b.healthy() && b.selectable(t0, BREAKER_OPEN_MAX));
        for _ in 0..BREAKER_FAILURES {
            b.failure(t0);
        }
        assert!(!b.selectable(t0, BREAKER_OPEN_MAX));
        let later = t0 + BREAKER_OPEN_MIN + Duration::from_millis(1);
        assert!(b.selectable(later, BREAKER_OPEN_MAX), "half-open");
        assert!(!b.healthy(), "unhealthy until a probe succeeds");
        assert_eq!(b.admit(later, BREAKER_OPEN_MAX), Some(true));
        assert_eq!(b.admit(later, BREAKER_OPEN_MAX), None, "one probe at a time");
        b.release_probe();
        assert_eq!(
            b.admit(later, BREAKER_OPEN_MAX),
            Some(true),
            "a cancelled probe gives its slot back"
        );
        b.failure(later);
        assert!(
            !b.selectable(later + BREAKER_OPEN_MIN, BREAKER_OPEN_MAX),
            "the open time doubled"
        );
        b.success();
        assert!(b.healthy() && b.selectable(later, BREAKER_OPEN_MAX));
    }

    #[test]
    fn a_timeout_counts_only_when_it_says_something_new() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // Attempts that overlap count once, however many there are.
        let b = Breaker::new();
        assert!(b.timed_out(at(0), at(2)));
        for _ in 0..BREAKER_FAILURES * 2 {
            assert!(!b.timed_out(at(1), at(3)));
        }
        assert!(b.healthy());
        // One after another they open it, and a probe that times out keeps it open.
        assert!(b.timed_out(at(3), at(5)));
        assert!(b.timed_out(at(6), at(8)));
        assert!(!b.healthy(), "a silent upstream");
        assert_eq!(b.admit(at(20), BREAKER_OPEN_MAX), Some(true));
        assert!(b.timed_out(at(20), at(22)));
        assert!(!b.selectable(at(22) + BREAKER_OPEN_MIN, BREAKER_OPEN_MAX));

        // The upstream answered something since the attempt began: the slow name is no failure.
        let b = Breaker::new();
        b.success();
        let answered = b.lock().last_success.unwrap();
        for _ in 0..BREAKER_FAILURES * 2 {
            assert!(!b.timed_out(t0, answered + ATTEMPT_TIMEOUT));
        }
        assert_eq!(b.lock().failures, 0);
        // It answered only before: that counts.
        assert!(b.timed_out(answered, answered + ATTEMPT_TIMEOUT));
    }

    /// Names whose own servers don't answer, asked for at once on an otherwise idle edge, leave
    /// the upstream to every other name.
    #[tokio::test]
    async fn a_burst_of_dead_names_leaves_the_upstream_in_use() {
        let (mut pool, u) = pool_for(fake_svcb_upstream().await, 256);
        Arc::get_mut(&mut pool).unwrap().attempt_timeout = Duration::from_millis(500);
        let ask = |name: &str| ResolveRequest {
            qname: WireName::from_text(name).unwrap(),
            ..request(&pool)
        };
        let dead: Vec<ResolveRequest> = (0..8).map(|i| ask(&format!("dead.r{i}.example"))).collect();
        let results = futures_util::future::join_all(dead.iter().map(|r| pool.resolve(r))).await;
        for r in results {
            assert_eq!(r.err().map(|f| f.cause), Some(Cause::Timeout));
        }
        assert!(u.healthy(), "the breaker stays closed");
        assert!(pool.resolve(&ask("ok.example")).await.is_ok());
    }

    /// The group `g` of `upstreams`, none of which is there.
    fn pool_of(upstreams: &[&str]) -> Arc<UpstreamPool> {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let pool = UpstreamPool::new(Metrics::new(), Conditions::new(logs));
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "listeners": [],
            "upstreams": {
                "u": {"protocol": "udp", "ip": "127.0.0.1", "port": 5399},
                "v": {"protocol": "udp", "ip": "127.0.0.1", "port": 5398},
            },
            "upstream_groups": {"g": {"upstreams": upstreams, "strategy": "failover"}},
        }))
        .unwrap();
        assert!(pool.configure(&cfg).is_empty());
        pool
    }

    /// With every upstream's breaker open, however long, one is probed again within seconds; a
    /// group with a working member leaves the open one alone for its whole time.
    #[test]
    fn a_group_that_is_down_is_probed_soon() {
        let pool = pool_of(&["u", "v"]);
        let group = pool.group("g").unwrap();
        let [u, v] = group.upstreams.as_slice() else {
            panic!("expected two group members");
        };
        let open_since = |t: Instant| {
            for x in [u, v] {
                x.breaker.success();
                x.breaker.lock().open_for = BREAKER_OPEN_MAX;
                for _ in 0..BREAKER_FAILURES {
                    x.breaker.failure(t);
                }
            }
        };
        let fast = ResolveRequest {
            asker: Asker {
                fail_fast: true,
                ..Asker::default()
            },
            ..request(&pool)
        };
        let pick = || pool.pick(&fast, &HashSet::new(), Instant::now());
        // Opened in the future, so that a slow test can't reach the end of the pause.
        open_since(Instant::now() + BREAKER_OPEN_MAX);
        assert!(pick().is_none(), "refused at first");
        let asks = pool.pick(&request(&pool), &HashSet::new(), Instant::now());
        assert!(
            asks.is_some_and(|p| !p.active && p.u.id == u.id),
            "nothing better to ask"
        );
        assert!(!u.healthy() && !v.healthy());
        open_since(Instant::now().checked_sub(BREAKER_OPEN_GROUP_DOWN).unwrap());
        let probe = pick().expect("a probe");
        assert!(probe.active && probe.u.id == u.id);
        drop(probe);
        u.breaker.failure(Instant::now() + BREAKER_OPEN_MAX);
        let next = pool.pick(&request(&pool), &HashSet::new(), Instant::now());
        assert!(
            next.is_some_and(|p| p.active && p.u.id == v.id),
            "the one that is due"
        );
        v.breaker.success();
        assert!(pick().is_some_and(|p| p.u.id == v.id), "u stays open");
    }

    /// One device asks for a dead name every `every` ms, and another for an ordinary one every 8 s. Returns how
    /// many of the ordinary ones were asked and answered in ten minutes, when each upstream answers those.
    fn quiet_home(upstreams: &[&str], every: u64) -> (u32, u32) {
        let pool = pool_of(upstreams);
        let limiter = DeviceLimiter::new();
        let ask = |device: u8, now: Instant| {
            let key = DeviceKey::Mac([2, 0, 0, 0, 0, device]);
            let slot = limiter.admit(key.clone(), 100, 64, now).ok()?;
            let req = ResolveRequest {
                asker: Asker {
                    fail_fast: limiter.inflight(&key).load(Relaxed) > 64 / 4,
                    ..Asker::default()
                },
                ..request(&pool)
            };
            Some((req, Arc::new(slot)))
        };
        let t0 = Instant::now();
        let (mut asked, mut answered) = (0, 0);
        let mut waiting: VecDeque<(Instant, ProbeGuard, Arc<_>)> = VecDeque::new();
        for ms in (0..600_000).step_by(50) {
            let now = t0 + Duration::from_millis(ms);
            while waiting
                .front()
                .is_some_and(|(since, ..)| now >= *since + ATTEMPT_TIMEOUT)
            {
                let (since, mut dead, _slot) = waiting.pop_front().unwrap();
                dead.active &= !dead.u.breaker.timed_out(since, now);
            }
            if ms % every == 0
                && let Some((req, slot)) = ask(1, now)
            {
                // The first attempt and its hedge.
                let mut tried = HashSet::new();
                while let Some(dead) = pool.pick(&req, &tried, now) {
                    tried.insert(Arc::clone(&dead.u.id));
                    waiting.push_back((now, dead, Arc::clone(&slot)));
                }
            }
            if ms % 8_000 == 1_000 {
                asked += 1;
                let (req, _slot) = ask(2, now).unwrap();
                if let Some(mut ok) = pool.pick(&req, &HashSet::new(), now) {
                    ok.u.breaker.success();
                    ok.u.breaker.lock().last_success = Some(now);
                    ok.active = false;
                    answered += 1;
                }
            }
        }
        (asked, answered)
    }

    /// One device asks again and again for names whose own servers are silent, and little else is asked:
    /// the upstreams still answer every other name, however fast that device asks.
    #[test]
    fn dead_names_in_a_quiet_home_leave_the_other_names_their_answers() {
        for upstreams in [&["u"][..], &["u", "v"]] {
            for every in [2_500, 50] {
                let found = quiet_home(upstreams, every);
                assert_eq!(found, (75, 75), "{upstreams:?}, one dead name in {every} ms");
            }
        }
    }

    #[test]
    fn do_rules() {
        assert!(upstream_do(true, false, false), "encrypted groups always DO=1");
        assert!(
            !upstream_do(false, false, false),
            "plain groups keep the client's DO"
        );
        assert!(upstream_do(false, false, true));
        assert!(
            !upstream_do(true, true, false),
            "forward zones keep the client's DO"
        );
    }

    #[test]
    fn plain_upstreams_only_to_private_or_loopback() {
        assert!(plain_allowed("127.0.0.1".parse().unwrap()));
        assert!(plain_allowed("192.168.1.1".parse().unwrap()));
        assert!(plain_allowed("fd00::1".parse().unwrap()));
        assert!(!plain_allowed("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn rtt_percentiles() {
        let s = RttStats::new();
        for i in 1..=100u64 {
            s.record(Duration::from_millis(i));
        }
        let p90 = s.p90().unwrap();
        assert!(
            p90 >= Duration::from_millis(85) && p90 <= Duration::from_millis(95),
            "{p90:?}"
        );
        assert!(s.p99().unwrap() >= p90);
    }

    /// A fake UDP upstream on loopback answering every query with `answers` A records at the
    /// question name and a header that claims `claimed` answers (more than are there to fake a
    /// header over the section bound).
    async fn fake_upstream(answers: u16, claimed: u16) -> u16 {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let q = &buf[..n];
                // The question ends at its name's root label plus type and class.
                let name_end = 12 + q[12..].iter().position(|b| *b == 0).unwrap() + 1;
                let mut a = Vec::new();
                a.extend_from_slice(&q[..2]);
                a.extend_from_slice(&[0x81, 0x80, 0, 1]);
                a.extend_from_slice(&claimed.to_be_bytes());
                a.extend_from_slice(&[0, 0, 0, 0]);
                a.extend_from_slice(&q[12..name_end + 4]);
                for i in 0..answers {
                    let [hi, lo] = i.to_be_bytes();
                    a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, hi, lo]);
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test mock server/client I/O where peer may disconnect"
                )]
                let _ = sock.send_to(&a, from).await;
            }
        });
        port
    }

    fn pool_for(port: u16, max_rrset_records: u32) -> (Arc<UpstreamPool>, Arc<Upstream>) {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let pool = UpstreamPool::new(Metrics::new(), Conditions::new(logs));
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "listeners": [],
            "upstreams": {"u": {"protocol": "udp", "ip": "127.0.0.1", "port": port}},
            "upstream_groups": {"g": {"upstreams": ["u"], "strategy": "failover"}},
            "limits": {"max_rrset_records": max_rrset_records},
        }))
        .unwrap();
        assert!(pool.configure(&cfg).is_empty());
        let u = Arc::clone(&pool.upstreams.load()[&("u".to_owned(), None)]);
        (pool, u)
    }

    /// A question for group `g` as `pool` holds it now.
    fn request(pool: &UpstreamPool) -> ResolveRequest {
        ResolveRequest {
            group: pool.group("g").unwrap(),
            qname: WireName::from_text("big.example").unwrap(),
            qtype: 1,
            qclass: 1,
            do_up: false,
            cd: false,
            exclude: None,
            reject_stale: false,
            asker: Asker::default(),
        }
    }

    /// Issue #2535: a query whose first packet is lost is sent again within its attempt, which counts as
    /// one query and no failure. A dead server gets three packets and one failure.
    #[tokio::test(start_paused = true)]
    async fn a_lost_udp_packet_is_sent_again() {
        for (lost, answered, ms) in [(1, true, 500), (2, true, 1_000), (usize::MAX, false, 2_000)] {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = s.local_addr().unwrap().port();
            let got = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let seen = Arc::clone(&got);
            tokio::spawn(async move {
                let mut b = [0u8; 512];
                loop {
                    let (n, from) = s.recv_from(&mut b).await.unwrap();
                    let packets = {
                        let mut g = seen.lock().unwrap();
                        g.push(b[..n].to_vec());
                        g.len()
                    };
                    if packets > lost {
                        // NODATA: the header and the question alone.
                        let mut a = b[..12 + transport::question_len(&b[..n])].to_vec();
                        a[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
                        s.send_to(&a, from).await.unwrap();
                    }
                }
            });
            let (pool, u) = pool_for(port, 0);
            let began = tokio::time::Instant::now();
            let r = pool.resolve(&request(&pool)).await;
            assert_eq!(r.is_ok(), answered, "{lost} lost: {:?}", r.err());
            let took = began.elapsed().as_millis();
            assert!((ms..ms + 50).contains(&took), "{lost} lost: {took} ms");
            let got = got.lock().unwrap();
            assert_eq!(got.len(), if answered { lost + 1 } else { 3 });
            assert!(got.iter().all(|p| *p == got[0]), "the same id and question");
            assert_eq!(u.counters.queries.load(Relaxed), 1);
            assert_eq!(u.breaker.lock().failures, u32::from(!answered));
        }
    }

    /// #153 §3.6: a resolution carries its snapshot's group. A replaced group resolves with its
    /// own upstreams, under its own answer limit, whatever the pool holds now; a new
    /// `max_rrset_records` is a new generation.
    #[tokio::test]
    async fn a_held_group_resolves_with_its_own_upstreams() {
        let (pool, _) = pool_for(fake_upstream(1, 1).await, 256);
        let held = request(&pool);
        let v = fake_upstream(3, 3).await;
        let cfg = |max: u32| -> EdgeConfig {
            serde_json::from_value(serde_json::json!({
                "edge": {"id": "e-01", "name": "test-edge"},
                "listeners": [],
                "upstreams": {"v": {"protocol": "udp", "ip": "127.0.0.1", "port": v}},
                "upstream_groups": {"g": {"upstreams": ["v"], "strategy": "failover"}},
                "limits": {"max_rrset_records": max},
            }))
            .unwrap()
        };
        assert!(pool.configure(&cfg(256)).is_empty());
        let now = request(&pool);
        assert_ne!(now.group.generation, held.group.generation);
        let by = |r: Result<Resolved, Failure>| r.ok().map(|x| x.upstream.to_string());
        assert_eq!(by(pool.resolve(&held).await).as_deref(), Some("u"));
        assert_eq!(by(pool.resolve(&now).await).as_deref(), Some("v"));
        assert!(pool.configure(&cfg(2)).is_empty());
        let tight = request(&pool);
        assert_ne!(tight.group.generation, now.group.generation, "a new answer limit");
        assert_eq!(
            pool.resolve(&tight).await.err().map(|f| f.cause),
            Some(Cause::Invalid),
            "three records over the limit of two"
        );
        assert_eq!(
            by(pool.resolve(&now).await).as_deref(),
            Some("v"),
            "the held group keeps its own limit"
        );
    }

    /// #261 item 8: a change that keeps a group's generation (its upstreams in another order
    /// here, as `strategy` or `optimistic` alone would) leaves a held group as it was: a held
    /// question goes to the upstream its group tried first. (The pool looked a held group up by
    /// its generation, so it found the new one, and the held question went to `v`.)
    #[tokio::test]
    async fn a_held_group_keeps_its_order_when_its_generation_stays() {
        let (u, v) = (fake_upstream(1, 1).await, fake_upstream(3, 3).await);
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let pool = UpstreamPool::new(Metrics::new(), Conditions::new(logs));
        let cfg = |order: [&str; 2]| -> EdgeConfig {
            serde_json::from_value(serde_json::json!({
                "edge": {"id": "e-01", "name": "test-edge"},
                "listeners": [],
                "upstreams": {
                    "u": {"protocol": "udp", "ip": "127.0.0.1", "port": u},
                    "v": {"protocol": "udp", "ip": "127.0.0.1", "port": v},
                },
                "upstream_groups": {"g": {"upstreams": order, "strategy": "failover"}},
            }))
            .unwrap()
        };
        assert!(pool.configure(&cfg(["u", "v"])).is_empty());
        let held = request(&pool);
        assert!(pool.configure(&cfg(["v", "u"])).is_empty());
        let now = request(&pool);
        assert_eq!(now.group.generation, held.group.generation, "the same generation");
        let by = |r: Result<Resolved, Failure>| r.ok().map(|x| x.upstream.to_string());
        assert_eq!(
            by(pool.resolve(&held).await).as_deref(),
            Some("u"),
            "its own order"
        );
        assert_eq!(by(pool.resolve(&now).await).as_deref(), Some("v"));
    }

    /// Issue #16: an answer refused for its size alone fails the query (SERVFAIL, `cause=invalid`)
    /// and is counted by reason, but leaves the breaker as it was: it never opens it, never
    /// erases earlier failures and never closes a half-open one; a probe slot goes back.
    #[tokio::test]
    async fn size_refusals_fail_the_query_but_not_the_upstream() {
        assert_eq!(
            picket_api::edge_config::Limits::default().max_rrset_records,
            u32::from(picket_wire::answer::DEFAULT_MAX_RRSET),
            "the config default is picket-wire's"
        );
        // Over the section bound, from the header alone.
        let (pool, u) = pool_for(fake_upstream(0, 1025).await, 256);
        for _ in 0..BREAKER_FAILURES * 2 {
            let e = pool.resolve(&request(&pool)).await.err().unwrap();
            assert_eq!(e.cause, Cause::Invalid);
        }
        assert!(u.healthy(), "the breaker stays closed");
        assert_eq!(
            u.counters.invalid.get("too_many_records").load(Relaxed),
            u64::from(BREAKER_FAILURES * 2)
        );

        // Over the configured RRset limit; the same answer passes a higher one, and 0 is no limit.
        let port = fake_upstream(3, 3).await;
        let (pool, u) = pool_for(port, 2);
        for _ in 0..BREAKER_FAILURES * 2 {
            let e = pool.resolve(&request(&pool)).await.err().unwrap();
            assert_eq!(e.cause, Cause::Invalid);
        }
        assert!(u.healthy(), "the breaker stays closed");
        assert_eq!(
            u.counters.invalid.get("rrset_too_large").load(Relaxed),
            u64::from(BREAKER_FAILURES * 2)
        );
        for limit in [3, 0] {
            let (pool, _) = pool_for(port, limit);
            let ok = pool.resolve(&request(&pool)).await.ok().unwrap();
            assert_eq!(ok.answer.facts.addrs.len(), 3, "limit {limit}");
        }

        // Earlier failures stand: two, a size refusal, one more opens the breaker.
        let (pool, u) = pool_for(port, 2);
        for _ in 0..BREAKER_FAILURES - 1 {
            u.breaker.failure(Instant::now());
        }
        assert_eq!(
            pool.resolve(&request(&pool)).await.err().unwrap().cause,
            Cause::Invalid
        );
        assert!(u.healthy());
        u.breaker.failure(Instant::now());
        assert!(!u.healthy(), "the refusal didn't reset the count");

        // A half-open breaker whose probe is refused stays half-open, its slot free again.
        let (pool, u) = pool_for(port, 2);
        let past = Instant::now()
            .checked_sub(BREAKER_OPEN_MAX + Duration::from_secs(1))
            .unwrap();
        for _ in 0..BREAKER_FAILURES {
            u.breaker.failure(past);
        }
        assert_eq!(
            pool.resolve(&request(&pool)).await.err().unwrap().cause,
            Cause::Invalid
        );
        assert!(!u.healthy(), "a refused probe doesn't close the breaker");
        assert!(
            u.breaker.selectable(Instant::now(), BREAKER_OPEN_MAX),
            "the probe slot went back"
        );
    }

    /// A fake UDP upstream on loopback answering by the question's first label: `bad`, an HTTPS
    /// ServiceMode record with an empty `ipv4hint` (RFC 9460 §7.3 forbids it: `bad_svcb`);
    /// `keys`, an HTTPS record with its parameters out of order, `long`, an A record of 5 bytes, and
    /// `empty`, a TXT record without a string (`bad_rdata`); `dname`, a DNAME without a target
    /// (`dname_target`);
    /// `rp`, a valid RP record, a type the edge can't decode (`opaque_compressible`); `broken`, a
    /// record whose RDLENGTH runs past the message (`undecodable`); `dead`, no answer; anything
    /// else, one A record.
    async fn fake_svcb_upstream() -> u16 {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let q = &buf[..n];
                let name_end = 12 + q[12..].iter().position(|b| *b == 0).unwrap() + 1;
                let first = &q[13..13 + usize::from(q[12])];
                if first == b"dead" {
                    continue;
                }
                let mut a = Vec::new();
                a.extend_from_slice(&q[..2]);
                a.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                a.extend_from_slice(&q[12..name_end + 4]);
                match first {
                    // priority 1, target ".", key 4 (ipv4hint) with no addresses
                    b"bad" => a.extend_from_slice(&[
                        0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 0, 60, 0, 7, 0, 1, 0, 0, 4, 0, 0,
                    ]),
                    // priority 1, target ".", keys 4 (ipv4hint 192.0.2.1) and 1 (alpn h2)
                    b"keys" => a.extend_from_slice(&[
                        0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 0, 60, 0, 18, 0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 1, 0, 1,
                        0, 3, 2, b'h', b'2',
                    ]),
                    b"long" => {
                        a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 5, 192, 0, 2, 1, 9])
                    }
                    b"empty" => a.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0]),
                    b"dname" => a.extend_from_slice(&[0xC0, 0x0C, 0, 39, 0, 1, 0, 0, 0, 60, 0, 0]),
                    // RP (17) with two root names: valid, but opaque to the edge.
                    b"rp" => a.extend_from_slice(&[0xC0, 0x0C, 0, 17, 0, 1, 0, 0, 0, 60, 0, 2, 0, 0]),
                    b"broken" => {
                        a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 9, 10, 0, 0, 1])
                    }
                    _ => a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]),
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test mock server/client I/O where peer may disconnect"
                )]
                let _ = sock.send_to(&a, from).await;
            }
        });
        port
    }

    /// Issue #94: an answer refused for one domain's SVCB/HTTPS parameters (`bad_svcb`) is
    /// counted and the query moves to the next upstream, but the breaker is left alone, so
    /// repeated refusals for that domain never take the upstream away from unrelated names. The
    /// same holds for a valid record the edge can't decode (`opaque_compressible`, issue #601):
    /// any client can ask for an RP record. So does it for a record whose data isn't in its type's
    /// format (#2501). An answer that is broken as a message still counts against its health.
    #[tokio::test]
    async fn semantic_svcb_refusals_fall_back_without_judging_the_upstream() {
        let (bad, good) = (fake_svcb_upstream().await, fake_upstream(1, 1).await);
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let pool = UpstreamPool::new(Metrics::new(), Conditions::new(logs));
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "listeners": [],
            "upstreams": {
                "u": {"protocol": "udp", "ip": "127.0.0.1", "port": bad},
                "v": {"protocol": "udp", "ip": "127.0.0.1", "port": good},
            },
            "upstream_groups": {"g": {"upstreams": ["u", "v"], "strategy": "failover"}},
        }))
        .unwrap();
        assert!(pool.configure(&cfg).is_empty());
        let u = Arc::clone(&pool.upstreams.load()[&("u".to_owned(), None)]);
        let ask = |name: &str, qtype: u16| ResolveRequest {
            qname: WireName::from_text(name).unwrap(),
            qtype,
            ..request(&pool)
        };
        for _ in 0..BREAKER_FAILURES * 2 {
            let ok = pool.resolve(&ask("bad.example", 65)).await.ok().unwrap();
            assert_eq!(&*ok.upstream, "v", "the query fell back");
        }
        assert!(u.healthy(), "the breaker stays closed");
        assert_eq!(
            u.counters.invalid.get("bad_svcb").load(Relaxed),
            u64::from(BREAKER_FAILURES * 2)
        );
        for _ in 0..BREAKER_FAILURES * 2 {
            let ok = pool.resolve(&ask("rp.example", 17)).await.ok().unwrap();
            assert_eq!(&*ok.upstream, "v", "the query fell back");
        }
        assert!(u.healthy(), "the breaker stays closed");
        assert_eq!(
            u.counters.invalid.get("opaque_compressible").load(Relaxed),
            u64::from(BREAKER_FAILURES * 2)
        );
        for (name, qtype, reason) in [
            ("keys.example", 65, "bad_rdata"),
            ("long.example", 1, "bad_rdata"),
            ("empty.example", 16, "bad_rdata"),
            ("dname.example", 39, "dname_target"),
        ] {
            let before = u.counters.invalid.get(reason).load(Relaxed);
            for _ in 0..BREAKER_FAILURES * 2 {
                let ok = pool.resolve(&ask(name, qtype)).await.ok().unwrap();
                assert_eq!(&*ok.upstream, "v", "{name} fell back");
            }
            assert!(u.healthy(), "the breaker stays closed after {name}");
            assert_eq!(
                u.counters.invalid.get(reason).load(Relaxed) - before,
                u64::from(BREAKER_FAILURES * 2),
                "{name}"
            );
        }
        let ok = pool.resolve(&ask("ok.example", 1)).await.ok().unwrap();
        assert_eq!(&*ok.upstream, "u", "an unrelated name still goes to it");
        assert_eq!(ok.answer.facts.addrs.len(), 1);

        // An undecodable answer is a health signal: enough of them open the breaker.
        for _ in 0..BREAKER_FAILURES {
            let ok = pool.resolve(&ask("broken.example", 1)).await.ok().unwrap();
            assert_eq!(&*ok.upstream, "v");
        }
        assert_eq!(
            u.counters.invalid.get("undecodable").load(Relaxed),
            u64::from(BREAKER_FAILURES)
        );
        assert!(!u.healthy(), "undecodable answers count against it");
    }

    /// A name whose MX records ([`odd_answer`]) can't be written again within 65,535 bytes: as long
    /// as a name may be, so that each record costs its owner and its exchange in full once the
    /// encoder stops compressing.
    fn long_mx_name() -> String {
        let l = "a".repeat(60);
        format!("mx.{l}.{l}.{l}.{l}")
    }

    /// The answer of [`fake_stream_upstream`] to `q`, by the question's first label: `cut`, the
    /// header and the question with TC set; `mx`, 200 MX records; `hints`, an HTTPS record with 257
    /// `ipv4hint` addresses; anything else, one A record.
    fn odd_answer(q: &[u8]) -> Vec<u8> {
        let first = &q[13..13 + usize::from(q[12])];
        let mut a = q[..12 + transport::question_len(q)].to_vec();
        a[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut records: Vec<Vec<u8>> = Vec::new();
        match first {
            b"cut" => a[2] |= 0x02,
            b"mx" => {
                for i in 0..200u8 {
                    let mut r = vec![0, 15, 0, 1, 0, 0, 0, 60, 0, 8, 0, 10, 3];
                    r.extend_from_slice(format!("{i:03}").as_bytes());
                    r.extend_from_slice(&[0xC0, 0x0C]);
                    records.push(r);
                }
            }
            b"hints" => {
                // Priority 1, target ".", key 4.
                let mut r = vec![0, 65, 0, 1, 0, 0, 0, 60, 4, 11, 0, 1, 0, 0, 4, 4, 4];
                r.extend((0..257u16).flat_map(|i| [10, 0, i.to_be_bytes()[0], i.to_be_bytes()[1]]));
                records.push(r);
            }
            _ => records.push(vec![0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]),
        }
        a[7] = u8::try_from(records.len()).unwrap();
        for r in records {
            a.extend_from_slice(&[0xC0, 0x0C]);
            a.extend_from_slice(&r);
        }
        a
    }

    /// A fake TCP upstream on loopback that answers with [`odd_answer`].
    async fn fake_stream_upstream() -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                tokio::spawn(async move {
                    while let Ok(n) = c.read_u16().await {
                        let mut q = vec![0u8; usize::from(n)];
                        c.read_exact(&mut q).await.unwrap();
                        let a = odd_answer(&q);
                        let mut out = u16::try_from(a.len()).unwrap().to_be_bytes().to_vec();
                        out.extend_from_slice(&a);
                        c.write_all(&out).await.unwrap();
                    }
                });
            }
        });
        port
    }

    /// An answer whose records don't fit a message, as the upstream says (TC over a stream) or as
    /// Picket finds when it writes them again, or that holds more address hints than are checked,
    /// fails its query's attempt alone: the next member is asked, and the upstream's health stays as
    /// it was. It counts neither as a failure nor as a success, and a half-open breaker's probe slot
    /// goes back.
    #[tokio::test]
    async fn an_answer_that_does_not_fit_leaves_the_upstream_unjudged() {
        let (odd, good) = (fake_stream_upstream().await, fake_upstream(1, 1).await);
        let mx = long_mx_name();
        for (name, qtype, reason) in [
            ("cut.example", 1, "tc_stream"),
            (mx.as_str(), 15, "encode"),
            ("hints.example", 65, "too_many_hints"),
        ] {
            let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
            let pool = UpstreamPool::new(Metrics::new(), Conditions::new(logs));
            // Without a second member no hedge can answer in the upstream's place.
            let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
                "edge": {"id": "e-01", "name": "test-edge"},
                "listeners": [],
                "upstreams": {
                    "u": {"protocol": "tcp", "ip": "127.0.0.1", "port": odd},
                    "v": {"protocol": "udp", "ip": "127.0.0.1", "port": good},
                },
                "upstream_groups": {
                    "alone": {"upstreams": ["u"], "strategy": "failover"},
                    "both": {"upstreams": ["u", "v"], "strategy": "failover"},
                },
            }))
            .unwrap();
            assert!(pool.configure(&cfg).is_empty());
            let u = Arc::clone(&pool.upstreams.load()[&("u".to_owned(), None)]);
            let ask = async |group: &str, name: &str, qtype: u16| {
                let r = ResolveRequest {
                    group: pool.group(group).unwrap(),
                    qname: WireName::from_text(name).unwrap(),
                    qtype,
                    qclass: 1,
                    do_up: false,
                    cd: false,
                    exclude: None,
                    reject_stale: false,
                    asker: Asker::default(),
                };
                let answer = pool.resolve(&r).await;
                answer.map(|a| a.upstream.to_string()).map_err(|f| f.cause)
            };
            for _ in 0..BREAKER_FAILURES * 2 {
                assert_eq!(ask("alone", name, qtype).await, Err(Cause::Invalid), "{reason}");
            }
            assert_eq!(
                u.counters.invalid.get(reason).load(Relaxed),
                u64::from(BREAKER_FAILURES * 2)
            );
            assert!(u.healthy(), "{reason}: no failure");
            assert_eq!(ask("both", name, qtype).await, Ok("v".into()), "{reason}");

            // Earlier failures stand.
            u.breaker.success();
            for _ in 0..BREAKER_FAILURES - 1 {
                u.breaker.failure(Instant::now());
            }
            assert_eq!(ask("alone", name, qtype).await, Err(Cause::Invalid));
            assert_eq!(u.breaker.lock().failures, BREAKER_FAILURES - 1, "{reason}");

            // Half-open: the refused probe gives its slot back, and a valid answer then closes it.
            let past = Instant::now()
                .checked_sub(BREAKER_OPEN_MAX + Duration::from_secs(1))
                .unwrap();
            u.breaker.failure(past);
            assert_eq!(ask("alone", name, qtype).await, Err(Cause::Invalid));
            assert!(!u.healthy(), "{reason}: not a success");
            assert!(
                u.breaker.selectable(Instant::now(), BREAKER_OPEN_MAX),
                "{reason}: the probe slot went back"
            );
            assert_eq!(ask("alone", "ok.example", 1).await, Ok("u".into()));
            assert!(u.healthy());
        }
    }

    #[test]
    fn dropping_an_unpolled_hedge_releases_its_probe() {
        let (pool, u) = pool_for(5399, 0);
        let req = request(&pool);
        let past = Instant::now() - BREAKER_OPEN_MAX;
        for _ in 0..BREAKER_FAILURES {
            u.breaker.failure(past);
        }
        let tried = HashSet::new();
        let admitted = pool.pick(&req, &tried, Instant::now()).expect("half-open probe");
        let limits = UpstreamPool::answer_limits(req.group.max_rrset);
        let hedge = pool.start_attempt(admitted, &req, AttemptKind::Hedge, &limits, Trace::default());
        assert!(!u.breaker.selectable(Instant::now(), BREAKER_OPEN_MAX));
        drop(hedge);
        assert!(pool.pick(&req, &tried, Instant::now()).is_some());
    }

    /// Issue #142: when another lookup takes a half-open upstream's probe slot between selection
    /// and admission, the remaining eligible upstreams are tried; nothing is picked only once
    /// every eligible choice refuses.
    #[test]
    fn a_probe_taken_by_another_lookup_moves_on_to_the_remaining_upstreams() {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let pool = UpstreamPool::new(Metrics::new(), Conditions::new(logs));
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "listeners": [],
            "upstreams": {
                "u": {"protocol": "udp", "ip": "127.0.0.1", "port": 5399},
                "v": {"protocol": "udp", "ip": "127.0.0.1", "port": 5398},
            },
            "upstream_groups": {"g": {"upstreams": ["u", "v"], "strategy": "failover"}},
        }))
        .unwrap();
        assert!(pool.configure(&cfg).is_empty());
        let group = pool.group("g").unwrap();
        let [u, v] = group.upstreams.as_slice() else {
            panic!("expected two group members");
        };
        // Fastest compares both members for a two-member group. Always make u its first choice.
        u.rtt.record(Duration::from_micros(100));
        v.rtt.record(Duration::from_micros(500));
        let past = Instant::now()
            .checked_sub(BREAKER_OPEN_MAX + Duration::from_secs(1))
            .unwrap();
        for _ in 0..BREAKER_FAILURES {
            u.breaker.failure(past);
        }
        let now = Instant::now();
        assert!(
            u.breaker.selectable(now, BREAKER_OPEN_MAX),
            "u is half-open, its probe slot free"
        );
        // Another lookup takes u's probe after this one selected u, before it admits.
        let racing = |x: &Upstream| {
            if x.id == u.id {
                assert_eq!(
                    u.breaker.admit(now, BREAKER_OPEN_MAX),
                    Some(true),
                    "the other lookup's probe"
                );
            }
            x.breaker.admit(now, BREAKER_OPEN_MAX)
        };
        for strategy in [GroupStrategy::Failover, GroupStrategy::Fastest] {
            let mut attempts = Vec::new();
            let picked = UpstreamPool::choose(strategy, smallvec::smallvec![u, v], |x| {
                attempts.push(Arc::clone(&x.id));
                racing(x)
            })
            .expect("v is still eligible");
            assert_eq!(attempts, [u.id.clone(), v.id.clone()]);
            assert!(picked.u.id == v.id && !picked.active);
            u.breaker.release_probe();
        }
        let mut refused = Vec::new();
        assert!(
            UpstreamPool::choose(GroupStrategy::Fastest, smallvec::smallvec![u, v], |x| {
                refused.push(Arc::clone(&x.id));
                None
            })
            .is_none()
        );
        assert_eq!(refused, [u.id.clone(), v.id.clone()]);
    }

    /// edge.md §6 Health: an open breaker whose time is up takes one probe but stays unhealthy
    /// until that probe succeeds, so a dead group no query reaches still raises `upstream_down`
    /// after `down_after` (the open time, 5–60 s, never resets the 30 s timer).
    #[test]
    fn a_quiet_dead_group_raises_upstream_down_until_a_probe_succeeds() {
        use picket_api::session::condition_kind::UPSTREAM_DOWN;
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let conditions = Conditions::new(logs);
        let mut pool = UpstreamPool::new(Metrics::new(), Arc::clone(&conditions));
        Arc::get_mut(&mut pool).unwrap().down_after = Duration::ZERO;
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "listeners": [],
            "upstreams": {"u": {"protocol": "udp", "ip": "127.0.0.1", "port": 5399}},
            "upstream_groups": {"g": {"upstreams": ["u"], "strategy": "failover"}},
        }))
        .unwrap();
        assert!(pool.configure(&cfg).is_empty());
        let u = Arc::clone(&pool.upstreams.load()[&("u".to_owned(), None)]);
        // The breaker opened long enough ago that its open time is up; no query came since.
        let past = Instant::now()
            .checked_sub(BREAKER_OPEN_MAX + Duration::from_secs(1))
            .unwrap();
        for _ in 0..BREAKER_FAILURES {
            u.breaker.failure(past);
        }
        pool.check_health();
        pool.check_health();
        assert!(!u.healthy(), "half-open isn't healthy");
        assert!(
            conditions.is_set(UPSTREAM_DOWN, Some("g")),
            "quiet and dead: down"
        );
        // A query may still probe it; a failed probe keeps it down, a passing one clears it.
        let picked = pool
            .pick(&route_tests::ask(&pool, "g"), &HashSet::new(), Instant::now())
            .expect("a half-open upstream takes a probe");
        assert!(picked.active && picked.u.id == u.id);
        u.breaker.failure(Instant::now());
        pool.check_health();
        assert!(conditions.is_set(UPSTREAM_DOWN, Some("g")));
        u.breaker.success();
        pool.check_health();
        assert!(u.healthy());
        assert!(
            !conditions.is_set(UPSTREAM_DOWN, Some("g")),
            "cleared by the probe"
        );
    }

    #[test]
    fn route_selection_skips_unreachable_families_preserves_lan_vpn_and_checks_proxy_next_hop() {
        use picket_api::session::condition_kind::UPSTREAM_DOWN;
        use picket_proxy::{RouteProbe, RouteSelector, RouteSkipReason, RouteStatus};
        use std::net::IpAddr;
        use std::sync::atomic::{AtomicU8, Ordering};

        // 0 = ipv4-only (+ ULA fd00::/8 LAN/VPN route), 1 = ipv6-only, 2 = dual-stack, 3 = unknown
        #[derive(Debug)]
        struct SwitchProbe(Arc<AtomicU8>);
        impl RouteProbe for SwitchProbe {
            fn probe(&self, ip: IpAddr) -> RouteStatus {
                match self.0.load(Ordering::SeqCst) {
                    0 => match ip {
                        IpAddr::V4(_) => RouteStatus::Routable,
                        IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => RouteStatus::Routable,
                        IpAddr::V6(_) => RouteStatus::Unreachable(RouteSkipReason::NoIpv6Route),
                    },
                    1 => match ip {
                        IpAddr::V6(_) => RouteStatus::Routable,
                        IpAddr::V4(_) => RouteStatus::Unreachable(RouteSkipReason::NoIpv4Route),
                    },
                    2 => RouteStatus::Routable,
                    _ => RouteStatus::Unknown,
                }
            }
        }

        let mode = Arc::new(AtomicU8::new(0));
        let routes = Arc::new(RouteSelector::with_probe(Arc::new(SwitchProbe(Arc::clone(
            &mode,
        )))));
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let conditions = Conditions::new(logs);
        let mut pool =
            UpstreamPool::with_route_selector(Metrics::new(), Arc::clone(&conditions), Arc::clone(&routes));
        Arc::get_mut(&mut pool).unwrap().down_after = Duration::ZERO;
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "listeners": [],
            "proxies": {
                "p4": {"protocol": "http", "address": "192.0.2.10:3128"},
                "p6": {"protocol": "http", "address": "[2001:db8::10]:3128"},
            },
            "upstreams": {
                "v6pub": {"protocol": "dot", "ip": "2606:4700:4700::1111", "port": 853, "tls_host": "one.one.one.one", "mozilla_roots": true},
                "v6ula": {"protocol": "dot", "ip": "fd00::53", "port": 853, "tls_host": "lan.example", "mozilla_roots": true},
                "v4pub": {"protocol": "dot", "ip": "1.1.1.1", "port": 853, "tls_host": "one.one.one.one", "mozilla_roots": true},
            },
            "upstream_groups": {
                "dual": {"upstreams": ["v6pub", "v4pub"], "strategy": "failover"},
                "v6only": {"upstreams": ["v6pub"], "strategy": "failover"},
                "lan6": {"upstreams": ["v6pub", "v6ula"], "strategy": "failover"},
                "via4": {"upstreams": ["v6pub"], "strategy": "failover", "proxy": "p4"},
                "via6": {"upstreams": ["v4pub"], "strategy": "failover", "proxy": "p6"},
            },
        }))
        .unwrap();
        let cfg_errs = pool.configure(&cfg);
        assert!(cfg_errs.is_empty(), "{cfg_errs:?}");

        // IPv4-only: v6pub skipped with explicit reason and zero failure count; v4pub selected.
        let tried = HashSet::new();
        let p = pool
            .pick(&route_tests::ask(&pool, "dual"), &tried, Instant::now())
            .unwrap();
        assert_eq!(&*p.u.id, "v4pub");
        let reasons = pool.route_skip_reasons();
        assert_eq!(
            reasons.get("v6pub").map(String::as_str),
            Some("No IPv6 route from this sender.")
        );
        assert!(!reasons.contains_key("v4pub"));
        // LAN/VPN exception: ULA IPv6 fd00::53 stays reachable while public v6pub is skipped.
        let p_ula = pool
            .pick(&route_tests::ask(&pool, "lan6"), &tried, Instant::now())
            .unwrap();
        assert_eq!(&*p_ula.u.id, "v6ula");
        // Proxied group checks next-hop proxy IP: IPv4 proxy -> IPv6 upstream is reachable;
        // IPv6 proxy -> IPv4 upstream is skipped.
        let p_via4 = pool
            .pick(&route_tests::ask(&pool, "via4"), &tried, Instant::now())
            .unwrap();
        assert_eq!(&*p_via4.u.id, "v6pub");
        assert!(
            pool.pick(&route_tests::ask(&pool, "via6"), &tried, Instant::now())
                .is_none()
        );
        assert_eq!(
            reasons.get("v4pub@via6").map(String::as_str),
            Some("No IPv6 route to the configured proxy.")
        );
        // Group with only unreachable members reports UPSTREAM_DOWN; zero breaker failures on v6pub.
        pool.check_health();
        pool.check_health();
        assert!(conditions.is_set(UPSTREAM_DOWN, Some("v6only")));
        assert!(!conditions.is_set(UPSTREAM_DOWN, Some("dual")));
        assert!(pool.upstreams.load()[&("v6pub".to_owned(), None)].healthy());

        // IPv6-only: v4pub skipped, v6pub selected first.
        mode.store(1, Ordering::SeqCst);
        routes.invalidate();
        let p = pool
            .pick(&route_tests::ask(&pool, "dual"), &tried, Instant::now())
            .unwrap();
        assert_eq!(&*p.u.id, "v6pub");
        assert_eq!(
            pool.route_skip_reasons().get("v4pub").map(String::as_str),
            Some("No IPv4 route from this sender.")
        );
        pool.check_health();
        assert!(!conditions.is_set(UPSTREAM_DOWN, Some("v6only")));

        // Dual-stack: failover order [v6pub, v4pub] preserved.
        mode.store(2, Ordering::SeqCst);
        routes.invalidate();
        assert!(pool.route_skip_reasons().is_empty());
        let p1 = pool
            .pick(&route_tests::ask(&pool, "dual"), &tried, Instant::now())
            .unwrap();
        assert_eq!(&*p1.u.id, "v6pub");
        let mut tried2 = HashSet::new();
        tried2.insert(Arc::clone(&p1.u.id));
        let p2 = pool
            .pick(&route_tests::ask(&pool, "dual"), &tried2, Instant::now())
            .unwrap();
        assert_eq!(&*p2.u.id, "v4pub");

        // Unknown probe status never skips destinations.
        mode.store(3, Ordering::SeqCst);
        routes.invalidate();
        assert!(pool.route_skip_reasons().is_empty());
        let p = pool
            .pick(&route_tests::ask(&pool, "dual"), &tried, Instant::now())
            .unwrap();
        assert_eq!(&*p.u.id, "v6pub");
    }
}
