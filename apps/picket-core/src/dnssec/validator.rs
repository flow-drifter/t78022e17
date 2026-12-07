//! The validator (core.md §8 "Resolver path"): hickory's own `DnssecDnsHandle` over a small
//! adapter ([`Adapter`]).
//!
//! - **The adapter** answers the original question of a logged answer from the logged wire, and
//!   sends every other query (DNSKEY, DS and NS lookups, and fallback queries) through a
//!   [`ChainResolver`] (in production `dnssec.group`'s members, from core: `super::resolver`).
//!   Chain answers are cached per their TTLs ([`ChainCache`], shared by all validations); each
//!   network request takes a token from the `dnssec.max_per_minute` limiter first ([`Limiter`]),
//!   so work beyond it waits instead of being skipped. The resolver sets DO=1 and CD=1 on every
//!   query, overriding hickory's CD=0, so the upstream returns signatures and data even when it
//!   judges them bogus (RFC 6840 §5.9).
//! - **Validation as of a time:** hickory reads "now" from its runtime's `Time::current_time()`,
//!   once per response it verifies, right after the adapter hands it that response. The adapter's
//!   runtime ([`AsOfRuntime`]) answers from a task-local the adapter sets as it answers: the
//!   logged answer's own records are checked as of its record's `received_at` (core.md §8), and
//!   every chain record (DNSKEY and DS answers, and a fallback answer) as of when it is used, so a
//!   zone that re-signed its chain since the answer was received still validates. Each
//!   validation gets its own `DnssecDnsHandle` (hickory's validation cache keys ignore the time).
//! - **Crypto reused by answer id:** a verdict depends on the receive time only through the
//!   logged answer's RRSIG inceptions and expirations. [`CryptoMemo`] keeps, per answer id, the
//!   verdicts found with the time cell they hold for (between the nearest boundaries), and the
//!   wall-clock cell of the chain's signatures; another `received_at` in the same cell reuses the
//!   verdict without crypto or requests while the chain's cell holds and the verdict is younger
//!   than the chain cache's longest TTL.
//! - **Rate waits:** waiting for a `dnssec.max_per_minute` token doesn't count against
//!   [`VALIDATION_TIMEOUT`] (core.md §8 "work beyond it waits"): the timeout bounds the
//!   validation's own work and requests, so a low rate never turns into timeouts and retries.
//! - **Verdicts** are read from the parsed `Message` of the returned `DnsResponse` (each record's
//!   `proof`), or from hickory's NSEC error. hickory's proof error for a failed RRset is only
//!   logged by hickory (`debug!`), so the validation captures those events ([`ProofCapture`])
//!   and names the first in the verdict; the RFC 8914 code is derived from it and the answer's
//!   signatures ([`ede_for`]).
//! - **Alias chains** (issue #138): hickory judges a response by its question's name, so a CNAME
//!   chain ending in NXDOMAIN or NODATA, a chain through a DNAME, or a CNAME question a DNAME
//!   answers is judged part by part ([`Shape`]), once hickory has judged the whole response
//!   (a response it refuses as a whole stays refused): each alias at its own owner as a
//!   positive answer (a DNAME, not the unsigned CNAME synthesised from it; a wildcard-expanded
//!   alias with its zone's proof), the chain's end (the target's data or denial) as a response
//!   of its own with the target zone's authority records, and every other answer RRset as a
//!   part of its own ([`strays`]). The worst part is the verdict, with that part's proof error
//!   and response in its details. Every part is checked as of the response's time (a logged
//!   answer's `received_at`, a fallback answer's arrival). NXDOMAIN beside data of the
//!   question's type, or an alias with more than one target, is never Secure; a loop, more than
//!   [`MAX_ALIAS_HOPS`] aliases or as many stray RRsets is Indeterminate. hickory 0.26.4 can't
//!   prove a wildcard expanded one label below its parent (it asks for an NSEC covering the
//!   wildcard itself): such an answer, aliased or not, is Bogus.
//! - Trust anchors: hickory's built-in root KSKs (tests inject their own); its work limits
//!   (KeyTrap, NSEC3 iterations) stay at their defaults.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::stream::{self, BoxStream};
use hickory_net::dnssec::DnssecDnsHandle;
use hickory_net::proto::dnssec::rdata::{DNSSECRData, RRSIG};
use hickory_net::proto::dnssec::{Proof, TrustAnchors};
use hickory_net::proto::op::{
    DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, Query, ResponseCode,
};
use hickory_net::proto::rr::rdata::opt::EdnsCode;
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_net::proto::serialize::binary::BinDecodable;
use hickory_net::runtime::{
    RuntimeProvider, Time, TokioHandle, TokioRuntimeProvider, iocompat::AsyncIoTokioAsStd,
};
use hickory_net::xfer::FirstAnswer;
use hickory_net::{DnsError, DnsHandle, NetError};
use picket_wire::types::ede_code;
use serde::{Deserialize, Serialize};

/// The most a validation may take (requests included, `dnssec.max_per_minute` waits not) before
/// it counts as a failed request.
pub const VALIDATION_TIMEOUT: Duration = Duration::from_secs(120);
/// Chain answers the cache keeps (README §2 Bounded).
pub const CHAIN_CACHE_ENTRIES: usize = 8192;
/// The longest a chain answer is cached, whatever its TTL.
pub const CHAIN_CACHE_MAX_TTL: u32 = 3600;
/// Chain answers (DNSKEY and DS) one verdict keeps as evidence.
pub const MAX_CHAIN_EVIDENCE: usize = 16;
/// Answer ids the crypto memo keeps.
pub const MEMO_ANSWERS: usize = 4096;
/// Requests one validation may make (hickory bounds its depth; this bounds the breadth).
pub const MAX_REQUESTS_PER_VALIDATION: u32 = 64;

// ---------------------------------------------------------------------------------------------
// Outcomes

/// A validation outcome (core.md §8, §10 `dnssec_results{outcome}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Secure,
    Insecure,
    Bogus,
    Indeterminate,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Indeterminate => "indeterminate",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "secure" => Self::Secure,
            "insecure" => Self::Insecure,
            "bogus" => Self::Bogus,
            "indeterminate" => Self::Indeterminate,
            _ => return None,
        })
    }

    fn of(p: Proof) -> Self {
        match p {
            Proof::Secure => Self::Secure,
            Proof::Insecure => Self::Insecure,
            Proof::Bogus => Self::Bogus,
            _ => Self::Indeterminate,
        }
    }

    /// The worse of two outcomes: Bogus, then Indeterminate, then Insecure, then Secure.
    fn worse(self, other: Self) -> Self {
        let rank = |o: Self| match o {
            Self::Secure => 0,
            Self::Insecure => 1,
            Self::Indeterminate => 2,
            Self::Bogus => 3,
        };
        if rank(other) > rank(self) { other } else { self }
    }
}

/// One chain answer the validator fetched (a DNSKEY or DS lookup), kept as `dnssec_bogus`
/// evidence (core.md §8, storage.md §3 `alert_evidence_answers` source `validator`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAnswer {
    pub qname: String,
    pub qtype: String,
    #[serde(with = "b64")]
    pub wire: Vec<u8>,
}

mod b64 {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// The member of the audit's group that answered a chain or fallback query (#72): the alert names
/// it with its group and route, as the cross-check's does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answered {
    pub group: String,
    pub upstream: String,
    pub ip: std::net::IpAddr,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// `direct` until groups carry a route (#66).
    pub route: String,
}

/// The most members one verdict names (README §2 Bounded): a group has at most 8.
const MAX_ANSWERED: usize = 8;

/// What one validation found.
#[derive(Clone, Debug, Default)]
pub struct Verdict {
    pub outcome: Option<Outcome>,
    /// The RFC 8914 code 1.1.1.1 would return for a Bogus outcome.
    pub ede: Option<u16>,
    /// hickory's proof error (or the NSEC proof it failed), for a Bogus or Indeterminate outcome.
    pub proof: Option<String>,
    /// The zone where validation broke, when it can be told.
    pub zone: Option<String>,
    /// The DNSKEY and DS answers the validation fetched.
    pub chain: Vec<ChainAnswer>,
    /// The members that answered the chain and fallback queries the verdict used (fetched now or
    /// cached), each once.
    pub answered: Vec<Answered>,
    /// A request failed after a member was reached (timeout, SERVFAIL, REFUSED, HTTP 403…).
    pub failed: Option<String>,
    /// No member of the audit's group could be reached for a request the validation needed.
    pub unreachable: bool,
    /// The fallback answer carried EDE 3 or 19 (stale): Indeterminate, retried (core.md §8).
    pub stale: bool,
    /// Network requests made (cache misses).
    pub requests: u32,
    /// The rcode of the fallback query's answer.
    pub rcode: Option<String>,
    /// The time cell the verdict holds for: `[lo, hi)` in Unix seconds of the logged answer's
    /// receive time (its own RRSIGs' boundaries).
    pub cell: (u64, u64),
    /// The wall-clock cell the chain's signatures held for when they were checked: `[lo, hi)`.
    pub chain_cell: (u64, u64),
    /// Reused from the crypto memo.
    pub reused: bool,
}

impl Verdict {
    /// True when the item should be tried again (a failed request, an Indeterminate outcome or a
    /// stale fallback answer, core.md §8).
    pub fn retry(&self) -> bool {
        self.failed.is_some() || self.stale || self.outcome.is_none_or(|o| o == Outcome::Indeterminate)
    }
}

// ---------------------------------------------------------------------------------------------
// Chain resolution

/// Why a chain query got no answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// No member of the audit's group could be reached (connect or TLS failed, every member
    /// passed over, none to ask): the item waits without using an attempt.
    #[error("no member of the DNSSEC audit's upstream group reachable: {0}")]
    Unreachable(String),
    /// A member was reached but the request failed (timeout, HTTP error, bad answer, REFUSED).
    #[error("{0}")]
    Failed(String),
}

/// Takes a `dnssec.max_per_minute` token for each request a resolver sends beyond the first of
/// one [`ChainResolver::answer`] call (the next member after one that failed, #72): the limit
/// counts requests, not queries. Its wait, like the first's, isn't the validation's own time.
#[async_trait]
pub trait Charge: Send + Sync {
    async fn another(&self);
}

/// No charge: for a query asked outside a validation.
pub struct Free;

#[async_trait]
impl Charge for Free {
    async fn another(&self) {}
}

/// Sends one query with DO=1 and CD=1 and returns the raw answer (core.md §8).
#[async_trait]
pub trait ChainResolver: Send + Sync {
    /// Whether a request can currently be attempted. A positive answer can race a failure.
    async fn available(&self) -> bool {
        true
    }
    async fn query(&self, qname: &Name, qtype: RecordType) -> Result<Vec<u8>, ResolveError>;
    /// The answer and the member that gave it (#72); by default no one is named. The first
    /// request's token is taken already; `charge` takes one for each request after it.
    async fn answer(
        &self,
        qname: &Name,
        qtype: RecordType,
        _charge: &dyn Charge,
    ) -> Result<(Vec<u8>, Option<Answered>), ResolveError> {
        self.query(qname, qtype).await.map(|w| (w, None))
    }
}

/// The query core sends for a chain lookup or fallback: RD=1, CD=1, EDNS with DO=1 (core.md §8).
pub fn chain_query(qname: &Name, qtype: RecordType) -> Result<Vec<u8>, String> {
    let mut m = Message::query();
    m.metadata.recursion_desired = true;
    m.metadata.checking_disabled = true;
    m.add_query(Query::query(qname.clone(), qtype));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    edns.set_max_payload(4096);
    m.edns = Some(edns);
    m.to_vec().map_err(|e| format!("cannot write the query: {e}"))
}

/// The `dnssec.max_per_minute` limiter: a token bucket of that size refilled over a minute (on
/// tokio's monotonic clock).
pub struct Limiter {
    inner: Mutex<(f64, tokio::time::Instant, u32)>,
}

impl Limiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            inner: Mutex::new((
                f64::from(per_minute.max(1)),
                tokio::time::Instant::now(),
                per_minute.max(1),
            )),
        }
    }

    /// Changes the rate (settings change); keeps the tokens up to the new size.
    pub fn set_rate(&self, per_minute: u32) {
        if let Ok(mut g) = self.inner.lock() {
            let per_minute = per_minute.max(1);
            g.2 = per_minute;
            g.0 = g.0.min(f64::from(per_minute));
        }
    }

    /// Takes a token now, or says how long until one is free.
    fn try_take(&self) -> Result<(), Duration> {
        let Ok(mut g) = self.inner.lock() else {
            return Ok(());
        };
        let rate = f64::from(g.2) / 60.0;
        let now = tokio::time::Instant::now();
        let elapsed = now.saturating_duration_since(g.1).as_secs_f64();
        g.0 = (g.0 + elapsed * rate).min(f64::from(g.2));
        g.1 = now;
        if g.0 >= 1.0 {
            g.0 -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64(((1.0 - g.0) / rate).max(0.01)))
        }
    }

    /// Waits for a token (work beyond the rate waits instead of being skipped).
    pub async fn acquire(&self) {
        loop {
            match self.try_take() {
                Ok(()) => return,
                Err(d) => tokio::time::sleep(d.min(Duration::from_secs(5))).await,
            }
        }
    }
}

type ChainKey = (String, u16);
type ChainMap = HashMap<ChainKey, (Vec<u8>, Option<Answered>, Instant)>;

/// Chain answers cached per their TTLs, shared by every validation (core.md §8).
#[derive(Default)]
pub struct ChainCache {
    inner: Mutex<ChainInner>,
}

#[derive(Default)]
struct ChainInner {
    map: ChainMap,
    order: VecDeque<ChainKey>,
}

impl ChainCache {
    fn get(&self, key: &(String, u16)) -> Option<(Vec<u8>, Option<Answered>)> {
        let g = self.inner.lock().ok()?;
        let (wire, by, until) = g.map.get(key)?;
        (Instant::now() < *until).then(|| (wire.clone(), by.clone()))
    }

    /// Caches an answer a validation fetched, with the member that gave it.
    fn put(&self, key: (String, u16), wire: Vec<u8>, by: Option<Answered>, ttl: u32) {
        if ttl == 0 {
            return;
        }
        let Ok(mut g) = self.inner.lock() else { return };
        let until = Instant::now() + Duration::from_secs(u64::from(ttl.min(CHAIN_CACHE_MAX_TTL)));
        if g.map.insert(key.clone(), (wire, by, until)).is_none() {
            g.order.push_back(key);
        }
        while g.map.len() > CHAIN_CACHE_ENTRIES {
            let Some(old) = g.order.pop_front() else { break };
            g.map.remove(&old);
        }
    }

    /// Drops every entry (tests).
    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.map.clear();
            g.order.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.map.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How long a chain answer may be cached: the smallest TTL of its records (an SOA's for a
/// negative answer), capped.
fn cache_ttl(m: &Message) -> u32 {
    let mut ttl: Option<u32> = None;
    for r in m.answers.iter().chain(m.authorities.iter()) {
        let t = match &r.data {
            RData::SOA(soa) => r.ttl.min(soa.minimum),
            _ => r.ttl,
        };
        ttl = Some(ttl.map_or(t, |x| x.min(t)));
    }
    ttl.unwrap_or(0).min(CHAIN_CACHE_MAX_TTL)
}

// ---------------------------------------------------------------------------------------------
// The runtime: hickory's clock as of the validated time

tokio::task_local! {
    /// The times the current validation compares signatures against.
    static AS_OF: Arc<AsOf>;
    /// hickory's proof errors logged during the current validation.
    static CAPTURED: Arc<Mutex<Vec<String>>>;
}

/// The times one validation compares signatures against (core.md §8): the logged answer's own
/// records as of its record's `received_at`, every other record as of when it is used.
struct AsOf {
    /// The logged answer's receive time (Unix seconds); now for a fallback query.
    logged: u64,
    /// The time for the response hickory verifies next. `DnssecDnsHandle::send` hands each
    /// response the adapter returns straight to `verify_response`, which reads
    /// `current_time()` before anything else can run in the task, so the adapter sets this as it
    /// answers.
    next: AtomicU64,
}

/// The wall clock in Unix seconds.
fn unix_now() -> u64 {
    u64::try_from(jiff::Timestamp::now().as_second()).unwrap_or(0)
}

/// Sets the time hickory checks the next response against.
fn verify_next_as_of(t: u64) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "task-local may not be set outside scoped task"
    )]
    let _ = AS_OF.try_with(|a| a.next.store(t, Ordering::Relaxed));
}

/// The logged answer's receive time in the current validation.
fn logged_time() -> u64 {
    AS_OF.try_with(|a| a.logged).unwrap_or_else(|_| unix_now())
}

/// hickory's `Time` whose `current_time()` is the time the response being verified is checked
/// against ([`AsOf`]; core.md §8: "hickory's validity check takes the time to compare against").
#[derive(Clone, Copy, Debug, Default)]
pub struct AsOfTime;

#[async_trait]
impl Time for AsOfTime {
    async fn delay_for(duration: Duration) {
        tokio::time::sleep(duration).await
    }

    async fn timeout<F: 'static + Future + Send>(
        duration: Duration,
        future: F,
    ) -> Result<F::Output, io::Error> {
        tokio::time::timeout(duration, future)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out"))
    }

    fn current_time() -> u64 {
        AS_OF
            .try_with(|a| a.next.load(Ordering::Relaxed))
            .unwrap_or_else(|_| unix_now())
    }
}

/// tokio's runtime with [`AsOfTime`] as its timer; the adapter never opens sockets through it.
#[derive(Clone, Default)]
pub struct AsOfRuntime(TokioRuntimeProvider);

impl RuntimeProvider for AsOfRuntime {
    type Handle = TokioHandle;
    type Timer = AsOfTime;
    type Udp = tokio::net::UdpSocket;
    type Tcp = AsyncIoTokioAsStd<tokio::net::TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.0.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Tcp, io::Error>>>> {
        self.0.connect_tcp(server_addr, bind_addr, timeout)
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Udp, io::Error>>>> {
        self.0.bind_udp(local_addr, server_addr)
    }
}

// ---------------------------------------------------------------------------------------------
// hickory's proof errors

/// Captures hickory's per-RRset proof errors (`failed to verify: … : <kind>`, logged at debug
/// level by `DnssecDnsHandle`) for the validation running in the current task, and forwards
/// every other event to the process's own subscriber.
struct ProofCapture {
    forward: Option<tracing::Dispatch>,
}

const HICKORY_DNSSEC: &str = "hickory_net::dnssec";

impl tracing::Subscriber for ProofCapture {
    fn register_callsite(&self, meta: &'static tracing::Metadata<'static>) -> tracing::subscriber::Interest {
        if meta.target().starts_with(HICKORY_DNSSEC) && meta.is_event() {
            tracing::subscriber::Interest::sometimes()
        } else {
            match &self.forward {
                Some(f) => f.register_callsite(meta),
                None => tracing::subscriber::Interest::never(),
            }
        }
    }

    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        (meta.target().starts_with(HICKORY_DNSSEC) && meta.is_event())
            || self
                .forward
                .as_ref()
                .is_some_and(|f| meta.is_event() && f.enabled(meta))
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::DEBUG)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let meta = event.metadata();
        if meta.target().starts_with(HICKORY_DNSSEC) {
            let mut v = MessageVisitor(String::new());
            event.record(&mut v);
            if let Some(kind) = v.0.strip_prefix("failed to verify: ") {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "task-local may not be set outside scoped task"
                )]
                let _ = CAPTURED.try_with(|c| {
                    if let Ok(mut g) = c.lock()
                        && g.len() < 16
                    {
                        g.push(kind.chars().take(512).collect());
                    }
                });
            }
            if *meta.level() > tracing::Level::INFO {
                return;
            }
        }
        if let Some(f) = &self.forward
            && f.enabled(meta)
        {
            f.event(event);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

/// The capture dispatcher: one per process, forwarding to the subscriber that was the default
/// when it was first needed.
fn capture_dispatch() -> tracing::Dispatch {
    static D: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        let forward = tracing::dispatcher::get_default(|d| {
            (!d.is::<tracing::subscriber::NoSubscriber>()).then(|| d.clone())
        });
        tracing::Dispatch::new(ProofCapture { forward })
    })
    .clone()
}

// ---------------------------------------------------------------------------------------------
// The adapter

/// What the adapter saw during one validation.
#[derive(Default)]
struct Trace {
    chain: Vec<ChainAnswer>,
    answered: Vec<Answered>,
    failed: Option<String>,
    unreachable: bool,
    stale: bool,
    requests: u32,
    rcode: Option<String>,
    /// The logged answer's RRSIG validity boundaries (inception, expiration + 1): the receive
    /// times its verdict holds for.
    bounds: Vec<u64>,
    /// The chain's RRSIG validity boundaries, checked against the wall clock.
    chain_bounds: Vec<u64>,
    /// RRSIGs seen, with the time each was checked against.
    rrsigs: Vec<SigSeen>,

    /// The DNSKEYs fetched, per zone: (key tag, Zone Key bit set).
    dnskeys: HashMap<Name, Vec<(u16, bool)>>,
    /// The response for the validated question, as received (before hickory's changes).
    original: Option<Message>,
    /// When the fallback query's answer came: it and its parts are checked as of then.
    fallback_at: Option<u64>,
}

/// The time a validation spent waiting for `dnssec.max_per_minute` tokens (core.md §8: work
/// beyond the rate waits, and the wait isn't the validation's own time). hickory checks a
/// record set's signatures concurrently, so several requests of one validation may wait at once:
/// the time during which at least one waits counts once, and a wait whose request was dropped
/// (another signature verified first) stops counting when it is dropped. On tokio's clock, as the
/// limiter's.
#[derive(Default)]
pub struct RateWaits {
    inner: Mutex<RateInner>,
}

#[derive(Default)]
struct RateInner {
    /// Requests waiting now.
    waiting: u32,
    /// Since when at least one waits.
    since: Option<tokio::time::Instant>,
    /// Waits that ended.
    total: Duration,
}

/// One request's wait; dropping it ends the wait.
pub struct RateWait<'a>(&'a RateWaits);

/// The adapter's [`Charge`]: a token from the validator's limiter, the wait counted as a rate
/// wait (outside [`VALIDATION_TIMEOUT`]).
struct AdapterCharge<'a> {
    limiter: &'a Limiter,
    waits: &'a RateWaits,
}

#[async_trait]
impl Charge for AdapterCharge<'_> {
    async fn another(&self) {
        let _wait = self.waits.begin();
        self.limiter.acquire().await;
    }
}

impl RateWaits {
    /// A request starts waiting for a token.
    pub fn begin(&self) -> RateWait<'_> {
        if let Ok(mut g) = self.inner.lock() {
            if g.waiting == 0 {
                g.since = Some(tokio::time::Instant::now());
            }
            g.waiting += 1;
        }
        RateWait(self)
    }

    /// The time some request waited so far, the waits in progress included.
    pub fn total(&self) -> Duration {
        self.inner
            .lock()
            .map(|g| g.total + g.since.map(|t| t.elapsed()).unwrap_or_default())
            .unwrap_or_default()
    }
}

impl Drop for RateWait<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.0.inner.lock() {
            g.waiting = g.waiting.saturating_sub(1);
            if g.waiting == 0
                && let Some(t) = g.since.take()
            {
                g.total += t.elapsed();
            }
        }
    }
}

/// One RRSIG the validation saw.
#[derive(Clone, Debug)]
struct SigSeen {
    owner: Name,
    signer: Name,
    covered: RecordType,
    key_tag: u16,
    window: SigWindow,
}

/// An RRSIG's validity window and the time it was checked against (Unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigWindow {
    pub inception: u64,
    pub expiration: u64,
    pub at: u64,
}

/// The shared parts of every validation: the resolver, the chain cache and the limiter.
#[derive(Clone)]
pub struct Shared {
    pub resolver: Arc<dyn ChainResolver>,
    pub cache: Arc<ChainCache>,
    pub limiter: Arc<Limiter>,
    pub anchors: Arc<TrustAnchors>,
}

/// The `DnsHandle` hickory's validator runs over (core.md §8).
#[derive(Clone)]
pub struct Adapter {
    shared: Shared,
    /// The logged answer: (its question, its wire).
    logged: Option<Arc<(Query, Vec<u8>)>>,
    /// The fallback question (not cached: each admission does its own query).
    fallback: Option<Query>,
    /// An aliased chain's parts ([`parts`]): answered like the response they come from, as of
    /// the same time.
    derived: Derived,
    trace: Arc<Mutex<Trace>>,
    waits: Arc<RateWaits>,
}

/// One part of an aliased chain ([`parts`]): a question and the response the adapter answers it
/// with, as of the same time as the response it comes from.
struct Part {
    question: Query,
    wire: Vec<u8>,
    /// The target's part: it stands for the validated question's answer (its rcode, its proof).
    target: bool,
}

/// The parts the adapter answers ([`Adapter`]), set once the response's shape is known, and the
/// part whose lookup is running.
type Derived = Arc<Mutex<Parts>>;

/// An aliased chain's parts and the one being judged (issue #138). A part answers only its own
/// lookup's first request: hickory's chain lookups during it (a DNSKEY or DS RRset at the same
/// name as a part, say) go to the chain, as of now, like every other chain request.
#[derive(Default)]
struct Parts {
    parts: Vec<Part>,
    active: Option<Query>,
}

impl Parts {
    /// Starts the lookup of `question`: the next request for it is answered by its part.
    fn start(&mut self, question: &Query) {
        self.active = Some(question.clone());
    }

    /// The part answering request `q` (its wire, and whether it is the chain's end): only the
    /// running lookup's own first request.
    fn take_for(&mut self, q: &Query) -> Option<(Vec<u8>, bool)> {
        if !self.active.as_ref().is_some_and(|a| same_question(a, q)) {
            return None;
        }
        self.active = None;
        self.parts
            .iter()
            .find(|p| same_question(&p.question, q))
            .map(|p| (p.wire.clone(), p.target))
    }
}

/// What a response is checked as of ([`Adapter::respond`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    Logged,
    Fallback,
    Chain,
}

fn same_question(a: &Query, b: &Query) -> bool {
    a.query_type() == b.query_type()
        && a.query_class() == b.query_class()
        && a.name().to_lowercase() == b.name().to_lowercase()
}

/// An rcode's mnemonic (`NOERROR`, `NXDOMAIN`, …), as log records write it.
fn rcode_text(r: ResponseCode) -> String {
    let n = u16::from(r);
    picket_wire::types::rcode_mnemonic(n)
        .map(str::to_string)
        .unwrap_or_else(|| format!("RCODE{n}"))
}

fn rtype_text(t: RecordType) -> String {
    t.to_string()
}

impl Adapter {
    /// Notes what a response carries. `logged`: the logged answer itself, checked as of `at`
    /// (its receive time); else a record checked as of `at` = now.
    fn note_message(&self, m: &Message, question: &Query, logged: bool, at: u64) {
        let Ok(mut t) = self.trace.lock() else { return };
        for r in m.answers.iter().chain(m.authorities.iter()) {
            match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig)) => {
                    let i = sig.input();
                    let inc = u64::from(i.sig_inception.get());
                    let exp = u64::from(i.sig_expiration.get());
                    let bounds = if logged {
                        &mut t.bounds
                    } else {
                        &mut t.chain_bounds
                    };
                    if bounds.len() < 4096 {
                        bounds.push(inc);
                        bounds.push(exp.saturating_add(1));
                    }
                    if t.rrsigs.len() < 512 {
                        t.rrsigs.push(SigSeen {
                            owner: r.name.to_lowercase(),
                            signer: i.signer_name.to_lowercase(),
                            covered: i.type_covered,
                            key_tag: i.key_tag,
                            window: SigWindow {
                                inception: inc,
                                expiration: exp,
                                at,
                            },
                        });
                    }
                }
                RData::DNSSEC(DNSSECRData::DNSKEY(k)) if question.query_type() == RecordType::DNSKEY => {
                    if let Ok(tag) = k.calculate_key_tag() {
                        let e = t.dnskeys.entry(r.name.to_lowercase()).or_default();
                        if e.len() < 32 {
                            e.push((tag, k.zone_key()));
                        }
                    }
                }
                _ => {}
            }
        }
        if question.query_type() == RecordType::DNSKEY {
            t.dnskeys.entry(question.name().to_lowercase()).or_default();
        }
    }

    /// Notes the member that answered a query the validation used (fetched now or cached).
    fn note_answered(&self, by: Option<&Answered>) {
        let Some(by) = by else { return };
        if let Ok(mut t) = self.trace.lock()
            && t.answered.len() < MAX_ANSWERED
            && !t.answered.contains(by)
        {
            t.answered.push(by.clone());
        }
    }

    fn record_chain(&self, q: &Query, wire: &[u8]) {
        if !matches!(q.query_type(), RecordType::DNSKEY | RecordType::DS) {
            return;
        }
        if let Ok(mut t) = self.trace.lock()
            && t.chain.len() < MAX_CHAIN_EVIDENCE
            && !t
                .chain
                .iter()
                .any(|c| c.qname == q.name().to_string() && c.qtype == rtype_text(q.query_type()))
        {
            t.chain.push(ChainAnswer {
                qname: q.name().to_lowercase().to_string(),
                qtype: rtype_text(q.query_type()),
                wire: wire.to_vec(),
            });
        }
    }

    fn fail(&self, why: String) -> NetError {
        if let Ok(mut t) = self.trace.lock()
            && t.failed.is_none()
        {
            t.failed = Some(why.clone());
        }
        NetError::from(why)
    }

    /// Turns an answer into what hickory's own stack would hand the validator. `original`: the
    /// answer to the validated question (the logged wire, the fallback query's answer, or an
    /// aliased chain's target part); `of`: what it is checked as of (core.md §8): the logged
    /// wire and its parts as of its receive time, the fallback answer and its parts as of when
    /// it came (taken once), a chain answer as of now.
    fn respond(&self, q: &Query, wire: Vec<u8>, original: bool, of: Of) -> Result<DnsResponse, NetError> {
        let resp =
            DnsResponse::from_buffer(wire).map_err(|e| self.fail(format!("a malformed answer: {e}")))?;
        let at = match of {
            Of::Logged => logged_time(),
            Of::Fallback => self
                .trace
                .lock()
                .map(|mut t| *t.fallback_at.get_or_insert_with(unix_now))
                .unwrap_or_else(|_| unix_now()),
            Of::Chain => unix_now(),
        };
        self.note_message(&resp, q, of == Of::Logged, at);
        if original && let Ok(mut t) = self.trace.lock() {
            t.original = Some(resp.clone().into_message());
            t.rcode = Some(rcode_text(resp.metadata.response_code));
        }
        // hickory verifies this response next, as of `at` ([`AsOf`]).
        verify_next_as_of(at);
        DnsError::from_response(resp).map_err(NetError::from)
    }

    async fn answer(&self, q: Option<Query>) -> Result<DnsResponse, NetError> {
        let Some(q) = q else {
            return Err(NetError::from("no query in request"));
        };
        if let Some(l) = &self.logged
            && same_question(&l.0, &q)
        {
            return self.respond(&q, l.1.clone(), true, Of::Logged);
        }
        let part = self.derived.lock().ok().and_then(|mut d| d.take_for(&q));
        if let Some((wire, target)) = part {
            let of = if self.logged.is_some() {
                Of::Logged
            } else {
                Of::Fallback
            };
            return self.respond(&q, wire, target, of);
        }
        let is_fallback = self.fallback.as_ref().is_some_and(|f| same_question(f, &q));
        let key = (q.name().to_lowercase().to_string(), u16::from(q.query_type()));
        if !is_fallback && let Some((wire, by)) = self.shared.cache.get(&key) {
            self.note_answered(by.as_ref());
            self.record_chain(&q, &wire);
            return self.respond(&q, wire, false, Of::Chain);
        }
        {
            let Ok(mut t) = self.trace.lock() else {
                return Err(NetError::from("trace poisoned"));
            };
            if t.unreachable {
                return Err(NetError::from(
                    "no member of the DNSSEC audit's upstream group reachable",
                ));
            }
            if t.requests >= MAX_REQUESTS_PER_VALIDATION {
                drop(t);
                return Err(self.fail("too many requests for one validation".into()));
            }
            t.requests += 1;
        }
        // Work beyond the rate waits (core.md §8); the wait isn't the validation's own time.
        {
            let _wait = self.waits.begin();
            self.shared.limiter.acquire().await;
        }
        let charge = AdapterCharge {
            limiter: &self.shared.limiter,
            waits: &self.waits,
        };
        let (wire, by) = match self
            .shared
            .resolver
            .answer(q.name(), q.query_type(), &charge)
            .await
        {
            Ok(w) => w,
            Err(ResolveError::Unreachable(why)) => {
                if let Ok(mut t) = self.trace.lock() {
                    t.unreachable = true;
                }
                return Err(NetError::from(why));
            }
            Err(ResolveError::Failed(why)) => return Err(self.fail(why)),
        };
        self.note_answered(by.as_ref());
        let msg = Message::from_vec(&wire).map_err(|e| self.fail(format!("a malformed answer: {e}")))?;
        let rcode = msg.metadata.response_code;
        if is_fallback {
            // EDE 3 or 19 (Stale Answer, Stale NXDOMAIN Answer, RFC 8914 §4.4, §4.20).
            let stale_ede =
                |d: &[u8]| matches!(d, [hi, lo, ..] if ede_code::is_stale(u16::from_be_bytes([*hi, *lo])));
            let stale = msg.edns.as_ref().is_some_and(|e| {
                e.options()
                    .get_all(EdnsCode::from(15u16))
                    .iter()
                    .any(|o| matches!(o, hickory_net::proto::rr::rdata::opt::EdnsOption::Unknown(15, d) if stale_ede(d)))
            });
            if stale && let Ok(mut t) = self.trace.lock() {
                t.stale = true;
            }
        }
        match rcode {
            ResponseCode::NoError | ResponseCode::NXDomain => {}
            other => {
                if is_fallback && let Ok(mut t) = self.trace.lock() {
                    t.rcode = Some(rcode_text(other));
                }
                return Err(self.fail(format!("{} {}: {other}", q.name(), q.query_type())));
            }
        }
        if !is_fallback {
            self.shared.cache.put(key, wire.clone(), by, cache_ttl(&msg));
            self.record_chain(&q, &wire);
        }
        let of = if is_fallback { Of::Fallback } else { Of::Chain };
        self.respond(&q, wire, is_fallback, of)
    }
}

impl DnsHandle for Adapter {
    type Response = BoxStream<'static, Result<DnsResponse, NetError>>;
    type Runtime = AsOfRuntime;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let q = request.queries.first().cloned();
        let this = self.clone();
        Box::pin(stream::once(async move { this.answer(q).await }))
    }
}

// ---------------------------------------------------------------------------------------------
// Reading the verdict

/// The outcome of hickory's result for `query`.
fn outcome_of(result: &Result<DnsResponse, NetError>) -> (Option<Outcome>, Option<String>) {
    match result {
        Ok(m) => {
            let answers: Vec<&Record> = m
                .answers
                .iter()
                .filter(|r| r.record_type() != RecordType::RRSIG)
                .collect();
            let records: Vec<&Record> = if answers.is_empty() {
                m.authorities
                    .iter()
                    .filter(|r| r.record_type() != RecordType::RRSIG)
                    .collect()
            } else {
                answers
            };
            // hickory returned the message without records to judge: the name is provably
            // insecure (its DS lookups said so).
            let mut o = if records.is_empty() {
                Outcome::Insecure
            } else {
                Outcome::Secure
            };
            for r in records {
                o = o.worse(Outcome::of(r.proof));
            }
            (Some(o), None)
        }
        Err(NetError::Dns(DnsError::Nsec { proof, .. })) => {
            (Some(Outcome::of(*proof)), Some(format!("NSEC proof: {proof}")))
        }
        Err(e) => (None, Some(e.to_string())),
    }
}

/// The most aliases (CNAME and DNAME) a chain is followed through.
pub const MAX_ALIAS_HOPS: usize = 16;

/// One alias of a chain, validated at its own owner as a positive answer: a CNAME at the name
/// it renames, or a DNAME at an ancestor of that name (RFC 6672 §5.3.3: the DNAME authenticates
/// the CNAME synthesised from it, which is unsigned).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Hop {
    owner: Name,
    rtype: RecordType,
}

/// What a response's answer section says about its question (issue #138).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Shape {
    /// hickory judges the response as it is: no alias, or a CNAME chain ending in data.
    Plain,
    /// An alias chain judged part by part ([`parts`], [`strays`]), after hickory's judgement of
    /// the whole response: each alias at its own owner, then the chain's end as a response of
    /// its own.
    /// hickory judges a response by its question's name: it would take a CNAME at the name as
    /// the whole answer, check a target's NSEC records against the question's name, and fail a
    /// DNAME's unsigned synthesised CNAME.
    Aliased {
        hops: Vec<Hop>,
        end: End,
        /// The answer section's RRsets the parts stand for, (owner, type): the aliases, the
        /// CNAMEs a DNAME authenticates, and the data at the end.
        covered: Vec<(Name, RecordType)>,
    },
    /// NXDOMAIN whose name, or the end of its alias chain, holds data of the question's type
    /// (the rcode denies what the answer holds), or an alias whose target can't be told. Judged
    /// as hickory judges the whole response, never Secure.
    Contradicts(&'static str),
    /// An alias chain not followed to its end: a loop, or more than [`MAX_ALIAS_HOPS`] aliases.
    Unfollowed(&'static str),
}

/// How an aliased chain ends.
#[derive(Clone, Debug, PartialEq, Eq)]
enum End {
    /// Data of the question's type at this name (a chain through a DNAME).
    Data(Name),
    /// This name's denial (NXDOMAIN or NODATA).
    Denial(Name),
    /// The question's own answer is a CNAME the DNAME hop synthesises (a CNAME question).
    Synthesised,
}

/// A DNAME record's target (hickory reads DNAME as an unknown type; RFC 6672 §2.5: its target
/// is never compressed).
fn dname_target(r: &Record) -> Option<Name> {
    match &r.data {
        RData::Unknown { code, rdata } if *code == RecordType::DNAME => {
            let mut n = Name::from_bytes(&rdata.anything).ok()?;
            n.set_fqdn(true);
            Some(n.to_lowercase())
        }
        _ => None,
    }
}

/// `name` with its suffix `owner` replaced by `target` (RFC 6672 §2.2).
fn substitute(name: &Name, owner: &Name, target: &Name) -> Option<Name> {
    let keep = name.iter().count().checked_sub(owner.iter().count())?;
    let mut n = Name::from_labels(name.iter().take(keep))
        .ok()?
        .append_domain(target)
        .ok()?;
    n.set_fqdn(true);
    Some(n.to_lowercase())
}

/// The CNAME at `name` in `m`'s answer section: its target. `Err` when the answer names more
/// than one (a CNAME RRset holds a single record, RFC 2181 §10.1): no target can be told.
fn cname_at(m: &Message, name: &Name) -> Result<Option<Name>, Ambiguous> {
    let mut target: Option<Name> = None;
    for r in &m.answers {
        if let RData::CNAME(t) = &r.data
            && r.name.to_lowercase() == *name
        {
            let t = t.0.to_lowercase();
            match &target {
                Some(seen) if *seen != t => return Err(Ambiguous),
                _ => target = Some(t),
            }
        }
    }
    Ok(target)
}

/// The closest DNAME above `name` in `m`'s answer section: the name it rewrites `name` to, and
/// its owner. `Err` when that owner's DNAME RRset names more than one target (RFC 6672 §2.4: a
/// DNAME RRset holds a single record).
fn dname_above(m: &Message, name: &Name) -> Result<Option<(Name, Name)>, Ambiguous> {
    let found: Vec<(Name, Name)> = m
        .answers
        .iter()
        .filter_map(|r| {
            let owner = r.name.to_lowercase();
            let t = dname_target(r)?;
            (owner != *name && owner.zone_of(name)).then_some((owner, t))
        })
        .collect();
    let Some(deepest) = found.iter().map(|(o, _)| o.num_labels()).max() else {
        return Ok(None);
    };
    let mut at = found.into_iter().filter(|(o, _)| o.num_labels() == deepest);
    let Some((owner, target)) = at.next() else {
        return Ok(None);
    };
    if at.any(|(o, t)| o != owner || t != target) {
        return Err(Ambiguous);
    }
    Ok(substitute(name, &owner, &target).map(|s| (s, owner)))
}

/// An alias whose target can't be told ([`cname_at`], [`dname_above`]).
#[derive(Debug)]
struct Ambiguous;

const AMBIGUOUS: &str = "an alias with more than one target";

const CONTRADICTS: &str = "NXDOMAIN with an answer of the question's type";

/// Follows `m`'s alias chain from the question's name (module docs, [`Shape`]).
fn shape(query: &Query, m: &Message) -> Shape {
    let qtype = query.query_type();
    let nx = m.metadata.response_code == ResponseCode::NXDomain;
    if qtype == RecordType::ANY || !(nx || m.metadata.response_code == ResponseCode::NoError) {
        return Shape::Plain;
    }
    let mut name = query.name().to_lowercase();
    // A CNAME question: the CNAME at the name is its answer, followed no further. A DNAME above
    // the name that rewrites it to the CNAME's target authenticates it (RFC 6672 §5.3.3).
    if qtype == RecordType::CNAME {
        let (Ok(cname), Ok(dname)) = (cname_at(m, &name), dname_above(m, &name)) else {
            return Shape::Contradicts(AMBIGUOUS);
        };
        let Some(target) = cname else {
            return Shape::Plain;
        };
        if nx {
            return Shape::Contradicts(CONTRADICTS);
        }
        return match dname {
            Some((s, owner)) if s == target => Shape::Aliased {
                covered: vec![(owner.clone(), RecordType::DNAME), (name, RecordType::CNAME)],
                hops: vec![Hop {
                    owner,
                    rtype: RecordType::DNAME,
                }],
                end: End::Synthesised,
            },
            _ => Shape::Plain,
        };
    }
    let data_at = |n: &Name| {
        m.answers
            .iter()
            .any(|r| r.record_type() == qtype && r.name.to_lowercase() == *n)
    };
    let mut seen = vec![name.clone()];
    let mut hops: Vec<Hop> = Vec::new();
    let mut covered: Vec<(Name, RecordType)> = Vec::new();
    loop {
        if data_at(&name) {
            if nx {
                return Shape::Contradicts(CONTRADICTS);
            }
            if hops.iter().any(|h| h.rtype == RecordType::DNAME) {
                covered.push((name.clone(), qtype));
                return Shape::Aliased {
                    hops,
                    end: End::Data(name),
                    covered,
                };
            }
            return Shape::Plain;
        }
        let (Ok(cname), Ok(dname)) = (cname_at(m, &name), dname_above(m, &name)) else {
            return Shape::Contradicts(AMBIGUOUS);
        };
        let (next, hop) = match (cname, dname) {
            (Some(t), Some((s, owner))) if t == s => {
                // The synthesised CNAME stands on its DNAME.
                covered.push((name.clone(), RecordType::CNAME));
                (
                    t,
                    Hop {
                        owner,
                        rtype: RecordType::DNAME,
                    },
                )
            }
            (Some(t), _) => (
                t,
                Hop {
                    owner: name.clone(),
                    rtype: RecordType::CNAME,
                },
            ),
            (None, Some((s, owner))) => (
                s,
                Hop {
                    owner,
                    rtype: RecordType::DNAME,
                },
            ),
            (None, None) => break,
        };
        if seen.len() > MAX_ALIAS_HOPS {
            return Shape::Unfollowed("an alias chain longer than the 16 aliases followed");
        }
        if seen.contains(&next) {
            return Shape::Unfollowed("an alias loop");
        }
        seen.push(next.clone());
        if !hops.contains(&hop) {
            covered.push((hop.owner.clone(), hop.rtype));
            hops.push(hop);
        }
        name = next;
    }
    if hops.is_empty() {
        Shape::Plain
    } else {
        Shape::Aliased {
            hops,
            end: End::Denial(name),
            covered,
        }
    }
}

/// The zone whose authority records speak for `name`: the deepest zone, among the signers of
/// `m`'s authority section and the owners of its SOA records, that encloses `name`. A response
/// whose alias leaves its zone carries the target zone's SOA and proofs beside any proof for the
/// alias's own owner.
fn zone_for(m: &Message, name: &Name) -> Option<Name> {
    m.authorities
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(g)) => Some(g.input().signer_name.to_lowercase()),
            RData::SOA(_) => Some(r.name.to_lowercase()),
            _ => None,
        })
        .filter(|z| z.zone_of(name))
        .max_by_key(Name::num_labels)
}

/// The authority records that speak for `name` ([`zone_for`]): those its zone signed, with their
/// signatures, and the zone's unsigned records (an unsigned zone's SOA, or a record stripped of
/// its signature). `soa`: whether the zone's SOA is kept.
fn authority_for(m: &Message, name: &Name, soa: bool) -> Vec<Record> {
    let Some(zone) = zone_for(m, name) else {
        return Vec::new();
    };
    // The zone that signed a record: the signer of the RRSIGs over its owner and type. Two zones
    // sign an NSEC at a delegation point (the parent's, without SOA, and the child's apex NSEC,
    // with SOA): each NSEC goes with its own zone, whatever the order of the section.
    let signer = |r: &Record, covered: RecordType| {
        let owner = r.name.to_lowercase();
        let signers: Vec<Name> = m
            .authorities
            .iter()
            .filter_map(|s| match &s.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g))
                    if g.input().type_covered == covered && s.name.to_lowercase() == owner =>
                {
                    Some(g.input().signer_name.to_lowercase())
                }
                _ => None,
            })
            .collect();
        match (&r.data, signers.iter().any(|s| *s != signers[0])) {
            (RData::DNSSEC(DNSSECRData::NSEC(n)), true) => {
                let apex = n.type_set().contains(RecordType::SOA);
                signers.into_iter().find(|s| (*s == owner) == apex)
            }
            _ => signers.into_iter().next(),
        }
    };
    m.authorities
        .iter()
        .filter(|r| {
            let covered = match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) => {
                    return g.input().signer_name.to_lowercase() == zone
                        && (soa || g.input().type_covered != RecordType::SOA);
                }
                _ => r.record_type(),
            };
            if covered == RecordType::SOA && !soa {
                return false;
            }
            match signer(r, covered) {
                Some(s) => s == zone,
                None => zone.zone_of(&r.name),
            }
        })
        .cloned()
        .collect()
}

/// The response for `(owner, rtype)` within `m`, as a positive answer: the RRset with its
/// signatures and, when it was expanded from a wildcard, the NSEC/NSEC3 records of its zone that
/// prove no closer name exists (RFC 4035 §5.3.4; no SOA: hickory searches for the closest
/// encloser from the name).
fn positive_part(m: &Message, owner: &Name, rtype: RecordType, class: DNSClass) -> Message {
    let mut p = m.clone();
    p.metadata.response_code = ResponseCode::NoError;
    let mut q = Query::query(owner.clone(), rtype);
    q.set_query_class(class);
    p.queries = vec![q];
    p.answers = m
        .answers
        .iter()
        .filter(|r| {
            r.name.to_lowercase() == *owner
                && match &r.data {
                    RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered == rtype,
                    _ => r.record_type() == rtype,
                }
        })
        .cloned()
        .collect();
    let wildcard = p.answers.iter().any(|r| {
        matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().num_labels < owner.num_labels())
    });
    p.authorities = if wildcard {
        authority_for(m, owner, false)
            .into_iter()
            .filter(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) => {
                    matches!(g.input().type_covered, RecordType::NSEC | RecordType::NSEC3)
                }
                _ => matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3),
            })
            .collect()
    } else {
        Vec::new()
    };
    p.additionals.clear();
    p
}

/// The denial of `(target, qtype)` within `m`, as a response of its own: `m`'s rcode and the
/// authority records of the target's zone ([`authority_for`]), no answers. A DS denial is the
/// parent's: the zone above the target, whose NSEC and SOA prove it, whatever child-signed
/// records share the section.
fn denial_part(m: &Message, target: &Name, qtype: RecordType, class: DNSClass) -> Message {
    let mut p = m.clone();
    let mut q = Query::query(target.clone(), qtype);
    q.set_query_class(class);
    p.queries = vec![q];
    p.answers.clear();
    let proved_in = if qtype == RecordType::DS && !target.is_root() {
        target.base_name()
    } else {
        target.clone()
    };
    p.authorities = authority_for(m, &proved_in, true);
    p.additionals.clear();
    p
}

/// The questions and responses an aliased chain is judged by: each alias, then its end.
fn parts(query: &Query, m: &Message, hops: &[Hop], end: &End) -> Option<Vec<Part>> {
    let class = query.query_class();
    let mut out = Vec::with_capacity(hops.len() + 1);
    for h in hops {
        let r = positive_part(m, &h.owner, h.rtype, class);
        out.push(Part {
            question: r.queries.first()?.clone(),
            wire: r.to_vec().ok()?,
            target: false,
        });
    }
    let r = match end {
        End::Data(t) => positive_part(m, t, query.query_type(), class),
        End::Denial(t) => denial_part(m, t, query.query_type(), class),
        End::Synthesised => return Some(out),
    };
    out.push(Part {
        question: r.queries.first()?.clone(),
        wire: r.to_vec().ok()?,
        target: true,
    });
    Some(out)
}

/// The answer section's RRsets no part of the chain stands for, (owner, type) in order: each is
/// judged as a part of its own ([`positive_part`]), with the wildcard proof hickory asks of any
/// expanded answer RRset, so the chain's verdict covers every RRset of the answer.
fn strays(m: &Message, covered: &[(Name, RecordType)]) -> Vec<(Name, RecordType)> {
    let mut out: Vec<(Name, RecordType)> = Vec::new();
    for r in &m.answers {
        let key = (r.name.to_lowercase(), r.record_type());
        if key.1 != RecordType::RRSIG && !covered.contains(&key) && !out.contains(&key) {
            out.push(key);
        }
    }
    out
}

/// Whether any CNAME or DNAME RRset among `rrsets` names more than one target (RFC 2181 §10.1,
/// RFC 6672 §2.4: each holds a single record; the same target twice is one).
fn ambiguous_alias(m: &Message, rrsets: &[(Name, RecordType)]) -> bool {
    rrsets.iter().any(|(owner, rtype)| match *rtype {
        RecordType::CNAME => cname_at(m, owner).is_err(),
        RecordType::DNAME => {
            let mut targets = m
                .answers
                .iter()
                .filter(|r| r.name.to_lowercase() == *owner)
                .filter_map(dname_target);
            let first = targets.next();
            targets.any(|t| Some(t) != first)
        }
        _ => false,
    })
}

/// What decided a component's verdict, for the verdict's details: the proof errors hickory
/// logged while judging it, the response it judged, and the signatures it saw (an EDE's
/// timing is read from them, never from another component's).
#[derive(Default)]
struct Diag {
    kinds: Vec<String>,
    message: Option<Message>,
    /// The signatures it saw: its range of the validation's [`Trace::rrsigs`].
    sigs: Option<std::ops::Range<usize>>,
}

/// What hickory returned for a validation.
enum Looked {
    Plain(Result<DnsResponse, NetError>),
    /// An aliased chain's parts ([`Shape::Aliased`]), in order: each alias, the chain's end, then
    /// each answer RRset off the chain ([`strays`]). hickory judged the whole response first and
    /// didn't refuse it.
    Aliased(Vec<Result<DnsResponse, NetError>>),
    Contradicts(Result<DnsResponse, NetError>, &'static str),
    Unfollowed(&'static str),
}

impl Looked {
    /// The outcome, its error text, the result the verdict's details are read from, and which
    /// component decided it (an aliased chain's part, else 0): an aliased chain's first part
    /// with the worst outcome, or the first without one.
    fn verdict(
        self,
    ) -> (
        Option<Outcome>,
        Option<String>,
        Result<DnsResponse, NetError>,
        Option<usize>,
    ) {
        match self {
            Self::Plain(r) => {
                let (o, e) = outcome_of(&r);
                (o, e, r, Some(0))
            }
            Self::Contradicts(r, why) => match outcome_of(&r) {
                (Some(Outcome::Secure), _) => (Some(Outcome::Bogus), Some(why.into()), r, Some(0)),
                (o, e) => (o, e, r, Some(0)),
            },
            Self::Unfollowed(why) => (
                Some(Outcome::Indeterminate),
                Some(why.into()),
                Err(NetError::from(why.to_string())),
                None,
            ),
            Self::Aliased(results) => {
                let judged: Vec<(Option<Outcome>, Option<String>)> = results.iter().map(outcome_of).collect();
                let pick = judged.iter().position(|(o, _)| o.is_none()).or_else(|| {
                    let worst = judged.iter().filter_map(|(o, _)| *o).reduce(Outcome::worse)?;
                    judged.iter().position(|(o, _)| *o == Some(worst))
                });
                match pick {
                    Some(i) => {
                        let (o, e) = judged.into_iter().nth(i).unwrap_or_default();
                        let r = results
                            .into_iter()
                            .nth(i)
                            .unwrap_or_else(|| Err(NetError::from("no part")));
                        (o, e, r, Some(i))
                    }
                    None => (None, Some("no part".into()), Err(NetError::from("no part")), None),
                }
            }
        }
    }
}

/// A zone as verdicts and `dnssec_bogus` name it: lowercase without the trailing dot, the root
/// as `.` (`super::bogus_zone`).
fn zone_text(name: &str) -> String {
    match name.trim_end_matches('.') {
        "" => ".".into(),
        z => z.to_ascii_lowercase(),
    }
}

/// The zone named in a hickory proof error (`no dnskey was found: example.`, …).
fn zone_in_kind(kind: &str) -> Option<String> {
    for p in [
        "no dnskey was found: ",
        "ds record exists, but no dnskey: ",
        "dnskey has no ds: ",
        "ds record should exist: ",
        "dnskey revoked: ",
        "dnskey insecure: ",
        "not a zone signing key: ",
        "dnskey and rrset failed to verify: ",
    ] {
        if let Some(rest) = kind.find(p).map(|i| &kind[i + p.len()..]) {
            let name = rest.split([',', ' ']).next().unwrap_or("").trim();
            if !name.is_empty() {
                return Some(zone_text(name));
            }
        }
    }
    None
}

/// The RFC 8914 code 1.1.1.1 would return for a Bogus outcome (core.md §8), from hickory's proof
/// error and the signatures of what failed, each with the time it was checked against. hickory's
/// error kinds that RFC 8914 tells apart:
///
/// | hickory's proof error | code |
/// |---|---|
/// | `rrsigs are not present` | 10 RRSIGs Missing |
/// | `no dnskey was found`, `ds record exists, but no dnskey`, `dnskey has no ds` (no DNSKEY matches the parent's DS) | 9 DNSKEY Missing, or 7 / 8 when a signature of what failed was expired / not yet valid at its time |
/// | `not a zone signing key` (the key lacks the Zone Key bit) | 11 No Zone Key Bit Set |
/// | `ds record should exist` without NSEC/NSEC3 in the answer | 12 NSEC Missing |
/// | an NSEC proof that fails with no NSEC/NSEC3 in the answer | 12 NSEC Missing |
/// | a signature that didn't verify, or any other error, when a signature of what failed was expired / not yet valid at its time | 7 Signature Expired / 8 Signature Not Yet Valid |
/// | everything else (revoked or insecure keys, algorithm mismatch, bad crypto, a bad denial) | 6 DNSSEC Bogus |
///
/// Codes 1 and 2 (unsupported DNSKEY algorithm, unsupported DS digest) never apply: hickory
/// proves those answers Insecure, not Bogus.
pub fn ede_for(kind: Option<&str>, nsec_error: bool, had_nsec: bool, sigs: &[SigWindow]) -> u16 {
    const DNSSEC_BOGUS: u16 = 6;
    const SIG_EXPIRED: u16 = 7;
    const SIG_NOT_YET_VALID: u16 = 8;
    const DNSKEY_MISSING: u16 = 9;
    const RRSIGS_MISSING: u16 = 10;
    const NO_ZONE_KEY_BIT: u16 = 11;
    const NSEC_MISSING: u16 = 12;
    let timing = || {
        if sigs.iter().any(|s| s.expiration < s.at) {
            Some(SIG_EXPIRED)
        } else if sigs.iter().any(|s| s.inception > s.at) {
            Some(SIG_NOT_YET_VALID)
        } else {
            None
        }
    };
    match kind {
        Some(k) if k.contains("rrsigs are not present") => RRSIGS_MISSING,
        // Keys that were there but whose signature wasn't valid at its time (a DNSKEY RRset
        // judged as of an answer's receive time, issue #138) are a signature's timing.
        Some(k)
            if k.contains("no dnskey was found")
                || k.contains("ds record exists, but no dnskey")
                || k.contains("dnskey has no ds") =>
        {
            timing().unwrap_or(DNSKEY_MISSING)
        }
        Some(k) if k.contains("not a zone signing key") => NO_ZONE_KEY_BIT,
        Some(k) if k.contains("ds record should exist") => {
            if had_nsec {
                DNSSEC_BOGUS
            } else {
                NSEC_MISSING
            }
        }
        Some(_) => timing().unwrap_or(DNSSEC_BOGUS),
        None if nsec_error && !had_nsec => NSEC_MISSING,
        None => timing().unwrap_or(DNSSEC_BOGUS),
    }
}

/// The RRset a proof error names as unverified (`rrsigs were not able to be verified: NAME, type:
/// TYPE`), if any.
fn unverified_rrset(kind: &str) -> Option<(Name, RecordType)> {
    const P: &str = "rrsigs were not able to be verified: ";
    let rest = &kind[kind.find(P)? + P.len()..];
    let (name, rest) = rest.split_once(", type: ")?;
    let ty = rest.split([' ', ':', ',']).next()?;
    Some((Name::from_ascii(name).ok()?.to_lowercase(), ty.parse().ok()?))
}

/// The time cell `[lo, hi)` around `t` that the boundaries leave.
fn cell(bounds: &[u64], t: u64) -> (u64, u64) {
    let lo = bounds.iter().copied().filter(|b| *b <= t).max().unwrap_or(0);
    let hi = bounds
        .iter()
        .copied()
        .filter(|b| *b > t)
        .min()
        .unwrap_or(u64::MAX);
    (lo, hi)
}

/// Verdicts per answer id with the time cells they hold for (crypto reused by answer id) and
/// when they were found.
type MemoMap = HashMap<String, Vec<((u64, u64), Instant, Verdict)>>;

/// The longest a memoized verdict is reused: the chain it was found with is checked as of when
/// it was used, and a chain answer is cached no longer than this either.
pub const MEMO_MAX_AGE: Duration = Duration::from_secs(CHAIN_CACHE_MAX_TTL as u64);

/// Verdicts reused by answer id.
#[derive(Default)]
pub struct CryptoMemo {
    inner: Mutex<(MemoMap, VecDeque<String>)>,
}

impl CryptoMemo {
    /// A verdict for receive time `t` found earlier: `t` in its cell, the chain's signatures
    /// still in theirs now, and found within [`MEMO_MAX_AGE`].
    pub fn get(&self, answer_id: &str, t: u64) -> Option<Verdict> {
        let now = unix_now();
        let g = self.inner.lock().ok()?;
        g.0.get(answer_id)?
            .iter()
            .find(|((lo, hi), found, v)| {
                *lo <= t
                    && t < *hi
                    && v.chain_cell.0 <= now
                    && now < v.chain_cell.1
                    && found.elapsed() < MEMO_MAX_AGE
            })
            .map(|(_, _, v)| Verdict {
                reused: true,
                requests: 0,
                ..v.clone()
            })
    }

    /// Keeps a verdict a validation found.
    pub fn put(&self, answer_id: &str, v: &Verdict) {
        if v.retry() || v.unreachable {
            return;
        }
        let Ok(mut g) = self.inner.lock() else { return };
        let list = g.0.entry(answer_id.to_string()).or_default();
        let new = list.is_empty();
        list.retain(|(_, found, _)| found.elapsed() < MEMO_MAX_AGE);
        if list.len() < 8 {
            // Bounded (README §2): the chain answers stay with the first verdict's evidence.
            let kept = Verdict {
                chain: Vec::new(),
                ..v.clone()
            };
            list.push((v.cell, Instant::now(), kept));
        }
        if new {
            g.1.push_back(answer_id.to_string());
        }
        while g.0.len() > MEMO_ANSWERS {
            let Some(old) = g.1.pop_front() else { break };
            g.0.remove(&old);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.0.clear();
            g.1.clear();
        }
    }
}

/// What to validate.
pub enum Subject<'a> {
    /// A logged answer: its question and wire, its own records checked as of `as_of` (its
    /// `received_at`), the chain as of now.
    Logged { query: Query, wire: &'a [u8] },
    /// Core's own query (fallback), validated as of now.
    Fallback { query: Query },
}

/// Parses a log-text name (`\DDD` escapes, api.md §5) into a fully qualified, lowercase name.
/// The root is `""` in log text (`picket_wire::name`) and `.` when written out; both parse.
pub fn parse_name(text: &str) -> Option<Name> {
    if text.is_empty() || text == "." {
        return Some(Name::root());
    }
    if text.len() > 1100 {
        return None;
    }
    let text = text.strip_suffix('.').unwrap_or(text);
    let mut labels: Vec<Vec<u8>> = vec![Vec::new()];
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let digits = b.get(i + 1..i + 4)?;
                if !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let v: u16 = std::str::from_utf8(digits).ok()?.parse().ok()?;
                labels.last_mut()?.push(u8::try_from(v).ok()?);
                i += 4;
            }
            b'.' => {
                labels.push(Vec::new());
                i += 1;
            }
            c => {
                labels.last_mut()?.push(c);
                i += 1;
            }
        }
    }
    if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return None;
    }
    let mut n = Name::from_labels(labels.iter().map(|l| l.as_slice())).ok()?;
    n.set_fqdn(true);
    Some(n.to_lowercase())
}

/// Parses a log-text qtype (`A`, `AAAA`, `TYPE65`).
pub fn parse_qtype(text: &str) -> Option<RecordType> {
    if let Some(n) = text.strip_prefix("TYPE") {
        return n.parse::<u16>().ok().map(RecordType::from);
    }
    text.parse::<RecordType>().ok()
}

/// Validates one subject (core.md §8).
pub async fn validate(shared: &Shared, subject: Subject<'_>, as_of: u64) -> Verdict {
    let (query, logged, fallback) = match subject {
        Subject::Logged { query, wire } => (query.clone(), Some(Arc::new((query, wire.to_vec()))), None),
        Subject::Fallback { query } => (query.clone(), None, Some(query)),
    };
    // A logged answer's alias chain is read from its wire, a fallback answer's once it came.
    let logged_msg = logged.as_ref().and_then(|l| Message::from_vec(&l.1).ok());
    let trace = Arc::new(Mutex::new(Trace::default()));
    let waits = Arc::new(RateWaits::default());
    let derived: Derived = Arc::default();
    let adapter = Adapter {
        shared: shared.clone(),
        logged,
        fallback,
        derived: derived.clone(),
        trace: trace.clone(),
        waits: waits.clone(),
    };
    // One validator, and so one validation cache, per component (issue #138): hickory's cache
    // keys a proof by its query, not by the time it was judged against, so a chain proof judged
    // as of now must never stand in for a part judged as of the response's time.
    let fresh = || {
        DnssecDnsHandle::with_trust_anchor(adapter.clone(), shared.anchors.clone()).validation_cache_size(64)
    };
    let captured: Arc<Mutex<Vec<String>>> = Arc::default();
    let opts = DnsRequestOptions::default();
    // hickory judges the whole response first (its response-wide checks, a fallback answer's
    // fetch); an aliased chain is then judged part by part ([`Shape::Aliased`]). Each
    // component's proof errors are kept apart, so the verdict's details are those of the
    // component that decided it ([`Diag`]).
    let fut = {
        let (fresh, query, trace, captured) = (&fresh, query.clone(), trace.clone(), captured.clone());
        async move {
            let kinds = || {
                captured
                    .lock()
                    .map(|mut g| std::mem::take(&mut *g))
                    .unwrap_or_default()
            };
            let sigs_seen = || trace.lock().map(|t| t.rrsigs.len()).unwrap_or(0);
            let whole = fresh().lookup(query.clone(), opts).first_answer().await;
            let fetched = match &logged_msg {
                Some(_) => None,
                None => trace.lock().ok().and_then(|t| t.original.clone()),
            };
            let whole_diag = Diag {
                kinds: kinds(),
                message: logged_msg.clone().or_else(|| fetched.clone()),
                sigs: Some(0..sigs_seen()),
            };
            let Some(m) = logged_msg.as_ref().or(fetched.as_ref()) else {
                return (Looked::Plain(whole), vec![whole_diag]);
            };
            // A response hickory refused as a whole (a foreign class, say) stays refused.
            if matches!(&whole, Err(e) if !matches!(e, NetError::Dns(DnsError::Nsec { .. }))) {
                return (Looked::Plain(whole), vec![whole_diag]);
            }
            match shape(&query, m) {
                Shape::Plain => (Looked::Plain(whole), vec![whole_diag]),
                Shape::Contradicts(why) => (Looked::Contradicts(whole, why), vec![whole_diag]),
                Shape::Unfollowed(why) => (Looked::Unfollowed(why), Vec::new()),
                Shape::Aliased { hops, end, covered } => {
                    let strays = strays(m, &covered);
                    // An alias off the chain names one target too, or the answer is never Secure.
                    if ambiguous_alias(m, &strays) {
                        return (Looked::Contradicts(whole, AMBIGUOUS), vec![whole_diag]);
                    }
                    if strays.len() > MAX_ALIAS_HOPS {
                        return (
                            Looked::Unfollowed("more answer RRsets off the alias chain than are judged"),
                            Vec::new(),
                        );
                    }
                    let Some(mut parts) = parts(&query, m, &hops, &end) else {
                        return (
                            Looked::Plain(Err(NetError::from("the alias chain can't be written"))),
                            Vec::new(),
                        );
                    };
                    for (owner, rtype) in &strays {
                        let r = positive_part(m, owner, *rtype, query.query_class());
                        let (Some(question), Ok(wire)) = (r.queries.first().cloned(), r.to_vec()) else {
                            return (
                                Looked::Plain(Err(NetError::from("the answer can't be written"))),
                                Vec::new(),
                            );
                        };
                        parts.push(Part {
                            question,
                            wire,
                            target: false,
                        });
                    }
                    let asked: Vec<(Query, Option<Message>)> = parts
                        .iter()
                        .map(|p| (p.question.clone(), Message::from_vec(&p.wire).ok()))
                        .collect();
                    if let Ok(mut d) = derived.lock() {
                        d.parts = parts;
                    }
                    let mut results = Vec::with_capacity(asked.len());
                    let mut diags = Vec::with_capacity(asked.len());
                    for (q, message) in asked {
                        let from = sigs_seen();
                        if let Ok(mut d) = derived.lock() {
                            d.start(&q);
                        }
                        results.push(fresh().lookup(q, opts).first_answer().await);
                        diags.push(Diag {
                            kinds: kinds(),
                            message,
                            sigs: Some(from..sigs_seen()),
                        });
                    }
                    (Looked::Aliased(results), diags)
                }
            }
        }
    };
    let fut = tracing::instrument::WithSubscriber::with_subscriber(fut, capture_dispatch());
    let times = Arc::new(AsOf {
        logged: as_of,
        next: AtomicU64::new(as_of),
    });
    let fut = CAPTURED.scope(captured.clone(), AS_OF.scope(times, fut));
    // The timeout bounds the validation's own work and requests: time spent waiting for rate
    // tokens moves the deadline (core.md §8: work beyond the rate waits).
    let mut fut = std::pin::pin!(fut);
    let mut deadline = tokio::time::Instant::now() + VALIDATION_TIMEOUT;
    let mut credited = Duration::ZERO;
    let result = loop {
        match tokio::time::timeout_at(deadline, fut.as_mut()).await {
            Ok(r) => break r,
            Err(_) => {
                let waited = waits.total();
                let extra = waited.saturating_sub(credited);
                if extra.is_zero() {
                    break (
                        Looked::Plain(Err(NetError::from("the validation timed out"))),
                        Vec::new(),
                    );
                }
                credited = waited;
                deadline += extra;
            }
        }
    };
    let (looked, diags) = result;
    let (outcome, err_text, result, decided) = looked.verdict();
    let mut t = std::mem::take(&mut *trace.lock().unwrap_or_else(|p| p.into_inner()));
    // The deciding component's proof errors and response; else whatever the validation saw.
    let diag = decided.and_then(|i| diags.into_iter().nth(i)).unwrap_or_default();
    let kinds = if diag.kinds.is_empty() && diag.message.is_none() {
        captured.lock().map(|g| g.clone()).unwrap_or_default()
    } else {
        diag.kinds
    };
    let mut v = Verdict {
        chain: std::mem::take(&mut t.chain),
        answered: std::mem::take(&mut t.answered),
        failed: t.failed.clone(),
        unreachable: t.unreachable,
        stale: t.stale,
        requests: t.requests,
        rcode: t.rcode.clone(),
        cell: cell(&t.bounds, as_of),
        chain_cell: cell(&t.chain_bounds, unix_now()),
        ..Verdict::default()
    };
    if v.unreachable {
        return v;
    }
    if outcome.is_none() && v.failed.is_none() {
        v.failed = err_text.clone();
    }
    v.outcome = outcome;
    if matches!(outcome, Some(Outcome::Bogus) | Some(Outcome::Indeterminate)) {
        let kind = kinds
            .iter()
            .find(|k| !k.contains("ds record does not exist"))
            .cloned();
        v.proof = kind.clone().or(err_text.clone());
        let nsec_error = matches!(result, Err(NetError::Dns(DnsError::Nsec { .. })));
        let original = diag.message.as_ref().or(t.original.as_ref());
        let had_nsec = original.is_some_and(|m| {
            m.authorities
                .iter()
                .any(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3))
        });
        // The signatures of what failed: those of the RRset hickory's error names, else those
        // covering the Bogus records of the result, else every signature the validation saw.
        let bogus: Vec<(Name, RecordType)> = match &result {
            Ok(m) => m
                .answers
                .iter()
                .chain(m.authorities.iter())
                .filter(|r| r.proof == Proof::Bogus && r.record_type() != RecordType::RRSIG)
                .map(|r| (r.name.to_lowercase(), r.record_type()))
                .collect(),
            _ => vec![],
        };
        // The deciding component's signatures; every one the validation saw when none decided.
        let seen: &[SigSeen] = match &diag.sigs {
            Some(r) => t.rrsigs.get(r.clone()).unwrap_or_default(),
            None => &t.rrsigs,
        };
        let named = kind.as_deref().and_then(unverified_rrset);
        let mut covering: Vec<&SigSeen> = match &named {
            Some((n, ty)) => seen
                .iter()
                .filter(|s| s.covered == *ty && s.owner == *n)
                .collect(),
            None => vec![],
        };
        if covering.is_empty() {
            covering = seen
                .iter()
                .filter(|s| bogus.iter().any(|(_, bt)| *bt == s.covered))
                .collect();
        }
        let windows: Vec<SigWindow> = if covering.is_empty() {
            seen.iter().map(|s| s.window).collect()
        } else {
            covering.iter().map(|s| s.window).collect()
        };
        if outcome == Some(Outcome::Bogus) {
            v.ede = Some(ede_for(kind.as_deref(), nsec_error, had_nsec, &windows));
        }
        // The broken zone: named by a chain error, else the signer of what failed, else the
        // zone of the negative answer's SOA (core.md §8: keyed on the name when it can't be told).
        v.zone = kind
            .as_deref()
            .and_then(zone_in_kind)
            .or_else(|| covering.first().map(|s| zone_text(&s.signer.to_string())))
            .or_else(|| {
                original.and_then(|m| {
                    m.authorities
                        .iter()
                        .find(|r| r.record_type() == RecordType::SOA)
                        .map(|r| zone_text(&r.name.to_string()))
                })
            })
            .filter(|z| !z.is_empty());
        // hickory reports a zone whose DNSKEYs all lack the Zone Key bit as having no DNSKEY
        // (their signatures can't verify, so none counts): with keys fetched for that zone and
        // none a zone key, it is No Zone Key Bit Set (11) (RFC 8914 §4.12).
        if v.ede == Some(9)
            && let Some(z) = v.zone.as_deref()
            && let Some(keys) = t
                .dnskeys
                .iter()
                .find(|(n, _)| zone_text(&n.to_string()) == z)
                .map(|(_, k)| k)
            && !keys.is_empty()
            && keys.iter().all(|(_, zone)| !zone)
        {
            v.ede = Some(11);
        }
        // hickory drops the per-key reason a signature failed (it reports the RRset as
        // unverified), so the keys fetched tell the codes apart: no key with the tag the failed
        // signature names is DNSKEY Missing (9); only keys without the Zone Key bit, No Zone Key
        // Bit Set (11) (RFC 8914 §4.10, §4.12).
        if v.ede == Some(6)
            && let Some(sig) = covering.first().copied().or_else(|| seen.first())
            && let Some(keys) = t.dnskeys.get(&sig.signer)
        {
            let same_tag: Vec<bool> = keys
                .iter()
                .filter(|(tag, _)| *tag == sig.key_tag)
                .map(|(_, zone)| *zone)
                .collect();
            if same_tag.is_empty() {
                v.ede = Some(9);
                v.zone.get_or_insert_with(|| zone_text(&sig.signer.to_string()));
            } else if same_tag.iter().all(|zone| !zone) {
                v.ede = Some(11);
                v.zone.get_or_insert_with(|| zone_text(&sig.signer.to_string()));
            }
        }
    }
    v
}

/// The question of a subject.
pub fn question(qname: &Name, qtype: RecordType) -> Query {
    let mut q = Query::query(qname.clone(), qtype);
    q.set_query_class(DNSClass::IN);
    q
}

/// RRSIG times as seen, for tests.
pub fn rrsig_window(sig: &RRSIG) -> (u64, u64) {
    let i = sig.input();
    (
        u64::from(i.sig_inception.get()),
        u64::from(i.sig_expiration.get()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_net::proto::dnssec::rdata::{NSEC, SigInput};
    use hickory_net::proto::dnssec::{Algorithm, Proof};
    use hickory_net::proto::op::{MessageType, OpCode};
    use hickory_net::proto::rr::SerialNumber;
    use hickory_net::proto::rr::rdata::{A, CNAME, NULL, SOA};
    use hickory_net::proto::serialize::binary::BinEncodable;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn r(owner: &str, data: RData) -> Record {
        Record::from_rdata(n(owner), 300, data)
    }

    fn cname(owner: &str, target: &str) -> Record {
        r(owner, RData::CNAME(CNAME(n(target))))
    }

    fn dname(owner: &str, target: &str) -> Record {
        r(
            owner,
            RData::Unknown {
                code: RecordType::DNAME,
                rdata: NULL::with(n(target).to_bytes().unwrap()),
            },
        )
    }

    fn a(owner: &str) -> Record {
        r(owner, RData::A(A::new(192, 0, 2, 1)))
    }

    /// An RRSIG (no signature: these tests read structure only) over `covered` at `owner`.
    fn sig(owner: &str, covered: RecordType, signer: &str, labels: u8) -> Record {
        let input = SigInput {
            type_covered: covered,
            algorithm: Algorithm::ED25519,
            num_labels: labels,
            original_ttl: 300,
            sig_expiration: SerialNumber::new(0),
            sig_inception: SerialNumber::new(0),
            key_tag: 1,
            signer_name: n(signer),
        };
        r(
            owner,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![1]))),
        )
    }

    fn soa(zone: &str) -> Record {
        r(
            zone,
            RData::SOA(SOA::new(n("ns.test."), n("h.test."), 1, 1, 1, 1, 1)),
        )
    }

    fn nsec(owner: &str, next: &str) -> Record {
        r(
            owner,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n(next), [RecordType::A]))),
        )
    }

    fn msg(qname: &str, qtype: RecordType, rcode: ResponseCode, answers: Vec<Record>) -> (Query, Message) {
        let q = question(&n(qname), qtype);
        let mut m = Message::new(1, MessageType::Response, OpCode::Query);
        m.add_query(q.clone());
        m.metadata.response_code = rcode;
        m.answers = answers;
        (q, m)
    }

    fn hop(owner: &str, rtype: RecordType) -> Hop {
        Hop {
            owner: n(owner),
            rtype,
        }
    }

    /// Issue #138: how an answer section reads, from its structure alone (pure classification:
    /// no signature is checked here).
    #[test]
    fn alias_chains_take_their_shape() {
        use RecordType::{A as TA, AAAA, CNAME as TC, DNAME as TD};
        use ResponseCode::{NXDomain, NoError, ServFail};
        let shape_of = |qname, qtype, rcode, answers| {
            let (q, m) = msg(qname, qtype, rcode, answers);
            shape(&q, &m)
        };
        // An aliased chain's parts and the RRsets they stand for.
        let aliased = |s: Shape| match s {
            Shape::Aliased { hops, end, covered } => (hops, end, covered),
            other => panic!("not aliased: {other:?}"),
        };
        let cov = |o: &str, t: RecordType| (n(o), t);
        // Data at the name, or at the end of a CNAME chain: hickory's own judgement.
        assert_eq!(shape_of("a.test.", TA, NoError, vec![a("a.test.")]), Shape::Plain);
        assert_eq!(
            shape_of(
                "a.test.",
                TA,
                NoError,
                vec![cname("a.test.", "b.test."), a("b.test.")]
            ),
            Shape::Plain
        );
        // No alias, or any rcode hickory judges.
        assert_eq!(shape_of("a.test.", TA, NXDomain, vec![]), Shape::Plain);
        assert_eq!(
            shape_of("a.test.", TA, ServFail, vec![cname("a.test.", "b.test.")]),
            Shape::Plain
        );
        // A CNAME question: its CNAME is the answer (hickory's judgement), unless a DNAME above
        // synthesised it; NXDOMAIN beside it is a contradiction.
        assert_eq!(
            shape_of("a.test.", TC, NoError, vec![cname("a.test.", "b.test.")]),
            Shape::Plain
        );
        assert_eq!(
            aliased(shape_of(
                "x.d.test.",
                TC,
                NoError,
                vec![dname("d.test.", "o.test."), cname("x.d.test.", "x.o.test.")]
            )),
            (
                vec![hop("d.test.", TD)],
                End::Synthesised,
                vec![cov("d.test.", TD), cov("x.d.test.", TC)]
            )
        );
        assert_eq!(
            shape_of(
                "x.d.test.",
                TC,
                NoError,
                vec![dname("d.test.", "o.test."), cname("x.d.test.", "elsewhere.test.")]
            ),
            Shape::Plain
        );
        assert!(matches!(
            shape_of("a.test.", TC, NXDomain, vec![cname("a.test.", "b.test.")]),
            Shape::Contradicts(_)
        ));
        // A chain ending without data: each alias, then the target's denial.
        assert_eq!(
            shape_of(
                "A.test.",
                TA,
                NXDomain,
                vec![cname("a.test.", "B.test."), cname("b.test.", "c.test.")]
            ),
            Shape::Aliased {
                hops: vec![hop("a.test.", TC), hop("b.test.", TC)],
                end: End::Denial(n("c.test.")),
                covered: vec![cov("a.test.", TC), cov("b.test.", TC)],
            }
        );
        // The rcode contradicts the data.
        assert!(matches!(
            shape_of("a.test.", TA, NXDomain, vec![a("a.test.")]),
            Shape::Contradicts(_)
        ));
        assert!(matches!(
            shape_of(
                "a.test.",
                TA,
                NXDomain,
                vec![cname("a.test.", "b.test."), a("b.test.")]
            ),
            Shape::Contradicts(_)
        ));
        // NODATA for another type at the end of the chain is a denial.
        assert!(matches!(
            shape_of(
                "a.test.",
                AAAA,
                NoError,
                vec![cname("a.test.", "b.test."), a("b.test.")]
            ),
            Shape::Aliased {
                end: End::Denial(_),
                ..
            }
        ));
        // A DNAME authenticates the CNAME synthesised from it; a CNAME that doesn't follow it is
        // judged at its own owner; a DNAME without its CNAME still rewrites the name.
        assert_eq!(
            shape_of(
                "x.d.test.",
                TA,
                NXDomain,
                vec![dname("d.test.", "o.test."), cname("x.d.test.", "x.o.test.")]
            ),
            Shape::Aliased {
                hops: vec![hop("d.test.", TD)],
                end: End::Denial(n("x.o.test.")),
                covered: vec![cov("x.d.test.", TC), cov("d.test.", TD)],
            }
        );
        assert_eq!(
            shape_of(
                "x.d.test.",
                TA,
                NXDomain,
                vec![dname("d.test.", "o.test."), cname("x.d.test.", "elsewhere.test.")]
            ),
            Shape::Aliased {
                hops: vec![hop("x.d.test.", TC)],
                end: End::Denial(n("elsewhere.test.")),
                covered: vec![cov("x.d.test.", TC)],
            }
        );
        assert_eq!(
            shape_of(
                "x.d.test.",
                TA,
                NoError,
                vec![dname("d.test.", "o.test."), a("x.o.test.")]
            ),
            Shape::Aliased {
                hops: vec![hop("d.test.", TD)],
                end: End::Data(n("x.o.test.")),
                covered: vec![cov("d.test.", TD), cov("x.o.test.", TA)],
            }
        );
        // The chain is followed through MAX_ALIAS_HOPS aliases and ends there; one more is not
        // followed, nor is a loop.
        let chain = |len: usize| {
            (0..len)
                .map(|i| cname(&format!("h{i}.test."), &format!("h{}.test.", i + 1)))
                .collect::<Vec<_>>()
        };
        match shape_of("h0.test.", TA, NXDomain, chain(MAX_ALIAS_HOPS)) {
            Shape::Aliased { hops, end, .. } => {
                assert_eq!(hops.len(), MAX_ALIAS_HOPS);
                assert_eq!(end, End::Denial(n(&format!("h{MAX_ALIAS_HOPS}.test."))));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            shape_of("h0.test.", TA, NXDomain, chain(MAX_ALIAS_HOPS + 1)),
            Shape::Unfollowed(_)
        ));
        assert!(matches!(
            shape_of(
                "a.test.",
                TA,
                NoError,
                vec![cname("a.test.", "b.test."), cname("b.test.", "a.test.")]
            ),
            Shape::Unfollowed(_)
        ));
    }

    /// Issue #138: a part's authority records are its own zone's: the deepest zone among the
    /// section's signers and SOA owners that encloses the name.
    #[test]
    fn parts_take_their_own_zones_authority_records() {
        let (_, mut m) = msg(
            "x.wild.test.",
            RecordType::A,
            ResponseCode::NXDomain,
            vec![
                cname("x.wild.test.", "gone.other.test."),
                sig("x.wild.test.", RecordType::CNAME, "test.", 2),
            ],
        );
        m.authorities = vec![
            nsec("*.wild.test.", "www.test."),
            sig("*.wild.test.", RecordType::NSEC, "test.", 3),
            soa("other.test."),
            sig("other.test.", RecordType::SOA, "other.test.", 2),
            nsec("ab.other.test.", "www.other.test."),
            sig("ab.other.test.", RecordType::NSEC, "other.test.", 3),
        ];
        let owners = |rs: &[Record]| {
            rs.iter()
                .map(|r| (r.name.to_string(), r.record_type()))
                .collect::<Vec<_>>()
        };
        // The target's denial: other.test.'s SOA and NSEC with their signatures.
        let d = denial_part(&m, &n("gone.other.test."), RecordType::A, DNSClass::IN);
        assert_eq!(d.metadata.response_code, ResponseCode::NXDomain);
        assert!(d.answers.is_empty());
        assert_eq!(owners(&d.authorities), owners(&m.authorities[2..]));
        // The wildcard-expanded alias: NOERROR, its RRset, and test.'s NSEC (no SOA).
        let p = positive_part(&m, &n("x.wild.test."), RecordType::CNAME, DNSClass::IN);
        assert_eq!(p.metadata.response_code, ResponseCode::NoError);
        assert_eq!(owners(&p.answers), owners(&m.answers));
        assert_eq!(owners(&p.authorities), owners(&m.authorities[..2]));
        // An alias not expanded from a wildcard carries no proof.
        m.answers[1] = sig("x.wild.test.", RecordType::CNAME, "test.", 3);
        assert!(
            positive_part(&m, &n("x.wild.test."), RecordType::CNAME, DNSClass::IN)
                .authorities
                .is_empty()
        );
        // An unsigned zone's SOA speaks for its names; a zone with nothing in the section, none.
        m.authorities = vec![soa("unsigned.test.")];
        assert_eq!(authority_for(&m, &n("gone.unsigned.test."), true).len(), 1);
        assert!(authority_for(&m, &n("gone.test."), true).is_empty());
    }

    fn judged(proofs: &[Proof]) -> Result<DnsResponse, NetError> {
        let mut m = Message::new(1, MessageType::Response, OpCode::Query);
        for p in proofs {
            let mut rec = a("a.test.");
            rec.proof = *p;
            m.answers.push(rec);
        }
        DnsResponse::from_message(m).map_err(|e| NetError::from(e.to_string()))
    }

    /// Issue #138: an aliased chain's verdict is its worst part, read from (and diagnosed by)
    /// the first part that has it; a part without a verdict leaves none; a contradicted or
    /// ambiguous answer is never Secure.
    #[test]
    fn aliased_verdicts_take_the_worst_part() {
        let (o, _, r, i) = Looked::Aliased(vec![
            judged(&[Proof::Secure]),
            judged(&[Proof::Bogus]),
            judged(&[Proof::Insecure]),
            judged(&[Proof::Bogus, Proof::Bogus]),
        ])
        .verdict();
        assert_eq!(
            (o, i),
            (Some(Outcome::Bogus), Some(1)),
            "the first Bogus part decides"
        );
        assert_eq!(r.unwrap().answers.len(), 1);
        let (o, _, _, i) =
            Looked::Aliased(vec![judged(&[Proof::Secure]), judged(&[Proof::Insecure])]).verdict();
        assert_eq!((o, i), (Some(Outcome::Insecure), Some(1)));
        let (o, e, _, i) =
            Looked::Aliased(vec![judged(&[Proof::Bogus]), Err(NetError::from("timed out"))]).verdict();
        assert_eq!((o, e.as_deref(), i), (None, Some("timed out"), Some(1)));
        let (o, _, _, i) = Looked::Contradicts(judged(&[Proof::Secure]), "x").verdict();
        assert_eq!((o, i), (Some(Outcome::Bogus), Some(0)));
        let (o, _, _, _) = Looked::Contradicts(judged(&[Proof::Insecure]), "x").verdict();
        assert_eq!(o, Some(Outcome::Insecure));
        let (o, _, _, i) = Looked::Unfollowed("x").verdict();
        assert_eq!((o, i), (Some(Outcome::Indeterminate), None));
    }

    /// Issue #138: every answer RRset off the chain is a part of its own, once.
    #[test]
    fn answer_rrsets_off_the_chain_are_parts() {
        let (_, m) = msg(
            "a.test.",
            RecordType::A,
            ResponseCode::NXDomain,
            vec![
                cname("a.test.", "b.test."),
                sig("a.test.", RecordType::CNAME, "test.", 2),
                a("c.test."),
                sig("c.test.", RecordType::A, "test.", 1),
                a("c.test."),
            ],
        );
        assert_eq!(
            strays(&m, &[(n("a.test."), RecordType::CNAME)]),
            vec![(n("c.test."), RecordType::A)]
        );
        assert!(
            strays(
                &m,
                &[(n("a.test."), RecordType::CNAME), (n("c.test."), RecordType::A)]
            )
            .is_empty()
        );
    }

    /// Issue #138: a part answers only its own lookup's first request; a chain lookup for the
    /// same question during it (a stray DNSKEY RRset's name, say) goes to the chain.
    #[test]
    fn a_part_answers_only_its_own_lookup() {
        let q = question(&n("test."), RecordType::DNSKEY);
        let other = question(&n("a.test."), RecordType::CNAME);
        let mut p = Parts {
            parts: vec![Part {
                question: q.clone(),
                wire: vec![1],
                target: false,
            }],
            active: None,
        };
        assert_eq!(p.take_for(&q), None, "no lookup of it running: a chain request");
        p.start(&q);
        assert_eq!(p.take_for(&other), None);
        assert_eq!(p.take_for(&q), Some((vec![1], false)), "the lookup's own request");
        assert_eq!(p.take_for(&q), None, "the chain lookup during it");
    }

    /// Issue #138: an alias off the followed chain that names more than one target makes the
    /// answer ambiguous; the same target twice doesn't.
    #[test]
    fn ambiguous_aliases_off_the_chain_are_found() {
        let (_, m) = msg(
            "x.d.test.",
            RecordType::A,
            ResponseCode::NoError,
            vec![
                cname("s.test.", "b.test."),
                cname("s.test.", "c.test."),
                cname("t.test.", "b.test."),
                cname("t.test.", "b.test."),
                dname("u.test.", "o.test."),
                dname("u.test.", "p.test."),
            ],
        );
        assert!(ambiguous_alias(&m, &[(n("s.test."), RecordType::CNAME)]));
        assert!(!ambiguous_alias(&m, &[(n("t.test."), RecordType::CNAME)]));
        assert!(ambiguous_alias(&m, &[(n("u.test."), RecordType::DNAME)]));
        assert!(!ambiguous_alias(&m, &[(n("x.d.test."), RecordType::A)]));
    }

    /// Issue #138: at a delegation point the parent's NSEC (no SOA) and the child's apex NSEC
    /// (with SOA) share owner and type; each goes with its own zone in either order.
    #[test]
    fn nsec_records_at_a_delegation_stay_with_their_zones() {
        let parent = r(
            "c.p.test.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("p.test."),
                [RecordType::NS, RecordType::DS],
            ))),
        );
        let child = r(
            "c.p.test.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("www.c.p.test."),
                [RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
            ))),
        );
        let records = vec![
            parent.clone(),
            sig("c.p.test.", RecordType::NSEC, "p.test.", 3),
            soa("c.p.test."),
            sig("c.p.test.", RecordType::SOA, "c.p.test.", 3),
            child.clone(),
            sig("c.p.test.", RecordType::NSEC, "c.p.test.", 3),
        ];
        for reversed in [false, true] {
            let (_, mut m) = msg("a.d.p.test.", RecordType::A, ResponseCode::NXDomain, vec![]);
            m.authorities = records.clone();
            if reversed {
                m.authorities.reverse();
            }
            let nsecs = |rs: Vec<Record>| {
                rs.into_iter()
                    .filter(|r| r.record_type() == RecordType::NSEC)
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                nsecs(authority_for(&m, &n("gone.c.p.test."), true)),
                vec![child.clone()],
                "{reversed}"
            );
            assert_eq!(
                nsecs(authority_for(&m, &n("a.d.p.test."), false)),
                vec![parent.clone()],
                "{reversed}"
            );
        }
    }

    /// Issue #138: a DS denial at a chain's end keeps the parent's NSEC and SOA (the zone above
    /// the target holds the DS RRset), even beside child-signed records.
    #[test]
    fn a_ds_denial_keeps_the_parents_proof() {
        let (_, mut m) = msg("alias.test.", RecordType::DS, ResponseCode::NoError, vec![]);
        let parent_nsec = r(
            "c.p.test.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n("p.test."), [RecordType::NS]))),
        );
        m.authorities = vec![
            soa("p.test."),
            sig("p.test.", RecordType::SOA, "p.test.", 2),
            parent_nsec.clone(),
            sig("c.p.test.", RecordType::NSEC, "p.test.", 3),
            nsec("x.c.p.test.", "z.c.p.test."),
            sig("x.c.p.test.", RecordType::NSEC, "c.p.test.", 4),
        ];
        let d = denial_part(&m, &n("c.p.test."), RecordType::DS, DNSClass::IN);
        let kept: Vec<(String, RecordType)> = d
            .authorities
            .iter()
            .filter(|r| r.record_type() != RecordType::RRSIG)
            .map(|r| (r.name.to_string(), r.record_type()))
            .collect();
        assert_eq!(
            kept,
            [
                ("p.test.".to_string(), RecordType::SOA),
                ("c.p.test.".to_string(), RecordType::NSEC)
            ]
        );
        // Any other type's denial at that name is the child's.
        let d = denial_part(&m, &n("c.p.test."), RecordType::A, DNSClass::IN);
        assert!(d.authorities.iter().all(|r| r.name != n("p.test.")));
    }

    /// Issue #138: an alias whose RRset names more than one target can't be followed: never
    /// Secure.
    #[test]
    fn ambiguous_aliases_are_never_secure() {
        let shape_of = |qtype, answers| {
            let (q, m) = msg("x.d.test.", qtype, ResponseCode::NoError, answers);
            shape(&q, &m)
        };
        for qtype in [RecordType::A, RecordType::CNAME] {
            assert_eq!(
                shape_of(
                    qtype,
                    vec![cname("x.d.test.", "b.test."), cname("x.d.test.", "c.test.")]
                ),
                Shape::Contradicts(AMBIGUOUS)
            );
            assert_eq!(
                shape_of(
                    qtype,
                    vec![
                        dname("d.test.", "o.test."),
                        dname("d.test.", "p.test."),
                        cname("x.d.test.", "x.o.test.")
                    ]
                ),
                Shape::Contradicts(AMBIGUOUS)
            );
        }
        // The same target twice is one target.
        assert!(matches!(
            shape_of(
                RecordType::A,
                vec![cname("x.d.test.", "b.test."), cname("x.d.test.", "b.test.")]
            ),
            Shape::Aliased { .. }
        ));
    }

    #[test]
    fn worse_outcomes_win() {
        assert_eq!(Outcome::Secure.worse(Outcome::Insecure), Outcome::Insecure);
        assert_eq!(Outcome::Bogus.worse(Outcome::Secure), Outcome::Bogus);
        assert_eq!(
            Outcome::Insecure.worse(Outcome::Indeterminate),
            Outcome::Indeterminate
        );
    }

    fn w(inception: u64, expiration: u64, at: u64) -> SigWindow {
        SigWindow {
            inception,
            expiration,
            at,
        }
    }

    #[test]
    fn ede_codes() {
        let unverified = Some("rrsigs were not able to be verified: a., type: A");
        assert_eq!(
            ede_for(
                Some("rrsigs are not present for: a. record_type: A"),
                false,
                false,
                &[]
            ),
            10
        );
        assert_eq!(ede_for(Some("no dnskey was found: a."), false, false, &[]), 9);
        assert_eq!(ede_for(Some("dnskey has no ds: a."), false, false, &[]), 9);
        // Keys whose signature wasn't valid yet at its time (issue #138).
        assert_eq!(
            ede_for(
                Some("ds record exists, but no dnskey: a."),
                false,
                false,
                &[w(35, 90, 30)]
            ),
            8
        );
        assert_eq!(
            ede_for(
                Some("not a zone signing key: test. key_tag: 10"),
                false,
                false,
                &[]
            ),
            11,
            "RFC 8914 §4.12 No Zone Key Bit Set"
        );
        assert_eq!(ede_for(Some("ds record should exist: a."), false, false, &[]), 12);
        assert_eq!(ede_for(Some("ds record should exist: a."), false, true, &[]), 6);
        assert_eq!(ede_for(unverified, false, false, &[w(1, 5, 10)]), 7);
        assert_eq!(ede_for(unverified, false, false, &[w(20, 30, 10)]), 8);
        assert_eq!(ede_for(unverified, false, false, &[w(1, 30, 10)]), 6);
        // Each signature against its own time: a chain signature valid now, the answer's
        // expired when it was received.
        assert_eq!(
            ede_for(unverified, false, false, &[w(1, 30, 40), w(35, 90, 40)]),
            7
        );
        assert_eq!(ede_for(unverified, false, false, &[w(35, 90, 40)]), 6);
        assert_eq!(
            ede_for(Some("dnskey revoked: a., key_tag: 1"), false, false, &[]),
            6
        );
        assert_eq!(ede_for(None, true, false, &[]), 12);
        assert_eq!(ede_for(None, true, true, &[]), 6);
    }

    #[test]
    fn unverified_rrsets_named() {
        assert_eq!(
            unverified_rrset("www.x. record_type: A: rrsigs were not able to be verified: www.x., type: A"),
            Some((Name::from_ascii("www.x.").unwrap(), RecordType::A))
        );
        assert_eq!(
            unverified_rrset("rrsigs were not able to be verified: x., type: DNSKEY"),
            Some((Name::from_ascii("x.").unwrap(), RecordType::DNSKEY))
        );
        assert_eq!(unverified_rrset("no dnskey was found: a."), None);
    }

    #[test]
    fn zones_from_kinds() {
        assert_eq!(
            zone_in_kind("no dnskey was found: Example.COM.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            zone_in_kind("dnskey and rrset failed to verify: x.example. key_tag: 4").as_deref(),
            Some("x.example")
        );
        assert_eq!(zone_in_kind("rrsigs are not present for: a."), None);
        assert_eq!(
            zone_in_kind("no dnskey was found: .").as_deref(),
            Some("."),
            "the root keeps a name (issue #138)"
        );
    }

    #[test]
    fn cells_between_boundaries() {
        assert_eq!(cell(&[10, 20, 31], 15), (10, 20));
        assert_eq!(cell(&[10, 20], 5), (0, 10));
        assert_eq!(cell(&[10, 20], 25), (20, u64::MAX));
        assert_eq!(cell(&[], 25), (0, u64::MAX));
    }

    #[test]
    fn names_and_types_from_log_text() {
        assert_eq!(parse_name("Example.com").unwrap().to_string(), "example.com.");
        assert_eq!(parse_name("a\\032b.example").unwrap().num_labels(), 2);
        assert_eq!(parse_name("www.example.com.").unwrap().num_labels(), 3);
        assert!(parse_name("a..b").is_none());
        assert!(parse_name("a\\9").is_none());
        assert!(parse_name(".").unwrap().is_root(), "the root, written out");
        assert!(
            parse_name("").unwrap().is_root(),
            "the root, as log text spells it"
        );
        assert!(parse_name("..").is_none());
        assert_eq!(parse_qtype("AAAA"), Some(RecordType::AAAA));
        assert_eq!(parse_qtype("TYPE65"), Some(RecordType::HTTPS));
        assert_eq!(parse_qtype("nope"), None);
    }

    #[tokio::test]
    async fn the_limiter_paces() {
        let l = Limiter::new(2);
        assert!(l.try_take().is_ok());
        assert!(l.try_take().is_ok());
        assert!(l.try_take().is_err(), "a third request in the minute waits");
    }

    /// core.md §8 (review round 2, R12): two requests of one validation waiting at once (hickory
    /// checks a record set's signatures concurrently) credit the time either waits, once; a wait
    /// whose request is dropped stops counting.
    #[tokio::test(start_paused = true)]
    async fn concurrent_rate_waits_are_credited_once() {
        let w = RateWaits::default();
        let a = w.begin();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let b = w.begin();
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(a);
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(b);
        assert_eq!(
            w.total(),
            Duration::from_secs(10),
            "from the first wait's start to the last's end"
        );
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(w.total(), Duration::from_secs(10), "nothing waits");
        // A wait dropped mid-way (its request lost a select) ends there.
        {
            let _c = w.begin();
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(w.total(), Duration::from_secs(12));
    }
}
