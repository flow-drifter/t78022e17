//! The validator (core.md §8 "Resolver path"): hickory's own `DnssecDnsHandle` over a small
//! adapter ([`Adapter`]).
//!
//! - **The adapter** answers the original question of a logged answer from the logged wire, and
//!   sends every other query (DNSKEY, DS and NS lookups, and fallback queries) through a
//!   [`ChainResolver`] (in production `dnssec.group`'s members, from core: `super::resolver`).
//!   Chain answers are cached per their TTLs and signatures ([`ChainCache`], shared by all validations); each
//!   network request takes a token from the `dnssec.max_per_minute` limiter first ([`Limiter`]),
//!   so work beyond it waits instead of being skipped. The resolver sets DO=1 and CD=1 on every
//!   query, overriding hickory's CD=0, so the upstream returns signatures and data even when it
//!   judges them bogus (RFC 6840 §5.9).
//! - **Validation as of a time:** hickory reads "now" from its runtime's `Time::current_time()`,
//!   once per response it verifies, right after the adapter hands it that response. The adapter's
//!   runtime ([`AsOfRuntime`]) answers from a task-local the adapter sets as it answers: the
//!   logged answer's own records are checked as of its record's `received_at` (core.md §8), and
//!   every chain record (DNSKEY and DS answers, and a fallback answer) as of when it is used, on
//!   core's [`Clock`] (README §2 Clocks), so a zone that re-signed its chain since the answer was
//!   received still validates. Each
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
//! - **Alias chains** (issues #138, #270): hickory judges a response by its question's name, so
//!   it would check a target's NSEC records against the question's name, it ignores the
//!   authority section when there are answers, and it wants a signature over the CNAME
//!   synthesised from a DNAME, which has none. A CNAME chain ending in NXDOMAIN or NODATA, and
//!   any chain through a DNAME, is judged part by part ([`Shape`]), once hickory has judged the
//!   whole response (a response it refuses as a whole stays refused): each CNAME or DNAME at its
//!   own owner as a positive answer (a wildcard-expanded one with its zone's proof; a DNAME
//!   stands for the CNAMEs synthesised from it, RFC 6672 §5.3), then the data or the denial at
//!   the chain's end as a response of its own, then each answer RRset off the chain. The worst
//!   part is the verdict, with that part's proof error, response and signatures in its details.
//!   Every part is checked as of the response's time (a logged answer's `received_at`, a
//!   fallback answer's arrival). NXDOMAIN beside data of the question's type, or an alias with
//!   more than one target, is never Secure; a loop, more than [`MAX_ALIAS_HOPS`] aliases or more
//!   than [`MAX_STRAYS`] RRsets off the chain is Indeterminate.
//! - **A logged answer without a verdict** as a whole is Bogus where one of the records that answer the
//!   question is, judged by itself ([`answering`]).
//! - **Wildcard expansions** (issue #205): hickory 0.26.4 judges an answer expanded from a
//!   wildcard one label below its parent Bogus. Where it does, a positive answer whose every
//!   expansion has RFC 4035 §5.3.4's closest-encloser proof among the NSEC records hickory
//!   verified is judged by its records' signatures instead ([`with_expansions_proved`]).
//! - **Unsigned names in an NSEC3 opt-out range** (issue #2590) are Insecure, where hickory 0.26.4 knows
//!   the proof for DS queries alone ([`opt_out_gap`]).
//! - **A signed zone without a DS** (issue #2503) is Insecure, also when its DNSKEY query gets no
//!   record, which hickory 0.26.4 judges Bogus: a Bogus response is judged once more without the
//!   signatures that didn't verify ([`unverified_removed`]), and an Insecure result is taken.
//! - **NSEC3 iterations**: up to [`MAX_NSEC3_ITERATIONS`] a proof is judged by what it proves; past them it
//!   is Bogus.
//! - Trust anchors: hickory's built-in root KSKs (tests inject their own); its other work limits
//!   (KeyTrap) stay at their defaults.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::stream::{self, BoxStream};
use hickory_net::dnssec::DnssecDnsHandle;
use hickory_net::proto::dnssec::rdata::{DNSSECRData, NSEC3, RRSIG, SigInput};
use hickory_net::proto::dnssec::{Proof, TrustAnchors};
use hickory_net::proto::op::{
    DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, Query, ResponseCode,
};
use hickory_net::proto::rr::rdata::opt::EdnsCode;
use hickory_net::proto::rr::rdata::{CNAME, NS, PTR, SOA};
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordType, RecordTypeSet};
use hickory_net::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_net::runtime::{
    RuntimeProvider, Time, TokioHandle, TokioRuntimeProvider, iocompat::AsyncIoTokioAsStd,
};
use hickory_net::xfer::FirstAnswer;
use hickory_net::{DnsError, DnsHandle, NetError};
use picket_wire::types::{ede_code, rtype, rtype_from_text};
use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use std::sync::PoisonError;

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
/// How often an answer is judged again, each time without the DS of one more zone ([`Trace::unproved_ds`]).
const MAX_UNPROVED_LEVELS: usize = 4;
/// How often a logged answer without its signature is asked for again ([`with_signatures`]).
const SIGNATURE_TRIES: usize = 3;
/// Requests one validation may make (hickory bounds its depth; this bounds the breadth).
pub const MAX_REQUESTS_PER_VALIDATION: u32 = 64;
/// The most records of a reply core fetched, its question and OPT included: a check with a larger one counts
/// as failed ([`too_many_records`]). The largest among those for 1,349 real names (popular sites, reverse
/// names, those of the audit's issues) had 31.
pub const MAX_RECORDS: usize = 256;
/// The signatures of one set that are judged; the others are left out ([`leave_out_surplus`]). No set for those
/// names had more than 3.
pub const MAX_SIGNATURES: usize = 16;
/// The NSEC3 records of an answer that are judged. No reply for those names had more than 3.
const MAX_NSEC3: usize = 16;
/// The largest chain answer that is cached. The largest for those names had 3 KB.
const MAX_CACHED: usize = 16 << 10;
/// The stack of Core's threads, which run the validations.
pub const STACK: usize = 8 << 20;
/// The most NSEC3 iterations a proof may have (RFC 9276 §3.2 lets a validator choose): hickory's hard limit.
/// Below it a proof counts for what it proves.
const MAX_NSEC3_ITERATIONS: u16 = 500;
/// How often a DNSKEY or DS query answered with nothing is sent again. With a third of the replies empty,
/// under 1 % of the checks still end with one.
const EMPTY_RETRIES: usize = 4;
/// How often an empty DS reply is asked for again after an empty NS reply, for names of up to
/// [`SHORT_LABELS`] and while a check has sent few requests ([`Adapter::unsigned_delegation`]). Also how often
/// core's own question is.
const SILENT_RETRIES: usize = 2;
const SHORT_LABELS: u8 = 5;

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
    /// Lookups made, those that needed no request included.
    pub lookups: u32,
    /// Computing time of this judgement alone, as `time` is.
    pub work: Duration,
    /// Time taken, without the waits for the request rate.
    pub time: Duration,
    /// The rcode of the fallback query's answer.
    pub rcode: Option<String>,
    /// The time cell the verdict holds for: `[lo, hi)` in Unix seconds of the logged answer's
    /// receive time (its own RRSIGs' boundaries).
    pub cell: (u64, u64),
    /// The wall-clock cell the chain's signatures held for when they were checked: `[lo, hi)`,
    /// empty when a signature boundary fell between the first and the last chain check, or when
    /// the validation saw more signatures than it keeps boundaries for.
    pub chain_cell: (u64, u64),
    /// Reused from the crypto memo.
    pub reused: bool,
    /// The name or type can't be queried: Indeterminate, and trying again wouldn't change that.
    pub unaskable: bool,
    /// Bogus for what core fetched itself and may get right at a later check: all replies about the keys or a
    /// DS it needs had nothing in them, or those about a DS only signatures that have just ended.
    pub chain_unfit: bool,
}

impl Verdict {
    /// True when the item should be tried again: a failed request, a stale fallback answer or an
    /// Indeterminate outcome that another try may change.
    pub fn retry(&self) -> bool {
        !self.unaskable
            && (self.failed.is_some()
                || self.stale
                || self.outcome.is_none_or(|o| o == Outcome::Indeterminate))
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
/// False when the validation has sent all its requests: none may follow.
#[async_trait]
pub trait Charge: Send + Sync {
    async fn another(&self) -> bool;
}

/// No charge: for a query asked outside a validation.
pub struct Free;

#[async_trait]
impl Charge for Free {
    async fn another(&self) -> bool {
        true
    }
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
type ChainMap = HashMap<ChainKey, (Vec<u8>, Option<Answered>, Until)>;

/// How long a chain answer may be used: its TTL, by the monotonic clock, and until the first of its
/// signatures ends, in Unix seconds by core's clock. One that had ended before counts only by its TTL.
type Until = (Instant, Option<u64>);

/// Chain answers cached per their TTLs and signatures, shared by every validation.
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
    fn get(&self, key: &(String, u16), now: u64) -> Option<(Vec<u8>, Option<Answered>)> {
        let g = self.inner.lock().ok()?;
        let (wire, by, (until, signed)) = g.map.get(key)?;
        let holds = Instant::now() < *until && signed.is_none_or(|end| now <= end);
        holds.then(|| (wire.clone(), by.clone()))
    }

    /// Caches an answer `m` that a validation fetched at `now`, with the member that gave it.
    fn put(&self, key: (String, u16), wire: Vec<u8>, by: Option<Answered>, m: &Message, now: u64) {
        let ttl = cache_ttl(m);
        if ttl == 0 || wire.len() > MAX_CACHED {
            return;
        }
        let Ok(mut g) = self.inner.lock() else { return };
        let until = Instant::now() + Duration::from_secs(u64::from(ttl.min(CHAIN_CACHE_MAX_TTL)));
        let until = (until, signed_until(m, now));
        if g.map.insert(key.clone(), (wire, by, until)).is_none() {
            g.order.push_back(key);
        }
        while g.map.len() > CHAIN_CACHE_ENTRIES {
            let Some(old) = g.order.pop_front() else { break };
            g.map.remove(&old);
        }
    }

    /// Drops every entry (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.map.clear();
            g.order.clear();
        }
    }
}

/// A reply that says whether there are records, or that there is no such name.
fn usable_rcode(m: &Message) -> bool {
    matches!(
        m.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    )
}

/// NOERROR with nothing in it: no records, and no SOA or proof that there are none.
fn is_empty_reply(m: &Message) -> bool {
    m.metadata.response_code == ResponseCode::NoError && m.answers.is_empty() && m.authorities.is_empty()
}

/// Whether a set of keys, DS records or proofs in `m` came without its signature. They always have one, but for
/// a DS in an unsigned zone (issue #2513).
fn lacks_signatures(m: &Message) -> bool {
    use RecordType::{DNSKEY, DS, NSEC, NSEC3};
    let mut records = m.answers.iter().chain(&m.authorities);
    records.any(|r| {
        let signs = |s: &Record| matches!(&s.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == r.record_type());
        let mut all = m.answers.iter().chain(&m.authorities);
        matches!(r.record_type(), DNSKEY | DS | NSEC | NSEC3) && !all.any(|s| s.name == r.name && signs(s))
    })
}

/// Whether a DS set in `m`, or a proof with its SOA, has only signatures that ended shortly
/// before `now` ([`SigWindow::just_ended`]).
fn just_ended(m: &Message, now: u64) -> bool {
    use RecordType::{DS, NSEC, NSEC3, SOA};
    let records = || m.answers.iter().chain(&m.authorities);
    let mut sets = records().filter(|r| matches!(r.record_type(), DS | NSEC | NSEC3 | SOA));
    sets.any(|r| {
        let mut signed = records()
            .filter(|s| s.name == r.name)
            .filter_map(|s| match &s.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == r.record_type() => {
                    Some(SigWindow::of(g.input(), now).just_ended())
                }
                _ => None,
            });
        signed.next().is_some_and(|first| first && signed.all(|s| s))
    })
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

/// When the first of `m`'s signatures ends that hold at `now`.
fn signed_until(m: &Message, now: u64) -> Option<u64> {
    let ends = m
        .answers
        .iter()
        .chain(&m.authorities)
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Some(u64::from(sig.input().sig_expiration.get())),
            _ => None,
        });
    ends.filter(|end| *end >= now).min()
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

/// The host's wall clock in Unix seconds: only outside a validation, where no time was set.
fn unix_now() -> u64 {
    u64::try_from(crate::clock::host_now().as_second()).unwrap_or(0)
}

/// Core's wall clock in Unix seconds. A step is noted, so that the verdict doesn't count even if the clock
/// is put right before the check ends.
fn clock_secs(clock: &Clock) -> u64 {
    u64::try_from(clock.now_noted().as_second()).unwrap_or(0)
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
            // The level of the proof errors.
            if *meta.level() == tracing::Level::DEBUG {
                event.record(&mut v);
            }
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

/// A reply's wire, and the member that sent it.
type Reply = (Vec<u8>, Option<Answered>);

/// What the adapter saw during one validation.
#[derive(Default)]
struct Trace {
    chain: Vec<ChainAnswer>,
    answered: Vec<Answered>,
    failed: Option<String>,
    unreachable: bool,
    stale: bool,
    requests: u32,
    lookups: u32,
    /// The replies without a record, which the chain cache doesn't keep, and how often each was asked for
    /// again ([`Adapter::request_filled`]).
    empty: HashMap<(String, u16), (usize, Reply)>,
    rcode: Option<String>,
    /// The logged answer's RRSIG validity boundaries (inception, expiration + 1): the receive
    /// times its verdict holds for.
    bounds: Vec<u64>,
    /// The chain's RRSIG validity boundaries, checked against the wall clock.
    chain_bounds: Vec<u64>,
    /// More boundaries came than `bounds` or `chain_bounds` keep: the cells they leave are
    /// wider than the signatures allow, so the verdict isn't reused.
    bounds_dropped: bool,
    /// When the first and the last chain responses were checked.
    chain_checked: Option<(u64, u64)>,
    /// RRSIGs seen, with the time each was checked against.
    rrsigs: Vec<SigSeen>,

    /// The DNSKEYs fetched, per zone: (key tag, Zone Key bit set).
    dnskeys: HashMap<Name, Vec<(u16, bool)>>,
    /// The response for the validated question, as received (before hickory's changes).
    original: Option<Message>,
    /// When the fallback query's answer came: it and its parts are checked as of then.
    fallback_at: Option<u64>,
    /// Whether a DS query that looks for a zone cut failed ([`Adapter::unsigned_delegation`]): the zone may be
    /// an unsigned one, so a Bogus verdict counts as a failed request's.
    cut_unknown: bool,
    /// An NS query was answered with nothing twice. Some servers answer every query so: then none is sent again.
    silent: bool,
    /// The zones whose signed DS hickory didn't find Secure, while an answer is judged once more
    /// (`judge_again` in [`validate`]). hickory 0.26.4 calls each of them Bogus, also where it finds the DS
    /// Insecure: below a parent that signs but is itself insecure (issue #2630). Without the DS it asks
    /// whether the parent is insecure, as for one without a signature ([`without_unsigned_ds`]).
    unproved_ds: Vec<String>,
    /// Whether a DS query was answered with an alias ([`ds_is_alias`]).
    aliased_ds: bool,
    /// Whether such a reply loses what is beside the alias ([`only_alias`]). That may be a proof about the name too,
    /// so it is left out only while an answer that is still Bogus after `judge_again`'s other looks is judged again.
    only_alias: bool,
    /// The DS denials by NSEC3 of a zone further up than the name's parent.
    denied_above: Vec<Part>,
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
    trace: &'a Mutex<Trace>,
    /// [`Limits::requests`].
    most: u32,
}

impl AdapterCharge<'_> {
    /// Counts one more request of the validation, unless it has sent all it may.
    fn counted(&self) -> bool {
        let Ok(mut t) = self.trace.lock() else { return true };
        let sent = t.requests;
        t.requests = sent.saturating_add(1).min(self.most);
        sent < self.most
    }
}

#[async_trait]
impl Charge for AdapterCharge<'_> {
    async fn another(&self) -> bool {
        if !self.counted() {
            return false;
        }
        let _wait = self.waits.begin();
        self.limiter.acquire().await;
        true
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

/// `work`'s result, or `None` when it takes longer than `limit`: time spent waiting for rate tokens moves the
/// deadline (work beyond the rate waits).
async fn within<T>(limit: Duration, waits: &RateWaits, work: impl Future<Output = T>) -> Option<T> {
    let mut work = std::pin::pin!(work);
    let mut deadline = tokio::time::Instant::now() + limit;
    let mut credited = waits.total();
    loop {
        if let Ok(r) = tokio::time::timeout_at(deadline, work.as_mut()).await {
            return Some(r);
        }
        let waited = waits.total();
        let extra = waited.saturating_sub(credited);
        if extra.is_zero() {
            return None;
        }
        credited = waited;
        deadline += extra;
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
    /// From a reply about the chain, not from the answer itself.
    chain: bool,
}

/// An RRSIG's validity window and the time it was checked against (Unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigWindow {
    pub inception: u64,
    pub expiration: u64,
    pub at: u64,
}

impl SigWindow {
    fn of(i: &SigInput, at: u64) -> Self {
        Self {
            inception: u64::from(i.sig_inception.get()),
            expiration: u64::from(i.sig_expiration.get()),
            at,
        }
    }

    /// Whether it ended within the day before: a resolver may still have the record beside a newer one.
    fn just_ended(&self) -> bool {
        self.expiration < self.at && self.at - self.expiration <= 86_400
    }
}

/// What one validation may take, in all its judgements together, and once more for a second round
/// ([`validate_logged`]). Over it the check ends and counts as failed.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub requests: u32,
    pub lookups: u32,
    /// The time it computes, not that it waits.
    pub work: Duration,
    /// The time it takes, without its waits for the request rate.
    pub time: Duration,
}

impl Default for Limits {
    /// The costliest of the names that [`MAX_RECORDS`] tells of took 111 lookups, and 5 ms of work in a release
    /// build on a fast x86_64 machine.
    fn default() -> Self {
        Self {
            requests: MAX_REQUESTS_PER_VALIDATION,
            lookups: 1000,
            work: Duration::from_secs(2),
            time: VALIDATION_TIMEOUT,
        }
    }
}

/// The shared parts of every validation: the resolver, the chain cache, the limiter and core's
/// clock, which chain and fallback answers are checked against.
#[derive(Clone)]
pub struct Shared {
    pub resolver: Arc<dyn ChainResolver>,
    pub cache: Arc<ChainCache>,
    pub limiter: Arc<Limiter>,
    pub anchors: Arc<TrustAnchors>,
    pub clock: Arc<Clock>,
    pub limits: Limits,
}

/// The `DnsHandle` hickory's validator runs over (core.md §8).
#[derive(Clone)]
pub struct Adapter {
    shared: Shared,
    /// The logged answer: (its question, its wire).
    logged: Option<Arc<(Query, Vec<u8>)>>,
    /// The fallback question (not cached: each admission does its own query).
    fallback: Option<Query>,
    /// The part of an alias chain being judged ([`parts`]), or the response judged again without
    /// some signatures ([`unverified_removed`]): it answers its own lookup's first
    /// request only, so hickory's chain lookups during it go to the chain, as of now.
    part: Arc<Mutex<Option<Part>>>,
    trace: Arc<Mutex<Trace>>,
    waits: Arc<RateWaits>,
    /// Set at each poll of the check: one lookup is answered in it, and the others wait for a later one. So
    /// the check gives way after each answer, to other work and to its [`Limits`].
    turn: Arc<AtomicBool>,
}

/// One part of an alias chain ([`parts`]): a question and the response the adapter answers it
/// with, as of the same time as the response it comes from.
#[derive(Clone, Debug)]
struct Part {
    question: Query,
    wire: Vec<u8>,
    /// The target's denial: it stands for the validated question's answer (its rcode, its proof).
    target: bool,
    /// What it is checked as of, when that isn't the validated question's answer.
    of: Option<Of>,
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

/// Takes the DS records without a signature out of a chain answer to `q` (issue #2513). hickory 0.26.4 calls
/// every such DS Bogus, also below an insecure parent, where nothing is signed. It secures nothing, and
/// without it hickory asks whether the parent is insecure, so below a signed one the name stays Bogus. The DS
/// records of another name, which an alias brings, go too: they say nothing about the name asked for.
/// `unproved`: a signed DS goes as well ([`Trace::unproved_ds`]).
fn without_unsigned_ds(m: &mut Message, q: &Query, unproved: bool) {
    let signs_ds = |r: &Record| matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == RecordType::DS);
    if q.query_type() == RecordType::DS {
        let signed = !unproved && m.answers.iter().any(signs_ds);
        m.answers
            .retain(|r| r.record_type() != RecordType::DS || (signed && r.name == *q.name()));
    }
}

/// Whether `r` says that the name asked for in `q` is an alias.
fn is_alias(r: &Record, q: &Query) -> bool {
    r.record_type() == RecordType::CNAME && r.name == *q.name()
}

/// Whether `m`, a chain answer to `q`, answers a DS query with an alias.
fn ds_is_alias(m: &Message, q: &Query) -> bool {
    q.query_type() == RecordType::DS && m.answers.iter().any(|r| is_alias(r, q))
}

/// Leaves only the alias itself in `m`, an answer that [`ds_is_alias`] (issue #2961). The rest is about its target.
/// hickory 0.26.4 takes the target's proofs for a denial of this DS and calls the name Bogus before it asks whether
/// the parent is insecure. A signature goes too: from a wildcard it needs a proof, and hickory doesn't verify an
/// alias here. This only removes data, so the name is Insecure by the proof of a zone above it alone, and below a
/// signed parent it stays Bogus.
fn only_alias(m: &mut Message, q: &Query) {
    m.answers.retain(|r| is_alias(r, q));
    m.authorities.clear();
}

/// Leaves the DNSKEY records of other zones than the one asked for out of a chain answer to `q`.
fn only_keys_asked_for(m: &mut Message, q: &Query) {
    m.answers.retain(|r| {
        q.query_type() != RecordType::DNSKEY || r.record_type() != RecordType::DNSKEY || r.name == *q.name()
    });
}

/// Whether the header of the reply `wire` counts more than [`MAX_RECORDS`]. Read before the reply is parsed, as
/// that alone is much work for a large one.
pub(super) fn too_many_records(wire: &[u8]) -> bool {
    let (counts, _) = wire.get(4..12).unwrap_or_default().as_chunks();
    let records: usize = counts.iter().map(|c| usize::from(u16::from_be_bytes(*c))).sum();
    records > MAX_RECORDS
}

/// Leaves the signatures of a set after the first [`MAX_SIGNATURES`] out of `m`, and the NSEC3 records after
/// the first [`MAX_NSEC3`]. The rest is judged, so that no surplus holds back a verdict.
fn leave_out_surplus(m: &mut Message) {
    let mut signatures: HashMap<(Name, RecordType), usize> = HashMap::new();
    let mut nsec3 = 0;
    for section in [&mut m.answers, &mut m.authorities, &mut m.additionals] {
        section.retain(|r| {
            let (seen, most) = match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) => {
                    let set = (r.name.clone(), g.input().type_covered);
                    (signatures.entry(set).or_default(), MAX_SIGNATURES)
                }
                RData::DNSSEC(DNSSECRData::NSEC3(_)) => (&mut nsec3, MAX_NSEC3),
                _ => return true,
            };
            *seen += 1;
            *seen <= most
        });
    }
}

/// Leaves the NSEC and NSEC3 records out of `m`, an answer that has data of the question's type and none from a
/// wildcard. Such an answer needs no proof. Some resolvers send the one that a zone in it is unsigned, and it
/// would be judged as a denial of the answer. A DS keeps it: that proof says whether there is one.
fn leave_out_unneeded_proofs(m: &mut Message, qtype: RecordType) {
    let data = qtype != RecordType::DS && m.answers.iter().any(|r| r.record_type() == qtype);
    if data && !m.answers.iter().any(of_wildcard) {
        m.authorities.retain(|r| !is_proof(r));
    }
}

/// What the reply `m` to an NS query for `name` says about a zone that starts there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// It has the NS records, or places the name in a zone above it by that zone's SOA.
    Told,
    /// The name owns the SOA, so it is a zone's, which doesn't return its NS records (issue #2513).
    Hidden,
    /// Neither. Some unsigned zones answer with nothing (#2590) or with an alias at their name (#2598), whose
    /// reply has the target's SOA, if any.
    Open,
}

fn cut_at(m: &Message, name: &Name) -> Cut {
    let at_name = |r: &Record, t: RecordType| r.record_type() == t && r.name == *name;
    let soa = |r: &Record| r.record_type() == RecordType::SOA && r.name.zone_of(name);
    let alias = m.answers.iter().any(|r| at_name(r, RecordType::CNAME));
    if m.all_sections().any(|r| at_name(r, RecordType::NS)) {
        Cut::Told
    } else if m.authorities.iter().any(|r| at_name(r, RecordType::SOA)) {
        Cut::Hidden
    } else if alias || !m.authorities.iter().any(soa) {
        Cut::Open
    } else {
        Cut::Told
    }
}

/// Whether the reply `m` to a DS query for `name` denies the DS with a record that an unsigned delegation
/// there would have. An answer, such as an alias, makes the proofs those of another name. Only hickory
/// verifies the record and that it is about `name`: this decides where it looks, not what it finds.
fn delegation_claimed(m: &Message, name: &Name) -> bool {
    let delegation = |types: &RecordTypeSet| {
        types.contains(RecordType::NS) && !types.contains(RecordType::SOA) && !types.contains(RecordType::DS)
    };
    m.metadata.response_code == ResponseCode::NoError
        && m.answers.is_empty()
        && m.authorities.iter().any(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC(n)) => r.name == *name && delegation(n.type_set()),
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => n.opt_out() || delegation(n.type_set()),
            _ => false,
        })
}

impl Adapter {
    /// Notes what a response carries, checked as of `at` (`of`: a logged answer's receive time, else now).
    fn note_message(&self, m: &Message, question: &Query, of: Of, at: u64) {
        let Ok(mut t) = self.trace.lock() else { return };
        for r in m.answers.iter().chain(m.authorities.iter()) {
            match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig)) => {
                    let i = sig.input();
                    let inc = u64::from(i.sig_inception.get());
                    let exp = u64::from(i.sig_expiration.get());
                    let bounds = if of == Of::Logged {
                        &mut t.bounds
                    } else {
                        &mut t.chain_bounds
                    };
                    if bounds.len() < 4096 {
                        bounds.push(inc);
                        bounds.push(exp.saturating_add(1));
                    } else {
                        t.bounds_dropped = true;
                    }
                    if t.rrsigs.len() < 512 {
                        t.rrsigs.push(SigSeen {
                            owner: r.name.to_lowercase(),
                            signer: i.signer_name.to_lowercase(),
                            covered: i.type_covered,
                            key_tag: i.key_tag,
                            window: SigWindow::of(i, at),
                            chain: of == Of::Chain,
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
    /// answer to the validated question (the logged wire, the fallback query's answer, or a
    /// alias chain's denial); `of`: what it is checked as of: the logged wire
    /// and its parts as of its receive time, the fallback answer and its parts as of when it
    /// came (taken once), a chain answer as of now.
    fn respond(&self, q: &Query, wire: Vec<u8>, original: bool, of: Of) -> Result<DnsResponse, NetError> {
        let mut resp =
            DnsResponse::from_buffer(wire).map_err(|e| self.fail(format!("a malformed answer: {e}")))?;
        leave_out_surplus(&mut resp);
        leave_out_unneeded_proofs(&mut resp, q.query_type());
        let now = || clock_secs(&self.shared.clock);
        let at = match of {
            Of::Logged => logged_time(),
            Of::Fallback => self
                .trace
                .lock()
                .map(|mut t| *t.fallback_at.get_or_insert_with(now))
                .unwrap_or_else(|_| now()),
            Of::Chain => now(),
        };
        if of != Of::Logged
            && let Ok(mut t) = self.trace.lock()
        {
            t.chain_checked = Some(t.chain_checked.map_or((at, at), |(f, l)| (f.min(at), l.max(at))));
        }
        self.note_message(&resp, q, of, at);
        if original && let Ok(mut t) = self.trace.lock() {
            t.original = Some(resp.clone().into_message());
            t.rcode = Some(rcode_text(resp.metadata.response_code));
        }
        lowercase_signed_names(&mut resp);
        even_out_sets(&mut resp);
        if of == Of::Chain {
            let mut m = resp.into_message();
            let unproved = self
                .trace
                .lock()
                .is_ok_and(|t| t.unproved_ds.contains(&zone_text(&q.name().to_string())));
            without_unsigned_ds(&mut m, q, unproved);
            if ds_is_alias(&m, q)
                && let Ok(mut t) = self.trace.lock()
            {
                t.aliased_ds = true;
                if t.only_alias {
                    only_alias(&mut m, q);
                }
            }
            only_keys_asked_for(&mut m, q);
            resp = DnsResponse::from_message(m).map_err(|e| self.fail(format!("a malformed answer: {e}")))?;
        }
        // The question is the one asked, whatever the reply says.
        resp.queries = vec![q.clone()];
        let above =
            |r: &Record| r.record_type() == RecordType::NSEC3 && r.name.base_name() != q.name().base_name();
        if of == Of::Chain
            && q.query_type() == RecordType::DS
            && resp.authorities.iter().any(above)
            && let Ok(wire) = resp.to_vec()
            && let Ok(mut t) = self.trace.lock()
            && !t.denied_above.iter().any(|p| p.wire == wire)
        {
            t.denied_above.push(Part {
                question: q.clone(),
                wire,
                target: false,
                of: Some(of),
            });
        }
        // hickory verifies this response next, as of `at` ([`AsOf`]).
        verify_next_as_of(at);
        DnsError::from_response(resp).map_err(NetError::from)
    }

    /// [`Self::respond`], when it is this lookup's turn.
    async fn reply(&self, q: &Query, wire: Vec<u8>, original: bool, of: Of) -> Result<DnsResponse, NetError> {
        while !self.turn.swap(false, Ordering::Relaxed) {
            tokio::task::yield_now().await;
        }
        self.respond(q, wire, original, of)
    }

    async fn answer(&self, q: Option<Query>) -> Result<DnsResponse, NetError> {
        let Some(q) = q else {
            return Err(NetError::from("no query in request"));
        };
        let lookups = self.trace.lock().map_or(u32::MAX, |mut t| {
            t.lookups += 1;
            t.lookups
        });
        if lookups > self.shared.limits.lookups {
            // [`validate`] ends the check as soon as its other lookups wait too.
            std::future::pending::<()>().await;
        }
        // Before the logged answer: a part may have its question ([`unverified_removed`]).
        let part = self
            .part
            .lock()
            .ok()
            .and_then(|mut p| p.take_if(|p| same_question(&p.question, &q)));
        if let Some(p) = part {
            let of = p.of.unwrap_or(if self.logged.is_some() {
                Of::Logged
            } else {
                Of::Fallback
            });
            return self.reply(&q, p.wire, p.target, of).await;
        }
        // Only the check's first request is for the answer itself. The search for a zone may ask the same later.
        let first = self.trace.lock().is_ok_and(|t| t.original.is_none());
        if let Some(l) = &self.logged
            && first
            && same_question(&l.0, &q)
        {
            return self.reply(&q, l.1.clone(), true, Of::Logged).await;
        }
        let is_fallback = first && self.fallback.as_ref().is_some_and(|f| same_question(f, &q));
        let key = (q.name().to_lowercase().to_string(), u16::from(q.query_type()));
        let now = clock_secs(&self.shared.clock);
        if !is_fallback && let Some((wire, by)) = self.shared.cache.get(&key, now) {
            self.note_answered(by.as_ref());
            self.record_chain(&q, &wire);
            let wire = self.with_cut_shown(&q, wire).await;
            return self.reply(&q, wire, false, Of::Chain).await;
        }
        {
            let Ok(t) = self.trace.lock() else {
                return Err(NetError::from("trace poisoned"));
            };
            if t.unreachable {
                return Err(NetError::from(
                    "no member of the DNSSEC audit's upstream group reachable",
                ));
            }
        }
        let (wire, by) = match self.request_filled(&q, EMPTY_RETRIES).await {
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
        if !usable_rcode(&msg) {
            if is_fallback && let Ok(mut t) = self.trace.lock() {
                t.rcode = Some(rcode_text(rcode));
            }
            return Err(self.fail(format!("{} {}: {rcode}", q.name(), q.query_type())));
        }
        if !is_fallback {
            // Without its signatures it is cached only when the check ends Insecure ([`validate`]), with old ones
            // never: the next check may get them.
            let now = clock_secs(&self.shared.clock);
            if !lacks_signatures(&msg) && !just_ended(&msg, now) {
                self.shared.cache.put(key, wire.clone(), by, &msg, now);
            }
            self.record_chain(&q, &wire);
        }
        if is_fallback {
            return self.reply(&q, wire, true, Of::Fallback).await;
        }
        let wire = self.with_cut_shown(&q, wire).await;
        self.reply(&q, wire, false, Of::Chain).await
    }

    /// Sends `q`, and again while the reply is empty ([`is_empty_reply`]) or lacks its signatures
    /// ([`lacks_signatures`]) or has old ones ([`just_ended`]): a DNSKEY or DS query at most `retries` times,
    /// an NS query once, until one was silent twice ([`Trace::silent`]). Resolvers sometimes answer so for a zone that has them (issues #2595,
    /// #2632), and hickory calls a signed zone without them Bogus. Such a reply stands when all are so; a failure
    /// among them is returned, so that the check is tried again. A reply without a record or its signatures is remembered for this check:
    /// hickory asks for a zone's keys for every signature and walks up a name more than once, which mustn't use
    /// up the check's requests.
    async fn request_filled(&self, q: &Query, retries: usize) -> Result<Reply, ResolveError> {
        let key = (q.name().to_lowercase().to_string(), u16::from(q.query_type()));
        if let Ok(t) = self.trace.lock()
            && let Some((_, got)) = t.empty.get(&key).filter(|(tried, _)| *tried >= retries)
        {
            return Ok(got.clone());
        }
        let mut got = self.request(q).await?;
        let read = |wire: &[u8]| Message::from_vec(wire).ok().filter(usable_rcode);
        let ns = q.query_type() == RecordType::NS;
        let empty = |wire: &[u8]| read(wire).is_some_and(|m| is_empty_reply(&m));
        let now = clock_secs(&self.shared.clock);
        let unsigned = |m: &Message| lacks_signatures(m) || just_ended(m, now);
        let bare = |wire: &[u8]| {
            read(wire).is_some_and(|m| m.answers.is_empty() && m.authorities.is_empty() || unsigned(&m))
        };
        let short = |wire: &[u8]| read(wire).is_some_and(|m| is_empty_reply(&m) || (!ns && unsigned(&m)));
        let again = match q.query_type() {
            RecordType::DNSKEY | RecordType::DS => retries,
            RecordType::NS => u8::from(self.trace.lock().is_ok_and(|t| !t.silent)).into(),
            // The question itself, when core asks it.
            _ => SILENT_RETRIES,
        };
        for _ in 0..again {
            if !short(&got.0) {
                break;
            }
            let next = self.request(q).await?;
            // An empty reply is no better than one that only lacks its signatures.
            if !empty(&next.0) || empty(&got.0) {
                got = next;
            }
            if ns
                && bare(&got.0)
                && let Ok(mut t) = self.trace.lock()
            {
                t.silent = true;
            }
        }
        if let Ok(mut t) = self.trace.lock() {
            if bare(&got.0) {
                t.empty.insert(key, (retries, got.clone()));
            } else {
                t.empty.remove(&key);
            }
        }
        Ok(got)
    }

    /// Sends one query, counted and paced.
    async fn request(&self, q: &Query) -> Result<(Vec<u8>, Option<Answered>), ResolveError> {
        // Work beyond the rate waits; the wait isn't the validation's own time.
        let charge = AdapterCharge {
            limiter: &self.shared.limiter,
            waits: &self.waits,
            trace: &self.trace,
            most: self.shared.limits.requests,
        };
        if !charge.another().await {
            return Err(ResolveError::Failed(
                "too many requests for one validation".into(),
            ));
        }
        let reply = self
            .shared
            .resolver
            .answer(q.name(), q.query_type(), &charge)
            .await?;
        if too_many_records(&reply.0) {
            let why = format!("{} {}: too many records", q.name(), q.query_type());
            return Err(ResolveError::Failed(why));
        }
        Ok(reply)
    }

    /// The chain answer `wire` to `q`, or for an NS query a reply with an NS record, where a zone starts at
    /// the name without showing them ([`cut_at`]): when that is open, where the name's DS is denied as at an
    /// unsigned delegation ([`delegation_claimed`]). hickory 0.26.4 finds a zone only by its NS records and
    /// takes any other for a part of the zone above. It reads nothing of the record but its owner, then asks
    /// for the DS itself and verifies the parent's proof. Can go with a hickory release that walks by DS (its
    /// pull request 4281).
    async fn with_cut_shown(&self, q: &Query, wire: Vec<u8>) -> Vec<u8> {
        let name = q.name();
        if q.query_type() != RecordType::NS || name.is_root() {
            return wire;
        }
        let Ok(mut m) = Message::from_vec(&wire) else {
            return wire;
        };
        let shown = match cut_at(&m, name) {
            Cut::Told => false,
            Cut::Hidden => true,
            Cut::Open => {
                let silent = m.answers.is_empty() && m.authorities.is_empty();
                self.unsigned_delegation(name, silent).await
            }
        };
        if !shown {
            return wire;
        }
        m.metadata.response_code = ResponseCode::NoError;
        m.answers = vec![Record::from_rdata(name.clone(), 0, RData::NS(NS(name.clone())))];
        m.authorities.clear();
        m.to_vec().unwrap_or(wire)
    }

    /// Whether the DS of `name`, asked for or cached, is denied as at an unsigned delegation. After a failure
    /// hickory goes on above the name, and only a Bogus verdict is held back for it ([`Trace::cut_unknown`]).
    /// `silent`: the NS reply was empty. Some servers answer every query so, and asking again at each label of
    /// a long name would use up the check's requests.
    async fn unsigned_delegation(&self, name: &Name, silent: bool) -> bool {
        let ds = Query::query(name.clone(), RecordType::DS);
        let key = (name.to_lowercase().to_string(), u16::from(RecordType::DS));
        let now = clock_secs(&self.shared.clock);
        if let Some((w, by)) = self.shared.cache.get(&key, now) {
            self.note_answered(by.as_ref());
            return Message::from_vec(&w).is_ok_and(|m| delegation_claimed(&m, name));
        }
        let few = || {
            let sent = self.trace.lock().map_or(u32::MAX, |t| t.requests);
            name.num_labels() <= SHORT_LABELS && sent <= MAX_REQUESTS_PER_VALIDATION / 4
        };
        let retries = match silent {
            false => EMPTY_RETRIES,
            true if few() => SILENT_RETRIES,
            true => 0,
        };
        let asked = self.request_filled(&ds, retries).await;
        if matches!(asked, Err(ResolveError::Unreachable(_)))
            && let Ok(mut t) = self.trace.lock()
        {
            t.unreachable = true;
        }
        let reply = asked.ok().and_then(|(wire, by)| {
            self.note_answered(by.as_ref());
            let m = Message::from_vec(&wire).ok().filter(usable_rcode)?;
            Some((m, wire, by))
        });
        let Some((m, wire, by)) = reply else {
            if let Ok(mut t) = self.trace.lock() {
                t.cut_unknown = true;
            }
            return false;
        };
        let now = clock_secs(&self.shared.clock);
        if !lacks_signatures(&m) && !just_ended(&m, now) {
            self.shared.cache.put(key, wire, by, &m, now);
        }
        delegation_claimed(&m, name)
    }
}

/// Whether nothing in `m`'s answer section signs the set of `r`.
fn unsigned_in(m: &Message, r: &Record) -> bool {
    let signs = |s: &Record| matches!(&s.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == r.record_type());
    r.record_type() != RecordType::RRSIG && !m.answers.iter().any(|s| s.name == r.name && signs(s))
}

/// The message with hickory's proofs in its result, if it judged one. A Bogus denial or wildcard is an error.
fn judged_message(result: &Result<DnsResponse, NetError>) -> Option<&Message> {
    match result {
        Ok(r) => Some(r),
        Err(NetError::Dns(DnsError::Nsec { response, .. })) => Some(response),
        Err(_) => None,
    }
}

/// The answer's sets that hickory gave `proof`, if it judged them.
fn sets_with(judged: &Result<DnsResponse, NetError>, proof: Proof) -> Vec<RrsetKey> {
    let answers = judged_message(judged).into_iter().flat_map(|m| &m.answers);
    answers
        .filter(|r| r.proof == proof && r.record_type() != RecordType::RRSIG)
        .map(|r| (r.name.to_lowercase(), r.record_type()))
        .collect()
}

/// Whether the only fault that `judged`, hickory's Bogus result for the answer `m`, finds in its sets is that
/// some came without a signature.
fn only_unsigned(m: &Message, judged: &Result<DnsResponse, NetError>) -> bool {
    let Some(j) = judged_message(judged) else {
        return false;
    };
    let mut sets = j.answers.iter().filter(|r| r.record_type() != RecordType::RRSIG);
    outcome_of(judged).0 == Some(Outcome::Bogus)
        && j.answers.iter().any(|r| unsigned_in(m, r))
        && sets.all(|r| matches!(r.proof, Proof::Secure | Proof::Insecure) || unsigned_in(m, r))
}

/// Whether `r` is the signature of a set expanded from a wildcard.
fn of_wildcard(r: &Record) -> bool {
    matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().num_labels < r.name.num_labels())
}

/// Whether `m` has a wildcard's set with an NSEC3 proof that didn't hold in `judged`, hickory's result for the
/// whole. Such a proof is about the set that comes from the wildcard, which may not be the first of an alias
/// chain.
fn wildcard_unproved(judged: &Result<DnsResponse, NetError>, m: &Message) -> bool {
    let nsec = matches!(judged, Err(NetError::Dns(DnsError::Nsec { proof, .. })) if *proof == Proof::Bogus);
    nsec && m.answers.iter().any(of_wildcard)
        && m.authorities.iter().any(|r| r.record_type() == RecordType::NSEC3)
}

/// Whether `r` is an NSEC or NSEC3 record, or the signature of one.
fn is_proof(r: &Record) -> bool {
    let of = match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered,
        _ => r.record_type(),
    };
    matches!(of, RecordType::NSEC | RecordType::NSEC3)
}

/// `logged` with the signatures in `fresh`, a later reply to the same question, for its sets that came without
/// one (issue #2632); `None` when that has none for them. Only signatures are taken: they have to fit the
/// logged records. For a wildcard's, the proof that comes with it is taken too when the logged answer has none.
fn with_signatures(logged: &Message, fresh: &Message) -> Option<Vec<u8>> {
    let missing = |s: &&Record| {
        let RData::DNSSEC(DNSSECRData::RRSIG(g)) = &s.data else {
            return false;
        };
        let set = |r: &Record| r.name == s.name && r.record_type() == g.input().type_covered;
        logged.answers.iter().any(|r| set(r) && unsigned_in(logged, r))
    };
    let mut m = logged.clone();
    let signatures: Vec<Record> = fresh.answers.iter().filter(missing).cloned().collect();
    if m.authorities.is_empty() && signatures.iter().any(of_wildcard) {
        m.authorities
            .extend(fresh.authorities.iter().filter(|r| is_proof(r)).cloned());
    }
    m.answers.extend(signatures);
    (m.answers.len() > logged.answers.len()).then(|| m.to_vec().ok())?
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
        Ok(m) if lacks_its_soa(m) => (
            Some(Outcome::Bogus),
            Some("NXDOMAIN without its zone's verified SOA".into()),
        ),
        Ok(m) if ds_denied_from_above(m) => (Some(Outcome::Bogus), Some(DS_UNPROVED.into())),
        Ok(m) if expansion_unproved(m) => (
            Some(Outcome::Bogus),
            Some("a wildcard's answer without proof that no closer name exists".into()),
        ),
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

/// hickory's result with its NSEC error lifted from a positive answer whose every wildcard
/// expansion this proves itself (issue #205): hickory 0.26.4 wants an NSEC covering the wildcard
/// of the closest encloser it derives, which for a name one label below the wildcard's parent is
/// the source of synthesis itself, so such an answer is always Bogus. The verdict is then read
/// from the records' own proofs, hickory's signature checks.
fn with_expansions_proved(result: Result<DnsResponse, NetError>) -> Result<DnsResponse, NetError> {
    match result {
        Err(NetError::Dns(DnsError::Nsec {
            response,
            proof: Proof::Bogus,
            ..
        })) if expansions_proved(&response) => Ok(*response),
        r => r,
    }
}

/// hickory's result, but for what it calls Bogus and is proved here: a wildcard's expansion
/// ([`with_expansions_proved`]), or a name that may be unsigned ([`opt_out_gap`]), which is Insecure.
fn with_gaps_filled(result: Result<DnsResponse, NetError>) -> Result<DnsResponse, NetError> {
    let mut result = with_expansions_proved(result);
    if let Err(NetError::Dns(DnsError::Nsec {
        query,
        response,
        proof,
        ..
    })) = &mut result
        && *proof == Proof::Bogus
        && opt_out_gap(query, response)
    {
        *proof = Proof::Insecure;
    }
    result
}

/// Whether `m`, as hickory judged it, is an NXDOMAIN proved by NSEC records without the verified SOA of a
/// zone, which such a denial has (RFC 2308 §2.1). An SOA that another zone than its owner signed is of no
/// zone.
fn lacks_its_soa(m: &Message) -> bool {
    let verified = |t: RecordType| {
        m.authorities
            .iter()
            .filter(move |r| r.proof == Proof::Secure && r.record_type() == t)
    };
    let of_its_zone = |soa: &Record| {
        verified(RecordType::RRSIG).any(|s| {
            s.name == soa.name
                && matches!(&s.data, RData::DNSSEC(DNSSECRData::RRSIG(g))
                    if g.input().type_covered == RecordType::SOA && g.input().signer_name == soa.name)
        })
    };
    m.metadata.response_code == ResponseCode::NXDomain
        && verified(RecordType::NSEC).next().is_some()
        && !(verified(RecordType::SOA).next().is_some() && verified(RecordType::SOA).all(of_its_zone))
}

/// A hash in the text NSEC3 owners have (RFC 4648 base32hex, lowercase), which sorts as the hash does.
fn base32hex(hash: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hash.len().div_ceil(5) * 8);
    for five in hash.chunks(5) {
        let mut b = [0u8; 8];
        b[3..3 + five.len()].copy_from_slice(five);
        let bits = u64::from_be_bytes(b);
        let digits = (0..(five.len() * 8).div_ceil(5)).map(|i| (bits >> (35 - 5 * i)) & 31);
        out.extend(digits.filter_map(|d| b"0123456789abcdefghijklmnopqrstuv".get(usize::try_from(d).ok()?)));
    }
    out
}

/// Whether `m`, a NOERROR reply without an answer, proves that `q`'s name isn't a signed one (issue #2590).
/// A zone with NSEC3 opt-out has no NSEC3 for its unsigned delegations, nor for the empty names that exist
/// only above them. RFC 5155 with erratum 3441 lets it deny data there with the proof that hickory 0.26.4
/// takes for DS alone: the NSEC3 of the closest ancestor that exists, and one with the opt-out flag whose
/// range covers the next name below it. Every signed name, every signed delegation and every empty name
/// above one has an NSEC3 of its own, so no true record's range covers it. A name that only a wildcard
/// answers has none, so its denial can pass here (`docs/decisions/0040-dnssec-assurance.md`). Only records whose signatures
/// hickory verified count, all of one zone, and any doubt leaves the answer Bogus.
fn opt_out_gap(q: &Query, m: &Message) -> bool {
    let count = m
        .authorities
        .iter()
        .filter(|r| r.record_type() == RecordType::NSEC3)
        .count();
    let Some(zone) = nsec3_zone(m) else { return false };
    m.metadata.response_code == ResponseCode::NoError
        && m.answers.is_empty()
        && q.query_type() != RecordType::DS
        && !m
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::SOA && r.name != zone)
        && Nsec3s::of(m, zone).is_some_and(|n| n.records.len() == count && n.opted_out(q.name()))
}

/// The zone of `m`'s first verified NSEC3.
fn nsec3_zone(m: &Message) -> Option<Name> {
    m.authorities
        .iter()
        .find(|r| r.proof == Proof::Secure && r.record_type() == RecordType::NSEC3)
        .map(|r| r.name.base_name())
}

/// The NSEC3 records of `zone` in a reply whose signatures hickory verified, all of the same parameters.
struct Nsec3s<'a> {
    zone: Name,
    /// Each with its owner's hash, as text in lowercase.
    records: Vec<(Vec<u8>, &'a NSEC3)>,
}

impl<'a> Nsec3s<'a> {
    /// `None` without one, or when their parameters differ or are past [`MAX_NSEC3_ITERATIONS`].
    fn of(m: &'a Message, zone: Name) -> Option<Self> {
        let signed_by_zone = |r: &Record| {
            r.proof == Proof::Secure
                && m.authorities.iter().any(|s| {
                    s.proof == Proof::Secure
                        && s.name == r.name
                        && matches!(&s.data, RData::DNSSEC(DNSSECRData::RRSIG(g))
                            if g.input().type_covered == RecordType::NSEC3 && g.input().signer_name == zone)
                })
        };
        let records: Vec<(Vec<u8>, &NSEC3)> = m
            .authorities
            .iter()
            .filter(|r| r.name.base_name() == zone && signed_by_zone(r))
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::NSEC3(n)) => Some((r.name.iter().next()?.to_ascii_lowercase(), n)),
                _ => None,
            })
            .collect();
        let (_, first) = records.first()?;
        let alike = |n: &NSEC3| {
            n.hash_algorithm() == first.hash_algorithm()
                && n.salt() == first.salt()
                && n.iterations() == first.iterations()
        };
        (first.iterations() <= MAX_NSEC3_ITERATIONS && records.iter().all(|(_, n)| alike(n)))
            .then_some(Self { zone, records })
    }

    fn hash(&self, name: &Name) -> Option<Vec<u8>> {
        let (_, n) = self.records.first()?;
        let h = n.hash_algorithm().hash(n.salt(), name, n.iterations()).ok()?;
        Some(base32hex(h.as_ref()))
    }

    fn matching(&self, hash: &[u8]) -> Option<&NSEC3> {
        self.records.iter().find(|(o, _)| o == hash).map(|(_, n)| *n)
    }

    /// The records whose range covers `hash`.
    fn covering(&self, hash: &[u8]) -> impl Iterator<Item = &NSEC3> {
        self.records
            .iter()
            .filter(move |(owner, n)| {
                let next = base32hex(n.next_hashed_owner_name());
                let (after, before) = (*hash > **owner, *hash < *next);
                if *owner < next {
                    after && before
                } else {
                    after || before
                }
            })
            .map(|(_, n)| *n)
    }

    /// The hash of the next name below the closest ancestor of `name` that has an NSEC3, when `name` has none.
    fn next_closer(&self, name: &Name) -> Option<Vec<u8>> {
        let mut below = name.clone();
        let mut below_hash = self.hash(&below).filter(|h| self.matching(h).is_none())?;
        while self.zone.zone_of(&below) && below != self.zone {
            let ancestor = below.base_name();
            let h = self.hash(&ancestor)?;
            if let Some(n) = self.matching(&h) {
                // The parent's record at a delegation says nothing about the names below it.
                return (!n.is_ancestor_delegation()).then_some(below_hash);
            }
            (below, below_hash) = (ancestor, h);
        }
        None
    }

    /// Whether they prove that `name`, which has none, is in an opt-out range: the next closer name is.
    fn opted_out(&self, name: &Name) -> bool {
        self.next_closer(name)
            .is_some_and(|h| self.covering(&h).any(NSEC3::opt_out))
    }
}

const DS_UNPROVED: &str = "a DS denied by a zone further up, without proof that none lies between";

/// Whether `m`, as hickory judged it, denies a DS by an opt-out range of a zone further up than the name's
/// parent, without the proof that no zone lies between (RFC 5155 §8.6): that the next closer name has no
/// record. A name with an NSEC3 of its own needs none.
fn ds_denied_from_above(m: &Message) -> bool {
    let Some(q) = m.queries.first().filter(|q| q.query_type() == RecordType::DS) else {
        return false;
    };
    let unproved = |n: &Nsec3s| {
        let next = n.next_closer(q.name());
        n.hash(q.name())
            .is_some_and(|h| n.matching(&h).is_none() && n.covering(&h).any(NSEC3::opt_out))
            && !next.is_some_and(|h| n.covering(&h).next().is_some())
    };
    let mut zones: Vec<Name> = m
        .authorities
        .iter()
        .filter(|r| r.proof == Proof::Secure && r.record_type() == RecordType::NSEC3)
        .map(|r| r.name.base_name())
        .filter(|zone| *zone != q.name().base_name() && zone.zone_of(q.name()))
        .collect();
    zones.sort();
    zones.dedup();
    !m.answers.iter().any(|r| r.record_type() == RecordType::DS)
        && zones
            .into_iter()
            .any(|zone| Nsec3s::of(m, zone).as_ref().is_some_and(unproved))
}

/// Whether `m`, as hickory judged it, has an answer from a wildcard without an NSEC3 that covers the next
/// name below the wildcard's parent (RFC 5155 §8.8): a closer name may exist. hickory verifies the signature
/// that says which wildcard. A reply without NSEC3 is judged by its NSEC records.
fn expansion_unproved(m: &Message) -> bool {
    let proved = |name: &Name, g: &RRSIG| {
        let next = name.trim_to(usize::from(g.input().num_labels) + 1);
        Nsec3s::of(m, g.input().signer_name.clone())
            .is_some_and(|n| n.hash(&next).is_some_and(|h| n.covering(&h).next().is_some()))
    };
    nsec3_zone(m).is_some()
        && m.answers.iter().any(|r| {
            matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g))
                if r.proof == Proof::Secure
                    && g.input().num_labels < r.name.num_labels()
                    && !proved(&r.name, g))
        })
}

/// Whether `m` is a NOERROR answer with at least one RRset hickory verified through a wildcard
/// signature, each proved by RFC 4035 §5.3.4 from the NSEC records hickory verified: an NSEC
/// the signer's zone signed covers the expanded name, and the closest encloser it proves is the
/// wildcard's parent (the signature's labels), so no closer name exists.
fn expansions_proved(m: &Message) -> bool {
    use hickory_net::proto::dnssec::rdata::NSEC;
    if m.metadata.response_code != ResponseCode::NoError
        || m.authorities.iter().any(|r| r.record_type() == RecordType::NSEC3)
    {
        return false;
    }
    let nsecs: Vec<(&Name, &NSEC)> = m
        .authorities
        .iter()
        .filter(|r| r.proof == Proof::Secure)
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC(n)) => Some((&r.name, n)),
            _ => None,
        })
        .collect();
    // Labels shared from the root, as RFC 4034 §6.1 orders them.
    let common = |a: &Name, b: &Name| {
        a.iter()
            .rev()
            .zip(b.iter().rev())
            .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
            .count()
    };
    let proved = |owner: &Name, sig: &RRSIG| {
        let (labels, signer) = (usize::from(sig.input().num_labels), &sig.input().signer_name);
        signer.zone_of(&owner.trim_to(labels))
            && nsecs.iter().any(|(o, n)| {
                let next = n.next_domain_name();
                let covers = owner > *o && (owner < next || (next <= *o && next.zone_of(owner)));
                // Signed by the wildcard's own zone: a child zone can't deny names of its parent.
                let by_signer = m.authorities.iter().any(|s| {
                    s.proof == Proof::Secure
                        && s.name == **o
                        && matches!(&s.data, RData::DNSSEC(DNSSECRData::RRSIG(g))
                            if g.input().type_covered == RecordType::NSEC && g.input().signer_name == *signer)
                });
                by_signer
                    && covers
                    && !(n.is_ancestor_delegation() && o.zone_of(owner))
                    && common(owner, o).max(common(owner, next)) == labels
            })
    };
    let mut expansions = m
        .answers
        .iter()
        .filter(|r| r.proof == Proof::Secure)
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().num_labels < r.name.num_labels() => {
                Some((&r.name, g))
            }
            _ => None,
        })
        .peekable();
    expansions.peek().is_some() && expansions.all(|(owner, sig)| proved(owner, sig))
}

/// The most aliases (CNAME and DNAME) a chain is followed through.
pub const MAX_ALIAS_HOPS: usize = 16;
/// The most answer RRsets off an alias chain that are judged.
const MAX_STRAYS: usize = 16;

/// An RRset of an answer section: its owner (lowercase) and type.
type RrsetKey = (Name, RecordType);

/// What a response's answer section says about its question (issue #138).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Shape {
    /// hickory judges the response as it is: an answer or a denial without an alias, a CNAME chain ending in
    /// data, or a CNAME question without a DNAME.
    Plain,
    /// An alias chain judged part by part ([`parts`]): a CNAME chain ending in a denial
    /// (NXDOMAIN or NODATA), one with a wildcard's set whose NSEC3 proof hickory doesn't take for
    /// the whole, or any chain through a DNAME. Or a denial with records that don't answer the
    /// question, whose chain is empty.
    Aliased {
        /// The chain's signed RRsets, in order: each alias (a DNAME for the CNAMEs synthesised
        /// from it), then the data at its end, if any.
        chain: Vec<RrsetKey>,
        /// The name whose denial ends the chain, if one does.
        denied: Option<Name>,
        /// The answer's RRsets off the chain.
        strays: Vec<RrsetKey>,
    },
    /// NXDOMAIN whose name, or the end of its chain, holds data of the question's type, or an
    /// alias whose target can't be told. Judged as hickory judges the whole response, never
    /// Secure.
    Contradicts(&'static str),
    /// An answer not followed to its end: a loop, more than [`MAX_ALIAS_HOPS`] aliases, or more
    /// than [`MAX_STRAYS`] RRsets off the chain.
    Unfollowed(&'static str),
}

/// The target of a record that is an alias of type `rtype` (CNAME or DNAME). hickory reads a
/// DNAME as an unknown type; its target is never compressed (RFC 6672 §2.5).
fn alias_target(r: &Record, rtype: RecordType) -> Option<Name> {
    match &r.data {
        RData::CNAME(t) if rtype == RecordType::CNAME => Some(t.0.to_lowercase()),
        RData::Unknown { code, rdata } if rtype == RecordType::DNAME && *code == rtype => {
            let mut t = Name::from_bytes(&rdata.anything).ok()?;
            t.set_fqdn(true);
            Some(t.to_lowercase())
        }
        _ => None,
    }
}

/// The alias of type `rtype` (CNAME or DNAME) at `name` in `m`'s answer section: its target.
/// `Err` when the answer names more than one (either RRset holds a single record, RFC 2181
/// §10.1, RFC 6672 §2.4): no target can be told.
fn alias_at(m: &Message, name: &Name, rtype: RecordType) -> Result<Option<Name>, Ambiguous> {
    let mut target: Option<Name> = None;
    for r in m.answers.iter().filter(|r| r.name.to_lowercase() == *name) {
        let Some(t) = alias_target(r, rtype) else {
            continue;
        };
        match &target {
            Some(seen) if *seen != t => return Err(Ambiguous((name.clone(), rtype))),
            _ => target = Some(t),
        }
    }
    Ok(target)
}

/// The closest DNAME above `name` in `m`'s answer section: the name it rewrites `name` to
/// (RFC 6672 §2.2), and its owner.
fn dname_above(m: &Message, name: &Name) -> Result<Option<(Name, Name)>, Ambiguous> {
    let mut owner = name.clone();
    let mut kept = 0;
    while !owner.is_root() {
        owner = owner.base_name();
        kept += 1;
        if let Some(target) = alias_at(m, &owner, RecordType::DNAME)? {
            let to = Name::from_labels(name.iter().take(kept)).and_then(|n| n.append_domain(&target));
            return Ok(to.ok().map(|to| (to, owner)));
        }
    }
    Ok(None)
}

/// An alias whose target can't be told ([`alias_at`]), as its set.
#[derive(Debug)]
struct Ambiguous(RrsetKey);

const AMBIGUOUS: &str = "an alias with more than one target";

const CONTRADICTS: &str = "NXDOMAIN with an answer of the question's type";

/// Follows `m`'s alias chain from the question's name (module docs, [`Shape`]). `by_parts`: one that
/// ends in data is judged part by part ([`wildcard_unproved`]).
fn shape(query: &Query, m: &Message, by_parts: bool) -> Shape {
    let qtype = query.query_type();
    let nx = m.metadata.response_code == ResponseCode::NXDomain;
    if !(nx || m.metadata.response_code == ResponseCode::NoError) {
        return Shape::Plain;
    }
    let of_name =
        |r: &Record, name: &Name| r.record_type() != RecordType::RRSIG && r.name.to_lowercase() == *name;
    if qtype == RecordType::ANY && m.answers.iter().any(|r| of_name(r, &query.name().to_lowercase())) {
        return Shape::Plain;
    }
    // The CNAME at a name, and the name a DNAME above it rewrites it to with that DNAME's owner.
    let aliases = |name: &Name| -> Result<_, Ambiguous> {
        Ok((alias_at(m, name, RecordType::CNAME)?, dname_above(m, name)?))
    };
    let mut name = query.name().to_lowercase();
    // A CNAME question: the CNAME at the name is its answer, followed no further: hickory's
    // judgement, unless a DNAME synthesises it.
    if qtype == RecordType::CNAME {
        return match aliases(&name) {
            Err(Ambiguous(_)) => Shape::Contradicts(AMBIGUOUS),
            Ok((Some(_), _)) if nx => Shape::Contradicts(CONTRADICTS),
            Ok((cname, Some((to, owner)))) if !nx && cname.as_ref().is_none_or(|t| *t == to) => {
                aliased(m, vec![(owner, RecordType::DNAME)], &[name], None)
            }
            Ok((Some(_), _)) => Shape::Plain,
            Ok((None, _)) => unanswered(m, name),
        };
    }
    let mut chain: Vec<RrsetKey> = Vec::new();
    // The names followed, and those whose CNAME a DNAME synthesises.
    let mut seen: Vec<Name> = Vec::new();
    let mut synthesised: Vec<Name> = Vec::new();
    let denied = loop {
        if m.answers
            .iter()
            .any(|r| r.record_type() == qtype && r.name.to_lowercase() == name)
        {
            if nx {
                return Shape::Contradicts(CONTRADICTS);
            }
            if !chain.iter().any(|(_, t)| by_parts || *t == RecordType::DNAME) {
                return Shape::Plain;
            }
            chain.push((name, qtype));
            break None;
        }
        let (next, alias) = match aliases(&name) {
            Err(Ambiguous(_)) => return Shape::Contradicts(AMBIGUOUS),
            Ok((Some(t), dname)) if dname.as_ref().is_none_or(|(to, _)| *to != t) => {
                (t, (name.clone(), RecordType::CNAME))
            }
            Ok((_, Some((to, owner)))) => {
                synthesised.push(name.clone());
                (to, (owner, RecordType::DNAME))
            }
            Ok(_) => break Some(name),
        };
        if seen.len() >= MAX_ALIAS_HOPS {
            return Shape::Unfollowed("an alias chain longer than the 16 aliases followed");
        }
        if next == name || seen.contains(&next) {
            return Shape::Unfollowed("an alias loop");
        }
        seen.push(std::mem::replace(&mut name, next));
        if !chain.contains(&alias) {
            chain.push(alias);
        }
    };
    match denied {
        Some(name) if chain.is_empty() => unanswered(m, name),
        denied => aliased(m, chain, &synthesised, denied),
    }
}

/// The shape of a denial of `name` without an alias. Records in its answer section are of other names or
/// types, so it is judged apart from them.
fn unanswered(m: &Message, name: Name) -> Shape {
    if m.answers.is_empty() {
        return Shape::Plain;
    }
    match aliased(m, Vec::new(), &[], Some(name)) {
        // Too many records to judge can't hold back what hickory says of the denial.
        Shape::Unfollowed(why) => Shape::Contradicts(why),
        shape => shape,
    }
}

/// [`Shape::Aliased`] with the answer's RRsets off the chain: those that are neither in `chain`
/// nor a CNAME at a `synthesised` name. An alias among them, or the DNAME a DNAME question's
/// chain ends in, names one target too, or the answer is never Secure.
fn aliased(m: &Message, chain: Vec<RrsetKey>, synthesised: &[Name], denied: Option<Name>) -> Shape {
    let ambiguous = |(owner, rtype): &RrsetKey| alias_at(m, owner, *rtype).is_err();
    if chain.last().is_some_and(ambiguous) {
        return Shape::Contradicts(AMBIGUOUS);
    }
    let mut strays: Vec<RrsetKey> = Vec::new();
    for r in &m.answers {
        let key = (r.name.to_lowercase(), r.record_type());
        if key.1 == RecordType::RRSIG
            || chain.contains(&key)
            || strays.contains(&key)
            || (key.1 == RecordType::CNAME && synthesised.contains(&key.0))
        {
            continue;
        }
        if ambiguous(&key) {
            return Shape::Contradicts(AMBIGUOUS);
        }
        if strays.len() >= MAX_STRAYS {
            return Shape::Unfollowed("more than the 16 answer RRsets off the alias chain that are judged");
        }
        strays.push(key);
    }
    Shape::Aliased {
        chain,
        denied,
        strays,
    }
}

/// `m` without the SOA records whose verified signature, in `judged` (hickory's result for `m`), is of a
/// zone above their owner. Such an owner is no zone, but hickory and [`zone_for`] take it for the one the
/// denial is from, and find no proof of it (issue #2597: `x.incapdns.net`, in the zone `incapdns.net`). The
/// proof is then judged as if the reply had no SOA, which anyone could have left out. An SOA that hickory
/// didn't verify stays, so a forged one makes the answer Bogus as before. An NXDOMAIN keeps its SOA: such a
/// denial needs one. `None` when there is none to leave out.
fn without_parents_soa(m: &Message, judged: &Result<DnsResponse, NetError>) -> Option<Message> {
    if m.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    let judged = judged_message(judged)?;
    let soas = |t: RecordType| {
        judged
            .authorities
            .iter()
            .filter(move |r| r.proof == Proof::Secure && r.record_type() == t)
    };
    let of_parent = |owner: &Name| {
        soas(RecordType::RRSIG).any(|s| {
            s.name == *owner
                && matches!(&s.data, RData::DNSSEC(DNSSECRData::RRSIG(g))
                    if g.input().type_covered == RecordType::SOA && g.input().signer_name != *owner)
        })
    };
    let owners: Vec<&Name> = soas(RecordType::SOA)
        .map(|r| &r.name)
        .filter(|o| of_parent(o))
        .collect();
    if owners.is_empty() {
        return None;
    }
    let mut m = m.clone();
    m.authorities.retain(|r| {
        let soa = match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered == RecordType::SOA,
            _ => r.record_type() == RecordType::SOA,
        };
        !(soa && owners.contains(&&r.name))
    });
    Some(m)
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

/// Whether an NSEC is its zone's apex NSEC (SOA in its types). Two zones have an NSEC at a
/// delegation point (the parent's, without SOA, and the child's apex NSEC, with SOA): each
/// goes with its own zone, whatever the order of the section or the signatures present.
fn apex(r: &Record) -> Option<bool> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::NSEC(n)) => Some(n.type_set().contains(RecordType::SOA)),
        _ => None,
    }
}

/// The authority records that speak for `name` ([`zone_for`]): those its zone signed, with their
/// signatures, and the zone's unsigned records (an unsigned zone's SOA, or a record stripped of
/// its signature). `soa`: whether the zone's SOA is kept.
fn authority_for(m: &Message, name: &Name, soa: bool) -> Vec<Record> {
    let Some(zone) = zone_for(m, name) else {
        return Vec::new();
    };
    // The zone that signed a record: the signer of the RRSIGs over its owner and type (for an
    // NSEC, one on the right side of its owner).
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
        match apex(r) {
            Some(apex) => signers.into_iter().find(|s| (*s == owner) == apex),
            None => signers.into_iter().next(),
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
            match (signer(r, covered), apex(r)) {
                (Some(s), _) => s == zone,
                (None, Some(apex)) => zone.zone_of(&r.name) && (zone == r.name.to_lowercase()) == apex,
                (None, None) => zone.zone_of(&r.name),
            }
        })
        .cloned()
        .collect()
}

/// Puts the names in the data of `m`'s records in lowercase, as they are signed (RFC 4034 §6.2). hickory
/// verifies them so for the types it reads, but sorts a set by them as they came. The others it reads as
/// unknown types, and would verify them as they came. A label's length (at most 63) is never a letter, but
/// the number before the names of some types may look like one. No current server compresses them (RFC 3597
/// §4).
fn lowercase_signed_names(m: &mut Message) {
    let sections = m.answers.iter_mut().chain(&mut m.authorities);
    for r in sections.chain(&mut m.additionals) {
        let (code, rdata) = match &mut r.data {
            RData::Unknown { code, rdata } => (code, rdata),
            read => {
                let names = match read {
                    RData::NS(NS(n)) | RData::PTR(PTR(n)) | RData::CNAME(CNAME(n)) => vec![n],
                    RData::SOA(d) => vec![&mut d.mname, &mut d.rname],
                    RData::MX(d) => vec![&mut d.exchange],
                    RData::SRV(d) => vec![&mut d.target],
                    RData::NAPTR(d) => vec![&mut d.replacement],
                    _ => vec![],
                };
                names.into_iter().for_each(|n| *n = n.to_lowercase());
                continue;
            }
        };
        let names_at = match u16::from(*code) {
            rtype::DNAME | rtype::RP => 0,
            rtype::AFSDB | rtype::RT | rtype::PX | rtype::KX => 2,
            _ => continue,
        };
        if let Some(names) = rdata.anything.get_mut(names_at..) {
            names.make_ascii_lowercase();
        }
    }
}

/// Gives the records of each set in `m` the set's lowest TTL and leaves out those that are there twice. A
/// signature covers neither (RFC 4034 §6.3), but hickory sorts a set by its records' TTLs before their data
/// (issue #2624) and verifies every copy. The lowest, so that no record counts for longer than it did.
fn even_out_sets(m: &mut Message) {
    let set = |r: &Record| (r.name.clone(), r.dns_class, r.record_type());
    for section in [&mut m.answers, &mut m.authorities, &mut m.additionals] {
        let mut lowest = HashMap::new();
        for r in section.iter() {
            let ttl = lowest.entry(set(r)).or_insert(r.ttl);
            *ttl = r.ttl.min(*ttl);
        }
        let mut seen = HashSet::new();
        section.retain_mut(|r| {
            // Signatures aren't signed as a set.
            if r.record_type() == RecordType::RRSIG {
                return true;
            }
            let key = set(r);
            r.ttl = lowest.get(&key).copied().unwrap_or(r.ttl);
            r.data.to_bytes().map_or(true, |data| seen.insert((key, data)))
        });
    }
}

/// The RRset `(owner, rtype)` within `m`, as a positive answer of its own: the RRset with its
/// signatures and, when it was expanded from a wildcard, the NSEC/NSEC3 records of its zone that
/// prove no closer name exists (RFC 4035 §5.3.4; no SOA: hickory searches for the closest
/// encloser from the name).
fn positive_part(m: &Message, (owner, rtype): &RrsetKey, class: DNSClass) -> Message {
    let mut p = m.clone();
    p.metadata.response_code = ResponseCode::NoError;
    p.queries = vec![question_in(owner, *rtype, class)];
    p.answers.retain(|r| {
        r.name.to_lowercase() == *owner
            && match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().type_covered == *rtype,
                _ => r.record_type() == *rtype,
            }
    });
    p.authorities = if p.answers.iter().any(of_wildcard) {
        authority_for(m, owner, false)
            .into_iter()
            .filter(is_proof)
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
    p.queries = vec![question_in(target, qtype, class)];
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

/// The questions and responses an alias chain is judged by ([`Shape::Aliased`]): the chain's
/// RRsets, the denial that ends it, then the RRsets off the chain.
fn parts(
    query: &Query,
    m: &Message,
    chain: &[RrsetKey],
    denied: Option<&Name>,
    strays: &[RrsetKey],
) -> Option<Vec<Part>> {
    let class = query.query_class();
    let positive = |key: &RrsetKey| {
        Some(Part {
            question: question_in(&key.0, key.1, class),
            wire: positive_part(m, key, class).to_vec().ok()?,
            target: false,
            of: None,
        })
    };
    let denial = |name: &Name| {
        Some(Part {
            question: question_in(name, query.query_type(), class),
            wire: denial_part(m, name, query.query_type(), class).to_vec().ok()?,
            target: true,
            of: None,
        })
    };
    chain
        .iter()
        .map(positive)
        .chain(denied.map(denial))
        .chain(strays.iter().map(positive))
        .collect()
}

/// The records of `whole` that answer `query`, each set as a response of its own, in the order they are
/// followed: at most [`MAX_ALIAS_HOPS`] aliases, then the set or the denial at their end, or both where the
/// answer contradicts itself. Without what can't count: signatures by a zone that doesn't contain the record,
/// and in a denial what proves nothing.
fn answering(query: &Query, whole: &Message) -> Vec<Part> {
    let qtype = query.query_type();
    if matches!(qtype, RecordType::ANY | RecordType::RRSIG) {
        return Vec::new();
    }
    let nx = whole.metadata.response_code == ResponseCode::NXDomain;
    let signers = |r: &Record| -> Vec<&Name> {
        let signs = |s: &&Record| s.name == r.name;
        whole
            .authorities
            .iter()
            .filter(signs)
            .filter_map(|s| match &s.data {
                RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered == r.record_type() => {
                    Some(&g.input().signer_name)
                }
                _ => None,
            })
            .collect()
    };
    let counts = |r: &Record| match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(g)) => g.input().signer_name.zone_of(&r.name),
        _ => true,
    };
    let mut m = whole.clone();
    m.answers.retain(counts);
    m.authorities.retain(|r| match r.record_type() {
        RecordType::RRSIG => counts(r),
        // One whose signature goes, here or in [`authority_for`], goes with it.
        RecordType::NSEC | RecordType::NSEC3 => {
            let by_its_zone = |s: &Name| apex(r).is_none_or(|apex| (*s == r.name) == apex);
            signers(r).iter().any(|s| s.zone_of(&r.name) && by_its_zone(s))
        }
        // One that only a zone above signed goes, as in [`without_parents_soa`].
        RecordType::SOA => nx || signers(r).is_empty() || signers(r).contains(&&r.name),
        _ => false,
    });
    let mut name = query.name().to_lowercase();
    let (mut chain, mut denied): (Vec<RrsetKey>, _) = (Vec::new(), None);
    // Once more than the aliases, for what is at their end.
    for _ in 0..=MAX_ALIAS_HOPS {
        let answers = |r: &Record| r.record_type() == qtype && r.name.to_lowercase() == name;
        let data = qtype != RecordType::CNAME && m.answers.iter().any(answers);
        if data {
            chain.push((name.clone(), qtype));
        }
        let (set, next) = match (alias_at(&m, &name, RecordType::CNAME), dname_above(&m, &name)) {
            (Err(Ambiguous(set)), _) | (Ok(None), Err(Ambiguous(set))) => (set, None),
            (Ok(Some(to)), Ok(Some((synthesised, owner)))) if to == synthesised => {
                ((owner, RecordType::DNAME), Some(to))
            }
            (Ok(Some(to)), _) => ((name.clone(), RecordType::CNAME), Some(to)),
            (Ok(None), Ok(Some((to, owner)))) => ((owner, RecordType::DNAME), Some(to)),
            (Ok(None), Ok(None)) => {
                denied = (nx || !data).then_some(name);
                break;
            }
        };
        let again = chain.contains(&set);
        if !again {
            chain.push(set);
        }
        match next {
            Some(to) if !again && qtype != RecordType::CNAME => name = to,
            _ => {
                denied = (nx && qtype == RecordType::CNAME).then_some(name);
                break;
            }
        }
    }
    if let Some(name) = &denied {
        m.authorities
            .retain(|r| r.record_type() != RecordType::SOA || r.name.zone_of(name));
    }
    parts(query, &m, &chain, denied.as_ref(), &[]).unwrap_or_default()
}

/// `m` without the signatures over RRsets that `judged`, hickory's result for it, didn't find
/// Secure. hickory calls such an RRset Bogus also where nothing can be: in a zone that signs its
/// records but has no DS in its parent, when the resolver answers the zone's DNSKEY query with no
/// record (hickory finds that denial Insecure, but only takes the state over from a key). For an
/// RRset without a signature it looks for the delegation instead, and finds it Insecure only with
/// the parent's proof that there is no DS, so an RRset of a secure zone stays Bogus. A
/// DS keeps its signature, as hickory doesn't look for the delegation of one without; where the DS itself is
/// asked for, it is left out instead. Leaving
/// signatures out can't hide an attack either: an attacker could have left them out as well.
fn unverified_removed(m: &Message, q: &Query, judged: &Result<DnsResponse, NetError>) -> Option<Vec<u8>> {
    let judged = judged_message(judged)?;
    let secure = |owner: &Name, t: RecordType| {
        judged
            .answers
            .iter()
            .chain(&judged.authorities)
            .any(|r| r.proof == Proof::Secure && r.record_type() == t && r.name == *owner)
    };
    let of_ds = q.query_type() == RecordType::DS;
    let kept = |r: &Record| match &r.data {
        RData::DNSSEC(DNSSECRData::DS(_)) if of_ds => secure(&r.name, RecordType::DS),
        RData::DNSSEC(DNSSECRData::RRSIG(g)) => {
            (g.input().type_covered == RecordType::DS && !of_ds) || secure(&r.name, g.input().type_covered)
        }
        // It proves nothing without its signature, and hickory would look for the zone of each.
        RData::DNSSEC(DNSSECRData::NSEC(_) | DNSSECRData::NSEC3(_)) => secure(&r.name, r.record_type()),
        _ => true,
    };
    let mut m = m.clone();
    m.answers.retain(kept);
    m.authorities.retain(kept);
    m.additionals.retain(kept);
    if m.answers.is_empty() && m.authorities.is_empty() {
        // hickory names a DS that it couldn't prove only when it judges a record, and `judge_again` needs that name.
        let name = q.name();
        let soa = SOA::new(name.clone(), name.clone(), 0, 0, 0, 0, 0);
        m.authorities
            .push(Record::from_rdata(name.clone(), 0, RData::SOA(soa)));
    }
    m.to_vec().ok()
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
    /// An alias chain's parts ([`parts`]), in order. hickory judged the whole response first and
    /// didn't refuse it.
    Aliased(Vec<Result<DnsResponse, NetError>>),
    Contradicts(Result<DnsResponse, NetError>, &'static str),
    Unfollowed(&'static str),
}

impl Looked {
    /// The outcome, its error text, the result the verdict's details are read from, and which
    /// component decided it (a chain's part, else 0): a chain's first part with the worst
    /// outcome, or the first without one.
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

/// A zone's name as verdicts and their alerts hold it: lowercase, without a final dot, the root
/// as `.`.
pub(super) fn zone_text(name: &str) -> String {
    match name.trim_end_matches('.') {
        "" => ".".into(),
        n => n.to_ascii_lowercase(),
    }
}

/// [`zone_text`] of `zone` as logs write names, which the evidence rules and the public suffix list go by: an
/// internationalised one in its ASCII form, where hickory's text is Unicode.
fn zone_name(zone: &Name) -> String {
    zone_text(&picket_api::names::encode_labels(zone.iter()))
}

/// The name `zone`, a [`zone_text`] of hickory's text, stands for, if that is `name` or above it. Such a text
/// can't be parsed back for every name, one with a slash for instance.
fn zone_above(name: &Name, zone: &str) -> Option<String> {
    let above = std::iter::successors(Some(name.clone()), |n| (!n.is_root()).then(|| n.base_name()));
    above
        .map(|n| (zone_text(&n.to_string()), zone_name(&n)))
        .find(|(text, _)| text == zone)
        .map(|(_, n)| n)
}

/// hickory's proof error for a zone whose DS it didn't find Secure; its name follows.
const DS_SHOULD_EXIST: &str = "ds record should exist: ";

/// The zone named in a hickory proof error (`no dnskey was found: example.`, …), as [`zone_text`] of
/// hickory's text of the name.
fn zone_in_kind(kind: &str) -> Option<String> {
    for p in [
        "no dnskey was found: ",
        "ds record exists, but no dnskey: ",
        "dnskey has no ds: ",
        DS_SHOULD_EXIST,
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
/// | `no dnskey was found`, `ds record exists, but no dnskey`, `dnskey has no ds` (no DNSKEY matches the parent's DS) | 9 DNSKEY Missing |
/// | `not a zone signing key` (the key lacks the Zone Key bit) | 11 No Zone Key Bit Set |
/// | `ds record should exist` without NSEC/NSEC3 in the answer | 12 NSEC Missing |
/// | an NSEC proof that fails with no NSEC/NSEC3 in the answer | 12 NSEC Missing |
/// | a signature that didn't verify, or any other error, when a signature of what failed was expired / not yet valid at its time | 7 Signature Expired / 8 Signature Not Yet Valid |
/// | everything else (revoked or insecure keys, algorithm mismatch, bad crypto, a bad denial) | 6 DNSSEC Bogus |
///
/// Codes 1 and 2 (unsupported DNSKEY algorithm, unsupported DS digest) never apply: hickory
/// proves those answers Insecure, not Bogus. Not so for a key of a size it can't check, RSA below 1024
/// bits: when the DS is for such a key, hickory can say that no DNSKEY matches it, code 9
/// (`docs/decisions/0040-dnssec-assurance.md`).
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
        Some(k)
            if k.contains("no dnskey was found")
                || k.contains("ds record exists, but no dnskey")
                || k.contains("dnskey has no ds") =>
        {
            DNSKEY_MISSING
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

/// The chain's cell: the one its checks all fell in, or empty (never reused) when a signature
/// boundary lies between the first and the last check, as the verdict then holds at no single
/// time.
fn chain_cell(bounds: &[u64], (first, last): (u64, u64)) -> (u64, u64) {
    let c = cell(bounds, first);
    if c == cell(bounds, last) { c } else { (0, 0) }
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
    /// still in theirs `now` (core's clock, Unix seconds), and found within [`MEMO_MAX_AGE`].
    pub fn get(&self, answer_id: &str, t: u64, now: u64) -> Option<Verdict> {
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
                lookups: 0,
                ..v.clone()
            })
    }

    /// Keeps a verdict a validation found, unless it can't be reused (its chain cell is empty).
    pub fn put(&self, answer_id: &str, v: &Verdict) {
        if v.retry() || v.chain_unfit || v.unreachable || v.chain_cell.0 >= v.chain_cell.1 {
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

    #[cfg(feature = "testkit")]
    #[doc(hidden)]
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
    let mut n = Name::from_labels(labels.iter().map(Vec::as_slice)).ok()?;
    n.set_fqdn(true);
    Some(n.to_lowercase())
}

/// Obsolete types whose signatures can't be checked: they are signed over lowercase, uncompressed
/// names, and hickory gives their data as it came, where most of them may be compressed. A valid
/// answer would look bogus.
const UNVERIFIABLE: [u16; 8] = [
    rtype::MD,
    rtype::MF,
    rtype::MB,
    rtype::MG,
    rtype::MR,
    rtype::MINFO,
    rtype::NXT,
    rtype::A6,
];

/// Parses a log-text qtype (`A`, `AAAA`, `TYPE65`), or `*` for `ANY`; none for an [`UNVERIFIABLE`]
/// one. The edge writes picket-wire's mnemonics, and hickory's own parser knows fewer than half of
/// them.
pub fn parse_qtype(text: &str) -> Option<RecordType> {
    if text == "*" {
        return Some(RecordType::ANY);
    }
    rtype_from_text(text)
        .filter(|n| !UNVERIFIABLE.contains(n))
        .map(RecordType::from)
}

/// Validates a logged answer. When it gets no verdict as a whole (a request failed, or it is over a limit), the
/// records that answer the question are judged by themselves ([`answering`]): records beside them mustn't hold
/// back a Bogus. That second round has the same [`Limits`] as the first, all its parts together. It ends at the
/// first part without a verdict: then the answer has none either.
pub async fn validate_logged(shared: &Shared, query: Query, wire: &[u8], as_of: u64) -> Verdict {
    let subject = Subject::Logged {
        query: query.clone(),
        wire,
    };
    let mut whole = Box::pin(validate(shared, subject, as_of)).await;
    let undecided = |v: &Verdict| {
        v.failed.is_some() || v.unreachable || v.outcome.is_none_or(|o| o == Outcome::Indeterminate)
    };
    if whole.unreachable || !undecided(&whole) {
        return whole;
    }
    let Ok(m) = Message::from_vec(wire) else {
        return whole;
    };
    let parts = answering(&query, &m);
    let size = |m: &Message| m.answers.len() + m.authorities.len() + m.additionals.len();
    // Nothing was left out, so this would be the same check again.
    if let [p] = parts.as_slice()
        && whole.failed.is_some()
        && Message::from_vec(&p.wire).is_ok_and(|p| size(&p) == size(&m))
    {
        return whole;
    }
    let mut shared = shared.clone();
    for p in parts {
        let subject = Subject::Logged {
            query: p.question,
            wire: &p.wire,
        };
        let part = Box::pin(validate(&shared, subject, as_of)).await;
        whole.requests += part.requests;
        whole.lookups += part.lookups;
        if undecided(&part) {
            break;
        }
        if part.outcome == Some(Outcome::Bogus) {
            let proof = part.proof.unwrap_or_default();
            return Verdict {
                requests: whole.requests,
                lookups: whole.lookups,
                rcode: whole.rcode.or(part.rcode),
                proof: Some(format!("{proof} (judged without the answer's other records)")),
                ..part
            };
        }
        let left = &mut shared.limits;
        left.requests = left.requests.saturating_sub(part.requests);
        left.lookups = left.lookups.saturating_sub(part.lookups);
        left.work = left.work.saturating_sub(part.work);
        left.time = left.time.saturating_sub(part.time);
    }
    whole
}

/// Validates one subject as a whole.
pub async fn validate(shared: &Shared, subject: Subject<'_>, as_of: u64) -> Verdict {
    let (query, logged, fallback) = match subject {
        Subject::Logged { query, wire } => (query.clone(), Some(Arc::new((query, wire.to_vec()))), None),
        Subject::Fallback { query } => (query.clone(), None, Some(query)),
    };
    // A logged answer's alias chain is read from its wire, a fallback answer's once it came.
    let logged_msg = logged.as_ref().and_then(|l| Message::from_vec(&l.1).ok());
    let trace = Arc::new(Mutex::new(Trace::default()));
    let waits = Arc::new(RateWaits::default());
    let part: Arc<Mutex<Option<Part>>> = Arc::default();
    let turn: Arc<AtomicBool> = Arc::default();
    let adapter = Adapter {
        shared: shared.clone(),
        logged,
        fallback,
        part: part.clone(),
        trace: trace.clone(),
        waits: waits.clone(),
        turn: turn.clone(),
    };
    // One validator, and so one validation cache, per lookup (issue #138): hickory's cache keys
    // a proof by its query, not by the time it was judged against, so a chain proof judged as of
    // now must never stand in for a part judged as of the response's time.
    let fresh = || {
        DnssecDnsHandle::with_trust_anchor(adapter.clone(), shared.anchors.clone())
            .nsec3_iteration_limits(Some(MAX_NSEC3_ITERATIONS), Some(MAX_NSEC3_ITERATIONS))
            .validation_cache_size(64)
    };
    let captured: Arc<Mutex<Vec<String>>> = Arc::default();
    let opts = DnsRequestOptions::default();
    // hickory judges the whole response first (its response-wide checks, a fallback answer's
    // fetch); an alias chain is then judged part by part ([`Shape::Aliased`]).
    // Each lookup's proof errors are kept apart, so the verdict's details are those of the
    // lookup that decided it ([`Diag`]).
    let fut = {
        let (fresh, query, trace, captured, part, adapter) = (
            &fresh,
            query.clone(),
            trace.clone(),
            captured.clone(),
            &part,
            &adapter,
        );
        let started = tokio::time::Instant::now();
        async move {
            let kinds = || {
                captured
                    .lock()
                    .map(|mut g| std::mem::take(&mut *g))
                    .unwrap_or_default()
            };
            let sigs_seen = || trace.lock().map(|t| t.rrsigs.len()).unwrap_or(0);
            let whole = with_gaps_filled(fresh().lookup(query.clone(), opts).first_answer().await);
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
            // `first`, or for a Bogus one hickory's result for `wire` in the answer's place, if `takes` takes
            // it. Whatever else comes of that, the first result stands as it was. A request that fails in that look
            // counts only if `doubt`: the first look may have been wrong. With that look's proof errors.
            let rejudge = async |first: Result<DnsResponse, NetError>,
                                 q: &Query,
                                 wire: Vec<u8>,
                                 of: Option<Of>,
                                 doubt: bool,
                                 takes: &(dyn Fn(Outcome, &Result<DnsResponse, NetError>) -> bool + Sync)| {
                if outcome_of(&first).0 != Some(Outcome::Bogus) {
                    return (first, Vec::new());
                }
                if let Ok(mut g) = part.lock() {
                    *g = Some(Part {
                        question: q.clone(),
                        wire,
                        target: false,
                        of,
                    });
                }
                let failures = || {
                    trace
                        .lock()
                        .map(|t| (t.failed.clone(), t.unreachable, t.cut_unknown))
                        .unwrap_or_default()
                };
                let before = failures();
                let again = with_gaps_filled(fresh().lookup(q.clone(), opts).first_answer().await);
                let errors = kinds();
                if outcome_of(&again).0.is_some_and(|o| takes(o, &again)) {
                    return (again, errors);
                }
                if !doubt && let Ok(mut t) = trace.lock() {
                    (t.failed, t.unreachable, t.cut_unknown) = before;
                }
                (first, errors)
            };
            // A Bogus result is judged once more without the signatures that didn't verify
            // ([`unverified_removed`]) and without the DS records that weren't proved ([`Trace::unproved_ds`]), then
            // without what came beside an alias for a DS ([`Trace::only_alias`]), and only an Insecure one takes its
            // place. `kinds`: the first look's proof errors.
            let judge_again = async |first: Result<DnsResponse, NetError>,
                                     q: &Query,
                                     m: Option<&Message>,
                                     kinds: &[String]| {
                let Some(wire) = m.and_then(|m| unverified_removed(m, q, &first)) else {
                    return first;
                };
                let leave_out = |zones: &[String]| {
                    if let Ok(mut t) = trace.lock() {
                        t.unproved_ds = zones.to_vec();
                    }
                };
                let set_only_alias = |on: bool| {
                    if let Ok(mut t) = trace.lock() {
                        t.only_alias = on;
                    }
                };
                let named = |kinds: &[String]| -> Vec<String> {
                    let unproved = kinds.iter().filter(|k| k.contains(DS_SHOULD_EXIST));
                    unproved.filter_map(|k| zone_in_kind(k)).collect()
                };
                let (mut judged, mut zones) = (first, named(kinds));
                for only_alias in [false, true] {
                    if only_alias {
                        let aliased = trace.lock().is_ok_and(|t| t.aliased_ds);
                        if !aliased || outcome_of(&judged).0 != Some(Outcome::Bogus) {
                            break;
                        }
                        set_only_alias(true);
                    }
                    // Once more while that finds another such zone, as hickory names one only where it gets to it.
                    for _ in 0..MAX_UNPROVED_LEVELS {
                        leave_out(&zones);
                        // hickory found no DS or no key for a zone, or an alias in place of the DS, so the answer may
                        // be an insecure one. A DS question's may be, too: hickory judges a DS without a signature
                        // before it looks for the zone.
                        let keyless = trace.lock().is_ok_and(|t| t.dnskeys.values().any(Vec::is_empty));
                        let doubt =
                            only_alias || keyless || !zones.is_empty() || q.query_type() == RecordType::DS;
                        let insecure = |o, _: &Result<DnsResponse, NetError>| o == Outcome::Insecure;
                        let (again, kinds) = rejudge(judged, q, wire.clone(), None, doubt, &insecure).await;
                        judged = again;
                        let more: Vec<String> =
                            named(&kinds).into_iter().filter(|z| !zones.contains(z)).collect();
                        if more.is_empty() || outcome_of(&judged).0 != Some(Outcome::Bogus) {
                            break;
                        }
                        zones.extend(more);
                    }
                }
                set_only_alias(false);
                leave_out(&[]);
                judged
            };
            let stripped = without_parents_soa(m, &whole);
            let m = stripped.as_ref().unwrap_or(m);
            match shape(&query, m, wildcard_unproved(&whole, m)) {
                Shape::Plain => {
                    let whole = match stripped.as_ref().and_then(|m| m.to_vec().ok()) {
                        Some(wire) => {
                            rejudge(whole, &query, wire, None, true, &|o, _| o != Outcome::Bogus)
                                .await
                                .0
                        }
                        None => whole,
                    };
                    let mut judged = judge_again(whole, &query, Some(m), &whole_diag.kinds).await;
                    // Upstreams sometimes leave a signature out. One that comes on asking again counts if it
                    // makes the logged records Secure now, or those of them that were Bogus (an alias into an
                    // unsigned zone); the fresh reply's own records never do.
                    for _ in 0..SIGNATURE_TRIES {
                        let used = started.elapsed().saturating_sub(adapter.waits.total());
                        if !only_unsigned(m, &judged) || used > VALIDATION_TIMEOUT / 2 {
                            break;
                        }
                        // A slow reply mustn't cost the verdict there is.
                        let asked = within(VALIDATION_TIMEOUT / 4, &adapter.waits, adapter.request(&query));
                        let Some(Ok((wire, by))) = asked.await else {
                            break;
                        };
                        adapter.note_answered(by.as_ref());
                        let fresh = Message::from_vec(&wire).ok();
                        if let Some(wire) = fresh.and_then(|f| with_signatures(m, &f)) {
                            if let Ok(mut t) = trace.lock() {
                                t.fallback_at = None;
                            }
                            let faulty = sets_with(&judged, Proof::Bogus);
                            let takes = |o, again: &Result<DnsResponse, NetError>| {
                                let secure = sets_with(again, Proof::Secure);
                                o == Outcome::Secure
                                    || (o == Outcome::Insecure && faulty.iter().all(|k| secure.contains(k)))
                            };
                            judged = rejudge(judged, &query, wire, Some(Of::Fallback), true, &takes)
                                .await
                                .0;
                        }
                    }
                    (Looked::Plain(judged), vec![whole_diag])
                }
                Shape::Contradicts(why) => (
                    Looked::Contradicts(judge_again(whole, &query, Some(m), &whole_diag.kinds).await, why),
                    vec![whole_diag],
                ),
                Shape::Unfollowed(why) => (Looked::Unfollowed(why), Vec::new()),
                Shape::Aliased {
                    chain,
                    denied,
                    strays,
                } => {
                    let Some(parts) = parts(&query, m, &chain, denied.as_ref(), &strays) else {
                        return (
                            Looked::Plain(Err(NetError::from("the alias chain can't be written"))),
                            Vec::new(),
                        );
                    };
                    let mut results = Vec::with_capacity(parts.len());
                    let mut diags = Vec::with_capacity(parts.len());
                    for p in parts {
                        let from = sigs_seen();
                        let (q, message) = (p.question.clone(), Message::from_vec(&p.wire).ok());
                        if let Ok(mut g) = part.lock() {
                            *g = Some(p);
                        }
                        let first = with_gaps_filled(fresh().lookup(q.clone(), opts).first_answer().await);
                        let diag = Diag {
                            kinds: kinds(),
                            message,
                            sigs: Some(from..sigs_seen()),
                        };
                        results.push(judge_again(first, &q, diag.message.as_ref(), &diag.kinds).await);
                        diags.push(diag);
                    }
                    (Looked::Aliased(results), diags)
                }
            }
        }
    };
    // A DS denied from further up needs the whole proof. Only an Insecure verdict can rest on such a reply, so
    // for one each is judged by itself.
    let fut = {
        let (fresh, trace, part) = (&fresh, trace.clone(), &part);
        async move {
            let (looked, diags) = fut.await;
            let verdict = looked.verdict();
            let mut unproved = false;
            if verdict.0 == Some(Outcome::Insecure) {
                let replies = trace
                    .lock()
                    .map(|mut t| std::mem::take(&mut t.denied_above))
                    .unwrap_or_default();
                for p in replies {
                    let q = p.question.clone();
                    if let Ok(mut g) = part.lock() {
                        *g = Some(p);
                    }
                    let judged = fresh().lookup(q, opts).first_answer().await;
                    unproved |= judged.is_ok_and(|m| ds_denied_from_above(&m));
                }
            }
            (verdict, diags, unproved)
        }
    };
    let fut = tracing::instrument::WithSubscriber::with_subscriber(fut, capture_dispatch());
    let times = Arc::new(AsOf {
        logged: as_of,
        next: AtomicU64::new(as_of),
    });
    let fut = CAPTURED.scope(captured.clone(), AS_OF.scope(times, fut));
    // The timeout bounds the validation's own work and requests.
    let started = tokio::time::Instant::now();
    let mut fut = std::pin::pin!(fut);
    let mut work = Duration::ZERO;
    let bounded = std::future::poll_fn(|cx| {
        let from = Instant::now();
        turn.store(true, Ordering::Relaxed);
        let polled = fut.as_mut().poll(cx);
        work += from.elapsed();
        let lookups = trace.lock().map_or(u32::MAX, |t| t.lookups);
        match polled {
            Poll::Pending if work > shared.limits.work || lookups > shared.limits.lookups => {
                Poll::Ready(None)
            }
            polled => polled.map(Some),
        }
    });
    let ended = |why: &str| {
        let ended = Looked::Plain(Err(NetError::from(why.to_string())));
        (ended.verdict(), Vec::new(), false)
    };
    let done = match within(shared.limits.time, &waits, bounded).await {
        Some(Some(done)) => done,
        Some(None) => ended("the validation took too much work"),
        None => ended("the validation timed out"),
    };
    let ((mut outcome, mut err_text, result, decided), diags, unproved_ds) = done;
    let mut t = std::mem::take(&mut *trace.lock().unwrap_or_else(PoisonError::into_inner));
    if unproved_ds {
        (outcome, err_text) = (Some(Outcome::Bogus), Some(DS_UNPROVED.into()));
    }
    // Below an unsigned zone a DS never has a signature, so it needn't be asked for again and again.
    if outcome == Some(Outcome::Insecure) && t.failed.is_none() {
        for (key, (_, (wire, by))) in std::mem::take(&mut t.empty) {
            let now = clock_secs(&shared.clock);
            if let Ok(m) = Message::from_vec(&wire)
                && !just_ended(&m, now)
            {
                shared.cache.put(key, wire, by, &m, now);
            }
        }
    }
    // The deciding lookup's proof errors, response and signatures; else whatever the validation
    // saw.
    let diag = decided.and_then(|i| diags.into_iter().nth(i)).unwrap_or_default();
    let kinds = if diag.kinds.is_empty() && diag.message.is_none() {
        captured.lock().map(|g| g.clone()).unwrap_or_default()
    } else {
        diag.kinds
    };
    let mut v = Verdict {
        work,
        time: started.elapsed().saturating_sub(waits.total()),
        chain: std::mem::take(&mut t.chain),
        answered: std::mem::take(&mut t.answered),
        failed: t.failed.clone(),
        unreachable: t.unreachable,
        stale: t.stale,
        requests: t.requests,
        lookups: t.lookups,
        rcode: t.rcode.clone(),
        cell: cell(&t.bounds, as_of),
        chain_cell: if t.bounds_dropped {
            (0, 0)
        } else {
            chain_cell(&t.chain_bounds, t.chain_checked.unwrap_or((as_of, as_of)))
        },
        ..Verdict::default()
    };
    if v.unreachable {
        return v;
    }
    if outcome.is_none() && v.failed.is_none() {
        v.failed = err_text.clone();
    }
    if outcome == Some(Outcome::Bogus) && t.cut_unknown {
        v.failed
            .get_or_insert_with(|| "a DS query that looks for the zone failed".into());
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
        // The deciding lookup's signatures; every one the validation saw when none decided.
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
                .filter(|s| {
                    bogus
                        .iter()
                        .any(|(owner, t)| *t == s.covered && *owner == s.owner)
                })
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
        // The broken zone: named by a chain error, else the signer of what failed, else the owner of the
        // negative answer's SOA. Nothing verified the last two, so whoever wrote the answer chose them. So
        // the zone has to hold the name asked for or an alias's target. A public suffix or the root counts only
        // when it was asked for itself, and for its keys and a DS right below it (or below a suffix in it, such as co.jp
        // in jp) from a reply about the chain. Else none is told, and the verdict is about the name.
        let targets = original.into_iter().flat_map(|m| &m.answers).filter_map(|r| {
            alias_target(r, RecordType::CNAME).or_else(|| alias_target(r, RecordType::DNAME))
        });
        // A part of an alias chain has a question of its own.
        let asked = original.into_iter().flat_map(|m| &m.queries).chain([&query]);
        let names: Vec<Name> = asked.map(|q| q.name().to_lowercase()).chain(targets).collect();
        let holds = |zone: &Name| names.iter().any(|n| zone.zone_of(n));
        let wide = |zone: &Name| zone.is_root() || crate::psl::is_public_suffix(&zone_name(zone));
        let itself = |zone: &Name| *zone == query.name().to_lowercase();
        let signer = |s: &SigSeen| {
            let above = s.owner.base_name();
            let delegates = s.covered == RecordType::DS && (s.signer == above || wide(&above));
            let own = s.chain && (s.covered == RecordType::DNSKEY || delegates);
            let counts = s.signer.zone_of(&s.owner) && (!wide(&s.signer) || own || itself(&s.signer));
            (counts && holds(&s.signer)).then(|| zone_name(&s.signer))
        };
        let soa = |r: &Record| {
            let zone = r.name.to_lowercase();
            let own = itself(&zone) || !wide(&zone);
            (r.record_type() == RecordType::SOA && own && holds(&zone)).then(|| zone_name(&zone))
        };
        v.zone = kind
            .as_deref()
            .and_then(zone_in_kind)
            .and_then(|z| names.iter().find_map(|n| zone_above(n, &z)))
            .or_else(|| covering.iter().find_map(|s| signer(s)))
            .or_else(|| original.and_then(|m| m.authorities.iter().find_map(soa)));
        let now = clock_secs(&shared.clock);
        let unfit = |name: &Name| {
            [RecordType::DNSKEY, RecordType::DS].iter().any(|qtype| {
                let reply = t.empty.get(&(name.to_string(), u16::from(*qtype)));
                reply
                    .and_then(|(_, (wire, _))| Message::from_vec(wire).ok())
                    .is_some_and(|m| is_empty_reply(&m) || just_ended(&m, now))
            })
        };
        // Or the denial of a delegation, which is of the zone above the name it is about.
        let old = covering.iter().all(|s| s.chain)
            && covering.iter().any(|s| s.window.just_ended())
            && t.empty
                .values()
                .any(|(_, (wire, _))| Message::from_vec(wire).is_ok_and(|m| just_ended(&m, now)));
        // Where no zone is told, it may be that of any name in question.
        let broken = v
            .zone
            .as_deref()
            .and_then(parse_name)
            .map_or_else(|| names.clone(), |z| vec![z]);
        v.chain_unfit = outcome == Some(Outcome::Bogus)
            && (old
                || broken.into_iter().any(|n| {
                    std::iter::successors(Some(n), |n| (!n.is_root()).then(|| n.base_name()))
                        .any(|n| unfit(&n))
                }));
        // hickory reports a zone whose DNSKEYs all lack the Zone Key bit as having no DNSKEY
        // (their signatures can't verify, so none counts): with keys fetched for that zone and
        // none a zone key, it is No Zone Key Bit Set (11) (RFC 8914 §4.12).
        if v.ede == Some(9)
            && let Some(z) = v.zone.as_deref()
            && let Some(keys) = t.dnskeys.iter().find(|(n, _)| zone_name(n) == z).map(|(_, k)| k)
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
                v.zone = v.zone.take().or_else(|| signer(sig));
            } else if same_tag.iter().all(|zone| !zone) {
                v.ede = Some(11);
                v.zone = v.zone.take().or_else(|| signer(sig));
            }
        }
    }
    v
}

/// The question of a subject.
pub fn question(qname: &Name, qtype: RecordType) -> Query {
    question_in(qname, qtype, DNSClass::IN)
}

fn question_in(qname: &Name, qtype: RecordType, class: DNSClass) -> Query {
    let mut q = Query::query(qname.clone(), qtype);
    q.set_query_class(class);
    q
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_net::proto::dnssec::rdata::NSEC;
    use hickory_net::proto::dnssec::{Algorithm, Proof};
    use hickory_net::proto::op::{MessageType, OpCode};
    use hickory_net::proto::rr::SerialNumber;
    use hickory_net::proto::rr::rdata::{A, CNAME, NULL, SOA};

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

    /// Issue #2632: from a later reply only the signatures that the logged sets came without are taken, and
    /// only where nothing else is wrong with the answer. (With those of a wildcard comes its proof; there is
    /// none here.)
    #[test]
    fn a_later_reply_gives_missing_signatures_only() {
        let (alias, target) = ("www.test.", "cdn.test.");
        let of = |answers: &[Record]| msg(alias, RecordType::A, ResponseCode::NoError, answers.to_vec()).1;
        let signed = |owner: &str, t: RecordType| sig(owner, t, "test.", 2);
        let logged = of(&[
            cname(alias, target),
            a(target),
            signed(target, RecordType::A),
            signed(alias, RecordType::A),
        ]);
        let taken = |fresh: &[Record]| {
            let wire = with_signatures(&logged, &of(fresh))?;
            let m = Message::from_vec(&wire).unwrap();
            assert_eq!(m.answers[..4], logged.answers);
            Some(m.answers[4..].to_vec())
        };
        let missing = signed(alias, RecordType::CNAME);
        assert_eq!(
            taken(&[
                cname(alias, "evil.test."),
                missing.clone(),
                a(target),
                signed(target, RecordType::A),
                signed(alias, RecordType::AAAA),
                signed("other.test.", RecordType::CNAME),
            ]),
            Some(vec![missing])
        );
        assert_eq!(
            taken(&[cname(alias, target), signed(target, RecordType::A)]),
            None
        );

        let judged = |proofs: [Proof; 2]| {
            let mut m = logged.clone();
            for (r, proof) in m.answers.iter_mut().zip(proofs) {
                r.proof = proof;
            }
            DnsResponse::from_message(m).map_err(NetError::from)
        };
        use Proof::{Bogus, Insecure, Secure};
        for (proofs, only) in [
            ([Bogus, Secure], true),
            ([Bogus, Insecure], true),
            // The signature there is doesn't hold.
            ([Bogus, Bogus], false),
            ([Secure, Bogus], false),
            ([Secure, Secure], false),
            ([Insecure, Secure], false),
        ] {
            assert_eq!(only_unsigned(&logged, &judged(proofs)), only, "{proofs:?}");
        }
        // An answer without a set that lacks a signature: a denial, Bogus as it has no SOA.
        let mut denial = msg(alias, RecordType::A, ResponseCode::NXDomain, vec![]).1;
        let mut proof = nsec("test.", "z.test.");
        proof.proof = Secure;
        denial.authorities.push(proof);
        let judged = DnsResponse::from_message(denial.clone()).map_err(NetError::from);
        assert_eq!(outcome_of(&judged).0, Some(Outcome::Bogus));
        assert!(!only_unsigned(&denial, &judged));

        // The sets of a proof, without the signatures.
        let mut m = logged.clone();
        for (r, proof) in m.answers.iter_mut().zip([Bogus, Secure, Bogus]) {
            r.proof = proof;
        }
        let m = DnsResponse::from_message(m).map_err(NetError::from);
        assert_eq!(sets_with(&m, Bogus), [(n(alias), RecordType::CNAME)]);
        assert_eq!(sets_with(&m, Secure), [(n(target), RecordType::A)]);
    }

    /// Issue #138: how an answer section reads, from its structure alone (pure classification:
    /// no signature is checked here).
    #[test]
    fn cname_chains_take_their_shape() {
        use RecordType::{A as TA, AAAA, CNAME as TC};
        use ResponseCode::{NXDomain, NoError, ServFail};
        let shape_of = |qname, qtype, rcode, answers| {
            let (q, m) = msg(qname, qtype, rcode, answers);
            shape(&q, &m, false)
        };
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
        // No CNAME, or any rcode hickory judges.
        assert_eq!(shape_of("a.test.", TA, NXDomain, vec![]), Shape::Plain);
        assert_eq!(
            shape_of("a.test.", TA, ServFail, vec![cname("a.test.", "b.test.")]),
            Shape::Plain
        );
        // Records that don't answer the question stand beside a denial of its name.
        for qtype in [TA, TC, RecordType::ANY] {
            for rcode in [NoError, NXDomain] {
                assert_eq!(
                    shape_of("a.test.", qtype, rcode, vec![a("b.test.")]),
                    Shape::Aliased {
                        chain: vec![],
                        denied: Some(n("a.test.")),
                        strays: vec![(n("b.test."), TA)],
                    },
                    "{qtype} {rcode}"
                );
            }
        }
        assert_eq!(
            shape_of("a.test.", RecordType::ANY, NoError, vec![a("a.test.")]),
            Shape::Plain
        );
        let many = (0..=MAX_STRAYS).map(|i| a(&format!("b{i}.test."))).collect();
        assert!(matches!(
            shape_of("a.test.", TA, NoError, many),
            Shape::Contradicts(_)
        ));
        // A CNAME question: its CNAME is the answer (hickory's judgement); NXDOMAIN beside it is
        // a contradiction.
        assert_eq!(
            shape_of("a.test.", TC, NoError, vec![cname("a.test.", "b.test.")]),
            Shape::Plain
        );
        assert_eq!(
            shape_of("a.test.", TC, NXDomain, vec![cname("a.test.", "b.test.")]),
            Shape::Contradicts(CONTRADICTS)
        );
        // A chain ending without data: each CNAME, then the target's denial.
        assert_eq!(
            shape_of(
                "A.test.",
                TA,
                NXDomain,
                vec![cname("a.test.", "B.test."), cname("b.test.", "c.test.")]
            ),
            Shape::Aliased {
                chain: vec![(n("a.test."), TC), (n("b.test."), TC)],
                denied: Some(n("c.test.")),
                strays: vec![],
            }
        );
        // NODATA for another type at the end of the chain is a denial; the other type is off it.
        assert_eq!(
            shape_of(
                "a.test.",
                AAAA,
                NoError,
                vec![cname("a.test.", "b.test."), a("b.test.")]
            ),
            Shape::Aliased {
                chain: vec![(n("a.test."), TC)],
                denied: Some(n("b.test.")),
                strays: vec![(n("b.test."), TA)],
            }
        );
        // The rcode contradicts the data.
        for answers in [
            vec![a("a.test.")],
            vec![cname("a.test.", "b.test."), a("b.test.")],
        ] {
            assert_eq!(
                shape_of("a.test.", TA, NXDomain, answers),
                Shape::Contradicts(CONTRADICTS)
            );
        }
        // A CNAME that names more than one target can't be followed; the same target twice is
        // one target.
        for qtype in [TA, TC] {
            assert_eq!(
                shape_of(
                    "a.test.",
                    qtype,
                    NoError,
                    vec![cname("a.test.", "b.test."), cname("a.test.", "c.test.")]
                ),
                Shape::Contradicts(AMBIGUOUS)
            );
        }
        assert!(matches!(
            shape_of(
                "a.test.",
                TA,
                NoError,
                vec![cname("a.test.", "b.test."), cname("a.test.", "b.test.")]
            ),
            Shape::Aliased { .. }
        ));
        // The chain is followed through MAX_ALIAS_HOPS CNAMEs and ends there; one more is not
        // followed, nor is a loop.
        let chain = |len: usize| {
            (0..len)
                .map(|i| cname(&format!("h{i}.test."), &format!("h{}.test.", i + 1)))
                .collect::<Vec<_>>()
        };
        match shape_of("h0.test.", TA, NXDomain, chain(MAX_ALIAS_HOPS)) {
            Shape::Aliased { chain, denied, .. } => {
                assert_eq!(chain.len(), MAX_ALIAS_HOPS);
                assert_eq!(denied, Some(n(&format!("h{MAX_ALIAS_HOPS}.test."))));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            shape_of("h0.test.", TA, NXDomain, chain(MAX_ALIAS_HOPS + 1)),
            Shape::Unfollowed(_)
        ));
        for answers in [
            vec![cname("a.test.", "a.test.")],
            vec![cname("a.test.", "b.test."), cname("b.test.", "a.test.")],
        ] {
            assert!(matches!(
                shape_of("a.test.", TA, NoError, answers),
                Shape::Unfollowed(_)
            ));
        }
    }

    /// Issue #270: a DNAME stands for the CNAMEs synthesised from it, whatever ends the chain.
    #[test]
    fn dname_chains_take_their_shape() {
        use RecordType::{A as TA, CNAME as TC, DNAME as TD};
        use ResponseCode::{NXDomain, NoError};
        let shape_of = |qname, qtype, rcode, answers| {
            let (q, m) = msg(qname, qtype, rcode, answers);
            shape(&q, &m, false)
        };
        let aliased = |chain: &[(&str, RecordType)], denied: Option<&str>, strays: &[(&str, RecordType)]| {
            let keys = |l: &[(&str, RecordType)]| l.iter().map(|(o, t)| (n(o), *t)).collect();
            Shape::Aliased {
                chain: keys(chain),
                denied: denied.map(n),
                strays: keys(strays),
            }
        };
        let d = || dname("d.test.", "O.test.");
        let synthesised = || cname("x.d.test.", "x.o.test.");
        let dn = ("d.test.", TD);
        // Data or a denial at the end; the DNAME without its CNAME rewrites the name as well.
        for answers in [
            vec![d(), synthesised(), a("x.o.test.")],
            vec![d(), a("x.o.test.")],
        ] {
            assert_eq!(
                shape_of("X.d.test.", TA, NoError, answers),
                aliased(&[dn, ("x.o.test.", TA)], None, &[])
            );
        }
        assert_eq!(
            shape_of("x.d.test.", TA, NXDomain, vec![d(), synthesised()]),
            aliased(&[dn], Some("x.o.test."), &[])
        );
        assert_eq!(
            shape_of(
                "x.d.test.",
                TA,
                NXDomain,
                vec![d(), synthesised(), a("x.o.test.")]
            ),
            Shape::Contradicts(CONTRADICTS)
        );
        // A CNAME question: answered by the synthesised CNAME, there or not.
        for answers in [vec![d(), synthesised()], vec![d()]] {
            assert_eq!(
                shape_of("x.d.test.", TC, NoError, answers),
                aliased(&[dn], None, &[])
            );
        }
        // A CNAME the DNAME doesn't synthesise stands at its own owner, the DNAME off the chain.
        let other = || cname("x.d.test.", "else.test.");
        assert_eq!(
            shape_of("x.d.test.", TA, NXDomain, vec![d(), other()]),
            aliased(&[("x.d.test.", TC)], Some("else.test."), &[dn])
        );
        assert_eq!(
            shape_of("x.d.test.", TC, NoError, vec![d(), other()]),
            Shape::Plain
        );
        // A DNAME doesn't rewrite its own owner, and the closest one applies.
        assert_eq!(
            shape_of("d.test.", TA, NoError, vec![d()]),
            aliased(&[], Some("d.test."), &[dn]),
            "no alias at the name"
        );
        assert_eq!(
            shape_of(
                "y.x.d.test.",
                TA,
                NXDomain,
                vec![d(), dname("x.d.test.", "p.test.")]
            ),
            aliased(&[("x.d.test.", TD)], Some("y.p.test."), &[dn])
        );
        // The same DNAME twice in a chain is one part; a DNAME into itself never ends.
        assert_eq!(
            shape_of(
                "x.d.test.",
                TA,
                NXDomain,
                vec![d(), cname("x.o.test.", "y.d.test.")]
            ),
            aliased(&[dn, ("x.o.test.", TC)], Some("y.o.test."), &[])
        );
        assert!(matches!(
            shape_of("x.d.test.", TA, NoError, vec![dname("d.test.", "d.d.test.")]),
            Shape::Unfollowed(_)
        ));
        // More than one target, the DNAME a DNAME question's chain ends in included; the same
        // target twice is one.
        for (second, want) in [
            ("p.test.", aliased(&[dn, ("x.o.test.", TD)], None, &[])),
            ("q.test.", Shape::Contradicts(AMBIGUOUS)),
        ] {
            let ends = [dname("x.o.test.", "p.test."), dname("x.o.test.", second)];
            let answers = [vec![d(), synthesised()], ends.to_vec()].concat();
            assert_eq!(shape_of("x.d.test.", TD, NoError, answers), want);
        }
        for qtype in [TA, TC] {
            assert_eq!(
                shape_of(
                    "x.d.test.",
                    qtype,
                    NoError,
                    vec![d(), synthesised(), dname("d.test.", "p.test.")]
                ),
                Shape::Contradicts(AMBIGUOUS)
            );
        }
    }

    /// Issue #270: every answer RRset off an alias chain is a part, once, up to the cap; an
    /// alias among them with more than one target is never Secure.
    #[test]
    fn rrsets_off_the_chain_are_parts() {
        let shape_of = |extra: Vec<Record>| {
            let mut answers = vec![cname("a.test.", "gone.test.")];
            answers.extend(extra);
            let (q, m) = msg("a.test.", RecordType::A, ResponseCode::NXDomain, answers);
            shape(&q, &m, false)
        };
        let strays = |len: usize| (0..len).map(|i| a(&format!("s{i}.test."))).collect::<Vec<_>>();
        match shape_of([strays(MAX_STRAYS), strays(MAX_STRAYS)].concat()) {
            Shape::Aliased { strays, .. } => assert_eq!(strays.len(), MAX_STRAYS),
            other => panic!("{other:?}"),
        }
        assert!(matches!(shape_of(strays(MAX_STRAYS + 1)), Shape::Unfollowed(_)));
        for two in [
            vec![cname("s.test.", "b.test."), cname("s.test.", "c.test.")],
            vec![dname("s.test.", "b.test."), dname("s.test.", "c.test.")],
        ] {
            assert_eq!(shape_of(two), Shape::Contradicts(AMBIGUOUS));
        }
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
        // The wildcard-expanded CNAME: NOERROR, its RRset, and test.'s NSEC (no SOA).
        let p = positive_part(&m, &(n("x.wild.test."), RecordType::CNAME), DNSClass::IN);
        assert_eq!(p.metadata.response_code, ResponseCode::NoError);
        assert_eq!(owners(&p.answers), owners(&m.answers));
        assert_eq!(owners(&p.authorities), owners(&m.authorities[..2]));
        // A CNAME not expanded from a wildcard carries no proof.
        m.answers[1] = sig("x.wild.test.", RecordType::CNAME, "test.", 3);
        assert!(
            positive_part(&m, &(n("x.wild.test."), RecordType::CNAME), DNSClass::IN)
                .authorities
                .is_empty()
        );
        // An unsigned zone's SOA speaks for its names; a zone with nothing in the section, none.
        m.authorities = vec![soa("unsigned.test.")];
        assert_eq!(authority_for(&m, &n("gone.unsigned.test."), true).len(), 1);
        assert!(authority_for(&m, &n("gone.test."), true).is_empty());
    }

    /// Issue #205: a wildcard expansion is proved when a verified NSEC signed by the signer's
    /// zone covers the expanded name and proves the wildcard's parent its closest encloser, at
    /// any depth below it; never without that NSEC, with one hickory didn't verify, with one
    /// another zone signed, or with one proving a closer name exists.
    #[test]
    fn wildcard_expansions_are_proved_by_their_closest_encloser() {
        let secure = |mut r: Record| {
            r.proof = Proof::Secure;
            r
        };
        let answer = |owner: &str, labels: u8, proof: Vec<Record>| {
            let (_, mut m) = msg(
                owner,
                RecordType::CNAME,
                ResponseCode::NoError,
                vec![
                    secure(cname(owner, "gone.test.")),
                    secure(sig(owner, RecordType::CNAME, "test.", labels)),
                ],
            );
            m.authorities = proof;
            m
        };
        let proof = |owner: &str, next: &str, signer: &str| {
            vec![
                secure(nsec(owner, next)),
                secure(sig(owner, RecordType::NSEC, signer, 3)),
            ]
        };
        let wild = || proof("*.wild.test.", "www.test.", "test.");
        assert!(expansions_proved(&answer("x.wild.test.", 2, wild())));
        assert!(expansions_proved(&answer("a.b.wild.test.", 2, wild())));
        assert!(!expansions_proved(&answer("x.wild.test.", 2, vec![])));
        assert!(!expansions_proved(&answer(
            "x.wild.test.",
            2,
            vec![
                nsec("*.wild.test.", "www.test."),
                sig("*.wild.test.", RecordType::NSEC, "test.", 3)
            ]
        )));
        // An NSEC of the zone that doesn't cover the name proves nothing: the name may exist, and
        // the wildcard's answer be passed off as its own.
        for (owner, next) in [
            ("a.wild.test.", "m.wild.test."),
            ("y.wild.test.", "z.wild.test."),
            ("w.wild.test.", "a.test."),
        ] {
            assert!(
                !expansions_proved(&answer("x.wild.test.", 2, proof(owner, next, "test."))),
                "{owner} {next}"
            );
        }
        // The zone's last NSEC, back to its start, covers all names after it.
        assert!(expansions_proved(&answer(
            "x.wild.test.",
            2,
            proof("w.wild.test.", "test.", "test.")
        )));
        // The signature must be the NSEC's.
        assert!(!expansions_proved(&answer(
            "x.wild.test.",
            2,
            vec![
                secure(nsec("*.wild.test.", "www.test.")),
                secure(sig("*.wild.test.", RecordType::A, "test.", 3)),
                secure(sig("other.test.", RecordType::NSEC, "test.", 2)),
            ]
        )));
        // Every expansion needs its proof, not just one.
        let mut two = answer("x.wild.test.", 2, wild());
        two.answers.push(secure(cname("x.else.test.", "gone.test.")));
        two.answers
            .push(secure(sig("x.else.test.", RecordType::CNAME, "test.", 2)));
        assert!(!expansions_proved(&two));
        // A child zone's NSEC never denies its parent's names.
        assert!(!expansions_proved(&answer(
            "x.wild.test.",
            2,
            proof("evil.wild.test.", "z.wild.test.", "evil.wild.test.")
        )));
        // b.wild.test. exists: *.wild.test. can't synthesise a.b.wild.test.
        assert!(!expansions_proved(&answer(
            "a.b.wild.test.",
            2,
            proof("b.wild.test.", "www.test.", "test.")
        )));
        // wild.test. exists: *.test. can't synthesise x.wild.test.
        assert!(!expansions_proved(&answer("x.wild.test.", 1, wild())));
        // A NXDOMAIN, or an answer not expanded from a wildcard, isn't lifted.
        let mut nx = answer("x.wild.test.", 2, wild());
        nx.metadata.response_code = ResponseCode::NXDomain;
        assert!(!expansions_proved(&nx));
        assert!(!expansions_proved(&answer("x.wild.test.", 3, wild())));
    }

    /// Issue #2590: `v4.zone.test.`'s NSEC3 opt-out range proves `gap.v4.zone.test.` possibly unsigned, with
    /// every condition met. With any one of them missing the answer stays Bogus.
    #[test]
    fn an_opt_out_gap_needs_every_condition() {
        const ITERATIONS: u16 = 150;
        use hickory_net::proto::dnssec::Nsec3HashAlgorithm;
        use hickory_net::proto::dnssec::rdata::NSEC3;
        const ZONE: &str = "v4.zone.test.";
        const NAME: &str = "a.gap.v4.zone.test.";
        let hash = |name: &str| {
            let h = Nsec3HashAlgorithm::SHA1.hash(&[], &n(name), ITERATIONS).unwrap();
            h.as_ref().to_vec()
        };
        // One off a hash: the ends of the smallest range that covers it.
        let near = |h: &[u8], up: bool| {
            let mut h = h.to_vec();
            let last = h.last_mut().unwrap();
            *last = if up {
                last.checked_add(1)
            } else {
                last.checked_sub(1)
            }
            .unwrap();
            h
        };
        let nsec3 =
            |owner: &[u8], next: Vec<u8>, opt_out: bool, types: &[RecordType], signer: &str, zone: &str| {
                let owner = format!("{}.{zone}", String::from_utf8(base32hex(owner)).unwrap());
                let d = NSEC3::try_new(
                    Nsec3HashAlgorithm::SHA1,
                    opt_out,
                    ITERATIONS,
                    vec![],
                    next,
                    types.iter().copied(),
                )
                .unwrap();
                let mut pair = [
                    r(&owner, RData::DNSSEC(DNSSECRData::NSEC3(d))),
                    sig(&owner, RecordType::NSEC3, signer, 4),
                ];
                pair.iter_mut().for_each(|r| r.proof = Proof::Secure);
                pair.to_vec()
            };
        let apex = [RecordType::SOA, RecordType::NS, RecordType::DNSKEY];
        let matching = |name: &str, types: &[RecordType]| {
            nsec3(&hash(name), near(&hash(name), true), true, types, ZONE, ZONE)
        };
        let covering = |name: &str, opt_out: bool| {
            nsec3(
                &near(&hash(name), false),
                near(&hash(name), true),
                opt_out,
                &[],
                ZONE,
                ZONE,
            )
        };
        let gap = "gap.v4.zone.test.";
        let reply = |qtype: RecordType, records: &[Vec<Record>]| {
            let (q, mut m) = msg(NAME, qtype, ResponseCode::NoError, vec![]);
            m.authorities = records.concat();
            m.authorities.push(soa(ZONE));
            (q, m)
        };
        let good = [matching(ZONE, &apex), covering(gap, true)];
        let (q, m) = reply(RecordType::A, &good);
        assert!(opt_out_gap(&q, &m));
        let no = |what: &str, (q, m): (Query, Message)| assert!(!opt_out_gap(&q, &m), "{what}");
        let changed = |change: fn(&mut Message)| {
            let (q, mut m) = reply(RecordType::A, &good);
            change(&mut m);
            (q, m)
        };
        no(
            "NXDOMAIN",
            changed(|m| m.metadata.response_code = ResponseCode::NXDomain),
        );
        no("an answer", changed(|m| m.answers.push(a(NAME))));
        no("a DS question", reply(RecordType::DS, &good));
        no("no NSEC3", reply(RecordType::A, &[]));
        no(
            "an unverified NSEC3",
            changed(|m| m.authorities[2].proof = Proof::Bogus),
        );
        no(
            "an NSEC3 without a verified signature",
            changed(|m| m.authorities[3].proof = Proof::Bogus),
        );
        no(
            "another zone's SOA",
            changed(|m| m.authorities[4] = soa("zone.test.")),
        );
        let (o, x) = (near(&hash(gap), false), near(&hash(gap), true));
        no(
            "signed by another zone",
            reply(
                RecordType::A,
                &[
                    matching(ZONE, &apex),
                    nsec3(&o, x.clone(), true, &[], "zone.test.", ZONE),
                ],
            ),
        );
        no(
            "a second zone's NSEC3",
            reply(
                RecordType::A,
                &[
                    matching(ZONE, &apex),
                    nsec3(&o, x, true, &[], "zone.test.", "zone.test."),
                ],
            ),
        );
        no(
            "no opt-out",
            reply(RecordType::A, &[matching(ZONE, &apex), covering(gap, false)]),
        );
        // The end of a range is a name with an NSEC3 of its own, which the reply left out.
        no(
            "the range ends at the next name",
            reply(
                RecordType::A,
                &[
                    matching(ZONE, &apex),
                    nsec3(&near(&hash(gap), false), hash(gap), true, &[], ZONE, ZONE),
                ],
            ),
        );
        no(
            "the next name isn't covered",
            reply(RecordType::A, &[matching(ZONE, &apex), covering(NAME, true)]),
        );
        no("no ancestor", reply(RecordType::A, &[covering(gap, true)]));
        no(
            "the name exists",
            reply(
                RecordType::A,
                &[
                    matching(ZONE, &apex),
                    covering(gap, true),
                    matching(NAME, &[RecordType::A]),
                ],
            ),
        );
        // A signed delegation (NS, DS) or an alias of a whole tree above the name: its own zone decides.
        for types in [&[RecordType::NS, RecordType::DS][..], &[RecordType::DNAME]] {
            no(
                "the ancestor is a delegation",
                reply(
                    RecordType::A,
                    &[matching(ZONE, &apex), matching(gap, types), covering(NAME, true)],
                ),
            );
        }
        // The zone's last range goes on at its first owner.
        for (owner, next) in [
            (near(&hash(gap), false), vec![0; 20]),
            (vec![0xff; 20], near(&hash(gap), true)),
        ] {
            let last = nsec3(&owner, next, true, &[], ZONE, ZONE);
            let (q, m) = reply(RecordType::A, &[matching(ZONE, &apex), last]);
            assert!(opt_out_gap(&q, &m));
        }
        // An ancestor that exists and isn't one: the range must cover the name below that.
        let (q, m) = reply(RecordType::A, &[matching(gap, &[]), covering(NAME, true)]);
        assert!(opt_out_gap(&q, &m));

        // This zone denies the DS of a name further down: it must show that none lies between.
        let from_above = |m: Message| {
            let (outcome, why) = outcome_of(&DnsResponse::from_message(m).map_err(NetError::from));
            let refused = why.as_deref() == Some(DS_UNPROVED);
            assert_eq!(refused, outcome == Some(Outcome::Bogus), "{why:?}");
            refused
        };
        let ds = |records: &[Vec<Record>]| {
            let (_, mut m) = reply(RecordType::DS, records);
            m.authorities.iter_mut().for_each(|r| r.proof = Proof::Secure);
            m
        };
        let unproved = [matching(ZONE, &apex), covering(NAME, true)];
        assert!(from_above(ds(&unproved)));
        assert!(!from_above(ds(&[
            matching(ZONE, &apex),
            covering(NAME, true),
            covering(gap, true)
        ])));
        assert!(!from_above(ds(&[matching(ZONE, &apex), covering(NAME, false)])));
        assert!(!from_above(ds(&[
            matching(ZONE, &apex),
            matching(NAME, &[RecordType::NS])
        ])));
        let (_, mut m) = reply(RecordType::A, &unproved);
        m.authorities.iter_mut().for_each(|r| r.proof = Proof::Secure);
        assert!(!from_above(m), "another question");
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

    /// Issue #138: a CNAME chain's verdict is its worst part, read from (and diagnosed by) the
    /// first part that has it; a part without a verdict leaves none; a contradicted or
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

    /// Issue #1524: a part without a verdict (its lookup failed) leaves the chain without one in
    /// either order, beside any definitive part, Bogus included: the failed lookup's error and
    /// part decide, so the item is retried rather than judged on what was proved before or after.
    #[test]
    fn a_part_without_a_verdict_leaves_none_in_either_order() {
        let failed = || -> Result<DnsResponse, NetError> { Err(NetError::from("timed out")) };
        for proof in [Proof::Secure, Proof::Insecure, Proof::Bogus, Proof::Indeterminate] {
            let (o, e, r, i) = Looked::Aliased(vec![judged(&[proof]), failed()]).verdict();
            assert_eq!(
                (o, e.as_deref(), i),
                (None, Some("timed out"), Some(1)),
                "{proof:?} first"
            );
            assert!(r.is_err(), "{proof:?} first");
            let (o, e, r, i) = Looked::Aliased(vec![failed(), judged(&[proof])]).verdict();
            assert_eq!(
                (o, e.as_deref(), i),
                (None, Some("timed out"), Some(0)),
                "{proof:?} second"
            );
            assert!(r.is_err(), "{proof:?} second");
        }
        // The first part without a verdict decides between two.
        let (o, e, _, i) = Looked::Aliased(vec![
            judged(&[Proof::Bogus]),
            Err(NetError::from("refused")),
            failed(),
        ])
        .verdict();
        assert_eq!((o, e.as_deref(), i), (None, Some("refused"), Some(1)));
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
        // The child's apex NSEC without its own signature stays with the child (unsigned there),
        // even beside the parent's signature at that owner.
        let (_, mut m) = msg("a.d.p.test.", RecordType::A, ResponseCode::NXDomain, vec![]);
        m.authorities = records[..4].to_vec();
        m.authorities.push(child.clone());
        let nsecs = |rs: Vec<Record>| {
            rs.into_iter()
                .filter(|r| r.record_type() == RecordType::NSEC)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            nsecs(authority_for(&m, &n("gone.c.p.test."), true)),
            vec![child.clone()]
        );
        assert_eq!(
            nsecs(authority_for(&m, &n("a.d.p.test."), false)),
            vec![parent.clone()]
        );
        for reversed in [false, true] {
            let (_, mut m) = msg("a.d.p.test.", RecordType::A, ResponseCode::NXDomain, vec![]);
            m.authorities = records.clone();
            if reversed {
                m.authorities.reverse();
            }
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
        assert_eq!(zone_in_kind("no dnskey was found: .").as_deref(), Some("."));
        assert_eq!(
            zone_in_kind("ds record should exist: one.公司.cn.").as_deref(),
            Some("one.公司.cn")
        );
        let name = parse_name(r"www.0\04725.one.xn--55qx5d.cn").unwrap();
        for zone in [r"0\04725.one.xn--55qx5d.cn", "xn--55qx5d.cn", "."] {
            let shown = parse_name(zone).unwrap().to_string();
            assert_eq!(zone_above(&name, &zone_text(&shown)).as_deref(), Some(zone));
        }
        assert_eq!(zone_above(&name, "two.公司.cn"), None);
    }

    #[test]
    fn cells_between_boundaries() {
        assert_eq!(cell(&[10, 20, 31], 15), (10, 20));
        assert_eq!(cell(&[10, 20], 5), (0, 10));
        assert_eq!(cell(&[10, 20], 25), (20, u64::MAX));
        assert_eq!(cell(&[], 25), (0, u64::MAX));
    }

    #[test]
    fn a_chain_cell_holds_every_check() {
        // Checked at 12 and 18, no boundary between: their cell.
        assert_eq!(chain_cell(&[10, 20, 31], (12, 18)), (10, 20));
        // An inception at 20 between checks at 15 and 25 (or an expiration's end there): no
        // time gives the same verdict, so none reuses it.
        assert_eq!(chain_cell(&[10, 20, 31], (15, 25)), (0, 0));
        assert_eq!(chain_cell(&[], (15, 25)), (0, u64::MAX));
    }

    #[test]
    fn names_and_types_from_log_text() {
        assert_eq!(parse_name("Example.com").unwrap().to_string(), "example.com.");
        assert_eq!(parse_name("a\\032b.example").unwrap().num_labels(), 2);
        assert_eq!(parse_name("www.example.com.").unwrap().num_labels(), 3);
        assert!(parse_name("a..b").is_none());
        assert!(parse_name("a\\9").is_none());
        assert_eq!(parse_name(""), Some(Name::root()));
        assert_eq!(parse_name("."), Some(Name::root()));
        assert!(parse_name("..").is_none());
        assert_eq!(parse_qtype("AAAA"), Some(RecordType::AAAA));
        assert_eq!(parse_qtype("TYPE65"), Some(RecordType::HTTPS));
        assert_eq!(parse_qtype("ANY"), Some(RecordType::ANY));
        assert_eq!(parse_qtype("*"), Some(RecordType::ANY));
        assert_eq!(parse_qtype("SPF"), Some(RecordType::from(99)));
        assert_eq!(parse_qtype("nope"), None);
        // Every type as the edge logs it, but for those whose signatures can't be checked.
        for n in 0..=u16::MAX {
            let text = picket_wire::types::TypeText(n).to_string();
            let want = (!UNVERIFIABLE.contains(&n)).then_some(n);
            assert_eq!(parse_qtype(&text).map(u16::from), want, "{text}");
        }
    }

    #[test]
    fn an_alias_for_a_ds_loses_what_is_beside_it() {
        let kept = |qtype, owner: &str| {
            let records = vec![
                cname(owner, "b.test."),
                sig(owner, RecordType::CNAME, "test.", 1),
                cname("b.test.", "c.test."),
                sig("b.test.", RecordType::CNAME, "test.", 1),
            ];
            let (q, mut m) = msg("a.test.", qtype, ResponseCode::NoError, records);
            m.authorities = vec![soa("test."), nsec("c.test.", "d.test.")];
            if ds_is_alias(&m, &q) {
                only_alias(&mut m, &q);
            }
            let answers = m.answers.iter().map(|r| (r.name.to_string(), r.record_type()));
            (answers.collect::<Vec<_>>(), m.authorities.len())
        };
        let alias = vec![("A.test.".to_string(), RecordType::CNAME)];
        assert_eq!(kept(RecordType::DS, "A.test."), (alias, 0));
        // An alias elsewhere takes no proof away, nor does one in the reply to another question.
        for (qtype, owner) in [(RecordType::DS, "x.test."), (RecordType::DNSKEY, "a.test.")] {
            let (answers, authorities) = kept(qtype, owner);
            assert_eq!((answers.len(), authorities), (4, 2), "{qtype} {owner}");
        }
    }

    #[test]
    fn a_key_reply_keeps_the_keys_of_its_zone() {
        use hickory_net::proto::dnssec::rdata;
        let key = |owner: &str| {
            let key = hickory_net::proto::dnssec::PublicKeyBuf::new(vec![1; 32], Algorithm::ED25519);
            r(
                owner,
                RData::DNSSEC(DNSSECRData::DNSKEY(rdata::DNSKEY::new(true, true, false, key))),
            )
        };
        let kept = |qtype| {
            let records = vec![cname("a.test.", "b.test."), key("A.test."), key("b.test.")];
            let (q, mut m) = msg("a.test.", qtype, ResponseCode::NoError, records);
            only_keys_asked_for(&mut m, &q);
            m.answers.iter().map(|r| r.name.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(kept(RecordType::DNSKEY), ["a.test.", "A.test."]);
        assert_eq!(kept(RecordType::A), ["a.test.", "A.test.", "b.test."]);
    }

    #[test]
    fn the_records_that_answer_are_followed_to_their_end() {
        let answered = |qtype, rcode, records| {
            let (q, m) = msg("h0.test.", qtype, rcode, records);
            let questions = answering(&q, &m).into_iter().map(|p| p.question);
            questions
                .map(|q| format!("{} {}", q.name(), q.query_type()))
                .collect::<Vec<_>>()
        };
        let hops = |n: usize| -> Vec<Record> {
            (0..n)
                .map(|i| cname(&format!("h{i}.test."), &format!("h{}.test.", i + 1)))
                .collect()
        };
        let (address, ok, nx) = (RecordType::A, ResponseCode::NoError, ResponseCode::NXDomain);
        let end = |n: usize| a(&format!("h{n}.test."));
        for records in [[hops(16), vec![end(16)]].concat(), hops(16)] {
            let parts = answered(address, ok, records);
            assert_eq!((parts.len(), parts[16].as_str()), (17, "h16.test. A"));
        }
        assert_eq!(answered(address, ok, hops(40)).len(), 17);
        // What contradicts the data is followed too.
        let both = answered(
            address,
            ok,
            vec![end(0), cname("h0.test.", "x.test."), a("x.test.")],
        );
        assert_eq!(both, ["h0.test. A", "h0.test. CNAME", "x.test. A"]);
        assert_eq!(answered(address, nx, vec![end(0)]), ["h0.test. A", "h0.test. A"]);
        let loops = vec![cname("h0.test.", "h1.test."), cname("h1.test.", "h0.test.")];
        assert_eq!(answered(address, ok, loops), ["h0.test. CNAME", "h1.test. CNAME"]);
    }

    #[test]
    fn a_proof_beside_data_that_needs_none_is_left_out() {
        let proof = r(
            "a.test.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n("b.test."), [RecordType::NS]))),
        );
        let left_for = |qtype, answers: Vec<Record>| {
            let (_, mut m) = msg("a.test.", qtype, ResponseCode::NoError, answers);
            m.authorities = vec![proof.clone(), sig("a.test.", RecordType::NSEC, "test.", 2)];
            leave_out_unneeded_proofs(&mut m, qtype);
            m.authorities.len()
        };
        let left = |answers| left_for(RecordType::A, answers);
        assert_eq!(left(vec![a("a.test.")]), 0);
        assert_eq!(left(vec![cname("a.test.", "b.test."), a("b.test.")]), 0);
        // A wildcard's data, a denial and a DS need theirs.
        let ds = hickory_net::proto::dnssec::rdata::DS::new(
            1,
            Algorithm::ED25519,
            hickory_net::proto::dnssec::DigestType::SHA256,
            vec![0; 32],
        );
        let ds = RData::DNSSEC(DNSSECRData::DS(ds));
        assert_eq!(left_for(RecordType::DS, vec![r("a.test.", ds)]), 2);
        assert_eq!(
            left(vec![a("a.test."), sig("a.test.", RecordType::A, "test.", 1)]),
            2
        );
        assert_eq!(left(vec![cname("a.test.", "b.test.")]), 2);
    }

    #[test]
    fn surplus_signatures_and_nsec3_records_are_left_out() {
        use hickory_net::proto::dnssec::Nsec3HashAlgorithm::SHA1;
        let nsec3 = NSEC3::try_new(SHA1, false, 0, vec![], vec![0; 20], [RecordType::A]).unwrap();
        let (_, mut m) = msg(
            "a.test.",
            RecordType::A,
            ResponseCode::NoError,
            vec![a("a.test.")],
        );
        let signature = sig("a.test.", RecordType::A, "test.", 2);
        m.answers.extend(vec![signature; MAX_SIGNATURES + 1]);
        m.answers.push(sig("b.test.", RecordType::A, "test.", 2));
        m.authorities = vec![r("0.test.", RData::DNSSEC(DNSSECRData::NSEC3(nsec3))); MAX_NSEC3 + 1];
        leave_out_surplus(&mut m);
        assert_eq!(m.answers.len(), 1 + MAX_SIGNATURES + 1);
        assert_eq!(m.authorities.len(), MAX_NSEC3);
    }

    /// However often a check's lookups are polled in one turn, one is answered. One over the limit never is.
    #[test]
    fn each_lookup_waits_its_turn() {
        struct Unasked;
        #[async_trait::async_trait]
        impl ChainResolver for Unasked {
            async fn query(&self, _: &Name, _: RecordType) -> Result<Vec<u8>, ResolveError> {
                unreachable!("the answers are cached")
            }
        }
        let cache = ChainCache::default();
        let questions = ["a.test.", "b.test.", "c.test."].map(|owner| {
            let (q, m) = msg(owner, RecordType::A, ResponseCode::NoError, vec![a(owner)]);
            cache.put(
                (owner.into(), RecordType::A.into()),
                m.to_vec().unwrap(),
                None,
                &m,
                0,
            );
            q
        });
        let adapter = Adapter {
            shared: Shared {
                resolver: Arc::new(Unasked),
                cache: Arc::new(cache),
                limiter: Arc::new(Limiter::new(60)),
                anchors: Arc::new(TrustAnchors::empty()),
                clock: Arc::new(Clock::new()),
                limits: Limits {
                    lookups: 2,
                    ..Limits::default()
                },
            },
            logged: None,
            fallback: None,
            part: Arc::default(),
            trace: Arc::default(),
            waits: Arc::default(),
            turn: Arc::default(),
        };
        let mut waiting: Vec<_> = questions.map(|q| Box::pin(adapter.answer(Some(q)))).into();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for left in [2, 1, 1] {
            adapter.turn.store(true, Ordering::Relaxed);
            for _ in 0..5 {
                waiting.retain_mut(|lookup| lookup.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(waiting.len(), left);
        }
    }

    /// A check's limit counts each request, also those to further members after one that failed.
    #[tokio::test]
    async fn requests_to_further_members_count_for_the_limit_of_a_check() {
        /// Asks eight members, which all fail.
        #[derive(Default)]
        struct Failing(std::sync::atomic::AtomicU32);
        #[async_trait::async_trait]
        impl ChainResolver for Failing {
            async fn query(&self, _: &Name, _: RecordType) -> Result<Vec<u8>, ResolveError> {
                unreachable!("only answer is called")
            }
            async fn answer(
                &self,
                _: &Name,
                _: RecordType,
                charge: &dyn Charge,
            ) -> Result<Reply, ResolveError> {
                for member in 0..8 {
                    if member > 0 && !charge.another().await {
                        break;
                    }
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
                Err(ResolveError::Failed("SERVFAIL".into()))
            }
        }
        let resolver = Arc::new(Failing::default());
        let adapter = Adapter {
            shared: Shared {
                resolver: resolver.clone(),
                cache: Arc::default(),
                limiter: Arc::new(Limiter::new(600)),
                anchors: Arc::new(TrustAnchors::empty()),
                clock: Arc::new(Clock::new()),
                limits: Limits {
                    requests: 20,
                    ..Limits::default()
                },
            },
            logged: None,
            fallback: None,
            part: Arc::default(),
            trace: Arc::default(),
            waits: Arc::default(),
            turn: Arc::default(),
        };
        let ask = Query::query(n("a.test."), RecordType::NS);
        for sent in [8, 16, 20, 20] {
            assert!(adapter.request(&ask).await.is_err());
            assert_eq!(resolver.0.load(Ordering::Relaxed), sent);
        }
    }

    #[test]
    fn only_the_names_in_signed_data_are_lowercased() {
        let lowercased = |code: u16, data: &[u8]| {
            let data = RData::Unknown {
                code: RecordType::from(code),
                rdata: NULL::with(data.to_vec()),
            };
            let mut m = Message::new(0, MessageType::Response, OpCode::Query);
            m.answers.push(r("x.test.", data));
            lowercase_signed_names(&mut m);
            match m.answers.remove(0).data {
                RData::Unknown { rdata, .. } => rdata.anything,
                other => panic!("{other:?}"),
            }
        };
        for code in [rtype::DNAME, rtype::RP] {
            assert_eq!(lowercased(code, b"\x02Ab\x00\x01C\x00"), b"\x02ab\x00\x01c\x00");
        }
        // The two bytes before the names are a number (here 16706), not letters.
        for code in [rtype::AFSDB, rtype::RT, rtype::PX, rtype::KX] {
            assert_eq!(lowercased(code, b"AB\x02Ab\x00"), b"AB\x02ab\x00");
            assert_eq!(lowercased(code, b"A"), b"A");
        }
        // Any other data stays as it came.
        assert_eq!(lowercased(1234, b"AB"), b"AB");
        // The types hickory reads, but for SVCB, whose name is signed as it is.
        let read = |code: u16, data: &[u8]| {
            let mut m = Message::new(0, MessageType::Response, OpCode::Query);
            let mut wire = b"\x01x\0".to_vec();
            wire.extend(
                [code, 1, 0, 0, u16::try_from(data.len()).unwrap()]
                    .map(u16::to_be_bytes)
                    .concat(),
            );
            wire.extend(data);
            m.additionals.push(Record::from_bytes(&wire).unwrap());
            lowercase_signed_names(&mut m);
            m.additionals[0].data.to_bytes().unwrap()
        };
        for code in [rtype::NS, rtype::PTR, rtype::CNAME] {
            assert_eq!(read(code, b"\x02Ab\0"), b"\x02ab\0");
        }
        assert_eq!(read(rtype::MX, b"AB\x02Ab\0"), b"AB\x02ab\0");
        assert_eq!(read(rtype::SRV, b"ABCDEF\x02Ab\0"), b"ABCDEF\x02ab\0");
        assert_eq!(
            read(rtype::NAPTR, b"ABCD\x01S\x01T\x01R\x02Ab\0"),
            b"ABCD\x01S\x01T\x01R\x02ab\0"
        );
        let numbers = [b'A'; 20];
        assert_eq!(
            read(rtype::SOA, &[&b"\x02Ab\0\x02Cd\0"[..], &numbers].concat()),
            [&b"\x02ab\0\x02cd\0"[..], &numbers].concat()
        );
        assert_eq!(read(rtype::SVCB, b"\0\0\x02Ab\0"), b"\0\0\x02Ab\0");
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
