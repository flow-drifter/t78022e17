//! Logs (edge.md §11, api.md §5): the producer API every module emits records through, the
//! memory buffer → core shipper, and the disk spool.
//!
//! - Every record gets `(boot, seq)` here: `boot` is random per process start, `seq` increments.
//! - A `q` record that names an upstream answer carries an `Arc<Answer>`: the buffer keeps the
//!   answer's wire alive, so a cache eviction can't lose it, and each batch or spool segment
//!   writes the answer once, ahead of the first record referencing it ([`shipper`], [`spool`]).
//! - An answer over 4 KiB is never sent: [`AnswerSlot::Oversized`] makes the producer set
//!   `truncated` and drop `answer_id`, `received_at` and `age_s` (api.md §5).
//! - `emit` never blocks: a full buffer (10,000 records) drops the record and counts
//!   `buffer_full`. For records that queries cause it is full [`KEPT_PLACES`] earlier, so a flood of
//!   queries can't push out an event.
//! - A `check` record (a query the profile's `query_log` keeps no `q` record of that core still checks
//!   after the answer; decision record 0042) is sent at most once per profile, name, query type
//!   and window ([`CHECK_WINDOW`]) for what it asks: traffic is what it saves
//!   ([`LogProducer::emit_check`]). Core's lookups take only the query types the profile's
//!   `checks.allowed_late` names ([`CheckRules`]), so another type neither asks for them nor
//!   holds them back.

pub mod shipper;
pub mod spool;

use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};

use picket_api::edge_config::{LoggingConfig, ProfileChecks, QueryLog};
use picket_api::logs::{
    AnswerRecord, CheckRecord, Decision, EventRecord, LogRecord, LookupVerdict, MAX_ANSWER_WIRE,
    MAX_RESPONSE_WIRE, QueryRecord, RecordHeader,
};
use picket_api::time::Timestamp;
use picket_wire::types::rcode;
use std::sync::PoisonError;

/// Records the memory buffer holds at most (edge.md §11).
pub const BUFFER_MAX: usize = 10_000;
/// Places of [`BUFFER_MAX`] that records caused by queries can't take ([`caused_by_query`]).
pub const KEPT_PLACES: usize = 500;
/// A `check` record for a profile, name and query type goes out at most once per this window for
/// what it asks (module docs). Policy choice: re-checks wait hours and async lookups hit core's
/// verdict cache, so a repeat within minutes adds only a count to an alert.
pub const CHECK_WINDOW: Duration = Duration::from_secs(600);
/// Entries the check window remembers (a profile, name and query type), a bound on memory: past it
/// the entries out of the window go, then all of them (a few repeats more).
pub const MAX_CHECK_KEYS: usize = 4096;
/// Longest record line kept (README §2 Bounded): far above any record the edge makes, and what
/// bounds how far one spool member can carry a segment past [`spool::SEGMENT_RAW`]. A longer
/// record is dropped and counted `rejected`.
pub const MAX_LINE: usize = 1 << 20;

/// Ranges for `EdgeConfig.logging` (README §2: core's values are range-checked before use),
/// shared with core's validation (`picket_api::edge_limits`, decision record 0130).
pub mod bounds {
    pub use picket_api::edge_limits::{
        LOG_BATCH_MAX as BATCH_MAX, LOG_RETENTION_H as RETENTION_H, LOG_SPOOL_AFTER_S as SPOOL_AFTER_S,
        LOG_SPOOL_MIB as SPOOL_MIB,
    };
}

/// The first logging setting out of its range ([`bounds`]), if any: validation rejects such a
/// config (README §2 Untrusted input).
pub fn logging_problem(c: &LoggingConfig) -> Option<String> {
    let bad =
        |name: &str, v: &dyn std::fmt::Display, lo: &dyn std::fmt::Display, hi: &dyn std::fmt::Display| {
            Some(format!("logging.{name} {v} is outside {lo}..={hi}"))
        };
    let (r, a, m, b) = (
        &bounds::RETENTION_H,
        &bounds::SPOOL_AFTER_S,
        &bounds::SPOOL_MIB,
        &bounds::BATCH_MAX,
    );
    if !r.contains(&c.retention_h) {
        return bad("retention_h", &c.retention_h, r.start(), r.end());
    }
    if !a.contains(&c.spool_after_s) {
        return bad("spool_after_s", &c.spool_after_s, a.start(), a.end());
    }
    if !m.contains(&c.spool_max_mib) {
        return bad("spool_max_mib", &c.spool_max_mib, m.start(), m.end());
    }
    if let Some(v) = c.ssd_spool_max_mib
        && !m.contains(&v)
    {
        return bad("ssd_spool_max_mib", &v, m.start(), m.end());
    }
    if !b.contains(&c.batch_max) {
        return bad("batch_max", &c.batch_max, b.start(), b.end());
    }
    None
}

/// `c` with every value clamped into its range: what the shipper runs, whatever reaches it
/// (validation rejects such configs, but a stored one is only parsed at start).
pub fn clamp_logging(c: LoggingConfig) -> LoggingConfig {
    let clamp = |v: u64| v.clamp(*bounds::SPOOL_MIB.start(), *bounds::SPOOL_MIB.end());
    LoggingConfig {
        query_waterfall: c.query_waterfall,
        spool_after_s: c
            .spool_after_s
            .clamp(*bounds::SPOOL_AFTER_S.start(), *bounds::SPOOL_AFTER_S.end()),
        spool_max_mib: clamp(c.spool_max_mib),
        ssd_spool_max_mib: c.ssd_spool_max_mib.map(clamp),
        retention_h: c
            .retention_h
            .clamp(*bounds::RETENTION_H.start(), *bounds::RETENTION_H.end()),
        batch_max: c
            .batch_max
            .clamp(*bounds::BATCH_MAX.start(), *bounds::BATCH_MAX.end()),
    }
}

/// The two spool classes (edge.md §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// Blocks, lookup hits, failures and late answers, unchecked cold lookups, allows, condition
    /// changes, events, errors.
    Security,
    /// Allowed queries.
    Bulk,
}

impl Class {
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Bulk => "bulk",
        }
    }
    pub const ALL: [Class; 2] = [Class::Security, Class::Bulk];
}

/// The spool class of a record. Only a plain allowed query is `bulk`, also when its answer is the upstream's
/// block of the name, which the record itself doesn't say: one with a lookup hit or failure, an unchecked cold lookup, or an upstream's SERVFAIL or REFUSED is `security`, and so is every other
/// decision (blocks, rewrites, REFUSED and SERVFAIL). `check` records and delivery
/// observations are bulk. All other records are security.
pub fn classify(rec: &LogRecord) -> Class {
    match rec {
        LogRecord::Query(q) | LogRecord::Transition(q) => classify_query(q),
        LogRecord::Check(_) | LogRecord::Delivery(_) => Class::Bulk,
        LogRecord::Answer(_)
        | LogRecord::Allow(_)
        | LogRecord::Lookup(_)
        | LogRecord::Condition(_)
        | LogRecord::Event(_)
        | LogRecord::Unknown => Class::Security,
    }
}

/// Whether clients' queries cause records of this kind, so that a flood of queries is a flood of them.
/// These leave [`KEPT_PLACES`] free. That includes `transition` records, one per query while an
/// activation runs, which is when its events must get through; and late `lookup` answers, up to one per
/// new name and profile: core asks the provider again itself if it has the query's record and the
/// provider's `retries` are on. (Answers and delivery observations take no place here.)
fn caused_by_query(rec: &LogRecord) -> bool {
    match rec {
        LogRecord::Query(_)
        | LogRecord::Transition(_)
        | LogRecord::Check(_)
        | LogRecord::Lookup(_)
        | LogRecord::Answer(_)
        | LogRecord::Delivery(_) => true,
        LogRecord::Allow(_) | LogRecord::Condition(_) | LogRecord::Event(_) | LogRecord::Unknown => false,
    }
}

pub fn classify_query(q: &QueryRecord) -> Class {
    let lookup_hit_or_failure = q.lookups.iter().any(|l| {
        !matches!(l.verdict, LookupVerdict::Clean | LookupVerdict::Unknown)
            || l.timed_out
            || l.rejected == Some(true)
    });
    let failed = matches!(q.rcode.as_str(), "SERVFAIL" | "REFUSED");
    if q.decision == Decision::Allow && !failed && !lookup_hit_or_failure && q.cold_unchecked.is_empty() {
        Class::Bulk
    } else {
        Class::Security
    }
}

/// Whether a profile's `query_log` admits a `q` record (edge.md §11): `all` everything,
/// `blocked_and_problems` only blocks (the upstream's own too: `upstream_blocked`), rewrites, REFUSED and SERVFAIL (`rcode`, the reply's as far as it
/// is known: an upstream's own is an answer with the decision `allow`; the edge's is when no upstream
/// answered or the firewall refused the answer), lookup failures and unchecked cold lookups. In an outage that
/// is at most what `all` keeps, under the same limits (the buffer and the spool). The query
/// pipeline ([`crate::dns::pipeline`]) calls this before emitting. A record it doesn't admit still
/// goes, as a `transition` record, when an activation attempt's snapshot served the query: core's
/// transition replay checks every one of those (decision record 0043).
pub fn query_admitted(level: QueryLog, q: &QueryRecord, rcode: Option<u16>, upstream_blocked: bool) -> bool {
    match level {
        QueryLog::All => true,
        QueryLog::BlockedAndProblems => {
            upstream_blocked || matches!(
                q.decision,
                Decision::Block | Decision::Rewrite | Decision::Refused | Decision::Servfail
            ) || matches!(rcode, Some(rcode::SERVFAIL | rcode::REFUSED))
                || q.fw.as_ref().is_some_and(|f| f.servfail.is_some()) // before the decision says so
                || q.lookups.iter().any(|l| {
                matches!(
                    l.verdict,
                    LookupVerdict::Timeout | LookupVerdict::Error | LookupVerdict::Rejected
                ) || l.timed_out
                    || l.rejected == Some(true)
                    || l.retry
            }) || !q.cold_unchecked.is_empty()
        }
    }
}

/// A profile's checks as the pipeline reads them (`EdgeConfig.checks`; decision record 0042).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckRules {
    /// The query types `allowed_late` names, sorted (a name the edge can't read is left out).
    late: Box<[u16]>,
    answers: bool,
}

impl CheckRules {
    pub fn new(c: &ProfileChecks) -> Self {
        let mut late: Vec<u16> = c
            .allowed_late
            .iter()
            .filter_map(|t| picket_wire::types::rtype_from_text(t))
            .collect();
        late.sort_unstable();
        late.dedup();
        Self {
            late: late.into(),
            answers: c.answers,
        }
    }

    /// What the checks take of a query of `qtype`: a `Copy` value the query's log keeps.
    pub fn for_qtype(&self, qtype: u16) -> QueryChecks {
        QueryChecks {
            late: self.late.binary_search(&qtype).is_ok(),
            answers: self.answers,
        }
    }
}

/// The checks that take a query of its type ([`CheckRules::for_qtype`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryChecks {
    /// Core's async lookups and re-checks take this type when it is allowed late.
    pub late: bool,
    /// Core checks real answers against providers' Blocks.
    pub answers: bool,
}

impl QueryChecks {
    pub fn any(self) -> bool {
        self.late || self.answers
    }
}

/// What a `check` record asks of core's checks ([`LogProducer::emit_check`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckWant {
    /// Allowed at ladder step 3 or later.
    pub late: bool,
    /// A real answer.
    pub answer: bool,
}

impl CheckWant {
    pub fn any(self) -> bool {
        self.late || self.answer
    }

    /// What the window keys on (profile, name, query type): late and answer.
    fn bits(self) -> u8 {
        u8::from(self.late) | (u8::from(self.answer) << 1)
    }
}

/// The `check` records sent within [`CHECK_WINDOW`], by a keyed hash of (profile, name, query
/// type), with what they asked: no name is copied to remember it.
#[derive(Default)]
pub(crate) struct CheckWindow {
    hasher: std::hash::RandomState,
    seen: HashMap<u64, (Instant, u8)>,
}

impl CheckWindow {
    fn key(&self, profile: &str, qname_wire: &[u8], qtype: u16) -> u64 {
        self.hasher.hash_one((profile, qname_wire, qtype))
    }

    /// True when records for `key` asking at least `bits` went out within the window before
    /// `now`.
    fn covered(&self, key: u64, bits: u8, now: Instant) -> bool {
        self.seen
            .get(&key)
            .is_some_and(|(at, had)| now.saturating_duration_since(*at) < CHECK_WINDOW && bits & !*had == 0)
    }

    /// Notes a record for `key` asking `bits` as gone out at `now` (once it was emitted).
    fn note(&mut self, key: u64, bits: u8, now: Instant) {
        if let Some((at, had)) = self.seen.get_mut(&key) {
            if now.saturating_duration_since(*at) < CHECK_WINDOW {
                *had |= bits;
            } else {
                *at = now;
                *had = bits;
            }
            return;
        }
        if self.seen.len() >= MAX_CHECK_KEYS {
            self.seen
                .retain(|_, (at, _)| now.saturating_duration_since(*at) < CHECK_WINDOW);
            if self.seen.len() >= MAX_CHECK_KEYS {
                self.seen.clear();
            }
        }
        self.seen.insert(key, (now, bits));
    }
}

/// An upstream answer a `q` record references (api.md §5 `answer`). Shared through `Arc` by the
/// cache entry and every buffered record that references it.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// First 16 hex characters of the BLAKE3 of `wire`.
    pub id: String,
    /// The scrubbed answer, ≤ 4 KiB.
    pub wire: Bytes,
}

impl Answer {
    /// Wraps a scrubbed answer, or `None` when it is over 4 KiB (never sent).
    pub fn new(wire: Bytes) -> Option<Arc<Self>> {
        if wire.len() > MAX_ANSWER_WIRE {
            return None;
        }
        let id = picket_api::ids::short_id(&picket_api::ids::object_id(&wire)).to_owned();
        Some(Arc::new(Self { id, wire }))
    }

    /// The JSON line of one copy of this answer, with its own header.
    pub fn line(&self, h: RecordHeader) -> String {
        let rec = LogRecord::Answer(AnswerRecord {
            h,
            id: self.id.clone(),
            wire: base64::engine::general_purpose::STANDARD.encode(&self.wire),
        });
        serde_json::to_string(&rec).unwrap_or_default()
    }
}

/// What a `q` record's upstream answer is.
#[derive(Clone, Debug, Default)]
pub enum AnswerSlot {
    /// The record names no upstream answer.
    #[default]
    None,
    /// The answer travels with the record.
    Attached(Arc<Answer>),
    /// The answer was over 4 KiB: the record keeps only its preview and sets `truncated`.
    Oversized,
}

/// Why the edge dropped a record itself (api.md §3 `logs.dropped`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    BufferFull,
    Evicted,
    TooOld,
    Rejected,
    /// Its spool segment can't be read. Sent all the same if that works again.
    Unreadable,
}

impl DropReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BufferFull => "buffer_full",
            Self::Evicted => "evicted",
            Self::TooOld => "too_old",
            Self::Rejected => "rejected",
            Self::Unreadable => "unreadable",
        }
    }
}

/// `logs.dropped` counters.
#[derive(Default)]
pub struct DropCounters {
    pub buffer_full: AtomicU64,
    pub evicted: AtomicU64,
    pub too_old: AtomicU64,
    pub rejected: AtomicU64,
    pub unreadable: AtomicU64,
}

impl DropCounters {
    pub fn add(&self, r: DropReason, n: u64) {
        if n == 0 {
            return;
        }
        let c = match r {
            DropReason::BufferFull => &self.buffer_full,
            DropReason::Evicted => &self.evicted,
            DropReason::TooOld => &self.too_old,
            DropReason::Rejected => &self.rejected,
            DropReason::Unreadable => &self.unreadable,
        };
        c.fetch_add(n, Relaxed);
    }

    /// Running totals by reason, every reason present.
    pub fn snapshot(&self) -> BTreeMap<String, u64> {
        [
            DropReason::BufferFull,
            DropReason::Evicted,
            DropReason::TooOld,
            DropReason::Rejected,
            DropReason::Unreadable,
        ]
        .into_iter()
        .map(|r| {
            let c = match r {
                DropReason::BufferFull => &self.buffer_full,
                DropReason::Evicted => &self.evicted,
                DropReason::TooOld => &self.too_old,
                DropReason::Rejected => &self.rejected,
                DropReason::Unreadable => &self.unreadable,
            };
            (r.as_str().to_owned(), c.load(Relaxed))
        })
        .collect()
    }
}

/// How a record left the edge's hands (for callers that wait, such as the update import, which
/// saves a result only once its event is acked or in the spool on disk, edge.md §14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Core acknowledged a batch holding it.
    Acked,
    /// Written to a spool segment and fsynced.
    Spooled,
    /// Dropped by the edge.
    Dropped(DropReason),
}

/// One buffered record.
pub(crate) struct Entry {
    pub seq: u64,
    pub ts: Timestamp,
    pub class: Class,
    pub line: Box<str>,
    pub has_waterfall: bool,
    /// Diagnostic updates have independent memory slots.
    pub delivery_slot: Option<tokio::sync::OwnedSemaphorePermit>,
    pub answer: Option<Arc<Answer>>,
    pub receipt: Option<oneshot::Sender<Delivery>>,
}

impl Entry {
    pub(crate) fn resolve(&mut self, d: Delivery) {
        if let Some(tx) = self.receipt.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(d);
        }
    }
}

struct ProducerShared {
    boot: String,
    seq: AtomicU64,
    buffered: AtomicU64,
    delivery_slots: Arc<tokio::sync::Semaphore>,
    tx: mpsc::UnboundedSender<Entry>,
    dropped: Arc<DropCounters>,
    checks: Mutex<CheckWindow>,
}

/// The handle every module logs through. Cheap to clone.
#[derive(Clone)]
pub struct LogProducer {
    inner: Arc<ProducerShared>,
}

/// The shipper's end of the producer: receives buffered entries and releases buffer slots.
pub struct ProducerRx {
    pub(crate) rx: mpsc::UnboundedReceiver<Entry>,
    inner: Arc<ProducerShared>,
}

impl ProducerRx {
    /// Gives back `n` buffer slots once records left the memory buffer (acked, spooled or
    /// dropped).
    pub(crate) fn release(&self, n: usize) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closure always returns Some; try_update cannot fail"
        )]
        let _ = self
            .inner
            .buffered
            .try_update(Relaxed, Relaxed, |b| Some(b.saturating_sub(n as u64)));
    }

    /// Hands out `(boot, seq)` headers for records the shipper writes itself (answer copies).
    pub(crate) fn headers(&self) -> HeaderGen {
        HeaderGen {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Stamps records written after emission (each batch's or segment's copy of an answer) with a
/// fresh `seq` of this boot and `ts` = now.
#[derive(Clone)]
pub struct HeaderGen {
    inner: Arc<ProducerShared>,
}

impl HeaderGen {
    pub fn next(&self) -> RecordHeader {
        RecordHeader {
            ts: Timestamp::now(),
            boot: self.inner.boot.clone(),
            seq: self.inner.seq.fetch_add(1, Relaxed),
        }
    }

    /// A generator for tests.
    #[cfg(test)]
    pub fn for_tests() -> Self {
        let (p, _rx) = LogProducer::new("t".into(), Arc::default());
        Self { inner: p.inner }
    }
}

impl LogProducer {
    /// A producer and the receiving end for the shipper. `boot` is this process's boot id.
    pub fn new(boot: String, dropped: Arc<DropCounters>) -> (Self, ProducerRx) {
        // Both slot limits cover the channel and the batch held by the shipper. Primary
        // records release their slots on acknowledgement, spool, or drop. Delivery
        // observations hold independent permits for the same lifetime.
        let (tx, rx) = mpsc::unbounded_channel();
        let inner = Arc::new(ProducerShared {
            boot,
            seq: AtomicU64::new(1),
            buffered: AtomicU64::new(0),
            delivery_slots: Arc::new(tokio::sync::Semaphore::new(BUFFER_MAX)),
            tx,
            dropped,
            checks: Mutex::default(),
        });
        (
            Self {
                inner: Arc::clone(&inner),
            },
            ProducerRx { rx, inner },
        )
    }

    pub fn dropped(&self) -> &Arc<DropCounters> {
        &self.inner.dropped
    }

    /// Emits a record stamped now. Returns false when it was dropped (buffer full).
    pub fn emit(&self, rec: LogRecord) -> bool {
        self.push(rec, None, None, false).0.is_some()
    }

    /// Emits a record with an explicit `ts` (an update result's `at`, edge.md §14) and returns a
    /// receipt that resolves when core acks it, it is fsynced into the spool, or it is dropped.
    pub fn emit_at_with_receipt(&self, rec: LogRecord, ts: Timestamp) -> oneshot::Receiver<Delivery> {
        self.push(rec, None, Some(ts), true)
            .1
            .unwrap_or_else(|| oneshot::channel().1)
    }

    /// Emits a record and returns a receipt (see [`Self::emit_at_with_receipt`]).
    pub fn emit_with_receipt(&self, rec: LogRecord) -> oneshot::Receiver<Delivery> {
        self.push(rec, None, None, true)
            .1
            .unwrap_or_else(|| oneshot::channel().1)
    }

    /// Emits a `q` record with its upstream answer (or the note that it was over 4 KiB).
    pub fn emit_query(&self, q: QueryRecord, answer: AnswerSlot) -> bool {
        self.emit_query_identified(q, answer).is_some()
    }

    /// Emits a query record the profile's `query_log` doesn't keep, for core's transition replay
    /// only (a `transition` record, decision record 0043), with its upstream answer as
    /// [`Self::emit_query`] does.
    pub fn emit_transition(&self, q: QueryRecord, answer: AnswerSlot) -> bool {
        let (q, answer) = Self::query_answer(q, answer);
        self.push(LogRecord::Transition(Box::new(q)), answer, None, false)
            .0
            .is_some()
    }

    /// The answer that travels with `q`: none past 4 KiB, which `q` then notes.
    fn query_answer(mut q: QueryRecord, answer: AnswerSlot) -> (QueryRecord, Option<Arc<Answer>>) {
        let answer = match answer {
            AnswerSlot::Attached(a) => Some(a),
            AnswerSlot::Oversized => {
                q.answer_id = None;
                q.received_at = None;
                q.age_s = None;
                q.truncated = true;
                None
            }
            AnswerSlot::None => None,
        };
        (q, answer)
    }

    pub(crate) fn emit_query_identified(
        &self,
        q: QueryRecord,
        answer: AnswerSlot,
    ) -> Option<(Timestamp, u64)> {
        let (q, answer) = Self::query_answer(q, answer);
        let ts = Timestamp::now();
        self.push(LogRecord::Query(Box::new(q)), answer, Some(ts), false)
            .0
            .map(|seq| (ts, seq))
    }

    /// A late observation never occupies a regular query or security-log buffer slot.
    pub(crate) fn reply_delivery(&self, query: (Timestamp, u64), delivery: picket_api::logs::ReplyDelivery) {
        let Ok(slot) = Arc::clone(&self.inner.delivery_slots).try_acquire_owned() else {
            return;
        };
        let (ts, query_seq) = query;
        let seq = self.inner.seq.fetch_add(1, Relaxed);
        let h = RecordHeader {
            ts,
            seq,
            boot: self.inner.boot.clone(),
        };
        let rec = LogRecord::Delivery(picket_api::logs::DeliveryRecord {
            h,
            query_seq,
            delivery,
        });
        if let Ok(line) = serde_json::to_string(&rec) {
            let entry = Entry {
                seq,
                ts,
                class: Class::Bulk,
                line: line.into_boxed_str(),
                has_waterfall: false,
                delivery_slot: Some(slot),
                answer: None,
                receipt: None,
            };
            drop(self.inner.tx.send(entry));
        }
    }

    /// Emits a `check` record (module docs) unless records for `profile`, `qname_wire` (the
    /// lowercase wire name) and `qtype` asking at least `want` went out within [`CHECK_WINDOW`]:
    /// `build` makes it only when it goes. The window notes it only once it is in the buffer, so a
    /// dropped record holds nothing back. False when it didn't go (a repeat, or dropped).
    pub fn emit_check(
        &self,
        profile: &str,
        qname_wire: &[u8],
        qtype: u16,
        want: CheckWant,
        build: impl FnOnce() -> CheckRecord,
    ) -> bool {
        let lock = || self.inner.checks.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let bits = want.bits();
        let key = {
            let w = lock();
            let key = w.key(profile, qname_wire, qtype);
            if w.covered(key, bits, now) {
                return false;
            }
            key
        };
        if !self.emit(LogRecord::Check(build())) {
            return false;
        }
        lock().note(key, bits, now);
        true
    }

    /// Current sequence number (the last sequence assigned, or 0 before any record was emitted).
    pub fn current_seq(&self) -> u64 {
        self.inner.seq.load(Relaxed).saturating_sub(1)
    }

    /// Emits an `event` record of `kind` with `fields` (api.md §5).
    pub fn event(&self, kind: &str, fields: serde_json::Map<String, serde_json::Value>) -> bool {
        self.emit(event_record(kind, fields))
    }

    /// Emits an `event` record of `kind` whose `fields` are built from the record's own assigned
    /// `seq` (for activation boundary events carrying `seq_start` / `seq_end`, #153 §4). Returns
    /// `Some(seq)` when accepted into the buffer, or `None` when dropped.
    pub fn event_with_seq(
        &self,
        kind: &str,
        build: impl FnOnce(u64) -> serde_json::Map<String, serde_json::Value>,
    ) -> Option<u64> {
        if !self.take_place(BUFFER_MAX) {
            return None;
        }
        let ts = Timestamp::now();
        let seq = self.inner.seq.fetch_add(1, Relaxed);
        let mut rec = event_record(kind, build(seq));
        set_header(
            &mut rec,
            RecordHeader {
                ts,
                boot: self.inner.boot.clone(),
                seq,
            },
        );
        self.send_entry(rec, seq, ts, None, None).then_some(seq)
    }

    /// Takes a place in the buffer while fewer than `places` are taken; else counts the record as
    /// dropped.
    fn take_place(&self, places: usize) -> bool {
        let taken = self
            .inner
            .buffered
            .try_update(Relaxed, Relaxed, |b| (b < places as u64).then_some(b + 1))
            .is_ok();
        if !taken {
            self.inner.dropped.add(DropReason::BufferFull, 1);
        }
        taken
    }

    fn push(
        &self,
        mut rec: LogRecord,
        answer: Option<Arc<Answer>>,
        ts: Option<Timestamp>,
        want_receipt: bool,
    ) -> (Option<u64>, Option<oneshot::Receiver<Delivery>>) {
        let (rtx, rrx) = if want_receipt {
            let (a, b) = oneshot::channel();
            (Some(a), Some(b))
        } else {
            (None, None)
        };
        let mut answer = answer;
        match &mut rec {
            // Answers ride along with the records that reference them (edge.md §11); an
            // unknown record has nothing to send.
            LogRecord::Answer(_) | LogRecord::Delivery(_) | LogRecord::Unknown => return (None, rrx),
            LogRecord::Query(q) | LogRecord::Transition(q) => enforce_query_rules(q, &answer),
            LogRecord::Allow(_)
            | LogRecord::Lookup(_)
            | LogRecord::Condition(_)
            | LogRecord::Event(_)
            | LogRecord::Check(_) => answer = None,
        }
        let places = if caused_by_query(&rec) {
            BUFFER_MAX - KEPT_PLACES
        } else {
            BUFFER_MAX
        };
        if !self.take_place(places) {
            if let Some(tx) = rtx {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = tx.send(Delivery::Dropped(DropReason::BufferFull));
            }
            return (None, rrx);
        }
        let ts = ts.unwrap_or_else(Timestamp::now);
        let seq = self.inner.seq.fetch_add(1, Relaxed);
        let h = RecordHeader {
            ts,
            boot: self.inner.boot.clone(),
            seq,
        };
        set_header(&mut rec, h);
        (self.send_entry(rec, seq, ts, answer, rtx).then_some(seq), rrx)
    }

    fn send_entry(
        &self,
        rec: LogRecord,
        seq: u64,
        ts: Timestamp,
        answer: Option<Arc<Answer>>,
        rtx: Option<oneshot::Sender<Delivery>>,
    ) -> bool {
        let class = classify(&rec);
        let has_waterfall = matches!(&rec, LogRecord::Query(q) if q.us.trace.is_some());
        let line = match record_line(rec) {
            Ok(l) if l.len() <= MAX_LINE => l.into_boxed_str(),
            Ok(l) => {
                tracing::warn!("log record of {} bytes dropped (over {MAX_LINE})", l.len());
                self.inner.buffered.fetch_sub(1, Relaxed);
                self.inner.dropped.add(DropReason::Rejected, 1);
                if let Some(tx) = rtx {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = tx.send(Delivery::Dropped(DropReason::Rejected));
                }
                return false;
            }
            Err(e) => {
                tracing::warn!("log record not serialisable: {}", crate::diag::cap(e));
                self.inner.buffered.fetch_sub(1, Relaxed);
                self.inner.dropped.add(DropReason::Rejected, 1);
                if let Some(tx) = rtx {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = tx.send(Delivery::Dropped(DropReason::Rejected));
                }
                return false;
            }
        };
        let entry = Entry {
            seq,
            ts,
            class,
            line,
            has_waterfall,
            delivery_slot: None,
            answer,
            receipt: rtx,
        };
        if let Err(mpsc::error::SendError(mut e)) = self.inner.tx.send(entry) {
            // The shipper is gone (shutdown): nothing will carry the record.
            self.inner.buffered.fetch_sub(1, Relaxed);
            self.inner.dropped.add(DropReason::BufferFull, 1);
            e.resolve(Delivery::Dropped(DropReason::BufferFull));
            return false;
        }
        true
    }
}

/// Prefer a partial waterfall (or just the original record at the very limit) to a line that
/// core would reject. Ordinary records are serialized once.
fn record_line(mut record: LogRecord) -> serde_json::Result<String> {
    use picket_api::logs::MAX_INGEST_LINE;
    let line = serde_json::to_string(&record)?;
    if line.len() <= MAX_INGEST_LINE {
        return Ok(line);
    }
    let LogRecord::Query(ref mut q) = record else {
        return Ok(line);
    };
    let Some(t) = q.us.trace.as_mut() else {
        return Ok(line);
    };
    t.spans.clear();
    t.truncated = true;
    let partial = serde_json::to_string(&record)?;
    if partial.len() <= MAX_INGEST_LINE {
        return Ok(partial);
    }
    if let LogRecord::Query(q) = &mut record {
        q.us.trace = None;
    }
    serde_json::to_string(&record)
}

/// The producer's rules for a `q` record (api.md §5): `answer_id` names the answer that travels
/// with it; without one, `answer_id`, `received_at` and `age_s` go and `truncated` is set; a
/// `response` over 2 KiB decoded is left out and sets `truncated`.
fn enforce_query_rules(q: &mut QueryRecord, answer: &Option<Arc<Answer>>) {
    match answer {
        Some(a) => q.answer_id = Some(a.id.clone()),
        None => {
            if q.answer_id.take().is_some() {
                q.received_at = None;
                q.age_s = None;
                q.truncated = true;
            }
        }
    }
    if let Some(resp) = &q.response {
        let len = base64::engine::general_purpose::STANDARD
            .decode(resp)
            .map_or(usize::MAX, |b| b.len());
        if len > MAX_RESPONSE_WIRE {
            q.response = None;
            q.truncated = true;
        }
    }
}

/// Builds an `event` record (the header is filled in by the producer).
pub fn event_record(kind: &str, fields: serde_json::Map<String, serde_json::Value>) -> LogRecord {
    LogRecord::Event(EventRecord {
        h: placeholder_header(),
        kind: kind.to_owned(),
        fields,
    })
}

/// A header the producer overwrites.
pub fn placeholder_header() -> RecordHeader {
    RecordHeader {
        ts: Timestamp::UNIX_EPOCH,
        boot: String::new(),
        seq: 0,
    }
}

fn set_header(rec: &mut LogRecord, h: RecordHeader) {
    match rec {
        LogRecord::Query(r) | LogRecord::Transition(r) => r.h = h,
        LogRecord::Answer(r) => r.h = h,
        LogRecord::Allow(r) => r.h = h,
        LogRecord::Lookup(r) => r.h = h,
        LogRecord::Condition(r) => r.h = h,
        LogRecord::Event(r) => r.h = h,
        LogRecord::Check(r) => r.h = h,
        LogRecord::Delivery(r) => r.h = h,
        LogRecord::Unknown => {}
    }
}

/// Builds event fields from pairs (`picket_api::logs::event_fields` re-exported for brevity).
pub fn fields(pairs: &[(&str, serde_json::Value)]) -> serde_json::Map<String, serde_json::Value> {
    picket_api::logs::event_fields(pairs)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use picket_api::logs::{LookupItem, Versions};

    pub fn q(decision: Decision) -> QueryRecord {
        QueryRecord {
            h: placeholder_header(),
            listener: "lan-dns".into(),
            proto: Default::default(),
            source_addr: "192.168.1.140".into(),
            device: None,
            profile: Some("kids".into()),
            selected: Some(picket_api::logs::Selected::NetworkProfile),
            mac: None,
            network: None,
            assignment: None,
            refusal: None,
            device_key: None,
            link: None,
            qname: "example.com".into(),
            qtype: "A".into(),
            dnssec_ok: false,
            rcode: "NOERROR".into(),
            decision,
            reason: None,
            answers: vec![],
            targets: vec![],
            truncated: false,
            cname: vec![],
            lookups: vec![],
            upstream: None,
            fw: None,
            us: Default::default(),
            versions: Versions::default(),
            answer_id: None,
            received_at: None,
            age_s: None,
            response: None,
            tc: false,
            cold_unchecked: vec![],
            edns: None,
            attempt_id: None,
            publication_id: None,
            temp_allowed: false,
            ttl_cap: None,
            trials: vec![],
            trial_only: false,
        }
    }

    #[test]
    fn query_publication_and_buffer_capacity_are_independent_of_delivery() {
        use picket_api::logs::{DeliveryOutcome, ReplyDelivery};
        let (log, mut rx) = LogProducer::new("first".into(), Arc::default());
        let all_slots = Arc::clone(&log.inner.delivery_slots)
            .try_acquire_many_owned(BUFFER_MAX as u32)
            .unwrap();
        let query = log
            .emit_query_identified(q(Decision::Allow), AnswerSlot::None)
            .unwrap();
        let base = rx.rx.try_recv().unwrap();
        assert_eq!((base.ts, base.seq), query);
        let result = ReplyDelivery {
            start_us: 10,
            end_us: 20,
            outcome: DeliveryOutcome::Sent,
        };
        log.reply_delivery(query, result);
        assert!(rx.rx.try_recv().is_err());
        assert_eq!(log.inner.buffered.load(Relaxed), 1);
        rx.release(1);
        drop(all_slots);
        log.reply_delivery(query, result);
        let late = rx.rx.try_recv().unwrap();
        assert_eq!(log.inner.buffered.load(Relaxed), 0);
        assert!(late.delivery_slot.is_some());
        let LogRecord::Delivery(d) = serde_json::from_str(&late.line).unwrap() else {
            panic!("expected delivery")
        };
        let base: LogRecord = serde_json::from_str(&base.line).unwrap();
        let h = base.header().unwrap();
        assert_eq!((d.h.ts, d.query_seq), (h.ts, h.seq));
        assert!(d.h.seq > d.query_seq);
    }

    #[test]
    fn a_waterfall_never_pushes_an_admitted_record_over_cores_line_limit() {
        use picket_api::logs::{MAX_INGEST_LINE, RequestTrace};
        let trace: RequestTrace = serde_json::from_value(serde_json::json!({"truncated":false,"spans":[
            {"id":0,"operation":"reply","start_us":0,"duration_us":1,"outcome":"ready"}
        ]}))
        .unwrap();
        let mut query = q(Decision::Allow);
        let len = serde_json::to_string(&LogRecord::Query(Box::new(query.clone())))
            .unwrap()
            .len();
        query.qname.push_str(&"a".repeat(MAX_INGEST_LINE - len - 60));
        query.us.trace = Some(Box::new(trace));
        let line = record_line(LogRecord::Query(Box::new(query.clone()))).unwrap();
        assert!(line.len() <= MAX_INGEST_LINE);
        let partial: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            partial["us"]["trace"],
            serde_json::json!({"truncated":true,"spans":[]})
        );
        query.qname.push_str(&"a".repeat(60));
        let line = record_line(LogRecord::Query(Box::new(query))).unwrap();
        assert_eq!(line.len(), MAX_INGEST_LINE);
        let bare: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(bare["us"].get("trace").is_none());
    }

    #[test]
    fn classification_and_levels() {
        assert_eq!(classify_query(&q(Decision::Allow)), Class::Bulk);
        assert_eq!(classify_query(&q(Decision::Block)), Class::Security);
        for (rc, class) in [("SERVFAIL", Class::Security), ("NXDOMAIN", Class::Bulk)] {
            let mut upstreams = q(Decision::Allow);
            upstreams.rcode = rc.into();
            assert_eq!(classify_query(&upstreams), class, "{rc}");
        }
        assert_eq!(classify_query(&q(Decision::Rewrite)), Class::Security);
        assert_eq!(classify_query(&q(Decision::Servfail)), Class::Security);
        let mut failed = q(Decision::Allow);
        failed.lookups.push(LookupItem {
            verdict: LookupVerdict::Timeout,
            timed_out: true,
            retry: true,
            ..Default::default()
        });
        assert_eq!(classify_query(&failed), Class::Security);
        // Each sign of a lookup that failed counts by itself; one that went well keeps nothing.
        type Sign = fn(&mut LookupItem);
        let signs: [(Sign, bool, bool); 7] = [
            (|l| l.verdict = LookupVerdict::Clean, false, false),
            (|l| l.verdict = LookupVerdict::Unknown, false, false),
            (|l| l.verdict = LookupVerdict::Error, true, true),
            (|l| l.verdict = LookupVerdict::Rejected, true, true),
            (|l| l.timed_out = true, true, true),
            (|l| l.rejected = Some(true), true, true),
            (|l| l.retry = true, false, true),
        ];
        for (n, (sign, security, kept)) in signs.into_iter().enumerate() {
            let mut item = LookupItem {
                verdict: LookupVerdict::Clean,
                ..Default::default()
            };
            sign(&mut item);
            let mut query = q(Decision::Allow);
            query.lookups.push(item);
            assert_eq!(classify_query(&query) == Class::Security, security, "{n}");
            assert_eq!(
                query_admitted(QueryLog::BlockedAndProblems, &query, None, false),
                kept,
                "{n}"
            );
        }
        let mut cold = q(Decision::Allow);
        cold.cold_unchecked.push("block-common".into());
        assert_eq!(classify_query(&cold), Class::Security);
        assert_eq!(
            classify(&event_record("panic", Default::default())),
            Class::Security
        );

        assert!(query_admitted(QueryLog::All, &q(Decision::Allow), None, false));
        assert!(!query_admitted(
            QueryLog::BlockedAndProblems,
            &q(Decision::Allow),
            None,
            false
        ));
        assert!(query_admitted(
            QueryLog::BlockedAndProblems,
            &q(Decision::Block),
            None,
            false
        ));
        assert!(query_admitted(
            QueryLog::BlockedAndProblems,
            &q(Decision::Refused),
            None,
            false
        ));
        assert!(query_admitted(
            QueryLog::BlockedAndProblems,
            &q(Decision::Servfail),
            None,
            false
        ));
        for (rc, kept) in [
            (rcode::SERVFAIL, true),
            (rcode::REFUSED, true),
            (rcode::NXDOMAIN, false),
        ] {
            let upstreams =
                query_admitted(QueryLog::BlockedAndProblems, &q(Decision::Allow), Some(rc), false);
            assert_eq!(upstreams, kept, "{rc}");
        }
        assert!(query_admitted(
            QueryLog::BlockedAndProblems,
            &q(Decision::Allow),
            Some(rcode::NOERROR),
            true
        ));
        assert!(query_admitted(QueryLog::BlockedAndProblems, &failed, None, false));
        assert!(query_admitted(QueryLog::BlockedAndProblems, &cold, None, false));
    }

    /// Decision record 0042: per (profile, name, query type), a record
    /// within the window that asks nothing more is covered; one asking more isn't; the window
    /// ends; past the bound the window forgets (out-of-window entries first, then all).
    #[test]
    fn the_check_window_drops_repeats_and_stays_bounded() {
        let mut w = CheckWindow::default();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let (a, b) = (w.key("kids", b"\x01a\x00", 1), w.key("kids", b"\x01b\x00", 1));
        assert_ne!(a, w.key("adults", b"\x01a\x00", 1));
        assert_ne!(a, w.key("kids", b"\x01a\x00", 16), "another query type");
        assert!(!w.covered(a, 0b001, t0));
        w.note(a, 0b001, t0);
        assert!(w.covered(a, 0b001, t0 + s(60)));
        assert!(!w.covered(b, 0b001, t0), "another name");
        assert!(!w.covered(a, 0b011, t0 + s(61)), "asks more");
        w.note(a, 0b010, t0 + s(61));
        assert!(w.covered(a, 0b011, t0 + s(62)));
        assert!(!w.covered(a, 0b001, t0 + CHECK_WINDOW), "the window ended");
        w.note(a, 0b001, t0 + CHECK_WINDOW);
        assert!(w.covered(a, 0b001, t0 + CHECK_WINDOW + s(1)));
        assert!(
            !w.covered(a, 0b010, t0 + CHECK_WINDOW + s(1)),
            "a new window holds only what its record asked"
        );
        for i in 0..MAX_CHECK_KEYS as u64 {
            w.note(1_000_000 + i, 1, t0 + CHECK_WINDOW);
        }
        assert!(w.seen.len() <= MAX_CHECK_KEYS);
        let mut i = 2_000_000;
        while w.seen.len() < MAX_CHECK_KEYS {
            w.note(i, 1, t0 + CHECK_WINDOW);
            i += 1;
        }
        let later = t0 + CHECK_WINDOW * 3;
        w.note(7, 1, later);
        assert!(w.seen.len() == 1, "every entry was out of the window");
    }

    /// The rules a profile's `checks` give each query type: `late` only for the types named.
    #[test]
    fn check_rules_take_late_queries_of_the_named_types_only() {
        let r = CheckRules::new(&ProfileChecks {
            allowed_late: vec!["A".into(), "https".into(), "TYPE99".into(), "NOT-A-TYPE".into()],
            answers: true,
        });
        assert!(r.for_qtype(1).late && r.for_qtype(65).late && r.for_qtype(99).late);
        assert!(!r.for_qtype(16).late, "TXT isn't named");
        assert!(r.for_qtype(16).answers && r.for_qtype(16).any());
        assert!(!CheckRules::default().for_qtype(1).any());
    }

    /// `emit_check` builds the record only when it goes.
    #[test]
    fn emit_check_builds_only_what_goes() {
        let (p, mut rx) = LogProducer::new("b00t".into(), Arc::default());
        let want = CheckWant {
            late: true,
            ..CheckWant::default()
        };
        let built = std::cell::Cell::new(0);
        let make = || {
            built.set(built.get() + 1);
            CheckRecord {
                h: placeholder_header(),
                profile: "kids".into(),
                qname: "x.example".into(),
                qtype: "A".into(),
                late: true,
                answer: false,
            }
        };
        let wire = b"\x01x\x07example\x00";
        assert!(p.emit_check("kids", wire, 1, want, make));
        assert!(!p.emit_check("kids", wire, 1, want, make));
        assert_eq!(built.get(), 1);
        let e = rx.rx.try_recv().unwrap();
        assert!(
            e.line.contains("\"t\":\"check\"") && !e.line.contains("source_addr"),
            "{}",
            e.line
        );
        assert_eq!(e.class, Class::Bulk);
        // Another query type of the name goes: a TXT never holds back the A.
        assert!(p.emit_check("kids", wire, 16, want, make));
        assert_eq!(built.get(), 2);
    }

    /// A `check` record the full buffer drops isn't noted: the next one for the name goes.
    #[test]
    fn a_dropped_check_record_holds_nothing_back() {
        let (p, rx) = LogProducer::new("b00t".into(), Arc::default());
        for _ in 0..BUFFER_MAX {
            assert!(p.event("filler", serde_json::Map::new()));
        }
        let want = CheckWant {
            late: true,
            ..CheckWant::default()
        };
        let make = || CheckRecord {
            h: placeholder_header(),
            profile: "kids".into(),
            qname: "x.example".into(),
            qtype: "A".into(),
            late: true,
            answer: false,
        };
        let wire = b"\x01x\x07example\x00";
        assert!(
            !p.emit_check("kids", wire, 1, want, make),
            "dropped: the buffer is full"
        );
        rx.release(BUFFER_MAX);
        assert!(
            p.emit_check("kids", wire, 1, want, make),
            "the dropped one noted nothing"
        );
    }

    #[test]
    fn producer_stamps_boot_and_seq_and_enforces_answers() {
        let (p, mut rx) = LogProducer::new("b00t".into(), Arc::default());
        assert!(p.event("activated", fields(&[("config", "abc".into())])));
        let a = Answer::new(Bytes::from_static(b"\x00\x01wire")).unwrap();
        let mut rec = q(Decision::Allow);
        rec.received_at = Some(Timestamp::now());
        assert!(p.emit_query(rec.clone(), AnswerSlot::Attached(Arc::clone(&a))));
        let mut stray = rec.clone();
        stray.answer_id = Some("ffffffffffffffff".into());
        assert!(p.emit_query(stray, AnswerSlot::None));
        assert!(p.emit_query(rec, AnswerSlot::Oversized));

        let e1 = rx.rx.try_recv().unwrap();
        let e2 = rx.rx.try_recv().unwrap();
        let e3 = rx.rx.try_recv().unwrap();
        let e4 = rx.rx.try_recv().unwrap();
        assert_eq!((e1.seq, e2.seq), (1, 2));
        assert!(e1.line.contains("\"boot\":\"b00t\""));
        assert!(e2.line.contains(&format!("\"answer_id\":\"{}\"", a.id)));
        assert!(e2.answer.is_some());
        for e in [&e3, &e4] {
            assert!(!e.line.contains("answer_id"), "{}", e.line);
            assert!(!e.line.contains("received_at"), "{}", e.line);
            assert!(e.line.contains("\"truncated\":true"));
            assert!(e.answer.is_none());
        }
        assert!(Answer::new(Bytes::from(vec![0u8; MAX_ANSWER_WIRE + 1])).is_none());
        assert_eq!(a.id.len(), 16);
    }

    #[test]
    fn producer_caps_response_and_refuses_records_it_must_not_send_alone() {
        let (p, mut rx) = LogProducer::new("b".into(), Arc::default());
        let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![0u8; n]);
        // A reply over 2 KiB decoded is left out and marks the record truncated (api.md §5).
        let mut big = q(Decision::Rewrite);
        big.response = Some(b64(MAX_RESPONSE_WIRE + 1));
        assert!(p.emit_query(big, AnswerSlot::None));
        let mut fits = q(Decision::Rewrite);
        fits.response = Some(b64(MAX_RESPONSE_WIRE));
        assert!(p.emit_query(fits, AnswerSlot::None));
        // A `q` record emitted directly can't reference an answer that doesn't travel with it.
        let mut stray = q(Decision::Allow);
        stray.answer_id = Some("ffffffffffffffff".into());
        stray.age_s = Some(3);
        assert!(p.emit(LogRecord::Query(Box::new(stray))));
        // Answers ride along with the records that reference them; they're never sent alone.
        assert!(!p.emit(LogRecord::Answer(AnswerRecord {
            h: placeholder_header(),
            id: "0123456789abcdef".into(),
            wire: String::new(),
        })));
        assert!(!p.emit(LogRecord::Unknown));

        let e1 = rx.rx.try_recv().unwrap();
        assert!(!e1.line.contains("\"response\""), "{}", e1.line);
        assert!(e1.line.contains("\"truncated\":true"));
        let e2 = rx.rx.try_recv().unwrap();
        assert!(e2.line.contains("\"response\""));
        assert!(!e2.line.contains("\"truncated\":true"));
        let e3 = rx.rx.try_recv().unwrap();
        assert!(
            !e3.line.contains("answer_id") && !e3.line.contains("age_s"),
            "{}",
            e3.line
        );
        assert!(e3.line.contains("\"truncated\":true"));
        assert!(rx.rx.try_recv().is_err(), "nothing else queued");
        assert_eq!(p.dropped().snapshot()["buffer_full"], 0);
    }

    #[test]
    fn full_buffer_drops_and_counts() {
        let dropped = Arc::new(DropCounters::default());
        let (p, rx) = LogProducer::new("b".into(), Arc::clone(&dropped));
        for _ in 0..BUFFER_MAX {
            assert!(p.event("x", Default::default()));
        }
        assert!(!p.event("x", Default::default()));
        let r = p.emit_with_receipt(event_record("x", Default::default()));
        assert_eq!(
            r.blocking_recv().unwrap(),
            Delivery::Dropped(DropReason::BufferFull)
        );
        assert_eq!(dropped.snapshot()["buffer_full"], 2);
        rx.release(1);
        assert!(p.event("x", Default::default()));
    }

    #[test]
    fn a_flood_of_queries_leaves_places_for_events() {
        let dropped = Arc::new(DropCounters::default());
        let (p, rx) = LogProducer::new("b".into(), Arc::clone(&dropped));
        let full = || dropped.snapshot()["buffer_full"];
        let mut queries = 0;
        while p.emit_query(q(Decision::Block), AnswerSlot::None) {
            queries += 1;
        }
        assert_eq!((queries, full()), (BUFFER_MAX - KEPT_PLACES, 1));
        assert!(p.event("x", Default::default()));
        rx.release(1);

        // Nor does another record that queries cause take a kept place.
        assert!(!p.emit_transition(q(Decision::Allow), AnswerSlot::None));
        let want = CheckWant {
            late: true,
            ..CheckWant::default()
        };
        assert!(!p.emit_check("kids", b"\x01x\x00", 1, want, || CheckRecord {
            h: placeholder_header(),
            profile: "kids".into(),
            qname: "x".into(),
            qtype: "A".into(),
            late: true,
            answer: false,
        }));
        let lookup = serde_json::json!({"t": "lookup", "ts": "2026-01-01T00:00:00Z", "boot": "b", "seq": 1,
            "qname": "x", "provider": "p", "verdict": "clean", "gen": "g", "ms": 1});
        assert!(!p.emit(serde_json::from_value(lookup).unwrap()));
        assert_eq!(full(), 4);

        // Events fill the kept places, both ways they are emitted; then they are dropped too.
        for _ in 0..KEPT_PLACES / 2 {
            assert!(p.event("x", Default::default()));
            assert!(p.event_with_seq("x", |_| Default::default()).is_some());
        }
        assert_eq!(full(), 4);
        assert!(!p.event("x", Default::default()));
        assert!(p.event_with_seq("x", |_| Default::default()).is_none());
        assert_eq!(full(), 6);

        // Queries go again only once more than the kept places are free.
        rx.release(KEPT_PLACES);
        assert!(!p.emit_query(q(Decision::Allow), AnswerSlot::None));
        rx.release(1);
        assert!(p.emit_query(q(Decision::Allow), AnswerSlot::None));
    }
}
