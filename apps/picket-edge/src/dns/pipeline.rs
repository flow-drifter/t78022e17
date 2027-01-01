//! The query pipeline (edge.md §4, rules.md §5–§6):
//!
//! ```text
//! check (picket-wire on hickory) → device limits → profile (§5) → special names → forward zone?
//!   → [1] temporary allow → [2] allow bundles → [3] block bundles (BLOCK/REWRITE → reply)
//!   → cache / upstream (validate + scrub on miss) ∥ [4] sync lookups in scope
//!   → [5] response checks → join lookups (deadline → fail_mode) → TTL clamp → firewall ensure
//!   → send → log (never blocks)
//! ```
//!
//! - Owner decisions: QCLASS `*` (255) and the meta qtypes are answered NOTIMP (S7); an
//!   upstream answer with TC over a stream transport fails that attempt (S6, in the pool).
//! - Only recursion-desired queries are answered (edge.md §16): others get REFUSED, uncounted
//!   as a decision (`rejected`).
//! - Latency is `max(upstream, lookups)`: the two run concurrently. When \[4\] and \[5\] both block,
//!   the lower step (the lookup) decides.
//! - Every query runs inside `catch_unwind` ([`serve`]): a panic answers SERVFAIL, counts in
//!   `panics` and logs a `panic` event (edge.md §16).
//! - Hot path (build-and-test.md §4): a cache hit or a block reply allocates nothing after
//!   decoding. The reply goes into the buffer the listener lends ([`serve_with`]), and the `q`
//!   record's text fields are built only when the profile's `query_log` keeps the record.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::FutureExt as _;

use picket_api::edge_config::{BlockResponseType, FailMode, QueryLog};
use picket_api::logs::{
    CheckRecord, Decision, LookupItem, MatchKind, Proto, QueryRecord, Reason as LogReason, Stage, Timings,
    UpstreamInfo,
};
use picket_lookup::Call;
use picket_rules::matcher::host_mapping_rewrites;
use picket_rules::rewrite::{RewriteAnswer, RewriteValue};
use picket_wire::reply::{self, NegativeKind, RecordData, RecordSpec};
use picket_wire::types::{class, rcode, rtype};
use picket_wire::{EdeOption, NameRef, QName, Query, ReplyTo, ServeParams, StaleServe, Transport, WireName};

use super::assigned::{MacText, Resolved};
use super::cache::{Entry, KeyRef, Lookup};
use super::cold::ColdBudget;
use super::filter::{self, BundleHit, LadderOut, Scope, Target, TempAllowHit, Verdict, Who};
use super::profiles::{Choice, Device, DeviceKey};
use super::runtime::{DnsRuntime, NameRoute, ProfileRt, SyncAttachment};
use super::trace::{Recorder, Trace};
use super::upstream::places::Asker;
use super::upstream::{Cause, Failure, HEDGE_MAX, upstream_do};
use super::{BlockNote, FwAddr, FwRefusal, FwRequest};
use crate::edge::{ActiveState, Edge};
use crate::logs::{AnswerSlot, CheckWant, QueryChecks};
use std::sync::PoisonError;

/// TTL of the answers the edge makes for names it serves itself (its own names, local
/// zones), before the profile's clamp.
pub const LOCAL_TTL: u32 = 300;
/// TTL of the RFC 8482 answer to `ANY`, before the profile's clamp.
pub const ANY_TTL: u32 = 3600;

/// One received query.
#[derive(Clone, Copy, Debug)]
pub struct Inbound<'a> {
    pub msg: &'a [u8],
    pub client: SocketAddr,
    /// The interface (index) the query arrived on, where the transport says (UDP's
    /// `IP_PKTINFO`, a link-local IPv6 stream peer's scope): the edge resolves the
    /// source's network and MAC on that link. `None` for any other stream, whose link is its
    /// route back's ([`super::assigned`]).
    pub ingress: Option<u32>,
    /// The address the query arrived at (the listener's port, and for UDP the datagram's
    /// destination): with the transport and `client`, how a local sender's socket is found
    /// ([`origin_of`]). `None` where unknown: a local sender is then unproven.
    pub local: Option<SocketAddr>,
    pub listener: &'a str,
    pub udp_payload: u16,
    pub proto: Proto,
    /// The profile named in the DoH path or DoT name.
    pub named_profile: Option<&'a str>,
    /// A DoH query with `X-Picket-Client: extension`.
    pub extension: bool,
    /// The watchdog's internal test query (edge.md §16): past the limiter and the profile
    /// choice, answered only from names the edge serves itself; never refused by the limits, and
    /// no log or metrics.
    pub internal: bool,
    /// Where the device's limits (edge.md §16) were applied.
    pub admitted: Admitted,
}

/// Where a query's per-device limits are applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Admitted {
    /// Here, by the pipeline.
    #[default]
    Here,
    /// By the listener, which holds the in-flight slot (DoH admits before reading a body, and
    /// answers a device over its limits itself, edge.md §16).
    Held,
}

/// Applies the device's limits for a query from `client` before the listener reads it (DoH,
/// edge.md §16): `Ok(Some(slot))` admitted, `Ok(None)` when no config is active (the pipeline
/// refuses it anyway), `Err(_)` over the limits.
pub fn admit_early(
    edge: &Edge,
    client: SocketAddr,
) -> Result<Option<super::limits::Slot>, super::limits::Over> {
    let active = edge.active();
    let Some(rt) = active.dns.as_ref() else {
        return Ok(None);
    };
    let key = super::assigned::identity(edge, client.ip(), super::assigned::peer_ingress(&client)).2;
    edge.dns
        .limiter
        .admit(
            key,
            rt.limits.client_qps,
            rt.limits.client_inflight,
            Instant::now(),
        )
        .map(Some)
}

/// What goes back.
#[derive(Clone, Debug, Default)]
pub struct Outbound {
    /// `None`: no reply (QR set, an unreadable header, a refused named profile over DoH).
    pub reply: Option<Vec<u8>>,
    /// A profile named in the DoH path refused the client: HTTP 403.
    pub named_refused: bool,
    /// A DoT client with no profile: its connection is closed ([`super::listeners::stream`]).
    pub close: bool,
}

fn transport_of(p: Proto) -> Transport {
    Transport::of_proto(p)
}

fn is_meta_qtype(t: u16) -> bool {
    // RFC 6895 §3.1: OPT and 128–255 are QTYPE-only or meta types; ANY (255) has its own rule.
    t == rtype::OPT || ((128..=254).contains(&t))
}

fn reply_rcode(r: &[u8]) -> u16 {
    r.get(3).map_or(0, |b| u16::from(b & 0x0F))
}

/// The buffer the listener lends for the reply (build-and-test.md §4: serving after decoding
/// allocates nothing once the listener reuses its buffers). A reply is written into it; a second
/// reply for the same query (a firewall SERVFAIL replacing an answer) gets a fresh buffer.
struct ReplyBuf(std::sync::Mutex<Vec<u8>>);

impl ReplyBuf {
    fn new(buf: Vec<u8>) -> Self {
        Self(std::sync::Mutex::new(buf))
    }

    /// Takes the buffer (an empty one, no allocation, once taken).
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn rcode(&self, to: &ReplyTo<'_>, rc: u16, ede: &[EdeOption<'_>]) -> Outbound {
        Outbound {
            reply: self
                .write(to, 512, |b| reply::write_rcode(b, to, rc, ede))
                .map(|(v, _)| v),
            ..Default::default()
        }
    }

    /// Writes with the buffer sized by `est`, retrying with the largest size if it was too small.
    fn write(
        &self,
        to: &ReplyTo<'_>,
        est: usize,
        mut f: impl FnMut(&mut [u8]) -> Result<reply::Reply, picket_wire::WriteError>,
    ) -> Option<(Vec<u8>, reply::Reply)> {
        let mut buf = self.take();
        buf.clear();
        buf.resize(to.limit.min(est.max(512)).max(512), 0);
        match f(&mut buf) {
            Ok(r) => {
                buf.truncate(r.len);
                Some((buf, r))
            }
            Err(_) => {
                buf.clear();
                buf.resize(to.limit.max(512), 0);
                let r = f(&mut buf).ok()?;
                buf.truncate(r.len);
                Some((buf, r))
            }
        }
    }
}

/// The `q` record under construction (edge.md §11). Its text fields cost allocations, so they are
/// filled only when the record goes to core ([`QLog::records`]): when the profile's `query_log`
/// keeps it ([`QLog::keeps`]), or the query was served during an activation attempt (core's
/// transition replay takes every one of those, decision record 0043). Outside an attempt, with
/// `query_log: blocked_and_problems` and an allowed answer, the serving path allocates
/// nothing for it (build-and-test.md §4). The fields every record carries are filled at the end,
/// from what the query loaded once ([`QLog::fill`]). A record `log` doesn't keep may still go to
/// core as a `check` record when one of the profile's checks takes it ([`QLog::check`]; decision
/// record 0042), built only then.
/// Fills the fields every kept record carries into `r`. The record names the versions of the
/// active state the query loaded. A UniFi transition check needs the assignment and device
/// key for replay. The query log also shows the network and separate MAC.
fn fill_record(
    r: &mut QueryRecord,
    inb: &Inbound<'_>,
    q: &Query,
    active: &ActiveState,
    assigned: &Resolved,
    meta: (Option<&str>, Option<u16>, Option<&PassReason>, bool),
) {
    let (profile, rcode, pass, kept) = meta;
    r.listener = inb.listener.to_owned();
    r.source_addr = picket_wire::log::ip_text(inb.client.ip());
    r.qname = q.qname().as_name().log_text();
    r.qtype = picket_wire::types::TypeText(q.qtype).to_string();
    r.edns = q.edns_log();
    r.versions = active.versions.as_deref().cloned().unwrap_or_default();
    r.attempt_id = active.attempt_id.clone();
    r.publication_id = active.publication_id;
    if let Some(rc) = rcode {
        r.rcode = picket_wire::types::RcodeText(rc).to_string();
    }
    r.assignment = assigned.assignment().map(str::to_owned);
    r.refusal = assigned.refusal;
    if kept {
        // The device key already names the MAC. Only the log needs a display name.
        r.device = assigned.device.log_name();
        r.mac = assigned.device.log_name();
        r.network = assigned.network().map(str::to_owned);
        r.link = assigned.link.filter(|&l| l != 0);
    }
    r.device_key = Some(record_key(&assigned.key));
    r.profile = profile.map(str::to_owned);
    // A later step that decided (a block in the response checks) set its own reason.
    if r.reason.is_none()
        && let Some(p) = pass
    {
        r.reason = Some(p.reason());
    }
}

struct QLog<'a> {
    rec: QueryRecord,
    slot: AnswerSlot,
    level: QueryLog,
    /// The profile's checks that take a query of this type (`EdgeConfig.checks`; none until a
    /// profile is chosen).
    checks: QueryChecks,
    inb: &'a Inbound<'a>,
    q: &'a Query,
    active: &'a ActiveState,
    /// The query's source and choice (#729), for the record's `device`, `device_key`, `mac`,
    /// `network`, `assignment` and `refusal`.
    assigned: &'a Resolved,
    profile: Option<Arc<str>>,
    /// The reply's rcode, if a reply was made.
    rcode: Option<u16>,
    /// The answer is the upstream's block of the name.
    upstream_blocked: bool,
    /// The step that let the query through, kept as it was found: its `reason` is built when the
    /// record is filled, so a record kept only by what came later (an unchecked cold lookup in
    /// the response checks) still carries it.
    pass: Option<PassReason>,
}

/// What let a query through, for the record's `reason` (api.md §5). One per query, on the
/// stack: boxing the hit would allocate on the serving path (build-and-test.md §4).
enum PassReason {
    /// A forward zone (step 0).
    Forward(Arc<str>),
    /// Step 1.
    TempAllow(TempAllowHit),
    /// Step 2.
    Allow(BundleHit),
    /// Step 3: a block bundle's exception let the name through (api.md §5 `reason` with the
    /// exception's bundle, key and kind; core.md §6 attributes it).
    Exception(BundleHit),
}

impl PassReason {
    /// The `(step, kind)` [`Self::reason`] names, built without it (nothing allocated).
    fn step_kind(&self) -> (u8, MatchKind) {
        match self {
            PassReason::Forward(_) => (0, MatchKind::Forward),
            PassReason::TempAllow(_) => (1, MatchKind::TempAllow),
            PassReason::Allow(h) => (2, h.reason.kind),
            PassReason::Exception(h) => (3, h.reason.kind),
        }
    }

    fn reason(&self) -> LogReason {
        match self {
            PassReason::Forward(zone) => LogReason {
                step: 0,
                kind: MatchKind::Forward,
                key: Some(zone.to_string()),
                ..Default::default()
            },
            PassReason::TempAllow(h) => filter::temp_allow_reason(h),
            PassReason::Allow(h) => filter::log_reason(h, 2, Stage::Query, None, None),
            PassReason::Exception(h) => filter::log_reason(h, 3, Stage::Query, None, None),
        }
    }
}

impl<'a> QLog<'a> {
    fn new(inb: &'a Inbound<'a>, q: &'a Query, active: &'a ActiveState, assigned: &'a Resolved) -> Self {
        let rec = QueryRecord {
            h: crate::logs::placeholder_header(),
            listener: String::new(),
            proto: inb.proto,
            source_addr: String::new(),
            device: None,
            profile: None,
            selected: None,
            mac: None,
            network: None,
            assignment: None,
            refusal: None,
            device_key: None,
            link: None,
            qname: String::new(),
            qtype: String::new(),
            dnssec_ok: q.do_bit(),
            rcode: String::new(),
            decision: Decision::Allow,
            reason: None,
            answers: vec![],
            targets: vec![],
            truncated: false,
            cname: vec![],
            lookups: vec![],
            upstream: None,
            fw: None,
            us: Timings::default(),
            versions: Default::default(),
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
        };
        Self {
            rec,
            slot: AnswerSlot::None,
            level: QueryLog::All,
            checks: QueryChecks::default(),
            inb,
            q,
            active,
            assigned,
            profile: None,
            rcode: None,
            upstream_blocked: false,
            pass: None,
        }
    }

    /// True when the profile's `query_log` keeps the record as it stands (its decision set first).
    fn keeps(&self) -> bool {
        crate::logs::query_admitted(self.level, &self.rec, self.rcode, self.upstream_blocked)
    }

    /// True when the record goes to core as it stands: its `query_log` keeps it, or the snapshot
    /// that served the query belongs to an activation attempt, whose every query core's
    /// transition replay checks whatever the query log keeps (decision record 0043). The fields a
    /// record carries are filled only then.
    fn records(&self) -> bool {
        self.active.attempt_id.is_some() || self.keeps() || self.rec.trial_only
    }

    /// What the profile's checks take of a query its `query_log` doesn't keep (decision record 0042),
    /// by picket-api's rules, the ones core applies: `None` when no check takes it. A profile
    /// without checks costs one read of a `Copy` value here; nothing is allocated either way.
    fn check(&self) -> Option<CheckWant> {
        let c = self.checks;
        if !c.any() {
            return None;
        }
        let d = self.rec.decision;
        let reason = match (&self.rec.reason, &self.pass) {
            (Some(r), _) => Some((r.step, r.kind)),
            (None, Some(p)) => Some(p.step_kind()),
            (None, None) => None,
        };
        let want = CheckWant {
            late: c.late && picket_api::logs::allowed_late(d, reason),
            answer: c.answers
                && picket_wire::log::checked_answer(
                    d,
                    reason,
                    self.rcode == Some(rcode::NOERROR),
                    // Only a rewrite's answer depends on it, and every `query_log` keeps those.
                    false,
                    self.q.qname().as_name(),
                ),
        };
        want.any().then_some(want)
    }

    /// Sends the `check` record [`Self::check`] asked for (a repeat within the window is dropped,
    /// [`crate::logs::LogProducer::emit_check`]): only what core's checks use.
    fn emit_check(&self, edge: &Edge, want: CheckWant) {
        let Some(profile) = self.profile.as_deref() else {
            return;
        };
        let q = self.q;
        edge.logs
            .emit_check(profile, q.qname().wire(), q.qtype, want, || CheckRecord {
                h: crate::logs::placeholder_header(),
                profile: profile.to_owned(),
                qname: q.qname().as_name().log_text(),
                qtype: picket_wire::types::TypeText(q.qtype).to_string(),
                late: want.late,
                answer: want.answer,
            });
    }

    fn fill(&mut self, kept: bool) {
        fill_record(
            &mut self.rec,
            self.inb,
            self.q,
            self.active,
            self.assigned,
            (self.profile.as_deref(), self.rcode, self.pass.as_ref(), kept),
        );
    }

    fn transition_record(&self) -> QueryRecord {
        let mut r = self.rec.clone();
        r.trial_only = false;
        r.trials.clear();
        fill_record(
            &mut r,
            self.inb,
            self.q,
            self.active,
            self.assigned,
            (self.profile.as_deref(), self.rcode, self.pass.as_ref(), false),
        );
        r
    }

    fn preview(&mut self, facts: &picket_wire::AnswerFacts, ip: Option<IpAddr>, target: Option<&WireName>) {
        let p = picket_wire::log::Preview::of(facts, ip, target);
        self.rec.answers = p
            .answers
            .iter()
            .map(|ip| picket_wire::log::ip_text(*ip))
            .collect();
        self.rec.targets = p.targets.iter().map(|t| t.log_text()).collect();
        self.rec.cname = facts.chain.iter().map(|c| c.log_text()).collect();
        if p.cut {
            self.rec.truncated = true;
        }
    }

    fn answer(&mut self, e: &Entry, age: u32) {
        self.slot = e.slot();
        self.rec.answer_id = e.answer.as_ref().map(|a| a.id.clone());
        self.rec.received_at = picket_api::time::Timestamp::try_from(e.value.received_at()).ok();
        self.rec.age_s = Some(age);
    }

    fn response(&mut self, reply: &[u8]) {
        self.rec.response = Some(base64::engine::general_purpose::STANDARD.encode(reply));
    }
}

/// A record's `device_key`: the key the edge holds the device's limits and temporary allows by,
/// as `mac:<mac>` or `addr:<address>`, so core groups alerts by the same device the edge counts.
fn record_key(k: &DeviceKey) -> String {
    let prefix = match k {
        DeviceKey::Mac(_) => "mac:",
        DeviceKey::Addr(_) => "addr:",
    };
    // One allocation: the text is written on the stack first.
    k.with_text(|t| {
        let mut s = String::with_capacity(prefix.len() + t.len());
        s.push_str(prefix);
        s.push_str(t);
        s
    })
}

/// Serves one query inside `catch_unwind` (edge.md §16).
pub async fn serve(edge: &Edge, inb: Inbound<'_>) -> Outbound {
    serve_with(edge, inb, Vec::new()).await
}

/// [`serve`], writing the reply into `buf` (the listener's, reused across its queries): the
/// reply comes back in [`Outbound::reply`] in that allocation.
pub async fn serve_with(edge: &Edge, inb: Inbound<'_>, buf: Vec<u8>) -> Outbound {
    serve_observed(edge, inb, buf, None).await
}

/// Listener-owned observation. Dropping an unwritten response records cancellation.
#[derive(Default)]
pub(super) struct Delivery {
    pending: Option<Box<PendingDelivery>>,
    /// The query's in-flight slot, until the reply's turn to be written (over HTTP, until it is sent):
    /// replies that wait for a client which doesn't read count for its device's limit.
    slot: Option<super::limits::Slot>,
}

struct PendingDelivery {
    log: crate::logs::LogProducer,
    query: (jiff::Timestamp, u64),
    origin: Instant,
    start_us: u64,
}

impl Delivery {
    /// One that holds the slot of a query the listener admitted.
    pub(super) fn holding(slot: Option<super::limits::Slot>) -> Self {
        Self { pending: None, slot }
    }

    /// Gives a slot taken in the pipeline to the reply's delivery, or back where the reply waits for nobody
    /// (over UDP, or without an observer): it is then held until the query ends.
    fn hold(
        delivery: Option<&mut Self>,
        proto: Proto,
        slot: Option<super::limits::Slot>,
    ) -> Option<super::limits::Slot> {
        match delivery {
            Some(d) if proto != Proto::Udp && slot.is_some() => {
                d.slot = slot;
                None
            }
            _ => slot,
        }
    }

    /// The slot, for a listener that hands the reply on to another writer.
    pub(super) fn take_slot(&mut self) -> Option<super::limits::Slot> {
        self.slot.take()
    }

    pub(super) fn begin(&mut self) {
        self.slot = None;
        if let Some(p) = self.pending.as_mut() {
            p.start_us = picket_api::duration::as_micros_u64(p.origin.elapsed());
        }
    }

    pub(super) fn finish(&mut self, outcome: picket_api::logs::DeliveryOutcome) {
        if let Some(p) = self.pending.take() {
            p.log.reply_delivery(
                p.query,
                picket_api::logs::ReplyDelivery {
                    start_us: p.start_us,
                    end_us: picket_api::duration::as_micros_u64(p.origin.elapsed()),
                    outcome,
                },
            );
        }
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.finish(picket_api::logs::DeliveryOutcome::Cancelled);
    }
}

pub(super) async fn serve_observed(
    edge: &Edge,
    inb: Inbound<'_>,
    buf: Vec<u8>,
    delivery: Option<&mut Delivery>,
) -> Outbound {
    match AssertUnwindSafe(handle(edge, inb, buf, delivery))
        .catch_unwind()
        .await
    {
        Ok(o) => o,
        Err(p) => {
            note_panic(edge, p);
            servfail_reply(inb.msg, inb.proto, inb.udp_payload)
        }
    }
}

/// Counts a query's panic in `panics` and logs it as a `panic` event (edge.md §16): one inside
/// the pipeline ([`serve_with`]), or one a listener caught around it.
pub(crate) fn note_panic(edge: &Edge, p: Box<dyn std::any::Any + Send>) {
    let msg = crate::supervisor::panic_message(p);
    tracing::error!("query task panicked: {msg}");
    edge.metrics.panics.fetch_add(1, Relaxed);
    edge.logs.event(
        picket_api::logs::event_kind::PANIC,
        crate::logs::fields(&[("task", "query".into()), ("message", msg.into())]),
    );
}

fn servfail_reply(msg: &[u8], proto: Proto, payload: u16) -> Outbound {
    let Ok(q) = picket_wire::check_query(msg) else {
        return Outbound::default();
    };
    let to = q.reply_to(transport_of(proto), payload);
    ReplyBuf::new(Vec::new()).rcode(&to, rcode::SERVFAIL, &[])
}

/// A disallowed named profile over DoH returns HTTP 403, and a DoT client that names none gets its
/// connection closed. Other profile refusals get a DNS reply. A
/// `stranger`, a source on no network of the assignment, gets no reason over UDP: its address may
/// be forged, and a reply longer than its query would amplify what reaches the victim.
fn profile_refusal(
    named: bool,
    stranger: bool,
    proto: Proto,
    to: &ReplyTo<'_>,
    rb: &ReplyBuf,
    trace: Trace<'_>,
) -> Outbound {
    if named && proto == Proto::Doh {
        return Outbound {
            named_refused: true,
            ..Default::default()
        };
    }
    if !named && proto == Proto::Dot {
        return Outbound {
            close: true,
            ..Default::default()
        };
    }
    let ede = if named {
        EdeOption::profile_not_permitted()
    } else {
        EdeOption::not_permitted()
    };
    let span = trace.begin("reply", None);
    let why = [ede];
    let silent = stranger && proto == Proto::Udp;
    let out = rb.rcode(to, rcode::REFUSED, if silent { &[] } else { &why });
    span.end(if out.reply.is_some() { "ready" } else { "error" });
    out
}

async fn origin_of(edge: &Edge, inb: &Inbound<'_>) -> crate::gateway::origin::Verdict {
    use crate::gateway::{origin::Verdict, sockdiag::Transport};
    let Some(ours) = inb.local else {
        return Verdict::Unproven;
    };
    let peer = inb.client;
    let ip = peer.ip().to_canonical();
    if !edge.origins.enabled()
        || !(ip.is_loopback() || edge.dns.interfaces.snapshot().is_own_on(ip, inb.ingress))
    {
        return Verdict::Unproven;
    }
    let transport = if inb.proto == Proto::Udp {
        Transport::Udp
    } else {
        Transport::Tcp
    };
    let origins = Arc::clone(&edge.origins);
    tokio::task::spawn_blocking(move || origins.judge(transport, peer, ours))
        .await
        .unwrap_or(Verdict::Unproven)
}

/// Handles one query, writing its reply into `buf`.
async fn handle(
    edge: &Edge,
    inb: Inbound<'_>,
    buf: Vec<u8>,
    mut delivery: Option<&mut Delivery>,
) -> Outbound {
    let start = Instant::now();
    let tstart = tokio::time::Instant::now();
    let m = &edge.metrics;
    let transport = transport_of(inb.proto);
    let rb = ReplyBuf::new(buf);
    let q = match picket_wire::check_query(inb.msg) {
        Ok(q) => q,
        Err(e) => {
            if !inb.internal {
                m.rejected.fetch_add(1, Relaxed);
            }
            let mut buf = rb.take();
            buf.clear();
            buf.resize(1024, 0);
            let reply =
                match picket_wire::write_query_error(&mut buf, inb.msg, &e, transport, inb.udp_payload) {
                    Ok(Some(n)) => {
                        buf.truncate(n);
                        Some(buf)
                    }
                    _ => None,
                };
            return Outbound {
                reply,
                ..Default::default()
            };
        }
    };
    let to = q.reply_to(transport, inb.udp_payload);
    // Owner decision S7 and the meta qtypes: NOTIMP, never forwarded.
    if q.qclass == class::ANY || is_meta_qtype(q.qtype) {
        if !inb.internal {
            m.rejected.fetch_add(1, Relaxed);
        }
        return rb.rcode(&to, rcode::NOTIMP, &[]);
    }
    // edge.md §16: only recursion-desired queries are answered.
    if !q.rd {
        if !inb.internal {
            m.rejected.fetch_add(1, Relaxed);
        }
        return rb.rcode(&to, rcode::REFUSED, &[]);
    }
    let active = edge.active();
    let Some(rt) = active.dns.clone() else {
        if !inb.internal {
            m.rejected.fetch_add(1, Relaxed);
        }
        return rb.rcode(&to, rcode::REFUSED, &[]);
    };
    let dns = &edge.dns;
    let src = inb.client.ip().to_canonical();
    let origin = origin_of(edge, &inb).await;
    let choose = || {
        super::assigned::resolve_arrived_in(
            edge,
            &active,
            &rt,
            active.config_version.as_deref(),
            src,
            inb.ingress,
            inb.named_profile,
            Some(origin),
        )
    };
    let mut resolved = choose();
    // The first query from a device's new address: the kernel may not know its MAC yet (#2175). A
    // stream's handshake has resolved it already.
    if inb.proto == Proto::Udp
        && let Some(link) = resolved.unresolved_on()
    {
        crate::neighbour_resolve::resolve(&edge.neighbours, link, src).await;
        resolved = choose();
    }
    let (device, dkey) = (&resolved.device, &resolved.key);
    // A query refused below takes no place among the devices: its source's address may be forged.
    let refused = !inb.internal && !matches!(resolved.choice, Choice::Profile(_));
    let slot = match inb.admitted {
        Admitted::Here if refused => None,
        Admitted::Here => match dns.limiter.admit(
            dkey.clone(),
            rt.limits.client_qps,
            rt.limits.client_inflight,
            Instant::now(),
        ) {
            Ok(s) => Some(s),
            // The test query only shows the limiter answered (edge.md §16).
            Err(_) if inb.internal => None,
            Err(_) => {
                m.rejected.fetch_add(1, Relaxed);
                return rb.rcode(&to, rcode::REFUSED, &[]);
            }
        },
        Admitted::Held => None,
    };
    let _slot = Delivery::hold(delivery.as_deref_mut(), inb.proto, slot);
    let (choice, selected) = (resolved.choice.clone(), resolved.selected);
    if inb.internal {
        // edge.md §16: past the listener, the limiter and the profile choice, the test query is
        // for a name the edge answers itself, whatever profile its own address gets.
        return internal_answer(&rt, &q, &to, &rb, &resolved.edge_ips(edge, inb.local));
    }
    let capture = rt.config.logging.query_waterfall;
    let recorder = capture.then(|| Recorder::new(start));
    let trace = Trace::root(recorder.as_ref());
    let admission = trace.begin("admission", None);
    admission.attr(|s| s.start_us = 0);
    admission.end(if matches!(choice, Choice::Profile(_)) {
        "admitted"
    } else {
        "refused"
    });
    let mut log = QLog::new(&inb, &q, &active, &resolved);

    let pid = match choice {
        Choice::Profile(p) => p,
        refused => {
            let named = refused == Choice::NamedRefused;
            let stranger = resolved.refusal == Some(picket_api::logs::Refusal::UnknownNetwork);
            let out = profile_refusal(named, stranger, inb.proto, &to, &rb, trace);
            // Past the budget a refusal is counted like a query over a device's limits, not logged.
            if !dns.limiter.log_refusal(rt.limits.client_qps, Instant::now()) {
                m.rejected.fetch_add(1, Relaxed);
                return out;
            }
            log.rec.decision = Decision::Refused;
            log.rcode = Some(rcode::REFUSED);
            finish(
                edge,
                log,
                start,
                recorder.as_ref(),
                delivery.filter(|_| out.reply.is_some() || out.named_refused),
            );
            return out;
        }
    };
    let Some(profile) = rt.profile(&pid).cloned() else {
        return rb.rcode(&to, rcode::REFUSED, &[EdeOption::not_permitted()]);
    };
    log.profile = Some(Arc::clone(&profile.id));
    log.rec.selected = selected;
    log.level = profile.cfg.query_log;
    log.checks = profile.checks.for_qtype(log.q.qtype);

    // The extension's recent-blocks probe (edge.md §12).
    if inb.extension
        && let Some(r) = dns
            .hooks
            .recent_blocks
            .load()
            .extension_probe(dkey, src, &q, inb.msg, &profile.id)
    {
        return Outbound {
            reply: Some(r),
            ..Default::default()
        };
    }

    let ctx = Ctx {
        edge,
        rt: &rt,
        active: &active,
        profile: &profile,
        q: &q,
        to,
        device,
        dkey,
        ingress: inb.ingress,
        tstart,
        buf: &rb,
        trace,
        cold: ColdBudget::new(&edge.dns.cold),
        client: resolved.device.mac.as_ref().map(MacText::new),
        gateway: resolved.gateway,
        resolved: &resolved,
        local: inb.local,
    };
    let out = ctx.run(&mut log).await;
    finish(
        edge,
        log,
        start,
        recorder.as_ref(),
        delivery.filter(|_| out.reply.is_some() || out.named_refused),
    );
    out
}

/// The watchdog's internal query: one of the edge's own names, or a `home.arpa` name, answered by
/// the edge itself.
fn internal_answer(
    rt: &DnsRuntime,
    q: &Query,
    to: &ReplyTo<'_>,
    rb: &ReplyBuf,
    edge_ips: &[IpAddr],
) -> Outbound {
    if rt.is_own_name(q.qname().as_name()) {
        let reply = rb
            .write(to, 512, |b| reply::write_local_answer(b, to, edge_ips, LOCAL_TTL))
            .map(|(v, _)| v);
        return Outbound {
            reply,
            ..Default::default()
        };
    }
    let reply = rb
        .write(to, 512, |b| {
            reply::write_negative(b, to, NegativeKind::Nxdomain, LOCAL_TTL, &[])
        })
        .map(|(v, _)| v);
    Outbound {
        reply,
        ..Default::default()
    }
}

fn finish(
    edge: &Edge,
    mut log: QLog<'_>,
    start: Instant,
    recorder: Option<&Recorder>,
    delivery: Option<&mut Delivery>,
) {
    let total = picket_api::duration::as_micros_u64(start.elapsed());
    log.rec.us.total = total;
    edge.metrics.count_decision(log.rec.decision);
    edge.metrics.latency_us.record_us(total);
    let keeps = log.keeps();
    if !keeps && let Some(want) = log.check() {
        log.emit_check(edge, want);
    }
    if keeps {
        log.rec.us.trace = recorder.map(|r| Box::new(r.take()));
        log.fill(true);
        let delivery = delivery.filter(|_| log.rec.us.trace.is_some());
        let query = edge.logs.emit_query_identified(log.rec, log.slot);
        if let (Some(d), Some(query)) = (delivery, query) {
            d.pending = Some(Box::new(PendingDelivery {
                log: edge.logs.clone(),
                query,
                origin: start,
                start_us: total,
            }));
        }
    } else if log.rec.trial_only {
        if log.active.attempt_id.is_some() {
            // Keep transition replay separate and avoid double-counting between `events` and
            // `transition_only`: emit the transition copy without `trial_only`, and clear
            // `attempt_id` on the trial-captured `q` record.
            edge.logs
                .emit_transition(log.transition_record(), log.slot.clone());
        }
        log.fill(true);
        log.rec.attempt_id = None;
        log.rec.publication_id = None;
        edge.logs.emit_query_identified(log.rec, log.slot);
    } else if log.active.attempt_id.is_some() {
        // Served during an activation attempt: the record goes, as a `transition` record, for
        // core's transition replay only (decision record 0043), with no waterfall (nothing shows
        // it).
        log.fill(false);
        edge.logs.emit_transition(log.rec, log.slot);
    }
}

/// What the cache or the upstreams gave.
enum Got {
    Answer {
        entry: Arc<Entry>,
        age: u32,
        /// `Some(cause)`: served stale (EDE 3, or 19 for an NXDOMAIN).
        stale: Option<&'static str>,
        cached: bool,
        ms: u32,
        group: Arc<str>,
    },
    Fail {
        cause: Cause,
        group: Arc<str>,
    },
}

/// What the sync lookups of a query came to.
#[derive(Default)]
struct Lookups {
    results: Vec<LookupRes>,
    /// The include bundles that couldn't tell whether the name is in the scope of a lookup with
    /// `fail_mode: closed`. That lookup wasn't made, so the name is unchecked. Only for the query types that
    /// the provider is asked about.
    unchecked: Vec<Arc<str>>,
}

/// A lookup's outcome with its provider and fail mode.
struct LookupRes {
    provider: Arc<str>,
    fail_mode: FailMode,
    outcome: picket_lookup::SyncOutcome,
}

struct Ctx<'a> {
    edge: &'a Edge,
    rt: &'a DnsRuntime,
    active: &'a ActiveState,
    profile: &'a Arc<ProfileRt>,
    q: &'a Query,
    to: ReplyTo<'a>,
    device: &'a Device,
    dkey: &'a DeviceKey,
    /// The interface (index) the query arrived on, where known ([`Inbound::ingress`]).
    ingress: Option<u32>,
    tstart: tokio::time::Instant,
    /// The listener's reply buffer.
    buf: &'a ReplyBuf,
    trace: Trace<'a>,
    /// What this query may still wait on cold reads, over all its ladder passes (#120).
    cold: ColdBudget<'a>,
    /// `$client`: the verified MAC (#729).
    client: Option<MacText>,
    /// The gateway's own query: its answers never enter client firewall sets.
    gateway: bool,
    resolved: &'a super::assigned::Resolved,
    /// The address the query arrived at ([`Inbound::local`]).
    local: Option<SocketAddr>,
}

impl<'a> Ctx<'a> {
    fn edge_ips(&self) -> Vec<IpAddr> {
        self.resolved.edge_ips(self.edge, self.local)
    }

    fn write_reply(
        &self,
        to: &ReplyTo<'_>,
        est: usize,
        write: impl FnMut(&mut [u8]) -> Result<reply::Reply, picket_wire::WriteError>,
    ) -> Option<(Vec<u8>, reply::Reply)> {
        let span = self.trace.begin("reply", None);
        let out = self.buf.write(to, est, write);
        span.end(if out.is_some() { "ready" } else { "error" });
        out
    }

    fn ttl(&self, t: u32) -> u32 {
        self.profile.cfg.ttl.clamp(t)
    }

    fn who_names(&self) -> (smallvec::SmallVec<[&str; 2]>, [&str; 1]) {
        (
            self.client.iter().map(MacText::as_str).collect(),
            [&self.profile.ctag],
        )
    }

    fn local(&self, log: &mut QLog<'_>, out: Option<(Vec<u8>, reply::Reply)>) -> Outbound {
        log.rec.decision = Decision::Allow;
        log.rec.reason = Some(LogReason {
            step: 0,
            kind: MatchKind::Local,
            ..Default::default()
        });
        self.finish_reply(log, out, true)
    }

    /// SERVFAIL with EDE 23 when resolution failed. No member gave an accepted answer, so the
    /// record names the group and the cause, without an answering upstream.
    fn resolution_failed(&self, log: &mut QLog<'_>, cause: Cause, group: &str) -> Outbound {
        let to = &self.to;
        log.rec.decision = Decision::Servfail;
        let c = cause.as_str();
        if log.records() {
            log.rec.upstream = Some(UpstreamInfo {
                group: group.to_owned(),
                cause: Some(c.to_owned()),
                ..Default::default()
            });
        }
        let out = self.write_reply(to, 640, |b| {
            reply::write_rcode(b, to, rcode::SERVFAIL, &[EdeOption::no_upstream(c)])
        });
        self.finish_reply(log, out, false)
    }

    /// The outbound reply, with its rcode, TC and (for a reply the edge `made`) bytes logged.
    /// DoH reads the reply's freshness from the bytes themselves
    /// ([`picket_wire::reply::freshness`]), so no path has to report its TTLs.
    fn finish_reply(&self, log: &mut QLog<'_>, out: Option<(Vec<u8>, reply::Reply)>, made: bool) -> Outbound {
        match out {
            Some((v, r)) => {
                log.rcode = Some(reply_rcode(&v));
                log.rec.tc = r.tc;
                if made && !r.tc && log.records() {
                    log.response(&v);
                }
                Outbound {
                    reply: Some(v),
                    ..Default::default()
                }
            }
            None => Outbound::default(),
        }
    }

    async fn run(&self, log: &mut QLog<'_>) -> Outbound {
        let q = self.q;
        let qn = q.qname().as_name();
        let to = &self.to;
        let profile = self.profile;

        let write = |ips: Option<&[IpAddr]>| {
            let ttl = self.ttl(LOCAL_TTL);
            self.write_reply(to, 512 + ips.map_or(0, |a| 32 * a.len()), |b| match ips {
                Some(ips) => reply::write_local_answer(b, to, ips, ttl),
                None => reply::write_negative(b, to, NegativeKind::Nxdomain, ttl, &[]),
            })
        };
        let local = |log: &mut QLog<'_>, ips: Option<&[IpAddr]>| self.local(log, write(ips));
        match self.rt.route(profile, qn, q.qclass) {
            NameRoute::Edge => return local(log, Some(&self.edge_ips())),
            NameRoute::Core(ips) => {
                let out = write(Some(ips));
                // Core may be off the LAN (another site): the client needs the firewall open to it.
                if self.wants_firewall() {
                    let asked = |ip: &&IpAddr| match q.qtype {
                        rtype::A => ip.is_ipv4(),
                        rtype::AAAA => ip.is_ipv6(),
                        _ => false,
                    };
                    let ttl = self.ttl(LOCAL_TTL);
                    let addrs = served_addrs(out.as_ref(), ips.iter().filter(asked).map(|ip| (*ip, ttl)));
                    if let Some(why) = self.firewall(log, &addrs, None).await {
                        return self.fw_servfail(log, why);
                    }
                }
                return self.local(log, out);
            }
            NameRoute::Local(ips) => return local(log, ips),
            NameRoute::Zone(zone, fallback) => {
                log.pass = Some(PassReason::Forward(Arc::clone(&zone.id)));
                let got = self.fetch_zone(qn, zone, fallback).await;
                return self.answer_out(log, got, None, None).await;
            }
            NameRoute::Default => {}
        }

        // Ladder steps 1–3.
        let (names, tags) = self.who_names();
        let who = Who {
            ip: self.device.ip,
            names: &names,
            tags: &tags,
        };
        let allows = self.edge.dns.temp_allows(self.edge);
        let filter = self.trace.begin("query_filter", None);
        let fstart = Instant::now();
        let lad = filter::ladder(
            &self.active.bundles,
            profile,
            &who,
            self.dkey,
            &*allows,
            Target::Name(q.qname()),
            q.qtype,
            &self.cold,
        )
        .await;
        log.rec.us.filter = picket_api::duration::as_micros_u64(fstart.elapsed());
        filter.end(match &lad.verdict {
            Verdict::Block(_) => "block",
            Verdict::Rewrite(..) => "rewrite",
            Verdict::HostMapping(..) => "host_mapping",
            Verdict::TempAllow(_) | Verdict::Allow(_) => "allow",
            Verdict::Pass(_) => "pass",
            Verdict::Unchecked => "unchecked",
        });
        self.note_cold(log, &lad);
        let (allowed, temp_allowed, mut temp_allow_cap) = match lad.verdict {
            Verdict::Block(h) => return self.bundle_block(log, &h, 3, Stage::Query, None, None),
            Verdict::Rewrite(h, ans) => return self.rewrite(log, &who, &h, ans).await,
            Verdict::HostMapping(h, ips) => return self.host_mapping(log, &who, &h, &ips).await,
            // edge.md §11: the reason is built only if the record is kept (QLog::fill).
            Verdict::TempAllow(h) => {
                let cap = h.remaining_s;
                log.pass = Some(PassReason::TempAllow(h));
                (true, true, cap)
            }
            Verdict::Allow(h) => {
                log.pass = Some(PassReason::Allow(h));
                (true, false, None)
            }
            Verdict::Pass(exception) => {
                log.pass = exception.map(PassReason::Exception);
                (false, false, None)
            }
            Verdict::Unchecked => return self.unchecked(log),
        };

        // ANY: no upstream query; a live Block in a lookup tier can still block.
        if q.qtype == rtype::ANY {
            return self.run_any_query(log, &who, allowed).await;
        }

        // Cache / upstream ∥ sync lookups.
        let lookups_on = !allowed && !profile.sync.is_empty();
        let (got, looks) = tokio::join!(self.get_answer(&profile.group, false), async {
            if lookups_on {
                self.run_lookups(&who, true).await
            } else {
                Lookups::default()
            }
        });
        // [4] wins over [5] (rules.md §5: the lower step decides).
        if let Some(o) = self.lookup_refusal(log, &looks) {
            return o;
        }
        self.log_lookups(log, &looks.results);
        // [5] response checks.
        if !temp_allowed
            && profile.cfg.response_checks.apply(allowed)
            && let Got::Answer { entry, age, .. } = &got
            && let Some(out) = self
                .response_checks(log, &who, entry, *age, allowed, &mut temp_allow_cap)
                .await
        {
            return out;
        }
        let check_trials = (!allowed && !profile.trials.is_empty()).then_some(&who);
        self.answer_out(log, got, temp_allow_cap, check_trials).await
    }

    async fn run_any_query(&self, log: &mut QLog<'_>, who: &Who<'_>, allowed: bool) -> Outbound {
        if !allowed {
            let looks = self.run_lookups(who, false).await;
            if let Some(o) = self.lookup_refusal(log, &looks) {
                return o;
            }
            self.log_lookups(log, &looks.results);
        }
        let ttl = self.ttl(ANY_TTL);
        let out = self.write_reply(&self.to, 512, |b| reply::write_any_minimal(b, &self.to, ttl));
        if !allowed {
            self.eval_trials_if_needed(log, who, filter::TrialTargets::default());
        }
        self.finish_reply(log, out, true)
    }

    fn note_cold(&self, log: &mut QLog<'_>, lad: &LadderOut) {
        log_unchecked(log, lad.unread.bundles.iter().map(|(b, _)| b));
        self.note_unread(&lad.unread);
    }

    fn note_unread(&self, unread: &filter::Unread) {
        for (b, miss) in &unread.bundles {
            self.edge.metrics.cold.get(b).unchecked.fetch_add(1, Relaxed);
            // The bundle's `cold_unchecked` condition, with the reason (#120).
            self.edge.dns.cold.health.note(b, *miss);
        }
        for b in &unread.slow {
            self.edge.metrics.cold.get(b).slow.fetch_add(1, Relaxed);
        }
        // Page files that failed their checksum, are missing or cut short are deleted and fetched
        // again, logged as `page_file_refetched` (bundles.md §4 "Reading").
        for f in &unread.refetch {
            self.edge.bundles.request_refetch(f);
        }
    }

    /// The cache key for this question in `group`, as the query's snapshot holds it (#153 §3.6).
    fn key<'k>(&'k self, group: &'k str, name: NameRef<'k>, via_zone: bool) -> KeyRef<'k> {
        let (enc, generation) = self
            .active
            .services
            .group(group)
            .map_or((false, 0), |g| (g.encrypted, g.generation));
        KeyRef::new(
            name,
            self.q.qtype,
            self.q.qclass,
            upstream_do(enc, via_zone, self.q.do_bit()),
            self.q.cd,
            group,
            generation,
        )
    }

    /// `fallback`: a name goes to the profile's group only while no upstream of the zone's group
    /// can be reached, which its breakers tell: three failures in a row without an answer. One query
    /// that fails may be about that name alone, and sending it on would tell the profile's upstream a
    /// private name. So may three, so the zone's group is still asked, for as long as a server nearby
    /// takes. What it answers later still closes its breaker.
    async fn fetch_zone(&self, name: NameRef<'_>, zone: &super::zones::ZoneMatch, fallback: bool) -> Got {
        let down = || {
            let group = self.active.services.group(&zone.group);
            group.is_none_or(|g| self.edge.dns.resolver.pool.all_down(g))
        };
        let wait = (fallback && down()).then_some(HEDGE_MAX);
        let mut got = self.fetch_name(&zone.group, name, true, wait).await;
        // The server answered another query meanwhile.
        if wait.is_some() && matches!(got, Got::Fail { .. }) && !down() {
            got = self.fetch_name(&zone.group, name, true, None).await;
        }
        if fallback && matches!(got, Got::Fail { .. }) && down() {
            return self.fetch_name(&self.profile.group, name, false, None).await;
        }
        got
    }

    /// A record's `upstream` for an answer from `entry`: the group, the upstream that answered and
    /// its identity as the query's snapshot holds it (IP, TLS name, operator). The cache key carries
    /// the group's generation, so a cached entry's upstream still has these settings (core.md §8:
    /// the cross-check stays independent of who answered).
    fn answered_by(
        &self,
        group: &Arc<str>,
        entry: &Entry,
        ms: u32,
        cached: bool,
        stale: Option<&str>,
    ) -> UpstreamInfo {
        let cfg = self
            .active
            .services
            .group(group)
            .and_then(|g| g.upstreams.iter().find(|u| *u.id == *entry.upstream))
            .map(|u| &u.cfg);
        UpstreamInfo {
            group: group.to_string(),
            upstream: Some(entry.upstream.to_string()),
            ms,
            cached,
            stale: stale.is_some(),
            cause: stale.map(str::to_owned),
            ip: cfg.map(|c| c.ip),
            tls_host: cfg.and_then(|c| c.tls_host.clone()),
            operator: cfg.and_then(|c| c.operator.clone()),
        }
    }

    async fn get_answer(&self, group: &Arc<str>, via_zone: bool) -> Got {
        self.fetch_name(group, self.q.qname().as_name(), via_zone, None)
            .await
    }

    /// Cache, then upstream, with stale serving and the rules for a client that set DO. `wait`: at most this
    /// long for the upstream, whose answer is still cached when it comes later.
    async fn fetch_name(
        &self,
        group: &Arc<str>,
        name: NameRef<'_>,
        via_zone: bool,
        wait: Option<Duration>,
    ) -> Got {
        let dns = &self.edge.dns;
        let m = &self.edge.metrics;
        let client_do = self.q.do_bit();
        let key = self.key(group, name, via_zone);
        // The group as the query's snapshot holds it, whatever a configuration did since.
        let snap = self.active.services.group(group).cloned();
        let optimistic = snap.as_ref().is_some_and(|g| g.optimistic);
        let settings = &self.rt.cache;
        let mut stale_candidate = None;
        let span = self.trace.begin("answer_cache", Some(group));
        let cached = dns.resolver.cache.get(&key, Instant::now(), settings.stale_max_s);
        span.end(match &cached {
            Lookup::Fresh { .. } => "fresh",
            Lookup::Expired { .. } => "expired",
            Lookup::Miss => "miss",
        });
        match cached {
            Lookup::Fresh { entry, age } => {
                let elapsed = Instant::now().saturating_duration_since(entry.value.received_mono());
                if entry.note_hit(elapsed, settings.prefetch_min_hits)
                    && let Some(g) = &snap
                    && let Some(slot) = entry.try_refresh()
                {
                    dns.resolver.refresh(key.to_owned(), Arc::clone(g), slot);
                }
                m.cache_hits.fetch_add(1, Relaxed);
                return Got::Answer {
                    entry,
                    age,
                    stale: None,
                    cached: true,
                    ms: 0,
                    group: Arc::clone(group),
                };
            }
            Lookup::Expired { entry, age } => {
                if optimistic && !entry.value.is_negative() && !client_do {
                    // One refresh in flight at a time; a failed one doesn't stop the next.
                    if let Some(g) = &snap
                        && let Some(slot) = entry.try_refresh()
                    {
                        dns.resolver.refresh(key.to_owned(), Arc::clone(g), slot);
                    }
                    m.cache_hits.fetch_add(1, Relaxed);
                    m.stale_served.fetch_add(1, Relaxed);
                    return Got::Answer {
                        entry,
                        age,
                        stale: Some("optimistic"),
                        cached: true,
                        ms: 0,
                        group: Arc::clone(group),
                    };
                }
                stale_candidate = Some(entry);
            }
            Lookup::Miss => {}
        }
        m.cache_misses.fetch_add(1, Relaxed);
        let mut asker = Asker {
            inflight: dns.limiter.inflight(self.dkey),
            ..Asker::default()
        };
        let waits = dns.limiter.wait(asker.turn());
        // A group the snapshot doesn't hold has no upstream to ask.
        let fetched = match &snap {
            Some(_) if waits.is_none() => {
                self.trace.begin("resolution", Some(group)).end("busy");
                Err(Failure { cause: Cause::Busy })
            }
            Some(g) => {
                // In an outage a wait would only delay the other answer, and a device's waiting queries
                // mustn't take all its places, or all streams of its DoH connection, from those that the
                // edge answers itself.
                asker.fail_fast = (stale_candidate.is_some() && !client_do)
                    || asker.turn() > self.rt.limits.client_inflight / 4;
                let fetch = dns.resolver.fetch_traced(&key, g, asker.clone(), self.trace);
                let within = tokio::time::timeout(wait.unwrap_or(Duration::MAX), fetch);
                within.await.unwrap_or(Err(Failure {
                    cause: Cause::Timeout,
                }))
            }
            None => {
                self.trace.begin("resolution", Some(group)).end("down");
                Err(Failure { cause: Cause::Down })
            }
        };
        match fetched {
            Ok(f) => {
                if client_do && f.entry.value.facts().stale {
                    // A DO client never gets an upstream's stale answer: another upstream, else
                    // SERVFAIL (edge.md §7 step 3), each waiter on its own.
                    let Some(g) = &snap else {
                        return Got::Fail {
                            cause: Cause::Stale,
                            group: Arc::clone(group),
                        };
                    };
                    return match dns
                        .resolver
                        .fetch_fresh_traced(&key, g, Arc::clone(&f.entry.upstream), asker, self.trace)
                        .await
                    {
                        Ok(f2) => Got::Answer {
                            entry: Arc::clone(&f2.entry),
                            age: 0,
                            stale: None,
                            cached: false,
                            ms: f2.rtt_ms,
                            group: Arc::clone(group),
                        },
                        Err(e) => Got::Fail {
                            cause: if e.cause == Cause::Down {
                                Cause::Stale
                            } else {
                                e.cause
                            },
                            group: Arc::clone(group),
                        },
                    };
                }
                // An upstream's stale answer (EDE 3) reaches a client without DO as a stale
                // answer (edge.md §4 EDE table, §7 step 3): EDE 3 `cause=stale` and `stale_ttl`,
                // as core rebuilds a reply logged with `upstream.stale` (core.md §6).
                let stale = f.entry.value.facts().stale.then(|| {
                    m.stale_served.fetch_add(1, Relaxed);
                    Cause::Stale.as_str()
                });
                Got::Answer {
                    entry: Arc::clone(&f.entry),
                    age: 0,
                    stale,
                    cached: false,
                    ms: f.rtt_ms,
                    group: Arc::clone(group),
                }
            }
            Err(fail) => {
                // RFC 8767: stale data when every upstream fails, negative answers included (an
                // NXDOMAIN with EDE 19), never to a DO client. Judged now: the entry may have
                // passed `stale_max_s` while the upstreams were asked.
                let stale = stale_candidate.filter(|_| !client_do).and_then(|entry| {
                    let age = entry.servable_age(Instant::now(), settings.stale_max_s)?;
                    Some((entry, age))
                });
                match stale {
                    Some((entry, age)) => {
                        m.stale_served.fetch_add(1, Relaxed);
                        Got::Answer {
                            entry,
                            age,
                            stale: Some(fail.cause.as_str()),
                            cached: true,
                            ms: 0,
                            group: Arc::clone(group),
                        }
                    }
                    None => Got::Fail {
                        cause: fail.cause,
                        group: Arc::clone(group),
                    },
                }
            }
        }
    }

    /// Evaluates active trial bundles on `self.profile` when present. Never alters the reply,
    /// firewall, or ordinary block metrics; only attaches `trials` (and sets `trial_only` when the
    /// profile's `query_log` would not otherwise keep the record).
    fn eval_trials_if_needed(&self, log: &mut QLog<'_>, who: &Who<'_>, targets: filter::TrialTargets<'_>) {
        if self.profile.trials.is_empty() {
            return;
        }
        let hits = filter::eval_trials(&self.active.bundles, self.profile, who, self.q, targets);
        if !hits.is_empty() {
            log.rec.trials = hits;
            if !log.keeps() {
                log.rec.trial_only = true;
            }
        }
    }

    /// The reply for what the cache or upstreams gave (allowed path, forward zones included):
    /// its addresses go through the firewall ensure point first.
    ///
    /// When the answer depended on a temporary allow (`temp_allow_cap`), both the served DNS TTL
    /// and the firewall ipset timeout are capped to that allow's remaining lifetime.
    async fn answer_out(
        &self,
        log: &mut QLog<'_>,
        got: Got,
        temp_allow_cap: Option<u32>,
        check_trials: Option<&Who<'_>>,
    ) -> Outbound {
        let to = &self.to;
        match got {
            Got::Fail { cause, group } => self.resolution_failed(log, cause, &group),
            Got::Answer {
                entry,
                age,
                stale,
                cached,
                ms,
                group,
            } => {
                log.rec.ttl_cap = temp_allow_cap;
                let params = ServeParams {
                    age_s: age,
                    clamp: self.profile.cfg.ttl.capped(temp_allow_cap),
                    stale: stale.map(|cause| StaleServe {
                        ttl: self.rt.cache.stale_ttl_s.min(temp_allow_cap.unwrap_or(u32::MAX)),
                        cause,
                    }),
                };
                let facts = entry.value.facts();
                let est = 12 + to.question.len() + entry.value.blob(to.do_bit()).len() + 11 + 160 + 468;
                let out = self.write_reply(to, est, |b| picket_wire::serve_hit(b, to, &entry.value, &params));
                log.rec.decision = Decision::Allow;
                // Whether the log keeps the record depends on these.
                log.rcode = out.as_ref().map(|(v, _)| reply_rcode(v));
                log.upstream_blocked = facts.blocked;
                let ips = facts.addrs.iter().map(|a| a.ip);
                log.checks.answers = log.checks.answers
                    && !picket_wire::log::leads_nowhere(self.q.qtype, ips, !facts.targets.is_empty());
                let refused = if self.wants_firewall() {
                    let addrs = served_addrs(
                        out.as_ref(),
                        facts.addrs.iter().map(|a| (a.ip, params.served_ttl(a.ttl))),
                    );
                    self.firewall(log, &addrs, temp_allow_cap).await
                } else {
                    None
                };
                if refused.is_none()
                    && let Some(who) = check_trials
                {
                    let targets = filter::TrialTargets {
                        facts: Some(facts),
                        ..Default::default()
                    };
                    self.eval_trials_if_needed(log, who, targets);
                }
                // After the firewall: an answer it refused is kept at `query_log: blocked_and_problems` too, and
                // its record shows what the answer was.
                if log.records() {
                    log.answer(&entry, age);
                    log.preview(facts, None, None);
                    log.rec.upstream = Some(self.answered_by(&group, &entry, ms, cached, stale));
                }
                if let Some(why) = refused {
                    return self.fw_servfail(log, why);
                }
                self.finish_reply(log, out, false)
            }
        }
    }

    /// Effective per-network destination firewall policy combined with global `firewall.grace_s`.
    fn firewall_policy(&self, fw: &dyn super::FirewallEnsure) -> picket_api::edge_config::NetworkFirewall {
        let mac = match self.dkey {
            crate::dns::profiles::DeviceKey::Mac(m) => Some(*m),
            _ => None,
        };
        fw.network_firewall(
            self.resolved.network(),
            self.device.ip,
            mac,
            self.ingress,
            &self.rt.config,
        )
    }

    /// True when answers' addresses go to the client firewall: not the gateway's own query,
    /// the network's policy adds entries, and a firewall client is installed. Callers check it
    /// before working out the addresses.
    fn wants_firewall(&self) -> bool {
        if self.gateway {
            return false;
        }
        let fw = self.edge.dns.hooks.firewall.load();
        fw.enabled() && self.firewall_policy(fw.as_ref().as_ref()).add_entries
    }

    /// The firewall ensure point: each address with the `client_ttl` its own record carries in
    /// the reply ([`served_addrs`]). `Some` when the answer must not leave: the set is full and
    /// the network policy says `on_full: servfail`, the client's address moved to another device,
    /// or the network policy says `confirm_before_answer` and an entry the client needs wasn't
    /// confirmed. Cached, upstream, rewritten and mapped answers all come through here. The
    /// record's `fw` says what happened; a refused answer's record is kept at
    /// `query_log: blocked_and_problems` too.
    async fn firewall(
        &self,
        log: &mut QLog<'_>,
        addrs: &[FwAddr],
        ttl_cap: Option<u32>,
    ) -> Option<FwRefusal> {
        if self.gateway || addrs.is_empty() {
            return None;
        }
        let fw = self.edge.dns.hooks.firewall.load();
        if !fw.enabled() {
            return None;
        }
        let policy = self.firewall_policy(fw.as_ref().as_ref());
        if !policy.add_entries {
            return None;
        }
        let req = FwRequest {
            client: self.device.ip,
            ingress: self.ingress,
            device: self.dkey,
            profile: &self.profile.id,
            firewall: &policy,
            addrs,
            ttl_cap,
        };
        let span = self.trace.begin("firewall", None);
        let out = fw.ensure(&req).await;
        span.end(out.refusal.map_or("allowed", FwRefusal::as_str));
        if out.late {
            self.edge.metrics.fw_ack_late.fetch_add(1, Relaxed);
        }
        if out.added > 0 || out.refusal.is_some() {
            log.rec.fw = Some(picket_api::logs::FwInfo {
                added: out.added,
                servfail: out.refusal,
                helper: out.helper,
            });
        }
        out.refusal
    }

    /// The SERVFAIL that replaces an answer the firewall refused, counted in `fw_servfail` by
    /// cause. Its EDE names the cause as the record's `fw.servfail` does (`cause=fw_ack_timeout`,
    /// …): EDE 14 *Not Ready* when the helper wasn't heard from in time, EDE 0 *Other* otherwise.
    fn fw_servfail(&self, log: &mut QLog<'_>, why: FwRefusal) -> Outbound {
        let to = &self.to;
        self.edge.metrics.count_fw_servfail(why);
        let ede = EdeOption::firewall_servfail(why.ede_cause(), why.not_ready());
        let out = self.write_reply(to, 512, |b| reply::write_rcode(b, to, rcode::SERVFAIL, &[ede]));
        log.rec.decision = Decision::Servfail;
        self.finish_reply(log, out, false)
    }

    /// The SERVFAIL for a name, or for an answer's alias or address, that a block bundle couldn't be
    /// asked about, or for a name that a `fail_mode: closed` lookup may have to judge: it may be
    /// blocked, and neither a block nor the answer may be kept for it. The client asks again. EDE 14
    /// *Not Ready*; the record names the bundles in `cold_unchecked`.
    fn unchecked(&self, log: &mut QLog<'_>) -> Outbound {
        let ede = EdeOption::unchecked();
        let out = self.write_reply(&self.to, 512, |b| {
            reply::write_rcode(b, &self.to, rcode::SERVFAIL, &[ede])
        });
        log.rec.decision = Decision::Servfail;
        // Not an exception the name passed before.
        log.pass = None;
        self.finish_reply(log, out, false)
    }

    /// A block by a bundle rule (edge.md §4 "Blocked answers").
    fn bundle_block(
        &self,
        log: &mut QLog<'_>,
        h: &BundleHit,
        step: u8,
        stage: Stage,
        value: Option<String>,
        checked: Option<(&Entry, u32, Option<IpAddr>, Option<&WireName>)>,
    ) -> Outbound {
        let qwire = self.q.qname().wire();
        let bid = filter::bundle_block_id(h, qwire, value.as_deref().unwrap_or("").as_bytes());
        let ede = EdeOption::blocked_by_bundle(&h.bundle, h.short_head(), bid.as_str());
        self.edge.dns.hooks.recent_blocks.load().record_block(
            self.dkey,
            &BlockNote {
                block_id: bid.as_str(),
                name: self.q.qname().as_name(),
                stage,
                target: value.as_deref(),
                source: super::BlockSource::Bundle {
                    bundle: &h.bundle,
                    head: &h.reason.head,
                },
                response: &self.profile.cfg.block_response,
                profile: &self.profile.id,
            },
        );
        if h.reason.cold {
            self.edge.metrics.cold.get(&h.bundle).blocks.fetch_add(1, Relaxed);
        }
        log.rec.decision = Decision::Block;
        log.rec.reason = Some(filter::log_reason(h, step, stage, Some(&bid), value));
        if let Some((e, age, ip, t)) = checked {
            log.answer(e, age);
            log.preview(e.value.facts(), ip, t);
        }
        self.block_reply(log, ede)
    }

    fn block_reply(&self, log: &mut QLog<'_>, ede: EdeOption<'_>) -> Outbound {
        let to = &self.to;
        let br = &self.profile.cfg.block_response;
        let out = self.write_reply(to, 768, |b| reply::write_block(b, to, br, ede));
        log.rec.decision = Decision::Block;
        // A record that names the upstream's answer holds that answer's addresses, or none: core
        // looks for them in it.
        if log.rec.answer_id.is_none()
            && reply::block_has_records(br, self.q.qtype)
            && log.rec.answers.is_empty()
        {
            let ip = match (br.kind, self.q.qtype) {
                (BlockResponseType::CustomIp, rtype::A) => br.ipv4.map(IpAddr::V4),
                (BlockResponseType::CustomIp, _) => br.ipv6.map(IpAddr::V6),
                (_, rtype::A) => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                _ => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            };
            log.rec.answers = ip.map(picket_wire::log::ip_text).into_iter().collect();
        }
        self.finish_reply(log, out, false)
    }

    /// A `$dnsrewrite` answer (edge.md §4 "Rewrites"; rules.md §4): its own values, never
    /// `block_response`; no EDE; not response-checked. Its records carry `block_response.ttl`
    /// clamped to the profile's `ttl`: the `client_ttl` the firewall gets too (edge-firewall.md
    /// §3, "rewritten in place in the answer").
    async fn rewrite(
        &self,
        log: &mut QLog<'_>,
        who: &Who<'_>,
        h: &BundleHit,
        ans: RewriteAnswer,
    ) -> Outbound {
        let to = &self.to;
        let ttl = self.ttl(self.profile.cfg.block_response.ttl);
        log.rec.decision = Decision::Rewrite;
        log.rec.reason = Some(filter::log_reason(h, 3, Stage::Query, None, None));
        match ans {
            RewriteAnswer::Rcode(rc) => {
                let out = self.write_reply(to, 512, |b| reply::write_rcode(b, to, rc, &[]));
                self.finish_reply(log, out, false)
            }
            RewriteAnswer::Records(values) => {
                let owned = build_records(&values, self.q.qtype);
                let specs: Vec<RecordSpec<'_>> = owned.iter().filter_map(|r| r.spec(ttl)).collect();
                let est = 512 + owned.iter().map(OwnedRecord::size).sum::<usize>();
                let out = self.write_reply(to, est, |b| {
                    reply::write_records(b, to, rcode::NOERROR, &specs, &[], &[])
                });
                let (ips, targets) = response_values(&owned);
                let made = !specs.is_empty();
                let refused = if self.wants_firewall() {
                    let addrs = served_addrs(out.as_ref(), ips.iter().map(|ip| (*ip, ttl)));
                    self.firewall(log, &addrs, None).await
                } else {
                    None
                };
                if refused.is_none() && made {
                    let targets = filter::TrialTargets {
                        extra_ips: &ips,
                        extra_targets: &targets,
                        ..Default::default()
                    };
                    self.eval_trials_if_needed(log, who, targets);
                }
                log.rec.answers = ips
                    .iter()
                    .take(picket_api::logs::MAX_PREVIEW)
                    .map(|ip| picket_wire::log::ip_text(*ip))
                    .collect();
                // The targets too: a reply cut off (TC) isn't logged, and without them core would
                // take one that holds no address for a reply without records.
                log.rec.targets = targets
                    .iter()
                    .take(picket_api::logs::MAX_PREVIEW)
                    .map(WireName::log_text)
                    .collect();
                // All core has of such a reply is this preview: say so when it is cut.
                log.rec.truncated = out.as_ref().is_some_and(|(_, r)| r.tc)
                    && ips.len().max(targets.len()) > picket_api::logs::MAX_PREVIEW;
                if let Some(why) = refused {
                    return self.fw_servfail(log, why);
                }
                self.finish_reply(log, out, made)
            }
            RewriteAnswer::Cname(target) => self.rewrite_cname(log, who, &target, ttl).await,
        }
    }

    async fn rewrite_cname(&self, log: &mut QLog<'_>, who: &Who<'_>, target: &str, ttl: u32) -> Outbound {
        let to = &self.to;
        let Ok(tname) = WireName::from_text(target) else {
            let out = self.write_reply(to, 512, |b| reply::write_rcode(b, to, rcode::SERVFAIL, &[]));
            log.rec.decision = Decision::Servfail;
            return self.finish_reply(log, out, false);
        };
        let target = tname.as_name();
        // A CNAME question asks for the alias itself and never follows it (RFC 1034 §4.3.2). Neither
        // does ANY: the alias is the one RRset RFC 8482 §4.1 lets it answer with, and ANY never goes
        // upstream.
        if matches!(self.q.qtype, rtype::CNAME | rtype::ANY) {
            let alias = RecordSpec {
                owner: None,
                ttl,
                data: RecordData::Cname(target),
            };
            let out = self.write_reply(to, 1024, |b| {
                reply::write_records(b, to, rcode::NOERROR, &[alias], &[], &[])
            });
            let targets = filter::TrialTargets {
                extra_cname: Some(&tname),
                ..Default::default()
            };
            self.eval_trials_if_needed(log, who, targets);
            log.rec.cname = vec![tname.log_text()];
            return self.finish_reply(log, out, true);
        }
        let got = match self.rt.route(self.profile, target, self.q.qclass) {
            NameRoute::Edge => {
                return self
                    .local_cname(log, who, &tname, Some(&self.edge_ips()), ttl)
                    .await;
            }
            NameRoute::Core(ips) => return self.local_cname(log, who, &tname, Some(ips), ttl).await,
            NameRoute::Local(ips) => return self.local_cname(log, who, &tname, ips, ttl).await,
            NameRoute::Zone(zone, fallback) => self.fetch_zone(target, zone, fallback).await,
            NameRoute::Default => self.fetch_name(&self.profile.group, target, false, None).await,
        };
        match got {
            Got::Fail { cause, group } => self.resolution_failed(log, cause, &group),
            Got::Answer {
                entry,
                age,
                stale,
                cached,
                ms,
                group,
            } => {
                let stale_ttl = self.rt.cache.stale_ttl_s;
                let clamp = self.profile.cfg.ttl;
                let params = ServeParams {
                    age_s: age,
                    clamp,
                    stale: stale.map(|cause| StaleServe {
                        ttl: stale_ttl,
                        cause,
                    }),
                };
                // A stale target answer: its records at `stale_ttl` and EDE 3 with the
                // cause, as a hit on it would be served.
                let est = 12 + to.question.len() + entry.value.wire().len() + 300 + 468;
                let out = self.write_reply(to, est, |b| {
                    picket_wire::cache::write_cname_rewrite(
                        b,
                        to,
                        ttl,
                        tname.as_name(),
                        &entry.value,
                        &params,
                    )
                });
                // The target's addresses go to the firewall like any rewrite's, each with the TTL
                // the client got for it: its record's remaining TTL clamped, or `stale_ttl`.
                let refused = if self.wants_firewall() {
                    let addrs = served_addrs(
                        out.as_ref(),
                        entry
                            .value
                            .facts()
                            .addrs
                            .iter()
                            .map(|a| (a.ip, params.served_ttl(a.ttl))),
                    );
                    self.firewall(log, &addrs, None).await
                } else {
                    None
                };
                if refused.is_none() {
                    let targets = filter::TrialTargets {
                        facts: Some(entry.value.facts()),
                        extra_cname: Some(&tname),
                        ..Default::default()
                    };
                    self.eval_trials_if_needed(log, who, targets);
                }
                log.answer(&entry, age);
                log.preview(entry.value.facts(), None, None);
                let mut chain = vec![tname.log_text()];
                chain.append(&mut log.rec.cname);
                log.rec.cname = chain;
                log.rec.upstream = Some(self.answered_by(&group, &entry, ms, cached, stale));
                if let Some(why) = refused {
                    return self.fw_servfail(log, why);
                }
                self.finish_reply(log, out, true)
            }
        }
    }

    async fn local_cname(
        &self,
        log: &mut QLog<'_>,
        who: &Who<'_>,
        tname: &WireName,
        ips: Option<&[IpAddr]>,
        ttl: u32,
    ) -> Outbound {
        let target = tname.as_name();
        let mut answers = vec![RecordSpec {
            owner: None,
            ttl,
            data: RecordData::Cname(target),
        }];
        let local_ttl = self.ttl(LOCAL_TTL);
        let mut addresses = Vec::new();
        for &ip in ips.unwrap_or_default() {
            let data = match (self.q.qtype, ip) {
                (rtype::A, IpAddr::V4(ip)) => RecordData::A(ip),
                (rtype::AAAA, IpAddr::V6(ip)) => RecordData::Aaaa(ip),
                _ => continue,
            };
            addresses.push(ip);
            answers.push(RecordSpec {
                owner: Some(target),
                ttl: local_ttl,
                data,
            });
        }
        let rc = if ips.is_some() {
            rcode::NOERROR
        } else {
            rcode::NXDOMAIN
        };
        let soa = RecordSpec {
            owner: Some(target),
            ..reply::synthesised_soa(local_ttl)
        };
        let authority = if addresses.is_empty() {
            std::slice::from_ref(&soa)
        } else {
            &[]
        };
        let out = self.write_reply(&self.to, 1024 + answers.len() * (32 + target.wire_len()), |b| {
            reply::write_records(b, &self.to, rc, &answers, authority, &[])
        });
        let refused = if self.wants_firewall() {
            let addrs = served_addrs(out.as_ref(), addresses.iter().copied().map(|ip| (ip, local_ttl)));
            self.firewall(log, &addrs, None).await
        } else {
            None
        };
        if refused.is_none() && rc == rcode::NOERROR {
            let targets = filter::TrialTargets {
                extra_cname: Some(tname),
                extra_ips: &addresses,
                ..Default::default()
            };
            self.eval_trials_if_needed(log, who, targets);
        }
        log.rec.cname = vec![target.log_text()];
        log.rec.answers = addresses
            .iter()
            .take(picket_api::logs::MAX_PREVIEW)
            .copied()
            .map(picket_wire::log::ip_text)
            .collect();
        if let Some(why) = refused {
            return self.fw_servfail(log, why);
        }
        self.finish_reply(log, out, true)
    }

    /// A host-IP mapping (edge.md §4 "Host-IP mappings"): answered with its addresses of the
    /// question's family, a rewrite, where [`host_mapping_rewrites`] says so (the null IP block
    /// response, A with an IPv4 mapping or AAAA with an IPv6 one), the one decision core's
    /// attribution makes too; any other answer is the bundle's block, as any blocking rule's.
    async fn host_mapping(
        &self,
        log: &mut QLog<'_>,
        who: &Who<'_>,
        h: &BundleHit,
        ips: &[IpAddr],
    ) -> Outbound {
        let to = &self.to;
        let br = &self.profile.cfg.block_response;
        if !host_mapping_rewrites(self.q.qtype, ips, br.kind == BlockResponseType::NullIp) {
            return self.bundle_block(log, h, 3, Stage::Query, None, None);
        }
        // A rewrite carries the clamped TTL the firewall gets (edge-firewall.md §3).
        let ttl = self.ttl(br.ttl);
        let out = self.write_reply(to, 512 + 20 * ips.len(), |b| reply::write_mapped(b, to, ips, ttl));
        let v4 = self.q.qtype == rtype::A;
        let shown: Vec<IpAddr> = ips.iter().copied().filter(|ip| ip.is_ipv4() == v4).collect();
        log.rec.decision = Decision::Rewrite;
        // Mapped addresses go to the firewall like a rewrite's.
        let refused = if self.wants_firewall() {
            let addrs = served_addrs(out.as_ref(), shown.iter().copied().map(|ip| (ip, ttl)));
            self.firewall(log, &addrs, None).await
        } else {
            None
        };
        if refused.is_none() {
            let targets = filter::TrialTargets {
                extra_ips: &shown,
                ..Default::default()
            };
            self.eval_trials_if_needed(log, who, targets);
        }
        log.rec.reason = Some(filter::log_reason(h, 3, Stage::Query, None, None));
        log.rec.answers = shown
            .iter()
            .take(picket_api::logs::MAX_PREVIEW)
            .copied()
            .map(picket_wire::log::ip_text)
            .collect();
        if let Some(why) = refused {
            return self.fw_servfail(log, why);
        }
        self.finish_reply(log, out, true)
    }

    /// Runs the profile's sync lookups in scope (edge.md §10). `call`: false for a cache-only
    /// pass (ANY).
    async fn run_lookups(&self, who: &Who<'_>, call: bool) -> Lookups {
        let q = self.q;
        let name_text = q.qname().as_name().log_text();
        let qtype_text = picket_wire::types::TypeText(q.qtype).to_string();
        let mut unread = filter::Unread::default();
        let mut unchecked: Vec<Arc<str>> = vec![];
        // Never about another type, also when the verdict set can't be read: a name in it is answered then.
        let asks = |s: &picket_api::edge_config::LookupSettings| {
            let own = |t: &String| t.eq_ignore_ascii_case(&qtype_text);
            call && q.qtype != rtype::ANY && s.scope.qtypes.iter().any(own)
        };
        // Every scope is judged first: a cold read for one must not use up another lookup's time.
        let mut asked = vec![];
        for att in &self.profile.sync {
            // The provider as the query's snapshot holds it (#153 §3.6).
            let Some(client) = self.active.services.lookup(&att.provider) else {
                continue;
            };
            let settings = client.settings();
            let scope = filter::scope(
                &self.active.bundles,
                [&settings.scope.include_bundles, &att.include],
                [&settings.scope.exclude_bundles, &att.exclude],
                q.qname(),
                who,
                q.qtype,
                &self.cold,
                &mut unread,
            )
            .await;
            match scope {
                Scope::In => {
                    let name = self
                        .domain_to_ask(who, att, settings, &name_text, &mut unread)
                        .await;
                    asked.push((att, client, name.unwrap_or_else(|| name_text.clone())));
                }
                Scope::Unknown(by) if settings.fail_mode == FailMode::Closed && asks(settings) => {
                    unchecked.extend(by);
                }
                Scope::Out | Scope::Excluded(_) | Scope::Unknown(_) => {}
            }
        }
        self.note_unread(&unread);
        let mut futs = vec![];
        for (att, client, name) in asked {
            let settings = client.settings();
            let calls = if asks(settings) { Call::OnMiss } else { Call::Never };
            // The provider can't be asked about such a name (the root, an odd label), nor does its
            // verdict set hold one. So only for its own types is there a failure to judge.
            if calls == Call::Never && picket_lookup::check_name(&name).is_none() {
                continue;
            }
            // The provider doesn't pay for the time the query waited on cold reads.
            let deadline = client.sync_deadline(
                self.tstart + self.cold.spent(),
                self.profile.cfg.before_answer_budget_ms,
            );
            let provider = Arc::clone(&att.provider);
            let fail_mode = settings.fail_mode;
            let tag: Arc<str> = Arc::clone(&self.profile.id);
            futs.push(async move {
                let span = self.trace.begin("provider", Some(&provider));
                let outcome = client
                    .lookup_sync(picket_lookup::SyncRequest {
                        name: &name,
                        deadline,
                        call: calls,
                        tag: Some(tag),
                    })
                    .await;
                span.attr(|s| {
                    use picket_lookup::SyncResult;
                    s.fail_mode = Some(fail_mode);
                    s.cached = match &outcome.result {
                        SyncResult::Verdict { source, .. } => Some(source.is_cached()),
                        SyncResult::Error { cached, .. } => Some(*cached),
                        _ => None,
                    };
                    s.role = Some(
                        if outcome.blocks(fail_mode) {
                            "blocking"
                        } else {
                            "nonblocking"
                        }
                        .into(),
                    );
                });
                span.end(outcome.log_verdict().map_or("miss", lookup_verdict_text));
                LookupRes {
                    provider,
                    fail_mode,
                    outcome,
                }
            });
        }
        Lookups {
            results: futures_util::future::join_all(futs).await,
            unchecked,
        }
    }

    /// The domain a provider is asked about in place of the query's name, for a name with an odd label
    /// ([`picket_lookup::judged_name`]). `None` for any other name, and where the domain may not be asked
    /// about: it is a public suffix, or isn't looked up when asked for itself (a forward zone's, the edge's
    /// own, an allowed or rewritten one, one outside the lookup's scope). One that a list blocks by itself is
    /// asked about: the list says nothing about the names below it. Under `fail_mode: closed` the name is blocked
    /// as unknown, whatever its domain is.
    async fn domain_to_ask(
        &self,
        who: &Who<'_>,
        att: &SyncAttachment,
        settings: &picket_api::edge_config::LookupSettings,
        name: &str,
        unread: &mut filter::Unread,
    ) -> Option<String> {
        if settings.fail_mode == FailMode::Closed || picket_lookup::check_name(name).is_some() {
            return None;
        }
        let domain = picket_lookup::judged_name(name)?;
        let qn = QName::from_text(&domain).ok()?;
        if !picket_rules::name::covers_subdomains(&domain)
            || !matches!(
                self.rt.route(self.profile, qn.as_name(), self.q.qclass),
                NameRoute::Default
            )
        {
            return None;
        }
        let allows = self.edge.dns.temp_allows(self.edge);
        let ladder = filter::ladder(
            &self.active.bundles,
            self.profile,
            who,
            self.dkey,
            &*allows,
            Target::Name(&qn),
            self.q.qtype,
            &self.cold,
        );
        if !matches!(ladder.await.verdict, Verdict::Pass(_) | Verdict::Block(_)) {
            return None;
        }
        let scope = filter::scope(
            &self.active.bundles,
            [&settings.scope.include_bundles, &att.include],
            [&settings.scope.exclude_bundles, &att.exclude],
            &qn,
            who,
            self.q.qtype,
            &self.cold,
            unread,
        );
        (scope.await == Scope::In).then(|| domain.into_owned())
    }

    /// The reply when a lookup keeps the name from the client: a block, or a refusal when one with
    /// `fail_mode: closed` couldn't tell whether the name is in its scope.
    fn lookup_refusal(&self, log: &mut QLog<'_>, looks: &Lookups) -> Option<Outbound> {
        if let Some(o) = self.lookup_block(log, &looks.results) {
            return Some(o);
        }
        if looks.unchecked.is_empty() {
            return None;
        }
        self.log_lookups(log, &looks.results);
        log_unchecked(log, looks.unchecked.iter());
        Some(self.unchecked(log))
    }

    fn log_lookups(&self, log: &mut QLog<'_>, looks: &[LookupRes]) {
        log.rec.lookups = looks
            .iter()
            .filter_map(|l| l.outcome.log_item(&l.provider))
            .collect::<Vec<LookupItem>>();
    }

    /// A block by a sync lookup, if one blocks (the first blocking provider names it).
    fn lookup_block(&self, log: &mut QLog<'_>, looks: &[LookupRes]) -> Option<Outbound> {
        let first = looks.iter().find(|l| l.outcome.blocks(l.fail_mode))?;
        self.log_lookups(log, looks);
        let verdict = match first.outcome.log_verdict() {
            Some(v) => lookup_verdict_text(v),
            None => "block",
        };
        let bid = filter::lookup_block_id(&first.provider, self.q.qname().wire());
        let ede = EdeOption::blocked_by_lookup(&first.provider, verdict, bid.as_str());
        self.edge.dns.hooks.recent_blocks.load().record_block(
            self.dkey,
            &BlockNote {
                block_id: bid.as_str(),
                name: self.q.qname().as_name(),
                stage: Stage::Query,
                target: None,
                source: super::BlockSource::Lookup {
                    provider: &first.provider,
                    verdict,
                },
                response: &self.profile.cfg.block_response,
                profile: &self.profile.id,
            },
        );
        log.rec.decision = Decision::Block;
        log.rec.reason = Some(LogReason {
            step: 4,
            kind: MatchKind::Lookup,
            stage: Stage::Query,
            block_id: Some(bid.as_str().to_owned()),
            provider: Some(first.provider.to_string()),
            ..Default::default()
        });
        Some(self.block_reply(log, ede))
    }

    /// Response checks (rules.md §5 step 5, §6): CNAME targets, A/AAAA, HTTPS/SVCB hints and
    /// targets re-run steps 1–3. A BLOCK (or a host-IP mapping, an ordinary block there) replaces
    /// the whole response; a REWRITE there is ignored.
    async fn response_checks(
        &self,
        log: &mut QLog<'_>,
        who: &Who<'_>,
        entry: &Arc<Entry>,
        age: u32,
        allowed: bool,
        temp_allow_cap: &mut Option<u32>,
    ) -> Option<Outbound> {
        let span = self.trace.begin("response_checks", None);
        let facts = entry.value.facts();
        let allows = self.edge.dns.temp_allows(self.edge);
        let bundles = &self.active.bundles;
        let profile = self.profile;
        let tighten = |dst: &mut Option<u32>, cap: Option<u32>| {
            if let Some(c) = cap {
                *dst = Some(dst.map_or(c, |cur| cur.min(c)));
            }
        };
        let mut unchecked = false;
        for name in &facts.chain {
            let Ok(qn) = QName::from_labels(name.as_name().labels()) else {
                continue;
            };
            let lad = filter::ladder(
                bundles,
                profile,
                who,
                self.dkey,
                &*allows,
                Target::Name(&qn),
                rtype::CNAME,
                &self.cold,
            )
            .await;
            self.note_cold(log, &lad);
            match lad.verdict {
                Verdict::Block(h) | Verdict::HostMapping(h, _) => {
                    span.end("block");
                    return Some(self.bundle_block(
                        log,
                        &h,
                        5,
                        Stage::Cname,
                        Some(name.log_text()),
                        Some((entry, age, None, None)),
                    ));
                }
                Verdict::TempAllow(h) => {
                    log.rec.temp_allowed = true;
                    tighten(temp_allow_cap, h.remaining_s);
                }
                // The others are still asked: one of them may be blocked.
                Verdict::Unchecked => unchecked = true,
                Verdict::Allow(_) | Verdict::Rewrite(_, _) | Verdict::Pass(_) => {}
            }
        }
        for a in &facts.addrs {
            let ip = a.match_ip();
            let (stage, rt) = match a.source {
                picket_wire::AddrSource::A => (Stage::AnswerIp, rtype::A),
                picket_wire::AddrSource::Aaaa => (Stage::AnswerIp, rtype::AAAA),
                _ => (Stage::SvcbHint, self.q.qtype),
            };
            let lad = filter::ladder(
                bundles,
                profile,
                who,
                self.dkey,
                &*allows,
                Target::Addr(ip),
                rt,
                &self.cold,
            )
            .await;
            self.note_cold(log, &lad);
            match lad.verdict {
                Verdict::Block(h) | Verdict::HostMapping(h, _) => {
                    span.end("block");
                    return Some(self.bundle_block(
                        log,
                        &h,
                        5,
                        stage,
                        Some(picket_wire::log::ip_text(a.ip)),
                        Some((entry, age, Some(a.ip), None)),
                    ));
                }
                Verdict::TempAllow(h) => {
                    log.rec.temp_allowed = true;
                    tighten(temp_allow_cap, h.remaining_s);
                }
                // The others are still asked: one of them may be blocked.
                Verdict::Unchecked => unchecked = true,
                Verdict::Allow(_) | Verdict::Rewrite(_, _) | Verdict::Pass(_) => {}
            }
        }
        for t in &facts.targets {
            let Ok(qn) = QName::from_labels(t.as_name().labels()) else {
                continue;
            };
            let lad = filter::ladder(
                bundles,
                profile,
                who,
                self.dkey,
                &*allows,
                Target::Name(&qn),
                self.q.qtype,
                &self.cold,
            )
            .await;
            self.note_cold(log, &lad);
            match lad.verdict {
                Verdict::Block(h) | Verdict::HostMapping(h, _) => {
                    span.end("block");
                    return Some(self.bundle_block(
                        log,
                        &h,
                        5,
                        Stage::Svcb,
                        Some(t.log_text()),
                        Some((entry, age, None, Some(t))),
                    ));
                }
                Verdict::TempAllow(h) => {
                    log.rec.temp_allowed = true;
                    tighten(temp_allow_cap, h.remaining_s);
                }
                // The others are still asked: one of them may be blocked.
                Verdict::Unchecked => unchecked = true,
                Verdict::Allow(_) | Verdict::Rewrite(_, _) | Verdict::Pass(_) => {}
            }
        }
        // An allow rule that let the name through is the administrator's own decision.
        if unchecked && !allowed {
            span.end("unchecked");
            return Some(self.unchecked(log));
        }
        span.end("pass");
        None
    }
}

/// The firewall's view of a reply (edge-firewall.md §3): each of `addrs`, an address the reply
/// carries with the TTL its record carries there (aged, clamped or `stale_ttl` as served), once,
/// with the longest TTL where several records carry it. A reply with TC set gave the client no
/// records (it retries over TCP, and that answer goes to the firewall), and no reply gave it
/// nothing: neither has addresses. The TTLs come from what the reply was written from (the
/// answer's facts and [`ServeParams::served_ttl`], or the TTL a synthesised answer was written
/// with), so the reply is never read back (#156); picket-wire's
/// `served_ttls_from_the_facts_match_the_reply` pins that the facts agree with the reply.
fn served_addrs(
    out: Option<&(Vec<u8>, reply::Reply)>,
    addrs: impl Iterator<Item = (IpAddr, u32)>,
) -> smallvec::SmallVec<[FwAddr; 8]> {
    let mut seen: smallvec::SmallVec<[FwAddr; 8]> = smallvec::SmallVec::new();
    if !out.is_some_and(|(_, r)| !r.tc) {
        return seen;
    }
    for (ip, client_ttl) in addrs {
        match seen.iter_mut().find(|a| a.ip == ip) {
            Some(a) => a.client_ttl = a.client_ttl.max(client_ttl),
            None => seen.push(FwAddr { ip, client_ttl }),
        }
    }
    seen
}

/// Names bundles in the record's `cold_unchecked`: a check they could have decided wasn't made.
fn log_unchecked<'b>(log: &mut QLog<'_>, bundles: impl Iterator<Item = &'b Arc<str>>) {
    for b in bundles {
        let s = b.to_string();
        if !log.rec.cold_unchecked.contains(&s) {
            log.rec.cold_unchecked.push(s);
        }
    }
}

fn lookup_verdict_text(v: picket_api::logs::LookupVerdict) -> &'static str {
    use picket_api::logs::LookupVerdict::*;
    match v {
        Block => "block",
        Clean => "clean",
        Unknown => "unknown",
        Timeout => "timeout",
        Error => "error",
        Rejected => "rejected",
    }
}

/// A rewrite value as record data the reply writer takes.
enum OwnedRecord {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(WireName),
    Mx(u16, WireName),
    Srv(u16, u16, u16, WireName),
    Txt(Vec<u8>),
    Raw(u16, Vec<u8>),
}

impl OwnedRecord {
    fn spec(&self, ttl: u32) -> Option<RecordSpec<'_>> {
        let data = match self {
            OwnedRecord::A(a) => RecordData::A(*a),
            OwnedRecord::Aaaa(a) => RecordData::Aaaa(*a),
            OwnedRecord::Ptr(n) => RecordData::Ptr(n.as_name()),
            OwnedRecord::Mx(p, n) => RecordData::Mx {
                preference: *p,
                exchange: n.as_name(),
            },
            OwnedRecord::Srv(p, w, port, n) => RecordData::Srv {
                priority: *p,
                weight: *w,
                port: *port,
                target: n.as_name(),
            },
            OwnedRecord::Txt(t) => RecordData::Txt(t),
            OwnedRecord::Raw(t, d) => RecordData::Raw { rtype: *t, rdata: d },
        };
        Some(RecordSpec {
            owner: None,
            ttl,
            data,
        })
    }

    fn size(&self) -> usize {
        16 + match self {
            OwnedRecord::A(_) => 4,
            OwnedRecord::Aaaa(_) => 16,
            OwnedRecord::Ptr(n) | OwnedRecord::Mx(_, n) | OwnedRecord::Srv(_, _, _, n) => n.wire().len() + 6,
            OwnedRecord::Txt(t) => t.len() + t.len() / 255 + 1,
            OwnedRecord::Raw(_, d) => d.len(),
        }
    }
}

/// The values of a rewritten answer's records that an upstream answer's facts hold too: every
/// address (HTTPS/SVCB hints included), and each distinct HTTPS/SVCB target name but the root.
fn response_values(records: &[OwnedRecord]) -> (Vec<IpAddr>, Vec<WireName>) {
    let (mut ips, mut targets) = (vec![], vec![]);
    for r in records {
        match r {
            OwnedRecord::A(a) => ips.push(IpAddr::V4(*a)),
            OwnedRecord::Aaaa(a) => ips.push(IpAddr::V6(*a)),
            OwnedRecord::Raw(t, d) => {
                let Some(facts) = picket_wire::svcb::rdata_facts(*t, d) else {
                    continue;
                };
                ips.extend(facts.hints);
                if let Some(target) = facts.target
                    && !targets.contains(&target)
                {
                    targets.push(target);
                }
            }
            _ => {}
        }
    }
    (ips, targets)
}

/// The records of a `$dnsrewrite` answer for `qtype` (AdGuard Home answers only the values of
/// the question's type; none → NOERROR with no records).
fn build_records(values: &[(u16, RewriteValue)], qtype: u16) -> Vec<OwnedRecord> {
    let mut out = vec![];
    for (t, v) in values {
        if *t != qtype {
            continue;
        }
        let r = match v {
            RewriteValue::Ip(IpAddr::V4(a)) if *t == rtype::A => Some(OwnedRecord::A(*a)),
            RewriteValue::Ip(IpAddr::V6(a)) if *t == rtype::AAAA => Some(OwnedRecord::Aaaa(*a)),
            RewriteValue::Ip(IpAddr::V4(a)) if *t == rtype::AAAA => {
                Some(OwnedRecord::Aaaa(a.to_ipv6_mapped()))
            }
            RewriteValue::Ip(_) => None,
            RewriteValue::Text(s) => Some(OwnedRecord::Txt(s.as_bytes().to_vec())),
            RewriteValue::Ptr(n) => WireName::from_text(n).ok().map(OwnedRecord::Ptr),
            RewriteValue::Mx { preference, exchange } => WireName::from_text(exchange)
                .ok()
                .map(|n| OwnedRecord::Mx(*preference, n)),
            RewriteValue::Srv {
                priority,
                weight,
                port,
                target,
            } => WireName::from_text(target)
                .ok()
                .map(|n| OwnedRecord::Srv(*priority, *weight, *port, n)),
            RewriteValue::Svcb {
                priority,
                target,
                params,
            } => svcb_rdata(*priority, target, params).map(|d| OwnedRecord::Raw(*t, d)),
        };
        if let Some(r) = r {
            out.push(r);
        }
    }
    out
}

/// Encodes an HTTPS/SVCB rewrite value with the shared wire encoder.
pub fn svcb_rdata(priority: u16, target: &str, params: &[(String, String)]) -> Option<Vec<u8>> {
    picket_wire::svcb::rewrite_rdata(priority, target, params)
}

/// The watchdog's internal test query (edge.md §16): once listeners are bound, `WATCHDOG=1` is
/// sent only after a query for a name the edge answers itself passed through the pipeline.
pub async fn watchdog_loop(edge: Arc<Edge>) -> anyhow::Result<()> {
    let every = edge.dns.tuning.watchdog_every;
    let mut t = tokio::time::interval(every);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut warned = SelfTestWarnings::default();
    loop {
        t.tick().await;
        if !edge.watchdog.in_pipeline_mode() {
            continue;
        }
        match self_test(&edge).await {
            Ok(()) => edge.watchdog.pipeline_passed(),
            Err(why) if warned.due(&why, Instant::now()) => {
                tracing::warn!(
                    "the edge's own test query failed, systemd restarts it if this goes on: {why}"
                );
            }
            Err(_) => {}
        }
    }
}

/// The last failed test query logged, and when: a failure that repeats is logged once a minute.
#[derive(Default)]
struct SelfTestWarnings(Option<(String, Instant)>);

impl SelfTestWarnings {
    const EVERY: Duration = Duration::from_secs(60);

    /// Whether to log the failure `why` at `now`.
    fn due(&mut self, why: &str, now: Instant) -> bool {
        if let Some((last, at)) = &self.0
            && last == why
            && now.saturating_duration_since(*at) < Self::EVERY
        {
            return false;
        }
        self.0 = Some((why.to_owned(), now));
        true
    }
}

/// The longest one test query may take.
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs one internal test query; an error, at most [`SELF_TEST_TIMEOUT`] later, says which
/// listener didn't answer. It passes only while every listener's receive and accept loops
/// stamp their liveness marks, and goes through the first `dns` listener's UDP socket as a
/// loopback datagram (then the limiter, the profile choice and the internal answer), so a
/// stalled loop, socket or pipeline stops the watchdog. Without a `dns` listener (DoT or DoH
/// only), or when its address can't be used from here, the query enters the pipeline in
/// process.
pub async fn self_test(edge: &Edge) -> Result<(), String> {
    let mgr = &edge.dns.listeners;
    if let Some(id) = mgr.stale_listener(edge.dns.tuning.listener_stale) {
        return Err(format!("listener {id} has stopped receiving"));
    }
    let Some((buf, n, id)) = test_query(edge) else {
        return Err("the query can't be built".into());
    };
    let mut target = mgr.self_test_target();
    let run = async {
        let udp = match &target {
            Some((_, to)) => udp_self_test(edge, *to, &buf[..n], id).await,
            None => None,
        };
        match udp {
            Some(passed) => passed,
            None => {
                target = None;
                in_process_self_test(edge, &buf[..n]).await
            }
        }
    };
    let result = tokio::time::timeout(SELF_TEST_TIMEOUT, run).await;
    if result == Ok(true) {
        return Ok(());
    }
    let asked = match target {
        Some((id, to)) => format!("listener {id} at {to}"),
        None => "the DNS pipeline".into(),
    };
    Err(match result {
        Ok(_) => format!("the query to {asked} failed"),
        Err(_) => format!(
            "the query to {asked} timed out after {} s",
            SELF_TEST_TIMEOUT.as_secs()
        ),
    })
}

/// The internal test query: its bytes, length and id.
fn test_query(edge: &Edge) -> Option<([u8; 512], usize, u16)> {
    let name = edge
        .active()
        .dns
        .as_ref()
        .and_then(|rt| rt.names.first().cloned())
        .or_else(|| WireName::from_text("picket-watchdog.home.arpa").ok())?;
    let id = picket_wire::upstream::random_query_id();
    let mut buf = [0u8; 512];
    let n = picket_wire::upstream::write_query(
        &mut buf,
        name.as_name(),
        rtype::A,
        class::IN,
        &picket_wire::upstream::QueryParams {
            id,
            cd: false,
            do_bit: false,
            pad: false,
        },
    )
    .ok()?;
    Some((buf, n, id))
}

/// Whether a `dns` listener works at `to`, the address a port-53 redirect would send a
/// network's queries to (#729, [`crate::network_dns`]): the internal test query sent there is
/// answered over UDP and over TCP (never logged, as the watchdog's). Bound alone proves neither,
/// and an accepted connection doesn't prove its queries are answered.
pub async fn probe_listener(edge: &Edge, to: SocketAddr) -> bool {
    let Some((buf, n, id)) = test_query(edge) else {
        return false;
    };
    let udp = tokio::time::timeout(SELF_TEST_TIMEOUT, udp_self_test(edge, to, &buf[..n], id)).await;
    if !matches!(udp, Ok(Some(true))) {
        return false;
    }
    tokio::time::timeout(SELF_TEST_TIMEOUT, tcp_self_test(edge, to, &buf[..n], id))
        .await
        .unwrap_or(false)
}

/// The test query over TCP to the listener at `to`, from its own address, as
/// [`udp_self_test`] sends it: true when it is answered.
async fn tcp_self_test(edge: &Edge, to: SocketAddr, query: &[u8], id: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mgr = &edge.dns.listeners;
    let _one = mgr.self_test_lock.lock().await;
    let sock = match to {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
    };
    let Ok(sock) = sock else { return false };
    if sock.bind(SocketAddr::new(to.ip(), 0)).is_err() {
        return false;
    }
    let Ok(mut tcp) = sock.connect(to).await else {
        return false;
    };
    let Ok(src) = tcp.local_addr() else {
        return false;
    };
    let _mark = mgr.mark_self_test(src);
    let Ok(len) = u16::try_from(query.len()) else {
        return false;
    };
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(query);
    if tcp.write_all(&frame).await.is_err() {
        return false;
    }
    let mut reply = [0u8; 1232];
    loop {
        let mut len = [0u8; 2];
        if tcp.read_exact(&mut len).await.is_err() {
            return false;
        }
        let n = usize::from(u16::from_be_bytes(len));
        if n > reply.len() {
            return false;
        }
        let r = &mut reply[..n];
        if tcp.read_exact(r).await.is_err() {
            return false;
        }
        if n >= 12 && u16::from_be_bytes([r[0], r[1]]) == id {
            return reply_rcode(r) != rcode::SERVFAIL;
        }
    }
}

/// The test query as a loopback datagram to the listener at `to`, from a fresh socket (a new
/// source port each time, so `SO_REUSEPORT` spreads the tests over the listener's sockets).
/// `None` when the listener's address can't be used from here ([`address_unusable`]: a scoped
/// link-local address, say): the caller tests in process instead, as a failure would restart the
/// edge for good. Any other bind or connect error fails the test: running out of descriptors is
/// the stuck state a restart cures (edge.md §16).
async fn udp_self_test(edge: &Edge, to: SocketAddr, query: &[u8], id: u16) -> Option<bool> {
    let mgr = &edge.dns.listeners;
    let _one = mgr.self_test_lock.lock().await;
    let sock = match tokio::net::UdpSocket::bind(SocketAddr::new(to.ip(), 0)).await {
        Ok(s) => s,
        Err(e) if address_unusable(&e) => {
            tracing::debug!("watchdog test: binding next to {to}: {e}; testing in process");
            return None;
        }
        Err(e) => {
            tracing::warn!("watchdog test: binding next to {to}: {e}");
            return Some(false);
        }
    };
    // Connected: replies from anywhere but the listener are dropped by the kernel.
    match sock.connect(to).await {
        Ok(()) => {}
        Err(e) if address_unusable(&e) => {
            tracing::debug!("watchdog test: connecting to {to}: {e}; testing in process");
            return None;
        }
        Err(e) => {
            tracing::warn!("watchdog test: connecting to {to}: {e}");
            return Some(false);
        }
    }
    let src = sock.local_addr().ok()?;
    let _mark = mgr.mark_self_test(src);
    if sock.send(query).await.is_err() {
        return Some(false);
    }
    let mut reply = [0u8; 1232];
    loop {
        let Ok(n) = sock.recv(&mut reply).await else {
            return Some(false);
        };
        let r = &reply[..n];
        if n >= 12 && u16::from_be_bytes([r[0], r[1]]) == id {
            return Some(reply_rcode(r) != rcode::SERVFAIL);
        }
    }
}

/// Whether a bind or connect error says the listener's address can't be used from here
/// (EADDRNOTAVAIL, EINVAL, EAFNOSUPPORT, ENETUNREACH, EHOSTUNREACH: a scoped link-local address,
/// a family the host lacks), the only errors after which the test goes in process.
fn address_unusable(e: &std::io::Error) -> bool {
    use rustix::io::Errno;
    Errno::from_io_error(e).is_some_and(|n| {
        [
            Errno::ADDRNOTAVAIL,
            Errno::INVAL,
            Errno::AFNOSUPPORT,
            Errno::NETUNREACH,
            Errno::HOSTUNREACH,
        ]
        .contains(&n)
    })
}

/// The test query handed to the pipeline in process (no `dns` listener to send it to).
async fn in_process_self_test(edge: &Edge, query: &[u8]) -> bool {
    let out = serve(
        edge,
        Inbound {
            msg: query,
            client: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            ingress: None,
            local: None,
            listener: "internal",
            udp_payload: picket_wire::EDGE_UDP_PAYLOAD,
            proto: Proto::Udp,
            named_profile: None,
            extension: false,
            internal: true,
            admitted: Admitted::Here,
        },
    )
    .await;
    out.reply.is_some_and(|r| reply_rcode(&r) != rcode::SERVFAIL)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// edge.md §16: only an address the test can't use from here sends it in process; running
    /// out of descriptors or memory fails it (a restart cures that).
    #[test]
    fn only_address_errors_send_the_watchdog_test_in_process() {
        use rustix::io::Errno;
        let e = |n: Errno| std::io::Error::from_raw_os_error(n.raw_os_error());
        assert!(address_unusable(&e(Errno::ADDRNOTAVAIL)));
        assert!(address_unusable(&e(Errno::INVAL)));
        assert!(address_unusable(&e(Errno::AFNOSUPPORT)));
        for n in [
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOBUFS,
            Errno::NOMEM,
            Errno::ACCESS,
        ] {
            assert!(!address_unusable(&e(n)), "{n:?}");
        }
        assert!(crate::dns::listeners::out_of_resources(&e(Errno::MFILE)));
        assert!(!crate::dns::listeners::out_of_resources(&e(Errno::CONNABORTED)));
    }

    /// A rewritten answer holds each address of the question's type, and the same addresses are handed
    /// on: the firewall opens only what it is told of.
    #[test]
    fn a_rewritten_answers_addresses_are_all_known() {
        let v4 = "192.0.2.1".parse::<IpAddr>().unwrap();
        let v6 = "2001:db8::1".parse::<IpAddr>().unwrap();
        let mapped = "::ffff:192.0.2.1".parse::<IpAddr>().unwrap();
        let values: Vec<(u16, RewriteValue)> = [rtype::A, rtype::AAAA]
            .into_iter()
            .flat_map(|t| [(t, RewriteValue::Ip(v4)), (t, RewriteValue::Ip(v6))])
            .collect();
        let known = |qtype| response_values(&build_records(&values, qtype)).0;
        assert_eq!(known(rtype::A), [v4]);
        assert_eq!(known(rtype::AAAA), [mapped, v6]);
        assert!(known(rtype::TXT).is_empty());
    }

    /// A test query that keeps failing is logged at once, then once a minute; another failure (a
    /// different listener) is logged at once too.
    #[test]
    fn a_failing_test_query_is_logged_once_a_minute() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut w = SelfTestWarnings::default();
        assert!(w.due("listener a", at(0)));
        assert!(!w.due("listener a", at(5)));
        assert!(!w.due("listener a", at(59)));
        assert!(w.due("listener a", at(60)));
        assert!(!w.due("listener a", at(65)));
        assert!(w.due("listener b", at(66)));
    }

    #[test]
    fn meta_types_and_svcb_rewrites() {
        assert!(is_meta_qtype(rtype::AXFR));
        assert!(is_meta_qtype(rtype::OPT));
        assert!(!is_meta_qtype(rtype::ANY));
        assert!(!is_meta_qtype(rtype::HTTPS));
        let d = svcb_rdata(
            1,
            ".",
            &[
                ("alpn".into(), "h2,h3".into()),
                ("ipv4hint".into(), "192.0.2.1".into()),
            ],
        )
        .unwrap();
        let f = picket_wire::svcb::rdata_facts(rtype::HTTPS, &d).unwrap();
        assert_eq!(f.hints.len(), 1);
        assert!(svcb_rdata(1, ".", &[("bogus".into(), "1".into())]).is_none());
    }

    /// The SvcParamKeys of an RDATA from [`svcb_rdata`] (target `.`), in wire order.
    fn wire_keys(d: &[u8]) -> Vec<u16> {
        assert_eq!(d[2], 0, "target .");
        let mut at = 3;
        let mut keys = vec![];
        while at < d.len() {
            keys.push(u16::from_be_bytes([d[at], d[at + 1]]));
            at += 4 + usize::from(u16::from_be_bytes([d[at + 2], d[at + 3]]));
        }
        assert_eq!(at, d.len());
        keys
    }

    #[test]
    fn svcb_rewrites_encode_in_key_order() {
        let p = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
        };
        // Sorted by name, as the rule keeps them: keys 1 4 3, and 1 5 4 0.
        let d = svcb_rdata(
            1,
            ".",
            &p(&[("alpn", "h2"), ("ipv4hint", "192.0.2.1"), ("port", "443")]),
        )
        .unwrap();
        assert_eq!(wire_keys(&d), vec![1, 3, 4]);
        let d = svcb_rdata(
            1,
            ".",
            &p(&[
                ("alpn", "h3"),
                ("ech", "AQID"),
                ("ipv4hint", "192.0.2.1"),
                ("mandatory", "alpn"),
            ]),
        )
        .unwrap();
        assert_eq!(wire_keys(&d), vec![0, 1, 4, 5]);
        // Already in order, one parameter, none.
        let d = svcb_rdata(
            1,
            ".",
            &p(&[("alpn", "h2"), ("port", "443"), ("ipv6hint", "2001:db8::1")]),
        )
        .unwrap();
        assert_eq!(wire_keys(&d), vec![1, 3, 6]);
        assert_eq!(
            wire_keys(&svcb_rdata(1, ".", &p(&[("port", "53")])).unwrap()),
            vec![3]
        );
        assert!(wire_keys(&svcb_rdata(1, ".", &[]).unwrap()).is_empty());
        // Sorting makes nothing valid that wasn't: a repeated key, a bad value, an unknown key.
        assert!(svcb_rdata(1, ".", &p(&[("port", "1"), ("alpn", "h2"), ("port", "2")])).is_none());
        assert!(svcb_rdata(1, ".", &p(&[("alpn", "h2"), ("port", "x")])).is_none());
        assert!(svcb_rdata(1, ".", &p(&[("mandatory", "bogus"), ("alpn", "h2")])).is_none());
        // `mandatory`'s own keys go in increasing order too (4 3 1 written: 1 3 4 sent, which
        // the RDATA check accepts); a repeated one is still refused.
        let all = |m: &str| {
            svcb_rdata(
                1,
                ".",
                &p(&[
                    ("alpn", "h2"),
                    ("ipv4hint", "192.0.2.1"),
                    ("mandatory", m),
                    ("port", "443"),
                ]),
            )
        };
        let d = all("ipv4hint,port,alpn").unwrap();
        assert_eq!(wire_keys(&d), vec![0, 1, 3, 4]);
        assert!(all("port,alpn").is_some());
        assert!(all("alpn,alpn").is_none());
    }
}
