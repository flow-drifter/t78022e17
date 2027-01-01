//! Async DNSSEC validation of logged answers from core, and the cross-check of unsigned answers
//! (core.md §8).
//!
//! - **Candidates** ([`candidate`]): after ingest, the log analysis classifies each batch of
//!   records ([`classify`]; light lane, never delaying ingest or the ack). Each `q` record with
//!   decision `allow` or `servfail` counts once in `dnssec_answers{edge}` and once in
//!   `dnssec_coverage{edge, class, outcome}`: at once under `edge`, `forward_zone`,
//!   `plain_upstream`, `off`, `upstream_servfail` or `upstream_refused` (the client got no answer), or
//!   `upstream_blocked` (the upstream blocks the name), or when its check ends under the check's result. Admission is
//!   once per record: it commits with the analysis progress past the record
//!   ([`Candidates::admit_in`]), so a batch that runs again counts and joins nothing twice.
//! - **Queue** ([`queue`]): `dnssec_queue` in `core.db`, worked by [`start`]'s loop in the light
//!   lane. `dnssec.max_per_minute` limits the validator's network requests ([`validator::Limiter`]),
//!   not its local checks. While no member of `dnssec.group` is reachable, items that need a
//!   request wait without using an attempt. A request that fails after a member was reached
//!   (timeout, SERVFAIL, REFUSED, HTTP 403, Indeterminate) is retried with backoff (30 s → 30 min,
//!   at most 10 attempts), then the outcome is Indeterminate. A logged answer that is Bogus for DNSKEY or DS replies with nothing in them, or for a DS or
//!   its denial whose signature has just ended, is checked once more, after the first backoff, before it
//!   counts, unless it was already tried again.
//!   Items older than the retention window, or over the queue's cap, are dropped and counted.
//!   Validation and dropping by age wait until the wall clock is synchronised (signatures are checked
//!   against it), and for an hour after it stepped.
//! - **Validation** ([`validator`]): hickory's `DnssecDnsHandle` over an adapter that answers the
//!   logged question from the logged wire and sends every other query from core to a member of
//!   `dnssec.group` ([`resolver`], #72) with DO=1 and CD=1, through the client the cross-check
//!   shares ([`group`]).
//! - **Outcomes:** `dnssec_results{outcome}`, `dnssec_fallback`; Bogus raises `dnssec_bogus`,
//!   one per zone where validation broke, with the RFC 8914 code, hickory's proof error, the
//!   validator's upstream group and the members that answered (with their route), the names,
//!   edges and clients (each with its own group) and, as
//!   evidence (charged to the shared evidence budget), the validator's DNSKEY and DS answers and
//!   the copied records. A record that takes a known Bogus result joins that alert's names,
//!   edges, clients and groups. While candidates wait and none is validated (Secure, Insecure or
//!   Bogus) for an hour, `dnssec_unavailable`.
//! - A result needs its queue item to still exist.
//! - **Cross-check** ([`crosscheck`]): the negative check of Insecure answers and the sinkhole
//!   check, through a second resolver, raising `upstream_disagrees`.
//! - **UI** ([`api`]): `GET dnssec/queue`, `GET dnssec/results`. Results stored send the
//!   coalesced `dnssec` event, and every other change to either queue (queued, joined, retried,
//!   waiting, a cross-check ended, dropped, stamped) `dnssec_queued` (api.md §7,
//!   `web::events::DnssecQueuedEvent`), so the queue view needn't poll while its socket is open.

pub mod api;
pub mod candidate;
pub mod crosscheck;
pub mod group;
pub mod queue;
pub mod resolver;
pub mod validator;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use hickory_net::proto::dnssec::TrustAnchors;
use jiff::Timestamp;
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

use self::candidate::{Class, PartsCache};
use self::queue::{Admit, Admitted, Context, Item, Kind, RecRef};
use self::validator::{ChainCache, ChainResolver, CryptoMemo, Limiter, Outcome, Shared, Subject, Verdict};
use crate::alerts::{Changes, MAX_DETAILS, RaiseSpec, Severity};
use crate::logs::record::Rec;
use crate::state::{AppState, SharedState};
// Changes to the queues, for the coalesced `dnssec_queued` UI event (api.md §7).
use crate::web::events::DnssecQueuedEvent as QueueChanges;
use std::sync::PoisonError;

/// The most items one turn takes.
const TURN_ITEMS: usize = 64;
/// Validations run at once.
const CONCURRENCY: usize = 4;
/// Network requests one validation makes, about (a chain not cached yet: DNSKEY and DS per zone
/// level): turns are sized to the rate with it ([`turn_items`]).
const REQUESTS_PER_ITEM: usize = 4;
/// A turn starts no new validation after this long; those running finish, and their results
/// are stored as they end.
const TURN_BUDGET: Duration = Duration::from_secs(60);
/// The loop's idle tick.
const TICK: Duration = Duration::from_secs(5);
/// How long an item waits while no member of `dnssec.group` is reachable.
const WAIT_UNREACHABLE: Duration = Duration::from_secs(30);
/// Retries of a failed request (core.md §8).
pub const MAX_ATTEMPTS: i64 = 10;
const BACKOFF_MIN: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);
/// Names one `dnssec_bogus` alert lists.
const MAX_ALERT_NAMES: usize = 100;

/// The items one turn takes at `dnssec.max_per_minute` (core.md §8: work beyond the rate waits):
/// about a minute of requests, between [`CONCURRENCY`] and [`TURN_ITEMS`]. With [`TURN_BUDGET`]
/// and results stored as each validation ends, a turn stays short at any rate, so a restart
/// loses only the validations in flight, `dnssec_unavailable` sees each result as it is
/// stored, and the turn's job time isn't hours of token waits.
pub fn turn_items(max_per_minute: u32) -> usize {
    (usize::try_from(max_per_minute).unwrap_or(usize::MAX) / REQUESTS_PER_ITEM).clamp(CONCURRENCY, TURN_ITEMS)
}

/// The backoff before attempt `attempts + 1`: 30 s doubling to 30 min, ±20 % (core.md §8).
pub fn backoff(attempts: i64) -> Duration {
    crate::queues::Backoff {
        first: BACKOFF_MIN,
        cap: BACKOFF_MAX,
        jitter: true,
    }
    .delay(u32::try_from(attempts).unwrap_or(0))
}

/// The DNSSEC runtime shared through [`AppState`].
pub struct Dnssec {
    pub cache: Arc<ChainCache>,
    pub limiter: Arc<Limiter>,
    pub memo: CryptoMemo,
    pub parts: PartsCache,
    pub crosscheck: crosscheck::Runtime,
    /// The client the audit and the cross-check share for their groups (#72).
    pub group: group::GroupClient,
    resolver: Mutex<Option<Arc<dyn ChainResolver>>>,
    /// What tests set in place of hickory's built-in root KSKs.
    #[cfg(feature = "testkit")]
    anchors: Mutex<Option<Arc<TrustAnchors>>>,
    turn: tokio::sync::Mutex<()>,
    batch: Arc<crate::queues::Claims<()>>,
    pub(crate) claims: Arc<crate::queues::Claims<i64>>,
    #[cfg(feature = "testkit")]
    paused: AtomicBool,
    /// What tests set in place of [`queue::QUEUE_CAP`].
    #[cfg(feature = "testkit")]
    cap: Mutex<Option<i64>>,
    /// Items may wait for their stamps ([`restamp`]): set at start and by an admission while
    /// the wall clock isn't synchronised.
    unstamped: AtomicBool,
}

impl Default for Dnssec {
    fn default() -> Self {
        Self {
            cache: Arc::new(ChainCache::default()),
            limiter: Arc::new(Limiter::new(120)),
            memo: CryptoMemo::default(),
            parts: PartsCache::default(),
            crosscheck: crosscheck::Runtime::default(),
            group: group::GroupClient::default(),
            resolver: Mutex::new(None),
            #[cfg(feature = "testkit")]
            anchors: Mutex::new(None),
            turn: Default::default(),
            claims: Default::default(),
            batch: Default::default(),
            #[cfg(feature = "testkit")]
            paused: AtomicBool::new(false),
            #[cfg(feature = "testkit")]
            cap: Mutex::new(None),
            unstamped: AtomicBool::new(true),
        }
    }
}

impl Dnssec {
    /// Replaces the chain resolver (tests: a local zone set).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_resolver(&self, r: Arc<dyn ChainResolver>) {
        if let Ok(mut g) = self.resolver.lock() {
            *g = Some(r);
        }
    }

    /// Replaces hickory's built-in root KSKs (tests: their own signed root).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_trust_anchors(&self, a: TrustAnchors) {
        if let Ok(mut g) = self.anchors.lock() {
            *g = Some(Arc::new(a));
        }
        self.memo.clear();
        self.cache.clear();
    }

    /// Stops (or resumes) the background loop's work (tests drive [`drain`] themselves).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
        if !paused {
            self.claims.wake.notify_one();
        }
    }

    pub fn wake(&self) {
        self.claims.wake.notify_one();
    }

    /// The running validations and their last run time, for the queue report. Each item is
    /// claimed and started inside its batch's job, so its own wait is always about zero: the wait
    /// reported is the batch's, from its dispatch until the light lane starts it.
    pub(crate) fn running_keys(&self) -> (crate::queues::Activity, Vec<i64>) {
        let (mut activity, keys) = self.claims.running_keys();
        activity.wait_ms = self.batch.activity().wait_ms;
        (activity, keys)
    }

    /// Lowers the queue's cap (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_queue_cap(&self, cap: i64) {
        *self.cap.lock().unwrap_or_else(PoisonError::into_inner) = Some(cap.max(1));
    }

    fn queue_cap(&self) -> i64 {
        #[cfg(feature = "testkit")]
        if let Some(cap) = *self.cap.lock().unwrap_or_else(PoisonError::into_inner) {
            return cap;
        }
        queue::QUEUE_CAP
    }

    fn shared(&self, clock: &Arc<crate::clock::Clock>) -> Option<Shared> {
        let resolver = self.resolver.lock().ok()?.clone()?;
        let anchors = Arc::new(TrustAnchors::default());
        #[cfg(feature = "testkit")]
        let anchors = self
            .anchors
            .lock()
            .ok()
            .and_then(|a| a.clone())
            .unwrap_or(anchors);
        Some(Shared {
            resolver,
            cache: self.cache.clone(),
            limiter: self.limiter.clone(),
            anchors,
            clock: clock.clone(),
            limits: validator::Limits::default(),
        })
    }
}

/// Starts the DNSSEC and cross-check loops.
pub fn start(state: &SharedState, opts: &crate::modules::download::client::HttpOptions) {
    {
        let mut g = state
            .dnssec
            .resolver
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if g.is_none() {
            *g = Some(Arc::new(resolver::GroupResolver::new(Arc::downgrade(state))));
        }
    }
    // The audit's and the cross-check's members dial through their group's route (#66).
    let mut opts = opts.clone();
    opts.dialer = Some(state.config.dialer());
    state.dnssec.group.init(&opts);
    // Validation. A turn may wait on `dnssec.max_per_minute` tokens for long, so the cross-check
    // and the monitor run in their own loops.
    tokio::spawn(crate::queues::run::<Validation>(state.clone()));
    tokio::spawn(crate::queues::run::<crosscheck::Checks>(state.clone()));
    crosscheck::spawn_pause_watch(state.clone());
    // Wake waiting DNSSEC and cross-check queues immediately when Core's routes change.
    {
        let st = state.clone();
        let mut route_changes = state.routes.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = st.shutdown.cancelled() => return,
                    r = route_changes.changed() => {
                        if r.is_err() {
                            return;
                        }
                        let now_s = crate::util::ts(&st.clock.now());
                        let check_now = now_s.clone();
                        let has_waiting = st
                            .db
                            .read(move |c| {
                                let w: bool = c.query_row(
                                    "SELECT EXISTS(SELECT 1 FROM dnssec_queue WHERE next_at > ?1 AND stamped = 1 AND waiting_upstream = 1)
                                         OR EXISTS(SELECT 1 FROM crosscheck_queue WHERE next_at > ?1 AND stamped = 1 AND waiting_route = 1)",
                                    [&check_now],
                                    |r| r.get(0),
                                )?;
                                Ok::<_, anyhow::Error>(w)
                            })
                            .await
                            .unwrap_or(true);
                        if has_waiting {
                            if let Err(e) = st
                                .db
                                .write(move |c| {
                                    let tx = c.transaction()?;
                                    tx.execute(
                                        "UPDATE dnssec_queue SET next_at = ?1 WHERE next_at > ?1 AND stamped = 1 AND waiting_upstream = 1",
                                        [&now_s],
                                    )?;
                                    tx.execute(
                                        "UPDATE crosscheck_queue SET next_at = ?1, waiting_route = 0 WHERE next_at > ?1 AND stamped = 1 AND waiting_route = 1",
                                        [&now_s],
                                    )?;
                                    tx.commit()?;
                                    Ok::<_, anyhow::Error>(())
                                })
                                .await
                            {
                                tracing::debug!(error = %format!("{e:#}"), "advancing waiting DNSSEC items after route change failed");
                            }
                            st.dnssec.wake();
                            st.dnssec.crosscheck.wake();
                        }
                    }
                }
            }
        });
    }
    // Queue gauges every 30 s; `dnssec_unavailable` every minute.
    let st = state.clone();
    tokio::spawn(async move {
        let mut last_unavailable: Option<tokio::time::Instant> = None;
        loop {
            let due = last_unavailable.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
            #[cfg(feature = "testkit")]
            let due = due && !st.dnssec.paused.load(Ordering::Relaxed);
            if due {
                last_unavailable = Some(tokio::time::Instant::now());
                if let Err(e) = unavailable_check(&st).await {
                    tracing::warn!(error = %format!("{e:#}"), "dnssec_unavailable check failed");
                }
            }
            tokio::select! {
                _ = st.shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    });
}

/// One metric increment: (name, labels, event time in ms, n).
type Count = (String, crate::metrics::Labels, i64, f64);

fn coverage(edge: &str, class: &str, outcome: &str, ts_ms: i64, n: f64) -> Count {
    (
        "dnssec_coverage".into(),
        crate::metrics::labels(edge, &[("class", class), ("outcome", outcome)]),
        ts_ms,
        n,
    )
}

/// The coverage counts of an item's records under `class` (`outcome` for class `fallback`).
fn coverage_of(ctx: &Context, class: &str, outcome: &str) -> Vec<Count> {
    let mut out = Vec::new();
    for (edge, bins) in &ctx.cov {
        for (bin, n) in bins {
            out.push(coverage(edge, class, outcome, *bin, *n as f64));
        }
    }
    out
}

/// The record's device, else its client address.
fn client_of(r: &Rec) -> String {
    r.device.clone().unwrap_or_else(|| r.client_ip.clone())
}

/// A batch's DNSSEC and cross-check candidates, classified ([`classify`]) and ready for the
/// analysis transaction ([`Candidates::admit_in`]).
pub(crate) struct Candidates {
    rows: Vec<(Rec, Class, Option<Vec<std::net::IpAddr>>)>,
    cx: AdmitCtx,
    /// The validation queue's cap.
    cap: i64,
}

/// Classifies the DNSSEC and cross-check candidates among `recs`, records the analysis just
/// passed over. Reads only, so the writer isn't held for it.
pub(crate) async fn classify(
    state: &SharedState,
    recs: impl Iterator<Item = &Rec>,
) -> anyhow::Result<Candidates> {
    let relevant: Vec<Rec> = recs
        .filter(|r| r.decision == "allow" || r.decision == "servfail")
        .map(|r| {
            let mut r = r.clone();
            // The root as log text spells it (issue #138): both spellings share one check.
            if r.qname == "." {
                r.qname.clear();
            }
            r
        })
        .collect();
    let settings = state.settings();
    let model = state.analysis.model(state).await?;
    let group = Some(model.settings.dnssec.group.clone());
    let rows = if relevant.is_empty() {
        Vec::new()
    } else {
        let st = state.clone();
        let enabled = settings.dnssec.audit.enabled;
        let cc = settings.crosscheck.clone();
        // The upstreams' block page addresses (#12: each upstream's, its preset's or its own).
        let block_page = state.config.refs().block_page_ips.clone();
        // On a read connection (published config parts; the cross-check's scope check).
        state
            .db
            .read(move |c| {
                let current = Arc::new(candidate::ConfigParts::from_model(&model));
                let mut out = Vec::with_capacity(relevant.len());
                for r in relevant {
                    let short = candidate::config_short(&r);
                    let parts = st
                        .dnssec
                        .parts
                        .get(c, &r.edge, &short)?
                        .unwrap_or_else(|| current.clone());
                    let class = candidate::classify(&r, &parts, enabled, &block_page);
                    let sink = if cc.enabled && cc.sinkhole && cc.group.is_some() {
                        crosscheck::sinkhole_candidate(c, &st.entries, &model, &parts, &r, &block_page)?
                    } else {
                        None
                    };
                    out.push((r, class, sink));
                }
                Ok::<_, anyhow::Error>(out)
            })
            .await?
    };
    let now = state.clock.now();
    // The dedupe windows and the items' stamps need the wall clock: while it isn't synchronised,
    // no result is reused by its time and new items wait for their stamps.
    let synced = state.clock.synced();
    let window = settings.dnssec.dedupe_window.as_duration();
    let cc_window = settings.crosscheck.dedupe_window.as_duration();
    Ok(Candidates {
        rows,
        cx: AdmitCtx {
            alerts: state.alerts.clone(),
            group,
            now,
            now_s: crate::util::ts(&now),
            dedupe_from: synced.then(|| crate::util::ts(&crate::util::window_start(now, window))),
            cc_from: synced.then(|| crate::util::ts(&crate::util::window_start(now, cc_window))),
            cc_negative: settings.crosscheck.enabled
                && settings.crosscheck.negative
                && settings.crosscheck.group.is_some(),
        },
        cap: state.dnssec.queue_cap(),
    })
}

impl Candidates {
    /// Admits the candidates in `tx`, the transaction that moves the analysis progress past their
    /// records: so each record is admitted, counted and joined once, whatever stops or fails.
    pub(crate) fn admit_in(&self, tx: &rusqlite::Transaction<'_>) -> anyhow::Result<Admitting> {
        let mut acc = Admitting::default();
        if self.rows.is_empty() {
            return Ok(acc);
        }
        acc.sizes = queue::Sizes::load(tx, self.cap)?;
        acc.cc_sizes = crosscheck::Sizes::load(tx)?;
        for (r, class, sink) in &self.rows {
            admit_record(tx, &self.cx, r, class, sink.as_deref(), &mut acc)?;
        }
        acc.unstamped = acc.queued && self.cx.dedupe_from.is_none();
        Ok(acc)
    }
}

impl Admitting {
    /// Notes what was admitted for the UI, on the writer right after the commit (`web::events`
    /// module docs).
    pub(crate) fn committed(
        &self,
        alerts: &crate::alerts::Alerts,
        coalesced: &crate::web::events::Coalesced,
    ) {
        alerts.committed(&self.ch);
        coalesced.dnssec_queued(&self.newly);
    }

    /// Starts what the admitted records wait for, once their transaction committed.
    pub(crate) fn start(self, state: &SharedState) {
        if self.unstamped {
            // Set after the commit: a re-stamp that ran meanwhile didn't see these items.
            state.dnssec.unstamped.store(true, Ordering::SeqCst);
        }
        state.alerts.announce(self.ch);
        start_evidence(state, self.new_alerts);
        if self.queued {
            state.dnssec.wake();
            state.dnssec.crosscheck.wake();
        }
    }
}

/// What every record of an admitted batch shares ([`Candidates`]).
struct AdmitCtx {
    alerts: crate::alerts::Alerts,
    group: Option<String>,
    now: Timestamp,
    now_s: String,
    /// Where the dedupe windows start; `None` while the wall clock isn't synchronised.
    dedupe_from: Option<String>,
    cc_from: Option<String>,
    /// The negative cross-check is on (`crosscheck.enabled`, `.negative` and a group).
    cc_negative: bool,
}

/// What admitting a batch gathers in its transaction ([`Candidates::admit_in`]).
#[derive(Default)]
#[must_use = "its counts go into the transaction; after the commit, call `committed` and `start`"]
pub(crate) struct Admitting {
    sizes: queue::Sizes,
    cc_sizes: crosscheck::Sizes,
    /// The records' metric increments, for the transaction's outbox row.
    pub(crate) counts: Vec<Count>,
    /// Whether an item was queued (the validators and the cross-check wake).
    queued: bool,
    /// Whether items were queued without a stamp ([`restamp`]).
    unstamped: bool,
    /// Items newly queued for validation and for the cross-check, and records joining a queued
    /// validation (the `dnssec_queued` UI event, api.md §7).
    newly: QueueChanges,
    ch: Changes,
    new_alerts: Vec<(i64, String)>,
}

/// Admits one record of a batch: its count, then its validation and cross-check items.
fn admit_record(
    tx: &rusqlite::Transaction<'_>,
    cx: &AdmitCtx,
    r: &Rec,
    class: &Class,
    sink: Option<&[std::net::IpAddr]>,
    acc: &mut Admitting,
) -> anyhow::Result<()> {
    let ts_ms = r.time().map(|t| t.as_millisecond()).unwrap_or(0);
    acc.counts.push((
        "dnssec_answers".into(),
        crate::metrics::labels(&r.edge, &[]),
        ts_ms,
        1.0,
    ));
    let up = candidate::upstream_of(r);
    let rec = RecRef {
        edge: r.edge.clone(),
        boot: r.boot.clone(),
        seq: r.seq,
        ts: r.ts.clone(),
        client: client_of(r),
        group: up.as_ref().and_then(|u| u.group.clone()),
        profile: r.profile.clone(),
        answered: up.as_ref().and_then(candidate::UpstreamRef::answered),
    };
    let kind = match class {
        Class::NotAnswer => return Ok(()),
        Class::Unchecked(cls) => {
            acc.counts.push(coverage(&r.edge, cls, "", ts_ms, 1.0));
            // No validation finds it unsigned, but it is what the negative cross-check is about.
            if *cls == candidate::UPSTREAM_BLOCKED
                && cx.cc_negative
                && candidate::negative_candidate(&r.rcode, &r.qtype, candidate::nodata(r))
            {
                admit_crosscheck(tx, cx, r, crosscheck::Check::Negative, &[], &rec, acc)?;
            }
            None
        }
        Class::Answer => Some(Kind::Answer),
        Class::Fallback => Some(Kind::Fallback),
    };
    if let Some(kind) = kind {
        admit_validation(tx, cx, r, kind, &rec, ts_ms, acc)?;
    }
    if let Some(addrs) = sink {
        admit_crosscheck(tx, cx, r, crosscheck::Check::Sinkhole, addrs, &rec, acc)?;
    }
    Ok(())
}

/// Queues a record's validation, joins a queued one, or counts a known result (a Bogus one joins
/// its alert).
fn admit_validation(
    tx: &rusqlite::Transaction<'_>,
    cx: &AdmitCtx,
    r: &Rec,
    kind: Kind,
    rec: &RecRef,
    ts_ms: i64,
    acc: &mut Admitting,
) -> anyhow::Result<()> {
    let answer = kind == Kind::Answer;
    let a = Admit {
        kind,
        answer_id: r.answer_id.as_deref().filter(|_| answer),
        received_at: r.received_at.as_deref().filter(|_| answer),
        wire: r.answer_wire.as_deref().filter(|_| answer),
        qname: &r.qname,
        qtype: &r.qtype,
        rcode: &r.rcode,
        nodata: candidate::nodata(r),
        rec: rec.clone(),
        ts_ms,
    };
    match queue::admit_in(tx, &a, &cx.now_s, cx.dedupe_from.as_deref(), &mut acc.sizes)? {
        Admitted::Queued => {
            acc.queued = true;
            acc.newly.validation += 1;
        }
        Admitted::Joined => acc.newly.joined += 1,
        Admitted::Known(o, fallback, id) => {
            if fallback {
                acc.counts
                    .push(coverage(&r.edge, "fallback", o.as_str(), ts_ms, 1.0));
            } else {
                acc.counts.push(coverage(&r.edge, o.as_str(), "", ts_ms, 1.0));
            }
            // A record that takes a known Insecure result still owes its own negative cross-check
            // (issue #138): the result's check came from the records it had, and a fallback
            // result is shared by every rcode of (qname, qtype). The cross-check's dedupe window
            // keeps one check per name.
            if o == Outcome::Insecure
                && cx.cc_negative
                && candidate::negative_candidate(&r.rcode, &r.qtype, candidate::nodata(r))
            {
                admit_crosscheck(tx, cx, r, crosscheck::Check::Negative, &[], rec, acc)?;
            }
            if o == Outcome::Bogus
                && let Some(n) = join_bogus_in(
                    &cx.alerts,
                    tx,
                    id,
                    &r.qname,
                    &r.qtype,
                    kind,
                    rec,
                    cx.group.as_deref(),
                    &mut acc.ch,
                )?
            {
                acc.new_alerts.push(n);
            }
        }
        Admitted::Dropped => {
            acc.counts.push(coverage(&r.edge, "dropped", "", ts_ms, 1.0));
            acc.counts
                .push(crate::queues::DropReason::Full.metric("dnssec", cx.now, 1.0));
            acc.counts.push((
                "dnssec_dropped".into(),
                crate::metrics::labels("", &[("reason", "full")]),
                cx.now.as_millisecond(),
                1.0,
            ));
        }
    }
    Ok(())
}

/// Queues a record's cross-check: a negative answer (one that took a known Insecure result) or a
/// sinkhole address.
fn admit_crosscheck(
    tx: &rusqlite::Transaction<'_>,
    cx: &AdmitCtx,
    r: &Rec,
    check: crosscheck::Check,
    addrs: &[std::net::IpAddr],
    rec: &RecRef,
    acc: &mut Admitting,
) -> anyhow::Result<()> {
    let res = crosscheck::admit_in(
        tx,
        &crosscheck::Flag {
            check,
            qname: &r.qname,
            qtype: &r.qtype,
            rcode: &r.rcode,
            addrs: addrs.to_vec(),
            rec: rec.clone(),
            carried: None,
        },
        &cx.now_s,
        cx.cc_from.as_deref(),
        &mut acc.cc_sizes,
    )?;
    if res == crosscheck::Admitted::Queued {
        acc.queued = true;
        acc.newly.crosscheck += 1;
    }
    if res == crosscheck::Admitted::Dropped {
        acc.counts
            .push(crosscheck::count(check.as_str(), "dropped", cx.now));
        acc.counts
            .push(crate::queues::DropReason::Full.metric("crosscheck", cx.now, 1.0));
    }
    Ok(())
}

/// Starts (or resumes) the evidence capture of `dnssec_bogus` alerts just raised: their rules
/// went in with the raise.
fn start_evidence(state: &SharedState, alerts: Vec<(i64, String)>) {
    for (id, zone) in alerts {
        let st = state.clone();
        tokio::spawn(async move {
            let rule = crate::logs::evidence::EvidenceRule {
                domain: zone,
                ..Default::default()
            };
            if let Err(e) = crate::logs::evidence::start(&st, id, rule).await {
                tracing::warn!(error = %format!("{e:#}"), alert = id, "dnssec_bogus evidence capture failed to start");
            }
        });
    }
}

/// Moves queued metric increments to metrics.db (README §2 Restarts: they were queued with the
/// effects that produced them; what fails here waits for the next flush).
async fn flush_counts(state: &SharedState) {
    if let Err(e) = crate::metrics::outbox::flush(state).await {
        tracing::warn!(error = %format!("{e:#}"), "DNSSEC counts wait in the metric outbox");
    }
}

/// Stamps the items admitted while the wall clock wasn't synchronised (README §2 Clocks), once it
/// is: before their age, their due time or `dnssec_unavailable` is decided by those stamps.
async fn restamp(state: &SharedState) -> anyhow::Result<()> {
    if !state.clock.synced() || !state.dnssec.unstamped.swap(false, Ordering::SeqCst) {
        return Ok(());
    }
    let coalesced = state.events.coalesced().clone();
    let clock = state.clock.clone();
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let now = clock.now();
            let wrong_after = clock.wrong_after();
            let n =
                queue::restamp_in(&tx, now, wrong_after)? + crosscheck::restamp_in(&tx, now, wrong_after)?;
            tx.commit()?;
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.dnssec_queued(&QueueChanges {
                stamped: u64::try_from(n).unwrap_or(u64::MAX),
                ..QueueChanges::default()
            });
            Ok::<_, anyhow::Error>(n)
        })
        .await;
    match r {
        Ok(n) => {
            if n > 0 {
                tracing::info!(
                    items = n,
                    "DNSSEC and cross-check items dated by a wrong clock are stamped now"
                );
            }
            Ok(())
        }
        Err(e) => {
            state.dnssec.unstamped.store(true, Ordering::SeqCst);
            Err(e)
        }
    }
}

/// One turn: drops items past the retention window, then validates the due items. Both wait
/// until the wall clock is synchronised: signatures are checked against it, and a drop by age can't
/// be undone. Validation also waits while the clock may be wrong after a step
/// ([`crate::clock::Clock::just_stepped`]), or every signature could look expired.
pub async fn turn(state: &SharedState) -> anyhow::Result<usize> {
    let settings = state.settings();
    let _turn = state.dnssec.turn.lock().await;
    state.dnssec.limiter.set_rate(settings.dnssec.max_per_minute);
    if !state.clock.synced() {
        return Ok(0);
    }
    restamp(state).await?;
    drop_old(state).await?;
    if !settings.dnssec.audit.enabled || state.clock.just_stepped() || state.scheduler.light.is_full() {
        return Ok(0);
    }
    let Some(shared) = state.dnssec.shared(&state.clock) else {
        return Ok(0);
    };
    let now_s = state.clock.now_ts();
    let limit = turn_items(settings.dnssec.max_per_minute);
    // Items that wait for a member already stay as they are until one may be reachable: to put each off again
    // would write a long queue over and over.
    let reachable = shared.resolver.available().await;
    let items = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(queue::due(c, &now_s, limit, reachable)?))
        .await?;
    if items.is_empty() {
        return Ok(0);
    }
    // A logged answer can still validate from the memo or cached chain while no member of the
    // audit's group is reachable. Fall-backs need a reachable member.
    let items = if !reachable && items.iter().any(|it| it.kind != Kind::Answer) {
        let (held, ready): (Vec<_>, Vec<_>) = items.into_iter().partition(|it| it.kind != Kind::Answer);
        let held = held
            .into_iter()
            .map(|it| {
                (
                    it,
                    Verdict {
                        unreachable: true,
                        ..Verdict::default()
                    },
                )
            })
            .collect();
        apply(state, held).await?;
        if ready.is_empty() {
            return Ok(0);
        }
        ready
    } else {
        items
    };
    let st = state.clone();
    let Ok(claim) = state.dnssec.batch.claim((), 1) else {
        return Ok(0);
    };
    let job = claim.spawn(&state.scheduler.light, &["dnssec"], move |_| async move {
        if !st.clock.synced() || !st.settings().dnssec.audit.enabled {
            return Ok(0);
        }
        // Results are stored as validations end, a few at a time (core.md §8); no validation
        // starts after the turn's budget, and the items left wait for the next turn.
        let started = tokio::time::Instant::now();
        let mut ended = futures_util::stream::iter(items)
            .take_while(move |_| std::future::ready(started.elapsed() < TURN_BUDGET))
            .map(|it| {
                let shared = shared.clone();
                let st = st.clone();
                async move {
                    if !st.clock.synced() || !st.settings().dnssec.audit.enabled {
                        return None;
                    }
                    let mut claim = st.dnssec.claims.claim(it.id, limit).ok()?;
                    claim.start();
                    let v = check(&st, &shared, &it).await;
                    // The clock stepped meanwhile: the item waits for a later turn.
                    (!st.clock.just_stepped()).then_some((it, v, claim))
                }
            })
            .buffer_unordered(CONCURRENCY)
            .ready_chunks(CONCURRENCY);
        let mut n = 0;
        while let Some(results) = ended.next().await {
            let (results, claims): (Vec<_>, Vec<_>) = results
                .into_iter()
                .flatten()
                .map(|(item, verdict, claim)| ((item, verdict), claim))
                .unzip();
            n += results.len();
            apply(&st, results).await?;
            drop(claims);
        }
        Ok::<_, anyhow::Error>(n)
    });
    match job {
        Some(h) => h.await.map_err(|e| anyhow::anyhow!("dnssec job: {e}"))?,
        None => Ok(0),
    }
}

struct Validation;

impl crate::queues::ItemQueue for Validation {
    fn wake(state: &SharedState) -> &tokio::sync::Notify {
        &state.dnssec.claims.wake
    }
    async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
        #[cfg(feature = "testkit")]
        if state.dnssec.paused.load(Ordering::Relaxed) {
            return Ok(TICK);
        }
        turn(state).await?;
        Ok(TICK)
    }
}

/// Runs turns until no item is due (tests).
pub async fn drain(state: &SharedState) -> anyhow::Result<usize> {
    let mut total = 0;
    for _ in 0..100 {
        let n = turn(state).await?;
        total += n;
        if n == 0 {
            break;
        }
    }
    Ok(total)
}

fn epoch(ts: Option<&str>, now: Timestamp) -> u64 {
    ts.and_then(crate::util::parse_ts)
        .map(|t| u64::try_from(t.as_second()).unwrap_or(0))
        .unwrap_or_else(|| u64::try_from(now.as_second()).unwrap_or(0))
}

/// Validates one item.
async fn check(state: &AppState, shared: &Shared, it: &Item) -> Verdict {
    let (Some(qname), Some(qtype)) = (
        validator::parse_name(&it.qname),
        validator::parse_qtype(&it.qtype),
    ) else {
        return Verdict {
            outcome: Some(Outcome::Indeterminate),
            proof: Some("the name or type can't be queried".into()),
            unaskable: true,
            ..Verdict::default()
        };
    };
    let query = validator::question(&qname, qtype);
    match (it.kind, &it.wire, &it.answer_id) {
        (Kind::Answer, Some(wire), Some(id)) => {
            let now = u64::try_from(state.clock.now().as_second()).unwrap_or(0);
            // An edge whose clock was ahead as well dated it ahead.
            let t = epoch(it.received_at.as_deref(), state.clock.now()).min(now);
            if let Some(v) = state.dnssec.memo.get(id, t, now) {
                return v;
            }
            let v = validator::validate_logged(shared, query, wire, t).await;
            state.dnssec.memo.put(id, &v);
            v
        }
        _ => {
            let t = u64::try_from(state.clock.now().as_second()).unwrap_or(0);
            validator::validate(shared, Subject::Fallback { query }, t).await
        }
    }
}

/// Applies a turn's verdicts.
async fn apply(state: &SharedState, results: Vec<(Item, Verdict)>) -> anyhow::Result<()> {
    let model = state.analysis.model(state).await?;
    let group = Some(model.settings.dnssec.group.clone());
    let now = state.clock.now();
    let settings = state.settings();
    let cc = settings.crosscheck.clone();
    let cc_from = crate::util::ts(&crate::util::window_start(now, cc.dedupe_window.as_duration()));
    let total_bytes = u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024;
    let alerts = state.alerts.clone();
    let st = state.clone();
    let (new_alerts, ch) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let cx = ApplyCtx {
                alerts: &alerts,
                capture: &st.analysis.capture,
                group: group.as_deref(),
                now,
                now_s: crate::util::ts(&now),
                cc: &cc,
                cc_from: &cc_from,
                total_bytes,
            };
            let mut acc = Applying {
                cc_sizes: crosscheck::Sizes::load(&tx)?,
                ch: Changes::default(),
                counts: Vec::new(),
                stored: BTreeMap::new(),
                new_alerts: Vec::new(),
                changed: QueueChanges::default(),
            };
            for (it, v) in &results {
                apply_one(&tx, &cx, it, v, &mut acc)?;
            }
            // The counts commit with the results (README §2 Restarts).
            crate::metrics::outbox::queue_in(&tx, &acc.counts, &st.clock, &st.metrics.outbox)?;
            tx.commit()?;
            alerts.committed(&acc.ch);
            // On the writer, right after the commit (`web::events` module docs).
            st.events.coalesced().dnssec(&acc.stored);
            st.events.coalesced().dnssec_queued(&acc.changed);
            Ok::<_, anyhow::Error>((acc.new_alerts, acc.ch))
        })
        .await?;
    state.alerts.announce(ch);
    flush_counts(state).await;
    start_evidence(state, new_alerts);
    state.dnssec.crosscheck.wake();
    Ok(())
}

/// What every verdict of a batch is applied with ([`apply`]).
struct ApplyCtx<'a> {
    alerts: &'a crate::alerts::Alerts,
    capture: &'a crate::logs::evidence::Capture,
    group: Option<&'a str>,
    now: Timestamp,
    now_s: String,
    cc: &'a crate::settings::Crosscheck,
    cc_from: &'a str,
    total_bytes: u64,
}

/// What applying a batch gathers in its transaction ([`apply`]).
struct Applying {
    cc_sizes: crosscheck::Sizes,
    ch: Changes,
    counts: Vec<Count>,
    /// Results stored, by outcome (the `dnssec` UI event, api.md §7).
    stored: BTreeMap<String, u64>,
    new_alerts: Vec<(i64, String)>,
    /// Items rescheduled, and negative cross-checks newly queued (the `dnssec_queued` UI event,
    /// api.md §7: the queue view changes without a result).
    changed: QueueChanges,
}

/// Applies one verdict: its item waits for an unreachable resolver, is retried, or its result is
/// stored.
fn apply_one(
    tx: &rusqlite::Transaction<'_>,
    cx: &ApplyCtx<'_>,
    it: &Item,
    v: &Verdict,
    acc: &mut Applying,
) -> anyhow::Result<()> {
    let fallback = it.kind != Kind::Answer;
    if fallback && !v.unreachable {
        acc.counts.push((
            "dnssec_fallback".into(),
            crate::metrics::Labels::new(),
            cx.now.as_millisecond(),
            1.0,
        ));
    }
    if v.unreachable {
        let next =
            crate::util::ts(&(cx.now + jiff::SignedDuration::try_from(WAIT_UNREACHABLE).unwrap_or_default()));
        // Its `next_at` moves on, which `GET dnssec/queue` shows and orders by: a change of the
        // queue view (counted only when the item is still queued).
        if queue::reschedule_in(tx, it.id, it.attempts, &next, true)? {
            acc.changed.waiting += 1;
        }
        return Ok(());
    }
    // A resolver may answer with nothing for keys that are there, or with a signature that has just ended, so a
    // logged answer that is Bogus for that is checked once more before it raises an alert. Core's own query
    // would get another answer then.
    let retry = v.retry() || v.chain_unfit && it.attempts == 0 && it.kind == Kind::Answer;
    let attempts = it.attempts + i64::from(retry);
    if retry
        && crate::queues::RetryBudget(MAX_ATTEMPTS)
            .after_failure(it.attempts)
            .is_ok()
    {
        let next = crate::util::ts(
            &(cx.now + jiff::SignedDuration::try_from(backoff(attempts)).unwrap_or_default()),
        );
        if queue::reschedule_in(tx, it.id, attempts, &next, false)? {
            acc.changed.retried += 1;
        }
        return Ok(());
    }
    store_result(tx, cx, it, v, attempts, acc)
}

/// Stores a verdict's result: its counts, a Bogus one's alert and evidence, and an Insecure one's
/// negative cross-check.
fn store_result(
    tx: &rusqlite::Transaction<'_>,
    cx: &ApplyCtx<'_>,
    it: &Item,
    v: &Verdict,
    attempts: i64,
    acc: &mut Applying,
) -> anyhow::Result<()> {
    // A failed request or a stale fallback answer leaves the verdict inconclusive whatever hickory
    // judged, once its retries run out: hickory proves a component whose DS, NS or DNSKEY lookup
    // failed Bogus (`ProofErrorKind::Net`), so a Bogus verdict beside a failed request can't be
    // told from one the failure caused, even when another component's proof failed on its own.
    // A transient failure clears on a later attempt, which stores the definitive verdict.
    let outcome = if v.stale || v.failed.is_some() {
        Outcome::Indeterminate
    } else {
        v.outcome.unwrap_or(Outcome::Indeterminate)
    };
    // The group the verdict's queries went to, from the members that answered them (an edit of
    // `dnssec.group` while it ran never relabels it); the setting when none was asked (everything
    // came from the logged wire or the memo).
    let group = v
        .answered
        .first()
        .map(|a| a.group.clone())
        .or_else(|| cx.group.map(str::to_string));
    // The edges, clients and groups come from the item's context as it stands now, so records
    // that joined while it was checked are listed too, as in its counts and alert.
    let detail = |ctx: &Context| {
        json!({
            "kind": it.kind.as_str(),
            // An EDE and a broken zone are a Bogus result's; an inconclusive one names the request
            // that failed or the stale answer.
            "ede": v.ede.filter(|_| outcome == Outcome::Bogus),
            "proof": v
                .failed
                .as_deref()
                .or(v.stale.then_some("a stale answer (EDE 3 or 19)"))
                .or(v.proof.as_deref()),
            "zone": v.zone.as_deref().filter(|_| outcome == Outcome::Bogus),
            "group": group,
            "answered_by": v.answered,
            "rcode": v.rcode,
            "attempts": attempts,
            "requests": v.requests,
            "reused": v.reused,
            "edges": ctx.edges,
            "clients": ctx.clients,
            "groups": ctx.groups,
        })
    };
    let Some(ctx) = queue::finish_in(tx, it, outcome, detail, &cx.now_s)? else {
        return Ok(());
    };
    *acc.stored.entry(outcome.as_str().to_string()).or_insert(0) += 1;
    acc.counts.push((
        "dnssec_results".into(),
        crate::metrics::labels("", &[("outcome", outcome.as_str())]),
        cx.now.as_millisecond(),
        1.0,
    ));
    if it.kind != Kind::Answer {
        acc.counts.extend(coverage_of(&ctx, "fallback", outcome.as_str()));
    } else {
        acc.counts.extend(coverage_of(&ctx, outcome.as_str(), ""));
    }
    if outcome == Outcome::Bogus {
        let by = Validator {
            group: group.as_deref(),
            answered: &v.answered,
        };
        if let Some(id) = raise_bogus_in(cx.alerts, tx, it, v, &ctx, &by, &mut acc.ch)? {
            acc.new_alerts.push(id);
        }
        let key = bogus_key(&bogus_zone(&it.qname, v.zone.as_deref()));
        add_chain_evidence_in(cx.capture, tx, &key, v, cx.total_bytes)?;
    }
    // The negative cross-check takes the item's records whose Insecure answer looks like an
    // upstream blocking the name.
    if outcome == Outcome::Insecure
        && cx.cc.enabled
        && cx.cc.negative
        && cx.cc.group.is_some()
        && let Some(negative) = &ctx.negative
    {
        let res = crosscheck::admit_negative_in(tx, it, negative, &cx.now_s, cx.cc_from, &mut acc.cc_sizes)?;
        if res == crosscheck::Admitted::Dropped {
            acc.counts.push(crosscheck::count("negative", "dropped", cx.now));
            acc.counts
                .push(crate::queues::DropReason::Full.metric("crosscheck", cx.now, 1.0));
        }
        if res == crosscheck::Admitted::Queued {
            acc.changed.crosscheck += 1;
        }
    }
    Ok(())
}

/// The zone a Bogus verdict keys on: the broken zone, else the name; the root is `.`.
fn bogus_zone(qname: &str, zone: Option<&str>) -> String {
    validator::zone_text(zone.unwrap_or(qname))
}

fn bogus_key(zone: &str) -> String {
    format!("dnssec_bogus:{zone}")
}

/// The text of an RFC 8914 code. Core gives code 9 also for keys of a size it can't check.
pub fn ede_text(code: u16) -> &'static str {
    match code {
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing, or a key too short to check",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        _ => "Other",
    }
}

/// Adds what `ctx` gathered to the alert's entry for (`qname`, `qtype`), or a new entry while
/// the alert lists fewer than [`MAX_ALERT_NAMES`]: its edges, clients and groups, and who
/// resolved it (each edge and client with its own group).
fn merge_name(names: &mut Vec<Value>, qname: &str, qtype: &str, kind: Kind, ctx: &Context) {
    let uses: Vec<Value> = ctx
        .records
        .iter()
        .map(|r| json!({"edge": r.edge, "client": r.client, "group": r.group}))
        .collect();
    let Some(i) = position_of(names, qname, qtype) else {
        if names.len() >= MAX_ALERT_NAMES {
            return;
        }
        names.push(json!({
            "name": qname,
            "qtype": qtype,
            "kind": kind.as_str(),
            "edges": ctx.edges,
            "clients": ctx.clients,
            "groups": ctx.groups,
            "resolved_by": uses,
        }));
        return;
    };
    let Some(o) = names.get_mut(i).and_then(Value::as_object_mut) else {
        return;
    };
    for (field, add) in [
        ("edges", &ctx.edges),
        ("clients", &ctx.clients),
        ("groups", &ctx.groups),
    ] {
        let mut list: Vec<Value> = o
            .get(field)
            .and_then(|x| x.as_array().cloned())
            .unwrap_or_default();
        for a in add {
            let a = Value::String(a.clone());
            if list.len() < queue::MAX_NAMED && !list.contains(&a) {
                list.push(a);
            }
        }
        o.insert(field.into(), Value::Array(list));
    }
    let mut list = o
        .get("resolved_by")
        .and_then(|x| x.as_array().cloned())
        .unwrap_or_default();
    for u in uses {
        if list.len() < 50 && !list.contains(&u) {
            list.push(u);
        }
    }
    o.insert("resolved_by".into(), Value::Array(list));
}

/// Where the alert's names list (`qname`, `qtype`).
fn position_of(names: &[Value], qname: &str, qtype: &str) -> Option<usize> {
    names.iter().position(|n| {
        n.get("name").and_then(Value::as_str) == Some(qname)
            && n.get("qtype").and_then(Value::as_str) == Some(qtype)
    })
}

/// Fills in what a `dnssec_bogus` alert's details `d` list: the names and edges of `old`, its details
/// so far, with what `ctx` gathered for (`qname`, `qtype`) added ([`merge_name`]). The names stay
/// within the size of an alert's details ([`MAX_DETAILS`]), which would replace them all past it: a
/// name whose addition doesn't fit keeps what it had, marked `incomplete`, and a new one is left out.
/// `names_left_out` counts the times a name was left out: for each result (`new_result`: this is one)
/// it wasn't listed for, and when it had to go for the rest of the details to fit. A name listed after
/// that is `incomplete` too, since it may be one of them. The edges are all named, those
/// of names left out too. Returns the edges.
fn list_name(
    d: &mut serde_json::Map<String, Value>,
    old: &Value,
    (qname, qtype, kind): (&str, &str, Kind),
    ctx: &Context,
    new_result: bool,
) -> Vec<String> {
    let listed = |field: &str| {
        old.get(field)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut edges: Vec<String> = listed("edges")
        .iter()
        .filter_map(|e| e.as_str().map(str::to_string))
        .chain(ctx.edges.iter().cloned())
        .collect();
    edges.sort();
    edges.dedup();
    d.insert("edges".into(), json!(edges));
    let mut left_out = old.get("names_left_out").and_then(Value::as_u64).unwrap_or(0);
    let mut fits = |names: &[Value], left_out: u64| {
        d.insert("names".into(), json!(names));
        if left_out > 0 {
            d.insert("names_left_out".into(), json!(left_out));
        }
        serde_json::to_string(&*d).is_ok_and(|s| s.len() <= MAX_DETAILS)
    };
    let before = listed("names");
    let mut names = before.clone();
    merge_name(&mut names, qname, qtype, kind, ctx);
    if left_out > 0
        && names.len() > before.len()
        && let Some(o) = names.last_mut().and_then(Value::as_object_mut)
    {
        o.insert("incomplete".into(), json!(true));
    }
    if !fits(&names, left_out) {
        names = before;
        if let Some(o) = position_of(&names, qname, qtype)
            .and_then(|i| names.get_mut(i))
            .and_then(Value::as_object_mut)
        {
            o.insert("incomplete".into(), json!(true));
        }
    }
    if new_result && position_of(&names, qname, qtype).is_none() {
        left_out += 1;
    }
    // The rest of the details can take more than it did.
    while !fits(&names, left_out) && names.pop().is_some() {
        left_out += 1;
    }
    edges
}

/// A record that takes a known Bogus result (core.md §8: "a record that shares another's check
/// takes that check's result") joins that result's `dnssec_bogus` alert: its edge, client and
/// upstream group go under the name, as when a record joins a queued item, so the alert names
/// every client that resolved the name. An open alert isn't raised again (the verdict isn't new);
/// a resolved one is (core.md §9 Dedupe: the same key reopens a resolved alert), and a deleted
/// one is raised anew, from the result's verdict. Returns the alert's id and zone when its
/// evidence capture should start.
#[expect(
    clippy::too_many_arguments,
    reason = "one Bogus result joined to its alert in the caller's transaction"
)]
fn join_bogus_in(
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    result_id: i64,
    qname: &str,
    qtype: &str,
    kind: Kind,
    rec: &RecRef,
    group: Option<&str>,
    ch: &mut Changes,
) -> anyhow::Result<Option<(i64, String)>> {
    let Some(detail) = queue::result_detail_in(tx, result_id)? else {
        return Ok(None);
    };
    let zone = bogus_zone(qname, detail.get("zone").and_then(Value::as_str));
    let key = bogus_key(&zone);
    let old: Option<(String, String)> = tx
        .query_row(
            "SELECT details_json, state FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let mut ctx = Context::default();
    ctx.join(rec, 0);
    match old {
        Some((details, state)) if state == "open" => {
            let Ok(old) = serde_json::from_str::<Value>(&details) else {
                return Ok(None);
            };
            let mut details = old.clone();
            let Some(d) = details.as_object_mut().filter(|d| d.contains_key("names")) else {
                return Ok(None); // a truncated alert keeps what it has
            };
            let edges = list_name(d, &old, (qname, qtype, kind), &ctx, false);
            if details != old {
                alerts.update_details_in(tx, &key, &details, &edges, ch)?;
            }
            Ok(None)
        }
        _ => {
            let ede = detail
                .get("ede")
                .and_then(Value::as_u64)
                .and_then(|e| u16::try_from(e).ok());
            let proof = detail.get("proof").and_then(Value::as_str).map(str::to_string);
            let group = detail.get("group").and_then(Value::as_str).or(group);
            let answered: Vec<validator::Answered> = detail
                .get("answered_by")
                .and_then(|a| serde_json::from_value(a.clone()).ok())
                .unwrap_or_default();
            let by = Validator {
                group,
                answered: &answered,
            };
            let b = Bogus {
                zone,
                ede,
                proof,
                kind,
                qname,
                qtype,
            };
            raise_bogus_with(alerts, tx, &b, &ctx, &by, ch)
        }
    }
}

/// Who answered a verdict's queries: the audit's group and the members that answered (#72).
struct Validator<'a> {
    group: Option<&'a str>,
    answered: &'a [validator::Answered],
}

/// What a `dnssec_bogus` raise names about the verdict.
struct Bogus<'a> {
    zone: String,
    ede: Option<u16>,
    proof: Option<String>,
    kind: Kind,
    qname: &'a str,
    qtype: &'a str,
}

/// Raises `dnssec_bogus` for one Bogus verdict (one alert per broken zone; core.md §8, §9).
/// Returns the alert's id and zone when its evidence capture should start.
fn raise_bogus_in(
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    it: &Item,
    v: &Verdict,
    ctx: &Context,
    by: &Validator<'_>,
    ch: &mut Changes,
) -> anyhow::Result<Option<(i64, String)>> {
    let b = Bogus {
        zone: bogus_zone(&it.qname, v.zone.as_deref()),
        ede: v.ede,
        proof: v.proof.clone(),
        kind: it.kind,
        qname: &it.qname,
        qtype: &it.qtype,
    };
    raise_bogus_with(alerts, tx, &b, ctx, by, ch)
}

/// [`raise_bogus_in`] from the verdict's parts (a validation's, or a stored result's).
fn raise_bogus_with(
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    b: &Bogus<'_>,
    ctx: &Context,
    by: &Validator<'_>,
    ch: &mut Changes,
) -> anyhow::Result<Option<(i64, String)>> {
    let zone = b.zone.clone();
    let key = bogus_key(&zone);
    // The names the alert lists, with their edges and clients, each with its own group.
    let old: Option<String> = tx
        .query_row(
            "SELECT details_json FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |r| r.get(0),
        )
        .optional()?;
    let old: Value = old
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut details = json!({
        "zone": zone,
        "ede": b.ede,
        "ede_text": b.ede.map(ede_text),
        "proof": b.proof,
        "validator_group": by.group,
        // The members of the group that answered the chain and fallback queries the verdict
        // used, each with its route (#72).
        "validator_answered_by": by.answered,
        "check": if b.kind == Kind::Answer { "logged answer, with the chain from the validator group's view" } else { "the validator group's view (core's own query)" },
    });
    let edges = details
        .as_object_mut()
        .map(|d| list_name(d, &old, (b.qname, b.qtype, b.kind), ctx, true))
        .unwrap_or_default();
    let title = format!(
        "DNSSEC validation failed for {}{}",
        crate::util::sanitize_for_message(&zone, 128),
        b.ede
            .map(|c| format!(" (EDE {c} {})", ede_text(c)))
            .unwrap_or_default()
    );
    // The alert's `edge` (core.md §9 record) while one edge's records raised it, none once
    // several did; keyed on the zone, so it takes no per-edge share. The zones of one domain, any number,
    // share one.
    let domain = match zone.as_str() {
        "." => ".".to_string(),
        z => crate::psl::grouping_key(z),
    };
    let spec = RaiseSpec::new("dnssec_bogus", Severity::Critical, key, title, details)
        .quota(domain)
        .seen_on_edges(&edges);
    // The evidence rule (records under the zone) goes in with the raise (core.md §9).
    let rule = crate::logs::evidence::EvidenceRule {
        domain: zone.clone(),
        ..Default::default()
    };
    Ok(
        crate::logs::evidence::raise_security_with_rule_in(alerts, tx, &spec, &rule, ch)?
            .map(|id| (id, zone)),
    )
}

/// The most DNSKEY and DS answers an alert keeps as evidence: those of two verdicts
/// ([`validator::MAX_CHAIN_EVIDENCE`]). A zone's operator can change them with each query, and later ones
/// repeat what the first show.
const MAX_CHAIN_COPIES: i64 = 32;

/// Keeps the validator's DNSKEY and DS answers as the alert's evidence (source `validator`), at most
/// [`MAX_CHAIN_COPIES`], each charged to the shared evidence budget (`alerts.evidence_total_mib`).
fn add_chain_evidence_in(
    cap: &crate::logs::evidence::Capture,
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    v: &Verdict,
    total: u64,
) -> rusqlite::Result<()> {
    let Some(id): Option<i64> = tx
        .query_row("SELECT id FROM alerts WHERE dedupe_key = ?1", [key], |r| r.get(0))
        .optional()?
    else {
        return Ok(());
    };
    for a in &v.chain {
        let kept: i64 = tx.query_row(
            "SELECT count(*) FROM alert_evidence_answers WHERE alert_id = ?1 AND source = 'validator'",
            [id],
            |r| r.get(0),
        )?;
        if kept >= MAX_CHAIN_COPIES {
            break;
        }
        let aid = format!(
            "{}:{}:{}",
            a.qtype.to_ascii_lowercase(),
            a.qname.trim_end_matches('.'),
            &blake3::hash(&a.wire).to_hex()[..16]
        );
        if !cap.add_answer_in(tx, id, &aid, "validator", &a.wire, total)? {
            break;
        }
    }
    Ok(())
}

/// Drops items older than the retention window, counting their records `dropped` (the counts commit with
/// the drop). What waited while the clock may have been wrong after a step has an hour first to be checked:
/// if the clock was behind, all of it looks old.
async fn drop_old(state: &SharedState) -> anyhow::Result<()> {
    let window = state.settings().retention.short_term.as_duration();
    let now = state.clock.now();
    let resumed = state.clock.held_until();
    if resumed.is_some_and(|t| now < picket_api::time::saturating_add(t, jiff::SignedDuration::from_hours(1)))
    {
        return Ok(());
    }
    let cutoff = crate::queues::expiry_cutoff(&state.clock, window);
    let moved = state.metrics.outbox.clone();
    let clock = state.clock.clone();
    let coalesced = state.events.coalesced().clone();
    let dropped = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let items = queue::take_old_in(&tx, &cutoff, 1000)?;
            let mut counts: Vec<Count> = Vec::new();
            for it in &items {
                counts.extend(coverage_of(&it.ctx, "dropped", ""));
                counts.push(crate::queues::DropReason::TooOld.metric("dnssec", now, 1.0));
                counts.push((
                    "dnssec_dropped".into(),
                    crate::metrics::labels("", &[("reason", "too_old")]),
                    now.as_millisecond(),
                    1.0,
                ));
            }
            crate::metrics::outbox::queue_in(&tx, &counts, &clock, &moved)?;
            tx.commit()?;
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.dnssec_queued(&QueueChanges {
                dropped: u64::try_from(items.len()).unwrap_or(u64::MAX),
                ..QueueChanges::default()
            });
            Ok::<_, anyhow::Error>(items.len())
        })
        .await?;
    if dropped == 0 {
        return Ok(());
    }
    tracing::info!(
        items = dropped,
        "DNSSEC queue items past the retention window dropped"
    );
    flush_counts(state).await;
    Ok(())
}

/// `dnssec_unavailable`: candidates wait and none is validated. The condition holds since the
/// latest of core's start (nothing was validated while it was off), the last validation (a
/// Secure, Insecure or Bogus result; an Indeterminate one validated nothing) and the time from which two names have been waiting. One
/// name that keeps failing says nothing about the audit, unless it waits because no member of the
/// group is reachable: then its own admission counts. An open alert follows the group and the
/// count, and clears when the queue is empty, unless records may be missing
/// ([`crate::logs::room::may_miss`]), or answers are validated again. The check waits for a
/// synchronised clock: the stamps it compares are wall-clock times. It waits with the checks after the
/// clock stepped, and then gives them their time anew.
pub async fn unavailable_check(state: &SharedState) -> anyhow::Result<()> {
    if !state.clock.synced() || state.clock.just_stepped() {
        return Ok(());
    }
    // Items a wrong clock dated are stamped first: before it was synchronised, or while it ran ahead.
    let clock = state.clock.clone();
    let ahead = state
        .db
        .read(move |c| {
            let now = clock.now();
            let any = |queue: &str| {
                format!(
                    "EXISTS(SELECT 1 FROM {queue} WHERE ?1 <> '' AND {})",
                    queue::AHEAD
                )
            };
            let sql = format!("SELECT {} OR {}", any("dnssec_queue"), any("crosscheck_queue"));
            Ok::<_, anyhow::Error>(
                c.query_row(&sql, queue::ahead_params(now, clock.wrong_after()), |r| r.get(0))?,
            )
        })
        .await?;
    if ahead {
        state.dnssec.unstamped.store(true, Ordering::SeqCst);
    }
    restamp(state).await?;
    let enabled = state.settings().dnssec.audit.enabled;
    let clock = state.clock.clone();
    let (oldest, stuck, last) = state
        .db
        .read(move |c| {
            let oldest: Option<String> = c.query_row(
                "SELECT min(first_seen) FROM dnssec_queue WHERE stamped = 1",
                [],
                |r| r.get(0),
            )?;
            let unreachable: Option<String> = c.query_row(
                "SELECT min(first_seen) FROM dnssec_queue WHERE stamped = 1 AND waiting_upstream = 1",
                [],
                |r| r.get(0),
            )?;
            let second: Option<String> = c
                .query_row(
                    "SELECT min(first_seen) AS t FROM dnssec_queue WHERE stamped = 1
                      GROUP BY qname ORDER BY t LIMIT 1 OFFSET 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let last: Option<String> = c.query_row(
                "SELECT max(at) FROM dnssec_results WHERE outcome IN ('secure', 'insecure', 'bogus') AND at <= ?1",
                [crate::util::ts(&crate::clock::latest(clock.now()))],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((oldest, [unreachable, second], last))
        })
        .await?;
    let now = state.clock.now();
    let threshold = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::DNSSEC_UNAVAILABLE);
    let parse = |t: Option<String>| t.as_deref().and_then(crate::util::parse_ts);
    let last = parse(last);
    let validating =
        last.is_some_and(|l| std::time::Duration::try_from(now - l).unwrap_or_default() < threshold);
    // Nothing waits, but maybe because nothing came: that doesn't end an open alert.
    if enabled
        && oldest.is_none()
        && !validating
        && crate::logs::room::may_miss(state, threshold.max(std::time::Duration::from_secs(3600))).await
    {
        return Ok(());
    }
    let held: Option<Timestamp> = (enabled && oldest.is_some() && !validating).then(|| {
        // One name alone: not held yet, which doesn't clear an open alert either.
        let stuck = stuck.into_iter().filter_map(parse).min().unwrap_or(now);
        let started = state.edges.core_started_at(&state.clock);
        let resumed = state.clock.held_until().map_or(started, |t| t.min(now));
        stuck.max(started).max(last.unwrap_or(started)).max(resumed)
    });
    let waiting = state
        .db
        .read(|c| {
            let n: i64 = c.query_row("SELECT count(*) FROM dnssec_queue", [], |r| r.get(0))?;
            Ok::<_, anyhow::Error>(n)
        })
        .await?;
    // The audit's group and its members as core asks them (#72).
    let refs = state.config.refs();
    let (group, members): (Option<String>, Vec<Value>) = match refs.dnssec.as_ref() {
        Some(g) => (
            Some(g.id.clone()),
            g.members
                .iter()
                .map(|m| {
                    json!({
                        "upstream": m.upstream, "ip": m.server.ip, "port": m.server.port,
                        "tls_host": m.server.tls_host, "route": m.route(),
                    })
                })
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    let spec = RaiseSpec::new(
        "dnssec_unavailable",
        Severity::Warning,
        "dnssec_unavailable",
        "DNSSEC validation is stalled: candidates wait and none is validated",
        json!({
            "waiting": waiting,
            "hint": "Validation fetches chains from core through the upstream group dnssec.group, over DNS over TLS or DNS over HTTPS. Check that the group holds DoT or DoH upstreams only, that core's host can reach them (core's queries pass the gateway's forward rules like any other host's), and that each member's certificate verifies against its trust store or the public roots. If core runs behind a UniFi gateway with a Picket edge, the edge's PicketEdge:DNS-Ext:* and PicketEdge:DNS-App:* policies reject this DoT and DoH unless an administrator ALLOW rule for core's address sits above them; see docs/unifi-controller.md.",
            "group": group,
            "members": members,
        }),
    );
    state
        .alerts
        .condition_following(spec, held, threshold, now)
        .await?;
    Ok(())
}

/// Counts for the UI and tests.
pub async fn queue_depth(state: &AppState) -> anyhow::Result<i64> {
    state
        .db
        .read(|c| Ok::<_, anyhow::Error>(c.query_row("SELECT count(*) FROM dnssec_queue", [], |r| r.get(0))?))
        .await
}

/// Results by outcome (tests).
#[cfg(feature = "testkit")]
pub async fn results_by_outcome(state: &AppState) -> anyhow::Result<BTreeMap<String, i64>> {
    state
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT outcome, count(*) FROM dnssec_results GROUP BY outcome")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_thirty_minutes() {
        for (a, lo, hi) in [(1, 24, 36), (2, 48, 72), (10, 1440, 2160), (40, 1440, 2160)] {
            let b = backoff(a).as_secs();
            assert!((lo..=hi).contains(&b), "attempt {a}: {b}");
        }
    }

    #[test]
    fn ede_texts() {
        assert_eq!(ede_text(7), "Signature Expired");
        assert_eq!(ede_text(9), "DNSKEY Missing, or a key too short to check");
    }

    /// What a zone's alert says after `raise`, and the edge it is about.
    fn bogus_alert(c: &rusqlite::Connection) -> (Value, Option<String>) {
        let (details, edge): (String, _) = c
            .query_row(
                "SELECT details_json, edge_id FROM alerts WHERE dedupe_key = 'dnssec_bogus:test'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(details.len() <= MAX_DETAILS, "{}", details.len());
        (serde_json::from_str(&details).unwrap(), edge)
    }

    /// An alert about more names and clients than its details hold keeps its main facts and what fits,
    /// and counts the results left out. A record of a listed name whose client doesn't fit changes the
    /// alert once.
    #[tokio::test]
    async fn an_alert_about_many_names_keeps_its_details() {
        let mut c = crate::store::control::tests::db();
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let me = crate::alerts::Alerts::new(db, crate::state::UiEvents::new(), Arc::default());
        let tx = c.transaction().unwrap();
        let mut ch = Changes::default();
        let rec = |edge: &str, client: String, seq: i64| RecRef {
            edge: edge.into(),
            client,
            seq,
            group: Some("cloudflare".into()),
            ..Default::default()
        };
        let edge = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let raise = |edge: &str, n: usize, ch: &mut Changes| {
            let mut ctx = Context::default();
            for i in 0..8 {
                ctx.join(&rec(edge, format!("client-{i}.lan"), i), 0);
            }
            let qname = format!("host-{n}.some-longer-domain-name.test");
            let b = Bogus {
                zone: "test".into(),
                ede: Some(7),
                proof: Some("the DNSKEY's signature expired".into()),
                kind: Kind::Answer,
                qname: &qname,
                qtype: "A",
            };
            let by = Validator {
                group: Some("cloudflare"),
                answered: &[],
            };
            raise_bogus_with(&me, &tx, &b, &ctx, &by, ch).unwrap();
        };
        for n in 0..99 {
            raise(edge, n, &mut ch);
        }
        let (d, on) = bogus_alert(&tx);
        assert_eq!(on.as_deref(), Some(edge));
        raise("another-edge", 99, &mut ch);
        let (d2, on) = bogus_alert(&tx);
        assert_eq!((&d["zone"], &d["ede"]), (&json!("test"), &json!(7)));
        let names = d2["names"].as_array().unwrap();
        assert!((50..100).contains(&names.len()), "{}", names.len());
        assert_eq!(names[0]["clients"].as_array().unwrap().len(), 8);
        assert_eq!(d2["names_left_out"], json!(100 - names.len()));
        assert_eq!(
            d2["edges"],
            json!([edge, "another-edge"]),
            "a left-out name's too"
        );
        assert_eq!(on, None, "seen on two edges");

        // A name left out is listed once it fits, without what was left out with it.
        let later = Context {
            clients: vec!["c".into()],
            ..Default::default()
        };
        let mut d3 = d2.clone();
        let last = ("host-99.some-longer-domain-name.test", "A", Kind::Answer);
        list_name(d3.as_object_mut().unwrap(), &d2, last, &later, false);
        let listed = d3["names"].as_array().unwrap();
        assert_eq!(listed.len(), names.len() + 1);
        assert_eq!(listed[names.len()]["incomplete"], json!(true));

        // A record of a listed name, whose client may be longer than the room left.
        let detail = json!({"zone": "test"}).to_string();
        tx.execute(
            "INSERT INTO dnssec_results(at, qname, qtype, outcome, detail) VALUES ('', ?1, 'A', 'bogus', ?2)",
            [names[0]["name"].as_str().unwrap(), &detail],
        )
        .unwrap();
        let result = tx.last_insert_rowid();
        let join = |seq| {
            let mut ch = Changes::default();
            let r = rec(edge, "c".repeat(900), seq);
            let qname = names[0]["name"].as_str().unwrap();
            join_bogus_in(&me, &tx, result, qname, "A", Kind::Answer, &r, None, &mut ch).unwrap();
            ch.is_empty()
        };
        assert!(!join(100));
        assert!(join(101), "nothing new to say");
        let (d3, _) = bogus_alert(&tx);
        assert_eq!(d3["names"][0]["incomplete"], json!(true));
        assert_eq!(d3["names"][0]["clients"], names[0]["clients"]);
    }

    /// The report's wait is the batch's lane wait; running items and their keys are the items'.
    #[tokio::test(start_paused = true)]
    async fn the_reported_wait_is_the_batchs() {
        let d = Dnssec::default();
        let mut batch = d.batch.claim((), 1).unwrap();
        tokio::time::advance(Duration::from_millis(40)).await;
        batch.start();
        let mut item = d.claims.claim(7, 1).unwrap();
        item.start();
        let (activity, keys) = d.running_keys();
        assert_eq!((activity.running, activity.wait_ms, keys), (1, Some(40), vec![7]));
        assert_eq!(d.claims.activity().wait_ms, Some(0), "the item's own wait");
    }
}
