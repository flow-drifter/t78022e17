//! `POST /v1/logs` and `POST /v1/csr` (api.md §2). Errors are `{"error": {"code", "message"}}`
//! with the matching status.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Extension;
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use picket_api::edge_api::{CsrRequest, CsrResponse, ErrorBody};
use picket_api::logs::LogsAck;

use super::EdgePeer;
use crate::lanca::SignError;
use crate::logs::IngestError;
use crate::state::SharedState;

/// How long a log batch's body may take to arrive (README §2, Bounded: a slow client can't
/// hold an ingest slot).
pub const BODY_DEADLINE: Duration = Duration::from_secs(60);
/// Largest CSR request body.
pub const MAX_CSR_BODY: usize = 64 << 10;
/// CSRs one registration may have admitted per window (signing costs CPU; an edge needs one per
/// managed listener and renews them after 265 days). One admitted but answered `503` without a
/// certificate (core couldn't finish it: the listeners or the registration couldn't be read, or
/// its clock stopped being synchronised) is given back to its window, at most
/// [`CSR_GIVEN_BACK_PER_WINDOW`] times, so a retry after core's own failure doesn't cost the
/// edge its allowance, and signing stays bounded however often core fails.
pub const CSR_PER_WINDOW: u32 = 30;
/// Admitted CSRs given back per registration and window ([`CSR_PER_WINDOW`]): at most
/// `CSR_PER_WINDOW` plus this many are signed per registration and window.
pub const CSR_GIVEN_BACK_PER_WINDOW: u32 = 5;
pub const CSR_WINDOW: Duration = Duration::from_secs(600);
/// How long after a CSR arrives its release may still be decided: within the edge's 30-second
/// wait for an answer (`picket-edge` core_client), leaving time to send it. A release check still
/// waiting for the database writer then is answered 503 (retry) and nothing is released.
pub const CSR_RELEASE_WITHIN: Duration = Duration::from_secs(25);

/// An error with the API's body shape.
pub fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (status, Json(ErrorBody::new(code, message))).into_response()
}

/// `POST /v1/logs`: a gzip JSONL batch → `200 {"acked": {"boot", "seq"}}` once it is durable;
/// `400`/`413` for a batch core can't read at all (the edge splits it); `503` to retry.
pub async fn logs(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let limits = crate::logs::decode::LIMITS;
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > DRAIN_MAX as u64) {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "the batch is too large",
        );
    }
    // The edge's one batch in progress, before its body is read (README §2, Bounded): an edge
    // holds at most one body in memory however many connections or streams it opens.
    let slot = match state.logs.admit(&peer.edge_id).await {
        Ok(s) => s,
        Err(e) => return unavailable(&peer.edge_id, &e),
    };
    let bytes = match tokio::time::timeout(BODY_DEADLINE, read_capped(body, limits.max_body)).await {
        Err(_) => {
            return error(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                "the batch arrived too slowly",
            );
        }
        Ok(Err(BodyError::TooLarge)) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "the batch is too large",
            );
        }
        Ok(Err(BodyError::Unreadable)) => {
            return error(
                StatusCode::BAD_REQUEST,
                "bad_body",
                "the batch body couldn't be read",
            );
        }
        Ok(Ok(b)) => b,
    };
    match state
        .logs
        .ingest(&state, slot, &peer.edge_id, &peer.fingerprint, bytes, gzip)
        .await
    {
        Ok(report) => (StatusCode::OK, Json(LogsAck { acked: report.ack })).into_response(),
        // api.md §1 Key change: replaced (or the edge deleted) while the body arrived.
        Err(IngestError::KeyGone) => key_gone(),
        Err(IngestError::Batch(e)) => {
            let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST);
            error(
                status,
                if e.status() == 413 {
                    "too_large"
                } else {
                    "bad_batch"
                },
                e.to_string(),
            )
        }
        Err(e) => unavailable(&peer.edge_id, &e),
    }
}

/// `403`: the request's key was replaced, or its edge deleted, after the request began.
fn key_gone() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "forbidden",
        "this key is no longer registered",
    )
}

/// `503`: the edge's registration isn't settled yet (the registry follows a commit a moment after
/// it, or a refresh failed); the edge retries.
fn unsettled() -> Response {
    let mut r = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "the edge's registration is being updated; retry later",
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    r
}

/// `503` with `Retry-After`: whether the edge's key is still registered can't be told now (the
/// registry doesn't vouch for it and core.db can't be read, or not in time). Not a refusal: the
/// edge retries.
pub(super) fn registration_unknown() -> Response {
    let mut r = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "the edge's registration can't be checked now; retry later",
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    r
}

/// What the last check before release found ([`release_check`]).
enum Release {
    Granted,
    Ended,
    Unknown,
}

/// Whether a signed certificate may be released: its CSR's registration (`incarnation`) must still
/// be `peer`'s edge's. Decided in one short task on core.db's writer, the linearization point:
/// every configuration commit runs on the writer as one task with the registry refresh its hook
/// makes (the incarnations published), so the task reads core.db's row and the published
/// registrations as of one point in commit order, every commit before it published, none after
/// it begun. A deletion, a key change, or a re-creation with the same id and key committed before
/// it ends the registration; one committed after it orders after the release. The registration's
/// own status decides, never another edge's: a row of another edge that can't be read changes
/// nothing here. Unknown when this registration can't be told (its row, or the rows, can't be
/// read; [`crate::edges::hub::Registration::Unknown`]) or core.db can't be read. Only this read
/// runs on the writer; signing, the body and the network stay off it.
///
/// Decided by `deadline` or not at all, within the edge's wait for an answer: the check waits
/// for a place in the writer's queue and for its turn no later than `deadline` (Unknown after),
/// and the writer itself decides Unknown once that moment has passed, so no grant decided late
/// is released, even one this request only sees late. A check whose request has gone (timed out,
/// or the edge closed its connection) is skipped when its turn comes: it reads nothing, and holds
/// up nothing queued behind it (registration updates included).
async fn release_check(
    state: &SharedState,
    peer: &EdgePeer,
    incarnation: u64,
    deadline: tokio::time::Instant,
) -> Release {
    // On the writer's clock (it runs off the runtime): the time left now, from now.
    let cutoff = std::time::Instant::now() + deadline.saturating_duration_since(tokio::time::Instant::now());
    // Held while this request waits for the answer; gone once it has stopped waiting.
    let waiting = Arc::new(());
    let waiter = Arc::downgrade(&waiting);
    let (st, edge, key) = (state.clone(), peer.edge_id.clone(), peer.fingerprint.clone());
    let submit = state.db.enqueue_write(move |c| {
        use crate::edges::RowCheck;
        use crate::edges::hub::Registration;
        if waiter.strong_count() == 0 || std::time::Instant::now() >= cutoff {
            return Ok(Release::Unknown);
        }
        #[cfg(feature = "testkit")]
        st.edges
            .csr
            .release_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let row = crate::edges::row_key(c, &edge)?;
        let now = st.edges.hub.incarnations();
        Ok::<_, crate::error::CoreError>(match crate::edges::check_row(&row, &edge, &key, &now) {
            RowCheck::Gone => Release::Ended,
            RowCheck::Unknown => Release::Unknown,
            RowCheck::Held => match now.pinned(&edge, &key, incarnation) {
                Registration::Current(_) => Release::Granted,
                Registration::Unknown => Release::Unknown,
                Registration::Gone => Release::Ended,
            },
        })
    });
    #[cfg(feature = "testkit")]
    let submit = state.edges.csr.watched_submission(submit);
    let reply = match tokio::time::timeout_at(deadline, submit).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) => return unread(peer, &e),
        Err(_) => return late(peer),
    };
    #[cfg(feature = "testkit")]
    state.edges.csr.paused_at(CsrPoint::ReleaseQueued).await;
    let decided = tokio::time::timeout_at(deadline, reply).await;
    drop(waiting);
    match decided {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => unread(peer, &e),
        Err(_) => late(peer),
    }
}

/// [`release_check`]'s answer when core.db can't be read.
fn unread(peer: &EdgePeer, e: &crate::error::CoreError) -> Release {
    tracing::warn!(edge = %peer.edge_id, error = %e, "listener certificate held back: its registration can't be read");
    Release::Unknown
}

/// [`release_check`]'s answer when the database writer didn't decide in time.
fn late(peer: &EdgePeer) -> Release {
    tracing::warn!(edge = %peer.edge_id, "listener certificate held back: the database writer didn't answer in time");
    Release::Unknown
}

/// The refusal of a CSR whose registration (`incarnation`) is no longer known to be `peer`'s
/// edge's: `403` when it ended, `503` while it can't be told; `None` while it is.
fn registration_ended(state: &SharedState, peer: &EdgePeer, incarnation: u64) -> Option<Response> {
    use crate::edges::hub::Registration;
    match state
        .edges
        .hub
        .incarnations()
        .pinned(&peer.edge_id, &peer.fingerprint, incarnation)
    {
        Registration::Current(_) => None,
        Registration::Unknown => Some(registration_unknown()),
        Registration::Gone => Some(key_gone()),
    }
}

/// `503` with `Retry-After`: the edge retries the batch.
fn unavailable(edge: &str, e: &IngestError) -> Response {
    tracing::warn!(edge = %edge, error = %e, "log batch not stored; the edge retries");
    let mut r = error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string());
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    r
}

/// A body past the cap is still read (and dropped) up to this much, so the edge reads the `413`
/// instead of a reset connection and splits the batch (edge.md §11).
pub const DRAIN_MAX: usize = 64 << 20;

enum BodyError {
    TooLarge,
    Unreadable,
}

/// Reads a body of at most `max` bytes; past it, drains up to [`DRAIN_MAX`] and reports
/// `TooLarge`.
async fn read_capped(mut body: Body, max: usize) -> Result<bytes::Bytes, BodyError> {
    use http_body_util::BodyExt;
    let mut buf = bytes::BytesMut::new();
    let mut total = 0usize;
    let mut over = false;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| BodyError::Unreadable)?;
        let Some(d) = frame.data_ref() else { continue };
        total = total.saturating_add(d.len());
        if total > DRAIN_MAX {
            return Err(BodyError::TooLarge);
        }
        if !over {
            if buf.len() + d.len() > max {
                over = true;
                buf = bytes::BytesMut::new();
            } else {
                buf.extend_from_slice(d);
            }
        }
    }
    if over {
        Err(BodyError::TooLarge)
    } else {
        Ok(buf.freeze())
    }
}

/// `503` while core's wall clock isn't synchronised: nothing is signed (README §2 Clocks).
/// `503` with `Retry-After`: core couldn't answer a CSR within the edge's wait for one (the
/// database was too slow: [`CSR_RELEASE_WITHIN`]). Nothing was released; the edge retries.
fn late_answer() -> Response {
    let mut r = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "core couldn't answer in time; retry later",
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    r
}

fn clock_refusal() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "clock_unsynchronised",
        "core's clock isn't synchronised yet; retry later",
    )
}

/// CSR admission: each registration's allowance, for its incarnation
/// ([`crate::edges::hub::Incarnations`]: a number that only grows, new with every registration,
/// kept through edits that leave the edge's key as it was). One window per edge (fixed windows),
/// counting the incarnation it was opened for.
///
/// A CSR is admitted only for the incarnation its request was pinned to
/// ([`super::PinnedRegistration`]), while that is still its edge's ([`CsrLimiter::admit`]). The
/// registrations are read under the windows lock, and the commit hook publishes them before it
/// retires the windows of those that ended, under the same lock ([`CsrLimiter::retire`]): an
/// admission either comes before the retirement, which then drops what it opened, or reads what
/// the commit published, so no window of an ended registration outlives the commit that ended
/// it. The edge's window also follows the incarnation forward only, so a new registration (an
/// edge re-created with the same id and key, a key changed away and back) always starts with a
/// whole allowance.
///
/// Bounded: at most one window per edge, each for an incarnation current when it was opened;
/// those of ended registrations go with the commit that ended them. None is refused for room.
/// Ended windows are dropped at most once a window, so no admission pays for a pass over the
/// others. Lock order: the windows lock is a leaf. Under it only the registrations are read
/// ([`crate::edges::hub::Hub::incarnations`], a lock-free load); the hub never calls into the
/// limiter, and the hook retires after the refresh has returned, holding no hub lock. Nothing
/// read under it is kept past it, nor across an await.
pub struct CsrLimiter {
    hub: Arc<crate::edges::hub::Hub>,
    /// [`CSR_RELEASE_WITHIN`], shorter in tests.
    release_within_ms: std::sync::atomic::AtomicU64,
    windows: Mutex<CsrWindows>,
    body_read: Mutex<Option<Arc<tokio::sync::Notify>>>,
    pauses: Mutex<HashMap<CsrPoint, Arc<crate::logs::analysis::Pause>>>,
    /// Tests: told when a release check first waits for a place in the writer's queue.
    #[cfg(feature = "testkit")]
    queue_wait: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Tests: release checks that read core.db on the writer ([`release_check`]).
    #[cfg(feature = "testkit")]
    release_reads: std::sync::atomic::AtomicU64,
}

/// What [`CsrLimiter::admit`] says of one CSR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsrAdmission {
    /// One CSR taken from the registration's allowance.
    Admitted,
    /// The registration's allowance is spent for this window.
    Spent,
    /// The CSR's registration is over (the edge deleted, its key changed, or re-created).
    Ended,
    /// The incarnations are doubted (a registry refresh failed): retry later.
    Unsettled,
}

/// Tests: the places a CSR can be held ([`CsrLimiter::pause_at`]).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CsrPoint {
    /// Once the request is pinned ([`super::still_pinned`]), as the handler begins.
    Entered,
    /// Once the registry has been asked again, before the allowance is taken from.
    BeforeAdmission,
    /// Once signed, before the registration is read for the last time.
    AfterSigning,
    /// Once the final registration check has been accepted by the database writer queue, before
    /// the CSR waits for the writer's answer (outside its deadline: a CSR held here doesn't see the
    /// deadline pass until it goes on).
    #[cfg(feature = "testkit")]
    ReleaseQueued,
    /// Once a CSR's row has been read for its pin check (the registry not vouching), before the
    /// registrations are read to judge it.
    #[cfg(feature = "testkit")]
    RowRead,
}

/// The edges' CSR windows ([`CsrLimiter`]).
#[derive(Default)]
struct CsrWindows {
    by_edge: HashMap<String, CsrWindow>,
    /// The next window's serial: each window opened, or begun again after it ended, gets its own.
    serials: u64,
    /// When ended windows were last dropped.
    dropped_at: Option<tokio::time::Instant>,
    /// Passes made to drop them (tests).
    passes: u64,
}

/// One edge's CSR window: the incarnation it counts, its serial (which accounting window it is:
/// kept when the same lineage is renewed under a new number, new when a window is opened or
/// begins again), when it began, the CSRs taken in it, and how many were given back
/// ([`CsrLimiter::give_back`]).
struct CsrWindow {
    incarnation: u64,
    serial: u64,
    start: tokio::time::Instant,
    taken: u32,
    given_back: u32,
}

/// The next serial, counted on.
fn next_serial(serials: &mut u64) -> u64 {
    let s = *serials;
    *serials += 1;
    s
}

impl CsrWindow {
    fn new(incarnation: u64, start: tokio::time::Instant, serial: u64) -> Self {
        Self {
            incarnation,
            serial,
            start,
            taken: 1,
            given_back: 0,
        }
    }

    /// Takes one CSR, if any is left; a window that has ended is followed by the next, for the
    /// same incarnation, with a serial of its own.
    fn take(&mut self, now: tokio::time::Instant, serials: &mut u64) -> bool {
        if now.duration_since(self.start) >= CSR_WINDOW {
            *self = Self::new(self.incarnation, now, next_serial(serials));
            return true;
        }
        if self.taken >= CSR_PER_WINDOW {
            return false;
        }
        self.taken += 1;
        true
    }
}

/// An admitted CSR's unit of its window's allowance, held while core works on it: given back to
/// its window when dropped ([`CsrLimiter::give_back`]: core answered 503 without a certificate,
/// or the request was dropped before an answer), unless kept ([`Reservation::keep`]). So a CSR
/// cancelled while it waits (for the database writer, say) costs the edge nothing, within the
/// limit on giving back.
struct Reservation<'a> {
    limiter: &'a CsrLimiter,
    ticket: Option<CsrTicket>,
}

impl Reservation<'_> {
    /// The CSR was answered: its unit stays spent.
    fn keep(mut self) {
        self.ticket = None;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.limiter.give_back(ticket);
        }
    }
}

/// One admitted CSR: the accounting window it was taken from ([`CsrLimiter::admit_ticket`]), by
/// that window's serial, to give back to that window only ([`CsrLimiter::give_back`]).
#[derive(Debug)]
pub struct CsrTicket {
    edge: String,
    serial: u64,
}

impl CsrLimiter {
    /// A limiter following `hub`'s registrations.
    pub fn new(hub: Arc<crate::edges::hub::Hub>) -> Self {
        Self {
            hub,
            windows: Default::default(),
            body_read: Default::default(),
            pauses: Default::default(),
            #[cfg(feature = "testkit")]
            queue_wait: Default::default(),
            #[cfg(feature = "testkit")]
            release_reads: Default::default(),
            release_within_ms: std::sync::atomic::AtomicU64::new(picket_api::duration::as_millis_u64(
                CSR_RELEASE_WITHIN,
            )),
        }
    }

    /// [`CsrLimiter::admit_ticket`], said as a [`CsrAdmission`].
    pub fn admit(&self, edge: &str, key: &str, incarnation: u64) -> CsrAdmission {
        match self.admit_ticket(edge, key, incarnation) {
            Ok(_) => CsrAdmission::Admitted,
            Err(refused) => refused,
        }
    }

    /// Takes one CSR for the registration of `edge` with `key` its request was pinned to
    /// (`incarnation`), while the registrations published now still give it that incarnation:
    /// read, checked and counted under the windows lock. The ticket names the window it was
    /// taken from; the refusal is never [`CsrAdmission::Admitted`].
    pub fn admit_ticket(&self, edge: &str, key: &str, incarnation: u64) -> Result<CsrTicket, CsrAdmission> {
        use crate::edges::hub::Registration;
        let t = tokio::time::Instant::now();
        let Ok(mut g) = self.windows.lock() else {
            return Err(CsrAdmission::Unsettled);
        };
        let now = self.hub.incarnations();
        match now.pinned(edge, key, incarnation) {
            Registration::Current(_) => {}
            Registration::Unknown => return Err(CsrAdmission::Unsettled),
            Registration::Gone => return Err(CsrAdmission::Ended),
        }
        let w = &mut *g;
        if w.dropped_at.is_none_or(|d| t.duration_since(d) >= CSR_WINDOW) {
            w.by_edge.retain(|_, e| t.duration_since(e.start) < CSR_WINDOW);
            w.dropped_at = Some(t);
            w.passes += 1;
        }
        let CsrWindows { by_edge, serials, .. } = w;
        let serial = match by_edge.get_mut(edge) {
            Some(e) if e.incarnation == incarnation || now.renews(edge, e.incarnation) => {
                // An earlier number of this lineage: its count, its window's end and its serial
                // carry over.
                e.incarnation = incarnation;
                if !e.take(t, serials) {
                    return Err(CsrAdmission::Spent);
                }
                e.serial
            }
            // Opened for a newer registration: this CSR's is over.
            Some(e) if e.incarnation > incarnation => return Err(CsrAdmission::Ended),
            _ => {
                let serial = next_serial(serials);
                by_edge.insert(edge.to_string(), CsrWindow::new(incarnation, t, serial));
                serial
            }
        };
        Ok(CsrTicket {
            edge: edge.to_string(),
            serial,
        })
    }

    /// Gives an admitted CSR back to the window it was taken from, when core answered it `503`
    /// without a certificate: only while that accounting window (its serial: the same lineage of
    /// the registration, the same window, also when renewed under a new number since) is still
    /// the edge's, and at most [`CSR_GIVEN_BACK_PER_WINDOW`] times in it. True when given.
    pub fn give_back(&self, ticket: CsrTicket) -> bool {
        let Ok(mut g) = self.windows.lock() else {
            return false;
        };
        match g.by_edge.get_mut(&ticket.edge) {
            Some(w)
                if w.serial == ticket.serial && w.taken > 0 && w.given_back < CSR_GIVEN_BACK_PER_WINDOW =>
            {
                w.taken -= 1;
                w.given_back += 1;
                true
            }
            _ => false,
        }
    }

    /// Drops the windows of registrations that ended (the commit hook, after the registry refresh
    /// has published the registrations): a deleted or replaced registration's count goes with it.
    /// One renewed in the same lineage (it came back with the same key after its registration
    /// couldn't be read) keeps its count and its window's end under its new number.
    pub fn retire(&self) {
        let Ok(mut g) = self.windows.lock() else {
            return;
        };
        let now = self.hub.incarnations();
        if now.doubted() {
            return;
        }
        g.by_edge.retain(|edge, e| {
            if now.renews(edge, e.incarnation)
                && let Some(n) = now.current(edge)
            {
                // The same lineage under a new number: the count and the window's end carry over.
                e.incarnation = n;
                return true;
            }
            !now.ended(edge, e.incarnation)
        });
    }

    /// Tests: the incarnation `edge`'s window counts, if it has one.
    #[doc(hidden)]
    pub fn window_of(&self, edge: &str) -> Option<u64> {
        self.windows
            .lock()
            .ok()
            .and_then(|g| g.by_edge.get(edge).map(|e| e.incarnation))
    }

    /// The CSRs `edge`'s registration `incarnation` may still have signed in the current window.
    pub fn remaining(&self, edge: &str, incarnation: u64) -> u32 {
        let t = tokio::time::Instant::now();
        let Ok(g) = self.windows.lock() else {
            return 0;
        };
        match g.by_edge.get(edge) {
            Some(e) if e.incarnation == incarnation && t.duration_since(e.start) < CSR_WINDOW => {
                CSR_PER_WINDOW.saturating_sub(e.taken)
            }
            _ => CSR_PER_WINDOW,
        }
    }

    /// Tests: the windows held, and the passes made over them to drop ended ones.
    #[doc(hidden)]
    pub fn held(&self) -> (usize, u64) {
        self.windows
            .lock()
            .map(|g| (g.by_edge.len(), g.passes))
            .unwrap_or_default()
    }

    /// How long after a CSR arrives its release may still be decided ([`CSR_RELEASE_WITHIN`]).
    pub fn release_within(&self) -> Duration {
        Duration::from_millis(self.release_within_ms.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Tests: sets [`CsrLimiter::release_within`].
    #[doc(hidden)]
    pub fn set_release_within(&self, within: Duration) {
        self.release_within_ms.store(
            picket_api::duration::as_millis_u64(within),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Tests: the next CSR notifies the returned `Notify` once [`csr`] has read the first bytes
    /// of its body.
    #[doc(hidden)]
    pub fn notify_body_read(&self) -> Arc<tokio::sync::Notify> {
        let n = Arc::new(tokio::sync::Notify::new());
        if let Ok(mut g) = self.body_read.lock() {
            *g = Some(n.clone());
        }
        n
    }

    /// The body [`csr`] reads: as it came, or, when a test waits for it
    /// ([`CsrLimiter::notify_body_read`]), saying when its first bytes are read.
    fn watched(&self, body: Body) -> Body {
        let Some(n) = self.body_read.lock().ok().and_then(|mut g| g.take()) else {
            return body;
        };
        let mut first = Some(n);
        Body::new(http_body_util::BodyExt::map_frame(body, move |f| {
            if f.is_data()
                && let Some(n) = first.take()
            {
                n.notify_one();
            }
            f
        }))
    }

    /// Tests: the next CSR to reach `point` signals `reached` and waits for `resume` ([`csr`]).
    #[doc(hidden)]
    pub fn pause_at(&self, point: CsrPoint) -> Arc<crate::logs::analysis::Pause> {
        let p = Arc::new(crate::logs::analysis::Pause::default());
        if let Ok(mut m) = self.pauses.lock() {
            m.insert(point, p.clone());
        }
        p
    }

    pub(crate) async fn paused_at(&self, point: CsrPoint) {
        let p = self.pauses.lock().ok().and_then(|mut m| m.remove(&point));
        if let Some(p) = p {
            p.reached.notify_one();
            p.resume.notified().await;
        }
    }

    /// Tests: the next release check notifies the returned `Notify` once it waits for a place
    /// in the database writer's queue (its submission pending: the queue is full).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn notify_queue_wait(&self) -> Arc<tokio::sync::Notify> {
        let n = Arc::new(tokio::sync::Notify::new());
        if let Ok(mut g) = self.queue_wait.lock() {
            *g = Some(n.clone());
        }
        n
    }

    /// A release check's submission to the writer's queue, telling a test waiting for it
    /// ([`CsrLimiter::notify_queue_wait`]) when it first has to wait.
    #[cfg(feature = "testkit")]
    fn watched_submission<F: Future>(&self, submit: F) -> impl Future<Output = F::Output> {
        let mut submit = Box::pin(submit);
        let mut told = false;
        std::future::poll_fn(move |cx| {
            let p = submit.as_mut().poll(cx);
            if p.is_pending() && !told {
                told = true;
                if let Some(n) = self.queue_wait.lock().ok().and_then(|mut g| g.take()) {
                    n.notify_one();
                }
            }
            p
        })
    }

    /// Tests: release checks that have read core.db on the writer, those skipped (their request
    /// gone, or their deadline passed) not counted.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn release_reads(&self) -> u64 {
        self.release_reads.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The names and IPs a managed listener's certificate carries (edge.md §5): the name, `*.name`
/// (profile ids) and the listener's IPs inside RFC 1918 or ULA, from the listener's config,
/// never from the CSR.
pub fn listener_sans(l: &crate::config::model::ListenerDef) -> Option<(Vec<String>, Vec<std::net::IpAddr>)> {
    let name = l
        .tls
        .as_ref()?
        .managed
        .as_ref()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut ips = l.ips.clone();
    if ips.is_empty()
        && let Ok(sa) = l.bind.parse::<std::net::SocketAddr>()
        && !picket_api::is_unspecified(sa.ip())
    {
        ips.push(sa.ip());
    }
    let mut ips: Vec<std::net::IpAddr> = ips
        .into_iter()
        .map(crate::net::canonical_ip)
        .filter(crate::net::is_lan_ip)
        .collect();
    ips.sort();
    ips.dedup();
    Some((vec![name.clone(), format!("*.{name}")], ips))
}

/// `POST /v1/csr` `{csr_pem, listener}` → `{cert_pem, chain_pem, not_after}`, signed by the LAN
/// CA only for a managed listener assigned to the requesting edge (else `403`), with the subject
/// and SANs from that listener's config; the CSR supplies only the public key, its signature
/// checked. A leaf whose names or IPs would cover core's own is refused too, and nothing is signed
/// while core's wall clock isn't synchronised (`503`). The CSR is bound to the registration its
/// request was pinned to ([`super::PinnedRegistration`], its incarnation): one deleted, replaced
/// or re-created while the request was pending gets no certificate (`403`; api.md §1 Key change),
/// checked once the body is in, at admission, and before release, decided on core.db's writer
/// ([`release_check`]). Whether a key is still registered can't always be told (the registry
/// doesn't vouch for it and core.db can't be read, or a refresh failed): then `503` with
/// `Retry-After`, never `403`. Each registration has its own CSR allowance ([`CsrLimiter`]).
pub async fn csr(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    Extension(pinned): Extension<super::PinnedRegistration>,
    body: Body,
) -> Response {
    // Leave time to send a retry response within the edge's 30-second wait for one
    // ([`CSR_RELEASE_WITHIN`]), counted from the request's arrival, its pin check included.
    let release_deadline = pinned.arrived() + state.edges.csr.release_within();
    state.edges.csr.paused_at(CsrPoint::Entered).await;
    // The registration this CSR is for: the one its request was pinned to, read before the pin
    // check could wait. Everything below needs it still to be the edge's, so a CSR begun under a
    // registration since deleted, replaced, or re-created with the same id and key gets nothing
    // from the one after. Not settled when the request arrived (the registry follows a commit a
    // moment after it, or a refresh failed): retry.
    let Some(incarnation) = pinned.incarnation() else {
        return unsettled();
    };
    let body = state.edges.csr.watched(body);
    let bytes = match tokio::time::timeout(BODY_DEADLINE, axum::body::to_bytes(body, MAX_CSR_BODY)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "the request is too large",
            );
        }
        Err(_) => {
            return error(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                "the request arrived too slowly",
            );
        }
    };
    // The body may have taken up to BODY_DEADLINE since `still_pinned` let the request in: a key
    // replaced or deleted meanwhile is refused here, before anything is signed or counted. The
    // registry may lag a commit for a moment; the admission and the release below check the
    // registration again, so that moment neither releases nor costs a replacement anything.
    // Within the release budget: a pin check still waiting for core.db by then can't tell.
    match tokio::time::timeout_at(release_deadline, super::pinned(&state, &peer, true)).await {
        Ok(super::Pin::Held) => {}
        Ok(super::Pin::Gone) => return key_gone(),
        Ok(super::Pin::Unknown) | Err(_) => return registration_unknown(),
    }
    if let Some(r) = registration_ended(&state, &peer, incarnation) {
        return r;
    }
    let req: CsrRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => {
            return error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "the body isn't a CSR request",
            );
        }
    };
    // A certificate's dates come from core's wall clock: signing waits until it is synchronised
    // (README §2 Clocks), so no edge gets a certificate that starts in the future or has already
    // ended. The edge keeps serving the one it has and retries with its backoff (edge.md §5).
    // Checked before the CSR budget, so the retries meanwhile don't spend it.
    if !state.clock.synced() {
        return clock_refusal();
    }
    state.edges.csr.paused_at(CsrPoint::BeforeAdmission).await;
    let ticket = match state
        .edges
        .csr
        .admit_ticket(&peer.edge_id, &peer.fingerprint, incarnation)
    {
        Ok(t) => t,
        Err(CsrAdmission::Ended) => return key_gone(),
        Err(CsrAdmission::Unsettled | CsrAdmission::Admitted) => return registration_unknown(),
        Err(CsrAdmission::Spent) => {
            return error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many CSRs; retry later",
            );
        }
    };
    // Given back when core answers 503 without a certificate, or the request is dropped before an
    // answer (the edge gave up: its connection closed); kept for any other answer.
    let reservation = Reservation {
        limiter: &state.edges.csr,
        ticket: Some(ticket),
    };
    let response = admitted(&state, &peer, req, incarnation, release_deadline).await;
    if response.status() != StatusCode::SERVICE_UNAVAILABLE {
        reservation.keep();
    }
    response
}

/// The part of `POST /v1/csr` after its CSR was admitted ([`csr`]): the listener, the signing, and
/// the release by `release_deadline` (decided on core.db's writer, [`release_check`]).
async fn admitted(
    state: &SharedState,
    peer: &EdgePeer,
    req: CsrRequest,
    incarnation: u64,
    release_deadline: tokio::time::Instant,
) -> Response {
    // Every wait below ends by `release_deadline`, so the edge is answered within its wait.
    let listeners = state.config.model_of(crate::config::EntityKind::Listener);
    let model = match tokio::time::timeout_at(release_deadline, listeners).await {
        Ok(Ok(m)) => m,
        Ok(Err(_)) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "retry later"),
        Err(_) => return late_answer(),
    };
    let forbidden = || {
        error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "no managed listener with that id is assigned to this edge",
        )
    };
    let Some(l) = model.listeners.get(&req.listener) else {
        return forbidden();
    };
    if !l.edges.contains(&peer.edge_id) {
        return forbidden();
    }
    let Some((names, ips)) = listener_sans(l) else {
        return forbidden();
    };
    let settings = state.settings();
    let core_ips: Vec<_> = state
        .core_ips()
        .iter()
        .copied()
        .chain(settings.web.addresses.iter().filter_map(|a| a.parse().ok()))
        .collect();
    if let Some(why) = crate::lanca::edge_leaf_conflict(&names, &ips, &settings.web.names, &core_ips) {
        tracing::warn!(edge = %peer.edge_id, listener = %req.listener, "CSR refused: {why}");
        return error(StatusCode::FORBIDDEN, "conflict", why);
    }
    let lanca = state.lanca.load_full();
    let csr_pem = req.csr_pem;
    let clock = state.clock.clone();
    let signing = tokio::task::spawn_blocking(move || {
        // Again right before the certificate is dated: the clock may have stopped being
        // synchronised while the listener was looked up.
        clock
            .synced()
            .then(|| lanca.sign_leaf(&csr_pem, &names, &ips, crate::lanca::LEAF_VALIDITY))
    });
    // A leaf signed too late is dropped unreleased.
    let Ok(signed) = tokio::time::timeout_at(release_deadline, signing).await else {
        return late_answer();
    };
    match signed {
        Ok(None) => clock_refusal(),
        Ok(Some(Ok(cert))) => {
            // The registration the CSR is bound to must still be the edge's when the certificate
            // is released (api.md §1 Key change), decided at one point in commit order
            // ([`release_check`]).
            // Within the edge's wait for an answer: a release check still waiting for the database
            // writer (for a place in its queue, or for its turn) at the deadline is answered 503,
            // and nothing is released.
            state.edges.csr.paused_at(CsrPoint::AfterSigning).await;
            match release_check(state, peer, incarnation, release_deadline).await {
                Release::Granted => {}
                Release::Ended => {
                    tracing::info!(edge = %peer.edge_id, listener = %req.listener, "listener certificate dropped: its registration ended");
                    return key_gone();
                }
                Release::Unknown => {
                    // Core's own failure: the edge retries, with its allowance given back
                    // (bounded per window, CSR_GIVEN_BACK_PER_WINDOW).
                    tracing::info!(edge = %peer.edge_id, listener = %req.listener, "listener certificate held back: its registration can't be checked");
                    return registration_unknown();
                }
            }
            // What the listener serves shows once the edge reports it (`cert_roots`,
            // lanca::rotation), not when core signs: the edge may never install it.
            tracing::info!(edge = %peer.edge_id, listener = %req.listener, "listener certificate signed");
            (
                StatusCode::OK,
                Json(CsrResponse {
                    cert_pem: cert.cert_pem,
                    chain_pem: cert.chain_pem,
                    not_after: crate::util::ts(&cert.not_after),
                }),
            )
                .into_response()
        }
        Ok(Some(Err(e @ (SignError::BadCsr | SignError::BadSignature | SignError::BadKey)))) => {
            error(StatusCode::BAD_REQUEST, "bad_csr", e.to_string())
        }
        Ok(Some(Err(e @ SignError::Signing(_)))) => {
            tracing::warn!(error = %e, "LAN CA signing failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal", "signing failed")
        }
        Ok(Some(Err(e))) => error(StatusCode::FORBIDDEN, "refused", e.to_string()),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "internal", "signing failed"),
    }
}
