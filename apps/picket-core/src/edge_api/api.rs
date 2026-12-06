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
/// CSRs one edge may have signed per window (signing costs CPU; an edge needs one per managed
/// listener and renews them after 265 days).
pub const CSR_PER_WINDOW: u32 = 30;
pub const CSR_WINDOW: Duration = Duration::from_secs(600);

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
/// registry doesn't vouch for it and core.db can't be read). Not a refusal: the edge retries.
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

/// What the last check before release found ([`release_refused`]).
enum Release {
    Granted,
    Ended,
    Unknown,
}

/// The refusal of a signed certificate, if any: its CSR's registration (`incarnation`) must still
/// be `peer`'s edge's. Decided in one short task on core.db's writer, the linearization point:
/// every configuration commit runs on the writer as one task with the registry refresh its hook
/// makes (the incarnations published), so the task reads core.db's row and the published
/// registrations as of one point in commit order, every commit before it published, none after
/// it begun. A deletion, a key change, or a re-creation with the same id and key committed before
/// it ends the registration (`403`); one committed after it orders after the release. While the
/// registry is doubted or stale (a refresh failed), or core.db can't be read, it can't be told:
/// `503` with `Retry-After`. Only this read runs on the writer; signing, the body and the network
/// stay off it.
async fn release_refused(state: &SharedState, peer: &EdgePeer, incarnation: u64) -> Option<Response> {
    let (st, edge, key) = (state.clone(), peer.edge_id.clone(), peer.fingerprint.clone());
    let queued = state
        .db
        .enqueue_write(move |c| {
            let held = crate::edges::holds_key(c, &edge, &key)?;
            let hub = &st.edges.hub;
            let now = hub.incarnations();
            Ok::<_, crate::error::CoreError>(if !held {
                Release::Ended
            } else if now.doubted() || hub.registry_stale() {
                Release::Unknown
            } else if now.of(&edge, &key) == Some(incarnation) {
                Release::Granted
            } else {
                Release::Ended
            })
        })
        .await;
    let decided = match queued {
        Ok(reply) => {
            #[cfg(feature = "testkit")]
            state.edges.csr.paused_at(CsrPoint::ReleaseQueued).await;
            reply.await
        }
        Err(e) => Err(e),
    };
    match decided {
        Ok(Release::Granted) => None,
        Ok(Release::Ended) => Some(key_gone()),
        Ok(Release::Unknown) => Some(registration_unknown()),
        Err(e) => {
            tracing::warn!(edge = %peer.edge_id, error = %e, "listener certificate dropped: its registration can't be read");
            Some(registration_unknown())
        }
    }
}

/// The refusal of a CSR whose registration (`incarnation`) is no longer `peer`'s edge's: `403`
/// when it ended, `503` while the incarnations are doubted; `None` while it is.
fn registration_ended(state: &SharedState, peer: &EdgePeer, incarnation: u64) -> Option<Response> {
    let now = state.edges.hub.incarnations();
    if now.doubted() {
        return Some(unsettled());
    }
    (now.of(&peer.edge_id, &peer.fingerprint) != Some(incarnation)).then(key_gone)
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
    windows: Mutex<CsrWindows>,
    body_read: Mutex<Option<Arc<tokio::sync::Notify>>>,
    pauses: Mutex<HashMap<CsrPoint, Arc<crate::logs::analysis::Pause>>>,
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
    /// Once the final registration check has been accepted by the database writer queue.
    #[cfg(feature = "testkit")]
    ReleaseQueued,
}

/// The edges' CSR windows ([`CsrLimiter`]).
#[derive(Default)]
struct CsrWindows {
    by_edge: HashMap<String, CsrWindow>,
    /// When ended windows were last dropped.
    dropped_at: Option<tokio::time::Instant>,
    /// Passes made to drop them (tests).
    passes: u64,
}

/// One edge's CSR window: the incarnation it counts, when it began, and the CSRs taken in it.
struct CsrWindow {
    incarnation: u64,
    start: tokio::time::Instant,
    taken: u32,
}

impl CsrWindow {
    /// Takes one CSR; a window that has ended is followed by the next, for the same incarnation.
    fn take(&mut self, now: tokio::time::Instant) -> CsrAdmission {
        if now.duration_since(self.start) >= CSR_WINDOW {
            self.start = now;
            self.taken = 1;
            return CsrAdmission::Admitted;
        }
        self.taken = self.taken.saturating_add(1);
        if self.taken <= CSR_PER_WINDOW {
            CsrAdmission::Admitted
        } else {
            CsrAdmission::Spent
        }
    }
}

impl CsrLimiter {
    /// A limiter following `hub`'s registrations.
    pub fn new(hub: Arc<crate::edges::hub::Hub>) -> Self {
        Self {
            hub,
            windows: Default::default(),
            body_read: Default::default(),
            pauses: Default::default(),
        }
    }

    /// Takes one CSR for the registration of `edge` with `key` its request was pinned to
    /// (`incarnation`), while the registrations published now still give it that incarnation:
    /// read, checked and counted under the windows lock.
    pub fn admit(&self, edge: &str, key: &str, incarnation: u64) -> CsrAdmission {
        let t = tokio::time::Instant::now();
        let Ok(mut g) = self.windows.lock() else {
            return CsrAdmission::Unsettled;
        };
        {
            let now = self.hub.incarnations();
            if now.doubted() {
                return CsrAdmission::Unsettled;
            }
            if now.of(edge, key) != Some(incarnation) {
                return CsrAdmission::Ended;
            }
        }
        let w = &mut *g;
        if w.dropped_at.is_none_or(|d| t.duration_since(d) >= CSR_WINDOW) {
            w.by_edge.retain(|_, e| t.duration_since(e.start) < CSR_WINDOW);
            w.dropped_at = Some(t);
            w.passes += 1;
        }
        match w.by_edge.get_mut(edge) {
            Some(e) if e.incarnation == incarnation => e.take(t),
            // Opened for a newer registration: this CSR's is over.
            Some(e) if e.incarnation > incarnation => CsrAdmission::Ended,
            _ => {
                w.by_edge.insert(
                    edge.to_string(),
                    CsrWindow {
                        incarnation,
                        start: t,
                        taken: 1,
                    },
                );
                CsrAdmission::Admitted
            }
        }
    }

    /// Drops the windows of registrations that ended (the commit hook, after the registry refresh
    /// has published the registrations): a deleted or replaced registration's count goes with it.
    pub fn retire(&self) {
        let Ok(mut g) = self.windows.lock() else {
            return;
        };
        let now = self.hub.incarnations();
        if now.doubted() {
            return;
        }
        g.by_edge.retain(|edge, e| !now.ended(edge, e.incarnation));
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

    async fn paused_at(&self, point: CsrPoint) {
        let p = self.pauses.lock().ok().and_then(|mut m| m.remove(&point));
        if let Some(p) = p {
            p.reached.notify_one();
            p.resume.notified().await;
        }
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
/// ([`release_refused`]). Whether a key is still registered can't always be told (the registry
/// doesn't vouch for it and core.db can't be read, or a refresh failed): then `503` with
/// `Retry-After`, never `403`. Each registration has its own CSR allowance ([`CsrLimiter`]).
pub async fn csr(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    Extension(pinned): Extension<super::PinnedRegistration>,
    body: Body,
) -> Response {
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
    match super::pinned(&state, &peer).await {
        super::Pin::Held => {}
        super::Pin::Gone => return key_gone(),
        super::Pin::Unknown => return registration_unknown(),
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
    match state
        .edges
        .csr
        .admit(&peer.edge_id, &peer.fingerprint, incarnation)
    {
        CsrAdmission::Admitted => {}
        CsrAdmission::Ended => return key_gone(),
        CsrAdmission::Unsettled => return unsettled(),
        CsrAdmission::Spent => {
            return error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many CSRs; retry later",
            );
        }
    }
    let model = match state.config.model_of(crate::config::EntityKind::Listener).await {
        Ok(m) => m,
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "retry later"),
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
    let signed = tokio::task::spawn_blocking(move || {
        // Again right before the certificate is dated: the clock may have stopped being
        // synchronised while the listener was looked up.
        clock
            .synced()
            .then(|| lanca.sign_leaf(&csr_pem, &names, &ips, crate::lanca::LEAF_VALIDITY))
    })
    .await;
    match signed {
        Ok(None) => clock_refusal(),
        Ok(Some(Ok(cert))) => {
            // The registration the CSR is bound to must still be the edge's when the certificate
            // is released (api.md §1 Key change), decided at one point in commit order
            // ([`release_refused`]).
            state.edges.csr.paused_at(CsrPoint::AfterSigning).await;
            if let Some(r) = release_refused(&state, &peer, incarnation).await {
                tracing::info!(edge = %peer.edge_id, listener = %req.listener, "listener certificate dropped: its registration ended or can't be checked");
                return r;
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
