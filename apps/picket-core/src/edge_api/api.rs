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

/// CSR admission: each edge's current registration (the edge and the key core.db has for it)
/// counts in a window of its own (fixed windows), one window per edge.
///
/// A request whose key is the one its edge's window counts takes from it ([`CsrLimiter::admit`]).
/// Any other key's (a key change, the edge's first CSR in a window, or a replaced key's request
/// that passed its checks just before the change) is [`CsrAdmission::Unbound`]: core.db is asked,
/// on its writer, whether that key is the edge's now, and only then does the window follow it
/// ([`CsrLimiter::bind`]). On the writer that answer is ordered with every key change (a change
/// commits and refreshes the registry there, in one task), so the window only ever moves to the
/// key core.db has, never back: a replaced key's late request is refused without counting
/// anywhere, and the current registration's allowance is never restarted before its window ends.
///
/// Bounded: one window per edge, so key changes add none; the windows held are those of edges
/// that asked within about the last window, at most the registered edges and the ones deleted
/// since, and none is refused for lack of room. Ended windows are dropped at most once a window,
/// so no admission pays for a pass over the others. The lock is taken alone and never held across
/// an await; [`CsrLimiter::bind`] takes it on the writer, which nothing waits for with it held.
#[derive(Default)]
pub struct CsrLimiter {
    windows: Mutex<CsrWindows>,
    body_read: Mutex<Option<Arc<tokio::sync::Notify>>>,
    pauses: Mutex<HashMap<CsrPoint, Arc<crate::logs::analysis::Pause>>>,
}

/// What [`CsrLimiter`] says of one CSR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsrAdmission {
    /// One CSR taken from the registration's allowance.
    Admitted,
    /// The registration's allowance is spent for this window.
    Spent,
    /// The edge's window counts another key, or none: ask core.db ([`CsrLimiter::bind`]).
    Unbound,
    /// core.db doesn't have the edge registered with this key (any more).
    NotRegistered,
}

/// Tests: the places a CSR can be held ([`CsrLimiter::pause_at`]).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CsrPoint {
    /// Once the registry has been asked again, before the allowance is taken from.
    BeforeAdmission,
    /// Once signed, before the registration is read for the last time.
    AfterSigning,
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

/// One edge's CSR window: the key it counts, when it began, and the CSRs taken in it.
struct CsrWindow {
    key: String,
    start: tokio::time::Instant,
    taken: u32,
}

impl CsrWindow {
    fn new(key: &str, now: tokio::time::Instant) -> Self {
        Self {
            key: key.to_string(),
            start: now,
            taken: 1,
        }
    }

    /// Takes one CSR; a window that has ended is followed by the next, for the same key.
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
    /// Takes one CSR for `edge` with `key` when the edge's window counts that key; else
    /// [`CsrAdmission::Unbound`], for [`CsrLimiter::bind`] to settle.
    pub fn admit(&self, edge: &str, key: &str) -> CsrAdmission {
        let now = tokio::time::Instant::now();
        let Ok(mut g) = self.windows.lock() else {
            return CsrAdmission::Spent;
        };
        let w = &mut *g;
        if w.dropped_at.is_none_or(|t| now.duration_since(t) >= CSR_WINDOW) {
            w.by_edge.retain(|_, e| now.duration_since(e.start) < CSR_WINDOW);
            w.dropped_at = Some(now);
            w.passes += 1;
        }
        match w.by_edge.get_mut(edge) {
            Some(e) if e.key == key => e.take(now),
            _ => CsrAdmission::Unbound,
        }
    }

    /// Settles an [`CsrAdmission::Unbound`] CSR. Called on core.db's writer with `current`: whether
    /// core.db has `edge` registered with `key` now, read in the same writer task, so the answer
    /// is ordered with every key change. A key core.db has takes the edge's window (a replaced
    /// key's window ends there) and one CSR from it; any other is refused, counting nowhere.
    pub fn bind(&self, edge: &str, key: &str, current: bool) -> CsrAdmission {
        if !current {
            return CsrAdmission::NotRegistered;
        }
        let now = tokio::time::Instant::now();
        let Ok(mut g) = self.windows.lock() else {
            return CsrAdmission::Spent;
        };
        match g.by_edge.get_mut(edge) {
            // Bound meanwhile, by another of its CSRs.
            Some(e) if e.key == key => e.take(now),
            _ => {
                g.by_edge.insert(edge.to_string(), CsrWindow::new(key, now));
                CsrAdmission::Admitted
            }
        }
    }

    /// The CSRs `edge` registered with `key` may still have signed in the current window.
    pub fn remaining(&self, edge: &str, key: &str) -> u32 {
        let now = tokio::time::Instant::now();
        let Ok(g) = self.windows.lock() else {
            return 0;
        };
        match g.by_edge.get(edge) {
            Some(e) if e.key == key && now.duration_since(e.start) < CSR_WINDOW => {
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
/// while core's wall clock isn't synchronised (`503`). A key replaced or its edge deleted while
/// the request was pending gets no certificate (`403`; api.md §1 Key change): the registry is
/// asked again once the body is in, so such a request isn't signed, and the certificate is
/// released only when core.db, as committed then, still registers the key for the edge
/// ([`crate::edges::holds_key`]). Each edge's current registration has its own CSR allowance,
/// which a replaced key's requests never touch ([`CsrLimiter`]).
pub async fn csr(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    body: Body,
) -> Response {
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
    // registry may lag a commit for a moment; the release below reads core.db, and the allowance
    // is the registration's own, so that moment neither releases nor costs a replacement anything.
    if !super::pinned(&state, &peer).await {
        return key_gone();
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
    let admission = match state.edges.csr.admit(&peer.edge_id, &peer.fingerprint) {
        // The edge's window counts another key, or none: whether this key is the edge's now is
        // read on core.db's writer, ordered with every key change, and the window follows only a
        // key core.db has (`CsrLimiter`). Signing stays off the writer.
        CsrAdmission::Unbound => {
            let (st, edge, key) = (state.clone(), peer.edge_id.clone(), peer.fingerprint.clone());
            let settled = state
                .db
                .write(move |c| {
                    let current = crate::edges::holds_key_on(c, &edge, &key)?;
                    Ok::<_, crate::error::CoreError>(st.edges.csr.bind(&edge, &key, current))
                })
                .await;
            match settled {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(edge = %peer.edge_id, error = %e, "CSR refused: its registration can't be read");
                    return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "retry later");
                }
            }
        }
        a => a,
    };
    match admission {
        CsrAdmission::Admitted => {}
        CsrAdmission::NotRegistered => return key_gone(),
        CsrAdmission::Spent | CsrAdmission::Unbound => {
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
            // The registration must still authorise the key when the certificate is released,
            // as core.db has it committed (not the registry, which a commit refreshes only after
            // it commits): a key change or deletion committed before this read drops it (api.md
            // §1 Key change). A read on a reader connection: signing stays off the writer, and the
            // read sees every commit made before it starts.
            state.edges.csr.paused_at(CsrPoint::AfterSigning).await;
            match crate::edges::holds_key(&state.db, &peer.edge_id, &peer.fingerprint).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(edge = %peer.edge_id, listener = %req.listener, "listener certificate dropped: the key is no longer registered");
                    return key_gone();
                }
                Err(e) => {
                    tracing::warn!(edge = %peer.edge_id, error = %e, "listener certificate dropped: its registration can't be read");
                    return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "retry later");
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
