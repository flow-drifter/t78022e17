//! The UI WebSocket `/api/ui/v1/events` (api.md §7): `{type, data}` text frames from the UI
//! event bus. The upgrade needs a session (`web::protect`, `401` without one) and the page's own
//! `Origin` (`https://` + Host; `http://` too with `web.tls` off), else `403`.
//!
//! **The session stays checked** (`web::session`): every [`PING`] (with the ping, on core's
//! clock) and whenever a session ends by sign-out or a password change, the socket's session is
//! checked again, without counting as a use. Once it has ended or expired, core closes the socket
//! with code [`WS_SESSION_ENDED`](super::session::WS_SESSION_ENDED) and the UI shows its sign-in
//! form. An idle or lifetime expiry is seen within 20 s, a sign-out or a password change at once.
//!
//! **`job` events** ([`forward_jobs`]): each heavy job's start and end as the heavy lane reports
//! it, with the lane's id of that run and the fields `GET jobs` returns. Paced at most one per
//! [`JOB_EVENT_GAP`]; reports waiting to be sent are coalesced per run (a run's end stands for its
//! start not sent yet, which `coalesced` counts), never across runs, even of the same job, so
//! every run's end reaches the UI, failures included, and no end stands for another run's start.
//! At most [`MAX_PENDING_JOB_REPORTS`] wait (README §2 Bounded): past it the oldest waiting
//! start, else the oldest waiting end, is dropped, counted in the next event's `dropped`, so the
//! newest report always reaches the UI.
//!
//! **Other events** (api.md §7 names the union; the spec is silent on the new ones, so they
//! follow the `job` events' style): `temp_allow` when temporary
//! allows change ([`TempAllowEvent`]: allow records ingested from an edge's log, a revoke
//! requested or acknowledged by the edge, a reported expiry passed); `dnssec` when DNSSEC
//! results are stored ([`DnssecEvent`]) and `dnssec_queued` when DNSSEC validations or
//! cross-checks are queued ([`DnssecQueuedEvent`]); `lanca` when the LAN CA's roots change
//! (`lanca::rotation::LancaEvent`) and `lanca_served` when an edge's session starts or ends, or
//! its report of the roots its TLS listeners serve changes ([`LancaServedEvent`]: the UI sees
//! edges re-issue after a rotation, go offline and come back, without polling). All but `lanca`
//! are coalesced ([`Coalesced`]): each type is sent at most once per
//! [`COALESCE_GAP`], carrying the counts since its previous event, so a burst costs one event a
//! second (README §2 Bounded). The union with every type's data is the OpenAPI schema
//! `UiEventFrame` ([`frame_schema`]).
//!
//! **Commit order.** A change is noted on the core.db writer right after the commit that made it
//! (as the alert open-set cache follows `alerts`), so notes come in commit order: an alert's
//! latest note is its state. The sole note not made on the writer is the expiry watch's
//! (`temp_allow` `expired`, from a read: a refetch hint only). An instance recovery restarts core
//! (decision record 0240): every socket ends, and a reconnecting page reads everything again.
//!
//! **`alert` and `feed_run`** (api.md §7 names both; their data is core's, in the same coalesced
//! style): a bulk delete, a provider check ingesting many feeds or many records raising alerts
//! would otherwise send one event per change to every open tab. Each event lists what changed
//! since the previous one, bounded: [`AlertEvent`] each alert once with its latest state
//! ([`MAX_EVENT_ALERTS`]), [`FeedRunEvent`] each run stored with the fields that place it
//! ([`MAX_EVENT_RUNS`]); past the bound, `*_truncated` says some went unlisted (refetch). An alert
//! is listed too when the evidence backfill or live capture changed its evidence (core.md §9
//! Evidence: `logs::evidence`), so an open alert's view re-reads its evidence then. The
//! `dnssec_queued` event covers every change to the queues `GET dnssec/queue` shows (queued,
//! joined, retried, waiting, cross-checks ended, dropped, stamped), so its view needn't poll while
//! the socket is open; stored results come as `dnssec`.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::sync::broadcast::error::RecvError;

use super::openapi::{Components, SchemaFn, schema};
use super::protect::{origin_allowed, request_authority};
use super::session::{self, Authenticated};
use crate::state::SharedState;
use std::sync::PoisonError;

/// Concurrent UI WebSockets (bounded).
const MAX_SOCKETS: usize = 64;
static OPEN: AtomicUsize = AtomicUsize::new(0);
/// The longest one frame (or the close) may take to send: a stalled client can't hold the pump
/// (and its slot) past it, nor delay shutdown or lag handling (README §2, Bounded).
const SEND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// One UI WebSocket slot; dropping it frees the slot. It moves into the upgrade callback, which
/// axum drops without calling when the upgrade fails (the client went away before the 101 was
/// written), so a failed upgrade frees its slot too.
struct Slot;

impl Slot {
    fn acquire() -> Option<Self> {
        if OPEN.fetch_add(1, Ordering::AcqRel) >= MAX_SOCKETS {
            OPEN.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Sends one frame within `deadline`; false when it failed or timed out.
async fn send_within<S: Sink<Message> + Unpin>(
    socket: &mut S,
    msg: Message,
    deadline: std::time::Duration,
) -> bool {
    matches!(tokio::time::timeout(deadline, socket.send(msg)).await, Ok(Ok(())))
}

/// UI event streams open (or upgrading) now.
pub fn open_streams() -> usize {
    OPEN.load(Ordering::Acquire)
}

pub async fn upgrade(
    State(state): State<SharedState>,
    conn: Option<axum::Extension<super::ConnTls>>,
    auth: Option<axum::Extension<Authenticated>>,
    uri: Uri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // The guard has checked the session; without one this route isn't reached.
    let Some(axum::Extension(auth)) = auth else {
        return session::unauthenticated(false);
    };
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = request_authority(&uri, &headers);
    // The scheme this connection uses; a saved web.tls change applies only at restart.
    let tls = session::conn_tls(&state, conn.as_ref().map(|c| &c.0));
    if !origin_allowed(origin, host.as_deref(), tls) {
        return (StatusCode::FORBIDDEN, "forbidden: bad Origin\n").into_response();
    }
    let Some(slot) = Slot::acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "too many event streams\n").into_response();
    };
    // Subscribe before returning 101: the client sees 101 as soon as hyper writes it, before
    // `on_upgrade`'s task starts `pump`. Events emitted in that window stay buffered in `rx`
    // instead of being missed, and if the upgrade fails axum drops the callback and `rx` with
    // `slot`.
    let rx = state.events.subscribe();
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            pump(state, socket, auth.key, rx).await;
        })
}

/// Checks whether `key` is still current using a coherent `(clock, limits)` observation inside
/// [`session::Sessions::if_current`] (without counting as a use).
fn key_status<F: Fn() -> session::PolicySnapshot>(
    sessions: &session::Sessions,
    key: &session::Key,
    limits: &F,
) -> session::IfCurrent<()> {
    sessions.if_current(key, limits, || ())
}

/// Session, clock, and deadline handles used to authorize and pace outbound WebSocket frames.
struct AuthCtx<'a, F> {
    sessions: &'a session::Sessions,
    clock: &'a crate::clock::Clock,
    shutdown: &'a tokio_util::sync::CancellationToken,
    limits: F,
    send_deadline: std::time::Duration,
}

impl<'a, F> AuthCtx<'a, F> {
    fn new(
        sessions: &'a session::Sessions,
        clock: &'a crate::clock::Clock,
        shutdown: &'a tokio_util::sync::CancellationToken,
        limits: F,
        send_deadline: std::time::Duration,
    ) -> Self {
        Self {
            sessions,
            clock,
            shutdown,
            limits,
            send_deadline,
        }
    }
}

/// Tracks the periodic [`PING`] timer across readiness waits so a ping that comes due while
/// waiting on backpressure remains due until actually sent, without spinning on an elapsed timer.
struct PingSchedule {
    next: tokio::time::Instant,
    due: bool,
}

impl PingSchedule {
    fn new(clock: &crate::clock::Clock) -> Self {
        Self {
            next: clock.instant() + PING,
            due: false,
        }
    }

    /// Resolves immediately if a ping is already due, otherwise when `self.next` is reached.
    async fn wait_due(&self, clock: &crate::clock::Clock) {
        if !self.due {
            clock.sleep_until(self.next).await;
        }
    }

    /// Marks a ping as due and advances `self.next` so readiness waits cannot spin on an
    /// already-elapsed timer while still catching later expiry ticks.
    fn mark_due(&mut self, clock: &crate::clock::Clock) {
        self.due = true;
        self.next = clock.instant() + PING;
    }

    /// Clears `due` once the ping frame has been sent and schedules the next ping.
    fn mark_sent(&mut self, clock: &crate::clock::Clock) {
        self.due = false;
        self.next = clock.instant() + PING;
    }
}

/// Result of waiting for a WebSocket sink to become ready to enqueue a frame.
#[derive(Debug, PartialEq, Eq)]
enum ReadyOutcome {
    Ready,
    SessionEnded,
    /// Policy churn left session validity inconclusive: close cleanly without 4401 and without
    /// sending an unverified frame.
    Inconclusive,
    Closed,
    Aborted,
}

/// Result of authorizing, enqueuing, and flushing one outbound WebSocket frame.
#[derive(Debug, PartialEq, Eq)]
enum SendOutcome {
    Sent,
    SessionEnded,
    /// Policy churn left session validity inconclusive: close cleanly without 4401 and without
    /// sending an unverified frame.
    Inconclusive,
    Closed,
    Aborted,
}

/// Drains any pending socket output (such as an automatic pong) and waits for `socket` to be
/// ready to accept a new frame, without holding the session store lock. Shutdown, session
/// revocation, ping-time expiry checks, and the shared absolute `deadline` stay active while
/// waiting.
async fn wait_ready_to_enqueue<S, F>(
    ctx: &AuthCtx<'_, F>,
    socket: &mut S,
    key: &session::Key,
    ended: &mut tokio::sync::watch::Receiver<u64>,
    ping: &mut PingSchedule,
    mut deadline: Pin<&mut tokio::time::Sleep>,
) -> ReadyOutcome
where
    S: Sink<Message> + Unpin,
    F: Fn() -> session::PolicySnapshot + Sync,
{
    let mut flushed = false;
    loop {
        match key_status(ctx.sessions, key, &ctx.limits) {
            session::IfCurrent::Current(()) => {}
            session::IfCurrent::Ended => return ReadyOutcome::SessionEnded,
            session::IfCurrent::Inconclusive => return ReadyOutcome::Inconclusive,
        }
        let ready = futures_util::future::poll_fn(|cx| {
            if !flushed {
                match Pin::new(&mut *socket).poll_flush(cx) {
                    std::task::Poll::Ready(Ok(())) => {
                        flushed = true;
                        Pin::new(&mut *socket).poll_ready(cx)
                    }
                    other => other,
                }
            } else {
                Pin::new(&mut *socket).poll_ready(cx)
            }
        });
        tokio::select! {
            biased;
            _ = ctx.shutdown.cancelled() => return ReadyOutcome::Aborted,
            changed = ended.changed() => {
                if changed.is_err() {
                    return ReadyOutcome::SessionEnded;
                }
                match key_status(ctx.sessions, key, &ctx.limits) {
                    session::IfCurrent::Current(()) => {}
                    session::IfCurrent::Ended => return ReadyOutcome::SessionEnded,
                    session::IfCurrent::Inconclusive => return ReadyOutcome::Inconclusive,
                }
            }
            () = ctx.clock.sleep_until(ping.next) => {
                ping.mark_due(ctx.clock);
                match key_status(ctx.sessions, key, &ctx.limits) {
                    session::IfCurrent::Current(()) => {}
                    session::IfCurrent::Ended => return ReadyOutcome::SessionEnded,
                    session::IfCurrent::Inconclusive => return ReadyOutcome::Inconclusive,
                }
            }
            () = &mut deadline => return ReadyOutcome::Aborted,
            res = ready => {
                return match res {
                    Ok(()) => ReadyOutcome::Ready,
                    Err(_) => ReadyOutcome::Closed,
                };
            }
        }
    }
}

/// Pump-owned bounded one-frame handoff slot between session authorization (under
/// `Sessions.store`) and the outside-lock transport writer (`start_send` + `poll_flush`).
///
/// Capacity is strictly one ready frame: a frame enters only after the underlying sink has
/// drained pending output (including automatic control frames) and reported readiness, and is
/// taken immediately outside `Sessions.store` so transport writes (including `tokio-tungstenite`
/// `FrameCodec::buffer_frame` writes above its 128 KiB threshold) never hold the global session
/// store mutex.
#[derive(Default)]
struct FrameHandoff {
    pending: Option<Message>,
}

/// Proof token returned by [`FrameHandoff::take`] for a single ready frame committed atomically
/// under [`session::Sessions::if_current`].
struct CommittedFrame(Message);

impl FrameHandoff {
    /// Commits one ready frame while `Sessions.store` is held (O(1) move, no I/O or framing).
    fn commit(&mut self, msg: Message) {
        debug_assert!(self.pending.is_none(), "handoff capacity is strictly one frame");
        self.pending = Some(msg);
    }

    /// Takes the single committed frame outside `Sessions.store` for the transport writer.
    fn take(&mut self) -> Option<CommittedFrame> {
        self.pending.take().map(CommittedFrame)
    }
}

/// Writes and flushes one already-committed frame outside `Sessions.store` under the same
/// absolute `deadline` shared with pre-admission readiness waiting.
async fn write_committed_frame<S, F>(
    ctx: &AuthCtx<'_, F>,
    socket: &mut S,
    frame: CommittedFrame,
    mut deadline: Pin<&mut tokio::time::Sleep>,
) -> SendOutcome
where
    S: Sink<Message> + Unpin,
    F: Fn() -> session::PolicySnapshot + Sync,
{
    // Acquiring the session lock can take us past the send deadline after readiness.
    if ctx.shutdown.is_cancelled() || tokio::time::Instant::now() >= deadline.deadline() {
        return SendOutcome::Aborted;
    }
    if Pin::new(&mut *socket).start_send(frame.0).is_err() {
        return SendOutcome::Closed;
    }
    let flush = futures_util::future::poll_fn(|cx| Pin::new(&mut *socket).poll_flush(cx));
    tokio::select! {
        biased;
        _ = ctx.shutdown.cancelled() => SendOutcome::Aborted,
        () = &mut deadline => SendOutcome::Aborted,
        res = flush => match res {
            Ok(()) => SendOutcome::Sent,
            Err(_) => SendOutcome::Closed,
        },
    }
}

/// Sends `frame.msg` to `socket` only if `key` is still current once `socket` has actually
/// drained pending output (including automatic control frames) and become ready.
///
/// Readiness waiting, transport `start_send` (which in `tokio-tungstenite` can drive writes above
/// its 128 KiB buffer threshold), and `poll_flush` all run outside `Sessions.store` under one
/// shared absolute `ctx.send_deadline`. Only the O(1) commit of the single ready frame into
/// `handoff` executes inside [`session::Sessions::if_current`].
async fn send_authorized_to<S, F>(
    ctx: &AuthCtx<'_, F>,
    socket: &mut S,
    handoff: &mut FrameHandoff,
    key: &session::Key,
    ended: &mut tokio::sync::watch::Receiver<u64>,
    ping: &mut PingSchedule,
    frame: Message,
) -> SendOutcome
where
    S: Sink<Message> + Unpin,
    F: Fn() -> session::PolicySnapshot + Sync,
{
    let deadline = tokio::time::sleep_until(tokio::time::Instant::now() + ctx.send_deadline);
    tokio::pin!(deadline);
    match wait_ready_to_enqueue(ctx, socket, key, ended, ping, deadline.as_mut()).await {
        ReadyOutcome::Ready => {}
        ReadyOutcome::SessionEnded => return SendOutcome::SessionEnded,
        ReadyOutcome::Inconclusive => return SendOutcome::Inconclusive,
        ReadyOutcome::Aborted => return SendOutcome::Aborted,
        ReadyOutcome::Closed => return SendOutcome::Closed,
    }
    if ctx.shutdown.is_cancelled() || deadline.as_ref().is_elapsed() {
        return SendOutcome::Aborted;
    }
    match ctx
        .sessions
        .if_current(key, &ctx.limits, || handoff.commit(frame))
    {
        session::IfCurrent::Current(()) => {}
        session::IfCurrent::Ended => return SendOutcome::SessionEnded,
        session::IfCurrent::Inconclusive => return SendOutcome::Inconclusive,
    }
    let Some(committed) = handoff.take() else {
        return SendOutcome::Sent;
    };
    write_committed_frame(ctx, socket, committed, deadline).await
}

enum DataEvent<E> {
    Inbound(Option<Result<Message, E>>),
    Broadcast(Result<crate::state::UiEvent, RecvError>),
}

/// Polls inbound socket traffic and the broadcast receiver fairly by alternating which branch is
/// checked first across data turns so neither can starve the other.
async fn next_data<S, E>(
    socket: &mut S,
    rx: &mut tokio::sync::broadcast::Receiver<crate::state::UiEvent>,
    prefer_rx: bool,
) -> DataEvent<E>
where
    S: Stream<Item = Result<Message, E>> + Unpin,
{
    if prefer_rx {
        tokio::select! {
            biased;
            ev = rx.recv() => DataEvent::Broadcast(ev),
            msg = socket.next() => DataEvent::Inbound(msg),
        }
    } else {
        tokio::select! {
            biased;
            msg = socket.next() => DataEvent::Inbound(msg),
            ev = rx.recv() => DataEvent::Broadcast(ev),
        }
    }
}

/// How often an open UI WebSocket is pinged and its session checked again.
pub const PING: std::time::Duration = std::time::Duration::from_secs(20);

async fn pump(
    state: SharedState,
    socket: WebSocket,
    key: session::Key,
    rx: tokio::sync::broadcast::Receiver<crate::state::UiEvent>,
) {
    let ctx = AuthCtx::new(
        &state.auth.sessions,
        &state.clock,
        &state.shutdown,
        || session::PolicySnapshot::from_settings(state.settings()),
        SEND_DEADLINE,
    );
    pump_stream(&ctx, socket, key, rx).await;
}

async fn pump_stream<S, E, F>(
    ctx: &AuthCtx<'_, F>,
    mut socket: S,
    key: session::Key,
    mut rx: tokio::sync::broadcast::Receiver<crate::state::UiEvent>,
) where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    F: Fn() -> session::PolicySnapshot + Sync,
{
    let mut ended = ctx.sessions.ended();
    // On core's clock, which measures the session's age too (a test drives both).
    let mut ping = PingSchedule::new(ctx.clock);
    let mut handoff = FrameHandoff::default();
    let mut prefer_rx = false;
    // The upgrade checked the session before the handshake, but `ended` only reports what ends
    // from here on: a sign-out between the two (the browser's 101 arrives first) would leave the
    // socket open until the next ping. So the session is checked once more now that `ended` is
    // subscribed, before forwarding anything buffered in `rx`. An inconclusive check under policy
    // churn closes cleanly without 4401 (leaving the stored session intact so the browser
    // reconnects rather than signing out) and without sending any unverified buffered frames.
    let session_ended = match key_status(ctx.sessions, &key, &ctx.limits) {
        session::IfCurrent::Ended => true,
        session::IfCurrent::Inconclusive => false,
        session::IfCurrent::Current(()) => loop {
            tokio::select! {
                biased;
                _ = ctx.shutdown.cancelled() => break false,
                changed = ended.changed() => {
                    // A sign-out or a password change ended sessions: this one, maybe.
                    if changed.is_err() {
                        break true;
                    }
                    match key_status(ctx.sessions, &key, &ctx.limits) {
                        session::IfCurrent::Current(()) => {}
                        session::IfCurrent::Ended => break true,
                        session::IfCurrent::Inconclusive => break false,
                    }
                }
                () = ping.wait_due(ctx.clock) => {
                    ping.mark_due(ctx.clock);
                    match send_authorized_to(
                        ctx,
                        &mut socket,
                        &mut handoff,
                        &key,
                        &mut ended,
                        &mut ping,
                        Message::Ping(Vec::new().into()),
                    )
                    .await
                    {
                        SendOutcome::Sent => ping.mark_sent(ctx.clock),
                        SendOutcome::SessionEnded => break true,
                        SendOutcome::Aborted => return,
                        SendOutcome::Inconclusive | SendOutcome::Closed => break false,
                    }
                }
                event = next_data(&mut socket, &mut rx, prefer_rx) => match event {
                    DataEvent::Inbound(msg) => {
                        prefer_rx = true;
                        match msg {
                            // The UI sends nothing but control frames; anything else is ignored.
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break false,
                            Some(Ok(_)) => {}
                        }
                    }
                    DataEvent::Broadcast(ev) => {
                        prefer_rx = false;
                        match ev {
                            Ok(ev) => {
                                let Ok(text) = serde_json::to_string(&ev) else { continue };
                                match send_authorized_to(
                                    ctx,
                                    &mut socket,
                                    &mut handoff,
                                    &key,
                                    &mut ended,
                                    &mut ping,
                                    Message::Text(text.into()),
                                )
                                .await
                                {
                                    SendOutcome::Sent => {}
                                    SendOutcome::SessionEnded => break true,
                                    SendOutcome::Aborted => return,
                                    SendOutcome::Inconclusive | SendOutcome::Closed => break false,
                                }
                            }
                            Err(RecvError::Lagged(n)) => {
                                // Too slow: tell the UI to refetch, then drop the stream; it reconnects.
                                let msg = serde_json::json!({"type": "lagged", "data": {"missed": n}}).to_string();
                                match send_authorized_to(
                                    ctx,
                                    &mut socket,
                                    &mut handoff,
                                    &key,
                                    &mut ended,
                                    &mut ping,
                                    Message::Text(msg.into()),
                                )
                                .await
                                {
                                    SendOutcome::SessionEnded => break true,
                                    SendOutcome::Aborted => return,
                                    SendOutcome::Sent => {
                                        break matches!(
                                            key_status(ctx.sessions, &key, &ctx.limits),
                                            session::IfCurrent::Ended
                                        );
                                    }
                                    SendOutcome::Inconclusive | SendOutcome::Closed => break false,
                                }
                            }
                            Err(RecvError::Closed) => break false,
                        }
                    }
                },
            }
        },
    };
    // A send interrupted by shutdown or its deadline returns directly above: closing the sink would flush the frame again.
    if session_ended {
        let frame = CloseFrame {
            code: session::WS_SESSION_ENDED,
            reason: "session ended".into(),
        };
        let _ = send_within(&mut socket, Message::Close(Some(frame)), ctx.send_deadline).await;
    } else {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort connection close")]
        let _ = tokio::time::timeout(ctx.send_deadline, socket.close()).await;
    }
}

/// The shortest time between two `job` events (README §2 Bounded): ten a second at most.
pub const JOB_EVENT_GAP: std::time::Duration = std::time::Duration::from_millis(100);
/// Job reports that may wait for their `job` events (README §2 Bounded; policy choice): 6.4 s of
/// events at [`JOB_EVENT_GAP`].
pub const MAX_PENDING_JOB_REPORTS: usize = 64;

/// A `job` event's data: one heavy job's start or end, then the lanes' state as
/// `GET jobs` returns it.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct JobEvent {
    /// `start` (its first step) or `end`.
    pub phase: &'static str,
    /// The heavy lane's id of this run: its start and end carry the same one; another run of the
    /// same job another (a newer run can start before an older one ends).
    pub run: u64,
    /// `kind:target`, as `heavy_running` names it.
    pub job: String,
    pub kind: String,
    pub target: String,
    /// At the end: `ok`, `failed`, or `superseded` (a newer job of its kind and target replaced
    /// it between steps); null at the start.
    pub outcome: Option<&'static str>,
    /// At the end: from its first step to its end, in milliseconds.
    pub ms: Option<u64>,
    /// Earlier reports of this run this event stands for, not sent (its start, when its end came
    /// before the start's event could be sent).
    pub coalesced: u64,
    /// Job reports dropped since the previous `job` event because at most 64 may wait, with those
    /// they stood for: when not 0, some jobs' starts or ends were never sent (refetch `GET jobs`
    /// and the runs). Every report is sent, counted in a sent event's `coalesced`, or counted
    /// here.
    // The bound: MAX_PENDING_JOB_REPORTS (a test checks the number above).
    pub dropped: u64,
    #[serde(flatten)]
    pub jobs: super::api::JobsView,
}

/// Job reports waiting for their events, oldest first: at most one start per run (its end
/// replaces it), every end, at most [`MAX_PENDING_JOB_REPORTS`] in all.
#[derive(Default)]
struct Pending {
    /// Each report with the earlier reports of its run it replaced.
    queue: std::collections::VecDeque<(crate::scheduler::JobRun, u64)>,
    /// Reports dropped past the bound since the last event.
    dropped: u64,
}

impl Pending {
    fn push(&mut self, run: crate::scheduler::JobRun) {
        // This run's start not sent yet: its end stands for it. Matched by the run, not the job: a
        // newer run of the job may have started before this one ended, and its start stays.
        let mut coalesced = 0;
        if let Some(i) = self
            .queue
            .iter()
            .position(|(r, _)| r.outcome.is_none() && r.run == run.run)
            && let Some((_, c)) = self.queue.remove(i)
        {
            coalesced = c + 1;
        }
        if self.queue.len() >= MAX_PENDING_JOB_REPORTS {
            let oldest_start = self.queue.iter().position(|(r, _)| r.outcome.is_none());
            if let Some((_, c)) = self.queue.remove(oldest_start.unwrap_or(0)) {
                // With the reports it stood for.
                self.dropped += 1 + c;
            }
        }
        self.queue.push_back((run, coalesced));
    }

    /// The oldest report, how many of its run's it replaced, and the reports dropped since the
    /// last one.
    fn pop(&mut self) -> Option<(crate::scheduler::JobRun, u64, u64)> {
        let (run, coalesced) = self.queue.pop_front()?;
        Some((run, coalesced, std::mem::take(&mut self.dropped)))
    }
}

/// Sends a `job` event for each heavy job's start and end (api.md §7), paced by
/// [`JOB_EVENT_GAP`]. The lane's observer only queues the report ([`Pending`]: never blocking
/// the worker, holding no reference to the state); a task sends them, oldest first, until
/// shutdown.
pub fn forward_jobs(state: &SharedState) {
    let slot = std::sync::Arc::new((
        std::sync::Mutex::new(Pending::default()),
        tokio::sync::Notify::new(),
    ));
    let s2 = slot.clone();
    // Job durations for `job_ms{kind}` (core.md §10): heavy jobs as they end, light jobs timed by
    // their lane.
    let metrics = state.metrics.clone();
    state.scheduler.heavy.observe(std::sync::Arc::new(move |run| {
        if let (Some(_), Some(ms)) = (run.outcome, run.ms) {
            metrics.jobs.record(&run.kind, ms);
        }
        if let Ok(mut p) = s2.0.lock() {
            p.push(run);
        }
        s2.1.notify_one();
    }));
    let metrics = state.metrics.clone();
    state
        .scheduler
        .light
        .time_jobs(std::sync::Arc::new(move |kind, ms| metrics.jobs.record(kind, ms)));
    let weak = std::sync::Arc::downgrade(state);
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        loop {
            let next = match slot.0.lock() {
                Ok(mut p) => p.pop(),
                Err(_) => return,
            };
            let Some((run, coalesced, dropped)) = next else {
                // Nothing waiting: a report queued after the look above has left a permit.
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = slot.1.notified() => continue,
                }
            };
            let Some(state) = weak.upgrade() else { return };
            let ev = JobEvent {
                phase: if run.outcome.is_some() { "end" } else { "start" },
                run: run.run,
                job: run.job,
                kind: run.kind,
                target: run.target,
                outcome: run.outcome,
                ms: run.ms,
                coalesced,
                dropped,
                jobs: super::api::jobs_view(&state),
            };
            if let Ok(data) = serde_json::to_value(&ev) {
                state.events.send("job", data);
            }
            drop(state);
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(JOB_EVENT_GAP) => {}
            }
        }
    });
}

/// A `temp_allow` event's data: temporary allows changed since the previous
/// `temp_allow` event (coalesced: at most one a second). Refetch `GET temp-allows` (and a
/// device's or profile's `query-summary`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct TempAllowEvent {
    /// The edges whose allows changed, at most 64.
    // The bound: MAX_EVENT_EDGES (a test checks the number above).
    pub edges: Vec<String>,
    /// More edges changed than `edges` lists.
    pub edges_truncated: bool,
    /// Allow records (`created`, `extended`, `revoked`, `expired`) stored from the edges' logs.
    pub ingested: u64,
    /// Allows whose reported expiry passed (core marks them `expired`).
    pub expired: u64,
    /// Revokes requested in the UI.
    pub revoke_requested: u64,
    /// Allows whose revoke an edge acknowledged (now `revoked`).
    pub revoke_acked: u64,
    /// Temporary allows asked for from core, or reported by an edge (`GET allow-grants`).
    pub grants: u64,
}

/// What changed about temporary allows ([`Coalesced::temp_allow`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowChange {
    Ingested(u64),
    Expired(u64),
    RevokeRequested,
    RevokeAcked(u64),
    /// A grant was asked for, rechecked by core, or reported by an edge.
    Granted,
}

/// A `dnssec` event's data: DNSSEC validation results stored since the previous
/// `dnssec` event (coalesced: at most one a second). Refetch the DNSSEC queue and results.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct DnssecEvent {
    pub results: u64,
    /// By outcome: `secure`, `insecure`, `bogus`, `indeterminate`.
    pub outcomes: std::collections::BTreeMap<String, u64>,
}

/// A `dnssec_queued` event's data: the DNSSEC validation and cross-check queues
/// changed since the previous `dnssec_queued` event (coalesced: at most one a second). Refetch
/// the DNSSEC queue (`GET dnssec/queue`). Every change to what it shows sends one, except a
/// validation result stored, which sends `dnssec` instead (the item leaves the queue then), and
/// a recovery, which restarts core.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct DnssecQueuedEvent {
    /// Answers queued for validation (`dnssec_queue`).
    pub validation: u64,
    /// Names queued for the cross-check of unsigned answers.
    pub crosscheck: u64,
    /// Records that joined a queued validation (its records, edges, clients and groups).
    pub joined: u64,
    /// Validations rescheduled after a failed request (`attempts` moved), with backoff.
    pub retried: u64,
    /// Validations rescheduled to wait while no edge DoH listener is reachable: each
    /// item's `next_at` moves 30 s on, no attempt used, so each comes again in the queue's order.
    pub waiting: u64,
    /// Cross-checks rescheduled after a failed query (3 attempts in all).
    pub crosscheck_retried: u64,
    /// Cross-checks that ended (agree, disagree or no answer) and left the queue.
    pub crosscheck_ended: u64,
    /// Items dropped from either queue: older than the retention window, or queued while the
    /// cross-check is off.
    pub dropped: u64,
    /// Items of either queue given their times once the wall clock was synchronised.
    pub stamped: u64,
}

impl DnssecQueuedEvent {
    fn add(&mut self, o: &Self) {
        for (a, b) in [
            (&mut self.validation, o.validation),
            (&mut self.crosscheck, o.crosscheck),
            (&mut self.joined, o.joined),
            (&mut self.retried, o.retried),
            (&mut self.waiting, o.waiting),
            (&mut self.crosscheck_retried, o.crosscheck_retried),
            (&mut self.crosscheck_ended, o.crosscheck_ended),
            (&mut self.dropped, o.dropped),
            (&mut self.stamped, o.stamped),
        ] {
            *a = a.saturating_add(b);
        }
    }
}

/// A `lanca_served` event's data: edges' sessions started (a `hello`) or ended, or
/// their reports of the root each TLS listener's certificate comes from changed, since the
/// previous `lanca_served` event (coalesced: at most one a second). Refetch `GET settings`: `lanca.listeners` holds each listener's state (`current`,
/// `other_root`, `none`, `offline`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct LancaServedEvent {
    /// The edges whose reports or sessions changed, at most 64.
    // The bound: MAX_EVENT_EDGES (a test checks the number above).
    pub edges: Vec<String>,
    /// More edges changed than `edges` lists.
    pub edges_truncated: bool,
    /// Changes noted (sessions that started or ended, reports that changed).
    pub reports: u64,
}

/// Query records whose background lookup timings changed (coalesced, at most one a second).
#[derive(Default, serde::Serialize, schemars::JsonSchema)]
pub struct LookupTraceEvent {
    /// Log detail IDs to refresh, at most 128.
    pub records: std::collections::BTreeSet<String>,
    /// More records changed than fit in this event.
    pub truncated: bool,
}

/// Query records whose late reply delivery timing was attached (coalesced, at most one a second).
#[derive(Default, serde::Serialize, schemars::JsonSchema)]
pub struct LogDeliveryEvent {
    /// Log detail IDs to refresh, at most 128.
    pub records: std::collections::BTreeSet<String>,
    /// More records changed than fit in this event.
    pub truncated: bool,
}

pub(crate) const MAX_TRACE_RECORDS: usize = 128;

/// An `edge_status` event's data: an edge's session or live state changed.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct EdgeStatusEvent {
    pub edge: String,
    /// `hello`, `heartbeat` or `session_ended`.
    pub event: String,
}

/// A `bundle_version` event's data: a bundle build ended.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct BundleVersionEvent {
    pub bundle: String,
    /// The head it built, null when it built none.
    pub head: Option<String>,
    /// A new head was published.
    pub published: bool,
    /// The build's statistics (`GET bundles/{id}/versions` keeps them per version).
    pub stats: serde_json::Value,
}

/// A `feed_run` event's data: feed runs stored since the previous `feed_run` event
/// (coalesced: at most one a second). Refetch the feeds' and providers' statuses and runs;
/// `GET feeds/{id}/runs/{run}` has each run's counts, errors and samples.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[schemars(transform = crate::web::openapi::sent_always)]
pub struct FeedRunEvent {
    /// The runs stored, in the order they were stored, at most 64: every run of a feed, not only
    /// its latest (a manual feed's editor places each save a run read).
    // The bound: MAX_EVENT_RUNS (a test checks the number above).
    pub runs: Vec<FeedRunItem>,
    /// More runs were stored than `runs` lists: any feed's runs may have changed (an editor
    /// re-reads its feed's runs; a cached manual file is stale).
    pub runs_truncated: bool,
    /// Runs stored since the previous event, listed or not.
    pub stored: u64,
}

/// One stored feed run in a `feed_run` event: what places it (for a manual feed, the
/// version and save time it read). Every field is always sent, null where it has no value.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[schemars(transform = crate::web::openapi::sent_always)]
pub struct FeedRunItem {
    pub feed: String,
    pub run: i64,
    /// `download`, `save`, `reingest`, `expire`, `import` or `rebuild`.
    pub kind: String,
    /// `accepted`, `held`, `rejected` or `entries_expired`.
    pub status: String,
    /// The update gate that held or rejected it.
    pub gate: Option<String>,
    /// The file version it read.
    pub version: Option<String>,
    /// For a manual feed: the save time of the file it read; null for other feeds.
    pub saved_at: Option<String>,
    /// An accepted run that reused an earlier run's entries: that run.
    pub source_run: Option<i64>,
}

/// An `alert` event's data: alerts raised, repeated, updated, resolved or deleted,
/// or whose evidence changed, since the previous `alert` event (coalesced: at most one a second).
/// Refetch the alert lists (and an alert's evidence that is shown, when `alerts` lists it not
/// deleted, or is truncated).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[schemars(transform = crate::web::openapi::sent_always)]
pub struct AlertEvent {
    /// Each alert that changed, once, with its state after its latest change, in the order of
    /// their first change; at most 64.
    // The bound: MAX_EVENT_ALERTS (a test checks the number above).
    pub alerts: Vec<AlertEventItem>,
    /// More alerts changed than `alerts` lists: any alert may have changed.
    pub alerts_truncated: bool,
    /// Changes since the previous event, listed or not, one for each: a raise (new, repeated or
    /// reopened), an update of only an alert's details (more names, edges or clients joining
    /// it), a resolve (also an alert resolved again by hand that already was), a deletion, and
    /// each committed change to an alert's evidence (records copied or counted).
    pub changes: u64,
}

/// One alert in an `alert` event (`GET alerts/{id}` has the rest). Every field is always sent.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[schemars(transform = crate::web::openapi::sent_always)]
pub struct AlertEventItem {
    pub id: i64,
    pub kind: String,
    /// `open` or `resolved`; null once deleted.
    pub state: Option<crate::alerts::AlertState>,
    /// Its raises so far (`Alert.count`).
    pub count: i64,
    /// Deleted: gone with its history and evidence (ids are never reused).
    pub deleted: bool,
}

impl AlertEventItem {
    /// An alert as it stands after a raise or a resolve.
    pub fn of(a: &crate::alerts::Alert) -> Self {
        Self {
            id: a.id,
            kind: a.kind.clone(),
            state: Some(a.state),
            count: a.count,
            deleted: false,
        }
    }

    /// A deleted alert, with the kind and count it had.
    pub fn deleted(id: i64, kind: String, count: i64) -> Self {
        Self {
            id,
            kind,
            state: None,
            count,
            deleted: true,
        }
    }
}

/// A `lagged` frame's data: this socket missed `missed` events (it closes next; refetch).
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct LaggedEvent {
    pub missed: u64,
}

/// The UI WebSocket's frame types and their data types (api.md §7 union), for the OpenAPI
/// document's `UiEventFrame`.
pub const FRAME_TYPES: &[(&str, SchemaFn)] = &[
    ("alert", schema::<AlertEvent>),
    ("edge_status", schema::<EdgeStatusEvent>),
    ("job", schema::<JobEvent>),
    ("feed_run", schema::<FeedRunEvent>),
    ("bundle_version", schema::<BundleVersionEvent>),
    ("temp_allow", schema::<TempAllowEvent>),
    ("dnssec", schema::<DnssecEvent>),
    ("dnssec_queued", schema::<DnssecQueuedEvent>),
    ("lanca", schema::<crate::lanca::rotation::LancaEvent>),
    ("lanca_served", schema::<LancaServedEvent>),
    ("lookup_trace", schema::<LookupTraceEvent>),
    ("log_delivery", schema::<LogDeliveryEvent>),
    ("lagged", schema::<LaggedEvent>),
];

/// The `UiEventFrame` component: `{type, data}`, one variant per [`FRAME_TYPES`] entry (the
/// `GET events` operation's frames).
pub fn frame_schema(c: &mut Components) -> serde_json::Value {
    let variants: Vec<serde_json::Value> = FRAME_TYPES
        .iter()
        .map(|(t, data)| {
            serde_json::json!({
                "type": "object",
                "properties": {
                    "type": {"type": "string", "const": t},
                    "data": data(c)
                },
                "required": ["type", "data"]
            })
        })
        .collect();
    c.define("UiEventFrame", |_| {
        serde_json::json!({
            "description": "One UI WebSocket frame (`/api/ui/v1/events`): `{type, data}`. `alert`, `feed_run`, `temp_allow`, `dnssec`, `dnssec_queued`, `lookup_trace`, `log_delivery` and `lanca_served` are coalesced (at most one per type a second, carrying what changed since the previous one, bounded); `lagged` comes before the socket closes for a client too slow to keep up.",
            "oneOf": variants
        })
    })
}

/// The shortest time between two coalesced events of one type (README §2 Bounded): one a second.
pub const COALESCE_GAP: std::time::Duration = std::time::Duration::from_secs(1);
/// Edges one `temp_allow` or `lanca_served` event names at most (README §2 Bounded).
pub const MAX_EVENT_EDGES: usize = 64;
/// Alerts one `alert` event lists at most (README §2 Bounded; policy choice, as
/// [`MAX_EVENT_EDGES`]).
pub const MAX_EVENT_ALERTS: usize = 64;
/// Runs one `feed_run` event lists at most (README §2 Bounded; policy choice, as
/// [`MAX_EVENT_EDGES`]).
pub const MAX_EVENT_RUNS: usize = 64;

/// Adds `edge` to an event's bounded edge list (at most [`MAX_EVENT_EDGES`], each once).
fn note_edge(edges: &mut Vec<String>, truncated: &mut bool, edge: &str) {
    if !edges.iter().any(|x| x == edge) {
        if edges.len() < MAX_EVENT_EDGES {
            edges.push(edge.to_string());
        } else {
            *truncated = true;
        }
    }
}

fn note_trace_records(
    records: &mut std::collections::BTreeSet<String>,
    truncated: &mut bool,
    incoming: Vec<String>,
) {
    for id in incoming {
        if records.len() == MAX_TRACE_RECORDS && !records.contains(&id) {
            *truncated = true;
            break;
        }
        records.insert(id);
    }
}

/// The coalesced events taken for sending ([`Coalesced::take`], tests).
#[cfg(test)]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    pub(crate) alert: Option<AlertEvent>,
    pub(crate) feed_run: Option<FeedRunEvent>,
    pub(crate) temp: Option<TempAllowEvent>,
    pub(crate) dnssec: Option<DnssecEvent>,
    pub(crate) dnssec_queued: Option<DnssecQueuedEvent>,
    pub(crate) lanca_served: Option<LancaServedEvent>,
}

#[cfg(test)]
impl Taken {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Coalesced UI events waiting to be sent (module docs): the counts since each type's previous
/// event, merged, so what waits is bounded whatever the burst. Changes are noted on the core.db
/// writer right after their commit, so each type's notes come in commit order.
#[derive(Default)]
pub struct Coalesced {
    alert: std::sync::Mutex<Option<AlertEvent>>,
    feed_run: std::sync::Mutex<Option<FeedRunEvent>>,
    temp: std::sync::Mutex<Option<TempAllowEvent>>,
    dnssec: std::sync::Mutex<Option<DnssecEvent>>,
    dnssec_queued: std::sync::Mutex<Option<DnssecQueuedEvent>>,
    lookup_trace: std::sync::Mutex<Option<LookupTraceEvent>>,
    log_delivery: std::sync::Mutex<Option<LogDeliveryEvent>>,
    lanca_served: std::sync::Mutex<Option<LancaServedEvent>>,
    /// Held across a whole take-and-send pass ([`Coalesced::send_waiting`]), so the forwarder
    /// and a flush (tests) are ordered, while notes (on the core.db writer) only ever hold a
    /// slot's lock for a moment and never wait for a send.
    send_order: std::sync::Mutex<()>,
    wake: tokio::sync::Notify,
    /// Allow records arrived: the expiry watch looks again (a new allow may expire first).
    allows_ingested: tokio::sync::Notify,
}

/// Takes the event waiting in `slot`, if any (holding the slot's lock only for the take), and
/// sends it. Called only under [`Coalesced::send_order`], so a flush ([`Coalesced::send_waiting`])
/// is ordered with the forwarder: an event taken before the flush has been
/// sent when the flush returns. True when one was sent.
fn send_slot<T: serde::Serialize>(
    slot: &std::sync::Mutex<Option<T>>,
    events: &crate::state::UiEvents,
    kind: &str,
) -> bool {
    let taken = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    let Some(ev) = taken else { return false };
    if let Ok(data) = serde_json::to_value(ev) {
        events.send(kind, data);
    }
    true
}

impl Coalesced {
    /// Notes an alert's change (sent with the next `alert` event): listed once, with its latest
    /// state, while fewer than [`MAX_EVENT_ALERTS`] are. Notes come in commit order (module
    /// docs), so the latest is the alert's state: a raise after a deletion lists it live (ids
    /// are never reused).
    pub fn alert(&self, item: AlertEventItem) {
        {
            let mut g = self.alert.lock().unwrap_or_else(PoisonError::into_inner);
            let e = g.get_or_insert_with(AlertEvent::default);
            e.changes = e.changes.saturating_add(1);
            if let Some(listed) = e.alerts.iter_mut().find(|a| a.id == item.id) {
                *listed = item;
            } else if e.alerts.len() < MAX_EVENT_ALERTS {
                e.alerts.push(item);
            } else {
                e.alerts_truncated = true;
            }
        }
        self.wake.notify_one();
    }

    /// Notes `n` alert changes that aren't listed (sent with the next `alert` event as
    /// `alerts_truncated`: any alert may have changed).
    pub fn alerts_unlisted(&self, n: u64) {
        if n == 0 {
            return;
        }
        {
            let mut g = self.alert.lock().unwrap_or_else(PoisonError::into_inner);
            let e = g.get_or_insert_with(AlertEvent::default);
            e.changes = e.changes.saturating_add(n);
            e.alerts_truncated = true;
        }
        self.wake.notify_one();
    }

    /// Notes a stored feed run (sent with the next `feed_run` event): listed while fewer than
    /// [`MAX_EVENT_RUNS`] are.
    pub fn feed_run(&self, run: FeedRunItem) {
        {
            let mut g = self.feed_run.lock().unwrap_or_else(PoisonError::into_inner);
            let e = g.get_or_insert_with(FeedRunEvent::default);
            e.stored = e.stored.saturating_add(1);
            if e.runs.len() < MAX_EVENT_RUNS {
                e.runs.push(run);
            } else {
                e.runs_truncated = true;
            }
        }
        self.wake.notify_one();
    }

    /// Notes a temporary-allow change on `edge` (sent with the next `temp_allow` event).
    pub fn temp_allow(&self, edge: &str, change: AllowChange) {
        {
            let mut g = self.temp.lock().unwrap_or_else(PoisonError::into_inner);
            let e = g.get_or_insert_with(TempAllowEvent::default);
            note_edge(&mut e.edges, &mut e.edges_truncated, edge);
            match change {
                AllowChange::Ingested(n) => {
                    e.ingested = e.ingested.saturating_add(n);
                    self.allows_ingested.notify_one();
                }
                AllowChange::Expired(n) => e.expired = e.expired.saturating_add(n),
                AllowChange::RevokeRequested => e.revoke_requested = e.revoke_requested.saturating_add(1),
                AllowChange::RevokeAcked(n) => e.revoke_acked = e.revoke_acked.saturating_add(n),
                AllowChange::Granted => {
                    e.grants = e.grants.saturating_add(1);
                    self.allows_ingested.notify_one();
                }
            }
        }
        self.wake.notify_one();
    }

    /// Notes DNSSEC results stored, by outcome (sent with the next `dnssec` event).
    pub fn dnssec(&self, outcomes: &std::collections::BTreeMap<String, u64>) {
        let n: u64 = outcomes.values().sum();
        if n == 0 {
            return;
        }
        {
            let mut g = self.dnssec.lock().unwrap_or_else(PoisonError::into_inner);
            let e = g.get_or_insert_with(DnssecEvent::default);
            e.results = e.results.saturating_add(n);
            for (k, v) in outcomes {
                let slot = e.outcomes.entry(k.clone()).or_insert(0);
                *slot = slot.saturating_add(*v);
            }
        }
        self.wake.notify_one();
    }

    /// Notes changes to the DNSSEC and cross-check queues, counted as in [`DnssecQueuedEvent`]
    /// (sent with the next `dnssec_queued` event); none sends nothing.
    pub fn dnssec_queued(&self, changes: &DnssecQueuedEvent) {
        if *changes == DnssecQueuedEvent::default() {
            return;
        }
        self.dnssec_queued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(DnssecQueuedEvent::default)
            .add(changes);
        self.wake.notify_one();
    }

    /// Notes that `edge`'s session started or ended, or its report of its TLS listeners'
    /// roots changed (sent with the next `lanca_served` event).
    pub fn lanca_served(&self, edge: &str) {
        {
            let mut g = self.lanca_served.lock().unwrap_or_else(PoisonError::into_inner);
            let e = g.get_or_insert_with(LancaServedEvent::default);
            note_edge(&mut e.edges, &mut e.edges_truncated, edge);
            e.reports = e.reports.saturating_add(1);
        }
        self.wake.notify_one();
    }

    pub(crate) fn lookup_trace(&self, records: Vec<String>) {
        if records.is_empty() {
            return;
        }
        {
            let mut slot = self.lookup_trace.lock().unwrap_or_else(PoisonError::into_inner);
            let event = slot.get_or_insert_with(LookupTraceEvent::default);
            note_trace_records(&mut event.records, &mut event.truncated, records);
        }
        self.wake.notify_one();
    }

    pub(crate) fn log_delivery(&self, records: Vec<String>) {
        if records.is_empty() {
            return;
        }
        {
            let mut slot = self.log_delivery.lock().unwrap_or_else(PoisonError::into_inner);
            let event = slot.get_or_insert_with(LogDeliveryEvent::default);
            note_trace_records(&mut event.records, &mut event.truncated, records);
        }
        self.wake.notify_one();
    }

    /// Sends each type's waiting event now, if any, under [`Coalesced::send_order`] (a slot's lock
    /// is held only to take its event, [`send_slot`]). True when one was sent. The forwarder calls
    /// it once per gap.
    pub(crate) fn send_waiting(&self, events: &crate::state::UiEvents) -> bool {
        let _order = self.send_order.lock().unwrap_or_else(PoisonError::into_inner);
        // Each in turn, never two slot locks at once.
        let sent = [
            send_slot(&self.alert, events, "alert"),
            send_slot(&self.feed_run, events, "feed_run"),
            send_slot(&self.temp, events, "temp_allow"),
            send_slot(&self.dnssec, events, "dnssec"),
            send_slot(&self.dnssec_queued, events, "dnssec_queued"),
            send_slot(&self.lookup_trace, events, "lookup_trace"),
            send_slot(&self.log_delivery, events, "log_delivery"),
            send_slot(&self.lanca_served, events, "lanca_served"),
        ];
        sent.contains(&true)
    }

    /// The events waiting, taken (tests).
    #[cfg(test)]
    pub(crate) fn take(&self) -> Taken {
        Taken {
            alert: self.alert.lock().unwrap_or_else(PoisonError::into_inner).take(),
            feed_run: self
                .feed_run
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
            temp: self.temp.lock().unwrap_or_else(PoisonError::into_inner).take(),
            dnssec: self.dnssec.lock().unwrap_or_else(PoisonError::into_inner).take(),
            dnssec_queued: self
                .dnssec_queued
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
            lanca_served: self
                .lanca_served
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        }
    }
}

/// Sends the coalesced events (module docs) until shutdown: whatever waits, at most one event of
/// each type per [`COALESCE_GAP`]. Also watches temporary allows' reported expiries
/// ([`watch_allow_expiry`]).
pub fn forward_coalesced(state: &SharedState) {
    let slot = state.events.coalesced().clone();
    let events = state.events.clone();
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = slot.wake.notified() => {}
            }
            while slot.send_waiting(&events) {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(COALESCE_GAP) => {}
                }
            }
        }
    });
    watch_allow_expiry(state);
}

/// The longest the expiry watch sleeps before looking again (new allows arrive with the logs).
const EXPIRY_LOOK: std::time::Duration = std::time::Duration::from_secs(60);

/// Notes a `temp_allow` change when an active allow's or pending/unlogged grant's expiry passes
/// (core derives `expired` from time with no record arriving): sleeps on the shared clock until
/// the next expiry across `temp_allows` and `edge_grants`, at most [`EXPIRY_LOOK`], or until
/// allow/grant changes arrive, then counts how many expiries passed since its previous look per
/// edge. Only a UI refresh hint, so wall-clock synchronisation doesn't gate it.
fn watch_allow_expiry(state: &SharedState) {
    let weak = std::sync::Arc::downgrade(state);
    let shutdown = state.shutdown.clone();
    let clock = state.clock.clone();
    tokio::spawn(async move {
        let mut since = clock.now_ts();
        loop {
            let Some(state) = weak.upgrade() else { return };
            let (now_wall, now_mono) = clock.sample();
            let now = crate::util::ts(&now_wall);
            let from = since.clone();
            let to = now.clone();
            let r = state
                .db
                .read(move |c| {
                    let mut st = c.prepare(
                        "SELECT edge_id, count(*) FROM (
                             SELECT edge_id
                             FROM temp_allows
                             WHERE created_at IS NOT NULL AND ended_at IS NULL AND revoke_requested_at IS NULL
                               AND expires_at > ?1 AND expires_at <= ?2
                             UNION ALL
                             SELECT g.edge_id
                             FROM edge_grants g
                             LEFT JOIN temp_allows t ON t.edge_id = g.edge_id AND t.allow_id = g.grant_id
                             WHERE g.state IN ('requested', 'made') AND g.revoked_at IS NULL AND g.ended_at IS NULL
                               AND (t.allow_id IS NULL
                                    OR (t.expires_at IS NULL AND t.ended_at IS NULL AND t.revoke_requested_at IS NULL))
                               AND g.expires_at > ?1 AND g.expires_at <= ?2
                         )
                         GROUP BY edge_id LIMIT 1000",
                    )?;
                    let passed = st
                        .query_map(rusqlite::params![from, to], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let next: Option<String> = c.query_row(
                        "SELECT min(expires_at) FROM (
                             SELECT min(expires_at) AS expires_at
                             FROM temp_allows
                             WHERE created_at IS NOT NULL AND ended_at IS NULL AND revoke_requested_at IS NULL
                               AND expires_at > ?1
                             UNION ALL
                             SELECT min(g.expires_at) AS expires_at
                             FROM edge_grants g
                             LEFT JOIN temp_allows t ON t.edge_id = g.edge_id AND t.allow_id = g.grant_id
                             WHERE g.state IN ('requested', 'made') AND g.revoked_at IS NULL AND g.ended_at IS NULL
                               AND (t.allow_id IS NULL
                                    OR (t.expires_at IS NULL AND t.ended_at IS NULL AND t.revoke_requested_at IS NULL))
                               AND g.expires_at > ?1
                         )",
                        [&to],
                        |r| r.get(0),
                    )?;
                    Ok::<_, anyhow::Error>((passed, next))
                })
                .await;
            let mut wait = EXPIRY_LOOK;
            match r {
                Ok((passed, next)) => {
                    for (edge, n) in passed {
                        state
                            .events
                            .coalesced()
                            .temp_allow(&edge, AllowChange::Expired(crate::util::nonneg(n)));
                    }
                    since = now;
                    if let Some(at) = next.and_then(|t| crate::util::parse_ts(&t)) {
                        let dt = std::time::Duration::try_from(at - now_wall).unwrap_or_default();
                        // Just past the expiry, so the next look counts it.
                        wait = wait.min(dt + std::time::Duration::from_millis(50));
                    }
                }
                Err(e) => tracing::debug!(error = %format!("{e:#}"), "temporary-allow expiry watch"),
            }
            let slot = state.events.coalesced().clone();
            drop(state);
            let deadline = now_mono + wait;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = clock.sleep_until(deadline) => {}
                _ = slot.allows_ingested.notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;
    use crate::scheduler::JobRun;

    fn run(id: u64, job: &str, outcome: Option<&'static str>) -> JobRun {
        JobRun {
            run: id,
            job: job.into(),
            kind: "k".into(),
            target: job.into(),
            outcome,
            ms: outcome.map(|_| 1),
        }
    }

    fn drain(p: &mut Pending) -> Vec<(String, Option<&'static str>, u64, u64)> {
        std::iter::from_fn(|| p.pop())
            .map(|(r, c, d)| (r.job, r.outcome, c, d))
            .collect()
    }

    /// C9 (api.md §7; README §2 Bounded): coalesced events merge their counts until sent, name
    /// each edge once and at most MAX_EVENT_EDGES of them, and a taken event starts afresh.
    #[test]
    fn coalesced_events_merge_and_stay_bounded() {
        let c = Coalesced::default();
        c.temp_allow("e1", AllowChange::Ingested(2));
        c.temp_allow("e1", AllowChange::RevokeRequested);
        c.temp_allow("e2", AllowChange::RevokeAcked(3));
        c.temp_allow("e2", AllowChange::Expired(1));
        c.temp_allow("e1", AllowChange::Granted);
        c.dnssec(&[("secure".to_string(), 2), ("bogus".to_string(), 1)].into());
        c.dnssec(&[("secure".to_string(), 1)].into());
        c.dnssec(&Default::default());
        let Taken {
            temp: t, dnssec: d, ..
        } = c.take();
        assert_eq!(
            t,
            Some(TempAllowEvent {
                edges: vec!["e1".into(), "e2".into()],
                edges_truncated: false,
                ingested: 2,
                expired: 1,
                revoke_requested: 1,
                revoke_acked: 3,
                grants: 1,
            })
        );
        let d = d.unwrap();
        assert_eq!((d.results, d.outcomes["secure"], d.outcomes["bogus"]), (4, 3, 1));
        assert!(c.take().is_empty());
        for i in 0..MAX_EVENT_EDGES + 5 {
            c.temp_allow(&format!("e{i}"), AllowChange::Ingested(1));
        }
        let t = c.take().temp.unwrap();
        assert_eq!(t.edges.len(), MAX_EVENT_EDGES);
        assert!(t.edges_truncated);
        assert_eq!(t.ingested, (MAX_EVENT_EDGES + 5) as u64);
    }

    /// F9 (api.md §7; README §2 Bounded): `dnssec_queued` and `lanca_served` coalesce like the
    /// others: counts merge until sent, nothing queued sends nothing, each edge is named once and
    /// at most MAX_EVENT_EDGES of them, and a taken event starts afresh.
    #[test]
    fn queued_and_served_events_coalesce_and_stay_bounded() {
        let c = Coalesced::default();
        let q = |validation, crosscheck| DnssecQueuedEvent {
            validation,
            crosscheck,
            ..Default::default()
        };
        c.dnssec_queued(&q(0, 0));
        assert!(c.take().is_empty(), "nothing queued, no event");
        c.dnssec_queued(&q(3, 0));
        c.dnssec_queued(&q(1, 2));
        c.lanca_served("e1");
        c.lanca_served("e2");
        c.lanca_served("e1");
        let t = c.take();
        assert_eq!(
            t.dnssec_queued,
            Some(DnssecQueuedEvent {
                validation: 4,
                crosscheck: 2,
                ..Default::default()
            })
        );
        assert_eq!(
            t.lanca_served,
            Some(LancaServedEvent {
                edges: vec!["e1".into(), "e2".into()],
                edges_truncated: false,
                reports: 3,
            })
        );
        assert_eq!((t.temp, t.dnssec), (None, None));
        assert!(c.take().is_empty());
        for i in 0..MAX_EVENT_EDGES + 5 {
            c.lanca_served(&format!("e{i}"));
        }
        let s = c.take().lanca_served.unwrap();
        assert_eq!(s.edges.len(), MAX_EVENT_EDGES);
        assert!(s.edges_truncated);
        assert_eq!(s.reports, (MAX_EVENT_EDGES + 5) as u64);
    }

    fn alert_item(id: i64, state: crate::alerts::AlertState, count: i64) -> AlertEventItem {
        AlertEventItem {
            id,
            kind: "feed_held".into(),
            state: Some(state),
            count,
            deleted: false,
        }
    }

    fn run_item(feed: &str, run: i64, saved_at: &str) -> FeedRunItem {
        FeedRunItem {
            feed: feed.into(),
            run,
            kind: "download".into(),
            status: "accepted".into(),
            gate: None,
            version: Some(format!("v{run}")),
            saved_at: Some(saved_at.into()),
            source_run: None,
        }
    }

    /// api.md §7, README §2 Bounded: `alert` events coalesce: each alert listed once with its
    /// latest state (id, kind, count, deleted: what the UI refreshes an alert's evidence by), at
    /// most MAX_EVENT_ALERTS listed past which the event says it is truncated, every change
    /// counted (unlisted ones too), and a taken event starts afresh.
    #[test]
    fn alert_events_list_each_alert_once_and_stay_bounded() {
        use crate::alerts::AlertState::{Open, Resolved};
        let c = Coalesced::default();
        c.alert(alert_item(1, Open, 1));
        c.alert(alert_item(2, Open, 1));
        c.alert(alert_item(1, Open, 2));
        c.alert(alert_item(1, Resolved, 2));
        c.alert(AlertEventItem::deleted(2, "feed_held".into(), 1));
        let t = c.take();
        assert_eq!(
            t.alert,
            Some(AlertEvent {
                alerts: vec![
                    alert_item(1, Resolved, 2),
                    AlertEventItem::deleted(2, "feed_held".into(), 1)
                ],
                alerts_truncated: false,
                changes: 5,
            })
        );
        c.alerts_unlisted(0);
        assert!(c.take().is_empty(), "no change, no event");
        c.alerts_unlisted(3);
        assert_eq!(
            c.take().alert,
            Some(AlertEvent {
                alerts: vec![],
                alerts_truncated: true,
                changes: 3,
            })
        );
        assert!(c.take().is_empty());
        for i in 0..MAX_EVENT_ALERTS as i64 + 5 {
            c.alert(alert_item(i, Open, 1));
        }
        c.alert(alert_item(0, Open, 7));
        let e = c.take().alert.unwrap();
        assert_eq!(e.alerts.len(), MAX_EVENT_ALERTS);
        assert!(e.alerts_truncated);
        assert_eq!(
            e.alerts[0],
            alert_item(0, Open, 7),
            "a listed alert still updates"
        );
        assert_eq!(e.changes, MAX_EVENT_ALERTS as u64 + 6);
    }

    /// K1 (api.md §7; core.md §2): notes come in commit order, so an alert's latest note is its
    /// state: a raise after its deletion lists it live.
    #[test]
    fn a_raise_after_a_deletion_lists_the_alert_live() {
        use crate::alerts::AlertState::Open;
        let c = Coalesced::default();
        c.alert(AlertEventItem::deleted(2, "feed_held".into(), 1));
        c.alert(alert_item(2, Open, 2));
        assert_eq!(c.take().alert.unwrap().alerts, vec![alert_item(2, Open, 2)]);
    }

    #[test]
    fn lookup_trace_events_only_truncate_past_the_distinct_record_limit() {
        let events = crate::state::UiEvents::new();
        let mut rx = events.subscribe();
        let c = events.coalesced();
        c.lookup_trace(vec![]);
        assert!(!c.send_waiting(&events));
        for extra in ["0", "new"] {
            c.lookup_trace((0..MAX_TRACE_RECORDS).map(|i| i.to_string()).collect());
            c.lookup_trace(vec![extra.to_owned()]);
            assert!(c.send_waiting(&events));
            let frame = rx.try_recv().unwrap();
            assert_eq!(frame.kind, "lookup_trace");
            assert_eq!(frame.data["records"].as_array().unwrap().len(), MAX_TRACE_RECORDS);
            assert_eq!(frame.data["truncated"], extra == "new");
        }
    }

    #[test]
    fn log_delivery_events_only_truncate_past_the_distinct_record_limit() {
        let events = crate::state::UiEvents::new();
        let mut rx = events.subscribe();
        let c = events.coalesced();
        c.log_delivery(vec![]);
        assert!(!c.send_waiting(&events));
        for extra in ["0", "new"] {
            c.log_delivery((0..MAX_TRACE_RECORDS).map(|i| i.to_string()).collect());
            c.log_delivery(vec![extra.to_owned()]);
            assert!(c.send_waiting(&events));
            let frame = rx.try_recv().unwrap();
            assert_eq!(frame.kind, "log_delivery");
            assert_eq!(frame.data["records"].as_array().unwrap().len(), MAX_TRACE_RECORDS);
            assert_eq!(frame.data["truncated"], extra == "new");
        }
    }

    /// api.md §7: a flush sends every type's waiting event at once, in the order the forwarder
    /// does, and leaves nothing waiting, so what is noted after it goes in later events only.
    #[test]
    fn a_flush_sends_everything_waiting_and_starts_afresh() {
        use crate::alerts::AlertState::Open;
        let events = crate::state::UiEvents::new();
        let mut rx = events.subscribe();
        let c = events.coalesced();
        assert!(!c.send_waiting(&events), "nothing waiting, nothing sent");
        c.alert(AlertEventItem::deleted(7, "feed_held".into(), 1));
        c.feed_run(run_item("m", 1, "t1"));
        c.temp_allow("e1", AllowChange::RevokeRequested);
        c.dnssec(&[("secure".to_string(), 1)].into());
        c.dnssec_queued(&DnssecQueuedEvent {
            validation: 1,
            ..Default::default()
        });
        c.lanca_served("e1");
        c.send_waiting(&events);
        let kinds: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                "alert",
                "feed_run",
                "temp_allow",
                "dnssec",
                "dnssec_queued",
                "lanca_served"
            ]
        );
        assert!(c.take().is_empty(), "nothing left waiting");
        c.alert(alert_item(7, Open, 2));
        assert_eq!(c.take().alert.unwrap().alerts, vec![alert_item(7, Open, 2)]);
    }

    /// api.md §7, README §2 Bounded: `feed_run` events coalesce: every run stored is listed in
    /// order (two of one feed both, each with the version and save time it read, which a manual
    /// feed's editor places), at most MAX_EVENT_RUNS past which the event says it is truncated,
    /// every run counted.
    #[test]
    fn feed_run_events_list_each_run_and_stay_bounded() {
        let c = Coalesced::default();
        c.feed_run(run_item("m", 1, "t1"));
        c.feed_run(run_item("other", 2, "t0"));
        c.feed_run(run_item("m", 3, "t2"));
        let t = c.take();
        assert_eq!(
            t.feed_run,
            Some(FeedRunEvent {
                runs: vec![
                    run_item("m", 1, "t1"),
                    run_item("other", 2, "t0"),
                    run_item("m", 3, "t2")
                ],
                runs_truncated: false,
                stored: 3,
            })
        );
        assert!(c.take().is_empty());
        for i in 0..MAX_EVENT_RUNS as i64 + 5 {
            c.feed_run(run_item(&format!("f{i}"), i, "t"));
        }
        let e = c.take().feed_run.unwrap();
        assert_eq!(e.runs.len(), MAX_EVENT_RUNS);
        assert!(e.runs_truncated);
        assert_eq!(e.stored, MAX_EVENT_RUNS as u64 + 5);
    }

    /// api.md §7, core.md §8: every kind of queue change merges into the one `dnssec_queued`
    /// event (the UI's queue view refreshes on any), and a note of no change sends nothing.
    #[test]
    fn every_queue_change_merges_into_dnssec_queued() {
        let c = Coalesced::default();
        let one = DnssecQueuedEvent {
            validation: 1,
            crosscheck: 1,
            joined: 1,
            retried: 1,
            waiting: 1,
            crosscheck_retried: 1,
            crosscheck_ended: 1,
            dropped: 1,
            stamped: 1,
        };
        c.dnssec_queued(&DnssecQueuedEvent::default());
        assert!(c.take().is_empty());
        c.dnssec_queued(&one);
        c.dnssec_queued(&DnssecQueuedEvent {
            crosscheck_ended: 2,
            ..Default::default()
        });
        let e = c.take().dnssec_queued.unwrap();
        assert_eq!(
            e,
            DnssecQueuedEvent {
                crosscheck_ended: 3,
                ..one
            }
        );
    }

    /// R4 (api.md §7 `job` events): a run's end stands only for its own start. A newer run of
    /// the same job that started before the older one ended keeps its waiting start, so the UI
    /// never sees the job end while that run goes on.
    #[test]
    fn a_runs_end_never_stands_for_another_runs_start() {
        let mut p = Pending::default();
        p.push(run(1, "a", None));
        assert_eq!(drain(&mut p), vec![("a".into(), None, 0, 0)]);
        p.push(run(2, "a", None));
        p.push(run(1, "a", Some("ok")));
        let out: Vec<_> = std::iter::from_fn(|| p.pop())
            .map(|(r, c, d)| (r.run, r.outcome, c, d))
            .collect();
        assert_eq!(out, vec![(2, None, 0, 0), (1, Some("ok"), 0, 0)]);
        p.push(run(3, "a", None));
        p.push(run(3, "a", Some("failed")));
        assert_eq!(drain(&mut p), vec![("a".into(), Some("failed"), 1, 0)]);
    }

    /// X2 (api.md §7 `job` events): waiting reports coalesce per run only: a run's end stands
    /// for its start, every end is kept (another run of the same job's too), in order.
    #[test]
    fn reports_coalesce_per_run_and_keep_every_end() {
        let mut p = Pending::default();
        for r in [
            run(1, "a", None),
            run(1, "a", Some("ok")),
            run(2, "b", None),
            run(2, "b", Some("failed")),
            run(3, "a", None),
            run(3, "a", Some("ok")),
            run(4, "c", None),
        ] {
            p.push(r);
        }
        assert_eq!(
            drain(&mut p),
            vec![
                ("a".into(), Some("ok"), 1, 0),
                ("b".into(), Some("failed"), 1, 0),
                ("a".into(), Some("ok"), 1, 0),
                ("c".into(), None, 0, 0),
            ]
        );
    }

    /// X2 (README §2 Bounded): past the bound the oldest waiting start goes first, then the
    /// oldest end; the newest report is always kept, and the next event counts what was dropped.
    #[test]
    fn past_the_bound_the_oldest_start_then_the_oldest_end_is_dropped_and_counted() {
        let mut p = Pending::default();
        p.push(run(0, "s", None));
        for i in 0..MAX_PENDING_JOB_REPORTS - 1 {
            p.push(run(i as u64 + 1, &format!("e{i}"), Some("ok")));
        }
        p.push(run(100, "new", Some("failed")));
        assert_eq!(p.queue.len(), MAX_PENDING_JOB_REPORTS);
        assert!(p.queue.iter().all(|(r, _)| r.job != "s"), "the start went first");
        p.push(run(101, "newer", Some("ok")));
        assert_eq!(p.queue.len(), MAX_PENDING_JOB_REPORTS);
        let out = drain(&mut p);
        assert_eq!(
            out[0],
            ("e1".into(), Some("ok"), 0, 2),
            "e0 went next, both counted"
        );
        assert!(out[1..].iter().all(|o| o.3 == 0), "counted once");
        assert_eq!(out.last().unwrap().0, "newer");
    }

    type StartSendHook = Box<dyn FnMut(&Message) + Send>;

    struct GateSink {
        pre_flush_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        post_flush_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        enqueued: std::sync::Arc<std::sync::Mutex<Vec<Message>>>,
        flushed_len: std::sync::Arc<AtomicUsize>,
        pre_wait_polls: std::sync::Arc<AtomicUsize>,
        entered_pre_wait: std::sync::Arc<tokio::sync::Notify>,
        entered_post_wait: std::sync::Arc<tokio::sync::Notify>,
        waker: std::sync::Arc<std::sync::Mutex<Option<std::task::Waker>>>,
        on_ready: Option<Box<dyn FnMut() + Send>>,
        on_start_send: Option<StartSendHook>,
    }

    impl GateSink {
        fn new(pre_open: bool, post_open: bool) -> (Self, GateCtl) {
            let pre_flush_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(pre_open));
            let post_flush_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(post_open));
            let enqueued = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let flushed_len = std::sync::Arc::new(AtomicUsize::new(0));
            let pre_wait_polls = std::sync::Arc::new(AtomicUsize::new(0));
            let entered_pre_wait = std::sync::Arc::new(tokio::sync::Notify::new());
            let entered_post_wait = std::sync::Arc::new(tokio::sync::Notify::new());
            let waker = std::sync::Arc::new(std::sync::Mutex::new(None));
            let sink = Self {
                pre_flush_open: pre_flush_open.clone(),
                post_flush_open: post_flush_open.clone(),
                enqueued: enqueued.clone(),
                flushed_len: flushed_len.clone(),
                pre_wait_polls: pre_wait_polls.clone(),
                entered_pre_wait: entered_pre_wait.clone(),
                entered_post_wait: entered_post_wait.clone(),
                waker: waker.clone(),
                on_ready: None,
                on_start_send: None,
            };
            let ctl = GateCtl {
                pre_flush_open,
                post_flush_open,
                enqueued,
                flushed_len,
                pre_wait_polls,
                entered_pre_wait,
                entered_post_wait,
                waker,
            };
            (sink, ctl)
        }
    }

    struct GateCtl {
        pre_flush_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        post_flush_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        enqueued: std::sync::Arc<std::sync::Mutex<Vec<Message>>>,
        flushed_len: std::sync::Arc<AtomicUsize>,
        pre_wait_polls: std::sync::Arc<AtomicUsize>,
        entered_pre_wait: std::sync::Arc<tokio::sync::Notify>,
        entered_post_wait: std::sync::Arc<tokio::sync::Notify>,
        waker: std::sync::Arc<std::sync::Mutex<Option<std::task::Waker>>>,
    }

    impl GateCtl {
        fn open_pre(&self) {
            self.pre_flush_open.store(true, Ordering::Release);
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }

        fn open_post(&self) {
            self.post_flush_open.store(true, Ordering::Release);
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }

        async fn wait_pre(&self, phase: &str) {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                self.entered_pre_wait.notified(),
            )
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for pre-enqueue readiness wait: {phase}"));
        }

        async fn wait_post(&self, phase: &str) {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                self.entered_post_wait.notified(),
            )
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for post-enqueue flush wait: {phase}"));
        }
    }

    impl Stream for GateSink {
        type Item = Result<Message, ()>;

        fn poll_next(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    impl Sink<Message> for GateSink {
        type Error = ();

        fn poll_ready(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            if let Some(cb) = self.on_ready.as_mut() {
                cb();
            }
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            if let Some(cb) = self.on_start_send.as_mut() {
                cb(&item);
            }
            self.enqueued.lock().unwrap().push(item);
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            let enqueued_len = self.enqueued.lock().unwrap().len();
            let has_unflushed = enqueued_len > self.flushed_len.load(Ordering::Acquire);
            if !has_unflushed {
                if self.pre_flush_open.load(Ordering::Acquire) {
                    return std::task::Poll::Ready(Ok(()));
                }
                self.pre_wait_polls.fetch_add(1, Ordering::AcqRel);
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                self.entered_pre_wait.notify_one();
                std::task::Poll::Pending
            } else {
                if self.post_flush_open.load(Ordering::Acquire) {
                    self.flushed_len.store(enqueued_len, Ordering::Release);
                    return std::task::Poll::Ready(Ok(()));
                }
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                self.entered_post_wait.notify_one();
                std::task::Poll::Pending
            }
        }

        fn poll_close(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            self.poll_flush(cx)
        }
    }

    /// Deterministic unit checks for `send_authorized_to`:
    /// - revocation or idle expiry while parked on socket readiness aborts before `start_send`,
    /// - revocation, shortened limits, or clock expiry racing with `poll_ready` are caught inside
    ///   `Sessions::if_current` before `start_send`, and
    /// - neither pre-enqueue readiness wait nor post-enqueue flush holds the session store lock.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_authorized_orders_enqueue_with_invalidation_without_holding_store_across_backpressure() {
        let time = crate::clock::ManualTime::new();
        let clock = std::sync::Arc::new(crate::clock::Clock::with_time(Some(time.clone())));
        let sessions = session::Sessions::new(clock.clone());
        let shutdown = tokio_util::sync::CancellationToken::new();
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(300),
            lifetime: std::time::Duration::from_secs(3600),
        };
        let admin = super::super::auth::Identity::local_admin();

        // 1. Revocation while blocked waiting on readiness: exits immediately without enqueueing
        //    and without holding the session store lock during backpressure.
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (mut sink, ctl) = GateSink::new(false, true);
        let s_clone = sessions.clone();
        let c_clone = clock.clone();
        let sh_clone = shutdown.clone();
        let key = auth.key;
        let task = tokio::spawn(async move {
            let mut ended = s_clone.ended();
            let mut ping = PingSchedule::new(&c_clone);
            let mut handoff = FrameHandoff::default();
            let ctx = AuthCtx::new(
                &s_clone,
                &c_clone,
                &sh_clone,
                || session::PolicySnapshot::fixed(limits),
                SEND_DEADLINE,
            );
            send_authorized_to(
                &ctx,
                &mut sink,
                &mut handoff,
                &key,
                &mut ended,
                &mut ping,
                Message::Text("alert-1".into()),
            )
            .await
        });
        ctl.wait_pre("revocation during readiness wait").await;
        assert!(matches!(
            sessions.check_key(&auth.key, limits, false),
            session::Check::Valid(_)
        ));
        sessions.end(&auth.key);
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("send task should exit after revocation during readiness wait")
            .unwrap();
        assert_eq!(outcome, SendOutcome::SessionEnded);
        assert!(ctl.enqueued.lock().unwrap().is_empty());

        // 2. Idle expiry while blocked waiting on readiness: ping tick catches expiry without
        //    waiting for the sink to drain or enqueueing the frame.
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (mut sink, ctl) = GateSink::new(false, true);
        let s_clone = sessions.clone();
        let c_clone = clock.clone();
        let sh_clone = shutdown.clone();
        let key = auth.key;
        let task = tokio::spawn(async move {
            let mut ended = s_clone.ended();
            let mut ping = PingSchedule::new(&c_clone);
            let mut handoff = FrameHandoff::default();
            let ctx = AuthCtx::new(
                &s_clone,
                &c_clone,
                &sh_clone,
                || session::PolicySnapshot::fixed(limits),
                SEND_DEADLINE,
            );
            send_authorized_to(
                &ctx,
                &mut sink,
                &mut handoff,
                &key,
                &mut ended,
                &mut ping,
                Message::Text("alert-2".into()),
            )
            .await
        });
        ctl.wait_pre("idle expiry during readiness wait").await;
        time.advance(std::time::Duration::from_secs(301));
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("send task should exit after idle expiry during readiness wait")
            .unwrap();
        assert_eq!(outcome, SendOutcome::SessionEnded);
        assert!(ctl.enqueued.lock().unwrap().is_empty());

        // 3. Revocation occurring right as `poll_ready` completes (before `ended.changed()` is
        //    polled again): `if_current` rejects before committing to `FrameHandoff` / `start_send`.
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (mut sink, ctl) = GateSink::new(true, true);
        let revoke_sessions = sessions.clone();
        let revoke_key = auth.key;
        sink.on_ready = Some(Box::new(move || revoke_sessions.end(&revoke_key)));
        let mut ended = sessions.ended();
        let mut ping = PingSchedule::new(&clock);
        let mut handoff = FrameHandoff::default();
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        assert_eq!(
            send_authorized_to(
                &ctx,
                &mut sink,
                &mut handoff,
                &auth.key,
                &mut ended,
                &mut ping,
                Message::Text("alert-3".into()),
            )
            .await,
            SendOutcome::SessionEnded
        );
        assert!(handoff.pending.is_none());
        assert!(ctl.enqueued.lock().unwrap().is_empty());

        // 4. Shortened duration limits and clock expiry racing with `poll_ready` are both
        //    observed inside `if_current` before committing to `FrameHandoff` / `start_send`.
        let idle_secs = std::sync::Arc::new(AtomicU64::new(3600));
        let policy_ver = std::sync::Arc::new(AtomicU64::new(1));
        let cur_limits = || session::Limits {
            idle: std::time::Duration::from_secs(idle_secs.load(Ordering::Acquire)),
            lifetime: std::time::Duration::from_secs(7200),
        };
        let cur_policy =
            || session::PolicySnapshot::versioned(policy_ver.load(Ordering::Acquire), cur_limits());
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), cur_limits())
            .unwrap();
        time.advance(std::time::Duration::from_secs(400));
        let (mut sink, ctl) = GateSink::new(true, true);
        let idle_shorten = idle_secs.clone();
        let ver_bump = policy_ver.clone();
        sink.on_ready = Some(Box::new(move || {
            idle_shorten.store(300, Ordering::Release);
            ver_bump.fetch_add(1, Ordering::AcqRel);
        }));
        let mut ended = sessions.ended();
        let mut ping = PingSchedule::new(&clock);
        let mut handoff = FrameHandoff::default();
        let ctx = AuthCtx::new(&sessions, &clock, &shutdown, cur_policy, SEND_DEADLINE);
        assert_eq!(
            send_authorized_to(
                &ctx,
                &mut sink,
                &mut handoff,
                &auth.key,
                &mut ended,
                &mut ping,
                Message::Text("alert-shortened-limits".into()),
            )
            .await,
            SendOutcome::SessionEnded
        );
        assert!(handoff.pending.is_none());
        assert!(ctl.enqueued.lock().unwrap().is_empty());

        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (mut sink, ctl) = GateSink::new(true, true);
        let advance_time = time.clone();
        sink.on_ready = Some(Box::new(move || {
            advance_time.advance(std::time::Duration::from_secs(301));
        }));
        let mut ended = sessions.ended();
        let mut ping = PingSchedule::new(&clock);
        let mut handoff = FrameHandoff::default();
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        assert_eq!(
            send_authorized_to(
                &ctx,
                &mut sink,
                &mut handoff,
                &auth.key,
                &mut ended,
                &mut ping,
                Message::Text("alert-clock-expired".into()),
            )
            .await,
            SendOutcome::SessionEnded
        );
        assert!(handoff.pending.is_none());
        assert!(ctl.enqueued.lock().unwrap().is_empty());

        // 5. Valid session admits into the one-frame handoff, releases `Sessions.store` BEFORE
        //    `start_send` (so unrelated auth succeeds during `start_send`), and keeps the lock
        //    free across post-enqueue flush backpressure.
        let (_, other_auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (mut sink, ctl) = GateSink::new(false, false);
        let check_sessions = sessions.clone();
        let other_key = other_auth.key;
        let saw_free_in_start_send = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_free_flag = saw_free_in_start_send.clone();
        sink.on_start_send = Some(Box::new(move |_| {
            assert!(
                check_sessions.store_is_free(),
                "global Sessions.store must be unlocked during start_send"
            );
            assert!(matches!(
                check_sessions.check_key(&other_key, limits, false),
                session::Check::Valid(_)
            ));
            saw_free_flag.store(true, Ordering::Release);
        }));
        let s_clone = sessions.clone();
        let c_clone = clock.clone();
        let sh_clone = shutdown.clone();
        let key = auth.key;
        let task = tokio::spawn(async move {
            let mut ended = s_clone.ended();
            let mut ping = PingSchedule::new(&c_clone);
            let mut handoff = FrameHandoff::default();
            let ctx = AuthCtx::new(
                &s_clone,
                &c_clone,
                &sh_clone,
                || session::PolicySnapshot::fixed(limits),
                SEND_DEADLINE,
            );
            send_authorized_to(
                &ctx,
                &mut sink,
                &mut handoff,
                &key,
                &mut ended,
                &mut ping,
                Message::Text("alert-4".into()),
            )
            .await
        });
        ctl.wait_pre("valid frame pre-enqueue readiness wait").await;
        ctl.open_pre();
        ctl.wait_post("valid frame post-enqueue flush wait").await;
        assert!(
            saw_free_in_start_send.load(Ordering::Acquire),
            "on_start_send hook should have run outside Sessions.store"
        );
        // Revoking while post-enqueue flush is blocked proves the store lock was released.
        sessions.end(&auth.key);
        ctl.open_post();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("send task should complete once post-enqueue flush opens")
            .unwrap();
        assert_eq!(outcome, SendOutcome::Sent);
        assert_eq!(ctl.enqueued.lock().unwrap().len(), 1);

        // 6. After-admission ordering: revoking right inside `start_send` (after atomic admission)
        //    succeeds without blocking `Sessions.store`, lets the one already-admitted frame
        //    finish flushing, and closes with 4401 without admitting a second queued alert.
        let (_, auth) = sessions.create(admin, sessions.generation(), limits).unwrap();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        events.send("alert", serde_json::json!({"seq": 1}));
        events.send("alert", serde_json::json!({"seq": 2}));
        let (mut sink, ctl) = GateSink::new(true, true);
        let revoke_sessions = sessions.clone();
        let revoke_key = auth.key;
        sink.on_start_send = Some(Box::new(move |msg| {
            assert!(
                revoke_sessions.store_is_free(),
                "Sessions.store must be free during start_send"
            );
            if matches!(msg, Message::Text(_)) {
                revoke_sessions.end(&revoke_key);
            }
        }));
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            pump_stream(&ctx, sink, auth.key, rx),
        )
        .await
        .expect("pump should finish committed frame and close with 4401");
        let sent = ctl.enqueued.lock().unwrap();
        assert_eq!(sent.len(), 2, "expected 1 committed alert + 4401 close: {sent:?}");
        assert!(matches!(&sent[0], Message::Text(t) if t.contains("\"seq\":1")));
        assert!(matches!(
            &sent[1],
            Message::Close(Some(f)) if f.code == session::WS_SESSION_ENDED
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drops_a_pending_flush_and_revocation_during_lag_closes_with_4401() {
        let clock = std::sync::Arc::new(crate::clock::Clock::new());
        let sessions = session::Sessions::new(clock.clone());
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(3600),
            lifetime: std::time::Duration::from_secs(7200),
        };
        for lagged in [false, true] {
            let shutdown = tokio_util::sync::CancellationToken::new();
            let (_, auth) = sessions
                .create(
                    super::super::auth::Identity::local_admin(),
                    sessions.generation(),
                    limits,
                )
                .unwrap();
            let events = crate::state::UiEvents::new();
            let rx = events.subscribe();
            let count = if lagged {
                crate::state::UiEvents::CAPACITY + 1
            } else {
                1
            };
            for _ in 0..count {
                events.send("alert", serde_json::Value::Null);
            }
            let (sink, ctl) = GateSink::new(true, false);
            let ctx = AuthCtx::new(
                &sessions,
                &clock,
                &shutdown,
                || session::PolicySnapshot::fixed(limits),
                SEND_DEADLINE,
            );
            let pump = pump_stream(&ctx, sink, auth.key, rx);
            tokio::pin!(pump);
            assert!(futures_util::poll!(pump.as_mut()).is_pending());
            assert_eq!(ctl.enqueued.lock().unwrap().len(), 1);
            if lagged {
                sessions.end(&auth.key);
                ctl.open_post();
                assert!(futures_util::poll!(pump.as_mut()).is_ready());
                let sent = ctl.enqueued.lock().unwrap();
                assert!(matches!(&sent[0], Message::Text(s) if s.contains("lagged")));
                assert!(matches!(&sent[1], Message::Close(Some(f)) if f.code == session::WS_SESSION_ENDED));
            } else {
                tokio::time::advance(SEND_DEADLINE - std::time::Duration::from_secs(1)).await;
                shutdown.cancel();
                assert!(futures_util::poll!(pump.as_mut()).is_ready());
                assert_eq!(ctl.flushed_len.load(Ordering::Acquire), 0);
            }
        }
    }

    /// The whole pump drops a stalled frame when the shared send deadline expires.
    #[tokio::test(start_paused = true)]
    async fn send_authorized_shares_one_absolute_deadline_across_readiness_and_flush() {
        let clock = std::sync::Arc::new(crate::clock::Clock::new());
        let sessions = session::Sessions::new(clock.clone());
        let shutdown = tokio_util::sync::CancellationToken::new();
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(3600),
            lifetime: std::time::Duration::from_secs(7200),
        };
        let (_, auth) = sessions
            .create(
                super::super::auth::Identity::local_admin(),
                sessions.generation(),
                limits,
            )
            .unwrap();
        let (sink, ctl) = GateSink::new(false, false);
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        events.send("alert", serde_json::json!({"seq": 1}));
        let s_clone = sessions.clone();
        let c_clone = clock.clone();
        let sh_clone = shutdown.clone();
        let key = auth.key;
        let start = tokio::time::Instant::now();
        let task = tokio::spawn(async move {
            let ctx = AuthCtx::new(
                &s_clone,
                &c_clone,
                &sh_clone,
                || session::PolicySnapshot::fixed(limits),
                SEND_DEADLINE,
            );
            pump_stream(&ctx, sink, key, rx).await;
        });

        // Spend 6 s in pre-enqueue readiness wait, then allow enqueue into a blocked flush.
        ctl.wait_pre("shared deadline pre-enqueue readiness wait").await;
        assert_eq!(
            tokio::time::Instant::now(),
            start,
            "pre-wait notification should arrive without advancing paused time"
        );
        tokio::time::advance(std::time::Duration::from_secs(6)).await;
        ctl.open_pre();
        ctl.wait_post("shared deadline post-enqueue flush wait").await;
        assert_eq!(
            tokio::time::Instant::now(),
            start + std::time::Duration::from_secs(6),
            "post-wait notification should arrive without advancing paused time"
        );

        // At 9 s total (< 10 s), the send is still within the shared deadline.
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "deadline should not fire at 9 s");

        // At 10.1 s total (> 10 s), the shared deadline expires without waiting another 10 s.
        tokio::time::advance(std::time::Duration::from_millis(1100)).await;
        tokio::time::timeout(std::time::Duration::from_millis(100), task)
            .await
            .expect("pump must drop the transport at the frame deadline")
            .unwrap();
        assert_eq!(ctl.flushed_len.load(Ordering::Acquire), 0);
        assert_eq!(ctl.enqueued.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn committed_frame_checks_shutdown_and_deadline_before_writing() {
        let clock = std::sync::Arc::new(crate::clock::Clock::new());
        let sessions = session::Sessions::new(clock.clone());
        for cancel in [false, true] {
            let shutdown = tokio_util::sync::CancellationToken::new();
            let ctx = AuthCtx::new(&sessions, &clock, &shutdown, || unreachable!(), SEND_DEADLINE);
            let (mut sink, ctl) = GateSink::new(true, true);
            let deadline = tokio::time::sleep(SEND_DEADLINE);
            tokio::pin!(deadline);
            let frame = CommittedFrame(Message::Text("alert".into()));
            if cancel {
                shutdown.cancel();
            } else {
                tokio::time::advance(SEND_DEADLINE).await;
            }
            let result = write_committed_frame(&ctx, &mut sink, frame, deadline.as_mut()).await;
            assert_eq!(result, SendOutcome::Aborted);
            assert!(ctl.enqueued.lock().unwrap().is_empty());
        }
    }

    /// A ping that comes due while waiting on readiness for a broadcast frame must not spin on
    /// the elapsed timer, must remain due after that frame finishes, and must be sent next ahead
    /// of further queued broadcasts.
    #[tokio::test(start_paused = true)]
    async fn ping_due_during_readiness_stays_due_without_spinning_and_sends_next() {
        use std::future::Future;

        struct CountingWaker(AtomicUsize);
        impl std::task::Wake for CountingWaker {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
            fn wake_by_ref(self: &std::sync::Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let time = crate::clock::ManualTime::new();
        let clock = std::sync::Arc::new(crate::clock::Clock::with_time(Some(time.clone())));
        let sessions = session::Sessions::new(clock.clone());
        let shutdown = tokio_util::sync::CancellationToken::new();
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(300),
            lifetime: std::time::Duration::from_secs(3600),
        };
        let admin = super::super::auth::Identity::local_admin();

        // 1. Drive `wait_ready_to_enqueue` directly with a counting waker to observe the ping
        //    timer branch, verify `ping.due` and `ping.next > clock.instant()`, and prove the
        //    future re-parks cleanly without self-waking/spinning while the gate stays closed.
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (mut sink, ctl) = GateSink::new(false, true);
        let mut ended = sessions.ended();
        let mut ping = PingSchedule::new(&clock);
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        let deadline = tokio::time::sleep_until(tokio::time::Instant::now() + SEND_DEADLINE);
        tokio::pin!(deadline);
        let counter = std::sync::Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(counter.clone());
        let mut task_cx = std::task::Context::from_waker(&waker);
        {
            let wait = wait_ready_to_enqueue(
                &ctx,
                &mut sink,
                &auth.key,
                &mut ended,
                &mut ping,
                deadline.as_mut(),
            );
            tokio::pin!(wait);
            assert!(wait.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(ctl.pre_wait_polls.load(Ordering::Acquire), 1);
            assert_eq!(counter.0.load(Ordering::Acquire), 0);

            // Advance past `PING`: the manual clock wakes the waiter.
            time.advance(PING + std::time::Duration::from_secs(5));
            assert!(
                counter.0.swap(0, Ordering::AcqRel) >= 1,
                "advancing past PING must wake the readiness wait"
            );

            // Polling runs the timer arm, marks `ping.due`, advances `ping.next`, re-polls
            // `poll_flush` once, and re-parks without self-waking.
            assert!(wait.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(ctl.pre_wait_polls.load(Ordering::Acquire), 2);
            assert_eq!(
                counter.0.load(Ordering::Acquire),
                0,
                "readiness wait must not self-wake or spin after handling an elapsed ping"
            );

            // A follow-up poll while the gate remains closed still parks without spinning.
            assert!(wait.as_mut().poll(&mut task_cx).is_pending());
            assert_eq!(ctl.pre_wait_polls.load(Ordering::Acquire), 3);
            assert_eq!(counter.0.load(Ordering::Acquire), 0);

            ctl.open_pre();
            assert_eq!(counter.0.swap(0, Ordering::AcqRel), 1);
            assert_eq!(
                wait.as_mut().poll(&mut task_cx),
                std::task::Poll::Ready(ReadyOutcome::Ready)
            );
        }
        assert!(ping.due, "ping must remain due after readiness completes");
        assert_eq!(
            ping.next,
            clock.instant() + PING,
            "ping.next must advance past clock.instant() so the timer cannot re-fire immediately"
        );

        // 2. Drive `pump_stream` explicitly: once readiness opens after the ping came due during
        //    `seq: 1`, `pump_stream` emits `[seq: 1, Ping, seq: 2]` in exact order.
        let (_, auth) = sessions.create(admin, sessions.generation(), limits).unwrap();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        events.send("alert", serde_json::json!({"seq": 1}));
        events.send("alert", serde_json::json!({"seq": 2}));
        let (sink, ctl) = GateSink::new(false, true);
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        let pump = pump_stream(&ctx, sink, auth.key, rx);
        tokio::pin!(pump);

        counter.0.store(0, Ordering::Release);
        assert!(pump.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(ctl.pre_wait_polls.load(Ordering::Acquire), 1);
        assert!(ctl.enqueued.lock().unwrap().is_empty());
        assert_eq!(counter.0.load(Ordering::Acquire), 0);

        time.advance(PING + std::time::Duration::from_secs(5));
        assert!(
            counter.0.swap(0, Ordering::AcqRel) >= 1,
            "advancing past PING must wake pump_stream during readiness wait"
        );
        assert!(pump.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(ctl.pre_wait_polls.load(Ordering::Acquire), 2);
        assert!(ctl.enqueued.lock().unwrap().is_empty());
        assert_eq!(
            counter.0.load(Ordering::Acquire),
            0,
            "pump_stream must stay parked without spinning after marking ping due"
        );

        ctl.open_pre();
        assert_eq!(counter.0.swap(0, Ordering::AcqRel), 1);
        assert!(pump.as_mut().poll(&mut task_cx).is_pending());
        assert_eq!(ctl.flushed_len.load(Ordering::Acquire), 3);
        assert_eq!(counter.0.load(Ordering::Acquire), 0);

        shutdown.cancel();
        assert!(pump.as_mut().poll(&mut task_cx).is_ready());

        let sent = ctl.enqueued.lock().unwrap();
        assert_eq!(sent.len(), 3, "sent frames: {sent:?}");
        match &sent[0] {
            Message::Text(t) => assert!(t.contains("\"seq\":1"), "frame 0: {t}"),
            other => panic!("expected first alert text frame, got {other:?}"),
        }
        assert!(
            matches!(&sent[1], Message::Ping(_)),
            "due ping should be sent immediately after the blocked frame, got {:?}",
            sent[1]
        );
        match &sent[2] {
            Message::Text(t) => assert!(t.contains("\"seq\":2"), "frame 2: {t}"),
            other => panic!("expected second alert text frame after ping, got {other:?}"),
        }
    }

    struct FairSocket {
        inbound: std::collections::VecDeque<Message>,
        trace: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
        sent: std::sync::Arc<std::sync::Mutex<Vec<Message>>>,
        on_flush: Option<Box<dyn FnMut(usize) + Send>>,
    }

    impl Stream for FairSocket {
        type Item = Result<Message, ()>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            match self.inbound.pop_front() {
                Some(msg) => {
                    self.trace.lock().unwrap().push("inbound");
                    std::task::Poll::Ready(Some(Ok(msg)))
                }
                None => std::task::Poll::Ready(None),
            }
        }
    }

    impl Sink<Message> for FairSocket {
        type Error = ();

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            let mut g = self.sent.lock().unwrap();
            let is_text = matches!(item, Message::Text(_));
            g.push(item);
            if is_text {
                self.trace.lock().unwrap().push("outbound");
            }
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            let count = self
                .sent
                .lock()
                .unwrap()
                .iter()
                .filter(|m| matches!(m, Message::Text(_)))
                .count();
            if let Some(cb) = self.on_flush.as_mut() {
                cb(count);
            }
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// `pump_stream` services inbound client frames and broadcast events fairly (strict
    /// alternation when both are continuously ready) while still prioritizing session revocation
    /// and shutdown promptly.
    #[tokio::test(flavor = "multi_thread")]
    async fn pump_services_inbound_and_broadcast_fairly_with_prompt_control() {
        let time = crate::clock::ManualTime::new();
        let clock = std::sync::Arc::new(crate::clock::Clock::with_time(Some(time)));
        let sessions = session::Sessions::new(clock.clone());
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(300),
            lifetime: std::time::Duration::from_secs(3600),
        };
        let admin = super::super::auth::Identity::local_admin();

        // 1. Both inbound traffic and broadcast events continuously ready: strict 1:1 fairness.
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let mut inbound = std::collections::VecDeque::new();
        for i in 0..6 {
            inbound.push_back(Message::Text(format!("client-{i}").into()));
            events.send("alert", serde_json::json!({"seq": i}));
        }
        let trace = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let socket = FairSocket {
            inbound,
            trace: trace.clone(),
            sent: sent.clone(),
            on_flush: None,
        };
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        pump_stream(&ctx, socket, auth.key, rx).await;
        assert_eq!(
            *trace.lock().unwrap(),
            vec![
                "inbound", "outbound", "inbound", "outbound", "inbound", "outbound", "inbound", "outbound",
                "inbound", "outbound", "inbound", "outbound",
            ]
        );
        assert_eq!(sent.lock().unwrap().len(), 6);

        // 2. Revocation preempts remaining queued broadcasts and inbound traffic promptly
        //    (invoked during `poll_flush`, which also confirms the store lock was released).
        let (_, auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let mut inbound = std::collections::VecDeque::new();
        for i in 0..6 {
            inbound.push_back(Message::Text(format!("client-{i}").into()));
            events.send("alert", serde_json::json!({"seq": i}));
        }
        let trace = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let revoke_sessions = sessions.clone();
        let revoke_key = auth.key;
        let socket = FairSocket {
            inbound,
            trace,
            sent: sent.clone(),
            on_flush: Some(Box::new(move |n| {
                if n == 2 {
                    revoke_sessions.end(&revoke_key);
                }
            })),
        };
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        pump_stream(&ctx, socket, auth.key, rx).await;
        {
            let sent = sent.lock().unwrap();
            assert_eq!(
                sent.len(),
                3,
                "expected 2 pre-revocation texts + 4401 close: {sent:?}"
            );
            assert!(matches!(sent[0], Message::Text(_)));
            assert!(matches!(sent[1], Message::Text(_)));
            match &sent[2] {
                Message::Close(Some(frame)) => assert_eq!(frame.code, session::WS_SESSION_ENDED),
                other => panic!("expected 4401 close frame, got {other:?}"),
            }
        }

        // 3. Shutdown preempts remaining queued broadcasts and inbound traffic promptly.
        let (_, auth) = sessions.create(admin, sessions.generation(), limits).unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let mut inbound = std::collections::VecDeque::new();
        for i in 0..6 {
            inbound.push_back(Message::Text(format!("client-{i}").into()));
            events.send("alert", serde_json::json!({"seq": i}));
        }
        let trace = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let cancel = shutdown.clone();
        let socket = FairSocket {
            inbound,
            trace,
            sent: sent.clone(),
            on_flush: Some(Box::new(move |n| {
                if n == 2 {
                    cancel.cancel();
                }
            })),
        };
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        pump_stream(&ctx, socket, auth.key, rx).await;
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2, "expected shutdown after 2 texts: {sent:?}");
    }

    struct ProbeIo {
        read_buf: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<u8>>>,
        written: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        write_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        write_waker: std::sync::Arc<std::sync::Mutex<Option<std::task::Waker>>>,
        in_start_send: std::sync::Arc<std::sync::atomic::AtomicBool>,
        writes_during_start_send: std::sync::Arc<AtomicUsize>,
        total_writes: std::sync::Arc<AtomicUsize>,
        on_write: Option<Box<dyn FnMut(bool) + Send>>,
    }

    struct ProbeCtl {
        written: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        write_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        write_waker: std::sync::Arc<std::sync::Mutex<Option<std::task::Waker>>>,
        writes_during_start_send: std::sync::Arc<AtomicUsize>,
        total_writes: std::sync::Arc<AtomicUsize>,
    }

    impl ProbeCtl {
        fn open_writes(&self) {
            self.write_open.store(true, Ordering::Release);
            if let Some(w) = self.write_waker.lock().unwrap().take() {
                w.wake();
            }
        }
    }

    impl ProbeIo {
        fn new(
            inbound_bytes: Vec<u8>,
            write_open: bool,
            on_write: Option<Box<dyn FnMut(bool) + Send>>,
        ) -> (Self, ProbeCtl, std::sync::Arc<std::sync::atomic::AtomicBool>) {
            let read_buf = std::sync::Arc::new(std::sync::Mutex::new(inbound_bytes.into()));
            let written = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let write_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(write_open));
            let write_waker = std::sync::Arc::new(std::sync::Mutex::new(None));
            let in_start_send = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let writes_during_start_send = std::sync::Arc::new(AtomicUsize::new(0));
            let total_writes = std::sync::Arc::new(AtomicUsize::new(0));
            let io = Self {
                read_buf,
                written: written.clone(),
                write_open: write_open.clone(),
                write_waker: write_waker.clone(),
                in_start_send: in_start_send.clone(),
                writes_during_start_send: writes_during_start_send.clone(),
                total_writes: total_writes.clone(),
                on_write,
            };
            let ctl = ProbeCtl {
                written,
                write_open,
                write_waker,
                writes_during_start_send,
                total_writes,
            };
            (io, ctl, in_start_send)
        }
    }

    impl tokio::io::AsyncRead for ProbeIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut rb = self.read_buf.lock().unwrap();
            if rb.is_empty() {
                return std::task::Poll::Pending;
            }
            let n = rb.len().min(buf.remaining());
            let mut tmp = vec![0u8; n];
            for slot in &mut tmp {
                *slot = rb.pop_front().unwrap();
            }
            buf.put_slice(&tmp);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for ProbeIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let during_start_send = self.in_start_send.load(Ordering::Acquire);
            self.total_writes.fetch_add(1, Ordering::AcqRel);
            if during_start_send {
                self.writes_during_start_send.fetch_add(1, Ordering::AcqRel);
            }
            if let Some(cb) = self.on_write.as_mut() {
                cb(during_start_send);
            }
            if !self.write_open.load(Ordering::Acquire) {
                *self.write_waker.lock().unwrap() = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            self.written.lock().unwrap().extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.write_open.load(Ordering::Acquire) {
                *self.write_waker.lock().unwrap() = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    struct TungsteniteSocket {
        inner: tokio_tungstenite::WebSocketStream<ProbeIo>,
        in_start_send: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl TungsteniteSocket {
        async fn server(io: ProbeIo, in_start_send: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
            let inner = tokio_tungstenite::WebSocketStream::from_raw_socket(
                io,
                tokio_tungstenite::tungstenite::protocol::Role::Server,
                None,
            )
            .await;
            Self { inner, in_start_send }
        }
    }

    impl Stream for TungsteniteSocket {
        type Item = Result<Message, tokio_tungstenite::tungstenite::Error>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            use tokio_tungstenite::tungstenite::Message as Tm;
            Pin::new(&mut self.inner).poll_next(cx).map(|opt| {
                opt.map(|res| {
                    res.map(|msg| match msg {
                        Tm::Text(t) => Message::Text(t.as_str().into()),
                        Tm::Binary(b) => Message::Binary(b),
                        Tm::Ping(p) => Message::Ping(p),
                        Tm::Pong(p) => Message::Pong(p),
                        Tm::Close(c) => Message::Close(c.map(|f| CloseFrame {
                            code: u16::from(f.code),
                            reason: f.reason.as_str().into(),
                        })),
                        Tm::Frame(_) => Message::Binary(bytes::Bytes::new()),
                    })
                })
            })
        }
    }

    impl Sink<Message> for TungsteniteSocket {
        type Error = tokio_tungstenite::tungstenite::Error;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_ready(cx)
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            use tokio_tungstenite::tungstenite::Message as Tm;
            use tokio_tungstenite::tungstenite::protocol::{CloseFrame as Tc, frame::coding::CloseCode};
            let msg = match item {
                Message::Text(t) => Tm::Text(t.as_str().into()),
                Message::Binary(b) => Tm::Binary(b),
                Message::Ping(p) => Tm::Ping(p),
                Message::Pong(p) => Tm::Pong(p),
                Message::Close(c) => Tm::Close(c.map(|f| Tc {
                    code: CloseCode::from(f.code),
                    reason: f.reason.as_str().into(),
                })),
            };
            self.in_start_send.store(true, Ordering::Release);
            let res = Pin::new(&mut self.inner).start_send(msg);
            self.in_start_send.store(false, Ordering::Release);
            res
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_close(cx)
        }
    }

    fn decode_server_frames(bytes: Vec<u8>) -> Vec<tokio_tungstenite::tungstenite::Message> {
        struct ReadOnlySink(std::io::Cursor<Vec<u8>>);
        impl std::io::Read for ReadOnlySink {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl std::io::Write for ReadOnlySink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut client = tokio_tungstenite::tungstenite::WebSocket::from_raw_socket(
            ReadOnlySink(std::io::Cursor::new(bytes)),
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        );
        let mut frames = Vec::new();
        while let Ok(msg) = client.read() {
            frames.push(msg);
        }
        frames
    }

    /// Drives real `tokio-tungstenite` over a local in-memory `ProbeIo` transport to prove that:
    /// - frames above `FrameCodec`'s 128 KiB threshold synchronously drive `poll_write` inside
    ///   `start_send` WITHOUT holding the global `Sessions.store` mutex (unrelated auth and
    ///   revocation succeed immediately inside `poll_write`),
    /// - after-admission revocation lets the one committed large frame flush, then closes with
    ///   4401 without admitting a subsequent queued alert,
    /// - blocked large-frame writes honor both `SEND_DEADLINE` and `shutdown` without holding
    ///   `Sessions.store`, and
    /// - a blocked automatic `Pong` control frame keeps `Sessions.store` free while dropping a
    ///   waiting alert before admission on revocation and flushing `[Pong, Close(4401)]`.
    #[tokio::test(start_paused = true)]
    async fn large_frame_and_auto_pong_writes_never_hold_session_store() {
        use tokio_tungstenite::tungstenite::Message as Tm;

        let clock = std::sync::Arc::new(crate::clock::Clock::new());
        let sessions = session::Sessions::new(clock.clone());
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(3600),
            lifetime: std::time::Duration::from_secs(7200),
        };
        let admin = super::super::auth::Identity::local_admin();

        // 1. Large (> 128 KiB) frame drives synchronous `poll_write` inside `start_send`:
        //    `Sessions.store` stays free for unrelated auth and revocation right inside
        //    `poll_write`; the one committed large alert finishes flushing, followed by 4401
        //    with no second alert admitted.
        let (_, other_auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (_, ws_auth) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let big_payload = "x".repeat(200 * 1024);
        events.send("alert", serde_json::json!({"seq": 1, "blob": big_payload}));
        events.send("alert", serde_json::json!({"seq": 2, "blob": "after-revoke"}));

        let probe_sessions = sessions.clone();
        let other_key = other_auth.key;
        let ws_key = ws_auth.key;
        let revoked_in_start_send = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let revoked_flag = revoked_in_start_send.clone();
        let (io, ctl, in_start_send) = ProbeIo::new(
            Vec::new(),
            true,
            Some(Box::new(move |during_start_send| {
                assert!(
                    probe_sessions.store_is_free(),
                    "global Sessions.store must be unlocked during transport poll_write"
                );
                assert!(
                    matches!(
                        probe_sessions.check_key(&other_key, limits, false),
                        session::Check::Valid(_)
                    ),
                    "unrelated session auth must not block during large WebSocket writes"
                );
                if during_start_send && !revoked_flag.swap(true, Ordering::AcqRel) {
                    probe_sessions.end(&ws_key);
                }
            })),
        );
        let socket = TungsteniteSocket::server(io, in_start_send).await;
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            pump_stream(&ctx, socket, ws_auth.key, rx),
        )
        .await
        .expect("large-frame pump should complete after post-admission revocation");

        assert!(
            ctl.writes_during_start_send.load(Ordering::Acquire) >= 1,
            "200 KiB frame must exercise FrameCodec::buffer_frame -> poll_write inside start_send"
        );
        assert!(
            revoked_in_start_send.load(Ordering::Acquire),
            "revocation should have executed inside start_send's transport write"
        );
        let frames = decode_server_frames(ctl.written.lock().unwrap().clone());
        assert_eq!(frames.len(), 2, "expected 1 committed large alert + 4401 close");
        match &frames[0] {
            Tm::Text(t) => {
                assert!(t.len() > 200 * 1024, "expected full 200 KiB alert frame");
                assert!(t.contains("\"seq\":1"));
                assert!(!t.contains("after-revoke"));
            }
            other => panic!("expected large alert text frame, got {other:?}"),
        }
        match &frames[1] {
            Tm::Close(Some(f)) => assert_eq!(u16::from(f.code), session::WS_SESSION_ENDED),
            other => panic!("expected 4401 close after committed large alert, got {other:?}"),
        }

        // 2. Large (> 128 KiB) frame hitting WouldBlock in `start_send` and blocking in
        //    `poll_flush` keeps `Sessions.store` free and exits promptly on both `SEND_DEADLINE`
        //    and `shutdown` without hanging.
        for abort_by_shutdown in [false, true] {
            let (_, ws_auth) = sessions
                .create(admin.clone(), sessions.generation(), limits)
                .unwrap();
            let shutdown = tokio_util::sync::CancellationToken::new();
            let events = crate::state::UiEvents::new();
            let rx = events.subscribe();
            events.send("alert", serde_json::json!({"blob": "y".repeat(200 * 1024)}));

            let probe_sessions = sessions.clone();
            let (mut io, ctl, in_start_send) = ProbeIo::new(Vec::new(), true, None);
            let gate = ctl.write_open.clone();
            io.on_write = Some(Box::new(move |_| {
                assert!(
                    probe_sessions.store_is_free(),
                    "Sessions.store must stay free when large write hits WouldBlock"
                );
                // Block the underlying transport on the first write inside `start_send` so
                // `buffer_frame` receives `WouldBlock` and `write_committed_frame` parks in
                // `poll_flush`.
                gate.store(false, Ordering::Release);
            }));
            let socket = TungsteniteSocket::server(io, in_start_send).await;
            let ctx = AuthCtx::new(
                &sessions,
                &clock,
                &shutdown,
                || session::PolicySnapshot::fixed(limits),
                SEND_DEADLINE,
            );
            let pump = pump_stream(&ctx, socket, ws_auth.key, rx);
            tokio::pin!(pump);

            assert!(futures_util::poll!(pump.as_mut()).is_pending());
            assert!(
                ctl.writes_during_start_send.load(Ordering::Acquire) >= 1,
                "blocked 200 KiB frame must still attempt transport write in start_send"
            );
            if abort_by_shutdown {
                shutdown.cancel();
                assert!(futures_util::poll!(pump.as_mut()).is_ready());
            } else {
                tokio::time::advance(SEND_DEADLINE - std::time::Duration::from_secs(1)).await;
                assert!(futures_util::poll!(pump.as_mut()).is_pending());
                tokio::time::advance(std::time::Duration::from_secs(2)).await;
                tokio::time::timeout(std::time::Duration::from_millis(100), pump.as_mut())
                    .await
                    .expect("the blocked write must stop at the send deadline");
            }
            assert!(ctl.written.lock().unwrap().is_empty());
        }

        // 3. Automatic control frame (`Pong`) backpressure: a masked 64-byte client Ping queues
        //    an automatic Pong while writes are blocked. A subsequent alert parks in pre-admission
        //    readiness wait outside `Sessions.store`; revoking drops the alert before admission,
        //    and unblocking writes flushes `[Pong, Close(4401)]` with no leaked alert.
        let (_, ws_auth) = sessions.create(admin, sessions.generation(), limits).unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        events.send("alert", serde_json::json!({"seq": "must-not-send"}));

        let mut ping_frame = Vec::with_capacity(70);
        ping_frame.extend_from_slice(&[0x89, 0x80 | 64, 0, 0, 0, 0]);
        ping_frame.extend_from_slice(&[b'p'; 64]);

        let probe_sessions = sessions.clone();
        let (io, ctl, in_start_send) = ProbeIo::new(
            ping_frame,
            false,
            Some(Box::new(move |_| {
                assert!(
                    probe_sessions.store_is_free(),
                    "Sessions.store must stay free during automatic Pong backpressure"
                );
            })),
        );
        let socket = TungsteniteSocket::server(io, in_start_send).await;
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::fixed(limits),
            SEND_DEADLINE,
        );
        let pump = pump_stream(&ctx, socket, ws_auth.key, rx);
        tokio::pin!(pump);

        // Poll 1: reads client Ping (queues blocked auto-Pong), pulls alert, parks in
        // `wait_ready_to_enqueue` trying to flush the auto-Pong.
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        assert!(ctl.total_writes.load(Ordering::Acquire) >= 1);
        assert!(ctl.written.lock().unwrap().is_empty());

        // Revoke while auto-Pong blocks readiness: alert is dropped before admission and
        // `Close(4401)` queues behind the auto-Pong.
        sessions.end(&ws_auth.key);
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        assert!(ctl.written.lock().unwrap().is_empty());

        // Open writes: auto-Pong and 4401 Close flush; the blocked alert never appears.
        ctl.open_writes();
        assert!(futures_util::poll!(pump.as_mut()).is_ready());
        let frames = decode_server_frames(ctl.written.lock().unwrap().clone());
        assert_eq!(
            frames.len(),
            2,
            "expected auto-Pong + 4401 Close only: {frames:?}"
        );
        match &frames[0] {
            Tm::Pong(p) => assert_eq!(p.as_ref(), &[b'p'; 64]),
            other => panic!("expected automatic Pong, got {other:?}"),
        }
        match &frames[1] {
            Tm::Close(Some(f)) => assert_eq!(u16::from(f.code), session::WS_SESSION_ENDED),
            other => panic!("expected 4401 close without alert, got {other:?}"),
        }
    }

    /// Inconclusive policy churn on `pump_stream` never sends unverified frames, leaves the live
    /// session intact in `Sessions`, and closes cleanly WITHOUT `4401` so the browser reconnects
    /// instead of signing out; by contrast, an actually ended session still receives `4401` even
    /// while policy is churning.
    #[tokio::test(start_paused = true)]
    async fn inconclusive_policy_churn_closes_cleanly_without_4401_or_sending_unverified_frames() {
        let clock = std::sync::Arc::new(crate::clock::Clock::new());
        let sessions = session::Sessions::new(clock.clone());
        let limits = session::Limits {
            idle: std::time::Duration::from_secs(3600),
            lifetime: std::time::Duration::from_secs(7200),
        };
        let admin = super::super::auth::Identity::local_admin();

        // 1. Churn during the initial post-upgrade check: buffered alert is NOT sent, no 4401
        //    close frame is emitted, and the stored session stays valid once policy stabilizes.
        let (tok_init, auth_init) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        events.send("alert", serde_json::json!({"seq": "must-not-send-init"}));
        let (sink, ctl) = GateSink::new(true, true);
        let ver = AtomicU64::new(0);
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || session::PolicySnapshot::versioned(ver.fetch_add(1, Ordering::AcqRel) + 1, limits),
            SEND_DEADLINE,
        );
        pump_stream(&ctx, sink, auth_init.key, rx).await;
        assert!(
            ctl.enqueued.lock().unwrap().is_empty(),
            "inconclusive initial check must send neither buffered alert nor 4401"
        );
        assert!(matches!(
            sessions.check(&tok_init, limits, false),
            session::Check::Valid(_)
        ));

        // 2. Churn during a live broadcast send: the first coherent alert is delivered, the
        //    second alert under churn is NOT sent, socket closes cleanly without 4401, and the
        //    session stays intact.
        let (tok_live, auth_live) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let (sink, ctl) = GateSink::new(true, true);
        let churn_now = std::sync::atomic::AtomicBool::new(false);
        let ver = AtomicU64::new(0);
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || {
                if churn_now.load(Ordering::Acquire) {
                    session::PolicySnapshot::versioned(ver.fetch_add(1, Ordering::AcqRel) + 1, limits)
                } else {
                    session::PolicySnapshot::fixed(limits)
                }
            },
            SEND_DEADLINE,
        );
        let pump = pump_stream(&ctx, sink, auth_live.key, rx);
        tokio::pin!(pump);
        events.send("alert", serde_json::json!({"seq": 1}));
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        assert_eq!(ctl.enqueued.lock().unwrap().len(), 1);

        churn_now.store(true, Ordering::Release);
        events.send("alert", serde_json::json!({"seq": "must-not-send-live"}));
        assert!(futures_util::poll!(pump.as_mut()).is_ready());
        {
            let sent = ctl.enqueued.lock().unwrap();
            assert_eq!(
                sent.len(),
                1,
                "must drop unverified second alert and emit no 4401: {sent:?}"
            );
        }
        assert!(matches!(
            sessions.check(&tok_live, limits, false),
            session::Check::Valid(_)
        ));

        // 3. Unrelated session ends while policy is churning: `ended.changed()` triggers re-check,
        //    finds this live session Inconclusive, and closes cleanly without 4401.
        let (tok_other, auth_other) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let (tok_keep, auth_keep) = sessions
            .create(admin.clone(), sessions.generation(), limits)
            .unwrap();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let (sink, ctl) = GateSink::new(true, true);
        let churn_now = std::sync::atomic::AtomicBool::new(false);
        let ver = AtomicU64::new(0);
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || {
                if churn_now.load(Ordering::Acquire) {
                    session::PolicySnapshot::versioned(ver.fetch_add(1, Ordering::AcqRel) + 1, limits)
                } else {
                    session::PolicySnapshot::fixed(limits)
                }
            },
            SEND_DEADLINE,
        );
        let pump = pump_stream(&ctx, sink, auth_keep.key, rx);
        tokio::pin!(pump);
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        churn_now.store(true, Ordering::Release);
        sessions.end(&auth_other.key);
        assert!(futures_util::poll!(pump.as_mut()).is_ready());
        assert!(
            ctl.enqueued.lock().unwrap().is_empty(),
            "inconclusive re-check on unrelated end must close cleanly without 4401"
        );
        assert_eq!(sessions.check(&tok_other, limits, false), session::Check::Ended);
        assert!(matches!(
            sessions.check(&tok_keep, limits, false),
            session::Check::Valid(_)
        ));

        // 4. Contrast: when THIS session is actually ended, even persistent policy churn still
        //    resolves `IfCurrent::Ended` immediately and sends `Close(4401)`.
        let (_, auth_revoked) = sessions.create(admin, sessions.generation(), limits).unwrap();
        let events = crate::state::UiEvents::new();
        let rx = events.subscribe();
        let (sink, ctl) = GateSink::new(true, true);
        let churn_now = std::sync::atomic::AtomicBool::new(false);
        let ver = AtomicU64::new(0);
        let ctx = AuthCtx::new(
            &sessions,
            &clock,
            &shutdown,
            || {
                if churn_now.load(Ordering::Acquire) {
                    session::PolicySnapshot::versioned(ver.fetch_add(1, Ordering::AcqRel) + 1, limits)
                } else {
                    session::PolicySnapshot::fixed(limits)
                }
            },
            SEND_DEADLINE,
        );
        let pump = pump_stream(&ctx, sink, auth_revoked.key, rx);
        tokio::pin!(pump);
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        churn_now.store(true, Ordering::Release);
        sessions.end(&auth_revoked.key);
        assert!(futures_util::poll!(pump.as_mut()).is_ready());
        let sent = ctl.enqueued.lock().unwrap();
        assert_eq!(
            sent.len(),
            1,
            "revoked session must still receive 4401 close: {sent:?}"
        );
        match &sent[0] {
            Message::Close(Some(f)) => assert_eq!(f.code, session::WS_SESSION_ENDED),
            other => panic!("expected 4401 CloseFrame, got {other:?}"),
        }
    }
}
