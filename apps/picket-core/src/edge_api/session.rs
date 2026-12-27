//! `GET /v1/session` (api.md §3, edge.md §13): the WebSocket control session.
//!
//! - The edge's first message is `hello` (within [`HELLO_WAIT`]); core stores it, registers the
//!   session (a newer session of the same edge replaces the older, which closes) and answers
//!   `welcome {core_version, edge_id, edge_name, server_time}`.
//! - `changed {etag}` goes out whenever the edge's config object changes; a session holds at
//!   most one pending `changed` (the newest ETag), never a queue.
//! - A hello is admitted only while the registry still pins the connection's key to its edge
//!   (api.md §1 Key change), and then at a capped rate per edge: a replaced key's hellos spend
//!   none of the edge's rate.
//! - Heartbeats are stored at most once per [`crate::edges::hub::HEARTBEAT_STORE_EVERY`],
//!   counted from the arrival of the last stored one; one arriving sooner only updates the live
//!   copy (`edges::status`).
//! - `diag_request` goes out for each page of diagnostics core reads from the edge, and the
//!   matching `diag_reply` is handed to the reader ([`crate::edges::hub::Hub::diag_page`], #418).
//! - WebSocket ping every 20 s; a session that sends nothing for [`SILENCE`] is down. Every write
//!   has a deadline ([`WRITE_TIMEOUT`]); a write that misses it ends the session.

use std::time::Duration;

use axum::Extension;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use picket_api::session::{Changed, Hello, NatRepairAck, SessionMessage, Welcome};

use super::EdgePeer;
use crate::edges::hub::{Refused, Registered};
use crate::edges::messages::{self, Incoming, MessageError};
use crate::state::SharedState;

/// How long core waits for `hello`.
pub const HELLO_WAIT: Duration = Duration::from_secs(30);
/// Deadline of every write.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// WebSocket ping interval (api.md §3).
pub const PING_EVERY: Duration = Duration::from_secs(20);
/// Nothing from the edge for this long: the session is down (the edge pings every 20 s and
/// sends a heartbeat every 30 s).
pub const SILENCE: Duration = Duration::from_secs(70);

/// The upgrade handler.
pub async fn upgrade(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    share: Option<Extension<super::ConnShare>>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let ws = match ws {
        Ok(ws) => ws,
        Err(e) => {
            return super::api::error(
                axum::http::StatusCode::BAD_REQUEST,
                "bad_request",
                format!("the session is a WebSocket upgrade: {e}"),
            );
        }
    };
    ws.max_message_size(messages::MAX_MESSAGE)
        .max_frame_size(messages::MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            // The upgraded socket keeps its connection's share of the port while the session
            // lives (README §2, Bounded): hyper ends the connection task at the upgrade.
            let _share = share;
            if let Err(e) = run(state, peer.clone(), socket).await {
                tracing::info!(edge = %peer.edge_id, "edge session ended: {e:#}");
            }
        })
}

type Sink = futures_util::stream::SplitSink<WebSocket, Message>;

async fn send(sink: &mut Sink, msg: Message) -> anyhow::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, sink.send(msg))
        .await
        .map_err(|_| anyhow::anyhow!("write timed out"))??;
    Ok(())
}

fn collect_verified_nat_repairs(applied: &picket_api::session::Applied) -> Vec<NatRepairAck> {
    applied
        .controller_nat
        .iter()
        .filter_map(|(key, res)| {
            let rep = res.repaired.as_ref().filter(|r| r.fully_verified)?;
            Some(NatRepairAck {
                key: key.clone(),
                detected_at: rep.detected_at.clone(),
            })
        })
        .collect()
}

async fn send_json(sink: &mut Sink, msg: &SessionMessage) -> anyhow::Result<()> {
    let text = serde_json::to_string(msg)?;
    send(sink, Message::Text(text.into())).await
}

async fn close(sink: &mut Sink, code: u16, reason: &str) {
    #[expect(clippy::let_underscore_must_use, reason = "best-effort WebSocket close frame")]
    let _ = send(
        sink,
        Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })),
    )
    .await;
}

/// Waits for the edge's `hello`, answering pings meanwhile.
async fn wait_hello(
    sink: &mut Sink,
    stream: &mut futures_util::stream::SplitStream<WebSocket>,
) -> anyhow::Result<Hello> {
    loop {
        match stream.next().await {
            Some(Ok(Message::Text(t))) => match messages::decode(t.as_str()) {
                Ok(Incoming::Hello(h)) => return Ok(*h),
                Ok(_) => continue,
                Err(e) => return Err(anyhow::Error::new(e).context("bad hello")),
            },
            Some(Ok(Message::Ping(_))) => {
                tokio::time::timeout(WRITE_TIMEOUT, sink.flush())
                    .await
                    .map_err(|_| anyhow::anyhow!("write timed out"))??;
            }
            Some(Ok(Message::Close(_))) | None => anyhow::bail!("closed before hello"),
            Some(Err(e)) => anyhow::bail!("before hello: {e}"),
            Some(Ok(_)) => {}
        }
    }
}

async fn run(state: SharedState, peer: EdgePeer, socket: WebSocket) -> anyhow::Result<()> {
    let (mut sink, mut stream) = socket.split();
    let hello = match tokio::time::timeout(HELLO_WAIT, wait_hello(&mut sink, &mut stream)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            // The edge would send the same hello again: it logs why that didn't do.
            let reason = e
                .downcast_ref::<MessageError>()
                .map_or_else(|| "hello expected".into(), |m| format!("bad hello: {m}"));
            close(&mut sink, 1008, &reason).await;
            return Err(e);
        }
        Err(_) => {
            close(&mut sink, 1008, "no hello in time").await;
            anyhow::bail!("no hello in time");
        }
    };
    let reg = Registered {
        id: peer.edge_id.clone(),
        name: peer.edge_name.clone(),
        fingerprint: peer.fingerprint.clone(),
    };
    let hub = &state.edges.hub;
    let vouched = hub.vouched(&reg.fingerprint);
    let stale = vouched.is_none();
    let mut confirmed = None;
    if !matches!(vouched, Some(Some(_))) {
        // A key may be missing from the registry (never noted), or the registry stale (a
        // commit's refresh failed and its retry hasn't run): ask the database.
        let generation = hub.registry_generation();
        match crate::edges::by_key(&state.db, &reg.fingerprint).await {
            Ok(Some((id, name))) if id == reg.id => {
                hub.note_registered(
                    &Registered {
                        id,
                        name,
                        fingerprint: reg.fingerprint.clone(),
                    },
                    &generation,
                );
                confirmed = Some(generation);
            }
            // A stale registry can't vouch for a key the database doesn't confirm: refused
            // before it takes a token (README §2, Bounded).
            _ if stale => {
                close(&mut sink, 1008, "this key is no longer registered").await;
                anyhow::bail!("the database doesn't confirm the edge's key while the registry is stale");
            }
            _ => {}
        }
    }
    let boot = hello.boot.clone();
    // api.md §1 Key change: a key replaced, or an edge deleted, while this session waited for
    // its hello gets no session (and so can't replace the edge's real one). README §2, Bounded:
    // each hello starts a session (a boot, a transaction); the edge's registered key gets a
    // capped rate of them (taken only once the key is checked), and retries with its backoff.
    let mut handle = match hub.register(
        &reg.id,
        &reg.fingerprint,
        confirmed.as_ref(),
        peer.addr,
        &boot,
        state.clock.now(),
    ) {
        Ok(h) => h,
        Err(Refused::NotRegistered) => {
            close(&mut sink, 1008, "this key is no longer registered").await;
            anyhow::bail!("the edge's key changed or the edge was deleted before its hello");
        }
        Err(Refused::TooManyHellos) => {
            close(&mut sink, 1013, "too many sessions; retry later").await;
            anyhow::bail!("hello over the edge's rate");
        }
    };
    let result = session(
        &state,
        &peer,
        &reg,
        &boot,
        hello,
        &mut handle,
        &mut sink,
        &mut stream,
    )
    .await;
    if state.edges.hub.unregister(&reg.id, handle.id)
        && state
            .edges
            .hub
            .live(&reg.id)
            .cert_roots
            .is_some_and(|r| !r.is_empty())
    {
        // Its TLS listeners show `offline` now (`lanca::rotation::listener_certs`).
        state.events.coalesced().lanca_served(&reg.id);
    }
    crate::edges::status::edge_status_event(&state, &reg.id, "session_ended");
    result
}

#[expect(
    clippy::too_many_arguments,
    reason = "the session's registration and the socket halves the caller split"
)]
async fn session(
    state: &SharedState,
    peer: &EdgePeer,
    reg: &Registered,
    boot: &str,
    hello: Hello,
    handle: &mut crate::edges::hub::SessionHandle,
    sink: &mut Sink,
    stream: &mut futures_util::stream::SplitStream<WebSocket>,
) -> anyhow::Result<()> {
    let hello_repairs = collect_verified_nat_repairs(&hello.applied);
    match crate::edges::status::on_hello(state, reg, handle.id, peer.addr, hello).await {
        Ok(true) => {}
        Ok(false) => {
            close(sink, 1000, "no longer the edge's session").await;
            return Ok(());
        }
        Err(e) => {
            close(sink, 1011, "core could not store the hello").await;
            anyhow::bail!("storing the hello: {e}");
        }
    }
    let welcome = SessionMessage::Welcome(Welcome {
        core_version: picket_api::release_version().to_string(),
        edge_id: reg.id.clone(),
        edge_name: reg.name.clone(),
        server_time: state.clock.now(),
    });
    send_json(sink, &welcome).await?;
    if !hello_repairs.is_empty() {
        send_json(sink, &SessionMessage::AckNatRepairs(hello_repairs)).await?;
    }
    tracing::info!(edge = %reg.id, addr = %peer.addr, "edge session up");

    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_rx = tokio::time::Instant::now();
    let mut told = false;
    loop {
        tokio::select! {
            _ = handle.close.cancelled() => {
                close(sink, 1000, "replaced by a newer session").await;
                return Ok(());
            }
            _ = state.shutdown.cancelled() => {
                close(sink, 1001, "core is stopping").await;
                return Ok(());
            }
            r = handle.changed.changed() => {
                if r.is_err() {
                    return Ok(());
                }
                let etag = handle.changed.borrow_and_update().clone();
                if let Some(etag) = etag {
                    send_json(sink, &SessionMessage::Changed(Changed { etag })).await?;
                }
            }
            Some(req) = handle.diag.recv() => {
                send_json(sink, &SessionMessage::DiagRequest(req)).await?;
            }
            Some(req) = handle.probe.recv() => {
                send_json(sink, &SessionMessage::ProxyProbeRequest(Box::new(req))).await?;
            }
            _ = ping.tick() => {
                if last_rx.elapsed() > SILENCE {
                    anyhow::bail!("nothing from the edge for {:?}", last_rx.elapsed());
                }
                send(sink, Message::Ping(Default::default())).await?;
            }
            m = stream.next() => {
                last_rx = tokio::time::Instant::now();
                match m {
                    Some(Ok(Message::Text(t))) => match messages::decode(t.as_str()) {
                        Ok(Incoming::Heartbeat(hb)) => {
                            let verified_repairs = collect_verified_nat_repairs(&hb.applied);
                            match crate::edges::status::on_heartbeat(state, reg, handle.id, boot, *hb).await {
                                Ok(out) if out.accepted => {
                                    if out.stored && !verified_repairs.is_empty() {
                                        send_json(sink, &SessionMessage::AckNatRepairs(verified_repairs)).await?;
                                    }
                                }
                                Ok(_) => {
                                    close(sink, 1000, "no longer the edge's session").await;
                                    return Ok(());
                                }
                                Err(e) => tracing::warn!(edge = %reg.id, error = %e, "cannot store a heartbeat"),
                            }
                        }
                        Ok(Incoming::DiagReply(r)) => state.edges.hub.diag_reply(&reg.id, handle.id, *r),
                        Ok(Incoming::ProxyProbeReply(r)) => {
                            state.edges.hub.proxy_probe_reply(&reg.id, handle.id, r)
                        }
                        // One hello per session; other types change nothing.
                        Ok(Incoming::Hello(_)) | Ok(Incoming::Other) => {}
                        // Once a session: its heartbeats are lost for as long as they are like this.
                        Err(e) if !told => {
                            told = true;
                            tracing::warn!(edge = %reg.id, "ignoring what the edge reports in its session: {e}");
                        }
                        Err(e) => tracing::debug!(edge = %reg.id, "ignoring a bad session message: {e}"),
                    },
                    Some(Ok(Message::Ping(_))) => {
                        tokio::time::timeout(WRITE_TIMEOUT, sink.flush())
                            .await
                            .map_err(|_| anyhow::anyhow!("write timed out"))??;
                    }
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    Some(Err(e)) => anyhow::bail!("{e}"),
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
