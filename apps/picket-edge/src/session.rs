//! The core session (edge.md §13, api.md §3): one WebSocket over pinned mTLS carrying `hello`,
//! `welcome`, `changed` and heartbeats; WebSocket ping every 20 s; reconnect forever with
//! exponential backoff and jitter (1 s → 60 s). Every write has a timeout.
//!
//! - `hello` carries everything api.md §3 lists, `starts` included; after `welcome`, `starts`
//!   resets in `state.json` and the config object is fetched (every (re)connect).
//! - `changed` triggers a fetch; a heartbeat goes every 30 s with running totals.
//! - `diag_request` reads a page of the edge's diagnostic lines ([`crate::diag_read`], #418) on a
//!   blocking thread and answers `diag_reply` when it's done, so the read never holds up
//!   `changed`, heartbeats or pings. One read at a time, across sessions: a request during one is
//!   answered `busy`.
//! - Core presenting another key than the pinned one refuses the connection and is logged.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rand::RngExt as _;
use tokio_tungstenite::tungstenite::Message;

use picket_api::diag::{Reply, ReplyError, Request};
use picket_api::session::{InterfaceReport, SessionMessage, Welcome};
use picket_api::time::Timestamp;

use crate::core_client::{ClientError, CoreClient, WsStream};
use crate::dns::interfaces::{Interfaces, ReportStamp};
use crate::edge::{CoreState, Edge, SessionStatus};
use crate::report::{self, HelperCpu};

/// Session timing; tests shorten it.
#[derive(Clone, Copy, Debug)]
pub struct Timings {
    pub heartbeat: Duration,
    pub ping: Duration,
    pub welcome: Duration,
    pub write: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// A session that lasted this long resets the backoff.
    pub healthy: Duration,
    /// The interface report is sent again this often, changed or not (#125).
    pub interfaces_resend: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(30),
            ping: Duration::from_secs(20),
            welcome: Duration::from_secs(30),
            write: Duration::from_secs(10),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            healthy: Duration::from_secs(60),
            interfaces_resend: picket_api::session::INTERFACES_RESEND,
        }
    }
}

/// Exponential backoff with jitter: each delay is drawn from [d/2, d], d doubling up to the max.
pub struct Backoff {
    min: Duration,
    max: Duration,
    cur: Duration,
}

impl Backoff {
    pub fn new(min: Duration, max: Duration) -> Self {
        Self { min, max, cur: min }
    }
    pub fn reset(&mut self) {
        self.cur = self.min;
    }
    pub fn next_delay(&mut self) -> Duration {
        let d = self.cur;
        self.cur = (self.cur * 2).min(self.max);
        let ms = picket_api::duration::as_millis_u64(d);
        Duration::from_millis(rand::rng().random_range(ms / 2..=ms.max(1)))
    }
}

fn set_status(edge: &Edge, f: impl FnOnce(&mut SessionStatus)) {
    let mut s = SessionStatus::clone(&edge.session.load());
    let before = s.state;
    f(&mut s);
    if s.state != before {
        s.since = Timestamp::now();
    }
    edge.session.store(Arc::new(s));
}

/// Runs the session forever.
pub async fn run(edge: Arc<Edge>, client: Arc<CoreClient>, timings: Timings) -> anyhow::Result<()> {
    let mut backoff = Backoff::new(timings.backoff_min, timings.backoff_max);
    let mut helper_cpu = HelperCpu::default();
    let mut mismatch_logged: Option<(String, Instant)> = None;
    loop {
        set_status(&edge, |s| {
            if s.state != CoreState::KeyMismatch && s.state != CoreState::NotApproved {
                s.state = CoreState::Connecting;
            }
        });
        let started = Instant::now();
        match client.connect_session().await {
            Ok(ws) => {
                let r = session(&edge, ws, &timings, &mut helper_cpu).await;
                let msg = match &r {
                    Ok(m) => m.clone(),
                    Err(e) => crate::diag::cap_chain(e),
                };
                tracing::warn!("core session ended: {msg}");
                set_status(&edge, |s| {
                    s.state = CoreState::Connecting;
                    s.last_error = Some(msg);
                });
            }
            Err(ClientError::KeyMismatch { presented }) => {
                let pinned = edge.local.core_key.clone().unwrap_or_default();
                let log_now = mismatch_logged
                    .as_ref()
                    .is_none_or(|(k, t)| *k != presented || t.elapsed() >= Duration::from_secs(600));
                if log_now {
                    tracing::warn!(
                        "core presented key {presented}, but edge.json pins {pinned}: refusing the connection \
                         (if core's key changed on purpose, re-run picket-edge setup)"
                    );
                    mismatch_logged = Some((presented.clone(), Instant::now()));
                }
                set_status(&edge, |s| {
                    s.state = CoreState::KeyMismatch;
                    s.last_error = Some(format!("core presented {presented}, pinned {pinned}"));
                });
            }
            Err(ClientError::Forbidden) => {
                set_status(&edge, |s| {
                    s.state = CoreState::NotApproved;
                    s.last_error = Some(format!(
                        "waiting for approval on core: approve key {} under UniFi Devices → New gateway",
                        edge.identity.fingerprint
                    ));
                });
            }
            Err(e) => {
                set_status(&edge, |s| {
                    s.state = CoreState::Connecting;
                    s.last_error = Some(e.to_string());
                });
            }
        }
        if started.elapsed() >= timings.healthy {
            backoff.reset();
        }
        tokio::time::sleep(backoff.next_delay()).await;
    }
}

async fn send<S>(sink: &mut S, msg: &SessionMessage, timeout: Duration) -> anyhow::Result<()>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let text = serde_json::to_string(msg)?;
    tokio::time::timeout(timeout, sink.send(Message::Text(text.into())))
        .await
        .map_err(|_| anyhow::anyhow!("write timed out"))??;
    Ok(())
}

/// One session, from `hello` until it ends. Returns why it ended.
async fn session(
    edge: &Arc<Edge>,
    ws: WsStream,
    t: &Timings,
    helper_cpu: &mut HelperCpu,
) -> anyhow::Result<String> {
    let (mut sink, mut stream) = ws.split();
    let (hello, stamp) = report::hello_stamped(edge);
    let hello_conditions = hello.conditions.clone();
    send(&mut sink, &SessionMessage::Hello(Box::new(hello)), t.write).await?;
    let mut interfaces_sent = InterfacesSent::new(stamp, tokio::time::Instant::now(), t.interfaces_resend);

    let welcome: Welcome = tokio::time::timeout(t.welcome, async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Text(text))) => {
                    if let Ok(SessionMessage::Welcome(w)) = serde_json::from_str::<SessionMessage>(&text) {
                        return Ok(w);
                    }
                }
                Some(Ok(Message::Ping(_))) => {
                    tokio::time::timeout(t.write, sink.flush())
                        .await
                        .map_err(|_| anyhow::anyhow!("write timed out"))??;
                }
                Some(Ok(Message::Close(Some(f)))) => {
                    anyhow::bail!("closed before welcome: {}", crate::diag::cap(&f.reason))
                }
                Some(Ok(Message::Close(None))) | None => anyhow::bail!("closed before welcome"),
                Some(Err(e)) => anyhow::bail!("before welcome: {}", crate::diag::cap(e)),
                Some(Ok(_)) => {}
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("no welcome in time"))??;

    set_status(edge, |s| {
        s.state = CoreState::Connected;
        s.core_version = Some(crate::diag::truncate(&welcome.core_version, 64));
        s.edge_id = Some(crate::diag::truncate(&welcome.edge_id, 128));
        s.edge_name = Some(crate::diag::truncate(&welcome.edge_name, 128));
        s.last_error = None;
    });
    if edge.state.get().starts != 0
        && let Err(e) = edge.state.update_async(|s| s.starts = 0).await
    {
        tracing::warn!("resetting starts: {}", crate::diag::cap_chain(&e));
    }
    // Core applied the hello's conditions before it welcomed it (#56: a kill for memory the
    // hello carried is delivered; the start sets `oom_killed` before any hello goes out).
    crate::oom::note_delivered(edge, &hello_conditions).await;
    // After every (re)connect: fetch the config object, and drain the spool now.
    edge.fetch_now.notify_one();
    edge.log_control.core_reachable();
    // The last session's final heartbeat may never have reached core, and the hello doesn't carry
    // all of it (the networks' DNS status): report now.
    edge.heartbeat_now.notify_one();

    let mut hb = tokio::time::interval_at(tokio::time::Instant::now() + t.heartbeat, t.heartbeat);
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + t.ping, t.ping);
    let mut last_rx = Instant::now();
    let (diag_tx, mut diag_rx) = tokio::sync::mpsc::channel::<Reply>(1);
    let (probe_tx, mut probe_rx) = tokio::sync::mpsc::channel::<picket_api::session::ProxyProbeReply>(4);
    loop {
        tokio::select! {
            msg = stream.next() => {
                last_rx = Instant::now();
                match msg {
                    Some(Ok(Message::Text(text))) => match serde_json::from_str::<SessionMessage>(&text) {
                        Ok(SessionMessage::Changed(_)) => edge.fetch_now.notify_one(),
                        Ok(SessionMessage::AckNatRepairs(acks)) if !acks.is_empty() => {
                            if let Err(e) = edge
                                .state
                                .update_async(move |s| {
                                    for ack in &acks {
                                        if s.unifi_nat_repairs.get(&ack.key).is_some_and(|r| {
                                            r.fully_verified && r.detected_at == ack.detected_at
                                        }) {
                                            s.unifi_nat_repairs.remove(&ack.key);
                                        }
                                        if let Some(res) = s.applied.controller_nat.get_mut(&ack.key)
                                            && res.repaired.as_ref().is_some_and(|r| {
                                                r.fully_verified && r.detected_at == ack.detected_at
                                            })
                                        {
                                            res.repaired = None;
                                        }
                                    }
                                })
                                .await
                            {
                                tracing::warn!(
                                    error = %crate::diag::cap(e),
                                    "failed to clear acknowledged UniFi NAT repairs"
                                );
                            }
                        }
                        Ok(SessionMessage::DiagRequest(req)) => {
                            if let Some(busy) = read_diag(edge, req, diag_tx.clone()) {
                                send(&mut sink, &SessionMessage::DiagReply(Box::new(busy)), t.write).await?;
                            }
                        }
                        Ok(SessionMessage::ProxyProbeRequest(req)) => {
                            let e = Arc::clone(edge);
                            let tx = probe_tx.clone();
                            tokio::spawn(async move {
                                let deadline = Instant::now() + Duration::from_secs(5);
                                let (state, reason) = e
                                    .dns
                                    .pool
                                    .routes
                                    .probe_proxy(&req.proxy, &e.dns.pool.route_selector, deadline)
                                    .await;
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "session may have closed while proxy probe ran"
                                )]
                                let _ = tx
                                    .send(picket_api::session::ProxyProbeReply {
                                        id: req.id,
                                        state,
                                        reason,
                                    })
                                    .await;
                            });
                        }
                        Ok(_) => {}
                        Err(e) => tracing::debug!("ignoring a bad session message: {}", crate::diag::cap(e)),
                    },
                    Some(Ok(Message::Ping(_))) => {
                        // tungstenite queued the pong; flush it out now.
                        tokio::time::timeout(t.write, sink.flush())
                            .await
                            .map_err(|_| anyhow::anyhow!("write timed out"))??;
                    }
                    Some(Ok(Message::Close(_))) | None => return Ok("closed by core".into()),
                    Some(Err(e)) => anyhow::bail!("{}", crate::diag::cap(e)),
                    Some(Ok(_)) => {}
                }
            }
            Some(reply) = diag_rx.recv() => {
                send(&mut sink, &SessionMessage::DiagReply(Box::new(reply)), t.write).await?;
            }
            Some(reply) = probe_rx.recv() => {
                send(&mut sink, &SessionMessage::ProxyProbeReply(reply), t.write).await?;
            }
            _ = hb.tick() => {
                let h = heartbeat(edge, helper_cpu, &mut interfaces_sent).await;
                send(&mut sink, &SessionMessage::Heartbeat(Box::new(h)), t.write).await?;
            }
            _ = edge.heartbeat_now.notified() => {
                let h = heartbeat(edge, helper_cpu, &mut interfaces_sent).await;
                send(&mut sink, &SessionMessage::Heartbeat(Box::new(h)), t.write).await?;
            }
            _ = ping.tick() => {
                if last_rx.elapsed() > t.ping * 3 {
                    anyhow::bail!("nothing from core for {:?}", last_rx.elapsed());
                }
                tokio::time::timeout(t.write, sink.send(Message::Ping(Default::default())))
                    .await
                    .map_err(|_| anyhow::anyhow!("write timed out"))??;
            }
        }
    }
}

/// Whether a page is being read ([`read_diag`]): one at a time per process, across sessions, until
/// the read itself ends.
static READING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Clears [`READING`] when dropped.
struct Reading;

impl Drop for Reading {
    fn drop(&mut self) {
        READING.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Reads the page `req` asks for on a blocking thread (file I/O on the SSD), from the directory
/// the diagnostics go to now ([`crate::diag_log::Target::log_dir`]), and sends the reply to `tx`.
/// While another read runs, even one a closed session asked for, answers `busy` instead.
fn read_diag(edge: &Edge, req: Request, tx: tokio::sync::mpsc::Sender<Reply>) -> Option<Reply> {
    use crate::diag_log::Target as _;
    if READING.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return Some(Reply {
            id: req.id,
            page: None,
            error: Some(ReplyError::Busy),
        });
    }
    let held = Reading;
    let storage = Arc::clone(&edge.storage);
    tokio::task::spawn_blocking(move || {
        let _held = held;
        let dir = storage.log_dir();
        let reply = match crate::diag_read::page(dir.as_deref(), &req.query) {
            Ok(page) => Reply {
                id: req.id,
                page: Some(page),
                error: None,
            },
            Err(crate::diag_read::BadCursor) => Reply {
                id: req.id,
                page: None,
                error: Some(ReplyError::BadCursor),
            },
        };
        #[expect(clippy::let_underscore_must_use, reason = "the session may have ended")]
        let _ = tx.blocking_send(reply);
    });
    None
}

/// What a session last sent of the interface report: its generation + effective availability
/// stamp, and when it was last sent.
struct InterfacesSent {
    stamp: ReportStamp,
    at: tokio::time::Instant,
    resend: Duration,
}

impl InterfacesSent {
    fn new(stamp: ReportStamp, at: tokio::time::Instant, resend: Duration) -> Self {
        Self { stamp, at, resend }
    }

    fn take_if_needed(
        &mut self,
        interfaces: &Interfaces,
        now: tokio::time::Instant,
    ) -> Option<InterfaceReport> {
        let force = now.saturating_duration_since(self.at) >= self.resend;
        let (report, stamp) = interfaces.report_if_changed(self.stamp, force)?;
        self.stamp = stamp;
        self.at = now;
        report
    }
}

/// A heartbeat for this session: with the interface report when its generation or effective
/// availability changed since the session last sent it (including monotonic deadline expiry and
/// identical-inventory recovery), and again every `resend` (core keeps the last one it stored;
/// one it lost is replaced then).
async fn heartbeat(
    edge: &Edge,
    helper_cpu: &mut HelperCpu,
    sent: &mut InterfacesSent,
) -> picket_api::session::Heartbeat {
    let mut h = report::heartbeat(edge, helper_cpu).await;
    h.interfaces = sent.take_if_needed(&edge.dns.interfaces, tokio::time::Instant::now());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_with_jitter_up_to_the_max() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        let mut prev_cap = Duration::from_secs(1);
        for _ in 0..10 {
            let d = b.next_delay();
            assert!(d <= prev_cap && d >= prev_cap / 2, "{d:?} vs {prev_cap:?}");
            prev_cap = (prev_cap * 2).min(Duration::from_secs(60));
        }
        assert!(b.next_delay() <= Duration::from_secs(60));
        b.reset();
        assert!(b.next_delay() <= Duration::from_secs(1));
    }

    #[test]
    fn interfaces_heartbeat_reports_expiry_and_identical_inventory_recovery_without_generation_change() {
        use std::net::IpAddr;

        use crate::dns::interfaces::Link;

        let br0 = Link {
            index: 2,
            name: "br0".into(),
            up: true,
            carrier: true,
            kind: "bridge".into(),
            mac: None,
        };
        let wan0 = Link {
            index: 5,
            name: "wan0".into(),
            up: true,
            carrier: true,
            kind: "ethernet".into(),
            mac: None,
        };
        let lan4: IpAddr = "192.168.1.1".parse().unwrap();
        let wan4: IpAddr = "192.168.5.1".parse().unwrap();
        let resend = Duration::from_secs(600);
        let t0 = tokio::time::Instant::now();

        // Session starting before any interface read sends once the first read lands.
        let ifs_empty = Interfaces::with_manual_clock();
        let (hello0, stamp) = ifs_empty.report_stamped();
        let mut sent0 = InterfacesSent::new(stamp, t0, resend);
        assert!(hello0.is_none());
        assert!(
            sent0
                .take_if_needed(&ifs_empty, t0 + Duration::from_secs(30))
                .is_none()
        );
        assert!(
            sent0.take_if_needed(&ifs_empty, t0 + resend).is_none(),
            "nothing to send again either"
        );
        ifs_empty.refresh_simple_for_test(vec![br0.clone()], vec![(lan4, 24, 2)]);
        let first = sent0
            .take_if_needed(&ifs_empty, t0 + Duration::from_secs(60))
            .expect("first completed read must be sent on the next heartbeat");
        assert!(first.available);
        assert_eq!(first.items.len(), 1);
        // Capture the hello at this generation. A second refresh during its send must be
        // reported once, even though both generations are available.
        let (hello, stamp) = ifs_empty.report_stamped();
        assert_eq!(hello.unwrap().items.len(), 1);
        ifs_empty.refresh_simple_for_test(
            vec![br0.clone(), wan0.clone()],
            vec![(lan4, 24, 2), (wan4, 24, 5)],
        );
        let mut reconnected = InterfacesSent::new(stamp, t0, resend);
        assert_eq!(reconnected.take_if_needed(&ifs_empty, t0).unwrap().items.len(), 2);
        assert!(reconnected.take_if_needed(&ifs_empty, t0).is_none());

        // Existing session that sent a healthy report in `hello`.
        let ifs = Interfaces::with_manual_clock();
        ifs.refresh_simple_for_test(vec![br0.clone()], vec![(lan4, 24, 2)]);
        let (hello_report, stamp) = ifs.report_stamped();
        let mut sent = InterfacesSent::new(stamp, t0, resend);
        let gen_before = stamp.generation;
        let hello_report = hello_report.expect("initial healthy report");
        assert!(hello_report.available);

        // Steady healthy heartbeat before `interfaces_resend` sends nothing.
        assert!(sent.take_if_needed(&ifs, t0 + Duration::from_secs(30)).is_none());

        // Monotonic deadline expiry happens WITHOUT advancing `generation`: the very next
        // heartbeat must promptly report `available = false` well before `interfaces_resend`.
        ifs.advance_clock(Interfaces::MAX_MAPPING_AGE_FOR_TEST + Duration::from_millis(1));
        assert_eq!(
            ifs.report_stamped().1.generation,
            gen_before,
            "monotonic expiry does not advance inventory generation"
        );
        let expired = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(60))
            .expect("deadline expiry must be reported promptly on existing session");
        assert!(!expired.available);
        assert_eq!(expired.items, hello_report.items);
        // Subsequent heartbeat while still expired does not spam.
        assert!(sent.take_if_needed(&ifs, t0 + Duration::from_secs(90)).is_none());

        // Identical-inventory recovery ALSO does not advance `generation` (stored report already
        // had `available == true` with the same items), yet the very next heartbeat must promptly
        // report `available = true`!
        ifs.refresh_simple_for_test(vec![br0.clone()], vec![(lan4, 24, 2)]);
        assert_eq!(
            ifs.report_stamped().1.generation,
            gen_before,
            "identical-inventory recovery after monotonic expiry leaves generation unchanged"
        );
        let recovered = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(120))
            .expect("identical-inventory recovery must be reported promptly on existing session");
        assert!(recovered.available);
        assert_eq!(recovered.items, hello_report.items);
        assert!(sent.take_if_needed(&ifs, t0 + Duration::from_secs(150)).is_none());

        // Explicit `mark_unavailable` advances generation and is reported promptly.
        ifs.mark_unavailable();
        assert!(ifs.report_stamped().1.generation > gen_before);
        let failed = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(180))
            .expect("explicit failure must be reported on next heartbeat");
        assert!(!failed.available);
        assert!(sent.take_if_needed(&ifs, t0 + Duration::from_secs(210)).is_none());

        // Changed inventory recovery is reported promptly.
        ifs.refresh_simple_for_test(vec![br0, wan0], vec![(lan4, 24, 2), (wan4, 24, 5)]);
        let changed = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(240))
            .expect("changed inventory must be reported on next heartbeat");
        assert!(changed.available);
        assert_eq!(changed.items.len(), 2);

        // Periodic resend still fires once `resend` elapses with no changes.
        assert!(sent.take_if_needed(&ifs, t0 + Duration::from_secs(270)).is_none());
        let periodic = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(240) + resend)
            .expect("periodic resend must still trigger after resend interval");
        assert!(periodic.available);
        assert_eq!(periodic.items.len(), 2);
    }
}
