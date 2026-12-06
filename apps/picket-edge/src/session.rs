//! The core session (edge.md §13, api.md §3): one WebSocket over pinned mTLS carrying `hello`,
//! `welcome`, `changed` and heartbeats; WebSocket ping every 20 s; reconnect forever with
//! exponential backoff and jitter (1 s → 60 s). Every write has a timeout.
//!
//! - `hello` carries everything api.md §3 lists, `starts` included; after `welcome`, `starts`
//!   resets in `state.json` and the config object is fetched (every (re)connect).
//! - `changed` triggers a fetch; a heartbeat goes every 30 s with running totals.
//! - Core presenting another key than the pinned one refuses the connection and is logged.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rand::RngExt as _;
use tokio_tungstenite::tungstenite::Message;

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
                        "core refused this edge; approve {} under Edges → Pending",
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
    // The interface report goes in `hello`, then in a heartbeat whenever its generation or
    // effective availability changes (including deadline expiry and identical-inventory recovery)
    // and every `interfaces_resend` (#125). Read `generation` before building `hello` so a change
    // in between is sent on the next heartbeat.
    let generation_before = edge.dns.interfaces.generation();
    let hello = report::hello(edge);
    let mut interfaces_sent = InterfacesSent::from_hello(
        generation_before,
        hello.interfaces.as_ref(),
        tokio::time::Instant::now(),
        t.interfaces_resend,
    );
    let hello_conditions = hello.conditions.clone();
    send(&mut sink, &SessionMessage::Hello(Box::new(hello)), t.write).await?;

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
                Some(Ok(Message::Close(_))) | None => anyhow::bail!("closed before welcome"),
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

    let mut hb = tokio::time::interval_at(tokio::time::Instant::now() + t.heartbeat, t.heartbeat);
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + t.ping, t.ping);
    let mut last_rx = Instant::now();
    loop {
        tokio::select! {
            msg = stream.next() => {
                last_rx = Instant::now();
                match msg {
                    Some(Ok(Message::Text(text))) => match serde_json::from_str::<SessionMessage>(&text) {
                        Ok(SessionMessage::Changed(_)) => edge.fetch_now.notify_one(),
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

/// What a session last sent of the interface report: its generation + effective availability
/// stamp, and when it was last sent.
struct InterfacesSent {
    stamp: ReportStamp,
    at: tokio::time::Instant,
    resend: Duration,
}

impl InterfacesSent {
    fn from_hello(
        generation_before: u64,
        hello_report: Option<&InterfaceReport>,
        at: tokio::time::Instant,
        resend: Duration,
    ) -> Self {
        Self {
            stamp: ReportStamp {
                generation: generation_before,
                available: hello_report.map(|r| r.available),
            },
            at,
            resend,
        }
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
        let gen0 = ifs_empty.generation();
        let hello0 = ifs_empty.report();
        assert!(hello0.is_none());
        let mut sent0 = InterfacesSent::from_hello(gen0, hello0.as_ref(), t0, resend);
        assert!(
            sent0
                .take_if_needed(&ifs_empty, t0 + Duration::from_secs(30))
                .is_none()
        );
        ifs_empty.refresh_simple_for_test(vec![br0.clone()], vec![(lan4, 24, 2)]);
        let first = sent0
            .take_if_needed(&ifs_empty, t0 + Duration::from_secs(60))
            .expect("first completed read must be sent on the next heartbeat");
        assert!(first.available);
        assert_eq!(first.items.len(), 1);

        // Existing session that sent a healthy report in `hello`.
        let ifs = Interfaces::with_manual_clock();
        ifs.refresh_simple_for_test(vec![br0.clone()], vec![(lan4, 24, 2)]);
        let gen_before = ifs.generation();
        let hello_report = ifs.report().expect("initial healthy report");
        assert!(hello_report.available);
        let mut sent = InterfacesSent::from_hello(gen_before, Some(&hello_report), t0, resend);

        // Steady healthy heartbeat before `interfaces_resend` sends nothing.
        assert!(sent.take_if_needed(&ifs, t0 + Duration::from_secs(30)).is_none());

        // Monotonic deadline expiry happens WITHOUT advancing `generation`: the very next
        // heartbeat must promptly report `available = false` well before `interfaces_resend`.
        ifs.advance_clock(Interfaces::MAX_MAPPING_AGE_FOR_TEST + Duration::from_millis(1));
        assert_eq!(
            ifs.generation(),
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
            ifs.generation(),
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
        assert!(ifs.generation() > gen_before);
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

    #[test]
    fn populated_inventory_unchanged_heartbeats_avoid_cloning_interface_report() {
        use std::net::{IpAddr, Ipv4Addr};

        use crate::dns::interfaces::Link;

        let mut links = Vec::with_capacity(16);
        let mut addrs = Vec::with_capacity(64);
        for i in 0..16u8 {
            let idx = u32::from(i) + 10;
            links.push(Link {
                index: idx,
                name: format!("eth{i:02}"),
                up: true,
                carrier: true,
                kind: "ethernet".into(),
                mac: Some(format!("02:00:00:00:00:{i:02x}")),
            });
            addrs.push((IpAddr::V4(Ipv4Addr::new(10, 1, i, 1)), 24, idx));
            addrs.push((IpAddr::V4(Ipv4Addr::new(172, 16, i, 1)), 24, idx));
            addrs.push((format!("fd00:1:{i:x}::1").parse().unwrap(), 64, idx));
            addrs.push((format!("fd01:1:{i:x}::1").parse().unwrap(), 64, idx));
        }

        let resend = Duration::from_secs(600);
        let t0 = tokio::time::Instant::now();

        // Empty (NeverLoaded) periodic resend performs zero clones even when `resend` elapses.
        let ifs_empty = Interfaces::with_manual_clock();
        let mut sent_empty = InterfacesSent::from_hello(ifs_empty.generation(), None, t0, resend);
        assert!(
            sent_empty
                .take_if_needed(&ifs_empty, t0 + Duration::from_secs(30))
                .is_none()
        );
        assert!(sent_empty.take_if_needed(&ifs_empty, t0 + resend).is_none());
        assert_eq!(ifs_empty.report_clone_count_for_test(), 0);

        // Populated 16-interface / 64-address inventory.
        let ifs = Interfaces::with_manual_clock();
        ifs.refresh_simple_for_test(links.clone(), addrs.clone());
        assert_eq!(ifs.report_build_count_for_test(), 1);
        assert_eq!(ifs.report_clone_count_for_test(), 0);

        let gen_before = ifs.generation();
        let hello_report = ifs.report().expect("initial populated report");
        assert_eq!(hello_report.items.len(), 16);
        assert_eq!(ifs.report_clone_count_for_test(), 1);
        let mut sent = InterfacesSent::from_hello(gen_before, Some(&hello_report), t0, resend);

        // Ten consecutive unchanged heartbeats before `resend` must perform ZERO report clones.
        for step in 1..=10u64 {
            assert!(
                sent.take_if_needed(&ifs, t0 + Duration::from_secs(30 * step))
                    .is_none()
            );
        }
        assert_eq!(
            ifs.report_clone_count_for_test(),
            1,
            "unchanged heartbeats on populated inventory must not clone InterfaceReport"
        );

        // Monotonic expiry triggers exactly one clone; subsequent expired heartbeats clone zero.
        ifs.advance_clock(Interfaces::MAX_MAPPING_AGE_FOR_TEST + Duration::from_millis(1));
        let expired = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(330))
            .expect("expiry must send unavailable report");
        assert!(!expired.available);
        assert_eq!(expired.items.len(), 16);
        assert_eq!(ifs.report_clone_count_for_test(), 2);
        for step in 1..=5u64 {
            assert!(
                sent.take_if_needed(&ifs, t0 + Duration::from_secs(330 + 30 * step))
                    .is_none()
            );
        }
        assert_eq!(ifs.report_clone_count_for_test(), 2);

        // Identical-inventory recovery reuses stored report (0 rebuilds), clones once to send,
        // and subsequent unchanged heartbeats perform zero clones.
        ifs.refresh_simple_for_test(links, addrs);
        assert_eq!(ifs.report_build_count_for_test(), 1);
        let recovered = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(510))
            .expect("identical-inventory recovery must send available report");
        assert!(recovered.available);
        assert_eq!(recovered.items.len(), 16);
        assert_eq!(ifs.report_clone_count_for_test(), 3);
        for step in 1..=5u64 {
            assert!(
                sent.take_if_needed(&ifs, t0 + Duration::from_secs(510 + 30 * step))
                    .is_none()
            );
        }
        assert_eq!(ifs.report_clone_count_for_test(), 3);

        // Explicit `mark_unavailable` reuses pre-built unavailable report (0 rebuilds) and sends
        // once, then subsequent unchanged heartbeats clone zero until periodic `resend`.
        ifs.mark_unavailable();
        assert_eq!(ifs.report_build_count_for_test(), 1);
        let failed = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(690))
            .expect("explicit failure must send unavailable report");
        assert!(!failed.available);
        assert_eq!(failed.items.len(), 16);
        assert_eq!(ifs.report_clone_count_for_test(), 4);
        for step in 1..=3u64 {
            assert!(
                sent.take_if_needed(&ifs, t0 + Duration::from_secs(690 + 30 * step))
                    .is_none()
            );
        }
        assert_eq!(ifs.report_clone_count_for_test(), 4);

        // Periodic resend clones once when `resend` elapses.
        let periodic = sent
            .take_if_needed(&ifs, t0 + Duration::from_secs(690) + resend)
            .expect("periodic resend must send after resend interval");
        assert!(!periodic.available);
        assert_eq!(periodic.items.len(), 16);
        assert_eq!(ifs.report_clone_count_for_test(), 5);
    }
}
