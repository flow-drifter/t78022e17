//! UDP listeners (edge.md §5): one `SO_REUSEPORT` socket per worker, with `IP_PKTINFO` /
//! `IPV6_RECVPKTINFO` (quinn-udp) so each datagram's arrival interface and destination are known:
//! datagrams from interfaces the listener doesn't list are dropped (edge.md §16 "Not an open
//! resolver"), and replies leave from the address the query was sent to. A wildcard IPv6 bind is
//! dual-stack. Before anything else, a datagram whose source can't be a unicast client (port 0,
//! unspecified, multicast, broadcast: [`super::source`]) is dropped and counted as `rejected`,
//! never parsed or answered. The watchdog's test query (a loopback datagram from the edge itself, edge.md §16)
//! is recognised before anything else, let through whatever `interfaces` lists and served as
//! internal, in a lane of its own ([`SELF_TEST_INFLIGHT`]): it never takes a client's in-flight
//! slot and never counts as a client query, so client saturation can't fail the watchdog.
//!
//! Ready work runs on the receive loop (#155, decision record 0090). Each admitted datagram becomes
//! one query future ([`query`]: the pipeline, then the send). The first `udp_inline_run` datagrams
//! after the socket last ran dry ([`Run`]) are polled once on the loop, where they are. A query
//! that finishes in that poll (a cache hit, a block, a local answer, sent at once) costs no task
//! and no allocation: its future lives in a heap slot the loop reuses, with the query and reply
//! buffers it hands back. A query that has to wait (an upstream, a cold page, a synchronous lookup,
//! a firewall confirmation, a full send buffer) moves to a task of its own, slot and all: the
//! future stays where it is in memory and resumes where it stopped, so nothing is evaluated twice.
//! Past that run the socket has a backlog, and each further query goes straight to a task, which an
//! idle worker can take: a flood on one socket is served by every worker, not by the one its loop
//! runs on (counted in [`super::ListenerManager::udp_backlog_queries`]). In-flight limits, the test
//! query's lane and the source and interface checks are the same for every path, and so is panic
//! containment: the pipeline catches its own panics (one SERVFAIL), and the loop catches one around
//! the poll (counted the same way) and keeps receiving. Every datagram spends a unit of the loop's
//! cooperative budget, so a flood yields the worker to other tasks as a stream of spawned tasks
//! would.

use std::future::Future;
use std::io::IoSliceMut;
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use picket_api::logs::Proto;

use super::{ListenerSpec, Live, SharedSpec};
use crate::dns::interfaces::{Interfaces, Snapshot};
use crate::dns::pipeline::{self, Inbound};
use crate::edge::Edge;

/// Most queries in flight per UDP socket; past it, datagrams are dropped and counted.
pub const MAX_INFLIGHT: usize = 4096;
/// Most watchdog test queries in flight per UDP socket: the watchdog sends one at a time, so
/// this only bounds datagrams from the test's source; past it they drop uncounted.
pub const SELF_TEST_INFLIGHT: usize = 2;
/// The receive buffer: room for a GRO batch (quinn-udp enables UDP_GRO; 64 KiB at most).
const RECV_BUF: usize = 65_536;
/// The largest query or reply buffer the loop keeps for its next query (a UDP reply is at most
/// 4,096 bytes, `bounds::UDP_PAYLOAD`); a larger one, from an oversized datagram, is dropped.
const KEEP_BUF: usize = 4096;
/// Datagrams served on the receive loop since its socket last ran dry: past this many the
/// socket has a backlog, and each further query goes to a task other workers can take. More
/// than one, so that a client sending its next query the moment its answer arrives (which can
/// land before the loop looks again) isn't taken for a backlog.
pub const INLINE_RUN: u32 = 4;
const SOCKET_BUFFER: usize = 1 << 20;

fn socket(addr: SocketAddr) -> std::io::Result<Socket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified()) {
        s.set_only_v6(false)?;
    }
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    Ok(s)
}

/// Binds `n` sockets to `addr` (the first one's port when `addr` asks for port 0), returning
/// them and the address they share.
pub fn bind(addr: SocketAddr, n: usize) -> Result<(Vec<std::net::UdpSocket>, SocketAddr)> {
    let first = socket(addr).with_context(|| format!("UDP {addr}"))?;
    let at = first.local_addr()?.as_socket().context("local address")?;
    let mut v = vec![std::net::UdpSocket::from(first)];
    for _ in 1..n {
        v.push(std::net::UdpSocket::from(
            socket(at).with_context(|| format!("UDP {at}"))?,
        ));
    }
    Ok((v, at))
}

/// Whether a datagram from `src` that arrived on interface `arrival` is served: `Some(internal)`,
/// true for the watchdog's test query (`self_test`), or `None` when it is dropped unparsed and
/// counted as `rejected`. First the source policy (issue #193, [`super::source`]): a source no
/// unicast client sends from is never parsed or answered. Then `listed`, the listener's
/// `interfaces`, which is exact for UDP (edge.md §5, §16): another interface's datagram drops
/// (and when interface information is unavailable, restricted listeners fail closed), except the
/// test query's. Both checks evaluate against one interface snapshot so a concurrent refresh
/// cannot mix generations within a single admission decision.
fn admit(
    src: SocketAddr,
    arrival: Option<u32>,
    self_test: impl FnOnce(SocketAddr) -> bool,
    listed: &[String],
    interfaces: &Interfaces,
) -> Option<bool> {
    let snap = interfaces.snapshot();
    admit_in(src, arrival, self_test, listed, &snap, interfaces)
}

fn admit_in(
    src: SocketAddr,
    arrival: Option<u32>,
    self_test: impl FnOnce(SocketAddr) -> bool,
    listed: &[String],
    snap: &Snapshot,
    interfaces: &Interfaces,
) -> Option<bool> {
    super::source::check_in(src, snap).ok()?;
    let internal = self_test(src);
    if !internal && !listed.is_empty() {
        let name = arrival.and_then(|i| interfaces.name_of_in(snap, i))?;
        if !listed.iter().any(|x| x.as_str() == &*name) {
            return None;
        }
    }
    Some(internal)
}

/// What a socket's queries share: the edge, the socket and its quinn-udp state.
struct Shared {
    edge: Arc<Edge>,
    sock: UdpSocket,
    state: UdpSocketState,
    /// The socket's own address (its port with a datagram's destination is where it arrived).
    local: Option<SocketAddr>,
}

/// Starts one socket's receive loop.
pub fn spawn(
    edge: Arc<Edge>,
    sock: std::net::UdpSocket,
    spec: SharedSpec,
    shutdown: watch::Receiver<bool>,
    live: Arc<Live>,
) -> Result<tokio::task::JoinHandle<()>> {
    let sock = UdpSocket::from_std(sock)?;
    let state = UdpSocketState::new((&sock).into())?;
    let local = sock.local_addr().ok();
    let shared = Arc::new(Shared {
        edge,
        sock,
        state,
        local,
    });
    Ok(tokio::spawn(recv_loop(shared, spec, shutdown, live)))
}

/// One datagram's query, as the receive loop admitted it.
struct Datagram {
    shared: Arc<Shared>,
    /// The listener as it was when the datagram arrived: a reload never changes a query midway.
    spec: Arc<ListenerSpec>,
    client: SocketAddr,
    /// The address the query was sent to, which the reply leaves from.
    dst_ip: Option<IpAddr>,
    /// The interface it arrived on.
    ingress: Option<u32>,
    internal: bool,
    /// The query's in-flight slot (its socket's, or the test query's lane), held until it is
    /// answered.
    permit: OwnedSemaphorePermit,
    msg: Vec<u8>,
    /// The buffer the reply is written into.
    reply: Vec<u8>,
}

/// What a finished query hands back for the next: its query buffer and its reply's.
struct Spent {
    msg: Vec<u8>,
    reply: Option<Vec<u8>>,
}

/// Serves one datagram and sends the reply. Polled first on the receive loop; if it has to
/// wait, it finishes in a task of its own ([`recv_loop`]).
async fn query(d: Datagram) -> Spent {
    let Datagram {
        shared,
        spec,
        client,
        dst_ip,
        ingress,
        internal,
        permit,
        msg,
        reply,
    } = d;
    let mut delivery = pipeline::Delivery::default();
    let out = pipeline::serve_observed(
        &shared.edge,
        Inbound {
            msg: &msg,
            client,
            ingress,
            local: shared
                .local
                .map(|l| SocketAddr::new(dst_ip.unwrap_or(l.ip()), l.port())),
            listener: &spec.id,
            udp_payload: spec.limits.udp_payload,
            proto: Proto::Udp,
            named_profile: None,
            extension: false,
            internal,
            admitted: Default::default(),
        },
        reply,
        Some(&mut delivery),
    )
    .await;
    if let Some(reply) = &out.reply {
        delivery.begin();
        let sent = send(&shared, client, dst_ip, reply).await;
        delivery.finish(if sent {
            picket_api::logs::DeliveryOutcome::Sent
        } else {
            picket_api::logs::DeliveryOutcome::Failed
        });
    }
    drop(permit);
    Spent {
        msg,
        reply: out.reply,
    }
}

/// Sends a reply from `src_ip`: at once when the socket takes it, else waiting for room for at
/// most 2 s (in the query's task: the receive loop never waits on a send).
async fn send(sh: &Shared, to: SocketAddr, src_ip: Option<IpAddr>, reply: &[u8]) -> bool {
    let t = Transmit {
        destination: to,
        ecn: None,
        contents: reply,
        segment_size: None,
        src_ip,
    };
    let now = sh
        .sock
        .try_io(Interest::WRITABLE, || sh.state.try_send((&sh.sock).into(), &t));
    if matches!(&now, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock) {
        return matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                sh.sock
                    .async_io(Interest::WRITABLE, || sh.state.try_send((&sh.sock).into(), &t)),
            )
            .await,
            Ok(Ok(()))
        );
    }
    now.is_ok()
}

/// What polling a query once on the receive loop gave.
enum Inline<T> {
    Done(T),
    /// It waits on something: it moves to a task of its own.
    Pending,
    /// It panicked outside the pipeline's own containment.
    Panicked(Box<dyn std::any::Any + Send>),
}

/// Polls `f` once with `cx`, containing a panic.
fn poll_once<F: Future>(f: Pin<&mut F>, cx: &mut Context<'_>) -> Inline<F::Output> {
    match std::panic::catch_unwind(AssertUnwindSafe(|| f.poll(cx))) {
        Ok(Poll::Ready(v)) => Inline::Done(v),
        Ok(Poll::Pending) => Inline::Pending,
        Err(p) => Inline::Panicked(p),
    }
}

/// Puts `fut` in the spare slot when there is one (written in place: no allocation), else in a
/// new one.
fn slot_for<F: Future>(spare: &mut Option<Pin<Box<F>>>, fut: F) -> Pin<Box<F>> {
    match spare.take() {
        Some(mut s) => {
            s.as_mut().set(fut);
            s
        }
        None => Box::pin(fut),
    }
}

/// Where a datagram's query starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Polled once on the receive loop.
    Inline,
    /// The socket has a backlog: a task of its own, which any worker can take.
    Backlog,
}

/// The datagrams a receive loop has taken since its socket last ran dry, against the run it
/// serves itself (`DnsTuning::udp_inline_run`, [`INLINE_RUN`] by default).
struct Run {
    limit: u32,
    taken: u32,
}

impl Run {
    fn new(limit: u32) -> Self {
        Self { limit, taken: 0 }
    }

    /// The socket had nothing more to read: the next datagram starts a run.
    fn dry(&mut self) {
        self.taken = 0;
    }

    /// One more datagram: inline while the run is within its limit, a backlog past it.
    fn take(&mut self) -> Route {
        self.taken = self.taken.saturating_add(1);
        if self.taken > self.limit {
            Route::Backlog
        } else {
            Route::Inline
        }
    }
}

/// A buffer kept for the next query: cleared, unless it grew past [`KEEP_BUF`].
fn keep(b: Vec<u8>) -> Option<Vec<u8>> {
    (b.capacity() <= KEEP_BUF).then(|| {
        let mut b = b;
        b.clear();
        b
    })
}

async fn recv_loop(
    shared: Arc<Shared>,
    spec: SharedSpec,
    mut shutdown: watch::Receiver<bool>,
    live: Arc<Live>,
) {
    let edge = &shared.edge;
    let sock = &shared.sock;
    let sem = Arc::new(Semaphore::new(edge.dns.tuning.udp_inflight.max(1)));
    let self_test_sem = Arc::new(Semaphore::new(SELF_TEST_INFLIGHT));
    let mut run = Run::new(edge.dns.tuning.udp_inline_run);
    let mut buf = vec![0u8; RECV_BUF];
    // What the last query finished on the loop left for the next: its slot and buffers.
    let mut spare_slot = None;
    let mut spare_msg: Option<Vec<u8>> = None;
    let mut spare_reply: Option<Vec<u8>> = None;
    // The watchdog's liveness mark (edge.md §16): the first tick is at once. The loop stamps
    // when it is back here between batches, so inline work stuck for good reads as a stall.
    let mut tick = live.interval();
    loop {
        live.park_if_stalled().await;
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tick.tick() => {
                live.stamp();
                continue;
            }
            r = sock.readable() => if r.is_err() { return },
        }
        let mut meta = [RecvMeta::default()];
        let res = sock.try_io(Interest::READABLE, || {
            let mut bufs = [IoSliceMut::new(&mut buf)];
            shared.state.recv(sock.into(), &mut bufs, &mut meta)
        });
        let n = match res {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                run.dry();
                continue;
            }
            Err(e) => {
                tracing::debug!("UDP receive: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                continue;
            }
        };
        if n == 0 {
            continue;
        }
        let m = meta[0];
        let len = m.len.min(buf.len());
        let stride = if m.stride == 0 { len } else { m.stride };
        if stride == 0 {
            continue;
        }
        let segs = len.div_ceil(stride) as u64;
        let sp = spec.load_full();
        let Some(internal) = admit(
            m.addr,
            m.interface_index,
            |a| edge.dns.listeners.is_self_test(a),
            &sp.interfaces,
            &edge.dns.interfaces,
        ) else {
            edge.metrics.rejected.fetch_add(segs, Relaxed);
            continue;
        };
        // The test query's own lane (edge.md §16): never a client's slot, never `rejected`.
        let lane = if internal { &self_test_sem } else { &sem };
        for seg in buf[..len].chunks(stride) {
            let Ok(permit) = Arc::clone(lane).try_acquire_owned() else {
                if !internal {
                    edge.metrics.rejected.fetch_add(1, Relaxed);
                }
                continue;
            };
            // A datagram is a unit of work: past the loop's budget, the worker runs others first.
            tokio::task::consume_budget().await;
            if run.take() == Route::Backlog {
                // A backlog: the query goes to a task, with buffers of its own.
                edge.dns.listeners.udp_backlog.fetch_add(1, Relaxed);
                drop(tokio::spawn(query(Datagram {
                    shared: Arc::clone(&shared),
                    spec: Arc::clone(&sp),
                    client: m.addr,
                    dst_ip: m.dst_ip,
                    ingress: m.interface_index,
                    internal,
                    permit,
                    msg: seg.to_vec(),
                    reply: Vec::new(),
                })));
                continue;
            }
            let mut msg = spare_msg.take().unwrap_or_default();
            msg.extend_from_slice(seg);
            let fut = query(Datagram {
                shared: Arc::clone(&shared),
                spec: Arc::clone(&sp),
                client: m.addr,
                dst_ip: m.dst_ip,
                ingress: m.interface_index,
                internal,
                permit,
                msg,
                reply: spare_reply.take().unwrap_or_default(),
            });
            let mut slot = slot_for(&mut spare_slot, fut);
            match std::future::poll_fn(|cx| Poll::Ready(poll_once(slot.as_mut(), cx))).await {
                Inline::Done(spent) => {
                    spare_msg = keep(spent.msg);
                    spare_reply = spent.reply.and_then(keep);
                    spare_slot = Some(slot);
                }
                // The future moves with its slot: the task's first poll resumes it where it
                // stopped and gives it the task's waker in place of the loop's.
                Inline::Pending => drop(tokio::spawn(slot)),
                Inline::Panicked(p) => {
                    pipeline::note_panic(edge, p);
                    // A future that panicked is never polled or reused; dropping it may panic
                    // too, and that is contained as well.
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "panic intentionally contained to protect worker loop"
                    )]
                    let _ = std::panic::catch_unwind(AssertUnwindSafe(move || drop(slot)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::source::tests::{at, table};
    use super::*;

    /// Issue #193: the receive loop's decision, exercised without forging sources (the edge
    /// test that forges them needs CAP_NET_RAW, which CI doesn't have).
    #[test]
    fn admission() {
        let ifs = table();
        let br0 = vec!["br0".to_owned()];
        let none: Vec<String> = Vec::new();
        let client = |_: SocketAddr| false;
        // Sources no unicast client sends from drop before anything else, wherever they arrive.
        for s in [
            "192.168.1.20:0",
            "0.0.0.0:53000",
            "224.0.0.251:5353",
            "255.255.255.255:53000",
            "192.168.1.255:53000",
            "10.10.0.255:53000",
        ] {
            for arrival in [Some(2), Some(3), None] {
                assert_eq!(
                    admit(at(s), arrival, client, &none, &ifs),
                    None,
                    "{s} on {arrival:?}"
                );
            }
        }
        // An ordinary client: served on any interface when none are listed; on a listed one only
        // otherwise (an unknown arrival interface isn't a listed one).
        let c = at("192.168.1.20:53000");
        assert_eq!(admit(c, Some(3), client, &none, &ifs), Some(false));
        assert_eq!(admit(c, Some(2), client, &br0, &ifs), Some(false));
        assert_eq!(admit(c, Some(3), client, &br0, &ifs), None);
        assert_eq!(admit(c, None, client, &br0, &ifs), None);
        // The watchdog's test query is let through whatever is listed, as internal.
        let t = at("127.0.0.1:40000");
        assert_eq!(admit(t, Some(1), |a| a == t, &br0, &ifs), Some(true));
    }

    #[test]
    fn restricted_udp_listener_fails_closed_after_refresh_failure_and_recovers() {
        let ifs = table();
        let br0 = vec!["br0".to_owned()];
        let none: Vec<String> = Vec::new();
        let client = |_: SocketAddr| false;
        let c = at("192.168.1.20:53000");
        let self_test_src = at("127.0.0.1:40000");

        // Initially admitted on `br0` (index 2).
        assert_eq!(admit(c, Some(2), client, &br0, &ifs), Some(false));

        // After a failed refresh, restricted listeners fail closed; unrestricted listeners keep
        // serving ordinary unicast clients while preserving last-known directed-broadcast source
        // exclusions; the watchdog's internal self-test query remains permitted.
        ifs.mark_unavailable();
        assert_eq!(admit(c, Some(2), client, &br0, &ifs), None);
        assert_eq!(admit(c, Some(2), client, &none, &ifs), Some(false));
        for bcast in [
            "192.168.1.255:53000",
            "10.10.0.255:53000",
            "[::ffff:10.10.0.255]:53000",
        ] {
            assert_eq!(
                admit(at(bcast), Some(2), client, &none, &ifs),
                None,
                "unrestricted UDP must still drop last-known broadcast {bcast}"
            );
        }
        assert_eq!(
            admit(self_test_src, Some(1), |a| a == self_test_src, &br0, &ifs),
            Some(true)
        );

        // Recovery with index 2 reused by `wan0` and `br0` moved to index 5 on 192.168.2.0/24.
        let mut recovered = crate::dns::interfaces::Table::default();
        recovered.names.insert(2, "wan0".into());
        recovered.names.insert(5, "br0".into());
        recovered.nets.push(("192.168.2.0/24".parse().unwrap(), 5));
        ifs.set(recovered);
        assert_eq!(admit(c, Some(2), client, &br0, &ifs), None);
        assert_eq!(admit(c, Some(5), client, &br0, &ifs), Some(false));
        // Directed broadcasts update to the fresh table on recovery.
        assert_eq!(
            admit(at("192.168.1.255:53000"), Some(5), client, &none, &ifs),
            Some(false)
        );
        assert_eq!(
            admit(at("192.168.2.255:53000"), Some(5), client, &none, &ifs),
            None
        );
    }

    /// Source validation and arrival-interface lookup evaluate against one snapshot: a datagram
    /// from a newly added subnet's broadcast address cannot slip through by mixing the previous
    /// generation's source check with the next generation's interface table, while refresh
    /// notifications, self-test, and unrestricted semantics are preserved.
    #[tokio::test]
    async fn udp_admission_uses_one_consistent_snapshot_and_preserves_refresh_notification() {
        use std::time::Duration;

        let ifs = Interfaces::with_manual_clock();
        let mut gen_a = crate::dns::interfaces::Table::default();
        gen_a.names.insert(2, "br0".into());
        gen_a.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        ifs.set(gen_a);
        let snap_a = ifs.snapshot();

        let mut gen_b = crate::dns::interfaces::Table::default();
        gen_b.names.insert(2, "br0".into());
        gen_b.names.insert(4, "br1".into());
        gen_b.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        gen_b.nets.push(("10.50.0.0/24".parse().unwrap(), 4));
        ifs.set(gen_b);
        let snap_b = ifs.snapshot();

        let br0 = vec!["br0".to_owned()];
        let br1 = vec!["br1".to_owned()];
        let none: Vec<String> = Vec::new();
        let client = |_: SocketAddr| false;
        let br1_bcast = at("10.50.0.255:53000");

        // Mixing Gen A's source check (passes) with Gen B's name lookup (br1) would wrongly admit
        // this packet; single-snapshot evaluation drops it under both Gen A and Gen B.
        assert_eq!(super::super::source::check_in(br1_bcast, &snap_a), Ok(()));
        assert_eq!(snap_b.name_of(4).as_deref(), Some("br1"));
        assert_eq!(admit_in(br1_bcast, Some(4), client, &br1, &snap_a, &ifs), None);
        assert_eq!(admit_in(br1_bcast, Some(4), client, &br1, &snap_b, &ifs), None);

        // Snapshot coherence across a refresh failure.
        ifs.mark_unavailable();
        let snap_failed = ifs.snapshot();
        let lan_client = at("192.168.1.20:53000");
        let self_test_src = at("127.0.0.1:40000");
        assert_eq!(
            admit_in(lan_client, Some(2), client, &br0, &snap_a, &ifs),
            Some(false)
        );
        assert_eq!(
            admit_in(lan_client, Some(2), client, &br0, &snap_failed, &ifs),
            None
        );
        assert_eq!(
            admit_in(lan_client, Some(2), client, &none, &snap_failed, &ifs),
            Some(false)
        );
        assert_eq!(
            admit_in(
                at("192.168.1.255:53000"),
                Some(2),
                client,
                &none,
                &snap_failed,
                &ifs
            ),
            None
        );
        assert_eq!(
            admit_in(
                self_test_src,
                Some(1),
                |a| a == self_test_src,
                &br0,
                &snap_failed,
                &ifs
            ),
            Some(true)
        );

        // Refresh notification is still triggered on restricted misses after the 2s cooldown,
        // suppressed within the cooldown, and not triggered by unrestricted/self-test traffic.
        let mut notified = std::pin::pin!(ifs.refresh_notified());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_eq!(admit(lan_client, Some(2), client, &br0, &ifs), None);
        assert!(notified.as_mut().poll(&mut cx).is_pending());

        ifs.advance_clock(Duration::from_secs(2));
        // Unrestricted and self-test traffic do not spuriously wake refresh.
        assert_eq!(admit(lan_client, Some(2), client, &none, &ifs), Some(false));
        assert_eq!(
            admit(self_test_src, Some(1), |a| a == self_test_src, &br0, &ifs),
            Some(true)
        );
        assert!(notified.as_mut().poll(&mut cx).is_pending());

        // Restricted lookup miss wakes refresh_now once the cooldown has elapsed.
        assert_eq!(admit(lan_client, Some(2), client, &br0, &ifs), None);
        assert!(notified.as_mut().poll(&mut cx).is_ready());

        // Independent admission expiry by deadline (e.g. if an RTNL syscall blocks past timeout):
        // restricted UDP fails closed once past 35s while unrestricted, self-test, and last-known
        // directed broadcast exclusions remain intact.
        let mut fresh = crate::dns::interfaces::Table::default();
        fresh.names.insert(2, "br0".into());
        fresh.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        ifs.set(fresh);
        assert_eq!(admit(lan_client, Some(2), client, &br0, &ifs), Some(false));
        ifs.advance_clock(Duration::from_secs(35) + Duration::from_millis(1));
        assert_eq!(admit(lan_client, Some(2), client, &br0, &ifs), None);
        assert_eq!(admit(lan_client, Some(2), client, &none, &ifs), Some(false));
        assert_eq!(
            admit(at("192.168.1.255:53000"), Some(2), client, &none, &ifs),
            None
        );
        assert_eq!(
            admit(self_test_src, Some(1), |a| a == self_test_src, &br0, &ifs),
            Some(true)
        );
    }

    /// The receive loop's one poll (#155): a ready future's output, a waiting one left to move
    /// to a task, and a panic contained (the loop goes on receiving).
    #[test]
    fn one_poll_on_the_receive_loop() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut ready = std::pin::pin!(async { 7 });
        assert!(matches!(poll_once(ready.as_mut(), &mut cx), Inline::Done(7)));
        let mut waits = std::pin::pin!(std::future::pending::<()>());
        assert!(matches!(poll_once(waits.as_mut(), &mut cx), Inline::Pending));
        let mut boom = std::pin::pin!(async {
            if std::hint::black_box(true) {
                panic!("injected");
            }
        });
        let Inline::Panicked(p) = poll_once(boom.as_mut(), &mut cx) else {
            panic!("contained");
        };
        assert_eq!(crate::supervisor::panic_message(p), "injected");
    }

    /// The run a receive loop serves itself (#155): the first `limit` datagrams after the socket
    /// ran dry are inline, every one after them is a backlog until it runs dry again.
    #[test]
    fn the_inline_run_and_the_backlog() {
        let routes = |run: &mut Run, n: usize| (0..n).map(|_| run.take()).collect::<Vec<_>>();
        use Route::{Backlog as B, Inline as I};
        let mut run = Run::new(INLINE_RUN);
        assert_eq!(INLINE_RUN, 4, "the default the measurements in 0090 chose");
        assert_eq!(routes(&mut run, 7), [I, I, I, I, B, B, B]);
        // Running dry starts a new run, wherever the last one stood.
        run.dry();
        assert_eq!(routes(&mut run, 6), [I, I, I, I, B, B]);
        run.dry();
        assert_eq!(routes(&mut run, 2), [I, I]);
        run.dry();
        assert_eq!(routes(&mut run, 5), [I, I, I, I, B]);
        // A run of 1: only the first after the socket ran dry; 0: every query in a task.
        let mut one = Run::new(1);
        assert_eq!(routes(&mut one, 3), [I, B, B]);
        one.dry();
        assert_eq!(routes(&mut one, 2), [I, B]);
        let mut none = Run::new(0);
        assert_eq!(routes(&mut none, 2), [B, B]);
        none.dry();
        assert_eq!(none.take(), B);
        // No limit: inline for good, the count saturating rather than wrapping into a backlog.
        let mut all = Run {
            limit: u32::MAX,
            taken: u32::MAX - 1,
        };
        assert_eq!(routes(&mut all, 3), [I, I, I]);
        // Just under it: the count still reaches past the limit.
        let mut near = Run {
            limit: u32::MAX - 1,
            taken: u32::MAX - 2,
        };
        assert_eq!(routes(&mut near, 3), [I, B, B]);
    }

    /// A finished query's slot takes the next query in place: the same allocation.
    #[test]
    fn the_spare_slot_is_reused_in_place() {
        async fn q(n: u32) -> u32 {
            std::future::ready(n).await
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut spare = None;
        let mut first = slot_for(&mut spare, q(1));
        assert!(matches!(poll_once(first.as_mut(), &mut cx), Inline::Done(1)));
        let at: *const _ = &*first;
        spare = Some(first);
        let mut second = slot_for(&mut spare, q(2));
        assert!(std::ptr::eq(at, &*second));
        assert!(matches!(poll_once(second.as_mut(), &mut cx), Inline::Done(2)));
    }

    /// The size of the slot a socket keeps for its next query, and that each waiting query
    /// takes (decision record 0090 has the figure); a guard against the pipeline's future
    /// growing unnoticed.
    #[test]
    fn the_query_slot_size() {
        fn output_size<A, R>(_: fn(A) -> R) -> usize {
            std::mem::size_of::<R>()
        }
        let n = output_size(query);
        eprintln!("a UDP query's future: {n} bytes");
        assert!(n <= 16 * 1024, "{n} bytes");
    }
}
