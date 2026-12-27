//! Listeners: the sockets the active config names, rebound at each activation while keeping the
//! sockets of listeners whose bind address and protocol didn't change.
//!
//! - `dns`: UDP (one `SO_REUSEPORT` socket per worker, `IP_PKTINFO` / `IPV6_RECVPKTINFO` so the
//!   client's link is known and replies leave from the address the query arrived at) plus TCP
//!   (RFC 7766 pipelining). `dot`: TCP + TLS, with the SNI profile prefix. `doh`: TCP + TLS,
//!   hyper with h2 and http/1.1. TLS is 1.3 only; a client offering no TLS 1.3 is refused and
//!   logged as a `tls_version_refused` event, at most once an hour per listener and client
//!   ([`handshake`]).
//! - A bind that fails holds `listener_failed` (key: the listener) and is retried: ports in use
//!   are reported this way at start.
//! - **Not an open resolver:** a wildcard listener takes queries from anywhere UniFi's firewall
//!   lets through. A source on no network of the assignment is refused ([`super::assigned`]).
//! - The first bind starts the watchdog's internal test query. An update waits for every
//!   previously working listener before publishing `ready_version`. The query is a loopback
//!   datagram to the first `dns` listener's UDP socket ([`ListenerManager::self_test_target`]),
//!   which its receive loop recognises by its source ([`ListenerManager::is_self_test`]). Every
//!   receive and accept loop also stamps a liveness
//!   mark ([`Live`]) five times per `listener_stale`; a mark older than that (a stalled or ended
//!   loop) fails the test too. An accept loop whose last accept failed for want of descriptors
//!   or kernel memory ([`out_of_resources`]) doesn't stamp, so lasting exhaustion, the state a
//!   restart cures, fails the test.

pub mod doh;
pub mod handshake;
pub mod share;
pub mod source;
pub mod stream;
pub mod udp;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU64,
    Ordering::{Relaxed, SeqCst},
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use serde::Serialize;
use tokio::sync::{Notify, oneshot, watch};

use picket_api::edge_config::ListenerProto;
use picket_api::session::condition_kind;

use super::certs::CertSlot;
use super::runtime::ListenerSpec;
use crate::controller::webhook::{self, WebhookConfig};
use crate::edge::Edge;
use crate::state::RetainedDns;
use std::sync::PoisonError;

/// Most retained plain DNS listeners kept simultaneously across repeated unconfirmed port moves.
/// Listeners serving confirmed redirects or acting as failed-bind fallbacks are never evicted.
pub const MAX_RETAINED_LISTENERS: usize = 8;

/// A listener's state for `status`.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ListenerState {
    Bound,
    /// The bind failed (retried).
    Failed,
}

#[derive(Clone, Debug, Serialize)]
pub struct ListenerStatus {
    pub id: String,
    pub proto: ListenerProto,
    pub bind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<Vec<SocketAddr>>,
    pub state: ListenerState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What each listener allows its clients.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_connections: usize,
    /// A connection with nothing owed to it is closed after this long.
    pub idle_timeout: Duration,
    /// The largest reply sent over UDP.
    pub udp_payload: u16,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            idle_timeout: Duration::from_secs(10),
            udp_payload: 1232,
        }
    }
}

/// What a listener's tasks read per query or connection: swapped in place when the config
/// changes without changing the sockets.
pub type SharedSpec = Arc<ArcSwap<ListenerSpec>>;

/// A listener task's liveness mark (edge.md §16 watchdog): its receive or accept loop stamps it
/// on a timer it selects on beside its socket ([`Live::interval`], every [`Live::tick`]); a loop
/// that stalls or ends stops stamping, its mark goes stale and the watchdog's test fails.
pub struct Live {
    base: Instant,
    last_ms: AtomicU64,
    /// How often an idle loop stamps.
    pub tick: Duration,
    /// Set by [`ListenerManager::stall_tasks_for_test`]: the loop parks at its next turn.
    #[cfg(feature = "testkit")]
    stall: AtomicBool,
}

impl Live {
    /// A fresh mark for a loop that is to stamp at least every `tick`.
    pub fn new(tick: Duration) -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
            tick: tick.max(Duration::from_millis(10)),
            #[cfg(feature = "testkit")]
            stall: AtomicBool::new(false),
        })
    }

    /// Called by each loop at the top of every turn: parks for good once a test asked for a
    /// stall, so the loop stops reading and stamping while its socket stays open, as a stuck
    /// loop does.
    #[cfg(feature = "testkit")]
    pub async fn park_if_stalled(&self) {
        if self.stall.load(Relaxed) {
            std::future::pending::<()>().await;
        }
    }

    pub fn stamp(&self) {
        self.last_ms
            .store(picket_api::duration::as_millis_u64(self.base.elapsed()), Relaxed);
    }

    /// Time since the last stamp.
    pub fn age(&self) -> Duration {
        let now = picket_api::duration::as_millis_u64(self.base.elapsed());
        Duration::from_millis(now.saturating_sub(self.last_ms.load(Relaxed)))
    }

    /// The idle stamp timer a loop selects on.
    pub fn interval(&self) -> tokio::time::Interval {
        let mut t = tokio::time::interval(self.tick);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t
    }
}

/// Whether `e` says the process or the host ran out of descriptors or kernel memory (EMFILE,
/// ENFILE, ENOBUFS, ENOMEM): the stuck state a restart cures (edge.md §16), unlike a peer's error
/// (a connection reset before it was accepted).
pub fn out_of_resources(e: &std::io::Error) -> bool {
    use rustix::io::Errno;
    Errno::from_io_error(e)
        .is_some_and(|n| [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM].contains(&n))
}

/// Spare buffers for queries and replies, reused across a connection's queries so the serving
/// path allocates none once warm (build-and-test.md §4). Bounded: at most `max` buffers of at
/// most [`BufPool::KEEP`] bytes each are kept. (A UDP socket keeps its own, one of each:
/// [`udp`].)
pub struct BufPool {
    free: Mutex<Vec<Vec<u8>>>,
    max: usize,
}

impl BufPool {
    /// The largest buffer kept (a UDP reply is at most 4,096 bytes, `bounds::UDP_PAYLOAD`).
    pub const KEEP: usize = 4096;

    pub fn new(max: usize) -> Self {
        Self {
            free: Mutex::new(Vec::with_capacity(max)),
            max,
        }
    }

    /// A spare buffer, or a new one of [`Self::KEEP`] bytes.
    pub fn take(&self) -> Vec<u8> {
        self.free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(Self::KEEP))
    }

    /// Gives a buffer back (dropped when the pool is full or the buffer grew past the limit).
    pub fn put(&self, mut b: Vec<u8>) {
        if b.capacity() > Self::KEEP || b.capacity() == 0 {
            return;
        }
        b.clear();
        let mut g = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() < self.max {
            g.push(b);
        }
    }
}

struct Bound {
    spec: SharedSpec,
    shutdown: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// One per task.
    lives: Vec<Arc<Live>>,
    local: Vec<SocketAddr>,
}

impl Bound {
    async fn close(mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = self.shutdown.send(true);
        for t in &self.tasks {
            t.abort();
        }
        for t in self.tasks.drain(..) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "waiting for aborted task ensures its socket fd is closed"
            )]
            let _ = t.await;
        }
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = self.shutdown.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }
}

struct RetainedEntry {
    id: Arc<str>,
    bind: String,
    local: SocketAddr,
    /// Kept because the replacement plain DNS listener failed to bind, whether or not it also
    /// serves a held redirect target; cleared once the replacement binds.
    fallback: bool,
    bound: Bound,
}

#[derive(Default)]
struct RetainedState {
    held_targets: BTreeSet<SocketAddr>,
    confirmed_targets: BTreeSet<SocketAddr>,
    live: Vec<RetainedEntry>,
    pending: Vec<RetainedDns>,
}

struct WebhookHandle {
    listen: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

pub struct ListenerManager {
    status: ArcSwap<Vec<ListenerStatus>>,
    bound: tokio::sync::Mutex<HashMap<Arc<str>, Bound>>,
    retained: Mutex<RetainedState>,
    persist_lock: tokio::sync::Mutex<()>,
    webhook: tokio::sync::Mutex<Option<WebhookHandle>>,
    webhook_allowed: AtomicBool,
    webhook_suppressed: AtomicBool,
    pub wake: Notify,
    /// A redirect's target may be new (a listener bound, a config or assignment in force):
    /// [`crate::network_dns`] probes them now.
    pub probe: Notify,
    ready_marked: AtomicBool,
    /// Every listener the config wants is bound.
    all_bound: AtomicBool,
    /// Per-source shares of the stream listeners' connections and DoH bodies.
    pub shares: Arc<share::SourceShares>,
    /// The rate limit of `tls_version_refused` events ([`handshake`]).
    pub tls_refusals: handshake::TlsRefusals,
    /// Every bound or retained listener task's liveness mark, by listener and address (read by the watchdog's test).
    lives: ArcSwap<Vec<(Arc<str>, Arc<Live>)>>,
    /// The first `dns` listener and its UDP address (the watchdog's test query goes there).
    primary_udp: ArcSwap<Option<(Arc<str>, SocketAddr)>>,
    /// The source port and address of the test query in flight; port 0: none. The port is read
    /// for every datagram, the address only on a match.
    self_test_port: AtomicU16,
    self_test_src: Mutex<Option<SocketAddr>>,
    /// One test query at a time.
    pub self_test_lock: tokio::sync::Mutex<()>,
    /// Queries the UDP receive loops sent to tasks because their socket had a backlog
    /// ([`udp`], #155).
    pub(crate) udp_backlog: AtomicU64,
    /// Redirect targets a probe found answered by a `dns` listener ([`crate::network_dns`]).
    proven_targets: ArcSwap<BTreeSet<SocketAddr>>,
}

/// Holds a test query's source registered ([`ListenerManager::mark_self_test`]).
pub struct SelfTestMark<'a>(&'a ListenerManager);

impl Drop for SelfTestMark<'_> {
    fn drop(&mut self) {
        self.0.self_test_port.store(0, Relaxed);
        *self
            .0
            .self_test_src
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl ListenerManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            status: ArcSwap::from_pointee(vec![]),
            bound: tokio::sync::Mutex::new(HashMap::new()),
            retained: Mutex::new(RetainedState::default()),
            persist_lock: tokio::sync::Mutex::new(()),
            webhook: tokio::sync::Mutex::new(None),
            webhook_allowed: AtomicBool::new(false),
            webhook_suppressed: AtomicBool::new(false),
            wake: Notify::new(),
            probe: Notify::new(),
            ready_marked: AtomicBool::new(false),
            all_bound: AtomicBool::new(false),
            shares: share::SourceShares::new(),
            tls_refusals: handshake::TlsRefusals::default(),
            lives: ArcSwap::from_pointee(Vec::new()),
            primary_udp: ArcSwap::from_pointee(None),
            self_test_port: AtomicU16::new(0),
            self_test_src: Mutex::new(None),
            self_test_lock: tokio::sync::Mutex::new(()),
            udp_backlog: AtomicU64::new(0),
            proven_targets: ArcSwap::from_pointee(BTreeSet::new()),
        })
    }

    fn lock_retained(&self) -> std::sync::MutexGuard<'_, RetainedState> {
        self.retained.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seeds held redirect targets and retained plain DNS listeners loaded from `state.json`
    /// before reconciliation runs on startup.
    pub fn seed_from_state(&self, state: &crate::state::State) {
        let mut ret = self.lock_retained();
        if ret.held_targets.is_empty() && !state.dns_held_targets.is_empty() {
            let seeded: BTreeSet<SocketAddr> = state.dns_held_targets.iter().copied().collect();
            ret.confirmed_targets.clone_from(&seeded);
            ret.held_targets = seeded;
        }
        if ret.pending.is_empty() && !state.dns_retained.is_empty() {
            ret.pending.clone_from(&state.dns_retained);
        }
    }

    /// Allows the optional UniFi webhook listener to bind once stored DNS config has loaded.
    pub fn allow_webhook(&self) {
        if !self.webhook_allowed.swap(true, Relaxed) {
            self.wake.notify_one();
        }
    }

    /// Stops the optional UniFi webhook listener and waits for its TCP socket to close.
    pub async fn stop_webhook(&self) {
        let mut slot = self.webhook.lock().await;
        stop_webhook_locked(&mut slot).await;
    }

    /// Stops all bound DNS listeners, live retained listeners, and the optional webhook, waiting
    /// for their tasks to exit so every socket descriptor is closed before shutdown completes.
    pub async fn stop_all(&self) {
        let mut to_close = Vec::new();
        {
            let mut bound = self.bound.lock().await;
            to_close.extend(bound.drain().map(|(_, b)| b));
            let mut ret = self.lock_retained();
            to_close.extend(ret.live.drain(..).map(|e| e.bound));
        }
        for b in to_close {
            b.close().await;
        }
        self.stop_webhook().await;
    }

    /// Adds redirect targets that must keep their plain DNS listener open (e.g. a newly probed
    /// target about to be reported to Core).
    pub fn add_held_targets(&self, targets: &BTreeSet<SocketAddr>) {
        if targets.is_empty() {
            return;
        }
        let mut ret = self.lock_retained();
        ret.held_targets.extend(targets.iter().copied());
    }

    /// Marks targets whose redirects the helper has confirmed active (protected from eviction).
    pub fn note_confirmed_targets(&self, targets: &BTreeSet<SocketAddr>) {
        if targets.is_empty() {
            return;
        }
        let mut ret = self.lock_retained();
        ret.held_targets.extend(targets.iter().copied());
        ret.confirmed_targets.extend(targets.iter().copied());
    }

    /// Replaces held and confirmed targets once every managed redirect has moved to `confirmed`.
    pub fn set_confirmed_handover(&self, confirmed: BTreeSet<SocketAddr>) {
        let mut ret = self.lock_retained();
        ret.held_targets.clone_from(&confirmed);
        ret.confirmed_targets = confirmed;
    }

    /// Clears all held and confirmed redirect targets (used once no redirects or cleanups remain).
    pub fn clear_held_targets(&self) {
        let mut ret = self.lock_retained();
        ret.held_targets.clear();
        ret.confirmed_targets.clear();
    }

    /// Targets currently held for plain DNS listener handover.
    pub fn held_targets(&self) -> BTreeSet<SocketAddr> {
        self.lock_retained().held_targets.clone()
    }

    /// Local addresses of currently open retained plain DNS listeners.
    pub fn retained_addrs(&self) -> Vec<SocketAddr> {
        self.lock_retained().live.iter().map(|e| e.local).collect()
    }

    /// Drops retained plain DNS listeners no longer needed for held redirect targets (preserving
    /// any active fallback while the replacement plain DNS listener is unbound), refreshes
    /// watchdog coverage, and wakes reconcile if a suppressed webhook may now bind.
    pub async fn release_unheld(&self, edge: &Edge) -> usize {
        let bound = self.bound.lock().await;
        if edge.stopping.load(SeqCst) {
            return 0;
        }
        let active = edge.active();
        let desired = active.dns.as_ref().map_or(&[][..], |rt| rt.listeners.as_slice());
        let is_unbound = |id: &Arc<str>| {
            desired
                .iter()
                .any(|s| s.id == *id && s.proto == ListenerProto::Dns)
                && !bound.contains_key(id)
        };
        let (closed, dropped_bounds) = {
            let mut ret = self.lock_retained();
            let before = ret.live.len() + ret.pending.len();
            let held = ret.held_targets.clone();
            let mut keep = Vec::with_capacity(ret.live.len());
            let mut dropped = Vec::new();
            for e in ret.live.drain(..) {
                if serves_any(e.local, &held) || (e.fallback && is_unbound(&e.id)) {
                    keep.push(e);
                } else {
                    dropped.push(e.bound);
                }
            }
            ret.live = keep;
            ret.pending.retain(|p| serves_any(p.local, &held));
            (before - (ret.live.len() + ret.pending.len()), dropped)
        };
        if closed > 0 {
            let n_serving = publish_liveness(self, desired, &bound);
            drop(bound);
            for b in dropped_bounds {
                b.close().await;
            }
            if n_serving == 0 && edge.watchdog.in_pipeline_mode() {
                edge.watchdog.use_tick();
                crate::systemd::notify_status("no DNS listener bound; waiting for a config, core or the SSD");
            }
            self.wake.notify_one();
        }
        closed
    }

    /// Persists held redirect targets and retained plain DNS listeners to `state.json` when changed.
    /// Includes currently bound plain DNS listeners serving held targets so a crash between
    /// activating a new config and running `reconcile` still restores the old port on restart.
    pub async fn persist_retained(&self, edge: &Edge) {
        let _guard = self.persist_lock.lock().await;
        let (held_vec, records) = {
            let bound = self.bound.lock().await;
            if edge.stopping.load(SeqCst) {
                return;
            }
            let ret = self.lock_retained();
            let held_vec: Vec<SocketAddr> = ret.held_targets.iter().copied().collect();
            let mut records = Vec::new();
            let mut seen = HashSet::new();
            for p in &ret.pending {
                if serves_any(p.local, &ret.held_targets) && seen.insert(p.local) {
                    records.push(p.clone());
                }
            }
            for e in &ret.live {
                if serves_any(e.local, &ret.held_targets) && seen.insert(e.local) {
                    records.push(RetainedDns {
                        id: e.id.to_string(),
                        bind: e.bind.clone(),
                        local: e.local,
                    });
                }
            }
            for (id, b) in bound.iter() {
                let spec = b.spec.load();
                if spec.proto == ListenerProto::Dns
                    && let Some(&local) = b.local.first()
                    && serves_any(local, &ret.held_targets)
                    && seen.insert(local)
                {
                    records.push(RetainedDns {
                        id: id.to_string(),
                        bind: spec.bind_text.clone(),
                        local,
                    });
                }
            }
            records.sort_by(|a, b| a.local.cmp(&b.local).then_with(|| a.id.cmp(&b.id)));
            (held_vec, records)
        };
        if edge.stopping.load(SeqCst) {
            return;
        }
        let st = edge.state.get();
        if st.dns_held_targets == held_vec && st.dns_retained == records {
            return;
        }
        if let Err(e) = edge
            .state
            .update_async(move |s| {
                s.dns_held_targets = held_vec;
                s.dns_retained = records;
            })
            .await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
        }
    }

    /// The redirect targets a probe found answered now ([`crate::network_dns`]).
    pub fn proven_targets(&self) -> Arc<std::collections::BTreeSet<SocketAddr>> {
        self.proven_targets.load_full()
    }

    /// Returns whether they changed.
    pub fn set_proven_targets(&self, t: std::collections::BTreeSet<SocketAddr>) -> bool {
        let changed = **self.proven_targets.load() != t;
        if changed {
            self.proven_targets.store(Arc::new(t));
        }
        changed
    }

    /// Queries the UDP receive loops have sent straight to tasks because their socket had a
    /// backlog (#155, decision record 0090): process-local, not a heartbeat metric.
    pub fn udp_backlog_queries(&self) -> u64 {
        self.udp_backlog.load(Relaxed)
    }

    /// The id and address of the first listener whose receive or accept loop hasn't stamped its mark within
    /// `max_age` (a stalled or ended loop).
    pub fn stale_listener(&self, max_age: Duration) -> Option<Arc<str>> {
        self.lives
            .load()
            .iter()
            .find(|(_, l)| l.age() > max_age)
            .map(|(id, _)| Arc::clone(id))
    }

    /// Where the watchdog's test query goes: the first `dns` listener and its UDP address, a
    /// wildcard bind reached over IPv4 loopback (an IPv6 wildcard socket is dual-stack).
    pub fn self_test_target(&self) -> Option<(Arc<str>, SocketAddr)> {
        let (id, a) = (**self.primary_udp.load()).clone()?;
        let ip = a.ip().to_canonical();
        let to = if picket_api::is_unspecified(ip) {
            SocketAddr::from((Ipv4Addr::LOCALHOST, a.port()))
        } else {
            SocketAddr::new(ip, a.port())
        };
        Some((id, to))
    }

    /// Registers `src` as the test query's source until the mark drops.
    pub fn mark_self_test(&self, src: SocketAddr) -> SelfTestMark<'_> {
        *self.self_test_src.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(SocketAddr::new(src.ip().to_canonical(), src.port()));
        self.self_test_port.store(src.port(), Relaxed);
        SelfTestMark(self)
    }

    /// Whether a datagram or connection from `from` carries the test query (the watchdog's, or a
    /// listener probe's).
    pub fn is_self_test(&self, from: SocketAddr) -> bool {
        let port = self.self_test_port.load(Relaxed);
        port != 0
            && from.port() == port
            && *self.self_test_src.lock().unwrap_or_else(PoisonError::into_inner)
                == Some(SocketAddr::new(from.ip().to_canonical(), port))
    }

    pub fn status(&self) -> Arc<Vec<ListenerStatus>> {
        self.status.load_full()
    }

    /// The `listeners` firmware self-check: every listener is bound.
    pub fn all_bound(&self) -> bool {
        self.all_bound.load(Relaxed)
    }

    /// Ends a bound or retained listener's tasks, leaving it recorded as serving: what a crashed
    /// receive or accept loop looks like to the watchdog (its sockets close; tests). Returns how
    /// many.
    #[cfg(feature = "testkit")]
    pub async fn end_tasks_for_test(&self, id: &str) -> usize {
        let bound = self.bound.lock().await;
        if let Some(b) = bound.get(id) {
            for t in &b.tasks {
                t.abort();
            }
            return b.tasks.len();
        }
        let ret = self.lock_retained();
        let mut count = 0;
        for e in ret.live.iter().filter(|e| e.id.as_ref() == id) {
            for t in &e.bound.tasks {
                t.abort();
            }
            count += e.bound.tasks.len();
        }
        count
    }

    /// Stalls a bound or retained listener's tasks: each parks at its next turn holding its socket
    /// open, so datagrams and connections queue unanswered and its mark stops, as a stuck loop
    /// does (tests). Returns how many.
    #[cfg(feature = "testkit")]
    pub async fn stall_tasks_for_test(&self, id: &str) -> usize {
        let bound = self.bound.lock().await;
        if let Some(b) = bound.get(id) {
            for l in &b.lives {
                l.stall.store(true, Relaxed);
            }
            return b.lives.len();
        }
        let ret = self.lock_retained();
        let mut count = 0;
        for e in ret.live.iter().filter(|e| e.id.as_ref() == id) {
            for l in &e.bound.lives {
                l.stall.store(true, Relaxed);
            }
            count += e.bound.lives.len();
        }
        count
    }

    /// The local addresses a listener is bound to (tests use port 0).
    pub fn local_addrs(&self, id: &str) -> Vec<SocketAddr> {
        self.status
            .load()
            .iter()
            .find(|s| s.id == id)
            .and_then(|s| s.local.clone())
            .unwrap_or_default()
    }
}

/// The workers' count (edge.md §1: `min(ncpu, 4)`), one UDP socket each.
pub fn workers() -> usize {
    tokio::runtime::Handle::try_current()
        .map(|h| h.metrics().num_workers())
        .unwrap_or(1)
        .clamp(1, 4)
}

fn bind(
    edge: &Arc<Edge>,
    spec: &Arc<ListenerSpec>,
    addr: SocketAddr,
    slot: Option<Arc<CertSlot>>,
) -> anyhow::Result<Bound> {
    let shared: SharedSpec = Arc::new(ArcSwap::new(Arc::clone(spec)));
    let (tx, rx) = watch::channel(false);
    let mut tasks = vec![];
    let mut lives = vec![];
    let tick = edge.dns.tuning.listener_stale / 5;
    let mut live = || {
        let l = Live::new(tick);
        lives.push(Arc::clone(&l));
        l
    };
    let mut local = vec![];
    match spec.proto {
        ListenerProto::Dns => {
            // TCP on the port UDP got. With port 0 (tests, development) a port free for UDP may
            // be busy for TCP: another is tried.
            let mut tries = 0;
            let (socks, at, tcp) = loop {
                let (socks, at) = udp::bind(addr, workers())?;
                match stream::bind_tcp(at) {
                    Ok(tcp) => break (socks, at, tcp),
                    Err(_) if addr.port() == 0 && tries < 32 => tries += 1,
                    Err(e) => return Err(e),
                }
            };
            local.push(at);
            for s in socks {
                tasks.push(udp::spawn(
                    Arc::clone(edge),
                    s,
                    Arc::clone(&shared),
                    rx.clone(),
                    live(),
                )?);
            }
            tasks.push(stream::spawn_accept(
                Arc::clone(edge),
                tcp,
                Arc::clone(&shared),
                rx.clone(),
                stream::Kind::Tcp,
                live(),
            )?);
        }
        ListenerProto::Dot => {
            let slot = slot.ok_or_else(|| anyhow::anyhow!("no tls settings"))?;
            let tcp = stream::bind_tcp(addr)?;
            local.push(tcp.local_addr()?);
            let cfg = slot.server_config(&[])?;
            tasks.push(stream::spawn_accept(
                Arc::clone(edge),
                tcp,
                Arc::clone(&shared),
                rx.clone(),
                stream::Kind::Dot(cfg),
                live(),
            )?);
        }
        ListenerProto::Doh => {
            let slot = slot.ok_or_else(|| anyhow::anyhow!("no tls settings"))?;
            let tcp = stream::bind_tcp(addr)?;
            local.push(tcp.local_addr()?);
            let cfg = slot.server_config(&[b"h2", b"http/1.1"])?;
            tasks.push(stream::spawn_accept(
                Arc::clone(edge),
                tcp,
                Arc::clone(&shared),
                rx.clone(),
                stream::Kind::Doh(cfg),
                live(),
            )?);
        }
    }
    Ok(Bound {
        spec: shared,
        shutdown: tx,
        tasks,
        lives,
        local,
    })
}

/// Use the same bounded list as reconciliation, in config order. Activation
/// wakes it asynchronously, so don't report the previous config's binds.
pub(crate) async fn bound_mask(edge: &Edge) -> Option<u64> {
    const { assert!(super::runtime::bounds::MAX_LISTENERS <= u64::BITS as usize) };
    // A retry can open a socket without changing the listener spec. Wait
    // for that pass to publish its results before sampling the baseline.
    let _bound = edge.dns.listeners.bound.lock().await;
    let active = edge.active();
    let wanted = active.dns.as_ref().map_or(&[][..], |rt| rt.listeners.as_slice());
    let status = edge.dns.listeners.status();
    if wanted.len() != status.len() {
        return None;
    }
    let mut mask = 0;
    for (i, (listener, actual)) in wanted.iter().zip(status.iter()).enumerate() {
        if listener.id.as_ref() != actual.id
            || listener.proto != actual.proto
            || listener.bind_text != actual.bind
        {
            return None;
        }
        if actual.state == ListenerState::Bound {
            mask |= 1u64 << i;
        }
    }
    Some(mask)
}

/// True when a socket bound at `listener` can receive packets sent to `target`.
/// IPv6 wildcard sockets (`[::]`) are dual-stack and cover both IPv4 and IPv6 targets on the same
/// port; IPv4 wildcard sockets (`0.0.0.0`) cover IPv4 targets on the same port.
pub(crate) fn listener_serves(listener: SocketAddr, target: SocketAddr) -> bool {
    if listener.port() == 0 || listener.port() != target.port() {
        return false;
    }
    let l = listener.ip().to_canonical();
    let t = target.ip().to_canonical();
    if l == t {
        return true;
    }
    match l {
        IpAddr::V6(v6) if v6.is_unspecified() => true,
        IpAddr::V4(v4) if v4.is_unspecified() => t.is_ipv4(),
        _ => false,
    }
}

/// True when binding `a` and `b` on TCP would collide, including wildcard binds (`0.0.0.0`, `[::]`).
pub(crate) fn addrs_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    listener_serves(a, b) || listener_serves(b, a)
}

fn serves_any(local: SocketAddr, targets: &BTreeSet<SocketAddr>) -> bool {
    targets.iter().any(|&t| listener_serves(local, t))
}

fn effective_bind(edge: &Edge, spec: &ListenerSpec) -> Option<SocketAddr> {
    let addr = spec.bind?;
    #[cfg(feature = "testkit")]
    let addr = edge.dns.tuning.binds.get(&*spec.id).copied().unwrap_or(addr);
    #[cfg(not(feature = "testkit"))]
    let _ = edge;
    Some(addr)
}

fn webhook_conflicts(
    listen: SocketAddr,
    edge: &Edge,
    desired: &[Arc<ListenerSpec>],
    bound: &HashMap<Arc<str>, Bound>,
    ret: &RetainedState,
) -> bool {
    let desired_hit = desired
        .iter()
        .filter_map(|s| effective_bind(edge, s))
        .any(|a| addrs_overlap(listen, a));
    if desired_hit {
        return true;
    }
    let bound_hit = bound
        .values()
        .flat_map(|b| b.local.iter().copied())
        .any(|a| addrs_overlap(listen, a));
    if bound_hit {
        return true;
    }
    ret.live.iter().any(|e| addrs_overlap(listen, e.local))
        || ret
            .pending
            .iter()
            .any(|p| serves_any(p.local, &ret.held_targets) && addrs_overlap(listen, p.local))
}

async fn stop_webhook_locked(slot: &mut Option<WebhookHandle>) {
    if let Some(mut handle) = slot.take() {
        if let Some(tx) = handle.shutdown.take() {
            #[expect(clippy::let_underscore_must_use, reason = "task may have exited already")]
            let _ = tx.send(());
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "waiting for listener task exit closes its TCP socket"
        )]
        let _ = handle.task.await;
    }
}

fn webhook_conflicts_now(
    listen: SocketAddr,
    edge: &Edge,
    desired: &[Arc<ListenerSpec>],
    bound: &HashMap<Arc<str>, Bound>,
) -> bool {
    let ret = edge.dns.listeners.lock_retained();
    webhook_conflicts(listen, edge, desired, bound, &ret)
}

async fn sync_webhook(
    edge: &Arc<Edge>,
    desired: &[Arc<ListenerSpec>],
    bound: &HashMap<Arc<str>, Bound>,
) -> bool {
    let mgr = &edge.dns.listeners;
    let Some(cfg) = edge.local.unifi_webhook.as_ref() else {
        return false;
    };
    if !WebhookConfig::listen_ok(&cfg.listen) {
        if !mgr.webhook_suppressed.swap(true, Relaxed) {
            tracing::warn!(
                listen = %cfg.listen,
                "refusing UniFi webhook listener: must bind loopback only"
            );
        }
        return false;
    }
    let conflicts = webhook_conflicts_now(cfg.listen, edge, desired, bound);
    let mut slot = mgr.webhook.lock().await;
    if conflicts {
        stop_webhook_locked(&mut slot).await;
        if !mgr.webhook_suppressed.swap(true, Relaxed) {
            tracing::warn!(
                listen = %cfg.listen,
                "UniFi webhook listener yields TCP port to a configured DNS listener"
            );
        }
        return false;
    }
    mgr.webhook_suppressed.store(false, Relaxed);
    if !mgr.webhook_allowed.load(Relaxed) {
        return false;
    }
    if slot
        .as_ref()
        .is_some_and(|h| h.listen == cfg.listen && !h.task.is_finished())
    {
        return false;
    }
    stop_webhook_locked(&mut slot).await;
    match tokio::net::TcpListener::bind(cfg.listen).await {
        Ok(listener) => {
            let (tx, rx) = oneshot::channel();
            let controller = Arc::clone(&edge.controller);
            let token = cfg.token.clone();
            let task = tokio::spawn(async move {
                webhook::serve_until(listener, controller, &token, rx).await;
            });
            *slot = Some(WebhookHandle {
                listen: cfg.listen,
                shutdown: Some(tx),
                task,
            });
            false
        }
        Err(e) => {
            tracing::warn!(listen = %cfg.listen, "binding UniFi webhook listener: {e}");
            true
        }
    }
}

async fn detach_leaving(
    edge: &Edge,
    desired: &[Arc<ListenerSpec>],
    bound: &mut HashMap<Arc<str>, Bound>,
) -> Vec<(Arc<str>, Bound)> {
    let desired_binds: Vec<SocketAddr> = desired.iter().filter_map(|s| effective_bind(edge, s)).collect();
    let keep: HashSet<Arc<str>> = bound
        .iter()
        .filter(|(id, b)| {
            desired
                .iter()
                .any(|s| s.id == **id && s.bind.is_some() && b.spec.load().same_sockets(s))
        })
        .map(|(id, _)| Arc::clone(id))
        .collect();
    let leaving_ids: Vec<Arc<str>> = bound.keys().filter(|id| !keep.contains(*id)).cloned().collect();
    let mut leaving_dns = Vec::new();
    let mut to_close = Vec::new();
    for id in leaving_ids {
        let Some(b) = bound.remove(&id) else { continue };
        let is_dns = b.spec.load().proto == ListenerProto::Dns;
        let overlaps_desired = b
            .local
            .iter()
            .any(|&a| desired_binds.iter().any(|&d| addrs_overlap(a, d)));
        if is_dns && !b.local.is_empty() && !overlaps_desired {
            leaving_dns.push((id, b));
        } else {
            to_close.push(b);
        }
    }
    for b in to_close {
        b.close().await;
    }
    leaving_dns
}

fn promote_or_clear_retained(
    edge: &Edge,
    desired: &[Arc<ListenerSpec>],
    bound: &mut HashMap<Arc<str>, Bound>,
    ret: &mut RetainedState,
) -> (bool, bool, Vec<Bound>) {
    let mut rebound = false;
    let mut changed = false;
    let desired_binds: Vec<SocketAddr> = desired.iter().filter_map(|s| effective_bind(edge, s)).collect();
    for spec in desired {
        if spec.proto != ListenerProto::Dns || bound.contains_key(&spec.id) {
            continue;
        }
        let Some(addr) = effective_bind(edge, spec).filter(|a| a.port() != 0) else {
            continue;
        };
        if let Some(pos) = ret.live.iter().position(|e| e.local == addr) {
            let entry = ret.live.remove(pos);
            entry.bound.spec.store(Arc::clone(spec));
            bound.insert(Arc::clone(&spec.id), entry.bound);
            rebound = true;
            changed = true;
        }
    }
    let mut keep_live = Vec::with_capacity(ret.live.len());
    let mut to_close = Vec::new();
    for e in ret.live.drain(..) {
        if desired_binds.iter().any(|&d| addrs_overlap(e.local, d)) {
            to_close.push(e.bound);
            changed = true;
        } else {
            keep_live.push(e);
        }
    }
    ret.live = keep_live;
    let before_pending = ret.pending.len();
    ret.pending.retain(|p| {
        !desired_binds.iter().any(|&d| addrs_overlap(p.local, d))
            && !bound
                .values()
                .flat_map(|b| b.local.iter().copied())
                .any(|a| addrs_overlap(p.local, a))
    });
    changed |= ret.pending.len() != before_pending;
    (rebound, changed, to_close)
}

fn evict_retained_to_cap(
    live: &mut Vec<RetainedEntry>,
    confirmed: &BTreeSet<SocketAddr>,
    to_close: &mut Vec<Bound>,
) {
    while live.len() > MAX_RETAINED_LISTENERS {
        if let Some(idx) = live
            .iter()
            .position(|e| !e.fallback && !serves_any(e.local, confirmed))
        {
            to_close.push(live.remove(idx).bound);
        } else {
            break;
        }
    }
}

fn retain_entries(
    live: &mut Vec<RetainedEntry>,
    to_close: &mut Vec<Bound>,
    mut keep_fn: impl FnMut(&RetainedEntry) -> bool,
) -> bool {
    let before = live.len();
    let mut kept = Vec::with_capacity(before);
    for e in live.drain(..) {
        if keep_fn(&e) {
            kept.push(e);
        } else {
            to_close.push(e.bound);
        }
    }
    *live = kept;
    live.len() != before
}

fn reconcile_retained(
    edge: &Arc<Edge>,
    bound: &HashMap<Arc<str>, Bound>,
    leaving_dns: Vec<(Arc<str>, Bound)>,
    failed_dns_ids: &HashSet<Arc<str>>,
    retain_redirects: bool,
) -> (bool, bool, bool, Vec<Bound>) {
    let mgr = &edge.dns.listeners;
    let mut retry = false;
    let mut rebound = false;
    let mut changed = false;
    let mut to_close = Vec::new();
    let mut ret = mgr.lock_retained();
    if !retain_redirects {
        changed |=
            !ret.held_targets.is_empty() || !ret.confirmed_targets.is_empty() || !ret.pending.is_empty();
        ret.held_targets.clear();
        ret.confirmed_targets.clear();
        ret.pending.clear();
    }
    let held = ret.held_targets.clone();
    let confirmed = ret.confirmed_targets.clone();

    changed |= retain_entries(&mut ret.live, &mut to_close, |e| {
        !e.fallback || failed_dns_ids.contains(&e.id) || serves_any(e.local, &held)
    });
    for e in &mut ret.live {
        if !failed_dns_ids.contains(&e.id) {
            e.fallback = false;
        }
    }

    for (id, b) in leaving_dns {
        let Some(&local) = b.local.first() else {
            to_close.push(b);
            continue;
        };
        let is_held = serves_any(local, &held);
        let is_fallback = failed_dns_ids.contains(&id);
        if !is_held && !is_fallback {
            to_close.push(b);
            continue;
        }
        let bind_text = b.spec.load().bind_text.clone();
        if let Some(existing) = ret.live.iter_mut().find(|e| e.local == local) {
            existing.fallback |= is_fallback;
            to_close.push(b);
            continue;
        }
        tracing::info!(
            listener = %id,
            local = %local,
            fallback = is_fallback,
            "keeping previous plain DNS listener open"
        );
        ret.live.push(RetainedEntry {
            id,
            bind: bind_text,
            local,
            fallback: is_fallback,
            bound: b,
        });
        changed = true;
    }

    changed |= retain_entries(&mut ret.live, &mut to_close, |e| {
        serves_any(e.local, &held) || (e.fallback && failed_dns_ids.contains(&e.id))
    });

    let pending_in = std::mem::take(&mut ret.pending);
    for p in pending_in {
        if !serves_any(p.local, &held) {
            changed = true;
            continue;
        }
        let covered = bound
            .values()
            .flat_map(|b| b.local.iter().copied())
            .any(|a| addrs_overlap(a, p.local))
            || ret.live.iter().any(|e| addrs_overlap(e.local, p.local));
        if covered {
            changed = true;
            continue;
        }
        let spec = ListenerSpec::retained(&p.id, &p.bind, p.local);
        match bind(edge, &spec, p.local, None) {
            Ok(b) => {
                let local = b.local.first().copied().unwrap_or(p.local);
                // Which of a failing listener's records stood in for its replacement isn't
                // recorded, so each is kept as a fallback until the replacement binds.
                let fallback = failed_dns_ids.contains(&spec.id);
                tracing::info!(
                    listener = %p.id,
                    local = %local,
                    fallback,
                    "restored retained plain DNS listener until handover completes"
                );
                ret.live.push(RetainedEntry {
                    id: Arc::clone(&spec.id),
                    bind: p.bind,
                    local,
                    fallback,
                    bound: b,
                });
                rebound = true;
                changed = true;
            }
            Err(e) => {
                tracing::warn!(listener = %p.id, local = %p.local, "restoring retained plain DNS listener: {e:#}");
                ret.pending.push(p);
                retry = true;
            }
        }
    }

    let before = ret.live.len();
    evict_retained_to_cap(&mut ret.live, &confirmed, &mut to_close);
    changed |= ret.live.len() != before;
    (retry, rebound, changed, to_close)
}

fn publish_liveness(
    mgr: &ListenerManager,
    desired: &[Arc<ListenerSpec>],
    bound: &HashMap<Arc<str>, Bound>,
) -> usize {
    // A retained listener has the id of the one replacing it: the address tells them apart.
    let marks = |id: &Arc<str>, b: &Bound| {
        let name: Arc<str> = match b.local.first() {
            Some(at) => format!("{id} at {at}").into(),
            None => Arc::clone(id),
        };
        b.lives
            .iter()
            .map(|l| (Arc::clone(&name), Arc::clone(l)))
            .collect::<Vec<_>>()
    };
    let ret = mgr.lock_retained();
    let lives: Vec<(Arc<str>, Arc<Live>)> = bound
        .iter()
        .flat_map(|(id, b)| marks(id, b))
        .chain(ret.live.iter().flat_map(|e| marks(&e.id, &e.bound)))
        .collect();
    let primary = desired
        .iter()
        .filter(|s| s.proto == ListenerProto::Dns)
        .find_map(|s| {
            let local = bound.get(&s.id)?.local.first()?;
            Some((Arc::clone(&s.id), *local))
        })
        .or_else(|| ret.live.first().map(|e| (Arc::clone(&e.id), e.local)));
    let n_serving = bound.len() + ret.live.len();
    mgr.lives.store(Arc::new(lives));
    mgr.primary_udp.store(Arc::new(primary));
    n_serving
}

struct BindPass {
    status: Vec<ListenerStatus>,
    want_ids: HashSet<Arc<str>>,
    failed_dns_ids: HashSet<Arc<str>>,
    rebound: bool,
    retry: bool,
}

fn bind_desired_listeners(
    edge: &Arc<Edge>,
    desired: &[Arc<ListenerSpec>],
    slots: &HashMap<Arc<str>, Arc<CertSlot>>,
    bound: &mut HashMap<Arc<str>, Bound>,
) -> BindPass {
    let mut pass = BindPass {
        status: Vec::with_capacity(desired.len()),
        want_ids: HashSet::with_capacity(desired.len()),
        failed_dns_ids: HashSet::new(),
        rebound: false,
        retry: false,
    };
    for spec in desired {
        pass.want_ids.insert(Arc::clone(&spec.id));
        let mut st = ListenerStatus {
            id: spec.id.to_string(),
            proto: spec.proto,
            bind: spec.bind_text.clone(),
            local: None,
            state: ListenerState::Bound,
            error: None,
        };
        let Some(addr) = effective_bind(edge, spec) else {
            st.state = ListenerState::Failed;
            st.error = Some("bind isn't ip:port".into());
            if spec.proto == ListenerProto::Dns {
                pass.failed_dns_ids.insert(Arc::clone(&spec.id));
            }
            edge.conditions.set(
                condition_kind::LISTENER_FAILED,
                Some(&spec.id),
                Some("bind isn't ip:port".into()),
            );
            pass.status.push(st);
            continue;
        };
        if let Some(b) = bound.get(&spec.id) {
            b.spec.store(Arc::clone(spec));
            st.local = Some(b.local.clone());
            edge.conditions
                .clear(condition_kind::LISTENER_FAILED, Some(&spec.id));
            pass.status.push(st);
            continue;
        }
        match bind(edge, spec, addr, slots.get(&spec.id).cloned()) {
            Ok(b) => {
                st.local = Some(b.local.clone());
                bound.insert(Arc::clone(&spec.id), b);
                pass.rebound = true;
                edge.conditions
                    .clear(condition_kind::LISTENER_FAILED, Some(&spec.id));
            }
            Err(e) => {
                let msg = crate::diag::cap_chain(&e);
                tracing::warn!("listener {} ({}): {msg}", spec.id, spec.bind_text);
                st.state = ListenerState::Failed;
                st.error = Some(msg.clone());
                if spec.proto == ListenerProto::Dns {
                    pass.failed_dns_ids.insert(Arc::clone(&spec.id));
                }
                edge.conditions
                    .set(condition_kind::LISTENER_FAILED, Some(&spec.id), Some(msg.into()));
                pass.retry = true;
            }
        }
        pass.status.push(st);
    }
    pass
}

fn clear_stale_listener_conditions(edge: &Edge, want_ids: &HashSet<Arc<str>>) {
    for c in edge.conditions.snapshot() {
        if c.kind == condition_kind::LISTENER_FAILED
            && let Some(k) = &c.key
            && !want_ids.iter().any(|w| &**w == k.as_str())
        {
            edge.conditions.clear(condition_kind::LISTENER_FAILED, Some(k));
        }
    }
}

/// Notes the running release as ready. A trial reports it to the updater, so that must be written.
async fn mark_ready(edge: &Edge) -> anyhow::Result<()> {
    let ready =
        |s: &mut crate::state::State| s.ready_version = Some(picket_api::release_version().to_owned());
    if edge.state.is_trial() {
        return edge.state.update_async(ready).await;
    }
    edge.state.update_held_async(ready).await;
    Ok(())
}

async fn update_watchdog_and_ready(
    edge: &Edge,
    n_serving: usize,
    n_bound: usize,
    required_listeners: u64,
) -> bool {
    let mgr = &edge.dns.listeners;
    if n_serving == 0 {
        if edge.watchdog.in_pipeline_mode() {
            edge.watchdog.use_tick();
            crate::systemd::notify_status("no DNS listener bound; waiting for a config, core or the SSD");
        }
        return false;
    }
    // The watchdog follows the pipeline from the moment anything is serving (including a
    // retained fallback listener while a replacement bind fails), before `ready_version`.
    if !edge.watchdog.in_pipeline_mode() {
        edge.watchdog.use_pipeline();
        crate::systemd::notify_status("serving DNS");
    }
    if n_bound > 0
        && edge.fw.incompatible().is_none()
        && can_confirm_dns(edge, required_listeners).await
        && !mgr.ready_marked.swap(true, Relaxed)
        && let Err(e) = mark_ready(edge).await
    {
        mgr.ready_marked.store(false, Relaxed);
        tracing::warn!("writing ready_version: {}", crate::diag::cap_chain(&e));
        return true;
    }
    false
}

/// One reconcile pass. Returns true when something is still to retry.
pub async fn reconcile(edge: &Arc<Edge>, required_listeners: u64) -> bool {
    let mgr = &edge.dns.listeners;
    let active = edge.active();
    let has_dns = active.dns.is_some();
    let desired: Vec<Arc<ListenerSpec>> = active
        .dns
        .as_ref()
        .map(|rt| rt.listeners.clone())
        .unwrap_or_default();
    let retain_redirects = active
        .config
        .as_ref()
        .is_none_or(|c| crate::network_dns::retains_redirect_ports(&c.policy));
    let lanca_root = active.config.as_ref().and_then(|c| c.lanca_root.clone());
    let slots = edge.dns.certs.sync(&desired, lanca_root.as_deref());
    let mut bound = mgr.bound.lock().await;
    if edge.stopping.load(SeqCst) {
        return false;
    }

    // Stop the optional webhook before binding DNS if it occupies any desired or retained port.
    if let Some(cfg) = edge.local.unifi_webhook.as_ref()
        && webhook_conflicts_now(cfg.listen, edge, &desired, &bound)
    {
        let mut slot = mgr.webhook.lock().await;
        stop_webhook_locked(&mut slot).await;
    }

    let leaving_dns = detach_leaving(edge, &desired, &mut bound).await;
    let (mut rebound, mut retained_changed, overlapping_retained) = if has_dns {
        let mut ret = mgr.lock_retained();
        promote_or_clear_retained(edge, &desired, &mut bound, &mut ret)
    } else {
        (false, false, Vec::new())
    };
    for b in overlapping_retained {
        b.close().await;
    }

    let pass = bind_desired_listeners(edge, &desired, &slots, &mut bound);
    rebound |= pass.rebound;
    let mut retry = pass.retry;

    if has_dns {
        let (ret_retry, ret_rebound, ret_changed, dropped_retained) =
            reconcile_retained(edge, &bound, leaving_dns, &pass.failed_dns_ids, retain_redirects);
        for b in dropped_retained {
            b.close().await;
        }
        retry |= ret_retry;
        rebound |= ret_rebound;
        retained_changed |= ret_changed;
    } else {
        for (_, b) in leaving_dns {
            b.close().await;
        }
    }

    retry |= sync_webhook(edge, &desired, &bound).await;
    clear_stale_listener_conditions(edge, &pass.want_ids);

    let n_bound = bound.len();
    let n_serving = publish_liveness(mgr, &desired, &bound);
    let all =
        !pass.status.is_empty() && pass.status.iter().all(|s| s.state == ListenerState::Bound) && n_bound > 0;
    mgr.all_bound.store(all, Relaxed);
    mgr.status.store(Arc::new(pass.status));
    if rebound {
        mgr.probe.notify_one();
    }
    drop(bound);
    if retained_changed {
        mgr.persist_retained(edge).await;
    }
    retry |= update_watchdog_and_ready(edge, n_serving, n_bound, required_listeners).await;
    retry
}

async fn can_confirm_dns(edge: &Edge, required: u64) -> bool {
    // When no listener worked at handoff, only the admin socket can confirm.
    !edge.bundles.in_trial()
        || (required != 0
            && bound_mask(edge)
                .await
                .is_some_and(|mask| mask & required == required))
}

/// The listener task: reconciles at each activation, and retries failed binds.
pub async fn run(edge: Arc<Edge>, required_listeners: u64) -> anyhow::Result<()> {
    let every = edge.dns.tuning.rebind_every;
    loop {
        let retry = reconcile(&edge, required_listeners).await;
        let wait = if retry { every } else { Duration::from_secs(3600) };
        tokio::select! {
            _ = edge.dns.listeners.wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_overlap_and_serves_handle_exact_and_wildcard_binds() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let lo4 = at("127.0.0.1:8080");
        let lo6 = at("[::1]:8080");
        let any4 = at("0.0.0.0:8080");
        let any6 = at("[::]:8080");
        let other = at("127.0.0.1:8081");
        let eph = at("127.0.0.1:0");

        for (a, b) in [
            (lo4, lo4),
            (lo6, lo6),
            (any4, lo4),
            (any6, lo4),
            (any6, lo6),
            (any6, any4),
            (at("[::ffff:127.0.0.1]:8080"), lo4),
        ] {
            assert!(addrs_overlap(a, b), "{a} vs {b}");
            assert!(addrs_overlap(b, a), "{b} vs {a}");
        }
        for (a, b) in [(lo4, lo6), (any4, lo6), (lo4, other), (any6, other), (lo4, eph)] {
            assert!(!addrs_overlap(a, b), "{a} vs {b}");
            assert!(!addrs_overlap(b, a), "{b} vs {a}");
        }
        assert!(listener_serves(any6, at("192.0.2.1:8080")));
        assert!(listener_serves(any6, at("[2001:db8::1]:8080")));
        assert!(listener_serves(any4, at("192.0.2.1:8080")));
        assert!(!listener_serves(any4, at("[2001:db8::1]:8080")));
    }
}
