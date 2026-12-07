//! The helper socket (edge-firewall.md §4 "Socket"): `/run/picket-helper/helper.sock`, 0660,
//! group `picket`; length-delimited JSON frames (`LengthDelimitedCodec` defaults: 4-byte
//! big-endian length; 1 MiB maximum both ways), each `{type, id?, data}`.
//!
//! - **Access:** `SO_PEERCRED` must show the edge's UID or root. Each has its own connection cap
//!   (root's slots are never taken by the edge), so idle or slow edge connections can't lock
//!   the CLI out; a frame that has started must arrive whole within a deadline. `disable` and
//!   `enable` are root's alone (the CLI, edge.md §15): `forbidden` for the edge.
//! - **Every connection on its own task**, one request at a time: the next frame is read only
//!   after the previous response is written, so a client can't queue work. Which connection is
//!   "fast" is never guessed: `ensure`/`delete` go to the fast worker whatever connection they
//!   come on, everything slow to the engine thread or a blocking task, so an `ensure` never
//!   waits behind a `dump` page, an `apply` or an `iptables-restore` holding out for the lock.
//! - **Bounded memory:** frames are decoded straight into typed requests (never into
//!   `serde_json::Value`, which can cost 30× a frame's size), frames over 64 KiB are decoded at
//!   most two at a time, and an `apply` is validated while it streams in, keeping only its
//!   normalised networks (never a string per CIDR). At most one decoded `apply` waits for the
//!   engine: a newer one replaces it (latest wins), so a slow engine can't pile them up. A connection holds at most one response
//!   (≤ 1 MiB) plus its coalesced events (a few KiB), and a client that doesn't read is
//!   dropped after a write timeout.
//! - **Events** go to connections that said `hello` with `events: true`.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use picket_api::helper::{
    DeleteRequest, DumpRequest, EnsureRequest, HelloRequest, HelloResponse, HelperError, MAX_FRAME,
    PROTO_VERSION, SetFull, SetStatus, StatusResponse, error_code, kind, sets,
};
use rustix::net::SendFlags;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec};

use crate::apply::Apply;
use crate::backend::Backend;
use crate::dump::{self, DumpGate, DumpStore};
use crate::engine::Cmd;
use crate::fast::{FastHandle, Job, MAX_ENTRIES};
use crate::ipset::IpsetError;
use crate::rules::Desired;
use crate::shared::{Mailbox, Shared};

/// Frames larger than this take a decode permit.
const BIG_FRAME: usize = 64 * 1024;
const BIG_FRAME_PERMITS: usize = 2;
const FAST_TIMEOUT: Duration = Duration::from_secs(30);
/// Watchdog: probe the fast path every 10 s (edge-firewall.md §4 "Watchdog").
pub const WATCHDOG_TICK: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// The engine thread counts as stalled when it hasn't finished a pass for this long (a pass is
/// bounded by its exec timeouts, well under this).
pub const ENGINE_STALL: Duration = Duration::from_secs(300);
/// How often an unknown peer UID may trigger a fresh lookup of the edge user.
const RERESOLVE_EVERY: Duration = Duration::from_secs(10);
/// Bounded fallback probe interval for `AF_UNIX` read-half close (`SHUT_RD`) under reply
/// backpressure: when `SO_SNDBUF` is full, Linux `unix_poll()` emits no `EPOLLOUT`/`EPOLLHUP`
/// on peer `SHUT_RD`, whereas non-blocking zero-byte `send()` immediately returns `EPIPE`.
const PEER_HANGUP_PROBE_INTERVAL: Duration = Duration::from_millis(20);
/// Maximum concurrent/queued blocking jobs (`dump` and `status` header reads) across all
/// connections, independent of socket lifetime or cancelled peers.
pub const MAX_BLOCKING_JOBS: usize = 4;
const STATUS_HEADER_TIMEOUT: Duration = Duration::from_secs(2);

/// The codec both sides use.
pub fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_FRAME)
        .new_codec()
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// The edge's user (name or UID), re-resolved when an unknown UID connects.
    pub edge_user: Option<String>,
    pub edge_uid: Option<u32>,
    /// Root (the CLI).
    pub admin_uid: u32,
    /// A frame must arrive whole within this once its first byte has.
    pub frame_deadline: Duration,
    pub write_timeout: Duration,
    pub edge_conns: usize,
    pub admin_conns: usize,
    /// Longest wait for the engine thread (an `apply` may wait 5 s per lock, twice per family).
    pub engine_timeout: Duration,
    /// End-to-end deadline for a `dump` request from protocol dispatch through blocking-pool wait,
    /// shared `ctl` lock acquisition, listing, and foreign-member cleanup.
    pub dump_timeout: Duration,
    /// Maximum outstanding (running + queued) blocking jobs across all connections, independent of
    /// socket lifetime or cancelled requests.
    pub max_blocking_jobs: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            edge_user: None,
            edge_uid: None,
            admin_uid: 0,
            frame_deadline: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            edge_conns: 4,
            admin_conns: 2,
            engine_timeout: Duration::from_secs(120),
            dump_timeout: dump::DUMP_REQUEST_BUDGET,
            max_blocking_jobs: MAX_BLOCKING_JOBS,
        }
    }
}

/// Aborts a `spawn_blocking` task on drop unless disarmed after completion, reclaiming queued
/// unstarted work and its blocking permit while letting already-running closures hold their permit
/// until they actually exit their blocking thread.
struct AbortGuard(Option<tokio::task::AbortHandle>);

impl AbortGuard {
    fn new<T>(handle: &tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle.abort_handle()))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for AbortGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

struct DumpReplyGuard {
    gate: Arc<DumpGate>,
    store: Arc<Mutex<DumpStore>>,
    armed: bool,
}

impl DumpReplyGuard {
    fn new(gate: Arc<DumpGate>, store: Arc<Mutex<DumpStore>>) -> Self {
        Self {
            gate,
            store,
            armed: true,
        }
    }

    fn commit(mut self) {
        self.armed = false;
        self.gate.commit(&self.store);
    }
}

impl Drop for DumpReplyGuard {
    fn drop(&mut self) {
        if self.armed {
            self.gate.cancel_and_release(&self.store);
        }
    }
}

struct DumpReplyOrder {
    req_id: Option<u64>,
    set_inc: Option<(&'static str, u64)>,
}

struct Reply {
    payload: Vec<u8>,
    /// Optional absolute write deadline (for `dump`: shares the end-to-end request budget across
    /// both data and error replies).
    write_deadline: Option<Instant>,
    /// Cancels/releases any published dump cursor if writing the response fails or times out.
    dump_guard: Option<DumpReplyGuard>,
    /// Enforces helper-side ordering for `dump` replies: flushes any pending `rules_repaired`
    /// ahead of the dump frame and rejects pre-recreation pages with `cursor_expired`.
    dump_order: Option<DumpReplyOrder>,
    /// Set when the peer closed or server shutdown fired while the request was running.
    peer_closed: bool,
}

impl Reply {
    fn plain(payload: Vec<u8>) -> Self {
        Self {
            payload,
            write_deadline: None,
            dump_guard: None,
            dump_order: None,
            peer_closed: false,
        }
    }

    fn dump_error(payload: Vec<u8>, write_deadline: Instant, req_id: Option<u64>) -> Self {
        Self::dump_error_ordered(payload, write_deadline, req_id, None)
    }

    fn dump_error_ordered(
        payload: Vec<u8>,
        write_deadline: Instant,
        req_id: Option<u64>,
        set_inc: Option<(&'static str, u64)>,
    ) -> Self {
        Self {
            payload,
            write_deadline: Some(write_deadline),
            dump_guard: None,
            dump_order: Some(DumpReplyOrder { req_id, set_inc }),
            peer_closed: false,
        }
    }

    fn closed() -> Self {
        Self {
            payload: Vec::new(),
            write_deadline: None,
            dump_guard: None,
            dump_order: None,
            peer_closed: true,
        }
    }
}

/// Returns `true` when the peer can no longer receive bytes (`EPIPE`/`ECONNRESET` on a
/// zero-length non-blocking `send` with `MSG_NOSIGNAL`), distinguishing full hangup (or
/// read-half close) from a write-half close (`SHUT_WR`) where the peer is still reading our reply.
fn is_peer_hangup(fd: BorrowedFd<'_>) -> bool {
    matches!(
        rustix::net::send(fd, &[], SendFlags::NOSIGNAL | SendFlags::DONTWAIT),
        Err(e) if e != rustix::io::Errno::AGAIN && e != rustix::io::Errno::INTR
    )
}

fn open_hangup_watch(stream: &UnixStream) -> io::Result<Arc<UnixStream>> {
    let dup = rustix::io::fcntl_dupfd_cloexec(stream, 0).map_err(io::Error::from)?;
    let std_sock = std::os::unix::net::UnixStream::from(dup);
    std_sock.set_nonblocking(true)?;
    Ok(Arc::new(UnixStream::from_std(std_sock)?))
}

async fn watch_writable(watch: Option<&UnixStream>) {
    let Some(w) = watch else {
        std::future::pending::<()>().await;
        return;
    };
    drop(
        w.async_io(Interest::WRITABLE, || {
            if is_peer_hangup(w.as_fd()) {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        })
        .await,
    );
}

fn make_dump_gate(watch: Option<&Arc<UnixStream>>) -> Arc<DumpGate> {
    match watch {
        Some(w) => {
            let probe = Arc::downgrade(w);
            Arc::new(DumpGate::with_peer_probe(Arc::new(move || {
                probe.upgrade().is_none_or(|watch| is_peer_hangup(watch.as_fd()))
            })))
        }
        None => Arc::new(DumpGate::new()),
    }
}

/// Resolves once the peer can no longer receive bytes (`close`, `SHUT_RDWR`, or `SHUT_RD` even
/// under full `SO_SNDBUF` reply backpressure) or server `shutdown` fires, without reading from
/// `stream` or accumulating pipelined user bytes.
///
/// A peer that sends a complete one-shot request and calls `shutdown(SHUT_WR)` keeps its read
/// half open (`send(0)` succeeds), so this watcher stays pending and the reply is delivered.
/// Watching a `CLOEXEC`-duplicated descriptor observes `EPOLLHUP` immediately on full close while
/// the bounded fallback probe detects silent-epoll `SHUT_RD` under reply backpressure (and under
/// `EMFILE` when no duplicate fd can be opened).
async fn peer_hangup(
    stream: &UnixStream,
    watch: Option<Arc<UnixStream>>,
    shutdown: &mut watch::Receiver<bool>,
) {
    if *shutdown.borrow() || is_peer_hangup(stream.as_fd()) {
        return;
    }
    let mut probe_tick = tokio::time::interval(PEER_HANGUP_PROBE_INTERVAL);
    probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    probe_tick.tick().await;
    let writable = watch_writable(watch.as_deref());
    tokio::pin!(writable);
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            () = &mut writable => return,
            _ = probe_tick.tick() => {
                if is_peer_hangup(stream.as_fd()) {
                    return;
                }
            }
        }
    }
}

async fn wait_peer_gone(
    peer: Option<(&UnixStream, &mut watch::Receiver<bool>)>,
    watch: Option<Arc<UnixStream>>,
) {
    match peer {
        Some((stream, shutdown)) => peer_hangup(stream, watch, shutdown).await,
        None => std::future::pending().await,
    }
}

/// Binds the socket: a stale socket file is replaced (anything else at the path is refused).
/// It is bound under a temporary name, given mode 0660 and its group, then renamed into place,
/// so it never appears at its path with another mode (and the process-wide umask is left alone).
pub fn bind(path: &Path, gid: Option<u32>) -> io::Result<std::os::unix::net::UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp);
    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
    let _ = std::fs::remove_file(&tmp);
    let l = std::os::unix::net::UnixListener::bind(&tmp)?;
    let placed = (|| {
        if let Some(g) = gid
            && let Err(e) = rustix::fs::chown(&tmp, None, Some(rustix::fs::Gid::from_raw_unchecked(g)))
        {
            tracing::warn!(error = %e, gid = g, "cannot set the socket's group");
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o660))?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = placed {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    l.set_nonblocking(true)?;
    Ok(l)
}

#[derive(Deserialize)]
struct Head {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    id: Option<u64>,
}

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de> + Default"))]
struct Body<T> {
    #[serde(default, deserialize_with = "nullable")]
    data: T,
}

fn body<T: for<'de> Deserialize<'de> + Default>(frame: &[u8]) -> Result<T, String> {
    serde_json::from_slice::<Body<T>>(frame)
        .map(|b| b.data)
        .map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct Out<'a, T: Serialize> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    data: &'a T,
}

fn err_frame(id: Option<u64>, code: &str, message: &str) -> Vec<u8> {
    let e = HelperError {
        code: code.into(),
        message: message.chars().take(1024).collect(),
        set_incarnation: None,
    };
    serde_json::to_vec(&Out {
        kind: kind::ERROR,
        id,
        data: &e,
    })
    .unwrap_or_default()
}

fn frame<T: Serialize>(kind: &str, id: Option<u64>, data: &T) -> Vec<u8> {
    match serde_json::to_vec(&Out { kind, id, data }) {
        Ok(v) if v.len() <= MAX_FRAME => v,
        Ok(_) => err_frame(id, error_code::INTERNAL, "response too large"),
        Err(e) => err_frame(id, error_code::INTERNAL, &e.to_string()),
    }
}

async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => sleep_until(d).await,
        None => std::future::pending().await,
    }
}

async fn events(m: Option<&Mailbox>) {
    match m {
        Some(m) => m.notify.notified().await,
        None => std::future::pending().await,
    }
}

async fn repaired_events(m: Option<&Mailbox>) {
    match m {
        Some(m) => m.repaired_notified().await,
        None => std::future::pending().await,
    }
}

fn is_shutdown(shutdown: Option<&watch::Receiver<bool>>) -> bool {
    shutdown.is_some_and(|s| *s.borrow())
}

async fn shutdown_signal(shutdown: Option<&mut watch::Receiver<bool>>) {
    let Some(s) = shutdown else {
        std::future::pending::<()>().await;
        return;
    };
    if *s.borrow() {
        return;
    }
    drop(s.changed().await);
}

fn encode_frame(payload: Vec<u8>) -> Result<BytesMut, String> {
    let mut out = BytesMut::with_capacity(payload.len() + 4);
    codec()
        .encode(Bytes::from(payload), &mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

enum DumpWriteStep {
    Progressed,
    WouldBlock,
    Recreated,
    FlushRepaired(picket_api::helper::RulesRepaired),
}

struct DumpWriteState {
    out: BytesMut,
    written: usize,
    dump_guard: Option<DumpReplyGuard>,
    req_id: Option<u64>,
    set_inc: Option<(&'static str, u64)>,
}

/// Releases a connection slot when the connection's task ends, however it ends.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Server<B: Backend> {
    b: Arc<B>,
    shared: Arc<Shared>,
    engine: SyncSender<Cmd>,
    fast: FastHandle,
    dumps: Arc<Mutex<DumpStore>>,
    cfg: ServerConfig,
    edge_uid: Mutex<(Option<u32>, Option<std::time::Instant>)>,
    edge_count: Arc<AtomicUsize>,
    admin_count: Arc<AtomicUsize>,
    big: Semaphore,
    /// Server-wide cap on outstanding blocking tasks (`dump` and `status`), held inside each
    /// blocking closure until that closure exits (or is dropped unstarted on `abort()`).
    blocking: Arc<Semaphore>,
}

impl<B: Backend> Server<B> {
    pub fn new(
        b: Arc<B>,
        shared: Arc<Shared>,
        engine: SyncSender<Cmd>,
        fast: FastHandle,
        cfg: ServerConfig,
    ) -> Arc<Self> {
        let max_blocking = cfg.max_blocking_jobs.max(1);
        Arc::new(Self {
            b,
            shared,
            engine,
            fast,
            dumps: Arc::new(Mutex::new(DumpStore::default())),
            edge_uid: Mutex::new((cfg.edge_uid, None)),
            cfg,
            edge_count: Arc::new(AtomicUsize::new(0)),
            admin_count: Arc::new(AtomicUsize::new(0)),
            big: Semaphore::new(BIG_FRAME_PERMITS),
            blocking: Arc::new(Semaphore::new(max_blocking)),
        })
    }

    /// Currently available server-wide blocking-job permits (tests and diagnostics).
    pub fn available_blocking_permits(&self) -> usize {
        self.blocking.available_permits()
    }

    /// Accepts connections until `shutdown` turns true.
    pub async fn serve(self: Arc<Self>, listener: UnixListener, mut shutdown: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                r = listener.accept() => match r {
                    Ok((stream, _)) => self.clone().admit(stream, shutdown.clone()),
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                _ = shutdown.changed() => return,
            }
        }
    }

    fn is_edge(&self, uid: u32) -> bool {
        let mut g = self.edge_uid.lock().unwrap_or_else(|p| p.into_inner());
        if g.0 == Some(uid) {
            return true;
        }
        let due = g.1.is_none_or(|t| t.elapsed() >= RERESOLVE_EVERY);
        if let (Some(user), true) = (&self.cfg.edge_user, due) {
            g.1 = Some(std::time::Instant::now());
            if let Some((u, _)) = crate::users::lookup_user(user) {
                if g.0 != Some(u) {
                    tracing::info!(uid = u, "edge user resolved");
                }
                g.0 = Some(u);
            }
        }
        g.0 == Some(uid)
    }

    fn admit(self: Arc<Self>, stream: UnixStream, shutdown: watch::Receiver<bool>) {
        let Ok(cred) = stream.peer_cred() else { return };
        let uid = cred.uid();
        let (count, cap) = if uid == self.cfg.admin_uid {
            (self.admin_count.clone(), self.cfg.admin_conns)
        } else if self.is_edge(uid) {
            (self.edge_count.clone(), self.cfg.edge_conns)
        } else {
            tracing::warn!(uid, "connection refused: neither the edge user nor root");
            return;
        };
        if count.fetch_add(1, Ordering::SeqCst) >= cap {
            count.fetch_sub(1, Ordering::SeqCst);
            tracing::warn!(
                uid,
                cap,
                "connection refused: too many connections from this user"
            );
            return;
        }
        let slot = Slot(count);
        tokio::spawn(async move {
            let _slot = slot;
            self.connection(stream, uid, shutdown).await;
        });
    }

    async fn connection(self: Arc<Self>, stream: UnixStream, uid: u32, mut shutdown: watch::Receiver<bool>) {
        let (mut rd, mut wr) = stream.into_split();
        let mut codec = codec();
        let mut buf = BytesMut::with_capacity(4096);
        let mut started: Option<Instant> = None;
        let mut mailbox: Option<Arc<Mailbox>> = None;
        let res: Result<(), String> = async {
            loop {
                match codec.decode(&mut buf) {
                    Ok(Some(f)) => {
                        started = None;
                        let reply = self
                            .handle_with_peer(uid, &f, &mut mailbox, Some((wr.as_ref(), &mut shutdown)))
                            .await;
                        drop(f);
                        if reply.peer_closed {
                            drop(reply.dump_guard);
                            return Ok(());
                        }
                        self.write_reply(&mut wr, mailbox.as_deref(), Some(&mut shutdown), reply)
                            .await?;
                        if buf.capacity() > BIG_FRAME && buf.len() < 4096 {
                            buf = BytesMut::from(&buf[..]);
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => return Err(format!("bad frame: {e}")),
                }
                if !buf.is_empty() && started.is_none() {
                    started = Some(Instant::now());
                }
                let deadline = started.map(|s| s + self.cfg.frame_deadline);
                tokio::select! {
                    r = rd.read_buf(&mut buf) => match r {
                        Ok(0) => return Ok(()),
                        Ok(_) => {}
                        Err(e) => return Err(e.to_string()),
                    },
                    _ = until(deadline) => return Err("frame not completed in time".into()),
                    _ = events(mailbox.as_deref()), if buf.is_empty() => {
                        if let Some(m) = &mailbox {
                            self.write_events(&mut wr, m).await?;
                        }
                    }
                    _ = shutdown.changed() => return Ok(()),
                }
            }
        }
        .await;
        if let Err(e) = res {
            tracing::info!(uid, error = %e, "connection closed");
        }
        if let Some(m) = mailbox {
            self.shared.unsubscribe(&m);
        }
    }

    async fn write(&self, wr: &mut OwnedWriteHalf, payload: Vec<u8>) -> Result<(), String> {
        self.write_with_timeout(wr, payload, self.cfg.write_timeout).await
    }

    async fn write_with_timeout(
        &self,
        wr: &mut OwnedWriteHalf,
        payload: Vec<u8>,
        limit: Duration,
    ) -> Result<(), String> {
        let out = encode_frame(payload)?;
        match timeout(limit, wr.write_all(&out)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("peer not reading: write timed out".into()),
        }
    }

    fn try_write_nonblocking(&self, wr: &OwnedWriteHalf, payload: Vec<u8>) -> Result<(), String> {
        let out = encode_frame(payload)?;
        match wr.try_write(&out) {
            Ok(n) if n == out.len() => Ok(()),
            Ok(_) => Err("dump response write deadline exceeded".into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err("dump response write deadline exceeded".into())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn write_bounded(
        &self,
        wr: &mut OwnedWriteHalf,
        payload: Vec<u8>,
        deadline: Option<Instant>,
        allow_nonblocking: bool,
    ) -> Result<(), String> {
        match deadline {
            Some(dl) => match dl.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => {
                    self.write_with_timeout(wr, payload, rem.min(self.cfg.write_timeout))
                        .await
                }
                // Budget already elapsed: for a small error/control frame (`allow_nonblocking`),
                // allow a single non-blocking write so healthy peers still receive per-set timeout
                // errors without tearing down control, while stalled peers never get a fresh timeout.
                _ if allow_nonblocking => self.try_write_nonblocking(wr, payload),
                _ => Err("dump response write deadline exceeded".into()),
            },
            None => self.write(wr, payload).await,
        }
    }

    async fn write_bounded_with_shutdown(
        &self,
        wr: &mut OwnedWriteHalf,
        payload: Vec<u8>,
        deadline: Option<Instant>,
        allow_nonblocking: bool,
        shutdown: Option<&mut watch::Receiver<bool>>,
    ) -> Result<(), String> {
        if is_shutdown(shutdown.as_deref()) {
            return Err("server shutting down during write".into());
        }
        tokio::select! {
            r = self.write_bounded(wr, payload, deadline, allow_nonblocking) => r,
            () = shutdown_signal(shutdown) => Err("server shutting down during write".into()),
        }
    }

    fn handle_dump_recreation(state: &mut DumpWriteState) -> Result<(), String> {
        drop(state.dump_guard.take());
        if state.written > 0 {
            // Partial frame already started on the wire before recreation: close the stream so the
            // incomplete stale dump frame can never finish and authorize pre-recreation rows.
            return Err("set recreated during partial dump write".into());
        }
        state.set_inc = None;
        state.out = encode_frame(err_frame(
            state.req_id,
            error_code::CURSOR_EXPIRED,
            "set recreated during dump; restart the dump",
        ))?;
        Ok(())
    }

    fn try_expired_dump_write(
        wr: &OwnedWriteHalf,
        state: &mut DumpWriteState,
    ) -> Result<DumpWriteStep, String> {
        match wr.try_write(&state.out) {
            Ok(n) if n == state.out.len() => {
                state.written = n;
                Ok(DumpWriteStep::Progressed)
            }
            Ok(_) => Err("dump response write deadline exceeded".into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err("dump response write deadline exceeded".into())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Single ordering point with `Shared::bump_set_incarnation` and `Shared::publish_repaired`:
    /// verifies the dumped set's incarnation, checks for pending `rules_repaired` at 0 bytes
    /// written, and performs the nonblocking `try_write` under one short `Shared::write_order`
    /// critical section. Releases `write_order` before any `DumpStore` rollback, repair-frame I/O,
    /// or `.await`.
    fn try_ordered_dump_write_step(
        &self,
        wr: &OwnedWriteHalf,
        mailbox: Option<&Mailbox>,
        deadline: Instant,
        state: &mut DumpWriteState,
    ) -> Result<DumpWriteStep, String> {
        let _order = self.shared.lock_write_order();
        let expired = deadline
            .checked_duration_since(Instant::now())
            .is_none_or(|d| d.is_zero());
        if let Some((set, inc)) = state.set_inc
            && !self.shared.set_incarnation_stable(set, inc)
        {
            return Ok(DumpWriteStep::Recreated);
        }
        if expired && (state.written > 0 || state.dump_guard.is_some()) {
            return Err("dump response write deadline exceeded".into());
        }
        if state.written == 0
            && let Some(repaired) = mailbox.and_then(Mailbox::take_repaired)
        {
            return Ok(DumpWriteStep::FlushRepaired(repaired));
        }
        let expired = expired
            || deadline
                .checked_duration_since(Instant::now())
                .is_none_or(|d| d.is_zero());
        if expired && (state.written > 0 || state.dump_guard.is_some()) {
            return Err("dump response write deadline exceeded".into());
        }
        if expired {
            return Self::try_expired_dump_write(wr, state);
        }
        match wr.try_write(&state.out[state.written..]) {
            Ok(0) => Err("peer closed during dump write".into()),
            Ok(n) => {
                state.written += n;
                Ok(DumpWriteStep::Progressed)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(DumpWriteStep::WouldBlock),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Writes a `dump` reply while strictly ordering every nonblocking `try_write` step with
    /// incarnation transitions and `rules_repaired` publication under `Shared::write_order`:
    /// - At 0 bytes transmitted, pending `rules_repaired` always flushes first and any recreation
    ///   of the dumped set switches the frame to `cursor_expired` before any stale byte enters the
    ///   socket (preserving healthy sibling replies on the same connection).
    /// - Once partial bytes (`written > 0`) are on the wire, a recreation of the same set aborts
    ///   the connection mid-frame before any further bytes enter the socket so stale pre-recreation
    ///   rows can never finish.
    /// - When a nonblocking whole-frame or final-chunk `try_write` wins `write_order`, set
    ///   recreation (`bump_set_incarnation` -> `ipset_create`) and `publish_repaired` have not yet
    ///   started at the instant those completing bytes enter the kernel socket.
    async fn write_dump_reply(
        &self,
        wr: &mut OwnedWriteHalf,
        mailbox: Option<&Mailbox>,
        mut shutdown: Option<&mut watch::Receiver<bool>>,
        deadline: Instant,
        state: &mut DumpWriteState,
    ) -> Result<(), String> {
        let deadline = deadline.min(
            Instant::now()
                .checked_add(self.cfg.write_timeout)
                .unwrap_or(deadline),
        );
        while state.written < state.out.len() {
            if is_shutdown(shutdown.as_deref()) {
                return Err("server shutting down during dump write".into());
            }
            let inc_changed = self.shared.incarnation_notified();
            tokio::pin!(inc_changed);
            inc_changed.as_mut().enable();
            match self.try_ordered_dump_write_step(wr, mailbox, deadline, state)? {
                DumpWriteStep::Progressed => continue,
                DumpWriteStep::Recreated => {
                    Self::handle_dump_recreation(state)?;
                    continue;
                }
                DumpWriteStep::FlushRepaired(repaired) => {
                    self.write_bounded_with_shutdown(
                        wr,
                        frame(kind::RULES_REPAIRED, None, &repaired),
                        Some(deadline),
                        state.dump_guard.is_none(),
                        shutdown.as_deref_mut(),
                    )
                    .await?;
                    continue;
                }
                DumpWriteStep::WouldBlock => {}
            }
            tokio::select! {
                r = wr.writable() => r.map_err(|e| e.to_string())?,
                () = &mut inc_changed, if state.set_inc.is_some() => {}
                () = repaired_events(mailbox), if state.written == 0 => {}
                () = shutdown_signal(shutdown.as_deref_mut()) => {
                    return Err("server shutting down during dump write".into());
                }
                () = tokio::time::sleep(PEER_HANGUP_PROBE_INTERVAL) => {
                    if is_peer_hangup(wr.as_ref().as_fd()) {
                        return Err("peer closed during dump write".into());
                    }
                }
                () = sleep_until(deadline) => {
                    return Err("dump response write deadline exceeded".into());
                }
            }
        }
        Ok(())
    }

    fn finish_dump_guard(&self, state: &mut DumpWriteState, ok: bool) {
        if !ok {
            drop(state.dump_guard.take());
            return;
        }
        if let Some((set, inc)) = state.set_inc
            && !self.shared.set_incarnation_stable(set, inc)
        {
            drop(state.dump_guard.take());
        } else if let Some(g) = state.dump_guard.take() {
            g.commit();
        }
    }

    async fn write_reply(
        &self,
        wr: &mut OwnedWriteHalf,
        mailbox: Option<&Mailbox>,
        shutdown: Option<&mut watch::Receiver<bool>>,
        reply: Reply,
    ) -> Result<(), String> {
        let Reply {
            payload,
            write_deadline,
            dump_guard,
            dump_order,
            peer_closed,
        } = reply;
        if peer_closed {
            drop(dump_guard);
            return Ok(());
        }
        if let (Some(order), Some(deadline)) = (dump_order, write_deadline) {
            let mut state = DumpWriteState {
                out: encode_frame(payload)?,
                written: 0,
                dump_guard,
                req_id: order.req_id,
                set_inc: order.set_inc,
            };
            let res = self
                .write_dump_reply(wr, mailbox, shutdown, deadline, &mut state)
                .await;
            self.finish_dump_guard(&mut state, res.is_ok());
            return res;
        }
        let res = self
            .write_bounded_with_shutdown(wr, payload, write_deadline, dump_guard.is_none(), shutdown)
            .await;
        match res {
            Ok(()) => {
                if let Some(g) = dump_guard {
                    g.commit();
                }
                Ok(())
            }
            Err(e) => {
                drop(dump_guard);
                Err(e)
            }
        }
    }

    async fn write_events(&self, wr: &mut OwnedWriteHalf, m: &Mailbox) -> Result<(), String> {
        let p = m.take();
        if let Some(r) = &p.repaired {
            self.write(wr, frame(kind::RULES_REPAIRED, None, r)).await?;
        }
        if let Some(c) = &p.conditions {
            self.write(wr, frame(kind::CONDITIONS, None, c)).await?;
        }
        for s in p.set_full {
            self.write(wr, frame(kind::SET_FULL, None, &SetFull { set: s }))
                .await?;
        }
        Ok(())
    }

    async fn engine_call<T>(
        &self,
        id: Option<u64>,
        make: impl FnOnce(oneshot::Sender<T>) -> Cmd,
    ) -> Result<T, Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        if self.engine.try_send(make(tx)).is_err() {
            return Err(err_frame(id, error_code::BUSY, "the helper is busy"));
        }
        match timeout(self.cfg.engine_timeout, rx).await {
            Ok(Ok(v)) => Ok(v),
            _ => Err(err_frame(id, error_code::INTERNAL, "the engine did not answer")),
        }
    }

    async fn fast_call(
        &self,
        id: Option<u64>,
        kind: &str,
        job: impl FnOnce(oneshot::Sender<picket_api::helper::EnsureResponse>) -> Job,
    ) -> Vec<u8> {
        let (tx, rx) = oneshot::channel();
        if let Err(e) = self.fast.submit(job(tx)) {
            return err_frame(id, error_code::BUSY, e);
        }
        match timeout(FAST_TIMEOUT, rx).await {
            Ok(Ok(r)) => frame(kind, id, &r),
            _ => err_frame(id, error_code::INTERNAL, "the fast path did not answer"),
        }
    }

    fn finish_dump_outcome(
        id: Option<u64>,
        timed_set: &'static str,
        wall_deadline: Instant,
        guard: DumpReplyGuard,
        outcome: Result<
            Result<Result<picket_api::helper::DumpResponse, HelperError>, tokio::task::JoinError>,
            tokio::time::error::Elapsed,
        >,
    ) -> Reply {
        match outcome {
            Ok(Ok(Ok(r))) if Instant::now() < wall_deadline => {
                let set_inc = r.set_incarnation.map(|inc| (timed_set, inc));
                let payload = frame(kind::DUMP, id, &r);
                if Instant::now() < wall_deadline {
                    Reply {
                        payload,
                        write_deadline: Some(wall_deadline),
                        dump_guard: Some(guard),
                        dump_order: Some(DumpReplyOrder { req_id: id, set_inc }),
                        peer_closed: false,
                    }
                } else {
                    drop(guard);
                    Reply::dump_error(
                        err_frame(id, error_code::INTERNAL, "dump request timed out"),
                        wall_deadline,
                        id,
                    )
                }
            }
            Ok(Ok(Ok(_))) | Err(_) => {
                drop(guard);
                Reply::dump_error(
                    err_frame(id, error_code::INTERNAL, "dump request timed out"),
                    wall_deadline,
                    id,
                )
            }
            Ok(Ok(Err(e))) => {
                drop(guard);
                let set_inc = (e.code == error_code::NO_SET)
                    .then_some(e.set_incarnation)
                    .flatten()
                    .map(|inc| (timed_set, inc));
                Reply::dump_error_ordered(frame(kind::ERROR, id, &e), wall_deadline, id, set_inc)
            }
            Ok(Err(_)) => {
                drop(guard);
                Reply::dump_error(
                    err_frame(id, error_code::INTERNAL, "dump failed"),
                    wall_deadline,
                    id,
                )
            }
        }
    }

    async fn dump_call(
        &self,
        id: Option<u64>,
        req: DumpRequest,
        peer: Option<(&UnixStream, &mut watch::Receiver<bool>)>,
    ) -> Reply {
        let budget = self.cfg.dump_timeout;
        let wall_deadline = Instant::now() + budget;
        let mono_deadline = self.b.mono().saturating_add(budget);
        if peer
            .as_ref()
            .is_some_and(|(s, sh)| *sh.borrow() || is_peer_hangup(s.as_fd()))
        {
            return Reply::closed();
        }
        let Some(timed_set) = sets::TIMED.iter().copied().find(|s| *s == req.set) else {
            return Reply::dump_error(
                err_frame(id, error_code::INVALID, "dump reaches only the four timed sets"),
                wall_deadline,
                id,
            );
        };
        if req.limit == 0 {
            return Reply::dump_error(
                err_frame(id, error_code::INVALID, "limit must be at least 1"),
                wall_deadline,
                id,
            );
        }
        let Ok(permit) = self.blocking.clone().try_acquire_owned() else {
            return Reply::dump_error(
                err_frame(id, error_code::BUSY, "dump workers busy; retry"),
                wall_deadline,
                id,
            );
        };
        let watch = peer.as_ref().and_then(|(s, _)| open_hangup_watch(s).ok());
        let gate = make_dump_gate(watch.as_ref());
        let guard = DumpReplyGuard::new(Arc::clone(&gate), Arc::clone(&self.dumps));
        let gate_worker = Arc::clone(&gate);
        let (b, shared, store) = (self.b.clone(), self.shared.clone(), self.dumps.clone());
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if gate_worker.is_cancelled() {
                return Err(dump::deadline_exceeded_error());
            }
            dump::page_before_gated_shared(&store, &*b, &shared, &req, Some(mono_deadline), &gate_worker)
        });
        let mut abort_guard = AbortGuard::new(&task);
        let outcome = tokio::select! {
            res = timeout_at(wall_deadline, task) => Some(res),
            () = wait_peer_gone(peer, watch) => None,
        };
        let Some(outcome) = outcome else {
            drop(guard);
            drop(abort_guard);
            return Reply::closed();
        };
        if outcome.is_ok() {
            abort_guard.disarm();
        }
        Self::finish_dump_outcome(id, timed_set, wall_deadline, guard, outcome)
    }

    async fn status_fresh_sets(
        &self,
        peer: Option<(&UnixStream, &mut watch::Receiver<bool>)>,
    ) -> Option<Option<Vec<SetStatus>>> {
        if peer
            .as_ref()
            .is_some_and(|(s, sh)| *sh.borrow() || is_peer_hangup(s.as_fd()))
        {
            return None;
        }
        let Ok(permit) = self.blocking.clone().try_acquire_owned() else {
            return Some(None);
        };
        let watch = peer.as_ref().and_then(|(s, _)| open_hangup_watch(s).ok());
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_worker = Arc::clone(&cancelled);
        let b = self.b.clone();
        let mono_deadline = self.b.mono().saturating_add(STATUS_HEADER_TIMEOUT);
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            sets::TIMED
                .iter()
                .map(
                    |n| match b.ipset_header_before(n, Some(mono_deadline), Some(&cancelled_worker)) {
                        Ok(Some(h)) => Some(SetStatus {
                            name: (*n).into(),
                            entries: h.elements.unwrap_or(0) as u64,
                            max: h.maxelem.unwrap_or(sets::MAXELEM) as u64,
                        }),
                        _ => None,
                    },
                )
                .collect::<Option<Vec<_>>>()
        });
        let mut abort_guard = AbortGuard::new(&task);
        let outcome = tokio::select! {
            res = timeout(STATUS_HEADER_TIMEOUT, task) => Some(res),
            () = wait_peer_gone(peer, watch) => None,
        };
        let Some(outcome) = outcome else {
            cancelled.store(true, Ordering::Release);
            drop(abort_guard);
            return None;
        };
        match outcome {
            Ok(Ok(fresh)) => {
                abort_guard.disarm();
                Some(fresh)
            }
            Ok(Err(_)) => {
                abort_guard.disarm();
                Some(None)
            }
            Err(_) => {
                cancelled.store(true, Ordering::Release);
                drop(abort_guard);
                Some(None)
            }
        }
    }

    async fn status_call(
        &self,
        id: Option<u64>,
        uid: u32,
        peer: Option<(&UnixStream, &mut watch::Receiver<bool>)>,
    ) -> Reply {
        let s = self.shared.snapshot();
        let (rejects, mon_rejects) = self
            .shared
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_growth(uid);
        let Some(fresh) = self.status_fresh_sets(peer).await else {
            return Reply::closed();
        };
        Reply::plain(frame(
            kind::STATUS,
            id,
            &StatusResponse {
                rules_ok: s.rules_ok,
                sets: fresh.unwrap_or(s.sets),
                last_repair: s.last_repair,
                conditions: s.conditions,
                rejects,
                mon_rejects,
                pending: s.pending,
            },
        ))
    }

    #[cfg(test)]
    async fn handle(&self, uid: u32, f: &[u8], mailbox: &mut Option<Arc<Mailbox>>) -> Reply {
        self.handle_with_peer(uid, f, mailbox, None).await
    }

    async fn handle_with_peer(
        &self,
        uid: u32,
        f: &[u8],
        mailbox: &mut Option<Arc<Mailbox>>,
        peer: Option<(&UnixStream, &mut watch::Receiver<bool>)>,
    ) -> Reply {
        let parsed = {
            // Large frames are decoded at most two at a time; the permit covers the decode only.
            let _permit = if f.len() > BIG_FRAME {
                self.big.acquire().await.ok()
            } else {
                None
            };
            parse_request(f)
        };
        let (id, req) = match parsed {
            Ok(x) => x,
            Err((id, e)) => return Reply::plain(frame(kind::ERROR, id, &e)),
        };
        match req {
            Request::Hello(req) => {
                if req.proto_version == PROTO_VERSION && req.events && mailbox.is_none() {
                    *mailbox = Some(self.shared.subscribe());
                }
                let s = self.shared.snapshot();
                Reply::plain(frame(
                    kind::HELLO,
                    id,
                    &HelloResponse {
                        proto_version: PROTO_VERSION,
                        helper_version: picket_api::release_version().into(),
                        sets: s.sets,
                        interfaces: s.interfaces,
                        rules_ok: s.rules_ok,
                        conditions: s.conditions,
                        set_incarnations: self.shared.all_set_incarnations(),
                    },
                ))
            }
            Request::Apply(d) => {
                let (tx, rx) = oneshot::channel();
                // A full queue means the engine is busy and looks for the apply after the command
                // in hand, so a lost wake costs nothing. With the engine gone nobody would take
                // the apply: free it, which answers every caller waiting on it at once.
                if self.shared.put_apply(d, tx)
                    && let Err(TrySendError::Disconnected(_)) = self.engine.try_send(Cmd::ApplyPending)
                {
                    drop(self.shared.take_apply());
                }
                Reply::plain(match timeout(self.cfg.engine_timeout, rx).await {
                    Ok(Ok(r)) => frame(kind::APPLY, id, &r),
                    _ => err_frame(id, error_code::INTERNAL, "the engine did not answer"),
                })
            }
            // The emergency switch is the CLI's alone (edge.md §15): an edge can neither lift an
            // admin's `disable` nor set one.
            Request::Disable | Request::Enable if uid != self.cfg.admin_uid => Reply::plain(err_frame(
                id,
                error_code::FORBIDDEN,
                "disable and enable are for root (picket-edge-helper disable | enable)",
            )),
            Request::Disable => Reply::plain(match self.engine_call(id, Cmd::Disable).await {
                Ok(r) => frame(kind::DISABLE, id, &r),
                Err(f) => f,
            }),
            Request::Enable => Reply::plain(match self.engine_call(id, Cmd::Enable).await {
                Ok(r) => frame(kind::ENABLE, id, &r),
                Err(f) => f,
            }),
            Request::Ensure(req) => Reply::plain(
                self.fast_call(id, kind::ENSURE, |tx| Job::Ensure(req.entries, tx))
                    .await,
            ),
            Request::Delete(req) => Reply::plain(
                self.fast_call(id, kind::DELETE, |tx| Job::Delete(req.entries, tx))
                    .await,
            ),
            Request::Dump(req) => self.dump_call(id, req, peer).await,
            Request::Status => self.status_call(id, uid, peer).await,
        }
    }
}

/// A decoded request.
#[derive(Debug)]
pub enum Request {
    Hello(HelloRequest),
    Apply(Box<Desired>),
    Disable,
    Enable,
    Ensure(EnsureRequest),
    Delete(DeleteRequest),
    Dump(DumpRequest),
    Status,
}

fn invalid(id: Option<u64>, m: impl Into<String>) -> (Option<u64>, HelperError) {
    (
        id,
        HelperError {
            code: error_code::INVALID.into(),
            message: m.into(),
            set_incarnation: None,
        },
    )
}

/// Decodes one frame straight into a typed request (never into `serde_json::Value`): its `id`
/// and request, or the `id` (if readable) and the error to answer with. Collections are checked
/// against their limits here.
pub fn parse_request(f: &[u8]) -> Result<(Option<u64>, Request), (Option<u64>, HelperError)> {
    let head: Head = serde_json::from_slice(f).map_err(|_| invalid(None, "malformed frame"))?;
    let id = head.id;
    macro_rules! parse {
        ($t:ty) => {
            body::<$t>(f).map_err(|e| invalid(id, e))?
        };
    }
    let req = match head.kind.as_str() {
        kind::HELLO => Request::Hello(parse!(HelloRequest)),
        kind::APPLY => Request::Apply(Box::new(parse!(Apply).desired().map_err(|e| invalid(id, e))?)),
        kind::DISABLE => Request::Disable,
        kind::ENABLE => Request::Enable,
        kind::ENSURE => {
            let r = parse!(EnsureRequest);
            if r.entries.len() > MAX_ENTRIES {
                return Err(invalid(id, "too many entries"));
            }
            Request::Ensure(r)
        }
        kind::DELETE => {
            let r = parse!(DeleteRequest);
            if r.entries.len() > MAX_ENTRIES {
                return Err(invalid(id, "too many entries"));
            }
            Request::Delete(r)
        }
        kind::DUMP => Request::Dump(parse!(DumpRequest)),
        kind::STATUS => Request::Status,
        other => {
            let name: String = other.chars().take(32).collect();
            return Err((
                id,
                HelperError {
                    code: error_code::UNKNOWN_TYPE.into(),
                    message: format!("unknown type {name:?}"),
                    set_incarnation: None,
                },
            ));
        }
    };
    Ok((id, req))
}

/// Did the fast worker answer a probe, with the kernel replying? A kernel error still proves the
/// path alive; a netlink timeout or no answer from the worker doesn't.
pub async fn probe(fast: &FastHandle, wait: Duration) -> bool {
    let (tx, rx) = oneshot::channel();
    if fast.submit(Job::Probe(tx)).is_err() {
        return false;
    }
    match timeout(wait, rx).await {
        Ok(Ok(Err(IpsetError::Timeout))) => false,
        Ok(Ok(_)) => true,
        _ => false,
    }
}

/// Feeds systemd's watchdog (edge-firewall.md §4 "Watchdog"). Since no connection is known to be
/// the fast one, a dedicated task proves the `ensure` path alive instead: every 10 s it sends a
/// probe through the same worker thread and netlink socket `ensure` uses, and pings only if it
/// comes back (and the engine thread isn't stalled). A hung netlink call stops the pings and
/// systemd restarts the helper after `WatchdogSec=30`.
pub async fn watchdog<B: Backend>(
    fast: FastHandle,
    shared: Arc<Shared>,
    b: Arc<B>,
    mut shutdown: watch::Receiver<bool>,
) {
    let enabled = sd_notify::watchdog_enabled().is_some();
    let mut tick = tokio::time::interval(WATCHDOG_TICK);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => return,
        }
        // Probed (and logged) whether or not systemd watches.
        let feed = feed_watchdog(&fast, &shared, &*b, PROBE_TIMEOUT).await;
        if feed && enabled {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort systemd notification")]
            let _ = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]);
        }
    }
}

/// Has the engine thread finished a pass within [`ENGINE_STALL`]?
pub fn engine_alive<B: Backend + ?Sized>(shared: &Shared, b: &B) -> bool {
    let beat = shared.engine_beat.load(Ordering::Relaxed);
    b.mono().as_secs().saturating_sub(beat) <= ENGINE_STALL.as_secs()
}

/// One watchdog tick's decision: feed systemd only if the fast path answers a probe within
/// `wait` and the engine thread isn't stalled; otherwise log why not.
pub async fn feed_watchdog<B: Backend + ?Sized>(
    fast: &FastHandle,
    shared: &Shared,
    b: &B,
    wait: Duration,
) -> bool {
    let alive = probe(fast, wait).await;
    let engine = engine_alive(shared, b);
    if !(alive && engine) {
        tracing::error!(fast_path = alive, engine, "watchdog not fed");
    }
    alive && engine
}

#[cfg(test)]
mod apply_tests {
    use super::*;
    use crate::engine::{self, Engine};
    use crate::fake::FakeBackend;
    use crate::fast;
    use crate::iptables::Platform;
    use std::sync::mpsc::sync_channel;

    const EDGE: u32 = 1001;

    fn apply(name: &str) -> Vec<u8> {
        format!(r#"{{"type":"apply","id":7,"data":{{"interfaces":[{{"name":"{name}","mode":"monitor"}}]}}}}"#)
            .into_bytes()
    }

    async fn call(s: &Server<FakeBackend>, f: &[u8]) -> serde_json::Value {
        serde_json::from_slice(&s.handle(EDGE, f, &mut None).await.payload).unwrap()
    }

    #[tokio::test]
    async fn a_newer_apply_replaces_a_waiting_one_and_both_callers_get_the_answer() {
        let b = Arc::new(FakeBackend::new());
        let shared = Shared::new();
        // A one-slot queue, already full: the engine is busy and the applies' wakes are lost.
        let (tx, rx) = sync_channel(1);
        tx.try_send(Cmd::Trigger).unwrap();
        let fast = fast::spawn(b.clone(), shared.clone(), tx.clone()).unwrap();
        let s = Server::new(b.clone(), shared.clone(), tx, fast, ServerConfig::default());
        let first = tokio::spawn({
            let s = s.clone();
            async move { call(&s, &apply("br0")).await }
        });
        let second = tokio::spawn({
            let s = s.clone();
            async move { call(&s, &apply("br1")).await }
        });
        // Both are decoded and waiting before the engine starts; neither was refused.
        timeout(Duration::from_secs(2), async {
            while shared.apply_waiters() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the second apply did not replace the first");
        let engine = Engine::new(b.clone(), shared.clone(), Platform::Debian);
        std::thread::spawn(move || engine::run(engine, rx));
        for r in [first.await.unwrap(), second.await.unwrap()] {
            assert_eq!(r["type"], "apply", "{r}");
        }
        // Only the newer state was applied.
        let hello = call(
            &s,
            br#"{"type":"hello","id":8,"data":{"proto_version":1,"events":false}}"#,
        )
        .await;
        assert_eq!(
            hello["data"]["interfaces"],
            serde_json::json!([{"name": "br1", "mode": "monitor"}]),
            "{hello}"
        );
    }

    #[tokio::test]
    async fn back_to_back_applies_do_not_hold_off_a_queued_disable() {
        let b = Arc::new(FakeBackend::new());
        let shared = Shared::new();
        let (tx, rx) = sync_channel(16);
        let desired = || match parse_request(&apply("br0")) {
            Ok((_, Request::Apply(d))) => d,
            other => panic!("{other:?}"),
        };
        shared.put_apply(desired(), oneshot::channel().0);
        let (dtx, drx) = oneshot::channel();
        tx.send(Cmd::Disable(dtx)).unwrap();
        // Keep the slot refilled as fast as the engine empties it.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refill = std::thread::spawn({
            let (shared, stop) = (shared.clone(), stop.clone());
            let d = desired();
            move || {
                while !stop.load(Ordering::Relaxed) {
                    shared.put_apply(d.clone(), oneshot::channel().0);
                    std::thread::yield_now();
                }
            }
        });
        let engine = Engine::new(b.clone(), shared.clone(), Platform::Debian);
        std::thread::spawn(move || engine::run(engine, rx));
        let r = timeout(Duration::from_secs(1), drx).await;
        stop.store(true, Ordering::Relaxed);
        refill.join().unwrap();
        assert!(r.expect("the disable waited behind the applies").is_ok());
    }

    #[tokio::test]
    async fn queued_wakes_do_not_count_as_the_command_between_applies() {
        let b = Arc::new(FakeBackend::new());
        let shared = Shared::new();
        let (tx, rx) = sync_channel(engine::CMD_QUEUE);
        let desired = || match parse_request(&apply("br0")) {
            Ok((_, Request::Apply(d))) => d,
            other => panic!("{other:?}"),
        };
        // One receiver per apply the engine runs: each put into an empty slot starts one.
        let (first, first_rx) = oneshot::channel();
        shared.put_apply(desired(), first);
        // A burst of wakes (UniFi's state file, `ensure`s, lost apply wakes) ahead of the disable.
        for i in 0..engine::CMD_QUEUE - 1 {
            tx.send(if i % 2 == 0 {
                Cmd::Trigger
            } else {
                Cmd::ApplyPending
            })
            .unwrap();
        }
        let (dtx, drx) = oneshot::channel();
        tx.send(Cmd::Disable(dtx)).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refill = std::thread::spawn({
            let (shared, stop) = (shared.clone(), stop.clone());
            let d = desired();
            move || {
                let mut applies = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let (atx, arx) = oneshot::channel();
                    if shared.put_apply(d.clone(), atx) {
                        applies.push(arx);
                    }
                    std::thread::yield_now();
                }
                applies
            }
        });
        let engine = Engine::new(b.clone(), shared.clone(), Platform::Debian);
        let engine = std::thread::spawn(move || engine::run(engine, rx));
        let r = timeout(Duration::from_secs(2), drx).await;
        stop.store(true, Ordering::Relaxed);
        let mut applies = refill.join().unwrap();
        applies.insert(0, first_rx);
        // Every answer is in once the engine has stopped (a last waiting apply gets none).
        drop(tx);
        engine.join().unwrap();
        assert!(r.expect("the disable was not answered").is_ok());
        let before_disable = applies
            .iter_mut()
            .filter_map(|a| a.try_recv().ok())
            .filter(|r| !r.conditions.helper_disabled)
            .count();
        // One apply per wake ahead of it would be 16.
        assert_eq!(before_disable, 1, "applies that ran before the disable");
    }

    #[tokio::test]
    async fn an_apply_gives_up_at_once_when_the_engine_is_gone() {
        let b = Arc::new(FakeBackend::new());
        let shared = Shared::new();
        let (tx, rx) = sync_channel(engine::CMD_QUEUE);
        let fast = fast::spawn(b.clone(), shared.clone(), tx.clone()).unwrap();
        let s = Server::new(b.clone(), shared.clone(), tx, fast, ServerConfig::default());
        // The engine thread ends (here: it panics) with an apply waiting in the slot.
        let waiting = tokio::spawn({
            let s = s.clone();
            async move { call(&s, &apply("br0")).await }
        });
        timeout(Duration::from_secs(2), async {
            while shared.apply_waiters() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let dead = std::thread::spawn({
            let shared = shared.clone();
            move || {
                let _close = engine::CloseOnExit::new(rx, shared);
                panic!("engine panic");
            }
        });
        assert!(dead.join().is_err());
        for r in [
            timeout(Duration::from_secs(1), waiting).await.unwrap().unwrap(),
            timeout(Duration::from_secs(1), call(&s, &apply("br1")))
                .await
                .unwrap(),
        ] {
            assert_eq!(r["type"], "error", "{r}");
        }
        assert_eq!(shared.apply_waiters(), 0);
    }

    #[tokio::test]
    async fn dump_error_replies_propagate_original_deadline_and_release_guard() {
        let b = Arc::new(FakeBackend::new());
        let shared = Shared::new();
        let (tx, _rx) = sync_channel(engine::CMD_QUEUE);
        let fast = fast::spawn(b.clone(), shared.clone(), tx.clone()).unwrap();
        let cfg = ServerConfig {
            dump_timeout: Duration::from_millis(250),
            write_timeout: Duration::from_secs(10),
            ..ServerConfig::default()
        };
        let s = Server::new(b, shared, tx, fast, cfg);
        let mut mailbox = None;

        // Helper error (`no_set`): must carry the original dump wall_deadline (<< write_timeout).
        let before = Instant::now();
        let r_noset = s
            .handle(
                0,
                br#"{"type":"dump","id":1,"data":{"set":"picket4","limit":10}}"#,
                &mut mailbox,
            )
            .await;
        let v: serde_json::Value = serde_json::from_slice(&r_noset.payload).unwrap();
        assert_eq!(v["type"], "error", "{v}");
        assert_eq!(v["data"]["code"], error_code::NO_SET, "{v}");
        let dl = r_noset
            .write_deadline
            .expect("dump error reply must propagate original wall_deadline");
        assert!(
            dl <= before + Duration::from_millis(400),
            "dump error deadline must match dump_timeout, not write_timeout"
        );
        assert!(r_noset.dump_guard.is_none());

        // Validation error (`limit == 0`): must also propagate original wall_deadline.
        let before2 = Instant::now();
        let r_inv = s
            .handle(
                0,
                br#"{"type":"dump","id":2,"data":{"set":"picket4","limit":0}}"#,
                &mut mailbox,
            )
            .await;
        let v2: serde_json::Value = serde_json::from_slice(&r_inv.payload).unwrap();
        assert_eq!(v2["type"], "error", "{v2}");
        assert_eq!(v2["data"]["code"], error_code::INVALID, "{v2}");
        let dl2 = r_inv
            .write_deadline
            .expect("dump invalid error must propagate original wall_deadline");
        assert!(dl2 <= before2 + Duration::from_millis(400));
        assert!(r_inv.dump_guard.is_none());
    }

    #[tokio::test]
    async fn a_queued_dump_probe_releases_the_socket_with_its_request() {
        let (server, _peer) = UnixStream::pair().unwrap();
        let watch = open_hangup_watch(&server).unwrap();
        let reference = Arc::downgrade(&watch);
        let gate = make_dump_gate(Some(&watch));
        assert!(!gate.is_cancelled());
        drop(watch);
        assert!(reference.upgrade().is_none());
        assert!(gate.is_cancelled());
    }

    #[tokio::test]
    async fn peer_hangup_detects_read_half_close_under_full_reply_backpressure_but_keeps_write_half_close() {
        let fill_send_buf = |sock: &UnixStream| {
            let chunk = [0x55u8; 8192];
            let mut total = 0usize;
            while total < 16 << 20 {
                match sock.try_write(&chunk) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("unexpected write error filling SO_SNDBUF: {e}"),
                }
            }
            assert!(total > 0, "must saturate server send buffer");
        };

        // Case 1: Full SO_SNDBUF reply backpressure + peer `SHUT_RD` (write-half stays open).
        // On Linux `AF_UNIX`, `unix_poll` emits no `EPOLLOUT`/`EPOLLHUP` here, yet `peer_hangup`
        // and the `DumpGate` probe must both detect inability to receive promptly.
        let (srv, cli) = UnixStream::pair().unwrap();
        fill_send_buf(&srv);
        let watch = open_hangup_watch(&srv).ok();
        let gate = make_dump_gate(watch.as_ref());
        assert!(!gate.is_cancelled());

        let (_stop_tx, mut stop_rx) = watch::channel(false);
        let hangup_task = tokio::spawn(async move {
            peer_hangup(&srv, watch, &mut stop_rx).await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !hangup_task.is_finished(),
            "alive backpressured peer must not trigger hangup"
        );

        rustix::net::shutdown(&cli, rustix::net::Shutdown::Read).unwrap();
        assert!(
            gate.is_cancelled(),
            "synchronous DumpGate probe must immediately detect SHUT_RD under backpressure"
        );
        timeout(Duration::from_millis(250), hangup_task)
            .await
            .expect("peer_hangup must resolve promptly on SHUT_RD under reply backpressure")
            .unwrap();
        drop(cli);

        // Case 2: Full SO_SNDBUF reply backpressure + healthy peer `SHUT_WR` (read-half stays open).
        // Neither `peer_hangup` nor `DumpGate` may falsely cancel a healthy one-shot client.
        let (srv2, cli2) = UnixStream::pair().unwrap();
        fill_send_buf(&srv2);
        let watch2 = open_hangup_watch(&srv2).ok();
        let gate2 = make_dump_gate(watch2.as_ref());
        let (stop_tx2, mut stop_rx2) = watch::channel(false);
        let hangup_task2 = tokio::spawn(async move {
            peer_hangup(&srv2, watch2, &mut stop_rx2).await;
        });

        rustix::net::shutdown(&cli2, rustix::net::Shutdown::Write).unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !gate2.is_cancelled(),
            "healthy SHUT_WR under backpressure must not trip DumpGate probe"
        );
        assert!(
            !hangup_task2.is_finished(),
            "healthy SHUT_WR under backpressure must not trip peer_hangup"
        );
        stop_tx2.send(true).unwrap();
        timeout(Duration::from_millis(250), hangup_task2)
            .await
            .expect("server shutdown must still wake peer_hangup")
            .unwrap();
        drop(cli2);
    }

    #[tokio::test]
    async fn write_reply_orders_incarnation_and_repair_across_nonwritable_partial_deadline_and_siblings() {
        use std::collections::BTreeMap;
        use std::net::Ipv4Addr;

        use picket_api::helper::{DumpEntry, DumpResponse, RulesRepaired};

        use crate::backend::SetOp;
        use crate::ipset::{CreateSpec, Elem, SetFamily, SetType};

        let fill_send_buf = |sock: &OwnedWriteHalf| -> usize {
            let chunk = [0x42u8; 8192];
            let mut total = 0usize;
            while total < 16 << 20 {
                match sock.try_write(&chunk) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("unexpected write error filling SO_SNDBUF: {e}"),
                }
            }
            assert!(total > 0, "must saturate server send buffer");
            total
        };
        let drain_exact = |cli: UnixStream, mut want: usize| async move {
            let mut cli = cli;
            let mut buf = [0u8; 16_384];
            while want > 0 {
                let take = want.min(buf.len());
                let n = cli.read(&mut buf[..take]).await.unwrap();
                assert!(n > 0, "unexpected EOF while draining prefill");
                want -= n;
            }
            cli
        };
        async fn recv_frame(cli: &mut UnixStream, buf: &mut BytesMut) -> Option<serde_json::Value> {
            let mut dec = codec();
            loop {
                if let Some(f) = dec.decode(buf).unwrap() {
                    return Some(serde_json::from_slice::<serde_json::Value>(&f).unwrap());
                }
                let n = timeout(Duration::from_secs(3), cli.read_buf(buf))
                    .await
                    .expect("frame read timed out")
                    .unwrap();
                if n == 0 {
                    return None;
                }
            }
        }

        let b = Arc::new(FakeBackend::new());
        b.ipset_create(&CreateSpec {
            name: sets::PICKET4.into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        })
        .unwrap();
        assert!(
            b.ipset_add(&[
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem::host_pair(
                        Ipv4Addr::new(192, 168, 1, 1).into(),
                        Ipv4Addr::new(1, 1, 1, 1).into(),
                    ),
                    timeout: Some(300),
                },
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem::host_pair(
                        Ipv4Addr::new(192, 168, 1, 2).into(),
                        Ipv4Addr::new(1, 1, 1, 2).into(),
                    ),
                    timeout: Some(300),
                },
            ])
            .iter()
            .all(Result::is_ok)
        );
        let shared = Shared::new();
        let (tx, _rx) = sync_channel(engine::CMD_QUEUE);
        let fast = fast::spawn(b.clone(), shared.clone(), tx.clone()).unwrap();
        let srv = Server::new(
            b.clone(),
            shared.clone(),
            tx,
            fast,
            ServerConfig {
                dump_timeout: Duration::from_secs(3),
                write_timeout: Duration::from_secs(3),
                ..ServerConfig::default()
            },
        );
        let make_pinned_reply = |s: &Arc<Server<FakeBackend>>, req_id: u64, inc: u64, big: bool| {
            let gate = Arc::new(DumpGate::new());
            let page = dump::page_before_gated_shared(
                &s.dumps,
                &*s.b,
                &s.shared,
                &DumpRequest {
                    set: sets::PICKET4.into(),
                    cursor: None,
                    limit: 1,
                },
                None,
                &gate,
            )
            .unwrap();
            assert!(page.next_cursor.is_some());
            let guard = DumpReplyGuard::new(gate, Arc::clone(&s.dumps));
            let entries = if big {
                (0..9_000u32)
                    .map(|i| DumpEntry {
                        src: Some(Ipv4Addr::new(192, 168, (i / 256) as u8, (i % 256) as u8).into()),
                        dst: Ipv4Addr::new(198, 51, 100, (i % 250) as u8).into(),
                        timeout_s: 300,
                    })
                    .collect()
            } else {
                page.entries
            };
            let payload = frame(
                kind::DUMP,
                Some(req_id),
                &DumpResponse {
                    entries,
                    next_cursor: page.next_cursor,
                    sampled_at_ms: page.sampled_at_ms,
                    set_incarnation: Some(inc),
                },
            );
            Reply {
                payload,
                write_deadline: Some(Instant::now() + Duration::from_secs(3)),
                dump_guard: Some(guard),
                dump_order: Some(DumpReplyOrder {
                    req_id: Some(req_id),
                    set_inc: Some((sets::PICKET4, inc)),
                }),
                peer_closed: false,
            }
        };

        // 1A. Zero bytes transmitted while socket is nonwritable; repair arrives before drain ->
        //     pinned cursor drops immediately, `rules_repaired` flushes first, then `cursor_expired`
        //     replaces the stale dump with ZERO old rows transmitted.
        let inc0 = shared.set_incarnation(sets::PICKET4);
        let mailbox = shared.subscribe();
        let (sock_s, sock_c) = UnixStream::pair().unwrap();
        let (_rd, mut wr) = sock_s.into_split();
        let prefill = fill_send_buf(&wr);
        let reply_a = make_pinned_reply(&srv, 11, inc0, false);
        assert!(srv.dumps.lock().unwrap().bytes() > 0);

        let srv_a = Arc::clone(&srv);
        let mb_a = Arc::clone(&mailbox);
        let writer_a = tokio::spawn(async move {
            let res = srv_a.write_reply(&mut wr, Some(&mb_a), None, reply_a).await;
            (res, wr)
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !writer_a.is_finished(),
            "write_reply must stay blocked at 0 bytes while socket is nonwritable"
        );

        let inc1 = shared.bump_set_incarnation(sets::PICKET4);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket4".into()],
            gap_ms: 10,
            recreated_sets: vec![sets::PICKET4.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET4.into(), inc1)]),
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            srv.dumps.lock().unwrap().bytes(),
            0,
            "pinned cursor must be evicted as soon as incarnation advances at 0 bytes"
        );

        let mut cli = drain_exact(sock_c, prefill).await;
        let mut rbuf = BytesMut::new();
        let f1 = recv_frame(&mut cli, &mut rbuf).await.expect("rules_repaired");
        let f2 = recv_frame(&mut cli, &mut rbuf).await.expect("cursor_expired");
        assert_eq!(f1["type"], kind::RULES_REPAIRED, "{f1}");
        assert_eq!(f1["data"]["set_incarnations"][sets::PICKET4], inc1);
        assert_eq!(f2["type"], kind::ERROR, "{f2}");
        assert_eq!(f2["id"], 11);
        assert_eq!(f2["data"]["code"], error_code::CURSOR_EXPIRED, "{f2}");
        let (res_a, mut wr) = writer_a.await.unwrap();
        assert!(
            res_a.is_ok(),
            "zero-byte replacement keeps connection healthy: {res_a:?}"
        );

        // 1B. Zero bytes transmitted on nonwritable socket; healthy SIBLING (`picket6`) repaired ->
        //     `rules_repaired(picket6)` flushes first, then healthy `picket4` dump is delivered.
        let prefill_b = fill_send_buf(&wr);
        let reply_b = make_pinned_reply(&srv, 12, inc1, false);
        let srv_b = Arc::clone(&srv);
        let mb_b = Arc::clone(&mailbox);
        let writer_b = tokio::spawn(async move {
            let res = srv_b.write_reply(&mut wr, Some(&mb_b), None, reply_b).await;
            (res, wr)
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let p6_inc = shared.bump_set_incarnation(sets::PICKET6);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket6".into()],
            gap_ms: 5,
            recreated_sets: vec![sets::PICKET6.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET6.into(), p6_inc)]),
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut cli = drain_exact(cli, prefill_b).await;
        let fb1 = recv_frame(&mut cli, &mut rbuf).await.expect("sibling repair");
        let fb2 = recv_frame(&mut cli, &mut rbuf)
            .await
            .expect("healthy picket4 dump");
        assert_eq!(fb1["type"], kind::RULES_REPAIRED, "{fb1}");
        assert_eq!(fb1["data"]["recreated_sets"], serde_json::json!([sets::PICKET6]));
        assert_eq!(fb2["type"], kind::DUMP, "{fb2}");
        assert_eq!(fb2["id"], 12);
        assert_eq!(fb2["data"]["set_incarnation"], inc1);
        let (res_b, _wr) = writer_b.await.unwrap();
        assert!(res_b.is_ok(), "healthy sibling dump must succeed: {res_b:?}");

        // 1C. Partial write (`0 < written < len`) blocked mid-frame; SAME set recreated ->
        //     `write_reply` aborts connection mid-frame and evicts pinned cursor so peer hits EOF
        //     and can never decode or authorize stale pre-recreation rows after drain.
        let (sock_s2, mut sock_c2) = UnixStream::pair().unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(&sock_s2, 16_384).unwrap();
        let (_rd2, mut wr2) = sock_s2.into_split();
        let reply_c = make_pinned_reply(&srv, 13, inc1, true);
        let srv_c = Arc::clone(&srv);
        let mb_c = Arc::clone(&mailbox);
        let writer_c =
            tokio::spawn(async move { srv_c.write_reply(&mut wr2, Some(&mb_c), None, reply_c).await });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !writer_c.is_finished(),
            "large dump frame must block mid-partial-write before peer reads"
        );
        let inc2 = shared.bump_set_incarnation(sets::PICKET4);
        let res_c = timeout(Duration::from_millis(500), writer_c)
            .await
            .expect("partial write must abort promptly on same-set recreation")
            .unwrap();
        assert!(res_c.is_err(), "partial write must close stream on recreation");
        let mut rbuf2 = BytesMut::new();
        assert!(
            recv_frame(&mut sock_c2, &mut rbuf2).await.is_none(),
            "incomplete partial frame must end in EOF, never decoding old rows"
        );

        // 1D. Partial write (`0 < written < len`) blocked mid-frame; SIBLING (`picket6`) recreated ->
        //     healthy `picket4` finishes cleanly once drained and sibling repair remains queued.
        let (sock_s3, mut sock_c3) = UnixStream::pair().unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(&sock_s3, 16_384).unwrap();
        let (_rd3, mut wr3) = sock_s3.into_split();
        let reply_d = make_pinned_reply(&srv, 14, inc2, true);
        let srv_d = Arc::clone(&srv);
        let mb_d = Arc::clone(&mailbox);
        let writer_d =
            tokio::spawn(async move { srv_d.write_reply(&mut wr3, Some(&mb_d), None, reply_d).await });
        tokio::time::sleep(Duration::from_millis(40)).await;
        let p6_inc2 = shared.bump_set_incarnation(sets::PICKET6);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket6".into()],
            gap_ms: 5,
            recreated_sets: vec![sets::PICKET6.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET6.into(), p6_inc2)]),
        });
        let mut rbuf3 = BytesMut::new();
        let fd = recv_frame(&mut sock_c3, &mut rbuf3)
            .await
            .expect("healthy partial write must complete on sibling repair");
        assert_eq!(fd["type"], kind::DUMP);
        assert_eq!(fd["id"], 14);
        assert!(writer_d.await.unwrap().is_ok());
        let queued = mailbox.take_repaired().expect("sibling repair must stay queued");
        assert_eq!(queued.recreated_sets, vec![sets::PICKET6.to_string()]);

        // 1E. Peer deadline expiry on nonwritable socket aborts promptly and evicts cursor.
        let (sock_s4, _sock_c4) = UnixStream::pair().unwrap();
        let (_rd4, mut wr4) = sock_s4.into_split();
        let _ = fill_send_buf(&wr4);
        let mut reply_e = make_pinned_reply(&srv, 15, inc2, false);
        reply_e.write_deadline = Some(Instant::now() + Duration::from_millis(40));
        let res_e = srv.write_reply(&mut wr4, Some(&mailbox), None, reply_e).await;
        assert!(res_e.is_err());

        // 1F. Terminal error (`SHUT_RD`) on nonwritable socket aborts promptly without waiting for
        //     the 3 s write deadline and evicts cursor.
        let (sock_s5, sock_c5) = UnixStream::pair().unwrap();
        let (_rd5, mut wr5) = sock_s5.into_split();
        let _ = fill_send_buf(&wr5);
        let reply_f = make_pinned_reply(&srv, 16, inc2, false);
        let srv_f = Arc::clone(&srv);
        let mb_f = Arc::clone(&mailbox);
        let writer_f =
            tokio::spawn(async move { srv_f.write_reply(&mut wr5, Some(&mb_f), None, reply_f).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        rustix::net::shutdown(&sock_c5, rustix::net::Shutdown::Read).unwrap();
        let res_f = timeout(Duration::from_millis(300), writer_f)
            .await
            .expect("SHUT_RD on nonwritable dump write must abort promptly")
            .unwrap();
        assert!(res_f.is_err());

        // The peer on wr4 is still connected and its send buffer is full. The periodic hangup
        // probe must not renew the shorter write timeout while the dump deadline is still distant.
        let mut srv = srv;
        Arc::get_mut(&mut srv).unwrap().cfg.write_timeout = Duration::from_millis(120);
        let blocked = make_pinned_reply(&srv, 17, inc2, false);
        let result = timeout(
            Duration::from_secs(1),
            srv.write_reply(&mut wr4, Some(&mailbox), None, blocked),
        )
        .await
        .expect("peer probes extended the dump write timeout");
        assert_eq!(result.unwrap_err(), "dump response write deadline exceeded");
        shared.unsubscribe(&mailbox);
    }

    async fn recv_test_frame(cli: &mut UnixStream, buf: &mut BytesMut) -> Option<serde_json::Value> {
        let mut dec = codec();
        loop {
            if let Some(f) = dec.decode(buf).unwrap() {
                return Some(serde_json::from_slice::<serde_json::Value>(&f).unwrap());
            }
            let n = timeout(Duration::from_secs(3), cli.read_buf(buf))
                .await
                .expect("frame read timed out")
                .unwrap();
            if n == 0 {
                return None;
            }
        }
    }

    fn fill_test_send_buf(sock: &OwnedWriteHalf) {
        let chunk = [0x42u8; 8192];
        let mut total = 0usize;
        while total < 16 << 20 {
            match sock.try_write(&chunk) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected write error filling SO_SNDBUF: {e}"),
            }
        }
        assert!(total > 0, "must saturate server send buffer");
    }

    fn setup_dump_test_server() -> (Arc<FakeBackend>, Arc<Shared>, Arc<Server<FakeBackend>>) {
        use std::net::Ipv4Addr;

        use crate::backend::SetOp;
        use crate::ipset::{CreateSpec, Elem, SetFamily, SetType};

        let b = Arc::new(FakeBackend::new());
        b.ipset_create(&CreateSpec {
            name: sets::PICKET4.into(),
            set_type: SetType::HashNetNet,
            family: SetFamily::Inet,
            revision: 0,
            timeout: Some(300),
            maxelem: sets::MAXELEM,
        })
        .unwrap();
        assert!(
            b.ipset_add(&[
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem::host_pair(
                        Ipv4Addr::new(192, 168, 2, 1).into(),
                        Ipv4Addr::new(1, 1, 1, 1).into(),
                    ),
                    timeout: Some(300),
                },
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem::host_pair(
                        Ipv4Addr::new(192, 168, 2, 2).into(),
                        Ipv4Addr::new(1, 1, 1, 2).into(),
                    ),
                    timeout: Some(300),
                },
            ])
            .iter()
            .all(Result::is_ok)
        );
        let shared = Shared::new();
        let (tx, _rx) = sync_channel(engine::CMD_QUEUE);
        let fast = fast::spawn(b.clone(), shared.clone(), tx.clone()).unwrap();
        let srv = Server::new(
            b.clone(),
            shared.clone(),
            tx,
            fast,
            ServerConfig {
                dump_timeout: Duration::from_secs(3),
                write_timeout: Duration::from_secs(3),
                ..ServerConfig::default()
            },
        );
        (b, shared, srv)
    }

    fn make_test_pinned_reply(s: &Arc<Server<FakeBackend>>, req_id: u64, inc: u64, big: bool) -> Reply {
        use std::net::Ipv4Addr;

        use picket_api::helper::{DumpEntry, DumpResponse};

        let gate = Arc::new(DumpGate::new());
        let page = dump::page_before_gated_shared(
            &s.dumps,
            &*s.b,
            &s.shared,
            &DumpRequest {
                set: sets::PICKET4.into(),
                cursor: None,
                limit: 1,
            },
            None,
            &gate,
        )
        .unwrap();
        assert!(page.next_cursor.is_some());
        let guard = DumpReplyGuard::new(gate, Arc::clone(&s.dumps));
        let entries = if big {
            (0..9_000u32)
                .map(|i| DumpEntry {
                    src: Some(Ipv4Addr::new(192, 168, (i / 256) as u8, (i % 256) as u8).into()),
                    dst: Ipv4Addr::new(198, 51, 100, (i % 250) as u8).into(),
                    timeout_s: 300,
                })
                .collect()
        } else {
            page.entries
        };
        let payload = frame(
            kind::DUMP,
            Some(req_id),
            &DumpResponse {
                entries,
                next_cursor: page.next_cursor,
                sampled_at_ms: page.sampled_at_ms,
                set_incarnation: Some(inc),
            },
        );
        Reply {
            payload,
            write_deadline: Some(Instant::now() + Duration::from_secs(3)),
            dump_guard: Some(guard),
            dump_order: Some(DumpReplyOrder {
                req_id: Some(req_id),
                set_inc: Some((sets::PICKET4, inc)),
            }),
            peer_closed: false,
        }
    }

    #[tokio::test]
    async fn write_order_serializes_whole_and_last_partial_dump_writes_with_incarnation_and_repair() {
        use std::collections::BTreeMap;

        use picket_api::helper::RulesRepaired;

        let (b, shared, srv) = setup_dump_test_server();
        let mailbox = shared.subscribe();

        // 1. Holding `Shared::write_order` serializes both `bump_set_incarnation` and
        //    `publish_repaired` against nonblocking `try_write` steps.
        let inc0 = shared.set_incarnation(sets::PICKET4);
        let sh_check = Arc::clone(&shared);
        let mb_check = Arc::clone(&mailbox);
        let inc1 = tokio::task::spawn_blocking(move || {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let order = sh_check.lock_write_order();
            let sh_bump = Arc::clone(&sh_check);
            let bump_thread = std::thread::spawn(move || {
                let next = sh_bump.bump_set_incarnation(sets::PICKET4);
                done_tx.send(next).unwrap();
            });
            assert!(
                done_rx.recv_timeout(Duration::from_millis(25)).is_err(),
                "bump_set_incarnation must wait on write_order"
            );
            assert_eq!(sh_check.set_incarnation(sets::PICKET4), inc0);
            drop(order);
            let bumped = done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            bump_thread.join().unwrap();
            assert_eq!(bumped, inc0 + 1);

            let (pub_tx, pub_rx) = std::sync::mpsc::channel();
            let order = sh_check.lock_write_order();
            let sh_pub = Arc::clone(&sh_check);
            let pub_thread = std::thread::spawn(move || {
                sh_pub.publish_repaired(&RulesRepaired {
                    missing: vec!["set:picket4".into()],
                    gap_ms: 4,
                    recreated_sets: vec![sets::PICKET4.into()],
                    set_incarnations: BTreeMap::from([(sets::PICKET4.into(), bumped)]),
                });
                pub_tx.send(()).unwrap();
            });
            assert!(
                pub_rx.recv_timeout(Duration::from_millis(25)).is_err(),
                "publish_repaired must wait on write_order"
            );
            assert!(mb_check.take_repaired().is_none());
            drop(order);
            pub_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            pub_thread.join().unwrap();
            assert!(mb_check.take_repaired().is_some());
            bumped
        })
        .await
        .unwrap();

        // 2A. Whole-frame write on WRITABLE socket — repair wins `write_order` before `try_write`:
        //     0 stale rows written, pinned cursor evicted, `rules_repaired` then `cursor_expired`.
        let (sock_s, mut cli) = UnixStream::pair().unwrap();
        let (_rd, mut wr) = sock_s.into_split();
        let reply_2a = make_test_pinned_reply(&srv, 21, inc1, false);
        assert!(srv.dumps.lock().unwrap().bytes() > 0);
        let inc2 = shared.bump_set_incarnation(sets::PICKET4);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket4".into()],
            gap_ms: 7,
            recreated_sets: vec![sets::PICKET4.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET4.into(), inc2)]),
        });
        srv.write_reply(&mut wr, Some(&mailbox), None, reply_2a)
            .await
            .expect("zero-byte replacement keeps writable connection healthy");
        assert_eq!(srv.dumps.lock().unwrap().bytes(), 0);
        let mut rbuf = BytesMut::new();
        let f1 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("rules_repaired");
        let f2 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("cursor_expired");
        assert_eq!(f1["type"], kind::RULES_REPAIRED);
        assert_eq!(f1["data"]["set_incarnations"][sets::PICKET4], inc2);
        assert_eq!(f2["type"], kind::ERROR);
        assert_eq!(f2["id"], 21);
        assert_eq!(f2["data"]["code"], error_code::CURSOR_EXPIRED);

        // 2B. Whole-frame write on WRITABLE socket — `try_write` wins `write_order` before repair:
        //     genuine pre-recreation dump enters socket first; subsequent recreation happens-after
        //     and immediately evicts the cursor if observed in `finish_dump_guard`.
        let reply_2b = make_test_pinned_reply(&srv, 22, inc2, false);
        let mut state_2b = DumpWriteState {
            out: encode_frame(reply_2b.payload).unwrap(),
            written: 0,
            dump_guard: reply_2b.dump_guard,
            req_id: Some(22),
            set_inc: Some((sets::PICKET4, inc2)),
        };
        srv.write_dump_reply(
            &mut wr,
            Some(&mailbox),
            None,
            Instant::now() + Duration::from_secs(3),
            &mut state_2b,
        )
        .await
        .expect("whole-frame write winning write_order succeeds");
        let inc3 = shared.bump_set_incarnation(sets::PICKET4);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket4".into()],
            gap_ms: 8,
            recreated_sets: vec![sets::PICKET4.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET4.into(), inc3)]),
        });
        srv.finish_dump_guard(&mut state_2b, true);
        assert_eq!(
            srv.dumps.lock().unwrap().bytes(),
            0,
            "post-write incarnation check must evict cursor immediately"
        );
        srv.write_events(&mut wr, &mailbox).await.unwrap();
        let g1 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("pre-recreation dump");
        let g2 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("subsequent repair");
        assert_eq!(g1["type"], kind::DUMP);
        assert_eq!(g1["id"], 22);
        assert_eq!(g1["data"]["set_incarnation"], inc2);
        assert_eq!(g2["type"], kind::RULES_REPAIRED);
        assert_eq!(g2["data"]["set_incarnations"][sets::PICKET4], inc3);

        // 3A. Last-partial-frame write on WRITABLE socket — recreation wins `write_order` right
        //     before the final 16 bytes: stream aborts mid-frame, cursor evicted, peer gets EOF.
        let (sock_s3a, mut cli3a) = UnixStream::pair().unwrap();
        let (_rd3a, mut wr3a) = sock_s3a.into_split();
        let reply_3a = make_test_pinned_reply(&srv, 23, inc3, false);
        let out_3a = encode_frame(reply_3a.payload).unwrap();
        let split_3a = out_3a.len() - 16;
        wr3a.write_all(&out_3a[..split_3a]).await.unwrap();
        let mut state_3a = DumpWriteState {
            out: out_3a,
            written: split_3a,
            dump_guard: reply_3a.dump_guard,
            req_id: Some(23),
            set_inc: Some((sets::PICKET4, inc3)),
        };
        let inc4 = shared.bump_set_incarnation(sets::PICKET4);
        let res_3a = srv
            .write_dump_reply(
                &mut wr3a,
                Some(&mailbox),
                None,
                Instant::now() + Duration::from_secs(3),
                &mut state_3a,
            )
            .await;
        assert_eq!(res_3a.unwrap_err(), "set recreated during partial dump write");
        assert_eq!(
            state_3a.written, split_3a,
            "final 16 bytes must never enter socket"
        );
        assert_eq!(srv.dumps.lock().unwrap().bytes(), 0);
        drop(wr3a);
        let mut rbuf3a = BytesMut::new();
        assert!(recv_test_frame(&mut cli3a, &mut rbuf3a).await.is_none());

        // 3B. Last-partial-frame write on WRITABLE socket — final 16 bytes win `write_order`
        //     before recreation: frame completes cleanly and subsequent recreation evicts cursor.
        let (sock_s3b, mut cli3b) = UnixStream::pair().unwrap();
        let (_rd3b, mut wr3b) = sock_s3b.into_split();
        let reply_3b = make_test_pinned_reply(&srv, 24, inc4, false);
        let out_3b = encode_frame(reply_3b.payload).unwrap();
        let split_3b = out_3b.len() - 16;
        wr3b.write_all(&out_3b[..split_3b]).await.unwrap();
        let mut state_3b = DumpWriteState {
            out: out_3b,
            written: split_3b,
            dump_guard: reply_3b.dump_guard,
            req_id: Some(24),
            set_inc: Some((sets::PICKET4, inc4)),
        };
        srv.write_dump_reply(
            &mut wr3b,
            Some(&mailbox),
            None,
            Instant::now() + Duration::from_secs(3),
            &mut state_3b,
        )
        .await
        .expect("final partial chunk winning write_order completes cleanly");
        let inc5 = shared.bump_set_incarnation(sets::PICKET4);
        srv.finish_dump_guard(&mut state_3b, true);
        assert_eq!(srv.dumps.lock().unwrap().bytes(), 0);
        let mut rbuf3b = BytesMut::new();
        let h1 = recv_test_frame(&mut cli3b, &mut rbuf3b)
            .await
            .expect("completed frame");
        assert_eq!(h1["type"], kind::DUMP);
        assert_eq!(h1["id"], 24);
        assert_eq!(h1["data"]["set_incarnation"], inc4);

        // 4. `no_set` reply from `handle` preserves `set_incarnation` on `DumpReplyOrder` and wire:
        //    Order A (recreation wins) replaces `no_set` with `rules_repaired` + `cursor_expired`;
        //    Order B (`no_set` wins) delivers `no_set` carrying observed `set_incarnation`.
        b.destroy_behind_back(sets::PICKET4);
        let mut mb_opt = Some(Arc::clone(&mailbox));
        let noset_a = srv
            .handle(
                0,
                br#"{"type":"dump","id":25,"data":{"set":"picket4","limit":10}}"#,
                &mut mb_opt,
            )
            .await;
        assert_eq!(
            noset_a.dump_order.as_ref().and_then(|o| o.set_inc),
            Some((sets::PICKET4, inc5))
        );
        let inc6 = shared.bump_set_incarnation(sets::PICKET4);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket4".into()],
            gap_ms: 9,
            recreated_sets: vec![sets::PICKET4.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET4.into(), inc6)]),
        });
        srv.write_reply(&mut wr, Some(&mailbox), None, noset_a)
            .await
            .unwrap();
        let n1 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("repair before expired");
        let n2 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("cursor_expired");
        assert_eq!(n1["type"], kind::RULES_REPAIRED);
        assert_eq!(n1["data"]["set_incarnations"][sets::PICKET4], inc6);
        assert_eq!(n2["type"], kind::ERROR);
        assert_eq!(n2["id"], 25);
        assert_eq!(n2["data"]["code"], error_code::CURSOR_EXPIRED);

        let noset_b = srv
            .handle(
                0,
                br#"{"type":"dump","id":26,"data":{"set":"picket4","limit":10}}"#,
                &mut mb_opt,
            )
            .await;
        srv.write_reply(&mut wr, Some(&mailbox), None, noset_b)
            .await
            .unwrap();
        let n3 = recv_test_frame(&mut cli, &mut rbuf)
            .await
            .expect("no_set with incarnation");
        assert_eq!(n3["type"], kind::ERROR);
        assert_eq!(n3["id"], 26);
        assert_eq!(n3["data"]["code"], error_code::NO_SET);
        assert_eq!(n3["data"]["set_incarnation"], inc6);
        shared.unsubscribe(&mailbox);
    }

    #[tokio::test]
    async fn write_dump_reply_aborts_immediately_on_shutdown_across_zero_partial_and_repair_flush() {
        use std::collections::BTreeMap;

        use picket_api::helper::RulesRepaired;

        let (_b, shared, srv) = setup_dump_test_server();
        let inc = shared.set_incarnation(sets::PICKET4);
        let mailbox = shared.subscribe();

        // 1. Shutdown while blocked at 0 bytes written on nonwritable socket aborts immediately
        //    and evicts the pinned cursor.
        let (sock_s1, _cli1) = UnixStream::pair().unwrap();
        let (_rd1, mut wr1) = sock_s1.into_split();
        fill_test_send_buf(&wr1);
        let reply1 = make_test_pinned_reply(&srv, 31, inc, false);
        assert!(srv.dumps.lock().unwrap().bytes() > 0);
        let (stop_tx1, mut stop_rx1) = watch::channel(false);
        let srv1 = Arc::clone(&srv);
        let mb1 = Arc::clone(&mailbox);
        let task1 = tokio::spawn(async move {
            srv1.write_reply(&mut wr1, Some(&mb1), Some(&mut stop_rx1), reply1)
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task1.is_finished());
        stop_tx1.send(true).unwrap();
        let res1 = timeout(Duration::from_millis(250), task1)
            .await
            .expect("shutdown must abort 0-byte dump write promptly")
            .unwrap();
        assert!(res1.is_err());
        assert_eq!(srv.dumps.lock().unwrap().bytes(), 0);

        // 2. Shutdown while blocked mid-partial-write aborts promptly, evicts pinned cursor,
        //    and closes stream before stale frame can complete.
        let (sock_s2, mut cli2) = UnixStream::pair().unwrap();
        rustix::net::sockopt::set_socket_send_buffer_size(&sock_s2, 16_384).unwrap();
        let (_rd2, mut wr2) = sock_s2.into_split();
        let reply2 = make_test_pinned_reply(&srv, 32, inc, true);
        let (stop_tx2, mut stop_rx2) = watch::channel(false);
        let srv2 = Arc::clone(&srv);
        let mb2 = Arc::clone(&mailbox);
        let task2 = tokio::spawn(async move {
            srv2.write_reply(&mut wr2, Some(&mb2), Some(&mut stop_rx2), reply2)
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!task2.is_finished());
        stop_tx2.send(true).unwrap();
        let res2 = timeout(Duration::from_millis(250), task2)
            .await
            .expect("shutdown must abort partial dump write promptly")
            .unwrap();
        assert!(res2.is_err());
        assert_eq!(srv.dumps.lock().unwrap().bytes(), 0);
        let mut rbuf2 = BytesMut::new();
        assert!(recv_test_frame(&mut cli2, &mut rbuf2).await.is_none());

        // 3. Shutdown while blocked flushing a pending `rules_repaired` ahead of a dump frame
        //    aborts promptly and evicts the pinned cursor.
        let (sock_s3, _cli3) = UnixStream::pair().unwrap();
        let (_rd3, mut wr3) = sock_s3.into_split();
        fill_test_send_buf(&wr3);
        let reply3 = make_test_pinned_reply(&srv, 33, inc, false);
        let p6_inc = shared.bump_set_incarnation(sets::PICKET6);
        shared.publish_repaired(&RulesRepaired {
            missing: vec!["set:picket6".into()],
            gap_ms: 5,
            recreated_sets: vec![sets::PICKET6.into()],
            set_incarnations: BTreeMap::from([(sets::PICKET6.into(), p6_inc)]),
        });
        let (stop_tx3, mut stop_rx3) = watch::channel(false);
        let srv3 = Arc::clone(&srv);
        let mb3 = Arc::clone(&mailbox);
        let task3 = tokio::spawn(async move {
            srv3.write_reply(&mut wr3, Some(&mb3), Some(&mut stop_rx3), reply3)
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task3.is_finished());
        stop_tx3.send(true).unwrap();
        let res3 = timeout(Duration::from_millis(250), task3)
            .await
            .expect("shutdown must abort blocked repair flush promptly")
            .unwrap();
        assert!(res3.is_err());
        assert_eq!(srv.dumps.lock().unwrap().bytes(), 0);
        shared.unsubscribe(&mailbox);
    }
}
