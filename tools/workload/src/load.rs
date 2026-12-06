//! The DNS load: an open-loop generator at a fixed rate (queries go out on schedule whether or
//! not earlier ones were answered, so a slow edge shows up as latency rather than as fewer
//! queries: no coordinated omission), a closed-loop generator that keeps a fixed number of
//! queries outstanding (the throughput ceiling), and single probes.
//!
//! Latency runs from the moment a query is handed to the socket to the moment `recv` returns
//! its reply. The generators run on plain threads, not on the async runtime: the sender sleeps
//! to each query's scheduled time and each client socket has a blocking receiver thread, so a
//! reply is stamped without waiting for a runtime wake-up. How far the sender still fell behind
//! its schedule is recorded separately ([`Sample::lag_us`]): on a loaded machine its sleeps
//! overshoot, which is the harness's delay, not the edge's. The control load ([`Echo`]) measures
//! what remains of the harness's own share: the same generator against a responder that answers
//! at once.
//!
//! Queries come from `clients` sockets bound to distinct loopback addresses (127.0.0.2, …), so
//! the edge sees that many clients, as its per-source limits would on a LAN.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::dns::{self, Outcome};
use crate::feedgen::{self, Inputs, Rng};
use crate::procstat;

/// A query older than this without a reply counts as a timeout.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// What a query asks for, and so what it should get.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A hot-tier block.
    HotBlock,
    /// A cold-tier block (a page read on the edge).
    ColdBlock,
    /// A name an allow-bundle exception covers.
    Exception,
    /// A repeated allowed name (a cache hit once cached).
    Popular,
    /// A new allowed name (a cache miss: forwarded upstream).
    Miss,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::HotBlock,
        Kind::ColdBlock,
        Kind::Exception,
        Kind::Popular,
        Kind::Miss,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::HotBlock => "hot_block",
            Kind::ColdBlock => "cold_block",
            Kind::Exception => "exception",
            Kind::Popular => "popular",
            Kind::Miss => "miss",
        }
    }

    pub fn expects_block(self) -> bool {
        matches!(self, Kind::HotBlock | Kind::ColdBlock)
    }
}

/// The query mix: each kind's share (they need not sum to 1) and the query types.
#[derive(Clone, Debug, Serialize)]
pub struct Mix {
    pub hot_block: f64,
    pub cold_block: f64,
    pub exception: f64,
    pub popular: f64,
    pub miss: f64,
    /// Zipf exponent over the popular names.
    pub popular_zipf_s: f64,
    /// Shares of A, AAAA and HTTPS queries.
    pub qtypes: [(u16, f64); 3],
}

impl Default for Mix {
    fn default() -> Self {
        Self {
            hot_block: 0.15,
            cold_block: 0.05,
            exception: 0.02,
            popular: 0.58,
            miss: 0.20,
            popular_zipf_s: 1.0,
            qtypes: [
                (dns::TYPE_A, 0.75),
                (dns::TYPE_AAAA, 0.20),
                (dns::TYPE_HTTPS, 0.05),
            ],
        }
    }
}

/// Picks queries by [`Mix`] from the run's name sets.
pub struct QueryGen {
    rng: Rng,
    mix: Mix,
    hot: Arc<Vec<String>>,
    cold: Arc<Vec<String>>,
    exceptions: Arc<Vec<String>>,
    popular: Arc<Vec<String>>,
    /// The popular names' cumulative Zipf weights.
    popular_cdf: Arc<Vec<f64>>,
    rules: Arc<HashSet<String>>,
}

impl QueryGen {
    pub fn new(inputs: &Inputs, mix: &Mix, seed: u64, stream: &str) -> Self {
        let n = inputs.popular.len().max(1);
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0.0;
        for k in 1..=n {
            acc += 1.0 / (k as f64).powf(mix.popular_zipf_s);
            cdf.push(acc);
        }
        for c in &mut cdf {
            *c /= acc;
        }
        Self {
            rng: Rng::stream(seed, stream),
            mix: mix.clone(),
            hot: Arc::new(inputs.hot_blocked.clone()),
            cold: Arc::new(inputs.cold_blocked.clone()),
            exceptions: Arc::new(inputs.allow.names.clone()),
            popular: Arc::new(inputs.popular.clone()),
            popular_cdf: Arc::new(cdf),
            rules: Arc::new(inputs.rule_names.clone()),
        }
    }

    /// Another generator over the same sets with its own random stream.
    pub fn fork(&self, seed: u64, stream: &str) -> Self {
        Self {
            rng: Rng::stream(seed, stream),
            mix: self.mix.clone(),
            hot: self.hot.clone(),
            cold: self.cold.clone(),
            exceptions: self.exceptions.clone(),
            popular: self.popular.clone(),
            popular_cdf: self.popular_cdf.clone(),
            rules: self.rules.clone(),
        }
    }

    fn kind(&mut self) -> Kind {
        let m = &self.mix;
        let total = m.hot_block + m.cold_block + m.exception + m.popular + m.miss;
        let mut x = self.rng.unit() * total;
        for (k, w) in [
            (Kind::HotBlock, m.hot_block),
            (Kind::ColdBlock, m.cold_block),
            (Kind::Exception, m.exception),
            (Kind::Popular, m.popular),
        ] {
            if x < w {
                return k;
            }
            x -= w;
        }
        Kind::Miss
    }

    fn qtype(&mut self) -> u16 {
        let total: f64 = self.mix.qtypes.iter().map(|(_, w)| w).sum();
        let mut x = self.rng.unit() * total;
        for (t, w) in self.mix.qtypes {
            if x < w {
                return t;
            }
            x -= w;
        }
        dns::TYPE_A
    }

    fn pick(&mut self, v: &[String]) -> String {
        v.get(self.rng.below(v.len())).cloned().unwrap_or_default()
    }

    /// The next query: its kind, name and type.
    pub fn next(&mut self) -> (Kind, String, u16) {
        let kind = self.kind();
        let qtype = self.qtype();
        let name = match kind {
            Kind::HotBlock => self.pick(&self.hot.clone()),
            Kind::ColdBlock => self.pick(&self.cold.clone()),
            Kind::Exception => self.pick(&self.exceptions.clone()),
            Kind::Popular => {
                let u = self.rng.unit();
                let i = self.popular_cdf.partition_point(|c| *c < u);
                self.popular.get(i).cloned().unwrap_or_default()
            }
            Kind::Miss => loop {
                let base = feedgen::name(&mut self.rng);
                let n = format!("q{:x}.{base}", self.rng.next_u64() & 0xff_ffff);
                if !feedgen::covered(&n, &self.rules) {
                    break n;
                }
            },
        };
        (kind, name, qtype)
    }
}

/// One answered or timed-out query.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    /// Scheduled send time, milliseconds since the load began.
    pub at_ms: u32,
    /// Microseconds from the send to the reply (`u32::MAX` for a timeout).
    pub latency_us: u32,
    /// Microseconds the send came after its scheduled time (0 for the closed loop).
    pub lag_us: u32,
    pub kind: Kind,
    pub outcome: Outcome,
}

impl Sample {
    /// The outcome is the one its kind should get.
    pub fn as_expected(&self) -> bool {
        match self.outcome {
            Outcome::Blocked => self.kind.expects_block(),
            Outcome::NoError => !self.kind.expects_block(),
            _ => false,
        }
    }
}

/// The samples one load produced and what it sent.
#[derive(Default)]
pub struct Recorded {
    pub samples: Vec<Sample>,
    pub sent: u64,
    pub send_errors: u64,
    /// Seconds the load ran.
    pub secs: f64,
}

/// A client socket with its query ids. The ids continue from one load to the next on the same
/// socket, so a late reply to an earlier load's query can't pass for a reply to the next one's.
pub struct ClientSock {
    sock: UdpSocket,
    next_id: AtomicU16,
}

impl ClientSock {
    fn id(&self) -> u16 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn ids_allocated(&self) -> u16 {
        self.next_id.load(Ordering::Relaxed).wrapping_sub(1)
    }
}

/// Binds `n` sockets on 127.0.0.2… (127.0.0.1 where an address doesn't bind).
pub fn bind_clients(n: usize, first: u8) -> anyhow::Result<Vec<Arc<ClientSock>>> {
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        let last = u8::try_from((usize::from(first) + i) % 250 + 2).unwrap_or(2);
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, last));
        let sock = match UdpSocket::bind(SocketAddr::new(ip, 0)) {
            Ok(s) => s,
            Err(_) => UdpSocket::bind("127.0.0.1:0")?,
        };
        v.push(Arc::new(ClientSock {
            sock,
            next_id: AtomicU16::new(1),
        }));
    }
    Ok(v)
}

/// A query sent and not yet answered.
struct Pending {
    sent: Instant,
    at_ms: u32,
    lag_us: u32,
    kind: Kind,
}

impl Pending {
    fn timed_out(&self) -> Sample {
        Sample {
            at_ms: self.at_ms,
            latency_us: u32::MAX,
            lag_us: self.lag_us,
            kind: self.kind,
            outcome: Outcome::Timeout,
        }
    }
}

/// One client's outstanding queries and the samples its replies made.
#[derive(Default)]
struct Book {
    pending: Mutex<HashMap<u16, Pending>>,
    samples: Mutex<Vec<Sample>>,
}

impl Book {
    fn pending(&self) -> std::sync::MutexGuard<'_, HashMap<u16, Pending>> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn push(&self, s: Sample) {
        self.samples.lock().unwrap_or_else(|p| p.into_inner()).push(s);
    }

    /// Moves queries older than [`TIMEOUT`] to the samples as timeouts.
    fn expire(&self, now: Instant) {
        let old: Vec<Pending> = {
            let mut g = self.pending();
            let ids: Vec<u16> = g
                .iter()
                .filter(|(_, p)| now.saturating_duration_since(p.sent) > TIMEOUT)
                .map(|(id, _)| *id)
                .collect();
            ids.iter().filter_map(|id| g.remove(id)).collect()
        };
        for p in old {
            self.push(p.timed_out());
        }
    }
}

fn micros(d: Duration) -> u32 {
    u32::try_from(d.as_micros()).unwrap_or(u32::MAX)
}

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// Sleeps until `deadline`, returning `true` if `abort` is set first. When `abort` is `None` (or
/// remains `false`), behaves like a plain sleep to `deadline` with no extra wake-ups for waits
/// within a 50 ms slice.
fn sleep_until_or_abort(deadline: Instant, abort: Option<&AtomicBool>) -> bool {
    const SLICE: Duration = Duration::from_millis(50);
    let Some(abort) = abort else {
        if let Some(left) = deadline.checked_duration_since(Instant::now()) {
            std::thread::sleep(left);
        }
        return false;
    };
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if abort.load(Ordering::Relaxed) {
            return true;
        }
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(SLICE));
    }
    abort.load(Ordering::Relaxed)
}

/// Sends `rate` queries a second to `target` for `secs` (open loop), then waits up to
/// [`TIMEOUT`] for the last replies. Blocking: the sender is the calling thread, and each
/// client socket has a receiver thread of its own that stamps a reply as soon as `recv`
/// returns it, so neither waits for an async runtime's wake-up. `stop` ends the sending early.
#[cfg(test)]
pub fn open_loop(
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    rate: f64,
    secs: f64,
    stop: Option<&AtomicBool>,
) -> Recorded {
    open_loop_abortable(target, socks, qgen, rate, secs, stop, None)
}

/// Like [`open_loop`], with an optional `abort` flag for error/cancellation exits: `stop` takes
/// effect only at iteration boundaries and still drains replies for [`TIMEOUT`], whereas `abort`
/// interrupts long pacing waits and skips the reply drain.
pub fn open_loop_abortable(
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    mut qgen: QueryGen,
    rate: f64,
    secs: f64,
    stop: Option<&AtomicBool>,
    abort: Option<&AtomicBool>,
) -> Recorded {
    let books: Vec<Book> = socks.iter().map(|_| Book::default()).collect();
    let done = AtomicBool::new(false);
    let start = Instant::now();
    let end = start + Duration::from_secs_f64(secs.max(0.0));
    let rate = rate.max(0.001);
    let mut sent: u64 = 0;
    let mut send_errors: u64 = 0;
    let mut secs_ran = 0.0;
    std::thread::scope(|sc| {
        for (c, b) in socks.iter().zip(&books) {
            let done = &done;
            sc.spawn(move || receive(c, b, done));
        }
        let mut rr = 0usize;
        loop {
            let sched = start + Duration::from_secs_f64(procstat::to_f64(sent) / rate);
            if sched >= end
                || stop.is_some_and(|s| s.load(Ordering::Relaxed))
                || abort.is_some_and(|a| a.load(Ordering::Relaxed))
            {
                break;
            }
            // Built before the wait, so only the send itself is on the clock.
            let (kind, name, qtype) = qgen.next();
            let i = rr % socks.len().max(1);
            rr += 1;
            let (Some(c), Some(b)) = (socks.get(i), books.get(i)) else {
                break;
            };
            let id = c.id();
            let msg = dns::query(id, &name, qtype);
            if sleep_until_or_abort(sched, abort) {
                break;
            }
            let now = Instant::now();
            let p = Pending {
                sent: now,
                at_ms: millis(sched.duration_since(start)),
                lag_us: micros(now.saturating_duration_since(sched)),
                kind,
            };
            // An id still waiting from 65,536 queries ago on this socket: it timed out.
            if let Some(old) = b.pending().insert(id, p) {
                b.push(old.timed_out());
            }
            if c.sock.send_to(&msg, target).is_err() {
                send_errors += 1;
                b.pending().remove(&id);
            }
            sent += 1;
        }
        secs_ran = start.elapsed().as_secs_f64();
        // The last replies; whatever is still outstanding then is a timeout.
        let _ = sleep_until_or_abort(Instant::now() + TIMEOUT, abort);
        done.store(true, Ordering::Relaxed);
    });
    let mut samples = Vec::with_capacity(usize::try_from(sent).unwrap_or(0));
    for b in &books {
        samples.append(&mut b.samples.lock().unwrap_or_else(|p| p.into_inner()));
        for (_, p) in b.pending().drain() {
            samples.push(p.timed_out());
        }
    }
    samples.sort_by_key(|s| s.at_ms);
    Recorded {
        samples,
        sent,
        send_errors,
        secs: secs_ran,
    }
}

/// One client socket's receiver: stamps each reply when `recv` returns it and expires queries
/// past [`TIMEOUT`] as it goes, until `done`.
fn receive(c: &ClientSock, b: &Book, done: &AtomicBool) {
    let _ = c.sock.set_read_timeout(Some(Duration::from_millis(50)));
    let mut buf = [0u8; 4096];
    let mut swept = Instant::now();
    while !done.load(Ordering::Relaxed) {
        if let Ok((n, _)) = c.sock.recv_from(&mut buf) {
            let now = Instant::now();
            if let Some((id, outcome)) = buf.get(..n).and_then(dns::classify) {
                let p = b.pending().remove(&id);
                if let Some(p) = p {
                    let lat = now.saturating_duration_since(p.sent);
                    b.push(if lat > TIMEOUT {
                        p.timed_out()
                    } else {
                        Sample {
                            at_ms: p.at_ms,
                            latency_us: micros(lat),
                            lag_us: p.lag_us,
                            kind: p.kind,
                            outcome,
                        }
                    });
                }
            }
        }
        let now = Instant::now();
        if now.duration_since(swept) >= Duration::from_millis(100) {
            b.expire(now);
            swept = now;
        }
    }
}

/// Keeps one query outstanding per socket for `secs` (closed loop): each socket's thread sends
/// its next query as soon as the previous one is answered or times out. Blocking.
/// Closed-loop load: `socks.len()` worker threads, each sending one query at a time for `secs`.
#[cfg(test)]
pub fn closed_loop(
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: &QueryGen,
    seed: u64,
    secs: f64,
) -> Recorded {
    closed_loop_abortable(target, socks, qgen, seed, secs, None)
}

/// Like [`closed_loop`], with an optional `abort` flag so future cancellation stops every worker
/// thread promptly instead of waiting for `secs` or `TIMEOUT` to expire.
pub fn closed_loop_abortable(
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: &QueryGen,
    seed: u64,
    secs: f64,
    abort: Option<&AtomicBool>,
) -> Recorded {
    let start = Instant::now();
    let end = start + Duration::from_secs_f64(secs.max(0.0));
    let aborted = || abort.is_some_and(|a| a.load(Ordering::Relaxed));
    let parts: Vec<(Vec<Sample>, u64, u64)> = std::thread::scope(|sc| {
        let workers: Vec<_> = socks
            .iter()
            .enumerate()
            .map(|(w, c)| {
                let mut g = qgen.fork(seed, &format!("closed-{w}"));
                sc.spawn(move || {
                    let mut out = Vec::new();
                    let (mut sent, mut errors) = (0u64, 0u64);
                    let mut buf = [0u8; 4096];
                    while Instant::now() < end && !aborted() {
                        let (kind, name, qtype) = g.next();
                        let id = c.id();
                        let msg = dns::query(id, &name, qtype);
                        let t = Instant::now();
                        sent += 1;
                        if c.sock.send_to(&msg, target).is_err() {
                            errors += 1;
                            continue;
                        }
                        let deadline = t + TIMEOUT;
                        let outcome = loop {
                            if aborted() {
                                break None;
                            }
                            let left = deadline.saturating_duration_since(Instant::now());
                            if left.is_zero() {
                                break None;
                            }
                            let _ = c.sock.set_read_timeout(Some(left.min(Duration::from_millis(50))));
                            match c.sock.recv_from(&mut buf) {
                                Ok((n, _)) => match buf.get(..n).and_then(dns::classify) {
                                    Some((rid, o)) if rid == id => break Some((o, Instant::now())),
                                    _ => {}
                                },
                                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                                    if Instant::now() >= deadline {
                                        break None;
                                    }
                                }
                                Err(_) => {}
                            }
                        };
                        if aborted() {
                            break;
                        }
                        let (latency_us, outcome) = match outcome {
                            Some((o, at)) => (micros(at.saturating_duration_since(t)), o),
                            None => (u32::MAX, Outcome::Timeout),
                        };
                        out.push(Sample {
                            at_ms: millis(t.duration_since(start)),
                            latency_us,
                            lag_us: 0,
                            kind,
                            outcome,
                        });
                    }
                    (out, sent, errors)
                })
            })
            .collect();
        workers.into_iter().filter_map(|w| w.join().ok()).collect()
    });
    let mut rec = Recorded::default();
    for (mut s, sent, errors) in parts {
        rec.samples.append(&mut s);
        rec.sent += sent;
        rec.send_errors += errors;
    }
    rec.secs = start.elapsed().as_secs_f64();
    rec.samples.sort_by_key(|s| s.at_ms);
    rec
}

/// A UDP responder on 127.0.0.1 that answers every query at once, on a thread of its own:
/// NOERROR with the question echoed and no records. The control load runs against it, so its
/// latency is the harness's own floor (generator, receivers and the loopback) with no edge in
/// the path.
pub struct Echo {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Echo {
    pub fn start() -> anyhow::Result<Self> {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.set_read_timeout(Some(Duration::from_millis(50)))?;
        let addr = sock.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let thread = std::thread::Builder::new().name("echo".into()).spawn(move || {
            let mut buf = [0u8; 4096];
            while !s2.load(Ordering::Relaxed) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                if n < 12 {
                    continue;
                }
                // QR set, RCODE 0: the query itself is the reply.
                buf[2] |= 0x80;
                buf[3] &= 0xf0;
                let _ = sock.send_to(&buf[..n], from);
            }
        })?;
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// One query and its outcome (a probe: `None` on timeout).
pub async fn probe(
    sock: &tokio::net::UdpSocket,
    target: SocketAddr,
    name: &str,
    qtype: u16,
    id: u16,
) -> Option<Outcome> {
    if sock.send_to(&dns::query(id, name, qtype), target).await.is_err() {
        return None;
    }
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    loop {
        match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Err(_) => return None,
            Ok(Err(_)) => return None,
            Ok(Ok((n, _))) => {
                if let Some((rid, o)) = buf.get(..n).and_then(dns::classify)
                    && rid == id
                {
                    return Some(o);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qgen() -> QueryGen {
        let inputs = feedgen::generate(1, 50, 50, 10, 20, 10);
        QueryGen::new(&inputs, &Mix::default(), 1, "test")
    }

    #[test]
    fn the_open_loop_against_the_echo_answers_everything() {
        let echo = Echo::start().unwrap();
        let socks = bind_clients(2, 0).unwrap();
        let r = open_loop(echo.addr, &socks, qgen(), 200.0, 0.5, None);
        assert!(r.sent >= 90, "{}", r.sent);
        assert_eq!(r.samples.len() as u64, r.sent);
        assert!(r.samples.iter().all(|s| s.outcome == Outcome::NoError));
        // The next load on the same sockets carries on with fresh ids.
        let id = socks[0].next_id.load(Ordering::Relaxed);
        assert!(id > 40, "{id}");
    }

    #[test]
    fn an_unanswered_query_times_out() {
        // A bound socket that never answers.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socks = bind_clients(1, 0).unwrap();
        let r = open_loop(silent.local_addr().unwrap(), &socks, qgen(), 20.0, 0.2, None);
        assert!(r.sent > 0);
        assert!(
            r.samples
                .iter()
                .all(|s| s.outcome == Outcome::Timeout && s.latency_us == u32::MAX)
        );
    }

    #[test]
    fn the_closed_loop_keeps_queries_outstanding() {
        let echo = Echo::start().unwrap();
        let socks = bind_clients(2, 10).unwrap();
        let r = closed_loop(echo.addr, &socks, &qgen(), 1, 0.3);
        assert!(r.sent > 10, "{}", r.sent);
        assert!(r.samples.iter().all(|s| s.outcome == Outcome::NoError));
    }

    #[test]
    fn low_rate_abort_interrupts_long_pacing_wait() {
        // At 0.001 q/s query 2 is scheduled 1000 s after query 1; abort must interrupt that wait.
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let addr = responder.local_addr().unwrap();
        let socks = bind_clients(1, 20).unwrap();
        let sock_obs = socks[0].clone();
        let stop = Arc::new(AtomicBool::new(false));
        let abort = Arc::new(AtomicBool::new(false));
        let (stop_w, abort_w) = (stop.clone(), abort.clone());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rec = open_loop_abortable(addr, &socks, qgen(), 0.001, 1500.0, Some(&stop_w), Some(&abort_w));
            let _ = done_tx.send(rec);
        });

        let mut buf = [0u8; 4096];
        responder.recv_from(&mut buf).expect("first query not received");
        let deadline = Instant::now() + Duration::from_secs(5);
        while sock_obs.ids_allocated() < 2 {
            assert!(Instant::now() < deadline, "query 2 was not scheduled");
            std::thread::sleep(Duration::from_millis(5));
        }

        abort.store(true, Ordering::Relaxed);
        let rec = done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("abort did not interrupt the 1000 s pacing wait");
        assert_eq!(rec.sent, 1);
    }
}
