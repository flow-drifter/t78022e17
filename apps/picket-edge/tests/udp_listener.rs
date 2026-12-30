//! What the UDP listener costs per query (#155; decision record 0090), measured through a real
//! listener: an edge started in process with its `dns` listener bound on loopback, and clients
//! on plain threads sending datagrams to it from sockets of their own. `alloc.rs` counts the
//! pipeline alone (`serve_with`, polled once); this counts the whole serving path, the receive
//! loop, buffers, the task a query may run in and the send included.
//!
//! - **Allocations** (a check): allocation operations (allocations plus reallocations, as in
//!   `alloc.rs`) per query, for a cache hit the log leaves out and a block reply, which is always
//!   logged, counted by the process's allocator over a batch of [`BATCH`] closed-loop queries (one
//!   in flight), the least of [`ROUNDS`] batches. The client allocates nothing while it sends and receives, so what is
//!   counted is the edge's. Every test in this binary takes [`ALLOC_LOCK`] so sibling tests cannot
//!   allocate concurrently under `cargo test`. The edge's tunable background work (the shipper's
//!   1 s tick, the watchdog's test query) is moved out to once an hour ([`bench`]). What is left
//!   comes in bursts 5 to 10 s apart, so only a batch that overlaps one counts it (a batch takes a
//!   fraction of a second, a few seconds on a loaded debug run), and the least of the rounds
//!   leaves it out unless every batch overlaps one.
//! - **Measurements** (run by hand on a release build; decision record 0090 has the figures and
//!   the method): CPU and wall time per 100,000 queries with several clients, one at a time or
//!   flooding with several in flight (one client floods one socket); the latency of cache hits
//!   while slow queries (an upstream that answers after 20 ms) are in flight, and of slow
//!   queries while a client floods cache hits. `PICKET_INLINE_RUNS` (say `0,4`) runs them for
//!   each listed `udp_inline_run`, 0 being every query in a task of its own as before #155.
//!   `cargo test --release -p picket-edge --test udp_listener -- --ignored --nocapture
//!   --test-threads 1`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    clippy::cast_precision_loss,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod dnsh;

use std::alloc::System;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

use picket_edge::dns::cache::{Entry, KeyRef};
use picket_edge::dns::listeners::udp::INLINE_RUN;
use picket_edge::edge::Edge;
use picket_edge::hooks::{Activation, ActivationTarget, Activator};
use picket_rules::matcher::BundlePurpose;
use picket_wire::{AnswerLimits, CacheValue, SentQuery};
use std::sync::PoisonError;

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// Serialises tests in this binary so process-wide allocation measurements count only the test
/// under measurement (the workspace forbids `unsafe`, so a custom per-thread `GlobalAlloc` cannot
/// be written here).
static ALLOC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    ALLOC_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Batches counted per fixture; the least is taken.
const ROUNDS: usize = 7;
/// Queries per counted batch.
const BATCH: u32 = 2_000;
/// The most allocation operations one query may take through the listener, decoding included,
/// when the receive loop serves it: a query ready at once allocates nothing (#155), and this
/// leaves room only for background work landing in a batch (under 1 operation per 100 queries;
/// decision record 0090 has the counts).
const LISTENER_CEILING: f64 = 0.01;
/// The same for a block reply, whose log record allocates: measured at 31.05, plus about 5 %
/// rounded up, as `alloc.rs` allows it.
const LISTENER_BLOCK_CEILING: f64 = 33.0;
/// Batches counted of the block reply: with the queries before them, fewer records than the log
/// buffer takes of queries (9,500), as a full one drops the record and saves an allocation.
const BLOCK_ROUNDS: usize = 4;

/// An edge with its `dns` listener bound.
struct Bench {
    rt: tokio::runtime::Runtime,
    running: Option<picket_edge::service::Running>,
    edge: Arc<Edge>,
    dns: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Bench {
    fn drop(&mut self) {
        if let Some(r) = self.running.take() {
            self.rt.block_on(r.shutdown());
        }
    }
}

/// Starts an edge on a runtime of `workers` threads, its profile logging at `log`, forwarding
/// to `upstream` (a port nothing answers on unless given), with a block bundle, generous device
/// limits and one cached answer (`www.example.com/A`). The UDP listener serves up to
/// `inline_run` datagrams on its receive loop since its socket last ran dry (0: every query in a
/// task of its own).
///
/// The background work whose period the edge lets tests set runs once an hour here, out of the
/// way of counted and timed batches: the log shipper's tick (every second by default, a few
/// allocations each) and the watchdog's test query (every 5 s, about 60). What is left allocates
/// at most every 5 to 10 s (the memory monitor, temporary-allow expiry).
fn bench(workers: usize, log: &str, upstream: Option<SocketAddr>, inline_run: u32) -> Bench {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("dev")).unwrap();
    std::fs::write(dir.path().join("dev/edge.json"), br#"{"updates_enabled": false}"#).unwrap();
    let up = upstream.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
    let mut t = picket_edge::service::Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        service: Some(false),
        firmware_file: dir.path().join("none"),
        dns: picket_edge::dns::DnsTuning {
            udp_inline_run: inline_run,
            watchdog_every: Duration::from_secs(3600),
            ..Default::default()
        },
        shipper: picket_edge::logs::shipper::Timings {
            tick: Duration::from_secs(3600),
            ..Default::default()
        },
        ..Default::default()
    };
    picket_edge::testkit::simulate(&mut t);
    let (running, edge, dns) = rt.block_on(async {
        let running = picket_edge::service::start(
            picket_edge::service::Options {
                config: Some(dir.path().join("dev/edge.json")),
                data_dir: Some(dir.path().join("dev/edge")),
                runtime_dir: dir.path().join("dev/run"),
            },
            t,
            |_| {},
        )
        .await
        .unwrap();
        let edge = Arc::clone(&running.edge);
        let cfg: picket_api::edge_config::EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"controller": {"generation": picket_edge::testkit::GENERATION}},
            "profiles": {"default": {"upstream_group": "g", "block": ["block-common"], "query_log": log}},
            "upstreams": {"up1": {"protocol": "udp", "ip": up.ip().to_string(), "port": up.port()}},
            "upstream_groups": {"g": {"upstreams": ["up1"]}},
            "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
            "limits": {"client_qps": 100_000, "client_inflight": 4096},
        }))
        .unwrap();
        let id = format!("{:064x}", 1);
        let t = ActivationTarget {
            object_id: id.clone(),
            config_version: id.clone(),
            config_hash: id,
            config: Arc::new(picket_edge::desired::Desired::from_policy(cfg)),
            config_changed: true,
            from_disk: false,
            attempt_id: None,
            cautious: false,
            canonical: None,
            assignment: None,
        };
        assert_eq!(
            picket_edge::dns::activation::DnsActivator
                .activate(&edge, &t)
                .await,
            Activation::Active
        );
        dnsh::set_bundles(
            &edge,
            vec![(
                "block-common",
                dnsh::bundle(
                    "block-common",
                    BundlePurpose::Block,
                    &["||ads.example.com^", "||tracker.example^"],
                ),
            )],
        );
        picket_edge::testkit::hold(
            &edge,
            picket_edge::testkit::assignment("default", vec![]),
            &t.config_version,
        );
        picket_edge::dns::listeners::reconcile(&edge, 0).await;
        let dns = *edge
            .dns
            .listeners
            .local_addrs("lan-dns")
            .first()
            .expect("the dns listener is bound");
        warm_cache(&edge);
        (running, edge, dns)
    });
    Bench {
        rt,
        running: Some(running),
        edge,
        dns,
        _dir: dir,
    }
}

/// Caches one checked upstream answer for www.example.com/A in the profile's group.
fn warm_cache(edge: &Edge) {
    let www = dnsh::Q::new("www.example.com", 1).bytes();
    let q = picket_wire::check_query(&www).unwrap();
    let answer = dnsh::answer(
        &www,
        &dnsh::Ans::records(vec![dnsh::a("www.example.com", "93.184.216.34", 300)]),
    );
    let sent = SentQuery {
        id: q.id,
        qname: q.qname().as_name(),
        qtype: 1,
        qclass: 1,
    };
    let scrubbed = picket_wire::check_answer(&answer, &sent, &AnswerLimits::default()).unwrap();
    let g = edge.dns.pool.group("g").unwrap();
    let key = KeyRef::new(q.qname().as_name(), 1, 1, false, false, "g", g.generation);
    edge.dns.resolver.cache.insert(
        key.to_owned(),
        Arc::new(Entry::new(
            CacheValue::new(scrubbed, SystemTime::now(), Instant::now()),
            "up1".into(),
            edge.dns.resolver.cache.epoch(),
        )),
    );
}

/// A client socket on its own loopback address (each address is a device of its own, with its
/// own limits), connected to the listener.
fn client(n: u8, to: SocketAddr) -> UdpSocket {
    let s = UdpSocket::bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, n), 0))).unwrap();
    s.connect(to).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// Sends `n` queries from `sock`, one at a time, each waiting for its reply, which must carry
/// `rcode`. Allocates nothing.
fn closed_loop(sock: &UdpSocket, msg: &mut [u8], n: u32, rcode: u8) {
    let mut buf = [0u8; 1500];
    for i in 0..n {
        msg[..2].copy_from_slice(&(i as u16).to_be_bytes());
        sock.send(msg).unwrap();
        loop {
            let len = sock.recv(&mut buf).expect("a reply");
            if len >= 12 && buf[..2] == msg[..2] {
                assert_eq!(buf[3] & 0x0f, rcode);
                break;
            }
        }
    }
}

/// Sends `n` queries from `sock` keeping up to `window` in flight; each reply must be NOERROR.
/// Allocates nothing.
fn windowed(sock: &UdpSocket, msg: &mut [u8], n: u32, window: u32) {
    let mut buf = [0u8; 1500];
    let (mut sent, mut got) = (0u32, 0u32);
    while got < n {
        while sent < n && sent - got < window {
            msg[..2].copy_from_slice(&(sent as u16).to_be_bytes());
            sock.send(msg).unwrap();
            sent += 1;
        }
        let len = sock.recv(&mut buf).expect("a reply");
        assert!(len >= 12 && buf[3] & 0x0f == 0);
        got += 1;
    }
}

/// Floods cache hits from `sock` with `window` in flight until `stop`, then collects the rest.
fn flood(sock: &UdpSocket, window: u32, stop: &std::sync::atomic::AtomicBool) {
    let mut msg = dnsh::Q::new("www.example.com", 1).bytes();
    let mut buf = [0u8; 1500];
    for _ in 0..window {
        sock.send(&msg).unwrap();
    }
    let mut i = 0u16;
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        sock.recv(&mut buf).expect("a reply");
        i = i.wrapping_add(1);
        msg[..2].copy_from_slice(&i.to_be_bytes());
        sock.send(&msg).unwrap();
    }
    sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    while sock.recv(&mut buf).is_ok() {}
}

/// The least count of allocation operations per query over `rounds` batches.
fn per_query(sock: &UdpSocket, msg: &mut [u8], rcode: u8, rounds: usize) -> f64 {
    closed_loop(sock, msg, 200, rcode);
    (0..rounds)
        .map(|_| {
            let reg = Region::new(GLOBAL);
            closed_loop(sock, msg, BATCH, rcode);
            let s = reg.change();
            (s.allocations + s.reallocations) as f64 / f64::from(BATCH)
        })
        .fold(f64::INFINITY, f64::min)
}

/// Counted with the receive loop serving every ready query itself (no inline run limit). Under
/// the default run, whether a closed-loop client's query goes to a task depends on scheduling: on
/// a loaded machine the loop can be held up past the moment the client's next query lands, which
/// then reads as a backlog (up to one query in five, decision record 0090).
/// `a_backlog_on_one_socket_is_answered_in_full` covers that path.
#[test]
fn queries_through_the_udp_listener_stay_within_their_allocation_ceiling() {
    let _serial = serial();
    let b = bench(2, "blocked_and_problems", None, u32::MAX);
    let sock = client(2, b.dns);
    let mut hit = dnsh::Q::new("www.example.com", 1).bytes();
    let mut block = dnsh::Q::new("x.ads.example.com", 1).bytes();
    let hit_n = per_query(&sock, &mut hit, 0, ROUNDS);
    let block_n = per_query(&sock, &mut block, 0, BLOCK_ROUNDS);
    eprintln!(
        "allocation operations per query through the UDP listener: cache hit {hit_n:.3}, \
         block reply {block_n:.3}"
    );
    for (what, n, ceiling) in [
        ("cache hit", hit_n, LISTENER_CEILING),
        ("block reply", block_n, LISTENER_BLOCK_CEILING),
    ] {
        assert!(
            n <= ceiling,
            "{what}: {n:.3} allocation operations per query, over {ceiling}"
        );
    }
    assert_eq!(
        b.edge
            .logs
            .dropped()
            .buffer_full
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "every block's record had room in the log buffer"
    );
    assert!(b.edge.metrics.snapshot().panics == 0);
}

/// A backlog on one socket (one client keeping 32 queries in flight) goes to tasks other workers
/// can take (#155): every query is answered, none is dropped as rejected, and nothing panics;
/// so too when every query goes to a task.
///
/// The paths taken are counted. Under the default run some queries went to tasks (with 32
/// outstanding, the socket holds more than 4 at once again and again over 5,000 queries) and
/// not all did: a socket's first 4 datagrams are always served on the loop, and the watchdog's
/// test query (every hour here) adds at most one. With a run of 0, every query went to a task.
#[test]
fn a_backlog_on_one_socket_is_answered_in_full() {
    let _serial = serial();
    const QUERIES: u64 = 5_010;
    for inline_run in [INLINE_RUN, 0] {
        let b = bench(2, "blocked_and_problems", None, inline_run);
        let sock = client(3, b.dns);
        let mut hit = dnsh::Q::new("www.example.com", 1).bytes();
        windowed(&sock, &mut hit, 5_000, 32);
        closed_loop(&sock, &mut hit, 10, 0);
        assert!(b.edge.metrics.snapshot().panics == 0);
        assert_eq!(
            b.edge.metrics.rejected.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        let backlog = b.edge.dns.listeners.udp_backlog_queries();
        if inline_run == 0 {
            assert!(backlog >= QUERIES, "every query in a task: {backlog}");
        } else {
            assert!(backlog > 0, "the backlog went to tasks");
            assert!(
                backlog < QUERIES,
                "the start of a run is served on the loop: {backlog}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Measurements (by hand)

/// CPU time of one thread so far (`/proc/.../schedstat`, nanoseconds).
fn thread_cpu_ns(path: &std::path::Path) -> u64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// CPU time of every thread of this process so far.
fn process_cpu_ns() -> u64 {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| thread_cpu_ns(&e.path().join("schedstat")))
        .sum()
}

fn own_cpu_ns() -> u64 {
    thread_cpu_ns(std::path::Path::new("/proc/thread-self/schedstat"))
}

/// The least, median and greatest of `v`.
fn spread(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// One round of `clients` clients sending `total` cache hits between them, each keeping up to
/// `window` in flight: the edge's CPU time per 100,000 queries (the process's less the clients'),
/// the wall time, and allocation operations per query (the clients' threads add a few per round).
fn hit_round(b: &Bench, clients: u8, window: u32, total: u32) -> (f64, f64, f64) {
    let each = total / u32::from(clients);
    let reg = Region::new(GLOBAL);
    let cpu0 = process_cpu_ns();
    let t0 = Instant::now();
    let client_cpu: u64 = std::thread::scope(|s| {
        let hs: Vec<_> = (0..clients)
            .map(|c| {
                let to = b.dns;
                s.spawn(move || {
                    let sock = client(10 + c, to);
                    let mut msg = dnsh::Q::new("www.example.com", 1).bytes();
                    let start = own_cpu_ns();
                    windowed(&sock, &mut msg, each, window);
                    own_cpu_ns() - start
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    let wall = t0.elapsed();
    let edge_cpu = process_cpu_ns().saturating_sub(cpu0).saturating_sub(client_cpu);
    let a = reg.change();
    let n = f64::from(each * u32::from(clients));
    let per = 100_000.0 / n;
    (
        edge_cpu as f64 / 1e6 * per,
        wall.as_secs_f64() * 1e3 * per,
        (a.allocations + a.reallocations) as f64 / n,
    )
}

/// Edge CPU and wall time per 100,000 cache hits, 9 rounds each after a warm-up round; the
/// least, median and greatest. Closed loop (one query in flight per client) with 1 and 4
/// clients, then floods: one client with 32 in flight (its datagrams all reach one of the two
/// sockets, `SO_REUSEPORT` hashing by address and port) and 4 clients with 8 each. For each
/// inline run in `PICKET_INLINE_RUNS` (comma-separated; [`INLINE_RUN`] when unset; 0 is every
/// query in a task, as before #155).
#[test]
#[ignore = "a measurement, run by hand on a release build"]
fn cpu_and_wall_time_per_100k_cache_hits() {
    let _serial = serial();
    for inline_run in inline_runs() {
        println!("inline run {inline_run}:");
        let b = bench(2, "blocked_and_problems", None, inline_run);
        hit_rounds(&b);
    }
}

/// The inline runs the measurements compare: `PICKET_INLINE_RUNS`, else [`INLINE_RUN`].
fn inline_runs() -> Vec<u32> {
    std::env::var("PICKET_INLINE_RUNS").map_or_else(
        |_| vec![INLINE_RUN],
        |v| v.split(',').map(|n| n.trim().parse().unwrap()).collect(),
    )
}

fn hit_rounds(b: &Bench) {
    for (clients, window) in [(1u8, 1u32), (4, 1), (1, 32), (4, 8)] {
        hit_round(b, clients, window, 20_000);
        let (mut cpu, mut wall, mut allocs) = (vec![], vec![], vec![]);
        for _ in 0..9 {
            let (c, w, a) = hit_round(b, clients, window, 100_000);
            cpu.push(c);
            wall.push(w);
            allocs.push(a);
        }
        let (c0, c1, c2) = spread(cpu);
        let (w0, w1, w2) = spread(wall);
        let (a0, a1, a2) = spread(allocs);
        println!(
            "{clients} client(s), {window} in flight each, per 100k cache hits: edge CPU {c1:.0} ms \
             (range {c0:.0}–{c2:.0}), wall {w1:.0} ms (range {w0:.0}–{w2:.0}); allocation \
             operations per query {a1:.3} (range {a0:.3}–{a2:.3})"
        );
    }
}

/// The queries the hand-run syscall count sends: `strace -f -c` the binary running this, and
/// divide the edge's `recvmmsg`/`recvmsg`, `sendmsg`, `epoll_wait` and `futex` calls by it (the
/// client's own calls are `sendto` and `recvfrom`). The same run under `valgrind
/// --tool=callgrind --separate-threads=yes` gives the instructions per query. With the first
/// inline run in `PICKET_INLINE_RUNS`: valgrind runs one thread at a time, so the client's next
/// query is always waiting by the time the loop looks again: under the default run, one query
/// in five goes to a task.
const STRACE_QUERIES: u32 = 20_000;

#[test]
#[ignore = "a measurement, run by hand under strace"]
fn queries_for_a_syscall_count() {
    let _serial = serial();
    let b = bench(2, "blocked_and_problems", None, inline_runs()[0]);
    let sock = client(2, b.dns);
    let mut hit = dnsh::Q::new("www.example.com", 1).bytes();
    closed_loop(&sock, &mut hit, STRACE_QUERIES, 0);
    println!("{STRACE_QUERIES} cache hits sent");
}

/// The latency of cache hits from one closed-loop client while another client keeps slow
/// queries in flight: names nothing has cached, which the upstream answers after 20 ms, sent
/// every 250 µs (about 80 in flight). 5 rounds of 20,000 hits; per round the median, the 99th and
/// the 99.9th percentile, in microseconds. Then the same without the slow queries.
#[test]
#[ignore = "a measurement, run by hand on a release build"]
fn cache_hit_latency_beside_slow_queries() {
    let _serial = serial();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let up = rt.block_on(dnsh::FakeUpstream::plain(|m: &dnsh::Msg, _q: &[u8]| {
        dnsh::Act::Delay(
            Duration::from_millis(20),
            Box::new(dnsh::Act::Answer(dnsh::Ans::records(vec![dnsh::a(
                &m.qname,
                "192.0.2.80",
                300,
            )]))),
        )
    }));
    for inline_run in inline_runs() {
        println!("inline run {inline_run}:");
        let b = bench(2, "blocked_and_problems", Some(up.addr), inline_run);
        for slow in [true, false] {
            let mut rows = vec![];
            for round in 0..6 {
                let stop = std::sync::atomic::AtomicBool::new(false);
                let lat = std::thread::scope(|s| {
                    if slow {
                        let to = b.dns;
                        let stop = &stop;
                        s.spawn(move || {
                            let sock = Arc::new(client(3, to));
                            let rx = Arc::clone(&sock);
                            let drain = std::thread::spawn(move || {
                                rx.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
                                let mut buf = [0u8; 1500];
                                while rx.recv(&mut buf).is_ok() {}
                            });
                            let mut i = 0u64;
                            let mut next = Instant::now();
                            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                                let q = dnsh::Q::new(&format!("s{round}-{i}.slow.example"), 1).bytes();
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "test mock server/client I/O where peer may disconnect"
                                )]
                                let _ = sock.send(&q);
                                i += 1;
                                next += Duration::from_micros(250);
                                if let Some(d) = next.checked_duration_since(Instant::now()) {
                                    std::thread::sleep(d);
                                }
                            }
                            drain.join().unwrap();
                        });
                        // Let the slow queries fill the edge first.
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    let sock = client(2, b.dns);
                    let mut msg = dnsh::Q::new("www.example.com", 1).bytes();
                    closed_loop(&sock, &mut msg, 1_000, 0);
                    let mut lat: Vec<u32> = Vec::with_capacity(20_000);
                    for _ in 0..20_000 {
                        let t = Instant::now();
                        closed_loop(&sock, &mut msg, 1, 0);
                        lat.push(t.elapsed().as_micros() as u32);
                    }
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    lat
                });
                if round == 0 {
                    continue; // warm-up
                }
                let mut lat = lat;
                lat.sort_unstable();
                let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
                rows.push((p(0.5), p(0.99), p(0.999)));
            }
            let what = if slow { "beside slow queries" } else { "alone" };
            let col = |f: fn(&(u32, u32, u32)) -> u32| {
                let (a, m, z) = spread(rows.iter().map(|r| f64::from(f(r))).collect());
                format!("{m:.0} ({a:.0}–{z:.0})")
            };
            println!(
                "cache hits {what}, µs per round, median (range): p50 {}, p99 {}, p99.9 {}",
                col(|r| r.0),
                col(|r| r.1),
                col(|r| r.2)
            );
        }
        drop(b);
    }
    drop(up);
}

/// The latency of slow queries (names nothing has cached, which the upstream answers after
/// 20 ms) while one client floods cache hits with 32 in flight: 1,000 slow queries per round,
/// one every millisecond (about 20 in flight), 5 rounds after a warm-up round; per round the
/// median, the 99th and the 99.9th percentile, in microseconds. Then the same without the flood.
#[test]
#[ignore = "a measurement, run by hand on a release build"]
fn slow_query_latency_beside_a_hit_flood() {
    let _serial = serial();
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    const SLOW: usize = 1_000;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let up = rt.block_on(dnsh::FakeUpstream::plain(|m: &dnsh::Msg, _q: &[u8]| {
        dnsh::Act::Delay(
            Duration::from_millis(20),
            Box::new(dnsh::Act::Answer(dnsh::Ans::records(vec![dnsh::a(
                &m.qname,
                "192.0.2.80",
                300,
            )]))),
        )
    }));
    for inline_run in inline_runs() {
        println!("inline run {inline_run}:");
        let b = bench(2, "blocked_and_problems", Some(up.addr), inline_run);
        for flooded in [true, false] {
            let mut rows = vec![];
            for round in 0..6 {
                let stop = AtomicBool::new(false);
                let sock = client(3, b.dns);
                let sent: Vec<std::sync::OnceLock<Instant>> =
                    (0..SLOW).map(|_| std::sync::OnceLock::new()).collect();
                let lat = std::thread::scope(|s| {
                    if flooded {
                        let (to, stop) = (b.dns, &stop);
                        s.spawn(move || flood(&client(4, to), 32, stop));
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    let rx = s.spawn(|| {
                        let mut buf = [0u8; 1500];
                        let mut lat = Vec::with_capacity(SLOW);
                        while lat.len() < SLOW {
                            let len = sock.recv(&mut buf).expect("a reply");
                            assert!(len >= 12 && buf[3] & 0x0f == 0);
                            let id = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                            lat.push(sent[id].get().unwrap().elapsed().as_micros() as u32);
                        }
                        lat
                    });
                    let mut next = Instant::now();
                    for (i, at) in sent.iter().enumerate() {
                        let mut q = dnsh::Q::new(&format!("s{flooded}{round}-{i}.slow.example"), 1).bytes();
                        q[..2].copy_from_slice(&(i as u16).to_be_bytes());
                        at.set(Instant::now()).unwrap();
                        sock.send(&q).unwrap();
                        next += Duration::from_millis(1);
                        if let Some(d) = next.checked_duration_since(Instant::now()) {
                            std::thread::sleep(d);
                        }
                    }
                    let lat = rx.join().unwrap();
                    stop.store(true, Relaxed);
                    lat
                });
                if round == 0 {
                    continue; // warm-up
                }
                let mut lat = lat;
                lat.sort_unstable();
                let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
                rows.push((p(0.5), p(0.99), p(0.999)));
            }
            let what = if flooded {
                "beside a cache-hit flood"
            } else {
                "alone"
            };
            let col = |f: fn(&(u32, u32, u32)) -> u32| {
                let (a, m, z) = spread(rows.iter().map(|r| f64::from(f(r))).collect());
                format!("{m:.0} ({a:.0}–{z:.0})")
            };
            println!(
                "slow queries {what}, µs per round, median (range): p50 {}, p99 {}, p99.9 {}",
                col(|r| r.0),
                col(|r| r.1),
                col(|r| r.2)
            );
        }
        drop(b);
    }
    drop(up);
}
