//! Fresh-start DoT connection stalls (#479) against local DoT servers on loopback: what a client
//! sees, and which upstream each attempt (primary, hedge, retry) went to, across successive
//! queries within the resolution budget.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use super::route_tests::{UPSTREAM, acceptor, answer, ask, edge_config, identity, pool};
use super::{ATTEMPT_TIMEOUT, HEDGE_MAX, UpstreamPool};
use crate::dns::trace::{Recorder, Trace};

/// A DoT server on loopback: its address, its certificate (PEM) and how many connections it
/// accepted.
struct Server {
    addr: SocketAddr,
    pem: String,
    accepts: Arc<AtomicUsize>,
    /// It answers only while this has a permit, as it has at the start.
    gate: Arc<Semaphore>,
}

/// A DoT server that answers the queries on its `n`th connection (from 0) after `delay(n)`, or
/// reads them and never answers when that is `None`.
async fn dot_server(delay: fn(usize) -> Option<Duration>) -> Server {
    let (cert, key, pem) = identity(UPSTREAM);
    let tls = acceptor(cert, key, &[]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    let gate = Arc::new(Semaphore::new(1));
    let open = Arc::clone(&gate);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let open = Arc::clone(&open);
            let wait = delay(counted.fetch_add(1, SeqCst));
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(mut s) = tls.accept(tcp).await else { return };
                loop {
                    let Ok(len) = s.read_u16().await else { return };
                    let mut q = vec![0; usize::from(len)];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    let Some(wait) = wait else { continue };
                    // flaky-ok: the server's response time, which these tests are about
                    tokio::time::sleep(wait).await;
                    drop(open.acquire().await);
                    let a = answer(&q);
                    let mut framed = u16::try_from(a.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&a);
                    if s.write_all(&framed).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server {
        addr,
        pem,
        accepts,
        gate,
    }
}

fn dot_json(s: &Server) -> serde_json::Value {
    serde_json::json!({
        "protocol": "dot", "ip": "127.0.0.1", "port": s.addr.port(),
        "tls_host": UPSTREAM, "trust_store": s.pem,
    })
}

/// One query as the client sees it: the answering upstream or the failure cause, how long it
/// took, and each attempt as `(upstream, role, outcome)`.
struct Seen {
    result: Result<String, &'static str>,
    took: Duration,
    attempts: Vec<(String, String, String)>,
}

async fn query(pool: &UpstreamPool, group: &str) -> Seen {
    let started = Instant::now();
    let recorder = Recorder::new(started);
    let r = pool
        .resolve_traced(&ask(pool, group), Trace::root(Some(&recorder)))
        .await;
    let took = started.elapsed();
    let attempts = recorder
        .take()
        .spans
        .into_iter()
        .map(|s| {
            (
                s.source.as_deref().unwrap_or_default().to_owned(),
                s.role.unwrap_or_default().into_owned(),
                s.outcome.into_owned(),
            )
        })
        .collect();
    Seen {
        result: r.map(|a| a.upstream.to_string()).map_err(|f| f.cause.as_str()),
        took,
        attempts,
    }
}

fn attempt(upstream: &str, role: &str, outcome: &str) -> (String, String, String) {
    (upstream.into(), role.into(), outcome.into())
}

/// (a) A `fastest` group of a cold upstream that never answers and a measured one that answers
/// in 10 ms, well before the shortest hedge delay (50 ms). Because an unsampled upstream starts at
/// the neutral default hedge delay (`125 ms`) rather than `1 ms`, once `answering` has an RTT it
/// stays the primary for subsequent queries with no hedge delay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_measured_fast_upstream_stays_primary_over_a_cold_silent_one() {
    let answering = dot_server(|_| Some(Duration::from_millis(10))).await;
    let silent = dot_server(|_| None).await;
    let pool = pool();
    let cfg = edge_config(
        serde_json::json!({"answering": dot_json(&answering), "silent": dot_json(&silent)}),
        serde_json::json!({"g": {"upstreams": ["answering", "silent"], "strategy": "fastest"}}),
        serde_json::json!({}),
    );
    assert_eq!(pool.configure(&cfg), Vec::<String>::new());

    let first = query(&pool, "g").await;
    assert_eq!(first.result.as_deref(), Ok("answering"), "{:?}", first.attempts);
    for i in 1..5 {
        let seen = query(&pool, "g").await;
        assert_eq!(
            seen.result.as_deref(),
            Ok("answering"),
            "query {i}: {:?}",
            seen.attempts
        );
        assert_eq!(
            seen.attempts,
            [attempt("answering", "primary", "answer")],
            "query {i}"
        );
        assert!(
            seen.took < HEDGE_MAX / 2,
            "query {i} should not wait for a hedge: {:?}",
            seen.took
        );
    }
}

/// (c) A `failover` group whose primary silently drops queries while the backup answers in 20 ms.
/// Even though the backup answers every query via the hedge, the detached losing primary attempt
/// runs to `attempt_timeout` and records real failures until its circuit breaker opens; subsequent
/// queries then go straight to the backup with no hedge wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_failover_primary_opens_its_breaker_even_when_hedges_answer() {
    let silent = dot_server(|_| None).await;
    let backup = dot_server(|_| Some(Duration::from_millis(20))).await;
    let mut pool = pool();
    Arc::get_mut(&mut pool).unwrap().attempt_timeout = Duration::from_millis(250);
    let cfg = edge_config(
        serde_json::json!({"silent": dot_json(&silent), "backup": dot_json(&backup)}),
        serde_json::json!({"g": {"upstreams": ["silent", "backup"], "strategy": "failover"}}),
        serde_json::json!({}),
    );
    assert_eq!(pool.configure(&cfg), Vec::<String>::new());

    let silent_member = Arc::clone(&pool.upstreams.load()[&("silent".to_owned(), None)]);
    for i in 0..super::BREAKER_FAILURES {
        let seen = query(&pool, "g").await;
        assert_eq!(
            seen.result.as_deref(),
            Ok("backup"),
            "query {i}: {:?}",
            seen.attempts
        );
        assert_eq!(
            seen.attempts,
            [
                attempt("silent", "primary", "cancelled"),
                attempt("backup", "hedge", "answer"),
            ],
            "query {i}"
        );
        // Wait for the detached primary attempt to time out and record its failure.
        let deadline = Instant::now() + Duration::from_secs(2);
        while silent_member.counters.errors.load(SeqCst) <= u64::from(i) {
            assert!(
                Instant::now() < deadline,
                "detached attempt {i} did not record timeout"
            );
            // flaky-ok: polls for the recorded failure, with a deadline
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert!(
        !silent_member.healthy(),
        "breaker must open after {} detached timeouts",
        super::BREAKER_FAILURES
    );

    // Next query skips the unhealthy primary completely and answers immediately via backup.
    let fast = query(&pool, "g").await;
    assert_eq!(fast.result.as_deref(), Ok("backup"), "{:?}", fast.attempts);
    assert_eq!(fast.attempts, [attempt("backup", "primary", "answer")]);
    assert!(
        fast.took < HEDGE_MAX / 2,
        "backup must answer directly without hedge wait: {:?}",
        fast.took
    );
}

/// (d) A transiently slow primary (it answers once the backup has, well before `attempt_timeout`)
/// loses the race to a faster backup but finishes in its detached monitor, recording its real RTT
/// without counting a failure or opening its breaker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_primary_does_not_open_its_breaker_when_hedged_out() {
    let slow = dot_server(|_| Some(Duration::ZERO)).await;
    slow.gate.forget_permits(1);
    let fast = dot_server(|_| Some(Duration::from_millis(15))).await;
    let pool = pool();
    let cfg = edge_config(
        serde_json::json!({"slow": dot_json(&slow), "fast": dot_json(&fast)}),
        serde_json::json!({"g": {"upstreams": ["slow", "fast"], "strategy": "failover"}}),
        serde_json::json!({}),
    );
    assert_eq!(pool.configure(&cfg), Vec::<String>::new());

    let slow_member = Arc::clone(&pool.upstreams.load()[&("slow".to_owned(), None)]);
    let seen = query(&pool, "g").await;
    assert_eq!(seen.result.as_deref(), Ok("fast"), "{:?}", seen.attempts);
    assert_eq!(
        seen.attempts,
        [
            attempt("slow", "primary", "cancelled"),
            attempt("fast", "hedge", "answer"),
        ]
    );
    slow.gate.add_permits(1);
    let deadline = Instant::now() + Duration::from_secs(2);
    while slow_member.rtt.ewma_us.load(SeqCst) == 0 {
        assert!(Instant::now() < deadline, "detached slow attempt never completed");
        // flaky-ok: polls for the recorded RTT, with a deadline
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(slow_member.healthy(), "slow primary must stay healthy");
    assert_eq!(slow_member.counters.errors.load(SeqCst), 0);
    // However slow it is, the backup is asked by then.
    slow_member.rtt.record(Duration::from_secs(1));
    assert_eq!(slow_member.hedge_after(), HEDGE_MAX);
}

/// (b) A lone upstream whose first connection reads queries but never answers, while a fresh
/// connection would. The first query times out (nothing else can answer it). The second goes
/// onto the same connection, which the stall watchdog then closes: it is retried once on a fresh
/// connection within its attempt's time and answered, rather than failing as SERVFAIL. The next
/// query uses the fresh connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_on_a_stalled_connection_recovers_on_a_fresh_one() {
    let server = dot_server(|n| (n > 0).then_some(Duration::ZERO)).await;
    let pool = pool();
    let cfg = edge_config(
        serde_json::json!({"u": dot_json(&server)}),
        serde_json::json!({"g": {"upstreams": ["u"], "strategy": "failover"}}),
        serde_json::json!({}),
    );
    assert_eq!(pool.configure(&cfg), Vec::<String>::new());

    let first = query(&pool, "g").await;
    assert_eq!(first.result, Err("timeout"), "{:?}", first.attempts);
    assert_eq!(first.attempts, [attempt("u", "primary", "timeout")]);
    assert!(first.took >= ATTEMPT_TIMEOUT, "{:?}", first.took);

    let second = query(&pool, "g").await;
    assert_eq!(
        second.result.as_deref(),
        Ok("u"),
        "{:?} after {:?}",
        second.attempts,
        second.took
    );
    assert_eq!(second.attempts, [attempt("u", "primary", "answer")]);
    assert!(second.took < ATTEMPT_TIMEOUT, "{:?}", second.took);
    assert_eq!(
        server.accepts.load(SeqCst),
        2,
        "the retry opened a fresh connection"
    );

    let third = query(&pool, "g").await;
    assert_eq!(third.result.as_deref(), Ok("u"), "{:?}", third.attempts);
    assert!(third.took < Duration::from_millis(500), "{:?}", third.took);
    assert_eq!(server.accepts.load(SeqCst), 2, "the fresh connection is reused");
}

/// Queries sent together on an upstream whose connect fails: each failed connect counts as one
/// failure, not one for every query that found it backing off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_connect_counts_once_for_the_queries_waiting_on_it() {
    for protocol in ["dot", "doh"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Server {
            addr: listener.local_addr().unwrap(),
            pem: identity(UPSTREAM).2,
            accepts: Arc::new(AtomicUsize::new(0)),
            gate: Arc::new(Semaphore::new(1)),
        };
        let counted = Arc::clone(&server.accepts);
        tokio::spawn(async move {
            // Closed before the TLS handshake: the connect fails.
            while let Ok((tcp, _)) = listener.accept().await {
                counted.fetch_add(1, SeqCst);
                drop(tcp);
            }
        });
        let pool = pool();
        let mut upstream = dot_json(&server);
        upstream["protocol"] = protocol.into();
        let cfg = edge_config(
            serde_json::json!({"u": upstream}),
            serde_json::json!({"g": {"upstreams": ["u"], "strategy": "failover"}}),
            serde_json::json!({}),
        );
        assert_eq!(pool.configure(&cfg), Vec::<String>::new());

        let seen = futures_util::future::join_all((0..8).map(|_| query(&pool, "g"))).await;
        for s in &seen {
            assert_eq!(s.result, Err("connect"), "{protocol}: {:?}", s.attempts);
        }
        let member = Arc::clone(&pool.upstreams.load()[&("u".to_owned(), None)]);
        let failures = member.breaker.lock().failures;
        assert_eq!(
            usize::try_from(failures).unwrap(),
            server.accepts.load(SeqCst),
            "{protocol}"
        );
    }
}
