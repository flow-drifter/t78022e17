//! Fresh-start DoT connection stalls (#479) against local DoT servers on loopback: what a client
//! sees, and which upstream each attempt (primary, hedge, retry) went to, across successive
//! queries within the resolution budget.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::route_tests::{UPSTREAM, acceptor, answer, ask, edge_config, identity, pool};
use super::{ATTEMPT_TIMEOUT, HEDGE_MAX, RESOLVE_BUDGET, UpstreamPool};
use crate::dns::trace::{Recorder, Trace};

/// A DoT server on loopback: its address, its certificate (PEM) and how many connections it
/// accepted.
struct Server {
    addr: SocketAddr,
    pem: String,
    accepts: Arc<AtomicUsize>,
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
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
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
                    tokio::time::sleep(wait).await;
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
    Server { addr, pem, accepts }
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
/// in 40 ms. Once the answering upstream has an RTT, the unmeasured one outscores it (an
/// unmeasured upstream counts as 1 ms) and is the primary for every query; each query waits the
/// default hedge delay before the hedge answers, and the hedge's answer cancels the silent
/// attempt before it can time out, so its breaker never opens. Every query still succeeds within
/// the budget: the cost is latency, not SERVFAIL, so #479 leaves scoring as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_silent_upstream_stays_primary_but_the_hedge_answers() {
    let answering = dot_server(|_| Some(Duration::from_millis(40))).await;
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
            [
                attempt("silent", "primary", "cancelled"),
                attempt("answering", "hedge", "answer"),
            ],
            "query {i}"
        );
        assert!(
            seen.took >= HEDGE_MAX / 2,
            "query {i} waits for the hedge: {:?}",
            seen.took
        );
        assert!(seen.took < RESOLVE_BUDGET, "query {i}: {:?}", seen.took);
    }
    let silent_member = &pool.upstreams.load()[&("silent".to_owned(), None)];
    assert!(
        silent_member.healthy(),
        "cancelled attempts don't count against it"
    );
    assert_eq!(silent_member.counters.errors.load(SeqCst), 0);
    assert_eq!(
        silent.accepts.load(SeqCst),
        1,
        "one connection, still within STALL_AFTER"
    );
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
