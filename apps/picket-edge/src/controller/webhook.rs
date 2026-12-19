//! Webhook hints (#729), when `edge.json` enables them (`unifi_webhook`): a sender POSTs to
//! `/unifi/hint` with `Authorization: Bearer <token>`, and the edge reads the controller soon. A
//! hint carries nothing the edge believes: its body is read (bounded) and dropped, and only the
//! API read that follows says what changed.
//!
//! The listener binds a loopback address only (`edge.json` refuses another): a remote sender
//! reaches it through a local reverse proxy terminating HTTPS. The token travels only in the
//! header, never in a URL, where proxies and access logs keep it.
//!
//! Bounded: [`MAX_CONNECTIONS`] connections at once, headers within [`HEADER_TIMEOUT`], bodies of
//! at most [`MAX_BODY`] bytes, and accepted hints at most one per [`HINT_EVERY`] with a burst of
//! [`BURST`] (more get 429). Refused tokens are limited the same way, so guessing is slow. The
//! token is compared by its BLAKE3, in constant time.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::Controller;
use std::sync::PoisonError;

/// Most connections served at once.
pub const MAX_CONNECTIONS: usize = 16;
/// Longest wait for a request's headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Most body bytes read.
pub const MAX_BODY: usize = 64 << 10;
/// One hint per this long, after a burst.
pub const HINT_EVERY: Duration = Duration::from_secs(10);
pub const BURST: u32 = 3;
/// The path a hint is posted to.
pub const PATH: &str = "/unifi/hint";

/// `unifi_webhook` in `edge.json`.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookConfig {
    pub listen: SocketAddr,
    pub token: String,
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("listen", &self.listen)
            .finish_non_exhaustive()
    }
}

impl WebhookConfig {
    /// The listener must be on loopback: the hint speaks plain HTTP.
    pub fn listen_ok(a: &SocketAddr) -> bool {
        a.ip().is_loopback()
    }

    /// A token is 32–128 of `A-Za-z0-9_-`.
    pub fn token_ok(t: &str) -> bool {
        (32..=128).contains(&t.len())
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }
}

/// A token bucket.
#[derive(Debug)]
pub struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    pub fn new(now: Instant) -> Self {
        Self {
            tokens: f64::from(BURST),
            at: now,
        }
    }

    /// Takes one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        let refill = now.saturating_duration_since(self.at).as_secs_f64() / HINT_EVERY.as_secs_f64();
        self.tokens = (self.tokens + refill).min(f64::from(BURST));
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct Hook {
    token: blake3::Hash,
    hints: Mutex<Bucket>,
    refusals: Mutex<Bucket>,
    controller: Arc<Controller>,
}

fn reply(s: StatusCode) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = s;
    r
}

impl Hook {
    /// The token a request presents in its bearer header.
    fn presented(req: &Request<Incoming>) -> Option<String> {
        req.headers()
            .get(header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")
            .map(str::to_owned)
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        // The path alone: a query (or a token appended to the path) isn't this route.
        if req.uri().path() != PATH || req.uri().query().is_some() {
            return reply(StatusCode::NOT_FOUND);
        }
        if req.method() != Method::POST {
            return reply(StatusCode::METHOD_NOT_ALLOWED);
        }
        let ok = Self::presented(&req).is_some_and(|t| blake3::hash(t.as_bytes()) == self.token);
        let lock = |m: &Mutex<Bucket>| {
            m.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(Instant::now())
        };
        if !ok {
            return reply(if lock(&self.refusals) {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::TOO_MANY_REQUESTS
            });
        }
        // Drain the body, bounded; its contents are never used.
        if Limited::new(req.into_body(), MAX_BODY).collect().await.is_err() {
            return reply(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if !lock(&self.hints) {
            return reply(StatusCode::TOO_MANY_REQUESTS);
        }
        self.controller.hint();
        reply(StatusCode::ACCEPTED)
    }
}

/// Serves hints on `listener` until `shutdown` resolves. Transient `accept` errors back off
/// briefly rather than terminating the listener task.
pub async fn serve_until(
    listener: TcpListener,
    controller: Arc<Controller>,
    token: &str,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    let now = Instant::now();
    let hook = Arc::new(Hook {
        token: blake3::hash(token.as_bytes()),
        hints: Mutex::new(Bucket::new(now)),
        refusals: Mutex::new(Bucket::new(now)),
        controller,
    });
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut accept_warned = false;
    loop {
        let tcp = tokio::select! {
            biased;
            _ = &mut shutdown => return,
            accepted = listener.accept() => match accepted {
                Ok((tcp, _)) => {
                    accept_warned = false;
                    tcp
                }
                Err(e) => {
                    if !accept_warned {
                        accept_warned = true;
                        tracing::warn!("UniFi webhook accept failed: {e}");
                    }
                    tokio::select! {
                        biased;
                        _ = &mut shutdown => return,
                        () = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                }
            },
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let hook = Arc::clone(&hook);
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let hook = Arc::clone(&hook);
                async move { Ok::<_, std::convert::Infallible>(hook.handle(req).await) }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(false)
                .serve_connection(TokioIo::new(tcp), svc);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a broken client connection is its own"
            )]
            let _ = tokio::time::timeout(Duration::from_secs(30), conn).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_allow_a_burst_then_one_per_period() {
        let t0 = Instant::now();
        let mut b = Bucket::new(t0);
        for _ in 0..BURST {
            assert!(b.take(t0));
        }
        assert!(!b.take(t0));
        assert!(!b.take(t0 + HINT_EVERY / 2));
        assert!(b.take(t0 + HINT_EVERY + HINT_EVERY / 2));
        assert!(!b.take(t0 + HINT_EVERY + HINT_EVERY / 2));
    }

    #[test]
    fn tokens_are_long_and_plain() {
        assert!(WebhookConfig::token_ok(&"a".repeat(32)));
        assert!(!WebhookConfig::token_ok(&"a".repeat(31)));
        assert!(!WebhookConfig::token_ok(&format!("{}/", "a".repeat(32))));
        let c = WebhookConfig {
            listen: "127.0.0.1:1".parse().unwrap(),
            token: "s3cr3t".repeat(8),
        };
        assert!(!format!("{c:?}").contains("s3cr3t"));
        assert!(WebhookConfig::listen_ok(&"127.0.0.1:9".parse().unwrap()));
        assert!(WebhookConfig::listen_ok(&"[::1]:9".parse().unwrap()));
        assert!(!WebhookConfig::listen_ok(&"0.0.0.0:9".parse().unwrap()));
        assert!(!WebhookConfig::listen_ok(&"192.168.1.2:9".parse().unwrap()));
    }

    async fn post(addr: SocketAddr, path: &str, bearer: Option<&str>) -> u16 {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::HOST, "edge");
        if let Some(t) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        s.send_request(b.body(Full::new(Bytes::from_static(b"{}"))).unwrap())
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    #[tokio::test]
    async fn only_the_token_hints_and_hints_are_rate_limited() {
        let token = "t".repeat(40);
        let controller = Controller::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c = Arc::clone(&controller);
        let t = token.clone();
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move { serve_until(listener, c, &t, rx).await });
        assert_eq!(post(addr, PATH, Some(&"x".repeat(40))).await, 401);
        assert_eq!(post(addr, PATH, None).await, 401);
        assert!(!controller.hinted.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(post(addr, "/other", Some(&token)).await, 404);
        // A token in the URL is never taken.
        assert_eq!(post(addr, &format!("{PATH}/{token}"), None).await, 404);
        assert_eq!(post(addr, &format!("{PATH}?token={token}"), None).await, 404);
        assert!(!controller.hinted.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(post(addr, PATH, Some(&token)).await, 202);
        assert!(controller.hinted.swap(false, std::sync::atomic::Ordering::SeqCst));
        assert_eq!(post(addr, PATH, Some(&token)).await, 202);
        assert_eq!(post(addr, PATH, Some(&token)).await, 202);
        assert_eq!(post(addr, PATH, Some(&token)).await, 429, "over the burst");
        task.abort();
    }
}
