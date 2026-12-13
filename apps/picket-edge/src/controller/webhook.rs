//! Webhook hints (#729), when `edge.json` enables them (`unifi_webhook`): the controller's alarm
//! webhook POSTs to `/unifi/hint/<token>` (or with `Authorization: Bearer <token>`), and the
//! edge reads the controller soon. A hint carries nothing the edge believes: its body is read
//! (bounded) and dropped, and only the API read that follows says what changed.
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

/// Most connections served at once.
pub const MAX_CONNECTIONS: usize = 16;
/// Longest wait for a request's headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Most body bytes read.
pub const MAX_BODY: usize = 64 << 10;
/// One hint per this long, after a burst.
pub const HINT_EVERY: Duration = Duration::from_secs(10);
pub const BURST: u32 = 3;
/// The path a hint is posted to, before the token.
pub const PATH: &str = "/unifi/hint/";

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
    /// The token a request presents, by path or bearer header.
    fn presented(req: &Request<Incoming>) -> Option<String> {
        if let Some(t) = req.uri().path().strip_prefix(PATH) {
            return Some(t.to_owned());
        }
        if req.uri().path().trim_end_matches('/') == PATH.trim_end_matches('/') {
            return req
                .headers()
                .get(header::AUTHORIZATION)?
                .to_str()
                .ok()?
                .strip_prefix("Bearer ")
                .map(str::to_owned);
        }
        None
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        if !req.uri().path().starts_with(PATH.trim_end_matches('/')) {
            return reply(StatusCode::NOT_FOUND);
        }
        if req.method() != Method::POST {
            return reply(StatusCode::METHOD_NOT_ALLOWED);
        }
        let ok = Self::presented(&req).is_some_and(|t| blake3::hash(t.as_bytes()) == self.token);
        let lock = |m: &Mutex<Bucket>| m.lock().unwrap_or_else(|p| p.into_inner()).take(Instant::now());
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

/// Serves hints on `cfg.listen` until the task is dropped.
pub async fn run(controller: Arc<Controller>, cfg: WebhookConfig) -> anyhow::Result<()> {
    let listener = TcpListener::bind(cfg.listen).await?;
    serve(listener, controller, &cfg.token).await
}

/// Serves hints on `listener`.
pub async fn serve(listener: TcpListener, controller: Arc<Controller>, token: &str) -> anyhow::Result<()> {
    let now = Instant::now();
    let hook = Arc::new(Hook {
        token: blake3::hash(token.as_bytes()),
        hints: Mutex::new(Bucket::new(now)),
        refusals: Mutex::new(Bucket::new(now)),
        controller,
    });
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (tcp, _) = listener.accept().await?;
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
        let task = tokio::spawn(async move { serve(listener, c, &t).await });
        assert_eq!(post(addr, &format!("{PATH}{}", "x".repeat(40)), None).await, 401);
        assert!(!controller.hinted.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(post(addr, "/other", None).await, 404);
        assert_eq!(post(addr, &format!("{PATH}{token}"), None).await, 202);
        assert!(controller.hinted.swap(false, std::sync::atomic::Ordering::SeqCst));
        assert_eq!(post(addr, "/unifi/hint", Some(&token)).await, 202);
        assert_eq!(post(addr, &format!("{PATH}{token}"), None).await, 202);
        assert_eq!(
            post(addr, &format!("{PATH}{token}"), None).await,
            429,
            "over the burst"
        );
        task.abort();
    }
}
