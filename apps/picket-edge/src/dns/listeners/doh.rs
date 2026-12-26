//! DoH listeners (RFC 8484): hyper 1 serving h2 and http/1.1 over TLS 1.3 (refusals
//! reported: [`super::handshake`]).
//!
//! - Paths `/dns-query` and `/dns-query/<profile DNS name>`; GET with `?dns=` (base64url) and POST
//!   with `application/dns-message`.
//! - `Cache-Control: private, max-age=<freshness>`, or `no-store` on a reply to a query with
//!   `X-Picket-Client: extension`. The freshness is read from the reply sent: its smallest record
//!   TTL, an authority SOA counting at most its MINIMUM ([`picket_wire::reply::freshness`];
//!   RFC 8484 §5.1), so HTTP never keeps a reply longer than its DNS TTLs allow. A reply a DNS
//!   cache wouldn't keep (TC set, a full response code other than NOERROR or NXDOMAIN, no
//!   records, a negative answer without a usable SOA) gets `max-age=0`: RFC 8484 §5.1 asks for
//!   an explicit freshness lifetime, and zero is the one that lets nothing reuse it unchecked.
//! - A profile named in the path that doesn't exist or doesn't admit the client: HTTP 403 with
//!   the body `profile not permitted from this address`.
//! - Bounds: `max_connections` per listener and the
//!   per-source share ([`super::share`]), taken at `accept` (TLS handshakes count); at most
//!   [`MAX_STREAMS`] concurrent requests per connection, and small HTTP/2 receive windows, so a
//!   client can't make the edge buffer more than a window of unread body data per stream and
//!   per connection; a connection that completed no request for `idle_timeout` (trickled
//!   bytes don't count) is shut down gracefully.
//! - **POST bodies** are read only after the device's limits admitted the query, each charged to
//!   its source's and the total body budget while it is read ([`super::share`]); a body over the
//!   DNS maximum gets 413, one that doesn't fit the budget 503, one not finished within
//!   [`BODY_TIMEOUT`] 408. A device over its limits (edge.md §16) gets 429 at once, its body never
//!   read: the DNS message a REFUSED would echo is in that body, and reading it would let a
//!   stalled over-limit body hold a stream and budget until the timeout (policy choice, flagged
//!   for the owner). A GET carries its message in the URL and gets REFUSED as on every transport.
//! - The bypass API at `/v1/temporary-allows` ([`crate::bypass`]). Each profile decides who may
//!   use it.
//! - The names a network sensor saw at `/v1/sensor/names` ([`crate::sensor`]).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::Engine as _;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;

use picket_api::logs::Proto;

use super::SharedSpec;
use super::stream::{HANDSHAKE_TIMEOUT, admit_conn};
use crate::dns::pipeline::{self, Admitted, Inbound};
use crate::dns::upstream::doh::DNS_MESSAGE;
use crate::edge::Edge;

pub const PATH: &str = "/dns-query";
/// The body of a 403 for a refused named profile (edge.md §4 EDE table).
pub const REFUSED_BODY: &str = "profile not permitted from this address";
/// Largest DNS message accepted (RFC 8484 §6: the DNS maximum).
const MAX_MSG: usize = picket_wire::MAX_MESSAGE;
/// Concurrent requests per HTTP/2 connection (clients queue the rest; policy choice).
pub const MAX_STREAMS: u32 = 32;
/// HTTP/2 receive windows: one DNS message per stream, a few per connection.
const STREAM_WINDOW: u32 = 65_535;
const CONN_WINDOW: u32 = 256 << 10;
const MAX_HEADER_BYTES: usize = 16 << 10;
/// A POST body must arrive within this.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// A connection's request activity, for the idle shutdown: requests in flight and when the last
/// one finished.
struct Activity {
    base: Instant,
    last: AtomicU64,
    inflight: AtomicUsize,
}

impl Activity {
    fn quiet(&self) -> Option<Duration> {
        if self.inflight.load(Relaxed) > 0 {
            return None;
        }
        let now = picket_api::duration::as_millis_u64(self.base.elapsed());
        Some(Duration::from_millis(now.saturating_sub(self.last.load(Relaxed))))
    }
}

/// One request in flight; its end (however it ends) is progress.
struct InFlight(Arc<Activity>);

impl InFlight {
    fn new(a: &Arc<Activity>) -> Self {
        a.inflight.fetch_add(1, Relaxed);
        Self(Arc::clone(a))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.last.store(
            picket_api::duration::as_millis_u64(self.0.base.elapsed()),
            Relaxed,
        );
        self.0.inflight.fetch_sub(1, Relaxed);
    }
}

pub fn spawn(
    edge: Arc<Edge>,
    l: std::net::TcpListener,
    spec: SharedSpec,
    mut shutdown: watch::Receiver<bool>,
    tls: Arc<rustls::ServerConfig>,
    live: Arc<super::Live>,
) -> Result<tokio::task::JoinHandle<()>> {
    let l = TcpListener::from_std(l)?;
    Ok(tokio::spawn(async move {
        let count = Arc::new(AtomicUsize::new(0));
        // The watchdog's liveness mark (edge.md §16): the first tick is at once. Not stamped
        // while the last accept failed for want of descriptors or memory (the connection waits
        // in the backlog and the next try repeats it), so lasting exhaustion fails the test.
        let mut tick = live.interval();
        let mut exhausted = false;
        loop {
            #[cfg(feature = "testkit")]
            live.park_if_stalled().await;
            let (tcp, peer) = tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => {
                    if !exhausted {
                        live.stamp();
                    }
                    continue;
                }
                r = l.accept() => match r {
                    Ok(x) => {
                        exhausted = false;
                        x
                    }
                    Err(e) => {
                        exhausted = super::out_of_resources(&e);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                },
            };
            let Some(guards) = admit_conn(&edge, &count, &tcp, peer) else {
                continue;
            };
            let edge = Arc::clone(&edge);
            let cfg = Arc::clone(&tls);
            let spec = Arc::clone(&spec);
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                let _guards = guards;
                let Ok(local) = tcp.local_addr() else {
                    return;
                };
                let id = Arc::clone(&spec.load().id);
                let transport = super::handshake::Transport::Doh;
                let Some(tls) =
                    super::handshake::accept(&edge, &cfg, tcp, peer, &id, transport, HANDSHAKE_TIMEOUT).await
                else {
                    return;
                };
                serve_conn(edge, tls, peer, local, spec, shutdown).await;
            });
        }
    }))
}

/// Serves one connection. `local` is its own address.
async fn serve_conn<S>(
    edge: Arc<Edge>,
    io: S,
    peer: SocketAddr,
    local: SocketAddr,
    spec: SharedSpec,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Arc::new(Activity {
        base: Instant::now(),
        last: AtomicU64::new(0),
        inflight: AtomicUsize::new(0),
    });
    let svc = {
        let edge = Arc::clone(&edge);
        let spec = Arc::clone(&spec);
        let activity = Arc::clone(&activity);
        service_fn(move |req: Request<Incoming>| {
            let edge = Arc::clone(&edge);
            let spec = Arc::clone(&spec);
            let busy = InFlight::new(&activity);
            async move {
                let _busy = busy;
                Ok::<_, Infallible>(handle(&edge, req, peer, local, &spec).await)
            }
        })
    };
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(MAX_MSG + MAX_HEADER_BYTES)
        .max_headers(64);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_STREAMS)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .adaptive_window(false)
        .max_header_list_size(u32::try_from(MAX_HEADER_BYTES).unwrap_or(u32::MAX))
        .max_pending_accept_reset_streams(Some(64));
    let conn = builder.serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);
    let idle = edge.dns.tuning.listener_limits.idle_timeout;
    let mut tick = tokio::time::interval(Duration::from_millis(250).min(idle));
    let mut closing = false;
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = tick.tick(), if !closing => {
                // Idle: no request in flight, and none finished for the idle timeout.
                if activity.quiet().is_some_and(|q| q >= idle) {
                    conn.as_mut().graceful_shutdown();
                    closing = true;
                }
            }
            _ = shutdown.changed(), if !closing => {
                conn.as_mut().graceful_shutdown();
                closing = true;
            }
        }
        if closing {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "connection driver errors are surfaced via request senders"
            )]
            let _ = tokio::time::timeout(Duration::from_secs(10), conn.as_mut()).await;
            return;
        }
    }
}

/// Hyper owns the response after the service returns. A reset before the first body
/// frame records cancellation; yielding data is the observable HTTP handoff.
struct ReplyBody {
    inner: Full<Bytes>,
    delivery: pipeline::Delivery,
}

impl ReplyBody {
    fn new(bytes: Bytes) -> Self {
        Self {
            inner: Full::new(bytes),
            delivery: pipeline::Delivery::default(),
        }
    }
}

impl hyper::body::Body for ReplyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        self.delivery.begin();
        let frame = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(_))) = &frame {
            self.delivery
                .finish(picket_api::logs::DeliveryOutcome::HttpHandoff);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn status(code: StatusCode, body: &'static str) -> Response<ReplyBody> {
    let mut r = Response::new(ReplyBody::new(Bytes::from_static(body.as_bytes())));
    *r.status_mut() = code;
    if !body.is_empty() {
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    r
}

/// What a request path names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohPath<'a> {
    /// `/dns-query`: no profile named.
    Default,
    /// `/dns-query/<profile DNS name>`.
    Profile(&'a str),
    /// Any other path.
    NotFound,
}

/// The profile DNS name a path names.
pub fn path_profile(path: &str) -> DohPath<'_> {
    if path == PATH || path == "/dns-query/" {
        return DohPath::Default;
    }
    match path.strip_prefix("/dns-query/") {
        Some(p) if !p.is_empty() && !p.contains('/') && p.len() <= 63 => DohPath::Profile(p),
        _ => DohPath::NotFound,
    }
}

/// The `dns` parameter of a GET query string, decoded (base64url, padding optional).
pub fn get_param(query: Option<&str>) -> Option<Vec<u8>> {
    let q = query?;
    let v = q.split('&').find_map(|kv| kv.strip_prefix("dns="))?;
    if v.len() > MAX_MSG.div_ceil(3) * 4 + 4 {
        return None;
    }
    let v = v.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v).ok()
}

async fn handle(
    edge: &Arc<Edge>,
    req: Request<Incoming>,
    peer: SocketAddr,
    local: SocketAddr,
    spec: &SharedSpec,
) -> Response<ReplyBody> {
    let path = req.uri().path().to_owned();
    if path == crate::bypass::PATH {
        let b = std::sync::Arc::clone(&edge.bypass);
        return b.handle_http(edge, req, peer).await.map(|inner| ReplyBody {
            inner,
            delivery: Default::default(),
        });
    }
    if path == picket_api::sensor::PATH {
        let r = edge.dns.sensor.handle_http(edge, req).await;
        return r.map(|inner| ReplyBody {
            inner,
            delivery: Default::default(),
        });
    }
    let named = match path_profile(&path) {
        DohPath::Default => None,
        DohPath::Profile(p) => Some(p.to_owned()),
        DohPath::NotFound => return status(StatusCode::NOT_FOUND, ""),
    };
    let extension = req
        .headers()
        .get("x-picket-client")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"extension"));
    let mut slot = None;
    let mut admitted = Admitted::Here;
    let msg = match *req.method() {
        Method::GET => match get_param(req.uri().query()) {
            Some(m) => m,
            None => return status(StatusCode::BAD_REQUEST, "missing or malformed dns parameter"),
        },
        Method::POST => {
            let ct_ok = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case(DNS_MESSAGE))
                });
            if !ct_ok {
                return status(StatusCode::UNSUPPORTED_MEDIA_TYPE, "");
            }
            // The device's limits apply before its body is read (edge.md §16): over them, the
            // request is refused at once and its body never read.
            match pipeline::admit_early(edge, peer) {
                Ok(Some(s)) => {
                    slot = Some(s);
                    admitted = Admitted::Held;
                }
                Ok(None) => {}
                Err(_) => {
                    edge.metrics.rejected.fetch_add(1, Relaxed);
                    let mut r = status(StatusCode::TOO_MANY_REQUESTS, "");
                    r.headers_mut()
                        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
                    return r;
                }
            }
            match read_body(edge, req, peer).await {
                Ok(m) => m,
                Err(code) => return status(code, ""),
            }
        }
        _ => {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED, "");
            r.headers_mut()
                .insert(header::ALLOW, header::HeaderValue::from_static("GET, POST"));
            return r;
        }
    };
    let sp = spec.load_full();
    let task_edge = Arc::clone(edge);
    // hyper drops this future when the client gives up on the request. The query runs on in a task
    // of its own, as over DoT, so it is still logged, and holds its device's slot until it ends.
    let query = tokio::spawn(async move {
        let _slot = slot;
        let edge = &task_edge;
        let mut delivery = pipeline::Delivery::default();
        let out = pipeline::serve_observed(
            edge,
            Inbound {
                msg: &msg,
                client: peer,
                ingress: crate::dns::assigned::peer_ingress(&peer),
                local: Some(local),
                listener: &sp.id,
                udp_payload: edge.dns.tuning.listener_limits.udp_payload,
                proto: Proto::Doh,
                named_profile: named.as_deref(),
                extension,
                internal: false,
                admitted,
            },
            Vec::new(),
            Some(&mut delivery),
        )
        .await;
        (out, delivery)
    });
    // `Err`: the runtime is shutting down (a panic in the pipeline is caught in it).
    let Ok((out, delivery)) = query.await else {
        return status(StatusCode::INTERNAL_SERVER_ERROR, "");
    };
    if out.named_refused {
        let mut response = status(StatusCode::FORBIDDEN, REFUSED_BODY);
        response.body_mut().delivery = delivery;
        return response;
    }
    let Some(reply) = out.reply else {
        return status(StatusCode::BAD_REQUEST, "");
    };
    let cc = cache_control(&reply, extension);
    let mut r = Response::new(ReplyBody::new(Bytes::from(reply)));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(DNS_MESSAGE),
    );
    if let Ok(v) = header::HeaderValue::from_str(&cc) {
        h.insert(header::CACHE_CONTROL, v);
    }
    r.body_mut().delivery = delivery;
    r
}

/// The `Cache-Control` of a reply: `no-store` for the extension, else `private` with the reply's
/// freshness as `max-age`, 0 when it has none.
fn cache_control(reply: &[u8], extension: bool) -> String {
    if extension {
        return "no-store".to_owned();
    }
    format!(
        "private, max-age={}",
        picket_wire::reply::freshness(reply).unwrap_or(0)
    )
}

/// Reads a POST body (at most the DNS maximum, within [`BODY_TIMEOUT`]), charging it to the
/// source's and the total body budget while it is read.
async fn read_body(edge: &Edge, req: Request<Incoming>, peer: SocketAddr) -> Result<Vec<u8>, StatusCode> {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_MSG as u64) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let key = super::share::source_key(edge, peer);
    let mut charge = edge.dns.listeners.shares.body(key);
    let mut msg = match declared {
        Some(n) => {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            // The declared size is charged at once; the body may not be longer.
            if !charge.add(n) {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            Vec::with_capacity(n)
        }
        None => Vec::new(),
    };
    let mut body = req.into_body();
    let deadline = tokio::time::Instant::now() + BODY_TIMEOUT;
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
            Ok(Some(Ok(f))) => f,
        };
        let Ok(data) = frame.into_data() else { continue };
        let len = msg.len().saturating_add(data.len());
        if len > MAX_MSG || declared.is_some_and(|n| len as u64 > n) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if declared.is_none() && !charge.add(data.len()) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        msg.extend_from_slice(&data);
    }
    drop(charge);
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_params() {
        assert_eq!(path_profile("/dns-query"), DohPath::Default);
        assert_eq!(path_profile("/dns-query/kids"), DohPath::Profile("kids"));
        assert_eq!(path_profile("/dns-query/a/b"), DohPath::NotFound);
        assert_eq!(path_profile("/other"), DohPath::NotFound);
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xfb, 0xff, 1]);
        assert_eq!(
            get_param(Some(&format!("x=1&dns={b}"))),
            Some(vec![0xfb, 0xff, 1])
        );
        assert_eq!(get_param(Some("dns=%%%")), None);
        assert_eq!(get_param(None), None);
    }

    /// Issue #141: a record-bearing error, or a reply with TC, gets an explicit zero lifetime,
    /// not its records' TTL; an answer gets its smallest TTL; the extension never a stored copy.
    #[test]
    fn cache_control_follows_the_reply() {
        use picket_wire::reply::{write_rcode, write_records};
        use picket_wire::types::rcode;
        use picket_wire::{RecordData, RecordSpec, ReplyTo};
        // www.example.com IN A
        let question = b"\x03www\x07example\x03com\x00\x00\x01\x00\x01";
        let to = ReplyTo {
            id: 1,
            rd: true,
            cd: false,
            question,
            client_opt: Some(false),
            limit: 65_535,
            payload: 1232,
            pad: false,
        };
        let a = [RecordSpec {
            owner: None,
            ttl: 300,
            data: RecordData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        }];
        let mut buf = vec![0u8; 4096];
        let reply = |buf: &mut [u8], rc: u16| {
            let r = write_records(buf, &to, rc, &a, &[], &[]).unwrap();
            buf[..r.len].to_vec()
        };
        let ok = reply(&mut buf, rcode::NOERROR);
        assert_eq!(cache_control(&ok, false), "private, max-age=300");
        assert_eq!(cache_control(&ok, true), "no-store");
        for rc in [rcode::SERVFAIL, rcode::REFUSED, rcode::BADVERS] {
            let err = reply(&mut buf, rc);
            assert_eq!(cache_control(&err, false), "private, max-age=0", "rcode {rc}");
        }
        let mut tc = ok.clone();
        tc[2] |= 0x02;
        assert_eq!(cache_control(&tc, false), "private, max-age=0");
        let r = write_rcode(&mut buf, &to, rcode::SERVFAIL, &[]).unwrap();
        assert_eq!(cache_control(&buf[..r.len], false), "private, max-age=0");
    }
}
