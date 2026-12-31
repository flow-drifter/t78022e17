//! The HTTP client a lookup provider uses on the edge (edge.md §10 "Connections",
//! providers.md §4 `HttpClient`): hyper + rustls, HTTP/2 where the server offers it (kept alive
//! and reused), HTTP/1.1 otherwise.
//!
//! - **HTTPS only,** as core's clients (security.md §4): a request for any other scheme is
//!   refused, so a secret in a URL never goes out in clear.
//! - **No user name or password in the URL:** such a request is refused, as by the download client.
//! - **No redirect is followed:** a 3xx comes back as a response, so credentials never cross one.
//! - The request's `timeout` bounds the whole exchange, from finding the host's address to the end
//!   of the body; at most `max_body` body bytes are read; response headers are bounded (hyper's
//!   limits, set below).
//! - **Bodies are not decoded:** every request asks for none of the codings (`Accept-Encoding:
//!   identity`). A body that comes compressed all the same is passed on as it is, with its
//!   `Content-Encoding`: the module says so where it reads the body, and a status keeps its meaning.
//! - Host names resolve through the edge's own upstreams, unfiltered; IP literals are used as is.
//! - Each lookup provider has its own client and so its own connections and TLS sessions. The
//!   TLS configuration is built for the client's first connection, not before (#44).
//! - **Its own route** (#66): a provider with a proxy tunnels every request through the edge's
//!   route for it, the destination's name sent to the proxy to resolve, never looked up here;
//!   its TLS runs inside the tunnel against the provider's own roots. A direct provider's names
//!   resolve through its DNS group (`dns_group`), and so through that group's route. A proxy that
//!   isn't in the config, or that fails, fails the request: nothing connects directly. Pooled
//!   connections through a proxy since edited, or opened with credentials since rotated, aren't
//!   reused.
//! - **An HTTP/2 connection on which a request got no whole answer** isn't used for the next one: it
//!   may be dead (a WAN change), and its keep-alive finds that out only after 20 to 40 s
//!   ([`Pending`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use tokio::net::TcpStream;

use picket_lookup::{HttpClient, HttpError, HttpRequest, HttpResponse};

use super::lookups::UpstreamNames;
use super::upstream::route::{Opened, Route};

/// Most response header bytes (HTTP/2 header list; HTTP/1.1 read buffer).
const MAX_HEADER_BYTES: usize = 64 << 10;
const MAX_H1_HEADERS: usize = 100;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IDLE_H1: usize = 4;

/// A connection pool key: the URL's host as it appears in the authority (an IPv6 literal in
/// brackets) and its port.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Origin {
    host: String,
    port: u16,
}

/// Where a request connects: the host's address when it is an IP literal (otherwise its name is
/// resolved), and the name the server's certificate must carry.
struct Dest {
    ip: Option<IpAddr>,
    name: String,
    tls: rustls_pki_types::ServerName<'static>,
}

impl Dest {
    /// From the URL's parsed host: an IP literal is an address (and the certificate's IP
    /// name), a domain a DNS name.
    fn of(host: url::Host<&str>) -> Result<Self, HttpError> {
        use rustls_pki_types::ServerName;
        Ok(match host {
            url::Host::Domain(d) => Dest {
                ip: None,
                name: d.to_owned(),
                tls: ServerName::try_from(d.to_owned())
                    .map_err(|_| HttpError::Refused(format!("bad host {d:?}")))?,
            },
            url::Host::Ipv4(ip) => Self::ip(IpAddr::V4(ip)),
            url::Host::Ipv6(ip) => Self::ip(IpAddr::V6(ip)),
        })
    }

    fn ip(ip: IpAddr) -> Self {
        Dest {
            ip: Some(ip),
            name: ip.to_string(),
            tls: rustls_pki_types::ServerName::IpAddress(ip.into()),
        }
    }
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(H2),
}

/// An HTTP/2 connection, shared by its requests, and what tells it from another one.
#[derive(Clone)]
struct H2 {
    sender: http2::SendRequest<Full<Bytes>>,
    id: Arc<()>,
}

/// What a connection was opened through: the route and its connector (`None`: direct).
type Tag = Option<(Arc<Route>, Opened)>;

fn same_tag(a: &Tag, b: &Tag) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some((ra, oa)), Some((rb, ob))) => Arc::ptr_eq(ra, rb) && oa.same(ob),
        _ => false,
    }
}

#[derive(Default)]
struct Pool {
    h2: HashMap<Origin, H2>,
    h1: HashMap<Origin, Vec<http1::SendRequest<Full<Bytes>>>>,
    /// What every connection it holds was opened through.
    tag: Tag,
}

pub struct EdgeHttpClient {
    names: Arc<UpstreamNames>,
    /// The proxy its requests tunnel through (#66); `None`: direct.
    proxy: Option<Arc<str>>,
    /// The group its names resolve through when direct; `None`: the edge's default.
    dns_group: Option<Arc<str>>,
    /// The provider's trust store (PEM): its only roots, or beside the Mozilla roots with
    /// `mozilla_roots` (#73). `None`: the Mozilla roots.
    trust_store: Option<Arc<str>>,
    mozilla_roots: bool,
    /// Extra roots beside the Mozilla roots (tests), never beside a trust store alone.
    extra_roots: Option<Arc<str>>,
    /// The TLS configuration (its root store and session cache), built for the first connection
    /// (#44): a provider that never makes an HTTP request, or is answered from its caches, never
    /// builds one. Per client, so providers share no TLS sessions; dropped with the client.
    tls: OnceLock<Option<Arc<ClientConfig>>>,
    tls_builds: AtomicU32,
    pool: Mutex<Pool>,
}

/// A request sent on a pooled HTTP/2 connection. Dropped before it is `answered` (it timed out, failed,
/// or its caller gave up first), it takes that connection out of the pool. Requests still
/// open on it go on, and one that is answered puts it back.
struct Pending<'a> {
    client: &'a EdgeHttpClient,
    origin: &'a Origin,
    id: Arc<()>,
    answered: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let mut p = self.client.pool();
        if p.h2
            .get(self.origin)
            .is_some_and(|c| Arc::ptr_eq(&c.id, &self.id))
        {
            p.h2.remove(self.origin);
        }
    }
}

impl EdgeHttpClient {
    pub fn new(names: Arc<UpstreamNames>, extra_roots: Option<Arc<str>>) -> Self {
        Self::with_trust_store(names, None, false, extra_roots)
    }

    /// A client whose HTTPS requests trust `trust_store` (PEM) when set: alone, or beside the
    /// Mozilla roots with `mozilla_roots`. The provider gets a new client when its store changes
    /// (`ProviderSpec::trust_store`).
    pub fn with_trust_store(
        names: Arc<UpstreamNames>,
        trust_store: Option<Arc<str>>,
        mozilla_roots: bool,
        extra_roots: Option<Arc<str>>,
    ) -> Self {
        Self {
            names,
            proxy: None,
            dns_group: None,
            trust_store,
            mozilla_roots,
            extra_roots,
            tls: OnceLock::new(),
            tls_builds: AtomicU32::new(0),
            pool: Mutex::new(Pool::default()),
        }
    }

    /// Routed (#66): through proxy `proxy` when set, else names resolved through `dns_group`
    /// when set.
    pub fn routed(mut self, proxy: Option<&str>, dns_group: Option<&str>) -> Self {
        self.proxy = proxy.map(Arc::from);
        self.dns_group = dns_group.map(Arc::from);
        self
    }

    /// The edge's route through the provider's proxy now: `Err` when the config doesn't define
    /// it (the request fails, never goes direct).
    fn route(&self) -> Result<Option<Arc<Route>>, HttpError> {
        let Some(id) = &self.proxy else { return Ok(None) };
        self.names
            .route(id)
            .map(Some)
            .ok_or_else(|| HttpError::Connect(format!("proxy {id} isn't in the edge's config")))
    }

    /// The TLS configuration, built once on first use (concurrent first uses wait for the one
    /// build).
    fn tls(&self) -> Option<&Arc<ClientConfig>> {
        self.tls
            .get_or_init(|| {
                self.tls_builds.fetch_add(1, Ordering::Relaxed);
                super::upstream::tls::web_client_config(
                    self.trust_store.as_deref(),
                    self.mozilla_roots,
                    self.extra_roots.as_deref(),
                    &[b"h2", b"http/1.1"],
                )
                .inspect_err(|e| tracing::warn!("lookup HTTP client: no TLS configuration: {e:#}"))
                .ok()
            })
            .as_ref()
    }

    /// How many times this client built its TLS configuration: 0 before its first connection,
    /// then 1 (#44).
    pub fn tls_builds(&self) -> u32 {
        self.tls_builds.load(Ordering::Relaxed)
    }

    /// Whether a connection opened through `tag` may still be used: direct and still direct,
    /// or through the route in force with its credentials as they are.
    fn usable(&self, tag: &Tag) -> bool {
        match (tag, self.route().ok().flatten()) {
            (None, None) => true,
            (Some((route, opened)), Some(now)) => Arc::ptr_eq(route, &now) && route.is_current(opened),
            _ => false,
        }
    }

    fn pool(&self) -> MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pooled(&self, o: &Origin) -> Option<(Sender, Tag)> {
        let mut p = self.pool();
        // Connections through a proxy since edited, or with credentials since rotated, go.
        if !self.usable(&p.tag) {
            p.h2.clear();
            p.h1.clear();
            p.tag = None;
        }
        if let Some(s) = p.h2.get(o) {
            if !s.sender.is_closed() {
                return Some((Sender::H2(s.clone()), p.tag.clone()));
            }
            p.h2.remove(o);
        }
        if let Some(list) = p.h1.get_mut(o) {
            while let Some(s) = list.pop() {
                if !s.is_closed() && s.is_ready() {
                    let tag = p.tag.clone();
                    return Some((Sender::H1(s), tag));
                }
            }
        }
        None
    }

    /// Back to the pool, unless it was opened through a route or credentials since replaced:
    /// such a connection is dropped, never handed to the next request.
    fn give_back(&self, o: &Origin, s: Sender, tag: Tag) {
        if !self.usable(&tag) {
            return;
        }
        let mut p = self.pool();
        if !same_tag(&p.tag, &tag) {
            p.h2.clear();
            p.h1.clear();
            p.tag = tag;
        }
        match s {
            Sender::H2(s) => {
                if !s.sender.is_closed() {
                    p.h2.insert(o.clone(), s);
                }
            }
            Sender::H1(s) => {
                if !s.is_closed() {
                    let list = p.h1.entry(o.clone()).or_default();
                    if list.len() < MAX_IDLE_H1 {
                        list.push(s);
                    }
                }
            }
        }
    }

    async fn connect(&self, o: &Origin, dest: &Dest, deadline: Instant) -> Result<(Sender, Tag), HttpError> {
        if let Some(route) = self.route()? {
            return self.connect_routed(route, o, dest, deadline).await;
        }
        self.connect_direct(o, dest, deadline).await.map(|s| (s, None))
    }

    async fn connect_direct(&self, o: &Origin, dest: &Dest, deadline: Instant) -> Result<Sender, HttpError> {
        let addrs: Vec<IpAddr> = match dest.ip {
            Some(ip) => vec![ip],
            None => {
                let found = self.names.lookup_in(&dest.name, self.dns_group.as_deref());
                tokio::time::timeout_at(deadline.into(), found)
                    .await
                    .map_err(|_| HttpError::Timeout)?
                    .map_err(|e| match e {
                        super::lookups::ResolveError::RouteUnavailable(r) => HttpError::RouteUnavailable(r),
                        super::lookups::ResolveError::Other(m) => HttpError::Connect(m),
                    })?
            }
        };
        let addrs = self
            .names
            .route_selector()
            .filter_ips(addrs)
            .map_err(|skip| HttpError::RouteUnavailable(skip.description().into()))?;
        let mut last = HttpError::Connect("no address".into());
        for ip in addrs.into_iter().take(4) {
            let limit = deadline.min(Instant::now() + CONNECT_TIMEOUT);
            let tcp =
                match tokio::time::timeout_at(limit.into(), TcpStream::connect(SocketAddr::new(ip, o.port)))
                    .await
                {
                    Ok(Ok(t)) => t,
                    Ok(Err(e)) => {
                        last = HttpError::Connect(crate::diag::cap(e));
                        continue;
                    }
                    Err(_) => {
                        last = HttpError::Timeout;
                        continue;
                    }
                };
            #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
            let _ = tcp.set_nodelay(true);
            let Some(tls) = self.tls() else {
                return Err(HttpError::Refused("no TLS configuration".into()));
            };
            let stream = match tokio::time::timeout_at(
                deadline.into(),
                tokio_rustls::TlsConnector::from(Arc::clone(tls)).connect(dest.tls.clone(), tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    last = HttpError::Connect(format!("TLS: {}", crate::diag::cap(e)));
                    continue;
                }
                Err(_) => return Err(HttpError::Timeout),
            };
            let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            return if is_h2 {
                h2(stream, deadline).await
            } else {
                h1(stream, deadline).await
            };
        }
        Err(last)
    }

    /// Through the provider's proxy: the destination's name goes to the proxy (no local
    /// lookup), TLS to the destination inside the tunnel.
    async fn connect_routed(
        &self,
        route: Arc<Route>,
        o: &Origin,
        dest: &Dest,
        deadline: Instant,
    ) -> Result<(Sender, Tag), HttpError> {
        if let Some(skip) = self
            .names
            .route_selector()
            .check_proxy(route.address().ip(), true)
            .skip_reason()
        {
            return Err(HttpError::RouteUnavailable(skip.description().into()));
        }
        let destination = match dest.ip {
            Some(ip) => picket_proxy::Destination::Address(SocketAddr::new(ip, o.port)),
            None => picket_proxy::Destination::Name {
                host: &dest.name,
                port: o.port,
            },
        };
        let limit = deadline.min(Instant::now() + CONNECT_TIMEOUT);
        let (tunnel, opened) = route
            .connect(destination, limit)
            .await
            .map_err(HttpError::Connect)?;
        let Some(tls) = self.tls() else {
            return Err(HttpError::Refused("no TLS configuration".into()));
        };
        let stream = tokio::time::timeout_at(
            deadline.into(),
            tokio_rustls::TlsConnector::from(Arc::clone(tls)).connect(dest.tls.clone(), tunnel),
        )
        .await
        .map_err(|_| HttpError::Timeout)?
        .map_err(|e| HttpError::Connect(format!("TLS: {}", crate::diag::cap(e))))?;
        let sender = if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
            h2(stream, deadline).await
        } else {
            h1(stream, deadline).await
        }?;
        Ok((sender, Some((route, opened))))
    }
}

async fn h1<S>(io: S, deadline: Instant) -> Result<Sender, HttpError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (s, conn) = tokio::time::timeout_at(
        deadline.into(),
        http1::Builder::new()
            .max_buf_size(MAX_HEADER_BYTES.max(8192))
            .max_headers(MAX_H1_HEADERS)
            .handshake(TokioIo::new(io)),
    )
    .await
    .map_err(|_| HttpError::Timeout)?
    .map_err(|e| HttpError::Connect(crate::diag::cap(e)))?;
    tokio::spawn(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "connection driver errors are surfaced via request senders"
        )]
        let _ = conn.await;
    });
    Ok(Sender::H1(s))
}

async fn h2<S>(io: S, deadline: Instant) -> Result<Sender, HttpError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (s, conn) = tokio::time::timeout_at(
        deadline.into(),
        http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(u32::try_from(MAX_HEADER_BYTES).unwrap_or(u32::MAX))
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_while_idle(false)
            .timer(hyper_util::rt::TokioTimer::new())
            .handshake(TokioIo::new(io)),
    )
    .await
    .map_err(|_| HttpError::Timeout)?
    .map_err(|e| HttpError::Connect(crate::diag::cap(e)))?;
    tokio::spawn(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "connection driver errors are surfaced via request senders"
        )]
        let _ = conn.await;
    });
    Ok(Sender::H2(H2 {
        sender: s,
        id: Arc::default(),
    }))
}

#[async_trait]
impl HttpClient for EdgeHttpClient {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        let deadline = Instant::now() + req.timeout;
        if req.url.scheme() != "https" {
            return Err(HttpError::Refused(format!(
                "scheme {:?}: only https is allowed",
                req.url.scheme()
            )));
        }
        if !req.url.username().is_empty() || req.url.password().is_some() {
            return Err(HttpError::Refused(
                "the URL can't hold a user name or password; use a header with a secret".into(),
            ));
        }
        let (Some(host), Some(parsed)) = (req.url.host_str(), req.url.host()) else {
            return Err(HttpError::Refused("no host".into()));
        };
        let dest = Dest::of(parsed)?;
        let port = req
            .url
            .port_or_known_default()
            .ok_or_else(|| HttpError::Refused("no port".into()))?;
        let origin = Origin {
            host: host.to_owned(),
            port,
        };
        let path = match req.url.query() {
            Some(q) => format!("{}?{}", req.url.path(), q),
            None => req.url.path().to_owned(),
        };
        let authority = match port {
            443 => origin.host.clone(),
            _ => format!("{}:{}", origin.host, port),
        };
        let body = Bytes::from(req.body.clone().unwrap_or_default());
        let build = |h2: bool| {
            let uri = if h2 {
                format!("https://{authority}{path}")
            } else {
                path.clone()
            };
            let mut b = Request::builder().method(req.method.clone()).uri(uri);
            if !h2 {
                b = b.header(header::HOST, &authority);
            }
            for (k, v) in req.headers.iter() {
                if [
                    header::HOST,
                    header::CONNECTION,
                    header::TRANSFER_ENCODING,
                    header::ACCEPT_ENCODING,
                ]
                .contains(k)
                {
                    continue;
                }
                b = b.header(k, v);
            }
            b = b.header(header::ACCEPT_ENCODING, "identity");
            if !req.headers.contains_key(header::USER_AGENT) {
                b = b.header(header::USER_AGENT, picket_lookup::user_agent());
            }
            b.body(Full::new(body.clone()))
                .map_err(|e| HttpError::Refused(crate::diag::cap(e)))
        };
        let (mut sender, mut tag) = match self.pooled(&origin) {
            Some(s) => s,
            None => self.connect(&origin, &dest, deadline).await?,
        };
        let mut pending = match &sender {
            Sender::H1(_) => None,
            Sender::H2(s) => Some(Pending {
                client: self,
                origin: &origin,
                id: Arc::clone(&s.id),
                answered: false,
            }),
        };
        let first = match &mut sender {
            Sender::H1(s) => tokio::time::timeout_at(deadline.into(), s.send_request(build(false)?)).await,
            Sender::H2(s) => {
                tokio::time::timeout_at(deadline.into(), s.sender.send_request(build(true)?)).await
            }
        };
        let resp = match first {
            Err(_) => return Err(HttpError::Timeout),
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) if e.is_closed() || e.is_canceled() => {
                // A pooled connection that went away: once more on a fresh one.
                (sender, tag) = self.connect(&origin, &dest, deadline).await?;
                let again = match &mut sender {
                    Sender::H1(s) => {
                        tokio::time::timeout_at(deadline.into(), s.send_request(build(false)?)).await
                    }
                    Sender::H2(s) => {
                        tokio::time::timeout_at(deadline.into(), s.sender.send_request(build(true)?)).await
                    }
                };
                match again {
                    Err(_) => return Err(HttpError::Timeout),
                    Ok(Ok(resp)) => resp,
                    Ok(Err(e)) => return Err(HttpError::Transport(crate::diag::cap(e))),
                }
            }
            Ok(Err(e)) => return Err(HttpError::Transport(crate::diag::cap(e))),
        };
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let collected = tokio::time::timeout_at(
            deadline.into(),
            Limited::new(resp.into_body(), req.max_body).collect(),
        )
        .await
        .map_err(|_| HttpError::Timeout)?
        .map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                HttpError::BodyTooLarge { limit: req.max_body }
            } else {
                HttpError::Transport(crate::diag::cap(e))
            }
        })?;
        if let Some(p) = &mut pending {
            p.answered = true;
        }
        self.give_back(&origin, sender, tag);
        Ok(HttpResponse {
            status,
            headers,
            body: collected.to_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str) -> HttpRequest {
        HttpRequest {
            method: http::Method::GET,
            url: url::Url::parse(url).unwrap(),
            headers: http::HeaderMap::new(),
            body: None,
            timeout: Duration::from_secs(5),
            max_body: 1 << 16,
        }
    }

    /// The TLS name comes from the parsed host: an IP literal (IPv6 included, whose host text
    /// is bracketed) is an IP name, a domain a DNS name. No socket needed.
    #[test]
    fn tls_names_follow_the_parsed_host() {
        use rustls_pki_types::ServerName;
        let v6: std::net::Ipv6Addr = "fd00::53".parse().unwrap();
        let d = Dest::of(url::Host::Ipv6(v6)).unwrap();
        assert_eq!(d.ip, Some(IpAddr::V6(v6)));
        assert_eq!(d.tls, ServerName::IpAddress(IpAddr::V6(v6).into()));
        let v4 = std::net::Ipv4Addr::new(192, 0, 2, 53);
        assert_eq!(
            Dest::of(url::Host::Ipv4(v4)).unwrap().tls,
            ServerName::IpAddress(IpAddr::V4(v4).into())
        );
        let d = Dest::of(url::Host::Domain("api.example")).unwrap();
        assert_eq!((d.ip, d.name.as_str()), (None, "api.example"));
        assert_eq!(d.tls, ServerName::try_from("api.example").unwrap());
        // As a request's URL parses: the bracketed host text isn't what the name is made from.
        let u = url::Url::parse("https://[fd00::53]:8443/v1/x").unwrap();
        assert_eq!(u.host_str(), Some("[fd00::53]"));
        assert_eq!(
            Dest::of(u.host().unwrap()).unwrap().tls,
            ServerName::IpAddress(IpAddr::V6(v6).into())
        );
    }

    /// Only HTTPS goes out, as from core's clients; a plain `http://` request is refused before any
    /// connection, and so is a URL with a user name or a password.
    #[tokio::test]
    async fn plain_http_and_user_info_are_refused() {
        let c = EdgeHttpClient::new(Arc::new(UpstreamNames::detached()), None);
        for url in ["http://127.0.0.1:9/v1/x?key=k", "ftp://127.0.0.1/x"] {
            let e = c.send(request(url)).await.unwrap_err();
            assert!(
                matches!(&e, HttpError::Refused(m) if m.contains("only https")),
                "{url}: {e:?}"
            );
        }
        for url in ["https://user@127.0.0.1:9/v1/x", "https://:key@127.0.0.1:9/v1/x"] {
            let e = c.send(request(url)).await.unwrap_err();
            assert!(
                matches!(&e, HttpError::Refused(m) if m.contains("user name or password")),
                "{url}: {e:?}"
            );
        }
        assert_eq!(c.tls_builds(), 0, "a refused request builds no TLS configuration");
    }

    /// An HTTPS API at an IP literal, IPv6 included: the certificate is checked against the IP
    /// (the bracketed host text isn't a server name). Requests carry Chrome's `User-Agent`
    /// unless the provider sets its own, and always ask for an uncompressed body.
    #[tokio::test]
    async fn https_to_ip_literals_checks_the_ip_name() {
        let both: &[&[u8]] = &[b"h2", b"http/1.1"];
        for (bind, host, alpn) in [
            ("127.0.0.1:0", "127.0.0.1", both),
            ("[::1]:0", "[::1]", both),
            ("127.0.0.1:0", "127.0.0.1", &[b"http/1.1"]),
        ] {
            let Ok(l) = tokio::net::TcpListener::bind(bind).await else {
                eprintln!("skipped {bind}: no such address here");
                continue;
            };
            let ip = host.trim_start_matches('[').trim_end_matches(']');
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let cert = rcgen::CertificateParams::new(vec![ip.to_owned()])
                .unwrap()
                .self_signed(&kp)
                .unwrap();
            let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
            let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
            sc.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
            let port = l.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                loop {
                    let Ok((c, _)) = l.accept().await else { return };
                    let Ok(tls) = acceptor.accept(c).await else {
                        continue;
                    };
                    // Answers with the request's `User-Agent` fields, one per line, in a header with
                    // its version, target and `Host`, and with its `Accept-Encoding` fields.
                    let svc =
                        hyper::service::service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                            let agents: Vec<&[u8]> = req
                                .headers()
                                .get_all(header::USER_AGENT)
                                .iter()
                                .map(|v| v.as_bytes())
                                .collect();
                            let host = req.headers().get(header::HOST).map(|h| h.to_str().unwrap());
                            let line = format!("{:?} {} {host:?}", req.version(), req.uri());
                            let body = Full::new(Bytes::from(agents.join(&b'\n')));
                            let mut resp = hyper::Response::builder().header("x-request", line);
                            for coding in req.headers().get_all(header::ACCEPT_ENCODING) {
                                resp = resp.header("x-accept-encoding", coding);
                            }
                            resp.body(body)
                        });
                    tokio::spawn(async move {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "test mock server/client I/O where peer may disconnect"
                        )]
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });
            let c = EdgeHttpClient::new(Arc::new(UpstreamNames::detached()), Some(cert.pem().into()));
            assert_eq!(c.tls_builds(), 0, "{host}: no TLS configuration before a request");
            // #44: concurrent first requests build the TLS configuration once; later ones reuse it.
            let url = format!("https://{host}:{port}/v1/x");
            let first = futures_util::future::join_all((0..8).map(|_| c.send(request(&url)))).await;
            let codings = |r: &HttpResponse| -> Vec<http::HeaderValue> {
                r.headers.get_all("x-accept-encoding").iter().cloned().collect()
            };
            for r in first.into_iter().chain([c.send(request(&url)).await]) {
                let r = r.unwrap_or_else(|e| panic!("{host}: {e:?}"));
                assert_eq!(codings(&r), ["identity"], "{host}");
                // One field, Chrome's, whichever major the process names now.
                let agent = String::from_utf8_lossy(&r.body);
                assert_eq!(r.status, 200, "{host}");
                if alpn.len() == 1 {
                    let line = format!("HTTP/1.1 /v1/x Some(\"{host}:{port}\")");
                    assert_eq!(r.headers["x-request"], line);
                }
                assert!(
                    agent.starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
                        && agent.contains(" Chrome/")
                        && !agent.contains('\n'),
                    "{host}: {agent}"
                );
            }
            assert_eq!(c.tls_builds(), 1, "{host}");
            // A provider's own `User-Agent` replaces the default; its `Accept-Encoding` doesn't.
            let mut own = request(&url);
            own.headers.insert(
                header::USER_AGENT,
                http::HeaderValue::from_static("lookup-agent/1"),
            );
            own.headers
                .insert(header::ACCEPT_ENCODING, http::HeaderValue::from_static("gzip"));
            let r = c.send(own).await.unwrap_or_else(|e| panic!("{host}: {e:?}"));
            assert_eq!(r.body.as_slice(), b"lookup-agent/1", "{host}");
            assert_eq!(codings(&r), ["identity"], "{host}");
            server.abort();
        }
    }

    /// A provider's trust store replaces the roots (decision record 0220): the server's own
    /// certificate as the store is trusted; another store is refused even though the test hook's
    /// extra roots hold the server's certificate, since nothing but the store is trusted.
    #[tokio::test]
    async fn a_trust_store_is_the_only_roots() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let other_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let other = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&other_kp)
            .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
        let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((c, _)) = l.accept().await else { return };
                let Ok(tls) = acceptor.accept(c).await else {
                    continue;
                };
                let svc = hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from_static(
                        b"ok",
                    ))))
                });
                tokio::spawn(async move {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test mock server/client I/O where peer may disconnect"
                    )]
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        let url = format!("https://127.0.0.1:{port}/v1/x");
        let names = || Arc::new(UpstreamNames::detached());
        let trusted = EdgeHttpClient::with_trust_store(names(), Some(cert.pem().into()), false, None);
        let r = trusted.send(request(&url)).await.unwrap();
        assert_eq!(r.status, 200);
        let elsewhere = EdgeHttpClient::with_trust_store(
            names(),
            Some(other.pem().into()),
            false,
            Some(cert.pem().into()),
        );
        assert!(
            elsewhere.send(request(&url)).await.is_err(),
            "only the store is trusted"
        );
        // Without a store the test hook's extra root applies beside the Mozilla roots.
        let public = EdgeHttpClient::new(names(), Some(cert.pem().into()));
        assert_eq!(public.send(request(&url)).await.unwrap().status, 200);
        // #73: a store that adds the Mozilla roots (the extra root stands in for them) trusts
        // them beside its own certificates.
        let beside = EdgeHttpClient::with_trust_store(
            names(),
            Some(other.pem().into()),
            true,
            Some(cert.pem().into()),
        );
        assert_eq!(beside.send(request(&url)).await.unwrap().status, 200);
        server.abort();
    }

    /// #66: a provider with a proxy sends each request through it, the destination's name
    /// resolved by the proxy (the client's own names resolve nothing here); with the proxy
    /// offline the request fails and nothing reaches the server directly; a proxy the config
    /// doesn't define fails the request too.
    #[tokio::test]
    async fn a_routed_provider_tunnels_by_name_and_never_falls_back() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["api.example".to_owned(), "127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
        let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((c, _)) = api.accept().await {
                counted.fetch_add(1, SeqCst);
                let Ok(tls) = acceptor.accept(c).await else {
                    continue;
                };
                let svc = hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from_static(
                        b"ok",
                    ))))
                });
                tokio::spawn(async move {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test server; the client may hang up"
                    )]
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        // An HTTP CONNECT proxy that resolves `api.example` itself.
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let proxy_task = tokio::spawn(async move {
            let mut held = tokio::task::JoinSet::new();
            while let Ok((mut c, _)) = proxy.accept().await {
                let log = Arc::clone(&log);
                held.spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(c.read_u8().await.unwrap());
                    }
                    let head = String::from_utf8(head).unwrap();
                    log.lock().unwrap().push(head.lines().next().unwrap().to_owned());
                    let mut up = tokio::net::TcpStream::connect(api_addr).await.unwrap();
                    c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    #[expect(clippy::let_underscore_must_use, reason = "test relay")]
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                });
            }
        });
        // The edge's routes, as its config gives them.
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let pool = super::super::upstream::UpstreamPool::new(
            crate::metrics::Metrics::new(),
            crate::conditions::Conditions::new(logs),
        );
        let cfg: picket_api::edge_config::EdgeConfig = serde_json::from_value(serde_json::json!({
            "proxies": {"p": {"protocol": "http", "address": proxy_addr.to_string()}},
        }))
        .unwrap();
        assert!(pool.configure(&cfg).is_empty());
        let resolver = super::super::resolve::Resolver::new(
            super::super::cache::DnsCache::new(Default::default()),
            Arc::clone(&pool),
        );
        let names = Arc::new(UpstreamNames::new(Arc::downgrade(&resolver)));
        let url = format!("https://api.example:{}/v1/x", api_addr.port());
        let routed = |proxy: &str| {
            EdgeHttpClient::with_trust_store(Arc::clone(&names), Some(cert.pem().into()), false, None)
                .routed(Some(proxy), None)
        };
        let c = routed("p");
        let r = c.send(request(&url)).await.unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(
            *seen.lock().unwrap(),
            [format!("CONNECT api.example:{} HTTP/1.1", api_addr.port())]
        );
        let e = routed("missing").send(request(&url)).await.unwrap_err();
        assert!(
            matches!(&e, HttpError::Connect(m) if m.contains("missing")),
            "{e:?}"
        );
        proxy_task.abort();
        // The API by its address: reachable directly, as an unrouted control request shows, so
        // a fallback to a direct connection would reach it.
        let by_ip = format!("https://127.0.0.1:{}/v1/x", api_addr.port());
        let direct = EdgeHttpClient::with_trust_store(
            Arc::new(UpstreamNames::detached()),
            Some(cert.pem().into()),
            false,
            None,
        );
        let before = accepts.load(SeqCst);
        let r = direct.send(request(&by_ip)).await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(
            accepts.load(SeqCst),
            before + 1,
            "the control request reached the API"
        );
        let before = accepts.load(SeqCst);
        let fresh = routed("p");
        assert!(fresh.send(request(&by_ip)).await.is_err(), "proxy offline");
        assert!(fresh.send(request(&url)).await.is_err(), "proxy offline");
        assert_eq!(accepts.load(SeqCst), before, "nothing connected directly");
    }

    /// Issue #2518: a pooled HTTP/2 connection that stopped answering, as after a WAN change, isn't used
    /// again once a request on it got no answer: neither when the client's own timeout ran out nor when
    /// the caller dropped the request first, as the lookup client's deadline does.
    #[tokio::test]
    async fn a_connection_without_an_answer_is_replaced() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
        let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
        sc.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        // Connections up to this one no longer answer; each answers with its number.
        let silent = Arc::new(AtomicUsize::new(0));
        let silent2 = Arc::clone(&silent);
        let server = tokio::spawn(async move {
            let mut n = 0;
            while let Ok((c, _)) = l.accept().await {
                n += 1;
                let tls = acceptor.accept(c).await.unwrap();
                let silent = Arc::clone(&silent2);
                let svc = hyper::service::service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                    let dead = n <= silent.load(SeqCst);
                    async move {
                        if dead {
                            std::future::pending::<()>().await;
                        }
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from(
                            n.to_string(),
                        ))))
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc),
                );
            }
        });
        let c = EdgeHttpClient::with_trust_store(
            Arc::new(UpstreamNames::detached()),
            Some(cert.pem().into()),
            false,
            None,
        );
        let url = format!("https://127.0.0.1:{port}/v1/x");
        let by = async |c: &EdgeHttpClient| c.send(request(&url)).await.map(|r| r.body);
        assert_eq!(by(&c).await.unwrap(), b"1");
        assert_eq!(by(&c).await.unwrap(), b"1", "the connection is reused");
        let short = HttpRequest {
            timeout: Duration::from_millis(200),
            ..request(&url)
        };
        silent.store(1, SeqCst);
        assert_eq!(c.send(short).await.unwrap_err(), HttpError::Timeout);
        assert_eq!(by(&c).await.unwrap(), b"2", "a new connection after the timeout");
        silent.store(2, SeqCst);
        tokio::time::timeout(Duration::from_millis(200), c.send(request(&url)))
            .await
            .unwrap_err();
        assert_eq!(
            by(&c).await.unwrap(),
            b"3",
            "a new connection after the caller gave up"
        );
        server.abort();
    }
}
