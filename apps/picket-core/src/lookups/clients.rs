//! Core's connections for lookup providers (providers.md §4 `LookupCtx`; core.md §7): an HTTP/2
//! client and a DNS server client per provider, never shared, replaced when the provider's config
//! changes (the `LookupClient` asks its [`picket_lookup::ConnectionFactory`] again).
//!
//! - **Settings reach their user** (README §2; core.md §11): the factory and every provider's
//!   HTTP client read core's current connection options ([`LiveOptions`]: the `resolver` and the
//!   test overrides) rather than a copy taken when the client was built. A new `resolver` bumps
//!   the options' version; each provider's HTTP client then rebuilds its connections before its
//!   next request, keeping the provider's breaker, pause and token bucket.
//!
//! - **HTTP** ([`CoreHttp`]): `reqwest` over rustls with the Mozilla roots, or the provider's
//!   trust store, alone or beside them as the store says (#73; one provider's store never vouches
//!   for another's servers), HTTPS only, HTTP/2
//!   where the server offers it, **no redirect followed** (a 3xx comes back as a response, so
//!   credentials never cross a redirect, README §2 Secrets), host names resolved by core's
//!   `resolver` (core.md §11). `timeout` bounds the whole exchange and the body is read up to
//!   `max_body` bytes. Errors never carry a URL (a URL may hold a resolved secret).
//! - **DNS servers** ([`CoreDns`]): one query to a server the provider names, by IP, never through
//!   `resolver` (providers.md §5 `dns`), connecting within `CONNECT_TIMEOUT` (running out of it is
//!   a connect failure, not a timeout): `udp` (answers up to 65,535 bytes, matched by the query's
//!   id from the server's own address), `tcp` and `dot` (one length-prefixed message; DoT over
//!   rustls with the server's `tls_host` and trust store) or `doh` (POST
//!   `application/dns-message` to `https://<tls_host>:<port><path>`, connected to the IP). The
//!   answer goes back unchecked: the module checks it with the edge's upstream-answer code.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use picket_api::edge_config::UpstreamProtocol;
use picket_lookup::{
    Connections, DnsClientError, DnsServer, DnsServerClient, HttpClient, HttpError, HttpRequest, HttpResponse,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::modules::download::client::{HttpOptions, HttpRoute, ProxyWatch, RelayClient, Transport};
use std::sync::PoisonError;

/// Most response headers kept (README §2 Bounded).
const MAX_HEADERS: usize = 100;
/// The largest DNS message (16-bit length).
const MAX_DNS: usize = 65_535;
/// DoH clients one provider keeps (one per server it names; README §2 Bounded).
const MAX_DOH_CLIENTS: usize = 16;
/// How long connecting to a TCP, DoT or DoH server (and its TLS handshake) may take before the
/// server counts as unreachable (`DnsClientError::Connect`), not as a request that timed out: a
/// server behind a firewall that drops packets is unreachable, not slow (#72: the DNSSEC audit
/// waits for a reachable member instead of spending attempts on it).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Connects within [`CONNECT_TIMEOUT`]; running out of it is a connect failure.
async fn connecting<T, E: std::fmt::Display>(
    f: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, DnsClientError> {
    match tokio::time::timeout(CONNECT_TIMEOUT, f).await {
        Ok(r) => r.map_err(|e| DnsClientError::Connect(e.to_string())),
        Err(_) => Err(DnsClientError::Connect(format!(
            "connecting timed out after {} s",
            CONNECT_TIMEOUT.as_secs()
        ))),
    }
}

/// The roots a DNS server's connection trusts: its trust store's certificates, alone or beside
/// the Mozilla roots (and the test hook's extra roots) as the store says (#73), or the Mozilla
/// roots and the extra roots without a store.
fn roots(extra: &[Vec<u8>], s: &DnsServer) -> anyhow::Result<rustls::RootCertStore> {
    crate::modules::download::client::store_roots(
        s.trust_store.as_deref(),
        s.mozilla_roots,
        extra,
        "trust_store",
    )
}

fn tls_config(roots: rustls::RootCertStore, alpn: &[&[u8]]) -> anyhow::Result<rustls::ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(crate::identity::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(tls)
}

/// The bound on an error's text. It is far over what the `LookupClient` keeps of a message
/// ([`picket_lookup::client::MAX_MESSAGE`]): that one removes the provider's secrets and shortens
/// afterwards, and wouldn't recognise a secret that was cut in half here.
const MAX_ERROR: usize = 8 << 10;

/// An error's text for the caller, on one line.
fn error_text(text: &str) -> String {
    crate::util::sanitize_for_message(text, MAX_ERROR)
}

/// A `reqwest` error's text without its URL.
fn reqwest_text(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    let mut depth = 0;
    while let Some(s) = src {
        if depth >= 4 {
            break;
        }
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
        depth += 1;
    }
    error_text(&msg)
}

/// The wall clock core's lookups read: the clients stamp `obtained_at` with it and the queue's
/// deadlines come from it ([`super::Lookups::now`]). It is the system clock. It counts as
/// synchronised only while core's [`crate::clock::Clock`] says so (not before it is linked), so a
/// client makes no call on an unsynchronised clock, even one that lost its synchronisation while
/// the lookup waited for a token ([`picket_lookup::Clock::synced`]).
#[derive(Debug, Default)]
pub struct WallClock {
    /// What tests add to the system clock (`super::Lookups::simulate_clock_offset`).
    #[cfg(feature = "testkit")]
    offset_ms: std::sync::atomic::AtomicI64,
    sync: std::sync::OnceLock<Arc<crate::clock::Clock>>,
}

impl WallClock {
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_offset(&self, offset: jiff::SignedDuration) {
        let ms = i64::try_from(offset.as_millis()).unwrap_or(if offset.is_negative() {
            i64::MIN
        } else {
            i64::MAX
        });
        self.offset_ms.store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    /// Links core's synchronisation flag (once; later calls keep the first).
    pub fn follow(&self, clock: &Arc<crate::clock::Clock>) {
        #[expect(clippy::let_underscore_must_use, reason = "OnceLock: first setter wins")]
        let _ = self.sync.set(clock.clone());
    }
}

impl picket_lookup::Clock for WallClock {
    fn now(&self) -> jiff::Timestamp {
        let now = self
            .sync
            .get()
            .map_or_else(crate::clock::host_now, |clock| clock.now());
        #[cfg(feature = "testkit")]
        let now = picket_api::time::saturating_add(
            now,
            jiff::SignedDuration::from_millis(self.offset_ms.load(std::sync::atomic::Ordering::SeqCst)),
        );
        now
    }

    fn synced(&self) -> bool {
        self.sync.get().is_some_and(|c| c.synced())
    }
}

/// A lookup provider's own HTTP route on core (#66): through its proxy (its id, and the route
/// resolved with its credentials or why it can't be), or direct with its names resolved through its
/// `dns_group`. A provider with neither follows core's resolver.
#[derive(Clone, Debug, PartialEq)]
pub enum ProviderRoute {
    /// The proxy, the epoch of its endpoint the route was read for (`ProxyDialer::epoch_of`),
    /// and the route.
    Proxy(
        String,
        u64,
        Result<crate::modules::download::client::HttpRoute, String>,
    ),
    Group(crate::modules::download::client::resolver::ResolverGroup),
}

/// The options' version, core's options, and each provider's own route.
type Current = (u64, Arc<HttpOptions>, Arc<BTreeMap<String, ProviderRoute>>);

/// Core's current connection options for lookup providers (module docs), shared by the factory
/// and every provider's HTTP client, and each provider's own route.
#[derive(Default)]
pub struct LiveOptions {
    current: Mutex<Current>,
}

impl LiveOptions {
    pub fn new(opts: HttpOptions) -> Self {
        Self {
            current: Mutex::new((0, Arc::new(opts), Arc::default())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Current> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The options now, and their version.
    pub fn get(&self) -> (u64, Arc<HttpOptions>) {
        let g = self.lock();
        (g.0, g.1.clone())
    }

    /// The options for provider `provider` now, its own route applied, and their version.
    fn for_provider(&self, provider: &str) -> (u64, Result<HttpOptions, String>) {
        let g = self.lock();
        let mut opts = (*g.1).clone();
        let opts = match g.2.get(provider) {
            None => Ok(opts),
            Some(ProviderRoute::Proxy(_, _, Err(e))) => Err(e.clone()),
            Some(ProviderRoute::Proxy(id, epoch, Ok(route))) => {
                // The proxy resolves the destination's name: no resolver, no host overrides.
                opts.proxy = Some(route.clone());
                // Its requests tell core's dialer whether they reached the proxy (#303).
                opts.proxy_watch = opts.dialer.clone().map(|dialer| ProxyWatch {
                    proxy: id.clone(),
                    epoch: *epoch,
                    dialer,
                });
                opts.resolver = None;
                opts.resolve.clear();
                Ok(opts)
            }
            Some(ProviderRoute::Group(group)) => {
                opts.resolver = Some(group.clone());
                Ok(opts)
            }
        };
        (g.0, opts)
    }

    /// Replaces the options when they differ; true when they did (a new version).
    pub fn set(&self, opts: HttpOptions) -> bool {
        let mut g = self.lock();
        if same_options(&g.1, &opts) {
            return false;
        }
        g.0 = g.0.wrapping_add(1);
        g.1 = Arc::new(opts);
        true
    }

    /// Replaces the providers' own routes when they differ (a proxy, its definition or its
    /// credentials, or a DNS group changed); true when they did: every provider's client is
    /// built again.
    pub fn set_routes(&self, routes: BTreeMap<String, ProviderRoute>) -> bool {
        let mut g = self.lock();
        if *g.2 == routes {
            return false;
        }
        g.0 = g.0.wrapping_add(1);
        g.2 = Arc::new(routes);
        true
    }
}

/// True when two option sets make the same connections.
fn same_options(a: &HttpOptions, b: &HttpOptions) -> bool {
    let same_arc = |x: &Option<Arc<picket_proxy::RouteSelector>>,
                    y: &Option<Arc<picket_proxy::RouteSelector>>| match (x, y) {
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        (None, None) => true,
        _ => false,
    };
    a.proxy == b.proxy
        && a.resolver == b.resolver
        && a.resolve == b.resolve
        && a.extra_roots == b.extra_roots
        && a.trust_store == b.trust_store
        && a.mozilla_roots == b.mozilla_roots
        && a.connect_timeout == b.connect_timeout
        && a.max_redirects == b.max_redirects
        && a.dialer == b.dialer
        && same_arc(&a.routes, &b.routes)
}

/// One provider's HTTP client, built from core's current options with the provider's own roots,
/// and rebuilt when they change.
pub struct CoreHttp {
    live: Option<Arc<LiveOptions>>,
    /// The provider it serves: its own route ([`ProviderRoute`]) applies.
    provider: String,
    /// The provider's trust store (PEM): the only roots its requests trust, or beside the Mozilla
    /// roots with `mozilla_roots`; `None` for the Mozilla roots. A new store gives the provider a
    /// new client (`ProviderSpec::trust_store`).
    trust_store: Option<String>,
    mozilla_roots: bool,
    /// The options' version it was built from; `None` for a client to replace ([`Pending`]).
    built: Mutex<(Option<u64>, BuiltClient)>,
}

/// A request on a provider's client. Dropped before it `ended` (it timed out, or the lookup's own
/// deadline passed first), it gives the provider a new client, and so a new connection: an HTTP/2 one
/// that died without a word (a WAN change) would otherwise take every request until TCP gives up on it.
/// Requests still open on the old client go on.
struct Pending<'a> {
    http: &'a CoreHttp,
    built: Arc<Built>,
    ended: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        let mut g = self.http.built.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(&g.1, Ok(b) if Arc::ptr_eq(b, &self.built)) {
            g.0 = None;
        }
    }
}

/// A provider's client, or why it can't be built.
type BuiltClient = Result<Arc<Built>, String>;

/// A provider's HTTP client, the proxy it goes through, and who hears whether it was reached.
struct Built {
    client: Transport,
    proxy: Option<crate::modules::download::client::HttpRoute>,
    proxy_watch: Option<ProxyWatch>,
    routes: Option<Arc<picket_proxy::RouteSelector>>,
}

impl Built {
    fn of(opts: &HttpOptions) -> anyhow::Result<Self> {
        Ok(Self {
            client: build_http(opts)?,
            proxy: opts.proxy.clone(),
            proxy_watch: opts.proxy_watch.clone(),
            routes: opts.routes.clone(),
        })
    }
}

impl CoreHttp {
    /// A client that follows `live` (module docs), trusting `trust_store` when set: alone, or
    /// beside the Mozilla roots with `mozilla_roots`.
    pub fn following(
        live: Arc<LiveOptions>,
        provider: &str,
        trust_store: Option<String>,
        mozilla_roots: bool,
    ) -> Self {
        let (v, opts) = live.for_provider(provider);
        let built = opts.and_then(|o| {
            Built::of(&with_roots(&o, &trust_store, mozilla_roots))
                .map(Arc::new)
                .map_err(|e| format!("{e:#}"))
        });
        Self {
            live: Some(live),
            provider: provider.to_owned(),
            trust_store,
            mozilla_roots,
            built: Mutex::new((Some(v), built)),
        }
    }

    /// A client of fixed options.
    pub fn new(opts: &HttpOptions) -> anyhow::Result<Self> {
        Ok(Self {
            live: None,
            provider: String::new(),
            trust_store: opts.trust_store.clone(),
            mozilla_roots: opts.mozilla_roots,
            built: Mutex::new((Some(0), Ok(Arc::new(Built::of(opts)?)))),
        })
    }

    /// The client for the current options (rebuilt first when they changed, or when a request on it
    /// got no answer).
    fn client(&self) -> Result<Arc<Built>, HttpError> {
        let mut g = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(live) = &self.live {
            let (v, opts) = live.for_provider(&self.provider);
            if g.0 != Some(v) {
                *g = (
                    Some(v),
                    opts.and_then(|o| {
                        Built::of(&with_roots(&o, &self.trust_store, self.mozilla_roots))
                            .map(Arc::new)
                            .map_err(|e| format!("{e:#}"))
                    }),
                );
            }
        }
        g.1.clone()
            .map_err(|e| HttpError::Refused(format!("cannot build the provider's HTTP client: {e}")))
    }
}

/// Core's options with a provider's own roots.
fn with_roots(opts: &HttpOptions, trust_store: &Option<String>, mozilla_roots: bool) -> HttpOptions {
    HttpOptions {
        trust_store: trust_store.clone(),
        mozilla_roots,
        ..opts.clone()
    }
}

/// Builds the HTTP client of `opts` (module docs). With a proxy (#66), every request tunnels
/// through it by name, the proxy's own certificate checked against its trust store and the
/// destination's against the provider's roots; no name is resolved here. Through an mTLS relay
/// (#327) every request goes to the relay's origin, the destination's name checked inside.
fn build_http(opts: &HttpOptions) -> anyhow::Result<Transport> {
    let mut tls = crate::modules::download::client::client_tls(opts)?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let idle = Duration::from_secs(90);
    if let Some(HttpRoute::Relay(relay)) = &opts.proxy {
        return Ok(Transport::Relay(RelayClient::new(
            relay.clone(),
            tls,
            None,
            opts.connect_timeout,
            idle,
            8,
        )));
    }
    let mut b = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .gzip(true)
        .no_proxy()
        .referer(false)
        // The resolver group's lookup comes on top of the TCP/TLS budget (`lookup_budget`).
        .connect_timeout(
            opts.connect_timeout
                + crate::modules::download::client::resolver::lookup_budget(opts.resolver.as_ref()),
        )
        .pool_idle_timeout(idle)
        .pool_max_idle_per_host(8);
    if let Some(route) = &opts.proxy {
        return Ok(Transport::Reqwest(route.configure_http(b)?.build()?));
    }
    for (host, addr) in &opts.resolve {
        b = b.resolve(host, *addr);
    }
    if let Some(group) = &opts.resolver {
        let r = crate::modules::download::client::resolver::CoreResolver::with_routes(
            group,
            opts.routes.clone(),
            opts.resolver_observer.clone(),
        )?;
        #[cfg(feature = "testkit")]
        let r = r.with_answer_port(opts.test_dns_port);
        b = b.dns_resolver(Arc::new(r));
    } else if let Some(routes) = &opts.routes {
        b = b.dns_resolver(Arc::new(
            crate::modules::download::client::resolver::SystemRouteResolver::new(Arc::clone(routes)),
        ));
    }
    Ok(Transport::Reqwest(b.build()?))
}

impl CoreHttp {
    async fn exchange(built: &Built, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        if req.url.scheme() != "https" {
            return Err(HttpError::Refused("lookup providers are HTTPS only".into()));
        }
        if let Some(route) = &built.proxy {
            route
                .validate_http_destination(&req.url)
                .map_err(|e| HttpError::Refused(format!("{e:#}")))?;
            let skip = if let Some(watch) = &built.proxy_watch {
                watch.dialer.0.route_status(&watch.proxy).skip_reason()
            } else {
                built
                    .routes
                    .as_ref()
                    .and_then(|r| r.check_proxy(route.address().ip(), true).skip_reason())
            };
            if let Some(skip) = skip {
                return Err(HttpError::RouteUnavailable(skip.to_string()));
            }
        } else if let Some(routes) = &built.routes {
            let host_ip = match req.url.host() {
                Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
                _ => None,
            };
            if let Some(ip) = host_ip
                && let Some(skip) = routes.check(ip).skip_reason()
            {
                return Err(HttpError::RouteUnavailable(skip.to_string()));
            }
        }
        let mut sending = reqwest::Request::new(req.method.clone(), req.url.clone());
        for (k, v) in req.headers.iter() {
            sending.headers_mut().append(k.clone(), v.clone());
        }
        sending
            .headers_mut()
            .entry(http::header::USER_AGENT)
            .or_insert_with(picket_provider_sdk::user_agent);
        if let Some(b) = req.body {
            *sending.body_mut() = Some(b.into());
        }
        let sent = built.client.execute(sending);
        let sent = match &built.proxy_watch {
            Some(watch) => watch.send(sent).await,
            None => sent.await,
        };
        let resp = sent.map_err(|e| {
            if let Some(skip) = e.route_unavailable() {
                return HttpError::RouteUnavailable(skip.to_string());
            }
            let connect = e.is_connect();
            let text = error_text(&e.text());
            if connect {
                HttpError::Connect(text)
            } else {
                HttpError::Transport(text)
            }
        })?;
        let status = resp.status().as_u16();
        let mut headers = http::HeaderMap::new();
        for (k, v) in resp.headers().iter().take(MAX_HEADERS) {
            headers.append(k.clone(), v.clone());
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| HttpError::Transport(reqwest_text(e)))?;
            if body.len() + chunk.len() > req.max_body {
                return Err(HttpError::BodyTooLarge { limit: req.max_body });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[async_trait::async_trait]
impl HttpClient for CoreHttp {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        let built = self.client()?;
        let mut pending = Pending {
            http: self,
            built: Arc::clone(&built),
            ended: false,
        };
        let r = tokio::time::timeout(req.timeout, Self::exchange(&built, req)).await;
        pending.ended = r.is_ok();
        r.map_err(|_| HttpError::Timeout)?
    }
}

/// One provider's DNS server client. A server with a proxy (a member of a routed group, #66)
/// is dialed through it, a new tunnel for each query, so a proxy's edit or a rotated credential
/// reaches the next one; nothing is sent directly when the proxy fails.
pub struct CoreDns {
    extra_roots: Vec<Vec<u8>>,
    doh: Mutex<HashMap<DnsServer, reqwest::Client>>,
    dialer: Option<crate::modules::download::client::resolver::Dialers>,
    routes: Option<Arc<picket_proxy::RouteSelector>>,
}

impl CoreDns {
    pub fn new(opts: &HttpOptions) -> Self {
        Self {
            extra_roots: opts.extra_roots.clone(),
            doh: Mutex::new(HashMap::new()),
            dialer: opts.dialer.clone(),
            routes: opts.routes.clone(),
        }
    }

    /// A tunnel through `proxy` to `s`, within [`CONNECT_TIMEOUT`].
    async fn tunnel(&self, proxy: &str, s: &DnsServer) -> Result<picket_proxy::Tunnel, DnsClientError> {
        let dialer = self
            .dialer
            .as_ref()
            .ok_or_else(|| DnsClientError::Connect(format!("proxy {proxy} isn't available here")))?;
        if let Some(skip) = dialer.0.route_status(proxy).skip_reason() {
            return Err(DnsClientError::RouteUnavailable(skip.to_string()));
        }
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        dialer
            .0
            .dial(proxy, SocketAddr::new(s.ip, s.port), deadline)
            .await
            .map_err(|e| {
                if let Some(skip) = e.get_ref().and_then(|inner| {
                    inner.downcast_ref::<crate::modules::download::client::resolver::RouteUnavailableError>()
                }) {
                    DnsClientError::RouteUnavailable(skip.0.to_string())
                } else {
                    DnsClientError::Connect(e.to_string())
                }
            })
    }

    /// The TLS stream to `s` (its own name and trust), over `tcp`: direct or a proxy's tunnel.
    async fn tls<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        s: &DnsServer,
        alpn: &[&[u8]],
        tcp: S,
    ) -> Result<tokio_rustls::client::TlsStream<S>, DnsClientError> {
        let host = s
            .tls_host
            .clone()
            .ok_or_else(|| DnsClientError::Connect("an encrypted server needs tls_host".into()))?;
        let tls = tls_config(
            roots(&self.extra_roots, s).map_err(|e| DnsClientError::Connect(e.to_string()))?,
            alpn,
        )
        .map_err(|e| DnsClientError::Connect(e.to_string()))?;
        let name = rustls_pki_types::ServerName::try_from(host)
            .map_err(|_| DnsClientError::Connect("tls_host isn't a TLS name".into()))?;
        connecting(tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, tcp)).await
    }

    /// A query to a routed server (#66): DoT, or DoH over one HTTP/2 connection, through a
    /// tunnel to the server's own address.
    async fn routed(&self, proxy: &str, s: &DnsServer, query: &[u8]) -> Result<Vec<u8>, DnsClientError> {
        match s.transport {
            UpstreamProtocol::Udp | UpstreamProtocol::Tcp => Err(DnsClientError::Connect(
                "a plain server never goes through a proxy".into(),
            )),
            UpstreamProtocol::Dot => {
                let tunnel = self.tunnel(proxy, s).await?;
                let tls = self.tls(s, &[b"dot"], tunnel).await?;
                exchange_framed(tls, query).await
            }
            UpstreamProtocol::Doh => {
                let tunnel = self.tunnel(proxy, s).await?;
                let tls = self.tls(s, &[b"h2"], tunnel).await?;
                let (mut sender, conn) = connecting(hyper::client::conn::http2::handshake(
                    hyper_util::rt::TokioExecutor::new(),
                    hyper_util::rt::TokioIo::new(tls),
                ))
                .await?;
                tokio::spawn(async move {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the connection's errors reach the request"
                    )]
                    let _ = conn.await;
                });
                let req = http::Request::post(doh_url(s)?.as_str())
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .header(http::header::ACCEPT, "application/dns-message")
                    .body(http_body_util::Full::new(bytes::Bytes::copy_from_slice(query)))
                    .map_err(|e| DnsClientError::Transport(e.to_string()))?;
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| DnsClientError::Transport(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(DnsClientError::Transport(format!(
                        "HTTP {}",
                        resp.status().as_u16()
                    )));
                }
                let body = http_body_util::Limited::new(resp.into_body(), MAX_DNS);
                let bytes = http_body_util::BodyExt::collect(body)
                    .await
                    .map_err(|e| {
                        if e.is::<http_body_util::LengthLimitError>() {
                            DnsClientError::TooLarge
                        } else {
                            DnsClientError::Transport(e.to_string())
                        }
                    })?
                    .to_bytes();
                Ok(bytes.to_vec())
            }
        }
    }

    fn doh_client(&self, s: &DnsServer) -> Result<reqwest::Client, DnsClientError> {
        if let Some(c) = self.doh.lock().ok().and_then(|m| m.get(s).cloned()) {
            return Ok(c);
        }
        let host = s
            .tls_host
            .clone()
            .ok_or_else(|| DnsClientError::Connect("a DoH server needs tls_host".into()))?;
        let tls = tls_config(
            roots(&self.extra_roots, s).map_err(|e| DnsClientError::Connect(e.to_string()))?,
            &[b"h2", b"http/1.1"],
        )
        .map_err(|e| DnsClientError::Connect(e.to_string()))?;
        let c = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .referer(false)
            // A connect timeout is a connect error (`is_connect`): the server is unreachable.
            .connect_timeout(CONNECT_TIMEOUT)
            // Connected by IP: the name is the TLS name only, never resolved (README §2 rule 9).
            .resolve(&host, SocketAddr::new(s.ip, s.port))
            .build()
            .map_err(|e| DnsClientError::Connect(reqwest_text(e)))?;
        if let Ok(mut m) = self.doh.lock() {
            if m.len() >= MAX_DOH_CLIENTS {
                m.clear();
            }
            m.insert(s.clone(), c.clone());
        }
        Ok(c)
    }

    async fn udp(s: &DnsServer, query: &[u8]) -> Result<Vec<u8>, DnsClientError> {
        let bind: SocketAddr = if s.ip.is_ipv4() {
            "0.0.0.0:0"
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
        } else {
            "[::]:0"
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([0u16; 8], 0)))
        };
        let sock = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|e| DnsClientError::Connect(e.to_string()))?;
        let to = SocketAddr::new(s.ip, s.port);
        sock.connect(to)
            .await
            .map_err(|e| DnsClientError::Connect(e.to_string()))?;
        sock.send(query)
            .await
            .map_err(|e| DnsClientError::Transport(e.to_string()))?;
        let mut buf = vec![0u8; MAX_DNS];
        loop {
            let n = sock
                .recv(&mut buf)
                .await
                .map_err(|e| DnsClientError::Transport(e.to_string()))?;
            // A connected socket only takes the server's datagrams; one that isn't the answer to
            // this query (another id) is skipped.
            if n >= 2 && query.len() >= 2 && buf.get(..2) == query.get(..2) {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }

    async fn tcp(s: &DnsServer, query: &[u8]) -> Result<Vec<u8>, DnsClientError> {
        let stream = connecting(tokio::net::TcpStream::connect(SocketAddr::new(s.ip, s.port))).await?;
        exchange_framed(stream, query).await
    }

    async fn dot(&self, s: &DnsServer, query: &[u8]) -> Result<Vec<u8>, DnsClientError> {
        let host = s
            .tls_host
            .clone()
            .ok_or_else(|| DnsClientError::Connect("a DoT server needs tls_host".into()))?;
        let tls = tls_config(
            roots(&self.extra_roots, s).map_err(|e| DnsClientError::Connect(e.to_string()))?,
            &[b"dot"],
        )
        .map_err(|e| DnsClientError::Connect(e.to_string()))?;
        let name = rustls_pki_types::ServerName::try_from(host)
            .map_err(|_| DnsClientError::Connect("tls_host isn't a TLS name".into()))?;
        let addr = SocketAddr::new(s.ip, s.port);
        let stream = connecting(async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            tokio_rustls::TlsConnector::from(Arc::new(tls))
                .connect(name, tcp)
                .await
        })
        .await?;
        exchange_framed(stream, query).await
    }

    async fn doh(&self, s: &DnsServer, query: &[u8]) -> Result<Vec<u8>, DnsClientError> {
        let c = self.doh_client(s)?;
        let url = doh_url(s)?;
        let resp = c
            .post(url)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .body(query.to_vec())
            .send()
            .await
            .map_err(|e| {
                if e.is_connect() {
                    DnsClientError::Connect(reqwest_text(e))
                } else {
                    DnsClientError::Transport(reqwest_text(e))
                }
            })?;
        if !resp.status().is_success() {
            return Err(DnsClientError::Transport(format!(
                "HTTP {}",
                resp.status().as_u16()
            )));
        }
        let mut out = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| DnsClientError::Transport(reqwest_text(e)))?;
            if out.len() + chunk.len() > MAX_DNS {
                return Err(DnsClientError::TooLarge);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

/// A DoH server's URL: its TLS name, port and path.
fn doh_url(s: &DnsServer) -> Result<url::Url, DnsClientError> {
    let host = s.tls_host.as_deref().unwrap_or_default();
    let path = s.path.as_deref().unwrap_or("/dns-query");
    // The edge's transport sends the same path (picket_api::edge_config::is_doh_path).
    if !picket_api::edge_config::is_doh_path(path) {
        return Err(DnsClientError::Connect(format!(
            "DoH path {path:?}: it must be {}",
            picket_api::edge_config::DOH_PATH_RULE
        )));
    }
    url::Url::parse(&format!("https://{host}:{}{}", s.port, path))
        .map_err(|_| DnsClientError::Connect("a DoH URL that doesn't parse".into()))
}

/// Writes one length-prefixed message and reads one back (RFC 1035 §4.2.2, RFC 7858).
pub async fn exchange_framed<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    query: &[u8],
) -> Result<Vec<u8>, DnsClientError> {
    let len = u16::try_from(query.len()).map_err(|_| DnsClientError::Transport("query too large".into()))?;
    let mut msg = Vec::with_capacity(query.len() + 2);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(query);
    stream
        .write_all(&msg)
        .await
        .map_err(|e| DnsClientError::Transport(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| DnsClientError::Transport(e.to_string()))?;
    read_framed(&mut stream).await
}

/// Reads one length-prefixed DNS message (at most 65,535 bytes by construction).
pub async fn read_framed<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, DnsClientError> {
    let mut len = [0u8; 2];
    stream
        .read_exact(&mut len)
        .await
        .map_err(|e| DnsClientError::Transport(e.to_string()))?;
    let n = usize::from(u16::from_be_bytes(len));
    if n == 0 {
        return Err(DnsClientError::Transport("an empty answer".into()));
    }
    let mut buf = vec![0u8; n];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| DnsClientError::Transport(e.to_string()))?;
    Ok(buf)
}

#[async_trait::async_trait]
impl DnsServerClient for CoreDns {
    async fn query(
        &self,
        server: &DnsServer,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DnsClientError> {
        let fut = async {
            if let Some(proxy) = &server.proxy {
                if let Some(skip) = self
                    .dialer
                    .as_ref()
                    .and_then(|d| d.0.route_status(proxy).skip_reason())
                {
                    return Err(DnsClientError::RouteUnavailable(skip.to_string()));
                }
                return self.routed(proxy, server, query).await;
            }
            if let Some(skip) = self
                .routes
                .as_ref()
                .and_then(|r| r.check(server.ip).skip_reason())
            {
                return Err(DnsClientError::RouteUnavailable(skip.to_string()));
            }
            match server.transport {
                UpstreamProtocol::Udp => Self::udp(server, query).await,
                UpstreamProtocol::Tcp => Self::tcp(server, query).await,
                UpstreamProtocol::Dot => self.dot(server, query).await,
                UpstreamProtocol::Doh => self.doh(server, query).await,
            }
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            // Its connection may be dead: the next query to the server opens a new one.
            if let Ok(mut m) = self.doh.lock() {
                m.remove(server);
            }
            DnsClientError::Timeout
        })?
    }
}

/// The connection factory core's lookup clients use: new connections each time a provider's
/// config changes, from core's current options (`live`, module docs). A client that can't be
/// built refuses every request (the call fails, and the provider's status shows why) until the
/// options change.
pub fn factory(live: Arc<LiveOptions>) -> picket_lookup::ConnectionFactory {
    Arc::new(move |spec: &picket_lookup::ProviderSpec| {
        let provider = spec.id.as_str();
        let http = CoreHttp::following(
            live.clone(),
            provider,
            spec.trust_store.clone(),
            spec.mozilla_roots,
        );
        if let Ok(g) = http.built.lock()
            && let Err(e) = &g.1
        {
            tracing::warn!(provider, error = %e, "cannot build the provider's HTTP client");
        }
        let (_, opts) = live.get();
        Connections {
            http: Arc::new(http),
            dns: Arc::new(CoreDns::new(&opts)),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #72: a server that takes the connection and never finishes the TLS handshake (or a
    /// firewall that drops the packets) is unreachable once `CONNECT_TIMEOUT` runs out, not a
    /// request that timed out, whatever time the query has left.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_never_ends_is_a_connect_failure() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let held = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((tcp, _)) = l.accept().await {
                kept.push(tcp);
            }
        });
        let client = CoreDns::new(&HttpOptions::default());
        for transport in [UpstreamProtocol::Dot, UpstreamProtocol::Doh] {
            let s = DnsServer {
                transport,
                proxy: None,
                ip: addr.ip(),
                port: addr.port(),
                tls_host: Some("dns.example".into()),
                trust_store: None,
                mozilla_roots: false,
                path: Some("/dns-query".into()),
            };
            let r = client.query(&s, b"\x12\x34query", Duration::from_secs(10)).await;
            assert!(
                matches!(r, Err(DnsClientError::Connect(_))),
                "{transport:?}: {r:?}"
            );
        }
        held.abort();
    }

    #[tokio::test]
    async fn framed_messages_roundtrip_and_refuse_short_reads() {
        let (mut a, b) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let q = read_framed(&mut a).await.unwrap();
            assert_eq!(q, b"\x12\x34query");
            let mut out = vec![0, 6];
            out.extend_from_slice(b"\x12\x34resp");
            a.write_all(&out).await.unwrap();
        });
        let r = exchange_framed(b, b"\x12\x34query").await.unwrap();
        assert_eq!(r, b"\x12\x34resp");
        server.await.unwrap();
        // A length the stream doesn't deliver is an error, not a hang or a panic.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 10, 1, 2]).await.unwrap();
        drop(a);
        assert!(read_framed(&mut b).await.is_err());
    }

    #[tokio::test]
    async fn stalled_cancelled_and_panicking_downloads_leave_other_providers_and_dns_running() {
        use picket_download::{CheckOutcome, Ctx, DownloadModule, FileCheck};
        use picket_provider_sdk::testkit::{Reply, ReplyBody, TestServer};
        use tokio_util::sync::CancellationToken;
        let entered = CancellationToken::new();
        let release = CancellationToken::new();
        let server = TestServer::start(&["lists.example"], {
            let entered = entered.clone();
            let release = release.clone();
            move |request| {
                let mut reply = Reply::ok("good.example");
                if request.path == "/stall" {
                    entered.cancel();
                    reply.body = ReplyBody::Gated {
                        chunk: bytes::Bytes::new(),
                        release: release.clone(),
                    };
                }
                reply
            }
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let lane = crate::scheduler::LightLane::new(4, 16);
        lane.set_limit("feeds", 2);
        let context = |id| {
            Ctx::new(
                std::sync::Arc::new(
                    picket_download::client::Http::new(picket_download::testkit::http_options(&server))
                        .unwrap(),
                ),
                id,
                dir.path(),
                4096,
                Default::default(),
            )
        };
        let run = |ctx: Ctx, path: &'static str| async move {
            let cfg = serde_json::json!({"url":format!("https://lists.example/{path}"),"archive":"none"});
            picket_download_http::Module
                .check(
                    &ctx,
                    &cfg,
                    None,
                    &[FileCheck {
                        file: "response".into(),
                        last: None,
                    }],
                    &[],
                )
                .await
        };
        let stalled = context("stalled");
        let cancel = stalled.cancel.clone();
        let blocked = lane
            .spawn_slotted(&["feed:stalled", "feeds"], move |slot| {
                run(stalled.with_slot(slot), "stall")
            })
            .unwrap();
        entered.cancelled().await;
        let panicking = context("fault").with_cooldown_gate(picket_download::ctx::CooldownGate {
            held: Arc::new(|| panic!("injected provider fault")),
            pause: Arc::new(|_| {}),
        });
        let fault = lane
            .spawn_slotted(&["feed:fault", "feeds"], move |slot| {
                run(panicking.with_slot(slot), "fail")
            })
            .unwrap();
        assert!(fault.await.unwrap_err().is_panic());
        let good = context("good");
        let healthy = lane
            .spawn_slotted(&["feed:good", "feeds"], move |slot| {
                run(good.with_slot(slot), "ok")
            })
            .unwrap();
        assert!(matches!(
            healthy.await.unwrap().unwrap().files[0].1,
            Ok(CheckOutcome::Changed { .. })
        ));
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let response = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&buf[..n], peer).await.unwrap();
        });
        let dns = CoreDns::new(&HttpOptions::default());
        let target = DnsServer {
            proxy: None,
            transport: UpstreamProtocol::Udp,
            ip: addr.ip(),
            port: addr.port(),
            tls_host: None,
            trust_store: None,
            mozilla_roots: false,
            path: None,
        };
        assert_eq!(
            dns.query(&target, b"\xab\xcdquery", Duration::from_secs(5))
                .await
                .unwrap(),
            b"\xab\xcdquery"
        );
        response.await.unwrap();
        cancel.cancel();
        let finished = blocked.await.unwrap();
        assert!(finished.is_err() || finished.unwrap().files[0].1.is_err());
        release.cancel();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// An error keeps a secret whole that is anywhere near the `LookupClient`'s own cut, so that one
    /// can remove it.
    #[test]
    fn an_error_reaches_the_lookup_client_unshortened() {
        let long = format!("{}secret refused", "x".repeat(picket_lookup::client::MAX_MESSAGE));
        assert_eq!(error_text(&long), long);
        assert!(error_text(&"x".repeat(2 * MAX_ERROR)).len() < MAX_ERROR + 8);
    }

    #[tokio::test]
    async fn udp_answers_are_matched_by_id() {
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = srv.recv_from(&mut buf).await.unwrap();
            // Another id first: skipped.
            srv.send_to(b"\xff\xffwrong", from).await.unwrap();
            let mut out = buf[..2].to_vec();
            out.extend_from_slice(b"right");
            srv.send_to(&out, from).await.unwrap();
            let _ = n;
        });
        let s = DnsServer {
            proxy: None,
            transport: UpstreamProtocol::Udp,
            ip: addr.ip(),
            port: addr.port(),
            tls_host: None,
            trust_store: None,
            mozilla_roots: false,
            path: None,
        };
        let c = CoreDns::new(&HttpOptions::default());
        let r = c.query(&s, b"\xab\xcdq", Duration::from_secs(5)).await.unwrap();
        assert_eq!(r, b"\xab\xcdright");
    }

    #[tokio::test]
    async fn http_refuses_plain_http() {
        let h = CoreHttp::new(&HttpOptions::default()).unwrap();
        let r = h
            .send(HttpRequest {
                method: http::Method::GET,
                url: url::Url::parse("http://example.org/").unwrap(),
                headers: http::HeaderMap::new(),
                body: None,
                timeout: Duration::from_secs(1),
                max_body: 1024,
            })
            .await;
        assert!(matches!(r, Err(HttpError::Refused(_))), "{r:?}");
    }

    /// A lookup request carries the current `User-Agent`, once, unless the provider sets its own.
    #[tokio::test]
    async fn http_sends_the_user_agent_unless_the_request_sets_one() {
        use picket_provider_sdk::testkit::{Reply, TestServer};
        let srv = TestServer::start(&["lookup.example"], |_| Reply::ok("{}")).await;
        let h = CoreHttp::new(&picket_download::testkit::http_options(&srv)).unwrap();
        let req = |agent: Option<&'static str>| {
            let mut headers = http::HeaderMap::new();
            if let Some(a) = agent {
                headers.insert(http::header::USER_AGENT, http::HeaderValue::from_static(a));
            }
            HttpRequest {
                method: http::Method::GET,
                url: url::Url::parse("https://lookup.example/v1/x").unwrap(),
                headers,
                body: None,
                timeout: Duration::from_secs(5),
                max_body: 1024,
            }
        };
        assert_eq!(h.send(req(None)).await.unwrap().status, 200);
        assert_eq!(h.send(req(Some("lookup-agent/1"))).await.unwrap().status, 200);
        let seen = srv.seen();
        // Chrome's, whichever major the process names now.
        let sent = seen[0].all("user-agent");
        assert!(
            matches!(sent[..], [a] if a.starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64)") && a.contains(" Chrome/")),
            "{sent:?}"
        );
        assert_eq!(seen[1].all("user-agent"), ["lookup-agent/1"]);
    }

    /// L9 (README §2 "Settings reach their user"; core.md §11): a provider's existing HTTP client
    /// follows core's current options: after a change, its next request connects where the new
    /// options say (here a host override standing in for a new `resolver`).
    #[tokio::test]
    async fn http_clients_follow_new_options() {
        let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = a.local_addr().unwrap().port();
        let Ok(b) = tokio::net::TcpListener::bind(("127.0.0.2", port)).await else {
            return; // no second loopback address here
        };
        let opts = |ip: &str| HttpOptions {
            resolve: vec![("lookup.example".into(), format!("{ip}:{port}").parse().unwrap())],
            ..HttpOptions::default()
        };
        let live = Arc::new(LiveOptions::new(opts("127.0.0.1")));
        let h = CoreHttp::following(live.clone(), "p", None, false);
        let req = || HttpRequest {
            method: http::Method::GET,
            url: url::Url::parse(&format!("https://lookup.example:{port}/")).unwrap(),
            headers: http::HeaderMap::new(),
            body: None,
            timeout: Duration::from_secs(2),
            max_body: 1024,
        };
        let accepted = |l: tokio::net::TcpListener| {
            tokio::spawn(async move {
                tokio::time::timeout(Duration::from_secs(5), l.accept())
                    .await
                    .is_ok()
            })
        };
        let wa = accepted(a);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "probe listener accepts and closes without replying; test asserts connection target"
        )]
        let _ = h.send(req()).await;
        assert!(wa.await.unwrap(), "the first options' address");
        assert!(!live.set(opts("127.0.0.1")), "the same options are no change");
        assert!(live.set(opts("127.0.0.2")));
        let wb = accepted(b);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "probe listener accepts and closes without replying; test asserts connection target"
        )]
        let _ = h.send(req()).await;
        assert!(wb.await.unwrap(), "the new options' address");
    }

    /// Issue #2518: an HTTP/2 connection that stopped answering, as after a WAN change, isn't used again
    /// once a request on it got no answer: neither when the client's own timeout ran out nor when the
    /// caller dropped the request first, as the lookup client's deadline does. The same for a DoH server.
    #[tokio::test]
    async fn a_connection_without_an_answer_is_replaced() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (root, acceptor) = picket_provider_sdk::testkit::tls_server(&["lookup.example"]);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        // Connections up to this one no longer answer; each answers with its number.
        let silent = Arc::new(AtomicUsize::new(0));
        let silent2 = Arc::clone(&silent);
        let server = tokio::spawn(async move {
            let mut n = 0;
            while let Ok((c, _)) = l.accept().await {
                n += 1;
                let tls = acceptor.accept(c).await.unwrap();
                let silent = Arc::clone(&silent2);
                let svc = hyper::service::service_fn(move |_req: http::Request<hyper::body::Incoming>| {
                    let dead = n <= silent.load(SeqCst);
                    async move {
                        if dead {
                            std::future::pending::<()>().await;
                        }
                        let body = http_body_util::Full::new(bytes::Bytes::from(n.to_string()));
                        Ok::<_, std::convert::Infallible>(http::Response::new(body))
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), svc),
                );
            }
        });
        let (long, short) = (Duration::from_secs(5), Duration::from_millis(200));
        let opts = HttpOptions {
            resolve: vec![("lookup.example".into(), addr)],
            extra_roots: vec![root],
            ..HttpOptions::default()
        };
        let h = CoreHttp::following(Arc::new(LiveOptions::new(opts.clone())), "p", None, false);
        let get = async |timeout| {
            h.send(HttpRequest {
                method: http::Method::GET,
                url: url::Url::parse(&format!("https://lookup.example:{}/", addr.port())).unwrap(),
                headers: http::HeaderMap::new(),
                body: None,
                timeout,
                max_body: 1024,
            })
            .await
            .map(|r| r.body)
        };
        assert_eq!(get(long).await.unwrap(), b"1");
        assert_eq!(get(long).await.unwrap(), b"1", "the connection is reused");
        silent.store(1, SeqCst);
        assert_eq!(get(short).await, Err(HttpError::Timeout));
        assert_eq!(
            get(long).await.unwrap(),
            b"2",
            "a new connection after the timeout"
        );
        silent.store(2, SeqCst);
        tokio::time::timeout(short, get(long)).await.unwrap_err();
        assert_eq!(
            get(long).await.unwrap(),
            b"3",
            "a new connection after the caller gave up"
        );

        let dns = CoreDns::new(&opts);
        let doh = DnsServer {
            transport: UpstreamProtocol::Doh,
            ip: addr.ip(),
            port: addr.port(),
            tls_host: Some("lookup.example".into()),
            trust_store: None,
            mozilla_roots: false,
            path: None,
            proxy: None,
        };
        assert_eq!(dns.query(&doh, b"q", long).await.unwrap(), b"4");
        silent.store(4, SeqCst);
        assert_eq!(dns.query(&doh, b"q", short).await, Err(DnsClientError::Timeout));
        assert_eq!(dns.query(&doh, b"q", long).await.unwrap(), b"5");
        server.abort();
    }
}
