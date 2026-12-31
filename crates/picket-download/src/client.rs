//! The download providers' HTTP client (their `Ctx::http`): `reqwest` over rustls with the
//! Mozilla roots, `Accept-Encoding: gzip, br` (bodies are decoded as they stream), Chrome's
//! `User-Agent` ([`picket_provider_sdk::user_agent()`]) unless a request sets its own, and core's
//! resolver (`resolver`: the host's, or the members of an encrypted upstream group by IP over
//! DoT or DoH through `hickory-resolver`).
//!
//! **HTTPS only**, and redirects are followed here, not by `reqwest`: at most
//! [`HttpOptions::max_redirects`] (5), each to an `https://` URL. Headers marked as credentials
//! go only with the first request, to the host they are configured for, never across a redirect.
//! A redirect that would send a request's body to another origin fails the request. A request with
//! [`OnRedirect::Return`] is sent once, and its redirect is returned instead of followed.
//!
//! **Deadlines** on every exchange (README §2 Bounded): connecting, waiting for the response
//! head, the gap between two body chunks, and the whole body. Bodies are bounded by the caller:
//! [`Ctx::bytes_limited`] for small API answers, [`Ctx::stage`] for lists (the decoded
//! size cap, `feeds.max_download_mib`), [`Ctx::download`] for source files.
//!
//! Errors never carry a URL (`reqwest::Error::without_url`): a URL may hold a resolved secret.
//!
//! Through an mTLS relay (#327) requests go through [`RelayClient`] rather than reqwest, with the
//! same redirects, deadlines, limits and route guard.
//!
//! [`Ctx::bytes_limited`]: super::Ctx::bytes_limited
//! [`Ctx::download`]: super::Ctx::download
//! [`Ctx::stage`]: super::Ctx::stage

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt, future::BoxFuture};
use url::Url;

use picket_provider_sdk::download::http::{Body, HttpClient, redirect, refuse_user_info};
pub use picket_provider_sdk::download::http::{HttpError, OnRedirect, Req, Resp};
use picket_provider_sdk::http::Head;
pub use picket_provider_sdk::http::{Header, HttpError as Fault};
pub use picket_proxy::{
    Socks5,
    http::{HttpRoute, ProxyTrust, valid_tls_name},
};
pub use relay::RelayClient;

mod relay;

/// How a client's requests go out: reqwest (direct, or through a SOCKS5 or HTTP(S) proxy), or
/// connections of its own through an mTLS relay (#327). Cheap to clone.
#[derive(Clone)]
pub enum Transport {
    Reqwest(reqwest::Client),
    Relay(RelayClient),
}

impl Transport {
    /// Sends `req` and returns once its response head arrived.
    pub async fn execute(&self, req: reqwest::Request) -> Result<reqwest::Response, SendError> {
        match self {
            Self::Reqwest(c) => c.execute(req).await.map_err(SendError::Reqwest),
            Self::Relay(c) => c.execute(req).await.map_err(SendError::Relay),
        }
    }
}

/// Why a [`Transport`] got no response.
#[derive(Debug)]
pub enum SendError {
    Reqwest(reqwest::Error),
    Relay(relay::BoxError),
}

impl SendError {
    /// No connection to the destination could be opened.
    pub fn is_connect(&self) -> bool {
        match self {
            Self::Reqwest(e) => e.is_connect(),
            Self::Relay(e) => e
                .downcast_ref::<hyper_util::client::legacy::Error>()
                .is_some_and(hyper_util::client::legacy::Error::is_connect),
        }
    }

    /// Returns the route skip reason when this error was caused by every candidate route being
    /// confirmed unreachable on this sender.
    pub fn route_unavailable(&self) -> Option<picket_proxy::RouteSkipReason> {
        let mut src: Option<&(dyn std::error::Error + 'static)> = match self {
            Self::Reqwest(e) => std::error::Error::source(e),
            Self::Relay(e) => Some(e.as_ref()),
        };
        while let Some(s) = src {
            if let Some(e) = s.downcast_ref::<resolver::RouteUnavailableError>() {
                return Some(e.0);
            }
            src = s.source();
        }
        None
    }

    /// The error and its first sources, never a URL: a URL may hold a resolved secret.
    pub fn text(self) -> String {
        match self {
            Self::Reqwest(e) => {
                let e = e.without_url();
                chain_text(e.to_string(), std::error::Error::source(&e))
            }
            Self::Relay(e) => chain_text(e.to_string(), e.source()),
        }
    }
}

/// `msg` followed by the first four of its sources.
fn chain_text(mut msg: String, mut src: Option<&(dyn std::error::Error + 'static)>) -> String {
    for _ in 0..4 {
        let Some(s) = src else { break };
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    msg
}

/// Host admission check shared by every clone of a provider's connection pool.
#[derive(Clone)]
pub struct RouteGuard(Arc<dyn Fn() -> BoxFuture<'static, Result<(), HttpError>> + Send + Sync>);

impl RouteGuard {
    pub fn new<F, Fut>(check: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), HttpError>> + Send + 'static,
    {
        Self(Arc::new(move || Box::pin(check())))
    }

    fn check(&self) -> BoxFuture<'static, Result<(), HttpError>> {
        (self.0)()
    }
}

impl std::fmt::Debug for RouteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteGuard")
    }
}

/// Client settings. Tests add a root and map host names to a local server; production uses
/// the defaults.
#[derive(Clone, Debug)]
pub struct HttpOptions {
    pub connect_timeout: Duration,
    /// Until the response head arrives.
    pub response_timeout: Duration,
    /// The longest gap between two body chunks.
    pub idle_timeout: Duration,
    /// The longest a whole download body may take. An answer kept in memory has less
    /// ([`Resp::bytes_limited`]).
    pub body_deadline: Duration,
    pub max_redirects: usize,
    /// Extra trusted roots (DER), beside the Mozilla roots (tests).
    pub extra_roots: Vec<Vec<u8>>,
    /// PEM certificates of a provider's trust store. Without `mozilla_roots` they are the only
    /// roots, so neither the Mozilla roots nor `extra_roots` are trusted; with it they are
    /// trusted beside them. `None`: the Mozilla roots and `extra_roots`.
    pub trust_store: Option<String>,
    /// With `trust_store`: Mozilla's roots (and `extra_roots`) too (the store's `mozilla_roots`,
    /// #73).
    pub mozilla_roots: bool,
    /// Host name → address overrides, before any resolver (tests).
    pub resolve: Vec<(String, SocketAddr)>,
    /// Port paired with IPs returned by the configured DNS server in loopback integration tests.
    #[cfg(feature = "testkit")]
    pub test_dns_port: u16,
    /// Explicit outbound proxy, with destination names resolved by the proxy.
    pub proxy: Option<HttpRoute>,
    /// Revalidate this pool at each request, redirect and fresh connection attempt.
    pub route_guard: Option<RouteGuard>,
    /// Core's resolver, its upstream group resolved: `None` for the host's.
    pub resolver: Option<crate::client::resolver::ResolverGroup>,
    /// How core's DNS clients dial a routed group's members (#66). `None`: nothing goes through
    /// a proxy, so a route fails, never goes direct.
    pub dialer: Option<crate::client::resolver::Dialers>,
    /// Who hears whether each request through `proxy` got an answer (#303).
    pub proxy_watch: Option<ProxyWatch>,
    /// Sender-specific kernel route checker used to skip confirmed-unreachable destinations and
    /// proxy next hops without dialing or counting failures.
    pub routes: Option<Arc<picket_proxy::RouteSelector>>,
    /// Optional observer of Core resolver member queries: `(upstream_id, group_if_proxied, ok, rtt)`.
    pub resolver_observer: Option<crate::client::resolver::UpstreamObserver>,
}

/// Proxy `proxy` as its dialer watches it (#303): told after each request through it whether
/// it got an answer. reqwest doesn't say which hop a failure was (a connect failure, or a pooled
/// connection the proxy closed), so the dialer checks the proxy itself
/// ([`resolver::Dialer::http_outcome`]).
#[derive(Clone, Debug, PartialEq)]
pub struct ProxyWatch {
    pub proxy: String,
    /// The dialer's opaque identity of the proxy's endpoint this client was built for: an
    /// outcome reported for an endpoint the proxy no longer has counts for nothing.
    pub epoch: u64,
    pub dialer: crate::client::resolver::Dialers,
}

impl ProxyWatch {
    /// Awaits `sent`, a request through the proxy, and tells the dialer whether it got an
    /// answer. A send that failed, or was dropped before it finished (its caller gave up, perhaps
    /// before a silent proxy's connect timeout), has the dialer check the proxy itself.
    pub async fn send<T, E>(&self, sent: impl Future<Output = Result<T, E>>) -> Result<T, E> {
        let mut unfinished = Unfinished(Some(self));
        let sent = sent.await;
        unfinished.0 = None;
        self.dialer.0.http_outcome(&self.proxy, self.epoch, sent.is_ok());
        sent
    }
}

/// A [`ProxyWatch::send`] still running: dropped so, its proxy is checked.
struct Unfinished<'a>(Option<&'a ProxyWatch>);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if let Some(watch) = self.0 {
            watch.dialer.0.http_outcome(&watch.proxy, watch.epoch, false);
        }
    }
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            response_timeout: Duration::from_secs(30),
            // 30 s without a byte, and an hour for a whole body: the 256 MiB of the largest list by
            // default need about 75 kB/s, the 4 GiB of the largest source file about 1.2 MB/s. A check
            // gives its slots to others while a file downloads slowly.
            idle_timeout: Duration::from_secs(30),
            body_deadline: Duration::from_secs(60 * 60),
            max_redirects: 5,
            extra_roots: vec![],
            trust_store: None,
            mozilla_roots: false,
            resolve: vec![],
            #[cfg(feature = "testkit")]
            test_dns_port: 0,
            proxy: None,
            route_guard: None,
            resolver: None,
            dialer: None,
            proxy_watch: None,
            routes: None,
            resolver_observer: None,
        }
    }
}

/// A reqwest failure as an [`HttpError`].
fn from_reqwest(e: reqwest::Error) -> HttpError {
    from_send(SendError::Reqwest(e))
}

/// A send's failure: the route guard's refusal as it was, anything else as text without the URL
/// (the source chain: connect errors, TLS alerts).
fn from_send(e: SendError) -> HttpError {
    {
        if let Some(skip) = e.route_unavailable() {
            return Fault::RouteUnavailable(skip.description().into()).into();
        }
        if matches!(&e, SendError::Reqwest(e) if e.is_timeout()) {
            return Fault::Timeout("waiting for the server".into()).into();
        }
        let mut src: Option<&(dyn std::error::Error + 'static)> = match &e {
            SendError::Reqwest(e) => std::error::Error::source(e),
            SendError::Relay(e) => Some(e.as_ref()),
        };
        while let Some(s) = src {
            match s.downcast_ref::<HttpError>() {
                Some(HttpError::RouteChanged) => return HttpError::RouteChanged,
                Some(HttpError::Http(e @ (Fault::RouteUnavailable(_) | Fault::Refused(_)))) => {
                    return e.clone().into();
                }
                _ => {}
            }
            src = s.source();
        }
        Fault::Transport(picket_provider_sdk::sanitize_for_message(
            &picket_provider_sdk::secrets::redact_resolved(&e.text()),
            400,
        ))
        .into()
    }
}

/// The client. Cheap to clone.
#[derive(Clone)]
pub struct Http {
    client: Transport,
    opts: Arc<HttpOptions>,
}

impl std::fmt::Debug for Http {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http").finish_non_exhaustive()
    }
}

/// The roots `opts` trusts for destinations: its trust store's certificates, alone or beside the
/// Mozilla roots and `extra_roots`, or the Mozilla roots and `extra_roots` without a store.
pub fn roots(opts: &HttpOptions) -> anyhow::Result<rustls::RootCertStore> {
    store_roots(
        opts.trust_store.as_deref(),
        opts.mozilla_roots,
        &opts.extra_roots,
        "the trust store",
    )
}

/// A trust store's certificates (`pem`), with the public roots when `mozilla` is set (#73): then
/// it may be empty. Otherwise it must hold at least one certificate, so an empty or missing store
/// trusts nothing rather than falling back, and text without one is refused either way. `None`:
/// the public roots.
pub fn store_roots(
    pem: Option<&str>,
    mozilla: bool,
    extra: &[Vec<u8>],
    what: &str,
) -> anyhow::Result<rustls::RootCertStore> {
    use rustls_pki_types::pem::PemObject;
    let Some(pem) = pem else {
        return public_roots(extra);
    };
    let mut roots = if mozilla {
        public_roots(extra)?
    } else {
        rustls::RootCertStore::empty()
    };
    let mut own = 0usize;
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots
            .add(c.map_err(|e| anyhow::anyhow!("{what}: {e}"))?)
            .map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
        own += 1;
    }
    // None is fine only for a store that adds Mozilla's roots and holds nothing at all: text that
    // reads as no certificate is refused, never quietly left out.
    anyhow::ensure!(
        own > 0 || (mozilla && pem.trim().is_empty()),
        "{what} holds no certificate"
    );
    Ok(roots)
}

/// The Mozilla roots as Picket trusts them (`picket_api::roots`, less those with a TLS
/// distrust-after date) and the test hook's extra roots.
fn public_roots(extra: &[Vec<u8>]) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(picket_api::roots::mozilla());
    for der in extra {
        roots
            .add(rustls_pki_types::CertificateDer::from(der.clone()))
            .map_err(|e| anyhow::anyhow!("bad extra root: {e}"))?;
    }
    Ok(roots)
}

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};

/// Two trust configurations in the one TLS configuration reqwest uses for an HTTPS proxy and the
/// destinations inside its tunnel (decision record 0220): the proxy's own name is checked against
/// the proxy's roots, every other name against the destinations' roots. A destination with the
/// proxy's name is refused before any connection (`HttpRoute::validate_http_destination`), so a
/// proxy's trust store never vouches for a destination, nor a provider's for the proxy.
#[derive(Debug)]
struct SplitVerifier {
    proxy_name: rustls_pki_types::ServerName<'static>,
    proxy: Arc<WebPkiServerVerifier>,
    destination: Arc<WebPkiServerVerifier>,
}

impl SplitVerifier {
    fn for_name(&self, name: &rustls_pki_types::ServerName<'_>) -> &WebPkiServerVerifier {
        if picket_proxy::http::same_name(&self.proxy_name, name) {
            &self.proxy
        } else {
            &self.destination
        }
    }
}

impl ServerCertVerifier for SplitVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &rustls_pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.for_name(server_name).verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.destination.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.destination.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.destination.supported_verify_schemes()
    }
}

/// The TLS configuration of a client of `opts` (no ALPN set): the destinations' roots, and with
/// an HTTPS proxy a verifier that checks the proxy's own name against the proxy's trust store
/// and every other name against the destinations' roots (decision record 0220). Core's lookup
/// HTTP client builds a provider's proxied client with it too (#66).
pub fn client_tls(opts: &HttpOptions) -> anyhow::Result<rustls::ClientConfig> {
    let roots = roots(opts)?;
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let tls = match opts.proxy.as_ref().and_then(HttpRoute::https_proxy) {
        // reqwest checks the proxy hop and the destinations with this one configuration: the
        // proxy's own name goes to the proxy's roots, every other name to the destinations'.
        Some((name, store)) => {
            let proxy_roots = store_roots(
                store.map(|t| t.pem.as_str()),
                store.is_some_and(|t| t.mozilla_roots),
                &opts.extra_roots,
                "the proxy's trust store",
            )?;
            let verifier = SplitVerifier {
                proxy_name: name,
                proxy: WebPkiServerVerifier::builder_with_provider(Arc::new(proxy_roots), provider.clone())
                    .build()?,
                destination: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()?,
            };
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
        None => builder.with_root_certificates(roots).with_no_client_auth(),
    };
    Ok(tls)
}

impl Http {
    pub fn new(opts: HttpOptions) -> anyhow::Result<Self> {
        if opts.proxy.is_some() {
            return Self::with_route(opts, None, None);
        }
        let resolver: Option<Arc<dyn reqwest::dns::Resolve>> = match &opts.resolver {
            Some(group) => {
                let r = resolver::CoreResolver::with_routes(
                    group,
                    opts.routes.clone(),
                    opts.resolver_observer.clone(),
                )?;
                #[cfg(feature = "testkit")]
                let r = r.with_answer_port(opts.test_dns_port);
                Some(Arc::new(r))
            }
            None => opts.routes.clone().map(|routes| {
                Arc::new(resolver::SystemRouteResolver::new(routes)) as Arc<dyn reqwest::dns::Resolve>
            }),
        };
        Self::with_route(opts, resolver, None)
    }

    /// Build the bounded HTTPS transport with the host's DNS and optional outbound proxy.
    pub fn with_route(
        opts: HttpOptions,
        resolver: Option<Arc<dyn reqwest::dns::Resolve>>,
        proxy: Option<reqwest::Proxy>,
    ) -> anyhow::Result<Self> {
        let mut tls = client_tls(&opts)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        if let Some(HttpRoute::Relay(relay)) = &opts.proxy {
            let client = RelayClient::new(
                relay.clone(),
                tls,
                opts.route_guard.clone(),
                opts.connect_timeout,
                Duration::from_secs(60),
                4,
            );
            return Ok(Self {
                client: Transport::Relay(client),
                opts: Arc::new(opts),
            });
        }
        let mut b = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .gzip(true)
            .no_proxy()
            .referer(false)
            // The resolver group's lookup is part of connecting: its budget (each member's
            // attempt in turn) comes on top of the TCP/TLS one, so a silent member can't spend
            // the connection's time before a healthy one is asked.
            .connect_timeout(opts.connect_timeout + resolver::lookup_budget(opts.resolver.as_ref()))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4);
        if let Some(guard) = opts.route_guard.clone() {
            // Hyper can reconnect internally, including after an idle socket fails.
            // Check at the connector as well as at the HTTP request boundary.
            b = b.connector_layer(tower::filter::AsyncFilterLayer::new(move |destination| {
                let check = guard.check();
                async move { check.await.map(|()| destination) }
            }));
        }
        if let Some(route) = &opts.proxy {
            b = route.configure_http(b)?;
        } else {
            for (host, addr) in &opts.resolve {
                b = b.resolve(host, *addr);
            }
            if let Some(resolver) = resolver {
                b = b.dns_resolver(resolver);
            }
            if let Some(proxy) = proxy {
                b = b.proxy(proxy);
            }
        }
        Ok(Self {
            client: Transport::Reqwest(b.build()?),
            opts: Arc::new(opts),
        })
    }

    pub fn options(&self) -> &HttpOptions {
        &self.opts
    }

    /// Sends `req`, following at most `max_redirects` HTTPS redirects; credential headers go
    /// only with the first request, and a body never to another origin. A request with
    /// [`OnRedirect::Return`] follows none. Returns once the response head of the last hop arrived.
    pub async fn send(&self, req: Req) -> Result<Resp, HttpError> {
        self.send_with_redirect_limit(req, self.opts.max_redirects).await
    }

    fn validate_destination(&self, url: &Url) -> Result<(), HttpError> {
        if url.scheme() != "https" {
            return Err(Fault::Refused("downloads are HTTPS only".into()).into());
        }
        if let Some(route) = &self.opts.proxy {
            route
                .validate_http_destination(url)
                .map_err(|e| Fault::Refused(e.to_string()))?;
        }
        Ok(())
    }

    /// One hop: the route guard's check, proxy next-hop route check, then the request; the proxy's
    /// watch hears how it went.
    async fn exchange(&self, req: reqwest::Request) -> Result<reqwest::Response, HttpError> {
        if let Some(guard) = &self.opts.route_guard {
            guard.check().await?;
        }
        if let Some(proxy) = &self.opts.proxy {
            let skip = if let Some(watch) = &self.opts.proxy_watch {
                watch.dialer.0.route_status(&watch.proxy).skip_reason()
            } else {
                self.opts
                    .routes
                    .as_ref()
                    .and_then(|r| r.check_proxy(proxy.address().ip(), true).skip_reason())
            };
            if let Some(skip) = skip {
                return Err(Fault::RouteUnavailable(skip.description().into()).into());
            }
        } else if let Some(routes) = &self.opts.routes {
            let host_ip = match req.url().host() {
                Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
                _ => None,
            };
            if let Some(ip) = host_ip
                && let Some(skip) = routes.check(ip).skip_reason()
            {
                return Err(Fault::RouteUnavailable(skip.description().into()).into());
            }
        }
        let sent = self.client.execute(req);
        let sent = match &self.opts.proxy_watch {
            Some(watch) => watch.send(sent).await,
            None => sent.await,
        };
        sent.map_err(from_send)
    }

    /// Signed requests set a zero redirect limit so their headers and body stay at the signed
    /// origin: a redirect fails them. The limit is for requests that follow redirects; one with
    /// [`OnRedirect::Return`] gets the redirect back, whatever the limit.
    pub async fn send_with_redirect_limit(&self, req: Req, max_redirects: usize) -> Result<Resp, HttpError> {
        // README §2 Secrets: reqwest would send user info as Basic auth on every hop of a
        // same-host redirect. Modules refuse such URLs; the client does too.
        refuse_user_info(&req.url)?;
        let mut url = req.url.clone();
        let mut method = req.method.clone();
        let mut body = req.body.clone();
        let mut redirects = 0usize;
        loop {
            self.validate_destination(&url)?;
            let mut hop = reqwest::Request::new(method.clone(), url.clone());
            for h in &req.headers {
                if h.credential && redirects > 0 {
                    continue; // never across a redirect (README §2 Secrets)
                }
                hop.headers_mut().append(h.name.clone(), h.value.clone());
            }
            hop.headers_mut()
                .entry(http::header::USER_AGENT)
                .or_insert_with(picket_provider_sdk::user_agent);
            if let Some(b) = &body {
                *hop.body_mut() = Some(b.clone().into());
            }
            let exchange = self.exchange(hop);
            // Until the response head arrives, the resolver group's lookup included: its budget
            // comes on top, as it does for connecting.
            let head_by = self.opts.response_timeout + resolver::lookup_budget(self.opts.resolver.as_ref());
            let resp = tokio::time::timeout(head_by, exchange)
                .await
                .map_err(|_| Fault::Timeout("waiting for the response".into()))??;
            let status = resp.status();
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok());
            if req.on_redirect == OnRedirect::Follow
                && let Some(next) = redirect(
                    &url,
                    &method,
                    body.as_ref(),
                    status,
                    location,
                    redirects,
                    max_redirects,
                )?
            {
                redirects += 1;
                url = next.url;
                method = next.method;
                if !next.keep_body {
                    body = None;
                }
                continue;
            }
            return Ok(Resp {
                head: Head {
                    status,
                    headers: resp.headers().clone(),
                },
                url,
                redirects,
                body: body_of(resp, self.opts.idle_timeout, self.opts.body_deadline),
            });
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for Http {
    async fn send(&self, req: Req) -> Result<Resp, HttpError> {
        Http::send(self, req).await
    }
}

/// A response's decoded body, each chunk within `idle` of the last and all of it within
/// `deadline` of the first read (README §2 Bounded).
fn body_of(resp: reqwest::Response, idle: Duration, deadline: Duration) -> Body {
    let stream = resp.bytes_stream();
    Box::pin(futures_util::stream::unfold(
        Some((stream, None)),
        move |state| async move {
            let (mut stream, by) = state?;
            let now = tokio::time::Instant::now();
            let by = by.unwrap_or(now + deadline);
            let wait = by.min(now + idle);
            match tokio::time::timeout_at(wait, stream.next()).await {
                Err(_) => Some((Err(Fault::Timeout("reading the body".into()).into()), None)),
                Ok(None) => None,
                Ok(Some(Err(e))) => Some((Err(from_reqwest(e)), None)),
                Ok(Some(Ok(chunk))) => Some((Ok(chunk), Some((stream, Some(by))))),
            }
        },
    ))
}

/// Core's resolver for feed and lookup-provider hosts (core.md §11 `resolver`): the members of an
/// encrypted upstream group by IP over DoT or DoH, never resolved themselves (README §2 rule 9).
///
/// Core resolves the group reference before it gets here ([`ResolverGroup`](resolver::ResolverGroup) holds the members
/// themselves), so a change to the group or one of its upstreams is a new value and the clients
/// built from the old one are rebuilt. Each member gets its own hickory resolver with its own
/// roots: one member's private CA never vouches for another member's name. The group's strategy
/// picks the order (`failover`: the group's order; `fastest`: the lowest smoothed answer time
/// first, members not yet measured before measured ones), a member that failed is skipped for
/// [`SKIP_FAILED`](resolver::SKIP_FAILED) while another works, and every member is tried before the lookup fails. The
/// edge's hedging and breakers are not reproduced: core resolves a few service names, not client
/// traffic.
///
/// A group with a route (#66, [`GroupRoute`](resolver::GroupRoute)) dials every member's DoT
/// and DoH connection through its proxy to the member's own IP, with the member's own TLS name
/// and trust; nothing is sent directly, and a proxy that fails fails the lookup.
pub mod resolver {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;

    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};
    use std::net::IpAddr;
    use std::sync::PoisonError;

    /// How long a member that failed is skipped while another works.
    pub const SKIP_FAILED: Duration = Duration::from_secs(30);
    /// The longest one member gets for one name before the next is asked (README §2 Bounded): a
    /// member that takes a connection but never answers costs one lookup this long, well inside
    /// the HTTP client's connect deadline (10 s), and a lookup that deadline ends counts against
    /// the member being asked, so the next lookup starts with another.
    pub const MEMBER_TIMEOUT: Duration = Duration::from_millis(2_500);

    /// The most a lookup through `group` can take: every member's attempt, in turn. Nothing
    /// without a group (the host's resolver is covered by the connection timeout as before).
    pub fn lookup_budget(group: Option<&ResolverGroup>) -> Duration {
        group.map_or(Duration::ZERO, |g| {
            MEMBER_TIMEOUT * u32::try_from(g.members.len()).unwrap_or(u32::MAX)
        })
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
    #[serde(rename_all = "lowercase")]
    pub enum EncryptedProtocol {
        #[default]
        Dot,
        Doh,
    }

    /// One encrypted DNS server by IP.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
    pub struct ResolverUpstream {
        /// Upstream identifier (runtime-only, omitted from serialized settings/schema).
        #[serde(default, skip)]
        #[schemars(skip)]
        pub id: String,
        pub protocol: EncryptedProtocol,
        pub ip: IpAddr,
        #[serde(default = "default_dot_port")]
        pub port: u16,
        pub tls_host: String,
        /// DoH path, default `/dns-query`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// PEM text; null = the Mozilla roots.
        #[serde(default)]
        pub trust_store: Option<String>,
        /// With `trust_store`: Mozilla's roots too (the store's `mozilla_roots`, #73).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub mozilla_roots: bool,
    }

    fn default_dot_port() -> u16 {
        853
    }

    /// The order a [`ResolverGroup`] asks its members in.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
    #[serde(rename_all = "lowercase")]
    pub enum MemberOrder {
        /// The lowest smoothed answer time first.
        #[default]
        Fastest,
        /// The group's order.
        Failover,
    }

    /// A resolved encrypted upstream group: its members themselves, in the group's order.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
    pub struct ResolverGroup {
        /// The group's id, for messages.
        pub id: String,
        pub order: MemberOrder,
        pub members: Vec<ResolverUpstream>,
        /// The group's route (#66): its members' connections tunnel through this proxy.
        /// `None`: direct.
        #[serde(skip)]
        #[schemars(skip)]
        pub route: Option<GroupRoute>,
    }

    /// Opens tunnels through core's named proxies (#66), the proxy's definition and
    /// credentials read when it dials.
    pub trait Dialer: Send + Sync {
        fn dial(
            &self,
            proxy: &str,
            destination: SocketAddr,
            deadline: tokio::time::Instant,
        ) -> futures_util::future::BoxFuture<'static, std::io::Result<picket_proxy::Tunnel>>;

        /// A request through `proxy` on an HTTP client of its own (reqwest's proxy), built for
        /// the proxy's endpoint `epoch` ([`crate::client::ProxyWatch::epoch`]), got an answer
        /// (`answered`), or failed or was given up first, the hop unknown (#303).
        fn http_outcome(&self, proxy: &str, epoch: u64, answered: bool);

        /// Checks this sender's access and kernel route to `proxy`'s next-hop address before dialing.
        fn route_status(&self, _proxy: &str) -> picket_proxy::RouteStatus {
            picket_proxy::RouteStatus::Unknown
        }
    }

    /// Function type invoked when a Core resolver query completes.
    pub type UpstreamObserverFn = dyn Fn(&str, Option<&str>, bool, Duration) + Send + Sync;

    /// Callback notified after each Core resolver query completes: `(upstream_id, group_if_proxied, ok, rtt)`.
    #[derive(Clone)]
    pub struct UpstreamObserver(pub Arc<UpstreamObserverFn>);

    impl std::fmt::Debug for UpstreamObserver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("UpstreamObserver")
        }
    }

    /// A [`Dialer`] in the options and routes clients are built with; equal when it is the
    /// same one.
    #[derive(Clone)]
    pub struct Dialers(pub Arc<dyn Dialer>);

    impl std::fmt::Debug for Dialers {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Dialers")
        }
    }

    impl PartialEq for Dialers {
        fn eq(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.0, &other.0)
        }
    }

    /// A group's route: the proxy, what it is (its definition and the revisions of its
    /// credentials, so a client built for another is rebuilt), and how to dial through it.
    /// Without a dialer every connection fails: a route never falls back to a direct
    /// connection.
    #[derive(Clone, Debug)]
    pub struct GroupRoute {
        pub proxy: String,
        /// The proxy as its consumers connect through it, in a form that compares.
        pub definition: String,
        pub dialer: Option<Dialers>,
    }

    /// Routes compare as what they are: the proxy and its definition. Whether a dialer is
    /// attached (a group read from core.db, or as core's clients run it) doesn't make them
    /// different routes.
    impl PartialEq for GroupRoute {
        fn eq(&self, other: &Self) -> bool {
            self.proxy == other.proxy && self.definition == other.definition
        }
    }

    impl Eq for GroupRoute {}

    /// hickory's runtime with every TCP connection (DoT and DoH) dialed through a group's
    /// route, and no UDP at all: a routed group's members are encrypted, and nothing goes
    /// direct.
    #[derive(Clone)]
    struct RoutedRuntime {
        tokio: TokioRuntimeProvider,
        route: GroupRoute,
    }

    impl hickory_resolver::net::runtime::RuntimeProvider for RoutedRuntime {
        type Handle = hickory_resolver::net::runtime::TokioHandle;
        type Timer = hickory_resolver::net::runtime::TokioTime;
        type Udp = tokio::net::UdpSocket;
        type Tcp = hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd<picket_proxy::Tunnel>;

        fn create_handle(&self) -> Self::Handle {
            self.tokio.create_handle()
        }

        fn connect_tcp(
            &self,
            server_addr: SocketAddr,
            _bind_addr: Option<SocketAddr>,
            timeout: Option<Duration>,
        ) -> std::pin::Pin<Box<dyn Send + std::future::Future<Output = std::io::Result<Self::Tcp>>>> {
            let route = self.route.clone();
            Box::pin(async move {
                let dialer = route.dialer.ok_or_else(|| {
                    std::io::Error::other(format!("proxy {} isn't available to core", route.proxy))
                })?;
                let deadline = tokio::time::Instant::now() + timeout.unwrap_or(MEMBER_TIMEOUT);
                dialer
                    .0
                    .dial(&route.proxy, server_addr, deadline)
                    .await
                    .map(hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd)
            })
        }

        fn bind_udp(
            &self,
            _local_addr: SocketAddr,
            _server_addr: SocketAddr,
        ) -> std::pin::Pin<Box<dyn Send + std::future::Future<Output = std::io::Result<Self::Udp>>>> {
            Box::pin(async {
                Err(std::io::Error::other(
                    "a routed group's members are DoT or DoH: no UDP is sent",
                ))
            })
        }
    }

    /// One member's resolver: direct, or through the group's route.
    #[derive(Clone)]
    enum MemberResolver {
        Direct(TokioResolver),
        Routed(hickory_resolver::Resolver<RoutedRuntime>),
    }

    impl MemberResolver {
        async fn lookup_ip(
            &self,
            host: &str,
        ) -> Result<hickory_resolver::lookup_ip::LookupIp, hickory_resolver::net::NetError> {
            match self {
                Self::Direct(r) => r.lookup_ip(host).await,
                Self::Routed(r) => r.lookup_ip(host).await,
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct Health {
        failed_until: Option<Instant>,
        /// Smoothed answer time (EWMA, 1/8 weight per sample).
        srtt: Option<Duration>,
    }

    struct Member {
        inner: MemberResolver,
        ip: std::net::IpAddr,
        upstream_id: String,
        label: String,
    }

    /// Typed error returned by [`SystemRouteResolver`] and [`CoreResolver`] when every candidate
    /// IP or resolver member is confirmed unreachable on this sender's routing table.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RouteUnavailableError(pub picket_proxy::RouteSkipReason);

    impl std::fmt::Display for RouteUnavailableError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "route unavailable: {}", self.0)
        }
    }

    impl std::error::Error for RouteUnavailableError {}

    /// Wraps host system DNS and filters confirmed-unreachable destination IPs using `routes`.
    pub struct SystemRouteResolver {
        routes: Arc<picket_proxy::RouteSelector>,
    }

    impl SystemRouteResolver {
        pub fn new(routes: Arc<picket_proxy::RouteSelector>) -> Self {
            Self { routes }
        }
    }

    impl reqwest::dns::Resolve for SystemRouteResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let host = name.as_str().to_string();
            let routes = Arc::clone(&self.routes);
            Box::pin(async move {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                    .collect();
                let filtered = routes
                    .filter_ips(addrs.iter().map(SocketAddr::ip))
                    .map_err(|skip| {
                        Box::new(RouteUnavailableError(skip)) as Box<dyn std::error::Error + Send + Sync>
                    })?;
                let out: Vec<SocketAddr> = filtered.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
                let it: reqwest::dns::Addrs = Box::new(out.into_iter());
                Ok(it)
            })
        }
    }

    pub struct CoreResolver {
        group_id: String,
        route: Option<GroupRoute>,
        members: Vec<Member>,
        order: MemberOrder,
        health: Arc<Mutex<Vec<Health>>>,
        routes: Option<Arc<picket_proxy::RouteSelector>>,
        observer: Option<UpstreamObserver>,
        answer_port: u16,
    }

    fn member_resolver(up: &ResolverUpstream, route: Option<&GroupRoute>) -> anyhow::Result<MemberResolver> {
        let name: Arc<str> = Arc::from(up.tls_host.as_str());
        let mut conn = match up.protocol {
            EncryptedProtocol::Dot => ConnectionConfig::tls(name),
            EncryptedProtocol::Doh => ConnectionConfig::https(name, up.path.as_deref().map(Arc::from)),
        };
        conn.port = up.port;
        let ns = NameServerConfig::new(up.ip, true, vec![conn]);
        let cfg = ResolverConfig::from_name_servers(vec![ns]);
        let roots = super::store_roots(
            up.trust_store.as_deref(),
            up.mozilla_roots,
            &[],
            "resolver trust_store",
        )?;
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        macro_rules! build {
            ($b:expr) => {{
                let mut b = $b.with_tls_config(tls);
                // One attempt within the member's own budget: the next member is the retry.
                b.options_mut().timeout = MEMBER_TIMEOUT;
                b.options_mut().attempts = 1;
                // The group answers every name: `/etc/hosts` doesn't stand in for it.
                b.options_mut().use_hosts_file = hickory_resolver::config::ResolveHosts::Never;
                b.build()
                    .map_err(|e| anyhow::anyhow!("core's resolver: {e}"))
            }};
        }
        Ok(match route {
            None => MemberResolver::Direct(build!(TokioResolver::builder_with_config(
                cfg,
                TokioRuntimeProvider::default()
            ))?),
            Some(route) => MemberResolver::Routed(build!(hickory_resolver::Resolver::builder_with_config(
                cfg,
                RoutedRuntime {
                    tokio: TokioRuntimeProvider::default(),
                    route: route.clone(),
                }
            ))?),
        })
    }

    impl CoreResolver {
        pub fn new(group: &ResolverGroup) -> anyhow::Result<Self> {
            Self::with_routes(group, None, None)
        }

        pub fn with_routes(
            group: &ResolverGroup,
            routes: Option<Arc<picket_proxy::RouteSelector>>,
            observer: Option<UpstreamObserver>,
        ) -> anyhow::Result<Self> {
            if group.members.is_empty() {
                anyhow::bail!("core's resolver: upstream group {:?} has no members", group.id);
            }
            let members = group
                .members
                .iter()
                .map(|up| {
                    Ok(Member {
                        inner: member_resolver(up, group.route.as_ref())?,
                        ip: up.ip,
                        upstream_id: up.id.clone(),
                        label: format!("{}:{}", up.ip, up.port),
                    })
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            Ok(Self {
                group_id: group.id.clone(),
                route: group.route.clone(),
                health: Arc::new(Mutex::new(vec![Health::default(); members.len()])),
                members,
                order: group.order,
                routes,
                observer,
                answer_port: 0,
            })
        }

        #[cfg(feature = "testkit")]
        pub fn with_answer_port(mut self, port: u16) -> Self {
            self.answer_port = port;
            self
        }

        /// Member indexes in the order to ask them (module docs).
        fn order(&self, now: Instant) -> Vec<usize> {
            order(
                &self.health.lock().unwrap_or_else(PoisonError::into_inner),
                self.order,
                now,
            )
        }

        fn member_skip_reason(&self, m: &Member) -> Option<picket_proxy::RouteSkipReason> {
            if let Some(route) = &self.route {
                if let Some(dialer) = &route.dialer {
                    return dialer.0.route_status(&route.proxy).skip_reason();
                }
                return None;
            }
            self.routes.as_ref().and_then(|r| r.check(m.ip).skip_reason())
        }
    }

    fn order(health: &[Health], order: MemberOrder, now: Instant) -> Vec<usize> {
        let skipped = |i: usize| {
            health
                .get(i)
                .and_then(|h| h.failed_until)
                .is_some_and(|t| now < t)
        };
        let mut ok: Vec<usize> = (0..health.len()).filter(|&i| !skipped(i)).collect();
        if order == MemberOrder::Fastest {
            // Stable: ties (members not measured yet) keep the group's order.
            ok.sort_by_key(|&i| health.get(i).and_then(|h| h.srtt).unwrap_or(Duration::ZERO));
        }
        ok.extend((0..health.len()).filter(|&i| skipped(i)));
        ok
    }

    fn record(health: &Mutex<Vec<Health>>, i: usize, outcome: Result<Duration, ()>, now: Instant) {
        let mut g = health.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(h) = g.get_mut(i) else { return };
        match outcome {
            Ok(rtt) => {
                h.failed_until = None;
                h.srtt = Some(match h.srtt {
                    Some(s) => (s * 7 + rtt) / 8,
                    None => rtt,
                });
            }
            Err(()) => h.failed_until = Some(now + SKIP_FAILED),
        }
    }

    /// Marks the member being asked failed if the lookup is dropped meanwhile.
    struct Asking<'a> {
        health: &'a Mutex<Vec<Health>>,
        index: usize,
        done: bool,
    }

    impl Drop for Asking<'_> {
        fn drop(&mut self) {
            if !self.done {
                record(self.health, self.index, Err(()), Instant::now());
            }
        }
    }

    fn notify_observer(
        observer: &Option<UpstreamObserver>,
        upstream_id: &str,
        routed_group: Option<&str>,
        ok: bool,
        elapsed: Duration,
    ) {
        if let Some(obs) = observer
            && !upstream_id.is_empty()
        {
            (obs.0)(upstream_id, routed_group, ok, elapsed);
        }
    }

    fn filter_member_addrs(
        routes: Option<&picket_proxy::RouteSelector>,
        ips: hickory_resolver::lookup_ip::LookupIp,
        port: u16,
    ) -> Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> {
        let kept: Vec<std::net::IpAddr> = match routes {
            Some(rt) => rt.filter_ips(ips.iter()).map_err(|skip| {
                Box::new(RouteUnavailableError(skip)) as Box<dyn std::error::Error + Send + Sync>
            })?,
            None => ips.iter().collect(),
        };
        let addrs: Vec<SocketAddr> = kept.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        Ok(Box::new(addrs.into_iter()))
    }

    enum MemberOutcome {
        Addrs(Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>>),
        NxDomain(hickory_resolver::net::NetError),
        NoRecords(hickory_resolver::net::NetError),
        Failed(String),
    }

    struct AskMemberCtx<'a> {
        health: &'a Mutex<Vec<Health>>,
        routes: Option<&'a picket_proxy::RouteSelector>,
        observer: &'a Option<UpstreamObserver>,
        routed_group: Option<&'a str>,
        host: &'a str,
        port: u16,
    }

    async fn ask_member(
        ctx: &AskMemberCtx<'_>,
        (i, r, label, upstream_id): (usize, MemberResolver, String, String),
    ) -> MemberOutcome {
        let started = Instant::now();
        // Dropped while asking (the HTTP client's deadline ended the lookup): this
        // member counts as failed, so the next lookup starts with another.
        let mut asking = Asking {
            health: ctx.health,
            index: i,
            done: false,
        };
        let asked = match tokio::time::timeout(MEMBER_TIMEOUT, r.lookup_ip(ctx.host)).await {
            Ok(r) => r.map_err(Some),
            Err(_) => Err(None),
        };
        asking.done = true;
        let elapsed = started.elapsed();
        match asked {
            Ok(ips) => {
                record(ctx.health, i, Ok(elapsed), Instant::now());
                notify_observer(ctx.observer, &upstream_id, ctx.routed_group, true, elapsed);
                MemberOutcome::Addrs(filter_member_addrs(ctx.routes, ips, ctx.port))
            }
            // A name that doesn't exist is an answer, not a failed member: asking the
            // next one would only repeat it.
            Err(Some(e)) if e.is_nx_domain() => {
                record(ctx.health, i, Ok(elapsed), Instant::now());
                notify_observer(ctx.observer, &upstream_id, ctx.routed_group, true, elapsed);
                MemberOutcome::NxDomain(e)
            }
            // No address of one family can hide the other family's failure (the A
            // and AAAA queries run together and the first error is kept): the member
            // answered, but the next one is asked too; the negative stands only when
            // no member gives an address.
            Err(Some(e)) if e.is_no_records_found() => {
                record(ctx.health, i, Ok(elapsed), Instant::now());
                notify_observer(ctx.observer, &upstream_id, ctx.routed_group, true, elapsed);
                MemberOutcome::NoRecords(e)
            }
            Err(e) => {
                record(ctx.health, i, Err(()), Instant::now());
                notify_observer(ctx.observer, &upstream_id, ctx.routed_group, false, elapsed);
                let msg = match e {
                    Some(e) => format!("{label}: {e}"),
                    None => format!("{label}: no answer within {} ms", MEMBER_TIMEOUT.as_millis()),
                };
                MemberOutcome::Failed(msg)
            }
        }
    }

    impl reqwest::dns::Resolve for CoreResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let port = self.answer_port;
            let host = name.as_str().to_string();
            let mut first_skip = None;
            let tries: Vec<(usize, MemberResolver, String, String)> = self
                .order(Instant::now())
                .into_iter()
                .filter_map(|i| {
                    let m = self.members.get(i)?;
                    if let Some(skip) = self.member_skip_reason(m) {
                        first_skip.get_or_insert(skip);
                        return None;
                    }
                    Some((i, m.inner.clone(), m.label.clone(), m.upstream_id.clone()))
                })
                .collect();
            let health = self.health.clone();
            let routes = self.routes.clone();
            let observer = self.observer.clone();
            let routed_group = self.route.as_ref().map(|_| self.group_id.clone());
            Box::pin(async move {
                if tries.is_empty()
                    && let Some(skip) = first_skip
                {
                    return Err(
                        Box::new(RouteUnavailableError(skip)) as Box<dyn std::error::Error + Send + Sync>
                    );
                }
                let ask_ctx = AskMemberCtx {
                    health: &health,
                    routes: routes.as_deref(),
                    observer: &observer,
                    routed_group: routed_group.as_deref(),
                    host: &host,
                    port,
                };
                let mut last = String::new();
                let mut negative = None;
                for member in tries {
                    match ask_member(&ask_ctx, member).await {
                        MemberOutcome::Addrs(res) => return res,
                        MemberOutcome::NxDomain(e) => {
                            return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                        }
                        MemberOutcome::NoRecords(e) => {
                            negative.get_or_insert(e);
                        }
                        MemberOutcome::Failed(msg) => last = msg,
                    }
                }
                if let Some(e) = negative {
                    return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                }
                Err(Box::<dyn std::error::Error + Send + Sync>::from(format!(
                    "no member of core's resolver group answered (last: {last})"
                )))
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn members_are_ordered_by_strategy_and_failures() {
            let now = Instant::now();
            let ms = Duration::from_millis;
            let mut h = vec![Health::default(); 3];
            assert_eq!(order(&h, MemberOrder::Failover, now), [0, 1, 2]);
            assert_eq!(
                order(&h, MemberOrder::Fastest, now),
                [0, 1, 2],
                "unmeasured keep the group's order"
            );
            h[0].srtt = Some(ms(40));
            h[1].srtt = Some(ms(10));
            assert_eq!(
                order(&h, MemberOrder::Fastest, now),
                [2, 1, 0],
                "unmeasured first, then fastest"
            );
            assert_eq!(order(&h, MemberOrder::Failover, now), [0, 1, 2]);
            h[2].srtt = Some(ms(20));
            h[1].failed_until = Some(now + ms(1));
            assert_eq!(
                order(&h, MemberOrder::Fastest, now),
                [2, 0, 1],
                "a failed member goes last"
            );
            assert_eq!(order(&h, MemberOrder::Failover, now), [0, 2, 1]);
            assert_eq!(
                order(&h, MemberOrder::Failover, now + ms(2)),
                [0, 1, 2],
                "skipped only for a while"
            );
        }

        #[test]
        fn answers_smooth_and_clear_failures() {
            let now = Instant::now();
            let h = Mutex::new(vec![Health::default(); 1]);
            record(&h, 0, Err(()), now);
            assert!(h.lock().unwrap()[0].failed_until.is_some());
            record(&h, 0, Ok(Duration::from_millis(80)), now);
            record(&h, 0, Ok(Duration::from_millis(0)), now);
            let g = h.lock().unwrap()[0];
            assert!(g.failed_until.is_none());
            assert_eq!(g.srtt, Some(Duration::from_millis(70)));
        }

        /// A member that takes the connection and never answers gets [`MEMBER_TIMEOUT`], then
        /// the next is asked; a lookup dropped while a member is asked counts against it.
        #[tokio::test]
        async fn a_silent_member_gives_way_to_the_next() {
            use reqwest::dns::Resolve;
            let silent = || async {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = l.local_addr().unwrap().port();
                tokio::spawn(async move {
                    let mut held = Vec::new();
                    while let Ok((sock, _)) = l.accept().await {
                        held.push(sock);
                    }
                });
                ResolverUpstream {
                    id: String::new(),
                    protocol: EncryptedProtocol::Dot,
                    ip: "127.0.0.1".parse().unwrap(),
                    port,
                    tls_host: "silent.example".into(),
                    path: None,
                    trust_store: None,
                    mozilla_roots: false,
                }
            };
            let g = ResolverGroup {
                route: None,
                id: "g".into(),
                order: MemberOrder::Failover,
                members: vec![silent().await, silent().await],
            };
            // The connection's budget covers every member's attempt on top of TCP/TLS.
            assert_eq!(lookup_budget(Some(&g)), MEMBER_TIMEOUT * 2);
            assert_eq!(lookup_budget(None), Duration::ZERO);
            let r = CoreResolver::new(&g).unwrap();
            let started = Instant::now();
            let out = r.resolve("lists.example".parse().unwrap()).await;
            assert!(out.is_err());
            let took = started.elapsed();
            assert!(
                took >= MEMBER_TIMEOUT && took < MEMBER_TIMEOUT * 2 + Duration::from_secs(2),
                "{took:?}"
            );
            assert!(
                r.health.lock().unwrap().iter().all(|h| h.failed_until.is_some()),
                "both asked, both failed"
            );
            // A lookup dropped while the first member is asked counts against that member.
            let r = CoreResolver::new(&g).unwrap();
            let fut = r.resolve("lists.example".parse().unwrap());
            assert!(
                tokio::time::timeout(Duration::from_millis(200), fut)
                    .await
                    .is_err()
            );
            let h = r.health.lock().unwrap().clone();
            assert!(
                h[0].failed_until.is_some() && h[1].failed_until.is_none(),
                "{h:?}"
            );
            assert_eq!(
                r.order(Instant::now()),
                [1, 0],
                "the next lookup starts with the other"
            );
        }

        #[test]
        fn an_empty_group_is_refused() {
            let g = ResolverGroup {
                route: None,
                id: "g".into(),
                order: MemberOrder::Failover,
                members: vec![],
            };
            assert!(CoreResolver::new(&g).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;

    /// #73: a trust store's certificates alone, or beside the public roots (and the test hook's
    /// extra roots, which stand in for them); an empty store only beside them; text without a
    /// certificate never.
    #[test]
    fn a_store_adds_to_the_public_roots_or_replaces_them() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap();
        let pem = ca.pem();
        let extra = vec![ca.der().to_vec()];
        let public = picket_api::roots::mozilla().count();
        let n = |pem: Option<&str>, mozilla| store_roots(pem, mozilla, &extra, "the store").map(|r| r.len());
        assert_eq!(
            n(None, false).unwrap(),
            public + 1,
            "the public roots and the extra ones"
        );
        assert_eq!(n(Some(&pem), false).unwrap(), 1, "the store alone");
        assert_eq!(n(Some(&pem), true).unwrap(), public + 2, "the store beside them");
        assert_eq!(
            n(Some(" \n"), true).unwrap(),
            public + 1,
            "an empty store adds nothing"
        );
        assert!(n(Some(""), false).is_err(), "an empty store alone trusts nothing");
        assert!(n(Some("not a certificate"), true).is_err());
    }

    /// README §2 Secrets: a request's `Debug` prints no resolved secret (user info, query,
    /// header values, body), only the method, origin, path and header names.
    #[test]
    fn debug_leaves_secrets_out() {
        let url = Url::parse("https://u:SECRET1@api.example:8443/v1/x?key=SECRET2#SECRET6").unwrap();
        let r = Req::post(url, bytes::Bytes::from_static(b"SECRET5"))
            .credential("Authorization", "Bearer SECRET3")
            .unwrap()
            .header("X-Plain", "SECRET4")
            .unwrap();
        let text = format!("{r:?} {:?}", r.headers);
        for leak in ["SECRET1", "SECRET2", "SECRET3", "SECRET4", "SECRET5", "SECRET6"] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        for shown in [
            "POST",
            "https://api.example:8443/v1/x",
            "authorization",
            "x-plain",
        ] {
            assert!(text.contains(shown), "{shown} missing from {text}");
        }
    }

    /// README §2 Secrets: a resolved secret in the URL's host or path is redacted from `{:?}`.
    #[test]
    fn debug_redacts_resolved_secrets_in_host_and_path() {
        let secrets: std::collections::BTreeMap<String, String> =
            [("h", "hostsecret3141"), ("p", "pathsecret2718")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        let cfg = serde_json::json!({"url": "https://${secret:h}.feeds.example/list/${secret:p}.txt"});
        let r = picket_provider_sdk::secrets::resolve(&cfg, &secrets).unwrap();
        let req = Req::get(Url::parse(r.config["url"].as_str().unwrap()).unwrap());
        let text = format!("{req:?}");
        assert!(
            !text.contains("hostsecret3141") && !text.contains("pathsecret2718"),
            "{text}"
        );
        assert!(
            text.contains("${secret:h}.feeds.example/list/${secret:p}.txt"),
            "{text}"
        );
    }

    #[test]
    fn headers_refuse_bad_text_without_quoting_it() {
        let e = Req::get(Url::parse("https://example.org/").unwrap())
            .credential("Authorization", "Bearer s3cr3t\nX-Injected: 1")
            .unwrap_err();
        assert!(!e.to_string().contains("s3cr3t"), "{e}");
        assert!(
            Req::get(Url::parse("https://example.org/").unwrap())
                .header("bad name", "x")
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_fresh_connection_checks_the_route_after_request_admission() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let server = picket_provider_sdk::testkit::TestServer::start(&["feed.example"], |_| {
            picket_provider_sdk::testkit::Reply::ok("ok")
        })
        .await;
        let admitted = Arc::new(AtomicUsize::new(0));
        let calls = admitted.clone();
        let mut opts = crate::testkit::http_options(&server);
        opts.route_guard = Some(RouteGuard::new(move || {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    Ok(())
                } else {
                    Err(HttpError::RouteChanged)
                }
            }
        }));
        let http = Http::new(opts).unwrap();
        let result = http
            .send(Req::get("https://feed.example/list".parse().unwrap()))
            .await;
        assert!(matches!(result, Err(HttpError::RouteChanged)));
        assert!(admitted.load(Ordering::SeqCst) >= 2);
        assert!(server.seen().is_empty());
    }

    #[tokio::test]
    async fn a_redirect_rechecks_the_route_before_the_next_hop_even_on_a_pooled_connection() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let current = Arc::new(AtomicBool::new(true));
        let cutover = current.clone();
        let server = picket_provider_sdk::testkit::TestServer::start(&["feed.example"], move |r| {
            if r.path == "/first" {
                cutover.store(false, Ordering::SeqCst);
                picket_provider_sdk::testkit::Reply::status(302).header("location", "/second")
            } else {
                picket_provider_sdk::testkit::Reply::ok("ok")
            }
        })
        .await;
        let mut opts = crate::testkit::http_options(&server);
        opts.route_guard = Some(RouteGuard::new(move || {
            let valid = current.load(Ordering::SeqCst);
            async move {
                if valid {
                    Ok(())
                } else {
                    Err(Fault::Refused("route retired".into()).into())
                }
            }
        }));
        let http = Http::new(opts).unwrap();
        assert!(matches!(
            http.send(Req::get("https://feed.example/first".parse().unwrap()))
                .await,
            Err(HttpError::Http(Fault::Refused(_)))
        ));
        assert_eq!(
            server.seen().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            ["/first"]
        );
    }

    /// README §2 Secrets: redirects are bounded and HTTPS only, and no credential crosses one:
    /// not a credential header, not a Location's user info; a URL with user info isn't sent.
    #[tokio::test]
    async fn redirects_are_bounded_https_only_and_drop_credentials() {
        use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
        let srv = TestServer::start(&["lists.example", "mirror.example"], |s: &Seen| {
            match s.path.as_str() {
                "/moved" => Reply::status(302).header("location", "https://mirror.example/list.txt"),
                "/loop" => Reply::status(302).header("location", "/loop"),
                "/plain" => Reply::status(301).header("location", "http://mirror.example/list.txt"),
                "/userinfo" => Reply::status(302).header("location", "https://u:pw@mirror.example/list.txt"),
                _ => Reply::ok("listed"),
            }
        })
        .await;
        let http = Http::new(crate::testkit::http_options(&srv)).unwrap();
        let get = |path: &str| Req::get(format!("https://lists.example{path}").parse().unwrap());
        let req = get("/moved")
            .credential("x-api-key", "k-123456789")
            .unwrap()
            .header("accept", "text/plain")
            .unwrap()
            .header("user-agent", "feed-agent/1")
            .unwrap();
        let resp = http.send(req).await.unwrap();
        assert_eq!((resp.redirects, resp.url.host_str()), (1, Some("mirror.example")));
        let seen = srv.seen();
        assert_eq!(
            seen[0].header("x-api-key"),
            Some("k-123456789"),
            "to the configured host"
        );
        assert_eq!(seen[1].host, "mirror.example");
        assert_eq!(seen[1].header("x-api-key"), None, "never across a redirect");
        assert_eq!(seen[1].header("accept"), Some("text/plain"), "plain headers stay");
        assert!(
            seen.iter().all(|s| s.all("user-agent") == ["feed-agent/1"]),
            "a request's own User-Agent replaces the default"
        );

        let e = http.send(get("/loop")).await.unwrap_err();
        assert!(e.to_string().contains("redirects"), "{e}");
        let e = http.send(get("/plain")).await.unwrap_err();
        assert!(e.to_string().contains("HTTPS"), "{e}");
        let e = http.send_with_redirect_limit(get("/moved"), 0).await.unwrap_err();
        assert!(e.to_string().contains("not allowed"), "{e}");

        srv.clear();
        http.send(get("/userinfo")).await.unwrap();
        let seen = srv.seen();
        assert!(seen.iter().any(|s| s.host == "mirror.example"), "{seen:?}");
        assert!(
            seen.iter().all(|s| s.header("authorization").is_none()),
            "{seen:?}"
        );
        for url in ["https://u:pw@lists.example/x", "https://u@lists.example/x"] {
            let e = http.send(Req::get(url.parse().unwrap())).await.unwrap_err();
            assert!(e.to_string().contains("user name or password"), "{url}: {e}");
        }
    }

    /// A request's body never goes to another origin, a chain that starts on its own included: the
    /// request fails before the target hears of it. The testkit's client follows redirects by the
    /// same rules, so both are tested here.
    #[tokio::test]
    async fn a_redirect_never_takes_a_body_to_another_origin() {
        use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
        // `/<status>?<location>` redirects there.
        let srv = TestServer::start(&["lists.example", "mirror.example"], |s: &Seen| {
            match s.path[1..].parse() {
                Ok(status) => Reply::status(status).header("location", s.query.as_deref().unwrap()),
                Err(_) => Reply::ok("listed"),
            }
        })
        .await;
        let host = Http::new(crate::testkit::http_options(&srv)).unwrap();
        let clients: [(&str, Arc<dyn HttpClient>); 2] = [("host", Arc::new(host)), ("testkit", srv.client())];
        let url = |status: u16, to: &str| -> Url {
            format!("https://lists.example/{status}?{to}").parse().unwrap()
        };
        let post = |url: Url| Req::post(url, bytes::Bytes::from_static(b"user=u&password=p"));
        let elsewhere = "https://mirror.example/end";
        // The server's own port, so a request sent there would arrive.
        let other_port = format!("https://lists.example:{}/end", srv.addr.port());
        for (client, http) in &clients {
            for status in [307, 308] {
                for to in [elsewhere, &other_port, &format!("/307?{elsewhere}")] {
                    srv.clear();
                    let e = http.send(post(url(status, to))).await.unwrap_err();
                    assert_eq!(
                        e.to_string(),
                        "a redirect that would send the request's body to another origin",
                        "{client} {status} {to}"
                    );
                    let seen = srv.seen();
                    assert!(
                        seen.iter().all(|s| s.path != "/end"),
                        "{client} {status}: {seen:?}"
                    );
                }

                srv.clear();
                http.send(post(url(status, "/end"))).await.unwrap();
                let end = srv.seen().pop().unwrap();
                assert_eq!(
                    (end.method.as_str(), end.path.as_str(), &end.body[..]),
                    ("POST", "/end", &b"user=u&password=p"[..]),
                    "{client} {status}"
                );

                let resp = http.send(Req::get(url(status, elsewhere))).await.unwrap();
                assert_eq!(resp.url.as_str(), elsewhere, "{client} {status}");
            }
            for status in [301, 302, 303] {
                srv.clear();
                http.send(post(url(status, elsewhere))).await.unwrap();
                let end = srv.seen().pop().unwrap();
                assert_eq!(
                    (end.method.as_str(), end.host.as_str(), end.body.len()),
                    ("GET", "mirror.example", 0),
                    "{client} {status}"
                );
            }
        }
    }

    /// With following off, a redirect comes back as the server sent it, whatever its `Location`, and
    /// nothing goes to its target. The testkit's client does the same, so both are tested here.
    #[tokio::test]
    async fn a_redirect_is_returned_when_the_request_does_not_follow() {
        use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
        const ELSEWHERE: &str = "https://mirror.example/end?token=t-1";
        const LOCATIONS: [Option<&str>; 7] = [
            Some(ELSEWHERE),
            Some("/end"),
            None,
            Some("https://[mirror"),
            Some("/\u{e9}"),
            Some("http://mirror.example/end"),
            Some("mailto:lists@example.org"),
        ];
        // `/<status>?<index>` answers with that status and that one of the locations.
        let srv = TestServer::start(&["lists.example", "mirror.example"], |s: &Seen| {
            let Ok(status) = s.path[1..].parse() else {
                return Reply::ok("listed");
            };
            let mut reply = Reply::status(status);
            reply.body = ReplyBody::Bytes("moved".into());
            for cookie in ["a=1", "b=2"] {
                reply.headers.push(("set-cookie".into(), cookie.into()));
            }
            let index: usize = s.query.as_deref().unwrap().parse().unwrap();
            if let Some(to) = LOCATIONS[index] {
                reply.headers.push(("location".into(), to.into()));
            }
            reply
        })
        .await;
        let host = Arc::new(Http::new(crate::testkit::http_options(&srv)).unwrap());
        let clients: [(&str, Arc<dyn HttpClient>); 2] = [("host", host.clone()), ("testkit", srv.client())];
        let url = |status: u16, index: usize| -> Url {
            format!("https://lists.example/{status}?{index}").parse().unwrap()
        };
        for (client, http) in &clients {
            for status in [301, 302, 303, 307, 308] {
                for (index, location) in LOCATIONS.iter().enumerate() {
                    let get = Req::get(url(status, index));
                    let post = Req::post(url(status, index), bytes::Bytes::from_static(b"password=p"));
                    for req in [get, post] {
                        let case = format!("{client} {} {status} {location:?}", req.method);
                        let sent = req.clone();
                        srv.clear();
                        let resp = http.send(req.on_redirect(OnRedirect::Return)).await.expect(&case);
                        assert_eq!(resp.status.as_u16(), status, "{case}");
                        assert_eq!((&resp.url, resp.redirects), (&sent.url, 0), "{case}");
                        assert_eq!(
                            resp.headers.get("location").map(|v| v.as_bytes()),
                            location.map(str::as_bytes),
                            "{case}"
                        );
                        let cookies: Vec<_> = resp.headers.get_all("set-cookie").iter().collect();
                        assert_eq!(cookies, ["a=1", "b=2"], "{case}");
                        assert_eq!(&resp.bytes_limited(100).await.unwrap()[..], b"moved", "{case}");
                        let seen = srv.seen();
                        assert_eq!(seen.len(), 1, "{case}: {seen:?}");
                        assert_eq!(
                            (seen[0].method.as_str(), &seen[0].body),
                            (sent.method.as_str(), &sent.body.clone().unwrap_or_default()),
                            "{case}"
                        );
                    }
                }
            }
            // Without the setting, the client still follows.
            let resp = http.send(Req::get(url(302, 0))).await.unwrap();
            assert_eq!((resp.url.as_str(), resp.redirects), (ELSEWHERE, 1), "{client}");
            // Away from HTTPS, a request of its own is refused as ever.
            let plain = Req::get(LOCATIONS[5].unwrap().parse().unwrap());
            let e = http
                .send(plain.on_redirect(OnRedirect::Return))
                .await
                .unwrap_err();
            assert!(e.to_string().contains("HTTPS"), "{client}: {e}");
            let user_info = Req::get("https://u:pw@lists.example/list".parse().unwrap());
            let e = http
                .send(user_info.on_redirect(OnRedirect::Return))
                .await
                .unwrap_err();
            assert!(e.to_string().contains("user name or password"), "{client}: {e}");
        }
        // The request's own setting decides, not a limit of zero.
        let req = Req::get(url(302, 0)).on_redirect(OnRedirect::Return);
        let resp = host.send_with_redirect_limit(req, 0).await.unwrap();
        assert_eq!((resp.status, resp.redirects), (StatusCode::FOUND, 0));
    }

    /// By default both clients follow five redirects and refuse the sixth.
    #[tokio::test]
    async fn five_redirects_are_followed_and_a_sixth_is_refused() {
        use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
        // `/<n>` takes `n` redirects.
        let srv = TestServer::start(&["lists.example"], |s: &Seen| {
            match s.path[1..].parse::<usize>().unwrap() {
                0 => Reply::ok("listed"),
                n => Reply::status(302).header("location", &format!("/{}", n - 1)),
            }
        })
        .await;
        let host = Http::new(crate::testkit::http_options(&srv)).unwrap();
        let clients: [(&str, Arc<dyn HttpClient>); 2] = [("host", Arc::new(host)), ("testkit", srv.client())];
        for (client, http) in &clients {
            let get = |n: usize| Req::get(format!("https://lists.example/{n}").parse().unwrap());
            let resp = http.send(get(5)).await.unwrap();
            assert_eq!((resp.status, resp.redirects), (StatusCode::OK, 5), "{client}");
            srv.clear();
            let e = http.send(get(6)).await.unwrap_err();
            assert_eq!(e.to_string(), "more than 5 redirects", "{client}");
            assert_eq!(srv.seen().len(), 6, "{client}: the last target gets no request");
        }
    }

    /// Following redirects or not makes no difference to any other response.
    #[tokio::test]
    async fn other_responses_are_the_same_with_and_without_following() {
        use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
        let srv = TestServer::start(&["lists.example"], |s: &Seen| {
            let reply = match s.path.as_str() {
                "/gz" => Reply::ok("listed").gzip(),
                "/304" => Reply::status(304),
                _ => Reply::status(404),
            };
            // Not a redirect, so not one to follow.
            reply
                .header("location", "/elsewhere")
                .header("etag", "\"v1\"")
                .header("date", "Thu, 01 Jan 2026 00:00:00 GMT")
        })
        .await;
        let host = Http::new(crate::testkit::http_options(&srv)).unwrap();
        let clients: [(&str, Arc<dyn HttpClient>); 2] = [("host", Arc::new(host)), ("testkit", srv.client())];
        for (client, http) in &clients {
            for (path, status, body) in [("gz", 200, "listed"), ("304", 304, ""), ("404", 404, "")] {
                let mut answers = Vec::new();
                for on_redirect in [OnRedirect::Follow, OnRedirect::Return] {
                    let url: Url = format!("https://lists.example/{path}").parse().unwrap();
                    let resp = http
                        .send(Req::get(url.clone()).on_redirect(on_redirect))
                        .await
                        .unwrap();
                    assert_eq!((resp.status.as_u16(), resp.redirects), (status, 0), "{client}");
                    assert_eq!(resp.url, url, "{client}");
                    let headers = resp.headers.clone();
                    assert_eq!(resp.bytes_limited(100).await.unwrap(), body, "{client} {path}");
                    answers.push(headers);
                }
                assert_eq!(answers[0], answers[1], "{client} {path}");
            }
        }
        assert!(srv.seen().iter().all(|s| s.path != "/elsewhere"));
    }

    /// With following off, a request still goes through the proxy, which alone resolves its host, and
    /// trusts the provider's trust store alone.
    #[tokio::test]
    async fn a_returned_redirect_comes_through_the_proxy_and_the_trust_store() {
        use base64::Engine as _;
        use picket_provider_sdk::testkit::{Reply, TestServer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let srv = TestServer::start(&["lists.example"], |_| {
            Reply::status(302).header("location", "https://mirror.example/end")
        })
        .await;
        // An HTTP CONNECT proxy that forwards every tunnel to the server.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let tunnels = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (to, log) = (srv.addr, tunnels.clone());
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(tcp.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                log.lock().unwrap().push(head.lines().next().unwrap().to_owned());
                tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let mut up = tokio::net::TcpStream::connect(to).await.unwrap();
                tokio::spawn(async move { tokio::io::copy_bidirectional(&mut tcp, &mut up).await });
            }
        });
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&srv.root_der)
        );
        let send = async |trust_store: Option<String>| {
            let http = Http::new(HttpOptions {
                proxy: Some(HttpRoute::connect_proxy(proxy, false, None, None).unwrap()),
                trust_store,
                ..HttpOptions::default()
            })
            .unwrap();
            let req = Req::get("https://lists.example/list".parse().unwrap());
            http.send(req.on_redirect(OnRedirect::Return)).await
        };
        let resp = send(Some(pem)).await.unwrap();
        assert_eq!((resp.status, resp.redirects), (StatusCode::FOUND, 0));
        assert_eq!(resp.header("location"), Some("https://mirror.example/end"));
        let tunnel = "CONNECT lists.example:443 HTTP/1.1";
        assert_eq!(*tunnels.lock().unwrap(), [tunnel]);
        assert_eq!(srv.seen().len(), 1);

        let e = send(None).await.unwrap_err();
        assert!(e.to_string().contains("certificate"), "{e}");
        assert_eq!(srv.seen().len(), 1, "nothing goes to a server that isn't trusted");
    }

    /// Bodies are decoded as they stream (`Accept-Encoding: gzip, br`), under a generic agent,
    /// and a body that stalls past the idle timeout fails.
    #[tokio::test]
    async fn bodies_are_decoded_and_bounded_in_time() {
        use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
        let srv = TestServer::start(&["lists.example"], |s: &Seen| match s.path.as_str() {
            "/slow" => Reply {
                status: 200,
                headers: vec![],
                body: ReplyBody::Slow {
                    chunk: bytes::Bytes::from_static(b"a\n"),
                    count: 10,
                    delay: Duration::from_secs(3),
                },
            },
            _ => Reply::ok("||gz.example^\n".repeat(100)).gzip(),
        })
        .await;
        let mut opts = crate::testkit::http_options(&srv);
        opts.idle_timeout = Duration::from_millis(500);
        let http = Http::new(opts).unwrap();
        let resp = http
            .send(Req::get("https://lists.example/gz".parse().unwrap()))
            .await
            .unwrap();
        let body = resp.bytes_limited(1 << 20).await.unwrap();
        assert_eq!(body, "||gz.example^\n".repeat(100).as_bytes());
        let seen = srv.seen();
        assert_eq!(
            seen[0].header("accept-encoding").unwrap().replace(' ', ""),
            "gzip"
        );
        assert_eq!(
            seen[0].header("user-agent"),
            Some(picket_provider_sdk::user_agent().to_str().unwrap())
        );

        let resp = http
            .send(Req::get("https://lists.example/slow".parse().unwrap()))
            .await
            .unwrap();
        let e = resp.bytes_limited(1 << 20).await.unwrap_err();
        assert!(matches!(e, HttpError::Http(Fault::Timeout(_))), "{e:?}");
    }

    /// A download may take an hour, as long as something arrives every 30 seconds. An answer kept in
    /// memory has five minutes.
    #[tokio::test(start_paused = true)]
    async fn a_body_has_an_hour_and_an_answer_in_memory_five_minutes() {
        let opts = HttpOptions::default();
        // `chunks` of one byte, `apart` seconds apart: how the body ends, and when.
        let read = async |chunks: u32, apart: u64, answer: bool| {
            let stream = futures_util::stream::unfold(chunks, move |left| async move {
                let left = left.checked_sub(1)?;
                tokio::time::sleep(Duration::from_secs(apart)).await; // flaky-ok: a paused clock
                Some((Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"a")), left))
            });
            let resp = http::Response::new(reqwest::Body::wrap_stream(stream));
            let mut body = body_of(resp.into(), opts.idle_timeout, opts.body_deadline);
            let began = tokio::time::Instant::now();
            let r = if answer {
                let resp = Resp {
                    head: Default::default(),
                    url: "https://lists.example/a".parse().unwrap(),
                    redirects: 0,
                    body,
                };
                resp.bytes_limited(1 << 10).await.map(|b| b.len())
            } else {
                let mut size = 0;
                loop {
                    match body.next().await {
                        Some(Ok(chunk)) => size += chunk.len(),
                        Some(Err(e)) => break Err(e),
                        None => break Ok(size),
                    }
                }
            };
            let timed_out = matches!(&r, Err(HttpError::Http(Fault::Timeout(t))) if t == "reading the body");
            (r.ok(), timed_out, began.elapsed().as_secs())
        };
        assert_eq!(read(177, 20, false).await, (Some(177), false, 59 * 60));
        assert_eq!(read(200, 20, false).await, (None, true, 60 * 60));
        assert_eq!(read(2, 31, false).await, (None, true, 30));
        assert_eq!(read(14, 20, true).await, (Some(14), false, 280));
        assert_eq!(read(20, 20, true).await, (None, true, 5 * 60));
    }

    #[test]
    fn client_builds_with_and_without_a_resolver() {
        Http::new(HttpOptions::default()).unwrap();
        let up = crate::client::resolver::ResolverUpstream {
            id: String::new(),
            protocol: crate::client::resolver::EncryptedProtocol::Doh,
            ip: "9.9.9.9".parse().unwrap(),
            port: 443,
            tls_host: "dns.quad9.net".into(),
            path: None,
            trust_store: None,
            mozilla_roots: false,
        };
        let opts = HttpOptions {
            resolver: Some(crate::client::resolver::ResolverGroup {
                route: None,
                id: "quad9".into(),
                order: crate::client::resolver::MemberOrder::Failover,
                members: vec![up],
            }),
            ..HttpOptions::default()
        };
        // Building needs a runtime for hickory's provider.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async { Http::new(opts).unwrap() });
    }

    /// A resolver group's lookups count against neither the connect nor the response deadline:
    /// with both shorter than one member's attempt, a silent member still gets its whole
    /// [`resolver::MEMBER_TIMEOUT`] and the request ends with the resolver's error, not a timeout.
    #[tokio::test]
    async fn the_deadlines_leave_room_for_the_resolver_group() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = l.accept().await {
                held.push(sock);
            }
        });
        let opts = HttpOptions {
            connect_timeout: Duration::from_millis(200),
            response_timeout: Duration::from_millis(200),
            resolver: Some(resolver::ResolverGroup {
                route: None,
                id: "g".into(),
                order: resolver::MemberOrder::Failover,
                members: vec![resolver::ResolverUpstream {
                    id: String::new(),
                    protocol: resolver::EncryptedProtocol::Dot,
                    ip: "127.0.0.1".parse().unwrap(),
                    port,
                    tls_host: "silent.example".into(),
                    path: None,
                    trust_store: None,
                    mozilla_roots: false,
                }],
            }),
            ..HttpOptions::default()
        };
        let http = Http::new(opts).unwrap();
        let started = std::time::Instant::now();
        let e = http
            .send(Req::get("https://lists.example/".parse().unwrap()))
            .await
            .unwrap_err();
        let took = started.elapsed();
        assert!(!matches!(e, HttpError::Http(Fault::Timeout(_))), "{e}");
        assert!(e.to_string().contains("no answer within"), "{e}");
        assert!(took >= resolver::MEMBER_TIMEOUT, "{took:?}");
    }

    /// A silent member first, a healthy DoH member next: the request still connects and gets
    /// its response, though both deadlines are shorter than the silent member's attempt.
    #[tokio::test]
    async fn a_request_fails_over_from_a_silent_member_to_a_healthy_one() {
        use base64::Engine as _;
        use hickory_resolver::proto::op::Message;
        use hickory_resolver::proto::rr::{RData, Record, RecordType, rdata::A};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = l.accept().await {
                held.push(sock);
            }
        });
        let doh = picket_provider_sdk::testkit::TestServer::start(&["doh.example"], |r| {
            let query = Message::from_vec(&r.body).unwrap();
            let q = query.queries.first().unwrap().clone();
            let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
            reply.add_query(q.clone());
            if q.query_type() == RecordType::A {
                reply.add_answer(Record::from_rdata(
                    q.name().clone(),
                    30,
                    RData::A(A([127, 0, 0, 1].into())),
                ));
            }
            picket_provider_sdk::testkit::Reply::ok(reply.to_vec().unwrap())
                .header("content-type", "application/dns-message")
        })
        .await;
        let lists = picket_provider_sdk::testkit::TestServer::start(&["lists.example"], |_| {
            picket_provider_sdk::testkit::Reply::ok("listed")
        })
        .await;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&doh.root_der)
        );
        let member = |protocol, port, tls_host: &str, trust_store| resolver::ResolverUpstream {
            id: String::new(),
            protocol,
            ip: "127.0.0.1".parse().unwrap(),
            port,
            tls_host: tls_host.into(),
            path: None,
            trust_store,
            mozilla_roots: false,
        };
        let opts = HttpOptions {
            connect_timeout: Duration::from_millis(200),
            response_timeout: Duration::from_millis(200),
            extra_roots: vec![lists.root_der.clone()],
            resolver: Some(resolver::ResolverGroup {
                route: None,
                id: "g".into(),
                order: resolver::MemberOrder::Failover,
                members: vec![
                    member(
                        resolver::EncryptedProtocol::Dot,
                        silent_port,
                        "silent.example",
                        None,
                    ),
                    member(
                        resolver::EncryptedProtocol::Doh,
                        doh.addr.port(),
                        "doh.example",
                        Some(pem),
                    ),
                ],
            }),
            ..HttpOptions::default()
        };
        let http = Http::new(opts).unwrap();
        let started = std::time::Instant::now();
        let url = format!("https://lists.example:{}/list", lists.addr.port());
        let resp = http.send(Req::get(url.parse().unwrap())).await.unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert!(
            started.elapsed() >= resolver::MEMBER_TIMEOUT,
            "the silent member was asked first"
        );
        assert!(!doh.seen().is_empty(), "the healthy member answered");
        assert_eq!(lists.seen().len(), 1);
    }

    /// Records what [`ProxyWatch`] tells it; dials nothing.
    #[derive(Default)]
    struct Outcomes(std::sync::Mutex<Vec<(String, bool)>>);

    impl resolver::Dialer for Outcomes {
        fn dial(
            &self,
            _: &str,
            _: SocketAddr,
            _: tokio::time::Instant,
        ) -> futures_util::future::BoxFuture<'static, std::io::Result<picket_proxy::Tunnel>> {
            Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
        }

        fn http_outcome(&self, proxy: &str, epoch: u64, answered: bool) {
            assert_eq!(epoch, 7, "the epoch the client was built for");
            self.0.lock().unwrap().push((proxy.to_owned(), answered));
        }
    }

    /// #303: a request through a watched proxy reports an answer, a connect failure, a connection
    /// the proxy closed without answering, and a send its caller gave up on before it finished (a
    /// proxy that never answers its connection).
    #[tokio::test]
    async fn a_watched_proxy_hears_answers_failures_and_sends_given_up() {
        let outcomes = Arc::new(Outcomes::default());
        let watch = ProxyWatch {
            proxy: "relay".into(),
            epoch: 7,
            dialer: resolver::Dialers(Arc::clone(&outcomes) as Arc<dyn resolver::Dialer>),
        };
        let reached = || outcomes.0.lock().unwrap().drain(..).collect::<Vec<_>>();
        let relay = |r: bool| vec![("relay".to_owned(), r)];
        // A proxy that accepts and never answers: the caller gives up first.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = |proxy: SocketAddr| {
            reqwest::Client::builder()
                .tls_backend_preconfigured(client_tls(&HttpOptions::default()).unwrap())
                .proxy(reqwest::Proxy::all(format!("http://{proxy}")).unwrap())
                .build()
                .unwrap()
        };
        let silent_client = client(silent.local_addr().unwrap());
        let given_up = tokio::time::timeout(
            Duration::from_millis(200),
            watch.send(silent_client.get("http://lists.example/").send()),
        )
        .await;
        assert!(given_up.is_err());
        assert_eq!(reached(), relay(false), "given up: checked as a failure");
        // Bound but not listening: a connect failure.
        let closed = picket_proxy::testkit::ports::closed_port();
        assert!(
            watch
                .send(
                    client(closed.local_addr().unwrap())
                        .get("http://lists.example/")
                        .send()
                )
                .await
                .is_err()
        );
        assert_eq!(reached(), relay(false));
        // A proxy that closes the connection without an answer (as a pooled connection to a proxy
        // gone offline does): not a connect failure, but a failure all the same.
        let closing = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closing.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut s, _) = closing.accept().await.unwrap();
            let mut buf = [0; 1024];
            let _n = s.read(&mut buf).await.unwrap();
        });
        let closed_early = watch.send(client(addr).get("http://lists.example/").send()).await;
        assert!(closed_early.is_err_and(|e| !e.is_connect()));
        assert_eq!(reached(), relay(false));
        // A proxy that answers (here with its own 502): reached.
        let answering = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = answering.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut s, _) = answering.accept().await.unwrap();
            let mut buf = [0; 1024];
            let _n = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(
            watch
                .send(client(addr).get("http://lists.example/").send())
                .await
                .is_ok()
        );
        assert_eq!(reached(), relay(true));
    }
}
