//! The download providers' HTTP client (providers.md §2 `Ctx`): `reqwest` over rustls with the
//! Mozilla roots, `Accept-Encoding: gzip, br` (bodies are decoded as they stream), a generic
//! `User-Agent: picket/<ver>`, and core's resolver (`resolver`, core.md §11: the host's, or the
//! members of an encrypted upstream group by IP over DoT or DoH through `hickory-resolver`).
//!
//! **HTTPS only**, and redirects are followed here, not by `reqwest`: at most
//! [`HttpOptions::max_redirects`] (5), each to an `https://` URL. Headers marked as credentials
//! go only with the first request, to the host they are configured for, never across a redirect
//! (README §2 Secrets).
//!
//! **Deadlines** on every exchange (README §2 Bounded): connecting, waiting for the response
//! head, the gap between two body chunks, and the whole body. Bodies are bounded by the caller:
//! [`Resp::bytes_limited`] for small API answers, [`Ctx::stage`] for downloads (the decoded
//! size cap, `feeds.max_download_mib`).
//!
//! Errors never carry a URL (`reqwest::Error::without_url`): a URL may hold a resolved secret.
//!
//! [`Ctx::stage`]: super::Ctx::stage

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, future::BoxFuture};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use url::Url;

pub use picket_proxy::{
    Socks5,
    http::{HttpRoute, ProxyTrust, valid_tls_name},
};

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
    /// The longest a whole download body may take.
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
    /// The named proxy `proxy` is (#66): what its requests tell core about the proxy's reach.
    pub proxy_id: Option<String>,
    /// Revalidate this pool at each request, redirect and fresh connection attempt.
    pub route_guard: Option<RouteGuard>,
    /// Core's resolver, its upstream group resolved: `None` for the host's.
    pub resolver: Option<crate::client::resolver::ResolverGroup>,
    /// Core's named proxies (#66): how a routed group's members and a proxied lookup provider
    /// connect. `None`: nothing can go through a proxy (a route then fails, never goes direct).
    pub routes: Option<crate::client::resolver::Routes>,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            response_timeout: Duration::from_secs(30),
            // What a list download needs (README §2 Bounded; core.md §3: a check holds a
            // light-lane slot while it runs): 30 s without a byte, 5 min for a whole body (the
            // 256 MiB cap needs ≈ 0.9 MB/s; a 40 MB list ≈ 0.14 MB/s).
            idle_timeout: Duration::from_secs(30),
            body_deadline: Duration::from_secs(5 * 60),
            max_redirects: 5,
            extra_roots: vec![],
            trust_store: None,
            mozilla_roots: false,
            resolve: vec![],
            #[cfg(feature = "testkit")]
            test_dns_port: 0,
            proxy: None,
            proxy_id: None,
            route_guard: None,
            resolver: None,
            routes: None,
        }
    }
}

/// An HTTP failure, without any URL or secret in its text.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("{0}")]
    Transport(String),
    #[error("timed out {0}")]
    Timeout(&'static str),
    #[error("{0}")]
    Refused(String),
    #[error("provider route changed")]
    RouteChanged,
    #[error("the body is larger than {0} bytes")]
    TooLarge(u64),
    #[error("cancelled")]
    Cancelled,
}

impl HttpError {
    fn from_reqwest(e: reqwest::Error) -> Self {
        if e.is_timeout() {
            return Self::Timeout("waiting for the server");
        }
        let e = e.without_url();
        // The source chain (connect errors, TLS alerts) without the URL.
        let mut msg = e.to_string();
        let mut src = std::error::Error::source(&e);
        let mut depth = 0;
        while let Some(s) = src {
            match s.downcast_ref::<Self>() {
                Some(Self::RouteChanged) => return Self::RouteChanged,
                Some(Self::Refused(reason)) => return Self::Refused(reason.clone()),
                _ => {}
            }
            if depth < 4 {
                msg.push_str(": ");
                msg.push_str(&s.to_string());
            }
            src = s.source();
            depth += 1;
        }
        Self::Transport(crate::sanitize_for_message(
            &picket_lookup::secrets::redact_resolved(&msg),
            400,
        ))
    }
}

/// One request header. Its `Debug` leaves the value out (it may hold a secret).
#[derive(Clone)]
pub struct Header {
    pub name: HeaderName,
    pub value: HeaderValue,
    /// Sent only with the first request, never after a redirect.
    pub credential: bool,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// A request. Its `Debug` leaves out the URL's query and user info, header values and the body,
/// and redacts every resolved secret value from the rest (README §2 Secrets).
#[derive(Clone)]
pub struct Req {
    pub method: Method,
    pub url: Url,
    pub headers: Vec<Header>,
    pub body: Option<Bytes>,
}

impl std::fmt::Debug for Req {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        picket_lookup::secrets::debug_redacted(f, |f| {
            f.debug_struct("Req")
                .field("method", &self.method)
                .field("url", &picket_lookup::url_for_logs(&self.url))
                .field(
                    "headers",
                    &self.headers.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
                )
                .finish_non_exhaustive()
        })
    }
}

impl Req {
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: vec![],
            body: None,
        }
    }

    pub fn post(url: Url, body: Bytes) -> Self {
        Self {
            method: Method::POST,
            url,
            headers: vec![],
            body: Some(body),
        }
    }

    /// Adds a header; values that aren't valid header text are refused.
    pub fn header(mut self, name: &str, value: &str) -> Result<Self, HttpError> {
        self.headers.push(make_header(name, value, false)?);
        Ok(self)
    }

    /// Adds a credential header (never sent across a redirect).
    pub fn credential(mut self, name: &str, value: &str) -> Result<Self, HttpError> {
        let mut h = make_header(name, value, true)?;
        h.value.set_sensitive(true);
        self.headers.push(h);
        Ok(self)
    }
}

fn make_header(name: &str, value: &str, credential: bool) -> Result<Header, HttpError> {
    let n = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| HttpError::Refused(format!("{name:?} is not a header name")))?;
    // The value is never quoted: it may hold a secret.
    let v = HeaderValue::from_str(value)
        .map_err(|_| HttpError::Refused(format!("the value of header {n} is not valid header text")))?;
    Ok(Header {
        name: n,
        value: v,
        credential,
    })
}

/// A response whose head has arrived; the body is read with [`Resp::bytes_limited`] or
/// [`Ctx::stage`](super::Ctx::stage).
pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// The URL that answered (after redirects).
    pub url: Url,
    /// Redirects followed.
    pub redirects: usize,
    inner: reqwest::Response,
    opts: Arc<HttpOptions>,
}

impl std::fmt::Debug for Resp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resp")
            .field("status", &self.status)
            .field("redirects", &self.redirects)
            .finish_non_exhaustive()
    }
}

impl Resp {
    /// A header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// The media type, lowercased, without parameters.
    pub fn media_type(&self) -> Option<String> {
        self.header("content-type")
            .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
    }

    /// True for `text/html` (captive portals, error pages): a failed check (providers.md §2).
    pub fn is_html(&self) -> bool {
        self.media_type().as_deref() == Some("text/html")
    }

    /// Reads the whole (decoded) body, at most `max` bytes, within the body deadline.
    pub async fn bytes_limited(self, max: usize) -> Result<Bytes, HttpError> {
        let idle = self.opts.idle_timeout;
        let deadline = tokio::time::Instant::now() + self.opts.body_deadline;
        let mut stream = self.inner.bytes_stream();
        let mut out = BytesMut::new();
        loop {
            let next =
                tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + idle), stream.next())
                    .await
                    .map_err(|_| HttpError::Timeout("reading the body"))?;
            match next {
                None => break,
                Some(Err(e)) => return Err(HttpError::from_reqwest(e)),
                Some(Ok(chunk)) => {
                    if out.len() + chunk.len() > max {
                        return Err(HttpError::TooLarge(max as u64));
                    }
                    out.extend_from_slice(&chunk);
                }
            }
        }
        Ok(out.freeze())
    }

    /// Streams the decoded body into `w`, chunk by chunk, within the deadlines; `w` enforces the
    /// size cap. Returns the bytes written.
    pub async fn stream_into(
        self,
        w: &mut super::StageWriter,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<u64, HttpError> {
        self.stream_checked(w, cancel, |_, _| Ok(())).await
    }

    pub(crate) async fn stream_checked(
        self,
        w: &mut super::StageWriter,
        cancel: &tokio_util::sync::CancellationToken,
        mut check: impl FnMut(&[u8], u64) -> Result<(), HttpError>,
    ) -> Result<u64, HttpError> {
        let idle = self.opts.idle_timeout;
        let deadline = tokio::time::Instant::now() + self.opts.body_deadline;
        let mut stream = self.inner.bytes_stream();
        let mut total = 0u64;
        loop {
            let wait = deadline.min(tokio::time::Instant::now() + idle);
            let next = tokio::select! {
                _ = cancel.cancelled() => return Err(HttpError::Cancelled),
                n = tokio::time::timeout_at(wait, stream.next()) => {
                    n.map_err(|_| HttpError::Timeout("reading the body"))?
                }
            };
            match next {
                None => break,
                Some(Err(e)) => return Err(HttpError::from_reqwest(e)),
                Some(Ok(chunk)) => {
                    total += chunk.len() as u64;
                    check(&chunk, total)?;
                    w.write(&chunk).await?;
                }
            }
        }
        Ok(total)
    }

    /// Drops the body unread (a probe that didn't want it).
    pub fn discard(self) {}
}

/// The client. Cheap to clone.
#[derive(Clone)]
pub struct Http {
    client: reqwest::Client,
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

/// The generic `User-Agent` (providers.md §2).
pub fn user_agent() -> String {
    format!("picket/{}", picket_api::release_version())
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
        let resolver = opts
            .resolver
            .as_ref()
            .map(resolver::CoreResolver::new)
            .transpose()?;
        #[cfg(feature = "testkit")]
        let resolver = resolver.map(|r| r.with_answer_port(opts.test_dns_port));
        Self::with_route(
            opts,
            resolver.map(|r| Arc::new(r) as Arc<dyn reqwest::dns::Resolve>),
            None,
        )
    }

    /// Build the bounded HTTPS transport with the host's DNS and optional outbound proxy.
    pub fn with_route(
        opts: HttpOptions,
        resolver: Option<Arc<dyn reqwest::dns::Resolve>>,
        proxy: Option<reqwest::Proxy>,
    ) -> anyhow::Result<Self> {
        let mut tls = client_tls(&opts)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut b = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent())
            .gzip(true)
            .brotli(true)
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
            client: b.build()?,
            opts: Arc::new(opts),
        })
    }

    pub fn options(&self) -> &HttpOptions {
        &self.opts
    }

    /// Sends `req`, following at most `max_redirects` HTTPS redirects; credential headers go
    /// only with the first request. Returns once the response head of the last hop arrived.
    pub async fn send(&self, req: Req) -> Result<Resp, HttpError> {
        self.send_with_redirect_limit(req, self.opts.max_redirects).await
    }

    fn validate_destination(&self, url: &Url) -> Result<(), HttpError> {
        if url.scheme() != "https" {
            return Err(HttpError::Refused("downloads are HTTPS only".into()));
        }
        if let Some(route) = &self.opts.proxy {
            route
                .validate_http_destination(url)
                .map_err(|e| HttpError::Refused(e.to_string()))?;
        }
        Ok(())
    }

    /// What a request says about its named proxy (#66): an answer came through it; a failed
    /// connect may be the proxy's own, which core checks.
    fn note_reach(&self, sent: &Result<reqwest::Response, reqwest::Error>) {
        let (Some(id), Some(book)) = (&self.opts.proxy_id, &self.opts.routes) else {
            return;
        };
        match sent {
            Ok(_) => book.0.reached(id),
            Err(e) if e.is_connect() => book.0.connect_failed(id),
            Err(_) => {}
        }
    }

    /// Signed requests set a zero redirect limit so their headers and body stay at the signed origin.
    pub async fn send_with_redirect_limit(&self, req: Req, max_redirects: usize) -> Result<Resp, HttpError> {
        let mut url = req.url.clone();
        // README §2 Secrets: reqwest would send user info as Basic auth on every hop of a
        // same-host redirect. Modules refuse such URLs; the client does too.
        if !url.username().is_empty() || url.password().is_some() {
            return Err(HttpError::Refused(
                "a URL with a user name or password; use a header with a secret".into(),
            ));
        }
        let mut method = req.method.clone();
        let mut body = req.body.clone();
        let mut redirects = 0usize;
        loop {
            self.validate_destination(&url)?;
            let mut rb = self.client.request(method.clone(), url.clone());
            for h in &req.headers {
                if h.credential && redirects > 0 {
                    continue; // never across a redirect (README §2 Secrets)
                }
                rb = rb.header(h.name.clone(), h.value.clone());
            }
            if let Some(b) = &body {
                rb = rb.body(b.clone());
            }
            let exchange = async {
                if let Some(guard) = &self.opts.route_guard {
                    guard.check().await?;
                }
                let sent = rb.send().await;
                self.note_reach(&sent);
                sent.map_err(HttpError::from_reqwest)
            };
            // Until the response head arrives, the resolver group's lookup included: its budget
            // comes on top, as it does for connecting.
            let head_by = self.opts.response_timeout + resolver::lookup_budget(self.opts.resolver.as_ref());
            let resp = tokio::time::timeout(head_by, exchange)
                .await
                .map_err(|_| HttpError::Timeout("waiting for the response"))??;
            let status = resp.status();
            if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
                if max_redirects == 0 {
                    return Err(HttpError::Refused("redirects are not allowed".into()));
                }
                let next = redirect_target(&url, status, resp.headers())?;
                redirects += 1;
                if redirects > max_redirects {
                    return Err(HttpError::Refused(format!("more than {max_redirects} redirects")));
                }
                if status == StatusCode::SEE_OTHER
                    || ((status == StatusCode::MOVED_PERMANENTLY || status == StatusCode::FOUND)
                        && method == Method::POST)
                {
                    method = Method::GET;
                    body = None;
                }
                url = next;
                continue;
            }
            return Ok(Resp {
                status,
                headers: resp.headers().clone(),
                url,
                redirects,
                inner: resp,
                opts: self.opts.clone(),
            });
        }
    }
}

/// Where a `status` redirect from `url` goes: its Location, joined to `url`, over HTTPS only and
/// without user info (README §2 Secrets: no credentials across a redirect, so reqwest sends no
/// Basic auth from it).
fn redirect_target(url: &Url, status: StatusCode, headers: &http::HeaderMap) -> Result<Url, HttpError> {
    let Some(loc) = headers.get(http::header::LOCATION).and_then(|v| v.to_str().ok()) else {
        return Err(HttpError::Refused(format!(
            "a {status} redirect without a Location"
        )));
    };
    let mut next = url
        .join(loc)
        .map_err(|_| HttpError::Refused("a redirect to an unreadable Location".into()))?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "clearing redirect userinfo; non-https URLs are rejected next"
    )]
    let _ = next.set_username("");
    #[expect(
        clippy::let_underscore_must_use,
        reason = "clearing redirect userinfo; non-https URLs are rejected next"
    )]
    let _ = next.set_password(None);
    if next.scheme() != "https" {
        return Err(HttpError::Refused("a redirect away from HTTPS".into()));
    }
    Ok(next)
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
        /// The group's route (#66): its members' DoT and DoH connections tunnel through this
        /// proxy to each member's IP, with the member's own TLS name and trust. `None`: direct.
        #[serde(skip)]
        #[schemars(skip)]
        pub route: Option<GroupRoute>,
    }

    /// Opens a tunnel through a named proxy (#66). Core reads the proxy's definition and
    /// credentials when it dials, so an edit or a rotation reaches the next connection.
    pub trait Dial: Send + Sync {
        fn dial(
            &self,
            destination: SocketAddr,
            deadline: tokio::time::Instant,
        ) -> futures_util::future::BoxFuture<'static, std::io::Result<picket_proxy::Tunnel>>;
        /// The proxy's revision now, its definition and credentials read again: a client built
        /// on another is replaced before its next use.
        fn revision(&self) -> futures_util::future::BoxFuture<'static, std::io::Result<u64>>;
    }

    /// A group's route: the proxy, the identity of its definition (a new one after an edit, so
    /// clients built for the old one are replaced), and how to dial through it. Without a
    /// dialer every connection fails: a route never falls back to a direct connection.
    #[derive(Clone)]
    pub struct GroupRoute {
        pub proxy: String,
        pub identity: String,
        pub dial: Option<Arc<dyn Dial>>,
    }

    /// Routes compare as what they are: the proxy and its definition's identity. Whether a
    /// dialer is attached (a group read from core.db or as core's clients run it) doesn't make
    /// them different routes.
    impl PartialEq for GroupRoute {
        fn eq(&self, other: &Self) -> bool {
            self.proxy == other.proxy && self.identity == other.identity
        }
    }

    impl Eq for GroupRoute {}

    impl std::fmt::Debug for GroupRoute {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("GroupRoute")
                .field("proxy", &self.proxy)
                .field("identity", &self.identity)
                .field("dial", &self.dial.is_some())
                .finish()
        }
    }

    /// Core's named proxies as its clients reach them (#66): read when they connect, so an edit or a
    /// credential rotation reaches the next connection.
    pub trait RouteBook: Send + Sync {
        /// Dialing through proxy `proxy` (the same dialer for the same proxy, so clients built
        /// for one compare equal).
        fn dialer(&self, proxy: &str) -> Arc<dyn Dial>;
        /// Proxy `proxy` as an HTTP client's route, its credentials read, and an identity that
        /// changes with its definition or a credential's value (a client is rebuilt then).
        fn http_route(
            &self,
            proxy: &str,
        ) -> futures_util::future::BoxFuture<'static, Result<(String, super::HttpRoute), String>>;
        /// A request through `proxy` failed to connect, and the client can't tell which hop:
        /// check whether the proxy itself can be reached (core's proxy reachability).
        fn connect_failed(&self, proxy: &str);
        /// A request through `proxy` got an answer: the proxy can be reached.
        fn reached(&self, proxy: &str);
        /// Upstream group `group` as names resolve through it (a lookup provider's
        /// `dns_group`), its route attached; `None` for a group that doesn't exist.
        fn resolver_group(&self, group: &str) -> Option<ResolverGroup>;
        /// The revision of proxy `proxy` as last read (0: none yet): what a client noted a
        /// failure through it against, so the proxy's edit or rotation is a new chance.
        fn revision_now(&self, _proxy: &str) -> u64 {
            0
        }
        /// Moves on whenever any proxy's revision does (0: never): an outcome of an attempt
        /// that started before is no longer known to be the route's as it is.
        fn changes(&self) -> u64 {
            0
        }
    }

    /// [`RouteBook`] in the options a client is built with.
    #[derive(Clone)]
    pub struct Routes(pub Arc<dyn RouteBook>);

    impl std::fmt::Debug for Routes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Routes")
        }
    }

    impl PartialEq for Routes {
        fn eq(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.0, &other.0)
        }
    }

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
                let dial = route.dial.ok_or_else(|| {
                    std::io::Error::other(format!("proxy {} isn't available to core", route.proxy))
                })?;
                let deadline = tokio::time::Instant::now() + timeout.unwrap_or(MEMBER_TIMEOUT);
                dial.dial(server_addr, deadline)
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

    #[derive(Clone, Copy, Debug, Default)]
    struct Health {
        failed_until: Option<Instant>,
        /// Smoothed answer time (EWMA, 1/8 weight per sample).
        srtt: Option<Duration>,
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

    struct Member {
        inner: MemberResolver,
        label: String,
    }

    /// A group's members as built for one revision of its route, with what lookups on that
    /// revision learnt about them (#66): a new revision starts with new connections and no
    /// health, and an outcome on an older one never reaches the newer health.
    #[derive(Clone)]
    struct Snapshot {
        revision: u64,
        members: Arc<Vec<Member>>,
        health: Arc<Mutex<Vec<Health>>>,
    }

    impl Snapshot {
        fn new(revision: u64, members: Vec<Member>) -> Self {
            Self {
                revision,
                health: Arc::new(Mutex::new(vec![Health::default(); members.len()])),
                members: Arc::new(members),
            }
        }
    }

    pub struct CoreResolver {
        /// The members and their health, for the route's revision they were built on (0:
        /// direct).
        current: Arc<Mutex<Snapshot>>,
        group: ResolverGroup,
        order: MemberOrder,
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

    fn build_members(group: &ResolverGroup) -> anyhow::Result<Vec<Member>> {
        group
            .members
            .iter()
            .map(|up| {
                Ok(Member {
                    inner: member_resolver(up, group.route.as_ref())?,
                    label: format!("{}:{}", up.ip, up.port),
                })
            })
            .collect()
    }

    /// The members for the route's revision now (#66): a routed group's proxy is read again
    /// before each lookup, and members built on an older revision (their connections, through
    /// the proxy as it was) are replaced, so an edit or a rotation reaches the next lookup.
    async fn members_now(group: &ResolverGroup, current: &Mutex<Snapshot>) -> Result<Snapshot, String> {
        let Some(route) = &group.route else {
            return Ok(current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone());
        };
        let dial = route
            .dial
            .as_ref()
            .ok_or_else(|| format!("proxy {} isn't available to core", route.proxy))?;
        let revision = dial.revision().await.map_err(|e| e.to_string())?;
        let mut g = current.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.revision != revision {
            *g = Snapshot::new(revision, build_members(group).map_err(|e| format!("{e:#}"))?);
        }
        Ok(g.clone())
    }

    impl CoreResolver {
        pub fn new(group: &ResolverGroup) -> anyhow::Result<Self> {
            if group.members.is_empty() {
                anyhow::bail!("core's resolver: upstream group {:?} has no members", group.id);
            }
            let members = build_members(group)?;
            Ok(Self {
                current: Arc::new(Mutex::new(Snapshot::new(0, members))),
                group: group.clone(),
                order: group.order,
                answer_port: 0,
            })
        }

        #[cfg(feature = "testkit")]
        pub fn with_answer_port(mut self, port: u16) -> Self {
            self.answer_port = port;
            self
        }

        /// What lookups on the current revision learnt about the members.
        fn health(&self) -> Arc<Mutex<Vec<Health>>> {
            Arc::clone(
                &self
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .health,
            )
        }

        /// Member indexes in the order to ask them (module docs).
        fn order(&self, now: Instant) -> Vec<usize> {
            order(
                &self.health().lock().unwrap_or_else(|p| p.into_inner()),
                self.order,
                now,
            )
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
        let mut g = health.lock().unwrap_or_else(|p| p.into_inner());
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

    impl reqwest::dns::Resolve for CoreResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let port = self.answer_port;
            let host = name.as_str().to_string();
            let strategy = self.order;
            let group = self.group.clone();
            let current = Arc::clone(&self.current);
            Box::pin(async move {
                // The members, their health and the order from that health, all of the route's
                // revision now: outcomes are recorded back into the same snapshot.
                let now = members_now(&group, &current)
                    .await
                    .map_err(Box::<dyn std::error::Error + Send + Sync>::from)?;
                let health = Arc::clone(&now.health);
                let order = order(
                    &health.lock().unwrap_or_else(|p| p.into_inner()),
                    strategy,
                    Instant::now(),
                );
                let tries: Vec<(usize, MemberResolver, String)> = order
                    .into_iter()
                    .filter_map(|i| now.members.get(i).map(|m| (i, m.inner.clone(), m.label.clone())))
                    .collect();
                let mut last = String::new();
                let mut negative = None;
                for (i, r, label) in tries {
                    let started = Instant::now();
                    // Dropped while asking (the HTTP client's deadline ended the lookup): this
                    // member counts as failed, so the next lookup starts with another.
                    let mut asking = Asking {
                        health: &health,
                        index: i,
                        done: false,
                    };
                    let asked = match tokio::time::timeout(MEMBER_TIMEOUT, r.lookup_ip(host.as_str())).await {
                        Ok(r) => r.map_err(Some),
                        Err(_) => Err(None),
                    };
                    asking.done = true;
                    match asked {
                        Ok(ips) => {
                            record(&health, i, Ok(started.elapsed()), Instant::now());
                            let addrs: Vec<SocketAddr> =
                                ips.iter().map(|ip| SocketAddr::new(ip, port)).collect();
                            let it: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                            return Ok(it);
                        }
                        // A name that doesn't exist is an answer, not a failed member: asking the
                        // next one would only repeat it.
                        Err(Some(e)) if e.is_nx_domain() => {
                            record(&health, i, Ok(started.elapsed()), Instant::now());
                            return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
                        }
                        // No address of one family can hide the other family's failure (the A
                        // and AAAA queries run together and the first error is kept): the member
                        // answered, but the next one is asked too; the negative stands only when
                        // no member gives an address.
                        Err(Some(e)) if e.is_no_records_found() => {
                            record(&health, i, Ok(started.elapsed()), Instant::now());
                            negative.get_or_insert(e);
                        }
                        Err(e) => {
                            record(&health, i, Err(()), Instant::now());
                            last = match e {
                                Some(e) => format!("{label}: {e}"),
                                None => {
                                    format!("{label}: no answer within {} ms", MEMBER_TIMEOUT.as_millis())
                                }
                            };
                        }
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

        /// #66: a route compares by its proxy and identity, not by whether a dialer is attached
        /// (a group read from core.db against the same group as core runs it); a routed group's
        /// members are rebuilt when the route's revision moves on, and kept while it doesn't;
        /// without a dialer nothing is asked.
        #[tokio::test]
        async fn routed_members_follow_the_routes_revision() {
            use std::sync::atomic::{AtomicU64, Ordering};
            struct Rev(AtomicU64);
            impl Dial for Rev {
                fn dial(
                    &self,
                    _: SocketAddr,
                    _: tokio::time::Instant,
                ) -> futures_util::future::BoxFuture<'static, std::io::Result<picket_proxy::Tunnel>>
                {
                    Box::pin(async { Err(std::io::Error::other("test")) })
                }
                fn revision(&self) -> futures_util::future::BoxFuture<'static, std::io::Result<u64>> {
                    let r = self.0.load(Ordering::SeqCst);
                    Box::pin(async move { Ok(r) })
                }
            }
            let dial = Arc::new(Rev(AtomicU64::new(1)));
            let group = ResolverGroup {
                id: "g".into(),
                order: MemberOrder::Failover,
                members: vec![ResolverUpstream {
                    protocol: EncryptedProtocol::Doh,
                    ip: "192.0.2.53".parse().unwrap(),
                    port: 443,
                    tls_host: "dns.example".into(),
                    path: Some("/dns-query".into()),
                    trust_store: None,
                    mozilla_roots: false,
                }],
                route: Some(GroupRoute {
                    proxy: "relay".into(),
                    identity: "i1".into(),
                    dial: Some(dial.clone()),
                }),
            };
            let mut bare = group.clone();
            if let Some(r) = &mut bare.route {
                r.dial = None;
            }
            assert_eq!(bare, group, "the same route, read from core.db or attached");
            let mut edited = group.clone();
            if let Some(r) = &mut edited.route {
                r.identity = "i2".into();
            }
            assert_ne!(edited, group, "an edited proxy is another route");
            let members = Mutex::new(Snapshot::new(0, build_members(&group).unwrap()));
            let a = members_now(&group, &members).await.unwrap();
            let b = members_now(&group, &members).await.unwrap();
            assert!(Arc::ptr_eq(&a.members, &b.members), "kept on the same revision");
            a.health.lock().unwrap()[0].failed_until = Some(Instant::now() + Duration::from_secs(30));
            dial.0.store(2, Ordering::SeqCst);
            let c = members_now(&group, &members).await.unwrap();
            assert!(!Arc::ptr_eq(&a.members, &c.members), "rebuilt on a new one");
            assert!(
                c.health.lock().unwrap()[0].failed_until.is_none(),
                "with no health from the old revision"
            );
            assert!(
                members_now(&bare, &members).await.is_err(),
                "no dialer: nothing is asked"
            );
        }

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
                id: "g".into(),
                order: MemberOrder::Failover,
                members: vec![silent().await, silent().await],
                route: None,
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
                r.health()
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|h| h.failed_until.is_some()),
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
            let h = r.health().lock().unwrap().clone();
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
                id: "g".into(),
                order: MemberOrder::Failover,
                members: vec![],
                route: None,
            };
            assert!(CoreResolver::new(&g).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let r = Req::post(url, Bytes::from_static(b"SECRET5"))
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
        let r = picket_lookup::secrets::resolve(&cfg, &secrets).unwrap();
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
        let server =
            crate::testkit::TestServer::start(&["feed.example"], |_| crate::testkit::Reply::ok("ok")).await;
        let admitted = Arc::new(AtomicUsize::new(0));
        let calls = admitted.clone();
        let mut opts = server.http_options();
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
        let server = crate::testkit::TestServer::start(&["feed.example"], move |r| {
            if r.path == "/first" {
                cutover.store(false, Ordering::SeqCst);
                crate::testkit::Reply::status(302).header("location", "/second")
            } else {
                crate::testkit::Reply::ok("ok")
            }
        })
        .await;
        let mut opts = server.http_options();
        opts.route_guard = Some(RouteGuard::new(move || {
            let valid = current.load(Ordering::SeqCst);
            async move {
                if valid {
                    Ok(())
                } else {
                    Err(HttpError::Refused("route retired".into()))
                }
            }
        }));
        let http = Http::new(opts).unwrap();
        assert!(matches!(
            http.send(Req::get("https://feed.example/first".parse().unwrap()))
                .await,
            Err(HttpError::Refused(_))
        ));
        assert_eq!(
            server.seen().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            ["/first"]
        );
    }

    #[test]
    fn client_builds_with_and_without_a_resolver() {
        Http::new(HttpOptions::default()).unwrap();
        let up = crate::client::resolver::ResolverUpstream {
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
                id: "quad9".into(),
                order: crate::client::resolver::MemberOrder::Failover,
                members: vec![up],
                route: None,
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
                id: "g".into(),
                order: resolver::MemberOrder::Failover,
                members: vec![resolver::ResolverUpstream {
                    protocol: resolver::EncryptedProtocol::Dot,
                    ip: "127.0.0.1".parse().unwrap(),
                    port,
                    tls_host: "silent.example".into(),
                    path: None,
                    trust_store: None,
                    mozilla_roots: false,
                }],
                route: None,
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
        assert!(!matches!(e, HttpError::Timeout(_)), "{e}");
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
        let doh = crate::testkit::TestServer::start(&["doh.example"], |r| {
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
            crate::testkit::Reply::ok(reply.to_vec().unwrap())
                .header("content-type", "application/dns-message")
        })
        .await;
        let lists =
            crate::testkit::TestServer::start(&["lists.example"], |_| crate::testkit::Reply::ok("listed"))
                .await;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&doh.root_der)
        );
        let member = |protocol, port, tls_host: &str, trust_store| resolver::ResolverUpstream {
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
                route: None,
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
}
