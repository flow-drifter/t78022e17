//! Core's HTTP ports, one per audience, each behind the mandatory protections ([`protect`]):
//!
//! - administration (`web.port`, `web.bind`): UI assets, `/api/ui/v1`, the UI WebSocket and
//!   `/healthz`;
//! - downloads (`downloads.port`, `downloads.bind`): `/lists/*`, the LAN CA root and the browser
//!   extension builds, which devices and browsers fetch without signing in;
//! - plain-HTTP downloads (`downloads.http_port`, when set): `/lists/*` and the LAN CA root only;
//! - metrics (`metrics.port`, `metrics.bind`, only while `metrics.enabled`): `/metrics` only.
//!
//! Each port answers `404` to every other audience's paths. Which networks reach a port is the
//! network's to decide (a bind address, a firewall, a Core VLAN): core doesn't filter peers.
//!
//! `web.tls` applies to every port but the plain-HTTP one: `managed` serves a LAN-CA certificate
//! for core's names (`lanca/web.{crt,key}`, re-issued when they change, or, on a synchronised
//! clock, when its root changes, it nears expiry or starts in the future), `file` serves
//! `web.cert_file`/`web.key_file` (read again every minute, [`reload_file_cert`]), `off` serves
//! plain HTTP.

pub mod api;
pub mod assets;
pub mod attention;
pub mod auth;
pub mod browser_extension;
pub mod check_name;
pub mod diagnostics;
pub mod download;
pub mod error;
pub mod events;
pub mod impact;
pub(crate) mod live_defaults;
pub mod local_live;
pub mod media;
pub mod net_live;
pub mod openapi;
pub mod preview;
pub mod protect;
pub mod queues;
pub mod range;
pub mod session;
pub mod trials;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{StatusCode, header};
use axum::middleware::{from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use hyper_util::rt::{TokioExecutor, TokioIo};
use jiff::Timestamp;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tower::ServiceExt;

use crate::lanca;
use crate::settings::WebTls;
use crate::state::{AppState, SharedState};
use protect::PeerAddr;

/// UI API request bodies (JSON) are capped; manual-feed uploads stream on their own routes.
pub const API_BODY_LIMIT: usize = 1024 * 1024;
/// Concurrent connections per port.
const MAX_CONNECTIONS: usize = 1024;
/// Concurrent connections per peer IP (README §2, Bounded: a capped share each). A browser
/// opens at most ~6 HTTP/1.1 connections per host (one with HTTP/2), so 64 leaves room for
/// several browsers behind one NAT address while one host can hold at most 1/16 of the port.
/// The spec leaves the value open.
pub const MAX_CONNECTIONS_PER_IP: usize = 64;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest certificate or key file read for `web.tls = file` (matches `picket-edge`).
pub const MAX_PEM: u64 = 1 << 20;

#[derive(Deserialize)]
struct HealthQuery {
    edges: Option<String>,
}

/// `/healthz`: 200 after confirmation when the database writer answers within 2 s, else 503; with `?edges=1`,
/// also 503 while any edge is offline or has an open condition. The body holds no details.
async fn healthz(State(s): State<SharedState>, Query(q): Query<HealthQuery>) -> Response {
    let unavailable = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            "unavailable\n",
        )
            .into_response()
    };
    if !s.recovery.confirmed() || !s.db.writer_ready().await {
        return unavailable();
    }
    if q.edges.as_deref() == Some("1") {
        match crate::edges::all_healthy(&s).await {
            Ok(true) => {}
            _ => return unavailable(),
        }
    }
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")], "ok\n").into_response()
}

/// `/metrics` on the metrics port (only while `metrics.enabled`): the Prometheus export.
async fn metrics(State(s): State<SharedState>) -> Response {
    let body = crate::metrics::export::body(&s).await;
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

/// The LAN CA root, DER, for devices and browsers to install.
async fn ca_der(State(s): State<SharedState>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"picket-lan-ca.crt\"",
            ),
        ],
        s.lanca.load().cert_der.clone(),
    )
        .into_response()
}

async fn ca_pem(State(s): State<SharedState>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"picket-lan-ca.pem\"",
            ),
        ],
        s.lanca.load().cert_pem.clone(),
    )
        .into_response()
}

/// One of core's HTTP ports ([module docs](self)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    Admin,
    Downloads,
    DownloadsHttp,
    Metrics,
}

/// Adds the protections every port shares: the audience check (`404` for another port's
/// paths), then [`protect::guard`]; [`protect::headers`] outermost.
fn protected(router: Router<SharedState>, state: SharedState, listener: Listener) -> Router {
    router
        .layer(from_fn_with_state(state.clone(), protect::guard))
        .layer(from_fn_with_state(listener, protect::audience))
        .layer(from_fn(protect::headers))
        .with_state(state)
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found\n").into_response()
}

/// The administration port's router: the UI, its API and `/healthz`.
pub fn router(state: SharedState) -> Router {
    let r = Router::new()
        .nest(
            "/api/ui/v1",
            api::router()
                .layer(DefaultBodyLimit::max(API_BODY_LIMIT))
                .layer(from_fn_with_state(state.clone(), error::name_write_fault)),
        )
        .route("/healthz", get(healthz))
        .fallback(assets::serve);
    protected(r, state, Listener::Admin)
}

/// The downloads port's router: `/lists/*`, the LAN CA root and the browser extension builds.
pub fn downloads_router(state: SharedState) -> Router {
    let r = Router::new()
        .route("/lanca/ca.crt", get(ca_der))
        .route("/lanca/ca.pem", get(ca_pem))
        .route("/lists/{*path}", get(crate::lists::serve::get))
        .route("/browser-extension/{name}", get(browser_extension::download))
        .fallback(not_found);
    protected(r, state, Listener::Downloads)
}

/// The plain-HTTP downloads port's router: `/lists/*` and the LAN CA root only.
pub fn http_router(state: SharedState) -> Router {
    let r = Router::new()
        .route("/lanca/ca.crt", get(ca_der))
        .route("/lanca/ca.pem", get(ca_pem))
        .route("/lists/{*path}", get(crate::lists::serve::get))
        .fallback(not_found);
    protected(r, state, Listener::DownloadsHttp)
}

/// The metrics port's router: `/metrics` only.
pub fn metrics_router(state: SharedState) -> Router {
    let r = Router::new().route("/metrics", get(metrics)).fallback(not_found);
    protected(r, state, Listener::Metrics)
}

/// A server certificate that can be swapped at runtime (re-issue, renewal).
#[derive(Debug)]
pub struct SwapCert(pub ArcSwap<CertifiedKey>);

impl ResolvesServerCert for SwapCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.load_full())
    }
}

/// The operator's certificate (`web.tls = file`) as this run serves it.
pub struct FileCert {
    /// The paths this run started with: changed settings apply at the next start.
    cert_file: String,
    key_file: String,
    served: Arc<SwapCert>,
}

impl FileCert {
    /// The DNS names of the certificate served now that a URL can carry ([`dns_names`]).
    fn names(&self) -> Vec<String> {
        let served = self.served.0.load();
        served.cert.first().map(|c| dns_names(c)).unwrap_or_default()
    }
}

/// Reads the operator's certificate files again and serves them to new connections when the
/// certificate changed. A pair that can't be read or parsed, or whose key isn't the certificate's
/// (a renewal that has replaced only one file so far), is an error and leaves the served pair as
/// it is. `Ok(false)` when nothing changed, or this run doesn't serve certificate files.
pub fn reload_file_cert(state: &AppState) -> Result<bool> {
    let Some(file) = state.web_file_cert.get() else {
        return Ok(false);
    };
    let provider = crate::identity::crypto_provider();
    let read = read_cert_files(&file.cert_file, &file.key_file, &provider)?;
    read.keys_match()
        .with_context(|| format!("{} isn't the key of {}", file.key_file, file.cert_file))?;
    // `keys_match` reads only the first certificate; clients need the others too.
    for cert in &read.cert {
        let whole = x509_parser::parse_x509_certificate(cert).is_ok_and(|(rest, _)| rest.is_empty());
        anyhow::ensure!(whole, "a certificate in {} is damaged", file.cert_file);
    }
    let served = file.served.0.load();
    // A start between a renewal's two writes serves the new certificate with the old key.
    if read.cert == served.cert && served.keys_match().is_ok() {
        return Ok(false);
    }
    file.served.0.store(read);
    Ok(true)
}

fn read_cert_files(
    cert_file: &str,
    key_file: &str,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let chain = read_pem_file(cert_file, MAX_PEM)?;
    let key = read_pem_file(key_file, MAX_PEM)?;
    certified_key(&chain, &key, provider)
}

/// What the listeners of `s` need that isn't here: a bind address this host doesn't have, a
/// certificate file that can't be used. Core doesn't start without them.
pub(crate) fn missing_here(s: &crate::settings::Settings) -> Vec<String> {
    let binds = [
        ("web.bind", s.web.bind),
        ("edge_api.bind", s.edge_api.bind),
        ("downloads.bind", s.downloads.bind),
        ("metrics.bind", s.metrics.bind.filter(|_| s.metrics.enabled)),
    ];
    let mut out: Vec<String> = binds
        .into_iter()
        .filter_map(|(key, ip)| {
            let e = std::net::TcpListener::bind((ip?, 0)).err()?;
            Some(format!("{key} is {}, which can't be bound ({e})", ip?))
        })
        .collect();
    if s.web.tls == WebTls::File
        && let (Some(cert), Some(key)) = (&s.web.cert_file, &s.web.key_file)
        && let Err(e) = read_cert_files(cert, key, &crate::identity::crypto_provider())
    {
        out.push(format!(
            "web.tls is file, and its certificate can't be used ({e:#})"
        ));
    }
    out
}

/// The names the managed web certificate covers: core's, sorted.
pub fn web_cert_names(state: &AppState) -> Vec<String> {
    let mut names = state.settings().web_names();
    names.sort();
    names.dedup();
    names
}

/// Loads or (re)issues `lanca/web.{crt,key}` for the current names, one issue at a time
/// ([`crate::lanca::rotation::Runtime::web_cert_lock`]).
pub fn managed_web_cert(
    state: &SharedState,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let _one = state.lanca_rt.web_cert_lock();
    load_or_issue_web_cert(state, provider)
}

/// [`managed_web_cert`] with its lock held. The stored pair is used when its certificate is
/// current ([`web_cert_current`]) and the key is the certificate's: a stop between the two writes
/// below leaves a key without its certificate, which is caught here and re-issued, never served
/// (README §2 Restarts).
fn load_or_issue_web_cert(
    state: &SharedState,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let dir = lanca::lanca_dir(&state.data_dir);
    let names = web_cert_names(state);
    let now = state.clock.synced().then(|| state.clock.now());
    let crt = dir.join(lanca::WEB_CERT);
    let key = dir.join(lanca::WEB_KEY);
    let current = std::fs::read_to_string(&crt)
        .ok()
        .zip(std::fs::read_to_string(&key).ok());
    let lanca = state.lanca.load_full();
    if let Some((c, k)) = &current
        && crate::identity::pem_to_der(c, "CERTIFICATE")
            .is_ok_and(|der| web_cert_current(&der, &names, now, &lanca))
    {
        match certified_key(c, k, provider) {
            Ok(ck) if ck.keys_match().is_ok() => return Ok(ck),
            Ok(_) => {
                tracing::warn!("lanca/web.key isn't the key of lanca/web.crt; re-issuing the web certificate")
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "lanca/web.{{crt,key}} don't load; re-issuing the web certificate")
            }
        }
    }
    let (issued, key_pem) = lanca
        .issue_with_new_key(&names, lanca::LEAF_VALIDITY, state.clock.now())
        .map_err(|e| anyhow::anyhow!("issue the web certificate: {e}"))?;
    let chain = format!("{}{}", issued.cert_pem, issued.chain_pem);
    crate::util::write_atomic(&key, key_pem.as_bytes(), 0o600)?;
    crate::util::write_atomic(&crt, chain.as_bytes(), 0o600)?;
    tracing::info!(names = ?names, "issued the web certificate from the LAN CA");
    certified_key(&chain, &key_pem, provider)
}

/// Re-issues the managed web certificate when it isn't current ([`web_cert_current`]): core's names
/// changed, or, on a synchronised clock, the LAN CA's current root didn't sign it (a rotation), it
/// has under 30 days left or starts in the future;
/// and swaps it into the running web port. One at a time, with the check: two refreshes never
/// both issue. `Ok(false)` when nothing needed doing (or the web port doesn't serve a managed
/// certificate).
pub fn refresh_web_cert(state: &SharedState) -> Result<bool> {
    let Some(swap) = state.web_cert.get() else {
        return Ok(false);
    };
    let _one = state.lanca_rt.web_cert_lock();
    let names = web_cert_names(state);
    let current = swap.0.load_full();
    let lanca = state.lanca.load_full();
    let now = state.clock.synced().then(|| state.clock.now());
    if current
        .cert
        .first()
        .is_some_and(|c| web_cert_current(c.as_ref(), &names, now, &lanca))
    {
        return Ok(false);
    }
    let key = load_or_issue_web_cert(state, &crate::identity::crypto_provider())?;
    swap.0.store(key);
    Ok(true)
}

/// True when the web certificate `der` needs no re-issue at `now` (`None`: the clock isn't
/// synchronised): it covers exactly these names and passes the time checks ([`der_matches`]), and,
/// on a synchronised clock, the LAN CA's current root signed it. Issuing dates a certificate, so
/// before the clock is synchronised only the names decide (README §2 Clocks): after a rotation the
/// certificate from the previous root, dated while the clock was synchronised, stays (devices that
/// trust that root keep accepting it) until the clock is synchronised again, and the minute refresh
/// then re-issues it from the new root.
fn web_cert_current(der: &[u8], names: &[String], now: Option<Timestamp>, lanca: &lanca::LanCa) -> bool {
    der_matches(der, names, now) && (now.is_none() || lanca.signed(der))
}

/// True when the DER certificate covers exactly these names and, on a synchronised clock, has over
/// 30 days left and has started: one issued while the clock was ahead starts in the future and no
/// browser accepts it yet. Before the clock is synchronised no date decides (README §2 Clocks), so
/// a wrong clock never replaces a good certificate with a badly dated one.
fn der_matches(der: &[u8], names: &[String], now: Option<Timestamp>) -> bool {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return false;
    };
    if let Some(now) = now.map(|t| t.as_second())
        && (cert.validity().not_after.timestamp() - now < 30 * 86_400
            || cert.validity().not_before.timestamp() > now)
    {
        return false;
    }
    let mut have: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for g in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(n) = g {
                have.push(n.to_ascii_lowercase());
            }
        }
    }
    have.sort();
    have == names
}

/// The names `der` covers that a URL can carry: DNS names, not wildcards.
fn dns_names(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return Vec::new();
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|g| match g {
            x509_parser::extensions::GeneralName::DNSName(n) if !n.starts_with('*') => {
                Some(n.to_ascii_lowercase())
            }
            _ => None,
        })
        .collect()
}

/// Builds a rustls key from PEM chain + key text.
pub fn certified_key(
    chain_pem: &str,
    key_pem: &str,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_slice_iter(chain_pem.as_bytes())
            .collect::<Result<_, _>>()
            .context("parse certificate PEM")?;
    if certs.is_empty() {
        anyhow::bail!("no certificate in the PEM");
    }
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parse key PEM")?;
    let signing = provider.key_provider.load_private_key(key).context("load key")?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

/// Reads a PEM file (following symlinks, e.g. ACME `live/` links), opening nonblocking so a FIFO
/// cannot block startup, verifying the opened descriptor is a regular file, and capping the read
/// at `max` bytes.
fn read_pem_file(path: impl AsRef<std::path::Path>, max: u64) -> Result<String> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;

    let path = path.as_ref();
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)
    .with_context(|| format!("open {}", path.display()))?;
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    if meta.len() > max {
        anyhow::bail!(
            "{} is {} bytes, over the {max}-byte limit",
            path.display(),
            meta.len()
        );
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    if !u64::try_from(buf.len()).is_ok_and(|n| n <= max) {
        anyhow::bail!("{} is over the {max}-byte limit", path.display());
    }
    String::from_utf8(buf).with_context(|| format!("{} is not UTF-8", path.display()))
}

/// The web port's TLS config, or None for `web.tls = off`.
pub fn tls_config(state: &SharedState) -> Result<Option<(Arc<rustls::ServerConfig>, Arc<SwapCert>)>> {
    let provider = crate::identity::crypto_provider();
    let s = state.settings();
    let key = match s.web.tls {
        WebTls::Off => return Ok(None),
        WebTls::Managed => managed_web_cert(state, &provider)?,
        WebTls::File => {
            let c = s.web.cert_file.as_deref().context("web.cert_file is not set")?;
            let k = s.web.key_file.as_deref().context("web.key_file is not set")?;
            read_cert_files(c, k, &provider)?
        }
    };
    let swap = Arc::new(SwapCert(ArcSwap::from(key)));
    // Every interface uses TLS 1.3 (api.md, opening paragraph).
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(swap.clone());
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some((Arc::new(cfg), swap)))
}

/// Binds `port` on `addr`, or on every address (IPv6 dual-stack, else IPv4) without one.
///
/// Every port listens on all interfaces unless its bind address says otherwise, so container host
/// networking and multi-homed hosts work without extra configuration; a bind address, the host
/// firewall and the network (a Core VLAN) control who reaches a port, and mTLS who is served on
/// the edge port.
pub fn bind(addr: Option<IpAddr>, port: u16) -> Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    if let Some(ip) = addr {
        let at = SocketAddr::new(ip, port);
        let s = Socket::new(Domain::for_address(at), Type::STREAM, Some(Protocol::TCP))?;
        if ip.is_ipv6() {
            s.set_only_v6(true)?;
        }
        s.set_reuse_address(true)?;
        s.bind(&at.into()).with_context(|| format!("bind {at}"))?;
        s.listen(1024)?;
        s.set_nonblocking(true)?;
        return Ok(TcpListener::from_std(s.into())?);
    }
    let try_v6 = || -> std::io::Result<std::net::TcpListener> {
        let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        s.set_only_v6(false)?;
        s.set_reuse_address(true)?;
        s.bind(&SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
        s.listen(1024)?;
        s.set_nonblocking(true)?;
        Ok(s.into())
    };
    let std_listener = match try_v6() {
        Ok(l) => l,
        Err(_) => {
            let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            s.set_reuse_address(true)?;
            s.bind(&SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)).into())
                .with_context(|| format!("bind port {port}"))?;
            s.listen(1024)?;
            s.set_nonblocking(true)?;
            s.into()
        }
    };
    Ok(TcpListener::from_std(std_listener)?)
}

/// Per-connection limits of a server (README §2, Bounded).
#[derive(Clone, Copy, Debug)]
pub struct ServeLimits {
    pub max_connections: usize,
    /// Concurrent connections per peer IP, handshakes included.
    pub per_ip: usize,
    pub handshake_timeout: Duration,
    /// How long a client may take to send a request's headers (HTTP/1.1), so a slow or idle
    /// client can't hold one of the capped connections for ever.
    pub header_timeout: Duration,
    /// How long a client may take to send a JSON request body ([`error::ApiJson`]; at most
    /// [`API_BODY_LIMIT`]), so a stalled body can't hold a connection or an HTTP/2 stream for
    /// ever (`408` past it). Streamed uploads keep their own deadlines (`feeds::manual`,
    /// `recovery::api`).
    pub body_timeout: Duration,
    /// Concurrent streams per HTTP/2 connection. A page that asks for more waits its turn.
    pub h2_streams: u32,
    /// How long an HTTP/2 client may send nothing before it is asked for a sign of life (a PING).
    pub h2_ping_after: Duration,
    /// How long it may take to answer, before its connection is closed.
    pub h2_ping_timeout: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
            per_ip: MAX_CONNECTIONS_PER_IP,
            handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
            header_timeout: Duration::from_secs(30),
            body_timeout: BODY_TIMEOUT,
            h2_streams: 32,
            h2_ping_after: H2_PING_AFTER,
            h2_ping_timeout: H2_PING_TIMEOUT,
        }
    }
}

/// [`ServeLimits::h2_ping_after`]'s default: an open, idle page costs a small exchange a minute.
const H2_PING_AFTER: Duration = Duration::from_secs(60);
/// [`ServeLimits::h2_ping_timeout`]'s default. A client reads the PING after everything sent
/// before it, and a download may be as slow as 8,000 bytes a second ([`download`]): in this time
/// such a client reads 14 MB. A lost client is closed sooner: its TCP connection fails about 15
/// minutes after a PING that nothing acknowledges (Linux's default, `tcp_retries2`).
const H2_PING_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// [`ServeLimits::body_timeout`]'s default: as long as the headers may take; a whole
/// [`API_BODY_LIMIT`] body in that time needs ≈ 35 KB/s.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// The JSON body deadline of the server a request arrived on ([`ServeLimits::body_timeout`]), in
/// each request's extensions; [`error::ApiJson`] applies it ([`BODY_TIMEOUT`] without one).
#[derive(Clone, Copy, Debug)]
pub struct BodyTimeout(pub Duration);

/// Whether a request arrived over TLS, in each request's extensions: the UI WebSocket's
/// `Origin` must use the scheme the connection uses (core.md §12), which a saved `web.tls`
/// change only alters at restart.
#[derive(Clone, Copy, Debug)]
pub struct ConnTls(pub bool);

/// An HTTP/1.1 + HTTP/2 connection builder with the limits applied.
pub fn conn_builder(limits: &ServeLimits) -> hyper_util::server::conn::auto::Builder<TokioExecutor> {
    use hyper_util::rt::TokioTimer;
    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .keep_alive(true);
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.h2_streams)
        .keep_alive_interval(limits.h2_ping_after)
        .keep_alive_timeout(limits.h2_ping_timeout);
    b
}

/// How much of an HTTP/2 response core queues for its client before it takes no more from the body,
/// whose last chunk can go over it (hyper's default is 400 KiB). A client on the network needs no sign-in for a list, and may have
/// [`ServeLimits::h2_streams`] of them on each of its connections.
const H2_SEND_BUFFER: usize = 32 * 1024;

/// [`conn_builder`] for the web ports. The edge port keeps hyper's buffer: its clients are core's own
/// edges, which fetch large files.
fn web_conn_builder(limits: &ServeLimits) -> hyper_util::server::conn::auto::Builder<TokioExecutor> {
    let mut b = conn_builder(limits);
    b.http2().max_send_buf_size(H2_SEND_BUFFER);
    b
}

/// The metrics port's limits: each request holds a whole export, and a scraper makes one at a time.
/// An IPv6 network has the share of several addresses ([`crate::net::PerIp`]), so one device with a few
/// of them still leaves places to others.
fn metrics_limits() -> ServeLimits {
    ServeLimits {
        max_connections: 64,
        per_ip: 4,
        h2_streams: 1,
        ..ServeLimits::default()
    }
}

/// Serves `router` on `listener` (TLS when `tls` is set) until shutdown.
pub fn serve(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    router: Router,
    shutdown: tokio_util::sync::CancellationToken,
) -> JoinHandle<()> {
    serve_with(listener, tls, router, shutdown, ServeLimits::default())
}

/// [`serve`] with explicit limits.
pub fn serve_with(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    router: Router,
    shutdown: tokio_util::sync::CancellationToken,
    limits: ServeLimits,
) -> JoinHandle<()> {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let per_ip = crate::net::PerIp::new(limits.per_ip);
    tokio::spawn(async move {
        loop {
            let (stream, peer) = tokio::select! {
                _ = shutdown.cancelled() => return,
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let peer = crate::net::canonical_addr(peer);
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                drop(stream); // over the connection cap
                continue;
            };
            let Some(share) = per_ip.try_acquire(peer.ip()) else {
                drop(stream); // this IP holds its share of the port
                continue;
            };
            #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
            let _ = stream.set_nodelay(true);
            let router = router.clone();
            let acceptor = acceptor.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                let _permit = (permit, share);
                let is_tls = acceptor.is_some();
                let body_timeout = limits.body_timeout;
                let svc =
                    hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                        req.extensions_mut().insert(PeerAddr(peer));
                        req.extensions_mut().insert(ConnTls(is_tls));
                        req.extensions_mut().insert(BodyTimeout(body_timeout));
                        let router = router.clone();
                        async move { router.oneshot(req.map(axum::body::Body::new)).await }
                    });
                let builder = web_conn_builder(&limits);
                let result = match acceptor {
                    Some(acc) => {
                        match tokio::time::timeout(limits.handshake_timeout, acc.accept(stream)).await {
                            Ok(Ok(tls)) => {
                                let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc);
                                tokio::select! { r = conn => r, _ = shutdown.cancelled() => Ok(()) }
                            }
                            _ => return,
                        }
                    }
                    None => {
                        let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
                        tokio::select! { r = conn => r, _ = shutdown.cancelled() => Ok(()) }
                    }
                };
                if let Err(e) = result {
                    tracing::debug!(error = %e, peer = %peer, "connection ended with an error");
                }
            });
        }
    })
}

/// The addresses core's HTTP ports listen on in this run ([`bind_services`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Services {
    pub admin: SocketAddr,
    /// Administration port advertised in `EdgeConfig.core_ui`: equals `admin.port()` in normal
    /// runs, and keeps the configured `web.port` when started with `any_port` in tests so
    /// rendered edge configs stay deterministic across restarts.
    pub admin_ui_port: u16,
    /// True when the administration port was started with TLS enabled (`web.tls != off`).
    pub tls: bool,
    pub downloads: SocketAddr,
    /// The plain-HTTP downloads port, when `downloads.http_port` was set at start.
    pub downloads_http: Option<SocketAddr>,
    /// The metrics port, when `metrics.enabled` was set at start.
    pub metrics: Option<SocketAddr>,
}

/// Bound HTTP listeners ready to accept connections ([`bind_services`]).
pub struct BoundServices {
    services: Services,
    admin: TcpListener,
    downloads: TcpListener,
    downloads_http: Option<TcpListener>,
    metrics: Option<TcpListener>,
    tls: Option<Arc<rustls::ServerConfig>>,
}

impl BoundServices {
    /// Spawns the HTTP servers on the already-bound listeners until shutdown.
    pub fn serve(self, state: SharedState) -> Services {
        let shutdown = || state.shutdown.clone();
        serve(self.admin, self.tls.clone(), router(state.clone()), shutdown());
        serve(
            self.downloads,
            self.tls.clone(),
            downloads_router(state.clone()),
            shutdown(),
        );
        if let Some(l) = self.downloads_http {
            serve(l, None, http_router(state.clone()), shutdown());
        }
        if let Some(l) = self.metrics {
            let router = metrics_router(state.clone());
            serve_with(l, self.tls, router, shutdown(), metrics_limits());
        }
        self.services
    }
}

/// Binds core's HTTP ports, resolves TLS, and records [`Services`] in
/// [`crate::state::AppState::services`] without starting to accept connections yet.
/// With `any_port`, each socket binds port 0 instead (tests).
pub fn bind_services(state: &SharedState, any_port: bool) -> Result<BoundServices> {
    let s = state.settings();
    let port = |p: u16| if any_port { 0 } else { p };
    // Every port binds before any serves: a port that can't be bound stops the start whole.
    let admin = bind(s.web.bind, port(s.web.port)).context("the administration port")?;
    let downloads = bind(s.downloads.bind, port(s.downloads.port)).context("the downloads port")?;
    let downloads_http = s
        .downloads
        .http_port
        .map(|p| bind(s.downloads.bind, port(p)).context("the plain-HTTP downloads port"))
        .transpose()?;
    let metrics = s
        .metrics
        .enabled
        .then(|| bind(s.metrics.bind, port(s.metrics.port)).context("the metrics port"))
        .transpose()?;
    let tls = tls_config(state)?;
    match &tls {
        None => tracing::warn!("web.tls is off: the UI's credentials cross the network in clear"),
        Some((_, swap)) if s.web.tls == WebTls::Managed => {
            #[expect(clippy::let_underscore_must_use, reason = "OnceLock: first setter wins")]
            let _ = state.web_cert.set(swap.clone());
        }
        Some((_, swap)) => {
            #[expect(clippy::let_underscore_must_use, reason = "OnceLock: first setter wins")]
            let _ = state.web_file_cert.set(FileCert {
                cert_file: s.web.cert_file.clone().unwrap_or_default(),
                key_file: s.web.key_file.clone().unwrap_or_default(),
                served: swap.clone(),
            });
        }
    }
    let tls = tls.map(|(c, _)| c);
    let admin_addr = admin.local_addr()?;
    let services = Services {
        admin: admin_addr,
        admin_ui_port: if any_port { s.web.port } else { admin_addr.port() },
        tls: tls.is_some(),
        downloads: downloads.local_addr()?,
        downloads_http: downloads_http.as_ref().map(TcpListener::local_addr).transpose()?,
        metrics: metrics.as_ref().map(TcpListener::local_addr).transpose()?,
    };
    #[expect(clippy::let_underscore_must_use, reason = "OnceLock: one start per state")]
    let _ = state.services.set(services);
    Ok(BoundServices {
        services,
        admin,
        downloads,
        downloads_http,
        metrics,
        tls,
    })
}

/// The base URLs of the service ports this run listens on, for the UI to link downloads and the
/// metrics export (`GET identity`). Paths the API gives for downloads (`/lists/…`,
/// `/browser-extension/…`) are relative to `downloads`, and `/lanca/ca.crt` to `root` (it and lists
/// also to `downloads_http`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct ServiceUrls {
    /// The configured public HTTPS origin, otherwise the running downloads listener.
    pub downloads: Option<String>,
    /// The same for the LAN CA's root, at the address the browser used: until it trusts the root
    /// and gets DNS from an edge, it may not find core by name.
    pub root: Option<String>,
    /// The plain-HTTP downloads port, when `downloads.http_port` is set.
    pub downloads_http: Option<String>,
    /// The metrics export (`…/metrics`), when `metrics.enabled` is set.
    pub metrics: Option<String>,
    /// The edge API / gateway enrolment address (`https://<ip>:<port>`), where edges connect
    /// and pin Core's fingerprint (null when bound to a wildcard address, the console was reached
    /// by hostname, and no literal IP is configured in `web.addresses`).
    pub edge_api: Option<String>,
}

/// [`ServiceUrls`] for a browser that reached the administration port at `authority` (its
/// `Host`), over TLS or not (`tls`: every port but the plain-HTTP one started with the same
/// `web.tls`). A port bound to one address is named by that address; a port on every address by
/// the host the browser used. Over TLS, a browser that came by name has the HTTPS ports named by
/// that name: every HTTPS port presents the certificate it was checked against, and an address
/// may be one the certificate doesn't cover. One that came by address gets a name the certificate
/// covers and the `Host` allowlist takes: core's with the LAN CA's certificate, the first of the
/// operator's certificate's DNS names among core's names (`web.names`), and an address only when
/// there is none. Nothing before the ports start, or without a usable `Host`.
pub fn service_urls(state: &SharedState, authority: Option<&str>, tls: bool) -> ServiceUrls {
    let (Some(running), Some(host)) = (
        state.services.get(),
        authority.and_then(crate::net::host_without_port),
    ) else {
        return ServiceUrls::default();
    };
    let by_name = tls
        .then(|| match host.parse::<IpAddr>() {
            Err(_) => Some(host.clone()),
            Ok(_) if state.web_cert.get().is_some() => state.settings().web_names().into_iter().next(),
            Ok(_) => {
                let names = state.settings().web_names();
                state
                    .web_file_cert
                    .get()
                    .and_then(|f| f.names().into_iter().find(|n| names.contains(n)))
            }
        })
        .flatten();
    let url = |scheme: &str, at: SocketAddr, name: Option<&String>| {
        let host = if let Some(name) = name {
            name.clone()
        } else if picket_api::is_unspecified(at.ip()) {
            match host.parse::<IpAddr>() {
                Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
                _ => host.clone(),
            }
        } else {
            match at.ip() {
                IpAddr::V6(v6) => format!("[{v6}]"),
                v4 => v4.to_string(),
            }
        };
        format!("{scheme}://{host}:{}", at.port())
    };
    let scheme = if tls { "https" } else { "http" };
    let settings = state.settings();
    let downloads = |name: Option<&String>| {
        settings.downloads.public_url.as_deref().map_or_else(
            || url(scheme, running.downloads, name),
            |u| u.trim_end_matches('/').to_owned(),
        )
    };
    let edge_api_url = |at: SocketAddr| -> Option<String> {
        let usable = |ip: IpAddr| {
            !picket_api::is_unspecified(ip) && !ip.is_loopback() && (at.ip().is_ipv6() || ip.is_ipv4())
        };
        let ip = if !picket_api::is_unspecified(at.ip()) {
            Some(at.ip())
        } else if let Ok(ip) = host.parse::<IpAddr>()
            && usable(ip)
        {
            Some(ip)
        } else {
            settings
                .web
                .addresses
                .iter()
                .filter_map(|raw| raw.parse::<IpAddr>().ok())
                .find(|ip| usable(*ip))
        }?;
        let literal = match ip {
            IpAddr::V6(v6) => format!("[{v6}]"),
            v4 => v4.to_string(),
        };
        Some(format!("https://{literal}:{}", at.port()))
    };
    ServiceUrls {
        downloads: Some(downloads(by_name.as_ref())),
        root: Some(downloads(by_name.as_ref().filter(|n| **n == host))),
        downloads_http: running.downloads_http.map(|a| url("http", a, None)),
        metrics: running
            .metrics
            .map(|a| format!("{}/metrics", url(scheme, a, by_name.as_ref()))),
        edge_api: state.edge_api.get().and_then(|a| edge_api_url(*a)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// R3 (README §2 Clocks): on a synchronised clock the web certificate is re-issued when it
    /// starts in the future (issued while the clock was ahead) or has under 30 days left; before
    /// the clock is synchronised no date decides, only the names.
    #[test]
    fn web_certificate_time_checks_wait_for_a_synchronised_clock() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let names = vec!["core.home.arpa".to_string()];
        let now = rcgen::date_time_ymd(1970, 1, 1)
            + std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
        let day = Duration::from_secs(86_400);
        let leaf = |nb, na| {
            let mut p = rcgen::CertificateParams::new(names.clone()).unwrap();
            p.not_before = nb;
            p.not_after = na;
            p.self_signed(&key).unwrap().der().to_vec()
        };
        let good = leaf(now - Duration::from_secs(3600), now + 397 * day);
        let future = leaf(now + 2 * day, now + 399 * day);
        let ending = leaf(now - 380 * day, now + 10 * day);
        for synced in [true, false] {
            let at = synced.then(Timestamp::now);
            assert!(der_matches(&good, &names, at));
            assert_eq!(der_matches(&future, &names, at), !synced, "synced={synced}");
            assert_eq!(der_matches(&ending, &names, at), !synced, "synced={synced}");
            assert!(!der_matches(&good, &["other.home.arpa".into()], at));
        }
    }

    /// The operator's certificate's plain DNS names: never a wildcard, and none from a
    /// certificate of addresses alone.
    #[test]
    fn a_file_certificate_names_its_plain_dns_names() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let der = |names: &[&str]| {
            let names = names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
            let p = rcgen::CertificateParams::new(names).unwrap();
            p.self_signed(&key).unwrap().der().to_vec()
        };
        assert_eq!(
            dns_names(&der(&[
                "*.example.test",
                "Core.Example.Test",
                "192.0.2.10",
                "b.example.test"
            ])),
            ["core.example.test", "b.example.test"]
        );
        assert!(dns_names(&der(&["192.0.2.10"])).is_empty());
    }

    async fn connect_from(src: [u8; 4], addr: SocketAddr) -> tokio::net::TcpStream {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::from((src, 0))).unwrap();
        sock.connect(addr).await.unwrap()
    }

    /// True when the server closed the connection without answering a request.
    async fn dropped(mut s: tokio::net::TcpStream) -> bool {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test sends request to a server that closes connections immediately"
        )]
        let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => true,
            Ok(Ok(_)) => false,
            Err(_) => panic!("no answer and no close"),
        }
    }

    #[tokio::test]
    async fn one_host_cannot_take_every_connection() {
        // README §2, Bounded: each client gets a capped share of the port's connections, so a
        // host holding idle connections leaves room for everyone else.
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
        let stop = tokio_util::sync::CancellationToken::new();
        let limits = ServeLimits {
            per_ip: 3,
            ..ServeLimits::default()
        };
        let router = Router::new().route("/", get(|| async { "ok" }));
        let _h = serve_with(listener, None, router, stop.clone(), limits);
        let mut idle = Vec::new();
        for _ in 0..3 {
            idle.push(connect_from([127, 0, 0, 1], addr).await);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            dropped(connect_from([127, 0, 0, 1], addr).await).await,
            "over its share"
        );
        assert!(
            !dropped(connect_from([127, 0, 0, 2], addr).await).await,
            "another host is served"
        );
        drop(idle);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !dropped(connect_from([127, 0, 0, 1], addr).await).await,
            "the share came back"
        );
        stop.cancel();
    }

    #[tokio::test]
    async fn a_json_body_that_never_finishes_gets_a_timeout_in_the_error_shape() {
        // README §2, Bounded: a client that sends a JSON request's headers but not all of its
        // body can't hold the connection (or an HTTP/2 stream) for ever: `ApiJson` answers 408
        // with the API's error shape once the body deadline passes.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let limits = ServeLimits {
            body_timeout: Duration::from_millis(300),
            ..ServeLimits::default()
        };
        let router = Router::new().route(
            "/",
            axum::routing::post(
                |error::ApiJson(v): error::ApiJson<serde_json::Value>| async move { axum::Json(v) },
            ),
        );
        let _h = serve_with(listener, None, router, stop.clone(), limits);
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .expect("an answer within the body deadline")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.starts_with("HTTP/1.1 408"), "{text}");
        assert!(text.contains("\"code\":\"timeout\""), "{text}");
        stop.cancel();
    }

    #[tokio::test]
    async fn a_client_that_never_finishes_its_headers_is_dropped() {
        // README §2, Bounded: a slow client can't hold one of the capped connections forever.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let limits = ServeLimits {
            header_timeout: Duration::from_millis(300),
            ..ServeLimits::default()
        };
        let router = Router::new().route("/", get(|| async { "ok" }));
        let _h = serve_with(listener, None, router, stop.clone(), limits);
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap();
        let mut buf = [0u8; 256];
        let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await;
        match r {
            Ok(Ok(n)) => {
                // Closed, possibly after a 408.
                let text = String::from_utf8_lossy(&buf[..n]);
                assert!(n == 0 || text.starts_with("HTTP/1.1 408"), "{text}");
            }
            Ok(Err(_)) => {}
            Err(_) => panic!("the connection was still open after 5 s"),
        }
        stop.cancel();
    }

    /// A client that allows an HTTP/2 response any size and reads nothing of it: core holds little of
    /// the body for it.
    #[tokio::test(start_paused = true)]
    async fn a_response_nobody_reads_holds_little() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const FRAME: usize = 4 * 1024;
        let given = Arc::new(AtomicUsize::new(0));
        let taken = given.clone();
        let service = hyper::service::service_fn(move |_: hyper::Request<hyper::body::Incoming>| {
            let taken = taken.clone();
            let frames = futures_util::stream::repeat_with(move || {
                taken.fetch_add(FRAME, Ordering::Relaxed);
                Ok::<_, std::convert::Infallible>(bytes::Bytes::from_static(&[0; FRAME]))
            });
            async { Ok::<_, std::convert::Infallible>(Response::new(axum::body::Body::from_stream(frames))) }
        });
        let (mut client, server) = tokio::io::duplex(1024);
        let builder = web_conn_builder(&ServeLimits::default());
        tokio::spawn(async move {
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(server), service);
            conn.await.ok();
        });
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        for frame in [
            // SETTINGS: the largest window a stream can have. WINDOW_UPDATE: as much for all of them.
            &b"\0\0\x06\x04\0\0\0\0\0\0\x04\x7f\xff\xff\xff"[..],
            &b"\0\0\x04\x08\0\0\0\0\0\x7f\xff\0\0"[..],
            // HEADERS: GET, http, /.
            &b"\0\0\x03\x01\x05\0\0\0\x01\x82\x86\x84"[..],
        ] {
            client.write_all(frame).await.unwrap();
        }
        // Paused time goes on only when nothing else can run: the server waits for its client.
        // flaky-ok: paused time
        tokio::time::sleep(Duration::from_secs(1)).await;
        let given = given.load(Ordering::Relaxed);
        assert!((1..=64 * 1024).contains(&given), "{given} bytes are held");
    }

    /// With no room left for unread chunks, a client that reads still gets its file: the server gives
    /// each chunk's room back as it writes the chunk.
    #[tokio::test]
    async fn a_download_goes_on_while_others_leave_everything_unread() {
        const LEN: usize = 1024 * 1024;
        let _alone = download::FILLS_UNREAD.lock().await;
        let _all = download::UNREAD.clone().acquire_many_owned(4096).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let stop = tokio_util::sync::CancellationToken::new();
        let router = Router::new().route(
            "/",
            get(|| async {
                let file = tempfile::tempfile().unwrap();
                file.set_len(LEN as u64).unwrap();
                download::file_body(file, None).unwrap().0
            }),
        );
        let _h = serve_with(listener, None, router, stop.clone(), ServeLimits::default());
        // It only fails if another test has set it.
        drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
        let client = || {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(60))
        };
        for client in [client().http1_only(), client().http2_prior_knowledge()] {
            let r = client.build().unwrap().get(&url).send().await.unwrap();
            assert_eq!(r.bytes().await.unwrap().len(), LEN);
        }
        stop.cancel();
    }

    /// A page may ask for more at once than a connection's streams: the rest waits its turn, and none
    /// fails.
    #[tokio::test]
    async fn requests_past_a_connections_streams_wait_their_turn() {
        const STREAMS: usize = 32;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let stop = tokio_util::sync::CancellationToken::new();
        // Every answer waits until as many requests run as streams are allowed.
        let together = Arc::new(tokio::sync::Barrier::new(STREAMS));
        let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let answer = move || {
            let (together, running) = (together.clone(), running.clone());
            async move {
                use std::sync::atomic::Ordering;
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                together.wait().await;
                running.fetch_sub(1, Ordering::SeqCst);
                now.to_string()
            }
        };
        let router = Router::new().route("/", get(answer));
        let _h = serve_with(listener, None, router, stop.clone(), ServeLimits::default());
        // It only fails if another test has set it.
        drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
        let client = reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let ask = async || -> usize {
            let r = client.get(&url).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            r.text().await.unwrap().parse().unwrap()
        };
        let all = futures_util::future::join_all((0..3 * STREAMS).map(|_| ask()));
        let running = tokio::time::timeout(Duration::from_secs(30), all).await;
        let most = running.expect("every request is answered").into_iter().max();
        assert_eq!(most, Some(STREAMS));
        stop.cancel();
    }

    /// Reads HTTP/2 frames until a PING that isn't an answer, which it answers if `answer`; false
    /// when the server closed the connection.
    async fn next_ping(s: &mut tokio::net::TcpStream, answer: bool) -> bool {
        const PING: u8 = 6;
        const ACK: u8 = 1;
        loop {
            let mut head = [0u8; 9];
            if s.read_exact(&mut head).await.is_err() {
                return false;
            }
            let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut body = vec![0u8; usize::try_from(len).unwrap()];
            if s.read_exact(&mut body).await.is_err() {
                return false;
            }
            if head[3] == PING && head[4] & ACK == 0 {
                if answer {
                    head[4] |= ACK;
                    s.write_all(&[head.as_slice(), &body].concat()).await.unwrap();
                }
                return true;
            }
        }
    }

    /// A lost HTTP/2 client (a phone that left the network) doesn't keep its place for ever: one
    /// that stops answering is closed, and one that only answers stays.
    #[tokio::test]
    async fn an_http2_client_that_stops_answering_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let limits = ServeLimits {
            h2_ping_after: Duration::from_millis(50),
            h2_ping_timeout: Duration::from_secs(2),
            ..ServeLimits::default()
        };
        let router = Router::new().route("/", get(|| async { "ok" }));
        let _h = serve_with(listener, None, router, stop.clone(), limits);
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        // The connection preface and an empty SETTINGS frame.
        s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        let closed = async {
            for _ in 0..3 {
                assert!(next_ping(&mut s, true).await, "an answering client stays");
            }
            assert!(next_ping(&mut s, false).await);
            !next_ping(&mut s, false).await
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(30), closed)
                .await
                .expect("closed within the ping timeout"),
            "a second PING while the first is unanswered"
        );
        stop.cancel();
    }

    #[test]
    fn read_pem_file_follows_symlinks_caps_size_and_rejects_fifos() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("fullchain.pem");
        std::fs::write(&target, "-----BEGIN CERTIFICATE-----\n").unwrap();
        assert_eq!(
            read_pem_file(&target, 1024).unwrap(),
            "-----BEGIN CERTIFICATE-----\n"
        );

        let link = d.path().join("live.pem");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            read_pem_file(&link, 1024).unwrap(),
            "-----BEGIN CERTIFICATE-----\n"
        );

        let oversize = read_pem_file(&target, 8).unwrap_err();
        assert!(
            oversize.to_string().contains("over the 8-byte limit"),
            "{oversize}"
        );

        let dir_err = read_pem_file(d.path(), 1024).unwrap_err();
        assert!(dir_err.to_string().contains("not a regular file"), "{dir_err}");

        let fifo = d.path().join("pipe.pem");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let fifo_err = read_pem_file(&fifo, 1024).unwrap_err();
        assert!(fifo_err.to_string().contains("not a regular file"), "{fifo_err}");
    }
}
