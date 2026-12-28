//! HTTPS to the UniFi console: one HTTP/1.1 connection at a time, the API key in `X-API-KEY`,
//! every call bounded in time and bytes, no redirect followed and no proxy used. The guard on an
//! access point reports to the edge with it too, over mutual TLS instead of with a key.
//!
//! Trust is what the caller says ([`Trust`]), never less. A certificate it doesn't trust is
//! `tls_untrusted`, and nothing is sent. Plain HTTP and an unverified certificate are for the
//! controller on this host only ([`Trust::Loopback`]): the key never leaves the machine then.
//!
//! Neither the API key nor a client certificate's key ever reaches a log, an error or `Debug`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;

use crate::{Error, code};

/// The header the UniFi console reads the API key from.
const API_KEY_HEADER: &str = "x-api-key";
/// Most bytes of a reply to a write, or of an error reply.
pub const MAX_SMALL: u64 = 1 << 20;

/// The least time for one address of a controller while there is any: a lost SYN is sent again after
/// a second, and a slow console needs some of another for TLS. It counts only after a slow name
/// lookup, as an equal share of the default ten seconds is 2.5 or more.
const MIN_SHARE: Duration = Duration::from_secs(2);

/// Time bounds of one call.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// Name lookup, TCP connect and the TLS handshake.
    pub connect: Duration,
    /// From sending a request to its response head.
    pub response: Duration,
    /// Between body chunks.
    pub body_idle: Duration,
    /// A whole reply body.
    pub body_total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            response: Duration::from_secs(30),
            body_idle: Duration::from_secs(30),
            body_total: Duration::from_secs(120),
        }
    }
}

/// `https://<host>[:port]`, or `http://` to a loopback host, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub host: String,
    pub port: u16,
    /// `host[:port]` as the `Host` header carries it.
    pub authority: String,
    pub https: bool,
}

impl Origin {
    /// Parses the controller URL: no user info, path, query or fragment, and `http` only to a
    /// loopback host.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let bad = |why: &str| Error::new(code::INVALID, format!("controller url: {why}"));
        let u = url::Url::parse(s.trim()).map_err(|_| bad("not a URL"))?;
        let https = match u.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(bad("must use https")),
        };
        if !u.username().is_empty() || u.password().is_some() {
            return Err(bad("must not carry user info"));
        }
        if u.query().is_some() || u.fragment().is_some() || !(u.path().is_empty() || u.path() == "/") {
            return Err(bad("must have no path, query or fragment"));
        }
        let host = match u.host() {
            Some(url::Host::Domain(d)) => d.to_owned(),
            Some(url::Host::Ipv4(a)) => a.to_string(),
            Some(url::Host::Ipv6(a)) => a.to_string(),
            None => return Err(bad("has no host")),
        };
        let default_port = if https { 443 } else { 80 };
        let port = u.port().unwrap_or(default_port);
        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let authority = if port == default_port {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        };
        let origin = Self {
            host,
            port,
            authority,
            https,
        };
        if !https && !origin.is_loopback() {
            return Err(bad("must use https, except to a loopback host"));
        }
        Ok(origin)
    }

    /// Whether the controller is on this host, as the URL names it: `localhost` or a loopback
    /// address.
    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    fn server_name(&self) -> Result<ServerName<'static>, Error> {
        match self.host.parse::<std::net::IpAddr>() {
            Ok(ip) => Ok(ServerName::IpAddress(ip.into())),
            Err(_) => ServerName::try_from(self.host.clone())
                .map_err(|_| Error::new(code::INVALID, "controller url: bad host name")),
        }
    }
}

/// Which controller certificate is trusted.
#[derive(Clone, Debug)]
pub enum Trust {
    /// Exactly the leaf certificate whose DER has this SHA-256.
    Pin([u8; 32]),
    /// One that chains to these roots and names the host.
    Roots(rustls::RootCertStore),
    /// The controller on this host: any certificate, or plain HTTP. A client for another host is
    /// refused.
    Loopback,
}

/// Accepts one leaf certificate by its DER's SHA-256, or (`None`) any. Handshake signatures are
/// still verified, so the peer holds that certificate's key.
#[derive(Debug)]
struct LeafVerifier {
    want: Option<[u8; 32]>,
    algs: WebPkiSupportedAlgorithms,
}

/// SHA-256 of `b`.
pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// Parses a 64-hex-digit SHA-256 leaf-certificate pin into 32 bytes.
pub fn parse_pin_sha256(hex: &str) -> Result<[u8; 32], Error> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new(
            code::INVALID,
            "pin_sha256 must be 64 hexadecimal characters",
        ));
    }
    let mut out = [0_u8; 32];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| Error::new(code::INVALID, "pin_sha256 must be valid ASCII hex"))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|_| Error::new(code::INVALID, "pin_sha256 must be 64 hexadecimal characters"))?;
    }
    Ok(out)
}

impl ServerCertVerifier for LeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The operator trusts this one certificate as it is: its name and dates are theirs to
        // vouch for (a console's self-signed certificate names neither its address nor a CA).
        if self.want.is_none_or(|want| sha256(end_entity.as_ref()) == want) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// A certificate and its key, for client authentication.
struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        // The parser's own messages may quote the file.
        let bad = |what: &str| Error::new(code::NO_SECRET, format!("no usable client {what} in the PEM"));
        let chain: Vec<_> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<_, _>>()
            .map_err(|_| bad("certificate"))?;
        if chain.is_empty() {
            return Err(bad("certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(pem).map_err(|_| bad("key"))?;
        Ok(Self { chain, key })
    }
}

/// TLS 1.2 or 1.3, ALPN `http/1.1`.
fn tls_config(trust: Trust, identity: Option<Identity>) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| Error::new(code::INVALID, format!("TLS versions: {e}")))?;
    let leaf = |want| {
        Arc::new(LeafVerifier {
            want,
            algs: provider.signature_verification_algorithms,
        })
    };
    let builder = match trust {
        Trust::Roots(roots) => builder.with_root_certificates(roots),
        Trust::Pin(want) => builder
            .dangerous()
            .with_custom_certificate_verifier(leaf(Some(want))),
        Trust::Loopback => builder.dangerous().with_custom_certificate_verifier(leaf(None)),
    };
    let mut c = match identity {
        Some(id) => builder
            .with_client_auth_cert(id.chain, id.key)
            .map_err(|e| Error::new(code::NO_SECRET, format!("client certificate: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

/// The API key, kept out of `Debug`.
#[derive(Clone)]
pub struct ApiKey(HeaderValue);

impl ApiKey {
    pub fn new(value: &str) -> Result<Self, Error> {
        let mut v = HeaderValue::from_str(value)
            .ok()
            .filter(|_| !value.is_empty() && value.len() <= 512)
            .ok_or_else(|| Error::new(code::NO_SECRET, "the API key isn't a usable header value"))?;
        v.set_sensitive(true);
        Ok(Self(v))
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey(..)")
    }
}

/// A reply: its status and bounded body.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub etag: Option<String>,
    pub body: Result<Bytes, Error>,
}

/// What a request carries besides its method and path.
#[derive(Clone, Copy, Default)]
struct Extra<'a> {
    body: Option<&'a serde_json::Value>,
    if_none_match: Option<&'a str>,
}

/// A client for one controller or pinned HTTP endpoint, with at most one connection: calls wait
/// for each other.
pub struct Client {
    origin: Origin,
    /// `None` for a client that authenticates with a certificate.
    api_key: Option<ApiKey>,
    tls: Arc<ClientConfig>,
    user_agent: HeaderValue,
    conn: tokio::sync::Mutex<Option<SendRequest<Full<Bytes>>>>,
    pub timeouts: Timeouts,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// Whether a handshake failed on the peer's certificate (as opposed to the network).
fn untrusted(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<rustls::Error>())
        .is_some_and(|t| {
            matches!(
                t,
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented
            )
        })
}

impl Client {
    /// `user_agent` is the program and its version.
    pub fn new(url: &str, api_key: &str, trust: Trust, user_agent: &str) -> Result<Self, Error> {
        Self::with_auth(url, Some(ApiKey::new(api_key)?), None, trust, user_agent)
    }

    /// A client that authenticates with the certificate and key in `identity_pem`, over HTTPS only,
    /// instead of an API key.
    pub fn with_certificate(
        url: &str,
        identity_pem: &[u8],
        trust: Trust,
        user_agent: &str,
    ) -> Result<Self, Error> {
        if !Origin::parse(url)?.https {
            return Err(Error::new(code::INVALID, "a client certificate needs https"));
        }
        let identity = Identity::from_pem(identity_pem)?;
        Self::with_auth(url, None, Some(identity), trust, user_agent)
    }

    fn with_auth(
        url: &str,
        api_key: Option<ApiKey>,
        identity: Option<Identity>,
        trust: Trust,
        user_agent: &str,
    ) -> Result<Self, Error> {
        let origin = Origin::parse(url)?;
        let loopback = matches!(trust, Trust::Loopback);
        if loopback && !origin.is_loopback() {
            return Err(Error::new(
                code::INVALID,
                "controller url: an unverified certificate is for a loopback host only",
            ));
        }
        if !loopback && !origin.https {
            return Err(Error::new(code::INVALID, "controller url: must use https"));
        }
        Ok(Self {
            origin,
            api_key,
            tls: tls_config(trust, identity)?,
            user_agent: HeaderValue::from_str(user_agent)
                .map_err(|_| Error::new(code::INVALID, "unusable user agent"))?,
            conn: tokio::sync::Mutex::new(None),
            timeouts: Timeouts::default(),
        })
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// A client like this one, with a connection of its own.
    #[must_use]
    pub fn separate(&self) -> Self {
        Self {
            origin: self.origin.clone(),
            api_key: self.api_key.clone(),
            tls: Arc::clone(&self.tls),
            user_agent: self.user_agent.clone(),
            conn: tokio::sync::Mutex::new(None),
            timeouts: self.timeouts,
        }
    }

    async fn connect(&self) -> Result<SendRequest<Full<Bytes>>, Error> {
        let deadline = tokio::time::Instant::now() + self.timeouts.connect;
        let timeout = || Error::new(code::TIMEOUT, "connecting to the controller timed out");
        // `localhost` may resolve elsewhere when the hosts file lacks it.
        let local = self.origin.is_loopback();
        let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout_at(
            deadline,
            tokio::net::lookup_host((self.origin.host.as_str(), self.origin.port)),
        )
        .await
        .map_err(|_| timeout())?
        .map_err(|e| Error::new(code::UNREACHABLE, format!("resolving: {}", e)))?
        .filter(|a| !local || a.ip().is_loopback())
        .take(4)
        .collect();
        self.connect_any_until(addrs, deadline).await
    }

    /// A connection to the first of `addrs` that completes a trusted handshake within
    /// `self.timeouts.connect`. Another address may present the trusted certificate (a stale
    /// record): the key goes only after a trusted handshake, and an untrusted one is the error
    /// reported.
    #[cfg(test)]
    async fn connect_any(&self, addrs: Vec<std::net::SocketAddr>) -> Result<SendRequest<Full<Bytes>>, Error> {
        self.connect_any_until(addrs, tokio::time::Instant::now() + self.timeouts.connect)
            .await
    }

    async fn connect_any_until(
        &self,
        addrs: Vec<std::net::SocketAddr>,
        deadline: tokio::time::Instant,
    ) -> Result<SendRequest<Full<Bytes>>, Error> {
        let mut last = Error::new(code::UNREACHABLE, "no address for the controller");
        let count = addrs.len();
        for (i, a) in addrs.into_iter().enumerate() {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                if last.code != code::TLS_UNTRUSTED {
                    last = Error::new(code::TIMEOUT, "connecting to the controller timed out");
                }
                break;
            }
            match self.handshake_until(a, share_end(now, deadline, count - i)).await {
                Ok(sender) => return Ok(sender),
                Err(e) => {
                    if e.code == code::TLS_UNTRUSTED || last.code != code::TLS_UNTRUSTED {
                        last = e;
                    }
                }
            }
        }
        Err(last)
    }

    async fn handshake_until(
        &self,
        addr: std::net::SocketAddr,
        deadline: tokio::time::Instant,
    ) -> Result<SendRequest<Full<Bytes>>, Error> {
        let timeout = || Error::new(code::TIMEOUT, "connecting to the controller timed out");
        let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
            .await
            .map_err(|_| timeout())?
            .map_err(|e| Error::new(code::UNREACHABLE, e))?;
        #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
        let _ = tcp.set_nodelay(true);
        if !self.origin.https {
            return http1(TokioIo::new(tcp), deadline).await;
        }
        let tls = tokio::time::timeout_at(
            deadline,
            tokio_rustls::TlsConnector::from(Arc::clone(&self.tls)).connect(self.origin.server_name()?, tcp),
        )
        .await
        .map_err(|_| timeout())?
        .map_err(|e| {
            if untrusted(&e) {
                Error::new(code::TLS_UNTRUSTED, e)
            } else {
                Error::new(code::UNREACHABLE, e)
            }
        })?;
        http1(TokioIo::new(tls), deadline).await
    }

    fn request(&self, method: &Method, path: &str, extra: Extra<'_>) -> Result<Request<Full<Bytes>>, Error> {
        let invalid = |e: &dyn std::fmt::Display| Error::new(code::INVALID, e);
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, self.origin.authority.as_str())
            .header(header::ACCEPT, "application/json")
            .header(header::USER_AGENT, self.user_agent.clone());
        if let Some(key) = &self.api_key {
            b = b.header(API_KEY_HEADER, key.0.clone());
        }
        if let Some(etag) = extra.if_none_match {
            b = b.header(header::IF_NONE_MATCH, etag);
        }
        let bytes = match extra.body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(v).map_err(|e| invalid(&e))?)
            }
            None => Bytes::new(),
        };
        b.body(Full::new(bytes)).map_err(|e| invalid(&e))
    }

    /// Sends one request and reads its reply, at most `max` bytes. A GET that fails on a reused
    /// connection (before headers or when the connection is lost during the body) is sent once
    /// more on a fresh one; a write never is (it may have been applied).
    /// A write whose reply doesn't come is `no_reply`: it may have been made.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        max: u64,
    ) -> Result<Reply, Error> {
        self.call_if(method, path, body, max, &|| true)
            .await?
            .ok_or_else(|| Error::new(code::INVALID, "the request wasn't sent"))
    }

    /// [`Self::call`], unless `go` says no right before the request goes out: `None` then. Waiting for a
    /// connection can take seconds, in which the reason for a write may end.
    pub async fn call_if(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        max: u64,
        go: &(dyn Fn() -> bool + Sync),
    ) -> Result<Option<Reply>, Error> {
        let extra = Extra {
            body,
            ..Extra::default()
        };
        self.exchange(method, path, extra, max, go).await
    }

    /// GET `path`, at most `max` bytes, unless it is still the version `etag` names: `304` then.
    pub async fn get_if_changed(&self, path: &str, etag: Option<&str>, max: u64) -> Result<Reply, Error> {
        let extra = Extra {
            if_none_match: etag,
            ..Extra::default()
        };
        self.exchange(Method::GET, path, extra, max, &|| true)
            .await?
            .ok_or_else(|| Error::new(code::INVALID, "the request wasn't sent"))
    }

    async fn exchange(
        &self,
        method: Method,
        path: &str,
        extra: Extra<'_>,
        max: u64,
        go: &(dyn Fn() -> bool + Sync),
    ) -> Result<Option<Reply>, Error> {
        let mut slot = self.conn.lock().await;
        if !go() {
            return Ok(None);
        }
        let reused = slot.take().filter(|s| !s.is_closed() && s.is_ready());
        let retry = method == Method::GET;
        if let Some(sender) = reused {
            match self.send_once(sender, &method, path, extra, max, retry).await {
                Ok((reply, keep)) => {
                    let body_lost = reply
                        .body
                        .as_ref()
                        .err()
                        .is_some_and(|e| e.code == code::UNREACHABLE);
                    if !retry || !body_lost {
                        *slot = keep;
                        return Ok(Some(reply));
                    }
                }
                Err(e) if retry && e.code == code::UNREACHABLE => {}
                Err(e) => return Err(e),
            }
        }
        let sender = self.connect().await?;
        if !go() {
            *slot = Some(sender);
            return Ok(None);
        }
        let (reply, keep) = self.send_once(sender, &method, path, extra, max, retry).await?;
        *slot = keep;
        Ok(Some(reply))
    }

    /// Sends a JSON `POST` request to `path` and reads up to `max` reply bytes.
    pub async fn post_json(&self, path: &str, body: &serde_json::Value, max: u64) -> Result<Reply, Error> {
        self.call(Method::POST, path, Some(body), max).await
    }

    async fn send_once(
        &self,
        mut sender: SendRequest<Full<Bytes>>,
        method: &Method,
        path: &str,
        extra: Extra<'_>,
        max: u64,
        retry: bool,
    ) -> Result<(Reply, Option<SendRequest<Full<Bytes>>>), Error> {
        let lost = |e: Error| {
            if retry {
                e
            } else {
                Error::new(
                    code::NO_REPLY,
                    format!("no reply to the write ({e}); it may have been made"),
                )
            }
        };
        let resp = match tokio::time::timeout(
            self.timeouts.response,
            sender.send_request(self.request(method, path, extra)?),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(lost(Error::new(code::UNREACHABLE, e))),
            Err(_) => return Err(lost(Error::new(code::TIMEOUT, "no reply in time"))),
        };
        let status = resp.status();
        let etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| Some(v.to_str().ok()?.to_owned()));
        let limit = if status.is_success() { max } else { MAX_SMALL };
        let declared = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        if declared.is_some_and(|l| l > limit) {
            return Ok((
                Reply {
                    status,
                    etag,
                    body: Err(over(path, limit)),
                },
                None,
            ));
        }
        let body = self.read_body(resp.into_body(), path, limit).await;
        let keep = body.is_ok().then_some(sender);
        Ok((Reply { status, etag, body }, keep))
    }

    /// A body of at most `limit` bytes, with an idle timeout between chunks and an overall
    /// deadline, so a peer that drips bytes can't hold a call open.
    async fn read_body(&self, mut body: Incoming, path: &str, limit: u64) -> Result<Bytes, Error> {
        let slow = || Error::new(code::TIMEOUT, "reply stalled or too slow");
        let deadline = tokio::time::Instant::now() + self.timeouts.body_total;
        let mut buf = bytes::BytesMut::new();
        loop {
            let idle = tokio::time::Instant::now() + self.timeouts.body_idle;
            let frame = tokio::time::timeout_at(deadline.min(idle), body.frame())
                .await
                .map_err(|_| slow())?;
            let Some(frame) = frame else { break };
            let frame = frame.map_err(|e| Error::new(code::UNREACHABLE, e))?;
            if let Some(chunk) = frame.data_ref() {
                if (buf.len() + chunk.len()) as u64 > limit {
                    return Err(over(path, limit));
                }
                buf.extend_from_slice(chunk);
            }
        }
        Ok(buf.freeze())
    }

    /// GET `path` and decode a 200 reply as `T`, at most `max` bytes.
    pub async fn get<T: DeserializeOwned>(&self, path: &str, max: u64) -> Result<T, Error> {
        let r = self.call(Method::GET, path, None, max).await?;
        decode(path, &r)
    }
}

/// When to give up on the next of `left` addresses: each has an equal share of the time to
/// `deadline`, so that one that never answers leaves the others theirs, but at least [`MIN_SHARE`].
fn share_end(now: tokio::time::Instant, deadline: tokio::time::Instant, left: usize) -> tokio::time::Instant {
    let left = u32::try_from(left).unwrap_or(u32::MAX).max(1);
    let share = (deadline.saturating_duration_since(now) / left).max(MIN_SHARE);
    deadline.min(now + share)
}

/// An HTTP/1.1 connection over `io`, driven until it closes.
async fn http1<I>(io: I, deadline: tokio::time::Instant) -> Result<SendRequest<Full<Bytes>>, Error>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (sender, conn) = tokio::time::timeout_at(deadline, hyper::client::conn::http1::handshake(io))
        .await
        .map_err(|_| Error::new(code::TIMEOUT, "connecting to the controller timed out"))?
        .map_err(|e| Error::new(code::UNREACHABLE, e))?;
    tokio::spawn(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "connection driver errors surface through the request"
        )]
        let _ = conn.await;
    });
    Ok(sender)
}

fn over(path: &str, limit: u64) -> Error {
    Error::new(
        code::TRUNCATED,
        format!("{} is over {limit} bytes", endpoint(path)),
    )
}

/// The endpoint of `path` without the site name, for messages.
pub fn endpoint(path: &str) -> String {
    let p = path.split('?').next().unwrap_or(path);
    let mut out = Vec::new();
    let mut skip = false;
    for seg in p.split('/') {
        if skip {
            out.push("<site>");
            skip = false;
            continue;
        }
        skip = seg == "s" || seg == "site" || seg == "sites";
        out.push(seg);
    }
    crate::text(&out.join("/"), 96)
}

/// The error a non-2xx status means.
pub fn status_error(path: &str, s: StatusCode) -> Error {
    let what = endpoint(path);
    match s {
        StatusCode::UNAUTHORIZED => {
            Error::new(code::UNAUTHORIZED, format!("{what}: the API key was refused"))
        }
        StatusCode::FORBIDDEN => Error::new(
            code::FORBIDDEN,
            format!("{what}: the key's role doesn't permit it"),
        ),
        StatusCode::NOT_FOUND => Error::new(code::NOT_FOUND, format!("{what}: not on this controller")),
        s => Error::new(format!("http_{}", s.as_u16()), what),
    }
}

/// Whether `body` begins with an unmistakable HTML document tag (ignoring leading UTF-8 BOM and
/// ASCII whitespace), as the UniFi OS console proxy can return while the Network application is
/// starting.
pub fn is_html_document(body: &[u8]) -> bool {
    let trimmed = body
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(body)
        .trim_ascii_start();
    let has_tag = |prefix: &[u8]| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            && trimmed
                .get(prefix.len())
                .is_some_and(|b| *b == b'>' || b.is_ascii_whitespace())
    };
    has_tag(b"<!doctype html") || has_tag(b"<html")
}

/// Decodes a 2xx reply as `T`; anything else is its status's error, an empty body or HTML page is
/// `unreachable` (the Network application may be starting or unavailable), and any other body that
/// isn't `T` is `incompatible`.
pub fn decode<T: DeserializeOwned>(path: &str, r: &Reply) -> Result<T, Error> {
    if !r.status.is_success() {
        return Err(status_error(path, r.status));
    }
    let body = r.body.as_ref().map_err(Clone::clone)?;
    serde_json::from_slice(body).map_err(|e| decode_error(path, body, &e))
}

fn decode_error(path: &str, body: &[u8], e: &serde_json::Error) -> Error {
    let what = endpoint(path);
    let trimmed = body
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(body)
        .trim_ascii();
    if trimmed.is_empty() {
        return Error::new(
            code::UNREACHABLE,
            format!(
                "{what}: empty response body \
                 (the Network application may be starting or unavailable)"
            ),
        );
    }
    if is_html_document(trimmed) {
        return Error::new(
            code::UNREACHABLE,
            format!(
                "{what}: unexpected HTML response instead of JSON \
                 (the Network application may be starting or unavailable)"
            ),
        );
    }
    Error::new(code::INCOMPATIBLE, format!("{what}: {}", json_error(e)))
}

/// What is wrong with a reply, without quoting it: serde's own messages carry the values.
fn json_error(e: &serde_json::Error) -> String {
    let kind = match e.classify() {
        serde_json::error::Category::Data => "a value of the wrong type or out of range",
        serde_json::error::Category::Eof => "truncated JSON",
        _ => "malformed JSON",
    };
    format!("{kind} at line {} column {}", e.line(), e.column())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_https_hosts_only() {
        let o = Origin::parse("https://unifi.lan").unwrap();
        assert_eq!(
            (o.host.as_str(), o.port, o.authority.as_str()),
            ("unifi.lan", 443, "unifi.lan")
        );
        let o = Origin::parse("https://192.168.1.1:8443/").unwrap();
        assert_eq!(o.authority, "192.168.1.1:8443");
        let o = Origin::parse("https://[fd00::1]").unwrap();
        assert_eq!((o.host.as_str(), o.authority.as_str()), ("fd00::1", "[fd00::1]"));
        for bad in [
            "http://unifi.lan",
            "https://u:p@unifi.lan",
            "https://unifi.lan/proxy",
            "https://unifi.lan?x=1",
            "unifi.lan",
        ] {
            assert_eq!(Origin::parse(bad).unwrap_err().code, code::INVALID, "{bad}");
        }
    }

    #[test]
    fn only_a_loopback_controller_goes_unverified_or_without_tls() {
        let client = |url: &str, trust: Trust| Client::new(url, "k", trust, "test/1").map(|_| ());
        let roots = || Trust::Roots(rustls::RootCertStore::empty());
        for url in [
            "https://127.0.0.1",
            "http://127.0.0.1:8080",
            "http://localhost",
            "https://[::1]",
        ] {
            assert!(client(url, Trust::Loopback).is_ok(), "{url}");
        }
        for (url, trust) in [
            ("https://192.0.2.1", Trust::Loopback),
            ("https://localhost.example", Trust::Loopback),
            ("http://192.0.2.1", roots()),
            ("http://127.0.0.1", roots()),
            ("http://127.0.0.1", Trust::Pin([0; 32])),
        ] {
            assert_eq!(client(url, trust).unwrap_err().code, code::INVALID, "{url}");
        }
        assert!(client("https://192.0.2.1", roots()).is_ok());
        assert!(client("https://192.0.2.1", Trust::Pin([0; 32])).is_ok());
    }

    /// An address that presents another certificate leaves the next one to try; with none
    /// trusted, the untrusted certificate is the error. Nothing is sent before a trusted handshake.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn an_untrusted_address_leaves_the_next_to_try() {
        use crate::testkit::Server;
        let other = Server::start(vec![], std::time::Duration::ZERO).await;
        let ours = Server::start(vec![], std::time::Duration::ZERO).await;
        let client = Client::new(&ours.url(), "k", Trust::Pin(ours.leaf_sha256), "test/1").unwrap();
        assert!(client.connect_any(vec![other.addr, ours.addr]).await.is_ok());
        // Bound but not listening: connections are refused, and no other test gets the port.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let closed = socket.local_addr().unwrap();
        for addrs in [vec![other.addr, closed], vec![closed, other.addr]] {
            let e = client.connect_any(addrs).await.unwrap_err();
            assert_eq!(e.code, code::TLS_UNTRUSTED, "{e}");
        }
        assert!(other.with(|s| s.requests.is_empty()));
    }

    /// An address that drops packets, or takes the connection and never answers, leaves the next one
    /// its time, whose certificate is the error if it isn't trusted.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn a_silent_address_leaves_the_next_to_try() {
        use crate::testkit::Server;
        let listen = || {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            socket
        };
        // Its connections wait in its queue.
        let silent = listen().listen(16).unwrap();
        // Its queue holds two connections; Linux drops the SYNs of others.
        let drops = listen().listen(1).unwrap();
        let mut queued = Vec::new();
        for _ in 0..2 {
            queued.push(TcpStream::connect(drops.local_addr().unwrap()).await.unwrap());
        }
        let closed = listen();
        let [silent, drops, closed] =
            [silent.local_addr(), drops.local_addr(), closed.local_addr()].map(Result::unwrap);
        let other = Server::start(vec![], Duration::ZERO).await;
        let ours = Server::start(vec![], Duration::ZERO).await;
        let mut client = Client::new(&ours.url(), "k", Trust::Pin(ours.leaf_sha256), "test/1").unwrap();
        client.timeouts.connect = Duration::from_secs(6);
        let code = async |addrs| client.connect_any(addrs).await.err().map(|e| e.code);
        let codes = tokio::join!(
            code(vec![silent, ours.addr]),
            code(vec![drops, ours.addr]),
            code(vec![closed, silent, ours.addr]),
            code(vec![silent, other.addr]),
            code(vec![other.addr, silent]),
        );
        let untrusted = || Some(code::TLS_UNTRUSTED.to_owned());
        assert_eq!(codes, (None, None, None, untrusted(), untrusted()));
    }

    #[test]
    fn each_address_has_a_share_of_the_time_left() {
        let start = tokio::time::Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let share = |now, left| (share_end(at(now), at(10_000), left) - at(now)).as_millis();
        assert_eq!(share(0, 1), 10_000, "a single one has it all");
        assert_eq!((share(0, 2), share(5_000, 1)), (5_000, 5_000));
        assert_eq!((share(0, 4), share(2_500, 3)), (2_500, 2_500));
        assert_eq!(share(1, 3), 3_333, "one refused at once: the rest have its time");
        // After a slow lookup: fewer addresses, each with enough time.
        assert_eq!((share(4_000, 4), share(9_000, 2)), (2_000, 1_000));
        assert_eq!(share(10_000, 1), 0);
    }

    #[test]
    fn a_malformed_path_is_refused_instead_of_replaced() {
        let client = Client::new("http://127.0.0.1", "k", Trust::Loopback, "test/1").unwrap();
        let refused = client
            .request(&Method::DELETE, "/group/a b", Extra::default())
            .unwrap_err();
        assert_eq!(refused.code, code::INVALID);
        assert!(
            client
                .request(&Method::DELETE, "/group/a", Extra::default())
                .is_ok()
        );
    }

    #[test]
    fn the_key_stays_out_of_debug_and_messages() {
        let k = ApiKey::new("s3cr3t-key").unwrap();
        assert!(!format!("{k:?}").contains("s3cr3t"));
        assert_eq!(ApiKey::new("").unwrap_err().code, code::NO_SECRET);
        assert_eq!(ApiKey::new("a\nb").unwrap_err().code, code::NO_SECRET);
        assert_eq!(
            endpoint("/proxy/network/api/s/default/stat/sta"),
            "/proxy/network/api/s/<site>/stat/sta"
        );
        assert_eq!(
            endpoint("/proxy/network/v2/api/site/default/network-members-groups"),
            "/proxy/network/v2/api/site/<site>/network-members-groups"
        );
        assert_eq!(
            endpoint("/proxy/network/api/self/sites"),
            "/proxy/network/api/self/sites"
        );
        assert_eq!(
            endpoint("/proxy/network/integration/v1/sites"),
            "/proxy/network/integration/v1/sites"
        );
        assert_eq!(
            endpoint(
                "/proxy/network/integration/v1/sites/550e8400-e29b-41d4-a716-446655440000/firewall/policies"
            ),
            "/proxy/network/integration/v1/sites/<site>/firewall/policies"
        );
    }

    #[test]
    fn decode_classifies_empty_and_html_replies_as_unavailable_and_bad_json_as_incompatible() {
        let reply = |body: &'static [u8]| Reply {
            status: StatusCode::OK,
            etag: None,
            body: Ok(Bytes::from_static(body)),
        };
        let path = "/proxy/network/api/s/default/stat/sta";

        for body in [
            b"".as_slice(),
            b"   \r\n\t ",
            b"\xEF\xBB\xBF\n",
            b"<!DOCTYPE html><html><body>Starting</body></html>",
            b"  <!doctype html >\n<html></html>",
            b"\xEF\xBB\xBF<html lang=\"en\"><body>UniFi OS</body></html>",
            b"<html><body>Starting</body></html>",
        ] {
            let err = decode::<serde_json::Value>(path, &reply(body)).unwrap_err();
            assert_eq!(err.code, code::UNREACHABLE, "{body:?}: {err}");
            assert!(err.detail.contains("Network application"), "{body:?}: {err}");
            assert!(!err.detail.contains("Starting"), "body must not leak: {err}");
        }

        // Malformed or truncated JSON and wrong schemas stay `incompatible`.
        for body in [
            b"{".as_slice(),
            b"not json",
            b"<xml><ok/></xml>",
            b"<htmlish>not html</htmlish>",
        ] {
            let err = decode::<serde_json::Value>(path, &reply(body)).unwrap_err();
            assert_eq!(err.code, code::INCOMPATIBLE, "{body:?}: {err}");
        }

        #[derive(Debug, serde::Deserialize)]
        struct Want {
            #[expect(dead_code, reason = "deserialization target in schema-mismatch test")]
            count: u32,
        }
        let err = decode::<Want>(path, &reply(br#"{"count":"nope"}"#)).unwrap_err();
        assert_eq!(err.code, code::INCOMPATIBLE, "{err}");
    }

    #[tokio::test]
    async fn connect_timeout_bounds_all_connection_stages_and_addresses() {
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();
        // Accept TCP connections then stall before completing the TLS handshake.
        let stall = |l: tokio::net::TcpListener| {
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((s, _)) = l.accept().await {
                    held.push(s);
                }
            })
        };
        let t1 = stall(l1);
        let t2 = stall(l2);
        let mut client = Client::new(&format!("https://{a1}"), "k", Trust::Loopback, "test/1").unwrap();
        client.timeouts.connect = Duration::from_millis(120);
        let start = tokio::time::Instant::now();
        let err = client.connect_any(vec![a1, a2]).await.unwrap_err();
        let elapsed = start.elapsed();
        t1.abort();
        t2.abort();
        assert_eq!(err.code, code::TIMEOUT, "{err}");
        assert!(
            elapsed < Duration::from_millis(320),
            "single connect budget exceeded across two stalled addresses: {elapsed:?}"
        );
    }

    async fn read_some(s: &tokio::net::TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            s.readable().await?;
            match s.try_read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                other => return other,
            }
        }
    }

    async fn write_bytes(s: &tokio::net::TcpStream, mut data: &[u8]) -> std::io::Result<()> {
        while !data.is_empty() {
            s.writable().await?;
            match s.try_write(data) {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum ReusedFault {
        DropMidBody,
        StallBeforeHeaders,
    }

    async fn handle_mock_conn(
        s: tokio::net::TcpStream,
        conn_no: usize,
        fault: ReusedFault,
        hits: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::Ordering;
        let mut req_no = 0usize;
        let mut buf = [0u8; 4096];
        while let Ok(n) = read_some(&s, &mut buf).await {
            if n == 0 {
                break;
            }
            req_no += 1;
            hits.fetch_add(1, Ordering::SeqCst);
            if conn_no == 1 && req_no == 2 {
                match fault {
                    ReusedFault::DropMidBody => {
                        let _ =
                            write_bytes(&s, b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"ok\"").await;
                    }
                    ReusedFault::StallBeforeHeaders => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
                break;
            }
            let body = br#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            if write_bytes(&s, resp.as_bytes()).await.is_err() || write_bytes(&s, body).await.is_err() {
                break;
            }
        }
    }

    async fn start_reused_fault_server(
        fault: ReusedFault,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            let mut conn_no = 0usize;
            while let Ok((s, _)) = listener.accept().await {
                conn_no += 1;
                tokio::spawn(handle_mock_conn(s, conn_no, fault, Arc::clone(&hits_bg)));
            }
        });
        (addr, hits, task)
    }

    #[tokio::test]
    async fn reused_get_lost_during_body_retries_once_and_write_never_retries() {
        use std::sync::atomic::Ordering;

        // GET on a reused connection dropped mid-body retries once on a fresh connection.
        let (addr, hits, task) = start_reused_fault_server(ReusedFault::DropMidBody).await;
        let client = Client::new(&format!("http://{addr}"), "k", Trust::Loopback, "test/1").unwrap();
        let first: serde_json::Value = client.get("/a", MAX_SMALL).await.unwrap();
        assert_eq!(first["ok"], true);
        let second: serde_json::Value = client.get("/b", MAX_SMALL).await.unwrap();
        assert_eq!(second["ok"], true);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "1 initial + 1 dropped reused + 1 fresh retry"
        );
        task.abort();

        // POST on a reused connection dropped mid-body must never retry automatically.
        let (addr, hits, task) = start_reused_fault_server(ReusedFault::DropMidBody).await;
        let client = Client::new(&format!("http://{addr}"), "k", Trust::Loopback, "test/1").unwrap();
        let _: serde_json::Value = client.get("/warm", MAX_SMALL).await.unwrap();
        let reply = client
            .call(
                Method::POST,
                "/write",
                Some(&serde_json::json!({"x": 1})),
                MAX_SMALL,
            )
            .await
            .unwrap();
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body.unwrap_err().code, code::UNREACHABLE);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "POST must not replay automatically"
        );
        task.abort();
    }

    /// A write is asked about again once there is a connection for it, a first or a new one.
    #[tokio::test]
    async fn a_write_called_off_while_connecting_is_not_sent() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (addr, hits, task) = start_reused_fault_server(ReusedFault::DropMidBody).await;
        let client = Client::new(&format!("http://{addr}"), "k", Trust::Loopback, "test/1").unwrap();
        let asked = AtomicUsize::new(0);
        // Yes before the connection, no after it.
        let once = || asked.fetch_add(1, Ordering::SeqCst) == 0;
        let sent = client
            .call_if(Method::DELETE, "/write", None, MAX_SMALL, &once)
            .await
            .unwrap();
        assert!(sent.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let sent = client
            .call_if(Method::DELETE, "/write", None, MAX_SMALL, &|| true)
            .await
            .unwrap();
        assert!(sent.is_some());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn reused_get_response_head_timeout_does_not_retry() {
        use std::sync::atomic::Ordering;

        let (addr, hits, stall_task) = start_reused_fault_server(ReusedFault::StallBeforeHeaders).await;
        let mut client = Client::new(&format!("http://{addr}"), "k", Trust::Loopback, "test/1").unwrap();
        client.timeouts.response = Duration::from_millis(120);
        let _: serde_json::Value = client.get("/warm", MAX_SMALL).await.unwrap();
        let err = client
            .get::<serde_json::Value>("/slow", MAX_SMALL)
            .await
            .unwrap_err();
        assert_eq!(err.code, code::TIMEOUT);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "response-head TIMEOUT on reused GET must not retry"
        );
        stall_task.abort();
    }

    #[test]
    fn parse_pin_sha256_accepts_64_hex_and_rejects_bad_input() {
        let pin = parse_pin_sha256(&"aB".repeat(32)).unwrap();
        assert_eq!(pin, [0xab; 32]);
        assert!(parse_pin_sha256("").is_err());
        assert!(parse_pin_sha256(&"a".repeat(63)).is_err());
        assert!(parse_pin_sha256(&"g".repeat(64)).is_err());
    }

    #[test]
    fn a_client_certificate_needs_https_and_an_unusable_one_is_never_quoted() {
        let made = rcgen::generate_simple_self_signed(vec!["ap".to_owned()]).unwrap();
        let (cert, key) = (made.cert.pem(), made.signing_key.serialize_pem());
        let new =
            |url: &str, pem: &str| Client::with_certificate(url, pem.as_bytes(), Trust::Loopback, "t/1");
        new("https://127.0.0.1", &format!("{cert}{key}")).unwrap();
        assert_eq!(
            new("http://127.0.0.1", &format!("{cert}{key}")).unwrap_err().code,
            code::INVALID
        );
        let other = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let broken = key.replace("-----END", "!!-----END");
        for pem in [
            String::new(),
            cert.clone(),
            key.clone(),
            format!("{cert}{other}"),
            format!("{cert}{broken}"),
        ] {
            let e = new("https://127.0.0.1", &pem).unwrap_err();
            assert_eq!(e.code, code::NO_SECRET);
            let secret = key.lines().nth(1).unwrap();
            assert!(!format!("{e} {e:?}").contains(secret));
        }
    }
}
