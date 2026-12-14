//! HTTPS to the UniFi console: one HTTP/1.1 connection at a time, the API key in `X-API-KEY`,
//! every call bounded in time and bytes.
//!
//! Trust is what the controller config says, never less: the leaf certificate's SHA-256
//! (`pin_sha256`, for a self-signed console certificate), or a private trust store, alone or
//! beside the Mozilla roots, or the Mozilla roots alone. A certificate it doesn't trust is
//! `tls_untrusted`, and nothing is sent.
//!
//! The API key never reaches a log, an error or `Debug`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;

use picket_api::unifi::{ControllerConfig, ControllerError};

/// The header the UniFi console reads the API key from.
const API_KEY_HEADER: &str = "x-api-key";
/// Most bytes of a reply to a write, or of an error reply.
pub const MAX_SMALL: u64 = 1 << 20;

/// Error codes ([`ControllerError::code`]).
pub mod code {
    pub const UNREACHABLE: &str = "unreachable";
    pub const TIMEOUT: &str = "timeout";
    pub const TLS_UNTRUSTED: &str = "tls_untrusted";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const FORBIDDEN: &str = "forbidden";
    pub const NOT_FOUND: &str = "not_found";
    pub const INCOMPATIBLE: &str = "incompatible";
    pub const TRUNCATED: &str = "truncated";
    /// Two lists of one read disagree (a change landed between them): read again.
    pub const INCONSISTENT: &str = "inconsistent";
    /// The controller lacks what the write needs (client groups, device tags).
    pub const UNSUPPORTED: &str = "unsupported";
    pub const NO_SECRET: &str = "no_secret";
    pub const WRITES_DISABLED: &str = "writes_disabled";
    pub const READ_ONLY: &str = "read_only";
    pub const INVALID: &str = "invalid";
    pub const MISMATCH: &str = "mismatch";
    /// A write that may or may not have reached the controller before the edge stopped.
    pub const INTERRUPTED: &str = "interrupted";
    /// Core didn't answer to confirm its grant right before a write: nothing was sent.
    pub const UNCONFIRMED: &str = "unconfirmed";
}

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

/// `https://<host>[:port]` checked: the host for the `Host` header and certificate, the port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub host: String,
    pub port: u16,
    /// `host[:port]` as the `Host` header carries it.
    pub authority: String,
}

impl Origin {
    /// Parses the controller URL: `https` only, no user info, query, fragment or path.
    pub fn parse(s: &str) -> Result<Self, ControllerError> {
        let bad = |why: &str| ControllerError::new(code::INVALID, format!("controller url: {why}"));
        let u = url::Url::parse(s.trim()).map_err(|_| bad("not a URL"))?;
        if u.scheme() != "https" {
            return Err(bad("must use https"));
        }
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
        let port = u.port().unwrap_or(443);
        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let authority = if port == 443 {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        };
        Ok(Self {
            host,
            port,
            authority,
        })
    }

    fn server_name(&self) -> Result<ServerName<'static>, ControllerError> {
        match self.host.parse::<std::net::IpAddr>() {
            Ok(ip) => Ok(ServerName::IpAddress(ip.into())),
            Err(_) => ServerName::try_from(self.host.clone())
                .map_err(|_| ControllerError::new(code::INVALID, "controller url: bad host name")),
        }
    }
}

/// Accepts exactly one leaf certificate: its DER's SHA-256. Handshake signatures are still
/// verified, so the peer holds that certificate's key.
#[derive(Debug)]
struct PinVerifier {
    want: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

/// SHA-256 of `b`, through picket-api's fingerprint helper (the one SHA-256 in reach).
pub fn sha256(b: &[u8]) -> [u8; 32] {
    picket_api::ids::parse_fingerprint(&picket_api::ids::fingerprint_spki(b)).unwrap_or_default()
}

/// 64 lowercase hex digits as bytes.
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

impl ServerCertVerifier for PinVerifier {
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
        if sha256(end_entity.as_ref()) == self.want {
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

/// The TLS config the controller config asks for: TLS 1.2 or 1.3, ALPN `http/1.1`.
pub fn tls_config(cfg: &ControllerConfig) -> Result<Arc<ClientConfig>, ControllerError> {
    let invalid = |m: String| ControllerError::new(code::INVALID, m);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| invalid(format!("TLS versions: {e}")))?;
    let mut c = match cfg.pin_sha256.as_deref() {
        Some(pin) => {
            if cfg.trust_store.is_some() || cfg.mozilla_roots {
                return Err(invalid(
                    "controller trust: a pin goes without a trust store or the Mozilla roots".into(),
                ));
            }
            let want = parse_hex32(pin)
                .ok_or_else(|| invalid("controller pin_sha256: not 64 lowercase hex digits".into()))?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinVerifier {
                    want,
                    algs: provider.signature_verification_algorithms,
                }))
                .with_no_client_auth()
        }
        None => {
            let roots = crate::dns::upstream::tls::roots(cfg.trust_store.as_deref(), cfg.mozilla_roots)
                .map_err(|e| invalid(format!("controller trust store: {}", crate::diag::cap_chain(&e))))?;
            builder.with_root_certificates(roots).with_no_client_auth()
        }
    };
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

/// The API key, kept out of `Debug`.
#[derive(Clone)]
pub struct ApiKey(HeaderValue);

impl ApiKey {
    pub fn new(value: &str) -> Result<Self, ControllerError> {
        let mut v = HeaderValue::from_str(value)
            .ok()
            .filter(|_| !value.is_empty() && value.len() <= 512)
            .ok_or_else(|| {
                ControllerError::new(code::NO_SECRET, "the API key isn't a usable header value")
            })?;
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
    pub body: Result<Bytes, ControllerError>,
}

/// A client for one controller. Used by one task at a time (the controller worker), so it holds
/// at most one connection.
pub struct ControllerClient {
    origin: Origin,
    key: ApiKey,
    tls: Arc<ClientConfig>,
    conn: tokio::sync::Mutex<Option<SendRequest<Full<Bytes>>>>,
    pub timeouts: Timeouts,
}

impl std::fmt::Debug for ControllerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerClient")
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

impl ControllerClient {
    pub fn new(cfg: &ControllerConfig, api_key: &str) -> Result<Self, ControllerError> {
        Ok(Self {
            origin: Origin::parse(&cfg.url)?,
            key: ApiKey::new(api_key)?,
            tls: tls_config(cfg)?,
            conn: tokio::sync::Mutex::new(None),
            timeouts: Timeouts::default(),
        })
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    async fn connect(&self) -> Result<SendRequest<Full<Bytes>>, ControllerError> {
        let t = self.timeouts.connect;
        let timeout = || ControllerError::new(code::TIMEOUT, "connecting to the controller timed out");
        let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
            t,
            tokio::net::lookup_host((self.origin.host.as_str(), self.origin.port)),
        )
        .await
        .map_err(|_| timeout())?
        .map_err(|e| ControllerError::new(code::UNREACHABLE, format!("resolving: {}", crate::diag::cap(e))))?
        .take(4)
        .collect();
        let mut last = ControllerError::new(code::UNREACHABLE, "no address for the controller");
        for a in addrs {
            match self.handshake(a).await {
                Ok(sender) => return Ok(sender),
                Err(e) if e.code == code::TLS_UNTRUSTED => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn handshake(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<SendRequest<Full<Bytes>>, ControllerError> {
        let t = self.timeouts.connect;
        let timeout = || ControllerError::new(code::TIMEOUT, "connecting to the controller timed out");
        let tcp = tokio::time::timeout(t, TcpStream::connect(addr))
            .await
            .map_err(|_| timeout())?
            .map_err(|e| ControllerError::new(code::UNREACHABLE, crate::diag::cap(e)))?;
        #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(
            t,
            tokio_rustls::TlsConnector::from(Arc::clone(&self.tls)).connect(self.origin.server_name()?, tcp),
        )
        .await
        .map_err(|_| timeout())?
        .map_err(|e| {
            if untrusted(&e) {
                ControllerError::new(code::TLS_UNTRUSTED, crate::diag::cap(e))
            } else {
                ControllerError::new(code::UNREACHABLE, crate::diag::cap(e))
            }
        })?;
        let (sender, conn) =
            tokio::time::timeout(t, hyper::client::conn::http1::handshake(TokioIo::new(tls)))
                .await
                .map_err(|_| timeout())?
                .map_err(|e| ControllerError::new(code::UNREACHABLE, crate::diag::cap(e)))?;
        tokio::spawn(async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "connection driver errors surface through the request"
            )]
            let _ = conn.await;
        });
        Ok(sender)
    }

    fn request(&self, method: &Method, path: &str, body: Option<&serde_json::Value>) -> Request<Full<Bytes>> {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, self.origin.authority.as_str())
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                format!("picket-edge/{}", picket_api::release_version()),
            )
            .header(API_KEY_HEADER, self.key.0.clone());
        let bytes = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(v).unwrap_or_default())
            }
            None => Bytes::new(),
        };
        b.body(Full::new(bytes))
            .unwrap_or_else(|_| Request::new(Full::new(Bytes::new())))
    }

    /// Sends one request and reads its reply, at most `max` bytes. A GET that fails on a reused
    /// connection is sent once more on a fresh one; a write never is (it may have been applied).
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        max: u64,
    ) -> Result<Reply, ControllerError> {
        let mut slot = self.conn.lock().await;
        let reused = slot.take().filter(|s| !s.is_closed() && s.is_ready());
        let retry = method == Method::GET;
        let resp = match reused {
            Some(mut s) => match tokio::time::timeout(
                self.timeouts.response,
                s.send_request(self.request(&method, path, body)),
            )
            .await
            {
                Ok(Ok(r)) => Some((r, s)),
                _ if retry => None,
                Ok(Err(e)) => return Err(ControllerError::new(code::UNREACHABLE, crate::diag::cap(e))),
                Err(_) => return Err(ControllerError::new(code::TIMEOUT, "no reply in time")),
            },
            None => None,
        };
        let (resp, sender) = match resp {
            Some(r) => r,
            None => {
                let mut s = self.connect().await?;
                match tokio::time::timeout(
                    self.timeouts.response,
                    s.send_request(self.request(&method, path, body)),
                )
                .await
                {
                    Ok(Ok(r)) => (r, s),
                    Ok(Err(e)) => return Err(ControllerError::new(code::UNREACHABLE, crate::diag::cap(e))),
                    Err(_) => return Err(ControllerError::new(code::TIMEOUT, "no reply in time")),
                }
            }
        };
        let status = resp.status();
        let limit = if status.is_success() { max } else { MAX_SMALL };
        let declared = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        if declared.is_some_and(|l| l > limit) {
            return Ok(Reply {
                status,
                body: Err(over(path, limit)),
            });
        }
        let body = crate::core_client::read_body(
            resp.into_body(),
            limit,
            self.timeouts.body_idle,
            self.timeouts.body_total,
        )
        .await
        .map_err(|e| match e {
            crate::core_client::ClientError::Invalid(_) => over(path, limit),
            e => ControllerError::new(code::TIMEOUT, crate::diag::cap(e)),
        });
        if body.is_ok() {
            *slot = Some(sender);
        }
        Ok(Reply { status, body })
    }

    /// GET `path` and decode a 200 reply as `T`, at most `max` bytes.
    pub async fn get<T: DeserializeOwned>(&self, path: &str, max: u64) -> Result<T, ControllerError> {
        let r = self.call(Method::GET, path, None, max).await?;
        decode(path, &r)
    }
}

fn over(path: &str, limit: u64) -> ControllerError {
    ControllerError::new(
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
        skip = seg == "s" || seg == "site";
        out.push(seg);
    }
    crate::diag::truncate(&out.join("/"), 96)
}

/// The error a non-2xx status means.
pub fn status_error(path: &str, s: StatusCode) -> ControllerError {
    let what = endpoint(path);
    match s {
        StatusCode::UNAUTHORIZED => {
            ControllerError::new(code::UNAUTHORIZED, format!("{what}: the API key was refused"))
        }
        StatusCode::FORBIDDEN => ControllerError::new(
            code::FORBIDDEN,
            format!("{what}: the key's role doesn't permit it"),
        ),
        StatusCode::NOT_FOUND => {
            ControllerError::new(code::NOT_FOUND, format!("{what}: not on this controller"))
        }
        s => ControllerError::new(format!("http_{}", s.as_u16()), what),
    }
}

/// Decodes a 2xx reply as `T`; anything else is its status's error, and a body that isn't `T`
/// is `incompatible`.
pub fn decode<T: DeserializeOwned>(path: &str, r: &Reply) -> Result<T, ControllerError> {
    if !r.status.is_success() {
        return Err(status_error(path, r.status));
    }
    serde_json::from_slice(r.body.as_ref().map_err(Clone::clone)?).map_err(|e| {
        ControllerError::new(
            code::INCOMPATIBLE,
            format!("{}: {}", endpoint(path), crate::convergence::json_error(&e)),
        )
    })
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
    fn pins_and_stores_are_exclusive() {
        let mut cfg = ControllerConfig {
            url: "https://unifi.lan".into(),
            pin_sha256: Some("ab".repeat(32)),
            ..Default::default()
        };
        assert!(tls_config(&cfg).is_ok());
        cfg.mozilla_roots = true;
        assert_eq!(tls_config(&cfg).unwrap_err().code, code::INVALID);
        cfg.mozilla_roots = false;
        cfg.pin_sha256 = Some("AB".repeat(32));
        assert_eq!(tls_config(&cfg).unwrap_err().code, code::INVALID);
        cfg.pin_sha256 = None;
        cfg.trust_store = Some("not a certificate".into());
        assert_eq!(tls_config(&cfg).unwrap_err().code, code::INVALID);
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
    }
}
