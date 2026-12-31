//! Stream connectors (decision record 0210): open a byte tunnel through a SOCKS5 or HTTP(S)
//! CONNECT proxy to one destination, or through an mTLS relay to its fixed origin
//! ([`crate::MtlsTunnel`]), for DNS transports (DoT and DoH to an upstream's configured
//! IP) and for HTTP clients that dial their own connections (the edge's lookup HTTP client, to a
//! destination name the proxy resolves).
//!
//! - The proxy is dialed at its numeric address, so reaching it never needs a resolver.
//! - An HTTPS proxy's own certificate is checked with the [`ProxyTls`] the caller builds from the
//!   proxy's trust store (or the public roots) and its TLS name or IP. The destination's TLS runs
//!   inside the tunnel with its own name and trust store: neither vouches for the other hop.
//! - The HTTP CONNECT reply head is bounded ([`MAX_RESPONSE_HEAD`]) and read without consuming a
//!   byte past its end, so nothing the destination sends first is lost.
//! - The caller's deadline bounds the whole handshake. A failure is a [`ProxyError`] that says
//!   which hop failed: there is never a direct fallback.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::{fmt, str};

use base64::{Engine, engine::general_purpose::STANDARD};
use picket_api::edge_config::{Proxy, ProxyProtocol};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::{Credentials, MtlsTunnel, Socks5};

/// The longest HTTP CONNECT reply head read (status line and headers): a proxy that sends more
/// is refused rather than buffered.
pub const MAX_RESPONSE_HEAD: usize = 8 * 1024;
/// The longest destination name sent to a proxy (a DNS name's text form; SOCKS5's limit is 255).
pub const MAX_DESTINATION_NAME: usize = 253;

/// Where a tunnel goes: a DNS upstream's configured address, or a name the proxy resolves (the
/// lookup HTTP client never looks a proxied destination up itself).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination<'a> {
    Address(SocketAddr),
    Name { host: &'a str, port: u16 },
}

impl From<SocketAddr> for Destination<'_> {
    fn from(address: SocketAddr) -> Self {
        Self::Address(address)
    }
}

impl Destination<'_> {
    pub fn port(&self) -> u16 {
        match self {
            Self::Address(a) => a.port(),
            Self::Name { port, .. } => *port,
        }
    }

    /// `host:port` as CONNECT and `Host` take it (an IPv6 address in brackets). A name must be a
    /// DNS name's ASCII form (letters, digits, `-`, `_` and `.`), never an address or URL syntax.
    fn authority(&self) -> Result<String, ProxyError> {
        match self {
            Self::Address(a) => Ok(a.to_string()),
            Self::Name { host, port } => {
                check_name(host)?;
                Ok(format!("{host}:{port}"))
            }
        }
    }
}

pub(crate) fn check_name(host: &str) -> Result<(), ProxyError> {
    let valid = !host.is_empty()
        && host.len() <= MAX_DESTINATION_NAME
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && host.parse::<IpAddr>().is_err();
    if valid {
        Ok(())
    } else {
        Err(ProxyError::Destination(
            "the destination must be a DNS name of at most 253 ASCII bytes, or an address".into(),
        ))
    }
}

/// Why a tunnel couldn't be opened. Each variant names the hop that failed, so a location that
/// can't reach a proxy reports the proxy ([`ProxyError::proxy_unreachable`]), not its consumers.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The proxy's own address didn't accept a TCP connection.
    #[error("connecting to proxy {proxy}: {source}")]
    Unreachable {
        proxy: SocketAddr,
        #[source]
        source: io::Error,
    },
    /// The TLS handshake with an HTTPS proxy or an mTLS relay failed: its certificate isn't
    /// trusted for its TLS name or IP, it doesn't speak TLS (1.3, for a relay), or a relay
    /// refused the client certificate.
    #[error("TLS to proxy {proxy}: {detail}")]
    ProxyTls { proxy: SocketAddr, detail: String },
    /// The proxy refused the configured credentials, or wants some when none are configured.
    #[error("proxy authentication: {0}")]
    Authentication(String),
    /// The proxy refused to open a tunnel to the destination's port (its policy: many HTTP
    /// proxies allow CONNECT only to port 443).
    #[error("the proxy refused the destination port {port}: {detail}")]
    DestinationRefused { port: u16, detail: String },
    /// The proxy accepted the request but couldn't reach the destination.
    #[error("the proxy could not reach the destination: {0}")]
    DestinationFailed(String),
    /// The destination can't be sent to a proxy (not a DNS name or address, or too long).
    #[error("{0}")]
    Destination(String),
    /// The proxy's reply isn't the protocol (a malformed or oversized reply, or the connection
    /// closed mid-handshake).
    #[error("proxy protocol: {0}")]
    Protocol(String),
    /// A proxy that was reached (TCP, and an HTTPS proxy's TLS) didn't finish the CONNECT or
    /// SOCKS5 exchange by the caller's deadline: it answered, so it isn't unreachable.
    #[error("proxy handshake timed out")]
    Timeout,
}

impl ProxyError {
    /// The proxy itself couldn't be reached from here (TCP or its TLS failed): the failure a
    /// location reports as "proxy unreachable" (#66), rather than as its consumers' failures.
    pub fn proxy_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable { .. } | Self::ProxyTls { .. })
    }

    pub(crate) fn io(e: io::Error) -> Self {
        Self::Protocol(format!(
            "connection to the proxy failed during the handshake: {e}"
        ))
    }
}

/// An open tunnel: the stream to the proxy, plain or inside the HTTPS proxy's TLS, after the
/// handshake, or the session with an mTLS relay. Bytes written go to the destination.
pub enum Tunnel {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Relay(Box<crate::relay::Relayed>),
}

impl Tunnel {
    /// Has `f` hear whether the proxy took this tunnel, when that is known only at its first read:
    /// an mTLS relay may refuse the client certificate after the TLS 1.3 handshake, so its
    /// refusal arrives as an alert on the first read ([`ProxyError::ProxyTls`]); any other first
    /// read (bytes, the end, another error) shows it reached. `Err(f)` for any other tunnel, which
    /// [`StreamRoute::connect`]'s result already settles.
    pub fn on_first_read<F>(&mut self, f: F) -> Result<(), F>
    where
        F: FnOnce(Result<(), &ProxyError>) + Send + Sync + 'static,
    {
        match self {
            Self::Relay(r) => {
                r.on_first_read(Box::new(f));
                Ok(())
            }
            _ => Err(f),
        }
    }
}

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain(_) => "Tunnel::Plain",
            Self::Tls(_) => "Tunnel::Tls",
            Self::Relay(_) => "Tunnel::Relay",
        })
    }
}

impl From<TcpStream> for Tunnel {
    fn from(tcp: TcpStream) -> Self {
        Self::Plain(tcp)
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Relay(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Relay(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::Relay(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
            Self::Relay(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Relay(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Relay(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The TLS hop to an HTTPS proxy: its certificate's DNS name, if configured (else the IP
/// [`HttpConnect`] dials is verified), and the roots of the proxy's own trust store (or the public
/// roots). The client config is built here, so the proxy hop always verifies the proxy's
/// certificate against those roots and never presents a client certificate. ALPN is always
/// `http/1.1`: CONNECT is an HTTP/1.1 request.
#[derive(Clone)]
pub struct ProxyTls {
    name: Option<ServerName<'static>>,
    config: Arc<ClientConfig>,
}

impl fmt::Debug for ProxyTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyTls")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl ProxyTls {
    /// `tls_name`: the DNS name on the proxy's certificate (sent as SNI, never looked up); `None`
    /// to verify the IP the proxy is dialed at. `roots`: what vouches for the proxy's certificate.
    pub fn new(tls_name: Option<&str>, roots: rustls::RootCertStore) -> anyhow::Result<Self> {
        let name = match tls_name {
            Some(n) => {
                anyhow::ensure!(
                    n.parse::<IpAddr>().is_err(),
                    "an HTTPS proxy's TLS name must be a DNS name; omit it to verify the address"
                );
                Some(ServerName::DnsName(rustls_pki_types::DnsName::try_from(
                    n.to_owned(),
                )?))
            }
            None => None,
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            name,
            config: Arc::new(config),
        })
    }
}

/// An HTTP or HTTPS proxy reached at a numeric address: `CONNECT host:port` with a matching
/// `Host` and Basic `Proxy-Authorization` when configured. Resolved credentials live only in
/// memory and never appear in `Debug`.
#[derive(Clone)]
pub struct HttpConnect {
    address: SocketAddr,
    tls: Option<ProxyTls>,
    authorization: Option<String>,
}

impl fmt::Debug for HttpConnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConnect")
            .field("address", &self.address)
            .field("tls", &self.tls)
            .field("authenticated", &self.authorization.is_some())
            .finish()
    }
}

/// Validate Basic proxy credentials (decision record 0210: 1–255 UTF-8 bytes each, no colon in
/// the username, no control characters) and encode them.
pub fn basic_credentials((user, password): (String, String)) -> anyhow::Result<String> {
    anyhow::ensure!(
        (1..=255).contains(&user.len()) && (1..=255).contains(&password.len()),
        "proxy username and password must each contain 1 to 255 bytes"
    );
    anyhow::ensure!(
        !user.contains(':') && !user.chars().any(char::is_control),
        "Basic proxy username contains a colon or control character"
    );
    anyhow::ensure!(
        !password.chars().any(char::is_control),
        "Basic proxy password contains a control character"
    );
    Ok(format!("Basic {}", STANDARD.encode(format!("{user}:{password}"))))
}

impl HttpConnect {
    /// `tls`: `Some` for an HTTPS proxy.
    pub fn new(
        address: SocketAddr,
        tls: Option<ProxyTls>,
        credentials: Option<(String, String)>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            address,
            tls,
            authorization: credentials.map(basic_credentials).transpose()?,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Open a tunnel to `destination`, the whole handshake bounded by `deadline`.
    pub async fn connect(
        &self,
        destination: Destination<'_>,
        deadline: impl Into<Instant>,
    ) -> Result<Tunnel, ProxyError> {
        let deadline = deadline.into();
        let authority = destination.authority()?;
        // Each phase's timeout is that phase's failure: TCP and the proxy's own TLS are the
        // proxy (unreachable, as [`HttpConnect::reach`] finds it), the CONNECT exchange after
        // them a proxy that answered and didn't open the tunnel in time.
        let tcp = dial(self.address, deadline).await?;
        let mut stream = match &self.tls {
            None => Tunnel::Plain(tcp),
            Some(tls) => Tunnel::Tls(Box::new(self.tls_handshake(tls, tcp, deadline).await?)),
        };
        let exchange = async {
            let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
            if let Some(auth) = &self.authorization {
                request.push_str("Proxy-Authorization: ");
                request.push_str(auth);
                request.push_str("\r\n");
            }
            request.push_str("\r\n");
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(ProxyError::io)?;
            stream.flush().await.map_err(ProxyError::io)?;
            // Informational replies (`103 Early Hints`) come before the final one.
            for _ in 0..=MAX_INFORMATIONAL {
                let head = read_head(&mut stream).await?;
                if check_reply(&head, destination.port(), self.authorization.is_some())? == Reply::Tunnel {
                    return Ok(());
                }
            }
            Err(ProxyError::Protocol(format!(
                "more than {MAX_INFORMATIONAL} informational CONNECT replies"
            )))
        };
        tokio::time::timeout_at(deadline, exchange)
            .await
            .map_err(|_| ProxyError::Timeout)??;
        Ok(stream)
    }

    /// The HTTPS proxy's TLS handshake by `deadline`, checked against its trust.
    async fn tls_handshake(
        &self,
        tls: &ProxyTls,
        tcp: TcpStream,
        deadline: Instant,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ProxyError> {
        tls_handshake(&tls.config, tls.name.clone(), self.address, tcp, deadline).await
    }
}

/// The TLS handshake with the proxy at `proxy` by `deadline`, its certificate checked for `name`
/// (else its IP, and no SNI is sent): a failure or a timeout is the proxy itself
/// ([`ProxyError::ProxyTls`]).
pub(crate) async fn tls_handshake(
    config: &Arc<ClientConfig>,
    name: Option<ServerName<'static>>,
    proxy: SocketAddr,
    tcp: TcpStream,
    deadline: Instant,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ProxyError> {
    let name = name.unwrap_or_else(|| ServerName::IpAddress(proxy.ip().into()));
    let handshake = tokio_rustls::TlsConnector::from(Arc::clone(config)).connect(name, tcp);
    match tokio::time::timeout_at(deadline, handshake).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(ProxyError::ProxyTls {
            proxy,
            detail: e.to_string(),
        }),
        Err(_) => Err(ProxyError::ProxyTls {
            proxy,
            detail: "the TLS handshake timed out".into(),
        }),
    }
}

impl HttpConnect {
    /// Whether the proxy itself can be reached by `deadline`: TCP to its address and, for an
    /// HTTPS proxy, its TLS handshake checked against its trust. No CONNECT is sent.
    pub async fn reach(&self, deadline: impl Into<Instant>) -> Result<(), ProxyError> {
        let deadline = deadline.into();
        let tcp = dial(self.address, deadline).await?;
        if let Some(tls) = &self.tls {
            self.tls_handshake(tls, tcp, deadline).await?;
        }
        Ok(())
    }
}

/// TCP to the proxy's own address by `deadline`: a timeout here is the proxy being unreachable.
pub(crate) async fn dial(proxy: SocketAddr, deadline: Instant) -> Result<TcpStream, ProxyError> {
    let tcp = match tokio::time::timeout_at(deadline, TcpStream::connect(proxy)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(source)) => return Err(ProxyError::Unreachable { proxy, source }),
        Err(_) => {
            return Err(ProxyError::Unreachable {
                proxy,
                source: io::ErrorKind::TimedOut.into(),
            });
        }
    };
    #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// Read the reply head through its blank line and not a byte further: each read asks for no
/// more than the bytes that could complete `\r\n\r\n` from what has arrived.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, ProxyError> {
    const END: &[u8] = b"\r\n\r\n";
    let mut head = Vec::with_capacity(128);
    loop {
        // The longest end of `head` that begins `END`: at least `END.len() - matched` more
        // bytes are needed before the head can end.
        let matched = (1..END.len())
            .rev()
            .find(|&k| head.ends_with(&END[..k]))
            .unwrap_or(0);
        let want = END.len() - matched;
        if head.len() + want > MAX_RESPONSE_HEAD {
            return Err(ProxyError::Protocol(format!(
                "the CONNECT reply head exceeds {MAX_RESPONSE_HEAD} bytes"
            )));
        }
        let start = head.len();
        head.resize(start + want, 0);
        let n = stream.read(&mut head[start..]).await.map_err(ProxyError::io)?;
        head.truncate(start + n);
        if n == 0 {
            return Err(ProxyError::Protocol(
                "the proxy closed the connection before finishing its CONNECT reply".into(),
            ));
        }
        if head.ends_with(END) {
            return Ok(head);
        }
    }
}

/// What a CONNECT reply head says ([`check_reply`]).
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    /// A 2xx: the tunnel is open.
    Tunnel,
    /// A 1xx other than 101 (`100 Continue`, `103 Early Hints`): the final reply follows.
    Informational,
}

/// The most informational replies read before the final one.
const MAX_INFORMATIONAL: usize = 4;

/// A 2xx status is a tunnel (RFC 9110 §9.3.6; its headers and any length are ignored), and a 1xx
/// other than 101 precedes the final reply. 407 is authentication; another 4xx is the proxy
/// refusing the destination (its port, typically); 5xx is the proxy failing to reach it. The
/// version and code are read as ASCII; the reason phrase, which may be any bytes, is never
/// read: the proxy received the credentials, so no text it sends is part of an error.
fn check_reply(head: &[u8], port: u16, authenticated: bool) -> Result<Reply, ProxyError> {
    // Fixed text: the proxy received the credentials, so nothing it sends back is repeated.
    let malformed = || ProxyError::Protocol("malformed CONNECT reply status line".into());
    // The status line ends at the first CRLF; a bare CR or LF inside it is malformed.
    let end = head.windows(2).position(|w| w == b"\r\n").ok_or_else(malformed)?;
    let line = &head[..end];
    if line.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Err(malformed());
    }
    let (version, rest) = match line.iter().position(|&b| b == b' ') {
        Some(i) => (&line[..i], &line[i + 1..]),
        None => return Err(malformed()),
    };
    if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1") {
        return Err(malformed());
    }
    let code = match rest.get(3) {
        None => rest,
        Some(b' ') => &rest[..3],
        Some(_) => return Err(malformed()),
    };
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return Err(malformed());
    }
    let status = code.iter().fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
    let detail = || format!("HTTP {status}");
    match status {
        200..=299 => Ok(Reply::Tunnel),
        101 => Err(ProxyError::Protocol(
            "the proxy switched protocols instead of opening the tunnel".into(),
        )),
        100..=199 => Ok(Reply::Informational),
        407 if authenticated => Err(ProxyError::Authentication(
            "the proxy refused the configured credentials (HTTP 407)".into(),
        )),
        407 => Err(ProxyError::Authentication(
            "the proxy requires credentials and none are configured (HTTP 407)".into(),
        )),
        400..=499 => Err(ProxyError::DestinationRefused {
            port,
            detail: detail(),
        }),
        500..=599 => Err(ProxyError::DestinationFailed(detail())),
        _ => Err(ProxyError::Protocol(format!(
            "unexpected CONNECT reply {}",
            detail()
        ))),
    }
}

/// A configured stream route: how a DNS transport or the edge's lookup HTTP client reaches its
/// destination through a named proxy.
#[derive(Clone, Debug)]
pub enum StreamRoute {
    Socks5(Socks5),
    Connect(HttpConnect),
    /// The relay's fixed origin, whatever the destination: the destination's own TLS inside the
    /// tunnel checks that the origin is the one meant.
    Mtls(crate::MtlsTunnel),
}

impl StreamRoute {
    /// The route through `proxy` with its `credentials`, which the caller has read: the fields of
    /// `proxy` that name secrets aren't looked at. An HTTPS proxy's or a relay's own certificate is
    /// checked against the proxy's trust store.
    pub fn of(proxy: &Proxy, credentials: Option<Credentials>) -> anyhow::Result<Self> {
        let name = proxy.tls_server_name.as_deref();
        let roots = || {
            picket_api::roots::store(
                proxy.trust_store.as_deref(),
                proxy.mozilla_roots,
                &[],
                "the proxy's trust store",
            )
        };
        let basic = credentials.clone().and_then(Credentials::basic);
        Ok(match proxy.protocol {
            ProxyProtocol::Socks5 => Self::Socks5(Socks5::new(proxy.address, basic)?),
            ProxyProtocol::Http => Self::Connect(HttpConnect::new(proxy.address, None, basic)?),
            ProxyProtocol::Https => {
                let tls = ProxyTls::new(name, roots()?)?;
                Self::Connect(HttpConnect::new(proxy.address, Some(tls), basic)?)
            }
            ProxyProtocol::MtlsTunnel => {
                let (Some(certificate), Some(Credentials::ClientKey(key))) =
                    (&proxy.client_certificate, credentials)
                else {
                    anyhow::bail!("an mTLS relay needs its client certificate and key");
                };
                Self::Mtls(MtlsTunnel::new(proxy.address, name, roots()?, certificate, &key)?)
            }
        })
    }

    /// The proxy's own address.
    pub fn proxy_address(&self) -> SocketAddr {
        match self {
            Self::Socks5(s) => s.address(),
            Self::Connect(c) => c.address(),
            Self::Mtls(m) => m.address(),
        }
    }

    /// Open a tunnel to `destination`, the whole handshake bounded by `deadline`.
    pub async fn connect(
        &self,
        destination: Destination<'_>,
        deadline: impl Into<Instant>,
    ) -> Result<Tunnel, ProxyError> {
        match self {
            Self::Socks5(s) => s.connect(destination, deadline).await.map(Tunnel::Plain),
            Self::Connect(c) => c.connect(destination, deadline).await,
            Self::Mtls(m) => m.connect(deadline).await,
        }
    }

    /// Whether the proxy itself can be reached (TCP, and an HTTPS proxy's or a relay's TLS),
    /// without asking it for a tunnel: how a consumer whose client hides the hop that failed (an HTTP client's
    /// connect error) tells a proxy it can't reach from a destination that failed.
    pub async fn reach(&self, deadline: impl Into<Instant>) -> Result<(), ProxyError> {
        match self {
            Self::Socks5(s) => dial(s.address(), deadline.into()).await.map(drop),
            Self::Connect(c) => c.reach(deadline).await,
            Self::Mtls(m) => m.reach(deadline).await,
        }
    }
}

#[cfg(test)]
mod tests;
