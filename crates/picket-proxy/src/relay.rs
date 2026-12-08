//! An mTLS relay (`mtls_tunnel`, #327; decision record 0210): a TLS server that requires a client
//! certificate and forwards every authenticated connection to one fixed origin. It speaks no
//! proxy protocol: once the outer handshake completes, the stream is the connection to the
//! origin, so the destination is never sent and never looked up here.
//!
//! - The relay is dialed at its numeric address. Its certificate is checked against the relay's
//!   own trust store and its TLS name (sent as SNI), or its IP without one (no SNI is sent). The
//!   client certificate is presented to the relay only, never to the destination inside.
//! - TLS 1.3 only. A relay may refuse the client certificate after the handshake: its alert
//!   arrives on the first read, and is reported as the relay's ([`ProxyError::ProxyTls`]), never
//!   as the destination's ([`Tunnel::on_first_read`]).
//! - The destination's own TLS runs inside, with its own name and trust store: a consumer routed
//!   to an origin the relay doesn't serve fails that check. Nothing falls back to a direct
//!   connection.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::{fmt, str};

use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, TrustAnchor};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::stream::{ProxyError, Tunnel, dial, tls_handshake};

/// A relay as its consumers reach it: its address, the TLS identity and roots its certificate is
/// checked against, and the client certificate and key it is shown. The key lives only in
/// memory and never appears in `Debug`.
#[derive(Clone)]
pub struct MtlsTunnel {
    address: SocketAddr,
    name: Option<ServerName<'static>>,
    config: Arc<ClientConfig>,
    /// What `config` was built from, so two relays compare as their definitions and keys.
    built_from: Arc<(Vec<TrustAnchor<'static>>, String, String)>,
}

impl fmt::Debug for MtlsTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsTunnel")
            .field("address", &self.address)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl PartialEq for MtlsTunnel {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.name == other.name && self.built_from == other.built_from
    }
}

impl Eq for MtlsTunnel {}

impl MtlsTunnel {
    /// `tls_name`: the DNS name on the relay's certificate (sent as SNI, never looked up); `None`
    /// to verify the IP it is dialed at. `roots`: what vouches for the relay's certificate.
    /// `certificate`: the PEM chain shown to the relay; `key`: its PEM private key, its line
    /// breaks optional ([`private_key`]).
    pub fn new(
        address: SocketAddr,
        tls_name: Option<&str>,
        roots: rustls::RootCertStore,
        certificate: &str,
        key: &str,
    ) -> anyhow::Result<Self> {
        let name = match tls_name {
            Some(n) => {
                anyhow::ensure!(
                    n.parse::<std::net::IpAddr>().is_err(),
                    "a relay's TLS name must be a DNS name; omit it to verify the address"
                );
                Some(ServerName::DnsName(rustls_pki_types::DnsName::try_from(
                    n.to_owned(),
                )?))
            }
            None => None,
        };
        let chain = certificate_chain(certificate)?;
        let anchors = roots.roots.clone();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, private_key(key)?)
            .map_err(|e| anyhow::anyhow!("the client certificate and key: {e}"))?;
        Ok(Self {
            address,
            name,
            config: Arc::new(config),
            built_from: Arc::new((anchors, certificate.to_owned(), key.to_owned())),
        })
    }

    /// The relay's own address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Open a session with the relay by `deadline`: TCP, then the TLS handshake with the client
    /// certificate. The relay forwards it to its origin, whatever the caller meant to reach.
    pub async fn connect(&self, deadline: impl Into<Instant>) -> Result<Tunnel, ProxyError> {
        let deadline = deadline.into();
        let tcp = dial(self.address, deadline).await?;
        let tls = tls_handshake(&self.config, self.name.clone(), self.address, tcp, deadline).await?;
        Ok(Tunnel::Relay(Box::new(Relayed {
            tls,
            relay: self.address,
            first_read: None,
        })))
    }

    /// Whether the relay can be reached and takes the client certificate, by `deadline`. The
    /// relay may refuse the certificate after the handshake, so this waits for its first word:
    /// an alert is a refusal; the origin speaks only after the client, so silence until
    /// `deadline` (or the relay closing, or the origin's bytes) shows it took the certificate.
    pub async fn reach(&self, deadline: impl Into<Instant>) -> Result<(), ProxyError> {
        let deadline = deadline.into();
        let mut tunnel = self.connect(deadline).await?;
        match tokio::time::timeout_at(deadline, tunnel.read(&mut [0; 1])).await {
            Ok(Err(e)) => match e.into_inner().map(|e| e.downcast::<ProxyError>()) {
                Some(Ok(refused)) => Err(*refused),
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }
}

/// The PEM certificate chain shown to the relay: at least one certificate.
fn certificate_chain(pem: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("the client certificate: {e}"))?;
    anyhow::ensure!(
        !chain.is_empty(),
        "the client certificate holds no PEM certificate"
    );
    Ok(chain)
}

/// A PEM private key (PKCS #8, PKCS #1 or SEC1). A single-line field (a password input) drops a
/// PEM's line breaks, so text whose lines were joined, or turned into spaces, is read too. Errors
/// never quote the key.
pub fn private_key(pem: &str) -> anyhow::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .ok()
        .or_else(|| PrivateKeyDer::from_pem_slice(rewrap(pem)?.as_bytes()).ok())
        .ok_or_else(|| anyhow::anyhow!("the client key is not a PEM private key"))
}

/// `pem` with its line breaks put back: the `-----BEGIN <label>-----` line, the base64 body without
/// whitespace in lines of 64, and the `-----END <label>-----` line.
fn rewrap(pem: &str) -> Option<String> {
    let rest = pem.trim().strip_prefix("-----BEGIN ")?;
    let (label, rest) = rest.split_once("-----")?;
    let (body, end) = rest.split_once("-----END ")?;
    if end.trim_end() != format!("{label}-----") {
        return None;
    }
    let body: String = body.split_whitespace().collect();
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| str::from_utf8(c).unwrap_or_default())
        .collect();
    Some(format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    ))
}

/// Hears whether the relay took the tunnel ([`Tunnel::on_first_read`]).
type FirstRead = Box<dyn FnOnce(Result<(), &ProxyError>) + Send + Sync>;

/// A session with an mTLS relay ([`Tunnel::Relay`]). An error of its TLS is the relay's hop: it
/// reads as an [`io::Error`] holding [`ProxyError::ProxyTls`].
pub struct Relayed {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    relay: SocketAddr,
    first_read: Option<FirstRead>,
}

impl Relayed {
    pub(crate) fn on_first_read(&mut self, f: FirstRead) {
        self.first_read = Some(f);
    }

    fn settle(&mut self, outcome: Result<(), &ProxyError>) {
        if let Some(f) = self.first_read.take() {
            f(outcome);
        }
    }
}

impl AsyncRead for Relayed {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match Pin::new(&mut me.tls).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            // rustls reports what the relay's TLS refused (an alert) as invalid data.
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                let refused = ProxyError::ProxyTls {
                    proxy: me.relay,
                    detail: e.to_string(),
                };
                me.settle(Err(&refused));
                Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, refused)))
            }
            Poll::Ready(done) => {
                me.settle(Ok(()));
                Poll::Ready(done)
            }
        }
    }
}

impl AsyncWrite for Relayed {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tls).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tls).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tls.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
