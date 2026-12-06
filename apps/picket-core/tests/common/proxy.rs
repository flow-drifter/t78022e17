//! A forwarding proxy on loopback for route tests (#66): SOCKS5, HTTP CONNECT or HTTPS CONNECT.
//! It records each tunnel's destination as the client sent it (an address, or a name it
//! resolves to loopback itself), and goes offline with every tunnel it holds.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Socks5,
    Http,
    Https,
}

pub struct Proxy {
    pub addr: SocketAddr,
    /// HTTPS: its certificate (PEM) for the proxy's trust store, for `PROXY_NAME`.
    pub pem: String,
    tunnels: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

/// The TLS name on an HTTPS proxy's certificate.
pub const PROXY_NAME: &str = "proxy.test";

impl Proxy {
    pub async fn start(kind: Kind) -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec![PROXY_NAME.to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&tunnels);
        let task = tokio::spawn(async move {
            // Dropped with the task: every tunnel ends when the proxy goes offline.
            let mut held = tokio::task::JoinSet::new();
            while let Ok((tcp, _)) = listener.accept().await {
                let (log, tls) = (Arc::clone(&log), tls.clone());
                held.spawn(async move {
                    match kind {
                        Kind::Socks5 => {
                            let mut s = tcp;
                            if let Some((to, dest)) = socks5(&mut s).await {
                                log.lock().unwrap().push(dest);
                                relay(s, to).await;
                            }
                        }
                        Kind::Http => {
                            let mut s = tcp;
                            if let Some((to, dest)) = connect(&mut s).await {
                                log.lock().unwrap().push(dest);
                                relay(s, to).await;
                            }
                        }
                        Kind::Https => {
                            let Ok(mut s) = tls.accept(tcp).await else { return };
                            if let Some((to, dest)) = connect(&mut s).await {
                                log.lock().unwrap().push(dest);
                                relay(s, to).await;
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            pem: cert.pem(),
            tunnels,
            task,
        }
    }

    /// The destinations of the tunnels opened so far, as the client sent them.
    pub fn tunnels(&self) -> Vec<String> {
        self.tunnels.lock().unwrap().clone()
    }

    /// Stops accepting and drops every tunnel it holds.
    pub fn offline(&self) {
        self.task.abort();
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A destination as the client sent it, connected to: an address as is, a name at loopback.
fn target(host: &str, port: u16) -> SocketAddr {
    match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

async fn relay<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, to: SocketAddr) {
    let Ok(mut up) = TcpStream::connect(to).await else {
        return;
    };
    #[expect(clippy::let_underscore_must_use, reason = "test relay")]
    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
}

async fn connect<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Option<(SocketAddr, String)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).ok()?;
    let authority = head.strip_prefix("CONNECT ")?.split_once(' ')?.0.to_owned();
    let (host, port) = authority.rsplit_once(':')?;
    let to = target(host, port.parse().ok()?);
    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .ok()?;
    s.flush().await.ok()?;
    Some((to, authority))
}

async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Option<(SocketAddr, String)> {
    let mut hello = [0; 3];
    s.read_exact(&mut hello).await.ok()?;
    s.write_all(&[5, 0]).await.ok()?;
    let mut req = [0; 4];
    s.read_exact(&mut req).await.ok()?;
    let host = match req[3] {
        1 => {
            let mut b = [0; 4];
            s.read_exact(&mut b).await.ok()?;
            std::net::IpAddr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            s.read_exact(&mut b).await.ok()?;
            format!("[{}]", std::net::IpAddr::from(b))
        }
        3 => {
            let n = s.read_u8().await.ok()?;
            let mut b = vec![0; usize::from(n)];
            s.read_exact(&mut b).await.ok()?;
            String::from_utf8(b).ok()?
        }
        _ => return None,
    };
    let port = s.read_u16().await.ok()?;
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
    Some((target(&host, port), format!("{host}:{port}")))
}
