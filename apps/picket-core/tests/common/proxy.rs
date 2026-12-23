//! A forwarding proxy on loopback for route tests (#66): SOCKS5, HTTP CONNECT or HTTPS CONNECT.
//! It records each tunnel's destination as the client sent it (an address, or a name it
//! resolves to loopback itself), and goes offline with every tunnel it holds. One started with
//! [`Proxy::forwarding`] connects every tunnel to one address instead, whatever the client named:
//! a destination only it can reach.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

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
    /// Each tunnel's credentials: an HTTP(S) CONNECT's `Proxy-Authorization`, a SOCKS5
    /// username/password in the same Basic form (empty when none).
    auths: Arc<Mutex<Vec<String>>>,
    /// The credentials it requires in that form (HTTP 407, or SOCKS5 refusal otherwise), when
    /// set.
    pub require: Arc<Mutex<Option<String>>>,
    /// TCP connections accepted (a tunnel, or a check of the proxy itself).
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    stop: tokio_util::sync::CancellationToken,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        // Best effort: `offline` is the way to wait for it.
        self.stop.cancel();
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

/// The TLS name on an HTTPS proxy's certificate.
pub const PROXY_NAME: &str = "proxy.test";

impl Proxy {
    pub async fn start(kind: Kind) -> Self {
        Self::start_at(kind, "127.0.0.1:0".parse().unwrap()).await
    }

    /// At `addr` (a proxy brought back where it was).
    pub async fn start_at(kind: Kind, addr: SocketAddr) -> Self {
        Self::start_with(kind, addr, None).await
    }

    /// Connecting every tunnel to `to`, whatever destination the client sent.
    pub async fn forwarding(kind: Kind, to: SocketAddr) -> Self {
        Self::start_with(kind, "127.0.0.1:0".parse().unwrap(), Some(to)).await
    }

    async fn start_with(kind: Kind, addr: SocketAddr, forward: Option<SocketAddr>) -> Self {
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
        let listener = picket_proxy::testkit::ports::listen_keeping_port(addr).await;
        let addr = listener.local_addr().unwrap();
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let auths = Arc::new(Mutex::new(Vec::new()));
        let require: Arc<Mutex<Option<String>>> = Arc::default();
        let log = Arc::clone(&tunnels);
        let (auth_log, req) = (Arc::clone(&auths), Arc::clone(&require));
        let accepted: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let count = Arc::clone(&accepted);
        let stop = tokio_util::sync::CancellationToken::new();
        let stopping = stop.clone();
        let task = tokio::spawn(async move {
            let mut held = tokio::task::JoinSet::new();
            loop {
                let tcp = tokio::select! {
                    () = stopping.cancelled() => break,
                    accepted = listener.accept() => match accepted {
                        Ok((tcp, _)) => tcp,
                        Err(_) => break,
                    },
                };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (log, tls, auth_log, req) = (
                    Arc::clone(&log),
                    tls.clone(),
                    Arc::clone(&auth_log),
                    Arc::clone(&req),
                );
                held.spawn(async move {
                    match kind {
                        Kind::Socks5 => {
                            let mut s = tcp;
                            if let Some((to, dest)) = socks5(&mut s, &auth_log, &req).await {
                                log.lock().unwrap().push(dest);
                                relay(s, forward.unwrap_or(to)).await;
                            }
                        }
                        Kind::Http => {
                            let mut s = tcp;
                            if let Some((to, dest)) = connect(&mut s, &auth_log, &req).await {
                                log.lock().unwrap().push(dest);
                                relay(s, forward.unwrap_or(to)).await;
                            }
                        }
                        Kind::Https => {
                            let Ok(mut s) = tls.accept(tcp).await else { return };
                            if let Some((to, dest)) = connect(&mut s, &auth_log, &req).await {
                                log.lock().unwrap().push(dest);
                                relay(s, forward.unwrap_or(to)).await;
                            }
                        }
                    }
                });
            }
            // Offline: no new connection, and every tunnel it holds ended before `offline`
            // returns.
            drop(listener);
            held.shutdown().await;
        });
        Self {
            addr,
            pem: cert.pem(),
            tunnels,
            auths,
            require,
            accepted,
            stop,
            task: Mutex::new(Some(task)),
        }
    }

    /// TCP connections accepted so far.
    pub fn connections(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Requires `user` and `password` (HTTP 407, or a SOCKS5 refusal, otherwise).
    pub fn require_basic(&self, user: &str, password: &str) {
        *self.require.lock().unwrap() = Some(basic(user, password));
    }

    /// Each tunnel's credentials, as sent (empty when none).
    pub fn auths(&self) -> Vec<String> {
        self.auths.lock().unwrap().clone()
    }

    /// The destinations of the tunnels opened so far, as the client sent them.
    pub fn tunnels(&self) -> Vec<String> {
        self.tunnels.lock().unwrap().clone()
    }

    /// Stops accepting and ends every tunnel it holds, returning once all have ended.
    pub async fn offline(&self) {
        self.stop.cancel();
        let task = self.task.lock().unwrap().take();
        if let Some(t) = task {
            t.await.unwrap();
        }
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

/// The Basic `Proxy-Authorization` value for `user`:`password`.
pub fn basic(user: &str, password: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    auths: &Mutex<Vec<String>>,
    require: &Mutex<Option<String>>,
) -> Option<(SocketAddr, String)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).ok()?;
    let auth = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default();
    auths.lock().unwrap().push(auth.clone());
    let wanted = require.lock().unwrap().clone();
    if wanted.is_some_and(|w| w != auth) {
        s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .ok()?;
        return None;
    }
    let authority = head.strip_prefix("CONNECT ")?.split_once(' ')?.0.to_owned();
    let (host, port) = authority.rsplit_once(':')?;
    let to = target(host, port.parse().ok()?);
    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .ok()?;
    s.flush().await.ok()?;
    Some((to, authority))
}

async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    auths: &Mutex<Vec<String>>,
    require: &Mutex<Option<String>>,
) -> Option<(SocketAddr, String)> {
    let mut hello = [0; 2];
    s.read_exact(&mut hello).await.ok()?;
    let mut methods = vec![0; usize::from(hello[1])];
    s.read_exact(&mut methods).await.ok()?;
    // Username/password (RFC 1929) when offered, recorded in its Basic form.
    let auth = if methods.contains(&2) {
        s.write_all(&[5, 2]).await.ok()?;
        if s.read_u8().await.ok()? != 1 {
            return None;
        }
        let mut user = vec![0; usize::from(s.read_u8().await.ok()?)];
        s.read_exact(&mut user).await.ok()?;
        let mut password = vec![0; usize::from(s.read_u8().await.ok()?)];
        s.read_exact(&mut password).await.ok()?;
        basic(&String::from_utf8(user).ok()?, &String::from_utf8(password).ok()?)
    } else {
        s.write_all(&[5, 0]).await.ok()?;
        String::new()
    };
    auths.lock().unwrap().push(auth.clone());
    let wanted = require.lock().unwrap().clone();
    if wanted.is_some_and(|w| w != auth) {
        if methods.contains(&2) {
            s.write_all(&[1, 1]).await.ok()?;
        }
        return None;
    }
    if methods.contains(&2) {
        s.write_all(&[1, 0]).await.ok()?;
    }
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
