//! A forwarding proxy on loopback: SOCKS5 or HTTP CONNECT. It records each tunnel's destination as
//! the client sent it and connects a name to loopback at the port asked for.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Socks5,
    Http,
}

pub struct Proxy {
    pub addr: SocketAddr,
    tunnels: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    pub async fn start(kind: Kind) -> Self {
        Self::start_with_target(kind, None).await
    }

    pub async fn forwarding(kind: Kind, target: SocketAddr) -> Self {
        Self::start_with_target(kind, Some(target)).await
    }

    async fn start_with_target(kind: Kind, fixed_target: Option<SocketAddr>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&tunnels);
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let dest = match kind {
                        Kind::Socks5 => socks5(&mut s).await,
                        Kind::Http => connect(&mut s).await,
                    };
                    let Some((host, port)) = dest else { return };
                    log.lock().unwrap().push(format!("{host}:{port}"));
                    let to = fixed_target.unwrap_or_else(|| match host.parse::<std::net::IpAddr>() {
                        Ok(ip) => SocketAddr::new(ip, port),
                        Err(_) => SocketAddr::from(([127, 0, 0, 1], port)),
                    });
                    let Ok(mut up) = TcpStream::connect(to).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                });
            }
        });
        Self { addr, tunnels, task }
    }

    /// The destinations of the tunnels opened so far, as the client sent them.
    pub fn tunnels(&self) -> Vec<String> {
        self.tunnels.lock().unwrap().clone()
    }
}

async fn connect<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Option<(String, u16)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).ok()?;
    let authority = head.strip_prefix("CONNECT ")?.split_once(' ')?.0.to_owned();
    let (host, port) = authority.rsplit_once(':')?;
    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .ok()?;
    Some((host.to_owned(), port.parse().ok()?))
}

async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Option<(String, u16)> {
    let mut hello = [0; 2];
    s.read_exact(&mut hello).await.ok()?;
    let mut methods = vec![0; usize::from(hello[1])];
    s.read_exact(&mut methods).await.ok()?;
    s.write_all(&[5, 0]).await.ok()?;
    let mut req = [0; 4];
    s.read_exact(&mut req).await.ok()?;
    let host = match req[3] {
        1 => {
            let mut b = [0; 4];
            s.read_exact(&mut b).await.ok()?;
            std::net::IpAddr::from(b).to_string()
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
    Some((host, port))
}
