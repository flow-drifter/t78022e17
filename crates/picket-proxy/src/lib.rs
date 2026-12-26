//! Resolved proxy routes, shared by HTTP and DNS stream transports (decision record 0210).
//! The proxy has a numeric address so reaching it never requires the consumer's resolver.
//! [`stream`] opens tunnels (SOCKS5 and HTTP(S) CONNECT), [`relay`] sessions with an mTLS relay;
//! [`http`] configures reqwest clients.

#[cfg(feature = "http-client")]
pub mod http;
pub mod relay;
pub mod route;
pub mod stream;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use route::{RouteProbe, RouteSelector, RouteSkipReason, RouteStatus, SystemRouteProbe};

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use anyhow::{Result, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub use relay::MtlsTunnel;
pub use stream::{Destination, HttpConnect, ProxyError, ProxyTls, StreamRoute, Tunnel};

/// A proxy's resolved credentials: a username and password (SOCKS5, or Basic for HTTP(S)), or an
/// mTLS relay's client key (PEM). They live only in memory and never appear in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    Basic(String, String),
    ClientKey(String),
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Basic(..) => "Credentials::Basic",
            Self::ClientKey(_) => "Credentials::ClientKey",
        })
    }
}

impl Credentials {
    /// The username and password; `None` for a client key.
    pub fn basic(self) -> Option<(String, String)> {
        match self {
            Self::Basic(user, password) => Some((user, password)),
            Self::ClientKey(_) => None,
        }
    }
}

fn socks_len(field: &str) -> Result<u8, ProxyError> {
    u8::try_from(field.len())
        .map_err(|_| ProxyError::Authentication("a SOCKS5 credential exceeds 255 bytes".into()))
}

/// RFC 1928 §6 reply codes: the proxy's ruleset or an unsupported command or address type
/// refuses the destination; the others are the proxy failing to reach it.
fn socks_reply(code: u8, port: u16) -> Result<(), ProxyError> {
    let detail = match code {
        0 => return Ok(()),
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => return Err(ProxyError::Protocol(format!("unknown SOCKS5 reply code {code}"))),
    };
    let detail = format!("SOCKS5 reply {code}: {detail}");
    Err(match code {
        2 | 7 | 8 => ProxyError::DestinationRefused { port, detail },
        _ => ProxyError::DestinationFailed(detail),
    })
}

/// Resolved credentials live only in memory. Configuration and edge snapshots carry references.
#[derive(Clone, PartialEq, Eq)]
pub struct Socks5 {
    address: SocketAddr,
    credentials: Option<(String, String)>,
}

impl fmt::Debug for Socks5 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Socks5 {
    pub fn new(address: SocketAddr, credentials: Option<(String, String)>) -> Result<Self> {
        if let Some((user, password)) = &credentials {
            ensure!(
                (1..=255).contains(&user.len()) && (1..=255).contains(&password.len()),
                "SOCKS5 username and password must each contain 1 to 255 bytes"
            );
        }
        Ok(Self { address, credentials })
    }

    /// The proxy's own address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Open a tunnel to `destination`, the whole handshake bounded by `deadline`: a DNS
    /// upstream's configured IP, or a name the proxy resolves (address type 3). The caller
    /// verifies the destination's own TLS name inside the tunnel.
    pub async fn connect(
        &self,
        destination: Destination<'_>,
        deadline: impl Into<tokio::time::Instant>,
    ) -> Result<TcpStream, ProxyError> {
        let deadline = deadline.into();
        // Encode the request first: a destination that can't be sent never dials.
        let mut request = vec![5, 1, 0];
        match destination {
            Destination::Address(a) => match a.ip() {
                IpAddr::V4(ip) => {
                    request.push(1);
                    request.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    request.push(4);
                    request.extend_from_slice(&ip.octets());
                }
            },
            Destination::Name { host, .. } => {
                stream::check_name(host)?;
                request.push(3);
                request.push(u8::try_from(host.len()).map_err(|_| {
                    ProxyError::Destination("the destination name is too long for SOCKS5".into())
                })?);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&destination.port().to_be_bytes());
        let mut stream = stream::dial(self.address, deadline).await?;
        let handshake = async {
            let method = if self.credentials.is_some() { 2 } else { 0 };
            stream.write_all(&[5, 1, method]).await.map_err(ProxyError::io)?;
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await.map_err(ProxyError::io)?;
            if reply[0] != 5 {
                return Err(ProxyError::Protocol("the proxy doesn't speak SOCKS5".into()));
            }
            if reply[1] != method {
                return Err(ProxyError::Authentication(
                    "the SOCKS5 proxy refused the configured authentication method".into(),
                ));
            }
            if let Some((user, password)) = &self.credentials {
                let mut auth = vec![1, socks_len(user)?];
                auth.extend_from_slice(user.as_bytes());
                auth.push(socks_len(password)?);
                auth.extend_from_slice(password.as_bytes());
                stream.write_all(&auth).await.map_err(ProxyError::io)?;
                stream.read_exact(&mut reply).await.map_err(ProxyError::io)?;
                if reply != [1, 0] {
                    return Err(ProxyError::Authentication(
                        "the SOCKS5 proxy refused the configured credentials".into(),
                    ));
                }
            }
            stream.write_all(&request).await.map_err(ProxyError::io)?;
            let mut head = [0; 4];
            stream.read_exact(&mut head).await.map_err(ProxyError::io)?;
            if head[0] != 5 || head[2] != 0 {
                return Err(ProxyError::Protocol("invalid SOCKS5 CONNECT reply".into()));
            }
            socks_reply(head[1], destination.port())?;
            let bound_length = match head[3] {
                1 => 4,
                4 => 16,
                3 => usize::from(stream.read_u8().await.map_err(ProxyError::io)?),
                _ => return Err(ProxyError::Protocol("invalid SOCKS5 bound address type".into())),
            };
            let mut bound = [0; 257];
            stream
                .read_exact(&mut bound[..bound_length + 2])
                .await
                .map_err(ProxyError::io)?;
            Ok(())
        };
        tokio::time::timeout_at(deadline, handshake)
            .await
            .map_err(|_| ProxyError::Timeout)??;
        Ok(stream)
    }

    /// reqwest's SOCKS connector currently fits the greeting, authentication and CONNECT
    /// frames into a single 262-byte buffer. Report that limit before opening a connection.
    #[cfg(feature = "http-client")]
    pub fn validate_http_destination(&self, url: &reqwest::Url) -> Result<()> {
        let host = anyhow::Context::context(url.host_str(), "missing SOCKS5 HTTP destination")?;
        let address_bytes = match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => 4,
            Ok(std::net::IpAddr::V6(_)) => 16,
            Err(_) => 1 + host.len(),
        };
        let auth_bytes = self
            .credentials
            .as_ref()
            .map_or(0, |(u, p)| 3 + u.len() + p.len());
        ensure!(
            3 + auth_bytes + 6 + address_bytes <= 262,
            "SOCKS5 HTTP handshake exceeds the transport limit; shorten the credentials or destination name"
        );
        Ok(())
    }

    /// Configure remote DNS and keep the credential-bearing reqwest proxy private.
    #[cfg(feature = "http-client")]
    pub fn configure_http(&self, builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
        let builder = builder.dns_resolver(std::sync::Arc::new(http::NoLocalDns));
        let mut proxy = reqwest::Proxy::all(format!("socks5h://{}", self.address))?;
        if let Some((username, password)) = &self.credentials {
            // URL userinfo setters preserve literal percent escapes. Encode every byte that
            // could be read as URL syntax before reqwest serializes the two fields.
            proxy = proxy.basic_auth(
                &utf8_percent_encode(username, NON_ALPHANUMERIC).to_string(),
                &utf8_percent_encode(password, NON_ALPHANUMERIC).to_string(),
            );
        }
        Ok(builder.proxy(proxy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn soon() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(5)
    }

    #[test]
    fn credentials_are_bounded_by_wire_bytes_and_omitted_from_debug() {
        let address = "127.0.0.1:1080".parse().unwrap();
        for size in [0, 256] {
            assert!(Socks5::new(address, Some(("u".repeat(size), "secret".into()))).is_err());
        }
        assert!(Socks5::new(address, Some(("u".into(), "é".repeat(128)))).is_err());
        let route = Socks5::new(address, Some(("u".repeat(255), "private".into()))).unwrap();
        assert!(!format!("{route:?}").contains("private"));
        #[cfg(feature = "http-client")]
        assert!(
            route
                .validate_http_destination(&"https://example.test".parse().unwrap())
                .is_err()
        );
    }

    /// The HTTP client sends the greeting, the credentials and the request from one 262-byte
    /// buffer: 253 of them for the credentials and the destination.
    #[cfg(feature = "http-client")]
    #[test]
    fn a_handshake_that_just_fits_is_taken() {
        let fits = |credentials: Option<(usize, usize)>, url: &str| {
            Socks5::new(
                "127.0.0.1:1080".parse().unwrap(),
                credentials.map(|(u, p)| ("u".repeat(u), "p".repeat(p))),
            )
            .unwrap()
            .validate_http_destination(&url.parse().unwrap())
            .is_ok()
        };
        // 3 for the credentials' framing, 1 for a name's length.
        for (sum, url) in [
            (253 - 3 - 4, "https://192.0.2.1"),
            (253 - 3 - 16, "https://[2001:db8::1]"),
            (253 - 3 - 1 - 12, "https://example.test"),
        ] {
            assert!(fits(Some((100, sum - 100)), url), "{url}");
            assert!(!fits(Some((100, sum - 99)), url), "{url}");
        }
        assert!(fits(None, "https://example.test"));
    }

    /// A destination the proxy's rules refuse isn't a proxy that failed.
    #[test]
    fn reply_codes_say_who_refused() {
        assert!(socks_reply(0, 853).is_ok());
        for code in 1..=9 {
            let e = socks_reply(code, 853).unwrap_err();
            let (refused, unknown) = (
                matches!(e, ProxyError::DestinationRefused { .. }),
                matches!(e, ProxyError::Protocol(_)),
            );
            assert_eq!(
                (refused, unknown),
                (matches!(code, 2 | 7 | 8), code == 9),
                "{code}"
            );
        }
    }

    #[tokio::test]
    async fn stream_authenticates_full_length_credentials_and_requires_the_selected_method() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let route = Socks5::new(
            listener.local_addr().unwrap(),
            Some(("u".repeat(255), "p".repeat(255))),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            for method in [2, 0] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut hello = [0; 3];
                conn.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, [5, 1, 2]);
                conn.write_all(&[5, method]).await.unwrap();
                if method == 0 {
                    continue;
                }
                let mut auth = [0; 513];
                conn.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth[..2], &[1, 255]);
                assert!(auth[2..257].iter().all(|b| *b == b'u'));
                assert_eq!(auth[257], 255);
                assert!(auth[258..].iter().all(|b| *b == b'p'));
                conn.write_all(&[1, 0]).await.unwrap();
                let mut request = [0; 22];
                conn.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 1, 0, 4]);
                assert_eq!(&request[4..20], &std::net::Ipv6Addr::LOCALHOST.octets());
                assert_eq!(&request[20..], &853u16.to_be_bytes());
                conn.write_all(&[5, 0, 0, 3, 1, b'x', 0, 0]).await.unwrap();
            }
        });
        let target: SocketAddr = "[::1]:853".parse().unwrap();
        route.connect(target.into(), soon()).await.unwrap();
        assert!(route.connect(target.into(), soon()).await.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stream_connect_uses_upstream_ip_and_refuses_a_failed_tunnel() {
        let direct = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        direct.set_nonblocking(true).unwrap();
        let upstream = direct.local_addr().unwrap();
        // Its port stays taken, refusing connections, once the proxy is gone.
        let any = "127.0.0.1:0".parse().unwrap();
        let listener = crate::testkit::ports::listen_keeping_port(any).await;
        let route = Socks5::new(listener.local_addr().unwrap(), None).unwrap();
        let server = tokio::spawn(async move {
            for reply in [0, 5] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut hello = [0; 3];
                conn.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, [5, 1, 0]);
                conn.write_all(&[5, 0]).await.unwrap();
                let mut connect = [0; 8];
                conn.read_exact(&mut connect).await.unwrap();
                assert_eq!(connect, [5, 1, 0, 1, 127, 0, 0, 1]);
                assert_eq!(conn.read_u16().await.unwrap(), upstream.port());
                conn.write_all(&[5, reply, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                if reply == 0 {
                    assert_eq!(conn.read_u8().await.unwrap(), 42);
                }
            }
        });
        route
            .connect(upstream.into(), soon())
            .await
            .unwrap()
            .write_u8(42)
            .await
            .unwrap();
        assert!(route.connect(upstream.into(), soon()).await.is_err());
        server.await.unwrap();
        assert!(route.connect(upstream.into(), soon()).await.is_err());
        assert_eq!(
            direct.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
