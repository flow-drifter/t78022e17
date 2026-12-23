//! Local benign fixtures only: proxies and destinations on loopback.

use std::time::Duration;

use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A self-signed certificate for `names` (DNS names or IPs).
fn cert(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::try_from(kp.serialize_der()).unwrap(),
    )
}

fn acceptor((cert, key): (CertificateDer<'static>, PrivateKeyDer<'static>)) -> tokio_rustls::TlsAcceptor {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

/// Roots holding `root` alone.
fn roots(root: &CertificateDer<'static>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    roots
}

/// A client config trusting `root` alone, offering h2 (as a DoH caller's would).
fn client(root: &CertificateDer<'static>) -> ClientConfig {
    let roots = roots(root);
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg
}

/// Read a request head through its blank line.
async fn request<S: AsyncRead + Unpin>(s: &mut S) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// A plain proxy that answers each connection with `reply(request)`, then echoes the tunnel.
async fn scripted(reply: impl Fn(&str) -> Vec<u8> + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let req = request(&mut conn).await;
            conn.write_all(&reply(&req)).await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = conn.split();
                #[expect(clippy::let_underscore_must_use, reason = "test echo")]
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

fn plain(addr: SocketAddr, credentials: Option<(&str, &str)>) -> HttpConnect {
    HttpConnect::new(addr, None, credentials.map(|(u, p)| (u.into(), p.into()))).unwrap()
}

#[tokio::test]
async fn connect_sends_authority_host_and_credentials_and_keeps_bytes_after_a_split_head() {
    use base64::Engine as _;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = plain(listener.local_addr().unwrap(), Some(("dummy_user", "dummy_pass")));
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        conn.set_nodelay(true).unwrap();
        let basic = base64::engine::general_purpose::STANDARD.encode("dummy_user:dummy_pass");
        assert_eq!(
            request(&mut conn).await,
            format!(
                "CONNECT 192.0.2.53:853 HTTP/1.1\r\nHost: 192.0.2.53:853\r\n\
                 Proxy-Authorization: Basic {basic}\r\n\r\n"
            )
        );
        // The head arrives in pieces, the last with the tunnel's first bytes.
        for piece in [
            &b"HTTP/1.1 2"[..],
            b"00 Connection established\r\nVia: fixture\r",
            b"\n\r",
        ] {
            conn.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        conn.write_all(b"\nTUNNEL").await.unwrap();
        let mut ping = [0; 4];
        conn.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
    });
    let mut tunnel = route
        .connect(Destination::Address("192.0.2.53:853".parse().unwrap()), soon())
        .await
        .unwrap();
    let mut first = [0; 6];
    tunnel.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"TUNNEL");
    tunnel.write_all(b"ping").await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn read_head_never_consumes_tunnel_bytes() {
    // Every split of one reply: the bytes after the blank line stay unread.
    let reply = b"HTTP/1.0 200 OK\r\nX: \r\r\n\r\nrest";
    for split in 1..reply.len() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let (one, two) = reply.split_at(split);
        let (one, two) = (one.to_vec(), two.to_vec());
        let writer = tokio::spawn(async move {
            a.write_all(&one).await.unwrap();
            tokio::task::yield_now().await;
            a.write_all(&two).await.unwrap();
            a
        });
        let head = read_head(&mut b).await.unwrap();
        assert_eq!(head, &reply[..reply.len() - 4], "split {split}");
        drop(writer.await.unwrap());
        let mut rest = Vec::new();
        b.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"rest", "split {split}");
    }
}

#[tokio::test]
async fn names_and_ipv6_addresses_are_sent_as_authorities_and_bad_names_never_dial() {
    // Every accepted socket is counted before anything is read from it.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (count, log) = (Arc::clone(&accepted), Arc::clone(&seen));
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut conn, _)) = listener.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                match conn.read_u8().await {
                    Ok(b) => head.push(b),
                    Err(_) => break,
                }
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test proxy; the client may hang up"
            )]
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            held.push(conn);
        }
    });
    let route = plain(addr, None);
    route
        .connect(
            Destination::Name {
                host: "lookup.example",
                port: 443,
            },
            soon(),
        )
        .await
        .unwrap();
    route
        .connect(
            Destination::Address("[2001:db8::53]:853".parse().unwrap()),
            soon(),
        )
        .await
        .unwrap();
    let long = "a".repeat(MAX_DESTINATION_NAME + 1);
    for host in [
        "",
        "a\r\nb",
        "x y",
        "192.0.2.1",
        "lookup.example:443",
        "[::1]",
        long.as_str(),
    ] {
        let err = route
            .connect(Destination::Name { host, port: 443 }, soon())
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Destination(_)), "{host:?}: {err}");
    }
    // A dial the bad names made would be accepted by now.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "only the two valid destinations dialed"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "CONNECT lookup.example:443 HTTP/1.1\r\nHost: lookup.example:443\r\n\r\n",
            "CONNECT [2001:db8::53]:853 HTTP/1.1\r\nHost: [2001:db8::53]:853\r\n\r\n",
        ]
    );
    assert!(!server.is_finished(), "the fixture is still serving");
    server.abort();
}

#[tokio::test]
async fn refused_proxy_authentication_is_an_authentication_error() {
    let addr = scripted(|_| {
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n".to_vec()
    })
    .await;
    let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
    let err = plain(addr, Some(("user", "wrong")))
        .connect(dest, soon())
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::Authentication(_)), "{err}");
    assert!(
        err.to_string().contains("refused the configured credentials"),
        "{err}"
    );
    assert!(!err.to_string().contains("wrong"), "{err}");
    assert!(!err.proxy_unreachable());
    let err = plain(addr, None).connect(dest, soon()).await.unwrap_err();
    assert!(err.to_string().contains("none are configured"), "{err}");
}

#[tokio::test]
async fn a_proxy_that_refuses_port_853_reports_the_port_and_allows_443() {
    let addr = scripted(|req| {
        if req.starts_with("CONNECT 192.0.2.53:443 ") {
            b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    })
    .await;
    let route = StreamRoute::Connect(plain(addr, None));
    let mut doh = route
        .connect(Destination::Address("192.0.2.53:443".parse().unwrap()), soon())
        .await
        .unwrap();
    doh.write_all(b"x").await.unwrap();
    assert_eq!(doh.read_u8().await.unwrap(), b'x');
    let err = route
        .connect(Destination::Address("192.0.2.53:853".parse().unwrap()), soon())
        .await
        .unwrap_err();
    assert!(
        matches!(err, ProxyError::DestinationRefused { port: 853, .. }),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        "the proxy refused the destination port 853: HTTP 403"
    );
}

#[tokio::test]
async fn non_2xx_and_malformed_replies_fail_the_tunnel() {
    let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
    for (reply, expect) in [
        (&b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..], "could not reach"),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "switched protocols"),
        (
            &b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 a\r\n\r\nHTTP/1.1 103 b\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            "informational",
        ),
        (b"HTTP/1.1 301 Moved\r\nLocation: /\r\n\r\n", "unexpected"),
        (b"HTTP/2 200\r\n\r\n", "malformed"),
        (b"HTTP/1.1 2000 OK\r\n\r\n", "malformed"),
        (b"SSH-2.0-OpenSSH\r\n\r\n", "malformed"),
        (b"HTTP/1.1 200\rX\r\n\r\n", "malformed"),
        (b"HTTP/1.1 200\nX\r\n\r\n", "malformed"),
        (b"HTTP/1.1 200 OK\r\n", "closed the connection"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            request(&mut conn).await;
            conn.write_all(reply).await.unwrap();
        });
        let err = plain(addr, None).connect(dest, soon()).await.unwrap_err();
        assert!(
            err.to_string().contains(expect),
            "{:?}: {err}",
            str::from_utf8(reply)
        );
        server.await.unwrap();
    }
}

/// #66: informational replies before the final one are skipped; the reason phrase may be any
/// bytes (only the version and code are read as text); a 407's reason, which a proxy could fill
/// with a credential, is never part of the error.
#[tokio::test]
async fn informational_replies_and_any_reason_bytes_are_read_and_a_407_reason_is_dropped() {
    let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
    for reply in [
        &b"HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\nHTTP/1.1 200 Connection established\r\n\r\n"[..],
        b"HTTP/1.1 200 Connect\xe9\r\n\r\n",
        b"HTTP/1.1 200\r\n\r\n",
    ] {
        let addr = scripted(move |_| reply.to_vec()).await;
        let mut tunnel = plain(addr, None).connect(dest, soon()).await.unwrap();
        tunnel.write_all(b"x").await.unwrap();
        assert_eq!(tunnel.read_u8().await.unwrap(), b'x', "{:?}", String::from_utf8_lossy(reply));
    }
    let addr = scripted(|_| b"HTTP/1.1 407 user:secret-in-reason\r\n\r\n".to_vec()).await;
    // Nor any other reply's text: a refusal is its status, a malformed line fixed text.
    for reply in [
        &b"HTTP/1.1 403 user:secret-in-reason\r\n\r\n"[..],
        b"HTTP/1.1 502 user:secret-in-reason\r\n\r\n",
        b"user:secret-in-status-line\r\n\r\n",
    ] {
        let addr = scripted(move |_| reply.to_vec()).await;
        let err = plain(addr, None).connect(dest, soon()).await.unwrap_err();
        assert!(!err.to_string().contains("secret"), "{err}");
    }
    let err = plain(addr, Some(("user", "pw")))
        .connect(dest, soon())
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::Authentication(_)), "{err}");
    assert!(!err.to_string().contains("secret"), "{err}");
    assert!(err.to_string().contains("407"), "{err}");
}

#[tokio::test]
async fn an_oversized_reply_head_is_refused() {
    let addr = scripted(|_| {
        let mut r = b"HTTP/1.1 200 OK\r\n".to_vec();
        while r.len() <= MAX_RESPONSE_HEAD {
            r.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        r.extend_from_slice(b"\r\n");
        r
    })
    .await;
    let err = plain(addr, None)
        .connect(Destination::Address("192.0.2.53:443".parse().unwrap()), soon())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
}

#[tokio::test]
async fn the_deadline_bounds_the_whole_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Accepts, then never answers.
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = listener.accept().await {
            held.push(conn);
        }
    });
    let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
    let routes = [
        StreamRoute::Connect(plain(addr, None)),
        StreamRoute::Socks5(Socks5::new(addr, None).unwrap()),
    ];
    for route in routes {
        let started = Instant::now();
        let err = route
            .connect(dest, Instant::now() + Duration::from_millis(150))
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Timeout), "{route:?}: {err}");
        assert!(!err.proxy_unreachable());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    silent.abort();
}

/// #66: an HTTPS proxy whose TLS handshake doesn't finish by the deadline couldn't be reached,
/// as its reach check finds it; one that finished TLS and then doesn't answer the CONNECT in
/// time was reached (a timeout of the exchange), and so was one refusing the credentials.
#[tokio::test]
async fn a_timeout_counts_against_the_proxy_only_before_its_tls_finished() {
    let (cert, key) = cert(&["proxy.test"]);
    let root = cert.clone();
    let route = |addr: SocketAddr, credentials: Option<(&str, &str)>| {
        HttpConnect::new(
            addr,
            Some(ProxyTls::new(Some("proxy.test"), roots(&root)).unwrap()),
            credentials.map(|(u, p)| (u.to_owned(), p.to_owned())),
        )
        .unwrap()
    };
    let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
    let shortly = || Instant::now() + Duration::from_millis(200);

    // Takes TCP and never says a TLS word.
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = stalled.accept().await {
            held.push(conn);
        }
    });
    let err = route(stalled_addr, None)
        .connect(dest, shortly())
        .await
        .unwrap_err();
    assert!(err.proxy_unreachable(), "{err}");
    assert!(
        matches!(&err, ProxyError::ProxyTls { detail, .. } if detail.contains("timed out")),
        "{err}"
    );
    let probe = route(stalled_addr, None).reach(shortly()).await.unwrap_err();
    assert!(probe.proxy_unreachable(), "the reach check agrees: {probe}");
    hold.abort();

    // Finishes TLS, reads the CONNECT, and never answers it; or refuses the credentials.
    let tls = acceptor((cert, key));
    let quiet = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quiet_addr = quiet.local_addr().unwrap();
    let serve = tokio::spawn(async move {
        let mut held = tokio::task::JoinSet::new();
        while let Ok((tcp, _)) = quiet.accept().await {
            let tls = tls.clone();
            held.spawn(async move {
                // A reach check closes right after TLS: nothing to read then.
                let Ok(mut conn) = tls.accept(tcp).await else {
                    return;
                };
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(b) = conn.read_u8().await else {
                        return;
                    };
                    head.push(b);
                }
                if String::from_utf8_lossy(&head).contains("Proxy-Authorization") {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test proxy; the client may hang up"
                    )]
                    let _ = conn
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                }
                // Holds the connection, never answering a CONNECT without credentials.
                std::future::pending::<()>().await;
            });
        }
    });
    let err = route(quiet_addr, None)
        .connect(dest, shortly())
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::Timeout), "{err}");
    assert!(!err.proxy_unreachable(), "it was reached");
    route(quiet_addr, None).reach(shortly()).await.unwrap();
    let err = route(quiet_addr, Some(("user", "wrong")))
        .connect(dest, soon())
        .await
        .unwrap_err();
    assert!(matches!(err, ProxyError::Authentication(_)), "{err}");
    assert!(!err.proxy_unreachable());
    serve.abort();
}

#[tokio::test]
async fn an_unreachable_proxy_is_reported_as_the_proxy() {
    // Bound but not listening: connections are refused, and no other test gets the port.
    let socket = crate::testkit::ports::closed_port();
    let gone = socket.local_addr().unwrap();
    for route in [
        StreamRoute::Connect(plain(gone, None)),
        StreamRoute::Socks5(Socks5::new(gone, None).unwrap()),
    ] {
        let err = route
            .connect(Destination::Address("192.0.2.53:443".parse().unwrap()), soon())
            .await
            .unwrap_err();
        assert!(err.proxy_unreachable(), "{err}");
        assert!(err.to_string().contains(&gone.to_string()), "{err}");
    }
}

/// An HTTPS proxy on loopback that checks the client asked for HTTP/1.1, then forwards the
/// tunnel to the CONNECT destination (a loopback address).
async fn https_forwarder(identity: (CertificateDer<'static>, PrivateKeyDer<'static>)) -> SocketAddr {
    let tls = acceptor(identity);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(mut conn) = tls.accept(tcp).await else {
                    return;
                };
                assert_eq!(conn.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
                let req = request(&mut conn).await;
                let target = req
                    .strip_prefix("CONNECT ")
                    .and_then(|r| r.split_once(' '))
                    .map(|(a, _)| a.parse::<SocketAddr>().unwrap())
                    .unwrap();
                let mut upstream = TcpStream::connect(target).await.unwrap();
                conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                #[expect(clippy::let_underscore_must_use, reason = "test relay")]
                let _ = tokio::io::copy_bidirectional(&mut conn, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn an_https_proxy_is_verified_against_its_own_trust_and_name_and_never_vouches_for_the_destination() {
    let proxy_id = cert(&["proxy.test", "127.0.0.1"]);
    let proxy_root = proxy_id.0.clone();
    let proxy = https_forwarder(proxy_id).await;
    // A DoT-like destination with its own name and certificate.
    let dest_id = cert(&["upstream.test"]);
    let dest_root = dest_id.0.clone();
    let dest_tls = acceptor(dest_id);
    let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = dest_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = dest_listener.accept().await {
            let dest_tls = dest_tls.clone();
            tokio::spawn(async move {
                let Ok(mut s) = dest_tls.accept(tcp).await else {
                    return;
                };
                let b = s.read_u8().await.unwrap();
                s.write_u8(b + 1).await.unwrap();
                s.flush().await.unwrap();
            });
        }
    });
    let route = |name: Option<&str>, root: &CertificateDer<'static>| {
        let tls = ProxyTls::new(name, roots(root)).unwrap();
        StreamRoute::Connect(HttpConnect::new(proxy, Some(tls), None).unwrap())
    };
    let dest_client =
        |root: &CertificateDer<'static>| tokio_rustls::TlsConnector::from(Arc::new(client(root)));
    let upstream_name = ServerName::try_from("upstream.test").unwrap();

    // By TLS name and by IP: the proxy's own store vouches for it; the destination's TLS inside
    // the tunnel is checked against the destination's store and name.
    for name in [Some("proxy.test"), None] {
        let tunnel = route(name, &proxy_root)
            .connect(dest.into(), soon())
            .await
            .unwrap();
        assert!(matches!(tunnel, Tunnel::Tls(_)));
        let mut inner = dest_client(&dest_root)
            .connect(upstream_name.clone(), tunnel)
            .await
            .unwrap();
        inner.write_u8(41).await.unwrap();
        inner.flush().await.unwrap();
        assert_eq!(inner.read_u8().await.unwrap(), 42);
    }

    // The proxy's store never vouches for the destination.
    let tunnel = route(Some("proxy.test"), &proxy_root)
        .connect(dest.into(), soon())
        .await
        .unwrap();
    assert!(
        dest_client(&proxy_root)
            .connect(upstream_name, tunnel)
            .await
            .is_err()
    );

    // A proxy certificate its store doesn't vouch for, or for another name, is refused.
    for (name, root) in [
        (Some("proxy.test"), &dest_root),
        (Some("other.test"), &proxy_root),
    ] {
        let err = route(name, root).connect(dest.into(), soon()).await.unwrap_err();
        assert!(matches!(err, ProxyError::ProxyTls { .. }), "{err}");
        assert!(err.proxy_unreachable());
    }
    assert!(ProxyTls::new(Some("127.0.0.1"), roots(&proxy_root)).is_err());
}

#[test]
fn debug_output_omits_credentials() {
    let route = plain("127.0.0.1:3128".parse().unwrap(), Some(("user", "private")));
    let text = format!("{route:?}");
    assert!(
        !text.contains("private") && !text.contains("dXNlcjpwcml2YXRl"),
        "{text}"
    );
    assert!(text.contains("authenticated: true"));
    assert!(
        HttpConnect::new(
            "127.0.0.1:3128".parse().unwrap(),
            None,
            Some(("a:b".into(), "p".into()))
        )
        .is_err()
    );
}

#[tokio::test]
async fn socks5_sends_names_for_remote_resolution_and_maps_reply_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = StreamRoute::Socks5(Socks5::new(listener.local_addr().unwrap(), None).unwrap());
    let server = tokio::spawn(async move {
        for code in [0, 2, 5] {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            conn.read_exact(&mut hello).await.unwrap();
            conn.write_all(&[5, 0]).await.unwrap();
            let mut head = [0; 5];
            conn.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [5, 1, 0, 3, 14]);
            let mut name = [0; 14];
            conn.read_exact(&mut name).await.unwrap();
            assert_eq!(&name, b"lookup.example");
            assert_eq!(conn.read_u16().await.unwrap(), 443);
            conn.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            if code == 0 {
                conn.write_all(b"T").await.unwrap();
            }
        }
    });
    let dest = Destination::Name {
        host: "lookup.example",
        port: 443,
    };
    let mut tunnel = route.connect(dest, soon()).await.unwrap();
    assert_eq!(tunnel.read_u8().await.unwrap(), b'T');
    let refused = route.connect(dest, soon()).await.unwrap_err();
    assert!(
        matches!(refused, ProxyError::DestinationRefused { port: 443, .. }),
        "{refused}"
    );
    let failed = route.connect(dest, soon()).await.unwrap_err();
    assert!(matches!(failed, ProxyError::DestinationFailed(_)), "{failed}");
    server.await.unwrap();
}
