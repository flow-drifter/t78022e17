//! Local benign fixtures only: an mTLS relay and its origin on loopback.

use std::sync::Mutex;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::StreamRoute;
use crate::stream::Destination;

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A self-signed certificate for `names`, as DER and as PEM (certificate, key).
struct Identity {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    cert_pem: String,
    key_pem: String,
}

fn identity(names: &[&str]) -> Identity {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    Identity {
        der: cert.der().clone(),
        key: PrivateKeyDer::try_from(kp.serialize_der()).unwrap(),
        cert_pem: cert.pem(),
        key_pem: kp.serialize_pem(),
    }
}

fn roots(root: &CertificateDer<'static>) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    roots
}

/// The SNI each accepted session asked for.
type Seen = Arc<Mutex<Vec<Option<String>>>>;

/// A TLS origin for `origin.test` that adds one to each byte it reads.
async fn origin(id: &Identity) -> (SocketAddr, Seen) {
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.der.clone()], id.key.clone_key())
        .unwrap();
    serve(cfg, None).await
}

/// A relay with its own `relay` identity that takes client certificates `client` vouches for
/// and forwards each session to `to` (with `versions`), recording the SNI it was asked for.
async fn relay(
    relay: &Identity,
    client: &CertificateDer<'static>,
    to: SocketAddr,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (SocketAddr, Seen) {
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots(client)), provider())
            .build()
            .unwrap();
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![relay.der.clone()], relay.key.clone_key())
        .unwrap();
    serve(cfg, Some(to)).await
}

/// Serves TLS with `cfg`: forwards each session to `to`, or (an origin) adds one to each byte.
async fn serve(cfg: ServerConfig, to: Option<SocketAddr>) -> (SocketAddr, Seen) {
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Seen::default();
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (tls, record) = (tls.clone(), Arc::clone(&record));
            tokio::spawn(async move {
                let Ok(mut s) = tls.accept(tcp).await else {
                    return;
                };
                let sni = s.get_ref().1.server_name().map(str::to_owned);
                record.lock().unwrap().push(sni);
                match to {
                    Some(to) => {
                        let mut up = TcpStream::connect(to).await.unwrap();
                        #[expect(clippy::let_underscore_must_use, reason = "test relay")]
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    }
                    None => {
                        while let Ok(b) = s.read_u8().await {
                            s.write_u8(b.wrapping_add(1)).await.unwrap();
                            s.flush().await.unwrap();
                        }
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// The destination's own TLS inside `tunnel`, for `name` and trusting `root` alone.
async fn inner(
    tunnel: Tunnel,
    name: &str,
    root: &CertificateDer<'static>,
) -> io::Result<tokio_rustls::client::TlsStream<Tunnel>> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(root))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(name.to_owned()).unwrap(), tunnel)
        .await
}

struct Setup {
    relay_id: Identity,
    client: Identity,
    origin_id: Identity,
    relay: SocketAddr,
    relay_sni: Seen,
    origin_sni: Seen,
}

async fn setup() -> Setup {
    let relay_id = identity(&["relay.test", "127.0.0.1"]);
    let client = identity(&["picket.client"]);
    let origin_id = identity(&["origin.test"]);
    let (to, origin_sni) = origin(&origin_id).await;
    let (relay, relay_sni) = self::relay(&relay_id, &client.der, to, &[&rustls::version::TLS13]).await;
    Setup {
        relay_id,
        client,
        origin_id,
        relay,
        relay_sni,
        origin_sni,
    }
}

impl Setup {
    fn route(&self, name: Option<&str>) -> MtlsTunnel {
        MtlsTunnel::new(
            self.relay,
            name,
            roots(&self.relay_id.der),
            &self.client.cert_pem,
            &self.client.key_pem,
        )
        .unwrap()
    }
}

#[tokio::test]
async fn the_relay_forwards_to_its_origin_whatever_the_destination_and_the_inner_tls_is_the_origins() {
    let s = setup().await;
    for name in [Some("relay.test"), None] {
        let route = StreamRoute::Mtls(s.route(name));
        assert_eq!(route.proxy_address(), s.relay);
        // The destination is never sent: the relay chooses where the session goes.
        let tunnel = route
            .connect(
                Destination::Name {
                    host: "anything.test",
                    port: 853,
                },
                soon(),
            )
            .await
            .unwrap();
        let mut tls = inner(tunnel, "origin.test", &s.origin_id.der).await.unwrap();
        tls.write_u8(41).await.unwrap();
        tls.flush().await.unwrap();
        assert_eq!(tls.read_u8().await.unwrap(), 42);
        route
            .reach(Instant::now() + Duration::from_millis(300))
            .await
            .unwrap();
    }
    // The relay's TLS name as SNI, or none for its IP; the origin sees the inner name.
    assert_eq!(
        s.relay_sni.lock().unwrap().as_slice(),
        [Some("relay.test".into()), Some("relay.test".into()), None, None]
    );
    assert_eq!(
        s.origin_sni.lock().unwrap().as_slice(),
        [Some("origin.test".into()), Some("origin.test".into())]
    );
}

#[tokio::test]
async fn an_origin_the_relay_does_not_serve_fails_the_inner_certificate_check() {
    let s = setup().await;
    let tunnel = s.route(None).connect(soon()).await.unwrap();
    let err = inner(tunnel, "other.test", &s.origin_id.der).await.unwrap_err();
    // The destination's own check, not the relay's hop.
    assert!(err.get_ref().is_none_or(|e| !e.is::<ProxyError>()), "{err}");
    assert!(err.to_string().contains("certificate"), "{err}");
}

#[tokio::test]
async fn a_refused_client_certificate_is_the_relays_hop() {
    let s = setup().await;
    let stranger = identity(&["stranger.client"]);
    let route = MtlsTunnel::new(
        s.relay,
        None,
        roots(&s.relay_id.der),
        &stranger.cert_pem,
        &stranger.key_pem,
    )
    .unwrap();
    // TLS 1.3: the handshake completes; the refusal is the first read's.
    let mut tunnel = route.connect(soon()).await.unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    assert!(
        tunnel
            .on_first_read(move |r| tx.send(r.map_err(ToString::to_string)).unwrap())
            .is_ok()
    );
    let err = inner(tunnel, "origin.test", &s.origin_id.der).await.unwrap_err();
    let refused = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ProxyError>())
        .unwrap();
    assert!(refused.proxy_unreachable(), "{refused}");
    assert!(rx.await.unwrap().is_err());
    let err = route.reach(soon()).await.unwrap_err();
    assert!(matches!(err, ProxyError::ProxyTls { .. }), "{err}");
    assert!(
        s.origin_sni.lock().unwrap().is_empty(),
        "nothing reached the origin"
    );
}

#[tokio::test]
async fn an_untrusted_or_misnamed_relay_and_a_tls_1_2_relay_are_refused() {
    let s = setup().await;
    let untrusted = MtlsTunnel::new(
        s.relay,
        Some("relay.test"),
        roots(&s.origin_id.der),
        &s.client.cert_pem,
        &s.client.key_pem,
    )
    .unwrap();
    let old_relay = {
        let (to, _) = origin(&s.origin_id).await;
        relay(&s.relay_id, &s.client.der, to, &[&rustls::version::TLS12])
            .await
            .0
    };
    let old = MtlsTunnel::new(
        old_relay,
        None,
        roots(&s.relay_id.der),
        &s.client.cert_pem,
        &s.client.key_pem,
    )
    .unwrap();
    let misnamed = s.route(Some("other.test"));
    for route in [untrusted, misnamed, old] {
        let err = route.connect(soon()).await.unwrap_err();
        assert!(matches!(err, ProxyError::ProxyTls { .. }), "{err}");
        assert!(route.reach(soon()).await.unwrap_err().proxy_unreachable());
    }
    // A certificate for the name only: its IP isn't verified.
    let by_name = identity(&["relay.test"]);
    let (to, _) = origin(&s.origin_id).await;
    let (addr, _) = relay(&by_name, &s.client.der, to, &[&rustls::version::TLS13]).await;
    let by_ip = MtlsTunnel::new(
        addr,
        None,
        roots(&by_name.der),
        &s.client.cert_pem,
        &s.client.key_pem,
    )
    .unwrap();
    assert!(matches!(
        by_ip.connect(soon()).await.unwrap_err(),
        ProxyError::ProxyTls { .. }
    ));
}

#[tokio::test]
async fn an_unreachable_relay_is_the_relay() {
    let s = setup().await;
    // Bound but not listening: connections are refused, and no other test gets the port.
    let socket = crate::testkit::ports::closed_port();
    let gone = socket.local_addr().unwrap();
    let route = MtlsTunnel::new(
        gone,
        None,
        roots(&s.relay_id.der),
        &s.client.cert_pem,
        &s.client.key_pem,
    )
    .unwrap();
    let err = route.connect(soon()).await.unwrap_err();
    assert!(matches!(err, ProxyError::Unreachable { .. }), "{err}");
}

#[test]
fn a_key_reads_with_or_without_its_line_breaks_and_is_never_shown() {
    let id = identity(&["picket.client"]);
    let joined: String = id.key_pem.lines().collect();
    let spaced = id.key_pem.replace('\n', " ");
    for pem in [&id.key_pem, &joined, &spaced] {
        assert_eq!(
            private_key(pem).unwrap().secret_der(),
            id.key.secret_der(),
            "{pem}"
        );
    }
    for bad in [
        "",
        "not a key",
        "-----BEGIN PRIVATE KEY-----AAAA-----END OTHER-----",
    ] {
        assert!(private_key(bad).is_err(), "{bad}");
    }
    let err = private_key(&joined.replace('M', "*")).unwrap_err().to_string();
    assert!(!err.contains("PRIVATE KEY-----"), "{err}");
    let route = MtlsTunnel::new(
        "127.0.0.1:443".parse().unwrap(),
        None,
        roots(&id.der),
        &id.cert_pem,
        &joined,
    )
    .unwrap();
    let text = format!("{route:?}");
    assert!(
        !text.contains("PRIVATE") && !text.contains(&joined[30..60]),
        "{text}"
    );
    // A certificate is required, and must be one; a key must match it.
    assert!(
        MtlsTunnel::new(
            "127.0.0.1:443".parse().unwrap(),
            None,
            roots(&id.der),
            "",
            &id.key_pem
        )
        .is_err()
    );
    let other = identity(&["other.client"]);
    assert!(
        MtlsTunnel::new(
            "127.0.0.1:443".parse().unwrap(),
            None,
            roots(&id.der),
            &id.cert_pem,
            &other.key_pem
        )
        .is_err()
    );
    assert!(
        MtlsTunnel::new(
            "127.0.0.1:443".parse().unwrap(),
            Some("127.0.0.1"),
            roots(&id.der),
            &id.cert_pem,
            &id.key_pem
        )
        .is_err()
    );
}

/// Core rebuilds a route's connections when its definition changes, so every part counts.
#[test]
fn relays_compare_by_all_they_were_built_from() {
    let (relay, client, other) = (
        identity(&["relay.test"]),
        identity(&["client.test"]),
        identity(&["other.test"]),
    );
    let new = |address: &str, name: Option<&str>, root: &Identity, client: &Identity| {
        MtlsTunnel::new(
            address.parse().unwrap(),
            name,
            roots(&root.der),
            &client.cert_pem,
            &client.key_pem,
        )
        .unwrap()
    };
    let a = new("192.0.2.1:853", Some("relay.test"), &relay, &client);
    assert_eq!(a, new("192.0.2.1:853", Some("relay.test"), &relay, &client));
    for b in [
        new("192.0.2.2:853", Some("relay.test"), &relay, &client),
        new("192.0.2.1:853", None, &relay, &client),
        new("192.0.2.1:853", Some("relay.test"), &other, &client),
        new("192.0.2.1:853", Some("relay.test"), &relay, &other),
    ] {
        assert_ne!(a, b);
    }
}
