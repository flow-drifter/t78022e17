//! Test fixtures (feature `testkit`): an mTLS relay on loopback, and ports that stay a test's own
//! ([`ports`]). Local benign fixtures only.

#![allow(clippy::expect_used, reason = "a test double: a failure is the test's report")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::MtlsTunnel;

pub mod ports;

/// An mTLS relay on loopback (#327): TLS 1.3, its own certificate for `relay.test` and
/// 127.0.0.1, requiring the client certificate it issued, and forwarding each session to `to`.
/// Stopped when dropped.
pub struct TestRelay {
    pub addr: SocketAddr,
    /// The relay's own certificate (DER and PEM), what vouches for it.
    pub root_der: Vec<u8>,
    pub root_pem: String,
    /// The client certificate it takes, and its key (PEM).
    pub client_pem: String,
    pub client_key_pem: String,
    /// Sessions it forwarded.
    pub forwarded: Arc<AtomicUsize>,
    /// Dropped with the relay: its tasks stop.
    _stop: watch::Sender<()>,
}

impl TestRelay {
    pub async fn start(to: SocketAddr) -> Self {
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (relay, relay_key) = self_signed(&["relay.test", "127.0.0.1"]);
        let (client, client_key) = self_signed(&["picket.client"]);
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(client.der().clone()).expect("client root");
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .expect("client verifier");
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![relay.der().clone()],
                PrivateKeyDer::Pkcs8(relay_key.serialize_der().into()),
            )
            .expect("relay certificate");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (stop, stopped) = watch::channel(());
        let forwarded = Arc::new(AtomicUsize::new(0));
        {
            let (mut stopped, forwarded) = (stopped.clone(), forwarded.clone());
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = tokio::select! {
                        _ = stopped.changed() => return,
                        a = listener.accept() => match a { Ok(a) => a, Err(_) => continue },
                    };
                    let (acceptor, mut stopped, forwarded) =
                        (acceptor.clone(), stopped.clone(), forwarded.clone());
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Ok(mut up) = tokio::net::TcpStream::connect(to).await else {
                            return;
                        };
                        forwarded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        tokio::select! {
                            _ = stopped.changed() => {}
                            _ = tokio::io::copy_bidirectional(&mut tls, &mut up) => {}
                        }
                    });
                }
            });
        }
        Self {
            addr,
            root_der: relay.der().to_vec(),
            root_pem: relay.pem(),
            client_pem: client.pem(),
            client_key_pem: client_key.serialize_pem(),
            forwarded,
            _stop: stop,
        }
    }

    /// The relay as a route reaches it: by its TLS name, trusting its own certificate.
    pub fn route(&self) -> MtlsTunnel {
        self.route_as(&self.client_pem, &self.client_key_pem)
    }

    /// The relay reached with a client certificate it doesn't take.
    pub fn stranger_route(&self) -> MtlsTunnel {
        let (cert, key) = Self::stranger();
        self.route_as(&cert, &key)
    }

    /// A client certificate and key (PEM) no relay takes.
    pub fn stranger() -> (String, String) {
        let (cert, key) = self_signed(&["stranger.client"]);
        (cert.pem(), key.serialize_pem())
    }

    fn route_as(&self, certificate: &str, key: &str) -> MtlsTunnel {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.root_der.clone()))
            .expect("relay root");
        MtlsTunnel::new(self.addr, Some("relay.test"), roots, certificate, key).expect("relay route")
    }
}

fn self_signed(names: &[&str]) -> (rcgen::Certificate, rcgen::KeyPair) {
    let kp = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(names.iter().map(ToString::to_string).collect::<Vec<_>>())
        .expect("params")
        .self_signed(&kp)
        .expect("cert");
    (cert, kp)
}
