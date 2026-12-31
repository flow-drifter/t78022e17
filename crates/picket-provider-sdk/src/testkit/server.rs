//! An in-process HTTPS server for module tests (build-and-test.md §5 "Providers": recorded
//! fixtures, 304/206 servers, rate-limit replies). It binds port 0 on 127.0.0.1, serves a fresh
//! test CA's certificate for the host names a test names, and records every request.
//! [`TestServer::client`] gives a client that trusts that CA and sends those host names to the
//! server, so modules keep their real URLs (`https://github.com/…`).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::client::TestClient;

/// A request the server saw.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    /// The `Host` (or `:authority`) the client asked for.
    pub host: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every value of the header `name`, in the order sent.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// What to answer.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: ReplyBody,
}

/// A body, sent at once, gzip-compressed, or trickled.
#[derive(Clone, Debug)]
pub enum ReplyBody {
    Bytes(Bytes),
    /// One chunk after the test releases the response.
    Gated {
        chunk: Bytes,
        release: CancellationToken,
    },
    /// The whole response, its status and headers too, after the test releases it.
    Held {
        chunk: Bytes,
        release: CancellationToken,
    },
    /// Compressed with gzip and sent with `Content-Encoding: gzip`.
    Gzip(Bytes),
    /// `chunk` bytes, `count` times, `delay` apart.
    Slow {
        chunk: Bytes,
        count: usize,
        delay: Duration,
    },
}

impl Reply {
    pub fn ok(body: impl Into<Bytes>) -> Self {
        Self {
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: ReplyBody::Bytes(body.into()),
        }
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: vec![],
            body: ReplyBody::Bytes(Bytes::new()),
        }
    }

    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    /// Sends nothing of this reply, not even its status, until `release` is cancelled.
    pub fn held(mut self, release: &CancellationToken) -> Self {
        let ReplyBody::Bytes(chunk) = self.body else {
            panic!("only a plain body can be held: {:?}", self.body);
        };
        let release = release.clone();
        self.body = ReplyBody::Held { chunk, release };
        self
    }

    pub fn gzip(mut self) -> Self {
        if let ReplyBody::Bytes(b) = self.body {
            self.body = ReplyBody::Gzip(b);
        }
        self
    }
}

type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

/// A running server; stopped when dropped.
pub struct TestServer {
    pub addr: SocketAddr,
    /// The test CA (DER).
    pub root_der: Vec<u8>,
    hosts: Vec<String>,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: CancellationToken,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl TestServer {
    /// Starts a server for `hosts`, answering every request with `handler`. It runs on a worker of
    /// the test's runtime, so it must not block: a blocked worker can leave nobody polling the
    /// runtime's I/O, which stalls every connection. To delay an answer, use [`Reply::held`] or a
    /// [`ReplyBody`] that waits.
    pub async fn start(hosts: &[&str], handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_inner(hosts, Arc::new(handler)).await
    }

    async fn start_inner(hosts: &[&str], handler: Handler) -> Self {
        let (root_der, acceptor) = tls_server(hosts);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        {
            let seen = seen.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = tokio::select! {
                        _ = stop.cancelled() => return,
                        a = listener.accept() => match a { Ok(a) => a, Err(_) => continue },
                    };
                    let acceptor = acceptor.clone();
                    let handler = handler.clone();
                    let seen = seen.clone();
                    let stop = stop.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let svc =
                            hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let handler = handler.clone();
                                let seen = seen.clone();
                                async move { serve(req, &handler, &seen).await }
                            });
                        let conn = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                        tokio::select! {
                            _ = stop.cancelled() => {}
                            _ = conn.serve_connection(TokioIo::new(tls), svc) => {}
                        }
                    });
                }
            });
        }
        Self {
            addr,
            root_der,
            hosts: hosts.iter().map(ToString::to_string).collect(),
            seen,
            stop,
        }
    }

    /// A download HTTP client that trusts the test CA and sends the server's host names here.
    pub fn client(&self) -> Arc<TestClient> {
        Arc::new(TestClient::new(self))
    }

    /// The host names the server answers for.
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    /// Every request so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Forgets the requests seen so far.
    pub fn clear(&self) {
        if let Ok(mut s) = self.seen.lock() {
            s.clear();
        }
    }
}

type BoxBody = http_body_util::combinators::UnsyncBoxBody<Bytes, Infallible>;

/// Answers `req` with `handler` and records it. An error, and neither of the two, when its body
/// breaks off: the client is gone, and the part that arrived isn't what it asked.
async fn serve(
    req: hyper::Request<hyper::body::Incoming>,
    handler: &Handler,
    seen: &Arc<Mutex<Vec<Seen>>>,
) -> Result<hyper::Response<BoxBody>, hyper::Error> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await?.to_bytes();
    let host = parts
        .uri
        .authority()
        .map(|a| a.host().to_string())
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|h| h.to_str().ok())
                .map(|h| h.split(':').next().unwrap_or(h).to_string())
        })
        .unwrap_or_default();
    let s = Seen {
        method: parts.method.to_string(),
        host,
        path: parts.uri.path().to_string(),
        query: parts.uri.query().map(str::to_string),
        headers: parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect(),
        body,
    };
    let reply = handler(&s);
    if let Ok(mut v) = seen.lock() {
        v.push(s);
    }
    let mut b = hyper::Response::builder().status(reply.status);
    for (k, v) in &reply.headers {
        // As bytes: a value may hold text that isn't ASCII, which a client can't read.
        b = b.header(k.as_str(), v.as_bytes());
    }
    let body: BoxBody = match reply.body {
        ReplyBody::Bytes(bytes) => Full::new(bytes).boxed_unsync(),
        ReplyBody::Held { chunk, release } => {
            release.cancelled().await;
            Full::new(chunk).boxed_unsync()
        }
        ReplyBody::Gated { chunk, release } => {
            let stream = futures_util::stream::once(async move {
                release.cancelled().await;
                Ok::<_, Infallible>(Frame::data(chunk))
            });
            StreamBody::new(stream).boxed_unsync()
        }
        ReplyBody::Gzip(bytes) => {
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing to in-memory Vec GzEncoder is infallible"
            )]
            let _ = enc.write_all(&bytes);
            let gz = enc.finish().unwrap_or_default();
            b = b.header("content-encoding", "gzip");
            Full::new(Bytes::from(gz)).boxed_unsync()
        }
        ReplyBody::Slow { chunk, count, delay } => {
            let stream = futures_util::stream::unfold(0usize, move |i| {
                let chunk = chunk.clone();
                async move {
                    if i >= count {
                        return None;
                    }
                    tokio::time::sleep(delay).await;
                    Some((Ok::<_, Infallible>(Frame::data(chunk)), i + 1))
                }
            });
            BodyExt::boxed_unsync(StreamBody::new(stream))
        }
    };
    Ok(b.body(body)
        .unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new()).boxed_unsync())))
}

/// A test CA and a leaf for `hosts`, signed by it.
/// Issue a server certificate and return its test CA and TLS acceptor.
pub fn tls_server(hosts: &[&str]) -> (Vec<u8>, tokio_rustls::TlsAcceptor) {
    let (root_der, chain, key) = issue(hosts);
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("test certificate");
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    (root_der, acceptor)
}

fn issue(
    hosts: &[&str],
) -> (
    Vec<u8>,
    Vec<rustls_pki_types::CertificateDer<'static>>,
    rustls_pki_types::PrivateKeyDer<'static>,
) {
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "picket test CA");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_params =
        rcgen::CertificateParams::new(hosts.iter().map(ToString::to_string).collect::<Vec<_>>())
            .expect("leaf params");
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf cert");
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
    (
        ca_cert.der().to_vec(),
        vec![leaf.der().clone(), ca_cert.der().clone()],
        key,
    )
}

/// A tar fixture with regular or deliberately unsupported member types.
pub fn tar(entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, kind, bytes) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
        h[148..156].fill(b' ');
        h[156] = *kind;
        h[257..263].copy_from_slice(b"ustar\0");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend(h);
        out.extend(*bytes);
        out.resize(out.len().next_multiple_of(512), 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const HOST: &str = "lists.example";

    /// Posts `body`, declared as 5 bytes long, on a connection of its own, and waits for the server to
    /// close it: it has then finished with the request. A shorter body breaks off there.
    async fn post(srv: &TestServer, body: &str) {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(srv.root_der.clone().into()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(srv.addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(HOST.try_into().unwrap(), tcp)
            .await
            .unwrap();
        let head =
            format!("POST / HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\ncontent-length: 5\r\n\r\n");
        tls.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        if body.len() < 5 {
            tls.shutdown().await.unwrap();
        }
        // The server may close without a TLS close, which reads as an error.
        let mut reply = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(60), tls.read_to_end(&mut reply)).await;
        assert!(closed.is_ok(), "the server closes the connection");
    }

    #[tokio::test]
    async fn a_request_whose_body_breaks_off_reaches_no_handler() {
        let handled = Arc::new(Mutex::new(Vec::new()));
        let h = handled.clone();
        let srv = TestServer::start(&[HOST], move |s| {
            h.lock().unwrap().push(s.body.clone());
            Reply::ok("ok")
        })
        .await;
        post(&srv, "who").await;
        assert!(handled.lock().unwrap().is_empty(), "{handled:?}");
        assert!(srv.seen().is_empty(), "{:?}", srv.seen());

        post(&srv, "whole").await;
        assert_eq!(*handled.lock().unwrap(), ["whole"]);
        assert_eq!(srv.seen().len(), 1);
    }
}
