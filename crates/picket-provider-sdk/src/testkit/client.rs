//! The download HTTP client of [`TestServer::client`]: what a module sees of the host's client,
//! without its proxies, resolvers and route checks. HTTPS only, gzip and brotli decoded,
//! redirects followed with the host's policy ([`crate::download::http::redirect`]), credential
//! headers only on the first request, and at most [`TestClient::IDLE_TIMEOUT`] (or the
//! client's own idle timeout) waiting for the response head and for each body chunk. Unlike the
//! host's client, it puts no deadline on the whole body.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;

use super::TestServer;
use crate::download::http::{HttpClient, HttpError, Req, Resp, redirect, refuse_user_info};

/// The `User-Agent` the test client sends.
const USER_AGENT: &str = "picket/testkit";

/// A client for one [`TestServer`].
#[derive(Clone, Debug)]
pub struct TestClient {
    client: reqwest::Client,
    max_redirects: usize,
    idle: Duration,
}

impl TestClient {
    /// The longest gap between two body chunks.
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

    pub(super) fn new(srv: &TestServer) -> Self {
        Self::with_idle_timeout(srv, Self::IDLE_TIMEOUT)
    }

    /// A client whose body reads fail after `idle` without a byte (a slow-body test).
    pub fn with_idle_timeout(srv: &TestServer, idle: Duration) -> Self {
        let root = rustls::pki_types::CertificateDer::from(srv.root_der.clone());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).expect("the test CA");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut b = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .gzip(true)
            .brotli(true)
            .no_proxy()
            .referer(false);
        for host in srv.hosts() {
            b = b.resolve(host, srv.addr);
        }
        Self {
            client: b.build().expect("the test client"),
            max_redirects: 5,
            idle,
        }
    }
}

fn transport(e: reqwest::Error) -> HttpError {
    if e.is_timeout() {
        HttpError::Timeout("reading the body")
    } else {
        HttpError::Transport(e.without_url().to_string())
    }
}

#[async_trait::async_trait]
impl HttpClient for TestClient {
    async fn send(&self, req: Req) -> Result<Resp, HttpError> {
        refuse_user_info(&req.url)?;
        let mut url = req.url.clone();
        let mut method = req.method.clone();
        let mut body = req.body.clone();
        let mut redirects = 0usize;
        loop {
            if url.scheme() != "https" {
                return Err(HttpError::Refused("downloads are HTTPS only".into()));
            }
            let mut rb = self.client.request(method.clone(), url.clone());
            for h in &req.headers {
                if h.credential && redirects > 0 {
                    continue;
                }
                rb = rb.header(h.name.clone(), h.value.clone());
            }
            if let Some(b) = &body {
                rb = rb.body(b.clone());
            }
            let resp = tokio::time::timeout(self.idle, rb.send())
                .await
                .map_err(|_| HttpError::Timeout("waiting for the response"))?
                .map_err(transport)?;
            let status = resp.status();
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok());
            if let Some(next) = redirect(&url, &method, status, location, redirects, self.max_redirects)? {
                redirects += 1;
                url = next.url;
                method = next.method;
                if !next.keep_body {
                    body = None;
                }
                continue;
            }
            let headers = resp.headers().clone();
            // The idle timeout runs while each chunk is awaited, not while the module works.
            let idle = self.idle;
            let stream = futures_util::stream::unfold(Some(resp.bytes_stream()), move |state| async move {
                let mut stream = state?;
                match tokio::time::timeout(idle, stream.next()).await {
                    Err(_) => Some((Err(HttpError::Timeout("reading the body")), None)),
                    Ok(None) => None,
                    Ok(Some(Err(e))) => Some((Err(transport(e)), None)),
                    Ok(Some(Ok(chunk))) => Some((Ok(chunk), Some(stream))),
                }
            });
            return Ok(Resp {
                status,
                headers,
                url,
                redirects,
                body: Box::pin(stream),
            });
        }
    }

    fn user_agent(&self) -> String {
        USER_AGENT.into()
    }
}
