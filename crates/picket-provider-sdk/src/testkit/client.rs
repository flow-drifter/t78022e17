//! The download HTTP client of [`TestServer::client`]: what a module sees of the host's client,
//! without its proxies, resolvers and route checks. HTTPS only, gzip decoded,
//! redirects followed with the host's policy ([`crate::download::http::redirect`]) unless the
//! request turns that off ([`crate::download::http::OnRedirect`]), credential headers only on the
//! first request, and at most [`TestClient::IDLE_TIMEOUT`] (or the client's own idle timeout)
//! waiting for the response head and for each body chunk. Unlike the host's client, it puts no
//! deadline on the whole body.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

use super::TestServer;
use crate::download::Ctx;
use crate::download::http::{HttpClient, HttpError, OnRedirect, Req, Resp, redirect, refuse_user_info};
use crate::http::{Head, HttpError as Fault};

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
            .user_agent(crate::user_agent())
            .gzip(true)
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

/// Cancels `ctx`'s check once it waits for more of a body that `stalled` picks: a server that never
/// sends the rest ([`ReplyBody::Gated`](super::ReplyBody::Gated)) shows that the check ends there.
pub fn cancel_while_reading(ctx: &mut Ctx, stalled: impl Fn(&Resp) -> bool + Send + Sync + 'static) {
    ctx.http = Arc::new(CancelWhileReading {
        client: ctx.http.clone(),
        cancel: ctx.cancel.clone(),
        stalled,
    });
}

struct CancelWhileReading<F> {
    client: Arc<dyn HttpClient>,
    cancel: CancellationToken,
    stalled: F,
}

#[async_trait::async_trait]
impl<F: Fn(&Resp) -> bool + Send + Sync> HttpClient for CancelWhileReading<F> {
    async fn send(&self, req: Req) -> Result<Resp, HttpError> {
        let mut resp = self.client.send(req).await?;
        if (self.stalled)(&resp) {
            let cancel = self.cancel.clone();
            let mut body = resp.body;
            resp.body = Box::pin(futures_util::stream::poll_fn(move |cx| {
                let next = body.poll_next_unpin(cx);
                if next.is_pending() {
                    cancel.cancel();
                }
                next
            }));
        }
        Ok(resp)
    }
}

fn transport(e: reqwest::Error) -> HttpError {
    if e.is_timeout() {
        Fault::Timeout("reading the body".into()).into()
    } else {
        Fault::Transport(e.without_url().to_string()).into()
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
                return Err(Fault::Refused("downloads are HTTPS only".into()).into());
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
                .map_err(|_| Fault::Timeout("waiting for the response".into()))?
                .map_err(transport)?;
            let status = resp.status();
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok());
            if req.on_redirect == OnRedirect::Follow
                && let Some(next) = redirect(
                    &url,
                    &method,
                    body.as_ref(),
                    status,
                    location,
                    redirects,
                    self.max_redirects,
                )?
            {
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
                    Err(_) => Some((Err(Fault::Timeout("reading the body".into()).into()), None)),
                    Ok(None) => None,
                    Ok(Some(Err(e))) => Some((Err(transport(e)), None)),
                    Ok(Some(Ok(chunk))) => Some((Ok(chunk), Some(stream))),
                }
            });
            return Ok(Resp {
                head: Head { status, headers },
                url,
                redirects,
                body: Box::pin(stream),
            });
        }
    }
}
