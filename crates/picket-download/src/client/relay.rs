//! Core's HTTPS transport through an mTLS relay (#327; decision record 0210). reqwest can't
//! open a connection through one (its connector layers can only filter, and its proxies speak
//! SOCKS5 or CONNECT), so a client routed through a relay dials it itself: hyper's pooled client
//! over [`MtlsTunnel`], the destination's TLS inside with the client's own roots and the URL's
//! host as its name. The route guard is checked before every connection, as reqwest's connector
//! layer does for other routes ([`super::Http::with_route`]).
//!
//! Bodies are not compressed: the request asks for none (`Accept-Encoding: identity`), and a
//! response with a content coding anyway is refused rather than read as the body.

use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::BoxFuture;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use picket_proxy::{MtlsTunnel, Tunnel};

use super::RouteGuard;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A pooled HTTPS client whose every connection goes through one relay. Cheap to clone.
#[derive(Clone)]
pub struct RelayClient {
    client: Arc<hyper_util::client::legacy::Client<Connector, reqwest::Body>>,
}

impl RelayClient {
    /// Connections through `relay`, each opened within `connect_timeout` (the relay's session and
    /// the destination's TLS) after `guard` admits it, the destination checked with `tls`.
    pub fn new(
        relay: MtlsTunnel,
        tls: rustls::ClientConfig,
        guard: Option<RouteGuard>,
        connect_timeout: Duration,
        idle: Duration,
        max_idle: usize,
    ) -> Self {
        let connector = Connector {
            relay,
            tls: Arc::new(tls),
            guard,
            connect_timeout,
        };
        let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(idle)
            .pool_max_idle_per_host(max_idle)
            .build(connector);
        Self {
            client: Arc::new(client),
        }
    }

    /// Sends `req` (an `https://` URL) and returns once its response head arrived.
    pub async fn execute(&self, req: reqwest::Request) -> Result<reqwest::Response, BoxError> {
        let mut req = http::Request::<reqwest::Body>::try_from(req)?;
        if let Ok(agent) = http::HeaderValue::from_str(&super::user_agent()) {
            req.headers_mut().entry(http::header::USER_AGENT).or_insert(agent);
        }
        req.headers_mut().insert(
            http::header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("identity"),
        );
        let resp = self.client.request(req).await?;
        // Every `Content-Encoding` field, each of which may list several codings.
        if resp
            .headers()
            .get_all(http::header::CONTENT_ENCODING)
            .iter()
            .any(|coding| !coding.as_bytes().trim_ascii().eq_ignore_ascii_case(b"identity"))
        {
            return Err("the server sent a content-encoded body, though asked for none".into());
        }
        Ok(reqwest::Response::from(resp.map(reqwest::Body::wrap)))
    }
}

#[derive(Clone)]
struct Connector {
    relay: MtlsTunnel,
    tls: Arc<rustls::ClientConfig>,
    guard: Option<RouteGuard>,
    connect_timeout: Duration,
}

impl tower::Service<http::Uri> for Connector {
    type Response = Conn;
    type Error = BoxError;
    type Future = BoxFuture<'static, Result<Conn, BoxError>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let me = self.clone();
        Box::pin(async move {
            if let Some(guard) = &me.guard {
                guard.check().await?;
            }
            let host = uri.host().ok_or("the URL has no host")?;
            let name = rustls_pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
                .map_err(|_| "the URL's host is not a TLS name")?;
            let deadline = tokio::time::Instant::now() + me.connect_timeout;
            let tunnel = me.relay.connect(deadline).await?;
            let tls = tokio_rustls::TlsConnector::from(me.tls).connect(name, tunnel);
            let tls = tokio::time::timeout_at(deadline, tls)
                .await
                .map_err(|_| "the destination's TLS handshake timed out")??;
            Ok(Conn(TokioIo::new(tls)))
        })
    }
}

/// A connection to the destination inside the relay's session.
struct Conn(TokioIo<tokio_rustls::client::TlsStream<Tunnel>>);

impl Connection for Conn {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.0.inner().get_ref().1.alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl hyper::rt::Read for Conn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Conn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
