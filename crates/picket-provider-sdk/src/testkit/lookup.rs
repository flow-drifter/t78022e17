//! Lookup clients answering from a closure and recording what they were sent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::lock;
use crate::http::Head;
use crate::lookup::{
    Connections, DnsClientError, DnsServer, DnsServerClient, HttpClient, HttpError, HttpRequest, HttpResponse,
};

type HttpFn = dyn Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync;

/// An HTTP client answering from a closure, after an optional delay.
pub struct MockHttp {
    respond: Box<HttpFn>,
    delay: Duration,
    pub requests: Mutex<Vec<HttpRequest>>,
}

impl MockHttp {
    pub fn new(
        respond: impl Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            respond: Box::new(respond),
            delay: Duration::ZERO,
            requests: Mutex::new(Vec::new()),
        })
    }

    pub fn with_delay(
        delay: Duration,
        respond: impl Fn(&HttpRequest) -> Result<HttpResponse, HttpError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            respond: Box::new(respond),
            delay,
            requests: Mutex::new(Vec::new()),
        })
    }

    /// A response with this status, headers and body.
    pub fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
        let mut map = http::HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(k), Ok(v)) = (
                http::HeaderName::from_bytes(k.as_bytes()),
                http::HeaderValue::from_str(v),
            ) {
                map.append(k, v);
            }
        }
        HttpResponse {
            head: Head {
                status: http::StatusCode::from_u16(status).expect("a status code"),
                headers: map,
            },
            body: bytes::Bytes::copy_from_slice(body),
        }
    }

    pub fn sent(&self) -> Vec<HttpRequest> {
        lock(&self.requests).clone()
    }
}

#[async_trait::async_trait]
impl HttpClient for MockHttp {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        lock(&self.requests).push(req.clone());
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let resp = (self.respond)(&req)?;
        if resp.body.len() > req.max_body {
            return Err(HttpError::TooLarge(req.max_body as u64));
        }
        Ok(resp)
    }
}

type DnsFn = dyn Fn(&DnsServer, &[u8]) -> Result<Vec<u8>, DnsClientError> + Send + Sync;

/// A DNS server client answering from a closure; `delays` holds per-IP delays.
pub struct MockDns {
    respond: Box<DnsFn>,
    pub delays: Mutex<Vec<(std::net::IpAddr, Duration)>>,
    pub queries: Mutex<Vec<(DnsServer, Vec<u8>)>>,
}

impl MockDns {
    pub fn new(
        respond: impl Fn(&DnsServer, &[u8]) -> Result<Vec<u8>, DnsClientError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            respond: Box::new(respond),
            delays: Mutex::new(Vec::new()),
            queries: Mutex::new(Vec::new()),
        })
    }

    pub fn delay(&self, ip: std::net::IpAddr, d: Duration) {
        lock(&self.delays).push((ip, d));
    }

    pub fn sent(&self) -> Vec<(DnsServer, Vec<u8>)> {
        lock(&self.queries).clone()
    }
}

#[async_trait::async_trait]
impl DnsServerClient for MockDns {
    async fn query(
        &self,
        server: &DnsServer,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DnsClientError> {
        lock(&self.queries).push((server.clone(), query.to_vec()));
        let delay = lock(&self.delays)
            .iter()
            .find(|(ip, _)| *ip == server.ip)
            .map(|(_, d)| *d);
        if let Some(d) = delay {
            if d >= timeout {
                tokio::time::sleep(timeout).await;
                return Err(DnsClientError::Timeout);
            }
            tokio::time::sleep(d).await;
        }
        (self.respond)(server, query)
    }
}

/// Connections from mock clients.
pub fn connections(http: Arc<dyn HttpClient>, dns: Arc<dyn DnsServerClient>) -> Connections {
    Connections { http, dns }
}
