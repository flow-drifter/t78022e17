//! `LookupCtx` (providers.md §4): what a module may use for one lookup provider. Its HTTP client
//! and DNS server client, the provider's own per-provider state, a wall clock, cancellation and
//! the call's deadline.
//!
//! Each lookup provider has its own `LookupCtx` and so its own connections (edge.md §10
//! "Connections"); saving a provider's config replaces them (the host builds a new context). `${secret:name}` references in the config are
//! resolved by the `LookupClient` before a call, so modules only see resolved values.
//!
//! The client implementations live with their users: on the edge, hyper + rustls with names
//! resolved through the edge's own unfiltered upstreams, and the upstream transports for DNS
//! servers (edge.md §6, §10); on core, core's resolver and `hickory-net` clients configured the
//! same way (core.md §7).

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::Clock;
pub use crate::http::HttpError;
use crate::http::{Head, Request};
use crate::time::Timestamp;
use crate::upstream::UpstreamProtocol;
use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::PoisonError;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------------------------
// HTTP

/// One HTTP request a module sends: a [`Request`], whose fields it reads as its own, and its bounds.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub request: Request,
    /// For the whole exchange, body included.
    pub timeout: Duration,
    /// The most body bytes to read; a longer body is [`HttpError::TooLarge`].
    pub max_body: usize,
}

impl Deref for HttpRequest {
    type Target = Request;

    fn deref(&self) -> &Request {
        &self.request
    }
}

/// An HTTP response with its whole (bounded) body: a [`Head`], whose fields it reads as its own. Its
/// `Debug` leaves out the headers' values and the body.
#[derive(Clone, Default)]
pub struct HttpResponse {
    pub head: Head,
    pub body: Bytes,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("head", &self.head)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Deref for HttpResponse {
    type Target = Head;

    fn deref(&self) -> &Head {
        &self.head
    }
}

/// The HTTP/2 client a lookup provider uses (providers.md §4).
///
/// Contract: HTTPS (rustls) with HTTP/2 where the server offers it; **no redirect is followed**
/// (a 3xx comes back as a response, providers.md §5 `http_json`), so credentials never cross a
/// redirect; `timeout` bounds the whole exchange, finding the host's address included; at most
/// `max_body` body bytes are read, after decoding the codings the client itself asked for. A body
/// in another coding may come back as it is, with its `Content-Encoding`. Response headers are
/// bounded (count and size) by the implementation; host names are resolved by the side's own
/// resolver.
#[async_trait::async_trait]
pub trait HttpClient: Send + Sync {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError>;
}

// ---------------------------------------------------------------------------------------------
// DNS servers

/// A DNS server a provider names (providers.md §5 `dns`), by IP: never resolved.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DnsServer {
    pub transport: UpstreamProtocol,
    pub ip: IpAddr,
    pub port: u16,
    /// The TLS name for `dot` and `doh`.
    pub tls_host: Option<String>,
    /// PEM text for `dot` and `doh`: the server's trust store; `None` = Mozilla's roots
    /// (as the host trusts them).
    pub trust_store: Option<String>,
    /// With `trust_store`: Mozilla's roots are trusted beside its certificates (the store's
    /// `mozilla_roots`, #73). Without one, Mozilla's roots alone are.
    pub mozilla_roots: bool,
    /// The DoH path.
    pub path: Option<String>,
    /// The proxy its connections tunnel through (#66): a member of an upstream group with a
    /// route, `dot` or `doh` only; `None` for direct. Each side dials it through its own route
    /// for that proxy and never connects directly when the route fails.
    pub proxy: Option<String>,
}

impl fmt::Debug for DnsServer {
    // A trust store is long and uninteresting in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsServer")
            .field("transport", &self.transport)
            .field("ip", &self.ip)
            .field("port", &self.port)
            .field("tls_host", &self.tls_host)
            .field("trust_store", &self.trust_store.as_ref().map(|_| "…"))
            .field("mozilla_roots", &self.mozilla_roots)
            .field("path", &self.path)
            .field("proxy", &self.proxy)
            .finish()
    }
}

/// Why a DNS server gave no answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum DnsClientError {
    #[error("timed out")]
    Timeout,
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("answer over the size limit")]
    TooLarge,
    /// This sender confirmed no usable route exists to the server or proxy next hop.
    #[error("route unavailable: {0}")]
    RouteUnavailable(String),
}

/// The server client (providers.md §4): sends one query to a server the provider names and
/// returns the raw answer, unchecked (the module checks it with picket-wire's upstream-answer
/// code). `udp`, `tcp`, `dot` (one length-prefixed message) or `doh` (POST
/// `application/dns-message` to `path`); on the edge over the upstream transports (edge.md §6),
/// never an upstream group, and the answer never enters the DNS cache. UDP answers are read up to
/// 65,535 bytes; TCP, DoT and DoH answers are bounded by their 16-bit length or the DNS maximum.
#[async_trait::async_trait]
pub trait DnsServerClient: Send + Sync {
    async fn query(
        &self,
        server: &DnsServer,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DnsClientError>;
}

/// A server client for sides that have none: every query fails to connect.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDnsClient;

#[async_trait::async_trait]
impl DnsServerClient for NoDnsClient {
    async fn query(&self, _: &DnsServer, _: &[u8], _: Duration) -> Result<Vec<u8>, DnsClientError> {
        Err(DnsClientError::Connect("no DNS server client".into()))
    }
}

/// An HTTP client for sides that have none: every request is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHttpClient;

#[async_trait::async_trait]
impl HttpClient for NoHttpClient {
    async fn send(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Refused("no HTTP client".into()))
    }
}

/// The connections of one lookup provider, built by the host for it.
#[derive(Clone)]
pub struct Connections {
    pub http: Arc<dyn HttpClient>,
    pub dns: Arc<dyn DnsServerClient>,
}

impl Connections {
    /// Connections that refuse everything (tests, or a side without one of the clients).
    pub fn none() -> Self {
        Self {
            http: Arc::new(NoHttpClient),
            dns: Arc::new(NoDnsClient),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// LookupCtx

type StateMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>>;

/// What a module gets for one lookup provider (providers.md §4). The `LookupClient` hands each
/// call a view of the provider's context carrying the call's deadline ([`Self::deadline`]);
/// connections and state are the provider's, shared by every view.
pub struct LookupCtx {
    shared: Arc<Shared>,
    deadline: Option<tokio::time::Instant>,
}

struct Shared {
    provider_id: Arc<str>,
    http: Arc<dyn HttpClient>,
    dns: Arc<dyn DnsServerClient>,
    clock: Arc<dyn Clock>,
    cancel: CancellationToken,
    state: Mutex<StateMap>,
}

impl fmt::Debug for LookupCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupCtx")
            .field("provider_id", &self.shared.provider_id)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl LookupCtx {
    pub fn new(
        provider_id: &str,
        conns: Connections,
        clock: Arc<dyn Clock>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                provider_id: provider_id.into(),
                http: conns.http,
                dns: conns.dns,
                clock,
                cancel,
                state: Mutex::new(HashMap::new()),
            }),
            deadline: None,
        }
    }

    /// The same provider context for one call that the caller drops at `deadline`
    /// (`after_answer_timeout_ms` after it started).
    pub fn with_deadline(&self, deadline: tokio::time::Instant) -> Self {
        Self {
            shared: self.shared.clone(),
            deadline: Some(deadline),
        }
    }

    /// The same provider context for one call, whose caller may have said when it drops it.
    #[cfg(feature = "plugin")]
    pub(crate) fn for_call(&self, deadline: Option<tokio::time::Instant>) -> Self {
        Self {
            shared: self.shared.clone(),
            deadline,
        }
    }

    /// When the caller drops this call, if it said: a module that tries several servers in turn
    /// fits its per-server timeouts into the time left (providers.md §5 `dns` "Transport").
    pub fn deadline(&self) -> Option<tokio::time::Instant> {
        self.deadline
    }

    /// What a host that runs the module in another process answers it from.
    pub fn connections(&self) -> Connections {
        Connections {
            http: self.shared.http.clone(),
            dns: self.shared.dns.clone(),
        }
    }

    /// The wall clock, for the same.
    pub fn clock(&self) -> Arc<dyn Clock> {
        self.shared.clock.clone()
    }

    /// The lookup provider's id (not the module id).
    pub fn provider_id(&self) -> &str {
        &self.shared.provider_id
    }

    /// The provider's HTTP/2 client.
    pub fn http(&self) -> &dyn HttpClient {
        &*self.shared.http
    }

    /// The provider's DNS server client.
    pub fn dns(&self) -> &dyn DnsServerClient {
        &*self.shared.dns
    }

    /// Wall-clock now.
    pub fn now(&self) -> Timestamp {
        self.shared.clock.now()
    }

    /// Cancelled when the provider's client is dropped (no profile attaches it any more).
    pub fn cancelled(&self) -> &CancellationToken {
        &self.shared.cancel
    }

    /// Per-provider state a module keeps (e.g. which `dns` servers failed recently), one value
    /// per type, created on first use. It lives as long as this context: a config change
    /// starts over.
    pub fn state<T: Default + Send + Sync + 'static>(&self) -> Arc<T> {
        let mut map = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Arc::new(T::default()) as Arc<dyn Any + Send + Sync>);
        match Arc::clone(entry).downcast::<T>() {
            Ok(v) => v,
            // Unreachable: the key is T's TypeId. Replace rather than panic.
            Err(_) => {
                let v = Arc::new(T::default());
                *entry = v.clone();
                v
            }
        }
    }

    /// The config parsed as `T`, kept until the config changes, so a module doesn't
    /// deserialise (and re-validate) its config on every call. The parse error's message is
    /// redacted by the `LookupClient` before it goes anywhere.
    pub fn parsed<T>(&self, cfg: &serde_json::Value) -> Result<Arc<T>, serde_json::Error>
    where
        T: DeserializeOwned + Send + Sync + 'static,
    {
        let slot = self.state::<ParsedSlot<T>>();
        let mut guard = slot.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((raw, parsed)) = guard.as_ref()
            && raw == cfg
        {
            return Ok(parsed.clone());
        }
        let parsed = Arc::new(T::deserialize(cfg)?);
        *guard = Some((cfg.clone(), parsed.clone()));
        Ok(parsed)
    }
}

struct ParsedSlot<T>(Mutex<Option<(serde_json::Value, Arc<T>)>>);

impl<T> Default for ParsedSlot<T> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}
