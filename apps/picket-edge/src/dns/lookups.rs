//! Sync lookup clients (edge.md §10, providers.md §4–§5): one picket-lookup [`LookupClient`] per
//! configured lookup provider, updated in place on activation (keeping its RAM tier, breaker,
//! pause and token bucket), dropped when no profile attaches it `before_answer` any more.
//!
//! - Only providers some profile attaches `before_answer` get a client, whatever else the config lists
//!   ([`super::runtime::required_providers`], #44). A dropped client's module, connections, RAM
//!   tier and verdict set go once the calls still running let go of them.
//! - Each provider gets its own connections ([`EdgeConnections`]): an HTTP client (hyper +
//!   rustls, no redirects, bounded) whose host names resolve through the edge's own upstreams,
//!   unfiltered, and a DNS server client over the upstream transports (servers by IP, never an
//!   upstream group; answers never enter the DNS cache).
//! - Late answers become `lookup` records, one for each profile that waited.
//! - Heartbeat metrics: each client's running totals, plus those of clients dropped earlier in
//!   this process, so a provider dropped and attached again never counts backwards.
//! - The verdict-set tier is attached by [`crate::bundles`] (edge.md §10); a new client starts
//!   without one. Until the wall clock is synchronised the tier answers nothing (README §2
//!   Clocks: a record's expiry can't be judged), see [`crate::bundles::verdicts`].
//! - Queries don't read these clients directly: each publication captures their settings and
//!   sets ([`Lookups::snapshots`], [`super::services::Services`], #153 §3.6), and a query looks
//!   up through the snapshot it took.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;

use picket_api::edge_config::EdgeConfig;
use picket_api::histogram::Histogram;
use picket_api::logs::LogRecord;
use picket_api::reason::Reason;
use picket_api::session::{LookupMetrics, MAX_LOOKUP_PROVIDERS};
use picket_lookup::{
    ClientOptions, ConnectionFactory, Connections, DnsClientError, DnsServer, DnsServerClient, LateAnswer,
    LookupClient, ProviderSpec, Registry, Role,
};

use super::resolve::Resolver;
use super::upstream::transport::{Endpoint, Transport, TxError};
use crate::logs::{LogProducer, placeholder_header};
use std::sync::PoisonError;

/// Most DNS servers one provider keeps transports for (providers.md §5: 1–8 servers).
const MAX_SERVERS: usize = 16;

/// The bound on an error's text. It is far over what the `LookupClient` keeps of a message
/// ([`picket_lookup::client::MAX_MESSAGE`]): that one removes the provider's secrets and shortens
/// afterwards, and wouldn't recognise a secret that was cut in half here.
const MAX_ERROR: usize = 8 << 10;

/// The upstream group a provider's host names resolve through when it names none (`dns_group`): one of
/// the system's while the edge has it, as the first group can be a forward zone's.
pub(crate) fn default_group(cfg: &EdgeConfig) -> Option<&str> {
    let groups = &cfg.upstream_groups;
    ["cloudflare", "cloudflare-security"]
        .into_iter()
        .find(|id| groups.contains_key(*id))
        .or_else(|| groups.keys().next().map(String::as_str))
}

/// An error of a provider's connection as text for its caller, on one line.
pub(super) fn error_text(e: impl std::fmt::Display) -> String {
    crate::diag::cap_to(e, MAX_ERROR)
}

/// A provider's DNS server client: the upstream transports, one per server it names. A server
/// with a proxy (a member of a routed group, #66) is dialed through the edge's route for it
/// ([`super::upstream::route`]); a proxy the config lacks fails the query, never goes direct.
/// A server may offer TLS 1.2 only, as with core's client, which runs the self-tests: the upstreams
/// that carry the clients' queries must offer TLS 1.3.
pub struct EdgeDnsClient {
    names: Arc<UpstreamNames>,
    transports: Mutex<HashMap<(Endpoint, Option<String>), Transported>>,
}

/// A server's transport and the route it was built on.
struct Transported {
    route: Option<Arc<super::upstream::route::Route>>,
    transport: Arc<Transport>,
}

impl EdgeDnsClient {
    pub fn new(names: Arc<UpstreamNames>) -> Self {
        Self {
            names,
            transports: Mutex::new(HashMap::new()),
        }
    }

    fn transport(&self, server: &DnsServer) -> Result<Arc<Transport>, DnsClientError> {
        let ep = Endpoint {
            protocol: server.transport,
            ip: server.ip,
            port: server.port,
            tls_host: server.tls_host.clone(),
            trust_store: server.trust_store.clone(),
            mozilla_roots: server.mozilla_roots,
            path: server.path.clone(),
        };
        let route = match &server.proxy {
            None => None,
            Some(p) => Some(
                self.names
                    .route(p)
                    .ok_or_else(|| DnsClientError::Connect(format!("proxy {p} isn't in the config")))?,
            ),
        };
        let key = (ep, server.proxy.clone());
        let mut g = self.transports.lock().unwrap_or_else(PoisonError::into_inner);
        // A proxy edited since is a new route: its transport is built again.
        if let Some(t) = g.get(&key).filter(|t| match (&t.route, &route) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }) {
            return Ok(Arc::clone(&t.transport));
        }
        let t = Transport::routed(&key.0, route.clone(), false)
            .map_err(|e| DnsClientError::Connect(error_text(format_args!("{e:#}"))))?;
        if g.len() < MAX_SERVERS || g.contains_key(&key) {
            g.insert(
                key,
                Transported {
                    route,
                    transport: Arc::clone(&t),
                },
            );
        }
        Ok(t)
    }
}

#[async_trait]
impl DnsServerClient for EdgeDnsClient {
    async fn query(
        &self,
        server: &DnsServer,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DnsClientError> {
        let routes = self.names.route_selector();
        if let Some(proxy) = &server.proxy {
            let route = self
                .names
                .route(proxy)
                .ok_or_else(|| DnsClientError::Connect(format!("proxy {proxy} isn't in the config")))?;
            if let Some(skip) = routes.check_proxy(route.address().ip(), true).skip_reason() {
                return Err(DnsClientError::RouteUnavailable(skip.description().into()));
            }
        } else if let Some(skip) = routes.check(server.ip).skip_reason() {
            return Err(DnsClientError::RouteUnavailable(skip.description().into()));
        }
        let t = self.transport(server)?;
        t.query(query, timeout, None).await.map_err(|e| match e {
            TxError::Timeout => DnsClientError::Timeout,
            TxError::Connect(m) => DnsClientError::Connect(m),
            TxError::BackingOff => DnsClientError::Connect("reconnect backing off".into()),
            TxError::Transport(m) => DnsClientError::Transport(m),
            TxError::TooLarge => DnsClientError::TooLarge,
            TxError::Mismatch => DnsClientError::Transport("answer for another question".into()),
        })
    }
}

/// Why resolving a provider's hostname failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    RouteUnavailable(String),
    Other(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RouteUnavailable(r) | Self::Other(r) => f.write_str(r),
        }
    }
}

/// Resolves provider host names through the edge's own upstreams, unfiltered.
pub struct UpstreamNames {
    resolver: Weak<Resolver>,
    group: ArcSwap<Option<Arc<str>>>,
}

impl UpstreamNames {
    /// Names that resolve through `resolver`'s upstreams.
    pub(crate) fn new(resolver: Weak<Resolver>) -> Self {
        Self {
            resolver,
            group: ArcSwap::from_pointee(None),
        }
    }

    /// Names that resolve nothing (tests that use IP literals only).
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        Self {
            resolver: Weak::new(),
            group: ArcSwap::from_pointee(None),
        }
    }

    /// The edge's route through proxy `id` (#66), as the config in force has it.
    pub fn route(&self, id: &str) -> Option<Arc<super::upstream::route::Route>> {
        self.resolver.upgrade()?.pool.routes.get(id)
    }

    /// The edge's sender-specific route selector.
    pub fn route_selector(&self) -> Arc<picket_proxy::RouteSelector> {
        self.resolver
            .upgrade()
            .map(|r| Arc::clone(&r.pool.route_selector))
            .unwrap_or_else(picket_proxy::RouteSelector::system)
    }

    /// The A and AAAA addresses of `host` (A first), through `group` when given (a provider's
    /// `dns_group`), else through the edge's default.
    pub async fn lookup_in(&self, host: &str, group: Option<&str>) -> Result<Vec<IpAddr>, ResolveError> {
        let resolver = self
            .resolver
            .upgrade()
            .ok_or_else(|| ResolveError::Other("shutting down".into()))?;
        let group: Arc<str> = match group {
            Some(g) => g.into(),
            None => self
                .group
                .load_full()
                .as_ref()
                .clone()
                .ok_or_else(|| ResolveError::Other("no upstream group to resolve with".into()))?,
        };
        let name = picket_wire::WireName::from_text(host)
            .map_err(|_| ResolveError::Other(format!("bad host name {host:?}")))?;
        // The group now: a provider's host is resolved outside any query's snapshot.
        let g = resolver
            .pool
            .group(&group)
            .ok_or_else(|| ResolveError::Other(format!("upstream group {group} isn't configured")))?;
        let (encrypted, generation) = (g.encrypted, g.generation);
        let mut out = vec![];
        let mut last_err = None;
        for qtype in [picket_wire::types::rtype::A, picket_wire::types::rtype::AAAA] {
            let key = super::cache::KeyRef::new(
                name.as_name(),
                qtype,
                picket_wire::types::class::IN,
                super::upstream::upstream_do(encrypted, false, false),
                false,
                &group,
                generation,
            );
            // A provider's host is resolved under the cache settings current now: no query
            // snapshot is involved.
            let stale_max_s = resolver.cache.settings().stale_max_s;
            let entry = match resolver.cache.get(&key, std::time::Instant::now(), stale_max_s) {
                super::cache::Lookup::Fresh { entry, .. } => Ok(entry),
                _ => resolver.fetch(&key, &g).await.map(|f| Arc::clone(&f.entry)),
            };
            match entry {
                Ok(e) => out.extend(
                    e.value
                        .facts()
                        .addrs
                        .iter()
                        .filter(|a| !a.source.is_hint())
                        .map(|a| a.ip),
                ),
                Err(f) => last_err = Some(f.cause.as_str()),
            }
        }
        if out.is_empty() {
            if !g.upstreams.is_empty() {
                let mut skip_reason = None;
                let all_unroutable = g.upstreams.iter().all(|u| {
                    if let Some(r) = resolver.pool.route_status(u).skip_reason() {
                        skip_reason.get_or_insert(r);
                        true
                    } else {
                        false
                    }
                });
                if all_unroutable && let Some(r) = skip_reason {
                    return Err(ResolveError::RouteUnavailable(r.description().to_owned()));
                }
            }
            return Err(ResolveError::Other(format!(
                "{host} has no address{}",
                last_err.map(|c| format!(" (upstream {c})")).unwrap_or_default()
            )));
        }
        Ok(out)
    }
}

/// Builds each provider's own connections.
pub struct EdgeConnections {
    pub names: Arc<UpstreamNames>,
    /// Extra roots for HTTPS APIs (tests; production uses the Mozilla roots).
    pub http_roots: Option<Arc<str>>,
    /// The live HTTP clients by provider, for [`Lookups::http_tls_builds`].
    pub http: Mutex<HashMap<String, Weak<super::http_client::EdgeHttpClient>>>,
}

impl EdgeConnections {
    pub fn factory(self: &Arc<Self>) -> ConnectionFactory {
        let me = Arc::clone(self);
        Arc::new(move |spec: &ProviderSpec| {
            let provider = spec.id.as_str();
            // Cheap until used: the HTTP client builds its TLS configuration for its first
            // connection, the DNS client a transport per server it queries (#44). Its roots are
            // the provider's trust store when it names one, alone or beside the Mozilla roots as
            // the store says (#73); a new store is a new client.
            let http = Arc::new(
                super::http_client::EdgeHttpClient::with_trust_store(
                    Arc::clone(&me.names),
                    spec.trust_store.as_deref().map(Arc::from),
                    spec.mozilla_roots,
                    me.http_roots.clone(),
                )
                .routed(spec.proxy.as_deref(), spec.dns_group.as_deref()),
            );
            let mut made = me.http.lock().unwrap_or_else(PoisonError::into_inner);
            made.retain(|_, w| w.strong_count() > 0);
            made.insert(provider.to_owned(), Arc::downgrade(&http));
            Connections {
                http,
                dns: Arc::new(EdgeDnsClient::new(Arc::clone(&me.names))),
            }
        })
    }
}

/// The lookup clients.
pub struct Lookups {
    clients: ArcSwap<HashMap<String, Arc<LookupClient>>>,
    registry: Arc<Registry>,
    connections: Arc<EdgeConnections>,
    retired: Mutex<BTreeMap<String, LookupMetrics>>,
    logs: LogProducer,
    /// The secret values from the edge's envelope (`crate::secrets`), and the definitions the
    /// clients were last built from: a new envelope re-resolves them in place.
    secrets: ArcSwap<BTreeMap<String, String>>,
    specs: Mutex<HashMap<String, ProviderSpec>>,
    configure_lock: Mutex<()>,
}

impl Lookups {
    /// With another module registry (tests use scripted modules) and extra HTTPS roots.
    pub fn with_registry(
        resolver: Weak<Resolver>,
        logs: LogProducer,
        registry: Arc<Registry>,
        http_roots: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            clients: ArcSwap::from_pointee(HashMap::new()),
            registry,
            connections: Arc::new(EdgeConnections {
                names: Arc::new(UpstreamNames::new(resolver)),
                http_roots: http_roots.map(Arc::from),
                http: Mutex::new(HashMap::new()),
            }),
            retired: Mutex::new(BTreeMap::new()),
            logs,
            secrets: ArcSwap::from_pointee(BTreeMap::new()),
            specs: Mutex::new(HashMap::new()),
            configure_lock: Mutex::new(()),
        })
    }

    pub fn module_ids(&self) -> Vec<String> {
        self.registry.ids()
    }

    pub fn check_availability(&self, config: &EdgeConfig) -> Result<(), Reason> {
        for id in super::runtime::required_providers(config) {
            let provider = config.lookup_providers.get(id).ok_or_else(|| {
                let missing = Reason::from("missing synchronous lookup provider \"");
                missing.lookup_provider(id).text('"')
            })?;
            if !self.registry.contains(&provider.module) {
                return Err(Reason::from("synchronous lookup provider \"")
                    .lookup_provider(id)
                    .text(format!("\" needs unavailable module {:?}", provider.module)));
            }
        }
        Ok(())
    }

    fn late_sink(&self) -> picket_lookup::LateSink {
        let logs = self.logs.clone();
        Arc::new(move |late: LateAnswer| {
            for tag in &late.tags {
                logs.emit(LogRecord::Lookup(
                    late.to_record(placeholder_header(), Some(tag.to_string())),
                ));
            }
        })
    }

    /// Sets the secret values the clients resolve `${secret:name}` with (the edge's envelope,
    /// decision record 0131) and re-resolves the running clients in place: their RAM tiers,
    /// breakers and verdict sets stay. A reference with no value leaves its client making no calls
    /// (its cache tiers still answer).
    pub fn set_secrets(&self, values: Arc<BTreeMap<String, String>>) {
        let _g = self.configure_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if **self.secrets.load() == *values {
            return;
        }
        self.secrets.store(Arc::clone(&values));
        let specs = self.specs.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let clients = self.clients.load_full();
        for (id, c) in clients.iter() {
            if let Some(spec) = specs.get(id) {
                c.update(spec.clone(), &values);
            }
        }
    }

    /// Applies a config (edge.md §13 "Lookup clients survive config activations").
    pub fn configure(&self, cfg: &EdgeConfig) {
        let _g = self.configure_lock.lock().unwrap_or_else(PoisonError::into_inner);
        picket_lookup::user_agent::set_chrome_major(cfg.chrome_major);
        let secrets = self.secrets.load_full();
        let mut specs = HashMap::new();
        let group = default_group(cfg);
        self.connections
            .names
            .group
            .store(Arc::new(group.map(Into::into)));
        let old = self.clients.load_full();
        let mut next = HashMap::new();
        // Only providers a profile attaches sync, even if the config lists more (#44).
        let required = super::runtime::required_providers(cfg);
        for (id, pc) in cfg
            .lookup_providers
            .iter()
            .filter(|(id, _)| required.contains(id.as_str()))
        {
            let spec = ProviderSpec::from_edge(id, pc);
            specs.insert(id.clone(), spec.clone());
            match old.get(id) {
                Some(c) => {
                    c.update(spec, &secrets);
                    next.insert(id.clone(), Arc::clone(c));
                }
                None => {
                    let opts = ClientOptions::new(
                        Role::Edge,
                        Arc::clone(&self.registry),
                        self.connections.factory(),
                    );
                    let c = Arc::new(LookupClient::new(spec, &secrets, opts));
                    c.set_late_sink(Some(self.late_sink()));
                    // The verdict-set tier is attached by the activator (edge.md §10).
                    c.set_verdict_set(None);
                    // A provider attached again: its earlier totals carry on.
                    next.insert(id.clone(), c);
                }
            }
        }
        // Dropped providers: keep their running totals (api.md §3 running totals).
        let mut retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
        for (id, c) in old.iter() {
            if !next.contains_key(id) {
                let m = c.metrics();
                let e = retired.entry(id.clone()).or_default();
                add_counters(e, &m);
            }
        }
        self.clients.store(Arc::new(next));
        drop(retired);
        *self.specs.lock().unwrap_or_else(PoisonError::into_inner) = specs;
        // `old` still holds every dropped provider's client, and through it its HTTP client.
        drop(old);
        // Forget HTTP clients no provider holds any more (#44).
        let mut made = self
            .connections
            .http
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        made.retain(|_, w| w.strong_count() > 0);
    }

    pub fn get(&self, id: &str) -> Option<Arc<LookupClient>> {
        self.clients.load().get(id).cloned()
    }

    /// Every client's settings and verdict set now, fixed for one publication (#153 §3.6,
    /// [`super::services::Services`]).
    pub fn snapshots(&self) -> HashMap<String, picket_lookup::ClientSnapshot> {
        self.clients
            .load()
            .iter()
            .map(|(id, c)| (id.clone(), c.snapshot()))
            .collect()
    }

    /// How many times `provider`'s live HTTP client built its TLS configuration (0 or 1); `None`
    /// without a live client (#44).
    pub fn http_tls_builds(&self, provider: &str) -> Option<u32> {
        let made = self
            .connections
            .http
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        made.get(provider).and_then(Weak::upgrade).map(|c| c.tls_builds())
    }

    pub fn ids(&self) -> Vec<String> {
        let mut v: Vec<String> = self.clients.load().keys().cloned().collect();
        v.sort();
        v
    }

    /// `flush.lookups.<provider>`: empties that provider's RAM tier. Unknown providers are fine
    /// (nothing to flush).
    pub fn flush(&self, id: &str) {
        if let Some(c) = self.get(id) {
            c.flush();
        }
    }

    pub fn flush_all(&self) {
        for c in self.clients.load().values() {
            c.flush();
        }
    }

    /// The heartbeat's `lookups`: running totals per provider. Every active provider is in it;
    /// dropped ones only fill the room left up to [`MAX_LOOKUP_PROVIDERS`], as core cuts a longer
    /// list by id and could cut an active one.
    pub fn metrics(&self) -> BTreeMap<String, LookupMetrics> {
        // Held to the end: `configure` moves a client from one map to the other under it.
        let retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
        let clients = self.clients.load();
        let mut out = BTreeMap::new();
        for (id, c) in clients.iter() {
            // The live client's own metrics, so its state and gauges are what it reports now.
            let mut m = c.metrics();
            if let Some(earlier) = retired.get(id) {
                add_counters(&mut m, earlier);
            }
            out.insert(id.clone(), m);
        }
        let room = MAX_LOOKUP_PROVIDERS.saturating_sub(out.len());
        out.extend(
            retired
                .iter()
                .filter(|(id, _)| !clients.contains_key(*id))
                .take(room)
                .map(|(id, m)| (id.clone(), m.clone())),
        );
        out
    }
}

fn add_hist(a: &mut Histogram, b: &Histogram) {
    let Histogram { buckets, sum, count } = b;
    if a.buckets.len() < buckets.len() {
        a.buckets.resize(buckets.len(), 0);
    }
    for (x, y) in a.buckets.iter_mut().zip(buckets) {
        *x = x.saturating_add(*y);
    }
    a.sum = a.sum.saturating_add(*sum);
    a.count = a.count.saturating_add(*count);
}

/// Adds `b`'s running totals to `a`'s; `a` keeps its own gauges and state.
///
/// Destructures without `..`, so a new field fails to compile until it is sorted into one or
/// the other here.
fn add_counters(a: &mut LookupMetrics, b: &LookupMetrics) {
    let LookupMetrics {
        calls,
        call_ms,
        timeouts,
        late,
        errors,
        rejected,
        refused,
        auth_errors,
        paused,
        cache_hits,
        set_hits,
        cache_misses,
        evictions,
        breaker_open: _,
        entries: _,
        bytes: _,
        inflight: _,
        state: _,
        retry_after_s: _,
        cache_generation: _,
    } = b;
    add_hist(&mut a.call_ms, call_ms);
    a.calls = a.calls.saturating_add(*calls);
    a.timeouts = a.timeouts.saturating_add(*timeouts);
    a.late = a.late.saturating_add(*late);
    a.errors = a.errors.saturating_add(*errors);
    a.rejected = a.rejected.saturating_add(*rejected);
    a.refused = a.refused.saturating_add(*refused);
    a.auth_errors = a.auth_errors.saturating_add(*auth_errors);
    a.paused = a.paused.saturating_add(*paused);
    a.cache_hits = a.cache_hits.saturating_add(*cache_hits);
    a.set_hits = a.set_hits.saturating_add(*set_hits);
    a.cache_misses = a.cache_misses.saturating_add(*cache_misses);
    a.evictions = a.evictions.saturating_add(*evictions);
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::session::LookupClientState;

    /// An error keeps a secret whole that is anywhere near the `LookupClient`'s own cut, so that one
    /// can remove it.
    #[test]
    fn an_error_reaches_the_lookup_client_unshortened() {
        let long = format!("{}secret refused", "x".repeat(picket_lookup::client::MAX_MESSAGE));
        assert_eq!(error_text(&long), long);
        assert!(error_text("x".repeat(2 * MAX_ERROR)).len() < MAX_ERROR + 8);
    }

    /// #66: a `dns` provider's server with a proxy the config doesn't define fails its query:
    /// it is never asked directly.
    #[tokio::test]
    async fn a_server_through_an_unknown_proxy_fails_and_is_never_asked_directly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = EdgeDnsClient::new(Arc::new(UpstreamNames::detached()));
        let server = DnsServer {
            transport: picket_api::edge_config::UpstreamProtocol::Dot,
            ip: addr.ip(),
            port: addr.port(),
            tls_host: Some("dns.example".into()),
            trust_store: None,
            mozilla_roots: false,
            path: None,
            proxy: Some("relay".into()),
        };
        let q = vec![0u8; 12];
        let err = client
            .query(&server, &q, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, DnsClientError::Connect(m) if m.contains("relay")),
            "{err:?}"
        );
        let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(accepted.is_err(), "nothing connected to the server");
    }

    /// Queries to one server share its transport. An edited proxy is a new route: the transport built on the
    /// old one isn't used any more. No more than so many are kept.
    #[tokio::test]
    async fn a_servers_transport_is_reused_until_its_proxy_is_edited() {
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let pool = super::super::upstream::UpstreamPool::new(
            crate::metrics::Metrics::new(),
            crate::conditions::Conditions::new(logs),
        );
        let resolver = Resolver::new(
            super::super::cache::DnsCache::new(Default::default()),
            Arc::clone(&pool),
        );
        let proxied_through = |address: &str| {
            let mut c = cfg(serde_json::json!({}), &[]);
            c.proxies = serde_json::from_value(
                serde_json::json!({"relay": {"protocol": "http", "address": address}}),
            )
            .unwrap();
            pool.configure(&c);
        };
        proxied_through("127.0.0.1:3128");
        let client = EdgeDnsClient::new(Arc::new(UpstreamNames::new(Arc::downgrade(&resolver))));
        let server = |port: u16, proxy: Option<&str>| DnsServer {
            transport: picket_api::edge_config::UpstreamProtocol::Dot,
            ip: std::net::Ipv4Addr::LOCALHOST.into(),
            port,
            tls_host: Some("dns.example".into()),
            trust_store: None,
            mozilla_roots: true,
            path: None,
            proxy: proxy.map(Into::into),
        };
        let get = |s: &DnsServer| client.transport(s).unwrap();

        let (direct, relayed) = (server(1, None), server(1, Some("relay")));
        let (d, r) = (get(&direct), get(&relayed));
        assert!(!Arc::ptr_eq(&d, &r));
        assert!(Arc::ptr_eq(&d, &get(&direct)));
        assert!(Arc::ptr_eq(&r, &get(&relayed)));

        proxied_through("127.0.0.1:3129");
        let new = get(&relayed);
        assert!(!Arc::ptr_eq(&r, &new), "still through the old proxy");
        assert!(Arc::ptr_eq(&new, &get(&relayed)));
        assert!(Arc::ptr_eq(&d, &get(&direct)));

        for port in 2..100 {
            get(&server(port, None));
        }
        assert_eq!(client.transports.lock().unwrap().len(), MAX_SERVERS);
    }

    #[test]
    fn every_running_total_is_added_and_no_gauge() {
        let earlier = LookupMetrics {
            calls: 1,
            call_ms: Histogram {
                buckets: vec![1, 2],
                sum: 9,
                count: 3,
            },
            timeouts: 2,
            late: 3,
            errors: 4,
            rejected: 5,
            refused: 6,
            auth_errors: 7,
            breaker_open: 1,
            paused: 8,
            cache_hits: 9,
            set_hits: 10,
            cache_misses: 11,
            evictions: 12,
            entries: 13,
            bytes: 14,
            inflight: Some(15),
            state: LookupClientState::Refused,
            retry_after_s: Some(16),
            cache_generation: Some("0123456789abcdef".into()),
        };
        let mut a = LookupMetrics::default();
        add_counters(&mut a, &earlier);
        let once = LookupMetrics {
            breaker_open: 0,
            entries: 0,
            bytes: 0,
            inflight: None,
            state: LookupClientState::Active,
            retry_after_s: None,
            cache_generation: None,
            ..earlier.clone()
        };
        assert_eq!(a, once);
        add_counters(&mut a, &earlier);
        assert_eq!((a.calls, a.refused, a.auth_errors), (2, 12, 14));
        assert_eq!(a.call_ms.buckets, [2, 4]);
    }

    /// The heartbeat's entry is the live client's own metrics. A client that is dropped leaves its
    /// totals, not its state, retry time or generation; a new one adds to those totals.
    #[tokio::test(start_paused = true)]
    async fn the_heartbeat_holds_all_of_a_clients_metrics_and_a_dropped_ones_totals() {
        use picket_lookup::testkit::ScriptedModule;
        use picket_lookup::{Answer, LookupError, Verdict};
        let module = ScriptedModule::new("http_json", |_, _, n| {
            Box::pin(async move {
                match n {
                    1 => Err(LookupError::Refused {
                        retry_after: None,
                        message: "no".into(),
                    }),
                    2 => Err(LookupError::InvalidCredentials(anyhow::anyhow!("no"))),
                    _ => Ok(Answer {
                        verdict: Verdict::Clean,
                        detail: None,
                    }),
                }
            })
        });
        let mut registry = picket_lookup::Registry::empty();
        registry.insert(module);
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let lk = Lookups::with_registry(Weak::new(), logs, Arc::new(registry), None);
        let with_generation = |generation: &str| {
            let mut p = provider("http_json", serde_json::json!({}));
            p["cache_generation"] = generation.into();
            serde_json::json!({"q9": p})
        };
        lk.configure(&cfg(with_generation("0123456789abcdef"), &["q9"]));
        for name in ["a.example", "b.example", "c.example"] {
            look_up(&lk, "q9", name).await;
        }

        let own = lk.get("q9").unwrap().metrics();
        assert_eq!((own.calls, own.refused, own.auth_errors), (3, 1, 1));
        assert_eq!(own.state, LookupClientState::InvalidCredentials);
        assert!(own.retry_after_s.is_some());
        assert_eq!(own.cache_generation.as_deref(), Some("0123456789abcdef"));
        assert_eq!(lk.metrics()["q9"], own);

        lk.configure(&cfg(serde_json::json!({}), &[]));
        let totals = LookupMetrics {
            entries: 0,
            bytes: 0,
            inflight: None,
            state: LookupClientState::Active,
            retry_after_s: None,
            cache_generation: None,
            ..own
        };
        assert_eq!(lk.metrics()["q9"], totals, "only the totals stay");

        lk.configure(&cfg(with_generation("fedcba9876543210"), &["q9"]));
        look_up(&lk, "q9", "a.example").await;
        let m = lk.metrics().remove("q9").unwrap();
        assert_eq!((m.calls, m.refused, m.auth_errors), (4, 1, 1));
        assert_eq!(m.state, LookupClientState::Active);
        assert_eq!(m.cache_generation.as_deref(), Some("fedcba9876543210"));
    }

    /// The running client asks with the key that core sent last, and doesn't ask without one.
    #[tokio::test(start_paused = true)]
    async fn a_changed_secret_reaches_the_running_client() {
        use picket_lookup::testkit::ScriptedModule;
        use picket_lookup::{Answer, Verdict};
        let used = Arc::new(Mutex::new(vec![]));
        let u = Arc::clone(&used);
        let module = ScriptedModule::new("http_json", move |config, _, _| {
            u.lock().unwrap().push(config["key"].clone());
            Box::pin(async {
                Ok(Answer {
                    verdict: Verdict::Clean,
                    detail: None,
                })
            })
        });
        let mut registry = picket_lookup::Registry::empty();
        registry.insert(module);
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let lk = Lookups::with_registry(Weak::new(), logs, Arc::new(registry), None);
        let q9 = provider("http_json", serde_json::json!({"key": "${secret:tok}"}));
        lk.configure(&cfg(serde_json::json!({"q9": q9}), &["q9"]));
        look_up(&lk, "q9", "a.example").await;
        for (value, name) in [("first", "b.example"), ("second", "c.example")] {
            lk.set_secrets(Arc::new(BTreeMap::from([("tok".into(), value.into())])));
            look_up(&lk, "q9", name).await;
        }
        assert_eq!(*used.lock().unwrap(), ["first", "second"]);
    }

    /// Core keeps the first [`MAX_LOOKUP_PROVIDERS`] ids of a heartbeat, so the totals of dropped
    /// providers must not take an active one's place, whatever its id.
    #[tokio::test]
    async fn dropped_providers_never_push_an_active_one_out_of_the_heartbeat() {
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let registry = Arc::new(crate::modules::builtin_lookups());
        let lk = Lookups::with_registry(Weak::new(), logs, registry, None);
        let attach = |ids: &[&str]| {
            let providers: serde_json::Map<String, serde_json::Value> = ids
                .iter()
                .map(|id| ((*id).to_owned(), provider("http_json", serde_json::json!({}))))
                .collect();
            lk.configure(&cfg(providers.into(), ids));
            assert_eq!(lk.ids(), ids);
        };
        let ids: Vec<String> = (1..=MAX_LOOKUP_PROVIDERS).map(|i| format!("a{i:02}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        // As many at once as one profile attaches.
        for some in ids.chunks(picket_api::edge_limits::PROFILE_SYNC_ATTACHMENTS) {
            attach(some);
        }
        attach(&["z"]);

        let m = lk.metrics();
        assert_eq!(m.len(), MAX_LOOKUP_PROVIDERS);
        assert_eq!(m["z"].cache_generation.as_deref(), Some("0123456789abcdef"));
    }

    fn cfg(providers: serde_json::Value, attach: &[&str]) -> EdgeConfig {
        let atts: Vec<serde_json::Value> = attach
            .iter()
            .map(|p| serde_json::json!({"provider": p, "timing": "before_answer"}))
            .collect();
        serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "t"},
            "profiles": {"p": {"upstream_group": "g", "lookup_providers": atts,
                "block_response": {"type": "nxdomain", "ttl": 10}}},
            "upstream_groups": {"g": {"upstreams": [], "strategy": "failover"}},
            "lookup_providers": providers,
        }))
        .unwrap()
    }

    /// A forward zone's group, whose id can come first, never takes the place of a system group.
    #[test]
    fn provider_names_resolve_through_a_system_group_while_there_is_one() {
        let of = |ids: &[&str]| {
            let mut c = EdgeConfig::default();
            for id in ids {
                c.upstream_groups.insert((*id).into(), Default::default());
            }
            default_group(&c).map(str::to_owned)
        };
        let first = "0b9e-lan";
        assert_eq!(
            of(&[first, "cloudflare", "cloudflare-security"]).as_deref(),
            Some("cloudflare")
        );
        assert_eq!(
            of(&[first, "cloudflare-security"]).as_deref(),
            Some("cloudflare-security")
        );
        assert_eq!(of(&[first, "quad9"]).as_deref(), Some(first));
        assert_eq!(of(&[]), None);
    }

    fn provider(module: &str, config: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"module": module, "config": config, "cache_generation": "0123456789abcdef",
            "before_answer_timeout_ms": 300, "after_answer_timeout_ms": 600, "fail_mode": "open",
            "scope": {"exclude_bundles": [], "qtypes": ["A"]}})
    }

    async fn look(l: &Lookups, id: &str) {
        look_up(l, id, "a.example").await;
    }

    async fn look_up(l: &Lookups, id: &str, name: &str) {
        let _ = l
            .get(id)
            .unwrap()
            .lookup_sync(picket_lookup::SyncRequest {
                name,
                deadline: tokio::time::Instant::now() + Duration::from_millis(300),
                call: picket_lookup::Call::OnMiss,
                tag: None,
            })
            .await;
    }

    /// #44: no module or client for a provider no profile attaches sync; a DNS provider never
    /// builds the HTTP client's TLS configuration; an HTTP provider builds it for its first
    /// request, not before; removing the providers releases their modules.
    #[tokio::test]
    async fn modules_clients_and_tls_only_when_needed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                drop(c);
            }
        });
        let providers = serde_json::json!({
            "d1": provider("dns", serde_json::json!({"transport": "udp", "servers": [{"ip": "127.0.0.1", "port": 9}],
                "qtype": "A", "rules": [{"id": "00000000000000000000000000000001", "when": {"ede": [15]}, "verdict": "block"}]})),
            "h1": provider("http_json", serde_json::json!({"url": format!("https://127.0.0.1:{port}/v1/{{domain}}"),
                "verdict": {"path": "$.risk_score", "block_if": ">= 7.0", "clean_if": "< 4.0"}})),
        });
        let registry = Arc::new(crate::modules::builtin_lookups());
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let lk = Lookups::with_registry(Weak::new(), logs, Arc::clone(&registry), None);

        lk.configure(&cfg(providers.clone(), &[]));
        assert!(lk.ids().is_empty(), "listed but not attached");
        assert!(!registry.is_live("dns") && !registry.is_live("http_json"));
        assert_eq!(lk.http_tls_builds("d1"), None);

        // Core's Chrome version names the lookups' `User-Agent`; a config without one keeps it.
        let ahead = picket_lookup::user_agent::CHROME_MAJOR + 1;
        let mut with_major = cfg(providers.clone(), &["d1"]);
        with_major.chrome_major = ahead;
        lk.configure(&with_major);
        assert_eq!(picket_lookup::user_agent::chrome_major(), ahead);
        lk.configure(&cfg(providers.clone(), &["d1"]));
        assert_eq!(picket_lookup::user_agent::chrome_major(), ahead);
        picket_lookup::user_agent::set_chrome_major(picket_lookup::user_agent::CHROME_MAJOR);
        assert_eq!(lk.ids(), ["d1"]);
        look(&lk, "d1").await;
        assert!(registry.is_live("dns") && !registry.is_live("http_json"));
        assert_eq!(
            lk.http_tls_builds("d1"),
            Some(0),
            "a DNS provider builds no HTTP TLS"
        );

        lk.configure(&cfg(providers.clone(), &["d1", "h1"]));
        assert_eq!(lk.http_tls_builds("h1"), Some(0), "not before the first request");
        look(&lk, "h1").await;
        assert_eq!(lk.http_tls_builds("h1"), Some(1));
        look(&lk, "h1").await;
        assert_eq!(lk.http_tls_builds("h1"), Some(1), "built once");

        lk.configure(&cfg(providers, &[]));
        assert!(lk.ids().is_empty());
        // Calls still running hold their module until they end.
        let released = async {
            while registry.is_live("dns") || registry.is_live("http_json") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), released)
            .await
            .expect("modules released");
        assert_eq!(lk.http_tls_builds("h1"), None);
    }

    /// #66: two HTTP providers routed through one proxy keep their own verdict caches, token
    /// buckets and breakers: one's cached verdict, empty bucket or open breaker never answers or
    /// refuses the other's lookups.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn providers_sharing_a_proxy_keep_their_own_caches_quotas_and_breakers() {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use picket_lookup::{Source, SyncRequest, SyncResult};
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The API: `/a/…` fails while `fail_a` is set; every other request is a Block.
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["api.example".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
        let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api.local_addr().unwrap();
        let paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let fail_a = Arc::new(AtomicBool::new(false));
        let (log, fail) = (Arc::clone(&paths), Arc::clone(&fail_a));
        tokio::spawn(async move {
            while let Ok((c, _)) = api.accept().await {
                let Ok(tls) = acceptor.accept(c).await else {
                    continue;
                };
                let (log, fail) = (Arc::clone(&log), Arc::clone(&fail));
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let path = req.uri().path().to_owned();
                    let failing = path.starts_with("/a/") && fail.load(SeqCst);
                    log.lock().unwrap().push(path);
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(if failing { 500 } else { 200 })
                                .body(Full::new(Bytes::from_static(br#"{"risk": 9}"#)))
                                .unwrap(),
                        )
                    }
                });
                tokio::spawn(async move {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test server; the client may hang up"
                    )]
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        // One HTTP CONNECT proxy for both providers, resolving `api.example` itself.
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let tunnels = Arc::new(Mutex::new(0usize));
        let counted = Arc::clone(&tunnels);
        tokio::spawn(async move {
            while let Ok((mut c, _)) = proxy.accept().await {
                *counted.lock().unwrap() += 1;
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(b) = c.read_u8().await else { return };
                        head.push(b);
                    }
                    let Ok(mut up) = tokio::net::TcpStream::connect(api_addr).await else {
                        return;
                    };
                    if c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                        return;
                    }
                    #[expect(clippy::let_underscore_must_use, reason = "test relay")]
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                });
            }
        });

        let routed = |id: &str, extra: serde_json::Value| {
            let mut p = provider(
                "http_json",
                serde_json::json!({"url": format!("https://api.example:{}/{id}/{{domain}}", api_addr.port()),
                    "verdict": {"path": "$.risk", "block_if": ">= 7"}}),
            );
            p["proxy"] = "relay".into();
            p["trust_store"] = cert.pem().into();
            p["retries"] = false.into();
            for (k, v) in extra.as_object().unwrap() {
                p[k] = v.clone();
            }
            p
        };
        let mut c = cfg(
            serde_json::json!({
                // `a` opens its breaker after two failures; `b` has one token a second.
                "a": routed("a", serde_json::json!({"breaker": {"failures": 2, "open_s": 300, "half_open": 1}})),
                "b": routed("b", serde_json::json!({"limits": {"max_inflight": 64, "rps": 1, "burst": 1}})),
            }),
            &["a", "b"],
        );
        c.proxies = serde_json::from_value(
            serde_json::json!({"relay": {"protocol": "http", "address": proxy_addr.to_string()}}),
        )
        .unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let pool = super::super::upstream::UpstreamPool::new(
            crate::metrics::Metrics::new(),
            crate::conditions::Conditions::new(logs.clone()),
        );
        pool.configure(&c);
        assert!(pool.routes.get("relay").is_some());
        let resolver = Resolver::new(
            super::super::cache::DnsCache::new(Default::default()),
            Arc::clone(&pool),
        );
        let lk = Lookups::with_registry(
            Arc::downgrade(&resolver),
            logs,
            Arc::new(crate::modules::builtin_lookups()),
            None,
        );
        lk.configure(&c);
        let sync = |id: &'static str, name: &str| {
            let (client, name) = (lk.get(id).unwrap(), name.to_owned());
            async move {
                client
                    .lookup_sync(SyncRequest {
                        name: &name,
                        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                        call: picket_lookup::Call::OnMiss,
                        tag: None,
                    })
                    .await
                    .result
            }
        };
        let source = |r: &SyncResult| match r {
            SyncResult::Verdict { source, .. } => Some(*source),
            _ => None,
        };
        let asked = |path: &str| paths.lock().unwrap().iter().filter(|p| *p == path).count();

        // Verdict caches: `b` calls for a name `a` has cached, and each answers its own again.
        assert_eq!(source(&sync("a", "x.example").await), Some(Source::Call));
        assert_eq!(
            source(&sync("b", "x.example").await),
            Some(Source::Call),
            "not a's cache"
        );
        assert_eq!(source(&sync("a", "x.example").await), Some(Source::Ram));
        assert_eq!(source(&sync("b", "x.example").await), Some(Source::Ram));
        assert_eq!((asked("/a/x.example"), asked("/b/x.example")), (1, 1));
        assert!(*tunnels.lock().unwrap() >= 2, "each through the proxy");

        // Quotas: `b`'s one token is spent, so its next call is refused; `a`'s bucket is its own.
        // A token comes back a second after it was taken: if the test stalled that long, `b`
        // spends the refilled token and the check runs again.
        let mut refused = None;
        for i in 0..5 {
            let name = format!("y{i}.example");
            match sync("b", &name).await {
                SyncResult::LimitsExhausted => {
                    refused = Some(name);
                    break;
                }
                r => assert_eq!(source(&r), Some(Source::Call), "a refilled token: {r:?}"),
            }
        }
        let refused = refused.expect("b's empty bucket refuses its call");
        assert_eq!(asked(&format!("/b/{refused}")), 0);
        assert_eq!(source(&sync("a", &refused).await), Some(Source::Call));
        assert_eq!(asked(&format!("/a/{refused}")), 1);

        // Breakers: `a`'s opens after two failures; `b`'s stays closed.
        fail_a.store(true, SeqCst);
        for name in ["f1.example", "f2.example"] {
            let r = sync("a", name).await;
            assert!(matches!(r, SyncResult::Error { cached: false, .. }), "{r:?}");
        }
        assert_eq!(sync("a", "f3.example").await, SyncResult::BreakerOpen);
        assert_eq!(asked("/a/f3.example"), 0);
        // `b`'s next token.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(source(&sync("b", "f3.example").await), Some(Source::Call));
        let m = lk.metrics();
        assert_eq!((m["a"].breaker_open, m["b"].breaker_open), (1, 0));
    }
}
