//! The DNS data path (edge.md §4–§10, §16): listeners, profile choice and devices, the query
//! pipeline, filtering over the active bundles, sync lookups, the cache and the upstream pool.
//!
//! - [`Dns`] holds what survives config activations: the cache, the upstream pool (one actor per
//!   upstream, kept while its settings don't change), the lookup clients (updated in place), the
//!   per-device limiter, the listener manager and the listener certificates. It is created before
//!   the [`Edge`] and lives in it (`edge.dns`).
//! - [`runtime::DnsRuntime`] is one config compiled for the data path, published in the active
//!   state with the bundles and `versions`, so a query reads all three from one load.
//! - [`activation`] holds the data path's foundation hooks: the config-only activator (the full
//!   one is [`crate::bundles::EdgeActivator`]), the request handler (`flush_dns`, `flush_lookups`,
//!   `revoked_allows`), the `listeners` firmware self-check, and the `versions` block.
//! - [`spawn`] starts the tasks: the listener manager, certificate renewal and reloads, the
//!   upstream health pass and the watchdog's internal test query.
//!
//! Seams (each a trait with a no-op default in [`DnsHooks`]): the firewall ensure point
//! (edge.md §9; [`crate::firewall::FwHook`]) and the extension's recent-blocks ring (edge.md §12;
//! [`crate::bypass::RingHook`]), both installed by [`crate::service::start`].

pub mod activation;
pub mod assigned;
pub mod cache;
pub mod certs;
pub mod cold;
pub mod explain;
pub mod filter;
pub mod http_client;
pub mod interfaces;
pub mod limits;
pub mod listeners;
pub mod lookups;
pub mod pipeline;
pub mod profiles;
pub mod reached;
pub mod resolve;
pub mod runtime;
pub mod services;
mod trace;
pub mod upstream;
pub mod zones;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;

use picket_api::edge_config::{BlockResponse, CacheSettings, NetworkFirewall};
pub use picket_api::logs::FwRefusal;
use picket_api::logs::Stage;
use picket_wire::{NameRef, Query};

use crate::conditions::Conditions;
use crate::core_client::CoreClient;
use crate::edge::Edge;
use crate::logs::LogProducer;
use crate::metrics::Metrics;
use crate::supervisor::Kind;

use cache::DnsCache;
use filter::{AllowIndex, TempAllows};
use limits::DeviceLimiter;
use profiles::DeviceKey;
use resolve::Resolver;
use upstream::UpstreamPool;

/// One address of an answer with the TTL the client got for it (edge-firewall.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwAddr {
    pub ip: IpAddr,
    /// `client_ttl`: the TTL of the record carrying the address in the reply the client got
    /// (its A or AAAA record, or the HTTPS/SVCB record holding the hint), aged and clamped to the
    /// profile's `ttl` as served, or `stale_ttl` for a stale answer. Where the reply carries the
    /// address more than once, the longest.
    pub client_ttl: u32,
}

/// What the firewall needs from an answer before it leaves (edge.md §9, edge-firewall.md §3).
#[derive(Debug)]
pub struct FwRequest<'a> {
    pub client: IpAddr,
    /// The interface (index) the query arrived on, where the transport says
    /// ([`pipeline::Inbound::ingress`]): the client's per-device entries are granted there.
    pub ingress: Option<u32>,
    pub device: &'a DeviceKey,
    pub profile: &'a str,
    pub firewall: &'a NetworkFirewall,
    /// The answer's addresses (A, AAAA, HTTPS/SVCB hints; a rewrite's addresses), each with its
    /// own `client_ttl`.
    pub addrs: &'a [FwAddr],
    /// Optional cap (in seconds) on the firewall entry timeout, set when the answer depended on a
    /// temporary allow so `grace_s` does not extend access past the allow's remaining lifetime.
    pub ttl_cap: Option<u32>,
}

/// The firewall's verdict on an answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FwOutcome {
    /// Entries newly added (`fw.added` in the log).
    pub added: u32,
    /// The answer leaves although the helper's ack didn't come within `ack_wait_ms`
    /// (`fw_ack_late`).
    pub late: bool,
    /// The answer must not leave (the client gets SERVFAIL), and why (`fw.servfail` in the log,
    /// the reply's EDE, the `fw_servfail` counter).
    pub refusal: Option<FwRefusal>,
    /// With [`FwRefusal::HelperError`]: the helper's own reason (`fw.helper` in the log).
    pub helper: Option<String>,
}

impl FwOutcome {
    /// The answer is replaced by SERVFAIL.
    pub fn servfail(&self) -> bool {
        self.refusal.is_some()
    }
}

/// The firewall ensure point (edge.md §4 diagram, §9): called before an allowed or rewritten answer
/// carrying addresses leaves. The pipeline calls it only for networks whose policy admits entries.
#[async_trait]
pub trait FirewallEnsure: Send + Sync {
    async fn ensure(&self, req: &FwRequest<'_>) -> FwOutcome;
    /// Resolves the effective destination-firewall policy for a query's UniFi network (or ingress
    /// interface when membership is unknown) combined with the global `firewall.grace_s`.
    fn network_firewall(
        &self,
        network: Option<&str>,
        _src: IpAddr,
        _mac: Option<crate::neighbours::Mac>,
        _ingress: Option<u32>,
        cfg: &picket_api::edge_config::EdgeConfig,
    ) -> NetworkFirewall {
        if cfg.unifi.networks.is_empty() {
            return NetworkFirewall {
                grace_s: cfg.firewall.grace_s,
                ..NetworkFirewall::default()
            };
        }
        match network {
            Some(id) => match cfg.unifi.networks.iter().find(|n| n.network == id) {
                Some(n) if n.destination != picket_api::edge_config::FwMode::Off => {
                    n.firewall(cfg.firewall.grace_s)
                }
                _ => NetworkFirewall {
                    add_entries: false,
                    grace_s: cfg.firewall.grace_s,
                    ..NetworkFirewall::default()
                },
            },
            None => NetworkFirewall {
                grace_s: cfg.firewall.grace_s,
                ..NetworkFirewall::default()
            },
        }
    }
    /// False when nothing is ever added (no firewall client): the pipeline then skips the call
    /// and its boxed future (build-and-test.md §4).
    fn enabled(&self) -> bool {
        true
    }
}

/// No firewall client: nothing is added (the real one is [`crate::firewall::FwHook`]).
pub struct NoFirewall;

#[async_trait]
impl FirewallEnsure for NoFirewall {
    async fn ensure(&self, _req: &FwRequest<'_>) -> FwOutcome {
        FwOutcome::default()
    }
    fn enabled(&self) -> bool {
        false
    }
}

/// What decided a block, for its EDE (edge.md §4 EDE table). The ids are the active config's,
/// shared (`Arc`), so recording a block copies no text.
#[derive(Clone, Copy, Debug)]
pub enum BlockSource<'a> {
    /// A bundle rule: the bundle and the full id of the head its deciding part came from.
    Bundle {
        bundle: &'a Arc<str>,
        head: &'a Arc<str>,
    },
    /// A sync lookup: the first blocking provider and its verdict text.
    Lookup {
        provider: &'a Arc<str>,
        verdict: &'static str,
    },
}

/// A DNS block, as the recent-blocks ring records it (edge.md §12).
#[derive(Debug)]
pub struct BlockNote<'a> {
    pub block_id: &'a str,
    pub name: NameRef<'a>,
    pub stage: Stage,
    /// The response-phase target that blocked (log text), if any.
    pub target: Option<&'a str>,
    pub source: BlockSource<'a>,
    /// The block response the query was answered with (its `ttl` is the block TTL).
    pub response: &'a BlockResponse,
    pub profile: &'a Arc<str>,
}

/// The extension's recent-blocks ring (edge.md §12).
pub trait RecentBlocks: Send + Sync {
    /// A DoH query with `X-Picket-Client: extension` from `client`, checked against the device's
    /// ring first. `Some(reply)` answers it (a hit as its block did, a miss with NOERROR and no
    /// records); `None` lets it through the pipeline. `profile` is the
    /// query's profile: only allows made under it lift a block, as on the data path.
    fn extension_probe(
        &self,
        device: &DeviceKey,
        client: IpAddr,
        query: &Query,
        msg: &[u8],
        profile: &str,
    ) -> Option<Vec<u8>>;
    /// Records a DNS block for the device.
    fn record_block(&self, device: &DeviceKey, note: &BlockNote<'_>);
}

/// No ring: nothing kept, no probe handled (the real one is [`crate::bypass::RingHook`]).
pub struct NoRing;

impl RecentBlocks for NoRing {
    fn extension_probe(&self, _: &DeviceKey, _: IpAddr, _: &Query, _: &[u8], _: &str) -> Option<Vec<u8>> {
        None
    }
    fn record_block(&self, _: &DeviceKey, _: &BlockNote<'_>) {}
}

/// The data path's seams.
pub struct DnsHooks {
    pub firewall: ArcSwap<Box<dyn FirewallEnsure>>,
    pub recent_blocks: ArcSwap<Box<dyn RecentBlocks>>,
}

impl Default for DnsHooks {
    fn default() -> Self {
        Self {
            firewall: ArcSwap::from_pointee(Box::new(NoFirewall)),
            recent_blocks: ArcSwap::from_pointee(Box::new(NoRing)),
        }
    }
}

/// Knobs tests shorten.
#[derive(Clone, Debug)]
pub struct DnsTuning {
    /// How often the watchdog's internal test query runs once listeners are bound.
    pub watchdog_every: Duration,
    /// How often a failed listener bind is retried.
    pub rebind_every: Duration,
    /// How often certificates are checked (renewal, file changes).
    pub certs_every: Duration,
    /// One upstream attempt's timeout and one resolution's budget.
    pub attempt_timeout: Duration,
    pub resolve_budget: Duration,
    /// Backoff bounds for failed CSRs (the session's: edge.md §5).
    pub csr_backoff: (Duration, Duration),
    /// Extra PEM roots lookup providers' HTTPS clients trust besides the Mozilla roots (tests).
    pub http_roots: Option<String>,
    /// How long a group stays all-unhealthy before `upstream_down` (edge.md §6: 30 s).
    pub down_after: Duration,
    /// A listener loop whose liveness mark is older than this fails the watchdog's test
    /// (edge.md §16); idle loops stamp theirs five times as often.
    pub listener_stale: Duration,
    /// Most client queries in flight per UDP socket ([`listeners::udp::MAX_INFLIGHT`]; tests
    /// lower it to fill every slot).
    pub udp_inflight: usize,
    /// Datagrams a UDP receive loop serves itself since its socket last ran dry before further
    /// ones go to tasks ([`listeners::udp::INLINE_RUN`]; 0 sends every query to a task, as
    /// before #155, which the listener's measurements compare).
    pub udp_inline_run: u32,
    /// The longest one query waits on cold reads ([`cold::QUERY_BUDGET`]).
    pub cold_budget: Duration,
    /// How long a bundle's `cold_unchecked` condition holds after its last unchecked lookup
    /// ([`cold::HOLD`]).
    pub cold_hold: Duration,
    /// How long a cold read runs on after its query left before the drive counts as stalled
    /// ([`crate::bundles::pages::STALL_FLOOR`]).
    pub cold_stall_floor: Duration,
    /// How long after a change a block isn't reported for a name a sensor saw
    /// ([`crate::sensor::HOLD`]).
    pub sensor_hold: Duration,
    pub listener_limits: listeners::Limits,
    /// Sender-specific route selector (defaults to Linux kernel `RTM_GETROUTE`).
    pub route_selector: Option<Arc<picket_proxy::RouteSelector>>,
    /// Listener id → where it binds instead of its port on every address.
    #[cfg(feature = "testkit")]
    pub binds: std::collections::HashMap<&'static str, std::net::SocketAddr>,
}

impl Default for DnsTuning {
    fn default() -> Self {
        Self {
            watchdog_every: Duration::from_secs(5),
            rebind_every: Duration::from_secs(15),
            certs_every: Duration::from_secs(60),
            attempt_timeout: upstream::ATTEMPT_TIMEOUT,
            resolve_budget: upstream::RESOLVE_BUDGET,
            csr_backoff: (Duration::from_secs(1), Duration::from_secs(60)),
            http_roots: None,
            down_after: upstream::DOWN_AFTER,
            listener_stale: Duration::from_secs(10),
            udp_inflight: listeners::udp::MAX_INFLIGHT,
            udp_inline_run: listeners::udp::INLINE_RUN,
            cold_budget: cold::QUERY_BUDGET,
            cold_hold: cold::HOLD,
            cold_stall_floor: crate::bundles::pages::STALL_FLOOR,
            sensor_hold: crate::sensor::HOLD,
            listener_limits: listeners::Limits::default(),
            route_selector: None,
            #[cfg(feature = "testkit")]
            binds: Default::default(),
        }
    }
}

/// The DNS data path's long-lived state.
pub struct Dns {
    pub resolver: Arc<Resolver>,
    pub pool: Arc<UpstreamPool>,
    pub lookups: Arc<lookups::Lookups>,
    pub limiter: Arc<DeviceLimiter>,
    pub listeners: Arc<listeners::ListenerManager>,
    pub certs: Arc<certs::Certs>,
    pub interfaces: Arc<interfaces::Interfaces>,
    /// The cold stage's read gate, budget and health (#120).
    pub cold: Arc<cold::Cold>,
    pub hooks: DnsHooks,
    pub tuning: DnsTuning,
    /// Shared with the recent-blocks ring, whose probes look up temporary allows too.
    pub allow_index: Arc<AllowIndexCache>,
    /// The applied UniFi assignment compiled for the query path (#729).
    pub assigned: assigned::Cache,
    /// The names a network sensor sends.
    pub sensor: Arc<crate::sensor::Sensor>,
}

/// The temporary-allow index, rebuilt only when `allows.json` changed: building it walks every
/// allow, too much to repeat per query or per probe.
pub struct AllowIndexCache(ArcSwap<AllowCache>);

impl AllowIndexCache {
    fn new() -> Arc<Self> {
        Arc::new(Self(ArcSwap::from_pointee(AllowCache {
            snap: Arc::default(),
            index: Arc::new(AllowIndex::build(&Default::default(), None)),
        })))
    }

    /// The index for the allows' current snapshot.
    pub fn get(
        &self,
        allows: &crate::allows::AllowsStore,
        clock: &Arc<crate::clock::Clock>,
    ) -> Arc<AllowIndex> {
        let snap = allows.snapshot();
        let cur = self.0.load();
        if Arc::ptr_eq(&cur.snap, &snap) {
            return Arc::clone(&cur.index);
        }
        let index = Arc::new(AllowIndex::build(&snap, Some(Arc::clone(clock))));
        self.0.store(Arc::new(AllowCache {
            snap,
            index: Arc::clone(&index),
        }));
        index
    }
}

/// The temporary-allow index and the `allows.json` snapshot it was built from. Holding the
/// snapshot keeps its address from being reused, so [`Arc::ptr_eq`] can't mistake a later
/// snapshot for it (edge.md §12).
struct AllowCache {
    snap: Arc<crate::allows::AllowsFile>,
    index: Arc<AllowIndex>,
}

impl Dns {
    /// Builds the state (no task runs yet; see [`spawn`]).
    pub fn new(
        metrics: Arc<Metrics>,
        conditions: Arc<Conditions>,
        logs: LogProducer,
        tuning: DnsTuning,
        registry: Option<Arc<picket_lookup::Registry>>,
        interfaces: Arc<interfaces::Interfaces>,
    ) -> Arc<Self> {
        let cold = cold::Cold::new(
            Arc::clone(&conditions),
            tuning.cold_budget,
            tuning.cold_hold,
            tuning.cold_stall_floor,
        );
        let pool = {
            let routes = tuning
                .route_selector
                .clone()
                .unwrap_or_else(picket_proxy::RouteSelector::system);
            let mut p =
                UpstreamPool::with_route_selector(Arc::clone(&metrics), Arc::clone(&conditions), routes);
            if let Some(m) = Arc::get_mut(&mut p) {
                m.attempt_timeout = tuning.attempt_timeout;
                m.budget = tuning.resolve_budget;
                m.down_after = tuning.down_after;
            }
            p
        };
        let resolver = Resolver::new(DnsCache::new(CacheSettings::default()), Arc::clone(&pool));
        let registry = registry.unwrap_or_else(|| Arc::new(crate::modules::builtin_lookups()));
        let lookups = lookups::Lookups::with_registry(
            Arc::downgrade(&resolver),
            logs,
            registry,
            tuning.http_roots.clone(),
        );
        Arc::new(Self {
            sensor: crate::sensor::Sensor::new(tuning.sensor_hold),
            resolver,
            pool,
            lookups,
            limiter: DeviceLimiter::new(),
            listeners: listeners::ListenerManager::new(),
            certs: certs::Certs::new(),
            interfaces,
            cold,
            hooks: DnsHooks::default(),
            tuning,
            allow_index: AllowIndexCache::new(),
            assigned: Default::default(),
        })
    }

    /// The temporary-allow index for ladder step 1, rebuilt when `allows.json` changed.
    pub fn temp_allows(&self, edge: &Edge) -> Arc<dyn TempAllows> {
        self.allow_index.get(&edge.allows, &edge.clock)
    }
}

/// Starts the data path's tasks under the supervisor.
pub fn spawn(edge: &Arc<Edge>, core: Option<Arc<CoreClient>>, required_listeners: u64) {
    let sup = Arc::clone(&edge.supervisor);
    {
        let e = Arc::clone(edge);
        sup.spawn("dns-listeners", Kind::Background, move || {
            listeners::run(Arc::clone(&e), required_listeners)
        });
    }
    {
        let e = Arc::clone(edge);
        let c = core.clone();
        sup.spawn("dns-certs", Kind::Background, move || {
            certs::run(Arc::clone(&e), c.clone())
        });
    }
    {
        let routes = Arc::clone(&edge.dns.pool.route_selector);
        sup.spawn("dns-route-watcher", Kind::Background, move || {
            let routes = Arc::clone(&routes);
            async move {
                routes
                    .watch_netlink(tokio_util::sync::CancellationToken::new())
                    .await;
                Ok(())
            }
        });
        let e = Arc::clone(edge);
        sup.spawn("dns-upstream-health", Kind::Background, move || {
            let e = Arc::clone(&e);
            async move {
                let mut t = tokio::time::interval(Duration::from_secs(1));
                let mut route_changes = e.dns.pool.route_selector.subscribe();
                loop {
                    tokio::select! {
                        _ = t.tick() => {}
                        changed = route_changes.changed() => {
                            if changed.is_ok() {
                                e.dns.interfaces.ask_refresh();
                            }
                        }
                    }
                    e.dns.pool.check_health();
                }
            }
        });
    }
    {
        // Pending `tls_version_refused` counts whose hour is over (listeners::handshake).
        let e = Arc::clone(edge);
        sup.spawn("dns-tls-refusals", Kind::Background, move || {
            let e = Arc::clone(&e);
            async move {
                let mut t = tokio::time::interval(listeners::handshake::SWEEP_EVERY);
                loop {
                    t.tick().await;
                    e.dns.listeners.tls_refusals.sweep_and_log(&e);
                }
            }
        });
    }
    {
        let e = Arc::clone(edge);
        sup.spawn("dns-sensor", Kind::Background, move || {
            crate::sensor::run(Arc::clone(&e))
        });
    }
    {
        let e = Arc::clone(edge);
        sup.spawn("name-reader", Kind::Background, move || {
            crate::sensor::run_local(Arc::clone(&e))
        });
    }
    {
        let e = Arc::clone(edge);
        sup.spawn("dns-watchdog-query", Kind::Background, move || {
            pipeline::watchdog_loop(Arc::clone(&e))
        });
    }
    {
        let e = Arc::clone(edge);
        sup.spawn("dns-cold-health", Kind::Background, move || {
            Arc::clone(&e.dns.cold).run()
        });
    }
}
