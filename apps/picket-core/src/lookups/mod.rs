//! Async lookups, retries of failed sync lookups, re-checks and verdict sets (core.md §7;
//! providers.md §4 as core applies it).
//!
//! | Module | Job |
//! |---|---|
//! | [`store`] | `lookup_verdicts` (core's one verdict store: later `obtained_at` wins, tombstones, generations) and `lookup_blocks` |
//! | [`ingest`] | what the edges log: verdicts (`lookups[]` with `obtained_at`, `lookup` records), retries, async attachments, re-check deadlines, answers checked against Blocks |
//! | [`queue`] | `lookup_queue`: admission (dedup, live-entry settling, first-attempt delay), order, re-checks, execution in the light lane, backoff, drops |
//! | [`scope`] | a name against a profile's allow bundles, forward zones and a provider's or attachment's scope bundles |
//! | [`verdict_sets`] | publishing each `before_answer` provider's live rows as a verdict set (base + deltas), compaction, retention |
//! | [`answered`] | `category_answered` from provider Blocks |
//! | [`selftest`] | self-tests on core, `lookup_self_test_failed` |
//! | [`clients`] | core's HTTP and DNS server clients for lookup modules |
//! | [`api`] | the UI endpoints: modules and presets, flush, test, status, temporary allows |
//!
//! **Runtime** ([`Lookups`]): one [`picket_lookup::LookupClient`] per provider (role `Core`: no
//! RAM tier, no error cache; `lookup_verdicts` is checked by the queue itself), rebuilt or updated
//! in place on every configuration change, with the model snapshot the workers read. Every
//! client's connections follow core's current options (a new `resolver` reaches existing clients,
//! [`clients::LiveOptions`]). Any save of a provider (its config, settings, category, name or
//! preset) runs its self-test (providers.md §4). Workers: the queue dispatcher, the verdict-set
//! publisher, the self-test scheduler, the Block checker and a 30 s status sampler (queue
//! depths, breaker and pause, `lookup_provider_down`, core's call durations `lookup_call_ms`).

pub mod answered;
pub mod api;
pub mod clients;
pub mod ingest;
pub mod queue;
#[cfg(feature = "testkit")]
pub mod receipts;
pub mod scope;
pub mod selftest;
pub mod store;
pub mod verdict_sets;
pub(crate) mod waterfall;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use jiff::Timestamp;
use picket_api::edge_config::ProfileChecks;
use picket_api::logs::LookupItem;
use picket_lookup::plugin::Unasked;
use picket_lookup::{ClientOptions, LookupClient, ProviderSpec, Registry, Role};
use tokio::sync::Notify;

use crate::alerts::names;
use crate::config::Model;
use crate::config::model::LookupProviderDef;
use crate::state::{AppState, SharedState};

/// The compiled-in lookup modules (providers.md §1).
pub fn registry() -> &'static Registry {
    static R: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    R.get_or_init(crate::modules::lookup::builtin)
}

/// The light-lane key of a provider's lookup jobs (its share of the lane, core.md §3).
pub fn lane_key(provider: &str) -> String {
    format!("lookup:{provider}")
}

/// What core observed of a provider's pause after a rejection (providers.md §4 "Rejections") and
/// its breaker, for the status, the gauges and `lookup_provider_down`.
#[derive(Clone, Debug, Default)]
pub struct ProviderRuntime {
    /// Paused (or breaker open) until about this wall time, as the last refused attempt said.
    pub paused_until: Option<Timestamp>,
    pub breaker_until: Option<Timestamp>,
    /// Cached wall-clock conversion for the current client pause instant, keeping repeated reads
    /// stable while the same pause holds.
    paused_gate: Option<(tokio::time::Instant, Timestamp)>,
    /// Cached wall-clock conversion for the current client breaker instant.
    breaker_gate: Option<(tokio::time::Instant, Timestamp)>,
    /// Since when the provider has been down (breaker open or paused, on core or an edge),
    /// monotonic; kept across gaps shorter than [`UP_GRACE`].
    pub down_since: Option<tokio::time::Instant>,
    /// The last sample that found it down.
    pub last_down: Option<tokio::time::Instant>,
    /// Core's client's call durations at the last sample (running totals), for `lookup_call_ms`,
    /// with the build of the client that counted them ([`Lookups::client_build`]).
    pub last_call_ms: Option<(u64, picket_api::Histogram)>,
}

/// Core's calls since the previous sample: the client's running totals less those of the
/// previous sample (`prev`). A rebuilt client counts from 0, so another build's totals are never
/// subtracted: then the totals are all new.
pub fn calls_since(
    prev: Option<&(u64, picket_api::Histogram)>,
    build: u64,
    now: &picket_api::Histogram,
) -> picket_api::Histogram {
    match prev {
        Some((b, p)) if *b == build && p.count <= now.count => now.delta(p),
        _ => now.clone(),
    }
}

/// How long a provider must look up before `lookup_provider_down`'s 15 minutes start again
/// (core.md §9): a rejection pause ends with one probe call, and the breaker half-opens between
/// open periods, so a sample can fall between two pauses of a provider that is still refusing.
/// Policy choice: four samples.
pub const UP_GRACE: Duration = Duration::from_secs(120);
/// An edge reports a provider paused while its heartbeats' `paused` or `rejected` totals moved
/// this recently (three heartbeats): the edge answers lookups at once while paused (api.md §3).
pub const EDGE_PAUSE_FRESH: Duration = Duration::from_secs(90);

/// One edge's last `lookups.<provider>` totals as the sampler saw them.
#[derive(Clone, Debug)]
struct EdgePause {
    boot: String,
    paused: u64,
    rejected: u64,
    /// When the totals last moved (monotonic).
    moved: Option<tokio::time::Instant>,
}

/// One built client and the definition it was built from.
struct Built {
    client: LookupClient,
    /// Which build of the provider's client this is: its running totals start from 0.
    build: u64,
    spec: ProviderSpec,
    secrets: BTreeMap<String, String>,
    /// The plugin that its module was then: another build, or one that can't run now, is another module.
    plugin: Option<Arc<picket_lookup::plugin::Plugin>>,
}

impl Built {
    fn is(
        &self,
        spec: &ProviderSpec,
        secrets: &BTreeMap<String, String>,
        plugin: Option<&Arc<picket_lookup::plugin::Plugin>>,
    ) -> bool {
        self.spec == *spec && self.secrets == *secrets && self.has_plugin(plugin)
    }

    fn has_plugin(&self, now: Option<&Arc<picket_lookup::plugin::Plugin>>) -> bool {
        self.plugin.as_ref().map(Arc::as_ptr) == now.map(Arc::as_ptr)
    }
}

/// Why a provider's queued lookups wait.
pub(crate) enum Held {
    /// Its module is a plugin that can't be asked. The provider itself is neither paused nor down.
    Plugin(Unasked),
    Client(picket_lookup::client::Refusal),
    /// Core has no route to it. From `probe_at` on one name may try (`None` while one does).
    Route {
        probe_at: Option<tokio::time::Instant>,
    },
}

/// What the last queued calls said of the route to each provider.
#[derive(Default)]
struct Routes {
    of: HashMap<String, Route>,
    /// How often core's routes or the configuration have changed ([`Lookups::forget_routes`]).
    changes: u64,
}

/// The route to a provider, as its queued calls found it.
enum Route {
    /// A call got through then.
    Found(tokio::time::Instant),
    /// None had a route. The next name may try at `probe_at`, unless one does now.
    Missing {
        probe_at: tokio::time::Instant,
        probing: bool,
    },
}

/// One name of a provider without a route tries. The next may once this is dropped: at once if the name made
/// no call, else [`ROUTE_PROBE`] after the call ([`Lookups::note_route`]).
struct Probe {
    state: SharedState,
    provider: String,
}

impl Probe {
    /// `None` when it isn't time yet, or another name tries.
    fn start(state: &SharedState, provider: &str) -> Option<Self> {
        match state.lookups.routes().of.get_mut(provider) {
            Some(Route::Missing { probe_at, probing }) if !*probing && *probe_at <= state.clock.instant() => {
                *probing = true;
            }
            _ => return None,
        }
        Some(Self {
            state: state.clone(),
            provider: provider.to_owned(),
        })
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if let Some(Route::Missing { probing, .. }) = self.state.lookups.routes().of.get_mut(&self.provider) {
            *probing = false;
        }
    }
}

/// How often one name of a provider without a route is tried (`queue` module docs).
pub const ROUTE_PROBE: Duration = Duration::from_secs(30);

/// The lookups runtime (module docs).
pub struct Lookups {
    registry: ArcSwap<Registry>,
    clients: Mutex<HashMap<String, Built>>,
    /// The last client build handed out ([`Built::build`]).
    builds: std::sync::atomic::AtomicU64,
    model: ArcSwap<Model>,
    runtime: Mutex<HashMap<String, ProviderRuntime>>,
    /// Core's connection options every client follows (module docs).
    http: Arc<clients::LiveOptions>,
    /// The wall clock every client stamps `obtained_at` with.
    wall: Arc<clients::WallClock>,
    /// What each edge last reported of each provider's pause: (edge, provider).
    edge_pauses: Mutex<HashMap<(String, String), EdgePause>>,
    /// Core's own verdict-store cache hits and misses per provider since start.
    core_cache: Mutex<HashMap<String, (u64, u64)>>,
    pub(crate) queue: queue::QueueState,
    routes: Mutex<Routes>,
    timing_writer: std::sync::OnceLock<waterfall::Writer>,
    pub(crate) sets: verdict_sets::SetsState,
    pub(crate) selftests: selftest::SelfTests,
    /// Wakes the Block checker ([`answered`]).
    pub(crate) blocks_wake: Notify,
    /// The counted answers running Block scans hold ([`answered::ScanHolds`]).
    pub(crate) scan_holds: Arc<answered::ScanHolds>,
    /// One reload at a time, so the model and the generation below only move forward.
    reload_lock: tokio::sync::Mutex<()>,
    /// The configuration generation ([`crate::config::ConfigStore::subscribe`]) the last good
    /// reload read core.db at or after; `None` before the first. "Test now" waits for it.
    loaded: tokio::sync::watch::Sender<Option<u64>>,
}

impl Default for Lookups {
    fn default() -> Self {
        Self::new()
    }
}

impl Lookups {
    pub fn new() -> Self {
        Self::with_registry(Arc::new(registry().clone()))
    }
    pub fn with_registry(registry: Arc<Registry>) -> Self {
        Self {
            registry: ArcSwap::from(registry),
            clients: Mutex::new(HashMap::new()),
            builds: std::sync::atomic::AtomicU64::new(0),
            model: ArcSwap::from_pointee(Model::default()),
            runtime: Mutex::new(HashMap::new()),
            http: Arc::new(clients::LiveOptions::default()),
            wall: Arc::new(clients::WallClock::default()),
            edge_pauses: Mutex::new(HashMap::new()),
            core_cache: Mutex::new(HashMap::new()),
            queue: queue::QueueState::default(),
            routes: Mutex::default(),
            timing_writer: Default::default(),
            sets: verdict_sets::SetsState::default(),
            selftests: selftest::SelfTests::default(),
            blocks_wake: Notify::new(),
            scan_holds: Arc::default(),
            reload_lock: tokio::sync::Mutex::new(()),
            loaded: tokio::sync::watch::channel(None).0,
        }
    }

    /// Waits (at most `wait`) until the runtime has reloaded every configuration commit published
    /// before this call (a reload that fails leaves it waiting); false when it hasn't by then.
    pub async fn reloaded(&self, state: &AppState, wait: Duration) -> bool {
        let target = *state.config.subscribe().borrow();
        let mut rx = self.loaded.subscribe();
        tokio::time::timeout(wait, rx.wait_for(|g| g.is_some_and(|g| g >= target)))
            .await
            .is_ok_and(|r| r.is_ok())
    }

    /// The modules lookup providers are built from.
    pub fn modules(&self) -> Arc<Registry> {
        self.registry.load_full()
    }

    /// Replaces the module registry (tests add scripted modules) and rebuilds every client.
    #[cfg(feature = "testkit")]
    pub async fn set_registry(&self, state: &AppState, registry: Registry) {
        self.registry.store(Arc::new(registry));
        if let Ok(mut c) = self.clients.lock() {
            c.clear();
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "testkit helper: reload errors surface via lookup client state"
        )]
        let _ = self.reload(state).await;
    }

    /// A provider's approximate share of `lookup_queue` (`queue` module docs: the depths).
    pub fn queue_depth(&self, provider: &str) -> i64 {
        self.queue.depth(provider)
    }

    /// Wait for the active attempt on this name, including its post-commit telemetry.
    pub async fn wait_released(&self, provider: &str, name: &str) {
        self.queue
            .claims
            .wait_released(&(provider.to_owned(), name.to_owned()))
            .await;
    }

    /// The model snapshot the workers read (refreshed on every configuration change).
    pub fn model(&self) -> Arc<Model> {
        self.model.load_full()
    }

    /// Tests: shifts the wall clock core's lookup clients stamp `obtained_at` with by `offset`,
    /// simulating a boot clock that is wrong until NTP corrects it; zero is the system clock.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn simulate_clock_offset(&self, offset: jiff::SignedDuration) {
        self.wall.set_offset(offset);
        self.queue.claims.wake.notify_one();
    }

    /// The wall clock the lookups read: the system clock.
    pub fn now(&self) -> Timestamp {
        picket_lookup::Clock::now(&*self.wall)
    }

    /// The connection options the lookup clients use now (core's `resolver`, core.md §11).
    pub fn http_options(&self) -> Arc<crate::modules::download::client::HttpOptions> {
        self.http.get().1
    }

    /// Records a Core `lookup_verdicts` cache hit for `provider`.
    pub(crate) fn record_cache_hit(&self, provider: &str) {
        if let Ok(mut m) = self.core_cache.lock() {
            m.entry(provider.to_owned()).or_default().0 += 1;
        }
    }

    /// Records a Core `lookup_verdicts` cache miss for `provider`.
    pub(crate) fn record_cache_miss(&self, provider: &str) {
        if let Ok(mut m) = self.core_cache.lock() {
            m.entry(provider.to_owned()).or_default().1 += 1;
        }
    }

    /// Core's `(cache_hits, cache_misses)` for `provider` since Core started.
    pub fn core_cache_counts(&self, provider: &str) -> (u64, u64) {
        self.core_cache
            .lock()
            .ok()
            .and_then(|m| m.get(provider).copied())
            .unwrap_or((0, 0))
    }

    /// The provider's client, if it exists.
    pub fn client(&self, provider: &str) -> Option<LookupClient> {
        self.clients
            .lock()
            .ok()
            .and_then(|c| c.get(provider).map(|b| b.client.clone()))
    }

    /// The provider's client with its build ([`Built::build`]).
    pub fn client_build(&self, provider: &str) -> Option<(u64, LookupClient)> {
        self.clients
            .lock()
            .ok()
            .and_then(|c| c.get(provider).map(|b| (b.build, b.client.clone())))
    }

    /// Why no queued lookup of `provider` may start now. Its rows stay as they are until one may.
    pub(crate) fn queue_refusal(&self, provider: &str) -> Option<Held> {
        let plugin = self
            .model()
            .lookup_providers
            .get(provider)
            .and_then(|p| self.registry.load().plugin(&p.module));
        if let Some(unasked) = plugin.and_then(|p| p.unasked()) {
            return Some(Held::Plugin(unasked));
        }
        if let Some(refusal) = self.client(provider)?.queue_refusal() {
            return Some(Held::Client(refusal));
        }
        match self.routes().of.get(provider)? {
            Route::Missing { probe_at, probing } => Some(Held::Route {
                probe_at: (!probing).then_some(*probe_at),
            }),
            Route::Found(_) => None,
        }
    }

    /// Whether a queued lookup of `provider` may start now. A `probe` may without a known route.
    fn may_start(&self, provider: &str, probe: bool) -> bool {
        match self.queue_refusal(provider) {
            None => true,
            Some(Held::Route { .. }) => probe,
            Some(_) => false,
        }
    }

    fn routes(&self) -> std::sync::MutexGuard<'_, Routes> {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Core's routes or the configuration changed: what the calls so far said of a route no longer counts.
    fn forget_routes(&self) {
        let mut routes = self.routes();
        routes.changes += 1;
        routes.of.clear();
    }

    /// A call to `provider` that began at `seen` ([`Routes::changes`]) got through (`found`), or there was no
    /// route. False when only this name has none: a call for another one got through just before.
    fn note_route(&self, provider: &str, seen: u64, found: bool, now: tokio::time::Instant) -> bool {
        // A plugin that has just ended couldn't ask either. That is no matter of routes.
        if !found && matches!(self.queue_refusal(provider), Some(Held::Plugin(_))) {
            return true;
        }
        let mut routes = self.routes();
        if routes.changes != seen {
            return true;
        }
        let route = match routes.of.get(provider) {
            _ if found => Route::Found(now),
            Some(Route::Found(at)) if now.saturating_duration_since(*at) < ROUTE_PROBE => return false,
            _ => Route::Missing {
                probe_at: now + ROUTE_PROBE,
                probing: false,
            },
        };
        routes.of.insert(provider.to_owned(), route);
        true
    }

    /// Gate timestamps come from the current client, including the gates it retains on an in-place update.
    pub fn runtime(&self, provider: &str) -> ProviderRuntime {
        let client = self.client(provider);
        let synced = picket_lookup::Clock::synced(&*self.wall);
        let paused_inst = client.as_ref().and_then(LookupClient::paused_until);
        let breaker_inst = client.as_ref().and_then(|c| match c.queue_refusal() {
            Some(picket_lookup::client::Refusal::BreakerOpen { until }) => Some(until),
            _ => None,
        });
        let wall = |until: tokio::time::Instant| {
            synced
                .then(|| {
                    jiff::SignedDuration::try_from(
                        until.saturating_duration_since(tokio::time::Instant::now()),
                    )
                    .ok()
                    .map(|delay| self.now() + delay)
                })
                .flatten()
        };
        const WALL_STEP_TOLERANCE: jiff::SignedDuration = jiff::SignedDuration::from_secs(5);
        let resolve_gate = |gate: &mut Option<(tokio::time::Instant, Timestamp)>,
                            until: tokio::time::Instant|
         -> Option<Timestamp> {
            let fresh = wall(until);
            match (*gate, fresh) {
                (Some((cached, ts)), Some(next))
                    if cached == until && next.duration_since(ts).abs() <= WALL_STEP_TOLERANCE =>
                {
                    Some(ts)
                }
                (Some((cached, ts)), None) if cached == until => Some(ts),
                (_, Some(next)) => {
                    *gate = Some((until, next));
                    Some(next)
                }
                (_, None) => None,
            }
        };
        let Ok(mut map) = self.runtime.lock() else {
            return ProviderRuntime::default();
        };
        if let Some(entry) = map.get_mut(provider) {
            if let Some(until) = paused_inst {
                if let Some(ts) = resolve_gate(&mut entry.paused_gate, until) {
                    entry.paused_until = Some(ts);
                }
            } else if entry.paused_gate.take().is_some() {
                entry.paused_until = None;
            }
            if let Some(until) = breaker_inst {
                if let Some(ts) = resolve_gate(&mut entry.breaker_gate, until) {
                    entry.breaker_until = Some(ts);
                }
            } else if entry.breaker_gate.take().is_some() {
                entry.breaker_until = None;
            }
            return entry.clone();
        }
        let mut runtime = ProviderRuntime::default();
        if let Some(until) = paused_inst {
            runtime.paused_until = wall(until);
            runtime.paused_gate = runtime.paused_until.map(|ts| (until, ts));
        }
        if let Some(until) = breaker_inst {
            runtime.breaker_until = wall(until);
            runtime.breaker_gate = runtime.breaker_until.map(|ts| (until, ts));
        }
        if runtime.paused_gate.is_some() || runtime.breaker_gate.is_some() {
            map.insert(provider.to_string(), runtime.clone());
        }
        runtime
    }

    pub(crate) fn update_runtime(&self, provider: &str, f: impl FnOnce(&mut ProviderRuntime)) {
        if let Ok(mut m) = self.runtime.lock() {
            f(m.entry(provider.to_string()).or_default());
        }
    }

    /// Tests: holds off every reload while the guard lives (a test writing to core.db behind
    /// the runtime's back).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub async fn hold_reloads(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }

    /// Reloads the model and reconciles the clients with it: new providers get a client, changed
    /// ones are updated in place (keeping breaker, pause and token bucket; a new config gets new
    /// connections, providers.md §4), deleted ones are dropped; core's current connection options
    /// reach every client (a new `resolver` rebuilds their connections in place). Returns the
    /// providers that are new or were saved (anything but their generation or last self-test
    /// changed): their self-tests run (providers.md §4 "when the provider is saved").
    pub async fn reload(&self, state: &AppState) -> anyhow::Result<Vec<String>> {
        let _one = self.reload_lock.lock().await;
        // Read before the model: every commit published by now is in what it loads (a commit's
        // generation moves on after it committed).
        let generation = *state.config.subscribe().borrow();
        // Core's connection options first, before anything that can fail: a resolver change (or
        // shared references that couldn't be read, which build no client) reaches every
        // existing client even when the model doesn't load this time.
        if self.http.set(lookup_http_options(state)) {
            tracing::info!("lookup providers' connections follow core's new connection options");
        }
        let model = state.config.model().await?;
        let names: Vec<String> = model
            .lookup_providers
            .values()
            .flat_map(LookupProviderDef::secret_refs)
            .collect();
        let secrets = state.config.secret_values(names).await?;
        // Each provider's own route (#66), its proxy's credentials read now: a rotation or an
        // edit gives every provider a new client.
        if self.http.set_routes(provider_routes(state, &model).await) {
            tracing::info!("lookup providers' connections follow their routes' change");
        }
        #[cfg(feature = "testkit")]
        {
            let lookups = state.lookups.clone();
            state
                .db
                .write(move |c| {
                    let receipts = &lookups.queue.receipts;
                    receipts.supersede(receipts.obsolete(c, None)?);
                    Ok::<_, anyhow::Error>(())
                })
                .await?;
        }
        let registry = self.registry.load_full();
        crate::modules::lookup_plugins::stored_now(&registry, &model);
        let mut opts = ClientOptions::new(Role::Core, registry.clone(), clients::factory(self.http.clone()));
        // Calls wait for a synchronised clock (README §2 Clocks; clients::WallClock).
        self.wall.follow(&state.clock);
        opts.clock = self.wall.clone();
        let before = self.model.load_full();
        let mut saved: Vec<String> = model
            .lookup_providers
            .iter()
            .filter(|(id, p)| {
                before
                    .lookup_providers
                    .get(*id)
                    .is_none_or(|b| saved_view(b) != saved_view(p))
            })
            .map(|(id, _)| id.clone())
            .collect();
        if let Ok(mut clients) = self.clients.lock() {
            clients.retain(|id, _| model.lookup_providers.contains_key(id));
            for (id, p) in &model.lookup_providers {
                let trust = crate::config::trust::roots_of(&model, p.trust_store.as_deref());
                let spec = ProviderSpec {
                    id: id.clone(),
                    module: p.module.clone(),
                    // As it runs: a shared upstream group as its members (#11), so an edit to the
                    // group or one of its upstreams is a new config here too.
                    config: crate::config::shared::runtime_lookup_config(&model, p)
                        .unwrap_or_else(|_| p.config.clone()),
                    generation: p.cache_generation.clone(),
                    settings: p.settings.clone(),
                    // Its trust store as its certificates and flag (#73): a rotation gives it new
                    // connections.
                    trust_store: trust.pem,
                    mozilla_roots: trust.mozilla_roots,
                    proxy: crate::config::shared::provider_proxy(p).map(str::to_owned),
                    dns_group: crate::config::shared::provider_dns_group(p).map(str::to_owned),
                };
                let mine: BTreeMap<String, String> = p
                    .secret_refs()
                    .into_iter()
                    .filter_map(|n| secrets.get(&n).map(|v| (n, v.clone())))
                    .collect();
                let limit_changed = clients
                    .get(id)
                    .is_none_or(|b| b.spec.settings.limits.max_inflight != spec.settings.limits.max_inflight);
                if limit_changed {
                    state.scheduler.light.set_limit(&lane_key(id), lane_limit(p));
                }
                let plugin = registry.plugin(&p.module);
                match clients.get_mut(id) {
                    Some(b) if b.is(&spec, &mine, plugin.as_ref()) => {}
                    Some(b) => {
                        let effect = b.client.update(spec.clone(), &mine);
                        // Another build is tested as a saved provider is, and can have another schedule for it.
                        let changed = effect.config_changed || !b.has_plugin(plugin.as_ref());
                        if changed && !saved.contains(id) {
                            saved.push(id.clone());
                        }
                        b.spec = spec;
                        b.secrets = mine;
                        b.plugin = plugin;
                    }
                    None => {
                        let client = LookupClient::new(spec.clone(), &mine, opts.clone());
                        clients.insert(
                            id.clone(),
                            Built {
                                client,
                                build: self.builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1,
                                spec,
                                secrets: mine,
                                plugin,
                            },
                        );
                        if !saved.contains(id) {
                            saved.push(id.clone());
                        }
                    }
                }
            }
        }
        if let Ok(mut rt) = self.runtime.lock() {
            rt.retain(|id, _| model.lookup_providers.contains_key(id));
        }
        self.model.store(Arc::new(model));
        // Another address, proxy or resolver can have a route.
        self.forget_routes();
        // A provider's deletion empties queue rows without moving the depths.
        if let Err(e) = queue::refresh_depths(state).await {
            tracing::debug!(error = %format!("{e:#}"), "counting the lookup queue after a reload failed");
        }
        self.loaded.send_replace(Some(generation));
        Ok(saved)
    }
}

/// What a save of a provider changes (providers.md §4 Self-tests "when the provider is saved"):
/// the definition without its generation (a flush isn't a save) and its last self-test (the
/// test's own result).
fn saved_view(p: &LookupProviderDef) -> LookupProviderDef {
    LookupProviderDef {
        cache_generation: String::new(),
        last_self_test: None,
        ..p.clone()
    }
}

/// A provider's share of the light lane: its `max_inflight`, at most the lane's own size.
fn lane_limit(p: &LookupProviderDef) -> usize {
    (p.settings.limits.max_inflight as usize).clamp(1, crate::scheduler::LightLane::CONCURRENCY)
}

/// Each lookup provider's own HTTP route (#66): its proxy with its credentials read now (or why
/// it can't be used, which fails its requests), or its DNS group with core's dialer attached.
async fn provider_routes(state: &AppState, model: &Model) -> BTreeMap<String, clients::ProviderRoute> {
    use crate::config::shared;
    let mut out = BTreeMap::new();
    for (id, p) in &model.lookup_providers {
        if let Some(pid) = shared::provider_proxy(p) {
            let (epoch, route) = match model.proxies.get(pid) {
                None => (0, Err(format!("proxy {pid} doesn't exist"))),
                Some(def) => {
                    let trust = def.trust_store.as_ref().map(|_| {
                        let r = crate::config::trust::roots_of(model, def.trust_store.as_deref());
                        crate::modules::download::client::ProxyTrust {
                            pem: r.pem.unwrap_or_default(),
                            mozilla_roots: r.mozilla_roots,
                        }
                    });
                    // The endpoint epoch its requests report (`ProxyDialer::epoch_of`).
                    let dialer = state.config.proxy_dialer();
                    let epoch = dialer.epoch_of(def, trust.as_ref());
                    let route = crate::feeds::proxy::resolve_proxy(&state.config, def, trust.clone())
                        .await
                        .map_err(|e| format!("proxy {pid}: {e:#}"));
                    // Credentials only with the definition they were read for: a proxy edited
                    // meanwhile never gets them on its old endpoint, nor its requests that
                    // endpoint's epoch.
                    let same = state.config.refs().proxies.get(pid).map(|p| &p.def) == Some(def)
                        && dialer.epoch_of(def, trust.as_ref()) == epoch;
                    let route = if same {
                        route
                    } else {
                        Err(format!(
                            "proxy {pid}: its definition changed while its credentials were read"
                        ))
                    };
                    (epoch, route)
                }
            };
            out.insert(
                id.clone(),
                clients::ProviderRoute::Proxy(pid.to_owned(), epoch, route),
            );
        } else if let Some(g) = shared::provider_dns_group(p) {
            let mut group = shared::resolver_group(model, g);
            if let Some(r) = &mut group.route {
                r.dialer = Some(state.config.dialer());
            }
            out.insert(id.clone(), clients::ProviderRoute::Group(group));
        }
    }
    out
}

/// The HTTP options lookup clients use: the feed client's (test roots and host overrides) with
/// core's resolver as it runs now (core.md §11: the `resolver` setting's group resolved to its
/// members), no redirects.
fn lookup_http_options(state: &AppState) -> crate::modules::download::client::HttpOptions {
    let mut o = state.feeds.base_http_options();
    o.resolver = state.config.core_resolver();
    // A `dns` provider's servers dial through their group's route (#66).
    o.dialer = Some(state.config.dialer());
    o.max_redirects = 0;
    o
}

/// The providers some profile attaches `before_answer` (every edge renders every profile, so each edge's
/// config names a verdict set for each of them; core.md §4).
pub fn sync_providers(model: &Model) -> Vec<String> {
    let mut v: Vec<String> = model
        .profiles
        .values()
        .flat_map(|p| p.edge.lookup_providers.iter())
        .filter(|a| a.timing == picket_api::edge_config::LookupTiming::BeforeAnswer)
        .map(|a| a.provider.clone())
        .filter(|p| model.lookup_providers.contains_key(p))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// What core checks after the answer for `profile`'s queries that its `query_log` keeps no `q` record
/// of (`EdgeConfig.checks`; decision record 0042), derived from what the profile enables, so an
/// operator has nothing to set: async attachments and re-checks take queries allowed at step 3 or
/// later of the types in their providers' `scope.qtypes`, alerting on Blocks of providers the
/// profile attaches or names takes real answers ([`unrecorded_alert_providers`]). A query whose
/// sync lookup failed needs none: every `query_log` keeps its record. Only providers that exist count. Nothing for a
/// profile whose `query_log` is `all` (every record is sent and kept).
pub fn profile_checks(model: &Model, profile: &crate::config::model::ProfileDef) -> ProfileChecks {
    use picket_api::edge_config::{LookupTiming, QueryLog};
    if profile.edge.query_log == QueryLog::All {
        return ProfileChecks::default();
    }
    let mut c = ProfileChecks::default();
    let mut late: BTreeSet<String> = BTreeSet::new();
    for a in &profile.edge.lookup_providers {
        let Some(p) = model.lookup_providers.get(&a.provider) else {
            continue;
        };
        if a.timing == LookupTiming::AfterAnswer || p.settings.recheck.enabled {
            // The types core's lookups take (`scope::calls_for`, ASCII case-insensitive).
            late.extend(p.settings.scope.qtypes.iter().map(|t| t.to_ascii_uppercase()));
        }
    }
    c.allowed_late = late.into_iter().collect();
    c.answers = !unrecorded_alert_providers(model, profile).is_empty();
    c
}

/// The providers whose Blocks a profile's answers that no query record holds (`check` records,
/// decision record 0042) are checked against: those its `traffic_alerts.lookup_providers` names, or, while
/// that is unset, the `security` providers it attaches. Existing providers only. An unset list
/// never stands for providers the profile doesn't attach here: that would send every real answer
/// of a profile to core as soon as any security provider exists.
pub fn unrecorded_alert_providers(model: &Model, profile: &crate::config::model::ProfileDef) -> Vec<String> {
    let mut out: Vec<String> = match &profile.traffic_alerts.lookup_providers {
        Some(v) => v.clone(),
        None => profile
            .edge
            .lookup_providers
            .iter()
            .filter(|a| {
                model
                    .lookup_providers
                    .get(&a.provider)
                    .is_some_and(|p| p.category == crate::config::model::Category::Security)
            })
            .map(|a| a.provider.clone())
            .collect(),
    };
    out.retain(|p| model.lookup_providers.contains_key(p));
    out.sort();
    out.dedup();
    out
}

/// A profile's `traffic_alerts.lookup_providers`, resolved: unset means every lookup provider whose category
/// is `security` (core.md §9).
pub fn traffic_lookup_providers(model: &Model, profile: &crate::config::model::ProfileDef) -> Vec<String> {
    match &profile.traffic_alerts.lookup_providers {
        Some(v) => v.clone(),
        None => model
            .lookup_providers
            .iter()
            .filter(|(_, p)| p.category == crate::config::model::Category::Security)
            .map(|(id, _)| id.clone())
            .collect(),
    }
}

/// Parameters for recording a new flush row in `lookup_flushes`.
pub(crate) struct FlushInsert<'a> {
    pub provider_id: &'a str,
    pub scope: &'a str,
    pub edge_id: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub cache_generation: &'a str,
    pub requested_at: &'a str,
    pub confirmed_at: Option<&'a str>,
}

/// Records one flush request in `lookup_flushes` and keeps history bounded to 100 rows per provider.
pub(crate) fn record_flush_in(
    tx: &rusqlite::Transaction<'_>,
    entry: &FlushInsert<'_>,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO lookup_flushes(provider_id, scope, edge_id, request_id, cache_generation, requested_at, confirmed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            entry.provider_id,
            entry.scope,
            entry.edge_id,
            entry.request_id,
            entry.cache_generation,
            entry.requested_at,
            entry.confirmed_at
        ],
    )?;
    tx.execute(
        "DELETE FROM lookup_flushes WHERE provider_id = ?1 AND id NOT IN (
            SELECT id FROM lookup_flushes WHERE provider_id = ?1 ORDER BY id DESC LIMIT 100
        )",
        [entry.provider_id],
    )?;
    Ok(())
}

/// Result of flushing a lookup provider across Core and edges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushOutcome {
    pub cache_generation: String,
    pub confirmed: bool,
    pub pending_edges: Vec<String>,
}

fn load_sync_provider_ids(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<BTreeSet<String>> {
    let mut sync = BTreeSet::new();
    let mut st = tx.prepare("SELECT body_json FROM profiles")?;
    for row in st.query_map([], |r| r.get::<_, String>(0))? {
        let body = row?;
        let Ok(p) = serde_json::from_str::<crate::config::model::ProfileDef>(&body) else {
            continue;
        };
        for a in p.edge.lookup_providers {
            if a.timing == picket_api::edge_config::LookupTiming::BeforeAnswer {
                sync.insert(a.provider);
            }
        }
    }
    Ok(sync)
}

fn is_edge_flush_confirmed(
    tx: &rusqlite::Transaction<'_>,
    by_edge: &HashMap<&str, &crate::edges::hub::EdgeLive>,
    edges: &BTreeSet<String>,
    providers: &HashMap<String, String>,
    provider: &str,
    edge_id: Option<&str>,
    request_id: Option<&str>,
) -> rusqlite::Result<bool> {
    use rusqlite::OptionalExtension as _;
    let (Some(edge), Some(rid)) = (edge_id, request_id) else {
        return Ok(false);
    };
    if !edges.contains(edge) || !providers.contains_key(provider) {
        return Ok(true);
    }
    let req: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT request_id, retired_at FROM edge_requests
             WHERE edge_id = ?1 AND kind = ?2 AND provider = ?3",
            rusqlite::params![edge, crate::edges::requests::kind::FLUSH_LOOKUPS, provider],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let applied = by_edge
        .get(edge)
        .and_then(|l| l.applied.flush_lookups.get(provider))
        .map(String::as_str);
    Ok(match req {
        None | Some((_, Some(_))) => true,
        Some((latest_rid, None)) => applied == Some(rid) || applied == Some(latest_rid.as_str()),
    })
}

fn is_all_flush_confirmed(
    by_edge: &HashMap<&str, &crate::edges::hub::EdgeLive>,
    edges: &BTreeSet<String>,
    providers: &HashMap<String, String>,
    sync: &BTreeSet<String>,
    provider: &str,
    generation: &str,
) -> bool {
    if !providers.contains_key(provider) || !sync.contains(provider) || edges.is_empty() {
        return true;
    }
    let current = providers.get(provider).map(String::as_str);
    edges.iter().all(|edge| {
        let reported = by_edge
            .get(edge.as_str())
            .and_then(|l| l.heartbeat.as_ref())
            .and_then(|hb| hb.metrics.lookups.get(provider))
            .and_then(|m| m.cache_generation.as_deref());
        reported == Some(generation) || (current.is_some_and(|c| c != generation) && reported == current)
    })
}

/// Marks pending `lookup_flushes` rows confirmed once all relevant edges report the generation or
/// applied flush request id. Reads authoritative provider generations, edges, and sync attachments
/// inside the transaction so a stale runtime model can never falsely confirm a fresh flush.
pub(crate) fn reconcile_flushes_in(
    tx: &rusqlite::Transaction<'_>,
    live: &[(String, crate::edges::hub::EdgeLive)],
    now: &str,
) -> rusqlite::Result<()> {
    struct PendingFlush {
        id: i64,
        provider: String,
        scope: String,
        edge_id: Option<String>,
        request_id: Option<String>,
        generation: String,
    }
    let mut pending: Vec<PendingFlush> = {
        let mut st = tx.prepare(
            "SELECT id, provider_id, scope, edge_id, request_id, cache_generation
             FROM lookup_flushes WHERE confirmed_at IS NULL",
        )?;
        st.query_map([], |r| {
            Ok(PendingFlush {
                id: r.get(0)?,
                provider: r.get(1)?,
                scope: r.get(2)?,
                edge_id: r.get(3)?,
                request_id: r.get(4)?,
                generation: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    if pending.is_empty() {
        return Ok(());
    }
    let by_edge: HashMap<&str, &crate::edges::hub::EdgeLive> =
        live.iter().map(|(id, l)| (id.as_str(), l)).collect();
    let providers: HashMap<String, String> = {
        let mut st = tx.prepare("SELECT id, cache_generation FROM lookup_providers")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let edges: BTreeSet<String> = {
        let mut st = tx.prepare("SELECT id FROM edges")?;
        st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
    };
    let sync = load_sync_provider_ids(tx)?;
    for f in pending.drain(..) {
        let confirmed = match f.scope.as_str() {
            "edge" => is_edge_flush_confirmed(
                tx,
                &by_edge,
                &edges,
                &providers,
                &f.provider,
                f.edge_id.as_deref(),
                f.request_id.as_deref(),
            )?,
            "all" => is_all_flush_confirmed(&by_edge, &edges, &providers, &sync, &f.provider, &f.generation),
            _ => false,
        };
        if confirmed {
            tx.execute(
                "UPDATE lookup_flushes SET confirmed_at = ?2 WHERE id = ?1",
                rusqlite::params![f.id, now],
            )?;
        }
    }
    Ok(())
}

/// Flushes a provider on every edge and core: its `cache_generation` moves on, so the flush
/// reaches an offline edge when it reconnects; core's verdicts, tombstones and Blocks of the old
/// generation are deleted in the same transaction, and the verdict set starts again from a new
/// base. Other providers' verdicts stay.
pub async fn flush(
    state: &AppState,
    provider: &str,
    actor: crate::config::Actor,
) -> crate::error::CoreResult<FlushOutcome> {
    use rusqlite::OptionalExtension as _;
    let id = provider.to_string();
    let generation = picket_api::ids::new_id64();
    let g2 = generation.clone();
    let clock = state.clock.clone();
    let now_s = crate::util::ts(&clock.now());
    let (confirmed_now, pending_edges) = state
        .config
        .change(move |tx| {
            let old: Option<String> = tx
                .query_row(
                    "SELECT cache_generation FROM lookup_providers WHERE id = ?1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(old) = old else {
                return Err(crate::error::CoreError::NotFound(
                    "no such lookup provider".into(),
                ));
            };
            let pending_edges: Vec<String> = if load_sync_provider_ids(tx)?.contains(&id) {
                let mut st = tx.prepare("SELECT id FROM edges ORDER BY id")?;
                st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
            } else {
                Vec::new()
            };
            let confirmed_now = pending_edges.is_empty();
            tx.execute(
                "UPDATE lookup_providers SET cache_generation = ?2 WHERE id = ?1",
                rusqlite::params![id, g2],
            )?;
            store::discard_generation(tx, &id)?;
            record_flush_in(
                tx,
                &FlushInsert {
                    provider_id: &id,
                    scope: "all",
                    edge_id: None,
                    request_id: None,
                    cache_generation: &g2,
                    requested_at: &now_s,
                    confirmed_at: confirmed_now.then_some(now_s.as_str()),
                },
            )?;
            crate::config::journal::record(
                tx,
                clock.now(),
                actor.ip.as_deref(),
                &actor.source,
                crate::config::EntityKind::LookupProvider,
                &id,
                &serde_json::json!({"op": "flush", "changed": {"cache_generation": {"from": old, "to": g2}}}),
            )?;
            Ok((confirmed_now, pending_edges))
        })
        .await?;
    state.lookups.sets.wake.notify_one();
    Ok(FlushOutcome {
        cache_generation: generation,
        confirmed: confirmed_now,
        pending_edges,
    })
}

/// Starts the lookups runtime: loads the providers, then the workers.
pub async fn start(state: &SharedState) -> anyhow::Result<()> {
    state.lookups.reload(state).await?;
    queue::recover(state).await?;
    answered::recover(state).await?;
    state
        .retention
        .register(Arc::new(verdict_sets::SetRetention::of(state)));
    state.retention.register(Arc::new(VerdictRetention::of(state)));
    state.retention.register(Arc::new(QueueDates(state.db.clone())));
    // Configuration changes: clients, verdict sets, self-tests on save.
    {
        let state = state.clone();
        let mut rx = state.config.subscribe();
        tokio::spawn(async move {
            let mut retry = false;
            loop {
                tokio::select! {
                    _ = state.shutdown.cancelled() => return,
                    r = rx.changed() => if r.is_err() { return; },
                    _ = tokio::time::sleep(Duration::from_secs(1)), if retry => {}
                }
                match state.lookups.reload(&state).await {
                    Ok(saved) => {
                        retry = false;
                        for p in saved {
                            state.lookups.selftests.due_now(&p, state.clock.now());
                        }
                    }
                    Err(e) => {
                        retry = true;
                        tracing::warn!(error = %format!("{e:#}"), "reloading lookup providers failed");
                    }
                }
                state.lookups.sets.wake.notify_one();
                state.lookups.selftests.wake.notify_one();
                state.lookups.queue.claims.wake.notify_one();
            }
        });
    }
    // Self-tests: the next scheduled run, or a suspect test's retest, survive a restart.
    for id in state.lookups.model().lookup_providers.keys() {
        state.lookups.selftests.schedule_initial(state, id);
    }
    tokio::spawn(queue::run(state.clone()));
    tokio::spawn(verdict_sets::run(state.clone()));
    tokio::spawn(selftest::run(state.clone()));
    tokio::spawn(answered::run(state.clone()));
    tokio::spawn(sample(state.clone()));
    // The names of providers without a route are asked at once when core's routes change.
    {
        let st = state.clone();
        let mut route_changes = state.routes.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = st.shutdown.cancelled() => return,
                    r = route_changes.changed() => {
                        if r.is_err() {
                            return;
                        }
                        st.lookups.forget_routes();
                        st.lookups.queue.claims.wake.notify_one();
                    }
                }
            }
        });
    }
    Ok(())
}

/// Every 30 s: per-provider gauges (queue depth, breaker, pause), core's call durations
/// (`lookup_call_ms`) and `lookup_provider_down` (breaker open, or paused by rejections, for
/// 15 min): core's own client's breaker and pause (read from the client, whether or
/// not core made a call), and what online edges' heartbeats report: an open breaker, or a pause
/// (one still running, or `paused` or `rejected` totals that moved within [`EDGE_PAUSE_FRESH`]).
/// A sample between two pauses, or between two open periods of the breaker, doesn't restart the
/// 15 minutes: the provider must look up for [`UP_GRACE`] first. Alerts whose provider or self-test
/// is gone are resolved here too ([`resolve_orphaned_alerts`]).
async fn sample(state: SharedState) {
    let mut t = tokio::time::interval(Duration::from_secs(30));
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => return,
            _ = t.tick() => {}
        }
        if let Err(e) = sample_once(&state).await {
            tracing::debug!(error = %format!("{e:#}"), "lookup status sample failed");
        }
    }
}

/// One status sample (see [`sample`]).
pub async fn sample_once(state: &AppState) -> anyhow::Result<()> {
    sample_at(state, tokio::time::Instant::now()).await
}

/// The open (or resolved by hand) provider alerts nothing evaluates again, and whether the provider
/// itself is gone. A self-test alert is raised and resolved together with the stored result, so
/// one without a stored result has lost its test (or its provider).
const ORPHANED_ALERTS: &str = "SELECT dedupe_key,
        substr(dedupe_key, length(kind) + 2) NOT IN (SELECT id FROM lookup_providers)
     FROM alerts
     WHERE (state = 'open' OR resolved_by_hand = 1)
       AND ((kind IN ('lookup_provider_down', 'lookup_provider_auth_failed')
             AND substr(dedupe_key, length(kind) + 2) NOT IN (SELECT id FROM lookup_providers))
         OR (kind = 'lookup_self_test_failed'
             AND substr(dedupe_key, length(kind) + 2) NOT IN
                 (SELECT id FROM lookup_providers WHERE last_self_test_json IS NOT NULL)))";

/// Resolves the alerts of deleted providers, and `lookup_self_test_failed` of a provider whose
/// config names no self-test any more: no check of theirs runs again, so they would stay open for
/// good. Such a provider's last result goes too: a test added later starts afresh, and its
/// failures raise the alert again. Decided from the database, so a restart in between loses nothing.
async fn resolve_orphaned_alerts(state: &AppState) -> anyhow::Result<()> {
    let modules = state.lookups.modules();
    let me = state.alerts.clone();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let tested: Vec<(String, String, String)> = {
                let mut st = tx.prepare(
                    "SELECT id, module, config_json FROM lookup_providers WHERE last_self_test_json IS NOT NULL",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for (id, module, config) in tested {
                let Some(module) = modules.get(&module) else {
                    continue;
                };
                let config: serde_json::Value = serde_json::from_str(&config)?;
                let Ok(config) = picket_lookup::secrets::with_placeholders(&config) else {
                    continue;
                };
                if module.self_test(&config).is_none() {
                    tx.execute(
                        "UPDATE lookup_providers SET last_self_test_json = NULL WHERE id = ?1",
                        [&id],
                    )?;
                }
            }
            let orphaned: Vec<(String, bool)> = {
                let mut st = tx.prepare(ORPHANED_ALERTS)?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let mut ch = crate::alerts::Changes::default();
            for (key, provider_deleted) in orphaned {
                let detail = if provider_deleted {
                    serde_json::json!({"provider_deleted": true})
                } else {
                    serde_json::json!({"self_test_removed": true})
                };
                me.resolve_in(&tx, &key, Some(&detail), &mut ch)?;
            }
            tx.commit()?;
            me.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

fn edge_retry_at(
    live: &crate::edges::hub::EdgeLive,
    hb: &picket_api::session::Heartbeat,
    m: &picket_api::session::LookupMetrics,
    now: Timestamp,
) -> Option<Timestamp> {
    let secs = i64::try_from(m.retry_after_s.filter(|s| *s > 0)?).ok()?;
    let anchor = live.heartbeat_at.unwrap_or(hb.ts);
    anchor
        .checked_add(jiff::SignedDuration::from_secs(secs))
        .ok()
        .filter(|t| *t > now)
}

/// [`sample_once`] as of the monotonic instant `mono` (tests pass a later one to see what the
/// 15-minute timer, [`EDGE_PAUSE_FRESH`] and [`UP_GRACE`] do as time passes).
pub async fn sample_at(state: &AppState, mono: tokio::time::Instant) -> anyhow::Result<()> {
    let model = state.lookups.model();
    let (depths, off): (HashMap<String, i64>, _) = state
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT provider_id, count(*) FROM lookup_queue GROUP BY provider_id")?;
            let m = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<HashMap<_, _>>>()?;
            Ok::<_, anyhow::Error>((m, crate::modules::plugins::are_off(c)?))
        })
        .await?;
    let now = state.clock.now();
    let now_s = crate::util::ts(&now);
    let live = state.edges.hub.all_live();
    {
        let l_flush = live.clone();
        let ts_flush = now_s.clone();
        if let Err(e) = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                reconcile_flushes_in(&tx, &l_flush, &ts_flush)?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
        {
            tracing::debug!(error = %format!("{e:#}"), "reconciling lookup flush confirmations failed");
        }
    }
    if let Err(e) = resolve_orphaned_alerts(state).await {
        tracing::debug!(error = %format!("{e:#}"), "resolving the alerts of deleted lookup providers failed");
    }
    if let Ok(mut cache) = state.lookups.core_cache.lock() {
        cache.retain(|p, _| model.lookup_providers.contains_key(p));
    }
    let mut gauges = Vec::new();
    let mut histograms = Vec::new();
    // Edges' pauses: their totals compared with the previous heartbeat of the same boot.
    if let Ok(mut ep) = state.lookups.edge_pauses.lock() {
        ep.retain(|(e, p), _| live.iter().any(|(id, _)| id == e) && model.lookup_providers.contains_key(p));
        for (e, l) in &live {
            let Some(hb) = l.heartbeat.as_ref().filter(|_| {
                l.heartbeat_at
                    .is_some_and(|t| now - t < jiff::SignedDuration::from_secs(90))
            }) else {
                continue;
            };
            for (p, m) in &hb.metrics.lookups {
                if !model.lookup_providers.contains_key(p) {
                    continue;
                }
                let key = (e.clone(), p.clone());
                let moved = match ep.get(&key) {
                    Some(prev) if prev.boot == hb.boot => {
                        if m.paused > prev.paused || m.rejected > prev.rejected {
                            Some(mono)
                        } else {
                            prev.moved
                        }
                    }
                    // A new boot, or the first heartbeat seen: its totals since start are the
                    // baseline (a boot's first totals don't say when they moved).
                    _ => None,
                };
                ep.insert(
                    key,
                    EdgePause {
                        boot: hb.boot.clone(),
                        paused: m.paused,
                        rejected: m.rejected,
                        moved,
                    },
                );
            }
        }
    }
    let edge_pauses: HashMap<(String, String), EdgePause> = state
        .lookups
        .edge_pauses
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default();
    for id in model.lookup_providers.keys() {
        use picket_api::session::LookupClientState;
        let module = model.lookup_providers.get(id).map(|p| p.module.as_str());
        // Core's client keeps what its last calls said. While the plugin is off, nobody has to be told.
        let is_off = module.is_some_and(|m| off.get(m) == Some(&crate::modules::plugins::Kind::Lookup));
        let built = state.lookups.client_build(id);
        let build = built.as_ref().map_or(0, |b| b.0);
        let client = built.map(|b| b.1);
        let metrics = client.as_ref().map(LookupClient::metrics);
        let (core_state, core_retry_mono) = client
            .as_ref()
            .filter(|_| !is_off)
            .map(LookupClient::state)
            .unwrap_or((LookupClientState::Active, None));
        let core_breaker = metrics.as_ref().is_some_and(|m| !is_off && m.breaker_open != 0)
            || core_state == LookupClientState::BreakerOpen;
        let core_auth_failed = core_state == LookupClientState::InvalidCredentials;
        // Core's own pause (rate-limited or repeated refusals), separate from invalid credentials.
        // The client's state outlasts it until a call gets an answer, which core may not make for
        // hours: a pause that ended must not hold the provider down.
        let core_paused =
            !core_auth_failed && !is_off && client.as_ref().is_some_and(|c| c.paused_until().is_some());
        let core_refused = core_paused && core_state == LookupClientState::Refused;
        let mut edges_open: Vec<String> = Vec::new();
        let mut edges_paused: Vec<String> = Vec::new();
        let mut edges_refused: Vec<String> = Vec::new();
        let mut edges_auth_failed: Vec<String> = Vec::new();
        let mut earliest_edge_retry: Option<Timestamp> = None;
        let mut auth_retry_wall: Option<Timestamp> = None;
        for (e, l) in &live {
            let Some(hb) = l.heartbeat.as_ref().filter(|_| {
                l.heartbeat_at
                    .is_some_and(|t| now - t < jiff::SignedDuration::from_secs(90))
            }) else {
                continue;
            };
            let Some(m) = hb.metrics.lookups.get(id) else {
                continue;
            };
            let est = m.state;
            // Failed credentials are their own alert. They cover up any other state, but the edge's
            // open breaker and moving totals still count below.
            let earliest = if est == LookupClientState::InvalidCredentials {
                edges_auth_failed.push(e.clone());
                &mut auth_retry_wall
            } else {
                &mut earliest_edge_retry
            };
            let retry = edge_retry_at(l, hb, m, now);
            if let Some(edge_retry) = retry {
                *earliest = Some(earliest.map_or(edge_retry, |cur| cur.min(edge_retry)));
            }
            if m.breaker_open != 0 || est == LookupClientState::BreakerOpen {
                edges_open.push(e.clone());
            }
            // The state outlasts the pause: it stays until a probe call gets an answer, which an
            // edge makes only for a client's next uncached name. A quiet edge whose pause has
            // ended (no retry time ahead) must not hold the provider down.
            let pausing =
                matches!(est, LookupClientState::RateLimited | LookupClientState::Refused) && retry.is_some();
            let moved = edge_pauses
                .get(&(e.clone(), id.clone()))
                .and_then(|ep| ep.moved)
                .is_some_and(|t| mono.duration_since(t) <= EDGE_PAUSE_FRESH);
            if pausing || moved {
                edges_paused.push(e.clone());
                if est == LookupClientState::Refused {
                    edges_refused.push(e.clone());
                }
            }
        }
        edges_open.sort();
        edges_paused.sort();
        edges_refused.sort();
        edges_auth_failed.sort();
        let auth_failed = core_auth_failed || !edges_auth_failed.is_empty();
        let breaker = core_breaker || !edges_open.is_empty();
        let rt = state.lookups.runtime(id);
        let core_paused_until = rt.paused_until.filter(|u| !is_off && *u > now);
        let core_paused = core_paused || core_paused_until.is_some();
        let paused = core_paused || !edges_paused.is_empty();
        // Between its starts a plugin that keeps crashing is asked nothing, so the breaker may never open.
        let failing = module
            .and_then(|m| state.config.modules.lookups.plugin(m))
            .and_then(|plugin| plugin.failing());
        let down = breaker || paused || failing.is_some();
        let core_state_retry = core_retry_mono.and_then(|u| {
            let d = u.saturating_duration_since(tokio::time::Instant::now());
            jiff::SignedDuration::try_from(d).ok().map(|sd| now + sd)
        });
        let core_retry_wall = core_paused_until
            .or_else(|| rt.breaker_until.filter(|u| *u > now))
            .or_else(|| core_state_retry.filter(|_| !core_auth_failed));
        let auth_retry_wall = [core_state_retry.filter(|_| core_auth_failed), auth_retry_wall]
            .into_iter()
            .flatten()
            .min();
        let down_retry_wall = [core_retry_wall, earliest_edge_retry].into_iter().flatten().min();
        let mut since = None;
        let mut calls_since: Option<picket_api::Histogram> = None;
        state.lookups.update_runtime(id, |r| {
            if down {
                r.down_since = r.down_since.or(Some(mono));
                r.last_down = Some(mono);
            } else if is_off || r.last_down.is_none_or(|t| mono.duration_since(t) >= UP_GRACE) {
                r.down_since = None;
                r.last_down = None;
            }
            since = r.down_since;
            // Core's calls since the last sample (the client's totals restart when it is rebuilt).
            if let Some(m) = &metrics {
                let d = self::calls_since(r.last_call_ms.as_ref(), build, &m.call_ms);
                if d.count > 0 {
                    calls_since = Some(d);
                }
                r.last_call_ms = Some((build, m.call_ms.clone()));
            }
        });
        let l = crate::metrics::labels("", &[("provider", id)]);
        if let Some(mut h) = calls_since {
            h.trim();
            histograms.push(("lookup_call_ms".to_string(), l.clone(), now.as_millisecond(), h));
        }
        gauges.push((
            "lookup_queue".into(),
            l.clone(),
            depths.get(id).copied().unwrap_or(0) as f64,
        ));
        gauges.push((
            "lookup_breaker_open".into(),
            l.clone(),
            f64::from(u8::from(breaker)),
        ));
        gauges.push(("lookup_paused".into(), l, f64::from(u8::from(paused))));
        // To the minute: each sample computes it anew, some moments apart, and the open alert is
        // written when its details change.
        let auth_retry_wall = auth_retry_wall.and_then(|t| t.round(jiff::Unit::Minute).ok());
        let auth_spec = crate::alerts::RaiseSpec::new(
            "lookup_provider_auth_failed",
            crate::alerts::Severity::Warning,
            format!("lookup_provider_auth_failed:{id}"),
            format!(
                "Lookup provider {} credentials failed",
                names::lookup_provider(id)
            ),
            serde_json::json!({
                "provider": id,
                "failed_on_core": core_auth_failed,
                "failed_on_edges": edges_auth_failed,
                "retry_at": auth_retry_wall.map(|t| crate::util::ts(&t)),
            }),
        );
        if let Err(e) = state
            .alerts
            .condition_following(auth_spec, auth_failed.then_some(now), Duration::ZERO, now)
            .await
        {
            tracing::debug!(error = %e, "lookup_provider_auth_failed check failed");
        }
        let held = crate::clock::held_since(since, mono, now);
        let spec = crate::alerts::RaiseSpec::new(
            "lookup_provider_down",
            crate::alerts::Severity::Warning,
            format!("lookup_provider_down:{id}"),
            format!("Lookup provider {} is down", names::lookup_provider(id)),
            serde_json::json!({
                "provider": id,
                "breaker_open": breaker,
                "breaker_open_on_core": core_breaker,
                "breaker_open_on_edges": edges_open,
                "paused": paused,
                "paused_on_core": core_paused,
                "paused_on_edges": edges_paused,
                "refused_on_core": core_refused,
                "refused_on_edges": edges_refused,
                "paused_until": core_paused_until.map(|t| crate::util::ts(&t)),
                "retry_at": down_retry_wall.map(|t| crate::util::ts(&t)),
                "plugin_error": failing,
            }),
        );
        let threshold = state
            .settings()
            .alerts
            .threshold(crate::alerts::delayed::LOOKUP_PROVIDER_DOWN);
        let res = if down {
            state.alerts.condition_following(spec, held, threshold, now).await
        } else {
            state.alerts.condition(spec, held, threshold, now).await
        };
        if let Err(e) = res {
            tracing::debug!(error = %e, "lookup_provider_down check failed");
        }
    }
    state
        .metrics
        .gauges(&state.metrics_db, &state.clock, gauges)
        .await;
    // Charted per sample and exported as totals since core started (api.md §7).
    state.metrics.histograms(&state.metrics_db, histograms).await;
    Ok(())
}

/// Retention of `lookup_verdicts` (storage.md §4 "Lookup verdicts"): verdicts until their TTL
/// ends, tombstones for the log retention window ([`store::sweep`]); re-check day counters older
/// than two days; `lookup_ingested` rows, the answers provider alerts counted
/// (`lookup_answers_counted`, [`answered`]) and the answers no record holds (`lookup_unrecorded`)
/// older than the log retention window; change counters
/// of providers that are gone. Which providers exist, and their generations and TTLs, are read in
/// the sweeping transaction, never from a snapshot taken before it: a flush, save or new provider
/// committing in between never loses the rows written under it (providers.md §4 Cache
/// generation).
pub struct VerdictRetention {
    db: crate::db::Db,
    /// The answers a running scan holds stay until it commits.
    scan_holds: Arc<answered::ScanHolds>,
}

impl VerdictRetention {
    /// Over `core.db` (`db`), keeping what the running scans in `scan_holds` hold.
    pub fn new(db: crate::db::Db, scan_holds: Arc<answered::ScanHolds>) -> Self {
        Self { db, scan_holds }
    }

    /// With core's own lookups.
    pub fn of(state: &AppState) -> Self {
        Self::new(state.db.clone(), Arc::clone(&state.lookups.scan_holds))
    }
}

/// Puts the lookup queue right after core's clock ran ahead ([`queue::correct_dates_in`]).
struct QueueDates(crate::db::Db);

impl crate::retention::RetentionHook for QueueDates {
    fn name(&self) -> &str {
        "lookup_queue_dates"
    }

    fn step<'a>(
        &'a self,
        cx: &'a crate::retention::RetentionCx,
    ) -> crate::scheduler::BoxFuture<'a, anyhow::Result<crate::scheduler::Step>> {
        Box::pin(async move {
            let (now, wrong_after) = (cx.clock.now(), cx.clock.wrong_after());
            if wrong_after == jiff::Timestamp::MAX {
                return Ok(crate::scheduler::Step::Done);
            }
            let n = self
                .0
                .write(move |c| {
                    let tx = c.transaction()?;
                    let n = queue::correct_dates_in(&tx, now, wrong_after, crate::retention::CHUNK)?;
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(n)
                })
                .await?;
            Ok(if crate::util::sat_i64(n) >= crate::retention::CHUNK {
                crate::scheduler::Step::More
            } else {
                crate::scheduler::Step::Done
            })
        })
    }
}

impl crate::retention::RetentionHook for VerdictRetention {
    fn name(&self) -> &str {
        "lookup_verdicts"
    }

    fn step<'a>(
        &'a self,
        cx: &'a crate::retention::RetentionCx,
    ) -> crate::scheduler::BoxFuture<'a, anyhow::Result<crate::scheduler::Step>> {
        Box::pin(async move {
            let window = cx.settings.retention.short_term.as_duration();
            let now = cx.clock.now();
            let cutoff = crate::util::window_start(now, window);
            let day_cut = crate::util::day_key(&(now - jiff::SignedDuration::from_hours(24 * 2)));
            let cut_s = crate::util::ts(&cutoff);
            let trace_cut = crate::util::ts(&crate::logs::partition::hour_start(&cutoff));
            let holds = self.scan_holds.clone();
            let wrong_after = cx.clock.wrong_after();
            let n = self
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let n = store::sweep(&tx, now, wrong_after, cutoff, crate::retention::CHUNK)?;
                    tx.execute("DELETE FROM lookup_recheck_days WHERE day < ?1", [day_cut])?;
                    // Records older than the window are never resent (log ingest drops them).
                    tx.execute("DELETE FROM lookup_ingested WHERE updated_at < ?1", [&cut_s])?;
                    // A Block's scan never reads answers older than the window, except a scan
                    // running now: what it holds stays until it commits (answered module docs).
                    answered::forget_counted_in(&tx, &cut_s, &holds)?;
                    // Answers no record holds count only within the window too.
                    tx.execute("DELETE FROM lookup_unrecorded WHERE last_seen < ?1", [&cut_s])?;
                    tx.execute(
                        "DELETE FROM lookup_verdict_seq WHERE provider_id NOT IN (SELECT id FROM lookup_providers)",
                        [],
                    )?;
                    tx.commit()?;
                    let timing_rows = waterfall::write(c, |tx| waterfall::expire(tx, &trace_cut, crate::retention::CHUNK)).unwrap_or(0);
                    Ok::<_, anyhow::Error>(n.max(timing_rows))
                })
                .await?;
            Ok(if crate::util::sat_i64(n) >= crate::retention::CHUNK {
                crate::scheduler::Step::More
            } else {
                crate::scheduler::Step::Done
            })
        })
    }
}

/// The name the edge asked `item`'s provider about for a query of `qname` (log text): the domain a name
/// with an odd label is in, if it asked about one. Its verdict and retry belong to that name.
pub fn asked_name<'a>(qname: &'a str, item: &LookupItem) -> Cow<'a, str> {
    // Without a call or a verdict the edge only noted that the provider can't be asked.
    let asked = item.obtained_at.is_some() || item.retry;
    (asked && picket_lookup::check_name(qname).is_none())
        .then(|| picket_lookup::judged_name(qname))
        .flatten()
        .unwrap_or(Cow::Borrowed(qname))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rebuilt_clients_calls_never_subtract_the_old_clients() {
        let hist = |us: &[u64]| {
            let mut h = picket_api::Histogram::default();
            for u in us {
                h.record(*u, *u / 1000);
            }
            h
        };
        let old = hist(&[1_000, 1_000]);
        // The same build: what was counted since.
        let same = hist(&[1_000, 1_000, 50_000]);
        assert_eq!(calls_since(Some(&(1, old.clone())), 1, &same), same.delta(&old));
        // A rebuilt client (set_registry) that already counted as many calls, in other buckets:
        // all of them are new, and the buckets add up to the count (+Inf = _count).
        let rebuilt = hist(&[50_000, 50_000, 900_000]);
        let d = calls_since(Some(&(1, old)), 2, &rebuilt);
        assert_eq!(d, rebuilt);
        assert_eq!(
            (0..picket_api::histogram::BUCKETS)
                .map(|i| d.bucket(i))
                .sum::<u64>(),
            d.count
        );
    }
}
