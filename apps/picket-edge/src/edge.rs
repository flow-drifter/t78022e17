//! The shared service context: everything the edge's tasks share, behind `Arc` and lock-free
//! `ArcSwap` cells (edge.md §16: a panic can't poison a lock).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use arc_swap::{ArcSwap, ArcSwapOption};
use serde::Serialize;
use tokio::sync::Notify;

use picket_api::logs::Versions;
use picket_api::time::Timestamp;

use crate::admin::AdminRegistry;
use crate::allows::AllowsStore;
use crate::clock::Clock;
use crate::conditions::Conditions;
use crate::desired::Desired;
use crate::hooks::Hooks;
use crate::identity::Identity;
use crate::local_config::LocalConfig;
use crate::logs::LogProducer;
use crate::logs::shipper::LogControl;
use crate::metrics::Metrics;
use crate::neighbours::Neighbours;
use crate::paths::DataLayout;
use crate::state::StateStore;
use crate::storage::Storage;
use crate::supervisor::Supervisor;
use crate::systemd::Watchdog;

/// What the edge runs now. Swapped whole at each activation step; a query loads it once and logs
/// `versions` from the same load (edge.md §11 Versions).
#[derive(Clone, Debug, Default)]
pub struct ActiveState {
    /// The manifest whose config and targets run now.
    pub object_id: Option<String>,
    /// The config id `versions.config` and `have.config` report (decision record 0131: the
    /// BLAKE3 of the config's bytes).
    pub config_version: Option<String>,
    /// `config/<id>.json`'s id: the same as `config_version`.
    pub config_hash: Option<String>,
    /// The config with the targets it runs with.
    pub config: Option<Arc<Desired>>,
    /// The block every `q` record carries.
    pub versions: Option<Arc<Versions>>,
    /// The bundles running now (bundles.md §6), as the activator ([`crate::bundles`]) last
    /// swapped them in; empty, every name resolves.
    pub bundles: Arc<crate::dns::filter::ActiveBundles>,
    /// The config compiled for the DNS data path (profiles, clients, listeners, limits).
    pub dns: Option<Arc<crate::dns::runtime::DnsRuntime>>,
    /// The lookup providers and upstream groups as this state publishes them (#153 §3.6),
    /// captured at each publication: a query reads these, not the live registry and pool.
    pub services: Arc<crate::dns::services::Services>,
    /// The activation attempt that published this snapshot (#153 §4); `None` once the config
    /// swap completes (or before any attempt has published).
    pub attempt_id: Option<String>,
    /// An attempt that hasn't completed published this snapshot, so it can still be undone.
    /// `attempt_id` can't tell: a start from disk that fell back to another head carries one too.
    pub undoable: bool,
    /// Monotonic publication sequence within this boot for this snapshot (#153 §4).
    pub publication_id: Option<u64>,
    /// Config-local UniFi assignment slot bound to this publication (`None` in synthetic
    /// `ActiveState::default()` values used by unit tests, which fall back to `edge.assignment`).
    pub assignment: Option<Arc<crate::assignment::Slot>>,
}

impl ActiveState {
    /// Whether `provider`'s verdict set isn't loaded. The set holds for every query type, so nothing
    /// but the provider knows its names then.
    pub fn without_verdict_set(&self, provider: &str) -> bool {
        let v = self.versions.as_ref();
        v.is_some_and(|v| v.not_loaded.verdict_sets.iter().any(|p| **p == *provider))
    }
}

/// The core session's state for `status` and reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreState {
    /// No `core_key` in `edge.json`: run `picket-edge setup`.
    NotSetUp,
    Connecting,
    Connected,
    /// Core presented another key (api.md §1 Key change).
    KeyMismatch,
    /// Core refused this edge's key (a bare 403): approve it under UniFi Devices → New gateway.
    NotApproved,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionStatus {
    pub state: CoreState,
    #[serde(with = "picket_api::time::micros")]
    pub since: Timestamp,
    pub core_url: Option<String>,
    pub core_version: Option<String>,
    pub edge_id: Option<String>,
    pub edge_name: Option<String>,
    pub last_error: Option<String>,
}

impl SessionStatus {
    pub fn new(state: CoreState, core_url: Option<String>) -> Self {
        Self {
            state,
            since: Timestamp::now(),
            core_url,
            core_version: None,
            edge_id: None,
            edge_name: None,
            last_error: None,
        }
    }
}

/// Convergence progress for `have` (api.md §3).
#[derive(Clone, Debug, Default, Serialize)]
pub struct ConvergenceStatus {
    /// The ETag of the newest manifest fetched.
    pub fetched: Option<String>,
    #[serde(skip)]
    pub release_receipt: Option<i64>,
    /// Joined offer and install request from the last verified manifest.
    /// Shared by automatic updates, operator requests and the local CLI.
    #[serde(skip)]
    pub release: Option<picket_api::edge_config::ReleaseOffer>,
    /// The object being activated, from its first attempt until it runs or is refused,
    /// whether its config changed or only what it names (#119).
    pub in_progress: Option<String>,
    /// The last fetch error; cleared by the next fetch that succeeds.
    pub last_error: Option<String>,
    /// The activation's state, owned by the convergence loop (`have.activation`).
    pub activation: Option<picket_api::session::ActivationStatus>,
    /// When the failure in `activation` began, for its age by whatever the clock says then.
    #[serde(skip)]
    pub failing_from: Option<Instant>,
    #[serde(with = "picket_api::time::micros_opt")]
    pub last_fetch: Option<Timestamp>,
}

/// The shared context.
pub struct Edge {
    pub boot: String,
    pub started: Instant,
    pub config_path: PathBuf,
    pub local: LocalConfig,
    pub layout: DataLayout,
    pub runtime_dir: PathBuf,
    pub identity: Identity,
    /// First line of `/usr/lib/version` on UniFi (≤ 128 bytes), else `None`.
    pub firmware: Option<String>,
    pub state: Arc<StateStore>,
    pub logs: LogProducer,
    pub log_control: Arc<LogControl>,
    pub metrics: Arc<Metrics>,
    pub conditions: Arc<Conditions>,
    /// Local and AP external health snapshots reported to core alongside conditions.
    pub external_health: Arc<crate::external_health::ExternalHealthStore>,
    /// Core-driven AP guard desired state and worker wakeup.
    pub ap_guard: Arc<crate::ap_guard::ApGuard>,
    pub clock: Arc<Clock>,
    pub storage: Arc<Storage>,
    pub allows: Arc<AllowsStore>,
    pub neighbours: Arc<Neighbours>,
    /// The core client, once `core_key` is set (downloads of bundles, verdict sets, releases).
    pub core: ArcSwapOption<crate::core_client::CoreClient>,
    /// Bundle and verdict-set activation (edge.md §13).
    pub bundles: Arc<crate::bundles::BundleManager>,
    /// The secrets key, envelope and values in use (decision record 0131).
    pub secrets: Arc<crate::secrets::EdgeSecrets>,
    /// The firewall client (edge-firewall.md §3–§5).
    pub fw: Arc<crate::firewall::FwClient>,
    /// Temporary allows and the recent-blocks ring (edge.md §12).
    pub bypass: Arc<crate::bypass::Bypass>,
    /// Core's controller requests and hints for the UniFi worker (#729).
    pub controller: Arc<crate::controller::Controller>,
    /// The UniFi assignment the edge holds, with its lease (#729).
    pub assignment: Arc<crate::assignment::Assignments>,
    /// Which local DNS queries are the gateway's own (#729).
    pub origins: Arc<crate::gateway::origin::Origins>,
    pub admin: Arc<AdminRegistry>,
    pub hooks: Hooks,
    /// The DNS data path (edge.md §4–§10).
    pub dns: Arc<crate::dns::Dns>,
    pub watchdog: Arc<Watchdog>,
    pub supervisor: Arc<Supervisor>,
    pub active: ArcSwap<ActiveState>,
    /// Starts from disk crashed, so this run started without any stored config ([`crate::starts`]).
    pub closed: bool,
    /// Monotonic publication sequence within this boot, incremented on every `active` swap
    /// (#153 §4).
    pub publication_seq: AtomicU64,
    pub session: ArcSwap<SessionStatus>,
    pub convergence: ArcSwap<ConvergenceStatus>,
    /// Latest Picket Guard status observed locally by the external-health watcher.
    pub guard: Arc<ArcSwapOption<picket_api::session::GuardStatus>>,
    /// Wakes the convergence loop to fetch the config object now.
    pub fetch_now: Arc<Notify>,
    /// Wakes the session loop to send a heartbeat now (tests, `status` freshness).
    pub heartbeat_now: Arc<Notify>,
    /// The network status core was last told: what the last heartbeat sampled, or what one was
    /// woken for since ([`crate::network_dns::report_heartbeat`]). Core may never have got it when
    /// the session ended; each session starts with a heartbeat.
    pub reported_networks: Mutex<Vec<picket_api::unifi_nat::NetworkStatus>>,
    /// `bin/update-result.json`, written by the updater (`root:picket`, 0640).
    pub update_result: Option<PathBuf>,
    /// A clean stop began: no activation attempt is marked under way from then (#56,
    /// [`crate::oom::stop`]).
    pub stopping: Arc<std::sync::atomic::AtomicBool>,
}

impl Edge {
    /// Milliseconds since start (monotonic): `heartbeat.up_ms`.
    pub fn up_ms(&self) -> u64 {
        picket_api::duration::as_millis_u64(self.started.elapsed())
    }

    pub fn active(&self) -> Arc<ActiveState> {
        self.active.load_full()
    }

    /// Publishes `state` as the active snapshot and adopts its config-local UniFi assignment slot
    /// so subsequent lookups stay consistent with the published configuration. A change of UniFi
    /// controller wakes the AP guard worker, which defers deploys until a controller is active.
    pub fn publish_active(&self, state: Arc<ActiveState>) {
        fn controller(s: &ActiveState) -> Option<&picket_api::unifi::ControllerConfig> {
            s.config.as_ref().and_then(|d| d.unifi.controller.as_ref())
        }
        let controller_changed = controller(&self.active.load()) != controller(&state);
        let prev_lease = self.assignment.held().map(|h| h.lease.clone());
        let slot = state.assignment.clone();
        let next_lease = slot
            .as_deref()
            .and_then(crate::assignment::Slot::load)
            .map(|h| h.lease.clone());
        self.active.store(state);
        if let Some(slot) = slot {
            self.assignment.adopt_slot_if_changed(slot);
        }
        if next_lease != prev_lease {
            self.heartbeat_now.notify_one();
        }
        if controller_changed {
            self.ap_guard.wake();
        }
    }

    /// Allocates the next snapshot publication id for this boot (#153 §4).
    pub fn next_publication_id(&self) -> u64 {
        self.publication_seq.fetch_add(1, Relaxed)
    }
}
