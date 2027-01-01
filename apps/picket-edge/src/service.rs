//! `picket-edge run` (edge.md §3): the startup order, the supervised tasks and shutdown.
//!
//! 1. Load `state.json`, record how the previous run ended ([`crate::oom`]), set `ready_version`
//!    null (written before anything else changes) and count the start.
//! 2. If the stored config needs the helper, seed the firewall shadow map from it
//!    ([`crate::firewall`]).
//! 3. `READY=1`.
//! 4. Connect to core if `core_key` is set, forever with backoff (session + convergence tasks).
//! 5. Run the stored config, with the bundle heads `active.json`
//!    records ([`crate::bundles`]); retried while nothing runs (the SSD may mount later).
//! 6. Bind listeners ([`crate::dns::listeners`]); until they are bound the watchdog is fed by a
//!    runtime tick, then by the internal test query (edge.md §16).
//!
//! SIGTERM flushes the log buffer to the spool before exit; a critical task's failure exits with
//! status 1 (systemd restarts the edge).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use tokio::sync::{Notify, mpsc, watch};

use picket_api::session::condition_kind;
use picket_api::stop::Stop;
use picket_edge_update::platform::LAYOUT;

use crate::admin::{self, AdminRegistry};
use crate::allows::AllowsStore;
use crate::bundles::handoff::Trial;
use crate::clock::Clock;
use crate::conditions::Conditions;
use crate::convergence::{self, Convergence};
use crate::core_client::CoreClient;
use crate::edge::{ActiveState, ConvergenceStatus, CoreState, Edge, SessionStatus};
use crate::fsutil;
use crate::hooks::Hooks;
use crate::local_config::{self, LocalConfig};
use crate::logs::shipper::{self, LogControl, LogSink, PostOutcome, Shipper};
use crate::logs::{DropCounters, LogProducer, ProducerRx};
use crate::metrics::Metrics;
use crate::neighbours::Neighbours;
use crate::paths::{self, DataLayout};
use crate::starts;
use crate::state::StateStore;
use crate::storage::{MountTables, Storage};
use crate::supervisor::{self, Fatal, Kind, Supervisor};
use crate::systemd::{self, Watchdog};
use crate::{commands, firmware, identity, session, sysinfo, update, users};

/// MemAvailable below this holds `memory_low` (core.md §9).
pub const MEMORY_LOW: u64 = picket_api::session::MEMORY_LOW_BYTES;

/// Command-line paths (edge.md §15).
#[derive(Clone, Debug)]
pub struct Options {
    pub config: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub runtime_dir: PathBuf,
}

/// Knobs tests set; production uses the defaults.
pub struct Tuning {
    pub mounts: MountTables,
    pub clock: Option<Arc<Clock>>,
    /// A controlled neighbour table for tests; `None` starts the live netlink watcher.
    pub neighbours: Option<Arc<Neighbours>>,
    /// A controlled interface table for tests; `None` reads the kernel's.
    pub interfaces: Option<Arc<crate::dns::interfaces::Interfaces>>,
    pub firmware_file: PathBuf,
    /// `bin/update-result.json`; `None` derives it from the installed layout.
    pub update_result: Option<PathBuf>,
    /// Socket perms as the service (0660 group picket) or not (0600); `None` detects.
    pub service: Option<bool>,
    pub session: session::Timings,
    pub convergence: convergence::Timings,
    pub shipper: shipper::Timings,
    pub firmware: firmware::Timings,
    pub supervisor: supervisor::Backoff,
    pub import_every: Duration,
    pub client_timeouts: Option<crate::core_client::Timeouts>,
    /// The DNS data path's timings.
    pub dns: crate::dns::DnsTuning,
    /// Lookup modules (tests install scripted ones); `None`: the built-in registry.
    pub lookup_registry: Option<Arc<picket_lookup::Registry>>,
    /// Bundle activation's timings.
    pub bundles: crate::bundles::BundleTuning,
    /// The firewall client's socket and timings.
    pub firewall: crate::firewall::FwTuning,
    /// The SSD's checks and where bundle files are kept.
    pub storage: crate::storage::StorageTuning,
    /// The check for UniFi features that fight Picket (edge-unifi.md §7).
    pub unifi: crate::unifi::UnifiTuning,
    /// The controller worker's pacing (#729).
    pub controller: crate::controller::Timing,
    /// Local external health drop-in directory (`/run/picket-health`).
    pub external_health: crate::external_health::ExternalHealthTuning,
    /// Send this process's diagnostics to the SSD while it passes ([`crate::diag_log`]): the
    /// service sets it; tests leave it off, the destination being process-wide.
    pub diag_on_ssd: bool,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            mounts: MountTables::default(),
            clock: None,
            neighbours: None,
            interfaces: None,
            firmware_file: PathBuf::from(firmware::VERSION_FILE),
            update_result: None,
            service: None,
            session: Default::default(),
            convergence: Default::default(),
            shipper: Default::default(),
            firmware: Default::default(),
            supervisor: Default::default(),
            import_every: Duration::from_secs(5),
            client_timeouts: None,
            dns: Default::default(),
            lookup_registry: None,
            bundles: Default::default(),
            firewall: Default::default(),
            storage: Default::default(),
            unifi: Default::default(),
            controller: Default::default(),
            external_health: Default::default(),
            diag_on_ssd: false,
        }
    }
}

/// A started edge.
pub struct Running {
    pub edge: Arc<Edge>,
    shutdown: watch::Sender<bool>,
    fatal: mpsc::UnboundedReceiver<Fatal>,
    shipper: tokio::task::JoinHandle<()>,
    pub socket: PathBuf,
}

/// Before the core session exists: everything spools (with no `core_key` the edge has no core).
struct NoCore;

#[async_trait::async_trait]
impl LogSink for NoCore {
    async fn post(&self, _b: bytes::Bytes) -> PostOutcome {
        PostOutcome::Unreachable("no core configured (run picket-edge setup)".into())
    }
}

/// Creates a missing `data_dir` (0750; handed to `picket` when root creates it).
pub fn ensure_data_dir(path: &Path) -> Result<()> {
    if path.try_exists()? {
        return Ok(());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fsutil::create_dir_all_mode(parent, 0o755)?;
    }
    fsutil::ensure_dir_nofollow(path, 0o750, users::service_owner())
        .with_context(|| format!("data_dir {}", path.display()))?;
    Ok(())
}

/// Resolves the config path, `edge.json` and `data_dir`.
pub fn resolve(opts: &Options) -> Result<(PathBuf, LocalConfig, PathBuf)> {
    let config = opts.config.clone().unwrap_or_else(|| LAYOUT.edge_json.into());
    let local = local_config::load(&config)?;
    let data_dir = local_config::resolve_data_dir(opts.data_dir.as_deref(), &local);
    Ok((config, local, data_dir))
}

/// State prepared synchronously before the caller's `install` hook runs and tasks spawn.
struct PreparedStart {
    trial: Option<Trial>,
    opts: Options,
    tuning: Tuning,
    edge: Arc<Edge>,
    socket: PathBuf,
    ended: crate::oom::Ended,
    dropped: Arc<DropCounters>,
    logs_rx: ProducerRx,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    fatal_rx: mpsc::UnboundedReceiver<Fatal>,
    watch_neighbours: bool,
    core_ready: bool,
}

/// Starts the edge: startup steps 1–5 and every task. `hooks` lets the caller install its own
/// implementations before anything runs.
pub async fn start(opts: Options, tuning: Tuning, install: impl FnOnce(&Hooks)) -> Result<Running> {
    let prepared = prepare_start(opts, tuning)?;
    install(&prepared.edge.hooks);
    finish_start(prepared).await
}

fn prepare_start(opts: Options, mut tuning: Tuning) -> Result<PreparedStart> {
    let started = Instant::now();
    // Before anything is written: a second edge on the same runtime directory would share the
    // first one's state (state.json, the spool) and take its admin socket.
    let socket = opts.runtime_dir.join(paths::ADMIN_SOCKET);
    if admin::edge_answers(&socket) {
        bail!(
            "another picket-edge is running with runtime directory {}",
            opts.runtime_dir.display()
        );
    }
    let (config_path, local, data_dir) = resolve(&opts)?;
    ensure_data_dir(&data_dir)?;
    let layout = DataLayout::new(&data_dir);
    tuning.update_result = tuning
        .update_result
        .or_else(|| paths::install_bin_dir().map(|b| b.join("update-result.json")));
    let trial = Trial::load(tuning.update_result.as_deref())?;
    // After it: a start that isn't on trial has then seen its own release current last.
    paths::ensure_current()?;
    let state = Arc::new(if let Some(t) = &trial {
        t.load_state(&layout.state_json())?
    } else {
        fsutil::sweep_temp_files_tree(&layout.root, 8);
        StateStore::load_or_reset(&layout.state_json())?
    });
    // How the previous run ended: a kill for memory, an activation attempt it cut short (#56).
    // Before the start is recorded, which clears `ready_version`: a start that dies in between
    // finds the same note and the same release that ran next time.
    let ran = state.get().ready_version.clone();
    let ended = crate::oom::at_start(&layout, &state, ran.as_deref());
    // A trial isn't marked: the updater rolls back a release that can't start.
    let closed = trial
        .as_ref()
        .map_or_else(|| starts::closes(&state.get()), |t| t.closed(&state.get()));
    let mark = (trial.is_none() && !state.get().configs.is_empty()).then(starts::StartMark::now);
    state.record_start(mark);
    let identity = identity::load_or_create(&layout)?;

    let boot = picket_api::ids::new_boot_id();
    let dropped = Arc::new(DropCounters::default());
    let (logs, logs_rx) = LogProducer::new(boot.clone(), Arc::clone(&dropped));
    let metrics = Metrics::new();
    let conditions = Conditions::new(logs.clone());
    state.report_to(&conditions);
    // The key core seals this edge's secrets to (decision record 0131): read, or made at first
    // start. One that can't be read is reported as such, never replaced on its own.
    let secrets = crate::secrets::EdgeSecrets::new(
        identity::load_or_create_secrets_keys(&layout)?,
        !state.get().secrets.is_empty(),
        Arc::clone(&conditions),
    );
    let clock = tuning.clock.clone().unwrap_or_else(|| {
        if std::env::var("PICKET_CLOCK_SYNCED").is_ok_and(|v| v == "1") {
            Clock::fixed(true)
        } else {
            Clock::new()
        }
    });
    let storage = Storage::new(
        layout.clone(),
        local.ssd_dir.dir(&layout),
        tuning.mounts.clone(),
        Arc::clone(&conditions),
        Arc::clone(&clock),
    );
    storage.tune(&tuning.storage);
    // Without an SSD there's nowhere to route to: lines stay on stderr, unqueued.
    if tuning.diag_on_ssd && storage.ssd.is_some() {
        let target: std::sync::Weak<dyn crate::diag_log::Target> =
            Arc::downgrade(&storage) as std::sync::Weak<dyn crate::diag_log::Target>;
        crate::diag_log::route_to(target);
    }
    // While the service routes its lines, the helper's and the updater's follow (#248).
    if crate::diag_log::routed()
        && let Err(e) = admin::ensure_runtime_dir(&opts.runtime_dir)
            .and_then(|()| Ok(crate::diag_relay::start(&opts.runtime_dir)?))
    {
        tracing::warn!(
            "the helper's and the updater's diagnostics stay on their stderr: {}",
            crate::diag::cap_chain(&e)
        );
    }
    let allows = AllowsStore::load(&layout.allows_json(), logs.clone());
    if allows.dirty() {
        allows.spawn_flush();
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (sup, fatal_rx) = Supervisor::new(
        logs.clone(),
        Arc::clone(&metrics),
        shutdown_rx.clone(),
        tuning.supervisor,
    );
    let dns = crate::dns::Dns::new(
        Arc::clone(&metrics),
        Arc::clone(&conditions),
        logs.clone(),
        tuning.dns.clone(),
        tuning.lookup_registry.clone(),
        tuning
            .interfaces
            .take()
            .unwrap_or_else(crate::dns::interfaces::Interfaces::new),
    );
    let watch_neighbours = tuning.neighbours.is_none();
    let neighbours = tuning.neighbours.take().unwrap_or_else(Neighbours::new);
    let fw = crate::firewall::FwClient::new(
        tuning.firewall.clone(),
        Arc::clone(&neighbours),
        Arc::clone(&dns.interfaces),
        Arc::clone(&conditions),
        logs.clone(),
        Arc::clone(&clock),
        Arc::clone(&allows),
    );
    let bundles = crate::bundles::BundleManager::new(Arc::clone(&metrics), tuning.bundles.clone());
    bundles.set_trial(trial.is_some());
    let bypass = crate::bypass::Bypass::new();
    if trial.is_some() {
        bypass.hold();
    }
    // The data path's and the activation layer's; the caller's `install` may still replace them.
    let hooks = Hooks::new(
        Box::new(crate::bundles::EdgeActivator),
        Box::new(crate::dns::activation::DnsRequests),
    );
    hooks.add_self_check(Arc::new(firmware::ListenersCheck));
    hooks.add_self_check(Arc::new(firmware::SsdCheck));
    // Convergence's wake-up, shared with the release handoff (a background download ending).
    let fetch_now = Arc::new(Notify::new());
    hooks.set_handoff(Box::new(crate::release::ReleaseHandoff::with_wake(
        Arc::clone(&fetch_now),
        tuning
            .update_result
            .as_deref()
            .and_then(std::path::Path::parent)
            .map(PathBuf::from),
    )));
    hooks.set_helper_probe(Box::new(crate::firewall::FwHelperHooks(Arc::clone(&fw))));
    hooks.set_helper_seed(Box::new(crate::firewall::FwHelperHooks(Arc::clone(&fw))));
    hooks.set_have(Box::new(crate::bundles::BundleHave(Arc::clone(&bundles))));
    hooks.add_self_check(Arc::new(crate::dns::activation::ListenersCheck));
    hooks.add_self_check(Arc::new(crate::firewall::HelperCheck(Arc::clone(&fw))));
    hooks.add_self_check(Arc::new(crate::firewall::RedirectSelfCheck(Arc::clone(&fw))));
    let admin_reg = AdminRegistry::new();
    commands::register(&admin_reg);
    admin_reg.register("explain", crate::dns::explain::explain);
    let log_control = Arc::new(LogControl::default());

    let core_ready = local.core_url.is_some() && local.core_key.is_some();
    // The UniFi assignment and any retained plain DNS listeners the last run stored apply from
    // the start.
    let initial_state = state.get();
    let assignment = crate::assignment::Assignments::load_on_start(&layout, &state);
    dns.listeners.seed_from_state(&initial_state);
    let initial_assignment_slot = assignment.slot();
    let local_core_url = local.core_url.as_ref().map(|u| u.text.clone());
    let origins = Arc::new(crate::gateway::origin::Origins::new(local.gateway_origin.clone()));
    let edge = Arc::new(Edge {
        boot,
        started,
        config_path,
        firmware: firmware::read(&tuning.firmware_file),
        local,
        layout,
        runtime_dir: opts.runtime_dir.clone(),
        identity,
        state,
        logs,
        log_control,
        metrics,
        conditions,
        external_health: crate::external_health::ExternalHealthStore::new(),
        ap_guard: crate::ap_guard::ApGuard::new(),
        clock,
        storage,
        allows,
        neighbours,
        core: arc_swap::ArcSwapOption::empty(),
        bundles,
        fw,
        bypass,
        controller: crate::controller::Controller::new(),
        assignment,
        origins,
        admin: admin_reg,
        hooks,
        dns,
        watchdog: Watchdog::new(),
        supervisor: sup,
        active: ArcSwap::from_pointee(ActiveState {
            assignment: Some(initial_assignment_slot),
            ..ActiveState::default()
        }),
        closed,
        publication_seq: std::sync::atomic::AtomicU64::new(1),
        session: ArcSwap::from_pointee(SessionStatus::new(
            if core_ready {
                CoreState::Connecting
            } else {
                CoreState::NotSetUp
            },
            local_core_url,
        )),
        convergence: ArcSwap::from_pointee(ConvergenceStatus::default()),
        guard: Arc::new(arc_swap::ArcSwapOption::empty()),
        fetch_now,
        heartbeat_now: Arc::new(Notify::new()),
        reported_networks: Default::default(),
        secrets,
        update_result: tuning.update_result.clone(),
        stopping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });

    Ok(PreparedStart {
        trial,
        opts,
        tuning,
        edge,
        socket,
        ended,
        dropped,
        logs_rx,
        shutdown_tx,
        shutdown_rx,
        fatal_rx,
        watch_neighbours,
        core_ready,
    })
}

async fn finish_start(prepared: PreparedStart) -> Result<Running> {
    let PreparedStart {
        trial,
        opts,
        tuning,
        edge,
        socket,
        ended,
        dropped,
        logs_rx,
        shutdown_tx,
        shutdown_rx,
        fatal_rx,
        watch_neighbours,
        core_ready,
    } = prepared;
    let state = &edge.state;
    let conditions = &edge.conditions;
    let local = &edge.local;
    let storage = &edge.storage;
    let log_control = &edge.log_control;
    let sup = &edge.supervisor;

    // `oom_killed` before any task runs, so the first hello carries it: its welcome is how the
    // edge knows core has it (#56). The memory task keeps it from then on.
    if crate::oom::oom_held(
        state.get().oom_kill.as_ref(),
        ended.oom.is_some(),
        Duration::ZERO,
        None,
    ) {
        conditions.set(
            condition_kind::OOM_KILLED,
            None,
            state.get().oom_kill.as_ref().map(crate::oom::OomKill::detail),
        );
    }

    // The data path's seams: the firewall ensure point and the recent-blocks ring.
    edge.dns
        .hooks
        .firewall
        .store(Arc::new(Box::new(crate::firewall::FwHook(Arc::clone(&edge.fw)))));
    edge.dns
        .hooks
        .recent_blocks
        .store(Arc::new(Box::new(crate::bypass::RingHook {
            bypass: Arc::clone(&edge.bypass),
            fw: Arc::clone(&edge.fw),
            neighbours: Arc::clone(&edge.neighbours),
            interfaces: Arc::clone(&edge.dns.interfaces),
            allows: Arc::clone(&edge.allows),
            clock: Arc::clone(&edge.clock),
            allow_index: Arc::clone(&edge.dns.allow_index),
        })));
    // Load the bundle heads before starting convergence or any followers.
    let source = Arc::clone(&edge);
    tokio::task::spawn_blocking(move || source.bundles.load_record(&source)).await?;

    // Record terminal install IDs and release blocks before any handoff.
    if let Err(e) = update::record_startup_results(state, tuning.update_result.as_deref()) {
        tracing::warn!("recording startup update results: {}", crate::diag::cap_chain(&e));
    }

    // Logging: the shipper drains the buffer; core when set up.
    let client = if core_ready {
        let url = local.core_url.clone().context("core_url")?;
        let key = local.core_key.clone().context("core_key")?;
        let mut c = CoreClient::new(url, &edge.identity, &key)?;
        if let Some(t) = tuning.client_timeouts {
            c.timeouts = t;
        }
        let c = Arc::new(c);
        if trial.is_none() {
            edge.core.store(Some(Arc::clone(&c)));
        }
        Some(c)
    } else {
        tracing::warn!(
            "no core_key in {}: run picket-edge setup",
            edge.config_path.display()
        );
        None
    };
    let sink: Arc<dyn LogSink> = match &client {
        Some(c) => Arc::clone(c) as Arc<dyn LogSink>,
        None => Arc::new(NoCore),
    };
    let ship = Shipper::new(
        logs_rx,
        Arc::new(Arc::clone(storage)) as Arc<dyn crate::logs::spool::SpoolEnv>,
        sink,
        Arc::clone(log_control),
        dropped,
        tuning.shipper,
    );
    // The shipper owns the buffer; a panic there exits the process rather than lose it quietly.
    let shipper_handle = {
        let sup = Arc::clone(sup);
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let h = tokio::spawn(ship.run(rx));
            if let Err(e) = h.await
                && e.is_panic()
            {
                sup.report_fatal("log-shipper", supervisor::panic_message(e.into_panic()));
            }
        })
    };

    starts::report(&edge);

    // Background tasks.
    spawn_background_tasks(
        &edge,
        &tuning,
        ended.oom.is_some(),
        watch_neighbours,
        trial.is_some(),
    );

    // Step 2: seed the firewall from the helper if the newest stored config needs it. After the
    // firewall tasks above start (they say `hello` and seed), so a healthy helper answers at once
    // instead of the wait running out (#69). A helper speaking another protocol stops the start
    // here, before the admin socket, any listener or `ready_version`: the shipper flushes the
    // `helper_protocol_mismatch` event to the spool and the process exits unsuccessfully.
    if let Err(e) = seed_helper(&edge).await {
        if e.downcast_ref::<crate::firewall::HelperIncompatible>().is_some() {
            // As `Running::shutdown`, short of the admin socket (not bound yet: the path may be
            // another instance's).
            systemd::notify_stopping();
            storage.stopping();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = shutdown_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(20), shipper_handle)
                .await
                .is_err()
            {
                tracing::warn!("log shipper didn't stop in time; some buffered records may be lost");
            }
            return Err(e.context("the firewall helper is incompatible"));
        }
        tracing::warn!(
            "seeding the firewall from the helper: {}",
            crate::diag::cap_chain(&e)
        );
    }

    // Step 3.
    systemd::notify_ready("started; waiting for a config, core or the SSD");

    // The admin socket retries with backoff independently of DNS.
    let service = tuning.service.unwrap_or_else(users::is_service);
    let first = admin::ensure_runtime_dir(&opts.runtime_dir).and_then(|()| admin::bind(&socket, service));
    let listener = match first {
        Ok(l) => Some(l),
        Err(e) => {
            tracing::error!("admin socket: {}", crate::diag::cap_chain(&e));
            None
        }
    };
    let (confirm_on_admin, verified) = watch::channel(false);
    let listener = Arc::new(tokio::sync::Mutex::new(listener));
    let runtime_dir = opts.runtime_dir.clone();
    {
        let e = Arc::clone(&edge);
        let sock = socket.clone();
        sup.spawn("admin-socket", Kind::Background, move || {
            let e = Arc::clone(&e);
            let l = Arc::clone(&listener);
            let sock = sock.clone();
            let rd = runtime_dir.clone();
            let verified = verified.clone();
            async move {
                let taken = l.lock().await.take();
                let listener = match taken {
                    Some(l) => l,
                    None => {
                        admin::ensure_runtime_dir(&rd)?;
                        admin::bind(&sock, service)?
                    }
                };
                // Keep accepting commands during both policy load and readiness I/O.
                tokio::try_join!(
                    admin::serve(Arc::clone(&e), listener),
                    report_admin_ready(&e, verified)
                )?;
                Ok(())
            }
        });
    }

    // A trial must prove the offline policy before binding DNS or reporting readiness.
    // No follower, garbage collection or core fetch can repair it for the test.
    if trial.is_none() {
        crate::dns::spawn(&edge, client.clone(), 0);
    }
    convergence::start_from_disk(&edge).await;
    if let Some(t) = trial {
        match t.check(&edge) {
            Ok(t) => {
                // Before DNS starts, so that it answers under none that isn't permitted.
                edge.bypass.release(&edge).await;
                confirm_on_admin.send_replace(t.bound_listeners == 0);
                edge.dns.listeners.allow_webhook();
                crate::dns::spawn(&edge, client.clone(), t.bound_listeners);
                let e = Arc::clone(&edge);
                let ap_cfg = local.ap_guard.clone();
                sup.spawn("offline-handoff", Kind::Critical, move || {
                    let edge = Arc::clone(&e);
                    let trial = t.clone();
                    let client = client.clone();
                    let result = tuning.update_result.clone();
                    let ap_cfg = ap_cfg.clone();
                    async move {
                        trial.wait(&edge).await?;
                        edge.core.store(client.clone());
                        spawn_followers(&edge, result, tuning.import_every);
                        spawn_core(&edge, client, tuning.convergence, tuning.session);
                        if ap_cfg.enabled {
                            let e2 = Arc::clone(&edge);
                            edge.supervisor.spawn("ap-guard", Kind::Background, move || {
                                crate::ap_guard::run(Arc::clone(&e2), ap_cfg.clone())
                            });
                        }
                        spawn_gateway_guard(&edge);
                        Ok(())
                    }
                });
            }
            Err(e) => tracing::error!("withholding DNS and readiness until rollback: {e}"),
        }
    } else {
        edge.dns.listeners.allow_webhook();
        spawn_core(&edge, client, tuning.convergence, tuning.session);
    }

    Ok(Running {
        edge,
        shutdown: shutdown_tx,
        fatal: fatal_rx,
        shipper: shipper_handle,
        socket,
    })
}

/// Seeds the firewall from the helper if the stored config needs it. Without such a config the helper
/// may still enforce an earlier one: a closed edge reads none, the stored one or `state.json` may be
/// damaged, and one that needs no helper may have gone live while the helper was away.
async fn seed_helper(edge: &Edge) -> Result<()> {
    // A stored config that can't be read is reported when it is tried.
    if !edge.closed
        && let Ok(Some((_, cfg))) = convergence::load_stored(&edge.layout, &edge.state.get())
        && cfg.needs_helper()
    {
        return edge.hooks.helper_seed().seed(edge, &cfg).await;
    }
    edge.fw.policy_unread();
    Ok(())
}

fn spawn_background_tasks(
    edge: &Arc<Edge>,
    tuning: &Tuning,
    found_oom: bool,
    watch_neighbours: bool,
    is_trial: bool,
) {
    let sup = &edge.supervisor;
    let s = Arc::clone(&edge.state);
    sup.spawn("state-file", Kind::Background, move || {
        Arc::clone(&s).keep_saved()
    });
    let s = Arc::clone(&edge.storage);
    sup.spawn("storage", Kind::Background, move || Arc::clone(&s).run());
    let c = Arc::clone(&edge.clock);
    sup.spawn("clock", Kind::Background, move || Arc::clone(&c).run());
    if !edge.clock.pinned() {
        let c = Arc::clone(&edge.clock);
        let rd = edge.runtime_dir.clone();
        sup.spawn("timesync", Kind::Background, move || {
            crate::timesync::run(Arc::clone(&c), rd.clone())
        });
    }
    let ifs = Arc::clone(&edge.dns.interfaces);
    sup.spawn("dns-interfaces", Kind::Background, move || Arc::clone(&ifs).run());
    if watch_neighbours {
        let n = Arc::clone(&edge.neighbours);
        sup.spawn("neighbours", Kind::Background, move || Arc::clone(&n).run());
    }
    let w = Arc::clone(&edge.watchdog);
    sup.spawn("watchdog", Kind::Background, move || Arc::clone(&w).run());
    let e = Arc::clone(edge);
    let ft = tuning.firmware;
    sup.spawn("firmware-check", Kind::Background, move || {
        firmware::self_check(Arc::clone(&e), ft)
    });
    let e = Arc::clone(edge);
    // A kill for memory (#56): `oom_killed` holds for an hour of uptime when this start found
    // it, and until core has had it (as it stood before any session could deliver it).
    let undelivered = edge.state.get().oom_kill.as_ref().is_some_and(|o| !o.delivered);
    sup.spawn("memory", Kind::Background, move || {
        memory_monitor(Arc::clone(&e), found_oom, undelivered)
    });
    let c = Arc::clone(&edge.conditions);
    let t = tuning.unifi.clone();
    sup.spawn("unifi-check", Kind::Background, move || {
        crate::unifi::run(Arc::clone(&c), t.clone())
    });
    let e = Arc::clone(edge);
    sup.spawn("unifi-assignment", Kind::Background, move || {
        crate::assignment::run(Arc::clone(&e))
    });
    let e = Arc::clone(edge);
    let t = tuning.controller;
    sup.spawn("unifi-controller", Kind::Background, move || {
        crate::controller::run(Arc::clone(&e), t)
    });
    let e = Arc::clone(edge);
    sup.spawn("unifi-networks", Kind::Background, move || {
        crate::network_dns::run(Arc::clone(&e))
    });
    spawn_external_health_and_ap_guard(edge, tuning, is_trial);
    let e = Arc::clone(edge);
    sup.spawn("allows-expiry", Kind::Background, move || {
        allows_expiry(Arc::clone(&e))
    });
    if !is_trial {
        spawn_followers(edge, tuning.update_result.clone(), tuning.import_every);
    }
    // Each firewall queue has a single receiver. A panic must stop the service.
    let f = Arc::clone(&edge.fw);
    sup.spawn("fw-control", Kind::Critical, move || Arc::clone(&f).run_control());
    let f = Arc::clone(&edge.fw);
    sup.spawn("fw-fast", Kind::Critical, move || Arc::clone(&f).run_fast());
    let f = Arc::clone(&edge.fw);
    let n = Arc::clone(&edge.neighbours);
    sup.spawn("fw-maintenance", Kind::Background, move || {
        Arc::clone(&f).run_maintenance(Arc::clone(&n))
    });
    let b = Arc::clone(&edge.bypass);
    let e = Arc::clone(edge);
    sup.spawn("bypass-rechecks", Kind::Background, move || {
        Arc::clone(&b).run_rechecks(Arc::clone(&e))
    });
}

fn spawn_external_health_and_ap_guard(edge: &Arc<Edge>, tuning: &Tuning, is_trial: bool) {
    let c = Arc::clone(&edge.conditions);
    let s = Arc::clone(&edge.external_health);
    let g = Arc::clone(&edge.guard);
    let clk = Arc::clone(&edge.clock);
    let hb_edge = Arc::clone(edge);
    let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        hb_edge.heartbeat_now.notify_one();
    });
    let mut t = tuning.external_health.clone();
    if edge.local.ap_guard.enabled {
        let ap_rep = crate::ap_guard::reports_dir(&edge.layout.root);
        if !t.extra_dirs.contains(&ap_rep) {
            t.extra_dirs.push(ap_rep);
        }
    } else {
        crate::ap_guard::summary::clear(&edge.layout.root);
    }
    edge.supervisor
        .spawn("external-health", Kind::Background, move || {
            crate::external_health::run(
                Arc::clone(&c),
                Arc::clone(&s),
                Arc::clone(&g),
                Arc::clone(&clk),
                Arc::clone(&on_change),
                t.clone(),
            )
        });
    if !is_trial && edge.local.ap_guard.enabled {
        let e = Arc::clone(edge);
        let cfg = edge.local.ap_guard.clone();
        edge.supervisor.spawn("ap-guard", Kind::Background, move || {
            crate::ap_guard::run(Arc::clone(&e), cfg.clone())
        });
    }
    if !is_trial {
        spawn_gateway_guard(edge);
    }
}

/// Only an edge that has passed its own trial updates the gateway's guard.
fn spawn_gateway_guard(edge: &Arc<Edge>) {
    let e = Arc::clone(edge);
    edge.supervisor.spawn("gateway-guard", Kind::Background, move || {
        crate::gateway_guard::run(Arc::clone(&e))
    });
}

/// Only a bound admin task may confirm a verified trial that had no working
/// DNS listeners. A later bind can still observe the decision after startup.
async fn report_admin_ready(edge: &Edge, mut verified: watch::Receiver<bool>) -> Result<()> {
    if verified.wait_for(|&ready| ready).await.is_err() {
        return Ok(());
    }
    while edge.fw.incompatible().is_none()
        && let Err(e) = edge
            .state
            .update_async(|s| s.ready_version = Some(picket_api::release_version().to_owned()))
            .await
    {
        tracing::warn!("writing ready_version: {}", crate::diag::cap_chain(&e));
        tokio::time::sleep(edge.dns.tuning.rebind_every).await;
    }
    Ok(())
}

/// Start the tasks that may replace or reclaim the previous policy.
fn spawn_followers(edge: &Arc<Edge>, result: Option<PathBuf>, every: Duration) {
    let sup = &edge.supervisor;
    let b = Arc::clone(&edge.bundles);
    let e = Arc::clone(edge);
    sup.spawn("bundle-refetch", Kind::Critical, move || {
        Arc::clone(&b).run_refetch(Arc::clone(&e))
    });
    let b = Arc::clone(&edge.bundles);
    let e = Arc::clone(edge);
    sup.spawn("bundle-follow", Kind::Background, move || {
        Arc::clone(&b).run_follow(Arc::clone(&e))
    });
    if let Some(p) = result {
        let e = Arc::clone(edge);
        sup.spawn("update-import", Kind::Background, move || {
            update::import_loop(Arc::clone(&e), p.clone(), every)
        });
    }
}

fn spawn_core(
    edge: &Arc<Edge>,
    client: Option<Arc<CoreClient>>,
    convergence: convergence::Timings,
    session: session::Timings,
) {
    let sup = &edge.supervisor;
    if let Some(client) = client {
        let e = Arc::clone(edge);
        let c = Arc::clone(&client);
        sup.spawn("convergence", Kind::Background, move || {
            Convergence::new(Arc::clone(&e), Arc::clone(&c), convergence).run()
        });
        let e = Arc::clone(edge);
        sup.spawn("core-session", Kind::Background, move || {
            session::run(Arc::clone(&e), Arc::clone(&client), session)
        });
    }
}

/// How long a stop waits for the answers under way, most of which take far less.
const ANSWERS_WAIT: Duration = Duration::from_millis(250);

impl Running {
    /// Stops every task and flushes the log buffer to the spool.
    pub async fn shutdown(self) {
        systemd::notify_stopping();
        // An attempt this stop cuts short wasn't killed (#56).
        crate::oom::stop(&self.edge);
        // Managed DNS redirects stay in place, so their networks' queries fail closed (#729 §5).
        crate::network_dns::warn_stop(&self.edge);
        // Pending `tls_version_refused` counts go out with the buffer (listeners::handshake).
        self.edge.dns.listeners.tls_refusals.drain_and_log(&self.edge);
        // So do the connections a sensor saw, as far as they are judged in time.
        let sensor = &self.edge.dns.sensor;
        let flush = sensor.flush(&self.edge, tokio::time::Instant::now(), true);
        let (Ok(()) | Err(_)) = tokio::time::timeout(crate::sensor::STOP_WAIT, flush).await;
        self.edge.storage.stopping();
        // Then the answers under way, while there is a shipper for their records. Nothing listens again: a
        // stopping edge skips that ([`crate::oom::stop`]).
        let until = tokio::time::Instant::now() + ANSWERS_WAIT;
        let mut stop_all = std::pin::pin!(self.edge.dns.listeners.stop_all());
        let stopped = tokio::time::timeout_at(until, &mut stop_all).await.is_ok();
        while stopped && self.edge.dns.limiter.busy() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = self.shutdown.send(true);
        if !stopped {
            stop_all.await;
        }
        // A pending allow recheck would mistake the shutdown refusal for a lost lease.
        self.edge.supervisor.wait_for_shutdown().await;
        self.edge.state.saved().await;
        // No lease grants from here: the next boot needn't count time past this lease clock floor.
        crate::assignment::keep_floor_on_stop(&self.edge).await;
        if tokio::time::timeout(Duration::from_secs(20), self.shipper)
            .await
            .is_err()
        {
            tracing::warn!("log shipper didn't stop in time; some buffered records may be lost");
        }
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = tokio::fs::remove_file(&self.socket).await;
    }

    /// Waits for SIGTERM/SIGINT (exit 0) or a critical task's failure (exit 1), then shuts down.
    async fn wait(mut self, stop: Stop) -> i32 {
        let code = tokio::select! {
            () = stop.asked() => 0,
            f = self.fatal.recv() => {
                if let Some(f) = f {
                    tracing::error!("critical task {} failed: {}; exiting", f.task, f.reason);
                }
                1
            }
        };
        self.shutdown().await;
        code
    }
}

/// `memory_low` while MemAvailable is under 512 MiB (with 32 MiB of hysteresis); `oom_killed`
/// for the first [`crate::oom::OOM_HOLD`] of uptime when this start (`found`) found a kill for
/// memory, and until a report carrying it reached core (#56, [`crate::oom::oom_held`]).
async fn memory_monitor(edge: Arc<Edge>, found: bool, undelivered: bool) -> Result<()> {
    let mut low = false;
    // When this run saw the kill delivered: it was undelivered at start, or seen so since.
    let mut undelivered = undelivered;
    let mut delivered_at: Option<Instant> = None;
    loop {
        let oom = edge.state.get().oom_kill.clone();
        match &oom {
            Some(o) if !o.delivered => undelivered = true,
            Some(_) if undelivered && delivered_at.is_none() => delivered_at = Some(Instant::now()),
            _ => {}
        }
        let hold = crate::oom::oom_held(
            oom.as_ref(),
            found,
            edge.started.elapsed(),
            delivered_at.map(|t| t.elapsed()),
        );
        edge.conditions
            .set_if(hold, condition_kind::OOM_KILLED, None, oom.map(|o| o.detail()));
        if let (_, Some(avail)) = sysinfo::meminfo() {
            if !low && avail < MEMORY_LOW {
                low = true;
                edge.conditions
                    .set(condition_kind::MEMORY_LOW, None, Some(avail.into()));
            } else if low && avail >= MEMORY_LOW + picket_api::session::MEMORY_LOW_HYSTERESIS {
                low = false;
                edge.conditions.clear(condition_kind::MEMORY_LOW, None);
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Ends lapsed temporary allows, while the wall clock is synchronised.
async fn allows_expiry(edge: Arc<Edge>) -> Result<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        edge.bypass.end_expired(&edge).await?;
    }
}

/// The `run` entry point.
pub async fn run(opts: Options, tuning: Tuning) -> i32 {
    crate::diag_log::install_panic_hook();
    let stop = match Stop::watch() {
        Ok(stop) => stop,
        Err(e) => {
            eprintln!("picket-edge: can't watch SIGTERM: {e}");
            return 1;
        }
    };
    let code = match start(opts, tuning, |_| {}).await {
        Ok(r) => r.wait(stop).await,
        Err(e) => {
            tracing::error!("can't start: {}", crate::diag::cap_chain(&e));
            // Also straight to the journal, unless that line went to the SSD (#248).
            if !crate::diag_log::routed() {
                eprintln!(
                    "picket-edge: can't start: {}",
                    crate::diag::cap_to(format_args!("{e:#}"), crate::diag::MAX_JOURNAL)
                );
            }
            1
        }
    };
    // Lines still queued for the SSD, the relayed ones first, before the process exits.
    crate::diag_relay::stop();
    crate::diag_log::flush(Duration::from_secs(2));
    code
}
