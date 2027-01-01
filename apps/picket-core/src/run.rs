//! `picket-core run` (core.md §13): the service entry point.
//!
//! 1. Refuse without the marker (exit 78, naming the directory): `run` never creates an instance.
//! 2. Clean temporary files.
//! 3. Check `core.db`'s and `metrics.db`'s schema versions before opening them: a file of
//!    one of a supported release is upgraded, any other exits 78 (`db::schema`, storage.md §5).
//! 4. Load the identity, the LAN CA and `secrets.key`; create missing system objects.
//! 5. Start the job lanes, retention, the edge runtime, the feeds runtime (which first forgets
//!    any feed run a stop interrupted), the bundle compiler (which builds what is behind its feeds),
//!    the browser lists, the web port and the edge port; log the fingerprint.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;

use crate::alerts::Alerts;
use crate::config::{ConfigStore, SecretsKey};
use crate::db::{Db, DbOptions, schema};
use crate::error::ExitError;
use crate::identity::{self, Identity};
use crate::instance;
use crate::lanca;
use crate::scheduler::Scheduler;
use crate::state::{AppState, SharedState, UiEvents};

/// What a started core bound.
#[derive(Clone, Debug)]
pub struct RunInfo {
    /// The HTTP ports: administration, downloads and the optional ones.
    pub web: crate::web::Services,
    pub edge: SocketAddr,
    pub fingerprint: String,
}

/// A start failure a restart may fix: exit 1, so systemd restarts core. Exit 78 is only for what the
/// files say ([`crate::error::EXIT_CONFIG`]).
fn failed(msg: String) -> ExitError {
    ExitError::failed(msg)
}

/// What a start may vary besides the data directory.
#[derive(Clone, Debug)]
pub struct StartOptions {
    pub transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
    pub modules: crate::modules::Catalogues,
    /// Where the edge release bundled with core lives (core.md §5).
    pub release_dir: PathBuf,
    /// The minisign keys that release must verify against (`release_keys`, core.md §11).
    pub release_keys: Vec<String>,
    /// Bind every port to 0 (the system picks a free one; [`RunInfo`] reports it) instead of the
    /// configured ports: tests running many cores at once never race for a port.
    pub any_port: bool,
    /// The feed downloads' HTTP client options (tests add a root and host overrides).
    pub feed_http: crate::modules::download::client::HttpOptions,
    /// Where the browser extension builds in the package live (core.md §12).
    pub browser_extension_dir: PathBuf,
    /// Pins the clock's synchronisation answer instead of probing the host (tests: a CI
    /// container has no time service, so the probe would say "not synchronised").
    pub clock_synced: Option<bool>,
    /// Reads the time from this source instead of the system (tests: retries and expiries without
    /// waiting; [`crate::clock`]).
    pub time: Option<crate::clock::ManualTime>,
    /// Runs the `core_disk_low` watch (tests turn it off: the host's free space isn't theirs).
    pub disk_watch: bool,
    /// Where the free space that log intake and the disk watch go by is read (tests: a disk that fills
    /// and empties).
    pub disk_space: DiskSpace,
    /// The file system the feed stores are on and the directory they are under, in place of the
    /// operating system's and the data directory (tests: the fault-injecting file system of the
    /// crash matrix, which a start on a copy of the data directory finds under the same path).
    pub feed_stores: Option<(crate::store::fs::FsRef, PathBuf)>,
    /// Sender-specific route selector for Core's own outbound traffic (defaults to host kernel routes).
    pub route_selector: Option<Arc<picket_proxy::RouteSelector>>,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            modules: Default::default(),
            transport: None,
            release_dir: PathBuf::from(crate::edges::releases::DEFAULT_DIR),
            release_keys: crate::settings::release_keys(),
            any_port: false,
            feed_http: Default::default(),
            browser_extension_dir: PathBuf::from(crate::web::browser_extension::DEFAULT_DIR),
            clock_synced: None,
            time: None,
            disk_watch: true,
            disk_space,
            feed_stores: None,
            route_selector: None,
        }
    }
}

/// Opens everything and returns after the listeners start and any pending install confirms.
pub async fn start(
    data_dir: &Path,
    shutdown: CancellationToken,
) -> Result<(SharedState, RunInfo), ExitError> {
    start_with(data_dir, shutdown, StartOptions::default()).await
}

/// A core's state opened without its background work ([`open_headless`]): no heavy-lane worker,
/// no periodic watches, no listeners.
///
/// Nothing closes the heavy lane of such a state when its work stops, as the worker does in a
/// running core. A job queued there can hold the state (a bundle build does), and the state holds
/// the lane: a cycle that would keep the state, and the data directory's lock with it, until the
/// process exits.
/// Dropping a `Headless` closes the lane first ([`crate::scheduler::HeavyLane::close`]), on every
/// path: a finished run, an error, a cancellation. Its queued jobs are dropped, and the state
/// and the lock go with the last other reference.
pub struct Headless {
    state: SharedState,
    close_on_drop: bool,
}

impl Headless {
    /// The state, for the caller's own references; a clone that outlives the `Headless` keeps
    /// the state (and the lock) until it is dropped too.
    pub fn state(&self) -> &SharedState {
        &self.state
    }

    /// Lets go without closing the lane: its worker runs now, and closes it when it stops
    /// ([`start_with`]).
    fn worker_started(mut self) {
        self.close_on_drop = false;
    }
}

impl std::ops::Deref for Headless {
    type Target = SharedState;

    fn deref(&self) -> &SharedState {
        &self.state
    }
}

impl Drop for Headless {
    fn drop(&mut self) {
        if self.close_on_drop {
            self.state.scheduler.heavy.close();
        }
    }
}

/// Opens a Core data directory and builds its state without starting background schedulers,
/// periodic watches, or network listeners ([`start_with`] starts them on top).
pub async fn open_headless(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
) -> Result<Headless, ExitError> {
    instance::require_instance(data_dir)?;
    // Before anything changes: another process (an older core still running, a CLI) may use
    // the directory.
    let dir_lock = instance::lock_data_dir(data_dir)?;
    // Keep the lock with the blocking job even if the caller cancels the start.
    let dir = data_dir.to_path_buf();
    let (dir_lock, at) =
        tokio::task::spawn_blocking(move || crate::recovery::upgrade::prepare(&dir).map(|at| (dir_lock, at)))
            .await
            .map_err(|e| failed(format!("cannot prepare the instance: {e}")))??;
    // Held here until a failure is recorded; the state and its databases share it.
    let lock = Arc::new(dir_lock);
    let opened = open_after_recovery(data_dir, shutdown, opts, &lock, at.clone()).await;
    let r = opened.map_err(|e| crate::recovery::start_failed(data_dir, &at, e));
    drop(lock);
    r
}

/// Runs `check` (the database check, which may build and rename `metrics.db` in place) off the
/// runtime, sharing the data directory's lock with the blocking task. A caller that is cancelled
/// while it waits (its future dropped) detaches the task but cannot release the lock under it:
/// the lock goes only when the check, its side files and its rename included, has finished.
async fn check_databases_holding<T, F>(
    data_dir: &Path,
    dir_lock: &Arc<instance::DataDirLock>,
    check: F,
) -> Result<T, ExitError>
where
    T: Send + 'static,
    F: FnOnce(&Path) -> Result<T, ExitError> + Send + 'static,
{
    let dir = data_dir.to_path_buf();
    let held = Arc::clone(dir_lock);
    tokio::task::spawn_blocking(move || {
        let _held = held;
        check(&dir)
    })
    .await
    .map_err(|e| ExitError::failed(format!("the database check failed: {e}")))?
}

async fn open_after_recovery(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
    dir_lock: &Arc<instance::DataDirLock>,
    at: crate::recovery::AtStart,
) -> Result<Headless, ExitError> {
    let marker = instance::require_marker(data_dir)?;
    // `blobs/` may be another directory than this process last synced (an installed recovery).
    crate::blobs::forget_durable(data_dir);
    instance::clean_at_start(data_dir)
        .map_err(|e| failed(format!("cannot clean {}: {e:#}", data_dir.display())))?;
    let trial = at.clone();
    let upgrade_and_check = move |dir: &Path| {
        let upgraded = crate::recovery::upgrade::databases(dir, &trial)?;
        schema::check_databases(dir)?;
        Ok(upgraded)
    };
    let upgraded = check_databases_holding(data_dir, dir_lock, upgrade_and_check).await?;

    let db = Db::open_locked(DbOptions::core(data_dir), Arc::clone(dir_lock))
        .map_err(|e| failed(format!("cannot open core.db: {e:#}")))?;
    let metrics_db = Db::open_locked(DbOptions::metrics(data_dir), Arc::clone(dir_lock))
        .map_err(|e| failed(format!("cannot open metrics.db: {e:#}")))?;
    let identity = Identity::load(&identity::identity_dir(data_dir))
        .map_err(|e| failed(format!("cannot load core's identity: {e:#}")))?;
    let clock = Arc::new({
        let clock = crate::clock::Clock::with_time(opts.time.clone());
        if let Some(synced) = opts.clock_synced {
            clock.pin(synced);
        }
        clock
    });
    // An interrupted LAN CA rotation is finished or discarded first (core.md §11).
    let lanca = lanca::rotation::open(data_dir, &db, &clock)
        .await
        .map_err(|e| failed(format!("cannot load the LAN CA: {e:#}")))?;
    let secrets_key =
        SecretsKey::load(data_dir).map_err(|e| failed(format!("cannot read secrets.key: {e:#}")))?;

    // The plugins core knows, before anything asks for a provider's module.
    let programs = crate::modules::programs::Programs::new(data_dir);
    let found = programs.clone();
    let modules = opts.modules.clone();
    let now = clock.now();
    let (modules, decisions) = db
        .read(move |c| crate::modules::plugins::stored(c, &modules, Some(&found), now))
        .await
        .map_err(|e| failed(format!("cannot read the plugins from core.db: {e:#}")))?;
    let stored = modules.clone();
    // Also where the start finishes a restore that an earlier release began.
    let changed_release = upgraded || at.other_release;
    // SQLite reports a failed read as damage too ("malformed"), so any error of the read is retried.
    let refused = db
        .read(move |c| {
            let (model, unreadable) =
                crate::config::unreadable::collect(|| crate::config::store::load_selected(c, None, &stored));
            let model = model?;
            if changed_release && !unreadable.is_empty() {
                return Ok(Some(format!(
                    "this release can't read what the release before it stored, and would use defaults for: {}",
                    unreadable.join(", ")
                )));
            }
            for issue in crate::config::validate::model_issues(&model, now) {
                if issue.severity == crate::config::validate::Severity::Error
                    && matches!(issue.entity.as_str(), "feed_provider" | "lookup_provider")
                    && matches!(issue.code.as_str(), "unknown_module" | "bad_config")
                {
                    return Ok(Some(format!("{} {}: {}", issue.entity, issue.id, issue.message)));
                }
            }
            Ok::<_, anyhow::Error>(None)
        })
        .await
        .map_err(|e| {
            failed(format!(
                "cannot read the configuration from core.db: {e:#}. If every start says so, check the disk. \
                 If core.db is damaged, stop core and restore a backup with `picket-core recover`, run {}",
                crate::instance::AS_CORES_USER
            ))
        })?;
    if let Some(why) = refused {
        return Err(ExitError::config(format!("stored configuration: {why}")));
    }
    // System objects at every start (core.md §2).
    let dd = data_dir.to_path_buf();
    let clock2 = clock.clone();
    let created = db
        .write(move |c| {
            let tx = c.transaction()?;
            let created = crate::config::system::ensure(&tx, clock2.now(), &dd)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(created)
        })
        .await
        .map_err(|e| failed(format!("cannot create system objects: {e:#}")))?;
    if !created.is_empty() {
        tracing::info!(count = created.len(), "created missing system objects");
    }
    let settings = db
        .read(crate::settings::load)
        .await
        .map_err(|e| failed(format!("cannot read settings: {e:#}")))?;
    let dated_by = clock.clone();
    let dataset = db
        .write(move |c| crate::recovery::dataset(c, &dated_by.now_ts()))
        .await
        .map_err(|e| failed(format!("cannot read the dataset id: {e:#}")))?;
    if !crate::lanca::same_zones(
        lanca.zones(),
        &crate::lanca::normalize_zones(&settings.lanca.zones).unwrap_or_default(),
    ) {
        tracing::warn!(ca = ?lanca.zones(), setting = ?settings.lanca.zones, "lanca.zones differs from the LAN CA's constraints; the CA's apply");
    }

    let events = UiEvents::new();
    let alerts = Alerts::new(db.clone(), events.clone(), clock.clone());
    let routes = opts
        .route_selector
        .clone()
        .or_else(|| opts.feed_http.routes.clone())
        .unwrap_or_else(picket_proxy::RouteSelector::system);
    let config = ConfigStore::with_modules_and_routes(
        db.clone(),
        secrets_key.map(Arc::new),
        settings,
        modules.clone(),
        clock.clone(),
        Arc::clone(&routes),
    );
    let dd = data_dir.to_path_buf();
    if !config.check_changes(Arc::new(move |c, before, after| {
        let mut issues = crate::feeds::exceptions::change_issues(c, &dd, before, after)?;
        issues.extend(crate::lookups::scope::exclusion_issues(c, before, after)?);
        Ok(issues)
    })) {
        return Err(failed(
            "the configuration store already has a change check".into(),
        ));
    }
    let metrics = Arc::new(crate::metrics::Metrics::default());
    metrics
        .outbox
        .load(&metrics_db)
        .await
        .map_err(|e| failed(format!("cannot read metrics.db: {e:#}")))?;
    let mut feed_http = opts.feed_http.clone();
    feed_http.routes = Some(Arc::clone(&routes));
    if feed_http.resolver_observer.is_none() {
        feed_http.resolver_observer = Some(metrics.upstreams.observer());
    }
    let log_writer = crate::logs::writer::LogWriter::start(
        crate::logs::LogStore::new(data_dir),
        db.options().clone(),
        config.edge_key_locks(),
        Arc::downgrade(dir_lock),
    )
    .map_err(|e| failed(format!("cannot start the log writer: {e:#}")))?;
    // The feed stores (docs/decisions/0003-feed-storage.md, Start-up): a view per store from its
    // rows, and no file under `feeds/` that no row names. `staging/` was emptied above.
    let (store_fs, store_root): (crate::store::fs::FsRef, PathBuf) = match &opts.feed_stores {
        Some((fs, root)) => (fs.clone(), root.clone()),
        None => (Arc::new(crate::store::fs::RealFs), data_dir.to_path_buf()),
    };
    let stores = crate::store::feed::Registry::new(store_fs.clone(), &store_root);
    let damaged = {
        let reg = stores.clone();
        db.write(move |c| crate::store::control::load(&reg, c))
            .await
            .map_err(|e| failed(format!("cannot load the feed stores: {e:#}")))?
    };
    for d in &damaged {
        tracing::error!(feed = %d.feed_id, why = %d.why, "a feed's store is damaged; the feed is rebuilt");
    }
    // The bundles' key sets likewise: a view per key set from its row, and no file under
    // `bundles/` that no row names. A damaged key set does not stop the start: its bundle's next
    // build is a full one.
    let key_sets = crate::store::keys::KeyRegistry::new(store_fs, &store_root);
    let damaged_keys = {
        let reg = key_sets.clone();
        db.write(move |c| crate::store::keys::load(&reg, c))
            .await
            .map_err(|e| failed(format!("cannot load the bundles' key sets: {e:#}")))?
    };
    for d in &damaged_keys {
        tracing::error!(bundle = %d.bundle, why = %d.why, "a bundle's key set is damaged; the bundle builds in full");
    }
    let entries = crate::entries::Entries::new(stores);
    Ok(Headless {
        state: Arc::new(AppState {
            data_dir: data_dir.to_path_buf(),
            marker,
            config,
            plugins: crate::plugins::Plugins::new(programs, decisions),
            auth: crate::web::auth::AuthState::new(db.clone(), Some(alerts.clone()), clock.clone()),
            alerts,
            scheduler: Scheduler::new(),
            retention: crate::retention::Retention::default(),
            events,
            identity: Arc::new(identity),
            lanca: ArcSwap::from_pointee(lanca),
            lanca_rt: Default::default(),
            core_ips: ArcSwap::from_pointee(crate::net::local_ips()),
            web_cert: std::sync::OnceLock::new(),
            web_file_cert: std::sync::OnceLock::new(),
            services: std::sync::OnceLock::new(),
            edge_api: std::sync::OnceLock::new(),
            clock: clock.clone(),
            dir_lock: Arc::clone(dir_lock),
            edges: crate::edges::Runtime::new(opts.release_dir.clone(), opts.release_keys.clone(), &clock),
            logs: Arc::new(crate::logs::Ingest::new(log_writer)),
            analysis: Arc::new(crate::logs::analysis::Analysis::new(entries.clone())),
            metrics,
            feeds: Arc::new(crate::feeds::Feeds::with_clock(
                feed_http,
                modules.downloads,
                opts.transport.clone(),
                clock,
            )),
            entries,
            keys: crate::compiler::keyset::Keys::new(key_sets),
            compiler: Arc::default(),
            lists: crate::lists::Lists::default(),
            lookups: Arc::new(crate::lookups::Lookups::with_registry(modules.lookups)),
            dnssec: Arc::new(crate::dnssec::Dnssec::default()),
            browser_extension: Arc::new(crate::web::browser_extension::Builds::new(
                opts.browser_extension_dir.clone(),
            )),
            recovery: Arc::new(crate::recovery::Runtime::new(dataset, at)),
            unifi: crate::unifi::Runtime::default(),
            routes,
            disk_space: opts.disk_space,
            logs_rested: Default::default(),
            write_fault: Default::default(),
            shutdown,
            metrics_db,
            db,
        }),
        close_on_drop: true,
    })
}

/// [`start`] with other options (tests: a test release and its key).
pub async fn start_with(
    data_dir: &Path,
    shutdown: CancellationToken,
    opts: StartOptions,
) -> Result<(SharedState, RunInfo), ExitError> {
    // Until the heavy lane's worker starts, a failed start closes the lane as it drops.
    let headless = open_headless(data_dir, shutdown.clone(), opts.clone()).await?;
    let state = headless.state().clone();
    let started = match start_opened(headless, shutdown.clone(), opts).await {
        Ok(started) => started,
        Err(e) => {
            shutdown.cancel();
            return Err(crate::recovery::start_failed(
                data_dir,
                &state.recovery.at_start,
                e,
            ));
        }
    };
    let state = confirm_install(state).await?;
    // Not before: a failed start may go back to an instance with other plugins.
    crate::plugins::clean(&state).await;
    tokio::spawn(crate::plugins::switch::after_start(state.clone()));
    tracing::info!(
        version = picket_api::release_version(),
        fingerprint = %started.fingerprint,
        web = ?started.web,
        edge = %started.edge,
        data_dir = %data_dir.display(),
        "picket-core started"
    );
    Ok((state, started))
}

async fn confirm_install(state: SharedState) -> Result<SharedState, ExitError> {
    if state.recovery.confirmed() {
        return Ok(state);
    }
    // A stalled writer must leave the trial open for rollback, before the
    // release marker advances or the UI and edges can change the instance.
    if !state.db.writer_ready().await {
        let error = crate::recovery::start_failed(
            &state.data_dir,
            &state.recovery.at_start,
            failed("the database writer failed its startup health check".into()),
        );
        state.shutdown.cancel();
        // The last Db handle joins the writer. Leave that work and the directory
        // lock on the blocking pool so the CLI can enforce its shutdown deadline.
        tokio::task::spawn_blocking(move || drop(state));
        return Err(error);
    }
    let dir = state.data_dir.clone();
    let at = state.recovery.at_start.clone();
    let retire = state
        .clock
        .synced()
        .then(|| (crate::recovery::Retire::of(&state), state.clock.now()));
    tokio::task::spawn_blocking(move || {
        crate::recovery::confirm_start(&dir, &at)?;
        // Otherwise retention does, once the clock is synchronised.
        if let Some((retire, now)) = retire
            && let Err(e) = retire.run(now, jiff::Timestamp::MAX)
        {
            tracing::warn!(error = %format!("{e:#}"), "cannot set how long the replaced instance is kept");
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|e| failed(format!("cannot confirm the instance recovery: {e}")))?
    .map_err(|e| failed(format!("cannot confirm the instance recovery: {e:#}")))?;
    state.recovery.set_confirmed();
    Ok(state)
}

async fn start_opened(
    headless: Headless,
    shutdown: CancellationToken,
    opts: StartOptions,
) -> Result<RunInfo, ExitError> {
    let state = headless.state().clone();

    // `job` UI events from the first job on, and the coalesced ones (api.md §7).
    // Live defaults (#12): lookup providers' effective definitions as this release resolves them,
    // in their rows before anything reads those.
    let modules = state.config.modules.clone();
    let at = state.clock.now();
    let refreshed = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let changed = crate::config::store::refresh_effective(&tx, at, &modules)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(changed)
        })
        .await
        .map_err(|e| failed(format!("cannot refresh the lookup providers' definitions: {e:#}")))?;
    if !refreshed.is_empty() {
        tracing::info!(providers = ?refreshed, "lookup providers follow this release's defaults and presets");
    }
    // Feed providers and feeds (#70) the same way, with an edit's effects, before the feeds
    // runtime reads them. Built-in modules take over from plugins with their names first.
    let modules = state.config.modules.clone();
    let clock = state.clock.clone();
    let data_dir = state.data_dir.clone();
    let (alerts, decisions) = (state.alerts.clone(), state.plugins.decisions());
    let refreshed = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut changes = crate::modules::built_in::settle(&tx, &decisions, &alerts, clock.now())?;
            // Picket's own lists and its entries of the system bundles, as this release has them.
            crate::config::picket::settle(&tx, &alerts, clock.now(), &data_dir, &mut changes)?;
            let changed = crate::config::store::refresh_feeds_effective(&tx, clock.now(), &modules)?;
            tx.commit()?;
            alerts.committed(&changes);
            alerts.announce(changes);
            Ok::<_, anyhow::Error>(changed)
        })
        .await
        .map_err(|e| {
            failed(format!(
                "cannot refresh the feed providers' and feeds' definitions: {e:#}"
            ))
        })?;
    if !refreshed.providers.is_empty() || !refreshed.feeds.is_empty() {
        tracing::info!(providers = ?refreshed.providers, feeds = ?refreshed.feeds, "feed providers and feeds follow this release's defaults and presets");
    }
    // The shared references (core's resolver, the cross-check's group) before anything that
    // connects out starts.
    state
        .config
        .load_refs()
        .await
        .map_err(|e| failed(format!("cannot read the shared references: {e}")))?;
    // Bind web and edge ports before spawning background tasks so a bind failure stops startup
    // cleanly without leaving tasks holding the data directory lock, and so Services and edge_api
    // are populated before the initial edge render and first HTTP request.
    let web_bound = crate::web::bind_services(&state, opts.any_port)
        .map_err(|e| failed(format!("cannot start the web ports: {e:#}")))?;
    let edge_bound = crate::edge_api::bind(&state, opts.any_port)
        .map_err(|e| failed(format!("cannot start the edge port: {e:#}")))?;
    crate::web::events::forward_jobs(&state);
    crate::web::events::forward_coalesced(&state);
    // Before the worker runs any build: the edges' first render asks for compactions, long before the
    // compiler starts. Rows left there only keep blobs from retention: a bundle's next build clears
    // its own before it starts.
    if let Err(e) = crate::compiler::clear_interrupted(&state.db).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot clear the work of interrupted builds; the next start tries again");
    }
    state.scheduler.start(shutdown.clone());
    headless.worker_started();
    state.clock.clone().spawn(shutdown.clone());
    state
        .retention
        .register(Arc::new(crate::logs::LogRetention::of(&state)));
    state
        .retention
        .register(Arc::new(crate::metrics::MetricsRetention::of(&state)));
    state
        .retention
        .register(Arc::new(crate::feeds::retention::FeedRetention::of(&state)));
    state
        .retention
        .register(Arc::new(crate::recovery::Retire::of(&state)));
    state
        .retention
        .register(Arc::new(crate::alerts::AlertRetention::of(&state)));
    crate::retention::schedule(state.clone());
    crate::logs::cold_share::schedule(state.clone());
    spawn_ip_refresh(state.clone());
    state.routes.spawn_netlink_watcher(shutdown.clone());
    if opts.disk_watch {
        spawn_disk_watch(state.clone());
        crate::write_fault::spawn_watch(state.clone());
    }
    // Trust store certificates' expiry: at start, after each configuration change and daily.
    crate::config::trust::spawn_expiry_watch(state.clone());
    // `proxy_unreachable` from what core's connections through a proxy find (#66).
    crate::config::routes::spawn_reach_alerts(state.clone());
    // Link any temporary_allow_refused alerts that remained unlinked across a prior shutdown.
    crate::edges::grants::link_refusal_alerts(&state).await;
    crate::metrics::spawn_core_sampler(state.clone());
    // Blob files a stopped run wrote and never registered, before anything writes blobs.
    match crate::blobs::sweep_unregistered(&state.db, &state.data_dir, state.dir_lock.clone()).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(files = n, "removed blob files no row names"),
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "cannot sweep blob files no row names"),
    }
    // Before anything that may submit a build (the edges' first render queues compactions): a
    // build that commits finds core's publication in place.
    state
        .compiler
        .set_publication(Arc::new(CorePublication(Arc::downgrade(&state))));
    crate::edges::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the edge runtime: {e:#}")))?;
    crate::feeds::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the feeds runtime: {e:#}")))?;
    crate::compiler::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the bundle compiler: {e:#}")))?;
    crate::lists::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start the browser lists: {e:#}")))?;
    crate::logs::analysis::start(&state);
    crate::lookups::start(&state)
        .await
        .map_err(|e| failed(format!("cannot start async lookups: {e:#}")))?;
    crate::dnssec::start(&state, &state.feeds.base_http_options());

    let web = web_bound.serve(state.clone());
    let (edge, _) = edge_bound.serve(state.clone());
    let info = RunInfo {
        web,
        edge,
        fingerprint: state.identity.fingerprint.clone(),
    };
    Ok(info)
}

/// Core's addresses change (DHCP, interfaces), and so do the operator's certificate files when
/// they are renewed: re-read them every minute. Keeps the managed web certificate in step with
/// `web.names` as soon as a change is saved.
fn spawn_ip_refresh(state: SharedState) {
    let mut changes = state.config.subscribe();
    let mut names = state.settings().web_names();
    // Why the certificate files couldn't be used at the last look: said once, not every minute.
    let mut files_refused: Option<String> = None;
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        t.tick().await;
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = t.tick() => {
                    let ips = tokio::task::spawn_blocking(crate::net::local_ips).await.unwrap_or_default();
                    if !ips.is_empty() && ips != **state.core_ips.load() {
                        let lan = crate::net::local_lan_ips(&ips);
                        let moved = lan != crate::net::local_lan_ips(&state.core_ips());
                        state.core_ips.store(Arc::new(ips));
                        if moved {
                            // The edges answer core's names with them.
                            state.edges.publisher.trigger(None);
                        }
                    }
                }
                changed = changes.changed() => {
                    if changed.is_err() { return; }
                    let current = state.settings().web_names();
                    if current == names { continue; }
                    names = current;
                }
            }
            // Also retry failed refreshes and renew on the periodic tick.
            let st = state.clone();
            match tokio::task::spawn_blocking(move || crate::web::refresh_web_cert(&st)).await {
                Ok(Ok(true)) => tracing::info!("the web certificate was re-issued"),
                Ok(Ok(false)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %format!("{e:#}"), "cannot re-issue the web certificate")
                }
                Err(e) => tracing::warn!(error = %e, "web certificate refresh task failed"),
            }
            let st = state.clone();
            let reloaded = tokio::task::spawn_blocking(move || crate::web::reload_file_cert(&st))
                .await
                .map_err(anyhow::Error::from)
                .flatten();
            let refused = match reloaded {
                Ok(true) => {
                    tracing::info!("serving the renewed web certificate from web.cert_file");
                    None
                }
                Ok(false) => None,
                Err(e) => Some(format!("{e:#}")),
            };
            if let Some(error) = &refused
                && refused != files_refused
            {
                tracing::warn!(error = %error, "cannot use the web certificate files as they are now; still serving the last good certificate and looking again every minute");
            }
            files_refused = refused;
        }
    });
}

/// `core_disk_low` (core.md §9) holds under this many bytes free on the data directory's
/// filesystem, or under this share of its size, whichever is larger.
pub const DISK_LOW_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DISK_LOW_PERCENT: u64 = 10;

/// Whether `free` of `total` bytes is low ([`DISK_LOW_BYTES`], [`DISK_LOW_PERCENT`]).
pub fn disk_low(free: u64, total: u64) -> bool {
    free < DISK_LOW_BYTES || free.saturating_mul(100) < total.saturating_mul(DISK_LOW_PERCENT)
}

/// The free space under which [`disk_low`] holds for a filesystem of `total` bytes.
pub fn disk_low_level(total: u64) -> u64 {
    DISK_LOW_BYTES.max(total.saturating_mul(DISK_LOW_PERCENT) / 100)
}

/// `core_disk_low`: under 10 % or 2 GB free on the filesystem of the data directory or on that of
/// the logs ([`disk_low`]), checked every minute; resolves when space is back.
fn spawn_disk_watch(state: SharedState) {
    tokio::spawn(async move {
        // When the space went low, on the monotonic clock (README §2 Clocks).
        let mut low_since: Option<tokio::time::Instant> = None;
        let mut t = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            let disks = match crate::logs::room::disks(&state).await {
                Ok(disks) => disks,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "cannot read the free disk space");
                    continue;
                }
            };
            let Some((low, spec)) = disk_alert(&disks) else {
                continue;
            };
            let now = state.clock.now();
            let mono = tokio::time::Instant::now();
            low_since = if low { low_since.or(Some(mono)) } else { None };
            let since = crate::clock::held_since(low_since, mono, now);
            let threshold = state
                .settings()
                .alerts
                .threshold(crate::alerts::delayed::CORE_DISK_LOW);
            if let Err(e) = state
                .alerts
                .condition_following(spec, since, threshold, now)
                .await
            {
                tracing::warn!(error = %e, "core_disk_low check failed");
            }
        }
    });
}

/// Whether space is low, and the alert for the disk that needs it most: one that stops the logs,
/// else one that is low.
fn disk_alert(disks: &[crate::logs::room::Disk]) -> Option<(bool, crate::alerts::RaiseSpec)> {
    let paused = disks.iter().find(|d| d.lacks(0));
    let low = paused.or_else(|| disks.iter().find(|d| disk_low(d.free, d.total)));
    let d = low.or(disks.first())?;
    // Rounded, so that an open alert isn't written again every minute.
    let free = d.free - d.free % (64 << 20);
    let spec = crate::alerts::RaiseSpec::new(
        "core_disk_low",
        crate::alerts::Severity::Warning,
        "core_disk_low",
        if paused.is_some() {
            "Core takes no new logs: too little free space"
        } else {
            "Little free space for core's data or logs"
        },
        serde_json::json!({"free_bytes": free, "total_bytes": d.total, "directory": d.dir.display().to_string(),
            "logs_paused": paused.is_some(), "logs_pause_below_bytes": crate::logs::room::RESERVE}),
    );
    Some((low.is_some(), spec))
}

/// What reads [`disk_space`].
pub type DiskSpace = fn(&Path) -> anyhow::Result<(u64, u64)>;

/// (free, total) bytes on the filesystem holding `dir`.
pub fn disk_space(dir: &Path) -> anyhow::Result<(u64, u64)> {
    let st = rustix::fs::statvfs(dir)?;
    Ok((
        st.f_bavail.saturating_mul(st.f_frsize),
        st.f_blocks.saturating_mul(st.f_frsize),
    ))
}

/// Raises the process's soft limit on open files to its hard limit
/// (docs/decisions/0003-feed-storage.md, Budgets): each segment a job is positioned in is an
/// open file, on top of the databases and the sockets. The feed stores close idle handles
/// beyond their own cap (`store::feed::IDLE_HANDLES`) whatever the limit is.
fn raise_open_files_limit() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut limit = getrlimit(Resource::Nofile);
    if limit.current == limit.maximum {
        return;
    }
    let was = limit.current;
    limit.current = limit.maximum;
    match setrlimit(Resource::Nofile, limit) {
        Ok(()) => tracing::debug!(from = ?was, to = ?limit.maximum, "raised the open-files limit"),
        Err(e) => tracing::warn!(error = %e, limit = ?was, "cannot raise the open-files limit"),
    }
}

pub async fn run_with(data_dir: PathBuf, opts: StartOptions) -> Result<(), ExitError> {
    let stop = picket_api::stop::Stop::watch()
        .map_err(|e| ExitError::new(1, format!("can't watch SIGTERM: {e}")))?;
    raise_open_files_limit();
    let shutdown = CancellationToken::new();
    let (state, _info) = start_with(&data_dir, shutdown.clone(), opts)
        .await
        .map_err(|e| crate::write_fault::name_start_failure(&data_dir, e))?;
    // Chrome's current major version for the outbound `User-Agent`, at start and daily. Only a
    // serving core reads it: cores that tests start make no request to the internet.
    crate::chrome::spawn(state.clone());
    stop.asked().await;
    tracing::info!("stopping");
    shutdown.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

/// Core's publication of a committed build (`compiler::publication`, #18): the UI event, the
/// edges, the browser lists, the warnings.
struct CorePublication(std::sync::Weak<AppState>);

impl crate::compiler::publication::Publication for CorePublication {
    fn committed<'a>(
        &'a self,
        c: &'a crate::compiler::publication::Committed,
    ) -> crate::scheduler::BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(state) = self.0.upgrade() else { return };
            if let Ok(data) = serde_json::to_value(crate::web::events::BundleVersionEvent {
                bundle: c.bundle.clone(),
                head: c.head.clone(),
                published: c.published,
                stats: c.stats.clone(),
            }) {
                state.events.send("bundle_version", data);
            }
            if c.published {
                state.edges.publisher.trigger(None);
            }
            state
                .lists
                .bundle_built(
                    &state,
                    &c.bundle,
                    c.browser_changed,
                    c.changed_keys.as_deref(),
                    c.segments_changed,
                )
                .await;
            crate::compiler::warn::bundle_built(
                &crate::compiler::BuildCx::of(&state),
                &c.bundle,
                c.recheck_warnings,
            )
            .await;
        })
    }

    fn retired<'a>(&'a self, _bundle: &'a str) -> crate::scheduler::BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(state) = self.0.upgrade() else { return };
            state.edges.publisher.trigger(None);
        })
    }

    fn compact_verdict_set(&self, provider: &str) {
        if let Some(state) = self.0.upgrade() {
            crate::lookups::verdict_sets::request_base(&state, provider);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The warning is for the disk of the logs too, and says of either when core takes no logs.
    #[test]
    fn the_disk_warning_names_the_disk_and_the_pause() {
        use crate::logs::room::{Disk, RESERVE};
        const LOW: u64 = DISK_LOW_BYTES - 1;
        let alert = |data, logs| {
            let disk = |dir: &str, free| Disk {
                dir: dir.into(),
                free,
                total: 1 << 32,
            };
            let (low, spec) = disk_alert(&[disk("/data", data), disk("/data/logs", logs)]).unwrap();
            let d = &spec.details;
            let dir = d["directory"].as_str().unwrap().to_owned();
            assert_eq!(spec.title.contains("no new logs"), d["logs_paused"] == true);
            (low, dir, d["logs_paused"] == true)
        };
        let of = |low, dir: &str, paused| (low, dir.to_owned(), paused);
        assert!(!alert(DISK_LOW_BYTES, DISK_LOW_BYTES).0);
        assert_eq!(alert(LOW, DISK_LOW_BYTES), of(true, "/data", false));
        assert_eq!(alert(DISK_LOW_BYTES, LOW), of(true, "/data/logs", false));
        assert_eq!(alert(LOW, RESERVE), of(true, "/data", false));
        assert_eq!(alert(LOW, RESERVE - 1), of(true, "/data/logs", true));
        assert_eq!(alert(RESERVE - 1, LOW), of(true, "/data", true));
    }

    /// Under 2 GiB, or under a tenth of a large disk.
    #[test]
    fn low_space_is_a_size_or_a_share() {
        const GIB: u64 = 1 << 30;
        for (total, level) in [(5 * GIB, 2 * GIB), (20 * GIB, 2 * GIB), (500 * GIB, 50 * GIB)] {
            assert_eq!(disk_low_level(total), level);
            assert!(disk_low(level - 1, total), "{total}");
            assert!(!disk_low(level, total), "{total}");
        }
    }

    #[tokio::test]
    async fn a_stalled_writer_keeps_the_upgrade_unconfirmed_for_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let mut marker = instance::init(&instance::InitOptions {
            data_dir: dir.path().into(),
            ..Default::default()
        })
        .unwrap()
        .marker;
        marker.confirmed_release = "999.0.0".into();
        std::fs::write(
            dir.path().join(instance::MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "run::tests::stalled_writer_child",
                "--ignored",
                "--nocapture",
            ])
            .env("PICKET_STALLED_WRITER_DIR", dir.path())
            .kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(30), child.output())
            .await
            .expect("failed startup must exit even while the database writer is blocked")
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(instance::require_marker(dir.path()).unwrap(), marker);
        let journal = crate::recovery::read_state(dir.path()).unwrap();
        let trial = journal.current.unwrap();
        assert_eq!(trial.phase, crate::recovery::Phase::Starting);
        assert!(trial.error.unwrap().contains("database writer"));

        let lock = instance::lock_data_dir(dir.path()).unwrap();
        let err = crate::recovery::upgrade::prepare(dir.path()).unwrap_err();
        assert_eq!(err.code, crate::error::EXIT_CONFIG);
        let journal = crate::recovery::read_state(dir.path()).unwrap();
        assert_eq!(journal.recent[0].phase, crate::recovery::Phase::Failed);
        assert_eq!(instance::require_marker(dir.path()).unwrap(), marker);
        drop(lock);
    }

    #[test]
    #[ignore = "run in a subprocess by a_stalled_writer_keeps_the_upgrade_unconfirmed_for_rollback"]
    fn stalled_writer_child() {
        let Some(dir) = std::env::var_os("PICKET_STALLED_WRITER_DIR") else {
            return;
        };
        // Keep the writer blocked through runtime shutdown. Only process exit
        // can release the data directory for the supervisor's next start.
        let mut resume = None;
        let shutdown = CancellationToken::new();
        let err = crate::cli::run_service(async {
            let headless = open_headless(Path::new(&dir), shutdown.clone(), StartOptions::default()).await?;
            let state = headless.state().clone();
            drop(headless);
            let recovery = state.recovery.clone();
            resume = Some(state.db.pause_writer());
            let Err(err) = confirm_install(state).await else {
                panic!("a blocked writer confirmed the upgrade");
            };
            assert!(!recovery.confirmed());
            Err(err)
        })
        .unwrap_err();
        assert!(resume.is_some());
        assert!(shutdown.is_cancelled());
        assert_eq!(
            instance::lock_data_dir(Path::new(&dir)).unwrap_err().code,
            crate::error::EXIT_IN_USE
        );
        std::process::exit(i32::from(err.code));
    }

    /// A start cancelled while the database check runs off the runtime keeps the data
    /// directory locked until that check (a `metrics.db` build and rename) has finished.
    #[tokio::test]
    async fn a_cancelled_start_keeps_the_lock_until_the_detached_check_ends() {
        let d = tempfile::tempdir().unwrap();
        let lock = instance::lock_data_dir(d.path()).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let dir = d.path().to_path_buf();
        let start = tokio::spawn(async move {
            check_databases_holding(&dir, &Arc::new(lock), move |_| {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
            .await
        });
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        start.abort();
        assert!(start.await.unwrap_err().is_cancelled());
        let busy = instance::lock_data_dir(d.path()).unwrap_err();
        assert_eq!(
            busy.code,
            crate::error::EXIT_IN_USE,
            "the detached check still holds it"
        );

        release_tx.send(()).unwrap();
        let mut free = None;
        for _ in 0..500 {
            if let Ok(l) = instance::lock_data_dir(d.path()) {
                free = Some(l);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(free.is_some(), "the lock goes once the check has ended");
        drop(free);

        // A check that panics is a retryable failure, and the caller still holds the lock.
        let held = Arc::new(instance::lock_data_dir(d.path()).unwrap());
        let e = check_databases_holding::<(), _>(d.path(), &held, |_| panic!("injected"))
            .await
            .unwrap_err();
        assert_eq!(e.code, 1);
        assert!(instance::lock_data_dir(d.path()).is_err());
    }
}
