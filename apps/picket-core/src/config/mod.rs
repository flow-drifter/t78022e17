//! The configuration model (core.md §2): entities, validation, system objects, secrets at rest
//! and the change journal. [`ConfigStore`] is the async handle the rest of core uses.

pub mod applies;
pub mod change;
pub mod credentials;
pub mod edge_live;
pub mod feed_live;
pub mod journal;
pub mod layers;
pub mod live;
pub mod model;
pub mod net_live;
pub mod picket;
pub mod presets;
pub mod profile_live;
pub mod refs;
pub mod routes;
pub mod secrets;
pub mod shared;
pub mod sources;
pub mod store;
pub mod system;
pub mod trust;
pub mod unreadable;
pub mod validate;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use arc_swap::ArcSwap;
use serde_json::Value;
use tokio::sync::watch;

use crate::clock::Clock;
use crate::db::Db;
use crate::error::{CoreError, CoreResult};
use crate::settings::Snapshot;
pub use model::{EntityKind, Model};
pub use secrets::SecretsKey;
use std::sync::PoisonError;
pub use store::{Actor, Op, Outcome, SaveOpts};
pub use validate::Issue;

/// How far one subscriber of the configuration generation ([`ConfigStore::subscribe`]) has
/// caught up: the newest generation it has acted on. A subscriber that reacts in its own task
/// marks the generation it read once its reaction is done, so a test can wait until every such
/// subscriber has seen the current configuration (#158). Clones share one mark.
#[derive(Clone, Debug)]
pub struct Seen(Arc<watch::Sender<u64>>);

/// Most configurations that a save has plugins describe before it is given up.
const MOST_QUESTIONS: usize = 16;

fn too_many_questions() -> CoreError {
    CoreError::Unavailable(
        "the plugin would have to check too many settings for this: change fewer at once".into(),
    )
}

/// A change to apply: from the model it finds, or once more after a plugin was asked about it
/// ([`picket_download::plugin::unasked`]), if the configuration is still at that revision.
enum Attempt<F> {
    First(F),
    Again(Op, i64),
}

/// What a save had plugins describe. Refusals count for that save alone, however it ends: a refusal may
/// have been the plugin's bad moment.
struct Asked<'a> {
    modules: &'a crate::modules::Catalogues,
    questions: Vec<picket_download::plugin::Question>,
}

impl<'a> Asked<'a> {
    fn new(modules: &'a crate::modules::Catalogues) -> Self {
        Self {
            modules,
            questions: Vec::new(),
        }
    }

    fn has_room(&self, more: &[picket_download::plugin::Question]) -> bool {
        self.questions.len().saturating_add(more.len()) <= MOST_QUESTIONS
    }

    async fn ask(&mut self, questions: Vec<picket_download::plugin::Question>) {
        let from = self.questions.len();
        self.questions.extend(questions);
        let new = self.questions.get(from..).unwrap_or_default();
        self.modules.downloads.ask(new).await;
        for q in new {
            if let Some(plugin) = self.modules.lookups.plugin(&q.module) {
                plugin.describe(&q.config).await;
            }
        }
    }
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        for q in &self.questions {
            if let Some(plugin) = self.modules.downloads.plugin(&q.module) {
                plugin.forget_refusal(&q.config);
            }
            if let Some(plugin) = self.modules.lookups.plugin(&q.module) {
                plugin.forget_refusal(&q.config);
            }
        }
    }
}

enum Tried<T, F, R> {
    Done(T),
    Ask(Vec<picket_download::plugin::Question>, Attempt<F>, R),
}

/// A change [`ConfigStore::preview`] runs.
#[derive(Clone)]
pub enum Proposed {
    Entity(EntityKind, Op),
    /// A settings patch, as `PUT settings` takes it.
    Settings(serde_json::Value),
}

impl Default for Seen {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }
}

impl Seen {
    /// The newest generation acted on.
    pub fn get(&self) -> u64 {
        *self.0.borrow()
    }

    /// Changes whenever [`Seen::get`] does.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }

    /// Records that `generation` has been acted on (an older one changes nothing).
    pub fn mark(&self, generation: u64) {
        self.0.send_if_modified(|g| {
            let newer = generation > *g;
            if newer {
                *g = generation;
            }
            newer
        });
    }
}

/// Per-edge mutexes ordering partition commits with edge key replacement or deletion.
#[derive(Clone, Default)]
pub struct EdgeKeyLocks {
    inner: Arc<Mutex<HashMap<String, Weak<Mutex<()>>>>>,
}

impl EdgeKeyLocks {
    /// Returns the shared lock for `edge`.
    pub fn get(&self, edge: &str) -> Arc<Mutex<()>> {
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = map.get(edge).and_then(Weak::upgrade) {
            return lock;
        }
        if map.len() >= 256 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(edge.to_owned(), Arc::downgrade(&lock));
        lock
    }
}

/// Async access to the configuration. Every write goes through the writer task as one
/// transaction. The settings snapshot and the generation are published by the writer itself,
/// right after the commit: in commit order, and even when the caller has gone away (a client
/// that disconnects after its save was queued), so the running copy never lags core.db (README
/// §2 "Settings reach their user"; core.md §2, §11).
#[derive(Clone)]
pub struct ConfigStore {
    pub modules: crate::modules::Catalogues,
    db: Db,
    secrets_key: Option<Arc<SecretsKey>>,
    /// Dates every change.
    clock: Arc<Clock>,
    /// Where secret values come from, core's own store first (#122).
    sources: Arc<sources::Sources>,
    settings: Arc<ArcSwap<Snapshot>>,
    /// The shared references as they run (core's resolver, the cross-check's group), published
    /// with the settings after each commit (#11, [`shared`]).
    refs: Arc<ArcSwap<shared::Refs>>,
    generation: Arc<watch::Sender<u64>>,
    /// Reads the shared references again after a publication failed to ([`Publisher`]).
    refs_retry: Arc<RefsRetry>,
    /// Runs on the writer after every commit, before the generation moves on ([`Self::on_commit`]).
    on_commit: Arc<std::sync::OnceLock<CommitHook>>,
    /// Refuses a change for what the model alone can't tell ([`Self::check_changes`]).
    change_check: Arc<std::sync::OnceLock<ChangeCheck>>,
    /// Dials through core's named proxies (#66, [`routes`]).
    dialer: Arc<routes::ProxyDialer>,
    /// Orders edge key replacement and deletion with partition commits for the same edge.
    edge_key_locks: EdgeKeyLocks,
}

/// State another part of core keeps from core.db and must never let lag a commit: it reads it
/// again on the writer, from the connection that just committed, before anything sees the new
/// generation ([`ConfigStore::on_commit`]).
pub type CommitHook = Arc<dyn Fn(&rusqlite::Connection) + Send + Sync>;

/// The errors a change from the first model to the second brings, read in its transaction
/// ([`ConfigStore::check_changes`]).
pub type ChangeCheck =
    Arc<dyn Fn(&rusqlite::Connection, &Model, &Model) -> anyhow::Result<Vec<Issue>> + Send + Sync>;

/// Refuses a change the installed check finds errors in.
fn run_check(
    check: &std::sync::OnceLock<ChangeCheck>,
    c: &rusqlite::Connection,
    before: &Model,
    after: &Model,
) -> CoreResult<()> {
    let issues = match check.get() {
        Some(check) => check(c, before, after).map_err(CoreError::Other)?,
        None => Vec::new(),
    };
    if issues.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Validation(issues))
    }
}

/// Reading the shared references again, in the background, after a commit's publication failed
/// to read them: until a read succeeds, core's resolver and the cross-check stay stopped (fail
/// closed). A transient fault mustn't outlast itself until the next commit or a restart.
struct RefsRetry {
    /// The runtime the store was made on (the writer thread has none of its own).
    rt: Option<tokio::runtime::Handle>,
    running: std::sync::atomic::AtomicBool,
    /// The running settings: a successful read stores them with the references, so the runtime
    /// never combines a commit's references with an older policy.
    settings: Arc<ArcSwap<Snapshot>>,
}

impl RefsRetry {
    /// Starts the retry unless one runs: 1 s, doubling to a minute, until a read succeeds. Each
    /// read and its store run on the writer, serialized with every commit's publication, then the
    /// generation moves on, so the runtime follows.
    fn start(
        self: &Arc<Self>,
        db: Db,
        refs: Arc<ArcSwap<shared::Refs>>,
        generation: Arc<watch::Sender<u64>>,
    ) {
        use std::sync::atomic::Ordering;
        let Some(rt) = self.rt.clone() else {
            return;
        };
        // The caller stored unread references just before: this fence pairs with the retry's
        // below, so either this sees the retry finished or the retry sees the new references
        // (a store-load pattern that weaker orderings let both sides miss).
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = self.clone();
        rt.spawn(async move {
            loop {
                Self::read_until_loaded(&db, &refs, &me.settings, &generation).await;
                me.running.store(false, Ordering::SeqCst);
                std::sync::atomic::fence(Ordering::SeqCst);
                // A publication that failed while this retry was finishing saw it running and
                // left the references to it: carry on unless they are read or another retry
                // has started.
                if refs.load().loaded || me.running.swap(true, Ordering::SeqCst) {
                    break;
                }
            }
        });
    }

    async fn read_until_loaded(
        db: &Db,
        refs: &Arc<ArcSwap<shared::Refs>>,
        settings: &Arc<ArcSwap<Snapshot>>,
        generation: &Arc<watch::Sender<u64>>,
    ) {
        let mut wait = std::time::Duration::from_secs(1);
        loop {
            tokio::time::sleep(wait).await;
            if refs.load().loaded {
                return;
            }
            // On the writer, like a commit's publication: the read is the latest commit's and
            // nothing publishes between it and the store, so a commit's newer settings or
            // references are never replaced by an older read.
            let (r_, s_, g_) = (refs.clone(), settings.clone(), generation.clone());
            let read = db
                .write(move |c| {
                    if r_.load().loaded {
                        return Ok(());
                    }
                    let mut r = shared::load_refs(c).map_err(CoreError::Other)?;
                    r.carry_epochs(&r_.load());
                    let s = crate::settings::load(c).map_err(CoreError::Other)?;
                    s_.store(Arc::new(s));
                    r_.store(Arc::new(r));
                    g_.send_modify(|g| *g = g.wrapping_add(1));
                    tracing::info!(
                        "the shared references were read again; core's resolver and the cross-check resume"
                    );
                    Ok::<_, CoreError>(())
                })
                .await;
            match read {
                Ok(()) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "reading the shared references again failed; retrying");
                    wait = (wait * 2).min(std::time::Duration::from_secs(60));
                }
            }
        }
    }
}

impl ConfigStore {
    pub fn new(db: Db, secrets_key: Option<Arc<SecretsKey>>, settings: Snapshot) -> Self {
        Self::with_modules(db, secrets_key, settings, Default::default(), Arc::default())
    }

    pub fn with_modules(
        db: Db,
        secrets_key: Option<Arc<SecretsKey>>,
        settings: Snapshot,
        modules: crate::modules::Catalogues,
        clock: Arc<Clock>,
    ) -> Self {
        Self::with_modules_and_routes(
            db,
            secrets_key,
            settings,
            modules,
            clock,
            picket_proxy::RouteSelector::system(),
        )
    }

    pub fn with_modules_and_routes(
        db: Db,
        secrets_key: Option<Arc<SecretsKey>>,
        settings: Snapshot,
        modules: crate::modules::Catalogues,
        clock: Arc<Clock>,
        routes: Arc<picket_proxy::RouteSelector>,
    ) -> Self {
        let (tx, _) = watch::channel(0);
        let sources = Arc::new(sources::Sources::new(sources::LocalSource::new(
            db.clone(),
            secrets_key.clone(),
        )));
        let settings = Arc::new(ArcSwap::from_pointee(settings));
        let refs: Arc<ArcSwap<shared::Refs>> = Default::default();
        let dialer = routes::ProxyDialer::with_routes(Arc::clone(&refs), Arc::clone(&sources), routes);
        Self {
            modules,
            db,
            secrets_key,
            clock,
            sources,
            settings: settings.clone(),
            refs,
            dialer,
            generation: Arc::new(tx),
            refs_retry: Arc::new(RefsRetry {
                rt: tokio::runtime::Handle::try_current().ok(),
                running: Default::default(),
                settings,
            }),
            on_commit: Default::default(),
            change_check: Default::default(),
            edge_key_locks: EdgeKeyLocks::default(),
        }
    }

    /// Installs the check every later entity change runs before it commits, for refusals that need
    /// stored data. One per store; a second install is ignored (false).
    #[must_use = "a check that isn't installed never runs"]
    pub fn check_changes(&self, check: ChangeCheck) -> bool {
        self.change_check.set(check).is_ok()
    }

    /// Per-edge locks shared with the log writer to order partition commits with key changes.
    pub fn edge_key_locks(&self) -> EdgeKeyLocks {
        self.edge_key_locks.clone()
    }

    /// Installs the hook every later commit runs on the writer, right after it commits: before the
    /// settings and the shared references are read again, and before the generation moves on. One
    /// per store; a
    /// second install is ignored (false). The edge runtime refreshes its key registry here, so a
    /// replaced or deleted key stops working with the commit that replaced it (api.md §1 Key
    /// change), not when a task woken by the generation gets round to it (#102).
    #[must_use = "a hook that isn't installed never runs"]
    pub fn on_commit(&self, hook: CommitHook) -> bool {
        self.on_commit.set(hook).is_ok()
    }

    /// Reads the shared references from core.db (at start; commits publish them afterwards).
    pub async fn load_refs(&self) -> CoreResult<()> {
        let mut refs = self
            .db
            .read(|c| shared::load_refs(c).map_err(CoreError::Other))
            .await?;
        refs.carry_epochs(&self.refs.load());
        self.refs.store(Arc::new(refs));
        Ok(())
    }

    /// The shared references as they run now (cheap): core's resolver and the cross-check's
    /// group, resolved from the upstreams and groups they name.
    pub fn refs(&self) -> Arc<shared::Refs> {
        self.refs.load_full()
    }

    /// Core's resolver as it runs now: `None` for the host's. Before the references are read
    /// (`load_refs`), a group with no member, which builds no client: nothing falls back to the
    /// host's resolver because the setting wasn't read yet. A group with a route dials through
    /// it (#66, [`routes`]).
    pub fn core_resolver(&self) -> Option<crate::settings::ResolverGroup> {
        let r = self.refs();
        if !r.loaded {
            return Some(crate::settings::ResolverGroup {
                route: None,
                id: "(not read yet)".into(),
                order: picket_download::client::resolver::MemberOrder::Failover,
                members: vec![],
            });
        }
        r.core_resolver.clone().map(|mut g| {
            if let Some(route) = &mut g.route {
                route.dialer = Some(self.dialer());
            }
            g
        })
    }

    /// How core's DNS clients dial through its named proxies (#66).
    pub fn dialer(&self) -> picket_download::client::resolver::Dialers {
        self.dialer.dialers()
    }

    /// Core's concrete proxy dialer, for direct proxy probes.
    pub fn proxy_dialer(&self) -> Arc<routes::ProxyDialer> {
        Arc::clone(&self.dialer)
    }

    /// The changes of each proxy's reach as core's connections find them (#66): taken once,
    /// by the task that raises `proxy_unreachable`.
    pub fn proxy_reach_changes(&self) -> Option<tokio::sync::mpsc::UnboundedReceiver<routes::ReachChange>> {
        self.dialer.reach_changes()
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    /// The current settings snapshot (cheap).
    pub fn settings(&self) -> Arc<Snapshot> {
        self.settings.load_full()
    }

    /// A receiver that changes after every committed configuration change (edges re-render
    /// configs, the compiler rebuilds, …).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// What the writer publishes after a commit (it outlives the caller's future).
    fn publisher(&self) -> Publisher {
        Publisher {
            settings: self.settings.clone(),
            refs: self.refs.clone(),
            generation: self.generation.clone(),
            db: self.db.clone(),
            retry: self.refs_retry.clone(),
            on_commit: self.on_commit.clone(),
        }
    }

    /// Loads the whole model.
    pub async fn model(&self) -> CoreResult<Model> {
        let modules = self.modules.clone();
        self.db
            .read(move |c| store::load_selected(c, None, &modules).map_err(CoreError::Other))
            .await
    }

    /// The whole model and the configuration revision it holds every change of
    /// ([`store::revision`]), read together.
    pub async fn model_at_revision(&self) -> CoreResult<(Model, i64)> {
        let modules = self.modules.clone();
        self.db
            .read(move |c| {
                let tx = c.unchecked_transaction()?;
                let m = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                Ok::<_, CoreError>((m, store::revision(&tx)?))
            })
            .await
    }

    /// The settings and one kind's entities (listing, reading one entity).
    pub async fn model_of(&self, kind: EntityKind) -> CoreResult<Model> {
        let modules = self.modules.clone();
        self.db
            .read(move |c| store::load_selected(c, Some(kind), &modules).map_err(CoreError::Other))
            .await
    }

    /// Current configuration problems (errors and warnings).
    pub async fn issues(&self) -> CoreResult<Vec<Issue>> {
        let m = self.model().await?;
        let mut issues = validate::validate(&m, self.clock.now());
        issues.extend(
            self.db
                .read(move |c| store::edge_module_issues(c, &m).map_err(CoreError::Other))
                .await?,
        );
        Ok(issues)
    }

    /// Creates, replaces or deletes one entity.
    pub async fn apply(
        &self,
        kind: EntityKind,
        op: Op,
        actor: Actor,
        clear_cached_verdicts: Option<bool>,
    ) -> CoreResult<Outcome> {
        self.apply_with(
            kind,
            op,
            actor,
            store::SaveOpts {
                clear_cached_verdicts,
                ..Default::default()
            },
        )
        .await
    }

    /// [`Self::apply`] with every save option.
    pub async fn apply_with(
        &self,
        kind: EntityKind,
        op: Op,
        actor: Actor,
        opts: store::SaveOpts,
    ) -> CoreResult<Outcome> {
        self.apply_from(kind, actor, opts, move |_| Ok(op)).await
    }

    /// Build a read-modify-write edit from the configuration locked by this save.
    pub(crate) async fn apply_from(
        &self,
        kind: EntityKind,
        actor: Actor,
        opts: store::SaveOpts,
        edit: impl FnOnce(&Model) -> CoreResult<Op> + Send + 'static,
    ) -> CoreResult<Outcome> {
        let (out, ()) = self.apply_reading(kind, actor, opts, edit, |_, _| Ok(())).await?;
        Ok(out)
    }

    /// Like [`Self::apply_from`], returning `None` (without writing, journaling or publishing)
    /// when `edit` finds nothing to change.
    pub(crate) async fn apply_if(
        &self,
        kind: EntityKind,
        actor: Actor,
        opts: store::SaveOpts,
        edit: impl FnOnce(&Model) -> CoreResult<Option<Op>> + Send + 'static,
    ) -> CoreResult<Option<Outcome>> {
        Ok(self
            .run_apply(kind, actor, opts, edit, |_, _| Ok(()))
            .await?
            .map(|(out, ())| out))
    }

    /// [`Self::apply_from`], and `read` in the same transaction right after the change: what
    /// the caller needs of the entity exactly as this change left it, which a later read could
    /// find replaced (a manual feed's import reads the source generation of the feed it created,
    /// `feeds::transfer`).
    pub(crate) async fn apply_reading<T: Send + 'static>(
        &self,
        kind: EntityKind,
        actor: Actor,
        opts: store::SaveOpts,
        edit: impl FnOnce(&Model) -> CoreResult<Op> + Send + 'static,
        read: impl FnOnce(&rusqlite::Transaction<'_>, &Outcome) -> CoreResult<T> + Send + 'static,
    ) -> CoreResult<(Outcome, T)> {
        self.run_apply(kind, actor, opts, move |m| edit(m).map(Some), read)
            .await?
            .ok_or_else(|| CoreError::Other(anyhow::anyhow!("apply_reading returned no op")))
    }

    async fn run_apply<T: Send + 'static>(
        &self,
        kind: EntityKind,
        actor: Actor,
        opts: store::SaveOpts,
        edit: impl FnOnce(&Model) -> CoreResult<Option<Op>> + Send + 'static,
        read: impl FnOnce(&rusqlite::Transaction<'_>, &Outcome) -> CoreResult<T> + Send + 'static,
    ) -> CoreResult<Option<(Outcome, T)>> {
        let mut attempt = (Attempt::First(edit), read);
        let mut asked = Asked::new(&self.modules);
        loop {
            let (change, read) = attempt;
            let p = self.publisher();
            let modules = self.modules.clone();
            let clock = self.clock.clone();
            let edge_key_locks = self.edge_key_locks.clone();
            let check = self.change_check.clone();
            let actor = actor.clone();
            let tried = self
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    // The model on both sides of the change, for what it sets in motion
                    // (`edges::effects`).
                    let before = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                    let revision = store::revision(&tx)?;
                    let op = match change {
                        Attempt::First(edit) => match edit(&before)? {
                            Some(op) => op,
                            None => return Ok(Tried::Done(None)),
                        },
                        Attempt::Again(op, from) if from == revision => op,
                        Attempt::Again(..) => {
                            return Err(CoreError::ConflictCode(
                                "plugin_changed",
                                "the configuration changed while the plugin was asked: save again".into(),
                            ));
                        }
                    };
                    let edge_key_lock = if kind == EntityKind::Edge {
                        match &op {
                            Op::Update(id, _) | Op::Delete(id) => Some(edge_key_locks.get(id)),
                            Op::Create(_) => None,
                        }
                    } else {
                        None
                    };
                    let edge_key_guard = edge_key_lock
                        .as_ref()
                        .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner));
                    let (applied, unasked) = picket_download::plugin::unasked(|| {
                        store::apply_selected(&tx, clock.now(), kind, op.clone(), &actor, opts, &modules)
                    });
                    // Any other change leaves the providers' configurations alone.
                    let providers = matches!(kind, EntityKind::FeedProvider | EntityKind::LookupProvider);
                    if providers && !unasked.is_empty() {
                        return Ok(Tried::Ask(unasked, Attempt::Again(op, revision), read));
                    }
                    let mut out = applied?;
                    let after = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                    run_check(&check, &tx, &before, &after)?;
                    let read = read(&tx, &out)?;
                    tx.commit()?;
                    drop(edge_key_guard);
                    p.publish(c, None);
                    out.models = Some(std::sync::Arc::new((before, after)));
                    Ok::<_, CoreError>(Tried::Done(Some((out, read))))
                })
                .await;
            match tried {
                Ok(Tried::Ask(questions, again, read)) if asked.has_room(&questions) => {
                    asked.ask(questions).await;
                    attempt = (again, read);
                }
                Ok(Tried::Ask(..)) => return Err(too_many_questions()),
                Ok(Tried::Done(out)) => return Ok(out),
                Err(e) => return Err(e),
            }
        }
    }

    /// Runs a proposed change in a transaction that is rolled back, for a query preview: the
    /// model after it, or the refusal a write would get. Nothing is changed or published.
    pub async fn preview(&self, proposed: Proposed, opts: store::SaveOpts) -> CoreResult<Model> {
        let mut asked = Asked::new(&self.modules);
        loop {
            let modules = self.modules.clone();
            let clock = self.clock.clone();
            let check = self.change_check.clone();
            let proposed = proposed.clone();
            let tried = self
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let before = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                    let (now, actor) = (clock.now(), Actor::ui(None));
                    let (applied, unasked) = picket_download::plugin::unasked(|| match proposed {
                        Proposed::Entity(kind, op) => {
                            store::apply_selected(&tx, now, kind, op, &actor, opts, &modules).map(|_| ())
                        }
                        Proposed::Settings(patch) => {
                            store::apply_settings_from(&tx, now, &patch, &actor, false, None, &modules)
                                .map(|_| ())
                        }
                    });
                    if !unasked.is_empty() {
                        return Ok(Err(unasked));
                    }
                    applied?;
                    // Dropped, so rolled back.
                    let after = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                    run_check(&check, &tx, &before, &after)?;
                    Ok::<_, CoreError>(Ok(after))
                })
                .await;
            match tried {
                Ok(Err(questions)) if asked.has_room(&questions) => {
                    asked.ask(questions).await;
                }
                Ok(Err(_)) => return Err(too_many_questions()),
                Ok(Ok(after)) => return Ok(after),
                Err(e) => return Err(e),
            }
        }
    }

    /// Runs `f` in a config transaction and publishes the change (feeds core adds or removes
    /// itself: a listing's new provider feeds). `f` journals what it changes.
    pub async fn change<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
    ) -> CoreResult<T> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let out = f(&tx)?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(out)
            })
            .await
    }

    /// [`Self::change`] for one a reader asked for: refused as an entity change is
    /// ([`Self::check_changes`]).
    pub async fn change_checked<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
    ) -> CoreResult<T> {
        let (modules, check) = (self.modules.clone(), self.change_check.clone());
        self.change(move |tx| {
            let load = || store::load_selected(tx, None, &modules).map_err(CoreError::Other);
            let before = load()?;
            let out = f(tx)?;
            run_check(&check, tx, &before, &load()?)?;
            Ok(out)
        })
        .await
    }

    /// [`Self::change`] for a transaction that may find nothing to change: the change is
    /// published only when `changed` says so of `f`'s result.
    pub async fn change_when<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
        changed: impl FnOnce(&T) -> bool + Send + 'static,
    ) -> CoreResult<T> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let out = f(&tx)?;
                tx.commit()?;
                if changed(&out) {
                    p.publish(c, None);
                }
                Ok::<_, CoreError>(out)
            })
            .await
    }

    /// Runs `f` in one config transaction that may change settings; `after` runs on the writer
    /// right after the commit, before the new settings and generation are published, and an error
    /// it returns publishes nothing. The LAN CA rotation puts its new root in place in `after`, so
    /// nothing sees the new `lanca.zones` with the old root ([`crate::lanca::rotation`]).
    pub async fn change_settings<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> CoreResult<T> + Send + 'static,
        after: impl FnOnce(&T) -> CoreResult<()> + Send + 'static,
    ) -> CoreResult<T> {
        let p = self.publisher();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let out = f(&tx)?;
                tx.commit()?;
                after(&out)?;
                // The hook first, as every publication runs it, then the settings read back.
                p.run_hook(c);
                let settings = crate::settings::load(c);
                let failed = settings.as_ref().err().map(|e| format!("{e:#}"));
                p.publish_after_hook(c, Some(settings));
                if let Some(e) = failed {
                    return Err(CoreError::Other(anyhow::anyhow!(
                        "the change was committed, but its settings couldn't be read back ({e}); core stops what depends on them until they are"
                    )));
                }
                Ok::<_, CoreError>(out)
            })
            .await
    }

    /// Applies a settings patch.
    pub async fn patch_settings(&self, patch: Value, actor: Actor) -> CoreResult<Snapshot> {
        Ok(self.patch_settings_from(patch, actor, None).await?.0)
    }

    /// Applies a settings patch made from the settings at version `base`
    /// ([`store::apply_settings_from`]: `409` when they changed since), at a new configuration
    /// revision.
    pub async fn patch_settings_from(
        &self,
        patch: Value,
        actor: Actor,
        base: Option<String>,
    ) -> CoreResult<(Snapshot, store::Committed)> {
        let modules = self.modules.clone();
        let p = self.publisher();
        let clock = self.clock.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let before = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                let s = store::apply_settings_from(
                    &tx,
                    clock.now(),
                    &patch,
                    &actor,
                    false,
                    base.as_deref(),
                    &modules,
                )?;
                let after = store::load_selected(&tx, None, &modules).map_err(CoreError::Other)?;
                let revision = change::bump_revision(&tx)?;
                tx.commit()?;
                p.publish(c, Some(s.clone()));
                let models = Arc::new((before, after));
                Ok::<_, CoreError>((s, store::Committed { revision, models }))
            })
            .await
    }

    /// Where secret values come from (#122): core's own store, then any other source added.
    pub fn secret_sources(&self) -> &Arc<sources::Sources> {
        &self.sources
    }

    /// Refuses a write to `name` when another source provides it, or when `name` is not already
    /// local while an external source is unavailable: names are unique across sources, so a
    /// reference never means two things and an unavailable external secret is never shadowed.
    async fn writable_here(&self, name: &str) -> CoreResult<()> {
        let (found, external_unavailable) = self.sources.provider_with_status(name).await?;
        match found {
            Some((source, _)) if source != sources::LOCAL => Err(CoreError::ConflictCode(
                "read_only_source",
                format!(
                    "secret {name:?} comes from source {source:?}, which core can only read: change it there"
                ),
            )),
            None if external_unavailable => Err(CoreError::Unavailable(format!(
                "cannot confirm whether secret {name:?} belongs to an external source while a secret source is unavailable"
            ))),
            _ => Ok(()),
        }
    }

    pub async fn update_secret(
        &self,
        name: String,
        value: Option<String>,
        display_name: Option<Option<String>>,
        create_only: bool,
        base: Option<store::SecretBase>,
        actor: Actor,
    ) -> CoreResult<model::SecretMeta> {
        self.writable_here(&name).await?;
        let key = self.secrets_key.clone();
        let p = self.publisher();
        let clock = self.clock.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let dn = display_name.as_ref().map(Option::as_deref);
                let meta = store::update_secret(
                    &tx,
                    clock.now(),
                    key.as_deref(),
                    &name,
                    store::SecretUpdate {
                        value: value.as_deref(),
                        display_name: dn,
                        create_only,
                        base: base.as_ref(),
                    },
                    &actor,
                )?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(meta)
            })
            .await
    }

    pub async fn delete_secret(&self, name: String, actor: Actor) -> CoreResult<()> {
        self.writable_here(&name).await?;
        let p = self.publisher();
        let clock = self.clock.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                store::delete_secret(&tx, clock.now(), &name, &actor)?;
                tx.commit()?;
                p.publish(c, None);
                Ok::<_, CoreError>(())
            })
            .await
    }

    /// The key `secrets` and `provider_secrets` values are sealed with, when there is one.
    pub(crate) fn secrets_key(&self) -> Option<Arc<SecretsKey>> {
        self.secrets_key.clone()
    }

    /// Decrypted secret values for core's own uses (feed checks, lookups on core); never for the
    /// UI. A name without a value now is left out.
    pub async fn secret_values(
        &self,
        names: Vec<String>,
    ) -> CoreResult<std::collections::BTreeMap<String, String>> {
        self.sources.values(&names).await
    }

    /// Each name's value with its revision, none, or no answer for now (edge delivery: an edge
    /// keeps what it has while a source can't answer).
    pub async fn secret_reads(
        &self,
        names: Vec<String>,
    ) -> CoreResult<std::collections::BTreeMap<String, sources::Read>> {
        self.sources.read(&names).await
    }
}

/// Publishes a commit to the running process: the new settings snapshot (when settings changed)
/// and a generation bump. Called on the writer thread, right after the commit.
struct Publisher {
    settings: Arc<ArcSwap<Snapshot>>,
    refs: Arc<ArcSwap<shared::Refs>>,
    generation: Arc<watch::Sender<u64>>,
    db: Db,
    retry: Arc<RefsRetry>,
    on_commit: Arc<std::sync::OnceLock<CommitHook>>,
}

impl Publisher {
    /// Publishes a commit: the new settings (when they changed), the shared references read
    /// again from `c` (an edit to an upstream or a group changes what a reference resolves to,
    /// whatever entity the commit touched), then the next generation.
    fn publish(&self, c: &rusqlite::Connection, settings: Option<Snapshot>) {
        self.publish_read(c, settings.map(Ok));
    }

    /// [`Publisher::publish`] with the settings as read after the commit: one that can't be read
    /// fails closed with the references, so the runtime never pairs the commit's references with
    /// the settings from before it; both are read again in the background ([`RefsRetry`]).
    fn publish_read(&self, c: &rusqlite::Connection, settings: Option<anyhow::Result<Snapshot>>) {
        self.run_hook(c);
        self.publish_after_hook(c, settings);
    }

    /// The commit hook ([`ConfigStore::on_commit`]), once per publication and first: ahead of
    /// the settings and the shared references, which it needs neither of, since the sooner it
    /// runs after the commit the less a revoked key can do.
    fn run_hook(&self, c: &rusqlite::Connection) {
        if let Some(hook) = self.on_commit.get() {
            hook(c);
        }
    }

    /// [`Publisher::publish_read`] once [`Publisher::run_hook`] has run.
    fn publish_after_hook(&self, c: &rusqlite::Connection, settings: Option<anyhow::Result<Snapshot>>) {
        // Unread references mean an earlier publication failed to read them or its settings: the
        // settings running may be older than what is committed, so this one reads them too
        // rather than pairing the committed references with them.
        let settings = settings.or_else(|| (!self.refs.load().loaded).then(|| crate::settings::load(c)));
        let loaded = match settings {
            None => shared::load_refs(c),
            Some(Ok(s)) => {
                self.settings.store(Arc::new(s));
                shared::load_refs(c)
            }
            Some(Err(e)) => Err(e.context("reading the settings after a commit")),
        };
        match loaded {
            Ok(mut r) => {
                let before = self.refs.load();
                r.carry_epochs(&before);
                if **before != r {
                    self.refs.store(Arc::new(r));
                }
            }
            // The commit stands, but what it resolves to is unknown: fail closed. Not-loaded
            // references build no resolver client (`core_resolver`) and give the cross-check no
            // member, so nothing keeps using the route the commit may have replaced. They are read
            // again in the background until a read succeeds ([`RefsRetry`]), and by the next
            // commit's publication.
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "reading the shared references after a commit failed; core's resolver and the cross-check stop until they are read again");
                self.refs.store(Arc::new(shared::Refs::default()));
                self.retry
                    .start(self.db.clone(), self.refs.clone(), self.generation.clone());
            }
        }
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::Context;

    use super::*;

    fn store() -> (tempfile::TempDir, ConfigStore) {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();
        (d, ConfigStore::new(db, None, Snapshot::default()))
    }

    /// Polls `f` once (queueing its write), then drops it: a client that disconnects.
    fn poll_once_then_drop<F: Future>(f: F) {
        let mut f = pin!(f);
        let waker = futures_util::task::noop_waker();
        assert!(f.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    }

    async fn stored(c: &ConfigStore) -> Snapshot {
        c.db().read(crate::settings::load).await.unwrap()
    }

    #[tokio::test]
    async fn a_save_whose_caller_went_away_still_reaches_the_running_copy() {
        // README §2 "Settings reach their user": the write was queued, so it commits; the
        // running copy must follow it.
        let (_d, c) = store();
        let gen_rx = c.subscribe();
        let resume = c.db().pause_writer();
        poll_once_then_drop(c.patch_settings(
            serde_json::json!({"web": {"names": ["core.home.arpa"]}}),
            Actor::cli(),
        ));
        resume.send(()).unwrap();
        // The point is that the queued save commits at all, not how fast: a loaded CI runner
        // can take tens of seconds to drain it (#506).
        assert!(c.db().ping(std::time::Duration::from_secs(120)).await);
        let names = vec!["core.home.arpa".to_string()];
        assert_eq!(stored(&c).await.web.names, names);
        assert_eq!(c.settings().web.names, names);
        assert!(c.refs().loaded);
        assert!(gen_rx.has_changed().unwrap(), "subscribers are told");
    }

    /// The commit hook runs on the writer with each commit, before subscribers hear of it, and
    /// only one can be installed (#102: edges' key registry follows the commit itself).
    #[tokio::test]
    async fn the_commit_hook_runs_before_the_generation_moves_on() {
        let (_d, c) = store();
        let mut gen_rx = c.subscribe();
        // Each run records whether the generation had already moved on when it ran.
        let runs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (seen, early) = (runs.clone(), c.subscribe());
        assert!(c.on_commit(Arc::new(move |_| {
            seen.lock().unwrap().push(early.has_changed().unwrap());
        })));
        assert!(!c.on_commit(Arc::new(|_| {})), "a second hook is refused");
        c.patch_settings(
            serde_json::json!({"web": {"names": ["core.home.arpa"]}}),
            Actor::cli(),
        )
        .await
        .unwrap();
        gen_rx.changed().await.unwrap();
        assert_eq!(
            *runs.lock().unwrap(),
            [false],
            "ran once, before the generation moved on"
        );
    }

    /// A publication that can't read the shared references fails closed, and they are read
    /// again in the background once they can be: a transient fault doesn't outlast itself.
    #[tokio::test]
    async fn a_failed_reference_read_fails_closed_and_is_read_again() {
        let (_d, c) = store();
        c.load_refs().await.unwrap();
        assert!(c.refs().loaded);
        let rename = |from: &'static str, to: &'static str| {
            c.db().write(move |db| {
                db.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))?;
                Ok::<_, anyhow::Error>(())
            })
        };
        rename("upstream_groups", "saved_groups").await.unwrap();
        let p = c.publisher();
        c.db()
            .write(move |db| {
                p.publish(db, None);
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(
            !c.refs().loaded,
            "unread: core's resolver and the cross-check stop"
        );
        assert!(c.refs().dnssec.is_none(), "and the DNSSEC audit asks nobody");
        let generation = *c.subscribe().borrow();
        rename("saved_groups", "upstream_groups").await.unwrap();
        for _ in 0..50 {
            if c.refs().loaded {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(c.refs().loaded, "read again without another commit");
        assert!(c.refs().dnssec.is_some(), "the DNSSEC audit resumes");
        assert!(*c.subscribe().borrow() > generation, "the runtime is told");
    }

    /// A commit whose settings couldn't be read back leaves the references unread; the next
    /// publication, even one that changes no setting, reads the committed settings with them, so
    /// the runtime never keeps the older settings beside loaded references.
    #[tokio::test]
    async fn a_later_publication_reads_settings_an_earlier_one_could_not() {
        let (_d, c) = store();
        c.load_refs().await.unwrap();
        let before = c.settings().alerts.evidence_total_mib;
        let p = c.publisher();
        c.db()
            .write(move |db| {
                db.execute(
                    "INSERT INTO settings(key, value_json) VALUES ('alerts.evidence_total_mib', ?1)",
                    [(before + 1).to_string()],
                )?;
                p.publish_read(db, Some(Err(anyhow::anyhow!("unreadable"))));
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(!c.refs().loaded, "fails closed");
        assert_eq!(
            c.settings().alerts.evidence_total_mib,
            before,
            "the older settings still run"
        );
        let p = c.publisher();
        c.db()
            .write(move |db| {
                p.publish(db, None);
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(c.refs().loaded);
        assert_eq!(
            c.settings().alerts.evidence_total_mib,
            before + 1,
            "the committed settings run with the references"
        );
        assert_eq!(*c.settings(), stored(&c).await);
    }

    #[tokio::test]
    async fn concurrent_saves_publish_in_commit_order() {
        // An older snapshot never overwrites a newer one, whatever order the callers resume in.
        let (_d, c) = store();
        let resume = c.db().pause_writer();
        let waker = futures_util::task::noop_waker();
        let mut first = pin!(c.patch_settings(
            serde_json::json!({"web": {"names": ["first.home.arpa"]}}),
            Actor::cli()
        ));
        assert!(first.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        resume.send(()).unwrap();
        // The second save commits after the first.
        c.patch_settings(
            serde_json::json!({"web": {"names": ["second.home.arpa"]}}),
            Actor::cli(),
        )
        .await
        .unwrap();
        // The first caller resumes last.
        first.await.unwrap();
        let second = vec!["second.home.arpa".to_string()];
        assert_eq!(stored(&c).await.web.names, second);
        assert_eq!(c.settings().web.names, second);
    }

    #[tokio::test]
    async fn apply_if_skips_write_and_publish_when_edit_returns_none() {
        let (_d, c) = store();
        let rev_before = c
            .db()
            .read(|conn| Ok::<_, anyhow::Error>(store::revision(conn)?))
            .await
            .unwrap();
        let gen_rx = c.subscribe();
        let out = c
            .apply_if(EntityKind::Bundle, Actor::cli(), Default::default(), |_| Ok(None))
            .await
            .unwrap();
        assert!(out.is_none());
        assert_eq!(
            c.db()
                .read(|conn| Ok::<_, anyhow::Error>(store::revision(conn)?))
                .await
                .unwrap(),
            rev_before
        );
        assert!(!gen_rx.has_changed().unwrap(), "no publication for a no-op");
        let journal_rows: i64 = c
            .db()
            .read(|conn| {
                Ok::<_, anyhow::Error>(
                    conn.query_row("SELECT count(*) FROM config_changes", [], |r| r.get(0))?,
                )
            })
            .await
            .unwrap();
        assert_eq!(journal_rows, 0);
    }
}
