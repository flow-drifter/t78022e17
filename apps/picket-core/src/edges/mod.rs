//! Edges (core.md §4–§5): the registry (add by key, pending keys, approve, delete), edge status
//! for `/healthz`, and the runtime ([`Runtime`]):
//!
//! - [`hub`]: one session per edge, the pinned-key registry, each edge's live state;
//! - [`messages`]: decoding the edge's session messages (fuzzed);
//! - [`status`]: hello and heartbeat processing, conditions → alerts, the watcher, the UI view;
//! - [`render`](mod@render) and [`publish`]: config objects, published on change with `changed`, pins and
//!   convergence tracking;
//! - [`requests`](mod@requests): Update, flushes and revokes as config-object state;
//! - [`releases`]: the edge release bundled with core and its signature check.

pub mod effects;
pub mod grants;
pub mod hub;
pub mod interfaces;
pub mod messages;
pub mod publish;
pub mod releases;
pub mod render;
pub mod requests;
pub mod rollout;
pub mod secrets;
pub mod sensor;
pub mod status;

use std::sync::Arc;

use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::clock::Clock;
use crate::config::model::{EdgeDef, EntityKind, PendingEdge};
use crate::config::{Actor, ConfigStore, Op, Outcome};
use crate::db::Db;
use crate::error::{CoreError, CoreResult};
pub use render::{EdgeState, Rendered, render};

/// A failed registry refresh is retried after this long, doubling up to [`REFRESH_RETRY_MAX`].
const REFRESH_RETRY_MIN: std::time::Duration = std::time::Duration::from_millis(250);
const REFRESH_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// An edge is offline after 90 s without a heartbeat (core.md §4).
pub const OFFLINE_AFTER: std::time::Duration = std::time::Duration::from_secs(90);
/// At most this many pending keys are kept (oldest `last_seen` evicted).
pub const MAX_PENDING: usize = 256;
/// Pending keys kept per source (README §2, Bounded: a capped share each), an IPv4 address or
/// an IPv6 /64 ([`crate::net::share_key`]: one host has as many privacy addresses as it likes);
/// a new key from a source at its share replaces that source's oldest, so one host can't push
/// other hosts' keys out of the list. The spec leaves the value open.
pub const MAX_PENDING_PER_ADDR: usize = 8;

/// The edge side of core at runtime.
pub struct Runtime {
    pub hub: Arc<hub::Hub>,
    pub publisher: Arc<publish::Publisher>,
    pub releases: Arc<releases::Releases>,
    pub spikes: status::SpikeTracker,
    pub fw_ack_late: Arc<status::FwAckLateTracker>,
    /// CSR admission per registration (`POST /v1/csr`); the commit hook retires ended ones.
    pub csr: Arc<crate::edge_api::api::CsrLimiter>,
    /// The configuration generation the registry was refreshed from and every edge's config
    /// re-rendered for (the render itself is the publisher's: [`publish::Publisher::idle`]).
    pub config_seen: crate::config::Seen,
    /// When this core process started (monotonic): no edge can have been seen later than its
    /// stored last-seen time and earlier than this (core.md §9 `edge_offline`).
    started: tokio::time::Instant,
    /// Since when this process knows of each edge (`status::known_since`).
    known: std::sync::Mutex<crate::clock::Starts<(String, Option<String>)>>,
    /// Added to the time since start (tests stand for an older core process).
    #[cfg(feature = "testkit")]
    backdate_ms: std::sync::atomic::AtomicU64,
}

impl Runtime {
    /// A runtime started now on `clock`, offering the release found under `release_dir`, verified
    /// against `release_keys`.
    pub fn new(release_dir: std::path::PathBuf, release_keys: Vec<String>, clock: &Clock) -> Self {
        let hub = Arc::new(hub::Hub::new());
        Self {
            csr: Arc::new(crate::edge_api::api::CsrLimiter::new(hub.clone())),
            hub,
            publisher: Arc::new(publish::Publisher::default()),
            releases: Arc::new(releases::Releases::new(release_dir, release_keys)),
            spikes: status::SpikeTracker::default(),
            fw_ack_late: Arc::new(status::FwAckLateTracker::default()),
            config_seen: crate::config::Seen::default(),
            started: clock.instant(),
            known: Default::default(),
            #[cfg(feature = "testkit")]
            backdate_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// When this core process started, as a wall time measured back from now on the monotonic
    /// clock: a step of the wall clock doesn't change how long core has run.
    pub fn core_started_at(&self, clock: &Clock) -> Timestamp {
        let up = clock.instant().saturating_duration_since(self.started);
        #[cfg(feature = "testkit")]
        let up = up
            + std::time::Duration::from_millis(self.backdate_ms.load(std::sync::atomic::Ordering::Relaxed));
        clock.now() - jiff::SignedDuration::try_from(up).unwrap_or(jiff::SignedDuration::ZERO)
    }

    /// Makes the process look `by` older (tests of `edge_offline` after a long uptime).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn backdate_start(&self, by: std::time::Duration) {
        self.backdate_ms.fetch_add(
            picket_api::duration::as_millis_u64(by),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Starts the edge runtime: loads the registry, live state and pin sequence, registers the
/// bundled release, renders every config once, then keeps configs, the registry and the
/// watcher running (core.md §4–§5).
pub async fn start(state: &crate::state::SharedState) -> anyhow::Result<()> {
    let rt = &state.edges;
    // Every commit refreshes the key registry on the writer, first thing after the commit and
    // before its generation is out: a replaced or deleted key is refused from then on (api.md
    // §1 Key change), so its hellos can't register on a registry that hasn't caught up, nor
    // spend the edge's tokens there (README §2, Bounded; #102). Only a hello registering in the
    // instant between the commit and the refresh, racing the commit itself, can still take a
    // token; the database check before its welcome refuses it. A refresh that fails marks the
    // registry stale, so the edge port asks the database, which the commit has reached, until a
    // refresh succeeds; the retry below reads it again. Installed before the first load, which
    // runs on the writer too, so no commit falls between the two.
    let (hub, csr, alerts) = (rt.hub.clone(), rt.csr.clone(), state.alerts.clone());
    anyhow::ensure!(
        state.config.on_commit(Arc::new(move |c| {
            // Stale while it reads, so admissions ask the database the commit has reached rather
            // than a registry it may be replacing; a refresh that succeeds clears the mark.
            hub.mark_registry_stale();
            if let Err(e) = follow_registry(&hub, &csr, c) {
                tracing::warn!(error = %format!("{e:#}"), "cannot refresh the edge key registry after a commit; asking the database until a retry succeeds");
            }
            if let Err(e) = status::resolve_deleted_edges(c, &alerts) {
                tracing::warn!(error = %e, "resolving the alerts of deleted edges failed");
            }
        })),
        "the configuration store already has a commit hook"
    );
    let (hub, publisher) = (rt.hub.clone(), rt.publisher.clone());
    state
        .db
        .write(move |c| {
            hub.refresh_registry(c)?;
            hub.load_live(c)?;
            publisher.load_served_seq(c)?;
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    if let Err(e) = rt.releases.register(state).await {
        tracing::warn!(error = %format!("{e:#}"), "cannot register the bundled edge release");
    }
    if rt.releases.storage_failed() {
        tokio::spawn(rt.releases.clone().retry_while_storage_fails(state.clone()));
    }
    // What each edge was last given, before the first render: budgets resolve against it
    // (README §2 Restarts; bundles.md §2 Budget).
    let restored = rt.publisher.restore(state).await?;
    tracing::debug!(edges = restored, "edge configs restored from storage");
    // Subscribed before the first render reads the model: a change committed meanwhile is seen
    // again by the watch below, never missed.
    let mut rx = state.config.subscribe();
    let start_generation = *rx.borrow();
    rt.publisher.render(state, None).await?;
    rt.config_seen.mark(start_generation);
    tokio::spawn(rt.publisher.clone().run(state.clone()));
    // Every configuration commit: re-render and mark it seen, whatever the registry. A registry
    // a commit's refresh left stale (api.md §1 Key change: the old key must not keep working
    // until the next commit) is read again by the retry below, never by holding this up: a row
    // that stays unreadable would otherwise stop every later commit from reaching the edges.
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = st.shutdown.cancelled() => return,
                r = rx.changed() => if r.is_err() { return },
            }
            let generation = *rx.borrow_and_update();
            st.metrics.counters.retain_edges(&st.edges.hub.edge_ids());
            st.edges.publisher.trigger(None);
            st.edges.config_seen.mark(generation);
        }
    });
    // A stale registry is read again, with backoff, until a read succeeds. On the writer, so it
    // reads what the last commit left and can't overwrite a newer commit's registry with an
    // older read; while it's stale, admissions ask the database.
    let st = state.clone();
    tokio::spawn(async move {
        let mut wait = REFRESH_RETRY_MIN;
        loop {
            tokio::select! {
                _ = st.shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            if !st.edges.hub.registry_stale() {
                wait = REFRESH_RETRY_MIN;
                continue;
            }
            let (hub, csr) = (st.edges.hub.clone(), st.edges.csr.clone());
            match st
                .db
                .write(move |c| Ok::<_, anyhow::Error>(follow_registry(&hub, &csr, c)?))
                .await
            {
                Ok(()) => wait = REFRESH_RETRY_MIN,
                Err(e) => {
                    wait = (wait * 2).min(REFRESH_RETRY_MAX);
                    tracing::warn!(error = %format!("{e:#}"), retry_in = ?wait, "cannot refresh the edge key registry");
                }
            }
        }
    });
    status::spawn_watcher(state.clone());
    state.retention.register(Arc::new(EdgesRetention::of(state)));
    state
        .retention
        .register(Arc::new(releases::ReleaseRetention::of(state)));
    state
        .retention
        .register(Arc::new(crate::unifi::pictures::Cleanup::of(state)));
    Ok(())
}

/// The edges core serves (#18): what a retention hook reads to keep what they run (the hub's
/// edges and what the publisher serves each, or they report).
#[derive(Clone)]
pub struct Serving {
    pub hub: Arc<hub::Hub>,
    pub publisher: Arc<publish::Publisher>,
}

impl Serving {
    /// Core's own.
    pub fn of(state: &crate::state::AppState) -> Self {
        Self {
            hub: Arc::clone(&state.edges.hub),
            publisher: Arc::clone(&state.edges.publisher),
        }
    }
}

/// Ages out edge data (storage.md §4): published configs and secrets envelopes no edge uses,
/// unpinned and not current, the query-log window after they were last used; manifests past the
/// window that are neither an edge's newest nor last served nor served while a pin of the edge
/// is outstanding; and edge boots.
///
/// **Edge boots** are kept while current, for the log window after core first saw a newer boot
/// (`superseded_at`), and while retained records, pending checks or kept examples reference
/// them. The records a superseded boot can still send are spooled ones, and the edge ages its
/// spool by the same window on its own clock (edge.md §11), so none arrives later than about the
/// window after `superseded_at`, whatever the clocks; [`BOOT_ARRIVAL_MARGIN`] covers their
/// delivery. But a record's partition is the hour of its own time, clamped only to core's clock
/// (README §2), so an edge clock ahead of core's puts the boot's last records in a partition
/// that outlives any margin past `superseded_at`. So past that time a boot stays while a
/// retained partition holds one of its query records (pending checks live in those records),
/// an `edge_events` row holds one of its events, or a kept wire-mismatch example names it.
///
/// A pass walks the candidate boots in `(superseded_at, edge_id, boot)` order, a chunk per step,
/// from where the last step stopped (#196): boots kept for their records never hide the ones
/// after them. A short chunk ends the walk for the pass (later steps of the pass, while old
/// configs remain, skip it), and the next pass starts over, so kept boots are looked at again
/// once their partitions age out. A run cut short resumes where it stopped.
pub struct EdgesRetention {
    db: crate::db::Db,
    /// What edges are served now (their manifests, configs and envelopes stay).
    edges: Serving,
    /// Where the boots' log partitions are.
    logs: crate::logs::LogStore,
    /// How far the pass's walk of the boots has got.
    cursor: std::sync::Mutex<BootWalk>,
}

impl EdgesRetention {
    /// Over `core.db` (`db`), the `edges` served, and the log partitions in `logs`.
    pub fn new(db: crate::db::Db, edges: Serving, logs: crate::logs::LogStore) -> Self {
        Self {
            db,
            edges,
            logs,
            cursor: std::sync::Mutex::default(),
        }
    }

    /// With core's own handles.
    pub fn of(state: &crate::state::AppState) -> Self {
        Self::new(
            state.db.clone(),
            Serving::of(state),
            state.logs.writer().store().clone(),
        )
    }
}

/// Where a retention pass is in its walk of the candidate boots.
#[derive(Clone, Default)]
enum BootWalk {
    /// From the first.
    #[default]
    Start,
    /// After the last boot considered (`superseded_at`, `edge_id`, `boot`).
    After((String, String, String)),
    /// Walked to the end: the rest of the pass only deletes configs.
    Finished,
}

/// Added to the log window before a superseded boot's records can no longer arrive (module docs).
pub const BOOT_ARRIVAL_MARGIN: std::time::Duration = std::time::Duration::from_secs(3600);
/// Boots one step considers.
const BOOT_CHUNK: i64 = 1000;

impl crate::retention::RetentionHook for EdgesRetention {
    fn name(&self) -> &str {
        "edges"
    }

    fn step<'a>(
        &'a self,
        cx: &'a crate::retention::RetentionCx,
    ) -> crate::scheduler::BoxFuture<'a, anyhow::Result<crate::scheduler::Step>> {
        Box::pin(async move {
            let window = cx.settings.retention.short_term.as_duration();
            let cutoff_at = crate::util::window_start(cx.clock.now(), window);
            let cutoff = crate::util::ts(&cutoff_at);
            let unifi_cutoff = crate::util::ts(&crate::util::window_start(
                cx.clock.now(),
                crate::retention::unifi_window(&cx.settings),
            ));
            let margin = jiff::SignedDuration::try_from(BOOT_ARRIVAL_MARGIN)
                .unwrap_or(jiff::SignedDuration::from_hours(1));
            let boots_cutoff = crate::util::ts(&picket_api::time::saturating_sub(cutoff_at, margin));
            // What each edge is served now: its manifest, config and envelope stay.
            let mut current: Vec<String> = Vec::new();
            for e in self.edges.hub.edge_ids().iter() {
                if let Some(p) = self.edges.publisher.current(e) {
                    current.push(p.id.clone());
                    current.push(p.config_id.clone());
                    current.extend(p.envelope.as_ref().map(|e| e.id.clone()));
                }
            }
            let configs = self
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    // Expire activation windows once both their boundary (`closed_at`, or
                    // `started_at` for an open window whose close event was lost) and their newest
                    // retained query record have passed `retention.short_term`.
                    tx.execute(
                        "DELETE FROM activation_windows
                         WHERE max(coalesce(closed_at, started_at), coalesce(last_query_at, started_at)) < ?1",
                        [&cutoff],
                    )?;
                    tx.execute(
                        "DELETE FROM activation_query_bounds WHERE last_query_at < ?1",
                        [&cutoff],
                    )?;
                    // Pin manifests and configs referenced by open/pending activation windows
                    // (pins release once a closed window reaches `checked`; a late record arriving
                    // after an old non-current revision has aged past `cutoff` marks the window
                    // `unavailable` rather than raising a false alert).
                    let pinned = crate::logs::transition_check::pinned_revisions(&tx, &cutoff)?;
                    current.extend(pinned.manifests);
                    current.extend(pinned.configs);
                    let current = serde_json::to_string(&current).unwrap_or_else(|_| "[]".into());
                    let mut n = tx.execute(
                        "DELETE FROM edge_configs WHERE config_id IN (
                           SELECT cf.config_id FROM edge_configs cf
                           WHERE coalesce(cf.last_used_at, cf.published_at) < ?1
                             AND NOT EXISTS (SELECT 1 FROM edge_pins p WHERE p.kind = 'config' AND p.id = cf.config_id)
                             AND cf.config_id NOT IN (SELECT value FROM json_each(?2))
                           LIMIT 5000)",
                        params![cutoff, current],
                    )?;
                    // UniFi assignments, for replay and late alert enrichment: keep across the
                    // same window as topology (query retention plus an hour, at least ENRICH_MS).
                    n += crate::unifi::store::prune_assignments(&tx, &unifi_cutoff)?;
                    n += crate::unifi::store::prune_writes(&tx, &cutoff)?;
                    // An envelope holds secret values (sealed): kept no longer than an edge may
                    // still fetch it or report it.
                    n += tx.execute(
                        "DELETE FROM edge_envelopes WHERE envelope_id IN (
                           SELECT ev.envelope_id FROM edge_envelopes ev
                           WHERE coalesce(ev.last_used_at, ev.created_at) < ?1
                             AND NOT EXISTS (SELECT 1 FROM edge_pins p WHERE p.kind = 'secrets' AND p.id = ev.envelope_id)
                             AND ev.envelope_id NOT IN (SELECT value FROM json_each(?2))
                           LIMIT 5000)",
                        params![cutoff, current],
                    )?;
                    // Manifests: each edge's newest (served after a restart) and last served
                    // (what its `fetched` names), and those a policy acknowledgement can
                    // still use to end outstanding pins. Release receipts are independent. One never
                    // served is neither of the last two, also when the edge never fetched any.
                    n += tx.execute(
                        "DELETE FROM edge_manifests WHERE manifest_id IN (
                           SELECT m.manifest_id FROM edge_manifests m
                           WHERE m.published_at < ?1
                             AND m.manifest_id NOT IN (SELECT value FROM json_each(?2))
                             AND m.pub_seq < (SELECT max(x.pub_seq) FROM edge_manifests x WHERE x.edge_id = m.edge_id)
                             AND (m.served_seq IS NULL OR m.served_seq <
                               (SELECT max(x.served_seq) FROM edge_manifests x WHERE x.edge_id = m.edge_id))
                             AND coalesce(m.served_seq, -1) < coalesce(
                               (SELECT min(p.served_seq) FROM edge_pins p WHERE p.edge_id = m.edge_id AND p.kind NOT IN ('release', 'guard_release')), 9223372036854775807)
                           LIMIT 5000)",
                        params![cutoff, current],
                    )?;
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(n)
                })
                .await?;
            // Boots past the window and the margin that no event or kept example names, the next
            // chunk after the cursor (`edge_boots_superseded` holds the key columns too, so the
            // walk is an index range).
            let bc = boots_cutoff.clone();
            let walk = self.cursor.lock().map(|g| g.clone()).unwrap_or_default();
            let after = match walk {
                BootWalk::Start => Some(Default::default()),
                BootWalk::After(k) => Some(k),
                BootWalk::Finished => None,
            };
            let chunk: Vec<(String, String, String)> = match after {
                None => Vec::new(),
                Some(after) => self
                    .db
                    .read(move |c| {
                        let mut st = c.prepare(
                            "SELECT b.superseded_at, b.edge_id, b.boot FROM edge_boots b
                             WHERE b.superseded_at IS NOT NULL AND b.superseded_at < ?1
                               AND (b.superseded_at, b.edge_id, b.boot) > (?3, ?4, ?5)
                               AND NOT EXISTS (SELECT 1 FROM wire_examples w WHERE w.edge_id = b.edge_id AND w.boot = b.boot)
                               AND NOT EXISTS (SELECT 1 FROM edge_events v WHERE v.edge_id = b.edge_id AND v.boot = b.boot)
                               AND NOT EXISTS (SELECT 1 FROM activation_windows aw WHERE aw.edge_id = b.edge_id AND aw.boot = b.boot AND aw.status IN ('open', 'pending'))
                             ORDER BY b.superseded_at, b.edge_id, b.boot LIMIT ?2",
                        )?;
                        Ok::<_, anyhow::Error>(
                            st.query_map(params![bc, BOOT_CHUNK, after.0, after.1, after.2], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                            })?
                            .collect::<rusqlite::Result<_>>()?,
                        )
                    })
                    .await?,
            };
            let full = crate::util::sat_i64(chunk.len()) >= BOOT_CHUNK;
            let next = chunk.last().cloned().filter(|_| full);
            let candidates: Vec<(String, String)> = chunk.into_iter().map(|(_, e, b)| (e, b)).collect();
            let gone = if candidates.is_empty() {
                Vec::new()
            } else {
                // Those no retained partition holds a record of (`logs::LogRetention` keeps a
                // partition until its whole hour is past the window).
                let store = self.logs.clone();
                tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<(String, String)>> {
                    let mut left = candidates;
                    for (hour, _) in store.list()? {
                        if picket_api::time::saturating_add(hour, jiff::SignedDuration::from_hours(1))
                            <= cutoff_at
                            || left.is_empty()
                        {
                            continue;
                        }
                        // A partition retention deleted meanwhile holds nothing.
                        let Some(p) = store.open(&hour, false)? else {
                            continue;
                        };
                        let mut st = p
                            .conn
                            .prepare("SELECT 1 FROM events WHERE edge_id = ?1 AND boot = ?2 LIMIT 1")?;
                        let mut unseen = Vec::new();
                        for (e, b) in left {
                            if !st.exists(params![e, b])? {
                                unseen.push((e, b));
                            }
                        }
                        left = unseen;
                    }
                    Ok(left)
                })
                .await??
            };
            if !gone.is_empty() {
                self
                    .db
                    .write(move |c| {
                        let tx = c.transaction()?;
                        for (e, b) in &gone {
                            tx.execute(
                                "DELETE FROM edge_boots WHERE edge_id = ?1 AND boot = ?2
                                   AND superseded_at IS NOT NULL AND superseded_at < ?3
                                   AND NOT EXISTS (SELECT 1 FROM wire_examples w WHERE w.edge_id = ?1 AND w.boot = ?2)
                                   AND NOT EXISTS (SELECT 1 FROM edge_events v WHERE v.edge_id = ?1 AND v.boot = ?2)
                                   AND NOT EXISTS (SELECT 1 FROM activation_windows aw WHERE aw.edge_id = ?1 AND aw.boot = ?2 AND aw.status IN ('open', 'pending'))",
                                params![e, b, boots_cutoff],
                            )?;
                        }
                        tx.commit()?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await?;
            }
            // A full chunk may have more after it, whatever was deleted; boots kept for their
            // records are looked at again next pass (they age out with their partitions). While
            // only configs remain, the walk stays finished rather than start over.
            let more = configs >= 5000 || full;
            if let Ok(mut g) = self.cursor.lock() {
                *g = match next {
                    Some(k) => BootWalk::After(k),
                    None if more => BootWalk::Finished,
                    None => BootWalk::Start,
                };
            }
            Ok(if more {
                crate::scheduler::Step::More
            } else {
                crate::scheduler::Step::Done
            })
        })
    }
}

/// Checks and canonicalises a `SHA256:…` fingerprint.
pub fn normalize_key(key: &str) -> CoreResult<String> {
    let hash = picket_api::ids::parse_fingerprint(key.trim()).ok_or_else(|| {
        CoreError::Invalid("the key must be a SHA256:… fingerprint from `picket-edge key`".into())
    })?;
    Ok(picket_api::ids::fingerprint_from_hash(&hash))
}

/// Registers an edge by name and key (UI "UniFi Devices → New gateway", `picket-core edges add`).
pub async fn add(config: &ConfigStore, edge: EdgeDef, actor: Actor) -> CoreResult<Outcome> {
    let body = serde_json::to_value(&edge).map_err(anyhow::Error::from)?;
    add_intent(config, body, actor).await
}

/// [`add`] with the edge as `POST edges` takes it: its intent (#71, `config::edge_live`), so a
/// setting it leaves out follows the release's defaults.
pub async fn add_intent(
    config: &ConfigStore,
    mut body: serde_json::Value,
    actor: Actor,
) -> CoreResult<Outcome> {
    let key = body
        .get("key")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let key = normalize_key(key)?;
    if let Some(o) = body.as_object_mut() {
        o.insert("key".into(), serde_json::Value::String(key));
    }
    // The save also drops the key from the pending list, in its transaction.
    config
        .apply(EntityKind::Edge, Op::Create(body), actor, None)
        .await
}

/// Records an unknown key that tried to connect (bounded, with a capped share per address;
/// core.md §4).
pub async fn record_pending(
    db: &Db,
    clock: &Arc<Clock>,
    key: &str,
    addr: Option<String>,
    claimed_name: Option<String>,
) -> CoreResult<()> {
    let key = normalize_key(key)?;
    let claimed = claimed_name.map(|n| crate::util::sanitize_for_message(&n, 128));
    let clock = clock.clone();
    db.write(move |c| {
        let now = clock.now_ts();
        c.execute(
            "INSERT INTO edge_pending(key_sha256, addr, first_seen, last_seen, claimed_name) VALUES (?1, ?2, ?3, ?3, ?4)
             ON CONFLICT(key_sha256) DO UPDATE SET addr = excluded.addr, last_seen = excluded.last_seen,
                claimed_name = excluded.claimed_name",
            params![key, addr, now, claimed],
        )?;
        // Without it, the limit on the whole list below still holds.
        if let Some(share) = addr.as_deref().and_then(share_of)
            && let Err(e) = trim_share(c, share)
        {
            tracing::warn!(error = %e, "cannot trim the pending edge keys of an address");
        }
        c.execute(
            "DELETE FROM edge_pending WHERE key_sha256 IN (
                SELECT key_sha256 FROM edge_pending ORDER BY last_seen DESC LIMIT -1 OFFSET ?1)",
            [MAX_PENDING],
        )?;
        Ok::<_, CoreError>(())
    })
    .await
}

/// Keeps the newest [`MAX_PENDING_PER_ADDR`] pending keys from `share`.
fn trim_share(c: &rusqlite::Connection, share: std::net::IpAddr) -> rusqlite::Result<()> {
    // The list holds at most MAX_PENDING + 1 rows here, so reading it is cheap.
    let mut st =
        c.prepare("SELECT key_sha256, addr FROM edge_pending ORDER BY last_seen DESC, key_sha256")?;
    let mut rows = st.query([])?;
    let mut same: Vec<String> = Vec::new();
    while let Some(r) = rows.next()? {
        // An address that isn't text belongs to no share.
        let addr = r.get_ref(1)?.as_str_or_null().ok().flatten();
        if addr.and_then(share_of) == Some(share) {
            same.push(r.get(0)?);
        }
    }
    for k in same.iter().skip(MAX_PENDING_PER_ADDR) {
        c.execute("DELETE FROM edge_pending WHERE key_sha256 = ?1", [k])?;
    }
    Ok(())
}

/// The share a stored source address belongs to.
fn share_of(addr: &str) -> Option<std::net::IpAddr> {
    addr.parse().ok().map(crate::net::share_key)
}

pub async fn list_pending(db: &Db) -> CoreResult<Vec<PendingEdge>> {
    db.read(|c| {
        let mut st = c.prepare(
            "SELECT key_sha256, addr, claimed_name, first_seen, last_seen FROM edge_pending ORDER BY last_seen DESC, key_sha256",
        )?;
        let v = st
            .query_map([], |r| {
                let key: String = r.get(0)?;
                let key_path = picket_api::ids::parse_fingerprint(&key)
                    .map(|h| picket_api::ids::fingerprint_path(&h))
                    .unwrap_or_default();
                Ok(PendingEdge {
                    key,
                    key_path,
                    addr: r.get(1)?,
                    claimed_name: r.get(2)?,
                    first_seen: r.get(3)?,
                    last_seen: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, CoreError>(v)
    })
    .await
}

pub async fn delete_pending(db: &Db, key: &str) -> CoreResult<bool> {
    let key = normalize_key(key)?;
    db.write(move |c| {
        Ok::<_, CoreError>(c.execute("DELETE FROM edge_pending WHERE key_sha256 = ?1", [key])? > 0)
    })
    .await
}

/// Approves a pending key: registers it under `name` (core.md §4: "approving one stores its
/// key").
pub async fn approve_pending(
    config: &ConfigStore,
    key: &str,
    edge: EdgeDef,
    actor: Actor,
) -> CoreResult<Outcome> {
    let body = serde_json::to_value(&edge).map_err(anyhow::Error::from)?;
    approve_pending_intent(config, key, body, actor).await
}

/// [`approve_pending`] with the edge's intent (#71): what the approval names, and nothing the
/// edge would otherwise inherit.
pub async fn approve_pending_intent(
    config: &ConfigStore,
    key: &str,
    mut body: serde_json::Value,
    actor: Actor,
) -> CoreResult<Outcome> {
    let key = normalize_key(key)?;
    let k2 = key.clone();
    let exists: bool = config
        .db()
        .read(move |c| {
            Ok::<_, CoreError>(
                c.query_row("SELECT 1 FROM edge_pending WHERE key_sha256 = ?1", [k2], |_| {
                    Ok(())
                })
                .optional()?
                .is_some(),
            )
        })
        .await?;
    if !exists {
        return Err(CoreError::NotFound("no pending edge with that key".into()));
    }
    if let Some(o) = body.as_object_mut() {
        o.insert("key".into(), serde_json::Value::String(key));
    }
    add_intent(config, body, actor).await
}

/// Refreshes the key registry from core.db (on the writer: each commit's hook) and retires the
/// CSR allowances of registrations that ended with it ([`hub::Incarnations`]).
pub fn follow_registry(
    hub: &hub::Hub,
    csr: &crate::edge_api::api::CsrLimiter,
    c: &rusqlite::Connection,
) -> rusqlite::Result<()> {
    // Retired also when some rows couldn't be read: the readable ones were followed.
    let refreshed = hub.refresh_registry(c);
    csr.retire();
    refreshed
}

/// The registered edge holding `key`, if any (the edge API pins by it).
pub async fn by_key(db: &Db, key: &str) -> CoreResult<Option<(String, String)>> {
    let key = normalize_key(key)?;
    db.read(move |c| {
        Ok::<_, CoreError>(
            c.query_row("SELECT id, name FROM edges WHERE key_sha256 = ?1", [key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?,
        )
    })
    .await
}

/// What core.db's row for an edge holds as its key ([`row_key`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowKey {
    Key(String),
    /// The row is there, but its key can't be decoded.
    Undecodable,
    /// No row has that id.
    NoRow,
}

/// `edge`'s key as core.db, read on `c`, holds it: read by the edge's id and decoded on its own,
/// so a key that can't be decoded is told apart from a key that differs and from no row.
pub fn row_key(c: &rusqlite::Connection, edge: &str) -> CoreResult<RowKey> {
    let mut st = c.prepare_cached("SELECT key_sha256 FROM edges WHERE id = ?1")?;
    let mut rows = st.query([edge])?;
    Ok(match rows.next()? {
        None => RowKey::NoRow,
        Some(r) => r.get::<_, String>(0).map_or(RowKey::Undecodable, RowKey::Key),
    })
}

/// [`row_key`] on a reader.
pub async fn row_key_read(db: &Db, edge: &str) -> CoreResult<RowKey> {
    let edge = edge.to_string();
    db.read(move |c| row_key(c, &edge)).await
}

/// What core.db's row ([`row_key`]) says of `edge` registered with `key` ([`check_row`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowCheck {
    /// The row holds that key.
    Held,
    /// Definitely not: the row holds another key, or the edge's row is gone and the published
    /// registrations say so too.
    Gone,
    /// Can't be told: the row's key can't be decoded or isn't a key, or the row is missing while
    /// the published registrations don't say the edge is gone (it may be a row whose id can't be
    /// read, or a deletion they haven't followed yet).
    Unknown,
}

/// Judges `row` for `edge` registered with `key`, `now` the registrations as published (on the
/// writer, as of the read; elsewhere, unchanged while the row was read).
pub fn check_row(row: &RowKey, edge: &str, key: &str, now: &hub::Incarnations) -> RowCheck {
    match row {
        RowKey::Key(stored) => match normalize_key(stored) {
            Err(_) => RowCheck::Unknown,
            Ok(stored) if normalize_key(key).is_ok_and(|key| stored == key) => RowCheck::Held,
            Ok(_) => RowCheck::Gone,
        },
        RowKey::Undecodable => RowCheck::Unknown,
        RowKey::NoRow if now.status(edge, key) == hub::Registration::Gone => RowCheck::Gone,
        RowKey::NoRow => RowCheck::Unknown,
    }
}

/// The edge whose name an unknown key's certificate claims (`edge_key_mismatch`, core.md §4).
pub async fn by_name(db: &Db, name: &str) -> CoreResult<Option<String>> {
    let name = name.to_string();
    db.read(move |c| {
        Ok::<_, CoreError>(
            c.query_row(
                "SELECT id FROM edges WHERE lower(name) = lower(?1)",
                [name],
                |r| r.get(0),
            )
            .optional()?,
        )
    })
    .await
}

/// One edge's status summary (online/offline, open conditions, version, Guard health, DNS endpoints).
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct StatusSummary {
    pub edge: String,
    pub last_seen: Option<String>,
    pub online: bool,
    /// Open conditions as last reported (`[{kind, key?, since, detail?}]`).
    pub conditions: serde_json::Value,
    /// While the edge is offline: the time `edge_offline`'s delay is counted from (its last
    /// heartbeat; else core's start, or when core first knew of the edge if that was later, A-51).
    /// Null while online.
    pub offline_since: Option<String>,
    /// `edge_offline`'s delay in seconds (`settings.alerts.delays`): the alert opens once the
    /// edge has been offline this long since `offline_since`.
    pub alert_after_s: u64,
    /// Edge release version as last reported in hello.
    pub edge_version: Option<String>,
    /// Typed Picket Guard installation and health summary as last reported in heartbeat.
    pub guard: Option<picket_api::session::GuardStatus>,
    /// Active DNS, DoT and DoH endpoints as last reported in heartbeat.
    pub dns_endpoints: Vec<picket_api::session::DnsEndpoint>,
}

/// Every registered edge's status, from `edge_status`; whether it is online as its own page and the
/// `edge_offline` alert say ([`status::online`]).
pub async fn statuses(state: &crate::state::AppState) -> CoreResult<Vec<StatusSummary>> {
    let (db, hub, clock) = (&state.db, state.edges.hub.clone(), state.clock.clone());
    let core_started = state.edges.core_started_at(&state.clock);
    db.read(move |c| {
        // Read here: the wait for the database can be long.
        let now = clock.now();
        let mut st = c.prepare(
            "SELECT e.id, s.last_seen, s.conditions_json, s.edge_version,
                    s.guard_state, s.guard_installed, s.guard_mode, s.guard_version,
                    s.guard_checked_at, s.guard_repair_count, s.guard_last_repair_at,
                    s.guard_summary, s.guard_repaired_issues_json, s.guard_failures_json,
                    s.dns_endpoints_json
             FROM edges e LEFT JOIN edge_status s ON s.edge_id = e.id ORDER BY e.id",
        )?;
        let v = st
            .query_map([], |r| {
                let last: Option<String> = r.get(1)?;
                let online = status::online(&hub.live(&r.get::<_, String>(0)?), core_started, now);
                let conditions = r
                    .get::<_, Option<String>>(2)?
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(serde_json::Value::Array(vec![]));
                let edge_version: Option<String> = r.get(3)?;
                let guard = r
                    .get::<_, Option<String>>(4)?
                    .and_then(|st| picket_api::session::GuardState::from_str_opt(&st))
                    .map(|state| {
                        let installed = r.get::<_, Option<i64>>(5).ok().flatten().map(|n| n != 0);
                        let repair_count = r
                            .get::<_, Option<i64>>(9)
                            .ok()
                            .flatten()
                            .and_then(|n| u64::try_from(n).ok());
                        let repaired_issues = r
                            .get::<_, Option<String>>(12)
                            .ok()
                            .flatten()
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_default();
                        let failures = r
                            .get::<_, Option<String>>(13)
                            .ok()
                            .flatten()
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_default();
                        picket_api::session::GuardStatus {
                            state,
                            installed,
                            mode: r.get(6).ok().flatten(),
                            version: r.get(7).ok().flatten(),
                            checked_at: r.get(8).ok().flatten(),
                            summary: r.get(11).ok().flatten(),
                            repair_count,
                            last_repair_at: r.get(10).ok().flatten(),
                            repaired_issues,
                            failures,
                        }
                    });
                let dns_endpoints = r
                    .get::<_, Option<String>>(14)?
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                Ok(StatusSummary {
                    edge: r.get(0)?,
                    last_seen: last,
                    online,
                    conditions,
                    offline_since: None,
                    alert_after_s: 0,
                    edge_version,
                    guard,
                    dns_endpoints,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, CoreError>(v)
    })
    .await
}

/// True when every edge is online with no open condition and no confirmed Guard absence
/// (`/healthz?edges=1`).
pub async fn all_healthy(state: &crate::state::AppState) -> CoreResult<bool> {
    Ok(statuses(state).await?.iter().all(|s| {
        s.online
            && s.conditions.as_array().is_none_or(|a| a.is_empty())
            && s.guard
                .as_ref()
                .is_none_or(|g| g.state != picket_api::session::GuardState::NotInstalled)
    }))
}

/// Reads the request rows of an edge into render inputs (`edge_requests`, storage.md §3).
pub async fn requests(db: &Db, clock: &Arc<Clock>, edge_id: &str) -> CoreResult<render::Requests> {
    let edge = edge_id.to_string();
    let clock = clock.clone();
    db.read(move |c| {
        // Read the list and its id from one snapshot, even while a revoke or ack is committed.
        let tx = c.unchecked_transaction()?;
        let out = load_requests(&tx, &edge, &clock)?;
        tx.commit()?;
        Ok::<_, CoreError>(out)
    })
    .await
}

fn load_requests(c: &rusqlite::Connection, edge: &str, clock: &Clock) -> CoreResult<render::Requests> {
    let mut out = render::Requests::default();
    let mut st = c.prepare(
        "SELECT kind, provider, request_id, version, blake3, downgrade_from FROM edge_requests
         WHERE edge_id = ?1 AND retired_at IS NULL",
    )?;
    let rows = st.query_map([&edge], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
        ))
    })?;
    for row in rows {
        let (kind, provider, id, version, blake3, downgrade_from) = row?;
        match kind.as_str() {
            "flush_dns" => out.flush_dns = Some(id),
            "flush_lookups" => {
                out.flush_lookups.insert(provider, id);
            }
            "install_now" => {
                out.install_now = Some(render::InstallRequest {
                    id,
                    version: version.unwrap_or_default(),
                    blake3: blake3.unwrap_or_default(),
                    downgrade_from,
                })
            }
            "revoked_allows" => {
                let allows = requests::revoke_list(c, edge)?;
                out.revoked_allows = Some(picket_api::edge_config::RevokedAllows { id, allows });
            }
            _ => {}
        }
    }
    out.granted_allows = grants::listed(c, edge, &clock.now_ts())?;
    out.controller_writes = crate::unifi::listed_writes(c, edge, clock.now())?;
    out.controller_refresh = crate::unifi::store::refresh_request(c, edge, clock.now())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let fp = picket_api::ids::fingerprint_spki(b"k");
        assert_eq!(normalize_key(&format!("  {fp}=")).unwrap(), fp);
        assert!(normalize_key("SHA256:short").is_err());
        assert!(normalize_key("nope").is_err());
    }

    #[tokio::test]
    async fn pending_shares_group_ipv6_by_slash_64() {
        // README §2 Bounded (CC10): one host rotating privacy addresses keeps one share of the
        // pending list, so another host's key stays listed.
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();
        let other = picket_api::ids::fingerprint_spki(b"other");
        record_pending(&db, &Arc::default(), &other, Some("192.0.2.1".into()), None)
            .await
            .unwrap();
        for i in 0..(MAX_PENDING as u16 + 8) {
            let fp = picket_api::ids::fingerprint_spki(&i.to_be_bytes());
            let addr = std::net::IpAddr::from([0x2001, 0xdb8, 1, 2, i, 0, 0, 1]).to_string();
            record_pending(&db, &Arc::default(), &fp, Some(addr), None)
                .await
                .unwrap();
        }
        let list = list_pending(&db).await.unwrap();
        let from_host = list
            .iter()
            .filter(|p| p.addr.as_deref().is_some_and(|a| a.starts_with("2001:db8:1:2:")))
            .count();
        assert_eq!(from_host, MAX_PENDING_PER_ADDR);
        assert!(list.iter().any(|p| p.key == other));

        // An address that isn't text stops neither limit.
        db.write(|c| {
            c.execute(
                "UPDATE edge_pending SET addr = CAST(x'ff' AS TEXT) WHERE addr = '192.0.2.1'",
                [],
            )
            .map_err(CoreError::from)
        })
        .await
        .unwrap();
        let fp = picket_api::ids::fingerprint_spki(b"one more");
        record_pending(&db, &Arc::default(), &fp, Some("2001:db8:1:2::1".into()), None)
            .await
            .unwrap();
        let rows: i64 = db
            .read(|c| {
                c.query_row("SELECT count(*) FROM edge_pending", [], |r| r.get(0))
                    .map_err(CoreError::from)
            })
            .await
            .unwrap();
        assert_eq!(usize::try_from(rows).unwrap(), MAX_PENDING_PER_ADDR + 1);
    }
}
