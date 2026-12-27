//! Retention (storage.md §4): an hourly heavy-lane job at P3 that ages data out in small steps.
//!
//! The foundation deletes what it can decide alone: config changes, edge events, provider
//! Blocks, DNSSEC results, temporary-allow history, resolved warnings, feed checks and changes
//! (60 days), cross-check admissions, pending edge keys unseen for 72 hours, then reclaims free
//! pages with `PRAGMA incremental_vacuum` in small steps (never a full `VACUUM`, core.md §3),
//! checkpoints the WAL and runs `ANALYZE` once a day.
//!
//! **Space** (#149): each vacuum step frees up to [`VACUUM_PAGES`] pages, running the pragma to
//! its end, and stops at a reserve of free pages ([`reserve_pages`]), so what a build fills and
//! empties in `core.db` reuses pages instead of growing and shrinking the file every build (its
//! key work is in a file of its own, decision 0060; its blob marks stay here). The reserve is
//! the largest working set of the builds of the last day (the pages their work tables
//! released, [`Retention::note_build_work`]), at least a tenth of the pages in use up to
//! [`RESERVE_FLOOR_MAX_BYTES`], and at most [`RESERVE_MAX_BYTES`]. The pages in use don't change
//! with a vacuum, so a run that stops at the reserve leaves the next run nothing to free. Then a truncating WAL checkpoint that never waits for readers
//! ([`crate::db::Db::checkpoint`]): when it finishes, the WAL file is truncated to zero bytes;
//! a reader on an old snapshot makes it answer busy and leaves the WAL for the next run. Between
//! runs, `journal_size_limit` keeps the WAL at most [`crate::db::DbOptions::wal_keep_bytes`]
//! each time the log starts over. A checkpoint that fails is logged and the run goes on to
//! `ANALYZE`. What the last run reclaimed is logged and kept for inspection
//! ([`Retention::last_maintenance`]) and stored as the `core_db_maintenance{measure}` gauges, in
//! bytes.
//!
//! **Failures**: a table rule or hook that fails is logged and tried again by the next run, and
//! this run goes on. On a full disk no row can be deleted, and the hooks after the table rules
//! are what frees space (query log partitions, downloads, blobs).
//!
//! **Clock gate** (README §2 Clocks): every delete compares against a wall-clock cutoff, so the
//! table rules and hooks run only while the clock is synchronised ([`crate::clock`]) and hasn't just
//! stepped ([`crate::clock::Clock::just_stepped`]); a clock
//! ahead of real time would otherwise delete history irreversibly before NTP corrects it. The
//! vacuum, the checkpoint and `ANALYZE` need no wall time and always run. `ANALYZE` runs when the
//! last one is a day old (monotonic), so a run that replaces another can't skip it. The cutoffs
//! and that day are read from the core's [`crate::clock::Clock`] (tests move it).
//!
//! Later modules add their own data through [`RetentionHook`]s: query-log partitions
//! (`logs::LogRetention`), metrics points (`metrics::MetricsRetention`), closed feed entries,
//! feed runs, raw downloads and deleted feeds' data (`feeds::retention::FeedRetention`), bundle
//! versions and their blobs (`compiler::retention::BundleRetention`), the `bundle_key_hits` of
//! keys no longer in their bundle (`compiler::retention::KeyHitRetention`), published configs
//! and edge boots (`edges::EdgesRetention`), and edge releases no config core may still serve
//! offers (`edges::releases::ReleaseRetention`). Every blob collector takes only blobs nothing
//! names (`blobs::unreferenced`). Verdict-set versions and their blobs
//! (`lookups::verdict_sets::SetRetention`) and lookup verdicts with their tombstones
//! (`lookups::VerdictRetention`) are hooks of the lookups module. Pins don't age: a `have` report
//! ends them (`edges::publish`) and deleting an edge drops them (`config::store`), storage.md §4
//! Pins.
//!
//! **What a hook reaches** (#18). A hook holds everything it reads, given when it is made
//! (`X::new(..)` with those handles; `X::of(state)` takes them from core's state at start): its
//! database, its directory, its module's handles (the edges it keeps heads for, the log store,
//! the key sets...). Each step also gets a [`RetentionCx`], the clock and the settings as the step
//! begins. Nothing else of core's state reaches it, so a hook can be run on just those (a test can
//! make them without starting core), and a new dependency shows in its fields. The job holds the
//! same, and the handles it reports to.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::Clock;
use crate::config::ConfigStore;
use crate::db::Db;
use crate::scheduler::{BoxFuture, HeavyJob, Priority, Step};
use crate::settings::Snapshot;
use crate::state::{AppState, SharedState};

/// Rows deleted per step, so a P0 job can run between steps.
pub const CHUNK: i64 = 5_000;
/// Pages freed per `incremental_vacuum` step.
pub const VACUUM_PAGES: i64 = 2_000;
/// At most this many vacuum steps per run.
const MAX_VACUUM_STEPS: usize = 50;
/// The free space kept for reuse without a build that needed more: a tenth of the pages in use,
/// at most this many bytes ([`reserve_pages`]).
pub const RESERVE_FLOOR_MAX_BYTES: i64 = 64 * 1024 * 1024;
/// The free space kept for reuse is at most this many bytes, whatever the builds needed
/// ([`reserve_pages`]).
pub const RESERVE_MAX_BYTES: i64 = 512 * 1024 * 1024;
/// How long a build's working set counts for the reserve.
pub const BUILD_WORK_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// The most working sets remembered (the oldest go first).
const BUILD_WORK_KEPT: usize = 4096;

/// The free pages a vacuum leaves for reuse in a file holding `used` pages in use (not free) of
/// `page_size` bytes, when the largest build working set of the last day was `build_work` pages:
/// that working set, so the next such build finds its pages free, but at least a tenth of the
/// pages in use up to [`RESERVE_FLOOR_MAX_BYTES`], and at most [`RESERVE_MAX_BYTES`].
pub fn reserve_pages(used: i64, page_size: i64, build_work: i64) -> i64 {
    let page = page_size.max(512);
    let floor = (used.max(0) / 10).min(RESERVE_FLOOR_MAX_BYTES / page);
    floor.max(build_work).min(RESERVE_MAX_BYTES / page)
}

/// What a run's vacuum and checkpoint did to `core.db` (#149).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Maintenance {
    /// Free pages before the first vacuum step.
    pub freelist_before: i64,
    pub pages_freed: i64,
    pub freelist_after: i64,
    /// The free pages kept for reuse ([`reserve_pages`]).
    pub reserve: i64,
    /// The largest build working set of the last day, in pages ([`Retention::note_build_work`]).
    pub build_work: i64,
    /// The pages in use (not free) at the last vacuum step.
    pub used: i64,
    pub page_size: i64,
    pub vacuum_steps: usize,
    pub checkpoint: Option<crate::db::Checkpoint>,
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
}

/// What every retention step reads (#18): the clock and the settings as the step begins. A hook
/// holds everything else it reaches (its databases, directory and module handles), given at
/// start, so its fields are the whole of what it depends on.
#[derive(Clone)]
pub struct RetentionCx {
    pub clock: Arc<Clock>,
    /// The settings when the step began.
    pub settings: Arc<Snapshot>,
}

impl RetentionCx {
    /// Core's own clock, with its current settings.
    pub fn of(state: &AppState) -> Self {
        Self {
            clock: Arc::clone(&state.clock),
            settings: state.settings(),
        }
    }
}

/// What a hook that collects versions edges may still run, and their blobs, reads (#18):
/// `core.db`, the blob files under the data directory, and the edges served (what they run or
/// report keeping stays). `compiler::retention::BundleRetention` and
/// `lookups::verdict_sets::SetRetention` hold one.
#[derive(Clone)]
pub struct Versions {
    pub db: Db,
    pub data_dir: std::path::PathBuf,
    pub edges: crate::edges::Serving,
}

impl Versions {
    /// Core's own.
    pub fn of(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            data_dir: state.data_dir.clone(),
            edges: crate::edges::Serving::of(state),
        }
    }
}

/// A retention hook from another module: one bounded step per call.
pub trait RetentionHook: Send + Sync + 'static {
    fn name(&self) -> &str;
    /// Deletes one chunk of expired data; returns `Step::More` while more remains.
    fn step<'a>(&'a self, cx: &'a RetentionCx) -> BoxFuture<'a, anyhow::Result<Step>>;
}

/// `ANALYZE` runs at most this often.
pub const ANALYZE_EVERY: Duration = Duration::from_secs(24 * 3600);

/// Registered hooks, when `ANALYZE` last ran, and what the last vacuum and checkpoint did.
#[derive(Clone, Default)]
pub struct Retention {
    hooks: Arc<Mutex<Vec<Arc<dyn RetentionHook>>>>,
    last_analyze: Arc<Mutex<Option<tokio::time::Instant>>>,
    last_maintenance: Arc<Mutex<Option<Maintenance>>>,
    /// Finished builds' working sets in pages, with when they finished (the core's clock).
    build_work: Arc<Mutex<VecDeque<(tokio::time::Instant, i64)>>>,
}

impl Retention {
    /// True when no `ANALYZE` ran in this process yet, or the last is [`ANALYZE_EVERY`] old at
    /// `now` (the core's clock).
    fn analyze_due(&self, now: tokio::time::Instant) -> bool {
        self.last_analyze
            .lock()
            .map(|g| g.is_none_or(|t| now.saturating_duration_since(t) >= ANALYZE_EVERY))
            .unwrap_or(true)
    }

    fn analyzed(&self, now: tokio::time::Instant) {
        if let Ok(mut g) = self.last_analyze.lock() {
            *g = Some(now);
        }
    }

    /// Notes a finished build's working set: the `pages` its work tables released at `at` (the
    /// core's clock). The largest of the last [`BUILD_WORK_WINDOW`] sizes the reserve.
    pub fn note_build_work(&self, at: tokio::time::Instant, pages: i64) {
        if pages <= 0 {
            return;
        }
        if let Ok(mut g) = self.build_work.lock() {
            if g.len() >= BUILD_WORK_KEPT {
                g.pop_front();
            }
            g.push_back((at, pages));
        }
    }

    /// The largest build working set noted within [`BUILD_WORK_WINDOW`] before `now`, in pages;
    /// older ones are forgotten.
    pub fn build_work_peak(&self, now: tokio::time::Instant) -> i64 {
        let Ok(mut g) = self.build_work.lock() else {
            return 0;
        };
        while g
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > BUILD_WORK_WINDOW)
        {
            g.pop_front();
        }
        g.iter().map(|(_, p)| *p).max().unwrap_or(0)
    }

    /// What the last finished run's vacuum and checkpoint did to `core.db`.
    pub fn last_maintenance(&self) -> Option<Maintenance> {
        self.last_maintenance.lock().ok().and_then(|g| g.clone())
    }

    pub fn register(&self, hook: Arc<dyn RetentionHook>) {
        if let Ok(mut h) = self.hooks.lock() {
            h.push(hook);
        }
    }

    fn hooks(&self) -> Vec<Arc<dyn RetentionHook>> {
        self.hooks.lock().map(|h| h.clone()).unwrap_or_default()
    }
}

/// One table rule: delete rows of `table` whose `column` is older than the window.
struct Rule {
    table: &'static str,
    /// What System → Queues shows as the job's phase while the rule runs.
    phase: &'static str,
    /// What picks a chunk of rows: `rowid`, or the primary key of a WITHOUT ROWID table as a row
    /// value (`(a, b)`), which has no rowid to chunk by.
    key: &'static str,
    /// SQL condition with `?1` for the cutoff timestamp.
    condition: &'static str,
    window: fn(&crate::settings::Settings) -> Duration,
}

const RULES: &[Rule] = &[
    Rule {
        table: "config_changes",
        phase: "Expire configuration history",
        key: "rowid",
        condition: "at < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    Rule {
        table: "edge_events",
        phase: "Expire edge events",
        key: "rowid",
        condition: "at < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    Rule {
        table: "lookup_blocks",
        phase: "Expire lookup provider blocks",
        key: "rowid",
        condition: "obtained_at < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    Rule {
        table: "dnssec_results",
        phase: "Expire DNSSEC results",
        key: "rowid",
        condition: "at < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    // Temporary-allow history: an allow is over when the edge's log shows it ended, when the edge
    // acknowledged a revoke list holding it (an allow core never heard of too), or past its
    // reported expiry; the window runs from then. With none of these, its last news counts. An
    // allow still on the revoke list stays whatever its expiry (the extension can extend it while
    // core can't see it).
    Rule {
        table: "temp_allows",
        phase: "Expire temporary allow history",
        key: "(edge_id, allow_id)",
        condition: "NOT (revoke_requested_at IS NOT NULL AND revoke_acked_at IS NULL AND ended_at IS NULL)
            AND coalesce(ended_at, revoke_acked_at, expires_at, updated_at, created_at, revoke_requested_at) < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    // Grants of temporary allows: kept as temporary-allow history is, from the grant's expiry
    // (a grant still waiting is never past it while it is listed; grant lifetimes stay separate).
    Rule {
        table: "edge_grants",
        phase: "Expire temporary allow grants",
        key: "(edge_id, grant_id)",
        condition: "expires_at < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    // Hours of records clamped from a later hour, kept as long as that hour's partition, which
    // goes once the whole hour is past the short-term window (`logs::LogRetention`): a retry in
    // between still finds its hour.
    Rule {
        table: "log_clamped",
        phase: "Expire clamped log hours",
        key: "(edge_id, boot, lo)",
        condition: "hour < ?1",
        window: |s| s.retention.short_term.as_duration() + Duration::from_secs(3600),
    },
    Rule {
        table: "warnings",
        phase: "Expire resolved list findings",
        key: "rowid",
        condition: "status = 'resolved' AND last_seen < ?1",
        window: |s| s.retention.short_term.as_duration(),
    },
    Rule {
        table: "feed_provider_checks",
        phase: "Expire feed provider checks",
        key: "rowid",
        condition: "t < ?1",
        window: |s| s.retention.long_term.as_duration(),
    },
    Rule {
        table: "feed_checks",
        phase: "Expire feed checks",
        key: "rowid",
        condition: "t < ?1",
        window: |s| s.retention.long_term.as_duration(),
    },
    Rule {
        table: "feed_changes",
        phase: "Expire feed changes",
        key: "rowid",
        condition: "t_seen < ?1",
        window: |s| s.retention.long_term.as_duration(),
    },
    Rule {
        table: "crosscheck_seen",
        phase: "Expire cross-check history",
        key: "(qname, qtype, \"check\")",
        condition: "at < ?1",
        window: |s| s.crosscheck.dedupe_window.as_duration(),
    },
    // UniFi topology (#729), past the query-log window (at least as long as an alert's device
    // context may still be filled, `unifi::topology::ENRICH_MS`). A MAC keeps its last row
    // before the window (its state at the window's start), its last snapshot (the addresses it
    // held) and its last connected snapshot (the name a history row after it shows), while it is
    // still in use there: it has rows in the window, or it was connected, the site's reads list it (a
    // listed row of `unifi_membership` is left, whose own rule below ends those of a MAC no read lists
    // any more; an invented MAC never has one) and the site's topology is still collected (spans reach
    // into the window; a replaced generation's or an unserved site's never do again). While it has rows in the window it
    // also keeps its last connected row before the window, the place a departure there left
    // (a context in the window shows it). Otherwise those rows go too, the last
    // one only once it is the MAC's only row, so a run that stops between chunks decides the
    // same. The last snapshot of a switch port before the window also stays, for the port's label,
    // while a history row without one needs it: a row on the port before the window, or in it with
    // no snapshot of the port in between, whose MAC may still be shown (it is listed and its site still
    // collected, or it has rows in the window). The check for that last snapshot names its index:
    // the planner may prefer the one on `at`, and read every row before the window each time.
    // Alerts keep their own copy of a context.
    Rule {
        table: "unifi_topology",
        phase: "Expire UniFi topology history",
        key: "rowid",
        condition: "at < ?1 AND (
            EXISTS (SELECT 1 FROM unifi_topology n WHERE n.generation = unifi_topology.generation
              AND n.site_id = unifi_topology.site_id AND n.mac = unifi_topology.mac AND n.at < ?1
              AND (n.at_ms > unifi_topology.at_ms OR (n.at_ms = unifi_topology.at_ms AND n.id > unifi_topology.id))
              AND (unifi_topology.source != 'snapshot'
                OR (n.source = 'snapshot' AND (unifi_topology.kind = 'disconnected' OR n.kind != 'disconnected')) OR NOT (
                EXISTS (SELECT 1 FROM unifi_topology l WHERE l.generation = unifi_topology.generation
                  AND l.site_id = unifi_topology.site_id AND l.mac = unifi_topology.mac AND l.at >= ?1)
                OR (EXISTS (SELECT 1 FROM unifi_topology_spans s WHERE s.generation = unifi_topology.generation
                      AND s.site_id = unifi_topology.site_id AND s.to_at >= ?1)
                  AND (SELECT l.kind FROM unifi_topology l WHERE l.generation = unifi_topology.generation
                      AND l.site_id = unifi_topology.site_id AND l.mac = unifi_topology.mac AND l.at < ?1
                      ORDER BY l.at_ms DESC, l.id DESC LIMIT 1) != 'disconnected'
                  AND EXISTS (SELECT 1 FROM unifi_membership m WHERE m.generation = unifi_topology.generation
                    AND m.site_id = unifi_topology.site_id AND m.mac = unifi_topology.mac AND m.listed = 1)))))
              AND NOT (kind != 'disconnected'
                AND EXISTS (SELECT 1 FROM unifi_topology l WHERE l.generation = unifi_topology.generation
                  AND l.site_id = unifi_topology.site_id AND l.mac = unifi_topology.mac AND l.at >= ?1)
                AND NOT EXISTS (SELECT 1 FROM unifi_topology n WHERE n.generation = unifi_topology.generation
                  AND n.site_id = unifi_topology.site_id AND n.mac = unifi_topology.mac AND n.at < ?1
                  AND n.kind != 'disconnected'
                  AND (n.at_ms > unifi_topology.at_ms OR (n.at_ms = unifi_topology.at_ms AND n.id > unifi_topology.id))))
            OR (NOT EXISTS (SELECT 1 FROM unifi_topology o WHERE o.generation = unifi_topology.generation
                  AND o.site_id = unifi_topology.site_id AND o.mac = unifi_topology.mac AND o.id != unifi_topology.id)
              AND (kind = 'disconnected' OR NOT EXISTS (SELECT 1 FROM unifi_membership m WHERE m.generation = unifi_topology.generation
                    AND m.site_id = unifi_topology.site_id AND m.mac = unifi_topology.mac AND m.listed = 1)
                OR NOT EXISTS (SELECT 1 FROM unifi_topology_spans s
                  WHERE s.generation = unifi_topology.generation AND s.site_id = unifi_topology.site_id AND s.to_at >= ?1))))
          AND NOT (source = 'snapshot' AND switch_mac IS NOT NULL AND port IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM unifi_topology p INDEXED BY unifi_topology_port
              WHERE p.generation = unifi_topology.generation
              AND p.site_id = unifi_topology.site_id AND p.switch_mac = unifi_topology.switch_mac
              AND p.port = unifi_topology.port AND p.source = 'snapshot' AND p.at < ?1
              AND (p.at_ms, p.id) > (unifi_topology.at_ms, unifi_topology.id))
            AND EXISTS (SELECT 1 FROM unifi_topology l WHERE l.generation = unifi_topology.generation
              AND l.site_id = unifi_topology.site_id AND l.switch_mac = unifi_topology.switch_mac
              AND l.port = unifi_topology.port AND l.source != 'snapshot' AND l.port_name IS NULL
              AND (l.at < ?1 OR NOT EXISTS (SELECT 1 FROM unifi_topology p WHERE p.generation = unifi_topology.generation
                AND p.site_id = unifi_topology.site_id AND p.switch_mac = unifi_topology.switch_mac
                AND p.port = unifi_topology.port AND p.source = 'snapshot' AND p.at_ms <= l.at_ms
                AND (p.at_ms, p.id) > (unifi_topology.at_ms, unifi_topology.id)))
              AND ((EXISTS (SELECT 1 FROM unifi_topology_spans s WHERE s.generation = unifi_topology.generation
                    AND s.site_id = unifi_topology.site_id AND s.to_at >= ?1)
                  AND EXISTS (SELECT 1 FROM unifi_membership m WHERE m.generation = unifi_topology.generation
                    AND m.site_id = unifi_topology.site_id AND m.mac = l.mac AND m.listed = 1))
                OR EXISTS (SELECT 1 FROM unifi_topology w WHERE w.generation = unifi_topology.generation
                  AND w.site_id = unifi_topology.site_id AND w.mac = l.mac AND w.at >= ?1))))",
        window: unifi_window,
    },
    // Memberships likewise: each MAC's last row before the window while the reads still list
    // it and its site is still collected, or it has rows in the window.
    Rule {
        table: "unifi_membership",
        phase: "Expire UniFi topology history",
        key: "rowid",
        condition: "at < ?1 AND (
            EXISTS (SELECT 1 FROM unifi_membership n WHERE n.generation = unifi_membership.generation
              AND n.site_id = unifi_membership.site_id AND n.mac = unifi_membership.mac AND n.at < ?1
              AND (n.at_ms > unifi_membership.at_ms OR (n.at_ms = unifi_membership.at_ms AND n.id > unifi_membership.id)))
            OR (NOT EXISTS (SELECT 1 FROM unifi_membership o WHERE o.generation = unifi_membership.generation
                  AND o.site_id = unifi_membership.site_id AND o.mac = unifi_membership.mac AND o.id != unifi_membership.id)
              AND (listed = 0 OR NOT EXISTS (SELECT 1 FROM unifi_topology_spans s
                  WHERE s.generation = unifi_membership.generation AND s.site_id = unifi_membership.site_id
                    AND s.to_at >= ?1))))",
        window: unifi_window,
    },
    Rule {
        table: "unifi_topology_ips",
        phase: "Expire UniFi topology history",
        key: "(topology_id, ip)",
        condition: "?1 IS NOT NULL AND NOT EXISTS (SELECT 1 FROM unifi_topology t WHERE t.id = topology_id)",
        window: unifi_window,
    },
    Rule {
        table: "unifi_topology_spans",
        phase: "Expire UniFi topology history",
        key: "rowid",
        condition: "to_at < ?1",
        window: unifi_window,
    },
    Rule {
        table: "unifi_topology_gaps",
        phase: "Expire UniFi topology history",
        key: "rowid",
        condition: "to_at < ?1",
        window: unifi_window,
    },
    // Unknown keys that stopped trying (the list of waiting keys stays one of live attempts).
    Rule {
        table: "edge_pending",
        phase: "Forget stale pending edges",
        key: "rowid",
        condition: "last_seen < ?1",
        window: |_| PENDING_MAX_AGE,
    },
];

/// The UniFi topology window: the query-log window and an hour (the oldest partition goes whole,
/// so a query up to an hour older can still be opened), but at least as long as an alert's device
/// context may still be filled from the evidence at its record's time.
pub(crate) fn unifi_window(s: &crate::settings::Settings) -> Duration {
    (s.retention.short_term.as_duration() + Duration::from_secs(3600)).max(Duration::from_millis(
        crate::unifi::topology::ENRICH_MS.unsigned_abs(),
    ))
}

/// Pending edge keys not seen for this long are forgotten.
pub const PENDING_MAX_AGE: Duration = Duration::from_secs(72 * 3_600);

enum Task {
    Table(usize),
    Hook(Arc<dyn RetentionHook>),
    Vacuum(usize),
    Checkpoint,
    Analyze,
}

/// One retention run, in steps.
pub struct RetentionJob {
    /// What the run's own steps and its hooks read; the settings are read again at each step.
    cx: RetentionCx,
    db: Db,
    metrics_db: Db,
    config: ConfigStore,
    retention: Retention,
    metrics: Arc<crate::metrics::Metrics>,
    /// The data directory's lock, held while the run may write ([`RetentionJob::of`]).
    lock: Option<Arc<crate::instance::DataDirLock>>,
    tasks: VecDeque<Task>,
    /// `ANALYZE` even when the last one is recent.
    force_analyze: bool,
    /// What this run's vacuum and checkpoint did so far.
    maintenance: Maintenance,
}

impl RetentionJob {
    /// A run: the table rules, the hooks, the vacuum, the checkpoint, then `ANALYZE` when it is
    /// due (a day after the last) or `force_analyze`.
    ///
    /// `db` is `core.db`; `retention` has the hooks and keeps the run's report, which also goes to
    /// `metrics` in `metrics_db`.
    pub fn new(
        db: Db,
        metrics_db: Db,
        clock: Arc<Clock>,
        config: ConfigStore,
        retention: Retention,
        metrics: Arc<crate::metrics::Metrics>,
        force_analyze: bool,
    ) -> Self {
        let mut tasks: VecDeque<Task> = (0..RULES.len()).map(Task::Table).collect();
        for h in retention.hooks() {
            tasks.push_back(Task::Hook(h));
        }
        tasks.push_back(Task::Vacuum(0));
        tasks.push_back(Task::Checkpoint);
        tasks.push_back(Task::Analyze);
        Self {
            cx: RetentionCx {
                clock,
                settings: config.settings(),
            },
            db,
            metrics_db,
            config,
            retention,
            metrics,
            lock: None,
            tasks,
            force_analyze,
            maintenance: Maintenance::default(),
        }
    }

    /// A run over core's own databases, hooks and metrics, holding its data directory's lock.
    pub fn of(state: &AppState, force_analyze: bool) -> Self {
        let mut job = Self::new(
            state.db.clone(),
            state.metrics_db.clone(),
            Arc::clone(&state.clock),
            state.config.clone(),
            state.retention.clone(),
            Arc::clone(&state.metrics),
            force_analyze,
        );
        job.lock = Some(Arc::clone(&state.dir_lock));
        job
    }

    /// The WAL checkpoint (module docs). The WAL's sizes are read on the writer around it: after
    /// is 0 when it finished, since it truncates the WAL.
    async fn checkpoint(&mut self) -> anyhow::Result<()> {
        let cp = self.db.checkpoint().await?;
        let m = &mut self.maintenance;
        m.checkpoint = Some(cp);
        m.wal_bytes_before = cp.wal_bytes_before;
        m.wal_bytes_after = cp.wal_bytes_after;
        Ok(())
    }

    /// The run's maintenance report: logged, kept ([`Retention::last_maintenance`]) and stored as
    /// the `core_db_maintenance{measure}` gauges, in bytes.
    async fn report(&self) {
        let m = &self.maintenance;
        let cp = m.checkpoint.unwrap_or_default();
        tracing::info!(
            freelist_before = m.freelist_before,
            pages_freed = m.pages_freed,
            freelist_after = m.freelist_after,
            reserve = m.reserve,
            build_work = m.build_work,
            vacuum_steps = m.vacuum_steps,
            checkpointed = m.checkpoint.is_some(),
            checkpoint_busy = cp.busy,
            wal_frames = cp.log_frames,
            wal_checkpointed = cp.checkpointed,
            wal_bytes_before = m.wal_bytes_before,
            wal_bytes_after = m.wal_bytes_after,
            "core.db maintenance"
        );
        if let Ok(mut g) = self.retention.last_maintenance.lock() {
            *g = Some(m.clone());
        }
        let pages = |n: i64| n.saturating_mul(m.page_size.max(0)) as f64;
        let l = |measure: &str| crate::metrics::labels("", &[("measure", measure)]);
        let mut gauges = vec![
            (
                "core_db_maintenance".to_string(),
                l("free_before"),
                pages(m.freelist_before),
            ),
            (
                "core_db_maintenance".to_string(),
                l("freed"),
                pages(m.pages_freed),
            ),
            (
                "core_db_maintenance".to_string(),
                l("free_after"),
                pages(m.freelist_after),
            ),
            ("core_db_maintenance".to_string(), l("reserve"), pages(m.reserve)),
            (
                "core_db_maintenance".to_string(),
                l("build_work"),
                pages(m.build_work),
            ),
        ];
        if m.checkpoint.is_some() {
            gauges.push((
                "core_db_maintenance".to_string(),
                l("wal_before"),
                m.wal_bytes_before as f64,
            ));
            gauges.push((
                "core_db_maintenance".to_string(),
                l("wal_after"),
                m.wal_bytes_after as f64,
            ));
        }
        self.metrics
            .gauges(&self.metrics_db, &self.cx.clock, gauges)
            .await;
    }

    /// Drops the deletes of this run (they need a synchronised clock that hasn't just stepped); vacuum and `ANALYZE`
    /// stay.
    fn skip_deletes(&mut self) {
        let before = self.tasks.len();
        self.tasks
            .retain(|t| !matches!(t, Task::Table(_) | Task::Hook(_)));
        tracing::warn!(
            skipped = before - self.tasks.len() + 1,
            "retention deletes wait until the wall clock is synchronised and hasn't stepped for an hour"
        );
    }
}

/// What System → Queues shows while a module's hook runs, by the hook's name.
fn hook_phase(name: &str) -> &'static str {
    match name {
        "metrics" => "Expire chart data",
        "edges" => "Expire old edge configurations and boots",
        "edge_releases" => "Remove old edge releases",
        "feeds" => "Scrub expired feed data",
        "log_partitions" => "Expire query log hours",
        "lookup_verdicts" => "Expire lookup verdicts",
        "verdict_sets" => "Remove old verdict set versions",
        "bundle_key_hits" => "Expire bundle key hits",
        "bundles" => "Remove old bundle versions",
        "alerts" => "Expire resolved alerts",
        "recovery" => "Remove kept earlier instances",
        _ => "Expire stored data",
    }
}

impl HeavyJob for RetentionJob {
    fn phase(&self) -> Option<&str> {
        Some(match self.tasks.front()? {
            Task::Table(i) => RULES[*i].phase,
            Task::Hook(h) => hook_phase(h.name()),
            Task::Vacuum(_) => "Vacuum",
            Task::Checkpoint => "Checkpoint",
            Task::Analyze => "Analyze",
        })
    }
    fn kind(&self) -> &str {
        "retention"
    }

    fn target(&self) -> &str {
        "core"
    }

    fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
        Box::pin(async move {
            let Some(task) = self.tasks.pop_front() else {
                return Ok(Step::Done);
            };
            self.cx.settings = self.config.settings();
            if matches!(task, Task::Table(_) | Task::Hook(_))
                && (!self.cx.clock.synced() || self.cx.clock.just_stepped())
            {
                self.skip_deletes();
                return Ok(if self.tasks.is_empty() {
                    Step::Done
                } else {
                    Step::More
                });
            }
            match task {
                Task::Table(i) => {
                    let rule = &RULES[i];
                    let window = (rule.window)(&self.cx.settings);
                    let cutoff = crate::util::window_start(self.cx.clock.now(), window);
                    let cutoff = crate::util::ts(&cutoff);
                    let sql = format!(
                        "DELETE FROM {t} WHERE {k} IN (SELECT {cols} FROM {t} WHERE {c} LIMIT {CHUNK})",
                        t = rule.table,
                        k = rule.key,
                        cols = rule.key.trim_start_matches('(').trim_end_matches(')'),
                        c = rule.condition
                    );
                    let deleted = self
                        .db
                        .write(move |c| Ok::<_, anyhow::Error>(c.execute(&sql, [cutoff])?))
                        .await;
                    match deleted {
                        Ok(n) => {
                            // Tables whose final row per MAC can only be removed once earlier
                            // rows are gone need another step whenever anything was deleted, even
                            // below `CHUNK`, so a departed device's closing row does not wait for
                            // the next hourly run.
                            let drain_dependents =
                                n > 0 && matches!(rule.table, "unifi_topology" | "unifi_membership");
                            if crate::util::sat_i64(n) >= CHUNK || drain_dependents {
                                self.tasks.push_front(Task::Table(i)); // more to delete
                            }
                        }
                        // The later tasks still run: on a full disk they free the space that
                        // this delete needs.
                        Err(e) => {
                            tracing::warn!(table = rule.table, error = %format!("{e:#}"), "retention table rule failed")
                        }
                    }
                }
                Task::Hook(h) => match h.step(&self.cx).await {
                    Ok(Step::More) => self.tasks.push_front(Task::Hook(h)),
                    Ok(Step::Done) => {}
                    Err(e) => {
                        tracing::warn!(hook = h.name(), error = %format!("{e:#}"), "retention hook failed")
                    }
                },
                Task::Vacuum(n) => {
                    // Down to the reserve, at most VACUUM_PAGES this step.
                    let build_work = self.retention.build_work_peak(self.cx.clock.instant());
                    let (before, freed, reserve, used, page_size): (i64, i64, i64, i64, i64) = self
                        .db
                        .write(move |c| {
                            let q = |sql: &str| c.query_row(sql, [], |r| r.get::<_, i64>(0));
                            let free = q("PRAGMA freelist_count")?;
                            let page_size = q("PRAGMA page_size")?;
                            let used = q("PRAGMA page_count")? - free;
                            let reserve = reserve_pages(used, page_size, build_work);
                            let freed =
                                crate::db::incremental_vacuum(c, (free - reserve).clamp(0, VACUUM_PAGES))?;
                            Ok::<_, anyhow::Error>((free, freed, reserve, used, page_size))
                        })
                        .await?;
                    let m = &mut self.maintenance;
                    if n == 0 {
                        m.freelist_before = before;
                    }
                    m.pages_freed += freed;
                    m.freelist_after = before - freed;
                    m.reserve = reserve;
                    m.build_work = build_work;
                    m.used = used;
                    m.page_size = page_size;
                    m.vacuum_steps = n + 1;
                    if freed > 0 && m.freelist_after > reserve && n + 1 < MAX_VACUUM_STEPS {
                        self.tasks.push_front(Task::Vacuum(n + 1));
                    }
                }
                Task::Checkpoint => {
                    // A failed checkpoint is tried again next run; ANALYZE still runs.
                    if let Err(e) = self.checkpoint().await {
                        tracing::warn!(error = %format!("{e:#}"), "core.db checkpoint failed");
                    }
                    self.report().await;
                }
                Task::Analyze => {
                    let now = self.cx.clock.instant();
                    if self.force_analyze || self.retention.analyze_due(now) {
                        self.db
                            .write(|c| Ok::<_, anyhow::Error>(c.execute_batch("ANALYZE;")?))
                            .await?;
                        self.retention.analyzed(now);
                    }
                }
            }
            Ok(if self.tasks.is_empty() {
                Step::Done
            } else {
                Step::More
            })
        })
    }
}

/// Schedules the hourly run (first a few minutes after start); each run decides itself whether
/// `ANALYZE` is due, so a run that replaces a queued one never drops it.
pub fn schedule(state: SharedState) -> tokio::task::JoinHandle<()> {
    let st = state.clone();
    state.scheduler.every(
        Duration::from_secs(300),
        Duration::from_secs(3600),
        state.shutdown.clone(),
        move |heavy| {
            heavy.submit(Priority::P3, Box::new(RetentionJob::of(&st, false)));
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unifi::topology::{Facts, context_at, store_batch};
    use picket_api::unifi::{Topology, TopologyEvent, TopologyKind, TopologySource, Uplink};

    /// #149: the reserve is the builds' working set between a floor (a tenth of the pages in
    /// use, at most 64 MiB) and a cap (512 MiB).
    #[test]
    fn the_reserve_is_the_working_set_between_a_floor_and_a_cap() {
        let mib = |n: i64| n * 1024 * 1024 / 4096;
        assert_eq!(reserve_pages(1000, 4096, 0), 100, "a tenth of the pages in use");
        assert_eq!(reserve_pages(mib(10_000), 4096, 0), mib(64), "the floor's bound");
        assert_eq!(
            reserve_pages(mib(626), 4096, mib(208)),
            mib(208),
            "#149's instance"
        );
        assert_eq!(reserve_pages(mib(626), 4096, 10), mib(626) / 10);
        assert_eq!(reserve_pages(mib(626), 4096, mib(4096)), mib(512), "the cap");
    }

    /// A working set counts for a day, the largest of them decides, and none is noted for a
    /// build that released nothing.
    #[test]
    fn a_working_set_counts_for_a_day() {
        let r = Retention::default();
        let t0 = tokio::time::Instant::now();
        assert_eq!(r.build_work_peak(t0), 0);
        r.note_build_work(t0, 500);
        r.note_build_work(t0 + Duration::from_secs(3600), 200);
        r.note_build_work(t0 + Duration::from_secs(7200), 0);
        assert_eq!(r.build_work_peak(t0 + Duration::from_secs(7200)), 500);
        assert_eq!(
            r.build_work_peak(t0 + BUILD_WORK_WINDOW + Duration::from_secs(1)),
            200,
            "the first is a day old"
        );
        assert_eq!(r.build_work_peak(t0 + 2 * BUILD_WORK_WINDOW), 0);
    }

    /// Runs every rule on `table` to its end with `cutoff`, as a run does.
    fn run_rules(c: &rusqlite::Connection, table: &str, cutoff: &str) {
        run_rules_in(c, table, cutoff, CHUNK);
    }

    /// [`run_rules`] with at most `chunk` rows a statement.
    fn run_rules_in(c: &rusqlite::Connection, table: &str, cutoff: &str, chunk: i64) {
        for rule in RULES.iter().filter(|r| r.table == table) {
            let sql = format!(
                "DELETE FROM {t} WHERE {k} IN (SELECT {cols} FROM {t} WHERE {c} LIMIT {chunk})",
                t = rule.table,
                k = rule.key,
                cols = rule.key.trim_start_matches('(').trim_end_matches(')'),
                c = rule.condition
            );
            while c.execute(&sql, [cutoff]).unwrap() > 0 {}
        }
    }

    /// A read at `at_ms` of generation `g1`'s site `s1` that lists `mac`, or no longer does.
    fn listed(c: &rusqlite::Connection, mac: &str, at_ms: i64, listed: bool) {
        c.execute(
            "INSERT INTO unifi_membership(generation, site_id, mac, at_ms, at, read_id, objects, listed)
             VALUES ('g1', 's1', ?1, ?2, ?3, 'r', '', ?4)",
            rusqlite::params![mac, at_ms, hour(0), listed],
        )
        .unwrap();
    }

    /// UniFi topology past the query-log window goes, except each MAC's state at the window's
    /// start; the addresses of deleted rows, and spans and gaps that ended before it, go too.
    #[test]
    fn topology_keeps_the_state_at_the_window_start() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let ins = |id: i64, mac: &str, at: &str, at_ms: i64| {
            c.execute(
                "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, clock_ahead, received_at)
                 VALUES (?1, 'g1', 's1', ?2, ?3, ?4, ?5, 'observed', 'snapshot', 0, 0, ?4)",
                rusqlite::params![id, format!("k{id}"), at_ms, at, mac],
            )
            .unwrap();
            c.execute(
                "INSERT INTO unifi_topology_ips(topology_id, ip) VALUES (?1, '10.0.0.1')",
                [id],
            )
            .unwrap();
        };
        ins(1, "aa", "2026-12-01T00:00:00Z", 1);
        ins(2, "aa", "2026-12-02T00:00:00Z", 2); // aa's state at the cutoff
        ins(3, "aa", "2026-12-05T00:00:00Z", 3);
        ins(4, "bb", "2026-12-01T00:00:00Z", 1); // bb's only row: its state
        listed(&c, "bb", 1, true);
        c.execute_batch(
            "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at) VALUES ('g1', 's1', 'history', 0, 1, '2026-12-01T00:00:00Z'), ('g1', 's1', 'history', 2, 3, '2026-12-05T00:00:00Z');
             INSERT INTO unifi_topology_gaps(generation, site_id, from_ms, to_ms, to_at, reason) VALUES ('g1', 's1', 0, 1, '2026-12-01T00:00:00Z', 'truncated');",
        )
        .unwrap();
        let cutoff = "2026-12-03T00:00:00Z";
        for t in [
            "unifi_topology",
            "unifi_topology_ips",
            "unifi_topology_spans",
            "unifi_topology_gaps",
        ] {
            run_rules(&c, t, cutoff);
        }
        let ids: Vec<i64> = c
            .prepare("SELECT id FROM unifi_topology ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(ids, [2, 3, 4]);
        let ips: i64 = c
            .query_row("SELECT count(*) FROM unifi_topology_ips", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ips, 3);
        let spans: i64 = c
            .query_row("SELECT count(*) FROM unifi_topology_spans", [], |r| r.get(0))
            .unwrap();
        assert_eq!(spans, 1);
        let gaps: i64 = c
            .query_row("SELECT count(*) FROM unifi_topology_gaps", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gaps, 0);
    }

    /// Past the window a MAC keeps its state at the window's start, and its last snapshot, only
    /// while it is still in use there: a departed MAC, a replaced generation and a MAC the reads
    /// stopped listing leave nothing, a stable connected client stays.
    #[test]
    fn topology_and_membership_expire_what_is_no_longer_in_use() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let topo = |id: i64, g: &str, mac: &str, at: &str, kind: &str, source: &str| {
            c.execute(
                "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, clock_ahead, received_at)
                 VALUES (?1, ?2, 's1', ?3, ?1, ?4, ?5, ?6, ?7, 0, 0, ?4)",
                rusqlite::params![id, g, format!("k{id}"), at, mac, kind, source],
            )
            .unwrap();
            if kind != "disconnected" && source == "snapshot" {
                c.execute(
                    "INSERT INTO unifi_topology_ips(topology_id, ip) VALUES (?1, '10.0.0.1')",
                    [id],
                )
                .unwrap();
            }
        };
        let (old, before, after) = (
            "2026-12-01T00:00:00Z",
            "2026-12-02T00:00:00Z",
            "2026-12-04T00:00:00Z",
        );
        // Stable: connected since long before the window.
        topo(10, "g1", "st", old, "observed", "snapshot");
        // Departed before the window, never back.
        topo(20, "g1", "dp", old, "observed", "snapshot");
        topo(21, "g1", "dp", before, "disconnected", "snapshot");
        // Departed, back in the window: its departure is its state at the window's start, and
        // the place it left (a context between the window's start and its return shows it) stays.
        topo(30, "g1", "rt", old, "observed", "snapshot");
        // Likewise, after an earlier place: only the place it left stays.
        topo(33, "g1", "r2", "2026-11-30T00:00:00Z", "connected", "history");
        topo(34, "g1", "r2", old, "connected", "history");
        topo(35, "g1", "r2", before, "disconnected", "snapshot");
        topo(36, "g1", "r2", after, "connected", "history");
        topo(31, "g1", "rt", before, "disconnected", "snapshot");
        topo(32, "g1", "rt", after, "connected", "history");
        // Roamed after its snapshot: the snapshot keeps its address.
        topo(40, "g1", "rm", old, "observed", "snapshot");
        topo(41, "g1", "rm", before, "roamed", "history");
        // A replaced generation, collected until before the window.
        topo(50, "g0", "og", old, "observed", "snapshot");
        let member = |id: i64, g: &str, mac: &str, at: &str, listed: bool| {
            c.execute(
                "INSERT INTO unifi_membership(id, generation, site_id, mac, at_ms, at, read_id, objects, icon, listed)
                 VALUES (?1, ?2, 's1', ?3, ?1, ?4, 'r', '', NULL, ?5)",
                rusqlite::params![id, g, mac, at, listed],
            )
            .unwrap();
        };
        member(10, "g1", "st", old, true);
        member(20, "g1", "dp", old, true);
        member(21, "g1", "dp", before, false);
        member(30, "g1", "rt", old, true);
        member(31, "g1", "rt", before, false);
        member(32, "g1", "rt", after, true);
        member(40, "g1", "rm", old, true);
        member(50, "g0", "og", old, true);
        // No read ever listed them, though topology reports say that they are there.
        topo(60, "g1", "x1", old, "observed", "snapshot");
        topo(61, "g1", "x1", before, "roamed", "history");
        topo(62, "g1", "x2", old, "connected", "history");
        c.execute_batch(
            "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at) VALUES
               ('g1', 's1', 'snapshot', 0, 5, '2026-12-05T00:00:00Z'), ('g0', 's1', 'snapshot', 0, 1, '2026-12-01T00:00:00Z');",
        )
        .unwrap();
        let cutoff = "2026-12-03T00:00:00Z";
        for t in [
            "unifi_topology",
            "unifi_membership",
            "unifi_topology_ips",
            "unifi_topology_spans",
        ] {
            run_rules(&c, t, cutoff);
        }
        let ids = |sql: &str| -> Vec<i64> {
            c.prepare(sql)
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(
            ids("SELECT id FROM unifi_topology ORDER BY id"),
            [10, 30, 31, 32, 34, 35, 36, 40, 41]
        );
        assert_eq!(
            ids("SELECT topology_id FROM unifi_topology_ips ORDER BY 1"),
            [10, 30, 40]
        );
        assert_eq!(
            ids("SELECT id FROM unifi_membership ORDER BY id"),
            [10, 31, 32, 40]
        );

        // Once the generation's collection stops reaching into the window, the rest goes too.
        c.execute("DELETE FROM unifi_topology_spans", []).unwrap();
        let later = "2026-12-06T00:00:00Z";
        for t in ["unifi_topology", "unifi_membership", "unifi_topology_ips"] {
            run_rules(&c, t, later);
        }
        assert!(ids("SELECT id FROM unifi_topology").is_empty());
        assert!(ids("SELECT topology_id FROM unifi_topology_ips").is_empty());
        assert!(ids("SELECT id FROM unifi_membership").is_empty());
    }

    /// The topology outlasts a short query-log window while an alert's context may still be
    /// filled from it.
    #[test]
    fn topology_window_covers_alert_enrichment() {
        let mut s = crate::settings::Settings::default();
        s.retention.short_term = picket_api::DurationStr::hours(1);
        assert_eq!(
            unifi_window(&s),
            Duration::from_millis(crate::unifi::topology::ENRICH_MS.unsigned_abs())
        );
        s.retention.short_term = picket_api::DurationStr::hours(72);
        assert_eq!(unifi_window(&s), Duration::from_secs(73 * 3600));
    }

    /// Pruning preserves the latest pre-cutoff port-label snapshot needed by a later non-snapshot
    /// row on that port even after the device that carried it moved elsewhere, and removes it once
    /// superseded or once no dependent non-snapshot row remains.
    #[test]
    fn topology_pruning_keeps_needed_port_label_snapshot() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let (older, old, before, after) = (
            "2026-12-01T00:00:00Z",
            "2026-12-01T12:00:00Z",
            "2026-12-02T00:00:00Z",
            "2026-12-04T00:00:00Z",
        );
        // Superseded pre-cutoff snapshot on (sw1, port 7).
        c.execute(
            "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, switch_mac, port, port_name, clock_ahead, received_at)
             VALUES (1, 'g1', 's1', 'k1', 1, ?1, 'aa', 'observed', 'snapshot', 0, 'sw1', 7, 'Old Label', 0, ?1)",
            [older],
        )
        .unwrap();
        // Latest pre-cutoff snapshot on (sw1, port 7) by MAC `aa`.
        c.execute(
            "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, switch_mac, port, port_name, clock_ahead, received_at)
             VALUES (2, 'g1', 's1', 'k2', 2, ?1, 'aa', 'observed', 'snapshot', 0, 'sw1', 7, 'Office Jack', 0, ?1)",
            [old],
        )
        .unwrap();
        // MAC `aa` then moved off that port before cutoff.
        c.execute(
            "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, ap_mac, clock_ahead, received_at)
             VALUES (3, 'g1', 's1', 'k3', 3, ?1, 'aa', 'observed', 'snapshot', 0, 'ap1', 0, ?1)",
            [before],
        )
        .unwrap();
        // MAC `bb` has an in-window history row on (sw1, port 7) that needs the label from row 2.
        c.execute(
            "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, switch_mac, port, clock_ahead, received_at)
             VALUES (4, 'g1', 's1', 'k4', 4, ?1, 'bb', 'connected', 'history', 0, 'sw1', 7, 0, ?1)",
            [after],
        )
        .unwrap();

        run_rules(&c, "unifi_topology", "2026-12-03T00:00:00Z");
        let ids: Vec<i64> = c
            .prepare("SELECT id FROM unifi_topology ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            ids,
            [2, 3, 4],
            "row 1 is superseded, row 2 is kept for (sw1, port 7)'s label, row 3 stays as aa's latest state, row 4 is in window"
        );

        // Once the in-window row on (sw1, port 7) ages past cutoff with no active span, row 2 goes too.
        run_rules(&c, "unifi_topology", "2026-12-05T00:00:00Z");
        let remaining: i64 = c
            .query_row("SELECT count(*) FROM unifi_topology", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 0);
    }

    const HOUR_MS: i64 = 3_600_000;
    const T0: i64 = 1_780_000_000_000;
    const MAC: &str = "aa:00:00:00:00:01";
    const OTHER: &str = "aa:00:00:00:00:02";

    fn hour(h: i64) -> String {
        crate::util::ts(&jiff::Timestamp::from_millisecond(T0 + h * HOUR_MS).unwrap())
    }

    fn wifi() -> Uplink {
        Uplink {
            ap_mac: Some("dd:00:00:00:00:11".into()),
            ..Default::default()
        }
    }

    fn port(number: u16, label: Option<&str>) -> Uplink {
        Uplink {
            switch_mac: Some("dd:00:00:00:00:01".into()),
            port: Some(number),
            port_name: label.map(str::to_owned),
            ..Default::default()
        }
    }

    /// `mac` as a read at hour `h` found it.
    fn snapshot(h: i64, mac: &str, name: Option<&str>, uplink: Uplink) -> TopologyEvent {
        TopologyEvent {
            kind: TopologyKind::Observed,
            source: TopologySource::Snapshot,
            name: name.map(str::to_owned),
            ..joined(h, mac, uplink)
        }
    }

    /// `mac` connecting at hour `h`, from the controller's history, which gives no name or label.
    fn joined(h: i64, mac: &str, uplink: Uplink) -> TopologyEvent {
        TopologyEvent {
            key: format!("{h}:{mac}"),
            at_ms: T0 + h * HOUR_MS,
            mac: mac.into(),
            kind: TopologyKind::Connected,
            source: TopologySource::History,
            uplink,
            network: Some("n1".into()),
            ..Default::default()
        }
    }

    fn left(h: i64, mac: &str, source: TopologySource) -> TopologyEvent {
        TopologyEvent {
            kind: TopologyKind::Disconnected,
            source,
            network: None,
            ..joined(h, mac, Uplink::default())
        }
    }

    /// A database with `events`, stored as a controller's reads are.
    fn topology_of(events: impl IntoIterator<Item = TopologyEvent>) -> rusqlite::Connection {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        c.execute(
            "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
             VALUES ('e1', 'a1', 'g1', 's1', ?1, '{}')",
            [hour(0)],
        )
        .unwrap();
        for e in events {
            let batch = Topology {
                batch_id: e.key.clone(),
                generation: "g1".into(),
                site: "s1".into(),
                events: vec![e],
                ..Default::default()
            };
            assert_eq!(store_batch(&c, &batch, T0 + 30 * HOUR_MS).unwrap().duplicates, 0);
        }
        c
    }

    /// The name and port label a query of [`MAC`] at hour `h` shows.
    fn shown(c: &rusqlite::Connection, h: i64) -> (Option<String>, Option<String>) {
        let query = Facts::of(&crate::logs::record::Rec {
            edge: "e1".into(),
            ts: hour(h),
            mac: Some(MAC.into()),
            assignment: Some("a1".into()),
            ..Default::default()
        });
        let ctx = context_at(c, &query, "").unwrap();
        (ctx.name, ctx.port_name)
    }

    fn topology_rows(c: &rusqlite::Connection) -> i64 {
        c.query_row("SELECT count(*) FROM unifi_topology", [], |r| r.get(0))
            .unwrap()
    }

    /// Pruning doesn't change what a query in the window shows of a device whose last row before
    /// the window is from the controller's history: its name (the last connected snapshot's before
    /// that row, or none when that one cleared it) and its port's label (the last snapshot's of
    /// the port before the query).
    #[test]
    fn topology_pruning_keeps_the_name_and_label_of_a_history_row() {
        let (snap, hist) = (TopologySource::Snapshot, TopologySource::History);
        // Each: what came before the window, and the name and label a query in it shows.
        let cases = [
            (
                "a snapshot disconnect",
                vec![
                    snapshot(1, MAC, Some("laptop"), wifi()),
                    left(3, MAC, snap),
                    joined(5, MAC, wifi()),
                ],
                Some("laptop"),
                None,
            ),
            (
                "a history disconnect",
                vec![
                    snapshot(1, MAC, Some("laptop"), wifi()),
                    left(3, MAC, hist),
                    joined(5, MAC, wifi()),
                ],
                Some("laptop"),
                None,
            ),
            (
                "a rename before the window",
                vec![
                    snapshot(1, MAC, Some("old"), wifi()),
                    snapshot(2, MAC, Some("laptop"), wifi()),
                    left(3, MAC, snap),
                    joined(5, MAC, wifi()),
                ],
                Some("laptop"),
                None,
            ),
            (
                // The first row stays for the label of the other device's port, so the third,
                // which cleared the name, has to stay too.
                "a cleared name",
                vec![
                    snapshot(1, MAC, Some("old"), port(7, Some("Desk"))),
                    joined(2, OTHER, port(7, None)),
                    snapshot(3, MAC, None, wifi()),
                    left(4, MAC, snap),
                    joined(5, MAC, wifi()),
                    joined(12, OTHER, wifi()),
                ],
                None,
                None,
            ),
            (
                "a later label",
                vec![
                    snapshot(1, OTHER, None, port(7, Some("Desk"))),
                    joined(2, MAC, port(7, None)),
                    snapshot(3, OTHER, None, port(7, Some("Lab"))),
                    left(4, OTHER, snap),
                ],
                None,
                Some("Lab"),
            ),
            (
                "a cleared label",
                vec![
                    snapshot(1, OTHER, None, port(7, Some("Desk"))),
                    joined(2, MAC, port(7, None)),
                    snapshot(3, OTHER, None, port(7, None)),
                    left(4, OTHER, snap),
                ],
                None,
                None,
            ),
        ];
        for (chunk, (case, events, name, label)) in
            [1, 500].into_iter().flat_map(|n| cases.clone().map(|c| (n, c)))
        {
            let in_window = snapshot(20, MAC, Some("renamed"), port(7, Some("New")));
            let c = topology_of(events.into_iter().chain([in_window]));
            let want = (name.map(str::to_owned), label.map(str::to_owned));
            let later = (Some("renamed".to_owned()), Some("New".to_owned()));
            assert_eq!(shown(&c, 15), want, "{case}, before pruning");
            for _ in 0..2 {
                run_rules_in(&c, "unifi_topology", &hour(10), chunk);
                assert_eq!(shown(&c, 15), want, "{case}, after pruning by {chunk}");
                assert_eq!(shown(&c, 25), later, "{case}, after pruning by {chunk}");
            }
            // Nothing in the window any more, and the site no longer read: every row goes.
            run_rules_in(&c, "unifi_topology", &hour(40), chunk);
            assert_eq!(topology_rows(&c), 0, "{case}");
        }
    }

    /// The label also stays for a device that is still connected but has no row in the window, while
    /// its site is read.
    #[test]
    fn topology_pruning_keeps_the_label_of_a_device_that_stays_connected() {
        let c = topology_of([
            snapshot(1, OTHER, None, port(7, Some("Desk"))),
            left(2, OTHER, TopologySource::Snapshot),
            joined(3, MAC, port(7, None)),
        ]);
        c.execute(
            "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at)
             VALUES ('g1', 's1', 'snapshot', ?1, ?2, ?3)",
            rusqlite::params![T0, T0 + 20 * HOUR_MS, hour(20)],
        )
        .unwrap();
        listed(&c, MAC, T0, true);
        run_rules(&c, "unifi_topology", &hour(10));
        assert_eq!(shown(&c, 15), (None, Some("Desk".into())));
        run_rules(&c, "unifi_topology", &hour(40));
        assert_eq!(topology_rows(&c), 0);
    }

    /// A device that stayed in one place and leaves the reads in the window keeps its place for the queries
    /// it made before, also while no topology report has told of its departure. It goes with the window.
    #[test]
    fn a_device_the_reads_no_longer_list_keeps_its_place_through_the_window() {
        let c = topology_of([snapshot(1, MAC, Some("laptop"), wifi())]);
        c.execute(
            "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at)
             VALUES ('g1', 's1', 'snapshot', ?1, ?2, ?3)",
            rusqlite::params![T0, T0 + 60 * HOUR_MS, hour(60)],
        )
        .unwrap();
        c.execute(
            "INSERT INTO unifi_membership(generation, site_id, mac, at_ms, at, read_id, objects, listed)
             VALUES ('g1', 's1', ?1, ?2, ?3, 'r1', '', 1), ('g1', 's1', ?1, ?4, ?5, 'r2', '', 0)",
            rusqlite::params![MAC, T0, hour(0), T0 + 20 * HOUR_MS, hour(20)],
        )
        .unwrap();
        for (window, rows) in [(10, 1), (40, 0)] {
            // The second run sees what the first left of the memberships.
            for table in ["unifi_topology", "unifi_membership", "unifi_topology"] {
                run_rules(&c, table, &hour(window));
            }
            assert_eq!(topology_rows(&c), rows, "window from hour {window}");
        }
    }

    /// Rows that only keep each other go once their site is no longer read, or where its reads list neither
    /// device: a snapshot stays for the
    /// label a history row shows, and the last row of a MAC goes only as its only one.
    #[test]
    fn topology_rows_that_need_only_each_other_expire() {
        for (case, events) in [
            (
                "a device on the port it had before",
                vec![
                    snapshot(1, MAC, None, port(7, Some("Desk"))),
                    left(2, MAC, TopologySource::Snapshot),
                    joined(3, MAC, port(7, None)),
                ],
            ),
            (
                "two devices that swapped ports",
                vec![
                    snapshot(1, OTHER, None, port(8, Some("Lab"))),
                    joined(2, OTHER, port(7, None)),
                    snapshot(3, MAC, None, port(7, Some("Desk"))),
                    joined(4, MAC, port(8, None)),
                ],
            ),
        ] {
            for still_read in [false, true] {
                let c = topology_of(events.clone());
                if still_read {
                    // Its reads go on, and list neither device.
                    c.execute(
                        "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at)
                         VALUES ('g1', 's1', 'snapshot', ?1, ?2, ?3)",
                        rusqlite::params![T0, T0 + 20 * HOUR_MS, hour(20)],
                    )
                    .unwrap();
                }
                run_rules(&c, "unifi_topology", &hour(10));
                assert_eq!(topology_rows(&c), 0, "{case}, still read: {still_read}");
            }
        }
    }

    /// A single retention run removes both wireless and wired departed devices' earlier rows,
    /// their IP rows, and their final `disconnected` / unlisted closing rows without needing a
    /// second hourly run, even while the site's snapshot span stays active.
    #[tokio::test]
    async fn departed_device_final_row_is_removed_in_a_single_retention_run() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(crate::db::DbOptions::core(dir.path())).unwrap();
        let metrics_db = crate::db::Db::open(crate::db::DbOptions::metrics(dir.path())).unwrap();
        db.write(|c| crate::db::schema::create(c, &crate::db::schema::CORE))
            .await
            .unwrap();
        metrics_db
            .write(|c| crate::db::schema::create(c, &crate::db::schema::METRICS))
            .await
            .unwrap();
        let now = jiff::Timestamp::from_second(1_796_500_000).unwrap();
        let time = crate::clock::ManualTime::starting_at(now);
        let clock = Arc::new(crate::clock::Clock::with_time(Some(time)));
        clock.pin(true);
        let settings = db.read(crate::settings::load).await.unwrap();
        let config = crate::config::ConfigStore::with_modules(
            db.clone(),
            None,
            settings,
            Default::default(),
            clock.clone(),
        );
        let old = crate::util::ts(&(now - jiff::SignedDuration::from_hours(120)));
        let before = crate::util::ts(&(now - jiff::SignedDuration::from_hours(100)));
        let active = crate::util::ts(&(now - jiff::SignedDuration::from_hours(1)));
        db.write(move |c| {
            c.execute(
                "INSERT INTO unifi_topology(id, generation, site_id, event_key, at_ms, at, mac, kind, source, device, switch_mac, port, port_name, clock_ahead, received_at)
                 VALUES (1, 'g1', 's1', 'k1', 1, ?1, 'dp', 'observed', 'snapshot', 0, NULL, NULL, NULL, 0, ?1),
                        (2, 'g1', 's1', 'k2', 2, ?2, 'dp', 'disconnected', 'snapshot', 0, NULL, NULL, NULL, 0, ?2),
                        (3, 'g1', 's1', 'k3', 3, ?1, 'dp-wired', 'observed', 'snapshot', 0, 'sw1', 7, 'Office Jack', 0, ?1),
                        (4, 'g1', 's1', 'k4', 4, ?2, 'dp-wired', 'disconnected', 'snapshot', 0, NULL, NULL, NULL, 0, ?2)",
                rusqlite::params![old, before],
            )?;
            c.execute(
                "INSERT INTO unifi_topology_ips(topology_id, ip) VALUES (3, '192.0.2.7')",
                [],
            )?;
            c.execute(
                "INSERT INTO unifi_membership(id, generation, site_id, mac, at_ms, at, read_id, objects, icon, listed)
                 VALUES (1, 'g1', 's1', 'dp', 1, ?1, 'r1', 'g-kids', NULL, 1),
                        (2, 'g1', 's1', 'dp', 2, ?2, 'r2', '', NULL, 0),
                        (3, 'g1', 's1', 'dp-wired', 3, ?1, 'r1', 'g-kids', NULL, 1),
                        (4, 'g1', 's1', 'dp-wired', 4, ?2, 'r2', '', NULL, 0)",
                rusqlite::params![old, before],
            )?;
            c.execute(
                "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at)
                 VALUES ('g1', 's1', 'snapshot', 0, 10, ?1)",
                [active],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        let mut job = RetentionJob::new(
            db.clone(),
            metrics_db,
            clock,
            config,
            Retention::default(),
            Arc::new(crate::metrics::Metrics::default()),
            false,
        );
        while matches!(job.step().await.unwrap(), crate::scheduler::Step::More) {}

        let (topo_left, ips_left, mem_left): (i64, i64, i64) = db
            .read(|c| {
                Ok::<_, anyhow::Error>((
                    c.query_row("SELECT count(*) FROM unifi_topology", [], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM unifi_topology_ips", [], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM unifi_membership", [], |r| r.get(0))?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(
            topo_left, 0,
            "departed final topology rows (wireless and wired) removed in one run"
        );
        assert_eq!(ips_left, 0, "departed wired IP rows removed in one run");
        assert_eq!(mem_left, 0, "unlisted final membership rows removed in one run");
    }

    struct CountingHook(std::sync::atomic::AtomicUsize);

    impl RetentionHook for CountingHook {
        fn name(&self) -> &str {
            "counting"
        }
        fn step<'a>(&'a self, _: &'a RetentionCx) -> BoxFuture<'a, anyhow::Result<Step>> {
            Box::pin(async move {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Step::Done)
            })
        }
    }

    /// A table whose rows can't be deleted (a full disk, a damaged table) doesn't keep the run
    /// from the later table rules and the hooks, which free the disk.
    #[tokio::test]
    async fn a_failing_table_rule_does_not_end_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(crate::db::DbOptions::core(dir.path())).unwrap();
        let metrics_db = crate::db::Db::open(crate::db::DbOptions::metrics(dir.path())).unwrap();
        db.write(|c| crate::db::schema::create(c, &crate::db::schema::CORE))
            .await
            .unwrap();
        metrics_db
            .write(|c| crate::db::schema::create(c, &crate::db::schema::METRICS))
            .await
            .unwrap();
        let now = jiff::Timestamp::from_second(1_796_500_000).unwrap();
        let time = crate::clock::ManualTime::starting_at(now);
        let clock = Arc::new(crate::clock::Clock::with_time(Some(time)));
        clock.pin(true);
        let settings = db.read(crate::settings::load).await.unwrap();
        let config = crate::config::ConfigStore::with_modules(
            db.clone(),
            None,
            settings,
            Default::default(),
            clock.clone(),
        );
        let old = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * 400)));
        db.write(move |c| {
            c.execute(
                "INSERT INTO config_changes(at, entity, entity_id, diff_json) VALUES (?1, 'x', 'x', '{}')",
                [&old],
            )?;
            c.execute(
                "INSERT INTO edge_pending(key_sha256, addr, first_seen, last_seen)
                 VALUES ('SHA256:expired', NULL, ?1, ?1)",
                [&old],
            )?;
            c.execute_batch(
                "CREATE TRIGGER no_delete BEFORE DELETE ON config_changes
                 BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        let hook = Arc::new(CountingHook(std::sync::atomic::AtomicUsize::new(0)));
        let retention = Retention::default();
        retention.register(hook.clone());

        let mut job = RetentionJob::new(
            db.clone(),
            metrics_db,
            clock,
            config,
            retention,
            Arc::new(crate::metrics::Metrics::default()),
            false,
        );
        while matches!(job.step().await.unwrap(), crate::scheduler::Step::More) {}

        let left: (i64, i64) = db
            .read(|c| {
                Ok::<_, anyhow::Error>((
                    c.query_row("SELECT count(*) FROM config_changes", [], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM edge_pending", [], |r| r.get(0))?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(left, (1, 0), "only the failing rule's row stays");
        assert_eq!(hook.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Pending edge keys age strictly by `last_seen` at the 72-hour boundary: keys seen at
    /// exactly `now - 72 h` stay, keys refreshed within 72 h stay even with an older `first_seen`,
    /// keys older than 72 h expire, and registered gateways in `edges` are never touched.
    #[tokio::test]
    async fn pending_keys_expire_after_72_hours_from_last_seen_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::Db::open(crate::db::DbOptions::core(dir.path())).unwrap();
        let metrics_db = crate::db::Db::open(crate::db::DbOptions::metrics(dir.path())).unwrap();
        db.write(|c| crate::db::schema::create(c, &crate::db::schema::CORE))
            .await
            .unwrap();
        metrics_db
            .write(|c| crate::db::schema::create(c, &crate::db::schema::METRICS))
            .await
            .unwrap();
        let now = jiff::Timestamp::from_second(1_796_500_000).unwrap();
        let time = crate::clock::ManualTime::starting_at(now);
        let clock = Arc::new(crate::clock::Clock::with_time(Some(time)));
        clock.pin(true);
        let settings = db.read(crate::settings::load).await.unwrap();
        let config = crate::config::ConfigStore::with_modules(
            db.clone(),
            None,
            settings,
            Default::default(),
            clock.clone(),
        );
        let ancient = crate::util::ts(&(now - jiff::SignedDuration::from_hours(120)));
        let past_72h = crate::util::ts(&(now - jiff::SignedDuration::from_secs(72 * 3_600 + 1)));
        let exact_72h = crate::util::ts(&(now - jiff::SignedDuration::from_secs(72 * 3_600)));
        let fresh = crate::util::ts(&(now - jiff::SignedDuration::from_hours(1)));
        db.write(move |c| {
            // Registered gateway with ancient creation and last_seen stays untouched.
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, settings_json, created_at)
                 VALUES ('e-reg', 'Registered', 'SHA256:reg', '{}', ?1)",
                [&ancient],
            )?;
            c.execute(
                "INSERT INTO edge_status(edge_id, last_seen) VALUES ('e-reg', ?1)",
                [&ancient],
            )?;
            for (key, first_seen, last_seen) in [
                ("SHA256:expired", &past_72h, &past_72h),
                ("SHA256:boundary", &ancient, &exact_72h),
                ("SHA256:refreshed", &ancient, &fresh),
            ] {
                c.execute(
                    "INSERT INTO edge_pending(key_sha256, addr, first_seen, last_seen)
                     VALUES (?1, NULL, ?2, ?3)",
                    rusqlite::params![key, first_seen, last_seen],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        let mut job = RetentionJob::new(
            db.clone(),
            metrics_db,
            clock,
            config,
            Retention::default(),
            Arc::new(crate::metrics::Metrics::default()),
            false,
        );
        while matches!(job.step().await.unwrap(), crate::scheduler::Step::More) {}

        let (pending, registered): (Vec<String>, Vec<String>) = db
            .read(|c| {
                let mut p = c.prepare("SELECT key_sha256 FROM edge_pending ORDER BY key_sha256")?;
                let pending = p
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut e = c.prepare("SELECT id FROM edges ORDER BY id")?;
                let registered = e
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>((pending, registered))
            })
            .await
            .unwrap();
        assert_eq!(pending, vec!["SHA256:boundary", "SHA256:refreshed"]);
        assert_eq!(registered, vec!["e-reg"]);
    }
}
