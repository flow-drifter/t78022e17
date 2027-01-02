//! Feeds (feeds.md, feed-scheduling.md, providers.md §2–§3): feed providers and their triggers,
//! checks and downloads through the download modules ([`crate::modules::download`]), new
//! provider feeds, parse, classify, ingest and diff.
//!
//! | Module | Job |
//! |---|---|
//! | this one | the runtime: providers' due times and triggers, feeds' busy marks and asks, job guards, timers |
//! | [`check`] | one check of a feed provider: secrets, the module in the light lane, per-file outcomes, recording, confirmation, the runs it starts, the listing (feeds.md §3 steps 1–3) |
//! | [`manual`], [`body`] | manual feeds: save, append, read, and the run a save starts (feeds.md §1 "Manual feeds", api.md §7) |
//! | [`ingest`] | one run in the heavy lane: parse → staging → gates → diff → `feed_runs` (feeds.md §3 step 4, §2, §5, §8), imports included |
//! | [`replay`] | the accepted file read again after core's parser changed |
//! | `review` | what a run with a new parser changes, and whether it lets more through |
//! | [`gates`] | the update gates (feeds.md §5) |
//! | [`browse`] | the feeds module's own reads of a feed's store: the entry list and the export |
//! | [`schedule`] | asks, triggers, due times, backoff, the learner (feed-scheduling.md §3–§6) |
//! | [`select`] | which files a provider's `files` and `exclude` select, the feeds core creates, `feed_added` (feeds.md §1) |
//! | [`stale`] | `feed_stale` (feed-scheduling.md §8) |
//! | [`sqs`] | the `sqs` trigger's long polls (feed-scheduling.md §7) |
//! | [`transfer`] | export and import of a feed's entries (feeds.md §4) |
//! | [`dirty`] | bundles a feed change made dirty, for the compiler (bundles.md §2) |
//! | [`presets`] | bundled feed presets (feeds.md §9) |
//! | [`api`] | the UI API routes for feed providers and feeds |
//! | [`retention`] | old runs, raw downloads, resolved policy drops, deleted feeds' data (storage.md §4) |
//! | [`maintain`] | the stores' floors, merges and folds, and the removal of deleted feeds' stores |
//! | [`purge`] | retiring a deleted feed's data, so a feed created again with its id starts clean |
//! | [`metrics`] | feed time series (feeds.md §6) |
//!
//! **One check per provider** (providers.md §2): a provider is due by its trigger and its feeds'
//! asks ([`schedule::provider_due`]); one check covers every enabled feed of it that isn't busy.
//! **One thing at a time per feed:** a feed is *busy* while a check that includes it runs or a run
//! of it is queued or running in the heavy lane; a busy feed is left out of a provider's check,
//! with no check recorded, until its run is stored: it keeps what made the provider due (the
//! nudges recorded before the check stay) and, once freed, makes its provider due again for the
//! same cause ([`Feeds::owe`]), so "Check now", a nudge or a cron slot waits for it (feeds.md §3
//! step 1; each file is judged against its own `last`). A trigger edit takes effect at once: the
//! trigger's next time and the feeds' asks are re-derived ([`Feeds::reload`]). Accepted imports
//! into provider feeds wait durably in `feed_imports` and run when the feed is free
//! ([`Feeds::resume_import`]). Config edits that need a re-ingest or a re-gate are derived from durable state (the
//! parameters stored on the latest applied run, and on the newest held or rejected one), so a
//! restart never loses one.
//!
//! **Source generations** (feeds.md §3 "Editing a feed provider"; storage.md §4): each creation
//! of a feed, and each edit of its provider's `module` or `config`, gives it a new
//! `feed_state.source_gen` in the config transaction (the provider gets one too). A check reads
//! them with the stored sources (which must be the ones it runs), and each transaction that
//! stores what it observed checks, inside the writer, that they are still current
//! ([`store::source_current`], [`store::provider_source_current`]). A check or run in flight
//! across a deletion, a re-creation or a source edit so stores nothing of the old source.
//!
//! **Run ids** follow the order runs change a feed's entries: every run takes a new id when it
//! starts, a confirmation or re-gate of a waiting run included (the waiting row moves to it,
//! `source_run` keeping its old id). Replay (`first_run ≤ r < removed_run`, storage.md §3), "the
//! latest applied run" and retention compare ids.
//!
//! `feed_hits` comes from attribution (`logs::analysis`, core.md §6). The learner's acceptance
//! backtests on recorded OISD, AdGuard and jpgpi250 histories are [`schedule::backtest`]'s tests
//! (feed-scheduling.md §6).
//!
//! **Clocks:** due times are wall-clock (cron, phases), but the loop sleeps for durations and
//! re-reads the clock at least every 30 s. The expiry sweep waits for a synchronised clock (it
//! closes entries by age).

pub mod activity;
pub mod api;
pub mod attach;
pub mod body;
pub mod browse;
pub mod check;
pub mod dirty;
pub mod discovery;
pub mod exceptions;
pub mod gates;
pub mod ingest;
mod json;
pub mod maintain;
pub mod manual;
pub mod metrics;
pub mod misp;
pub mod pending;
pub mod presets;
pub mod provider_store;
pub(crate) mod proxy;
pub mod purge;
pub mod rebuild;
pub mod replay;
pub mod retention;
mod review;
pub mod schedule;
pub mod select;
pub mod source;
pub mod sqs;
pub mod stale;
pub mod store;
pub mod suricata_sigs;
#[cfg(any(test, feature = "testkit"))]
#[doc(hidden)]
pub mod testkit;
pub mod transfer;
pub mod types;
pub mod upkeep;
pub mod uses;
pub mod waiting;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::Instrument;

use jiff::Timestamp;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::config::model::{FeedDef, FeedProviderDef, Trigger};
use crate::modules::download::Registry;
use crate::modules::download::client::{Http, HttpOptions};
use crate::scheduler::Priority;
use crate::settings::ResolverGroup;
use crate::state::SharedState;
use ingest::{IngestJob, Work};
pub use schedule::learner::Learner;
use types::{IngestParams, RunStatus, TypeCounts};

#[derive(Clone, Copy, Debug, Default)]
struct ProviderGenerations {
    route: proxy::RouteRevision,
    source: Option<i64>,
    trigger: i64,
}

/// The feed definitions with their durable generations: the providers' and the SQS queues'.
type FeedConfig = (
    crate::config::model::Model,
    HashMap<String, ProviderGenerations>,
    HashMap<String, i64>,
);

/// Pair definitions with their durable generations in a single read transaction.
async fn feed_config(state: &SharedState) -> anyhow::Result<FeedConfig> {
    let modules = state.config.modules.clone();
    state
        .db
        .read(move |db| {
            let tx = db.unchecked_transaction()?;
            let kind = crate::config::EntityKind::Feed;
            let model = crate::config::store::load_selected(&tx, Some(kind), &modules)?;
            let mut queues = tx.prepare("SELECT queue_id, gen FROM sqs_queue_state")?;
            let queues = queues
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok((model, provider_generations(&tx)?, queues))
        })
        .await
}

fn provider_generations(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<HashMap<String, ProviderGenerations>> {
    let mut statement = tx.prepare(
        "SELECT provider_id, creation_gen, proxy_gen, source_gen, trigger_gen
         FROM feed_provider_state",
    )?;
    let rows = statement.query_map([], |row| {
        let route = proxy::RouteRevision {
            creation_gen: row.get(1)?,
            proxy_gen: row.get(2)?,
        };
        let generations = ProviderGenerations {
            route,
            source: row.get(3)?,
            trigger: row.get(4)?,
        };
        Ok((row.get(0)?, generations))
    })?;
    rows.collect()
}

/// What started a check of a provider (`feed_provider_checks.cause`, `due_cause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The provider's trigger, or a feed's ask.
    Trigger,
    /// An SQS message (feed-scheduling.md §7).
    Sqs,
    /// The `sqs` backstop.
    Backstop,
    /// "Check now" (`POST feed-providers/{id}/check`): bypasses the trigger, not `min_interval`.
    CheckNow,
    /// The provider's first check.
    First,
    /// An edit of its `module`, `config`, `files` or `exclude`.
    Edit,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trigger => "trigger",
            Self::Sqs => "sqs",
            Self::Backstop => "backstop",
            Self::CheckNow => "check_now",
            Self::First => "first",
            Self::Edit => "edit",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "sqs" => Self::Sqs,
            "backstop" => Self::Backstop,
            "check_now" => Self::CheckNow,
            "first" => Self::First,
            "edit" => Self::Edit,
            _ => Self::Trigger,
        }
    }

    /// Due at once (within `min_interval`), whatever the trigger says.
    fn now_wanted(self) -> bool {
        matches!(self, Self::Sqs | Self::CheckNow | Self::First | Self::Edit)
    }

    /// Of two causes waiting for one check, the one it runs for: "Check now" (it bypasses a
    /// cron feed's `! Expires:` floor), then any cause due at once, then the others; the newer
    /// on a tie.
    fn merge(old: Option<Self>, new: Self) -> Self {
        let rank = |c: Self| match c {
            Self::CheckNow => 2,
            c if c.now_wanted() => 1,
            _ => 0,
        };
        match old {
            Some(o) if rank(o) > rank(new) => o,
            _ => new,
        }
    }
}

/// What a trigger did.
#[derive(Clone, Debug, PartialEq)]
pub enum Triggered {
    Started,
    /// A check of the provider (or a run of the manual feed) is in progress; this one runs when
    /// it ends.
    Queued,
    /// `min_interval` (or a rate-limit pause of the provider's scope) puts the check at this time.
    Scheduled(Timestamp),
    Disabled,
    /// The provider's module can't run ([`Registry::waiting`]), for this reason.
    Waiting(String),
    Unknown,
}

/// An admin's accept of a held run (#126): the run and the content reviewed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptReq {
    pub run: i64,
    pub blob: String,
    /// False while it waits for the feed's job in progress.
    pub running: bool,
}

#[derive(Clone, Debug, Default)]
struct FeedRt {
    def: Option<FeedDef>,
    busy: bool,
    /// Reads the accepted file again when the feed is free, if its settings or core's parser ask
    /// for it ([`Feeds::maybe_reingest`]).
    pending_reingest: bool,
    /// When that is looked at again, after the run could not be queued or failed.
    reread_at: Option<tokio::time::Instant>,
    /// How long it waited last after the run for an edit failed; `None` while that edit's has not.
    reread_wait: Option<Duration>,
    /// The feed's busy with a parser replay ([`replay`]), queued or running, and its bundles wait
    /// for how it ends.
    replaying: bool,
    /// The feed's busy reading its accepted file again for a settings edit, without a replay.
    rereading: bool,
    pending_regate: bool,
    /// An admin's accept of a held run (#126): waiting for the feed to be free, then running.
    accept: Option<AcceptReq>,
    /// When the waiting accept is tried again, after its run could not start.
    accept_at: Option<tokio::time::Instant>,
    /// How long it waited last; `None` for a new accept.
    accept_wait: Option<Duration>,
    /// The feed's ask (feed-scheduling.md §5): its model's, or its error backoff.
    ask: Option<Timestamp>,
    /// The feed id is busy with the purge of a deleted feed's data (its run id).
    purging: Option<i64>,
    /// A purge waits for the feed id to be free (its run id).
    pending_purge: Option<i64>,
    /// The feed is busy with the rebuild of its damaged store ([`rebuild`]), queued or running.
    rebuilding: bool,
    /// The feed's store is damaged: its rebuild starts when the feed is free.
    pending_rebuild: bool,
    /// The earliest next full download the last list's `! Expires:` allows (its download time
    /// plus the header's interval): a `cron` provider's check leaves the feed out until then
    /// (feeds.md §5).
    floor: Option<Timestamp>,
    /// A manual feed's save waits for the feed to be free.
    queued_save: bool,
    /// A manual feed's run that couldn't start or failed runs again at this time: a saved file
    /// is never left waiting for the next save or a restart (feeds.md §1).
    manual_retry: Option<Timestamp>,
    /// A check of its provider left this busy feed out: when it is freed, its provider is due at
    /// once for this cause, so the feed is checked once its run is stored ("Check now" and a nudge
    /// wait the same way). It ends when a check covers the feed.
    owed: Option<Cause>,
    /// Accepted imports wait in `feed_imports` (feeds.md §4): when the feed is freed, the oldest
    /// one's run starts ([`Feeds::resume_import`]).
    imports: bool,
    /// The import whose run was queued last: still pending when the feed is freed again, its run
    /// failed or couldn't be queued, and it waits for `import_retry`.
    import_last: Option<i64>,
    /// When a pending import whose run failed or couldn't be queued is tried again.
    import_retry: Option<Timestamp>,
    /// Loaded from `feed_state` at start, before the first reload gave it its definition.
    restored: bool,
    /// Follow-up tasks or synchronous handoffs spawned by [`Feeds::release`] / [`Feeds::purge_done`]
    /// that may re-acquire the feed without letting `manual_busy` flicker idle in between. Held in
    /// an `Arc` so a guard cannot decrement a different feed instance after delete + recreate.
    follow_up: Arc<std::sync::atomic::AtomicUsize>,
}

impl FeedRt {
    /// True while this is a manual feed with an in-flight run, queued save, purge or follow-up.
    fn is_manual_busy(&self) -> bool {
        self.def.as_ref().is_some_and(FeedDef::is_manual)
            && (self.busy
                || self.queued_save
                || self.follow_up.load(std::sync::atomic::Ordering::Acquire) > 0
                || self.purging.is_some())
    }

    /// An in-flight run can publish different parameters even when the last applied run
    /// matches an edit. Its release must repeat the comparison using the saved definition.
    fn idle_for_reingest(&mut self) -> Option<&FeedDef> {
        let def = self.def.as_ref()?;
        if self.busy {
            // The waiting update is judged after it, in one follow-up ([`Feeds::look_again`]).
            self.pending_reingest = true;
            self.pending_regate = true;
            return None;
        }
        Some(def)
    }

    /// As [`Self::idle_for_reingest`], for the newest held or rejected run: a run in flight can
    /// still end so, with the settings from before an edit.
    fn idle_for_regate(&mut self) -> Option<&FeedDef> {
        let def = self.def.as_ref()?;
        self.pending_regate = self.busy;
        (!self.busy).then_some(def)
    }
}

#[derive(Clone, Debug, Default)]
struct ProviderRt {
    def: Option<FeedProviderDef>,
    /// When the next check is due (`None`: not scheduled, e.g. disabled).
    due: Option<Timestamp>,
    /// What makes it due.
    cause: Option<Cause>,
    checking: bool,
    /// Ends the running check when cancelled ([`check::run`]).
    running: Option<CancellationToken>,
    /// "Check now" or a nudge while a check runs: another check when it ends.
    queued: Option<Cause>,
    /// No check is dispatched before this ([`Feeds::retry_at`]): a full light lane's retry, a
    /// voided check's wait for its configuration reload, a failed setup's backoff. Recomputing
    /// the schedule never puts `due` earlier; it ends when a check starts or an edit of the
    /// provider's source makes it due.
    retry_at: Option<Timestamp>,
    /// An edit of the provider (`module`, `config`, `files`, `exclude`, enabling it) arrived
    /// during the running check: when the check ends, its edit replaces any `retry_at` the check
    /// left (a voided check's wait is for exactly that edit).
    edited_during: bool,
    /// Due at once (within `min_interval`) whatever `cause` is: a cause made it due now
    /// ([`Feeds::want_now`]), until its check is taken.
    force: bool,
    /// The check that runs was: one that could not start is wanted at once again
    /// ([`Feeds::defer`]).
    forced: bool,
    /// Feeds that a check left out were freed: a check is due at once for this cause too
    /// ([`FeedRt::owed`]), until one is taken.
    owed: Option<Cause>,
    /// Nothing but `owed` made the running check due: it is for the feeds still owed one.
    catch_up: bool,
    /// The `nudge_seq` that every feed not owed a check has been checked for, if the last check
    /// got that far.
    nudges_seen: Option<i64>,
    /// A first check is wanted (a new provider, or a feed created again once its purge is done):
    /// it carries no `min_interval` over, whatever other cause joins it, until a check is taken.
    first: bool,
    /// When the last check started, as `feed_provider_state.last_check_at` stores it.
    last_check: Option<Timestamp>,
    /// The error backoff after a failed check. It counts while the provider has no enabled feed,
    /// whose ask holds the backoff otherwise.
    ask: Option<Timestamp>,
    /// The trigger's own next time: the next cron time, or the `sqs` backstop.
    trigger_next: Option<Timestamp>,
    /// Checks in a row that failed before anything could be recorded (in-memory backoff).
    setup_failures: u32,
    /// Fallback retry deadline when a check was deferred because Core had no usable route.
    route_retry_at: Option<Timestamp>,
    /// Its last check was cut off by the end of core ([`store::ProviderState::cut_off`]), until the next one
    /// starts.
    cut_off: bool,
    /// Loaded from the stored state at start, before the first reload gave it its definition.
    restored: bool,
    /// Its place in the start's spread of overdue checks ([`START_SPREAD_S`]): while its schedule
    /// is overdue, its check waits for this. It ends when this time passes, a check starts, the
    /// schedule falls due later or a cause wants a check at once.
    start_spread: Option<Timestamp>,
    generations: ProviderGenerations,
    /// Monotonic incarnation ID minted when a provider runtime is created or recreated, so a
    /// `trigger_edited` commit distinguishes delete/recreate from non-trigger reload edits.
    incarnation: u64,
    /// Monotonic generation bumped on every schedule write/clear/edit so an in-flight retry task
    /// can never overwrite or resurrect a newer persisted schedule.
    schedule_gen: u64,
    /// Monotonic generation bumped only when a `trigger_edited` write commits to SQLite, so a
    /// queued check completion never clobbers a newer trigger edit's `next_check_at`.
    trigger_commit_gen: u64,
    /// Pending schedule write whose SQLite persistence failed and must be retried so live and
    /// persisted schedules converge before a restart.
    schedule_retry: Option<ScheduleRetry>,
}

/// Snapshot returned atomically by [`Feeds::provider_checked`], pairing the computed deadline with
/// the schedule and trigger-commit generations observed under the same lock.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ProviderChecked {
    pub trigger_next: Option<Timestamp>,
    pub trigger_edited: bool,
    pub schedule_gen: u64,
    pub trigger_commit_gen: u64,
}

/// Check-completion schedule payload queued for persistence retry, bound to the provider's
/// SQLite `source_gen` and `list_gen` so a source or selection edit never replays a stale deadline.
/// When `next` is `None`, a newer trigger edit already persisted `next_check_at` and only
/// `due_cause` should be persisted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProviderNextRetry {
    pub next: Option<Option<Timestamp>>,
    pub due_cause: Option<&'static str>,
    pub source_gen: Option<i64>,
    pub list_gen: Option<i64>,
}

/// Pending schedule persistence retry after a transient database write failure.
#[derive(Clone, Debug)]
struct ScheduleRetry {
    at: Timestamp,
    attempts: u32,
    /// Unique claim ID that owns the currently in-flight retry task, if any.
    persisting_claim: Option<u64>,
    generation: u64,
    /// Re-derive and persist feed asks and `next_check_at` after a trigger edit.
    trigger_edit: bool,
    /// Persist `(next_check_at, due_cause)` from check completion while source/list gens match.
    provider_next: Option<ProviderNextRetry>,
}

fn next_nonzero_u64(counter: &mut u64) -> u64 {
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    *counter
}

/// When a provider's `failures`th failed check in a row, at `at`, is tried again.
fn failure_ask(at: Timestamp, failures: u32) -> Option<Timestamp> {
    (failures > 0).then(|| picket_api::time::saturating_add(at, schedule::backoff(failures)))
}

fn recompute_due_in(i: &mut Inner, provider: &str, now: Timestamp) {
    let mine: Vec<&FeedRt> = i
        .feeds
        .values()
        .filter(|f| {
            f.def
                .as_ref()
                .is_some_and(|d| d.enabled && d.provider.as_deref() == Some(provider))
        })
        .collect();
    let own_asks: Vec<(Timestamp, Option<Timestamp>)> =
        mine.iter().filter_map(|f| Some((f.ask?, f.floor))).collect();
    let no_feed = mine.is_empty();
    // Under cron, a feed before its list's `! Expires:` floor waits for it (feeds.md §5): the
    // trigger's next time is the earliest at which some feed may be checked.
    let floors: Vec<Option<Timestamp>> = mine.iter().map(|f| f.floor).collect();
    let Some(p) = i.providers.get_mut(provider) else {
        return;
    };
    let Some(def) = p.def.clone() else {
        p.due = None;
        return;
    };
    if !def.enabled {
        p.due = None;
        return;
    }
    // So does a feed's own ask: a check before its floor leaves the feed out, and the ask would make
    // the provider due again at once.
    let cron = matches!(def.trigger, Trigger::Cron { .. });
    let mut asks: Vec<Timestamp> = own_asks
        .into_iter()
        .map(|(ask, floor)| floor.filter(|_| cron).map_or(ask, |f| f.max(ask)))
        .collect();
    if no_feed {
        asks.extend(p.ask);
    }
    let trigger_next = match (&def.trigger, p.trigger_next) {
        (Trigger::Cron { .. }, Some(t)) if !floors.is_empty() => {
            floors.iter().map(|f| f.map_or(t, |f| f.max(t))).min().or(Some(t))
        }
        (_, t) => t,
    };
    let now_wanted = p.force || p.owed.is_some() || p.cause.is_some_and(Cause::now_wanted);
    let mut due = schedule::provider_due(&schedule::ProviderDue {
        now,
        trigger: &def.trigger,
        // A first check (a new provider, or a feed created again once its purge is done)
        // carries no `min_interval` over.
        last_check: if p.first { None } else { p.last_check },
        asks,
        trigger_next,
        globs: def.has_globs(),
        now_wanted,
    });
    // Checks overdue after a start keep their places in its spread, however often the schedule
    // is recomputed meanwhile.
    if let Some(spread) = p.start_spread {
        if now_wanted || due > now || spread <= now {
            p.start_spread = None;
        } else {
            due = spread;
        }
    }
    // An explicit retry holds whatever the schedule says.
    let mut next_due = match p.retry_at {
        Some(r) if r > now => due.max(r),
        Some(_) => {
            p.retry_at = None;
            due
        }
        None => due,
    };
    // A route-unavailable deferral holds full skips until `r` (preventing spin-loops) and
    // pulls partial skips back to `r` instead of waiting for a long cron interval.
    if let Some(r) = p.route_retry_at {
        if r > now {
            next_due = p.retry_at.map_or(r, |explicit| r.max(explicit));
        } else {
            // It stays until a check is taken: what it skipped is still to be fetched.
            next_due = next_due.min(now);
        }
    }
    p.due = Some(next_due);
}

/// Leaves the running check's cause to the provider's next one, if that check didn't wait for the trigger.
fn keep_cause(p: &mut ProviderRt, cause: Cause) {
    if p.forced || cause.now_wanted() {
        p.cause = Some(Cause::merge(p.cause, cause));
        p.force = true;
        p.first |= cause == Cause::First;
    }
}

/// The clock was set back. Waits counted on it before end as late as they can from now, a rate limit's
/// by itself ([`Inner::pauses`]). Where a provider's last check came before that: that check and the times counted from it
/// move back to now with the clock, or no check would run, nor "Check now", until the clock is there
/// again.
fn follow_clock_back(i: &mut Inner, now: Timestamp) {
    let longest = picket_api::time::saturating_add(now, crate::modules::download::dates::MAX_COOLDOWN);
    for until in i.pauses.values_mut() {
        *until = (*until).min(longest);
    }
    let ahead: Vec<(String, jiff::SignedDuration)> = i
        .providers
        .iter()
        .filter_map(|(id, p)| Some((id.clone(), p.last_check?.duration_since(now))))
        .filter(|(_, by)| by.is_positive())
        .collect();
    for (id, by) in ahead {
        let back = |t: &mut Option<Timestamp>| *t = t.map(|t| picket_api::time::saturating_sub(t, by));
        if let Some(p) = i.providers.get_mut(&id) {
            for t in [
                &mut p.last_check,
                &mut p.ask,
                &mut p.retry_at,
                &mut p.route_retry_at,
            ] {
                back(t);
            }
            p.trigger_next = match &p.def {
                Some(def) => schedule::trigger_next(&def.trigger, now, p.last_check),
                None => None,
            };
        }
        for f in i.feeds.values_mut() {
            if f.def.as_ref().and_then(|d| d.provider.as_ref()) == Some(&id) {
                back(&mut f.ask);
                back(&mut f.floor);
            }
        }
        recompute_due_in(i, &id, now);
    }
    // The other retries wait a minute at the most.
    let soon = crate::clock::latest(now);
    for f in i.feeds.values_mut() {
        for t in [&mut f.import_retry, &mut f.manual_retry] {
            *t = t.map(|t| t.min(soon));
        }
    }
    for r in i.providers.values_mut().filter_map(|p| p.schedule_retry.as_mut()) {
        r.at = r.at.min(soon);
    }
    // What is still too late wasn't counted from that check. No place in the start's spread, and no
    // wait before a retry, is longer than these.
    let spread_end = picket_api::time::saturating_add(now, jiff::SignedDuration::from_secs(START_SPREAD_S));
    let retry_end = picket_api::time::saturating_add(now, jiff::SignedDuration::from_hours(1));
    let mut late = Vec::new();
    for (id, p) in &mut i.providers {
        let mut capped = false;
        for (t, end) in [
            (&mut p.start_spread, spread_end),
            (&mut p.retry_at, retry_end),
            (&mut p.route_retry_at, retry_end),
        ] {
            capped |= t.take_if(|t| *t > end).map(|_| *t = Some(end)).is_some();
        }
        if capped {
            late.push(id.clone());
        }
    }
    for id in late {
        recompute_due_in(i, &id, now);
    }
}

fn schedule_retry_delay(attempts: u32) -> jiff::SignedDuration {
    let secs = 1i64 << attempts.saturating_sub(1).min(6);
    jiff::SignedDuration::from_secs(secs.min(60))
}

#[derive(Default)]
struct DueWork {
    providers: Vec<(String, Cause)>,
    manual: Vec<String>,
    imports: Vec<String>,
    schedule_retries: Vec<(String, u64)>,
    next: Option<Timestamp>,
}

impl FeedRt {
    /// Takes an idle feed busy for its queued accept, unless that waits for its time.
    fn take_accept(&mut self) -> Option<AcceptReq> {
        if self.busy || self.def.is_none() || self.accept_at.is_some() {
            return None;
        }
        let a = self.accept.as_mut().filter(|a| !a.running)?;
        a.running = true;
        self.busy = true;
        Some(a.clone())
    }
}

impl ProviderRt {
    /// Ends the running check: its source is no longer the provider's, or the provider is off or gone.
    fn end_check(&mut self) {
        if let Some(running) = self.running.take() {
            running.cancel();
        }
    }

    /// An edit of the provider's source (`module`, `config`, `files`, `exclude`, enabling it)
    /// makes it due at once. During a check, the edit's check follows it (the running check's
    /// end would otherwise drop the cause) and replaces the retry the check leaves: a voided
    /// check's wait is for this edit (#45). `cause` is `Edit`, or `CheckNow` for one that must not
    /// wait for a cron feed's `! Expires:` floor.
    fn edited(&mut self, cause: Cause) {
        if self.checking {
            self.queued = Some(Cause::merge(self.queued, cause));
            self.edited_during = true;
        } else {
            self.cause = Some(Cause::merge(self.cause, cause));
            self.force = true;
            self.retry_at = None;
        }
    }
}

#[derive(Default)]
struct Inner {
    feeds: HashMap<String, FeedRt>,
    providers: HashMap<String, ProviderRt>,
    /// The SQS queues with their poll generations (`sqs_queue_state.gen`), as last reloaded.
    sqs_queues: HashMap<String, (crate::config::model::SqsQueueDef, i64)>,
    /// Pause scope ([`Registry::pause_scope`]) → no check of a provider in it starts until then
    /// (providers.md §2).
    pauses: HashMap<String, Timestamp>,
    /// Process-wide monotonic counter for schedule persistence generations, so removing and
    /// recreating a provider with the same ID can never reuse an earlier retry's generation.
    next_schedule_gen: u64,
    /// `feeds.max_download_mib` as last reloaded: a raise makes the failing providers due.
    max_download_mib: Option<u32>,
    /// Process-wide monotonic counter for in-flight schedule retry claims, so a failed attempt's
    /// fallback can never release or advance a newer attempt's claim.
    next_retry_claim: u64,
}

/// Manual feed files read at once (`GET feeds/{id}/file`): each holds a blocking thread for as long
/// as its client takes. Far more than the open editors of a home or small office, and few of core's
/// 512 blocking threads.
pub const FILE_VIEWS: usize = 32;

/// The feeds runtime, one per running core.
pub struct Feeds {
    clock: Arc<crate::clock::Clock>,
    registry: Arc<Registry>,
    http_opts: HttpOptions,
    transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
    http: Mutex<Option<(Option<ResolverGroup>, Http)>>,
    provider_pools: Mutex<HashMap<String, proxy::ProviderPool>>,
    /// The SQS queues' HTTP clients, by queue ([`proxy`]).
    queue_pools: Mutex<HashMap<String, (Arc<proxy::QueueRoute>, Http)>>,
    inner: Mutex<Inner>,
    pub(crate) claims: Arc<crate::queues::Claims<String>>,
    checked: Notify,
    dirty: dirty::Dirty,
    /// The configuration generation the feed set was last reloaded from ([`spawn_config_watch`]).
    config_seen: crate::config::Seen,
    /// Bumped whenever a feed's busy/follow-up state changes so completion waits wake without polling.
    activity: watch::Sender<u64>,
    save_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    learners: Mutex<HashMap<String, Learner>>,
    /// Manual feed uploads and imports in progress ([`manual::MAX_UPLOADS`]).
    uploads: Arc<tokio::sync::Semaphore>,
    /// Manual feed files being read ([`FILE_VIEWS`]).
    file_views: Arc<tokio::sync::Semaphore>,
    /// The busy discards' lookups of a saved discard in progress ([`pending::discard`]): the
    /// readers of the shared pool they hold, at most one.
    discard_lookups: Arc<tokio::sync::Semaphore>,
    /// Request-body bytes spooled now, across uploads ([`manual`]).
    spooled: Arc<std::sync::atomic::AtomicU64>,
    /// The SQS long-poll tasks ([`sqs`]).
    pub(crate) sqs: sqs::Tasks,
    /// The merge or fold of a feed's store in progress ([`maintain`]).
    pub(crate) maintain: Arc<maintain::Maintain>,
    /// The providers' maintenance tasks under way ([`upkeep`]).
    pub(crate) upkeep: Arc<upkeep::Claims>,
    /// Held by [`Feeds::reload`] from its read of the definitions to its last step: reloads run
    /// one at a time, in the order they read the configuration.
    reloading: Arc<tokio::sync::Mutex<()>>,
    /// How many reloads applied the definitions they read: [`Feeds::reload`] compares it before
    /// and after its own, under [`Feeds::reloading`], to tell whether it did.
    applied: std::sync::atomic::AtomicU64,
    /// A feed or provider was deleted or switched off, and its alerts haven't been looked for since. So it is at the
    /// start, as core may have stopped right after such a change.
    ends_due: std::sync::atomic::AtomicBool,
}

/// The bundled catalogue, for unit tests; a running core uses the catalogue it was started
/// with ([`Feeds::with_transport`]).
#[cfg(test)]
impl Default for Feeds {
    fn default() -> Self {
        Self::with_registry(
            HttpOptions::default(),
            Arc::new(crate::modules::download::builtin().clone()),
        )
    }
}

/// The longest the loop sleeps before it reads the clock again.
const MAX_SLEEP: Duration = Duration::from_secs(30);
/// First checks after a start are spread over this long.
const START_SPREAD_S: i64 = 60;

impl Feeds {
    /// A runtime whose HTTP client uses `http_opts` (tests add a root and host overrides) and
    /// whose modules are the selected catalogue's.
    pub fn with_registry(http_opts: HttpOptions, registry: Arc<Registry>) -> Self {
        Self::with_transport(http_opts, registry, None)
    }

    pub fn with_transport(
        http_opts: HttpOptions,
        registry: Arc<Registry>,
        transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
    ) -> Self {
        Self::with_clock(http_opts, registry, transport, Arc::default())
    }

    pub(crate) fn with_clock(
        http_opts: HttpOptions,
        registry: Arc<Registry>,
        transport: Option<Arc<dyn crate::modules::DownloadTransport>>,
        clock: Arc<crate::clock::Clock>,
    ) -> Self {
        Self {
            clock,
            registry,
            http_opts,
            transport,
            http: Mutex::new(None),
            provider_pools: Mutex::default(),
            queue_pools: Mutex::default(),
            inner: Mutex::new(Inner::default()),
            claims: Default::default(),
            checked: Notify::new(),
            dirty: dirty::Dirty::default(),
            config_seen: crate::config::Seen::default(),
            activity: watch::channel(0).0,
            save_locks: Mutex::new(HashMap::new()),
            learners: Mutex::new(HashMap::new()),
            uploads: Arc::new(tokio::sync::Semaphore::new(manual::MAX_UPLOADS)),
            file_views: Arc::new(tokio::sync::Semaphore::new(FILE_VIEWS)),
            discard_lookups: Arc::new(tokio::sync::Semaphore::new(1)),
            spooled: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            sqs: sqs::Tasks::default(),
            maintain: Arc::default(),
            upkeep: Arc::default(),
            reloading: Arc::default(),
            applied: std::sync::atomic::AtomicU64::new(0),
            ends_due: std::sync::atomic::AtomicBool::new(true),
        }
    }

    pub(crate) fn queue_counts(&self, now: Timestamp) -> crate::queues::report::Counts {
        use crate::queues::{WaitingReason, report::Counts};
        self.with(|inner| {
            let mut counts = Counts::default();
            for p in inner.providers.values() {
                // One that waits for its plugin isn't work that is late.
                if p.def
                    .as_ref()
                    .is_some_and(|d| self.registry.waiting(&d.module).is_some())
                {
                    continue;
                }
                if p.checking {
                    counts.in_flight += 1;
                    if p.queued.is_none() && p.owed.is_none() {
                        continue;
                    }
                }
                let Some(due) = p.due else { continue };
                let pause = p
                    .def
                    .as_ref()
                    .and_then(|def| {
                        inner
                            .pauses
                            .get(&self.registry.pause_scope(&def.module, &def.config))
                    })
                    .filter(|until| **until > now);
                if let Some(at) = p.retry_at.filter(|at| *at > now) {
                    counts.retries += 1;
                    let at = crate::util::ts(&at);
                    if counts.next_retry.as_ref().is_none_or(|next| at < *next) {
                        counts.next_retry = Some(at);
                    }
                    counts.waiting = Some(WaitingReason::RetryBackoff);
                }
                if due > now || pause.is_some() || p.checking {
                    counts.delayed += 1;
                    if pause.is_some() {
                        counts.waiting = Some(WaitingReason::RateLimited);
                    }
                } else {
                    counts.ready += 1;
                    counts.oldest_ready = Some(counts.oldest_ready.map_or(due, |t| t.min(due)));
                }
            }
            let activity = self.claims.activity();
            counts.wait_ms = activity.wait_ms;
            counts.run_ms = activity.run_ms;
            counts
        })
        .unwrap_or_default()
    }

    /// A slot for one manual feed upload or import, if one is free (README §2 Bounded).
    pub(crate) fn upload_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.uploads.clone().try_acquire_owned().ok()
    }

    /// A slot for reading one manual feed's file, if one is free.
    pub(crate) fn file_view_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.file_views.clone().try_acquire_owned().ok()
    }

    /// The slot for a busy discard's lookup, if no other holds it (README §2 Bounded): a reader
    /// it takes stays held until its read ends, even once its request has answered.
    pub(crate) fn discard_lookup_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.discard_lookups.clone().try_acquire_owned().ok()
    }

    /// The shared count of spooled request-body bytes.
    pub(crate) fn spooled(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.spooled.clone()
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The bundles waiting for the compiler (bundles.md §2).
    pub fn dirty(&self) -> &dirty::Dirty {
        &self.dirty
    }

    /// The configuration generation the feed set has been reloaded from: its feeds' runs are
    /// queued and its deleted feeds retired.
    pub fn config_seen(&self) -> &crate::config::Seen {
        &self.config_seen
    }

    /// Wakes whenever a feed's busy or follow-up state changes (docs/decisions/0004).
    pub fn activity(&self) -> watch::Receiver<u64> {
        self.activity.subscribe()
    }

    fn bump_activity(&self) {
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// True while any manual feed has a run, queued save, purge or follow-up in progress.
    pub fn manual_busy(&self) -> bool {
        self.with(|i| i.feeds.values().any(FeedRt::is_manual_busy))
            .unwrap_or(false)
    }

    /// Ids of manual feeds currently busy or handing off follow-up work (for diagnostics).
    pub fn busy_manual_feeds(&self) -> Vec<String> {
        let mut out = self
            .with(|i| {
                i.feeds
                    .iter()
                    .filter(|(_, f)| f.is_manual_busy())
                    .map(|(id, _)| id.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    /// The HTTP client for core's resolver as it runs now (`ConfigStore::refs`: the `resolver`
    /// setting's group resolved to its members), rebuilt when that changes: an edit to the group
    /// or one of its upstreams included.
    pub fn http(&self, resolver: Option<&ResolverGroup>) -> anyhow::Result<Http> {
        let want = resolver.cloned();
        let mut g = self
            .http
            .lock()
            .map_err(|_| anyhow::anyhow!("http client lock poisoned"))?;
        if let Some((r, h)) = g.as_ref()
            && *r == want
        {
            return Ok(h.clone());
        }
        let opts = HttpOptions {
            resolver: want.clone(),
            ..self.http_opts.clone()
        };
        let h = match &self.transport {
            Some(factory) => factory.build(opts)?,
            None => Http::new(opts)?,
        };
        *g = Some((want, h.clone()));
        Ok(h)
    }

    /// The options every feed client starts from (test roots and host overrides), without a
    /// resolver.
    pub fn base_http_options(&self) -> HttpOptions {
        self.http_opts.clone()
    }

    /// The save lock of a manual feed (saves to one feed run one at a time, feeds.md §1).
    pub fn save_lock(&self, feed: &str) -> Arc<tokio::sync::Mutex<()>> {
        let Ok(mut m) = self.save_locks.lock() else {
            return Arc::new(tokio::sync::Mutex::new(()));
        };
        if m.len() > 4096 {
            m.retain(|_, l| Arc::strong_count(l) > 1);
        }
        m.entry(feed.to_string()).or_default().clone()
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> Option<T> {
        self.inner.lock().ok().map(|mut g| f(&mut g))
    }

    /// The feed's definition as the runtime last loaded it.
    pub fn def(&self, feed: &str) -> Option<FeedDef> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.def.clone()))
            .flatten()
    }

    /// The provider's definition as the runtime last loaded it.
    pub fn provider_def(&self, provider: &str) -> Option<FeedProviderDef> {
        self.with(|i| i.providers.get(provider).and_then(|p| p.def.clone()))
            .flatten()
    }

    /// The feeds of a provider the runtime knows, sorted by id.
    pub fn provider_feeds(&self, provider: &str) -> Vec<FeedDef> {
        let mut v: Vec<FeedDef> = self
            .with(|i| {
                i.feeds
                    .values()
                    .filter_map(|f| f.def.clone())
                    .filter(|d| d.provider.as_deref() == Some(provider))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// The feed's definition, reloading the runtime first when it doesn't know the feed yet (a
    /// request right after the feed's creation, before the config watcher ran).
    pub async fn def_or_reload(&self, state: &SharedState, feed: &str) -> Option<FeedDef> {
        self.or_reload(state, |f| f.def(feed)).await
    }

    /// [`Feeds::def_or_reload`] for a provider.
    pub async fn provider_or_reload(&self, state: &SharedState, provider: &str) -> Option<FeedProviderDef> {
        self.or_reload(state, |f| f.provider_def(provider)).await
    }

    /// `get`, after one reload of the runtime when it finds nothing.
    async fn or_reload<T>(&self, state: &SharedState, get: impl Fn(&Self) -> Option<T>) -> Option<T> {
        if let Some(d) = get(self) {
            return Some(d);
        }
        self.reload(state).await;
        get(self)
    }

    /// True while a check including the feed, or a run of it, is in progress.
    pub fn is_busy(&self, feed: &str) -> bool {
        self.with(|i| i.feeds.get(feed).is_some_and(|f| f.busy))
            .unwrap_or(false)
    }

    /// True while a check of the provider is in progress.
    pub fn is_checking(&self, provider: &str) -> bool {
        self.with(|i| i.providers.get(provider).is_some_and(|p| p.checking))
            .unwrap_or(false)
    }

    /// The provider's last check, as the runtime knows it (none for a new provider, or since an
    /// edit of its `module` or `config`).
    pub fn last_check(&self, provider: &str) -> Option<Timestamp> {
        self.with(|i| i.providers.get(provider).and_then(|p| p.last_check))
            .flatten()
    }

    /// When the provider's next check is due.
    pub fn next_due(&self, provider: &str) -> Option<Timestamp> {
        self.with(|i| {
            let p = i.providers.get(provider)?;
            let due = p.due?;
            if p.def
                .as_ref()
                .is_some_and(|d| self.registry.waiting(&d.module).is_some())
            {
                return None;
            }
            // A running pause of its scope holds it (as the loop does).
            let pause = p
                .def
                .as_ref()
                .and_then(|d| i.pauses.get(&self.registry.pause_scope(&d.module, &d.config)));
            Some(pause.filter(|u| **u > due).copied().unwrap_or(due))
        })
        .flatten()
    }

    /// The feed's ask (feed-scheduling.md §5).
    pub fn ask(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.ask)).flatten()
    }

    /// Moves the provider's last check back by its `min_interval`, so the next "Check now", or
    /// a check something already asked for (an edit, a nudge, a due ask), isn't held back by it
    /// (tests drive several checks in a row; not used by core itself). A provider checked before
    /// stays one: this alone makes no check due.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn clear_last_check(&self, provider: &str) {
        let now = self.clock.now();
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider)
                && p.last_check.is_some()
            {
                let min =
                    crate::util::sat_i64(p.def.as_ref().map_or(0, |d| d.trigger.min_interval().as_secs()));
                let back =
                    jiff::SignedDuration::from_secs(min).saturating_add(jiff::SignedDuration::from_millis(1));
                p.last_check = Some(picket_api::time::saturating_sub(now, back));
            }
        });
        self.recompute_due(provider);
    }

    /// The rate-limit pause of a pause scope ([`Registry::pause_scope`]), if one is running.
    pub fn paused_until(&self, scope: &str) -> Option<Timestamp> {
        let now = self.clock.now();
        self.with(|i| i.pauses.get(scope).copied().filter(|u| *u > now))
            .flatten()
    }

    /// The rate-limit pause that holds a provider's checks, if one is running.
    pub fn provider_paused_until(&self, def: &FeedProviderDef) -> Option<Timestamp> {
        self.paused_until(&self.registry.pause_scope(&def.module, &def.config))
    }

    pub(crate) fn set_pause(&self, scope: &str, until: Timestamp) {
        let Some(until) = crate::modules::download::dates::bound_cooldown(until, self.clock.now()) else {
            return;
        };
        self.with(|i| {
            let e = i.pauses.entry(scope.to_string()).or_insert(until);
            *e = (*e).max(until);
        });
        self.claims.wake.notify_one();
    }

    /// The pauses a restart reads back (providers.md §2): each one still running is kept whole,
    /// however long past an hour, held only to [`crate::modules::download::dates::MAX_COOLDOWN`]
    /// from `now` (a clock set back can't stretch one).
    pub(crate) fn restore_pauses(&self, pauses: Vec<(String, Timestamp)>, now: Timestamp) {
        let max = picket_api::time::saturating_add(now, crate::modules::download::dates::MAX_COOLDOWN);
        self.with(|i| {
            for (scope, u) in pauses {
                if u > now {
                    let e = i.pauses.entry(scope).or_insert(u);
                    *e = (*e).max(u).min(max);
                }
            }
        });
    }

    /// Sets a feed's ask and recomputes its provider's due time.
    pub(crate) fn set_ask(&self, feed: &str, ask: Option<Timestamp>) {
        let provider = self
            .with(|i| {
                let f = i.feeds.entry(feed.to_string()).or_default();
                f.ask = ask;
                f.def.as_ref().and_then(|d| d.provider.clone())
            })
            .flatten();
        if let Some(p) = provider {
            self.recompute_due(&p);
        }
    }

    /// The run of the feed's last check failed, or the full heavy lane refused it: its source is
    /// asked again after the backoff, which grows with each check in a row whose run isn't stored.
    async fn run_lost(&self, state: &SharedState, feed: &str) {
        let provider = self.def(feed).and_then(|d| self.provider_def(&d.provider?));
        let Some(trigger) = provider.map(|p| p.trigger) else {
            return;
        };
        let (f, now) = (feed.to_string(), self.clock.now());
        let read = state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::load_state(c, &f)?.at(now).owed_ask(&trigger, now)));
        let stored = match read.await {
            Ok(None) => return,
            Ok(Some(ask)) => {
                // In memory first: a full disk may be why the run failed.
                self.set_ask(feed, Some(ask));
                let f = feed.to_string();
                let set = state.db.write(move |c| {
                    let tx = c.transaction()?;
                    store::correct_times(&tx, &f, now)?;
                    store::set_ask(&tx, &f, Some(ask))?;
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(())
                });
                set.await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = stored {
            tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot store when a feed's lost run is tried again");
        }
    }

    /// The earliest next full download the feed's last list allows (`! Expires:`, feeds.md §5).
    pub(crate) fn set_floor(&self, feed: &str, floor: Option<Timestamp>) {
        let provider = self
            .with(|i| {
                let f = i.feeds.get_mut(feed)?;
                f.floor = floor;
                f.def.as_ref().and_then(|d| d.provider.clone())
            })
            .flatten();
        if let Some(p) = provider {
            self.recompute_due(&p);
        }
    }

    /// The feed's `! Expires:` floor, if one holds now.
    pub(crate) fn floor(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.floor)).flatten()
    }

    /// Sets what a provider check that started under trigger `used` left: its start (`started`:
    /// `min_interval` counts from there, or every check would run later than the one before by the
    /// time that one took), the consecutive failed checks up to its end (`at`), and the trigger's
    /// next time, from the provider's current definition (a trigger edited during the check decides
    /// at once), and makes the provider's due time follow its feeds' asks. Returns the trigger's next
    /// time, and whether the trigger is no longer `used` (the feeds' asks the check stored are then
    /// the old trigger's: [`Feeds::trigger_edited`] derives them again).
    ///
    /// `source_gen` is the provider source generation the check ran under. An edit of the source
    /// while it ran (a newer generation: a source, module, config or proxy change) reset the
    /// provider's last check, so the edited source's own check isn't held back by `min_interval`
    /// (`config::change` feed providers); this check, of the old source, leaves that
    /// reset in place rather than record its time over it, and leaves the trigger's next time to
    /// the edited source's own check.
    pub(crate) fn provider_checked(
        &self,
        provider: &str,
        started: Timestamp,
        at: Timestamp,
        failures: u32,
        used: &Trigger,
        source_gen: Option<i64>,
    ) -> ProviderChecked {
        let r = self
            .with(|i| {
                let p = i.providers.entry(provider.to_string()).or_default();
                let trigger = p.def.as_ref().map_or(used, |d| &d.trigger);
                let changed = trigger != used;
                if p.generations.source == source_gen {
                    p.trigger_next = schedule::trigger_next(trigger, at, Some(started));
                    p.last_check = Some(started);
                    p.ask = failure_ask(at, failures);
                }
                p.cause = None;
                p.force = false;
                ProviderChecked {
                    trigger_next: p.trigger_next,
                    trigger_edited: changed,
                    schedule_gen: p.schedule_gen,
                    trigger_commit_gen: p.trigger_commit_gen,
                }
            })
            .unwrap_or_default();
        self.recompute_due(provider);
        r
    }

    /// Makes a provider due at once (within `min_interval`) for `cause`.
    pub(crate) fn want_now(&self, provider: &str, cause: Cause) {
        self.with(|i| {
            let p = i.providers.entry(provider.to_string()).or_default();
            if cause == Cause::First {
                p.first = true;
            }
            if p.checking {
                p.queued = Some(Cause::merge(p.queued, cause));
            } else {
                p.cause = Some(Cause::merge(p.cause, cause));
                p.force = true;
            }
        });
        self.recompute_due(provider);
    }

    /// The running check of `provider` gave feeds it added their first files: the check queued for
    /// them isn't needed, unless another feed that isn't in `known` was added or turned on
    /// meanwhile. One that an edit, "Check now" or a nudge queued stays.
    pub(crate) fn first_check_done(&self, provider: &str, known: &BTreeSet<String>) {
        self.with(|i| {
            let mut defs = i.feeds.values().filter_map(|f| f.def.as_ref());
            if defs.any(|d| d.enabled && d.provider.as_deref() == Some(provider) && !known.contains(&d.id)) {
                return;
            }
            if let Some(p) = i.providers.get_mut(provider)
                && p.checking
                && !p.edited_during
            {
                p.first = false;
                p.queued = p.queued.filter(|c| !matches!(c, Cause::First | Cause::Edit));
            }
        });
        self.recompute_due(provider);
    }

    /// A check of `provider` for `cause` left these busy feeds out: each makes its provider due at
    /// once when it is freed ([`Feeds::release`]); one freed meanwhile does so now.
    pub(crate) fn owe(&self, provider: &str, feeds: &[String], cause: Cause) {
        self.with(|i| {
            for id in feeds {
                let Some(f) = i.feeds.get_mut(id).filter(|f| f.def.is_some()) else {
                    continue;
                };
                f.owed = Some(Cause::merge(f.owed, cause));
                if !f.busy
                    && let Some(p) = i.providers.get_mut(provider)
                {
                    p.owed = Some(Cause::merge(p.owed, cause));
                }
            }
        });
        self.recompute_due(provider);
    }

    /// The running check of `provider` covers `taken` and leaves the busy feeds `left_out` out. Returns
    /// those it owes a check. One that only catches up on feeds left out before owes none to the others:
    /// they were checked since. Owing them one too would never end where each check gives every feed a new
    /// run, as each would find another feed busy. Nudges up to `nudge_seq` wait, if any: where the others
    /// have not been checked for those, they are owed a check as well.
    pub(crate) fn still_owed(
        &self,
        provider: &str,
        taken: &BTreeSet<String>,
        mut left_out: Vec<String>,
        nudge_seq: Option<i64>,
    ) -> Vec<String> {
        self.with(|i| {
            for id in taken {
                if let Some(f) = i.feeds.get_mut(id) {
                    f.owed = None;
                }
            }
            // Nor is a free feed owed one that the check passed over: it is off, or its list says when.
            for (id, f) in &mut i.feeds {
                let mine = f.def.as_ref().and_then(|d| d.provider.as_deref()) == Some(provider);
                if mine && !f.busy && !left_out.contains(id) {
                    f.owed = None;
                }
            }
            let only_owed = i
                .providers
                .get(provider)
                .is_some_and(|p| p.catch_up && (nudge_seq.is_none() || p.nudges_seen == nudge_seq));
            if only_owed {
                left_out.retain(|id| i.feeds.get(id).is_some_and(|f| f.owed.is_some()));
            }
        });
        left_out
    }

    /// The running check of `provider` ends: see [`ProviderRt::nudges_seen`].
    pub(crate) fn nudges_seen(&self, provider: &str, nudge_seq: Option<i64>) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.nudges_seen = nudge_seq;
            }
        });
    }

    /// The cause a freed feed owes its provider, if a check left it out (tests).
    #[doc(hidden)]
    pub fn owed(&self, feed: &str) -> Option<&'static str> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.owed).map(Cause::as_str))
            .flatten()
    }

    /// The providers whose last check was cut off by the end of core, and that haven't begun another.
    pub(crate) fn cut_off_providers(&self) -> Vec<String> {
        let cut_off = |i: &mut Inner| {
            let ids = i.providers.iter().filter(|(_, p)| p.cut_off);
            ids.map(|(id, _)| id.clone()).collect()
        };
        self.with(cut_off).unwrap_or_default()
    }

    /// The start of the provider's next check is stored, and with it that the one before was cut off.
    pub(crate) fn counted_cut_off(&self, provider: &str) {
        self.with(|i| i.providers.get_mut(provider).map(|p| p.cut_off = false));
    }

    /// Holds a provider's next check until `at` at the earliest: a full light lane's retry, a
    /// voided check's wait for its configuration reload, a failed setup's backoff. Set before
    /// the check ends ([`Feeds::provider_done`]), so the scheduler never sees the provider free
    /// without it, and kept through every recomputation of the schedule until a check starts or
    /// an edit of the provider's source makes it due (feeds.md §3; #45).
    pub(crate) fn retry_at(&self, provider: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.retry_at = Some(p.retry_at.map_or(at, |r| r.max(at)));
                p.due = Some(p.due.map_or(at, |d| d.max(at)));
            }
        });
        self.claims.wake.notify_one();
    }

    /// The running check of `provider` for `cause` could not start: the next one runs at `at`, for
    /// the same cause where that check didn't wait for the trigger. Not queued behind the check, which
    /// would start a "Check now" again at once.
    pub(crate) fn defer(&self, provider: &str, cause: Cause, at: Timestamp) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                keep_cause(p, cause);
            }
        });
        self.retry_at(provider, at);
    }

    /// The retry a provider's next check waits for, if one holds ([`Feeds::retry_at`]; tests).
    #[doc(hidden)]
    pub fn retry_pending(&self, provider: &str) -> Option<Timestamp> {
        let now = self.clock.now();
        self.with(|i| {
            i.providers
                .get(provider)
                .and_then(|p| p.retry_at)
                .filter(|r| *r > now)
        })
        .flatten()
    }

    /// Whether a failed schedule write is waiting to be retried for `provider` (tests).
    #[doc(hidden)]
    pub fn schedule_retry_pending(&self, provider: &str) -> bool {
        self.with(|i| {
            i.providers
                .get(provider)
                .is_some_and(|p| p.schedule_retry.is_some())
        })
        .unwrap_or(false)
    }

    /// Current monotonic schedule persistence generation for `provider`.
    pub(crate) fn schedule_gen(&self, provider: &str) -> u64 {
        self.with(|i| i.providers.get(provider).map_or(0, |p| p.schedule_gen))
            .unwrap_or(0)
    }

    /// Current monotonic trigger-edit commit generation for `provider`.
    pub(crate) fn trigger_commit_gen(&self, provider: &str) -> u64 {
        self.with(|i| i.providers.get(provider).map_or(0, |p| p.trigger_commit_gen))
            .unwrap_or(0)
    }

    /// Records a failed schedule persistence write so the scheduler loop retries it with backoff.
    pub(crate) fn record_schedule_persist_failure(
        &self,
        provider: &str,
        provider_next: Option<ProviderNextRetry>,
        trigger_edit: bool,
    ) {
        self.record_schedule_persist_failure_inner(provider, None, provider_next, trigger_edit);
    }

    /// Like [`Self::record_schedule_persist_failure`], but ignores the call if `provider`'s
    /// `schedule_gen` has already moved past `expected_gen` (so a superseded failure or post-await
    /// fallback never resurrects or overwrites a newer writer commit).
    pub(crate) fn record_schedule_persist_failure_if(
        &self,
        provider: &str,
        expected_gen: u64,
        provider_next: Option<ProviderNextRetry>,
        trigger_edit: bool,
    ) {
        self.record_schedule_persist_failure_inner(provider, Some(expected_gen), provider_next, trigger_edit);
    }

    fn record_schedule_persist_failure_inner(
        &self,
        provider: &str,
        expected_gen: Option<u64>,
        provider_next: Option<ProviderNextRetry>,
        trigger_edit: bool,
    ) {
        let now = self.clock.now();
        let armed = self
            .with(|i| {
                let Some(p) = i.providers.get_mut(provider) else {
                    return false;
                };
                if p.def.is_none() || expected_gen.is_some_and(|g| p.schedule_gen != g) {
                    return false;
                }
                let generation = next_nonzero_u64(&mut i.next_schedule_gen);
                p.schedule_gen = generation;
                let entry = p.schedule_retry.get_or_insert(ScheduleRetry {
                    at: now,
                    attempts: 0,
                    persisting_claim: None,
                    generation,
                    trigger_edit: false,
                    provider_next: None,
                });
                entry.generation = generation;
                entry.attempts = entry.attempts.saturating_add(1);
                entry.at = now + schedule_retry_delay(entry.attempts);
                entry.trigger_edit |= trigger_edit;
                if provider_next.is_some() {
                    entry.provider_next = provider_next;
                }
                true
            })
            .unwrap_or(false);
        if armed {
            self.claims.wake.notify_one();
        }
    }

    /// Re-arms backoff after an in-flight `retry_schedule_persist` attempt fails, without
    /// resurrecting a cleared retry, overwriting a newer `schedule_retry` generation, or
    /// disturbing another retry attempt's claim or double-bumping backoff.
    fn rearm_schedule_persist_retry(&self, provider: &str, taken_gen: u64, claim_id: u64) {
        let now = self.clock.now();
        let wake = self
            .with(|i| {
                let Some(p) = i.providers.get_mut(provider) else {
                    return false;
                };
                let Some(r) = p.schedule_retry.as_mut() else {
                    return false;
                };
                if r.persisting_claim != Some(claim_id) {
                    return false;
                }
                r.persisting_claim = None;
                if r.generation == taken_gen {
                    r.attempts = r.attempts.saturating_add(1);
                    r.at = now + schedule_retry_delay(r.attempts);
                }
                true
            })
            .unwrap_or(false);
        if wake {
            self.claims.wake.notify_one();
        }
    }

    /// True if `taken_gen` is still the current pending retry generation for `provider`.
    fn schedule_retry_current(&self, provider: &str, taken_gen: u64) -> bool {
        self.with(|i| {
            i.providers
                .get(provider)
                .and_then(|p| p.schedule_retry.as_ref())
                .is_some_and(|r| r.generation == taken_gen)
        })
        .unwrap_or(false)
    }

    /// Clears any pending `set_provider_next` retry once a newer write has persisted.
    pub(crate) fn clear_provider_next_retry(&self, provider: &str) {
        self.with(|i| {
            let Some(p) = i.providers.get_mut(provider) else {
                return;
            };
            let generation = next_nonzero_u64(&mut i.next_schedule_gen);
            p.schedule_gen = generation;
            if let Some(r) = p.schedule_retry.as_mut() {
                r.provider_next = None;
                r.generation = generation;
                if !r.trigger_edit {
                    p.schedule_retry = None;
                }
            }
        });
    }

    /// Puts a provider's next check at `at` (a rate-limit pause).
    pub(crate) fn set_due(&self, provider: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.due = Some(at);
                p.route_retry_at = None;
            }
        });
        self.claims.wake.notify_one();
    }

    /// Defers a provider check because Core currently has no route to reach it, so `recompute_due`
    /// preserves the backoff window and route changes can wake it immediately. Where the check for `cause`
    /// reached no file at all the next one is for the same ([`Feeds::defer`]); after one that skipped only some
    /// (`None`) it is an ordinary one, or it would fetch the others again every time.
    pub(crate) fn set_route_waiting(&self, provider: &str, cause: Option<Cause>, at: Timestamp) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                if let Some(cause) = cause {
                    keep_cause(p, cause);
                }
                p.route_retry_at = Some(at);
                p.due = Some(at);
            }
        });
        self.claims.wake.notify_one();
    }

    /// Advances every feed provider currently waiting on route recovery. One whose last check skipped
    /// only some files is due by its retry at the latest: `min_interval` holds for a forced check too.
    pub(crate) fn wake_route_waiting(&self, now: Timestamp) {
        let mut woke = false;
        self.with(|i| {
            let waiting: Vec<(String, Timestamp)> = i
                .providers
                .iter_mut()
                .filter_map(|(id, p)| {
                    let retry = p.route_retry_at.take()?;
                    p.force = true;
                    Some((id.clone(), retry))
                })
                .collect();
            for (id, retry) in waiting {
                recompute_due_in(i, &id, now);
                if let Some(p) = i.providers.get_mut(&id)
                    && p.due.is_some_and(|d| d > retry)
                {
                    p.route_retry_at = Some(retry);
                    recompute_due_in(i, &id, now);
                }
                woke = true;
            }
        });
        if woke {
            self.claims.wake.notify_one();
        }
    }

    /// Recomputes a provider's due time from its trigger, its feeds' asks and what made it due
    /// (feed-scheduling.md §5).
    pub(crate) fn recompute_due(&self, provider: &str) {
        let now = self.clock.now();
        self.with(|i| recompute_due_in(i, provider, now));
        self.claims.wake.notify_one();
    }

    /// A check failed before anything could be recorded: the streak, for the backoff.
    pub(crate) fn setup_failed(&self, provider: &str) -> u32 {
        self.with(|i| {
            let p = i.providers.entry(provider.to_string()).or_default();
            p.setup_failures = p.setup_failures.saturating_add(1);
            p.setup_failures
        })
        .unwrap_or(1)
    }

    pub(crate) fn setup_ok(&self, provider: &str) {
        self.with(|i| {
            if let Some(p) = i.providers.get_mut(provider) {
                p.setup_failures = 0;
            }
        });
    }

    /// Marks the feed busy; false when it already is.
    fn try_acquire(&self, feed: &str) -> bool {
        self.with(|i| {
            let f = i.feeds.entry(feed.to_string()).or_default();
            if f.busy {
                false
            } else {
                f.busy = true;
                true
            }
        })
        .unwrap_or(false)
    }

    /// Marks each of `feeds` busy that isn't; returns the ones taken.
    pub(crate) fn acquire_many(&self, feeds: &[String]) -> Vec<String> {
        self.with(|i| {
            feeds
                .iter()
                .filter(|id| {
                    let f = i.feeds.entry((*id).clone()).or_default();
                    if f.busy || f.def.is_none() {
                        false
                    } else {
                        f.busy = true;
                        true
                    }
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
    }

    /// A provider check ended: frees the provider, and runs a check queued meanwhile
    /// ([`Feeds::complete`]).
    pub(crate) fn provider_done(&self, state: &SharedState, provider: &str) {
        if let Some(cause) = self.complete(provider, self.clock.now()) {
            spawn_check(state, provider, cause);
        }
        self.checked.notify_waiters();
    }

    /// The end of a provider check, in one step under the runtime's lock (#45): the provider
    /// is freed, a retry the check left is kept (or replaced by an edit that arrived meanwhile),
    /// and the follow-up queued during the check is consumed once. A queued "Check now" starts
    /// here, in the same step, when it may (else it is scheduled as [`Feeds::trigger_provider`]
    /// would); any other queued cause makes the provider due at once. Neither the scheduler nor
    /// another explicit start can see the provider free with its follow-up still queued, so the
    /// follow-up runs once. A provider deleted during the check leaves the runtime now (one
    /// created again with its id meanwhile has its definition back, and stays). Returns the
    /// cause of the check this started: the caller spawns it.
    pub(crate) fn complete(&self, provider: &str, now: Timestamp) -> Option<Cause> {
        let started = self
            .with(|i| {
                let p = i.providers.get_mut(provider)?;
                p.checking = false;
                p.running = None;
                if std::mem::take(&mut p.edited_during) {
                    p.retry_at = None;
                }
                if p.def.is_none() {
                    // Deleted while it ran (`reload` kept it for this check): nothing waits.
                    i.providers.remove(provider);
                    return None;
                }
                let c = p.queued.take()?;
                if c == Cause::First {
                    p.first = true;
                }
                p.cause = Some(Cause::merge(p.cause, c));
                p.force = true;
                if c == Cause::CheckNow && start_decision(self.registry(), i, provider, c, now).is_ok() {
                    return Some(c);
                }
                None
            })
            .flatten();
        self.recompute_due(provider);
        started
    }

    /// Queues the purge of a deleted feed's data ([`purge`]) once the feed id is free; a feed
    /// created again with that id waits for it.
    pub(crate) fn submit_purge(&self, state: &SharedState, feed: &str, run: i64) {
        let start = self
            .with(|i| mark_purge(i.feeds.entry(feed.to_string()).or_default(), run))
            .unwrap_or(false);
        if start {
            queue_purge(state, feed, run);
        }
    }

    /// A purge ended: the feed id is free, unless another deletion asked for a newer purge. A
    /// feed created again with the id is a new feed (a manual one runs its start check).
    pub(crate) fn purge_done(&self, state: &SharedState, feed: &str) {
        let (guard, provider) = self
            .with(|i| {
                let f = i.feeds.get_mut(feed)?;
                f.purging = None;
                // Nothing the deleted feed's checks left in memory carries over.
                f.floor = None;
                f.manual_retry = None;
                f.ask = None;
                let def = f.def.as_ref()?;
                let guard = def
                    .is_manual()
                    .then(|| FollowUpGuard::track(&f.follow_up, &self.activity));
                Some((guard, def.provider.clone()))
            })
            .flatten()
            .unwrap_or((None, None));
        let manual = guard.is_some();
        self.release(state, feed);
        if manual {
            let _ = self.trigger_manual(state, feed);
        }
        drop(guard);
        if let Some(p) = provider {
            // A feed created again is a new feed: due at once, with no `min_interval` carried
            // over from checks that left it out while its id was being purged.
            self.want_now(&p, Cause::First);
        }
    }

    /// Frees a busy feed and starts what waited for it: a purge, a queued save, and a re-ingest
    /// or re-gate an edit asked for meanwhile (re-derived from the stored runs, so a run that
    /// already used the new parameters isn't repeated).
    pub(crate) fn release(&self, state: &SharedState, feed: &str) {
        let purge = self
            .with(|i| {
                let f = i.feeds.get_mut(feed)?;
                f.rebuilding = false;
                f.rereading = false;
                f.accept.take_if(|a| a.running);
                let run = f.pending_purge.take()?;
                let guard = FollowUpGuard::track(&f.follow_up, &self.activity);
                f.busy = false;
                Some((run, guard))
            })
            .flatten();
        if let Some((run, _guard)) = purge {
            self.submit_purge(state, feed, run);
            return;
        }
        // A damaged store is rebuilt before anything else of the feed runs: until then its
        // runs fail. The feed stays busy.
        let rebuild = self
            .with(|i| {
                i.feeds.get_mut(feed).is_some_and(|f| {
                    let start = std::mem::take(&mut f.pending_rebuild) && f.def.is_some();
                    f.rebuilding = start;
                    start
                })
            })
            .unwrap_or(false);
        if rebuild {
            rebuild::submit(state, feed);
            return;
        }
        let mut replayed = false;
        let (accept, save, reingest, regate, owed, imports_guard, accept_guard, manual_guard) = self
            .with(|i| {
                let Some(f) = i.feeds.get_mut(feed) else {
                    return (None, false, false, false, None, None, None, None);
                };
                // Asked for again meanwhile: that look at the feed frees its bundles.
                replayed = std::mem::take(&mut f.replaying) && !(f.pending_reingest && f.def.is_some());
                f.busy = false;
                if f.def.is_none() {
                    // A deleted feed: nothing waits for it any more.
                    i.feeds.remove(feed);
                    return (None, false, false, false, None, None, None, None);
                }
                let provider = f.def.as_ref().and_then(|d| d.provider.clone());
                // Its run is stored: a check catches up on the one that left it out.
                let owed = f.owed.and_then(|c| {
                    let provider = provider?;
                    let p = i.providers.get_mut(&provider)?;
                    p.owed = Some(Cause::merge(p.owed, c));
                    Some(provider)
                });
                let save = std::mem::take(&mut f.queued_save);
                let reingest = std::mem::take(&mut f.pending_reingest);
                let regate = std::mem::take(&mut f.pending_regate);
                let accept = f.take_accept();
                let imports = f.imports && f.import_retry.is_none();
                let imports_guard = imports.then(|| FollowUpGuard::track(&f.follow_up, &self.activity));
                let accept_guard = accept
                    .as_ref()
                    .map(|_| FollowUpGuard::track(&f.follow_up, &self.activity));
                let manual_guard =
                    (reingest || regate || save).then(|| FollowUpGuard::track(&f.follow_up, &self.activity));
                (
                    accept,
                    save,
                    reingest,
                    regate,
                    owed,
                    imports_guard,
                    accept_guard,
                    manual_guard,
                )
            })
            .unwrap_or((None, false, false, false, None, None, None, None));
        if replayed {
            self.replay_settled(state, feed);
        }
        if let Some(provider) = owed {
            self.recompute_due(&provider);
        }
        if let Some(guard) = imports_guard {
            let (s, f) = (state.clone(), feed.to_string());
            tokio::spawn(async move {
                let _guard = guard;
                s.feeds.resume_import(&s, &f, false).await;
            });
        }
        if let Some(a) = accept {
            self.run_accept(state, feed, a);
            drop(accept_guard);
        }
        if reingest || regate {
            let (s, f) = (state.clone(), feed.to_string());
            tokio::spawn(async move {
                let _guard = manual_guard;
                if reingest {
                    s.feeds.look_again(&s, &f).await;
                } else {
                    s.feeds.maybe_regate(&s, &f).await;
                }
                if save {
                    let _ = s.feeds.trigger_manual(&s, &f);
                }
            });
        } else if save {
            let _ = self.trigger_manual(state, feed);
            drop(manual_guard);
        }
        self.bump_activity();
        self.claims.wake.notify_one();
    }

    /// The feed's parser replay has ended, or it needs none: its bundles build from what it has.
    fn replay_settled(&self, state: &SharedState, feed: &str) {
        let cx = crate::compiler::BuildCx::of(state);
        cx.compiler.feed_settled(&cx, feed);
    }

    /// Looks at the feed's accepted file and its waiting update again after `wait`: nothing else
    /// asks before the next start. A later call takes the place of an earlier one.
    fn reingest_later(&self, state: &SharedState, feed: &str, wait: Duration) {
        let (s, f) = (state.clone(), feed.to_string());
        let at = self.clock.instant() + wait;
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed) {
                f.reread_at = Some(at);
            }
        });
        tokio::spawn(async move {
            tokio::select! {
                () = s.shutdown.cancelled() => return,
                () = s.clock.sleep_until(at) => {}
            }
            let due = s
                .feeds
                .with(|i| i.feeds.get_mut(&f)?.reread_at.take_if(|t| *t == at))
                .flatten();
            if due.is_some() {
                s.feeds.look_again(&s, &f).await;
            }
        });
    }

    /// The run that reads one of the feed's files with its edited settings failed: it is
    /// tried again, after a longer wait each time, so one that always fails costs little.
    pub(crate) fn reingest_failed(&self, state: &SharedState, feed: &str) {
        let wait = self
            .with(|i| {
                let f = i.feeds.get_mut(feed)?;
                f.reread_wait = Some(next_reread_retry(f.reread_wait));
                f.reread_wait
            })
            .flatten();
        if let Some(wait) = wait {
            self.reingest_later(state, feed, wait);
        }
    }

    /// Looks at whether the feed's accepted file must be read again, and its waiting update judged
    /// again, once its job in progress ends.
    pub(crate) fn recheck_when_free(&self, feed: &str) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed) {
                f.pending_reingest = true;
                f.pending_regate = true;
            }
        });
    }

    /// Looks only at whether the feed's waiting update must be judged again, once its job in progress ends.
    pub(crate) fn regate_when_free(&self, feed: &str) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed) {
                f.pending_regate = true;
            }
        });
    }

    /// The store of feed `feed` was rebuilt: its source is asked again when the rebuild's job
    /// frees the feed ([`Feeds::release`]). A run that met the damage, or that found the store
    /// waiting for its rebuild, failed and published nothing, and the rebuild read only the
    /// downloads of applied runs: a manual feed's saved file runs if no run has read it, and a
    /// provider feed's provider is due at once.
    pub(crate) fn after_rebuild(&self, feed: &str) {
        self.ask_again(feed);
    }

    /// Asks the feed's source again once the feed is free, or reads a manual feed's saved file.
    pub(crate) fn ask_again(&self, feed: &str) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && let Some(def) = &f.def
            {
                // Recovery restored accepted entries. A saved edit still needs a normal gated run.
                f.pending_reingest = true;
                if def.is_manual() {
                    f.queued_save = true;
                } else {
                    f.owed = Some(Cause::merge(f.owed, Cause::Trigger));
                }
            }
        });
    }

    /// The store of feed `feed` is damaged: its rebuild starts now, or when the feed's job in
    /// progress ends. Nothing for a feed that is being rebuilt, was deleted, or is unknown.
    pub(crate) fn want_rebuild(&self, state: &SharedState, feed: &str) {
        let start = self
            .with(|i| {
                let Some(f) = i.feeds.get_mut(feed) else {
                    return false;
                };
                if f.def.is_none() || f.rebuilding || f.purging.is_some() {
                    return false;
                }
                if f.busy {
                    f.pending_rebuild = true;
                    return false;
                }
                f.busy = true;
                f.rebuilding = true;
                true
            })
            .unwrap_or(false);
        if start {
            rebuild::submit(state, feed);
        }
    }

    /// Queues a run of a feed the caller holds busy. A job the heavy lane refuses frees it:
    /// false.
    pub(crate) fn submit(&self, state: &SharedState, feed: &str, work: Work) -> bool {
        self.submit_at(state, feed, work, Priority::P1)
    }

    /// [`Self::submit`] at another priority than a provider's file.
    fn submit_at(&self, state: &SharedState, feed: &str, work: Work, priority: Priority) -> bool {
        let import = match &work {
            Work::Import { import, source_gen } => Some((*import, *source_gen)),
            _ => None,
        };
        let reread = matches!(work, Work::Replay { .. } | Work::Reingest | Work::Regate { .. });
        let guard = JobGuard::new(state.clone(), feed);
        let job = IngestJob::new(state.clone(), feed, work, guard);
        if state.scheduler.heavy.submit(priority, Box::new(job)) == crate::scheduler::Submitted::Dropped {
            if state.scheduler.heavy.is_closed() {
                // Shutting down, not full: no retry, and an import's refusal is no attempt (its
                // run starts again with the next start).
                return false;
            }
            tracing::warn!(feed = %feed, "the heavy lane is full; the feed's run is tried again later");
            if reread {
                self.reingest_later(state, feed, REREAD_RETRY);
            }
            // A manual feed has no next scheduled check: its run is tried again in a minute.
            self.retry_manual(feed, self.clock.now() + jiff::SignedDuration::from_mins(1));
            if let Some((id, sgen)) = import {
                // An import's run refused counts as an attempt, so its retries are bounded too
                // (README §2 Bounded): past the attempts its run would be rejected at its start,
                // and one that can't even be queued then is dropped, and counted as a rejected
                // run of the feed that says why (`ingest::record_dropped_import`).
                let (s, f) = (state.clone(), feed.to_string());
                let def = self.def(feed);
                tokio::spawn(async move {
                    let alerts = s.alerts.clone();
                    let clock = s.clock.clone();
                    let coalesced = s.events.coalesced().clone();
                    let f2 = f.clone();
                    let r =
                        s.db.write(move |c| {
                            let tx = c.transaction()?;
                            let n = store::import_attempt(&tx, id, &f2, sgen, true)?;
                            let mut ch = crate::alerts::Changes::default();
                            let mut event = None;
                            let dropped = n.filter(|n| n.attempts > ingest::MAX_IMPORT_ATTEMPTS);
                            if let Some(n) = dropped {
                                let reason = ingest::dropped_reason(n.started(), n.refused);
                                event = match &def {
                                    Some(def) => ingest::record_dropped_import(
                                        &tx,
                                        &alerts,
                                        def,
                                        id,
                                        sgen,
                                        &reason,
                                        &clock.now_ts(),
                                        &mut ch,
                                    )?,
                                    None => {
                                        store::delete_import(&tx, id, &f2, sgen)?;
                                        None
                                    }
                                };
                            }
                            tx.commit()?;
                            alerts.committed(&ch);
                            // On the writer, right after the commit (`web::events` module docs).
                            if let Some(e) = &event {
                                coalesced.feed_run(e.clone());
                            }
                            Ok::<_, anyhow::Error>((dropped.is_some(), event.is_some(), ch))
                        })
                        .await;
                    match r {
                        Ok((true, stored, ch)) => {
                            tracing::warn!(feed = %f, import = id,
                                "an import's run was refused or failed too often; the import is dropped");
                            s.alerts.announce(ch);
                            if stored {
                                metrics::run_stored(
                                    &s,
                                    &f,
                                    RunStatus::Rejected,
                                    &TypeCounts::default(),
                                    &TypeCounts::default(),
                                    &TypeCounts::default(),
                                    0,
                                    false,
                                )
                                .await;
                            }
                        }
                        Ok((false, _, _)) => {}
                        Err(e) => tracing::warn!(feed = %f, import = id, error = %format!("{e:#}"),
                            "cannot count an import's refused run"),
                    }
                });
            }
            return false;
        }
        true
    }

    /// When a manual feed's run that couldn't start or failed runs again, if one waits.
    pub fn manual_retry(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.manual_retry))
            .flatten()
    }

    /// A manual feed's run couldn't start or failed: it runs again at `at`, or earlier if a
    /// retry already waits (no-op for provider feeds). Public for tests, which move a retry
    /// earlier.
    pub fn retry_manual(&self, feed: &str, at: Timestamp) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && f.def.as_ref().is_some_and(FeedDef::is_manual)
            {
                f.manual_retry = Some(f.manual_retry.map_or(at, |r| r.min(at)));
            }
        });
        self.claims.wake.notify_one();
    }

    /// Starts (or queues) the run of a manual feed's current file (a save, or the run core makes
    /// at start for a file no run has read yet; feeds.md §1).
    pub fn trigger_manual(&self, state: &SharedState, feed: &str) -> Triggered {
        let decision = self.with(|i| {
            let Some(f) = i.feeds.get_mut(feed) else {
                return Triggered::Unknown;
            };
            let Some(def) = &f.def else {
                return Triggered::Unknown;
            };
            if !def.is_manual() {
                return Triggered::Unknown;
            }
            if !def.enabled {
                // A disabled feed gets no runs; its saves are kept and ingested when it is
                // enabled again.
                return Triggered::Disabled;
            }
            if f.busy {
                f.queued_save = true;
                return Triggered::Queued;
            }
            f.busy = true;
            f.manual_retry = None;
            Triggered::Started
        });
        match decision {
            Some(Triggered::Started) => {
                self.bump_activity();
                let (s, f) = (state.clone(), feed.to_string());
                tokio::spawn(async move { manual::run(s, f).await });
                Triggered::Started
            }
            Some(Triggered::Queued) => {
                self.bump_activity();
                Triggered::Queued
            }
            Some(other) => other,
            None => Triggered::Unknown,
        }
    }

    /// "Check now" and the other causes that make a provider due at once: starts the check, or
    /// queues it behind a running one, or schedules it at `min_interval` (or the end of a
    /// rate-limit pause of its scope: a server's cooldown holds "Check now" too).
    pub fn trigger_provider(&self, state: &SharedState, provider: &str, cause: Cause) -> Triggered {
        let now = self.clock.now();
        let decided = self.with(|i| {
            follow_clock_back(i, now);
            start_decision(self.registry(), i, provider, cause, now)
        });
        match decided {
            None => Triggered::Unknown,
            Some(Err(r)) => {
                self.claims.wake.notify_one();
                r
            }
            Some(Ok(())) => {
                spawn_check(state, provider, cause);
                Triggered::Started
            }
        }
    }

    /// [`Self::maybe_reingest`], then [`Self::maybe_regate`]: never the newer file first, which
    /// would be judged by entries read with the settings from before an edit. The run checks that
    /// itself where another edit comes in between ([`store::can_regate`]).
    pub(crate) async fn look_again(&self, state: &SharedState, feed: &str) {
        if self.maybe_reingest(state, feed).await {
            self.maybe_regate(state, feed).await;
        }
    }

    /// Reads the latest applied blob again when the feed's ingest parameters no longer match the
    /// ones it was applied with, or another parser version read it ([`replay::due`]). The
    /// comparison is with the latest *applied* source run, not the newest run: a run that read
    /// the new parameters but ended held or rejected changed no entries, so the applied set
    /// still has the old ones. While the parser version differs, new parameters are applied by a
    /// replay too, which has its gates.
    ///
    /// False when that waits for the feed to be free, or for a retry: the follow-up then looks at
    /// the waiting update too.
    async fn maybe_reingest(&self, state: &SharedState, feed: &str) -> bool {
        // Leave idle feeds available for their first download during the database read.
        let want = self.with(|i| i.feeds.get_mut(feed)?.idle_for_reingest().map(IngestParams::of));
        let Some(want) = want.flatten() else { return false };
        let (f, params) = (feed.to_string(), want.clone());
        let modules = state.config.modules.clone();
        let mut unknown = false;
        let work = state
            .db
            .read(move |c| {
                if replay::due(c, &modules, &f, &want)?.is_some() {
                    return Ok(Some((Work::Replay { approve: None }, store::bundles_of(c, &f)?)));
                }
                if replay::outstanding(c, &modules, &f, &want)?.is_some() {
                    // This replay has failed or waits, so nothing else reads the file.
                    return Ok(None);
                }
                let blob = store::blob_to_reingest(c, &f, &want)?;
                Ok::<_, anyhow::Error>(blob.map(|_| (Work::Reingest, vec![])))
            })
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(feed = %feed, error = %format!("{e:#}"),
                    "cannot tell whether the feed's file must be read again");
                self.reingest_later(state, feed, REREAD_RETRY);
                unknown = true;
                None
            });
        if !matches!(work, Some((Work::Replay { .. }, _)))
            && let Err(e) = replay::settle(state, feed, params).await
        {
            tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot end a parser replay's wait");
        }
        let Some((work, bundles)) = work else {
            self.replay_settled(state, feed);
            return !unknown;
        };
        if matches!(work, Work::Replay { .. }) {
            return self.submit_replay(state, feed, work, &bundles);
        }
        let start = self.with(|i| {
            let f = i.feeds.get_mut(feed)?;
            f.idle_for_reingest()?;
            f.busy = true;
            // This run, and the look at the waiting update after it, take the retry's place.
            f.reread_at = None;
            f.rereading = true;
            Some(())
        });
        if start.flatten().is_none() {
            return false;
        }
        self.replay_settled(state, feed);
        self.submit(state, feed, work)
    }

    /// Queues a parser replay of an idle feed, whose bundles then wait for it: false for a busy
    /// feed, which is looked at again when its job ends, and when the heavy lane is full.
    fn submit_replay(&self, state: &SharedState, feed: &str, work: Work, bundles: &[String]) -> bool {
        let start = self.with(|i| {
            let f = i.feeds.get_mut(feed)?;
            f.idle_for_reingest()?;
            f.busy = true;
            f.replaying = true;
            Some(())
        });
        if start.flatten().is_none() {
            return false;
        }
        state.compiler.wait_for_feed(feed, bundles);
        self.submit(state, feed, work)
    }

    /// Starts the held replay an admin approved; false while the feed is busy.
    pub(crate) async fn start_replay(
        &self,
        state: &SharedState,
        feed: &str,
        approve: Option<i64>,
    ) -> anyhow::Result<bool> {
        let f = feed.to_string();
        let bundles = state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::bundles_of(c, &f)?))
            .await?;
        Ok(self.submit_replay(state, feed, Work::Replay { approve }, &bundles))
    }

    /// True while a parser replay of the feed is queued or running.
    pub fn is_replaying(&self, feed: &str) -> bool {
        self.with(|i| i.feeds.get(feed).is_some_and(|f| f.replaying))
            .unwrap_or(false)
    }

    /// True while a settings edit's own run, no replay, is queued or running.
    pub fn is_rereading(&self, feed: &str) -> bool {
        self.with(|i| i.feeds.get(feed).is_some_and(|f| f.rereading))
            .unwrap_or(false)
    }

    /// Judges the newest held or rejected run again with the feed's settings as they are now, after
    /// an edit of its `update_gates` or of how its file is read ([`store::run_to_regate`]). It
    /// waits for a busy feed, so it follows a re-read of the older accepted file the same edit
    /// asked for, and the newer file ends on top.
    pub(crate) async fn maybe_regate(&self, state: &SharedState, feed: &str) {
        let want = self.with(|i| i.feeds.get_mut(feed)?.idle_for_regate().map(IngestParams::of));
        let Some(want) = want.flatten() else { return };
        let f = feed.to_string();
        let run = state.db.read(move |c| store::run_to_regate(c, &f, &want)).await;
        let run_id = match run {
            Ok(Some(id)) => id,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(feed = %feed, error = %format!("{e:#}"),
                    "cannot tell whether the feed's waiting update must be judged again");
                self.reingest_later(state, feed, REREAD_RETRY);
                return;
            }
        };
        let start = self.with(|i| {
            let f = i.feeds.get_mut(feed)?;
            f.idle_for_regate()?;
            f.busy = true;
            Some(())
        });
        if start.flatten().is_some() {
            self.submit(state, feed, Work::Regate { run_id });
        }
    }

    /// Queues an admin's accept of held run `run` with the content `blob` (#126), in place of an
    /// earlier one; [`Self::begin_accept`] starts it. The run checks again that it is still the newest
    /// held run with that content.
    pub(crate) fn queue_accept(&self, feed: &str, run: i64, blob: String) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed).filter(|f| f.def.is_some()) {
                f.accept = Some(AcceptReq {
                    run,
                    blob,
                    running: false,
                });
                f.accept_at = None;
                f.accept_wait = None;
            }
        });
    }

    /// Runs the feed's queued accept, unless the feed is busy (its release does it then) or the accept
    /// waits for its time.
    pub(crate) fn begin_accept(&self, state: &SharedState, feed: &str) {
        let accept = self.with(|i| i.feeds.get_mut(feed)?.take_accept()).flatten();
        if let Some(a) = accept {
            self.run_accept(state, feed, a);
        }
    }

    /// Queues the run of an accept that [`FeedRt::take_accept`] took.
    fn run_accept(&self, state: &SharedState, feed: &str, a: AcceptReq) {
        let work = Work::Accept {
            run_id: a.run,
            blob: a.blob.clone(),
        };
        if !self.submit(state, feed, work) && !state.scheduler.heavy.is_closed() {
            self.accept_later(state, feed, a.run, a.blob);
        }
    }

    /// Forgets the queued accept of `run`, which an admin discarded.
    pub(crate) fn drop_accept(&self, feed: &str, run: i64) {
        self.with(|i| {
            if let Some(f) = i.feeds.get_mut(feed)
                && f.accept.as_ref().is_some_and(|a| a.run == run && !a.running)
            {
                f.accept = None;
                f.accept_at = None;
            }
        });
    }

    /// Tries an accept whose run could not start again after a wait, which doubles up to an hour.
    /// Until then it is queued, and the feed is free for other work: a newer download ends it.
    pub(crate) fn accept_later(&self, state: &SharedState, feed: &str, run: i64, blob: String) {
        let at = self
            .with(|i| {
                let f = i.feeds.get_mut(feed).filter(|f| f.def.is_some())?;
                if f.accept.as_ref().is_some_and(|a| a.run != run) {
                    return None; // a newer update was accepted meanwhile
                }
                let wait = next_reread_retry(f.accept_wait);
                let at = self.clock.instant() + wait;
                f.accept_wait = Some(wait);
                f.accept_at = Some(at);
                f.accept = Some(AcceptReq {
                    run,
                    blob,
                    running: false,
                });
                Some(at)
            })
            .flatten();
        let Some(at) = at else { return };
        let (s, f) = (state.clone(), feed.to_string());
        tokio::spawn(async move {
            tokio::select! {
                () = s.shutdown.cancelled() => return,
                () = s.clock.sleep_until(at) => {}
            }
            let due = s
                .feeds
                .with(|i| i.feeds.get_mut(&f)?.accept_at.take_if(|t| *t == at))
                .flatten();
            if due.is_some() {
                s.feeds.begin_accept(&s, &f);
            }
        });
    }

    /// Takes the feed busy for an admin's action on its runs (#126); false while busy. The
    /// caller frees it with [`Self::release`].
    pub(crate) fn try_take(&self, feed: &str) -> bool {
        self.try_acquire(feed)
    }

    /// The admin's accept queued or running for the feed (#126).
    pub fn accept_pending(&self, feed: &str) -> Option<AcceptReq> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.accept.clone()))
            .flatten()
    }

    /// True while a re-gate of the feed's waiting run waits for the feed to be free.
    pub fn regate_pending(&self, feed: &str) -> bool {
        self.with(|i| i.feeds.get(feed).is_some_and(|f| f.pending_regate))
            .unwrap_or(false)
    }

    /// Takes a feed busy for an import merged into it (feeds.md §4: it waits for any run of the
    /// feed in progress); false while busy.
    pub(crate) fn acquire_for_import(&self, feed: &str) -> bool {
        self.try_acquire(feed)
    }

    /// When a pending import of the feed whose run failed or couldn't be queued runs again
    /// (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn import_retry_at(&self, feed: &str) -> Option<Timestamp> {
        self.with(|i| i.feeds.get(feed).and_then(|f| f.import_retry))
            .flatten()
    }

    /// An import into the feed was accepted (its record is in `feed_imports`) and its run is
    /// being queued now.
    pub(crate) fn import_accepted(&self, feed: &str, import: i64) {
        self.with(|i| {
            let f = i.feeds.entry(feed.to_string()).or_default();
            f.imports = true;
            f.import_last = Some(import);
        });
    }

    /// Starts the run of the feed's oldest pending import once the feed is free (feeds.md §4): at
    /// start, when the feed is freed, or at `import_retry` (`retry`) after a run of it failed or
    /// couldn't be queued, which waits a minute instead of retrying at once.
    pub(crate) async fn resume_import(&self, state: &SharedState, feed: &str, retry: bool) {
        if !self.try_acquire(feed) {
            return; // freed later, it comes back here
        }
        let f = feed.to_string();
        let row = state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::oldest_import(c, &f)?))
            .await;
        let later = self.clock.now() + jiff::SignedDuration::from_mins(1);
        match row {
            Err(e) => {
                tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot read the feed's pending imports");
                self.with(|i| {
                    if let Some(f) = i.feeds.get_mut(feed) {
                        f.import_retry = Some(later);
                    }
                });
                self.release(state, feed);
            }
            Ok(None) => {
                self.with(|i| {
                    if let Some(f) = i.feeds.get_mut(feed) {
                        f.imports = false;
                        f.import_last = None;
                        f.import_retry = None;
                    }
                });
                self.release(state, feed);
            }
            Ok(Some(r)) => {
                let again = self
                    .with(|i| i.feeds.get(feed).and_then(|f| f.import_last) == Some(r.id))
                    .unwrap_or(false);
                if again && !retry {
                    tracing::warn!(feed = %feed, import = r.id, "an import's run failed or couldn't be queued; it runs again in a minute");
                    self.with(|i| {
                        if let Some(f) = i.feeds.get_mut(feed) {
                            f.import_retry = Some(later);
                        }
                    });
                    self.release(state, feed);
                    self.claims.wake.notify_one();
                    return;
                }
                self.with(|i| {
                    if let Some(f) = i.feeds.get_mut(feed) {
                        f.imports = true;
                        f.import_last = Some(r.id);
                        f.import_retry = None;
                    }
                });
                self.submit(
                    state,
                    feed,
                    Work::Import {
                        import: r.id,
                        source_gen: r.source_gen,
                    },
                );
            }
        }
    }

    /// Providers due now, with what made them due: marked checking and returned; manual feeds,
    /// imports and failed schedule writes whose retry is due; and when the loop should wake next.
    fn take_due(&self, now: Timestamp) -> DueWork {
        self.with(|i| {
            follow_clock_back(i, now);
            let pauses = i.pauses.clone();
            let mut due = Vec::new();
            let mut manual = Vec::new();
            let mut imports = Vec::new();
            let mut schedule_retries = Vec::new();
            let mut next: Option<Timestamp> = None;
            let next_claim = &mut i.next_retry_claim;
            for (id, p) in i.providers.iter_mut() {
                let Some(def) = &p.def else { continue };
                if let Some(r) = p.schedule_retry.as_mut()
                    && r.persisting_claim.is_none()
                {
                    if r.at <= now {
                        let claim_id = next_nonzero_u64(next_claim);
                        r.persisting_claim = Some(claim_id);
                        schedule_retries.push((id.clone(), claim_id));
                    } else {
                        next = Some(next.map_or(r.at, |n| n.min(r.at)));
                    }
                }
                // What made it due stays, for when its plugin is back.
                if !def.enabled || p.checking || self.registry.waiting(&def.module).is_some() {
                    continue;
                }
                let Some(mut d) = p.due else { continue };
                if let Some(u) = pauses
                    .get(&self.registry.pause_scope(&def.module, &def.config))
                    .filter(|u| **u > d)
                {
                    d = *u;
                }
                if d <= now {
                    p.checking = true;
                    let owed = p.owed.take();
                    p.catch_up = owed.is_some()
                        && !p.force
                        && !p.first
                        && p.cause.is_none()
                        && p.route_retry_at.is_none()
                        && p.trigger_next.is_none_or(|t| t > now)
                        && !i.feeds.values().any(|f| {
                            f.ask.is_some_and(|t| t <= now)
                                && f.def
                                    .as_ref()
                                    .is_some_and(|d| d.enabled && d.provider.as_ref() == Some(id))
                        });
                    if let Some(owed) = owed {
                        p.cause = Some(Cause::merge(p.cause, owed));
                    }
                    p.forced = std::mem::take(&mut p.force) || owed.is_some();
                    p.retry_at = None;
                    p.start_spread = None;
                    p.route_retry_at = None;
                    p.edited_during = false;
                    let first = std::mem::take(&mut p.first);
                    let cause = match p.cause.take() {
                        // "Check now" keeps its name (it bypasses a cron `! Expires:` floor).
                        Some(Cause::CheckNow) => Cause::CheckNow,
                        _ if first || p.last_check.is_none() => Cause::First,
                        Some(c) => c,
                        None if matches!(def.trigger, Trigger::Sqs { .. })
                            && p.trigger_next.is_some_and(|t| t <= now) =>
                        {
                            Cause::Backstop
                        }
                        None => Cause::Trigger,
                    };
                    due.push((id.clone(), cause));
                } else {
                    next = Some(next.map_or(d, |n| n.min(d)));
                }
            }
            for (id, f) in i.feeds.iter_mut() {
                if f.def.is_none() || f.busy {
                    continue;
                }
                match f.import_retry {
                    Some(r) if r <= now => {
                        f.import_retry = None;
                        imports.push(id.clone());
                    }
                    Some(r) => next = Some(next.map_or(r, |n| n.min(r))),
                    None => {}
                }
                let Some(def) = &f.def else { continue };
                if !def.is_manual() || !def.enabled {
                    continue;
                }
                match f.manual_retry {
                    Some(r) if r <= now => {
                        f.busy = true;
                        f.manual_retry = None;
                        manual.push(id.clone());
                    }
                    Some(r) => next = Some(next.map_or(r, |n| n.min(r))),
                    None => {}
                }
            }
            due.sort_by(|a, b| a.0.cmp(&b.0));
            manual.sort();
            imports.sort();
            schedule_retries.sort();
            DueWork {
                providers: due,
                manual,
                imports,
                schedule_retries,
                next,
            }
        })
        .unwrap_or_default()
    }

    /// Loads the learners from the stored history (feed-scheduling.md §4 "Rebuild": the current
    /// epoch's last 60 days), with each provider's `k`.
    async fn rebuild_learners(&self, state: &SharedState) {
        let feeds: Vec<(String, String)> = self
            .with(|i| {
                i.feeds
                    .iter()
                    .filter_map(|(id, f)| {
                        let d = f.def.as_ref()?;
                        Some((id.clone(), d.provider.clone()?))
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (id, provider) in feeds {
            self.rebuild_learner(state, &id, &provider).await;
        }
    }

    /// Loads one feed's learner, as [`Self::rebuild_learners`] does.
    pub(crate) async fn rebuild_learner(&self, state: &SharedState, feed: &str, provider: &str) {
        let (f, p) = (feed.to_owned(), provider.to_owned());
        let clock = state.clock.clone();
        let loaded = state
            .db
            .read(move |c| {
                let obs = schedule::epoch_observations(c, &f, clock.now(), clock.wrong_after())?;
                let k = store::load_provider_state(c, &p)?.k;
                Ok::<_, anyhow::Error>((obs, k))
            })
            .await;
        let Ok((obs, k)) = loaded else { return };
        let mut l = tokio::task::spawn_blocking(move || Learner::replay(&obs))
            .await
            .unwrap_or_default();
        if let Ok(mut m) = self.learners.lock() {
            l.k_chosen_at = m.get(feed).and_then(|l| l.k_chosen_at);
            if let Some(k) = k.filter(|k| (0.1..=50.0).contains(k)) {
                l.k = k;
            }
            m.insert(feed.to_owned(), l);
        }
    }

    /// Puts a trained copy of the feed's learner in place (a check's transaction, once it
    /// committed with the feed's source current), keeping the `k` chosen meanwhile.
    pub(crate) fn install_learner(&self, feed: &str, mut l: Learner) {
        if let Ok(mut m) = self.learners.lock() {
            if let Some(cur) = m.get(feed) {
                l.k = cur.k;
                l.k_chosen_at = cur.k_chosen_at;
            }
            m.insert(feed.to_string(), l);
        }
    }

    /// Rebuilds every feed's learner from the stored history now, as core does at start and
    /// daily (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub async fn rebuild_learners_now(&self, state: &SharedState) {
        self.rebuild_learners(state).await;
    }

    /// Runs `f` on the feed's learner only if it has one: a learner dropped meanwhile (a new model
    /// epoch, a deletion) isn't brought back by a result computed for the old one.
    pub(crate) fn with_existing_learner<T>(
        &self,
        feed: &str,
        f: impl FnOnce(&mut Learner) -> T,
    ) -> Option<T> {
        let mut m = self.learners.lock().ok()?;
        m.get_mut(feed).map(f)
    }

    /// A copy of the feed's learner.
    pub fn learner(&self, feed: &str) -> Option<Learner> {
        self.learners.lock().ok()?.get(feed).cloned()
    }

    /// Drops a feed's learner (a new model epoch, a deletion).
    pub(crate) fn drop_learner(&self, feed: &str) {
        if let Ok(mut m) = self.learners.lock() {
            m.remove(feed);
        }
    }

    /// Applies the current definitions: new, changed and removed feed providers and feeds
    /// (core.md §2 edits).
    ///
    /// Reloads run one at a time, each holding [`Feeds::reloading`] from its read of the model to
    /// its end. The config watcher's reload and a one-off one (a request for a feed not loaded
    /// yet, a preset install, an import) can be called at once, and an older reload applying the
    /// model it read after a newer one applied its own would put older definitions back until
    /// the next edit: a task for an `sqs` trigger already edited away, say, which ends at once
    /// and leaves the provider's queue unread (feed-scheduling.md §7: one task per enabled `sqs`
    /// provider). A reload reads the model only once it holds the lock, so the last one applies
    /// the newest definitions.
    ///
    /// True when it applied the definitions it read; false when it could not read them, and so
    /// left the previous ones in place.
    pub(crate) async fn reload(&self, state: &SharedState) -> bool {
        let serial = self.reloading.clone().lock_owned().await;
        let before = self.applied.load(std::sync::atomic::Ordering::Acquire);
        // A lookup request can disappear while sync waits. Once admitted, the reload owns
        // the lock until it has applied every change derived from the previous definitions.
        let state = state.clone();
        let task = tokio::spawn(
            async move {
                let _serial = serial;
                state.feeds.apply_reload(&state).await;
                // Read while the lock is still held: no other reload has applied since.
                state.feeds.applied.load(std::sync::atomic::Ordering::Acquire) != before
            }
            .in_current_span(),
        );
        match task.await {
            Ok(applied) => applied,
            Err(e) => {
                if e.is_panic() {
                    std::panic::resume_unwind(e.into_panic());
                }
                tracing::warn!("feed reload task was cancelled");
                false
            }
        }
    }

    async fn apply_reload(&self, state: &SharedState) {
        let (model, gens, queue_gens) = match feed_config(state).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "cannot reload feeds");
                return;
            }
        };
        // Each module's share of the light lane, inside the feed checks' share. Plugins come and go.
        for id in self.registry.ids() {
            if let Some(m) = self.registry.get(&id) {
                let lane = &state.scheduler.light;
                lane.set_limit(&format!("feed:{id}"), m.max_concurrent());
            }
            if let Some(plugin) = self.registry.plugin(&id) {
                let providers = model.feed_providers.values().filter(|p| p.module == id);
                plugin.stored_now(providers.map(|p| &p.config));
            }
        }
        if let Ok(mut pool) = self.provider_pools.lock() {
            pool.retain(|id, _| model.feed_providers.get(id).is_some_and(|p| p.enabled));
        }
        // Deleted feeds' data to retire (written with each deletion): the feed id is taken for
        // the purge in the same step that loads a feed created again with that id, so the new
        // feed's first check can't start before the purge is done.
        let purges = purge::pending(&state.db).await.unwrap_or_else(|e| {
            tracing::warn!(error = %format!("{e:#}"), "cannot read the pending feed purges");
            vec![]
        });
        if !purges.is_empty() {
            // A deletion closed its feed's store in its transaction; the store's view follows
            // here, so nothing reads a deleted feed's entries at the head while its purge waits.
            let reg = state.entries.registry().clone();
            if let Err(e) = state.db.write(move |c| purge::close_views(c, &reg)).await {
                tracing::warn!(error = %format!("{e:#}"), "cannot close the deleted feeds' stores yet");
            }
        }
        // A raised download limit: what failed is checked again now, not after its backoff.
        let limit = state.settings().feeds.max_download_mib;
        let raised = self.with(|i| i.max_download_mib.replace(limit).is_some_and(|old| limit > old));
        let failing = if raised == Some(true) {
            state.db.write(|c| store::retry_failing(c)).await.unwrap_or_else(|e| {
                tracing::warn!(error = %format!("{e:#}"), "cannot read the failing feed providers; each is checked again after its backoff");
                vec![]
            })
        } else {
            vec![]
        };
        let mut start_purges = Vec::new();
        let mut reingest = Vec::new();
        let mut start_manual = Vec::new();
        let mut removed = Vec::new();
        let mut retargeted: Vec<String> = Vec::new();
        let mut touched: Vec<String> = Vec::new();
        let mut trigger_edits: Vec<String> = Vec::new();
        let mut ended = false;
        self.with(|i| {
            // A queue without a poll generation has no state row yet: it isn't polled.
            i.sqs_queues = model
                .sqs_queues
                .iter()
                .filter_map(|(id, q)| Some((id.clone(), (q.clone(), *queue_gens.get(id)?))))
                .collect();
            // Providers.
            let gone: Vec<String> = i
                .providers
                .iter()
                .filter(|(k, p)| p.def.is_some() && !model.feed_providers.contains_key(*k))
                .map(|(k, _)| k.clone())
                .collect();
            ended |= !gone.is_empty();
            for k in &gone {
                let checking = i.providers.get(k).is_some_and(|p| p.checking);
                if checking {
                    if let Some(p) = i.providers.get_mut(k) {
                        p.end_check();
                        p.def = None;
                        p.due = None;
                        p.schedule_gen = next_nonzero_u64(&mut i.next_schedule_gen);
                        p.schedule_retry = None;
                    }
                } else {
                    i.providers.remove(k);
                }
            }
            let reg = self.registry();
            let key = |d: &FeedProviderDef| {
                reg.get(&d.module)
                    .map(|m| format!("{}|{}", d.module, m.epoch_key(&d.config)))
                    .unwrap_or_default()
            };
            for (id, def) in &model.feed_providers {
                let p = i.providers.entry(id.clone()).or_default();
                let current = gens.get(id).copied().unwrap_or_default();
                let previous = std::mem::replace(&mut p.generations, current);
                let recreated = previous.route.creation_gen.is_some()
                    && current.route.creation_gen.is_some()
                    && previous.route.creation_gen != current.route.creation_gen;
                if previous.route != current.route
                    && let Ok(mut pool) = self.provider_pools.lock()
                {
                    pool.remove(id);
                }
                let source_changed = previous.source.is_some()
                    && current.source.is_some()
                    && previous.source != current.source;
                if recreated {
                    // Deleted and created again between two reloads: a new provider.
                    p.end_check();
                    p.def = None;
                }
                match p.def.replace(def.clone()) {
                    None if std::mem::take(&mut p.restored) => {
                        // Its stored state after a start: its due time stands, unless a clock dated
                        // it ahead.
                        if p.trigger_next.is_none() && p.last_check.is_some() {
                            p.trigger_next =
                                schedule::trigger_next(&def.trigger, self.clock.now(), p.last_check);
                        }
                    }
                    None => {
                        // A new provider (one created again with a deleted one's id too): its
                        // first check is due at once.
                        p.last_check = None;
                        p.ask = None;
                        p.trigger_next = None;
                        p.cause = Some(Cause::First);
                        p.first = true;
                        // A retry or back-off is the old provider's: the end of its check, if it
                        // still runs, drops the one it leaves too ([`Feeds::complete`]).
                        p.retry_at = None;
                        p.start_spread = None;
                        p.incarnation = next_nonzero_u64(&mut i.next_schedule_gen);
                        p.schedule_gen = next_nonzero_u64(&mut i.next_schedule_gen);
                        p.schedule_retry = None;
                        if p.checking {
                            // The old provider's check, ending, would clear the cause above and
                            // record its time: the new one's first check waits behind it.
                            p.edited_during = true;
                            p.queued = Some(Cause::merge(p.queued, Cause::First));
                        }
                    }
                    Some(old) => {
                        let mut edit = false;
                        if source_changed
                            || old.module != def.module
                            || old.config != def.config
                            || old.proxy != def.proxy
                        {
                            edit = true;
                            p.end_check();
                            p.last_check = None;
                            if key(&old) != key(def) {
                                retargeted.push(id.clone());
                            }
                        }
                        if old.files != def.files || old.exclude != def.exclude {
                            edit = true;
                        }
                        if old.trigger != def.trigger {
                            // The new trigger decides once its re-derived schedule persists in
                            // `trigger_edited` below (feed-scheduling.md §5), so live and stored
                            // schedules stay in sync if the database write fails.
                            trigger_edits.push(id.clone());
                        }
                        if !old.enabled && def.enabled {
                            edit = true;
                        }
                        if old.enabled && !def.enabled {
                            p.end_check();
                            ended = true;
                        }
                        if edit {
                            p.edited(Cause::Edit);
                            // Source, selection, or re-enable edits supersede any failed
                            // `provider_next` retry from an earlier check.
                            let generation = next_nonzero_u64(&mut i.next_schedule_gen);
                            p.schedule_gen = generation;
                            if let Some(r) = p.schedule_retry.as_mut() {
                                r.provider_next = None;
                                r.generation = generation;
                                if !r.trigger_edit {
                                    p.schedule_retry = None;
                                }
                            }
                        }
                    }
                }
                touched.push(id.clone());
            }
            for id in &failing {
                if let Some(p) = i.providers.get_mut(id) {
                    p.edited(Cause::CheckNow);
                }
            }
            // Feeds.
            removed = i
                .feeds
                .iter()
                .filter(|(k, f)| f.def.is_some() && !model.feeds.contains_key(*k))
                .map(|(k, _)| k.clone())
                .collect();
            ended |= !removed.is_empty();
            for k in &removed {
                // A busy entry stays (without its definition) until its job ends: the purge of
                // the deleted feed's data waits for it.
                let busy = i.feeds.get(k).is_some_and(|f| f.busy);
                if busy {
                    if let Some(f) = i.feeds.get_mut(k) {
                        f.def = None;
                        f.queued_save = false;
                        f.pending_reingest = false;
                        f.pending_regate = false;
                        f.accept = None;
                        f.accept_at = None;
                    }
                } else {
                    i.feeds.remove(k);
                }
            }
            let mut new_provider_feeds: Vec<String> = Vec::new();
            for (id, def) in &model.feeds {
                let f = i.feeds.entry(id.clone()).or_default();
                match f.def.replace(def.clone()) {
                    None => {
                        let restored = std::mem::take(&mut f.restored);
                        if def.is_manual() {
                            start_manual.push(id.clone());
                        } else if !restored && let Some(p) = &def.provider {
                            // A new provider feed is checked like any feed: its provider is due
                            // at once (within min_interval).
                            new_provider_feeds.push(p.clone());
                        }
                        reingest.push(id.clone());
                    }
                    Some(old) => {
                        if IngestParams::of(&old).reads_differently(&IngestParams::of(def)) {
                            f.reread_wait = None;
                            reingest.push(id.clone());
                        } else if old.update_gates != def.update_gates {
                            // Also a re-read or a parser replay the old gates rejected.
                            reingest.push(id.clone());
                        }
                        if !old.enabled && def.enabled {
                            match &def.provider {
                                // Checked at once, like a new feed.
                                Some(p) => new_provider_feeds.push(p.clone()),
                                None => start_manual.push(id.clone()),
                            }
                        }
                        ended |= old.enabled && !def.enabled;
                    }
                }
            }
            for p in new_provider_feeds {
                if let Some(pr) = i.providers.get_mut(&p) {
                    if pr.checking {
                        pr.queued.get_or_insert(Cause::Edit);
                    } else if pr.cause.is_none() {
                        pr.cause = Some(Cause::Edit);
                    }
                }
            }
            for (feed, run) in &purges {
                if mark_purge(i.feeds.entry(feed.clone()).or_default(), *run) {
                    start_purges.push((feed.clone(), *run));
                }
            }
            // A retargeted provider's feeds start new epochs: no old floor or ask carries over.
            for p in &retargeted {
                for f in i.feeds.values_mut() {
                    if f.def.as_ref().and_then(|d| d.provider.as_deref()) == Some(p.as_str()) {
                        f.floor = None;
                        f.ask = None;
                    }
                }
            }
        });
        for (feed, run) in start_purges {
            queue_purge(state, &feed, run);
        }
        // The SQS tasks follow the definitions: a queue no longer polled has its task cancelled
        // before its alert resolves and its state ends, so a result of a request it still had in
        // flight writes nothing after that (`sqs::record`).
        sqs::sync(state).await;
        let mut resolve = Vec::new();
        if ended || self.ends_due.load(std::sync::atomic::Ordering::Relaxed) {
            let found = state.db.read(alerts_without_cause).await;
            // After a failure the next look tries again.
            self.ends_due
                .store(found.is_err(), std::sync::atomic::Ordering::Relaxed);
            match found {
                Ok(keys) => resolve = keys,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "looking for alerts of feeds that are gone failed");
                }
            }
        }
        // A bundle edit can end a held replay's need for approval.
        reingest.extend(replay::held_feeds(state).await);
        for id in &removed {
            self.replay_settled(state, id);
            self.drop_learner(id);
        }
        for p in &retargeted {
            for key in [
                format!("feed_provider_other_account:{p}"),
                format!("feed_provider_other_account:{p}:backup"),
                format!("feed_provider_on_backup:{p}"),
                format!("feed_provider_listing_incomplete:{p}"),
                format!("feed_files_failing:{p}"),
            ] {
                resolve.push((key, "source edited".into()));
            }
            for f in model
                .feeds
                .values()
                .filter(|f| f.provider.as_deref() == Some(p.as_str()))
            {
                self.drop_learner(&f.id);
            }
        }
        for (key, by) in resolve {
            let detail = serde_json::json!({"by": by});
            if let Err(e) = state.alerts.resolve(&key, Some(detail)).await {
                tracing::warn!(key, error = %e, "ending the alert of a feed that is gone failed");
                self.ends_due.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        // A new epoch drops the staleness reference in the config transaction; an open
        // `feed_stale` without one resolves (feed-scheduling.md §8: reason retargeted).
        stale::resolve_retargeted(state).await;
        for p in &touched {
            self.recompute_due(p);
        }
        for p in &trigger_edits {
            if let Err(e) = self.trigger_edited(state, p).await {
                tracing::warn!(
                    provider = %p,
                    error = %format!("{e:#}"),
                    "cannot persist feed schedules after a trigger edit; retrying"
                );
            }
        }
        for id in reingest {
            self.look_again(state, &id).await;
        }
        for id in start_manual {
            let _ = self.trigger_manual(state, &id);
        }
        select::announce(state).await;
        select::resolve_reviewed(state).await;
        waiting::update(state).await;
        if let Err(e) = crate::plugins::switch::forget_removed(state).await {
            tracing::warn!(error = %e, "cannot forget a removed plugin that no provider names");
        }
        self.claims.wake.notify_one();
        // A task skipped while its provider's definition was loading runs now.
        self.upkeep.wake.notify_one();
        self.applied.fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

/// The unsettled alerts of feeds and providers that are deleted, or switched off and so not checked, and which of
/// it is why. Read from the database, so the next start finds those that a stop of core right after the change left.
fn alerts_without_cause(c: &rusqlite::Connection) -> anyhow::Result<Vec<(String, String)>> {
    let mut st = c.prepare(
        "WITH a AS (
             SELECT dedupe_key, kind IN ('feed_down', 'feed_stale') AS source, kind NOT LIKE 'feed_provider_%'
                     AND kind <> 'feed_files_failing' AS of_feed,
                 replace(substr(dedupe_key, length(kind) + 2), ':backup', '') AS id
             FROM alerts WHERE (state = 'open' OR resolved_by_hand = 1) AND dedupe_key LIKE kind || ':%'
                 AND kind IN ('feed_down', 'feed_stale', 'feed_held', ?1, 'feed_provider_down', 'feed_files_failing',
                     'feed_provider_listing_incomplete', 'feed_provider_other_account', 'feed_provider_on_backup')),
         b AS (
             SELECT a.dedupe_key, CASE
                 WHEN of_feed AND f.id IS NULL THEN 'feed deleted'
                 WHEN of_feed AND NOT source THEN NULL
                 WHEN of_feed AND NOT f.enabled THEN 'feed disabled'
                 WHEN of_feed AND f.provider_id IS NULL THEN NULL
                 WHEN p.id IS NULL THEN 'feed provider deleted'
                 WHEN NOT p.enabled THEN 'feed provider disabled' END AS why
             FROM a LEFT JOIN feeds f ON of_feed AND f.id = a.id
                 LEFT JOIN feed_providers p ON p.id = CASE WHEN of_feed THEN f.provider_id ELSE a.id END)
         SELECT dedupe_key, why FROM b WHERE why IS NOT NULL",
    )?;
    let rows = st.query_map([replay::ALERT], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

impl Feeds {
    /// A trigger edit (feed-scheduling.md §5): each enabled feed's ask follows the new trigger at
    /// once, from its stored state (a failing feed keeps its error backoff, a `dynamic` one asks
    /// by its model, under `cron` or `sqs` the others ask nothing), so no ask of the old trigger
    /// holds the provider; the asks and the trigger's own next time are stored before applying in
    /// memory so live and persisted schedules stay in sync on restart. On a storage error, arms a
    /// background persistence retry and returns the error.
    pub(crate) async fn trigger_edited(&self, state: &SharedState, provider: &str) -> anyhow::Result<()> {
        self.trigger_edited_inner(state, provider, None).await
    }

    async fn trigger_edited_inner(
        &self,
        state: &SharedState,
        provider: &str,
        from_retry: Option<(u64, u64)>,
    ) -> anyhow::Result<()> {
        let snap_gen = self.schedule_gen(provider);
        let p = provider.to_string();
        let state_check = state.clone();
        let closure_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran = closure_ran.clone();
        if let Err(e) = state
            .db
            .write(move |c| {
                ran.store(true, std::sync::atomic::Ordering::Release);
                let mut cleared_dirty = false;
                let rearm_dirty = |c: &rusqlite::Connection, p: &str| {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort dirty marker restore after concurrent last_check race"
                    )]
                    let _ = c.execute(
                        "UPDATE feed_provider_state SET schedule_dirty = 1 WHERE provider_id = ?1",
                        [p],
                    );
                };
                for attempt in 0..2 {
                    if let Some((taken_gen, _claim_id)) = from_retry
                        && !state_check.feeds.schedule_retry_current(&p, taken_gen)
                    {
                        if cleared_dirty {
                            rearm_dirty(c, &p);
                        }
                        return Ok::<_, anyhow::Error>(());
                    }
                    // Snapshot the provider's `last_check`, incarnation, and any pending retry on
                    // the writer thread so asks and `trigger_next` are derived against the latest
                    // committed SQLite trigger/feed state and absorb any failed `finish_feeds`
                    // write queued immediately ahead of this job.
                    let Some((last_check, pre_incarnation, snap_retry_gen, pending_provider_next)) =
                        state_check
                            .feeds
                            .with(|i| {
                                follow_clock_back(i, state_check.clock.now());
                                let pr = i.providers.get(&p)?;
                                pr.def.as_ref()?;
                                let retry = pr
                                    .schedule_retry
                                    .as_ref()
                                    .map(|r| (r.generation, r.provider_next));
                                Some((
                                    pr.last_check,
                                    pr.incarnation,
                                    retry.map(|(g, _)| g),
                                    retry.and_then(|(_, pn)| pn),
                                ))
                            })
                            .flatten()
                    else {
                        return Ok::<_, anyhow::Error>(());
                    };
                    let now = state_check.clock.now();
                    let since = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * 7)));
                    enum TxOutcome {
                        Committed {
                            asks: Vec<(String, Option<Timestamp>)>,
                            trigger_next: Option<Timestamp>,
                        },
                        Gone,
                        StaleLastCheck,
                    }
                    let res = (|| -> anyhow::Result<TxOutcome> {
                        use rusqlite::OptionalExtension;
                        let tx = c.transaction()?;
                        // Derive against the trigger and enabled feeds currently committed in
                        // SQLite so clearing `schedule_dirty = 0` always covers every enabled
                        // feed under the persisted trigger definition.
                        let Some(trigger_json): Option<String> = tx
                            .query_row(
                                "SELECT trigger_json FROM feed_providers WHERE id = ?1",
                                [&p],
                                |r| r.get(0),
                            )
                            .optional()?
                        else {
                            return Ok(TxOutcome::Gone);
                        };
                        let trigger: Trigger = serde_json::from_str(&trigger_json)?;
                        let fids: Vec<String> = {
                            let mut stmt = tx.prepare(
                                "SELECT id FROM feeds WHERE provider_id = ?1 AND enabled != 0 ORDER BY id",
                            )?;
                            let rows = stmt.query_map([&p], |r| r.get::<_, String>(0))?;
                            rows.collect::<rusqlite::Result<Vec<_>>>()?
                        };
                        store::correct_provider_times(&tx, &p, now)?;
                        let trigger_next = schedule::trigger_next(&trigger, now, last_check);
                        let mut asks = Vec::with_capacity(fids.len());
                        for f in &fids {
                            let st = store::load_state(&tx, f)?.at(now);
                            let bytes: Option<f64> = tx.query_row(
                                "SELECT avg(bytes) FROM feed_checks WHERE feed_id = ?1 AND ok = 1 AND changed = 0 AND t >= ?2 AND method <> 'bootstrap'",
                                rusqlite::params![f, since],
                                |r| r.get(0),
                            )?;
                            let learner = state_check.feeds.learner(f);
                            let ask = schedule::feed_ask(&schedule::Inputs {
                                now,
                                schedule: &trigger,
                                last_check: st.last_check_at,
                                failures: st.failures,
                                expires_s: st.expires_s,
                                last_download: st.last_download_at,
                                learner: learner.as_ref(),
                                cost_factor: schedule::cost_factor(bytes),
                            });
                            // A run that wasn't stored keeps its retry, as a failed check does.
                            let owed = st.owed_ask(&trigger, now).filter(|_| st.failures == 0);
                            let ask = owed.or(ask);
                            store::correct_times(&tx, f, now)?;
                            store::set_ask(&tx, f, ask)?;
                            asks.push((f.clone(), ask));
                        }
                        let carry_due_cause = match pending_provider_next {
                            Some(pn)
                                if store::provider_source_current(&tx, &p, pn.source_gen)?
                                    && store::provider_list_current(&tx, &p, pn.list_gen)? =>
                            {
                                Some(pn.due_cause)
                            }
                            _ => None,
                        };
                        if let Some(due_cause) = carry_due_cause {
                            store::set_provider_next(&tx, &p, trigger_next, due_cause)?;
                            tx.execute(
                                "UPDATE feed_provider_state SET schedule_dirty = 0 WHERE provider_id = ?1",
                                [&p],
                            )?;
                        } else {
                            store::ensure_provider_state(&tx, &p)?;
                            tx.execute(
                                "UPDATE feed_provider_state SET next_check_at = ?2, schedule_dirty = 0 WHERE provider_id = ?1",
                                rusqlite::params![p, trigger_next.as_ref().map(crate::util::ts)],
                            )?;
                        }
                        // If a check completed and updated `last_check` while we derived the
                        // schedule, roll back so we never publish a backstop from an older
                        // `last_check` snapshot.
                        let still_fresh = state_check
                            .feeds
                            .with(|i| i.providers.get(&p).is_some_and(|pr| pr.last_check == last_check))
                            .unwrap_or(false);
                        if !still_fresh {
                            return Ok(TxOutcome::StaleLastCheck);
                        }
                        tx.commit()?;
                        Ok(TxOutcome::Committed { asks, trigger_next })
                    })();
                    match res {
                        Ok(TxOutcome::Gone) => {
                            if let Some((taken_gen, claim_id)) = from_retry {
                                state_check.feeds.with(|i| {
                                    if let Some(pr) = i.providers.get_mut(&p)
                                        && pr.schedule_retry.as_ref().is_some_and(|r| {
                                            r.generation == taken_gen && r.persisting_claim == Some(claim_id)
                                        })
                                    {
                                        pr.schedule_retry = None;
                                    }
                                });
                            }
                            return Ok(());
                        }
                        Ok(TxOutcome::StaleLastCheck) => {
                            if attempt == 0 {
                                continue;
                            }
                            if cleared_dirty {
                                rearm_dirty(c, &p);
                            }
                            match from_retry {
                                Some((taken_gen, claim_id)) => {
                                    state_check
                                        .feeds
                                        .rearm_schedule_persist_retry(&p, taken_gen, claim_id);
                                }
                                None => state_check.feeds.record_schedule_persist_failure(&p, None, true),
                            }
                            return Ok(());
                        }
                        Ok(TxOutcome::Committed { asks, trigger_next }) => {
                            // Apply asks, `trigger_next`, `due`, generation bumps, and retry
                            // cleanup atomically under one lock on the writer thread before the
                            // next queued DB job can execute. Compare `incarnation` (not
                            // `schedule_gen`) so non-trigger reload edits do not leave SQLite
                            // clean while skipping the live update.
                            enum ApplyOutcome {
                                Applied,
                                Skipped,
                                StaleLastCheck,
                            }
                            let outcome = state_check
                                .feeds
                                .with(|i| {
                                    let Some(pr) = i.providers.get(&p) else {
                                        return ApplyOutcome::Skipped;
                                    };
                                    if pr.def.is_none() || pr.incarnation != pre_incarnation {
                                        return ApplyOutcome::Skipped;
                                    }
                                    if pr.last_check != last_check {
                                        return ApplyOutcome::StaleLastCheck;
                                    }
                                    let new_gen = next_nonzero_u64(&mut i.next_schedule_gen);
                                    for (f, ask) in &asks {
                                        if let Some(fr) = i.feeds.get_mut(f) {
                                            fr.ask = *ask;
                                        }
                                    }
                                    if let Some(pr) = i.providers.get_mut(&p) {
                                        pr.trigger_next = trigger_next;
                                        // The new schedule decides, without the start's spread.
                                        pr.start_spread = None;
                                        pr.schedule_gen = new_gen;
                                        pr.trigger_commit_gen = pr.trigger_commit_gen.wrapping_add(1);
                                        if let Some(g) = snap_retry_gen
                                            && pr.schedule_retry.as_ref().is_some_and(|r| r.generation == g)
                                        {
                                            pr.schedule_retry = None;
                                        }
                                    }
                                    recompute_due_in(i, &p, now);
                                    ApplyOutcome::Applied
                                })
                                .unwrap_or(ApplyOutcome::Skipped);
                            match outcome {
                                ApplyOutcome::Applied => {
                                    state_check.feeds.claims.wake.notify_one();
                                    return Ok(());
                                }
                                ApplyOutcome::Skipped => return Ok(()),
                                ApplyOutcome::StaleLastCheck => {
                                    cleared_dirty = true;
                                    if attempt == 0 {
                                        continue;
                                    }
                                    rearm_dirty(c, &p);
                                    match from_retry {
                                        Some((taken_gen, claim_id)) => {
                                            state_check.feeds.rearm_schedule_persist_retry(
                                                &p, taken_gen, claim_id,
                                            );
                                        }
                                        None => state_check
                                            .feeds
                                            .record_schedule_persist_failure(&p, None, true),
                                    }
                                    return Ok(());
                                }
                            }
                        }
                        Err(e) => {
                            if cleared_dirty {
                                rearm_dirty(c, &p);
                            }
                            match from_retry {
                                Some((taken_gen, claim_id)) => {
                                    state_check
                                        .feeds
                                        .rearm_schedule_persist_retry(&p, taken_gen, claim_id);
                                }
                                None => state_check.feeds.record_schedule_persist_failure(&p, None, true),
                            }
                            return Err(e);
                        }
                    }
                }
                Ok(())
            })
            .await
        {
            // Fallback only if `Db::write` failed before running the closure.
            if !closure_ran.load(std::sync::atomic::Ordering::Acquire) {
                match from_retry {
                    Some((taken_gen, claim_id)) => {
                        self.rearm_schedule_persist_retry(provider, taken_gen, claim_id);
                    }
                    None => self.record_schedule_persist_failure_if(provider, snap_gen, None, true),
                }
            }
            return Err(e.context(format!(
                "persisting feed schedules after trigger edit for provider {provider}"
            )));
        }
        Ok(())
    }

    /// Retries a previously failed schedule write for `provider`.
    pub(crate) async fn retry_schedule_persist(&self, state: &SharedState, provider: &str, claim_id: u64) {
        let pending = self
            .with(|i| {
                let r = i.providers.get(provider)?.schedule_retry.as_ref()?;
                if r.persisting_claim != Some(claim_id) {
                    return None;
                }
                Some((r.generation, r.provider_next, r.trigger_edit))
            })
            .flatten();
        let Some((taken_gen, provider_next, trigger_edit)) = pending else {
            return;
        };
        if trigger_edit {
            if let Err(e) = self
                .trigger_edited_inner(state, provider, Some((taken_gen, claim_id)))
                .await
            {
                tracing::warn!(
                    provider = %provider,
                    error = %format!("{e:#}"),
                    "cannot persist feed schedules after a trigger edit; retrying"
                );
                return;
            }
        } else if let Some(pn) = provider_next {
            let p = provider.to_string();
            let state_check = state.clone();
            let closure_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ran = closure_ran.clone();
            if let Err(e) = state
                .db
                .write(move |c| {
                    ran.store(true, std::sync::atomic::Ordering::Release);
                    if !state_check.feeds.schedule_retry_current(&p, taken_gen) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    let res = (|| -> rusqlite::Result<()> {
                        // Reject replay if a source or selection edit committed in SQLite since
                        // this check ran (even before `reload()` runs in memory).
                        if !store::provider_source_current(c, &p, pn.source_gen)?
                            || !store::provider_list_current(c, &p, pn.list_gen)?
                        {
                            return Ok(());
                        }
                        match pn.next {
                            Some(next) => store::set_provider_next(c, &p, next, pn.due_cause),
                            None => store::set_provider_due_cause(c, &p, pn.due_cause),
                        }
                    })();
                    match res {
                        Ok(()) => {
                            state_check.feeds.with(|i| {
                                if let Some(pr) = i.providers.get_mut(&p)
                                    && let Some(r) = pr.schedule_retry.as_mut()
                                    && r.generation == taken_gen
                                {
                                    r.provider_next = None;
                                    if !r.trigger_edit {
                                        pr.schedule_retry = None;
                                    }
                                }
                            });
                            Ok(())
                        }
                        Err(e) => {
                            state_check
                                .feeds
                                .rearm_schedule_persist_retry(&p, taken_gen, claim_id);
                            Err(e.into())
                        }
                    }
                })
                .await
            {
                tracing::warn!(
                    provider = %provider,
                    error = %format!("{e:#}"),
                    "cannot persist the provider's next check schedule; retrying"
                );
                // Fallback only if `Db::write` failed before running the closure; also gated by
                // unique `claim_id` so it can never touch a newer retry attempt's claim.
                if !closure_ran.load(std::sync::atomic::Ordering::Acquire) {
                    self.rearm_schedule_persist_retry(provider, taken_gen, claim_id);
                }
                return;
            }
        }
        let wake = self
            .with(|i| {
                if let Some(pr) = i.providers.get_mut(provider)
                    && let Some(r) = pr.schedule_retry.as_mut()
                    && r.persisting_claim == Some(claim_id)
                {
                    r.persisting_claim = None;
                    return true;
                }
                false
            })
            .unwrap_or(false);
        if wake {
            self.claims.wake.notify_one();
        }
    }
}

/// Whether an explicit cause may start a check of `provider` now, decided under the runtime's
/// lock ([`Feeds::trigger_provider`], a queued "Check now" at [`Feeds::complete`]): `Ok` marks it
/// checking (the caller spawns the check); otherwise it is queued behind a running check, or
/// scheduled at `min_interval` or the end of a rate-limit pause of its scope. An explicit cause
/// doesn't wait
/// for a retry ([`Feeds::retry_at`]); the check it starts ends that retry.
fn start_decision(
    reg: &Registry,
    i: &mut Inner,
    provider: &str,
    cause: Cause,
    now: Timestamp,
) -> Result<(), Triggered> {
    let scope = {
        let Some(p) = i.providers.get(provider) else {
            return Err(Triggered::Unknown);
        };
        let Some(def) = &p.def else {
            return Err(Triggered::Unknown);
        };
        if !def.enabled {
            return Err(Triggered::Disabled);
        }
        if let Some(why) = reg.waiting(&def.module) {
            return Err(Triggered::Waiting(why));
        }
        reg.pause_scope(&def.module, &def.config)
    };
    let pause = i.pauses.get(&scope).copied().filter(|u| *u > now);
    let p = i.providers.get_mut(provider).ok_or(Triggered::Unknown)?;
    let Some(def) = p.def.clone() else {
        return Err(Triggered::Unknown);
    };
    if p.checking {
        p.queued = Some(Cause::merge(p.queued, cause));
        return Err(Triggered::Queued);
    }
    // An explicit check ends the provider's place in the start's spread.
    p.start_spread = None;
    let min = jiff::SignedDuration::from_secs(crate::util::sat_i64(def.trigger.min_interval().as_secs()));
    if let Some(lc) = p.last_check
        && picket_api::time::saturating_add(lc, min) > now
    {
        let at = picket_api::time::saturating_add(lc, min);
        p.cause = Some(cause);
        p.force = true;
        p.retry_at = None;
        p.due = Some(p.due.map_or(at, |d| d.min(at)));
        // The loop holds it for a running pause too: say when it really runs.
        return Err(Triggered::Scheduled(pause.map_or(at, |u| u.max(at))));
    }
    if let Some(u) = pause {
        p.cause = Some(cause);
        p.force = true;
        p.retry_at = None;
        p.due = Some(u);
        return Err(Triggered::Scheduled(u));
    }
    p.checking = true;
    p.cause = None;
    p.force = false;
    p.forced = true;
    p.owed = None;
    p.catch_up = false;
    p.first = false;
    p.retry_at = None;
    p.route_retry_at = None;
    p.edited_during = false;
    Ok(())
}

/// Spawns the check of a provider just marked checking.
fn spawn_check(state: &SharedState, provider: &str, cause: Cause) {
    let (s, p) = (state.clone(), provider.to_string());
    tokio::spawn(async move { check::run(s, p, cause).await });
}

/// Takes the feed id for a purge: true when the caller queues it now; a busy feed runs it when
/// freed; one under way is left alone (another deletion's newer run id is picked up after it).
fn mark_purge(f: &mut FeedRt, run: i64) -> bool {
    if let Some(cur) = f.purging {
        if run > cur {
            f.pending_purge = Some(f.pending_purge.map_or(run, |r| r.max(run)));
        }
        return false;
    }
    if f.busy {
        f.pending_purge = Some(f.pending_purge.map_or(run, |r| r.max(run)));
        return false;
    }
    f.busy = true;
    f.purging = Some(run);
    true
}

/// Queues a purge whose feed id [`mark_purge`] took (or a failed purge's retry: the id stays
/// taken), in the heavy lane's reserved places when the queue is full.
pub(crate) fn queue_purge(state: &SharedState, feed: &str, run: i64) {
    let job = Box::new(purge::PurgeJob::new(state.clone(), feed, run));
    if let Err(job) = state.scheduler.heavy.try_submit_reserved(Priority::P1, job) {
        // Even the reserve is full: its drop retries a minute later, the feed id kept busy.
        drop(job);
    }
}

/// Keeps a feed busy for a queued or running heavy job; when dropped it frees the feed, after
/// forgetting the job's run if it didn't finish (a failure, a panic, a full queue). Such a run
/// published nothing, so only its registration goes ([`store::forget_run`]), and nothing changes
/// when the run turns out finished (its final transaction committed: the writer runs in order,
/// so a final transaction queued before the job was dropped commits first). At shutdown nothing
/// runs: the next start forgets a run still open.
pub struct JobGuard {
    state: Option<SharedState>,
    feed: String,
    run: Option<i64>,
    done: bool,
    /// The job carries what a check found: if it isn't stored, the source is asked again.
    from_check: bool,
}

impl JobGuard {
    pub fn new(state: SharedState, feed: &str) -> Self {
        Self {
            state: Some(state),
            feed: feed.to_string(),
            run: None,
            done: false,
            from_check: false,
        }
    }

    /// The run the job opened.
    pub fn set_run(&mut self, run: i64) {
        self.run = Some(run);
    }

    /// The run is stored (or there was nothing to do).
    pub fn finished(&mut self) {
        self.done = true;
    }

    /// The job forgot its own run (in the step that failed): only the feed is left to free.
    pub fn forgotten(&mut self) {
        self.run = None;
    }

    /// The run the job opened, if any.
    pub fn run(&self) -> Option<i64> {
        self.run
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        let Some(state) = self.state.take() else { return };
        if state.scheduler.heavy.is_closed() {
            // Shutting down: nothing more is queued; the next start forgets an open run.
            return;
        }
        let feed = std::mem::take(&mut self.feed);
        let forget = if self.done { None } else { self.run };
        let lost = self.from_check && !self.done;
        // Without a runtime the process is shutting down: the next start forgets an open run.
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                if let Some(run) = forget
                    && let Err(e) = store::forget_run(&state.db, run).await
                {
                    tracing::warn!(feed = %feed, run, error = %format!("{e:#}"),
                        "cannot forget a feed run that did not finish; the next start does");
                }
                if lost {
                    state.feeds.run_lost(&state, &feed).await;
                }
                state.feeds.release(&state, &feed);
            });
        }
    }
}

/// Keeps a feed's `follow_up` count elevated across a handoff out of [`Feeds::release`] /
/// [`Feeds::purge_done`], and wakes activity watchers once the follow-up finishes.
struct FollowUpGuard {
    count: Arc<std::sync::atomic::AtomicUsize>,
    activity: tokio::sync::watch::Sender<u64>,
}

impl FollowUpGuard {
    fn track(
        count: &Arc<std::sync::atomic::AtomicUsize>,
        activity: &tokio::sync::watch::Sender<u64>,
    ) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self {
            count: Arc::clone(count),
            activity: activity.clone(),
        }
    }
}

impl Drop for FollowUpGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }
}

impl Feeds {
    /// Moves each restored provider's place in the start's spread on by `ms` milliseconds, the
    /// time the start waited for a read of the definitions, so checks still overdue spread from
    /// when they load.
    fn delay_start_spread(&self, ms: i64) {
        let by = jiff::SignedDuration::from_millis(ms);
        self.with(|i| {
            for p in i.providers.values_mut() {
                if let Some(at) = p.start_spread.as_mut() {
                    *at = picket_api::time::saturating_add(*at, by);
                }
            }
        });
    }
}

/// Loads the `n`th provider's stored state at start, before the first reload gives it its
/// definition.
fn restore_provider(i: &mut Inner, n: usize, id: String, st: &store::ProviderState, now: Timestamp) {
    let incarnation = next_nonzero_u64(&mut i.next_schedule_gen);
    let p = i.providers.entry(id).or_default();
    p.incarnation = incarnation;
    p.restored = true;
    p.last_check = st.last_check_at;
    p.ask = st.last_check_at.and_then(|at| failure_ask(at, st.failures));
    // A due time in the past (core was down) spreads over the first minute.
    let spread = jiff::SignedDuration::from_secs(crate::util::sat_i64(n).saturating_mul(7) % START_SPREAD_S);
    p.start_spread = Some(now + spread);
    p.trigger_next = st.next_check_at;
    p.cause = match (st.nudged_at, st.due_cause.as_deref()) {
        // A nudge recorded before a restart: due at once (subject to any persisted SQS
        // failure retry backoff). A stored cause of another kind serves it too.
        (Some(_), None | Some("sqs")) => Some(Cause::Sqs),
        // One of the trigger is stored while a check runs ([`store::check_begins`]): that one is repeated, though
        // some of its feeds may be recorded and ask for a later time. For a module that receives messages it stays
        // after one that missed a file, too.
        (_, Some(c)) => {
            p.force = true;
            Some(Cause::parse(c))
        }
        _ => None,
    };
    // A check that core didn't survive counts as failed: it may be what ended core, for want of memory.
    let in_a_row = st.failures.saturating_add(st.cut_offs).saturating_add(1);
    let after_cut_off = st.cut_off().and_then(|at| failure_ask(at, in_a_row));
    p.cut_off = after_cut_off.is_some();
    p.retry_at = st.sqs_retry_at.max(after_cut_off).filter(|r| *r > now);
    let mut due = st.next_check_at.unwrap_or(now).max(now + spread);
    if let Some(r) = p.retry_at {
        due = due.max(r);
    }
    p.due = Some(due);
}

/// Starts the feeds runtime (after the database is open, before serving): forgets runs a stop
/// interrupted, loads the providers and feeds and their schedules, rebuilds the learners, and
/// starts the loop, the config watcher, the SQS polls and the timers. Fails when it can't read
/// the feed definitions, or core stops before it has.
pub async fn start(state: &SharedState) -> anyhow::Result<()> {
    state.scheduler.light.set_limit(
        crate::modules::download::FEED_SHARE_KEY,
        crate::modules::download::FEED_SHARE,
    );
    // An interrupted run changed nothing a reader uses: only its registration is left
    // (docs/decisions/0003-feed-storage.md, Start-up).
    // Left there it does no harm: a run asks only for its own id, and ids are never used again.
    match store::forget_open_runs(&state.db).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            runs = n,
            "forgot feed runs a stop interrupted; they had published nothing"
        ),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "cannot forget feed runs a stop interrupted; the next start tries again");
        }
    }
    let pauses = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::load_pauses(c)?))
        .await?;
    let states = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::load_states(c)?))
        .await?;
    let pstates = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::load_provider_states(c)?))
        .await?;
    // Only read: a write would end the start on a full disk. Each run of one counts itself.
    let accepts = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::owed_accepts(c)?))
        .await?;
    let owed: Vec<String> = states
        .iter()
        // One that has failed since keeps its error backoff.
        .filter(|(_, st)| st.owes_run() && st.failures == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let now = state.clock.now();
    state.feeds.restore_pauses(pauses, now);
    // Subscribed before the first reload reads the model: a change committed meanwhile is seen
    // again by the watch, never missed.
    let config = state.config.subscribe();
    let start_generation = *config.borrow();
    let dirty_schedules: Vec<String> = pstates
        .iter()
        .filter(|(_, st)| st.schedule_dirty)
        .map(|(id, _)| id.clone())
        .collect();
    state.feeds.with(|i| {
        for (id, st) in states {
            let st = st.at(now);
            let f = i.feeds.entry(id).or_default();
            // Only mark feeds that already completed a check as restored; newly selected feeds
            // that have never been checked (even if a dynamic trigger edit already wrote
            // `next_ask_at`) must still trigger `Cause::Edit` on the initial reload.
            f.restored = st.last_check_at.is_some();
            f.ask = st.next_ask_at;
            f.floor = schedule::expires_floor(st.last_download_at, st.expires_s).filter(|_| !st.owes_run());
        }
        for (n, (id, st)) in pstates.into_iter().enumerate() {
            restore_provider(i, n, id, &st.at(now), now);
        }
    });
    let stopping = state.clone();
    tokio::spawn(async move {
        stopping.shutdown.cancelled().await;
        if let Err(e) = store::forget_open_checks(&stopping).await {
            tracing::warn!(error = %format!("{e:#}"), "the checks that this stop cuts off wait a minute after the next start");
        }
    });
    // The steps below need the definitions, and nothing serves until this start returns: a
    // read that fails is tried again after each pause of the doubling sequence up to
    // [`RELOAD_RETRY_MAX`], about a minute in all, which rides out a passing failure. A read
    // still failing then fails the start, as core stopping meanwhile does, so core neither
    // serves without its feed definitions nor confirms an upgrade or recovery that can't read
    // them, and is not left hanging before it serves.
    let mut retry: Option<Duration> = None;
    let mut spread_from = now;
    while !state.feeds.reload(state).await {
        if retry == Some(RELOAD_RETRY_MAX) {
            anyhow::bail!("cannot read the feed definitions, tried for about a minute");
        }
        let pause = next_reload_retry(retry);
        retry = Some(pause);
        tokio::select! {
            _ = state.shutdown.cancelled() => {
                anyhow::bail!("stopped before the feed definitions could be read")
            }
            _ = tokio::time::sleep(pause) => {}
        }
        // The spread runs from when the definitions load: the time a failed read took moves its
        // places on.
        let at = state.clock.now();
        state
            .feeds
            .delay_start_spread(at.as_millisecond().saturating_sub(spread_from.as_millisecond()));
        spread_from = at;
    }
    state.feeds.config_seen.mark(start_generation);
    state.feeds.rebuild_learners(state).await;
    for p in &dirty_schedules {
        if let Err(e) = state.feeds.trigger_edited(state, p).await {
            tracing::warn!(
                provider = %p,
                error = %format!("{e:#}"),
                "cannot recover pending trigger-edit schedule on startup; retrying"
            );
        }
    }
    for feed in owed {
        let def = state.feeds.def(&feed).filter(|d| d.enabled);
        if let Some(provider) = def.and_then(|d| d.provider) {
            state.feeds.want_now(&provider, Cause::Trigger);
        }
    }
    for (feed, run, blob) in accepts {
        state.feeds.queue_accept(&feed, run, blob);
        state.feeds.begin_accept(state, &feed);
    }
    resume_imports(state).await;
    rebuild::spawn_watch(state);
    spawn_loop(state.clone());
    tokio::spawn(crate::queues::run::<upkeep::Upkeep>(state.clone()));
    spawn_config_watch(state.clone(), config);
    spawn_timers(state.clone());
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
                        st.feeds.wake_route_waiting(st.clock.now());
                    }
                }
            }
        });
    }
    Ok(())
}

/// Imports accepted before a stop whose runs weren't stored (feeds.md §4; README §2 Restarts):
/// those of feeds deleted, created again or retargeted since go, the others run again.
async fn resume_imports(state: &SharedState) {
    let cleared = state
        .db
        .write(|c| {
            c.execute(
                "DELETE FROM feed_imports WHERE feed_id NOT IN (SELECT id FROM feeds)
                   OR source_gen IS NOT (SELECT s.source_gen FROM feed_state s WHERE s.feed_id = feed_imports.feed_id)",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
    if let Err(e) = cleared {
        // Their runs find that they are stale.
        tracing::warn!(error = %format!("{e:#}"), "cannot clear the imports of feeds that are gone");
    }
    let feeds = state
        .db
        .read(|c| Ok::<_, anyhow::Error>(store::feeds_with_imports(c)?))
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %format!("{e:#}"), "cannot read the pending feed imports");
            vec![]
        });
    for feed in feeds {
        state.feeds.with(|i| {
            if let Some(f) = i.feeds.get_mut(&feed) {
                // As at a start: nothing in memory about earlier attempts.
                f.imports = true;
                f.import_last = None;
                f.import_retry = None;
            }
        });
        let s = state.clone();
        tokio::spawn(async move { s.feeds.resume_import(&s, &feed, false).await });
    }
}

/// [`resume_imports`] as a start runs it (tests drive it to stand for a restart; core runs it
/// only at start).
#[doc(hidden)]
pub async fn resume_imports_now(state: &SharedState) {
    resume_imports(state).await;
}

fn spawn_loop(state: SharedState) {
    tokio::spawn(crate::queues::run::<Checks>(state));
}

struct Checks;

impl crate::queues::ItemQueue for Checks {
    fn wake(state: &SharedState) -> &Notify {
        &state.feeds.claims.wake
    }
    async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
        Ok(check_turn(state))
    }
}

/// One feed scheduling turn, also driven directly against a controlled clock in tests.
pub fn check_turn(state: &SharedState) -> Duration {
    let now = state.clock.now();
    let work = state.feeds.take_due(now);
    for (provider, claim_id) in work.schedule_retries {
        let s = state.clone();
        tokio::spawn(async move { s.feeds.retry_schedule_persist(&s, &provider, claim_id).await });
    }
    for feed in work.imports {
        let s = state.clone();
        tokio::spawn(async move { s.feeds.resume_import(&s, &feed, true).await });
    }
    for (provider, cause) in work.providers {
        spawn_check(state, &provider, cause);
    }
    for feed in work.manual {
        let s = state.clone();
        tokio::spawn(async move { manual::run(s, feed).await });
    }
    work.next
        .map(|n| std::time::Duration::try_from(n - state.clock.now()).unwrap_or(Duration::ZERO))
        .unwrap_or(MAX_SLEEP)
        .min(MAX_SLEEP)
}

/// A reload that couldn't read the definitions is tried again after this long, doubling up to
/// [`RELOAD_RETRY_MAX`].
const RELOAD_RETRY_MIN: Duration = Duration::from_millis(500);
const RELOAD_RETRY_MAX: Duration = Duration::from_secs(30);

/// The pause before the next try of a reload that failed: `last` is the pause before this try,
/// none for the first.
fn next_reload_retry(last: Option<Duration>) -> Duration {
    last.map_or(RELOAD_RETRY_MIN, |p| (p * 2).min(RELOAD_RETRY_MAX))
}

/// How long after the run that reads a feed's file again, for a new parser or an edit, could not be
/// queued, or looked for, it is asked for again; also the first wait after one for an edit failed.
const REREAD_RETRY: Duration = Duration::from_secs(60);
/// The longest wait between two tries of a run for an edit that keeps failing.
const REREAD_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// The wait before the next try of a run for an edit that failed: `last` is the wait before this
/// one, none for the first.
fn next_reread_retry(last: Option<Duration>) -> Duration {
    last.map_or(REREAD_RETRY, |w| (w * 2).min(REREAD_RETRY_MAX))
}

/// Reloads the feed set after every configuration commit, then marks the generation it read as
/// seen ([`Feeds::config_seen`]). A reload that can't read the definitions marks nothing: it is
/// tried again after a pause that doubles up to [`RELOAD_RETRY_MAX`], or at once on a newer
/// commit, so a passing read failure doesn't leave the previous definitions in use until the
/// next edit.
fn spawn_config_watch(state: SharedState, mut rx: tokio::sync::watch::Receiver<u64>) {
    tokio::spawn(async move {
        let mut retry: Option<Duration> = None;
        loop {
            let pause = retry.unwrap_or(RELOAD_RETRY_MIN);
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                r = rx.changed() => if r.is_err() { return },
                _ = tokio::time::sleep(pause), if retry.is_some() => {}
            }
            let generation = *rx.borrow_and_update();
            if !state.feeds.reload(&state).await {
                retry = Some(next_reload_retry(retry));
                continue;
            }
            retry = None;
            state.feeds.config_seen.mark(generation);
        }
    });
}

/// The hourly expiry sweep (feeds.md §2), the daily learner rebuild and the weekly `k` choice
/// (feed-scheduling.md §4–§5).
fn spawn_timers(state: SharedState) {
    let s = state.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(3600));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t.tick().await;
        loop {
            tokio::select! {
                _ = s.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            sweep_expired(&s);
        }
    });
    let s = state.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(86_400));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t.tick().await;
        loop {
            tokio::select! {
                _ = s.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            s.feeds.rebuild_learners(&s).await;
            check::choose_ks(&s).await;
        }
    });
}

/// Submits an expiry sweep for every free feed with an `expire_after` type. Waits for a
/// synchronised clock: the sweep closes entries by age (README §2 Clocks).
pub fn sweep_expired(state: &SharedState) {
    if !state.clock.synced() {
        tracing::debug!("the aggregate expiry sweep waits for a synchronised clock");
        return;
    }
    let feeds: Vec<String> = state
        .feeds
        .with(|i| {
            i.feeds
                .iter()
                .filter(|(_, f)| {
                    f.def.as_ref().is_some_and(|d| {
                        let p = IngestParams::of(d);
                        picket_rules::RuleType::ALL
                            .iter()
                            .any(|t| p.expire_after(*t).is_some())
                            || p.suricata_expire_after().is_some()
                    })
                })
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default();
    for feed in feeds {
        if state.feeds.try_acquire(&feed) {
            state.feeds.submit(state, &feed, Work::Expire);
        }
    }
}

/// The provider runtime's check lifecycle (#45), driven step by step on a bare [`Feeds`]: no
/// timers or sleeps, each interleaving is the order of the calls.
#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use jiff::SignedDuration;
    use picket_api::DurationStr;

    const P: &str = "prov";

    fn feeds_with(min_interval_s: u64) -> Feeds {
        let f = Feeds::default();
        f.with(|i| {
            i.providers.insert(
                P.into(),
                ProviderRt {
                    def: Some(FeedProviderDef {
                        id: P.into(),
                        module: "http".into(),
                        trigger: Trigger::Dynamic {
                            min_interval: DurationStr::secs(min_interval_s),
                        },
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
        });
        f
    }

    fn rt<T>(f: &Feeds, g: impl FnOnce(&mut ProviderRt) -> T) -> T {
        f.with(|i| g(i.providers.get_mut(P).unwrap())).unwrap()
    }

    fn secs(n: i64) -> SignedDuration {
        SignedDuration::from_secs(n)
    }

    /// Claims the provider as the scheduler loop would at `now`: the causes it dispatched.
    fn tick(f: &Feeds, now: Timestamp) -> Vec<Cause> {
        f.take_due(now).providers.into_iter().map(|(_, c)| c).collect()
    }

    /// A due provider claimed by the scheduler, then checked: its check is under way.
    fn claimed(f: &Feeds, now: Timestamp) {
        rt(f, |p| {
            p.due = Some(now - secs(1));
            p.last_check = Some(now - secs(3600));
        });
        assert_eq!(tick(f, now).len(), 1, "claimed");
        assert!(f.is_checking(P));
    }

    /// A check that only catches up on feeds left out before owes the other busy ones it finds nothing
    /// more, but for what came after their own check. One still owed its check stays so.
    #[test]
    fn a_catch_up_owes_only_what_came_since() {
        // The nudges that wait when the catch-up begins, what else asks for a check, and whether the
        // feed checked before is owed one.
        type Ask = fn(&Feeds, Timestamp);
        let nothing: Ask = |_, _| {};
        let trigger: Ask = |f, now| rt(f, |p| p.trigger_next = Some(now));
        let own_time: Ask = |f, now| {
            f.with(|i| i.feeds.get_mut("checked").unwrap().ask = Some(now));
        };
        let cases: [(&str, Option<i64>, Ask, bool); 8] = [
            ("only the catch-up", None, nothing, false),
            ("the nudge it was checked for", Some(5), nothing, false),
            ("a newer nudge", Some(6), nothing, true),
            ("asked for", None, |f, _| f.want_now(P, Cause::Trigger), true),
            ("a first check", None, |f, _| f.want_now(P, Cause::First), true),
            ("the trigger", None, trigger, true),
            ("its own time", None, own_time, true),
            (
                "a retry for want of a route",
                None,
                |f, now| f.set_route_waiting(P, None, now),
                true,
            ),
        ];
        for (what, nudges, ask, owed) in cases {
            let (f, now) = (feeds_with(0), Timestamp::now());
            for id in ["freed", "waiting", "checked", "off"] {
                f.with(|i| {
                    i.feeds.entry(id.into()).or_default().def = Some(FeedDef {
                        id: id.into(),
                        provider: Some(P.into()),
                        enabled: id != "off",
                        ..Default::default()
                    });
                });
            }
            let only = |id: &str| BTreeSet::from([id.to_owned()]);
            claimed(&f, now);
            let busy = ["freed".to_owned(), "waiting".to_owned()];
            assert_eq!(f.acquire_many(&busy), busy);
            let left = f.still_owed(P, &only("checked"), busy.to_vec(), Some(5));
            assert_eq!(left, busy, "{what}");
            f.owe(P, &left, Cause::Sqs);
            f.nudges_seen(P, Some(5));
            rt(&f, |p| p.last_check = Some(now));
            f.complete(P, now);
            assert!(tick(&f, now + secs(1)).is_empty(), "{what}: both are still busy");

            f.with(|i| {
                i.feeds.get_mut("freed").unwrap().busy = false;
                i.feeds.get_mut("off").unwrap().owed = Some(Cause::Sqs);
            });
            f.owe(P, &left, Cause::Sqs);
            assert!(f.try_acquire("checked"));
            ask(&f, now);
            f.recompute_due(P);
            assert_eq!(tick(&f, now + secs(1)).len(), 1, "{what}");
            let busy = vec!["checked".to_owned(), "waiting".to_owned()];
            let left = f.still_owed(P, &only("freed"), busy.clone(), nudges);
            assert_eq!(left, if owed { &busy[..] } else { &busy[1..] }, "{what}");
            assert_eq!(f.owed("freed"), None, "{what}: it is covered");
            assert_eq!(f.owed("off"), None, "{what}: it gets no check");
        }
    }

    /// A feed freed and busy again before the catch-up is still owed its check.
    #[test]
    fn a_feed_busy_again_before_its_catch_up_stays_owed() {
        let (f, now) = (feeds_with(0), Timestamp::now());
        claimed(&f, now);
        f.with(|i| i.feeds.entry("a".into()).or_default().def = Some(FeedDef::default()));
        f.owe(P, &["a".into()], Cause::CheckNow);
        f.complete(P, now);
        assert!(f.try_acquire("a"));
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::CheckNow]);
        assert_eq!(f.still_owed(P, &BTreeSet::new(), vec!["a".into()], None), ["a"]);
    }

    /// A provider that waits for a route is checked once when the routes change, not at its retry.
    #[test]
    fn a_provider_without_a_route_is_checked_when_the_routes_change() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        rt(&f, |p| p.last_check = Some(now - secs(60)));
        f.set_route_waiting(P, None, now + secs(30));
        f.complete(P, now);
        assert!(tick(&f, now + secs(1)).is_empty(), "it waits");
        f.wake_route_waiting(now + secs(1));
        assert_eq!(tick(&f, now + secs(1)).len(), 1);
        rt(&f, |p| p.last_check = Some(now + secs(1)));
        f.complete(P, now + secs(1));
        f.wake_route_waiting(now + secs(2));
        assert!(tick(&f, now + secs(2)).is_empty(), "nothing waits any more");
    }

    #[test]
    fn a_retry_holds_through_completion_and_recomputation() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        // A full light lane (1 min), set before the check ends, as `check::run` does.
        f.retry_at(P, now + secs(60));
        assert_eq!(f.complete(P, now), None);
        assert!(!f.is_checking(P));
        // The schedule still says "due" (the check stored nothing): the retry holds anyway.
        f.recompute_due(P);
        assert!(f.next_due(P).unwrap() >= now + secs(60), "{:?}", f.next_due(P));
        assert!(tick(&f, now).is_empty(), "no rapid retry");
        assert!(tick(&f, now + secs(30)).is_empty());
        assert_eq!(tick(&f, now + secs(61)).len(), 1, "due once the retry passed");
        assert_eq!(
            rt(&f, |p| p.retry_at),
            None,
            "the check that started ended the retry"
        );
    }

    #[test]
    fn a_setup_backoff_is_in_place_before_the_provider_is_free() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        f.retry_at(P, now + schedule::backoff(1));
        // The scheduler runs between the two steps: still checking, nothing to claim.
        assert!(tick(&f, now).is_empty());
        f.complete(P, now);
        assert!(tick(&f, now).is_empty(), "free, but backing off");
        assert_eq!(tick(&f, now + schedule::backoff(1) + secs(1)).len(), 1);
    }

    #[test]
    fn an_edit_replaces_a_voided_checks_retry() {
        // The edit's reload arrives during the check: it replaces the retry the void leaves.
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        rt(&f, |p| p.edited(Cause::Edit));
        f.retry_at(P, now + secs(5));
        assert_eq!(f.complete(P, now), None);
        assert_eq!(rt(&f, |p| p.retry_at), None);
        // (`recompute_due` reads the clock: "at once" is a moment after `now`.)
        assert_eq!(
            tick(&f, now + secs(1)),
            vec![Cause::Edit],
            "the edit's check, at once"
        );
        // The reload arrives after the check ended: it replaces the retry then.
        let f = feeds_with(0);
        claimed(&f, now);
        f.retry_at(P, now + secs(5));
        f.complete(P, now);
        assert!(tick(&f, now).is_empty(), "waiting for the reload");
        rt(&f, |p| p.edited(Cause::Edit));
        f.recompute_due(P);
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::Edit]);
    }

    #[test]
    fn a_queued_check_now_runs_once_when_completion_races_the_scheduler() {
        let f = feeds_with(120);
        let now = Timestamp::now();
        claimed(&f, now);
        // Timer ticks during the check skip it; "Check now" twice coalesces into one follow-up.
        assert!(tick(&f, now).is_empty());
        for _ in 0..2 {
            let r = f
                .with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now))
                .unwrap();
            assert_eq!(r, Err(Triggered::Queued));
        }
        // An early exit records no check: `min_interval` doesn't hold the follow-up, so the end
        // starts it in the same step; neither the scheduler nor another explicit start sees
        // the provider free with it still queued.
        assert_eq!(f.complete(P, now), Some(Cause::CheckNow));
        assert!(f.is_checking(P), "the follow-up is under way");
        assert_eq!(rt(&f, |p| p.queued), None, "consumed");
        assert!(tick(&f, now).is_empty(), "the scheduler can't claim it again");
        let r = f
            .with(|i| start_decision(f.registry(), i, P, Cause::Sqs, now))
            .unwrap();
        assert_eq!(r, Err(Triggered::Queued), "at most one check at a time");
        // That follow-up ends with nothing queued but the nudge: one more check, no more.
        assert_eq!(f.complete(P, now), None);
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::Sqs]);
        // This one records its check: nothing more is due within `min_interval`.
        rt(&f, |p| p.last_check = Some(now + secs(1)));
        f.complete(P, now + secs(1));
        assert!(tick(&f, now + secs(2)).is_empty());
    }

    #[test]
    fn a_queued_check_now_within_min_interval_is_scheduled_once() {
        let f = feeds_with(120);
        let now = Timestamp::now();
        claimed(&f, now);
        let _ = f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now));
        // The check recorded its time: the follow-up waits for `min_interval`.
        rt(&f, |p| p.last_check = Some(now));
        assert_eq!(f.complete(P, now), None);
        assert!(!f.is_checking(P));
        assert!(tick(&f, now + secs(60)).is_empty());
        assert_eq!(tick(&f, now + secs(121)), vec![Cause::CheckNow]);
        f.complete(P, now + secs(121));
        assert!(tick(&f, now + secs(121)).is_empty(), "once");
    }

    /// `min_interval` counts from a check's start: the time a check takes doesn't delay the next.
    #[test]
    fn min_interval_counts_from_the_start_of_a_check() {
        let f = feeds_with(120);
        let now = "2026-11-21T12:00:00Z".parse::<Timestamp>().unwrap();
        let cron = Trigger::Cron {
            cron: "*/2 * * * *".into(),
            jitter: DurationStr::secs(0),
            min_interval: DurationStr::minutes(2),
        };
        rt(&f, |p| p.def.as_mut().unwrap().trigger = cron.clone());
        claimed(&f, now);
        let source = rt(&f, |p| p.generations.source);
        let r = f.provider_checked(P, now, now + secs(30), 0, &cron, source);
        assert_eq!(r.trigger_next, Some(now + secs(120)));
        assert_eq!(f.last_check(P), Some(now));
    }

    /// Issue #65: a weekly choice finished after its feed's learner was dropped (a new model
    /// epoch) doesn't bring the learner back.
    #[test]
    fn a_late_choice_does_not_recreate_a_dropped_learner() {
        let f = Feeds::default();
        f.learners.lock().unwrap().insert("a".into(), Learner::default());
        assert_eq!(
            f.with_existing_learner("a", |l| {
                l.k = 3.0;
            }),
            Some(())
        );
        assert_eq!(f.learner("a").map(|l| l.k), Some(3.0));
        f.drop_learner("a");
        assert_eq!(
            f.with_existing_learner("a", |l| {
                l.k = 4.0;
            }),
            None
        );
        assert!(f.learner("a").is_none());
    }

    /// Issue #65: a restart keeps each stored pause still running whole, however long past an
    /// hour, drops an ended one and holds a far one to the longest cooldown honoured.
    #[test]
    fn a_restart_keeps_a_pause_whole() {
        let f = Feeds::default();
        let now = Timestamp::now();
        let max = crate::modules::download::dates::MAX_COOLDOWN;
        f.restore_pauses(
            vec![
                ("http:https://a.example".into(), now + secs(3 * 3600)),
                ("github".into(), now - secs(5)),
                ("http:https://b.example".into(), now + secs(90 * 86_400)),
            ],
            now,
        );
        assert_eq!(
            f.paused_until("http:https://a.example"),
            Some(now + secs(3 * 3600))
        );
        assert_eq!(f.paused_until("github"), None);
        assert_eq!(f.paused_until("http:https://b.example"), Some(now + max));
    }

    /// A start spreads restored providers' overdue checks over `START_SPREAD_S`, and its reload
    /// and later recomputations keep that spread (#1497). A schedule or ask due later, a cause due
    /// at once, a disabled provider and a recovered schedule edit aren't held to it.
    #[test]
    fn a_start_spreads_overdue_checks_through_its_reload() {
        let t0: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
        let time = crate::clock::ManualTime::starting_at(t0);
        let f = Feeds {
            clock: Arc::new(crate::clock::Clock::with_time(Some(time.clone()))),
            ..Feeds::default()
        };
        let dynamic = Trigger::Dynamic {
            min_interval: DurationStr::secs(0),
        };
        let cron = Trigger::Cron {
            cron: "0 0 1 1 *".into(),
            jitter: DurationStr::secs(0),
            min_interval: DurationStr::secs(0),
        };
        // Last checked two hours ago: a dynamic provider without feeds lists hourly, overdue.
        let overdue = store::ProviderState {
            last_check_at: Some(t0 - secs(2 * 3600)),
            ..Default::default()
        };
        let mut later = overdue.clone();
        later.next_check_at = Some(t0 + secs(10));
        let mut check_now = overdue.clone();
        check_now.due_cause = Some("check_now".into());
        let mut dirty = overdue.clone();
        dirty.next_check_at = Some(t0 - secs(3600));
        dirty.schedule_dirty = true;
        // In load order: the `n`th one's place in the spread is `7n mod 60` s.
        let stored = vec![
            ("a", &dynamic, true, overdue.clone()),
            ("b", &dynamic, true, overdue.clone()),
            ("c", &cron, true, later),
            ("d", &dynamic, true, overdue.clone()),
            ("e", &dynamic, false, overdue.clone()),
            ("f", &dynamic, true, check_now),
            ("g", &dynamic, true, overdue.clone()),
            ("h", &dynamic, true, overdue.clone()),
            ("i", &dynamic, true, overdue),
            ("j", &cron, true, dirty),
        ];
        f.with(|i| {
            for (n, (id, _, _, st)) in stored.iter().enumerate() {
                restore_provider(i, n, id.to_string(), st, t0);
            }
            // g's feed asks for a check before g's place in the spread.
            i.feeds.insert(
                "g1".into(),
                FeedRt {
                    def: Some(FeedDef {
                        id: "g1".into(),
                        provider: Some("g".into()),
                        ..Default::default()
                    }),
                    ask: Some(t0 + secs(20)),
                    ..Default::default()
                },
            );
        });
        // A reload, as `apply_reload` does it: every provider gets its definition, then its due
        // time is recomputed.
        let reload = || {
            for &(id, trigger, enabled, _) in &stored {
                f.with(|i| {
                    let p = i.providers.get_mut(id).unwrap();
                    p.restored = false;
                    p.def = Some(FeedProviderDef {
                        id: id.into(),
                        module: "http".into(),
                        trigger: trigger.clone(),
                        enabled,
                        ..Default::default()
                    });
                });
                f.recompute_due(id);
            }
        };
        let due = |id: &str| f.next_due(id);
        let started = |now: Timestamp| -> Vec<String> {
            let work = f.take_due(now);
            work.providers.into_iter().map(|(id, _)| id).collect()
        };

        // The start's own reload.
        reload();
        assert!(due("a").unwrap() <= t0, "the first one is due at once");
        assert_eq!(due("b"), Some(t0 + secs(7)));
        assert_eq!(due("d"), Some(t0 + secs(21)));
        assert_eq!(due("h"), Some(t0 + secs(49)));
        assert_eq!(due("i"), Some(t0 + secs(56)));
        assert!(due("i").unwrap() < t0 + secs(START_SPREAD_S));
        assert_eq!(due("j"), Some(t0 + secs(3)));
        assert_eq!(due("c"), Some(t0 + secs(10)), "a later schedule keeps its time");
        assert_eq!(due("e"), None, "a disabled provider isn't scheduled");
        assert_eq!(due("f"), Some(t0), "a stored Check now is due at once");
        assert_eq!(due("g"), Some(t0 + secs(20)), "a later ask keeps its time");
        // The start then recovers j's pending schedule edit (`trigger_edited`): the new schedule
        // decides.
        f.with(|i| {
            i.providers.get_mut("j").unwrap().trigger_next = Some(t0 + secs(1800));
            recompute_due_in(i, "j", t0);
        });
        assert_eq!(due("j"), Some(t0 + secs(1800)));

        // "Check now" during the spread is due at once.
        time.advance(Duration::from_secs(1));
        f.want_now("i", Cause::CheckNow);
        assert_eq!(due("i"), Some(t0 + secs(1)));

        // An unrelated reload during the spread keeps the places still to come.
        time.advance(Duration::from_secs(7));
        reload();
        assert!(due("b").unwrap() <= t0 + secs(8), "b's place has come");
        assert_eq!(due("d"), Some(t0 + secs(21)));
        assert_eq!(due("h"), Some(t0 + secs(49)));
        assert_eq!(due("c"), Some(t0 + secs(10)));
        assert_eq!(due("g"), Some(t0 + secs(20)));
        assert_eq!(due("j"), Some(t0 + secs(1800)));
        assert_eq!(due("e"), None);

        // A "Check now" that starts at once ends h's place: a check that leaves the provider due
        // (a voided one) isn't held back to that place again.
        f.with(|i| {
            let r = start_decision(f.registry(), i, "h", Cause::CheckNow, t0 + secs(8));
            assert!(r.is_ok(), "{r:?}");
            i.providers.get_mut("h").unwrap().checking = false;
            recompute_due_in(i, "h", t0 + secs(8));
        });
        assert!(due("h").unwrap() <= t0 + secs(8), "h is due again at once");

        // The checks start across the spread.
        assert_eq!(started(t0 + secs(8)), ["a", "b", "f", "h", "i"]);
        assert_eq!(started(t0 + secs(21)), ["c", "d", "g"]);
        assert!(started(t0 + secs(49)).is_empty());
    }

    /// A route change never puts off a check that waits for a route. One that skipped only some files
    /// was the last check, which `min_interval` counts from.
    #[test]
    fn a_route_change_keeps_or_advances_the_retry_for_lack_of_a_route() {
        let t0: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
        let time = crate::clock::ManualTime::starting_at(t0);
        let f = Feeds {
            clock: Arc::new(crate::clock::Clock::with_time(Some(time.clone()))),
            ..Feeds::default()
        };
        let retry = t0 + jiff::SignedDuration::from_secs(30);
        let hour = jiff::SignedDuration::from_secs(3600);
        for (id, last_check, due) in [("some", t0, retry), ("all", t0 - hour - hour, t0)] {
            f.with(|i| {
                let p = i.providers.entry(id.into()).or_default();
                p.def = Some(FeedProviderDef {
                    id: id.into(),
                    module: "http".into(),
                    trigger: Trigger::Dynamic {
                        min_interval: DurationStr::secs(3600),
                    },
                    enabled: true,
                    ..Default::default()
                });
                p.last_check = Some(last_check);
            });
            f.set_route_waiting(id, None, retry);
            f.wake_route_waiting(t0);
            assert_eq!(f.next_due(id), Some(due), "{id}");
            f.recompute_due(id);
            f.wake_route_waiting(t0);
            assert_eq!(f.next_due(id), Some(due), "{id}: again");
        }
    }

    /// A start that waits for its first read of the definitions spreads the checks still
    /// overdue from when they load, not from when it began; a stored Check now isn't held.
    #[test]
    fn a_start_that_waits_for_its_definitions_spreads_from_when_they_load() {
        let t0: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
        let time = crate::clock::ManualTime::starting_at(t0);
        let f = Feeds {
            clock: Arc::new(crate::clock::Clock::with_time(Some(time.clone()))),
            ..Feeds::default()
        };
        let dynamic = Trigger::Dynamic {
            min_interval: DurationStr::secs(0),
        };
        let overdue = store::ProviderState {
            last_check_at: Some(t0 - secs(2 * 3600)),
            ..Default::default()
        };
        let mut check_now = overdue.clone();
        check_now.due_cause = Some("check_now".into());
        let stored = [
            ("a", overdue.clone()),
            ("b", overdue.clone()),
            ("c", overdue),
            ("d", check_now),
        ];
        f.with(|i| {
            for (n, (id, st)) in stored.iter().enumerate() {
                restore_provider(i, n, id.to_string(), st, t0);
            }
        });
        // The reads failed for 40 s.
        time.advance(Duration::from_secs(40));
        f.delay_start_spread(40_000);
        for &(id, _) in &stored {
            f.with(|i| {
                let p = i.providers.get_mut(id).unwrap();
                p.restored = false;
                p.def = Some(FeedProviderDef {
                    id: id.into(),
                    module: "http".into(),
                    trigger: dynamic.clone(),
                    enabled: true,
                    ..Default::default()
                });
            });
            f.recompute_due(id);
        }
        let now = t0 + secs(40);
        assert!(
            f.next_due("a").unwrap() <= now,
            "the first one is due once they load"
        );
        assert_eq!(f.next_due("b"), Some(now + secs(7)));
        assert_eq!(f.next_due("c"), Some(now + secs(14)));
        assert_eq!(f.next_due("d"), Some(now), "a stored Check now is due at once");
    }

    #[test]
    fn a_live_cooldown_is_bounded_by_the_feed_clock() {
        let now = Timestamp::now() + secs(30 * 86_400);
        let time = crate::clock::ManualTime::starting_at(now);
        let f = Feeds {
            clock: Arc::new(crate::clock::Clock::with_time(Some(time.clone()))),
            ..Feeds::default()
        };
        f.set_pause("scope", Timestamp::MAX);
        assert_eq!(
            f.paused_until("scope"),
            Some(now + crate::modules::download::dates::MAX_COOLDOWN)
        );
        time.advance(Duration::from_secs(8 * 86_400));
        assert_eq!(f.paused_until("scope"), None);
    }

    /// Issue #65: a pause holds the providers of its scope (an `http` provider's origin), scheduled
    /// checks and "Check now" alike, past an hour; one on another origin goes ahead.
    #[test]
    fn a_pause_holds_its_scope_only() {
        let f = feeds_with(0);
        rt(&f, |p| {
            if let Some(d) = p.def.as_mut() {
                d.config = serde_json::json!({"url": "https://lists.example/a.txt"});
            }
        });
        let now = Timestamp::now();
        f.set_pause("http:https://other.example", now + secs(3600));
        rt(&f, |p| p.due = Some(now - secs(1)));
        assert_eq!(tick(&f, now).len(), 1, "another origin's pause holds nothing");
        assert_eq!(f.complete(P, now), None);

        let until = now + secs(3 * 3600);
        f.set_pause("http:https://lists.example", until);
        rt(&f, |p| {
            p.due = Some(now - secs(1));
            p.last_check = Some(now - secs(7200));
        });
        assert!(tick(&f, now).is_empty(), "its own origin's pause holds it");
        assert!(tick(&f, now + secs(3600 + 60)).is_empty(), "past an hour too");
        assert_eq!(f.next_due(P), Some(until), "the status says when it really runs");
        assert_eq!(
            f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now))
                .unwrap(),
            Err(Triggered::Scheduled(until)),
            "Check now waits too"
        );
        assert_eq!(tick(&f, until + secs(1)), vec![Cause::CheckNow]);
    }

    /// An explicit cause doesn't wait for a retry, even when `min_interval` or a rate-limit pause
    /// schedules it: a recompute before then keeps the time it reported.
    #[test]
    fn a_scheduled_check_now_drops_the_retry() {
        let now = Timestamp::now();
        for paused in [false, true] {
            let f = feeds_with(if paused { 0 } else { 600 });
            claimed(&f, now - secs(500));
            f.retry_at(P, now + secs(960));
            rt(&f, |p| p.last_check = Some(now - secs(500)));
            f.complete(P, now);
            if paused {
                f.set_pause("http", now + secs(100));
            }
            let r = f
                .with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now))
                .unwrap();
            assert_eq!(r, Err(Triggered::Scheduled(now + secs(100))), "paused: {paused}");
            f.recompute_due(P);
            assert_eq!(
                tick(&f, now + secs(101)),
                vec![Cause::CheckNow],
                "paused: {paused}"
            );
        }
    }

    #[test]
    fn a_queued_check_now_waits_for_a_module_pause() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        f.set_pause("http", now + secs(300));
        let _ = f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now));
        assert_eq!(f.complete(P, now), None, "paused: not started");
        assert!(tick(&f, now + secs(299)).is_empty());
        assert_eq!(tick(&f, now + secs(301)), vec![Cause::CheckNow]);
    }

    /// A check that could not start, for a pause or a full light lane, keeps what asked for it.
    #[test]
    fn a_deferred_check_keeps_its_cause() {
        for cause in [Cause::CheckNow, Cause::First, Cause::Edit, Cause::Sqs] {
            let f = feeds_with(0);
            let now = Timestamp::now();
            claimed(&f, now);
            rt(&f, |p| {
                p.def.as_mut().unwrap().trigger = Trigger::Cron {
                    cron: "0 0 1 1 *".into(),
                    jitter: DurationStr::secs(0),
                    min_interval: DurationStr::secs(0),
                };
                p.trigger_next = Some(now + secs(86_400));
            });
            f.defer(P, cause, now + secs(300));
            assert_eq!(f.complete(P, now), None, "{cause:?}: not at once");
            assert!(tick(&f, now + secs(299)).is_empty(), "{cause:?}");
            assert_eq!(tick(&f, now + secs(301)), vec![cause]);
        }
    }

    /// So does one that something wants before the trigger's next time, though its cause is the
    /// trigger: an owed run at the start, a feed left out of a check.
    #[test]
    fn a_deferred_check_wanted_at_once_does_not_wait_for_the_trigger() {
        let time = crate::clock::ManualTime::new();
        let mut f = feeds_with(0);
        f.clock = Arc::new(crate::clock::Clock::with_time(Some(time.clone())));
        let now = time.now();
        rt(&f, |p| {
            p.def.as_mut().unwrap().trigger = Trigger::Cron {
                cron: "0 0 1 1 *".into(),
                jitter: DurationStr::secs(0),
                min_interval: DurationStr::secs(0),
            };
            p.last_check = Some(now - secs(60));
            p.trigger_next = Some(now + secs(86_400));
        });
        f.want_now(P, Cause::Trigger);
        for n in 0..3 {
            let at = now + secs(n * 60);
            assert_eq!(tick(&f, at), vec![Cause::Trigger], "{n}");
            f.defer(P, Cause::Trigger, at + secs(60));
            assert_eq!(f.complete(P, at), None);
            assert!(tick(&f, at + secs(59)).is_empty(), "{n}");
            time.advance(Duration::from_secs(60));
        }
        // Once it has run, the trigger decides again.
        assert_eq!(tick(&f, time.now()), vec![Cause::Trigger]);
        rt(&f, |p| p.last_check = Some(time.now()));
        f.complete(P, time.now());
        assert!(tick(&f, now + secs(3600)).is_empty());
    }

    /// "Check now" of a provider without a route stays one until a check runs, at each retry and when the
    /// routes change.
    #[test]
    fn a_check_now_without_a_route_stays_one() {
        let time = crate::clock::ManualTime::new();
        let mut f = feeds_with(0);
        f.clock = Arc::new(crate::clock::Clock::with_time(Some(time.clone())));
        let now = time.now();
        rt(&f, |p| p.last_check = Some(now - secs(60)));
        f.want_now(P, Cause::CheckNow);
        for n in 0..3 {
            let at = now + secs(n * 30);
            assert_eq!(tick(&f, at), vec![Cause::CheckNow], "{n}");
            f.set_route_waiting(P, Some(Cause::CheckNow), at + secs(30));
            assert_eq!(f.complete(P, at), None);
            assert!(tick(&f, at + secs(29)).is_empty(), "{n}: it waits");
            time.advance(Duration::from_secs(30));
        }
        f.wake_route_waiting(now + secs(61));
        assert_eq!(tick(&f, now + secs(61)), vec![Cause::CheckNow]);
        f.set_route_waiting(P, None, now + secs(91));
        f.complete(P, now + secs(61));
        assert_eq!(
            tick(&f, now + secs(91)),
            vec![Cause::Trigger],
            "some files were read"
        );
    }

    /// A clock that was ahead at the start and is corrected before the spread is over: an overdue
    /// provider, last checked while the clock was right, isn't checked years later.
    #[test]
    fn waits_set_by_a_clock_that_was_ahead_end_soon_after_it_is_corrected() {
        let now: Timestamp = "2026-11-21T10:00:00Z".parse().unwrap();
        let ahead: Timestamp = "2028-11-21T10:00:00Z".parse().unwrap();
        for (spread, minutes) in [(true, 1), (false, 60)] {
            let mut f = feeds_with(0);
            let time = crate::clock::ManualTime::starting_at(now);
            f.clock = Arc::new(crate::clock::Clock::with_time(Some(time)));
            rt(&f, |p| {
                p.last_check = Some(now - secs(2 * 86_400));
                let at = Some(ahead + secs(30));
                if spread {
                    p.start_spread = at;
                } else {
                    p.retry_at = at;
                }
                p.due = at;
            });
            assert!(tick(&f, now).is_empty());
            assert_eq!(
                tick(&f, now + secs(minutes * 60)),
                vec![Cause::Trigger],
                "{spread}"
            );
        }
        // An import's or a manual list's, and one of storing the next check.
        let mut f = feeds_with(0);
        f.clock = Arc::new(crate::clock::Clock::with_time(Some(
            crate::clock::ManualTime::starting_at(now),
        )));
        rt(&f, |p| {
            p.schedule_retry = Some(ScheduleRetry {
                at: ahead,
                attempts: 1,
                persisting_claim: None,
                generation: 1,
                trigger_edit: false,
                provider_next: None,
            });
        });
        f.with(|i| {
            let feed = i.feeds.entry("l".into()).or_default();
            (feed.import_retry, feed.manual_retry) = (Some(ahead), Some(ahead));
            follow_clock_back(i, now);
            let soon = now + secs(60);
            assert_eq!(i.feeds["l"].import_retry, Some(soon));
            assert_eq!(i.feeds["l"].manual_retry, Some(soon));
            assert_eq!(i.providers[P].schedule_retry.as_ref().unwrap().at, soon);
        });
        // A retry counted from a check of that clock keeps its distance from it.
        let mut f = feeds_with(0);
        let time = crate::clock::ManualTime::starting_at(now);
        f.clock = Arc::new(crate::clock::Clock::with_time(Some(time)));
        rt(&f, |p| {
            p.last_check = Some(ahead);
            p.retry_at = Some(ahead + secs(300));
            p.cause = Some(Cause::Sqs);
        });
        assert!(tick(&f, now).is_empty());
        assert!(tick(&f, now + secs(299)).is_empty());
        assert_eq!(tick(&f, now + secs(300)), vec![Cause::Sqs]);
    }

    /// A check that gave its new feed a file drops the check queued for that feed, but not one
    /// queued for a feed that was turned on or added by hand meanwhile.
    #[test]
    fn a_first_file_drops_only_the_check_queued_for_its_own_feed() {
        let now = Timestamp::now();
        for (other, queued) in [(false, None), (true, Some(Cause::First))] {
            let f = feeds_with(0);
            claimed(&f, now);
            f.with(|i| {
                for id in ["new"].into_iter().chain(other.then_some("other")) {
                    i.feeds.entry(id.into()).or_default().def = Some(FeedDef {
                        id: id.into(),
                        provider: Some(P.into()),
                        enabled: true,
                        ..Default::default()
                    });
                }
            });
            f.want_now(P, Cause::First);
            f.first_check_done(P, &BTreeSet::from(["new".to_owned()]));
            assert_eq!(rt(&f, |p| p.queued), queued, "{other}");
        }
    }

    #[test]
    fn a_provider_deleted_during_its_check_leaves_when_the_check_ends() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        claimed(&f, now);
        // `reload` keeps a deleted provider while it checks, without its definition.
        rt(&f, |p| {
            p.def = None;
            p.due = None;
        });
        let _ = f.with(|i| start_decision(f.registry(), i, P, Cause::CheckNow, now));
        assert_eq!(f.complete(P, now), None);
        assert!(!f.with(|i| i.providers.contains_key(P)).unwrap(), "retired");
        // Created again with the same id during the check: the new provider stays, and its
        // first check is the next.
        let f = feeds_with(0);
        claimed(&f, now);
        let def = rt(&f, |p| p.def.take());
        rt(&f, |p| {
            p.def = def;
            p.cause = Some(Cause::First);
            p.first = true;
        });
        assert_eq!(f.complete(P, now), None);
        assert!(f.with(|i| i.providers.contains_key(P)).unwrap(), "kept");
        assert_eq!(tick(&f, now + secs(1)), vec![Cause::First]);
        // As `reload` leaves a provider created again during a check: the old check, recording
        // its end, clears the cause, so the first check comes from the queue.
        let f = feeds_with(0);
        claimed(&f, now);
        rt(&f, |p| {
            p.cause = Some(Cause::First);
            p.first = true;
            p.edited_during = true;
            p.queued = Some(Cause::merge(p.queued, Cause::First));
        });
        let used = rt(&f, |p| p.def.as_ref().unwrap().trigger.clone());
        let source = rt(&f, |p| p.generations.source);
        f.provider_checked(P, now, now, 0, &used, source);
        let _ = f.complete(P, now);
        assert_eq!(
            tick(&f, now + secs(1)),
            vec![Cause::First],
            "the new provider's first check"
        );
    }

    /// A check task that panics or is cancelled frees its provider, but only once its
    /// light-lane job has ended.
    #[tokio::test]
    async fn a_cancelled_or_panicking_check_frees_the_provider_after_its_download() {
        for panics in [false, true] {
            let f = Arc::new(feeds_with(0));
            let now = Timestamp::now();
            claimed(&f, now);
            let (lane_gate, lane_wait) = tokio::sync::oneshot::channel::<()>();
            let lane = tokio::spawn(async move {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = lane_wait.await;
            });
            let (in_lane, mut reached) = tokio::sync::mpsc::channel::<()>(1);
            let f2 = Arc::clone(&f);
            let task = tokio::spawn(async move {
                let f3 = Arc::clone(&f2);
                let mut release = check::Release::new(move || {
                    f3.complete(P, Timestamp::now());
                });
                release.lane(lane);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = in_lane.send(()).await;
                if panics {
                    panic!("injected fault outside the light worker");
                }
                std::future::pending::<()>().await;
                release.now();
            });
            reached.recv().await.unwrap();
            if !panics {
                task.abort();
            }
            assert!(task.await.is_err());
            tokio::task::yield_now().await;
            assert!(
                f.is_checking(P),
                "the download still runs: not freed (panics {panics})"
            );
            assert!(tick(&f, now).is_empty());
            lane_gate.send(()).unwrap();
            for _ in 0..100 {
                if !f.is_checking(P) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                !f.is_checking(P),
                "freed once the download ended (panics {panics})"
            );
            rt(&f, |p| p.due = Some(now - secs(1)));
            assert_eq!(tick(&f, now).len(), 1, "a later check starts without a restart");
        }
        // Without a running download, the provider is freed at once.
        let f = Arc::new(feeds_with(0));
        let now = Timestamp::now();
        claimed(&f, now);
        let f2 = Arc::clone(&f);
        drop(check::Release::new(move || {
            f2.complete(P, Timestamp::now());
        }));
        assert!(!f.is_checking(P));
    }

    #[test]
    fn different_providers_check_at_once() {
        let f = feeds_with(0);
        let now = Timestamp::now();
        f.with(|i| {
            let mut q = i.providers.get(P).unwrap().clone();
            q.def.as_mut().unwrap().id = "other".into();
            i.providers.insert("other".into(), q);
            for p in i.providers.values_mut() {
                p.due = Some(now - secs(1));
            }
        });
        assert_eq!(tick(&f, now).len(), 2);
    }

    #[test]
    fn stale_schedule_retry_failure_never_resurrects_or_overwrites_newer_state() {
        let f = feeds_with(0);
        let t_old = Timestamp::now() + secs(3600);
        let t_new = Timestamp::now() + secs(60);
        let pn = |next: Option<Timestamp>, due_cause: Option<&'static str>| ProviderNextRetry {
            next: Some(next),
            due_cause,
            source_gen: Some(1),
            list_gen: Some(1),
        };

        let claim = |f: &Feeds| -> (u64, u64) {
            f.with(|i| {
                let claim_id = next_nonzero_u64(&mut i.next_retry_claim);
                let r = i.providers.get_mut(P).unwrap().schedule_retry.as_mut().unwrap();
                r.persisting_claim = Some(claim_id);
                (r.generation, claim_id)
            })
            .unwrap()
        };

        // Case 1: in-flight retry fails after a newer `finish_feeds` succeeded and cleared retry.
        f.record_schedule_persist_failure(P, Some(pn(Some(t_old), None)), false);
        let (old_gen, old_claim) = claim(&f);
        f.clear_provider_next_retry(P);
        assert!(!f.schedule_retry_pending(P));
        assert!(!f.schedule_retry_current(P, old_gen));
        f.rearm_schedule_persist_retry(P, old_gen, old_claim);
        assert!(
            !f.schedule_retry_pending(P),
            "stale retry failure must not resurrect a cleared schedule_retry"
        );

        // Case 2: in-flight retry fails after a newer `finish_feeds` failed with a newer timestamp.
        f.record_schedule_persist_failure(P, Some(pn(Some(t_old), None)), false);
        let (old_gen, old_claim) = claim(&f);
        let g2 = f.schedule_gen(P);
        f.record_schedule_persist_failure(P, Some(pn(Some(t_new), Some("edit"))), false);
        assert!(!f.schedule_retry_current(P, old_gen));
        f.rearm_schedule_persist_retry(P, old_gen, old_claim);
        let (persisting_claim, provider_next, attempts_after_rearm) = rt(&f, |p| {
            let r = p.schedule_retry.as_ref().unwrap();
            (r.persisting_claim, r.provider_next, r.attempts)
        });
        assert_eq!(
            persisting_claim, None,
            "finishing stale retry releases its persisting claim"
        );
        assert_eq!(
            provider_next,
            Some(pn(Some(t_new), Some("edit"))),
            "stale retry failure must preserve newer provider_next"
        );

        // Case 3: a failed retry attempt that already re-armed on the writer thread cannot later
        // clear or double-bump a newer attempt that reclaimed the *same* generation.
        let (same_gen, claim_a) = claim(&f);
        f.rearm_schedule_persist_retry(P, same_gen, claim_a);
        let attempts_after_a = rt(&f, |p| p.schedule_retry.as_ref().unwrap().attempts);
        assert_eq!(attempts_after_a, attempts_after_rearm + 1);
        let (same_gen_b, claim_b) = claim(&f);
        assert_eq!(same_gen_b, same_gen);
        assert_ne!(claim_b, claim_a);
        f.rearm_schedule_persist_retry(P, same_gen, claim_a);
        let (persisting_claim, attempts_after_stale_fallback) = rt(&f, |p| {
            let r = p.schedule_retry.as_ref().unwrap();
            (r.persisting_claim, r.attempts)
        });
        assert_eq!(
            persisting_claim,
            Some(claim_b),
            "stale attempt fallback must not clear a newer attempt's claim for the same generation"
        );
        assert_eq!(attempts_after_stale_fallback, attempts_after_a);

        // Case 4: failure registration from a superseded generation is ignored.
        f.clear_provider_next_retry(P);
        assert!(!f.schedule_retry_pending(P));
        f.record_schedule_persist_failure_if(P, g2, Some(pn(Some(t_old), None)), false);
        assert!(
            !f.schedule_retry_pending(P),
            "superseded failure registration must be ignored once schedule_gen advanced"
        );

        // Case 5: removing an idle provider and recreating it with the same ID mints strictly
        // newer generations so an older retry task can never match the recreated provider.
        f.record_schedule_persist_failure(P, Some(pn(Some(t_old), None)), false);
        let (pre_remove_gen, _) = claim(&f);
        let saved_def = rt(&f, |p| p.def.clone().unwrap());
        f.with(|i| {
            i.providers.remove(P);
            let p = i.providers.entry(P.into()).or_default();
            p.def = Some(saved_def);
            p.schedule_gen = next_nonzero_u64(&mut i.next_schedule_gen);
        });
        f.record_schedule_persist_failure(P, Some(pn(Some(t_new), None)), false);
        assert!(
            !f.schedule_retry_current(P, pre_remove_gen),
            "recreated provider must not reuse a pre-removal retry generation"
        );
        assert!(f.schedule_gen(P) > pre_remove_gen);
    }

    #[test]
    fn a_failing_edit_waits_longer_each_time_up_to_an_hour() {
        let waits = std::iter::successors(Some(next_reread_retry(None)), |w| {
            Some(next_reread_retry(Some(*w)))
        });
        let minutes: Vec<u64> = waits.take(9).map(|w| w.as_secs() / 60).collect();
        assert_eq!(minutes, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    /// A run in flight when an edit comes can still end held or rejected with the settings from
    /// before it: a busy feed's waiting update is looked at again when the run ends.
    #[test]
    fn a_busy_feed_is_judged_again_when_it_is_free() {
        let mut f = FeedRt {
            def: Some(FeedDef::default()),
            busy: true,
            ..Default::default()
        };
        assert!(f.idle_for_regate().is_none());
        assert!(f.pending_regate);
        f.busy = false;
        assert!(f.idle_for_regate().is_some());
        assert!(!f.pending_regate);
    }
}
