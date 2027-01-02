//! One check of a feed provider (feeds.md §3 steps 1–3, providers.md §2, feed-scheduling.md
//! §3–§6).
//!
//! 1. **Which feeds:** every enabled feed of the provider that isn't busy (a feed whose download
//!    is staged or waiting for ingest is left out, with no check recorded, until its run is
//!    stored; "Check now" waits the same way); under a `cron` trigger, a feed before its list's
//!    `! Expires:` floor is left out too (feeds.md §5). Each goes to the module as a
//!    [`FileCheck`] with its own `last`, so a file left out of a check, added later, or failed or
//!    missing last time still sees every change since its own last run.
//! 2. **The module's `check()`** runs in the light lane, keyed by module (its share), with the
//!    provider's state, the config's `${secret:name}` references resolved just before the call
//!    (errors redacted of every secret value used), and the `files` patterns as `select`. For
//!    feeds without a warm start in their epoch, the same job then reads `history()`, a few per check: after
//!    the lists, so that it can't hold them back. The time in which files download doesn't count towards
//!    its deadline ([`within`]). An edit of the provider's source, disabling or deleting it ends the
//!    job, and nothing is recorded ([`join`]).
//! 3. **The provider:** the check is recorded (`feed_provider_checks`, with its cause); the
//!    module's provider state and listing are kept. A check that failed as a whole, or in every
//!    file, starts or continues the provider's failing streak (`feed_provider_down` after its
//!    threshold, 1 h); any file that succeeds ends it. A check whose feeds all failed only
//!    because their files are over the download limit raises no provider alert: each feed has its
//!    own (step 4), or the provider's comes at once while it has no feed. A walk the module
//!    couldn't finish raises
//!    `feed_provider_listing_incomplete` for a provider whose `files` holds globs, until a
//!    listing succeeds. Selected files that can't be read to detect their format, and so have no
//!    feed, raise one `feed_files_failing` for the provider. A listing adds feeds for newly selected files ([`super::select`]). The
//!    first check of a provider of one file whose format is to be detected asks for that file.
//!    A feed takes the file the check that adds it has already downloaded (step 4): that one, a new
//!    file of an archive ([`Ctx::new_files`]), and one read to detect its format.
//! 4. **Each feed:** `Unchanged` → recorded, `confirmed_at` set on the run that read what the
//!    check observed (a held run only when it is that run, it has waited `confirm_after`, and
//!    this wasn't the `http` Range rung); `Changed` → the staged file becomes a blob (identical
//!    to the newest run's: unchanged, the file's state still kept) and the run goes to the heavy
//!    lane; an error (`Missing` included) → recorded, the feed's error backoff, and `feed_down`
//!    once every check of the feed has failed for its threshold while the provider's other
//!    checks work. A file over the download limit raises it at once.
//!    After `RateLimited` (a rate limit, or a server cooldown such as an `http`
//!    `Retry-After`, also one a module noted on a request whose check it kept:
//!    [`Ctx::note_cooldown`]), no check of a provider in the same pause scope
//!    ([`Registry::pause_scope`](crate::modules::download::Registry::pause_scope)) starts until `until`, scheduled or "Check now", however long past
//!    an hour (held to [`crate::modules::download::dates::MAX_COOLDOWN`]); the pause is stored,
//!    so a restart keeps it. A check under way asks before each request ([`Ctx::cooldown`]).
//! 5. **Void:** a check whose provider's `module` or `config` changed, or whose feed was deleted
//!    (and maybe created again), while it ran stores nothing it observed of that source (feeds.md
//!    §3; storage.md §4): each transaction checks the source generations it read
//!    (`store::provider_source_current`, `store::source_current`). A check whose provider's
//!    selection (`files`, `exclude`, or the source) changed while it ran stores no provider state
//!    or listing and adds no feeds (`store::provider_list_current`, checked in the provider's
//!    transaction and again in the one that adds feeds), so a listing for the old selection never
//!    overwrites the reset an edit made (providers.md §2 Listing).
//! 6. **Busy feeds** left out of the check (step 1) keep what made the provider due: the nudges
//!    recorded before the check stay, and each such feed makes its provider due at once when its
//!    run is stored ([`super::Feeds::owe`]). Nudges also stay for feeds left out because they were
//!    just checked: the provider is due for them after its `min_interval`.
//!
//! Every successful check of a feed trains the feed's model and asks for the next check
//! ([`schedule::feed_ask`]), spaced from the feed's own last check: one that came before its ask
//! and found none of its changes (a sibling's) never moves that ask later
//! ([`schedule::ask_after_check`]); the provider is due at its feeds' earliest ask or by its
//! trigger ([`schedule::provider_due`]), never sooner than `min_interval`. After each successful
//! check, `feed_stale` is judged against the reference frozen at the feed's last change
//! ([`super::stale`]). The model is trained on a copy, put in place only by the transaction that
//! stores the check, after it commits with the source still current, so a voided check trains
//! nothing.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use jiff::Timestamp;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::ingest::{DownloadInput, Work};
use super::schedule::{self, learner::Obs};
use super::source::{self, ReadFrom, Source, Sources};
use super::store::{self, CheckRecord, FeedState, RunRow};
use super::types::RunStatus;
use super::{Cause, metrics, stale};
use crate::alerts::{Alerts, Changes as AlertChanges, RaiseSpec, Severity};
use crate::config::model::{FeedDef, FeedProviderDef, Trigger};
use crate::logs::room::{Disk, RESERVE};
use crate::modules::download::ctx::{ROOM_AHEAD, Room};
use crate::modules::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, LastRun, Listing, NewFiles,
    ProviderCheck, StagedFile,
};
use crate::state::SharedState;

/// The longest one file's share of a check may take, its download left out: the small requests around
/// it (each at most 5 min, `http::ANSWER_DEADLINE`) and what the module does with it.
pub const FILE_DEADLINE: Duration = Duration::from_secs(8 * 60);
/// The longest a whole check may take, however many files it covers, its downloads left out.
pub const MAX_CHECK_DEADLINE: Duration = Duration::from_secs(60 * 60);
/// The longest a whole check may take, its downloads included.
pub const LONGEST_CHECK: Duration = Duration::from_secs(3 * 60 * 60);
/// How often a check with files of its own looks at the free space.
const ROOM_EVERY: Duration = Duration::from_secs(1);
/// The longest the warm-start history of one file may take.
const HISTORY_DEADLINE: Duration = Duration::from_secs(120);
/// Feeds whose warm start one check reads.
pub const WARM_PER_CHECK: usize = 5;
/// The longest error text a check record keeps.
const MAX_ERROR: usize = 500;

/// The deadline of a check covering `files` files.
pub fn check_deadline(files: usize) -> Duration {
    (FILE_DEADLINE + Duration::from_secs(60) * u32::try_from(files.saturating_sub(1)).unwrap_or(u32::MAX))
        .min(MAX_CHECK_DEADLINE)
}

/// Whether the disk of the data directory has room for that much more, besides what core keeps free for
/// itself ([`Disk::lacks`]).
fn room(state: &SharedState) -> Room {
    let (space, dir) = (state.disk_space, state.data_dir.clone());
    std::sync::Arc::new(move |more| {
        // Where the space can't be told, the write itself shows whether there is any.
        let Ok((free, total)) = space(&dir) else {
            return Ok(());
        };
        let dir = dir.clone();
        if !(Disk { dir, free, total }).lacks(more) {
            return Ok(());
        }
        let text = format!(
            "the data directory's disk has {} MiB free, and this needs {} MiB, of which {} MiB stay free",
            free >> 20,
            RESERVE.saturating_add(more).div_ceil(1 << 20),
            RESERVE >> 20
        );
        Err(std::io::Error::new(std::io::ErrorKind::StorageFull, text))
    })
}

/// The most a check may take that covers `files` files and has begun now: its own work, and all of it.
struct Limits {
    own: Duration,
    ends: tokio::time::Instant,
}

/// Runs a module's `check` on `ctx` within `limits`. The time in which it downloads files or waits for its
/// slots after that isn't its own ([`Ctx::uncounted`]). It also ends when the disk runs short of room for
/// what the module writes into its scratch folder.
async fn within<T>(
    ctx: &Ctx,
    room: Room,
    limits: &Limits,
    check: impl Future<Output = Result<T, CheckError>>,
) -> Result<T, CheckError> {
    let own = tokio::time::Instant::now() + limits.own;
    let too_long = async {
        let mut by = own;
        loop {
            tokio::time::sleep_until(by.min(limits.ends)).await;
            let now = tokio::time::Instant::now();
            let left = (own + ctx.uncounted()).saturating_duration_since(now);
            if now >= limits.ends || left.is_zero() {
                return;
            }
            // Little can be left for as long as a file downloads.
            by = now + left.max(Duration::from_secs(1));
        }
    };
    let too_full = async {
        loop {
            tokio::time::sleep(ROOM_EVERY).await;
            if ctx.scratch_given() {
                let room = room.clone();
                let asked = tokio::task::spawn_blocking(move || room(ROOM_AHEAD)).await;
                if let Ok(Err(e)) = asked {
                    return e;
                }
            }
        }
    };
    tokio::select! {
        biased;
        r = check => r,
        () = too_long => Err(CheckError::Failed(anyhow!("the check timed out{}", ctx.log_end()))),
        e = too_full => Err(CheckError::Failed(anyhow!("the check stopped: {e}{}", ctx.log_end()))),
    }
}

/// What can end the jobs of a check early: its own, and the one that reads new files for their formats.
#[derive(Clone, Default)]
struct Bounds {
    superseded: CancellationToken,
    /// [`LONGEST_CHECK`] after the first job began.
    ends: std::sync::Arc<std::sync::OnceLock<tokio::time::Instant>>,
}

impl Bounds {
    fn ends(&self) -> tokio::time::Instant {
        *self
            .ends
            .get_or_init(|| tokio::time::Instant::now() + LONGEST_CHECK)
    }
}

/// Stores a cooldown that the server asked for in a check that an edit ended: it outlasts that, also a
/// restart.
async fn keep_pause(state: &SharedState, scope: &str) {
    if let Some(until) = state.feeds.paused_until(scope) {
        persist_pause(state, scope, until).await;
    }
}

/// Waits for the lane `job` of a check. `None`: `superseded` ended it, whether it ran or still waited for its
/// slots. [`super::Feeds::reload`] cancels that once the provider's source is edited, or the provider disabled
/// or deleted: what the job finds is of no use any more, and the next check waits for it.
async fn join(
    job: &mut tokio::task::JoinHandle<()>,
    superseded: &CancellationToken,
) -> Option<Result<(), tokio::task::JoinError>> {
    tokio::select! {
        biased;
        r = &mut *job => return Some(r),
        () = superseded.cancelled() => job.abort(),
    }
    #[expect(clippy::let_underscore_must_use, reason = "how it ended no longer matters")]
    let _ = job.await;
    None
}

/// `ctx` with the slots of the check's lane job.
pub(super) fn with_slot(ctx: Ctx, slot: crate::scheduler::LightSlot, module: &dyn DownloadModule) -> Ctx {
    // The first key is the module's.
    ctx.with_slot(slot.keeping(usize::from(module.keeps_slot_while_downloading())))
}

/// The feeds a check holds busy; dropping it frees the ones whose run didn't go to the heavy
/// lane (that job's guard frees those).
struct Held {
    state: SharedState,
    feeds: BTreeSet<String>,
}

impl Held {
    /// A run of `feed` went to the heavy lane: its job frees it.
    fn keep(&mut self, feed: &str) {
        self.feeds.remove(feed);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        for f in std::mem::take(&mut self.feeds) {
            self.state.feeds.release(&self.state, &f);
        }
    }
}

/// Runs one check of `provider` (the caller marked it checking) and frees it. A failed setup's
/// backoff is installed before the provider is freed, so the scheduler can't claim it in
/// between; a panic or a cancellation of this task frees it too ([`Release`]).
pub async fn run(state: SharedState, provider: String, cause: Cause) {
    let s = state.clone();
    let p = provider.clone();
    let mut release = Release::new(move || s.feeds.provider_done(&s, &p));
    match run_inner(&state, &provider, cause, &mut release).await {
        Ok(()) => {
            state.feeds.setup_ok(&provider);
            let receives_messages = state.feeds.provider_def(&provider).is_some_and(|d| {
                let module = state.config.modules.as_of_now().downloads.get(&d.module);
                module.is_some_and(|m| m.receives_sqs_messages())
            });
            if let Err(e) = store::check_ended(&state, provider.clone(), receives_messages).await {
                tracing::warn!(provider = %provider, error = %format!("{e:#}"), "cannot store that a feed provider check has ended; it is repeated after the next start");
            }
        }
        // What of it is recorded isn't known, so it stays open for a start that comes before the retry.
        Err(e) => {
            // Nothing could be recorded (the database): back off in memory, as the error backoff
            // would (feed-scheduling.md §5).
            let n = state.feeds.setup_failed(&provider);
            let due = state.clock.now() + schedule::backoff(n);
            tracing::warn!(provider = %provider, failures = n, error = %format!("{e:#}"), "feed provider check failed to run");
            state.feeds.defer(&provider, cause, due);
        }
    }
    release.now();
}

/// Frees a checking provider exactly once: when its check ends, or when the task running it
/// panics or is cancelled (#45: the provider would otherwise stay `checking` until a restart).
/// While the check's light-lane job runs, freeing waits for it: dropping its join handle doesn't
/// stop it, and the provider must not be checked twice at once.
pub(crate) struct Release {
    free: Option<Box<dyn FnOnce() + Send>>,
    /// The check's light-lane job while it runs.
    lane: Option<tokio::task::JoinHandle<()>>,
}

impl Release {
    pub(crate) fn new(free: impl FnOnce() + Send + 'static) -> Self {
        Self {
            free: Some(Box::new(free)),
            lane: None,
        }
    }

    /// The check's light-lane job is running: a cancellation frees the provider when it ends.
    pub(crate) fn lane(&mut self, job: tokio::task::JoinHandle<()>) {
        self.lane = Some(job);
    }

    /// The light-lane job ended.
    pub(crate) fn lane_done(&mut self) {
        self.lane = None;
    }

    /// The check ended: frees the provider now.
    pub(crate) fn now(mut self) {
        self.lane = None;
        if let Some(f) = self.free.take() {
            f();
        }
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        let Some(free) = self.free.take() else { return };
        let lane = self.lane.take().filter(|j| !j.is_finished());
        match (lane, tokio::runtime::Handle::try_current()) {
            (Some(job), Ok(rt)) => {
                tracing::warn!(
                    "a feed provider check ended early; the provider is freed once its download ends"
                );
                rt.spawn(async move {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort shutdown/sync wait")]
                    let _ = job.await;
                    free();
                });
            }
            // No runtime (core is stopping): nothing would run another check anyway.
            (Some(_), Err(_)) => {}
            (None, _) => {
                tracing::warn!("a feed provider check ended early; the provider is freed");
                free();
            }
        }
    }
}

/// What the stored history says about one feed before a check.
pub(crate) struct FeedBefore {
    pub st: FeedState,
    pub newest_download: Option<RunRow>,
    pub newest_blob: Option<String>,
    pub mean_unchanged_bytes: Option<f64>,
    pub source: Option<store::StoredSource>,
}

impl FeedBefore {
    /// Whether the feed holds a download of its source. An edit of the provider that leaves it at the
    /// same source clears `last` alone.
    fn has_download(&self) -> bool {
        self.st.last.is_some() || (self.newest_download.is_some() && self.st.seen_blake3.is_some())
    }

    /// The version that the source of an unchanged check still serves: `last`'s, or the newest download's when an
    /// edit of the provider cleared `last`. None for a source with older content, so that it confirms no run.
    fn still_served(&self, method: &str) -> Option<String> {
        if method == picket_git::OLDER {
            return None;
        }
        match &self.st.last {
            Some(l) => Some(l.version.clone()),
            None => self.newest_download.as_ref().and_then(|r| r.version.clone()),
        }
    }
}

pub(crate) fn load_feed_before(c: &rusqlite::Connection, f: &str, now: Timestamp) -> Result<FeedBefore> {
    let st = store::load_state(c, f)?.at(now);
    let newest_download = store::newest_download(c, f)?;
    let newest_blob = store::newest_with_blob(c, f)?.and_then(|r| r.blob);
    let since = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * 7)));
    let mean_unchanged_bytes: Option<f64> = c.query_row(
        "SELECT avg(bytes) FROM feed_checks WHERE feed_id = ?1 AND ok = 1 AND changed = 0 AND t >= ?2 AND method <> 'bootstrap'",
        rusqlite::params![f, since],
        |r| r.get(0),
    )?;
    let source = store::stored_source(c, f)?;
    Ok(FeedBefore {
        st,
        newest_download,
        newest_blob,
        mean_unchanged_bytes,
        source,
    })
}

/// Checks change times against this check's interval (feed-scheduling.md §3): an exact time
/// older than the previous successful check, or later than this check, is an interval.
pub fn checked_times(times: &[ChangeTime], prev_ok: Option<Timestamp>, now: Timestamp) -> Vec<ChangeTime> {
    let mut out = Vec::new();
    let mut interval = false;
    for t in times {
        match *t {
            ChangeTime::Exact(x) if x <= now && prev_ok.is_none_or(|p| x > p) => {
                out.push(ChangeTime::Exact(x))
            }
            ChangeTime::Exact(x) if prev_ok.is_none() && x > now => interval = true,
            ChangeTime::Exact(_) | ChangeTime::Interval { .. } => interval = true,
        }
    }
    out.truncate(1000);
    if interval && out.is_empty() {
        out.push(interval_since(prev_ok, now));
    }
    out
}

fn interval_since(prev_ok: Option<Timestamp>, now: Timestamp) -> ChangeTime {
    match prev_ok {
        Some(lo) => ChangeTime::Interval { lo, hi: now },
        None => ChangeTime::Exact(now),
    }
}

pub(crate) fn obs_of(now: Timestamp, times: &[ChangeTime]) -> Obs {
    let mut exact = Vec::new();
    let mut interval = false;
    for t in times {
        match t {
            ChangeTime::Exact(x) => exact.push(schedule::to_secs(*x)),
            ChangeTime::Interval { .. } => interval = true,
        }
    }
    Obs {
        t: schedule::to_secs(now),
        exact,
        interval,
        history: false,
    }
}

/// The last full download and its `! Expires:`, for the cron floor (feeds.md §5).
#[derive(Clone, Copy)]
struct Download {
    at: Option<Timestamp>,
    expires_s: Option<u64>,
}

impl Download {
    fn previous(b: &FeedBefore) -> Self {
        Self {
            at: b.st.last_download_at,
            expires_s: b.st.expires_s,
        }
    }

    fn floor(&self) -> Option<Timestamp> {
        schedule::expires_floor(self.at, self.expires_s)
    }
}

/// Moves a staged download into the blob store, durably and in its gzip form
/// (`blobs/<b3[0:2]>/<b3>.gz`, [`crate::blobs::store_staged`]; the caller compressed it before this
/// write), and registers it. A stored blob (a manual save) is only registered.
pub(crate) fn adopt(
    c: &rusqlite::Transaction<'_>,
    data_dir: &std::path::Path,
    file: &mut StagedFile,
    kind: &str,
    now: &str,
) -> Result<String> {
    let b3 = file.blake3().to_string();
    crate::blobs::store_staged(data_dir, file).context("move a download into the blob store")?;
    crate::blobs::register(c, &b3, kind, file.size(), now)?;
    Ok(b3)
}

/// What the light-lane job of a check returns.
enum LaneOut {
    /// The provider's pause scope is paused by a rate limit (set meanwhile): no request was
    /// made.
    Paused(Timestamp),
    /// Core is stopping, or the start couldn't be stored.
    NotBegun(Result<()>),
    Done(Box<Reading>, ReadFrom),
}

/// What a check read of one source.
struct Reading {
    /// The warm starts read: feed id → its file's change times (or why not).
    history: Vec<(String, Result<Vec<ChangeTime>, CheckError>)>,
    outcome: Result<ProviderCheck, CheckError>,
    /// What the module reported through `Ctx::listing_incomplete`.
    incomplete: Option<String>,
    /// A server cooldown the module noted through `Ctx::note_cooldown`.
    cooldown: Option<Timestamp>,
    /// [`new_history`] of the files no feed reads yet.
    new_history: HashMap<String, Vec<ChangeTime>>,
}

/// A source with what its requests need.
struct Reader {
    module: std::sync::Arc<dyn DownloadModule>,
    ctx: Ctx,
    cfg: Value,
    scope: String,
}

/// What a check asks a source for.
#[derive(Clone)]
struct Asked {
    /// Warm starts to read (feed-scheduling.md §6): each feed without one in its epoch, and its file.
    warm: Vec<(String, String)>,
    checks: Vec<FileCheck>,
    state: Option<Value>,
    select: Vec<String>,
}

impl Reader {
    async fn read(
        self,
        asked: &Asked,
        slot: crate::scheduler::LightSlot,
        room: Room,
        limits: &Limits,
    ) -> Reading {
        let Self { module, ctx, cfg, .. } = self;
        let m = module.as_ref();
        // The module's work on blocking threads hears of the check's end, however it ends.
        let _ended = ctx.cancel.clone().drop_guard();
        let ctx = with_slot(ctx, slot, m);
        let check = m.check(&ctx, &cfg, asked.state.as_ref(), &asked.checks, &asked.select);
        let mut reading = Reading {
            history: vec![],
            outcome: within(&ctx, room, limits, check).await,
            incomplete: None,
            cooldown: None,
            new_history: HashMap::new(),
        };
        // After the lists, so that what only the schedule needs holds none of them back. What isn't read in time, or
        // while the server wants a pause, is left to the next check.
        if !matches!(reading.outcome, Err(CheckError::RateLimited { .. })) {
            let (warm, files): (Vec<String>, Vec<String>) = asked.warm.iter().cloned().unzip();
            let of_checked = async {
                let read = read_history(m, &ctx, &cfg, &files).await;
                warm.into_iter().zip(read).collect()
            };
            reading.history = tokio::time::timeout_at(limits.ends, of_checked)
                .await
                .unwrap_or_default();
        }
        if let Ok(pc) = &reading.outcome {
            let asked = asked.checks.iter().map(|c| c.file.clone()).collect();
            let read = new_history(m, &ctx, &cfg, &pc.files, &asked);
            reading.new_history = tokio::time::timeout_at(limits.ends, read)
                .await
                .unwrap_or_default();
        }
        reading.incomplete = ctx.take_listing_incomplete();
        reading.cooldown = ctx.take_cooldown();
        reading
    }
}

/// The sources of one check ([`Sources`]), ready for their requests.
struct Readers {
    in_use: Reader,
    other: Option<Reader>,
}

impl Readers {
    /// Reads the source in use, and the other one where `sources` says so. What is `asked` of the two differs.
    ///
    /// Where both may have to be read, the first one that is has half of the time that is left. A server whose
    /// downloads trickle in would use all of it, at every check.
    async fn read(
        mut self,
        sources: &Sources,
        asked: [&Asked; 2],
        slot: &crate::scheduler::LightSlot,
        room: &Room,
        limits: &Limits,
    ) -> (Reading, ReadFrom) {
        let (on_backup, now) = (sources.on_backup, tokio::time::Instant::now());
        let half = now + limits.ends.saturating_duration_since(now) / 2;
        let both = self.other.is_some() && (on_backup || sources.long);
        let first_limits = Limits {
            own: limits.own,
            ends: if both { half } else { limits.ends },
        };
        let mut from = ReadFrom {
            backup: on_backup,
            ..ReadFrom::default()
        };
        if let Some(first) = self.other.take_if(|_| on_backup) {
            let first = first
                .read(asked[1], slot.clone(), room.clone(), &first_limits)
                .await;
            if source::takes_over(&first.outcome) {
                return (first, ReadFrom::default());
            }
            from.first_error = Some(source::problem(&first.outcome));
            from.first_read = first.outcome.is_ok();
            from.strangers[0] = source::stranger(&first.outcome);
        }
        let in_use = if on_backup { limits } else { &first_limits };
        let reading = self
            .in_use
            .read(asked[0], slot.clone(), room.clone(), in_use)
            .await;
        from.strangers[usize::from(on_backup)] = source::stranger(&reading.outcome);
        if let Some(backup) = self.other.filter(|_| sources.fails(&reading.outcome)) {
            let backup = backup.read(asked[1], slot.clone(), room.clone(), limits).await;
            from.strangers[1] = source::stranger(&backup.outcome);
            if source::takes_over(&backup.outcome) {
                from.backup = true;
                from.first_error = Some(source::problem(&reading.outcome));
                return (backup, from);
            }
        }
        (reading, from)
    }
}

/// Reads the change times of `files` in turn, up to a rate limit or a missing route.
async fn read_history(
    m: &dyn DownloadModule,
    ctx: &Ctx,
    cfg: &Value,
    files: &[String],
) -> Vec<Result<Vec<ChangeTime>, CheckError>> {
    let mut history = Vec::new();
    for file in files {
        let r = match tokio::time::timeout(HISTORY_DEADLINE, m.history(ctx, cfg, file)).await {
            Ok(Ok(t)) => Ok(t),
            Ok(Err(e)) => match e.downcast::<CheckError>() {
                Ok(ce) => Err(ce),
                Err(e) => Err(CheckError::Failed(e)),
            },
            Err(_) => Err(CheckError::Failed(anyhow!("reading the history timed out"))),
        };
        let stop = matches!(
            r,
            Err(CheckError::RateLimited { .. } | CheckError::RouteUnavailable(_))
        );
        history.push(r);
        if stop {
            break;
        }
    }
    history
}

/// The warm starts (feed-scheduling.md §6) of the downloads among `outcomes` that no feed asked for,
/// up to [`WARM_PER_CHECK`]: a feed added for one isn't checked again at once, so its history is
/// read with the file. One that can't be read is left to the feed's next check.
async fn new_history(
    m: &dyn DownloadModule,
    ctx: &Ctx,
    cfg: &Value,
    outcomes: &[(String, Result<CheckOutcome, CheckError>)],
    asked: &BTreeSet<String>,
) -> HashMap<String, Vec<ChangeTime>> {
    let files: Vec<String> = outcomes
        .iter()
        .filter(|(f, r)| matches!(r, Ok(CheckOutcome::Changed { .. })) && !asked.contains(f))
        .map(|(f, _)| f.clone())
        .take(WARM_PER_CHECK)
        .collect();
    let history = read_history(m, ctx, cfg, &files).await;
    files
        .into_iter()
        .zip(history)
        .filter_map(|(f, r)| Some((f, r.ok()?)))
        .collect()
}

/// One feed's part of a check: what every per-feed step needs.
struct FeedCtx<'a> {
    state: &'a SharedState,
    pdef: &'a FeedProviderDef,
    def: &'a FeedDef,
    before: &'a FeedBefore,
    source_gen: Option<i64>,
    provider_check_id: Option<i64>,
    /// How many checks in a row before this one failed for the whole provider.
    provider_failures: u32,
    now: Timestamp,
    duration_ms: u64,
}

impl FeedCtx<'_> {
    fn feed(&self) -> &str {
        &self.def.id
    }

    /// What the staleness judge needs after a successful check (feed-scheduling.md §8).
    fn stale_input(&self, tr: &Trained) -> stale::Input {
        stale::Input {
            feed: self.def.id.clone(),
            name: self.def.name.clone(),
            provider: Some(self.pdef.id.clone()),
            modules: self.state.config.modules.clone(),
            now: self.now,
            change: tr.frozen.clone(),
            pattern: tr.pattern.clone(),
            days: self.state.settings().alerts.feed_stale_days,
            wrong_after: self.state.clock.wrong_after(),
            just_stepped: self.state.clock.just_stepped(),
        }
    }

    /// Trains the feed's learner with a successful check's outcome and returns its ask, the
    /// predicted rate and, when it recorded a change, the staleness reference to freeze (feed-scheduling.md §4, §5, §8).
    ///
    /// The training happens on a copy of the learner ([`Trained::learner`]): the transaction
    /// storing the check puts it in place ([`super::Feeds::install_learner`]) only once it commits
    /// with the feed's source still current (feed-scheduling.md §4: failed or voided checks never
    /// train the model).
    fn train(&self, failures: u32, train: Option<&Obs>, download: Download) -> Trained {
        let mut frozen = None;
        let mut l = self.state.feeds.learner(self.feed()).unwrap_or_default();
        if let Some(o) = train {
            l.observe(o, true);
            if !o.exact.is_empty() || o.interval {
                frozen = l.last_change.map(|t| (l.frozen(), t, l.describe(o.t)));
            }
        }
        let predicted = Some(l.rate(schedule::to_secs(self.now)));
        let fresh = schedule::feed_ask(&schedule::Inputs {
            now: self.now,
            schedule: &self.pdef.trigger,
            last_check: Some(self.now),
            failures,
            expires_s: download.expires_s,
            last_download: download.at,
            learner: Some(&l),
            cost_factor: schedule::cost_factor(self.before.mean_unchanged_bytes),
        });
        // Spaced from the feed's own last check (feed-scheduling.md §5 "Spacing").
        let ask = match train {
            Some(o) => schedule::ask_after_check(
                fresh,
                self.now,
                self.before.st.next_ask_at,
                self.before.st.failures > 0,
                !o.exact.is_empty() || o.interval,
            ),
            None => fresh,
        };
        Trained {
            ask,
            predicted,
            frozen,
            pattern: Some(l.describe(schedule::to_secs(self.now))),
            learner: train.is_some().then_some(l),
        }
    }
}

/// What training the model gave.
struct Trained {
    ask: Option<Timestamp>,
    predicted: Option<f64>,
    /// `(model, change time, pattern)` to freeze when the check recorded a change.
    frozen: Option<(schedule::learner::Frozen, f64, String)>,
    pattern: Option<String>,
    /// The trained copy, to put in place once the check is stored (none when nothing trained).
    learner: Option<super::Learner>,
}

async fn run_inner(state: &SharedState, provider: &str, cause: Cause, release: &mut Release) -> Result<()> {
    let bounds = Bounds::default();
    let (pdef, generations) = state
        .feeds
        .with(|i| {
            let p = i.providers.get_mut(provider)?;
            let def = p.def.clone()?;
            // An edit after this one is no longer in `def`.
            p.running = Some(bounds.superseded.clone());
            Some((def, p.generations))
        })
        .flatten()
        .ok_or_else(|| anyhow!("no feed provider {provider:?}"))?;
    if !pdef.enabled {
        return Ok(());
    }
    let modules = state.config.modules.as_of_now();
    let module = modules
        .downloads
        .runnable(&pdef.module)
        .ok_or_else(|| anyhow!("{:?} is not a download module", pdef.module))?;
    let Ok(module) = module else {
        // Its plugin went after this check was started: nothing is recorded, and what asked for the
        // check stays.
        state.feeds.want_now(provider, cause);
        return Ok(());
    };
    // Before the time it vouches for.
    let (last_step, wrong_after) = (state.clock.last_step().0, state.clock.wrong_after());
    let now = state.clock.now();
    // A feed whose `! Expires:` floor ends moments from now is covered too: the provider's next
    // cron time, when it would be checked otherwise, is a whole period away.
    let floors_from = match &pdef.trigger {
        Trigger::Cron { jitter, .. } => Some(picket_api::time::saturating_add(
            now,
            schedule::cron_slack(*jitter),
        )),
        _ => None,
    };
    let mut candidates = state.feeds.provider_feeds(provider);
    candidates.retain(|f| f.enabled);
    let enabled: BTreeSet<String> = candidates.iter().map(|f| f.id.clone()).collect();
    // The feeds this check covers (step 1).
    let mut candidates: Vec<FeedDef> = candidates
        .into_iter()
        // "Check now" bypasses the trigger, a cron feed's `! Expires:` floor included.
        .filter(|f| {
            cause == Cause::CheckNow
                || floors_from.is_none_or(|t| state.feeds.floor(&f.id).is_none_or(|fl| fl <= t))
        })
        .collect();
    // A first check that starts within `min_interval` of the provider's last check (the new feeds
    // a listing just added, a feed created again once its purge is done) is for the feeds whose
    // own last check is older: the others were just checked and keep their `min_interval`
    // (#135).
    let min = jiff::SignedDuration::from_secs(crate::util::sat_i64(pdef.trigger.min_interval().as_secs()));
    // A check later than now was dated by a clock that was ahead.
    let within_min = |t: Timestamp| t <= now && picket_api::time::saturating_add(t, min) > now;
    let covers = candidates.len();
    if state.feeds.last_check(provider).is_some_and(within_min) {
        let fids: Vec<String> = candidates.iter().map(|f| f.id.clone()).collect();
        let lasts = state
            .db
            .read(move |c| {
                let mut st = c.prepare("SELECT last_check_at FROM feed_state WHERE feed_id = ?1")?;
                let mut out = HashMap::new();
                for f in fids {
                    let t: Option<String> = rusqlite::OptionalExtension::optional(
                        st.query_row([&f], |r| r.get::<_, Option<String>>(0)),
                    )?
                    .flatten();
                    out.insert(f, t.as_deref().and_then(crate::util::parse_ts));
                }
                Ok::<_, anyhow::Error>(out)
            })
            .await?;
        candidates.retain(|f| !lasts.get(&f.id).copied().flatten().is_some_and(within_min));
    }
    // A nudge is still owed to those.
    let just_checked = candidates.len() < covers;
    let ids: Vec<String> = candidates.iter().map(|f| f.id.clone()).collect();
    let taken: BTreeSet<String> = state.feeds.acquire_many(&ids).into_iter().collect();
    // Busy feeds (a run staged or waiting): left out, with no check recorded, until their run is
    // stored; the provider owes them this check.
    let left_out: Vec<String> = ids.iter().filter(|id| !taken.contains(*id)).cloned().collect();
    let mut held = Held {
        state: state.clone(),
        feeds: taken.clone(),
    };
    let mut feeds: Vec<FeedDef> = candidates.into_iter().filter(|f| taken.contains(&f.id)).collect();
    tracing::debug!(provider = %provider, cause = cause.as_str(), feeds = feeds.len(), "feed provider check");
    // What the stored history says, with the source generations and pending SQS payload snapshot
    // this check observes for.
    let receives_sqs_messages = module.receives_sqs_messages();
    let can_list = module.can_list(&pdef.config);
    let (full, pstate, stored, befores, sqs_delivery, formats) = {
        let (p, fids) = (
            provider.to_string(),
            feeds.iter().map(|f| f.id.clone()).collect::<Vec<_>>(),
        );
        state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                store::correct_provider_times(&tx, &p, now)?;
                let pstate = store::load_provider_state(&tx, &p)?.at(now);
                let stored = store::stored_provider(&tx, &p)?;
                let mut befores = HashMap::new();
                for f in &fids {
                    // An epoch that began while the clock was ahead: nothing would be learned before its date.
                    tx.execute(
                        "UPDATE feed_state SET epoch_at = ?2 WHERE feed_id = ?1 AND epoch_at > ?3",
                        rusqlite::params![f, crate::util::ts(&last_step), crate::util::ts(&wrong_after)],
                    )?;
                    let mut before = load_feed_before(&tx, f, now)?;
                    if before.st.held_since.is_some_and(|t| t > wrong_after) {
                        // Dated by a clock that was ahead: `confirm_after` counts from now.
                        before.st.held_since = Some(now);
                        store::set_held_since(&tx, f, Some(now))?;
                    }
                    befores.insert(f.clone(), before);
                }
                // Messages alone may leave files out that they don't name. So while a file is still to be read
                // in full, as the last full check missed it or its run was lost, this check is a full one; it
                // serves the messages too. Once only for a run that is lost each time: it would hold up the others.
                let outstanding = pstate.full_check_outstanding();
                let run_lost = befores.values().any(|b| b.st.run_owed == 1);
                let cause = match outstanding.or(run_lost.then_some(Cause::Trigger)) {
                    Some(full) if receives_sqs_messages && cause == Cause::Sqs => full,
                    _ => cause,
                };
                let sqs_delivery =
                    if receives_sqs_messages && cause == Cause::Sqs && pstate.last_ok_at.is_some() {
                        super::sqs::load_pending_delivery(&tx, &p, pstate.nudge_seq, pstate.sqs_overflow_seq)?
                    } else {
                        None
                    };
                let formats = if can_list {
                    store::load_provider_file_formats(&tx, &p)?
                } else {
                    HashMap::new()
                };
                store::ensure_provider_state(&tx, &p)?;
                tx.commit()?;
                Ok::<_, anyhow::Error>((cause, pstate, stored, befores, sqs_delivery, formats))
            })
            .await?
    };
    let seen_nudge_seq = pstate.nudge_seq;
    let for_message = cause == Cause::Sqs;
    let cause = full;
    let outstanding = pstate.full_check_outstanding();
    let left_out = state.feeds.still_owed(
        provider,
        &taken,
        left_out,
        pstate.nudged_at.map(|_| seen_nudge_seq),
    );
    // The stored provider must be the one `pdef` names, read with its generation: an edit or a
    // deletion committed after the runtime loaded `pdef` voids the check; the reload that
    // follows runs what comes next.
    let (provider_gen, list_gen) = match &stored {
        Some(sp) if sp.source_gen == generations.source && sp.is(&pdef) => (sp.source_gen, sp.list_gen),
        _ => {
            void(state, provider);
            return Ok(());
        }
    };
    // Each feed's stored source must be the one the runtime loaded.
    feeds.retain(|f| {
        befores
            .get(&f.id)
            .and_then(|b| b.source.as_ref())
            .is_some_and(|s| s.provider == f.provider && s.file == f.file)
    });
    let whole = feeds.len() == enabled.len();
    let sources = Sources::of(&modules.downloads, &pdef, module, &pstate, cause, now, whole);
    let Source { def: pdef, module } = sources.in_use.clone();
    let started = tokio::time::Instant::now();
    let provider_store = super::provider_store::DbStore::bound(
        state,
        super::provider_store::Bound {
            provider: provider.to_owned(),
            creation_gen: generations.route.creation_gen,
            source_gen: provider_gen,
        },
    );
    let ready = async |s: &Source, sqs_delivery: Option<_>| {
        let scope = s.module.pause_scope(&s.def.config);
        let (store, route) = (provider_store.clone(), generations.route);
        let (mut ctx, cfg, redactor) = prepare(
            state,
            &s.def,
            pstate.last_ok_at,
            route,
            store,
            Some(scope.clone()),
        )
        .await?;
        if let Some(delivery) = sqs_delivery {
            ctx = ctx.with_sqs(delivery);
        }
        if can_list {
            ctx = ctx.with_new_files(new_files(state, &s.def, s.module.clone(), formats.clone()));
        }
        let module = s.module.clone();
        anyhow::Ok((
            Reader {
                module,
                ctx,
                cfg,
                scope,
            },
            redactor,
        ))
    };
    let (reader, redactor) = match ready(&sources.in_use, sqs_delivery).await {
        Ok(ready) => ready,
        Err(e) => {
            // A failure before the module is called (the resolver's client, the secrets) is a
            // failed check like any other.
            let e = CheckError::Failed(e);
            let outcome: Result<ProviderCheck, CheckError> = Err(e);
            return finish(
                state,
                &pdef,
                &feeds,
                &befores,
                &mut held,
                Finish {
                    modules,
                    module,
                    cause,
                    now,
                    enabled,
                    provider_gen,
                    list_gen,
                    left_out,
                    just_checked,
                    seen_nudge_seq,
                    for_message,
                    outstanding,
                    duration_ms: picket_api::duration::as_millis_u64(started.elapsed()),
                    outcome,
                    unread: None,
                    incomplete: None,
                    cooldown: None,
                    new_history: HashMap::new(),
                    bounds,
                    from: ReadFrom {
                        backup: sources.on_backup,
                        ..ReadFrom::default()
                    },
                },
            )
            .await;
        }
    };
    // One that can't be asked now isn't.
    let (other, other_redactor) = match &sources.other {
        Some(s) => ready(s, None).await.ok().unzip(),
        None => (None, None),
    };
    let mut checks: Vec<FileCheck> = feeds
        .iter()
        .map(|f| FileCheck {
            file: f.file.clone().unwrap_or_default(),
            last: befores.get(&f.id).and_then(|b| b.st.last.clone()),
        })
        .collect();
    // A new provider's one file, when its format is still to be detected: this check asks for it
    // before any feed reads it, so the feed it adds takes the same download.
    let unread = (pstate.state.is_none() && state.feeds.provider_feeds(provider).is_empty())
        .then(|| super::select::undetected_fixed_file(&pdef, module.as_ref()))
        .flatten();
    checks.extend(unread.iter().map(|file| FileCheck {
        file: file.clone(),
        last: None,
    }));
    // Warm starts to read (feed-scheduling.md §6): feeds without one in their epoch.
    let warm: Vec<(String, String)> = feeds
        .iter()
        .filter(|f| befores.get(&f.id).is_some_and(|b| b.st.warm_started_at.is_none()))
        .take(WARM_PER_CHECK)
        .map(|f| (f.id.clone(), f.file.clone().unwrap_or_default()))
        .collect();
    let key = format!("feed:{}", pdef.module);
    let s2 = state.clone();
    let p2 = provider.to_owned();
    let own = check_deadline(checks.len());
    let room_left = room(state);
    let of_check = bounds.clone();
    let scopes: Vec<String> = [Some(&reader), other.as_ref()]
        .into_iter()
        .flatten()
        .map(|r| r.scope.clone())
        .collect();
    let asked = Asked {
        warm,
        checks,
        state: pstate.state.clone(),
        select: pdef.select(),
    };
    // The source that isn't in use is compared with the newest download, also after an edit that cleared `last`.
    let mut asked_other = asked.clone();
    for (f, check) in feeds.iter().zip(&mut asked_other.checks) {
        let newest = || {
            befores
                .get(&f.id)
                .filter(|b| b.has_download())?
                .newest_download
                .as_ref()
        };
        if check.last.is_none() {
            check.last = newest().and_then(|r| {
                Some(LastRun {
                    updated_at: crate::util::parse_ts(r.updated_at.as_deref()?)?,
                    version: r.version.clone()?,
                    state: Value::Null,
                })
            });
        }
    }
    let choice = sources.clone();
    let job = move |slot: crate::scheduler::LightSlot| async move {
        let limits = Limits {
            own,
            ends: of_check.ends(),
        };
        // A rate limit that started while this check waited: no request (providers.md §2).
        if let Some(u) = s2.feeds.paused_until(&reader.scope) {
            return LaneOut::Paused(u);
        }
        let other = other.filter(|r| s2.feeds.paused_until(&r.scope).is_none());
        // Not before: a check that waits for its slot can't be what ends core.
        match store::check_begins(&s2, p2, cause, list_gen).await {
            Ok(true) => {}
            Ok(false) => return LaneOut::NotBegun(Ok(())),
            Err(e) => return LaneOut::NotBegun(Err(e)),
        }
        let (reading, from) = Readers {
            in_use: reader,
            other,
        }
        .read(&choice, [&asked, &asked_other], &slot, &room_left, &limits)
        .await;
        LaneOut::Done(Box::new(reading), from)
    };
    let keys = [key.as_str(), crate::modules::download::FEED_SHARE_KEY];
    // The job's output goes through a channel, so `release` can hold its handle: a cancelled
    // check frees the provider only once the job ends.
    let (out_tx, out_rx) = tokio::sync::oneshot::channel();
    let job = move |slot: crate::scheduler::LightSlot| async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = out_tx.send(job(slot).await);
    };
    let claim = state
        .feeds
        .claims
        .claim(provider.to_owned(), crate::scheduler::LightLane::CAP);
    let Some(h) = claim
        .ok()
        .and_then(|claim| claim.spawn(&state.scheduler.light, &keys, job))
    else {
        // The light lane is full: try again in a minute, nothing recorded; the retry holds
        // through the check's end (#45).
        state
            .feeds
            .defer(provider, cause, now + jiff::SignedDuration::from_mins(1));
        return Ok(());
    };
    release.lane(h);
    let joined = match release.lane.as_mut() {
        Some(h) => join(h, &bounds.superseded).await,
        None => Some(Ok(())),
    };
    release.lane_done();
    let Some(joined) = joined else {
        tracing::info!(provider = %provider, "the feed provider was edited, disabled or deleted during the check; the check ended");
        for scope in &scopes {
            keep_pause(state, scope).await;
        }
        return Ok(());
    };
    let h = async move {
        match joined {
            Ok(()) => out_rx
                .await
                .map_err(|_| "the check's job ended without an outcome".to_string()),
            Err(e) => Err(e.to_string()),
        }
    };
    // The config's secrets, then the provider's own ones the check read or wrote.
    let own = provider_store.redactor();
    let redact_text = |t: &str| {
        let t = own.redact(&redactor.redact(t));
        other_redactor
            .as_ref()
            .map_or_else(|| t.clone(), |r| r.redact(&t))
    };
    let redact = |e: CheckError| match e {
        CheckError::Failed(err) => CheckError::Failed(anyhow!(redact_text(&format!("{err:#}")))),
        other => other,
    };
    let (reading, mut from) = match h.await {
        Ok(LaneOut::Paused(u)) => {
            state.feeds.defer(provider, cause, u);
            return Ok(());
        }
        Ok(LaneOut::NotBegun(r)) => return r,
        Ok(LaneOut::Done(reading, from)) => {
            for scope in scopes.iter().skip(1) {
                keep_pause(state, scope).await;
            }
            (*reading, from)
        }
        Err(e) => {
            let reading = Reading {
                history: vec![],
                outcome: Err(CheckError::Failed(anyhow!("the check panicked: {e}"))),
                incomplete: None,
                cooldown: None,
                new_history: HashMap::new(),
            };
            let from = ReadFrom {
                backup: sources.on_backup,
                ..ReadFrom::default()
            };
            (reading, from)
        }
    };
    let outcome = reading.outcome.map_err(redact).map(|mut pc| {
        pc.files = std::mem::take(&mut pc.files)
            .into_iter()
            .map(|(f, r)| (f, r.map_err(redact)))
            .collect();
        pc
    });
    from.first_error = from
        .first_error
        .map(|e| crate::util::sanitize_for_message(&redact_text(&e), MAX_ERROR));
    let Source { def: pdef, module } = match sources.other {
        Some(other) if from.backup != sources.on_backup => other,
        _ => sources.in_use,
    };
    // A check that a stop of core cuts off didn't fail: nothing of it is recorded, and it starts again with core.
    if state.shutdown.is_cancelled() {
        return Ok(());
    }
    // Warm starts first, so the first check's outcome trains a warm model.
    for (feed, r) in reading.history {
        let Some(def) = feeds.iter().find(|f| f.id == feed) else {
            continue;
        };
        let Some(b) = befores.get(&feed) else { continue };
        let sgen = b.source.as_ref().and_then(|s| s.source_gen);
        // Of a feed that was checked before its history could be read, the changes since then are recorded already.
        let began = match b.st.last_ok_at {
            Some(_) => epoch_began(state, &feed).await?,
            None => None,
        };
        match r.map_err(redact) {
            Ok(times) => warm_start(state, &pdef, def, sgen, now, began, &times).await,
            Err(CheckError::RateLimited { .. } | CheckError::RouteUnavailable(_)) => {}
            Err(e) => {
                tracing::info!(feed = %feed, error = %e, "no warm start: the history can't be read");
                warm_start(state, &pdef, def, sgen, now, began, &[]).await;
            }
        }
    }
    finish(
        state,
        &pdef,
        &feeds,
        &befores,
        &mut held,
        Finish {
            modules,
            module,
            cause,
            now,
            enabled,
            provider_gen,
            list_gen,
            left_out,
            just_checked,
            seen_nudge_seq,
            for_message,
            outstanding,
            duration_ms: picket_api::duration::as_millis_u64(started.elapsed()),
            outcome,
            unread,
            incomplete: reading.incomplete.map(|i| redact_text(&i)),
            cooldown: reading.cooldown,
            new_history: reading.new_history,
            bounds,
            from,
        },
    )
    .await
}

/// The files without a feed that a check of `pdef` takes along ([`Ctx::new_files`]): the selected
/// ones whose format is given, known or never looked for, as many as there is room for feeds. One
/// that showed no format waits for its retry, so that it can't take a new file's place.
fn new_files(
    state: &SharedState,
    pdef: &FeedProviderDef,
    module: std::sync::Arc<dyn DownloadModule>,
    formats: HashMap<String, store::ProviderFileFormat>,
) -> NewFiles {
    let have: BTreeSet<String> = state
        .feeds
        .provider_feeds(&pdef.id)
        .into_iter()
        .filter_map(|f| f.file)
        .collect();
    let most = (state.settings().feeds.max_per_provider as usize).saturating_sub(have.len());
    let pdef = pdef.clone();
    let wanted = move |file: &str| {
        !have.contains(file)
            && super::select::selects(&pdef, module.as_ref(), file).is_some_and(|template| {
                super::select::has_format(template.as_ref())
                    || !formats.contains_key(file)
                    || super::select::resolved_file_format(&formats, file).is_some()
            })
    };
    NewFiles {
        wanted: std::sync::Arc::new(wanted),
        most,
    }
}

/// Takes the outcome of `file`, which no feed reads yet, out of a check that asked for no other.
/// Without the file or a listing the check found nothing: it failed as a whole.
fn take_unread(mut pc: ProviderCheck, file: &str) -> Result<(ProviderCheck, Option<Fetched>), CheckError> {
    let found = pc.files.iter().position(|(f, _)| f == file);
    match found.map(|i| pc.files.swap_remove(i)) {
        Some((_, Err(e))) if pc.listing.is_none() => Err(e),
        Some((file, Ok(outcome))) => {
            let fetched = Fetched {
                file,
                outcome,
                history: None,
            };
            Ok((pc, Some(fetched)))
        }
        _ => Ok((pc, None)),
    }
}

/// A file a check downloaded before any feed read it.
struct Fetched {
    file: String,
    outcome: CheckOutcome,
    /// Its warm start, if it was read ([`new_history`]).
    history: Option<Vec<ChangeTime>>,
}

/// What [`finish`] stores.
struct Finish {
    /// Those the check began with, whatever the registry has by now, and the provider's.
    modules: crate::modules::Catalogues,
    module: std::sync::Arc<dyn DownloadModule>,
    cause: Cause,
    now: Timestamp,
    /// The feeds that were on when the check began.
    enabled: BTreeSet<String>,
    provider_gen: Option<i64>,
    /// The selection generation the check listed for.
    list_gen: Option<i64>,
    /// Busy feeds the check left out and owes another.
    left_out: Vec<String>,
    /// It left out feeds that were checked within `min_interval`.
    just_checked: bool,
    /// `feed_provider_state.nudge_seq` snapshotted when the check began.
    seen_nudge_seq: i64,
    /// The check was asked for by a message.
    for_message: bool,
    /// The full check that was still to come when it began.
    outstanding: Option<Cause>,
    duration_ms: u64,
    outcome: Result<ProviderCheck, CheckError>,
    /// The file the check asked for that no feed reads yet.
    unread: Option<String>,
    incomplete: Option<String>,
    /// A server cooldown the module noted ([`Ctx::note_cooldown`]).
    cooldown: Option<Timestamp>,
    new_history: HashMap<String, Vec<ChangeTime>>,
    bounds: Bounds,
    from: ReadFrom,
}

/// Stores a check's outcome: the provider's record, state, listing and alerts, then each feed's.
async fn finish(
    state: &SharedState,
    pdef: &FeedProviderDef,
    feeds: &[FeedDef],
    befores: &HashMap<String, FeedBefore>,
    held: &mut Held,
    fin: Finish,
) -> Result<()> {
    let Finish {
        modules,
        module,
        cause,
        now,
        enabled,
        provider_gen,
        list_gen,
        left_out,
        just_checked,
        seen_nudge_seq,
        for_message,
        outstanding,
        duration_ms,
        outcome,
        unread,
        incomplete,
        cooldown,
        mut new_history,
        bounds,
        from,
    } = fin;
    let (outcome, fetched) = match unread {
        Some(file) => match outcome.and_then(|pc| take_unread(pc, &file)) {
            Ok((pc, fetched)) => (Ok(pc), fetched),
            Err(e) => {
                // Stored as a failed probe, so the source isn't asked again at once for the format.
                if !matches!(
                    e,
                    CheckError::RateLimited { .. } | CheckError::RouteUnavailable(_)
                ) {
                    let over_limit = matches!(e, CheckError::OverDownloadLimit(_));
                    let probe = FileFormatProbe::failed(&file, &e.to_string(), over_limit);
                    store_probes(state, pdef, vec![probe], provider_gen).await?;
                }
                (Err(e), None)
            }
        },
        None => (outcome, None),
    };
    let mut fetched: Vec<Fetched> = fetched.into_iter().collect();
    let mut gens = Gens {
        modules,
        module,
        forget_listing: false,
        state_after_edit: None,
        enabled,
        provider_gen,
        list_gen,
        left_out,
        just_checked,
        seen_nudge_seq,
        for_message,
        outstanding,
        cooldown,
        bounds,
        from,
    };
    // Per-file results, in the order of `feeds`.
    let (pstate_new, listing, results): (
        Option<Value>,
        Option<Listing>,
        Vec<Result<CheckOutcome, CheckError>>,
    ) = match outcome {
        Err(CheckError::RouteUnavailable(why)) => {
            tracing::info!(
                provider = %pdef.id,
                reason = %why,
                "feed provider check skipped: route unavailable"
            );
            state
                .feeds
                .set_route_waiting(&pdef.id, Some(cause), now + jiff::SignedDuration::from_secs(30));
            return Ok(());
        }
        Err(e) => {
            let msg = e.to_string();
            let rl = match &e {
                CheckError::RateLimited { until } => Some(*until),
                _ => None,
            };
            let results = feeds
                .iter()
                .map(|_| {
                    Err(match &e {
                        CheckError::RateLimited { until } => CheckError::RateLimited { until: *until },
                        CheckError::OverDownloadLimit(over) => CheckError::OverDownloadLimit(*over),
                        _ => CheckError::Failed(anyhow!("{msg}")),
                    })
                })
                .collect();
            let whole = WholeFailure {
                msg,
                rate_limited: rl,
                over_limit: matches!(e, CheckError::OverDownloadLimit(_)),
            };
            return finish_feeds(
                state,
                pdef,
                feeds,
                befores,
                held,
                cause,
                now,
                gens,
                duration_ms,
                None,
                None,
                results,
                Vec::new(),
                Some(whole),
                incomplete,
            )
            .await;
        }
        Ok(pc) => {
            if !pc.files.is_empty()
                && pc
                    .files
                    .iter()
                    .all(|(_, r)| matches!(r, Err(CheckError::RouteUnavailable(_))))
            {
                let why = pc
                    .files
                    .iter()
                    .find_map(|(_, r)| match r {
                        Err(CheckError::RouteUnavailable(w)) => Some(w.as_str()),
                        _ => None,
                    })
                    .unwrap_or("route unavailable");
                tracing::info!(
                    provider = %pdef.id,
                    reason = %why,
                    "feed provider check skipped: route unavailable"
                );
                state.feeds.set_route_waiting(
                    &pdef.id,
                    Some(cause),
                    now + jiff::SignedDuration::from_secs(30),
                );
                return Ok(());
            }
            let mut by_file: HashMap<String, Result<CheckOutcome, CheckError>> = HashMap::new();
            for (f, r) in pc.files {
                // A second result for a file is ignored.
                by_file.entry(f).or_insert(r);
            }
            let results = feeds
                .iter()
                .map(|f| match by_file.remove(f.file.as_deref().unwrap_or_default()) {
                    None => Err(CheckError::Failed(anyhow!(
                        "the module gave no result for this file"
                    ))),
                    // Nothing to keep: its feed would stay empty, or keep another source's list, without
                    // a word.
                    Some(Ok(CheckOutcome::Unchanged { .. }))
                        if befores.get(&f.id).is_some_and(|b| !b.has_download()) =>
                    {
                        Err(CheckError::NothingDownloaded)
                    }
                    Some(r) => r,
                })
                .collect();
            fetched.extend(by_file.into_iter().filter_map(|(file, r)| {
                let outcome = r.ok().filter(|o| matches!(o, CheckOutcome::Changed { .. }))?;
                let history = new_history.remove(&file);
                Some(Fetched {
                    file,
                    outcome,
                    history,
                })
            }));
            // No file name is blank: a listing's blank path is no file (it is neither stored
            // nor selected).
            let listing = pc.listing.map(|mut l| {
                l.files.retain(|f| !f.trim().is_empty());
                l
            });
            gens.forget_listing = pc.forget_listing;
            gens.state_after_edit = pc.state_after_edit;
            (Some(pc.state), listing, results)
        }
    };
    finish_feeds(
        state,
        pdef,
        feeds,
        befores,
        held,
        cause,
        now,
        gens,
        duration_ms,
        pstate_new,
        listing,
        results,
        fetched,
        None,
        incomplete,
    )
    .await
}

/// What a check read of its provider, for the transactions that store it.
struct Gens {
    modules: crate::modules::Catalogues,
    module: std::sync::Arc<dyn DownloadModule>,
    /// [`ProviderCheck::forget_listing`] and [`ProviderCheck::state_after_edit`].
    forget_listing: bool,
    state_after_edit: Option<Value>,
    enabled: BTreeSet<String>,
    provider_gen: Option<i64>,
    list_gen: Option<i64>,
    left_out: Vec<String>,
    just_checked: bool,
    seen_nudge_seq: i64,
    /// The check was asked for by a message.
    for_message: bool,
    /// The full check that was still to come when it began.
    outstanding: Option<Cause>,
    /// A server cooldown the module met on a request whose check it kept
    /// ([`Ctx::note_cooldown`]): it pauses the scope like a `RateLimited` result.
    cooldown: Option<Timestamp>,
    bounds: Bounds,
    from: ReadFrom,
}

/// A check that failed as a whole.
struct WholeFailure {
    msg: String,
    rate_limited: Option<Timestamp>,
    /// The file it asked for is over the download limit.
    over_limit: bool,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the end of a provider check: the check's state and every result it stores"
)]
async fn finish_feeds(
    state: &SharedState,
    pdef: &FeedProviderDef,
    feeds: &[FeedDef],
    befores: &HashMap<String, FeedBefore>,
    held: &mut Held,
    cause: Cause,
    now: Timestamp,
    gens: Gens,
    duration_ms: u64,
    pstate_new: Option<Value>,
    listing: Option<Listing>,
    results: Vec<Result<CheckOutcome, CheckError>>,
    mut fetched: Vec<Fetched>,
    whole: Option<WholeFailure>,
    incomplete: Option<String>,
) -> Result<()> {
    let provider = pdef.id.clone();
    let now_done = state.clock.now();
    let Gens {
        modules,
        module,
        forget_listing,
        state_after_edit,
        mut enabled,
        provider_gen,
        list_gen,
        left_out,
        just_checked,
        seen_nudge_seq,
        for_message,
        outstanding,
        cooldown,
        bounds,
        from,
    } = gens;
    let keep_nudges = just_checked || !left_out.is_empty();
    let any_route_skipped = results
        .iter()
        .any(|r| matches!(r, Err(CheckError::RouteUnavailable(_))));
    let any_file_failed = results
        .iter()
        .any(|r| matches!(r, Err(e) if !matches!(e, CheckError::Missing | CheckError::NothingDownloaded)));
    let mut check_had_failure = whole.is_some() || any_file_failed || incomplete.is_some();
    let all_failed = whole.is_some()
        || (!results.is_empty()
            && results
                .iter()
                .all(|r| matches!(r, Err(e) if !matches!(e, CheckError::RouteUnavailable(_) | CheckError::NothingDownloaded))));
    // A rate limit or server cooldown anywhere pauses the provider's scope (providers.md §2):
    // the latest deadline, kept whole however long past an hour, held to `MAX_COOLDOWN` from now
    // (not from the check's start, which would cut a long cooldown received later short).
    let scope = module.pause_scope(&pdef.config);
    let max = picket_api::time::saturating_add(now_done, crate::modules::download::dates::MAX_COOLDOWN);
    let pause = whole
        .as_ref()
        .and_then(|w| w.rate_limited)
        .into_iter()
        .chain(results.iter().filter_map(|r| match r {
            Err(CheckError::RateLimited { until }) => Some(*until),
            _ => None,
        }))
        .chain(cooldown)
        .max()
        .map(|u| u.min(max).max(now));
    if let Some(u) = pause {
        state.feeds.set_pause(&scope, u);
    }
    let all_rate_limited = !results.is_empty()
        && results
            .iter()
            .all(|r| matches!(r, Err(CheckError::RateLimited { .. })));
    let error_text = match (&whole, all_failed, pause) {
        // The pause's own deadline, in the form the provider's activity reads (`super::activity`).
        (_, true, Some(until)) if all_rate_limited => Some(CheckError::RateLimited { until }.to_string()),
        (Some(w), ..) => Some(crate::util::sanitize_for_message(&w.msg, MAX_ERROR)),
        (None, true, _) => results
            .iter()
            .filter_map(|r| r.as_ref().err())
            // The provider's alert is for a failure other than the limit, which each feed's names.
            .min_by_key(|e| matches!(e, CheckError::OverDownloadLimit(_)))
            .map(|e| crate::util::sanitize_for_message(&format!("every file failed: {e}"), MAX_ERROR)),
        _ => None,
    };
    let down_error = error_text.clone();
    // The same head says nothing of whose the source is now.
    let new = |o: &CheckOutcome| !matches!(o, CheckOutcome::Unchanged { method, .. } if *method == "ls-refs");
    let read = listing.is_some() || results.iter().flatten().any(new);
    // 1. The provider's record, state, listing and alerts.
    // A file over the download limit doesn't shrink by trying again, so its alert doesn't wait:
    // each feed's own (`on_failure`), or the provider's while it has no feed to raise one for.
    let over_limit = match &whole {
        Some(w) => w.over_limit,
        None => {
            !results.is_empty()
                && results
                    .iter()
                    .all(|r| matches!(r, Err(CheckError::OverDownloadLimit(_))))
        }
    };
    let has_feed = state.feeds.provider_feeds(&provider).iter().any(|f| f.enabled);
    let over_limit_no_feed = over_limit && !has_feed;
    let feeds_over_limit = over_limit && has_feed;
    let threshold = if over_limit_no_feed {
        Duration::ZERO
    } else {
        state
            .settings()
            .alerts
            .threshold(crate::alerts::delayed::FEED_PROVIDER_DOWN)
    };
    let has_globs = pdef.has_globs();
    let receives_sqs_messages = module.receives_sqs_messages();
    let retain_listing = !forget_listing;
    let singleton = module.fixed_file_for(&pdef.config);
    // Auto-probe newly matched files (or retry-due ones without a format) for entries that omit
    // `format`, using either the fresh listing or the cached stored listing so
    // unchanged repositories and >50-file batches never stall discovery.
    let mut probed_detected = false;
    let mut cap = (state.settings().feeds.max_per_provider as usize).min(50);
    if !fetched.is_empty() {
        let m = &module;
        let undetected = |f: &&Fetched| {
            let template = super::select::selects(pdef, m.as_ref(), &f.file);
            template.is_some_and(|t| !super::select::has_format(t.as_ref()))
        };
        let mut probes = Vec::new();
        for f in fetched.iter().filter(undetected).take(cap) {
            probes.push(classify_outcome(pdef, &f.file, &f.outcome, m, now_done).await?);
        }
        cap -= probes.len();
        if !probes.is_empty() {
            store_probes(state, pdef, probes, provider_gen).await?;
        }
    }
    let whole_failed = whole.is_some();
    if !whole_failed
        && super::select::entries(pdef, module.as_ref())
            .iter()
            .any(|(_, t)| t.as_ref().and_then(|t| t.get("format")).is_none())
    {
        let effective_listing = match &listing {
            Some(l) => Some(l.clone()),
            None if retain_listing && module.can_list(&pdef.config) => {
                let pid_l = provider.clone();
                state
                    .db
                    .read(move |c| Ok::<_, anyhow::Error>(store::load_provider_state(c, &pid_l)?.listing))
                    .await
                    .ok()
                    .flatten()
            }
            None => None,
        };
        if let Some(sel) = super::select::selected(pdef, module.as_ref(), effective_listing.as_ref()) {
            let existing_files: BTreeSet<String> = state
                .feeds
                .provider_feeds(&provider)
                .into_iter()
                .filter_map(|f| f.file)
                .collect();
            let pid_probe = provider.clone();
            let known_formats = state
                .db
                .read(move |c| Ok::<_, anyhow::Error>(store::load_provider_file_formats(c, &pid_probe)?))
                .await
                .unwrap_or_default();
            // After this check's own probe is stored, which is dated later than `now_done`.
            let probe_now = state.clock.now();
            let retry_before = picket_api::time::saturating_sub(probe_now, PROBE_RETRY_COOLDOWN);
            let mut fresh_probe = Vec::new();
            let mut retry_probe = Vec::new();
            for s in sel {
                if existing_files.contains(&s.file)
                    || s.template
                        .as_ref()
                        .and_then(|t| t.get("format"))
                        .and_then(Value::as_str)
                        .is_some()
                {
                    continue;
                }
                match known_formats.get(&s.file) {
                    None => fresh_probe.push(s.file),
                    // Found by a probe that added no feed: one by hand, or a check that ended early.
                    _ if super::select::resolved_file_format(&known_formats, &s.file).is_some() => {
                        probed_detected = true;
                    }
                    Some(prev)
                        if matches!(
                            prev.outcome.as_str(),
                            "error" | "empty" | "unrecognized" | "unsupported"
                        ) =>
                    {
                        // One dated later than now, by a clock that was ahead, says nothing.
                        let probed_at = prev.probed_at.as_deref().and_then(crate::util::parse_ts);
                        let probed_at = probed_at.filter(|t| *t <= probe_now);
                        if probed_at.is_none_or(|t| t <= retry_before) {
                            retry_probe.push((probed_at, s.file));
                        }
                    }
                    Some(_) => {}
                }
            }
            // Probe never-probed files before retrying older failures so repeated failures in the
            // first batch can never starve later files in the listing; of those, the longest untried
            // first, and before them the ones a raised download limit made due.
            retry_probe.sort();
            let retry_probe = retry_probe.into_iter().map(|(_, file)| file);
            let to_probe: Vec<String> = fresh_probe.into_iter().chain(retry_probe).take(cap).collect();
            if !to_probe.is_empty() {
                match probe(
                    state,
                    pdef,
                    &module,
                    &to_probe,
                    provider_gen,
                    Some((&bounds, pstate_new.as_ref())),
                )
                .await
                {
                    Ok(probes) => {
                        probed_detected |= probes.iter().any(|(p, _)| p.outcome == "detected");
                        fetched.extend(probes.into_iter().filter_map(|(_, f)| f));
                    }
                    Err(e) => {
                        tracing::warn!(provider = %provider, error = %format!("{e:#}"), "auto-probing discovered files failed");
                        if let Some(f) = e.downcast_ref::<ProbeFailed>() {
                            let probes = to_probe
                                .iter()
                                .map(|file| FileFormatProbe::failed(file, &f.error, f.over_limit))
                                .collect();
                            store_probes(state, pdef, probes, provider_gen).await?;
                        }
                    }
                }
            }
        }
    }
    let cap = state.settings().feeds.max_per_provider;
    let files_delay = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::FEED_FILES_FAILING);
    let (pdef2, module2) = (pdef.clone(), module.clone());
    let pstate_json = pstate_new.as_ref().map(Value::to_string);
    let after_edit_json = state_after_edit.as_ref().map(Value::to_string);
    let alerts = state.alerts.clone();
    let p = provider.clone();
    let pname = pdef.name.clone();
    let scope2 = scope.clone();
    let incomplete2 = incomplete.clone();
    let clock = state.clock.clone();
    let commit_alerts = alerts.clone();
    let downloads = &state.config.modules.downloads;
    let in_place_of = downloads
        .plugin(&pdef.module)
        .filter(|_| downloads.has_built_in(&pdef.module))
        .map(|p| p.id().to_owned());
    // Not as the check began: one of them may be switched off since.
    let modules_now = state.config.modules.clone();
    let stored = state
        .config
        .change_when(
            move |tx| {
                if let Some(u) = pause {
                    store::set_pause(tx, &scope2, u)?;
                }
                if !store::provider_source_current(tx, &p, provider_gen)? {
                    return Ok(None);
                }
                // The selection changed while the check ran: its provider state and listing are for
                // the old one (an edit after a limited listing reset the state, so it lists again).
                let selection_ok = store::provider_list_current(tx, &p, list_gen)?;
                let check_id = store::record_provider_check(
                    tx,
                    &p,
                    now,
                    cause.as_str(),
                    duration_ms,
                    !all_failed,
                    error_text.as_deref(),
                )?;
                if let Some(s) = pstate_json.as_ref().filter(|_| selection_ok) {
                    tx.execute(
                        "UPDATE feed_provider_state SET state_json = ?2, state_after_edit_json = ?3 WHERE provider_id = ?1",
                        rusqlite::params![p, s, after_edit_json],
                    )?;
                }
                // Whether a listing finished, as `applied` may be the stored one's.
                let mut listed = false;
                let applied = if selection_ok {
                    // Not `now`, the check's start: configuration changes are dated when they are made.
                    match super::select::record_listing(
                        tx,
                        clock.now(),
                        &modules,
                        &p,
                        listing,
                        retain_listing,
                        singleton.as_deref(),
                    )? {
                        Some(a) => {
                            listed = true;
                            Some(a)
                        }
                        None if probed_detected
                            || !whole_failed && super::select::has_room(tx, &p, cap)? =>
                        {
                            let mut model = crate::config::store::load_selected(
                                tx,
                                Some(crate::config::EntityKind::Feed),
                                &modules,
                            )?;
                            super::select::apply_stored(tx, clock.now(), &mut model, &p)?
                        }
                        None => None,
                    }
                } else {
                    None
                };
                // The failing streak, and the one the provider's alert waits on: without the checks
                // the feeds' own alerts cover.
                let (failing, down, failures): (Option<String>, Option<String>, u32) = tx.query_row(
                    "SELECT failing_since, down_since, failures FROM feed_provider_state WHERE provider_id = ?1",
                    [&p],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                let start =
                    |t: Option<String>| t.as_deref().and_then(crate::util::parse_ts).map_or(now, |t| t.min(now));
                let earlier_failures = failures;
                let failures = if all_failed { failures.saturating_add(1) } else { 0 };
                let failing = all_failed.then(|| start(failing));
                let since = (all_failed && !feeds_over_limit).then(|| start(down));
                tx.execute(
                    "UPDATE feed_provider_state SET failing_since = ?2, down_since = ?3, failures = ?4 WHERE provider_id = ?1",
                    rusqlite::params![
                        p,
                        failing.map(|t| crate::util::ts(&t)),
                        since.map(|t| crate::util::ts(&t)),
                        failures
                    ],
                )?;
                let mut ch = AlertChanges::default();
                let first_error = store::set_source(tx, &p, from.backup, from.first_error.as_deref(), now)?;
                if super::waiting::is_unchecked(tx, &modules_now, &p, None)? {
                    return Ok(Some((check_id, all_failed, (earlier_failures, failures), applied, ch)));
                }
                source::alerts_in(&alerts, tx, &pdef2, &from, first_error.as_deref(), read, !all_failed, &mut ch)?;
                let spec = RaiseSpec::new(
                    "feed_provider_down",
                    Severity::Warning,
                    format!("feed_provider_down:{p}"),
                    if over_limit_no_feed {
                        format!("Feed provider {pname}: the list is over the download limit")
                    } else {
                        format!("Feed provider {pname}: every check is failing")
                    },
                    json!({"since": since.map(|s| crate::util::ts(&s)), "last_error": error_text,
                        "plugin_in_place_of": in_place_of}),
                )
                .feed_provider(p.clone());
                let provider_down = alerts.condition_in(tx, &spec, since, threshold, now, &mut ch)?;
                if provider_down {
                    alerts.refresh_open_in(tx, &spec, &mut ch)?;
                }
                if selection_ok {
                    let spec = files_failing_spec(tx, &pdef2, module2.as_ref(), files_delay)?;
                    let key = format!("feed_files_failing:{p}");
                    match spec {
                        Some(spec) if Alerts::is_open_in(tx, &key)? => {
                            alerts.refresh_open_in(tx, &spec, &mut ch)?;
                        }
                        // The provider's own alert covers this.
                        Some(_) if provider_down || whole_failed => {}
                        // Those over the limit come first, so the files aren't in the order of their names.
                        Some(spec) if Alerts::stays_resolved_in(tx, &spec, "files", "count", false)? => {}
                        Some(spec) => {
                            alerts.raise_in(tx, &spec, &mut ch)?;
                        }
                        None => {
                            let by = json!({"by": "no selected file is unreadable"});
                            alerts.resolve_in(tx, &key, Some(&by), &mut ch)?;
                        }
                    }
                }
                // A walk the module couldn't finish (providers.md §3).
                let key = format!("feed_provider_listing_incomplete:{p}");
                // One that adds the files it could find may still be unfinished.
                if listed && incomplete2.is_none() {
                    alerts.resolve_in(tx, &key, Some(&json!({"by": "a listing finished"})), &mut ch)?;
                } else if let Some(why) = incomplete2.as_ref().filter(|_| has_globs && selection_ok) {
                    let spec = RaiseSpec::new(
                        "feed_provider_listing_incomplete",
                        Severity::Warning,
                        key,
                        format!("Feed provider {pname} can't list the files its files can select"),
                        json!({"reason": why}),
                    )
                    .feed_provider(p.clone());
                    // Resolved by hand, it stays so until a listing has finished.
                    if Alerts::unsettled_in(tx, &spec.dedupe_key)? != Some(false) {
                        alerts.raise_or_refresh_in(tx, &spec, &mut ch)?;
                    }
                }
                Ok(Some((check_id, provider_down || all_failed, (earlier_failures, failures), applied, ch)))
            },
            move |stored| {
                if let Some((.., applied, changes)) = stored {
                    commit_alerts.committed(changes);
                    return applied.is_some();
                }
                false
            },
        )
        .await?;
    let Some((check_id, suppress_down, (provider_failures, failures), applied, ch)) = stored else {
        void(state, &provider);
        return Ok(());
    };
    state.alerts.announce(ch);
    // Loud when it begins to fail, not at each check while it lasts.
    if all_failed && provider_failures == 0 {
        tracing::warn!(provider = %provider, error = down_error.unwrap_or_default(), "feed provider check failed");
    }
    let mut added = Vec::new();
    if let Some(applied) = applied.filter(|a| !a.created.is_empty()) {
        tracing::info!(provider = %provider, feeds = ?applied.created, bundled = ?applied.bundled, "the provider's listing added feeds");
        // Queue the first download while this check owns the provider, before any per-file write can fail.
        state.feeds.reload(state).await;
        state.feeds.want_now(&provider, Cause::First);
        added = added_feeds(state, &provider, provider_gen, &applied.created, fetched, held).await?;
    }
    // 2. Each feed, then those added for the files this check downloaded.
    let added_ids: BTreeSet<String> = added.iter().map(|(a, _)| a.def.id.clone()).collect();
    let mut served = BTreeSet::new();
    for (a, f) in &added {
        if let Some(times) = &f.history {
            let source_gen = a.before.source.as_ref().and_then(|s| s.source_gen);
            warm_start(state, pdef, &a.def, source_gen, a.at, None, times).await;
        }
    }
    let checked = feeds
        .iter()
        .zip(results)
        .filter_map(|(def, r)| Some((def, befores.get(&def.id)?, now_done, r)));
    let (added, outcomes): (Vec<_>, Vec<_>) = added.into_iter().map(|(a, f)| (a, f.outcome)).unzip();
    let added = added
        .iter()
        .zip(outcomes)
        .map(|(a, outcome)| (&a.def, &a.before, a.at, Ok(outcome)));
    for (def, before, at, r) in checked.chain(added) {
        let source_gen = before.source.as_ref().and_then(|s| s.source_gen);
        let fc = FeedCtx {
            state,
            pdef,
            def,
            before,
            source_gen,
            provider_check_id: Some(check_id),
            provider_failures,
            now: at,
            duration_ms,
        };
        let submitted = match r {
            Err(CheckError::RouteUnavailable(why)) => {
                tracing::info!(
                    provider = %pdef.id,
                    feed = %def.id,
                    reason = %why,
                    "feed check skipped: route unavailable"
                );
                false
            }
            Err(e) => {
                on_failure(&fc, e, suppress_down).await?;
                false
            }
            Ok(CheckOutcome::Unchanged {
                state: new_state,
                observed,
                bytes,
                method,
            }) => {
                let times = checked_times(&observed, before.st.last_ok_at, at);
                let new_last = match (&before.st.last, new_state) {
                    (Some(l), Some(s)) => Some(LastRun {
                        state: s,
                        ..l.clone()
                    }),
                    _ => None,
                };
                let seen = Seen {
                    blob: None,
                    version: before.still_served(method),
                    full: crate::modules::download::is_full_download(method),
                };
                on_unchanged(&fc, bytes, method, times, new_last, seen).await?
            }
            Ok(CheckOutcome::Changed {
                updated_at,
                version,
                state: fstate,
                change_times,
                file,
                bytes,
                method,
            }) => {
                let c = ChangedFile {
                    updated_at,
                    version,
                    state: fstate,
                    change_times,
                    file,
                    bytes,
                    method,
                };
                match on_changed(&fc, c).await? {
                    Ok(submitted) => submitted,
                    Err(e) => {
                        check_had_failure = true;
                        on_failure(&fc, e, false).await?;
                        false
                    }
                }
            }
        };
        if submitted {
            held.keep(&def.id);
            if added_ids.contains(&def.id) {
                served.insert(def.id.clone());
            }
        }
    }
    if !served.is_empty() {
        enabled.extend(served);
        state.feeds.first_check_done(&provider, &enabled);
    }
    // 3. Acknowledge SQS nudges/payloads only after per-file writes have committed.
    // Modules opting into `receives_sqs_messages()` consume their snapshotted payloads only on
    // clean completion; failures retain payloads and record exponential backoff.
    let clean_completion = !check_had_failure && !keep_nudges;
    let (nudge_pending, nudged_during, sqs_retry_at) = {
        let p = provider.clone();
        state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if !store::provider_source_current(&tx, &p, provider_gen)? {
                    return Ok::<_, anyhow::Error>((false, false, None));
                }
                if receives_sqs_messages {
                    if clean_completion {
                        super::sqs::consume_pending(&tx, &p, seen_nudge_seq)?;
                    } else if check_had_failure {
                        let has_pending: bool = tx.query_row(
                            "SELECT nudged_at IS NOT NULL OR sqs_overflow_seq > 0
                                    OR EXISTS(SELECT 1 FROM feed_provider_sqs_messages WHERE provider_id = ?1)
                             FROM feed_provider_state WHERE provider_id = ?1",
                            [&p],
                            |r| r.get(0),
                        )?;
                        if has_pending {
                            let prev_failures: i64 = tx.query_row(
                                "SELECT sqs_failures FROM feed_provider_state WHERE provider_id = ?1",
                                [&p],
                                |r| r.get(0),
                            )?;
                            let new_failures = u32::try_from(prev_failures.max(0))
                                .unwrap_or(1000)
                                .saturating_add(1)
                                .min(1000);
                            let backoff_until = picket_api::time::saturating_add(
                                now_done,
                                super::schedule::backoff(new_failures),
                            );
                            let retry_at = pause.map_or(backoff_until, |u| backoff_until.max(u));
                            tx.execute(
                                "UPDATE feed_provider_state
                                 SET sqs_failures = ?2, sqs_retry_at = ?3
                                 WHERE provider_id = ?1",
                                rusqlite::params![p, i64::from(new_failures), crate::util::ts(&retry_at)],
                            )?;
                        }
                    }
                } else if !keep_nudges {
                    tx.execute(
                        "UPDATE feed_provider_state SET nudged_at = NULL
                         WHERE provider_id = ?1 AND nudged_at IS NOT NULL AND nudge_seq <= ?2",
                        rusqlite::params![p, seen_nudge_seq],
                    )?;
                }
                let (nudge_pending, nudged_during, retry_ts): (bool, bool, Option<String>) = tx.query_row(
                    "SELECT nudged_at IS NOT NULL,
                            nudged_at IS NOT NULL AND nudge_seq > ?2,
                            sqs_retry_at
                     FROM feed_provider_state WHERE provider_id = ?1",
                    rusqlite::params![p, seen_nudge_seq],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                tx.commit()?;
                Ok((
                    nudge_pending,
                    nudged_during,
                    retry_ts.as_deref().and_then(crate::util::parse_ts),
                ))
            })
            .await?
    };
    // 4. The provider's next check: the trigger's own next time (cron, sqs backstop) from the
    // provider's current definition, so a trigger edited during the check isn't undone by the
    // one it started under. Capture the schedule and trigger-commit generations under the same
    // lock as `trigger_next`.
    let super::ProviderChecked {
        trigger_next,
        trigger_edited,
        schedule_gen: expected_gen,
        trigger_commit_gen: expected_trigger_gen,
    } = state
        .feeds
        .provider_checked(&provider, now, now_done, failures, &pdef.trigger, provider_gen);
    if let Some(retry_at) = sqs_retry_at {
        state.feeds.retry_at(&provider, retry_at);
    }
    state.feeds.nudges_seen(
        &provider,
        (!just_checked && !check_had_failure).then_some(seen_nudge_seq),
    );
    // A nudge during the check, or retained SQS payloads after a failed check: schedule
    // `Cause::Sqs` (holding any `sqs_retry_at` backoff set above).
    let nudged = nudged_during || (receives_sqs_messages && nudge_pending && left_out.is_empty());
    // Also for a nudge kept for the feeds that were just checked.
    if nudged || (just_checked && nudge_pending && left_out.is_empty()) {
        state.feeds.want_now(&provider, Cause::Sqs);
    }
    if any_route_skipped && !nudged {
        state
            .feeds
            .set_route_waiting(&provider, None, now_done + jiff::SignedDuration::from_secs(30));
    }
    // Busy feeds left out: each makes the provider due at once when its run is stored, for the
    // nudge it kept or the cause of this check. A first check (a new provider, an edit of its module
    // or config) is owed as an edit's: the provider was just checked, so the catch-up waits for
    // `min_interval` like any check.
    let owed = (!left_out.is_empty()).then_some(match cause {
        _ if nudge_pending => Cause::Sqs,
        Cause::First => Cause::Edit,
        c => c,
    });
    if let Some(c) = owed {
        state.feeds.owe(&provider, &left_out, c);
    }
    if let Some(u) = pause {
        state
            .feeds
            .set_due(&provider, state.feeds.next_due(&provider).map_or(u, |d| d.max(u)));
    }
    let next = state.feeds.next_due(&provider);
    let p = provider.clone();
    // A cause due at once that busy feeds still wait for survives a restart (a kept nudge does
    // by itself).
    let mut due_cause = owed.filter(|c| c.now_wanted());
    if receives_sqs_messages && matches!(pdef.trigger, Trigger::Sqs { .. }) {
        // A full check that missed a file stays wanted, whatever started it
        // (`ProviderState::full_check_outstanding`). One made for a message that fails again doesn't: a file that
        // is gone for good would hold up the messages for the others.
        let full = match cause {
            Cause::Sqs => None,
            Cause::First => Some(Cause::Edit),
            c => Some(c),
        };
        if !left_out.is_empty() || check_had_failure && !for_message {
            due_cause = full.or(due_cause);
        } else if just_checked {
            due_cause = full.filter(|c| *c == Cause::CheckNow).or(outstanding);
        }
    }
    let due_cause = due_cause.map(Cause::as_str);
    let persisted = trigger_next.or(next);
    let payload = super::ProviderNextRetry {
        next: Some(persisted),
        due_cause,
        source_gen: provider_gen,
        list_gen,
    };
    let state_done = state.clone();
    let closure_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran = closure_ran.clone();
    if let Err(e) = state
        .db
        .write(move |c| {
            ran.store(true, std::sync::atomic::Ordering::Release);
            let superseded_trigger = state_done.feeds.trigger_commit_gen(&p) != expected_trigger_gen;
            let res = (|| -> rusqlite::Result<bool> {
                // Never overwrite SQLite after a source or selection edit reset `next_check_at`.
                if !store::provider_source_current(c, &p, payload.source_gen)?
                    || !store::provider_list_current(c, &p, payload.list_gen)?
                {
                    return Ok(false);
                }
                if superseded_trigger {
                    // A newer trigger edit already committed `next_check_at`; persist only our
                    // `due_cause` so we do not restore the superseded deadline.
                    store::set_provider_due_cause(c, &p, payload.due_cause)?;
                } else {
                    store::set_provider_next(c, &p, persisted, payload.due_cause)?;
                }
                Ok(true)
            })();
            match res {
                Ok(true) => {
                    // Invalidate any superseded `provider_next` retry on the writer thread before
                    // the next queued DB job can execute.
                    state_done.feeds.clear_provider_next_retry(&p);
                    Ok::<_, anyhow::Error>(())
                }
                Ok(false) => Ok(()),
                Err(e) => {
                    if superseded_trigger {
                        // Preserve the newer trigger edit's `next_check_at`; retry only `due_cause`.
                        let due_only = super::ProviderNextRetry {
                            next: None,
                            ..payload
                        };
                        state_done
                            .feeds
                            .record_schedule_persist_failure(&p, Some(due_only), trigger_edited);
                    } else {
                        // Register failure synchronously on the writer thread, gated by
                        // `expected_gen` so a failed write whose schedule was already superseded
                        // never arms a retry with the old deadline.
                        state_done.feeds.record_schedule_persist_failure_if(
                            &p,
                            expected_gen,
                            Some(payload),
                            trigger_edited,
                        );
                    }
                    Err(e.into())
                }
            }
        })
        .await
    {
        // Fallback only if `Db::write` failed before running the closure; gated by `expected_gen`
        // so it can never resurrect a retry after a newer writer commit.
        if !closure_ran.load(std::sync::atomic::Ordering::Acquire) {
            state.feeds.record_schedule_persist_failure_if(
                &provider,
                expected_gen,
                Some(payload),
                trigger_edited,
            );
        }
        // The check already processed its feeds and updated the live schedule; let the background
        // persistence retry own recovery without imposing setup backoff on future checks.
        tracing::warn!(
            provider = %provider,
            error = %format!("{e:#}"),
            "storing next check schedule failed; retrying persistence in background"
        );
        return Ok(());
    }
    if trigger_edited && let Err(e) = state.feeds.trigger_edited(state, &provider).await {
        // `trigger_edited` already armed its background persistence retry; keep the completed
        // check out of setup backoff.
        tracing::warn!(
            provider = %provider,
            error = %format!("{e:#}"),
            "storing trigger-edited schedule after check failed; retrying persistence in background"
        );
    }
    Ok(())
}

/// The most files a `feed_files_failing` alert names.
const MAX_FAILING_FILES: usize = 10;

/// The alert for the provider's selected files that have no feed because they couldn't be read to
/// detect their format: at once for a file over the download limit, else once a try fails `delay`
/// or more after the first that did.
fn files_failing_spec(
    tx: &rusqlite::Transaction<'_>,
    pdef: &FeedProviderDef,
    m: &dyn DownloadModule,
    delay: Duration,
) -> Result<Option<RaiseSpec>> {
    let formats = store::load_provider_file_formats(tx, &pdef.id)?;
    if formats.values().all(|f| f.error.is_none()) {
        return Ok(None);
    }
    let listing = store::load_provider_state(tx, &pdef.id)?.listing;
    let with_feed: BTreeSet<String> = tx
        .prepare("SELECT file FROM feeds WHERE provider_id = ?1 AND file IS NOT NULL")?
        .query_map([&pdef.id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut failing: Vec<(String, &store::ProviderFileFormat)> =
        super::select::selected(pdef, m, listing.as_ref())
            .unwrap_or_default()
            .into_iter()
            .filter(|s| {
                let format = s.template.as_ref().and_then(|t| t.get("format"));
                format.and_then(Value::as_str).is_none() && !with_feed.contains(&s.file)
            })
            .filter_map(|s| Some((formats.get(&s.file)?, s.file)))
            .filter(|(f, _)| {
                let at = |t: &Option<String>| t.as_deref().and_then(crate::util::parse_ts);
                let kept_failing = at(&f.probed_at)
                    .zip(at(&f.failed_since))
                    .is_some_and(|(last, first)| {
                        Duration::try_from(last - first).unwrap_or_default() >= delay
                    });
                // An unsupported file was read, and its error says what it is.
                f.outcome == "error" && f.confirmed_format.is_none() && (f.over_limit || kept_failing)
            })
            .map(|(f, file)| (file, f))
            .collect();
    // The files a setting helps first: the alert gives the first one's error.
    failing.sort_by_key(|(_, f)| !f.over_limit);
    let Some((first, why)) = failing.first() else {
        return Ok(None);
    };
    let what = match failing.len() {
        1 => format!("the selected file {first} can't be read"),
        n => format!("{n} selected files can't be read"),
    };
    let since = failing
        .iter()
        .filter_map(|(_, f)| f.failed_since.as_deref())
        .min();
    let files: Vec<&str> = failing
        .iter()
        .take(MAX_FAILING_FILES)
        .map(|(f, _)| f.as_str())
        .collect();
    let spec = RaiseSpec::new(
        "feed_files_failing",
        Severity::Warning,
        format!("feed_files_failing:{}", pdef.id),
        format!("Feed provider {}: {what}", pdef.name),
        json!({
            "since": since,
            "last_error": why.error.as_deref().map(|e| crate::util::sanitize_for_message(e, MAX_ERROR)),
            "files": files,
            "count": failing.len(),
        }),
    );
    Ok(Some(spec.feed_provider(pdef.id.clone())))
}

/// A feed a check added, held busy, and what is stored of it.
struct AddedFeed {
    def: FeedDef,
    before: FeedBefore,
    /// When the feed takes the download: a time in its epoch, which began after the check did.
    at: Timestamp,
}

/// The feeds among `created` that read a file of `fetched`, taken for this check, each with its file.
/// Any other is left to its first check: its id waits for a purge, or it or its provider changed since.
async fn added_feeds(
    state: &SharedState,
    provider: &str,
    provider_gen: Option<i64>,
    created: &[String],
    fetched: Vec<Fetched>,
    held: &mut Held,
) -> Result<Vec<(AddedFeed, Fetched)>> {
    let mut defs: HashMap<String, FeedDef> = state
        .feeds
        .provider_feeds(provider)
        .into_iter()
        .filter(|d| d.enabled && created.contains(&d.id))
        .filter_map(|d| Some((d.file.clone()?, d)))
        .collect();
    let mut found: Vec<(FeedDef, Fetched)> = fetched
        .into_iter()
        .filter_map(|f| Some((defs.remove(&f.file)?, f)))
        .collect();
    let ids: Vec<String> = found.iter().map(|(d, _)| d.id.clone()).collect();
    let ids = state.feeds.acquire_many(&ids);
    held.feeds.extend(ids.iter().cloned());
    found.retain(|(d, _)| ids.contains(&d.id));
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let at = state.clock.now();
    let p = provider.to_owned();
    let mut befores = state
        .db
        .read(move |c| {
            let mut befores = HashMap::new();
            for id in ids {
                let before = load_feed_before(c, &id, at)?;
                befores.insert(id, before);
            }
            // The generation last: a feed read before an edit has the edited source's no longer.
            if !store::provider_source_current(c, &p, provider_gen)? {
                befores.clear();
            }
            Ok::<_, anyhow::Error>(befores)
        })
        .await?;
    Ok(found
        .into_iter()
        .filter_map(|(def, f)| {
            let before = befores.remove(&def.id)?;
            let source = before.source.as_ref()?;
            (source.provider.as_deref() == Some(provider) && source.file.as_deref() == Some(&f.file))
                .then_some((AddedFeed { def, before, at }, f))
        })
        .collect())
}

/// Result of probing one file of a feed provider to detect its format from content.
#[derive(Clone, Debug, PartialEq, serde::Serialize, schemars::JsonSchema)]
pub struct FileFormatProbe {
    pub file: String,
    /// `detected`, `empty`, `ambiguous`, `unrecognized`, `unsupported` (a format Picket knows and doesn't
    /// read, which `error` names), or `error`.
    pub outcome: String,
    pub detected_format: Option<String>,
    pub candidates: Vec<String>,
    /// The file's lines are addresses and CIDR blocks alone, but for a few: a new feed keeps them.
    pub addresses_only: bool,
    /// What each candidate makes of the whole file, the detected format first.
    pub previews: Vec<FormatPreview>,
    pub error: Option<String>,
    /// The file is over the download limit.
    #[serde(skip)]
    pub over_limit: bool,
}

/// The parse errors a preview quotes.
const PREVIEW_ERRORS: usize = 3;

/// What a feed added with `format` starts with, and what it would make of the file now.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct FormatPreview {
    pub format: crate::config::model::FeedFormat,
    pub format_options: crate::config::model::FormatOptions,
    pub parse: super::types::ParseSummary,
}

impl FileFormatProbe {
    fn failed(file: &str, error: &str, over_limit: bool) -> Self {
        Self {
            file: file.to_owned(),
            outcome: "error".into(),
            detected_format: None,
            candidates: Vec::new(),
            addresses_only: false,
            previews: Vec::new(),
            // A module's error may quote the answer.
            error: Some(crate::util::sanitize_for_message(error, MAX_ERROR)),
            over_limit,
        }
    }
}

/// A probe that failed for all its files alike, such as an archive that can't be read.
#[derive(Debug, thiserror::Error)]
#[error("probing provider files failed: {error}")]
struct ProbeFailed {
    error: String,
    over_limit: bool,
}

/// Cooldown before auto-probing retries a file whose previous probe returned `error`, `empty`,
/// `unrecognized` or `unsupported`, preventing full-file redownload loops while still recovering from
/// transient failures or placeholder files.
const PROBE_RETRY_COOLDOWN: jiff::SignedDuration = jiff::SignedDuration::from_secs(3600);

/// Probes up to `files` on `pdef` by downloading a sample through its download module inside the
/// scheduler's light lane, respecting rate-limit pauses and provider source generations, detecting
/// each file's format from content, and persisting the results in `feed_provider_file_formats`.
///
/// `expected_source_gen` pins the provider configuration generation that `pdef` was read from so
/// concurrent provider edits cannot persist old-source detection results under a newer generation.
pub async fn probe_files(
    state: &SharedState,
    pdef: &FeedProviderDef,
    files: &[String],
    expected_source_gen: Option<i64>,
) -> Result<Vec<FileFormatProbe>> {
    let modules = state.config.modules.as_of_now();
    let reg = &modules.downloads;
    let module = reg
        .runnable(&pdef.module)
        .ok_or_else(|| anyhow!("{:?} is not a download module", pdef.module))?
        .map_err(anyhow::Error::msg)?;
    let pid = pdef.id.clone();
    let read = move |c: &rusqlite::Connection| anyhow::Ok(store::load_provider_state(c, &pid)?);
    let (st, now) = (state.db.read(read).await?, state.clock.now());
    let Source { def: pdef, module } =
        Sources::of(reg, pdef, module, &st, Cause::CheckNow, now, false).in_use;
    let probes = probe(state, &pdef, &module, files, expected_source_gen, None).await?;
    Ok(probes.into_iter().map(|(p, _)| p).collect())
}

/// [`probe_files`]. As a part of a check, it gives back the files whose format it detected, for the feeds
/// the check adds, and has a check's time to download them. `check` is its time and the state it ended with,
/// so that the module knows what it listed. A request waits for it otherwise.
async fn probe(
    state: &SharedState,
    pdef: &FeedProviderDef,
    module: &std::sync::Arc<dyn DownloadModule>,
    files: &[String],
    expected_source_gen: Option<i64>,
    check: Option<(&Bounds, Option<&Value>)>,
) -> Result<Vec<(FileFormatProbe, Option<Fetched>)>> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let keep = check.is_some();
    let module = module.clone();
    let probed_by = module.clone();
    let scope = module.pause_scope(&pdef.config);
    if let Some(until) = state.feeds.paused_until(&scope) {
        anyhow::bail!("provider is rate-limited until {}", crate::util::ts(&until));
    }
    let pid = pdef.id.clone();
    let pstate = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(store::load_provider_state(c, &pid)?))
        .await?;
    if expected_source_gen.is_some() && pstate.source_gen != expected_source_gen {
        anyhow::bail!("provider configuration changed while preparing probe");
    }
    let source_gen = expected_source_gen.or(pstate.source_gen);
    let route_gen = super::proxy::RouteRevision {
        creation_gen: pstate.creation_gen,
        proxy_gen: pstate.proxy_gen,
    };
    let provider_store = super::provider_store::DbStore::bound(
        state,
        super::provider_store::Bound {
            provider: pdef.id.clone(),
            creation_gen: route_gen.creation_gen,
            source_gen,
        },
    );
    let (ctx, cfg, redactor) = prepare(
        state,
        pdef,
        pstate.last_ok_at,
        route_gen,
        provider_store.clone(),
        Some(scope.clone()),
    )
    .await?;
    // Archive members and probe outcomes are consumed once per filename. Keep the
    // first occurrence for both the module check and the response.
    let mut seen = BTreeSet::new();
    let files: Vec<_> = files.iter().filter(|&file| seen.insert(file)).collect();
    let checks: Vec<FileCheck> = files
        .iter()
        .map(|&f| FileCheck {
            file: f.clone(),
            last: None,
        })
        .collect();
    let own = check_deadline(checks.len());
    let room_left = room(state);
    let state_in = match check {
        Some((_, state)) => state.cloned(),
        None => pstate.state.clone(),
    };
    let key = format!("feed:{}", pdef.module);
    let keys = [key.as_str(), crate::modules::download::FEED_SHARE_KEY];
    let (s2, scope2) = (state.clone(), scope.clone());
    let (out_tx, out_rx) = tokio::sync::oneshot::channel();
    let ends = check.map(|(bounds, _)| bounds.ends());
    let job = move |slot: crate::scheduler::LightSlot| async move {
        let out = if let Some(until) = s2.feeds.paused_until(&scope2) {
            (Err(CheckError::RateLimited { until }), HashMap::new(), None)
        } else {
            let _ended = ctx.cancel.clone().drop_guard();
            let limits = Limits {
                own,
                ends: ends.unwrap_or_else(|| tokio::time::Instant::now() + own),
            };
            let ctx = with_slot(ctx, slot, module.as_ref());
            let check = module.check(&ctx, &cfg, state_in.as_ref(), &checks, &[]);
            let outcome = within(&ctx, room_left, &limits, check).await;
            let history = match &outcome {
                Ok(pc) if keep => {
                    let none = BTreeSet::new();
                    let read = new_history(module.as_ref(), &ctx, &cfg, &pc.files, &none);
                    tokio::time::timeout_at(limits.ends, read)
                        .await
                        .unwrap_or_default()
                }
                _ => HashMap::new(),
            };
            let cooldown = ctx.take_cooldown();
            drop(ctx);
            (outcome, history, cooldown)
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = out_tx.send(out);
    };
    let claim = state
        .feeds
        .claims
        .claim(format!("probe:{}", pdef.id), crate::scheduler::LightLane::CAP);
    let Some(mut handle) = claim
        .ok()
        .and_then(|claim| claim.spawn(&state.scheduler.light, &keys, job))
    else {
        anyhow::bail!("provider probe queue is busy; try again shortly");
    };
    let joined = match check {
        Some((bounds, _)) => {
            // It can still wait for its slots when the check's time is up.
            let ended = join(&mut handle, &bounds.superseded);
            let Ok(joined) = tokio::time::timeout_at(bounds.ends(), ended).await else {
                handle.abort();
                anyhow::bail!("the check timed out before its new files were read");
            };
            joined
        }
        None => Some(handle.await),
    };
    let Some(joined) = joined else {
        tracing::info!(provider = %pdef.id, "the feed provider was edited, disabled or deleted while its new files were read; that ended");
        keep_pause(state, &scope).await;
        return Ok(Vec::new());
    };
    joined.map_err(|e| anyhow!("probing provider files failed: {e}"))?;
    let (outcome, mut history, cooldown) = out_rx
        .await
        .map_err(|_| anyhow!("probing provider files ended without an outcome"))?;

    let own_redactor = provider_store.redactor();
    let redact_text = |t: &str| own_redactor.redact(&redactor.redact(t));
    let mut pause_until = cooldown;
    let pc = match outcome {
        Ok(pc) => pc,
        Err(CheckError::RateLimited { until }) => {
            pause_until = Some(pause_until.map_or(until, |c| c.max(until)));
            if let Some(u) = pause_until {
                persist_pause(state, &scope, u).await;
            }
            anyhow::bail!("provider is rate-limited until {}", crate::util::ts(&until));
        }
        Err(e) => {
            if let Some(u) = pause_until {
                persist_pause(state, &scope, u).await;
            }
            let msg = redact_text(&e.to_string());
            if matches!(e, CheckError::RouteUnavailable(_)) {
                anyhow::bail!("probing provider files failed: {msg}");
            }
            let over_limit = matches!(e, CheckError::OverDownloadLimit(_));
            return Err(ProbeFailed {
                error: crate::util::sanitize_for_message(&msg, MAX_ERROR),
                over_limit,
            }
            .into());
        }
    };

    let mut outcomes: HashMap<String, Result<CheckOutcome, CheckError>> = pc.files.into_iter().collect();
    for res in outcomes.values() {
        if let Err(CheckError::RateLimited { until }) = res {
            pause_until = Some(pause_until.map_or(*until, |c| c.max(*until)));
        }
    }
    if let Some(u) = pause_until {
        state.feeds.set_pause(&scope, u);
    }
    let (now, now_ts) = (state.clock.now(), state.clock.now_ts());
    let mut results = Vec::with_capacity(files.len());
    let mut to_save = Vec::with_capacity(files.len());
    for file in files {
        let outcome = outcomes.remove(file);
        let (probe, persist) =
            classify_probed_file(pdef, file, outcome.as_ref(), &probed_by, now, redact_text).await?;
        if persist {
            to_save.push(probe.clone());
        }
        let detected = keep && probe.outcome == "detected";
        let fetched = outcome
            .and_then(Result::ok)
            .filter(|_| detected)
            .map(|outcome| Fetched {
                file: file.clone(),
                outcome,
                history: history.remove(file),
            });
        results.push((probe, fetched));
    }
    persist_probe_results(
        state,
        ProbePersist {
            pid: pdef.id.clone(),
            scope,
            source_gen,
            pause_until,
            to_save,
            now_ts,
        },
    )
    .await?;
    Ok(results)
}

/// Stores what a check showed of files' formats, like [`probe_files`].
async fn store_probes(
    state: &SharedState,
    pdef: &FeedProviderDef,
    to_save: Vec<FileFormatProbe>,
    source_gen: Option<i64>,
) -> Result<()> {
    persist_probe_results(
        state,
        ProbePersist {
            pid: pdef.id.clone(),
            scope: state.feeds.registry().pause_scope(&pdef.module, &pdef.config),
            source_gen,
            pause_until: None,
            to_save,
            now_ts: state.clock.now_ts(),
        },
    )
    .await
}

async fn persist_pause(state: &SharedState, scope: &str, until: Timestamp) {
    state.feeds.set_pause(scope, until);
    let scope = scope.to_string();
    if let Err(e) = state
        .db
        .write(move |c| {
            store::set_pause(c, &scope, until)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
    {
        tracing::warn!(error = %e, "persisting a rate-limit pause failed");
    }
}

struct ProbePersist {
    pid: String,
    scope: String,
    source_gen: Option<i64>,
    pause_until: Option<Timestamp>,
    to_save: Vec<FileFormatProbe>,
    now_ts: String,
}

async fn persist_probe_results(state: &SharedState, batch: ProbePersist) -> Result<()> {
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if let Some(u) = batch.pause_until {
                store::set_pause(&tx, &batch.scope, u)?;
            }
            if store::provider_source_current(&tx, &batch.pid, batch.source_gen)? {
                for p in &batch.to_save {
                    store::upsert_provider_file_probe(&tx, &batch.pid, p, &batch.now_ts)?;
                }
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    Ok(())
}

async fn classify_probed_file(
    pdef: &FeedProviderDef,
    file: &str,
    outcome: Option<&Result<CheckOutcome, CheckError>>,
    module: &std::sync::Arc<dyn crate::modules::download::DownloadModule>,
    now: Timestamp,
    redact_text: impl Fn(&str) -> String,
) -> Result<(FileFormatProbe, bool)> {
    match outcome {
        Some(Ok(outcome)) => Ok((classify_outcome(pdef, file, outcome, module, now).await?, true)),
        // Neither says anything of the file, which may not even have been asked for.
        Some(Err(e @ (CheckError::RouteUnavailable(_) | CheckError::RateLimited { .. }))) => Ok((
            FileFormatProbe::failed(file, &redact_text(&e.to_string()), false),
            false,
        )),
        Some(Err(e)) => {
            let over_limit = matches!(e, CheckError::OverDownloadLimit(_));
            let probe = FileFormatProbe::failed(file, &redact_text(&e.to_string()), over_limit);
            Ok((probe, true))
        }
        None => {
            let why = "file not returned by provider";
            Ok((FileFormatProbe::failed(file, why, false), true))
        }
    }
}

/// What the content of a downloaded file shows of its format.
async fn classify_outcome(
    pdef: &FeedProviderDef,
    file: &str,
    outcome: &CheckOutcome,
    module: &std::sync::Arc<dyn crate::modules::download::DownloadModule>,
    now: Timestamp,
) -> Result<FileFormatProbe> {
    match outcome {
        CheckOutcome::Changed { file: staged, .. } => {
            let module = module.clone();
            let path = staged.path().to_path_buf();
            let (pdef, name) = (pdef.clone(), file.to_owned());
            let (det, previews) = tokio::task::spawn_blocking(move || -> Result<_> {
                let open = || std::fs::File::open(&path).map(std::io::BufReader::new);
                let allowed: Vec<_> = module
                    .formats()
                    .iter()
                    .copied()
                    .map(super::types::to_rules_format)
                    .collect();
                let det = picket_rules::detect::detect_format_reader(open)?.constrain(&allowed);
                let previews = det
                    .candidates
                    .iter()
                    .filter_map(|f| serde_json::from_value(Value::String(f.as_str().into())).ok())
                    .map(|f| {
                        let m = module.as_ref();
                        let options = super::select::file_options(&pdef, m, &name, f, det.addresses_only);
                        preview(open, f, options, now)
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok((det, previews))
            })
            .await??;
            let (outcome, detected_format, error) = match det.outcome {
                picket_rules::detect::DetectOutcome::Detected(fmt) => {
                    ("detected", Some(fmt.as_str().to_string()), None)
                }
                picket_rules::detect::DetectOutcome::Empty => ("empty", None, None),
                picket_rules::detect::DetectOutcome::Ambiguous => ("ambiguous", None, None),
                picket_rules::detect::DetectOutcome::Unrecognized => ("unrecognized", None, None),
                picket_rules::detect::DetectOutcome::Unsupported(found) => {
                    ("unsupported", None, Some(format!("it is {}", found.describe())))
                }
            };
            Ok(FileFormatProbe {
                file: file.to_owned(),
                outcome: outcome.into(),
                detected_format,
                candidates: det.candidates.iter().map(|f| f.as_str().to_string()).collect(),
                addresses_only: det.addresses_only,
                previews,
                error,
                over_limit: false,
            })
        }
        CheckOutcome::Unchanged { .. } => {
            let why = "provider returned unchanged without file content";
            Ok(FileFormatProbe::failed(file, why, false))
        }
    }
}

/// What a feed added with `format` and `format_options` would make of the file `open` gives.
fn preview<R: std::io::BufRead>(
    open: impl FnMut() -> std::io::Result<R>,
    format: crate::config::model::FeedFormat,
    format_options: crate::config::model::FormatOptions,
    now: Timestamp,
) -> Result<FormatPreview> {
    let cfg = picket_rules::formats::ParseConfig {
        read: format_options.read(true),
        ..picket_rules::formats::ParseConfig::new(
            super::types::to_rules_format(format),
            Default::default(),
            now,
        )
    };
    let stats = picket_rules::formats::parse_feed(open, &cfg, |_| {})?;
    let mut parse = super::types::ParseSummary::from_stats(&stats);
    // A page of a listing has many of these.
    parse.error_samples.truncate(PREVIEW_ERRORS);
    Ok(FormatPreview {
        format,
        format_options,
        parse,
    })
}

/// The module's context (with the provider's own store), its config with secrets resolved, and
/// the redactor for its errors: a check's, and a maintenance task's ([`super::upkeep`], without
/// `cooldown_gate`).
pub(super) async fn prepare(
    state: &SharedState,
    pdef: &FeedProviderDef,
    last_ok: Option<Timestamp>,
    revision: super::proxy::RouteRevision,
    provider_store: std::sync::Arc<dyn crate::modules::download::store::Store>,
    cooldown_scope: Option<String>,
) -> Result<(Ctx, Value, picket_lookup::secrets::Redactor)> {
    let settings = state.settings();
    let http = state
        .feeds
        .provider_http(
            state,
            &pdef.id,
            super::proxy::Selection::Check {
                proxy: pdef.proxy.clone(),
                revision,
            },
        )
        .await?;
    let max = u64::from(settings.feeds.max_download_mib) * 1024 * 1024;
    let staging = state.data_dir.join("staging");
    // Secrets resolved just before the call (providers.md §2), redacted from every message.
    let mut names = Vec::new();
    {
        let mut v = Vec::new();
        collect(&pdef.config, &mut v);
        names.extend(v);
    }
    names.sort();
    names.dedup();
    let values = if names.is_empty() {
        Default::default()
    } else {
        state.config.secret_values(names).await?
    };
    let r = picket_lookup::secrets::resolve(&pdef.config, &values).map_err(|e| anyhow!("{e}"))?;
    let ctx = Ctx::new(
        std::sync::Arc::new(http),
        &pdef.id,
        &staging,
        max,
        state.shutdown.child_token(),
    )
    .with_now(state.clock.now(), last_ok)
    .with_clock(state.clock.clone())
    .with_room(room(state))
    .with_store(provider_store);
    let Some(scope) = cooldown_scope else {
        // A maintenance task: a cooldown it meets leaves the provider's checks alone.
        return Ok((ctx, r.config, r.redactor));
    };
    // Every request of the check asks for a pause of the provider's scope that started
    // meanwhile (a sibling's rate limit), not only the check's start; a cooldown the module
    // meets pauses the scope at once, in memory (the check's end stores it).
    let (s2, scope2) = (state.clone(), scope.clone());
    let (s3, scope3) = (state.clone(), scope);
    let gate = crate::modules::download::ctx::CooldownGate {
        held: std::sync::Arc::new(move || s2.feeds.paused_until(&scope2)),
        pause: std::sync::Arc::new(move |until| s3.feeds.set_pause(&scope3, until)),
    };
    Ok((ctx.with_cooldown_gate(gate), r.config, r.redactor))
}

/// The secret names a config references.
fn collect(v: &Value, out: &mut Vec<String>) {
    let p = FeedProviderDef {
        config: v.clone(),
        ..Default::default()
    };
    out.extend(p.secret_refs());
}

/// What an unchanged check saw the source serve.
struct Seen {
    /// The blob of a full download identical to the newest stored one.
    blob: Option<String>,
    /// The module's version.
    version: Option<String>,
    /// The check transferred the whole file.
    full: bool,
}

/// A `Changed` outcome's parts.
struct ChangedFile {
    updated_at: Timestamp,
    version: String,
    state: Value,
    change_times: Vec<ChangeTime>,
    file: StagedFile,
    bytes: u64,
    method: &'static str,
}

/// The change times a check records for a feed. The bytes seen last, under a new ETag or without a time
/// from the module, are no change. A first check (no `last`: a new or retargeted feed) records one only
/// if the file's BLAKE3 differs from the feed's `seen_blake3`, and none without one.
fn change_times_of(st: &FeedState, blake3: &str, times: &[ChangeTime], now: Timestamp) -> Vec<ChangeTime> {
    let seen = st.seen_blake3.as_deref().map(|seen| seen == blake3);
    if seen == Some(true) && st.run_owed > 0 {
        // The file of a run that wasn't stored, fetched again: its change is recorded already.
        return vec![];
    }
    if st.last.is_none() && seen != Some(false) {
        return vec![];
    }
    let t = checked_times(times, st.last_ok_at, now);
    if t.is_empty() && seen != Some(true) {
        vec![interval_since(st.last_ok_at, now)]
    } else {
        t
    }
}

/// Whether the file was submitted. The inner error is this feed's alone: there is no room for its file.
async fn on_changed(fc: &FeedCtx<'_>, c: ChangedFile) -> Result<Result<bool, CheckError>> {
    let state = fc.state;
    let feed = fc.feed().to_string();
    let now = fc.now;
    let identical = fc.before.newest_blob.as_deref() == Some(c.file.blake3());
    let times = change_times_of(&fc.before.st, c.file.blake3(), &c.change_times, now);
    let new_last = LastRun {
        updated_at: c.updated_at,
        version: c.version.clone(),
        state: c.state.clone(),
    };
    let b3 = c.file.blake3().to_string();
    if identical {
        // The same blob as the newest run's: unchanged, but the file's state is kept (feeds.md
        // §3 step 3); a full download (the `! Expires:` floor counts from it). A first check
        // whose bytes differ from `seen_blake3` still records its change.
        let seen = Seen {
            blob: Some(b3.clone()),
            version: Some(c.version.clone()),
            full: true,
        };
        // The verified bytes restore the stored copy when it is missing or damaged; a healthy
        // one is left as it is. A repair that fails is only logged: the check stays unchanged.
        let intact = {
            let (d, b, size) = (state.data_dir.clone(), b3.clone(), c.file.size());
            tokio::task::spawn_blocking(move || crate::blobs::text_matches(&d, &b, size)).await?
        };
        let repair = if intact {
            drop(c.file);
            None
        } else {
            Some(c.file.compressed().await)
        };
        let f = feed.clone();
        let b = b3.clone();
        let sgen = fc.source_gen;
        let data_dir = state.data_dir.clone();
        let retry = state
            .db
            .write(move |db| {
                let tx = db.transaction()?;
                let repaired = repair.is_some();
                let mut retry = false;
                if store::source_current(&tx, &f, sgen)? {
                    store::set_seen_blake3(&tx, &f, &b)?;
                    let restored = match repair {
                        Some(Ok(mut file)) => crate::blobs::store_staged(&data_dir, &mut file),
                        Some(Err(e)) => Err(anyhow::Error::from(e)),
                        None => Ok(()),
                    };
                    if let Err(e) = restored {
                        tracing::warn!(
                            feed = %f,
                            error = %format!("{e:#}"),
                            "restoring a feed's stored download failed"
                        );
                    } else if repaired {
                        // A parser replay or a settings edit that had no file to read has one now.
                        super::replay::forget_failure(&tx, &f)?;
                        retry = true;
                    }
                }
                tx.commit()?;
                Ok::<_, anyhow::Error>(retry)
            })
            .await?;
        if retry {
            state.feeds.recheck_when_free(&feed);
        }
        let submitted = on_unchanged(fc, c.bytes, c.method, times, Some(new_last), seen).await?;
        return Ok(Ok(submitted));
    }
    settle_bare_ips(fc, &c.file).await?;
    let mut file = match c.file.compressed().await {
        Err(e) if e.kind() == std::io::ErrorKind::StorageFull => {
            let e = anyhow!("cannot compress the list: {e}");
            return Ok(Err(CheckError::Failed(e)));
        }
        r => r?,
    };
    let obs = obs_of(now, &times);
    // The new file's `! Expires:` is known once it is parsed: its run applies the floor
    // (feeds.md §5).
    let download = Download {
        at: Some(now),
        expires_s: None,
    };
    let tr = fc.train(0, Some(&obs), download);
    let data_dir = state.data_dir.clone();
    let rec = CheckRecord {
        feed: feed.clone(),
        at: now,
        duration_ms: fc.duration_ms,
        method: c.method.to_string(),
        ok: true,
        changed: true,
        bytes: c.bytes,
        version: Some(c.version.clone()),
        predicted_rate: tr.predicted,
        error: None,
        changes: times.clone(),
        origin: "check",
        provider_check_id: fc.provider_check_id,
    };
    let f = feed.clone();
    let alerts = state.alerts.clone();
    let sgen = fc.source_gen;
    let stale_in = fc.stale_input(&tr);
    let ask = tr.ask;
    let (s2, trained) = (state.clone(), tr.learner);
    let adopted_at = crate::util::ts(&now);
    let stored = state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            if !store::source_current(&tx, &f, sgen)? {
                // Deleted or edited meanwhile: the staged file goes with `file`.
                return Ok::<_, anyhow::Error>(None);
            }
            let blob = adopt(
                &tx,
                &data_dir,
                &mut file,
                crate::blobs::kind::DOWNLOAD,
                &adopted_at,
            )?;
            store::record_check(&tx, &rec)?;
            store::set_ask(&tx, &f, ask)?;
            store::set_seen_blake3(&tx, &f, &blob)?;
            store::set_run_owed(&tx, &f, true)?;
            let mut ch = AlertChanges::default();
            alerts.resolve_in(
                &tx,
                &format!("feed_down:{f}"),
                Some(&json!({"cleared": s2.clock.now_ts()})),
                &mut ch,
            )?;
            stale::after_check(&tx, &alerts, &stale_in, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            // In the writer, before any later transaction (a retarget among them) can run.
            if let Some(l) = trained {
                s2.feeds.install_learner(&f, l);
            }
            Ok(Some((blob, ch)))
        })
        .await?;
    let Some((blob, ch)) = stored else {
        tracing::info!(feed = %feed, "the feed was deleted or its source changed during the check; nothing was stored");
        return Ok(Ok(false));
    };
    state.alerts.announce(ch);
    state.feeds.set_ask(&feed, ask);
    metrics::check(state, &feed, true).await;
    state.feeds.submit(
        state,
        &feed,
        Work::Download(DownloadInput {
            blob,
            version: c.version,
            updated_at: c.updated_at,
            downloaded_at: now,
            state: c.state,
            source_gen: sgen,
        }),
    );
    Ok(Ok(true))
}

/// Stores whether a new feed keeps bare addresses, where its format was given and no probe has seen
/// the file: it does if its first file is a list of those ([`FormatOptions::for_download`]). A feed
/// that has accepted a file keeps what it does.
///
/// [`FormatOptions::for_download`]: crate::config::model::FormatOptions::for_download
async fn settle_bare_ips(fc: &FeedCtx<'_>, file: &StagedFile) -> Result<()> {
    use crate::config::{EntityKind, feed_live, model::FormatOptions, store as config};
    let unset = |f: &FeedDef| {
        let options = f.stored.as_ref().and_then(|s| s.get("format_options"));
        FormatOptions::default().effective(f.format).bare_ips.is_some()
            && options.and_then(|o| o.get("bare_ips")).is_none()
    };
    let (state, id) = (fc.state, fc.def.id.clone());
    if !unset(fc.def) {
        return Ok(());
    }
    let new = state
        .db
        .read(move |c| {
            let sql =
                "SELECT NOT EXISTS (SELECT 1 FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted')";
            Ok::<_, anyhow::Error>(c.query_row(sql, [&id], |r| r.get::<_, bool>(0))?)
        })
        .await?;
    if !new {
        return Ok(());
    }
    let path = file.path().to_path_buf();
    let found = tokio::task::spawn_blocking(move || {
        picket_rules::detect::detect_format_reader(|| std::fs::File::open(&path).map(std::io::BufReader::new))
    })
    .await??;
    if found.candidates.is_empty() {
        // Nothing in it, or no list: the next file tells.
        return Ok(());
    }
    let (id, clock, source_gen) = (fc.def.id.clone(), state.clock.clone(), fc.source_gen);
    state
        .config
        .change(move |tx| {
            // Not for a feed that reads another source by now.
            let current = store::source_current(tx, &id, source_gen)?;
            let Some(before) = config::load_feed(tx, &id)?.filter(|f| current && unset(f)) else {
                return Ok(());
            };
            let mut next = before.clone();
            // Only this option: another one that is unset was reset to what feeds inherit.
            let start = FormatOptions {
                bare_ips: FormatOptions::for_download(next.format, Some(found.addresses_only)).bare_ips,
                ..FormatOptions::default()
            };
            if let Some(stored) = &mut next.stored {
                feed_live::with_starting_options(stored, &start);
            }
            let next = feed_live::resolve_feed_definition(&next).map_err(crate::error::CoreError::Invalid)?;
            config::write_feed(tx, &next)?;
            let diff = crate::config::journal::diff(
                Some(&feed_live::feed_body(&before)?),
                Some(&feed_live::feed_body(&next)?),
            );
            crate::config::journal::record(tx, clock.now(), None, "system", EntityKind::Feed, &id, &diff)?;
            Ok(())
        })
        .await?;
    Ok(())
}

async fn on_unchanged(
    fc: &FeedCtx<'_>,
    bytes: u64,
    method: &'static str,
    times: Vec<ChangeTime>,
    new_last: Option<LastRun>,
    seen: Seen,
) -> Result<bool> {
    let state = fc.state;
    let feed = fc.feed().to_string();
    let now = fc.now;
    let before = fc.before;
    let obs = obs_of(now, &times);
    // A full download moves the `! Expires:` floor (feeds.md §5); the file is the same, so its
    // `! Expires:` is too.
    let download = if seen.full {
        Download {
            at: Some(now),
            expires_s: before.st.expires_s,
        }
    } else {
        Download::previous(before)
    };
    let tr = fc.train(0, Some(&obs), download);
    // The run that read what this check saw (feeds.md §3 step 2): the module's version, or the
    // identical blob.
    let matched = {
        let (f, blob, version) = (feed.clone(), seen.blob.clone(), seen.version.clone());
        state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(store::newest_matching(
                    c,
                    &f,
                    blob.as_deref(),
                    version.as_deref(),
                )?)
            })
            .await?
    };
    // The file served isn't the one last seen: an edit made in between did not judge it
    // (`store::run_to_regate`).
    let look_again = seen.blob.is_some() && seen.blob != before.st.seen_blake3;
    let held = before
        .newest_download
        .as_ref()
        .filter(|r| r.status == Some(RunStatus::Held));
    // A held run is confirmed only if it is the run the source still serves, it has waited
    // `confirm_after`, and this wasn't the `http` Range rung. No wait confirms one held because the
    // new parser or new settings let more through, while the feed's entries are still what the
    // earlier ones made and the bundles that need it are the ones it was judged by.
    let parser_held = match &matched {
        Some(m) => {
            let (f, m, modules) = (feed.clone(), m.clone(), state.config.modules.clone());
            state
                .db
                .read(move |c| super::replay::waits_for_admin(c, &modules, &f, &m))
                .await?
        }
        None => false,
    };
    let confirm = matched
        .as_ref()
        .filter(|m| m.status == Some(RunStatus::Held))
        .filter(|_| !parser_held)
        .and_then(|m| {
            let since = before
                .st
                .held_since
                .or(m.downloaded_at.as_deref().and_then(crate::util::parse_ts))?;
            // Not by a clock that may be ahead for a moment.
            let waited = !state.clock.just_stepped()
                && now - since
                    >= jiff::SignedDuration::from_secs(crate::util::sat_i64(
                        fc.def.update_gates.confirm_after.as_secs(),
                    ));
            (waited && method != "range").then_some(m.id)
        });
    // `confirmed_at` goes on the matched run; a held one only by its confirmation, which the
    // Confirm run records.
    let confirmed = matched
        .as_ref()
        .filter(|m| m.status != Some(RunStatus::Held))
        .map(|m| m.id);
    // A full download identical to another run while one is held: the source no longer serves
    // the held run, so it can never be confirmed; it is superseded (feeds.md §5).
    let supersede = match (&seen.blob, held, &matched) {
        (Some(_), Some(h), Some(m)) if m.id != h.id => Some((h.id, m.id)),
        _ => None,
    };
    let rec = CheckRecord {
        feed: feed.clone(),
        at: now,
        duration_ms: fc.duration_ms,
        method: method.to_string(),
        ok: true,
        changed: false,
        bytes,
        version: seen.version.clone(),
        predicted_rate: tr.predicted,
        error: None,
        changes: times,
        origin: "check",
        provider_check_id: fc.provider_check_id,
    };
    let f = feed.clone();
    let alerts = state.alerts.clone();
    let full_at = seen.full.then_some(now);
    let expires = before.st.expires_s;
    let sgen = fc.source_gen;
    let ask = tr.ask;
    let stale_in = fc.stale_input(&tr);
    let (s2, trained) = (state.clone(), tr.learner);
    let stored = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !store::source_current(&tx, &f, sgen)? {
                return Ok::<_, anyhow::Error>(None);
            }
            store::record_check(&tx, &rec)?;
            store::set_run_owed(&tx, &f, confirm.is_some())?;
            store::set_ask(&tx, &f, ask)?;
            if let Some(l) = &new_last {
                store::set_last(&tx, &f, Some(l))?;
            }
            if let Some(at) = full_at {
                store::set_download(&tx, &f, at, expires)?;
            }
            if let Some(id) = confirmed {
                store::confirm_run(&tx, id, now)?;
            }
            let mut ch = AlertChanges::default();
            if let Some((h, by_run)) = supersede {
                let n = tx.execute(
                    "UPDATE feed_runs SET status = 'rejected', gate = 'superseded', error = ?2, resolution_json = ?3
                     WHERE id = ?1 AND status = 'held'",
                    rusqlite::params![
                        h,
                        "superseded: the source serves an earlier version again",
                        store::Resolution::new("superseded", "check", by_run, None, s2.clock.now_ts()).json()
                    ],
                )?;
                if n > 0 {
                    store::set_held_since(&tx, &f, None)?;
                    alerts.resolve_in(
                        &tx,
                        &format!("feed_held:{f}"),
                        Some(&json!({"superseded": h, "by": "the source serves an earlier version again"})),
                        &mut ch,
                    )?;
                }
            }
            alerts.resolve_in(
                &tx,
                &format!("feed_down:{f}"),
                Some(&json!({"cleared": s2.clock.now_ts()})),
                &mut ch,
            )?;
            stale::after_check(&tx, &alerts, &stale_in, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            if let Some(l) = trained {
                s2.feeds.install_learner(&f, l);
            }
            Ok(Some(ch))
        })
        .await?;
    let Some(ch) = stored else {
        tracing::info!(feed = %feed, "the feed was deleted or its source changed during the check; nothing was stored");
        return Ok(false);
    };
    if look_again {
        state.feeds.recheck_when_free(&feed);
    }
    state.alerts.announce(ch);
    state.feeds.set_ask(&feed, ask);
    if let Some(at) = full_at {
        state.feeds.set_floor(
            &feed,
            Download {
                at: Some(at),
                expires_s: expires,
            }
            .floor(),
        );
    }
    metrics::check(state, &feed, true).await;
    if let Some(run_id) = confirm {
        state.feeds.submit(
            state,
            &feed,
            Work::Confirm {
                run_id,
                at: now,
                source_gen: sgen,
            },
        );
        return Ok(true);
    }
    Ok(false)
}

fn feed_down_spec(
    feed: &str,
    def: &FeedDef,
    provider: &str,
    error: &str,
    cause: &CheckError,
    since: Timestamp,
) -> RaiseSpec {
    let missing = matches!(cause, CheckError::Missing);
    let what = match cause {
        CheckError::OverDownloadLimit(_) => "the list is over the download limit",
        _ => "every check is failing",
    };
    RaiseSpec::new(
        "feed_down",
        Severity::Warning,
        format!("feed_down:{feed}"),
        format!("Feed {}: {what}", def.name),
        json!({"since": crate::util::ts(&since), "last_error": error, "file_gone": missing, "provider": provider}),
    )
    .feed(feed.to_string())
    .feed_provider(provider.to_string())
}

/// A failed check of a feed: recorded, its error backoff, and `feed_down` once every check of
/// it has failed for its threshold, unless the provider is failing as a whole. A file over the
/// download limit raises `feed_down` at once, also when the provider's every file is: it doesn't
/// shrink by trying again.
async fn on_failure(fc: &FeedCtx<'_>, e: CheckError, suppress_down: bool) -> Result<()> {
    let state = fc.state;
    let feed = fc.feed().to_string();
    let now = fc.now;
    let before = fc.before;
    let failures = before.st.failures.saturating_add(1);
    let since = before.st.failing_since.unwrap_or(now);
    let over_limit = matches!(e, CheckError::OverDownloadLimit(_));
    let error = match &e {
        CheckError::RateLimited { until } => {
            let max = picket_api::time::saturating_add(now, crate::modules::download::dates::MAX_COOLDOWN);
            let until = (*until).min(max).max(now);
            format!("rate limited until {}", crate::util::ts(&until))
        }
        CheckError::Missing | CheckError::NothingDownloaded => e.to_string(),
        CheckError::RouteUnavailable(why) => crate::util::sanitize_for_message(why, MAX_ERROR),
        CheckError::OverDownloadLimit(over) => over.to_string(),
        CheckError::Failed(err) => crate::util::sanitize_for_message(&format!("{err:#}"), MAX_ERROR),
    };
    // Failed checks never train the model (feed-scheduling.md §4); the ask is the backoff.
    let tr = fc.train(failures, None, Download::previous(before));
    let rec = CheckRecord {
        feed: feed.clone(),
        at: now,
        duration_ms: fc.duration_ms,
        method: "error".to_string(),
        ok: false,
        changed: false,
        bytes: 0,
        version: None,
        predicted_rate: None,
        error: Some(error.clone()),
        changes: vec![],
        origin: "check",
        provider_check_id: fc.provider_check_id,
    };
    let f = feed.clone();
    let spec = feed_down_spec(&feed, fc.def, &fc.pdef.id, &error, &e, since);
    let threshold = if over_limit {
        Duration::ZERO
    } else {
        state
            .settings()
            .alerts
            .threshold(crate::alerts::delayed::FEED_DOWN)
    };
    let alerts = state.alerts.clone();
    let (modules, provider) = (state.config.modules.clone(), fc.pdef.id.clone());
    let sgen = fc.source_gen;
    let ask = tr.ask;
    let stored = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !store::source_current(&tx, &f, sgen)? {
                return Ok::<_, anyhow::Error>(None);
            }
            store::record_check(&tx, &rec)?;
            store::set_ask(&tx, &f, ask)?;
            let mut ch = AlertChanges::default();
            let open = if super::waiting::is_unchecked(&tx, &modules, &provider, Some(&f))? {
                false
            } else if suppress_down && !over_limit {
                // The provider's alert covers this failure, but one already open must not keep
                // giving an earlier cause (a limit raised since).
                crate::alerts::Alerts::is_open_in(&tx, &spec.dedupe_key)?
            } else {
                alerts.condition_in(&tx, &spec, Some(since), threshold, now, &mut ch)?
            };
            if open {
                alerts.refresh_open_in(&tx, &spec, &mut ch)?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok(Some(ch))
        })
        .await?;
    let Some(ch) = stored else {
        return Ok(());
    };
    state.alerts.announce(ch);
    state.feeds.set_ask(&feed, ask);
    metrics::check(state, &feed, false).await;
    // Loud when it begins to fail, not at each check while it lasts, nor for each file of a provider
    // that fails as a whole: one that still fails once its provider doesn't is named then.
    if before.st.failures <= fc.provider_failures && !suppress_down {
        tracing::warn!(feed = %feed, failures, error = %error, "feed check failed");
    } else {
        tracing::info!(feed = %feed, failures, error = %error, "feed check failed");
    }
    Ok(())
}

/// How long a voided check's provider waits before its next check (the config reload that
/// follows the change makes it due as the edit needs).
const VOID_RETRY: jiff::SignedDuration = jiff::SignedDuration::from_secs(5);

/// A check whose provider changed or was deleted while it ran: nothing it observed was stored.
/// The retry holds through the check's end until the edit's reload replaces it (#45).
fn void(state: &SharedState, provider: &str) {
    tracing::info!(provider = %provider, "the feed provider was deleted or its source changed during the check; nothing was stored");
    state.feeds.retry_at(provider, state.clock.now() + VOID_RETRY);
}

/// The start of a feed's epoch, and the first good check in it.
#[derive(Clone, Copy)]
struct Began {
    epoch: Timestamp,
    first: Timestamp,
}

async fn epoch_began(state: &SharedState, feed: &str) -> Result<Option<Began>> {
    let feed = feed.to_owned();
    state
        .db
        .read(move |c| {
            let (epoch, first): (Option<String>, Option<String>) = c.query_row(
                "SELECT s.epoch_at, min(c.t) FROM feed_checks c JOIN feed_state s ON s.feed_id = c.feed_id
                 WHERE c.feed_id = ?1 AND c.ok = 1 AND c.method <> 'bootstrap' AND c.t >= s.epoch_at",
                [feed],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let at = |t: Option<String>| crate::util::parse_ts(&t?);
            let began = at(epoch).zip(at(first));
            Ok::<_, anyhow::Error>(began.map(|(epoch, first)| Began { epoch, first }))
        })
        .await
}

/// Records a feed's warm start for its epoch (feed-scheduling.md §6), read in the check's
/// light-lane job: each change becomes an exact change time, between two `bootstrap` checks (the
/// start of the span read, and now) so the span counts as observed, and the staleness reference
/// is frozen from the warm-started model (§8). A module without history (`http`) starts from
/// the provider's other feeds at ⅕ weight instead.
///
/// `began`: if the epoch has had a good check before this. The history then ends at that one, and the model takes the
/// checks since then after it.
async fn warm_start(
    state: &SharedState,
    pdef: &FeedProviderDef,
    def: &FeedDef,
    source_gen: Option<i64>,
    now: Timestamp,
    began: Option<Began>,
    times: &[ChangeTime],
) {
    let feed = def.id.as_str();
    let until = began.map_or(now, |b| b.first);
    let mut exact: Vec<Timestamp> = times
        .iter()
        .filter_map(|t| match t {
            ChangeTime::Exact(x) if *x < until => Some(*x),
            _ => None,
        })
        .collect();
    exact.sort();
    if exact.is_empty() {
        // No history: the provider's other feeds' tables at ⅕ weight, if any, on a copy put in
        // place with the warm start's record.
        let sibling = state
            .feeds
            .provider_feeds(&pdef.id)
            .into_iter()
            .filter(|f| f.id != feed)
            .find_map(|f| state.feeds.learner(&f.id).filter(|l| l.prev_ok.is_some()));
        let warmed = sibling.and_then(|s| {
            let mut l = state.feeds.learner(feed).unwrap_or_default();
            l.prev_ok.is_none().then(|| {
                l.warm_from(&s);
                l
            })
        });
        let (f, sgen, s2) = (feed.to_string(), source_gen, state.clone());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort background state persistence"
        )]
        let _ = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if store::source_current(&tx, &f, sgen)? {
                    store::set_warm_started(&tx, &f, now)?;
                    tx.commit()?;
                    if let Some(l) = warmed {
                        s2.feeds.install_learner(&f, l);
                    }
                }
                Ok::<_, anyhow::Error>(())
            })
            .await;
        return;
    }
    let span_start = if exact.len() >= picket_provider_sdk::download::HISTORY_CHANGES {
        picket_api::time::saturating_sub(exact[0], jiff::SignedDuration::from_secs(1))
    } else {
        until - jiff::SignedDuration::from_hours(24 * (picket_provider_sdk::download::HISTORY_DAYS))
    };
    let end = until - jiff::SignedDuration::from_millis(1);
    // What is older than the epoch isn't replayed.
    let end = began.map_or(end, |b| end.max(b.epoch));
    let a = CheckRecord {
        feed: feed.to_string(),
        at: span_start,
        duration_ms: 0,
        method: "bootstrap".into(),
        ok: true,
        changed: false,
        bytes: 0,
        version: None,
        predicted_rate: None,
        error: None,
        changes: vec![],
        origin: "bootstrap",
        provider_check_id: None,
    };
    let b = CheckRecord {
        at: end,
        changed: true,
        changes: exact.iter().map(|t| ChangeTime::Exact(*t)).collect(),
        origin: "history",
        ..a.clone()
    };
    // Train a fresh model first (a copy, put in place once stored). The learner takes the
    // history change by change (#190, `Obs::history`), so the candidates are compared on what
    // each learned from the changes before, as the daily rebuild does when it replays these two
    // records (their changes' origin is `history`). That
    // refits up to once per change (a few ms for 20 changes), so off the async workers, as the
    // rebuild's replay is.
    let k = state.feeds.learner(feed).map(|o| o.k);
    let (from, changes, count) = (schedule::to_secs(span_start), b.changes.clone(), exact.len());
    let trained = tokio::task::spawn_blocking(move || {
        let mut l = super::Learner::new();
        if let Some(k) = k {
            l.k = k;
        }
        l.observe(
            &Obs {
                t: from,
                exact: vec![],
                interval: false,
                history: false,
            },
            false,
        );
        // The staleness reference is the model as it stood right after the last change
        // (feed-scheduling.md §8), taken in the same pass: not the model at its end, which has
        // also observed the quiet span since (so the silence would explain itself). `n` is
        // averaged over the part of the 60 days before that change the warm start read, not
        // over 60 days (about one false alert per D days).
        let history = Obs {
            history: true,
            ..obs_of(end, &changes)
        };
        let at_change = l.observe_to_last_change(&history, true);
        let reference = at_change
            .map(|a| stale::Reference::new(a.frozen, a.t, count, (a.t - from) / 86_400.0, a.pattern));
        (l, reference)
    })
    .await;
    let (l, reference) = match trained {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(feed = %feed, error = %e, "the warm start's training failed; nothing stored");
            return;
        }
    };
    let (a2, b2, f, s2) = (a.clone(), b.clone(), feed.to_string(), state.clone());
    let r = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !store::source_current(&tx, &f, source_gen)? {
                return Ok::<_, anyhow::Error>(false);
            }
            // Not checks of the feed: its health (`last_ok_at`, `failures`) stays as it is.
            store::insert_check(&tx, &a2)?;
            store::insert_check(&tx, &b2)?;
            store::set_warm_started(&tx, &f, now)?;
            store::set_warm_span(&tx, &f, Some(span_start))?;
            // A change since then has left a newer one.
            let newer = began.is_some() && store::load_state(&tx, &f)?.stale_ref.is_some();
            if let Some(r) = reference.as_ref().filter(|_| !newer) {
                store::set_stale_ref(&tx, &f, Some(&r.to_json()))?;
            }
            tx.commit()?;
            s2.feeds.install_learner(&f, l);
            Ok(true)
        })
        .await;
    if !matches!(r, Ok(true)) {
        return;
    }
    if began.is_some() {
        state.feeds.rebuild_learner(state, feed, &pdef.id).await;
    }
    tracing::info!(feed = %feed, changes = exact.len(), "warm-started the feed's schedule from its history");
}

/// Picks each `dynamic` provider's `k` once a week: each feed replays its last
/// 28 days alone with simulated checks, from no earlier than its own checks
/// ([`schedule::learner::k_replay_starts`]), and the provider takes the most aggressive of the
/// feeds' choices that keeps the provider's own replay within the budget
/// ([`schedule::learner::provider_k_choice`]). A feed without a successful check, or with less than
/// a day of them, sits the choice out; with no feed left, the provider keeps its `k` and tries
/// again at the next daily run. The choice is recorded with what the planning budget did to it
/// ([`schedule::KChoiceRecord`], the provider status's `k_choice`): a slowdown it forced, or no
/// `k` fitting, is logged at warn with each feed's estimated cost
/// ([`schedule::backtest::weekly_choice`]).
pub async fn choose_ks(state: &SharedState) {
    let providers: Vec<FeedProviderDef> = state
        .feeds
        .with(|i| {
            i.providers
                .values()
                .filter_map(|p| p.def.clone())
                .filter(|d| d.enabled && matches!(d.trigger, Trigger::Dynamic { .. }))
                // One that waits for its plugin stays as it is.
                .filter(|d| state.feeds.registry().waiting(&d.module).is_none())
                .collect()
        })
        .unwrap_or_default();
    let now = state.clock.now();
    for p in providers {
        let feeds: Vec<FeedDef> = state
            .feeds
            .provider_feeds(&p.id)
            .into_iter()
            .filter(|f| f.enabled)
            .collect();
        let due = feeds.iter().any(|f| {
            state.feeds.learner(&f.id).is_some_and(|l| {
                l.k_chosen_at
                    .is_none_or(|t| !(0.0..7.0 * 86_400.0).contains(&(schedule::to_secs(now) - t)))
            })
        });
        if !due {
            continue;
        }
        // The source the replay reads: a choice made from it is stored only while it is current.
        let pid = p.id.clone();
        let Ok(source_gen) = state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::load_provider_state(c, &pid)?.source_gen))
            .await
        else {
            continue;
        };
        if state
            .feeds
            .provider_def(&p.id)
            .is_none_or(|d| d.module != p.module || d.config != p.config || d.proxy != p.proxy)
        {
            continue;
        }
        let Ok(inputs) = replay_inputs(state, &p, now).await else {
            continue;
        };
        let end = schedule::to_secs(now);
        let own: Vec<_> = inputs.iter().map(|f| (f.first_check, f.warm_started)).collect();
        let mut bytes = Vec::new();
        let voting: Vec<schedule::backtest::VotingFeed> = inputs
            .into_iter()
            .zip(schedule::learner::k_replay_starts(end, &own))
            .filter_map(|(f, start)| {
                let start = start?;
                bytes.extend(f.mean_unchanged_bytes);
                Some(schedule::backtest::VotingFeed {
                    name: f.feed,
                    cost_factor: schedule::cost_factor(f.mean_unchanged_bytes),
                    obs: f.obs,
                    start,
                })
            })
            .collect();
        if voting.is_empty() {
            continue;
        }
        // The voting feeds together, for the provider's budget: their mean no-change cost.
        let mean = (!bytes.is_empty()).then(|| bytes.iter().sum::<f64>() / bytes.len() as f64);
        let pooled_cost = schedule::cost_factor(mean);
        let min = p.trigger.min_interval().as_secs() as f64;
        let names: Vec<String> = voting.iter().map(|v| v.name.clone()).collect();
        let Ok(chosen) = tokio::task::spawn_blocking(move || {
            schedule::backtest::weekly_choice(&voting, pooled_cost, end, min)
        })
        .await
        else {
            continue;
        };
        let record = chosen.map(|chosen| schedule::KChoiceRecord {
            chosen_at: crate::util::ts(&now),
            window_start: crate::util::ts(&schedule::from_unix(chosen.window_start)),
            window_end: crate::util::ts(&now),
            voting_feeds: names,
            budget_per_day: schedule::learner::BUDGET_PER_DAY,
            choice: chosen.choice,
            feeds: chosen.impacts,
        });
        // Stored only if no source edit landed during the replay (it starts a new model epoch and
        // drops the old choice); the check and the write commit together. The learners take the
        // choice in the same writer call, before any later transaction (a retarget's among them)
        // can run, and only those still there: one dropped for a new epoch isn't recreated.
        let (pid, rec, s2) = (p.id.clone(), record.clone(), state.clone());
        let ids: Vec<String> = feeds.iter().map(|f| f.id.clone()).collect();
        let current = state
            .db
            .write(move |c| {
                if !store::provider_source_current(c, &pid, source_gen)? {
                    return Ok::<_, anyhow::Error>(false);
                }
                if let Some(rec) = &rec {
                    store::set_k_choice(c, &pid, rec.choice.k, rec)?;
                }
                for id in &ids {
                    s2.feeds.with_existing_learner(id, |l| {
                        if let Some(r) = &rec {
                            l.k = r.choice.k;
                        }
                        l.k_chosen_at = Some(end);
                    });
                }
                Ok(true)
            })
            .await;
        if !matches!(current, Ok(true)) {
            continue;
        }
        if let Some(record) = &record {
            log_k_choice(&p.id, record);
        }
    }
}

/// Logs a weekly `k` choice: an ordinary one at info; one the planning budget forced (slowed, or
/// no `k` fit) at warn, with the provider, the preferred and selected `k`, the replay window, the
/// predicted checks a day and each feed's estimated change in its share caught within 2 minutes.
fn log_k_choice(provider: &str, r: &schedule::KChoiceRecord) {
    use schedule::learner::BudgetFit;
    let c = &r.choice;
    match c.budget {
        BudgetFit::Within => tracing::info!(
            provider = %provider,
            k = c.k,
            checks_per_day = ?c.checks_per_day,
            "chose the provider's schedule aggressiveness"
        ),
        BudgetFit::Slowed | BudgetFit::NoneFits => {
            let impacts: Vec<String> = r
                .feeds
                .iter()
                .map(|f| {
                    format!(
                        "{}: {:.1} % alone, {:.1} % grouped ({:+.1} points, {} changes)",
                        f.feed,
                        f.standalone_share_2min * 100.0,
                        f.grouped_share_2min * 100.0,
                        f.change_points,
                        f.changes
                    )
                })
                .collect();
            tracing::warn!(
                provider = %provider,
                k = c.k,
                preferred_k = c.preferred,
                budget = ?c.budget,
                budget_per_day = r.budget_per_day,
                checks_per_day = ?c.checks_per_day,
                preferred_checks_per_day = ?c.preferred_checks_per_day,
                window_start = %r.window_start,
                window_end = %r.window_end,
                feeds = %impacts.join("; "),
                "the planning budget made the provider's schedule less aggressive than its feeds chose"
            );
        }
    }
}

/// Replays the last `days` of a provider's feeds' recorded histories (each feed's current
/// epoch) with simulated checks, for each `k` in [`super::schedule::learner::K_CHOICES`] (or
/// just `k`), the provider checked as core checks it (feed-scheduling.md §5).
pub async fn backtest(
    state: &SharedState,
    pdef: &FeedProviderDef,
    days: i64,
    k: Option<f64>,
) -> Result<Vec<super::schedule::learner::SimResult>> {
    let now = state.clock.now();
    let inputs = replay_inputs(state, pdef, now).await?;
    let bytes: Vec<f64> = inputs.iter().filter_map(|f| f.mean_unchanged_bytes).collect();
    let mean_bytes = (!bytes.is_empty()).then(|| bytes.iter().sum::<f64>() / bytes.len() as f64);
    let cost = schedule::cost_factor(mean_bytes);
    let min = pdef.trigger.min_interval().as_secs() as f64;
    let end = schedule::to_secs(now);
    let start = end - days.clamp(1, 60) as f64 * 86_400.0;
    let obs: Vec<Vec<Obs>> = inputs.into_iter().map(|f| f.obs).collect();
    tokio::task::spawn_blocking(move || {
        let ks: Vec<f64> = match k {
            Some(k) => vec![k],
            None => super::schedule::learner::K_CHOICES.to_vec(),
        };
        schedule::backtest::replay(&obs, start, end, &ks, cost, min)
    })
    .await
    .map_err(|e| anyhow!("backtest failed: {e}"))
}

/// What a replay reads of one enabled feed of a provider (its current epoch, feed-scheduling.md
/// §4).
struct FeedReplay {
    feed: String,
    obs: Vec<Obs>,
    mean_unchanged_bytes: Option<f64>,
    /// Its first successful check in the epoch that wasn't its warm start, and when that warm
    /// start was read (Unix seconds).
    first_check: Option<f64>,
    warm_started: Option<f64>,
}

async fn replay_inputs(
    state: &SharedState,
    pdef: &FeedProviderDef,
    now: Timestamp,
) -> Result<Vec<FeedReplay>> {
    let wrong_after = state.clock.wrong_after();
    let feeds: Vec<String> = state
        .feeds
        .provider_feeds(&pdef.id)
        .into_iter()
        .filter(|f| f.enabled)
        .map(|f| f.id)
        .collect();
    state
        .db
        .read(move |c| {
            let mut out = Vec::new();
            for f in &feeds {
                let obs = schedule::epoch_observations(c, f, now, wrong_after)?;
                let mean_unchanged_bytes: Option<f64> = c.query_row(
                    "SELECT avg(bytes) FROM feed_checks WHERE feed_id = ?1 AND ok = 1 AND changed = 0 AND method <> 'bootstrap'",
                    [f],
                    |r| r.get(0),
                )?;
                let since = crate::util::ts(&store::history_since(c, f, now)?);
                let first: Option<String> = c.query_row(
                    "SELECT min(t) FROM feed_checks WHERE feed_id = ?1 AND ok = 1 AND method <> 'bootstrap' AND t >= ?2",
                    rusqlite::params![f, since],
                    |r| r.get(0),
                )?;
                let warm = store::load_state(c, f)?.warm_started_at;
                out.push(FeedReplay {
                    feed: f.clone(),
                    obs,
                    mean_unchanged_bytes,
                    first_check: first.as_deref().and_then(crate::util::parse_ts).map(schedule::to_secs),
                    warm_started: warm.map(schedule::to_secs),
                });
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_with_older_content_serves_no_run() {
        let last = LastRun {
            updated_at: Timestamp::UNIX_EPOCH,
            version: "held".into(),
            state: Value::Null,
        };
        let before = FeedBefore {
            st: FeedState {
                last: Some(last),
                ..FeedState::default()
            },
            newest_download: None,
            newest_blob: None,
            mean_unchanged_bytes: None,
            source: None,
        };
        assert_eq!(before.still_served("tree").as_deref(), Some("held"));
        assert_eq!(before.still_served(picket_git::OLDER), None);
    }

    /// A module's error can be as long as the answer it is about.
    #[test]
    fn a_failed_probe_keeps_a_short_error() {
        let probe = FileFormatProbe::failed("list.txt", &"x".repeat(1 << 20), false);
        let error = probe.error.unwrap();
        assert!(error.len() <= MAX_ERROR + '…'.len_utf8(), "{}", error.len());
    }

    const MIN: Duration = Duration::from_secs(60);

    /// A client whose every answer is this many chunks, 20 s apart.
    struct Trickle(u32);

    #[async_trait::async_trait]
    impl crate::modules::download::HttpClient for Trickle {
        async fn send(
            &self,
            req: crate::modules::download::Req,
        ) -> Result<crate::modules::download::Resp, crate::modules::download::HttpError> {
            let chunks = futures_util::stream::unfold(self.0, |left| async move {
                let left = left.checked_sub(1)?;
                tokio::time::sleep(Duration::from_secs(20)).await; // flaky-ok: a paused clock
                Some((Ok(bytes::Bytes::from_static(b"a.example\n")), left))
            });
            Ok(crate::modules::download::Resp {
                head: Default::default(),
                url: req.request.url,
                redirects: 0,
                body: Box::pin(chunks),
            })
        }
    }

    /// Runs a check that downloads `files` files of `minutes` each and then works for `own`: whether it
    /// ended well, and how long it took.
    async fn timed(files: u32, minutes: u32, own: Duration) -> (Result<(), String>, Duration) {
        let dir = tempfile::tempdir().unwrap();
        let http = std::sync::Arc::new(Trickle(minutes * 3));
        let ctx = Ctx::new(http, "p", dir.path(), 1 << 20, Default::default());
        let began = tokio::time::Instant::now();
        let limits = Limits {
            own: FILE_DEADLINE,
            ends: began + LONGEST_CHECK,
        };
        let check = async {
            for _ in 0..files {
                let req = crate::modules::download::Req::get("https://lists.example/a".parse().unwrap());
                ctx.stage(ctx.send(req).await?).await?;
            }
            tokio::time::sleep(own).await; // flaky-ok: a paused clock
            Ok(())
        };
        let r = within(&ctx, std::sync::Arc::new(|_| Ok(())), &limits, check).await;
        (r.map_err(|e| e.to_string()), began.elapsed())
    }

    /// Downloads don't count towards a check's own time, but it doesn't take longer than three hours.
    #[tokio::test(start_paused = true)]
    async fn a_checks_deadline_leaves_its_downloads_out() {
        let timed_out = Err("the check timed out".to_owned());
        let within_a_second = |took: Duration, want: Duration| {
            assert!(
                took >= want && took < want + Duration::from_secs(1),
                "{took:?}, not {want:?}"
            );
        };
        let (r, took) = timed(1, 55, 7 * MIN).await;
        assert_eq!(r, Ok(()));
        within_a_second(took, 62 * MIN);
        let (r, took) = timed(1, 55, 9 * MIN).await;
        assert_eq!(r, timed_out);
        within_a_second(took, 63 * MIN);
        let (r, took) = timed(0, 0, 9 * MIN).await;
        assert_eq!(r, timed_out);
        within_a_second(took, 8 * MIN);
        let (r, took) = timed(4, 50, MIN).await;
        assert_eq!(r, timed_out);
        within_a_second(took, 180 * MIN);
    }

    /// Downloads so many files, each in an hour less ten minutes.
    struct Downloads(u32);

    #[async_trait::async_trait]
    impl DownloadModule for Downloads {
        fn id(&self) -> &str {
            "downloads"
        }
        fn config_schema(&self) -> schemars::Schema {
            schemars::Schema::default()
        }
        fn location(&self, _: &Value) -> String {
            String::new()
        }
        fn normalize_config(&self, _: &Value) -> Result<picket_download::Normalized, String> {
            Err("not asked".into())
        }
        async fn check(
            &self,
            ctx: &Ctx,
            _: &Value,
            _: Option<&Value>,
            _: &[FileCheck],
            _: &[String],
        ) -> Result<ProviderCheck, CheckError> {
            for _ in 0..self.0 {
                let req = crate::modules::download::Req::get("https://lists.example/a".parse().unwrap());
                ctx.stage(ctx.send(req).await?).await?;
            }
            Ok(ProviderCheck::default())
        }
    }

    /// A first source whose downloads trickle in leaves the backup its half of the check, whether the backup is in
    /// use or may be from now on.
    #[tokio::test(start_paused = true)]
    async fn a_source_that_trickles_leaves_the_other_its_time() {
        for on_backup in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let reader = |files| Reader {
                module: std::sync::Arc::new(Downloads(files)),
                ctx: Ctx::new(
                    std::sync::Arc::new(Trickle(50 * 3)),
                    "p",
                    dir.path(),
                    1 << 20,
                    Default::default(),
                ),
                cfg: Value::Null,
                scope: String::new(),
            };
            let (first, backup) = (reader(9), reader(1));
            let (in_use, other) = if on_backup {
                (backup, first)
            } else {
                (first, backup)
            };
            let readers = Readers {
                in_use,
                other: Some(other),
            };
            let sources = Sources::failing_long(on_backup);
            let asked = Asked {
                warm: vec![],
                checks: vec![],
                state: None,
                select: vec![],
            };
            let lane = crate::scheduler::LightLane::new(1, 10);
            let job = lane.spawn_slotted(&[], move |slot| async move {
                let limits = Limits {
                    own: FILE_DEADLINE,
                    ends: tokio::time::Instant::now() + LONGEST_CHECK,
                };
                let room: Room = std::sync::Arc::new(|_| Ok(()));
                readers
                    .read(&sources, [&asked, &asked], &slot, &room, &limits)
                    .await
            });
            let (reading, from) = job.unwrap().await.unwrap();
            assert!(reading.outcome.is_ok(), "{:?}", reading.outcome);
            assert!(from.backup, "in use before: {on_backup}");
            assert_eq!(from.first_error.as_deref(), Some("the check timed out"));
        }
    }

    /// What a module writes into its scratch folder itself ends the check too once the disk runs short. A
    /// check without one isn't asked: it may write nothing.
    #[tokio::test(start_paused = true)]
    async fn a_check_ends_when_its_own_files_fill_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(
            std::sync::Arc::new(Trickle(1)),
            "p",
            dir.path(),
            1 << 20,
            Default::default(),
        );
        let limits = Limits {
            own: FILE_DEADLINE,
            ends: tokio::time::Instant::now() + LONGEST_CHECK,
        };
        let full: Room = std::sync::Arc::new(|more| {
            assert_eq!(more, ROOM_AHEAD);
            Err(std::io::Error::other("full"))
        });
        let check = async {
            tokio::time::sleep(MIN).await; // flaky-ok: a paused clock
            Ok(())
        };
        within(&ctx, full.clone(), &limits, check).await.unwrap();
        let check = async {
            let scratch = ctx.scratch().await?;
            std::future::pending::<()>().await;
            drop(scratch);
            Ok(())
        };
        let e = within(&ctx, full, &limits, check).await.unwrap_err();
        assert_eq!(e.to_string(), "the check stopped: full");
        drop(ctx);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// A module may give each download as changed and leave the comparison to core: the bytes it
    /// had aren't a change, or every check would teach the feed's schedule one.
    #[test]
    fn a_download_of_the_same_bytes_is_no_change() {
        let at = |s: &str| s.parse::<Timestamp>().unwrap();
        let (before, now) = (at("2026-12-01T00:00:00Z"), at("2026-12-02T00:00:00Z"));
        let st = FeedState {
            last: Some(LastRun {
                updated_at: before,
                version: "1".into(),
                state: Value::Null,
            }),
            last_ok_at: Some(before),
            seen_blake3: Some("a".into()),
            ..Default::default()
        };
        assert_eq!(change_times_of(&st, "a", &[], now), []);
        let interval = ChangeTime::Interval { lo: before, hi: now };
        assert_eq!(change_times_of(&st, "b", &[], now), [interval]);
        // A time that the module gives counts.
        let exact = ChangeTime::Exact(at("2026-12-01T12:00:00Z"));
        assert_eq!(change_times_of(&st, "a", &[exact], now), [exact]);
        // A retargeted feed's first check: only other bytes are a change.
        let first = FeedState { last: None, ..st };
        assert_eq!(change_times_of(&first, "a", &[exact], now), []);
        assert_eq!(change_times_of(&first, "b", &[], now), [interval]);
    }
}
