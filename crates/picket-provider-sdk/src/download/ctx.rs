//! What a download module gets for one check of a feed provider, or one of its maintenance
//! tasks: the host's HTTP client (with the provider's proxy, trust store and resolver applied),
//! the staging directory with [`Ctx::stage_file`] (streamed, BLAKE3-hashed, bounded by the
//! decoded size cap), a scratch folder ([`Ctx::scratch`]) for source files under the module's own
//! limit ([`Ctx::download`]), cancellation, the check's time, the provider's own secrets and tasks
//! ([`Ctx::store`]), and [`Ctx::listing_incomplete`], through which a module reports a listing
//! walk it couldn't finish.
//!
//! A [`StagedFile`] is either a temporary file in `staging/` (deleted when dropped unless core
//! adopts it into the blob store) or a blob already in the store (a manual feed's saved file).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use jiff::Timestamp;
use sha2::Digest;
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::http::{self, HttpClient, HttpError, Req, Resp};
use super::sqs::{SqsDelivery, SqsMessage};
use super::store::{NoStore, Store};
use super::{CheckError, OverDownloadLimit};
use crate::http::HttpError as Fault;
use crate::{Clock, SystemClock};

/// A blob in the store, with what `manual_files` records for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobFile {
    pub blake3: String,
    pub size: u64,
    pub path: PathBuf,
    /// `manual_files.version`.
    pub version: String,
    pub saved_at: Timestamp,
}

/// The host's slots that a check runs in. Parts of a check can be away at once, also one within
/// another; the check has its slots again when the last of them is done.
#[async_trait::async_trait]
pub trait WaitSlot: Send + Sync {
    /// Runs `wait` (for shared work) without the check's slots, then takes them again.
    async fn released(&self, wait: BoxFuture<'_, ()>);
    /// Runs `download`, which may take long: the host can give the check's slots to others
    /// meanwhile, and takes them again after it.
    async fn downloading(&self, download: BoxFuture<'_, ()>);
}

/// Whether the host's disk has room for that many bytes more. The error says how much is missing.
pub type Room = Arc<dyn Fn(u64) -> std::io::Result<()> + Send + Sync>;

/// The largest source file a module can ask for ([`Ctx::download`]).
pub const MAX_SOURCE_BYTES: u64 = 4 << 30;
/// A writer asks for room again after this many bytes.
const ROOM_STEP: u64 = 16 << 20;
/// The room to ask for before writing on when the end isn't in sight: other checks write too until
/// the next time one asks.
pub const ROOM_AHEAD: u64 = 256 << 20;

/// One check's context.
pub struct Ctx {
    pub http: Arc<dyn HttpClient>,
    /// The feed provider being checked (logs, staged file names).
    pub provider_id: String,
    /// The check's time.
    pub now: Timestamp,
    /// The host's wall clock, which dates a server's cooldown.
    clock: Arc<dyn Clock>,
    /// The provider's previous successful check, if any (interval change times).
    pub last_ok: Option<Timestamp>,
    /// The most bytes of one list, counted decoded (`feeds.max_download_mib`). A source file has the
    /// limit that the module gives ([`Ctx::download`]).
    pub max_download: u64,
    pub cancel: CancellationToken,
    staging: PathBuf,
    /// The check's light-lane slots, given back while it waits on another check.
    slot: Option<Box<dyn WaitSlot>>,
    /// Set by a module whose listing walk couldn't finish (providers.md §3).
    incomplete: std::sync::Mutex<Option<String>>,
    /// The cooldown core holds for the provider's pause scope (a sibling's rate limit that
    /// started while this check ran), asked before each request ([`Ctx::cooldown`]).
    gate: Option<CooldownGate>,
    /// A server cooldown a module met in this check ([`Ctx::note_cooldown`]).
    cooldown: std::sync::Mutex<Option<Timestamp>>,
    /// The provider's own secrets and tasks ([`Ctx::store`]).
    store: Arc<dyn Store>,
    /// Matched SQS messages accumulated for this check, for modules that opt in via
    /// [`super::DownloadModule::receives_sqs_messages`].
    sqs: Option<SqsDelivery>,
    /// The files without a feed the host takes from this check ([`Ctx::with_new_files`]).
    new_files: Option<NewFiles>,
    room: Option<Room>,
    scratch: tokio::sync::OnceCell<Scratch>,
    /// The module has the scratch folder's path ([`Ctx::scratch`]).
    scratch_given: AtomicBool,
    tell_scratch: Option<Box<dyn Fn() + Send + Sync>>,
    uncounted: Uncounted,
    log_end: LogEnd,
}

/// The files no feed reads yet that the host takes from a check that has their contents anyway.
#[derive(Clone)]
pub struct NewFiles {
    /// Whether the host takes this file.
    pub wanted: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// The most files it takes.
    pub most: usize,
}

/// The last lines that a module in another process has written to its log. As text it is the end of an
/// error's sentence, or nothing.
#[derive(Clone, Debug, Default)]
pub struct LogEnd(Arc<std::sync::Mutex<VecDeque<String>>>);

impl LogEnd {
    const LINES: usize = 5;
    /// Core records 500 characters of an error.
    const LENGTH: usize = 350;

    fn lines(&self) -> std::sync::MutexGuard<'_, VecDeque<String>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds a line, without secrets.
    pub fn push(&self, line: String) {
        let mut lines = self.lines();
        lines.push_back(line);
        if lines.len() > Self::LINES {
            lines.pop_front();
        }
    }

    /// Whether one of the lines is what `wanted` looks for.
    pub fn any(&self, wanted: impl Fn(&str) -> bool) -> bool {
        self.lines().iter().any(|l| wanted(l))
    }
}

impl std::fmt::Display for LogEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The last lines say most.
        let mut end = String::new();
        for line in self.lines().iter().rev() {
            if end.is_empty() {
                end = crate::sanitize_for_message(line, Self::LENGTH);
            } else if end.len() + line.len() < Self::LENGTH {
                end = format!("{line} / {end}");
            } else {
                break;
            }
        }
        if end.is_empty() {
            return Ok(());
        }
        write!(f, ". Its log ends with: {end}")
    }
}

/// Core's side of a check's server cooldowns (providers.md §2): the provider's pause scope as
/// core holds it.
#[derive(Clone)]
pub struct CooldownGate {
    /// The end of the scope's running pause, if any: asked before each request.
    pub held: std::sync::Arc<dyn Fn() -> Option<Timestamp> + Send + Sync>,
    /// Pauses the scope at once when a module notes a cooldown ([`Ctx::note_cooldown`]), so a
    /// sibling's check already under way sends nothing more either; the check's end stores it.
    pub pause: std::sync::Arc<dyn Fn(Timestamp) + Send + Sync>,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("provider_id", &self.provider_id)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl Ctx {
    pub fn new(
        http: Arc<dyn HttpClient>,
        provider_id: &str,
        staging: &Path,
        max_download: u64,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            http,
            provider_id: provider_id.to_string(),
            now: Timestamp::now(),
            clock: Arc::new(SystemClock),
            last_ok: None,
            max_download,
            cancel,
            staging: staging.to_path_buf(),
            slot: None,
            incomplete: std::sync::Mutex::new(None),
            gate: None,
            cooldown: std::sync::Mutex::new(None),
            store: Arc::new(NoStore),
            sqs: None,
            new_files: None,
            room: None,
            scratch: tokio::sync::OnceCell::new(),
            scratch_given: AtomicBool::new(false),
            tell_scratch: None,
            uncounted: Uncounted::default(),
            log_end: LogEnd::default(),
        }
    }

    /// Asks `room` before files grow in `staging/`, so that a check ends before the disk is full.
    pub fn with_room(mut self, room: Room) -> Self {
        self.room = Some(room);
        self
    }

    /// The end of the module's log, if it runs in another process, for the errors of the host.
    pub fn log_end(&self) -> &LogEnd {
        &self.log_end
    }

    /// What the writers ask for room, for a host that runs the module in another process: they ask from
    /// there.
    pub fn room(&self) -> Option<&Room> {
        self.room.as_ref()
    }

    /// The host's wall clock.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The module has the scratch folder from now on ([`Ctx::scratch_given`]).
    pub fn note_scratch(&self) {
        self.scratch_given.store(true, Ordering::Relaxed);
        if let Some(tell) = &self.tell_scratch {
            tell();
        }
    }

    /// For a module in another process: `tell` lets the host know of [`Ctx::note_scratch`].
    #[cfg(feature = "plugin")]
    pub(crate) fn telling_scratch(mut self, tell: impl Fn() + Send + Sync + 'static) -> Self {
        self.tell_scratch = Some(Box::new(tell));
        self
    }

    /// Whether the module can have files that no writer of the context asked for room for.
    pub fn scratch_given(&self) -> bool {
        self.scratch_given.load(Ordering::Relaxed)
    }

    /// How long the check has downloaded, or waited for its slots after that: for a host whose
    /// deadline leaves this time out.
    pub fn uncounted(&self) -> Duration {
        self.uncounted.total()
    }

    /// The host adds feeds for files the check lists, and takes these files' contents from it.
    pub fn with_new_files(mut self, new: NewFiles) -> Self {
        self.new_files = Some(new);
        self
    }

    /// The files without a feed whose contents the host takes, for a module that gets them along
    /// with its listing (an archive): it adds their outcomes to the ones it was asked for, so that
    /// their new feeds don't download them again. A module that would have to request them leaves
    /// them out.
    pub fn new_files(&self) -> Option<&NewFiles> {
        self.new_files.as_ref()
    }

    /// Attaches the SQS messages that triggered this check (for modules whose
    /// [`super::DownloadModule::receives_sqs_messages`] returns `true`).
    pub fn with_sqs(mut self, delivery: SqsDelivery) -> Self {
        self.sqs = Some(delivery);
        self
    }

    /// The SQS delivery for this check, if it was triggered by SQS and the module opted into
    /// [`super::DownloadModule::receives_sqs_messages`].
    ///
    /// `None` on initial checks, backstop checks, manual "Check now", config edits, non-SQS
    /// triggers, and maintenance tasks.
    pub fn sqs(&self) -> Option<&SqsDelivery> {
        self.sqs.as_ref()
    }

    /// Convenience accessor returning the complete, non-empty slice of matched SQS messages for an
    /// incremental check. Returns `None` whenever the module should perform a full check (initial
    /// check, backstop, "Check now", edit, non-SQS run, or truncated pending buffer).
    pub fn sqs_messages(&self) -> Option<&[SqsMessage]> {
        self.sqs.as_ref().and_then(SqsDelivery::complete_messages)
    }

    /// The provider's own secrets and tasks, bound to it by the host ([`super::store`]).
    pub fn with_store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = store;
        self
    }

    /// The provider's own secrets and maintenance tasks ([`super::store`]). Without one from
    /// the host, every call fails with [`super::store::StoreError::Unavailable`].
    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    /// Asks `gate` before each request for a pause of the provider's scope that started while
    /// the check ran (core's pauses, providers.md §2).
    pub fn with_cooldown_gate(mut self, gate: CooldownGate) -> Self {
        self.gate = Some(gate);
        self
    }

    /// The server met a cooldown in this check (a `Retry-After` on `429`/`503`) until `until`:
    /// no further request of the check goes out before then ([`Ctx::cooldown`]), and core pauses
    /// the provider's scope once the check ends, even when the module kept the check's result
    /// (an `http` probe answered `429` after its download succeeded).
    pub fn note_cooldown(&self, until: Timestamp) {
        if let Ok(mut g) = self.cooldown.lock() {
            *g = Some(g.map_or(until, |u| u.max(until)));
        }
        if let Some(gate) = &self.gate {
            (gate.pause)(until);
        }
    }

    /// The cooldown a module noted in this check, if any ([`Ctx::note_cooldown`]).
    pub fn take_cooldown(&self) -> Option<Timestamp> {
        self.cooldown.lock().ok().and_then(|mut g| g.take())
    }

    /// When the provider's scope may be asked again, if not now: the later of a cooldown noted
    /// in this check and core's pause of the scope. Modules ask before every request, so a
    /// probe or a follow-up request never goes out during a cooldown.
    pub fn cooldown(&self) -> Option<Timestamp> {
        let now = self.clock.now();
        let noted = self.cooldown.lock().ok().and_then(|g| *g);
        let held = self.gate.as_ref().and_then(|g| (g.held)());
        noted.into_iter().chain(held).filter(|u| *u > now).max()
    }

    /// Sends one request of a check behind the server's cooldown: none goes out while the
    /// provider's scope cools down ([`Ctx::cooldown`]), and a `429` or `503` with a valid
    /// `Retry-After` ([`http::cooldown_of`]) is [`CheckError::RateLimited`], noted so that no
    /// later request of the check goes out either.
    pub async fn send(&self, req: Req) -> Result<Resp, CheckError> {
        self.send_with(req, http::cooldown_of).await
    }

    /// [`Ctx::send`] for a server with its own rate-limit answers: `cooldown` gives the deadline
    /// an answer received at the given time asks for.
    pub async fn send_with(
        &self,
        req: Req,
        cooldown: fn(&Resp, Timestamp) -> Option<Timestamp>,
    ) -> Result<Resp, CheckError> {
        if let Some(until) = self.cooldown() {
            return Err(CheckError::RateLimited { until });
        }
        let resp = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(HttpError::Cancelled.into()),
            response = self.http.send(req) => response?,
        };
        // The answer's own time: a `Retry-After` in seconds counts from it, not from the check's
        // start.
        let now = self.clock.now().max(self.now);
        if let Some(until) = cooldown(&resp, now) {
            resp.discard();
            self.note_cooldown(until);
            return Err(CheckError::RateLimited { until });
        }
        Ok(resp)
    }

    /// Reads the whole (decoded) body of `resp`, at most `max` bytes ([`Resp::bytes_limited`]).
    /// [`HttpError::Cancelled`] as soon as the check is cancelled, however long the server takes.
    pub async fn bytes_limited(&self, resp: Resp, max: usize) -> Result<Bytes, HttpError> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(HttpError::Cancelled),
            body = resp.bytes_limited(max) => body,
        }
    }

    /// A module's listing walk couldn't finish (`why` says how far it got): the check gives no
    /// listing, and a provider whose `files` holds globs raises
    /// `feed_provider_listing_incomplete` until a listing succeeds again (providers.md §3).
    pub fn listing_incomplete(&self, why: impl Into<String>) {
        if let Ok(mut g) = self.incomplete.lock() {
            *g = Some(why.into());
        }
    }

    /// What [`Ctx::listing_incomplete`] reported in this check, if anything.
    pub fn take_listing_incomplete(&self) -> Option<String> {
        self.incomplete.lock().ok().and_then(|mut g| g.take())
    }

    /// The light-lane slots the check runs in (core.md §3).
    pub fn with_slot(mut self, slot: impl WaitSlot + 'static) -> Self {
        self.slot = Some(Box::new(slot));
        self
    }

    /// Waits for `fut` (another check's request in flight, such as `github`'s shared `ls-refs`)
    /// without holding the check's light-lane slots, then takes them again.
    ///
    /// If the check does several things at once, it goes on without slots until the last of its waits
    /// and slow downloads is done.
    pub async fn waiting<T: Send>(&self, fut: impl Future<Output = T> + Send) -> T {
        let Some(slot) = &self.slot else {
            return fut.await;
        };
        let mut fut = std::pin::pin!(fut);
        let mut result = None;
        slot.released(Box::pin(async {
            let value = fut.as_mut().await;
            // From here on it waits for its slots.
            result = Some((value, self.uncounted.start()));
        }))
        .await;
        match result {
            Some((value, _)) => value,
            None => fut.await,
        }
    }

    /// Runs the transfer of a file, for which the host may give the check's slots to others.
    /// [`Ctx::stage`] and [`Ctx::download`] do it themselves.
    pub async fn downloading<T: Send>(&self, fut: impl Future<Output = T> + Send) -> T {
        let _uncounted = self.uncounted.start();
        let Some(slot) = &self.slot else {
            return fut.await;
        };
        let mut fut = std::pin::pin!(fut);
        let mut result = None;
        slot.downloading(Box::pin(async {
            result = Some(fut.as_mut().await);
        }))
        .await;
        match result {
            Some(value) => value,
            None => fut.await,
        }
    }

    pub fn with_now(mut self, now: Timestamp, last_ok: Option<Timestamp>) -> Self {
        self.now = now;
        self.last_ok = last_ok;
        self
    }

    /// Takes the check's time from the host's `clock` (the system clock otherwise), and dates server
    /// cooldowns with it: the host waits for their end on it.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.now = clock.now();
        self.clock = clock;
        self
    }

    /// Where the check's lists are staged.
    pub(super) fn place(&self) -> Place {
        Place {
            dir: self.staging.clone(),
            id: self.provider_id.clone(),
            max: self.max_download,
            space: Space {
                room: self.room.clone(),
                cancel: Some(self.cancel.clone()),
                ..Space::default()
            },
        }
    }

    /// A new staged list in `staging/`, written as the body streams (providers.md §2).
    pub async fn stage_file(&self) -> Result<StageWriter, HttpError> {
        StageWriter::create(self.place(), |max| OverDownloadLimit(max).into()).await
    }

    /// Streams a list into a new staged file; `text/html` and a body past the cap are
    /// failed checks (providers.md §2).
    ///
    /// The check may give its slots to others while a slow file downloads
    /// ([`DownloadModule::max_concurrent`](super::DownloadModule::max_concurrent)), and its deadline
    /// leaves the download's time out. The same goes for [`Ctx::download`].
    pub async fn stage(&self, resp: Resp) -> Result<StagedFile, HttpError> {
        let mut w = self.stage_file().await?;
        self.receive(resp, &mut w, |_, _| Ok(())).await?;
        w.finish().await
    }

    /// The check's own folder, for a source file and what the module makes of it (an unpacked
    /// database with its side files, say). It is removed with all that is in it once the check has
    /// ended and no clone of the [`Scratch`] is left: work on a blocking thread keeps one.
    ///
    /// The host looks at the free space of the disk first and then now and again, and ends the check when it
    /// runs short.
    pub async fn scratch(&self) -> Result<Scratch, HttpError> {
        if let Some(room) = &self.room {
            ask(room.clone(), ROOM_AHEAD).await?;
        }
        self.note_scratch();
        self.scratch_dir().await.cloned()
    }

    /// [`Ctx::scratch`] for a host that runs the module in another process, whose working directory it is:
    /// the module hasn't asked for it yet ([`Ctx::note_scratch`]).
    pub async fn scratch_dir(&self) -> Result<&Scratch, HttpError> {
        self.scratch
            .get_or_try_init(|| async {
                let dir = self
                    .staging
                    .join(format!("scratch-{}", new_name(&self.provider_id)));
                tokio::task::spawn_blocking(move || Scratch::create(dir))
                    .await
                    .map_err(std::io::Error::other)
                    .and_then(|r| r)
                    .map_err(|e| HttpError::Staging("create the folder for".into(), e))
            })
            .await
    }

    /// Downloads a source file, which the module makes its lists from, into the check's scratch folder.
    /// `max` is its limit in bytes ([`MAX_SOURCE_BYTES`] at most), whatever
    /// `feeds.max_download_mib` is. [`TooLarge`](crate::http::HttpError::TooLarge) if it is larger, before the download when the
    /// server gives the size.
    pub async fn download(&self, resp: Resp, max: u64) -> Result<SourceFile, HttpError> {
        self.download_checked(resp, max, |_, _| Ok(())).await
    }

    /// [`Ctx::download`], calling `check` with each chunk and the bytes so far before it is written; an
    /// error from `check` ends the download there.
    pub async fn download_checked(
        &self,
        resp: Resp,
        max: u64,
        check: impl FnMut(&[u8], u64) -> Result<(), HttpError> + Send,
    ) -> Result<SourceFile, HttpError> {
        let scratch = self.scratch_dir().await?.clone();
        let place = Place {
            dir: scratch.path().to_owned(),
            max: max.min(MAX_SOURCE_BYTES),
            ..self.place()
        };
        let mut w = StageWriter::create(place, |max| Fault::TooLarge(max).into()).await?;
        self.receive(resp, &mut w, check).await?;
        // Nothing outlasts the check, so it needn't be on the disk.
        let file = w.close(false).await?;
        Ok(SourceFile {
            file,
            _scratch: scratch,
        })
    }

    /// Streams the decoded body into `w`, chunk by chunk.
    async fn receive(
        &self,
        mut resp: Resp,
        w: &mut StageWriter,
        mut check: impl FnMut(&[u8], u64) -> Result<(), HttpError> + Send,
    ) -> Result<(), HttpError> {
        if resp.is_html() {
            return Err(Fault::Refused(
                "the server answered with text/html (a captive portal or an error page)".into(),
            )
            .into());
        }
        if let Some(size) = resp.content_length() {
            w.expect(size)?;
        }
        self.downloading(async {
            loop {
                let next = tokio::select! {
                    biased;
                    () = self.cancel.cancelled() => return Err(HttpError::Cancelled),
                    n = resp.body.next() => n,
                };
                let Some(chunk) = next.transpose()? else {
                    return Ok(());
                };
                check(&chunk, w.size().saturating_add(chunk.len() as u64))?;
                w.write(&chunk).await?;
            }
        })
        .await
    }

    /// A new staged file in `dir`, outside a check (a manual feed's request body spooled before
    /// the save takes the feed's lock).
    pub async fn stage_in(dir: &Path, feed: &str, max: u64) -> Result<StageWriter, HttpError> {
        StageWriter::create(Place::outside(dir, feed, max), |max| {
            OverDownloadLimit(max).into()
        })
        .await
    }

    /// A new staged list written from blocking code (a module converting a download inside
    /// `spawn_blocking`), with the same hashing and cap as [`Ctx::stage_file`]. Writing fails once the
    /// check has ended.
    pub fn stage_sync(&self) -> std::io::Result<SyncStageWriter> {
        SyncStageWriter::create(self.place())
    }
}

/// The time in which a check downloads or waits for its slots. What overlaps counts once.
#[derive(Debug, Default)]
struct Uncounted(std::sync::Mutex<UncountedTime>);

#[derive(Debug, Default)]
struct UncountedTime {
    total: Duration,
    running: usize,
    since: Option<Instant>,
}

impl Uncounted {
    fn time(&self) -> std::sync::MutexGuard<'_, UncountedTime> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Leaves the time out until the guard is dropped.
    fn start(&self) -> UncountedPart<'_> {
        let mut t = self.time();
        t.running += 1;
        t.since.get_or_insert_with(Instant::now);
        UncountedPart(self)
    }

    fn total(&self) -> Duration {
        let t = self.time();
        t.total + t.since.map_or(Duration::ZERO, |s| s.elapsed())
    }
}

struct UncountedPart<'a>(&'a Uncounted);

impl Drop for UncountedPart<'_> {
    fn drop(&mut self) {
        let mut t = self.0.time();
        t.running -= 1;
        if t.running == 0
            && let Some(since) = t.since.take()
        {
            t.total += since.elapsed();
        }
    }
}

/// What a writer checks as its file grows.
#[derive(Clone, Default)]
struct Space {
    room: Option<Room>,
    /// The check's cancellation, for writers on a blocking thread, which outlive the check otherwise.
    cancel: Option<CancellationToken>,
    /// The size the file will have, if that is known.
    expected: Option<u64>,
    /// The size up to which there was room.
    checked: u64,
}

impl std::fmt::Debug for Space {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Space").finish_non_exhaustive()
    }
}

impl Space {
    /// What outlasts the check: the room.
    fn kept(&self) -> Self {
        Self {
            room: self.room.clone(),
            ..Self::default()
        }
    }

    /// What to ask before the file grows to `size` by `added` bytes, if it is time to: at first for all
    /// of a file whose size is known, then as far ahead as its end is. One without a known size is small
    /// until it is larger than a step.
    fn due(&mut self, size: u64, added: u64) -> Option<(Room, u64)> {
        let room = self.room.as_ref().filter(|_| size > self.checked)?;
        let left = self
            .expected
            .and_then(|e| e.checked_sub(size - added))
            .filter(|left| *left >= added);
        let more = match left {
            Some(left) if self.checked == 0 => left,
            Some(left) => left.min(ROOM_AHEAD),
            None if size <= ROOM_STEP => ROOM_STEP,
            None => ROOM_AHEAD,
        };
        self.checked = size.next_multiple_of(ROOM_STEP);
        Some((room.clone(), more))
    }
}

/// Where a staged file goes, and its limits.
#[derive(Clone)]
pub(super) struct Place {
    dir: PathBuf,
    id: String,
    max: u64,
    space: Space,
}

impl Place {
    /// For a file outside a check.
    pub(super) fn outside(dir: &Path, id: &str, max: u64) -> Self {
        Self {
            dir: dir.to_owned(),
            id: id.to_owned(),
            max,
            space: Space::default(),
        }
    }

    /// A new file's path.
    fn path(&self) -> PathBuf {
        self.dir.join(format!("feed-{}.part", new_name(&self.id)))
    }
}

/// A check's scratch folder ([`Ctx::scratch`]).
#[derive(Clone, Debug)]
pub struct Scratch(Arc<ScratchDir>);

impl Scratch {
    fn create(dir: PathBuf) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(Arc::new(ScratchDir(dir))))
    }

    pub fn path(&self) -> &Path {
        &self.0.0
    }
}

#[derive(Debug)]
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A downloaded source file in the check's scratch folder ([`Ctx::download`]). Dropping it removes it.
/// The host takes no such file as a list: a module writes its lists with [`Ctx::stage_file`] or
/// [`Ctx::stage_sync`].
#[derive(Debug)]
pub struct SourceFile {
    file: StagedFile,
    _scratch: Scratch,
}

impl SourceFile {
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    pub fn size(&self) -> u64 {
        self.file.size()
    }

    pub fn sha256(&self) -> &str {
        self.file.sha256()
    }

    pub fn blake3(&self) -> &str {
        self.file.blake3()
    }

    /// The file as a list, when it turned out to be one. It has a list's limit then
    /// ([`Ctx::max_download`]).
    pub async fn into_list(self, ctx: &Ctx) -> Result<StagedFile, HttpError> {
        if self.size() > ctx.max_download {
            return Err(OverDownloadLimit(ctx.max_download).into());
        }
        let to = ctx.place().path();
        // The closure owns the file until it has its new place, so it goes if the check ends meanwhile.
        tokio::task::spawn_blocking(move || {
            let mut file = self.file;
            std::fs::File::open(file.path())?.sync_all()?;
            std::fs::rename(file.path(), &to)?;
            file.inner = Inner::Temp(TempFile { path: to });
            Ok(file)
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|r| r)
        .map_err(|e| HttpError::Staging("move".into(), e))
    }
}

/// A file being streamed into `staging/`: BLAKE3 and SHA-256 as it goes, and the size cap.
pub struct StageWriter {
    path: PathBuf,
    file: Option<tokio::fs::File>,
    blake3: blake3::Hasher,
    sha256: sha2::Sha256,
    size: u64,
    max: u64,
    /// The error past `max`.
    over: fn(u64) -> HttpError,
    space: Space,
}

impl StageWriter {
    async fn create(place: Place, over: fn(u64) -> HttpError) -> Result<Self, HttpError> {
        let path = place.path();
        // The blocking task owns the cleanup guard as soon as creation succeeds,
        // even if the caller drops this future while the open is in flight.
        let (file, mut temp) = tokio::task::spawn_blocking(move || {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(&path).map(|file| (file, TempFile { path }))
        })
        .await
        .map_err(|e| Fault::Transport(format!("cannot open staging: {e}")))?
        .map_err(|e| HttpError::Staging("create".into(), e))?;
        Ok(Self {
            path: std::mem::take(&mut temp.path),
            file: Some(tokio::fs::File::from_std(file)),
            blake3: blake3::Hasher::new(),
            sha256: sha2::Sha256::new(),
            size: 0,
            max: place.max,
            over,
            space: place.space,
        })
    }

    /// The file will have `size` bytes: refused before any of it is there when that is over the cap.
    fn expect(&mut self, size: u64) -> Result<(), HttpError> {
        if size > self.max {
            return Err((self.over)(self.max));
        }
        self.space.expected = Some(size);
        Ok(())
    }

    /// Appends bytes; past the cap the write fails and the file is removed when dropped.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
        self.size = self.size.saturating_add(chunk.len() as u64);
        if self.size > self.max {
            return Err((self.over)(self.max));
        }
        if let Some((room, more)) = self.space.due(self.size, chunk.len() as u64) {
            ask(room, more).await?;
        }
        self.blake3.update(chunk);
        self.sha256.update(chunk);
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| Fault::Transport("the staged file is closed".into()))?;
        f.write_all(chunk)
            .await
            .map_err(|e| HttpError::Staging("write".into(), e))
    }

    /// Bytes written so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Flushes and syncs the file and returns it (durable before core adopts it as a blob).
    pub async fn finish(self) -> Result<StagedFile, HttpError> {
        self.close(true).await
    }

    async fn close(mut self, sync: bool) -> Result<StagedFile, HttpError> {
        let mut f = self
            .file
            .take()
            .ok_or_else(|| Fault::Transport("the staged file is closed".into()))?;
        f.flush()
            .await
            .map_err(|e| HttpError::Staging("write".into(), e))?;
        if sync {
            f.sync_all()
                .await
                .map_err(|e| HttpError::Staging("sync".into(), e))?;
        }
        drop(f);
        let path = std::mem::take(&mut self.path);
        Ok(StagedFile {
            inner: Inner::Temp(TempFile { path }),
            gz: None,
            room: self.space.kept(),
            blake3: self.blake3.finalize().to_hex().to_string(),
            sha256: hex::encode(std::mem::take(&mut self.sha256).finalize()),
            size: self.size,
        })
    }
}

impl Drop for StageWriter {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Asks for room off the async threads.
async fn ask(room: Room, more: u64) -> Result<(), HttpError> {
    tokio::task::spawn_blocking(move || room(more))
        .await
        .map_err(std::io::Error::other)
        .and_then(|r| r)
        .map_err(|e| HttpError::Staging("write".into(), e))
}

/// [`StageWriter`] for blocking code.
pub struct SyncStageWriter {
    path: PathBuf,
    file: Option<std::io::BufWriter<std::fs::File>>,
    blake3: blake3::Hasher,
    sha256: sha2::Sha256,
    size: u64,
    max: u64,
    space: Space,
}

impl SyncStageWriter {
    pub(super) fn create(place: Place) -> std::io::Result<Self> {
        let path = place.path();
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path)?;
        Ok(Self {
            path,
            file: Some(std::io::BufWriter::new(file)),
            blake3: blake3::Hasher::new(),
            sha256: sha2::Sha256::new(),
            size: 0,
            max: place.max,
            space: place.space,
        })
    }

    /// Appends bytes; past the cap the write fails, and after the end of the check it is for.
    pub fn write(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        self.size = self.size.saturating_add(chunk.len() as u64);
        if self.size > self.max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                OverDownloadLimit(self.max),
            ));
        }
        if self
            .space
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(std::io::Error::other(HttpError::Cancelled));
        }
        if let Some((room, more)) = self.space.due(self.size, chunk.len() as u64) {
            room(more)?;
        }
        self.blake3.update(chunk);
        self.sha256.update(chunk);
        match self.file.as_mut() {
            Some(f) => f.write_all(chunk),
            None => Err(std::io::Error::other("the staged file is closed")),
        }
    }

    /// Flushes, syncs and returns the file.
    pub fn finish(mut self) -> std::io::Result<StagedFile> {
        let f = self
            .file
            .take()
            .ok_or_else(|| std::io::Error::other("the staged file is closed"))?;
        let f = f.into_inner().map_err(std::io::IntoInnerError::into_error)?;
        f.sync_all()?;
        drop(f);
        let path = std::mem::take(&mut self.path);
        Ok(StagedFile {
            inner: Inner::Temp(TempFile { path }),
            gz: None,
            room: self.space.kept(),
            blake3: self.blake3.finalize().to_hex().to_string(),
            sha256: hex::encode(std::mem::take(&mut self.sha256).finalize()),
            size: self.size,
        })
    }
}

impl Drop for SyncStageWriter {
    fn drop(&mut self) {
        self.file = None;
        if !self.path.as_os_str().is_empty() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A staged file in `dir` written from blocking code, outside a check (manual saves, imports).
pub fn stage_sync_in(dir: &Path, feed: &str, max: u64) -> std::io::Result<SyncStageWriter> {
    SyncStageWriter::create(Place::outside(dir, feed, max))
}

/// A new file name for `feed`.
fn new_name(feed: &str) -> String {
    format!("{}-{}", safe_name(feed), hex::encode(rand::random::<[u8; 8]>()))
}

/// A feed id as a file-name part: `[A-Za-z0-9_-]`, at most 64 characters.
fn safe_name(feed: &str) -> String {
    feed.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect()
}

/// A temporary file removed when dropped, unless taken.
#[derive(Debug)]
struct TempFile {
    path: PathBuf,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug)]
enum Inner {
    Temp(TempFile),
    Blob(PathBuf),
}

/// A downloaded (or saved) file: its hashes, its size and where it is.
#[derive(Debug)]
pub struct StagedFile {
    inner: Inner,
    /// The gzip form of a staged file, once [`StagedFile::compress`] made it.
    gz: Option<TempFile>,
    /// Asked for the gzip form.
    room: Space,
    blake3: String,
    sha256: String,
    size: u64,
}

impl Clone for StagedFile {
    /// Only a blob is cloned as itself; a temporary file can't have two owners, so its clone
    /// names the same path without owning it.
    fn clone(&self) -> Self {
        let inner = match &self.inner {
            Inner::Temp(t) => Inner::Blob(t.path.clone()),
            Inner::Blob(p) => Inner::Blob(p.clone()),
        };
        Self {
            inner,
            gz: None,
            room: Space::default(),
            blake3: self.blake3.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
        }
    }
}

/// The name of a staged file's gzip form.
fn gz_name(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(".gz");
    p.into()
}

impl StagedFile {
    /// A blob already in the store.
    pub fn from_blob(b: BlobFile) -> Self {
        Self {
            inner: Inner::Blob(b.path),
            gz: None,
            room: Space::default(),
            blake3: b.blake3,
            sha256: String::new(),
            size: b.size,
        }
    }

    /// Moves a list that a module in another process staged in `ctx`'s scratch folder, and handed over, to
    /// where `ctx` stages its own. The error says what is wrong with it.
    #[cfg(feature = "plugin")]
    pub async fn take_over(self, ctx: &Ctx) -> Result<Self, String> {
        let hash = |h: &str| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let name = self.path();
        // One name in the folder, not a way out of it.
        if name.file_name() != Some(name.as_os_str()) || !hash(&self.blake3) || !hash(&self.sha256) {
            return Err("a list without a proper name or hash".into());
        }
        if self.size > ctx.max_download {
            return Err("a list over the limit for one list".into());
        }
        let scratch = ctx.scratch_dir().await.map_err(|e| e.to_string())?;
        let place = ctx.place();
        let (from, to) = (scratch.path().join(name), place.path());
        let moved = tokio::task::spawn_blocking(move || {
            let found =
                std::fs::symlink_metadata(&from).map_err(|e| format!("a list that can't be read: {e}"))?;
            if !found.is_file() || found.len() != self.size {
                return Err("a list that isn't a file of the size it says".into());
            }
            std::fs::rename(&from, &to).map_err(|e| format!("a list that can't be moved: {e}"))?;
            Ok(Self {
                inner: Inner::Temp(TempFile { path: to }),
                room: place.space.kept(),
                ..self
            })
        });
        moved.await.map_err(|e| e.to_string())?
    }

    /// The same list for another file, as a staged file of its own: each owner stores and removes its own.
    #[cfg(feature = "plugin")]
    pub async fn linked(&self, ctx: &Ctx) -> Result<Self, String> {
        let place = ctx.place();
        let (from, to) = (self.path().to_owned(), place.path());
        let linked = tokio::task::spawn_blocking(move || {
            std::fs::hard_link(&from, &to).map(|()| Inner::Temp(TempFile { path: to }))
        });
        let linked = linked.await.map_err(|e| e.to_string())?;
        Ok(Self {
            inner: linked.map_err(|e| format!("a list that can't be used twice: {e}"))?,
            room: place.space.kept(),
            ..self.clone()
        })
    }

    pub fn blake3(&self) -> &str {
        &self.blake3
    }

    /// The SHA-256 of a streamed file (empty for a stored blob).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn path(&self) -> &Path {
        match &self.inner {
            Inner::Temp(t) => &t.path,
            Inner::Blob(p) => p,
        }
    }

    /// True while it is a temporary file in `staging/` (not yet a blob).
    pub fn is_staged(&self) -> bool {
        matches!(self.inner, Inner::Temp(_))
    }

    /// Takes the temporary file's path, so dropping no longer removes it (core moved it into
    /// the blob store). `None` for a stored blob.
    pub fn take_temp_path(&mut self) -> Option<PathBuf> {
        match &mut self.inner {
            Inner::Temp(t) => {
                let p = std::mem::take(&mut t.path);
                self.inner = Inner::Blob(p.clone());
                Some(p)
            }
            Inner::Blob(_) => None,
        }
    }

    /// Writes the gzip form of a staged file next to it (blocking): what the blob store keeps
    /// of a feed's file. Done before the writer takes the file, so [`Self::publish`] only
    /// renames (it refuses a staged file without it). Nothing for a stored blob.
    pub fn compress(&mut self) -> std::io::Result<()> {
        if self.gz.is_some() {
            return Ok(());
        }
        let Inner::Temp(t) = &self.inner else {
            return Ok(());
        };
        let path = gz_name(&t.path);
        let room = Space {
            // It is hardly larger than the file, and mostly much smaller.
            expected: Some(self.size),
            ..self.room.clone()
        };
        gzip_file(&t.path, &path, room)?;
        self.gz = Some(TempFile { path });
        Ok(())
    }

    /// [`Self::compress`] on a blocking thread: a caller does this right before the write that
    /// stores the file.
    pub async fn compressed(mut self) -> std::io::Result<Self> {
        if !self.is_staged() {
            return Ok(self);
        }
        tokio::task::spawn_blocking(move || self.compress().map(|()| self))
            .await
            .map_err(std::io::Error::other)?
    }

    /// Give the host the compressed file to publish. Both staging files remain
    /// owned here until the host has finished with them.
    ///
    /// A staged file must be compressed first ([`Self::compressed`]): the host publishes inside
    /// its database writer, which never compresses, so one that wasn't is refused (nothing is
    /// placed; dropping it removes it).
    pub fn publish(&mut self, place: impl FnOnce(&str, &Path) -> anyhow::Result<()>) -> anyhow::Result<()> {
        if !self.is_staged() {
            return Ok(());
        }
        let Some(gz) = &self.gz else {
            anyhow::bail!("a staged file is published only once compressed");
        };
        place(&self.blake3, &gz.path)?;
        self.gz.take();
        if let Some(path) = self.take_temp_path() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }
}

/// A staged file as a module in another process hands it over: its name in the check's scratch folder,
/// with its hashes and size. The host makes it its own with [`StagedFile::take_over`].
pub(super) mod handed_over {
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{Inner, Space, StagedFile};

    #[derive(Serialize, Deserialize)]
    struct File {
        name: PathBuf,
        blake3: String,
        sha256: String,
        size: u64,
    }

    pub fn serialize<S: Serializer>(f: &StagedFile, s: S) -> Result<S::Ok, S::Error> {
        File {
            name: f.path().file_name().unwrap_or_default().into(),
            blake3: f.blake3.clone(),
            sha256: f.sha256.clone(),
            size: f.size,
        }
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<StagedFile, D::Error> {
        let f = File::deserialize(d)?;
        Ok(StagedFile {
            inner: Inner::Blob(f.name),
            gz: None,
            room: Space::default(),
            blake3: f.blake3,
            sha256: f.sha256,
            size: f.size,
        })
    }
}

/// Writes the gzip form of the file at `src` to the new file `dst`, synced, while there is room.
fn gzip_file(src: &Path, dst: &Path, mut space: Space) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let mut input = std::fs::File::open(src)?;
    let out = std::io::BufWriter::with_capacity(
        64 * 1024,
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst)?,
    );
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    let mut buf = vec![0; 64 * 1024];
    let mut read = 0;
    // As far ahead as the rest of the file, never all of it: its gzip form takes less.
    space.checked = 1;
    let copied = loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e),
        };
        read += n as u64;
        let asked = space
            .due(read, n as u64)
            .map_or(Ok(()), |(room, more)| room(more));
        if let Err(e) = asked.and_then(|()| enc.write_all(&buf[..n])) {
            break Err(e);
        }
    };
    let done = copied
        .and_then(|()| enc.finish())
        .and_then(|out| out.into_inner().map_err(std::io::IntoInnerError::into_error))
        .and_then(|f| f.sync_all());
    if done.is_err() {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = std::fs::remove_file(dst);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Waits that overlap are left out once, those after one another together.
    #[tokio::test(start_paused = true)]
    async fn overlapping_waits_are_left_out_once() {
        let secs = std::time::Duration::from_secs;
        let pass = async |s| tokio::time::advance(secs(s)).await;
        let left_out = Uncounted::default();
        pass(1).await;
        assert_eq!(left_out.total(), secs(0));

        let first = left_out.start();
        pass(2).await;
        let second = left_out.start();
        pass(4).await;
        drop(first);
        assert_eq!(left_out.total(), secs(6), "the second one goes on");
        pass(8).await;
        drop(second);
        pass(16).await;
        assert_eq!(left_out.total(), secs(14), "nobody waits any more");

        let third = left_out.start();
        pass(32).await;
        drop(third);
        pass(64).await;
        assert_eq!(left_out.total(), secs(46));
    }

    /// What a module in another process says of its list isn't trusted: only a file in the check's own folder,
    /// with hashes that can be names in the blob store and within the limit, is taken.
    #[cfg(all(feature = "testkit", feature = "plugin"))]
    #[tokio::test]
    async fn a_list_is_only_taken_over_from_the_scratch_folder_with_hashes_and_within_the_limit() {
        use crate::testkit::{Reply, TestServer};

        const LIMIT: u64 = 100;
        let srv = TestServer::start(&["lists.example"], |_| Reply::status(404)).await;
        let d = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(srv.client(), "p", d.path(), LIMIT, Default::default());
        let scratch = ctx.scratch_dir().await.unwrap().path().to_owned();
        let outside = d.path().join("outside");
        std::fs::write(&outside, "secret").unwrap();
        std::fs::create_dir(scratch.join("sub")).unwrap();
        std::fs::write(scratch.join("sub/list"), "a list").unwrap();
        std::fs::write(scratch.join("list"), "a list").unwrap();

        let hash = "0123456789abcdef".repeat(4);
        let take = async |name: &str, blake3: &str, sha256: &str, size| {
            let list = StagedFile {
                inner: Inner::Blob(name.into()),
                gz: None,
                room: Space::default(),
                blake3: blake3.into(),
                sha256: sha256.into(),
                size,
            };
            list.take_over(&ctx).await
        };
        for name in ["../outside", outside.to_str().unwrap(), "sub/list", "..", ""] {
            let refused = take(name, &hash, &hash, 6).await.err();
            assert_eq!(
                refused.as_deref(),
                Some("a list without a proper name or hash"),
                "{name:?}"
            );
        }
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "secret");
        for bad in ["", &hash[1..], &hash.to_uppercase(), &"../".repeat(22)[..64]] {
            for (blake3, sha256) in [(bad, &*hash), (&*hash, bad)] {
                let refused = take("list", blake3, sha256, 6).await.err();
                assert_eq!(
                    refused.as_deref(),
                    Some("a list without a proper name or hash"),
                    "{bad:?}"
                );
            }
        }

        for (size, taken) in [(LIMIT, true), (LIMIT + 1, false)] {
            let list = "x".repeat(usize::try_from(size).unwrap());
            std::fs::write(scratch.join("large"), list).unwrap();
            let refused = take("large", &hash, &hash, size).await.err();
            let why = (!taken).then_some("a list over the limit for one list");
            assert_eq!(refused.as_deref(), why, "{size}");
        }
    }

    /// A cooldown starts and ends on the host's clock, however far the system's is from it.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn a_cooldown_runs_on_the_hosts_clock() {
        use crate::testkit::{ManualClock, Reply, TestServer};

        let srv = TestServer::start(&["lists.example"], |_| {
            Reply::status(429).header("retry-after", "600")
        })
        .await;
        let d = tempfile::tempdir().unwrap();
        let t0: Timestamp = "2001-02-03T04:05:06Z".parse().unwrap();
        let clock = ManualClock::new(t0);
        let ctx =
            Ctx::new(srv.client(), "p", d.path(), 1 << 20, Default::default()).with_clock(clock.clone());
        let ask = async || {
            let req = Req::get("https://lists.example/list.txt".parse().unwrap());
            match ctx.send(req).await {
                Err(CheckError::RateLimited { until }) => until,
                other => panic!("not rate-limited: {:?}", other.map(|r| r.status)),
            }
        };
        let minutes = std::time::Duration::from_mins;
        // The answer's own time counts, not the check's start.
        clock.advance(minutes(1));
        let until = t0 + minutes(11);
        assert_eq!(ask().await, until);
        clock.advance(minutes(9));
        assert_eq!(ask().await, until);
        assert_eq!(srv.seen().len(), 1, "nothing is sent during the cooldown");
        clock.advance(minutes(1));
        assert_eq!(ask().await, until + minutes(10));
        assert_eq!(srv.seen().len(), 2, "it is over on the host's clock");
    }

    /// A cancelled check doesn't wait for the rest of a body. Otherwise its limit and the client's
    /// errors stay as they are.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn a_body_read_ends_when_the_check_is_cancelled() {
        use crate::testkit::{Reply, ReplyBody, Staging, TestServer, cancel_while_reading};

        let srv = TestServer::start(&["lists.example"], |s| {
            let mut reply = Reply::ok("0123456789");
            if s.path == "/stalled" {
                reply.body = ReplyBody::Gated {
                    chunk: Bytes::new(),
                    release: CancellationToken::new(),
                };
            }
            reply
        })
        .await;
        let staging = Staging::new();
        let mut ctx = staging.ctx(&srv);
        let get = |path: &str| Req::get(format!("https://lists.example/{path}").parse().unwrap());

        let resp = ctx.send(get("whole")).await.unwrap();
        assert_eq!(&ctx.bytes_limited(resp, 10).await.unwrap()[..], b"0123456789");
        let resp = ctx.send(get("whole")).await.unwrap();
        let over = ctx.bytes_limited(resp, 9).await;
        assert!(
            matches!(over, Err(HttpError::Http(Fault::TooLarge(9)))),
            "{over:?}"
        );

        cancel_while_reading(&mut ctx, |resp| resp.url.path() == "/stalled");
        let resp = ctx.send(get("stalled")).await.unwrap();
        assert!(!ctx.cancel.is_cancelled(), "nothing reads the body yet");
        let stalled = ctx.bytes_limited(resp, 10).await;
        assert!(matches!(stalled, Err(HttpError::Cancelled)), "{stalled:?}");
    }

    /// A list and a source file have limits of their own, and a file that the server says is over its
    /// limit isn't read.
    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn a_source_file_has_the_limit_its_module_gives() {
        use crate::testkit::{Reply, ReplyBody, Staging, TestServer};

        let unread = CancellationToken::new();
        let never = unread.clone();
        let srv = TestServer::start(&["lists.example"], move |s| {
            let mut reply = Reply::ok(vec![b'a'; 3000]);
            if matches!(s.path.as_str(), "/announced" | "/huge") {
                // Its body never comes.
                let size = if s.path == "/huge" {
                    MAX_SOURCE_BYTES + 1
                } else {
                    3000
                };
                reply = reply.header("content-length", &size.to_string());
                reply.body = ReplyBody::Gated {
                    chunk: Bytes::new(),
                    release: never.clone(),
                };
            } else if s.path == "/unannounced" {
                reply = reply.gzip();
            }
            reply
        })
        .await;
        let staging = Staging::new();
        let mut ctx = staging.ctx(&srv);
        ctx.max_download = 2999;
        let get = async |path: &str| {
            let url = format!("https://lists.example/{path}").parse().unwrap();
            ctx.send(Req::get(url)).await.unwrap()
        };
        for path in ["announced", "unannounced"] {
            let e = ctx.stage(get(path).await).await.unwrap_err();
            assert!(
                matches!(e, HttpError::OverDownloadLimit(OverDownloadLimit(2999))),
                "{e}"
            );
            let e = ctx.download(get(path).await, 2999).await.unwrap_err();
            assert!(matches!(e, HttpError::Http(Fault::TooLarge(2999))), "{e}");
            assert!(!e.to_string().contains("max_download_mib"), "{e}");
        }
        // No module can go past the largest source file.
        let e = ctx.download(get("huge").await, u64::MAX).await.unwrap_err();
        assert!(
            matches!(e, HttpError::Http(Fault::TooLarge(MAX_SOURCE_BYTES))),
            "{e}"
        );
        let source = ctx.download(get("whole").await, 3000).await.unwrap();
        assert_eq!(source.size(), 3000);
        assert!(!ctx.scratch_given(), "the module has nothing of its own there");
        let e = source.into_list(&ctx).await.unwrap_err();
        assert!(matches!(e, HttpError::OverDownloadLimit(_)), "{e}");

        let ctx = Ctx {
            max_download: 3000,
            ..staging.ctx(&srv)
        };
        let source = ctx.download(get("whole").await, 3000).await.unwrap();
        let list = source.into_list(&ctx).await.unwrap();
        assert_eq!(list.path().parent(), Some(staging.path()));
        drop(ctx);
        assert_eq!(
            std::fs::read(list.path()).unwrap().len(),
            3000,
            "the list outlasts the check"
        );
    }

    /// The scratch folder goes with all that is in it once the check has ended and no work of it on a
    /// blocking thread is left. Such work can't write a list any more after the end.
    #[tokio::test]
    async fn the_scratch_folder_goes_with_the_check() {
        struct NoHttp;
        #[async_trait::async_trait]
        impl HttpClient for NoHttp {
            async fn send(&self, _: Req) -> Result<Resp, HttpError> {
                Err(HttpError::Cancelled)
            }
        }
        let d = tempfile::tempdir().unwrap();
        let left = || std::fs::read_dir(d.path()).unwrap().count();
        let cancel = CancellationToken::new();
        let ctx = Ctx::new(Arc::new(NoHttp), "p", d.path(), 1 << 20, cancel.clone());
        assert_eq!(left(), 0);
        let scratch = ctx.scratch().await.unwrap();
        assert!(ctx.scratch_given());
        assert_eq!(scratch.path(), ctx.scratch().await.unwrap().path());
        std::fs::create_dir(scratch.path().join("unpacked")).unwrap();
        for name in ["a.db", "a.db-wal", "unpacked/b"] {
            std::fs::write(scratch.path().join(name), "x").unwrap();
        }
        let mut list = ctx.stage_sync().unwrap();
        list.write(b"a").unwrap();
        cancel.cancel();
        drop(ctx);
        let e = list.write(b"b").unwrap_err();
        assert_eq!(e.to_string(), "cancelled");
        drop(list);
        assert!(scratch.path().join("a.db-wal").exists(), "still in use");
        drop(scratch);
        assert_eq!(left(), 0);
    }

    /// What a writer asks room for: the size of a small file, and well ahead of a large one.
    #[tokio::test]
    async fn writers_ask_for_room_as_their_files_grow() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let d = tempfile::tempdir().unwrap();
        let place = || {
            let asked = asked.clone();
            let mut place = Place::outside(d.path(), "f", u64::MAX);
            place.space.room = Some(Arc::new(move |more| {
                asked.lock().unwrap().push(more);
                if asked.lock().unwrap().len() == 4 {
                    return Err(std::io::ErrorKind::StorageFull.into());
                }
                Ok(())
            }));
            place
        };
        let taken = || std::mem::take(&mut *asked.lock().unwrap());
        let mib = vec![0u8; 1 << 20];
        let mut w = SyncStageWriter::create(place()).unwrap();
        let written = (0..64).take_while(|_| w.write(&mib).is_ok()).count();
        assert_eq!(written, 48);
        assert_eq!(taken(), [ROOM_STEP, ROOM_AHEAD, ROOM_AHEAD, ROOM_AHEAD]);

        let mut w = StageWriter::create(place(), |max| Fault::TooLarge(max).into())
            .await
            .unwrap();
        w.expect(2 << 20).unwrap();
        w.write(&mib).await.unwrap();
        w.write(&mib).await.unwrap();
        let mut small = w.finish().await.unwrap();
        assert_eq!(taken(), [2 << 20]);
        let mut w = StageWriter::create(place(), |max| Fault::TooLarge(max).into())
            .await
            .unwrap();
        w.expect(40 << 20).unwrap();
        for _ in 0..40 {
            w.write(&mib).await.unwrap();
        }
        // All of it at first, then what is left of it.
        assert_eq!(taken(), [40 << 20, 24 << 20, 8 << 20]);

        // The compressed copy asks too.
        small.compress().unwrap();
        assert_eq!(taken(), [2 << 20]);
    }

    #[tokio::test]
    async fn staged_file_hashes_caps_and_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        let mut w = Ctx::stage_in(d.path(), "f", 10).await.unwrap();
        w.write(b"hello").await.unwrap();
        let f = w.finish().await.unwrap();
        assert_eq!(f.blake3(), blake3::hash(b"hello").to_hex().as_str());
        assert_eq!(f.sha256(), hex::encode(sha2::Sha256::digest(b"hello")));
        assert_eq!(f.size(), 5);
        let p = f.path().to_path_buf();
        assert!(p.exists());
        drop(f);
        assert!(!p.exists(), "a dropped staged file is removed");

        let mut w = Ctx::stage_in(d.path(), "f", 4).await.unwrap();
        assert!(matches!(
            w.write(b"hello").await,
            Err(HttpError::OverDownloadLimit(OverDownloadLimit(4)))
        ));
        drop(w);
        assert_eq!(
            std::fs::read_dir(d.path()).unwrap().count(),
            0,
            "nothing left behind"
        );

        let mut w = Ctx::stage_in(d.path(), "../x/y", 10).await.unwrap();
        w.write(b"a").await.unwrap();
        let mut f = w.finish().await.unwrap();
        assert!(f.path().starts_with(d.path()), "the feed id can't move the file");
        let p = f.take_temp_path().unwrap();
        drop(f);
        assert!(p.exists(), "a taken file stays");
    }
}
