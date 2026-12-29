//! What a download module gets for one check of a feed provider, or one of its maintenance
//! tasks: the host's HTTP client (with the provider's proxy, trust store and resolver applied),
//! the staging directory with [`Ctx::stage_file`] (streamed, BLAKE3-hashed, bounded by the
//! decoded size cap), cancellation, the check's time, the provider's own secrets and tasks
//! ([`Ctx::store`]), and [`Ctx::listing_incomplete`], through which a module reports a listing
//! walk it couldn't finish.
//!
//! A [`StagedFile`] is either a temporary file in `staging/` (deleted when dropped unless core
//! adopts it into the blob store) or a blob already in the store (a manual feed's saved file).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use jiff::Timestamp;
use sha2::Digest;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::http::{self, HttpClient, HttpError, Req, Resp};
use super::sqs::{SqsDelivery, SqsMessage};
use super::store::{NoStore, Store};
use super::{CheckError, OverDownloadLimit};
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

/// Releases scheduler admission while a check waits for shared work and reacquires it afterwards.
#[async_trait::async_trait]
pub trait WaitSlot: Send + Sync {
    async fn released(&self, wait: futures_util::future::BoxFuture<'_, ()>);
}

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
    /// The download size cap in bytes, counted decoded (`feeds.max_download_mib`).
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
}

/// The files no feed reads yet that the host takes from a check that has their contents anyway.
#[derive(Clone)]
pub struct NewFiles {
    /// Whether the host takes this file.
    pub wanted: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// The most files it takes.
    pub most: usize,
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
        }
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
    pub async fn waiting<T: Send>(&self, fut: impl std::future::Future<Output = T> + Send) -> T {
        match &self.slot {
            Some(s) => {
                let mut future = std::pin::pin!(fut);
                let mut result = None;
                s.released(Box::pin(async {
                    result = Some(future.as_mut().await);
                }))
                .await;
                match result {
                    Some(value) => value,
                    None => future.await,
                }
            }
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

    /// A new staged file in `staging/`, written as the body streams (providers.md §2).
    pub async fn stage_file(&self) -> Result<StageWriter, HttpError> {
        StageWriter::create(&self.staging, &self.provider_id, self.max_download).await
    }

    /// Streams a response body into a new staged file; `text/html` and a body past the cap are
    /// failed checks (providers.md §2).
    pub async fn stage(&self, resp: Resp) -> Result<StagedFile, HttpError> {
        if resp.is_html() {
            return Err(HttpError::Refused(
                "the server answered with text/html (a captive portal or an error page)".into(),
            ));
        }
        let mut w = self.stage_file().await?;
        resp.stream_into(&mut w, &self.cancel).await?;
        w.finish().await
    }

    /// A new staged file in `dir`, outside a check (a manual feed's request body spooled before
    /// the save takes the feed's lock).
    pub async fn stage_in(dir: &Path, feed: &str, max: u64) -> Result<StageWriter, HttpError> {
        StageWriter::create(dir, feed, max).await
    }

    /// A new staged file written from blocking code (a module converting a download inside
    /// `spawn_blocking`), with the same hashing and cap as [`Ctx::stage_file`].
    pub fn stage_sync(&self) -> std::io::Result<SyncStageWriter> {
        SyncStageWriter::create(&self.staging, &self.provider_id, self.max_download)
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
}

impl StageWriter {
    async fn create(dir: &Path, feed: &str, max: u64) -> Result<Self, HttpError> {
        let path = dir.join(format!(
            "feed-{}-{}.part",
            safe_name(feed),
            hex::encode(rand::random::<[u8; 8]>())
        ));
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
        .map_err(|e| HttpError::Transport(format!("cannot open staging: {e}")))?
        .map_err(|e| HttpError::Staging("create", e))?;
        Ok(Self {
            path: std::mem::take(&mut temp.path),
            file: Some(tokio::fs::File::from_std(file)),
            blake3: blake3::Hasher::new(),
            sha256: sha2::Sha256::new(),
            size: 0,
            max,
        })
    }

    /// Appends bytes; past the cap the write fails and the file is removed when dropped.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
        self.size = self.size.saturating_add(chunk.len() as u64);
        if self.size > self.max {
            return Err(OverDownloadLimit(self.max).into());
        }
        self.blake3.update(chunk);
        self.sha256.update(chunk);
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| HttpError::Transport("the staged file is closed".into()))?;
        f.write_all(chunk)
            .await
            .map_err(|e| HttpError::Staging("write", e))
    }

    /// Bytes written so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Flushes and syncs the file and returns it (durable before core adopts it as a blob).
    pub async fn finish(mut self) -> Result<StagedFile, HttpError> {
        let mut f = self
            .file
            .take()
            .ok_or_else(|| HttpError::Transport("the staged file is closed".into()))?;
        f.flush().await.map_err(|e| HttpError::Staging("write", e))?;
        f.sync_all().await.map_err(|e| HttpError::Staging("sync", e))?;
        drop(f);
        let path = std::mem::take(&mut self.path);
        Ok(StagedFile {
            inner: Inner::Temp(TempFile { path }),
            gz: None,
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

/// [`StageWriter`] for blocking code.
pub struct SyncStageWriter {
    path: PathBuf,
    file: Option<std::io::BufWriter<std::fs::File>>,
    blake3: blake3::Hasher,
    sha256: sha2::Sha256,
    size: u64,
    max: u64,
}

impl SyncStageWriter {
    fn create(dir: &Path, feed: &str, max: u64) -> std::io::Result<Self> {
        let path = dir.join(format!(
            "feed-{}-{}.part",
            safe_name(feed),
            hex::encode(rand::random::<[u8; 8]>())
        ));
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
            max,
        })
    }

    /// Appends bytes; past the cap the write fails.
    pub fn write(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        self.size = self.size.saturating_add(chunk.len() as u64);
        if self.size > self.max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                OverDownloadLimit(self.max),
            ));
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
    SyncStageWriter::create(dir, feed, max)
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
            blake3: b.blake3,
            sha256: String::new(),
            size: b.size,
        }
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
        gzip_file(&t.path, &path)?;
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

/// Writes the gzip form of the file at `src` to the new file `dst`, synced.
fn gzip_file(src: &Path, dst: &Path) -> std::io::Result<()> {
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
    let done = std::io::copy(&mut input, &mut enc)
        .and_then(|_| enc.finish())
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
        assert!(matches!(over, Err(HttpError::TooLarge(9))), "{over:?}");

        cancel_while_reading(&mut ctx, |resp| resp.url.path() == "/stalled");
        let resp = ctx.send(get("stalled")).await.unwrap();
        assert!(!ctx.cancel.is_cancelled(), "nothing reads the body yet");
        let stalled = ctx.bytes_limited(resp, 10).await;
        assert!(matches!(stalled, Err(HttpError::Cancelled)), "{stalled:?}");
    }

    #[tokio::test]
    async fn staged_file_hashes_caps_and_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        let mut w = StageWriter::create(d.path(), "f", 10).await.unwrap();
        w.write(b"hello").await.unwrap();
        let f = w.finish().await.unwrap();
        assert_eq!(f.blake3(), blake3::hash(b"hello").to_hex().as_str());
        assert_eq!(f.sha256(), hex::encode(sha2::Sha256::digest(b"hello")));
        assert_eq!(f.size(), 5);
        let p = f.path().to_path_buf();
        assert!(p.exists());
        drop(f);
        assert!(!p.exists(), "a dropped staged file is removed");

        let mut w = StageWriter::create(d.path(), "f", 4).await.unwrap();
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

        let mut w = StageWriter::create(d.path(), "../x/y", 10).await.unwrap();
        w.write(b"a").await.unwrap();
        let mut f = w.finish().await.unwrap();
        assert!(f.path().starts_with(d.path()), "the feed id can't move the file");
        let p = f.take_temp_path().unwrap();
        drop(f);
        assert!(p.exists(), "a taken file stays");
    }
}
