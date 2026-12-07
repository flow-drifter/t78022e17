//! Manual feeds (feeds.md §1 "Manual feeds", api.md §7): no provider, no trigger, their file
//! stored on core. The save (`PUT feeds/{id}/file`, editor and upload alike), the append
//! (`POST feeds/{id}/file/lines`), the read, and the run a save starts ([`run`]).
//!
//! - **A save is the download.** The body is the file itself (`text/plain` or
//!   `application/octet-stream`, gzip allowed: no JSON around it), streamed into `staging/` and
//!   BLAKE3-hashed; neither is held in RAM. A leading UTF-8 BOM is dropped; the rest must be
//!   UTF-8, else `422` naming the first line that isn't ([`body::copy_text`]). A file past the
//!   download size cap, as sent or decompressed, is `413`, checked as it streams. A feed export
//!   sent as a file is `422` (it is imported, as JSON). Nothing is stored on a refusal.
//! - The `base_version` query parameter must be the file's current `version`, and is left out
//!   only while the feed has no file (the first save); any other is `409`. Saves to one feed run
//!   one at a time.
//! - **A write is bound to the feed it was accepted for** ([`accept`]: the definition it is
//!   checked against, the source generation, and the file a stale `base_version` is refused
//!   against before the body is read, from one read; for an import into a new feed, the
//!   transaction that created it). Under the save lock the write observes the feed again
//!   ([`observe`]), and the transaction that publishes the new file, or the read that finds it
//!   unchanged, checks once more ([`still_current`]): a feed deleted meanwhile is `404` and one
//!   created again with its id `409` (even for the same text, and before a stale
//!   `base_version`); one edited so it no longer takes the write (an append to a feed now a MISP
//!   warninglist, an import into one that reads files otherwise; [`Needs`]) is `409`; then a
//!   file changed meanwhile is `409`. A refused file is neither stored nor registered, so a
//!   deletion or re-creation during a write leaves no `manual_files` row or blob reference
//!   behind and never gives the new feed the old one's file.
//! - A save identical to the feed's file makes no run. Otherwise the blob is stored and
//!   `manual_files` replaced in one transaction (whatever the run's outcome later), then the
//!   feed's run starts at once with `version` = the file's version and `updated_at` = the save
//!   time, continuing from step 3 of feeds.md §3; the run's result follows as a `feed_run` event
//!   (with `version` and `saved_at`). A write returns the file's `version` and `saved_at` (the
//!   string the run carries as `updated_at`), so the UI matches a save to its run.
//! - **Lost saves:** at start core runs each manual feed whose file isn't
//!   its newest run's blob ([`run`]), so a save whose run was lost is still ingested.
//! - An append adds each line, with a `\n` first if the file doesn't end with one; the result,
//!   separators included, past the size cap is `413` before anything changes. Each item is one
//!   line with no line break in it, else `422`.
//! - **The request body is read first** (README §2 Bounded): streamed as it arrives, still
//!   compressed, into a spool file in `staging/`, with an idle deadline ([`BODY_IDLE`]) and a
//!   total one ([`BODY_TOTAL`]), under the body cap (`408` past a deadline, `413` past the cap),
//!   and only then is the feed's save lock taken. A client that stops sending holds no lock and
//!   no blocking thread. The blocking part (decompressing and parsing the spool, writing the
//!   new file) reads a local file, and stops when the request is dropped or core shuts down.
//! - **Bounded uploads** (README §2 Bounded): at most [`MAX_UPLOADS`] saves and appends run at
//!   once, and their spools together hold at most [`SPOOL_TOTAL_SPOOLS`] times one upload's
//!   spool cap; past either, `503` (nothing is stored; the client tries again later).

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::Serialize;

use super::body::{self, BodyError};
use super::ingest::{DownloadInput, Work};
use crate::config::Actor;
use crate::modules::download::StagedFile;
use crate::modules::download::ctx::stage_sync_in;
use crate::state::SharedState;

/// Why a write was refused.
#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    #[error("no feed {0:?}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    /// Refused with the problems found, each naming its field where one is at fault (`422`, as
    /// an entity save's validation).
    #[error("{}", .0.iter().map(|i| i.message.as_str()).collect::<Vec<_>>().join("; "))]
    Issues(Vec<crate::config::validate::Issue>),
    #[error("{0}")]
    Syntax(String),
    /// `base_version` isn't the file's current version.
    #[error("the file changed since it was read (version {current}); reload it and save again")]
    Conflict { current: String },
    /// The feed was deleted and created again with its id while the write was in progress
    /// (`409`).
    #[error("the feed was deleted and created again while the file was saved; reload it and save again")]
    Replaced,
    /// The feed was edited while the write was in progress so that it no longer takes it
    /// (`409`; [`Needs`]).
    #[error("the feed was edited while the file was saved: {0}; reload it and try again")]
    Edited(&'static str),
    #[error("the file would be larger than the download size cap ({0} bytes)")]
    TooLarge(u64),
    #[error("Content-Encoding {0:?} isn't supported (gzip or none)")]
    Encoding(String),
    /// The body didn't arrive in time.
    #[error("the request body didn't arrive in time ({0})")]
    Timeout(&'static str),
    /// Too many uploads at once, or their spools use the space they share: try again later.
    #[error("{0}; try again later")]
    Busy(&'static str),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// What a write returns: the file's version afterwards, and when it was saved.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SaveResult {
    pub version: String,
    /// When the file was saved, as `GET feeds/{id}/file` gives it: the run that reads this file
    /// carries it as `updated_at` (feeds.md §1), so a save is matched to its run. An unchanged
    /// write gives the current file's; null only when the feed still has no file.
    pub saved_at: Option<String>,
    /// False when the logical file content equals the feed's stored file (an identical save that
    /// repairs a damaged blob or restores an omitted replay source may still schedule a rebuild).
    pub changed: bool,
}

/// A manual feed's file as `manual_files` records it.
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub version: String,
    pub saved_at: Timestamp,
    /// The size of its text (0 when its `blobs` registry row is missing).
    pub size: u64,
    pub blake3: String,
    /// True when `blobs` holds a registry row for `blake3`.
    pub blob_registered: bool,
}

/// What a write needs of its feed besides being the feed it was accepted for. A same-generation
/// edit may change the feed while the write is in progress, so each observation checks it again
/// ([`observe`], [`still_current`]); an edit that leaves it holding is fine.
#[derive(Clone, Debug)]
pub(crate) enum Needs {
    /// A save: a manual feed takes any file as it is.
    File,
    /// An append: a line format (a misp-warninglist feed's file is JSON).
    Lines,
    /// An import: the feed still reads files as the import was checked against: its format and
    /// effective `format_options`, and the import's own MISP list type against the feed's
    /// applied one when both are known, as at its acceptance (`transfer::reads_alike_for_import`).
    Reads(super::store::ImportBinding),
}

/// What a write of a manual feed's file was checked against, checked again in the transaction
/// that publishes the new file and in the read that observes an unchanged one
/// ([`still_current`]).
#[derive(Clone, Debug)]
pub(crate) struct Base {
    /// The feed's source generation when the request was accepted ([`accept`]), or when an
    /// import created it: a feed deleted and created again with its id has another
    /// (`feeds::store::new_source_gen`).
    pub(crate) source_gen: Option<i64>,
    /// What the write needs of the feed.
    pub(crate) needs: Needs,
    /// Its `manual_files` blob when the write read the file under the save lock: none before
    /// the first save. A row whose blob or registry entry is missing counts too so optimistic
    /// `base_version` checks stay consistent with `GET feeds/{id}/status`.
    pub(crate) blob: Option<String>,
}

/// A `manual_files` row: blob, version, save time, and its text's size while the blob is
/// registered.
type FileRow = (String, String, Timestamp, Option<u64>);

fn file_row(c: &rusqlite::Connection, feed: &str) -> anyhow::Result<Option<FileRow>> {
    let Some((b, v, at)) = super::store::manual_file(c, feed)? else {
        return Ok(None);
    };
    let size = crate::blobs::info(c, &b)?.map(|(_, size, _)| size);
    Ok(Some((b, v, at, size)))
}

/// The file a row names as `manual_files` records it.
///
/// Follows the authoritative `manual_files` row even when the underlying blob file on disk or its
/// `blobs` registry row is damaged or missing so optimistic `base_version` checks stay consistent
/// with `GET feeds/{id}/status`, `GET feeds/{id}/file` surfaces `file_unreadable`, and full
/// replacements can repair the file and registry.
fn file_of(row: Option<FileRow>) -> Option<FileInfo> {
    let (b, v, at, size) = row?;
    Some(FileInfo {
        version: v,
        saved_at: at,
        size: size.unwrap_or(0),
        blake3: b,
        blob_registered: size.is_some(),
    })
}

/// The feed's current file as `manual_files` records it, if it has one.
pub async fn file_info(state: &SharedState, feed: &str) -> anyhow::Result<Option<FileInfo>> {
    let f = feed.to_string();
    let row = state.db.read(move |c| file_row(c, &f)).await?;
    Ok(file_of(row))
}

/// The feed a write is accepted for, from one read: its definition, which the write is checked
/// against; its source generation, which every later observation checks again; its file, which
/// a stale `base_version` is refused against before the body is read; and a MISP
/// warninglist's list type (that of its applied run), which an import is checked against.
pub(crate) struct Accepted {
    pub(crate) def: crate::config::model::FeedDef,
    pub(crate) source_gen: Option<i64>,
    pub(crate) file: Option<FileInfo>,
    pub(crate) misp_type: Option<String>,
}

pub(super) enum Operation {
    Save,
    Append,
    Import {
        replace: bool,
        settings: super::transfer::QuerySettings,
    },
}

impl Operation {
    fn validate(&self, def: &crate::config::model::FeedDef) -> Result<(), SaveError> {
        match self {
            Self::Import { replace: true, .. } if !def.is_manual() => Err(SaveError::Invalid(
                "replacing a provider feed's entries is refused: its next download would undo it; merge instead".into(),
            )),
            Self::Import { settings, .. } => super::transfer::existing_query(def, settings),
            _ if !def.is_manual() => Err(SaveError::Invalid(format!(
                "{:?} is a provider feed: its file comes from its provider",
                def.id
            ))),
            Self::Append if def.format == crate::config::model::FeedFormat::MispWarninglist => {
                Err(SaveError::Invalid(
                    "a misp-warninglist feed's file is JSON: lines can't be appended; save the file or import instead".into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

/// The feed a write is accepted for ([`Accepted`]), read by its id alone. The runtime's
/// definitions follow a change only once it reloads, so one of them and a later read could name
/// two feeds: one deleted and the one created again with its id. The runtime is made to know
/// the feed too (reloaded once when it doesn't), as the write's run is started through it.
pub(super) async fn accept(
    state: &SharedState,
    feed: &str,
    operation: Operation,
) -> Result<Accepted, SaveError> {
    if state.feeds.def_or_reload(state, feed).await.is_none() {
        return Err(SaveError::NotFound(feed.to_string()));
    }
    let f = feed.to_string();
    let (def, source_gen, row, misp_type) = state
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction().map_err(anyhow::Error::from)?;
            let def =
                crate::config::store::load_feed(&tx, &f)?.ok_or_else(|| SaveError::NotFound(f.clone()))?;
            operation.validate(&def)?;
            let row = if def.is_manual() { file_row(&tx, &f)? } else { None };
            let misp_type = if matches!(operation, Operation::Import { .. })
                && def.format == crate::config::model::FeedFormat::MispWarninglist
            {
                super::store::applied_misp_type(&tx, &f).map_err(anyhow::Error::from)?
            } else {
                None
            };
            let source_gen = super::store::source_gen(&tx, &f).map_err(anyhow::Error::from)?;
            Ok::<_, SaveError>((def, source_gen, row, misp_type))
        })
        .await?;
    Ok(Accepted {
        def,
        source_gen,
        file: file_of(row),
        misp_type,
    })
}

/// The feed's file as a write sees it under the save lock, read with the check that the feed is
/// still the one the write was accepted for and still takes it ([`identity`]): a feed deleted
/// meanwhile is `404` and one created again `409` before any stale `base_version` is.
pub(crate) async fn observe(
    state: &SharedState,
    feed: &str,
    source_gen: Option<i64>,
    needs: Needs,
) -> Result<(Option<FileInfo>, Base), SaveError> {
    let f = feed.to_string();
    let n = needs.clone();
    let row = state
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            if let Err(e) = identity(&tx, &f, source_gen, &n)? {
                return Ok(Err(e));
            }
            Ok::<_, anyhow::Error>(Ok(file_row(&tx, &f)?))
        })
        .await??;
    let base = Base {
        source_gen,
        needs,
        blob: row.as_ref().map(|(b, ..)| b.clone()),
    };
    Ok((file_of(row), base))
}

/// The run of a manual feed's current file, when no run has read it yet (a save or a start;
/// feeds.md §1). The caller marked the feed busy; it is freed unless the run went to
/// the heavy lane.
pub async fn run(state: SharedState, feed: String) {
    match run_inner(&state, &feed).await {
        Ok(true) => {}
        Ok(false) => state.feeds.release(&state, &feed),
        Err(e) => {
            tracing::warn!(feed = %feed, error = %format!("{e:#}"), "a manual feed's run failed to start");
            state.feeds.release(&state, &feed);
            // A saved file is never left waiting for the next save or a restart.
            state
                .feeds
                .retry_manual(&feed, state.clock.now() + jiff::SignedDuration::from_mins(1));
        }
    }
}

async fn run_inner(state: &SharedState, feed: &str) -> anyhow::Result<bool> {
    let Some(def) = state.feeds.def(feed) else {
        return Ok(false);
    };
    if !def.is_manual() || !def.enabled {
        return Ok(false);
    }
    let f = feed.to_string();
    let (file, newest, sgen) = state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>((
                super::store::manual_file(c, &f)?,
                super::store::newest_with_blob(c, &f)?.and_then(|r| r.blob),
                super::store::source_gen(c, &f)?,
            ))
        })
        .await?;
    let Some((blob, version, saved_at)) = file else {
        return Ok(false);
    };
    if newest.as_deref() == Some(blob.as_str()) {
        // The newest run already read this file (a save identical to it makes no run).
        return Ok(false);
    }
    state.feeds.submit(
        state,
        feed,
        Work::Download(DownloadInput {
            blob,
            version,
            updated_at: saved_at,
            downloaded_at: Timestamp::now(),
            state: serde_json::json!({}),
            source_gen: sgen,
            trigger_cron: false,
        }),
    );
    Ok(true)
}

/// The download size cap, and the JSON body cap of an append (twice it: escapes and quotes).
pub(crate) fn caps(state: &SharedState) -> (u64, u64) {
    let max = u64::from(state.settings().feeds.max_download_mib) * 1024 * 1024;
    (max, max.saturating_mul(2))
}

/// A file body's cap after decompression: the file's own cap, and a leading BOM, which isn't
/// kept. On the wire it may be as much plus gzip's framing ([`spool_cap`]).
pub(crate) fn file_body_cap(max: u64) -> u64 {
    max.saturating_add(body::BOM.len() as u64)
}

/// A file body (`max`: its cap) into a staged file: [`body::copy_text`], then refused if it is
/// a feed export, which is imported as JSON (docs/decisions/0010).
pub(crate) fn stage_text(
    reader: Box<dyn Read + Send>,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<StagedFile, SaveError> {
    let mut w = stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?;
    body::copy_text(reader, &mut |b| w.write(b).map_err(BodyError::from)).map_err(|e| body_err(e, max))?;
    let file = w.finish().map_err(anyhow::Error::from)?;
    let mut head = Vec::with_capacity(4096);
    std::fs::File::open(file.path())
        .and_then(|f| f.take(4096).read_to_end(&mut head))
        .map_err(anyhow::Error::from)?;
    if body::looks_like_export(&head) {
        return Err(SaveError::Invalid(
            "this file is a feed export: import it as JSON (Content-Type: application/json)".into(),
        ));
    }
    Ok(file)
}

pub(crate) fn body_err(e: BodyError, max: u64) -> SaveError {
    match e {
        BodyError::TooLarge => SaveError::TooLarge(max),
        BodyError::Invalid(m) => SaveError::Invalid(m),
        BodyError::Syntax(m) => SaveError::Syntax(m),
        BodyError::Io(e) if e.kind() == std::io::ErrorKind::FileTooLarge => SaveError::TooLarge(max),
        BodyError::Io(e) => SaveError::Syntax(format!("cannot read the body: {e}")),
    }
}

/// Saves, appends and imports that may run at once (each spools at most its body cap: the
/// download cap for a file, twice it for appended lines, [`super::transfer::BODY_FACTOR`] times
/// it for a feed export).
pub const MAX_UPLOADS: usize = 4;
/// The spools of the uploads running at once hold at most this many times one upload's spool
/// cap together (2: two uploads of the largest size, or more smaller ones).
pub const SPOOL_TOTAL_SPOOLS: u64 = 2;

/// One upload's share of the spooled bytes all uploads share ([`SPOOL_TOTAL_SPOOLS`]): taken as
/// the body arrives, given back when the upload ends.
pub(crate) struct SpoolBudget {
    used: Arc<std::sync::atomic::AtomicU64>,
    limit: u64,
    mine: u64,
}

impl SpoolBudget {
    fn new(state: &SharedState, limit: u64) -> Self {
        Self {
            used: state.feeds.spooled(),
            limit,
            mine: 0,
        }
    }

    /// Takes `n` more bytes; false (nothing taken) when the total would pass the limit.
    fn take(&mut self, n: u64) -> bool {
        let limit = self.limit;
        let ok = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                u.checked_add(n).filter(|t| *t <= limit)
            })
            .is_ok();
        if ok {
            self.mine += n;
        }
        ok
    }
}

impl Drop for SpoolBudget {
    fn drop(&mut self) {
        self.used.fetch_sub(self.mine, Ordering::AcqRel);
    }
}

/// An upload's slot and its share of the spool space, held until the write ends.
pub(crate) struct Upload {
    _slot: tokio::sync::OwnedSemaphorePermit,
    pub(crate) budget: SpoolBudget,
}

impl Upload {
    /// Keep the upload slot and spool reservation while the blocking worker owns the file.
    pub(super) async fn compress(self, mut file: StagedFile) -> Result<(StagedFile, Self), SaveError> {
        tokio::task::spawn_blocking(move || {
            file.compress().map_err(anyhow::Error::from)?;
            Ok((file, self))
        })
        .await
        .map_err(anyhow::Error::from)?
    }
}

/// Upload admission and per-feed save lock carried into publication so a cancelled identical-file
/// save keeps both bounded until the Core-owned repair task finishes with the staged file.
pub(crate) struct SaveAdmission {
    pub(crate) upload: Option<Upload>,
    pub(crate) lock: tokio::sync::OwnedMutexGuard<()>,
}

/// Admits one upload ([`MAX_UPLOADS`]), or `503`.
pub(crate) fn admit(state: &SharedState, body_max: u64) -> Result<Upload, SaveError> {
    let slot = state
        .feeds
        .upload_slot()
        .ok_or(SaveError::Busy("too many manual feed uploads are in progress"))?;
    Ok(Upload {
        _slot: slot,
        budget: SpoolBudget::new(state, spool_cap(body_max).saturating_mul(SPOOL_TOTAL_SPOOLS)),
    })
}

/// One upload's spool cap: the body cap plus room for gzip's framing (the decoded body is capped
/// again as it is parsed).
fn spool_cap(body_max: u64) -> u64 {
    body_max.saturating_add(body_max / 64).saturating_add(64 * 1024)
}

/// The longest wait for the next part of a request body.
pub const BODY_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
/// The longest a whole request body may take. A file at the default 256 MiB cap needs ≈ 0.45 MB/s,
/// appended lines (twice the cap) ≈ 0.9 MB/s; a feed export (up to 32 times it) needs ≈ 14 MB/s.
pub const BODY_TOTAL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

pub(crate) fn gzip_of(encoding: Option<&str>) -> Result<bool, SaveError> {
    match encoding.map(|e| e.trim().to_ascii_lowercase()) {
        None => Ok(false),
        Some(e) if e.is_empty() || e == "identity" => Ok(false),
        Some(e) if e == "gzip" || e == "x-gzip" => Ok(true),
        Some(e) => Err(SaveError::Encoding(e)),
    }
}

/// Reads the request body, as sent (compressed or not), into a spool file in `staging/`, with
/// the idle and total deadlines, the spool cap ([`spool_cap`]) and the upload's share of the
/// spool space. Cancelled by shutdown.
pub(crate) async fn spool_body(
    state: &SharedState,
    feed: &str,
    body: axum::body::Body,
    body_max: u64,
    max: u64,
    budget: &mut SpoolBudget,
) -> Result<StagedFile, SaveError> {
    use futures_util::StreamExt;
    let cap = spool_cap(body_max);
    let staging = state.data_dir.join("staging");
    let mut w = crate::modules::download::ctx::Ctx::stage_in(&staging, feed, cap)
        .await
        .map_err(|e| SaveError::Other(anyhow::Error::new(e)))?;
    let mut stream = body.into_data_stream();
    let deadline = tokio::time::Instant::now() + BODY_TOTAL;
    loop {
        let wait = (tokio::time::Instant::now() + BODY_IDLE).min(deadline);
        let next = tokio::select! {
            _ = state.shutdown.cancelled() => return Err(SaveError::Other(anyhow::anyhow!("shutting down"))),
            n = tokio::time::timeout_at(wait, stream.next()) => n,
        };
        match next {
            Err(_) if tokio::time::Instant::now() >= deadline => return Err(SaveError::Timeout("total")),
            Err(_) => return Err(SaveError::Timeout("idle")),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err(SaveError::Syntax(format!("cannot read the body: {e}"))),
            Ok(Some(Ok(chunk))) => {
                if !budget.take(chunk.len() as u64) {
                    return Err(SaveError::Busy(
                        "the manual feed uploads in progress use the spool space",
                    ));
                }
                w.write(&chunk).await.map_err(|e| match e {
                    crate::modules::download::client::HttpError::TooLarge(_) => SaveError::TooLarge(max),
                    e => SaveError::Other(anyhow::Error::new(e)),
                })?
            }
        }
    }
    w.finish()
        .await
        .map_err(|e| SaveError::Other(anyhow::Error::new(e)))
}

/// Set when the request that started a blocking part is dropped (the client went away).
pub(crate) struct CancelOnDrop(pub(crate) Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A reader that stops when its request is dropped or core shuts down.
struct Cancellable<R> {
    inner: R,
    dropped: Arc<AtomicBool>,
    shutdown: tokio_util::sync::CancellationToken,
}

impl<R: Read> Read for Cancellable<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.dropped.load(Ordering::Relaxed) || self.shutdown.is_cancelled() {
            return Err(std::io::Error::other("the request was cancelled"));
        }
        self.inner.read(buf)
    }
}

/// The spooled body as the parser reads it: decompressed when gzip, capped, cancellable.
pub(crate) fn spool_reader(
    path: &std::path::Path,
    gzip: bool,
    cap: u64,
    dropped: Arc<AtomicBool>,
    shutdown: tokio_util::sync::CancellationToken,
) -> std::io::Result<Box<dyn Read + Send>> {
    let file = Cancellable {
        inner: std::fs::File::open(path)?,
        dropped,
        shutdown,
    };
    let inner: Box<dyn Read + Send> = if gzip {
        Box::new(flate2::read::MultiGzDecoder::new(std::io::BufReader::new(file)))
    } else {
        Box::new(file)
    };
    Ok(Box::new(body::Capped::new(inner, cap)))
}

/// `PUT feeds/{id}/file?base_version=…`: `body` is the file.
pub async fn save(
    state: &SharedState,
    feed: &str,
    base_version: Option<String>,
    body: axum::body::Body,
    encoding: Option<&str>,
    actor: Actor,
) -> Result<SaveResult, SaveError> {
    let accepted = accept(state, feed, Operation::Save).await?;
    // A stale or missing base_version is refused before the body is read (against the file read
    // with the feed); it is checked again under the feed's lock, once the feed is known to be
    // the same, and the publishing transaction checks the file is still that one.
    check_base(accepted.file.as_ref(), base_version.as_deref())?;
    let (max, _) = caps(state);
    let body_max = file_body_cap(max);
    let gzip = gzip_of(encoding)?;
    let mut upload = admit(state, body_max)?;
    // The whole body first, outside the feed's lock (README §2 Bounded).
    let spool = spool_body(state, feed, body, body_max, max, &mut upload.budget).await?;
    let lock = state.feeds.save_lock(feed);
    let guard = lock.lock_owned().await;
    let staging = state.data_dir.join("staging");
    let f = feed.to_string();
    let dropped = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(dropped.clone());
    let shutdown = state.shutdown.clone();
    let file = tokio::task::spawn_blocking(move || -> Result<_, SaveError> {
        let reader =
            spool_reader(spool.path(), gzip, body_max, dropped, shutdown).map_err(anyhow::Error::from)?;
        stage_text(reader, &staging, &f, max)
    })
    .await
    .map_err(|e| anyhow::anyhow!("the save failed: {e}"))??;
    let (current, base) = observe(state, feed, accepted.source_gen, Needs::File).await?;
    check_base(current.as_ref(), base_version.as_deref())?;
    store_and_check(
        state,
        feed,
        file,
        current,
        base,
        actor,
        SaveAdmission {
            upload: Some(upload),
            lock: guard,
        },
    )
    .await
}

/// A save's `base_version` against the feed's file: the file's version, or none while it has
/// none; anything else is `409`.
fn check_base(current: Option<&FileInfo>, base_version: Option<&str>) -> Result<(), SaveError> {
    match (current, base_version) {
        (None, None) => Ok(()),
        (Some(c), Some(b)) if c.version == b => Ok(()),
        (Some(c), _) => Err(SaveError::Conflict {
            current: c.version.clone(),
        }),
        (None, Some(_)) => Err(SaveError::Conflict {
            current: String::new(),
        }),
    }
}

/// `POST feeds/{id}/file/lines`.
pub async fn append(
    state: &SharedState,
    feed: &str,
    body: axum::body::Body,
    encoding: Option<&str>,
    actor: Actor,
) -> Result<SaveResult, SaveError> {
    let accepted = accept(state, feed, Operation::Append).await?;
    let (max, body_max) = caps(state);
    let gzip = gzip_of(encoding)?;
    let mut upload = admit(state, body_max)?;
    // The whole body first, outside the feed's lock (README §2 Bounded).
    let spool = spool_body(state, feed, body, body_max, max, &mut upload.budget).await?;
    let lock = state.feeds.save_lock(feed);
    let guard = lock.lock_owned().await;
    let (current, base) = observe(state, feed, accepted.source_gen, Needs::Lines).await?;
    let staging = state.data_dir.join("staging");
    let f = feed.to_string();
    let cur = current.clone();
    let data_dir = state.data_dir.clone();
    let dropped = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(dropped.clone());
    let shutdown = state.shutdown.clone();
    let out = tokio::task::spawn_blocking(move || -> Result<Option<StagedFile>, SaveError> {
        // The lines first (validated whole before anything changes), then the new file.
        let reader =
            spool_reader(spool.path(), gzip, body_max, dropped, shutdown).map_err(anyhow::Error::from)?;
        let mut lines = stage_sync_in(&staging, &f, max).map_err(anyhow::Error::from)?;
        let n = body::parse_lines(reader, max.min(64 * 1024 * 1024) as usize, &mut |l| {
            lines.write(l).map_err(BodyError::from)?;
            lines.write(b"\n").map_err(BodyError::from)
        })
        .map_err(|e| body_err(e, max))?;
        if n == 0 {
            return Ok(None);
        }
        let lines = lines.finish().map_err(anyhow::Error::from)?;
        let mut out = stage_sync_in(&staging, &f, max).map_err(anyhow::Error::from)?;
        let copy = |r: &mut dyn Read,
                    out: &mut crate::modules::download::ctx::SyncStageWriter|
         -> Result<Option<u8>, SaveError> {
            let mut buf = vec![0u8; 64 * 1024];
            let mut last = None;
            loop {
                let k = r.read(&mut buf).map_err(anyhow::Error::from)?;
                if k == 0 {
                    break;
                }
                last = buf.get(k - 1).copied();
                out.write(&buf[..k])
                    .map_err(|e| body_err(BodyError::from(e), max))?;
            }
            Ok(last)
        };
        if let Some(c) = &cur {
            let mut text =
                crate::blobs::open_bounded_text(&data_dir, &c.blake3, crate::blobs::raw_gzip_cap(max))
                    .map_err(anyhow::Error::from)?;
            let last = copy(&mut text, &mut out)?;
            if last.is_some_and(|b| b != b'\n') {
                out.write(b"\n").map_err(|e| body_err(BodyError::from(e), max))?;
            }
        }
        let mut added = std::fs::File::open(lines.path()).map_err(anyhow::Error::from)?;
        copy(&mut added, &mut out)?;
        Ok(Some(out.finish().map_err(anyhow::Error::from)?))
    })
    .await
    .map_err(|e| anyhow::anyhow!("the append failed: {e}"))??;
    match out {
        None => unchanged(state, feed, base, current.is_some()).await,
        Some(file) => {
            store_and_check(
                state,
                feed,
                file,
                current,
                base,
                actor,
                SaveAdmission {
                    upload: Some(upload),
                    lock: guard,
                },
            )
            .await
        }
    }
}

/// The `saved_at` for a new file of `feed`: now, but always after the stored one, so a feed's
/// save times strictly increase even when the wall clock steps back (the UI matches a save to
/// its run by this time, core.md §12; a run carries it as `updated_at`).
pub(crate) fn next_saved_at(tx: &rusqlite::Transaction<'_>, feed: &str) -> rusqlite::Result<String> {
    use rusqlite::OptionalExtension;
    let prev: Option<String> = tx
        .query_row(
            "SELECT saved_at FROM manual_files WHERE feed_id = ?1",
            [feed],
            |r| r.get(0),
        )
        .optional()?;
    Ok(crate::util::ts(&after(
        prev.as_deref().and_then(crate::util::parse_ts),
        Timestamp::now(),
    )))
}

/// `now`, or one microsecond after `prev` when the clock hasn't passed it.
fn after(prev: Option<Timestamp>, now: Timestamp) -> Timestamp {
    match prev {
        Some(p) if now <= p => picket_api::time::saturating_add(p, jiff::SignedDuration::from_micros(1)),
        _ => now,
    }
}

/// Whether `feed` is still the manual feed of the source generation a write was accepted for
/// and still takes the write ([`Needs`]), in the caller's read or write transaction: a deleted
/// feed is `404` ([`SaveError::NotFound`]); one deleted and created again with its id (another
/// generation), or a provider feed with the id, is [`SaveError::Replaced`]; one edited so it no
/// longer takes the write is [`SaveError::Edited`]. The generation alone tells the feeds apart:
/// a purge of a deleted feed's data that still waits refuses nothing, as it retires only that
/// feed's runs and state, never the file or state of the one created again (`feeds::purge`).
fn identity(
    tx: &rusqlite::Transaction<'_>,
    feed: &str,
    source_gen: Option<i64>,
    needs: &Needs,
) -> rusqlite::Result<Result<(), SaveError>> {
    use crate::config::model::FeedFormat;
    use rusqlite::OptionalExtension;
    let row: Option<(bool, String)> = tx
        .query_row(
            "SELECT provider_id IS NULL, format FROM feeds WHERE id = ?1",
            [feed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((manual, format)) = row else {
        return Ok(Err(SaveError::NotFound(feed.to_string())));
    };
    if !manual || super::store::source_gen(tx, feed)? != source_gen {
        return Ok(Err(SaveError::Replaced));
    }
    let held = match needs {
        Needs::File => Ok(()),
        Needs::Lines => {
            let format = serde_json::from_value::<FeedFormat>(serde_json::Value::String(format)).ok();
            if format == Some(FeedFormat::MispWarninglist) {
                Err(SaveError::Edited(
                    "it is a misp-warninglist feed now, whose file is JSON: lines can't be appended",
                ))
            } else {
                Ok(())
            }
        }
        Needs::Reads(b) if super::transfer::reads_alike_for_import(tx, feed, b)? => Ok(()),
        Needs::Reads(_) => Err(SaveError::Edited(
            "its format, format_options or MISP list type changed since the import was checked against it",
        )),
    };
    Ok(held)
}

/// Whether a write checked against `base` may still publish `feed`'s new file, or report it
/// unchanged, in the transaction that does: the feed is still the one it was accepted for and
/// still takes it ([`identity`]), and its `manual_files` row still names the blob the write
/// read (else `409` with the current version).
pub(crate) fn still_current(
    tx: &rusqlite::Transaction<'_>,
    feed: &str,
    base: &Base,
) -> rusqlite::Result<Result<(), SaveError>> {
    use rusqlite::OptionalExtension;
    if let Err(e) = identity(tx, feed, base.source_gen, &base.needs)? {
        return Ok(Err(e));
    }
    let row: Option<(String, String)> = tx
        .query_row(
            "SELECT blob, version FROM manual_files WHERE feed_id = ?1",
            [feed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if row.as_ref().map(|(b, _)| b) != base.blob.as_ref() {
        return Ok(Err(SaveError::Conflict {
            current: row.map(|(_, v)| v).unwrap_or_default(),
        }));
    }
    Ok(Ok(()))
}

/// A write that changes nothing (an append of no lines), confirmed in one read as a new file's
/// publication is ([`still_current`]): a feed deleted or created again meanwhile, or edited so
/// it no longer takes the write, is refused even then. Nothing is written. The answer carries
/// the file's version and save time from that read (none while the write saw no file).
async fn unchanged(
    state: &SharedState,
    feed: &str,
    base: Base,
    has_file: bool,
) -> Result<SaveResult, SaveError> {
    let feed = feed.to_owned();
    state
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            if let Err(e) = still_current(&tx, &feed, &base)? {
                return Ok(Err(e));
            }
            let file = if has_file {
                super::store::manual_file(&tx, &feed)?
            } else {
                None
            };
            let (version, saved_at) = file
                .map(|(_, version, at)| (version, Some(crate::util::ts(&at))))
                .unwrap_or_default();
            Ok::<_, anyhow::Error>(Ok(SaveResult {
                version,
                saved_at,
                changed: false,
            }))
        })
        .await?
}

/// Handles an identical manual feed replacement (`current.blake3 == file.blake3()`):
/// keeps decode/hash scans, gzip compression, and fast-path directory-chain fsyncs off the SQLite
/// writer thread, enforces [`still_current`] inside SQLite before any repair or sync, preserves
/// logical no-op timestamps and refcounts, and returns `(SaveResult, needs_run)` where `needs_run`
/// is true only when damaged bytes were repaired, a missing `blobs` row was restored, or this feed
/// still owed its post-repair scheduling wake from an earlier failed repair attempt.
enum FastManualRepair {
    Done(SaveResult, bool),
    Retry,
    NeedsWrite,
}

enum ManualRepairStep {
    Done(String, Timestamp, bool),
    Retry(StagedFile),
}

struct ManualRepairTarget<'a> {
    data_dir: &'a std::path::Path,
    repairs: &'a super::RepairTracker,
    feed: &'a str,
    b3: &'a str,
    size: u64,
    base: &'a Base,
}

async fn try_fast_identical_manual_repair(
    db: &crate::db::Db,
    target: &ManualRepairTarget<'_>,
    plan: crate::blobs::TextPlan,
) -> Result<FastManualRepair, SaveError> {
    let f = target.feed.to_string();
    let b3_r = target.b3.to_string();
    let size = target.size;
    let b = target.base.clone();
    let (live, registered) = db
        .read(move |conn| {
            let tx = conn.unchecked_transaction()?;
            if let Err(e) = still_current(&tx, &f, &b)? {
                return Ok::<_, anyhow::Error>(Err(e));
            }
            let live = super::store::manual_file(&tx, &f)?;
            let registered = crate::blobs::registered_size_matches(&tx, &b3_r, size)? == Some(true);
            Ok(Ok((live, registered)))
        })
        .await??;
    let Some((live_b3, version, saved_at)) = live.filter(|_| registered) else {
        return Ok(FastManualRepair::NeedsWrite);
    };
    if live_b3 != target.b3 {
        return Ok(FastManualRepair::NeedsWrite);
    }
    // Ensure the inspected files are still intact and the full directory chain through data_dir is
    // durable even when a previous repair renamed bytes onto disk and then failed fsync while the
    // registry row already matched.
    let dir = target.data_dir.to_path_buf();
    let b3_d = target.b3.to_string();
    match tokio::task::spawn_blocking(move || crate::blobs::ensure_durable_unchanged(&dir, &b3_d, plan))
        .await
        .map_err(|e| anyhow::anyhow!("syncing manual feed file stopped: {e}"))?
    {
        Ok(()) => {
            let had_pending = target.repairs.has_pending_blob_repair_for_gen(
                target.feed,
                target.base.source_gen,
                target.b3,
            );
            Ok(FastManualRepair::Done(
                SaveResult {
                    version,
                    saved_at: Some(crate::util::ts(&saved_at)),
                    changed: false,
                },
                had_pending,
            ))
        }
        Err(crate::blobs::AdoptError::Changed) => Ok(FastManualRepair::Retry),
        Err(crate::blobs::AdoptError::Other(e)) => Err(SaveError::Other(e)),
    }
}

fn write_identical_manual_repair_tx(
    conn: &mut rusqlite::Connection,
    target: &ManualRepairTarget<'_>,
    mut file: StagedFile,
    plan: crate::blobs::TextPlan,
) -> anyhow::Result<Result<ManualRepairStep, SaveError>> {
    let tx = conn.transaction()?;
    if let Err(e) = still_current(&tx, target.feed, target.base)? {
        return Ok(Err(e));
    }
    let Some((live_b3, version, saved_at)) = super::store::manual_file(&tx, target.feed)? else {
        return Ok(Err(SaveError::Conflict {
            current: String::new(),
        }));
    };
    if live_b3 != target.b3 {
        return Ok(Err(SaveError::Conflict { current: version }));
    }
    let damaged_bytes = plan.needs_write();
    let missing_row = crate::blobs::info(&tx, target.b3)?.is_none();
    if damaged_bytes || missing_row {
        target
            .repairs
            .note_pending_blob_repair(target.feed, target.base.source_gen, target.b3);
    }
    match crate::blobs::adopt_prepared_staged(target.data_dir, &mut file, plan) {
        Ok(()) => {}
        Err(crate::blobs::AdoptError::Changed) => return Ok(Ok(ManualRepairStep::Retry(file))),
        Err(crate::blobs::AdoptError::Other(e)) => return Err(e),
    }
    if missing_row {
        crate::blobs::register(&tx, target.b3, crate::blobs::kind::MANUAL_FILE, target.size)?;
    } else {
        tx.execute(
            "UPDATE blobs SET size = ?2 WHERE blake3 = ?1 AND size <> ?2",
            rusqlite::params![target.b3, target.size],
        )?;
    }
    tx.commit()?;
    Ok(Ok(ManualRepairStep::Done(
        version,
        saved_at,
        damaged_bytes || missing_row,
    )))
}

async fn repair_identical_manual_blob(
    db: &crate::db::Db,
    data_dir: &std::path::Path,
    repairs: &super::RepairTracker,
    feed: &str,
    mut file: StagedFile,
    current: &FileInfo,
    base: &Base,
) -> Result<(SaveResult, bool), SaveError> {
    let b3 = current.blake3.clone();
    let size = file.size();
    let target = ManualRepairTarget {
        data_dir,
        repairs,
        feed,
        b3: &b3,
        size,
        base,
    };
    for _ in 0..crate::blobs::MAX_ADOPT_RETRIES {
        let dir = data_dir.to_path_buf();
        let (prepared_file, plan) = tokio::task::spawn_blocking(move || {
            let plan = crate::blobs::prepare_staged_text(&dir, &mut file)?;
            Ok::<_, anyhow::Error>((file, plan))
        })
        .await
        .map_err(|e| anyhow::anyhow!("checking manual feed file stopped: {e}"))??;
        file = prepared_file;
        if !plan.needs_write() && current.blob_registered && current.size == size {
            match try_fast_identical_manual_repair(db, &target, plan).await? {
                FastManualRepair::Done(result, had_pending) => {
                    file.discard();
                    return Ok((result, had_pending));
                }
                FastManualRepair::Retry => continue,
                FastManualRepair::NeedsWrite => {}
            }
        }
        let dir = data_dir.to_path_buf();
        let f = feed.to_string();
        let b3_w = b3.clone();
        let b = base.clone();
        let repairs_w = repairs.clone();
        let step = db
            .write(move |conn| {
                let target_w = ManualRepairTarget {
                    data_dir: &dir,
                    repairs: &repairs_w,
                    feed: &f,
                    b3: &b3_w,
                    size,
                    base: &b,
                };
                write_identical_manual_repair_tx(conn, &target_w, file, plan)
            })
            .await??;
        match step {
            ManualRepairStep::Done(version, saved_at, repaired_now) => {
                let had_pending = repairs.has_pending_blob_repair_for_gen(feed, base.source_gen, &b3);
                return Ok((
                    SaveResult {
                        version,
                        saved_at: Some(crate::util::ts(&saved_at)),
                        changed: false,
                    },
                    repaired_now || had_pending,
                ));
            }
            ManualRepairStep::Retry(returned) => {
                file = returned;
            }
        }
    }
    Err(SaveError::Other(anyhow::anyhow!(
        "manual feed blob {b3} changed concurrently during repair after {} attempts",
        crate::blobs::MAX_ADOPT_RETRIES
    )))
}

async fn handoff_identical_manual_repair(
    state: &SharedState,
    feed: &str,
    b3: &str,
    version: &str,
    source_gen: Option<i64>,
    repaired_blob: bool,
) {
    let repairs = state.feeds.repair_tracker();
    let f = feed.to_string();
    let omitted_probe = match state
        .db
        .read(move |conn| Ok::<_, anyhow::Error>(super::store::active_omitted_replays(conn, &f)?))
        .await
    {
        Ok(active_omitted) => super::any_omitted_blob_readable(state, &active_omitted, Some(b3)).await,
        Err(e) => Err(e),
    };
    // Hand off any owed rebuild wake and clear the pending obligation without leaving a repair
    // stranded if probing omissions fails or a running rebuild omits the repaired digest.
    match omitted_probe {
        Ok(Some(verified_b3)) => {
            let woke = state
                .feeds
                .wake_omitted_replay_rebuild(state, feed, &verified_b3)
                .await;
            if woke {
                tracing::warn!(
                    feed = %feed,
                    version = %version,
                    "restored an omitted manual replay source; scheduling rebuild"
                );
                if repaired_blob {
                    let _ = repairs.take_pending_blob_repair(feed, source_gen, b3);
                }
            } else if repaired_blob {
                tracing::warn!(
                    feed = %feed,
                    version = %version,
                    "repaired a damaged or unregistered manual feed file from an identical replacement"
                );
                state.feeds.wake_after_blob_repair(state, feed, true, Some(b3));
                let _ = repairs.take_pending_blob_repair(feed, source_gen, b3);
            }
        }
        Ok(None) => {
            if repaired_blob {
                tracing::warn!(
                    feed = %feed,
                    version = %version,
                    "repaired a damaged or unregistered manual feed file from an identical replacement"
                );
                state.feeds.wake_after_blob_repair(state, feed, true, Some(b3));
                let _ = repairs.take_pending_blob_repair(feed, source_gen, b3);
            }
        }
        Err(e) => {
            tracing::warn!(
                feed = %feed,
                version = %version,
                error = %format!("{e:#}"),
                "cannot verify omitted manual replay blobs after identical save; scheduling retry"
            );
            state
                .feeds
                .retry_omitted_replay(feed, state.clock.now() + super::OMITTED_REPLAY_RETRY);
            if repaired_blob {
                state.feeds.wake_after_blob_repair(state, feed, true, Some(b3));
                let _ = repairs.take_pending_blob_repair(feed, source_gen, b3);
            }
        }
    }
}

async fn finish_identical_manual_save(
    state: &SharedState,
    feed: &str,
    file: StagedFile,
    current: &FileInfo,
    base: &Base,
    admission: SaveAdmission,
) -> Result<SaveResult, SaveError> {
    // Run the repair commit and its post-commit omission/wake handoff on a Core-owned task while
    // retaining upload admission until `file` is consumed by `repair_identical_manual_blob` and
    // keeping the per-feed save lock through the omission/retry handoff so a concurrent save on
    // the same feed cannot interleave and lose a newly recorded repair obligation. If a failure
    // leaves a partial on-disk publication with a pending repair obligation, arm a background
    // retry to recheck durability and metadata before replay.
    let s = state.clone();
    let f = feed.to_string();
    let cur = current.clone();
    let b = base.clone();
    tokio::spawn(async move {
        let b3 = cur.blake3.clone();
        let repairs = s.feeds.repair_tracker();
        let SaveAdmission { upload, lock: _lock } = admission;
        let outcome = repair_identical_manual_blob(&s.db, &s.data_dir, &repairs, &f, file, &cur, &b).await;
        drop(upload);
        match outcome {
            Ok((result, repaired_blob)) => {
                handoff_identical_manual_repair(&s, &f, &b3, &result.version, b.source_gen, repaired_blob)
                    .await;
                Ok(result)
            }
            Err(e) => {
                if repairs.has_pending_for_gen_digest(&f, b.source_gen, &b3) {
                    s.feeds
                        .retry_omitted_replay(&f, s.clock.now() + super::OMITTED_REPLAY_RETRY);
                }
                Err(e)
            }
        }
    })
    .await
    .map_err(|e| SaveError::Other(anyhow::anyhow!("identical manual feed repair stopped: {e}")))?
}

enum PresetReadability {
    Readable(crate::blobs::TextPlan, u64),
    Unreadable(Option<(String, crate::blobs::TextPlan)>),
    InconclusiveTooLarge,
}

async fn preset_verification_cap(state: &SharedState, info: &FileInfo) -> u64 {
    let cap = caps(state).0;
    if info.blob_registered {
        return cap.max(info.size);
    }
    let plain_len = match crate::blobs::path(&state.data_dir, &info.blake3) {
        Ok(p) => tokio::fs::metadata(p)
            .await
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map_or(0, |m| m.len()),
        Err(_) => 0,
    };
    cap.max(super::HISTORICAL_REPLAY_FALLBACK_BYTES).max(plain_len)
}

async fn inspect_preset_readability(
    state: &SharedState,
    info: Option<&FileInfo>,
) -> Result<PresetReadability, SaveError> {
    let Some(info) = info else {
        return Ok(PresetReadability::Unreadable(None));
    };
    let max = preset_verification_cap(state, info).await;
    let data_dir = state.data_dir.clone();
    let blob = info.blake3.clone();
    // Single inspection establishes both readability and the representation identities guarded at
    // publication, so a concurrent repair on another feed cannot be paired with a stale unreadable
    // verdict; any surviving verified copy (plain or gzip) preserves the current digest.
    let plan =
        tokio::task::spawn_blocking(move || crate::blobs::inspect_text_plan(&data_dir, &blob, Some(max)))
            .await
            .map_err(|e| SaveError::Other(anyhow::anyhow!("checking preset feed file stopped: {e}")))?
            .map_err(SaveError::Other)?;
    if plan.verified_size.is_some() {
        Ok(PresetReadability::Readable(plan, max))
    } else if matches!(plan.gz, crate::blobs::RepState::OverLimit(_))
        || matches!(plan.plain, crate::blobs::RepState::OverLimit(_))
    {
        Ok(PresetReadability::InconclusiveTooLarge)
    } else {
        Ok(PresetReadability::Unreadable(Some((info.blake3.clone(), plan))))
    }
}

async fn finish_pending_preset_repair(
    state: &SharedState,
    feed: &str,
    info: &FileInfo,
    base: &Base,
    plan: crate::blobs::TextPlan,
    max: u64,
    guard: tokio::sync::OwnedMutexGuard<()>,
) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, SaveError> {
    let dir = state.data_dir.clone();
    let staging = state.data_dir.join("staging");
    let f = feed.to_string();
    let b3 = info.blake3.clone();
    let staged = tokio::task::spawn_blocking(move || {
        crate::util::ensure_dir(&staging)?;
        crate::blobs::stage_verified_from_surviving(&dir, &staging, &f, &b3, &plan, max)
    })
    .await
    .map_err(|e| SaveError::Other(anyhow::anyhow!("staging pending preset repair stopped: {e}")))?
    .map_err(SaveError::Other)?;
    let Some(file) = staged else {
        return Ok(Some(guard));
    };
    let _ = finish_identical_manual_save(
        state,
        feed,
        file,
        info,
        base,
        SaveAdmission {
            upload: None,
            lock: guard,
        },
    )
    .await?;
    Ok(None)
}

/// Restores a manual preset's bundled file if the feed currently has no verified readable file
/// on disk. Checks readability and publishes under the feed's save lock, refuses to overwrite
/// files whose verification hit a size limit (inconclusive), finishes pending local repairs on
/// readable files before skipping, rechecks the observed unreadable blob identity at publication
/// so a concurrent repair on another feed cannot be clobbered, and propagates conflicts unless a
/// fresh check confirms a readable file now exists.
pub(super) async fn restore_preset_if_unreadable(
    state: &SharedState,
    feed: &str,
    text: &str,
    actor: Actor,
) -> Result<bool, SaveError> {
    let accepted = accept(state, feed, Operation::Save).await?;
    let lock = state.feeds.save_lock(feed);
    let mut guard = Some(lock.clone().lock_owned().await);
    for _ in 0..crate::blobs::MAX_ADOPT_RETRIES {
        let g = match guard.take() {
            Some(g) => g,
            None => lock.clone().lock_owned().await,
        };
        let (current, base) = observe(state, feed, accepted.source_gen, Needs::File).await?;
        let before_blob_plan = match inspect_preset_readability(state, current.as_ref()).await? {
            PresetReadability::Readable(plan, max) => {
                if let Some(info) = current.as_ref()
                    && (plan.needs_write()
                        || state.feeds.repair_tracker().has_pending_for_gen_digest(
                            feed,
                            accepted.source_gen,
                            &info.blake3,
                        ))
                {
                    if let Some(returned) =
                        finish_pending_preset_repair(state, feed, info, &base, plan, max, g).await?
                    {
                        guard = Some(returned);
                        continue;
                    }
                }
                return Ok(false);
            }
            PresetReadability::InconclusiveTooLarge => {
                return Err(SaveError::Conflict {
                    current:
                        "existing file exceeds verification size limit; replace it explicitly to overwrite"
                            .into(),
                });
            }
            PresetReadability::Unreadable(plan) => plan,
        };
        let (max, _) = caps(state);
        let staging = state.data_dir.join("staging");
        let f = feed.to_string();
        let bytes = text.as_bytes().to_vec();
        let file = tokio::task::spawn_blocking(move || {
            stage_text(Box::new(std::io::Cursor::new(bytes)), &staging, &f, max)
        })
        .await
        .map_err(|e| anyhow::anyhow!("staging preset feed file stopped: {e}"))??;
        let result = if let Some(c) = &current
            && c.blake3 == file.blake3()
        {
            finish_identical_manual_save(
                state,
                feed,
                file,
                c,
                &base,
                SaveAdmission {
                    upload: None,
                    lock: g,
                },
            )
            .await
            .map(Some)
        } else {
            let r = save_new_manual_file_guarded(
                state,
                feed,
                file,
                &base,
                actor.clone(),
                before_blob_plan.as_ref(),
            )
            .await;
            guard = Some(g);
            r
        };
        match result {
            Ok(Some(_)) => return Ok(true),
            Ok(None) => continue,
            Err(e @ SaveError::Conflict { .. }) => {
                let fresh = file_info(state, feed).await?;
                match inspect_preset_readability(state, fresh.as_ref()).await? {
                    PresetReadability::Readable(plan, _) if !plan.needs_write() => return Ok(false),
                    PresetReadability::Readable(_, _) => continue,
                    PresetReadability::Unreadable(_) | PresetReadability::InconclusiveTooLarge => {
                        return Err(e);
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(SaveError::Other(anyhow::anyhow!(
        "preset feed {feed} blob changed repeatedly during restore"
    )))
}

async fn save_new_manual_file(
    state: &SharedState,
    feed: &str,
    file: StagedFile,
    base: &Base,
    actor: Actor,
) -> Result<SaveResult, SaveError> {
    save_new_manual_file_guarded(state, feed, file, base, actor, None)
        .await?
        .ok_or_else(|| SaveError::Other(anyhow::anyhow!("unexpected guard retry on manual save")))
}

async fn save_new_manual_file_guarded(
    state: &SharedState,
    feed: &str,
    mut file: StagedFile,
    base: &Base,
    actor: Actor,
    expected_unreadable: Option<&(String, crate::blobs::TextPlan)>,
) -> Result<Option<SaveResult>, SaveError> {
    let b3 = file.blake3().to_string();
    let size = file.size();
    let version = picket_api::ids::short_id(&b3).to_string();
    enum SaveStep {
        Saved(String),
        Retry(StagedFile),
        ExistingBlobChanged,
    }
    // Stored and returned as one string, so the run's `updated_at` equals it.
    let mut saved_at = None;
    for _ in 0..crate::blobs::MAX_ADOPT_RETRIES {
        let data_dir = state.data_dir.clone();
        let (prepared_file, plan) = tokio::task::spawn_blocking(move || {
            let plan = crate::blobs::prepare_staged_text(&data_dir, &mut file)?;
            Ok::<_, anyhow::Error>((file, plan))
        })
        .await
        .map_err(|e| anyhow::anyhow!("preparing manual feed file stopped: {e}"))??;
        file = prepared_file;
        let data_dir = state.data_dir.clone();
        let (f, v, b3_w) = (feed.to_string(), version.clone(), b3.clone());
        let b = base.clone();
        let actor_w = actor.clone();
        let guard = expected_unreadable.cloned();
        let step = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if let Err(e) = still_current(&tx, &f, &b)? {
                    return Ok::<_, anyhow::Error>(Err(e));
                }
                if let Some((old_b3, old_plan)) = &guard
                    && !crate::blobs::text_plan_unchanged(&data_dir, old_b3, old_plan)?
                {
                    return Ok(Ok(SaveStep::ExistingBlobChanged));
                }
                match crate::blobs::adopt_prepared_staged(&data_dir, &mut file, plan) {
                    Ok(()) => {}
                    Err(crate::blobs::AdoptError::Changed) => {
                        return Ok(Ok(SaveStep::Retry(file)));
                    }
                    Err(crate::blobs::AdoptError::Other(e)) => return Err(e),
                }
                crate::blobs::register(&tx, &b3_w, crate::blobs::kind::MANUAL_FILE, size)?;
                let at = next_saved_at(&tx, &f)?;
                tx.execute(
                    "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(feed_id) DO UPDATE SET blob = excluded.blob, version = excluded.version, saved_at = excluded.saved_at",
                    rusqlite::params![f, b3_w, v, at],
                )?;
                crate::config::journal::record(
                    &tx,
                    actor_w.ip.as_deref(),
                    &actor_w.source,
                    crate::config::EntityKind::Feed,
                    &f,
                    &serde_json::json!({"op": "update", "file": "saved", "version": v, "size": size}),
                )?;
                tx.commit()?;
                Ok(Ok(SaveStep::Saved(at)))
            })
            .await??;
        match step {
            SaveStep::Saved(at) => {
                saved_at = Some(at);
                break;
            }
            SaveStep::Retry(returned) => {
                file = returned;
            }
            SaveStep::ExistingBlobChanged => return Ok(None),
        }
    }
    let saved_at = saved_at.ok_or_else(|| {
        SaveError::Other(anyhow::anyhow!(
            "manual feed blob {b3} changed concurrently during save after {} attempts",
            crate::blobs::MAX_ADOPT_RETRIES
        ))
    })?;
    state.feeds.clear_pending_blob_repair(feed);
    state.feeds.trigger_manual(state, feed);
    Ok(Some(SaveResult {
        version,
        saved_at: Some(saved_at),
        changed: true,
    }))
}

/// Stores a new file (unless identical), replaces `manual_files`, and starts its run, unless
/// the publishing transaction finds the write's `base` no longer current ([`still_current`]):
/// then nothing is stored, and the staged file goes. An identical file is confirmed the same way
/// and repairs damaged bytes or a missing registry row off the writer thread when needed.
pub(crate) async fn store_and_check(
    state: &SharedState,
    feed: &str,
    file: StagedFile,
    current: Option<FileInfo>,
    base: Base,
    actor: Actor,
    admission: SaveAdmission,
) -> Result<SaveResult, SaveError> {
    if let Some(c) = &current
        && c.blake3 == file.blake3()
    {
        return finish_identical_manual_save(state, feed, file, c, &base, admission).await;
    }
    let SaveAdmission {
        upload: _upload,
        lock: _lock,
    } = admission;
    save_new_manual_file(state, feed, file, &base, actor).await
}

#[cfg(test)]
mod publish_tests {
    use super::{Base, Needs, SaveError, still_current};
    use crate::config::model::FeedFormat;

    #[test]
    fn cancelled_import_keeps_its_upload_until_compression_finishes() {
        use super::{SpoolBudget, Upload, stage_sync_in};
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };
        use tokio::sync::Semaphore;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let staging = tempfile::tempdir().unwrap();
            let mut staged = stage_sync_in(staging.path(), "feed", 32).unwrap();
            staged.write(b"example.org\n").unwrap();
            let file = staged.finish().unwrap();
            let size = file.size();
            let slots = Arc::new(Semaphore::new(1));
            let used = Arc::new(AtomicU64::new(0));
            let mut upload = Upload {
                _slot: slots.clone().try_acquire_owned().unwrap(),
                budget: SpoolBudget {
                    used: used.clone(),
                    limit: 32,
                    mine: 0,
                },
            };
            assert!(upload.budget.take(size));

            // Queue compression behind a gate so we can drop its caller before the worker exits.
            let (release, gate) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || gate.recv());
            let mut request = Box::pin(upload.compress(file));
            assert!(futures_util::poll!(request.as_mut()).is_pending());
            drop(request);
            assert_eq!(slots.available_permits(), 0);
            assert_eq!(used.load(Ordering::Acquire), size);

            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            tokio::task::spawn_blocking(|| {}).await.unwrap();
            assert_eq!(slots.available_permits(), 1);
            assert_eq!(used.load(Ordering::Acquire), 0);
            assert!(std::fs::read_dir(staging.path()).unwrap().next().is_none());
        });
    }

    /// #136: the transaction that publishes a manual feed's file (or reports it unchanged)
    /// checks the feed is still the manual feed of the generation the write was accepted for,
    /// still takes the write, and its file is the one the write read.
    #[test]
    fn a_file_is_published_only_into_the_feed_and_file_it_was_checked_against() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        crate::config::system::ensure(&tx, d.path()).unwrap();
        let feed = "canaries";
        crate::feeds::store::new_source_gen(&tx, feed).unwrap();
        let read = |tx: &rusqlite::Transaction<'_>, needs: Needs| Base {
            source_gen: crate::feeds::store::source_gen(tx, feed).unwrap(),
            needs,
            blob: crate::feeds::store::manual_file(tx, feed)
                .unwrap()
                .map(|(b, _, _)| b),
        };
        let check = |tx: &rusqlite::Transaction<'_>, base: &Base| still_current(tx, feed, base).unwrap();
        let base = read(&tx, Needs::File);
        assert!(base.source_gen.is_some() && base.blob.is_some());
        assert!(matches!(check(&tx, &base), Ok(())));

        // Another file meanwhile: 409 naming its version; a first save finds one too.
        let version = crate::config::store::write_manual_file(&tx, d.path(), feed, b"x.example\n").unwrap();
        match check(&tx, &base) {
            Err(SaveError::Conflict { current }) => assert_eq!(current, version),
            other => panic!("{other:?}"),
        }
        let first = Base {
            blob: None,
            ..read(&tx, Needs::File)
        };
        assert!(matches!(check(&tx, &first), Err(SaveError::Conflict { .. })));

        // Edited (the same generation): an append needs a line format, an import the format,
        // format_options and list type it was checked against; a save takes any.
        let def = crate::config::store::load_feed(&tx, feed).unwrap().unwrap();
        let reads = Needs::Reads(crate::feeds::store::ImportBinding {
            format: def.format,
            format_options: def.format_options.clone(),
            misp_type: None,
        });
        let (save, lines, import) = (read(&tx, Needs::File), read(&tx, Needs::Lines), read(&tx, reads));
        for b in [&save, &lines, &import] {
            assert!(matches!(check(&tx, b), Ok(())));
        }
        assert_ne!(def.format, FeedFormat::MispWarninglist);
        tx.execute(
            "UPDATE feeds SET format = 'misp-warninglist' WHERE id = ?1",
            [feed],
        )
        .unwrap();
        assert!(matches!(check(&tx, &save), Ok(())));
        assert!(matches!(check(&tx, &lines), Err(SaveError::Edited(_))));
        assert!(matches!(check(&tx, &import), Err(SaveError::Edited(_))));
        tx.execute("UPDATE feeds SET format = 'hosts' WHERE id = ?1", [feed])
            .unwrap();
        assert!(
            matches!(check(&tx, &lines), Ok(())),
            "a line format still takes lines"
        );
        assert!(matches!(check(&tx, &import), Err(SaveError::Edited(_))));

        // Deleted and created again with its id: another source generation.
        let base = read(&tx, Needs::File);
        crate::feeds::store::new_source_gen(&tx, feed).unwrap();
        assert!(matches!(check(&tx, &base), Err(SaveError::Replaced)));

        // Deleted and created again, the deleted feed's purge still waiting: a write accepted
        // for the feed created again is stored.
        crate::feeds::purge::schedule_in(&tx, feed).unwrap();
        crate::feeds::store::new_source_gen(&tx, feed).unwrap();
        let base = read(&tx, Needs::File);
        assert!(matches!(check(&tx, &base), Ok(())));

        // A provider feed with the id is never given a manual file.
        tx.execute(
            "UPDATE feeds SET provider_id = 'p', file = 'f' WHERE id = ?1",
            [feed],
        )
        .unwrap();
        assert!(matches!(check(&tx, &base), Err(SaveError::Replaced)));

        // Deleted: 404, whatever the file.
        tx.execute("DELETE FROM feeds WHERE id = ?1", [feed]).unwrap();
        assert!(matches!(check(&tx, &base), Err(SaveError::NotFound(f)) if f == feed));
    }

    /// One feed read by its id is the feed the whole configuration's read resolves.
    #[test]
    fn one_feed_reads_as_the_configuration_does() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        crate::config::system::ensure(&tx, d.path()).unwrap();
        let modules = crate::modules::Catalogues::default();
        let all = crate::config::store::load_selected(&tx, Some(crate::config::EntityKind::Feed), &modules)
            .unwrap();
        assert!(!all.feeds.is_empty());
        for (id, f) in &all.feeds {
            assert_eq!(
                crate::config::store::load_feed(&tx, id).unwrap().as_ref(),
                Some(f),
                "{id}"
            );
        }
        assert_eq!(crate::config::store::load_feed(&tx, "nowhere").unwrap(), None);
    }
}

#[cfg(test)]
mod saved_at_tests {

    #[test]
    fn save_times_strictly_increase_when_the_clock_steps_back() {
        let t = "2026-11-24T12:00:00Z".parse::<jiff::Timestamp>().unwrap();
        // The clock moved on: now.
        assert_eq!(
            super::after(Some(t), t + jiff::SignedDuration::from_secs(1)),
            t + jiff::SignedDuration::from_secs(1)
        );
        // The same instant, or a clock stepped back: just after the stored time.
        assert_eq!(super::after(Some(t), t), t + jiff::SignedDuration::from_micros(1));
        assert_eq!(
            super::after(Some(t), t - jiff::SignedDuration::from_hours(1)),
            t + jiff::SignedDuration::from_micros(1)
        );
        assert_eq!(super::after(None, t), t);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identical_manual_repair_handles_persistent_fsync_eio_at_all_three_directory_levels_with_matching_and_missing_rows()
     {
        use super::{Base, FileInfo, Needs, SaveError, repair_identical_manual_blob};
        use crate::blobs::{self, fsync_hook};
        use crate::db::{Db, DbOptions};
        use crate::feeds::store::new_source_gen;
        use crate::modules::download::ctx::stage_sync_in;
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let opts = DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();

        let text = b"one.example\ntwo.example\n";
        let saved_at_str = "2026-11-24T12:00:00Z";
        let saved_at: jiff::Timestamp = saved_at_str.parse().unwrap();
        let (b3, version, sgen) = {
            let data_dir = dir.path().to_path_buf();
            db.write(move |c| {
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format, format_options_json, modes_json, rule_policy_json, update_gates_json)
                     VALUES ('m1', 'M1', 'mixed', 1, NULL, NULL, 'plain', '{}', '{}', '{}', '{}')",
                    [],
                )?;
                let sgen = new_source_gen(&tx, "m1")?;
                let b3 = blobs::put(&tx, &data_dir, blobs::kind::MANUAL_FILE, text)?;
                let v = picket_api::ids::short_id(&b3).to_string();
                tx.execute(
                    "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES ('m1', ?1, ?2, ?3)",
                    rusqlite::params![b3, v, saved_at_str],
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>((b3, v, sgen))
            })
            .await
            .unwrap()
        };

        let gz = blobs::gz_path(dir.path(), &b3).unwrap();
        let prefix_dir = gz.parent().unwrap().to_path_buf();
        let blobs_dir = dir.path().join(blobs::BLOBS_DIR);
        let root_dir = dir.path().to_path_buf();
        let chain = vec![prefix_dir.clone(), blobs_dir.clone(), root_dir.clone()];

        let stage = |bytes: &[u8]| {
            let mut w = stage_sync_in(&staging, "m1", 1 << 20).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };

        let read_blob_row = |db: &Db, b3: &str| {
            let b = b3.to_string();
            let db = db.clone();
            async move {
                db.read(move |c| {
                    use rusqlite::OptionalExtension;
                    Ok::<_, anyhow::Error>(
                        c.query_row(
                            "SELECT kind, size, created_at, refcount FROM blobs WHERE blake3 = ?1",
                            [b],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, i64>(1)?,
                                    r.get::<_, String>(2)?,
                                    r.get::<_, i64>(3)?,
                                ))
                            },
                        )
                        .optional()?,
                    )
                })
                .await
                .unwrap()
            }
        };

        let base = Base {
            source_gen: Some(sgen),
            needs: Needs::File,
            blob: Some(b3.clone()),
        };
        let feeds = crate::feeds::Feeds::default();
        feeds.insert_test_feed(crate::config::model::FeedDef {
            id: "m1".into(),
            name: "M1".into(),
            category: crate::config::model::Category::Mixed,
            safety_check_against: None,
            enabled: true,
            provider: None,
            file: None,
            format: crate::config::model::FeedFormat::Plain,
            format_options: Default::default(),
            rule_policy: Default::default(),
            modes: Default::default(),
            update_gates: Default::default(),
            system: false,
            stored: None,
        });
        let repairs = feeds.repair_tracker();
        let log = fsync_hook::ScopedRootLog::new(root_dir.clone());
        let custom_at = "2026-01-01T00:00:00Z".to_string();

        for failing_dir in &chain {
            for missing_row in [false, true] {
                blobs::forget_durable(dir.path());
                if missing_row {
                    db.write({
                        let b = b3.clone();
                        move |c| {
                            c.execute("DELETE FROM blobs WHERE blake3 = ?1", [b])?;
                            Ok::<_, anyhow::Error>(())
                        }
                    })
                    .await
                    .unwrap();
                } else {
                    db.write({
                        let b = b3.clone();
                        let at = custom_at.clone();
                        move |c| {
                            c.execute(
                                "INSERT INTO blobs(blake3, kind, size, created_at, refcount) VALUES (?1, 'bundle', ?2, ?3, 3)
                                 ON CONFLICT(blake3) DO UPDATE SET kind = 'bundle', size = ?2, created_at = ?3, refcount = 3",
                                rusqlite::params![b, text.len() as i64, at],
                            )?;
                            Ok::<_, anyhow::Error>(())
                        }
                    })
                    .await
                    .unwrap();
                }
                std::fs::write(&gz, b"corrupt-manual-gz").unwrap();
                let current = FileInfo {
                    version: version.clone(),
                    saved_at,
                    size: if missing_row { 0 } else { text.len() as u64 },
                    blake3: b3.clone(),
                    blob_registered: !missing_row,
                };

                let fail_guard = fsync_hook::ScopedFail::new(failing_dir.clone());

                // Guard check control: stale base blob is refused before touching disk sync.
                let stale_base = Base {
                    blob: Some("deadbeef00000000".into()),
                    ..base.clone()
                };
                assert!(matches!(
                    repair_identical_manual_blob(
                        &db,
                        dir.path(),
                        &repairs,
                        "m1",
                        stage(text),
                        &current,
                        &stale_base
                    )
                    .await,
                    Err(SaveError::Conflict { .. })
                ));
                assert!(!repairs.has_pending_blob_repair("m1"));

                // Attempt 1: rename repairs corrupt bytes on disk, then fsync fails with EIO.
                let err1 = repair_identical_manual_blob(
                    &db,
                    dir.path(),
                    &repairs,
                    "m1",
                    stage(text),
                    &current,
                    &base,
                )
                .await
                .unwrap_err();
                assert!(
                    matches!(err1, SaveError::Other(_)),
                    "attempt 1 must fail EIO at {} (missing_row={missing_row}): {err1:?}",
                    failing_dir.display()
                );
                assert!(repairs.has_pending_blob_repair("m1"));
                let mut decoded = Vec::new();
                blobs::open_text(dir.path(), &b3)
                    .unwrap()
                    .read_to_end(&mut decoded)
                    .unwrap();
                assert_eq!(decoded, text, "rename repaired bytes before fsync failed");
                if missing_row {
                    assert!(read_blob_row(&db, &b3).await.is_none());
                } else {
                    assert_eq!(
                        read_blob_row(&db, &b3).await,
                        Some(("bundle".to_string(), text.len() as i64, custom_at.clone(), 3))
                    );
                }

                // Attempt 2 (persistent EIO): disk bytes are now intact and registry row matches
                // (or is missing), yet retry MUST still fail while EIO persists.
                let err2 = repair_identical_manual_blob(
                    &db,
                    dir.path(),
                    &repairs,
                    "m1",
                    stage(text),
                    &current,
                    &base,
                )
                .await
                .unwrap_err();
                assert!(
                    matches!(err2, SaveError::Other(_)),
                    "attempt 2 must fail persistent EIO at {} (missing_row={missing_row}): {err2:?}",
                    failing_dir.display()
                );
                assert!(repairs.has_pending_blob_repair("m1"));
                if missing_row {
                    assert!(read_blob_row(&db, &b3).await.is_none());
                }

                // Clear EIO: Attempt 3 syncs full chain through data_dir, completes durability,
                // wakes rebuild/manual run accurately (`needs_run == true`), and preserves
                // logical no-op timestamps and refcounts.
                drop(fail_guard);
                let _ = log.take();
                let (res3, needs_run3) = repair_identical_manual_blob(
                    &db,
                    dir.path(),
                    &repairs,
                    "m1",
                    stage(text),
                    &current,
                    &base,
                )
                .await
                .unwrap();
                assert_eq!(log.take(), chain);
                assert!(!res3.changed);
                assert_eq!(res3.version, version);
                assert_eq!(res3.saved_at.as_deref(), Some("2026-11-24T12:00:00.000000Z"));
                assert!(
                    needs_run3,
                    "recovery after failed fsync must wake rebuild at {} (missing_row={missing_row})",
                    failing_dir.display()
                );
                // Inner repair leaves the obligation armed until store_and_check hands off the wake.
                assert!(repairs.has_pending_blob_repair("m1"));
                assert!(repairs.take_pending_blob_repair("m1", base.source_gen, &b3));
                assert!(!repairs.has_pending_blob_repair("m1"));
                if missing_row {
                    let row = read_blob_row(&db, &b3).await.unwrap();
                    assert_eq!(
                        (row.0.as_str(), row.1, row.3),
                        (blobs::kind::MANUAL_FILE, text.len() as i64, 1)
                    );
                } else {
                    assert_eq!(
                        read_blob_row(&db, &b3).await,
                        Some(("bundle".to_string(), text.len() as i64, custom_at.clone(), 3))
                    );
                }

                // Attempt 4: subsequent identical PUT is a true logical no-op (`needs_run == false`)
                // while still syncing the chain and leaving timestamps/refcounts untouched.
                let current_after = FileInfo {
                    size: text.len() as u64,
                    blob_registered: true,
                    ..current
                };
                let _ = log.take();
                let (res4, needs_run4) = repair_identical_manual_blob(
                    &db,
                    dir.path(),
                    &repairs,
                    "m1",
                    stage(text),
                    &current_after,
                    &base,
                )
                .await
                .unwrap();
                assert_eq!(log.take(), vec![prefix_dir.clone()]);
                assert!(!res4.changed);
                assert_eq!(res4.saved_at.as_deref(), Some("2026-11-24T12:00:00.000000Z"));
                assert!(
                    !needs_run4,
                    "healthy logical no-op must not spuriously wake rebuild"
                );
                assert_eq!(repairs.pending_blob_repair_count(), 0);
                assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn manual_repair_obligation_survives_shared_adoption_rollback_lifecycle_and_restart_with_real_scheduler()
     {
        use super::{SaveError, file_info, save};
        use crate::blobs::{self, fsync_hook};
        use crate::config::{Actor, EntityKind, store::Op};
        use crate::feeds::check;
        use crate::instance::{InitOptions, init};
        use crate::modules::download::ctx::stage_sync_in;
        use crate::run::{StartOptions, start_with};
        use crate::state::SharedState;
        use std::io::Write;
        use std::path::PathBuf;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        async fn wait_until<F, Fut>(label: &str, mut pred: F)
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if pred().await {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for: {label}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        async fn start_core(data_dir: &std::path::Path) -> (SharedState, CancellationToken) {
            let stop = CancellationToken::new();
            let opts = StartOptions {
                any_port: true,
                clock_synced: Some(true),
                disk_watch: false,
                release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
                ..Default::default()
            };
            let mut tries = 0;
            let (state, _info) = loop {
                match start_with(data_dir, stop.clone(), opts.clone()).await {
                    Err(e) if e.code == crate::error::EXIT_IN_USE && tries < 100 => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    r => break r.unwrap(),
                }
            };
            (state, stop)
        }

        async fn run_count(state: &SharedState, feed: &str) -> i64 {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1",
                        [f],
                        |r| r.get(0),
                    )?)
                })
                .await
                .unwrap()
        }

        async fn newest_run_kind(state: &SharedState, feed: &str) -> Option<String> {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    use rusqlite::OptionalExtension;
                    Ok::<_, anyhow::Error>(
                        c.query_row(
                            "SELECT kind FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
                            [f],
                            |r| r.get(0),
                        )
                        .optional()?,
                    )
                })
                .await
                .unwrap()
        }

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let web_port = free_port();
        let mut edge_port = free_port();
        while edge_port == web_port {
            edge_port = free_port();
        }
        init(&InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: Some(web_port),
            web_addresses: None,
            edge_port: Some(edge_port),
            lanca_zones: None,
        })
        .unwrap();

        let (state, stop) = start_core(dir.path()).await;

        // Create two manual feeds m1 and m2 sharing identical initial file content.
        for (id, name) in [("m1", "Manual One"), ("m2", "Manual Two")] {
            state
                .config
                .apply(
                    EntityKind::Feed,
                    Op::Create(serde_json::json!({
                        "id": id,
                        "name": name,
                        "category": "mixed",
                        "format": "plain",
                    })),
                    Actor::cli(),
                    None,
                )
                .await
                .unwrap();
        }
        state.feeds.reload(&state).await;

        let shared = b"alpha.example\nbeta.example\n";
        let r1 = save(
            &state,
            "m1",
            None,
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        let r2 = save(
            &state,
            "m2",
            None,
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("m1 and m2 initial runs finish", || async {
            run_count(&state, "m1").await == 1
                && run_count(&state, "m2").await == 1
                && !state.feeds.is_busy("m1")
                && !state.feeds.is_busy("m2")
        })
        .await;

        let info1 = file_info(&state, "m1").await.unwrap().unwrap();
        let b3 = info1.blake3.clone();
        let version = r1.version.clone();
        assert_eq!(version, r2.version);
        let gz = blobs::gz_path(dir.path(), &b3).unwrap();
        let prefix_dir = gz.parent().unwrap().to_path_buf();
        let blobs_dir = dir.path().join(blobs::BLOBS_DIR);
        let root_dir = dir.path().to_path_buf();
        let chain = vec![prefix_dir.clone(), blobs_dir.clone(), root_dir.clone()];
        let dir_m1 = state.entries.registry().live("m1").unwrap().dir;
        let staging = dir.path().join("staging");

        let corrupt_gz_valid_wrong_bytes = |path: &std::path::Path| {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(b"tampered.example\n").unwrap();
            std::fs::write(path, enc.finish().unwrap()).unwrap();
        };

        let stage = |bytes: &[u8]| {
            std::fs::create_dir_all(&staging).unwrap();
            let mut w = stage_sync_in(&staging, "prov", 1 << 20).unwrap();
            w.write(bytes).unwrap();
            w.finish().unwrap()
        };

        // --- Scenario A: Shared provider adoption & unrelated feed must NOT consume m1's obligation ---
        corrupt_gz_valid_wrong_bytes(&gz);
        let failed_before = state.scheduler.heavy.stats().failed;
        assert!(
            state
                .entries
                .registry()
                .mark_damaged(dir_m1, "scenario A corrupt gz")
        );
        wait_until("m1 rebuild fails on corrupt gz", || async {
            state.scheduler.heavy.stats().failed > failed_before && !state.feeds.is_busy("m1")
        })
        .await;
        assert!(state.entries.registry().is_damaged(dir_m1));

        // Attempt 1 on m1: rename repairs bytes, then blobs/ fsync fails with EIO.
        {
            let _fail = fsync_hook::ScopedFail::new(blobs_dir.clone());
            blobs::forget_durable(dir.path());
            let err = save(
                &state,
                "m1",
                Some(version.clone()),
                axum::body::Body::from(shared.to_vec()),
                None,
                Actor::cli(),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, SaveError::Other(_)));
            assert!(state.feeds.repair_tracker().has_pending_blob_repair("m1"));
            assert!(state.entries.registry().is_damaged(dir_m1));
        }

        // Ordinary provider adoption of the SAME digest succeeds after EIO clears.
        {
            let mut prov_file = stage(shared);
            let plan = blobs::prepare_staged_text(dir.path(), &mut prov_file).unwrap();
            let dd = dir.path().to_path_buf();
            state
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let _ = check::adopt_prepared(&tx, &dd, &mut prov_file, plan, blobs::kind::DOWNLOAD)
                        .expect("provider adoption must succeed");
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
        assert!(
            state.feeds.repair_tracker().has_pending_blob_repair("m1"),
            "shared provider adoption must not consume m1's repair obligation"
        );

        // Unrelated healthy manual feed m2 with the SAME digest gets a truthful no-op and does
        // not touch m1's obligation.
        let m2_runs_before = run_count(&state, "m2").await;
        let m2_res = save(
            &state,
            "m2",
            Some(version.clone()),
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!m2_res.changed);
        assert_eq!(m2_res.saved_at, r2.saved_at);
        assert_eq!(run_count(&state, "m2").await, m2_runs_before);
        assert_eq!(state.feeds.repair_tracker().pending_blob_repair_count(), 1);
        assert!(state.feeds.repair_tracker().has_pending_blob_repair("m1"));

        // Originating m1 retries via real save(): wakes actual Feeds scheduler and rebuilds m1!
        let m1_runs_before = run_count(&state, "m1").await;
        let m1_res = save(
            &state,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!m1_res.changed);
        assert_eq!(m1_res.saved_at, r1.saved_at);
        assert_eq!(state.feeds.repair_tracker().pending_blob_repair_count(), 0);
        wait_until("m1 rebuild recovers after shared adoption", || async {
            !state.entries.registry().is_damaged(dir_m1)
                && run_count(&state, "m1").await > m1_runs_before
                && newest_run_kind(&state, "m1").await.as_deref() == Some("rebuild")
                && !state.feeds.is_busy("m1")
        })
        .await;

        // --- Scenario B: Actual SQLite rollback after successful rename+fsync + provider restores row ---
        corrupt_gz_valid_wrong_bytes(&gz);
        let failed_before = state.scheduler.heavy.stats().failed;
        assert!(
            state
                .entries
                .registry()
                .mark_damaged(dir_m1, "scenario B sql abort")
        );
        wait_until("m1 rebuild fails before scenario B", || async {
            state.scheduler.heavy.stats().failed > failed_before && !state.feeds.is_busy("m1")
        })
        .await;
        state
            .db
            .write({
                let b = b3.clone();
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 = ?1", [&b])?;
                    c.execute(
                        "CREATE TRIGGER fail_manual_blob_insert BEFORE INSERT ON blobs
                         BEGIN SELECT RAISE(ABORT, 'simulated commit failure'); END",
                        [],
                    )?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();

        let err_sql = save(
            &state,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err_sql, SaveError::Other(_)));
        assert!(state.feeds.repair_tracker().has_pending_blob_repair("m1"));
        assert!(state.entries.registry().is_damaged(dir_m1));

        // Drop trigger and let ordinary provider adoption register the blob row with matching size.
        state
            .db
            .write(|c| {
                c.execute("DROP TRIGGER fail_manual_blob_insert", [])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        {
            let mut prov_file = stage(shared);
            let plan = blobs::prepare_staged_text(dir.path(), &mut prov_file).unwrap();
            assert!(
                !plan.needs_write(),
                "rename+fsync had already repaired disk bytes"
            );
            let dd = dir.path().to_path_buf();
            state
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let _ = check::adopt_prepared(&tx, &dd, &mut prov_file, plan, blobs::kind::DOWNLOAD)
                        .expect("provider adoption must succeed");
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
        // Originating m1 retries on the fast path -> still rebuilds damaged store!
        let m1_runs_before = run_count(&state, "m1").await;
        let m1_res_b = save(
            &state,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!m1_res_b.changed);
        assert_eq!(state.feeds.repair_tracker().pending_blob_repair_count(), 0);
        wait_until("m1 rebuild recovers after SQLite rollback", || async {
            !state.entries.registry().is_damaged(dir_m1)
                && run_count(&state, "m1").await > m1_runs_before
                && newest_run_kind(&state, "m1").await.as_deref() == Some("rebuild")
                && !state.feeds.is_busy("m1")
        })
        .await;

        // --- Scenario C: Lifecycle changes (newer save and feed deletion) clear obligations cleanly ---
        corrupt_gz_valid_wrong_bytes(&gz);
        {
            let _fail = fsync_hook::ScopedFail::new(blobs_dir.clone());
            blobs::forget_durable(dir.path());
            assert!(
                save(
                    &state,
                    "m2",
                    Some(version.clone()),
                    axum::body::Body::from(shared.to_vec()),
                    None,
                    Actor::cli(),
                )
                .await
                .is_err()
            );
        }
        assert!(state.feeds.repair_tracker().has_pending_blob_repair("m2"));
        let newer = b"newer-m2.example\n";
        let r2_new = save(
            &state,
            "m2",
            Some(version.clone()),
            axum::body::Body::from(newer.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(r2_new.changed);
        assert!(
            !state.feeds.repair_tracker().has_pending_blob_repair("m2"),
            "committing a newer file must clear old pending repair"
        );
        wait_until("m2 newer run finishes", || async {
            run_count(&state, "m2").await == 2 && !state.feeds.is_busy("m2")
        })
        .await;

        // Arm pending repair on m2's new blob, then delete m2 and verify reload cleans it up.
        let m2_new_b3 = file_info(&state, "m2").await.unwrap().unwrap().blake3;
        let m2_new_gz = blobs::gz_path(dir.path(), &m2_new_b3).unwrap();
        corrupt_gz_valid_wrong_bytes(&m2_new_gz);
        {
            let _fail = fsync_hook::ScopedFail::new(blobs_dir.clone());
            blobs::forget_durable(dir.path());
            assert!(
                save(
                    &state,
                    "m2",
                    Some(r2_new.version.clone()),
                    axum::body::Body::from(newer.to_vec()),
                    None,
                    Actor::cli(),
                )
                .await
                .is_err()
            );
        }
        assert!(state.feeds.repair_tracker().has_pending_blob_repair("m2"));
        state
            .config
            .apply(EntityKind::Feed, Op::Delete("m2".into()), Actor::cli(), None)
            .await
            .unwrap();
        state.feeds.reload(&state).await;
        assert_eq!(state.feeds.repair_tracker().pending_blob_repair_count(), 0);

        // --- Scenario D: 64 failed novel placements + damaged m1 EIO + real restart & orphan sweep ---
        let mut orphan_paths = Vec::with_capacity(64);
        for idx in 0..64usize {
            let body = format!("novel-orphan-{idx}.example\n");
            let mut f = stage(body.as_bytes());
            let ob3 = f.blake3().to_string();
            let ogz = blobs::gz_path(dir.path(), &ob3).unwrap();
            let oprefix = ogz.parent().unwrap().to_path_buf();
            let fail_dir = match idx % 3 {
                0 => oprefix,
                1 => blobs_dir.clone(),
                _ => root_dir.clone(),
            };
            let plan = blobs::prepare_staged_text(dir.path(), &mut f).unwrap();
            let _fail = fsync_hook::ScopedFail::new(fail_dir);
            blobs::forget_durable(dir.path());
            assert!(blobs::adopt_prepared_staged(dir.path(), &mut f, plan).is_err());
            assert!(ogz.exists());
            orphan_paths.push(ogz);
        }
        assert_eq!(
            state.feeds.repair_tracker().pending_blob_repair_count(),
            0,
            "failed novel placements must not accumulate per-feed repair tracking"
        );

        corrupt_gz_valid_wrong_bytes(&gz);
        let failed_before = state.scheduler.heavy.stats().failed;
        assert!(
            state
                .entries
                .registry()
                .mark_damaged(dir_m1, "scenario D restart recovery")
        );
        wait_until("m1 rebuild fails before restart", || async {
            state.scheduler.heavy.stats().failed > failed_before && !state.feeds.is_busy("m1")
        })
        .await;
        {
            let _fail = fsync_hook::ScopedFail::new(prefix_dir.clone());
            assert!(
                save(
                    &state,
                    "m1",
                    Some(version.clone()),
                    axum::body::Body::from(shared.to_vec()),
                    None,
                    Actor::cli(),
                )
                .await
                .is_err()
            );
        }
        let m1_runs_before_restart = run_count(&state, "m1").await;

        // Shut down core #1 and start core #2 on the exact same data directory (EIO cleared).
        stop.cancel();
        drop(state);

        let log = fsync_hook::ScopedRootLog::new(root_dir.clone());
        let (state2, stop2) = start_core(dir.path()).await;
        // Startup sweep_unregistered deleted all 64 orphan novel files while keeping m1's blob.
        for p in &orphan_paths {
            assert!(!p.exists(), "startup sweep must delete orphan {}", p.display());
        }
        assert!(gz.exists(), "registered blob for m1 must survive startup sweep");
        // Startup rebuild::spawn_watch automatically rebuilds m1's persisted damaged store!
        wait_until("restarted core rebuilds m1 damaged store", || async {
            state2
                .entries
                .registry()
                .live("m1")
                .is_some_and(|v| !state2.entries.registry().is_damaged(v.dir))
                && run_count(&state2, "m1").await > m1_runs_before_restart
                && newest_run_kind(&state2, "m1").await.as_deref() == Some("rebuild")
                && !state2.feeds.is_busy("m1")
        })
        .await;

        // Post-restart identical save still makes the blob durable (syncing its prefix dir, plus
        // any higher directory in the chain not yet synced by restarted core #2) and stays a
        // truthful no-op with zero extra runs.
        let runs_after_restart = run_count(&state2, "m1").await;
        let startup_synced = log.take();
        let after_res = save(
            &state2,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(shared.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        let save_synced = log.take();
        assert!(
            save_synced.contains(&prefix_dir),
            "post-restart identical save must sync prefix dir: {save_synced:?}"
        );
        for dir_in_chain in &chain {
            assert!(
                startup_synced.contains(dir_in_chain) || save_synced.contains(dir_in_chain),
                "restarted core must sync {} across startup + identical save (startup={startup_synced:?}, save={save_synced:?})",
                dir_in_chain.display()
            );
        }
        assert!(!after_res.changed);
        assert_eq!(run_count(&state2, "m1").await, runs_after_restart);
        assert_eq!(state2.feeds.repair_tracker().pending_blob_repair_count(), 0);

        stop2.cancel();
        drop(state2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn missing_segments_and_missing_blobs_row_restart_sweep_and_skipped_source_replay_restore_actual_rules()
     {
        use super::{SaveError, file_info, save};
        use crate::blobs::{self, fsync_hook};
        use crate::config::{Actor, EntityKind, store::Op};
        use crate::feeds::testkit;
        use crate::instance::{InitOptions, init};
        use crate::modules::download::ctx::stage_sync_in;
        use crate::run::{StartOptions, start_with};
        use crate::state::SharedState;
        use std::io::Write;
        use std::path::PathBuf;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        async fn wait_until<F, Fut>(label: &str, mut pred: F)
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if pred().await {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for: {label}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        async fn start_core(data_dir: &std::path::Path) -> (SharedState, CancellationToken) {
            let stop = CancellationToken::new();
            let opts = StartOptions {
                any_port: true,
                clock_synced: Some(true),
                disk_watch: false,
                release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
                ..Default::default()
            };
            let mut tries = 0;
            let (state, _info) = loop {
                match start_with(data_dir, stop.clone(), opts.clone()).await {
                    Err(e) if e.code == crate::error::EXIT_IN_USE && tries < 150 => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    r => break r.unwrap(),
                }
            };
            (state, stop)
        }

        async fn run_count(state: &SharedState, feed: &str) -> i64 {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1",
                        [f],
                        |r| r.get(0),
                    )?)
                })
                .await
                .unwrap()
        }

        fn open_keys(state: &SharedState, feed: &str) -> Vec<String> {
            let mut v: Vec<String> = testkit::rows(state, feed)
                .into_iter()
                .filter(|r| r.is_open())
                .map(|r| format!("{}:{}", r.rule_type, r.key))
                .collect();
            v.sort();
            v
        }

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let web_port = free_port();
        let mut edge_port = free_port();
        while edge_port == web_port {
            edge_port = free_port();
        }
        init(&InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: Some(web_port),
            web_addresses: None,
            edge_port: Some(edge_port),
            lanca_zones: None,
        })
        .unwrap();

        let (state1, stop1) = start_core(dir.path()).await;
        state1
            .config
            .apply(
                EntityKind::Feed,
                Op::Create(serde_json::json!({
                    "id": "m1",
                    "name": "Two Rules",
                    "category": "mixed",
                    "format": "plain",
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        state1.feeds.reload(&state1).await;

        let two_rules = b"alpha.example\nbeta.example\n";
        let want_keys = vec!["dns:example.alpha".to_string(), "dns:example.beta".to_string()];
        let saved = save(
            &state1,
            "m1",
            None,
            axum::body::Body::from(two_rules.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("initial two-rule manual run finishes", || async {
            run_count(&state1, "m1").await == 1 && !state1.feeds.is_busy("m1")
        })
        .await;
        assert_eq!(open_keys(&state1, "m1"), want_keys);

        let b3 = file_info(&state1, "m1").await.unwrap().unwrap().blake3;
        let version = saved.version.clone();
        let gz = blobs::gz_path(dir.path(), &b3).unwrap();
        let blobs_dir = dir.path().join(blobs::BLOBS_DIR);
        let staging = dir.path().join("staging");

        // --- Part 1: Missing segments + missing blobs row + EIO after repairing two-rule source
        //     + restart + sweep: referenced recovery blob survives sweep AND startup rebuild
        //     replays it so BOTH actual rules return immediately. ---
        let view1 = testkit::view(&state1, "m1").unwrap();
        let dir_m1 = view1.dir;
        for seg in &view1.segs {
            std::fs::remove_file(seg.path()).unwrap();
        }
        drop(view1);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"tampered.example\n").unwrap();
        std::fs::write(&gz, enc.finish().unwrap()).unwrap();
        let failed_before = state1.scheduler.heavy.stats().failed;
        assert!(state1.entries.registry().mark_damaged(dir_m1, "missing segments"));
        wait_until(
            "rebuild fails visibly on corrupt gz and persists damage",
            || async { state1.scheduler.heavy.stats().failed > failed_before && !state1.feeds.is_busy("m1") },
        )
        .await;
        // Delete blobs row, then fail identical repair after rename with EIO on blobs/.
        state1
            .db
            .write({
                let b = b3.clone();
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 = ?1", [b])?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        {
            let _fail = fsync_hook::ScopedFail::new(blobs_dir.clone());
            blobs::forget_durable(dir.path());
            let err = save(
                &state1,
                "m1",
                Some(version.clone()),
                axum::body::Body::from(two_rules.to_vec()),
                None,
                Actor::cli(),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, SaveError::Other(_)));
        }
        // Also leave 4 truly unreferenced novel orphan files on disk to verify sweep still cleans them.
        std::fs::create_dir_all(&staging).unwrap();
        let mut orphans = Vec::new();
        for idx in 0..4usize {
            blobs::forget_durable(dir.path());
            let mut w = stage_sync_in(&staging, "orphan", 1 << 20).unwrap();
            w.write(format!("orphan-{idx}.example\n").as_bytes()).unwrap();
            let mut f = w.finish().unwrap();
            let ogz = blobs::gz_path(dir.path(), f.blake3()).unwrap();
            let plan = blobs::prepare_staged_text(dir.path(), &mut f).unwrap();
            let _fail = fsync_hook::ScopedFail::new(blobs_dir.clone());
            assert!(blobs::adopt_prepared_staged(dir.path(), &mut f, plan).is_err());
            orphans.push(ogz);
        }

        // Restart #2: sweep removes unreferenced orphans, keeps referenced m1 blob, and rebuild
        // restores both actual rules even while the blobs registry row is still missing!
        stop1.cancel();
        drop(state1);
        let (state2, stop2) = start_core(dir.path()).await;
        for o in &orphans {
            assert!(!o.exists(), "unreferenced orphan {} must be swept", o.display());
        }
        assert!(gz.exists(), "referenced manual source blob must survive sweep");
        wait_until("restart #2 rebuilds m1 with both rules", || async {
            state2
                .entries
                .registry()
                .live("m1")
                .is_some_and(|v| !state2.entries.registry().is_damaged(v.dir))
                && run_count(&state2, "m1").await >= 2
                && !state2.feeds.is_busy("m1")
        })
        .await;
        assert_eq!(open_keys(&state2, "m1"), want_keys);

        // Identical save restores the missing blobs row cleanly.
        let r_reg = save(
            &state2,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(two_rules.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!r_reg.changed);
        assert!(file_info(&state2, "m1").await.unwrap().unwrap().blob_registered);

        // --- Part 2: Even when bytes WERE missing/lost at restart so rebuild published an EMPTY
        //     rebuilt store (0 rules, healthy), an identical save restoring the bytes MUST replay
        //     the skipped source so BOTH actual rules return (no false healthy/no-op empty store). ---
        let view2 = testkit::view(&state2, "m1").unwrap();
        let dir2 = view2.dir;
        for seg in &view2.segs {
            std::fs::remove_file(seg.path()).unwrap();
        }
        drop(view2);
        state2
            .db
            .write({
                let b = b3.clone();
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 = ?1", [b])?;
                    c.execute(
                        "UPDATE feed_store SET damaged = 'lost segments and blob' WHERE dir = ?1",
                        [dir2],
                    )?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        std::fs::remove_file(&gz).unwrap();
        let runs_before_empty_rebuild = run_count(&state2, "m1").await;

        stop2.cancel();
        drop(state2);
        let (state3, stop3) = start_core(dir.path()).await;
        wait_until("restart #3 empty rebuild completes", || async {
            state3
                .entries
                .registry()
                .live("m1")
                .is_some_and(|v| !state3.entries.registry().is_damaged(v.dir))
                && run_count(&state3, "m1").await > runs_before_empty_rebuild
                && !state3.feeds.is_busy("m1")
        })
        .await;
        assert!(
            open_keys(&state3, "m1").is_empty(),
            "rebuilt store is empty while source blob is absent"
        );

        // Identical save restores bytes + blobs row AND replays the skipped two-rule source!
        let runs_after_empty = run_count(&state3, "m1").await;
        let r_restore = save(
            &state3,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(two_rules.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!r_restore.changed);
        wait_until(
            "skipped manual source replays and restores both rules",
            || async { run_count(&state3, "m1").await > runs_after_empty && !state3.feeds.is_busy("m1") },
        )
        .await;
        assert_eq!(open_keys(&state3, "m1"), want_keys);
        assert!(file_info(&state3, "m1").await.unwrap().unwrap().blob_registered);

        // Subsequent identical save is now a truthful no-op (zero extra runs, rules preserved).
        let runs_final = run_count(&state3, "m1").await;
        let r_noop = save(
            &state3,
            "m1",
            Some(version.clone()),
            axum::body::Body::from(two_rules.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!r_noop.changed);
        assert_eq!(r_noop.saved_at, saved.saved_at);
        assert_eq!(run_count(&state3, "m1").await, runs_final);
        assert_eq!(open_keys(&state3, "m1"), want_keys);

        stop3.cancel();
        drop(state3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn release_coordinates_fresh_damage_interleaving_and_healthy_no_loop_with_real_retention_pruning() {
        use super::{file_info, save};
        use crate::blobs;
        use crate::config::{Actor, EntityKind, store::Op};
        use crate::feeds::{retention::FeedRetention, testkit};
        use crate::instance::{InitOptions, init};
        use crate::retention::{RetentionCx, RetentionHook};
        use crate::run::{StartOptions, start_with};
        use crate::state::SharedState;
        use std::path::PathBuf;
        use std::sync::{Arc, Barrier};
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        async fn wait_until<F, Fut>(label: &str, mut pred: F)
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if pred().await {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for: {label}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        async fn run_count(state: &SharedState, feed: &str) -> i64 {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1",
                        [f],
                        |r| r.get(0),
                    )?)
                })
                .await
                .unwrap()
        }

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let web_port = free_port();
        let mut edge_port = free_port();
        while edge_port == web_port {
            edge_port = free_port();
        }
        init(&InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: Some(web_port),
            web_addresses: None,
            edge_port: Some(edge_port),
            lanca_zones: None,
        })
        .unwrap();
        let stop = CancellationToken::new();
        let (state, _info) = start_with(
            dir.path(),
            stop.clone(),
            StartOptions {
                any_port: true,
                clock_synced: Some(true),
                disk_watch: false,
                release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        state
            .config
            .apply(
                EntityKind::Feed,
                Op::Create(serde_json::json!({
                    "id": "m-race",
                    "name": "Race Feed",
                    "category": "mixed",
                    "format": "plain",
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        state.feeds.reload(&state).await;

        let body = b"one.example\ntwo.example\n";
        let _ = save(
            &state,
            "m-race",
            None,
            axum::body::Body::from(body.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("initial m-race run and heavy lane finish", || async {
            let st = state.scheduler.heavy.stats();
            run_count(&state, "m-race").await == 1
                && !state.feeds.is_busy("m-race")
                && st.queued == 0
                && st.running.is_none()
        })
        .await;
        let dir_m = testkit::view(&state, "m-race").unwrap().dir;

        // 1. Healthy no-loop: feed is busy, damage queues pending_rebuild, then store becomes
        //    healthy via install_repaired before release -> release consumes pending_rebuild
        //    without launching a redundant rebuild.
        assert_eq!(state.feeds.acquire_many(&["m-race".into()]), vec!["m-race"]);
        assert!(
            state
                .entries
                .registry()
                .mark_damaged(dir_m, "transient before repair")
        );
        state.feeds.want_rebuild(&state, "m-race");
        let current_view = (*state.entries.registry().live("m-race").unwrap()).clone();
        state.entries.registry().install_repaired(current_view);
        assert!(!state.entries.registry().live_is_damaged("m-race"));
        let runs_before_healthy_release = run_count(&state, "m-race").await;
        let heavy_before = state.scheduler.heavy.stats();
        assert_eq!(heavy_before.queued, 0);
        assert!(heavy_before.running.is_none());
        state.feeds.release(&state, "m-race");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!state.feeds.is_busy("m-race"));
        assert_eq!(run_count(&state, "m-race").await, runs_before_healthy_release);
        let heavy_after = state.scheduler.heavy.stats();
        assert_eq!(heavy_after.queued, 0);
        assert!(heavy_after.running.is_none());
        assert_eq!(heavy_after.completed, heavy_before.completed);

        // 1b. Post-install_repaired / pre-release window (Defect 3):
        //     (a) Rebuild starts on damage mark m1, installs healthy view, fresh damage m2 arrives
        //         AND the damage watcher runs `rebuild::request(&state)` BEFORE `release()`.
        //         `release()` must immediately launch a new rebuild (never stalling idle for 600s),
        //         and stay quiet once healthy.
        {
            let live_dir = testkit::view(&state, "m-race").unwrap().dir;
            assert!(state.feeds.begin_test_rebuild_on_damage(
                &state,
                "m-race",
                live_dir,
                "initial rebuild damage"
            ));
            let repaired_view = (*state.entries.registry().live("m-race").unwrap()).clone();
            state.entries.registry().install_repaired(repaired_view);
            assert!(!state.entries.registry().live_is_damaged("m-race"));

            // Fresh damage strikes AFTER install_repaired and BEFORE release, and watcher runs.
            assert!(
                state
                    .entries
                    .registry()
                    .mark_damaged(live_dir, "fresh damage before release")
            );
            assert!(crate::feeds::rebuild::request(&state));
            let runs_before = run_count(&state, "m-race").await;
            state.feeds.release(&state, "m-race");
            wait_until(
                "post-install_repaired fresh damage with watcher rebuilds immediately",
                || async {
                    let st = state.scheduler.heavy.stats();
                    !state.entries.registry().live_is_damaged("m-race")
                        && run_count(&state, "m-race").await > runs_before
                        && !state.feeds.is_busy("m-race")
                        && st.queued == 0
                        && st.running.is_none()
                },
            )
            .await;
            let runs_settled = run_count(&state, "m-race").await;
            let heavy_settled = state.scheduler.heavy.stats();
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(!state.feeds.is_busy("m-race"));
            assert_eq!(run_count(&state, "m-race").await, runs_settled);
            assert_eq!(state.scheduler.heavy.stats().completed, heavy_settled.completed);
        }

        //     (b) Same window even if `release()` runs BEFORE the watcher runs `rebuild::request`.
        //         Pause the background damage watcher across `mark_damaged` and `release` so the
        //         watcher cannot race before or right after `release` and hide `release`'s wake.
        {
            let _pause_watcher = crate::feeds::rebuild::pause_watcher_for_test().await;
            let live_dir = testkit::view(&state, "m-race").unwrap().dir;
            assert!(state.feeds.begin_test_rebuild_on_damage(
                &state,
                "m-race",
                live_dir,
                "initial rebuild damage b"
            ));
            let repaired_view = (*state.entries.registry().live("m-race").unwrap()).clone();
            state.entries.registry().install_repaired(repaired_view);
            assert!(
                state
                    .entries
                    .registry()
                    .mark_damaged(live_dir, "fresh damage before watcher and release")
            );
            let runs_before = run_count(&state, "m-race").await;
            state.feeds.release(&state, "m-race");
            wait_until(
                "post-install_repaired fresh damage before watcher rebuilds immediately",
                || async {
                    let st = state.scheduler.heavy.stats();
                    !state.entries.registry().live_is_damaged("m-race")
                        && run_count(&state, "m-race").await > runs_before
                        && !state.feeds.is_busy("m-race")
                        && st.queued == 0
                        && st.running.is_none()
                },
            )
            .await;
        }

        //     (c) Failed rebuild on the SAME damage mark (never called `install_repaired`): even
        //         if the watcher re-observes the same damage during the rebuild, `release()` must
        //         NOT spin in a tight rebuild loop — it frees the feed for `RETRY` backoff.
        //         Pause the background damage watcher here so a queued notification from
        //         `mark_damaged` cannot race after `release()` and start a separate watcher pass.
        {
            let _pause_watcher = crate::feeds::rebuild::pause_watcher_for_test().await;
            let live_dir = testkit::view(&state, "m-race").unwrap().dir;
            assert!(state.feeds.begin_test_rebuild_on_damage(
                &state,
                "m-race",
                live_dir,
                "same damage across failed rebuild"
            ));
            assert!(crate::feeds::rebuild::request(&state));
            let runs_before = run_count(&state, "m-race").await;
            let heavy_before_fail = state.scheduler.heavy.stats();
            state.feeds.release(&state, "m-race");
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(!state.feeds.is_busy("m-race"));
            assert!(state.entries.registry().live_is_damaged("m-race"));
            assert_eq!(run_count(&state, "m-race").await, runs_before);
            assert_eq!(
                state.scheduler.heavy.stats().completed,
                heavy_before_fail.completed
            );
            // Restore healthy view before releasing the watcher pause and continuing to
            // concurrent race rounds.
            let repaired_view = (*state.entries.registry().live("m-race").unwrap()).clone();
            state.entries.registry().install_repaired(repaired_view);
            assert!(!state.entries.registry().live_is_damaged("m-race"));
        }

        // 2. Concurrent interleaving: race release() against fresh mark_damaged() + want_rebuild()
        //    on two OS threads behind a Barrier across 16 rounds. Every round MUST immediately
        //    rebuild without ever leaving a damaged idle feed stalled for RETRY (600s) or
        //    deadlocking on lock order.
        for round in 0..16usize {
            let live_dir = testkit::view(&state, "m-race").unwrap().dir;
            assert_eq!(
                state.feeds.acquire_many(&["m-race".into()]),
                vec!["m-race"],
                "round {round}: feed must be idle before acquiring"
            );
            let runs_before = run_count(&state, "m-race").await;
            let barrier = Arc::new(Barrier::new(2));
            let rt = tokio::runtime::Handle::current();
            let s_rel = state.clone();
            let b_rel = barrier.clone();
            let rt_rel = rt.clone();
            let t_rel = std::thread::spawn(move || {
                let _enter = rt_rel.enter();
                b_rel.wait();
                s_rel.feeds.release(&s_rel, "m-race");
            });
            let s_dmg = state.clone();
            let b_dmg = barrier.clone();
            let t_dmg = std::thread::spawn(move || {
                let _enter = rt.enter();
                b_dmg.wait();
                let _ = s_dmg
                    .entries
                    .registry()
                    .mark_damaged(live_dir, "fresh race damage");
                s_dmg.feeds.want_rebuild(&s_dmg, "m-race");
            });
            t_rel.join().unwrap();
            t_dmg.join().unwrap();
            wait_until(&format!("round {round} rebuild recovers promptly"), || async {
                !state.entries.registry().live_is_damaged("m-race")
                    && run_count(&state, "m-race").await > runs_before
                    && !state.feeds.is_busy("m-race")
            })
            .await;
        }

        // 3. Real FeedRetention pruning: save a second file so run #1 is older than head, backdate
        //    run #1 past raw_downloads retention, arm pending obligations for BOTH old_b3 and
        //    head_b3, then run real FeedRetention::of(&state).step(&RetentionCx::of(&state)) so
        //    RELEASE_DOWNLOADS releases run #1's blob and prunes only old_b3 while keeping head_b3.
        let old_info = file_info(&state, "m-race").await.unwrap().unwrap();
        let old_b3 = old_info.blake3;
        let runs_before_v2 = run_count(&state, "m-race").await;
        let _ = save(
            &state,
            "m-race",
            Some(old_info.version),
            axum::body::Body::from(b"three.example\n".to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("second m-race run finishes", || async {
            run_count(&state, "m-race").await > runs_before_v2 && !state.feeds.is_busy("m-race")
        })
        .await;
        let head_b3 = file_info(&state, "m-race").await.unwrap().unwrap().blake3;
        assert_ne!(old_b3, head_b3);
        state
            .db
            .write({
                let ob = old_b3.clone();
                move |c| {
                    c.execute(
                        "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00Z',
                                              confirmed_at = '2020-01-01T00:00:00Z',
                                              updated_at = '2020-01-01T00:00:00Z'
                         WHERE feed_id = 'm-race' AND blob = ?1",
                        [&ob],
                    )?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        let sgen = state
            .db
            .read(|c| Ok::<_, anyhow::Error>(crate::feeds::store::source_gen(c, "m-race")?))
            .await
            .unwrap();
        let tracker = state.feeds.repair_tracker();
        tracker.note_pending_blob_repair("m-race", sgen, &old_b3);
        tracker.note_pending_blob_repair("m-race", sgen, &head_b3);
        assert!(tracker.has_pending_blob_repair_for("m-race", &old_b3));
        assert!(tracker.has_pending_blob_repair_for("m-race", &head_b3));

        let hook = FeedRetention::of(&state);
        let cx = RetentionCx::of(&state);
        let _ = hook.step(&cx).await.unwrap();
        let old_still_in_runs: bool = state
            .db
            .read({
                let ob = old_b3.clone();
                move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT exists(SELECT 1 FROM feed_runs WHERE feed_id = 'm-race' AND blob = ?1)",
                        [ob],
                        |r| r.get(0),
                    )?)
                }
            })
            .await
            .unwrap();
        assert!(
            !old_still_in_runs,
            "real RELEASE_DOWNLOADS must release expired run #1"
        );
        assert!(
            !blobs::has_text(dir.path(), &old_b3),
            "retention must remove unreferenced expired blob file"
        );
        assert!(
            !tracker.has_pending_blob_repair_for("m-race", &old_b3),
            "retention must prune released unretained digest"
        );
        assert!(
            tracker.has_pending_blob_repair_for("m-race", &head_b3),
            "retention must preserve still-retained head digest"
        );
        tracker.clear_pending_blob_repair("m-race");
        assert_eq!(tracker.pending_blob_repair_count(), 0);

        stop.cancel();
        drop(state);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn restart_omitted_replays_recover_all_three_sources_and_zero_rule_head_stays_quiet() {
        use super::{SaveError, file_info, save};
        use crate::blobs::{self, fsync_hook};
        use crate::config::{Actor, EntityKind, store::Op};
        use crate::feeds::{store as feed_store, testkit};
        use crate::instance::{InitOptions, init};
        use crate::run::{StartOptions, start_with};
        use crate::state::SharedState;
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        async fn wait_until<F, Fut>(label: &str, mut pred: F)
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if pred().await {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for: {label}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        async fn run_count(state: &SharedState, feed: &str) -> i64 {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1",
                        [f],
                        |r| r.get(0),
                    )?)
                })
                .await
                .unwrap()
        }

        async fn newest_run_kind(state: &SharedState, feed: &str) -> Option<String> {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    use rusqlite::OptionalExtension;
                    Ok::<_, anyhow::Error>(
                        c.query_row(
                            "SELECT kind FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
                            [f],
                            |r| r.get(0),
                        )
                        .optional()?,
                    )
                })
                .await
                .unwrap()
        }

        async fn omitted_of(state: &SharedState, feed: &str) -> BTreeSet<String> {
            let f = feed.to_string();
            state
                .db
                .read(move |c| Ok::<_, anyhow::Error>(feed_store::active_omitted_replays(c, &f)?))
                .await
                .unwrap()
        }

        fn open_keys(state: &SharedState, feed: &str) -> Vec<String> {
            let mut keys: Vec<String> = testkit::rows(state, feed)
                .into_iter()
                .filter(|r| r.is_open())
                .map(|r| format!("{}:{}", r.rule_type, r.key))
                .collect();
            keys.sort();
            keys
        }

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap()
        }

        async fn start_core(data_dir: &Path) -> (SharedState, CancellationToken) {
            let stop = CancellationToken::new();
            let opts = StartOptions {
                any_port: true,
                clock_synced: Some(true),
                disk_watch: false,
                release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
                ..Default::default()
            };
            let mut tries = 0;
            let (state, _info) = loop {
                match start_with(data_dir, stop.clone(), opts.clone()).await {
                    Err(e) if e.code == crate::error::EXIT_IN_USE && tries < 150 => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    r => break r.unwrap(),
                }
            };
            (state, stop)
        }

        let dir = tempfile::tempdir().unwrap();
        let web_port = free_port();
        let mut edge_port = free_port();
        while edge_port == web_port {
            edge_port = free_port();
        }
        init(&InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: Some(web_port),
            web_addresses: None,
            edge_port: Some(edge_port),
            lanca_zones: None,
        })
        .unwrap();

        let (state1, stop1) = start_core(dir.path()).await;
        for (id, name) in [
            ("m3-repair", "Three Retained Repair"),
            ("m3-saves", "Three Retained Saves"),
            ("m-donor", "Donor Feed"),
            ("m-zero", "Zero Rule Head"),
        ] {
            state1
                .config
                .apply(
                    EntityKind::Feed,
                    Op::Create(serde_json::json!({
                        "id": id,
                        "name": name,
                        "category": "mixed",
                        "format": "plain",
                        "modes": { "dns": { "mode": "aggregate" } },
                    })),
                    Actor::cli(),
                    None,
                )
                .await
                .unwrap();
        }
        state1.feeds.reload(&state1).await;

        let src1 = b"rule-one.example\n";
        let src2 = b"rule-two.example\n";
        let src3 = b"rule-three.example\n";
        let b1 = picket_api::ids::object_id(src1);
        let b3 = picket_api::ids::object_id(src3);
        let all_three = vec![
            "dns:example.rule-one".to_string(),
            "dns:example.rule-three".to_string(),
            "dns:example.rule-two".to_string(),
        ];

        // Seed both 3-source aggregate feeds with all three retained sources.
        let mut v3_repair = String::new();
        let mut v3_saves = String::new();
        for (feed, v3_out) in [("m3-repair", &mut v3_repair), ("m3-saves", &mut v3_saves)] {
            let mut base: Option<String> = None;
            for (idx, body) in [src1.as_slice(), src2.as_slice(), src3.as_slice()]
                .into_iter()
                .enumerate()
            {
                let res = save(
                    &state1,
                    feed,
                    base.clone(),
                    axum::body::Body::from(body.to_vec()),
                    None,
                    Actor::cli(),
                )
                .await
                .unwrap();
                base = Some(res.version);
                let want = (idx + 1) as i64;
                wait_until(&format!("{feed} save {want}"), || async {
                    run_count(&state1, feed).await == want && !state1.feeds.is_busy(feed)
                })
                .await;
            }
            *v3_out = base.unwrap();
            assert_eq!(open_keys(&state1, feed), all_three);
        }

        // Seed zero-rule newest head feed: 2 non-empty sources + 1 legitimate empty/comment head.
        let z1 = b"zero-one.example\n";
        let z2 = b"zero-two.example\n";
        let z3_empty = b"# legitimate zero-rule head\n";
        let want_zero_keys = vec![
            "dns:example.zero-one".to_string(),
            "dns:example.zero-two".to_string(),
        ];
        let mut z_base: Option<String> = None;
        for (idx, body) in [z1.as_slice(), z2.as_slice(), z3_empty.as_slice()]
            .into_iter()
            .enumerate()
        {
            let res = save(
                &state1,
                "m-zero",
                z_base.clone(),
                axum::body::Body::from(body.to_vec()),
                None,
                Actor::cli(),
            )
            .await
            .unwrap();
            z_base = Some(res.version);
            let want = (idx + 1) as i64;
            wait_until(&format!("m-zero save {want}"), || async {
                run_count(&state1, "m-zero").await == want && !state1.feeds.is_busy("m-zero")
            })
            .await;
        }
        let z3_version = z_base.unwrap();
        assert_eq!(open_keys(&state1, "m-zero"), want_zero_keys);

        // Damage segments for all three feeds; additionally delete TWO of the three retained
        // source blobs (b1 and b3) on disk and from `blobs` so restart rebuilds skip both for
        // `m3-repair` and `m3-saves`, while ALL 3 blobs stay intact for `m-zero`.
        for feed in ["m3-repair", "m3-saves", "m-zero"] {
            let v = testkit::view(&state1, feed).unwrap();
            let d = v.dir;
            for seg in &v.segs {
                std::fs::remove_file(seg.path()).unwrap();
            }
            drop(v);
            state1
                .db
                .write(move |c| {
                    c.execute(
                        "UPDATE feed_store SET damaged = 'lost segments on restart' WHERE dir = ?1",
                        [d],
                    )?;
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }
        state1
            .db
            .write({
                let b1_s = b1.clone();
                let b3_s = b3.clone();
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 IN (?1, ?2)", [b1_s, b3_s])?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        std::fs::remove_file(blobs::gz_path(dir.path(), &b1).unwrap()).unwrap();
        std::fs::remove_file(blobs::gz_path(dir.path(), &b3).unwrap()).unwrap();

        // --- Real Restart #1 ---
        stop1.cancel();
        drop(state1);
        let (state2, stop2) = start_core(dir.path()).await;

        for feed in ["m3-repair", "m3-saves", "m-zero"] {
            wait_until(&format!("restart #1 rebuilds {feed}"), || async {
                let st = state2.scheduler.heavy.stats();
                state2
                    .entries
                    .registry()
                    .live(feed)
                    .is_some_and(|v| !state2.entries.registry().is_damaged(v.dir))
                    && run_count(&state2, feed).await == 4
                    && !state2.feeds.is_busy(feed)
                    && st.queued == 0
                    && st.running.is_none()
            })
            .await;
        }

        // Counterexample check (`m-zero`): all 3 sources replayed cleanly despite zero-rule newest
        // head -> zero omitted replays, effective rules intact, NO spurious 4th save!
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(run_count(&state2, "m-zero").await, 4);
        assert_eq!(
            newest_run_kind(&state2, "m-zero").await.as_deref(),
            Some("rebuild")
        );
        assert!(omitted_of(&state2, "m-zero").await.is_empty());
        assert_eq!(open_keys(&state2, "m-zero"), want_zero_keys);
        let z_noop = save(
            &state2,
            "m-zero",
            Some(z3_version.clone()),
            axum::body::Body::from(z3_empty.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!z_noop.changed);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(run_count(&state2, "m-zero").await, 4);
        assert_eq!(open_keys(&state2, "m-zero"), want_zero_keys);

        // Both `m3-repair` and `m3-saves` skipped TWO of three sources (`b1` and `b3`), leaving
        // only `rule-two.example` and persisting both exact omissions.
        let want_omitted_both: BTreeSet<String> = [b1.clone(), b3.clone()].into_iter().collect();
        for feed in ["m3-repair", "m3-saves"] {
            assert_eq!(open_keys(&state2, feed), vec!["dns:example.rule-two"]);
            assert_eq!(omitted_of(&state2, feed).await, want_omitted_both);
        }

        // Path 1 (`m3-repair`): restore `b3` via identical save (with a transient fsync EIO retry
        // first!), then restore `b1` via an ordinary save on `m-donor` (shared content-addressed
        // blob) and a second identical check/save on `m3-repair` -> ALL 3 effective rules return!
        let blobs_dir = dir.path().join(blobs::BLOBS_DIR);
        {
            let _fail = fsync_hook::ScopedFail::new(blobs_dir.clone());
            let err = save(
                &state2,
                "m3-repair",
                Some(v3_repair.clone()),
                axum::body::Body::from(src3.to_vec()),
                None,
                Actor::cli(),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, SaveError::Other(_)));
        }
        let runs_before_b3 = run_count(&state2, "m3-repair").await;
        let r_b3 = save(
            &state2,
            "m3-repair",
            Some(v3_repair.clone()),
            axum::body::Body::from(src3.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!r_b3.changed);
        wait_until(
            "m3-repair rebuild recovers b3 while keeping b1 omitted",
            || async {
                !state2.entries.registry().live_is_damaged("m3-repair")
                    && run_count(&state2, "m3-repair").await > runs_before_b3
                    && !state2.feeds.is_busy("m3-repair")
            },
        )
        .await;
        assert_eq!(
            open_keys(&state2, "m3-repair"),
            vec!["dns:example.rule-three", "dns:example.rule-two"]
        );
        assert_eq!(
            omitted_of(&state2, "m3-repair").await,
            BTreeSet::from([b1.clone()])
        );

        // Now restore `b1` via an ordinary save on `m-donor`, then retry identical save on
        // `m3-repair` -> sees `b1` is readable on disk and rebuilds to recover ALL 3 rules!
        let _ = save(
            &state2,
            "m-donor",
            None,
            axum::body::Body::from(src1.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("m-donor saves b1", || async {
            run_count(&state2, "m-donor").await == 1 && !state2.feeds.is_busy("m-donor")
        })
        .await;
        let runs_before_b1 = run_count(&state2, "m3-repair").await;
        let r_b1 = save(
            &state2,
            "m3-repair",
            Some(v3_repair.clone()),
            axum::body::Body::from(src3.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        assert!(!r_b1.changed);
        wait_until("m3-repair rebuild recovers all 3 rules", || async {
            !state2.entries.registry().live_is_damaged("m3-repair")
                && run_count(&state2, "m3-repair").await > runs_before_b1
                && !state2.feeds.is_busy("m3-repair")
        })
        .await;
        assert_eq!(open_keys(&state2, "m3-repair"), all_three);
        assert!(omitted_of(&state2, "m3-repair").await.is_empty());
        assert!(
            file_info(&state2, "m3-repair")
                .await
                .unwrap()
                .unwrap()
                .blob_registered
        );

        // Path 2 (`m3-saves`): both `b1` and `b3` are now back on disk, while `m3-saves` has NOT
        // been touched yet (still has 1 rule and `omitted_replays == {b1, b3}`). A real Restart #2
        // automatically resumes omitted replays and recovers ALL 3 effective rules on `m3-saves`,
        // while keeping `m-zero` and `m3-repair` completely quiet!
        assert_eq!(open_keys(&state2, "m3-saves"), vec!["dns:example.rule-two"]);
        let runs_m3_repair_before_r2 = run_count(&state2, "m3-repair").await;
        let runs_m3_saves_before_r2 = run_count(&state2, "m3-saves").await;
        let runs_m_zero_before_r2 = run_count(&state2, "m-zero").await;
        stop2.cancel();
        drop(state2);

        let (state3, stop3) = start_core(dir.path()).await;
        wait_until("restart #2 recovers all 3 rules for m3-saves", || async {
            let st = state3.scheduler.heavy.stats();
            !state3.entries.registry().live_is_damaged("m3-saves")
                && run_count(&state3, "m3-saves").await > runs_m3_saves_before_r2
                && !state3.feeds.is_busy("m3-saves")
                && st.queued == 0
                && st.running.is_none()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(open_keys(&state3, "m3-saves"), all_three);
        assert!(omitted_of(&state3, "m3-saves").await.is_empty());
        assert_eq!(open_keys(&state3, "m3-repair"), all_three);
        assert_eq!(run_count(&state3, "m3-repair").await, runs_m3_repair_before_r2);
        assert_eq!(open_keys(&state3, "m-zero"), want_zero_keys);
        assert_eq!(run_count(&state3, "m-zero").await, runs_m_zero_before_r2);

        // Confirm `v3_saves` is still the active head version of `m3-saves`.
        assert_eq!(
            file_info(&state3, "m3-saves").await.unwrap().unwrap().version,
            v3_saves
        );

        stop3.cancel();
        drop(state3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn append_exceeding_lowered_cap_returns_too_large_413_for_plain_and_gzip() {
        use super::{SaveError, append, file_info, save};
        use crate::blobs;
        use crate::config::{Actor, EntityKind, store::Op};
        use crate::instance::{InitOptions, init};
        use crate::run::{StartOptions, start_with};
        use std::path::PathBuf;
        use tokio_util::sync::CancellationToken;

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let web_port = free_port();
        let mut edge_port = free_port();
        while edge_port == web_port {
            edge_port = free_port();
        }
        init(&InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: Some(web_port),
            web_addresses: None,
            edge_port: Some(edge_port),
            lanca_zones: None,
        })
        .unwrap();
        let stop = CancellationToken::new();
        let (state, _info) = start_with(
            dir.path(),
            stop.clone(),
            StartOptions {
                any_port: true,
                clock_synced: Some(true),
                disk_watch: false,
                release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
                ..StartOptions::default()
            },
        )
        .await
        .unwrap();

        let feed_doc = serde_json::json!({
            "id": "m-cap",
            "name": "Cap Append",
            "format": "plain",
            "category": "security"
        });
        state
            .config
            .apply(EntityKind::Feed, Op::Create(feed_doc), Actor::cli(), None)
            .await
            .unwrap();
        state.feeds.reload(&state).await;

        // Save a >1 MiB file while the default 256 MiB cap is active.
        let mut big = String::with_capacity(1_200_000);
        let mut idx = 0usize;
        while big.len() < 1_150_000 {
            use std::fmt::Write as _;
            writeln!(&mut big, "cap-{idx}.example").unwrap();
            idx += 1;
        }
        let saved = save(
            &state,
            "m-cap",
            None,
            axum::body::Body::from(big.as_bytes().to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        let info = file_info(&state, "m-cap").await.unwrap().unwrap();
        assert_eq!(info.version, saved.version);

        // Lower feeds.max_download_mib to 1 MiB.
        state
            .config
            .patch_settings(
                serde_json::json!({"feeds": {"max_download_mib": 1}}),
                Actor::cli(),
            )
            .await
            .unwrap();

        // Case 1 (gzip blob > lowered cap): append must return SaveError::TooLarge (413).
        let err_gz = append(
            &state,
            "m-cap",
            axum::body::Body::from(r#"{"lines":["extra-gz.example"]}"#),
            None,
            Actor::cli(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_gz, SaveError::TooLarge(max) if max == 1024 * 1024),
            "expected SaveError::TooLarge for gzip blob over lowered cap, got {err_gz:?}"
        );

        // Case 2 (legacy plain blob > lowered cap): remove .gz and keep intact plain <b3>;
        // append must still hit SaveError::TooLarge (413), never a 500 raw-read error.
        let gz = blobs::gz_path(dir.path(), &info.blake3).unwrap();
        let plain = blobs::path(dir.path(), &info.blake3).unwrap();
        std::fs::write(&plain, big.as_bytes()).unwrap();
        std::fs::remove_file(&gz).unwrap();
        let err_plain = append(
            &state,
            "m-cap",
            axum::body::Body::from(r#"{"lines":["extra-plain.example"]}"#),
            None,
            Actor::cli(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_plain, SaveError::TooLarge(max) if max == 1024 * 1024),
            "expected SaveError::TooLarge for plain blob over lowered cap, got {err_plain:?}"
        );

        stop.cancel();
        drop(state);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn handoff_preserves_later_obligation_independent_omission_recovers_and_restart_reconciles_metadata()
     {
        use super::{file_info, handoff_identical_manual_repair, save};
        use crate::blobs::{self, fsync_hook};
        use crate::config::{Actor, EntityKind, store::Op};
        use crate::feeds::testkit;
        use crate::instance::{InitOptions, init};
        use crate::run::{StartOptions, start_with};
        use crate::state::SharedState;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        async fn wait_until<F, Fut>(label: &str, mut pred: F)
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if pred().await {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for {label}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        async fn start_core(
            data_dir: &std::path::Path,
            clock: &crate::clock::ManualTime,
        ) -> (SharedState, CancellationToken) {
            let stop = CancellationToken::new();
            let opts = StartOptions {
                any_port: true,
                clock_synced: Some(true),
                time: Some(clock.clone()),
                disk_watch: false,
                release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
                ..StartOptions::default()
            };
            let mut tries = 0;
            let (state, _info) = loop {
                match start_with(data_dir, stop.clone(), opts.clone()).await {
                    Err(e) if e.code == crate::error::EXIT_IN_USE && tries < 150 => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    r => break r.unwrap(),
                }
            };
            (state, stop)
        }

        async fn run_count(state: &SharedState, feed: &str) -> i64 {
            let f = feed.to_string();
            state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(c.query_row(
                        "SELECT COUNT(*) FROM feed_runs WHERE feed_id = ?1",
                        [&f],
                        |r| r.get(0),
                    )?)
                })
                .await
                .unwrap()
        }

        async fn omitted_of(state: &SharedState, feed: &str) -> std::collections::BTreeSet<String> {
            let f = feed.to_string();
            state
                .db
                .read(move |c| Ok::<_, anyhow::Error>(crate::feeds::store::active_omitted_replays(c, &f)?))
                .await
                .unwrap()
        }

        fn open_keys(state: &SharedState, feed: &str) -> Vec<String> {
            let mut keys: Vec<String> = testkit::rows(state, feed)
                .into_iter()
                .filter(|r| r.is_open())
                .map(|r| format!("{}:{}", r.rule_type, r.key))
                .collect();
            keys.sort();
            keys
        }

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let web_port = free_port();
        let mut edge_port = free_port();
        while edge_port == web_port {
            edge_port = free_port();
        }
        init(&InitOptions {
            data_dir: dir.path().to_path_buf(),
            web_port: Some(web_port),
            web_addresses: None,
            edge_port: Some(edge_port),
            lanca_zones: None,
        })
        .unwrap();
        let clock = crate::clock::ManualTime::new();
        let (state, stop) = start_core(dir.path(), &clock).await;

        let feed_doc = serde_json::json!({
            "id": "m-indep",
            "name": "Independent Omissions",
            "format": "plain",
            "category": "security",
            "modes": { "dns": { "mode": "aggregate" } }
        });
        state
            .config
            .apply(EntityKind::Feed, Op::Create(feed_doc), Actor::cli(), None)
            .await
            .unwrap();
        state.feeds.reload(&state).await;

        // Save 3 aggregate versions: A, B, and head C.
        let src_a = b"indep-a.example\n";
        let src_b = b"indep-b.example\n";
        let src_c = b"indep-c.example\n";
        let b3_a = picket_api::ids::object_id(src_a);
        let b3_b = picket_api::ids::object_id(src_b);
        let b3_c = picket_api::ids::object_id(src_c);

        let r1 = save(
            &state,
            "m-indep",
            None,
            axum::body::Body::from(src_a.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("run 1", || async {
            run_count(&state, "m-indep").await == 1 && !state.feeds.is_busy("m-indep")
        })
        .await;
        let r2 = save(
            &state,
            "m-indep",
            Some(r1.version),
            axum::body::Body::from(src_b.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("run 2", || async {
            run_count(&state, "m-indep").await == 2 && !state.feeds.is_busy("m-indep")
        })
        .await;
        let r3 = save(
            &state,
            "m-indep",
            Some(r2.version),
            axum::body::Body::from(src_c.to_vec()),
            None,
            Actor::cli(),
        )
        .await
        .unwrap();
        wait_until("run 3", || async {
            run_count(&state, "m-indep").await == 3 && !state.feeds.is_busy("m-indep")
        })
        .await;

        let gz_a = blobs::gz_path(dir.path(), &b3_a).unwrap();
        let gz_b = blobs::gz_path(dir.path(), &b3_b).unwrap();
        let gz_c = blobs::gz_path(dir.path(), &b3_c).unwrap();
        let prefix_a = gz_a.parent().unwrap().to_path_buf();
        let prefix_b = gz_b.parent().unwrap().to_path_buf();
        assert_ne!(
            prefix_a, prefix_b,
            "test digests A and B must have distinct blob prefix dirs"
        );
        let bytes_a = std::fs::read(&gz_a).unwrap();
        let bytes_b = std::fs::read(&gz_b).unwrap();

        // Hide both A and B and rebuild damaged store so omitted_replays == {A, B}.
        std::fs::remove_file(&gz_a).unwrap();
        std::fs::remove_file(&gz_b).unwrap();
        let view = testkit::view(&state, "m-indep").unwrap();
        for seg in &view.segs {
            let _ = std::fs::remove_file(seg.path());
        }
        assert!(state.entries.registry().mark_damaged(view.dir, "omit A and B"));
        wait_until("partial rebuild omits A and B", || async {
            run_count(&state, "m-indep").await == 4
                && !state.entries.registry().live_is_damaged("m-indep")
                && !state.feeds.is_busy("m-indep")
        })
        .await;
        assert_eq!(
            omitted_of(&state, "m-indep").await,
            [b3_a.clone(), b3_b.clone()].into()
        );
        assert_eq!(open_keys(&state, "m-indep"), vec!["dns:example.indep-c"]);

        // Subtest 1 (Finding #5): restore both A and B on disk, record a pending local repair for A
        // and inject EIO on A's prefix directory. `retry_omitted_replay_one` must re-arm retry for A,
        // keep A pending/omitted, AND still probe & recover independent readable omission B!
        std::fs::write(&gz_a, &bytes_a).unwrap();
        std::fs::write(&gz_b, &bytes_b).unwrap();
        let sgen = state
            .db
            .read(|c| Ok::<_, anyhow::Error>(crate::feeds::store::source_gen(c, "m-indep")?))
            .await
            .unwrap();
        let repairs = state.feeds.repair_tracker();
        repairs.note_pending_blob_repair("m-indep", sgen, &b3_a);
        let runs_before_indep = run_count(&state, "m-indep").await;
        {
            let _fail_a = fsync_hook::ScopedFail::new(prefix_a.clone());
            blobs::forget_durable(dir.path());
            super::super::retry_omitted_replay_one(state.clone(), "m-indep".into()).await;
            wait_until("independent omission B recovers while A fails fsync", || async {
                run_count(&state, "m-indep").await > runs_before_indep
                    && !state.entries.registry().live_is_damaged("m-indep")
                    && !state.feeds.is_busy("m-indep")
            })
            .await;
        }
        assert_eq!(
            open_keys(&state, "m-indep"),
            vec!["dns:example.indep-b", "dns:example.indep-c"]
        );
        assert_eq!(
            omitted_of(&state, "m-indep").await,
            [b3_a.clone()].into(),
            "B must be cleared from omitted_replays while undurable A stays omitted"
        );
        assert!(
            repairs.has_pending_for_gen_digest("m-indep", sgen, &b3_a),
            "failed local repair obligation for A must stay armed"
        );
        assert!(
            state.feeds.omitted_replay_retry_at("m-indep").is_some(),
            "waking rebuild for B must NOT clear A's scheduled omitted-replay retry deadline"
        );

        // Advance the controlled clock past A's retry deadline (with EIO cleared) and verify A
        // recovers purely from its scheduled retry via `check_turn` — no direct handoff needed!
        let runs_before_sched_a = run_count(&state, "m-indep").await;
        clock.advance(Duration::from_secs(61));
        let _ = super::super::check_turn(&state);
        wait_until("A recovers from scheduled retry after EIO clears", || async {
            run_count(&state, "m-indep").await > runs_before_sched_a
                && omitted_of(&state, "m-indep").await.is_empty()
                && !state.entries.registry().live_is_damaged("m-indep")
                && !state.feeds.is_busy("m-indep")
        })
        .await;
        assert_eq!(
            open_keys(&state, "m-indep"),
            vec![
                "dns:example.indep-a",
                "dns:example.indep-b",
                "dns:example.indep-c"
            ]
        );
        assert!(
            !repairs.has_pending_for_gen_digest("m-indep", sgen, &b3_a),
            "scheduled retry recovery must clear A's repair obligation"
        );

        // Subtest 2: an earlier non-repairing handoff (`repaired_blob = false`) on C waking an
        // older omission (A) must NOT clear a later pending repair obligation on C.
        std::fs::remove_file(&gz_a).unwrap();
        let view_h = testkit::view(&state, "m-indep").unwrap();
        for seg in &view_h.segs {
            let _ = std::fs::remove_file(seg.path());
        }
        let runs_before_omit_h = run_count(&state, "m-indep").await;
        assert!(
            state
                .entries
                .registry()
                .mark_damaged(view_h.dir, "omit A for handoff check")
        );
        wait_until("rebuild omits A for handoff check", || async {
            run_count(&state, "m-indep").await > runs_before_omit_h
                && !state.entries.registry().live_is_damaged("m-indep")
                && !state.feeds.is_busy("m-indep")
        })
        .await;
        std::fs::write(&gz_a, &bytes_a).unwrap();
        repairs.note_pending_blob_repair("m-indep", sgen, &b3_c);
        handoff_identical_manual_repair(&state, "m-indep", &b3_c, &r3.version, sgen, false).await;
        assert!(
            repairs.has_pending_for_gen_digest("m-indep", sgen, &b3_c),
            "non-repairing handoff must not clear a pending repair obligation on C"
        );
        wait_until("subtest 2 rebuild settles", || async {
            !state.entries.registry().live_is_damaged("m-indep") && !state.feeds.is_busy("m-indep")
        })
        .await;

        // Subtest 3: restart with BOTH A (EIO + missing blobs row, untracked across restart) and
        // B (ready) omitted — startup must note A's pending repair, let ready B rebuild and clear
        // B from omitted_replays, AND keep A's retry deadline armed so advancing the clock once
        // EIO clears restores A's missing blobs row and recovers all 3 rules automatically.
        std::fs::remove_file(&gz_a).unwrap();
        std::fs::remove_file(&gz_b).unwrap();
        let view2 = testkit::view(&state, "m-indep").unwrap();
        for seg in &view2.segs {
            let _ = std::fs::remove_file(seg.path());
        }
        let runs_before_omit_ab = run_count(&state, "m-indep").await;
        assert!(
            state
                .entries
                .registry()
                .mark_damaged(view2.dir, "omit A and B before restart")
        );
        wait_until("rebuild omits A and B before restart", || async {
            run_count(&state, "m-indep").await > runs_before_omit_ab
                && !state.entries.registry().live_is_damaged("m-indep")
                && !state.feeds.is_busy("m-indep")
        })
        .await;
        assert_eq!(
            omitted_of(&state, "m-indep").await,
            [b3_a.clone(), b3_b.clone()].into()
        );
        // Restore both A and B on disk, but delete A's `blobs` row (simulating failed SQLite commit).
        std::fs::write(&gz_a, &bytes_a).unwrap();
        std::fs::write(&gz_b, &bytes_b).unwrap();
        state
            .db
            .write({
                let b3_a = b3_a.clone();
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 = ?1", [&b3_a])?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        let runs_before_restart_ab = run_count(&state, "m-indep").await;
        stop.cancel();
        drop(state);

        let (state_ab, stop_ab) = {
            let _fail_a = fsync_hook::ScopedFail::new(prefix_a.clone());
            let (s_ab, st_ab) = start_core(dir.path(), &clock).await;
            wait_until("restart with EIO on A still recovers ready B", || async {
                run_count(&s_ab, "m-indep").await > runs_before_restart_ab
                    && omitted_of(&s_ab, "m-indep").await == [b3_a.clone()].into()
                    && !s_ab.entries.registry().live_is_damaged("m-indep")
                    && !s_ab.feeds.is_busy("m-indep")
                    && s_ab.feeds.omitted_replay_retry_at("m-indep").is_some()
            })
            .await;
            assert_eq!(
                open_keys(&s_ab, "m-indep"),
                vec!["dns:example.indep-b", "dns:example.indep-c"]
            );
            (s_ab, st_ab)
        };
        // EIO cleared: advance clock past retry deadline -> A's scheduled retry restores A's
        // missing `blobs` row and recovers all 3 rules without another restart!
        let runs_before_sched_ab = run_count(&state_ab, "m-indep").await;
        clock.advance(Duration::from_secs(61));
        let _ = super::super::check_turn(&state_ab);
        wait_until("restart scheduled retry restores A and blobs row", || async {
            run_count(&state_ab, "m-indep").await > runs_before_sched_ab
                && omitted_of(&state_ab, "m-indep").await.is_empty()
                && !state_ab.entries.registry().live_is_damaged("m-indep")
                && !state_ab.feeds.is_busy("m-indep")
        })
        .await;
        let row_a = state_ab
            .db
            .read({
                let b3_a = b3_a.clone();
                move |c| Ok::<_, anyhow::Error>(blobs::info(c, &b3_a)?)
            })
            .await
            .unwrap();
        assert_eq!(
            row_a.map(|(k, sz, _)| (k, sz)),
            Some((blobs::kind::MANUAL_FILE.to_string(), src_a.len() as u64)),
            "startup/retry recovery must restore missing blobs registration before replay"
        );
        assert_eq!(
            open_keys(&state_ab, "m-indep"),
            vec![
                "dns:example.indep-a",
                "dns:example.indep-b",
                "dns:example.indep-c"
            ]
        );

        // Subtest 4: single-omission restart with EIO active on A's prefix dir — wait until the
        // startup probe finishes and arms its retry WHILE EIO is still held, and verify startup
        // neither marked the live store damaged nor queued a rebuild.
        std::fs::remove_file(&gz_a).unwrap();
        let view_single = testkit::view(&state_ab, "m-indep").unwrap();
        for seg in &view_single.segs {
            let _ = std::fs::remove_file(seg.path());
        }
        let runs_before_omit_single = run_count(&state_ab, "m-indep").await;
        assert!(
            state_ab
                .entries
                .registry()
                .mark_damaged(view_single.dir, "omit only A before restart")
        );
        wait_until("rebuild omits only A", || async {
            run_count(&state_ab, "m-indep").await > runs_before_omit_single
                && !state_ab.entries.registry().live_is_damaged("m-indep")
                && !state_ab.feeds.is_busy("m-indep")
        })
        .await;
        std::fs::write(&gz_a, &bytes_a).unwrap();
        state_ab
            .db
            .write({
                let b3_a = b3_a.clone();
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 = ?1", [&b3_a])?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        let runs_before_restart_single = run_count(&state_ab, "m-indep").await;
        stop_ab.cancel();
        drop(state_ab);

        let (state2, stop2) = {
            let _fail_a = fsync_hook::ScopedFail::new(prefix_a.clone());
            let (s2, st2) = start_core(dir.path(), &clock).await;
            wait_until("startup probe completes and arms retry under EIO", || async {
                let st = s2.scheduler.heavy.stats();
                s2.feeds.omitted_replay_retry_at("m-indep").is_some()
                    && st.queued == 0
                    && st.running.is_none()
            })
            .await;
            let st = s2.scheduler.heavy.stats();
            assert!(
                !s2.entries.registry().live_is_damaged("m-indep"),
                "startup must not mark the live store damaged while durability sync fails"
            );
            assert!(
                !s2.feeds.is_busy("m-indep"),
                "startup must not keep m-indep busy with a rebuild while EIO persists"
            );
            assert_eq!(
                st.failed, 0,
                "startup must not queue a rebuild that fails durability under EIO"
            );
            assert_eq!(
                run_count(&s2, "m-indep").await,
                runs_before_restart_single,
                "startup must not authorize replay while durability sync for omitted blob A fails"
            );
            assert_eq!(omitted_of(&s2, "m-indep").await, [b3_a.clone()].into());
            let has_row_a: bool = s2
                .db
                .read({
                    let b3_a = b3_a.clone();
                    move |c| Ok::<_, anyhow::Error>(blobs::info(c, &b3_a)?.is_some())
                })
                .await
                .unwrap();
            assert!(!has_row_a);
            (s2, st2)
        };
        stop2.cancel();
        drop(state2);

        // Subtest 5: damaged-store direct rebuild across restart when head blob C lost its `blobs`
        // row. Install a SQLite trigger on `feed_runs` that aborts if C's `blobs` row is not
        // already committed inside `publish_rebuild`'s transaction!
        let (state3, stop3) = start_core(dir.path(), &clock).await;
        wait_until("restart reconciles A before damaged-store subtest", || async {
            run_count(&state3, "m-indep").await > runs_before_restart_single
                && omitted_of(&state3, "m-indep").await.is_empty()
                && !state3.entries.registry().live_is_damaged("m-indep")
                && !state3.feeds.is_busy("m-indep")
        })
        .await;
        assert!(gz_c.exists());
        let view3 = testkit::view(&state3, "m-indep").unwrap();
        let trigger_sql = format!(
            "CREATE TRIGGER assert_c_registered_on_publish
             AFTER INSERT ON feed_runs
             WHEN NEW.feed_id = 'm-indep' AND NEW.kind = 'rebuild'
             BEGIN
               SELECT CASE
                 WHEN NOT EXISTS (
                   SELECT 1 FROM blobs WHERE blake3 = '{b3_c}' AND size = {}
                 )
                 THEN RAISE(ABORT, 'C blobs row not registered inside publish_rebuild transaction')
               END;
             END;",
            src_c.len()
        );
        state3
            .db
            .write({
                let b3_c = b3_c.clone();
                let dir_id = view3.dir;
                move |c| {
                    c.execute("DELETE FROM blobs WHERE blake3 = ?1", [&b3_c])?;
                    c.execute(
                        "UPDATE feed_store SET damaged = 'restart missing row' WHERE dir = ?1",
                        [dir_id],
                    )?;
                    c.execute_batch(&trigger_sql)?;
                    Ok::<_, anyhow::Error>(())
                }
            })
            .await
            .unwrap();
        let runs_before_restart3 = run_count(&state3, "m-indep").await;
        stop3.cancel();
        drop(state3);

        let (state4, stop4) = start_core(dir.path(), &clock).await;
        wait_until(
            "restart #3 rebuilds damaged store and atomically registers C blobs row",
            || async {
                run_count(&state4, "m-indep").await > runs_before_restart3
                    && !state4.entries.registry().live_is_damaged("m-indep")
                    && !state4.feeds.is_busy("m-indep")
            },
        )
        .await;
        let info_c = file_info(&state4, "m-indep").await.unwrap().unwrap();
        assert!(
            info_c.blob_registered,
            "RebuildJob must atomically restore missing blobs registration on damaged-store restart"
        );
        assert_eq!(info_c.size, src_c.len() as u64);

        stop4.cancel();
        drop(state4);
    }
}
