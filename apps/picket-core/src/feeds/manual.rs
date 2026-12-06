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
    /// False when the content equals the feed's file (no run).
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

/// Format precondition enforced inside the SQLite transaction for each manual write operation.
#[derive(Clone, Debug)]
pub(crate) enum ManualFormatGuard {
    /// Any manual feed format (`PUT feeds/{id}/file`).
    Any,
    /// Line-format manual feeds only (`POST feeds/{id}/file/lines`: refuses `misp-warninglist`).
    LineFormat,
    /// Must still read alike and keep the same MISP type (`POST feeds/{id}/import`).
    Import(super::store::ImportBinding),
}

/// Authoritative identity, generation, kind, format, and optimistic `base_version` guard enforced
/// inside SQLite before any repair, registration, `manual_files` write, scheduling, or unchanged /
/// empty return.
#[derive(Clone, Debug)]
pub(crate) struct ManualGuard {
    pub source_gen: Option<i64>,
    pub format: ManualFormatGuard,
    pub base_version: Option<String>,
}

/// Verifies feed existence, manual kind (`provider_id IS NULL`), `source_gen`, operation format
/// constraints, and `base_version` against live SQLite rows.
pub(crate) fn verify_manual_guard(
    c: &rusqlite::Connection,
    feed: &str,
    guard: &ManualGuard,
) -> Result<Option<(String, String, Timestamp)>, SaveError> {
    use rusqlite::OptionalExtension;
    let row: Option<(Option<String>, String, String)> = c
        .query_row(
            "SELECT provider_id, format, format_options_json FROM feeds WHERE id = ?1",
            [feed],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(anyhow::Error::from)?;
    let Some((provider_id, format_str, opts_str)) = row else {
        return Err(SaveError::NotFound(feed.to_string()));
    };
    if provider_id.is_some() {
        return Err(SaveError::Invalid(format!(
            "{feed:?} is a provider feed: its file comes from its provider"
        )));
    }
    if !super::store::source_current(c, feed, guard.source_gen).map_err(anyhow::Error::from)? {
        return Err(SaveError::Conflict {
            current:
                "the feed was deleted or recreated while this write was in progress; reload it and try again"
                    .into(),
        });
    }
    let fmt =
        serde_json::from_value::<crate::config::model::FeedFormat>(serde_json::Value::String(format_str))
            .map_err(|e| anyhow::anyhow!("invalid stored feed format: {e}"))?;
    let opts = serde_json::from_str::<crate::config::model::FormatOptions>(&opts_str)
        .map_err(|e| anyhow::anyhow!("invalid stored format_options: {e}"))?;
    match &guard.format {
        ManualFormatGuard::Any => {}
        ManualFormatGuard::LineFormat => {
            if fmt == crate::config::model::FeedFormat::MispWarninglist {
                return Err(SaveError::Invalid(
                    "a misp-warninglist feed's file is JSON: lines can't be appended; save the file or import instead"
                        .into(),
                ));
            }
        }
        ManualFormatGuard::Import(binding) => {
            let same_format = crate::config::model::FormatOptions::reads_alike(
                fmt,
                &opts,
                binding.format,
                &binding.format_options,
            );
            let same_type = binding.format != crate::config::model::FeedFormat::MispWarninglist
                || super::transfer::misp_type_in(c, feed) == binding.misp_type;
            if !(same_format && same_type) {
                return Err(SaveError::Conflict {
                    current: "the feed's format changed while the import was read; import it again".into(),
                });
            }
        }
    }
    let live = super::store::manual_file(c, feed).map_err(anyhow::Error::from)?;
    match (&live, guard.base_version.as_deref()) {
        (None, None) => Ok(None),
        (Some((_, v, _)), Some(b)) if v == b => Ok(live),
        (Some((_, v, _)), _) => Err(SaveError::Conflict { current: v.clone() }),
        (None, Some(_)) => Err(SaveError::Conflict {
            current: String::new(),
        }),
    }
}

/// The feed's current file as `manual_files` records it, if it has one.
///
/// Follows the authoritative `manual_files` row even when the underlying blob file on disk or its
/// `blobs` registry row is damaged or missing so optimistic `base_version` checks stay consistent
/// with `GET feeds/{id}/status` and full replacements can repair the file and registry.
pub async fn file_info(state: &SharedState, feed: &str) -> anyhow::Result<Option<FileInfo>> {
    let f = feed.to_string();
    state
        .db
        .read(move |c| {
            let Some((b, v, at)) = super::store::manual_file(c, &f)? else {
                return Ok(None);
            };
            let reg = crate::blobs::info(c, &b)?;
            let size = reg.as_ref().map_or(0, |(_, size, _)| *size);
            Ok::<_, anyhow::Error>(Some(FileInfo {
                version: v,
                saved_at: at,
                size,
                blake3: b,
                blob_registered: reg.is_some(),
            }))
        })
        .await
}

pub(crate) async fn manual_source_gen(state: &SharedState, feed: &str) -> Result<Option<i64>, SaveError> {
    let f = feed.to_string();
    state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(super::store::source_gen(c, &f)?))
        .await
        .map_err(SaveError::Other)
}

pub(crate) async fn check_manual(
    state: &SharedState,
    feed: &str,
) -> Result<crate::config::model::FeedDef, SaveError> {
    match state.feeds.def_or_reload(state, feed).await {
        None => Err(SaveError::NotFound(feed.to_string())),
        Some(d) if !d.is_manual() => Err(SaveError::Invalid(format!(
            "{feed:?} is a provider feed: its file comes from its provider"
        ))),
        Some(d) => Ok(d),
    }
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
    check_manual(state, feed).await?;
    let source_gen = manual_source_gen(state, feed).await?;
    // A stale or missing base_version is refused before the body is read; it is checked again
    // under the feed's lock and inside the publishing transaction, where it counts.
    check_base(file_info(state, feed).await?.as_ref(), base_version.as_deref())?;
    let (max, _) = caps(state);
    let body_max = file_body_cap(max);
    let gzip = gzip_of(encoding)?;
    let mut upload = admit(state, body_max)?;
    // The whole body first, outside the feed's lock (README §2 Bounded).
    let spool = spool_body(state, feed, body, body_max, max, &mut upload.budget).await?;
    let lock = state.feeds.save_lock(feed);
    let _g = lock.lock().await;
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
    let current = file_info(state, feed).await?;
    check_base(current.as_ref(), base_version.as_deref())?;
    let guard = ManualGuard {
        source_gen,
        format: ManualFormatGuard::Any,
        base_version,
    };
    store_and_check(state, feed, file, current, guard, actor).await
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
    let def = check_manual(state, feed).await?;
    if def.format == crate::config::model::FeedFormat::MispWarninglist {
        // api.md §7: appends take line formats only.
        return Err(SaveError::Invalid(
            "a misp-warninglist feed's file is JSON: lines can't be appended; save the file or import instead".into(),
        ));
    }
    let source_gen = manual_source_gen(state, feed).await?;
    let (max, body_max) = caps(state);
    let gzip = gzip_of(encoding)?;
    let mut upload = admit(state, body_max)?;
    // The whole body first, outside the feed's lock (README §2 Bounded).
    let spool = spool_body(state, feed, body, body_max, max, &mut upload.budget).await?;
    let lock = state.feeds.save_lock(feed);
    let _g = lock.lock().await;
    let current = file_info(state, feed).await?;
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
            let mut text = crate::blobs::open_text(&data_dir, &c.blake3).map_err(anyhow::Error::from)?;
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
    let guard = ManualGuard {
        source_gen,
        format: ManualFormatGuard::LineFormat,
        base_version: current.as_ref().map(|c| c.version.clone()),
    };
    match out {
        None => {
            let f = feed.to_string();
            let live = state
                .db
                .read(move |c| Ok::<_, anyhow::Error>(verify_manual_guard(c, &f, &guard)))
                .await??;
            Ok(SaveResult {
                saved_at: live.as_ref().map(|(_, _, at)| crate::util::ts(at)),
                version: live.map(|(_, v, _)| v).unwrap_or_default(),
                changed: false,
            })
        }
        Some(file) => store_and_check(state, feed, file, current, guard, actor).await,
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

/// Handles an identical manual feed replacement (`current.blake3 == file.blake3()`):
/// keeps decode/hash scans, gzip compression, and fast-path directory-chain fsyncs off the SQLite
/// writer thread, enforces `guard` inside SQLite before any repair or sync, preserves logical
/// no-op timestamps and refcounts, and returns `(SaveResult, needs_run)` where `needs_run` is true
/// only when damaged bytes were repaired, a missing `blobs` row was restored, or durability for a
/// prior renamed-but-unsynced repair was just completed.
async fn repair_identical_manual_blob(
    db: &crate::db::Db,
    data_dir: &std::path::Path,
    feed: &str,
    mut file: StagedFile,
    current: &FileInfo,
    guard: &ManualGuard,
) -> Result<(SaveResult, bool), SaveError> {
    let b3 = current.blake3.clone();
    let size = file.size();
    enum RepairStep {
        Done(String, Timestamp, bool),
        Retry(StagedFile),
    }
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
            let f = feed.to_string();
            let b3_r = b3.clone();
            let g = guard.clone();
            let verified = db
                .read(move |conn| {
                    let live = match verify_manual_guard(conn, &f, &g) {
                        Ok(live) => live,
                        Err(e) => return Ok::<_, anyhow::Error>(Err(e)),
                    };
                    let registered = crate::blobs::registered_size_matches(conn, &b3_r, size)? == Some(true);
                    Ok(Ok((live, registered)))
                })
                .await??;
            let (live, registered) = verified;
            if registered
                && let Some((live_b3, version, saved_at)) = live
                && live_b3 == b3
            {
                // Ensure the inspected files are still intact and the full directory chain through
                // data_dir is durable even when a previous repair renamed bytes onto disk and then
                // failed fsync while the registry row already matched.
                let dir = data_dir.to_path_buf();
                let b3_d = b3.clone();
                match tokio::task::spawn_blocking(move || {
                    crate::blobs::ensure_durable_unchanged(&dir, &b3_d, plan)
                })
                .await
                .map_err(|e| anyhow::anyhow!("syncing manual feed file stopped: {e}"))?
                {
                    Ok(completed_repair) => {
                        file.discard();
                        return Ok((
                            SaveResult {
                                version,
                                saved_at: Some(crate::util::ts(&saved_at)),
                                changed: false,
                            },
                            completed_repair,
                        ));
                    }
                    Err(crate::blobs::AdoptError::Changed) => continue,
                    Err(crate::blobs::AdoptError::Other(e)) => return Err(SaveError::Other(e)),
                }
            }
        }
        let dir = data_dir.to_path_buf();
        let f = feed.to_string();
        let b3_w = b3.clone();
        let g = guard.clone();
        let step = db
            .write(move |conn| {
                let tx = conn.transaction()?;
                let live = match verify_manual_guard(&tx, &f, &g) {
                    Ok(live) => live,
                    Err(e) => return Ok::<_, anyhow::Error>(Err(e)),
                };
                let Some((live_b3, version, saved_at)) = live else {
                    return Ok(Err(SaveError::Conflict {
                        current: String::new(),
                    }));
                };
                if live_b3 != b3_w {
                    return Ok(Err(SaveError::Conflict { current: version }));
                }
                let damaged_bytes = plan.needs_write();
                let completed_repair = match crate::blobs::adopt_prepared_staged(&dir, &mut file, plan) {
                    Ok(completed) => completed,
                    Err(crate::blobs::AdoptError::Changed) => {
                        return Ok(Ok(RepairStep::Retry(file)));
                    }
                    Err(crate::blobs::AdoptError::Other(e)) => return Err(e),
                };
                let row = crate::blobs::info(&tx, &b3_w)?;
                if row.is_none() {
                    crate::blobs::register(&tx, &b3_w, crate::blobs::kind::MANUAL_FILE, size)?;
                } else {
                    tx.execute(
                        "UPDATE blobs SET size = ?2 WHERE blake3 = ?1 AND size <> ?2",
                        rusqlite::params![b3_w, size],
                    )?;
                }
                tx.commit()?;
                Ok(Ok(RepairStep::Done(
                    version,
                    saved_at,
                    damaged_bytes || row.is_none() || completed_repair,
                )))
            })
            .await??;
        match step {
            RepairStep::Done(version, saved_at, needs_run) => {
                return Ok((
                    SaveResult {
                        version,
                        saved_at: Some(crate::util::ts(&saved_at)),
                        changed: false,
                    },
                    needs_run,
                ));
            }
            RepairStep::Retry(returned) => {
                file = returned;
            }
        }
    }
    Err(SaveError::Other(anyhow::anyhow!(
        "manual feed blob {b3} changed concurrently during repair after {} attempts",
        crate::blobs::MAX_ADOPT_RETRIES
    )))
}

/// Stores a new file (unless identical), replaces `manual_files`, and starts its run.
/// Keeps decode/hash inspection and gzip compression off the SQLite writer thread and enforces
/// `guard` inside SQLite before any repair, registration, write, scheduling, or unchanged return.
pub(crate) async fn store_and_check(
    state: &SharedState,
    feed: &str,
    mut file: StagedFile,
    current: Option<FileInfo>,
    guard: ManualGuard,
    actor: Actor,
) -> Result<SaveResult, SaveError> {
    if let Some(c) = &current
        && c.blake3 == file.blake3()
    {
        let (result, needs_run) =
            repair_identical_manual_blob(&state.db, &state.data_dir, feed, file, c, &guard).await?;
        if needs_run {
            tracing::warn!(
                feed = %feed,
                version = %result.version,
                "repaired a damaged or unregistered manual feed file from an identical replacement"
            );
            let reg = state.entries.registry();
            if reg.live(feed).is_some_and(|v| reg.is_damaged(v.dir)) {
                state.feeds.want_rebuild(state, feed);
                reg.notify_damage();
            }
            state.feeds.trigger_manual(state, feed);
        }
        return Ok(result);
    }
    let b3 = file.blake3().to_string();
    let size = file.size();
    let version = picket_api::ids::short_id(&b3).to_string();
    enum SaveStep {
        Saved(String),
        Retry(StagedFile),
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
        let g = guard.clone();
        let actor_w = actor.clone();
        let step = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if let Err(e) = verify_manual_guard(&tx, &f, &g) {
                    return Ok::<_, anyhow::Error>(Err(e));
                }
                match crate::blobs::adopt_prepared_staged(&data_dir, &mut file, plan) {
                    Ok(_) => {}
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
        }
    }
    let saved_at = saved_at.ok_or_else(|| {
        SaveError::Other(anyhow::anyhow!(
            "manual feed blob {b3} changed concurrently during save after {} attempts",
            crate::blobs::MAX_ADOPT_RETRIES
        ))
    })?;
    state.feeds.trigger_manual(state, feed);
    Ok(SaveResult {
        version,
        saved_at: Some(saved_at),
        changed: true,
    })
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

    #[test]
    fn verify_manual_guard_checks_existence_kind_generation_format_and_base() {
        use super::{ManualFormatGuard, ManualGuard, SaveError, verify_manual_guard};
        use crate::config::model::{DomainsAs, FeedFormat, FormatOptions};
        use crate::feeds::store::{ImportBinding, new_source_gen};

        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let c = crate::db::open_connection(&opts, 1024).unwrap();

        // Missing feed -> NotFound.
        let missing = verify_manual_guard(
            &c,
            "m1",
            &ManualGuard {
                source_gen: None,
                format: ManualFormatGuard::Any,
                base_version: None,
            },
        );
        assert!(matches!(missing, Err(SaveError::NotFound(_))));

        // Seed manual plain feed with source_gen.
        c.execute(
            "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format, format_options_json, modes_json, rule_policy_json, update_gates_json)
             VALUES ('m1', 'M1', 'mixed', 1, NULL, NULL, 'plain', '{}', '{}', '{}', '{}')",
            [],
        )
        .unwrap();
        let g1 = new_source_gen(&c, "m1").unwrap();

        // Valid empty feed passes Any, LineFormat, and matching Import binding.
        let binding = ImportBinding {
            format: FeedFormat::Plain,
            format_options: FormatOptions {
                domains_as: Some(DomainsAs::Exact),
                ..Default::default()
            },
            misp_type: None,
        };
        assert!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::LineFormat,
                    base_version: None,
                },
            )
            .unwrap()
            .is_none()
        );
        assert!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::Import(binding.clone()),
                    base_version: None,
                },
            )
            .unwrap()
            .is_none()
        );

        // Stale base_version when feed has no file -> Conflict.
        assert!(matches!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::Any,
                    base_version: Some("v1".into()),
                },
            ),
            Err(SaveError::Conflict { .. })
        ));

        // Insert manual_files row: omitted or wrong base_version -> Conflict; exact version -> Ok.
        let b3 = picket_api::ids::object_id(b"a.example\n");
        let v1 = picket_api::ids::short_id(&b3).to_string();
        c.execute(
            "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES ('m1', ?1, ?2, '2026-11-24T12:00:00Z')",
            rusqlite::params![b3, v1],
        )
        .unwrap();
        assert!(matches!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::Any,
                    base_version: None,
                },
            ),
            Err(SaveError::Conflict { .. })
        ));
        assert!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::Any,
                    base_version: Some(v1.clone()),
                },
            )
            .unwrap()
            .is_some()
        );

        // Format changed to misp-warninglist -> LineFormat and Import(plain) refused.
        c.execute("UPDATE feeds SET format = 'misp-warninglist' WHERE id = 'm1'", [])
            .unwrap();
        assert!(matches!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::LineFormat,
                    base_version: Some(v1.clone()),
                },
            ),
            Err(SaveError::Invalid(_))
        ));
        assert!(matches!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::Import(binding),
                    base_version: Some(v1.clone()),
                },
            ),
            Err(SaveError::Conflict { .. })
        ));

        // Recreated feed (new source_gen) -> Conflict.
        let _g2 = new_source_gen(&c, "m1").unwrap();
        assert!(matches!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(g1),
                    format: ManualFormatGuard::Any,
                    base_version: Some(v1.clone()),
                },
            ),
            Err(SaveError::Conflict { .. })
        ));

        // Provider feed kind -> Invalid.
        c.execute("UPDATE feeds SET provider_id = 'p1' WHERE id = 'm1'", [])
            .unwrap();
        assert!(matches!(
            verify_manual_guard(
                &c,
                "m1",
                &ManualGuard {
                    source_gen: Some(_g2),
                    format: ManualFormatGuard::Any,
                    base_version: Some(v1),
                },
            ),
            Err(SaveError::Invalid(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identical_manual_repair_handles_persistent_fsync_eio_at_all_three_directory_levels_with_matching_and_missing_rows()
     {
        use super::{FileInfo, ManualFormatGuard, ManualGuard, SaveError, repair_identical_manual_blob};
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

        let guard = ManualGuard {
            source_gen: Some(sgen),
            format: ManualFormatGuard::Any,
            base_version: Some(version.clone()),
        };
        let log = fsync_hook::ScopedRootLog::new(root_dir.clone());
        let custom_at = "2026-01-01T00:00:00Z".to_string();

        for failing_dir in &chain {
            for missing_row in [false, true] {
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

                // Guard check control: stale base_version is refused before touching disk sync.
                let stale_guard = ManualGuard {
                    base_version: Some("deadbeef00000000".into()),
                    ..guard.clone()
                };
                assert!(matches!(
                    repair_identical_manual_blob(&db, dir.path(), "m1", stage(text), &current, &stale_guard)
                        .await,
                    Err(SaveError::Conflict { .. })
                ));

                // Attempt 1: rename repairs corrupt bytes on disk, then fsync fails with EIO.
                let err1 = repair_identical_manual_blob(&db, dir.path(), "m1", stage(text), &current, &guard)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err1, SaveError::Other(_)),
                    "attempt 1 must fail EIO at {} (missing_row={missing_row}): {err1:?}",
                    failing_dir.display()
                );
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
                let err2 = repair_identical_manual_blob(&db, dir.path(), "m1", stage(text), &current, &guard)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err2, SaveError::Other(_)),
                    "attempt 2 must fail persistent EIO at {} (missing_row={missing_row}): {err2:?}",
                    failing_dir.display()
                );
                if missing_row {
                    assert!(read_blob_row(&db, &b3).await.is_none());
                }

                // Clear EIO: Attempt 3 syncs full chain through data_dir, completes durability,
                // wakes rebuild/manual run accurately (`needs_run == true`), and preserves
                // logical no-op timestamps and refcounts.
                drop(fail_guard);
                let _ = log.take();
                let (res3, needs_run3) =
                    repair_identical_manual_blob(&db, dir.path(), "m1", stage(text), &current, &guard)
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
                let (res4, needs_run4) =
                    repair_identical_manual_blob(&db, dir.path(), "m1", stage(text), &current_after, &guard)
                        .await
                        .unwrap();
                assert_eq!(log.take(), chain);
                assert!(!res4.changed);
                assert_eq!(res4.saved_at.as_deref(), Some("2026-11-24T12:00:00.000000Z"));
                assert!(
                    !needs_run4,
                    "healthy logical no-op must not spuriously wake rebuild"
                );
                assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
            }
        }
    }
}
