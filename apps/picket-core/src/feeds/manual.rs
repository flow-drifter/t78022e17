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
use picket_rules::formats::Gives;
use schemars::JsonSchema;
use serde::Serialize;

use super::body::{self, BodyError};
use super::ingest::{DownloadInput, Work};
use crate::config::Actor;
use crate::modules::download::OverDownloadLimit;
use crate::modules::download::StagedFile;
use crate::modules::download::ctx::stage_sync_in;
use crate::scheduler::Priority;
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
    /// The file would make these broad blocks effective, and the save asked to review them (`409`).
    #[error("the file would make broad blocks effective; review them, then save again without review_broad")]
    Broad(crate::compiler::broad::BroadReview),
    /// The feed was deleted and created again with its id while the write was in progress
    /// (`409`).
    #[error("the feed was deleted and created again while the file was saved; reload it and save again")]
    Replaced,
    /// The feed was edited while the write was in progress so that it no longer takes it
    /// (`409`; [`Needs`]).
    #[error("the feed was edited while the file was saved: {0}; reload it and try again")]
    Edited(&'static str),
    /// The feed's entries were read with another format or other format options than it has now:
    /// an import would be read with the new ones, and be lost once the edit is applied or taken
    /// back (`409 edit_waits`).
    #[error(
        "the feed's format or format options changed, but its entries are still as the earlier ones read them, \
         and an import now could be lost: approve the change on the feed's page or take it back, then import \
         again (if the feed is being read again, wait for that)"
    )]
    EditWaits,
    #[error(transparent)]
    TooLarge(OverDownloadLimit),
    /// A line over a fixed limit, which no setting raises.
    #[error("a line is longer than {0} bytes")]
    LineTooLong(usize),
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
    /// carries it as `updated_at`, so a save is matched to its run. An unchanged
    /// write gives the current file's; null only when the feed still has no file.
    pub saved_at: Option<String>,
    /// False when the content equals the feed's file (no run).
    pub changed: bool,
    /// Names that the saved file blocks though Picket allows them, so that the block has no effect.
    pub warnings: Vec<crate::config::validate::Issue>,
}

/// A manual feed's file as `manual_files` records it.
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub version: String,
    pub saved_at: Timestamp,
    /// The size of its text.
    pub size: u64,
    pub blake3: String,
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
    /// A guarded permanent-rule append: requires a manual Adblock feed and verifies that the
    /// configuration revision verified before spooling has not advanced.
    CheckedLines(i64),
    /// An import: the feed still reads files as the import was checked against: its format and
    /// effective `format_options`, and the import's own MISP list type against the feed's
    /// applied one once known, as at its acceptance (`transfer::reads_alike_for_import`).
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
    /// the first save. A row whose text is missing counts too ([`file_info`] reports no file).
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

/// The file a row names, as `GET file` gives it: none while its blob or its text is missing.
fn file_of(data_dir: &std::path::Path, row: Option<FileRow>) -> anyhow::Result<Option<FileInfo>> {
    let Some((b, v, at, Some(size))) = row else {
        return Ok(None);
    };
    if !crate::blobs::try_has_text(data_dir, &b)? {
        return Ok(None);
    }
    Ok(Some(FileInfo {
        version: v,
        saved_at: at,
        size,
        blake3: b,
    }))
}

/// The feed's current file, if it has one.
pub async fn file_info(state: &SharedState, feed: &str) -> anyhow::Result<Option<FileInfo>> {
    let f = feed.to_string();
    let row = state.db.read(move |c| file_row(c, &f)).await?;
    file_of(&state.data_dir, row)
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
        if def.picket {
            return Err(SaveError::Invalid(format!(
                "{:?} is Picket's own list, which its releases keep up to date: put your own rules into a list of your own",
                def.name
            )));
        }
        match self {
            Self::Import { replace: true, .. } if !def.is_manual() => Err(SaveError::Invalid(
                "replacing a provider feed's entries is refused: its next download would undo it; merge instead".into(),
            )),
            Self::Import { settings, .. } => {
                super::transfer::existing_query(def, settings)?;
                if !def.is_manual()
                    && def.format == crate::config::model::FeedFormat::Suricata
                    && def.modes.suricata.mode == crate::config::model::Mode::Replace
                {
                    return Err(SaveError::Invalid(
                        "merging into a Suricata provider feed cannot keep original signatures while modes.suricata is replace (the next provider download would overwrite them); switch modes.suricata to aggregate to merge originals, or to drop to ignore them".into(),
                    ));
                }
                Ok(())
            }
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
        file: file_of(&state.data_dir, row)?,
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
    Ok((file_of(&state.data_dir, row)?, base))
}

/// A manual file with more text than this (over 500,000 names) waits its turn as a provider's does.
const LARGE_FILE_BYTES: u64 = 16 * 1024 * 1024;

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
                file_row(c, &f)?,
                super::store::newest_download(c, &f)?.and_then(|r| r.blob),
                super::store::source_gen(c, &f)?,
            ))
        })
        .await?;
    let Some((blob, version, saved_at, size)) = file else {
        return Ok(false);
    };
    if newest.as_deref() == Some(blob.as_str()) {
        // The newest save's run already read this file (a save identical to it makes no run). A
        // re-read of an older file since doesn't count: a file an admin discarded isn't new.
        return Ok(false);
    }
    // A person's small change doesn't wait for the files of other feeds.
    let priority = if size.is_some_and(|n| n > LARGE_FILE_BYTES) {
        Priority::P1
    } else {
        Priority::P0
    };
    state.feeds.submit_at(
        state,
        feed,
        Work::Download(DownloadInput {
            blob,
            version,
            updated_at: saved_at,
            downloaded_at: state.clock.now(),
            state: serde_json::json!({}),
            source_gen: sgen,
        }),
        priority,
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
    body::copy_text(reader, &mut |b| w.write(b).map_err(BodyError::write)).map_err(|e| body_err(e, max))?;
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

/// The longest line an append takes.
const MAX_APPEND_LINE: u64 = 64 * 1024 * 1024;

pub(crate) fn body_err(e: BodyError, max: u64) -> SaveError {
    match e {
        BodyError::TooLarge => SaveError::TooLarge(OverDownloadLimit(max)),
        // A line cut off at the download limit is that limit's, unless its own is the same.
        BodyError::LineTooLong(line) if (line as u64) < max || line as u64 == MAX_APPEND_LINE => {
            SaveError::LineTooLong(line)
        }
        BodyError::LineTooLong(_) => SaveError::TooLarge(OverDownloadLimit(max)),
        BodyError::Invalid(m) => SaveError::Invalid(m),
        BodyError::Syntax(m) => SaveError::Syntax(m),
        BodyError::Io(e) if e.kind() == std::io::ErrorKind::FileTooLarge => {
            SaveError::TooLarge(OverDownloadLimit(max))
        }
        BodyError::Io(e) => SaveError::Syntax(format!("cannot read the body: {e}")),
        BodyError::Write(e) => SaveError::Other(anyhow::Error::new(e).context("cannot store the body")),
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
                    crate::modules::download::client::HttpError::OverDownloadLimit(_) => {
                        SaveError::TooLarge(OverDownloadLimit(max))
                    }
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

/// `PUT feeds/{id}/file?base_version=…`: `body` is the file. `review_broad`: refused when it would
/// make broad blocks effective ([`crate::compiler::broad`]).
pub async fn save(
    state: &SharedState,
    feed: &str,
    base_version: Option<String>,
    review_broad: bool,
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
    let (current, base) = observe(state, feed, accepted.source_gen, Needs::File).await?;
    check_base(current.as_ref(), base_version.as_deref())?;
    if review_broad {
        // First what no review can accept.
        refuse_exceptions(state, feed, file.path().to_path_buf()).await?;
        if let Some(found) =
            crate::compiler::broad::review_feed(state, feed, file.path().to_path_buf()).await?
        {
            return Err(SaveError::Broad(found));
        }
    }
    store_and_check(state, feed, file, current, base, actor).await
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
/// Optional server-side revalidation preconditions for permanent-rule line appends
/// (`POST /feeds/{id}/file/lines`).
#[derive(Clone, Debug, Default)]
pub struct AppendPrecondition {
    /// Expected rule action (`allow` or `block`).
    pub action: Option<String>,
    /// Expected rule type (`dns` or `ip`).
    pub rule_type: Option<picket_rules::RuleType>,
    /// Sorted comma-separated effective bundle IDs reviewed by the operator.
    pub bundles: Option<Vec<String>>,
    /// Sorted comma-separated affected profile IDs reviewed by the operator.
    pub profiles: Option<Vec<String>>,
}

impl AppendPrecondition {
    pub fn is_empty(&self) -> bool {
        self.action.is_none() && self.rule_type.is_none() && self.bundles.is_none() && self.profiles.is_none()
    }
}

fn check_append_precondition(
    model: &crate::config::model::Model,
    feed: &str,
    pre: &AppendPrecondition,
) -> Result<(), SaveError> {
    use crate::config::model::{BundlePurpose, FeedFormat, Mode};
    use picket_rules::RuleType;

    let Some(def) = model.feeds.get(feed) else {
        return Err(SaveError::NotFound(feed.to_string()));
    };
    if def.provider.is_some() || !def.enabled || def.format != FeedFormat::Adblock {
        return Err(SaveError::Edited(
            "destination is no longer an enabled manual Adblock feed",
        ));
    }
    let rt = pre.rule_type.unwrap_or(RuleType::Dns);
    let takes_rt = match rt {
        RuleType::Dns => def.modes.dns.mode != Mode::Drop,
        RuleType::Ip => def.modes.ip.mode != Mode::Drop,
        RuleType::Browser => def.modes.browser.mode != Mode::Drop,
    };
    if !takes_rt {
        return Err(SaveError::Edited(
            "destination feed ignores this rule type; review destination again",
        ));
    }
    let model_rt = match rt {
        RuleType::Dns => crate::config::model::RuleType::Dns,
        RuleType::Ip => crate::config::model::RuleType::Ip,
        RuleType::Browser => crate::config::model::RuleType::Browser,
    };
    let mut bundles: Vec<String> = Vec::new();
    let mut profiles: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // Whatever the action, the line works in both kinds: in an allow bundle a block line allows the name,
    // and in a block bundle an allow line lifts its own feed's blocks.
    for b in model.bundles.values() {
        if !matches!(b.purpose, BundlePurpose::Allow | BundlePurpose::Block) {
            continue;
        }
        let Some(bf) = b.feeds.iter().find(|f| f.feed == feed) else {
            continue;
        };
        let bundle_takes_rt = bf.rule_types.as_ref().is_none_or(|rts| rts.contains(&model_rt));
        if !bundle_takes_rt {
            continue;
        }
        bundles.push(b.id.clone());
        for p in model.profiles.values() {
            let uses = match b.purpose {
                BundlePurpose::Allow => p.edge.allow.iter().any(|x| x == &b.id),
                BundlePurpose::Block => p.edge.block.iter().any(|x| x == &b.id),
                _ => false,
            };
            if uses {
                profiles.insert(p.id.clone());
            }
        }
    }
    bundles.sort();
    if let Some(want) = &pre.bundles
        && want != &bundles
    {
        return Err(SaveError::Edited(
            "destination bundle reach changed since you reviewed it; review reach again",
        ));
    }
    if let Some(want) = &pre.profiles {
        let got: Vec<String> = profiles.into_iter().collect();
        if want != &got {
            return Err(SaveError::Edited(
                "affected profiles changed since you reviewed this destination; review reach again",
            ));
        }
    }
    Ok(())
}

fn validate_appended_rule_line(
    line: &str,
    read: picket_rules::formats::ReadOptions,
    action: Option<&str>,
    rule_type: Option<picket_rules::RuleType>,
) -> Result<(), SaveError> {
    let format = picket_rules::formats::Format::Adblock;
    if action == Some("allow") && picket_rules::classify::is_range_exception(line.trim()) {
        return Err(SaveError::Invalid(
            "an exception of a range exempts no addresses: write one exception per address, or put the range in an allow bundle"
                .into(),
        ));
    }
    let parsed = picket_rules::formats::parse_line_with(format, read, line, false);
    let items = match parsed {
        picket_rules::classify::Line::Items(items) if !items.is_empty() => items,
        _ => {
            return Err(SaveError::Invalid("line is not a valid Adblock rule".into()));
        }
    };
    let mut rules = Vec::new();
    for item in items {
        match item {
            picket_rules::classify::Item::Rule(r) => rules.push(r),
            picket_rules::classify::Item::Notice(_) | picket_rules::classify::Item::BrowserOnly(_) => {}
            picket_rules::classify::Item::Error(e) => {
                return Err(SaveError::Invalid(format!("rule failed to parse: {e:?}")));
            }
            picket_rules::classify::Item::Warning { reason, .. } => {
                let detail = reason.detail().map(|d| format!(" ({d})")).unwrap_or_default();
                let why = format!("rule was not accepted: {}{detail}", reason.name());
                return Err(SaveError::Invalid(why));
            }
        }
    }
    let Some(first) = rules.first().map(|r| r.rule_type) else {
        return Err(SaveError::Invalid(
            "line did not produce a valid Adblock rule".into(),
        ));
    };
    // A line can be a DNS rule and a browser rule: the one asked for counts, or else the DNS rule. Only
    // that one says whether it allows.
    let wanted = rule_type.unwrap_or_else(|| {
        let mut own = rules.iter().map(|r| r.rule_type);
        own.find(|t| *t != picket_rules::RuleType::Browser)
            .unwrap_or(first)
    });
    rules.retain(|r| r.rule_type == wanted);
    if rules.is_empty() {
        return Err(SaveError::Invalid(format!(
            "rule parsed as {} instead of {}",
            first.as_str(),
            wanted.as_str()
        )));
    }
    for rule in rules {
        let is_allow = rule.flags.intersects(picket_rules::Flags::ALL_ALLOW);
        match action {
            Some("allow") if !is_allow => {
                return Err(SaveError::Invalid(
                    "expected an allow exception rule (@@||...)".into(),
                ));
            }
            Some("block") if is_allow => {
                return Err(SaveError::Invalid(
                    "expected a block rule, not an allow exception".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Maximum number of distinct candidate lines tracked for deduplication per append request.
const MAX_DEDUP_CANDIDATES: usize = 65_536;
/// The longest line considered for deduplication, with the whitespace around its rule: the parser skips a longer one.
const MAX_DEDUP_LINE_BYTES: usize = picket_rules::formats::DEFAULT_MAX_LINE_LEN;

/// The rule of a trimmed line without the note at its end that the parser takes off: the same rule with
/// another note is the same.
fn rule_of_line(line: &[u8], blocks: Blocks) -> &[u8] {
    // Most lines have none, and a file can have millions of them.
    let may_have_note = line.windows(2).any(
        |w| matches!(w, [before, b'#' | b';' | b'!'] if before.is_ascii_whitespace() || !before.is_ascii()),
    );
    if !may_have_note {
        return line;
    }
    let format = blocks.format();
    std::str::from_utf8(line).map_or(line, |l| {
        picket_rules::formats::without_note(format, l).as_bytes()
    })
}

/// What deduplication compares of a line: its rule. Blank lines, comments/directives (`!`, `#`), and
/// oversized lines return `None` and are preserved.
fn dedup_rule(line: &[u8], blocks: Blocks) -> Option<&[u8]> {
    let trimmed = line.trim_ascii();
    let compared = !trimmed.is_empty()
        && !trimmed.starts_with(b"!")
        && !trimmed.starts_with(b"#")
        && line.len() <= MAX_DEDUP_LINE_BYTES;
    compared.then(|| rule_of_line(trimmed, blocks))
}

/// Returns the digest and byte length of a line's [`dedup_rule`].
fn line_dedup_key(line: &[u8], blocks: Blocks) -> Option<(blake3::Hash, usize)> {
    dedup_rule(line, blocks).map(|rule| (dedup_hash(rule, blocks), rule.len()))
}

/// The digest of a rule, without letter case where that says nothing. The texts that a signature looks for have
/// one that counts.
fn dedup_hash(rule: &[u8], blocks: Blocks) -> blake3::Hash {
    let case_insensitive = blocks != Blocks::Gives
        && !rule.contains(&b'$')
        && !rule.contains(&b'#')
        && !rule.starts_with(b"/")
        && !rule.starts_with(b"@@/");
    if !case_insensitive {
        return blake3::hash(rule);
    }
    let mut hasher = blake3::Hasher::new();
    let mut chunk = [0u8; 256];
    for part in rule.chunks(chunk.len()) {
        for (dst, &src) in chunk.iter_mut().zip(part) {
            *dst = src.to_ascii_lowercase();
        }
        hasher.update(&chunk[..part.len()]);
    }
    hasher.finalize()
}

/// The directives of a format's file under which a line gives less than by itself, so that it doesn't
/// make another one superfluous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Blocks {
    /// None, in a file of this format.
    None(picket_rules::formats::Format),
    /// `!#if` and `!#endif`.
    Conditions,
    /// `# picket-gives` ([`Gives`]).
    Gives,
}

impl Blocks {
    fn of(format: crate::config::model::FeedFormat) -> Blocks {
        use crate::config::model::FeedFormat;
        match format {
            FeedFormat::Adblock => Blocks::Conditions,
            FeedFormat::Suricata => Blocks::Gives,
            _ => Blocks::None(super::types::to_rules_format(format)),
        }
    }

    fn format(self) -> picket_rules::formats::Format {
        use picket_rules::formats::Format;
        match self {
            Blocks::None(format) => format,
            Blocks::Conditions => Format::Adblock,
            Blocks::Gives => Format::Suricata,
        }
    }

    /// The first byte of a line that may hold a directive.
    fn marker(self) -> Option<u8> {
        match self {
            Blocks::None(_) => None,
            Blocks::Conditions => Some(b'!'),
            Blocks::Gives => Some(b'#'),
        }
    }

    /// Reads the text after the marker, without leading space: how many blocks are open after it,
    /// given how many were.
    fn after(self, depth: usize, text: &[u8]) -> usize {
        match self {
            Blocks::None(_) => depth,
            Blocks::Conditions if text.starts_with(b"#if") => depth.saturating_add(1),
            Blocks::Conditions if text.starts_with(b"#endif") => depth.saturating_sub(1),
            Blocks::Conditions => depth,
            Blocks::Gives => std::str::from_utf8(text)
                .ok()
                .and_then(Gives::parse)
                .map_or(depth, |g| usize::from(g != Gives::Both)),
        }
    }
}

/// The longest start of a directive that [`Blocks::after`] needs.
const DIRECTIVE_HEAD: usize = 64;

struct ExistingLineScanner<'a> {
    candidates: &'a std::collections::HashSet<blake3::Hash>,
    max_candidate_len: usize,
    blocks: Blocks,
    hits: std::collections::HashSet<blake3::Hash>,
    line_buf: Vec<u8>,
    pending_ws: Vec<u8>,
    leading_ws: bool,
    /// The bytes of the line so far. One that is too long for the parser says nothing.
    line_len: usize,
    depth: usize,
    marked_line: bool,
    directive_head: [u8; DIRECTIVE_HEAD],
    directive_len: usize,
    /// At the start of a line, where the parser drops byte-order marks, and the bytes of one seen.
    line_start: bool,
    mark_len: usize,
}

impl<'a> ExistingLineScanner<'a> {
    fn new(
        candidates: &'a std::collections::HashSet<blake3::Hash>,
        max_candidate_len: usize,
        blocks: Blocks,
    ) -> Self {
        Self {
            candidates,
            max_candidate_len,
            blocks,
            hits: std::collections::HashSet::new(),
            line_buf: Vec::new(),
            pending_ws: Vec::new(),
            leading_ws: true,
            line_len: 0,
            depth: 0,
            marked_line: false,
            directive_head: [0u8; DIRECTIVE_HEAD],
            directive_len: 0,
            line_start: true,
            mark_len: 0,
        }
    }

    fn flush(&mut self) {
        let fits = self.line_len <= MAX_DEDUP_LINE_BYTES;
        if fits && self.marked_line {
            let head = &self.directive_head[..self.directive_len];
            self.depth = self.blocks.after(self.depth, head);
        } else if fits
            && self.depth == 0
            && let Some(rule) = dedup_rule(&self.line_buf, self.blocks)
            && rule.len() <= self.max_candidate_len
        {
            let key = dedup_hash(rule, self.blocks);
            if self.candidates.contains(&key) {
                self.hits.insert(key);
            }
        }
        self.line_buf.clear();
        self.pending_ws.clear();
        self.leading_ws = true;
        self.line_len = 0;
        self.marked_line = false;
        self.directive_len = 0;
        self.line_start = true;
        self.mark_len = 0;
    }

    fn push_directive_byte(&mut self, b: u8) {
        if self.directive_len == 0 && b.is_ascii_whitespace() {
            return;
        }
        if self.directive_len < self.directive_head.len() {
            self.directive_head[self.directive_len] = b;
            self.directive_len += 1;
        }
    }

    fn push_rule_byte(&mut self, b: u8) {
        if b.is_ascii_whitespace() {
            self.pending_ws.push(b);
            return;
        }
        if !self.pending_ws.is_empty() {
            self.line_buf.extend_from_slice(&self.pending_ws);
            self.pending_ws.clear();
        }
        self.line_buf.push(b);
    }

    fn push(&mut self, b: u8) {
        if b != b'\n' {
            self.line_len = self.line_len.saturating_add(1);
            if self.line_len > MAX_DEDUP_LINE_BYTES {
                return;
            }
        }
        if self.line_start {
            if body::BOM.get(self.mark_len) == Some(&b) {
                self.mark_len = (self.mark_len + 1) % body::BOM.len();
                return;
            }
            self.line_start = false;
            // The start of another character.
            for &m in body::BOM.iter().take(self.mark_len) {
                self.push_text(m);
            }
        }
        self.push_text(b);
    }

    fn push_text(&mut self, b: u8) {
        if b == b'\n' {
            self.flush();
        } else if self.marked_line {
            self.push_directive_byte(b);
        } else if self.leading_ws {
            if !b.is_ascii_whitespace() {
                self.leading_ws = false;
                if self.blocks.marker() == Some(b) {
                    self.marked_line = true;
                } else {
                    self.push_rule_byte(b);
                }
            }
        } else {
            self.push_rule_byte(b);
        }
    }
}

fn copy_and_scan_existing(
    r: &mut dyn Read,
    out: &mut crate::modules::download::ctx::SyncStageWriter,
    max: u64,
    candidates: &std::collections::HashSet<blake3::Hash>,
    max_candidate_len: usize,
    blocks: Blocks,
) -> Result<(Option<u8>, std::collections::HashSet<blake3::Hash>), SaveError> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut last = None;
    let scan = !candidates.is_empty() && max_candidate_len > 0;
    let mut scanner = ExistingLineScanner::new(candidates, max_candidate_len, blocks);

    loop {
        let k = r.read(&mut buf).map_err(anyhow::Error::from)?;
        if k == 0 {
            break;
        }
        last = buf.get(k - 1).copied();
        out.write(&buf[..k])
            .map_err(|e| body_err(BodyError::write(e), max))?;
        if scan {
            for &b in &buf[..k] {
                scanner.push(b);
            }
        }
    }
    if scan {
        scanner.flush();
    }
    Ok((last, scanner.hits))
}

struct DedupBatch {
    file: StagedFile,
    candidate_hashes: std::collections::HashSet<blake3::Hash>,
    max_candidate_len: usize,
}

fn stage_deduped_batch(
    reader: Box<dyn Read + Send>,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
    pre_check: Option<(&AppendPrecondition, picket_rules::formats::ReadOptions)>,
    blocks: Blocks,
) -> Result<Option<DedupBatch>, SaveError> {
    let mut lines = stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?;
    let mut rule_err: Option<SaveError> = None;
    let mut candidate_hashes = std::collections::HashSet::new();
    let mut max_candidate_len = 0usize;
    let mut depth = 0usize;
    let n = body::parse_lines(reader, max.min(MAX_APPEND_LINE) as usize, &mut |mut l| {
        // The parser drops a byte-order mark at the start of a line. Without it, this check and that
        // of a later append see the same line.
        while let Some(rest) = l.strip_prefix(body::BOM) {
            l = rest;
        }
        if let Some((pre, read)) = pre_check
            && rule_err.is_none()
            && let Err(e) = validate_appended_rule_line(
                std::str::from_utf8(l).unwrap_or(""),
                read,
                pre.action.as_deref(),
                pre.rule_type,
            )
        {
            rule_err = Some(e);
        }
        if l.len() <= MAX_DEDUP_LINE_BYTES
            && let Some((marker, text)) = l.trim_ascii().split_first()
            && blocks.marker() == Some(*marker)
        {
            depth = blocks.after(depth, text.trim_ascii_start());
        }
        // A line in a block may give less than the same line outside.
        if depth == 0
            && let Some((key, len)) = line_dedup_key(l, blocks)
        {
            if candidate_hashes.contains(&key) {
                return Ok(());
            }
            if candidate_hashes.len() < MAX_DEDUP_CANDIDATES {
                candidate_hashes.insert(key);
                max_candidate_len = max_candidate_len.max(len);
            }
        }
        lines.write(l).map_err(BodyError::write)?;
        lines.write(b"\n").map_err(BodyError::write)
    })
    .map_err(|e| body_err(e, max))?;
    if let Some(e) = rule_err {
        return Err(e);
    }
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(DedupBatch {
        file: lines.finish().map_err(anyhow::Error::from)?,
        candidate_hashes,
        max_candidate_len,
    }))
}

fn copy_file_bytes(
    src: &mut std::fs::File,
    out: &mut crate::modules::download::ctx::SyncStageWriter,
    max: u64,
) -> Result<(), SaveError> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let k = src.read(&mut buf).map_err(anyhow::Error::from)?;
        if k == 0 {
            return Ok(());
        }
        out.write(&buf[..k])
            .map_err(|e| body_err(BodyError::write(e), max))?;
    }
}

fn copy_filtered_lines(
    src: std::fs::File,
    out: &mut crate::modules::download::ctx::SyncStageWriter,
    max: u64,
    cur_last: Option<u8>,
    existing_hits: &std::collections::HashSet<blake3::Hash>,
    blocks: Blocks,
) -> Result<u64, SaveError> {
    use std::io::BufRead;

    let mut added_reader = std::io::BufReader::with_capacity(64 * 1024, src);
    let mut line_buf = Vec::new();
    let mut wrote_added = 0u64;
    loop {
        line_buf.clear();
        let k = added_reader
            .read_until(b'\n', &mut line_buf)
            .map_err(anyhow::Error::from)?;
        if k == 0 {
            return Ok(wrote_added);
        }
        let raw = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
        if line_dedup_key(raw, blocks).is_some_and(|(key, _)| existing_hits.contains(&key)) {
            continue;
        }
        if wrote_added == 0 && cur_last.is_some_and(|b| b != b'\n') {
            out.write(b"\n").map_err(|e| body_err(BodyError::write(e), max))?;
        }
        out.write(&line_buf)
            .map_err(|e| body_err(BodyError::write(e), max))?;
        wrote_added += 1;
    }
}

struct AppendStageParams {
    spool_path: std::path::PathBuf,
    gzip: bool,
    body_max: u64,
    max: u64,
    staging: std::path::PathBuf,
    feed: String,
    data_dir: std::path::PathBuf,
    current_blob: Option<String>,
    pre_check: Option<AppendPrecondition>,
    /// How the feed reads its lines.
    read: picket_rules::formats::ReadOptions,
    blocks: Blocks,
    dropped: Arc<AtomicBool>,
    shutdown: tokio_util::sync::CancellationToken,
}

fn stage_append_file(p: AppendStageParams) -> Result<Option<StagedFile>, SaveError> {
    let reader = spool_reader(&p.spool_path, p.gzip, p.body_max, p.dropped, p.shutdown)
        .map_err(anyhow::Error::from)?;
    let Some(batch) = stage_deduped_batch(
        reader,
        &p.staging,
        &p.feed,
        p.max,
        p.pre_check.as_ref().map(|pre| (pre, p.read)),
        p.blocks,
    )?
    else {
        return Ok(None);
    };
    let mut out = stage_sync_in(&p.staging, &p.feed, p.max).map_err(anyhow::Error::from)?;
    let (cur_last, existing_hits) = if let Some(blob) = &p.current_blob {
        let mut text = crate::blobs::open_text(&p.data_dir, blob).map_err(anyhow::Error::from)?;
        copy_and_scan_existing(
            &mut text,
            &mut out,
            p.max,
            &batch.candidate_hashes,
            batch.max_candidate_len,
            p.blocks,
        )?
    } else {
        (None, std::collections::HashSet::new())
    };
    let mut added = std::fs::File::open(batch.file.path()).map_err(anyhow::Error::from)?;
    if existing_hits.is_empty() {
        if cur_last.is_some_and(|b| b != b'\n') {
            out.write(b"\n")
                .map_err(|e| body_err(BodyError::write(e), p.max))?;
        }
        copy_file_bytes(&mut added, &mut out, p.max)?;
        return Ok(Some(out.finish().map_err(anyhow::Error::from)?));
    }
    if copy_filtered_lines(added, &mut out, p.max, cur_last, &existing_hits, p.blocks)? == 0 {
        return Ok(None);
    }
    Ok(Some(out.finish().map_err(anyhow::Error::from)?))
}

pub async fn append(
    state: &SharedState,
    feed: &str,
    body: axum::body::Body,
    encoding: Option<&str>,
    precondition: Option<AppendPrecondition>,
    actor: Actor,
) -> Result<SaveResult, SaveError> {
    let precondition = precondition.filter(|p| !p.is_empty());
    if let Some(pre) = &precondition {
        let model = state.config.model().await.map_err(anyhow::Error::from)?;
        check_append_precondition(&model, feed, pre)?;
    }
    let accepted = accept(state, feed, Operation::Append).await?;
    let (max, body_max) = caps(state);
    let gzip = gzip_of(encoding)?;
    let mut upload = admit(state, body_max)?;
    // The whole body first, outside the feed's lock.
    let spool = spool_body(state, feed, body, body_max, max, &mut upload.budget).await?;
    let lock = state.feeds.save_lock(feed);
    let _g = lock.lock().await;
    let mut read = accepted.def.format_options.read(false);
    let needs = if let Some(pre) = &precondition {
        let (model, rev) = state
            .config
            .model_at_revision()
            .await
            .map_err(anyhow::Error::from)?;
        check_append_precondition(&model, feed, pre)?;
        if let Some(def) = model.feeds.get(feed) {
            read = def.format_options.read(false);
        }
        Needs::CheckedLines(rev)
    } else {
        Needs::Lines
    };
    let (current, base) = observe(state, feed, accepted.source_gen, needs).await?;
    let dropped = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(dropped.clone());
    let params = AppendStageParams {
        spool_path: spool.path().to_path_buf(),
        gzip,
        body_max,
        max,
        staging: state.data_dir.join("staging"),
        feed: feed.to_string(),
        data_dir: state.data_dir.clone(),
        current_blob: current.as_ref().map(|c| c.blake3.clone()),
        pre_check: precondition,
        read,
        blocks: Blocks::of(accepted.def.format),
        dropped,
        shutdown: state.shutdown.clone(),
    };
    let out = tokio::task::spawn_blocking(move || stage_append_file(params))
        .await
        .map_err(|e| anyhow::anyhow!("the append failed: {e}"))??;
    match out {
        None => unchanged(state, feed, base, current.is_some()).await,
        Some(file) => store_and_check(state, feed, file, current, base, actor).await,
    }
}

/// The `saved_at` for a new file of `feed`: now, but always after the stored one, so a feed's
/// save times strictly increase even when the wall clock steps back (the UI matches a save to
/// its run by this time, core.md §12; a run carries it as `updated_at`).
pub(crate) fn next_saved_at(
    tx: &rusqlite::Transaction<'_>,
    now: jiff::Timestamp,
    feed: &str,
) -> rusqlite::Result<String> {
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
        now,
    )))
}

/// `now`, or one microsecond after `prev` when the clock hasn't passed that: times are stored in
/// whole microseconds, so a smaller step would store `prev` again.
fn after(prev: Option<Timestamp>, now: Timestamp) -> Timestamp {
    prev.map_or(now, |p| {
        now.max(picket_api::time::saturating_add(
            p,
            jiff::SignedDuration::from_micros(1),
        ))
    })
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
        Needs::CheckedLines(expected_rev) => {
            let format = serde_json::from_value::<FeedFormat>(serde_json::Value::String(format)).ok();
            if format != Some(FeedFormat::Adblock) {
                Err(SaveError::Edited(
                    "destination is no longer a manual Adblock feed",
                ))
            } else if crate::config::change::revision(tx)? != *expected_rev {
                Err(SaveError::Edited(
                    "configuration changed since you reviewed this destination; review reach again",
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

/// A write that changes nothing (the same text, or no lines), confirmed in one read as a new
/// file's publication is ([`still_current`]): a feed deleted or created again meanwhile, or
/// edited so it no longer takes the write, is refused even then. Nothing is written. The answer
/// carries the file's version and save time from that read (none while the write saw no file:
/// [`file_info`]'s answer for a missing or unreadable one), and the file's warnings.
async fn unchanged(
    state: &SharedState,
    feed: &str,
    base: Base,
    has_file: bool,
) -> Result<SaveResult, SaveError> {
    let f = feed.to_owned();
    let file = state
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            if let Err(e) = still_current(&tx, &f, &base)? {
                return Ok(Err(e));
            }
            let file = if has_file {
                super::store::manual_file(&tx, &f)?
            } else {
                None
            };
            Ok::<_, anyhow::Error>(Ok(file))
        })
        .await??;
    let Some((blob, version, at)) = file else {
        return Ok(SaveResult {
            version: String::new(),
            saved_at: None,
            changed: false,
            warnings: Vec::new(),
        });
    };
    let model = Arc::new(state.config.model().await.map_err(anyhow::Error::from)?);
    let data_dir = state.data_dir.clone();
    let text = move || crate::blobs::open_text(&data_dir, &blob).map(std::io::BufReader::new);
    Ok(SaveResult {
        version,
        saved_at: Some(crate::util::ts(&at)),
        changed: false,
        warnings: allowed_anyway(state, feed, &model, text).await,
    })
}

/// Refuses the staged text at `path` when a block bundle listing `feed` couldn't apply one of its
/// exceptions ([`super::exceptions`]). Returns the configuration it was checked for.
async fn refuse_exceptions(
    state: &SharedState,
    feed: &str,
    path: std::path::PathBuf,
) -> Result<(Arc<crate::config::Model>, i64), SaveError> {
    let (model, revision) = state
        .config
        .model_at_revision()
        .await
        .map_err(anyhow::Error::from)?;
    let model = Arc::new(model);
    let (m, f) = (model.clone(), feed.to_string());
    let issues = tokio::task::spawn_blocking(move || {
        super::exceptions::issues(&m, &f, || std::fs::File::open(&path).map(std::io::BufReader::new))
    })
    .await
    .map_err(|e| anyhow::anyhow!("the file's check failed: {e}"))?
    .map_err(anyhow::Error::from)?;
    if issues.is_empty() {
        Ok((model, revision))
    } else {
        Err(SaveError::Issues(issues))
    }
}

fn staged_text(path: &std::path::Path) -> std::io::Result<std::io::BufReader<std::fs::File>> {
    std::fs::File::open(path).map(std::io::BufReader::new)
}

/// The warnings of a file that is fine to save ([`crate::config::picket::allowed_anyway`]); none if they can't
/// be told.
async fn allowed_anyway<R: std::io::BufRead>(
    state: &SharedState,
    feed: &str,
    model: &Arc<crate::config::Model>,
    text: impl Fn() -> std::io::Result<R> + Send + 'static,
) -> Vec<crate::config::validate::Issue> {
    let (m, f) = (model.clone(), feed.to_string());
    let found = state
        .db
        .read(move |c| crate::config::picket::allowed_anyway(c, &m, &f, text))
        .await;
    found.unwrap_or_else(|e| {
        tracing::warn!(feed, error = %format!("{e:#}"), "can't tell whether the file blocks a name that Picket allows");
        Vec::new()
    })
}

/// Stores a new file (unless identical), replaces `manual_files`, and starts its run, unless
/// the publishing transaction finds the write's `base` no longer current ([`still_current`]):
/// then nothing is stored, and the staged file goes. An identical file is confirmed the same
/// way, and changes nothing ([`unchanged`]).
pub(crate) async fn store_and_check(
    state: &SharedState,
    feed: &str,
    file: StagedFile,
    current: Option<FileInfo>,
    base: Base,
    actor: Actor,
) -> Result<SaveResult, SaveError> {
    if current.as_ref().is_some_and(|c| c.blake3 == file.blake3()) {
        // The same text: Unchanged, no run (providers.md §3).
        return unchanged(state, feed, base, true).await;
    }
    let (model, revision) = refuse_exceptions(state, feed, file.path().to_path_buf()).await?;
    let path = file.path().to_path_buf();
    let warnings = allowed_anyway(state, feed, &model, move || staged_text(&path)).await;
    let mut file = file.compressed().await.map_err(anyhow::Error::from)?;
    let b3 = file.blake3().to_string();
    let size = file.size();
    let version = picket_api::ids::short_id(&b3).to_string();
    let data_dir = state.data_dir.clone();
    let (f, v) = (feed.to_string(), version.clone());
    let clock = state.clock.clone();
    let st = state.clone();
    // The writer finishes the write of a request whose client went away: the run must start then too,
    // so a task of its own does both.
    let stored = tokio::spawn(async move {
        let feed = f.clone();
        // Stored and returned as one string, so the run's `updated_at` equals it.
        let saved_at = st
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if let Err(e) = still_current(&tx, &f, &base)? {
                    return Ok(Err(e));
                }
                // The file was checked for the bundles that listed the feed then.
                if crate::config::store::revision(&tx)? != revision {
                    let now = crate::config::store::load_selected(&tx, None, &Default::default())?;
                    if !super::exceptions::same_uses(&model, &now, &f) {
                        return Ok(Err(SaveError::Edited(
                            "a block bundle took it in, or its settings changed",
                        )));
                    }
                }
                let now = clock.now();
                crate::blobs::store_staged(&data_dir, &mut file)?;
                crate::blobs::register(&tx, &b3, crate::blobs::kind::MANUAL_FILE, size, &crate::util::ts(&now))?;
                let at = next_saved_at(&tx, now, &f)?;
                tx.execute(
                    "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(feed_id) DO UPDATE SET blob = excluded.blob, version = excluded.version, saved_at = excluded.saved_at",
                    rusqlite::params![f, b3, v, at],
                )?;
                crate::config::journal::record(
                    &tx, now,
                    actor.ip.as_deref(),
                    &actor.source,
                    crate::config::EntityKind::Feed,
                    &f,
                    &serde_json::json!({"op": "update", "file": "saved", "version": v, "size": size}),
                )?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(Ok(at))
            })
            .await??;
        st.feeds.trigger_manual(&st, &feed);
        Ok::<_, SaveError>(saved_at)
    });
    let saved_at = stored.await.map_err(anyhow::Error::from)??;
    Ok(SaveResult {
        version,
        saved_at: Some(saved_at),
        changed: true,
        warnings,
    })
}

#[cfg(test)]
mod publish_tests {
    use super::{Base, BodyError, Needs, SaveError, body, body_err, still_current};
    use crate::config::model::FeedFormat;

    /// A write that fails is core's fault, not the body's; one past the cap is still the size.
    #[test]
    fn a_failed_write_of_a_body_is_not_a_malformed_body() {
        let store = |kind: std::io::ErrorKind| {
            body::copy_text(&b"a.example\n"[..], &mut |_| Err(BodyError::write(kind.into())))
                .map_err(|e| body_err(e, 10))
                .unwrap_err()
        };
        let full = store(std::io::ErrorKind::StorageFull);
        assert!(matches!(full, SaveError::Other(_)), "{full:?}");
        let over = store(std::io::ErrorKind::FileTooLarge);
        assert!(matches!(over, SaveError::TooLarge(_)), "{over:?}");
        let unread = body_err(std::io::Error::from(std::io::ErrorKind::InvalidData).into(), 10);
        assert!(matches!(unread, SaveError::Syntax(_)), "{unread:?}");
    }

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
        crate::config::system::ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
        let feed = "manual-block";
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
        let version = crate::config::store::write_manual_file(
            &tx,
            jiff::Timestamp::now(),
            d.path(),
            feed,
            b"x.example\n",
        )
        .unwrap();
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
            format_options: def.format_options,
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
        crate::feeds::purge::schedule_in(&tx, jiff::Timestamp::now(), feed).unwrap();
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
        crate::config::system::ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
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
        // Within the stored microsecond: also just after it.
        assert_eq!(
            super::after(Some(t), t + jiff::SignedDuration::from_nanos(789)),
            t + jiff::SignedDuration::from_micros(1)
        );
        assert_eq!(super::after(None, t), t);
    }

    #[test]
    fn dedup_keys_normalize_plain_rules_and_preserve_comments_and_modifiers() {
        use super::{Blocks, copy_and_scan_existing, stage_sync_in};
        let line_dedup_key = |line: &[u8]| super::line_dedup_key(line, Blocks::Conditions);

        assert!(line_dedup_key(b"").is_none());
        assert!(line_dedup_key(b"   \t  ").is_none());
        assert!(line_dedup_key(b"! picket-first-seen: 2026-01-01").is_none());
        assert!(line_dedup_key(b"# comment").is_none());

        let (k_lower, len_lower) = line_dedup_key(b"||ads.example^").unwrap();
        let (k_upper, len_upper) = line_dedup_key(b"  ||ADS.EXAMPLE^ \r").unwrap();
        assert_eq!(k_lower, k_upper);
        assert_eq!(len_lower, len_upper);

        // A comment at the end doesn't make another rule.
        for line in [
            "||ads.example^  # why",
            "||ads.example^\t#",
            "||ADS.example^ # a # b",
            "||ads.example^ !-- why",
        ] {
            assert_eq!(
                line_dedup_key(line.as_bytes()).unwrap(),
                (k_lower, len_lower),
                "{line}"
            );
        }
        for line in [
            "example.org##div #id",
            "example.org##.a ; b",
            "example.org##.a !important",
            "/[ #a]+x/",
            "||ads.example^ ; why",
        ] {
            let whole = super::dedup_hash(line.as_bytes(), Blocks::Conditions);
            assert_eq!(line_dedup_key(line.as_bytes()).unwrap().0, whole, "{line}");
        }
        // As the parser of the file's format reads it.
        use crate::config::model::FeedFormat;
        for (format, line, rule) in [
            (FeedFormat::Adblock, "Ads.example ; why", "ads.example"),
            (FeedFormat::Adblock, "192.0.2.1\t!why", "192.0.2.1"),
            (FeedFormat::Adblock, "||ads.example^#y # z", "||ads.example^#y"),
            (FeedFormat::Plain, "*.ads.example ;why # so", "*.ads.example"),
            (FeedFormat::Plain, "ads.example why", "ads.example why"),
            (
                FeedFormat::Hosts,
                "0.0.0.0 ads.example # why",
                "0.0.0.0 ads.example",
            ),
            (
                FeedFormat::Hosts,
                "0.0.0.0 ads.example ; why",
                "0.0.0.0 ads.example ; why",
            ),
        ] {
            let key = |line: &str| super::line_dedup_key(line.as_bytes(), Blocks::of(format));
            assert_eq!(key(line), key(rule), "{line}");
            assert_eq!(key(line).unwrap().1, rule.len(), "{line}");
        }

        let signature = |sid| format!("alert http any any -> any any (msg:\"a # {sid}\"; sid:{sid};)");
        let key = |sid| super::line_dedup_key(signature(sid).as_bytes(), Blocks::Gives);
        assert_ne!(key(1), key(2));

        // Modifiers, cosmetic/browser rules (`#`), and regex rules stay case-sensitive and distinct from plain domain rules.
        let (k_mod_a, _) = line_dedup_key(b"||ads.example^$ctag=Kids").unwrap();
        let (k_mod_b, _) = line_dedup_key(b"||ads.example^$ctag=kids").unwrap();
        assert_ne!(k_lower, k_mod_a);
        assert_ne!(k_mod_a, k_mod_b);

        let (k_cos_a, len_cos) = line_dedup_key(b"example.org##.ad").unwrap();
        let (k_cos_b, _) = line_dedup_key(b"example.org##.Ad").unwrap();
        assert_ne!(k_cos_a, k_cos_b);

        // Streaming scan matches CRLF, leading/trailing spaces, and final lines without newline,
        // ignores rules inside `!#if` conditionals for Adblock feeds, and handles oversized unrelated lines.
        let dir = tempfile::tempdir().unwrap();
        let mut out = stage_sync_in(dir.path(), "feed", 1024 * 1024).unwrap();
        let (k_second, len_second) = line_dedup_key(b"0.0.0.0\tsecond.example").unwrap();
        let mut candidates = std::collections::HashSet::new();
        candidates.insert(k_lower);
        candidates.insert(k_second);
        candidates.insert(k_cos_a);
        let max_len = len_lower.max(len_second).max(len_cos);
        let long_line = "x".repeat(max_len + 128);
        let existing = format!(
            "! header\n!#if env_mobile_and_tablet_long_condition\nexample.org##.ad\n!#endif\n{long_line}\n  ||ADS.EXAMPLE^    # a comment longer than every candidate is\r\n0.0.0.0\tsecond.example"
        );
        let mut cursor = std::io::Cursor::new(existing.as_bytes());
        let (last, hits) = copy_and_scan_existing(
            &mut cursor,
            &mut out,
            1024 * 1024,
            &candidates,
            max_len,
            super::Blocks::Conditions,
        )
        .unwrap();
        assert_eq!(last, Some(b'e'));
        assert!(hits.contains(&k_lower));
        assert!(hits.contains(&k_second));
        assert!(
            !hits.contains(&k_cos_a),
            "rules inside !#if conditionals must not suppress top-level appends"
        );
        let staged = out.finish().unwrap();
        assert_eq!(std::fs::read_to_string(staged.path()).unwrap(), existing);
    }

    /// The parser skips a line over its limit, with the whitespace around the rule and a carriage return. Such
    /// a line doesn't count as the rule, and a directive as long opens no block.
    #[test]
    fn a_line_that_the_parser_skips_makes_no_rule_superfluous() {
        use super::{Blocks, ExistingLineScanner, MAX_DEDUP_LINE_BYTES, line_dedup_key};
        use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
        const RULE: &str = "||ads.example^";
        let config = ParseConfig::new(Format::Adblock, DomainsAs::Exact, jiff::Timestamp::UNIX_EPOCH);
        let (key, len) = line_dedup_key(RULE.as_bytes(), Blocks::Conditions).unwrap();
        let candidates = std::collections::HashSet::from([key]);
        let filled = |before: &str, after: &str, size: usize| {
            let space = " ".repeat(size - before.len() - after.len());
            format!("{before}{space}{after}")
        };
        for (before, after) in [
            ("", RULE),
            (RULE, ""),
            (RULE, "\r"),
            ("\u{feff}", RULE),
            (RULE, "# why"),
        ] {
            for (size, counts) in [(MAX_DEDUP_LINE_BYTES, true), (MAX_DEDUP_LINE_BYTES + 1, false)] {
                let line = filled(before, after, size);
                let parsed = parse_lines(line.as_bytes(), &config, |_| {}).unwrap();
                assert_eq!(parsed.errors == 0, counts, "{before:?} {after:?} {size}");
                let added = line_dedup_key(line.as_bytes(), Blocks::Conditions);
                assert_eq!(added.is_some(), counts, "added: {before:?} {after:?} {size}");
                for end in ["", "\n"] {
                    let mut scan = ExistingLineScanner::new(&candidates, len, Blocks::Conditions);
                    format!("{line}{end}").bytes().for_each(|b| scan.push(b));
                    scan.flush();
                    assert_eq!(
                        scan.hits.contains(&key),
                        counts,
                        "{before:?} {after:?} {size} {end:?}"
                    );
                }
            }
        }
        for (size, counts) in [(MAX_DEDUP_LINE_BYTES, false), (MAX_DEDUP_LINE_BYTES + 1, true)] {
            let mut scan = ExistingLineScanner::new(&candidates, len, Blocks::Conditions);
            let file = format!("{}\n{RULE}\n", filled("!#if env_mobile", "", size));
            file.bytes().for_each(|b| scan.push(b));
            assert_eq!(scan.hits.contains(&key), counts, "{size}");
        }
    }
}
