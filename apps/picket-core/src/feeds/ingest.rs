//! Ingest (feeds.md §3 step 4, §2, §5, §8; docs/decisions/0003-feed-storage.md, A feed run): a
//! heavy-lane P1 job per run.
//!
//! 1. **Setup:** the feed's definition and ingest parameters, a new run id (from
//!    `feed_run_ids`, so ids are never reused), the run registered (`feed_runs_open`), and the
//!    feed's store (`feed_store`, created with the feed's first run). Every run takes a new id, a
//!    confirmation or re-gate of a waiting run too, so run ids follow the order runs change the
//!    feed's entries: replay (`first_run ≤ r < removed_run`, storage.md §3), "the latest applied
//!    run" and retention all order by id. The same transaction ends the job with nothing when a
//!    purge of a deleted feed with its id waits, or when the check whose result it carries saw an
//!    older source generation (a deletion, re-creation or source edit since).
//! 2. **Parse** (steps of [`STEP_BYTES`] read): a parser thread streams the blob through
//!    `picket_rules::formats::parse_feed` → normalised, classified rules → the `drop` types and
//!    the rules `rule_policy` drops (counted per option, kept for `policy_drops`) are left out →
//!    the store's stage ([`crate::store::run::Stage`]), an external sort under `staging/`.
//!    Duplicate lines then collapse in bounded steps: the first occurrence's line and the
//!    earliest `picket-first-seen` win.
//! 3. **Join** (bounded steps): one pass over the staged entries and the feed's view side by
//!    side decides what the run does to each identity (per rule type and mode: add, refresh or
//!    re-date, close a missing entry in `replace` mode, mark it dropped in `aggregate` mode for
//!    `expire_after`, close every open entry of a `drop` type), counts it, and writes only the
//!    records that change to a temporary file. Nothing a reader sees has changed.
//! 4. **Gates** (feeds.md §5): parse errors and entry counts before the join; then the change
//!    ratio per type against the applied entries, from the join's counts, and for a feed with a
//!    held run, against the held run's entries (its blob parsed and staged again with the current
//!    parameters, and compared with this run's staged entries only after digest verification).
//!    If the held parse fails, the candidate starts a fresh hold against the applied entries,
//!    superseding the old hold without inheriting its confirmation time. A confirmation skips
//!    only the change-ratio gate, the one confirmation is for; the parse-error and entry-count gates
//!    judge it again with the current parameters. A run that is held or rejected ends here: it
//!    has written temporary files, nothing else.
//! 5. **Write** (bounded steps): the new entries get their ids from a range reserved now that
//!    their number is known, by rule type and then by first occurrence, and the changed records
//!    become the delta segment, synced and moved into the feed's directory.
//! 6. **Finalize** (one transaction): the store's row checks that the feed's store is still the
//!    one the run read (not closed by a deletion, its head unchanged) and takes the delta and
//!    the new head; the `feed_runs` row with its counts and its id range (a waiting run that is
//!    applied moves to the new id, keeping its old one in `source_run`; one that stays held or
//!    is rejected is updated where it is); the run's registration deleted; `policy_drops`, the
//!    provider's `last` (only while the check's source generation is still current: a source
//!    edit meanwhile keeps its cleared `last`), and the feed alerts. Right after the commit, on
//!    the writer, the feed's view is swapped. Then the `feed_run` UI event (with the source's
//!    `version`, and a manual feed's `saved_at`), the dirty bundles, metrics.
//!
//! **Imports** into a provider feed (feeds.md §4, [`Work::Import`]) are runs too: applied
//! without the entry-count and change-ratio gates, inserting or refreshing only the entries of
//! the rule types the feed keeps in `aggregate` mode (with their first-seen dates, earliest
//! wins) and skipping and counting the rest; an import run is never the provider's `last`, never
//! confirmed, compared with a download or re-ingested, closes nothing, and leaves a held run
//! waiting. An import's run reads its record in `feed_imports` (the import's blob and what it was
//! checked against) and deletes it in its final transaction, so a received import survives a
//! full heavy lane and a restart; a feed deleted, created again or retargeted since gets nothing
//! (the record goes), and one whose format, `format_options` or MISP list type changed since gets
//! a rejected run (gate `import_stale`) instead of input checked under other settings. That is
//! checked against the feed's effective definition in the transaction that registers the run
//! (its settings come from that read too) and again in the one that would publish it, before
//! anything is published: an edit while the run parses or joins leaves its segment unpublished
//! and removed, and the run is stored rejected the same way, once. An import
//! whose run keeps failing, or can't be queued, is dropped after [`MAX_IMPORT_ATTEMPTS`] (a run
//! the heavy lane refuses counts too, [`super::Feeds::submit`]) as a rejected run (gate
//! `import_dropped`) whose reason counts the runs started and the refusals; deleting its feed
//! deletes it. Every cleanup of an import names its id, feed and source generation, and ids are
//! never reused, so a job that outlived its feed never removes another feed's import.
//!
//! **Format edits:** after a `format` or `format_options` edit, or a `misp-warninglist` run whose
//! list `type` differs from that of the feed's latest applied run, the run's entries replace the
//! open ones in every mode (feeds.md §3). A `misp-warninglist` file's
//! `picket_first_seen` map dates its values (read by [`super::misp`]): a date that can't be
//! parsed is a parse error of its value.
//!
//! A run that fails at any step, or is dropped before it finalizes, has published nothing:
//! its temporary files go with the job and its registration is forgotten, so there is nothing
//! to undo.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use super::gates::{self, Changes, Verdict};
use super::store::{self, RunRow};
use super::types::{IngestParams, ParseSummary, PolicyCounts, RunKind, RunStatus, TypeCounts, option_name};
use crate::alerts::{Changes as AlertChanges, RaiseSpec, Severity};
use crate::config::model::{FeedDef, FeedFormat, FormatOptions, Mode};
use crate::modules::download::LastRun;
use crate::scheduler::{BoxFuture, HeavyJob, Step};
use crate::state::SharedState;
use crate::store::control::{self, Head, Placed, SegKind, SegRow, Temp};
use crate::store::feed::{FeedView, PerType, type_index};
use crate::store::fs::FsRef;
use crate::store::record::{Rec, RunRef};
use crate::store::run::{
    self, Changes as StoreChanges, Collapse, DeltaWriter, Diff, Join, Joined, Listing, Plan, Stage, Staged,
    StagedSet,
};
use crate::store::segment::{SegMeta, Segment};
use crate::util::ts;

/// Entries per unit of a run's work (core.md §3: ≈ 50k).
pub const CHUNK: usize = crate::db::CHUNK_ROWS;
/// Entries one step of a collapse, a join, a comparison or a segment write works through, so a
/// P0 delta runs between the steps (core.md §3).
pub(super) const ENTRIES_PER_STEP: usize = 4 * CHUNK;
/// Distinct dropped rules kept per run for `policy_drops` (counts stay exact).
pub const MAX_DROPS_PER_RUN: usize = 10_000;
/// Rule samples an alert carries.
const SAMPLES: usize = 5;
/// `policy_drops` rows kept per feed (README §2 Bounded): the open rows of the latest run (at
/// most [`MAX_DROPS_PER_RUN`]) plus as many resolved ones, the oldest resolved going first.
/// Resolved rows also age out with the resolved-warnings window (storage.md §4).
#[expect(
    clippy::cast_possible_wrap,
    reason = "a const (no TryFrom): MAX_DROPS_PER_RUN (10 000) fits an i64"
)]
pub const MAX_DROPS_PER_FEED: i64 = 2 * MAX_DROPS_PER_RUN as i64;
/// The most bytes of the file one parse step reads (≈ 50k lines of a typical list), whatever
/// its lines are: parse errors, `drop` types and rules `rule_policy` drops stage nothing and are
/// still read in bounded steps (core.md §3 preemption by splitting; build-and-test.md §6).
pub const STEP_BYTES: u64 = 2 * 1024 * 1024;
/// How many bytes the parser reads between two progress reports.
const PROGRESS_BYTES: u64 = 256 * 1024;
/// Runs a pending import may start before it is rejected (README §2: every retry is bounded).
pub const MAX_IMPORT_ATTEMPTS: i64 = 10;

/// Why a pending import is dropped once its attempts are spent, from what they were: the runs of
/// it that started without storing their run, and the times the full heavy lane refused its run.
pub(crate) fn dropped_reason(started: i64, refused: i64) -> String {
    let times = |n: i64| {
        if n == 1 {
            "once".to_string()
        } else {
            format!("{n} times")
        }
    };
    let runs = (started > 0).then(|| format!("its run started {} without finishing", times(started)));
    let lane = (refused > 0).then(|| {
        format!(
            "the heavy lane was full {} when its run was queued",
            times(refused)
        )
    });
    match (runs, lane) {
        (Some(r), Some(l)) => format!("the import was dropped after its attempts: {r}, and {l}"),
        (Some(x), None) | (None, Some(x)) => format!("the import was dropped after its attempts: {x}"),
        (None, None) => "the import was dropped after its attempts".into(),
    }
}

/// Records a pending import dropped before a run of it could start, its attempts spent (README §2
/// Bounded: "dropped and counted"; feeds.md §4), in the caller's transaction: its record goes and,
/// while the feed is still the one it was received for, a rejected import run (gate
/// `import_dropped`, changing nothing) says why, with `feed_held` raised as for an import run
/// rejected at its start. Returns that run's `feed_run` event item.
pub(crate) fn record_dropped_import(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    def: &FeedDef,
    import: i64,
    source_gen: Option<i64>,
    reason: &str,
    ch: &mut AlertChanges,
) -> Result<Option<crate::web::events::FeedRunItem>> {
    let feed = def.id.as_str();
    store::delete_import(tx, import, feed, source_gen)?;
    if store::purge_pending(tx, feed)? || !store::source_current(tx, feed, source_gen)? {
        // Deleted, created again or retargeted since: the import went with its feed.
        return Ok(None);
    }
    let now = ts(&crate::util::now());
    tx.execute(
        "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, ?2)",
        params![feed, now],
    )?;
    let run_id = tx.last_insert_rowid();
    let zero = serde_json::to_string(&TypeCounts::default())?;
    let parse = ParseSummary {
        import_skipped: Some(TypeCounts::default()),
        ..Default::default()
    };
    tx.execute(
        "INSERT INTO feed_runs(id, feed_id, version, updated_at, downloaded_at, confirmed_at, blob, status, added_json,
            removed_json, total_json, policy_dropped_json, error, kind, params_json, parse_json, gate)
         VALUES (?1, ?2, NULL, NULL, ?3, NULL, NULL, ?4, ?5, ?5, ?5, ?6, ?7, ?8, ?9, ?10, 'import_dropped')",
        params![
            run_id,
            feed,
            now,
            RunStatus::Rejected.as_str(),
            zero,
            serde_json::to_string(&PolicyCounts::new())?,
            reason,
            RunKind::Import.as_str(),
            serde_json::to_string(&IngestParams::of(def))?,
            serde_json::to_string(&parse)?
        ],
    )?;
    tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run_id])?;
    let spec = RaiseSpec::new(
        "feed_held",
        Severity::Warning,
        format!("feed_held:{feed}"),
        format!("Feed {}: a run was rejected by an update gate", def.name),
        json!({"run": run_id, "status": "rejected", "gate": "import_dropped", "reason": reason}),
    )
    .feed(feed.to_string());
    alerts.raise_in(tx, &spec, ch)?;
    Ok(Some(crate::web::events::FeedRunItem {
        feed: feed.to_string(),
        run: run_id,
        kind: RunKind::Import.as_str().into(),
        status: RunStatus::Rejected.as_str().into(),
        gate: Some("import_dropped".into()),
        version: None,
        saved_at: None,
        source_run: None,
    }))
}

/// What the run is.
#[derive(Debug)]
pub enum Work {
    /// A new download (a manual save among them).
    Download(DownloadInput),
    /// The latest applied blob, read with the current parameters, without the change-ratio gate
    /// (feeds.md §3 "Editing a feed", §8).
    Reingest,
    /// A held run confirmed by a check (feeds.md §5): applied without the change-ratio gate, but
    /// still counted for the drop gate (an extreme drop is never confirmed). `source_gen`: the source generation the confirming check observed for.
    Confirm {
        run_id: i64,
        at: Timestamp,
        source_gen: Option<i64>,
    },
    /// The newest held or rejected run judged again after a `update_gates` edit.
    Regate { run_id: i64 },
    /// A held run an admin accepted (#126, `POST /feeds/{id}/runs/{run}/accept`): exactly the
    /// reviewed content (`blob`), applied without the change-ratio gate like a confirmation, and
    /// judged by every other gate with the current parameters.
    Accept { run_id: i64, blob: String },
    /// The `aggregate` expiry sweep (feeds.md §2).
    Expire,
    /// An import merged into a provider feed (feeds.md §4): its record in `feed_imports`, by id,
    /// feed and the source generation it was received at (every cleanup names all three).
    Import { import: i64, source_gen: Option<i64> },
}

impl Work {
    fn kind(&self) -> &'static str {
        match self {
            Self::Download(_) => "feed_ingest",
            Self::Reingest => "feed_reingest",
            Self::Confirm { .. } => "feed_confirm",
            Self::Regate { .. } => "feed_regate",
            Self::Accept { .. } => "feed_accept",
            Self::Expire => "feed_expire",
            Self::Import { .. } => "feed_import",
        }
    }

    /// The source generation of the check this run carries the result of (a download, a
    /// confirmation); `None` for runs that read only stored data.
    fn source_gen(&self) -> Option<Option<i64>> {
        match self {
            Self::Download(d) => Some(d.source_gen),
            Self::Confirm { source_gen, .. } => Some(*source_gen),
            Self::Reingest
            | Self::Regate { .. }
            | Self::Accept { .. }
            | Self::Expire
            | Self::Import { .. } => None,
        }
    }
}

/// A download waiting for its run.
#[derive(Clone, Debug)]
pub struct DownloadInput {
    pub blob: String,
    pub version: String,
    pub updated_at: Timestamp,
    pub downloaded_at: Timestamp,
    /// The provider's new state (stored in `last` with the run, whatever its status).
    pub state: Value,
    /// The feed's source generation the check observed for (`feeds::store::source_current`): a
    /// deletion or a source edit since makes the run end with nothing (before it starts) or
    /// keeps `last` as the edit left it (after).
    pub source_gen: Option<i64>,
    /// The provider's trigger is `cron`: the list's `! Expires:` floors its next full download
    /// (feeds.md §5).
    pub trigger_cron: bool,
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Applied,
    Held(String),
    Rejected {
        gate: &'static str,
        reason: String,
    },
    /// Nothing to do (no blob to re-ingest, nothing expired, the feed is gone).
    Nothing,
}

enum Msg {
    /// Input read and text decoded since the last report.
    Progress { raw: u64, decoded: u64 },
    /// Boxed: the result is far larger than a progress report.
    Done(Box<std::result::Result<Parsed, ParseFailed>>),
}

/// Why a parser thread gave nothing.
#[derive(Debug)]
enum ParseFailed {
    /// The file itself: it is gone, its bytes are lost or damaged, or it is not a document of
    /// its format.
    File(String),
    /// The decoded bytes did not match the blob's expected BLAKE3 digest.
    DigestMismatch(String),
    /// A failure of the moment: a read that failed for another reason, or the staging of the
    /// file's rules.
    Other(String),
}

impl ParseFailed {
    fn read(e: &std::io::Error) -> Self {
        use std::io::ErrorKind::{InvalidData, InvalidInput};
        let msg = format!("cannot read the file: {e}");
        if e.get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<crate::blobs::DigestMismatch>)
        {
            Self::DigestMismatch(msg)
        } else if crate::store::io_lost(e) || matches!(e.kind(), InvalidData | InvalidInput) {
            Self::File(msg)
        } else {
            // Transient/environment errors (`PermissionDenied`, `EMFILE`, etc.) say nothing about
            // the blob's bytes (`store::StoreError::is_damage`) and stay `Other` so rebuilds fail
            // visibly rather than silently omitting intact blobs.
            Self::Other(msg)
        }
    }
}

impl From<String> for ParseFailed {
    fn from(msg: String) -> Self {
        Self::Other(msg)
    }
}

/// The error of a parse whose file cannot be read, however often it is tried ([`parse_step`]).
/// A rebuild goes on without such a download; any other failed parse fails it, to be tried
/// again.
#[derive(Debug)]
pub(super) struct Unreadable(String);

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreadable {}

/// The error of a parse whose retained blob failed BLAKE3 digest verification ([`parse_step`]).
#[derive(Debug)]
pub(super) struct DigestMismatchError(String);

impl std::fmt::Display for DigestMismatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DigestMismatchError {}

/// The transaction that would publish an import's run found that its feed no longer reads files
/// as the import was checked against ([`import_binding_refusal`]): it published nothing, and the
/// run is stored rejected instead (gate `import_stale`, [`IngestJob::finalize`]).
#[derive(Debug)]
struct StaleAtPublication(&'static str);

impl std::fmt::Display for StaleAtPublication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for StaleAtPublication {}

/// What a parser thread leaves: the file's rules staged, with their duplicates still to
/// collapse, and what it counted on the way.
pub(super) struct Parsed {
    pub(super) collapse: Collapse,
    pub(super) stats: picket_rules::formats::ParseStats,
    counts: PolicyCounts,
    /// The rules `rule_policy` drops, as written, each once, with the options that drop it
    /// (from the first [`MAX_DROPS_PER_RUN`] dropped lines; the counts stay exact).
    drops: Vec<(String, String)>,
    /// A `misp-warninglist` file's list `type`.
    pub(super) misp_type: Option<String>,
    /// Verified decoded byte count from the digest-checked blob pass, if verified.
    pub(super) verified_size: Option<u64>,
}

/// Digest and underlying blob-read state observed across every parser pass over a blob.
#[derive(Default)]
struct ReadAudit {
    opened: usize,
    verified_passes: usize,
    verified_size: Option<u64>,
    cancelled: bool,
    mismatch: Option<String>,
    io_err: Option<ParseFailed>,
}

impl ReadAudit {
    fn take_err(&mut self) -> Option<ParseFailed> {
        if let Some(msg) = self.mismatch.take() {
            return Some(ParseFailed::DigestMismatch(msg));
        }
        if let Some(err) = self.io_err.take() {
            return Some(err);
        }
        if self.cancelled {
            return Some(ParseFailed::Other("the ingest stopped".into()));
        }
        None
    }

    fn verify_all_passes(&mut self) -> std::result::Result<(), ParseFailed> {
        if let Some(err) = self.take_err() {
            return Err(err);
        }
        if self.opened == 0 || self.verified_passes != self.opened {
            return Err(ParseFailed::Other("blob verification did not complete".into()));
        }
        Ok(())
    }
}

/// Reports both byte counts so each scheduler step can limit its input and decoded text independently.
#[derive(Default)]
struct ProgressMeter {
    raw: u64,
    decoded: u64,
    cancelled: bool,
}

impl ProgressMeter {
    fn set_cancelled(&mut self, audit: &std::cell::RefCell<ReadAudit>) {
        self.cancelled = true;
        audit.borrow_mut().cancelled = true;
    }

    fn mark_cancelled(&mut self, audit: &std::cell::RefCell<ReadAudit>) -> std::io::Error {
        self.set_cancelled(audit);
        std::io::Error::other("the ingest stopped")
    }

    fn report(
        &mut self,
        tx: &tokio::sync::mpsc::Sender<Msg>,
        audit: &std::cell::RefCell<ReadAudit>,
        flush: bool,
    ) -> std::io::Result<()> {
        if self.cancelled || tx.is_closed() {
            return Err(self.mark_cancelled(audit));
        }
        let work = self.raw.max(self.decoded);
        if work >= PROGRESS_BYTES || (flush && work > 0) {
            let progress = Msg::Progress {
                raw: std::mem::take(&mut self.raw),
                decoded: std::mem::take(&mut self.decoded),
            };
            if tx.blocking_send(progress).is_err() {
                return Err(self.mark_cancelled(audit));
            }
        }
        Ok(())
    }
}

/// Per-pass handle passed to the opener so the raw file beneath [`crate::blobs::Text`] shares its
/// [`ProgressMeter`] and [`ReadAudit`] with the outer [`Progress`] reader.
struct PassMeter {
    tx: tokio::sync::mpsc::Sender<Msg>,
    meter: std::rc::Rc<std::cell::RefCell<ProgressMeter>>,
    audit: std::rc::Rc<std::cell::RefCell<ReadAudit>>,
}

impl PassMeter {
    fn wrap<R: std::io::Read>(&self, inner: R) -> RawMeter<R> {
        RawMeter {
            inner,
            tx: self.tx.clone(),
            meter: std::rc::Rc::clone(&self.meter),
            audit: std::rc::Rc::clone(&self.audit),
        }
    }
}

/// Wraps the raw byte stream beneath [`crate::blobs::Text`] (including beneath `MultiGzDecoder`)
/// so compressed input reads retry `Interrupted`, honor cancellation promptly, and emit bounded
/// [`Msg::Progress`] updates even when concatenated empty gzip members yield zero decoded bytes.
struct RawMeter<R> {
    inner: R,
    tx: tokio::sync::mpsc::Sender<Msg>,
    meter: std::rc::Rc<std::cell::RefCell<ProgressMeter>>,
    audit: std::rc::Rc<std::cell::RefCell<ReadAudit>>,
}

impl<R: std::io::Read> std::io::Read for RawMeter<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.meter.borrow().cancelled || self.tx.is_closed() {
                return Err(self.meter.borrow_mut().mark_cancelled(&self.audit));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            match self.inner.read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(n) => {
                    let mut meter = self.meter.borrow_mut();
                    if n > 0 {
                        meter.raw += n as u64;
                    }
                    meter.report(&self.tx, &self.audit, false)?;
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// The file as the parser reads it, reporting the bytes read to the job ([`Msg::Progress`]),
/// which ends a parse step after [`STEP_BYTES`]. The bounded channel makes the parser wait
/// while the job is between steps.
///
/// If a parser drops this reader before EOF (e.g. a MISP JSON syntax error or an early failure),
/// `Drop` drains the remainder of this exact opened byte stream so [`crate::blobs::Text`] checks
/// its BLAKE3 digest at EOF without reopening the path, while preserving step preemption, bounded
/// memory and cancellation.
struct Progress<R: std::io::Read> {
    inner: crate::blobs::Text<R>,
    tx: tokio::sync::mpsc::Sender<Msg>,
    meter: std::rc::Rc<std::cell::RefCell<ProgressMeter>>,
    audit: std::rc::Rc<std::cell::RefCell<ReadAudit>>,
    verified_counted: bool,
    failed: bool,
    cancelled: bool,
}

impl<R: std::io::Read> Progress<R> {
    fn record_verified(&mut self) {
        if !self.verified_counted && self.inner.is_verified() {
            self.verified_counted = true;
            let mut audit = self.audit.borrow_mut();
            audit.verified_passes += 1;
            if let Some(size) = self.inner.verified_size() {
                audit.verified_size = Some(size);
            }
        }
    }
}

impl<R: std::io::Read> std::io::Read for Progress<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let result = loop {
            if self.cancelled || self.meter.borrow().cancelled || self.tx.is_closed() {
                self.cancelled = true;
                return Err(self.meter.borrow_mut().mark_cancelled(&self.audit));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            match std::io::Read::read(&mut self.inner, buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                result => break result,
            }
        };
        match result {
            Ok(n) => {
                let report = {
                    let mut meter = self.meter.borrow_mut();
                    meter.decoded += n as u64;
                    meter.report(&self.tx, &self.audit, n == 0)
                };
                if let Err(e) = report {
                    self.cancelled = true;
                    return Err(e);
                }
                if n == 0 {
                    self.record_verified();
                }
                Ok(n)
            }
            Err(e) => {
                if self.meter.borrow().cancelled {
                    self.cancelled = true;
                    self.audit.borrow_mut().cancelled = true;
                    return Err(e);
                }
                self.failed = true;
                let mut audit = self.audit.borrow_mut();
                match ParseFailed::read(&e) {
                    ParseFailed::DigestMismatch(msg) => {
                        audit.mismatch.get_or_insert(msg);
                    }
                    failure => {
                        audit.io_err.get_or_insert(failure);
                    }
                }
                Err(e)
            }
        }
    }
}

impl<R: std::io::Read> Drop for Progress<R> {
    fn drop(&mut self) {
        if self.verified_counted || self.failed || self.cancelled {
            return;
        }
        if self.tx.is_closed() || self.meter.borrow().cancelled || self.audit.borrow().cancelled {
            self.cancelled = true;
            self.meter.borrow_mut().set_cancelled(&self.audit);
            return;
        }
        let mut buf = [0u8; 8 * 1024];
        loop {
            match std::io::Read::read(self, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}

/// A parser thread filling a stage.
pub(super) struct Parser {
    rx: tokio::sync::mpsc::Receiver<Msg>,
}

/// Starts a parser thread reading the text of feed file `blob` of the blob store under
/// `data_dir`.
pub(super) fn spawn_parser(
    fs: FsRef,
    staging: PathBuf,
    data_dir: PathBuf,
    blob: String,
    params: IngestParams,
    run_time: Timestamp,
) -> Parser {
    let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(8);
    std::thread::Builder::new()
        .name("feed-parse".into())
        .spawn(move || {
            let r = parse_thread(&fs, &staging, (&data_dir, &blob), &params, run_time, &tx);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.blocking_send(Msg::Done(Box::new(r)));
        })
        .ok();
    Parser { rx }
}

fn parse_thread(
    fs: &FsRef,
    staging: &std::path::Path,
    (data_dir, blob): (&std::path::Path, &str),
    params: &IngestParams,
    run_time: Timestamp,
    tx: &tokio::sync::mpsc::Sender<Msg>,
) -> std::result::Result<Parsed, ParseFailed> {
    parse_with_open(
        fs,
        staging,
        |pass| crate::blobs::open_text_with(data_dir, blob, |f| pass.wrap(f)),
        params,
        run_time,
        tx,
    )
}

struct EntryCollector<'a> {
    params: &'a IngestParams,
    policy: picket_rules::policy::RulePolicy,
    run_time: Timestamp,
    run_us: i64,
    stage: Stage,
    drops: Vec<(String, String)>,
    dropped_lines: HashSet<String>,
    counts: PolicyCounts,
    drops_seen: usize,
    failed: Option<String>,
    kept: picket_rules::formats::ParseStats,
}

impl<'a> EntryCollector<'a> {
    fn new(fs: &FsRef, staging: &std::path::Path, params: &'a IngestParams, run_time: Timestamp) -> Self {
        Self {
            params,
            policy: params.policy(),
            run_time,
            run_us: run_time.as_microsecond(),
            stage: Stage::new(fs, staging),
            drops: Vec::new(),
            dropped_lines: HashSet::new(),
            counts: BTreeMap::new(),
            drops_seen: 0,
            failed: None,
            kept: picket_rules::formats::ParseStats::default(),
        }
    }

    fn record_drop(&mut self, raw: &str, dropping: &[picket_rules::policy::PolicyOption]) {
        for o in dropping {
            *self.counts.entry(option_name(*o).to_string()).or_insert(0) += 1;
        }
        if self.drops_seen < MAX_DROPS_PER_RUN {
            self.drops_seen += 1;
            let raw = cut(raw, 4096);
            if self.dropped_lines.insert(raw.clone()) {
                let opts: Vec<&str> = dropping.iter().map(|o| option_name(*o)).collect();
                self.drops.push((raw, opts.join(",")));
            }
        }
    }

    fn push(&mut self, e: picket_rules::Entry) {
        if self.failed.is_some() {
            return;
        }
        let rule = &e.rule;
        if self.params.mode(rule.rule_type) == Mode::Drop {
            return; // counted by the parser, never stored (feeds.md §2)
        }
        let dropping = self.policy.dropping(rule);
        if !dropping.is_empty() {
            self.record_drop(&e.raw, &dropping);
            return; // whole rules only (feeds.md §8)
        }
        if let Some(n) = e.notice {
            self.kept.notice(e.line_no, n, &e.raw);
        }
        if let Some(notice) = crate::psl::rule_notice(rule) {
            self.kept.notice(e.line_no, notice, &e.raw);
        }
        let redirect =
            picket_rules::policy::covering(rule).contains(&picket_rules::policy::PolicyOption::Redirects);
        let staged = Staged {
            rule_type: rule.rule_type,
            kind: rule.kind,
            key: rule.key.clone(),
            flags: rule.flags.0,
            value_json: rule.value_json(),
            raw: cut(&e.raw, 64 * 1024),
            line_no: Some(e.line_no),
            first_seen: e
                .first_seen
                .map_or(self.run_us, |t| t.min(self.run_time).as_microsecond()),
            addr: rule.ip_range().map(|r| (r.first_bytes(), r.last_bytes())),
            redirect,
            seq: 0,
        };
        if let Err(err) = self.stage.push(&staged) {
            self.failed = Some(format!("cannot stage the file's rules: {err}"));
        }
    }
}

fn parse_with_open<R, O>(
    fs: &FsRef,
    staging: &std::path::Path,
    mut open_blob: O,
    params: &IngestParams,
    run_time: Timestamp,
    tx: &tokio::sync::mpsc::Sender<Msg>,
) -> std::result::Result<Parsed, ParseFailed>
where
    R: std::io::Read,
    O: FnMut(PassMeter) -> std::io::Result<crate::blobs::Text<RawMeter<R>>>,
{
    let mut cfg =
        picket_rules::formats::ParseConfig::new(params.rules_format(), params.rules_domains_as(), run_time);
    cfg.strict_hostnames = params.strict_hostnames;
    let mut collector = EntryCollector::new(fs, staging, params, run_time);
    let audit = std::rc::Rc::new(std::cell::RefCell::new(ReadAudit::default()));
    // Every pass over the file goes through `RawMeter` + `Progress`, so each parse step stays
    // bounded by both compressed input and decoded bytes (core.md §3 preemption by splitting) and
    // every opened stream verifies its own decoded digest at EOF, the MISP metadata passes
    // included.
    let mut open = || -> std::io::Result<std::io::BufReader<Progress<RawMeter<R>>>> {
        if audit.borrow().cancelled || tx.is_closed() {
            audit.borrow_mut().cancelled = true;
            return Err(std::io::Error::other("the ingest stopped"));
        }
        let meter = std::rc::Rc::new(std::cell::RefCell::new(ProgressMeter::default()));
        let pass = PassMeter {
            tx: tx.clone(),
            meter: std::rc::Rc::clone(&meter),
            audit: std::rc::Rc::clone(&audit),
        };
        let inner = open_blob(pass)?;
        audit.borrow_mut().opened += 1;
        Ok(std::io::BufReader::with_capacity(
            64 * 1024,
            Progress {
                inner,
                tx: tx.clone(),
                meter,
                audit: std::rc::Rc::clone(&audit),
                verified_counted: false,
                failed: false,
                cancelled: false,
            },
        ))
    };
    let parse_res = picket_rules::formats::parse_feed(&mut open, &cfg, |e| collector.push(e));
    if let Some(err) = audit.borrow_mut().take_err() {
        return Err(err);
    }
    let mut stats = parse_res.map_err(|e| ParseFailed::read(&e))?;
    audit.borrow_mut().verify_all_passes()?;
    stats.notices = collector.kept.notices;
    stats.notice_samples = collector.kept.notice_samples;
    if let Some(e) = collector.failed {
        return Err(e.into());
    }
    let misp_type = if params.format == crate::config::model::FeedFormat::MispWarninglist {
        stage_misp_metadata(&mut open, &audit, &mut collector.stage, run_time)?
    } else {
        None
    };
    let collapse = collector
        .stage
        .finish()
        .map_err(|e| format!("cannot stage the file's rules: {e}"))?;
    let verified_size = audit.borrow().verified_size;
    Ok(Parsed {
        collapse,
        stats,
        counts: collector.counts,
        drops: collector.drops,
        misp_type,
        verified_size,
    })
}

/// Stages first-seen dates and reads the list type. Only a syntax error on verified
/// input can yield missing metadata.
fn stage_misp_metadata<R: std::io::BufRead>(
    mut open_reader: impl FnMut() -> std::io::Result<R>,
    audit: &std::cell::RefCell<ReadAudit>,
    stage: &mut Stage,
    run_time: Timestamp,
) -> std::result::Result<Option<String>, ParseFailed> {
    let mut open = || {
        open_reader().map_err(|e| {
            audit
                .borrow_mut()
                .take_err()
                .unwrap_or_else(|| ParseFailed::read(&e))
        })
    };
    let type_reader = open()?;
    let type_res = super::misp::list_type(type_reader);
    audit.borrow_mut().verify_all_passes()?;
    let misp_type = match type_res {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => None,
        Err(e) => return Err(ParseFailed::read(&e)),
    };

    let mut stage_err: Option<String> = None;
    let dates_reader = open()?;
    let dates_res = super::misp::first_seen(dates_reader, |k, d| {
        let date = picket_rules::formats::parse_rfc3339(d.trim()).map(|t| t.min(run_time).as_microsecond());
        stage.push_date(&k, date).map_err(|e| {
            stage_err = Some(e.to_string());
            std::io::Error::other("cannot stage a date")
        })
    });
    audit.borrow_mut().verify_all_passes()?;
    if let Some(e) = stage_err {
        return Err(format!("cannot stage the file's dates: {e}").into());
    }
    match dates_res {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {}
        Err(e) => return Err(ParseFailed::read(&e)),
    }
    Ok(misp_type)
}

fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Store work off the async threads: a step of a collapse, a join, a comparison or a segment
/// write reads and writes files. The object goes to a blocking thread and comes back with the
/// step's result.
pub(super) async fn off<T, R>(mut obj: T, f: impl FnOnce(&mut T) -> R + Send + 'static) -> Result<(T, R)>
where
    T: Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let r = f(&mut obj);
        (obj, r)
    })
    .await
    .context("a store step of the feed run stopped")
}

/// Store work that starts something (files are created and opened), off the async threads.
pub(super) async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Result<R> {
    tokio::task::spawn_blocking(f)
        .await
        .context("a store step of the feed run stopped")
}

pub(super) fn counts_of(v: PerType<u64>) -> TypeCounts {
    let mut out = TypeCounts::default();
    for t in picket_rules::RuleType::ALL {
        out.add(t, v[type_index(t)]);
    }
    out
}

fn store_mode(m: Mode) -> run::Mode {
    match m {
        Mode::Replace => run::Mode::Replace,
        Mode::Aggregate => run::Mode::Aggregate,
        Mode::Drop => run::Mode::Drop,
    }
}

pub(super) fn modes_of(params: &IngestParams) -> PerType<run::Mode> {
    let mut out = [run::Mode::Replace; 3];
    for t in picket_rules::RuleType::ALL {
        out[type_index(t)] = store_mode(params.mode(t));
    }
    out
}

/// True for a stored rule the feed's rule policy now drops: it goes whatever its mode
/// (feeds.md §8).
pub(super) fn policy_drops_of(params: &IngestParams) -> run::PolicyDrops {
    let policy = params.policy();
    Box::new(move |r: &Rec| {
        crate::compiler::source::stored_rule(
            r.rule_type.as_str(),
            r.kind.as_str(),
            &r.key,
            i64::from(r.flags),
            &r.value_json,
        )
        .is_some_and(|(_, rule)| !policy.dropping(&rule).is_empty())
    })
}

fn historical_first_seen_of(
    history: &super::rebuild::OmittedBlobHistory,
    current: &IngestParams,
) -> Option<run::HistoricalFirstSeen> {
    if history.same_parse.is_empty() {
        return None;
    }
    let current_policy = current.policy();
    let rebuild_runs = history.rebuild_runs.clone();
    let entries: Vec<_> = history
        .same_parse
        .iter()
        .map(|h| {
            (
                h.parse_at,
                h.modes,
                h.first_expiry_after,
                h.policy == current_policy,
                h.policy,
            )
        })
        .collect();
    Some(Box::new(move |s: &run::Staged, existing: Option<(u64, i64)>| {
        let t = type_index(s.rule_type);
        let mut parsed = None;
        let mut earliest: Option<i64> = None;
        for &(at, modes, first_expiry_after, same_policy, policy) in &entries {
            if modes[t] != Mode::Aggregate {
                continue;
            }
            if let Some((expiry_id, expiry_at)) = first_expiry_after[t] {
                let eligible = match existing {
                    None => false,
                    Some((first_run_id, _)) if first_run_id < expiry_id => true,
                    Some((first_run_id, first_seen_us)) if rebuild_runs.contains(&first_run_id) => {
                        expiry_at.is_some_and(|exp_at| first_seen_us < exp_at)
                    }
                    Some(_) => false,
                };
                if !eligible {
                    continue;
                }
            }
            if !same_policy {
                let rule = parsed.get_or_insert_with(|| {
                    crate::compiler::source::stored_rule(
                        s.rule_type.as_str(),
                        s.kind.as_str(),
                        &s.key,
                        i64::from(s.flags),
                        &s.value_json,
                    )
                    .map(|(_, r)| r)
                });
                if !rule.as_ref().is_some_and(|r| policy.dropping(r).is_empty()) {
                    continue;
                }
            }
            earliest = Some(earliest.map_or(at, |cur| cur.min(at)));
        }
        earliest
    }))
}

async fn maybe_wake_omitted_replay_after_ingest(
    state: &SharedState,
    feed: &str,
    known_readable_omitted: Option<&str>,
) {
    let feed_q = feed.to_string();
    match state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(store::active_omitted_replays(c, &feed_q)?))
        .await
    {
        Ok(active) if !active.is_empty() => {
            match super::any_omitted_blob_readable(state, &active, known_readable_omitted).await {
                Ok(Some(verified)) => {
                    let _ = state
                        .feeds
                        .wake_omitted_replay_rebuild(state, feed, &verified)
                        .await;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        feed = %feed,
                        error = %e,
                        "failed checking omitted replay blobs after ingest; will retry"
                    );
                    state
                        .feeds
                        .retry_omitted_replay(feed, state.clock.now() + super::OMITTED_REPLAY_RETRY);
                }
            }
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                feed = %feed,
                error = %e,
                "failed reading omitted replay markers after ingest; will retry"
            );
            state
                .feeds
                .retry_omitted_replay(feed, state.clock.now() + super::OMITTED_REPLAY_RETRY);
        }
    }
}

/// A full listing replaces the open entries in every mode when the format, format options,
/// or MISP list type changed, or when imports retained entries from other parse settings.
fn replaces(prev: Option<&store::AppliedListing>, params: &IngestParams, misp_type: Option<&str>) -> bool {
    let Some(prev) = prev else { return false };
    let format_changed = prev.params.as_ref().is_some_and(|p| p.format_changed(params));
    let type_changed = params.format == crate::config::model::FeedFormat::MispWarninglist
        && match (prev.misp_type.as_deref(), misp_type) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
    format_changed || type_changed || prev.retains_other_parse_settings(params)
}

/// What an applied run publishes, ready for its final transaction.
struct Publish {
    /// The delta's row, the file in the feed's directory, and the file opened: none of them
    /// for a run that changes no record.
    delta: Option<(SegRow, Placed, Arc<Segment>)>,
    /// The ids reserved for the run's new entries: the first, and how many.
    ids: Option<(u64, u64)>,
}

/// What setup found.
struct Run {
    def: FeedDef,
    params: IngestParams,
    run_id: i64,
    blob: Option<String>,
    run_time: Timestamp,
    /// The feed's store.
    dir: u64,
    /// The view the run joins with: the store as its last publication left it.
    view: Option<Arc<FeedView>>,
    /// The run's distinct entries, sorted.
    staged: Option<StagedSet>,
    /// The held run's, read again for the comparison with it.
    held_staged: Option<StagedSet>,
    /// The join's outcome: the counts and the changed records.
    joined: Option<Joined>,
    /// The join's counts, kept past the records for the run's row.
    changes: Option<StoreChanges>,
    publish: Option<Publish>,
    /// The rules `rule_policy` dropped, for `policy_drops`.
    drops: Vec<(String, String)>,
    /// The change ratio's previous total: the latest applied source run's (feeds.md §5).
    ratio_base: TypeCounts,
    first_run: bool,
    manual: bool,
    /// The held run a download may supersede or be compared with.
    held: Option<RunRow>,
    held_since: Option<Timestamp>,
    /// The run row being judged again or applied (Confirm, Regate).
    existing: Option<RunRow>,
    parse: ParseSummary,
    policy_counts: PolicyCounts,
    staged_totals: TypeCounts,
    held_totals: TypeCounts,
    vs_applied: Changes,
    vs_held: Option<Changes>,
    outcome: Option<Outcome>,
    /// The change-ratio failure against the applied entries, while the held comparison runs.
    ratio_reason: Option<String>,
    /// An import whose feed changed since it was received (gate `import_stale`), or whose
    /// attempts are spent (`import_dropped`): rejected with this gate and reason, unread.
    stale_import: Option<(&'static str, String)>,
    /// The queued import this run stores, as the transaction that registered the run read it:
    /// the transaction that would publish the run checks its binding again.
    import: Option<store::PendingImport>,
    /// The held run this one replaces (status → rejected).
    supersede: Option<i64>,
    new_held_since: Option<Timestamp>,
    /// Live open-entry count observed on the view before this run joined.
    live_open_before: u64,
    /// Parameters of the previous accepted run, kept so a no-op import does not overwrite
    /// the stored view's format/mixed metadata.
    prev_params: Option<IngestParams>,
    /// MISP list type of the previous accepted run, preserved alongside `prev_params` on a
    /// no-op import.
    prev_misp_type: Option<String>,
    /// True when `Collapse` streamed directly into `Join` without a `staged-*.tmp` spool, so
    /// the entry-count gates run in [`IngestJob::joined`] using `Joined::staged_by_type`.
    streamed: bool,
}

enum Phase {
    Setup,
    Parse(Parser),
    /// The duplicates of the staged entries collapse.
    Collapse(Box<Collapse>),
    Gates,
    /// The staged entries against the feed's view: the counts, and the records that change.
    Join(Box<Join>),
    /// The held run's blob, parsed again for the comparison with it.
    ParseHeld(Parser),
    CollapseHeld(Box<Collapse>),
    /// The change counts against the held run's entries.
    DiffHeld(Box<Diff>),
    /// The delta segment.
    Write(Box<Writing>),
    Finalize,
    Done,
}

/// A delta segment being written under `staging/`.
struct Writing {
    writer: DeltaWriter,
    tmp: Temp,
    kind: SegKind,
    file: String,
    ids: Option<(u64, u64)>,
}

/// The heavy job of one run.
pub struct IngestJob {
    state: SharedState,
    feed: String,
    work: Work,
    phase: Phase,
    run: Option<Run>,
    guard: super::JobGuard,
}

pub(super) fn unreadable_value(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::Utf8Error(..)
    )
}

pub(super) fn import_binding_refusal(
    db: &rusqlite::Connection,
    row: &store::PendingImport,
    format: FeedFormat,
    options: &FormatOptions,
) -> rusqlite::Result<Option<&'static str>> {
    let binding = &row.binding;
    if !FormatOptions::reads_alike(binding.format, &binding.format_options, format, options) {
        return Ok(Some(
            "the feed's format or format_options changed after the import was received",
        ));
    }
    if format != FeedFormat::MispWarninglist || !store::source_current(db, &row.feed, row.source_gen)? {
        return Ok(None);
    }
    match store::applied_misp_type(db, &row.feed) {
        Ok(ty) if ty == binding.misp_type => Ok(None),
        Ok(_) => Ok(Some(
            "the feed's MISP list type changed after the import was received",
        )),
        Err(e) if unreadable_value(&e) => Ok(Some("the applied MISP list type cannot be read")),
        Err(e) => Err(e),
    }
}

impl IngestJob {
    /// A job for `feed`; `guard` keeps the feed busy and forgets an unfinished run when dropped.
    pub fn new(state: SharedState, feed: &str, work: Work, guard: super::JobGuard) -> Self {
        Self {
            state,
            feed: feed.to_string(),
            work,
            phase: Phase::Setup,
            run: None,
            guard,
        }
    }

    /// True once the run's segment is written and only its final transaction is left (tests
    /// stop a run there).
    #[doc(hidden)]
    pub fn applied(&self) -> bool {
        matches!(self.phase, Phase::Finalize)
    }

    async fn setup(&mut self) -> Result<bool> {
        let model = self
            .state
            .config
            .model_of(crate::config::EntityKind::Feed)
            .await?;
        let Some(def) = model.feeds.get(&self.feed).cloned() else {
            self.drop_import().await;
            return Ok(false); // deleted meanwhile
        };
        let params = IngestParams::of(&def);
        let feed = self.feed.clone();
        let now = crate::util::now();
        // An import's record, and whether the feed's settings are still those it was checked
        // against (feeds.md §4).
        let mut import_blob: Option<String> = None;
        let mut import_id = None;
        let mut stale_import: Option<(&'static str, String)> = None;
        if let Work::Import { import, source_gen } = &self.work {
            let (id, f2, sgen) = (*import, feed.clone(), *source_gen);
            let format = def.format;
            let options = def.format_options.clone();
            let queued = self
                .state
                .db
                .read(move |c| {
                    let tx = c.unchecked_transaction()?;
                    let Some(row) =
                        store::import_by_id(&tx, id)?.filter(|r| r.feed == f2 && r.source_gen == sgen)
                    else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    let refusal = import_binding_refusal(&tx, &row, format, &options)?;
                    Ok(Some((row, refusal)))
                })
                .await?;
            let Some((row, refusal)) = queued else {
                return Ok(false);
            };
            stale_import = refusal.map(|why| ("import_stale", why.to_owned()));
            import_blob = Some(row.blob);
            import_id = Some((id, row.source_gen));
        }
        // What the run reads.
        let (newest, held_since, first_run, ratio_base, reingest_blob) = if import_id.is_some() {
            // Imports add entries; they never evaluate the source download's change or drop gates.
            (None, None, false, TypeCounts::default(), None)
        } else {
            let feed = feed.clone();
            let reingest = matches!(self.work, Work::Reingest).then(|| params.clone());
            self.state
                .db
                .read(move |c| {
                    let st = store::load_state(c, &feed)?;
                    let newest = store::newest_download(c, &feed)?;
                    let applied = store::has_applied(c, &feed)?;
                    let totals = store::open_totals(c, &feed)?;
                    let blob = match reingest {
                        Some(want) => store::blob_to_reingest(c, &feed, &want)?,
                        None => None,
                    };
                    let base = store::latest_applied_source(c, &feed)?.map_or(totals, |r| r.total);
                    Ok::<_, anyhow::Error>((newest, st.held_since, !applied, base, blob))
                })
                .await?
        };
        let held = newest
            .as_ref()
            .filter(|r| r.status == Some(RunStatus::Held))
            .cloned();
        let (blob, existing, held) = match &self.work {
            Work::Download(d) => (Some(d.blob.clone()), None, held),
            Work::Import { .. } => (import_blob, None, held),
            Work::Reingest => (reingest_blob, None, None),
            Work::Confirm { run_id, .. } | Work::Regate { run_id } | Work::Accept { run_id, .. } => {
                let existing = newest.filter(|r| r.id == *run_id);
                (existing.as_ref().and_then(|r| r.blob.clone()), existing, None)
            }
            Work::Expire => (None, None, None),
        };
        match &self.work {
            Work::Reingest if blob.is_none() => return Ok(false),
            Work::Confirm { .. }
                if existing
                    .as_ref()
                    .is_none_or(|r| r.status != Some(RunStatus::Held)) =>
            {
                return Ok(false);
            }
            // Exactly the content reviewed: a newer download since, or another blob, gets nothing.
            Work::Accept { blob, .. }
                if existing.as_ref().is_none_or(|r| {
                    r.status != Some(RunStatus::Held) || r.blob.as_deref() != Some(blob.as_str())
                }) =>
            {
                return Ok(false);
            }
            Work::Regate { .. }
                if existing
                    .as_ref()
                    .is_none_or(|r| !matches!(r.status, Some(RunStatus::Held | RunStatus::Rejected))) =>
            {
                return Ok(false);
            }
            Work::Expire if !self.expiry_candidates(&params, now) => return Ok(false),
            _ => {}
        }
        // A new id for every run, a confirmation or re-gate of a waiting run too: ids follow the
        // order runs change entries (storage.md §3 replay, "the latest applied run").
        //
        // In the same transaction, the feed is still the one the job was queued for: no purge of
        // a deleted feed with its id waits (a feed created again waits behind it, so a run set
        // up now would be the deleted feed's), and a check's result (a download, a confirmation)
        // is still for the current source generation (no deletion, re-creation or source edit
        // since the check began). Otherwise the job ends with nothing (storage.md §4: a feed
        // created again starts clean; feeds.md §3 "Editing a feed").
        //
        // The run is set up for the feed as this transaction has it (its effective definition
        // from the stored configuration, not the earlier read's), and an import's binding is
        // checked again against it: an edit between the two reads can't let the import run
        // under settings it wasn't checked against (#136).
        let feed2 = feed.clone();
        let check_gen = import_id
            .map(|(_, source_gen)| source_gen)
            .or_else(|| self.work.source_gen());
        let run_id = self
            .state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let current = !store::purge_pending(&tx, &feed2)?
                    && match check_gen {
                        Some(source_gen) => store::source_current(&tx, &feed2, source_gen)?,
                        None => true,
                    };
                let def = if current {
                    crate::config::store::load_feed(&tx, &feed2)?
                } else {
                    None
                };
                let Some(def) = def else {
                    // An import into a feed deleted, created again or retargeted since it was
                    // received goes with it (feeds.md §4: bound to the feed it was checked for).
                    if let Some((id, sgen)) = import_id {
                        store::delete_import(&tx, id, &feed2, sgen)?;
                        tx.commit()?;
                    }
                    return Ok::<_, anyhow::Error>(None);
                };
                let (attempts, import) = match import_id {
                    Some((id, sgen)) => {
                        let Some(row) =
                            store::import_by_id(&tx, id)?.filter(|r| r.feed == feed2 && r.source_gen == sgen)
                        else {
                            // Stored or dropped meanwhile: nothing to do.
                            return Ok(None);
                        };
                        let Some(a) = store::import_attempt(&tx, id, &feed2, sgen, false)? else {
                            return Ok(None);
                        };
                        let refusal = import_binding_refusal(&tx, &row, def.format, &def.format_options)?;
                        (Some(a), Some((row, refusal)))
                    }
                    None => (None, None),
                };
                tx.execute(
                    "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, ?2)",
                    params![feed2, crate::util::now_ts()],
                )?;
                let id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT OR REPLACE INTO feed_runs_open(run_id, feed_id, started_at) VALUES (?1, ?2, ?3)",
                    params![id, feed2, crate::util::now_ts()],
                )?;
                // The feed's store: created with its first run (a feed created again after a
                // deletion gets a new one; the deleted feed's is closed).
                let dir = control::ensure_store(&tx, &feed2)?.dir;
                tx.commit()?;
                Ok(Some((id, attempts, dir, def, import)))
            })
            .await?;
        let Some((run_id, attempts, dir, def, import)) = run_id else {
            tracing::info!(feed = %self.feed, kind = self.work.kind(),
                "the feed was deleted or its source changed since this run was queued; nothing to do");
            return Ok(false);
        };
        self.guard.set_run(run_id);
        let params = IngestParams::of(&def);
        // The earlier read's refusal stands (a fast rejection); else this transaction's.
        let import = import.map(|(row, refusal)| {
            if stale_import.is_none() {
                stale_import = refusal.map(|why| ("import_stale", why.to_owned()));
            }
            row
        });
        if let Some(a) = attempts.filter(|a| stale_import.is_none() && a.attempts > MAX_IMPORT_ATTEMPTS) {
            // This run started only to reject it: the reason counts the earlier ones.
            stale_import = Some((
                "import_dropped",
                dropped_reason(a.started().saturating_sub(1), a.refused),
            ));
        }
        let run_time = match &self.work {
            Work::Download(d) => d.downloaded_at,
            _ => now,
        };
        self.run = Some(Run {
            manual: def.is_manual(),
            def,
            params,
            run_id,
            blob: blob.filter(|_| stale_import.is_none()),
            run_time,
            dir,
            view: None,
            staged: None,
            held_staged: None,
            joined: None,
            changes: None,
            publish: None,
            drops: Vec::new(),
            ratio_base,
            first_run,
            held,
            held_since,
            existing,
            parse: ParseSummary::default(),
            policy_counts: PolicyCounts::new(),
            staged_totals: TypeCounts::default(),
            held_totals: TypeCounts::default(),
            vs_applied: Changes::default(),
            vs_held: None,
            outcome: None,
            ratio_reason: None,
            stale_import,
            import,
            supersede: None,
            new_held_since: None,
            live_open_before: 0,
            prev_params: None,
            prev_misp_type: None,
            streamed: false,
        });
        Ok(true)
    }

    /// Deletes this job's import record (its feed is gone), and only that record.
    async fn drop_import(&mut self) {
        if let Work::Import { import, source_gen } = &self.work {
            let (id, sgen, feed) = (*import, *source_gen, self.feed.clone());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort background state persistence"
            )]
            let _ = self
                .state
                .db
                .write(move |c| Ok::<_, anyhow::Error>(store::delete_import(c, id, &feed, sgen)?))
                .await;
        }
    }

    /// True when an expiry sweep has something to close: an open `aggregate` entry dropped at or
    /// before its type's cut-off. The store keeps the earliest dropped mark per rule type.
    fn expiry_candidates(&self, params: &IngestParams, now: Timestamp) -> bool {
        let Some(view) = self.state.entries.registry().live(&self.feed) else {
            return false;
        };
        expiry_cutoffs(params, now)
            .iter()
            .zip(view.dropped_min)
            .any(|(cut, min)| cut.zip(min).is_some_and(|(cut, min)| min <= cut))
    }

    /// A parser thread reading blob `b3` with the run's parameters into a stage of its own.
    fn parser(&self, b3: &str, run: &Run) -> Parser {
        let reg = self.state.entries.registry();
        spawn_parser(
            reg.fs().clone(),
            reg.staging(),
            self.state.data_dir.clone(),
            b3.to_string(),
            run.params.clone(),
            run.run_time,
        )
    }

    /// Outcome decided by the parse-error and entry-count gates before comparing changes.
    fn first_gate_outcome(&self, run: &Run) -> Option<Outcome> {
        let import = matches!(self.work, Work::Import { .. });
        match &self.work {
            Work::Expire => Some(Outcome::Applied),
            Work::Import { .. } if run.stale_import.is_some() => {
                let (gate, reason) = run.stale_import.clone().unwrap_or_default();
                Some(Outcome::Rejected { gate, reason })
            }
            _ => match gates::reject_gates(
                &run.params.update_gates,
                run.manual || import,
                &run.parse,
                run.staged_totals.total(),
            ) {
                Verdict::Reject { gate, reason } => Some(Outcome::Rejected { gate, reason }),
                Verdict::Hold { reason } => Some(Outcome::Held(reason)),
                Verdict::Pass => {
                    // A confirmation is counted too, for the drop gate only: it applies without
                    // the change-ratio gate, the gate it confirms (feeds.md §5).
                    let count = !run.manual
                        && !import
                        && !run.first_run
                        && matches!(
                            self.work,
                            Work::Download(_)
                                | Work::Regate { .. }
                                | Work::Confirm { .. }
                                | Work::Accept { .. }
                        );
                    if count { None } else { Some(Outcome::Applied) }
                }
            },
        }
    }

    /// The first gates (feeds.md §5): parse errors and entry counts, which a confirmation
    /// doesn't skip either. A run they pass joins the feed's view: applied whatever the join
    /// counts where no drop or change-ratio gate applies, else judged by those counts
    /// ([`Self::joined`]).
    async fn gates(&mut self) -> Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        if let Some(set) = &run.staged {
            run.staged_totals = counts_of(set.by_type);
            // A date of a staged value that can't be read is a parse error of that value.
            run.parse.errors = run.parse.errors.saturating_add(set.bad_dates);
        }
        run.parse.kept = run.staged_totals.total();
        if let Some(o) = self.first_gate_outcome(&run) {
            self.decided(&mut run, o);
        }
        let next = match &run.outcome {
            Some(Outcome::Applied) | None => self.start_join(&mut run, None).await,
            Some(_) => {
                run.staged = None;
                Ok(Phase::Finalize)
            }
        };
        self.run = Some(run);
        next
    }

    /// A failed read of the feed's store as the run's error; a lost or damaged file marks the
    /// store for its rebuild.
    fn store_failed(&self, e: crate::store::StoreError) -> anyhow::Error {
        match self.run.as_ref().and_then(|r| r.view.as_ref()) {
            Some(v) => super::browse::failed(self.state.entries.registry(), v, e),
            None => anyhow::Error::new(e),
        }
    }

    /// Starts the join of the run's staged entries (or a direct [`run::CollapseStream`]) with the
    /// feed's view as its last publication left it.
    async fn start_join(&mut self, run: &mut Run, stream: Option<run::CollapseStream>) -> Result<Phase> {
        let reg = self.state.entries.registry().clone();
        if reg.is_damaged(run.dir) {
            anyhow::bail!("the feed's store waits for its rebuild");
        }
        let view = match reg.view(run.dir) {
            Some(v) => v,
            None => Arc::new(FeedView::empty(run.dir, &self.feed)),
        };
        let live_open: u64 = view.open.iter().fold(0u64, |n, o| n.saturating_add(*o));
        let (listing, historical_first_seen) = self.listing(run, live_open).await?;
        let plan = Plan {
            run: RunRef {
                id: u64::try_from(run.run_id)?,
                at: run.run_time.as_microsecond(),
            },
            modes: modes_of(&run.params),
            listing,
            replayed_replacement: None,
            replayed_listing: None,
            policy_drops: policy_drops_of(&run.params),
            historical_first_seen,
        };
        let staged = run.staged.take();
        let (fs, staging, v) = (reg.fs().clone(), reg.staging(), view.clone());
        let (staged, join) = blocking(move || {
            let join = match stream {
                Some(stream) => Join::start_streaming(&fs, &staging, v, stream, plan),
                None => Join::start(&fs, &staging, v, staged.as_ref(), plan),
            };
            (staged, join)
        })
        .await?;
        run.staged = staged;
        let join = join.map_err(|e| super::browse::failed(&reg, &view, e))?;
        run.view = Some(view);
        Ok(Phase::Join(Box::new(join)))
    }

    /// The join is done. A run decided already goes on to its delta. Else its counts against
    /// the applied entries are judged: an extreme drop → rejected (never applied, whatever
    /// `confirm_after`); a confirmation → applied; within the limit → applied; else the run
    /// holds, unless a held run is waiting and this one is within *its* limit (the held blob is
    /// parsed again for that, `Phase::ParseHeld`).
    async fn joined(&mut self, joined: Joined) -> Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        if run.streamed {
            run.staged_totals = counts_of(joined.staged_by_type);
            run.parse.kept = run.staged_totals.total();
            if let Some(o) = self.first_gate_outcome(&run) {
                self.decided(&mut run, o);
            }
            if !matches!(&run.outcome, Some(Outcome::Applied) | None) {
                drop(joined);
                self.run = Some(run);
                return Ok(Phase::Finalize);
            }
        }
        let decided = run.outcome.is_some();
        if !decided {
            run.vs_applied = Changes {
                added: counts_of(joined.changes.vs_added),
                removed: counts_of(joined.changes.vs_removed),
            };
        }
        run.joined = Some(joined);
        let next = if decided {
            self.after_gates(&mut run).await
        } else {
            self.after_count_applied(&mut run).await
        };
        self.run = Some(run);
        next
    }

    async fn after_count_applied(&mut self, run: &mut Run) -> Result<Phase> {
        if let Some(reason) = gates::drop_gate(&run.params.update_gates, &run.vs_applied, &run.ratio_base) {
            self.decided(run, Outcome::Rejected { gate: "drop", reason });
            return self.after_gates(run).await;
        }
        if matches!(self.work, Work::Confirm { .. } | Work::Accept { .. }) {
            self.decided(run, Outcome::Applied);
            return self.after_gates(run).await;
        }
        match gates::change_gate(&run.params.update_gates, &run.vs_applied, &run.ratio_base) {
            None => {
                self.decided(run, Outcome::Applied);
                self.after_gates(run).await
            }
            Some(reason) => {
                let held_blob = match (&self.work, &run.held) {
                    (Work::Download(_), Some(h)) => h.blob.clone(),
                    _ => None,
                };
                match held_blob {
                    Some(b) => {
                        run.ratio_reason = Some(reason);
                        // Read with the current parameters: what applying the held run would
                        // give now, the same reading as this run's.
                        Ok(Phase::ParseHeld(self.parser(&b, run)))
                    }
                    None => {
                        let o = self.hold_outcome(run, reason, false);
                        self.decided(run, o);
                        self.after_gates(run).await
                    }
                }
            }
        }
    }

    /// The held run's entries are staged: the comparison of this run's with them starts.
    fn start_diff(&mut self, held: StagedSet) -> Result<Phase> {
        let run = self.run.as_mut().context("no run")?;
        run.held_totals = counts_of(held.by_type);
        let ours = run.staged.as_ref().context("no staged entries to compare")?;
        let joined = run.joined.as_ref().context("no join for the held comparison")?;
        let diff = Diff::start(ours, &held, joined.count_removals)?;
        run.held_staged = Some(held);
        Ok(Phase::DiffHeld(Box::new(diff)))
    }

    /// Decide after comparing with verified held entries, or after that parse failed (`None`).
    /// An unavailable comparison starts a fresh hold, just like exceeding the held ratio limit.
    async fn after_held_comparison(&mut self, ch: Option<Changes>) -> Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        let within_held = ch
            .as_ref()
            .is_some_and(|ch| gates::change_gate(&run.params.update_gates, ch, &run.held_totals).is_none());
        run.vs_held = ch;
        let reason = run.ratio_reason.take().unwrap_or_default();
        let o = self.hold_outcome(&mut run, reason, within_held);
        self.decided(&mut run, o);
        let next = self.after_gates(&mut run).await;
        self.run = Some(run);
        next
    }

    /// A change-ratio failure against the applied entries (feeds.md §5): a run within the limit
    /// of a held run that has waited `confirm_after` confirms it (applied); otherwise it holds,
    /// keeping the hold's start when it is within the held run's limit.
    fn hold_outcome(&self, run: &mut Run, reason: String, within_held: bool) -> Outcome {
        let now = crate::util::now();
        let since = run.held_since.or(run
            .held
            .as_ref()
            .and_then(|h| h.downloaded_at.as_deref().and_then(crate::util::parse_ts)));
        let waited = since.is_some_and(|s| {
            now - s
                >= jiff::SignedDuration::try_from(run.params.update_gates.confirm_after.as_duration())
                    .unwrap_or_default()
        });
        if run.held.is_some() && within_held && waited {
            return Outcome::Applied;
        }
        run.new_held_since = if run.held.is_some() && within_held {
            since.or(Some(now))
        } else {
            Some(now)
        };
        Outcome::Held(reason)
    }

    /// Records the outcome, with what it implies for a waiting held run.
    fn decided(&self, run: &mut Run, outcome: Outcome) {
        // A download supersedes a waiting held run, whatever its own outcome.
        if let (Work::Download(_), Some(h)) = (&self.work, &run.held) {
            run.supersede = Some(h.id);
        }
        if let (Work::Regate { .. }, Outcome::Held(_)) = (&self.work, &outcome) {
            run.new_held_since = run.held_since.or(Some(crate::util::now()));
        }
        run.outcome = Some(outcome);
    }

    /// The phase after the gates: the delta of an applied run, else the final transaction (the
    /// join's records go: a run that is held or rejected publishes nothing).
    async fn after_gates(&mut self, run: &mut Run) -> Result<Phase> {
        // The staged sets have been read for the last time.
        run.held_staged = None;
        if run.outcome == Some(Outcome::Applied) {
            self.start_write(run).await
        } else {
            run.staged = None;
            run.joined = None;
            Ok(Phase::Finalize)
        }
    }

    /// Starts the delta of an applied run: the id range of its new entries, reserved now that
    /// their number is known, a file number, and the writer. A run that changes no record
    /// writes no file.
    async fn start_write(&mut self, run: &mut Run) -> Result<Phase> {
        let joined = run.joined.take().context("no join")?;
        run.staged = None;
        run.changes = Some(joined.changes.clone());
        if joined.changes.records == 0 {
            run.publish = Some(Publish {
                delta: None,
                ids: None,
            });
            return Ok(Phase::Finalize);
        }
        let new = joined.new_entries();
        let (first_id, seq) = self
            .state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let first = match new {
                    0 => None,
                    n => Some(control::reserve_ids(&tx, n)?),
                };
                let seq = control::alloc_seq(&tx)?;
                tx.commit()?;
                Ok::<_, anyhow::Error>((first, seq))
            })
            .await?;
        let reg = self.state.entries.registry();
        let kind = if run.view.as_ref().is_none_or(|v| v.segs.is_empty()) {
            SegKind::Base
        } else {
            SegKind::Delta
        };
        let tmp = Temp::new(reg, "delta");
        let (fs, staging, path) = (reg.fs().clone(), reg.staging(), tmp.path().to_path_buf());
        let writer =
            blocking(move || DeltaWriter::start(&fs, joined, first_id.unwrap_or(0), &path, &staging))
                .await??;
        Ok(Phase::Write(Box::new(Writing {
            writer,
            tmp,
            kind,
            file: kind.file_name(seq),
            ids: first_id.map(|first| (first, new)),
        })))
    }

    /// The delta is written and synced: it moves into the feed's directory and is opened, so
    /// the final transaction only has to name it.
    async fn place(&mut self, w: Writing, meta: SegMeta) -> Result<()> {
        let run = self.run.as_mut().context("no run")?;
        let reg = self.state.entries.registry().clone();
        let (dir, run_id) = (run.dir, u64::try_from(run.run_id)?);
        let Writing {
            tmp, kind, file, ids, ..
        } = w;
        let delta = tokio::task::spawn_blocking(move || -> Result<_> {
            let row = SegRow::of(file, kind, run_id, &meta);
            let placed = control::place(&reg, tmp, dir, &row.file)?;
            let seg = reg.open_segment(dir, &row.file, row.expect())?;
            Ok((row, placed, seg))
        })
        .await
        .context("placing the feed run's segment stopped")??;
        run.publish = Some(Publish {
            delta: Some(delta),
            ids,
        });
        Ok(())
    }

    /// Only a full listing can replace the old set. An import keeps the parse settings of the
    /// surviving entries alongside its own, including across later imports and restarts.
    /// When this run ingests a blob that an earlier rebuild omitted, carry the blob's eligible
    /// historical `first_seen` into the join (and, for a full listing whose parse shape covers
    /// every omitted historical replay of that blob, clear its omitted marker).
    async fn omitted_blob_first_seen(
        &mut self,
        run: &mut Run,
        clear_if_covered: bool,
    ) -> Result<Option<run::HistoricalFirstSeen>> {
        let Some(blob) = run
            .blob
            .as_ref()
            .filter(|b| run.params.omitted_replays.contains(*b))
            .cloned()
        else {
            return Ok(None);
        };
        let feed = self.feed.clone();
        let replay_from = run.params.replay_from;
        let params = run.params.clone();
        let blob_q = blob.clone();
        let fallback_at = run.run_time.as_microsecond();
        let history = self
            .state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(super::rebuild::omitted_blob_history(
                    c,
                    &feed,
                    replay_from,
                    &params,
                    &blob_q,
                    fallback_at,
                )?)
            })
            .await?;
        if clear_if_covered && !history.needs_other_parse_replay {
            run.params.omitted_replays.remove(&blob);
        }
        Ok(historical_first_seen_of(&history, &run.params))
    }

    async fn listing(
        &mut self,
        run: &mut Run,
        live_open: u64,
    ) -> Result<(Listing, Option<run::HistoricalFirstSeen>)> {
        if matches!(self.work, Work::Expire) {
            return Ok((
                Listing::Expire {
                    cutoffs: expiry_cutoffs(&run.params, crate::util::now()),
                },
                None,
            ));
        }
        let feed = self.feed.clone();
        let latest = self
            .state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::applied_listing(c, &feed)?))
            .await?;
        run.live_open_before = live_open;
        run.prev_params = latest.as_ref().and_then(|r| r.params.clone());
        run.prev_misp_type = latest.as_ref().and_then(|r| r.misp_type.clone());
        run.params.replay_from = run.prev_params.as_ref().and_then(|p| p.replay_from);
        if let Some(prev_omitted) = run
            .prev_params
            .as_ref()
            .map(|p| &p.omitted_replays)
            .filter(|s| !s.is_empty())
        {
            run.params.omitted_replays = prev_omitted.clone();
        }
        if matches!(self.work, Work::Import { .. }) {
            if live_open > 0 {
                run.params.mixed_hostname_policies = latest
                    .as_ref()
                    .is_some_and(|r| r.retains_other_hostname_policy(run.params.strict_hostnames));
                run.params.mixed_format_settings = latest
                    .as_ref()
                    .is_some_and(|r| r.retains_other_format_settings(&run.params));
            }
            let historical = self.omitted_blob_first_seen(run, false).await?;
            return Ok((Listing::Import, historical));
        }
        let replace_all = replaces(latest.as_ref(), &run.params, run.parse.misp_type.as_deref());
        let historical = if replace_all {
            run.params.replay_from = Some(u64::try_from(run.run_id)?);
            run.params.omitted_replays.clear();
            None
        } else if !run.params.has_aggregate_mode() {
            // A full listing where every rule type is in Replace mode supersedes all prior
            // listings, so previously omitted earlier sources no longer affect effective rules.
            run.params.omitted_replays.clear();
            None
        } else {
            self.omitted_blob_first_seen(run, true).await?
        };
        Ok((Listing::Full { replace_all }, historical))
    }

    /// The final transaction, then the announcements (feeds.md §3 step 4).
    async fn finalize(&mut self) -> Result<()> {
        let mut run = self.run.take().context("no run")?;
        let outcome = run.outcome.clone().unwrap_or(Outcome::Nothing);
        let state = self.state.clone();
        let feed = self.feed.clone();
        let (status, gate, error) = match (&outcome, &self.work) {
            (Outcome::Applied, Work::Expire) => (RunStatus::EntriesExpired, None, None),
            (Outcome::Applied, _) => (RunStatus::Accepted, None, None),
            (Outcome::Held(r), _) => (RunStatus::Held, Some("change_ratio"), Some(r.clone())),
            (Outcome::Rejected { gate, reason }, _) => {
                (RunStatus::Rejected, Some(*gate), Some(reason.clone()))
            }
            (Outcome::Nothing, _) => return Ok(()),
        };
        let applied = matches!(status, RunStatus::Accepted | RunStatus::EntriesExpired);
        // What the join counted: for an applied run, what it adds and closes and the store
        // after it.
        let changes = run.changes.take().unwrap_or_default();
        let publish = run.publish.take();
        if applied && publish.is_none() {
            anyhow::bail!("run {} is applied without its segment", run.run_id);
        }
        let totals = if applied {
            counts_of(changes.open)
        } else {
            run.staged_totals
        };
        let (added, removed) = if applied {
            (counts_of(changes.added), counts_of(changes.removed))
        } else {
            (run.vs_applied.added, run.vs_applied.removed)
        };
        let reg = state.entries.registry().clone();
        let dir = run.dir;
        let read_head = run.view.as_ref().map_or(0, |v| v.head_run);
        let head = Head {
            run: u64::try_from(run.run_id)?,
            open: changes.open,
            listed: changes.listed,
            dropped_min: changes.dropped_min,
        };
        let ids = publish
            .as_ref()
            .and_then(|p| p.ids)
            .map(|(first, n)| (crate::util::sat_i64(first), crate::util::sat_i64(n)));
        let (first_id, id_count) = (ids.map(|i| i.0), ids.map(|i| i.1));
        let kind = match &self.work {
            Work::Download(_) if run.def.is_manual() => RunKind::Save,
            Work::Download(_) => RunKind::Download,
            Work::Reingest => RunKind::Reingest,
            Work::Expire => RunKind::Expire,
            Work::Import { .. } => RunKind::Import,
            Work::Confirm { .. } | Work::Regate { .. } | Work::Accept { .. } => run
                .existing
                .as_ref()
                .and_then(|r| r.kind)
                .unwrap_or(RunKind::Download),
        };
        let now = crate::util::now();
        let (version, updated_at, downloaded_at, confirmed_at, new_last) = match &self.work {
            Work::Download(d) => (
                Some(d.version.clone()),
                Some(ts(&d.updated_at)),
                Some(ts(&d.downloaded_at)),
                applied.then(|| ts(&d.downloaded_at)),
                Some(LastRun {
                    updated_at: d.updated_at,
                    version: d.version.clone(),
                    state: d.state.clone(),
                }),
            ),
            Work::Confirm { at, .. } => (None, None, None, Some(ts(at)), None),
            Work::Regate { .. } | Work::Accept { .. } => (None, None, None, None, None),
            // An import is never the provider's `last` nor confirmed (feeds.md §4).
            // Record `run.run_time` (the `RunRef.at` stamped onto its entries) so full-loss
            // recovery restores the exact `last_seen_at`.
            Work::Import { .. } => (None, None, Some(ts(&run.run_time)), None, None),
            Work::Reingest | Work::Expire => {
                let v = self.reingest_source_version(&run).await?;
                (v.0, v.1, Some(ts(&now)), Some(ts(&now)), None)
            }
        };
        // The row the event names: the new id, unless a waiting run judged again stays where it is.
        let event_run = match (&run.existing, applied) {
            (Some(r), false) => r.id,
            _ => run.run_id,
        };
        // The version of the source the run read (a confirmation or re-gate: the waiting run's),
        // and for a manual feed its save time, as the save returned it (feeds.md §1).
        let event_version = version
            .clone()
            .or_else(|| run.existing.as_ref().and_then(|r| r.version.clone()));
        let event_saved_at = run
            .manual
            .then(|| {
                updated_at
                    .clone()
                    .or_else(|| run.existing.as_ref().and_then(|r| r.updated_at.clone()))
            })
            .flatten();
        // The run's item in the coalesced `feed_run` event (api.md §7; `web::events`): what
        // places it; its counts and errors are in its row.
        let event = crate::web::events::FeedRunItem {
            feed: feed.clone(),
            run: event_run,
            kind: kind.as_str().into(),
            status: status.as_str().into(),
            gate: gate.map(str::to_string),
            version: event_version,
            saved_at: event_saved_at,
            source_run: run.existing.as_ref().filter(|_| applied).map(|r| r.id),
        };
        let mut parse = run.parse.clone();
        if matches!(self.work, Work::Import { .. }) {
            parse.import_skipped = Some(counts_of(changes.import_skipped));
        }
        // An empty or wholly skipped import changes no stored entries, so preserve the
        // existing open view's format, MISP list type, and mixed-setting metadata instead of
        // marking it mixed.
        if applied
            && matches!(self.work, Work::Import { .. })
            && changes.records == 0
            && run.live_open_before > 0
            && let Some(prev) = &run.prev_params
        {
            run.params.format = prev.format;
            run.params.domains_as = prev.domains_as;
            run.params.strict_hostnames = prev.strict_hostnames;
            run.params.mixed_hostname_policies = prev.mixed_hostname_policies;
            run.params.mixed_format_settings = prev.mixed_format_settings;
            if parse.misp_type.is_none() {
                parse.misp_type = run.prev_misp_type.clone();
            }
        }
        let params_json = serde_json::to_string(&run.params)?;
        let parse_json = serde_json::to_string(&parse)?;
        let policy_json = serde_json::to_string(&run.policy_counts)?;
        let blob = run.blob.clone();
        let remaining_omitted = if applied {
            run.params.omitted_replays.clone()
        } else {
            run.prev_params
                .as_ref()
                .map(|p| p.omitted_replays.clone())
                .unwrap_or_default()
        };
        let known_readable_omitted = (!applied || matches!(self.work, Work::Import { .. }))
            .then(|| blob.clone())
            .flatten();
        let feed_name = run.def.name.clone();
        let alerts = state.alerts.clone();
        let is_download_feed = !run.manual;
        let update_gates = run.params.update_gates.clone();
        let keeps_redirects = run.params.policy().redirects == picket_rules::policy::Choice::Keep;
        let expires = run.parse.expires_secs;
        // The waiting run a confirmation or re-gate judged: applied, it moves to the new id
        // (`source_run` keeps the old one); held or rejected, it is updated where it is and the
        // new id is forgotten.
        let source = run.existing.as_ref().map(|r| r.id);
        let run_snapshot = (
            run.run_id,
            source,
            run.supersede,
            run.new_held_since,
            std::mem::take(&mut run.drops),
            changes.redirects_added,
            changes
                .redirect_samples
                .iter()
                .map(|s| crate::util::sanitize_for_message(s, 300))
                .collect::<Vec<_>>(),
        );
        let work_is_download = matches!(self.work, Work::Download(_));
        let work_is_expire = matches!(self.work, Work::Expire);
        let work_is_import = matches!(self.work, Work::Import { .. });
        let import_id = match &self.work {
            Work::Import { import, source_gen } => Some((*import, *source_gen)),
            _ => None,
        };
        // An applied import is published only while its feed still reads files as the import
        // was checked against: checked in the publishing transaction itself (#136).
        let import_binding = run.import.clone().filter(|_| applied);
        // Only a run that takes a new version of the source ends a hold and resolves `feed_held`
        // (core.md §9 "on the feed's next accepted version"): a download, or the held or rejected
        // download a confirmation or re-gate applies; a re-ingest or sweep leaves a hold waiting.
        let accepts_version = matches!(
            self.work,
            Work::Download(_) | Work::Confirm { .. } | Work::Regate { .. } | Work::Accept { .. }
        );
        let judged_waiting = matches!(
            self.work,
            Work::Confirm { .. } | Work::Regate { .. } | Work::Accept { .. }
        );
        // How the waiting run ended, recorded on its row (#126).
        let judged_by = match self.work {
            Work::Confirm { .. } => Some("check"),
            Work::Regate { .. } => Some("gates_changed"),
            Work::Accept { .. } => Some("admin"),
            _ => None,
        };
        let downloaded_dt = match &self.work {
            Work::Download(d) => Some(d.downloaded_at),
            _ => None,
        };
        // On cron triggers, a list's `! Expires:` is the minimum interval between full downloads
        // of its file (feeds.md §5): the check that downloaded it chose its next time before the
        // file was parsed, so the floor is applied now.
        let cron = matches!(&self.work, Work::Download(d) if d.trigger_cron);
        let expires_floor = match (cron, downloaded_dt, expires) {
            (true, Some(at), Some(e)) if !run.manual => Some(picket_api::time::saturating_add(
                at,
                jiff::SignedDuration::from_secs(crate::util::sat_i64(e.min(super::schedule::MAX_EXPIRES_S))),
            )),
            _ => None,
        };
        let check_gen = self.work.source_gen();
        let coalesced = state.events.coalesced().clone();
        let stores = state.entries.registry().clone();
        let written = state
            .db
            .write(move |c| {
                let (run_id, source, supersede, held_since, drops, redirects_added, redirect_samples) = run_snapshot;
                // One publication (decision 0003): the delta is placed already; the transaction
                // names it, and the view takes it right after the commit.
                let published = crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                if !store::run_open(tx, run_id)? {
                    // The run was forgotten already (its job was dropped): it can't be stored.
                    anyhow::bail!("run {run_id} is no longer open");
                }
                if store::purge_pending(tx, &feed)? {
                    // The feed was deleted while the run was in progress: the run fails, having
                    // published nothing, and the purge retires what the feed had (storage.md §4).
                    anyhow::bail!("the feed was deleted while run {run_id} was in progress");
                }
                // The import's feed as this transaction has it (its effective definition from
                // the stored configuration): edited since the import was checked, or during this
                // run, so it no longer reads files alike, nothing is written or published here,
                // and the run is stored rejected instead (`StaleAtPublication`).
                if let Some(row) = &import_binding {
                    let def = crate::config::store::load_feed(tx, &feed)?
                        .with_context(|| format!("the feed {feed} is gone"))?;
                    if let Some(why) = import_binding_refusal(tx, row, def.format, &def.format_options)? {
                        return Err(anyhow::Error::new(StaleAtPublication(why)));
                    }
                }
                // The store (docs/decisions/0003-feed-storage.md, A feed run, step 7): the delta
                // after the feed's segments and the new head. A store closed with its feed, or
                // one whose head moved since the join, fails the run here; so does one a reader
                // marked damaged meanwhile, whose row may not say so yet.
                if publish.is_some() && stores.is_damaged(dir) {
                    anyhow::bail!("the feed's store waits for its rebuild");
                }
                let store_row = match &publish {
                    Some(p) => Some(control::publish_run(
                        tx,
                        dir,
                        read_head,
                        p.delta.as_ref().map(|d| &d.0),
                        &head,
                    )?),
                    None => None,
                };
                // A source edit since the check that downloaded this file: the run is stored (the
                // file was the feed's when it was fetched), but the edit's cleared `last` and its
                // first check stay as they are (feeds.md §3 "Editing a feed").
                let source_ok = match check_gen {
                    Some(source_gen) => store::source_current(tx, &feed, source_gen)?,
                    None => true,
                };
                let mut ch = AlertChanges::default();
                let reported_id = match source {
                    Some(old) if !applied => old,
                    _ => run_id,
                };
                if let Some(old) = source {
                    // How its wait ended (#126): applied (on the row it moves to), rejected by
                    // another gate, or still held after a re-gate (nothing ended).
                    let by = judged_by.unwrap_or("check");
                    let resolution = match status {
                        RunStatus::Accepted => Some(store::Resolution::new("accepted", by, run_id, None)),
                        RunStatus::Rejected => Some(store::Resolution::new("rejected", by, old, gate)),
                        _ => None,
                    }
                    .map(|r| r.json());
                    let n = if applied {
                        tx.execute(
                            "UPDATE feed_runs SET id = ?2, source_run = ?1, status = ?3, confirmed_at = coalesce(?4, confirmed_at),
                                added_json = ?5, removed_json = ?6, total_json = ?7, policy_dropped_json = ?8, error = ?9,
                                params_json = ?10, parse_json = ?11, gate = ?12, first_id = ?13, id_count = ?14,
                                resolution_json = ?15
                             WHERE id = ?1",
                            params![
                                old,
                                run_id,
                                status.as_str(),
                                confirmed_at,
                                serde_json::to_string(&added)?,
                                serde_json::to_string(&removed)?,
                                serde_json::to_string(&totals)?,
                                policy_json,
                                error,
                                params_json,
                                parse_json,
                                gate,
                                first_id,
                                id_count,
                                resolution
                            ],
                        )?
                    } else {
                        tx.execute(
                            "UPDATE feed_runs SET status = ?2, added_json = ?3, removed_json = ?4,
                                total_json = ?5, policy_dropped_json = ?6, error = ?7, params_json = ?8, parse_json = ?9, gate = ?10,
                                resolution_json = coalesce(?11, resolution_json)
                             WHERE id = ?1",
                            params![
                                old,
                                status.as_str(),
                                serde_json::to_string(&added)?,
                                serde_json::to_string(&removed)?,
                                serde_json::to_string(&totals)?,
                                policy_json,
                                error,
                                params_json,
                                parse_json,
                                gate,
                                resolution
                            ],
                        )?
                    };
                    if n != 1 {
                        // Its row is gone: the run can't be stored.
                        anyhow::bail!("the waiting run {old} is gone");
                    }
                } else {
                    tx.execute(
                        "INSERT INTO feed_runs(id, feed_id, version, updated_at, downloaded_at, confirmed_at, blob, status, added_json,
                            removed_json, total_json, policy_dropped_json, error, kind, params_json, parse_json, gate,
                            first_id, id_count)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                        params![
                            run_id,
                            feed,
                            version,
                            updated_at,
                            downloaded_at,
                            confirmed_at,
                            blob,
                            status.as_str(),
                            serde_json::to_string(&added)?,
                            serde_json::to_string(&removed)?,
                            serde_json::to_string(&totals)?,
                            policy_json,
                            error,
                            kind.as_str(),
                            params_json,
                            parse_json,
                            gate,
                            first_id,
                            id_count
                        ],
                    )?;
                }
                tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [run_id])?;
                tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run_id])?;
                // The import is stored (or rejected): its record goes with the run's commit.
                if let Some((id, sgen)) = import_id {
                    store::delete_import(tx, id, &feed, sgen)?;
                }
                if let Some(old) = supersede
                    && old != run_id
                {
                    tx.execute(
                        "UPDATE feed_runs SET status = 'rejected', gate = 'superseded', error = ?2, resolution_json = ?3
                         WHERE id = ?1 AND status = 'held'",
                        params![
                            old,
                            format!("superseded by run {run_id}"),
                            store::Resolution::new("superseded", "download", run_id, None).json()
                        ],
                    )?;
                }
                if let Some(last) = new_last.as_ref().filter(|_| source_ok) {
                    store::set_last(tx, &feed, Some(last))?;
                }
                if let Some(at) = downloaded_dt.filter(|_| source_ok) {
                    store::set_download(tx, &feed, at, expires)?;
                }
                let _ = expires_floor;
                let held_key = format!("feed_held:{feed}");
                match status {
                    RunStatus::Accepted => {
                        if accepts_version {
                            store::set_held_since(tx, &feed, None)?;
                            alerts.resolve_in(tx, &held_key, Some(&json!({"run": run_id})), &mut ch)?;
                        }
                        // policy_drops (feeds.md §8); an import isn't the feed's set of rules.
                        let (new_counts, samples) = if work_is_import {
                            (BTreeMap::new(), vec![])
                        } else {
                            update_policy_drops(tx, &feed, run_id, &drops)?
                        };
                        if new_counts.values().sum::<u64>() > 0 {
                            let spec = RaiseSpec::new(
                                "feed_rules_dropped",
                                Severity::Warning,
                                format!("feed_rules_dropped:{feed}"),
                                format!("Feed {feed_name}: rules its rule_policy drops"),
                                json!({"run": run_id, "new_by_option": new_counts, "samples": samples}),
                            )
                            .feed(feed.clone());
                            alerts.raise_in(tx, &spec, &mut ch)?;
                        }
                        if is_download_feed && !work_is_import && keeps_redirects && redirects_added > 0 {
                            let spec = RaiseSpec::new(
                                "feed_redirect_added",
                                Severity::Warning,
                                format!("feed_redirect_added:{feed}"),
                                format!("Feed {feed_name} added redirects"),
                                json!({"run": run_id, "added": redirects_added, "samples": redirect_samples}),
                            )
                            .feed(feed.clone());
                            alerts.raise_in(tx, &spec, &mut ch)?;
                        }
                    }
                    RunStatus::EntriesExpired => {}
                    RunStatus::Held | RunStatus::Rejected => {
                        if status == RunStatus::Held {
                            store::set_held_since(tx, &feed, held_since)?;
                        } else if supersede.is_some() || judged_waiting {
                            // The waiting held run is gone with it (superseded, or itself
                            // rejected on confirmation or re-gate): no hold runs any more.
                            store::set_held_since(tx, &feed, None)?;
                        }
                        // What waits, as `FeedStatus.pending_update` says it (#126).
                        let mut details = json!({"run": reported_id, "status": status.as_str(), "gate": gate, "reason": error});
                        match super::pending::read(tx, &feed, &update_gates, is_download_feed) {
                            Ok(pending) => details["pending_update"] = json!(pending),
                            // A damaged download cannot undo an unrelated import's terminal rejection.
                            Err(e) if work_is_import && gate == Some("import_stale") && unreadable_value(&e) => {}
                            Err(e) => return Err(e.into()),
                        }
                        let spec = RaiseSpec::new(
                            "feed_held",
                            Severity::Warning,
                            held_key,
                            format!(
                                "Feed {feed_name}: a run was {} by an update gate",
                                if status == RunStatus::Held { "held" } else { "rejected" }
                            ),
                            details,
                        )
                        .feed(feed.clone());
                        alerts.raise_in(tx, &spec, &mut ch)?;
                    }
                }
                let bundles = if applied { store::bundles_of(tx, &feed)? } else { vec![] };
                // The feed's view, right after the commit and still on the writer, so views are
                // installed in the order their transactions committed: the store's segments as
                // they are now (a merge may have replaced some since the join) and the delta.
                if let (Some(row), Some(p)) = (store_row, publish) {
                    let seg = p.delta.map(|(_, placed, seg)| {
                        swaps.keep([placed]);
                        seg
                    });
                    let reg = reg.clone();
                    swaps.then(move || {
                        let mut segs = reg.view(dir).map(|v| v.segs.clone()).unwrap_or_default();
                        segs.extend(seg);
                        reg.install(row.view(segs));
                    });
                }
                Ok(crate::store::publish::Decision::Publish((ch, bundles, source_ok)))
                })?;
                let (ch, bundles, source_ok) = published.value;
                alerts.committed(&ch);
                // On the writer, right after the commit: the UI's `feed_run` notes follow commit
                // order (`web::events` module docs).
                coalesced.feed_run(event);
                Ok::<_, anyhow::Error>((ch, bundles, source_ok))
            })
            .await;
        let (ch, bundles, source_ok) = match written {
            Ok(w) => w,
            Err(e) => match e.downcast::<StaleAtPublication>() {
                Ok(StaleAtPublication(why)) => {
                    // Rolled back with nothing written, its segment removed: the run's one
                    // outcome is the rejection, stored as a stale import's (its record goes,
                    // freeing the feed's place; the event, alert and metrics say rejected).
                    tracing::info!(feed = %self.feed, run = run.run_id, reason = why,
                        "an import's feed changed while it ran; it is stored rejected, unpublished");
                    run.outcome = Some(Outcome::Rejected {
                        gate: "import_stale",
                        reason: why.to_owned(),
                    });
                    run.stale_import = Some(("import_stale", why.to_owned()));
                    run.import = None;
                    run.blob = None;
                    run.params = IngestParams::of(&run.def);
                    self.run = Some(run);
                    return Box::pin(self.finalize()).await;
                }
                Err(e) => return Err(e),
            },
        };
        self.guard.finished();
        if !applied || !remaining_omitted.is_empty() {
            maybe_wake_omitted_replay_after_ingest(&state, &self.feed, known_readable_omitted.as_deref())
                .await;
        }
        if let Some(v) = state.entries.registry().view(dir).filter(|_| applied) {
            super::maintain::after_publish(&state, &v);
        }
        if source_ok && downloaded_dt.is_some() && !work_is_import {
            state
                .feeds
                .set_floor(&self.feed, super::schedule::expires_floor(downloaded_dt, expires));
        }
        state.alerts.announce(ch);
        if applied && (added.total() > 0 || removed.total() > 0 || work_is_expire) {
            state.feeds.dirty().mark(&bundles, &self.feed);
        }
        tracing::info!(feed = %self.feed, run = event_run, status = status.as_str(), kind = kind.as_str(),
            added = added.total(), removed = removed.total(), "feed run stored");
        super::metrics::run_stored(
            &state,
            &self.feed,
            status,
            &added,
            &removed,
            &totals,
            run.parse.errors,
            work_is_download,
        )
        .await;
        Ok(())
    }

    /// A re-ingest or sweep keeps the source's version and time from the latest applied run.
    async fn reingest_source_version(&mut self, run: &Run) -> Result<(Option<String>, Option<String>)> {
        let feed = self.feed.clone();
        let blob = run.blob.clone();
        self.state
            .db
            .read(move |c| {
                let r = match &blob {
                    Some(_) => store::latest_applied_blob(c, &feed)?,
                    None => store::latest_change(c, &feed)?,
                };
                Ok::<_, anyhow::Error>(r.map(|r| (r.version, r.updated_at)).unwrap_or((None, None)))
            })
            .await
    }
}

/// The cut-off of an expiry sweep per rule type, in microseconds: an `aggregate` entry dropped
/// at or before it has been gone for `expire_after`.
fn expiry_cutoffs(params: &IngestParams, now: Timestamp) -> PerType<Option<i64>> {
    let mut out = [None; 3];
    for t in picket_rules::RuleType::ALL {
        out[type_index(t)] = params
            .expire_after(t)
            .map(|d| crate::util::window_start(now, d).as_microsecond());
    }
    out
}

/// Lets a parser read about [`STEP_BYTES`] more of its file; `Some` when it is done.
pub(super) async fn parse_step(parser: &mut Parser) -> Result<Option<Parsed>> {
    let mut raw_read = 0u64;
    let mut text_read = 0u64;
    while raw_read < STEP_BYTES && text_read < STEP_BYTES {
        match parser.rx.recv().await {
            Some(Msg::Progress { raw, decoded }) => {
                raw_read += raw;
                text_read += decoded;
            }
            Some(Msg::Done(r)) => {
                return (*r).map(Some).map_err(|e| match e {
                    ParseFailed::File(msg) => anyhow::Error::new(Unreadable(msg)),
                    ParseFailed::DigestMismatch(msg) => anyhow::Error::new(DigestMismatchError(msg)),
                    ParseFailed::Other(msg) => anyhow!(msg),
                });
            }
            None => return Err(anyhow!("the parser stopped")),
        }
    }
    Ok(None)
}

/// Records the run's dropped rules in `policy_drops` (keyed on feed and rule): new rows, rows
/// seen again, and rows of rules the feed no longer has (resolved). Returns the new rows' count
/// per option and a few samples.
fn update_policy_drops(
    tx: &rusqlite::Transaction<'_>,
    feed: &str,
    run: i64,
    drops: &[(String, String)],
) -> rusqlite::Result<(BTreeMap<String, u64>, Vec<String>)> {
    let mut new_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut samples = Vec::new();
    {
        let mut known = tx.prepare_cached("SELECT 1 FROM policy_drops WHERE feed_id = ?1 AND raw = ?2")?;
        let mut put = tx.prepare_cached(
            "INSERT INTO policy_drops(feed_id, option, raw, first_run, last_seen_run, status)
             VALUES (?1, ?2, ?3, ?4, ?4, 'open')
             ON CONFLICT(feed_id, raw) DO UPDATE SET option = excluded.option, last_seen_run = excluded.last_seen_run,
                status = 'open', resolved_at = NULL",
        )?;
        for (raw, opt) in drops {
            let is_new = known
                .query_row(params![feed, raw], |_| Ok(()))
                .optional()?
                .is_none();
            if is_new {
                for o in opt.split(',') {
                    *new_counts.entry(o.to_string()).or_insert(0) += 1;
                }
                if samples.len() < SAMPLES {
                    samples.push(crate::util::sanitize_for_message(raw, 300));
                }
            }
            put.execute(params![feed, opt, raw, run])?;
        }
    }
    // A rule that left the feed resolves its row (and ages out from then, storage.md §4).
    tx.execute(
        "UPDATE policy_drops SET status = 'resolved', resolved_at = ?3
         WHERE feed_id = ?1 AND status = 'open' AND last_seen_run < ?2",
        params![feed, run, crate::util::now_ts()],
    )?;
    // At most MAX_DROPS_PER_FEED rows per feed: the oldest resolved ones go first.
    let n: i64 = tx.query_row(
        "SELECT count(*) FROM policy_drops WHERE feed_id = ?1",
        [feed],
        |r| r.get(0),
    )?;
    if n > MAX_DROPS_PER_FEED {
        tx.execute(
            "DELETE FROM policy_drops WHERE id IN (SELECT id FROM policy_drops WHERE feed_id = ?1 AND status = 'resolved'
               ORDER BY coalesce(resolved_at, ''), id LIMIT ?2)",
            params![feed, n - MAX_DROPS_PER_FEED],
        )?;
    }
    Ok((new_counts, samples))
}

impl HeavyJob for IngestJob {
    fn kind(&self) -> &str {
        self.work.kind()
    }

    fn target(&self) -> &str {
        &self.feed
    }

    fn step(&mut self) -> BoxFuture<'_, anyhow::Result<Step>> {
        Box::pin(async move {
            match self.step_inner().await {
                Ok(s) => Ok(s),
                Err(e) => {
                    // The run published nothing: its temporary files go here, and its
                    // registration is forgotten in this same step (if that fails, the guard
                    // tries again when the job is dropped).
                    self.phase = Phase::Done;
                    self.run = None;
                    if let Some(run) = self.guard.run() {
                        match store::forget_run(&self.state.db, run).await {
                            Ok(_) => {
                                tracing::warn!(feed = %self.feed, run, "a feed run failed; it had published nothing");
                                self.guard.forgotten();
                            }
                            Err(u) => tracing::error!(feed = %self.feed, run, error = %format!("{u:#}"),
                                "cannot forget a failed feed run here; it is tried again"),
                        }
                    }
                    Err(e)
                }
            }
        })
    }
}

impl IngestJob {
    async fn finish_parse(&mut self, parsed: Parsed) -> anyhow::Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        run.parse = ParseSummary::from_stats(&parsed.stats);
        run.parse.misp_type = parsed.misp_type;
        run.policy_counts = parsed.counts;
        run.drops = parsed.drops;
        let reg = self.state.entries.registry();
        let import = matches!(self.work, Work::Import { .. });
        let skip_entry_gates = run.manual || import;
        let pushed = parsed.collapse.pushed();
        let ug = &run.params.update_gates;
        // Only stream Collapse -> Join when the pre-join gates (parse_errors, min_entries,
        // max_entries) are provably satisfied before dedup:
        // - deduped <= pushed, so max_entries passes iff pushed <= max;
        // - deduped >= 1 iff pushed >= 1, so min_entries <= 1 passes iff pushed >= min;
        //   for min_entries > 1, duplicates could collapse below min, so materialize first.
        let entry_gates_provably_pass = skip_entry_gates
            || (ug
                .min_entries
                .is_none_or(|min| min == 0 || (min == 1 && pushed >= 1))
                && ug.max_entries.is_none_or(|max| pushed <= max));
        let existing_head_bytes: u64 = reg
            .live(&self.feed)
            .map_or(0, |v| v.segs.iter().map(|s| s.meta().bytes).sum());
        let needs_held_diff = matches!(self.work, Work::Download(_)) && run.held.is_some();
        let can_stream = !parsed.collapse.has_dates()
            && run.stale_import.is_none()
            && !needs_held_diff
            && !reg.is_damaged(run.dir)
            && run.parse.error_ratio() <= ug.max_parse_error_ratio
            && entry_gates_provably_pass
            && parsed.collapse.should_stream_for_head(existing_head_bytes);
        let next = if can_stream {
            match parsed.collapse.try_into_stream() {
                Ok(stream) => {
                    run.streamed = true;
                    self.start_join(&mut run, Some(stream)).await
                }
                Err(collapse) => Ok(Phase::Collapse(collapse)),
            }
        } else {
            Ok(Phase::Collapse(Box::new(parsed.collapse)))
        };
        self.run = Some(run);
        next
    }

    async fn step_inner(&mut self) -> anyhow::Result<Step> {
        match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Setup => {
                if !self.setup().await? {
                    self.guard.finished();
                    return Ok(Step::Done);
                }
                let run = self.run.as_ref().context("no run")?;
                self.phase = match &run.blob {
                    Some(b) => Phase::Parse(self.parser(b, run)),
                    None => Phase::Gates,
                };
                Ok(Step::More)
            }
            Phase::Parse(mut p) => {
                match parse_step(&mut p).await? {
                    None => self.phase = Phase::Parse(p),
                    Some(parsed) => self.phase = self.finish_parse(parsed).await?,
                }
                Ok(Step::More)
            }
            Phase::Collapse(c) => {
                let (c, set) = off(c, |c| c.step(ENTRIES_PER_STEP)).await?;
                match set? {
                    None => self.phase = Phase::Collapse(c),
                    Some(set) => {
                        self.run.as_mut().context("no run")?.staged = Some(set);
                        self.phase = Phase::Gates;
                    }
                }
                Ok(Step::More)
            }
            Phase::Gates => {
                self.phase = self.gates().await?;
                Ok(Step::More)
            }
            Phase::Join(j) => {
                let (j, joined) = off(j, |j| j.step(ENTRIES_PER_STEP)).await?;
                // The join reads every block of the feed's files, so it is the first to meet a
                // lost or damaged one: the store is marked for its rebuild (0060 §5) and this
                // run fails, instead of every run failing until the scrub comes by.
                self.phase = match joined.map_err(|e| self.store_failed(e))? {
                    None => Phase::Join(j),
                    Some(joined) => self.joined(joined).await?,
                };
                Ok(Step::More)
            }
            Phase::ParseHeld(mut p) => {
                // Only its entries count: its parse summary and drops are the held run's own.
                self.phase = match parse_step(&mut p).await {
                    Ok(None) => Phase::ParseHeld(p),
                    Ok(Some(parsed)) => Phase::CollapseHeld(Box::new(parsed.collapse)),
                    Err(e) => {
                        tracing::warn!(feed = %self.feed, error = %format!("{e:#}"),
                            "held blob comparison failed; the candidate starts a fresh hold");
                        self.after_held_comparison(None).await?
                    }
                };
                Ok(Step::More)
            }
            Phase::CollapseHeld(c) => {
                let (c, set) = off(c, |c| c.step(ENTRIES_PER_STEP)).await?;
                self.phase = match set? {
                    None => Phase::CollapseHeld(c),
                    Some(held) => self.start_diff(held)?,
                };
                Ok(Step::More)
            }
            Phase::DiffHeld(d) => {
                let (d, done) = off(d, |d| d.step(ENTRIES_PER_STEP)).await?;
                self.phase = if done? {
                    let ch = Changes {
                        added: counts_of(d.added),
                        removed: counts_of(d.removed),
                    };
                    self.after_held_comparison(Some(ch)).await?
                } else {
                    Phase::DiffHeld(d)
                };
                Ok(Step::More)
            }
            Phase::Write(w) => {
                let (w, meta) = off(w, |w| w.writer.step(ENTRIES_PER_STEP)).await?;
                match meta? {
                    None => self.phase = Phase::Write(w),
                    Some(meta) => {
                        self.place(*w, meta).await?;
                        self.phase = Phase::Finalize;
                    }
                }
                Ok(Step::More)
            }
            Phase::Finalize => {
                self.finalize().await?;
                Ok(Step::Done)
            }
            Phase::Done => Ok(Step::Done),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;
    use crate::config::model::{FeedFormat, Modes, RulePolicy, UpdateGates};
    use crate::store::fs::RealFs;

    fn misp_params() -> IngestParams {
        IngestParams {
            strict_hostnames: false,
            mixed_hostname_policies: false,
            mixed_format_settings: false,
            replay_from: None,
            omitted_replays: std::collections::BTreeSet::new(),
            format: FeedFormat::MispWarninglist,
            domains_as: None,
            modes: Modes::default(),
            rule_policy: RulePolicy::default().resolved(true),
            update_gates: UpdateGates::default(),
        }
    }

    fn plain_params() -> IngestParams {
        IngestParams {
            format: FeedFormat::Plain,
            ..misp_params()
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    fn write_plain_blob(dir: &std::path::Path, id: &str, bytes: &[u8]) {
        let p = crate::blobs::path(dir, id).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn open_file(
        dir: &std::path::Path,
        id: &str,
        pass: PassMeter,
    ) -> std::io::Result<crate::blobs::Text<RawMeter<std::fs::File>>> {
        crate::blobs::open_text_with(dir, id, |f| pass.wrap(f))
    }

    fn run_parse_counting<R, O>(
        open_blob: O,
        params: &IngestParams,
    ) -> (std::result::Result<Parsed, ParseFailed>, u64)
    where
        R: std::io::Read,
        O: FnMut(PassMeter) -> std::io::Result<crate::blobs::Text<RawMeter<R>>>,
    {
        let stage_dir = tempfile::tempdir().unwrap();
        let fs: FsRef = Arc::new(RealFs);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Msg>(64);
        // Drain progress messages on a background thread and sum reported progress bytes.
        let drainer = std::thread::spawn(move || {
            let mut raw_total = 0u64;
            let mut decoded_total = 0u64;
            while let Some(msg) = rx.blocking_recv() {
                if let Msg::Progress { raw, decoded } = msg {
                    raw_total += raw;
                    decoded_total += decoded;
                }
            }
            raw_total.max(decoded_total)
        });
        let res = parse_with_open(&fs, stage_dir.path(), open_blob, params, Timestamp::now(), &tx);
        drop(tx);
        let reported = drainer.join().unwrap();
        (res, reported)
    }

    fn run_parse<R, O>(open_blob: O, params: &IngestParams) -> std::result::Result<Parsed, ParseFailed>
    where
        R: std::io::Read,
        O: FnMut(PassMeter) -> std::io::Result<crate::blobs::Text<RawMeter<R>>>,
    {
        run_parse_counting(open_blob, params).0
    }

    enum ReadAction {
        Chunk(Vec<u8>),
        Interrupted,
        PauseThenChunk {
            entered: std::sync::mpsc::Sender<()>,
            resume: std::sync::mpsc::Receiver<()>,
            bytes: Vec<u8>,
        },
        PauseThenInterrupted {
            entered: std::sync::mpsc::Sender<()>,
            resume: std::sync::mpsc::Receiver<()>,
        },
    }

    struct ScriptedReader {
        actions: VecDeque<ReadAction>,
        reads: Arc<AtomicUsize>,
    }

    impl std::io::Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            match self.actions.pop_front() {
                None => Ok(0),
                Some(ReadAction::Interrupted) => Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "injected EINTR",
                )),
                Some(ReadAction::PauseThenInterrupted { entered, resume }) => {
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "injected EINTR after cancel",
                    ))
                }
                Some(ReadAction::Chunk(bytes)) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    if n < bytes.len() {
                        self.actions.push_front(ReadAction::Chunk(bytes[n..].to_vec()));
                    }
                    Ok(n)
                }
                Some(ReadAction::PauseThenChunk {
                    entered,
                    resume,
                    bytes,
                }) => {
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    if n < bytes.len() {
                        self.actions.push_front(ReadAction::Chunk(bytes[n..].to_vec()));
                    }
                    Ok(n)
                }
            }
        }
    }

    /// Streams an optional prefix member, `empty_members` concatenated empty gzip members, and an
    /// optional suffix member without materializing a multi-megabyte buffer in memory.
    struct EmptyMembersReader {
        prefix: Vec<u8>,
        prefix_off: usize,
        empty_member: Vec<u8>,
        empty_left: usize,
        empty_off: usize,
        suffix: Vec<u8>,
        suffix_off: usize,
        bytes_emitted: Arc<AtomicU64>,
    }

    impl EmptyMembersReader {
        fn new(
            prefix: Vec<u8>,
            empty_members: usize,
            suffix: Vec<u8>,
            bytes_emitted: Arc<AtomicU64>,
        ) -> Self {
            Self {
                prefix,
                prefix_off: 0,
                empty_member: gzip(b""),
                empty_left: empty_members,
                empty_off: 0,
                suffix,
                suffix_off: 0,
                bytes_emitted,
            }
        }
    }

    impl std::io::Read for EmptyMembersReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.prefix_off < self.prefix.len() {
                let n = (self.prefix.len() - self.prefix_off).min(buf.len());
                buf[..n].copy_from_slice(&self.prefix[self.prefix_off..self.prefix_off + n]);
                self.prefix_off += n;
                self.bytes_emitted.fetch_add(n as u64, Ordering::SeqCst);
                return Ok(n);
            }
            if self.empty_left > 0 {
                let mut written = 0usize;
                while written < buf.len() && self.empty_left > 0 {
                    let rem = self.empty_member.len() - self.empty_off;
                    let take = rem.min(buf.len() - written);
                    buf[written..written + take]
                        .copy_from_slice(&self.empty_member[self.empty_off..self.empty_off + take]);
                    written += take;
                    self.empty_off += take;
                    if self.empty_off == self.empty_member.len() {
                        self.empty_off = 0;
                        self.empty_left -= 1;
                    }
                }
                self.bytes_emitted.fetch_add(written as u64, Ordering::SeqCst);
                return Ok(written);
            }
            if self.suffix_off < self.suffix.len() {
                let n = (self.suffix.len() - self.suffix_off).min(buf.len());
                buf[..n].copy_from_slice(&self.suffix[self.suffix_off..self.suffix_off + n]);
                self.suffix_off += n;
                self.bytes_emitted.fetch_add(n as u64, Ordering::SeqCst);
                return Ok(n);
            }
            Ok(0)
        }
    }

    #[test]
    fn parse_verifies_same_opened_stream_on_early_misp_exit_without_reopening() {
        let genuine_dir = tempfile::tempdir().unwrap();
        let tampered_dir = tempfile::tempdir().unwrap();
        let genuine = br#"{"name":"m","type":"hostname","list":["good.example"]}"#;
        let id = picket_api::ids::object_id(genuine);
        write_plain_blob(genuine_dir.path(), &id, genuine);
        // Tampered invalid JSON causes `parse_misp` pass 1 to exit before EOF.
        write_plain_blob(tampered_dir.path(), &id, b"{not valid json");

        let mut calls = 0usize;
        let res = run_parse(
            |pass| {
                calls += 1;
                if calls == 1 {
                    open_file(tampered_dir.path(), &id, pass)
                } else {
                    // A second open would observe genuine bytes: must never be used to verify pass 1.
                    open_file(genuine_dir.path(), &id, pass)
                }
            },
            &misp_params(),
        );
        assert!(
            matches!(res, Err(ParseFailed::DigestMismatch(_))),
            "expected DigestMismatch from pass 1's own opened stream, got {:?}",
            res.err()
        );
        assert_eq!(calls, 1, "early-exit verification must not reopen the path");
    }

    #[test]
    fn parse_accepts_verified_malformed_misp_json_for_gate_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let bad_json = b"{not valid json";
        let id = picket_api::ids::object_id(bad_json);
        write_plain_blob(dir.path(), &id, bad_json);

        let parsed = run_parse(|pass| open_file(dir.path(), &id, pass), &misp_params())
            .expect("genuine malformed JSON matching its BLAKE3 must reach the parse gate");
        assert_eq!(parsed.stats.errors, 1);
        assert_eq!(parsed.misp_type, None);
    }

    #[test]
    fn parse_propagates_misp_metadata_pass_open_and_digest_failures() {
        let genuine_dir = tempfile::tempdir().unwrap();
        let tampered_dir = tempfile::tempdir().unwrap();
        let genuine = br#"{"name":"m","type":"hostname","list":["good.example"],"picket_first_seen":{"good.example":"2026-01-01T00:00:00Z"}}"#;
        let id = picket_api::ids::object_id(genuine);
        write_plain_blob(genuine_dir.path(), &id, genuine);
        write_plain_blob(tampered_dir.path(), &id, b"{corrupt json");

        // Happy path: all 4 passes (parse pass 1 & 2, list_type, first_seen) verify and keep metadata.
        let mut ok_calls = 0usize;
        let parsed = run_parse(
            |pass| {
                ok_calls += 1;
                open_file(genuine_dir.path(), &id, pass)
            },
            &misp_params(),
        )
        .expect("genuine MISP file parses with metadata");
        assert_eq!(ok_calls, 4);
        assert_eq!(parsed.misp_type.as_deref(), Some("hostname"));
        assert!(parsed.collapse.has_dates());

        // Pass 3 (`list_type`) open failure propagates rather than yielding `misp_type: None`.
        let mut calls = 0usize;
        let res = run_parse(
            |pass| {
                calls += 1;
                if calls == 3 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "metadata open denied",
                    ))
                } else {
                    open_file(genuine_dir.path(), &id, pass)
                }
            },
            &misp_params(),
        );
        assert!(matches!(res, Err(ParseFailed::Other(_))));
        assert_eq!(calls, 3);

        // Pass 3 (`list_type`) early-exit tampered stream fails with DigestMismatch without reopening.
        let mut calls = 0usize;
        let res = run_parse(
            |pass| {
                calls += 1;
                if calls == 3 {
                    open_file(tampered_dir.path(), &id, pass)
                } else {
                    open_file(genuine_dir.path(), &id, pass)
                }
            },
            &misp_params(),
        );
        assert!(matches!(res, Err(ParseFailed::DigestMismatch(_))));
        assert_eq!(calls, 3);

        // Pass 4 (`first_seen`) open failure propagates rather than dropping dates.
        let mut calls = 0usize;
        let res = run_parse(
            |pass| {
                calls += 1;
                if calls == 4 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "dates open denied",
                    ))
                } else {
                    open_file(genuine_dir.path(), &id, pass)
                }
            },
            &misp_params(),
        );
        assert!(matches!(res, Err(ParseFailed::Other(_))));
        assert_eq!(calls, 4);

        // Pass 4 (`first_seen`) early-exit tampered stream fails with DigestMismatch without reopening.
        let mut calls = 0usize;
        let res = run_parse(
            |pass| {
                calls += 1;
                if calls == 4 {
                    open_file(tampered_dir.path(), &id, pass)
                } else {
                    open_file(genuine_dir.path(), &id, pass)
                }
            },
            &misp_params(),
        );
        assert!(matches!(res, Err(ParseFailed::DigestMismatch(_))));
        assert_eq!(calls, 4);
    }

    #[test]
    fn parse_early_stop_drain_stops_immediately_on_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let genuine = br#"{"name":"m","type":"hostname","list":["good.example"]}"#;
        let id = picket_api::ids::object_id(genuine);
        let mut large_bad = b"{not valid json".to_vec();
        large_bad.resize(2 * 1024 * 1024, b' ');
        write_plain_blob(dir.path(), &id, &large_bad);

        let stage_dir = tempfile::tempdir().unwrap();
        let fs: FsRef = Arc::new(RealFs);
        let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(1);
        // Already cancelled before parsing begins: opener aborts immediately without opening.
        drop(rx);
        let mut calls = 0usize;
        let res = parse_with_open(
            &fs,
            stage_dir.path(),
            |pass| {
                calls += 1;
                open_file(dir.path(), &id, pass)
            },
            &misp_params(),
            Timestamp::now(),
            &tx,
        );
        assert!(matches!(res, Err(ParseFailed::Other(ref m)) if m.contains("the ingest stopped")));
        assert_eq!(calls, 0, "already-cancelled parse must not open the blob");
    }

    #[test]
    fn parse_tracks_exact_progress_for_plain_gzip_and_concatenated_empty_members() {
        // 1. Plain file (> PROGRESS_BYTES): exact byte accounting, zero double-counting.
        let plain_text = "a.example\n".repeat(35_000);
        let plain_id = picket_api::ids::object_id(plain_text.as_bytes());
        let (res, reported) = run_parse_counting(
            |pass| {
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(std::io::Cursor::new(plain_text.as_bytes().to_vec())),
                    false,
                    &plain_id,
                ))
            },
            &plain_params(),
        );
        let parsed = res.expect("plain file parses cleanly");
        assert_eq!(parsed.collapse.pushed(), 35_000);
        assert_eq!(
            reported,
            plain_text.len() as u64,
            "plain file must report exact length without double-counting raw and decoded bytes"
        );

        // 2. High-compression gzip (decoded > raw): reports decoded total.
        let gz_bytes = gzip(plain_text.as_bytes());
        assert!(gz_bytes.len() < plain_text.len() / 10);
        let (res, reported) = run_parse_counting(
            |pass| {
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(std::io::Cursor::new(gz_bytes.clone())),
                    true,
                    &plain_id,
                ))
            },
            &plain_params(),
        );
        res.expect("high-compression gzip parses cleanly");
        assert_eq!(reported, plain_text.len() as u64);

        // 3. Ordinary small concatenated payload + empty gzip members (raw > decoded), uninterrupted.
        let small_text = b"first.example\nsecond.example\n";
        let small_id = picket_api::ids::object_id(small_text);
        let mut concat = gzip(b"first.example\n");
        for _ in 0..8 {
            concat.extend_from_slice(&gzip(b""));
        }
        concat.extend_from_slice(&gzip(b"second.example\n"));
        assert!(concat.len() > small_text.len());
        let mut open_calls = 0usize;
        let (res, reported) = run_parse_counting(
            |pass| {
                open_calls += 1;
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(std::io::Cursor::new(concat.clone())),
                    true,
                    &small_id,
                ))
            },
            &plain_params(),
        );
        let parsed = res.expect("concatenated empty-member gzip parses cleanly");
        assert_eq!(open_calls, 1);
        assert_eq!(parsed.collapse.pushed(), 2);
        assert_eq!(reported, concat.len() as u64);

        // 4. Uninterrupted malformed MISP JSON + empty gzip members: early-exit `Progress::drop`
        //    drains and verifies every pass cleanly with exact raw-byte accounting.
        let bad_json = b"{not valid json";
        let bad_id = picket_api::ids::object_id(bad_json);
        let mut misp_concat = gzip(bad_json);
        for _ in 0..8 {
            misp_concat.extend_from_slice(&gzip(b""));
        }
        assert!(misp_concat.len() > bad_json.len());
        let mut misp_calls = 0usize;
        let (res, reported) = run_parse_counting(
            |pass| {
                misp_calls += 1;
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(std::io::Cursor::new(misp_concat.clone())),
                    true,
                    &bad_id,
                ))
            },
            &misp_params(),
        );
        let parsed = res.expect("uninterrupted malformed MISP stream with empty members verifies");
        assert_eq!(parsed.stats.errors, 1);
        assert_eq!(parsed.misp_type, None);
        // 3 passes: parse_misp (exits early on syntax error), list_type, first_seen.
        assert_eq!(misp_calls, 3);
        assert_eq!(reported, (misp_concat.len() * 3) as u64);
    }

    #[test]
    fn parse_cancels_during_active_drain_of_concatenated_empty_gzip_members() {
        let bad_json = b"{not valid json";
        let bad_id = picket_api::ids::object_id(bad_json);
        let member1 = gzip(bad_json);
        let empty = gzip(b"");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let reads = Arc::new(AtomicUsize::new(0));
        let open_calls = Arc::new(AtomicUsize::new(0));

        let stage_dir = tempfile::tempdir().unwrap();
        let stage_path = stage_dir.path().to_path_buf();
        let fs: FsRef = Arc::new(RealFs);
        let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(8);

        let reads_w = reads.clone();
        let opens_w = open_calls.clone();
        let mut actions_opt = Some(VecDeque::from([
            ReadAction::Chunk(member1),
            // Member 2 is only read once `parse_misp` exits early and `Progress::drop` begins
            // draining the same opened stream.
            ReadAction::PauseThenChunk {
                entered: entered_tx,
                resume: resume_rx,
                bytes: empty.clone(),
            },
            ReadAction::Chunk(empty.clone()),
            ReadAction::Chunk(empty.clone()),
            ReadAction::Chunk(empty),
        ]));

        let worker = std::thread::spawn(move || {
            parse_with_open(
                &fs,
                &stage_path,
                |pass| {
                    opens_w.fetch_add(1, Ordering::SeqCst);
                    let actions = actions_opt.take().expect("must not reopen during drain");
                    Ok(crate::blobs::Text::from_reader(
                        pass.wrap(ScriptedReader {
                            actions,
                            reads: reads_w.clone(),
                        }),
                        true,
                        &bad_id,
                    ))
                },
                &misp_params(),
                Timestamp::now(),
                &tx,
            )
        });

        // Wait until the worker has exited `parse_misp` and entered active `Progress::drop` drain.
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker must enter active drain on Member 2");

        // Cancel mid-drain by dropping the receiver, then unblock Member 2's read.
        drop(rx);
        resume_tx.send(()).unwrap();

        let res = worker.join().unwrap();
        assert!(
            matches!(res, Err(ParseFailed::Other(ref m)) if m.contains("the ingest stopped")),
            "expected cancellation error during active drain, got {:?}",
            res.err()
        );
        assert_eq!(open_calls.load(Ordering::SeqCst), 1, "must not reopen");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "remaining empty gzip members must not be read after mid-drain cancellation"
        );
    }

    #[tokio::test]
    async fn a_step_can_finish_with_both_raw_and_decoded_progress_under_budget() {
        let dir = tempfile::tempdir().unwrap();
        let fs: FsRef = Arc::new(RealFs);
        let parsed = Parsed {
            collapse: Stage::new(&fs, dir.path()).finish().unwrap(),
            stats: Default::default(),
            counts: PolicyCounts::new(),
            drops: Vec::new(),
            misp_type: None,
            verified_size: None,
        };
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let bytes = 5 * STEP_BYTES / 8;
        tx.send(Msg::Progress {
            raw: bytes,
            decoded: bytes,
        })
        .await
        .unwrap();
        tx.send(Msg::Done(Box::new(Ok(parsed)))).await.unwrap();
        assert!(parse_step(&mut Parser { rx }).await.unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn compressed_input_gets_a_fresh_budget_after_decoding_a_large_prefix() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let worker = std::thread::spawn(move || {
            let mut meter = ProgressMeter::default();
            let audit = std::cell::RefCell::new(ReadAudit::default());
            for _ in 0..(2 * STEP_BYTES / PROGRESS_BYTES) {
                meter.decoded += PROGRESS_BYTES;
                meter.report(&tx, &audit, false).unwrap();
            }
            for _ in 0..(STEP_BYTES / PROGRESS_BYTES) {
                meter.raw += PROGRESS_BYTES;
                meter.report(&tx, &audit, false).unwrap();
            }
        });
        let mut parser = Parser { rx };
        for _ in 0..3 {
            assert!(parse_step(&mut parser).await.unwrap().is_none());
        }
        worker.join().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn parse_preempts_heavy_lane_on_empty_gzip_members_and_cancels_cleanly() {
        // Part A: Heavy-lane preemption during an active `Progress::drop` drain of empty members.
        let bad_json = b"{not valid json";
        let bad_id = picket_api::ids::object_id(bad_json);
        let emitted = Arc::new(AtomicU64::new(0));
        let opens = Arc::new(AtomicUsize::new(0));
        let stage_dir = tempfile::tempdir().unwrap();
        let stage_path = stage_dir.path().to_path_buf();
        let fs: FsRef = Arc::new(RealFs);
        let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(8);

        let emitted_w = emitted.clone();
        let opens_w = opens.clone();
        // ~6 MiB of compressed empty members (0 decoded bytes) using ~20 bytes of memory.
        let total_members = 320_000usize;
        let worker = std::thread::spawn(move || {
            let r = parse_with_open(
                &fs,
                &stage_path,
                |pass| {
                    opens_w.fetch_add(1, Ordering::SeqCst);
                    Ok(crate::blobs::Text::from_reader(
                        pass.wrap(EmptyMembersReader::new(
                            gzip(bad_json),
                            total_members,
                            Vec::new(),
                            emitted_w.clone(),
                        )),
                        true,
                        &bad_id,
                    ))
                },
                &misp_params(),
                Timestamp::now(),
                &tx,
            );
            match tx.blocking_send(Msg::Done(Box::new(r))) {
                Err(tokio::sync::mpsc::error::SendError(Msg::Done(res))) => *res,
                Ok(()) => panic!("receiver was dropped before completion"),
                Err(_) => unreachable!(),
            }
        });

        let mut parser = Parser { rx };
        let step = parse_step(&mut parser)
            .await
            .expect("first parse step must yield rather than error");
        assert!(
            step.is_none(),
            "parse_step must preempt after STEP_BYTES of empty gzip members even with zero decoded output"
        );

        // Cancel while paused between steps; worker must exit cleanly without reading the rest.
        drop(parser);
        let res = worker.join().unwrap();
        assert!(matches!(res, Err(ParseFailed::Other(ref m)) if m.contains("the ingest stopped")));
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        let read_bytes = emitted.load(Ordering::SeqCst);
        assert!(
            read_bytes >= STEP_BYTES,
            "expected at least STEP_BYTES read before preemption, got {read_bytes}"
        );
        assert!(
            read_bytes < (total_members as u64) * 20,
            "cancellation must stop before reading the whole empty-member stream (read {read_bytes})"
        );

        // Part B: Heavy-lane preemption during normal parsing of leading empty gzip members.
        let payload = b"ok.example\n";
        let payload_id = picket_api::ids::object_id(payload);
        let emitted_b = Arc::new(AtomicU64::new(0));
        let stage_dir_b = tempfile::tempdir().unwrap();
        let stage_path_b = stage_dir_b.path().to_path_buf();
        let fs_b: FsRef = Arc::new(RealFs);
        let (tx_b, rx_b) = tokio::sync::mpsc::channel::<Msg>(8);
        let emitted_bw = emitted_b.clone();
        let worker_b = std::thread::spawn(move || {
            let r = parse_with_open(
                &fs_b,
                &stage_path_b,
                |pass| {
                    Ok(crate::blobs::Text::from_reader(
                        pass.wrap(EmptyMembersReader::new(
                            Vec::new(),
                            total_members,
                            gzip(payload),
                            emitted_bw.clone(),
                        )),
                        true,
                        &payload_id,
                    ))
                },
                &plain_params(),
                Timestamp::now(),
                &tx_b,
            );
            match tx_b.blocking_send(Msg::Done(Box::new(r))) {
                Err(tokio::sync::mpsc::error::SendError(Msg::Done(res))) => *res,
                Ok(()) => panic!("receiver was dropped before completion"),
                Err(_) => unreachable!(),
            }
        });

        let mut parser_b = Parser { rx: rx_b };
        assert!(parse_step(&mut parser_b).await.unwrap().is_none());
        drop(parser_b);
        let res_b = worker_b.join().unwrap();
        assert!(matches!(res_b, Err(ParseFailed::Other(ref m)) if m.contains("the ingest stopped")));
        assert!(emitted_b.load(Ordering::SeqCst) < (total_members as u64) * 20);
    }

    #[test]
    fn parse_retries_interrupted_reads_mid_parse_and_mid_drain() {
        // 1. Mid-parse `Interrupted` on a retried gzip read succeeds with exact accounting.
        let text = b"first.example\nsecond.example\n";
        let id = picket_api::ids::object_id(text);
        let m1 = gzip(b"first.example\n");
        let m2 = gzip(b"second.example\n");
        let raw_len = (m1.len() + m2.len()) as u64;
        let reads = Arc::new(AtomicUsize::new(0));
        let (res, reported) = run_parse_counting(
            |pass| {
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(ScriptedReader {
                        actions: VecDeque::from([
                            ReadAction::Interrupted,
                            ReadAction::Chunk(m1.clone()),
                            ReadAction::Interrupted,
                            ReadAction::Chunk(m2.clone()),
                        ]),
                        reads: reads.clone(),
                    }),
                    true,
                    &id,
                ))
            },
            &plain_params(),
        );
        let parsed = res.expect("Interrupted mid-parse must be retried cleanly");
        assert_eq!(parsed.collapse.pushed(), 2);
        assert_eq!(reported, raw_len.max(text.len() as u64));
        assert!(reads.load(Ordering::SeqCst) >= 4);

        // 2. Mid-drain `Interrupted` on a genuine malformed MISP gzip stream verifies cleanly.
        let bad_json = b"{not valid json";
        let bad_id = picket_api::ids::object_id(bad_json);
        let bad_m1 = gzip(bad_json);
        let empty = gzip(b"");
        let (res, reported) = run_parse_counting(
            |pass| {
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(ScriptedReader {
                        actions: VecDeque::from([
                            ReadAction::Chunk(bad_m1.clone()),
                            ReadAction::Interrupted,
                            ReadAction::Chunk(empty.clone()),
                            ReadAction::Interrupted,
                            ReadAction::Chunk(empty.clone()),
                        ]),
                        reads: Arc::new(AtomicUsize::new(0)),
                    }),
                    true,
                    &bad_id,
                ))
            },
            &misp_params(),
        );
        let parsed = res.expect("Interrupted mid-drain must retry and verify genuine digest");
        assert_eq!(parsed.stats.errors, 1);
        assert_eq!(reported, ((bad_m1.len() + 2 * empty.len()) * 3) as u64);

        // 3. Mid-drain `Interrupted` on a tampered malformed MISP stream still fails with DigestMismatch.
        let wrong_id = picket_api::ids::object_id(b"something else");
        let mut opens = 0usize;
        let res = run_parse(
            |pass| {
                opens += 1;
                Ok(crate::blobs::Text::from_reader(
                    pass.wrap(ScriptedReader {
                        actions: VecDeque::from([
                            ReadAction::Chunk(bad_m1.clone()),
                            ReadAction::Interrupted,
                            ReadAction::Chunk(empty.clone()),
                        ]),
                        reads: Arc::new(AtomicUsize::new(0)),
                    }),
                    true,
                    &wrong_id,
                ))
            },
            &misp_params(),
        );
        assert!(
            matches!(res, Err(ParseFailed::DigestMismatch(_))),
            "expected DigestMismatch after retried mid-drain Interrupted, got {:?}",
            res.err()
        );
        assert_eq!(opens, 1);

        // 4. Cancellation arriving on an `Interrupted` retry stops before issuing another read.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let reads_cancel = Arc::new(AtomicUsize::new(0));
        let stage_dir = tempfile::tempdir().unwrap();
        let stage_path = stage_dir.path().to_path_buf();
        let fs: FsRef = Arc::new(RealFs);
        let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(8);
        let reads_cw = reads_cancel.clone();
        let bad_m1_c = bad_m1.clone();
        let empty_c = empty.clone();
        let bad_id_c = bad_id.clone();
        let mut actions_opt = Some(VecDeque::from([
            ReadAction::Chunk(bad_m1_c),
            ReadAction::PauseThenInterrupted {
                entered: entered_tx,
                resume: resume_rx,
            },
            ReadAction::Chunk(empty_c),
        ]));
        let worker = std::thread::spawn(move || {
            parse_with_open(
                &fs,
                &stage_path,
                |pass| {
                    let actions = actions_opt.take().unwrap();
                    Ok(crate::blobs::Text::from_reader(
                        pass.wrap(ScriptedReader {
                            actions,
                            reads: reads_cw.clone(),
                        }),
                        true,
                        &bad_id_c,
                    ))
                },
                &misp_params(),
                Timestamp::now(),
                &tx,
            )
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        drop(rx);
        resume_tx.send(()).unwrap();
        let res = worker.join().unwrap();
        assert!(matches!(res, Err(ParseFailed::Other(ref m)) if m.contains("the ingest stopped")));
        assert_eq!(
            reads_cancel.load(Ordering::SeqCst),
            2,
            "retrying Interrupted must recheck cancellation before reading again"
        );
    }

    #[tokio::test]
    async fn parse_distinguishes_invalid_gzip_unreadable_from_digest_mismatch() {
        let genuine = b"good.example\n";
        let genuine_id = picket_api::ids::object_id(genuine);
        let valid_gz = gzip(genuine);

        // Corrupt gzip header, corrupt deflate/CRC, truncated gzip, and trailing non-gzip garbage
        // all map to `ParseFailed::File` -> `ingest::Unreadable` per decision 0060 §5.
        let mut corrupt_body = valid_gz.clone();
        let last = corrupt_body.len() - 1;
        corrupt_body[last] ^= 0xff;
        let truncated = valid_gz[..valid_gz.len() - 4].to_vec();
        let mut trailing_garbage = valid_gz.clone();
        trailing_garbage.extend_from_slice(b"trailing-non-gzip");

        for (label, bytes) in [
            ("corrupt header", b"not-a-gzip-stream".to_vec()),
            ("corrupt trailer/CRC", corrupt_body),
            ("truncated gzip", truncated),
            ("trailing non-gzip garbage", trailing_garbage),
        ] {
            let res = run_parse(
                |pass| {
                    Ok(crate::blobs::Text::from_reader(
                        pass.wrap(std::io::Cursor::new(bytes.clone())),
                        true,
                        &genuine_id,
                    ))
                },
                &plain_params(),
            );
            assert!(
                matches!(res, Err(ParseFailed::File(_))),
                "{label}: expected ParseFailed::File (Unreadable), got {:?}",
                res.err()
            );

            // Confirm `parse_step` wraps `ParseFailed::File` as `ingest::Unreadable`.
            let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(2);
            tx.send(Msg::Done(Box::new(res))).await.unwrap();
            let mut parser = Parser { rx };
            let err = parse_step(&mut parser).await.err().unwrap();
            assert!(
                err.downcast_ref::<Unreadable>().is_some(),
                "{label}: parse_step must surface Unreadable"
            );
        }

        // Valid gzip (single or concatenated members) whose decoded bytes mismatch the expected
        // BLAKE3 maps to `ParseFailed::DigestMismatch` and is NEVER `Unreadable`.
        let mut multi_tampered = valid_gz;
        multi_tampered.extend_from_slice(&gzip(b"extra.example\n"));
        for (label, bytes) in [
            ("tampered single member", gzip(b"evil.example\n")),
            ("appended valid gzip member", multi_tampered),
        ] {
            let res = run_parse(
                |pass| {
                    Ok(crate::blobs::Text::from_reader(
                        pass.wrap(std::io::Cursor::new(bytes.clone())),
                        true,
                        &genuine_id,
                    ))
                },
                &plain_params(),
            );
            assert!(
                matches!(res, Err(ParseFailed::DigestMismatch(_))),
                "{label}: expected ParseFailed::DigestMismatch, got {:?}",
                res.err()
            );

            let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(2);
            tx.send(Msg::Done(Box::new(res))).await.unwrap();
            let mut parser = Parser { rx };
            let err = parse_step(&mut parser).await.err().unwrap();
            assert!(
                err.downcast_ref::<Unreadable>().is_none(),
                "{label}: digest mismatch must NOT be treated as Unreadable"
            );
        }
    }
}
