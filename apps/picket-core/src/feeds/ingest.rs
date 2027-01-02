//! Ingest (feeds.md §3 step 4, §2, §5, §8; docs/decisions/0003-feed-storage.md, A feed run): a
//! heavy-lane job per run: P1, or P0 for a manual list's saved file that isn't large.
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
//!    parameters, and compared with this run's staged entries; a held blob that cannot be read
//!    or fails its hash check gives no comparison, and this run holds afresh in its place). A
//!    confirmation skips only the change-ratio gate, the one confirmation is for; the
//!    parse-error and entry-count gates judge it again with the current parameters. A run that is held or rejected ends here: it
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
//! **Parser replays** ([`Work::Replay`], [`super::replay`]) read the latest applied file again after
//! core's parser changed, whatever its source serves. The run takes the source run's version and
//! times, so nothing looks newer than it is, and is judged by the parse-error, entry-count and
//! drop gates, never by the change ratio: a parser that writes every rule with other flags
//! changes them all. One that is refused or fails is stored as a rejected run of its own kind
//! and leaves a waiting download as it is. Its settings, accepted run and source generation are
//! checked again in the publishing transaction.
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

use picket_rules::formats::PARSER_VERSION;

use super::gates::{self, Changes, Verdict};
use super::replay::{self, Due, Survey};
use super::review::Review;
use super::store::{self, RunRow};
use super::types::{
    IngestParams, ParseSummary, PolicyCounts, ReplayScope as Scope, RunKind, RunStatus, TypeCounts,
    option_name,
};
use crate::alerts::{Changes as AlertChanges, RaiseSpec, Severity};
use crate::config::model::{EntityKind, FeedDef, FeedFormat, FormatOptions, Mode};
use crate::config::refs::name_of;
use crate::modules::download::LastRun;
use crate::scheduler::{BoxFuture, HeavyJob, Step};
use crate::state::SharedState;
use crate::store::control::{self, Head, Placed, SegKind, SegRow, Temp};
use crate::store::feed::{FeedView, PerType, type_index};
use crate::store::fs::FsRef;
use crate::store::record::{Rec, RunRef};
use crate::store::run::{
    self, Changes as StoreChanges, Collapse, DeltaWriter, Diff, Join, Joined, Listing, Plan, Replay, Stage,
    Staged, StagedSet,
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
/// The gate that holds a run whose new parse would let more through
/// (docs/decisions/0300-parser-replay.md, Approval).
pub(super) const PARSER_SCOPE: &str = "parser_scope";
/// The most bytes of a line an entry keeps.
pub(super) const MAX_RAW: usize = 64 * 1024;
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
#[expect(
    clippy::too_many_arguments,
    reason = "one dropped import, recorded in the caller's transaction"
)]
pub(crate) fn record_dropped_import(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    def: &FeedDef,
    import: i64,
    source_gen: Option<i64>,
    reason: &str,
    now: &str,
    ch: &mut AlertChanges,
) -> Result<Option<crate::web::events::FeedRunItem>> {
    let feed = def.id.as_str();
    store::delete_import(tx, import, feed, source_gen)?;
    if store::purge_pending(tx, feed)? || !store::source_current(tx, feed, source_gen)? {
        // Deleted, created again or retargeted since: the import went with its feed.
        return Ok(None);
    }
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
    /// The latest applied blob, read again because another parser version read the feed's
    /// entries ([`super::replay`]). `approve`: the held replay an admin approved, whose changes
    /// let more through.
    Replay { approve: Option<i64> },
    /// A held run confirmed by a check (feeds.md §5): applied without the change-ratio gate, but
    /// still counted for the drop gate (an extreme drop is never confirmed). `source_gen`: the source generation the confirming check observed for.
    Confirm {
        run_id: i64,
        at: Timestamp,
        source_gen: Option<i64>,
    },
    /// The newest held or rejected run judged again after an edit of the feed's settings
    /// ([`super::Feeds::maybe_regate`]).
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
            Self::Replay { .. } => "feed_replay",
            Self::Confirm { .. } => "feed_confirm",
            Self::Regate { .. } => "feed_regate",
            Self::Accept { .. } => "feed_accept",
            Self::Expire => "feed_expire",
            Self::Import { .. } => "feed_import",
        }
    }

    /// The waiting run this judges again.
    fn regates(&self) -> Option<i64> {
        match self {
            Self::Regate { run_id } => Some(*run_id),
            _ => None,
        }
    }

    /// The waiting run an admin accepted.
    fn accepts(&self) -> Option<i64> {
        match self {
            Self::Accept { run_id, .. } => Some(*run_id),
            _ => None,
        }
    }

    /// The source generation of the check this run carries the result of (a download, a
    /// confirmation); `None` for runs that read only stored data.
    fn source_gen(&self) -> Option<Option<i64>> {
        match self {
            Self::Download(d) => Some(d.source_gen),
            Self::Confirm { source_gen, .. } => Some(*source_gen),
            Self::Reingest
            | Self::Replay { .. }
            | Self::Regate { .. }
            | Self::Accept { .. }
            | Self::Expire
            | Self::Import { .. } => None,
        }
    }
}

/// False when what a run was queued for has changed: a replay was looked up for other settings than
/// `def`'s (what an admin approved is not this), or waiting run `regate` can't be judged now.
fn still_wanted(
    c: &rusqlite::Connection,
    def: &FeedDef,
    looked_up_for: Option<&IngestParams>,
    regate: Option<i64>,
) -> Result<bool> {
    let want = IngestParams::of(def);
    if looked_up_for.is_some_and(|p| *p != want) {
        return Ok(false);
    }
    regate.map_or(Ok(true), |run| store::can_regate(c, &def.id, run, &want))
}

/// Counts the run that starts for accept `run`, if it is one; false when that was given up.
fn may_accept(c: &rusqlite::Connection, feed: &str, run: Option<i64>) -> Result<bool> {
    let Some(run) = run else { return Ok(true) };
    let claimed = store::claim_accept(c, feed, run)?;
    if !claimed {
        tracing::warn!(
            feed,
            run,
            "an accepted update is given up: none of its runs could be stored"
        );
    }
    Ok(claimed)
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
    /// Bytes of the file read since the last report.
    Progress(u64),
    /// Boxed: the result is far larger than a progress report.
    Done(Box<std::result::Result<Parsed, ParseFailed>>),
}

/// Why a parser thread gave nothing.
pub(super) enum ParseFailed {
    /// The file itself: it is gone, its bytes are lost or damaged, or it is not a document of
    /// its format.
    File(String),
    /// A failure of the moment: a read that failed for another reason, or the staging of the
    /// file's rules.
    Other(String),
    /// The feed's own store, which a replay reads along with its file.
    Store(crate::store::StoreError),
}

impl ParseFailed {
    fn read(e: &std::io::Error) -> Self {
        use std::io::ErrorKind::{InvalidData, InvalidInput};
        let msg = format!("cannot read the file: {e}");
        if crate::store::io_lost(e) || matches!(e.kind(), InvalidData | InvalidInput) {
            Self::File(msg)
        } else {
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

/// The transaction that would publish a run with a new parser found another accepted run, source,
/// settings or use of the feed than the ones it was set up for or reviewed by: it published
/// nothing, and the feed is looked at again.
#[derive(Debug)]
struct StaleReplay;

impl std::fmt::Display for StaleReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the feed changed while its file was read again")
    }
}

impl std::error::Error for StaleReplay {}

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
    /// Original Suricata signatures deduplicated by `(gid, sid)` when `format == suricata` and
    /// `modes.suricata != drop`.
    pub(super) suricata_sigs: BTreeMap<(u32, u32), super::suricata_sigs::StagedSig>,
}

/// The file as the parser reads it, reporting the bytes read to the job ([`Msg::Progress`]),
/// which ends a parse step after [`STEP_BYTES`]. The bounded channel makes the parser wait
/// while the job is between steps.
///
/// The file's text is checked against its hash at its end ([`crate::blobs::Text`]), so a pass
/// the parser ends early is read through when it is dropped, and the first failure of the
/// file's own reads is kept in `failed`: it says what is wrong with the file, whatever the
/// parser made of the bytes before it.
struct Progress {
    inner: crate::blobs::Text,
    tx: tokio::sync::mpsc::Sender<Msg>,
    unreported: u64,
    failed: std::rc::Rc<std::cell::RefCell<Option<ParseFailed>>>,
    ended: bool,
}

impl std::io::Read for Progress {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = match std::io::Read::read(&mut self.inner, buf) {
            Ok(n) => n,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::Interrupted {
                    self.ended = true;
                    self.failed
                        .borrow_mut()
                        .get_or_insert_with(|| ParseFailed::read(&e));
                }
                return Err(e);
            }
        };
        self.ended |= n == 0 && !buf.is_empty();
        self.unreported += n as u64;
        if self.unreported >= PROGRESS_BYTES || (n == 0 && self.unreported > 0) {
            let bytes = std::mem::take(&mut self.unreported);
            self.tx
                .blocking_send(Msg::Progress(bytes))
                .map_err(|_| std::io::Error::other("the ingest stopped"))?;
        }
        Ok(n)
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let mut buf = vec![0u8; 64 * 1024];
        while !self.ended && !self.tx.is_closed() {
            match std::io::Read::read(self, &mut buf) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
}

/// A parser thread filling a stage.
pub(super) struct Parser {
    rx: tokio::sync::mpsc::Receiver<Msg>,
}

/// How a parser thread reads a file.
pub(super) struct Reading {
    pub params: IngestParams,
    /// The tags that `$ctag` can match: the profiles'.
    pub tags: Vec<String>,
    pub run_time: Timestamp,
}

/// Starts a parser thread reading the text of feed file `blob` of the blob store under
/// `data_dir`, and for a parser replay the feed's entries too (`survey`; without a file, only
/// them).
pub(super) fn spawn_parser(
    fs: FsRef,
    staging: PathBuf,
    data_dir: PathBuf,
    blob: Option<String>,
    reading: Reading,
    survey: Option<Survey>,
) -> Parser {
    let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(8);
    std::thread::Builder::new()
        .name("feed-parse".into())
        .spawn(move || {
            let file = blob.as_deref().map(|b| (data_dir.as_path(), b));
            let r = parse_thread(&fs, &staging, file, &reading, survey.as_ref(), &tx);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.blocking_send(Msg::Done(Box::new(r)));
        })
        .ok();
    Parser { rx }
}

pub(crate) fn parse_config(params: &IngestParams, now: Timestamp) -> picket_rules::formats::ParseConfig {
    picket_rules::formats::ParseConfig {
        read: params.read(),
        ..picket_rules::formats::ParseConfig::new(params.rules_format(), Default::default(), now)
    }
}

/// The values of a rule's `$client` and `$ctag` that nobody can match, as far as `is_tag` knows the
/// profiles' tags: the rule is kept and noted.
pub(crate) fn client_notices(
    rule: &picket_rules::Rule,
    is_tag: impl Fn(&str) -> bool,
) -> impl Iterator<Item = picket_rules::classify::NoticeReason> {
    use picket_rules::classify::NoticeReason::{ClientNeverMatches, TagNeverMatches};
    let client = rule.spec.client.as_ref().is_some_and(|c| c.names_no_client());
    let tag = rule
        .spec
        .ctag
        .as_ref()
        .is_some_and(|c| c.permitted.iter().chain(&c.restricted).any(|t| !is_tag(t)));
    let client = client.then_some(ClientNeverMatches);
    client.into_iter().chain(tag.then_some(TagNeverMatches))
}

/// Counts what is worth a look about the kept rule of `e`.
fn note_kept(stats: &mut picket_rules::formats::ParseStats, e: &picket_rules::Entry, tags: &[String]) {
    let unmatched = client_notices(&e.rule, |t| tags.iter().any(|tag| tag == t));
    let own = e.notice.into_iter().chain(crate::psl::rule_notice(&e.rule));
    for notice in own.chain(unmatched) {
        stats.notice(e.line_no, notice, &e.raw);
    }
}

/// Calls `f` for each rule a run of `params` would store of the text `open` gives.
pub(crate) fn kept_rules<R: std::io::BufRead>(
    open: impl FnMut() -> std::io::Result<R>,
    params: &IngestParams,
    now: Timestamp,
    mut f: impl FnMut(picket_rules::Entry),
) -> std::io::Result<()> {
    let policy = params.policy();
    picket_rules::formats::parse_feed(open, &parse_config(params, now), |e| {
        if params.mode(e.rule.rule_type) != Mode::Drop && policy.dropping(&e.rule).is_empty() {
            f(e);
        }
    })?;
    Ok(())
}

fn parse_thread(
    fs: &FsRef,
    staging: &std::path::Path,
    file: Option<(&std::path::Path, &str)>,
    reading: &Reading,
    survey: Option<&Survey>,
    tx: &tokio::sync::mpsc::Sender<Msg>,
) -> std::result::Result<Parsed, ParseFailed> {
    let Reading {
        params,
        tags,
        run_time,
    } = reading;
    let run_time = *run_time;
    let cfg = parse_config(params, run_time);
    let policy = params.policy();
    let run_us = run_time.as_microsecond();
    let mut stage = Stage::new(fs, staging);
    let mut drops: Vec<(String, String)> = Vec::new();
    let mut dropped_lines: HashSet<String> = HashSet::new();
    let mut counts: PolicyCounts = BTreeMap::new();
    let mut drops_seen = 0usize;
    let mut failed: Option<String> = None;
    let unreadable = std::rc::Rc::new(std::cell::RefCell::new(None));
    let file_failed = || unreadable.borrow_mut().take().map_or(Ok(()), Err);
    // Every pass over the file goes through `Progress`, so each parse step stays bounded by the
    // bytes it reads (core.md §3 preemption by splitting), the MISP metadata passes included.
    let open = || -> std::io::Result<std::io::BufReader<Progress>> {
        let (data_dir, blob) = file.ok_or(std::io::ErrorKind::NotFound)?;
        Ok(std::io::BufReader::with_capacity(
            64 * 1024,
            Progress {
                inner: crate::blobs::open_text(data_dir, blob)?,
                tx: tx.clone(),
                unreported: 0,
                failed: unreadable.clone(),
                ended: false,
            },
        ))
    };
    // Notices are about rules kept: counted here, past the mode and the rule policy.
    let mut kept = picket_rules::formats::ParseStats::default();
    let observed = survey.and_then(Survey::observed);
    let sink = |e: picket_rules::Entry| {
        if failed.is_some() {
            return;
        }
        let rule = &e.rule;
        if params.mode(rule.rule_type) == Mode::Drop {
            return; // counted by the parser, never stored (feeds.md §2)
        }
        let dropping = policy.dropping(rule);
        if !dropping.is_empty() {
            for o in &dropping {
                *counts.entry(option_name(*o).to_string()).or_insert(0) += 1;
            }
            if drops_seen < MAX_DROPS_PER_RUN {
                drops_seen += 1;
                let raw = cut(&e.raw, 4096);
                if dropped_lines.insert(raw.clone()) {
                    let opts: Vec<&str> = dropping.iter().map(|o| option_name(*o)).collect();
                    drops.push((raw, opts.join(",")));
                }
            }
            return; // whole rules only (feeds.md §8)
        }
        note_kept(&mut kept, &e, tags);
        let mut staged = staged(
            rule,
            cut(&e.raw, MAX_RAW),
            Some(e.line_no),
            e.first_seen.map_or(run_us, |t| t.min(run_time).as_microsecond()),
        );
        staged.observed = observed;
        if let Err(err) = stage.push(&staged) {
            failed = Some(format!("cannot stage the file's rules: {err}"));
        }
    };
    let stats = match file {
        Some(_) => picket_rules::formats::parse_feed(&open, &cfg, sink),
        None => Ok(picket_rules::formats::ParseStats::default()),
    };
    file_failed()?;
    let mut stats = stats.map_err(|e| ParseFailed::read(&e))?;
    stats.notices = kept.notices;
    stats.notice_samples = kept.notice_samples;
    if let Some(e) = failed {
        return Err(e.into());
    }
    let mut misp_type = None;
    if params.format == crate::config::model::FeedFormat::MispWarninglist {
        // The list's type, and its `picket_first_seen` dates (feeds.md §4): each dates the
        // staged entries written as its value, the earliest winning. A document the rule parser
        // couldn't read has no rows to date.
        misp_type = open().and_then(super::misp::list_type).ok().flatten();
        file_failed()?;
        let mut stage_err: Option<String> = None;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "date extraction is best-effort; staging errors are captured in stage_err"
        )]
        let _ = open().and_then(|f| {
            super::misp::first_seen(f, |k, d| {
                let date =
                    picket_rules::formats::parse_rfc3339(d.trim()).map(|t| t.min(run_time).as_microsecond());
                stage.push_date(&k, date).map_err(|e| {
                    stage_err = Some(e.to_string());
                    std::io::Error::other("cannot stage a date")
                })
            })
        });
        file_failed()?;
        if let Some(e) = stage_err {
            return Err(format!("cannot stage the file's dates: {e}").into());
        }
    }
    let mut suricata_sigs = BTreeMap::new();
    if file.is_some()
        && params.format == crate::config::model::FeedFormat::Suricata
        && params.suricata_mode() != Mode::Drop
    {
        let max_line_len = cfg.max_line_len;
        let parsed_sigs = open().and_then(|r| {
            super::suricata_sigs::parse_from_reader(r, max_line_len, gates::MAX_SIGNATURES, run_time)
        });
        file_failed()?;
        suricata_sigs = parsed_sigs.map_err(|e| ParseFailed::read(&e))?;
    }
    if let Some(survey) = survey {
        survey.stage(&mut stage, |bytes| {
            tx.blocking_send(Msg::Progress(bytes))
                .map_err(|_| ParseFailed::Other("the ingest stopped".into()))
        })?;
    }
    let collapse = stage
        .finish()
        .map_err(|e| format!("cannot stage the file's rules: {e}"))?;
    Ok(Parsed {
        collapse,
        stats,
        counts,
        drops,
        misp_type,
        suricata_sigs,
    })
}

/// A parsed rule on its way into the feed, written as `raw`.
pub(super) fn staged(
    rule: &picket_rules::Rule,
    raw: String,
    line_no: Option<u64>,
    first_seen: i64,
) -> Staged {
    Staged {
        rule_type: rule.rule_type,
        kind: rule.kind,
        key: rule.key.clone(),
        flags: rule.flags.0,
        value_json: rule.value_json(),
        raw,
        line_no,
        first_seen,
        addr: rule.ip_range().map(|r| (r.first_bytes(), r.last_bytes())),
        redirect: picket_rules::policy::covering(rule)
            .contains(&picket_rules::policy::PolicyOption::Redirects),
        seq: 0,
        observed: None,
    }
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

/// [`replaces`] for a line-format file of `feed` saved now.
pub(crate) fn replaces_all(
    c: &rusqlite::Connection,
    feed: &str,
    params: &IngestParams,
) -> rusqlite::Result<bool> {
    Ok(replaces(store::applied_listing(c, feed)?.as_ref(), params, None))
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
    /// The profiles' tags (`$ctag`) when the run was set up.
    profile_tags: Vec<String>,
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
    /// Staged original Suricata signatures for this run (when `format == suricata` and not `drop`).
    staged_sigs: BTreeMap<(u32, u32), super::suricata_sigs::StagedSig>,
    /// Original Suricata signatures of the held run being compared against.
    held_sigs: Option<BTreeMap<(u32, u32), super::suricata_sigs::StagedSig>>,
    /// Original Suricata signature diff against active signatures (for gates and non-applied rows).
    sig_diff: super::suricata_sigs::SigDiff,
    /// Why the file is refused unread (gate, reason): a later download that is not in the feed's
    /// confirmed format, or a replay whose file is gone.
    refusal: Option<(&'static str, String)>,
    /// What a parser replay reads.
    replay: Option<ReplayRun>,
    /// Staged entries that are not the file's ([`StagedSet::outside`]).
    outside: u64,
    /// The feed's entries that may be another parser version's, before the run.
    unreprocessed: TypeCounts,
    /// The newest run that changed the feed's entries, before this one.
    latest_change: Option<i64>,
    /// What the feed's rules could let through when the run was reviewed.
    scope: Option<Scope>,
    /// Some of the feed's entries were read with other settings than the run's.
    other_settings: bool,
    /// The gate a held run waits at.
    gate: &'static str,
    /// The parser version of the feed's entries before the run (`None` for a feed without any).
    entries_version: Option<Option<i64>>,
}

/// What a run reads of the feed's history before it starts.
#[derive(Default)]
struct Inputs {
    newest: Option<RunRow>,
    held_since: Option<Timestamp>,
    first_run: bool,
    ratio_base: TypeCounts,
    /// The accepted file a re-ingest or a replay reads.
    blob_again: Option<String>,
    due: Option<Due>,
    latest_change: Option<i64>,
}

impl Inputs {
    /// `reingest`, `replay`: the settings of such a run, and the replay an admin approved.
    fn read(
        c: &rusqlite::Connection,
        modules: &crate::modules::Catalogues,
        feed: &str,
        reingest: Option<&IngestParams>,
        replay: Option<&(IngestParams, Option<i64>)>,
    ) -> Result<Self> {
        let totals = store::open_totals(c, feed)?;
        let mut out = Self {
            newest: store::newest_download(c, feed)?,
            held_since: store::load_state(c, feed)?.held_since,
            first_run: !store::has_applied(c, feed)?,
            latest_change: store::latest_change(c, feed)?.map(|r| r.id),
            ratio_base: store::latest_provider_source(c, feed)?.map_or(totals, |r| r.total),
            ..Self::default()
        };
        if let Some(want) = reingest {
            out.blob_again = store::blob_to_reingest(c, feed, want)?;
        }
        if let Some((want, approve)) = replay {
            out.due = match approve {
                Some(approved) => replay::held(c, modules, feed, want)?
                    .filter(|(run, _)| run == approved)
                    .map(|(_, due)| due),
                None => replay::due(c, modules, feed, want)?,
            };
            out.blob_again = out
                .due
                .as_ref()
                .and_then(|d| d.source.as_ref())
                .and_then(|r| r.blob.clone());
            // A replay replaces what is open now, imports among it.
            out.ratio_base = totals;
        }
        Ok(out)
    }
}

/// A parser replay as its run was set up.
struct ReplayRun {
    due: Due,
    /// The feed's source generation.
    source_gen: Option<i64>,
    /// When the source gave the file: what its undated rules were first seen at.
    observed_at: Timestamp,
    listing: Listing,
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
    /// What the run changes, when it reads the feed with another parser than its entries.
    Review(Box<Review>),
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
    /// The settings the run was set up with, for the record of a failed parser replay or re-ingest.
    set_up_with: Option<IngestParams>,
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
    suricata_mode: Mode,
) -> rusqlite::Result<Option<&'static str>> {
    let binding = &row.binding;
    if !FormatOptions::reads_alike(binding.format, &binding.format_options, format, options) {
        return Ok(Some(
            "the feed's format or format_options changed after the import was received",
        ));
    }
    // Edited away and back while the import waited for its run.
    if store::format_edit_waits(db, &row.feed, format, options)? {
        return Ok(Some(
            "an edit of the feed's format or format_options waits since the import was received",
        ));
    }
    if format == FeedFormat::Suricata && suricata_mode == Mode::Replace {
        return Ok(Some(
            "the feed's modes.suricata changed to replace after the import was received",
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
    pub fn new(state: SharedState, feed: &str, work: Work, mut guard: super::JobGuard) -> Self {
        guard.from_check = work.source_gen().is_some();
        Self {
            state,
            feed: feed.to_string(),
            work,
            phase: Phase::Setup,
            run: None,
            set_up_with: None,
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
        let now = self.state.clock.now();
        // An import's record, and whether the feed's settings are still those it was checked
        // against (feeds.md §4).
        let mut import_blob: Option<String> = None;
        let mut import_id = None;
        let mut stale_import: Option<(&'static str, String)> = None;
        if let Work::Import { import, source_gen } = &self.work {
            let (id, f2, sgen) = (*import, feed.clone(), *source_gen);
            let format = def.format;
            let options = def.format_options;
            let suricata_mode = def.modes.suricata.mode;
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
                    let refusal = import_binding_refusal(&tx, &row, format, &options, suricata_mode)?;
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
        let Inputs {
            newest,
            held_since,
            first_run,
            ratio_base,
            blob_again,
            due,
            latest_change,
        } = match &self.work {
            // Imports add entries; they never evaluate the source download's change or drop gates.
            Work::Import { .. } => Inputs::default(),
            work => {
                let feed = feed.clone();
                let reingest = matches!(work, Work::Reingest).then(|| params.clone());
                let replay = match work {
                    Work::Replay { approve } => Some((params.clone(), *approve)),
                    _ => None,
                };
                let modules = self.state.config.modules.clone();
                self.state
                    .db
                    .read(move |c| Inputs::read(c, &modules, &feed, reingest.as_ref(), replay.as_ref()))
                    .await?
            }
        };
        let held = newest
            .as_ref()
            .filter(|r| r.status == Some(RunStatus::Held))
            .cloned();
        let (blob, existing, held) = match &self.work {
            Work::Download(d) => (Some(d.blob.clone()), None, held),
            Work::Import { .. } => (import_blob, None, held),
            Work::Reingest | Work::Replay { .. } => (blob_again, None, None),
            Work::Confirm { run_id, .. } | Work::Regate { run_id } | Work::Accept { run_id, .. } => {
                let existing = newest.filter(|r| r.id == *run_id);
                (existing.as_ref().and_then(|r| r.blob.clone()), existing, None)
            }
            Work::Expire => (None, None, None),
        };
        match &self.work {
            Work::Reingest if blob.is_none() => return Ok(false),
            Work::Replay { .. } if due.is_none() => {
                // The bundles that needed the review may have let the feed go: an edit is then read
                // without one.
                self.state.feeds.recheck_when_free(&self.feed);
                return Ok(false);
            }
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
            Work::Expire if !expiry_candidates(&self.state, &self.feed, &params).await => {
                return Ok(false);
            }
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
        let looked_up_for = due.is_some().then(|| params.clone());
        let regate = self.work.regates();
        let accept = self.work.accepts();
        let check_gen = import_id
            .map(|(_, source_gen)| source_gen)
            .or_else(|| self.work.source_gen());
        let clock = self.state.clock.clone();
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
                if !still_wanted(&tx, &def, looked_up_for.as_ref(), regate)?
                    || !may_accept(&tx, &def.id, accept)?
                {
                    return Ok(None);
                }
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
                        let refusal = import_binding_refusal(
                            &tx,
                            &row,
                            def.format,
                            &def.format_options,
                            def.modes.suricata.mode,
                        )?;
                        (Some(a), Some((row, refusal)))
                    }
                    None => (None, None),
                };
                tx.execute(
                    "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, ?2)",
                    params![feed2, clock.now_ts()],
                )?;
                let id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT OR REPLACE INTO feed_runs_open(run_id, feed_id, started_at) VALUES (?1, ?2, ?3)",
                    params![id, feed2, clock.now_ts()],
                )?;
                // The feed's store: created with its first run (a feed created again after a
                // deletion gets a new one; the deleted feed's is closed).
                let dir = control::ensure_store(&tx, &feed2)?.dir;
                let confirmed_fmt = store::confirmed_format(&tx, &feed2)?;
                let source_gen = store::source_gen(&tx, &feed2)?;
                let profile_tags = store::profile_tags(&tx)?;
                tx.commit()?;
                Ok(Some((
                    id,
                    attempts,
                    dir,
                    def,
                    import,
                    confirmed_fmt,
                    source_gen,
                    profile_tags,
                )))
            })
            .await?;
        let Some((run_id, attempts, dir, def, import, confirmed_fmt, source_gen, profile_tags)) = run_id
        else {
            tracing::info!(feed = %self.feed, kind = self.work.kind(),
                "the feed was deleted or edited, or its source changed, since this run was queued; nothing to do");
            let feeds = &self.state.feeds;
            match (&due, regate) {
                (Some(_), _) => feeds.recheck_when_free(&self.feed),
                (None, Some(_)) => feeds.reingest_later(&self.state, &self.feed, super::REREAD_RETRY),
                (None, None) => {}
            }
            return Ok(false);
        };
        self.guard.set_run(run_id);
        let params = IngestParams::of(&def);
        self.set_up_with = Some(params.clone());
        let has_source =
            matches!(self.work, Work::Reingest) || due.as_ref().is_some_and(|d| d.source.is_some());
        let confirmed = confirmed_fmt.as_deref() == Some(def.format.as_str());
        let refusal = self
            .refuse_unread(
                blob.as_deref(),
                has_source,
                !def.is_manual(),
                confirmed.then(|| params.rules_format()),
            )
            .await?;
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
        let replay = due.map(|due| ReplayRun {
            source_gen,
            observed_at: due
                .source
                .as_ref()
                .and_then(|r| r.downloaded_at.as_deref().and_then(crate::util::parse_ts))
                .map_or(now, |t| t.min(now)),
            due,
            listing: Listing::Import,
        });
        self.run = Some(Run {
            manual: def.is_manual(),
            def,
            params,
            profile_tags,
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
            staged_sigs: BTreeMap::new(),
            held_sigs: None,
            sig_diff: super::suricata_sigs::SigDiff::default(),
            refusal,
            replay,
            outside: 0,
            unreprocessed: TypeCounts::default(),
            latest_change,
            scope: None,
            other_settings: false,
            gate: "change_ratio",
            entries_version: None,
        });
        if matches!(self.work, Work::Replay { .. }) {
            self.plan_replay().await?;
        }
        Ok(true)
    }

    /// Why the run refuses `blob` before it reads it (gate, reason): a replay or re-ingest whose
    /// accepted file (`replays_source`) is gone, or a `provider`'s file that is not in the feed's `confirmed`
    /// format or is in one Picket knows and doesn't read, on a fresh download and any later evaluation. The
    /// active data stays.
    async fn refuse_unread(
        &mut self,
        blob: Option<&str>,
        replays_source: bool,
        provider: bool,
        confirmed: Option<picket_rules::formats::Format>,
    ) -> Result<Option<(&'static str, String)>> {
        let dir = self.state.data_dir.clone();
        if replays_source {
            let (dir, blob) = (dir.clone(), blob.map(str::to_string));
            let kept =
                blocking(move || blob.map_or(Ok(false), |b| crate::blobs::try_has_text(&dir, &b))).await??;
            if !kept {
                let reason = "core no longer has the feed's accepted file, so it can't be read again";
                return Ok(Some(("source_missing", reason.to_string())));
            }
        }
        let judged = matches!(
            self.work,
            Work::Download(_)
                | Work::Replay { .. }
                | Work::Confirm { .. }
                | Work::Regate { .. }
                | Work::Accept { .. }
        );
        let (true, Some(blob)) = (judged && provider, blob.map(str::to_string)) else {
            return Ok(None);
        };
        let check = blocking(move || {
            picket_rules::detect::check_compatible_reader(confirmed, || {
                crate::blobs::open_text(&dir, &blob)
                    .map(std::io::BufReader::new)
                    .map_err(std::io::Error::other)
            })
        })
        .await??;
        Ok(check.err().map(|reason| ("format_mismatch", reason)))
    }

    /// The view a replay reads and what its file is to it: before the parse, which reads the
    /// feed's entries along with the file.
    async fn plan_replay(&mut self) -> Result<()> {
        let mut run = self.run.take().context("no run")?;
        let view = self.head_view(&run)?;
        let live_open = view.open.iter().fold(0u64, |n, o| n.saturating_add(*o));
        run.view = Some(view);
        let listing = self.listing(&mut run, live_open).await?;
        if let Some(r) = run.replay.as_mut() {
            r.listing = listing;
        }
        self.run = Some(run);
        Ok(())
    }

    /// The feed's view as its last publication left it.
    fn head_view(&self, run: &Run) -> Result<Arc<FeedView>> {
        let reg = self.state.entries.registry();
        if reg.is_damaged(run.dir) {
            anyhow::bail!("the feed's store waits for its rebuild");
        }
        Ok(reg
            .view(run.dir)
            .unwrap_or_else(|| Arc::new(FeedView::empty(run.dir, &self.feed))))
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

    /// A parser thread reading blob `b3` with the run's parameters into a stage of its own.
    fn parser(&self, b3: Option<&str>, run: &Run) -> Parser {
        let reg = self.state.entries.registry();
        let survey = run.replay.as_ref().and_then(|r| {
            Survey::of(
                run.view.clone()?,
                r.listing,
                replay::stored_line(&run.params, run.lines_known(r.listing)),
            )
        });
        spawn_parser(
            reg.fs().clone(),
            reg.staging(),
            self.state.data_dir.clone(),
            b3.map(str::to_string),
            Reading {
                params: run.params.clone(),
                tags: run.profile_tags.clone(),
                run_time: run.replay.as_ref().map_or(run.run_time, |r| r.observed_at),
            },
            survey,
        )
    }

    /// Outcome decided by the parse-error and entry-count gates before comparing changes.
    fn first_gate_outcome(&self, run: &Run) -> Option<Outcome> {
        if let Some((gate, reason)) = &run.refusal {
            return Some(Outcome::Rejected {
                gate,
                reason: reason.clone(),
            });
        }
        // A replay without a file only corrects stored lines: there is no listing to judge.
        let import = matches!(self.work, Work::Import { .. })
            || run.replay.as_ref().is_some_and(|r| r.due.source.is_none());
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
                &run.policy_counts,
                run.staged_totals
                    .total()
                    .saturating_sub(run.outside)
                    .max(run.staged_sigs.len() as u64),
            ) {
                Verdict::Reject { gate, reason } => Some(Outcome::Rejected { gate, reason }),
                Verdict::Hold { reason } => Some(Outcome::Held(reason)),
                Verdict::Pass => {
                    // A confirmation is counted too, for the drop gate only: it applies without
                    // the change-ratio gate, the gate it confirms (feeds.md §5).
                    let settings_only = run.replay.as_ref().is_some_and(|r| !r.due.parser);
                    let count = !run.manual
                        && !import
                        && !run.first_run
                        && !settings_only
                        && matches!(
                            self.work,
                            Work::Download(_)
                                | Work::Replay { .. }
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
            run.outside = set.outside;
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
        let head = self.head_view(run)?;
        // A replay joins the view its parse has read; a maintenance pass may have rewritten the
        // same entries since.
        let view = run.replay.as_ref().and(run.view.clone()).unwrap_or(head);
        let live_open: u64 = view.open.iter().fold(0u64, |n, o| n.saturating_add(*o));
        let listing = match &run.replay {
            Some(r) => r.listing,
            None => self.listing(run, live_open).await?,
        };
        let check_lines = run.replay.is_some() || run.outdated() || run.unreprocessed.total() > 0;
        let stored_line = check_lines.then(|| replay::stored_line(&run.params, run.lines_known(listing)));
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
            stored_line,
            wrong_after: self.state.clock.wrong_after().as_microsecond(),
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

    /// The join is done. A run that would leave the feed with more than core can hold is rejected,
    /// whatever it is, but for an expiry sweep, which only removes entries. One decided already goes on to its delta. Else its counts against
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
        if !matches!(self.work, Work::Expire)
            && let Some(reason) = self.too_large(&mut run, &joined.changes).await?
        {
            run.vs_applied = Changes {
                added: counts_of(joined.changes.vs_added),
                removed: counts_of(joined.changes.vs_removed),
            };
            let gate = gates::TOO_LARGE;
            self.decided(&mut run, Outcome::Rejected { gate, reason });
            drop(joined);
            run.staged = None;
            self.run = Some(run);
            return Ok(Phase::Finalize);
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

    /// Why the feed would be too large after the run ([`gates::size_gate`]), and what it keeps.
    async fn too_large(&mut self, run: &mut Run, after: &StoreChanges) -> Result<Option<String>> {
        let mut signatures = run.staged_sigs.len() as u64;
        if signatures > 0 && run.params.suricata_mode() == Mode::Aggregate {
            let (feed, sigs) = (self.feed.clone(), std::mem::take(&mut run.staged_sigs));
            (signatures, run.staged_sigs) = self
                .state
                .db
                .read(move |c| {
                    let n = super::suricata_sigs::count_with(c, &feed, &sigs)?;
                    Ok::<_, anyhow::Error>((n, sigs))
                })
                .await?;
        }
        let Some(why) = gates::size_gate(&after.load, signatures) else {
            return Ok(None);
        };
        let feed = self.feed.clone();
        let applied = self
            .state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(store::latest_applied_source(c, &feed)?))
            .await?;
        let version = applied
            .and_then(|r| r.updated_at.or(r.downloaded_at))
            .and_then(|at| crate::util::parse_ts(&at));
        let keeps = match version {
            Some(at) => format!("The version of {} stays in use.", at.strftime("%-d %B %Y")),
            None => "Nothing of the update was applied.".into(),
        };
        Ok(Some(format!("{why} {keeps}")))
    }

    async fn after_count_applied(&mut self, run: &mut Run) -> Result<Phase> {
        if run.params.format == FeedFormat::Suricata {
            let feed = self.feed.clone();
            let mode = run.params.suricata_mode();
            let staged = super::suricata_sigs::states(&run.staged_sigs);
            run.sig_diff = self
                .state
                .db
                .read(move |c| {
                    Ok::<_, anyhow::Error>(super::suricata_sigs::compute_diff(c, &feed, mode, &staged)?)
                })
                .await?;
        }
        let drop_reason = gates::drop_gate(&run.params.update_gates, &run.vs_applied, &run.ratio_base)
            .or_else(|| {
                let mode = run.params.suricata_mode();
                // An `aggregate` feed's replay only adds signatures (`suricata_sigs::add_missing_in`).
                let adds_only = mode == Mode::Aggregate && matches!(self.work, Work::Replay { .. });
                (mode != Mode::Drop && !adds_only)
                    .then(|| {
                        gates::suricata_drop_gate(
                            &run.params.update_gates,
                            run.sig_diff.added,
                            run.sig_diff.removed,
                            run.sig_diff.prev_total,
                        )
                    })
                    .flatten()
            });
        if let Some(reason) = drop_reason {
            self.decided(run, Outcome::Rejected { gate: "drop", reason });
            return self.after_gates(run).await;
        }
        if matches!(
            self.work,
            Work::Confirm { .. } | Work::Accept { .. } | Work::Replay { .. }
        ) {
            self.decided(run, Outcome::Applied);
            return self.after_gates(run).await;
        }
        let change_reason = gates::change_gate(&run.params.update_gates, &run.vs_applied, &run.ratio_base)
            .or_else(|| {
                (run.params.suricata_mode() != Mode::Drop)
                    .then(|| {
                        gates::suricata_change_gate(
                            &run.params.update_gates,
                            run.sig_diff.added,
                            run.sig_diff.removed,
                            run.sig_diff.prev_total,
                        )
                    })
                    .flatten()
            });
        match change_reason {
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
                        Ok(Phase::ParseHeld(self.parser(Some(&b), run)))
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

    /// The count against the held run's entries is done, or cannot be made (`None`: the held
    /// download cannot be read): decide.
    async fn after_count_held(&mut self, ch: Option<Changes>) -> Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        let sigs_within_held = match (&run.held_sigs, run.params.suricata_mode()) {
            (Some(held_sigs), mode) if mode != Mode::Drop => {
                let d = super::suricata_sigs::diff_held(mode, held_sigs, &run.staged_sigs);
                gates::suricata_change_gate(&run.params.update_gates, d.added, d.removed, d.prev_total)
                    .is_none()
            }
            _ => true,
        };
        let within_held = ch
            .as_ref()
            .is_some_and(|ch| gates::change_gate(&run.params.update_gates, ch, &run.held_totals).is_none())
            && sigs_within_held;
        run.vs_held = ch;
        run.held_sigs = None;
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
        let now = self.state.clock.now();
        let since = run.held_since.or(run
            .held
            .as_ref()
            .and_then(|h| h.downloaded_at.as_deref().and_then(crate::util::parse_ts)));
        let waited = since.is_some_and(|s| {
            !self.state.clock.just_stepped()
                && now - s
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
            run.new_held_since = run.held_since.or(Some(self.state.clock.now()));
        }
        run.outcome = Some(outcome);
    }

    /// The phase after the gates: the delta of an applied run, else the final transaction (the
    /// join's records go: a run that is held or rejected publishes nothing). A run that reads the
    /// feed with another parser than its entries is reviewed first.
    async fn after_gates(&mut self, run: &mut Run) -> Result<Phase> {
        let reads_again = matches!(self.work, Work::Replay { .. })
            || (!matches!(self.work, Work::Import { .. } | Work::Expire)
                && (run.outdated() || run.other_settings)
                && run.outcome == Some(Outcome::Applied));
        if reads_again
            && run.scope.is_none()
            && let Some(joined) = &run.joined
        {
            let scope = Scope::of(&self.state.config.model().await?, &self.feed, run.outdated());
            if run.outdated() || run.replay.is_some() || scope.any() {
                run.scope = Some(scope.clone());
                return Ok(Phase::Review(Box::new(Review::start(joined, scope)?)));
            }
        }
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

    /// The run's changes are reviewed: one that would let more through than the feed's accepted
    /// entries do waits for an admin, unless one has approved it.
    async fn reviewed(&mut self, changes: super::types::ReplaySummary) -> Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        // Approved: the same changes, judged by the same use of the feed.
        let approved = match &self.work {
            Work::Replay { approve: Some(_) } => {
                let due = run.replay.as_ref().map(|r| &r.due);
                due.is_some_and(|d| d.reviewed.is_some() && d.reviewed == run.scope)
            }
            Work::Accept { .. } => run.existing.as_ref().is_some_and(|r| {
                r.gate.as_deref() == Some(PARSER_SCOPE)
                    && !replay::outdated(r)
                    && r.judged_scope() == run.scope.as_ref()
                    && r.params
                        .as_ref()
                        .is_some_and(|p| !p.reads_differently(&run.params))
                    && run.latest_change.is_none_or(|id| id < r.id)
            }),
            _ => false,
        };
        if changes.widened > 0 && matches!(self.work, Work::Reingest) {
            // A bundle that needs approval took the feed since the run was queued: a replay, which
            // can wait for it, does this instead.
            self.state.feeds.recheck_when_free(&self.feed);
            run.outcome = Some(Outcome::Nothing);
            run.joined = None;
            self.run = Some(run);
            return Ok(Phase::Finalize);
        }
        if changes.widened > 0 && !approved && run.outcome == Some(Outcome::Applied) {
            run.gate = PARSER_SCOPE;
            if let Some(joined) = &run.joined {
                // A run no gate counts (a manual feed's) has not counted these.
                run.vs_applied = Changes {
                    added: counts_of(joined.changes.added),
                    removed: counts_of(joined.changes.removed),
                };
            }
            run.new_held_since = run.held_since.or(Some(self.state.clock.now()));
            let why = match run.outdated() {
                true => "Picket reads this feed's lines differently since it was last applied",
                false => "The feed's settings read its lines differently since it was last applied",
            };
            let model = self.state.config.model().await?;
            let named = |id: &String| name_of(&model, EntityKind::Bundle, id).unwrap_or_else(|| id.clone());
            let bundles: Vec<String> = changes.scope.bundles.iter().map(named).collect();
            run.outcome = Some(Outcome::Held(format!(
                "{why}, and {} of the changes would let more through or skip more lookups ({})",
                changes.widened,
                bundles.join(", "),
            )));
        }
        run.parse.replay = Some(changes);
        let next = self.after_gates(&mut run).await;
        self.run = Some(run);
        next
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
    async fn listing(&mut self, run: &mut Run, live_open: u64) -> Result<Listing> {
        // An import adds to the entries, whatever settings read them; an expiry reads nothing.
        let source_run = !matches!(self.work, Work::Import { .. } | Work::Expire);
        let (feed, params) = (self.feed.clone(), run.params.clone());
        let (latest, unreprocessed, other_settings) = self
            .state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>((
                    store::applied_listing(c, &feed)?,
                    store::unreprocessed(c, &feed)?,
                    source_run && replay::settings_differ(c, &feed, &params)?,
                ))
            })
            .await?;
        run.other_settings = other_settings;
        run.unreprocessed = unreprocessed;
        run.live_open_before = live_open;
        run.prev_params = latest.as_ref().and_then(|r| r.params.clone());
        run.prev_misp_type = latest.as_ref().and_then(|r| r.misp_type.clone());
        run.entries_version = latest.as_ref().map(|r| r.parser_version);
        if matches!(self.work, Work::Expire) {
            return Ok(Listing::Expire {
                cutoffs: expiry_cutoffs(&run.params, &self.state.clock),
            });
        }
        run.params.replay_from = run.prev_params.as_ref().and_then(|p| p.replay_from);
        let source = run.replay.as_ref().map(|r| r.due.observed());
        if matches!(self.work, Work::Import { .. }) || source == Some(None) {
            if live_open > 0 {
                run.params.mixed_hostname_policies = latest.as_ref().is_some_and(|r| {
                    r.retains_other_hostname_policy(run.params.format_options.strict_hostnames)
                });
                run.params.mixed_format_settings = latest
                    .as_ref()
                    .is_some_and(|r| r.retains_other_format_settings(&run.params));
            }
            return Ok(match source {
                None => Listing::Import,
                Some(_) => Listing::Replay(Replay {
                    observed: None,
                    was_aggregate: replay::aggregated(run.prev_params.as_ref()),
                    replace_all: false,
                }),
            });
        }
        let replace_all = replaces(latest.as_ref(), &run.params, run.parse.misp_type.as_deref());
        if replace_all {
            run.params.replay_from = Some(u64::try_from(run.run_id)?);
        }
        if let (Some(r), Some(Some(id))) = (&run.replay, source) {
            let id = u64::try_from(id)?;
            // The listing keeps the time the store knows it by.
            let listed = run.view.iter().flat_map(|v| v.listed).flatten();
            let observed = listed.into_iter().find(|l| l.id == id).unwrap_or(RunRef {
                id,
                at: r.observed_at.as_microsecond(),
            });
            return Ok(Listing::Replay(Replay {
                observed: Some(observed),
                was_aggregate: replay::aggregated(run.prev_params.as_ref()),
                replace_all,
            }));
        }
        Ok(Listing::Full { replace_all })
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
            (Outcome::Held(r), _) => (RunStatus::Held, Some(run.gate), Some(r.clone())),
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
        let work_is_expire = matches!(self.work, Work::Expire);
        let entries_changed = applied && (added.total() > 0 || removed.total() > 0 || work_is_expire);
        let suricata_format = run.params.format == FeedFormat::Suricata;
        let suricata_mode = run.params.suricata_mode();
        let suricata_expire_cutoff = run
            .params
            .suricata_expire_after()
            .map(|d| ts(&self.state.clock.window_start(d)));
        let staged_sigs = std::mem::take(&mut run.staged_sigs);
        let run_sig_diff = run.sig_diff;
        let run_ts = ts(&run.run_time);
        let wrong_after = ts(&self.state.clock.wrong_after());
        let observed_ts = ts(&run.replay.as_ref().map_or(run.run_time, |r| r.observed_at));
        let base_head = Head {
            run: u64::try_from(run.run_id)?,
            changed: entries_changed,
            open: changes.open,
            by_kind: changes.by_kind,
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
            // An edit that is applied is one like any other.
            Work::Replay { .. } if applied && run.replay.as_ref().is_some_and(|r| !r.due.parser) => {
                RunKind::Reingest
            }
            Work::Replay { .. } => RunKind::Replay,
            Work::Expire => RunKind::Expire,
            Work::Import { .. } => RunKind::Import,
            Work::Confirm { .. } | Work::Regate { .. } | Work::Accept { .. } => run
                .existing
                .as_ref()
                .and_then(|r| r.kind)
                .unwrap_or(RunKind::Download),
        };
        let now = self.state.clock.now();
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
            Work::Regate { .. } | Work::Accept { .. } => (None, None, None, applied.then(|| ts(&now)), None),
            // An import is never the provider's `last` nor confirmed (feeds.md §4).
            // Record `run.run_time` (the `RunRef.at` stamped onto its entries) so full-loss
            // recovery restores the exact `last_seen_at`.
            Work::Import { .. } => (None, None, Some(ts(&run.run_time)), None, None),
            // Nothing here is newer for having been read again: the times are the source run's.
            Work::Replay { .. } => {
                let due = run.replay.as_ref().map(|r| &r.due);
                let r = due.map(|d| d.source.clone().unwrap_or_else(|| d.head.clone()));
                r.map(|r| (r.version, r.updated_at, r.downloaded_at, r.confirmed_at, None))
                    .unwrap_or_default()
            }
            Work::Reingest | Work::Expire => {
                let v = self.reingest_source_version(&run).await?;
                (v.0, v.1, Some(ts(&now)), Some(ts(&now)), None)
            }
        };
        // The row the event names: the new id, unless a waiting run judged again stays where it is.
        // A waiting run that waits for its new parser's changes from now on is another update to
        // review, so it moves to a new id too: an accept of the old one does not reach it.
        let moves = applied || gate == Some(PARSER_SCOPE);
        let event_run = match (&run.existing, moves) {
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
        // An import that changes no stored entries and, as its transaction finds, takes no signatures
        // preserves the format, MISP list type, and mixed-setting metadata of the entries or
        // signatures the feed has instead of marking them mixed.
        let has_open = run.live_open_before > 0;
        let no_op_json = match &run.prev_params {
            Some(prev) if applied && matches!(self.work, Work::Import { .. }) && changes.records == 0 => {
                let mut params = run.params.clone();
                params.format = prev.format;
                params.format_options = prev.format_options;
                params.mixed_hostname_policies = prev.mixed_hostname_policies;
                params.mixed_format_settings = prev.mixed_format_settings;
                let mut parse = parse.clone();
                if parse.misp_type.is_none() {
                    parse.misp_type = run.prev_misp_type.clone();
                }
                Some((serde_json::to_string(&params)?, serde_json::to_string(&parse)?))
            }
            _ => None,
        };
        let source_run = !matches!(self.work, Work::Import { .. } | Work::Expire);
        let unaccounted = counts_of(changes.unaccounted);
        let unaccounted_samples = changes.unaccounted_samples.clone();
        let replayed = run.replay.take();
        let outdated = run.outdated();
        let mixed = match &self.work {
            Work::Import { .. } => outdated,
            // Until a replay has checked them.
            _ => outdated && replayed.is_none() && unaccounted.total() > 0,
        };
        // None: entries of several versions, which no version certifies.
        let parser_version = (source_run || matches!(self.work, Work::Import { .. }))
            .then_some(PARSER_VERSION)
            .filter(|_| !mixed);
        let (observed_run, replayed_at) = match &replayed {
            Some(r) => (r.due.observed(), Some(ts(&now))),
            None => (None, None),
        };
        // The entries that may still be what another parser version made. Without one of those
        // the count from before only goes down: the current parser made every other entry.
        let before = run.unreprocessed;
        let mut left = unaccounted;
        if replayed.is_none() && !outdated {
            for t in picket_rules::RuleType::ALL {
                *left.get_mut(t) = left.get(t).min(before.get(t));
            }
        }
        let replaying = replayed.is_some();
        let hold_begins = replaying || run.held_since.is_none();
        let set_up_for = run.def.clone();
        let scope = run.scope.take();
        let source_applied = applied && source_run;
        let (other_settings, first) = (run.other_settings, run.entries_version.is_none());
        let approved = match &self.work {
            Work::Replay { approve } => *approve,
            _ => None,
        };
        let replay_changes = parse.replay.clone();
        let modules = state.config.modules.clone();
        let params_json = serde_json::to_string(&run.params)?;
        let parse_json = serde_json::to_string(&parse)?;
        let policy_json = serde_json::to_string(&run.policy_counts)?;
        let blob = run.blob.clone();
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
        let confirms_format = accepts_version
            || matches!(self.work, Work::Reingest)
            || (matches!(self.work, Work::Replay { .. }) && run.blob.is_some());
        let judged_waiting = matches!(
            self.work,
            Work::Confirm { .. } | Work::Regate { .. } | Work::Accept { .. }
        );
        // How the waiting run ended, recorded on its row (#126).
        let judged_by = match self.work {
            Work::Confirm { .. } => Some("check"),
            // Not for an edit: what it waited for is accepted now ([`store::run_to_regate`]).
            Work::Regate { .. }
                if run.existing.as_ref().is_some_and(|r| {
                    r.params.as_ref().is_some_and(|p| {
                        !p.reads_differently(&run.params) && p.update_gates == run.params.update_gates
                    })
                }) =>
            {
                Some("replay")
            }
            Work::Regate { .. } => Some("settings_changed"),
            Work::Accept { .. } => Some("admin"),
            _ => None,
        };
        let downloaded_dt = match &self.work {
            Work::Download(d) => Some(d.downloaded_at),
            _ => None,
        };
        let check_gen = self.work.source_gen();
        let coalesced = state.events.coalesced().clone();
        let stores = state.entries.registry().clone();
        let clock = state.clock.clone();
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
                let mut effective_suricata_mode = suricata_mode;
                if let Some(row) = &import_binding {
                    let def = crate::config::store::load_feed(tx, &feed)?
                        .with_context(|| format!("the feed {feed} is gone"))?;
                    if let Some(why) = import_binding_refusal(
                        tx,
                        row,
                        def.format,
                        &def.format_options,
                        def.modes.suricata.mode,
                    )? {
                        return Err(anyhow::Error::new(StaleAtPublication(why)));
                    }
                    effective_suricata_mode = def.modes.suricata.mode;
                }
                if let Some(r) = &replayed {
                    let head = store::latest_applied(tx, &feed)?.map(|h| h.id);
                    let def = crate::config::store::load_feed(tx, &feed)?;
                    if head != Some(r.due.head.id)
                        || store::source_gen(tx, &feed)? != r.source_gen
                        || def.map(|d| IngestParams::of(&d)) != Some(IngestParams::of(&set_up_for))
                    {
                        return Err(anyhow::Error::new(StaleReplay));
                    }
                }
                if let Some(judged) = &scope
                    && *judged != Scope::read(tx, &modules, &feed, outdated)?
                {
                    return Err(anyhow::Error::new(StaleReplay));
                }
                // Not reviewed, since no bundle needed it or there was nothing to compare with. One
                // may have taken the feed since, on what its settings and entries were then.
                if scope.is_none() && source_applied {
                    let unlike = other_settings
                        || (first
                            && crate::config::store::load_feed(tx, &feed)?.is_some_and(|d| {
                                IngestParams::of(&d).reads_differently(&IngestParams::of(&set_up_for))
                            }));
                    if unlike && Scope::read(tx, &modules, &feed, outdated)?.any() {
                        return Err(anyhow::Error::new(StaleReplay));
                    }
                }
                // The store (docs/decisions/0003-feed-storage.md, A feed run, step 7): the delta
                // after the feed's segments and the new head. A store closed with its feed, or
                // one whose head moved since the join, fails the run here; so does one a reader
                // marked damaged meanwhile, whose row may not say so yet.
                if publish.is_some() && stores.is_damaged(dir) {
                    anyhow::bail!("the feed's store waits for its rebuild");
                }
                let (sig_added, sig_removed, sig_total, sig_changed) = if applied {
                    if work_is_expire {
                        if let Some(cutoff) = &suricata_expire_cutoff {
                            let (rem, changed) = super::suricata_sigs::expire_in(tx, &feed, cutoff, (&run_ts, &wrong_after))?;
                            let tot = super::suricata_sigs::active_count(tx, &feed)?;
                            (0u64, rem, tot, changed)
                        } else {
                            let tot = super::suricata_sigs::active_count(tx, &feed)?;
                            (0u64, 0u64, tot, false)
                        }
                    } else if work_is_import {
                        if suricata_format && effective_suricata_mode == Mode::Aggregate {
                            let (d, changed) = super::suricata_sigs::apply_import_in(
                                tx,
                                &feed,
                                run_id,
                                &run_ts,
                                &staged_sigs,
                            )?;
                            (d.added, d.removed, d.total, changed)
                        } else {
                            let tot = super::suricata_sigs::active_count(tx, &feed)?;
                            (0u64, 0u64, tot, false)
                        }
                    } else if suricata_format
                        && replayed.as_ref().is_some_and(|r| {
                            r.due.source.is_none() || suricata_mode == Mode::Aggregate
                        })
                    {
                        // The signatures are stored as written: only ones the parser now takes
                        // are new, and without a file there are none.
                        let (d, changed) =
                            super::suricata_sigs::add_missing_in(tx, &feed, run_id, &observed_ts, &staged_sigs)?;
                        (d.added, d.removed, d.total, changed)
                    } else if suricata_format {
                        let (d, changed) = super::suricata_sigs::apply_in(
                            tx,
                            &feed,
                            run_id,
                            (&observed_ts, &wrong_after),
                            suricata_mode,
                            &staged_sigs,
                        )?;
                        (d.added, d.removed, d.total, changed)
                    } else {
                        let (cleared, changed) = super::suricata_sigs::clear_in(tx, &feed)?;
                        (0u64, cleared, 0u64, changed)
                    }
                } else {
                    let listed = staged_sigs.values().filter(|s| !s.disabled).count() as u64;
                    (run_sig_diff.added, run_sig_diff.removed, listed, false)
                };
                let takes_signatures = suricata_format
                    && effective_suricata_mode == Mode::Aggregate
                    && !staged_sigs.is_empty();
                let (params_json, parse_json) = match &no_op_json {
                    Some((params, parse)) if !takes_signatures && (has_open || sig_total > 0) => (params, parse),
                    _ => (&params_json, &parse_json),
                };
                let mut head = base_head;
                head.changed |= sig_changed;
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
                // The `! Expires:` of a file that isn't applied holds no check back.
                let mut floor: Option<Option<Timestamp>> = None;
                let reported_id = match source {
                    Some(old) if !moves => old,
                    _ => run_id,
                };
                if let Some(old) = source {
                    // How its wait ended (#126): applied (on the row it moves to), rejected by
                    // another gate, or still held after a re-gate (nothing ended).
                    let by = judged_by.unwrap_or("check");
                    let resolution = match status {
                        RunStatus::Accepted => Some(store::Resolution::new("accepted", by, run_id, None, clock.now_ts())),
                        RunStatus::Rejected => Some(store::Resolution::new("rejected", by, old, gate, clock.now_ts())),
                        _ => None,
                    }
                    .map(|r| r.json());
                    let n = if moves {
                        tx.execute(
                            "UPDATE feed_runs SET id = ?2, source_run = ?1, status = ?3, confirmed_at = coalesce(?4, confirmed_at),
                                added_json = ?5, removed_json = ?6, total_json = ?7, policy_dropped_json = ?8, error = ?9,
                                params_json = ?10, parse_json = ?11, gate = ?12, first_id = ?13, id_count = ?14,
                                resolution_json = ?15, sig_added = ?16, sig_removed = ?17, sig_total = ?18,
                                parser_version = ?19
                             WHERE id = ?1",
                            params![
                                old,
                                run_id,
                                status.as_str(),
                                confirmed_at.filter(|_| applied),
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
                                resolution,
                                crate::util::sat_i64(sig_added),
                                crate::util::sat_i64(sig_removed),
                                crate::util::sat_i64(sig_total),
                                parser_version,
                            ],
                        )?
                    } else {
                        tx.execute(
                            "UPDATE feed_runs SET status = ?2, added_json = ?3, removed_json = ?4,
                                total_json = ?5, policy_dropped_json = ?6, error = ?7, params_json = ?8, parse_json = ?9, gate = ?10,
                                resolution_json = coalesce(?11, resolution_json),
                                sig_added = ?12, sig_removed = ?13, sig_total = ?14, parser_version = ?15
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
                                resolution,
                                crate::util::sat_i64(sig_added),
                                crate::util::sat_i64(sig_removed),
                                crate::util::sat_i64(sig_total),
                                parser_version,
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
                            first_id, id_count, sig_added, sig_removed, sig_total, parser_version, observed_run, replayed_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22,
                            ?23, ?24, ?25)",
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
                            id_count,
                            crate::util::sat_i64(sig_added),
                            crate::util::sat_i64(sig_removed),
                            crate::util::sat_i64(sig_total),
                            parser_version,
                            observed_run,
                            replayed_at,
                        ],
                    )?;
                }
                crate::logs::retro::record_run(tx, run_id, &clock.now_ts())?;
                // A re-ingest runs only where no bundle needs a replay's approval any more.
                if replayed.is_some() || (applied && source_run) || kind == RunKind::Reingest {
                    let (how, by) = match (approved, applied) {
                        (Some(_), true) => ("accepted", "admin"),
                        (Some(_), false) => ("rejected", "admin"),
                        (None, _) if replayed.is_some() => ("superseded", "replay"),
                        (None, _) => ("superseded", "download"),
                    };
                    let end = store::Resolution::new(how, by, run_id, None, clock.now_ts());
                    replay::end_wait(tx, &feed, &end)?;
                }
                if applied && left.total() + before.total() > 0 {
                    store::set_unreprocessed(tx, &feed, &left, &unaccounted_samples)?;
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
                            store::Resolution::new("superseded", "download", run_id, None, clock.now_ts()).json()
                        ],
                    )?;
                }
                // The check's or the admin's run is stored: no start owes it any more.
                if check_gen.is_some() && source_ok {
                    store::set_run_owed(tx, &feed, false)?;
                }
                if let Some(run) = source.filter(|_| judged_by == Some("admin")) {
                    store::end_accept(tx, &feed, run)?;
                }
                if let Some(last) = new_last.as_ref().filter(|_| source_ok) {
                    store::set_last(tx, &feed, Some(last))?;
                }
                if source_ok && applied && judged_waiting {
                    let st = store::load_state(tx, &feed)?;
                    // Its `! Expires:` counts now, from the download; not where the source, another one since
                    // perhaps, isn't known to serve it, as it would hold back the checks of that one.
                    if st.seen_blake3.is_some() && st.seen_blake3 == blob {
                        store::set_expires(tx, &feed, expires)?;
                        let at = st.at(now).last_download_at;
                        floor = Some(super::schedule::expires_floor(at, expires));
                    }
                }
                if let Some(at) = downloaded_dt.filter(|_| source_ok) {
                    let expires = expires.filter(|_| applied);
                    store::set_download(tx, &feed, at, expires)?;
                    floor = Some(super::schedule::expires_floor(Some(at), expires));
                }
                let now_ts = clock.now_ts();
                let summary_day = now_ts.get(..10).unwrap_or(&now_ts);
                let active_total_for_summary = if let Some(sr) = &store_row {
                    sr.open.iter().fold(0u64, |a, b| a.saturating_add(*b))
                } else {
                    store::open_totals(tx, &feed)?.total()
                };
                let active_sigs_for_summary = if applied {
                    sig_total
                } else {
                    super::suricata_sigs::active_count(tx, &feed)?
                };
                let (applied_inc, held_inc, rejected_inc) = match status {
                    // The daily counts are the provider's updates, and edits that are applied.
                    _ if replayed.as_ref().is_some_and(|r| r.due.parser || !applied) => (0, 0, 0),
                    RunStatus::Accepted | RunStatus::EntriesExpired => (1, 0, 0),
                    RunStatus::Held => (0, 1, 0),
                    RunStatus::Rejected => (0, 0, 1),
                };
                store::upsert_daily_summary(
                    tx,
                    &feed,
                    summary_day,
                    if applied { added.total() } else { 0 },
                    if applied { removed.total() } else { 0 },
                    active_total_for_summary,
                    active_sigs_for_summary,
                    applied_inc,
                    held_inc,
                    rejected_inc,
                    parse.errors,
                    &now_ts,
                )?;
                if applied && is_download_feed && confirms_format && source_ok {
                    store::set_confirmed_format(tx, &feed, Some(run.params.format.as_str()))?;
                }
                let held_key = format!("feed_held:{feed}");
                match status {
                    RunStatus::Accepted => {
                        if source_run {
                            let key = replay::alert_key(&feed);
                            alerts.resolve_in(tx, &key, Some(&json!({"run": run_id})), &mut ch)?;
                        }
                        if accepts_version {
                            store::set_held_since(tx, &feed, None)?;
                            alerts.resolve_in(tx, &held_key, Some(&json!({"run": run_id})), &mut ch)?;
                        }
                        // policy_drops (feeds.md §8); an import isn't the feed's set of rules.
                        let (new_counts, samples) = if work_is_import {
                            (BTreeMap::new(), vec![])
                        } else {
                            update_policy_drops(tx, &feed, run_id, &drops, &clock.now_ts())?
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
                    // The feed's own updates have not been refused, and a waiting one still waits.
                    RunStatus::Held | RunStatus::Rejected
                        if replayed.is_some() || matches!(gate, Some("source_missing" | "source_unreadable")) =>
                    {
                        let details = json!({
                            "run": run_id, "status": status.as_str(), "gate": gate, "reason": error,
                            "added": added, "removed": removed, "changes": replay_changes,
                        });
                        alerts.raise_in(tx, &replay::alert(&feed, &feed_name, status, details), &mut ch)?;
                    }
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
                        match super::pending::read(tx, &modules, &feed, &update_gates, is_download_feed) {
                            Ok(pending) => details["pending_update"] = json!(pending),
                            // A damaged download cannot undo an unrelated import's terminal rejection.
                            Err(e) if work_is_import && gate == Some("import_stale") && e.downcast_ref().is_some_and(unreadable_value) => {}
                            Err(e) => return Err(e),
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
                Ok(crate::store::publish::Decision::Publish((ch, bundles, floor, sig_changed)))
                })?;
                let (ch, bundles, floor, sig_changed) = published.value;
                alerts.committed(&ch);
                // On the writer, right after the commit: the UI's `feed_run` notes follow commit
                // order (`web::events` module docs).
                coalesced.feed_run(event);
                Ok::<_, anyhow::Error>((ch, bundles, floor, sig_changed))
            })
            .await;
        let (ch, bundles, floor, sig_changed) = match written {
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
                Err(e) if e.downcast_ref::<StaleReplay>().is_some() => {
                    tracing::info!(feed = %self.feed, run = run.run_id,
                        "the feed changed while its file was read with a new parser; it is looked at again");
                    match replaying || matches!(self.work, Work::Regate { .. }) {
                        true => state.feeds.recheck_when_free(&self.feed),
                        // Its source is asked, or its saved file read, again.
                        false => state.feeds.ask_again(&self.feed),
                    }
                    self.accept_again();
                    // The guard forgets the run, which published nothing.
                    return Ok(());
                }
                Err(e) => return Err(e),
            },
        };
        self.guard.finished();
        // A replay checks what a listing leaves, and one that waits for approval is judged again
        // for the entries as they are now.
        let mut again = mixed || (outdated && !source_run);
        if applied && !source_run && !again {
            let f = self.feed.clone();
            let newest = state
                .db
                .read(move |c| Ok::<_, anyhow::Error>(store::newest_replay(c, &f)?))
                .await;
            // The run is stored: a failed read only means another look.
            again = newest.map_or(true, |r| r.is_some_and(|r| r.status == Some(RunStatus::Held)));
        }
        if applied && !replaying && again {
            state.feeds.recheck_when_free(&self.feed);
        } else if applied && replaying {
            // An update that waited for the same review needs none any more.
            state.feeds.regate_when_free(&self.feed);
        }
        if let Some(v) = state.entries.registry().view(dir).filter(|_| applied) {
            super::maintain::after_publish(&state, &v);
        }
        if let Some(floor) = floor {
            state.feeds.set_floor(&self.feed, floor);
        }
        state.alerts.announce(ch);
        if entries_changed || sig_changed {
            state.feeds.dirty().mark(&bundles, &self.feed);
        }
        if entries_changed && bundles.is_empty() {
            crate::compiler::warn::unassigned_feed_updated(&crate::compiler::BuildCx::of(&state), &self.feed)
                .await;
        }
        let (added_total, removed_total) = (added.total(), removed.total());
        if status == RunStatus::Held && hold_begins {
            tracing::warn!(feed = %self.feed, run = event_run, status = status.as_str(), kind = kind.as_str(),
                added = added_total, removed = removed_total, "feed run stored");
        } else {
            tracing::info!(feed = %self.feed, run = event_run, status = status.as_str(), kind = kind.as_str(),
                added = added_total, removed = removed_total, "feed run stored");
        }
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

/// True when an expiry sweep has something to close: an open `aggregate` entry (or original
/// Suricata signature) dropped at or before its cut-off, or to mark again ([`Plan::wrong_after`]).
async fn expiry_candidates(state: &SharedState, feed: &str, params: &IngestParams) -> bool {
    let wrong_after = state.clock.wrong_after().as_microsecond();
    let has_entry_expiry = state.entries.registry().live(feed).is_some_and(|view| {
        expiry_cutoffs(params, &state.clock)
            .iter()
            .zip(view.dropped_min)
            .any(|(cut, min)| {
                cut.zip(min)
                    .is_some_and(|(cut, min)| min <= cut || min > wrong_after)
            })
    });
    if has_entry_expiry {
        return true;
    }
    if let Some(d) = params.suricata_expire_after() {
        let cutoff = ts(&state.clock.window_start(d));
        let wrong_after = ts(&state.clock.wrong_after());
        let f = feed.to_string();
        return state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(super::suricata_sigs::has_expired(c, &f, &cutoff, &wrong_after)?)
            })
            .await
            .unwrap_or(false);
    }
    false
}

/// The cut-off of an expiry sweep per rule type, in microseconds: an `aggregate` entry dropped
/// at or before it has been gone for `expire_after`.
fn expiry_cutoffs(params: &IngestParams, clock: &crate::clock::Clock) -> PerType<Option<i64>> {
    let mut out = [None; 3];
    for t in picket_rules::RuleType::ALL {
        out[type_index(t)] = params
            .expire_after(t)
            .map(|d| clock.window_start(d).as_microsecond());
    }
    out
}

/// Lets a parser read about [`STEP_BYTES`] more of its file; `Some` when it is done.
pub(super) async fn parse_step(parser: &mut Parser) -> Result<Option<Parsed>> {
    let mut read = 0u64;
    while read < STEP_BYTES {
        match parser.rx.recv().await {
            Some(Msg::Progress(n)) => read = read.saturating_add(n),
            Some(Msg::Done(r)) => {
                return (*r).map(Some).map_err(|e| match e {
                    ParseFailed::File(msg) => anyhow::Error::new(Unreadable(msg)),
                    ParseFailed::Other(msg) => anyhow!(msg),
                    ParseFailed::Store(e) => anyhow::Error::new(e),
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
    now: &str,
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
        params![feed, run, now],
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

    /// A saved list's run ([`super::manual::run`]): what it publishes shows to the builds that
    /// start after it.
    fn runs_beside(&self) -> bool {
        true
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
                    self.job_failed(&e).await;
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

impl Run {
    /// True when another parser version read the feed's entries, or some of them.
    fn outdated(&self) -> bool {
        self.entries_version.is_some_and(|v| v != Some(PARSER_VERSION))
    }

    /// True when every entry `listing` finds was read with the run's format settings.
    fn lines_known(&self, listing: Listing) -> bool {
        let replaced = matches!(
            listing,
            Listing::Replay(Replay {
                replace_all: true,
                ..
            })
        );
        !replaced
            && self
                .prev_params
                .as_ref()
                .is_some_and(|p| !p.mixed_settings() && !p.format_changed(&self.params))
    }
}

impl IngestJob {
    /// What follows a failed job. A manual feed's saved file is run again in a minute, unless a run
    /// has read it by then ([`super::manual::run`]); a provider's file is asked for again
    /// after a backoff ([`super::JobGuard`]). A run that read the feed's file again is stored: a
    /// parser replay, which does not start again by itself then, or one for an edit, which does
    /// later ([`super::Feeds::reingest_failed`]). One that met a damaged store waits for the
    /// rebuild instead.
    async fn job_failed(&mut self, error: &anyhow::Error) {
        let kind = match self.work {
            Work::Replay { .. } => RunKind::Replay,
            Work::Reingest => RunKind::Reingest,
            Work::Download(_) => {
                let at = self.state.clock.now() + jiff::SignedDuration::from_mins(1);
                self.state.feeds.retry_manual(&self.feed, at);
                return;
            }
            Work::Regate { .. } if !self.state.scheduler.heavy.is_closed() => {
                // Its row says what it waits for, as before.
                self.state.feeds.reingest_failed(&self.state, &self.feed);
                return;
            }
            Work::Accept { .. } if !self.state.scheduler.heavy.is_closed() => {
                // The disk was full, say, or the feed's store is rebuilt first. Its runs are counted.
                self.accept_again();
                return;
            }
            _ => return,
        };
        let state = &self.state;
        let live = state.entries.registry().live(&self.feed);
        if live.is_some_and(|v| state.entries.registry().is_damaged(v.dir))
            || state.scheduler.heavy.is_closed()
        {
            return;
        }
        if kind == RunKind::Reingest {
            state.feeds.reingest_failed(state, &self.feed);
        }
        let (Some(run), Some(want)) = (self.guard.run(), self.set_up_with.take()) else {
            return;
        };
        let Some(def) = state.feeds.def(&self.feed) else {
            return;
        };
        let (alerts, now) = (state.alerts.clone(), state.clock.now_ts());
        let modules = state.config.modules.clone();
        let error = crate::util::sanitize_for_message(&format!("{error:#}"), 1000);
        let stored = state
            .db
            .write(move |c| {
                let failed = replay::Failed {
                    kind,
                    run,
                    error: &error,
                    now: &now,
                };
                replay::record_failure(c, &modules, &alerts, &def, &want, &failed)
            })
            .await;
        match stored {
            Ok(Some(ch)) => {
                self.guard.finished();
                state.alerts.announce(ch);
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(feed = %self.feed, run, error = %format!("{e:#}"),
                "cannot store why reading a feed's file again failed"),
        }
    }

    /// Tries an accept again later, whose run stored nothing.
    fn accept_again(&self) {
        if let Work::Accept { run_id, blob } = &self.work {
            let feeds = &self.state.feeds;
            feeds.accept_later(&self.state, &self.feed, *run_id, blob.clone());
        }
    }

    /// An accept that applied nothing: the update waits for the admin again, also after a restart.
    async fn accept_ended(&mut self) {
        let Work::Accept { run_id: run, .. } = self.work else {
            return;
        };
        let feed = self.feed.clone();
        let cleared = self
            .state
            .db
            .write(move |c| Ok::<_, anyhow::Error>(store::end_accept(c, &feed, run)?));
        if let Err(e) = cleared.await {
            tracing::warn!(feed = %self.feed, error = %format!("{e:#}"), "cannot forget an accept that has ended");
        }
    }

    async fn finish_parse(&mut self, parsed: Parsed) -> anyhow::Result<Phase> {
        let mut run = self.run.take().context("no run")?;
        run.parse = ParseSummary::from_stats(&parsed.stats);
        run.parse.misp_type = parsed.misp_type;
        if run.replay.as_ref().is_some_and(|r| r.due.source.is_none()) {
            // There is no file to say it; the feed's imports did.
            run.parse.misp_type.clone_from(&run.prev_misp_type);
        }
        run.policy_counts = parsed.counts;
        run.drops = parsed.drops;
        run.staged_sigs = parsed.suricata_sigs;
        let reg = self.state.entries.registry();
        let import = matches!(self.work, Work::Import { .. });
        let skip_entry_gates = run.manual || import;
        let pushed = parsed.collapse.pushed().max(run.staged_sigs.len() as u64);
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
                    self.accept_ended().await;
                    self.guard.finished();
                    return Ok(Step::Done);
                }
                let run = self.run.as_ref().context("no run")?;
                self.phase = match (&run.blob, &run.refusal) {
                    (Some(b), None) => Phase::Parse(self.parser(Some(b), run)),
                    // Only imports to read again.
                    (None, None) if run.replay.is_some() => Phase::Parse(self.parser(None, run)),
                    _ => Phase::Gates,
                };
                Ok(Step::More)
            }
            Phase::Parse(mut p) => {
                let reread = matches!(self.work, Work::Replay { .. } | Work::Reingest);
                self.phase = match parse_step(&mut p).await {
                    Ok(None) => Phase::Parse(p),
                    Ok(Some(parsed)) => self.finish_parse(parsed).await?,
                    Err(e) if reread && e.downcast_ref::<Unreadable>().is_some() => {
                        let run = self.run.as_mut().context("no run")?;
                        run.refusal = Some(("source_unreadable", format!("{e:#}")));
                        Phase::Gates
                    }
                    Err(e) => {
                        return Err(match e.downcast::<crate::store::StoreError>() {
                            Ok(e) => self.store_failed(e),
                            Err(e) => e,
                        });
                    }
                };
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
                    Ok(Some(parsed)) => {
                        if let Some(run) = self.run.as_mut() {
                            run.held_sigs = Some(parsed.suricata_sigs);
                        }
                        Phase::CollapseHeld(Box::new(parsed.collapse))
                    }
                    // A held download that cannot be read can never be compared with: this run
                    // holds afresh, as one beyond the held run's limit does, and supersedes it.
                    Err(e) if e.downcast_ref::<Unreadable>().is_some() => {
                        tracing::warn!(feed = %self.feed, error = %format!("{e:#}"),
                            "the held download cannot be read; the new download is held in its place");
                        self.after_count_held(None).await?
                    }
                    Err(e) => return Err(e),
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
                    self.after_count_held(Some(ch)).await?
                } else {
                    Phase::DiffHeld(d)
                };
                Ok(Step::More)
            }
            Phase::Review(r) => {
                let (r, changes) = off(r, |r| r.step(ENTRIES_PER_STEP)).await?;
                self.phase = match changes? {
                    None => Phase::Review(r),
                    Some(changes) => self.reviewed(changes).await?,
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
    use super::*;

    /// #135 item 59: a pass the parser ends early is read through when it is dropped, so the
    /// hash check at the end of the text still fails a changed file, and passes a whole one.
    #[test]
    fn a_pass_ended_early_still_checks_the_hash() {
        let d = tempfile::tempdir().unwrap();
        let check = |text: &str| {
            let b3 = blake3::hash("genuine\n".repeat(1000).as_bytes())
                .to_hex()
                .to_string();
            let p = crate::blobs::path(d.path(), &b3).unwrap();
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text.repeat(1000)).unwrap();
            let (tx, _rx) = tokio::sync::mpsc::channel(8);
            let failed = std::rc::Rc::new(std::cell::RefCell::new(None));
            let mut r = Progress {
                inner: crate::blobs::open_text(d.path(), &b3).unwrap(),
                tx,
                unreported: 0,
                failed: failed.clone(),
                ended: false,
            };
            let mut buf = [0u8; 16];
            assert_eq!(std::io::Read::read(&mut r, &mut buf).unwrap(), 16);
            assert!(failed.borrow().is_none());
            drop(r);
            failed.borrow_mut().take()
        };
        assert!(matches!(check("tampered\n"), Some(ParseFailed::File(_))));
        assert!(check("genuine\n").is_none());
    }
}
