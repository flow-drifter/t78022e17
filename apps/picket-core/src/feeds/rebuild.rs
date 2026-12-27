//! The rebuild of a feed whose stored entries are damaged (docs/decisions/0003-feed-storage.md,
//! Rebuild; 0060 §5): a heavy-lane job of the feed, in bounded steps.
//!
//! 1. **Setup** (one transaction): the store is still the feed's and still damaged; the mark is
//!    written to its row, so a restart goes on with the rebuild; a run id is taken and
//!    registered; the store's segment rows and the downloads the feed still keeps are read.
//! 2. **Salvage**: every record the files still give, the newest state of each entry, the open
//!    ones written as one segment under `staging/`.
//! 3. **Replay**: the kept files since the last full replacement, oldest first, each parsed
//!    with the format, format options, rule-type eligibility, and rule policy that accepted
//!    that file (intersected with the accepted view's current modes and policy). Replaying
//!    the replacement closes older salvaged entries missing from its file. The newest accepted
//!    source run, when its blob is still kept, is the feed's listing (`Listing::Full`); if its
//!    blob is missing, older source files replay only as `Listing::Recover` so salvaged state
//!    remains authoritative. Accepted imports with no newer source run replay as
//!    `Listing::RecoverImport` with their original run reference and timestamp. Other retained
//!    files replay as `Listing::Recover` and only give back lost entries of `aggregate` types.
//!    No gate judges any replay. A kept file that is gone, or cannot be read (damaged, or its
//!    text fails its hash check), is left out and counted in the run's summary.
//! 4. **The base**: the open entries, as one segment.
//! 5. **Publish** (one transaction): the base replaces every segment and the floor moves to the
//!    rebuild's run (`store::control::publish_rebuild`); the run is recorded with kind
//!    `rebuild` and with what the files still gave; `feed_rebuilt` is raised. The feed's
//!    bundles are built again: one whose last build read an older run of the feed gets a full
//!    build (`compiler::build`).
//!
//! A rebuild that fails has published nothing. The feed stays damaged, its reads keep failing,
//! and the rebuild starts again after [`RETRY`] ([`spawn_watch`]). The store of a deleted feed is
//! not rebuilt: nothing reads its head, and a rebuild would end what its versions can still be
//! asked about.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::params;
use serde_json::json;

use super::ingest::{
    self, ENTRIES_PER_STEP, Parser, STEP_BYTES, blocking, counts_of, modes_of, off, policy_drops_of,
};
use super::store::{self, RunRow, SOURCE_KINDS_SQL};
use super::types::{
    IngestParams, ParseSummary, PolicyCounts, RebuildSummary, RunKind, RunStatus, TypeCounts,
};
use crate::alerts::{Changes as AlertChanges, RaiseSpec, Severity};
use crate::config::model::{FeedFormat, FormatOptions, Mode, PolicyOption, RulePolicy};
use crate::scheduler::{BoxFuture, HeavyJob, Priority, Step, Submitted};
use crate::state::SharedState;
use crate::store::control::{self, Head, Placed, SegKind, SegRow, Temp};
use crate::store::feed::{FeedView, PerType};
use crate::store::maintain::{Salvaged, Salvager};
use crate::store::record::{Rec, RunRef};
use crate::store::run::{Collapse, DeltaWriter, Join, Joined, Listing, Plan, StagedSet};
use crate::store::segment::{SegMeta, Segment};
use crate::store::view::Rewrite;

/// How long after a rebuild that failed, or could not be queued, the next one starts.
const RETRY: Duration = Duration::from_secs(600);

/// Asks for the rebuild of every damaged store of a live feed. True when there is one.
pub fn request(state: &SharedState) -> bool {
    let reg = state.entries.registry();
    let mut any = false;
    for dir in reg.damaged() {
        let Some(view) = reg.view(dir) else { continue };
        if view.closed_run.is_some() {
            continue;
        }
        any = true;
        state.feeds.want_rebuild(state, &view.feed_id);
    }
    any
}

/// Starts the task that rebuilds damaged stores: at start (a store that did not load, or whose
/// rebuild a stop interrupted), whenever a reader finds damage, and again after [`RETRY`] while
/// a store is still damaged.
pub fn spawn_watch(state: &SharedState) {
    let found = Arc::new(tokio::sync::Notify::new());
    let hook = found.clone();
    state.entries.registry().on_damage(move || hook.notify_one());
    let s = state.clone();
    tokio::spawn(async move {
        loop {
            let waiting = request(&s);
            tokio::select! {
                () = s.shutdown.cancelled() => return,
                () = found.notified() => {}
                () = tokio::time::sleep(RETRY), if waiting => {}
            }
        }
    });
}

/// Queues the rebuild of a feed the caller holds busy. A job the heavy lane refuses frees it;
/// the watch asks again.
pub(super) fn submit(state: &SharedState, feed: &str) {
    let job = RebuildJob {
        state: state.clone(),
        feed: feed.to_string(),
        guard: super::JobGuard::new(state.clone(), feed),
        phase: Phase::Setup,
        run: None,
    };
    if state.scheduler.heavy.submit(Priority::P1, Box::new(job)) == Submitted::Dropped
        && !state.scheduler.heavy.is_closed()
    {
        tracing::warn!(feed = %feed, "the heavy lane is full; the feed's rebuild waits");
    }
}

/// The effective parse and eligibility configuration a kept file contributed under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParseKey {
    format: FeedFormat,
    /// Effective: what the format does not have is left out.
    options: FormatOptions,
    /// Per-type effective mode (`[dns, ip, browser]`): `Drop` prevents staging rules of that type.
    modes: [Mode; 3],
    /// `[redirects, client_rules, browser_changes]`: `true` = Keep, `false` = Drop.
    policy_keep: [bool; 3],
}

impl std::hash::Hash for ParseKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::mem::discriminant(&self.format).hash(state);
        self.options.hash(state);
        for m in self.modes {
            std::mem::discriminant(&m).hash(state);
        }
        self.policy_keep.hash(state);
    }
}

impl ParseKey {
    /// Effective parse settings for replaying a historical run `row` into a view whose accepted
    /// parameters are `current`.
    fn for_row(row: &IngestParams, current: &IngestParams, source: bool, listing: bool) -> Self {
        let modes = [
            picket_rules::RuleType::Dns,
            picket_rules::RuleType::Ip,
            picket_rules::RuleType::Browser,
        ]
        .map(|t| {
            let r = row.mode(t);
            let cur = current.mode(t);
            if !source {
                // Imports only accept `Aggregate` types, and recovery only restores `Aggregate` types.
                if r == Mode::Aggregate && cur == Mode::Aggregate {
                    Mode::Aggregate
                } else {
                    Mode::Drop
                }
            } else if listing {
                if r == Mode::Drop { Mode::Drop } else { cur }
            } else if r != Mode::Drop && cur == Mode::Aggregate {
                Mode::Aggregate
            } else {
                Mode::Drop
            }
        });
        let keep = |a: Option<PolicyOption>, b: Option<PolicyOption>| {
            a == Some(PolicyOption::Keep) && b == Some(PolicyOption::Keep)
        };
        let policy_keep = [
            keep(row.rule_policy.redirects, current.rule_policy.redirects),
            keep(row.rule_policy.client_rules, current.rule_policy.client_rules),
            keep(
                row.rule_policy.browser_changes,
                current.rule_policy.browser_changes,
            ),
        ];
        Self {
            format: row.format,
            options: row.format_options.effective(row.format),
            modes,
            policy_keep,
        }
    }

    fn all_dropped(&self) -> bool {
        self.modes.iter().all(|&m| m == Mode::Drop)
    }

    fn any_type_removed(&self, removed: &TypeCounts) -> bool {
        [
            picket_rules::RuleType::Dns,
            picket_rules::RuleType::Ip,
            picket_rules::RuleType::Browser,
        ]
        .into_iter()
        .enumerate()
        .any(|(i, t)| self.modes[i] != Mode::Drop && removed.get(t) > 0)
    }

    fn apply_to(&self, base: &IngestParams) -> IngestParams {
        let opt = |keep: bool| {
            Some(if keep {
                PolicyOption::Keep
            } else {
                PolicyOption::Drop
            })
        };
        let mut p = base.clone();
        p.format = self.format;
        p.format_options = self.options;
        p.modes.dns.mode = self.modes[0];
        p.modes.ip.mode = self.modes[1];
        p.modes.browser.mode = self.modes[2];
        p.rule_policy = RulePolicy {
            redirects: opt(self.policy_keep[0]),
            client_rules: opt(self.policy_keep[1]),
            browser_changes: opt(self.policy_keep[2]),
        };
        p
    }
}

/// An accepted import with no newer source listing, replayed with its own run metadata.
#[derive(Clone, Copy)]
struct ImportReplay {
    /// The newest run carrying this `(blob, parse)` after the listing boundary.
    seen: RunRef,
    /// Earliest post-listing run timestamp for this `(blob, parse)`, used as the default
    /// `first_seen` for lines without an explicit `picket-first-seen` directive.
    first_at: i64,
}

/// A kept download or import to apply again.
struct Replay {
    source_run: u64,
    /// See [`ReplayRow::judged`].
    judged: bool,
    /// The run whose listing it is ([`ReplayRow::observed`]).
    observed: u64,
    blob: String,
    parse: ParseKey,
    /// The feed's newest accepted source run (when its blob is retained): its authoritative listing.
    listing: bool,
    /// An accepted import with no newer source listing (either after the newest listing, or in
    /// an import-only feed).
    import: Option<ImportReplay>,
    /// Default `first_seen` timestamp for lines without an explicit `picket-first-seen` directive
    /// on non-listing replays.
    parse_at: i64,
}

struct ReplayRow {
    id: u64,
    /// The current parser has read this file before, for this feed.
    judged: bool,
    /// The run that read the file from its source: `id`, or what a parser replay read again.
    observed: u64,
    blob: String,
    source: bool,
    params: Option<IngestParams>,
    noop_import: bool,
    at: i64,
}

fn load_closing_runs(
    c: &rusqlite::Connection,
    feed: &str,
    from_id: u64,
) -> rusqlite::Result<Vec<(u64, TypeCounts)>> {
    let mut st = c.prepare(
        "SELECT id, status, removed_json
         FROM feed_runs
         WHERE feed_id = ?1 AND id >= ?2
           AND (status = 'entries_expired'
                OR (status = 'accepted' AND coalesce(kind, 'download') <> 'import'))
         ORDER BY id",
    )?;
    st.query_map(params![feed, from_id], |r| {
        let id: u64 = r.get(0)?;
        let status: String = r.get(1)?;
        let removed: TypeCounts = r
            .get::<_, Option<String>>(2)?
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default();
        Ok((id, status, removed))
    })?
    .filter_map(|res| match res {
        Ok((id, status, removed)) if status == "entries_expired" || removed.total() > 0 => {
            Some(Ok((id, removed)))
        }
        Ok(_) => None,
        Err(e) => Some(Err(e)),
    })
    .collect()
}

fn load_replay_rows(
    c: &rusqlite::Connection,
    feed: &str,
    from_id: u64,
    fallback_at: i64,
) -> rusqlite::Result<Vec<ReplayRow>> {
    let mut st = c.prepare(&format!(
        "SELECT id, blob, {SOURCE_KINDS_SQL}, params_json, parse_json,
                coalesce(confirmed_at, downloaded_at, updated_at), observed_run, parser_version
         FROM feed_runs
         WHERE feed_id = ?1 AND status = 'accepted' AND id >= ?2 AND blob IS NOT NULL
           AND EXISTS (SELECT 1 FROM blobs b WHERE b.blake3 = feed_runs.blob)
         ORDER BY id"
    ))?;
    st.query_map(params![feed, from_id], |r| {
        let source: bool = r.get(2)?;
        let params_json: Option<String> = r.get(3)?;
        let parse_json: Option<String> = r.get(4)?;
        let at_text: Option<String> = r.get(5)?;
        let params = params_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<IngestParams>(j).ok());
        let noop_import = !source
            && parse_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<ParseSummary>(j).ok())
                .is_some_and(|p| p.kept <= p.import_skipped.map_or(0, |s| s.total()));
        let at = at_text
            .as_deref()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .map(jiff::Timestamp::as_microsecond)
            .unwrap_or(fallback_at);
        let id = r.get(0)?;
        Ok(ReplayRow {
            id,
            judged: r.get::<_, Option<i64>>(7)? == Some(picket_rules::formats::PARSER_VERSION),
            observed: r.get::<_, Option<u64>>(6)?.unwrap_or(id),
            blob: r.get(1)?,
            source,
            params,
            noop_import,
            at,
        })
    })?
    .collect()
}

fn has_closing_between(closing_runs: &[(u64, TypeCounts)], lo: u64, hi: u64, parse: &ParseKey) -> bool {
    closing_runs
        .iter()
        .any(|(cid, removed)| *cid > lo && *cid < hi && parse.any_type_removed(removed))
}

/// Replay the last replacement and the newest accepted source listing (when its blob is present)
/// at their original positions. Other retained files since the replacement are needed once per
/// effective parse configuration; imports with no newer source listing are kept with their run
/// metadata so recovery preserves both their undropped state and their timestamps.
fn kept_replays(
    c: &rusqlite::Connection,
    feed: &str,
    from: Option<u64>,
    fallback: &IngestParams,
    fallback_at: i64,
) -> rusqlite::Result<VecDeque<Replay>> {
    struct PostEntry {
        first_id: u64,
        first_at: i64,
        idx: usize,
    }
    let from_id = from.unwrap_or(0);
    let latest_source_id: Option<u64> = c.query_row(
        &format!(
            "SELECT max(id) FROM feed_runs
             WHERE feed_id = ?1 AND status = 'accepted' AND id >= ?2 AND {SOURCE_KINDS_SQL}"
        ),
        params![feed, from_id],
        |r| r.get(0),
    )?;
    let closing_runs = load_closing_runs(c, feed, from_id)?;
    let rows = load_replay_rows(c, feed, from_id, fallback_at)?;
    // Only the newest accepted source run may replay as `Listing::Full`. If its blob was
    // lost, an older source blob replays as `Listing::Recover` so salvaged state stays intact.
    let listing_id = rows
        .iter()
        .rev()
        .find(|r| r.source)
        .map(|r| r.id)
        .filter(|&id| Some(id) == latest_source_id);
    // A parser replay is no newer than the file it read again.
    let listed_at = rows
        .iter()
        .find(|r| Some(r.id) == latest_source_id)
        .map(|r| r.observed)
        .or(latest_source_id);
    let parse_of = |r: &ReplayRow, as_listing: bool| {
        ParseKey::for_row(
            r.params.as_ref().unwrap_or(fallback),
            fallback,
            r.source,
            as_listing,
        )
    };
    let mut pinned_ids = HashSet::new();
    let mut covered_min_id: HashMap<(String, ParseKey), u64> = HashMap::new();
    for r in &rows {
        if from == Some(r.id) || listing_id == Some(r.id) {
            pinned_ids.insert(r.id);
            covered_min_id
                .entry((r.blob.clone(), parse_of(r, false)))
                .and_modify(|id| *id = (*id).min(r.id))
                .or_insert(r.id);
        }
    }
    let mut post_by_key: HashMap<(String, ParseKey), PostEntry> = HashMap::new();
    let mut pre_by_key: HashMap<(String, ParseKey), (i64, usize)> = HashMap::new();
    for (idx, r) in rows.iter().enumerate() {
        let parse = parse_of(r, false);
        if pinned_ids.contains(&r.id) || r.noop_import || parse.all_dropped() {
            continue;
        }
        let key = (r.blob.clone(), parse);
        if !r.source && listed_at.is_none_or(|l| r.id > l) {
            post_by_key
                .entry(key)
                .and_modify(|e| {
                    e.first_at = e.first_at.min(r.at);
                    e.idx = idx;
                })
                .or_insert(PostEntry {
                    first_id: r.id,
                    first_at: r.at,
                    idx,
                });
        } else {
            pre_by_key
                .entry(key)
                .and_modify(|(first_at, latest)| {
                    *first_at = if has_closing_between(&closing_runs, rows[*latest].id, r.id, &parse) {
                        r.at
                    } else {
                        (*first_at).min(r.at)
                    };
                    *latest = idx;
                })
                .or_insert((r.at, idx));
        }
    }
    let mut chosen: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| pinned_ids.contains(&r.id).then_some(i))
        .collect();
    let mut post_replays: HashMap<usize, ImportReplay> = HashMap::new();
    let mut pre_parse_at: HashMap<usize, i64> = HashMap::new();
    for entry in post_by_key.values() {
        chosen.push(entry.idx);
        let r = &rows[entry.idx];
        post_replays.insert(
            entry.idx,
            ImportReplay {
                seen: RunRef { id: r.id, at: r.at },
                first_at: entry.first_at,
            },
        );
    }
    for (key, (first_at, idx)) in pre_by_key {
        let pre_id = rows[idx].id;
        let suppressed_by_pin = covered_min_id.get(&key).is_some_and(|&pin_id| {
            pin_id <= pre_id || has_closing_between(&closing_runs, pre_id, pin_id, &key.1)
        });
        let suppressed_by_post = post_by_key
            .get(&key)
            .is_some_and(|post| has_closing_between(&closing_runs, pre_id, post.first_id, &key.1));
        if suppressed_by_pin || suppressed_by_post {
            continue;
        }
        chosen.push(idx);
        pre_parse_at.insert(idx, first_at);
    }
    chosen.sort_unstable();
    Ok(chosen
        .into_iter()
        .map(|i| {
            let r = &rows[i];
            let listing = listing_id == Some(r.id);
            let import = post_replays.get(&i).copied();
            let parse_at = import
                .map(|imp| imp.first_at)
                .or_else(|| pre_parse_at.get(&i).copied())
                .unwrap_or(r.at);
            Replay {
                source_run: r.id,
                judged: r.judged,
                observed: r.observed,
                blob: r.blob.clone(),
                parse: parse_of(r, listing),
                listing,
                import,
                parse_at,
            }
        })
        .collect())
}

/// A segment under `staging/`: the salvaged entries, or what one replay changed.
struct Piece {
    seg: Arc<Segment>,
    meta: SegMeta,
    tmp: Temp,
}

/// What setup found, and the state the replays work on.
struct Run {
    params: IngestParams,
    /// Each profile's `$ctag` value, for the notices.
    profile_tags: Vec<String>,
    feed_name: String,
    run: RunRef,
    dir: u64,
    why: String,
    /// What the store's rows said before the damage.
    records_expected: u64,
    entries_before: u64,
    /// The feed's latest applied run: what its entries were read with.
    prev: Option<RunRow>,
    /// The source version the feed's entries stand for.
    version: (Option<String>, Option<String>),
    replays: VecDeque<Replay>,
    replaying: Option<Replay>,
    replayed: u64,
    /// Kept downloads left out: gone, unreadable (damaged, or failing their hash check), or not
    /// read by the current parser before.
    skipped: u64,
    salvaged: Option<Salvaged>,
    pieces: Vec<Piece>,
    open: PerType<u64>,
    by_kind: crate::store::feed::MatchKindCounts,
    listed: PerType<Option<RunRef>>,
    /// The last listing run of each type as the store's row had it: when the feed's listing was
    /// last read from its source, which reading its file again does not change.
    listed_before: PerType<Option<RunRef>>,
    dropped_min: PerType<Option<i64>>,
    added: PerType<u64>,
    removed: PerType<u64>,
    /// The aggregate entries the listing does not hold, and a few of their lines.
    unaccounted: PerType<u64>,
    unaccounted_samples: Vec<String>,
    /// The parse of the newest download.
    parse: ParseSummary,
    staged: Option<StagedSet>,
    /// The base, placed in the feed's directory: none when no entry is left.
    base: Option<(SegRow, Placed, Arc<Segment>)>,
}

impl Run {
    /// The state so far as a view the next replay joins with.
    fn view(&self, feed: &str) -> Arc<FeedView> {
        Arc::new(FeedView {
            segs: self.pieces.iter().map(|p| p.seg.clone()).collect(),
            open: self.open,
            by_kind: self.by_kind,
            listed: self.listed,
            dropped_min: self.dropped_min,
            ..FeedView::empty(self.dir, feed)
        })
    }
}

enum Phase {
    Setup,
    Salvage(Box<(Salvager, Temp)>),
    /// The next download to replay, or the base when none is left.
    Next,
    Parse(Parser),
    Collapse(Box<Collapse>),
    Join(Box<Join>),
    Write(Box<(DeltaWriter, Temp)>),
    Base(Box<(Rewrite, Temp)>),
    Publish,
    Done,
}

/// The heavy job of one rebuild.
pub struct RebuildJob {
    state: SharedState,
    feed: String,
    guard: super::JobGuard,
    phase: Phase,
    run: Option<Run>,
}

fn file_name(seg: &Segment) -> String {
    seg.path()
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl RebuildJob {
    /// False when there is nothing to rebuild (the feed or its store is gone, or whole).
    async fn setup(&mut self) -> Result<bool> {
        let model = self
            .state
            .config
            .model_of(crate::config::EntityKind::Feed)
            .await?;
        let Some(def) = model.feeds.get(&self.feed).cloned() else {
            return Ok(false);
        };
        let reg = self.state.entries.registry().clone();
        let feed = self.feed.clone();
        let now = self.state.clock.now();
        let reg2 = reg.clone();
        let def_for_db = def.clone();
        let clock = self.state.clock.clone();
        let found = self
            .state
            .db
            .write(move |c| {
                let reg = reg2;
                let tx = c.transaction()?;
                if store::purge_pending(&tx, &feed)? {
                    return Ok(None);
                }
                let Some(row) = control::live_store(&tx, &feed)? else {
                    return Ok(None);
                };
                let Some(why) = reg.damage(row.dir).or_else(|| row.damaged.clone()) else {
                    return Ok(None);
                };
                if row.damaged.is_none() {
                    control::set_damaged(&tx, row.dir, Some(&why))?;
                }
                tx.execute(
                    "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, ?2)",
                    params![feed, clock.now_ts()],
                )?;
                let id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT OR REPLACE INTO feed_runs_open(run_id, feed_id, started_at) VALUES (?1, ?2, ?3)",
                    params![id, feed, clock.now_ts()],
                )?;
                let segs = control::segments(&tx, row.dir)?;
                let prev = store::latest_applied(&tx, &feed)?;
                // A settings edit can still be pending or rejected. Restore the accepted view,
                // including its mixed-setting markers and replacement boundary.
                let params = prev.as_ref().and_then(|r| r.params.clone()).unwrap_or_else(|| {
                    let mut params = IngestParams::of(&def_for_db);
                    params.format_options.strict_hostnames = false;
                    params
                });
                let replays = kept_replays(
                    &tx,
                    &feed,
                    prev.as_ref().and_then(RunRow::replay_from),
                    &params,
                    now.as_microsecond(),
                )?;
                // What a new parser makes of a file is judged by a run of its own, a parser replay's
                // for the newest file.
                let (replays, unread): (VecDeque<_>, VecDeque<_>) =
                    replays.into_iter().partition(|r| r.judged);
                let read = |blob: &str| replays.iter().any(|r| r.blob == blob);
                let unread = unread.iter().filter(|r| !read(&r.blob)).count() as u64;
                let version = store::latest_change(&tx, &feed)?
                    .map(|r| (r.version, r.updated_at))
                    .unwrap_or((None, None));
                let profile_tags = store::profile_tags(&tx)?;
                tx.commit()?;
                // From here on the store's rows are the rebuild's to read: a merge or a fold
                // that finishes now drops its result (`maintain::publish`).
                reg.mark_damaged(row.dir, &why);
                Ok::<_, anyhow::Error>(Some((
                    row,
                    why,
                    id,
                    segs,
                    (replays, unread),
                    prev,
                    params,
                    version,
                    profile_tags,
                )))
            })
            .await?;
        let Some((row, why, run_id, segs, (replays, unread), prev, params, version, profile_tags)) = found
        else {
            return Ok(false);
        };
        self.guard.set_run(run_id);
        self.state.feeds.maintain.forget_dir(row.dir);
        tracing::warn!(feed = %self.feed, run = run_id, why = %why, segments = segs.len(), downloads = replays.len(),
            "rebuilding a feed's stored entries");
        let files = segs.iter().map(|s| reg.feed_dir(row.dir).join(&s.file)).collect();
        let tmp = Temp::new(&reg, "salvage");
        let salvager = Salvager::start(reg.fs(), &reg.staging(), files, tmp.path());
        self.run = Some(Run {
            params,
            profile_tags,
            feed_name: def.name.clone(),
            run: RunRef {
                id: u64::try_from(run_id)?,
                at: now.as_microsecond(),
            },
            dir: row.dir,
            why,
            records_expected: segs.iter().fold(0u64, |n, s| n.saturating_add(s.records)),
            entries_before: row.open.iter().fold(0u64, |n, o| n.saturating_add(*o)),
            prev,
            version,
            replays,
            replaying: None,
            replayed: 0,
            skipped: unread,
            salvaged: None,
            pieces: Vec::new(),
            open: [0; 3],
            by_kind: crate::store::feed::MatchKindCounts::default(),
            listed: row.listed,
            listed_before: row.listed,
            dropped_min: [None; 3],
            added: [0; 3],
            removed: [0; 3],
            unaccounted: [0; 3],
            unaccounted_samples: Vec::new(),
            parse: ParseSummary::default(),
            staged: None,
            base: None,
        });
        self.phase = Phase::Salvage(Box::new((salvager, tmp)));
        Ok(true)
    }

    /// A finished segment under `staging/` joins the state.
    async fn piece(&mut self, tmp: Temp, meta: SegMeta) -> Result<()> {
        if meta.records == 0 {
            return Ok(());
        }
        let fs = self.state.entries.registry().fs().clone();
        let path = tmp.path().to_path_buf();
        let seg = blocking(move || Segment::open(&fs, &path, None)).await??;
        let run = self.run.as_mut().context("no rebuild")?;
        run.pieces.push(Piece { seg, meta, tmp });
        Ok(())
    }

    /// Starts the next replay, or the base when every kept download is applied.
    async fn next(&mut self) -> Result<Phase> {
        let reg = self.state.entries.registry().clone();
        let run = self.run.as_mut().context("no rebuild")?;
        run.staged = None;
        while let Some(replay) = run.replays.pop_front() {
            if !crate::blobs::try_has_text(&self.state.data_dir, &replay.blob)? {
                tracing::warn!(feed = %self.feed, blob = %replay.blob, "a kept download is gone; the rebuild goes on without it");
                run.skipped += 1;
                continue;
            }
            let parser = ingest::spawn_parser(
                reg.fs().clone(),
                reg.staging(),
                self.state.data_dir.clone(),
                Some(replay.blob.clone()),
                ingest::Reading {
                    params: replay.parse.apply_to(&run.params),
                    tags: run.profile_tags.clone(),
                    // What a replayed listing, import, or earlier download gives back was seen
                    // when that run read it.
                    run_time: jiff::Timestamp::from_microsecond(match replay.listing {
                        true => run
                            .listed_before
                            .iter()
                            .flatten()
                            .map(|r| r.at)
                            .max()
                            .unwrap_or(run.run.at),
                        false => replay.parse_at,
                    })?,
                },
                None,
            );
            run.replaying = Some(replay);
            return Ok(Phase::Parse(parser));
        }
        // One segment of open entries is the base as it is.
        if run.pieces.len() <= 1 {
            return Ok(Phase::Publish);
        }
        let tmp = Temp::new(&reg, "rebuild");
        let segs: Vec<_> = run.pieces.iter().map(|p| p.seg.clone()).collect();
        let (fs, staging, path) = (reg.fs().clone(), reg.staging(), tmp.path().to_path_buf());
        let rewrite = blocking(move || Rewrite::start(&fs, segs, &path, &staging)).await??;
        Ok(Phase::Base(Box::new((rewrite, tmp))))
    }

    /// The download's entries are staged: they join the state so far.
    async fn join(&mut self, set: StagedSet) -> Result<Phase> {
        let reg = self.state.entries.registry().clone();
        let run = self.run.as_mut().context("no rebuild")?;
        let replay = run.replaying.as_ref().context("no download to join")?;
        let listing = if replay.listing {
            run.parse.errors = run.parse.errors.saturating_add(set.bad_dates);
            run.parse.kept = counts_of(set.by_type).total();
            Listing::Full { replace_all: false }
        } else if let Some(imp) = replay.import {
            Listing::RecoverImport { seen: imp.seen }
        } else {
            Listing::Recover
        };
        let plan = Plan {
            run: run.run,
            modes: modes_of(&run.params),
            listing,
            replayed_replacement: run.params.replay_from.filter(|&id| id == replay.source_run),
            replayed_listing: replay.listing.then_some(replay.observed),
            policy_drops: policy_drops_of(&run.params),
            stored_line: replay
                .listing
                .then(|| super::replay::stored_line(&run.params, !run.params.mixed_settings())),
            wrong_after: i64::MAX,
        };
        let (fs, staging, view) = (reg.fs().clone(), reg.staging(), run.view(&self.feed));
        let (set, join) = blocking(move || {
            let join = Join::start(&fs, &staging, view, Some(&set), plan);
            (set, join)
        })
        .await?;
        run.staged = Some(set);
        Ok(Phase::Join(Box::new(join?)))
    }

    /// The join is done: its counts, and its records as a segment when it changed any.
    async fn joined(&mut self, joined: Joined) -> Result<Phase> {
        let reg = self.state.entries.registry().clone();
        let run = self.run.as_mut().context("no rebuild")?;
        let ch = &joined.changes;
        for t in 0..3 {
            run.added[t] = run.added[t].saturating_add(ch.added[t]);
            run.removed[t] = run.removed[t].saturating_add(ch.removed[t]);
        }
        run.open = ch.open;
        run.by_kind = ch.by_kind;
        run.listed = ch.listed;
        // The listing was read again, not listed again by its source: an entry last seen by
        // "every listing" was last seen at the run the store's row names, as before the damage.
        for t in 0..3 {
            if let (Some(now), Some(before)) = (run.listed[t], run.listed_before[t])
                && now.id == run.run.id
            {
                run.listed[t] = Some(before);
            }
        }
        run.dropped_min = ch.dropped_min;
        if run.replaying.as_ref().is_some_and(|r| r.listing) {
            run.unaccounted = ch.unaccounted;
            run.unaccounted_samples.clone_from(&ch.unaccounted_samples);
        }
        run.replayed += 1;
        run.replaying = None;
        if ch.records == 0 {
            return Ok(Phase::Next);
        }
        let new = joined.new_entries();
        let first_id = match new {
            0 => 0,
            n => self.state.db.write(move |c| control::reserve_ids(c, n)).await?,
        };
        let tmp = Temp::new(&reg, "replay");
        let (fs, staging, path) = (reg.fs().clone(), reg.staging(), tmp.path().to_path_buf());
        let writer = blocking(move || DeltaWriter::start(&fs, joined, first_id, &path, &staging)).await??;
        Ok(Phase::Write(Box::new((writer, tmp))))
    }

    /// The base moves into the feed's directory and is opened, so the final transaction only
    /// has to name it.
    async fn place(&mut self, tmp: Temp, meta: SegMeta) -> Result<()> {
        let reg = self.state.entries.registry().clone();
        let run = self.run.as_mut().context("no rebuild")?;
        let (dir, run_id) = (run.dir, run.run.id);
        let seq = self.state.db.write(|c| control::alloc_seq(c)).await?;
        let base = tokio::task::spawn_blocking(move || -> Result<_> {
            let row = SegRow::of(SegKind::Base.file_name(seq), SegKind::Base, run_id, &meta);
            let placed = control::place(&reg, tmp, dir, &row.file)?;
            let seg = reg.open_segment(dir, &row.file, row.expect())?;
            Ok((row, placed, seg))
        })
        .await
        .context("placing the rebuilt feed's segment stopped")??;
        run.base = Some(base);
        Ok(())
    }

    /// The final transaction, then the announcements.
    async fn publish(&mut self) -> Result<()> {
        // A single segment of open entries (the salvage, when no replay changed a record) is
        // the base as it is.
        if self.run.as_ref().is_some_and(|r| r.base.is_none())
            && let Some(Piece { seg, meta, tmp }) = self.run.as_mut().and_then(|r| r.pieces.pop())
        {
            drop(seg);
            self.place(tmp, meta).await?;
        }
        let mut run = self.run.take().context("no rebuild")?;
        run.pieces.clear();
        let state = self.state.clone();
        let reg = state.entries.registry().clone();
        let feed = self.feed.clone();
        let now = state.clock.now_ts();
        let salvaged = run.salvaged.take().context("a rebuild without its salvage")?;
        let (added, removed, totals) = (counts_of(run.added), counts_of(run.removed), counts_of(run.open));
        let mut parse = std::mem::take(&mut run.parse);
        if parse.misp_type.is_none() {
            parse.misp_type = run
                .prev
                .as_ref()
                .and_then(|p| p.parse.as_ref())
                .and_then(|p| p.misp_type.clone());
        }
        let summary = RebuildSummary {
            why: run.why.clone(),
            records_expected: run.records_expected,
            records_read: salvaged.read,
            entries_before: run.entries_before,
            entries_read: salvaged.open.iter().fold(0u64, |n, o| n.saturating_add(*o)),
            downloads: run.replayed,
            downloads_skipped: run.skipped,
        };
        parse.rebuild = Some(summary.clone());
        let parse_errors = parse.errors;
        let head = Head {
            run: run.run.id,
            changed: true,
            open: run.open,
            by_kind: run.by_kind,
            listed: run.listed,
            dropped_min: run.dropped_min,
        };
        let run_id = i64::try_from(run.run.id)?;
        let dir = run.dir;
        let base = run.base.take();
        let (version, updated_at) = run.version.clone();
        let event = crate::web::events::FeedRunItem {
            feed: feed.clone(),
            run: run_id,
            kind: RunKind::Rebuild.as_str().into(),
            status: RunStatus::Accepted.as_str().into(),
            gate: None,
            version: version.clone(),
            saved_at: None,
            source_run: None,
        };
        let spec = RaiseSpec::new(
            "feed_rebuilt",
            Severity::Warning,
            format!("feed_rebuilt:{feed}"),
            format!(
                "Feed {}: its stored entries were damaged and rebuilt",
                run.feed_name
            ),
            json!({
                "run": run_id,
                "why": summary.why,
                "records_expected": summary.records_expected,
                "records_read": summary.records_read,
                "entries_before": summary.entries_before,
                "entries_read": summary.entries_read,
                "entries_added": added.total(),
                "entries_removed": removed.total(),
                "entries": totals.total(),
                "downloads": summary.downloads,
                "downloads_skipped": summary.downloads_skipped,
            }),
        )
        .feed(feed.clone());
        let params_json = serde_json::to_string(&run.params)?;
        // No file was read with a new parser, so the entries are of the versions they were. A
        // salvaged record can be older than what was lost, though.
        let parser_version = run
            .prev
            .as_ref()
            .map_or(Some(picket_rules::formats::PARSER_VERSION), |p| p.parser_version);
        let lost = summary.records_read < summary.records_expected;
        let unaccounted = (
            counts_of(run.unaccounted),
            std::mem::take(&mut run.unaccounted_samples),
        );
        let parse_json = serde_json::to_string(&parse)?;
        let counts_json = (
            serde_json::to_string(&added)?,
            serde_json::to_string(&removed)?,
            serde_json::to_string(&totals)?,
            serde_json::to_string(&PolicyCounts::new())?,
        );
        let alerts = state.alerts.clone();
        let coalesced = state.events.coalesced().clone();
        let (ch, bundles) = state
            .db
            .write(move |c| {
                // One publication (decision 0003): the base is placed already.
                let published = crate::store::publish::publish(c, Vec::new(), |tx, swaps| {
                if !store::run_open(tx, run_id)? {
                    anyhow::bail!("rebuild run {run_id} is no longer open");
                }
                if store::purge_pending(tx, &feed)? {
                    anyhow::bail!("the feed was deleted while its rebuild worked");
                }
                let old: Vec<String> = control::segments(tx, dir)?
                    .into_iter()
                    .map(|s| s.file)
                    .collect();
                let row = control::publish_rebuild(tx, dir, base.as_ref().map(|b| &b.0), &head)?;
                tx.execute(
                    "INSERT INTO feed_runs(id, feed_id, version, updated_at, downloaded_at, confirmed_at, status,
                        added_json, removed_json, total_json, policy_dropped_json, kind, params_json, parse_json,
                        parser_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5, 'accepted', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        run_id,
                        feed,
                        version,
                        updated_at,
                        now,
                        counts_json.0,
                        counts_json.1,
                        counts_json.2,
                        counts_json.3,
                        RunKind::Rebuild.as_str(),
                        params_json,
                        parse_json,
                        parser_version,
                    ],
                )?;
                tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [run_id])?;
                tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run_id])?;
                let mut left = store::unreprocessed(tx, &feed)?;
                if lost && unaccounted.0.total() > left.total() {
                    left = unaccounted.0;
                    store::set_unreprocessed(tx, &feed, &left, &unaccounted.1)?;
                }
                let mut ch = AlertChanges::default();
                alerts.raise_in(tx, &spec, &mut ch)?;
                let bundles = store::bundles_of(tx, &feed)?;
                // The view, right after the commit and still on the writer. The files the old
                // view had open go with their last reader; one that never opened goes now.
                let seg = base.map(|(_, placed, seg)| {
                    swaps.keep([placed]);
                    seg
                });
                let reg = reg.clone();
                swaps.then(move || {
                    let had_open: Vec<String> = reg
                        .view(dir)
                        .map(|v| v.segs.iter().map(|s| file_name(s)).collect())
                        .unwrap_or_default();
                    reg.install_repaired(row.view(seg.into_iter().collect()));
                    for file in old.iter().filter(|f| !had_open.contains(f)) {
                        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                        let _ = reg.fs().unlink(&reg.feed_dir(dir).join(file));
                    }
                });
                Ok(crate::store::publish::Decision::Publish((ch, bundles)))
                })?;
                let (ch, bundles) = published.value;
                alerts.committed(&ch);
                coalesced.feed_run(event);
                Ok::<_, anyhow::Error>((ch, bundles))
            })
            .await?;
        self.guard.finished();
        // A run that met the damage, or found the store waiting, published nothing.
        state.feeds.after_rebuild(&self.feed);
        state.alerts.announce(ch);
        // Every bundle of the feed builds again: the runs their last builds read are gone.
        state.feeds.dirty().mark(&bundles, &self.feed);
        tracing::warn!(feed = %self.feed, run = run_id, records_expected = summary.records_expected,
            records_read = summary.records_read, entries_before = summary.entries_before,
            entries_read = summary.entries_read, added = added.total(), removed = removed.total(),
            entries = totals.total(), "rebuilt a feed's stored entries");
        super::metrics::run_stored(
            &state,
            &self.feed,
            RunStatus::Accepted,
            &added,
            &removed,
            &totals,
            parse_errors,
            false,
        )
        .await;
        Ok(())
    }

    async fn step_inner(&mut self) -> Result<Step> {
        match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Setup => {
                if !self.setup().await? {
                    self.guard.finished();
                    return Ok(Step::Done);
                }
                Ok(Step::More)
            }
            Phase::Salvage(s) => {
                let (s, done) = off(s, |s| s.0.step(STEP_BYTES)).await?;
                match done? {
                    None => self.phase = Phase::Salvage(s),
                    Some(salvaged) => {
                        let run = self.run.as_mut().context("no rebuild")?;
                        run.open = salvaged.open;
                        run.by_kind = salvaged.by_kind;
                        run.dropped_min = salvaged.dropped_min;
                        let meta = salvaged.meta.clone();
                        run.salvaged = Some(salvaged);
                        let (_, tmp) = *s;
                        self.piece(tmp, meta).await?;
                        self.phase = Phase::Next;
                    }
                }
                Ok(Step::More)
            }
            Phase::Next => {
                self.phase = self.next().await?;
                Ok(Step::More)
            }
            Phase::Parse(mut p) => {
                match ingest::parse_step(&mut p).await {
                    Ok(None) => self.phase = Phase::Parse(p),
                    Ok(Some(parsed)) => {
                        let run = self.run.as_mut().context("no rebuild")?;
                        if run.replaying.as_ref().is_some_and(|r| r.listing) {
                            run.parse = ParseSummary::from_stats(&parsed.stats);
                            run.parse.misp_type = parsed.misp_type;
                        }
                        self.phase = Phase::Collapse(Box::new(parsed.collapse));
                    }
                    Err(e) if e.downcast_ref::<ingest::Unreadable>().is_some() => {
                        // A download that cannot be read gives nothing back; the rest still does.
                        tracing::warn!(feed = %self.feed, error = %format!("{e:#}"),
                            "a kept download cannot be read; the rebuild goes on without it");
                        self.run.as_mut().context("no rebuild")?.skipped += 1;
                        self.phase = Phase::Next;
                    }
                    // A failure of the moment says nothing about the download: a rebuild that
                    // went on without it would publish a feed without what it lists.
                    Err(e) => return Err(e.context("the replay of a kept download failed")),
                }
                Ok(Step::More)
            }
            Phase::Collapse(c) => {
                let (c, set) = off(c, |c| c.step(ENTRIES_PER_STEP)).await?;
                self.phase = match set? {
                    None => Phase::Collapse(c),
                    Some(set) => self.join(set).await?,
                };
                Ok(Step::More)
            }
            Phase::Join(j) => {
                let (j, joined) = off(j, |j| j.step(ENTRIES_PER_STEP)).await?;
                self.phase = match joined? {
                    None => Phase::Join(j),
                    Some(joined) => self.joined(joined).await?,
                };
                Ok(Step::More)
            }
            Phase::Write(w) => {
                let (w, meta) = off(w, |w| w.0.step(ENTRIES_PER_STEP)).await?;
                match meta? {
                    None => self.phase = Phase::Write(w),
                    Some(meta) => {
                        let (_, tmp) = *w;
                        self.piece(tmp, meta).await?;
                        self.phase = Phase::Next;
                    }
                }
                Ok(Step::More)
            }
            Phase::Base(b) => {
                let (b, meta) = off(b, |b| b.0.step(ENTRIES_PER_STEP, &mut |r: &Rec| r.is_open())).await?;
                match meta? {
                    None => self.phase = Phase::Base(b),
                    Some(meta) => {
                        // The pieces are read for the last time; their files go.
                        self.run.as_mut().context("no rebuild")?.pieces.clear();
                        let (_, tmp) = *b;
                        if meta.records > 0 {
                            self.place(tmp, meta).await?;
                        }
                        self.phase = Phase::Publish;
                    }
                }
                Ok(Step::More)
            }
            Phase::Publish => {
                self.publish().await?;
                Ok(Step::Done)
            }
            Phase::Done => Ok(Step::Done),
        }
    }
}

impl HeavyJob for RebuildJob {
    fn phase(&self) -> Option<&str> {
        Some(match self.phase {
            Phase::Setup => "Prepare rebuild",
            Phase::Salvage(_) => "Recover entries",
            Phase::Next => "Select next download",
            Phase::Parse(_) => "Parse download",
            Phase::Collapse(_) => "Collapse entries",
            Phase::Join(_) => "Join entries",
            Phase::Write(_) => "Write delta",
            Phase::Base(_) => "Rewrite base",
            Phase::Publish => "Publish rebuilt store",
            Phase::Done => "Complete",
        })
    }
    fn kind(&self) -> &str {
        "feed_rebuild"
    }

    fn target(&self) -> &str {
        &self.feed
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(async move {
            match self.step_inner().await {
                Ok(s) => Ok(s),
                Err(e) => {
                    // Nothing was published: the temporary files go here, and the run's
                    // registration is forgotten (if that fails, the guard tries again).
                    self.phase = Phase::Done;
                    self.run = None;
                    if let Some(run) = self.guard.run() {
                        match store::forget_run(&self.state.db, run).await {
                            Ok(_) => self.guard.forgotten(),
                            Err(u) => tracing::error!(feed = %self.feed, run, error = %format!("{u:#}"),
                                "cannot forget a failed rebuild's run here; it is tried again"),
                        }
                    }
                    tracing::error!(feed = %self.feed, error = %format!("{e:#}"),
                        "the rebuild of a feed's stored entries failed; it is tried again");
                    Err(e)
                }
            }
        })
    }
}
