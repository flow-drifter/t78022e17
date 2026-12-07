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
//!    No gate judges any replay.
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

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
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
use crate::config::model::{DomainsAs, FeedFormat, FormatOptions, Mode, PolicyOption, RulePolicy};
use crate::scheduler::{BoxFuture, HeavyJob, Priority, Step, Submitted};
use crate::state::SharedState;
use crate::store::control::{self, Head, Placed, SegKind, SegRow, Temp};
use crate::store::feed::{FeedView, PerType};
use crate::store::maintain::{Salvaged, Salvager};
use crate::store::record::{Rec, RunRef};
use crate::store::run::{Collapse, DeltaWriter, Join, Joined, Listing, Plan, StagedSet};
use crate::store::segment::{SegMeta, Segment};
use crate::store::view::Rewrite;
use crate::util::ts;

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

/// Persists the `feed_store.damaged` mark for any closed store currently marked damaged in memory.
/// Closed stores are retained only for historical reads and are never rebuilt, so no rebuild setup
/// will write their mark; recording it in SQLite ensures scrubs, restarts and backups skip them.
/// Returns `true` when persistence failed and must be retried.
async fn persist_closed_damage(
    reg: &Arc<crate::store::feed::Registry>,
    db: &crate::db::Db,
    persisted: &mut HashMap<u64, u64>,
) -> bool {
    let current = reg.damaged();
    persisted.retain(|dir, _| current.contains(dir));
    let pending: Vec<(u64, u64, String)> = current
        .into_iter()
        .filter_map(|dir| {
            let marks = reg.damage_mark_count(dir);
            if persisted.get(&dir) == Some(&marks) {
                return None;
            }
            let view = reg.view(dir)?;
            view.closed_run?;
            Some((dir, marks, reg.damage(dir)?))
        })
        .collect();
    if pending.is_empty() {
        return false;
    }
    let reg = reg.clone();
    match db
        .write(move |c| {
            let mut succeeded = Vec::new();
            let mut failed = false;
            for (dir, marks, why) in pending {
                if !reg.is_damaged(dir) {
                    continue;
                }
                match control::set_closed_damaged(c, dir, &why) {
                    Ok(_) => succeeded.push((dir, marks)),
                    Err(e) => {
                        tracing::warn!(
                            dir,
                            error = %format!("{e:#}"),
                            "cannot record a damaged closed feed store"
                        );
                        failed = true;
                    }
                }
            }
            Ok::<_, anyhow::Error>((succeeded, failed))
        })
        .await
    {
        Ok((succeeded, failed)) => {
            persisted.extend(succeeded);
            failed
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "cannot record a damaged closed feed store");
            true
        }
    }
}

#[cfg(test)]
static WATCHER_TEST_PAUSE: std::sync::LazyLock<Arc<tokio::sync::Mutex<()>>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Mutex::new(())));

/// Pauses the background damage watcher's `request()` calls for controlled unit tests, waiting
/// for any in-flight pass to finish before returning the guard.
#[cfg(test)]
pub(crate) async fn pause_watcher_for_test() -> tokio::sync::OwnedMutexGuard<()> {
    WATCHER_TEST_PAUSE.clone().lock_owned().await
}

async fn run_watch_with<F: std::future::Future<Output = ()>>(
    reg: Arc<crate::store::feed::Registry>,
    db: crate::db::Db,
    shutdown: tokio_util::sync::CancellationToken,
    found: Arc<tokio::sync::Notify>,
    retry: impl Fn() -> F,
    mut request_live: impl FnMut() -> bool,
) {
    let mut persisted = HashMap::new();
    loop {
        let retry_closed = persist_closed_damage(&reg, &db, &mut persisted).await;
        #[cfg(test)]
        let waiting = {
            let _pause = WATCHER_TEST_PAUSE.lock().await;
            request_live() || retry_closed
        };
        #[cfg(not(test))]
        let waiting = request_live() || retry_closed;
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = found.notified() => {}
            () = retry(), if waiting => {}
        }
    }
}

/// Starts the task that rebuilds damaged stores: at start (a store that did not load, or whose
/// rebuild a stop interrupted), whenever a reader finds damage, and again after [`RETRY`] while
/// a store is still damaged (or a closed store's damage mark could not be persisted).
pub fn spawn_watch(state: &SharedState) {
    let found = Arc::new(tokio::sync::Notify::new());
    let hook = found.clone();
    state.entries.registry().on_damage(move || hook.notify_one());
    let s = state.clone();
    let reg = s.entries.registry().clone();
    let db = s.db.clone();
    let shutdown = s.shutdown.clone();
    tokio::spawn(run_watch_with(
        reg,
        db,
        shutdown,
        found,
        || tokio::time::sleep(RETRY),
        move || request(&s),
    ));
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
    domains_as: Option<DomainsAs>,
    strict_hostnames: bool,
    /// Per-type effective mode (`[dns, ip, browser]`): `Drop` prevents staging rules of that type.
    modes: [Mode; 3],
    /// `[redirects, client_rules, browser_changes]`: `true` = Keep, `false` = Drop.
    policy_keep: [bool; 3],
}

impl std::hash::Hash for ParseKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::mem::discriminant(&self.format).hash(state);
        self.domains_as.map(|d| std::mem::discriminant(&d)).hash(state);
        self.strict_hostnames.hash(state);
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
        let opts = FormatOptions {
            domains_as: row.domains_as,
            strict_hostnames: row.strict_hostnames,
        }
        .effective(row.format);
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
            domains_as: opts.domains_as,
            strict_hostnames: opts.strict_hostnames,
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
        p.domains_as = self.domains_as;
        p.strict_hostnames = self.strict_hostnames;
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
                coalesce(confirmed_at, downloaded_at, updated_at)
         FROM feed_runs
         WHERE feed_id = ?1 AND status = 'accepted' AND id >= ?2 AND blob IS NOT NULL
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
        Ok(ReplayRow {
            id: r.get(0)?,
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
        if !r.source && latest_source_id.is_none_or(|l| r.id > l) {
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
                blob: r.blob.clone(),
                parse: parse_of(r, listing),
                listing,
                import,
                parse_at,
            }
        })
        .collect())
}

/// One same-shape historical replay entry for an omitted blob being re-ingested.
pub(super) struct SameParseHistory {
    pub parse_at: i64,
    pub modes: [Mode; 3],
    pub policy: picket_rules::policy::RulePolicy,
    /// Per rule type (`[dns, ip, browser]`): earliest `entries_expired` run `(id, at_us)` after
    /// `source_run` that closed entries of that type (so absent entries and records opened in a
    /// newer post-expiry lifetime must not reuse an expired lifetime's date).
    pub first_expiry_after: [Option<(u64, Option<i64>)>; 3],
}

/// Historical eligibility of an omitted blob that is about to be ingested again under `current`.
pub(super) struct OmittedBlobHistory {
    /// Matching historical entries from `kept_replays` whose format and format options match
    /// `current`, so the new run stages the same rules and can carry their historical `first_seen`
    /// directly.
    pub same_parse: Vec<SameParseHistory>,
    /// Rebuild run ids since `from` (entries recreated by a rebuild carry the rebuild's
    /// `first_run.id` while preserving their replayed source's `first_seen` timestamp).
    pub rebuild_runs: HashSet<u64>,
    /// True when `kept_replays` also needs this blob under a different format/options parse key
    /// that the new listing will not cover on its own.
    pub needs_other_parse_replay: bool,
}

fn load_expiry_runs(
    c: &rusqlite::Connection,
    feed: &str,
    from_id: u64,
) -> rusqlite::Result<Vec<(u64, Option<i64>, TypeCounts)>> {
    let mut st = c.prepare(
        "SELECT id, coalesce(confirmed_at, downloaded_at, updated_at), removed_json
         FROM feed_runs
         WHERE feed_id = ?1 AND id >= ?2 AND status = 'entries_expired'
         ORDER BY id",
    )?;
    st.query_map(params![feed, from_id], |r| {
        let id: u64 = r.get(0)?;
        let at_text: Option<String> = r.get(1)?;
        let at_us = at_text
            .as_deref()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .map(jiff::Timestamp::as_microsecond);
        let removed: TypeCounts = r
            .get::<_, Option<String>>(2)?
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default();
        Ok((id, at_us, removed))
    })?
    .collect()
}

fn load_rebuild_runs(c: &rusqlite::Connection, feed: &str, from_id: u64) -> rusqlite::Result<HashSet<u64>> {
    let mut st = c.prepare(
        "SELECT id
         FROM feed_runs
         WHERE feed_id = ?1 AND id >= ?2 AND kind = 'rebuild'",
    )?;
    st.query_map(params![feed, from_id], |r| r.get(0))?.collect()
}

pub(super) fn omitted_blob_history(
    c: &rusqlite::Connection,
    feed: &str,
    from: Option<u64>,
    current: &IngestParams,
    blob: &str,
    fallback_at: i64,
) -> rusqlite::Result<OmittedBlobHistory> {
    let from_id = from.unwrap_or(0);
    let replays = kept_replays(c, feed, from, current, fallback_at)?;
    let expiry_runs = load_expiry_runs(c, feed, from_id)?;
    let rebuild_runs = load_rebuild_runs(c, feed, from_id)?;
    let current_parse = ParseKey::for_row(current, current, true, true);
    let mut same_parse = Vec::new();
    let mut needs_other_parse_replay = false;
    for replay in replays {
        if replay.blob != blob {
            continue;
        }
        let same_shape = replay.parse.format == current_parse.format
            && replay.parse.domains_as == current_parse.domains_as
            && replay.parse.strict_hostnames == current_parse.strict_hostnames;
        if same_shape {
            let policy = replay.parse.apply_to(current).policy();
            let first_expiry_after = [
                picket_rules::RuleType::Dns,
                picket_rules::RuleType::Ip,
                picket_rules::RuleType::Browser,
            ]
            .map(|rt| {
                expiry_runs
                    .iter()
                    .find(|(eid, _, removed)| *eid > replay.source_run && removed.get(rt) > 0)
                    .map(|&(eid, at_us, _)| (eid, at_us))
            });
            same_parse.push(SameParseHistory {
                parse_at: replay.parse_at,
                modes: replay.parse.modes,
                policy,
                first_expiry_after,
            });
        } else {
            needs_other_parse_replay = true;
        }
    }
    Ok(OmittedBlobHistory {
        same_parse,
        rebuild_runs,
        needs_other_parse_replay,
    })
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
    /// Blobs planned for replay by this rebuild that were missing or unreadable on disk.
    omitted_replays: BTreeSet<String>,
    /// `(blake3, verified_decoded_size)` for retained blobs verified and replayed during this run
    /// so `publish` can atomically restore any missing or mismatched `blobs` registration row.
    replayed_blobs: Vec<(String, u64)>,
    salvaged: Option<Salvaged>,
    pieces: Vec<Piece>,
    open: PerType<u64>,
    listed: PerType<Option<RunRef>>,
    /// The last listing run of each type as the store's row had it: when the feed's listing was
    /// last read from its source, which reading its file again does not change.
    listed_before: PerType<Option<RunRef>>,
    dropped_min: PerType<Option<i64>>,
    added: PerType<u64>,
    removed: PerType<u64>,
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

/// Ensures a kept blob's directory chain is durable before parsing it for replay. Returns
/// `Ok(false)` only when a non-listing historical replay already has a pending local repair whose
/// sync failed, so independent readable omissions can finish rebuilding while that blob remains
/// omitted and keeps retrying.
async fn ensure_replay_durable(state: &SharedState, feed: &str, replay: &Replay) -> Result<bool> {
    let data_dir = state.data_dir.clone();
    let blob_for_sync = replay.blob.clone();
    if let Err(e) = blocking(move || crate::blobs::make_durable(&data_dir, &blob_for_sync)).await? {
        let defer_historical = !replay.listing
            && state
                .feeds
                .repair_tracker()
                .tracked_gen(feed, &replay.blob)
                .is_some();
        if defer_historical {
            tracing::warn!(
                feed = %feed,
                blob = %replay.blob,
                error = %format!("{e:#}"),
                "deferring replay of a historical blob whose local durability sync failed"
            );
            return Ok(false);
        }
        return Err(e.context("syncing retained feed blob before replay failed"));
    }
    Ok(true)
}

fn rearm_deferred_omitted_repairs(state: &SharedState, feed: &str, omitted: &BTreeSet<String>) {
    if omitted
        .iter()
        .any(|b3| state.feeds.repair_tracker().tracked_gen(feed, b3).is_some())
    {
        state
            .feeds
            .retry_omitted_replay(feed, state.clock.now() + super::OMITTED_REPLAY_RETRY);
    }
}

fn ensure_replayed_blobs_registered(
    tx: &rusqlite::Transaction<'_>,
    feed: &str,
    replayed_blobs: &[(String, u64)],
) -> Result<()> {
    for (b3, size) in replayed_blobs {
        match crate::blobs::registered_size_matches(tx, b3, *size)? {
            None => {
                if let Some(kind) = super::check::live_retained_blob_kind(tx, feed, b3)? {
                    crate::blobs::register(tx, b3, kind, *size)?;
                }
            }
            Some(false) => {
                tx.execute(
                    "UPDATE blobs SET size = ?2 WHERE blake3 = ?1 AND size <> ?2",
                    params![b3, size],
                )?;
            }
            Some(true) => {}
        }
    }
    Ok(())
}

impl RebuildJob {
    async fn note_digest_mismatch_repair(&mut self, blob: &str) {
        let feed = self.feed.clone();
        let b3 = blob.to_string();
        let Ok(Some(sgen)) = self
            .state
            .db
            .read(move |c| {
                let exists: bool =
                    c.query_row("SELECT exists(SELECT 1 FROM feeds WHERE id = ?1)", [&feed], |r| {
                        r.get(0)
                    })?;
                if !exists || store::purge_pending(c, &feed)? {
                    return Ok::<_, anyhow::Error>(None);
                }
                if !super::check::has_live_retained_blob(c, &feed, &b3)? {
                    return Ok(None);
                }
                Ok(Some(store::source_gen(c, &feed)?))
            })
            .await
        else {
            return;
        };
        self.state
            .feeds
            .repair_tracker()
            .note_pending_blob_repair(&self.feed, sgen, blob);
    }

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
        let now = crate::util::now();
        let reg2 = reg.clone();
        let def_for_db = def.clone();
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
                    params![feed, crate::util::now_ts()],
                )?;
                let id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT OR REPLACE INTO feed_runs_open(run_id, feed_id, started_at) VALUES (?1, ?2, ?3)",
                    params![id, feed, crate::util::now_ts()],
                )?;
                let segs = control::segments(&tx, row.dir)?;
                let prev = store::latest_applied(&tx, &feed)?;
                // A settings edit can still be pending or rejected. Restore the accepted view,
                // including its mixed-setting markers and replacement boundary.
                let params = prev
                    .as_ref()
                    .and_then(|r| r.params.clone())
                    .unwrap_or_else(|| IngestParams {
                        strict_hostnames: false,
                        ..IngestParams::of(&def_for_db)
                    });
                let replays = kept_replays(
                    &tx,
                    &feed,
                    prev.as_ref().and_then(RunRow::replay_from),
                    &params,
                    now.as_microsecond(),
                )?;
                let version = store::latest_change(&tx, &feed)?
                    .map(|r| (r.version, r.updated_at))
                    .unwrap_or((None, None));
                tx.commit()?;
                // From here on the store's rows are the rebuild's to read: a merge or a fold
                // that finishes now drops its result (`maintain::publish`).
                reg.mark_damaged(row.dir, &why);
                Ok::<_, anyhow::Error>(Some((row, why, id, segs, replays, prev, params, version)))
            })
            .await?;
        let Some((row, why, run_id, segs, replays, prev, params, version)) = found else {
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
            omitted_replays: BTreeSet::new(),
            replayed_blobs: Vec::new(),
            salvaged: None,
            pieces: Vec::new(),
            open: [0; 3],
            listed: row.listed,
            listed_before: row.listed,
            dropped_min: [None; 3],
            added: [0; 3],
            removed: [0; 3],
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
                run.omitted_replays.insert(replay.blob);
                continue;
            }
            if !ensure_replay_durable(&self.state, &self.feed, &replay).await? {
                run.omitted_replays.insert(replay.blob);
                continue;
            }
            let parser = ingest::spawn_parser(
                reg.fs().clone(),
                reg.staging(),
                self.state.data_dir.clone(),
                replay.blob.clone(),
                replay.parse.apply_to(&run.params),
                // What a replayed listing, import, or earlier download gives back was seen
                // when that run read it.
                jiff::Timestamp::from_microsecond(match replay.listing {
                    true => run
                        .listed_before
                        .iter()
                        .flatten()
                        .map(|r| r.at)
                        .max()
                        .unwrap_or(run.run.at),
                    false => replay.parse_at,
                })?,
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
            replayed_listing: replay.listing.then_some(replay.source_run),
            policy_drops: policy_drops_of(&run.params),
            historical_first_seen: None,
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
        let now = ts(&crate::util::now());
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
        };
        parse.rebuild = Some(summary.clone());
        let parse_errors = parse.errors;
        let head = Head {
            run: run.run.id,
            open: run.open,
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
            }),
        )
        .feed(feed.clone());
        run.params.omitted_replays = std::mem::take(&mut run.omitted_replays);
        let params_json = serde_json::to_string(&run.params)?;
        let parse_json = serde_json::to_string(&parse)?;
        let counts_json = (
            serde_json::to_string(&added)?,
            serde_json::to_string(&removed)?,
            serde_json::to_string(&totals)?,
            serde_json::to_string(&PolicyCounts::new())?,
        );
        let alerts = state.alerts.clone();
        let coalesced = state.events.coalesced().clone();
        let replayed_blobs = std::mem::take(&mut run.replayed_blobs);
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
                ensure_replayed_blobs_registered(tx, &feed, &replayed_blobs)?;
                let old: Vec<String> = control::segments(tx, dir)?
                    .into_iter()
                    .map(|s| s.file)
                    .collect();
                let row = control::publish_rebuild(tx, dir, base.as_ref().map(|b| &b.0), &head)?;
                tx.execute(
                    "INSERT INTO feed_runs(id, feed_id, version, updated_at, downloaded_at, confirmed_at, status,
                        added_json, removed_json, total_json, policy_dropped_json, kind, params_json, parse_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5, 'accepted', ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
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
                    ],
                )?;
                tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [run_id])?;
                tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run_id])?;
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
        let published_omitted = run.params.omitted_replays.clone();
        self.guard.finished();
        // A run that met the damage, or found the store waiting, published nothing.
        state.feeds.after_rebuild(&self.feed);
        rearm_deferred_omitted_repairs(&state, &self.feed, &published_omitted);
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

    async fn step_parse(&mut self, mut p: Parser) -> Result<()> {
        match ingest::parse_step(&mut p).await {
            Ok(None) => self.phase = Phase::Parse(p),
            Ok(Some(parsed)) => {
                let run = self.run.as_mut().context("no rebuild")?;
                if let (Some(replay), Some(size)) = (run.replaying.as_ref(), parsed.verified_size) {
                    run.replayed_blobs.push((replay.blob.clone(), size));
                }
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
                if let Some(run) = self.run.as_mut()
                    && let Some(replay) = run.replaying.take()
                {
                    run.omitted_replays.insert(replay.blob);
                }
                self.phase = Phase::Next;
            }
            // A digest mismatch fails the rebuild without publishing and records a pending
            // repair obligation under the live-source guard so the next provider check
            // bypasses conditional 304 validators and downloads fresh bytes to repair it.
            Err(e) if e.downcast_ref::<ingest::DigestMismatchError>().is_some() => {
                if let Some(blob) = self
                    .run
                    .as_ref()
                    .and_then(|r| r.replaying.as_ref())
                    .map(|r| r.blob.clone())
                {
                    self.note_digest_mismatch_repair(&blob).await;
                }
                return Err(e.context("the replay of a kept download failed"));
            }
            // A failure of the moment (including access/permission or resource errors per
            // `store::StoreError::is_damage`) fails the rebuild without publishing so
            // neither tampered rules nor a partial recovery omitting intact blobs is
            // accepted, and the feed stays visibly damaged until resolved.
            Err(e) => return Err(e.context("the replay of a kept download failed")),
        }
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
            Phase::Parse(p) => {
                self.step_parse(p).await?;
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

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::db::{Db, DbOptions};
    use crate::store::control::{close_store, ensure_store};
    use crate::store::feed::Registry;
    use crate::store::segment::tests::mem;

    #[tokio::test(flavor = "multi_thread")]
    async fn watcher_retries_closed_store_damage_persistence_without_live_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let opts = DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();

        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));

        let closed_dir = {
            let reg = reg.clone();
            db.write(move |c| {
                let d = ensure_store(c, "deleted")?.dir;
                let row = close_store(c, "deleted", 5)?.unwrap();
                reg.install(row.view(Vec::new()));
                // Inject a transient DB write failure on persisting `feed_store.damaged`.
                c.execute_batch(
                    "CREATE TRIGGER fail_closed_damage
                     BEFORE UPDATE OF damaged ON feed_store
                     BEGIN
                         SELECT RAISE(ABORT, 'transient db write failure');
                     END;",
                )?;
                Ok::<_, anyhow::Error>(d)
            })
            .await
            .unwrap()
        };

        assert!(reg.mark_damaged(closed_dir, "closed store block corrupt"));

        let shutdown = tokio_util::sync::CancellationToken::new();
        let found = Arc::new(tokio::sync::Notify::new());
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_in = ticks.clone();
        let handle = tokio::spawn(run_watch_with(
            reg.clone(),
            db.clone(),
            shutdown.clone(),
            found,
            || tokio::time::sleep(Duration::from_millis(20)),
            move || {
                ticks_in.fetch_add(1, Ordering::SeqCst);
                // No live damaged stores: retry must come solely from failed closed-store persistence.
                false
            },
        ));

        // Wait for at least two failed persistence attempts to confirm the watcher armed retry
        // even without any live rebuild or additional `found` notification.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while ticks.load(Ordering::SeqCst) < 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "watcher did not retry failed closed-store persistence"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let still_unset = db
            .read(move |c| control::store(c, closed_dir))
            .await
            .unwrap()
            .unwrap()
            .damaged;
        assert_eq!(still_unset, None);

        // Lift the transient DB failure without sending any new notification: the watcher's retry
        // timer must persist `feed_store.damaged` on its own.
        db.write(|c| {
            c.execute_batch("DROP TRIGGER fail_closed_damage;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let saved = db
                .read(move |c| control::store(c, closed_dir))
                .await
                .unwrap()
                .unwrap()
                .damaged;
            if saved.as_deref() == Some("closed store block corrupt") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "watcher failed to persist closed-store damage after retry"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        shutdown.cancel();
        handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn watcher_persists_live_to_closed_transition_after_transient_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let opts = DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();

        let (fs, _m) = mem();
        let reg = Registry::new(fs, Path::new("/d"));

        let (live_then_closed, sibling_closed) = {
            let reg = reg.clone();
            db.write(move |c| {
                let live_row = ensure_store(c, "transitions")?;
                reg.install(live_row.view(Vec::new()));

                let sib_d = ensure_store(c, "already-closed")?.dir;
                let sib_row = close_store(c, "already-closed", 4)?.unwrap();
                reg.install(sib_row.view(Vec::new()));

                Ok::<_, anyhow::Error>((live_row.dir, sib_d))
            })
            .await
            .unwrap()
        };

        // Mark the live store damaged BEFORE it closes so the watcher first observes it as live.
        assert!(reg.mark_damaged(live_then_closed, "live block corrupt"));

        // The startup pass sees the existing mark. Only subsequent changes may notify the watcher.
        let found = Arc::new(tokio::sync::Notify::new());
        let hook = found.clone();
        reg.on_damage(move || hook.notify_one());
        let retry = Arc::new(tokio::sync::Notify::new());
        let retry_wake = retry.clone();
        let (tick, mut ticks) = tokio::sync::mpsc::unbounded_channel();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let reg_req = reg.clone();
        let handle = tokio::spawn(run_watch_with(
            reg.clone(),
            db.clone(),
            shutdown.clone(),
            found,
            move || retry_wake.clone().notified_owned(),
            move || {
                let live = reg_req
                    .damaged()
                    .into_iter()
                    .any(|d| reg_req.view(d).is_some_and(|v| v.closed_run.is_none()));
                tick.send(live).unwrap();
                live
            },
        ));
        async fn next_pass(ticks: &mut tokio::sync::mpsc::UnboundedReceiver<bool>) -> bool {
            tokio::time::timeout(Duration::from_secs(5), ticks.recv())
                .await
                .expect("watcher did not complete a pass")
                .expect("watcher stopped")
        }
        assert!(next_pass(&mut ticks).await);

        // Install the closed view directly so only the registry transition can wake this pass.
        {
            let reg = reg.clone();
            db.write(move |c| {
                c.execute_batch(&format!(
                    "CREATE TRIGGER fail_live_then_closed
                     BEFORE UPDATE OF damaged ON feed_store
                     WHEN NEW.dir = {live_then_closed}
                     BEGIN
                         SELECT RAISE(ABORT, 'transient db write failure');
                     END;"
                ))?;
                let closed = close_store(c, "transitions", 9)?.unwrap();
                reg.install(closed.view(Vec::new()));
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }

        assert!(!next_pass(&mut ticks).await);
        let still_unset = db
            .read(move |c| control::store(c, live_then_closed))
            .await
            .unwrap()
            .unwrap()
            .damaged;
        assert_eq!(still_unset, None);

        // Now mark a sibling closed store damaged while `live_then_closed` is still failing: the
        // sibling must persist immediately without being blocked by `live_then_closed`.
        assert!(reg.mark_damaged(sibling_closed, "sibling closed corrupt"));
        assert!(!next_pass(&mut ticks).await);
        let sibling = db
            .read(move |c| control::store(c, sibling_closed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sibling.damaged.as_deref(), Some("sibling closed corrupt"));

        // Lift the transient DB failure with no manual notification: the watcher's retry timer
        // must make the live-to-closed damage mark durable on its own.
        db.write(|c| {
            c.execute_batch("DROP TRIGGER fail_live_then_closed;")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

        retry.notify_one();
        assert!(!next_pass(&mut ticks).await);
        let saved = db
            .read(move |c| control::store(c, live_then_closed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.damaged.as_deref(), Some("live block corrupt"));

        shutdown.cancel();
        handle.await.unwrap();
    }
}
