//! Parser replays: a feed's accepted file read again, from core's own copy, after a release that
//! parses, classifies or normalises lines differently (docs/decisions/0300-parser-replay.md).
//!
//! - **When:** the newest accepted run was read by another [`PARSER_VERSION`] than this one, older
//!   or newer ([`due`]), or with other settings while an allow bundle or a lookup exclusion holds
//!   the feed ([`Due::parser`]): what an edit lets through is approved like what a parser does. It is checked at start and whenever something the feed's re-ingest
//!   depends on changes, never by asking the source: unchanged content and `304` replies play
//!   no part.
//! - **What:** the run is an [`super::ingest`] run ([`super::ingest::Work::Replay`], kind
//!   `replay`) of the latest accepted file with the feed's current settings. Its join
//!   ([`crate::store::run::Listing::Replay`]) corrects only what that file stands for. The
//!   listing runs, last-seen runs, dropped marks and first-seen dates carry over.
//! - **Entries outside the file** (dropped since, or imported) are checked by the line each
//!   keeps ([`stored_line`]); one whose line cannot tell stays, and is counted on the feed
//!   (`feed_state.unreprocessed_*`).
//! - **Approval:** a replay that would let more through waits as a held run ([`super::review`])
//!   until an admin approves it ([`act`]), its bundles change or a relevant change replaces it.
//! - **Failures:** a replay that cannot be applied leaves the accepted entries and stores why, as
//!   a rejected run. The same file, settings and parser version are not tried again until
//!   [`forget_failure`].

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Result;
use axum::http::StatusCode;
use picket_rules::classify::{Item, Line};
use picket_rules::formats::PARSER_VERSION;
use picket_rules::{Kind, RuleType};
use rusqlite::{Connection, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::ingest::{MAX_RAW, PARSER_SCOPE, ParseFailed, STEP_BYTES};
use super::store::{self, RunRow};
use super::types::{IngestParams, ReplayScope as Scope, RunKind, RunStatus, TypeCounts};
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::config::model::{FeedDef, FeedFormat, Mode};
use crate::modules::Catalogues;
use crate::state::SharedState;
use crate::store::feed::{FeedView, type_index};
use crate::store::record::{Rec, Sect, Seen};
use crate::store::run::{LineCheck, Listing, Observed, Replay, Stage, StoredLine};
use crate::store::view::Merge;
use crate::web::error::{ApiError, ApiResult};

/// Entries of the store between two progress reports of [`Survey::stage`].
const SURVEY_ENTRIES: u64 = 4096;

/// What a replay of a feed reads: its accepted state when the run was set up.
#[derive(Clone, Debug)]
pub(super) struct Due {
    /// The newest accepted run, whose entries the replay corrects.
    pub head: RunRow,
    /// The accepted run whose file is read again. `None` for a feed that has only imports.
    pub source: Option<RunRow>,
    /// Another parser version read the entries. Else only the feed's settings differ: no gate that
    /// counts changes judges what an admin asked for.
    pub parser: bool,
    /// What the changes are reviewed by.
    pub scope: Scope,
    /// What an approved replay was reviewed by.
    pub reviewed: Option<Scope>,
}

impl Due {
    /// The run that read the file from its source: a replayed file keeps it.
    pub fn observed(&self) -> Option<i64> {
        self.source.as_ref().map(|r| r.observed_run.unwrap_or(r.id))
    }

    /// True when replay `last` read this with settings `want` and the current parser.
    fn tried_by(&self, last: &RunRow, want: &IngestParams) -> bool {
        let rebuilt_since = self.head.kind == Some(RunKind::Rebuild) && self.head.id > last.id;
        // Read with other settings and accepted since: the entries it was judged by are gone.
        let read_since = self.source.as_ref().is_some_and(|s| s.id > last.id);
        !outdated(last)
            && !read_since
            && last.observed_run == self.observed()
            && last
                .params
                .as_ref()
                .is_some_and(|p| !p.reads_differently(want) && p.update_gates == want.update_gates)
            && !rebuilt_since
    }
}

/// The parser replay the feed waits for with settings `want`: `None` when the current parser
/// read its entries, or when this replay has failed before or waits for approval ([`held`]).
pub(super) fn due(
    c: &Connection,
    modules: &Catalogues,
    feed: &str,
    want: &IngestParams,
) -> Result<Option<Due>> {
    let Some(due) = outstanding(c, modules, feed, want)? else {
        return Ok(None);
    };
    let tried = match store::newest_replay(c, feed)? {
        Some(last) if last.status == Some(RunStatus::Rejected) => {
            last.gate.as_deref() != Some("superseded") && due.tried_by(&last, want)
        }
        _ => held(c, modules, feed, want)?.is_some(),
    };
    Ok((!tried).then_some(due))
}

/// The replay that waits for approval (its run), while a replay would read, judge and change the
/// same now: nothing has changed the feed's entries since.
pub(super) fn held(
    c: &Connection,
    modules: &Catalogues,
    feed: &str,
    want: &IngestParams,
) -> Result<Option<(i64, Due)>> {
    let last = store::newest_replay(c, feed)?.filter(|r| r.status == Some(RunStatus::Held));
    let (Some(last), Some(mut due)) = (last, outstanding(c, modules, feed, want)?) else {
        return Ok(None);
    };
    let changed = store::latest_change(c, feed)?.is_some_and(|r| r.id > last.id);
    if changed || !due.tried_by(&last, want) || last.judged_scope() != Some(&due.scope) {
        return Ok(None);
    }
    due.reviewed = last.judged_scope().cloned();
    Ok(Some((last.id, due)))
}

/// Ends what a replay left when none is needed any more, as after a rollback to the version that
/// read the entries: a wait for approval, and the alert. So too the `feed_held` alert of an edit
/// whose run was rejected, once the edit is undone.
pub(super) async fn settle(state: &SharedState, feed: &str, want: IngestParams) -> Result<()> {
    let (f, alerts, clock) = (feed.to_string(), state.alerts.clone(), state.clock.clone());
    let left = state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT EXISTS (SELECT 1 FROM feed_runs WHERE feed_id = ?1 AND kind = 'replay' AND status = 'held')
                     OR EXISTS (SELECT 1 FROM alerts WHERE dedupe_key = ?2 AND state = 'open')",
                params![f, alert_key(&f)],
                |r| r.get::<_, bool>(0),
            )? || edit_rejected(c, &f)?)
        })
        .await?;
    if !left {
        return Ok(());
    }
    let f = feed.to_string();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            // Something may have run since the read.
            // An edit that is still to be read ends the wait with its own run: the bundles may
            // have changed since it was found to need approval, and then nothing else starts it.
            let settled = store::blob_to_reingest(&tx, &f, &want)?.is_none();
            let head = store::latest_applied(&tx, &f)?.filter(|head| settled && !outdated(head));
            if let Some(head) = head {
                let end = store::Resolution::new("superseded", "replay", head.id, None, clock.now_ts());
                end_wait(&tx, &f, &end)?;
                alerts.resolve_in(&tx, &alert_key(&f), Some(&json!({"run": head.id})), &mut ch)?;
                if edit_rejected(&tx, &f)? {
                    let by = json!({"run": head.id});
                    alerts.resolve_in(&tx, &format!("feed_held:{f}"), Some(&by), &mut ch)?;
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// True when the open `feed_held` alert is about a run that read the accepted file again for an edit,
/// and no update of the feed waits.
fn edit_rejected(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    let by_edit: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM alerts a JOIN feed_runs r ON r.id = a.details_json ->> '$.run'
                        WHERE a.dedupe_key = 'feed_held:' || ?1 AND a.state = 'open' AND r.kind = 'reingest')",
        [feed],
        |r| r.get(0),
    )?;
    Ok(by_edit && !super::pending::waits(c, feed)?)
}

/// What a replay would read, whatever became of earlier ones: `None` when the current parser read
/// the feed's entries, with settings `want` or in no bundle where that has to be reviewed.
pub(super) fn outstanding(
    c: &Connection,
    modules: &Catalogues,
    feed: &str,
    want: &IngestParams,
) -> Result<Option<Due>> {
    let Some(head) = store::latest_applied(c, feed)? else {
        return Ok(None);
    };
    let parser = outdated(&head);
    if !parser && store::blob_to_reingest(c, feed, want)?.is_none() {
        return Ok(None);
    }
    let scope = Scope::read(c, modules, feed, parser)?;
    Ok((parser || scope.any()).then_some(Due {
        source: store::latest_applied_source(c, feed)?,
        head,
        parser,
        scope,
        reviewed: None,
    }))
}

/// True when some of the feed's entries were read with other settings than `want`. An import made
/// after an edit was read with the new ones, whatever its file still says.
pub(super) fn settings_differ(c: &Connection, feed: &str, want: &IngestParams) -> Result<bool> {
    let head = store::latest_applied(c, feed)?.and_then(|r| r.params);
    let edited = head.is_some_and(|p| p.reads_differently(want));
    Ok(edited || store::blob_to_reingest(c, feed, want)?.is_some())
}

/// True when only an admin can let held download `run` through: it waits for the review of what a
/// new parser or new settings let through, they still aren't the ones the feed's entries were read
/// with, and the bundles that need the review are the ones it was judged by.
pub(super) fn waits_for_admin(
    c: &Connection,
    modules: &Catalogues,
    feed: &str,
    run: &RunRow,
) -> Result<bool> {
    if run.status != Some(RunStatus::Held) || run.gate.as_deref() != Some(PARSER_SCOPE) {
        return Ok(false);
    }
    let Some(def) = crate::config::store::load_feed(c, feed)? else {
        return Ok(false);
    };
    let parser = store::latest_applied(c, feed)?.is_some_and(|head| outdated(&head));
    Ok((parser || settings_differ(c, feed, &IngestParams::of(&def))?)
        && run.judged_scope() == Some(&Scope::read(c, modules, feed, parser)?))
}

/// True when another parser version read the entries accepted run `head` left.
pub(super) fn outdated(head: &RunRow) -> bool {
    head.parser_version != Some(PARSER_VERSION)
}

/// Lets a replay that failed run again: its reason may be gone. The row stays as history.
pub(super) fn forget_failure(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    let n = c.execute(
        "UPDATE feed_runs SET gate = 'superseded'
         WHERE feed_id = ?1 AND kind = 'replay' AND status = 'rejected' AND gate IS NOT 'superseded'",
        [feed],
    )?;
    Ok(n > 0)
}

/// Ends the wait of the feed's held replay, by the run `end` names.
pub(super) fn end_wait(c: &Connection, feed: &str, end: &store::Resolution) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE feed_runs SET status = 'rejected', gate = 'superseded', resolution_json = ?3
         WHERE feed_id = ?1 AND kind = 'replay' AND status = 'held' AND id <> ?2",
        params![feed, end.run, end.json()],
    )?;
    Ok(())
}

/// The kind of the alert a replay raises that was not applied.
pub(super) const ALERT: &str = "feed_parser_replay";

pub(super) fn alert_key(feed: &str) -> String {
    format!("{ALERT}:{feed}")
}

/// The alert of a replay that was not applied.
pub(super) fn alert(feed: &str, name: &str, status: RunStatus, details: serde_json::Value) -> RaiseSpec {
    let what = match status {
        RunStatus::Held => "waits for approval",
        _ => "could not be applied",
    };
    RaiseSpec::new(
        ALERT,
        Severity::Warning,
        alert_key(feed),
        format!("Feed {name}: reading its file again {what}"),
        details,
    )
    .feed(feed.to_string())
}

/// The feeds with a replay that waits for approval.
pub(super) async fn held_feeds(state: &SharedState) -> Vec<String> {
    let held = state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT DISTINCT feed_id FROM feed_runs WHERE kind = 'replay' AND status = 'held'",
            )?;
            let feeds = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            Ok::<_, anyhow::Error>(feeds)
        })
        .await;
    held.unwrap_or_else(|e| {
        tracing::warn!(error = %format!("{e:#}"), "cannot read the parser replays that wait for approval");
        vec![]
    })
}

/// A run that read a feed's file again and failed: a `replay`, or a `reingest` for an edit.
pub(super) struct Failed<'a> {
    pub kind: RunKind,
    pub run: i64,
    pub error: &'a str,
    pub now: &'a str,
}

/// Stores `failed`, with its alert: a replay's attempt, so the same one does not start again at
/// once or at the next start, and an edit's, which is not applied. `None` when the feed is gone, or
/// nothing new was stored.
pub(super) fn record_failure(
    c: &mut Connection,
    modules: &Catalogues,
    alerts: &Alerts,
    def: &FeedDef,
    want: &IngestParams,
    failed: &Failed<'_>,
) -> Result<Option<Changes>> {
    let feed = def.id.as_str();
    let tx = c.transaction()?;
    if !store::run_open(&tx, failed.run)? || store::purge_pending(&tx, feed)? {
        return Ok(None);
    }
    let replay = failed.kind == RunKind::Replay;
    let (source, observed) = if replay {
        let Some(due) = outstanding(&tx, modules, feed, want)? else {
            return Ok(None);
        };
        let observed = due.observed();
        (due.source, observed)
    } else {
        if store::blob_to_reingest(&tx, feed, want)?.is_none() {
            return Ok(None);
        }
        // Failed before for this edit: that run and its alert stand for this one too.
        let last = store::newest_reread(&tx, feed)?.filter(|r| {
            r.kind == Some(RunKind::Reingest)
                && r.gate.as_deref() == Some("replay_failed")
                && r.params.as_ref().is_some_and(|p| !p.reads_differently(want))
        });
        let raised: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM alerts WHERE dedupe_key = ?1 AND state = 'open')",
            [alert_key(feed)],
            |r| r.get(0),
        )?;
        if let Some(last) = last.filter(|_| raised) {
            tx.execute(
                "UPDATE feed_runs SET error = ?2, downloaded_at = ?3 WHERE id = ?1",
                params![last.id, failed.error, failed.now],
            )?;
            tx.commit()?;
            return Ok(None);
        }
        (None, None)
    };
    let downloaded_at = match replay {
        true => source.and_then(|r| r.downloaded_at),
        false => Some(failed.now.to_string()),
    };
    let zero = serde_json::to_string(&TypeCounts::default())?;
    tx.execute(
        "INSERT INTO feed_runs(id, feed_id, downloaded_at, status, added_json, removed_json, total_json, error, kind,
            params_json, gate, parser_version, observed_run, replayed_at)
         VALUES (?1, ?2, ?3, 'rejected', ?4, ?4, ?4, ?5, ?6, ?7, 'replay_failed', ?8, ?9, ?10)",
        params![
            failed.run,
            feed,
            downloaded_at,
            zero,
            failed.error,
            failed.kind.as_str(),
            serde_json::to_string(want)?,
            PARSER_VERSION,
            observed,
            replay.then_some(failed.now),
        ],
    )?;
    tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [failed.run])?;
    tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [failed.run])?;
    let end = store::Resolution::new("superseded", "replay", failed.run, None, failed.now.to_string());
    end_wait(&tx, feed, &end)?;
    let mut ch = Changes::default();
    let details =
        json!({"run": failed.run, "status": "rejected", "gate": "replay_failed", "reason": failed.error});
    alerts.raise_in(
        &tx,
        &alert(feed, &def.name, RunStatus::Rejected, details),
        &mut ch,
    )?;
    tx.commit()?;
    alerts.committed(&ch);
    Ok(Some(ch))
}

/// The feeds with entries an earlier or later parser version made: read by another version, or
/// with some that no replay could check.
pub fn unlike_parser_feeds(c: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    let mut st = c.prepare(
        "SELECT f.id FROM feeds f LEFT JOIN feed_state s ON s.feed_id = f.id
         WHERE coalesce(s.unreprocessed_dns + s.unreprocessed_ip + s.unreprocessed_browser, 0) > 0
            OR (SELECT r.parser_version IS NOT ?1 FROM feed_runs r
                WHERE r.feed_id = f.id AND r.status = 'accepted' ORDER BY r.id DESC LIMIT 1)",
    )?;
    st.query_map([PARSER_VERSION], |r| r.get(0))?.collect()
}

/// How a feed's entries stand to core's current parser.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ParserStatus {
    /// `current`: the current parser read them. Otherwise another version read some (or they were
    /// read with other `settings`), and reading
    /// the accepted file again is `waiting` (it starts by itself), `running`, `held` (it would let
    /// more through and waits for approval) or `rejected` (it failed; tried again after a relevant
    /// change or on request).
    pub state: String,
    /// The current parser read the entries, but with settings the feed no longer has: the edit is
    /// what waits, since an allow bundle or a lookup exclusion holds the feed, or what failed.
    pub settings: bool,
    /// The replay that is `held` or was `rejected`, with what it would change (`parse.replay`); the
    /// `reingest` run that was, for an edit no bundle needs a review of.
    pub replay: Option<RunRow>,
    /// Entries that may still be what an earlier parser made, though the feed is `current`:
    /// neither its file nor their own line accounts for them.
    pub unreprocessed: Option<Unreprocessed>,
}

/// Entries of a feed that may still be what another parser version made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Unreprocessed {
    pub count: TypeCounts,
    /// The lines of a few of them.
    pub samples: Vec<String>,
    /// Some are of a rule type the feed keeps without an expiry, so they stay until the source
    /// lists them again or the feed's format or mode changes.
    pub never_expire: bool,
}

/// `FeedStatus.parser`: `None` when the current parser accounts for every entry.
pub(super) async fn status(s: &SharedState, def: &FeedDef) -> Result<Option<ParserStatus>> {
    let status = current(s, def).await?;
    Ok((status.state != "current" || status.unreprocessed.is_some()).then_some(status))
}

/// The run that failed to read the feed's file with settings `want`, which its entries were not read
/// with: the last try, a replay or, while no bundle needs a review, a re-ingest. One that is
/// superseded counts only without `replay_due`, the replay that starts instead: it is tried again,
/// or was held for bundles that no longer need the review.
fn failed_edit(c: &Connection, feed: &str, want: &IngestParams, replay_due: bool) -> Result<Option<RunRow>> {
    if store::blob_to_reingest(c, feed, want)?.is_none() {
        return Ok(None);
    }
    Ok(store::newest_reread(c, feed)?.filter(|r| {
        r.status == Some(RunStatus::Rejected)
            && !(replay_due && r.gate.as_deref() == Some("superseded"))
            && r.params.as_ref().is_some_and(|p| !p.reads_differently(want))
    }))
}

async fn current(s: &SharedState, def: &FeedDef) -> Result<ParserStatus> {
    let (feed, want) = (def.id.clone(), IngestParams::of(def));
    let (running, rereading) = (s.feeds.is_replaying(&feed), s.feeds.is_rereading(&feed));
    let modules = s.config.modules.clone();
    s.db.read(move |c| {
        let waits = outstanding(c, &modules, &feed, &want)?;
        let mut settings = waits.as_ref().is_some_and(|due| !due.parser);
        let waits = waits.is_some();
        let stopped = waits && due(c, &modules, &feed, &want)?.is_none();
        // The bundles that decide which run reads an edit can change after it failed: the last try counts.
        let replay = match running {
            true => None,
            false => failed_edit(c, &feed, &want, waits)?,
        };
        let replay = match stopped && !running && replay.is_none() {
            true => store::newest_replay(c, &feed)?,
            false => replay,
        };
        let failed = !stopped && replay.is_some();
        settings |= failed;
        let running = running || (failed && rereading);
        let state = match replay.as_ref().and_then(|r| r.status) {
            _ if running => "running",
            Some(RunStatus::Held) => "held",
            Some(_) => "rejected",
            None if waits => "waiting",
            None => "current",
        };
        let count = store::unreprocessed(c, &feed)?;
        let unreprocessed = (count.total() > 0).then_some(Unreprocessed {
            count,
            samples: store::unreprocessed_samples(c, &feed)?,
            never_expire: RuleType::ALL
                .iter()
                .any(|t| count.get(*t) > 0 && want.expire_after(*t).is_none()),
        });
        Ok(ParserStatus {
            state: state.into(),
            settings,
            replay,
            unreprocessed,
        })
    })
    .await
}

/// The body of `POST /feeds/{id}/parser-replay`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayBody {
    /// The held replay whose changes were reviewed: apply them. Without it, a rejected replay is
    /// tried again.
    pub approve: Option<i64>,
}

/// `POST /feeds/{id}/parser-replay`: approves a held replay, or tries a rejected one again.
pub(super) async fn act(s: &SharedState, def: &FeedDef, body: ReplayBody) -> ApiResult<ParserStatus> {
    let (feed, want) = (def.id.clone(), IngestParams::of(def));
    let refused = |code, message: &str| Err(ApiError::new(StatusCode::CONFLICT, code, message));
    match body.approve {
        Some(run) => {
            let f = feed.clone();
            let modules = s.config.modules.clone();
            let waits = s.db.read(move |c| held(c, &modules, &f, &want)).await?;
            if waits.is_none_or(|(id, _)| id != run) {
                return refused("not_waiting", "this parser replay no longer waits for approval");
            }
            if !s.feeds.start_replay(s, &feed, Some(run)).await? {
                return refused("busy", "the feed or the job queue is busy; try again in a while");
            }
        }
        None => {
            if current(s, def).await?.state != "rejected" {
                return refused("not_waiting", "no parser replay of this feed was rejected");
            }
            // A task of its own: the writer finishes the write of a request whose client went away, and
            // the replay must start then too.
            let (st, f) = (s.clone(), feed.clone());
            let again = tokio::spawn(async move {
                let feed = f.clone();
                st.db
                    .write(move |c| Ok::<_, anyhow::Error>(forget_failure(c, &feed)?))
                    .await?;
                st.feeds.look_again(&st, &f).await;
                Ok::<_, anyhow::Error>(())
            });
            again.await.map_err(anyhow::Error::from)??;
        }
    }
    Ok(current(s, def).await?)
}

/// The check of a stored entry by its own line with settings `params`. `known`: every entry of
/// the feed was read with these format settings.
///
/// The line replaces the entry only when it is whole, is one rule for the current parser without
/// anything around it in the file, still names the entry's key, and was the entry's line the
/// last time a run listed it (a later run may have listed the rule by another line, which is not
/// kept).
pub(super) fn stored_line(params: &IngestParams, known: bool) -> StoredLine {
    let by_line = matches!(
        params.format,
        FeedFormat::Adblock | FeedFormat::Hosts | FeedFormat::Plain
    );
    let params = params.clone();
    let policy = params.policy();
    Arc::new(move |rec: &Rec| {
        // `cut` may stop up to three bytes short of the limit.
        if !known || !by_line || rec.raw.len() + 3 >= MAX_RAW {
            return LineCheck::Unknown;
        }
        let line =
            picket_rules::formats::parse_line_with(params.rules_format(), params.read(), &rec.raw, false);
        let Line::Items(items) = line else {
            return LineCheck::Unknown;
        };
        let same = items.iter().any(|i| match i {
            Item::Rule(r) => {
                r.rule_type == rec.rule_type
                    && r.kind == rec.kind
                    && r.key == rec.key
                    && r.flags.0 == rec.flags
                    && r.value_json() == rec.value_json
            }
            _ => false,
        });
        if same {
            return LineCheck::Same;
        }
        let own_line = match rec.seen {
            Seen::First => true,
            Seen::Run(r) => r.id <= rec.first_run.id,
            Seen::Every => false,
        };
        let mut rules = items
            .iter()
            .filter(|i| !matches!(i, Item::Notice(_) | Item::BrowserOnly(_)));
        let (Some(Item::Rule(rule)), None) = (rules.next(), rules.next()) else {
            return LineCheck::Unknown;
        };
        if !own_line
            || rule.rule_type != rec.rule_type
            || params.mode(rule.rule_type) != Mode::Aggregate
            || !policy.dropping(rule).is_empty()
            || !names_key(rec)
        {
            return LineCheck::Unknown;
        }
        let mut staged = super::ingest::staged(rule, rec.raw.clone(), rec.line_no, rec.first_seen_us());
        staged.observed = Some(Observed {
            seen: match rec.seen {
                Seen::Run(r) => r,
                _ => rec.first_run,
            },
            dropped: rec.dropped,
            in_file: false,
        });
        LineCheck::Superseded(Box::new(staged))
    })
}

/// True when the entry's line holds its key as written.
fn names_key(rec: &Rec) -> bool {
    let key = match rec.kind {
        Kind::Name | Kind::HostMapping => picket_rules::name::reverse_dotted(&rec.key),
        _ => rec.key.clone(),
    };
    rec.raw.to_ascii_lowercase().contains(&key.to_ascii_lowercase())
}

/// The feed's entries a replay takes along with its file: their first-seen dates, by their
/// lines, and the replacements of superseded ones outside the file.
pub(super) struct Survey {
    pub view: Arc<FeedView>,
    pub replay: Replay,
    pub line: StoredLine,
}

impl Survey {
    pub fn of(view: Arc<FeedView>, listing: Listing, line: StoredLine) -> Option<Self> {
        match listing {
            Listing::Replay(replay) => Some(Self { view, replay, line }),
            _ => None,
        }
    }

    /// What the file's own entries carry: its listing.
    pub fn observed(&self) -> Option<Observed> {
        self.replay.observed.map(|seen| Observed {
            seen,
            dropped: None,
            in_file: true,
        })
    }

    /// Reads the store's open entries into `stage`, reporting progress as reading a file does.
    pub fn stage(
        &self,
        stage: &mut Stage,
        mut progress: impl FnMut(u64) -> std::result::Result<(), ParseFailed>,
    ) -> std::result::Result<(), ParseFailed> {
        let staged = |e| ParseFailed::Other(format!("cannot stage the feed's entries: {e}"));
        let mut n = 0u64;
        for sect in Sect::ALL {
            let mut entries = Merge::streaming(&self.view.segs, sect);
            while let Some(rec) = entries.pull().map_err(ParseFailed::Store)? {
                n += 1;
                if n.is_multiple_of(SURVEY_ENTRIES) {
                    progress(STEP_BYTES / 16)?;
                }
                if !rec.is_open() {
                    continue;
                }
                stage
                    .push_date(&rec.raw, Some(rec.first_seen_us()))
                    .map_err(staged)?;
                let outside = !self.replay.replace_all && !self.replay.owns(&self.view, &rec);
                if outside && let LineCheck::Superseded(s) = (self.line)(&rec) {
                    stage.push(&s).map_err(staged)?;
                }
            }
        }
        Ok(())
    }
}

/// The types `params` kept in aggregate mode; every type when the settings are not known, which
/// closes nothing the file may not stand for.
pub(super) fn aggregated(params: Option<&IngestParams>) -> [bool; 3] {
    let mut out = [true; 3];
    if let Some(p) = params {
        for t in RuleType::ALL {
            out[type_index(t)] = p.mode(t) == Mode::Aggregate;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{FeedDef, ModeSpec};
    use crate::store::record::RunRef;

    const MON: RunRef = RunRef { id: 1, at: 1_000 };
    const TUE: RunRef = RunRef { id: 2, at: 2_000 };

    fn params(format: FeedFormat) -> IngestParams {
        let mut def = FeedDef {
            format,
            ..FeedDef::default()
        };
        for m in [&mut def.modes.dns, &mut def.modes.ip] {
            *m = ModeSpec {
                mode: Mode::Aggregate,
                ..ModeSpec::default()
            };
        }
        IngestParams::of(&def)
    }

    /// What `format` makes of `line`, as an entry that Monday's run added and Tuesday's no longer
    /// listed.
    fn entry(format: FeedFormat, line: &str) -> Rec {
        let p = params(format);
        let parsed = picket_rules::formats::parse_line_with(p.rules_format(), p.read(), line, false);
        let Line::Items(items) = parsed else {
            panic!("{line} is a comment")
        };
        let Some(Item::Rule(rule)) = items.first() else {
            panic!("{line} is no rule: {items:?}")
        };
        Rec {
            seen: Seen::Run(MON),
            dropped: Some(TUE),
            ..super::super::testkit::rule(1, rule, line, MON)
        }
    }

    fn check(format: FeedFormat, known: bool, rec: &Rec) -> LineCheck {
        stored_line(&params(format), known)(rec)
    }

    /// `*.exaapi.com` as a parser read it that took it for text, which `a.exaapi.com.evil.net` has
    /// too.
    fn loose() -> Rec {
        let rec = entry(FeedFormat::Adblock, "||*.exaapi.com");
        assert_eq!(rec.kind, Kind::Pattern);
        Rec {
            key: "*.exaapi.com".into(),
            raw: "*.exaapi.com".into(),
            ..rec
        }
    }

    #[test]
    fn a_superseded_line_keeps_its_history() {
        let loose = loose();
        let LineCheck::Superseded(s) = check(FeedFormat::Plain, true, &loose) else {
            panic!("the line is another rule now");
        };
        assert_eq!((s.kind, s.key.as_str()), (Kind::Name, "com.exaapi"));
        assert_eq!(s.raw, loose.raw);
        assert_eq!(s.first_seen, MON.at);
        assert_eq!(
            s.observed,
            Some(Observed {
                seen: MON,
                dropped: Some(TUE),
                in_file: false,
            })
        );
    }

    #[test]
    fn a_line_that_cannot_tell_leaves_its_entry() {
        let unknown = |rec: &Rec, known: bool, why: &str| {
            let got = check(FeedFormat::Plain, known, rec);
            assert!(matches!(got, LineCheck::Unknown), "{why}");
        };
        assert!(matches!(
            check(FeedFormat::Plain, true, &entry(FeedFormat::Plain, "a.example")),
            LineCheck::Same
        ));
        unknown(&loose(), false, "read with settings that are not known");
        unknown(
            &Rec {
                seen: Seen::Run(TUE),
                ..loose()
            },
            true,
            "listed later, maybe by another line",
        );
        unknown(
            &Rec {
                key: "*.other.example".into(),
                ..loose()
            },
            true,
            "the line does not name the entry",
        );
        unknown(
            &Rec {
                raw: format!("*.exaapi.com # {}", "x".repeat(MAX_RAW)),
                ..loose()
            },
            true,
            "the line may have been cut",
        );
        unknown(
            &Rec {
                raw: "*.exaapi.com and more".into(),
                ..loose()
            },
            true,
            "the line is no rule now",
        );
        let hosts = Rec {
            raw: "0.0.0.0 exaapi.com other.example".into(),
            key: "com.exaapi".into(),
            kind: Kind::Pattern,
            ..loose()
        };
        assert!(
            matches!(check(FeedFormat::Hosts, true, &hosts), LineCheck::Unknown),
            "a line of several rules has siblings"
        );
    }
}
