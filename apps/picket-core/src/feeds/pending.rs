//! A feed's held or rejected update (#126, UI need A-7): what waits, why, what happens next, and
//! the admin's two actions on it.
//!
//! - **What waits** is the feed's newest download while it is held by the change-ratio gate, or
//!   rejected by a gate (`parse_errors`, `entries`, `drop`, `too_large`) and not discarded. An outcome no gate
//!   judged (`superseded`, `import_stale`, `import_dropped`, `discarded`) waits for nothing.
//! - **When it is judged again:** a held update waits from `feed_state.held_since` (a newer
//!   download that differs too much restarts that clock); from `held_since + confirm_after` a
//!   check that finds the same content, or a newer download within the held one's change limit,
//!   applies it. Being judged again skips only the change-ratio gate. A rejected update is never
//!   tried again by itself; an edit of the feed's settings judges it again (`maybe_regate`).
//! - **Accept** (`POST /feeds/{id}/runs/{run}/accept`, held only): exactly the content reviewed
//!   (`blob`) is applied like a confirmation, without the change-ratio gate and judged by every
//!   other gate with the current parameters, as a job ([`super::ingest::Work::Accept`]). A
//!   retried request finds the job queued, running or done and answers its state. A rejected
//!   update is not accepted by hand (`422 not_overridable`): its gates judge the content itself,
//!   not how much it changed. One that waits for nothing (discarded, or an outcome no gate
//!   judged) is `409 not_waiting`.
//! - **Discard** (`POST …/discard`) ends the wait: a held update becomes rejected (gate
//!   `discarded`), a rejected one is marked. An edit of how the file is read no longer judges it
//!   again, only one of `update_gates` does; the feed keeps what it had and its `feed_held`
//!   alert is resolved. It takes the feed for the write, so while a run of the feed is in
//!   progress or queued it is `409 busy`. Once a discard has committed, a retry answers the row it saved, even then (a read: it neither
//!   waits for nor takes the feed), for as long as that discard stands: a later judgement of
//!   the run (an `update_gates` edit re-gating it) or the feed's deletion ends it, and a run
//!   held again by a re-gate is discarded again like any. A request overlapping a discard not
//!   yet committed, or one whose lookup fails, gets no reader within [`BUSY_LOOKUP_WAIT`] or
//!   finds another busy discard's lookup still reading, is still `409 busy`.
//!
//! Every end of a wait is recorded on the run's row ([`Resolution`]), and a waiting run that is
//! applied moves to a new id with `source_run` naming the old one, which `GET
//! /feeds/{id}/runs/{old}` still finds. So does one held from then on for what a new parser lets
//! through ([`super::review`]): that is another update to review.

use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::Instrument;

use super::store::{self, Resolution, RunRow};
use super::types::{RunKind, RunStatus, TypeCounts};
use crate::config::model::UpdateGates;
use crate::modules::Catalogues;
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiResult};

/// One rule type's change against the content in use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TypeChange {
    /// `dns`, `ip` or `browser`.
    pub rule_type: String,
    pub added: u64,
    pub removed: u64,
    /// The entries of this type in use.
    pub previous: u64,
    /// The most changes the change-ratio gate allows against `previous` with the current
    /// settings.
    pub limit: u64,
}

/// The content still in use: the feed's newest applied run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct InUse {
    pub run: i64,
    /// When it was confirmed or applied (else downloaded).
    pub at: Option<String>,
    pub total: TypeCounts,
}

/// What happens next by itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Next {
    /// `judged_again` (a held update) or `none` (a rejected one).
    pub kind: String,
    /// The ways it is judged again: `same_content` (a check finds the same content at the
    /// source; a check that compares only the start of the file does not count) and
    /// `close_download` (a newer download differs from it by no more than the change limit).
    pub ways: Vec<String>,
    /// The earliest time either can apply it: `since + update_gates.confirm_after`.
    pub earliest: Option<String>,
    /// In words; never promises acceptance (the other gates still judge it).
    pub explanation: String,
}

/// A feed's held or rejected update (`FeedStatus.pending_update`, and the `feed_held` alert's
/// `details.pending_update`).
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct PendingUpdate {
    pub run: i64,
    /// `held` or `rejected`.
    pub status: String,
    pub gate: Option<String>,
    /// Core's reason, in words.
    pub reason: Option<String>,
    /// Per rule type with changes or entries in use: the update against the content in use.
    pub changes: Vec<TypeChange>,
    /// Held: when the wait began (`feed_state.held_since`), the clock `confirm_after` counts
    /// from; rejected: null.
    pub since: Option<String>,
    pub downloaded_at: Option<String>,
    /// The content hash to send with an accept: the update reviewed.
    pub blob: Option<String>,
    pub in_use: Option<InUse>,
    pub next: Next,
    /// What an admin can do: `accept` (held), `discard`, `check_now` (a provider feed).
    pub actions: Vec<String>,
    /// An admin's accept of this run: `queued` (behind the feed's job in progress, or until its next try) or
    /// `running`; null when none.
    pub accept: Option<String>,
    /// A re-judging after an edit of the feed's settings waits for the feed to be free.
    pub regate_queued: bool,
    /// How the last attempt to judge it again ended (a rejected update an accept, a re-gate or
    /// a check judged): its row's resolution.
    pub last_judged: Option<Resolution>,
    /// Parse summary (error/warning counts and samples) of the waiting run.
    pub parse: Option<super::types::ParseSummary>,
}

fn waiting_gate(status: Option<RunStatus>, gate: Option<&str>) -> bool {
    match status {
        Some(RunStatus::Held) => true,
        Some(RunStatus::Rejected) => gate.is_some_and(|g| store::gate_kind(g) == "gate"),
        _ => false,
    }
}

fn rejection_resolved(status: Option<RunStatus>, resolution: Option<&Resolution>) -> bool {
    status == Some(RunStatus::Rejected) && resolution.is_some_and(|r| r.how != "rejected")
}

struct WaitingDownload {
    id: i64,
    held: bool,
    gate: Option<String>,
    reason: Option<String>,
    downloaded_at: Option<String>,
    blob: Option<String>,
    added: TypeCounts,
    removed: TypeCounts,
    resolution: Option<Resolution>,
    held_since: Option<String>,
    parse: Option<super::types::ParseSummary>,
}

fn waiting_download(c: &Connection, feed: &str) -> rusqlite::Result<Option<WaitingDownload>> {
    c.query_row(
        &format!(
            "SELECT id, status, gate, error, downloaded_at, blob, added_json, removed_json, resolution_json,
                         CASE WHEN status = 'held' THEN (SELECT held_since FROM feed_state WHERE feed_id = ?1) END,
                         parse_json
                  FROM feed_runs WHERE feed_id = ?1 AND {} ORDER BY id DESC LIMIT 1",
            store::DOWNLOAD_KINDS_SQL
        ),
        [feed],
        |r| {
            let status = r.get::<_, Option<String>>(1)?.map(|s| RunStatus::parse(&s));
            if !matches!(status, Some(RunStatus::Held | RunStatus::Rejected)) {
                return Ok(None);
            }
            let gate: Option<String> = r.get(2)?;
            if !waiting_gate(status, gate.as_deref()) {
                return Ok(None);
            }
            let resolution: Option<Resolution> = store::json_or_default(r.get(8)?);
            if rejection_resolved(status, resolution.as_ref()) {
                return Ok(None);
            }
            let parse: Option<super::types::ParseSummary> = store::json_or_default(r.get(10)?);
            Ok(Some(WaitingDownload {
                id: r.get(0)?,
                held: status == Some(RunStatus::Held),
                gate,
                reason: r.get(3)?,
                downloaded_at: r.get(4)?,
                blob: r.get(5)?,
                added: store::json_or_default(r.get(6)?),
                removed: store::json_or_default(r.get(7)?),
                resolution,
                held_since: r.get(9)?,
                parse,
            }))
        },
    )
    .optional()
    .map(Option::flatten)
}

/// True when an update of the feed waits, held or rejected.
pub(super) fn waits(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    Ok(waiting_download(c, feed)?.is_some())
}

fn in_use(c: &Connection, feed: &str) -> rusqlite::Result<Option<InUse>> {
    // Derive active counts from `feed_store` when available so counts stay independent of
    // `feed_runs` retention.
    let active_totals = crate::store::control::live_store(c, feed)
        .ok()
        .flatten()
        .map(|s| TypeCounts {
            dns: s.open[crate::store::feed::type_index(picket_rules::RuleType::Dns)],
            ip: s.open[crate::store::feed::type_index(picket_rules::RuleType::Ip)],
            browser: s.open[crate::store::feed::type_index(picket_rules::RuleType::Browser)],
        });
    let row = c
        .query_row(
            &format!(
                "SELECT id, coalesce(confirmed_at, downloaded_at, updated_at), total_json FROM feed_runs
                  WHERE feed_id = ?1 AND status = 'accepted' AND {} ORDER BY id DESC LIMIT 1",
                store::SOURCE_KINDS_SQL
            ),
            [feed],
            |r| {
                Ok(InUse {
                    run: r.get(0)?,
                    at: r.get(1)?,
                    total: active_totals.unwrap_or_else(|| store::json_or_default(r.get(2).ok().flatten())),
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// The feed's waiting update, read on `c` (a transaction too, so the `feed_held` alert can carry
/// it). `provider_feed`: whether a check can be asked for.
pub fn read(
    c: &Connection,
    modules: &Catalogues,
    feed: &str,
    update_gates: &UpdateGates,
    provider_feed: bool,
) -> anyhow::Result<Option<PendingUpdate>> {
    let Some(run) = waiting_download(c, feed)? else {
        return Ok(None);
    };
    let in_use = in_use(c, feed)?;
    let held = run.held;
    let prev = in_use.as_ref().map(|r| r.total).unwrap_or_default();
    let changes = picket_rules::RuleType::ALL
        .iter()
        .filter_map(|t| {
            let (added, removed, previous) = (run.added.get(*t), run.removed.get(*t), prev.get(*t));
            (added > 0 || removed > 0 || previous > 0).then(|| TypeChange {
                rule_type: t.as_str().into(),
                added,
                removed,
                previous,
                limit: super::gates::allowance(update_gates, previous),
            })
        })
        .collect();
    let since = if held {
        run.held_since
            .as_deref()
            .and_then(crate::util::parse_ts)
            .or_else(|| run.downloaded_at.as_deref().and_then(crate::util::parse_ts))
    } else {
        None
    };
    let earliest = since.map(|s| {
        picket_api::time::saturating_add(
            s,
            jiff::SignedDuration::from_secs(crate::util::sat_i64(update_gates.confirm_after.as_secs())),
        )
    });
    let parser_held = held
        && run.gate.as_deref() == Some(super::ingest::PARSER_SCOPE)
        && store::run_by_id(c, run.id)?
            .map(|r| super::replay::waits_for_admin(c, modules, feed, &r))
            .transpose()?
            .unwrap_or(false);
    let next = if parser_held {
        Next {
            kind: "none".into(),
            ways: vec![],
            earliest: None,
            explanation: "Waits for an admin: the feed's lines are read differently since they were \
                          last applied, and this update would let more through"
                .into(),
        }
    } else if held {
        Next {
            kind: "judged_again".into(),
            ways: vec!["same_content".into(), "close_download".into()],
            earliest: earliest.map(|t| crate::util::ts(&t)),
            explanation: "Judged again once a check finds the same content at the source after the \
                          earliest time, or a newer download differs from it by no more than the \
                          change limit; only the change limit is skipped, so the other gates can \
                          still reject it"
                .into(),
        }
    } else {
        Next {
            kind: "none".into(),
            ways: vec![],
            earliest: None,
            explanation: "Not tried again by itself: a change of the feed's settings judges it \
                          again, and the feed's next download replaces it"
                .into(),
        }
    };
    let mut actions = Vec::new();
    if held {
        actions.push("accept".to_string());
    }
    actions.push("discard".to_string());
    if provider_feed {
        actions.push("check_now".to_string());
    }
    Ok(Some(PendingUpdate {
        run: run.id,
        status: if held { "held" } else { "rejected" }.into(),
        gate: run.gate,
        reason: run.reason,
        changes,
        since: since.map(|t| crate::util::ts(&t)),
        downloaded_at: run.downloaded_at,
        blob: run.blob,
        in_use,
        next,
        actions,
        accept: None,
        regate_queued: false,
        last_judged: run.resolution,
        parse: run.parse,
    }))
}

/// [`read`] with what the runtime knows: an accept queued or running, a re-gate queued.
pub async fn current(s: &SharedState, feed: &str) -> ApiResult<Option<PendingUpdate>> {
    let Some(def) = s.feeds.def(feed) else {
        return Ok(None);
    };
    let f = feed.to_string();
    let provider = def.provider.is_some();
    let (update_gates, modules) = (def.update_gates.clone(), s.config.modules.clone());
    let p =
        s.db.read(move |c| read(c, &modules, &f, &update_gates, provider))
            .await?;
    Ok(p.map(|mut p| {
        p.accept = s
            .feeds
            .accept_pending(feed)
            .filter(|a| a.run == p.run)
            .map(|a| if a.running { "running" } else { "queued" }.to_string());
        p.regate_queued = s.feeds.regate_pending(feed);
        p
    }))
}

/// The body of an accept.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptBody {
    /// The content hash of the update reviewed (`pending_update.blob`): only that content is
    /// accepted.
    pub blob: String,
}

/// Where an accept stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AcceptOutcome {
    /// The run asked for.
    pub run: i64,
    /// `queued` (behind the feed's job in progress, or until its next try), `running`, `accepted` or `rejected` (another
    /// gate rejected the content: `gate`, `reason`).
    pub state: String,
    /// `accepted`: the id the run moved to.
    pub accepted_as: Option<i64>,
    pub gate: Option<String>,
    pub reason: Option<String>,
    /// `accepted` or `rejected`: how its wait ended.
    pub resolution: Option<Resolution>,
}

fn superseded(run: i64, newer: Option<i64>) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "superseded",
        match newer {
            Some(n) => format!("run {run} is no longer the feed's waiting update: run {n} replaced it"),
            None => format!("run {run} is no longer the feed's waiting update"),
        },
    )
    .with_details(json!({ "run": run, "newer": newer }))
}

fn not_waiting(run: i64, status: Option<RunStatus>) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "not_waiting",
        format!(
            "run {run} is not waiting ({})",
            status.map_or("unknown", |s| s.as_str())
        ),
    )
}

/// What the store holds about run `run` of `feed`: its row, the row it moved to when applied,
/// and the feed's newest download.
fn rows(
    c: &Connection,
    feed: &str,
    run: i64,
) -> rusqlite::Result<(Option<RunRow>, Option<RunRow>, Option<i64>)> {
    let row = store::run_by_id(c, run)?.filter(|r| r.feed_id == feed);
    let moved = c
        .query_row(
            &format!(
                "SELECT {} FROM feed_runs WHERE feed_id = ?1 AND source_run = ?2",
                store::RUN_COLUMNS
            ),
            params![feed, run],
            store::row_to_run,
        )
        .optional()?;
    let newest = store::newest_download(c, feed)?.map(|r| r.id);
    Ok((row, moved, newest))
}

/// `POST /feeds/{id}/runs/{run}/accept`.
pub async fn accept(s: &SharedState, feed: &str, run: i64, blob: String) -> ApiResult<AcceptOutcome> {
    if blob.is_empty() || blob.len() > 128 {
        return Err(ApiError::bad_request(
            "blob: the content hash of the update reviewed",
        ));
    }
    let f = feed.to_string();
    let (row, moved, newest) =
        s.db.read(move |c| Ok::<_, anyhow::Error>(rows(c, &f, run)?))
            .await?;
    let done = |r: &RunRow, state: &str| AcceptOutcome {
        run,
        state: state.into(),
        accepted_as: (state == "accepted").then_some(r.id),
        gate: r.gate.clone(),
        reason: r.error.clone(),
        resolution: r.resolution.clone(),
    };
    // A retried accept of content already applied: its outcome.
    if let Some(m) = moved {
        // Moved, but it waits again: for what a new parser lets through, which was not reviewed.
        if m.blob.as_deref() == Some(blob.as_str()) && m.status != Some(RunStatus::Held) {
            return Ok(done(&m, "accepted"));
        }
        return Err(superseded(run, Some(m.id)));
    }
    let Some(row) = row else {
        return Err(ApiError::not_found("no such run"));
    };
    if row.blob.as_deref() != Some(blob.as_str()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "superseded",
            format!("run {run} holds other content than the update reviewed"),
        )
        .with_details(json!({ "run": run, "newer": null })));
    }
    match row.status {
        Some(RunStatus::Held) => {}
        Some(RunStatus::Rejected) => {
            let r = row.resolution.as_ref();
            if r.is_some_and(|r| r.how == "rejected" && r.by == "admin") {
                // A retried accept that another gate rejected: its outcome.
                return Ok(done(&row, "rejected"));
            }
            if r.is_some_and(|r| r.how == "superseded") || row.gate.as_deref() == Some("superseded") {
                return Err(superseded(run, r.map(|r| r.run).filter(|n| *n != run)));
            }
            // Discarded (held or rejected), or an outcome no gate judged: it waits for nothing.
            if r.is_some_and(|r| r.how == "discarded")
                || row.gate.as_deref().is_none_or(|g| store::gate_kind(g) != "gate")
            {
                return Err(not_waiting(run, row.status));
            }
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_overridable",
                format!(
                    "run {run} was rejected by the {} gate, which judges the content itself; only a held update can be accepted",
                    row.gate.as_deref().unwrap_or("unknown")
                ),
            ));
        }
        other => return Err(not_waiting(run, other)),
    }
    if newest != Some(run) {
        return Err(superseded(run, newest));
    }
    if let Some(a) = s
        .feeds
        .accept_pending(feed)
        .filter(|a| a.run == run && a.blob == blob)
    {
        return Ok(AcceptOutcome {
            run,
            state: if a.running { "running" } else { "queued" }.into(),
            accepted_as: None,
            gate: None,
            reason: None,
            resolution: None,
        });
    }
    // In a task of its own, so a dropped request leaves no stored accept that nothing runs. The update
    // is looked at again where the accept is stored: a newer one may have been held, and accepted.
    let (s2, f) = (s.clone(), feed.to_string());
    let task = tokio::spawn(async move {
        let (feeds, f2) = (s2.clone(), f.clone());
        let newest = s2
            .db
            .write(move |c| {
                let same = |a: super::AcceptReq| a.run == run && a.blob == blob;
                if feeds.feeds.accept_pending(&f2).is_some_and(same) {
                    // Another request for it was first: its runs stay counted.
                    return Ok(None);
                }
                let newest = store::newest_download(c, &f2)?.map(|r| (r.id, r.status, r.blob));
                if newest == Some((run, Some(RunStatus::Held), Some(blob.clone()))) {
                    store::set_accept(c, &f2, run)?;
                    feeds.feeds.queue_accept(&f2, run, blob);
                    return Ok(None);
                }
                Ok::<_, anyhow::Error>(Some(newest.map(|(id, status, _)| (id, status))))
            })
            .await?;
        s2.feeds.begin_accept(&s2, &f);
        Ok::<_, anyhow::Error>(newest)
    });
    match task
        .await
        .map_err(|e| anyhow::anyhow!("the accept's task failed: {e}"))??
    {
        None => {}
        Some(Some((id, status))) if id == run => return Err(not_waiting(run, status)),
        Some(newest) => return Err(superseded(run, newest.map(|(id, _)| id))),
    }
    let a = s.feeds.accept_pending(feed).filter(|a| a.run == run);
    Ok(AcceptOutcome {
        run,
        state: match a {
            Some(a) if !a.running => "queued",
            _ => "running",
        }
        .into(),
        accepted_as: None,
        gate: None,
        reason: None,
        resolution: None,
    })
}

/// True while a committed discard of the run stands: the run is rejected and its resolution is
/// the discard. A later judgement of the run (an `update_gates` edit re-gating it) replaces that
/// resolution, holds the run again or moves it to a new id; then it no longer does.
fn discard_stands(r: &RunRow) -> bool {
    r.status == Some(RunStatus::Rejected) && r.resolution.as_ref().is_some_and(|x| x.how == "discarded")
}

/// The longest a busy discard waits for its lookup ([`discarded`]), a reader of the shared pool
/// included (README §2 Bounded): readers taken by other work never hold up its `409 busy`. A
/// lookup that outlasts it keeps its reader until its read ends, so these lookups hold one
/// reader at most ([`super::Feeds::discard_lookup_slot`]).
const BUSY_LOOKUP_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// The feed's run `run` while a committed discard of it stands ([`discard_stands`]): what a
/// retried discard answers while the feed is busy. A read, so a run of the feed in progress
/// doesn't hold it up. Only a row of this feed's current life is read (none of a deleted feed
/// with its id whose purge waits: its runs are older than the purge's), only a rejected one,
/// and only its resolution is decoded before it is known to be the discard: any other row,
/// whatever else it holds, leaves the answer `409 busy`. So does another busy discard's lookup
/// still reading: it is an error.
async fn discarded(s: &SharedState, feed: &str, run: i64) -> anyhow::Result<Option<RunRow>> {
    let slot = s
        .feeds
        .discard_lookup_slot()
        .ok_or_else(|| anyhow::anyhow!("another busy discard's lookup is still reading"))?;
    let f = feed.to_string();
    let sql = format!(
        "SELECT {} FROM feed_runs WHERE id = ?1 AND feed_id = ?2 AND status = 'rejected'
           AND id > coalesce((SELECT p.run_id FROM feed_purges p WHERE p.feed_id = ?2), 0)",
        store::RUN_COLUMNS
    );
    let row =
        s.db.read(move |c| {
            // The slot is held as long as the reader, past a request that stopped waiting.
            let _slot = slot;
            c.query_row(&sql, params![run, f], |row| {
                let rusqlite::types::ValueRef::Text(bytes) = row.get_ref("resolution_json")? else {
                    return Ok(None);
                };
                if serde_json::from_slice::<Resolution>(bytes).is_ok_and(|r| r.how == "discarded") {
                    return store::row_to_run(row).map(Some);
                }
                Ok(None)
            })
            .optional()
            .map(Option::flatten)
            .map_err(anyhow::Error::from)
        })
        .await?;
    Ok(row)
}

/// The feed a discard took. The discard's write runs in a task that owns it, so the feed is freed
/// when the write has ended: before the discard returns when the request waits for it, and only
/// after the write when the request is dropped (as [`super::Feeds::reload`] keeps its lock), so
/// no run of the feed judges the update while a discard of it may still commit. A discard opens
/// no run, so nothing else is left to clean up. A [`super::JobGuard`] frees its feed later, in a
/// task, because heavy jobs can be dropped while the scheduler holds its queue lock; a discard's
/// task never runs under that lock. At shutdown nothing is freed, as by a `JobGuard`.
struct TakenFeed {
    s: SharedState,
    feed: String,
}

impl Drop for TakenFeed {
    fn drop(&mut self) {
        // Freeing the feed can start what waited for it, in tasks: without a runtime the process
        // is shutting down.
        if self.s.scheduler.heavy.is_closed() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        self.s.feeds.release(&self.s, &self.feed);
    }
}

/// `POST /feeds/{id}/runs/{run}/discard`: the run's row as it is now.
pub async fn discard(s: &SharedState, feed: &str, run: i64) -> ApiResult<RunRow> {
    // The feed is taken for the write, so no run of it (an accept, a confirmation) judges the
    // update while it is discarded.
    if !s.feeds.try_take(feed) {
        // A retried discard writes nothing: while a committed discard stands, it answers the
        // row that discard saved even while a run holds the feed (#115), as it does below when
        // the feed is free. Before that commit, an overlapping request is busy; so is one whose
        // lookup fails, or doesn't get a reader in time, which says nothing about the discard.
        match tokio::time::timeout(BUSY_LOOKUP_WAIT, discarded(s, feed, run)).await {
            Ok(Ok(Some(row))) => return Ok(row),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::warn!(feed, run, error = %format!("{e:#}"),
                "cannot read the run a discard names while its feed is busy; answering busy"),
            Err(_) => tracing::warn!(
                feed,
                run,
                "no reader for the run a discard names while its feed is busy; answering busy"
            ),
        }
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "busy",
            "the feed has a run in progress or queued; try again when it ends",
        ));
    }
    let taken = TakenFeed {
        s: s.clone(),
        feed: feed.to_string(),
    };
    // The write runs in a task that holds the feed, so a dropped request doesn't free it while
    // the write may still commit.
    let task = tokio::spawn(
        async move {
            let r = write_discard(&taken.s, &taken.feed, run).await;
            if r.is_ok() {
                taken.s.feeds.drop_accept(&taken.feed, run);
            }
            drop(taken);
            r
        }
        .in_current_span(),
    );
    match task.await {
        Ok(r) => r,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(_) => Err(anyhow::anyhow!("the discard's task was cancelled").into()),
    }
}

/// A discard's write, with the feed taken ([`TakenFeed`]).
async fn write_discard(s: &SharedState, feed: &str, run: i64) -> ApiResult<RunRow> {
    let f = feed.to_string();
    let alerts = s.alerts.clone();
    let clock = s.clock.clone();
    let coalesced = s.events.coalesced().clone();
    let r = s
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let (row, moved, newest) = rows(&tx, &f, run)?;
            let Some(row) = row else {
                return Ok::<_, anyhow::Error>(Err(match moved {
                    Some(m) => not_waiting(m.id, m.status),
                    None => ApiError::not_found("no such run"),
                }));
            };
            if discard_stands(&row) {
                // A retried discard: the row as it is.
                return Ok(Ok((row, None)));
            }
            if !waiting_gate(row.status, row.gate.as_deref())
                || rejection_resolved(row.status, row.resolution.as_ref())
            {
                return Ok(Err(if row.gate.as_deref() == Some("superseded") {
                    superseded(run, row.resolution.as_ref().map(|r| r.run))
                } else {
                    not_waiting(run, row.status)
                }));
            }
            if newest != Some(run) {
                return Ok(Err(superseded(run, newest)));
            }
            let held = row.status == Some(RunStatus::Held);
            let resolution = Resolution::new("discarded", "admin", run, None, clock.now_ts());
            if held {
                tx.execute(
                    "UPDATE feed_runs SET status = 'rejected', gate = 'discarded', error = ?2, resolution_json = ?3 WHERE id = ?1",
                    params![run, "discarded by an admin", resolution.json()],
                )?;
            } else {
                tx.execute(
                    "UPDATE feed_runs SET resolution_json = ?2 WHERE id = ?1",
                    params![run, resolution.json()],
                )?;
            }
            store::set_held_since(&tx, &f, None)?;
            store::end_accept(&tx, &f, run)?;
            let mut ch = crate::alerts::Changes::default();
            alerts.resolve_in(
                &tx,
                &format!("feed_held:{f}"),
                Some(&json!({"discarded": run})),
                &mut ch,
            )?;
            let after = store::run_by_id(&tx, run)?;
            tx.commit()?;
            alerts.committed(&ch);
            coalesced.feed_run(crate::web::events::FeedRunItem {
                feed: f.clone(),
                run,
                kind: row.kind.unwrap_or(RunKind::Download).as_str().into(),
                status: RunStatus::Rejected.as_str().into(),
                gate: Some(if held { "discarded".into() } else { row.gate.clone().unwrap_or_default() }),
                version: row.version.clone(),
                saved_at: None,
                source_run: None,
            });
            Ok(Ok((after.unwrap_or(row), Some(ch))))
        })
        .await?;
    let (row, ch) = r?;
    if let Some(ch) = ch {
        s.alerts.announce(ch);
    }
    Ok(row)
}
