//! A feed provider's activity over a range (UI need A-14): its checks and its feeds' updates in
//! buckets, and the spans in which it was off, not yet created or paused by a rate limit, so a
//! chart can shade them instead of reading them as failures or missing history.
//!
//! - **Checks:** one per provider check (`feed_provider_checks`, never per feed): worked and
//!   failed, with the median and longest duration.
//! - **Updates:** the runs of the provider's feeds by their time (download, else confirmation),
//!   by outcome, with the entries they added and removed. A deleted feed's runs go with it, so
//!   `feeds_at.membership_complete` is false when one of the provider's feeds was deleted since
//!   `from` (the journal says so).
//! - **States:** `disabled` and `not_created` from the provider's change journal, `paused`
//!   (reason `rate_limited`) from the end of a check a rate limit ended, to the instant it
//!   named or the next check.
//!
//! Every bucket of the range is listed, empty ones included; each drills down to
//! `GET feed-providers/{id}/checks?from&to` and `GET feeds/{feed}/runs?from&to`.

use axum::Json;
use axum::extract::State;
use jiff::Timestamp;
use rusqlite::params;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::SharedState;
use crate::web::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{Op, Routes};
use crate::web::range::{Range, RangeQuery, RangeUsed, step_for};

/// The default range: the last seven days.
pub const DEFAULT_S: i64 = 7 * 86_400;
/// Most rows one answer reads per source; past it the answer says it is cut.
pub const MAX_ROWS: usize = 200_000;

/// `GET feed-providers/{id}/activity?from&to`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ActivityQuery {
    #[serde(flatten)]
    pub range: RangeQuery,
}

/// The provider's checks in one bucket.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct CheckBucket {
    /// The bucket's start, Unix seconds rounded down. Buckets run from the range's exact `from`:
    /// bucket `k` starts `k * step_s` after it.
    pub t: i64,
    pub ok: u64,
    pub failed: u64,
    pub ms_p50: Option<u64>,
    pub ms_max: Option<u64>,
}

/// The provider's feeds' updates in one bucket.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct UpdateBucket {
    pub t: i64,
    pub accepted: u64,
    pub held: u64,
    pub rejected: u64,
    pub expired: u64,
    /// Entries the accepted ones added and removed, every rule type.
    pub added: u64,
    pub removed: u64,
}

/// A span in which the provider wasn't checking as usual.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct StateSpan {
    /// `disabled`, `not_created` or `paused`.
    pub state: String,
    /// `paused`: `rate_limited`.
    pub reason: Option<String>,
    pub from: String,
    pub to: String,
}

/// The feeds the updates cover.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FeedsAt {
    /// The provider's feeds now.
    pub count: u64,
    /// False when one of its feeds was deleted since `from`: that feed's runs are gone.
    pub membership_complete: bool,
}

/// `GET feed-providers/{id}/activity`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Activity {
    pub range: RangeUsed,
    pub checks: Vec<CheckBucket>,
    pub updates: Vec<UpdateBucket>,
    /// In time order, each within the range.
    pub states: Vec<StateSpan>,
    pub feeds_at: FeedsAt,
}

fn sum_counts(json: Option<String>) -> u64 {
    json.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().map(|m| m.values().filter_map(Value::as_u64).sum()))
        .unwrap_or(0)
}

/// The spans of `rows` (the provider's journal, oldest first: `(at, diff)`) in which it was
/// off or not created, within `r`.
fn enabled_spans(rows: &[(Timestamp, Value)], current: bool, r: Range) -> Vec<StateSpan> {
    // The state before the first row: not created when that row creates it, else what its
    // first `enabled` change says it was, else what it is now.
    let first_enabled_before = rows
        .iter()
        .find_map(|(_, d)| d["changes"]["enabled"]["before"].as_bool());
    let mut state: Option<bool> = match rows.first() {
        Some((_, d)) if d["op"] == "create" => None,
        _ => Some(first_enabled_before.unwrap_or(current)),
    };
    let mut points: Vec<(Timestamp, Option<bool>)> = vec![(Timestamp::MIN, state)];
    for (at, d) in rows {
        let next = match d["op"].as_str() {
            Some("create") => Some(d["after"]["enabled"].as_bool().unwrap_or(true)),
            Some("update") => d["changes"]["enabled"]["after"].as_bool().or(state),
            Some("delete") => None,
            _ => state,
        };
        if next != state {
            points.push((*at, next));
            state = next;
        }
    }
    let mut out = Vec::new();
    for (i, (start, st)) in points.iter().enumerate() {
        let end = points.get(i + 1).map(|p| p.0).unwrap_or(Timestamp::MAX);
        let (a, b) = ((*start).max(r.from), end.min(r.to));
        if a >= b {
            continue;
        }
        let name = match st {
            None => "not_created",
            Some(false) => "disabled",
            Some(true) => continue,
        };
        out.push(StateSpan {
            state: name.into(),
            reason: None,
            from: crate::util::ts(&a),
            to: crate::util::ts(&b),
        });
    }
    out
}

async fn activity(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ActivityQuery>,
) -> ApiResult<Json<Activity>> {
    let now = s.clock.now();
    let p = s
        .config
        .model_of(crate::config::EntityKind::FeedProvider)
        .await?
        .feed_providers
        .remove(&id)
        .ok_or_else(|| ApiError::not_found(format!("no feed provider {id:?}")))?;
    let r = q
        .range
        .parse(false, now)?
        .unwrap_or_else(|| Range::ending(now, DEFAULT_S));
    let step = step_for(r.secs(), 60);
    // At the microseconds records store: a range that starts or ends within a second keeps the
    // events of its first and last part.
    let (start_us, step_us) = (r.from.as_microsecond(), step.saturating_mul(1_000_000));
    let span_us = r.to.as_microsecond() - start_us;
    let n = usize::try_from((span_us + step_us - 1) / step_us)
        .unwrap_or(0)
        .max(1);
    let (from_s, to_s) = (crate::util::ts(&r.from), crate::util::ts(&r.to));
    let i = id.clone();
    type Rows = (
        Vec<(String, Option<i64>, bool, Option<String>)>,
        Vec<(String, String, Option<String>, Option<String>)>,
        Vec<(String, String)>,
        bool,
        u64,
        Option<String>,
    );
    let (checks, runs, journal, deleted, feeds, oldest): Rows = s
        .db
        .read(move |c| {
            // The last check before the range too: a pause it began can cover the range's start.
            let mut st = c.prepare(
                "SELECT t, duration_ms, ok, error FROM feed_provider_checks
                 WHERE provider_id = ?1 AND t < ?3 AND t >= coalesce(
                   (SELECT max(t) FROM feed_provider_checks WHERE provider_id = ?1 AND t < ?2), ?2)
                 ORDER BY t LIMIT ?4",
            )?;
            let checks = st
                .query_map(params![i, from_s, to_s, crate::util::sat_i64(MAX_ROWS) + 1], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT coalesce(r.replayed_at, r.downloaded_at, r.confirmed_at, r.updated_at) AS t, r.status, r.added_json, r.removed_json
                 FROM feed_runs r JOIN feeds f ON f.id = r.feed_id
                 WHERE f.provider_id = ?1 AND coalesce(r.kind, 'download') <> 'replay' AND coalesce(r.replayed_at, r.downloaded_at, r.confirmed_at, r.updated_at) >= ?2
                   AND coalesce(r.replayed_at, r.downloaded_at, r.confirmed_at, r.updated_at) < ?3
                 ORDER BY t LIMIT ?4",
            )?;
            let runs = st
                .query_map(params![i, from_s, to_s, crate::util::sat_i64(MAX_ROWS) + 1], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT at, diff_json FROM config_changes WHERE entity = 'feed_provider' AND entity_id = ?1
                 ORDER BY id LIMIT 10000",
            )?;
            let journal = st
                .query_map([&i], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let deleted: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM config_changes WHERE entity = 'feed' AND at >= ?2
                   AND json_extract(diff_json, '$.op') = 'delete'
                   AND json_extract(diff_json, '$.before.provider') = ?1)",
                params![i, from_s],
                |r| r.get(0),
            )?;
            let feeds: i64 = c.query_row("SELECT count(*) FROM feeds WHERE provider_id = ?1", [&i], |r| r.get(0))?;
            let oldest: Option<String> = c.query_row(
                "SELECT min(t) FROM feed_provider_checks WHERE provider_id = ?1",
                [&i],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((checks, runs, journal, deleted, crate::util::nonneg(feeds), oldest))
        })
        .await?;
    let mut used = RangeUsed::new(r, oldest.as_deref().and_then(crate::util::parse_ts), false).step(step);
    if checks.len() > MAX_ROWS || runs.len() > MAX_ROWS {
        used.cut("row_cap");
    }
    let start_s = start_us.div_euclid(1_000_000);
    let bucket = |t: &Timestamp| -> Option<usize> {
        let off = t.as_microsecond() - start_us;
        (off >= 0)
            .then(|| usize::try_from(off / step_us).ok())
            .flatten()
            .filter(|b| *b < n)
    };
    let mut cb: Vec<CheckBucket> = (0..n)
        .map(|k| CheckBucket {
            t: start_s + crate::util::sat_i64(k) * step,
            ..Default::default()
        })
        .collect();
    let mut durations: Vec<Vec<u64>> = vec![Vec::new(); n];
    let mut states: Vec<StateSpan> = Vec::new();
    for (i, (t, ms, ok, error)) in checks.iter().enumerate().take(MAX_ROWS) {
        let Some(at) = crate::util::parse_ts(t) else {
            continue;
        };
        if let Some(until) = error
            .as_deref()
            .and_then(|e| e.strip_prefix("rate limited until "))
            .and_then(crate::util::parse_ts)
        {
            // The pause runs from the check's end. No check runs in one: a later check means it no
            // longer applied (the provider has another source).
            let took = jiff::SignedDuration::from_millis(ms.unwrap_or(0));
            let next = checks.get(i + 1).and_then(|c| crate::util::parse_ts(&c.0));
            let a = picket_api::time::saturating_add(at, took).max(r.from);
            let b = until.min(next.unwrap_or(until)).min(r.to);
            if a < b {
                states.push(StateSpan {
                    state: "paused".into(),
                    reason: Some("rate_limited".into()),
                    from: crate::util::ts(&a),
                    to: crate::util::ts(&b),
                });
            }
        }
        let Some(k) = bucket(&at) else {
            continue;
        };
        if *ok {
            cb[k].ok += 1;
        } else {
            cb[k].failed += 1;
        }
        if let Some(ms) = ms {
            durations[k].push(crate::util::nonneg(*ms));
        }
    }
    for (k, d) in durations.iter_mut().enumerate() {
        if d.is_empty() {
            continue;
        }
        d.sort_unstable();
        cb[k].ms_p50 = Some(d[(d.len() - 1) / 2]);
        cb[k].ms_max = d.last().copied();
    }
    let mut ub: Vec<UpdateBucket> = (0..n)
        .map(|k| UpdateBucket {
            t: start_s + crate::util::sat_i64(k) * step,
            ..Default::default()
        })
        .collect();
    for (t, status, added, removed) in runs.into_iter().take(MAX_ROWS) {
        let Some(k) = crate::util::parse_ts(&t).as_ref().and_then(bucket) else {
            continue;
        };
        let b = &mut ub[k];
        match status.as_str() {
            "accepted" => {
                b.accepted += 1;
                b.added += sum_counts(added);
                b.removed += sum_counts(removed);
            }
            "held" => b.held += 1,
            "rejected" => b.rejected += 1,
            "entries_expired" => b.expired += 1,
            _ => {}
        }
    }
    let journal: Vec<(Timestamp, Value)> = journal
        .into_iter()
        .filter_map(|(at, d)| Some((crate::util::parse_ts(&at)?, serde_json::from_str(&d).ok()?)))
        .collect();
    states.extend(enabled_spans(&journal, p.enabled, r));
    states.sort_by(|a, b| a.from.cmp(&b.from).then(a.state.cmp(&b.state)));
    Ok(Json(Activity {
        range: used,
        checks: cb,
        updates: ub,
        states,
        feeds_at: FeedsAt {
            count: feeds,
            membership_complete: !deleted,
        },
    }))
}

pub fn routes() -> Routes {
    Routes::new().route(
        Op::get(
            "/feed-providers/{id}/activity",
            "getFeedProviderActivity",
            "The provider's checks and its feeds' updates in buckets over the range (default the last 7 days), and the spans it was off, not created or paused by a rate limit (A-14)",
            "feeds",
        )
        .query::<ActivityQuery>()
        .ok::<Activity>(),
        activity,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spans_follow_the_journal() {
        let t = |h: i64| Timestamp::from_second(1_700_000_000 + h * 3600).unwrap();
        let rows = vec![
            (t(2), json!({"op": "create", "after": {"enabled": true}})),
            (
                t(4),
                json!({"op": "update", "changes": {"enabled": {"before": true, "after": false}}}),
            ),
            (
                t(6),
                json!({"op": "update", "changes": {"name": {"before": "a", "after": "b"}}}),
            ),
            (
                t(8),
                json!({"op": "update", "changes": {"enabled": {"before": false, "after": true}}}),
            ),
        ];
        let r = Range {
            from: t(0),
            to: t(10),
        };
        let s = enabled_spans(&rows, true, r);
        let got: Vec<(&str, String, String)> = s
            .iter()
            .map(|x| (x.state.as_str(), x.from.clone(), x.to.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("not_created", crate::util::ts(&t(0)), crate::util::ts(&t(2))),
                ("disabled", crate::util::ts(&t(4)), crate::util::ts(&t(8))),
            ]
        );
        // No journal: the state now held throughout.
        assert_eq!(enabled_spans(&[], false, r).len(), 1);
        assert!(enabled_spans(&[], true, r).is_empty());
    }
}
