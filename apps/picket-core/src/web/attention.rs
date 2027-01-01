//! What needs a person, in one read (UI need A-20): `GET /attention` and `GET /alerts/counts`.
//!
//! - **Alert groups:** the open alerts of warning or critical severity, and every open
//!   `feed_added` (new feeds wait for a review), grouped by kind and subject (the feed, bundle,
//!   edge or provider the alert is about, else its key): one group per cause, with its count, its
//!   worst severity, since when, and the newest alert as the representative. Informational alerts
//!   are records, not calls to act.
//! - **Waiting:** what waits for a person without being an alert: the configuration's errors and
//!   warnings, edge keys to approve, secrets without a value, and core's clock when it is not
//!   synchronised.
//! - **Watched:** conditions on their way to an alert: an offline edge, or a condition an edge
//!   holds (offline or not), whose alert has a delay that has not passed and is not open. Core
//!   counts an edge's time offline as its status says (`offline_since`, never from before core's
//!   start), and `edge_unifi_controller` from no earlier than the end of the edge's start
//!   allowance, as the alert does (`edges::status::start_allowance_end`).
//! - **Counts:** the open alerts by area, severity and kind, exact.
//!
//! The words (what an alert means, what to do) stay the UI's: core says what there is.

use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::extract::State;
use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::{ApiQuery, ApiResult};
use crate::alerts::{Alert, AlertCounts, AlertFilter, AlertState, Severity};
use crate::edges::status;
use crate::error::CoreError;
use crate::state::SharedState;

/// The most open alerts one attention read groups; past it the answer says it is partial.
pub const MAX_OPEN: usize = 20_000;
// The descriptions that state it say 20,000.
const _: () = assert!(MAX_OPEN == 20_000);

/// Open alerts of one cause.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AlertGroup {
    /// `kind:subject`.
    pub key: String,
    pub kind: String,
    /// `traffic`, `lists` or `health`.
    pub area: String,
    /// The worst severity among them.
    pub severity: Severity,
    pub count: u64,
    /// The earliest `first_seen`.
    pub since: String,
    /// The newest of them.
    pub alert: Alert,
}

/// What waits for a person without being an alert.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Waiting {
    pub config_errors: u64,
    pub config_warnings: u64,
    /// Unknown edge keys waiting for approval, and since when the oldest waits.
    pub edges_pending: u64,
    pub edges_pending_since: Option<String>,
    /// Secrets that have no value.
    pub secrets_empty: u64,
    /// Core's wall clock is synchronised.
    pub clock_synced: bool,
    /// Why core can't write to its data directory now, and what to do; null when it can.
    pub write_fault: Option<String>,
}

/// A condition on its way to an alert.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WatchedCondition {
    /// The alert's dedupe key once it opens.
    pub key: String,
    /// The alert kind it will raise (`edge_offline`, `edge_upstream_down`, …).
    pub alert_kind: String,
    pub edge: String,
    /// The condition's own key (an upstream group, a listener), if any.
    pub condition_key: Option<String>,
    /// Since when it has held, as core counts it.
    pub since: String,
    /// The kind's effective delay.
    pub alert_after_s: u64,
    /// When the alert opens if it still holds: `since + alert_after_s`.
    pub alert_at: String,
}

/// `GET /attention`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Attention {
    /// Most severe first, then newest.
    pub alerts: Vec<AlertGroup>,
    pub waiting: Waiting,
    pub watched: Vec<WatchedCondition>,
    /// The open alerts, exact.
    pub counts: AlertCounts,
    /// `ok`, or `partial` when more than 20,000 alerts are open (the groups then come
    /// from the most severe of them; `counts` stays exact).
    pub state: String,
}

fn area_str(a: &Alert) -> String {
    serde_json::to_value(a.area)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "health".into())
}

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 2,
        Severity::Warning => 1,
        Severity::Info => 0,
    }
}

/// The subject an alert is about, for grouping.
fn subject(a: &Alert) -> String {
    if a.kind == "feed_added" && a.feed.is_some() {
        // New feeds wait for a review together, per provider.
        return format!("provider:{}", a.feed_provider.clone().unwrap_or_default());
    }
    a.feed
        .as_ref()
        .map(|f| format!("feed:{f}"))
        .or_else(|| a.bundle.as_ref().map(|b| format!("bundle:{b}")))
        .or_else(|| a.feed_provider.as_ref().map(|p| format!("provider:{p}")))
        .or_else(|| a.edge.as_ref().map(|e| format!("edge:{e}")))
        .unwrap_or_else(|| a.dedupe_key.clone())
}

/// Groups open alerts by cause (module docs).
pub fn groups(open: &[Alert]) -> Vec<AlertGroup> {
    let mut by: HashMap<String, AlertGroup> = HashMap::new();
    for a in open.iter().filter(|a| a.state == AlertState::Open) {
        if a.severity == Severity::Info && a.kind != "feed_added" {
            continue;
        }
        let key = format!("{}:{}", a.kind, subject(a));
        match by.get_mut(&key) {
            None => {
                by.insert(
                    key.clone(),
                    AlertGroup {
                        key,
                        kind: a.kind.clone(),
                        area: area_str(a),
                        severity: a.severity,
                        count: 1,
                        since: a.first_seen.clone(),
                        alert: a.clone(),
                    },
                );
            }
            Some(g) => {
                g.count += 1;
                if a.first_seen < g.since {
                    g.since = a.first_seen.clone();
                }
                if rank(a.severity) > rank(g.severity) {
                    g.severity = a.severity;
                }
                if a.last_seen > g.alert.last_seen {
                    g.alert = a.clone();
                }
            }
        }
    }
    let mut v: Vec<AlertGroup> = by.into_values().collect();
    v.sort_by(|a, b| {
        rank(b.severity)
            .cmp(&rank(a.severity))
            .then(b.since.cmp(&a.since))
            .then(a.key.cmp(&b.key))
    });
    v
}

/// The conditions on their way to an alert (module docs).
pub async fn watched(
    s: &SharedState,
    open_keys: &HashSet<String>,
    now: Timestamp,
) -> ApiResult<Vec<WatchedCondition>> {
    let model = s.config.model().await?;
    let settings = s.settings();
    let mut out = Vec::new();
    let mut push = |kind: &str, edge: &str, ckey: Option<String>, since: Timestamp, after: u64| {
        let key = crate::edges::status::condition_key(kind, edge, ckey.as_deref());
        if after == 0 || open_keys.contains(&key) {
            return;
        }
        let at = picket_api::time::saturating_add(
            since,
            jiff::SignedDuration::from_secs(crate::util::sat_i64(after)),
        );
        if at <= now {
            // Past its delay without an open alert: it was resolved by hand, or the watcher is
            // about to raise it; it is no longer on its way.
            return;
        }
        out.push(WatchedCondition {
            key,
            alert_kind: kind.into(),
            edge: edge.into(),
            condition_key: ckey,
            since: crate::util::ts(&since),
            alert_after_s: after,
            alert_at: crate::util::ts(&at),
        });
    };
    for (id, def) in &model.edges {
        let created = def.created_at.as_deref();
        let (offline_since, after) = crate::edges::status::offline_accounting(s, id, created);
        if let Some(since) = offline_since {
            push("edge_offline", id, None, since, after);
        }
        // The live set, as the watcher counts it: a hello's conditions before the first
        // heartbeat, and the last report's while the edge is offline.
        let live = s.edges.hub.live(id);
        // The end of the edge's start allowance, read once, when a condition waits for it.
        let mut start_end = None;
        for c in &live.conditions {
            let Some((kind, _)) = crate::edges::status::condition_alert(&c.kind) else {
                continue;
            };
            let mut since = s.clock.began(c.since);
            if status::counts_after_start(&settings.alerts, kind) {
                if start_end.is_none() {
                    start_end = Some(start_allowance_end(s, id, now).await?);
                }
                if let Some(Some(end)) = start_end {
                    since = since.max(end);
                }
            }
            let after = settings.alerts.threshold(kind).as_secs();
            push(kind.kind(), id, c.key.clone(), since, after);
        }
    }
    out.sort_by(|a, b| a.alert_at.cmp(&b.alert_at).then(a.key.cmp(&b.key)));
    Ok(out)
}

/// The end of `edge`'s start allowance ([`status::start_allowance_end`]).
async fn start_allowance_end(s: &SharedState, edge: &str, now: Timestamp) -> ApiResult<Option<Timestamp>> {
    let edge = edge.to_owned();
    let end =
        s.db.read(move |c| {
            let end = status::start_allowance_end(c, &edge, now)?;
            Ok::<_, CoreError>(end)
        })
        .await?;
    Ok(end)
}

pub async fn attention(State(s): State<SharedState>) -> ApiResult<Json<Attention>> {
    let now = s.clock.now();
    let filter = AlertFilter {
        state: Some(AlertState::Open),
        ..Default::default()
    };
    let mut open = s.alerts.list(filter, None, MAX_OPEN + 1).await?;
    let more = open.len() > MAX_OPEN;
    open.truncate(MAX_OPEN);
    let open_keys: HashSet<String> = open.iter().map(|a| a.dedupe_key.clone()).collect();
    let counts = s.alerts.counts(Some(AlertState::Open)).await?;
    let issues = s.config.issues().await?;
    let errors = issues
        .iter()
        .filter(|i| i.severity == crate::config::validate::Severity::Error)
        .count() as u64;
    let pending = crate::edges::list_pending(&s.db).await?;
    let secrets = s
        .config
        .model_of(crate::config::EntityKind::Secret)
        .await?
        .secrets;
    Ok(Json(Attention {
        alerts: groups(&open),
        waiting: Waiting {
            config_errors: errors,
            config_warnings: issues.len() as u64 - errors,
            edges_pending: pending.len() as u64,
            edges_pending_since: pending.iter().map(|p| p.first_seen.clone()).min(),
            secrets_empty: secrets.values().filter(|m| !m.has_value).count() as u64,
            clock_synced: s.clock.synced(),
            write_fault: s.write_fault.get().map(|f| f.message().into()),
        },
        watched: watched(&s, &open_keys, now).await?,
        counts,
        state: if more { "partial" } else { "ok" }.into(),
    }))
}

/// `GET /alerts/counts?state=`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct CountsQuery {
    /// open or resolved; every alert when left out.
    pub state: Option<AlertState>,
}

pub async fn counts(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<CountsQuery>,
) -> ApiResult<Json<AlertCounts>> {
    Ok(Json(s.alerts.counts(q.state).await?))
}

/// `POST /alerts/resolve`: what a bulk resolve did.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Resolved {
    /// The ids resolved by this request (open before it).
    pub resolved: Vec<i64>,
    /// The ids no alert has.
    pub missing: Vec<i64>,
}

/// At most this many ids per bulk resolve.
pub const MAX_RESOLVE: usize = 1000;

pub async fn resolve(
    State(s): State<SharedState>,
    super::error::ApiJson(body): super::error::ApiJson<super::api::AlertIds>,
) -> ApiResult<Json<Resolved>> {
    if body.ids.is_empty() || body.ids.len() > MAX_RESOLVE {
        return Err(super::error::ApiError::bad_request(format!(
            "ids: 1 to {MAX_RESOLVE} alert ids"
        )));
    }
    let (resolved, missing) = s.alerts.resolve_ids(body.ids).await?;
    Ok(Json(Resolved { resolved, missing }))
}
