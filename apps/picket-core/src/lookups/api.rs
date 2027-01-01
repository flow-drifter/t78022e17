//! The UI endpoints of lookups (api.md §7; core.md §12 Lookup providers, Temporary allows):
//!
//! | Route | What |
//! |---|---|
//! | `GET lookup-modules` | each lookup module with its `Config` schema and presets (id, title, description, parameter schema) |
//! | `POST lookup-providers/{id}/flush` | flush on every edge and core: a new `cache_generation` |
//! | `POST lookup-providers/{id}/test` | **Test now**: one self-test on core, in the light lane |
//! | `GET lookup-providers/{id}/status` | breaker, pause, error rate, latency, queue, verdicts, verdict set, last self-test |
//! | `GET lookup-providers/{id}/resolved` | its intent, what it inherits, what it runs with, each field's source (#12, A-11) |
//! | `POST lookup-modules/{module}/resolve` | the same for a draft provider of that module (a new provider, a preset being chosen); changes nothing |
//! | `GET temp-allows` | active and recent temporary allows across edges, with their revoke state |
//! | `GET profiles/{id}/lookup-scopes` | each attachment's scope as core and the edge combine it (A-27) |

use axum::Json;
use axum::extract::State;
use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Actor;
use crate::state::SharedState;
use crate::web::api::{decode_cursor, encode_cursor};
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{self, Components, Op, Routes};
use crate::web::protect::PeerAddr;

fn actor(peer: Option<axum::Extension<PeerAddr>>) -> Actor {
    Actor::ui(peer.map(|p| crate::net::canonical_ip(p.0.0.ip()).to_string()))
}

/// A lookup module preset.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupPresetInfo {
    pub id: String,
    pub title: String,
    /// What it is, in a sentence or two for an admin.
    pub description: String,
    /// The parameters' JSON Schema (the UI renders the form from it).
    pub params_schema: Value,
}

/// A lookup module and its config form (`GET lookup-modules`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupModuleInfo {
    pub id: String,
    /// Its name for people. Null: the module says none.
    pub name: Option<String>,
    /// The `Config` JSON Schema (the UI renders the provider form from it; field warnings as
    /// `x-picket-warning`).
    pub config_schema: Value,
    pub presets: Vec<LookupPresetInfo>,
    /// A program of its own that Core runs. Its providers are asked after the answer only.
    pub plugin: bool,
    /// Why the plugin can't run, and its providers wait: their settings can't be changed. Null while it can.
    pub waiting: Option<String>,
    /// Somebody switched the plugin off; `waiting` says so.
    pub off: bool,
}

/// A flush's result: the provider's new `cache_generation` and whether every target has already
/// confirmed it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupFlushed {
    pub provider: String,
    pub cache_generation: String,
    /// True when no edge runs this provider synchronously (or there are no edges), so clearing
    /// Core's verdicts completed the flush immediately. False while edges still need to apply the
    /// new `cache_generation`.
    pub confirmed: bool,
    /// Edges that run this provider synchronously and have not yet reported the new generation.
    pub pending_edges: Vec<String>,
}

/// Whether a cache flush has been confirmed by every target running the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LookupFlushState {
    Pending,
    Confirmed,
}

/// One recorded lookup cache flush request and its confirmation status.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupFlushRecord {
    pub id: i64,
    /// `all` (Core and every edge) or `edge` (one edge's RAM tier).
    pub scope: String,
    pub edge: Option<String>,
    /// The `RequestMade.request_id` returned by `POST edges/{id}/flush` for per-gateway clears;
    /// null for `all`-target flushes.
    pub request_id: Option<String>,
    pub cache_generation: String,
    pub requested_at: String,
    pub confirmed_at: Option<String>,
    pub confirmed: bool,
}

/// An open operational alert concerning this lookup provider.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupOpenAlert {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub severity: String,
}

/// p50 and p99 of core's calls, in milliseconds.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupLatency {
    pub p50: Option<f64>,
    pub p99: Option<f64>,
}

/// The provider's verdict set as core publishes it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct VerdictSetView {
    pub head: String,
    pub generation: String,
    /// Deltas since the base.
    pub seq: u64,
    pub base_records: i64,
    pub overlay_entries: i64,
    /// What its chain costs an edge's overlay budget.
    pub overlay_bytes: i64,
    pub base_at: String,
    pub published_at: String,
}

/// A lookup provider's status on core, with its queue.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupProviderStatus {
    pub provider: String,
    pub module: String,
    pub cache_generation: String,
    /// Overall provider health across Core and online edges: `active`, `rate_limited`, `refused`,
    /// `breaker_open`, or `invalid_credentials`.
    pub state: picket_api::session::LookupClientState,
    /// When the earliest active backoff/probe window expires, if degraded.
    pub retry_at: Option<String>,
    /// `closed` or `open`.
    pub breaker: String,
    /// Paused after a rejection until about this time, as core last saw it.
    pub paused_until: Option<String>,
    /// Core's calls since it started.
    pub calls: u64,
    /// Calls that ended in an error, timeouts included.
    pub errors: u64,
    /// Of `errors`, the calls that ran out of `after_answer_timeout_ms`.
    pub timeouts: u64,
    pub rejected: u64,
    /// Calls that ended in provider refusal (HTTP 403 or unmatched DNS REFUSED).
    pub refused: u64,
    /// Calls that ended in authentication failure (HTTP 401 or missing secret).
    pub auth_errors: u64,
    /// Core verdict-store cache hits since Core started.
    pub cache_hits: u64,
    /// Core verdict-store cache misses that triggered a live call since Core started.
    pub cache_misses: u64,
    /// Errors (timeouts included) per call, since core started.
    pub error_rate: Option<f64>,
    pub latency_ms: Option<LookupLatency>,
    /// Items in `lookup_queue`.
    pub queue: i64,
    /// By what drives each item: `retry`, `after_answer`, `recheck`.
    pub queue_by_reason: std::collections::BTreeMap<String, i64>,
    /// Live verdicts, tombstones and Blocks kept for alerts.
    pub verdicts: i64,
    pub tombstones: i64,
    pub blocks: i64,
    pub verdict_set: Option<VerdictSetView>,
    pub last_self_test: Option<Value>,
    /// The module's self-test for this config: name, expected verdict, cron.
    pub self_test: Option<Value>,
    /// The first open operational alert for this provider, if any.
    pub open_alert_id: Option<i64>,
    /// All currently open operational alerts for this provider.
    pub open_alerts: Vec<LookupOpenAlert>,
    /// Whether all recorded flushes and running instances have confirmed the latest cache state.
    pub flush_state: LookupFlushState,
    /// Most recent flush requests and confirmations for this provider (newest first, up to 20).
    pub flush_history: Vec<LookupFlushRecord>,
    /// The limits each running instance enforces on its own: core and every edge that
    /// runs the provider `before_answer` each have this many calls in flight and this rate.
    pub limits: picket_api::edge_config::LookupLimits,
    /// Where the provider runs now, each with its own figures: core when it has a client, then
    /// each edge whose last heartbeat reports the provider.
    pub instances: Vec<LookupInstance>,
}

/// Compact health and runtime summary for one lookup provider (`GET lookup-provider-status`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupProviderStatusSummary {
    pub provider: String,
    pub module: String,
    /// Overall provider health across Core and online edges: `active`, `rate_limited`, `refused`,
    /// `breaker_open`, or `invalid_credentials`.
    pub state: picket_api::session::LookupClientState,
    /// When the earliest active backoff/probe window expires, if degraded.
    pub retry_at: Option<String>,
    /// `closed` or `open`.
    pub breaker: String,
    /// Paused after a rejection until about this time, as core last saw it.
    pub paused_until: Option<String>,
    /// Core's calls since it started.
    pub calls: u64,
    /// Calls that ended in an error on Core, timeouts included.
    pub errors: u64,
    /// Errors (timeouts included) per call on Core, since core started.
    pub error_rate: Option<f64>,
    pub latency_ms: Option<LookupLatency>,
    /// Sum of calls reported by edge instances running this provider.
    pub edge_calls: u64,
    /// Sum of errors reported by edge instances running this provider.
    pub edge_errors: u64,
    /// Items currently in `lookup_queue`.
    pub queue: i64,
    /// Live verdicts kept on Core.
    pub verdicts: i64,
    /// Active block verdicts kept for alerts.
    pub blocks: i64,
    pub last_self_test: Option<Value>,
    /// The first open operational alert for this provider, if any.
    pub open_alert_id: Option<i64>,
    /// Number of currently open operational alerts for this provider.
    pub open_alert_count: usize,
    /// Whether all recorded flushes and running instances have confirmed the latest cache state.
    pub flush_state: LookupFlushState,
    /// Whether Core currently holds a live client for this provider.
    pub core_active: bool,
    /// Number of online gateways whose last heartbeat reports this provider.
    pub online_edges: usize,
    /// Number of offline gateways whose last heartbeat reports this provider.
    pub offline_edges: usize,
    /// Whether any profile currently attaches this provider synchronously (`before_answer`).
    pub sync_attached: bool,
}

/// One running instance of a lookup provider.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupInstance {
    /// `core`, or the edge's id.
    #[serde(rename = "where")]
    #[schemars(rename = "where")]
    pub at: String,
    /// Core: always; an edge: a hello or heartbeat within the last 90 s. An offline edge's
    /// figures are its last report's.
    pub online: bool,
    /// Instance runtime state: `active`, `rate_limited`, `refused`, `breaker_open`, or
    /// `invalid_credentials`.
    pub state: picket_api::session::LookupClientState,
    /// When the next backoff/probe window expires on this instance, if any.
    pub retry_at: Option<String>,
    /// Running totals since the instance's process started.
    pub calls: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub rejected: u64,
    pub refused: u64,
    pub auth_errors: u64,
    pub paused: u64,
    pub cache_hits: u64,
    pub set_hits: u64,
    pub cache_misses: u64,
    pub breaker_open: bool,
    /// Calls in flight when reported, against `limits.max_inflight`; null from an edge that
    /// doesn't report it.
    pub in_flight: Option<u64>,
    /// The provider `cache_generation` this instance currently runs, if reported.
    pub cache_generation: Option<String>,
    /// Whether this instance has confirmed the provider's latest flush state.
    pub flush_state: LookupFlushState,
    /// When the figures were taken: now for core, the heartbeat's time for an edge.
    pub reported_at: String,
}

async fn modules(State(s): State<SharedState>) -> ApiResult<Json<Vec<LookupModuleInfo>>> {
    let off = crate::modules::plugins::switched_off_now(&s, crate::modules::plugins::Kind::Lookup).await?;
    let r = s.lookups.modules();
    Ok(Json(
        r.ids()
            .iter()
            .filter_map(|id| r.get(id))
            .map(|m| LookupModuleInfo {
                plugin: r.plugin(m.id()).is_some(),
                waiting: r.waiting(m.id()),
                off: off.contains(m.id()),
                id: m.id().to_string(),
                name: m.display_name().map(str::to_owned),
                config_schema: serde_json::to_value(m.config_schema()).unwrap_or(Value::Null),
                presets: m
                    .presets()
                    .into_iter()
                    .map(|p| LookupPresetInfo {
                        id: p.id.to_string(),
                        title: p.title.to_string(),
                        description: p.description.to_string(),
                        params_schema: serde_json::to_value(&p.params_schema).unwrap_or(Value::Null),
                    })
                    .collect(),
            })
            .collect(),
    ))
}

async fn flush(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    ApiJson(_): ApiJson<Value>,
) -> ApiResult<Json<LookupFlushed>> {
    let outcome = super::flush(&s, &id, actor(peer)).await?;
    Ok(Json(LookupFlushed {
        provider: id,
        cache_generation: outcome.cache_generation,
        confirmed: outcome.confirmed,
        pending_edges: outcome.pending_edges,
    }))
}

/// How long Test now waits for the lookup runtime to reload a commit (a reload takes
/// milliseconds; the margin covers a busy core). A policy choice.
const TEST_RELOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits until the runtime runs provider `id` as core.db holds it (the definition the status
/// shows, api.md §7), at most [`TEST_RELOAD_WAIT`]: `404` when core.db has no such provider,
/// `409` when the runtime hasn't caught up by then (a reload in progress, or one that failed).
async fn committed_in_runtime(s: &SharedState, id: &str) -> ApiResult<()> {
    let end = tokio::time::Instant::now() + TEST_RELOAD_WAIT;
    loop {
        let Some(committed) = s
            .config
            .model_of(crate::config::EntityKind::LookupProvider)
            .await?
            .lookup_providers
            .remove(id)
        else {
            return Err(ApiError::not_found("no such lookup provider"));
        };
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        // Every commit published by now is loaded, and the runtime's definition is core.db's
        // (its last self-test aside: that is the test's own result).
        let caught_up = s.lookups.reloaded(s, left).await
            && s.lookups.model().lookup_providers.get(id).is_some_and(|p| {
                p == &crate::config::model::LookupProviderDef {
                    last_self_test: p.last_self_test.clone(),
                    ..committed.clone()
                }
            })
            && s.lookups.client(id).is_some();
        if caught_up {
            return Ok(());
        }
        if tokio::time::Instant::now() >= end {
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                "conflict",
                "provider is being reloaded",
            ));
        }
        // A commit between the two reads: look again shortly.
        tokio::time::sleep(std::time::Duration::from_millis(100).min(left)).await;
    }
}

async fn test_now(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(_): ApiJson<Value>,
) -> ApiResult<Json<super::selftest::SelfTestView>> {
    // The committed config, as the status reads it (api.md §7; providers.md §4 Self-tests): a
    // provider just created or edited is tested once the runtime has it, never in an older form.
    committed_in_runtime(&s, &id).await?;
    let st = s.clone();
    let pid = id.clone();
    let handle = s
        .scheduler
        .light
        .spawn(Some(&super::lane_key(&id)), async move {
            super::selftest::run_now(&st, &pid).await
        })
        .ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "the light lane is full",
            )
        })?;
    let view = handle
        .await
        .map_err(|e| crate::error::CoreError::Other(anyhow::anyhow!("{e}")))?
        .map_err(crate::error::CoreError::Other)?;
    view.map(Json)
        .ok_or_else(|| ApiError::unprocessable("this provider's module names no self-test for its config"))
}

fn state_rank(st: picket_api::session::LookupClientState) -> u8 {
    use picket_api::session::LookupClientState;
    match st {
        LookupClientState::Active => 0,
        LookupClientState::RateLimited => 1,
        LookupClientState::Refused => 2,
        LookupClientState::BreakerOpen => 3,
        LookupClientState::InvalidCredentials => 4,
    }
}

struct StatusDb {
    queue: i64,
    by_reason: std::collections::BTreeMap<String, i64>,
    verdicts: i64,
    tombstones: i64,
    blocks: i64,
    set: Option<VerdictSetView>,
    last: Option<String>,
    open_alerts: Vec<LookupOpenAlert>,
    flush_history: Vec<LookupFlushRecord>,
    edge_flush_reqs: std::collections::HashMap<String, String>,
}

async fn reconcile_pending_flushes(
    s: &SharedState,
    provider: Option<&str>,
    live_all: &[(String, crate::edges::hub::EdgeLive)],
    now_s: &str,
) -> ApiResult<()> {
    let pid_check = provider.map(str::to_owned);
    let has_pending: bool =
        s.db.read(move |c| {
            let found: bool = match pid_check.as_deref() {
                Some(pid) => c.query_row(
                    "SELECT EXISTS (SELECT 1 FROM lookup_flushes WHERE provider_id = ?1 AND confirmed_at IS NULL)",
                    [pid],
                    |r| r.get(0),
                )?,
                None => c.query_row(
                    "SELECT EXISTS (SELECT 1 FROM lookup_flushes WHERE confirmed_at IS NULL)",
                    [],
                    |r| r.get(0),
                )?,
            };
            Ok::<_, anyhow::Error>(found)
        })
        .await?;
    if has_pending {
        let l_rec = live_all.to_vec();
        let ts_rec = now_s.to_owned();
        s.db.write(move |c| {
            let tx = c.transaction()?;
            super::reconcile_flushes_in(&tx, &l_rec, &ts_rec)?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await?;
    }
    Ok(())
}

fn read_provider_status_db(c: &rusqlite::Connection, pid: &str) -> anyhow::Result<StatusDb> {
    let mut by = std::collections::BTreeMap::new();
    let mut st =
        c.prepare("SELECT reason, count(*) FROM lookup_queue WHERE provider_id = ?1 GROUP BY reason")?;
    for r in st.query_map([pid], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (k, n) = r?;
        by.insert(k, n);
    }
    let queue = by.values().sum();
    let (v, t): (i64, i64) = c.query_row(
        "SELECT coalesce(sum(verdict IS NOT NULL), 0), coalesce(sum(verdict IS NULL), 0) FROM lookup_verdicts WHERE provider_id = ?1",
        [pid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let b: i64 = c.query_row(
        "SELECT count(*) FROM lookup_blocks WHERE provider_id = ?1",
        [pid],
        |r| r.get(0),
    )?;
    let set = super::verdict_sets::states(c)?
        .remove(pid)
        .map(|s| VerdictSetView {
            head: s.head_id,
            generation: s.generation,
            seq: s.seq,
            base_records: s.base_records,
            overlay_entries: s.overlay_entries,
            overlay_bytes: s.overlay_bytes,
            base_at: s.base_at,
            published_at: s.published_at,
        });
    let last: Option<String> = c
        .query_row(
            "SELECT last_self_test_json FROM lookup_providers WHERE id = ?1",
            [pid],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let k_down = format!("lookup_provider_down:{pid}");
    let k_auth = format!("lookup_provider_auth_failed:{pid}");
    let k_test = format!("lookup_self_test_failed:{pid}");
    let mut st_alerts = c.prepare(
        "SELECT id, kind, title, severity FROM alerts
         WHERE state = 'open' AND dedupe_key IN (?1, ?2, ?3)
         ORDER BY id DESC",
    )?;
    let open_alerts = st_alerts
        .query_map(params![k_down, k_auth, k_test], |r| {
            Ok(LookupOpenAlert {
                id: r.get(0)?,
                kind: r.get(1)?,
                title: r.get(2)?,
                severity: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut st_flushes = c.prepare(
        "SELECT id, scope, edge_id, request_id, cache_generation, requested_at, confirmed_at
         FROM lookup_flushes WHERE provider_id = ?1
         ORDER BY id DESC LIMIT 20",
    )?;
    let flush_history = st_flushes
        .query_map([pid], |r| {
            let confirmed_at: Option<String> = r.get(6)?;
            Ok(LookupFlushRecord {
                id: r.get(0)?,
                scope: r.get(1)?,
                edge: r.get(2)?,
                request_id: r.get(3)?,
                cache_generation: r.get(4)?,
                requested_at: r.get(5)?,
                confirmed: confirmed_at.is_some(),
                confirmed_at,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut st_reqs = c.prepare(
        "SELECT edge_id, request_id FROM edge_requests
         WHERE kind = ?1 AND provider = ?2 AND retired_at IS NULL",
    )?;
    let edge_flush_reqs = st_reqs
        .query_map(params![crate::edges::requests::kind::FLUSH_LOOKUPS, pid], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()?;
    Ok(StatusDb {
        queue,
        by_reason: by,
        verdicts: v,
        tombstones: t,
        blocks: b,
        set,
        last,
        open_alerts,
        flush_history,
        edge_flush_reqs,
    })
}

struct EdgeLookupCtx<'a> {
    id: &'a str,
    cache_generation: &'a str,
    is_sync: bool,
    core_started: jiff::Timestamp,
    now: jiff::Timestamp,
    edge_flush_reqs: &'a std::collections::HashMap<String, String>,
}

struct EdgeLookupEntry {
    instance: LookupInstance,
    online: bool,
    state: picket_api::session::LookupClientState,
    retry_wall: Option<jiff::Timestamp>,
}

fn edge_lookup_instance(
    edge: &str,
    live: &crate::edges::hub::EdgeLive,
    ctx: &EdgeLookupCtx<'_>,
) -> Option<EdgeLookupEntry> {
    let hb = live.heartbeat.as_ref()?;
    let m = hb.metrics.lookups.get(ctx.id)?;
    let online = crate::edges::status::online(live, ctx.core_started, ctx.now);
    let est = m.state;
    let edge_retry_anchor = live.heartbeat_at.unwrap_or(hb.ts);
    let edge_retry_wall = m
        .retry_after_s
        .filter(|secs| *secs > 0)
        .and_then(|secs| i64::try_from(secs).ok())
        .and_then(|secs| {
            edge_retry_anchor
                .checked_add(jiff::SignedDuration::from_secs(secs))
                .ok()
        })
        .filter(|t| *t > ctx.now);
    let edge_req_pending = ctx
        .edge_flush_reqs
        .get(edge)
        .is_some_and(|rid| live.applied.flush_lookups.get(ctx.id).map(String::as_str) != Some(rid.as_str()));
    let gen_pending = ctx.is_sync && m.cache_generation.as_deref() != Some(ctx.cache_generation);
    let edge_flush_state = if edge_req_pending || gen_pending {
        LookupFlushState::Pending
    } else {
        LookupFlushState::Confirmed
    };
    let instance = LookupInstance {
        at: edge.to_owned(),
        online,
        state: est,
        retry_at: edge_retry_wall.map(|t| crate::util::ts(&t)),
        calls: m.calls,
        errors: m.errors,
        timeouts: m.timeouts,
        rejected: m.rejected,
        refused: m.refused,
        auth_errors: m.auth_errors,
        paused: m.paused,
        cache_hits: m.cache_hits,
        set_hits: m.set_hits,
        cache_misses: m.cache_misses,
        breaker_open: m.breaker_open != 0,
        in_flight: m.inflight,
        cache_generation: m.cache_generation.clone(),
        flush_state: edge_flush_state,
        reported_at: crate::util::ts(&hb.ts),
    };
    Some(EdgeLookupEntry {
        instance,
        online,
        state: est,
        retry_wall: edge_retry_wall,
    })
}

fn fold_edge_state(
    entry: &EdgeLookupEntry,
    overall_state: &mut picket_api::session::LookupClientState,
    earliest_retry: &mut Option<jiff::Timestamp>,
) {
    if !entry.online {
        return;
    }
    if state_rank(entry.state) > state_rank(*overall_state) {
        *overall_state = entry.state;
    }
    if let Some(t) = entry.retry_wall {
        *earliest_retry = Some(earliest_retry.map_or(t, |cur| cur.min(t)));
    }
}

fn core_client_state(
    client: Option<&picket_lookup::LookupClient>,
    now: jiff::Timestamp,
) -> (picket_api::session::LookupClientState, Option<jiff::Timestamp>) {
    use picket_api::session::LookupClientState;
    let (core_state, core_retry_mono) = client
        .map(|c| c.state())
        .unwrap_or((LookupClientState::Active, None));
    let core_retry_wall = core_retry_mono
        .and_then(|u| {
            jiff::SignedDuration::try_from(u.saturating_duration_since(tokio::time::Instant::now()))
                .ok()
                .map(|d| now + d)
        })
        .filter(|t| *t > now);
    (core_state, core_retry_wall)
}

fn core_latency(m: &picket_api::session::LookupMetrics) -> Option<LookupLatency> {
    (m.calls > 0).then(|| LookupLatency {
        p50: m.call_ms.quantile_us(0.5).map(|us| us / 1000.0),
        p99: m.call_ms.quantile_us(0.99).map(|us| us / 1000.0),
    })
}

fn collect_edge_lookup_instances(
    s: &SharedState,
    model: &crate::config::model::Model,
    ctx: &EdgeLookupCtx<'_>,
    overall_state: &mut picket_api::session::LookupClientState,
    earliest_retry: &mut Option<jiff::Timestamp>,
    instances: &mut Vec<LookupInstance>,
) {
    for edge in model.edges.keys() {
        let live = s.edges.hub.live(edge);
        let Some(entry) = edge_lookup_instance(edge, &live, ctx) else {
            continue;
        };
        fold_edge_state(&entry, overall_state, earliest_retry);
        instances.push(entry.instance);
    }
}

async fn status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<LookupProviderStatus>> {
    // The definition as core.db holds it, not the runtime's model, which follows a commit only
    // once the reload after it ran: a provider just created, or a flush that just moved its
    // `cache_generation` on, shows at once. Until the reload the runtime has no client for a
    // new provider: its counters read 0.
    let model = s.config.model().await?;
    let p = model
        .lookup_providers
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("no such lookup provider"))?;
    let is_sync = super::sync_providers(&model).iter().any(|sp| sp == &id);
    let now = s.clock.now();
    let now_s = crate::util::ts(&now);
    let live_all = s.edges.hub.all_live();
    reconcile_pending_flushes(&s, Some(&id), &live_all, &now_s).await?;
    let client = s.lookups.client(&id);
    let metrics = client.as_ref().map(|c| c.metrics());
    let (core_state, core_retry_wall) = core_client_state(client.as_ref(), now);
    let rt = s.lookups.runtime(&id);
    let pid = id.clone();
    let StatusDb {
        queue,
        by_reason,
        verdicts,
        tombstones,
        blocks,
        set,
        last,
        open_alerts,
        flush_history,
        edge_flush_reqs,
    } = s.db.read(move |c| read_provider_status_db(c, &pid)).await?;
    let (core_cache_hits, core_cache_misses) = s.lookups.core_cache_counts(&id);
    let (calls, errors, timeouts, rejected, refused, auth_errors, paused_cnt, latency, breaker_open) =
        match &metrics {
            Some(m) => (
                m.calls,
                m.errors,
                m.timeouts,
                m.rejected,
                m.refused,
                m.auth_errors,
                m.paused,
                core_latency(m),
                m.breaker_open != 0,
            ),
            None => (0, 0, 0, 0, 0, 0, 0, None, false),
        };
    let mut overall_state = core_state;
    let mut earliest_retry: Option<jiff::Timestamp> = core_retry_wall;
    let mut instances = Vec::new();
    if let Some(m) = &metrics {
        let core_gen = client.as_ref().map(|c| c.generation().to_string());
        let core_flush_state = if core_gen.as_deref() == Some(p.cache_generation.as_str()) {
            LookupFlushState::Confirmed
        } else {
            LookupFlushState::Pending
        };
        instances.push(LookupInstance {
            at: "core".into(),
            online: true,
            state: core_state,
            retry_at: core_retry_wall.map(|t| crate::util::ts(&t)),
            calls: m.calls,
            errors: m.errors,
            timeouts: m.timeouts,
            rejected: m.rejected,
            refused: m.refused,
            auth_errors: m.auth_errors,
            paused: paused_cnt,
            cache_hits: core_cache_hits,
            set_hits: 0,
            cache_misses: core_cache_misses,
            breaker_open: m.breaker_open != 0,
            in_flight: m.inflight,
            cache_generation: core_gen,
            flush_state: core_flush_state,
            reported_at: now_s.clone(),
        });
    }
    let edge_ctx = EdgeLookupCtx {
        id: &id,
        cache_generation: &p.cache_generation,
        is_sync,
        core_started: s.edges.core_started_at(&s.clock),
        now,
        edge_flush_reqs: &edge_flush_reqs,
    };
    collect_edge_lookup_instances(
        &s,
        &model,
        &edge_ctx,
        &mut overall_state,
        &mut earliest_retry,
        &mut instances,
    );
    let flush_state = if flush_history.iter().any(|r| !r.confirmed)
        || instances
            .iter()
            .any(|i| i.flush_state == LookupFlushState::Pending)
    {
        LookupFlushState::Pending
    } else {
        LookupFlushState::Confirmed
    };
    let self_test = s.lookups.modules().get(&p.module).and_then(|m| {
        let cfg = picket_lookup::secrets::with_placeholders(&p.config).ok()?;
        m.self_test(&cfg).and_then(|t| serde_json::to_value(t).ok())
    });
    let paused_until = rt.paused_until.filter(|t| *t > now);
    let retry_at = earliest_retry.or(paused_until).map(|t| crate::util::ts(&t));
    Ok(Json(LookupProviderStatus {
        provider: id,
        module: p.module.clone(),
        cache_generation: p.cache_generation.clone(),
        state: overall_state,
        retry_at,
        breaker: if breaker_open { "open" } else { "closed" }.into(),
        paused_until: paused_until.map(|t| crate::util::ts(&t)),
        calls,
        errors,
        timeouts,
        rejected,
        refused,
        auth_errors,
        cache_hits: core_cache_hits,
        cache_misses: core_cache_misses,
        // The client's `errors` already counts the calls that timed out (picket-lookup metrics).
        error_rate: (calls > 0).then(|| errors.min(calls) as f64 / calls as f64),
        latency_ms: latency,
        queue,
        queue_by_reason: by_reason,
        verdicts,
        tombstones,
        blocks,
        verdict_set: set,
        last_self_test: last.and_then(|s| serde_json::from_str(&s).ok()),
        self_test,
        open_alert_id: open_alerts.first().map(|a| a.id),
        open_alerts,
        flush_state,
        flush_history,
        limits: p.settings.limits,
        instances,
    }))
}

#[derive(Default)]
struct BatchStatusDb {
    queue: std::collections::HashMap<String, i64>,
    verdicts: std::collections::HashMap<String, i64>,
    blocks: std::collections::HashMap<String, i64>,
    last_self_test: std::collections::HashMap<String, String>,
    open_alerts: std::collections::HashMap<String, Vec<i64>>,
    pending_flushes: std::collections::HashSet<String>,
    edge_flush_reqs: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
}

fn count_by_provider(
    c: &rusqlite::Connection,
    sql: &str,
    ids_json: &str,
) -> anyhow::Result<std::collections::HashMap<String, i64>> {
    let mut st = c.prepare(sql)?;
    let mut out = std::collections::HashMap::new();
    for r in st.query_map([ids_json], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (k, n) = r?;
        out.insert(k, n);
    }
    Ok(out)
}

fn read_batch_status_db(c: &rusqlite::Connection, ids: &[String]) -> anyhow::Result<BatchStatusDb> {
    let mut out = BatchStatusDb::default();
    if ids.is_empty() {
        return Ok(out);
    }
    let ids_json = serde_json::to_string(ids)?;
    let id_set: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
    out.queue = count_by_provider(
        c,
        "SELECT provider_id, count(*) FROM lookup_queue
         WHERE provider_id IN (SELECT value FROM json_each(?1))
         GROUP BY provider_id",
        &ids_json,
    )?;
    out.verdicts = count_by_provider(
        c,
        "SELECT provider_id, coalesce(sum(verdict IS NOT NULL), 0) FROM lookup_verdicts
         WHERE provider_id IN (SELECT value FROM json_each(?1))
         GROUP BY provider_id",
        &ids_json,
    )?;
    out.blocks = count_by_provider(
        c,
        "SELECT provider_id, count(*) FROM lookup_blocks
         WHERE provider_id IN (SELECT value FROM json_each(?1))
         GROUP BY provider_id",
        &ids_json,
    )?;
    {
        let mut st = c.prepare(
            "SELECT id, last_self_test_json FROM lookup_providers
             WHERE id IN (SELECT value FROM json_each(?1)) AND last_self_test_json IS NOT NULL",
        )?;
        for r in st.query_map([&ids_json], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (k, v) = r?;
            out.last_self_test.insert(k, v);
        }
    }
    {
        let mut st = c.prepare(
            "SELECT id, dedupe_key FROM alerts
             WHERE state = 'open'
               AND (dedupe_key LIKE 'lookup_provider_down:%'
                 OR dedupe_key LIKE 'lookup_provider_auth_failed:%'
                 OR dedupe_key LIKE 'lookup_self_test_failed:%')
             ORDER BY id DESC",
        )?;
        for r in st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))? {
            let (aid, key) = r?;
            if let Some((_, pid)) = key.split_once(':')
                && id_set.contains(pid)
            {
                out.open_alerts.entry(pid.to_owned()).or_default().push(aid);
            }
        }
    }
    {
        let mut st = c.prepare(
            "SELECT DISTINCT provider_id FROM lookup_flushes
             WHERE confirmed_at IS NULL
               AND provider_id IN (SELECT value FROM json_each(?1))",
        )?;
        for r in st.query_map([&ids_json], |r| r.get::<_, String>(0))? {
            out.pending_flushes.insert(r?);
        }
    }
    {
        let mut st = c.prepare(
            "SELECT provider, edge_id, request_id FROM edge_requests
             WHERE kind = ?1 AND retired_at IS NULL
               AND provider IN (SELECT value FROM json_each(?2))",
        )?;
        for r in st.query_map(
            params![crate::edges::requests::kind::FLUSH_LOOKUPS, &ids_json],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )? {
            let (pid, edge, rid) = r?;
            out.edge_flush_reqs.entry(pid).or_default().insert(edge, rid);
        }
    }
    Ok(out)
}

#[derive(Default)]
struct EdgeSummaryRollup {
    online_edges: usize,
    offline_edges: usize,
    edge_calls: u64,
    edge_errors: u64,
    any_flush_pending: bool,
}

fn summarize_edge_instances(
    ctx: &SummaryCtx<'_>,
    edge_ctx: &EdgeLookupCtx<'_>,
    overall_state: &mut picket_api::session::LookupClientState,
    earliest_retry: &mut Option<jiff::Timestamp>,
) -> EdgeSummaryRollup {
    let mut rollup = EdgeSummaryRollup::default();
    for edge in ctx.model.edges.keys() {
        let Some(entry) = ctx
            .live_by_edge
            .get(edge.as_str())
            .and_then(|live| edge_lookup_instance(edge, live, edge_ctx))
        else {
            continue;
        };
        rollup.edge_calls = rollup.edge_calls.saturating_add(entry.instance.calls);
        rollup.edge_errors = rollup.edge_errors.saturating_add(entry.instance.errors);
        rollup.any_flush_pending |= entry.instance.flush_state == LookupFlushState::Pending;
        if entry.online {
            rollup.online_edges += 1;
            fold_edge_state(&entry, overall_state, earliest_retry);
        } else {
            rollup.offline_edges += 1;
        }
    }
    rollup
}

struct SummaryCtx<'a> {
    s: &'a SharedState,
    model: &'a crate::config::model::Model,
    live_by_edge: &'a std::collections::HashMap<&'a str, &'a crate::edges::hub::EdgeLive>,
    sync_set: &'a std::collections::HashSet<String>,
    db: &'a BatchStatusDb,
    now: jiff::Timestamp,
}

fn summarize_provider_status(
    id: &str,
    p: &crate::config::model::LookupProviderDef,
    ctx: &SummaryCtx<'_>,
) -> LookupProviderStatusSummary {
    let is_sync = ctx.sync_set.contains(id);
    let client = ctx.s.lookups.client(id);
    let metrics = client.as_ref().map(|c| c.metrics());
    let (mut overall_state, mut earliest_retry) = core_client_state(client.as_ref(), ctx.now);
    let core_gen = client.as_ref().map(|c| c.generation().to_string());
    let core_flush_pending = metrics.is_some() && core_gen.as_deref() != Some(p.cache_generation.as_str());
    let (calls, errors, latency, breaker_open) = metrics.as_ref().map_or((0, 0, None, false), |m| {
        (m.calls, m.errors, core_latency(m), m.breaker_open != 0)
    });
    let empty_reqs = std::collections::HashMap::new();
    let edge_ctx = EdgeLookupCtx {
        id,
        cache_generation: &p.cache_generation,
        is_sync,
        core_started: ctx.s.edges.core_started_at(&ctx.s.clock),
        now: ctx.now,
        edge_flush_reqs: ctx.db.edge_flush_reqs.get(id).unwrap_or(&empty_reqs),
    };
    let edges = summarize_edge_instances(ctx, &edge_ctx, &mut overall_state, &mut earliest_retry);
    let rt = ctx.s.lookups.runtime(id);
    let paused_until = rt.paused_until.filter(|t| *t > ctx.now);
    let retry_at = earliest_retry.or(paused_until).map(|t| crate::util::ts(&t));
    let alerts = ctx.db.open_alerts.get(id);
    let flush_pending = ctx.db.pending_flushes.contains(id) || core_flush_pending || edges.any_flush_pending;
    let flush_state = if flush_pending {
        LookupFlushState::Pending
    } else {
        LookupFlushState::Confirmed
    };
    LookupProviderStatusSummary {
        provider: id.to_owned(),
        module: p.module.clone(),
        state: overall_state,
        retry_at,
        breaker: if breaker_open { "open" } else { "closed" }.into(),
        paused_until: paused_until.map(|t| crate::util::ts(&t)),
        calls,
        errors,
        error_rate: (calls > 0).then(|| errors.min(calls) as f64 / calls as f64),
        latency_ms: latency,
        edge_calls: edges.edge_calls,
        edge_errors: edges.edge_errors,
        queue: ctx.db.queue.get(id).copied().unwrap_or(0),
        verdicts: ctx.db.verdicts.get(id).copied().unwrap_or(0),
        blocks: ctx.db.blocks.get(id).copied().unwrap_or(0),
        last_self_test: ctx
            .db
            .last_self_test
            .get(id)
            .and_then(|raw| serde_json::from_str(raw).ok()),
        open_alert_id: alerts.and_then(|v| v.first().copied()),
        open_alert_count: alerts.map_or(0, Vec::len),
        flush_state,
        core_active: metrics.is_some(),
        online_edges: edges.online_edges,
        offline_edges: edges.offline_edges,
        sync_attached: is_sync,
    }
}

async fn all_status(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<crate::web::api::PageQuery>,
) -> ApiResult<Json<crate::web::api::Page<LookupProviderStatusSummary>>> {
    let limit = q.limit()?;
    let after = match &q.cursor {
        None => None,
        Some(c) => Some(decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?),
    };
    let model = s.config.model().await?;
    let mut selected: Vec<(&String, &crate::config::model::LookupProviderDef)> = model
        .lookup_providers
        .iter()
        .filter(|(id, _)| after.as_deref().is_none_or(|a| id.as_str() > a))
        .take(limit + 1)
        .collect();
    let more = selected.len() > limit;
    selected.truncate(limit);
    let next_cursor = more
        .then(|| selected.last().map(|(id, _)| encode_cursor(id)))
        .flatten();
    if selected.is_empty() {
        return Ok(Json(crate::web::api::Page {
            items: Vec::new(),
            next_cursor,
        }));
    }
    let now = s.clock.now();
    let now_s = crate::util::ts(&now);
    let live_all = s.edges.hub.all_live();
    reconcile_pending_flushes(&s, None, &live_all, &now_s).await?;
    let live_by_edge: std::collections::HashMap<&str, &crate::edges::hub::EdgeLive> =
        live_all.iter().map(|(id, l)| (id.as_str(), l)).collect();
    let sync_set: std::collections::HashSet<String> = super::sync_providers(&model).into_iter().collect();
    let page_ids: Vec<String> = selected.iter().map(|(id, _)| (*id).clone()).collect();
    let db = s.db.read(move |c| read_batch_status_db(c, &page_ids)).await?;
    let ctx = SummaryCtx {
        s: &s,
        model: &model,
        live_by_edge: &live_by_edge,
        sync_set: &sync_set,
        db: &db,
        now,
    };
    let items = selected
        .into_iter()
        .map(|(id, p)| summarize_provider_status(id, p, &ctx))
        .collect();
    Ok(Json(crate::web::api::Page { items, next_cursor }))
}

/// One bundle list of a scope and whose it is.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ScopeList {
    /// `provider` (its `settings.scope`) or `attachment` (the profile's).
    pub from: String,
    pub bundles: Vec<String>,
}

/// The scope a profile's attachment of a lookup provider has, as the edge (sync) and core
/// (async) apply it (A-27; `lookups::scope::in_scope`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EffectiveScope {
    /// A name in any of these bundles is never asked: the provider's, then the attachment's,
    /// each bundle once. Exclusion wins over inclusion.
    pub exclude_bundles: Vec<String>,
    /// Each list here must hold the name for it to be asked (one bundle of each): the
    /// provider's and the attachment's `include_bundles`, the non-empty ones only. Empty: every
    /// name not excluded.
    pub include_all_of: Vec<ScopeList>,
    /// The query types a call is made for (the provider's); a name asked with another type is
    /// answered from cached verdicts only.
    pub qtypes: Vec<String>,
}

/// A profile's attachment of a lookup provider with its effective scope.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LookupScopeItem {
    pub provider: String,
    pub timing: picket_api::edge_config::LookupTiming,
    /// The provider exists; a missing one is a configuration error and nothing is asked.
    pub exists: bool,
    /// Other profiles that also attach this provider (excluding the queried profile).
    pub shared_profiles: Vec<String>,
    /// Provider-wide exclude bundles from the provider's own scope.
    pub provider_exclude_bundles: Vec<String>,
    /// Per-profile attachment include bundles applied on top of the provider's own scope.
    pub attachment_include_bundles: Vec<String>,
    /// Per-profile attachment exclude bundles applied on top of the provider's own scope.
    pub attachment_exclude_bundles: Vec<String>,
    /// Null when the provider doesn't exist.
    pub effective_scope: Option<EffectiveScope>,
}

/// `GET profiles/{id}/lookup-scopes`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProfileLookupScopes {
    pub profile: String,
    /// In the profile's attachment order.
    pub items: Vec<LookupScopeItem>,
}

/// The effective scope of `att` with the provider `p` (module docs of `lookups::scope`).
pub fn effective_scope(
    p: &crate::config::model::LookupProviderDef,
    att: &picket_api::edge_config::LookupAttachment,
) -> EffectiveScope {
    let mut exclude: Vec<String> = Vec::new();
    for b in p
        .settings
        .scope
        .exclude_bundles
        .iter()
        .chain(&att.exclude_bundles)
    {
        if !exclude.contains(b) {
            exclude.push(b.clone());
        }
    }
    let include_all_of = [
        ("provider", &p.settings.scope.include_bundles),
        ("attachment", &att.include_bundles),
    ]
    .into_iter()
    .filter(|(_, l)| !l.is_empty())
    .map(|(from, l)| ScopeList {
        from: from.into(),
        bundles: l.clone(),
    })
    .collect();
    EffectiveScope {
        exclude_bundles: exclude,
        include_all_of,
        qtypes: p.settings.scope.qtypes.clone(),
    }
}

async fn lookup_scopes(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<ProfileLookupScopes>> {
    let m = s.config.model().await?;
    let profile = m
        .profiles
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("no profile {id:?}")))?;
    let items = profile
        .edge
        .lookup_providers
        .iter()
        .map(|att| {
            let p = m.lookup_providers.get(&att.provider);
            let shared_profiles: Vec<String> = m
                .profiles
                .iter()
                .filter(|(pid, prof)| {
                    pid.as_str() != id.as_str()
                        && prof
                            .edge
                            .lookup_providers
                            .iter()
                            .any(|other| other.provider == att.provider)
                })
                .map(|(pid, _)| pid.clone())
                .collect();
            LookupScopeItem {
                provider: att.provider.clone(),
                timing: att.timing,
                exists: p.is_some(),
                shared_profiles,
                provider_exclude_bundles: p
                    .map(|p| p.settings.scope.exclude_bundles.clone())
                    .unwrap_or_default(),
                attachment_include_bundles: att.include_bundles.clone(),
                attachment_exclude_bundles: att.exclude_bundles.clone(),
                effective_scope: p.map(|p| effective_scope(p, att)),
            }
        })
        .collect();
    Ok(Json(ProfileLookupScopes { profile: id, items }))
}

/// A temporary allow as core knows it from the edges' logs and its revoke requests
/// (`temp_allows`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TempAllowView {
    pub edge: String,
    pub allow_id: String,
    pub source_addr: Option<String>,
    pub device: Option<String>,
    /// The controller's ID of `device` now; null when none lists it.
    pub device_id: Option<String>,
    /// `dns` or `ip`.
    pub kind: Option<String>,
    pub target: Option<String>,
    /// A `dns` allow's scope as its gateway reported it: true for the target and its subdomains,
    /// false for the target only. Null for an `ip` allow, which has no scope, and for a `dns`
    /// allow whose records never stated one.
    pub subdomains: Option<bool>,
    /// The profile whose block a `dns` allow lifts: it holds under that profile only. Null for an
    /// `ip` allow, which isn't tied to a profile.
    pub profile: Option<String>,
    pub created_at: Option<String>,
    /// The expiry the edge last reported (the extension can extend an allow core can't see).
    pub expires_at: Option<String>,
    /// When it ended: the edge logged it revoked or expired, or (marked `expired`) its reported
    /// expiry passed with no later news. Null while `active`, and for `revoked` (see
    /// `revoke_acked_at`) until the edge's log reports the end.
    pub ended_at: Option<String>,
    /// `active`, `revoked` (the edge acknowledged the revoke; its log hasn't reported the end
    /// yet), `ended` (the edge logged its end), or `expired` (past its reported expiry, no revoke
    /// pending).
    pub state: AllowState,
    pub revoke_requested_at: Option<String>,
    pub revoke_acked_at: Option<String>,
    /// A revoke is pending: requested, not acknowledged, and the allow hasn't ended.
    pub revoke_pending: bool,
}

/// A temporary allow's state as core knows it (`temp_allows`). Core learns an allow's end from the
/// edge's log; until then an allow whose revoke the edge acknowledged (`applied.revoked_allows`
/// covered it) is `revoked`: no longer in force on the edge, though core keeps the row open for
/// the log's end record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AllowState {
    Active,
    Revoked,
    Ended,
    Expired,
}

/// An allow's state and the time it ended (`ended_at`, or its expiry when `expired`), from its
/// `temp_allows` row as of `now` (timestamps in core's fixed format, so they compare as text).
/// A pending revoke (requested, not acknowledged) keeps an allow `active` past its reported
/// expiry: the extension can extend an allow core can't see, and the revoke still reaches it.
pub fn allow_state(
    ended: Option<&str>,
    expires: Option<&str>,
    revoke_requested: Option<&str>,
    revoke_acked: Option<&str>,
    now: &str,
) -> (AllowState, Option<String>) {
    match (ended, revoke_requested, revoke_acked, expires) {
        (Some(e), ..) => (AllowState::Ended, Some(e.to_string())),
        (None, Some(_), Some(_), _) => (AllowState::Revoked, None),
        (None, None, _, Some(x)) if x < now => (AllowState::Expired, Some(x.to_string())),
        _ => (AllowState::Active, None),
    }
}

/// SQL template: a `temp_allows` row whose [`allow_state`] is `active` at `?now`, which the
/// caller replaces with its own parameter. Excludes revoke-only placeholder rows with no issued
/// access (`created_at IS NULL`).
pub const ACTIVE_ALLOW_SQL: &str = "(created_at IS NOT NULL AND ended_at IS NULL AND revoke_acked_at IS NULL
     AND (expires_at IS NULL OR expires_at >= ?now OR revoke_requested_at IS NOT NULL))";

/// SQL template: a `temp_allows` row in force at some time since `?from` (the per-device and
/// per-profile views over a window, core.md §12): active now, or its end (logged, acknowledged
/// revoke, or reported expiry) at or after `?from`, which the caller replaces with its own
/// parameter.
pub const ALLOW_SINCE_SQL: &str = "(coalesce(ended_at, CASE WHEN revoke_acked_at IS NOT NULL
       AND revoke_requested_at IS NOT NULL THEN revoke_acked_at END,
       CASE WHEN revoke_requested_at IS NULL THEN expires_at END) IS NULL
     OR coalesce(ended_at, CASE WHEN revoke_acked_at IS NOT NULL
       AND revoke_requested_at IS NOT NULL THEN revoke_acked_at END,
       CASE WHEN revoke_requested_at IS NULL THEN expires_at END) >= ?from)";

/// `GET temp-allows` filters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct TempAllowQuery {
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
    /// active, recent (revoked, ended or expired) or all (default).
    #[schemars(extend("enum" = ["active", "recent", "all"]))]
    pub state: Option<String>,
    /// One edge's allows.
    pub edge: Option<String>,
    /// One device's allows: the controller's ID of a client or UniFi device (400 when no edge's
    /// controller lists it now).
    pub device: Option<String>,
    /// From and to: the allows in force at some time in the range (made before its end, and
    /// not ended before its start; A-1).
    #[serde(flatten)]
    pub range: crate::web::range::RangeQuery,
}

async fn temp_allows(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<TempAllowQuery>,
) -> ApiResult<Json<crate::web::api::RangedPage<TempAllowView>>> {
    let range = q.range.parse(false, s.clock.now())?;
    let (from, to) = (
        range.map(|r| crate::util::ts(&r.from)),
        range.map(|r| crate::util::ts(&r.to)),
    );
    let limit = crate::web::api::limit_param(
        q.limit,
        crate::web::api::DEFAULT_LIMIT,
        crate::web::api::MAX_LIMIT,
    )?;
    let after = match &q.cursor {
        None => None,
        Some(c) => Some(decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?),
    };
    let want = q.state.clone().unwrap_or_else(|| "all".into());
    if !["active", "recent", "all"].contains(&want.as_str()) {
        return Err(ApiError::bad_request("state is active, recent or all"));
    }
    let edge = q.edge.clone();
    let device = crate::logs::api::device_filter(&s, edge.as_deref(), q.device.clone()).await?;
    // The edge reports the end of each.
    let now = s.clock.over_by();
    let mut rows: Vec<(String, TempAllowView)> =
        s.db.read(move |c| {
            // Newest first, keyed by (created_at/ended_at, edge, allow id) for the cursor. The
            // state filter is in the query, so every page is full while matching rows remain:
            // active is `ACTIVE_ALLOW_SQL`, and revoke-only placeholder rows with no issued access
            // and no logged end stay out of all states.
            let mut st = c.prepare(&format!(
                "SELECT edge_id, allow_id, client, device, kind, target, created_at, expires_at, ended_at,
                        revoke_requested_at, revoke_acked_at, profile, subdomains,
                        coalesce(created_at, ended_at, '') || char(31) || edge_id || char(31) || allow_id AS k
                 FROM temp_allows
                 WHERE (?1 IS NULL OR k < ?1) AND (?2 IS NULL OR edge_id = ?2)
                   AND (created_at IS NOT NULL OR ended_at IS NOT NULL)
                   AND (?5 = 'all' OR (?5 = 'active') = {})
                   AND (?6 IS NULL OR {}) AND (?7 IS NULL OR coalesce(created_at, ended_at) < ?7)
                   AND (?8 IS NULL OR device = ?8)
                 ORDER BY k DESC LIMIT ?3",
                ACTIVE_ALLOW_SQL.replace("?now", "?4"),
                ALLOW_SINCE_SQL.replace("?from", "?6")
            ))?;
            let mut out = Vec::new();
            let mut rows = st.query(params![after, edge, limit + 1, now, want, from, to, device])?;
            while let Some(r) = rows.next()? {
                let ended: Option<String> = r.get(8)?;
                let expires: Option<String> = r.get(7)?;
                let requested: Option<String> = r.get(9)?;
                let acked: Option<String> = r.get(10)?;
                let on_list = requested.is_some() && acked.is_none() && ended.is_none();
                let (state, ended_at) = allow_state(
                    ended.as_deref(),
                    expires.as_deref(),
                    requested.as_deref(),
                    acked.as_deref(),
                    &now,
                );
                let active = state == AllowState::Active;
                if (want == "active" && !active) || (want == "recent" && active) {
                    continue;
                }
                out.push((
                    r.get::<_, String>(13)?,
                    TempAllowView {
                        edge: r.get(0)?,
                        allow_id: r.get(1)?,
                        source_addr: r.get(2)?,
                        device: r.get(3)?,
                        device_id: None,
                        kind: r.get(4)?,
                        target: r.get(5)?,
                        subdomains: r.get(12)?,
                        profile: r.get(11)?,
                        created_at: r.get(6)?,
                        expires_at: expires,
                        ended_at,
                        state,
                        revoke_pending: on_list,
                        revoke_requested_at: requested,
                        revoke_acked_at: acked,
                    },
                ));
                if out.len() > limit {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next_cursor = more.then(|| rows.last().map(|(k, _)| encode_cursor(k))).flatten();
    let mut items: Vec<TempAllowView> = rows.into_iter().map(|(_, v)| v).collect();
    let known = crate::unifi::known_devices(&s).await?;
    for a in &mut items {
        a.device_id = known.id(Some(&a.edge), a.device.as_deref());
    }
    // Temporary allows are kept a while after they end (retention): the source's span isn't
    // stated, so retained_from is null.
    Ok(Json(crate::web::api::RangedPage {
        items,
        next_cursor,
        range: range.map(|r| crate::web::range::RangeUsed::new(r, None, false)),
    }))
}

/// `GET lookup-providers/{id}/resolved` (#12, A-11): the definition as core.db holds it.
async fn resolved(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<crate::config::live::View>> {
    let m = s
        .config
        .model_of(crate::config::EntityKind::LookupProvider)
        .await?;
    let p = m
        .lookup_providers
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such lookup provider"))?;
    crate::config::unreadable::check(p.stored.as_ref(), "lookup provider")?;
    let stored = crate::config::live::stored_of(p);
    let mut v = crate::config::live::view(&m.modules, &crate::config::live::managed_of(p), &stored);
    // A preset that no longer builds, or an intent this release can't resolve (a setting it
    // dropped), leaves core running the last definition it resolved: that is what `effective`
    // shows. So does a plugin's provider, which runs with the settings that its row has an answer for
    // (`config::live::refreshed`).
    if v.preset_problem.is_some()
        || m.modules.lookups.plugin(&p.module).is_some()
        || crate::config::live::resolve_definition(&m.modules, p).is_err()
    {
        let def = crate::config::store::for_ui(
            crate::config::EntityKind::LookupProvider,
            serde_json::to_value(p).unwrap_or_default(),
        );
        v.effective = def;
    }
    v.revision = Some(crate::config::layers::revision_hex(
        crate::config::live::revision(p),
    ));
    Ok(Json(v))
}

/// `POST lookup-modules/{module}/resolve` (#12, A-11): a draft provider's view, for a form that
/// is creating a provider or choosing a preset. Outside the providers' ids, so no provider id is
/// taken by it. Changes nothing.
async fn resolve_draft(
    State(s): State<SharedState>,
    ApiPath(module): ApiPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> ApiResult<Json<crate::config::live::View>> {
    if !body.is_object() || body.to_string().len() > 256 * 1024 {
        return Err(ApiError::unprocessable(
            "a lookup provider draft is a JSON object of at most 256 KiB",
        ));
    }
    if !s.config.modules.lookups.contains(&module) {
        return Err(ApiError::not_found("no such lookup module"));
    }
    let (mut managed, stored) = crate::config::live::split(&body);
    managed.insert("module".into(), Value::String(module));
    Ok(Json(crate::config::live::view(
        &s.config.modules,
        &managed,
        &stored,
    )))
}

/// `LookupProviderDraft`: what [`resolve_draft`] reads.
fn provider_draft(c: &mut Components) -> Value {
    c.define("LookupProviderDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "A lookup provider as a save would send it: its managed fields (id, name, preset; the path names the module) and its overrides only."})
    })
}

/// The lookup routes beside the generic lookup provider CRUD, with their operations
/// (`web::openapi`).
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get(
                "/lookup-modules",
                "listLookupModules",
                "Lookup modules with their config schemas and presets (id, title, description, parameter schema)",
                "lookups",
            )
            .ok_with(openapi::list::<LookupModuleInfo>),
            modules,
        )
        .route(
            Op::post(
                "/lookup-providers/{id}/flush",
                "flushLookupProvider",
                "Flush the provider on every edge and core: its cache_generation moves on",
                "lookups",
            )
            .body_with(openapi::empty)
            .ok::<LookupFlushed>(),
            flush,
        )
        .route(
            Op::post(
                "/lookup-providers/{id}/test",
                "testLookupProvider",
                "Test now: run the provider's self-test on core with its committed config, once core's lookup runtime has reloaded it (a short bounded wait after a save; 409 \"provider is being reloaded\" past it; 422 when its module names no self-test)",
                "lookups",
            )
            .body_with(openapi::empty)
            .ok::<super::selftest::SelfTestView>(),
            test_now,
        )
        .route(
            Op::get(
                "/lookup-provider-status",
                "listLookupProviderStatus",
                "Health, self-test, pause, queue, latency and sender summary for every lookup provider",
                "lookups",
            )
            .query::<crate::web::api::PageQuery>()
            .ok_with(openapi::page::<LookupProviderStatusSummary>),
            all_status,
        )
        .route(
            Op::get(
                "/lookup-providers/{id}/status",
                "getLookupProviderStatus",
                "The provider's status on core: breaker, pause, error rate, latency, queue, verdicts, verdict set, self-test",
                "lookups",
            )
            .ok::<LookupProviderStatus>(),
            status,
        )
        .route(
            Op::get(
                "/lookup-providers/{id}/resolved",
                "getLookupProviderResolved",
                "The provider's stored intent (managed fields and overrides), what it inherits from the code defaults and its preset, the definition it runs with, each field's source, and the layers with their revisions (#12)",
                "lookups",
            )
            .err("409", crate::config::unreadable::NO_VIEW)
            .ok::<crate::config::live::View>(),
            resolved,
        )
        .route(
            Op::post(
                "/lookup-modules/{module}/resolve",
                "resolveLookupProviderDraft",
                "The view of a draft provider of the module (its managed fields and overrides only; the path names the module): what it stores, inherits and runs with; changes nothing",
                "lookups",
            )
            .body_with(provider_draft)
            .ok::<crate::config::live::View>(),
            resolve_draft,
        )
        .route(
            Op::get(
                "/temp-allows",
                "listTempAllows",
                "Temporary allows across edges, newest first, with their revoke state; with from and to, those in force in the range",
                "lookups",
            )
            .query::<TempAllowQuery>()
            .ok::<crate::web::api::RangedPage<TempAllowView>>(),
            temp_allows,
        )
        .route(
            Op::get(
                "/profiles/{id}/lookup-scopes",
                "getProfileLookupScopes",
                "Each lookup provider the profile attaches, with the scope core and the edge combine from the provider's and the attachment's",
                "profiles",
            )
            .ok::<ProfileLookupScopes>(),
            lookup_scopes,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C8 (core.md §12 Temporary allows; api.md §4 `revoked_allows`): a revoke the edge
    /// acknowledged makes an allow `revoked` until its log reports the end (then `ended`); a
    /// pending revoke keeps it `active` past its reported expiry; without one it is `expired`.
    #[test]
    fn allow_states() {
        let now = "2026-11-24T10:00:00.000000Z";
        let past = Some("2026-11-24T09:00:00.000000Z");
        let later = Some("2026-11-24T11:00:00.000000Z");
        let at = Some("2026-11-24T09:30:00.000000Z");
        let st = |ended, expires, req, ack| allow_state(ended, expires, req, ack, now);
        assert_eq!(st(None, later, None, None), (AllowState::Active, None));
        assert_eq!(
            st(None, past, None, None),
            (AllowState::Expired, past.map(String::from))
        );
        assert_eq!(
            st(None, past, at, None),
            (AllowState::Active, None),
            "a pending revoke"
        );
        assert_eq!(st(None, later, at, at), (AllowState::Revoked, None));
        assert_eq!(st(None, past, at, at), (AllowState::Revoked, None));
        assert_eq!(st(at, later, at, at), (AllowState::Ended, at.map(String::from)));
        assert_eq!(st(None, None, None, None), (AllowState::Active, None));
    }
}
