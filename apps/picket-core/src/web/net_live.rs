//! Live defaults for upstreams and upstream groups over the API (#12, `config::net_live`):
//!
//! | Route | What |
//! |---|---|
//! | `GET upstream-presets` | the upstream presets (id, title, parameter schema) |
//! | `GET upstream-group-presets` | the group presets |
//! | `GET upstreams/{id}/resolved` | an upstream's intent, what it inherits, what it runs with, each field's source |
//! | `GET upstream-groups/{id}/resolved` | the same for a group, with its preset's members |
//! | `POST upstream-drafts/resolve` | the view of a draft upstream (a new one, a preset being chosen); changes nothing |
//! | `POST upstream-group-drafts/resolve` | the same for a draft group |

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::EntityKind;
use crate::config::live::View;
use crate::config::model::Model;
use crate::config::net_live::{self, Kind};
use crate::config::presets::{self, UpstreamPresetInfo};
use crate::config::unreadable;
use crate::metrics::query::UpstreamWindowTotals;
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::live_defaults::{check_draft, saved};
use crate::web::openapi::{Components, Op, Routes};

async fn upstream_presets() -> Json<Vec<UpstreamPresetInfo>> {
    Json(presets::upstream_presets())
}

async fn group_presets() -> Json<Vec<UpstreamPresetInfo>> {
    Json(presets::group_presets())
}

async fn upstream_resolved(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::Upstream).await?;
    let u = m
        .upstreams
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such upstream"))?;
    let mut v = saved(
        EntityKind::Upstream,
        u.stored.as_ref(),
        net_live::revision_of_upstream(u),
        || {
            net_live::view(
                Kind::Upstream,
                &net_live::managed_of_upstream(u),
                &net_live::stored_of_upstream(u),
            )
        },
    )?;
    // A preset that no longer builds, or an intent this release can't resolve, leaves the last
    // definition running: `effective` shows it.
    if v.preset_problem.is_some() || net_live::resolve_upstream_definition(u).is_err() {
        v.effective = serde_json::to_value(u).unwrap_or_default();
    }
    // An owned member says so (it is read-only).
    if let Some(owner) = &u.owner {
        for x in [&mut v.stored, &mut v.effective] {
            if let Some(o) = x.as_object_mut() {
                o.insert("owner".into(), Value::String(owner.clone()));
            }
        }
    }
    Ok(Json(v))
}

async fn group_resolved(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::UpstreamGroup).await?;
    let g = m
        .upstream_groups
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such upstream group"))?;
    let mut v = saved(
        EntityKind::UpstreamGroup,
        g.stored.as_ref(),
        net_live::revision_of_group(g),
        || {
            net_live::view(
                Kind::Group,
                &net_live::managed_of_group(g),
                &net_live::stored_of_group(g),
            )
        },
    )?;
    // A preset that no longer builds, or an intent this release can't resolve, leaves the last
    // definition running: `effective` shows it, with the members it keeps serving.
    if v.preset_problem.is_some() || net_live::resolve_group_definition(g).is_err() {
        let mut e = serde_json::to_value(g).unwrap_or_default();
        if let Some(o) = e.as_object_mut() {
            let ids: Vec<String> = net_live::owned(g).into_iter().map(|u| u.id).collect();
            o.insert("members".into(), serde_json::json!(ids));
        }
        v.effective = e;
    }
    Ok(Json(v))
}

async fn upstream_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    check_draft(&body, "an upstream", 64)?;
    let (managed, stored) = net_live::split(Kind::Upstream, &body);
    Ok(Json(net_live::view(Kind::Upstream, &managed, &stored)))
}

async fn group_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    check_draft(&body, "an upstream group", 64)?;
    let (managed, stored) = net_live::split(Kind::Group, &body);
    Ok(Json(net_live::view(Kind::Group, &managed, &stored)))
}

fn upstream_draft_schema(c: &mut Components) -> Value {
    c.define("UpstreamDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "An upstream as a save would send it: its managed fields (id, name, preset) and its overrides only."})
    })
}

fn group_draft_schema(c: &mut Components) -> Value {
    c.define("UpstreamGroupDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "An upstream group as a save would send it: its managed fields (id, name, preset), its own upstreams, the slots it excludes and its other overrides only."})
    })
}

/// Optional `?sender=core|<edge_id>` selector for sender-specific upstream health views.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct SenderQuery {
    /// Sender to report health for: `"core"` (default) or a registered edge id.
    pub sender: Option<String>,
}

/// Observed health state of an upstream path on a specific sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamHealthState {
    Healthy,
    Errors,
    NoData,
    Skipped,
    Offline,
}

/// Health of one concrete path to an upstream (`Direct` or `Via <proxy>`) over the last 24 h.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamPathHealth {
    /// Human-readable route label (`"Direct"` or `"Via <proxy name>"`).
    pub label: String,
    /// Upstream group id when this path runs through a group's proxy; null for direct use.
    pub group: Option<String>,
    /// Proxy id when routed through a proxy; null for direct use.
    pub proxy: Option<String>,
    /// Proxy display name when routed through a proxy.
    pub proxy_name: Option<String>,
    pub state: UpstreamHealthState,
    /// Explicit reason when this sender skips dialing this path (e.g. no IPv6 route, proxy access disabled).
    pub skipped_reason: Option<String>,
    pub queries_24h: u64,
    pub errors_24h: u64,
    /// Median response latency in milliseconds over observed traffic in the last 24 h, if any.
    pub median_ms: Option<f64>,
}

/// Sender-specific 24 h health of an upstream, split by Direct vs each routed proxy path.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamHealth {
    pub upstream_id: String,
    pub sender: String,
    pub sender_name: String,
    pub online: bool,
    pub paths: Vec<UpstreamPathHealth>,
}

/// Sender-specific 24 h health of one member inside an upstream group.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct GroupMemberHealth {
    pub upstream_id: String,
    pub name: String,
    pub protocol: picket_api::edge_config::UpstreamProtocol,
    pub ip: std::net::IpAddr,
    pub port: u16,
    pub operator: Option<String>,
    pub owned: bool,
    pub state: UpstreamHealthState,
    pub skipped_reason: Option<String>,
    pub queries_24h: u64,
    pub errors_24h: u64,
    pub median_ms: Option<f64>,
}

/// Sender-specific 24 h health of an upstream group, preserving member order.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamGroupHealth {
    pub group_id: String,
    pub sender: String,
    pub sender_name: String,
    pub online: bool,
    pub strategy: picket_api::edge_config::GroupStrategy,
    pub proxy: Option<String>,
    pub proxy_name: Option<String>,
    pub proxy_skipped_reason: Option<String>,
    pub members: Vec<GroupMemberHealth>,
}

/// On-demand probe result for one sender (`"core"` or an edge id) against a proxy.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProxySenderProbe {
    pub sender: String,
    pub name: String,
    pub state: picket_api::session::ProxyProbeState,
    pub reason: Option<String>,
}

/// Result of `POST /proxies/{id}/test` across Core and all registered edges.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProxyTestResult {
    pub proxy_id: String,
    pub senders: Vec<ProxySenderProbe>,
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn resolve_sender(model: &Model, sender: Option<&str>) -> ApiResult<(Option<String>, String)> {
    match sender.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("core") => Ok((None, "Core".into())),
        Some(edge_id) => model
            .edges
            .get(edge_id)
            .map(|e| (Some(edge_id.to_owned()), e.name.clone()))
            .ok_or_else(|| ApiError::not_found(format!("no such edge {edge_id:?}"))),
    }
}

fn path_state(online: bool, skipped_reason: Option<&str>, queries: u64, errors: u64) -> UpstreamHealthState {
    if !online {
        if skipped_reason.is_some() {
            UpstreamHealthState::Skipped
        } else {
            UpstreamHealthState::Offline
        }
    } else if skipped_reason.is_some() {
        UpstreamHealthState::Skipped
    } else if queries == 0 {
        UpstreamHealthState::NoData
    } else if errors > 0 {
        UpstreamHealthState::Errors
    } else {
        UpstreamHealthState::Healthy
    }
}

fn median_ms(totals: &UpstreamWindowTotals) -> Option<f64> {
    if totals.rtt_ms.count == 0 {
        return None;
    }
    totals.rtt_ms.quantile_us(0.5).map(|us| us / 1000.0)
}

struct PathHealthContext<'a> {
    state: &'a SharedState,
    model: &'a Model,
    edge_id: Option<&'a str>,
    online: bool,
    from_ms: i64,
    to_ms: i64,
}

async fn read_path_health(
    ctx: &PathHealthContext<'_>,
    upstream_id: &str,
    upstream_ip: std::net::IpAddr,
    routed_group: Option<(&str, &str)>,
) -> ApiResult<(UpstreamHealthState, Option<String>, u64, u64, Option<f64>)> {
    let PathHealthContext {
        state,
        model,
        edge_id,
        online,
        from_ms,
        to_ms,
    } = *ctx;
    let key = crate::metrics::resources::CoreUpstreamMetrics::key(upstream_id, routed_group.map(|(g, _)| g));
    match edge_id {
        None => {
            let skipped_reason = if let Some((_, proxy_id)) = routed_group {
                state
                    .config
                    .proxy_dialer()
                    .proxy_route_status(proxy_id)
                    .skip_reason()
                    .map(|r| r.description().to_owned())
            } else {
                state
                    .routes
                    .check(upstream_ip)
                    .skip_reason()
                    .map(|r| r.description().to_owned())
            };
            let k = key.clone();
            let mut totals = state
                .metrics_db
                .read(move |c| {
                    crate::metrics::query::core_upstream_window_totals(c, &k, from_ms, to_ms)
                        .map_err(anyhow::Error::from)
                })
                .await
                .map_err(crate::error::CoreError::Other)?;
            let pending = state.metrics.upstreams.pending_for(&key);
            totals.queries = totals.queries.saturating_add(pending.queries);
            totals.errors = totals.errors.saturating_add(pending.errors);
            totals.rtt_ms.add(&pending.rtt_ms);
            let st = path_state(true, skipped_reason.as_deref(), totals.queries, totals.errors);
            Ok((
                st,
                skipped_reason,
                totals.queries,
                totals.errors,
                median_ms(&totals),
            ))
        }
        Some(edge) => {
            let live = state.edges.hub.live(edge);
            let proxy_disabled = routed_group.and_then(|(_, proxy_id)| {
                let p = model.proxies.get(proxy_id)?;
                (!p.reachable_from.reaches_edge(edge)).then(|| {
                    picket_proxy::RouteSkipReason::ProxyAccessDisabled
                        .description()
                        .to_owned()
                })
            });
            let hb_skipped = live
                .heartbeat
                .as_ref()
                .and_then(|hb| hb.metrics.upstream.get(&key))
                .and_then(|u| u.skipped_reason.clone());
            let skipped_reason = proxy_disabled.or(hb_skipped);
            let live_hb = live.heartbeat.as_ref().and_then(|hb| {
                let ts = hb.ts.as_millisecond();
                if live.heartbeat_at.is_none() || ts < from_ms || ts > to_ms {
                    return None;
                }
                let u = hb.metrics.upstream.get(&key)?;
                Some((hb.boot.clone(), ts, u.clone()))
            });
            let edge_s = edge.to_owned();
            let k = key.clone();
            let totals = state
                .metrics_db
                .read(move |c| {
                    let live_ref = live_hb.as_ref().map(|(b, ts, u)| (b.as_str(), *ts, u));
                    crate::metrics::query::edge_upstream_window_totals(
                        c, &edge_s, &k, from_ms, to_ms, live_ref,
                    )
                    .map_err(anyhow::Error::from)
                })
                .await
                .map_err(crate::error::CoreError::Other)?;
            let st = path_state(online, skipped_reason.as_deref(), totals.queries, totals.errors);
            Ok((
                st,
                skipped_reason,
                totals.queries,
                totals.errors,
                median_ms(&totals),
            ))
        }
    }
}

async fn upstream_health(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<SenderQuery>,
) -> ApiResult<Json<UpstreamHealth>> {
    let model = s.config.model().await?;
    let u = model
        .upstreams
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such upstream"))?;
    let (edge_id, sender_name) = resolve_sender(&model, q.sender.as_deref())?;
    let sender = edge_id.clone().unwrap_or_else(|| "core".into());
    let online = edge_id.as_deref().is_none_or(|e| s.edges.hub.connected(e));
    let to_ms = s.clock.now().as_millisecond();
    let from_ms = to_ms.saturating_sub(DAY_MS);

    let mut routed_groups: Vec<(&str, &str, String)> = Vec::new();
    let mut used_direct_in_group = false;
    for g in model.upstream_groups.values() {
        if g.upstreams.iter().any(|m| m == &id) {
            if let Some(pid) = g.proxy.as_deref() {
                let pname = model
                    .proxies
                    .get(pid)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| pid.to_owned());
                routed_groups.push((g.id.as_str(), pid, pname));
            } else {
                used_direct_in_group = true;
            }
        }
    }
    routed_groups.sort_by(|a, b| a.0.cmp(b.0));

    let ctx = PathHealthContext {
        state: &s,
        model: &model,
        edge_id: edge_id.as_deref(),
        online,
        from_ms,
        to_ms,
    };
    let mut paths = Vec::new();
    let direct = read_path_health(&ctx, &id, u.ip, None).await?;
    if used_direct_in_group || routed_groups.is_empty() || direct.2 > 0 {
        paths.push(UpstreamPathHealth {
            label: "Direct".into(),
            group: None,
            proxy: None,
            proxy_name: None,
            state: direct.0,
            skipped_reason: direct.1,
            queries_24h: direct.2,
            errors_24h: direct.3,
            median_ms: direct.4,
        });
    }
    for (gid, pid, pname) in routed_groups {
        let h = read_path_health(&ctx, &id, u.ip, Some((gid, pid))).await?;
        paths.push(UpstreamPathHealth {
            label: format!("Via {pname}"),
            group: Some(gid.to_owned()),
            proxy: Some(pid.to_owned()),
            proxy_name: Some(pname),
            state: h.0,
            skipped_reason: h.1,
            queries_24h: h.2,
            errors_24h: h.3,
            median_ms: h.4,
        });
    }

    Ok(Json(UpstreamHealth {
        upstream_id: id,
        sender,
        sender_name,
        online,
        paths,
    }))
}

async fn group_health(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<SenderQuery>,
) -> ApiResult<Json<UpstreamGroupHealth>> {
    let model = s.config.model().await?;
    let g = model
        .upstream_groups
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such upstream group"))?;
    let (edge_id, sender_name) = resolve_sender(&model, q.sender.as_deref())?;
    let sender = edge_id.clone().unwrap_or_else(|| "core".into());
    let online = edge_id.as_deref().is_none_or(|e| s.edges.hub.connected(e));
    let to_ms = s.clock.now().as_millisecond();
    let from_ms = to_ms.saturating_sub(DAY_MS);

    let proxy_name = g.proxy.as_deref().map(|pid| {
        model
            .proxies
            .get(pid)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| pid.to_owned())
    });
    let proxy_skipped_reason = g.proxy.as_deref().and_then(|pid| match edge_id.as_deref() {
        None => s
            .config
            .proxy_dialer()
            .proxy_route_status(pid)
            .skip_reason()
            .map(|r| r.description().to_owned()),
        Some(edge) => model.proxies.get(pid).and_then(|p| {
            (!p.reachable_from.reaches_edge(edge)).then(|| {
                picket_proxy::RouteSkipReason::ProxyAccessDisabled
                    .description()
                    .to_owned()
            })
        }),
    });

    let ctx = PathHealthContext {
        state: &s,
        model: &model,
        edge_id: edge_id.as_deref(),
        online,
        from_ms,
        to_ms,
    };
    let routed = g.proxy.as_deref().map(|pid| (g.id.as_str(), pid));
    let mut members = Vec::with_capacity(g.upstreams.len());
    for uid in &g.upstreams {
        let Some(u) = model.upstreams.get(uid) else {
            continue;
        };
        let (st, skipped, queries, errors, med) = read_path_health(&ctx, uid, u.ip, routed).await?;
        members.push(GroupMemberHealth {
            upstream_id: u.id.clone(),
            name: u.name.clone(),
            protocol: u.protocol,
            ip: u.ip,
            port: u.port,
            operator: u.operator.clone(),
            owned: u.owner.is_some(),
            state: st,
            skipped_reason: skipped,
            queries_24h: queries,
            errors_24h: errors,
            median_ms: med,
        });
    }

    let proxy_skipped_reason = proxy_skipped_reason.or_else(|| {
        g.proxy
            .is_some()
            .then(|| members.iter().find_map(|m| m.skipped_reason.clone()))
            .flatten()
    });

    Ok(Json(UpstreamGroupHealth {
        group_id: id,
        sender,
        sender_name,
        online,
        strategy: g.strategy,
        proxy: g.proxy.clone(),
        proxy_name,
        proxy_skipped_reason,
        members,
    }))
}

async fn proxy_test(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<ProxyTestResult>> {
    use picket_api::session::ProxyProbeState;
    let model = s.config.model().await?;
    let proxy = model
        .proxies
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such proxy"))?;
    let edge_proxy = crate::edges::render::edge_proxy(&model, proxy);

    let core_fut = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (state, reason) = s.config.proxy_dialer().probe_once(&id, deadline).await;
        ProxySenderProbe {
            sender: "core".into(),
            name: "Core".into(),
            state,
            reason,
        }
    };

    let edge_futs: Vec<_> = model
        .edges
        .values()
        .map(|edge| {
            let state_ref = s.clone();
            let proxy_id = id.clone();
            let edge_id = edge.id.clone();
            let edge_name = edge.name.clone();
            let allowed = proxy.reachable_from.reaches_edge(&edge_id);
            let ep = edge_proxy.clone();
            async move {
                if !allowed {
                    return ProxySenderProbe {
                        sender: edge_id,
                        name: edge_name,
                        state: ProxyProbeState::Disabled,
                        reason: Some(
                            picket_proxy::RouteSkipReason::ProxyAccessDisabled
                                .description()
                                .to_owned(),
                        ),
                    };
                }
                if !state_ref.edges.hub.connected(&edge_id) {
                    return ProxySenderProbe {
                        sender: edge_id,
                        name: edge_name,
                        state: ProxyProbeState::Offline,
                        reason: Some("Gateway is offline.".into()),
                    };
                }
                let (state, reason) = state_ref.edges.hub.probe_proxy(&edge_id, &proxy_id, ep).await;
                ProxySenderProbe {
                    sender: edge_id,
                    name: edge_name,
                    state,
                    reason,
                }
            }
        })
        .collect();

    let (core_res, edge_res) = tokio::join!(core_fut, futures_util::future::join_all(edge_futs));
    let mut senders = Vec::with_capacity(1 + edge_res.len());
    senders.push(core_res);
    senders.extend(edge_res);
    Ok(Json(ProxyTestResult {
        proxy_id: id,
        senders,
    }))
}

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get(
                "/upstream-presets",
                "listUpstreamPresets",
                "The upstream presets an upstream can inherit from (id, title, parameter schema) (#12)",
                "upstreams",
            )
            .ok::<Vec<UpstreamPresetInfo>>(),
            upstream_presets,
        )
        .route(
            Op::get(
                "/upstream-group-presets",
                "listUpstreamGroupPresets",
                "The group presets an upstream group can inherit from: each gives the group its members (#12)",
                "upstreams",
            )
            .ok::<Vec<UpstreamPresetInfo>>(),
            group_presets,
        )
        .route(
            Op::get(
                "/upstreams/{id}/resolved",
                "getUpstreamResolved",
                "The upstream's stored intent, what it inherits from the code defaults and its preset, the definition it runs with, each field's source, and the layers (#12)",
                "upstreams",
            )
            .err("409", unreadable::NO_VIEW)
            .ok::<View>(),
            upstream_resolved,
        )
        .route(
            Op::get(
                "/upstream-groups/{id}/resolved",
                "getUpstreamGroupResolved",
                "The group's stored intent, what it inherits, the definition it runs with (its preset's members first, then its own upstreams; `members` names the preset's; `preset_members` gives every member the preset offers, the ones left out marked, each with its slot, id, upstream preset and the upstream it is), each field's source, and the layers (#12)",
                "upstreams",
            )
            .err("409", unreadable::NO_VIEW)
            .ok::<View>(),
            group_resolved,
        )
        .route(
            Op::post(
                "/upstream-drafts/resolve",
                "resolveUpstreamDraft",
                "The view of a draft upstream (its managed fields and overrides only); changes nothing",
                "upstreams",
            )
            .body_with(upstream_draft_schema)
            .ok::<View>(),
            upstream_draft,
        )
        .route(
            Op::post(
                "/upstream-group-drafts/resolve",
                "resolveUpstreamGroupDraft",
                "The view of a draft upstream group (its managed fields and overrides only); changes nothing",
                "upstreams",
            )
            .body_with(group_draft_schema)
            .ok::<View>(),
            group_draft,
        )
        .route(
            Op::get(
                "/upstreams/{id}/health",
                "getUpstreamHealth",
                "Observed 24 h health of an upstream for a selected sender (core or an edge), split by direct vs proxied paths, with explicit route skip reasons",
                "upstreams",
            )
            .query::<SenderQuery>()
            .ok::<UpstreamHealth>(),
            upstream_health,
        )
        .route(
            Op::get(
                "/upstream-groups/{id}/health",
                "getUpstreamGroupHealth",
                "Observed 24 h health of an upstream group's members for a selected sender (core or an edge), preserving member order",
                "upstreams",
            )
            .query::<SenderQuery>()
            .ok::<UpstreamGroupHealth>(),
            group_health,
        )
        .route(
            Op::post(
                "/proxies/{id}/test",
                "testProxy",
                "Runs an on-demand connectivity check against a proxy from Core and every registered edge, reporting reachable, unreachable, skipped, disabled, or offline per sender",
                "proxies",
            )
            .ok::<ProxyTestResult>(),
            proxy_test,
        )
}
