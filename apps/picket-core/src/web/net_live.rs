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

use axum::Json;
use axum::extract::State;
use serde_json::Value;

use crate::config::EntityKind;
use crate::config::live::View;
use crate::config::net_live::{self, Kind};
use crate::config::presets::{self, UpstreamPresetInfo};
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiResult};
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
    let mut v = net_live::view(
        Kind::Upstream,
        &net_live::managed_of_upstream(u),
        &net_live::stored_of_upstream(u),
    );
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
    let mut v = net_live::view(
        Kind::Group,
        &net_live::managed_of_group(g),
        &net_live::stored_of_group(g),
    );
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

fn draft(body: &Value, what: &str) -> ApiResult<()> {
    if !body.is_object() || body.to_string().len() > 64 * 1024 {
        return Err(ApiError::unprocessable(format!(
            "an {what} draft is a JSON object of at most 64 KiB"
        )));
    }
    Ok(())
}

async fn upstream_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    draft(&body, "upstream")?;
    let (managed, stored) = net_live::split(Kind::Upstream, &body);
    Ok(Json(net_live::view(Kind::Upstream, &managed, &stored)))
}

async fn group_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    draft(&body, "upstream group")?;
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
}
