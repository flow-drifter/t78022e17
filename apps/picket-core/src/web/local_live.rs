//! Live defaults for profiles and edges over the API (#71, `config::profile_live`,
//! `config::edge_live`):
//!
//! | Route | What |
//! |---|---|
//! | `GET profiles/{id}/resolved` | a profile's intent, what it inherits, what it runs with, each field's source |
//! | `POST profile-drafts/resolve` | the view of a draft profile (a new one, a copy); changes nothing |
//! | `GET edges/{id}/resolved` | an edge's intent, what it inherits from the defaults and its platform, what it runs with, each setting's source |
//! | `POST edge-drafts/resolve` | the view of a draft edge (a platform being chosen); changes nothing |

use axum::Json;
use axum::extract::State;
use serde_json::Value;

use crate::config::live::View;
use crate::config::{EntityKind, edge_live, profile_live};
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiResult};
use crate::web::openapi::{Components, Op, Routes};

async fn profile_resolved(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::Profile).await?;
    let p = m
        .profiles
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such profile"))?;
    let mut v = profile_live::view(&profile_live::managed_of(p), &profile_live::stored_of(p));
    // An intent this release can't resolve leaves the last definition running: `effective`
    // shows it.
    if profile_live::running_definition(p).is_err() {
        v.effective = serde_json::to_value(p).unwrap_or_default();
    }
    Ok(Json(v))
}

async fn edge_resolved(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::Edge).await?;
    let e = m
        .edges
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such edge"))?;
    let mut v = edge_live::view(&edge_live::managed_of(e), &edge_live::stored_of(e));
    if edge_live::running_definition(e).is_err() {
        v.effective = serde_json::to_value(e).unwrap_or_default();
    }
    Ok(Json(v))
}

fn draft(body: &Value, what: &str) -> ApiResult<()> {
    if !body.is_object() || body.to_string().len() > 64 * 1024 {
        return Err(ApiError::unprocessable(format!(
            "a {what} draft is a JSON object of at most 64 KiB"
        )));
    }
    Ok(())
}

async fn profile_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    draft(&body, "profile")?;
    let (managed, stored) = profile_live::split(&body);
    Ok(Json(profile_live::view(&managed, &stored)))
}

async fn edge_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    draft(&body, "edge")?;
    let (managed, stored) = edge_live::split(&body);
    Ok(Json(edge_live::view(&managed, &stored)))
}

fn profile_draft_schema(c: &mut Components) -> Value {
    c.define("ProfileDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "A profile as a save would send it: its identity and relationships, and the behaviour it sets only."})
    })
}

fn edge_draft_schema(c: &mut Components) -> Value {
    c.define("EdgeDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "An edge as a save would send it: its identity, platform and host fields, and the settings it sets only."})
    })
}

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get(
                "/profiles/{id}/resolved",
                "getProfileResolved",
                "The profile's stored intent, what it inherits from the code defaults, the definition it runs with, each field's source, and the layers (#71)",
                "profiles",
            )
            .ok::<View>(),
            profile_resolved,
        )
        .route(
            Op::post(
                "/profile-drafts/resolve",
                "resolveProfileDraft",
                "The view of a draft profile (its identity, relationships and the behaviour it sets only); changes nothing",
                "profiles",
            )
            .body_with(profile_draft_schema)
            .ok::<View>(),
            profile_draft,
        )
        .route(
            Op::get(
                "/edges/{id}/resolved",
                "getEdgeResolved",
                "The edge's stored intent, what it inherits from the code defaults and its platform, the settings it runs with, each setting's source, and the layers (#71)",
                "edges",
            )
            .ok::<View>(),
            edge_resolved,
        )
        .route(
            Op::post(
                "/edge-drafts/resolve",
                "resolveEdgeDraft",
                "The view of a draft edge (its identity, platform, host fields and the settings it sets only); changes nothing",
                "edges",
            )
            .body_with(edge_draft_schema)
            .ok::<View>(),
            edge_draft,
        )
}
