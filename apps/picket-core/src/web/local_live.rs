//! Live defaults for profiles and edges over the API (#71, `config::profile_live`,
//! `config::edge_live`):
//!
//! | Route | What |
//! |---|---|
//! | `GET profiles/{id}/resolved` | a profile's intent, what it inherits, what it runs with, each field's source |
//! | `POST profile-drafts/resolve` | the view of a draft profile (a new one, a copy); changes nothing |
//! | `GET edges/{id}/resolved` | an edge's intent, what it inherits from the defaults, what it runs with, each setting's source |
//! | `POST edge-drafts/resolve` | the view of a draft edge; changes nothing |
//! | `GET override-counts` | how many settings each object of every kind that inherits overrides |

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde_json::Value;

use crate::config::live::View;
use crate::config::overrides::{self, OverrideCounts};
use crate::config::{EntityKind, edge_live, layers, profile_live};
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
    unreadable(&p.stored, "profile")?;
    let mut v = profile_live::view(&profile_live::managed_of(p), &profile_live::stored_of(p));
    // An intent this release can't resolve leaves the last definition running: `effective`
    // shows it.
    if profile_live::running_definition(p).is_err() {
        v.effective = serde_json::to_value(p).unwrap_or_default();
    }
    v.revision = Some(layers::revision_hex(profile_live::revision(p)));
    Ok(Json(v))
}

async fn edge_resolved(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::Edge).await?;
    let e = m
        .edges
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such edge"))?;
    unreadable(&e.stored, "edge")?;
    let mut v = edge_live::view(&edge_live::managed_of(e), &edge_live::stored_of(e));
    if edge_live::running_definition(e).is_err() {
        v.effective = serde_json::to_value(e).unwrap_or_default();
    }
    v.revision = Some(layers::revision_hex(edge_live::revision(e)));
    Ok(Json(v))
}

/// A view needs an intent it can read: without one, what the entity sets here isn't known, so no
/// form, copy or read-modify-write may start from it (#71). Its definition is still served by
/// `GET`; a save of a whole intent replaces the unreadable one.
fn unreadable(stored: &Option<Value>, what: &str) -> ApiResult<()> {
    if stored.as_ref().is_some_and(|intent| !intent.is_object()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "intent_unreadable",
            format!(
                "this {what}'s stored settings can't be read, so what it sets here isn't known; it runs with its last definition until a save sets them again"
            ),
        ));
    }
    Ok(())
}

fn draft(body: &Value, what: &str) -> ApiResult<()> {
    if !body.is_object() || body.to_string().len() > 64 * 1024 {
        return Err(ApiError::unprocessable(format!(
            "a {what} draft is a JSON object of at most 64 KiB"
        )));
    }
    Ok(())
}

/// `GET override-counts`: one read for every list, so a list names it beside the objects it shows.
async fn override_counts(State(s): State<SharedState>) -> ApiResult<Json<OverrideCounts>> {
    Ok(Json(overrides::counts(&s.config.model().await?)))
}

async fn profile_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    draft(&body, "profile")?;
    let (managed, stored) = profile_live::split(&body);
    Ok(Json(profile_live::view(&managed, &stored)))
}

async fn edge_draft(State(s): State<SharedState>, ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    draft(&body, "edge")?;
    let (mut managed, stored) = edge_live::split(&body);
    // The log retention is core's, as the renderer sends it (`edges::render`).
    let retention = crate::edges::render::log_retention_h(&s.config.settings());
    crate::config::layers::put(
        &mut managed,
        "logging.retention_h",
        Some(serde_json::json!(retention)),
    );
    Ok(Json(edge_live::view(&managed, &stored)))
}

fn profile_draft_schema(c: &mut Components) -> Value {
    c.define("ProfileDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "A profile as a save would send it: its identity and relationships, and the behaviour it sets only."})
    })
}

fn edge_draft_schema(c: &mut Components) -> Value {
    c.define("EdgeDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "An edge as a save would send it: its identity and host fields, and the settings it sets only."})
    })
}

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get(
                "/override-counts",
                "getOverrideCounts",
                "How many settings each object overrides, by kind and id, for every kind that inherits from defaults or a preset; an object that overrides none is left out",
                "config",
            )
            .ok::<OverrideCounts>(),
            override_counts,
        )
        .route(
            Op::get(
                "/profiles/{id}/resolved",
                "getProfileResolved",
                "The profile's stored intent, what it inherits from the code defaults, the definition it runs with, each field's source, and the layers (#71)",
                "profiles",
            )
            .err("409", "`intent_unreadable`: the stored settings can't be read, so no view is given; `GET` still serves the definition it runs with.")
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
                "The edge's stored intent, what it inherits from the code defaults, the settings it runs with, each setting's source, and the layers (#71)",
                "edges",
            )
            .err("409", "`intent_unreadable`: the stored settings can't be read, so no view is given; `GET` still serves the definition it runs with.")
            .ok::<View>(),
            edge_resolved,
        )
        .route(
            Op::post(
                "/edge-drafts/resolve",
                "resolveEdgeDraft",
                "The view of a draft edge (its identity, host fields and the settings it sets only); changes nothing",
                "edges",
            )
            .body_with(edge_draft_schema)
            .ok::<View>(),
            edge_draft,
        )
}
