//! Live defaults for feed providers and feeds over the API (#70, `config::feed_live`):
//!
//! | Route | What |
//! |---|---|
//! | `GET feed-providers/{id}/resolved` | a provider's intent, what it inherits, what it runs with, each field's source |
//! | `POST download-modules/{module}/resolve` | the same for a draft provider of that module (a new one, a preset being chosen); changes nothing |
//! | `GET feeds/{id}/resolved` | a feed's intent, what it inherits, what it runs with, each setting's source |
//! | `POST feed-drafts/resolve` | the same for a draft feed (a new one, a format being chosen); changes nothing |

use axum::Json;
use axum::extract::State;
use serde_json::Value;

use crate::config::EntityKind;
use crate::config::feed_live;
use crate::config::live::View;
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiResult};
use crate::web::openapi::{Components, Op, Routes};

/// The largest draft a resolve takes.
const MAX_DRAFT: usize = 256 * 1024;

/// `GET feed-providers/{id}/resolved`: the provider as core.db holds it.
async fn provider_resolved(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::FeedProvider).await?;
    let p = m
        .feed_providers
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such feed provider"))?;
    let mut v = feed_live::provider_view(
        &m.modules,
        &feed_live::managed_of_provider(p),
        &feed_live::stored_of_provider(p),
    );
    // A preset that no longer builds, or an intent this release can't resolve, leaves core
    // running the last definition it resolved: that is what `effective` shows.
    // Its `trigger` as the definition holds it (a kind's defaults filled in), as `GET
    // feed-providers/{id}` shows it.
    if v.preset_problem.is_some() || feed_live::resolve_provider_definition(&m.modules, p).is_err() {
        v.effective = crate::config::store::for_ui(
            EntityKind::FeedProvider,
            serde_json::to_value(p).unwrap_or_default(),
        );
    } else if let Some(o) = v.effective.as_object_mut() {
        o.insert(
            "trigger".into(),
            feed_live::masked_provider(&serde_json::json!({"trigger": p.trigger}))["trigger"].clone(),
        );
    }
    Ok(Json(v))
}

/// `POST download-modules/{module}/resolve`: a draft provider's view, for a form that is creating
/// a provider or choosing a preset. Outside the providers' ids, so no provider id is taken by it.
async fn provider_draft(
    State(s): State<SharedState>,
    ApiPath(module): ApiPath<String>,
    ApiJson(body): ApiJson<Value>,
) -> ApiResult<Json<View>> {
    if !body.is_object() || body.to_string().len() > MAX_DRAFT {
        return Err(ApiError::unprocessable(
            "a feed provider draft is a JSON object of at most 256 KiB",
        ));
    }
    if s.config.modules.downloads.get(&module).is_none() {
        return Err(ApiError::not_found("no such download module"));
    }
    let (mut managed, stored) = feed_live::split_provider(&body);
    managed.insert("module".into(), Value::String(module));
    Ok(Json(feed_live::provider_view(
        &s.config.modules,
        &managed,
        &stored,
    )))
}

/// `GET feeds/{id}/resolved`: the feed as core.db holds it.
async fn feed_resolved(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Json<View>> {
    let m = s.config.model_of(EntityKind::Feed).await?;
    let f = m
        .feeds
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such feed"))?;
    let mut v = feed_live::feed_view(&feed_live::managed_of_feed(f), &feed_live::stored_of_feed(f));
    if feed_live::resolve_feed_definition(f).is_err() {
        v.effective = serde_json::to_value(f).unwrap_or_default();
    } else if let Some(o) = v.effective.as_object_mut() {
        // Each rule type's handling as the definition holds it, as `GET feeds/{id}` shows it.
        o.insert("modes".into(), serde_json::to_value(&f.modes).unwrap_or_default());
    }
    Ok(Json(v))
}

/// `POST feed-drafts/resolve`: a draft feed's view (its own fields, `format` and `provider`
/// among them, decide its defaults). Changes nothing.
async fn feed_draft(ApiJson(body): ApiJson<Value>) -> ApiResult<Json<View>> {
    if !body.is_object() || body.to_string().len() > MAX_DRAFT {
        return Err(ApiError::unprocessable(
            "a feed draft is a JSON object of at most 256 KiB",
        ));
    }
    let (managed, stored) = feed_live::split_feed(&body);
    Ok(Json(feed_live::feed_view(&managed, &stored)))
}

fn provider_draft_schema(c: &mut Components) -> Value {
    c.define("FeedProviderDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "A feed provider as a save would send it: its own fields (id, name, preset, files, …; the path names the module) and its overrides only (config keys, trigger)."})
    })
}

fn feed_draft_schema(c: &mut Components) -> Value {
    c.define("FeedDraft", |_| {
        serde_json::json!({"type": "object", "additionalProperties": true, "description": "A feed as a save would send it: its own fields (id, name, format, …) and the parsing settings and update gates it sets only. `provider` only picks the defaults (null or left out: a manual list's; any id: a downloaded feed's) and is not looked up."})
    })
}

/// The live-defaults routes of feed providers and feeds.
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get(
                "/feed-providers/{id}/resolved",
                "getFeedProviderResolved",
                "The provider's stored intent (its own fields and overrides), what it inherits from the code defaults and its feed preset, the definition it runs with, each field's source, and the layers (#70)",
                "feeds",
            )
            .ok::<View>(),
            provider_resolved,
        )
        .route(
            Op::post(
                "/download-modules/{module}/resolve",
                "resolveFeedProviderDraft",
                "The view of a draft provider of the module (its own fields and overrides only; the path names the module): what it stores, inherits and runs with; changes nothing",
                "feeds",
            )
            .body_with(provider_draft_schema)
            .ok::<View>(),
            provider_draft,
        )
        .route(
            Op::get(
                "/feeds/{id}/resolved",
                "getFeedResolved",
                "The feed's stored intent (its own fields and the parsing settings and update gates it sets), what it inherits from the code defaults, the definition it runs with, and each setting's source (#70)",
                "feeds",
            )
            .ok::<View>(),
            feed_resolved,
        )
        .route(
            Op::post(
                "/feed-drafts/resolve",
                "resolveFeedDraft",
                "The view of a draft feed (its own fields and the settings it sets only): what it stores, inherits and runs with; changes nothing",
                "feeds",
            )
            .body_with(feed_draft_schema)
            .ok::<View>(),
            feed_draft,
        )
}
