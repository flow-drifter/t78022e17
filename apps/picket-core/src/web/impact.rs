//! What names an object and what it names ([`crate::config::refs`]), each with the field and the
//! role, from the whole configuration: `GET /references`. And [`ImpactBody`], a proposed write as
//! the query preview takes it.

use axum::Json;
use axum::extract::State;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::error::{ApiError, ApiQuery, ApiResult};
use crate::config::model::EntityKind;
use crate::config::refs::{self, References};
use crate::config::{Op, Proposed};
use crate::state::SharedState;

/// `GET references?kind&id`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct ReferencesQuery {
    /// The entity kind (`bundle`, `profile`, `lookup_provider`, …; `settings` with id
    /// `settings`).
    pub kind: EntityKind,
    pub id: String,
}

pub async fn references(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<ReferencesQuery>,
) -> ApiResult<Json<References>> {
    let m = s.config.model().await?;
    let controllers =
        s.db.read(|c| crate::unifi::store::controllers(c).map_err(crate::error::CoreError::from))
            .await?;
    let secrets = s.config.secret_sources().list().await?;
    let r = refs::of_with(&m, &controllers, &secrets, q.kind, &q.id);
    let known = refs::exists(&m, q.kind, &q.id)
        || (q.kind == EntityKind::Secret
            && (secrets.iter().any(|e| e.name == q.id) || !r.used_by.is_empty()));
    if !known {
        return Err(ApiError::not_found(format!("no {} {:?}", q.kind.as_str(), q.id)));
    }
    Ok(Json(r))
}

/// `create`, `put` or `delete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ImpactOp {
    Create,
    Put,
    Delete,
}

/// A proposed write, as the UI would send it.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct ImpactBody {
    /// The entity kind; `settings` for a settings patch (`op: put`, `body` as `PUT settings`
    /// takes it).
    pub kind: EntityKind,
    /// The object's id (`put`, `delete`; a create takes it from `body`).
    pub id: Option<String>,
    pub op: ImpactOp,
    /// The object (`create`, `put`) or the settings patch.
    pub body: Option<Value>,
}

impl ImpactBody {
    pub(super) fn proposed(self) -> ApiResult<Proposed> {
        let b = self;
        let proposed = match (b.kind, b.op) {
            (EntityKind::Settings, ImpactOp::Put) => Proposed::Settings(
                b.body
                    .ok_or_else(|| ApiError::bad_request("body: the settings patch"))?,
            ),
            (EntityKind::Settings, _) => return Err(ApiError::bad_request("settings: op put only")),
            (EntityKind::Secret, _) => {
                return Err(ApiError::bad_request(
                    "secrets: use GET references to see what names a secret",
                ));
            }
            (kind, ImpactOp::Create) => Proposed::Entity(
                kind,
                Op::Create(
                    b.body
                        .ok_or_else(|| ApiError::bad_request("body: the new object"))?,
                ),
            ),
            (kind, ImpactOp::Put) => Proposed::Entity(
                kind,
                Op::Update(
                    b.id.ok_or_else(|| ApiError::bad_request("id: the object to replace"))?,
                    b.body.ok_or_else(|| ApiError::bad_request("body: the object"))?,
                ),
            ),
            (kind, ImpactOp::Delete) => Proposed::Entity(
                kind,
                Op::Delete(b.id.ok_or_else(|| ApiError::bad_request("id: the object to delete"))?),
            ),
        };
        Ok(proposed)
    }
}
