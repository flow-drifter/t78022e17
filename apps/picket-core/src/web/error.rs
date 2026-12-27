//! UI API errors: `{"error": {"code", "message"}}` with the matching status (api.md §2, §7). A
//! refused save adds `issues`, the problems it would introduce. The UI API's handlers read their
//! body, query string and path through [`ApiJson`], [`ApiQuery`] and [`ApiPath`], so what they
//! can't read gets this shape too (README §2: JSON everywhere).

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::validate::Issue;
use crate::error::CoreError;
use crate::state::SharedState;
use crate::write_fault::{self, WriteFault};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub issues: Vec<Issue>,
    /// Data the message words, for the UI to read instead of parsing it (e.g. the instant a
    /// range can start from, the run that superseded a reviewed one).
    pub details: Option<serde_json::Value>,
    write_failed: Option<WriteFailed>,
}

/// The error of a failed write, for [`name_write_fault`].
#[derive(Clone, Debug)]
struct WriteFailed(Arc<str>);

/// The `Error` component of the OpenAPI document: the shape [`Body`] serialises.
pub fn error_schema(c: &mut super::openapi::Components) -> serde_json::Value {
    let issue = c.schema::<Issue>();
    serde_json::json!({
        "type": "object",
        "description": "The error shape of every UI API error.",
        "properties": {"error": {"type": "object", "properties": {
            "code": {"type": "string"},
            "message": {"type": "string"},
            "issues": {"type": "array", "items": issue,
                       "description": "For a refused save: the problems it would introduce."},
            "details": {"type": "object", "additionalProperties": true,
                        "description": "What the message words, as data, for the codes that carry it: `range_not_retained` {retained_from}; `superseded` {run, newer}; a feed provider save's `conflict` {feeds}."}
        }, "required": ["code", "message"]}},
        "required": ["error"]
    })
}

#[derive(Serialize)]
struct Body<'a> {
    error: Detail<'a>,
}

#[derive(Serialize)]
struct Detail<'a> {
    code: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "<[Issue]>::is_empty")]
    issues: &'a [Issue],
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a serde_json::Value>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            issues: vec![],
            details: None,
            write_failed: None,
        }
    }
    /// The same error carrying `details`.
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
    /// `409 broad_blocks_review`: a save that asked for a review would make `found` effective.
    pub fn broad_blocks(found: &crate::compiler::broad::BroadReview) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "broad_blocks_review",
            "This change makes broad blocks effective. Review them, then save again without review_broad.",
        )
        .with_details(serde_json::to_value(found).unwrap_or_default())
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", m)
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", m)
    }
    pub fn unprocessable(m: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", m)
    }
    /// This error, or that core couldn't write to its data directory (`f`, from `error`), if that is
    /// sure: an I/O error can have been a read, so [`name_write_fault`]'s check decides.
    #[must_use]
    pub fn or_cannot_write(self, f: WriteFault, error: &impl std::fmt::Display) -> Self {
        let mut e = match f {
            WriteFault::IoError => self,
            _ => Self::cannot_write(f),
        };
        e.write_failed = Some(WriteFailed(format!("{error:#}").into()));
        e
    }
    fn cannot_write(f: WriteFault) -> Self {
        Self::new(StatusCode::INSUFFICIENT_STORAGE, "cannot_write", f.message())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Body {
            error: Detail {
                code: self.code,
                message: &self.message,
                issues: &self.issues,
                details: self.details.as_ref(),
            },
        };
        let mut r = (self.status, Json(body)).into_response();
        if let Some(f) = self.write_failed {
            r.extensions_mut().insert(f);
        }
        r
    }
}

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::NotFound(m) => Self::not_found(m),
            CoreError::Conflict(m) => Self::new(StatusCode::CONFLICT, "conflict", m),
            CoreError::ConflictCode(code, m) => Self::new(StatusCode::CONFLICT, code, m),
            CoreError::Invalid(m) => Self::unprocessable(m),
            CoreError::Forbidden(m) => Self::forbidden(m),
            CoreError::SubdomainsReview(ref found) => {
                let details = serde_json::to_value(found).unwrap_or_default();
                Self::new(StatusCode::CONFLICT, "subdomains_review", e.to_string()).with_details(details)
            }
            CoreError::Unavailable(m) => Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", m),
            CoreError::Validation(issues) => {
                let message = CoreError::Validation(issues.clone()).to_string();
                Self {
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                    code: "validation",
                    message,
                    issues,
                    details: None,
                    write_failed: None,
                }
            }
            CoreError::Db(err) => Self::from(CoreError::Other(err.into())),
            CoreError::Other(err) => {
                // A CoreError wrapped in anyhow (from the writer task) keeps its meaning.
                match err.downcast::<CoreError>() {
                    Ok(inner) => Self::from(inner),
                    Err(err) => {
                        let internal =
                            Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error");
                        if let Some(f) = WriteFault::of(&err) {
                            return internal.or_cannot_write(f, &err);
                        }
                        tracing::error!(error = %format!("{err:#}"), "error in the UI API");
                        internal
                    }
                }
            }
        }
    }
}

/// Checks what a failed write found, as SQLite's "disk I/O error" stands for more than one cause.
pub async fn name_write_fault(State(s): State<SharedState>, req: Request, next: Next) -> Response {
    let r = next.run(req).await;
    let Some(WriteFailed(error)) = r.extensions().get().cloned() else {
        return r;
    };
    match write_fault::check(&s).await {
        // The check logged it, once.
        Some(f) => ApiError::cannot_write(f).into_response(),
        None => {
            tracing::error!(%error, "an operation of the UI API failed, and the disk's check found no fault");
            r
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::from(CoreError::Other(e))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// A JSON body whose rejections use the API's error shape. The whole body must arrive within the
/// server's body deadline (`web::BodyTimeout`, README §2 Bounded): `408` (`timeout`) past it.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        // JSON by its media type, with a charset (if any) core reads (`415` otherwise).
        super::media::require_json(req.headers())?;
        let deadline = req
            .extensions()
            .get::<super::BodyTimeout>()
            .map_or(super::BODY_TIMEOUT, |t| t.0);
        let Ok(read) = tokio::time::timeout(deadline, Json::<T>::from_request(req, state)).await else {
            return Err(ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                format!(
                    "the request body didn't arrive within {} s",
                    deadline.as_secs_f32()
                ),
            ));
        };
        match read {
            Ok(Json(v)) => Ok(Self(v)),
            Err(rej) => Err(match rej {
                JsonRejection::JsonDataError(e) => ApiError::unprocessable(e.body_text()),
                JsonRejection::JsonSyntaxError(e) => ApiError::bad_request(e.body_text()),
                JsonRejection::MissingJsonContentType(_) => {
                    super::media::unsupported(super::media::TAKES_JSON)
                }
                JsonRejection::BytesRejection(e) => ApiError::new(e.status(), "bad_body", e.body_text()),
                other => ApiError::bad_request(other.body_text()),
            }),
        }
    }
}

/// A query string or path parameter the API couldn't read: `400` (`bad_request`) with axum's
/// explanation in the API's error shape; a route that can't supply its parameters is ours
/// (`500`).
fn unreadable(status: StatusCode, message: String) -> ApiError {
    if status.is_client_error() {
        ApiError::new(status, "bad_request", message)
    } else {
        tracing::error!(%status, error = %message, "a UI API route's parameters");
        ApiError::new(status, "internal", message)
    }
}

/// A query string whose rejections use the API's error shape (README §2: JSON everywhere;
/// api.md §7 errors): a value it can't read, such as `redirects=maybe`, is a `400` with
/// `{"error": {"code": "bad_request", …}}`, never axum's plain-text reply.
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(v)| Self(v))
            .map_err(|e| unreadable(e.status(), e.body_text()))
    }
}

/// The last field of a query with a flattened part, flattened too: refuses a name that no field took, as
/// `deny_unknown_fields` does elsewhere, which serde doesn't support beside `flatten`. For a query that
/// carries a check, such as `base_revision`: misspelt, the check would be skipped.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoOtherNames;

impl<'de> serde::Deserialize<'de> for NoOtherNames {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let left = std::collections::BTreeMap::<String, serde::de::IgnoredAny>::deserialize(d)?;
        match left.keys().next() {
            None => Ok(Self),
            Some(name) => Err(serde::de::Error::custom(format!("unknown field `{name}`"))),
        }
    }
}

/// Path parameters whose rejections use the API's error shape, as [`ApiQuery`]'s (an alert id
/// that isn't a number: `400`).
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(v)| Self(v))
            .map_err(|e| unreadable(e.status(), e.body_text()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Until the check has found the disk at fault, an I/O error keeps the answer it had.
    #[test]
    fn only_a_sure_cause_replaces_an_error() {
        for (f, status, code) in [
            (WriteFault::IoError, 500, "write_failed"),
            (WriteFault::Full, 507, "cannot_write"),
            (WriteFault::ReadOnly, 507, "cannot_write"),
        ] {
            let own = ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "write_failed", "why");
            let e = own.or_cannot_write(f, &"why");
            assert_eq!((e.status.as_u16(), e.code), (status, code), "{f:?}");
            assert!(e.into_response().extensions().get::<WriteFailed>().is_some());
        }
    }
}
