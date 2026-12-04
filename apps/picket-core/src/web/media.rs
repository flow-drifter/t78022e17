//! Request media types (api.md §7, docs/decisions/0010). The protection layer requires
//! `X-Picket-UI: 1` on every mutation, which no cross-site form can send and no cross-origin
//! script can send without a preflight core refuses; it no longer requires JSON. Each endpoint
//! that reads a body takes its own media types, and any other is `415 unsupported_media_type`:
//! JSON for structured bodies ([`ApiJson`](super::error::ApiJson) and the streamed JSON bodies),
//! a file as it is (`text/plain` or `application/octet-stream`) for a manual feed's file and
//! imports of files.

use axum::http::{HeaderMap, StatusCode, header};

use super::error::ApiError;

/// A file body's media types, as the OpenAPI document lists them.
pub const FILE: &[&str] = &["text/plain", "application/octet-stream"];

/// What a request body's `Content-Type` says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Media {
    /// `application/json`, or `application/<x>+json`.
    Json,
    /// `text/plain` or `application/octet-stream`: a file's bytes.
    File,
}

/// The body's media type, from its `Content-Type` and the type's parameters: `None` when it is
/// missing, unreadable, another type, or names a `charset` other than UTF-8 (or its ASCII
/// subset), since core reads JSON and files as UTF-8.
pub fn of(headers: &HeaderMap) -> Option<Media> {
    let v = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let mut parts = v.split(';');
    let essence = parts.next()?.trim().to_ascii_lowercase();
    for param in parts.filter(|p| !p.trim().is_empty()) {
        let (name, value) = param.split_once('=')?;
        if name.trim().eq_ignore_ascii_case("charset") {
            let value = value.trim().trim_matches('"').to_ascii_lowercase();
            if !matches!(value.as_str(), "utf-8" | "utf8" | "us-ascii") {
                return None;
            }
        }
    }
    match essence.as_str() {
        "application/json" => Some(Media::Json),
        "text/plain" | "application/octet-stream" => Some(Media::File),
        e if e.starts_with("application/") && e.ends_with("+json") => Some(Media::Json),
        _ => None,
    }
}

/// `415`: the body isn't what the endpoint takes (`takes` names it).
pub fn unsupported(takes: &str) -> ApiError {
    ApiError::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
        format!("this endpoint takes {takes}"),
    )
}

/// What a JSON-only endpoint says it takes.
pub const TAKES_JSON: &str = "a JSON body (Content-Type: application/json)";
/// What a file endpoint says it takes.
pub const TAKES_FILE: &str =
    "the file itself (Content-Type: text/plain or application/octet-stream, UTF-8, gzip allowed)";

/// A JSON body, or `415`.
pub fn require_json(headers: &HeaderMap) -> Result<(), ApiError> {
    match of(headers) {
        Some(Media::Json) => Ok(()),
        _ => Err(unsupported(TAKES_JSON)),
    }
}

/// A file body, or `415`.
pub fn require_file(headers: &HeaderMap) -> Result<(), ApiError> {
    match of(headers) {
        Some(Media::File) => Ok(()),
        _ => Err(unsupported(TAKES_FILE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn media(v: &str) -> Option<Media> {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, v.parse().unwrap());
        of(&h)
    }

    #[test]
    fn media_types_with_their_parameters() {
        for (v, want) in [
            ("application/json", Some(Media::Json)),
            ("Application/JSON; charset=UTF-8", Some(Media::Json)),
            ("application/merge-patch+json", Some(Media::Json)),
            ("text/plain", Some(Media::File)),
            ("text/plain;charset=\"utf-8\"", Some(Media::File)),
            ("text/plain; charset=us-ascii", Some(Media::File)),
            ("application/octet-stream", Some(Media::File)),
            ("text/plain; charset=iso-8859-1", None),
            ("application/json; charset=utf-16", None),
            ("text/plain; charset", None),
            ("application/json;", Some(Media::Json)),
            ("multipart/form-data; boundary=x", None),
            ("application/x-www-form-urlencoded", None),
            ("text/csv", None),
            ("", None),
        ] {
            assert_eq!(media(v), want, "{v:?}");
        }
        assert_eq!(of(&HeaderMap::new()), None);
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert!(require_file(&h).is_ok());
        assert_eq!(require_json(&h).unwrap_err().code, "unsupported_media_type");
    }
}
