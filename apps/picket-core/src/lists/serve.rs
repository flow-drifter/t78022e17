//! Serving published lists on the downloads port and the plain-HTTP downloads port, without a
//! session:
//!
//! - `GET /lists/<bundle>.txt`, `GET /lists/profiles/<profile>.txt`, and
//!   `GET /lists/profiles/<profile>-all.txt` (browser subscription lists, with `ETag` = BLAKE3,
//!   `Last-Modified`, `304` on `If-None-Match`, and gzip when accepted)
//! - `GET /lists/<bundle>.rules` (a bundle's raw Suricata feed downloads, [`super::rules`])
//! - `GET /lists/<bundle>.suricata.tar.gz` (a bundle's generated Suricata >= 8.0.7 dataset ruleset
//!   archive, [`super::suricata`])
//!
//! A list core doesn't serve (an unknown bundle or profile, a profile whose list is off, or a
//! bundle without generated Suricata rules) returns `404`; one whose file is there but can't be opened,
//! `503`.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rusqlite::OptionalExtension;

use crate::state::SharedState;

/// True for a path segment a list name may hold (bundle and profile ids).
fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.starts_with('.')
}

/// The stored path (`lists/…`) of a request path (after `/lists/`), if it names a list.
pub fn list_path(p: &str) -> Option<String> {
    let parts: Vec<&str> = p.split('/').collect();
    match parts.as_slice() {
        [file] => {
            let name = file.strip_suffix(".txt")?;
            segment_ok(name).then(|| format!("lists/{name}.txt"))
        }
        ["profiles", file] => {
            let name = file.strip_suffix(".txt")?;
            segment_ok(name).then(|| format!("lists/profiles/{name}.txt"))
        }
        _ => None,
    }
}

fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The file at `path`, streamed with its `Content-Length`: `None` when it is gone, `503` when it
/// can't be opened for another reason (no free file descriptor, say).
async fn file_response(path: &std::path::Path) -> Option<Response> {
    let opened = async {
        let file = tokio::fs::File::open(path).await?;
        crate::web::download::file_body(file.into_std().await, None)
    };
    let (body, len) = match opened.await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot open a published list");
            return Some(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let mut r = Response::new(body);
    r.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    Some(r)
}

/// `GET /lists/{*path}`.
pub async fn get(State(s): State<SharedState>, Path(p): Path<String>, headers: HeaderMap) -> Response {
    if let Some(bundle) = p.strip_suffix(".rules").filter(|b| segment_ok(b)) {
        return super::rules::get(&s, bundle, &headers).await;
    }
    if let Some(bundle) = p.strip_suffix(".suricata.tar.gz").filter(|b| segment_ok(b)) {
        return get_suricata_archive(&s, bundle, &headers).await;
    }
    let Some(path) = list_path(&p) else {
        return not_found();
    };
    let p2 = path.clone();
    let row: Option<(String, String)> = match s
        .db
        .read(move |c| {
            c.query_row(
                "SELECT blake3, written_at FROM browser_lists WHERE path = ?1",
                [&p2],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(anyhow::Error::from)
        })
        .await
    {
        Ok(r) => r,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let Some((etag, written)) = row else {
        return not_found();
    };
    let last_modified = crate::util::parse_ts(&written)
        .map(|t| crate::util::http_date(&t))
        .unwrap_or_default();
    let quoted = format!("\"{etag}\"");
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crate::edge_api::objects::tag_matches(v, &etag))
    {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        if let Ok(v) = HeaderValue::from_str(&quoted) {
            r.headers_mut().insert(header::ETAG, v);
        }
        return r;
    }
    let gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim().split(';').next() == Some("gzip")));
    let mut file = s.data_dir.join(&path);
    if gzip {
        let mut g = file.clone().into_os_string();
        g.push(".gz");
        file = g.into();
    }
    let Some(mut r) = file_response(&file).await else {
        return not_found();
    };
    if r.status() != StatusCode::OK {
        return r;
    }
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if gzip {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if let Ok(v) = HeaderValue::from_str(&quoted) {
        h.insert(header::ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&last_modified) {
        h.insert(header::LAST_MODIFIED, v);
    }
    r
}

async fn get_suricata_archive(s: &SharedState, bundle: &str, headers: &HeaderMap) -> Response {
    // A rebuild deletes the archive it replaces, which can be the one whose row was just read. The
    // row then names the new one.
    match suricata_archive(s, bundle, headers).await {
        Some(r) => r,
        None => suricata_archive(s, bundle, headers)
            .await
            .unwrap_or_else(not_found),
    }
}

/// The answer from the archive's row as it is now; `None` when the file it names is gone.
async fn suricata_archive(s: &SharedState, bundle: &str, headers: &HeaderMap) -> Option<Response> {
    let b = bundle.to_string();
    let row: Option<(String, String, String)> = match s
        .db
        .read(move |c| {
            c.query_row(
                "SELECT s.path, s.blake3, s.written_at
                 FROM suricata_lists s
                 JOIN bundles b ON b.id = s.bundle_id
                 WHERE s.bundle_id = ?1
                   AND b.incarnation = s.incarnation
                   AND b.purpose = s.purpose
                   AND b.suricata_rules != 0",
                [&b],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(anyhow::Error::from)
        })
        .await
    {
        Ok(r) => r,
        Err(_) => return Some(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    };
    let Some((path, etag, written)) = row else {
        return Some(not_found());
    };
    let last_modified = crate::util::parse_ts(&written)
        .map(|t| crate::util::http_date(&t))
        .unwrap_or_default();
    let quoted = format!("\"{etag}\"");
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crate::edge_api::objects::tag_matches(v, &etag))
    {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        if let Ok(v) = HeaderValue::from_str(&quoted) {
            r.headers_mut().insert(header::ETAG, v);
        }
        return Some(r);
    }
    let file_path = s.data_dir.join(&path);
    let mut r = file_response(&file_path).await?;
    if r.status() != StatusCode::OK {
        return Some(r);
    }
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/gzip"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(v) = HeaderValue::from_str(&quoted) {
        h.insert(header::ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&last_modified) {
        h.insert(header::LAST_MODIFIED, v);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a file that is gone reads as missing. A link to itself stands for every other reason
    /// that a file can't be opened.
    #[tokio::test]
    async fn a_file_that_cannot_be_opened_is_not_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.txt");
        assert!(file_response(&path).await.is_none());
        std::os::unix::fs::symlink(&path, &path).unwrap();
        let r = file_response(&path).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "||ads.example^\n").unwrap();
        assert_eq!(file_response(&path).await.unwrap().status(), StatusCode::OK);
    }

    #[test]
    fn list_paths() {
        assert_eq!(
            list_path("block-common.txt").as_deref(),
            Some("lists/block-common.txt")
        );
        assert_eq!(
            list_path("profiles/kids.txt").as_deref(),
            Some("lists/profiles/kids.txt")
        );
        assert_eq!(
            list_path("profiles/kids-all.txt").as_deref(),
            Some("lists/profiles/kids-all.txt")
        );
        for bad in [
            "../x.txt",
            "profiles/../x.txt",
            "x",
            "a/b/c.txt",
            ".x.txt",
            "profiles/.txt",
            "",
        ] {
            assert_eq!(list_path(bad), None, "{bad}");
        }
    }
}
