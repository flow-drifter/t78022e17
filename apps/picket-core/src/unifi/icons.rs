//! Serves the local thumbnails by content hash. An inventory only names pictures that Core holds
//! ([`super::pictures`]), so neither a controller nor an edge can choose a file path.
use std::io::Read;
use std::path::Path;

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use picket_api::unifi::MAX_PICTURE_BYTES;
use sha2::{Digest, Sha256};

use crate::state::SharedState;
use crate::web::error::{ApiError, ApiPath, ApiResult};

fn bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// Whether `data` is a whole PNG of up to 129 pixels per side.
pub(super) fn is_thumbnail(data: &[u8]) -> bool {
    data.len() <= MAX_PICTURE_BYTES
        && data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && data.ends_with(b"\0\0\0\0IEND\xaeB`\x82")
        && [16, 20].into_iter().all(|n| {
            data.get(n..n + 4)
                .and_then(|b| b.try_into().ok())
                .is_some_and(|b| (1..=129).contains(&u32::from_be_bytes(b)))
        })
}

/// Only a verified, locally held thumbnail can leave the authenticated UI API.
fn thumbnail(dir: &Path, hash: &str) -> Option<Vec<u8>> {
    if !picket_api::ids::is_object_id(hash) {
        return None;
    }
    let data = bounded(&dir.join(format!("{hash}.png")), MAX_PICTURE_BYTES as u64)?;
    (is_thumbnail(&data) && hex::encode(Sha256::digest(&data)) == hash).then_some(data)
}

pub(super) async fn get(State(s): State<SharedState>, ApiPath(hash): ApiPath<String>) -> ApiResult<Response> {
    let dir = super::pictures::dir(&s);
    let bytes = tokio::task::spawn_blocking(move || thumbnail(&dir, &hash))
        .await
        .ok()
        .flatten()
        .ok_or_else(|| ApiError::not_found("no such thumbnail"))?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response())
}
