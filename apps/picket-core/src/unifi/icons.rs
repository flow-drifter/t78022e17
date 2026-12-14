//! Local thumbnails. The importer validates and re-encodes images, then publishes the
//! catalogue atomically. Inventory fields only select entries in that catalogue. Even
//! a controller supplying an image URL cannot initiate a request or choose a file path.
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use picket_api::unifi::{Artwork, Inventory};
use sha2::{Digest, Sha256};

use crate::state::SharedState;
use crate::web::error::{ApiError, ApiPath, ApiResult};

type Catalogue = BTreeMap<String, String>;

fn bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Called in the same blocking task that parses a read. Failure affects only the artwork.
pub(super) fn resolve(dir: &Path, inv: &mut Inventory) {
    let index: Catalogue = bounded(&dir.join("index.json"), 4 << 20)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    for site in &mut inv.sites {
        let find = |art: Option<Artwork>, model: Option<&str>| {
            let art = art.unwrap_or_default();
            let lookup = |k: &str| index.get(k).filter(|v| valid_hash(v)).cloned();
            art.custom
                .and_then(|name| lookup(&format!("custom/{}/{}/{name}", inv.generation, site.id)))
                .or_else(|| {
                    [art.manual, art.detected]
                        .into_iter()
                        .flatten()
                        .find_map(|id| lookup(&format!("fingerprint/{id}")))
                })
                .or_else(|| lookup(&format!("model/{}", model?)))
        };
        for c in &mut site.clients {
            c.icon = find(c.artwork.take(), None);
        }
        for d in &mut site.devices {
            d.icon = find(d.artwork.take(), Some(&d.model));
        }
    }
}

/// Only a verified, locally imported thumbnail can leave the authenticated UI API.
fn thumbnail(dir: &Path, hash: &str) -> Option<Vec<u8>> {
    if !valid_hash(hash) {
        return None;
    }
    let data = bounded(&dir.join(format!("{hash}.png")), 96 << 10)?;
    if !data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        || !data.ends_with(b"\0\0\0\0IEND\xaeB`\x82")
        || ![16, 20].into_iter().all(|n| {
            data.get(n..n + 4)
                .and_then(|b| b.try_into().ok())
                .is_some_and(|b| (1..=129).contains(&u32::from_be_bytes(b)))
        })
        || hex::encode(Sha256::digest(&data)) != hash
    {
        return None;
    }
    Some(data)
}

pub(super) async fn get(State(s): State<SharedState>, ApiPath(hash): ApiPath<String>) -> ApiResult<Response> {
    let dir = s.data_dir.join("unifi-icons");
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
