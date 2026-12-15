//! Local thumbnails. The importer (`scripts/unifi-icons.py`) validates and re-encodes images, then
//! publishes the catalogue atomically. An inventory only names entries in that catalogue, so a
//! controller can't make Core request anything or choose a file path. Where uploaded icons are is
//! listed for the importer ([`list_uploads`]), which an operator runs.
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use picket_api::unifi::{Artwork, Inventory};
use sha2::{Digest, Sha256};

use crate::state::SharedState;
use crate::web::error::{ApiError, ApiPath, ApiResult};

/// Catalogue key to image digest, or to an address.
pub(super) type Catalogue = BTreeMap<String, String>;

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

/// Most uploaded icons listed for the importer.
const MAX_UPLOADS: usize = 10_000;

/// Swaps each artwork for the digest of its preferred image in the catalogue. Returns where the
/// uploaded icons it names are, by catalogue key. Called in the same blocking task that parses a
/// read. Failure affects only the artwork.
pub(super) fn resolve(dir: &Path, inv: &mut Inventory) -> Catalogue {
    let mut uploads = Catalogue::new();
    let index: Catalogue = bounded(&dir.join("index.json"), 4 << 20)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut find = |art: Option<Artwork>| {
        let art = art?;
        if let (Some(key), Some(url)) = (art.keys.first(), art.custom_url)
            && uploads.len() < MAX_UPLOADS
        {
            uploads.insert(key.clone(), url);
        }
        art.keys
            .iter()
            .find_map(|k| index.get(k).filter(|v| valid_hash(v)).cloned())
    };
    if let Some(site) = &mut inv.site {
        for c in &mut site.clients {
            c.icon = find(c.artwork.take());
        }
        for d in &mut site.devices {
            d.icon = find(d.artwork.take());
        }
    }
    uploads
}

/// Writes the uploaded icons of `edge`'s last complete read to `uploads.json`, by edge, for the
/// importer's `--uploads`: each edge's list replaces only its own. Without a catalogue directory
/// nobody imports, and there is nothing to list.
pub(super) fn list_uploads(dir: &Path, edge: &str, uploads: &Catalogue) -> anyhow::Result<()> {
    static WRITING: Mutex<()> = Mutex::new(());
    let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    match std::fs::metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => r?,
    };
    let path = dir.join("uploads.json");
    let mut listed: BTreeMap<String, Catalogue> = bounded(&path, 16 << 20)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if uploads.is_empty() {
        listed.remove(edge);
    } else {
        listed.insert(edge.to_owned(), uploads.clone());
    }
    let json = serde_json::to_vec(&listed)?;
    if std::fs::read(&path).is_ok_and(|old| old == json) {
        return Ok(());
    }
    crate::util::write_atomic(&path, &json, 0o600)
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
