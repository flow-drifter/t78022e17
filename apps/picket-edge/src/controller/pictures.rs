//! The console's pictures of its UniFi devices, for core: those core asked for, one at a time.
//! Only the console the edge reads is asked, with the same API key, and only for file names made
//! here of checked ids. Without a picture the devices show a drawing, so a failure is no fault: it
//! is left out of the answer, and core asks again later.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine as _;
use http::StatusCode;
use picket_api::unifi::{
    ControllerError, FoundPicture, MAX_PICTURE_BYTES, MAX_TEXT, PictureReport, PictureVersion, Pictures,
    WantedPicture,
};
use picket_unifi::api::{WModel, WModels, model_picture_path, models_path};

use super::client::{ControllerClient, code};
use super::read::{MAX_META_BYTES, optional};

const EACH: Duration = Duration::from_secs(5);

/// Asks the console for `wanted`. Stops when it refuses the API key. `unreadable`: the log says that
/// the list of models can't be read. Once is enough, as core asks again and again.
pub(super) async fn fetch(
    client: &ControllerClient,
    generation: String,
    site: &str,
    wanted: Vec<WantedPicture>,
    unreadable: &AtomicBool,
) -> Pictures {
    let mut found = Pictures {
        generation,
        pictures: Vec::new(),
    };
    let path = models_path(site);
    let listed = optional::<WModels>(client, &path, MAX_META_BYTES);
    let models = match tokio::time::timeout(EACH, listed).await {
        // An older console has no such list, and so no pictures.
        Ok(Ok(listed)) => {
            unreadable.store(false, Ordering::Relaxed);
            listed.map(|l| l.model_list).unwrap_or_default()
        }
        Ok(Err(e)) => {
            if e.code == code::INCOMPATIBLE && !unreadable.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "UniFi devices show no pictures: the console's list of device models can't be read: {}",
                    e.detail
                );
            } else {
                tracing::debug!("the console's list of device models: {}", e.code);
            }
            return found;
        }
        Err(_) => return found,
    };
    for w in wanted {
        let file = models.iter().find(|m| m.model_name == w.model).and_then(file);
        let picture = match file {
            // It gave this picture before, so its list isn't complete now.
            None if w.held.is_some() => continue,
            None => Ok(FoundPicture::None),
            Some(file) => tokio::time::timeout(EACH, picture(client, file, w.held))
                .await
                .unwrap_or_else(|_| Err(ControllerError::new(code::TIMEOUT, "the picture took too long"))),
        };
        match picture {
            Ok(f) => found.pictures.push(PictureReport {
                model: w.model,
                found: f,
            }),
            Err(e) if e.code == code::UNAUTHORIZED || e.code == code::FORBIDDEN => break,
            Err(e) => tracing::debug!("the console's picture of a device: {}", e.code),
        }
    }
    found
}

/// The file of a model's picture: of the sizes the console has, one that fits a list's row.
fn file(m: &WModel) -> Option<String> {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let image = m.default_image_id.as_deref()?;
    let fits = |s: &str| (1..=40).contains(&s.len()) && hex(s);
    (fits(&m.id) && fits(image)).then(|| format!("{}_default_{image}_64.png", m.id))
}

async fn picture(
    client: &ControllerClient,
    file: String,
    held: Option<PictureVersion>,
) -> Result<FoundPicture, ControllerError> {
    let etag = held
        .filter(|h| h.file == file && !h.etag.is_empty())
        .map(|h| h.etag);
    let path = model_picture_path(&file);
    let r = client
        .get_if_changed(&path, etag.as_deref(), MAX_PICTURE_BYTES as u64)
        .await?;
    match r.status {
        StatusCode::NOT_MODIFIED if etag.is_some() => Ok(FoundPicture::Unchanged),
        StatusCode::NOT_FOUND | StatusCode::GONE => Ok(FoundPicture::None),
        StatusCode::OK => {
            let png = r.body.map_err(super::client::error)?;
            // A console that is starting answers with a page.
            if !png.starts_with(b"\x89PNG") {
                return Err(ControllerError::new(code::INVALID, "the console sent no PNG"));
            }
            Ok(FoundPicture::Png {
                version: PictureVersion {
                    file,
                    etag: r.etag.filter(|e| e.len() <= MAX_TEXT).unwrap_or_default(),
                },
                data: base64::engine::general_purpose::STANDARD.encode(png),
            })
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(ControllerError::new(
            code::UNAUTHORIZED,
            "the console refused the API key",
        )),
        status => Err(ControllerError::new(
            code::INVALID,
            format!("the console answered {status}"),
        )),
    }
}
