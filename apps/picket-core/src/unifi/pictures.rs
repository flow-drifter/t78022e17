//! The consoles' pictures of UniFi devices, kept locally. Core asks nobody for them: its answer to
//! a stored read names up to [`MAX_WANTED_PICTURES`] pictures it would like, and the edge, which
//! holds the console's API key, fetches those and sends them to `POST /v1/unifi/pictures`
//! (`docs/decisions/0350-unifi-device-pictures.md`).
//!
//! The images are in `DATA/unifi-icons`, named by their SHA-256, so consoles share the same one;
//! `index.json` says what each edge's console has. A picture is decoration: without one the console
//! shows a drawing, and nothing here raises an alert or holds up a read.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine as _;
use jiff::Timestamp;
use picket_api::files::MissingFile as _;
use picket_api::unifi::{
    Adoption, FoundPicture, Inventory, MAX_PICTURE_BYTES, MAX_TEXT, MAX_WANTED_PICTURES, PictureVersion,
    Pictures, TOPOLOGY_SHAPE, WantedPicture,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::icons::is_thumbnail;
use crate::edge_api::EdgePeer;
use crate::error::CoreError;
use crate::scheduler::{BoxFuture, Step};
use crate::state::{AppState, SharedState};

const INDEX: &str = "index.json";
/// A known picture is asked for again after this long, less up to [`SPREAD_S`] of its own, so that
/// those that came together aren't all due together again.
const CHECK_EVERY_S: i64 = 24 * 3600;
const SPREAD_S: i64 = 4 * 3600;
/// Until core asks again for one the edge didn't answer about.
const ASK_AGAIN_S: i64 = 3600;
/// All images together.
const MAX_IMAGES: usize = 2_000;
const MAX_TOTAL: u64 = 32 << 20;

/// What a console said of a picture.
#[derive(Clone, Serialize, Deserialize)]
struct Known {
    /// The controller's generation and Network version when it was asked.
    generation: String,
    network: Option<String>,
    /// When, in Unix seconds.
    checked: i64,
    /// `None`: the console has none.
    held: Option<Held>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Held {
    version: PictureVersion,
    digest: String,
}

/// By edge, then by device model.
type Index = BTreeMap<String, BTreeMap<String, Known>>;

/// A picture core asked an edge for.
struct Ask {
    at: Timestamp,
    generation: String,
    network: Option<String>,
    answered: bool,
}

/// What core asked for, by edge and model. Its lock is also the index's.
#[derive(Default)]
pub(super) struct Asked(Mutex<BTreeMap<String, BTreeMap<String, Ask>>>);

/// What a read says of the pictures its devices need.
pub(super) struct Needs {
    generation: String,
    network: Option<String>,
    models: BTreeSet<String>,
}

pub(super) fn dir(state: &AppState) -> PathBuf {
    state.data_dir.join("unifi-icons")
}

/// The index; empty when there is none or it isn't one. It is only a cache.
fn read_index(dir: &Path) -> anyhow::Result<Index> {
    let read = std::fs::read(dir.join(INDEX)).missing_as_none()?;
    Ok(read
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default())
}

fn write_index(dir: &Path, index: &Index) -> anyhow::Result<()> {
    crate::util::write_atomic(&dir.join(INDEX), &serde_json::to_vec(index)?, 0o600)
}

fn image(dir: &Path, digest: &str) -> PathBuf {
    dir.join(format!("{digest}.png"))
}

/// Sets each device's icon to the picture held of its model, whatever the edge sent, and says which
/// pictures the read needs. Blocking.
pub(super) fn resolve(dir: &Path, edge: &str, inv: &mut Inventory) -> Needs {
    let index = read_index(dir).unwrap_or_else(|e| {
        tracing::info!(error = %format!("{e:#}"), "the pictures of UniFi devices can't be read");
        Index::new()
    });
    let known = index.get(edge);
    let mut models = BTreeSet::new();
    if let Some(site) = &mut inv.site {
        for d in &mut site.devices {
            d.icon = known
                .and_then(|k| Some(k.get(&d.model)?.held.as_ref()?.digest.clone()))
                .filter(|digest| picket_api::ids::is_object_id(digest));
            // The console lists the models of adopted devices only.
            if d.adoption == Adoption::Adopted && !d.model.is_empty() {
                models.insert(d.model.clone());
            }
        }
    }
    Needs {
        generation: inv.generation.clone(),
        network: inv.version.clone(),
        models,
    }
}

fn due(edge: &str, model: &str, known: &Known, needs: &Needs, now: Timestamp) -> bool {
    if known.generation != needs.generation {
        return true;
    }
    if known.held.is_none() {
        return needs.network.is_some() && known.network != needs.network;
    }
    let hash = blake3::hash(format!("{edge}/{model}").as_bytes());
    let early = i64::from(u16::from_le_bytes([hash.as_bytes()[0], hash.as_bytes()[1]])) % SPREAD_S;
    let age = now.as_second().saturating_sub(known.checked);
    // One dated ahead was checked before core's clock was set back.
    age < 0 || age >= CHECK_EVERY_S - early
}

impl Asked {
    /// The pictures to ask `edge` for after a complete read of its console, those not asked for
    /// or longest ago first. Forgets those the read no longer needs. Asks for none while pictures are being
    /// stored: the read waits for the answer. Blocking.
    pub(super) fn wanted(
        &self,
        dir: &Path,
        edge: &str,
        needs: &Needs,
        now: Timestamp,
    ) -> anyhow::Result<Vec<WantedPicture>> {
        let mut asked = match self.0.try_lock() {
            Ok(asked) => asked,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return Ok(Vec::new()),
        };
        let mut index = read_index(dir)?;
        let images = files(dir)?;
        let known = index.entry(edge.to_owned()).or_default();
        let before = known.len();
        known.retain(|model, k| {
            needs.models.contains(model)
                && k.held
                    .as_ref()
                    .is_none_or(|h| images.contains_key(&image(dir, &h.digest)))
        });
        let asked = asked.entry(edge.to_owned()).or_default();
        asked.retain(|model, a| needs.models.contains(model) && a.generation == needs.generation);
        let waits = |a: &Ask| {
            let age = now.as_second().saturating_sub(a.at.as_second());
            (0..ASK_AGAIN_S).contains(&age)
        };
        let mut due: Vec<_> = needs
            .models
            .iter()
            .filter(|model| !asked.get(*model).is_some_and(waits))
            .filter(|model| known.get(*model).is_none_or(|k| due(edge, model, k, needs, now)))
            .collect();
        // Those that were never answered don't keep the others from their turn.
        due.sort_by_key(|model| asked.get(*model).map(|a| a.at));
        let wanted: Vec<_> = due
            .into_iter()
            .take(MAX_WANTED_PICTURES)
            .map(|model| WantedPicture {
                model: model.clone(),
                held: known
                    .get(model)
                    .and_then(|k| Some(k.held.as_ref()?.version.clone())),
            })
            .collect();
        for w in &wanted {
            let ask = Ask {
                at: now,
                generation: needs.generation.clone(),
                network: needs.network.clone(),
                answered: false,
            };
            asked.insert(w.model.clone(), ask);
        }
        if known.len() != before {
            write_index(dir, &index)?;
        }
        Ok(wanted)
    }

    /// Keeps what `edge` found, of the pictures core asked it for and once each. Blocking.
    fn take(&self, dir: &Path, edge: &str, found: Pictures, now: Timestamp) -> anyhow::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(asked) = asked.get_mut(edge) else {
            return Ok(());
        };
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let mut index = read_index(dir)?;
        let known = index.entry(edge.to_owned()).or_default();
        let mut images = files(dir)?;
        for p in found.pictures {
            let Some(ask) = asked
                .get_mut(&p.model)
                .filter(|a| !a.answered && a.generation == found.generation)
            else {
                continue;
            };
            ask.answered = true;
            let held = match p.found {
                FoundPicture::None => None,
                FoundPicture::Unchanged => known.get(&p.model).and_then(|k| k.held.clone()),
                FoundPicture::Png { version, data } => {
                    // One core can't use says nothing of the one it has.
                    let Some(png) = usable(&version, &data) else {
                        continue;
                    };
                    let Some(digest) = keep(dir, &mut images, &png)? else {
                        tracing::info!("no room for more pictures of UniFi devices");
                        break;
                    };
                    Some(Held { version, digest })
                }
            };
            let answer = Known {
                generation: ask.generation.clone(),
                network: ask.network.clone(),
                checked: now.as_second(),
                held,
            };
            known.insert(p.model, answer);
        }
        write_index(dir, &index)
    }

    /// Forgets the consoles of edges that have none now, and says whether there are files the index
    /// doesn't name. Blocking.
    fn forget(&self, dir: &Path, edges: &BTreeSet<String>) -> anyhow::Result<bool> {
        let _one = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut index = read_index(dir)?;
        let before = index.len();
        index.retain(|edge, _| edges.contains(edge));
        if index.len() != before {
            write_index(dir, &index)?;
        }
        Ok(!unnamed(dir, &index)?.is_empty())
    }

    /// Deletes every file that neither the index nor `named` names. Blocking.
    fn clean(&self, dir: &Path, named: &BTreeSet<String>) -> anyhow::Result<()> {
        let _one = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for f in unnamed(dir, &read_index(dir)?)? {
            if !named.iter().any(|d| image(dir, d) == f) {
                std::fs::remove_file(f)?;
            }
        }
        Ok(())
    }
}

/// The image of a report, when core can use it.
fn usable(version: &PictureVersion, data: &str) -> Option<Vec<u8>> {
    if version.file.len() > MAX_TEXT || version.etag.len() > MAX_TEXT || data.len() > MAX_PICTURE_BYTES * 2 {
        return None;
    }
    let png = base64::engine::general_purpose::STANDARD.decode(data).ok()?;
    is_thumbnail(&png).then_some(png)
}

/// Stores `png` beside `images` unless it is one of them, and returns its digest; `None` when there
/// is no room.
fn keep(dir: &Path, images: &mut BTreeMap<PathBuf, u64>, png: &[u8]) -> anyhow::Result<Option<String>> {
    let digest = hex::encode(Sha256::digest(png));
    let path = image(dir, &digest);
    if !images.contains_key(&path) {
        let size = png.len() as u64;
        if images.len() >= MAX_IMAGES || images.values().sum::<u64>() + size > MAX_TOTAL {
            return Ok(None);
        }
        crate::util::write_atomic(&path, png, 0o600)?;
        images.insert(path, size);
    }
    Ok(Some(digest))
}

/// The files in `dir` but the index, with their sizes.
fn files(dir: &Path) -> anyhow::Result<BTreeMap<PathBuf, u64>> {
    let mut files = BTreeMap::new();
    for f in std::fs::read_dir(dir).missing_as_none()?.into_iter().flatten() {
        let f = f?;
        if f.file_name() != INDEX {
            files.insert(f.path(), f.metadata()?.len());
        }
    }
    Ok(files)
}

fn unnamed(dir: &Path, index: &Index) -> anyhow::Result<Vec<PathBuf>> {
    let named: BTreeSet<PathBuf> = index
        .values()
        .flat_map(BTreeMap::values)
        .filter_map(|k| Some(image(dir, &k.held.as_ref()?.digest)))
        .collect();
    Ok(files(dir)?.into_keys().filter(|p| !named.contains(p)).collect())
}

/// `POST /v1/unifi/pictures`: what an edge found of the pictures core asked it for.
pub async fn ingest(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (st, by) = (state.clone(), peer.clone());
    let take = async move {
        let (to, edge) = (st.clone(), by.edge_id.clone());
        let kind = super::ingest::Kind {
            what: "list of pictures",
            of: "a list of pictures",
            shape: TOPOLOGY_SHAPE,
        };
        let keep = move |found: Pictures| {
            if let Err(e) = to.unifi.pictures.take(&dir(&to), &edge, found, to.clock.now()) {
                tracing::info!(error = %format!("{e:#}"), "the pictures of UniFi devices weren't stored");
            }
            Ok(())
        };
        match super::ingest::decode_upload(&st, &by, &headers, body, kind, keep).await {
            Ok(()) => (StatusCode::OK, Json(serde_json::json!({}))).into_response(),
            Err(r) => r,
        }
    };
    // A slow one never keeps a read waiting.
    super::ingest::one_upload(&state, "unifi-pictures", &peer, take).await
}

/// The retention hook that deletes the pictures that no console, current read or history names.
pub(crate) struct Cleanup {
    db: crate::db::Db,
    dir: PathBuf,
    asked: Arc<Asked>,
}

impl Cleanup {
    pub(crate) fn of(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            dir: dir(state),
            asked: Arc::clone(&state.unifi.pictures),
        }
    }

    async fn names(&self, sql: &'static str) -> anyhow::Result<BTreeSet<String>> {
        let read = move |c: &rusqlite::Connection| {
            let names = c
                .prepare(sql)?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            Ok::<_, CoreError>(names)
        };
        Ok(self.db.read(read).await?)
    }
}

impl crate::retention::RetentionHook for Cleanup {
    fn name(&self) -> &str {
        "unifi_pictures"
    }

    fn step<'a>(&'a self, _: &'a crate::retention::RetentionCx) -> BoxFuture<'a, anyhow::Result<Step>> {
        Box::pin(async move {
            let edges = self.names("SELECT edge_id FROM unifi_controllers").await?;
            let (asked, at) = (Arc::clone(&self.asked), self.dir.clone());
            if !tokio::task::spawn_blocking(move || asked.forget(&at, &edges)).await?? {
                return Ok(Step::Done);
            }
            // Read before the index is again: what a read took from it since is still in it.
            let named = self
                .names(
                    "SELECT icon FROM unifi_membership WHERE icon IS NOT NULL
                     UNION SELECT icon FROM alert_device_context WHERE icon IS NOT NULL
                     UNION SELECT d.value ->> 'icon' FROM unifi_sites, json_each(body_json, '$.devices') d
                           WHERE d.value ->> 'icon' IS NOT NULL",
                )
                .await?;
            let (asked, at) = (Arc::clone(&self.asked), self.dir.clone());
            tokio::task::spawn_blocking(move || asked.clean(&at, &named)).await??;
            Ok(Step::Done)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parts of a PNG that core looks at, `len` bytes in all.
    fn png(width: u32, height: u32, len: usize) -> Vec<u8> {
        let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        b.extend(width.to_be_bytes());
        b.extend(height.to_be_bytes());
        b.resize(len - 12, 7);
        b.extend(b"\0\0\0\0IEND\xaeB`\x82");
        b
    }

    fn version(file: usize, etag: usize) -> PictureVersion {
        PictureVersion {
            file: "f".repeat(file),
            etag: "e".repeat(etag),
        }
    }

    /// Only a whole small PNG within the limits is taken from an edge.
    #[test]
    fn a_picture_past_a_limit_isnt_used() {
        let base64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let small = png(64, 64, 100);
        let takes = |v: &PictureVersion, png: &[u8]| usable(v, &base64(png)).is_some();
        assert_eq!(
            usable(&version(MAX_TEXT, MAX_TEXT), &base64(&small)),
            Some(small.clone())
        );
        assert!(!takes(&version(MAX_TEXT + 1, 1), &small));
        assert!(!takes(&version(1, MAX_TEXT + 1), &small));

        let v = version(1, 1);
        for (width, height, ok) in [
            (1, 1, true),
            (129, 129, true),
            (130, 1, false),
            (1, 130, false),
            (0, 1, false),
            (1, 0, false),
        ] {
            assert_eq!(takes(&v, &png(width, height, 100)), ok, "{width} x {height}");
        }
        assert!(takes(&v, &png(64, 64, MAX_PICTURE_BYTES)));
        assert!(!takes(&v, &png(64, 64, MAX_PICTURE_BYTES + 1)));
        assert!(!takes(&v, &small[1..]), "another start");
        assert!(!takes(&v, &small[..small.len() - 1]), "cut short");
        assert_eq!(usable(&v, "not base64!"), None);
    }

    /// The images together stay within their number and size; one that is there already needs no room.
    #[test]
    fn images_stay_within_their_room() {
        let dir = tempfile::tempdir().unwrap();
        let (one, other) = (png(64, 64, 100), png(65, 64, 100));
        let mut images = BTreeMap::new();
        let digest = keep(dir.path(), &mut images, &one).unwrap().unwrap();
        assert_eq!(files(dir.path()).unwrap(), images);
        assert_eq!(images, BTreeMap::from([(image(dir.path(), &digest), 100)]));

        // Room for exactly one more of that size, then for none.
        images.insert("large".into(), MAX_TOTAL - 200);
        let mut full = images.clone();
        full.insert("one more byte".into(), 1);
        assert_eq!(keep(dir.path(), &mut full, &other).unwrap(), None);
        assert_eq!(keep(dir.path(), &mut full, &one).unwrap(), Some(digest));
        assert_eq!(files(dir.path()).unwrap().len(), 1);
        assert!(keep(dir.path(), &mut images, &other).unwrap().is_some());

        let mut many: BTreeMap<PathBuf, u64> = (1..MAX_IMAGES).map(|i| (i.to_string().into(), 1)).collect();
        assert!(keep(dir.path(), &mut many, &one).unwrap().is_some());
        assert_eq!(many.len(), MAX_IMAGES);
        assert_eq!(keep(dir.path(), &mut many, &other).unwrap(), None);
    }

    /// A known picture is checked again after a day at the latest, and up to four hours before that.
    #[test]
    fn a_picture_is_checked_again_within_a_day() {
        let needs = Needs {
            generation: "g".into(),
            network: Some("11".into()),
            models: BTreeSet::new(),
        };
        let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let held = Some(Held {
            version: version(1, 1),
            digest: String::new(),
        });
        let mut earliest = BTreeSet::new();
        for i in 0..50 {
            let at = |ago: i64| {
                let known = Known {
                    generation: "g".into(),
                    network: Some("11".into()),
                    checked: now.as_second() - ago,
                    held: held.clone(),
                };
                due("e", &format!("model {i}"), &known, &needs, now)
            };
            assert!(at(CHECK_EVERY_S) && at(-1) && !at(0) && !at(CHECK_EVERY_S - SPREAD_S));
            earliest.insert((0..=SPREAD_S / 600).find(|n| at(CHECK_EVERY_S - SPREAD_S + n * 600)));
        }
        assert!(earliest.len() > 5, "not all at once: {earliest:?}");
    }
}
