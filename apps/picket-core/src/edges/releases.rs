//! The edge release bundled with core (core.md §5, storage.md §3 `edge_releases`).
//!
//! - **One release ships core and edge at the same version.** Core offers edges only the edge
//!   release of its own version, found under the release directory (default
//!   `/usr/share/picket-core/edge`) as `<version>/picket-edge-<version>-<arch>.tar.gz` and its
//!   `.minisig`, for `aarch64` and `x86_64`. No upload, no download.
//! - **At start** core verifies each tarball's minisign signature against its `release_keys`
//!   (compiled in via `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE`), taking the version and architecture only from the
//!   signature's verified trusted comment (`picket-edge <version> <arch>`), which must name core's
//!   own version and the file's architecture. A verified tarball is copied into the blob store
//!   (kind `release`, immutable) and registered in `edge_releases`; `GET
//!   /objects/releases/<version>/…` serves it from there.
//! - **On failure** core offers no release and raises `release_invalid`; it resolves when a
//!   release passes its check. A directory with no release at all (a development build) offers
//!   nothing and raises nothing.
//! - **All or nothing** (#197, [`Releases::register_version`]): the rows of core's own version
//!   are exactly what core offers, written with `release_invalid`'s state in one transaction
//!   after the whole candidate verified and was copied in, so a release reported invalid has no
//!   architecture left to download, an earlier start's rows included. A failed candidate's files
//!   no blob row names are removed; retention removes a file before its row, so a failed removal
//!   is tried again rather than leaving a file no row names. A registration interrupted before
//!   its commit by a crash leaves a file no row names, which the next start removes before this
//!   check runs (`crate::blobs::sweep_unregistered`), whatever version core then runs.
//! - **Retention** ([`ReleaseRetention`]): storage.md §4 names none for `edge_releases`, yet every
//!   core upgrade adds one (README §2 Bounded), while configuration and data still in use are
//!   kept (README §2, data in use). An edge downloads the release its manifest offers (edge.md
//!   §14), and that need not be core's own: a manifest served before a core upgrade offers the
//!   previous release, and the edge may still act on it. So core keeps the release of the version
//!   it registered at start and every release a manifest core may still serve an edge offers:
//!   each edge's newest manifest and each one served while a pin of the edge is outstanding
//!   (served and not yet released by a `have`, storage.md §4 Pins). A pending `install_now` is
//!   sent only while it names the offered release; one naming a release core no longer offers is
//!   retired (decision record 0131). The rows of any
//!   other release go [`OTHER_VERSION_KEEP`] after retention first found nothing offering it
//!   (`unoffered_at`, reset when one offers it again), never counted from `added_at`: a core
//!   rolled back to an older version re-registers rows that were added long ago. Release bytes go
//!   once nothing names them (`crate::blobs::unreferenced`). A core rollback brings its own
//!   release, registered at its start (core.md §5; pipelines.md §6–§7); an edge rolls back on its
//!   own disk (edge.md §14).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use arc_swap::ArcSwap;
use minisign_verify::{PublicKey, Signature};
use rusqlite::{OptionalExtension, params};

use crate::alerts::{RaiseSpec, Severity};
use crate::edges::render::ReleaseInput;
use crate::retention::RetentionHook;
use crate::scheduler::{BoxFuture, Step};
use crate::state::AppState;

/// The architectures core offers releases for (core.md §5).
pub const ARCHES: [&str; 2] = ["aarch64", "x86_64"];
/// The default release directory of the `.deb` (core.md §5).
pub const DEFAULT_DIR: &str = "/usr/share/picket-core/edge";
/// Largest tarball and signature core reads (README §2, Bounded).
pub const MAX_TARBALL: u64 = 256 << 20;
pub const MAX_SIGNATURE: u64 = 64 << 10;
/// A release nothing offers stays this long after retention first found it so (module docs; the
/// spec names no window: 72 h, as for bundle versions, storage.md §4).
pub const OTHER_VERSION_KEEP: std::time::Duration = std::time::Duration::from_secs(72 * 3600);
/// Release rows, and release blobs (their files go in the writer's turn), one retention step
/// deletes.
const RETENTION_ROWS: i64 = 64;
const RETENTION_BLOBS: i64 = 16;

/// One verified release file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseFile {
    pub version: String,
    pub arch: String,
    /// BLAKE3 of the tarball (its blob id).
    pub blake3: String,
    pub minisig: String,
    pub size: u64,
}

/// The release core offers, and where it came from.
pub struct Releases {
    dir: PathBuf,
    keys: Vec<String>,
    offer: ArcSwap<Option<ReleaseInput>>,
    files: ArcSwap<BTreeMap<String, ReleaseFile>>,
    /// The version the last registration ran for (`None` before it ends). Held while one runs,
    /// and by a retention step, so retention never removes a file a registration found in the
    /// store before its row names it.
    registered: tokio::sync::Mutex<Option<String>>,
    /// The last registration failed only to store a verified file (an I/O failure, such as a
    /// directory sync), or did not commit: nothing was offered, and
    /// [`Self::retry_while_storage_fails`] registers again. Set while a registration runs, and
    /// cleared only by one that commits a publication or a check's refusal.
    storage_failed: std::sync::atomic::AtomicBool,
    /// Registrations [`Self::retry_while_storage_fails`] has made.
    retries: std::sync::atomic::AtomicU32,
}

impl Releases {
    /// Releases from `dir`, verified against `keys` (minisign public keys, base64 lines).
    pub fn new(dir: PathBuf, keys: Vec<String>) -> Self {
        Self {
            dir,
            keys,
            offer: ArcSwap::from_pointee(None),
            files: ArcSwap::from_pointee(BTreeMap::new()),
            registered: tokio::sync::Mutex::new(None),
            storage_failed: std::sync::atomic::AtomicBool::new(false),
            retries: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// The release core offers now (`None`: nothing offered).
    pub fn offer(&self) -> Option<ReleaseInput> {
        self.offer.load().as_ref().clone()
    }

    /// The registered file for `version` and `arch`, if core offers it.
    pub fn file(&self, version: &str, arch: &str) -> Option<ReleaseFile> {
        let f = self.files.load().get(arch).cloned()?;
        (f.version == version).then_some(f)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether the last registration failed only to store verified files, or did not commit.
    pub fn storage_failed(&self) -> bool {
        self.storage_failed.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Registers core's own release again, with growing pauses (30 s doubling to 15 min), while
    /// the last registration failed only to store verified files; stops on success, on a
    /// failure a check decided, or at shutdown. A storage failure (a directory sync, a full disk)
    /// withdraws the offer, as any failure does, but must not keep it withdrawn once storage
    /// recovers.
    pub async fn retry_while_storage_fails(self: std::sync::Arc<Self>, state: crate::state::SharedState) {
        self.retry_with_pauses(
            state,
            std::time::Duration::from_secs(30),
            std::time::Duration::from_secs(15 * 60),
        )
        .await;
    }

    /// [`Self::retry_while_storage_fails`] with the first pause and the longest one given
    /// (tests).
    #[doc(hidden)]
    pub async fn retry_with_pauses(
        self: std::sync::Arc<Self>,
        state: crate::state::SharedState,
        first: std::time::Duration,
        longest: std::time::Duration,
    ) {
        let mut wait = first;
        while self.storage_failed() {
            tokio::select! {
                () = state.shutdown.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            if let Err(e) = self.register(&state).await {
                tracing::warn!(error = %format!("{e:#}"), "cannot register the bundled edge release");
            }
            self.retries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            wait = (wait * 2).min(longest);
        }
    }

    /// How many registrations the retry has made (tests).
    #[doc(hidden)]
    pub fn retries(&self) -> u32 {
        self.retries.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Verifies and registers core's own release from the release directory; raises or
    /// resolves `release_invalid`. Returns the offer.
    pub async fn register(&self, state: &AppState) -> anyhow::Result<Option<ReleaseInput>> {
        self.register_version(state, picket_api::release_version()).await
    }

    /// [`Self::register`] for another version (tests).
    ///
    /// The publication boundary (#197): the whole candidate, every architecture the directory
    /// holds, is verified and copied into the blob store before anything is registered, and one
    /// transaction then makes `version`'s rows exactly the offer, with `release_invalid`'s state:
    /// all of them on success (a row for an architecture the directory no longer holds goes), none
    /// on any failure (a row an earlier start registered goes too: what downloads resolve agrees
    /// with "no release offered"). Other versions' rows are left to [`ReleaseRetention`]. On a
    /// failure, the candidate's files that no blob row names (copied now, or by a registration
    /// interrupted before its commit) are removed in the writer's turn; one another object
    /// registered stays. Until this check ends, the previous start's outcome stands.
    pub async fn register_version(
        &self,
        state: &AppState,
        version: &str,
    ) -> anyhow::Result<Option<ReleaseInput>> {
        let mut ran_for = self.registered.lock().await;
        *ran_for = None;
        let dir = self.dir.join(version);
        let keys = self.keys.clone();
        let version_s = version.to_string();
        let found = tokio::task::spawn_blocking(move || scan(&dir, &version_s, &keys)).await?;
        let mut files = BTreeMap::new();
        let mut failures = Vec::new();
        for (arch, r) in found {
            match r {
                Ok(Some(f)) => {
                    files.insert(arch, f);
                }
                Ok(None) => {}
                Err(e) => failures.push(format!("{arch}: {e}")),
            }
        }
        // Copy the candidate into the blob store (off the writer) only when all of it verified;
        // an interrupted copy's staging files go either way.
        let candidate: Vec<String> = files.values().map(|f| f.blake3.clone()).collect();
        let copy = failures.is_empty();
        let data_dir = state.data_dir.clone();
        let rel_dir = self.dir.join(version);
        let to_store: Vec<ReleaseFile> = files.values().cloned().collect();
        let copied = tokio::task::spawn_blocking(move || {
            to_store
                .into_iter()
                .filter_map(|f| {
                    remove_stale_staging(&data_dir, &f.blake3);
                    let path = rel_dir.join(tarball_name(&f.version, &f.arch));
                    copy.then(|| crate::blobs::copy_in(&data_dir, &path, &f.blake3, MAX_TARBALL))
                        .and_then(Result::err)
                        .map(|e| (is_storage_error(&e), format!("{}: cannot store: {e:#}", f.arch)))
                })
                .collect::<Vec<_>>()
        })
        .await?;
        // Fail closed either way; a storage failure alone is retried (no check refused the files).
        // Recovery stays pending until this registration's transaction commits: a database
        // failure below leaves the flag set, so the retry runs again.
        let storage_failed = failures.is_empty() && !copied.is_empty() && copied.iter().all(|(io, _)| *io);
        self.storage_failed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        failures.extend(copied.into_iter().map(|(_, m)| m));
        let registered = if failures.is_empty() {
            files
        } else {
            BTreeMap::new()
        };
        let offer = (!registered.is_empty()).then(|| ReleaseInput {
            version: version.to_string(),
            tarballs: registered
                .values()
                .map(|f| (f.arch.clone(), f.blake3.clone()))
                .collect(),
        });
        let key = "release_invalid";
        let raise = (!failures.is_empty()).then(|| {
            RaiseSpec::new(
                "release_invalid",
                Severity::Critical,
                key,
                format!("The edge release {version} bundled with core fails its signature check"),
                serde_json::json!({"version": version, "failures": failures}),
            )
        });
        let failed = raise.is_some();
        let resolve = !failed && !registered.is_empty();
        let rows: Vec<ReleaseFile> = registered.values().cloned().collect();
        let (alerts, data_dir, version_s) =
            (state.alerts.clone(), state.data_dir.clone(), version.to_string());
        let clock = state.clock.clone();
        let ch = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let keep: Vec<&str> = rows.iter().map(|f| f.arch.as_str()).collect();
                tx.execute(
                    "DELETE FROM edge_releases
                     WHERE version = ?1 AND arch NOT IN (SELECT value FROM json_each(?2))",
                    params![version_s, serde_json::to_string(&keep)?],
                )?;
                let now = clock.now_ts();
                for f in &rows {
                    register_release(&tx, f, &now)?;
                }
                let mut ch = crate::alerts::Changes::default();
                if let Some(spec) = &raise {
                    alerts.raise_in(&tx, spec, &mut ch)?;
                }
                if resolve {
                    let detail = serde_json::json!({"version": version_s});
                    alerts.resolve_in(&tx, key, Some(&detail), &mut ch)?;
                }
                // A failed candidate's files nothing registered (read before the commit, removed
                // after it, still in the writer's turn, as retention removes blobs).
                let orphans = if failed {
                    unregistered(&tx, &candidate)?
                } else {
                    Vec::new()
                };
                tx.commit()?;
                alerts.committed(&ch);
                for b in &orphans {
                    if let Ok(p) = crate::blobs::path(&data_dir, b) {
                        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                        let _ = std::fs::remove_file(p);
                    }
                }
                Ok::<_, anyhow::Error>(ch)
            })
            .await?;
        // Committed: what it decided stands (published, or refused by a check), unless only
        // storage failed.
        self.storage_failed
            .store(storage_failed, std::sync::atomic::Ordering::SeqCst);
        state.alerts.announce(ch);
        if resolve {
            tracing::info!(version, arches = ?registered.keys().collect::<Vec<_>>(), "edge release registered");
        } else if failed {
            // core.md §5: on failure core offers no release.
            tracing::warn!(version, failures = ?failures, "the bundled edge release fails its check; no release offered");
        }
        self.files.store(std::sync::Arc::new(registered));
        self.offer.store(std::sync::Arc::new(offer.clone()));
        *ran_for = Some(version.to_string());
        drop(ran_for);
        // Every edge's config names the release (core.md §5).
        state.edges.publisher.trigger(None);
        Ok(offer)
    }
}

/// How old a staging file of an interrupted copy must be before a registration removes it: far
/// longer than a copy of [`MAX_TARBALL`] takes, so a copy running elsewhere keeps its file.
const STALE_STAGING: std::time::Duration = std::time::Duration::from_secs(3600);

/// Removes the staging files [`crate::blobs::copy_in`] left for `b3` when it was interrupted
/// (a crash or kill mid-copy; a failed copy removes its own).
fn remove_stale_staging(data_dir: &Path, b3: &str) {
    let Some(prefix) = b3.get(..16).map(|p| format!("blob-{p}-")) else {
        return;
    };
    let Ok(dir) = std::fs::read_dir(data_dir.join("staging")) else {
        return;
    };
    for e in dir.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > STALE_STAGING);
        if name.starts_with(&prefix) && name.ends_with(".tmp") && old {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The blobs of `candidate` no `blobs` row names.
fn unregistered(c: &rusqlite::Connection, candidate: &[String]) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare_cached("SELECT 1 FROM blobs WHERE blake3 = ?1")?;
    let mut out = Vec::new();
    for b in candidate {
        if !st.exists([b])? {
            out.push(b.clone());
        }
    }
    Ok(out)
}

/// The retention hook for edge releases (module docs).
pub struct ReleaseRetention {
    db: crate::db::Db,
    /// Where the release files are.
    data_dir: std::path::PathBuf,
    releases: std::sync::Arc<Releases>,
}

impl ReleaseRetention {
    /// Over `core.db` (`db`), the release files under `data_dir`, and the `releases` registered.
    pub fn new(db: crate::db::Db, data_dir: std::path::PathBuf, releases: std::sync::Arc<Releases>) -> Self {
        Self {
            db,
            data_dir,
            releases,
        }
    }

    /// With core's own releases.
    pub fn of(state: &crate::state::AppState) -> Self {
        Self::new(
            state.db.clone(),
            state.data_dir.clone(),
            std::sync::Arc::clone(&state.edges.releases),
        )
    }
}

impl RetentionHook for ReleaseRetention {
    fn name(&self) -> &str {
        "edge_releases"
    }

    fn step<'a>(&'a self, cx: &'a crate::retention::RetentionCx) -> BoxFuture<'a, anyhow::Result<Step>> {
        Box::pin(async move {
            // A registration running now goes first; this run leaves releases alone.
            let Ok(registered) = self.releases.registered.try_lock() else {
                return Ok(Step::Done);
            };
            let Some(current) = registered.clone() else {
                return Ok(Step::Done);
            };
            let now = cx.clock.now();
            let keep = jiff::SignedDuration::try_from(OTHER_VERSION_KEEP)
                .unwrap_or(jiff::SignedDuration::from_hours(72));
            let (cutoff, now) = (crate::util::ts(&(now - keep)), crate::util::ts(&now));
            let data_dir = self.data_dir.clone();
            let more = self
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let offered = serde_json::to_string(&offered_versions(&tx, &current)?)?;
                    // Offered again (a config, a core rollback): its 72 h start afresh later.
                    tx.execute(
                        "UPDATE edge_releases SET unoffered_at = NULL
                         WHERE unoffered_at IS NOT NULL AND version IN (SELECT value FROM json_each(?1))",
                        [&offered],
                    )?;
                    // Nothing offers it, as found now: its 72 h run from here.
                    tx.execute(
                        "UPDATE edge_releases SET unoffered_at = ?2
                         WHERE unoffered_at IS NULL AND version NOT IN (SELECT value FROM json_each(?1))",
                        params![offered, now],
                    )?;
                    let rows = tx.execute(
                        "DELETE FROM edge_releases WHERE (version, arch) IN
                           (SELECT version, arch FROM edge_releases WHERE unoffered_at < ?1
                              AND version NOT IN (SELECT value FROM json_each(?2)) LIMIT ?3)",
                        params![cutoff, offered, RETENTION_ROWS],
                    )?;
                    let blobs = crate::blobs::unreferenced(
                        &tx,
                        &[crate::blobs::kind::RELEASE],
                        None,
                        RETENTION_BLOBS,
                    )?;
                    // The file first, then its row (#197): a file that can't be removed keeps its
                    // row, and the next run tries again, where a row deleted first would leave the
                    // file outside any collection. Nothing names these blobs and nothing serves
                    // them by id (release bytes are served through `edge_releases` rows only), and
                    // this is the writer's turn, so no registration comes in between; should the
                    // commit fail, the next run finds the file gone and deletes the row.
                    let mut gone = 0usize;
                    for b in &blobs {
                        let removed = match crate::blobs::path(&data_dir, b).map(std::fs::remove_file) {
                            Ok(Ok(())) | Err(_) => true,
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => true,
                            Ok(Err(e)) => {
                                tracing::warn!(blob = %b, error = %e, "a release blob's file can't be removed; retention tries again");
                                false
                            }
                        };
                        if removed {
                            tx.execute("DELETE FROM blobs WHERE blake3 = ?1", [b])?;
                            gone += 1;
                        }
                    }
                    tx.commit()?;
                    Ok::<_, anyhow::Error>(
                        crate::util::sat_i64(rows) >= RETENTION_ROWS
                            || crate::util::sat_i64(gone) >= RETENTION_BLOBS,
                    )
                })
                .await?;
            drop(registered);
            Ok(if more { Step::More } else { Step::Done })
        })
    }
}

/// The release versions an edge may still be served (module docs): `current` (the version core
/// registered at start) and each one offered by a manifest core may still serve an edge: its
/// newest (written in the transaction that swaps in what the edge port serves,
/// `edges::publish`), or one served while a pin of the edge is outstanding (`edge_pins`: the
/// edge may still act on it). Read in the writer's turn, so no publish lands in between.
fn offered_versions(c: &rusqlite::Connection, current: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare_cached(
        "SELECT DISTINCT json_extract(m.body_json, '$.release.version') FROM edge_manifests m
         WHERE json_valid(m.body_json)
           AND (m.pub_seq = (SELECT max(x.pub_seq) FROM edge_manifests x WHERE x.edge_id = m.edge_id)
                OR m.served_seq >= (SELECT min(p.served_seq) FROM edge_pins p WHERE p.edge_id = m.edge_id))",
    )?;
    let mut out: Vec<String> = st
        .query_map([], |r| r.get::<_, Option<String>>(0))?
        .filter_map(Result::transpose)
        .collect::<rusqlite::Result<_>>()?;
    out.push(current.to_string());
    out.sort();
    out.dedup();
    Ok(out)
}

/// `picket-edge-<version>-<arch>.tar.gz` (edge.md §14 Offer).
pub fn tarball_name(version: &str, arch: &str) -> String {
    format!("picket-edge-{version}-{arch}.tar.gz")
}

/// Verifies each architecture's files in `dir`. `Ok(None)`: no tarball for that architecture.
fn scan(dir: &Path, version: &str, keys: &[String]) -> Vec<(String, Result<Option<ReleaseFile>, String>)> {
    ARCHES
        .iter()
        .map(|arch| (arch.to_string(), verify_file(dir, version, arch, keys)))
        .collect()
}

fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(max + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() as u64 > max {
        return Err(format!("larger than {max} bytes"));
    }
    Ok(buf)
}

/// Verifies one tarball against its signature and `keys`.
pub fn verify_file(
    dir: &Path,
    version: &str,
    arch: &str,
    keys: &[String],
) -> Result<Option<ReleaseFile>, String> {
    let tar = dir.join(tarball_name(version, arch));
    let sig_path = PathBuf::from(format!("{}.minisig", tar.display()));
    match std::fs::symlink_metadata(&tar) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::symlink_metadata(&sig_path) {
            Ok(_) => return Err("a signature without its tarball".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        },
        Err(e) => return Err(e.to_string()),
        Ok(m) if !m.is_file() => return Err("not a regular file".into()),
        Ok(_) => {}
    }
    let sig_bytes = read_capped(&sig_path, MAX_SIGNATURE).map_err(|e| format!("signature: {e}"))?;
    let sig_text = String::from_utf8(sig_bytes).map_err(|_| "signature: not text".to_string())?;
    let mut file = std::fs::File::open(&tar).map_err(|e| e.to_string())?;
    let (blake3, size) = verify_signature(&sig_text, keys, &mut file, MAX_TARBALL)?;
    let sig = Signature::decode(&sig_text).map_err(|e| format!("signature: {e}"))?;
    match picket_api::update::parse_trusted_comment(sig.trusted_comment()) {
        Some((v, a)) if v == version && a == arch => {}
        _ => {
            return Err(format!(
                "the signed trusted comment names {:?}, not picket-edge {version} {arch}",
                crate::util::sanitize_for_message(sig.trusted_comment(), 128)
            ));
        }
    }
    Ok(Some(ReleaseFile {
        version: version.to_string(),
        arch: arch.to_string(),
        blake3,
        minisig: sig_text,
        size,
    }))
}

/// Verifies `data` (read to its end, at most `max` bytes) against the minisign signature text
/// with any of `keys`; returns the data's BLAKE3 and size. The trusted comment is authenticated
/// only once this succeeds.
pub fn verify_signature<R: Read + std::io::Seek>(
    sig_text: &str,
    keys: &[String],
    data: &mut R,
    max: u64,
) -> Result<(String, u64), String> {
    let sig = Signature::decode(sig_text).map_err(|e| format!("signature: {e}"))?;
    let keys: Vec<PublicKey> = keys
        .iter()
        .filter_map(|k| PublicKey::from_base64(k.trim()).ok())
        .collect();
    if keys.is_empty() {
        return Err("no usable release_keys".into());
    }
    let mut last = String::from("no release key matches the signature");
    for key in &keys {
        let mut v = match key.verify_stream(&sig) {
            Ok(v) => v,
            Err(e) => {
                last = format!("signature: {e}");
                continue;
            }
        };
        data.rewind().map_err(|e| e.to_string())?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = data.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > max {
                return Err(format!("larger than {max} bytes"));
            }
            v.update(&buf[..n]);
            hasher.update(&buf[..n]);
        }
        match v.finalize() {
            Ok(()) => return Ok((hasher.finalize().to_hex().to_string(), total)),
            Err(e) => last = format!("signature: {e}"),
        }
    }
    Err(last)
}

/// Registers a verified tarball (already in the blob store) in `blobs` and `edge_releases`.
/// Whether a failure to store a verified file is the storage's (an I/O error: a directory that
/// can't be synced, a full disk) rather than a check's (too large, changed while copied): the
/// first is retried ([`Releases::retry_while_storage_fails`]).
fn is_storage_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some())
}

fn register_release(tx: &rusqlite::Transaction<'_>, f: &ReleaseFile, now: &str) -> anyhow::Result<()> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT blob FROM edge_releases WHERE version = ?1 AND arch = ?2",
            params![f.version, f.arch],
            |r| r.get(0),
        )
        .optional()?;
    if existing.as_deref() != Some(f.blake3.as_str()) {
        crate::blobs::register(tx, &f.blake3, crate::blobs::kind::RELEASE, f.size, now)?;
        tx.execute(
            "INSERT INTO edge_releases(version, arch, blob, minisig, added_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(version, arch) DO UPDATE SET blob = excluded.blob, minisig = excluded.minisig,
                added_at = excluded.added_at",
            params![f.version, f.arch, f.blake3, f.minisig, now],
        )?;
    }
    Ok(())
}

/// The registered release file for `version`/`arch`: (blob id, minisig, added_at).
pub fn lookup(
    c: &rusqlite::Connection,
    version: &str,
    arch: &str,
) -> rusqlite::Result<Option<(String, String, String)>> {
    c.query_row(
        "SELECT blob, minisig, added_at FROM edge_releases WHERE version = ?1 AND arch = ?2",
        params![version, arch],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
}
