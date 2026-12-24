//! Core verifies the matching signed manifests and executables bundled under
//! `<version>/picket-edge-<version>-<arch>/` at startup. An offer identifies the
//! exact signed document. Each payload is served from the immutable blob store.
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
//! - **Retention** keeps the running version and all pinned or current offers.
//!   Other versions expire 72 hours after the last offer disappears. The blob
//!   collector accounts for the manifest and all three payloads.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use arc_swap::ArcSwap;
use picket_api::edge_config::GuardReleaseOffer;
use picket_release::{GUARD_BINARY, GuardManifest, MAX_MANIFEST, MAX_SIGNATURE, Manifest};
use rusqlite::{OptionalExtension, params};

use crate::alerts::{RaiseSpec, Severity};
use crate::edges::render::ReleaseInput;
use crate::retention::RetentionHook;
use crate::scheduler::{BoxFuture, Step};
use crate::state::AppState;

/// The architectures core offers releases for (core.md §5).
pub const ARCHES: [&str; 2] = ["aarch64", "x86_64"];
/// The architecture core offers bundled `picket-unifi-guard` binaries for.
pub const GUARD_ARCH: &str = "aarch64";
/// The default release directory of the `.deb` (core.md §5).
pub const DEFAULT_DIR: &str = "/usr/share/picket-core/edge";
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
    /// BLAKE3 of the signed manifest (its blob id).
    pub blake3: String,
    pub minisig: String,
    pub size: u64,
    manifest: Manifest,
}

impl ReleaseFile {
    fn blobs(&self) -> impl Iterator<Item = (&'static str, u64, &str)> {
        std::iter::once(("manifest.json", self.size, self.blake3.as_str())).chain(self.manifest.entries())
    }
}

/// One verified `picket-unifi-guard` release file bundled for automated AP guard deployments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardReleaseFile {
    pub version: String,
    pub arch: String,
    /// BLAKE3 of the signed guard manifest (its blob id).
    pub blake3: String,
    pub minisig: String,
    pub size: u64,
    manifest: GuardManifest,
}

impl GuardReleaseFile {
    fn blobs(&self) -> [(&'static str, u64, &str); 2] {
        [
            ("manifest.json", self.size, self.blake3.as_str()),
            (GUARD_BINARY, self.manifest.size(), self.manifest.blake3()),
        ]
    }

    fn offer(&self) -> GuardReleaseOffer {
        GuardReleaseOffer {
            version: self.version.clone(),
            arch: self.arch.clone(),
            manifest_blake3: self.blake3.clone(),
            binary_blake3: self.manifest.blake3().to_owned(),
            size: self.manifest.size(),
        }
    }
}

/// The release core offers, and where it came from.
pub struct Releases {
    dir: PathBuf,
    keys: Vec<String>,
    offer: ArcSwap<Option<ReleaseInput>>,
    guard_offer: ArcSwap<Option<GuardReleaseOffer>>,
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
    #[cfg(feature = "testkit")]
    retries: std::sync::atomic::AtomicU32,
}

impl Releases {
    /// Releases from `dir`, verified against `keys` (minisign public keys, base64 lines).
    pub fn new(dir: PathBuf, keys: Vec<String>) -> Self {
        Self {
            dir,
            keys,
            offer: ArcSwap::from_pointee(None),
            guard_offer: ArcSwap::from_pointee(None),
            files: ArcSwap::from_pointee(BTreeMap::new()),
            registered: tokio::sync::Mutex::new(None),
            storage_failed: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "testkit")]
            retries: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// The release core offers now (`None`: nothing offered).
    pub fn offer(&self) -> Option<ReleaseInput> {
        self.offer.load().as_ref().clone()
    }

    /// The bundled `picket-unifi-guard` release core offers for AP deployments, if present and verified.
    pub fn guard_offer(&self) -> Option<GuardReleaseOffer> {
        self.guard_offer.load().as_ref().clone()
    }

    /// A withdrawn offer only retires a queued install once registration has
    /// settled. A retry in progress or a just-restored offer needs another render.
    pub(super) fn confirmed_absent(&self) -> bool {
        let Ok(_registration) = self.registered.try_lock() else {
            return false;
        };
        !self.storage_failed() && self.offer.load().is_none()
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
            #[cfg(feature = "testkit")]
            self.retries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            wait = (wait * 2).min(longest);
        }
    }

    /// How many registrations the retry has made (tests).
    #[cfg(feature = "testkit")]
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
        let (found, found_guard) = tokio::task::spawn_blocking(move || {
            let edge = scan(&dir, &version_s, &keys);
            let guard = verify_guard_file(&dir, &version_s, GUARD_ARCH, &keys);
            (edge, guard)
        })
        .await?;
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
        let guard_file = match found_guard {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(
                    version,
                    arch = GUARD_ARCH,
                    error = %e,
                    "bundled picket-unifi-guard release failed verification; withholding guard offer"
                );
                None
            }
        };
        // Copy the candidate into the blob store (off the writer) only when all of it verified;
        // an interrupted copy's staging files go either way.
        let rel_dir = self.dir.join(version);
        let mut objects = Vec::new();
        for f in files.values() {
            let dir = rel_dir.join(release_dir(&f.version, &f.arch));
            for (name, size, id) in f.blobs() {
                objects.push((dir.join(name), size, id.to_owned()));
            }
        }
        let mut guard_objects = Vec::new();
        if let Some(ref gf) = guard_file {
            let gdir = rel_dir.join(guard_release_dir(&gf.version, &gf.arch));
            for (name, size, id) in gf.blobs() {
                guard_objects.push((gdir.join(name), size, id.to_owned()));
            }
        }
        let candidate: Vec<_> = objects.iter().map(|(_, _, id)| id.clone()).collect();
        let guard_candidate: Vec<_> = guard_objects.iter().map(|(_, _, id)| id.clone()).collect();
        let (copied, guard_copy_err) = copy_candidate_blobs(
            state.data_dir.clone(),
            objects,
            guard_objects,
            failures.is_empty(),
        )
        .await?;
        let guard_storage_failed = !guard_copy_err.is_empty() && guard_copy_err.iter().all(|(io, _)| *io);
        let guard_registered = select_registered_guard(version, guard_file, &guard_copy_err);
        let guard_offer = guard_registered.as_ref().map(GuardReleaseFile::offer);
        // Fail closed either way; a storage failure alone is retried (no check refused the files).
        // Recovery stays pending until this registration's transaction commits: a database
        // failure below leaves the flag set, so the retry runs again.
        let edge_storage_failed =
            failures.is_empty() && !copied.is_empty() && copied.iter().all(|(io, _)| *io);
        let storage_failed =
            edge_storage_failed || (failures.is_empty() && copied.is_empty() && guard_storage_failed);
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
            manifests: registered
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
        let guard_row = guard_registered.clone();
        let ch = commit_release_registration(
            state,
            ReleaseCommit {
                version: version.to_string(),
                rows,
                guard_row,
                key,
                raise,
                resolve,
                failed,
                candidate,
                guard_candidate,
            },
        )
        .await?;
        // Committed: what it decided stands (published, or refused by a check), unless only
        // storage failed.
        self.storage_failed
            .store(storage_failed, std::sync::atomic::Ordering::SeqCst);
        state.alerts.announce(ch);
        log_registration_outcome(
            version,
            resolve,
            failed,
            &registered,
            &failures,
            guard_offer.as_ref(),
        );
        self.files.store(std::sync::Arc::new(registered));
        self.offer.store(std::sync::Arc::new(offer.clone()));
        self.guard_offer.store(std::sync::Arc::new(guard_offer));
        *ran_for = Some(version.to_string());
        drop(ran_for);
        // Every edge's config names the release (core.md §5).
        state.edges.publisher.trigger(None);
        Ok(offer)
    }
}

type BlobCopyItem = (PathBuf, u64, String);

async fn copy_candidate_blobs(
    data_dir: PathBuf,
    objects: Vec<BlobCopyItem>,
    guard_objects: Vec<BlobCopyItem>,
    copy_edge: bool,
) -> anyhow::Result<(Vec<(bool, String)>, Vec<(bool, String)>)> {
    tokio::task::spawn_blocking(move || {
        let edge_errs = objects
            .into_iter()
            .filter_map(|(path, size, id)| {
                remove_stale_staging(&data_dir, &id);
                copy_edge
                    .then(|| crate::blobs::copy_in(&data_dir, &path, &id, size))
                    .and_then(Result::err)
                    .map(|e| {
                        (
                            is_storage_error(&e),
                            format!("{}: cannot store: {e:#}", path.display()),
                        )
                    })
            })
            .collect::<Vec<_>>();
        let guard_errs = guard_objects
            .into_iter()
            .filter_map(|(path, size, id)| {
                remove_stale_staging(&data_dir, &id);
                crate::blobs::copy_in(&data_dir, &path, &id, size).err().map(|e| {
                    (
                        is_storage_error(&e),
                        format!("{}: cannot store: {e:#}", path.display()),
                    )
                })
            })
            .collect::<Vec<_>>();
        (edge_errs, guard_errs)
    })
    .await
    .map_err(anyhow::Error::from)
}

fn select_registered_guard(
    version: &str,
    guard_file: Option<GuardReleaseFile>,
    guard_copy_err: &[(bool, String)],
) -> Option<GuardReleaseFile> {
    match (guard_file, guard_copy_err.is_empty()) {
        (Some(gf), true) => Some(gf),
        (Some(_), false) => {
            let errs: Vec<&str> = guard_copy_err.iter().map(|(_, m)| m.as_str()).collect();
            tracing::warn!(
                version,
                errors = ?errs,
                "cannot store bundled picket-unifi-guard release; withholding guard offer"
            );
            None
        }
        (None, _) => None,
    }
}

struct ReleaseCommit {
    version: String,
    rows: Vec<ReleaseFile>,
    guard_row: Option<GuardReleaseFile>,
    key: &'static str,
    raise: Option<RaiseSpec>,
    resolve: bool,
    failed: bool,
    candidate: Vec<String>,
    guard_candidate: Vec<String>,
}

async fn commit_release_registration(
    state: &AppState,
    commit: ReleaseCommit,
) -> anyhow::Result<crate::alerts::Changes> {
    let alerts = state.alerts.clone();
    let data_dir = state.data_dir.clone();
    let clock = state.clock.clone();
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let keep: Vec<&str> = commit.rows.iter().map(|f| f.arch.as_str()).collect();
            tx.execute(
                "DELETE FROM edge_releases
                 WHERE version = ?1 AND arch NOT IN (SELECT value FROM json_each(?2))",
                params![commit.version, serde_json::to_string(&keep)?],
            )?;
            let now = clock.now_ts();
            for f in &commit.rows {
                register_release(&tx, f, &now)?;
            }
            match &commit.guard_row {
                Some(gf) => {
                    tx.execute(
                        "DELETE FROM edge_guard_releases WHERE version = ?1 AND arch <> ?2",
                        params![commit.version, gf.arch],
                    )?;
                    register_guard_release(&tx, gf, &now)?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM edge_guard_releases WHERE version = ?1",
                        [&commit.version],
                    )?;
                }
            }
            let mut ch = crate::alerts::Changes::default();
            if let Some(spec) = &commit.raise {
                alerts.raise_in(&tx, spec, &mut ch)?;
            }
            if commit.resolve {
                let detail = serde_json::json!({"version": commit.version});
                alerts.resolve_in(&tx, commit.key, Some(&detail), &mut ch)?;
            }
            // A failed candidate's files nothing registered (read before the commit, removed
            // after it, still in the writer's turn, as retention removes blobs).
            let mut orphans = if commit.failed {
                unregistered(&tx, &commit.candidate)?
            } else {
                Vec::new()
            };
            if commit.guard_row.is_none() && !commit.guard_candidate.is_empty() {
                orphans.extend(unregistered(&tx, &commit.guard_candidate)?);
            }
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
        .await
}

fn log_registration_outcome(
    version: &str,
    resolve: bool,
    failed: bool,
    registered: &BTreeMap<String, ReleaseFile>,
    failures: &[String],
    guard_offer: Option<&GuardReleaseOffer>,
) {
    if resolve {
        tracing::info!(version, arches = ?registered.keys().collect::<Vec<_>>(), "edge release registered");
    } else if failed {
        tracing::warn!(version, failures = ?failures, "the bundled edge release fails its check; no release offered");
    }
    if let Some(g) = guard_offer {
        tracing::info!(
            version = %g.version,
            arch = %g.arch,
            "bundled picket-unifi-guard release registered"
        );
    }
}

/// How old a staging file of an interrupted copy must be before a registration removes it: far
/// longer than a copy of one executable takes, so a copy running elsewhere keeps its file.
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
                    tx.execute(
                        "UPDATE edge_guard_releases SET unoffered_at = NULL
                         WHERE unoffered_at IS NOT NULL AND version IN (SELECT value FROM json_each(?1))",
                        [&offered],
                    )?;
                    tx.execute(
                        "UPDATE edge_guard_releases SET unoffered_at = ?2
                         WHERE unoffered_at IS NULL AND version NOT IN (SELECT value FROM json_each(?1))",
                        params![offered, now],
                    )?;
                    let guard_rows = tx.execute(
                        "DELETE FROM edge_guard_releases WHERE (version, arch) IN
                           (SELECT version, arch FROM edge_guard_releases WHERE unoffered_at < ?1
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
                        crate::util::sat_i64(rows.saturating_add(guard_rows)) >= RETENTION_ROWS
                            || crate::util::sat_i64(gone) >= RETENTION_BLOBS,
                    )
                })
                .await?;
            drop(registered);
            Ok(if more { Step::More } else { Step::Done })
        })
    }
}

/// The registered release plus every version an edge could still be
/// acting on, whether it was offered alongside policy or on its own.
fn offered_versions(c: &rusqlite::Connection, current: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare_cached(
        "SELECT DISTINCT id FROM edge_pins WHERE kind IN ('release', 'guard_release') AND id <> ''",
    )?;
    let mut out: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    out.push(current.to_string());
    out.sort();
    out.dedup();
    Ok(out)
}

fn release_dir(version: &str, arch: &str) -> String {
    format!("picket-edge-{version}-{arch}")
}

fn guard_release_dir(version: &str, arch: &str) -> String {
    format!("picket-unifi-guard-{version}-{arch}")
}

fn verify_guard_file(
    dir: &Path,
    version: &str,
    arch: &str,
    keys: &[String],
) -> Result<Option<GuardReleaseFile>, String> {
    let dir = dir.join(guard_release_dir(version, arch));
    match dir.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(m) if !m.is_dir() => return Err("invalid guard release directory".into()),
        Ok(_) => {}
    }
    let open = |name: &str| -> std::io::Result<std::fs::File> {
        let path = dir.join(name);
        if !path.symlink_metadata()?.is_file() {
            return Err(std::io::Error::other("expected a regular guard release file"));
        }
        std::fs::File::open(path)
    };
    let read = |name: &str, limit: u64| -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        open(name)?.take(limit + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let bytes = read("manifest.json", MAX_MANIFEST).map_err(|e| e.to_string())?;
    let sig = read("manifest.json.minisig", MAX_SIGNATURE).map_err(|e| e.to_string())?;
    let manifest =
        GuardManifest::verify(&bytes[..], &sig[..], keys, version, arch).map_err(|e| e.to_string())?;
    let bin = open(GUARD_BINARY).map_err(|e| e.to_string())?;
    if !manifest.matches(bin).map_err(|e| e.to_string())? {
        return Err(format!("{GUARD_BINARY} does not match signed guard manifest"));
    }
    Ok(Some(GuardReleaseFile {
        version: version.into(),
        arch: arch.into(),
        blake3: manifest.id().to_string(),
        minisig: String::from_utf8(sig).map_err(|e| e.to_string())?,
        size: bytes.len() as u64,
        manifest,
    }))
}

fn scan(dir: &Path, version: &str, keys: &[String]) -> Vec<(String, Result<Option<ReleaseFile>, String>)> {
    ARCHES
        .iter()
        .map(|arch| (arch.to_string(), verify_file(dir, version, arch, keys)))
        .collect()
}

fn verify_file(
    dir: &Path,
    version: &str,
    arch: &str,
    keys: &[String],
) -> Result<Option<ReleaseFile>, String> {
    let dir = dir.join(release_dir(version, arch));
    match dir.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(m) if !m.is_dir() => return Err("invalid release directory".into()),
        Ok(_) => {}
    }
    let open = |name: &str| -> std::io::Result<std::fs::File> {
        let path = dir.join(name);
        if !path.symlink_metadata()?.is_file() {
            return Err(std::io::Error::other("expected a regular release file"));
        }
        std::fs::File::open(path)
    };
    let read = |name: &str, limit: u64| -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        open(name)?.take(limit + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let bytes = read("manifest.json", MAX_MANIFEST).map_err(|e| e.to_string())?;
    let sig = read("manifest.json.minisig", MAX_SIGNATURE).map_err(|e| e.to_string())?;
    let manifest = Manifest::verify(&bytes[..], &sig[..], keys, version, arch).map_err(|e| e.to_string())?;
    manifest.verify_files(open).map_err(|e| e.to_string())?;
    Ok(Some(ReleaseFile {
        version: version.into(),
        arch: arch.into(),
        blake3: manifest.id().to_string(),
        minisig: String::from_utf8(sig).map_err(|e| e.to_string())?,
        size: bytes.len() as u64,
        manifest,
    }))
}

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
        for (_, size, id) in f.blobs() {
            crate::blobs::register(tx, id, crate::blobs::kind::RELEASE, size, now)?;
        }
    }
    let [edge, helper, updater] = f.manifest.entries().map(|(_, _, id)| id);
    tx.execute(
        "INSERT INTO edge_releases(version, arch, blob, minisig, added_at, edge_blob, helper_blob, updater_blob)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(version, arch) DO UPDATE SET blob = excluded.blob, minisig = excluded.minisig,
            edge_blob = excluded.edge_blob, helper_blob = excluded.helper_blob, updater_blob = excluded.updater_blob,
            added_at = CASE WHEN blob = excluded.blob THEN added_at ELSE excluded.added_at END",
        params![f.version, f.arch, f.blake3, f.minisig, now, edge, helper, updater],
    )?;
    Ok(())
}

/// Resolve only the fixed files of a registered release, never an arbitrary blob id.
pub fn lookup(
    c: &rusqlite::Connection,
    version: &str,
    arch: &str,
    file: &str,
) -> rusqlite::Result<Option<(String, String)>> {
    let column = match file {
        "manifest.json" => 0,
        "manifest.json.minisig" => 1,
        "picket-edge" => 2,
        "picket-edge-helper" => 3,
        "picket-edge-update" => 4,
        _ => return Ok(None),
    };
    c.query_row(
        "SELECT blob, minisig, edge_blob, helper_blob, updater_blob, added_at FROM edge_releases WHERE version = ?1 AND arch = ?2",
        params![version, arch],
        |r| Ok((r.get(column)?, r.get(5)?)),
    ).optional()
}

fn register_guard_release(
    tx: &rusqlite::Transaction<'_>,
    f: &GuardReleaseFile,
    now: &str,
) -> anyhow::Result<()> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT blob FROM edge_guard_releases WHERE version = ?1 AND arch = ?2",
            params![f.version, f.arch],
            |r| r.get(0),
        )
        .optional()?;
    if existing.as_deref() != Some(f.blake3.as_str()) {
        for (_, size, id) in f.blobs() {
            crate::blobs::register(tx, id, crate::blobs::kind::RELEASE, size, now)?;
        }
    }
    tx.execute(
        "INSERT INTO edge_guard_releases(version, arch, blob, binary_blob, binary_size, minisig, added_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(version, arch) DO UPDATE SET blob = excluded.blob, binary_blob = excluded.binary_blob,
            binary_size = excluded.binary_size, minisig = excluded.minisig,
            added_at = CASE WHEN blob = excluded.blob THEN added_at ELSE excluded.added_at END",
        params![
            f.version,
            f.arch,
            f.blake3,
            f.manifest.blake3(),
            crate::util::sat_i64(f.manifest.size()),
            f.minisig,
            now
        ],
    )?;
    Ok(())
}

/// Resolve only the fixed files of a registered `picket-unifi-guard` release.
pub fn lookup_guard(
    c: &rusqlite::Connection,
    version: &str,
    arch: &str,
    file: &str,
) -> rusqlite::Result<Option<(String, String)>> {
    let column = match file {
        "manifest.json" => 0,
        "manifest.json.minisig" => 1,
        GUARD_BINARY => 2,
        _ => return Ok(None),
    };
    c.query_row(
        "SELECT blob, minisig, binary_blob, added_at FROM edge_guard_releases WHERE version = ?1 AND arch = ?2",
        params![version, arch],
        |r| Ok((r.get(column)?, r.get(3)?)),
    )
    .optional()
}
