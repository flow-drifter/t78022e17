//! Automatic, requested and local updates share a single download slot.
//! Only a durable acknowledgement from the updater completes a handoff.
//! The edge verifies metadata before waking the service, then streams each
//! requested payload from core. A dropped connection backs off like an HTTP error.

use picket_release::{MAX_MANIFEST, MAX_SIGNATURE, Manifest};
use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use tokio::sync::Notify;

use picket_api::edge_api::keys;
use picket_api::edge_config::{InstallNow, ReleaseOffer};
use picket_api::update::{Pending, compare_versions, is_release_version};

use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts};
use crate::hooks::{HandOff, UpdateHandoff};
use std::sync::PoisonError;

const AUTO_FIRST: Duration = Duration::from_secs(600);
const AUTO_MAX: Duration = Duration::from_secs(6 * 3600);
/// First and largest delay before an offer whose download or check failed is tried again.
const FAIL_FIRST: Duration = Duration::from_secs(60);
const FAIL_MAX: Duration = Duration::from_secs(3600);
/// Maximum number of refused offers remembered by the running service.
const MAX_REFUSED: usize = 64;

/// An offer: (version, blake3).
type Key = (String, String);

#[derive(Default)]
struct HandoffState {
    /// Offers that failed manifest verification. Only a local install may retry them.
    refused: HashSet<Key>,
    /// Auto-update backoff after a handoff, per offer.
    auto: HashMap<Key, (Instant, Duration)>,
    /// Backoff after a failed download or check, per offer.
    failed: HashMap<Key, (Instant, Duration)>,
    /// The download running now: its offer and the token of the [`Reservation`] holding it.
    busy: Option<(Key, u64)>,
    /// The last token handed out.
    seq: u64,
}

impl HandoffState {
    /// Records a finished download: the handoff, a refusal or the failure backoff.
    fn record(&mut self, key: &Key, auto: bool, r: &std::result::Result<JobOutcome, JobError>) {
        match r {
            Ok(outcome) => {
                self.failed.remove(key);
                if matches!(outcome, JobOutcome::Done) && auto {
                    let delay = self
                        .auto
                        .get(key)
                        .map_or(AUTO_FIRST, |(_, d)| (*d * 2).min(AUTO_MAX));
                    self.auto.retain(|k, _| k == key);
                    self.auto.insert(key.clone(), (Instant::now() + delay, delay));
                }
            }
            Err(JobError::Refused(_)) => {
                if self.refused.len() >= MAX_REFUSED && !self.refused.contains(key) {
                    self.refused.clear();
                }
                self.refused.insert(key.clone());
            }
            Err(JobError::Retry(_)) => self.retry_later(key),
        }
    }

    /// Starts or doubles the failure backoff for `key` (one offer remembered).
    fn retry_later(&mut self, key: &Key) {
        let delay = self
            .failed
            .get(key)
            .map_or(FAIL_FIRST, |(_, d)| (*d * 2).min(FAIL_MAX));
        self.failed.retain(|k, _| k == key);
        self.failed.insert(key.clone(), (Instant::now() + delay, delay));
    }
}

fn lock_state(st: &Mutex<HandoffState>) -> std::sync::MutexGuard<'_, HandoffState> {
    st.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The one download slot (edge.md §14: one download at a time), taken in the same lock
/// acquisition that found it free and freed only by its holder (by token), so a job that ends
/// never frees a slot another job holds. Dropped without [`Reservation::finish`] (its task was
/// cancelled or panicked), it frees the slot and counts as a failed download, paced by the
/// backoff.
struct Reservation {
    st: Arc<Mutex<HandoffState>>,
    key: Key,
    token: u64,
    open: bool,
}

impl Reservation {
    fn free(&self, g: &mut HandoffState) {
        if g.busy.as_ref().is_some_and(|(_, t)| *t == self.token) {
            g.busy = None;
        }
    }

    /// Records the job's outcome and frees the slot.
    fn finish(mut self, auto: bool, r: &std::result::Result<JobOutcome, JobError>) {
        self.open = false;
        let mut g = lock_state(&self.st);
        self.free(&mut g);
        g.record(&self.key, auto, r);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        let mut g = lock_state(&self.st);
        self.free(&mut g);
        g.retry_later(&self.key);
        tracing::warn!(
            "the download of release {} ended before it finished; it is tried again after the backoff",
            self.key.0
        );
    }
}

/// Outcome of a non-failing [`Job::run`].
enum JobOutcome {
    /// The updater acknowledged the release durably.
    Done,
    /// Stopped before handing off (why).
    Later(&'static str),
}

/// Why a download failed.
enum JobError {
    /// Failed manifest verification before handoff. Suppress unattended retries.
    Refused(anyhow::Error),
    /// May pass later: tried again after the backoff.
    Retry(anyhow::Error),
}

impl JobError {
    fn into_inner(self) -> anyhow::Error {
        match self {
            JobError::Refused(e) | JobError::Retry(e) => e,
        }
    }
}

impl<E: Into<anyhow::Error>> From<E> for JobError {
    fn from(e: E) -> Self {
        JobError::Retry(e.into())
    }
}

/// One download, check and handoff, with everything it needs (it runs detached).
struct Job {
    key: Key,
    request_id: Option<String>,
    edge: Arc<Edge>,
    /// For the journal: what asked for it.
    what: String,
    downgrade_from: Option<String>,
    core: Arc<crate::core_client::CoreClient>,
    releases: PathBuf,
    bin: PathBuf,
    release_keys: Vec<String>,
    arch: &'static str,
}

impl Job {
    async fn metadata(&self, name: &str, limit: u64) -> Result<bytes::Bytes> {
        let key = keys::release(&self.key.0, self.arch, name);
        match self.core.get_object(&key, None, limit).await {
            Ok(crate::core_client::ObjectReply::Body { bytes, .. }) => Ok(bytes),
            Ok(_) => bail!("{key}: unexpected reply"),
            Err(e) => bail!("downloading {key}: {e}"),
        }
    }

    async fn run(&self, handoff: &Mutex<HandoffState>) -> std::result::Result<JobOutcome, JobError> {
        let before = self.edge.state.get();
        let (version, id) = &self.key;
        let bytes = self.metadata("manifest.json", MAX_MANIFEST).await?;
        if picket_api::ids::object_id(&bytes) != *id {
            return Err(JobError::Retry(anyhow!("manifest digest mismatch")));
        }
        let sig = self.metadata("manifest.json.minisig", MAX_SIGNATURE).await?;
        let manifest = Manifest::verify(&bytes[..], &sig[..], &self.release_keys, version, self.arch)
            .map_err(|e| JobError::Refused(e.into()))?;
        // A corrected signature clears the refusal even if staging fails before the receipt.
        lock_state(handoff).refused.remove(&self.key);
        let transfer_id = loop {
            let tid: u64 = rand::random();
            if tid != 0 {
                break tid;
            }
        };
        let pending = Pending {
            transfer_id,
            version: version.clone(),
            blake3: id.clone(),
            manifest: String::from_utf8(bytes.to_vec())?,
            minisig: String::from_utf8(sig.to_vec())?,
            request_id: self.request_id.clone(),
            downgrade_from: self.downgrade_from.clone(),
        };
        // Opening the directory and syncing the handoff can block on flash storage.
        let bin = self.bin.clone();
        let releases = self.releases.clone();
        let update_result = self.edge.update_result.clone();
        let state_store = Arc::clone(&self.edge.state);
        let version_check = version.clone();
        enum Prep {
            Ready(std::fs::File),
            Later(&'static str),
        }
        let dir = match tokio::task::spawn_blocking(move || -> Result<Prep> {
            let dir = std::fs::File::open(bin)?;
            fsutil::create_dir_all_mode(&releases, 0o750)?;
            let path = releases.join("pending.json");
            if path.try_exists()? {
                return Ok(Prep::Later("another handoff is pending"));
            }
            match crate::update::blocks_version(&state_store.get(), update_result.as_deref(), &version_check)
            {
                Ok(false) => {}
                Ok(true) => return Ok(Prep::Later("the offered release was rolled back from")),
                Err(e) => {
                    tracing::warn!("{}", crate::diag::cap_chain(&e));
                    return Ok(Prep::Later(crate::update::RESULT_UNREAD));
                }
            }
            fsutil::atomic_write(&path, &serde_json::to_vec(&pending)?, WriteOpts::mode(0o640))?;
            Ok(Prep::Ready(dir))
        })
        .await??
        {
            Prep::Ready(dir) => dir,
            Prep::Later(why) => return Ok(JobOutcome::Later(why)),
        };
        let socket = format!(
            "/proc/self/fd/{}/{}",
            dir.as_raw_fd(),
            picket_edge_update::release::SOCKET
        );
        tokio::time::timeout(Duration::from_secs(330), self.transfer(&socket, &manifest))
            .await
            .context("updater timed out")??;
        tracing::info!("release {version} verified and durable");
        if let Some(id) = self.request_id.clone() {
            // Commit the receipt while we own the transfer slot. If a result
            // for this transfer or a different request settled first, leave
            // state to result import.
            self.edge
                .state
                .update_async(move |s| {
                    if !s.has_seen_transfer(transfer_id)
                        && s.applied.install_now == before.applied.install_now
                        && !s.installs_seen.contains(&id)
                    {
                        s.set_install_transfer(id, transfer_id);
                    }
                })
                .await?;
        }
        Ok(JobOutcome::Done)
    }

    async fn transfer(&self, socket: &str, manifest: &Manifest) -> Result<()> {
        let mut stream = loop {
            match UnixStream::connect(socket).await {
                Ok(stream) => break stream,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::PermissionDenied
                    ) && tokio::fs::try_exists(self.releases.join("pending.json")).await? =>
                {
                    tokio::time::sleep(Duration::from_millis(100)).await
                }
                Err(e) => return Err(e.into()),
            }
        };
        let mut id = [0; 32];
        stream.read_exact(&mut id).await?;
        anyhow::ensure!(&id == manifest.id().as_bytes(), "unexpected updater manifest");
        let entries = manifest.entries();
        let mut next = 0;
        loop {
            let index = stream.read_u8().await?;
            if index == u8::MAX {
                return self.edge.bundles.handoff(&self.edge, stream).await;
            }
            let i = usize::from(index);
            anyhow::ensure!((next..entries.len()).contains(&i), "invalid updater request");
            next = i + 1;
            let (name, size, hash) = entries[i];
            let key = keys::release(&self.key.0, self.arch, name);
            self.core
                .stream_executable(&key, hash, size, &mut stream)
                .await
                .map_err(|e| anyhow!("{key}: {e}"))?;
            // Confirm EOF before the updater accepts even a valid signed prefix.
            stream.write_u8(index).await?;
        }
    }
}

/// What to do about an offer now.
enum Next {
    /// Nothing now (why); ask again later.
    Later(&'static str),
    /// Download it, holding the slot.
    Go(Box<Job>, Reservation),
}

/// The real handoff.
#[derive(Default)]
pub struct ReleaseHandoff {
    st: Arc<Mutex<HandoffState>>,
    /// Wakes convergence when a background download ends.
    wake: Option<Arc<Notify>>,
    bin: Option<PathBuf>,
}

impl ReleaseHandoff {
    /// A handoff that wakes convergence (`wake`) when a background download ends.
    pub fn with_wake(wake: Arc<Notify>, bin: Option<PathBuf>) -> Self {
        Self {
            wake: Some(wake),
            bin,
            ..Self::default()
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HandoffState> {
        lock_state(&self.st)
    }

    /// Reserve the download slot under the lock that found it free. A local
    /// `picket-edge update --install` can retry immediately because core can
    /// replace a detached signature without changing the manifest digest.
    fn next(
        &self,
        edge: &Arc<Edge>,
        request_id: Option<&str>,
        offer: &ReleaseOffer,
        explicit: bool,
    ) -> Result<Next> {
        if !edge.local.updates_enabled {
            return Ok(Next::Later("updates_enabled is false in edge.json"));
        }
        if !is_release_version(&offer.version) || !picket_api::ids::is_object_id(&offer.blake3) {
            bail!("the offered release isn't valid");
        }
        let key = (offer.version.clone(), offer.blake3.clone());
        let releases = edge.layout.releases_dir();
        let pending_path = releases.join("pending.json");
        // Everything below runs under the lock, the pending-file check included, so no other caller can start a download in between.
        let mut g = self.lock();
        if g.busy.is_some() {
            return Ok(Next::Later("a download is in progress"));
        }
        if !explicit && g.refused.contains(&key) {
            return Ok(Next::Later("the offered release failed its signature check"));
        }
        if !explicit && g.failed.get(&key).is_some_and(|(at, _)| Instant::now() < *at) {
            return Ok(Next::Later("backing off after a failed download"));
        }
        if pending_path.try_exists()? {
            return Ok(Next::Later("another handoff is pending"));
        }
        // The caller chose this from an earlier state. A transfer writes its receipt, and the wait
        // after an automatic update, before or as it frees the slot.
        let state = edge.state.get();
        if request_id.is_some_and(|id| {
            state.applied.install_now.as_deref() == Some(id) || state.installs_seen.iter().any(|s| s == id)
        }) {
            return Ok(Next::Later("this request was answered already"));
        }
        let auto = request_id.is_none() && !explicit;
        if auto && g.auto.get(&key).is_some_and(|(at, _)| Instant::now() < *at) {
            return Ok(Next::Later("waiting after an automatic update"));
        }
        match crate::update::blocks_version(&state, edge.update_result.as_deref(), &offer.version) {
            Ok(false) => {}
            Ok(true) => return Ok(Next::Later("the offered release was rolled back from")),
            Err(e) => {
                tracing::warn!("{}", crate::diag::cap_chain(&e));
                return Ok(Next::Later(crate::update::RESULT_UNREAD));
            }
        }
        let Some(bin) = self.bin.clone() else {
            return Ok(Next::Later("no installation directory"));
        };
        let Some(core) = edge.core.load_full() else {
            return Ok(Next::Later("no core session"));
        };
        g.seq += 1;
        let token = g.seq;
        g.busy = Some((key.clone(), token));
        drop(g);
        let what = match (request_id, explicit) {
            (Some(id), _) => format!("install_now {id}"),
            (None, true) => format!("picket-edge update of {}", offer.version),
            (None, false) => format!("auto-update to {}", offer.version),
        };
        let slot = Reservation {
            st: Arc::clone(&self.st),
            key: key.clone(),
            token,
            open: true,
        };
        Ok(Next::Go(
            Box::new(Job {
                key,
                request_id: request_id.map(str::to_owned),
                edge: Arc::clone(edge),
                what,
                downgrade_from: offer
                    .install_now
                    .as_ref()
                    .filter(|request| {
                        Some(request.id.as_str()) == request_id
                            && crate::update::is_downgrade_from(request, picket_api::release_version())
                    })
                    .and_then(|request| request.downgrade_from.clone()),
                core,
                releases,
                bin,
                release_keys: edge.local.release_keys.clone(),
                arch: crate::sysinfo::arch(),
            }),
            slot,
        ))
    }

    /// Run independently so an admin command timeout cannot cancel a transfer.
    /// Wake convergence once the download slot is free.
    fn spawn(
        &self,
        job: Box<Job>,
        slot: Reservation,
        auto: bool,
    ) -> tokio::task::JoinHandle<std::result::Result<JobOutcome, JobError>> {
        let wake = self.wake.clone();
        tokio::spawn(async move {
            let r = job.run(&slot.st).await;
            if let Err(JobError::Refused(e) | JobError::Retry(e)) = &r {
                tracing::warn!("{}: {}", job.what, crate::diag::cap_chain(e));
            }
            slot.finish(auto, &r);
            if let Some(w) = wake {
                w.notify_one();
            }
            r
        })
    }

    /// A local install waits up to three quarters of the admin command's budget
    /// for durable acknowledgement. A longer transfer continues in the background
    /// and returns [`HandOff::Downloading`]. If the transfer cannot start, the
    /// command returns [`HandOff::Later`] with the reason.
    pub async fn hand_off_release(&self, edge: &Arc<Edge>, offer: &ReleaseOffer) -> Result<HandOff> {
        let (job, slot) = match self.next(edge, None, offer, true)? {
            Next::Later(why) => return Ok(HandOff::Later(why)),
            Next::Go(j, s) => (j, s),
        };
        let task = self.spawn(job, slot, false);
        let budget = edge.admin.timeout();
        match tokio::time::timeout(budget - budget / 4, task).await {
            Ok(Ok(Ok(JobOutcome::Done))) => Ok(HandOff::Done),
            Ok(Ok(Ok(JobOutcome::Later(why)))) => Ok(HandOff::Later(why)),
            Ok(Ok(Err(e))) => Err(e.into_inner()),
            Ok(Err(e)) => Err(anyhow!("the download task ended: {e}")),
            Err(_) => Ok(HandOff::Downloading),
        }
    }

    /// Start the download in the background so convergence can continue.
    fn start(&self, edge: &Arc<Edge>, request_id: Option<&str>, offer: &ReleaseOffer) -> Result<()> {
        if let Next::Go(job, slot) = self.next(edge, request_id, offer, false)? {
            drop(self.spawn(job, slot, request_id.is_none()));
        }
        Ok(())
    }
}

/// Whether `auto_update` installs `offer` now (edge.md §14 When): only ever a newer release.
/// An older one is installed on an operator's request alone (an `install_now` that names the
/// release this edge runs as the one to downgrade from), whatever else the offer says: a core
/// rolled back to recover core must not reinstall an edge that serves DNS normally (#184).
pub fn auto_due(edge: &Edge, offer: &ReleaseOffer, rollback_from: Option<&str>) -> bool {
    auto_due_for(
        offer,
        edge.local.updates_enabled,
        rollback_from,
        picket_api::release_version(),
    )
}

/// [`auto_due`] for an edge running `running`.
pub fn auto_due_for(
    offer: &ReleaseOffer,
    updates_enabled: bool,
    rollback_from: Option<&str>,
    running: &str,
) -> bool {
    offer.auto_update
        && updates_enabled
        && is_release_version(&offer.version)
        && rollback_from != Some(offer.version.as_str())
        && compare_versions(&offer.version, running) == Some(std::cmp::Ordering::Greater)
}

#[async_trait]
impl UpdateHandoff for ReleaseHandoff {
    async fn hand_off(&self, edge: &Arc<Edge>, req: &InstallNow, offer: &ReleaseOffer) -> Result<()> {
        self.start(edge, Some(&req.id), offer)
    }

    async fn auto_update(&self, edge: &Arc<Edge>, offer: &ReleaseOffer) -> Result<()> {
        self.start(edge, None, offer)
    }

    async fn hand_off_now(&self, edge: &Arc<Edge>, offer: &ReleaseOffer) -> Result<HandOff> {
        self.hand_off_release(edge, offer).await
    }
}

/// `picket-edge update`: what is offered, and with `install`, hand it over now.
pub async fn update_command(edge: &Arc<Edge>, install: bool) -> Result<serde_json::Value> {
    let offer = edge.convergence.load().release.clone();
    let mut v = serde_json::json!({
        "running": picket_api::release_version(),
        "offered": offer.as_ref().map(|o| o.version.clone()),
        "updates_enabled": edge.local.updates_enabled,
        "pending": edge.layout.releases_dir().join("pending.json").try_exists()?,
    });
    let Some(offer) = offer else {
        v["installable"] = false.into();
        v["reason"] = "core offers no release".into();
        return Ok(v);
    };
    let blocked = crate::update::blocks_version_async(edge, &offer.version).await;
    let reason = if !edge.local.updates_enabled {
        Some("updates_enabled is false in edge.json")
    } else if offer.version == picket_api::release_version() {
        Some("already running the offered release")
    } else if blocked.is_err() {
        Some(crate::update::RESULT_UNREAD)
    } else if matches!(blocked, Ok(true)) {
        Some(
            "the offered release failed here and was rolled back; it is not tried again until core offers \
             another one (to install it anyway, run that release's `picket-edge-update install` by hand)",
        )
    } else if compare_versions(&offer.version, picket_api::release_version())
        != Some(std::cmp::Ordering::Greater)
    {
        // The command installs what core offers, and never an older release: a downgrade is
        // asked for in core, which sends it as a request naming the release this edge runs.
        Some("the offered release is older (a downgrade is requested in core)")
    } else {
        None
    };
    v["installable"] = reason.is_none().into();
    if let Some(r) = reason {
        v["reason"] = r.into();
    }
    if install && reason.is_none() {
        let h = edge.hooks.handoff();
        match h.hand_off_now(edge, &offer).await? {
            HandOff::Done => v["handed_off"] = true.into(),
            HandOff::Downloading => {
                v["handed_off"] = false.into();
                v["downloading"] = true.into();
                v["reason"] = "started, still downloading: the release is handed over when the download \
                               ends"
                    .into();
            }
            HandOff::Later(why) => {
                v["handed_off"] = false.into();
                v["reason"] = why.into();
            }
        }
    }
    Ok(v)
}

/// The path of the pending handoff file.
pub fn pending_path(edge: &Edge) -> PathBuf {
    edge.layout.releases_dir().join("pending.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `auto_update` installs a newer release and nothing else: never an older one, even
    /// beside an operator's downgrade request (which convergence acts on by itself, #184), never
    /// the release last rolled back from, nothing while updates are disabled or the offer isn't
    /// a release version.
    #[test]
    fn auto_update_only_ever_installs_a_newer_release() {
        let offer = |version: &str, downgrade: bool| ReleaseOffer {
            auto_update: true,
            version: version.into(),
            blake3: "b".repeat(64),
            install_now: downgrade.then(|| picket_api::edge_config::InstallNow {
                id: "0123456789abcdef".into(),
                version: version.into(),
                blake3: "b".repeat(64),
                downgrade_from: Some("1.4.0".into()),
            }),
        };
        assert!(auto_due_for(&offer("1.5.0", false), true, None, "1.4.0"));
        assert!(!auto_due_for(&offer("1.4.0", false), true, None, "1.4.0"));
        for downgrade in [false, true] {
            assert!(
                !auto_due_for(&offer("1.3.0", downgrade), true, None, "1.4.0"),
                "an older release, downgrade request {downgrade}"
            );
        }
        assert!(!auto_due_for(&offer("1.5.0", false), false, None, "1.4.0"));
        assert!(!auto_due_for(
            &offer("1.5.0", false),
            true,
            Some("1.5.0"),
            "1.4.0"
        ));
        assert!(!auto_due_for(&offer("1.5", false), true, None, "1.4.0"));
        let build = offer("1.0.2-build.4", false);
        assert!(auto_due_for(&build, true, None, "1.0.2-build.3"));
        assert!(!auto_due_for(&build, true, None, "1.0.2-build.10"));
        assert!(!auto_due_for(&build, true, None, "1.0.2"));
        let mut off = offer("1.5.0", false);
        off.auto_update = false;
        assert!(!auto_due_for(&off, true, None, "1.4.0"));
    }

    fn key() -> Key {
        ("9.9.9".to_owned(), "b".repeat(64))
    }

    #[test]
    fn repeating_a_refusal_keeps_other_offers_blocked() {
        let mut state = HandoffState::default();
        let refused = Err(JobError::Refused(anyhow!("invalid signature")));
        for i in 0..MAX_REFUSED {
            state.record(&("9.9.9".into(), format!("{i:064x}")), false, &refused);
        }
        let before = state.refused.clone();
        state.record(&("9.9.9".into(), format!("{:064x}", 0)), false, &refused);
        assert_eq!(state.refused, before);
    }

    fn reserve(st: &Arc<Mutex<HandoffState>>, key: &Key) -> Reservation {
        let mut g = lock_state(st);
        g.seq += 1;
        g.busy = Some((key.clone(), g.seq));
        Reservation {
            st: Arc::clone(st),
            key: key.clone(),
            token: g.seq,
            open: true,
        }
    }

    /// A caller decided to hand a release over while the transfer before was just ending. By the time it
    /// has the slot, that transfer's receipt or its wait counts: the same release isn't handed over
    /// twice.
    #[tokio::test]
    async fn a_transfer_that_ended_meanwhile_is_not_started_again() {
        const DONE: &str = "1111111111111111";
        const EARLIER: &str = "2222222222222222";
        const NEW: &str = "3333333333333333";
        let (_dir, edge, _bypass, _rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
            &Default::default(),
            Default::default(),
        );
        let url = crate::local_config::CoreUrl::parse("https://192.0.2.1:8443").unwrap();
        let client =
            crate::core_client::CoreClient::new(url, &edge.identity, &edge.identity.fingerprint).unwrap();
        edge.core.store(Some(Arc::new(client)));
        let handoff = ReleaseHandoff::with_wake(Arc::default(), Some(edge.layout.releases_dir()));
        let offer = ReleaseOffer {
            auto_update: true,
            version: key().0,
            blake3: key().1,
            install_now: None,
        };
        // Whether it takes the slot, which it then gives back.
        let starts = |id: Option<&str>| match handoff.next(&edge, id, &offer, false).unwrap() {
            Next::Go(_, slot) => {
                slot.finish(false, &Ok(JobOutcome::Later("")));
                true
            }
            Next::Later(_) => false,
        };
        assert!(starts(Some(DONE)) && starts(None));

        edge.state
            .update(|s| {
                s.set_install(EARLIER.into());
                s.set_install_transfer(DONE.into(), 7);
            })
            .unwrap();
        assert!(!starts(Some(DONE)), "answered last");
        assert!(!starts(Some(EARLIER)), "answered before");
        assert!(starts(Some(NEW)));

        reserve(&handoff.st, &key()).finish(true, &Ok(JobOutcome::Done));
        assert!(!starts(None), "an automatic update waits after a handoff");
        assert!(starts(Some(NEW)), "a request doesn't");
    }

    /// A job whose task ends without an outcome (cancelled, panicked) frees the slot and backs
    /// off like a failed download, rather than blocking every later handoff (edge.md §14).
    #[test]
    fn a_dropped_reservation_frees_the_slot_and_backs_off() {
        let st = Arc::new(Mutex::new(HandoffState::default()));
        drop(reserve(&st, &key()));
        let g = lock_state(&st);
        assert!(g.busy.is_none());
        assert!(g.failed.contains_key(&key()), "paced like a failed download");
    }

    /// Only the holder frees the slot: a job that ends never frees one another job holds.
    #[test]
    fn only_the_holder_frees_the_slot() {
        let st = Arc::new(Mutex::new(HandoffState::default()));
        let first = reserve(&st, &key());
        let second = reserve(&st, &key());
        first.finish(false, &Ok(JobOutcome::Done));
        assert_eq!(lock_state(&st).busy, Some((key(), second.token)));
        second.finish(false, &Ok(JobOutcome::Done));
        let g = lock_state(&st);
        assert!(g.busy.is_none());
        assert!(g.failed.is_empty(), "finished jobs don't back off");
    }
}
