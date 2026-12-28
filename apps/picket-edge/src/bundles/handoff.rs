//! Freeze the serving policy at the verified transfer, then reproduce it offline
//! before starting any DNS listener in the candidate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};

use anyhow::{Context, Result, ensure};
use picket_api::logs::BundleVersion;
use picket_bundle::head::{Head, Manifest};
use picket_bundle::matcher::Cold;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use super::{
    BundleManager, cold_files_of, hot_files,
    record::Record,
    store::{self, Tree},
};
use crate::edge::{ActiveState, Edge};
use crate::fsutil::read_nofollow_bounded;
use crate::state::{State, StateStore};

/// Reserved for an edge that runs no policy: a first enrolment, or one closed after crashes.
pub(crate) const EMPTY: [u8; 32] = [0; 32];

impl BundleManager {
    /// The updater has synced the binaries. Keep the activation lock until it
    /// closes the socket on failure or restarts this service.
    pub(crate) async fn handoff(&self, edge: &Arc<Edge>, mut stream: UnixStream) -> Result<()> {
        // A new config is stored right before it goes live, but that write can fail and
        // is tried again, and an assignment and its lease are stored one after the other. Drop the activation lock while waiting
        // so an in-flight pre-staged activation can finish and persist its pair.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let (guard, digest, listeners) = loop {
            let guard = Arc::clone(&self.lock).lock_owned().await;
            // Sampled before the check too: persisting can finish while `policy` reads
            // `state.json`, and the copy in memory then says there was nothing to wait for.
            let before = edge.state.get();
            let active = edge.active();
            let assigned = || edge.assignment.held().map(|h| h.lease.clone());
            let checked = assigned();
            let waiting = should_wait_for_disk(edge, &before);
            let source = Arc::clone(edge);
            let ssd = edge.storage.ssd.as_ref().filter(|_| edge.storage.ssd_readable());
            let paths: Vec<_> = ssd.iter().map(|s| s.root.as_path()).collect();
            let read = move |_: &crate::ssd_jobs::Turn| policy(&source, true);
            let res = edge.storage.read_in_use(&paths, read).await?;
            let (err, retry) = match res {
                // Activation wakes listener reconciliation asynchronously, so the binds can
                // trail the policy for a moment. The digest and the mask must both describe
                // the snapshot sampled above.
                Ok(digest) => match crate::dns::listeners::bound_mask(edge).await {
                    Some(mask) if Arc::ptr_eq(&active, &edge.active()) => {
                        // Set before the updater can accept: it restarts this service as soon as it has.
                        // From here on no other assignment is stored, unless one is right now or was since
                        // the policy was read. Nor may its lease have changed: the disk may still have the longer one.
                        self.handed_off.store(true, SeqCst);
                        if !edge.assignment.in_flight() && assigned() == checked {
                            break (guard, digest, mask);
                        }
                        self.handed_off.store(false, SeqCst);
                        (anyhow::anyhow!("the UniFi assignment is being replaced"), true)
                    }
                    _ => (
                        anyhow::anyhow!("listeners have not reconciled the active policy"),
                        true,
                    ),
                },
                Err(err) => {
                    let waiting = waiting || should_wait_for_disk(edge, &before);
                    (err, waiting)
                }
            };
            // Release the lock and the snapshot, so an activation waiting on either can finish.
            drop((guard, active));
            if !retry || tokio::time::Instant::now() >= deadline {
                return Err(err);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        // Checked against a stop under way, which stores its floor as stopped unless it sees this.
        if edge.assignment.is_stopping() {
            self.handed_off.store(false, SeqCst);
            anyhow::bail!("the edge is stopping");
        }
        let accepted = async {
            stream.write_all(&digest).await?;
            stream.write_u64_le(listeners).await?;
            anyhow::Ok(stream.read_u8().await? == u8::MAX)
        }
        .await;
        if !matches!(accepted, Ok(true)) {
            self.handed_off.store(false, SeqCst);
        }
        ensure!(accepted?, "updater refused offline handoff");
        tokio::spawn(async move {
            let _closed = stream.read_u8().await;
            drop(guard);
        });
        Ok(())
    }

    /// Whether the updater may have accepted a handoff from this run.
    pub(crate) fn handed_off(&self) -> bool {
        self.handed_off.load(SeqCst)
    }

    pub(crate) fn set_trial(&self, active: bool) {
        self.trial.store(active, Relaxed);
    }

    pub(crate) fn in_trial(&self) -> bool {
        self.trial.load(Relaxed)
    }
}

fn should_wait_for_disk(edge: &Edge, before: &State) -> bool {
    if edge.assignment.in_flight() {
        return true;
    }
    // A renewal does not take the activation lock. It can finish between samples,
    // leaving the restart check comparing the old lease on disk with the new live one.
    let state = edge.state.get();
    state.unifi_assignment != before.unifi_assignment
        || edge
            .active()
            .config_hash
            .as_ref()
            .is_some_and(|hash| state.configs.first().is_none_or(|c| c.hash != *hash))
}

/// Whether an edge without a running config is meant to have none: nothing is stored, or it is closed
/// because what is stored crashed it.
fn runs_nothing(edge: &Edge, state: &State, record: &Record) -> Result<()> {
    ensure!(
        edge.closed || (state.configs.is_empty() && record.configs.is_empty()),
        "stored policy has not loaded"
    );
    Ok(())
}

/// Check that a restart would run what runs now, even if a failed write left another config stored.
/// Leave payload validation to the trial.
fn check_restart(edge: &Edge, active: &ActiveState, state: &State) -> Result<()> {
    let disk = BundleManager::disk_record(&edge.storage);
    let Some(config) = &active.config_hash else {
        return runs_nothing(edge, state, &disk);
    };
    let (newest, cfg) = crate::convergence::load_stored(&edge.layout, state)
        .context("reading the stored configuration")?
        .filter(|(sc, _)| sc.hash == *config)
        .context("offline startup would not select the active configuration")?;
    let target = BundleManager::disk_config(&disk, &newest.hash, &cfg)
        .ok()
        .context("the stored configuration's filter references aren't recorded")?;
    if let Err(reason) = crate::gateway::loops::check(edge, &target.policy) {
        anyhow::bail!("offline startup would not run the active configuration: {reason}");
    }

    // A degraded boot retains the requested maps even when a bundle is absent
    // or serves the record's fallback head. In that case the fallback must
    // still be the one that boot used.
    let current = edge.bundles.lock_record();
    ensure!(
        target.bundles == current.bundles && target.verdict_sets == current.verdict_sets,
        "stored filter references differ from the active configuration"
    );
    for (name, set) in edge.bundles.sets.load().iter() {
        ensure!(
            target.verdict_sets.get(name).map(String::as_str) == Some(set.head.as_ref()),
            "stored verdict set for {name} differs from the serving head"
        );
    }
    for (name, wanted) in &target.bundles {
        let serving = active.bundles.bundles.get(name.as_str()).map(|b| b.head());
        if serving != Some(wanted.as_str()) {
            let saved = disk.heads.get(name).map(|h| h.active.as_str());
            ensure!(
                saved == current.heads.get(name).map(|h| h.active.as_str())
                    && serving.is_none_or(|head| Some(head) == saved),
                "stored fallback for bundle {name} changed"
            );
        }
    }
    if let Some(generation) = target.policy.unifi.generation() {
        // Deliberately require a usable live assignment AND matching usable disk pair before
        // starting an update: offline startup must be able to enforce the active UniFi config,
        // rather than rebooting into a failed-fetch / expired-lease state without a valid pair.
        let synced = edge.clock.synced();
        let now = crate::assignment::Now::read();
        let live = edge
            .assignment
            .usable_in(active, synced, now)
            .map_err(|why| anyhow::anyhow!("active UniFi assignment is not usable ({why})"))?;
        let stored = crate::assignment::Assignments::load(&edge.layout, state);
        let disk_held = stored
            .usable(Some(generation), Some(&newest.hash), synced, now)
            .map_err(|why| anyhow::anyhow!("stored UniFi assignment is not usable offline ({why})"))?;
        ensure!(
            disk_held.lease == live.lease,
            "stored UniFi assignment differs from the active assignment"
        );
    }
    Ok(())
}

/// Use full object IDs. The query log's short IDs are for display only.
/// Include what actually loaded, so a previously missing bundle does not
/// prevent an update and a newly missing one cannot pass.
pub(crate) fn policy(edge: &Edge, check_disk: bool) -> Result<[u8; 32]> {
    let active = edge.active();
    if check_disk {
        ensure!(
            active.bundles.bundles.is_empty() || edge.storage.bundles_root().is_some(),
            "active bundles are in memory only"
        );
        let state = StateStore::load(&edge.layout.state_json())?.get();
        check_restart(edge, &active, &state)?;
    }
    let Some(config) = &active.config_hash else {
        runs_nothing(edge, &edge.state.get(), &edge.bundles.record())?;
        return Ok(EMPTY);
    };
    ensure!(
        !edge.bundles.journal_pending() && !edge.bundles.has_pending_revert(),
        "policy activation is incomplete"
    );
    let mut heads = BTreeMap::new();
    for (name, bundle) in &active.bundles.bundles {
        ensure!(
            matches!(bundle.versions(), BundleVersion::Plain(_)),
            "bundle {name} is mid-transition"
        );
        let cold = matches!(bundle.cold(), Cold::Loaded(_));
        if check_disk {
            stored_bundle(edge, name, bundle.head(), cold)
                .with_context(|| format!("bundle {name} cannot restart offline"))?;
        }
        heads.insert(name.as_ref(), (bundle.head(), cold));
    }
    let sets = edge.bundles.sets.load();
    if check_disk && !sets.is_empty() {
        let root = store::verdicts_root(edge).context("verdict store unavailable")?;
        for (name, set) in sets.iter() {
            stored_set(&root, name, &set.head)?;
        }
    }
    let verdicts: BTreeMap<_, _> = sets.iter().map(|(name, set)| (name, set.head.as_ref())).collect();
    let assignment = active
        .config
        .as_ref()
        .and_then(|c| c.policy.unifi.generation())
        .and_then(|generation| {
            let held = edge.assignment.held_in(&active)?;
            (held.assignment.generation == generation
                && held.paired.grants_under(active.config_version.as_deref()))
            .then(|| held.lease.id.clone())
        });
    let bytes = serde_json::to_vec(&(config, heads, verdicts, assignment.as_deref()))?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn stored(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
}

fn stored_set(root: &Path, name: &str, id: &str) -> Result<()> {
    use rustix::fs::{Mode, OFlags, open};
    use std::io::Read;

    let bytes = read_nofollow_bounded(&store::head_path(root, name, id), store::MAX_HEAD)?;
    ensure!(picket_api::ids::object_id(&bytes) == id, "wrong verdict head");
    let head = picket_bundle::verdict::VerdictHead::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure!(head.provider == name, "wrong verdict provider");
    let files = [&head.manifest.base_pages, &head.manifest.base_idx]
        .into_iter()
        .map(|f| (&f.blake3, f.size))
        .chain(head.deltas.iter().map(|d| (&d.blake3, d.size)));
    // A regular file can still be inaccessible. Probe it on the opened
    // descriptor without hashing large page files during the handoff.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    for (blob, size) in files {
        let path = store::blob_path(root, Tree::Verdicts, name, blob);
        let mut file = std::fs::File::from(
            open(&path, flags, Mode::empty()).with_context(|| format!("opening verdict file {blob}"))?,
        );
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() == size,
            "invalid verdict file {blob}"
        );
        if size > 0 {
            file.read_exact(&mut [0])?;
        }
    }
    Ok(())
}

fn stored_bundle(edge: &Edge, name: &str, id: &str, cold: bool) -> Result<()> {
    let roots = store::hot_read_roots(edge);
    let bytes = roots
        .iter()
        .find_map(|root| {
            read_nofollow_bounded(&store::head_path(root, name, id), store::MAX_HEAD)
                .ok()
                .filter(|b| picket_api::ids::object_id(b) == id)
        })
        .context("missing head")?;
    let head = Head::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    stored_files(edge, &head, name, &roots, Tree::Hot)?;
    if cold {
        let root = edge.storage.bundles_root().context("cold store unavailable")?;
        stored_files(edge, &head, name, &[root], Tree::Cold)?;
    }
    Ok(())
}

/// Preflight presence without copying or rehashing the payloads. Candidate
/// startup verifies their contents using the normal offline loader.
fn stored_files(edge: &Edge, head: &Head, name: &str, roots: &[PathBuf], tree: Tree) -> Result<()> {
    let path = |id: &str| {
        roots
            .iter()
            .map(|r| store::blob_path(r, tree, name, id))
            .find(|p| stored(p))
    };
    let manifest = |base: &str| {
        let bytes = read_nofollow_bounded(&path(base)?, store::MAX_MANIFEST).ok()?;
        Manifest::from_bytes(&bytes).ok()
    };
    let mut ids = Vec::new();
    if tree == Tree::Hot {
        hot_files(head, &mut ids, manifest);
    } else {
        cold_files_of(head, &mut ids, manifest);
    }
    for id in ids {
        // Overrides accelerate a future layered transition. A complete
        // head never needs them to serve its own policy.
        if head.overrides.as_ref().is_some_and(|o| o.blob == id) {
            continue;
        }
        ensure!(
            path(&id).is_some()
                || (tree == Tree::Hot
                    && head.segment(picket_bundle::head::RICH) == Some(&id)
                    && edge.bundles.rich_paths(roots, &id).any(|p| stored(&p))),
            "missing filter file {id}"
        );
    }
    Ok(())
}

/// Only the target of an unfinished switch enters a trial. The old process
/// started by rollback and ordinary boots keep normal degraded startup.
#[derive(Clone)]
pub(crate) struct Trial {
    result: PathBuf,
    id: String,
    policy: [u8; 32],
    pub(crate) bound_listeners: u64,
    version: String,
}

impl Trial {
    pub(crate) fn load(result: Option<&Path>) -> Result<Option<Self>> {
        let Some(result) = result else { return Ok(None) };
        let bin = result.parent().context("updater result directory")?;
        if !bin.join(picket_edge_update::snapshot::NAME).try_exists()? {
            return Ok(None);
        }
        let path = bin.join(picket_edge_update::release::HANDOFF);
        let handoff: picket_edge_update::release::Handoff =
            serde_json::from_slice(&read_nofollow_bounded(&path, 1024)?)?;
        let current = std::fs::read_link(bin.join(picket_edge_update::update::CURRENT))?;
        if current.file_name() != Some(handoff.version.as_ref()) {
            return Ok(None); // Already switched back to the previous release.
        }
        let trial = Self {
            result: result.to_owned(),
            id: handoff.result_id,
            policy: handoff.policy,
            bound_listeners: handoff.bound_listeners,
            version: handoff.version,
        };
        Ok((!trial.confirmed()?).then_some(trial))
    }

    /// Whether the release before this one was closed after crashes, so the trial is too. If that one
    /// started again after its handoff and ran what is stored, it says so no more: the trial then
    /// runs it as well, which isn't what was handed over, and is rolled back.
    pub(crate) fn closed(&self, state: &State) -> bool {
        self.policy == EMPTY && state.failed_starts.is_some()
    }

    pub(crate) fn load_state(&self, path: &Path) -> Result<crate::state::StateStore> {
        // Systemd may restart the same candidate within one updater run. A
        // previous process's report must not survive a failed offline load.
        if let Err(e) = std::fs::remove_file(path.with_file_name(picket_edge_update::update::READY_FILE))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e).context("clearing previous trial readiness");
        }
        let mut state = crate::state::StateStore::load(path)?;
        state.begin_trial(self.id.clone());
        Ok(state)
    }

    fn confirmed(&self) -> Result<bool> {
        Ok(crate::update::read_results(&self.result)?.into_iter().any(|r| {
            r.result_id == self.id
                && r.version == picket_api::release_version()
                && r.outcome == picket_api::session::Outcome::Ok
        }))
    }

    pub(crate) fn check(self, edge: &Edge) -> Result<Self> {
        ensure!(
            self.version == picket_api::release_version(),
            "wrong candidate version"
        );
        ensure!(
            policy(edge, false)? == self.policy,
            "offline filtering changed during update"
        );
        Ok(self)
    }

    pub(crate) async fn wait(&self, edge: &Edge) -> Result<()> {
        loop {
            let trial = self.clone();
            // semgrep-ok: reads state.json, on internal storage
            if tokio::task::spawn_blocking(move || trial.confirmed()).await?? {
                edge.state.confirm_trial_async(&edge.layout).await?;
                edge.bundles.set_trial(false);
                edge.controller.wake();
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::interfaces::{Interfaces, Table};
    use crate::service::{Options, Tuning, start};
    use picket_api::edge_config::{EdgeConfig, Listener, ListenerProto, Upstream, UpstreamProtocol};
    use std::net::IpAddr;

    async fn running(dir: &tempfile::TempDir, ifs: Arc<Interfaces>) -> crate::service::Running {
        let cfg_path = dir.path().join("edge.json");
        let data_dir = dir.path().join("data");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(&cfg_path, b"{}").unwrap();

        let tuning = Tuning {
            interfaces: Some(ifs),
            clock: Some(crate::clock::Clock::fixed(true)),
            ..Default::default()
        };
        start(
            Options {
                config: Some(cfg_path),
                data_dir: Some(data_dir),
                runtime_dir: run_dir,
            },
            tuning,
            |_| {},
        )
        .await
        .unwrap()
    }

    /// Publishes the running state with DNS listeners at `binds`, without waking reconciliation.
    fn publish_listeners(edge: &Edge, binds: &[&str]) {
        let mut pol = EdgeConfig::default();
        for (i, bind) in binds.iter().enumerate() {
            pol.listeners.push(Listener {
                id: format!("l{i}"),
                proto: ListenerProto::Dns,
                bind: (*bind).to_owned(),
                ..Default::default()
            });
        }
        let mut active = (*edge.active()).clone();
        active.dns = Some(Arc::new(
            crate::dns::runtime::DnsRuntime::build(Arc::new(pol)).unwrap(),
        ));
        edge.publish_active(Arc::new(active));
    }

    /// Plays the updater: reads the frozen policy and listener mask, then accepts them.
    async fn accept(peer: &mut UnixStream) -> ([u8; 32], u64) {
        let mut digest = [0; 32];
        peer.read_exact(&mut digest).await.unwrap();
        let mask = peer.read_u64_le().await.unwrap();
        peer.write_u8(u8::MAX).await.unwrap();
        (digest, mask)
    }

    #[tokio::test]
    async fn handoff_waits_for_listeners_to_reconcile_a_changed_list() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = tempfile::tempdir().unwrap();
        let r = running(&dir, Interfaces::simulated(Table::default())).await;
        let edge = &r.edge;

        // An empty configuration binds nothing: a zero mask is a valid result.
        let (ours, mut peer) = UnixStream::pair().unwrap();
        let (bundles, e) = (Arc::clone(&edge.bundles), Arc::clone(edge));
        let task = tokio::spawn(async move { bundles.handoff(&e, ours).await });
        assert_eq!(accept(&mut peer).await, (EMPTY, 0));
        task.await.unwrap().unwrap();
        drop(peer);

        // A stopping edge skips reconcile passes, leaving the status of the previous list.
        edge.stopping.store(true, SeqCst);
        publish_listeners(edge, &["127.0.0.1:0"]);
        assert_eq!(crate::dns::listeners::bound_mask(edge).await, None);

        let (ours, mut peer) = UnixStream::pair().unwrap();
        let (bundles, e) = (Arc::clone(&edge.bundles), Arc::clone(edge));
        let task = tokio::spawn(async move { bundles.handoff(&e, ours).await });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !task.is_finished(),
            "handoff must wait for reconciliation until its deadline"
        );
        edge.stopping.store(false, SeqCst);
        edge.dns.listeners.wake.notify_one();
        let sampled = tokio::time::timeout(std::time::Duration::from_secs(5), accept(&mut peer))
            .await
            .expect("handoff reports once the listeners reconcile");
        assert_eq!(sampled, (EMPTY, 1));
        task.await.unwrap().unwrap();
        assert_eq!(crate::dns::listeners::bound_mask(edge).await, Some(1));
        drop(peer);

        // A listener whose bind fails reconciles to a zero mask, which is valid too.
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = busy.local_addr().unwrap().to_string();
        publish_listeners(edge, &[at.as_str()]);
        let (ours, mut peer) = UnixStream::pair().unwrap();
        let (bundles, e) = (Arc::clone(&edge.bundles), Arc::clone(edge));
        let task = tokio::spawn(async move { bundles.handoff(&e, ours).await });
        edge.dns.listeners.wake.notify_one();
        let sampled = tokio::time::timeout(std::time::Duration::from_secs(5), accept(&mut peer))
            .await
            .expect("handoff reports once the failed bind reconciles");
        assert_eq!(sampled, (EMPTY, 0));
        task.await.unwrap().unwrap();
        drop((peer, busy));
        r.shutdown().await;
    }

    #[tokio::test]
    async fn handoff_fails_when_listeners_stay_unreconciled_until_the_deadline() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = tempfile::tempdir().unwrap();
        let r = running(&dir, Interfaces::simulated(Table::default())).await;
        let edge = &r.edge;

        edge.stopping.store(true, SeqCst);
        publish_listeners(edge, &["127.0.0.1:0"]);
        let (ours, _peer) = UnixStream::pair().unwrap();
        let started = tokio::time::Instant::now();
        let err = edge.bundles.handoff(edge, ours).await.unwrap_err();
        assert!(
            err.to_string().contains("listeners have not reconciled"),
            "{err:#}"
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(5));
        r.shutdown().await;
    }

    #[tokio::test]
    async fn handoff_retries_a_renewal_completed_during_the_restart_check() {
        use crate::assignment::{self, Now, Offer, Paired};
        use picket_api::unifi::AssignmentLease;

        let dir = tempfile::tempdir().unwrap();
        let layout = crate::paths::DataLayout::new(dir.path().join("data"));
        let root = assignment::dir(&layout);
        std::fs::create_dir_all(&root).unwrap();
        let bytes = br#"{"unifi":{"controller":{"generation":"g"}}}"#;
        let config = picket_api::ids::object_id(bytes);
        crate::convergence::store_config_file(&layout, &config, bytes).unwrap();
        let bytes = br#"{"generation":"g"}"#;
        let id = picket_api::ids::object_id(bytes);
        std::fs::write(root.join(format!("{id}.json")), bytes).unwrap();
        let now = Now::read();
        let mut lease = AssignmentLease {
            id,
            observed_at: now.wall - 60,
            expires_at: now.wall + 600,
            read_id: None,
        };
        StateStore::load(&layout.state_json())
            .unwrap()
            .update(|s| {
                crate::convergence::push_config(s, &config);
                s.unifi_assignment = Some(lease.clone());
                s.unifi_assignment_paired = Some(Paired::with(&config));
            })
            .unwrap();

        let r = running(&dir, Interfaces::simulated(Table::default())).await;
        let edge = &r.edge;
        let url = crate::local_config::CoreUrl::parse("https://127.0.0.1").unwrap();
        let client =
            crate::core_client::CoreClient::new(url, &edge.identity, &edge.identity.fingerprint).unwrap();

        let guard = edge.bundles.lock.lock().await;
        let before = edge.state.get();
        assert!(!should_wait_for_disk(edge, &before));
        let active = edge.active();
        let disk = StateStore::load(&layout.state_json()).unwrap().get();
        check_restart(edge, &active, &disk).unwrap();
        lease.observed_at += 60;
        lease.expires_at += 60;
        let offer = Offer {
            lease: &lease,
            config: &config,
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            assignment::converge(edge, &client, Some(offer), Some("g")),
        )
        .await
        .expect("a same-config renewal can finish while handoff holds the activation lock")
        .unwrap();

        let err = check_restart(edge, &active, &disk).unwrap_err();
        assert!(
            err.to_string().contains("stored UniFi assignment differs"),
            "{err:#}"
        );
        assert!(!edge.assignment.in_flight());
        assert!(should_wait_for_disk(edge, &before));
        assert!(!should_wait_for_disk(edge, &edge.state.get()));
        policy(edge, true).unwrap();
        drop(guard);
        r.shutdown().await;
    }

    #[tokio::test]
    async fn restart_candidate_selection_preserves_resolver_loop_reason() {
        let dir = tempfile::tempdir().unwrap();
        let ifs = Interfaces::simulated(Table::default());
        let r = running(&dir, Arc::clone(&ifs)).await;

        // Store and activate a config with wildcard listener 0.0.0.0:5399 + upstream 192.0.2.5:5399
        // while 192.0.2.5 is not a local address yet.
        let mut pol = EdgeConfig::default();
        pol.listeners.push(Listener {
            id: "wild".into(),
            proto: ListenerProto::Dns,
            bind: "0.0.0.0:5399".into(),
            ..Default::default()
        });
        pol.upstreams.insert(
            "peer".into(),
            Upstream {
                protocol: UpstreamProtocol::Udp,
                ip: "192.0.2.5".parse::<IpAddr>().unwrap(),
                port: 5399,
                ..Default::default()
            },
        );
        let bytes = serde_json::to_vec(&pol).unwrap();
        let hash = picket_api::ids::object_id(&bytes);
        crate::convergence::store_config_file(&r.edge.layout, &hash, &bytes).unwrap();
        r.edge
            .state
            .update({
                let hash = hash.clone();
                move |s| crate::convergence::push_config(s, &hash)
            })
            .unwrap();
        let desired = crate::desired::Desired {
            policy: Arc::new(pol),
            ..Default::default()
        };
        let mut active = (*r.edge.active()).clone();
        active.config_hash = Some(hash);
        active.config = Some(Arc::new(desired));
        r.edge.publish_active(Arc::new(active));

        // Now 192.0.2.5 becomes a local interface address, turning the active config into a loop.
        let mut tbl = Table::default();
        tbl.addrs.insert("192.0.2.5".parse().unwrap(), 2);
        ifs.set(tbl);

        let err = policy(&r.edge, true).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("resolver loop:") && msg.contains("\"peer\""),
            "expected preserved resolver-loop reason, got: {msg}"
        );
        r.shutdown().await;
    }

    /// A clean stop stores the lease clock floor as stopped, and the next start stores it as taken
    /// before serving. A run that handed off to an update doesn't mark it: the update's trial may
    /// run without storing anything.
    #[tokio::test]
    async fn a_clean_stop_marks_the_clock_floor_unless_handed_off() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let path = data.join("state.json");
        std::fs::write(&path, br#"{"unifi_clock_floor":{"at":1000,"stopped":true}}"#).unwrap();
        let floor = || {
            let store = StateStore::load(&path).unwrap();
            store.get().unifi_clock_floor.clone().unwrap()
        };

        let r = running(&dir, Interfaces::simulated(Table::default())).await;
        assert_eq!(r.edge.layout.state_json(), path);
        assert!(!floor().stopped);
        r.shutdown().await;
        let stopped = floor();
        // Taken without the allowance, and stored again as the edge stopped.
        let range = 1000..1000 + crate::assignment::FLOOR_EVERY;
        assert!(stopped.stopped && range.contains(&stopped.at), "{stopped:?}");

        let r = running(&dir, Interfaces::simulated(Table::default())).await;
        assert!(!floor().stopped);
        r.edge.bundles.handed_off.store(true, Relaxed);
        r.shutdown().await;
        assert!(!floor().stopped);
    }
}
