//! `state.json` (edge.md §2): the stored configs' ids, newest first; the stored secrets
//! envelopes, the one in use first (decision record 0131); `ready_version`; starts
//! since the last core session; the release last rolled back from and the latest update outcome
//! with its `result_id` (§14); the request ids last applied (§13); the firmware string last run
//! on and the last self-check result (edge-unifi.md §1); the activation attempt under way and the
//! attempts and kills for memory the edge didn't live through (#56, [`crate::oom`]).
//!
//! Readers take a lock-free snapshot ([`StateStore::get`]); writers serialise through
//! [`StateStore::update`]. A trial keeps changes in memory until the updater confirms it.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::task::TaskTracker;

use picket_api::session::{Applied, UpdateOutcome, condition_kind};
use picket_api::time::Timestamp;

use crate::conditions::Conditions;
use crate::fsutil::{self, WriteOpts};
use crate::paths::DataLayout;
use std::sync::PoisonError;

/// Largest `state.json` we read.
const MAX_STATE: u64 = 1 << 20;
/// How many configs `config/` keeps: the newest. Nothing runs an older one, and core has the one it
/// goes back to.
pub const KEEP_CONFIGS: usize = 1;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// `config/<id>.json` files, newest first, at most [`KEEP_CONFIGS`].
    pub configs: Vec<StoredConfig>,
    /// `secrets/<id>.json` envelopes with values in use, newest first: core's, and older ones
    /// whose values only the running config names (decision record 0131).
    pub secrets: Vec<crate::secrets::StoredEnvelope>,
    /// The running version once a listener binds or an update trial is ready.
    pub ready_version: Option<String>,
    /// Starts since the last core session (api.md §3 `starts`).
    pub starts: u32,
    /// The release last rolled back from (edge.md §14): not installed again until core offers
    /// a different one.
    pub rollback_from: Option<String>,
    /// The latest terminal update outcome (api.md §3 `update`).
    pub update: Option<UpdateOutcome>,
    /// The request ids last applied (api.md §3 `applied`).
    pub applied: Applied,
    /// Other completed `install_now` ids, most recently recorded first, at most
    /// [`KEEP_INSTALL_IDS`]. Core may offer them again after a restore (#184).
    pub installs_seen: Vec<String>,
    /// Updater `result_id`s already imported that are still present in `bin/update-result.json`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub results_seen: Vec<String>,
    /// Local `transfer_id`s whose updater result has already been imported, newest first, at most
    /// [`KEEP_TRANSFER_IDS`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub transfers_seen: Vec<u64>,
    /// The `transfer_id` that earned the current `applied.install_now` acknowledgement, when it
    /// came from a local transfer handoff rather than `AppliedNothing` or a terminal result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_transfer_id: Option<u64>,
    pub firmware: FirmwareState,
    /// The activation attempt under way (#56, [`crate::oom`]): one found at start ended with the
    /// process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<crate::oom::AttemptMark>,
    /// The config and list versions core named last, whether they went live or not (`lists_key` in
    /// `convergence.rs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wanted: Option<String>,
    /// Attempts on one set of targets the edge didn't live through (#56).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub killed: Option<crate::oom::KilledAttempts>,
    /// The start from disk under way ([`crate::starts`]), until a config goes live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<crate::starts::StartMark>,
    /// Starts from disk the edge didn't live through ([`crate::starts`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_starts: Option<crate::starts::FailedStarts>,
    /// The last kill for memory the edge found (#56).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_kill: Option<crate::oom::OomKill>,
    /// The lease of the UniFi assignment stored in `assignments/` (#729,
    /// [`crate::assignment`]): a start without core applies it until the lease ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unifi_assignment: Option<picket_api::unifi::AssignmentLease>,
    /// The configs that lease may grant under ([`crate::assignment::Paired`]): none, and it
    /// grants under none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unifi_assignment_paired: Option<crate::assignment::Paired>,
    /// The latest synchronised time a UniFi assignment lease was judged at, with the boot clock
    /// then ([`crate::assignment::Assignments::usable`]): no lease grants again at or past its
    /// end by this, whatever the clock says after a restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unifi_clock_floor: Option<crate::assignment::ClockFloor>,
    /// Controller writes whose request went out without a result recorded yet (#729,
    /// [`crate::controller`]): found at start, they are reported `interrupted`, never resent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unifi_writes_started: Vec<String>,
    /// Per site, the end of the controller history core acknowledged, under one controller
    /// generation (#729, [`crate::controller::topology`]): the next history read resumes there,
    /// overlapping a little. Another generation starts afresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unifi_topology_cursor: Option<TopologyCursor>,
    /// The ids Picket keeps for the site and networks that UniFi gave new ones
    /// ([`crate::controller::ids`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unifi_ids: Option<crate::controller::ids::Memory>,
    /// The port-53 NAT rules Picket created that core hasn't acknowledged yet (#729,
    /// [`crate::controller::nat`]), by marker: a create's marker is written here before the
    /// create goes out.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub unifi_nat: std::collections::BTreeMap<String, picket_api::unifi_nat::NatRule>,
    /// Unacknowledged NAT redirect gap / repair incidents, keyed by intent key, persisted across
    /// restarts and disconnections until Core acknowledges them via `AckNatRepairs`.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub unifi_nat_repairs: std::collections::BTreeMap<String, picket_api::unifi_nat::NatRepair>,
    /// Redirect targets whose plain DNS listeners must stay open until the helper confirms every
    /// managed redirect moved off them (restored on restart so handover survives a crash).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_held_targets: Vec<SocketAddr>,
    /// Plain DNS listeners held for `dns_held_targets`, restored on restart if still needed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_retained: Vec<RetainedDns>,
    /// Fields this release doesn't know, kept as they were: an edge rolled back to N−1 and
    /// forward again keeps what N wrote (README §2 Compatibility).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// A plain DNS listener kept bound across a port move until UniFi redirects leave it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedDns {
    pub id: String,
    pub bind: String,
    pub local: SocketAddr,
}

/// Only overlap a completed read. A limited read may cover less than the
/// overlap, in which case rewinding it would keep reading the same events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryCursor {
    pub through_ms: i64,
    pub caught_up: bool,
    /// Where a read that stopped short of `through_ms` got to, inside the overlap of a completed
    /// read: the next one goes on from here rather than reading that part again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_ms: Option<i64>,
}

/// The ends of the controller history core acknowledged (Unix ms) by site, under the controller
/// generation they were read under.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyCursor {
    pub generation: String,
    pub sites: std::collections::BTreeMap<String, HistoryCursor>,
}

impl HistoryCursor {
    /// Whether it was read while the clock was ahead: it ends later than `now_ms`, by more than
    /// the next read overlaps it.
    pub fn ahead(&self, now_ms: i64) -> bool {
        self.through_ms.saturating_sub(now_ms) > picket_api::unifi::TOPOLOGY_OVERLAP_MS
    }
}

impl TopologyCursor {
    /// `site`'s cursor under `generation`; none under another generation.
    pub fn get(c: Option<&Self>, generation: &str, site: &str) -> Option<HistoryCursor> {
        c.filter(|c| c.generation == generation)
            .and_then(|c| c.sites.get(site).copied())
    }

    /// Forgets each cursor [ahead](HistoryCursor::ahead) of the synchronised clock, `now_ms`:
    /// it doesn't say what was read, and no later read would replace it. Whether there was one.
    pub fn forget_ahead(c: &mut Option<Self>, now_ms: i64) -> bool {
        let Some(c) = c else { return false };
        let had = c.sites.len();
        c.sites.retain(|_, v| !v.ahead(now_ms));
        c.sites.len() < had
    }

    /// Moves `site`'s cursor under `generation` to `to` (never back: one short of its end is
    /// where the next read resumes); a cursor of another generation is dropped first.
    pub fn advance(c: &mut Option<Self>, generation: &str, site: &str, to: HistoryCursor) {
        let cur = match c {
            Some(c) if c.generation == generation => c,
            _ => c.insert(Self {
                generation: generation.to_owned(),
                sites: std::collections::BTreeMap::new(),
            }),
        };
        let v = cur.sites.entry(site.to_owned()).or_insert(to);
        if to.through_ms >= v.through_ms {
            *v = to;
        } else if v.resume_ms.is_none_or(|r| r < to.through_ms) {
            v.resume_ms = Some(to.through_ms);
        }
    }
}

/// How many earlier `install_now` ids `state.json` remembers.
pub const KEEP_INSTALL_IDS: usize = 8;
/// How many recent local `transfer_id`s `state.json` remembers so an in-flight handoff does
/// not overwrite state after its own result was already imported.
pub const KEEP_TRANSFER_IDS: usize = 32;

impl State {
    /// Records `applied` as the request ids last applied; an `install_now` id it replaces is
    /// remembered in `installs_seen`.
    pub fn set_applied(&mut self, applied: Applied) {
        if applied.install_now != self.applied.install_now {
            if let Some(old) = self.applied.install_now.take() {
                self.installs_seen
                    .retain(|i| *i != old && Some(i) != applied.install_now.as_ref());
                self.remember_install(old);
            }
            self.install_transfer_id = None;
        }
        self.applied = applied;
    }

    /// Records `id` as the `install_now` request last applied ([`Self::set_applied`]).
    pub fn set_install(&mut self, id: String) {
        let mut applied = self.applied.clone();
        applied.install_now = Some(id);
        self.set_applied(applied);
        self.install_transfer_id = None;
    }

    /// Records `id` as acknowledged by a durable local transfer handoff (`transfer_id`).
    pub(crate) fn set_install_transfer(&mut self, id: String, transfer_id: u64) {
        self.set_install(id);
        self.install_transfer_id = Some(transfer_id);
    }

    fn remember_install(&mut self, id: String) {
        self.installs_seen.insert(0, id);
        self.installs_seen.truncate(KEEP_INSTALL_IDS);
    }

    /// Results can arrive out of order, even for a handoff lost on restart.
    /// Only a matching offer can replace an existing acknowledgement.
    pub(crate) fn record_install_result(&mut self, id: String) {
        if self.applied.install_now.is_none() {
            self.set_install(id);
        } else if self.applied.install_now.as_ref() == Some(&id) {
            self.install_transfer_id = None;
        } else if !self.installs_seen.contains(&id) {
            self.remember_install(id);
        }
    }

    pub fn has_seen_result(&self, id: &str) -> bool {
        self.update.as_ref().is_some_and(|u| u.result_id == id) || self.results_seen.iter().any(|r| r == id)
    }

    pub fn has_seen_transfer(&self, id: u64) -> bool {
        self.transfers_seen.contains(&id)
    }

    pub(crate) fn record_result_seen(&mut self, id: String, transfer_id: Option<u64>) {
        self.results_seen.retain(|r| r != &id);
        self.results_seen.insert(0, id);
        if let Some(tid) = transfer_id {
            self.transfers_seen.retain(|&t| t != tid);
            self.transfers_seen.insert(0, tid);
            self.transfers_seen.truncate(KEEP_TRANSFER_IDS);
        }
    }

    /// Drop imported `result_id`s that are no longer retained in `bin/update-result.json`,
    /// keeping `results_seen` bounded to the file's contents without forgetting long-lived
    /// blocking failures that outlive newer retryable outcomes.
    pub(crate) fn retain_results_seen(&mut self, keep: impl Fn(&str) -> bool) {
        self.results_seen.retain(|r| keep(r));
    }
}

/// One stored config: its id (the BLAKE3 of the bytes core served, which the file holds as they
/// came; decision record 0131), which `have` and `versions` report (core keeps that config for
/// replay).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredConfig {
    pub hash: String,
}

/// Firmware bookkeeping (edge-unifi.md §1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirmwareState {
    /// The firmware string the edge last ran on with every self-check passing.
    pub last: Option<String>,
    /// The last self-check result after a firmware change, while it hasn't passed.
    pub check: Option<FirmwareCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareCheck {
    pub from: Option<String>,
    pub to: String,
    pub failed: Vec<String>,
    #[serde(with = "picket_api::time::micros")]
    pub at: Timestamp,
}

/// Why a `state.json` didn't load.
enum LoadError {
    /// It was read and doesn't parse, or is over the size limit.
    Damaged(anyhow::Error),
    /// It couldn't be read, which says nothing about it: a permissions or I/O error is no reason to
    /// start over.
    Unread(anyhow::Error),
}

fn read_state(path: &Path) -> std::result::Result<State, LoadError> {
    match fsutil::read_bounded(path, MAX_STATE) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| {
            LoadError::Damaged(anyhow!("{} isn't valid: {}", path.display(), crate::diag::cap(e)))
        }),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(State::default()),
        Err(e) => {
            let too_large = e.kind() == ErrorKind::InvalidData;
            let e = anyhow!("can't read {}: {}", path.display(), crate::diag::cap(e));
            Err(if too_large {
                LoadError::Damaged(e)
            } else {
                LoadError::Unread(e)
            })
        }
    }
}

/// The live `state.json`.
pub struct StateStore {
    path: PathBuf,
    current: ArcSwap<State>,
    /// During a trial, keep changes in memory and publish only readiness.
    /// The original state stays byte-for-byte readable by the rollback release.
    trial: Mutex<Option<String>>,
    /// The last write failed, so the file may lag the memory ([`StateStore::update_held`]); changed
    /// under `trial`.
    unsaved: AtomicBool,
    /// Where a failing write is reported ([`StateStore::report_to`]).
    conditions: OnceLock<Arc<Conditions>>,
    /// Wakes [`StateStore::keep_saved`].
    lagging: Notify,
    /// The saves handed to blocking threads, which go on when the task that waits for them is
    /// aborted ([`StateStore::saved`]).
    saves: TaskTracker,
}

impl StateStore {
    /// Loads `state.json` (a missing file is an empty state; an unreadable or invalid one is an
    /// error, since silently starting over would repeat applied requests).
    pub fn load(path: &Path) -> Result<Self> {
        match read_state(path) {
            Ok(state) => Ok(Self::with(path, state)),
            Err(LoadError::Damaged(e) | LoadError::Unread(e)) => Err(e),
        }
    }

    /// Loads `state.json` for the service: a file that can't be parsed (it can't be torn, writes
    /// are atomic, but a disk can corrupt it) is moved aside to `state.json.bad` and the edge
    /// starts empty, as at a first install, rather than never starting. Requests may then apply
    /// once more (harmless: caches are empty after a restart), and the edge serves only once
    /// core sends its config again. One that can't be read stays, and is an error: the service ends
    /// and systemd starts it again.
    pub fn load_or_reset(path: &Path) -> Result<Self> {
        match read_state(path) {
            Ok(state) => Ok(Self::with(path, state)),
            Err(LoadError::Damaged(e)) => {
                let aside = path.with_extension("json.bad");
                tracing::error!(
                    "{}; moving it to {} and starting empty",
                    crate::diag::cap_chain(&e),
                    aside.display()
                );
                std::fs::rename(path, &aside)
                    .map_err(|re| anyhow!("can't move {} aside: {}", path.display(), crate::diag::cap(re)))?;
                Ok(Self::with(path, State::default()))
            }
            Err(LoadError::Unread(e)) => Err(e),
        }
    }

    fn with(path: &Path, state: State) -> Self {
        Self {
            path: path.to_path_buf(),
            current: ArcSwap::from_pointee(state),
            trial: Mutex::new(None),
            unsaved: AtomicBool::new(false),
            conditions: OnceLock::new(),
            lagging: Notify::new(),
            saves: TaskTracker::new(),
        }
    }

    /// A snapshot of the state.
    pub fn get(&self) -> Arc<State> {
        self.current.load_full()
    }

    /// Whether this edge process is running an unconfirmed update trial.
    pub fn is_trial(&self) -> bool {
        self.trial
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn begin_trial(&mut self, result_id: String) {
        *self.trial.get_mut().unwrap_or_else(PoisonError::into_inner) = Some(result_id);
    }

    /// The trial is kept: saves what it held in memory, how the runs during it ended included, so
    /// the note of that goes.
    pub(crate) fn confirm_trial(&self, layout: &DataLayout) -> Result<()> {
        let mut trial = self.trial.lock().unwrap_or_else(PoisonError::into_inner);
        self.save(&self.current.load())?;
        crate::oom::remove_note(layout);
        *trial = None;
        Ok(())
    }

    /// Reports writes that fail as `state_not_saved` from now on. One that failed before is tried
    /// again here, so that the first hello says so if it still does.
    pub(crate) fn report_to(&self, conditions: &Arc<Conditions>) {
        let trial = self.trial.lock().unwrap_or_else(PoisonError::into_inner);
        if self.conditions.set(Arc::clone(conditions)).is_ok()
            && trial.is_none()
            && self.unsaved()
            && let Err(e) = self.save(&self.current.load())
        {
            tracing::debug!("{}", crate::diag::cap_chain(&e));
        }
    }

    /// Called with `trial` locked. After a failure [`Self::keep_saved`] writes until it works, so the
    /// condition ends by itself.
    fn save(&self, state: &State) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(state)?;
        bytes.push(b'\n');
        let written = fsutil::atomic_write(&self.path, &bytes, WriteOpts::mode(0o640));
        if let Some(conditions) = self.conditions.get() {
            let detail = written.as_ref().err().map(|e| {
                let reason = match e.kind() {
                    ErrorKind::StorageFull | ErrorKind::QuotaExceeded => "no_room",
                    ErrorKind::ReadOnlyFilesystem => "read_only",
                    _ => "write_failed",
                };
                serde_json::json!({ "reason": reason })
            });
            conditions.set_if(detail.is_some(), condition_kind::STATE_NOT_SAVED, None, detail);
        }
        if let Err(e) = written {
            self.unsaved.store(true, SeqCst);
            self.lagging.notify_one();
            return Err(anyhow!(
                "writing {}: {}",
                self.path.display(),
                crate::diag::cap(e)
            ));
        }
        if self.unsaved.swap(false, SeqCst) {
            tracing::info!("{} written", self.path.display());
            // What the note says is stored now, and this run's own comes once it ends.
            crate::oom::remove_note(&DataLayout::new(self.path.parent().unwrap_or(Path::new("."))));
        }
        Ok(())
    }

    /// Serialize all state changes with trial confirmation. Failed writes
    /// leave the previous value visible to readers.
    pub fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> Result<R> {
        self.change(f, false)
    }

    /// [`Self::update`] for what this run goes by whether or not it can be stored, as on a full disk:
    /// a failed write is logged, and tried again until it works ([`Self::keep_saved`]).
    pub fn update_held(&self, f: impl FnOnce(&mut State)) {
        if let Err(e) = self.change(f, true) {
            tracing::warn!(
                "{}; the edge goes on without it, and tries again",
                crate::diag::cap_chain(&e)
            );
        }
    }

    fn change<R>(&self, f: impl FnOnce(&mut State) -> R, hold: bool) -> Result<R> {
        let trial = self.trial.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = State::clone(&self.current.load());
        let r = f(&mut next);
        if *self.current.load_full() != next || self.unsaved() {
            if let Some(id) = trial.as_ref() {
                if let Some(version) = &next.ready_version
                    && next.ready_version != self.current.load().ready_version
                {
                    let ready = picket_edge_update::update::StateReady {
                        result_id: id.clone(),
                        ready_version: version.clone(),
                    };
                    fsutil::atomic_write(
                        &self.path.with_file_name(picket_edge_update::update::READY_FILE),
                        &serde_json::to_vec(&ready)?,
                        WriteOpts::mode(0o640),
                    )?;
                }
            } else {
                if let Err(e) = self.save(&next) {
                    if hold {
                        self.current.store(Arc::new(next));
                    }
                    return Err(e);
                }
            }
            self.current.store(Arc::new(next));
        }
        Ok(r)
    }

    /// Whether the last write failed, so that the file may lag the memory.
    pub(crate) fn unsaved(&self) -> bool {
        self.unsaved.load(SeqCst)
    }

    /// Writes again after a write that failed: after a second, then less often, up to once a
    /// minute.
    pub(crate) async fn keep_saved(self: Arc<Self>) -> Result<()> {
        loop {
            self.lagging.notified().await;
            let mut wait = Duration::from_secs(1);
            while self.unsaved() {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(60));
                if let Err(e) = self.update_async(|_| ()).await {
                    tracing::debug!("{}", crate::diag::cap_chain(&e));
                }
            }
        }
    }

    /// [`Self::update`] off the async worker threads (it fsyncs).
    pub async fn update_async<R: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut State) -> R + Send + 'static,
    ) -> Result<R> {
        self.blocking(move |me| me.update(f)).await
    }

    /// [`Self::update_held`] off the async worker threads.
    pub(crate) async fn update_held_async(self: &Arc<Self>, f: impl FnOnce(&mut State) + Send + 'static) {
        let saved = self.blocking(move |me| {
            me.update_held(f);
            Ok(())
        });
        if let Err(e) = saved.await {
            tracing::warn!("{}", crate::diag::cap_chain(&e));
        }
    }

    /// [`Self::confirm_trial`] off the async worker threads.
    pub(crate) async fn confirm_trial_async(self: &Arc<Self>, layout: &DataLayout) -> Result<()> {
        let layout = layout.clone();
        self.blocking(move |me| me.confirm_trial(&layout)).await
    }

    async fn blocking<R: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Self) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let me = Arc::clone(self);
        self.saves
            .spawn_blocking(move || f(&me))
            .await
            .map_err(|e| anyhow!("state update task: {e}"))?
    }

    /// Waits for the saves under way. Once the tasks that make them have stopped, none of theirs is
    /// left to land after what the stopping edge stores last, or after the stop.
    pub(crate) async fn saved(&self) {
        self.saves.close();
        self.saves.wait().await;
    }

    /// Startup step 1 (edge.md §3): `ready_version` null and one more start since the last
    /// session, written before `READY=1`, with the mark of the start from disk that follows. A disk
    /// that takes no writes doesn't stop the start: DNS doesn't need what this stores.
    pub fn record_start(&self, mark: Option<crate::starts::StartMark>) {
        self.update_held(|s| {
            s.start = mark;
            s.ready_version = None;
            s.starts = s.starts.saturating_add(1);
        });
    }

    /// A trial with no previously working listener can signal admin readiness.
    pub fn mark_ready(&self, version: &str) -> Result<()> {
        let v = version.to_owned();
        self.update(move |s| s.ready_version = Some(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A save goes on when its task is aborted: [`StateStore::saved`] waits until it landed.
    #[tokio::test]
    async fn a_save_whose_task_was_aborted_is_waited_for() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        let s = Arc::new(StateStore::load(&p).unwrap());
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let saving = Arc::clone(&s);
        let task = tokio::spawn(async move {
            let save = saving.update_async(move |s| {
                started.send(()).unwrap();
                released.recv().unwrap();
                s.starts = 99;
            });
            save.await
        });
        has_started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        let mut saved = std::pin::pin!(s.saved());
        assert!(futures_util::poll!(&mut saved).is_pending());
        release.send(()).unwrap();
        saved.await;
        assert_eq!(StateStore::load(&p).unwrap().get().starts, 99);
    }

    #[test]
    fn start_sets_ready_version_null_and_counts_starts() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        let s = StateStore::load(&p).unwrap();
        s.mark_ready("1.4.0").unwrap();
        s.record_start(None);
        assert_eq!(s.get().starts, 1);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("\"ready_version\": null"), "{text}");
        drop(s);
        let s = StateStore::load(&p).unwrap();
        s.record_start(None);
        assert_eq!(s.get().starts, 2);
    }

    #[test]
    fn roundtrip_and_unknown_fields() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        std::fs::write(&p, br#"{"configs":[{"hash":"h","object":"o"}],"future_field":1,"applied":{"flush_dns":"0123456789abcdef"}}"#).unwrap();
        let s = StateStore::load(&p).unwrap();
        assert_eq!(s.get().configs[0].hash, "h");
        assert_eq!(s.get().applied.flush_dns.as_deref(), Some("0123456789abcdef"));
        // A field from a newer release survives this release's rewrite.
        s.update(|s| s.starts = 4).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["future_field"], 1);
        assert_eq!(v["starts"], 4);
        std::fs::write(&p, b"not json").unwrap();
        assert!(StateStore::load(&p).is_err());
        let s = StateStore::load_or_reset(&p).unwrap();
        assert_eq!(s.get().configs.len(), 0);
        assert!(p.with_extension("json.bad").exists());
        // So is one over the size limit.
        std::fs::write(&p, vec![b' '; MAX_STATE as usize + 1]).unwrap();
        let s = StateStore::load_or_reset(&p).unwrap();
        assert_eq!(s.get().starts, 0);
        // One that can't be read stays where it is.
        std::fs::remove_file(p.with_extension("json.bad")).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert!(StateStore::load_or_reset(&p).is_err());
        assert!(p.is_dir() && !p.with_extension("json.bad").exists());
    }

    #[test]
    fn failed_write_changes_nothing_in_memory() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("missing-dir/state.json");
        let s = StateStore::load(&p).unwrap();
        assert!(s.update(|s| s.starts = 5).is_err());
        assert_eq!(s.get().starts, 0);
    }

    /// #2587: any write that fails is reported, also one before the conditions were there, and the
    /// report ends once the file is written again, though nothing else changes.
    #[tokio::test]
    async fn a_failing_write_is_a_condition_until_one_works() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("data");
        let state = || Arc::new(StateStore::load(&dir.join("state.json")).unwrap());
        let conditions = || Conditions::new(crate::logs::LogProducer::new("b".into(), Arc::default()).0);
        let held = |c: &Conditions| c.is_set(condition_kind::STATE_NOT_SAVED, None);

        let (s, c) = (state(), conditions());
        s.record_start(None);
        s.report_to(&c);
        assert!(held(&c), "from the start");
        std::fs::create_dir(&dir).unwrap();
        s.update(|s| s.starts = 7).unwrap();
        assert!(!held(&c));

        let (s, c) = (state(), conditions());
        s.report_to(&c);
        assert!(!held(&c));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(s.update(|s| s.starts = 8).is_err());
        assert_eq!(
            c.snapshot()[0].detail,
            Some(serde_json::json!({"reason": "write_failed"}))
        );
        std::fs::create_dir(&dir).unwrap();
        let writer = tokio::spawn(Arc::clone(&s).keep_saved());
        let written = async {
            while held(&c) {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), written)
            .await
            .unwrap();
        writer.abort();
        assert_eq!(state().get().starts, 7, "the refused change isn't stored");
    }
}
