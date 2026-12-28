//! The UniFi assignment the edge applies (#729): fetched by the id the manifest names,
//! verified, stored, and used only while its lease holds.
//!
//! - **Fetch:** `assignments/<fp>/<id>.json`, at most [`MAX_ASSIGNMENT`] bytes; its BLAKE3 must
//!   be the id, and it must be for the edge's own controller generation. It is stored as it came
//!   (`assignments/<id>.json`, 0600) and its lease recorded in `state.json`, then swapped in
//!   whole, so a start without core applies the same assignment under the same lease. If it can't be
//!   stored, as on a full disk, it applies all the same and is stored later ([`store_lease`]).
//! - **Lease:** a later manifest naming the same assignment with a new lease renews it without a
//!   fetch. A manifest naming another assignment replaces the held one once the new one is
//!   fetched and verified ([`converge`]). Until then the held one goes on, also after a restart, until its
//!   lease ends, and only for the controller generation and config it was paired with: a change the edge
//!   can't take must not stop the home's DNS. Access that the change takes away lasts that much longer, and
//!   core raises an alert that says so. A manifest with no assignment, or a config with no controller or
//!   another one, drops it at once.
//! - **Pairing:** a lease grants only under a config a manifest named with it ([`Paired`]),
//!   stored with the lease. When a manifest advances both the config and the assignment, the new
//!   assignment is fetched and verified only once the new config is verified and ready to activate,
//!   and the two publish together in a config-local slot so there is no refusal gap and the old
//!   assignment never grants under the new config. If the config can't be fetched, verified or
//!   activated (downloading, held back or failed), the new assignment isn't fetched and the held
//!   one keeps granting under the config it was paired with. If the new assignment can't be fetched, the
//!   attempt fails and both old ones go on, as long as the old assignment's lease holds
//!   ([`Assignments::bridges`]). Without one that does, the new config activates fail-closed. The same
//!   assignment named with a newer config also grants under that one as soon as it runs.
//! - **Use:** only under the active config's controller generation, while that config is one it is paired with
//!   and the clock is synchronised, no earlier than the read the lease rests on
//!   ([`MAX_SKEW_S`] aside) and before the lease's `expires_at`. Time only moves forward for
//!   a lease ([`Assignments::usable`]), unless a read of this boot shows that it ran ahead
//!   ([`Assignments::correct`]; without one, the edge asks for it: [`Assignments::wants_read`]):
//!   the latest synchronised time a lease was judged at, carried forward by the boot clock
//!   (`CLOCK_BOOTTIME`, which counts suspend), bounds the time it is judged by, so a clock set
//!   back or a wake from suspend with a wrong clock never stretches it. That bound is stored in
//!   `state.json` with the boot's id when a lease is taken, when it ends and every
//!   [`FLOOR_EVERY`]: a restart within the same boot continues it exactly; after a reboot
//!   nothing says how long the edge ran past the stored bound, so it counts as the whole
//!   [`FLOOR_EVERY`] (and a check) later, ending a lease early rather than late. An edge that
//!   stops cleanly judges no lease past the bound it then stores ([`keep_floor_on_stop`]), so the
//!   next boot takes that bound as its own without the allowance, once it has stored it so
//!   ([`Assignments::load_on_start`]). A restart
//!   never renews a lease: the stored one keeps its end, and a manifest's older lease for the
//!   same assignment doesn't replace a newer one, except one dated ahead of the clock.
//!   `unifi_assignment` says why DNS is refused: `missing`, `expired`, `clock_ahead`
//!   or `unverifiable`.
//! - **Applied:** `have.assignment` names the assignment only while it grants under the active
//!   config and that config serves every profile it names: one that waits for its config, a
//!   held config or a failed download is never reported as applied.
//! - **Allows:** temporary allows are checked again whenever the assignment in use changes or
//!   stops granting (its lease ends, the clock can't be trusted).
//!
//! Profile selection from the assignment is the DNS path's ([`Assignments::usable`]).

use std::collections::VecDeque;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicUsize,
    Ordering::{Release, SeqCst},
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};
use tokio::sync::Notify;

use picket_api::edge_api::keys;
use picket_api::session::condition_kind::UNIFI_ASSIGNMENT;
use picket_api::unifi::{Assignment, AssignmentLease, MAX_MAX_AGE_S};

use crate::core_client::{CoreClient, ObjectReply};
use crate::edge::{ActiveState, Edge};
use crate::fsutil::{self, WriteOpts};
use crate::hooks::ActivationTarget;
use crate::paths::DataLayout;
use crate::state::{State, StateStore};

/// Most bytes of one assignment.
pub const MAX_ASSIGNMENT: u64 = 16 << 20;
/// How often the lease is checked against the clock.
pub const CHECK_EVERY: Duration = Duration::from_secs(CHECK_EVERY_S.unsigned_abs());
const CHECK_EVERY_S: i64 = 15;
/// How far a synchronised clock may be behind the read a lease rests on (the read's time is the
/// reading edge's): further, and the lease is refused as unverifiable.
pub const MAX_SKEW_S: i64 = 60;
/// How often, at most, the time a lease was last judged at is stored while it grants: after a
/// reboot the edge counts it as having run this long (and a check) past what was stored.
pub const FLOOR_EVERY: i64 = 15 * 60;

/// Why DNS is refused (`unifi_assignment`'s key).
pub mod refusal {
    pub const MISSING: &str = "missing";
    pub const EXPIRED: &str = "expired";
    pub const UNVERIFIABLE: &str = "unverifiable";
    /// [`EXPIRED`] only because the clock is ahead ([`super::clock_ahead`]): the condition's key.
    pub const CLOCK_AHEAD: &str = "clock_ahead";
}

/// Maximum recent current-boot complete controller reads kept in memory to bound pre-NTP leases.
const MAX_BOOT_READS: usize = 16;

/// An assignment with its lease.
#[derive(Debug)]
pub struct Held {
    pub lease: AssignmentLease,
    pub assignment: Arc<Assignment>,
    /// The configs it may grant under.
    pub paired: Paired,
    /// Monotonic `CLOCK_BOOTTIME` expiry (seconds) when this assignment rests on a complete
    /// controller read started in the current boot. Never persisted to disk, so pre-reboot leases
    /// stay fail-closed until NTP sync completes.
    pub boot_expires: Option<i64>,
}

/// Config-local UniFi assignment holder published inside [`ActiveState`].
///
/// Same-config renewals and replacements update this cell in place; a configuration change
/// publishes a fresh `Arc<Slot>` inside the new `ActiveState` so in-flight queries holding the
/// previous snapshot keep seeing its paired assignment without a refusal gap.
#[derive(Debug, Default)]
pub struct Slot(ArcSwapOption<Held>);

impl Slot {
    pub fn new(held: Option<Arc<Held>>) -> Self {
        Self(ArcSwapOption::new(held))
    }

    pub fn load(&self) -> Option<Arc<Held>> {
        self.0.load_full()
    }

    pub(crate) fn store(&self, held: Option<Arc<Held>>) {
        self.0.store(held);
    }
}

/// A verified replacement assignment waiting for its configuration to commit at activation
/// alongside the incoming config's canonical bytes.
#[derive(Clone, Debug)]
pub struct Staged {
    pub lease: AssignmentLease,
    pub assignment: Arc<Assignment>,
    /// As it came, to store with the config.
    pub bytes: bytes::Bytes,
}

/// The configs (by id, `config_version`) a held lease may grant under: the one a manifest
/// paired it with that ran when it was paired (`config`), and the one the latest manifest pairs
/// it with while that one doesn't run yet (`next`). Stored with the lease, so a restart grants
/// under the same configs and no other.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Paired {
    pub config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

impl Paired {
    /// Paired with `config` alone.
    pub fn with(config: &str) -> Self {
        Self {
            config: Some(config.to_owned()),
            next: None,
        }
    }

    /// The pairing once a manifest names the lease with `config` while `active` runs. Until
    /// `config` runs, the running one keeps granting if it did: it may still be `next`, when
    /// pairing with it alone couldn't be saved.
    fn offered(&self, config: &str, active: Option<&str>) -> Self {
        if active == Some(config) {
            return Self::with(config);
        }
        let running = active.filter(|_| self.grants_under(active));
        Self {
            config: running.map(str::to_owned).or_else(|| self.config.clone()),
            next: Some(config.to_owned()),
        }
    }

    /// Whether a lease paired so may grant under the config `active`.
    pub fn grants_under(&self, active: Option<&str>) -> bool {
        active.is_some() && (self.config.as_deref() == active || self.next.as_deref() == active)
    }
}

/// What a manifest offers: an assignment's lease and the config it names it with.
#[derive(Clone, Copy, Debug)]
pub struct Offer<'a> {
    pub lease: &'a AssignmentLease,
    pub config: &'a str,
}

/// The wall clock and the boot clock read together, Unix and boot-clock seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub wall: i64,
    /// `CLOCK_BOOTTIME`: monotonic, counting suspend, never set.
    pub boot: i64,
}

impl Now {
    pub fn read() -> Self {
        let boot = rustix::time::clock_gettime(rustix::time::ClockId::Boottime).tv_sec;
        Self {
            wall: jiff::Timestamp::now().as_second(),
            boot,
        }
    }
}

/// The time leases are judged by, as `state.json` keeps it: no earlier than `at` (Unix seconds)
/// when the boot clock of boot `boot_id` read `boot_s`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ClockFloor {
    pub at: i64,
    pub boot_id: Option<String>,
    pub boot_s: i64,
    /// Stored as the edge stopped ([`keep_floor_on_stop`]): no lease was judged past `at`.
    pub stopped: bool,
}

/// The assignment held now.
pub struct Assignments {
    /// Active configuration's assignment slot (or the startup slot loaded from `state.json`
    /// before the first configuration activates).
    slot: ArcSwap<Slot>,
    /// Wakes the lease check.
    pub changed: Notify,
    /// The latest synchronised time a lease was judged at (here or by an earlier run) less the
    /// boot clock then: at boot-clock reading `b` it is at least `b + base`, whatever the wall
    /// clock says. `i64::MIN` until a time is known.
    base: AtomicI64,
    /// Set as the edge stops ([`Self::stop_judging`]): no lease grants after.
    stopping: AtomicBool,
    /// Whether a lease was judged to grant since [`run`] last looked: an allow may rest on it, also
    /// when that lease came and ended while `run` was busy.
    granted: AtomicBool,
    /// This boot's id, stored with the floor.
    boot_id: Option<String>,
    /// Complete controller reads started in this boot (`(read_id, started_boot_s)`), in memory only.
    boot_reads: Mutex<VecDeque<(String, i64)>>,
    /// Count of in-flight assignment fetch/persist/activation transitions whose durable pair on
    /// disk may temporarily lag memory; update handoff waits while non-zero.
    in_flight: AtomicUsize,
    /// Core names another assignment than the held one, which goes on until the edge has that.
    outdated: AtomicBool,
    /// The held assignment's id and bytes while they aren't stored ([`store_lease`]).
    unstored: Mutex<Option<(String, bytes::Bytes)>>,
    /// The stored lease that ended while neither `state.json` nor its assignment's file could be
    /// changed, so that a restart would apply it: [`end_again`] tries until one of the two works.
    ended: Mutex<Option<AssignmentLease>>,
}

/// Guard keeping [`Assignments::in_flight`] non-zero for the duration of a fetch/save transition.
pub(crate) struct TransitionGuard<'a>(&'a Assignments);

impl Drop for TransitionGuard<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Release);
    }
}

impl Default for Assignments {
    fn default() -> Self {
        Self {
            slot: ArcSwap::from_pointee(Slot::default()),
            changed: Notify::new(),
            base: AtomicI64::new(i64::MIN),
            stopping: AtomicBool::new(false),
            granted: AtomicBool::new(false),
            boot_id: None,
            boot_reads: Mutex::new(VecDeque::new()),
            in_flight: AtomicUsize::new(0),
            outdated: AtomicBool::new(false),
            unstored: Mutex::new(None),
            ended: Mutex::new(None),
        }
    }
}

impl Assignments {
    /// From what the last run stored (verified), or none.
    pub fn load(layout: &DataLayout, state: &State) -> Arc<Self> {
        Self::load_at(layout, state, crate::sysinfo::boot_id(), Now::read().boot)
    }

    /// [`Self::load`] as the edge starts ([`started`]).
    pub fn load_on_start(layout: &DataLayout, store: &StateStore) -> Arc<Self> {
        let (boot_id, boot) = (crate::sysinfo::boot_id(), Now::read().boot);
        let state = started(store, boot_id.as_deref(), boot);
        Self::load_at(layout, &state, boot_id, boot)
    }

    /// [`Self::load`] in boot `boot_id`, its boot clock reading `boot`.
    fn load_at(layout: &DataLayout, state: &State, boot_id: Option<String>, boot: i64) -> Arc<Self> {
        let base = match &state.unifi_clock_floor {
            None => i64::MIN,
            Some(f) if f.boot_id.is_some() && f.boot_id == boot_id => f.at.saturating_sub(f.boot_s),
            // Another boot (or one unknown): the edge may have judged leases for up to
            // FLOOR_EVERY and a check past what it stored before it stopped.
            Some(f) => {
                f.at.saturating_add(FLOOR_EVERY)
                    .saturating_add(CHECK_EVERY_S)
                    .saturating_sub(boot)
            }
        };
        let s = Arc::new(Self {
            base: AtomicI64::new(base),
            boot_id,
            ..Self::default()
        });
        if let Some(lease) = state.unifi_assignment.as_ref().filter(|l| lease_ok(l))
            && let Some(bytes) = load_file(layout, &lease.id)
        {
            match serde_json::from_slice::<Assignment>(&bytes) {
                Ok(a) => s.slot.load().store(Some(Arc::new(Held {
                    lease: lease.clone(),
                    assignment: Arc::new(a),
                    paired: state.unifi_assignment_paired.clone().unwrap_or_default(),
                    boot_expires: None,
                }))),
                Err(e) => tracing::warn!(
                    "the stored UniFi assignment doesn't parse: {}",
                    crate::diag::cap(e)
                ),
            }
        }
        s
    }

    /// Returns the active configuration's assignment slot.
    pub fn slot(&self) -> Arc<Slot> {
        self.slot.load_full()
    }

    pub fn held(&self) -> Option<Arc<Held>> {
        self.slot.load().load()
    }

    /// Returns the assignment held by `active`'s own slot (falling back to the current slot for
    /// synthetic `ActiveState::default()` values without a bound slot).
    pub fn held_in(&self, active: &ActiveState) -> Option<Arc<Held>> {
        active
            .assignment
            .as_deref()
            .map_or_else(|| self.held(), Slot::load)
    }

    /// Adopts `slot` as the active configuration's slot and wakes lease checks if it changed.
    pub(crate) fn adopt_slot_if_changed(&self, slot: Arc<Slot>) {
        if !Arc::ptr_eq(&self.slot.load(), &slot) {
            self.slot.store(slot);
            self.changed.notify_one();
        }
    }

    /// The assignment if it may grant access now: one for `generation` paired with `config` (the
    /// active config's controller generation and id), the clock synchronised (`synced`), `now` not before its
    /// read and, by the time leases are judged by ([`Self::time`]), before its lease ends.
    /// Otherwise why not ([`refusal`]). On the query path: nothing allocated, no lock.
    pub fn usable(
        &self,
        generation: Option<&str>,
        config: Option<&str>,
        synced: bool,
        now: Now,
    ) -> Result<Arc<Held>, &'static str> {
        self.checked(generation, config, synced, now)
            .map_err(|(why, _)| why)
    }

    /// Evaluates [`Self::usable`] against `active`'s captured config, controller generation, and
    /// config-local assignment slot together.
    pub fn usable_in(&self, active: &ActiveState, synced: bool, now: Now) -> Result<Arc<Held>, &'static str> {
        let generation = active.config.as_ref().and_then(|c| c.policy.unifi.generation());
        self.checked_in(
            active.assignment.as_deref(),
            generation,
            active.config_version.as_deref(),
            synced,
            now,
        )
        .map_err(|(why, _)| why)
    }

    /// Whether the held assignment serves the config that runs until another can replace it: its lease
    /// hasn't ended, as far as the clock can tell.
    pub(crate) fn bridges(&self, active: &ActiveState, synced: bool, now: Now) -> bool {
        let config = active.config.as_ref();
        let generation = config.and_then(|c| c.policy.unifi.generation());
        let paired = active.config_version.as_deref();
        matches!(
            self.checked_in(active.assignment.as_deref(), generation, paired, synced, now),
            Ok(_) | Err((refusal::UNVERIFIABLE, _))
        )
    }

    /// Keep the exact expired lease with the refusal for query evidence.
    pub(crate) fn checked(
        &self,
        generation: Option<&str>,
        config: Option<&str>,
        synced: bool,
        now: Now,
    ) -> Result<Arc<Held>, (&'static str, Option<Arc<Held>>)> {
        self.checked_in(None, generation, config, synced, now)
    }

    /// Records that this boot started a complete controller read `read_id` at `CLOCK_BOOTTIME`
    /// `started_boot` seconds. Leases built from this read can be aged monotonically before NTP
    /// sync finishes.
    pub fn record_boot_read(&self, read_id: &str, started_boot: i64) {
        let mut g = self
            .boot_reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() >= MAX_BOOT_READS {
            g.pop_front();
        }
        g.push_back((read_id.to_owned(), started_boot));
    }

    /// Computes a monotonic `CLOCK_BOOTTIME` expiry if `lease` comes from a complete controller
    /// read started in the current boot.
    pub(crate) fn boot_expires_for(&self, lease: &AssignmentLease) -> Option<i64> {
        let read_id = lease.read_id.as_deref()?;
        let started_boot = self
            .boot_reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(id, _)| id == read_id)
            .map(|(_, b)| *b)?;
        let duration = lease
            .expires_at
            .saturating_sub(lease.observed_at)
            .clamp(0, i64::try_from(MAX_MAX_AGE_S).unwrap_or(i64::MAX));
        Some(started_boot.saturating_add(duration))
    }

    /// Evaluates `slot` (or the current slot if `None`) against `generation` and `config`.
    pub(crate) fn checked_in(
        &self,
        slot: Option<&Slot>,
        generation: Option<&str>,
        config: Option<&str>,
        synced: bool,
        now: Now,
    ) -> Result<Arc<Held>, (&'static str, Option<Arc<Held>>)> {
        let h = slot
            .map_or_else(|| self.held(), Slot::load)
            .ok_or((refusal::MISSING, None))?;
        if generation != Some(h.assignment.generation.as_str()) || !h.paired.grants_under(config) {
            return Err((refusal::MISSING, None));
        }
        if !synced {
            if self.stopping.load(SeqCst) {
                return Err((refusal::UNVERIFIABLE, None));
            }
            return match h.boot_expires {
                Some(boot_exp) if now.boot >= boot_exp => Err((refusal::EXPIRED, Some(h))),
                Some(_) => {
                    self.note_granted();
                    Ok(h)
                }
                None => Err((refusal::UNVERIFIABLE, None)),
            };
        }
        if dated_ahead(&h.lease, now) {
            return Err((refusal::UNVERIFIABLE, None));
        }
        let judged = self.observe(now);
        // Checked after `observe`: either the floor stored as the edge stops is no earlier than
        // this judgement, or this sees the edge stopping and refuses.
        if self.stopping.load(SeqCst) {
            return Err((refusal::UNVERIFIABLE, None));
        }
        // By the boot clock too, where it shows the read's age: another lease may have corrected the time.
        if judged >= h.lease.expires_at || h.boot_expires.is_some_and(|end| now.boot >= end) {
            return Err((refusal::EXPIRED, Some(h)));
        }
        self.note_granted();
        Ok(h)
    }

    /// Notes that a lease grants. On the query path: a load, not a write per query.
    fn note_granted(&self) {
        if !self.granted.load(SeqCst) {
            self.granted.store(true, SeqCst);
        }
    }

    /// Stops granting leases, as the edge stops: a [`Self::floor_mark`] read after this, with the
    /// clock read after it too, is no earlier than any time a lease was judged at.
    pub fn stop_judging(&self) {
        self.stopping.store(true, SeqCst);
        std::sync::atomic::fence(SeqCst);
    }

    /// Whether the edge is stopping ([`Self::stop_judging`]).
    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(SeqCst)
    }

    /// Notes synchronised time `now`, returning [`Self::time`].
    fn observe(&self, now: Now) -> i64 {
        let b = now.wall.saturating_sub(now.boot);
        // Moves only when the wall clock is stepped forward: a load, not a write per query.
        if b > self.base.load(SeqCst) {
            self.base.fetch_max(b, SeqCst);
        }
        self.time(now)
    }

    /// Corrects the time leases are judged by when `held` shows that it is off: too far ahead after a
    /// clock that was ahead for a while and was put right, or too low for a lease that was dated ahead then
    /// and came later. `held` must come from a controller read of this boot: the boot clock, which nobody
    /// sets, then says how old it is. The time is what that age and the wall clock both allow. So the
    /// lease ends when its lifetime since the read is over, also after a restart, and one that has
    /// ended stays so.
    fn correct(&self, held: &Held, synced: bool, now: Now) {
        let (lease, Some(boot_end)) = (&held.lease, held.boot_expires) else {
            return;
        };
        if !synced || self.is_stopping() {
            return;
        }
        let shown = lease.expires_at.saturating_sub(boot_end);
        let right = now.wall.saturating_sub(now.boot).max(shown);
        let base = self.base.load(SeqCst);
        // A clock that steps ahead now shows nothing about the read: queries note that ([`Self::observe`]).
        let off = base > right.saturating_add(MAX_SKEW_S) || base.saturating_add(MAX_SKEW_S) < shown;
        if off && self.base.compare_exchange(base, right, SeqCst, SeqCst).is_ok() && base != i64::MIN {
            tracing::info!(
                "a read of the controller shows that the time UniFi assignments are judged by was {} s off; corrected",
                base.abs_diff(right)
            );
        }
    }

    /// Whether to ask the controller for a read now instead of waiting for the next one due: `held` has
    /// ended only by the time leases are judged by, not by the clock, which was ahead and is right again,
    /// and only a read of this boot can correct that ([`Self::correct`]). Once for each lease (`asked`),
    /// so a clock that jumps back and forth starts no burst: a read that fails is tried again as any other.
    fn wants_read(&self, held: &Held, synced: bool, now: Now, asked: &mut Option<AssignmentLease>) -> bool {
        let lease = &held.lease;
        let wants = synced
            && held.boot_expires.is_none()
            && (lease.observed_at..lease.expires_at).contains(&now.wall)
            && self.time(now) >= lease.expires_at
            && asked.as_ref() != Some(lease);
        if wants {
            *asked = Some(lease.clone());
        }
        wants
    }

    /// The time leases are judged by at `now`: the wall clock's, but not before the latest
    /// synchronised time a lease was judged at carried forward by the boot clock.
    pub fn time(&self, now: Now) -> i64 {
        now.wall.max(self.floor(now).unwrap_or(i64::MIN))
    }

    /// The latest synchronised time a lease was judged at, carried forward by the boot clock to
    /// `now`: none until one is known.
    pub fn floor(&self, now: Now) -> Option<i64> {
        let b = self.base.load(SeqCst);
        (b != i64::MIN).then(|| b.saturating_add(now.boot))
    }

    /// [`Self::floor`] as `state.json` keeps it.
    pub fn floor_mark(&self, now: Now) -> Option<ClockFloor> {
        Some(ClockFloor {
            at: self.floor(now)?,
            boot_id: self.boot_id.clone(),
            boot_s: now.boot,
            stopped: false,
        })
    }

    pub(crate) fn store(&self, h: Option<Held>) {
        self.slot.load().store(h.map(Arc::new));
        self.changed.notify_one();
    }

    pub(crate) fn begin_transition(&self) -> TransitionGuard<'_> {
        self.in_flight.fetch_add(1, SeqCst);
        TransitionGuard(self)
    }

    pub(crate) fn in_flight(&self) -> bool {
        self.in_flight.load(SeqCst) > 0
    }

    pub(crate) fn is_outdated(&self) -> bool {
        self.outdated.load(SeqCst)
    }

    fn unstored(&self) -> std::sync::MutexGuard<'_, Option<(String, bytes::Bytes)>> {
        self.unstored
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn ended(&self) -> std::sync::MutexGuard<'_, Option<AssignmentLease>> {
        self.ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The bytes of assignment `id`, if they still have to be stored.
    fn to_store(&self, id: &str) -> Option<bytes::Bytes> {
        let g = self.unstored();
        g.as_ref().filter(|(i, _)| i == id).map(|(_, b)| b.clone())
    }
}

/// A lease the edge can hold: an id, and an end after its read no later than the longest
/// lifetime core grants.
pub fn lease_ok(l: &AssignmentLease) -> bool {
    picket_api::ids::is_object_id(&l.id)
        && l.expires_at > l.observed_at
        && l.expires_at.saturating_sub(l.observed_at) <= i64::try_from(MAX_MAX_AGE_S).unwrap_or(i64::MAX)
}

/// Whether the read `l` rests on is dated after `now` (past the skew allowed): a clock was ahead then,
/// or is behind now.
fn dated_ahead(l: &AssignmentLease, now: Now) -> bool {
    now.wall.saturating_add(MAX_SKEW_S) < l.observed_at
}

/// How far the synchronised clock seems to be ahead, to the hour (0 for less than half of one), when `h`
/// counts as ended by it and the boot clock says that less time has passed since its read: the time is
/// wrong then, not UniFi. `None` when nothing shows how old the read is, as after a restart.
fn clock_ahead(h: &Held, now: Now) -> Option<i64> {
    let right = h
        .lease
        .expires_at
        .saturating_sub(h.boot_expires?.saturating_sub(now.boot));
    let ahead = now.wall.saturating_sub(right);
    (now.wall >= h.lease.expires_at && ahead > MAX_SKEW_S).then_some(ahead.saturating_add(1800) / 3600 * 3600)
}

/// Whether `offered` may not replace the lease `held` of the same assignment, as its read is older (a
/// manifest replayed, or core's clock set back). One dated ahead of a synchronised clock doesn't count:
/// it grants nothing, and would keep every right one out until that date.
fn superseded(offered: &AssignmentLease, held: &AssignmentLease, synced: bool, now: Now) -> bool {
    offered.observed_at < held.observed_at && !(synced && dated_ahead(held, now))
}

/// `assignments/` under the data directory.
pub fn dir(layout: &DataLayout) -> std::path::PathBuf {
    layout.root.join("assignments")
}

fn load_file(layout: &DataLayout, id: &str) -> Option<Vec<u8>> {
    if !picket_api::ids::is_object_id(id) {
        return None;
    }
    let path = dir(layout).join(format!("{id}.json"));
    let b = fsutil::read_again(|| fsutil::read_nofollow_bounded(&path, MAX_ASSIGNMENT)).ok()?;
    (picket_api::ids::object_id(&b) == id).then_some(b)
}

/// Deletes stored assignments other than `keep`.
fn prune(layout: &DataLayout, keep: Option<&str>) {
    let Ok(rd) = std::fs::read_dir(dir(layout)) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if keep.is_some_and(|k| name == format!("{k}.json")) {
            continue;
        }
        #[expect(clippy::let_underscore_must_use, reason = "best-effort cleanup")]
        let _ = std::fs::remove_file(e.path());
    }
}

/// Parses `bytes` as assignment `id` for controller generation `generation`.
pub fn verify(bytes: &[u8], id: &str, generation: &str) -> Result<Assignment> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ASSIGNMENT {
        return Err(anyhow!("the assignment is over {MAX_ASSIGNMENT} bytes"));
    }
    if picket_api::ids::object_id(bytes) != id {
        return Err(anyhow!("the assignment isn't the one the manifest names"));
    }
    let a: Assignment = serde_json::from_slice(bytes).map_err(|e| {
        anyhow!(
            "the assignment doesn't parse: {}",
            crate::convergence::json_error(&e)
        )
    })?;
    if a.generation != generation {
        return Err(anyhow!("the assignment is for another controller generation"));
    }
    Ok(a)
}

/// Drops the held assignment (and what is stored of it). The stored assignment goes even when
/// `state.json` can't be saved: a restart then has nothing to apply.
pub(crate) async fn drop_held(edge: &Edge) -> Result<()> {
    if edge.assignment.held().is_none() && edge.state.get().unifi_assignment.is_none() {
        return Ok(());
    }
    let _transition = edge.assignment.begin_transition();
    edge.assignment.store(None);
    let saved = edge
        .state
        .update_async(|s| {
            s.unifi_assignment = None;
            s.unifi_assignment_paired = None;
        })
        .await;
    forget_stored(edge).await?;
    saved
}

/// Deletes every stored assignment, so a restart applies none: what follows a change of the held
/// lease that `state.json` couldn't keep.
/// `false`: one may still be there, and [`end_again`] goes on with what `state.json` names.
async fn forget_stored(edge: &Edge) -> Result<bool> {
    let d = dir(&edge.layout);
    let layout = edge.layout.clone();
    let gone = tokio::task::spawn_blocking(move || {
        prune(&layout, None);
        match std::fs::read_dir(&d) {
            Ok(mut left) => left.next().is_none() && fsutil::fsync_dir(&d).is_ok(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    })
    .await?;
    let named = edge.state.get().unifi_assignment.clone();
    *edge.assignment.ended() = named.filter(|_| !gone);
    Ok(gone)
}

/// Ends the stored lease that couldn't be ended before ([`Assignments::ended`]), unless `state.json`
/// names another by now. Whatever is held, and also when core sends no manifest.
pub async fn end_again(edge: &Edge) {
    let Some(ended) = edge.assignment.ended().clone() else {
        return;
    };
    let _transition = edge.assignment.begin_transition();
    if edge.state.get().unifi_assignment.as_ref() == Some(&ended)
        && let Err(e) = supersede_stored(edge).await
    {
        tracing::debug!("{}", crate::diag::cap_chain(&e));
        return;
    }
    *edge.assignment.ended() = None;
}

/// Ends the stored assignment: a restart applies it no more, as its lease
/// leaves `state.json` or, on a disk too full for that, its file goes. An error when neither works.
async fn supersede_stored(edge: &Edge) -> Result<()> {
    if edge.state.get().unifi_assignment.is_none() {
        return Ok(());
    }
    let cleared = edge
        .state
        .update_async(|s| {
            s.unifi_assignment = None;
            s.unifi_assignment_paired = None;
        })
        .await;
    if let Err(e) = cleared {
        if !forget_stored(edge).await? {
            return Err(e);
        }
        tracing::warn!(
            "{}; the superseded assignment's file is deleted instead",
            crate::diag::cap_chain(&e)
        );
    }
    Ok(())
}

/// Why a lease couldn't be stored ([`store_lease`]).
struct Unstored {
    error: anyhow::Error,
    /// A restart may still apply the same assignment for longer than core allows now.
    stale: bool,
}

/// Stores `lease` with its pairing, and `config` if they come with one, and its assignment if that
/// isn't stored yet. One that replaces another is stored before its lease, so a stop in between starts with
/// the one before. Otherwise the lease comes first: its file could join a longer lease that `state.json`
/// still names. If a write fails, as on a full disk, the edge goes on in memory and the
/// next round tries again. A restart then applies nothing, or the same assignment under an earlier end.
async fn store_lease(
    edge: &Edge,
    lease: &AssignmentLease,
    paired: &Paired,
    config: Option<(&str, &Arc<Vec<u8>>)>,
) -> std::result::Result<(), Unstored> {
    let Err(error) = write_lease(edge, lease, paired, config).await else {
        return Ok(());
    };
    // `state.json` may name this assignment with a later end, or still the one it replaces: no file may
    // stay beside that.
    let stored = edge.state.get().unifi_assignment.clone();
    let outdated = stored.is_some_and(|s| s.id != lease.id || s.expires_at > lease.expires_at);
    if !outdated {
        return Err(Unstored { error, stale: false });
    }
    if edge.assignment.to_store(&lease.id).is_none() {
        let (layout, id) = (edge.layout.clone(), lease.id.clone());
        let file = tokio::task::spawn_blocking(move || load_file(&layout, &id)).await;
        *edge.assignment.unstored() = file.ok().flatten().map(|b| (lease.id.clone(), b.into()));
    }
    let stale = !matches!(forget_stored(edge).await, Ok(true));
    Err(Unstored { error, stale })
}

/// Tries again to store what is held, when `offered` is still the last lease core sent and no manifest
/// comes for [`converge`] to do it. Another one held is superseded, and stays unstored.
pub async fn store_again(edge: &Edge, offered: &AssignmentLease) {
    let Some(h) = edge.assignment.held().filter(|h| h.lease == *offered) else {
        return;
    };
    let st = edge.state.get();
    let stored = st.unifi_assignment.as_ref() == Some(offered)
        && st.unifi_assignment_paired.as_ref() == Some(&h.paired);
    if stored && edge.assignment.to_store(&offered.id).is_none() {
        return;
    }
    let _transition = edge.assignment.begin_transition();
    if let Err(e) = store_lease(edge, offered, &h.paired, None).await {
        if e.stale {
            edge.assignment.store(None);
        }
        tracing::warn!("UniFi assignment: {}", crate::diag::cap_chain(&e.error));
    }
}

async fn write_lease(
    edge: &Edge,
    lease: &AssignmentLease,
    paired: &Paired,
    config: Option<(&str, &Arc<Vec<u8>>)>,
) -> Result<()> {
    if let Some(hash) = &paired.config {
        crate::convergence::lists_stored(edge, hash)?;
    }
    if let Some((hash, canonical)) = config {
        let (layout, hash, canonical) = (edge.layout.clone(), hash.to_owned(), Arc::clone(canonical));
        tokio::task::spawn_blocking(move || {
            crate::convergence::store_config_file(&layout, &hash, &canonical)
        })
        .await??;
    }
    let file = edge.assignment.to_store(&lease.id);
    let named = edge.state.get().unifi_assignment.clone();
    let mut stored = file.is_none();
    if let Some(b) = file.clone().filter(|_| named.is_some_and(|l| l.id != lease.id)) {
        // Tried again below if it fails.
        stored = write_file(edge, lease.id.clone(), b).await.is_ok();
    }
    let (l, p) = (lease.clone(), paired.clone());
    let hash = config.map(|(hash, _)| hash.to_owned());
    let assignments = Arc::clone(&edge.assignment);
    edge.state
        .update_async(move |s| {
            if let Some(hash) = hash {
                crate::convergence::push_config(s, &hash);
            }
            let floor = assignments.floor_mark(Now::read());
            keep_floor(s, floor, Some(&l));
            s.unifi_assignment = Some(l);
            s.unifi_assignment_paired = Some(p);
        })
        .await?;
    if let Some(b) = file.filter(|_| !stored) {
        write_file(edge, lease.id.clone(), b).await?;
    }
    *edge.assignment.unstored() = None;
    let (layout, state, id) = (edge.layout.clone(), edge.state.get(), lease.id.clone());
    let with_config = config.is_some();
    tokio::task::spawn_blocking(move || {
        prune(&layout, Some(&id));
        if with_config {
            crate::convergence::delete_unreferenced_configs(&layout, &state);
        }
    })
    .await?;
    Ok(())
}

/// Brings the held assignment to what the manifest offers. `generation`: the edge's controller
/// generation. Called on every convergence round; does nothing when they agree already.
///
/// The same assignment is paired with the offer's config: alone once that config runs, and
/// besides the one it ran under while it doesn't yet.
///
/// Another assignment is fetched only once its config runs, so it never grants under another
/// config. It is fetched and verified before it replaces the held one in a single swap,
/// so queries see one or the other, never neither. Until then the held one goes on, whatever fails, but
/// only if its lease still holds for `generation` under a config it was paired with.
pub async fn converge(
    edge: &Edge,
    client: &CoreClient,
    offer: Option<Offer<'_>>,
    generation: Option<&str>,
) -> Result<()> {
    let (Some(generation), Some(offer)) = (generation, offer) else {
        return drop_held(edge).await;
    };
    let lease = offer.lease;
    if !lease_ok(lease) {
        drop_held(edge).await?;
        return Err(anyhow!(
            "the manifest's assignment lease isn't one the edge can hold"
        ));
    }
    let active = edge.active().config_version.clone();
    let runs = active.as_deref() == Some(offer.config);
    let held = edge.assignment.held();
    let outdated = held.as_ref().is_some_and(|h| h.lease.id != lease.id);
    edge.assignment.outdated.store(outdated, SeqCst);
    if let Some(h) = &held
        && h.lease.id == lease.id
        && h.assignment.generation == generation
    {
        if superseded(lease, &h.lease, edge.clock.synced(), Now::read()) {
            return Err(anyhow!("the manifest's lease is older than the one held"));
        }
        let paired = h.paired.offered(offer.config, active.as_deref());
        // Against what is stored too: a save that failed is made again.
        let st = edge.state.get();
        let stored = st.unifi_assignment.as_ref() == Some(lease)
            && st.unifi_assignment_paired.as_ref() == Some(&paired);
        let unstored = edge.assignment.to_store(&lease.id).is_some();
        if !stored || unstored || h.lease != *lease || h.paired != paired {
            let _transition = edge.assignment.begin_transition();
            let saved = store_lease(edge, lease, &paired, None).await;
            // An earlier end isn't stretched by what an earlier read allowed.
            let before = h.boot_expires.filter(|_| lease.expires_at >= h.lease.expires_at);
            let next = Held {
                lease: lease.clone(),
                assignment: Arc::clone(&h.assignment),
                paired,
                boot_expires: edge.assignment.boot_expires_for(lease).or(before),
            };
            // Closed while a restart would bring the longer lease back.
            let stale = saved.as_ref().is_err_and(|e| e.stale);
            edge.assignment.store((!stale).then_some(next));
            return saved.map_err(|e| e.error);
        }
        return Ok(());
    }
    // Another assignment, for a config that doesn't run: fetched once it does. The held one
    // grants meanwhile only under the config it was paired with.
    if !runs {
        return Ok(());
    }
    // The held one bridges the fetch only for this generation and a config it was paired with. It stays whole
    // on the disk meanwhile, so an update can start with it.
    let bridged = held
        .is_some_and(|h| h.assignment.generation == generation && h.paired.grants_under(active.as_deref()));
    let _fetching = (!bridged).then(|| edge.assignment.begin_transition());
    if !bridged {
        edge.assignment.store(None);
        supersede_stored(edge).await?;
    }
    let (a, bytes) = fetch_for(edge, client, lease, generation, offer.config).await?;
    let _storing = edge.assignment.begin_transition();
    // The update that was handed over checks that it starts with the held one, and fetches this one itself.
    if edge.bundles.handed_off() {
        return Ok(());
    }
    *edge.assignment.unstored() = Some((lease.id.clone(), bytes));
    let paired = Paired::with(offer.config);
    let saved = store_lease(edge, lease, &paired, None).await;
    let next = Held {
        lease: lease.clone(),
        assignment: Arc::new(a),
        paired,
        boot_expires: edge.assignment.boot_expires_for(lease),
    };
    let stale = saved.as_ref().is_err_and(|e| e.stale);
    edge.assignment.store((!stale).then_some(next));
    edge.assignment.outdated.store(false, SeqCst);
    saved.map_err(|e| e.error)
}

/// What the edge loads as it starts in boot `boot_id`, its boot clock reading `boot`. Nothing was
/// judged past a floor the last run stored as it stopped ([`ClockFloor::stopped`]): it is stored
/// again as this boot's, at this reading, before anything judges a lease, so a run that ends
/// without storing its floor is never taken for one that stopped. During an update trial, which
/// keeps `state.json` as it was until it is confirmed, it is stored as not stopped but not as
/// this boot's, so another boot counts the allowance. If it can't be stored, this run judges by it all
/// the same. Only a restart after this run ends before any write works, with the clock set back as
/// well, would then judge a lease by the earlier floor (decision record 0340).
fn started(store: &StateStore, boot_id: Option<&str>, boot: i64) -> Arc<State> {
    let state = store.get();
    let Some(mut f) = state.unifi_clock_floor.clone().filter(|f| f.stopped) else {
        return state;
    };
    f.stopped = false;
    if !store.is_trial() && (f.boot_id.is_none() || f.boot_id.as_deref() != boot_id) {
        f.boot_id = boot_id.map(str::to_owned);
        f.boot_s = boot;
    }
    store.update_held(|s| s.unifi_clock_floor = Some(f));
    store.get()
}

/// Whether the run loop stores `mark` for `held`, given what it stored last: as
/// [`should_persist_floor`] says, and also when `mark` is ahead of the floor a restart in its boot
/// would load from `stored`, as when the wall clock is first synchronised or stepped forward. (A
/// boot whose id can't be read restarts with the allowance, so it needn't be stored for that.) And
/// always when it was lowered below that ([`lowered`]).
fn floor_to_store(held: Option<&Held>, stored: Option<&ClockFloor>, mark: &ClockFloor) -> bool {
    let base = |f: &ClockFloor| f.at.saturating_sub(f.boot_s);
    let behind = |s: &ClockFloor| s.boot_id != mark.boot_id || base(s) < base(mark);
    let ahead = mark.boot_id.is_some() && stored.is_none_or(behind);
    let at = stored.map_or(i64::MIN, |f| f.at);
    should_persist_floor(held, at, mark.at)
        || (held.is_some() && ahead)
        || stored.is_some_and(|s| lowered(s, mark))
}

/// Whether `mark` is below what a restart would load from `stored`: only [`Assignments::correct`] does
/// that. Otherwise the floor just moves on.
fn lowered(stored: &ClockFloor, mark: &ClockFloor) -> bool {
    if stored.boot_id.is_some() && stored.boot_id == mark.boot_id {
        return stored.at.saturating_sub(stored.boot_s) > mark.at.saturating_sub(mark.boot_s);
    }
    stored.at > mark.at
}

/// Stops granting leases ([`Assignments::stop_judging`]) and stores the floor as stopped
/// ([`ClockFloor::stopped`]), so the next boot counts no time past it. Not after a handoff to an
/// update, whose trial may run without storing anything.
pub async fn keep_floor_on_stop(edge: &Edge) {
    edge.assignment.stop_judging();
    if edge.bundles.handed_off() {
        return;
    }
    let assignments = Arc::clone(&edge.assignment);
    let stored = edge.state.update_async(move |s| {
        let mut mark = assignments.floor_mark(Now::read());
        if let Some(m) = &mut mark {
            m.stopped = true;
        }
        keep_floor(s, mark, assignments.held().as_ref().map(|h| &h.lease));
    });
    if let Err(e) = stored.await {
        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
    }
}

/// Stores `floor`, read under the state's lock so that no earlier one follows a later. One that was
/// [`lowered`] waits while another lease than `held`, which showed the right time, is stored: a restart
/// would judge that one by it.
fn keep_floor(s: &mut State, floor: Option<ClockFloor>, held: Option<&AssignmentLease>) {
    let Some(f) = floor else {
        return;
    };
    let other = s.unifi_assignment.as_ref().is_some_and(|l| Some(l) != held);
    if !(other && s.unifi_clock_floor.as_ref().is_some_and(|o| lowered(o, &f))) {
        s.unifi_clock_floor = Some(f);
    }
}

/// Fetches and verifies assignment `lease.id` for `generation`, returning the verified
/// assignment and its raw canonical bytes.
async fn fetch_and_verify(
    edge: &Edge,
    client: &CoreClient,
    lease: &AssignmentLease,
    generation: &str,
) -> Result<(Assignment, bytes::Bytes)> {
    let key = keys::assignment(&edge.identity.fp_path(), &lease.id);
    let bytes = match client.get_object(&key, None, MAX_ASSIGNMENT).await {
        Ok(ObjectReply::Body { bytes, .. }) => bytes,
        Ok(ObjectReply::NotModified) => return Err(anyhow!("core answered 304 to a fetch without an ETag")),
        Err(e) => return Err(anyhow!("fetching the assignment: {e}")),
    };
    let a = verify(&bytes, &lease.id, generation)?;
    Ok((a, bytes))
}

async fn write_file(edge: &Edge, id: String, bytes: bytes::Bytes) -> Result<()> {
    let layout = edge.layout.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let d = dir(&layout);
        fsutil::create_dir_all_mode(&d, 0o700)?;
        fsutil::atomic_write(&d.join(format!("{id}.json")), &bytes, WriteOpts::mode(0o600))?;
        Ok(())
    })
    .await??;
    Ok(())
}

async fn recheck_if_changed(edge: &Edge, before: Option<AssignmentLease>) {
    let after = in_use(edge);
    if after != before {
        edge.heartbeat_now.notify_one();
        if after.as_ref().map(|l| &l.id) != before.as_ref().map(|l| &l.id) {
            crate::network_dns::refresh_ingress(edge);
            edge.dns.listeners.probe.notify_one();
            edge.bypass.recheck_all(edge).await;
        }
    }
}

/// [`fetch_and_verify`] for the running config `config`, if it still runs then.
async fn fetch_for(
    edge: &Edge,
    client: &CoreClient,
    lease: &AssignmentLease,
    generation: &str,
    config: &str,
) -> Result<(Assignment, bytes::Bytes)> {
    let fetched = fetch_and_verify(edge, client, lease, generation).await?;
    if edge.active().config_version.as_deref() != Some(config) {
        return Err(anyhow!("the assignment's configuration is no longer active"));
    }
    Ok(fetched)
}

/// Pre-stages a replacement UniFi assignment before its configuration activates, so the active
/// configuration keeps serving its paired assignment during the fetch and both publish together. The held
/// one stays as it is, in memory and stored, until [`commit_for_activation`].
pub(crate) async fn prepare_for_activation(
    edge: &Edge,
    client: &CoreClient,
    lease: &AssignmentLease,
    generation: &str,
) -> Result<Option<Staged>> {
    if !lease_ok(lease) {
        return Err(anyhow!(
            "the manifest's assignment lease isn't one the edge can hold"
        ));
    }
    if edge
        .assignment
        .held()
        .is_some_and(|h| h.lease.id == lease.id && h.assignment.generation == generation)
    {
        return Ok(None);
    }
    let (a, bytes) = fetch_and_verify(edge, client, lease, generation).await?;
    Ok(Some(Staged {
        lease: lease.clone(),
        assignment: Arc::new(a),
        bytes,
    }))
}

/// Stores an activating target's config and commits its assignment slot right before publishing
/// `ActiveState`.
///
/// Persists a pre-staged replacement's lease and pairing together with the incoming config in one
/// `state.json` update before returning a new config-local [`Slot`], and goes on with it in memory if
/// that fails ([`store_lease`]). `Slot(None)` if no compatible assignment grants under the target
/// configuration.
pub(crate) async fn commit_for_activation(
    edge: &Edge,
    t: &ActivationTarget,
    prev: &ActiveState,
) -> Arc<Slot> {
    if let (Some(staged), Some(canonical)) = (&t.assignment, &t.canonical) {
        let paired = Paired::with(&t.config_version);
        *edge.assignment.unstored() = Some((staged.lease.id.clone(), staged.bytes.clone()));
        let config = (t.config_hash.as_str(), canonical);
        if let Err(e) = store_lease(edge, &staged.lease, &paired, Some(config)).await {
            // The convergence loop tries both again.
            tracing::warn!(
                "storing the config and its assignment: {}",
                crate::diag::cap_chain(&e.error)
            );
            if e.stale {
                return Arc::new(Slot::new(None));
            }
        }
        return Arc::new(Slot::new(Some(Arc::new(Held {
            lease: staged.lease.clone(),
            assignment: Arc::clone(&staged.assignment),
            paired,
            boot_expires: edge.assignment.boot_expires_for(&staged.lease),
        }))));
    }
    if let Some(canonical) = &t.canonical
        && let Err(e) = crate::convergence::store_config(edge, &t.config_hash, canonical).await
    {
        // The convergence loop tries again.
        tracing::warn!("persisting config: {}", crate::diag::cap_chain(&e));
    }
    if !t.config_changed {
        return prev.assignment.clone().unwrap_or_else(|| edge.assignment.slot());
    }
    let target_gen = t.config.policy.unifi.generation();
    if let Some(h) = edge.assignment.held_in(prev)
        && target_gen == Some(h.assignment.generation.as_str())
        && h.paired.grants_under(Some(&t.config_version))
    {
        if prev.config.is_none() {
            return prev.assignment.clone().unwrap_or_else(|| edge.assignment.slot());
        }
        return Arc::new(Slot::new(Some(h)));
    }
    Arc::new(Slot::new(None))
}

/// [`converge`], then the temporary allows again when the assignment in use changed: another
/// one may take a profile away from a device, and none takes them all. The networks first: it
/// names their gateway addresses.
pub async fn converge_and_recheck(
    edge: &Edge,
    client: &CoreClient,
    offer: Option<Offer<'_>>,
    generation: Option<&str>,
) -> Result<()> {
    let before = in_use(edge);
    let r = converge(edge, client, offer, generation).await;
    recheck_if_changed(edge, before).await;
    r
}

/// The assignment lease granting now, as [`have`] without the profile check.
pub(crate) fn in_use(edge: &Edge) -> Option<AssignmentLease> {
    let active = edge.active();
    edge.assignment
        .usable_in(&active, edge.clock.synced(), Now::read())
        .ok()
        .map(|h| h.lease.clone())
}

/// The generation of the active config's UniFi controller, once it has one.
pub fn active_generation(edge: &Edge) -> Option<String> {
    edge.active()
        .config
        .as_ref()
        .and_then(|c| c.policy.unifi.generation().map(str::to_owned))
}

/// Holds or clears `unifi_assignment` for `active`; true while the assignment grants.
fn check_active(edge: &Edge, active: &ActiveState) -> bool {
    let keys = [
        refusal::MISSING,
        refusal::EXPIRED,
        refusal::UNVERIFIABLE,
        refusal::CLOCK_AHEAD,
    ];
    let generation = active.config.as_ref().and_then(|c| c.policy.unifi.generation());
    let state = generation.map(|s| {
        edge.assignment.checked_in(
            active.assignment.as_deref(),
            Some(s),
            active.config_version.as_deref(),
            edge.clock.synced(),
            Now::read(),
        )
    });
    let refused = state.as_ref().and_then(|r| r.as_ref().err());
    let ahead = refused
        .and_then(|(_, h)| h.as_deref())
        .filter(|_| edge.clock.synced())
        .and_then(|h| clock_ahead(h, Now::read()));
    let why = refused.map(|(w, _)| ahead.map_or(*w, |_| refusal::CLOCK_AHEAD));
    // Conflicts the assignment in use no longer has (or all, with none in use) clear.
    crate::dns::assigned::sweep_conflicts(
        edge,
        state
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(|h| &*h.assignment),
    );
    for k in keys {
        if Some(k) != why {
            edge.conditions.clear(UNIFI_ASSIGNMENT, Some(k));
        }
    }
    if let Some(k) = why {
        let h = edge.assignment.held_in(active);
        edge.conditions.set(
            UNIFI_ASSIGNMENT,
            Some(k),
            Some(serde_json::json!({
                "assignment": h.as_ref().map(|h| h.lease.id.clone()),
                "expires_at": h.as_ref().map(|h| h.lease.expires_at),
                "ahead_s": ahead,
            })),
        );
    }
    matches!(state, Some(Ok(_)))
}

/// `have.assignment`: the assignment lease `active` applies now. Only one that grants under
/// `active`'s config, and only once that config serves every profile it names: an assignment that
/// waits for its config isn't applied yet.
pub fn have_in(edge: &Edge, active: &ActiveState) -> Option<AssignmentLease> {
    let rt = active.dns.as_ref()?;
    let h = edge
        .assignment
        .usable_in(active, edge.clock.synced(), Now::read())
        .ok()?;
    let served = h.assignment.profiles().all(|p| rt.profile(p).is_some());
    served.then(|| h.lease.clone())
}

/// `have.assignment` for the edge's current active snapshot.
pub fn have(edge: &Edge) -> Option<AssignmentLease> {
    let active = edge.active();
    have_in(edge, &active)
}

/// Whether `floor` should be persisted to `state.json` for `held` given the last stored floor.
/// Persists once when a lease crosses expiry (so expiry survives restart), and every
/// [`FLOOR_EVERY`] while the lease has not yet durably expired; avoids repeated disk writes while
/// holding an already-expired lease during a Core outage.
fn should_persist_floor(held: Option<&Held>, stored: i64, floor: i64) -> bool {
    let Some(h) = held else {
        return false;
    };
    if floor <= stored {
        return false;
    }
    let already_expired = stored >= h.lease.expires_at;
    let newly_ended = floor >= h.lease.expires_at && !already_expired;
    newly_ended || (!already_expired && floor.saturating_sub(stored) >= FLOOR_EVERY)
}

/// Keeps `unifi_assignment` current: on every change, clock change, when the lease ends and
/// every [`CHECK_EVERY`]. Once none grants and one did since the last look (its lease ended, the
/// clock can't be trusted, it was dropped), the temporary allows are checked again; a change to
/// another assignment that grants is [`converge_and_recheck`]'s. The time it
/// was judged at is stored when the lease ends, every [`FLOOR_EVERY`] and when the wall clock moves
/// it past what a restart would load.
pub async fn run(edge: Arc<Edge>) -> Result<()> {
    let mut clock = edge.clock.subscribe();
    let mut seen: Option<(AssignmentLease, bool)> = None;
    let mut asked = None;
    loop {
        // Taken before the check, which notes it again while a lease grants: what is judged to grant
        // after this is seen by the next look.
        let granted = edge.assignment.granted.swap(false, SeqCst);
        // Release the ActiveState snapshot before awaiting so replaced bundles can free promptly.
        let (grants, held) = {
            let active = edge.active();
            let held = edge.assignment.held_in(&active);
            if let Some(h) = &held {
                edge.assignment.correct(h, edge.clock.synced(), Now::read());
            }
            (check_active(&edge, &active), held)
        };
        if let Some(h) = &held
            && edge
                .assignment
                .wants_read(h, edge.clock.synced(), Now::read(), &mut asked)
        {
            edge.controller.hint();
        }
        let now_seen = held.as_ref().map(|h| (h.lease.clone(), grants));
        if seen != now_seen {
            edge.heartbeat_now.notify_one();
        }
        if granted && !grants {
            edge.bypass.recheck_all(&edge).await;
        }
        seen = now_seen;
        let now = Now::read();
        let stored = edge.state.get().unifi_clock_floor.clone();
        if let Some(mark) = edge.assignment.floor_mark(now)
            && floor_to_store(held.as_deref(), stored.as_ref(), &mark)
        {
            let (assignments, held) = (Arc::clone(&edge.assignment), held.clone());
            let stored = edge.state.update_async(move |s| {
                let mark = assignments.floor_mark(Now::read());
                keep_floor(s, mark, held.as_ref().map(|h| &h.lease));
            });
            if let Err(e) = stored.await {
                tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
            }
        }
        // Wake when the lease ends, not up to a check later. By the time now: saving takes as long as
        // the disk does, and the lease may have ended meanwhile.
        let now = Now::read();
        let judged = edge.assignment.time(now);
        let synced = edge.clock.synced();
        let wait = held
            .filter(|_| grants)
            .and_then(|h| {
                let left = if synced {
                    h.lease.expires_at.saturating_sub(judged)
                } else {
                    h.boot_expires?.saturating_sub(now.boot)
                };
                Some(u64::try_from(left).unwrap_or(0))
            })
            .map_or(CHECK_EVERY, |s| CHECK_EVERY.min(Duration::from_secs(s)));
        tokio::select! {
            () = edge.assignment.changed.notified() => {}
            r = clock.changed() => { if r.is_err() { tokio::time::sleep(CHECK_EVERY).await; } }
            () = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C1: &str = "c1";

    #[test]
    fn an_assignment_over_the_size_limit_is_refused() {
        let mut bytes = serde_json::to_vec(&*held("a", C1, 0, 1).unwrap().assignment).unwrap();
        bytes.resize(usize::try_from(MAX_ASSIGNMENT).unwrap(), b' ');
        assert!(verify(&bytes, &picket_api::ids::object_id(&bytes), C1).is_ok());
        bytes.push(b' ');
        assert!(verify(&bytes, &picket_api::ids::object_id(&bytes), C1).is_err());
    }

    fn lease(id: &str, expires_at: i64) -> AssignmentLease {
        AssignmentLease {
            id: id.into(),
            observed_at: expires_at - 3600,
            expires_at,
            read_id: None,
        }
    }

    fn held(id: &str, generation: &str, observed_at: i64, expires_at: i64) -> Option<Held> {
        Some(Held {
            lease: AssignmentLease {
                id: id.into(),
                observed_at,
                expires_at,
                read_id: None,
            },
            assignment: Arc::new(Assignment {
                generation: generation.into(),
                ..Default::default()
            }),
            paired: Paired::with(C1),
            boot_expires: None,
        })
    }

    /// A wall clock and a boot clock that agree.
    fn at(t: i64) -> Now {
        Now { wall: t, boot: t }
    }

    #[test]
    fn an_assignment_grants_only_while_its_lease_holds_on_a_synced_clock() {
        let a = Assignments::default();
        let s1 = Some("s1");
        assert_eq!(
            a.usable(s1, Some(C1), true, at(100)).unwrap_err(),
            refusal::MISSING
        );
        a.store(held(&"a".repeat(64), "s1", 0, 1000));
        assert!(a.usable(s1, Some(C1), true, at(999)).is_ok());
        assert_eq!(
            a.usable(s1, Some(C1), false, at(999)).unwrap_err(),
            refusal::UNVERIFIABLE
        );
        // Only under the active config's controller generation.
        assert_eq!(
            a.usable(Some("s2"), Some(C1), true, at(999)).unwrap_err(),
            refusal::MISSING
        );
        assert_eq!(
            a.usable(None, Some(C1), true, at(999)).unwrap_err(),
            refusal::MISSING
        );
        assert_eq!(
            a.usable(s1, Some(C1), true, at(1000)).unwrap_err(),
            refusal::EXPIRED
        );
    }

    /// A lease ends by the latest synchronised time it was judged at, carried forward by the boot
    /// clock: a wall clock set back, or one that wakes from suspend behind, doesn't stretch it,
    /// and a clock behind the read the lease rests on can't grant.
    #[test]
    fn time_only_moves_forward_for_a_lease() {
        let s1 = Some("s1");
        let a = Assignments::default();
        a.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert!(a.usable(s1, Some(C1), true, Now { wall: 900, boot: 10 }).is_ok());
        assert_eq!(a.floor(Now { wall: 0, boot: 10 }), Some(900));
        // Set back 100 s, 50 s later: judged at 950, not 850.
        assert!(a.usable(s1, Some(C1), true, Now { wall: 850, boot: 60 }).is_ok());
        assert_eq!(a.time(Now { wall: 850, boot: 60 }), 950);
        assert_eq!(
            a.usable(s1, Some(C1), true, Now { wall: 860, boot: 110 })
                .unwrap_err(),
            refusal::EXPIRED,
            "its end comes by the boot clock"
        );
        // A suspend the wall clock wakes from behind: the boot clock counted it.
        let b = Assignments::default();
        b.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert!(b.usable(s1, Some(C1), true, Now { wall: 900, boot: 10 }).is_ok());
        assert_eq!(
            b.usable(s1, Some(C1), true, Now { wall: 901, boot: 310 })
                .unwrap_err(),
            refusal::EXPIRED
        );
        // Once ended, a clock set back doesn't revive it.
        assert_eq!(
            b.usable(s1, Some(C1), true, Now { wall: 600, boot: 311 })
                .unwrap_err(),
            refusal::EXPIRED
        );
        // Before its read (past the skew allowed): unverifiable.
        let c = Assignments::default();
        c.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert!(c.usable(s1, Some(C1), true, at(500 - MAX_SKEW_S)).is_ok());
        assert_eq!(
            c.usable(s1, Some(C1), true, at(499 - MAX_SKEW_S)).unwrap_err(),
            refusal::UNVERIFIABLE
        );
        // An unsynchronised clock moves nothing.
        let d = Assignments::default();
        d.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert_eq!(
            d.usable(s1, Some(C1), false, Now { wall: 5000, boot: 0 })
                .unwrap_err(),
            refusal::UNVERIFIABLE
        );
        assert!(d.usable(s1, Some(C1), true, Now { wall: 600, boot: 0 }).is_ok());
        // A later lease from a later read grants again.
        b.store(held(&"a".repeat(64), "s1", 1300, 2000));
        assert!(
            b.usable(
                s1,
                Some(C1),
                true,
                Now {
                    wall: 1301,
                    boot: 312
                }
            )
            .is_ok()
        );
    }

    /// Across a restart in the same boot the stored time continues exactly by the boot clock;
    /// after a reboot (or a boot unknown) it counts as the most the edge could have run past it
    /// unstored, so a lease ends early, never late.
    #[test]
    fn a_restart_never_stretches_a_lease() {
        let s1 = Some("s1");
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let a = Assignments::load_at(&layout, &State::default(), Some("b1".into()), 0);
        a.store(held(&"a".repeat(64), "s1", 500, 1100));
        assert!(
            a.usable(
                s1,
                Some(C1),
                true,
                Now {
                    wall: 1000,
                    boot: 100
                }
            )
            .is_ok()
        );
        let mark = a.floor_mark(Now { wall: 0, boot: 100 }).unwrap();
        assert_eq!(
            mark,
            ClockFloor {
                at: 1000,
                boot_id: Some("b1".into()),
                boot_s: 100,
                stopped: false
            }
        );
        let state = State {
            unifi_clock_floor: Some(mark),
            ..Default::default()
        };
        // The same boot, 60 s on, the wall clock set back: judged at 1060.
        let same = Assignments::load_at(&layout, &state, Some("b1".into()), 160);
        same.store(held(&"a".repeat(64), "s1", 500, 1100));
        assert!(
            same.usable(s1, Some(C1), true, Now { wall: 700, boot: 160 })
                .is_ok()
        );
        assert_eq!(same.time(Now { wall: 700, boot: 160 }), 1060);
        assert_eq!(
            same.usable(s1, Some(C1), true, Now { wall: 700, boot: 200 })
                .unwrap_err(),
            refusal::EXPIRED
        );
        // Another boot: at least FLOOR_EVERY and a check past what was stored.
        for boot_id in [Some("b2".to_string()), None] {
            let other = Assignments::load_at(&layout, &state, boot_id, 5);
            let judged = 1000 + FLOOR_EVERY + CHECK_EVERY_S;
            assert_eq!(other.time(Now { wall: 900, boot: 5 }), judged);
            other.store(held(&"a".repeat(64), "s1", 500, judged));
            assert_eq!(
                other
                    .usable(s1, Some(C1), true, Now { wall: 1001, boot: 5 })
                    .unwrap_err(),
                refusal::EXPIRED
            );
            other.store(held(&"a".repeat(64), "s1", 500, judged + 1));
            assert!(
                other
                    .usable(s1, Some(C1), true, Now { wall: 1001, boot: 5 })
                    .is_ok()
            );
        }
        // One that was lowered isn't stored beside another lease than the one that showed the time.
        let lease = |t: i64| held(&"a".repeat(64), "s1", t, t + 500).unwrap().lease;
        let low = ClockFloor {
            at: 500,
            boot_id: Some("b1".into()),
            boot_s: 100,
            stopped: false,
        };
        let kept = |stored: Option<AssignmentLease>| {
            let mut s = State {
                unifi_assignment: stored,
                ..state.clone()
            };
            keep_floor(&mut s, Some(low.clone()), Some(&lease(1)));
            s.unifi_clock_floor.unwrap().at
        };
        assert_eq!(kept(Some(lease(2))), 1000);
        assert_eq!((kept(Some(lease(1))), kept(None)), (500, 500));
    }

    /// The running config keeps granting when another is offered, even if pairing with it alone was
    /// never saved; one the lease wasn't paired with gains nothing.
    #[test]
    fn an_offer_keeps_the_running_configs_pairing() {
        let held = Paired {
            config: Some("a".into()),
            next: Some("b".into()),
        };
        assert_eq!(held.offered("b", Some("b")), Paired::with("b"));
        let p = held.offered("c", Some("b"));
        assert!(p.grants_under(Some("b")) && p.grants_under(Some("c")));
        assert!(!p.grants_under(Some("a")));
        let p = held.offered("c", Some("x"));
        assert!(!p.grants_under(Some("x")) && p.grants_under(Some("a")));
    }

    /// A lease grants under the config it was paired with, and under the one a later manifest
    /// pairs it with before that one runs; never under another, or under no config.
    #[test]
    fn a_lease_grants_only_under_a_paired_config() {
        let a = Assignments::default();
        let s1 = Some("s1");
        a.store(held(&"a".repeat(64), "s1", 0, 1000));
        assert!(a.usable(s1, Some(C1), true, at(10)).is_ok());
        assert_eq!(
            a.usable(s1, Some("c2"), true, at(10)).unwrap_err(),
            refusal::MISSING
        );
        assert_eq!(a.usable(s1, None, true, at(10)).unwrap_err(), refusal::MISSING);
        let both = Paired {
            config: Some(C1.into()),
            next: Some("c2".into()),
        };
        assert!(both.grants_under(Some(C1)) && both.grants_under(Some("c2")));
        assert!(!both.grants_under(Some("c3")) && !both.grants_under(None));
        assert!(!Paired::default().grants_under(None));
        assert!(!Paired::default().grants_under(Some(C1)));
    }

    /// The boot clock runs.
    #[test]
    fn the_boot_clock_reads() {
        let a = Now::read();
        assert!(a.boot > 0);
        assert!(Now::read().boot >= a.boot);
    }

    #[test]
    fn leases_are_bounded() {
        let id = "b".repeat(64);
        assert!(lease_ok(&lease(&id, 10_000)));
        assert!(!lease_ok(&AssignmentLease {
            id: id.clone(),
            observed_at: 10,
            expires_at: 10,
            read_id: None,
        }));
        assert!(!lease_ok(&AssignmentLease {
            id: id.clone(),
            observed_at: 0,
            expires_at: i64::try_from(MAX_MAX_AGE_S).unwrap() + 1,
            read_id: None,
        }));
        assert!(!lease_ok(&lease("../x", 10_000)));
    }

    #[test]
    fn stored_assignments_reload_verified_and_keep_their_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let a = Assignment {
            generation: "s1".into(),
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&a).unwrap();
        let id = picket_api::ids::object_id(&bytes);
        assert!(verify(&bytes, &id, "s1").is_ok());
        assert!(verify(&bytes, &id, "s2").is_err(), "another generation's");
        assert!(
            verify(&bytes, &"0".repeat(64), "s1").is_err(),
            "not the one named"
        );
        std::fs::create_dir_all(dir(&layout)).unwrap();
        std::fs::write(dir(&layout).join(format!("{id}.json")), &bytes).unwrap();
        let state = State {
            unifi_assignment: Some(lease(&id, 5000)),
            unifi_assignment_paired: Some(Paired::with(C1)),
            ..Default::default()
        };
        let loaded = Assignments::load(&layout, &state);
        let held = loaded.held().unwrap();
        assert_eq!(held.lease.expires_at, 5000, "a restart never renews the lease");
        assert_eq!(held.assignment.generation, "s1");
        assert_eq!(held.paired, Paired::with(C1), "and grants under the same configs");
        assert!(loaded.usable(Some("s1"), Some(C1), true, at(2000)).is_ok());
        assert_eq!(
            loaded.usable(Some("s1"), Some("c2"), true, at(2000)).unwrap_err(),
            refusal::MISSING
        );
        let unpaired = State {
            unifi_assignment_paired: None,
            ..state.clone()
        };
        assert_eq!(
            Assignments::load(&layout, &unpaired)
                .usable(Some("s1"), Some(C1), true, at(2000))
                .unwrap_err(),
            refusal::MISSING,
            "a lease stored without its pairing grants under no config"
        );
        std::fs::write(dir(&layout).join(format!("{id}.json")), b"{}").unwrap();
        assert!(
            Assignments::load(&layout, &state).held().is_none(),
            "a changed file isn't used"
        );
    }

    #[test]
    fn unsynced_boot_read_ages_on_boottime_while_pre_reboot_stays_unverifiable() {
        let a = Assignments::default();
        let s1 = Some("s1");
        let id = "c".repeat(64);

        // Pre-reboot persisted lease (no boot_expires) stays strictly fail-closed while unsynced.
        let mut pre_reboot = held(&id, "s1", 1_000, 1_300).unwrap();
        pre_reboot.lease.read_id = Some("read-pre".into());
        pre_reboot.boot_expires = None;
        a.store(Some(pre_reboot));
        assert_eq!(
            a.usable(
                s1,
                Some(C1),
                false,
                Now {
                    wall: 1_010,
                    boot: 20
                }
            )
            .unwrap_err(),
            refusal::UNVERIFIABLE
        );

        // A complete read started in this boot at boot=10s with a 300s lease grants while unsynced
        // until boot=310s, even if the unsynced wall clock is far in the past (e.g. 1970).
        a.record_boot_read("read-boot", 10);
        let l = AssignmentLease {
            id: id.clone(),
            observed_at: 1_700_000_000,
            expires_at: 1_700_000_300,
            read_id: Some("read-boot".into()),
        };
        let boot_exp = a.boot_expires_for(&l);
        assert_eq!(boot_exp, Some(310));
        a.store(Some(Held {
            lease: l,
            assignment: Arc::new(Assignment {
                generation: "s1".into(),
                ..Default::default()
            }),
            paired: Paired::with(C1),
            boot_expires: boot_exp,
        }));
        assert!(a.usable(s1, Some(C1), false, Now { wall: 50, boot: 309 }).is_ok());
        assert_eq!(
            a.usable(s1, Some(C1), false, Now { wall: 50, boot: 310 })
                .unwrap_err(),
            refusal::EXPIRED
        );
        // Once NTP syncs, wall-clock validation takes over seamlessly.
        assert!(
            a.usable(
                s1,
                Some(C1),
                true,
                Now {
                    wall: 1_700_000_100,
                    boot: 110,
                }
            )
            .is_ok()
        );
        assert_eq!(
            a.usable(
                s1,
                Some(C1),
                true,
                Now {
                    wall: 1_700_000_300,
                    boot: 110,
                }
            )
            .unwrap_err(),
            refusal::EXPIRED
        );
    }

    #[test]
    fn expired_lease_floor_persists_once_and_survives_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path().to_path_buf());
        let id = "d".repeat(64);
        let expires_at = 2_000;
        let h = held(&id, "g1", 1_000, expires_at).unwrap();

        // While unexpired, persist only on FLOOR_EVERY intervals.
        assert!(!should_persist_floor(Some(&h), 1_500, 1_515));
        assert!(should_persist_floor(Some(&h), 1_000, 1_900));
        // Crossing expiry persists immediately even within FLOOR_EVERY.
        assert!(should_persist_floor(Some(&h), 1_900, 2_000));
        // Once expiry is durably stored (stored >= expires_at), subsequent ticks do not rewrite.
        assert!(!should_persist_floor(Some(&h), 2_000, 2_015));
        assert!(!should_persist_floor(Some(&h), 2_000, 2_000 + FLOOR_EVERY + 60));
        // A newer lease with a later expiry resumes floor persistence.
        let renewed = held(&id, "g1", 2_000, 5_000).unwrap();
        assert!(!should_persist_floor(Some(&renewed), 2_000, 2_015));
        assert!(should_persist_floor(Some(&renewed), 2_000, 2_000 + FLOOR_EVERY));

        // Durable expiry survives restart (both same boot and new boot) even if wall clock steps back.
        let bytes = h.assignment.canonical_bytes();
        let file_id = picket_api::ids::object_id(&bytes);
        let mut lease_on_disk = h.lease.clone();
        lease_on_disk.id = file_id.clone();
        std::fs::create_dir_all(dir(&layout)).unwrap();
        std::fs::write(dir(&layout).join(format!("{file_id}.json")), &bytes).unwrap();
        let mut st = State {
            unifi_assignment: Some(lease_on_disk),
            unifi_assignment_paired: Some(Paired::with(C1)),
            ..State::default()
        };
        keep_floor(
            &mut st,
            Some(ClockFloor {
                at: 2_000,
                boot_id: Some("boot-1".into()),
                boot_s: 100,
                stopped: false,
            }),
            None,
        );
        let reloaded = Assignments::load_at(&layout, &st, Some("boot-1".into()), 110);
        assert_eq!(
            reloaded
                .usable(
                    Some("g1"),
                    Some(C1),
                    true,
                    Now {
                        wall: 1_500,
                        boot: 110
                    }
                )
                .unwrap_err(),
            refusal::EXPIRED,
            "expired lease must stay expired across same-boot restart"
        );
        let rebooted = Assignments::load_at(&layout, &st, Some("boot-2".into()), 10);
        assert_eq!(
            rebooted
                .usable(
                    Some("g1"),
                    Some(C1),
                    true,
                    Now {
                        wall: 1_500,
                        boot: 10
                    }
                )
                .unwrap_err(),
            refusal::EXPIRED,
            "expired lease must stay expired across reboot"
        );
    }

    /// The allowance a reboot after an unclean stop counts past the stored floor.
    const ALLOWANCE: i64 = FLOOR_EVERY + CHECK_EVERY_S;

    /// A simulated gateway for the clock floor: real time, its `state.json`, the stored
    /// assignment, and the edge's starts, runs and stops on it.
    struct Gateway {
        _tmp: tempfile::TempDir,
        layout: DataLayout,
        store: StateStore,
        /// The stored assignment's id.
        id: String,
        /// Real (Unix) time now, which a synchronised wall clock reads.
        real: i64,
        /// How far the wall clock, synchronised all the same, is ahead of real time.
        ahead: i64,
        /// Core's clock is ahead as well, so it takes the edge's reads.
        core_too: bool,
        /// Complete controller reads so far.
        reads: u32,
        /// The current boot's id (`None` when it can't be read) and the real time it began.
        boot: (Option<String>, i64),
        boots: u32,
        /// The lease a controller read gives, seconds.
        max_age: i64,
    }

    impl Gateway {
        const REFRESH_S: i64 = 120;

        fn new(max_age: i64) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let layout = DataLayout::new(tmp.path());
            let store = StateStore::load(&layout.state_json()).unwrap();
            let bytes = held("x", "s1", 0, 1).unwrap().assignment.canonical_bytes();
            let id = picket_api::ids::object_id(&bytes);
            std::fs::create_dir_all(dir(&layout)).unwrap();
            std::fs::write(dir(&layout).join(format!("{id}.json")), &bytes).unwrap();
            let real = 1_800_000_000;
            Self {
                _tmp: tmp,
                layout,
                store,
                id,
                real,
                ahead: 0,
                core_too: false,
                reads: 0,
                boot: (Some("boot-0".into()), real),
                boots: 0,
                max_age,
            }
        }

        fn now(&self) -> Now {
            Now {
                wall: self.real + self.ahead,
                boot: self.real - self.boot.1,
            }
        }

        fn floor(&self) -> ClockFloor {
            self.store.get().unifi_clock_floor.clone().unwrap()
        }

        /// Shuts down for `down_s`, then boots (its id known or not) and waits `start_s` for the
        /// edge to start.
        fn reboot(&mut self, down_s: i64, start_s: i64, known_id: bool) {
            self.real += down_s;
            self.boots += 1;
            self.boot = (known_id.then(|| format!("boot-{}", self.boots)), self.real);
            self.real += start_s;
        }

        /// Starts the edge as [`Assignments::load_on_start`] does, in the current boot.
        fn start(&self) -> Arc<Assignments> {
            let boot = self.now().boot;
            let state = started(&self.store, self.boot.0.as_deref(), boot);
            Assignments::load_at(&self.layout, &state, self.boot.0.clone(), boot)
        }

        /// Stops the edge cleanly, as [`keep_floor_on_stop`] does.
        fn stop(&self, a: &Assignments) {
            a.stop_judging();
            let mut mark = a.floor_mark(self.now()).unwrap();
            mark.stopped = true;
            let held = a.held().map(|h| h.lease.clone());
            self.store
                .update(|s| keep_floor(s, Some(mark), held.as_ref()))
                .unwrap();
        }

        /// How far the time leases are judged by is ahead of real time.
        fn lead(&self, a: &Assignments) -> i64 {
            a.time(self.now()) - self.real
        }

        /// A complete controller read now, and the lease core issues for it. Core dates the read of a
        /// clock that isn't synchronised (`dated`).
        fn issue(&mut self, a: &Assignments, dated: Option<i64>) -> AssignmentLease {
            let now = self.now();
            let observed = dated.unwrap_or(now.wall);
            self.reads += 1;
            let read_id = format!("read-{}", self.reads);
            a.record_boot_read(&read_id, now.boot);
            let mut lease = held(&self.id, "s1", observed, observed + self.max_age)
                .unwrap()
                .lease;
            lease.read_id = Some(read_id);
            lease
        }

        /// Takes and stores a lease as `converge` and `write_lease` do.
        fn take(&self, a: &Assignments, lease: AssignmentLease, synced: bool) {
            let now = self.now();
            if a.held()
                .is_some_and(|o| superseded(&lease, &o.lease, synced, now))
            {
                return;
            }
            let mut h = held(&self.id, "s1", 0, 1).unwrap();
            h.boot_expires = a.boot_expires_for(&lease);
            h.lease = lease.clone();
            let paired = h.paired.clone();
            self.store
                .update(|s| {
                    keep_floor(s, a.floor_mark(now), Some(&lease));
                    s.unifi_assignment = Some(lease);
                    s.unifi_assignment_paired = Some(paired);
                })
                .unwrap();
            a.store(Some(h));
        }

        fn read_dated(&mut self, a: &Assignments, dated: Option<i64>) {
            let lease = self.issue(a, dated);
            self.take(a, lease, dated.is_none());
        }

        fn read(&mut self, a: &Assignments) {
            self.read_dated(a, None);
        }

        /// Whether the held lease grants now.
        fn grants(&self, a: &Assignments) -> bool {
            a.usable(Some("s1"), Some(C1), true, self.now()).is_ok()
        }

        /// Runs the edge for `run_s`, as `run` and `converge` do: a check every [`CHECK_EVERY`],
        /// the clock synchronised `sync_after` seconds in (never with `None`), and from
        /// `read_after` on a complete controller read every [`Self::REFRESH_S`] that takes a
        /// fresh lease and stores it with the floor. Returns each refusal of a held lease on the
        /// synchronised clock. While only this clock is ahead, core takes no read.
        fn run(
            &mut self,
            a: &Assignments,
            run_s: i64,
            sync_after: Option<i64>,
            read_after: i64,
        ) -> Vec<&'static str> {
            let start = self.real;
            let mut next_read = start + read_after;
            let mut refused = Vec::new();
            loop {
                let now = self.now();
                let synced = sync_after.is_some_and(|s| self.real - start >= s);
                if synced && self.real >= next_read && (self.ahead == 0 || self.core_too) {
                    self.read(a);
                    next_read = self.real + Self::REFRESH_S;
                }
                if let Some(h) = a.held() {
                    a.correct(&h, synced, now);
                }
                if synced
                    && a.held().is_some()
                    && let Err(why) = a.usable(Some("s1"), Some(C1), true, now)
                {
                    refused.push(why);
                }
                let stored = self.store.get().unifi_clock_floor.clone();
                if let Some(mark) = a.floor_mark(now)
                    && floor_to_store(a.held().as_deref(), stored.as_ref(), &mark)
                {
                    let held = a.held().map(|h| h.lease.clone());
                    self.store
                        .update(|s| keep_floor(s, Some(mark), held.as_ref()))
                        .unwrap();
                }
                if self.real - start >= run_s {
                    return refused;
                }
                self.real += CHECK_EVERY_S;
            }
        }
    }

    /// The field report's reboots, each a clean stop: the next boot continues from the floor the
    /// edge stored as it stopped, so the time leases are judged by never runs ahead of real time,
    /// and the shortest lease keeps granting, the saved one from the start and every fresh one
    /// between reads, however many reboots and however quick.
    #[test]
    fn clean_reboots_never_move_the_floor_ahead() {
        let mut g = Gateway::new(i64::try_from(picket_api::unifi::MIN_MAX_AGE_S).unwrap());
        let mut a = g.start();
        let refused = g.run(&a, 300, Some(5), 5);
        assert!(refused.is_empty(), "{refused:?}");
        for boot in 1..=20 {
            let judged = a.floor(g.now()).unwrap();
            g.stop(&a);
            g.reboot(5, 5, true);
            a = g.start();
            assert_eq!(a.floor(g.now()), Some(judged), "boot {boot}");
            assert!(!g.floor().stopped, "boot {boot}");
            let refused = g.run(&a, 300, Some(5), 70);
            assert!(refused.is_empty(), "boot {boot}: {refused:?}");
            assert_eq!(g.lead(&a), 0, "boot {boot}");
        }
        // The floor a clean stop stored is this boot's once taken, and the clock synchronised 10
        // minutes later moves it: a restart in this boot after a crash continues exactly, before
        // a read or FLOOR_EVERY stored it.
        g.stop(&a);
        g.reboot(600, 5, true);
        a = g.start();
        assert!(g.run(&a, 30, Some(5), 70).is_empty());
        assert!(g.lead(&a) == 0 && a.floor(g.now()) == Some(g.real));
        let judged = a.floor(g.now()).unwrap();
        g.real += 2;
        a = g.start();
        assert_eq!(a.floor(g.now()), Some(judged + 2));
    }

    /// Every way a run ends and the next starts: a clean stop or not, then a restart in the same
    /// boot, a reboot or a reboot whose id can't be read, and long, short or never synchronised
    /// runs. A restart in the same boot continues the floor exactly; a reboot continues from the
    /// floor stored as the edge stopped cleanly, and otherwise counts the whole allowance past
    /// what was stored, also after a start that followed a clean stop.
    #[test]
    fn every_start_continues_the_floor_or_counts_the_allowance() {
        let mut g = Gateway::new(86_400);
        let mut a = g.start();
        assert!(g.run(&a, 60, Some(5), 5).is_empty());
        for clean in [true, false] {
            for (down, new_id) in [(Some(60), true), (None, true), (Some(60), false), (None, false)] {
                for (run_s, sync) in [(2 * 3600, Some(5)), (30, Some(0)), (20, None)] {
                    let case = format!("clean {clean}, down {down:?}, new id {new_id}, run {run_s}");
                    let stop = g.now();
                    let judged = a.floor(stop).unwrap();
                    let stored = g.floor();
                    assert!(!stored.stopped, "{case}");
                    if clean {
                        g.stop(&a);
                    }
                    match down {
                        None => g.real += 2,
                        Some(d) => g.reboot(d, 45, new_id),
                    }
                    // A restart in a boot whose id can't be read counts as another boot. So does a
                    // clean stop's floor, which can't be stored as that boot's.
                    let known = g.boot.0.is_some();
                    let same = down.is_none() && known;
                    a = g.start();
                    let now = g.now();
                    let expected = match (clean, same) {
                        (true, true) => judged + 2,
                        (true, false) if known => judged,
                        (true, false) => judged + ALLOWANCE,
                        (false, true) => stored.at + now.boot - stored.boot_s,
                        (false, false) => stored.at + ALLOWANCE,
                    };
                    assert_eq!(a.floor(now), Some(expected), "{case}");
                    assert!(expected >= judged, "{case}");
                    assert!(!g.floor().stopped, "{case}");
                    let refused = g.run(&a, run_s, sync, 70);
                    assert!(refused.is_empty(), "{case}: {refused:?}");
                }
            }
        }
    }

    /// A moment of a clock that is ahead, by less or more than a lease lasts and also with core's
    /// clock ahead: DNS is back at the next look in the same run, and with the next read after a
    /// restart, a reboot (its id known or not) and a clean stop, while the clock is ahead or after.
    #[test]
    fn a_clock_that_was_ahead_for_a_moment_leaves_nothing_behind() {
        const DAY: i64 = 86_400;
        #[derive(Clone, Copy, Debug)]
        enum Then {
            Goes,
            Restarts,
            Reboots(bool),
        }
        for ahead in [3 * 3600, 365 * DAY] {
            for then in [
                Then::Goes,
                Then::Restarts,
                Then::Reboots(true),
                Then::Reboots(false),
            ] {
                for (clean, right_first, core_too) in [
                    (false, true, false),
                    (true, false, false),
                    (false, false, true),
                    (true, true, true),
                ] {
                    let case = format!("{ahead} {then:?} clean {clean} first {right_first} core {core_too}");
                    let mut g = Gateway::new(DAY);
                    let mut a = g.start();
                    assert!(g.run(&a, 15, Some(0), 0).is_empty(), "{case}");
                    (g.ahead, g.core_too) = (ahead, core_too);
                    let refused = g.run(&a, 15, Some(0), 5);
                    let over = ahead > DAY;
                    assert_eq!(refused.contains(&refusal::EXPIRED), over, "{case}");
                    if right_first {
                        g.ahead = 0;
                    }
                    if clean && !matches!(then, Then::Goes) {
                        g.stop(&a);
                    }
                    match then {
                        Then::Goes => {}
                        Then::Restarts => g.real += 2,
                        Then::Reboots(known) => g.reboot(60, 45, known),
                    }
                    g.ahead = 0;
                    if !matches!(then, Then::Goes) {
                        a = g.start();
                    } else if !core_too {
                        g.run(&a, 0, Some(0), 5);
                        assert!(g.grants(&a), "{case}: the lease from before the step still holds");
                    }
                    // The next read, then ordinary ones.
                    g.run(&a, CHECK_EVERY_S, Some(0), 0);
                    assert!(
                        g.grants(&a) && g.lead(&a) <= MAX_SKEW_S,
                        "{case}: lead {}",
                        g.lead(&a)
                    );
                    let refused = g.run(&a, 150, Some(0), 5);
                    assert!(refused.is_empty(), "{case}: {refused:?}");
                    // The corrected floor is what the next start loads, after a stop too.
                    g.real += 2;
                    a = g.start();
                    assert!(g.lead(&a) <= MAX_SKEW_S + ALLOWANCE, "{case}: {}", g.lead(&a));
                    assert!(g.grants(&a), "{case}");
                    g.stop(&a);
                    g.reboot(60, 45, true);
                    a = g.start();
                    assert!(g.grants(&a) && g.lead(&a) <= MAX_SKEW_S + ALLOWANCE, "{case}");
                }
            }
        }
    }

    /// Once the clock is right again, the edge asks for the read that corrects the time if none of this boot
    /// has: once for a lease, however often the clock jumps, and not for one that has really ended.
    #[test]
    fn a_corrected_clock_asks_for_one_read() {
        const LIFE: i64 = 86_400;
        let mut g = Gateway::new(LIFE);
        let mut a = g.start();
        g.run(&a, 15, Some(0), 0);
        let mut asked = None;
        let mut wants = |g: &Gateway, a: &Assignments, synced| {
            a.usable(Some("s1"), Some(C1), synced, g.now()).ok();
            a.wants_read(&a.held().unwrap(), synced, g.now(), &mut asked)
        };
        g.ahead = 2 * LIFE;
        assert!(!wants(&g, &a, true), "ahead");
        g.ahead = 0;
        assert!(!wants(&g, &a, true), "this boot's read corrects the time");

        g.reboot(60, 45, true);
        a = g.start();
        assert!(!wants(&g, &a, true), "the stored lease grants");
        for jump in 0..5 {
            g.ahead = 2 * LIFE;
            assert!(!wants(&g, &a, true), "ahead, jump {jump}");
            g.ahead = 0;
            assert!(!g.grants(&a), "jump {jump}");
            assert!(!wants(&g, &a, false), "not known to be right, jump {jump}");
            assert_eq!(wants(&g, &a, true), jump == 0, "jump {jump}");
            g.real += CHECK_EVERY_S;
        }
        g.run(&a, 0, Some(0), 0);
        assert!(g.grants(&a), "the read corrects it");
        assert!(!wants(&g, &a, true));

        // Another lease from before the boot, which then really ends.
        g.reboot(60, 45, true);
        a = g.start();
        g.ahead = 2 * LIFE;
        assert!(!wants(&g, &a, true));
        g.ahead = 0;
        g.real += LIFE;
        assert!(!wants(&g, &a, true), "ended by the clock too");
    }

    /// The correction stretches nothing. The lease that shows it ends when its lifetime since the read is
    /// over by the boot clock, whatever the wall clock does after, also after a restart. A lease that
    /// ended while the clock was wrong stays ended, and one from before the boot corrects nothing.
    #[test]
    fn a_correction_stretches_no_lease() {
        const LIFE: i64 = 3600;
        let mut g = Gateway::new(LIFE);
        let a = g.start();
        g.run(&a, 0, Some(0), 0);
        let end = g.real + LIFE;
        for _ in 0..3 {
            g.ahead = 5 * LIFE;
            assert!(!g.grants(&a));
            g.ahead = 0;
            g.run(&a, 0, Some(0), LIFE);
            assert!(g.grants(&a) && g.lead(&a) == 0);
            // Set back wrongly right after: the time stays where the lease's age says.
            g.ahead = -30;
            g.run(&a, 0, Some(0), LIFE);
            assert_eq!(g.lead(&a), 0);
            g.real += 60;
        }
        let state = g.store.get();
        for restart in [false, true] {
            let b = if restart { g.start() } else { Arc::clone(&a) };
            g.real = end - 1;
            assert!(g.grants(&b), "restart {restart}");
            g.real = end;
            g.run(&b, 0, Some(0), LIFE);
            assert!(!g.grants(&b), "restart {restart}");
            g.real = end - 200;
        }
        assert!(!state.unifi_clock_floor.as_ref().unwrap().stopped);

        // Put back too far, to a time after the read: the lease's age counts, not the wall clock.
        let mut g = Gateway::new(LIFE);
        let a = g.start();
        g.run(&a, 0, Some(0), 0);
        let end = g.real + LIFE;
        g.real += 1000;
        g.ahead = 5 * LIFE;
        assert!(!g.grants(&a));
        g.ahead = -900;
        g.run(&a, 0, Some(0), LIFE);
        assert!(g.grants(&a));
        for b in [a, g.start()] {
            assert_eq!(b.floor(g.now()), Some(g.real));
            g.real = end;
            assert!(!g.grants(&b));
            g.real = end - LIFE + 1000;
        }

        // Its lifetime passed while the clock was ahead.
        let mut g = Gateway::new(LIFE);
        let a = g.start();
        g.run(&a, 0, Some(0), 0);
        g.ahead = 5 * LIFE;
        assert!(!g.grants(&a));
        g.real += LIFE;
        // Back, and further back than the read allows for: neither helps.
        for back in [0, -LIFE / 2, -LIFE] {
            g.ahead = back;
            g.run(&a, 0, Some(0), LIFE);
            assert!(!g.grants(&a), "back {back}");
        }

        // After a restart nothing shows how old the stored lease is: today's rule, until a read.
        let mut g = Gateway::new(LIFE);
        let a = g.start();
        g.run(&a, 0, Some(0), 0);
        g.ahead = 5 * LIFE;
        g.run(&a, 0, Some(0), LIFE);
        g.ahead = 0;
        let b = g.start();
        g.run(&b, 60, Some(0), LIFE);
        assert!(!g.grants(&b) && g.lead(&b) == 5 * LIFE);
    }

    /// A lease that core issued while both clocks were ahead arrives once they are right again, and after
    /// the one held then corrected the time: it still ends with its lifetime since its read, also after
    /// a restart.
    #[test]
    fn a_lease_that_arrives_after_the_correction_ends_in_time() {
        const LIFE: i64 = 900;
        for ahead in [300, 3000] {
            for looked in [false, true] {
                let mut g = Gateway::new(LIFE);
                let a = g.start();
                g.read(&a);
                g.real += 100;
                g.ahead = ahead;
                g.grants(&a);
                let late = g.issue(&a, None);
                let end = g.real + LIFE;
                g.ahead = 0;
                g.run(&a, 0, Some(0), LIFE);
                assert_eq!(g.lead(&a), 0, "corrected by the lease held");
                g.take(&a, late, true);
                if looked {
                    g.run(&a, 0, Some(0), LIFE);
                }
                let mut runs = vec![Arc::clone(&a)];
                if looked {
                    runs.push(g.start());
                }
                for b in runs {
                    for t in [end, end + ahead / 2, end + ahead - 1] {
                        g.real = t;
                        assert!(!g.grants(&b), "{ahead} looked {looked}, {} s late", t - end);
                    }
                    g.real = end - LIFE + 1;
                }
            }
        }
    }

    /// The first lease a new edge gets is dated ahead, before any time is known: it ends in time too.
    #[test]
    fn a_first_lease_dated_ahead_ends_in_time() {
        let mut g = Gateway::new(900);
        let a = g.start();
        g.read_dated(&a, Some(g.real + 3000));
        let end = g.real + 900;
        g.run(&a, 0, Some(0), 900);
        for b in [a, g.start()] {
            for t in [end, end + 2500, end + 2999] {
                g.real = t;
                assert!(!g.grants(&b), "{} s late", t - end);
            }
            g.real = end - 900;
        }
    }

    /// A query that still holds the lease of a replaced config when the new one's corrects the time.
    #[test]
    fn a_replaced_lease_ends_by_its_own_read() {
        let mut g = Gateway::new(900);
        let a = g.start();
        g.ahead = 300;
        g.core_too = true;
        g.read(&a);
        let old = Slot::new(a.held());
        let grants = |g: &Gateway| {
            a.checked_in(Some(&old), Some("s1"), Some(C1), true, g.now())
                .is_ok()
        };
        assert!(grants(&g));
        g.ahead = 0;
        g.real += 901;
        assert!(!grants(&g));
        g.read(&a);
        g.run(&a, 0, Some(0), 900);
        assert!(g.grants(&a) && g.lead(&a) == 0);
        assert!(!grants(&g));
    }

    /// Lowering the time for one lease brings back no other: one from before the boot, held again,
    /// still ends at its own end.
    #[test]
    fn a_correction_revives_no_other_lease() {
        let mut g = Gateway::new(3600);
        let a = g.start();
        let old = held(&g.id, "s1", g.real - 3000, g.real + 600).unwrap();
        g.ahead = 86_400;
        g.run(&a, 0, Some(0), 9999);
        a.store(held(&g.id, "s1", g.real, g.real + 1));
        assert!(!g.grants(&a));
        g.ahead = 0;
        g.real += 700;
        g.read(&a);
        g.run(&a, 0, Some(0), 9999);
        assert!(g.grants(&a) && g.lead(&a) == 0);
        a.store(Some(old));
        g.ahead = -200;
        assert!(!g.grants(&a), "it ended 100 s ago, whatever the clock says");
    }

    /// A held lease dated ahead of a synchronised clock keeps no right one out; any other older one
    /// is refused, also while the clock can't be trusted.
    #[test]
    fn only_a_lease_dated_ahead_gives_way_to_an_older_one() {
        let lease = |t: i64| held(&"a".repeat(64), "s1", t, t + 1000).unwrap().lease;
        let now = at(5000);
        let future = lease(5000 + MAX_SKEW_S + 1);
        assert!(!superseded(&lease(5000), &future, true, now));
        assert!(superseded(&lease(5000), &future, false, now));
        assert!(superseded(&lease(4999), &lease(5000), true, now));
        assert!(superseded(&lease(5000), &lease(5000 + MAX_SKEW_S), true, now));
        assert!(!superseded(&lease(5000), &lease(5000), true, now));
    }

    /// Only core's clock is wrong: it dates a read of the unsynchronised edge ahead. Once the edge's own
    /// clock is synchronised, that lease grants nothing, but the first right one replaces it, also after
    /// a restart that loaded it from the disk.
    #[test]
    fn a_lease_core_dated_ahead_gives_way_to_the_first_right_one() {
        for ahead in [3600, 86_400, 365 * 86_400] {
            for restart in [false, true] {
                let mut g = Gateway::new(86_400);
                let mut a = g.start();
                g.read_dated(&a, Some(g.real + ahead));
                let unsynced = a.usable(Some("s1"), Some(C1), false, g.now());
                assert!(unsynced.is_ok(), "by the boot clock");
                g.real += 60;
                if restart {
                    a = g.start();
                }
                assert!(!g.grants(&a), "{ahead}");
                g.run(&a, CHECK_EVERY_S, Some(0), 0);
                assert!(g.grants(&a) && g.lead(&a) == 0, "{ahead} restart {restart}");
                let refused = g.run(&a, 600, Some(0), 5);
                assert!(refused.is_empty(), "{ahead}: {refused:?}");
            }
        }
    }

    /// Only a lease of a read whose age the boot clock knows shows that the clock is ahead, and by how much.
    #[test]
    fn a_fresh_read_shows_how_far_the_clock_is_ahead() {
        let mut h = held(&"a".repeat(64), "s1", 1000, 2000).unwrap();
        let day = |boot: i64| Now {
            wall: 1000 + 86_400 + boot,
            boot,
        };
        assert_eq!(clock_ahead(&h, day(50)), None, "it may have ended");
        h.boot_expires = Some(1000);
        assert_eq!(clock_ahead(&h, day(0)), Some(86_400));
        assert_eq!(clock_ahead(&h, day(999)), Some(86_400));
        assert_eq!(
            clock_ahead(&h, day(1000)),
            Some(86_400),
            "ended by now, and still ahead"
        );
        assert_eq!(clock_ahead(&h, at(2500)), None, "it just ended");
        assert_eq!(clock_ahead(&h, at(500)), None);
        // A step within the skew allowed, at the lease's very end.
        assert_eq!(
            clock_ahead(
                &h,
                Now {
                    wall: 2010,
                    boot: 990
                }
            ),
            None
        );
        assert_eq!(
            clock_ahead(
                &h,
                Now {
                    wall: 2100,
                    boot: 990
                }
            ),
            Some(0)
        );
    }

    /// A start stores a clean stop's floor as its own boot's before anything is judged, and fails
    /// if it can't; an update trial, which can't store it, counts the allowance. A lease that ended
    /// before a clean stop stays ended at the next boot, whatever its clock says, and nothing
    /// grants after the stop.
    #[test]
    fn a_start_takes_a_clean_stop_only_once_it_is_stored_as_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let mark = ClockFloor {
            at: 1000,
            boot_id: Some("b1".into()),
            boot_s: 100,
            stopped: true,
        };
        let with = |dir: &std::path::Path| {
            std::fs::create_dir_all(dir).unwrap();
            let store = StateStore::load(&dir.join("state.json")).unwrap();
            let floor = Some(mark.clone());
            store.update(|s| s.unifi_clock_floor = floor).unwrap();
            store
        };
        let on_disk = |dir: &std::path::Path| {
            let store = StateStore::load(&dir.join("state.json")).unwrap();
            store.get().unifi_clock_floor.clone().unwrap()
        };

        // Another boot takes it as its own, at its boot-clock reading.
        let store = with(&tmp.path().join("other"));
        let state = started(&store, Some("b2"), 5);
        let taken = ClockFloor {
            at: 1000,
            boot_id: Some("b2".into()),
            boot_s: 5,
            stopped: false,
        };
        assert_eq!(state.unifi_clock_floor.as_ref(), Some(&taken));
        assert_eq!(on_disk(&tmp.path().join("other")), taken);
        let id = "a".repeat(64);
        let s1 = Some("s1");
        let back = Now { wall: 0, boot: 5 };
        let rebooted = Assignments::load_at(&layout, &state, Some("b2".into()), 5);
        assert_eq!(rebooted.time(back), 1000);
        rebooted.store(held(&id, "s1", -100, 1000));
        assert_eq!(
            rebooted.usable(s1, Some(C1), true, back).unwrap_err(),
            refusal::EXPIRED
        );
        rebooted.store(held(&id, "s1", -100, 1001));
        assert!(rebooted.usable(s1, Some(C1), true, back).is_ok());
        // Once it stops, nothing grants, and its floor is no earlier than any judgement.
        let next = Now { wall: 0, boot: 6 };
        rebooted.stop_judging();
        for synced in [true, false] {
            assert_eq!(
                rebooted.usable(s1, Some(C1), synced, next).unwrap_err(),
                refusal::UNVERIFIABLE
            );
        }
        assert_eq!(rebooted.floor_mark(next).unwrap().at, 1001);

        // The same boot keeps its reading, so the restart continues by the boot clock.
        let same = with(&tmp.path().join("same"));
        let state = started(&same, Some("b1"), 160);
        assert_eq!(state.unifi_clock_floor.as_ref().unwrap().boot_s, 100);
        let restarted = Assignments::load_at(&layout, &state, Some("b1".into()), 160);
        assert_eq!(restarted.time(Now { wall: 0, boot: 160 }), 1060);

        // An update trial keeps `state.json` as it was: the allowance counts.
        let trial_dir = tmp.path().join("trial");
        let mut trial = with(&trial_dir);
        trial.begin_trial("t".into());
        let state = started(&trial, Some("b2"), 5);
        let mut kept = mark.clone();
        kept.stopped = false;
        assert_eq!(state.unifi_clock_floor.as_ref(), Some(&kept));
        assert!(on_disk(&trial_dir).stopped);
        let rebooted = Assignments::load_at(&layout, &state, Some("b2".into()), 5);
        assert_eq!(rebooted.time(back), 1000 + ALLOWANCE);
        trial.confirm_trial(&DataLayout::new(&trial_dir)).unwrap();
        assert!(!on_disk(&trial_dir).stopped);

        // A write that fails: this run judges by the same floor.
        let gone = tmp.path().join("gone");
        let failing = with(&gone);
        std::fs::remove_dir_all(&gone).unwrap();
        let state = started(&failing, Some("b2"), 5);
        assert_eq!(state.unifi_clock_floor.as_ref(), Some(&taken));
    }
}
