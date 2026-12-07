//! The firewall shadow map (edge-firewall.md §3): `FwKey → {dns_exp, allow_exp}` mirroring the
//! kernel's four timed sets; an entry expires at the later of the two. Times are whole seconds on
//! the edge's monotonic clock. Query tasks read it directly; only misses and refreshes go to the
//! helper.
//!
//! Besides the entries it keeps what the firewall rules need: each client's share of each set
//! (edge-firewall.md §2 "Share per client"), and each device's DNS grants (set, answer IP and
//! expiry, by MAC), so a new address for a known MAC gets the live entries backfilled and an
//! address that moves to another MAC loses the old device's entries. Grants are capped per device
//! and in total (README §2 Bounded).
//!
//! An entry is **unconfirmed** while the kernel may lack it: its set was recreated and the edge's
//! re-send isn't acked yet (edge-firewall.md §3 "Set being refilled"), or an `ensure` for it
//! failed (the helper was unreachable, say). Answers treat an unconfirmed key as absent: they send
//! `ensure` and wait for the ack, which confirms it.
//!
//! An entry also carries the **tag** of the last `ensure` queued for its key (`ext`, 0: none
//! out). An extension goes into the map when it is sent, so until that `ensure`'s own ack the
//! map's expiry may be later than the kernel's. Only that ack clears the tag: an older op's ack
//! doesn't, and a failed op leaves it set until a later `ensure` for the key is acked. An
//! `ensure` the full queue refused takes no tag (tags go only to ops that are in the queue, so
//! the ops out at once bound how far they run): its entry is marked [`REFUSED`], which no op
//! carries and so no ack clears, again until a later `ensure` for the key is acked.
//! Answers that must be confirmed before they leave (#133) trust an expiry only while the tag is
//! clear ([`Entry::held`]); nothing else reads it.
//!
//! One mutex guards it: every operation is a handful of hash lookups, never held across an
//! await, and a poisoned lock is recovered (the map stays usable).

use std::collections::HashMap;
use std::net::IpAddr;

use picket_api::helper::sets;

use crate::neighbours::Mac;

/// One of the four timed sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SetId {
    P4,
    P6,
    G4,
    G6,
}

impl SetId {
    pub const ALL: [SetId; 4] = [SetId::P4, SetId::P6, SetId::G4, SetId::G6];

    pub fn name(self) -> &'static str {
        match self {
            SetId::P4 => sets::PICKET4,
            SetId::P6 => sets::PICKET6,
            SetId::G4 => sets::PICKET_G4,
            SetId::G6 => sets::PICKET_G6,
        }
    }

    pub fn from_name(s: &str) -> Option<SetId> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }

    pub fn index(self) -> usize {
        self as usize
    }

    /// The per-client set for an address family.
    pub fn pair(v4: bool) -> SetId {
        if v4 { SetId::P4 } else { SetId::P6 }
    }

    /// The global set for an address family.
    pub fn global(v4: bool) -> SetId {
        if v4 { SetId::G4 } else { SetId::G6 }
    }

    pub fn is_pair(self) -> bool {
        matches!(self, SetId::P4 | SetId::P6)
    }
}

/// One kernel entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FwKey {
    pub set: SetId,
    pub src: Option<IpAddr>,
    pub dst: IpAddr,
}

impl FwKey {
    pub fn entry(&self, timeout_s: u32) -> picket_api::helper::SetEntry {
        picket_api::helper::SetEntry {
            set: self.set.name().to_owned(),
            src: self.src,
            dst: self.dst,
            timeout_s,
        }
    }
}

/// What the edge believes the kernel holds for a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Expiry from DNS answers (seconds, monotonic).
    pub dns_exp: u64,
    /// DNS authorization's device, independent of share accounting; None until first discovery.
    pub dns_owner: Option<u64>,
    /// Expiry from a temporary IP allow (0: none).
    pub allow_exp: u64,
    /// The device that granted the allow, independent of the key's share accounting.
    pub allow_owner: Option<u64>,
    /// The client whose share the key counts against.
    pub owner: u64,
    /// When the edge last changed it (the reconcile ignores keys changed after its dump began);
    /// 0 for an entry seeded from the kernel.
    pub changed: u32,
    /// The kernel may lack it: answers send `ensure` and wait until one is acked.
    pub unconfirmed: bool,
    /// The tag of the last `ensure` queued for the key and not yet acked (0: none; [`REFUSED`]:
    /// the queue didn't take it): the kernel may hold the key for less than `exp()` says. In the
    /// three bytes the fields above leave free: an entry stays 64 bytes.
    pub ext: u16,
}

/// [`Entry::ext`] of a key whose last `ensure` the full queue refused: not a tag, so the ack of
/// an op queued earlier can't clear it.
pub const REFUSED: u16 = u16::MAX;

impl Entry {
    pub fn exp(&self) -> u64 {
        self.dns_exp.max(self.allow_exp)
    }

    /// The kernel is known to hold the key until `until`: confirmed, no `ensure` for it still
    /// out, and the expiry reaches that far.
    pub fn held(&self, until: u64) -> bool {
        !self.unconfirmed && self.ext == 0 && self.exp() >= until
    }
}

/// The map.
#[derive(Debug, Default)]
pub struct Shadow {
    pub map: HashMap<FwKey, Entry>,
    /// Live keys per (owner, set).
    share: HashMap<(u64, SetId), u32>,
    /// Keys per set.
    fill: [u32; 4],
    /// Per device (MAC): its DNS grants, (set, answer IP) → expiry.
    grants: HashMap<Mac, HashMap<(SetId, IpAddr), u64>>,
    /// Grants held, all devices together.
    grant_count: usize,
    /// Keys an answer's `ensure` is out for that the map doesn't hold yet, per (owner, set) and
    /// per set: they count against the client's share and the set's room until their ack (or
    /// failure) settles them, so answers arriving meanwhile can't overrun either (edge-firewall.md
    /// §2 "Share per client").
    pending: HashMap<(u64, SetId), u32>,
    pending_fill: [u32; 4],
    /// The map's pair keys per source address, so a neighbour change visits only that
    /// address's keys instead of scanning the whole map under the lock.
    by_src: HashMap<IpAddr, std::collections::HashSet<FwKey>>,
    /// The last tag given out ([`Shadow::tag`]).
    last_tag: u16,
    /// The keys the edge took out or revoked before the seed merged the kernel's dump
    /// ([`Shadow::note_unseeded_revocation`]): the dump can still list them, and the seed
    /// mustn't take them in.
    unseeded: Unseeded,
    /// The allow writes changes staged and haven't finished with, per key: the mark of the last
    /// ([`Shadow::stage_allow`]). Any other write of the key's allow, its removal included, takes
    /// the mark off, whatever it writes: a change's undo then knows the key was changed since,
    /// even to the same device and expiry. Only keys the map holds have one (bounded with it).
    allow_marks: HashMap<FwKey, u64>,
    /// The last mark given out.
    last_mark: u64,
    /// Per key whose allow is still what a grant made on its own wrote ([`Shadow::finish_standalone`]):
    /// that grant's mark. A change staged on top of it that is undone puts it back, as it puts
    /// back an earlier stage still in progress. Any other write of the key's allow, its removal
    /// included, takes it off; only keys the map holds have one.
    standalone: HashMap<FwKey, u64>,
    /// The marks of staged writes whose change hasn't finished with them yet
    /// ([`Shadow::end_stage`]), at most [`MAX_ACTIVE_STAGES`]: a grant that would stage past it
    /// is refused ([`Shadow::stage_room`]), and none in progress is dropped.
    active_stages: std::collections::HashSet<u64>,
}

/// Most staged writes in progress at once ([`Shadow::stage_allow`], README §2 Bounded): more than
/// any one change's grants stage.
pub const MAX_ACTIVE_STAGES: usize = 65_536;

/// Most keys of one set whose removal before the seed is kept ([`Shadow::note_unseeded_revocation`],
/// README §2 Bounded): past it, the set's seed takes in no kernel entry the map doesn't hold
/// (the reconcile after it deletes them, and the answers that still need one ensure it again).
/// Other sets are unaffected.
pub const MAX_UNSEEDED_REVOCATIONS: usize = 1024;

/// One set's keys removed before the seed, or `overflowed` past [`MAX_UNSEEDED_REVOCATIONS`].
#[derive(Debug, Default)]
struct UnseededSet {
    keys: std::collections::HashSet<FwKey>,
    overflowed: bool,
}

/// The removals the seed mustn't undo, per set, from the client's start until a seed has merged
/// every set's dump ([`Shadow::seed_merged`]): through dumps that fail, connections that drop
/// and seeds cut off, to the one that completes.
#[derive(Debug, Default)]
struct Unseeded {
    merged: bool,
    sets: [UnseededSet; 4],
}

/// Most devices whose grants are tracked (README §2 Bounded).
pub const MAX_GRANT_DEVICES: usize = 65_536;
/// Most grants one device holds: its share of both pair sets (a grant is at least one live key
/// in its share).
pub const MAX_GRANTS_PER_DEVICE: usize = 2 * (sets::MAXELEM as usize / 4);
/// Most grants held in total: what both pair sets can hold.
pub const MAX_GRANTS: usize = 2 * sets::MAXELEM as usize;

/// `now` as an entry's `changed` (seconds since the client started, which never reach u32::MAX
/// in practice; saturating).
fn stamp(now: u64) -> u32 {
    u32::try_from(now).unwrap_or(u32::MAX)
}

impl Shadow {
    /// Notes that the edge removes `k` or revokes an allow on it, whether or not the map holds
    /// it (a kernel entry from before a restart, say), until the seed has merged the kernel's
    /// dump: the dump, taken before the removal reached the kernel or with the helper away, can
    /// still list it, and the seed doesn't take it in ([`Self::unseeded_revoked`]). Once a seed
    /// has merged, the map is the kernel's reference and the reconcile deletes what it lacks:
    /// nothing more is noted. At most [`MAX_UNSEEDED_REVOCATIONS`] keys a set.
    pub fn note_unseeded_revocation(&mut self, k: &FwKey) {
        if self.unseeded.merged {
            return;
        }
        let set = &mut self.unseeded.sets[k.set.index()];
        if set.overflowed || set.keys.contains(k) {
            return;
        }
        if set.keys.len() >= MAX_UNSEEDED_REVOCATIONS {
            set.overflowed = true;
            set.keys = Default::default();
        } else {
            set.keys.insert(*k);
        }
    }

    /// Whether the seed must leave out the kernel's entry for `k`: removed or revoked before the
    /// seed, or in a set with more such keys than are kept.
    pub fn unseeded_revoked(&self, k: &FwKey) -> bool {
        let set = &self.unseeded.sets[k.set.index()];
        set.overflowed || set.keys.contains(k)
    }

    /// The seed has merged every set's dump: the removals it was to leave out are let go, and no
    /// more are noted.
    pub fn seed_merged(&mut self) {
        self.unseeded = Unseeded {
            merged: true,
            ..Default::default()
        };
    }

    pub fn get(&self, k: &FwKey) -> Option<&Entry> {
        self.map.get(k)
    }

    /// The live entry for `k` at `now` (an expired one is absent).
    pub fn live(&self, k: &FwKey, now: u64) -> Option<&Entry> {
        self.map.get(k).filter(|e| e.exp() > now)
    }

    pub fn fill(&self, s: SetId) -> u32 {
        self.fill[s.index()]
    }

    pub fn share_of(&self, owner: u64, s: SetId) -> u32 {
        self.share.get(&(owner, s)).copied().unwrap_or(0)
    }

    /// The map's keys whose source is `src` (any expiry).
    pub fn keys_from(&self, src: &IpAddr) -> impl Iterator<Item = FwKey> + '_ {
        self.by_src.get(src).into_iter().flatten().copied()
    }

    /// Recharges an existing key without allocating another set slot.
    pub fn transfer_owner(&mut self, k: &FwKey, owner: u64) -> bool {
        let Some(old) = self.map.get(k).map(|e| e.owner) else {
            return false;
        };
        if old == owner {
            return true;
        }
        let charged = self
            .share_of(owner, k.set)
            .saturating_add(self.pending.get(&(owner, k.set)).copied().unwrap_or(0));
        if charged >= super::SHARE {
            return false;
        }
        self.dec_share(old, k.set);
        *self.share.entry((owner, k.set)).or_default() += 1;
        if let Some(e) = self.map.get_mut(k) {
            e.owner = owner;
        }
        true
    }

    /// Whether `owner` may add `n` keys to `set`: within its share and the set's `maxelem`,
    /// counting the keys still waiting for their ack (edge-firewall.md §2).
    pub fn room(&self, owner: u64, set: SetId, n: u32) -> bool {
        let share = self
            .share_of(owner, set)
            .saturating_add(self.pending.get(&(owner, set)).copied().unwrap_or(0));
        let fill = self.fill(set).saturating_add(self.pending_fill[set.index()]);
        share.saturating_add(n) <= super::SHARE && fill.saturating_add(n) <= sets::MAXELEM
    }

    /// Whether `owner`'s share has room for `n` more keys that already hold set slots (a charge
    /// moving to it, which doesn't change the set's fill).
    pub fn share_room(&self, owner: u64, set: SetId, n: u32) -> bool {
        self.share_of(owner, set)
            .saturating_add(self.pending.get(&(owner, set)).copied().unwrap_or(0))
            .saturating_add(n)
            <= super::SHARE
    }

    /// Counts a key whose `ensure` is going out against `owner`'s share and the set's room.
    pub fn reserve(&mut self, owner: u64, set: SetId) {
        *self.pending.entry((owner, set)).or_default() += 1;
        self.pending_fill[set.index()] += 1;
    }

    /// Ends a [`Shadow::reserve`]: the key's `ensure` was acked (the map counts it now) or failed.
    pub fn release(&mut self, owner: u64, set: SetId) {
        if let Some(n) = self.pending.get_mut(&(owner, set)) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.pending.remove(&(owner, set));
            }
        }
        self.pending_fill[set.index()] = self.pending_fill[set.index()].saturating_sub(1);
    }

    /// Keys reserved and not yet settled, for `owner` in `set` (tests).
    pub fn pending_of(&self, owner: u64, set: SetId) -> u32 {
        self.pending.get(&(owner, set)).copied().unwrap_or(0)
    }

    /// Inserts or updates `k`. Returns true when it was new (absent or expired). An expired
    /// entry taken up again is confirmed (the caller sends or has sent its `ensure`).
    pub fn upsert(&mut self, k: FwKey, dns_exp: u64, allow_exp: Option<u64>, owner: u64, now: u64) -> bool {
        self.upsert_owned(k, dns_exp, allow_exp, owner, Some(owner), now)
    }

    pub fn upsert_dns(
        &mut self,
        k: FwKey,
        dns_exp: u64,
        owner: u64,
        dns_owner: Option<u64>,
        now: u64,
    ) -> bool {
        self.upsert_owned(k, dns_exp, None, owner, dns_owner, now)
    }

    fn upsert_owned(
        &mut self,
        k: FwKey,
        dns_exp: u64,
        allow_exp: Option<u64>,
        owner: u64,
        dns_owner: Option<u64>,
        now: u64,
    ) -> bool {
        match self.map.get_mut(&k) {
            Some(e) => {
                let was_live = e.exp() > now;
                if !was_live {
                    e.unconfirmed = false;
                }
                if dns_exp > 0 {
                    e.dns_exp = if e.dns_owner == dns_owner {
                        e.dns_exp.max(dns_exp)
                    } else {
                        dns_exp
                    };
                    e.dns_owner = dns_owner;
                }
                if let Some(a) = allow_exp {
                    e.allow_exp = a;
                    e.allow_owner = (a > 0).then_some(owner);
                    self.allow_marks.remove(&k);
                    self.standalone.remove(&k);
                }
                e.changed = stamp(now);
                let prev_owner = e.owner;
                if !was_live && prev_owner != owner {
                    e.owner = owner;
                    self.dec_share(prev_owner, k.set);
                    *self.share.entry((owner, k.set)).or_default() += 1;
                }
                !was_live
            }
            None => {
                self.map.insert(
                    k,
                    Entry {
                        dns_exp,
                        dns_owner: dns_owner.filter(|_| dns_exp > 0),
                        allow_exp: allow_exp.unwrap_or(0),
                        allow_owner: allow_exp.filter(|a| *a > 0).map(|_| owner),
                        owner,
                        changed: stamp(now),
                        unconfirmed: false,
                        ext: 0,
                    },
                );
                self.fill[k.set.index()] += 1;
                *self.share.entry((owner, k.set)).or_default() += 1;
                if let Some(src) = k.src {
                    self.by_src.entry(src).or_default().insert(k);
                }
                true
            }
        }
    }

    /// Sets a key's expiries outright (the reconcile and allow changes): a write of its allow,
    /// whatever it writes ([`Self::allow_mark`]).
    pub fn set_exps(
        &mut self,
        k: &FwKey,
        dns_exp: u64,
        dns_owner: Option<u64>,
        allow_exp: u64,
        allow_owner: Option<u64>,
        now: u64,
    ) {
        if let Some(e) = self.map.get_mut(k) {
            e.dns_exp = dns_exp;
            e.dns_owner = dns_owner.filter(|_| dns_exp > 0);
            e.allow_exp = allow_exp;
            e.allow_owner = allow_owner.filter(|_| allow_exp > 0);
            e.changed = stamp(now);
            self.allow_marks.remove(k);
            self.standalone.remove(k);
        }
    }

    /// Sets a key's DNS expiry and device outright, leaving its allow as it is.
    pub fn set_dns(&mut self, k: &FwKey, dns_exp: u64, dns_owner: Option<u64>, now: u64) {
        if let Some(e) = self.map.get_mut(k) {
            e.dns_exp = dns_exp;
            e.dns_owner = dns_owner.filter(|_| dns_exp > 0);
            e.changed = stamp(now);
        }
    }

    /// Writes `owner`'s allow on `k` to `allow_exp` as a change stages it (a grant before its
    /// write), and returns the write's mark: the key holds it until another write of its allow
    /// ([`Self::allow_mark`]) or the change finishes with it ([`Self::end_stage`]).
    pub fn stage_allow(&mut self, k: FwKey, allow_exp: u64, owner: u64, now: u64) -> u64 {
        // A grant on its own the stage sits on top of stays known, to come back if it is undone.
        let standalone = self.standalone.get(&k).copied();
        self.upsert(k, 0, Some(allow_exp), owner, now);
        if let Some(m) = standalone {
            self.standalone.insert(k, m);
        }
        self.last_mark += 1;
        self.allow_marks.insert(k, self.last_mark);
        // Within the bound a grant checked for ([`Self::stage_room`]); past it (never, then), the
        // write isn't known as in progress, and an undo goes by what was committed.
        if self.active_stages.len() < MAX_ACTIVE_STAGES {
            self.active_stages.insert(self.last_mark);
        }
        self.last_mark
    }

    /// Whether `n` more staged writes fit within [`MAX_ACTIVE_STAGES`].
    pub fn stage_room(&self, n: usize) -> bool {
        self.active_stages.len().saturating_add(n) <= MAX_ACTIVE_STAGES
    }

    /// How many staged writes are in progress (tests: none left behind).
    #[cfg(test)]
    pub fn stages_in_progress(&self) -> usize {
        self.active_stages.len()
    }

    /// Whether the staged write `mark` is still in progress: its change hasn't finished with it.
    pub fn stage_active(&self, mark: u64) -> bool {
        self.active_stages.contains(&mark)
    }

    /// `k`'s allow is back to the staged write `mark` was (a later write staged on top of it,
    /// undone): it holds that mark again. Only for a key the map holds, and a write still in
    /// progress ([`Self::stage_active`]).
    pub fn remark(&mut self, k: &FwKey, mark: u64) {
        if self.map.contains_key(k) && self.stage_active(mark) {
            self.allow_marks.insert(*k, mark);
        }
    }

    /// The mark of the staged write `k`'s allow still is, if it is one ([`Self::stage_allow`]).
    pub fn allow_mark(&self, k: &FwKey) -> Option<u64> {
        self.allow_marks.get(k).copied()
    }

    /// A grant made on its own is done with the write it staged on `k` (`mark`): no longer in
    /// progress, and, where it is still the key's allow, a write that stands
    /// ([`Self::standalone_mark`]), keeping its mark.
    pub fn finish_standalone(&mut self, k: &FwKey, mark: u64) {
        self.active_stages.remove(&mark);
        // Still its write, or one a stage in progress put on top of it (staged before it
        // finished): it stands, and an undo of that stage puts it back. Written since by anything
        // else (the mark gone), it doesn't.
        let standing = self
            .allow_marks
            .get(k)
            .is_some_and(|&m| m == mark || self.active_stages.contains(&m));
        if standing {
            self.standalone.insert(*k, mark);
        }
    }

    /// `k`'s allow is back to the write a grant made on its own staged (`mark`, finished): it
    /// stands again, as [`Self::finish_standalone`] left it. Only for a key the map holds.
    pub fn restore_standalone(&mut self, k: &FwKey, mark: u64) {
        if self.map.contains_key(k) {
            self.allow_marks.insert(*k, mark);
            self.standalone.insert(*k, mark);
        }
    }

    /// Keeps the grant made on its own (`mark`) a stage put back on `k` sits on top of known
    /// ([`Self::standalone_mark`]), as [`Self::stage_allow`] keeps it. Only for a key the map holds.
    pub fn keep_standalone(&mut self, k: &FwKey, mark: u64) {
        if self.map.contains_key(k) {
            self.standalone.insert(*k, mark);
        }
    }

    /// The mark of the grant made on its own whose write `k`'s allow still is, or that a stage
    /// in progress sits on top of ([`Self::finish_standalone`]).
    pub fn standalone_mark(&self, k: &FwKey) -> Option<u64> {
        self.standalone.get(k).copied()
    }

    /// A change is done with the write it staged on `k` (`mark`), whether or not it is still
    /// the key's: it is no longer in progress.
    pub fn end_stage(&mut self, k: &FwKey, mark: u64) {
        self.active_stages.remove(&mark);
        if self.allow_marks.get(k) == Some(&mark) {
            self.allow_marks.remove(k);
        }
    }

    /// An `ensure` for `k` has its place in the fast queue: the entry, if the map holds one,
    /// takes a fresh tag, returned for the op to carry (0: no entry, nothing to clear). Tags
    /// cycle through 1..=65534. Call it only for an op the queue has room for: then an op is
    /// acked before as many others as the queue and one bulk chunk hold are tagged after it,
    /// far fewer than the cycle, and two ops out for one key never share a tag.
    pub fn tag(&mut self, k: &FwKey) -> u16 {
        let Some(e) = self.map.get_mut(k) else {
            return 0;
        };
        self.last_tag = match self.last_tag.wrapping_add(1) {
            0 | REFUSED => 1,
            t => t,
        };
        e.ext = self.last_tag;
        self.last_tag
    }

    /// The full queue refused an `ensure` for `k`: the kernel didn't get what the map says, and
    /// no op out for the key can vouch for it ([`REFUSED`]).
    pub fn refused(&mut self, k: &FwKey) {
        if let Some(e) = self.map.get_mut(k) {
            e.ext = REFUSED;
        }
    }

    /// The `ensure` carrying `tag` was acked: when it is the last one queued for `k`, the
    /// kernel holds what the map says.
    pub fn settle(&mut self, k: &FwKey, tag: u16) {
        if tag != 0
            && tag != REFUSED
            && let Some(e) = self.map.get_mut(k)
            && e.ext == tag
        {
            e.ext = 0;
        }
    }

    /// Entries with an `ensure` out or failed since their last ack (tests).
    pub fn tagged(&self) -> usize {
        self.map.values().filter(|e| e.ext != 0).count()
    }

    /// Keys reserved and not yet settled, all owners and sets together (tests).
    pub fn pending_total(&self) -> u32 {
        self.pending_fill.iter().sum()
    }

    /// An `ensure` for `k` was acked: the kernel holds it.
    pub fn confirm(&mut self, k: &FwKey) {
        if let Some(e) = self.map.get_mut(k) {
            e.unconfirmed = false;
        }
    }

    /// The kernel may lack `k` (its set was recreated, or an `ensure` for it failed).
    pub fn unconfirm(&mut self, k: &FwKey) {
        if let Some(e) = self.map.get_mut(k) {
            e.unconfirmed = true;
        }
    }

    /// Marks an entry as seeded from the kernel (not changed by the edge: the reconcile right
    /// after seeding compares it).
    pub fn mark_seeded(&mut self, k: &FwKey) {
        if let Some(e) = self.map.get_mut(k) {
            e.changed = 0;
        }
    }

    fn dec_share(&mut self, owner: u64, s: SetId) {
        if let Some(n) = self.share.get_mut(&(owner, s)) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.share.remove(&(owner, s));
            }
        }
    }

    /// Removes `k`, the edge's decision: until the seed, the kernel's entry for it isn't taken in
    /// ([`Self::note_unseeded_revocation`]).
    pub fn remove(&mut self, k: &FwKey) -> Option<Entry> {
        self.note_unseeded_revocation(k);
        self.drop_entry(k)
    }

    /// Removes `k` from the map.
    fn drop_entry(&mut self, k: &FwKey) -> Option<Entry> {
        let e = self.map.remove(k)?;
        self.allow_marks.remove(k);
        self.standalone.remove(k);
        if let Some(src) = k.src
            && let Some(keys) = self.by_src.get_mut(&src)
        {
            keys.remove(k);
            if keys.is_empty() {
                self.by_src.remove(&src);
            }
        }
        self.fill[k.set.index()] = self.fill[k.set.index()].saturating_sub(1);
        self.dec_share(e.owner, k.set);
        Some(e)
    }

    /// Drops entries and grants that expired at or before `now` (userspace prunes only its own
    /// map; expiry is the kernel's job). The firewall client passes a time a few seconds back, so
    /// an entry the kernel may still hold for its whole-second rounding stays known to the
    /// reconcile (edge-firewall.md §3).
    pub fn prune(&mut self, now: u64) {
        let dead: Vec<FwKey> = self
            .map
            .iter()
            .filter(|(_, e)| e.exp() <= now)
            .map(|(k, _)| *k)
            .collect();
        // Expired, not removed: the kernel's entry lapses as well.
        for k in dead {
            self.drop_entry(&k);
        }
        let mut count = 0usize;
        self.grants.retain(|_, g| {
            g.retain(|_, exp| *exp > now);
            count += g.len();
            !g.is_empty()
        });
        self.grant_count = count;
    }

    /// Records a DNS grant for device `mac`. False when it doesn't fit (the device's or the
    /// total cap): the device's new addresses then don't get that grant backfilled.
    pub fn grant(&mut self, mac: Mac, set: SetId, dst: IpAddr, exp: u64) -> bool {
        if self.grants.len() >= MAX_GRANT_DEVICES && !self.grants.contains_key(&mac) {
            return false;
        }
        let total = self.grant_count;
        let g = self.grants.entry(mac).or_default();
        let fresh = !g.contains_key(&(set, dst));
        if fresh && (g.len() >= MAX_GRANTS_PER_DEVICE || total >= MAX_GRANTS) {
            if g.is_empty() {
                self.grants.remove(&mac);
            }
            return false;
        }
        let e = g.entry((set, dst)).or_insert(0);
        *e = (*e).max(exp);
        if fresh {
            self.grant_count += 1;
        }
        true
    }

    /// Grants held, all devices together (tests).
    pub fn grant_count(&self) -> usize {
        self.grant_count
    }

    /// This device's live DNS expiry for a set/destination, independent of the
    /// address's last recorded owner and its key's accounting owner.
    pub fn grant_exp(&self, mac: &Mac, set: SetId, dst: IpAddr, now: u64) -> Option<u64> {
        self.grants
            .get(mac)?
            .get(&(set, dst))
            .copied()
            .filter(|exp| *exp > now)
    }

    /// Existing admitted DNS access remains valid for its device even if the bounded
    /// backfill table rejected it. Unidentified entries can be adopted on first discovery.
    pub fn dns_exp_for(&self, k: &FwKey, mac: &Mac, now: u64, adopt: bool) -> u64 {
        let owner = owner_of_mac(mac);
        let retained = self
            .get(k)
            .filter(|e| e.dns_owner == Some(owner) || (e.dns_owner.is_none() && adopt))
            .map_or(0, |e| e.dns_exp);
        retained.max(self.grant_exp(mac, k.set, k.dst, now).unwrap_or(0))
    }

    /// The live grants of device `mac`.
    pub fn grants_of(&self, mac: &Mac, now: u64) -> Vec<(SetId, IpAddr, u64)> {
        self.grants
            .get(mac)
            .map(|g| {
                g.iter()
                    .filter(|(_, exp)| **exp > now)
                    .map(|((s, d), exp)| (*s, *d, *exp))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Live keys of `set`.
    pub fn live_keys(&self, set: SetId, now: u64) -> Vec<(FwKey, u64)> {
        self.map
            .iter()
            .filter(|(k, e)| k.set == set && e.exp() > now)
            .map(|(k, e)| (*k, e.exp()))
            .collect()
    }
}

/// A stable 64-bit id for a client's share (the device key's text).
pub fn owner_of(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// [`owner_of`] for a MAC's text, written on the stack: the firewall checks owners per key on
/// the query path, which must not allocate (build-and-test.md §4).
pub fn owner_of_mac(mac: &Mac) -> u64 {
    crate::dns::profiles::DeviceKey::Mac(*mac).with_text(owner_of)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The removals the seed mustn't undo are kept per set, each once, up to
    /// [`MAX_UNSEEDED_REVOCATIONS`]; past it the set's seed takes in nothing the map lacks, and
    /// the set holds no keys. Another set is unaffected. A seed that merges lets them all go,
    /// and nothing is noted after it. Expiry isn't a removal the edge decided.
    #[test]
    fn unseeded_revocations_are_bounded_per_set_until_a_seed_merges() {
        let mut s = Shadow::default();
        let key = |set: SetId, i: u32| FwKey {
            set,
            src: Some(IpAddr::from((0x0a00_0000 | i).to_be_bytes())),
            dst: "4.4.4.4".parse().unwrap(),
        };
        let max = MAX_UNSEEDED_REVOCATIONS as u32;
        for _ in 0..3 {
            for i in 0..max {
                s.note_unseeded_revocation(&key(SetId::P4, i));
            }
        }
        assert!(s.unseeded_revoked(&key(SetId::P4, 0)));
        assert!(
            !s.unseeded_revoked(&key(SetId::P4, max)),
            "noting a key again isn't another"
        );
        s.note_unseeded_revocation(&key(SetId::G4, 1));
        s.note_unseeded_revocation(&key(SetId::P4, max));
        assert!(
            s.unseeded_revoked(&key(SetId::P4, max + 1)),
            "past the bound: the whole set"
        );
        assert!(s.unseeded.sets[SetId::P4.index()].keys.is_empty());
        assert!(s.unseeded_revoked(&key(SetId::G4, 1)));
        assert!(
            !s.unseeded_revoked(&key(SetId::G4, 2)),
            "another set keeps its own"
        );
        // An expired entry pruned is not noted; one removed is.
        let (lapsed, removed) = (key(SetId::G6, 1), key(SetId::G6, 2));
        s.upsert(lapsed, 10, None, 1, 0);
        s.upsert(removed, 10, None, 1, 0);
        s.prune(20);
        assert!(!s.unseeded_revoked(&lapsed));
        s.upsert(removed, 30, None, 1, 20);
        s.remove(&removed);
        assert!(s.unseeded_revoked(&removed));
        s.seed_merged();
        assert!(!s.unseeded_revoked(&key(SetId::P4, 0)));
        s.note_unseeded_revocation(&key(SetId::P6, 1));
        assert!(
            !s.unseeded_revoked(&key(SetId::P6, 1)),
            "nothing noted after the seed"
        );
    }

    #[test]
    fn keys_are_indexed_by_source_until_removed() {
        let mut s = Shadow::default();
        let src: IpAddr = "192.168.1.5".parse().unwrap();
        let pair = |dst: &str| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: dst.parse().unwrap(),
        };
        let (a, b) = (pair("1.1.1.1"), pair("2.2.2.2"));
        s.upsert(a, 10, None, 1, 0);
        s.upsert(b, 20, None, 1, 0);
        s.upsert(k("3.3.3.3"), 30, None, 1, 0);
        let mut keys: Vec<FwKey> = s.keys_from(&src).collect();
        keys.sort();
        assert_eq!(keys, [a, b]);
        s.remove(&a);
        assert_eq!(s.keys_from(&src).collect::<Vec<_>>(), [b]);
        s.prune(25);
        assert_eq!(s.keys_from(&src).count(), 0);
        assert_eq!(s.by_src.len(), 1, "only the other source's key is left");
        s.prune(35);
        assert!(s.by_src.is_empty());
    }

    #[test]
    fn mac_owner_matches_the_formatted_text() {
        let m = [0xaa, 0x0b, 0, 0xff, 1, 2];
        assert_eq!(owner_of_mac(&m), owner_of(&crate::neighbours::format_mac(&m)));
    }

    fn k(dst: &str) -> FwKey {
        FwKey {
            set: SetId::P4,
            src: Some("192.168.1.10".parse().unwrap()),
            dst: dst.parse().unwrap(),
        }
    }

    #[test]
    fn an_entry_stays_64_bytes_with_its_tag() {
        assert_eq!(std::mem::size_of::<Entry>(), 64);
    }

    #[test]
    fn only_the_last_ensure_queued_for_a_key_clears_its_tag() {
        let mut s = Shadow::default();
        let key = k("1.1.1.1");
        assert_eq!(s.tag(&key), 0, "no entry: nothing to tag");
        s.upsert(key, 100, None, 1, 0);
        assert!(s.get(&key).unwrap().held(100), "acked as recorded");
        let first = s.tag(&key);
        let second = s.tag(&key);
        assert!(first != 0 && second != 0 && first != second);
        assert!(!s.get(&key).unwrap().held(100));
        // An older op's ack, and one for an entry made since, change nothing.
        s.settle(&key, first);
        s.settle(&key, 0);
        assert!(!s.get(&key).unwrap().held(100));
        assert_eq!(s.tagged(), 1);
        s.settle(&key, second);
        assert!(s.get(&key).unwrap().held(100) && !s.get(&key).unwrap().held(101));
        assert_eq!(s.tagged(), 0);
        // A failed `ensure` leaves the key unconfirmed and its tag set.
        let third = s.tag(&key);
        s.unconfirm(&key);
        s.confirm(&key);
        assert!(!s.get(&key).unwrap().held(100), "confirmed by another op's ack");
        // An entry removed and made again starts without one.
        s.remove(&key);
        s.upsert(key, 100, None, 1, 0);
        s.settle(&key, third);
        assert!(s.get(&key).unwrap().held(100));
        // Tags skip 0 and the refused mark when they wrap.
        s.last_tag = REFUSED - 1;
        assert_eq!(s.tag(&key), 1);
        s.last_tag = REFUSED;
        assert_eq!(s.tag(&key), 1);
    }

    #[test]
    fn an_ensure_the_queue_refused_is_vouched_for_by_no_ack() {
        let mut s = Shadow::default();
        let key = k("1.1.1.1");
        s.refused(&key);
        assert!(s.get(&key).is_none(), "no entry: nothing to mark");
        s.upsert(key, 100, None, 1, 0);
        let queued = s.tag(&key);
        s.refused(&key);
        // The op queued before it is acked, and so is every tag there is.
        s.settle(&key, queued);
        for t in 0..=u16::MAX {
            s.settle(&key, t);
        }
        assert!(!s.get(&key).unwrap().held(100));
        assert_eq!(s.tagged(), 1);
        // The next `ensure` the queue takes is the key's last again.
        let next = s.tag(&key);
        assert!(next != 0 && next != REFUSED);
        s.settle(&key, next);
        assert!(s.get(&key).unwrap().held(100));
    }

    #[test]
    fn upsert_counts_shares_and_fill_and_prune_releases_them() {
        let mut s = Shadow::default();
        assert!(s.upsert(k("1.1.1.1"), 100, None, 7, 0));
        assert!(!s.upsert(k("1.1.1.1"), 50, None, 7, 1), "a live key isn't new");
        assert_eq!(s.get(&k("1.1.1.1")).unwrap().dns_exp, 100, "only ever extend");
        assert!(s.upsert(k("2.2.2.2"), 10, None, 7, 1));
        assert_eq!(s.share_of(7, SetId::P4), 2);
        assert_eq!(s.fill(SetId::P4), 2);
        s.prune(20);
        assert_eq!(s.share_of(7, SetId::P4), 1);
        assert_eq!(s.fill(SetId::P4), 1);
        assert!(s.live(&k("2.2.2.2"), 20).is_none());
        // An allow keeps a key alive past its DNS expiry.
        s.upsert(k("3.3.3.3"), 10, Some(500), 8, 20);
        assert_eq!(s.live(&k("3.3.3.3"), 200).unwrap().exp(), 500);
    }

    #[test]
    fn grants_are_capped_per_device() {
        let mut s = Shadow::default();
        let m = [1, 2, 3, 4, 5, 6];
        let mut n = 0usize;
        for i in 0..(MAX_GRANTS_PER_DEVICE as u32 + 10) {
            let dst = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            n += usize::from(s.grant(m, SetId::P4, dst, 100));
        }
        assert_eq!(n, MAX_GRANTS_PER_DEVICE);
        assert_eq!(s.grants_of(&m, 0).len(), MAX_GRANTS_PER_DEVICE);
        assert_eq!(s.grant_count(), MAX_GRANTS_PER_DEVICE);
        // An existing grant is still extended at the cap.
        assert!(s.grant(m, SetId::P4, "10.0.0.0".parse().unwrap(), 200));
        // Another device still gets its own.
        assert!(s.grant([9; 6], SetId::P4, "1.1.1.1".parse().unwrap(), 100));
        s.prune(150);
        assert_eq!(s.grant_count(), 1, "only the extended grant is left");
    }

    #[test]
    fn grants_are_per_device_and_expire() {
        let mut s = Shadow::default();
        let m = [1, 2, 3, 4, 5, 6];
        s.grant(m, SetId::P4, "1.1.1.1".parse().unwrap(), 100);
        s.grant(m, SetId::P4, "1.1.1.1".parse().unwrap(), 50);
        assert_eq!(
            s.grants_of(&m, 0),
            vec![(SetId::P4, "1.1.1.1".parse().unwrap(), 100)]
        );
        s.prune(100);
        assert!(s.grants_of(&m, 0).is_empty());
    }
}
