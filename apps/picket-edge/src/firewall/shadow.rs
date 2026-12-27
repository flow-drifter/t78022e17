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
//! clear ([`Entry::held`]), and an answer's ack that finds another op's tag follows up with a
//! correction (that op reaches the kernel last).
//!
//! One mutex guards it: every operation is a handful of hash lookups, never held across an
//! await, and a poisoned lock is recovered (the map stays usable).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use picket_api::helper::{IfName, sets};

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
    /// For a per-device key: the protected interface the source is verified on. Only traffic
    /// arriving there matches the entry, so the same address on another network never gets it.
    /// `None` on a per-device key only names "on whichever interface it was granted"
    /// ([`crate::bypass::allow_keys`]): such a key is never sent.
    pub ingress: Option<IfName>,
}

impl FwKey {
    pub fn entry(&self, timeout_s: u32) -> picket_api::helper::SetEntry {
        picket_api::helper::SetEntry {
            set: self.set.name().to_owned(),
            src: self.src,
            dst: self.dst,
            timeout_s,
            ingress: self.ingress,
        }
    }

    /// The key without its interface, as [`crate::bypass::allow_keys`] names it.
    pub fn unscoped(&self) -> FwKey {
        FwKey {
            ingress: None,
            ..*self
        }
    }

    /// Whether `self` is `k`, or names it without an interface.
    pub fn covers(&self, k: &FwKey) -> bool {
        self.set == k.set
            && self.src == k.src
            && self.dst == k.dst
            && self.ingress.is_none_or(|i| k.ingress == Some(i))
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
    /// Monotonic counter incremented whenever any entry in the shadow map is shortened, removed
    /// (other than already-expired pruning), or marked unconfirmed.
    shorten_seq: u64,
    /// Highest `shorten_seq` whose key-specific record was evicted when [`Self::key_shorten_seq`]
    /// reached [`MAX_KEY_SHORTEN_SEQ`]; keys absent from the map inherit this floor so eviction
    /// never resurrects a pre-invalidation confirmation.
    shorten_floor: u64,
    /// Per-key invalidation sequence for recently shortened, live-removed, or unconfirmed keys
    /// (bounded by [`MAX_KEY_SHORTEN_SEQ`]).
    key_shorten_seq: HashMap<FwKey, u64>,
}

/// Maximum per-key invalidation markers retained simultaneously before advancing `shorten_floor`
/// (README §2 Bounded).
const MAX_KEY_SHORTEN_SEQ: usize = 4_096;

/// Most devices whose grants are tracked (README §2 Bounded).
pub const MAX_GRANT_DEVICES: usize = 65_536;
/// Most grants one device holds: its share of both pair sets (a grant is at least one live key
/// in its share, unless none of the device's addresses gets one now).
pub const MAX_GRANTS_PER_DEVICE: usize = 2 * (sets::MAXELEM as usize / 4);
/// Most grants held in total: what both pair sets can hold.
pub const MAX_GRANTS: usize = 2 * sets::MAXELEM as usize;

/// `now` as an entry's `changed` (seconds since the client started, which never reach u32::MAX
/// in practice; saturating).
fn stamp(now: u64) -> u32 {
    u32::try_from(now).unwrap_or(u32::MAX)
}

impl Shadow {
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

    /// Monotonically non-decreasing invalidation sequence for `k`, advancing whenever `k` is
    /// shortened, live-removed, or marked unconfirmed (unaffected by unrelated keys unless the
    /// bounded marker table rolls its floor).
    pub fn key_shorten_seq(&self, k: &FwKey) -> u64 {
        self.key_shorten_seq.get(k).copied().unwrap_or(self.shorten_floor)
    }

    fn note_key_invalidation(&mut self, k: &FwKey) {
        if !self.key_shorten_seq.contains_key(k) && self.key_shorten_seq.len() >= MAX_KEY_SHORTEN_SEQ {
            self.shorten_floor = self.shorten_seq;
            self.key_shorten_seq.clear();
        }
        self.shorten_seq = self.shorten_seq.wrapping_add(1);
        self.key_shorten_seq.insert(*k, self.shorten_seq);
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
                let old_exp = e.exp();
                let was_live = old_exp > now;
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
                }
                e.changed = stamp(now);
                let new_exp = e.exp();
                let prev_owner = e.owner;
                if !was_live && prev_owner != owner {
                    e.owner = owner;
                    self.dec_share(prev_owner, k.set);
                    *self.share.entry((owner, k.set)).or_default() += 1;
                }
                if new_exp < old_exp {
                    self.note_key_invalidation(&k);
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

    /// Sets a key's expiries outright (the reconcile and allow changes).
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
            let old_exp = e.exp();
            e.dns_exp = dns_exp;
            e.dns_owner = dns_owner.filter(|_| dns_exp > 0);
            e.allow_exp = allow_exp;
            e.allow_owner = allow_owner.filter(|_| allow_exp > 0);
            // One left to be compared stays so while its end does: nothing is sent for it then.
            if e.changed != 0 || e.exp() != old_exp {
                e.changed = stamp(now);
            }
            if e.exp() < old_exp {
                self.note_key_invalidation(k);
            }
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
    /// kernel holds what it carried. Returns whether it is.
    pub fn settle(&mut self, k: &FwKey, tag: u16) -> bool {
        if tag != 0
            && tag != REFUSED
            && let Some(e) = self.map.get_mut(k)
            && e.ext == tag
        {
            e.ext = 0;
            return true;
        }
        false
    }

    /// The last `ensure` queued for `k` ([`Shadow::settle`]) was acked at `now` and expires at
    /// `until`. While that is still the map's expiry (a replay may have lowered it), an entry left
    /// to be compared ([`Shadow::mark_seeded`], a shortening queued earlier was lost, say) counts
    /// as changed now, so a dump begun before doesn't judge it.
    pub fn landed(&mut self, k: &FwKey, until: u64, now: u64) {
        if let Some(e) = self.map.get_mut(k)
            && e.changed == 0
            && e.exp() == until
        {
            e.changed = stamp(now);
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
            self.note_key_invalidation(k);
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

    /// Removes `k`.
    pub fn remove(&mut self, k: &FwKey) -> Option<Entry> {
        self.remove_inner(k, true)
    }

    /// Removes pair-set entries scoped to interfaces not in `protected`, returning how many
    /// entries were removed. Global sets, continuously protected interfaces, and device grants
    /// are left untouched.
    pub fn retire_unprotected(&mut self, protected: &BTreeSet<String>) -> usize {
        let stale: Vec<FwKey> = self
            .map
            .keys()
            .filter(|k| k.set.is_pair() && k.ingress.is_some_and(|iface| !protected.contains(iface.as_str())))
            .copied()
            .collect();
        for k in &stale {
            self.remove(k);
        }
        stale.len()
    }

    fn remove_inner(&mut self, k: &FwKey, bump_seq: bool) -> Option<Entry> {
        let e = self.map.remove(k)?;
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
        if bump_seq {
            self.note_key_invalidation(k);
        }
        Some(e)
    }

    /// Drops entries and grants that expired at or before `now` (userspace prunes only its own
    /// map; expiry is the kernel's job). The firewall client passes a time a few seconds back, so
    /// an entry the kernel may still hold for its whole-second rounding stays known to the
    /// reconcile. Entries for which `keep` holds stay, expired or not, until a later prune.
    pub fn prune(&mut self, now: u64, keep: impl Fn(&FwKey) -> bool) {
        let dead: Vec<FwKey> = self
            .map
            .iter()
            .filter(|(k, e)| e.exp() <= now && !keep(k))
            .map(|(k, _)| *k)
            .collect();
        for k in dead {
            self.remove_inner(&k, false);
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

    #[test]
    fn keys_are_indexed_by_source_until_removed() {
        let mut s = Shadow::default();
        let src: IpAddr = "192.168.1.5".parse().unwrap();
        let pair = |dst: &str| FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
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
        s.prune(25, |_| false);
        assert_eq!(s.keys_from(&src).count(), 0);
        assert_eq!(s.by_src.len(), 1, "only the other source's key is left");
        s.prune(35, |_| false);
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
            ingress: IfName::new("br0"),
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
        s.prune(20, |_| false);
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
        s.prune(150, |_| false);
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
        s.prune(100, |_| false);
        assert!(s.grants_of(&m, 0).is_empty());
    }

    #[test]
    fn prune_keeps_the_entries_it_is_told_to_keep_until_a_later_prune() {
        let mut s = Shadow::default();
        let (kept, dropped) = (k("1.1.1.1"), k("2.2.2.2"));
        s.upsert(kept, 10, None, 1, 0);
        s.upsert(dropped, 10, None, 1, 0);
        s.prune(20, |x| *x == kept);
        assert!(s.get(&kept).is_some() && s.get(&dropped).is_none());
        s.prune(20, |_| false);
        assert!(s.get(&kept).is_none());
    }
}
