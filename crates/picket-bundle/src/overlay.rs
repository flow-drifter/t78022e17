//! Overlays (bundles.md §6): what a shard's deltas change on top of its immutable base.
//!
//! - [`HashOverlay`]: an immutable open-addressing table keyed by the complete key →
//!   `Upsert(value) | Tombstone`, for hot and cold domain shards and verdict sets. A tombstone
//!   skips the base; an upsert gives the value.
//! - [`RangeOverlay`]: a sorted, disjoint range table → `Upsert(value) | Tombstone`, for IP shards.
//!
//! Both are rebuilt (never mutated) when deltas touch the shard, and swapped in. Applying a delta
//! updates the set checksum in O(delta) from the current values (overlay, else base) and checks it
//! against the delta's header after every delta; a mismatch is [`OverlayError::Checksum`]: discard
//! the overlay and request the shard's base (bundles.md §5).
//!
//! **CPU** (README §2 "Bounded"; review round 1, B7). Deltas are staged ([`KeyStage`],
//! [`RangeStage`]) and the overlay is rebuilt once at the end, however many deltas were staged: a
//! boot replay or an activation that applies a shard's remaining chain costs O(ops + overlay), not
//! O(deltas × overlay). Range ops paint an interval map (O(log n) each) that one merge pass lays
//! over the previous table. Slots are picked from a keyed mix of the hash with a per-table random
//! key, so hashes a delta supplies directly (verdict sets) or crafts (keys chosen for colliding
//! low bits) can't pile up in one probe run.
//!
//! **Memory.** A domain slot holds the keyed mix, a packed value and a key-arena slice in 24 bytes.
//! The table stays at or below 80% load. Core budgets the same slot and arena sizes via
//! [`table_bytes`]. Robin Hood probing ends a miss at the first resident closer to its home
//! than the probe. A mix match always compares the complete arena key, including for tombstones.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher};

use crate::checksum::SetChecksum;
use crate::delta::{KeyOp, KeyOps, RangeOp};
use crate::hash::KeyHash;
use crate::page::PageError;
use crate::value::Value;

/// One overlay entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry<V> {
    Upsert(V),
    Tombstone,
}

/// Why a delta can't be applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OverlayError {
    /// The set checksum after the delta isn't the header's: discard the overlay and request the
    /// shard's base.
    #[error("set checksum mismatch after delta {seq} (need base)")]
    Checksum { seq: u64 },
    /// The delta's `prev_checksum` isn't the shard's current checksum (a gap in the chain).
    #[error("delta {seq} doesn't continue the chain (need base)")]
    Chain { seq: u64 },
    /// Reading the base for a current value failed (a cold page): the page error says whether the
    /// page file must be deleted and fetched again (bundles.md §4 "Reading").
    #[error("reading the base failed: {0}")]
    Base(PageError),
    /// The overlay would exceed its entry limit.
    #[error("overlay over {0} entries")]
    TooLarge(usize),
    #[error("key or arena exceeds its addressable length")]
    KeyTooLong,
}

/// Most entries one overlay may hold: 1 Mi entries, about 30 MiB of slots plus key bytes, above the
/// largest default `overlay_budget_mib` (16, on UniFi; edge.md §17). A safety bound against a
/// crafted chain: core keeps each edge's total far lower by compaction (bundles.md §5).
pub const MAX_OVERLAY_ENTRIES: usize = 1 << 20;

fn slot_count(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    len.saturating_add(len / 4).saturating_add(1).max(8)
}

/// Heap bytes of the packed domain overlay for these unique keys, including tombstones.
pub fn table_bytes(len: usize, key_bytes: usize) -> usize {
    slot_count(len)
        .saturating_mul(std::mem::size_of::<Slot<u64>>())
        .saturating_add(key_bytes)
}

/// A value an overlay slot holds, with room for the empty and tombstone markers.
pub trait OverlayValue: Sized {
    /// What a slot stores.
    type Slot: Clone;
    /// An empty slot.
    fn empty() -> Self::Slot;
    fn is_empty(s: &Self::Slot) -> bool;
    fn pack(e: Entry<Self>) -> Self::Slot;
    /// The entry in an occupied slot.
    fn unpack(s: &Self::Slot) -> Entry<&Self>;
    /// Heap bytes the slot's value owns.
    fn heap(_s: &Self::Slot) -> usize {
        0
    }
}

const SLOT_EMPTY: u64 = u64::MAX;
const SLOT_TOMBSTONE: u64 = u64::MAX - 1;

/// Reserved top bits in the packed value leave room for the two slot markers.
impl OverlayValue for u64 {
    type Slot = u64;
    fn empty() -> u64 {
        SLOT_EMPTY
    }
    fn is_empty(s: &u64) -> bool {
        *s == SLOT_EMPTY
    }
    fn pack(e: Entry<u64>) -> u64 {
        match e {
            Entry::Upsert(v) => v & Value::DEFINED,
            Entry::Tombstone => SLOT_TOMBSTONE,
        }
    }
    fn unpack(s: &u64) -> Entry<&u64> {
        if *s == SLOT_TOMBSTONE {
            Entry::Tombstone
        } else {
            Entry::Upsert(s)
        }
    }
}

#[derive(Clone, Debug)]
struct Slot<S> {
    m: u64,
    key: crate::delta::KeySpan,
    s: S,
}

/// Two random 64-bit keys for a table's slot mix (std's per-process random SipHash keys; no new
/// dependency, no `unsafe`).
fn random_keys() -> (u64, u64) {
    let rs = std::collections::hash_map::RandomState::new();
    let mut a = rs.build_hasher();
    a.write_u64(0x6f76_6572_6c61_7931);
    let mut b = rs.build_hasher();
    b.write_u64(0x6f76_6572_6c61_7932);
    (a.finish(), b.finish())
}

const MIX_A: u64 = 0xbf58_476d_1ce4_e5b9;
const MIX_B: u64 = 0x94d0_49bb_1331_11eb;

/// splitmix64's finaliser (a bijection on `u64`).
fn fold(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(MIX_A);
    z = (z ^ (z >> 27)).wrapping_mul(MIX_B);
    z ^ (z >> 31)
}

/// A keyed mix of a 128-bit hash (splitmix64's finaliser over both halves, each xored with a key).
fn mix(h: u128, k: (u64, u64)) -> u64 {
    let (lo, hi) = crate::hash::halves(h);
    fold(fold(lo ^ k.0).wrapping_add(hi ^ k.1))
}

/// A Robin Hood table. The arena owns each key once, for upserts and tombstones alike.
#[derive(Clone, Debug)]
pub struct HashOverlay<V: OverlayValue> {
    slots: Vec<Slot<V::Slot>>,
    arena: Vec<u8>,
    hash_seed: u64,
    keys: (u64, u64),
    len: usize,
    heap: usize,
}

impl<V: OverlayValue + Clone> HashOverlay<V> {
    pub fn new(hash_seed: u64) -> Self {
        Self {
            slots: vec![],
            arena: vec![],
            hash_seed,
            keys: random_keys(),
            len: 0,
            heap: 0,
        }
    }

    /// Builds a compact table from entries. Later changes to the same key win.
    pub fn from_entries<K: AsRef<[u8]>>(
        hash_seed: u64,
        entries: impl IntoIterator<Item = (K, Entry<V>)>,
    ) -> Result<Self, OverlayError> {
        Self::new(hash_seed).with_changes(entries)
    }

    /// The home slot of an entry whose mix is `m`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "(m x len) >> 64 is below len, a usize"
    )]
    fn home(&self, m: u64) -> usize {
        // A u64 times a usize fits in a u128.
        (u128::from(m).wrapping_mul(self.slots.len() as u128) >> 64) as usize
    }

    /// How far slot `i` is past home slot `home` (wrapping).
    fn distance(&self, home: usize, i: usize) -> usize {
        if i >= home {
            i.saturating_sub(home)
        } else {
            self.slots.len().saturating_sub(home).saturating_add(i)
        }
    }

    fn next(&self, i: usize) -> usize {
        if i.saturating_add(1) >= self.slots.len() {
            0
        } else {
            i.saturating_add(1)
        }
    }

    fn resize(&mut self, cap: usize) {
        let empty = Slot {
            m: 0,
            key: crate::delta::KeySpan::default(),
            s: V::empty(),
        };
        let old = std::mem::replace(&mut self.slots, vec![empty; cap]);
        for slot in old.into_iter().filter(|s| !V::is_empty(&s.s)) {
            self.place(slot);
        }
    }

    /// Move a new slot (or a displaced resident) forward until it reaches an empty slot.
    fn place(&mut self, mut cur: Slot<V::Slot>) {
        let mut i = self.home(cur.m);
        let mut d = 0usize;
        while let Some(slot) = self.slots.get(i) {
            let rd = self.distance(self.home(slot.m), i);
            let Some(slot) = self.slots.get_mut(i) else { break };
            if V::is_empty(&slot.s) {
                *slot = cur;
                break;
            }
            if rd < d {
                std::mem::swap(slot, &mut cur);
                d = rd;
            }
            i = self.next(i);
            d = d.saturating_add(1);
        }
    }

    fn find(&self, key: &[u8], m: u64) -> Option<usize> {
        let mut i = self.home(m);
        for d in 0..self.slots.len() {
            let slot = self.slots.get(i)?;
            if V::is_empty(&slot.s) || self.distance(self.home(slot.m), i) < d {
                return None;
            }
            if slot.m == m && slot.key.read(&self.arena) == Some(key) {
                return Some(i);
            }
            i = self.next(i);
        }
        None
    }

    fn set(&mut self, key: &[u8], h: KeyHash, value: Entry<V>) -> Result<(), OverlayError> {
        let m = mix(h.0, self.keys);
        let s = V::pack(value);
        if let Some(slot) = self.find(key, m).and_then(|i| self.slots.get_mut(i)) {
            self.heap = self
                .heap
                .saturating_sub(V::heap(&slot.s))
                .saturating_add(V::heap(&s));
            slot.s = s;
            return Ok(());
        }
        if self.len == MAX_OVERLAY_ENTRIES {
            return Err(OverlayError::TooLarge(MAX_OVERLAY_ENTRIES));
        }
        let key = crate::delta::KeySpan::append(&mut self.arena, key).ok_or(OverlayError::KeyTooLong)?;
        self.len = self.len.saturating_add(1);
        if slot_count(self.len) > self.slots.len() {
            self.resize(
                slot_count(self.len)
                    .max(self.slots.len().saturating_mul(2))
                    .min(slot_count(MAX_OVERLAY_ENTRIES)),
            );
        }
        self.heap = self.heap.saturating_add(V::heap(&s));
        self.place(Slot { m, key, s });
        Ok(())
    }

    /// The table's slots and the arena's bytes once room is made for `entries` more entries
    /// holding `key_bytes` more bytes of keys.
    fn reserved(&self, entries: usize, key_bytes: usize) -> (usize, usize) {
        let len = self.len.saturating_add(entries).min(MAX_OVERLAY_ENTRIES);
        (slot_count(len), self.arena.len().saturating_add(key_bytes))
    }

    /// The bytes held at the height of [`HashOverlay::reserve_exact`]: what the table holds now,
    /// plus the slots it allocates when it grows (the old ones live while the entries move) and
    /// the arena's new buffer when it grows (the old one lives while the keys are copied).
    fn reserve_peak(&self, entries: usize, key_bytes: usize) -> usize {
        let (slots, arena) = self.reserved(entries, key_bytes);
        let mut peak = self.memory_usage();
        if slots > self.slots.len() {
            peak = peak.saturating_add(slots.saturating_mul(std::mem::size_of::<Slot<V::Slot>>()));
        }
        if arena > self.arena.capacity() {
            peak = peak.saturating_add(arena);
        }
        peak
    }

    /// Makes room for `entries` more entries holding `key_bytes` more bytes of keys, at once and
    /// exactly: setting them then neither resizes the table nor grows the arena.
    fn reserve_exact(&mut self, entries: usize, key_bytes: usize) {
        let (slots, arena) = self.reserved(entries, key_bytes);
        if slots > self.slots.len() {
            self.resize(slots);
        }
        if arena > self.arena.capacity() {
            self.arena.reserve_exact(arena.saturating_sub(self.arena.len()));
        }
    }

    pub fn get(&self, key: &[u8]) -> Option<Entry<&V>> {
        self.get_hashed(key, KeyHash::of(self.hash_seed, key))
    }

    pub(crate) fn get_hashed(&self, key: &[u8], h: KeyHash) -> Option<Entry<&V>> {
        let i = self.find(key, mix(h.0, self.keys))?;
        Some(V::unpack(&self.slots.get(i)?.s))
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Every entry.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], Entry<&V>)> {
        self.slots
            .iter()
            .filter(|s| !V::is_empty(&s.s))
            .filter_map(|s| Some((s.key.read(&self.arena)?, V::unpack(&s.s))))
    }

    /// Allocated bytes, including the exact-key arena and the values' own heap.
    pub fn memory_usage(&self) -> usize {
        self.slots
            .capacity()
            .saturating_mul(std::mem::size_of::<Slot<V::Slot>>())
            .saturating_add(self.arena.capacity())
            .saturating_add(self.heap)
    }

    /// The longest probe run a hit can take (tests: a keyed mix keeps it short).
    #[cfg(test)]
    pub fn longest_probe(&self) -> usize {
        let mut longest = 0usize;
        for (i, s) in self.slots.iter().enumerate() {
            if V::is_empty(&s.s) {
                continue;
            }
            let d = self.distance(self.home(s.m), i);
            longest = longest.max(d.saturating_add(1));
        }
        longest
    }

    /// The mean number of slots a miss reads, over every home slot (tests and measurements:
    /// review round 2, CR5).
    #[cfg(test)]
    pub fn mean_miss_probes(&self) -> f64 {
        let cap = self.slots.len();
        if self.len == 0 || cap == 0 {
            return 0.0;
        }
        let mut total = 0usize;
        for home in 0..cap {
            let mut i = home;
            let mut n = 0usize;
            for d in 0..cap {
                n = n.saturating_add(1);
                match self.slots.get(i) {
                    Some(s) if !V::is_empty(&s.s) && self.distance(self.home(s.m), i) >= d => {}
                    _ => break,
                }
                i = self.next(i);
            }
            total = total.saturating_add(n);
        }
        total as f64 / cap as f64
    }

    /// A copy with `changes` applied (later changes win): one rebuild.
    pub fn with_changes<K: AsRef<[u8]>>(
        &self,
        changes: impl IntoIterator<Item = (K, Entry<V>)>,
    ) -> Result<Self, OverlayError> {
        self.with_changes_sized(changes, 0, 0)
    }

    /// [`HashOverlay::with_changes`] for changes adding at most `entries` keys this table doesn't
    /// hold, with `key_bytes` of keys (a key it holds keeps its slot and its bytes). Only the new
    /// table is allocated, once: its slots for this table's entries and the added ones, its arena
    /// for both tables' keys; this table is read, never copied whole. Sized exactly, the rebuild
    /// holds [`table_bytes`] of the result and nothing more (#153 §5.3, [`crate::alloc`]); with
    /// fewer added keys than `entries`, the table is trimmed once at the end.
    pub fn with_changes_sized<K: AsRef<[u8]>>(
        &self,
        changes: impl IntoIterator<Item = (K, Entry<V>)>,
        entries: usize,
        key_bytes: usize,
    ) -> Result<Self, OverlayError> {
        let want = slot_count(self.len.saturating_add(entries).min(MAX_OVERLAY_ENTRIES));
        let mut arena = Vec::with_capacity(self.arena.len().saturating_add(key_bytes));
        arena.extend_from_slice(&self.arena);
        let empty = Slot {
            m: 0,
            key: crate::delta::KeySpan::default(),
            s: V::empty(),
        };
        let mut next = Self {
            slots: vec![empty; want],
            arena,
            hash_seed: self.hash_seed,
            keys: self.keys,
            len: self.len,
            heap: 0,
        };
        // The keys keep their arena offsets: the arena starts as a copy of this one.
        for slot in self.slots.iter().filter(|s| !V::is_empty(&s.s)) {
            next.place(slot.clone());
        }
        next.heap = next
            .slots
            .iter()
            .fold(0usize, |sum, slot| sum.saturating_add(V::heap(&slot.s)));
        for (key, entry) in changes {
            let key = key.as_ref();
            next.set(key, KeyHash::of(next.hash_seed, key), entry)?;
        }
        let cap = slot_count(next.len);
        if cap != next.slots.len() {
            next.resize(cap);
        }
        next.arena = next.arena.into_boxed_slice().into_vec();
        Ok(next)
    }
}

/// Which ops of a delta to apply: all (hot), or a cold delta's upserts and deletes as two
/// separate steps (bundles.md §2 "Moves", §6 "Activation").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Every op; check `new_checksum`.
    All,
    /// The upserts only; check `mid_checksum`.
    Upserts,
    /// The deletes only (after [`Phase::Upserts`]); check `new_checksum`.
    Deletes,
}

/// Reads a key's base value (`None` when the base lacks it); an error is a failed page read.
pub type BaseLookup<'a> = &'a mut dyn FnMut(&[u8], KeyHash) -> Result<Option<Value>, PageError>;

/// Key deltas staged on top of an overlay: each delta's checksums are checked as it is staged,
/// and [`KeyStage::finish`] rebuilds the overlay once.
pub struct KeyStage<'a> {
    overlay: &'a HashOverlay<u64>,
    hash_seed: u64,
    checksum: SetChecksum,
    changes: HashOverlay<u64>,
    /// Staged keys the overlay doesn't hold, and their bytes: what the rebuild adds to it.
    added: usize,
    added_bytes: usize,
}

impl<'a> KeyStage<'a> {
    /// Starts from an overlay and the checksum it stands at.
    pub fn new(overlay: &'a HashOverlay<u64>, checksum: SetChecksum) -> Self {
        let hash_seed = overlay.hash_seed;
        KeyStage {
            overlay,
            hash_seed,
            checksum,
            changes: HashOverlay::new(hash_seed),
            added: 0,
            added_bytes: 0,
        }
    }

    /// The checksum after the deltas staged so far.
    pub fn checksum(&self) -> SetChecksum {
        self.checksum
    }

    /// Bytes the staged changes hold.
    pub fn staged_bytes(&self) -> usize {
        self.changes.memory_usage()
    }

    /// Makes room in the staged changes for every key of `ops` they don't hold yet, at once and
    /// exactly, so staging `ops` (each phase of them) neither resizes their table nor grows their
    /// key arena. `charge` is first given the bytes the staged changes hold at the height of it:
    /// what they hold now, with the table and the arena it allocates (the old ones live while
    /// the contents move). An error from it makes no room. Without it the table doubled and the
    /// arena grew as keys came, uncharged until the delta was staged (record 0150's step 4b
    /// carry): about 1.5 times the staged bytes for a moment.
    pub fn reserve<E>(&mut self, ops: &KeyOps, charge: impl FnOnce(usize) -> Result<(), E>) -> Result<(), E> {
        let mut entries = 0usize;
        let mut key_bytes = 0usize;
        for op in ops.iter() {
            let key = op.key();
            if self
                .changes
                .get_hashed(key, KeyHash::of(self.hash_seed, key))
                .is_none()
            {
                entries = entries.saturating_add(1);
                key_bytes = key_bytes.saturating_add(key.len());
            }
        }
        charge(self.changes.reserve_peak(entries, key_bytes))?;
        self.changes.reserve_exact(entries, key_bytes);
        Ok(())
    }

    /// What [`KeyStage::finish`] allocates on top of the overlay it starts from and the staged
    /// changes: the new table, sized once for the overlay's entries and the keys the stage adds
    /// to it ([`HashOverlay::with_changes_sized`]). A staged key the overlay already holds takes
    /// no new slot and no new bytes, so a chain that touches a key again is counted once.
    pub fn finish_bytes(&self) -> usize {
        table_bytes(
            self.overlay
                .len
                .saturating_add(self.added)
                .min(MAX_OVERLAY_ENTRIES),
            self.overlay.arena.len().saturating_add(self.added_bytes),
        )
    }

    /// Stages one delta's ops for `phase`. `prev` / `expect` are the checksums the header says hold
    /// before and after.
    pub fn apply(
        &mut self,
        ops: &KeyOps,
        phase: Phase,
        seq: u64,
        prev: SetChecksum,
        expect: SetChecksum,
        base: BaseLookup<'_>,
    ) -> Result<(), OverlayError> {
        if self.checksum != prev {
            return Err(OverlayError::Chain { seq });
        }
        let mut cs = self.checksum;
        for op in ops.iter() {
            let is_upsert = matches!(op, KeyOp::Upsert { .. });
            match phase {
                Phase::Upserts if !is_upsert => continue,
                Phase::Deletes if is_upsert => continue,
                _ => {}
            }
            let key = op.key();
            let h = KeyHash::of(self.hash_seed, key);
            let current = match self.changes.get_hashed(key, h) {
                Some(Entry::Upsert(v)) => Some(Value(*v)),
                Some(Entry::Tombstone) => None,
                None => match self.overlay.get_hashed(key, h) {
                    Some(Entry::Upsert(v)) => Some(Value(*v)),
                    Some(Entry::Tombstone) => None,
                    None => {
                        // A key the rebuild adds to the overlay.
                        self.added = self.added.saturating_add(1);
                        self.added_bytes = self.added_bytes.saturating_add(key.len());
                        base(key, h).map_err(OverlayError::Base)?
                    }
                },
            };
            if let Some(old) = current {
                cs = cs.sub_domain(key, old.0);
            }
            match op {
                KeyOp::Upsert { value, .. } => {
                    cs = cs.add_domain(key, value.0);
                    self.changes.set(key, h, Entry::Upsert(value.0))?;
                }
                KeyOp::Delete { .. } => {
                    self.changes.set(key, h, Entry::Tombstone)?;
                }
            }
        }
        if cs != expect {
            return Err(OverlayError::Checksum { seq });
        }
        self.checksum = cs;
        Ok(())
    }

    /// The overlay with every staged delta applied (one rebuild), and its checksum.
    pub fn finish(self) -> Result<(HashOverlay<u64>, SetChecksum), OverlayError> {
        if self.changes.is_empty() {
            return Ok((self.overlay.clone(), self.checksum));
        }
        Ok((
            self.overlay.with_changes_sized(
                self.changes.iter().map(|(k, e)| {
                    (
                        k,
                        match e {
                            Entry::Upsert(v) => Entry::Upsert(*v),
                            Entry::Tombstone => Entry::Tombstone,
                        },
                    )
                }),
                self.added,
                self.added_bytes,
            )?,
            self.checksum,
        ))
    }
}

/// The state a key delta applies to: the overlay, the checksum, and how to read a key's base
/// value (`None` when the base lacks it).
pub struct KeyState<'a> {
    pub overlay: &'a HashOverlay<u64>,
    pub checksum: SetChecksum,
    pub base: BaseLookup<'a>,
}

/// Applies one domain or cold delta's ops for `phase` ([`KeyStage`] for one delta).
pub fn apply_key_ops(
    st: KeyState<'_>,
    ops: &KeyOps,
    phase: Phase,
    seq: u64,
    prev: SetChecksum,
    expect: SetChecksum,
) -> Result<(HashOverlay<u64>, SetChecksum), OverlayError> {
    let mut stage = KeyStage::new(st.overlay, st.checksum);
    stage.apply(ops, phase, seq, prev, expect, st.base)?;
    stage.finish()
}

/// An address type for range tables (`u32` for IPv4, `u128` for IPv6).
pub trait Addr: Copy + Ord + std::fmt::Debug {
    fn from_u128(a: u128) -> Self;
    fn to_u128(self) -> u128;
}

impl Addr for u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an IPv4 shard's addresses are below 2^32 by construction"
    )]
    fn from_u128(a: u128) -> Self {
        a as u32
    }
    fn to_u128(self) -> u128 {
        u128::from(self)
    }
}

impl Addr for u128 {
    fn from_u128(a: u128) -> Self {
        a
    }
    fn to_u128(self) -> u128 {
        self
    }
}

fn unpack_range(v: u64) -> Entry<u64> {
    if v == SLOT_TOMBSTONE {
        Entry::Tombstone
    } else {
        Entry::Upsert(v)
    }
}

/// A sorted, disjoint range table → `Upsert(value) | Tombstone` (the value packed as for key
/// overlays).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeOverlay<A> {
    entries: Vec<(A, A, u64)>,
}

impl<A> Default for RangeOverlay<A> {
    fn default() -> Self {
        RangeOverlay { entries: Vec::new() }
    }
}

impl<A: Addr> RangeOverlay<A> {
    pub fn new() -> Self {
        Self::default()
    }

    /// The entry covering `a`.
    pub fn get(&self, a: A) -> Option<Entry<u64>> {
        let i = self.entries.partition_point(|(f, _, _)| *f <= a);
        let (_, l, v) = self.entries.get(i.checked_sub(1)?)?;
        (a <= *l).then(|| unpack_range(*v))
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes held (by capacity).
    pub fn memory_usage(&self) -> usize {
        self.entries
            .capacity()
            .saturating_mul(std::mem::size_of::<(A, A, u64)>())
    }

    /// Every entry, in address order.
    pub fn entries(&self) -> impl Iterator<Item = (A, A, Entry<u64>)> + '_ {
        self.entries.iter().map(|&(a, b, v)| (a, b, unpack_range(v)))
    }
}

/// The base's value at an address.
pub type RangeBase<'a, A> = &'a dyn Fn(A) -> Option<Value>;

/// An upper bound on what `n` staged IP intervals hold ([`RangeStage::staged_bytes`]): a B-tree
/// entry and its share of a node, twice the tuple (`(u32, (u32, u64))`, 24 bytes, for IPv4;
/// `(u128, (u128, u64))`, 48, for IPv6).
pub fn range_staged_bytes(v4: bool, n: usize) -> usize {
    let tuple = if v4 {
        std::mem::size_of::<(u32, (u32, u64))>()
    } else {
        std::mem::size_of::<(u128, (u128, u64))>()
    };
    n.saturating_mul(tuple).saturating_mul(2)
}

/// IP deltas staged on top of a range overlay: ops paint an interval map; [`RangeStage::finish`]
/// lays it over the previous table in one merge pass.
pub struct RangeStage<'a, A> {
    overlay: &'a RangeOverlay<A>,
    v4: bool,
    checksum: SetChecksum,
    /// First address → (last address, packed value); disjoint.
    staged: BTreeMap<A, (A, u64)>,
}

impl<'a, A: Addr> RangeStage<'a, A> {
    pub fn new(overlay: &'a RangeOverlay<A>, v4: bool, checksum: SetChecksum) -> Self {
        RangeStage {
            overlay,
            v4,
            checksum,
            staged: BTreeMap::new(),
        }
    }

    /// The checksum after the deltas staged so far.
    pub fn checksum(&self) -> SetChecksum {
        self.checksum
    }

    /// An upper bound on the bytes the staged intervals hold ([`range_staged_bytes`]).
    pub fn staged_bytes(&self) -> usize {
        range_staged_bytes(self.v4, self.staged.len())
    }

    /// What [`RangeStage::finish`] allocates on top of the overlay it starts from and the staged
    /// intervals: the new table, sized once at its exact length.
    pub fn finish_bytes(&self) -> usize {
        self.merged_len()
            .saturating_mul(std::mem::size_of::<(A, A, u64)>())
    }

    /// The entries of the table [`RangeStage::finish`] builds.
    fn merged_len(&self) -> usize {
        let mut n = 0usize;
        self.walk(&mut |_, _, _| n = n.saturating_add(1));
        n
    }

    /// Calls `emit` with each entry of the rebuilt table in address order: the parts of the
    /// previous entries no staged interval covers, and the staged intervals. One pass over both,
    /// allocating nothing.
    fn walk(&self, emit: &mut dyn FnMut(A, A, u64)) {
        // The staged intervals left to emit, and a cursor past those ending before an entry.
        let mut staged = self.staged.iter().peekable();
        let mut cut = self.staged.iter().peekable();
        // A piece of a previous entry, after the staged intervals starting before it.
        let mut piece = |s: u128,
                         e: u128,
                         v: u64,
                         staged: &mut std::iter::Peekable<
            std::collections::btree_map::Iter<'_, A, (A, u64)>,
        >| {
            while let Some((&f, &(l, sv))) = staged.next_if(|(f, _)| f.to_u128() < s) {
                emit(f, l, sv);
            }
            emit(A::from_u128(s), A::from_u128(e), v);
        };
        for &(a, b, v) in &self.overlay.entries {
            let (mut s, e) = (a.to_u128(), b.to_u128());
            while cut.next_if(|(_, (l, _))| l.to_u128() < s).is_some() {}
            let mut k = cut.clone();
            loop {
                match k.peek() {
                    Some((sa, (sb, _))) if sa.to_u128() <= e => {
                        let (sa, sb) = (sa.to_u128(), sb.to_u128());
                        if sa > s {
                            piece(s, sa.saturating_sub(1), v, &mut staged);
                        }
                        if sb >= e {
                            break;
                        }
                        s = sb.saturating_add(1);
                        k.next();
                    }
                    _ => {
                        piece(s, e, v, &mut staged);
                        break;
                    }
                }
            }
        }
        for (&f, &(l, sv)) in staged {
            emit(f, l, sv);
        }
    }

    fn current(&self, a: A, base: RangeBase<'_, A>) -> Option<Value> {
        if let Some((_, &(l, v))) = self.staged.range(..=a).next_back()
            && a <= l
        {
            return match unpack_range(v) {
                Entry::Upsert(v) => Some(Value(v)),
                Entry::Tombstone => None,
            };
        }
        match self.overlay.get(a) {
            Some(Entry::Upsert(v)) => Some(Value(v)),
            Some(Entry::Tombstone) => None,
            None => base(a),
        }
    }

    /// Sets `first..=last` to `v`, cutting the staged intervals it overlaps.
    fn paint(&mut self, first: A, last: A, v: u64) {
        let (f, l) = (first.to_u128(), last.to_u128());
        // An interval starting before `first` that reaches into it.
        if let Some((&s, &(e, ev))) = self.staged.range(..first).next_back()
            && e.to_u128() >= f
        {
            self.staged.insert(s, (A::from_u128(f.saturating_sub(1)), ev));
            if e.to_u128() > l {
                self.staged.insert(A::from_u128(l.saturating_add(1)), (e, ev));
            }
        }
        // Intervals starting inside: removed, keeping the part past `last` (which starts outside
        // `first..=last`). One at a time, so a merge of many allocates nothing beside the map at
        // its peak.
        while let Some(k) = self.staged.range(first..=last).next().map(|(k, _)| *k) {
            if let Some((e, ev)) = self.staged.remove(&k)
                && e.to_u128() > l
            {
                self.staged.insert(A::from_u128(l.saturating_add(1)), (e, ev));
            }
        }
        self.staged.insert(first, (last, v));
    }

    /// Stages one IP delta: its deletes (each run's value read from the current state), then its
    /// upserts. `prev` / `expect` are the header's checksums. `charge` is given the staged bytes
    /// ([`RangeStage::staged_bytes`]) each time an op leaves the intervals at a new height for
    /// this delta: the deletes can add or split many intervals that the upserts then merge into
    /// one, and an op can split one interval before a later op merges others, so the peak can be
    /// anywhere mid-delta. An error from it stops the delta there. After any error (a refused
    /// charge, a checksum mismatch, too many entries) the stage holds part of the delta and its
    /// checksum is the previous one's: drop it and start again from the overlay.
    pub fn apply<E: From<OverlayError>>(
        &mut self,
        ops: &[RangeOp],
        seq: u64,
        prev: SetChecksum,
        expect: SetChecksum,
        base: RangeBase<'_, A>,
        mut charge: impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.checksum != prev {
            return Err(OverlayError::Chain { seq }.into());
        }
        let mut cs = self.checksum;
        let mut high = self.staged.len();
        let mut grew = |st: &Self| {
            let n = st.staged.len();
            if n > high {
                high = n;
                charge(st.staged_bytes())?;
            }
            Ok::<(), E>(())
        };
        for op in ops {
            if let RangeOp::Delete { first, last } = *op {
                let (f, l) = (A::from_u128(first), A::from_u128(last));
                if let Some(old) = self.current(f, base) {
                    cs = cs.minus(SetChecksum::ip_entry(self.v4, first, last, old.0));
                }
                self.paint(f, l, SLOT_TOMBSTONE);
                grew(self)?;
            }
        }
        for op in ops {
            if let RangeOp::Upsert { first, last, value } = *op {
                cs = cs.plus(SetChecksum::ip_entry(self.v4, first, last, value.0));
                self.paint(A::from_u128(first), A::from_u128(last), value.0 & Value::DEFINED);
                grew(self)?;
            }
        }
        if self.staged.len() > MAX_OVERLAY_ENTRIES {
            return Err(OverlayError::TooLarge(MAX_OVERLAY_ENTRIES).into());
        }
        if cs != expect {
            return Err(OverlayError::Checksum { seq }.into());
        }
        self.checksum = cs;
        Ok(())
    }

    /// The overlay with every staged delta laid over the previous one, and its checksum: the
    /// table is counted, then built at its exact length.
    pub fn finish(self) -> Result<(RangeOverlay<A>, SetChecksum), OverlayError> {
        let n = self.merged_len();
        if n > MAX_OVERLAY_ENTRIES {
            return Err(OverlayError::TooLarge(MAX_OVERLAY_ENTRIES));
        }
        let mut out: Vec<(A, A, u64)> = Vec::with_capacity(n);
        self.walk(&mut |a, b, v| out.push((a, b, v)));
        Ok((RangeOverlay { entries: out }, self.checksum))
    }
}

/// The state an IP delta applies to.
pub struct RangeState<'a, A> {
    pub overlay: &'a RangeOverlay<A>,
    pub checksum: SetChecksum,
    pub v4: bool,
    /// The base's value at an address.
    pub base: RangeBase<'a, A>,
}

/// Applies one IP delta ([`RangeStage`] for one delta): deletes (each run's value read from the
/// current state), then upserts.
pub fn apply_range_ops<A: Addr>(
    st: RangeState<'_, A>,
    ops: &[RangeOp],
    seq: u64,
    prev: SetChecksum,
    expect: SetChecksum,
) -> Result<(RangeOverlay<A>, SetChecksum), OverlayError> {
    let mut stage = RangeStage::new(st.overlay, st.v4, st.checksum);
    stage.apply(ops, seq, prev, expect, st.base, |_| Ok::<(), OverlayError>(()))?;
    stage.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn hash_overlay() {
        let o = HashOverlay::from_entries(
            9,
            (0..100u128).map(|i| ((i * 7919).to_le_bytes(), Entry::Upsert(i as u64))),
        )
        .unwrap();
        for i in 0..100u128 {
            assert_eq!(o.get(&(i * 7919).to_le_bytes()), Some(Entry::Upsert(&(i as u64))));
        }
        assert_eq!(o.get(&5u128.to_le_bytes()), None);
        let o2 = o
            .with_changes([(7919u128.to_le_bytes(), Entry::Tombstone)])
            .unwrap();
        assert_eq!(o2.get(&7919u128.to_le_bytes()), Some(Entry::Tombstone));
        assert_eq!(
            o.get(&7919u128.to_le_bytes()),
            Some(Entry::Upsert(&1)),
            "immutable"
        );
        assert_eq!(HashOverlay::<u64>::new(9).get(b"missing"), None);
        // All-zero and all-one bytes are ordinary keys.
        let o3 = HashOverlay::from_entries(
            9,
            [
                (0u128.to_le_bytes(), Entry::Upsert(3u64)),
                (u128::MAX.to_le_bytes(), Entry::Tombstone),
            ],
        )
        .unwrap();
        assert_eq!(o3.get(&0u128.to_le_bytes()), Some(Entry::Upsert(&3)));
        assert_eq!(o3.get(&u128::MAX.to_le_bytes()), Some(Entry::Tombstone));
        assert_eq!(o3.iter().count(), 2);
    }

    /// Both halves of a hash affect placement even when every supplied hash has the same low bits.
    #[test]
    fn crafted_hashes_dont_cluster() {
        let n = 20_000u128;
        for high_half in [true, false] {
            let hash = |i| KeyHash(if high_half { i << 64 } else { i });
            let mut overlay = HashOverlay::new(9);
            overlay.resize(slot_count(n.try_into().unwrap()));
            for i in 0..n {
                overlay
                    .set(&i.to_le_bytes(), hash(i), Entry::Upsert(1u64))
                    .unwrap();
            }
            assert!(
                overlay.longest_probe() < 2_000,
                "probe run {}",
                overlay.longest_probe()
            );
            for i in (0..n).step_by(97) {
                assert_eq!(
                    overlay.get_hashed(&i.to_le_bytes(), hash(i)),
                    Some(Entry::Upsert(&1))
                );
            }
        }
    }

    /// Review round 2, CR5: a miss reads ~3 slots at the table's 80 % load (Robin Hood order with
    /// early termination), not the ~13 plain linear probing scans; hits still find every entry,
    /// and iteration gives back every key exactly.
    #[test]
    fn misses_stop_early_and_keys_round_trip() {
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for n in [10usize, 1_000, 50_000] {
            let hashes: Vec<u128> = (0..n)
                .map(|_| (u128::from(rnd()) << 64) | u128::from(rnd()))
                .collect();
            let o = HashOverlay::from_entries(
                9,
                hashes
                    .iter()
                    .map(|&h| (h.to_le_bytes(), Entry::Upsert(h as u64 & 0xff))),
            )
            .unwrap();
            for &h in &hashes {
                assert_eq!(o.get(&h.to_le_bytes()), Some(Entry::Upsert(&(h as u64 & 0xff))));
            }
            for _ in 0..1_000 {
                let h = (u128::from(rnd()) << 64) | u128::from(rnd());
                assert_eq!(o.get(&h.to_le_bytes()), None);
            }
            let mut back: Vec<u128> = o
                .iter()
                .map(|(key, _)| u128::from_le_bytes(key.try_into().unwrap()))
                .collect();
            let mut want = hashes.clone();
            back.sort_unstable();
            want.sort_unstable();
            assert_eq!(back, want);
            if n >= 1_000 {
                // Each table draws its own slot key, so one small table's miss cost varies
                // (≈ 3.4 on average at 80 % load, but a single 1,000-entry table can land
                // above 4). Judge the mean over independently keyed tables, and bound each
                // one loosely so a regression to plain linear probing (≈ 13) still fails.
                let tables = if n >= 50_000 { 4 } else { 32 };
                let mut total = o.mean_miss_probes();
                assert!(total < 8.0, "{n}: {total} slots per miss");
                for _ in 1..tables {
                    let other = HashOverlay::from_entries(
                        9,
                        hashes
                            .iter()
                            .map(|&h| (h.to_le_bytes(), Entry::Upsert(h as u64 & 0xff))),
                    )
                    .unwrap();
                    let probes = other.mean_miss_probes();
                    assert!(probes < 8.0, "{n}: {probes} slots per miss");
                    total += probes;
                }
                let mean = total / f64::from(tables);
                assert!(mean < 4.0, "{n}: {mean} slots per miss on average");
            }
        }
    }

    #[test]
    fn packed_overlay_bytes_match_core_accounting() {
        assert_eq!(std::mem::size_of::<Slot<u64>>(), 24);
        assert_eq!(table_bytes(0, 0), 0);
        let tiny = HashOverlay::from_entries(9, [(b"one", Entry::Upsert(1u64)), (b"two", Entry::Tombstone)])
            .unwrap();
        assert_eq!(tiny.memory_usage(), 8 * 24 + 6);
        // Seven distinct entries force the private builder to grow both its table and its arena.
        // The published table is compacted back to the size that core projects after each delta.
        let mut growing = HashOverlay::new(9);
        for i in 1..=7u8 {
            growing = growing.with_changes([([i; 253], Entry::Upsert(1u64))]).unwrap();
            let entries = usize::from(i);
            assert_eq!(growing.memory_usage(), table_bytes(entries, entries * 253));
        }
        for n in [1_000usize, 70_000, 100_000] {
            let o =
                HashOverlay::from_entries(9, (0..n).map(|i| (i.to_le_bytes(), Entry::Upsert(1u64)))).unwrap();
            assert_eq!(o.memory_usage(), table_bytes(n, n * std::mem::size_of::<usize>()));
        }
    }

    #[test]
    fn range_overlay_splits() {
        let empty: RangeOverlay<u32> = RangeOverlay::new();
        let mut st = RangeStage::new(&empty, true, SetChecksum::ZERO);
        st.paint(10, 20, 1);
        st.paint(15, 25, SLOT_TOMBSTONE);
        st.paint(0, 5, 2);
        let (o, _) = st.finish().unwrap();
        assert_eq!(o.get(12), Some(Entry::Upsert(1)));
        assert_eq!(o.get(15), Some(Entry::Tombstone));
        assert_eq!(o.get(25), Some(Entry::Tombstone));
        assert_eq!(o.get(26), None);
        assert_eq!(o.get(3), Some(Entry::Upsert(2)));
        assert_eq!(o.len(), 3);
        // A later stage laid over it: cuts, splits and keeps what it doesn't touch.
        let mut st = RangeStage::new(&o, true, SetChecksum::ZERO);
        st.paint(12, 13, 7);
        st.paint(24, 30, 8);
        st.paint(u32::MAX - 1, u32::MAX, 9);
        let (o2, _) = st.finish().unwrap();
        let got: Vec<(u32, u32, Entry<u64>)> = o2.entries().collect();
        assert_eq!(
            got,
            vec![
                (0, 5, Entry::Upsert(2)),
                (10, 11, Entry::Upsert(1)),
                (12, 13, Entry::Upsert(7)),
                (14, 14, Entry::Upsert(1)),
                (15, 23, Entry::Tombstone),
                (24, 30, Entry::Upsert(8)),
                (u32::MAX - 1, u32::MAX, Entry::Upsert(9)),
            ]
        );
    }

    /// `apply` charges each new height of the staged intervals within a delta, mid-delete and
    /// mid-upsert loop included, and stops at a refused charge.
    #[test]
    fn range_stage_charges_each_new_height_and_stops_on_error() {
        /// Applies `ops`, its checksum worked out on a copy as `apply` does (each delete's
        /// value read at its first address once the deletes before it are painted); returns
        /// what was charged and the new checksum.
        fn charge_with(
            st: &mut RangeStage<'_, u32>,
            ops: &[RangeOp],
            seq: u64,
            cs: SetChecksum,
        ) -> (Vec<usize>, SetChecksum) {
            let none = |_: u32| None;
            let mut copy = RangeStage {
                overlay: st.overlay,
                v4: true,
                checksum: cs,
                staged: st.staged.clone(),
            };
            let mut want = cs;
            for op in ops {
                if let RangeOp::Delete { first, last } = *op {
                    if let Some(v) = copy.current(first as u32, &none) {
                        want = want.minus(SetChecksum::ip_entry(true, first, last, v.0));
                    }
                    copy.paint(first as u32, last as u32, SLOT_TOMBSTONE);
                }
            }
            for op in ops {
                if let RangeOp::Upsert { first, last, value } = *op {
                    want = want.plus(SetChecksum::ip_entry(true, first, last, value.0));
                }
            }
            let mut seen = Vec::new();
            st.apply(ops, seq, cs, want, &none, |b| {
                seen.push(b);
                Ok::<(), OverlayError>(())
            })
            .unwrap();
            (seen, want)
        }
        let up = |first: u128, last: u128| RangeOp::Upsert {
            first,
            last,
            value: Value(2),
        };
        let del = |first: u128, last: u128| RangeOp::Delete { first, last };
        let bytes = |n: usize| range_staged_bytes(true, n);
        let empty: RangeOverlay<u32> = RangeOverlay::new();
        let mut st = RangeStage::new(&empty, true, SetChecksum::ZERO);
        // Four disjoint runs: a charge at each.
        let (seen, cs) = charge_with(
            &mut st,
            &[up(10, 10), up(12, 12), up(14, 14), up(16, 16)],
            1,
            SetChecksum::ZERO,
        );
        assert_eq!(seen, (1..=4).map(bytes).collect::<Vec<_>>());
        // Mid-upsert-loop peak: two new runs (6), then one over the first four (3).
        let (seen, cs) = charge_with(&mut st, &[up(0, 0), up(2, 2), up(10, 16)], 2, cs);
        assert_eq!(seen, vec![bytes(5), bytes(6)]);
        assert_eq!(st.staged_bytes(), bytes(3));
        // Mid-delete-loop peak: two splits of 10..=16 (7), then a delete over it (3).
        let (seen, cs) = charge_with(&mut st, &[del(12, 12), del(14, 14), del(10, 16)], 3, cs);
        assert_eq!(seen, vec![bytes(5), bytes(7)]);
        assert_eq!(st.staged_bytes(), bytes(3));
        // No new height: no charge.
        let (seen, cs) = charge_with(&mut st, &[up(0, 2)], 4, cs);
        assert!(seen.is_empty());
        // A refused charge stops the delta at the first new height; the checksum stays.
        let mut calls = 0usize;
        let none = |_: u32| None;
        let r = st.apply(&[up(20, 20), up(22, 22)], 5, cs, cs, &none, |_| {
            calls += 1;
            Err(OverlayError::TooLarge(0))
        });
        assert!(matches!(r, Err(OverlayError::TooLarge(0))));
        assert_eq!(calls, 1);
        assert_eq!(st.checksum(), cs);
    }

    /// Painting matches a naive per-address model on random ops, with and without a previous
    /// table.
    #[test]
    fn range_stage_matches_a_naive_model() {
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for _ in 0..200 {
            let mut model: Vec<Option<u64>> = vec![None; 64];
            let mut prev: RangeOverlay<u32> = RangeOverlay::new();
            for _round in 0..3 {
                let mut st = RangeStage::new(&prev, true, SetChecksum::ZERO);
                for _ in 0..rnd(6) {
                    let a = rnd(64) as u32;
                    let b = (a + rnd(10) as u32).min(63);
                    let v = if rnd(3) == 0 { SLOT_TOMBSTONE } else { rnd(5) };
                    st.paint(a, b, v);
                    for m in model.iter_mut().take(b as usize + 1).skip(a as usize) {
                        *m = Some(v);
                    }
                }
                // The rebuild allocates exactly the table it builds (#153 §5.3).
                let need = st.finish_bytes();
                let (o, _) = st.finish().unwrap();
                assert_eq!(need, o.memory_usage());
                for (a, m) in model.iter().enumerate() {
                    assert_eq!(o.get(a as u32), m.map(unpack_range), "address {a}");
                }
                let e: Vec<_> = o.entries.clone();
                assert!(e.windows(2).all(|w| w[0].1 < w[1].0), "sorted, disjoint");
                prev = o;
            }
        }
    }

    /// B7 (b): a delta's range ops cost O(log n) each, not a rebuild of the table each.
    #[test]
    fn many_range_ops_are_fast() {
        let n = 200_000u128;
        let mut ops = Vec::new();
        let mut cs = SetChecksum::ZERO;
        for i in 0..n {
            let first = (45u128 << 24) | (i * 4);
            ops.push(RangeOp::Upsert {
                first,
                last: first + 1,
                value: Value(1),
            });
            cs = cs.plus(SetChecksum::ip_entry(true, first, first + 1, 1));
        }
        let empty: RangeOverlay<u32> = RangeOverlay::new();
        let base = |_a: u32| None;
        let t = std::time::Instant::now();
        let (o, _) = apply_range_ops(
            RangeState {
                overlay: &empty,
                checksum: SetChecksum::ZERO,
                v4: true,
                base: &base,
            },
            &ops,
            1,
            SetChecksum::ZERO,
            cs,
        )
        .unwrap();
        assert_eq!(o.len(), n as usize);
        // Quadratic work (the old per-op rebuild) takes minutes here; the merge takes well under a
        // second even unoptimised.
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(std::mem::size_of::<(u32, u32, u64)>(), 16);
    }

    /// #153 §5.3 (review of step 4a): a key stage's rebuild allocates exactly the table it
    /// builds, sized by the keys it adds to the overlay: keys the overlay already holds, touched
    /// again however often, take no new slot and no new bytes.
    #[test]
    fn a_rebuild_is_sized_by_the_keys_it_adds() {
        let key = |i: u32| format!("com.example.k{i}").into_bytes();
        let old = HashOverlay::from_entries(9, (0..1000u32).map(|i| (key(i), Entry::Upsert(1u64)))).unwrap();
        let ops = |range: std::ops::Range<u32>, v: u64| {
            packed(
                &range
                    .map(|i| KeyOp::Upsert {
                        key: key(i),
                        value: Value(v),
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let mut none = |_k: &[u8], _h: KeyHash| Ok(None);
        let (mut cs, mut stage) = (SetChecksum::ZERO, KeyStage::new(&old, SetChecksum::ZERO));
        // Every old key twice, then 10 new ones.
        for (range, v) in [(0..1000, 2u64), (0..1000, 3), (1000..1010, 3)] {
            let d = ops(range.clone(), v);
            let mut next = cs;
            for i in range {
                let prev = if i < 1000 {
                    Some(if v == 2 { 1 } else { 2 })
                } else {
                    None
                };
                if let Some(p) = prev {
                    next = next.sub_domain(&key(i), p);
                }
                next = next.add_domain(&key(i), v);
            }
            stage.apply(&d, Phase::All, 1, cs, next, &mut none).unwrap();
            cs = next;
        }
        let need = stage.finish_bytes();
        let (o, _) = stage.finish().unwrap();
        assert_eq!(o.len(), 1010);
        assert_eq!(need, o.memory_usage());
        assert_eq!(need, table_bytes(1010, o.arena.len()));
    }

    /// Staged changes grow once per delta, exactly, and charged first: staging allocates nothing
    /// more, and the charge covers the table and arena replaced with the ones that replace them.
    #[test]
    fn staged_changes_grow_once_per_delta_and_are_charged_first() {
        let key = |i: u32| format!("com.example.staged{i}").into_bytes();
        let old = HashOverlay::from_entries(9, (0..10u32).map(|i| (key(i), Entry::Upsert(1u64)))).unwrap();
        let mut values: HashMap<Vec<u8>, u64> = (0..10u32).map(|i| (key(i), 1)).collect();
        let mut none = |_k: &[u8], _h: KeyHash| Ok(None);
        let (mut cs, mut stage) = (SetChecksum::ZERO, KeyStage::new(&old, SetChecksum::ZERO));
        // 100 new keys, then 400 (100 of them again), then the same 400 again.
        for (seq, range) in [(1u64, 0..100u32), (2, 0..400), (3, 0..400)] {
            let d = packed(
                &range
                    .clone()
                    .map(|i| KeyOp::Upsert {
                        key: key(i),
                        value: Value(seq + 1),
                    })
                    .collect::<Vec<_>>(),
            );
            let mut next = cs;
            for i in range {
                if let Some(p) = values.insert(key(i), seq + 1) {
                    next = next.sub_domain(&key(i), p);
                }
                next = next.add_domain(&key(i), seq + 1);
            }
            let before = stage.staged_bytes();
            let mut charged = 0;
            stage
                .reserve(&d, |peak| {
                    charged = peak;
                    Ok::<(), ()>(())
                })
                .unwrap();
            let reserved = stage.staged_bytes();
            if seq == 3 {
                assert_eq!(
                    (charged, reserved),
                    (before, before),
                    "nothing new to make room for"
                );
            } else {
                assert_eq!(charged, before + reserved, "the old table and arena with the new");
            }
            stage.apply(&d, Phase::All, seq, cs, next, &mut none).unwrap();
            assert_eq!(stage.staged_bytes(), reserved, "staging allocated nothing more");
            cs = next;
        }
        assert_eq!(stage.changes.len, 400);
        assert_eq!(stage.changes.slots.len(), slot_count(400));
        // A refused charge makes no room.
        let mut stage = KeyStage::new(&old, SetChecksum::ZERO);
        let d = packed(&[KeyOp::Upsert {
            key: key(1),
            value: Value(2),
        }]);
        assert_eq!(stage.reserve(&d, |_| Err("over")), Err("over"));
        assert_eq!(stage.staged_bytes(), 0);
    }

    fn packed(ops: &[KeyOp]) -> KeyOps {
        let mut out = KeyOps::default();
        for op in ops {
            out.push(op).unwrap();
        }
        out
    }

    #[test]
    fn key_ops_check_checksums() {
        let base: HashMap<Vec<u8>, u64> = [(b"com.a".to_vec(), 1u64), (b"com.b".to_vec(), 3)]
            .into_iter()
            .collect();
        let cs0 = base
            .iter()
            .fold(SetChecksum::ZERO, |c, (k, v)| c.add_domain(k, *v));
        let ops = packed(&[
            KeyOp::Upsert {
                key: b"com.b".to_vec(),
                value: Value(2),
            },
            KeyOp::Upsert {
                key: b"com.c".to_vec(),
                value: Value(1),
            },
            KeyOp::Delete {
                key: b"com.a".to_vec(),
            },
        ]);
        let want = SetChecksum::ZERO.add_domain(b"com.b", 2).add_domain(b"com.c", 1);
        let empty = HashOverlay::new(9);
        let mut lookup = |k: &[u8], _h: KeyHash| Ok(base.get(k).map(|v| Value(*v)));
        let st = KeyState {
            overlay: &empty,
            checksum: cs0,
            base: &mut lookup,
        };
        let (o, cs) = apply_key_ops(st, &ops, Phase::All, 1, cs0, want).unwrap();
        assert_eq!(cs, want);
        assert_eq!(o.get(b"com.a"), Some(Entry::Tombstone));
        // A wrong expectation is a checksum error; a wrong prev a chain error.
        let st = KeyState {
            overlay: &empty,
            checksum: cs0,
            base: &mut lookup,
        };
        assert_eq!(
            apply_key_ops(st, &ops, Phase::All, 1, cs0, SetChecksum(5)).unwrap_err(),
            OverlayError::Checksum { seq: 1 }
        );
        let st = KeyState {
            overlay: &empty,
            checksum: cs0,
            base: &mut lookup,
        };
        assert_eq!(
            apply_key_ops(st, &ops, Phase::All, 1, SetChecksum(5), want).unwrap_err(),
            OverlayError::Chain { seq: 1 }
        );
        // Two deltas staged: each checked in turn, one rebuild.
        let ops2 = packed(&[KeyOp::Delete {
            key: b"com.c".to_vec(),
        }]);
        let want2 = want.sub_domain(b"com.c", 1);
        let mut stage = KeyStage::new(&empty, cs0);
        stage.apply(&ops, Phase::All, 1, cs0, want, &mut lookup).unwrap();
        stage
            .apply(&ops2, Phase::All, 2, want, want2, &mut lookup)
            .unwrap();
        let (o, cs) = stage.finish().unwrap();
        assert_eq!(cs, want2);
        assert_eq!(o.get(b"com.c"), Some(Entry::Tombstone));
        assert_eq!(o.get(b"com.b"), Some(Entry::Upsert(&2)));
        let mut stage = KeyStage::new(&empty, cs0);
        stage.apply(&ops, Phase::All, 1, cs0, want, &mut lookup).unwrap();
        assert_eq!(
            stage.apply(&ops2, Phase::All, 2, want, want, &mut lookup),
            Err(OverlayError::Checksum { seq: 2 })
        );
    }
}
