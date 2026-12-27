//! Newest wins (decision 0003): a feed is its base segment plus its deltas, oldest first. A delta
//! holds the complete new record of every entry a run touched, so the state of an entry is its
//! record in the newest segment that has one. Nothing is ever patched in place.
//!
//! [`Merge`] walks one section of a list of segments in the section's order and yields each
//! entry once, in its newest state. [`Rewrite`] writes what a merge yields to a new segment (a
//! merge of deltas, or a fold that drops what no reader can ask about any more). The lookups
//! ([`by_id`], [`at_key`], [`at_addr`]) answer for one entry or one key without a walk.

use std::cmp::Ordering;
use std::path::Path;
use std::sync::{Arc, Weak};

use picket_rules::ip::IpRange;

use super::filter::{self, Filter};
use super::fs::FsRef;
use super::record::{Rec, Sect};
use super::segment::{Cursor, SeekCache, SegMeta, SegWriter, Segment};
use super::{Result, StoreError};

/// One section of several segments as one stream, newest record of each entry.
pub struct Merge {
    /// One cursor per segment, oldest first: on ties the last one wins.
    cursors: Vec<Cursor>,
    started: bool,
}

impl Merge {
    /// A merge over `segs` (oldest first) before the first record of `sect`.
    pub fn new(segs: &[Arc<Segment>], sect: Sect) -> Merge {
        Merge::with_features(segs, sect, 0)
    }

    /// A merge that reads only the blocks holding a record with one of the `features` bits
    /// ([`super::record::feature`]; 0 reads every block). The bits are properties of a rule's
    /// identity, so the newest record of an entry that has one is in a block that has it too:
    /// what such a merge yields of those entries is their newest state. Other records come by
    /// from the blocks that are read, not necessarily in their newest state: a caller wants
    /// the ones with the bits and drops the rest.
    pub fn with_features(segs: &[Arc<Segment>], sect: Sect, features: u8) -> Merge {
        Merge {
            cursors: segs
                .iter()
                .filter(|s| s.meta().by_sect[sect.index()] > 0)
                .map(|s| s.cursor_for(sect, features))
                .collect(),
            started: false,
        }
    }

    /// A streaming merge over `segs` (oldest first): hits warm cached blocks without churning
    /// the shared block cache on misses.
    pub fn streaming(segs: &[Arc<Segment>], sect: Sect) -> Merge {
        Merge::streaming_with_features(segs, sect, 0)
    }

    /// Like [`Self::with_features`], using streaming cursors that do not insert misses into the
    /// shared block cache.
    pub fn streaming_with_features(segs: &[Arc<Segment>], sect: Sect, features: u8) -> Merge {
        Merge {
            cursors: segs
                .iter()
                .filter(|s| s.meta().by_sect[sect.index()] > 0)
                .map(|s| s.cursor_streaming(sect, features))
                .collect(),
            started: false,
        }
    }

    fn start(&mut self) -> Result<()> {
        if !self.started {
            for c in &mut self.cursors {
                c.advance()?;
            }
            self.started = true;
        }
        Ok(())
    }

    /// Moves forward to the first entries whose key (in the address section: first address) is
    /// at least `target`. A merge only moves forward: a target behind it leaves it where it is.
    pub fn seek(&mut self, target: &[u8]) -> Result<()> {
        for c in &mut self.cursors {
            if self.started {
                c.seek_forward(target)?;
            } else {
                c.seek(target)?;
            }
        }
        self.started = true;
        Ok(())
    }

    pub(crate) fn seek_cached(&mut self, cache: &mut SeekCache, target: &[u8]) -> Result<()> {
        for c in &mut self.cursors {
            cache.seek(c, target)?;
        }
        self.started = true;
        Ok(())
    }

    pub(crate) fn save(self, cache: &mut SeekCache, through: &[u8]) {
        for c in self.cursors {
            cache.save(c, through);
        }
    }

    /// Parks every cursor ([`Cursor::park`]): the merge keeps its place and pins no decoded
    /// block until it moves again.
    pub fn park(&mut self) {
        for c in &mut self.cursors {
            c.park();
        }
    }

    /// Bytes of the decoded blocks the cursors hold.
    pub(crate) fn block_bytes(&self) -> usize {
        self.cursors.iter().map(Cursor::block_bytes).sum()
    }

    /// True when some cursor holds a decoded block (tests).
    #[cfg(test)]
    pub(crate) fn holds_blocks(&self) -> bool {
        self.cursors.iter().any(Cursor::holds_block)
    }

    /// The cursor on the next entry's newest record.
    fn best(&self) -> Option<usize> {
        let mut best: Option<(usize, &Rec)> = None;
        for (i, c) in self.cursors.iter().enumerate() {
            let Some(r) = c.rec() else { continue };
            // Not greater: an equal record of a newer segment replaces the older one.
            if best.is_none_or(|(_, b)| r.cmp_order(b) != Ordering::Greater) {
                best = Some((i, r));
            }
        }
        best.map(|(i, _)| i)
    }

    /// The next entry without taking it.
    pub fn peek(&mut self) -> Result<Option<&Rec>> {
        self.start()?;
        Ok(self.best().and_then(|i| self.cursors[i].rec()))
    }

    /// The next entry in the section's order, in its newest state.
    pub fn pull(&mut self) -> Result<Option<Rec>> {
        self.start()?;
        let Some(best) = self.best() else {
            return Ok(None);
        };
        let Some(rec) = self.cursors[best].pop()? else {
            return Ok(None);
        };
        // The older records of the same entry are superseded.
        for (i, c) in self.cursors.iter_mut().enumerate() {
            if i != best && c.rec().is_some_and(|r| r.cmp_order(&rec) == Ordering::Equal) {
                c.pop()?;
            }
        }
        Ok(Some(rec))
    }
}

/// The newest record of entry `id` in `segs` (oldest first).
pub fn by_id(segs: &[Arc<Segment>], id: u64) -> Result<Option<Rec>> {
    for seg in segs.iter().rev() {
        if let Some(r) = seg.by_id(id)? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// Pushes to `out` the records of `seg` under `lead` in section `sect` (with exactly the key
/// `key`, when one is given). An entry can come from several segments ([`newest`]).
fn collect_at(
    cache: &mut SeekCache,
    seg: &Arc<Segment>,
    sect: Sect,
    lead: &[u8],
    key: Option<&[u8]>,
    out: &mut Vec<Rec>,
) -> Result<()> {
    if seg.meta().by_sect[sect.index()] == 0 || !seg.may_hold_lead(sect, lead) {
        return Ok(());
    }
    if cache.lacks(seg, sect, lead) {
        return Ok(());
    }
    let mut c = seg.cursor(sect);
    cache.seek(&mut c, lead)?;
    while let Some(r) = c.rec() {
        let here = match (&r.addr, sect) {
            (Some((first, _)), Sect::Addr) => &first[..] == lead,
            _ => r.key.as_bytes() == lead,
        };
        if !here {
            break;
        }
        if key.is_none_or(|k| r.key.as_bytes() == k) {
            out.push(r.clone());
        }
        c.advance()?;
    }
    cache.save(c, lead);
    Ok(())
}

/// `found` with each entry once, as the newest of the `segs` segments has it: `found` starts with that
/// one's records.
fn newest(mut found: Vec<Rec>, segs: usize) -> Vec<Rec> {
    if segs > 1 {
        found.sort_by(Rec::cmp_order);
        found.dedup_by(|a, b| a.cmp_order(b) == Ordering::Equal);
    }
    found
}

/// The first address of the range `key` spells, when it spells one: where an address rule with
/// that key is stored (its address is what its key parses to).
pub(crate) fn key_address(key: &[u8]) -> Option<[u8; 16]> {
    if key.is_empty() || key.len() > 68 {
        return None;
    }
    let first = key[0];
    if !first.is_ascii_hexdigit() && first != b':' {
        return None;
    }
    // Plain reversed DNS keys fail immediately here without calling `IpRange::parse`.
    if !key.contains(&b':')
        && !key
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(*b, b'.' | b'/'))
    {
        return None;
    }
    let text = std::str::from_utf8(key).ok()?;
    IpRange::parse(text).map(|r| r.first_bytes())
}

/// The `dns` and `ip` entries stored under exactly `key` in `segs` (oldest first), each in its
/// newest state, appended to `out` in no particular order: names, patterns and the like at
/// their key, and an address rule whose key is this text at the address the text parses to. A
/// segment whose key filter says neither is there is not read; one whose filter there is no room
/// for ([`super::segment::Gate`]) is.
pub fn at_key(segs: &[Arc<Segment>], key: &[u8], out: &mut Vec<Rec>) -> Result<()> {
    at_key_cached(&mut SeekCache::default(), segs, key, out)
}

pub(crate) fn at_key_cached(
    cache: &mut SeekCache,
    segs: &[Arc<Segment>],
    key: &[u8],
    out: &mut Vec<Rec>,
) -> Result<()> {
    let hash = filter::key_hash(key);
    let addr = key_address(key).map(|first| (first, filter::key_hash(&first)));
    at_key_hashed(cache, segs, key, hash, addr, None, out)
}

fn load_segment_filter(
    seg: &Segment,
    filters: &mut Option<&mut [Option<Weak<Filter>>]>,
    idx: usize,
) -> Result<Option<Arc<Filter>>> {
    let Some(slot) = filters.as_deref_mut().and_then(|slots| slots.get_mut(idx)) else {
        return seg.filter();
    };
    if let Some(f) = slot.as_ref().and_then(Weak::upgrade) {
        seg.touch_used();
        return Ok(Some(f));
    }
    let f = seg.filter()?;
    *slot = f.as_ref().map(Arc::downgrade);
    Ok(f)
}

struct KeyProbe<'a> {
    key: &'a [u8],
    hash: u64,
    addr: Option<([u8; 16], u64)>,
}

fn probe_segment_key(
    cache: &mut SeekCache,
    seg: &Arc<Segment>,
    probe: &KeyProbe<'_>,
    filters: &mut Option<&mut [Option<Weak<Filter>>]>,
    idx: usize,
    found: &mut Vec<Rec>,
) -> Result<()> {
    let m = seg.meta();
    let plain = m.by_sect[Sect::Plain.index()] > 0 && seg.may_hold_lead(Sect::Plain, probe.key);
    let other = m.by_sect[Sect::Other.index()] > 0 && seg.may_hold_lead(Sect::Other, probe.key);
    let keyed = plain || other;
    let addressed = probe
        .addr
        .filter(|(first, _)| m.by_sect[Sect::Addr.index()] > 0 && seg.may_hold_lead(Sect::Addr, first));
    if !keyed && addressed.is_none() {
        return Ok(());
    }
    let f = load_segment_filter(seg, filters, idx)?;
    let may_contain = |hash| f.as_ref().is_none_or(|f| f.may_contain(hash));
    if keyed && may_contain(probe.hash) {
        if plain {
            collect_at(cache, seg, Sect::Plain, probe.key, None, found)?;
        }
        if other {
            collect_at(cache, seg, Sect::Other, probe.key, None, found)?;
        }
    }
    if let Some((first, first_hash)) = addressed
        && may_contain(first_hash)
    {
        collect_at(cache, seg, Sect::Addr, &first, Some(probe.key), found)?;
    }
    Ok(())
}

/// [`at_key_cached`] with precomputed key/address hashes and optional per-segment `Weak<Filter>`
/// cache slots (ordered to match `segs`, oldest first) so hot point reads stay lock-free without
/// pinning filters outside [`super::segment::Gate`]'s memory cap.
pub(crate) fn at_key_hashed(
    cache: &mut SeekCache,
    segs: &[Arc<Segment>],
    key: &[u8],
    hash: u64,
    addr: Option<([u8; 16], u64)>,
    mut filters: Option<&mut [Option<Weak<Filter>>]>,
    out: &mut Vec<Rec>,
) -> Result<()> {
    let probe = KeyProbe { key, hash, addr };
    let mut found: Vec<Rec> = Vec::new();
    for (idx, seg) in segs.iter().enumerate().rev() {
        probe_segment_key(cache, seg, &probe, &mut filters, idx, &mut found)?;
    }
    out.extend(newest(found, segs.len()));
    Ok(())
}

/// The address rules of `segs` (oldest first) whose first address is exactly `first`, each in
/// its newest state, appended to `out` in no particular order.
pub fn at_addr(segs: &[Arc<Segment>], first: &[u8; 16], out: &mut Vec<Rec>) -> Result<()> {
    let hash = filter::key_hash(first);
    let mut found: Vec<Rec> = Vec::new();
    for seg in segs.iter().rev() {
        if seg.meta().by_sect[Sect::Addr.index()] == 0 || seg.filter()?.is_some_and(|f| !f.may_contain(hash))
        {
            continue;
        }
        collect_at(
            &mut SeekCache::default(),
            seg,
            Sect::Addr,
            first,
            None,
            &mut found,
        )?;
    }
    out.extend(newest(found, segs.len()));
    Ok(())
}

/// Writes the entries of `segs` to one new segment, in bounded steps: the merge of a feed's
/// deltas, or its fold into a new base. A failure of the new segment or of its temporary files is
/// a [`StoreError::Scratch`]: only one of reading `segs` can say that the feed is damaged.
pub struct Rewrite {
    segs: Vec<Arc<Segment>>,
    writer: Option<SegWriter>,
    sect: usize,
    merge: Option<Merge>,
    dropped: u64,
}

impl Rewrite {
    /// Starts writing the entries of `segs` (oldest first) to `path`.
    pub fn start(fs: &FsRef, segs: Vec<Arc<Segment>>, path: &Path, staging: &Path) -> Result<Rewrite> {
        Ok(Rewrite {
            writer: Some(SegWriter::create(fs, path, staging).map_err(StoreError::scratch)?),
            segs,
            sect: 0,
            merge: None,
            dropped: 0,
        })
    }

    /// Records left out so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Writes up to `max` more entries, leaving out those `keep` refuses. `Some` when the file
    /// is complete and synced.
    pub fn step(&mut self, max: usize, keep: &mut dyn FnMut(&Rec) -> bool) -> Result<Option<SegMeta>> {
        let mut left = max;
        while let Some(sect) = Sect::ALL.get(self.sect).copied() {
            let merge = self
                .merge
                .get_or_insert_with(|| Merge::streaming(&self.segs, sect));
            loop {
                if left == 0 {
                    return Ok(None);
                }
                let Some(rec) = merge.pull()? else { break };
                left -= 1;
                if keep(&rec) {
                    if let Some(w) = self.writer.as_mut() {
                        w.add(&rec).map_err(StoreError::scratch)?;
                    }
                } else {
                    self.dropped += 1;
                }
            }
            self.merge = None;
            self.sect += 1;
        }
        match self.writer.take() {
            Some(w) => Ok(Some(w.finish().map_err(StoreError::scratch)?)),
            None => super::misuse("rewrite stepped after it finished"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::super::record::Seen;
    use super::super::record::tests::{cidr, name, run};
    use super::super::segment::Gate;
    use super::super::segment::tests::{file_order, mem, write};
    use super::*;

    /// A small deterministic generator (xorshift64*).
    pub(crate) struct Rng(pub u64);

    impl Rng {
        pub(crate) fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        pub(crate) fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Builds `segments` segment files of random adds and updates, and the model of what they
    /// say: the newest record of every entry.
    fn build(seed: u64, segments: u64) -> (FsRef, Vec<Arc<Segment>>, BTreeMap<u64, Rec>) {
        let (fs, _m) = mem();
        let mut rng = Rng(seed);
        let mut model: BTreeMap<u64, Rec> = BTreeMap::new();
        let mut segs = Vec::new();
        let mut next_id = 1u64;
        for s in 0..segments {
            let this_run = 10 + s;
            let mut touched: BTreeMap<u64, Rec> = BTreeMap::new();
            // New entries: names (some sharing a key with another kind), allows, address rules.
            for _ in 0..rng.below(60) + 1 {
                let id = next_id;
                next_id += 1;
                let host = rng.below(40);
                let mut r = match rng.below(10) {
                    0 => cidr(id, &format!("10.{}.{}.0/24", rng.below(4), host), this_run),
                    1 => {
                        let mut a = name(id, &format!("h{host}.example.com"), this_run);
                        a.flags = 4;
                        a
                    }
                    _ => name(id, &format!("h{host}.example.com"), this_run),
                };
                // Entries are told apart by identity then id: equal identities are allowed.
                if rng.below(3) == 0 {
                    r.seen = Seen::Every;
                }
                touched.insert(id, r);
            }
            // Updates of existing entries: the complete new record.
            let ids: Vec<u64> = model.keys().copied().collect();
            for _ in 0..rng.below(30) {
                if ids.is_empty() {
                    break;
                }
                let id = ids[usize::try_from(rng.below(ids.len() as u64)).unwrap()];
                let mut r = model[&id].clone();
                match rng.below(3) {
                    0 if r.removed.is_none() => r.removed = Some(run(this_run)),
                    1 => r.seen = Seen::Run(run(this_run)),
                    _ => r.dropped = Some(run(this_run)),
                }
                touched.insert(id, r);
            }
            let recs: Vec<Rec> = touched.values().cloned().collect();
            let path = format!("/d/staging/{s}.seg");
            write(&fs, &path, recs);
            segs.push(Segment::open(&fs, Path::new(&path), None).unwrap());
            model.extend(touched);
        }
        (fs, segs, model)
    }

    fn all(segs: &[Arc<Segment>]) -> Vec<Rec> {
        let mut out = Vec::new();
        for sect in Sect::ALL {
            let mut m = Merge::new(segs, sect);
            while let Some(r) = m.pull().unwrap() {
                out.push(r);
            }
        }
        out
    }

    #[test]
    fn a_merge_yields_every_entry_once_in_its_newest_state() {
        for seed in 1..=12u64 {
            let (_fs, segs, model) = build(seed * 7919, 1 + seed % 6);
            let mut want: Vec<Rec> = model.values().cloned().collect();
            want.sort_by(file_order);
            assert_eq!(all(&segs), want, "seed {seed}");
        }
    }

    /// Rules at one key with an entry of its own each, as the conditions differ.
    fn at_one_key(ids: std::ops::Range<u64>) -> Vec<Rec> {
        ids.map(|id| Rec {
            value_json: format!("{{\"denyallow\":[\"n{id:06}\"]}}"),
            ..name(id, "x.example.com", 1)
        })
        .collect()
    }

    /// Entries at one key come once each, as their newest segment has them.
    #[test]
    fn many_entries_at_one_key_come_once_in_their_newest_state() {
        let (fs, _m) = mem();
        let old = at_one_key(1..400);
        let seen_again = |r: &Rec, run_id: u64| Rec {
            seen: Seen::Run(run(run_id)),
            ..r.clone()
        };
        let newer: Vec<Rec> = old.iter().skip(100).map(|r| seen_again(r, 2)).collect();
        let newest: Vec<Rec> = old.iter().skip(300).map(|r| seen_again(r, 3)).collect();
        let mut segs = Vec::new();
        for (i, recs) in [&old, &newer, &newest].into_iter().enumerate() {
            let path = format!("/d/staging/k{i}.seg");
            write(&fs, &path, recs.clone());
            segs.push(Segment::open(&fs, Path::new(&path), None).unwrap());
        }
        let mut got = Vec::new();
        at_key(&segs, b"com.example.x", &mut got).unwrap();
        got.sort_by_key(|r| r.id);
        let want: Vec<Rec> = [&old[..100], &newer[..200], &newest[..]].concat();
        assert_eq!(got, want);
    }

    #[test]
    fn lookups_agree_with_the_model() {
        for seed in 1..=6u64 {
            let (fs, mut segs, model) = build(seed * 104_729, 5);
            if seed % 2 == 0 {
                // No room for a filter: every lookup goes without.
                let gate = Gate::new(0, 64);
                for s in &mut segs {
                    *s = Segment::open_with(&fs, s.path(), None, Some(&gate)).unwrap();
                    assert!(s.filter().unwrap().is_none());
                }
            }
            for (id, want) in &model {
                assert_eq!(by_id(&segs, *id).unwrap().as_ref(), Some(want));
            }
            assert_eq!(by_id(&segs, 1_000_000).unwrap(), None);
            // By key text, address rules included: theirs is found at the address it parses to,
            // and not under another spelling of the same range.
            let mut keys: Vec<&str> = model.values().map(|r| r.key.as_str()).collect();
            keys.sort_unstable();
            keys.dedup();
            assert!(keys.iter().any(|k| k.contains('/')));
            for key in keys {
                let mut got = Vec::new();
                at_key(&segs, key.as_bytes(), &mut got).unwrap();
                got.sort_by(file_order);
                let mut want: Vec<Rec> = model.values().filter(|r| r.key == key).cloned().collect();
                want.sort_by(file_order);
                assert_eq!(got, want, "key {key}");
            }
            for absent in [
                "com.example.absent",
                "10.9.9.0/24",
                "10.0.0.0/25",
                "::ffff:10.0.0.0/120",
                "10.0.0.0",
            ] {
                let mut none = Vec::new();
                at_key(&segs, absent.as_bytes(), &mut none).unwrap();
                assert!(none.is_empty(), "{absent}");
            }
            for want in model.values().filter(|r| r.addr.is_some()) {
                let first = want.addr.unwrap().0;
                let mut got = Vec::new();
                at_addr(&segs, &first, &mut got).unwrap();
                let mut all: Vec<Rec> = model
                    .values()
                    .filter(|r| r.addr.is_some_and(|a| a.0 == first))
                    .cloned()
                    .collect();
                got.sort_by(file_order);
                all.sort_by(file_order);
                assert_eq!(got, all);
            }
        }
    }

    /// Short of memory, a pass over many segments keeps its place in all of them, and reads again
    /// only the block of the segment that has the key.
    #[test]
    fn a_pass_short_of_memory_keeps_every_place() {
        use super::super::fs::Op;

        const SEGS: u64 = 40;
        let (fs, m) = mem();
        let gate = Gate::with_block_cache(0, 64, 0);
        let host = |n: u64| format!("n{n:05}.example");
        let segs: Vec<Arc<Segment>> = (0..SEGS)
            .map(|s| {
                let path = format!("/d/staging/{s}.seg");
                let recs = (0..120).map(|i| name(i + 1, &host(i * SEGS + s), 4));
                write(&fs, &path, recs.collect());
                Segment::open_with(&fs, Path::new(&path), None, Some(&gate)).unwrap()
            })
            .collect();
        // Room for the places, but not for all the blocks.
        let mut cache = SeekCache::with_limits(1000, 40 * 1000 + 3 * 9000);
        m.count_only(&[Op::Read]);
        let before = m.calls();
        for n in 0..120 * SEGS {
            let key = picket_rules::name::reverse_dotted(&host(n));
            let mut out = Vec::new();
            at_key_cached(&mut cache, &segs, key.as_bytes(), &mut out).unwrap();
            assert_eq!(out.len(), 1, "{key}");
            assert!(cache.bytes() <= 40 * 1000 + 3 * 9000);
            assert_eq!(cache.len(), usize::try_from(SEGS.min(n + 1)).unwrap(), "at {key}");
        }
        let reads = m.calls() - before;
        assert!(reads <= 2 * 120 * SEGS, "{reads} reads of {} keys", 120 * SEGS);
    }

    #[test]
    fn a_seek_continues_the_merge_from_a_key() {
        let (_fs, segs, model) = build(424_242, 6);
        let mut plain: Vec<Rec> = model
            .values()
            .filter(|r| r.sect() == Sect::Plain)
            .cloned()
            .collect();
        plain.sort_by(file_order);
        let mut m = Merge::new(&segs, Sect::Plain);
        // Ascending targets, some repeated, some between keys: each lands on the first entry
        // at or after it, and a target behind the merge changes nothing.
        let mut at = 0usize;
        for step in [0usize, 3, 3, 10, 2, 25] {
            let target = plain[(at + step).min(plain.len() - 1)].key.clone();
            m.seek(target.as_bytes()).unwrap();
            let first = plain.iter().position(|r| r.key >= target).unwrap().max(at);
            let got = m.pull().unwrap().unwrap();
            assert_eq!(got, plain[first], "target {target}");
            at = first + 1;
        }
        m.seek(b"zzzz").unwrap();
        assert!(m.pull().unwrap().is_none());
    }

    /// The segment a rewrite writes is not the feed's yet: a device that can't write it fails the
    /// step and says nothing about the feed's own files.
    #[test]
    fn a_fault_in_the_file_a_rewrite_writes_is_no_damage_to_the_feed() {
        use super::super::fs::{Fault, Op};

        let (fs, m) = mem();
        let segs: Vec<Arc<Segment>> = (0..2u64)
            .map(|s| {
                let path = format!("/d/staging/{s}.seg");
                let recs = (0..50u64).map(|i| name(i * 2 + s + 1, &format!("n{i}-{s}.example"), 4));
                write(&fs, &path, recs.collect());
                Segment::open(&fs, Path::new(&path), None).unwrap()
            })
            .collect();
        let rewrite = || -> Result<()> {
            let out = Path::new("/d/staging/m.seg");
            let mut rw = Rewrite::start(&fs, segs.clone(), out, Path::new("/d/staging"))?;
            while rw.step(17, &mut |_| true)?.is_none() {}
            Ok(())
        };

        for op in [Op::Create, Op::Write, Op::Sync] {
            m.count_only(&[op]);
            let before = m.calls();
            rewrite().unwrap();
            let calls = m.calls() - before;
            assert!(calls > 0, "{op:?}");
            for n in 0..calls {
                m.fail_at(n, Fault::Device);
                let e = rewrite().unwrap_err();
                assert!(matches!(e, StoreError::Scratch(_)), "{op:?} {n}: {e:?}");
                assert!(!e.is_damage(), "{op:?} {n}: {e:?}");
                m.heal();
            }
        }

        // The same fault while it reads the feed's segments is damage.
        m.count_only(&[Op::Read]);
        m.fail_at(0, Fault::Device);
        let e = rewrite().unwrap_err();
        assert!(e.is_damage(), "{e:?}");
    }

    #[test]
    fn a_rewrite_keeps_the_view_and_a_fold_drops_what_it_is_told_to() {
        for seed in 1..=5u64 {
            let (fs, segs, model) = build(seed * 31_337, 6);
            let staging = Path::new("/d/staging");
            // A merge of the three newest deltas: the view is unchanged.
            let mut rw =
                Rewrite::start(&fs, segs[3..].to_vec(), Path::new("/d/staging/m.seg"), staging).unwrap();
            let meta = loop {
                if let Some(m) = rw.step(17, &mut |_| true).unwrap() {
                    break m;
                }
            };
            let merged = Segment::open(&fs, Path::new("/d/staging/m.seg"), None).unwrap();
            assert_eq!(merged.meta(), &meta);
            let mut view = segs[..3].to_vec();
            view.push(merged);
            let mut want: Vec<Rec> = model.values().cloned().collect();
            want.sort_by(file_order);
            assert_eq!(all(&view), want, "seed {seed}");

            // A fold with a floor: closed records at or below it are gone, nothing else.
            let floor = 12u64;
            let mut rw = Rewrite::start(&fs, view.clone(), Path::new("/d/staging/b.seg"), staging).unwrap();
            let keep = &mut |r: &Rec| r.removed.is_none_or(|x| x.id > floor);
            let meta = loop {
                if let Some(m) = rw.step(1000, keep).unwrap() {
                    break m;
                }
            };
            let base = Segment::open(&fs, Path::new("/d/staging/b.seg"), None).unwrap();
            let want: Vec<Rec> = want
                .into_iter()
                .filter(|r| r.removed.is_none_or(|x| x.id > floor))
                .collect();
            assert_eq!(all(&[base]), want);
            assert_eq!(meta.records, want.len() as u64);
            assert_eq!(rw.dropped(), model.len() as u64 - meta.records);
            // Every state a reader may still ask about is answered the same: live at any run
            // above the floor.
            for run_id in floor + 1..=16 {
                let before = model.values().filter(|r| r.live_at(run_id)).count();
                let after = want.iter().filter(|r| r.live_at(run_id)).count();
                assert_eq!(before, after, "run {run_id}");
            }
        }
    }
}
