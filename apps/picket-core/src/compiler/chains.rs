//! What the last build of a bundle knew about its parts' delta chains, kept in memory between builds.
//!
//! A part's `ram` and `scratch` hints count what an edge holds once it has applied the whole chain, so
//! they need the distinct keys (or the runs) of all its deltas. A build that adds a delta takes them
//! from here and reads that delta only, however long the chain is. Without them, after a start, it reads
//! the chain's files.
//!
//! An entry holds for one chain: its base, its length and its last delta, whose id covers its place in
//! the chain. A build whose version isn't committed leaves entries that match no later chain, so the
//! next build reads the files.

use std::collections::HashMap;

use picket_bundle::alloc::{Cost, KeyLive, RangeLive};
use picket_bundle::head::DeltaRef;

use super::assemble::PartId;

/// The memory the entries of all bundles may take together. The chain of a part whose entry
/// doesn't fit is read again at its next delta.
const MAX_BYTES: usize = 64 << 20;

/// A chain's base cost and its live keys or runs.
#[derive(Debug)]
pub(crate) enum Chain {
    Keys(Cost, KeyLive),
    Runs(Cost, RangeLive),
}

impl Chain {
    fn memory_usage(&self) -> usize {
        match self {
            Chain::Keys(_, live) => live.memory_usage(),
            Chain::Runs(_, live) => live.memory_usage(),
        }
    }
}

/// Which chain an entry holds for.
#[derive(Debug, PartialEq, Eq)]
struct Tip {
    base: String,
    deltas: usize,
    last: Option<String>,
}

impl Tip {
    fn of(base: &str, deltas: &[DeltaRef]) -> Tip {
        Tip {
            base: base.to_owned(),
            deltas: deltas.len(),
            last: deltas.last().map(|d| d.blake3.clone()),
        }
    }
}

#[derive(Debug)]
struct Entry {
    tip: Tip,
    chain: Chain,
    bytes: usize,
    /// The time of the build that kept it.
    built: String,
}

#[derive(Debug, Default)]
pub(crate) struct Chains {
    entries: HashMap<(String, PartId), Entry>,
    bytes: usize,
}

impl Chains {
    fn remove(&mut self, key: &(String, PartId)) -> Option<Entry> {
        let e = self.entries.remove(key)?;
        self.bytes = self.bytes.saturating_sub(e.bytes);
        Some(e)
    }

    /// Takes the entry of `bundle`'s `part`, when it is for the chain `deltas` on `base`.
    pub fn take(&mut self, bundle: &str, part: &PartId, base: &str, deltas: &[DeltaRef]) -> Option<Chain> {
        let e = self.remove(&(bundle.to_owned(), part.clone()))?;
        (e.tip == Tip::of(base, deltas)).then_some(e.chain)
    }

    /// Keeps `chain` for the build at `built`. Past the limit the entries of earlier builds go, the
    /// oldest first; when that isn't enough, this one isn't kept.
    pub fn keep(
        &mut self,
        bundle: &str,
        part: PartId,
        built: &str,
        base: &str,
        deltas: &[DeltaRef],
        chain: Chain,
    ) {
        self.keep_within(
            MAX_BYTES,
            (bundle.to_owned(), part),
            built,
            Tip::of(base, deltas),
            chain,
        );
    }

    fn keep_within(&mut self, max: usize, key: (String, PartId), built: &str, tip: Tip, chain: Chain) {
        self.remove(&key);
        let bytes = chain.memory_usage();
        while self.bytes.saturating_add(bytes) > max {
            let old = self.entries.iter().filter(|(_, e)| e.built != built);
            let Some(k) = old
                .min_by(|a, b| a.1.built.cmp(&b.1.built))
                .map(|(k, _)| k.clone())
            else {
                return;
            };
            self.remove(&k);
        }
        self.bytes += bytes;
        let built = built.to_owned();
        let e = Entry {
            tip,
            chain,
            bytes,
            built,
        };
        self.entries.insert(key, e);
    }

    /// Drops the entries of bundles `defined` doesn't have.
    pub fn retain(&mut self, defined: impl Fn(&str) -> bool) {
        self.entries.retain(|(b, _), _| defined(b));
        self.bytes = self.entries.values().map(|e| e.bytes).sum();
    }
}

#[cfg(test)]
mod tests {
    use picket_rules::compile::Part;

    use super::*;

    fn key(bundle: &str, shard: u32) -> (String, PartId) {
        (bundle.to_owned(), PartId::Shard(Part::Hot, shard))
    }

    fn tip(base: &str, deltas: usize, last: Option<&str>) -> Tip {
        Tip {
            base: base.to_owned(),
            deltas,
            last: last.map(str::to_owned),
        }
    }

    fn chain(keys: usize) -> Chain {
        let mut live = KeyLive::default();
        for i in 0..keys {
            live.add_key(format!("com.example.{i:06}").as_bytes());
        }
        Chain::Keys(Cost::default(), live)
    }

    fn delta(id: &str) -> DeltaRef {
        DeltaRef {
            seq: 1,
            blake3: id.to_owned(),
            size: 1,
            ops: 1,
            raw: 1,
        }
    }

    /// An entry is given out once, and only for the chain it was kept for: not for one of another
    /// base, length or last delta, as after a build that wasn't committed.
    #[test]
    fn an_entry_holds_for_its_chain_only() {
        let part = PartId::Shard(Part::Hot, 1);
        let (one, two) = ([delta("d1")], [delta("d1"), delta("d2")]);
        let kept = || {
            let mut c = Chains::default();
            c.keep("b", part.clone(), "t1", "base", &two, chain(3));
            c
        };
        let mut c = kept();
        assert!(matches!(c.take("b", &part, "base", &two), Some(Chain::Keys(_, l)) if l.entries() == 3));
        assert!(c.take("b", &part, "base", &two).is_none(), "given out twice");
        let other = [delta("d1"), delta("d3")];
        let wrong: [(&str, &[DeltaRef]); 4] =
            [("new", &two), ("base", &one), ("base", &other), ("base", &[])];
        for (base, deltas) in wrong {
            let mut c = kept();
            assert!(c.take("b", &part, base, deltas).is_none(), "{base} {deltas:?}");
            assert_eq!((c.entries.len(), c.bytes), (0, 0));
        }
        assert!(kept().take("other", &part, "base", &two).is_none());
        assert!(
            kept()
                .take("b", &PartId::Shard(Part::Cold, 1), "base", &two)
                .is_none()
        );
    }

    /// Past the limit the oldest builds' entries go, never those of the build under way.
    #[test]
    fn the_entries_stay_within_the_limit() {
        let one = chain(100).memory_usage();
        let mut c = Chains::default();
        let mut keep = |bundle: &str, shard, built: &str| {
            c.keep_within(
                3 * one,
                key(bundle, shard),
                built,
                tip("base", 0, None),
                chain(100),
            );
            let mut have: Vec<_> = c.entries.keys().map(|(b, p)| format!("{b} {p:?}")).collect();
            have.sort();
            assert_eq!(c.bytes, one * have.len());
            have
        };
        let name = |b: &str, s: u32| format!("{b} {:?}", PartId::Shard(Part::Hot, s));
        keep("a", 1, "t1");
        keep("b", 1, "t2");
        assert_eq!(keep("c", 1, "t3").len(), 3);
        assert_eq!(keep("c", 2, "t3"), [name("b", 1), name("c", 1), name("c", 2)]);
        assert_eq!(keep("c", 3, "t3"), [name("c", 1), name("c", 2), name("c", 3)]);
        // Nothing older is left: the fourth of this build isn't kept, and one kept again takes its place.
        assert_eq!(keep("c", 4, "t3"), [name("c", 1), name("c", 2), name("c", 3)]);
        assert_eq!(keep("c", 1, "t3").len(), 3);
        c.retain(|b| b != "c");
        assert_eq!((c.entries.len(), c.bytes), (0, 0));
    }
}
