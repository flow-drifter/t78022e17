//! Key hashing.
//!
//! A domain key is a reversed name. Its hash is `xxh3_128(hash_seed, key)` with the top five bits
//! replaced by those of the same hash over the key's start: the TLD and up to three bytes of the
//! next label (see `start`). The low 64 bits feed the binary fuse filter, the top 8 bits of the
//! high half index the 256-entry shard directory, and the whole 128 bits place keys in the
//! overlays.
//!
//! Names that start alike therefore share a shard, whose table of names stores little of their common prefixes.
//! The three directory bits left to the whole key let a crowded start still split eight ways.
//!
//! A verdict set hashes the name itself with its own seed, by the same rule. It has no shards, so
//! the rule changes nothing for it.
//!
//! `hash_seed` is derived from the bundle id (or the lookup provider and its cache generation)
//! and the format version, so the same inputs always give the same files; it changes only with a
//! format change, which rebuilds every shard.

use xxhash_rust::xxh3::xxh3_128_with_seed;

use crate::FORMAT;

/// A key's 128-bit hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyHash(pub u128);

impl KeyHash {
    /// The hash of a key: `xxh3_128(seed, bytes)`, its top five bits taken from the key's start.
    pub fn of(seed: u64, bytes: &[u8]) -> KeyHash {
        #[cfg(feature = "testkit")]
        if let Some(h) = testkit::lookup(seed, bytes) {
            return h;
        }
        let whole = xxh3_128_with_seed(bytes, seed);
        let start = xxh3_128_with_seed(start(bytes), seed);
        KeyHash((start & !WHOLE_KEY_BITS) | (whole & WHOLE_KEY_BITS))
    }

    /// The low 64 bits: the filter's key.
    pub fn low64(self) -> u64 {
        halves(self.0).0
    }

    /// The top 8 bits of the high half: the shard directory index.
    pub fn dir_index(self) -> u8 {
        (self.0 >> 120) as u8
    }

    /// The 16 little-endian bytes.
    pub fn to_le_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    /// 32 hex characters: the hash as a big-endian number.
    pub fn to_hex(self) -> String {
        format!("{:032x}", self.0)
    }

    /// Parses [`KeyHash::to_hex`].
    pub fn from_hex(s: &str) -> Option<KeyHash> {
        let b = crate::bytes::from_hex::<16>(s)?;
        Some(KeyHash(u128::from_be_bytes(b)))
    }
}

/// The bits of a [`KeyHash`] taken from the whole key: all but the top five.
const WHOLE_KEY_BITS: u128 = u128::MAX >> 5;

/// The start of a reversed name: the first label and up to three bytes of the next. When that next
/// label is three bytes or shorter, as in `uk.co`, up to three bytes of the label after it too.
fn start(key: &[u8]) -> &[u8] {
    let mut end = 0usize;
    for (i, label) in key.split(|b| *b == b'.').take(3).enumerate() {
        end = end.saturating_add(match i {
            0 => label.len(),
            // The dot before the label counts too.
            _ => label.len().min(3).saturating_add(1),
        });
        if i > 0 && label.len() > 3 {
            break;
        }
    }
    key.get(..end).unwrap_or(key)
}

/// Process-wide hash overrides for exercising collisions across runtime workers.
#[cfg(feature = "testkit")]
#[doc(hidden)]
pub mod testkit {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock, RwLock};

    use super::KeyHash;
    use std::sync::PoisonError;

    struct Override {
        seed: u64,
        names: Vec<Vec<u8>>,
        hash: KeyHash,
    }

    static FORCED: OnceLock<RwLock<Vec<Arc<Override>>>> = OnceLock::new();

    static LIVE: AtomicUsize = AtomicUsize::new(0);

    /// Keeps one registration active. Overlapping guards may be dropped in any order.
    #[must_use = "dropping the guard removes its hash overrides"]
    pub struct Guard(Arc<Override>);

    /// Force the given normalized keys under this seed. Bundle keys use reversed names (e.g. `com.example`),
    /// and verdict names use log text. Choose a bundle or provider seed unique to the test:
    /// overrides are shared by threads in the same process. The newest matching registration wins.
    pub fn force(seed: u64, names: &[&[u8]], hash: KeyHash) -> Guard {
        let entry = Arc::new(Override {
            seed,
            names: names.iter().map(|name| name.to_vec()).collect(),
            hash,
        });
        let mut entries = FORCED
            .get_or_init(RwLock::default)
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        entries.push(Arc::clone(&entry));
        LIVE.store(entries.len(), Ordering::Release);
        Guard(entry)
    }

    pub(super) fn lookup(seed: u64, bytes: &[u8]) -> Option<KeyHash> {
        if LIVE.load(Ordering::Acquire) == 0 {
            return None;
        }
        let entries = FORCED.get()?.read().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .rev()
            .find(|e| e.seed == seed && e.names.iter().any(|n| n == bytes))
            .map(|e| e.hash)
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(entries) = FORCED.get() {
                let mut entries = entries.write().unwrap_or_else(PoisonError::into_inner);
                entries.retain(|e| !Arc::ptr_eq(e, &self.0));
                LIVE.store(entries.len(), Ordering::Release);
            }
        }
    }
}

fn derive_seed(context: &str, parts: &[&[u8]]) -> u64 {
    let mut h = blake3::Hasher::new_derive_key(context);
    h.update(&FORMAT.to_le_bytes());
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let out = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(out.as_bytes().get(..8).unwrap_or(&[0; 8]));
    u64::from_le_bytes(b)
}

/// A bundle's `hash_seed`, from its id and the format version (bundles.md §2, §4).
pub fn bundle_hash_seed(bundle: &str) -> u64 {
    derive_seed("picket-bundle 2026-11 bundle hash_seed", &[bundle.as_bytes()])
}

/// A verdict set's `hash_seed`, from the lookup provider id, its cache generation and the format
/// version (providers.md §4).
pub fn verdict_hash_seed(provider: &str, generation: &str) -> u64 {
    derive_seed(
        "picket-bundle 2026-11 verdict-set hash_seed",
        &[provider.as_bytes(), generation.as_bytes()],
    )
}

/// The low and high 64-bit halves of a 128-bit hash.
#[expect(
    clippy::cast_possible_truncation,
    reason = "splits a u128 into its two 64-bit halves"
)]
pub(crate) const fn halves(h: u128) -> (u64, u64) {
    (h as u64, (h >> 64) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_are_stable_and_distinct() {
        assert_eq!(bundle_hash_seed("block-common"), bundle_hash_seed("block-common"));
        assert_ne!(bundle_hash_seed("block-common"), bundle_hash_seed("allow-common"));
        assert_ne!(verdict_hash_seed("a", "bc"), verdict_hash_seed("ab", "c"));
    }

    #[cfg(feature = "testkit")]
    #[test]
    fn forced_hashes_follow_the_seed_across_threads_and_end_with_the_guard() {
        use crate::verdict::name_hash;

        let seed = bundle_hash_seed("testkit-forced-hashes");
        let other = verdict_hash_seed("testkit-other-provider", "1");
        let original = name_hash(seed, "listed");
        let unlisted = name_hash(seed, "absent");
        let untouched = name_hash(other, "listed");
        let h = KeyHash(7);
        let guard = testkit::force(seed, &[b"listed", b"collision"], h);
        std::thread::spawn(move || {
            assert_eq!(KeyHash::of(seed, b"listed"), h);
            assert_eq!(name_hash(seed, "collision"), h);
            assert_eq!(name_hash(seed, "absent"), unlisted);
            assert_eq!(name_hash(other, "listed"), untouched);
        })
        .join()
        .unwrap();
        let overlap = testkit::force(seed, &[b"listed"], KeyHash(8));
        drop(guard);
        assert_eq!(name_hash(seed, "listed"), KeyHash(8));
        drop(overlap);
        assert_eq!(name_hash(seed, "listed"), original);
        assert_ne!(name_hash(seed, "collision"), h);
    }

    #[test]
    fn the_start_is_the_tld_and_three_bytes_of_the_next_label() {
        for (key, want) in [
            // One label, whole at any length.
            ("", ""),
            ("com", "com"),
            ("localhost", "localhost"),
            // Up to three bytes of the next label.
            ("com.example", "com.exa"),
            ("com.example.www", "com.exa"),
            ("com.exam", "com.exa"),
            // A label of three bytes or fewer adds up to three of the one after it.
            ("com.abc", "com.abc"),
            ("com.t", "com.t"),
            ("uk.co.example", "uk.co.exa"),
            ("com.abc.www.cdn", "com.abc.www"),
            ("uk.co.bb.www", "uk.co.bb"),
            // A label is bytes, never decoded: an invalid punycode one is no exception.
            ("com.xn--0.www", "com.xn-"),
            // Empty labels and a trailing dot end inside the key.
            (".", "."),
            ("com.", "com."),
            ("com..example", "com..exa"),
            ("com.ab.", "com.ab."),
        ] {
            assert_eq!(start(key.as_bytes()), want.as_bytes(), "{key}");
        }
        // Bytes, not characters: a cut inside a character is fine, the hash takes bytes.
        assert_eq!(start("com.\u{fc}\u{fc}ber".as_bytes()), b"com.\xc3\xbc\xc3");
        assert_eq!(start(b"com.\xff\xfe\xfd\xfc"), b"com.\xff\xfe\xfd");
    }

    #[test]
    fn the_top_five_bits_follow_the_start_and_the_rest_the_whole_key() {
        let seed = bundle_hash_seed("routing");
        let of = |k: &str| KeyHash::of(seed, k.as_bytes());
        for key in ["", "com", "com.example", "uk.co.example.www", "com.\u{fc}ber"] {
            let whole = xxh3_128_with_seed(key.as_bytes(), seed);
            let start = xxh3_128_with_seed(start(key.as_bytes()), seed);
            assert_eq!(of(key).0 >> 123, start >> 123, "{key}");
            assert_eq!(of(key).0 << 5, whole << 5, "{key}");
        }
        // Names of one start share the top five bits and use all eight slots below them.
        let slots: std::collections::BTreeSet<u8> = (0..1000)
            .map(|i| of(&format!("com.example{i}")).dir_index())
            .collect();
        assert_eq!(slots.len(), 8);
        assert_eq!(
            slots
                .iter()
                .map(|s| s >> 3)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            1
        );
    }

    #[test]
    fn parts() {
        let h = KeyHash(0xAB00_0000_0000_0000_0000_0000_0000_0001);
        assert_eq!(h.dir_index(), 0xAB);
        assert_eq!(h.low64(), 1);
        assert_eq!(KeyHash::from_hex(&h.to_hex()), Some(h));
    }
}
