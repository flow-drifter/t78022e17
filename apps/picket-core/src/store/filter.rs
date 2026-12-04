//! The key filter of a store file: a blocked Bloom filter, 64-byte blocks, about ten bits per
//! distinct key, six bits set per key inside one block. "Possibly here" costs one cache line; a
//! key that was added is never answered "not here".

/// Bytes of one filter block.
pub const BLOCK: usize = 64;
const PROBES: usize = 6;
const BITS_PER_KEY: u64 = 10;
/// The largest filter, in bytes: past about 13 million keys a file's filter gets fewer bits per
/// key rather than more memory.
pub const MAX_BYTES: u64 = 16 << 20;

/// The filter hash of a stored key.
pub fn key_hash(key: &[u8]) -> u64 {
    let h = blake3::hash(key);
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// The number of blocks for `keys` distinct keys (at least one).
pub fn blocks_for(keys: u64) -> u64 {
    let bits = keys.saturating_mul(BITS_PER_KEY);
    let block_bits = (BLOCK as u64) * 8;
    bits.div_ceil(block_bits).clamp(1, MAX_BYTES / BLOCK as u64)
}

/// The block of a hash among `blocks`, and its bit positions inside the block.
fn slots(h: u64, blocks: u64) -> (u64, [u16; PROBES]) {
    // The high half picks the block (multiply-shift, no modulo bias); the low bits, remixed,
    // pick nine-bit positions.
    let block = ((h >> 32) * blocks) >> 32;
    let g = h.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut bits = [0u16; PROBES];
    for (i, b) in bits.iter_mut().enumerate() {
        let v = (g >> (9 * i)) & 511;
        *b = u16::try_from(v).unwrap_or(0);
    }
    (block, bits)
}

/// A filter's bytes: built by a writer, or loaded from a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    bytes: Vec<u8>,
}

impl Filter {
    /// An empty filter sized for `keys` distinct keys.
    pub fn for_keys(keys: u64) -> Filter {
        let blocks = usize::try_from(blocks_for(keys)).unwrap_or(1);
        Filter {
            bytes: vec![0; blocks * BLOCK],
        }
    }

    /// A filter read from a file; `None` when the bytes are not whole blocks.
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Filter> {
        (!bytes.is_empty() && bytes.len().is_multiple_of(BLOCK)).then_some(Filter { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn blocks(&self) -> u64 {
        (self.bytes.len() / BLOCK) as u64
    }

    pub fn insert(&mut self, h: u64) {
        let (block, bits) = slots(h, self.blocks());
        let base = usize::try_from(block).unwrap_or(0) * BLOCK;
        for b in bits {
            let b = usize::from(b);
            if let Some(byte) = self.bytes.get_mut(base + b / 8) {
                *byte |= 1 << (b % 8);
            }
        }
    }

    /// False only when no key with this hash was inserted.
    pub fn may_contain(&self, h: u64) -> bool {
        let (block, bits) = slots(h, self.blocks());
        let base = usize::try_from(block).unwrap_or(0) * BLOCK;
        bits.iter().all(|b| {
            let b = usize::from(*b);
            self.bytes
                .get(base + b / 8)
                .is_some_and(|byte| byte & (1 << (b % 8)) != 0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserted_keys_are_always_found_and_few_others() {
        let n = 20_000u64;
        let mut f = Filter::for_keys(n);
        for i in 0..n {
            f.insert(key_hash(format!("com.example.{i}").as_bytes()));
        }
        for i in 0..n {
            assert!(f.may_contain(key_hash(format!("com.example.{i}").as_bytes())));
        }
        let false_hits = (0..n)
            .filter(|i| f.may_contain(key_hash(format!("org.other.{i}").as_bytes())))
            .count();
        // Ten bits per key in 512-bit blocks: around one percent, never anywhere near five.
        assert!(false_hits < 1000, "{false_hits} false positives of {n}");
        let back = Filter::from_bytes(f.as_bytes().to_vec()).unwrap();
        assert_eq!(back, f);
    }

    #[test]
    fn sizes_are_whole_blocks_within_the_cap() {
        assert_eq!(blocks_for(0), 1);
        assert_eq!(blocks_for(51), 1);
        assert_eq!(blocks_for(52), 2);
        assert_eq!(blocks_for(u64::MAX), MAX_BYTES / BLOCK as u64);
        assert!(Filter::from_bytes(vec![0; 65]).is_none());
        assert!(Filter::from_bytes(Vec::new()).is_none());
        // An empty filter holds nothing; a one-block filter still answers.
        let mut f = Filter::for_keys(0);
        assert!(!f.may_contain(7));
        f.insert(7);
        assert!(f.may_contain(7));
    }
}
