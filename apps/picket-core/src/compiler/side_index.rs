//! The side index (#153 §6.7): a head's keys and address runs that `overrides.bin`,
//! `answers_digest` and `has_answers` are computed from, so an incremental build writes them
//! without reading the whole key set.
//!
//! It holds every key and run whose value has an allow bit or a rich set ([`MASK`]): the allow
//! items, the answer items (a `$dnsrewrite` or a host mapping is always a rich rule), and the
//! keys whose rich rules are block-only, which [`picket_bundle::overrides::OverridesBuilder`]
//! passes over. A build applies its changes to the previous head's index: the ops whose old or
//! new value is in the mask, and the new runs of the address shards it changes. A fresh build
//! starts from its staged keys and new runs alone.
//!
//! The index is a blob of its own (`kind` bundle), named in the head's version so retention
//! keeps it while the head is kept, and recorded in the build's state
//! ([`super::store::BuildState::override_index`]). A build without it (none recorded, or its blob
//! gone) is a fresh one. The plan names a KV file beside the key-set files; a blob keeps the
//! key-set files' commit and start-up checks as they are, and holds only the allow and answer
//! items, which a large allowlist makes megabytes at most (decision 0160).
//!
//! ```text
//! magic "PKTSIDX\0" · keys varint · per key: key (varint length, bytes), value varint
//! shards varint · per shard: code varint (octet, or 256 for v6), runs varint,
//!                            per run: first u128 LE, last u128 LE, value varint
//! ```

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail};
use picket_bundle::Value;
use picket_bundle::ips::{IpShardId, Run};
use picket_rules::Flags;

use crate::store::codec::{Reader, put_bytes, put_var};

/// The index's magic.
pub const MAGIC: [u8; 8] = *b"PKTSIDX\0";

/// The value bits that put a key or run in the index: an allow level or a rich set.
pub const MASK: u64 = (Flags::ALL_ALLOW.0 | Flags::HAS_RICH.0) as u64;

/// True when a key or run with `value` belongs in the index.
pub fn indexed(value: u64) -> bool {
    value & MASK != 0
}

/// The index of one head (module docs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SideIndex {
    /// The keys, in key order, with their full stored values.
    pub keys: BTreeMap<String, u64>,
    /// The runs of each address shard that has any, sorted.
    pub runs: BTreeMap<IpShardId, Vec<Run>>,
}

impl SideIndex {
    /// Applies a build's key changes: `Some(value)` sets a key (only when [`indexed`]), `None`
    /// removes it.
    pub fn apply_keys(&mut self, changes: impl IntoIterator<Item = (String, Option<u64>)>) {
        for (k, v) in changes {
            match v.filter(|v| indexed(*v)) {
                Some(v) => {
                    self.keys.insert(k, v);
                }
                None => {
                    self.keys.remove(&k);
                }
            }
        }
    }

    /// Replaces the runs of `shard` with those of `runs` that are [`indexed`].
    pub fn set_runs(&mut self, shard: IpShardId, runs: &[Run]) {
        let kept: Vec<Run> = runs.iter().filter(|r| indexed(r.value.0)).copied().collect();
        if kept.is_empty() {
            self.runs.remove(&shard);
        } else {
            self.runs.insert(shard, kept);
        }
    }

    /// The keys as `overrides_of` takes them.
    pub fn key_values(&self) -> impl Iterator<Item = (&[u8], Value)> {
        self.keys
            .iter()
            .map(|(k, v)| (k.as_bytes(), Value::from_stored(*v)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put_var(&mut out, self.keys.len() as u64);
        for (k, v) in &self.keys {
            put_bytes(&mut out, k.as_bytes());
            put_var(&mut out, *v);
        }
        put_var(&mut out, self.runs.len() as u64);
        for (id, runs) in &self.runs {
            put_var(&mut out, u64::from(id.code()));
            put_var(&mut out, runs.len() as u64);
            for r in runs {
                out.extend_from_slice(&r.first.to_le_bytes());
                out.extend_from_slice(&r.last.to_le_bytes());
                put_var(&mut out, r.value.0);
            }
        }
        out
    }

    /// Reads an index, refusing one out of order or with trailing bytes.
    pub fn from_bytes(b: &[u8]) -> Result<SideIndex> {
        let bad = |e: crate::store::StoreError| anyhow!("side index: {e}");
        let mut r = Reader::new(b);
        if r.array::<8>().map_err(bad)? != MAGIC {
            bail!("side index: bad magic");
        }
        let mut out = SideIndex::default();
        let n = r.var().map_err(bad)?;
        let mut last: Option<String> = None;
        for _ in 0..n {
            let k = std::str::from_utf8(r.len_bytes().map_err(bad)?)
                .map_err(|_| anyhow!("side index: a key is not UTF-8"))?
                .to_string();
            let v = r.var().map_err(bad)?;
            if last.as_ref().is_some_and(|l| *l >= k) {
                bail!("side index: keys out of order");
            }
            last = Some(k.clone());
            out.keys.insert(k, v);
        }
        let shards = r.var().map_err(bad)?;
        let mut last_shard: Option<IpShardId> = None;
        for _ in 0..shards {
            let code = r.var().map_err(bad)?;
            let id = match code {
                256 => IpShardId::V6,
                c => IpShardId::V4(u8::try_from(c).map_err(|_| anyhow!("side index: bad shard {c}"))?),
            };
            if last_shard.is_some_and(|l| l >= id) {
                bail!("side index: shards out of order");
            }
            last_shard = Some(id);
            let count = r.var().map_err(bad)?;
            let mut runs = Vec::new();
            for _ in 0..count {
                let first = u128::from_le_bytes(r.array::<16>().map_err(bad)?);
                let last = u128::from_le_bytes(r.array::<16>().map_err(bad)?);
                let value = Value::from_stored(r.var().map_err(bad)?);
                if first > last || runs.last().is_some_and(|p: &Run| p.last >= first) {
                    bail!("side index: runs out of order");
                }
                runs.push(Run { first, last, value });
            }
            out.runs.insert(id, runs);
        }
        if !r.is_empty() {
            bail!("side index: trailing bytes");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(first: u128, last: u128, v: u64) -> Run {
        Run {
            first,
            last,
            value: Value::from_stored(v),
        }
    }

    #[test]
    fn round_trips_and_applies_changes() {
        let allow = u64::from(Flags::A_EXACT.0);
        let block = u64::from(Flags::B_EXACT.0);
        let mut ix = SideIndex::default();
        ix.apply_keys([
            ("example.ok".to_string(), Some(allow)),
            ("example.ads".to_string(), Some(block)),
            ("example.rw".to_string(), Some(256 | (3 << 16))),
        ]);
        assert_eq!(ix.keys.len(), 2, "a block-only key stays out");
        ix.set_runs(
            IpShardId::V4(1),
            &[
                run(1 << 24, (1 << 24) + 5, allow),
                run((1 << 24) + 9, (1 << 24) + 9, block),
            ],
        );
        ix.set_runs(IpShardId::V6, &[run(7, 9, block)]);
        assert_eq!(ix.runs.len(), 1);
        let back = SideIndex::from_bytes(&ix.to_bytes()).unwrap();
        assert_eq!(back, ix);
        ix.apply_keys([
            ("example.ok".to_string(), None),
            ("example.rw".to_string(), Some(block)),
        ]);
        assert!(ix.keys.is_empty());
        let mut bytes = ix.to_bytes();
        bytes.push(0);
        assert!(SideIndex::from_bytes(&bytes).is_err());
        assert!(SideIndex::from_bytes(b"PKTSIDX").is_err());
    }
}
