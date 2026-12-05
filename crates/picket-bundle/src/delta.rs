//! Codec 2 binary key and IP range deltas.

#[cfg(feature = "delta-bench")]
pub mod candidate;
pub(crate) mod codec;

#[cfg(feature = "delta-bench")]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(feature = "delta-bench")]
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::checksum::SetChecksum;
use crate::ips::IpShardId;
use crate::value::Value;

/// Largest decompressed delta the reader accepts: room for [`MAX_OPS`] ops of ~100 bytes
/// (README §2 "Bounded"; review round 1, B8).
pub const MAX_DELTA_BYTES: u64 = 64 * 1024 * 1024;
/// Longest line for historical JSON-lines controls.
#[cfg(feature = "delta-bench")]
pub const MAX_LINE: usize = 64 * 1024;
/// Most ops in one delta: 512 Ki, the entries of a 16 MiB overlay at ~30 B each (the largest
/// default `overlay_budget_mib`, edge.md §17). Core compacts before a delta would push an edge's
/// overlays past its budget (bundles.md §5), so a longer delta is never needed; parsed, it costs at
/// most ~40 MB while the overlay is rebuilt. Policy bound (owner to confirm).
pub const MAX_OPS: usize = 512 * 1024;

/// Why a delta is refused.
#[derive(Debug, thiserror::Error)]
pub enum DeltaError {
    #[error("delta gzip/io: {0}")]
    Io(#[from] std::io::Error),
    /// The decoded ops would pass the input's limit ([`DeltaInput::within`]), checked before
    /// they are allocated.
    #[error("a delta's decoded ops need more than the {0} bytes this step may still allocate")]
    OverAllowance(u64),
    #[error("delta is larger than {MAX_DELTA_BYTES} bytes decompressed")]
    TooLarge,
    #[cfg(feature = "delta-bench")]
    #[error("delta line {0} is too long")]
    LineTooLong(usize),
    #[cfg(feature = "delta-bench")]
    #[error("delta line {line}: {source}")]
    Json { line: usize, source: serde_json::Error },
    #[error("delta has no header")]
    NoHeader,
    #[error("delta op {0}: {1}")]
    Op(usize, &'static str),
    #[error("delta has more than {MAX_OPS} ops")]
    TooManyOps,
    #[error("delta header doesn't fit this part: {0}")]
    Header(&'static str),
}

/// A compressed delta, optionally accompanied by the limits in its content-addressed head, and
/// the most its decoded ops may allocate.
#[derive(Clone, Copy)]
pub struct DeltaInput<'a> {
    pub(crate) data: &'a [u8],
    reference: Option<&'a crate::head::DeltaRef>,
    limit: u64,
}

impl<'a> DeltaInput<'a> {
    pub fn listed(data: &'a [u8], reference: &'a crate::head::DeltaRef) -> Self {
        Self {
            data,
            reference: Some(reference),
            limit: u64::MAX,
        }
    }

    /// The same input, its decoded ops refused before they are allocated when they would take
    /// more than `limit` bytes ([`DeltaError::OverAllowance`]; #153 §5.3: what a step's allowance
    /// has left).
    pub fn within(self, limit: u64) -> Self {
        Self { limit, ..self }
    }

    /// The compressed bytes.
    pub fn bytes(self) -> &'a [u8] {
        self.data
    }

    /// Refuses `bytes` of decoded ops past the limit, before they are allocated.
    pub(crate) fn admit(self, bytes: u64) -> Result<(), DeltaError> {
        if bytes > self.limit {
            return Err(DeltaError::OverAllowance(self.limit));
        }
        Ok(())
    }

    pub(crate) fn raw(self) -> Result<u64, DeltaError> {
        // ISIZE is exact for accepted deltas (64 MiB maximum). Both readers also check
        // the actual decoded length, gzip checksum and end of the single member.
        let tail = self.data.last_chunk::<4>().ok_or(DeltaError::NoHeader)?;
        let raw = u64::from(u32::from_le_bytes(*tail));
        if self
            .reference
            .is_some_and(|r| r.size != self.data.len() as u64 || r.raw != raw)
        {
            return Err(DeltaError::Header("compressed or raw size"));
        }
        if raw > MAX_DELTA_BYTES {
            return Err(DeltaError::TooLarge);
        }
        Ok(raw)
    }

    pub(crate) fn matches(self, seq: u64, ops: usize) -> bool {
        self.reference
            .is_none_or(|r| r.seq == seq && u64::from(r.ops) == ops as u64)
    }
}

impl<'a> From<&'a [u8]> for DeltaInput<'a> {
    fn from(data: &'a [u8]) -> Self {
        Self {
            data,
            reference: None,
            limit: u64::MAX,
        }
    }
}

/// A delta a chain reads: anything that gives its [`DeltaInput`] (the edge's charged bytes, or
/// an input itself).
pub trait DeltaSource {
    fn input(&self) -> DeltaInput<'_>;
}

impl DeltaSource for DeltaInput<'_> {
    fn input(&self) -> DeltaInput<'_> {
        *self
    }
}

/// Shared identity and checksums for domain, cold and IP deltas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaHeader {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_shard: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_shard: Option<IpShardId>,
    pub base: String,
    pub seq: u64,
    pub prev_checksum: SetChecksum,
    /// Cold deltas: the set checksum after the upserts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mid_checksum: Option<SetChecksum>,
    pub new_checksum: SetChecksum,
    pub created_at: String,
}

/// A domain or cold delta op.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyOp<K = Vec<u8>> {
    Upsert { key: K, value: Value },
    Delete { key: K },
}

impl<K: AsRef<[u8]>> KeyOp<K> {
    pub fn key(&self) -> &[u8] {
        match self {
            KeyOp::Upsert { key, .. } | KeyOp::Delete { key } => key.as_ref(),
        }
    }
}

/// An IP delta op on a run (IPv4 in the low 32 bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RangeOp {
    Upsert { first: u128, last: u128, value: Value },
    Delete { first: u128, last: u128 },
}

/// A bounded reference into an owned key arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeySpan {
    start: u32,
    len: u16,
}

impl KeySpan {
    pub(crate) fn append(arena: &mut Vec<u8>, key: &[u8]) -> Option<Self> {
        let start = u32::try_from(arena.len()).ok()?;
        let len = u16::try_from(key.len()).ok()?;
        start.checked_add(u32::from(len))?;
        arena.extend_from_slice(key);
        Some(Self { start, len })
    }

    pub(crate) fn read(self, arena: &[u8]) -> Option<&[u8]> {
        let start = usize::try_from(self.start).ok()?;
        arena.get(start..start.checked_add(usize::from(self.len))?)
    }
}

/// Decoded operations share one key arena.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyOps {
    arena: Vec<u8>,
    ops: Vec<KeyOp<KeySpan>>,
}

impl KeyOps {
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = KeyOp<&[u8]>> {
        self.ops.iter().filter_map(|op| {
            Some(match op {
                KeyOp::Upsert { key, value } => KeyOp::Upsert {
                    key: key.read(&self.arena)?,
                    value: *value,
                },
                KeyOp::Delete { key } => KeyOp::Delete {
                    key: key.read(&self.arena)?,
                },
            })
        })
    }

    /// Bytes the decoded ops hold: their key arena and op table, each allocated once at its
    /// exact size ([`crate::alloc::key_ops_bytes`]).
    pub fn memory_usage(&self) -> usize {
        self.arena.capacity().saturating_add(
            self.ops
                .capacity()
                .saturating_mul(std::mem::size_of::<KeyOp<KeySpan>>()),
        )
    }

    /// Bytes of keys the arena holds.
    pub fn key_bytes(&self) -> usize {
        self.arena.len()
    }

    #[cfg(any(test, feature = "delta-bench"))]
    pub(crate) fn push(&mut self, op: &KeyOp) -> Option<()> {
        let key = KeySpan::append(&mut self.arena, op.key())?;
        self.ops.push(match op {
            KeyOp::Upsert { value, .. } => KeyOp::Upsert { key, value: *value },
            KeyOp::Delete { .. } => KeyOp::Delete { key },
        });
        Some(())
    }
}

/// A parsed domain or cold delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDelta {
    pub header: DeltaHeader,
    pub ops: KeyOps,
}

/// A parsed IP delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeDelta {
    pub header: DeltaHeader,
    pub ops: Vec<RangeOp>,
}

/// Checks a key: a reversed name of 1–253 printable ASCII bytes.
pub fn valid_key(k: &[u8]) -> bool {
    !k.is_empty() && k.len() <= 253 && k.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

#[cfg(feature = "delta-bench")]
pub(crate) fn gzip(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut enc = flate2::GzBuilder::new().write(Vec::new(), flate2::Compression::default());
    for l in lines {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing to in-memory Vec GzEncoder is infallible"
        )]
        let _ = enc.write_all(l);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing to in-memory Vec GzEncoder is infallible"
        )]
        let _ = enc.write_all(b"\n");
    }
    enc.finish().unwrap_or_default()
}

/// Reads the lines of a gzip JSON-lines file within the limits, calling `f(line_no, line)` (1-based)
/// for each non-empty line.
#[cfg(feature = "delta-bench")]
pub(crate) fn read_lines(
    input: DeltaInput<'_>,
    mut f: impl FnMut(usize, &[u8]) -> Result<(), DeltaError>,
) -> Result<(), DeltaError> {
    let raw = input.raw()?;
    let dec = flate2::bufread::GzDecoder::new(input.data);
    let mut r = BufReader::new(dec.take(raw.saturating_add(1)));
    let mut total = 0u64;
    let mut line = Vec::new();
    let mut n = 0usize;
    loop {
        line.clear();
        let got = (&mut r)
            .take(u64::try_from(MAX_LINE).unwrap_or(u64::MAX).saturating_add(1))
            .read_until(b'\n', &mut line)?;
        if got == 0 {
            break;
        }
        n = n.saturating_add(1);
        total = total.saturating_add(got as u64);
        if total > raw {
            return Err(DeltaError::TooLarge);
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        } else if got > MAX_LINE {
            return Err(DeltaError::LineTooLong(n));
        }
        if line.len() > MAX_LINE {
            return Err(DeltaError::LineTooLong(n));
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        f(n, &line)?;
    }
    if total != raw || !r.into_inner().into_inner().into_inner().is_empty() {
        return Err(DeltaError::Header("gzip length"));
    }
    Ok(())
}

#[cfg(feature = "delta-bench")]
fn json<'a, T: Deserialize<'a>>(line: usize, b: &'a [u8]) -> Result<T, DeltaError> {
    serde_json::from_slice(b).map_err(|source| DeltaError::Json { line, source })
}

/// Writes a hot or cold delta as codec 2 and returns the exact decompressed length.
pub fn write_key_delta(header: &DeltaHeader, ops: &[KeyOp]) -> Result<(Vec<u8>, u64), DeltaError> {
    codec::write(header, ops, codec::Encoding::Front)
}

/// Decodes a hot or cold delta and enforces any bounds supplied by its head.
pub fn read_key_delta(data: &[u8]) -> Result<KeyDelta, DeltaError> {
    read_key_input(data.into())
}

/// Decodes a hot or cold delta within its head's listing (when it has one) and its limit
/// ([`DeltaInput::within`]).
pub fn read_key_input(input: DeltaInput<'_>) -> Result<KeyDelta, DeltaError> {
    let raw = input.raw()?;
    codec::decode(input, raw, codec::Encoding::Front)
}

/// An address (IPv4 in the low 32 bits) as an `IpAddr`.
#[cfg(feature = "delta-bench")]
#[expect(
    clippy::cast_possible_truncation,
    reason = "an IPv4 address is the low 32 bits"
)]
pub fn addr_ip(v4: bool, a: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(std::net::Ipv4Addr::from(a as u32))
    } else {
        IpAddr::V6(std::net::Ipv6Addr::from(a))
    }
}

/// Writes an IP delta as codec 2 (`PKTD\x02\x03`): upserts then deletes, each sorted and disjoint
/// within the shard, returning the compressed bytes and exact decompressed length.
pub fn write_range_delta(header: &DeltaHeader, ops: &[RangeOp]) -> Result<(Vec<u8>, u64), DeltaError> {
    codec::write_ranges(header, ops)
}

/// Parses a codec 2 IP delta; every range must be inside the header's shard, and each group
/// (upserts, deletes) must be strictly sorted and disjoint.
pub fn read_range_delta(data: &[u8]) -> Result<RangeDelta, DeltaError> {
    read_range_input(data.into())
}

/// Parses a codec 2 IP delta within its head's listing (when it has one) and its limit
/// ([`DeltaInput::within`]). Its op table is reserved once, from the counts in its header,
/// admitted first.
pub fn read_range_input(input: DeltaInput<'_>) -> Result<RangeDelta, DeltaError> {
    let raw = input.raw()?;
    codec::decode_ranges(input, raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn header() -> DeltaHeader {
        DeltaHeader {
            bundle: "b".into(),
            shard: Some(3),
            cold_shard: None,
            ip_shard: None,
            base: "a".repeat(64),
            seq: 42,
            prev_checksum: SetChecksum(1),
            mid_checksum: None,
            new_checksum: SetChecksum(2),
            created_at: "2026-11-21T00:00:00Z".into(),
        }
    }

    #[test]
    fn key_delta_roundtrip_and_determinism() {
        let ops = vec![
            KeyOp::Delete {
                key: b"net.example.old".to_vec(),
            },
            KeyOp::Upsert {
                key: b"com.example.ads".to_vec(),
                value: Value(3),
            },
            KeyOp::Upsert {
                key: b"com.a".to_vec(),
                value: Value(1),
            },
        ];
        let (a, raw) = write_key_delta(&header(), &ops).unwrap();
        let mut rev = ops.clone();
        rev.reverse();
        assert_eq!(
            (a.clone(), raw),
            write_key_delta(&header(), &rev).unwrap(),
            "byte-identical"
        );
        let d = read_key_delta(a.as_slice()).unwrap();
        assert_eq!(d.header, header());
        assert_eq!(d.ops.iter().next().unwrap().key(), b"com.a");
        assert_eq!(d.ops.len(), 3);
        let mut magic = [0; 6];
        flate2::read::GzDecoder::new(a.as_slice())
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(&magic, b"PKTD\x02\x00");
        // Reserved top 16 value bits are refused by the key delta writer.
        assert!(
            write_key_delta(
                &header(),
                &[KeyOp::Upsert {
                    key: b"com.a".to_vec(),
                    value: Value(1 | (1 << 48)),
                }],
            )
            .is_err()
        );
    }

    fn range_header(shard: IpShardId) -> DeltaHeader {
        let mut h = header();
        h.shard = None;
        h.ip_shard = Some(shard);
        h
    }

    fn raw_range_frame(h: &DeltaHeader, up: u32, del: u32, shard_code: u32, body: &[u8]) -> Vec<u8> {
        let mut raw = Vec::from(*b"PKTD\x02\x03");
        raw.extend_from_slice(&up.to_le_bytes());
        raw.extend_from_slice(&del.to_le_bytes());
        raw.extend_from_slice(&shard_code.to_le_bytes());
        raw.extend_from_slice(&h.seq.to_le_bytes());
        raw.extend_from_slice(&crate::bytes::from_hex::<32>(&h.base).unwrap());
        raw.extend_from_slice(&h.prev_checksum.0.to_le_bytes());
        raw.extend_from_slice(&h.new_checksum.0.to_le_bytes());
        codec::put_text(&mut raw, &h.bundle).unwrap();
        codec::put_text(&mut raw, &h.created_at).unwrap();
        raw.extend_from_slice(body);
        let mut frame = codec::FrameWriter::new();
        frame.append(&raw).unwrap();
        frame.finish().unwrap().0
    }

    #[test]
    fn range_delta_roundtrip() {
        let h = range_header(IpShardId::V4(45));
        let a = |s: &str| u128::from(u32::from(s.parse::<std::net::Ipv4Addr>().unwrap()));
        // Upsert and delete may touch the same range (run value change / split / merge).
        let ops = vec![
            RangeOp::Upsert {
                first: a("45.12.0.0"),
                last: a("45.12.3.255"),
                value: Value(1),
            },
            RangeOp::Upsert {
                first: a("45.12.8.0"),
                last: a("45.12.8.255"),
                value: Value(3),
            },
            RangeOp::Delete {
                first: a("45.12.0.0"),
                last: a("45.12.3.255"),
            },
            RangeOp::Delete {
                first: a("45.12.4.0"),
                last: a("45.12.7.255"),
            },
        ];
        let (bytes, raw) = write_range_delta(&h, &ops).unwrap();
        let mut rev = ops.clone();
        rev.reverse();
        assert_eq!(
            (bytes.clone(), raw),
            write_range_delta(&h, &rev).unwrap(),
            "byte-identical"
        );
        let d = read_range_delta(&bytes).unwrap();
        assert_eq!(d.header, h);
        assert_eq!(d.ops, ops);
        assert_eq!(d.ops.capacity(), ops.len());
        let mut magic = [0; 6];
        flate2::read::GzDecoder::new(bytes.as_slice())
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(&magic, b"PKTD\x02\x03");
        // Key and verdict decoders refuse a range delta; range decoder refuses a key delta.
        assert!(read_key_delta(&bytes).is_err());
        assert!(crate::verdict::read_delta(&bytes).is_err());
        let (key_bytes, _) = write_key_delta(&header(), &[]).unwrap();
        assert!(matches!(
            read_range_delta(&key_bytes),
            Err(DeltaError::Header("range codec"))
        ));

        let reference = crate::head::DeltaRef {
            seq: h.seq,
            blake3: crate::bytes::object_id(&bytes),
            size: bytes.len() as u64,
            raw,
            ops: ops.len() as u32,
        };
        let read = |r: &crate::head::DeltaRef| read_range_input(DeltaInput::listed(&bytes, r));
        assert_eq!(read(&reference).unwrap(), d);
        let need = crate::alloc::range_ops_bytes(ops.len() as u64);
        let listed = DeltaInput::listed(&bytes, &reference);
        assert_eq!(
            read_range_input(listed.within(need)).unwrap().ops.capacity(),
            ops.len()
        );
        assert!(matches!(
            read_range_input(listed.within(need - 1)),
            Err(DeltaError::OverAllowance(_))
        ));
        for wrong in [
            crate::head::DeltaRef {
                ops: ops.len() as u32 - 1,
                ..reference.clone()
            },
            crate::head::DeltaRef {
                ops: ops.len() as u32 + 1,
                ..reference.clone()
            },
            crate::head::DeltaRef {
                raw: reference.raw + 1,
                ..reference.clone()
            },
            crate::head::DeltaRef {
                seq: h.seq + 1,
                ..reference.clone()
            },
            crate::head::DeltaRef {
                size: reference.size - 1,
                ..reference.clone()
            },
        ] {
            assert!(read(&wrong).is_err());
        }

        // Empty range delta roundtrips cleanly, even with a zero op-table allowance.
        let (empty, empty_raw) = write_range_delta(&h, &[]).unwrap();
        let empty_d = read_range_input(DeltaInput::from(empty.as_slice()).within(0)).unwrap();
        assert!(empty_d.ops.is_empty());
        assert_eq!(DeltaInput::from(empty.as_slice()).raw().unwrap(), empty_raw);

        // IPv6 roundtrip including u128::MAX boundary.
        let h6 = range_header(IpShardId::V6);
        let v6_ops = vec![
            RangeOp::Upsert {
                first: 0,
                last: 10,
                value: Value(1),
            },
            RangeOp::Upsert {
                first: u128::MAX - 5,
                last: u128::MAX,
                value: Value(7),
            },
            RangeOp::Delete {
                first: 0,
                last: u128::MAX,
            },
        ];
        let (bytes6, _) = write_range_delta(&h6, &v6_ops).unwrap();
        let d6 = read_range_delta(&bytes6).unwrap();
        assert_eq!(d6.header, h6);
        assert_eq!(d6.ops, v6_ops);

        // Writer refuses out-of-shard, reversed, and intra-group overlapping ranges.
        assert!(matches!(
            write_range_delta(
                &h,
                &[RangeOp::Delete {
                    first: a("46.0.0.0"),
                    last: a("46.0.0.1"),
                }],
            ),
            Err(DeltaError::Op(1, "range"))
        ));
        assert!(matches!(
            write_range_delta(
                &h,
                &[RangeOp::Delete {
                    first: a("45.0.0.2"),
                    last: a("45.0.0.1"),
                }],
            ),
            Err(DeltaError::Op(1, "range"))
        ));
        assert!(matches!(
            write_range_delta(
                &h,
                &[
                    RangeOp::Upsert {
                        first: a("45.0.0.1"),
                        last: a("45.0.0.5"),
                        value: Value(1),
                    },
                    RangeOp::Upsert {
                        first: a("45.0.0.5"),
                        last: a("45.0.0.9"),
                        value: Value(2),
                    },
                ],
            ),
            Err(DeltaError::Op(2, "range"))
        ));

        // Overlapping deletes report the encoded-stream 1-based op index (after upserts).
        assert!(matches!(
            write_range_delta(
                &h,
                &[
                    RangeOp::Upsert {
                        first: a("45.0.0.1"),
                        last: a("45.0.0.1"),
                        value: Value(1),
                    },
                    RangeOp::Delete {
                        first: a("45.0.0.2"),
                        last: a("45.0.0.5"),
                    },
                    RangeOp::Delete {
                        first: a("45.0.0.5"),
                        last: a("45.0.0.9"),
                    },
                ],
            ),
            Err(DeltaError::Op(3, "range"))
        ));
        assert!(matches!(
            write_range_delta(
                &h,
                &[RangeOp::Upsert {
                    first: a("45.0.0.1"),
                    last: a("45.0.0.2"),
                    value: Value(1 | (1 << 48)),
                }],
            ),
            Err(DeltaError::Op(1, "value"))
        ));
        // Invalid header combinations are refused by the writer.
        for bad_header in [
            DeltaHeader {
                ip_shard: None,
                ..h.clone()
            },
            DeltaHeader {
                shard: Some(1),
                ..h.clone()
            },
            DeltaHeader {
                cold_shard: Some(1),
                ..h.clone()
            },
            DeltaHeader {
                mid_checksum: Some(SetChecksum(9)),
                ..h.clone()
            },
        ] {
            assert!(matches!(
                write_range_delta(&bad_header, &[]),
                Err(DeltaError::Header("ip_shard"))
            ));
        }

        // Reader refuses out-of-shard, reversed, unsorted, overlapping ranges, invalid shard
        // codes, non-canonical varints, and trailing bytes inside or after the gzip member.
        let mut out_of_shard = Vec::new();
        out_of_shard.extend_from_slice(&(a("46.0.0.0") as u32).to_le_bytes());
        out_of_shard.extend_from_slice(&(a("46.0.0.1") as u32).to_le_bytes());
        let bad = raw_range_frame(&h, 0, 1, IpShardId::V4(45).code(), &out_of_shard);
        assert!(matches!(read_range_delta(&bad), Err(DeltaError::Op(1, "range"))));

        let mut reversed = Vec::new();
        reversed.extend_from_slice(&(a("45.0.0.5") as u32).to_le_bytes());
        reversed.extend_from_slice(&(a("45.0.0.4") as u32).to_le_bytes());
        let bad_rev = raw_range_frame(&h, 0, 1, IpShardId::V4(45).code(), &reversed);
        assert!(matches!(
            read_range_delta(&bad_rev),
            Err(DeltaError::Op(1, "range"))
        ));

        let mut unsorted = Vec::new();
        for addr in [a("45.0.0.8"), a("45.0.0.9"), a("45.0.0.1"), a("45.0.0.2")] {
            unsorted.extend_from_slice(&(addr as u32).to_le_bytes());
        }
        let bad_order = raw_range_frame(&h, 0, 2, IpShardId::V4(45).code(), &unsorted);
        assert!(matches!(
            read_range_delta(&bad_order),
            Err(DeltaError::Op(2, "range"))
        ));

        let mut overlapping = Vec::new();
        for addr in [a("45.0.0.1"), a("45.0.0.5"), a("45.0.0.5"), a("45.0.0.9")] {
            overlapping.extend_from_slice(&(addr as u32).to_le_bytes());
        }
        let bad_overlap = raw_range_frame(&h, 0, 2, IpShardId::V4(45).code(), &overlapping);
        assert!(matches!(
            read_range_delta(&bad_overlap),
            Err(DeltaError::Op(2, "range"))
        ));

        // Non-canonical varint ([0x81, 0x00]) is rejected.
        let mut non_canon = Vec::new();
        non_canon.extend_from_slice(&(a("45.0.0.1") as u32).to_le_bytes());
        non_canon.extend_from_slice(&(a("45.0.0.2") as u32).to_le_bytes());
        non_canon.extend_from_slice(&[0x81, 0x00]);
        let bad_varint = raw_range_frame(&h, 1, 0, IpShardId::V4(45).code(), &non_canon);
        assert!(matches!(read_range_delta(&bad_varint), Err(DeltaError::Io(_))));

        // Trailing byte inside the uncompressed payload is rejected by finish().
        let mut inner_trailing = Vec::new();
        inner_trailing.extend_from_slice(&(a("45.0.0.1") as u32).to_le_bytes());
        inner_trailing.extend_from_slice(&(a("45.0.0.2") as u32).to_le_bytes());
        inner_trailing.push(0);
        let bad_inner = raw_range_frame(&h, 0, 1, IpShardId::V4(45).code(), &inner_trailing);
        assert!(matches!(read_range_delta(&bad_inner), Err(DeltaError::Io(_))));

        // Reserved top 16 value bits from a future format are masked via Value::from_stored on read.
        let mut future_val = Vec::new();
        future_val.extend_from_slice(&(a("45.0.0.1") as u32).to_le_bytes());
        future_val.extend_from_slice(&(a("45.0.0.2") as u32).to_le_bytes());
        codec::put_varint(&mut future_val, 3 | (0xabcd << 48)).unwrap();
        let masked_frame = raw_range_frame(&h, 1, 0, IpShardId::V4(45).code(), &future_val);
        let masked = read_range_delta(&masked_frame).unwrap();
        assert_eq!(
            masked.ops,
            vec![RangeOp::Upsert {
                first: a("45.0.0.1"),
                last: a("45.0.0.2"),
                value: Value(3),
            }]
        );

        let bad_shard = raw_range_frame(&h, 0, 0, 257, &[]);
        assert!(matches!(
            read_range_delta(&bad_shard),
            Err(DeltaError::Header("ip_shard"))
        ));

        // Concatenating a second copy of the valid gzip member keeps the trailing ISIZE equal to
        // the first member's raw length, exercising finish()'s single-member check directly.
        let mut two_members = bytes.clone();
        two_members.extend_from_slice(&bytes);
        assert!(matches!(read_range_delta(&two_members), Err(DeltaError::Io(_))));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(read_range_delta(&trailing).is_err());
    }

    /// Every IP range op takes at least 8 bytes (IPv4) or 32 bytes (IPv6) plus 1 value byte for
    /// upserts: a body shorter than that for its counts is refused before its op table is admitted
    /// or reserved.
    #[test]
    fn a_range_body_shorter_than_minimum_is_refused_first() {
        let up = 100u32;
        let del = 50u32;
        for (shard, pair) in [(IpShardId::V4(198), 8usize), (IpShardId::V6, 32usize)] {
            let h = range_header(shard);
            let min = (up as usize + del as usize) * pair + up as usize;
            let short = raw_range_frame(&h, up, del, shard.code(), &vec![0u8; min - 1]);
            assert!(matches!(
                read_range_input(DeltaInput::from(short.as_slice()).within(0)),
                Err(DeltaError::Io(_))
            ));
            let long_enough = raw_range_frame(&h, up, del, shard.code(), &vec![0u8; min]);
            assert!(matches!(
                read_range_input(DeltaInput::from(long_enough.as_slice()).within(0)),
                Err(DeltaError::OverAllowance(0))
            ));
        }
    }

    /// Front coding lets a few bytes carry a long key, so the arena a delta decodes into is not
    /// bounded by its decompressed size: it is admitted against the input's limit, from the
    /// counts in its header, before it is reserved, and it is exactly what the ops then hold.
    #[test]
    fn a_key_arena_is_admitted_before_it_is_reserved() {
        let stem = "a".repeat(240);
        let ops: Vec<KeyOp> = (0..2000)
            .map(|i| KeyOp::Delete {
                key: format!("{stem}{i:05}").into_bytes(),
            })
            .collect();
        let key_bytes: u64 = ops.iter().map(|o| o.key().len() as u64).sum();
        let (gz, raw) = write_key_delta(&header(), &ops).unwrap();
        assert!(
            key_bytes > raw * 20,
            "{key_bytes} key bytes from {raw} decompressed"
        );
        let need = crate::alloc::key_ops_bytes(ops.len() as u64, key_bytes);
        let input = DeltaInput::from(gz.as_slice());
        assert!(matches!(
            read_key_input(input.within(need - 1)),
            Err(DeltaError::OverAllowance(_))
        ));
        let d = read_key_input(input.within(need)).unwrap();
        assert_eq!(d.ops.memory_usage() as u64, need);
        assert_eq!(d.ops.key_bytes() as u64, key_bytes);
    }

    /// Every front-coded row takes at least three bytes (a prefix length, a tail length and one
    /// new byte): a body shorter than that for its counts is refused before anything is
    /// reserved, so a limit below the arena isn't even consulted.
    #[test]
    fn a_body_shorter_than_three_bytes_a_row_is_refused_first() {
        let rows = 1000usize;
        let body = |len: usize| {
            let h = header();
            let mut row = codec::start(0, 0, rows, (rows * 253) as u32).unwrap();
            row.extend_from_slice(&h.shard.unwrap().to_le_bytes());
            row.extend_from_slice(&h.seq.to_le_bytes());
            row.extend_from_slice(&crate::bytes::from_hex::<32>(&h.base).unwrap());
            row.extend_from_slice(&h.prev_checksum.0.to_le_bytes());
            row.extend_from_slice(&h.new_checksum.0.to_le_bytes());
            codec::put_text(&mut row, &h.bundle).unwrap();
            codec::put_text(&mut row, &h.created_at).unwrap();
            row.resize(row.len() + len, 1);
            let mut frame = codec::FrameWriter::new();
            frame.append(&row).unwrap();
            frame.finish().unwrap().0
        };
        let short = body(rows * 3 - 1);
        assert!(matches!(
            read_key_input(DeltaInput::from(short.as_slice()).within(0)),
            Err(DeltaError::Io(_))
        ));
        let long_enough = body(rows * 3);
        assert!(matches!(
            read_key_input(DeltaInput::from(long_enough.as_slice()).within(0)),
            Err(DeltaError::OverAllowance(0))
        ));
    }

    /// The writer rejects an oversized operation count before sorting or checking entries.
    #[test]
    fn op_cap() {
        let ops = vec![KeyOp::Delete { key: b"a".to_vec() }; MAX_OPS + 1];
        assert!(matches!(
            write_key_delta(&header(), &ops),
            Err(DeltaError::TooManyOps)
        ));
        let h = range_header(IpShardId::V4(198));
        let first = u128::from(u32::from_be_bytes([198, 51, 100, 1]));
        let range_ops = vec![RangeOp::Delete { first, last: first }; MAX_OPS + 1];
        assert!(matches!(
            write_range_delta(&h, &range_ops),
            Err(DeltaError::TooManyOps)
        ));
        let over = raw_range_frame(&h, (MAX_OPS as u32) + 1, 0, IpShardId::V4(198).code(), &[]);
        assert!(matches!(read_range_delta(&over), Err(DeltaError::TooManyOps)));
    }

    #[test]
    fn range_malformed_inputs() {
        assert!(matches!(read_range_delta(b""), Err(DeltaError::NoHeader)));
        assert!(read_range_delta(b"not gzip").is_err());
        let empty_gz = codec::FrameWriter::new().finish().unwrap().0;
        assert!(read_range_delta(&empty_gz).is_err());
    }
}
