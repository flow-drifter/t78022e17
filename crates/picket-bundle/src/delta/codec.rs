//! Codec 2 binary framing for front-coded domain keys and fixed-width IP ranges.
use std::io::{self, BufRead, BufReader, Read, Write};

use super::{
    DeltaHeader, KeyDelta, KeyOp, KeyOps, KeySpan, MAX_DELTA_BYTES, MAX_OPS, RangeDelta, RangeOp, valid_key,
};
use crate::ips::IpShardId;
use crate::{SetChecksum, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    #[cfg(feature = "delta-bench")]
    Plain,
    Front,
}

pub(crate) fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(crate) fn array<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut out = [0; N];
    r.read_exact(&mut out)?;
    Ok(out)
}

pub(crate) fn put_text(w: &mut Vec<u8>, text: &str) -> io::Result<()> {
    w.push(u8::try_from(text.len()).map_err(|_| invalid())?);
    w.extend_from_slice(text.as_bytes());
    Ok(())
}

pub(crate) fn text(r: &mut impl Read) -> io::Result<String> {
    let n = usize::from(array::<1>(r)?[0]);
    let mut text = vec![0; n];
    r.read_exact(&mut text)?;
    String::from_utf8(text).map_err(|_| invalid())
}

pub(crate) fn put_varint(w: &mut Vec<u8>, mut value: u64) -> io::Result<()> {
    while value >= 128 {
        w.push(u8::try_from(value & 127).map_err(|_| invalid())? | 128);
        value >>= 7;
    }
    w.push(u8::try_from(value).map_err(|_| invalid())?);
    Ok(())
}

pub(crate) fn varint(r: &mut impl Read) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let b = array::<1>(r)?[0];
        if shift == 63 && b > 1 {
            return Err(invalid());
        }
        value |= u64::from(b & 127) << shift;
        if b < 128 {
            return if shift == 0 || b != 0 {
                Ok(value)
            } else {
                Err(invalid())
            };
        }
    }
    Err(invalid())
}

/// Gzip envelope, codec version and part identity, followed by sorted upserts and deletes.
pub fn write(
    header: &DeltaHeader,
    ops: &[KeyOp],
    encoding: Encoding,
) -> Result<(Vec<u8>, u64), super::DeltaError> {
    if ops.len() > MAX_OPS {
        return Err(super::DeltaError::TooManyOps);
    }
    let (kind, shard) = match (header.shard, header.cold_shard, header.ip_shard) {
        (Some(s), None, None) if header.mid_checksum.is_none() => (0, s),
        (None, Some(s), None) => (1, s),
        _ => return Err(invalid().into()),
    };
    let mut up = Vec::new();
    let mut del = Vec::new();
    let mut key_bytes = 0u32;
    for op in ops {
        if !valid_key(op.key()) {
            return Err(invalid().into());
        }
        key_bytes = key_bytes
            .checked_add(u32::try_from(op.key().len()).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        match op {
            KeyOp::Upsert { value, .. } => {
                if value.0 & !Value::DEFINED != 0 {
                    return Err(invalid().into());
                }
                up.push(op);
            }
            KeyOp::Delete { .. } => del.push(op),
        }
    }
    if u64::from(key_bytes) > MAX_DELTA_BYTES {
        return Err(super::DeltaError::TooLarge);
    }
    up.sort_unstable_by(|a, b| a.key().cmp(b.key()));
    del.sort_unstable_by(|a, b| a.key().cmp(b.key()));
    unique_runs(up.iter().map(|o| o.key()), del.iter().map(|o| o.key()))?;
    let mut row = start(kind, up.len(), del.len(), key_bytes)?;
    row.extend_from_slice(&shard.to_le_bytes());
    row.extend_from_slice(&header.seq.to_le_bytes());
    row.extend_from_slice(&crate::bytes::from_hex::<32>(&header.base).ok_or_else(invalid)?);
    row.extend_from_slice(&header.prev_checksum.0.to_le_bytes());
    if kind == 1 {
        row.extend_from_slice(&header.mid_checksum.ok_or_else(invalid)?.0.to_le_bytes());
    }
    row.extend_from_slice(&header.new_checksum.0.to_le_bytes());
    put_text(&mut row, &header.bundle)?;
    put_text(&mut row, &header.created_at)?;
    let mut frame = FrameWriter::new();
    frame.append(&row)?;
    for group in [up, del] {
        let mut prev: &[u8] = &[];
        for op in group {
            row.clear();
            let key = op.key();
            if key <= prev {
                return Err(invalid().into());
            }
            let prefix = if encoding == Encoding::Front {
                let p = key.iter().zip(prev).take_while(|(a, b)| a == b).count();
                row.push(u8::try_from(p).map_err(|_| invalid())?);
                p
            } else {
                0
            };
            let tail = key.get(prefix..).ok_or_else(invalid)?;
            row.push(u8::try_from(tail.len()).map_err(|_| invalid())?);
            row.extend_from_slice(tail);
            if let KeyOp::Upsert { value, .. } = op {
                put_varint(&mut row, value.0)?;
            }
            frame.append(&row)?;
            prev = key;
        }
    }
    frame.finish()
}

fn span(op: &KeyOp<KeySpan>) -> KeySpan {
    match op {
        KeyOp::Upsert { key, .. } | KeyOp::Delete { key } => *key,
    }
}

/// Decodes into one reserved key arena. The advertised raw size and operation bounds apply
/// before the input can reserve memory. No individual operation allocates.
#[cfg(feature = "delta-bench")]
pub fn read(data: &[u8], raw: u64, encoding: Encoding) -> io::Result<KeyDelta> {
    decode(data.into(), raw, encoding).map_err(|e| match e {
        super::DeltaError::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    })
}

/// [`read`] for an input that may carry its head's bounds and a limit: the arena and op table
/// ([`crate::alloc::key_ops_bytes`]) are admitted against the limit before they are reserved.
pub(crate) fn decode(
    input: super::DeltaInput<'_>,
    raw: u64,
    encoding: Encoding,
) -> Result<KeyDelta, super::DeltaError> {
    if raw > MAX_DELTA_BYTES {
        return Err(invalid().into());
    }
    let decoder = flate2::bufread::GzDecoder::new(input.data);
    let mut r = BufReader::new(decoder.take(raw.saturating_add(1)));
    if &array::<4>(&mut r)? != b"PKTD" || array::<1>(&mut r)? != [2] {
        return Err(invalid().into());
    }
    let kind = array::<1>(&mut r)?[0];
    if kind > 1 {
        return Err(invalid().into());
    }
    let Counts {
        up,
        del,
        bytes,
        total: n,
    } = Counts::read(&mut r, 253)?;
    let shard = u32::from_le_bytes(array(&mut r)?);
    let seq = u64::from_le_bytes(array(&mut r)?);
    if !input.matches(seq, n) {
        return Err(invalid().into());
    }
    let base = crate::bytes::to_hex(&array::<32>(&mut r)?);
    let prev_checksum = SetChecksum(u128::from_le_bytes(array(&mut r)?));
    let mid_checksum = if kind == 1 {
        Some(SetChecksum(u128::from_le_bytes(array(&mut r)?)))
    } else {
        None
    };
    let new_checksum = SetChecksum(u128::from_le_bytes(array(&mut r)?));
    let header = DeltaHeader {
        bundle: text(&mut r)?,
        created_at: text(&mut r)?,
        shard: (kind == 0).then_some(shard),
        cold_shard: (kind == 1).then_some(shard),
        ip_shard: None,
        seq,
        base,
        prev_checksum,
        mid_checksum,
        new_checksum,
    };
    // A front-coded row holds a prefix length, a tail length and at least one new byte (a key
    // above the one before it is never a prefix of it); an upsert adds at least one value byte.
    let minimum = match encoding {
        #[cfg(feature = "delta-bench")]
        Encoding::Plain => bytes.saturating_add(n).saturating_add(up),
        Encoding::Front => n.saturating_mul(3).saturating_add(up),
    };
    if minimum as u64 > remaining(&r) {
        return Err(invalid().into());
    }
    let wide = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    input.admit(crate::alloc::key_ops_bytes(wide(n), wide(bytes)))?;
    let mut out = KeyOps {
        arena: Vec::with_capacity(bytes),
        ops: Vec::with_capacity(n),
    };
    for (upserts, count) in [(true, up), (false, del)] {
        let mut prev = KeySpan::default();
        for _ in 0..count {
            let prefix = if encoding == Encoding::Front {
                usize::from(array::<1>(&mut r)?[0])
            } else {
                0
            };
            let tail = usize::from(array::<1>(&mut r)?[0]);
            let key = read_key(&mut r, &mut out.arena, prev, prefix, tail, bytes, 253)?;
            if !valid_key(key.read(&out.arena).ok_or_else(invalid)?) {
                return Err(invalid().into());
            }
            out.ops.push(if upserts {
                KeyOp::Upsert {
                    key,
                    value: Value::from_stored(varint(&mut r)?),
                }
            } else {
                KeyOp::Delete { key }
            });
            prev = key;
        }
    }
    if out.arena.len() != bytes {
        return Err(invalid().into());
    }
    finish(r)?;
    let (adds, removes) = out.ops.split_at_checked(up).ok_or_else(invalid)?;
    let keys = |op: &KeyOp<KeySpan>| span(op).read(&out.arena).unwrap_or_default();
    unique_runs(adds.iter().map(keys), removes.iter().map(keys))?;
    Ok(KeyDelta { header, ops: out })
}

fn put_addr(w: &mut Vec<u8>, v4: bool, addr: u128) -> io::Result<()> {
    if v4 {
        w.extend_from_slice(&u32::try_from(addr).map_err(|_| invalid())?.to_le_bytes());
    } else {
        w.extend_from_slice(&addr.to_le_bytes());
    }
    Ok(())
}

fn read_addr(r: &mut impl Read, v4: bool) -> io::Result<u128> {
    if v4 {
        Ok(u128::from(u32::from_le_bytes(array::<4>(r)?)))
    } else {
        Ok(u128::from_le_bytes(array::<16>(r)?))
    }
}

/// Gzip envelope, codec 2 (`PKTD\x02\x03`) and IP shard identity, followed by sorted disjoint
/// upserts and sorted disjoint deletes.
pub fn write_ranges(header: &DeltaHeader, ops: &[RangeOp]) -> Result<(Vec<u8>, u64), super::DeltaError> {
    if ops.len() > MAX_OPS {
        return Err(super::DeltaError::TooManyOps);
    }
    let shard = match (header.shard, header.cold_shard, header.ip_shard) {
        (None, None, Some(s)) if header.mid_checksum.is_none() => s,
        _ => return Err(super::DeltaError::Header("ip_shard")),
    };
    let v4 = shard.is_v4();
    let (lo, hi) = shard.bounds();
    let up_count = ops
        .iter()
        .filter(|op| matches!(op, RangeOp::Upsert { .. }))
        .count();
    let mut up: Vec<(u128, u128, Value)> = Vec::with_capacity(up_count);
    let mut del: Vec<(u128, u128)> = Vec::with_capacity(ops.len().saturating_sub(up_count));
    for (i, op) in ops.iter().enumerate() {
        let (first, last) = match *op {
            RangeOp::Upsert { first, last, .. } | RangeOp::Delete { first, last } => (first, last),
        };
        if first > last || first < lo || last > hi {
            return Err(super::DeltaError::Op(i.saturating_add(1), "range"));
        }
        match *op {
            RangeOp::Upsert { first, last, value } => {
                if value.0 & !Value::DEFINED != 0 {
                    return Err(super::DeltaError::Op(i.saturating_add(1), "value"));
                }
                up.push((first, last, value));
            }
            RangeOp::Delete { first, last } => del.push((first, last)),
        }
    }
    up.sort_unstable_by_key(|&(first, last, _)| (first, last));
    del.sort_unstable_by_key(|&(first, last)| (first, last));
    let mut prev_last: Option<u128> = None;
    for (i, &(first, last, _)) in up.iter().enumerate() {
        if prev_last.is_some_and(|p| p >= first) {
            return Err(super::DeltaError::Op(i.saturating_add(1), "range"));
        }
        prev_last = Some(last);
    }
    let mut prev_last: Option<u128> = None;
    for (i, &(first, last)) in del.iter().enumerate() {
        if prev_last.is_some_and(|p| p >= first) {
            return Err(super::DeltaError::Op(
                up.len().saturating_add(i).saturating_add(1),
                "range",
            ));
        }
        prev_last = Some(last);
    }
    let mut row = Vec::from(*b"PKTD");
    row.extend_from_slice(&[2, 3]);
    for count in [up.len(), del.len()] {
        row.extend_from_slice(
            &u32::try_from(count)
                .map_err(|_| super::DeltaError::TooManyOps)?
                .to_le_bytes(),
        );
    }
    row.extend_from_slice(&shard.code().to_le_bytes());
    row.extend_from_slice(&header.seq.to_le_bytes());
    row.extend_from_slice(&crate::bytes::from_hex::<32>(&header.base).ok_or_else(invalid)?);
    row.extend_from_slice(&header.prev_checksum.0.to_le_bytes());
    row.extend_from_slice(&header.new_checksum.0.to_le_bytes());
    put_text(&mut row, &header.bundle)?;
    put_text(&mut row, &header.created_at)?;
    let mut frame = FrameWriter::new();
    frame.append(&row)?;
    for (first, last, value) in up {
        row.clear();
        put_addr(&mut row, v4, first)?;
        put_addr(&mut row, v4, last)?;
        put_varint(&mut row, value.0)?;
        frame.append(&row)?;
    }
    for (first, last) in del {
        row.clear();
        put_addr(&mut row, v4, first)?;
        put_addr(&mut row, v4, last)?;
        frame.append(&row)?;
    }
    frame.finish()
}

/// Decodes a codec 2 IP range delta (`PKTD\x02\x03`) into one reserved op table, checking its
/// listed bounds, minimum body length, and allocation limit before reserving memory.
pub(crate) fn decode_ranges(input: super::DeltaInput<'_>, raw: u64) -> Result<RangeDelta, super::DeltaError> {
    if raw > MAX_DELTA_BYTES {
        return Err(super::DeltaError::TooLarge);
    }
    let decoder = flate2::bufread::GzDecoder::new(input.data);
    let mut r = BufReader::new(decoder.take(raw.saturating_add(1)));
    if &array::<6>(&mut r)? != b"PKTD\x02\x03" {
        return Err(super::DeltaError::Header("range codec"));
    }
    let mut count = || usize::try_from(u32::from_le_bytes(array(&mut r)?)).map_err(|_| invalid());
    let up = count()?;
    let del = count()?;
    let total = up.checked_add(del).ok_or(super::DeltaError::TooManyOps)?;
    if total > MAX_OPS {
        return Err(super::DeltaError::TooManyOps);
    }
    let shard = IpShardId::from_code(u32::from_le_bytes(array(&mut r)?))
        .ok_or(super::DeltaError::Header("ip_shard"))?;
    let seq = u64::from_le_bytes(array(&mut r)?);
    if !input.matches(seq, total) {
        return Err(super::DeltaError::Header("sequence or op count"));
    }
    let base = crate::bytes::to_hex(&array::<32>(&mut r)?);
    let prev_checksum = SetChecksum(u128::from_le_bytes(array(&mut r)?));
    let new_checksum = SetChecksum(u128::from_le_bytes(array(&mut r)?));
    let header = DeltaHeader {
        bundle: text(&mut r)?,
        created_at: text(&mut r)?,
        shard: None,
        cold_shard: None,
        ip_shard: Some(shard),
        seq,
        base,
        prev_checksum,
        mid_checksum: None,
        new_checksum,
    };
    let v4 = shard.is_v4();
    let pair: u64 = if v4 { 8 } else { 32 };
    let wide = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    // Every op carries two fixed-width addresses; each upsert adds at least one value byte.
    let minimum = wide(total).saturating_mul(pair).saturating_add(wide(up));
    if minimum > remaining(&r) {
        return Err(invalid().into());
    }
    input.admit(crate::alloc::range_ops_bytes(wide(total)))?;
    let mut ops = Vec::with_capacity(total);
    let (lo, hi) = shard.bounds();
    for (is_upsert, n) in [(true, up), (false, del)] {
        let mut prev_last: Option<u128> = None;
        for _ in 0..n {
            let first = read_addr(&mut r, v4)?;
            let last = read_addr(&mut r, v4)?;
            if first > last || first < lo || last > hi || prev_last.is_some_and(|p| p >= first) {
                return Err(super::DeltaError::Op(ops.len().saturating_add(1), "range"));
            }
            prev_last = Some(last);
            ops.push(if is_upsert {
                RangeOp::Upsert {
                    first,
                    last,
                    value: Value::from_stored(varint(&mut r)?),
                }
            } else {
                RangeOp::Delete { first, last }
            });
        }
    }
    finish(r)?;
    Ok(RangeDelta { header, ops })
}

pub(crate) type Reader<'a> = BufReader<std::io::Take<flate2::bufread::GzDecoder<&'a [u8]>>>;

/// Streams the header and rows through gzip, enforcing the raw limit before each write.
pub(crate) struct FrameWriter {
    gzip: std::io::BufWriter<flate2::write::GzEncoder<Vec<u8>>>,
    raw: u64,
}

impl FrameWriter {
    pub(crate) fn new() -> Self {
        let gzip = flate2::GzBuilder::new().write(Vec::new(), flate2::Compression::default());
        Self {
            gzip: std::io::BufWriter::new(gzip),
            raw: 0,
        }
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) -> Result<(), super::DeltaError> {
        self.raw = self
            .raw
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= MAX_DELTA_BYTES)
            .ok_or(super::DeltaError::TooLarge)?;
        self.gzip.write_all(bytes)?;
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(Vec<u8>, u64), super::DeltaError> {
        let gzip = self
            .gzip
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        Ok((gzip.finish()?, self.raw))
    }
}

pub(crate) fn start(kind: u8, up: usize, del: usize, key_bytes: u32) -> io::Result<Vec<u8>> {
    let mut header = Vec::from(*b"PKTD");
    header.extend_from_slice(&[2, kind]);
    for count in [up, del] {
        header.extend_from_slice(&u32::try_from(count).map_err(|_| invalid())?.to_le_bytes());
    }
    header.extend_from_slice(&key_bytes.to_le_bytes());
    Ok(header)
}

pub(crate) struct Counts {
    pub(crate) up: usize,
    pub(crate) del: usize,
    pub(crate) bytes: usize,
    pub(crate) total: usize,
}

impl Counts {
    pub(crate) fn read(r: &mut impl Read, max_key: usize) -> io::Result<Self> {
        let mut count = || usize::try_from(u32::from_le_bytes(array(r)?)).map_err(|_| invalid());
        let up = count()?;
        let del = count()?;
        let bytes = count()?;
        let total = up.checked_add(del).ok_or_else(invalid)?;
        if total > MAX_OPS
            || bytes < total
            || bytes > total.saturating_mul(max_key)
            || bytes as u64 > MAX_DELTA_BYTES
        {
            return Err(invalid());
        }
        Ok(Self {
            up,
            del,
            bytes,
            total,
        })
    }
}

/// Bytes available for operations, including buffered bytes and excluding the sentinel.
pub(crate) fn remaining(r: &Reader<'_>) -> u64 {
    r.get_ref()
        .limit()
        .saturating_add(r.buffer().len() as u64)
        .saturating_sub(1)
}

pub(crate) fn finish(mut r: Reader<'_>) -> io::Result<()> {
    if !r.fill_buf()?.is_empty() {
        return Err(invalid());
    }
    let limited = r.into_inner();
    if limited.limit() != 1 || !limited.into_inner().into_inner().is_empty() {
        return Err(invalid());
    }
    Ok(())
}

/// Sorted runs can be checked for shared keys in one linear pass.
pub(crate) fn unique_runs<'a>(
    adds: impl Iterator<Item = &'a [u8]>,
    deletes: impl Iterator<Item = &'a [u8]>,
) -> io::Result<()> {
    let mut adds = adds.peekable();
    for key in deletes {
        while adds.next_if(|k| *k < key).is_some() {}
        if adds.peek() == Some(&key) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Extends the single decoded-key allocation, resetting prev for each sorted run.
pub(crate) fn read_key(
    r: &mut impl Read,
    arena: &mut Vec<u8>,
    prev: KeySpan,
    prefix: usize,
    tail: usize,
    bytes: usize,
    max_key: usize,
) -> io::Result<KeySpan> {
    let len = prefix.saturating_add(tail);
    let start = arena.len();
    let end = start
        .checked_add(len)
        .filter(|n| *n <= bytes)
        .ok_or_else(invalid)?;
    if prefix > usize::from(prev.len) || len == 0 || len > max_key {
        return Err(invalid());
    }
    let p = usize::try_from(prev.start).map_err(|_| invalid())?;
    arena.extend_from_within(p..p.saturating_add(prefix));
    let tail_at = arena.len();
    arena.resize(end, 0);
    r.read_exact(arena.get_mut(tail_at..).ok_or_else(invalid)?)?;
    let key = KeySpan {
        start: u32::try_from(start).map_err(|_| invalid())?,
        len: u16::try_from(len).map_err(|_| invalid())?,
    };
    let full = key.read(arena).ok_or_else(invalid)?;
    if full <= prev.read(arena).ok_or_else(invalid)? {
        return Err(invalid());
    }
    Ok(key)
}
