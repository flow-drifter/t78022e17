//! Codec 2 verdict payloads use varint key lengths and a length-prefixed canonical record.
use std::io::{BufReader, Read};

use super::{
    Blob, MAX_NAME, MAX_REASON, VerdictDelta, VerdictDeltaHeader, VerdictOps, VerdictRecord,
    VerdictWriteError,
};
use crate::SetChecksum;
use crate::delta::{DeltaError, DeltaInput, KeySpan, MAX_DELTA_BYTES, codec::*};

pub(super) fn write(
    header: &VerdictDeltaHeader,
    adds: &[(&str, &VerdictRecord)],
    deletes: &[&str],
) -> Result<(Blob, u64), VerdictWriteError> {
    let add_keys = adds.iter().map(|(k, _)| k.as_bytes());
    unique_runs(add_keys.clone(), deletes.iter().map(|k| k.as_bytes())).map_err(DeltaError::Io)?;
    let bytes = add_keys
        .chain(deletes.iter().map(|k| k.as_bytes()))
        .try_fold(0u32, |sum, k| sum.checked_add(u32::try_from(k.len()).ok()?))
        .ok_or(DeltaError::TooLarge)?;
    if u64::from(bytes) > MAX_DELTA_BYTES {
        return Err(DeltaError::TooLarge.into());
    }
    let mut row = start(2, adds.len(), deletes.len(), bytes).map_err(DeltaError::Io)?;
    row.extend_from_slice(&header.seq.to_le_bytes());
    row.extend_from_slice(&crate::bytes::from_hex::<32>(&header.base).ok_or(DeltaError::Header("base"))?);
    row.extend_from_slice(&header.prev_checksum.0.to_le_bytes());
    row.extend_from_slice(&header.new_checksum.0.to_le_bytes());
    for text in [&header.provider, &header.generation, &header.created_at] {
        put_text(&mut row, text).map_err(DeltaError::Io)?;
    }
    let mut frame = FrameWriter::new();
    frame.append(&row)?;
    let up = adds.iter().map(|&(k, v)| (k, Some(v)));
    let del = deletes.iter().map(|&k| (k, None));
    let mut previous: &[u8] = &[];
    for (i, (name, value)) in up.chain(del).enumerate() {
        if i == adds.len() {
            previous = &[];
        }
        let key = name.as_bytes();
        if key <= previous {
            return Err(DeltaError::Header("verdict key order").into());
        }
        let prefix = key.iter().zip(previous).take_while(|(a, b)| a == b).count();
        let tail = key.get(prefix..).ok_or(DeltaError::Header("key prefix"))?;
        row.clear();
        put_varint(&mut row, prefix as u64).map_err(DeltaError::Io)?;
        put_varint(&mut row, tail.len() as u64).map_err(DeltaError::Io)?;
        row.extend_from_slice(tail);
        if let Some(rec) = value {
            let data = rec.encode()?;
            put_varint(&mut row, data.len() as u64).map_err(DeltaError::Io)?;
            row.extend_from_slice(&data);
        }
        frame.append(&row)?;
        previous = key;
    }
    let (wire, raw) = frame.finish()?;
    Ok((Blob::new(wire), raw))
}

pub(super) fn read(input: DeltaInput<'_>) -> Result<VerdictDelta, DeltaError> {
    let raw = input.raw()?;
    let mut r = BufReader::new(flate2::bufread::GzDecoder::new(input.data).take(raw.saturating_add(1)));
    if &array::<6>(&mut r)? != b"PKTD\x02\x02" {
        return Err(DeltaError::Header("verdict codec"));
    }
    let Counts {
        up,
        del,
        bytes,
        total: n,
    } = Counts::read(&mut r, MAX_NAME)?;
    let seq = u64::from_le_bytes(array(&mut r)?);
    if !input.matches(seq, n) {
        return Err(DeltaError::Header("sequence or op count"));
    }
    let header = VerdictDeltaHeader {
        base: crate::bytes::to_hex(&array::<32>(&mut r)?),
        seq,
        prev_checksum: SetChecksum(u128::from_le_bytes(array(&mut r)?)),
        new_checksum: SetChecksum(u128::from_le_bytes(array(&mut r)?)),
        provider: text(&mut r)?,
        generation: text(&mut r)?,
        created_at: text(&mut r)?,
        raw,
        ops: u32::try_from(n).map_err(|_| DeltaError::TooManyOps)?,
    };
    // Each op needs two length fields and at least one new byte; an upsert adds a record and its length.
    let minimum = n.saturating_mul(3).saturating_add(up.saturating_mul(12));
    if minimum as u64 > remaining(&r) {
        return Err(DeltaError::Header("verdict op lengths"));
    }
    let wide = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    input.admit(crate::alloc::verdict_ops_bytes(wide(n), wide(bytes), raw))?;
    let mut ops = VerdictOps {
        arena: Vec::with_capacity(bytes),
        entries: Vec::with_capacity(n),
    };
    let mut record = [0u8; MAX_REASON + 17];
    for (adds, count) in [(true, up), (false, del)] {
        let mut prev = KeySpan::default();
        for _ in 0..count {
            let prefix = usize::try_from(varint(&mut r)?).map_err(|_| invalid())?;
            let tail = usize::try_from(varint(&mut r)?).map_err(|_| invalid())?;
            let key = read_key(&mut r, &mut ops.arena, prev, prefix, tail, bytes, MAX_NAME)?;
            std::str::from_utf8(key.read(&ops.arena).ok_or_else(invalid)?)
                .map_err(|_| DeltaError::Header("verdict name"))?;
            let rec = if adds {
                let len = usize::try_from(varint(&mut r)?).map_err(|_| invalid())?;
                let buf = record.get_mut(..len).ok_or(DeltaError::Header("record length"))?;
                r.read_exact(buf)?;
                Some(VerdictRecord::decode(buf).map_err(|_| DeltaError::Header("verdict record"))?)
            } else {
                None
            };
            ops.entries.push((key, rec));
            prev = key;
        }
    }
    if ops.arena.len() != bytes {
        return Err(DeltaError::Header("verdict key bytes"));
    }
    finish(r)?;
    let (a, d) = ops.entries.split_at_checked(up).ok_or_else(invalid)?;
    let key = |entry: &(KeySpan, Option<VerdictRecord>)| entry.0.read(&ops.arena).unwrap_or_default();
    unique_runs(a.iter().map(key), d.iter().map(key))?;
    Ok(VerdictDelta { header, ops })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::{VerdictChange, VerdictKind, read_delta, write_delta};
    use std::io::Write;

    #[test]
    fn full_log_names_and_head_limits() {
        let prefix = "é".repeat(300);
        let record = VerdictRecord {
            verdict: VerdictKind::Block,
            obtained_at: picket_api::time::Timestamp::UNIX_EPOCH,
            score: Some(1.5),
            reason: Some("r".repeat(MAX_REASON)),
        };
        let change = |c: char, add: bool| VerdictChange {
            name: format!("{prefix}{c}"),
            new: add.then(|| record.clone()),
            old: (!add).then(|| record.clone()),
        };
        let rows = [change('c', false), change('a', true), change('b', true)];
        let (blob, h) = write_delta("p", "g", &"ab".repeat(32), 2, SetChecksum::ZERO, &rows, "t").unwrap();
        let r = crate::head::DeltaRef {
            blake3: blob.id.clone(),
            size: blob.size(),
            ops: h.ops,
            raw: h.raw,
            seq: 2,
        };
        let decode = |r: &crate::head::DeltaRef| read(DeltaInput::listed(&blob.bytes, r));
        let delta = decode(&r).unwrap();
        assert_eq!(delta.header, h);
        let names: Vec<_> = delta.ops.iter().map(|(s, _)| s).collect();
        assert_eq!(names, [&rows[1].name, &rows[2].name, &rows[0].name]);
        for invalid in [
            crate::head::DeltaRef { ops: 2, ..r.clone() },
            crate::head::DeltaRef {
                raw: h.raw - 1,
                ..r.clone()
            },
            crate::head::DeltaRef { seq: 3, ..r.clone() },
            crate::head::DeltaRef { size: 1, ..r.clone() },
        ] {
            assert!(decode(&invalid).is_err());
        }
        let duplicate = [change('a', true), change('a', false)];
        assert!(write_delta("p", "g", &h.base, 2, SetChecksum::ZERO, &duplicate, "t").is_err());
        // Its names, entries and reasons are admitted against a limit before they are reserved.
        let need = crate::alloc::verdict_ops_bytes(3, 3 * (prefix.len() as u64 + 1), h.raw);
        assert!(matches!(
            read(DeltaInput::listed(&blob.bytes, &r).within(need - 1)),
            Err(DeltaError::OverAllowance(_))
        ));
        assert_eq!(
            read(DeltaInput::listed(&blob.bytes, &r).within(need)).unwrap(),
            delta
        );
    }

    #[test]
    fn refuses_damaged_verdict_runs_and_lengths() {
        let record = VerdictRecord {
            verdict: VerdictKind::Clean,
            obtained_at: picket_api::time::Timestamp::UNIX_EPOCH,
            score: None,
            reason: None,
        };
        let changes: Vec<_> = ["aa", "ab", "ba"]
            .into_iter()
            .enumerate()
            .map(|(i, k)| VerdictChange {
                name: k.into(),
                new: (i < 2).then(|| record.clone()),
                old: (i == 2).then(|| record.clone()),
            })
            .collect();
        let encode = |c: &[VerdictChange]| {
            write_delta("p", "g", &"ab".repeat(32), 1, SetChecksum::ZERO, c, "t").unwrap()
        };
        let (blob, _) = encode(&changes);
        let (_, empty) = encode(&[]);
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(blob.bytes.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        let start = empty.raw as usize;
        let second = start + 4 + 1 + 11;
        let deletion = second + 3 + 1 + 11;
        let bad = |bytes: &[u8]| {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(bytes).unwrap();
            assert!(read_delta(&gz.finish().unwrap()).is_err());
        };
        for (at, value) in [
            (4, 1),
            (5, 0),
            (6, 255),
            (14, 250),
            (start, 1),
            (start + 1, 127),
            (start + 4, 0xff),
            (second, 3),
            (second + 2, b'a'),
            (second + 2, b'0'),
            (deletion, 1),
            (deletion + 2, b'a'),
            (deletion + 3, 0xff),
        ] {
            let mut b = raw.clone();
            b[at] = value;
            bad(&b);
        }
        bad(&raw[..raw.len() - 1]);
        let mut extra = blob.bytes;
        extra.push(0);
        assert!(read_delta(&extra).is_err());
    }
}
