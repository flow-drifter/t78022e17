//! Historical decoder controls for the format comparison.
pub use super::codec::{Encoding, read, write};
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum JsonControlOp {
    Upsert { key: String, value: u64 },
    Delete { key: String },
}

/// Writes a domain or cold delta: upserts then deletes, each sorted by key.
pub fn write_key_delta(header: &DeltaHeader, ops: &[KeyOp]) -> Vec<u8> {
    let mut ups: Vec<&KeyOp> = ops.iter().filter(|o| matches!(o, KeyOp::Upsert { .. })).collect();
    let mut dels: Vec<&KeyOp> = ops.iter().filter(|o| matches!(o, KeyOp::Delete { .. })).collect();
    ups.sort_by(|a, b| a.key().cmp(b.key()));
    dels.sort_by(|a, b| a.key().cmp(b.key()));
    let mut lines = vec![serde_json::to_vec(header).unwrap_or_default()];
    for op in ups.into_iter().chain(dels) {
        let line = match op {
            KeyOp::Upsert { key, value } => JsonControlOp::Upsert {
                key: String::from_utf8_lossy(key).into_owned(),
                value: value.0,
            },
            KeyOp::Delete { key } => JsonControlOp::Delete {
                key: String::from_utf8_lossy(key).into_owned(),
            },
        };
        lines.push(serde_json::to_vec(&line).unwrap_or_default());
    }
    gzip(&lines)
}

/// Parses a domain or cold delta.
pub fn read_key_delta(data: &[u8]) -> Result<KeyDelta, DeltaError> {
    let mut header: Option<DeltaHeader> = None;
    let mut ops = KeyOps::default();
    read_lines(data.into(), |n, line| {
        if header.is_none() {
            header = Some(json(n, line)?);
            return Ok(());
        }
        if ops.len() >= MAX_OPS {
            return Err(DeltaError::TooManyOps);
        }
        let op = match json::<JsonControlOp>(n, line)? {
            JsonControlOp::Upsert { key, value } => KeyOp::Upsert {
                key: key.into_bytes(),
                value: Value::from_stored(value),
            },
            JsonControlOp::Delete { key } => KeyOp::Delete {
                key: key.into_bytes(),
            },
        };
        if !valid_key(op.key()) {
            return Err(DeltaError::Op(n, "key"));
        }
        ops.push(&op).ok_or(DeltaError::TooLarge)?;
        Ok(())
    })?;
    let header = header.ok_or(DeltaError::NoHeader)?;
    Ok(KeyDelta { header, ops })
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum JsonRangeOp {
    Upsert { range: [String; 2], value: u64 },
    Delete { range: [String; 2] },
}

fn addr_text(v4: bool, a: u128) -> String {
    picket_rules::ip::go_ip_string(addr_ip(v4, a))
}

fn parse_addr(v4: bool, s: &str) -> Option<u128> {
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) if v4 => Some(u128::from(u32::from(a))),
        IpAddr::V6(a) if !v4 && a.to_ipv4_mapped().is_none() => Some(u128::from(a)),
        _ => None,
    }
}

/// Historical JSON-lines IP range delta writer, kept as a benchmark control.
pub fn write_range_delta(header: &DeltaHeader, ops: &[RangeOp]) -> Vec<u8> {
    let v4 = header.ip_shard.is_some_and(IpShardId::is_v4);
    let first = |o: &RangeOp| match o {
        RangeOp::Upsert { first, .. } | RangeOp::Delete { first, .. } => *first,
    };
    let mut ups: Vec<&RangeOp> = ops
        .iter()
        .filter(|o| matches!(o, RangeOp::Upsert { .. }))
        .collect();
    let mut dels: Vec<&RangeOp> = ops
        .iter()
        .filter(|o| matches!(o, RangeOp::Delete { .. }))
        .collect();
    ups.sort_by_key(|o| first(o));
    dels.sort_by_key(|o| first(o));
    let mut lines = vec![serde_json::to_vec(header).unwrap_or_default()];
    for op in ups.into_iter().chain(dels) {
        let line = match *op {
            RangeOp::Upsert { first, last, value } => JsonRangeOp::Upsert {
                range: [addr_text(v4, first), addr_text(v4, last)],
                value: value.0,
            },
            RangeOp::Delete { first, last } => JsonRangeOp::Delete {
                range: [addr_text(v4, first), addr_text(v4, last)],
            },
        };
        lines.push(serde_json::to_vec(&line).unwrap_or_default());
    }
    gzip(&lines)
}

/// Historical JSON-lines IP range delta reader, kept as a benchmark control.
pub fn read_range_delta(data: &[u8]) -> Result<RangeDelta, DeltaError> {
    read_range_input(data.into())
}

/// Historical JSON-lines IP range delta reader with optional head listing (reserving once when
/// listed, matching the pre-format-6 edge decoder for fair benchmark comparisons).
pub fn read_range_input(input: DeltaInput<'_>) -> Result<RangeDelta, DeltaError> {
    let mut header: Option<DeltaHeader> = None;
    let mut ops = Vec::new();
    if let Some(listed) = input.reference.map(|r| r.ops) {
        let count = usize::try_from(listed).map_err(|_| DeltaError::TooManyOps)?;
        if count > MAX_OPS {
            return Err(DeltaError::TooManyOps);
        }
        input.admit(crate::alloc::range_ops_bytes(u64::from(listed)))?;
        ops.reserve_exact(count);
    }
    read_lines(input, |n, line| {
        let Some(h) = &header else {
            let h: DeltaHeader = json(n, line)?;
            if h.ip_shard.is_none() {
                return Err(DeltaError::Header("no ip_shard"));
            }
            header = Some(h);
            return Ok(());
        };
        if ops.len() >= MAX_OPS
            || input
                .reference
                .is_some_and(|r| ops.len() as u64 >= u64::from(r.ops))
        {
            return Err(DeltaError::TooManyOps);
        }
        let shard = h.ip_shard.unwrap_or(IpShardId::V6);
        let v4 = shard.is_v4();
        let (lo, hi) = shard.bounds();
        let range = |[first_s, last_s]: &[String; 2]| -> Result<(u128, u128), DeltaError> {
            let a = parse_addr(v4, first_s).ok_or(DeltaError::Op(n, "address"))?;
            let b = parse_addr(v4, last_s).ok_or(DeltaError::Op(n, "address"))?;
            if a > b || a < lo || b > hi {
                return Err(DeltaError::Op(n, "range"));
            }
            Ok((a, b))
        };
        let op = match json::<JsonRangeOp>(n, line)? {
            JsonRangeOp::Upsert { range: r, value } => {
                let (first, last) = range(&r)?;
                RangeOp::Upsert {
                    first,
                    last,
                    value: Value::from_stored(value),
                }
            }
            JsonRangeOp::Delete { range: r } => {
                let (first, last) = range(&r)?;
                RangeOp::Delete { first, last }
            }
        };
        if ops.len() == ops.capacity() {
            let grown = ops.capacity().saturating_mul(2).max(4);
            input.admit(crate::alloc::range_ops_bytes(
                u64::try_from(grown).unwrap_or(u64::MAX),
            ))?;
            ops.reserve_exact(grown.saturating_sub(ops.len()));
        }
        ops.push(op);
        Ok(())
    })?;
    let header = header.ok_or(DeltaError::NoHeader)?;
    if !input.matches(header.seq, ops.len()) {
        return Err(DeltaError::Header("sequence or op count"));
    }
    Ok(RangeDelta { header, ops })
}
