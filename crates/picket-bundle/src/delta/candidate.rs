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
