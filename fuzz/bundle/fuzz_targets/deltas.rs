//! Decode both complete gzip files and raw codec 2 key, IP range and verdict payloads.
#![no_main]

use std::io::Write;

use libfuzzer_sys::fuzz_target;
use picket_bundle::delta::{DeltaInput, read_key_delta, read_range_delta};
use picket_bundle::verdict::read_delta;

fuzz_target!(|data: &[u8]| {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let _ = enc.write_all(data);
    let gz = enc.finish().unwrap_or_default();
    for input in [data, gz.as_slice()] {
        if let Ok(d) = read_key_delta(input) {
            let reference = picket_bundle::head::DeltaRef {
                seq: d.header.seq,
                blake3: String::new(),
                size: input.len() as u64,
                raw: u64::from(u32::from_le_bytes(*input.last_chunk::<4>().unwrap())),
                ops: u32::try_from(d.ops.len()).unwrap(),
            };
            assert!(picket_bundle::delta::read_key_input(DeltaInput::listed(input, &reference)).is_ok());
            for op in d.ops.iter() {
                assert!(picket_bundle::delta::valid_key(op.key()));
            }
        }
        if let Ok(d) = read_range_delta(input) {
            let reference = picket_bundle::head::DeltaRef {
                seq: d.header.seq,
                blake3: String::new(),
                size: input.len() as u64,
                raw: u64::from(u32::from_le_bytes(*input.last_chunk::<4>().unwrap())),
                ops: u32::try_from(d.ops.len()).unwrap(),
            };
            assert!(picket_bundle::delta::read_range_input(DeltaInput::listed(input, &reference)).is_ok());
            let (lo, hi) = d.header.ip_shard.unwrap().bounds();
            let mut prev_up: Option<u128> = None;
            let mut prev_del: Option<u128> = None;
            let mut in_deletes = false;
            for op in &d.ops {
                match *op {
                    picket_bundle::delta::RangeOp::Upsert { first, last, .. } => {
                        assert!(!in_deletes);
                        assert!(lo <= first && first <= last && last <= hi);
                        assert!(prev_up.is_none_or(|p| p < first));
                        prev_up = Some(last);
                    }
                    picket_bundle::delta::RangeOp::Delete { first, last } => {
                        in_deletes = true;
                        assert!(lo <= first && first <= last && last <= hi);
                        assert!(prev_del.is_none_or(|p| p < first));
                        prev_del = Some(last);
                    }
                }
            }
            let (reencoded, _) = picket_bundle::delta::write_range_delta(&d.header, &d.ops).unwrap();
            assert_eq!(read_range_delta(&reencoded).unwrap(), d);
        }
        let _ = read_delta(input);
    }
});
