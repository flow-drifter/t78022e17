//! Replay boundary and allocation regressions for the opt-in binary candidates.
#![cfg(feature = "delta-bench")]

use picket_bundle::{
    SetChecksum, Value,
    delta::{
        DeltaHeader, KeyOp, MAX_OPS,
        candidate::{self, Encoding},
    },
};
use std::io::{Read, Write};

fn header() -> DeltaHeader {
    DeltaHeader {
        bundle: "b".into(),
        shard: Some(3),
        cold_shard: None,
        ip_shard: None,
        base: "ab".repeat(32),
        seq: 7,
        prev_checksum: SetChecksum(1),
        mid_checksum: None,
        new_checksum: SetChecksum(2),
        created_at: "t".into(),
    }
}

fn gzip(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    w.write_all(raw)?;
    w.finish()
}

#[test]
fn binary_delta_bounds_and_order() {
    let ops = [
        KeyOp::Upsert {
            key: b"aa".to_vec(),
            value: Value(1),
        },
        KeyOp::Upsert {
            key: b"ab".to_vec(),
            value: Value(3),
        },
        KeyOp::Delete { key: b"ba".to_vec() },
    ];
    let (file, size) = candidate::write(&header(), &ops, Encoding::Front).unwrap();
    let mut raw = vec![];
    flate2::read::GzDecoder::new(file.as_slice())
        .read_to_end(&mut raw)
        .unwrap();
    // Stable raw tail. The first delete starts from an empty previous key.
    let golden = b"\x00\x02aa\x01\x01\x01b\x03\x00\x02ba";
    let start = raw.len() - golden.len();
    assert_eq!(&raw[start..], golden);
    for encoding in [Encoding::Plain, Encoding::Front] {
        let (file, size) = candidate::write(&header(), &ops, encoding).unwrap();
        let got = candidate::read(&file, size, encoding).unwrap();
        assert_eq!(got.header, header());
        assert_eq!(
            got.ops.iter().map(|op| op.key().to_vec()).collect::<Vec<_>>(),
            [b"aa", b"ab", b"ba"]
        );
        assert!(candidate::read(&file, size - 1, encoding).is_err());
        assert!(candidate::read(&file, size + 1, encoding).is_err());
        assert!(candidate::read(&file[..file.len() - 4], size, encoding).is_err());
    }
    let bad = |raw: &[u8]| candidate::read(&gzip(raw).unwrap(), raw.len() as u64, Encoding::Front).is_err();
    for (at, new) in [
        (4, 1),
        (5, 3),
        (start + 5, 3),
        (start + 7, b'a'),
        (start + 7, b'0'),
        (start + 6, 253),
        (start + 9, 1),
        (start + 11, b'a'),
    ] {
        let mut buf = raw.clone();
        buf[at] = new;
        assert!(bad(&buf), "offset {at}");
    }
    let mut buf = raw.clone();
    buf[6..10].copy_from_slice(&(u32::try_from(MAX_OPS).unwrap() + 1).to_le_bytes());
    assert!(bad(&buf));
    let mut buf = raw.clone();
    buf[14..18].copy_from_slice(&1u32.to_le_bytes());
    assert!(bad(&buf));
    assert!(bad(&raw[..raw.len() - 1]));
    assert!(candidate::read(&file, size.saturating_add(64 << 20), Encoding::Front).is_err());
}

#[test]
fn hundred_thousand_decoded_ops_have_bounded_allocations() {
    let ops: Vec<_> = (0..100_000)
        .map(|i| KeyOp::Delete {
            key: format!("example.{i:06}").into_bytes(),
        })
        .collect();
    let (wire, raw) = candidate::write(&header(), &ops, Encoding::Front).unwrap();
    let reference = picket_bundle::head::DeltaRef {
        seq: header().seq,
        blake3: String::new(),
        size: wire.len() as u64,
        ops: 100_000,
        raw,
    };
    let decode = |r: &picket_bundle::head::DeltaRef| {
        picket_bundle::delta::read_key_input(picket_bundle::delta::DeltaInput::listed(&wire, r))
    };
    assert!(
        decode(&picket_bundle::head::DeltaRef {
            ops: 99_999,
            ..reference.clone()
        })
        .is_err()
    );
    assert!(
        decode(&picket_bundle::head::DeltaRef {
            raw: raw - 1,
            ..reference.clone()
        })
        .is_err()
    );
    let count = allocation_counter::measure(|| {
        let d = decode(&reference).unwrap();
        assert_eq!(d.ops.len(), ops.len());
    })
    .count_total;
    assert!(count <= 16, "{count} allocations");
}

#[test]
fn hundred_thousand_decoded_range_ops_have_bounded_allocations() {
    use picket_bundle::{
        delta::{DeltaInput, RangeOp, read_range_input, write_range_delta},
        ips::IpShardId,
    };
    let mut h = header();
    h.shard = None;
    h.ip_shard = Some(IpShardId::V4(198));
    // RFC 2544 benchmarking block (198.18.0.0/15, 131,072 addresses).
    let base = u128::from(u32::from_be_bytes([198, 18, 0, 0]));
    let ops: Vec<_> = (0..100_000u128)
        .map(|i| {
            let first = base + i;
            if i % 3 == 0 {
                RangeOp::Delete { first, last: first }
            } else {
                RangeOp::Upsert {
                    first,
                    last: first,
                    value: Value(1),
                }
            }
        })
        .collect();
    let (wire, raw) = write_range_delta(&h, &ops).unwrap();
    let reference = picket_bundle::head::DeltaRef {
        seq: h.seq,
        blake3: String::new(),
        size: wire.len() as u64,
        ops: 100_000,
        raw,
    };
    let decode = |r: &picket_bundle::head::DeltaRef| read_range_input(DeltaInput::listed(&wire, r));
    assert!(
        decode(&picket_bundle::head::DeltaRef {
            ops: 99_999,
            ..reference.clone()
        })
        .is_err()
    );
    assert!(
        decode(&picket_bundle::head::DeltaRef {
            raw: raw - 1,
            ..reference.clone()
        })
        .is_err()
    );
    let count = allocation_counter::measure(|| {
        let d = decode(&reference).unwrap();
        assert_eq!(d.ops.len(), ops.len());
        assert_eq!(d.ops.capacity(), ops.len());
    })
    .count_total;
    assert!(count <= 16, "{count} allocations");
}
