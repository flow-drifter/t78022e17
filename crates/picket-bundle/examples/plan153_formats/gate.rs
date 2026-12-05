use super::{block_value, cases, header, stats};
use picket_bundle::delta::{
    KeyDelta, KeyOp, RangeOp,
    candidate::{self, Encoding},
    candidate::{read_key_delta, write_key_delta},
};
use std::time::Instant;

struct Format<'a, T> {
    label: &'a str,
    wire: &'a [u8],
    decode: &'a dyn Fn() -> T,
}

fn measure<T>(case: &str, formats: &[Format<'_, T>], verify: impl Fn(&T), samples: &mut Vec<String>) {
    let mut allocations = Vec::new();
    for format in formats {
        let mut object = None;
        let counts = allocation_counter::measure(|| {
            object = Some((format.decode)());
        });
        verify(object.as_ref().unwrap());
        allocations.push(counts);
    }
    let mut times = vec![Vec::with_capacity(15); formats.len()];
    allocation_counter::opt_out(|| {
        for round in 0..15 {
            for position in 0..formats.len() {
                let index = (round + position) % formats.len();
                let format = &formats[index];
                let start = Instant::now();
                let object = std::hint::black_box((format.decode)());
                let ms = start.elapsed().as_secs_f64() * 1000.;
                drop(object);
                times[index].push(ms);
                samples.push(format!(
                    "{case},{},{},{},{ms:.6}",
                    round + 1,
                    position + 1,
                    format.label
                ));
            }
        }
    });
    for ((format, counts), mut ms) in formats.iter().zip(allocations).zip(times) {
        println!(
            "| {case} | {} | {} | {} | {} | {} |",
            format.label,
            format.wire.len(),
            counts.bytes_max,
            counts.count_total,
            stats(&mut ms)
        );
    }
}

pub(super) fn run(old: &str, new: &str, extra: Option<&str>) {
    let header = header();
    let mut samples = Vec::new();
    println!(
        "| case | encoding | wire B | peak live B | allocations | decode ms median [min–max], 15 runs |"
    );
    println!("|---|---|---:|---:|---:|---:|");
    for (name, ops) in cases(old, new, extra) {
        let verify = |d: &KeyDelta| {
            assert_eq!(d.header, header);
            assert_eq!(d.ops.len(), ops.len());
            for (actual, expected) in d.ops.iter().zip(&ops) {
                assert_eq!(actual.key(), expected.key());
                match (actual, expected) {
                    (KeyOp::Upsert { value: a, .. }, KeyOp::Upsert { value: b, .. }) => assert_eq!(a, *b),
                    (KeyOp::Delete { .. }, KeyOp::Delete { .. }) => {}
                    _ => panic!("operation changed"),
                }
            }
        };
        let json = write_key_delta(&header, &ops);
        let (plain, plain_size) = candidate::write(&header, &ops, Encoding::Plain).unwrap();
        let (front, front_size) = candidate::write(&header, &ops, Encoding::Front).unwrap();
        measure(
            &name,
            &[
                Format {
                    label: "JSON lines",
                    wire: &json,
                    decode: &|| read_key_delta(&json).unwrap(),
                },
                Format {
                    label: "plain",
                    wire: &plain,
                    decode: &|| candidate::read(&plain, plain_size, Encoding::Plain).unwrap(),
                },
                Format {
                    label: "front-coded",
                    wire: &front,
                    decode: &|| candidate::read(&front, front_size, Encoding::Front).unwrap(),
                },
            ],
            verify,
            &mut samples,
        );
    }
    ip_ranges(&mut samples);
    println!(
        "\n<details><summary>Raw timings in execution order</summary>\n\n```csv\ncase,round,position,encoding,decode_ms"
    );
    for row in samples {
        println!("{row}");
    }
    println!("```\n\n</details>");
}

// IP range delta comparison: historical JSON lines control vs production codec 2 (PKTD\x02\x03).
fn ip_ranges(samples: &mut Vec<String>) {
    use picket_bundle::{
        delta::{DeltaInput, RangeDelta, candidate, read_range_delta, read_range_input, write_range_delta},
        head::DeltaRef,
        ips::IpShardId,
    };
    for (name, shard, width) in [
        ("IPv4 ranges", IpShardId::V4(198), 4usize),
        ("IPv6 ranges", IpShardId::V6, 16),
    ] {
        let mut h = header();
        h.shard = None;
        h.ip_shard = Some(shard);
        let count = 4100u32;
        let mut ops = Vec::new();
        let mut state = 17u64;
        let mut first = if width == 4 {
            u128::from(u32::from_be_bytes([198, 18, 0, 0]))
        } else {
            0x20010db8u128 << 96
        };
        for i in 0..count {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            first += u128::from((state >> 53) + 64);
            let last = first + u128::from((state >> 32) & 63);
            let up = i % 3 != 2;
            let op = if up {
                RangeOp::Upsert {
                    first,
                    last,
                    value: block_value(),
                }
            } else {
                RangeOp::Delete { first, last }
            };
            ops.push(op);
        }
        let json = candidate::write_range_delta(&h, &ops);
        let json_raw = u64::from(u32::from_le_bytes(*json.last_chunk::<4>().unwrap()));
        let json_ref = DeltaRef {
            seq: h.seq,
            blake3: String::new(),
            size: json.len() as u64,
            ops: count,
            raw: json_raw,
        };
        let (binary, binary_raw) = write_range_delta(&h, &ops).unwrap();
        let binary_ref = DeltaRef {
            seq: h.seq,
            blake3: String::new(),
            size: binary.len() as u64,
            ops: count,
            raw: binary_raw,
        };
        let expected = read_range_delta(&binary).unwrap();
        let verify = |d: &RangeDelta| {
            assert_eq!(d, &expected);
        };
        measure(
            name,
            &[
                Format {
                    label: "JSON lines",
                    wire: &json,
                    decode: &|| candidate::read_range_input(DeltaInput::listed(&json, &json_ref)).unwrap(),
                },
                Format {
                    label: "codec 2 binary",
                    wire: &binary,
                    decode: &|| read_range_input(DeltaInput::listed(&binary, &binary_ref)).unwrap(),
                },
            ],
            verify,
            samples,
        );
    }
}
