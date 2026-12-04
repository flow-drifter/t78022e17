use super::{block_value, cases, header, stats};
use picket_bundle::delta::{
    KeyDelta, KeyOp, RangeOp,
    candidate::{self, Encoding},
    candidate::{read_key_delta, write_key_delta},
};
use std::io::{Read, Write};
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

// An independent IP control. Its fixed-width representation uses the same JSON metadata
// as the control so only the operation encoding changes. Both return an owned RangeDelta.
fn ip_ranges(samples: &mut Vec<String>) {
    use picket_bundle::{
        delta::{RangeDelta, read_range_delta, write_range_delta},
        ips::IpShardId,
    };
    for (name, shard, width) in [
        ("IPv4 ranges", IpShardId::V4(10), 4usize),
        ("IPv6 ranges", IpShardId::V6, 16),
    ] {
        let mut h = header();
        h.shard = None;
        h.ip_shard = Some(shard);
        let count = 4100u32;
        let mut ops = Vec::new();
        let mut raw = serde_json::to_vec(&h).unwrap();
        raw.push(b'\n');
        raw.extend_from_slice(&count.to_le_bytes());
        let mut state = 17u64;
        let mut first = if width == 4 {
            0x0a00_0000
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
        let json = write_range_delta(&h, &ops);
        let expected = read_range_delta(&json).unwrap(); // canonical writer order
        for op in &expected.ops {
            let (first, last, value) = match *op {
                RangeOp::Upsert { first, last, value } => (first, last, Some(value)),
                RangeOp::Delete { first, last } => (first, last, None),
            };
            raw.push(u8::from(value.is_some()));
            for addr in [first, last] {
                raw.extend_from_slice(&addr.to_le_bytes()[..width]);
            }
            if let Some(v) = value {
                super::varint(&mut raw, v.0);
            }
        }
        let verify = |d: &RangeDelta| {
            assert_eq!(d, &expected);
        };
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).unwrap();
        let binary = encoder.finish().unwrap();
        let decode = || {
            use std::io::BufRead;
            let mut reader = std::io::BufReader::new(flate2::read::GzDecoder::new(binary.as_slice()));
            let mut meta = vec![];
            reader.read_until(b'\n', &mut meta).unwrap();
            let header: picket_bundle::delta::DeltaHeader = serde_json::from_slice(&meta).unwrap();
            let mut n = [0; 4];
            reader.read_exact(&mut n).unwrap();
            let n = u32::from_le_bytes(n);
            assert!(n as usize <= picket_bundle::delta::MAX_OPS);
            let bounds = header.ip_shard.unwrap().bounds();
            let mut ops = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let mut tag = [0];
                reader.read_exact(&mut tag).unwrap();
                let mut address = || {
                    let mut a = [0; 16];
                    reader.read_exact(&mut a[..width]).unwrap();
                    u128::from_le_bytes(a)
                };
                let (first, last) = (address(), address());
                assert!(bounds.0 <= first && first <= last && last <= bounds.1);
                let op = match tag[0] {
                    0 => RangeOp::Delete { first, last },
                    1 => {
                        let mut bytes = [0; 10];
                        for b in &mut bytes {
                            reader.read_exact(std::slice::from_mut(b)).unwrap();
                            if *b < 128 {
                                break;
                            }
                        }
                        RangeOp::Upsert {
                            first,
                            last,
                            value: picket_bundle::Value::from_stored(
                                super::read_varint(&bytes, &mut 0).unwrap(),
                            ),
                        }
                    }
                    _ => panic!("range tag"),
                };
                ops.push(op);
            }
            assert!(reader.fill_buf().unwrap().is_empty());
            RangeDelta { header, ops }
        };
        measure(
            name,
            &[
                Format {
                    label: "JSON lines",
                    wire: &json,
                    decode: &|| read_range_delta(&json).unwrap(),
                },
                Format {
                    label: "fixed-width binary control",
                    wire: &binary,
                    decode: &decode,
                },
            ],
            verify,
            samples,
        );
    }
}
