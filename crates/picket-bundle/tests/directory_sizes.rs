//! Deterministic production-writer measurements for #241. Run with
//! `cargo test -p picket-bundle --test directory_sizes -- --nocapture`.
//! Each row uses 100,000 records and scales bytes to one million. The old directory size is
//! recovered from the unchanged record pages, rather than a model of their packing.
#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "deterministic integration-test data and measurement output"
)]

use picket_api::time::Timestamp;
use picket_bundle::page::front::{Directory, Writer};
use picket_bundle::page::{PAGE_SIZE, PageFileHeader, PageFileKind};
use picket_bundle::verdict::{VerdictKind, VerdictRecord, write_base};

const RECORDS: usize = 100_000;

fn names(labels: &[usize], parent: &str) -> Vec<String> {
    let mut state = 0x0024_1153_cafe_u64;
    let mut names = Vec::with_capacity(RECORDS);
    for _ in 0..RECORDS {
        let mut name = String::new();
        for &len in labels {
            if !name.is_empty() {
                name.push('.');
            }
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                name.push(char::from(
                    b"abcdefghijklmnopqrstuvwxyz0123456789"[(state % 36) as usize],
                ));
            }
        }
        name.push_str(parent);
        assert!(name.len() <= 253 && name.split('.').all(|label| label.len() <= 63));
        names.push(name);
    }
    names.sort_unstable();
    assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
    names
}

fn old_directory_bytes(file: &[u8], kind: PageFileKind) -> usize {
    file.as_chunks::<PAGE_SIZE>()
        .0
        .iter()
        .skip(1)
        .map(|page| {
            // The first row has prefix zero. Cold stores its tail length at byte 5;
            // verdict stores it there as an unsigned varint (at most two bytes).
            assert_eq!(page[4], 0);
            let low = page[5];
            let len = if kind == PageFileKind::ColdShard || low < 128 {
                usize::from(low)
            } else {
                usize::from(low & 127) | (usize::from(page[6]) << 7)
            };
            4 + len
        })
        .sum()
}

fn report(shape: &str, value: &str, file: &[u8], index: Vec<u8>, bounded: bool) {
    let header = PageFileHeader::parse(&file[..PAGE_SIZE]).unwrap();
    assert_eq!(header.record_count, RECORDS as u64);
    let before = old_directory_bytes(file, header.kind);
    let after = index.len();
    let dir = Directory::parse(index, header.page_count, header.kind).unwrap();
    assert_eq!(dir.memory_usage(), after);
    let scale = 1_000_000.0 / RECORDS as f64 / 1_048_576.0;
    println!(
        "| {shape} | {value} | {before} | {after} | {:.3} | {:.3} |",
        before as f64 * scale,
        after as f64 * scale
    );
    assert!(after < before);
    if bounded {
        assert!(
            after as f64 * scale <= 4.8,
            "{shape}: exceeds 4.8 MiB per million"
        );
    }
}

fn report_verdicts(shape: &str, names: &[String], bounded: bool) {
    for block in [false, true] {
        let record = VerdictRecord {
            verdict: if block {
                VerdictKind::Block
            } else {
                VerdictKind::Clean
            },
            obtained_at: Timestamp::UNIX_EPOCH,
            score: None,
            reason: block.then(|| "r".repeat(256)),
        };
        let rows: Vec<_> = names.iter().map(|name| (name.clone(), record.clone())).collect();
        let base = write_base("directory-sizes", "0123456789abcdef", &rows).unwrap();
        report(
            shape,
            if block {
                "verdict Block, 256 B reason"
            } else {
                "verdict Clean"
            },
            &base.blob.bytes,
            base.index.bytes,
            bounded,
        );
    }
}

#[test]
fn directories_stay_small_for_long_random_names_and_report_shared_parents() {
    println!("| Names | Page/value | Before bytes | After bytes | Before MiB/1M | After MiB/1M |");
    println!("|---|---|---:|---:|---:|---:|");
    for (shape, labels, parent) in [
        ("26 B random", &[12, 13][..], ""),
        ("191 B random", &[63, 63, 63][..], ""),
        ("142 B shared parent", &[63, 63][..], ".tunnel.example"),
        ("253 B random", &[63, 63, 63, 61][..], ""),
    ] {
        let names = names(labels, parent);
        report_verdicts(shape, &names, true);
        // Cold pages use reversed-label keys, so the shared parent becomes a common prefix.
        let mut keys: Vec<_> = names
            .iter()
            .map(|name| name.split('.').rev().collect::<Vec<_>>().join("."))
            .collect();
        keys.sort_unstable();
        let mut writer = Writer::default();
        for key in keys {
            writer.insert(key.as_bytes(), 1).unwrap();
        }
        let (file, index, _) = writer.finish(11, 0, 0).unwrap();
        report(shape, "cold, reversed labels", &file, index, true);
    }
    // Put the varying label after three fixed maximum-length labels. Unlike the random
    // shapes above, neighbouring names deliberately force separators to retain that prefix.
    let prefix = format!("{0}.{0}.{0}.", "c".repeat(63));
    let names: Vec<_> = names(&[40], ".evil.example")
        .into_iter()
        .map(|name| format!("{prefix}{name}"))
        .collect();
    assert!(names.iter().all(|name| name.len() == 245));
    report_verdicts("245 B deliberate shared prefix", &names, false);
}
