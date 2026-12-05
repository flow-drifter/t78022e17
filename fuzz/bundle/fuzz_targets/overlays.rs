//! Overlays (bundles.md §6; review round 1, B7): IP delta ops staged on a range overlay over
//! several deltas, against a per-address model (values, tombstones, checksums); and the keyed
//! hash overlay with arbitrary (crafted) hashes.
#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use picket_bundle::alloc::{RangeLive, ip_stage_bytes};
use picket_bundle::checksum::SetChecksum;
use picket_bundle::delta::RangeOp;
use picket_bundle::hash::{KeyHash, testkit};
use picket_bundle::overlay::{
    Entry, HashOverlay, OverlayError, RangeOverlay, RangeStage, range_staged_bytes,
};
use picket_bundle::value::Value;

const SPACE: usize = 300;

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    // Base: every third address holds value 1.
    let base_of = |a: u32| (a % 3 == 0).then_some(Value(1));
    let base = |a: u32| base_of(a);
    let mut model: Vec<Option<Option<u64>>> = vec![None; SPACE];
    let current = |m: &Vec<Option<Option<u64>>>, a: u32| match m.get(a as usize).copied().flatten() {
        Some(v) => v,
        None => base_of(a).map(|v| v.0),
    };
    let mut prev: RangeOverlay<u32> = RangeOverlay::new();
    let mut cs = SetChecksum::ZERO;
    // The hint's count of the whole chain's runs.
    let mut chain_live = RangeLive::default();
    for (seq, delta) in data.split(|&b| b == 0xff).take(8).enumerate() {
        let mut ops = Vec::new();
        for op in delta.chunks_exact(3) {
            let first = u32::from(op[0]);
            let last = (first + u32::from(op[1] % 32)).min(SPACE as u32 - 1);
            if op[2] & 1 == 0 {
                ops.push(RangeOp::Delete {
                    first: first.into(),
                    last: last.into(),
                });
            } else {
                ops.push(RangeOp::Upsert {
                    first: first.into(),
                    last: last.into(),
                    value: Value(u64::from(op[2] >> 1)),
                });
            }
        }
        // The expected checksum and table, applied the way the spec says: deletes (each run's
        // value read at its first address), then upserts.
        let mut want = cs;
        for op in &ops {
            if let RangeOp::Delete { first, last } = *op {
                if let Some(v) = current(&model, first as u32) {
                    want = want.minus(SetChecksum::ip_entry(true, first, last, v));
                }
                for m in model.iter_mut().take(last as usize + 1).skip(first as usize) {
                    *m = Some(None);
                }
            }
        }
        for op in &ops {
            if let RangeOp::Upsert { first, last, value } = *op {
                want = want.plus(SetChecksum::ip_entry(true, first, last, value.0));
                for m in model.iter_mut().take(last as usize + 1).skip(first as usize) {
                    *m = Some(Some(value.0));
                }
            }
        }
        let mut st = RangeStage::new(&prev, true, cs);
        let seq = seq as u64 + 1;
        // Charged at each new height, up to the most intervals the delta staged, which the
        // chain's hint bounds.
        let mut delta_live = RangeLive::default();
        delta_live.add_ops(&ops);
        chain_live.add_ops(&ops);
        let mut charged = 0usize;
        st.apply(&ops, seq, cs, want, &base, |bytes| {
            assert!(bytes > charged, "charged at new heights only");
            charged = bytes;
            Ok::<(), OverlayError>(())
        })
        .expect("the model's checksum");
        assert_eq!(charged, range_staged_bytes(true, delta_live.peak_runs() as usize));
        assert!(charged as u64 <= ip_stage_bytes(true, chain_live.peak_runs()));
        let (o, got) = st.finish().expect("within limits");
        assert_eq!(got, want);
        assert_eq!(o.len() as u64, chain_live.runs());
        for (a, m) in model.iter().enumerate() {
            let e = o.get(a as u32);
            match m {
                None => assert_eq!(e, None, "{a}"),
                Some(None) => assert_eq!(e, Some(Entry::Tombstone), "{a}"),
                Some(Some(v)) => assert_eq!(e, Some(Entry::Upsert(*v)), "{a}"),
            }
        }
        let es: Vec<(u32, u32, Entry<u64>)> = o.entries().collect();
        assert!(es.windows(2).all(|w| w[0].1 < w[1].0), "sorted, disjoint");
        prev = o;
        cs = got;
    }
    check_hash_overlay(data);
});

fn check_hash_overlay(data: &[u8]) {
    let Some((hashes, ops)) = data.split_first_chunk::<32>() else {
        return;
    };
    // A command is a tag/value byte followed by up to sixteen arbitrary key bytes. Repeated
    // keys can change value or become tombstones. Reserve seventeen-byte keys for definite misses.
    let entries: Vec<_> = ops
        .chunks(17)
        .map(|op| {
            let entry = if op[0] & 1 == 0 {
                Entry::Tombstone
            } else {
                Entry::Upsert(u64::from(op[0] >> 1))
            };
            (op[1..].to_vec(), entry)
        })
        .collect();
    let model: HashMap<Vec<u8>, Entry<u64>> = entries.iter().cloned().collect();
    let absent = [[0u8; 17], [1u8; 17]];
    let seed = 0;
    // Two groups use input-selected hashes. The third retains native placement, so colliding
    // and unrelated keys can coexist in the same probe runs.
    let _guards: Vec<_> = hashes
        .chunks_exact(16)
        .zip(&absent)
        .enumerate()
        .map(|(group, (bytes, miss))| {
            let mut keys: Vec<&[u8]> = model
                .keys()
                .filter(|key| usize::from(key.first().copied().unwrap_or(0) % 3) == group)
                .map(Vec::as_slice)
                .collect();
            keys.push(miss);
            testkit::force(
                seed,
                &keys,
                KeyHash(u128::from_le_bytes(bytes.try_into().unwrap())),
            )
        })
        .collect();
    let overlay = HashOverlay::from_entries(seed, entries).unwrap();
    assert_eq!(overlay.len(), model.len());
    for (key, entry) in &model {
        let expected = match entry {
            Entry::Upsert(value) => Entry::Upsert(value),
            Entry::Tombstone => Entry::Tombstone,
        };
        assert_eq!(overlay.get(key), Some(expected));
    }
    for miss in absent {
        assert_eq!(overlay.get(&miss), None);
    }
}
