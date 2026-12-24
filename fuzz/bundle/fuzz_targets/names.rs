//! domains.names: whatever file loads, a lookup finds exactly the names and values in it.
//!
//! Three modes: raw bytes as a file; a table built from the input's names, which has to load and hold
//! them; and such a table with a few bytes changed, which gets past the counts and into the rows.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use picket_bundle::domains::{DomainTable, DomainTableWriter};
use picket_bundle::value::Value;

/// `file` holds the names a lookup finds, in rising order, and lookups next to them agree.
fn check(file: Vec<u8>, keys: u64, others: &[&[u8]]) -> Option<BTreeMap<Vec<u8>, Value>> {
    let table = DomainTable::from_bytes(file, keys).ok()?;
    let entries = table.entries();
    assert_eq!(entries.len() as u64, keys);
    assert!(entries.is_sorted_by(|a, b| a.0 < b.0));
    assert_eq!(
        table.max_rich_idx(),
        entries.iter().filter_map(|(_, v)| v.rich_idx()).max()
    );
    let held: BTreeMap<Vec<u8>, Value> = entries.into_iter().collect();
    let same = |k: &[u8]| assert_eq!(table.get(k), held.get(k).copied(), "{k:?}");
    for (k, v) in &held {
        assert!((1..=253).contains(&k.len()) && v.0 <= Value::DEFINED);
        same(k);
        same(&k[..k.len() - 1]);
        same(&[k, &[0][..]].concat());
        let mut k = k.clone();
        if let Some(b) = k.last_mut() {
            *b = b.wrapping_add(1);
        }
        same(&k);
    }
    others.iter().for_each(|k| same(k));
    Some(held)
}

fuzz_target!(|data: &[u8]| {
    let [mode, keys, rest @ ..] = data else {
        return;
    };
    let mode = mode % 3;
    if mode == 0 {
        check(rest.to_vec(), u64::from(*keys), &[rest]);
        return;
    }
    // Eight bytes of changes, then the names. The names cycle through `keys` + 1 values.
    let Some((edits, text)) = rest.split_first_chunk::<8>() else {
        return;
    };
    let names: BTreeMap<&[u8], Value> = text
        .split(|b| *b == b'\n')
        .filter(|k| !k.is_empty() && k.len() <= 253)
        .enumerate()
        .map(|(i, k)| (k, Value((i as u64 % (u64::from(*keys) + 1)) * 977)))
        .collect();
    let mut w = DomainTableWriter::new();
    for (k, v) in &names {
        w.insert(k, *v).unwrap();
    }
    let mut file = w.finish().unwrap();
    let others: Vec<&[u8]> = names.keys().copied().collect();
    if mode == 1 {
        let held = check(file, names.len() as u64, &others).expect("a table that was just built");
        assert!(held.iter().map(|(k, v)| (k.as_slice(), *v)).eq(names));
        return;
    }
    for e in edits.as_chunks::<4>().0 {
        let at = usize::from(u16::from_le_bytes([e[0], e[1]])) % file.len();
        file[at] = file[at].wrapping_add(e[2]);
    }
    check(file, names.len() as u64, &others);
});
