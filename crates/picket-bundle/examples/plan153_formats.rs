//! #153 plan measurements (not production code): counts for cold page layouts, exact overlays and
//! delta encodings on real, pinned feed keys. Counts (bytes, pages, rows scanned, allocations) are
//! deterministic; times are reported with repeats and their range only.
//!
//! Inputs are reversed-label key files, one key per line, sorted (prepared from the pinned HaGeZi
//! revisions of `tools/followup153/feeds.sh` and TIF at f1a87f60).
//!
//! ```text
//! cargo run --release -p picket-bundle --example plan153_formats -- pages <keys> <shard_keys>...
//! cargo run --release -p picket-bundle --example plan153_formats -- overlay <keys_old> <keys_new>
//! cargo run --release -p picket-bundle --example plan153_formats -- deltas <keys_old> <keys_new> [<extra_keys>]
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    clippy::cast_precision_loss,
    clippy::print_stdout,
    clippy::type_complexity,
    reason = "measurement harness: a failed unwrap is its report, and it prints and casts freely"
)]

#[cfg(feature = "delta-bench")]
#[path = "plan153_formats/gate.rs"]
mod gate;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::time::Instant;

use picket_bundle::checksum::SetChecksum;
use picket_bundle::delta::{
    DeltaHeader, KeyOp,
    candidate::{read_key_delta, write_key_delta},
};
use picket_bundle::hash::KeyHash;
use picket_bundle::overlay::{Entry, HashOverlay};
use picket_bundle::page::{MAX_VALUE_LEN, PAGE_PAYLOAD, PAGE_SIZE};
use picket_bundle::value::Value;
use picket_rules::Flags;
const SEED: u64 = 0x5eed_0153;

fn read_keys(path: &str) -> Vec<Vec<u8>> {
    let mut s = Vec::new();
    std::fs::File::open(path).unwrap().read_to_end(&mut s).unwrap();
    s.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn block_value() -> Value {
    Value::flags_only(Flags::B_EXACT | Flags::B_SUBS)
}

fn shard_of(key: &[u8], shards: u64) -> usize {
    (KeyHash::of(SEED, key).low64() % shards) as usize
}

// ---------------------------------------------------------------- page layouts

const RECORD_OVERHEAD: usize = 18; // 16-byte hash and 2-byte value length in codec 1.

// Historical sizing model for the hash-placement control, kept in the benchmark only.
fn legacy_page(hash: u128, pages: u32) -> u32 {
    ((u128::from(hash as u64) * u128::from(pages)) >> 64) as u32
}

fn keyed_hash_pages(keys: &[&[u8]]) -> Option<u32> {
    modeled_pages(keys.iter().map(|k| (KeyHash::of(SEED, k).0, 2 + k.len())), 64)
}

fn modeled_pages(rows: impl Iterator<Item = (u128, usize)> + Clone, attempts: usize) -> Option<u32> {
    let total: usize = rows.clone().map(|(_, size)| size).sum();
    let target = PAGE_PAYLOAD * 4 / 5;
    let mut pages = u32::try_from(total.div_ceil(target).max(1)).ok()?;
    for _ in 0..attempts {
        let mut fill = vec![0usize; pages as usize];
        let ok = rows.clone().all(|(hash, size)| {
            let p = legacy_page(hash, pages) as usize;
            fill[p] += size;
            fill[p] <= PAGE_PAYLOAD
        });
        if ok {
            return Some(pages);
        }
        pages = pages + pages / 8 + 1;
    }
    None
}

/// Rows a keyed-hash lookup compares (length match then bytes) on the key's page.
fn keyed_hash_scan(keys_on_page: &[&[u8]], q: &[u8]) -> (usize, usize) {
    // Sorted by key: stop at the first key greater than q.
    let mut rows = 0;
    let mut bytes = 0;
    for k in keys_on_page {
        rows += 1;
        if k.len() == q.len() {
            bytes += k.len();
        }
        match (*k).cmp(q) {
            std::cmp::Ordering::Less => {}
            _ => break,
        }
    }
    (rows, bytes)
}

/// Front-coded sorted pages (the a92d0bd prototype's record: prefix u8, tail len u8, flags u8,
/// tail; a page restarts with a whole key; optional row cap). Returns (pages, first key per page).
fn front_pages(keys: &[&[u8]], cap: usize) -> Vec<Vec<u8>> {
    const END: usize = PAGE_SIZE - 8;
    let mut fences = Vec::new();
    let mut at = 2usize;
    let mut count = 0usize;
    let mut prev: &[u8] = &[];
    for k in keys {
        let mut prefix = prev.iter().zip(k.iter()).take_while(|(a, b)| a == b).count();
        if count > 0 && (at + 3 + k.len() - prefix > END || count == cap) {
            at = 2;
            count = 0;
        }
        if count == 0 {
            fences.push(k.to_vec());
            prefix = 0;
        }
        at += 3 + k.len() - prefix;
        count += 1;
        prev = k;
    }
    if fences.is_empty() {
        fences.push(Vec::new());
    }
    fences
}

/// Front-coded sorted pages with a restart (whole key) every `every` rows and a `u16` offset per
/// restart at the end of the page (LevelDB-style), no row cap. Returns, per page, its first key and
/// row count.
fn front_restart_pages(keys: &[&[u8]], every: usize) -> Vec<(Vec<u8>, usize)> {
    const END: usize = PAGE_SIZE - 8;
    let mut pages: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut at = 2usize;
    let mut count = 0usize;
    let mut prev: &[u8] = &[];
    for k in keys {
        let restart = count.is_multiple_of(every);
        let prefix = if restart {
            0
        } else {
            prev.iter().zip(k.iter()).take_while(|(a, b)| a == b).count()
        };
        let need = 3 + k.len() - prefix + if restart { 2 } else { 0 };
        if count > 0 && at + need > END {
            at = 2;
            count = 0;
        }
        if count == 0 {
            pages.push((k.to_vec(), 0));
            at += 3 + k.len() + 2;
        } else {
            at += need;
        }
        count += 1;
        if let Some(last) = pages.last_mut() {
            last.1 = count;
        }
        prev = k;
    }
    if pages.is_empty() {
        pages.push((Vec::new(), 0));
    }
    pages
}

fn pages_cmd(path: &str, shard_sizes: &[usize]) {
    let all = read_keys(path);
    const VALUE_BYTES: usize = size_of::<u64>();
    assert!(
        all.iter().all(|key| key.len() <= MAX_VALUE_LEN - VALUE_BYTES),
        "full-key control exceeds the legacy {MAX_VALUE_LEN}-byte value limit"
    );
    let n = all.len();
    let key_bytes: usize = all.iter().map(Vec::len).sum();
    println!("keys {n}, mean key {:.2} B", key_bytes as f64 / n as f64);
    // Query sample: every 97th key (hits) and three near misses per sampled key.
    let set: BTreeSet<&[u8]> = all.iter().map(Vec::as_slice).collect();
    let mut hits = Vec::new();
    let mut misses = Vec::new();
    for k in all.iter().step_by(97) {
        hits.push(k.clone());
        let mut glued = k.clone();
        // notexample.com: the most specific label with "not" in front.
        let last = glued.iter().rposition(|b| *b == b'.').map_or(0, |i| i + 1);
        glued.splice(last..last, b"not".iter().copied());
        let mut child = k.clone();
        child.extend_from_slice(b".zz");
        let mut shorter = k.clone();
        shorter.pop();
        for m in [glued, child, shorter] {
            if !set.contains(m.as_slice()) {
                misses.push(m);
            }
        }
    }
    println!(
        "| shard keys | shards | layout | file bytes | B/key | record pages | RAM directory B | rows/probe hit | rows/probe miss |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for &sk in shard_sizes {
        let shards = n.div_ceil(sk).max(1) as u64;
        let mut parts: Vec<Vec<&[u8]>> = vec![Vec::new(); shards as usize];
        for k in &all {
            parts[shard_of(k, shards)].push(k);
        }
        // Historical codec 1 controls use its placement, row sizes and writer limits.
        let (mut legacy_b, mut legacy_p, mut full_b, mut full_p) = (0usize, 0u64, 0usize, 0u64);
        let (mut kh_b, mut kh_p) = (0usize, 0u64);
        let (mut fc_b, mut fc_p, mut fc_dir, mut fc_box) = (0usize, 0u64, 0usize, 0usize);
        let (mut fcu_b, mut fcu_p) = (0usize, 0u64);
        let (mut fr_b, mut fr_p, mut fr_dir, mut fr_rows_hit, mut fr_rows_miss) =
            (0usize, 0u64, 0usize, 0f64, 0f64);
        let (mut leg_rows_hit, mut leg_rows_miss, mut kh_rows_hit, mut kh_rows_miss) =
            (0usize, 0usize, 0usize, 0usize);
        let (mut fc_rows_hit, mut fc_rows_miss) = (0usize, 0usize);
        for (si, part) in parts.iter().enumerate() {
            let mut recs: Vec<_> = part.iter().map(|k| (KeyHash::of(SEED, k).0, k.len())).collect();
            recs.sort_unstable_by_key(|(hash, _)| *hash);
            assert!(
                recs.windows(2).all(|pair| pair[0].0 != pair[1].0),
                "duplicate hash in legacy control"
            );
            // Codec 1 tried the initial size and up to 64 larger sizes.
            let lp =
                modeled_pages(recs.iter().map(|(h, _)| (*h, RECORD_OVERHEAD + VALUE_BYTES)), 65).unwrap();
            legacy_b += (lp as usize + 1) * PAGE_SIZE;
            legacy_p += u64::from(lp);
            let fp = modeled_pages(
                recs.iter()
                    .map(|(h, len)| (*h, RECORD_OVERHEAD + len + VALUE_BYTES)),
                65,
            )
            .unwrap();
            full_b += (fp as usize + 1) * PAGE_SIZE;
            full_p += u64::from(fp);
            let kp = keyed_hash_pages(part).unwrap();
            kh_b += (kp as usize + 1) * PAGE_SIZE;
            kh_p += u64::from(kp);
            let fences = front_pages(part, 200);
            fc_b += (fences.len() + 1) * PAGE_SIZE;
            fc_p += fences.len() as u64;
            // compact directory: one arena of fence keys plus a u32 offset per page
            fc_dir += fences.iter().map(|f| f.len() + 4).sum::<usize>();
            // the prototype's Vec<Box<[u8]>>: 16-byte fat pointer plus the boxed bytes (allocator
            // rounding not counted)
            fc_box += fences.iter().map(|f| f.len() + 16).sum::<usize>();
            let fu = front_pages(part, usize::MAX);
            fcu_b += (fu.len() + 1) * PAGE_SIZE;
            fcu_p += fu.len() as u64;
            let fr = front_restart_pages(part, 16);
            fr_b += (fr.len() + 1) * PAGE_SIZE;
            fr_p += fr.len() as u64;
            fr_dir += fr.iter().map(|(f, _)| f.len() + 4).sum::<usize>();
            // rows scanned per probe
            let mut by_page_legacy: Vec<Vec<u128>> = vec![Vec::new(); lp as usize];
            for (h, _) in &recs {
                by_page_legacy[legacy_page(*h, lp) as usize].push(*h);
            }
            for v in &mut by_page_legacy {
                v.sort_unstable();
            }
            let mut by_page_kh: Vec<Vec<&[u8]>> = vec![Vec::new(); kp as usize];
            for k in part {
                by_page_kh[legacy_page(KeyHash::of(SEED, k).0, kp) as usize].push(k);
            }
            for v in &mut by_page_kh {
                v.sort_unstable();
            }
            let mine = |q: &[u8]| shard_of(q, shards) == si;
            for (qs, is_hit) in [(&hits, true), (&misses, false)] {
                for q in qs.iter().filter(|q| mine(q)) {
                    let h = KeyHash::of(SEED, q).0;
                    let lrows = by_page_legacy[legacy_page(h, lp) as usize]
                        .iter()
                        .take_while(|x| **x <= h)
                        .count()
                        .max(1);
                    let (krows, _) = keyed_hash_scan(&by_page_kh[legacy_page(h, kp) as usize], q);
                    let fi = fences
                        .partition_point(|f| f.as_slice() <= q.as_slice())
                        .saturating_sub(1);
                    let start = part.partition_point(|k| *k < fences[fi].as_slice());
                    let frows = part[start..]
                        .iter()
                        .take_while(|k| **k <= q.as_slice())
                        .count()
                        .max(1);
                    let frows = frows.min(fences.get(fi + 1).map_or(part.len() - start, |nf| {
                        part.partition_point(|k| *k < nf.as_slice()) - start
                    }));
                    // restart variant: binary search over the page's restarts, then rows up to q
                    // within one restart interval
                    let pi = fr
                        .partition_point(|(f, _)| f.as_slice() <= q.as_slice())
                        .saturating_sub(1);
                    let pstart = part.partition_point(|k| *k < fr[pi].0.as_slice());
                    let rows_in_page = fr[pi].1.max(1);
                    let restarts = rows_in_page.div_ceil(16) as f64;
                    let pos = part[pstart..pstart + rows_in_page.min(part.len() - pstart)]
                        .partition_point(|k| *k <= q.as_slice());
                    let within = (pos.saturating_sub(1) % 16 + 1) as f64;
                    let r = restarts.log2().ceil().max(1.0) + within;
                    if is_hit {
                        fr_rows_hit += r
                    } else {
                        fr_rows_miss += r
                    }
                    if is_hit {
                        leg_rows_hit += lrows;
                        kh_rows_hit += krows;
                        fc_rows_hit += frows;
                    } else {
                        leg_rows_miss += lrows;
                        kh_rows_miss += krows;
                        fc_rows_miss += frows;
                    }
                }
            }
        }
        let hn = hits.len() as f64;
        let mn = misses.len() as f64;
        let row = |name: &str, b: usize, p: u64, dir: String, rh: f64, rm: f64| {
            println!(
                "| {sk} | {shards} | {name} | {b} | {:.2} | {p} | {dir} | {rh:.1} | {rm:.1} |",
                b as f64 / n as f64
            );
        };
        row(
            "legacy hash (16 B hash, u64 value)",
            legacy_b,
            legacy_p,
            "0".into(),
            leg_rows_hit as f64 / hn,
            leg_rows_miss as f64 / mn,
        );
        row(
            "hash + full key (control)",
            full_b,
            full_p,
            "0".into(),
            f64::NAN,
            f64::NAN,
        );
        row(
            "keyed hash pages (key, no hash)",
            kh_b,
            kh_p,
            "0".into(),
            kh_rows_hit as f64 / hn,
            kh_rows_miss as f64 / mn,
        );
        row(
            "front-coded, 200-row cap (prototype)",
            fc_b,
            fc_p,
            format!("{fc_dir} (Box: {fc_box})"),
            fc_rows_hit as f64 / hn,
            fc_rows_miss as f64 / mn,
        );
        row(
            "front-coded, no row cap",
            fcu_b,
            fcu_p,
            "-".into(),
            f64::NAN,
            f64::NAN,
        );
        row(
            "front-coded, restart every 16 rows, no cap",
            fr_b,
            fr_p,
            format!("{fr_dir}"),
            fr_rows_hit / hn,
            fr_rows_miss / mn,
        );
    }
    println!("hit sample {}, miss sample {}", hits.len(), misses.len());
}

// ---------------------------------------------------------------- overlays

fn overlay_cmd(old: &str, new: &str) {
    let old = read_keys(old);
    let new = read_keys(new);
    let o: BTreeSet<&[u8]> = old.iter().map(Vec::as_slice).collect();
    let nw: BTreeSet<&[u8]> = new.iter().map(Vec::as_slice).collect();
    let adds: Vec<&[u8]> = nw.difference(&o).copied().collect();
    let dels: Vec<&[u8]> = o.difference(&nw).copied().collect();
    println!("real diff: {} upserts, {} deletes", adds.len(), dels.len());
    println!(
        "| entries | legacy hash overlay B (slots only) | B/entry | exact overlay B (24 B slot + key arena) | B/entry | mean key B |"
    );
    println!("|---|---|---|---|---|---|");
    let mut pool: Vec<_> = adds.iter().chain(dels.iter()).copied().collect();
    // The intersection excludes the real diff. Consume it once across the larger cases.
    let mut extra = o.intersection(&nw).copied();
    for n in [pool.len(), 50_000, 250_000] {
        pool.extend(extra.by_ref().take(n.saturating_sub(pool.len())));
        if n == 0 || pool.len() < n {
            continue;
        }
        let row = &pool[..n];
        let entries = row.iter().enumerate().map(|(i, key)| {
            (
                *key,
                if i % 4 == 0 {
                    Entry::Tombstone
                } else {
                    Entry::Upsert(block_value().0)
                },
            )
        });
        let ov = HashOverlay::from_entries(SEED, entries).unwrap();
        assert_eq!(ov.len(), n);
        let exact = ov.memory_usage();
        let arena: usize = row.iter().map(|k| k.len()).sum();
        let today = exact - arena;
        println!(
            "| {n} | {today} | {:.1} | {exact} | {:.1} | {:.1} |",
            today as f64 / n as f64,
            exact as f64 / n as f64,
            arena as f64 / n as f64
        );
    }
}

// ---------------------------------------------------------------- deltas

fn varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn read_varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let x = *b.get(*at)?;
        *at += 1;
        v |= u64::from(x & 0x7f) << shift;
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

/// The binary candidate: the JSON header line, then `u32` op count, then per op: tag u8 (1
/// upsert, 2 delete), key length u8, key, value varint (upserts). Upserts then deletes, each
/// sorted, as the JSON writer emits them. Gzip over the whole.
fn write_binary(header: &DeltaHeader, ops: &[KeyOp]) -> Vec<u8> {
    let mut out = serde_json::to_vec(header).unwrap();
    out.push(b'\n');
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            KeyOp::Upsert { key, value } => {
                out.push(1);
                out.push(key.len() as u8);
                out.extend_from_slice(key);
                varint(&mut out, value.0);
            }
            KeyOp::Delete { key } => {
                out.push(2);
                out.push(key.len() as u8);
                out.extend_from_slice(key);
            }
        }
    }
    gzip(&out)
}

/// The binary candidate with keys front-coded against the previous op's key (upserts and deletes
/// are each sorted): tag u8, shared prefix u8, tail length u8, tail, value varint.
fn write_binary_fc(header: &DeltaHeader, ops: &[KeyOp]) -> Vec<u8> {
    let mut out = serde_json::to_vec(header).unwrap();
    out.push(b'\n');
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    let mut prev: &[u8] = &[];
    for op in ops {
        let key = op.key();
        let p = prev
            .iter()
            .zip(key.iter())
            .take_while(|(a, b)| a == b)
            .count()
            .min(255);
        out.push(if matches!(op, KeyOp::Upsert { .. }) { 1 } else { 2 });
        out.push(p as u8);
        out.push((key.len() - p) as u8);
        out.extend_from_slice(&key[p..]);
        if let KeyOp::Upsert { value, .. } = op {
            varint(&mut out, value.0);
        }
        prev = key;
    }
    gzip(&out)
}

/// Decodes the binary candidate into borrowed ops over one decompressed buffer (no allocation per
/// op): returns the buffer and (tag, key range, value) triples.
fn read_binary(data: &[u8]) -> (DeltaHeader, Vec<u8>, Vec<(u8, u32, u8, u64)>) {
    let mut buf = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(64 << 20)
        .read_to_end(&mut buf)
        .unwrap();
    let nl = buf.iter().position(|b| *b == b'\n').unwrap();
    let header: DeltaHeader = serde_json::from_slice(&buf[..nl]).unwrap();
    let mut at = nl + 1;
    let count = u32::from_le_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
    at += 4;
    let mut ops = Vec::with_capacity(count.min(512 * 1024));
    for _ in 0..count {
        let tag = buf[at];
        let len = buf[at + 1];
        let start = (at + 2) as u32;
        at += 2 + usize::from(len);
        let value = if tag == 1 {
            read_varint(&buf, &mut at).unwrap()
        } else {
            0
        };
        assert!(picket_bundle::delta::valid_key(
            &buf[start as usize..start as usize + usize::from(len)]
        ));
        ops.push((tag, start, len, value));
    }
    (header, buf, ops)
}

fn stats(xs: &mut [f64]) -> String {
    xs.sort_by(f64::total_cmp);
    format!("{:.3} [{:.3}–{:.3}]", xs[xs.len() / 2], xs[0], xs[xs.len() - 1])
}

fn cases(old: &str, new: &str, extra: Option<&str>) -> Vec<(String, Vec<KeyOp>)> {
    let old = read_keys(old);
    let new = read_keys(new);
    let o: BTreeSet<&[u8]> = old.iter().map(Vec::as_slice).collect();
    let nw: BTreeSet<&[u8]> = new.iter().map(Vec::as_slice).collect();
    let mut cases: Vec<(String, Vec<KeyOp>)> = Vec::new();
    let real: Vec<KeyOp> = nw
        .difference(&o)
        .map(|k| KeyOp::Upsert {
            key: k.to_vec(),
            value: block_value(),
        })
        .chain(o.difference(&nw).map(|k| KeyOp::Delete { key: k.to_vec() }))
        .collect();
    cases.push(("real HaGeZi diff".into(), real));
    if let Some(x) = extra {
        // 100k ops of real keys: a third upserts of keys not in `old`, two thirds deletes of
        // keys in `old` (the shape of a feed dropping and adding entries), each set sorted.
        let extra = read_keys(x);
        let adds: Vec<KeyOp> = extra
            .iter()
            .filter(|k| !o.contains(k.as_slice()))
            .step_by(7)
            .take(33_334)
            .map(|k| KeyOp::Upsert {
                key: k.clone(),
                value: block_value(),
            })
            .collect();
        let dels: Vec<KeyOp> = old
            .iter()
            .step_by(4)
            .take(66_666)
            .map(|k| KeyOp::Delete { key: k.clone() })
            .collect();
        cases.push(("100k real-key ops".into(), adds.into_iter().chain(dels).collect()));
    }
    cases
}

fn header() -> DeltaHeader {
    DeltaHeader {
        bundle: "b".into(),
        shard: Some(0),
        cold_shard: None,
        ip_shard: None,
        base: "0".repeat(64),
        seq: 1,
        prev_checksum: SetChecksum::ZERO,
        mid_checksum: None,
        new_checksum: SetChecksum::ZERO,
        created_at: "2026-12-01T00:00:00Z".into(),
    }
}

fn deltas_cmd(old: &str, new: &str, extra: Option<&str>) {
    let cases = cases(old, new, extra);
    let header = header();
    println!(
        "| case | ops | encoding | wire B | decoded B (uncompressed) | allocations | bytes allocated | decode ms median [min–max], 15 runs |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for (name, ops) in &cases {
        let json = write_key_delta(&header, ops);
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(json.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        let bin = write_binary(&header, ops);
        let mut rawb = Vec::new();
        flate2::read::GzDecoder::new(bin.as_slice())
            .read_to_end(&mut rawb)
            .unwrap();
        // allocation counts (one decode each)
        let sj = allocation_counter::measure(|| {
            assert_eq!(read_key_delta(&json).unwrap().ops.len(), ops.len());
        });
        let sb = allocation_counter::measure(|| {
            assert_eq!(read_binary(&bin).2.len(), ops.len());
        });
        let mut tj = Vec::new();
        let mut tb = Vec::new();
        for _ in 0..15 {
            let t = Instant::now();
            let d = read_key_delta(&json).unwrap();
            tj.push(t.elapsed().as_secs_f64() * 1e3);
            drop(d);
            let t = Instant::now();
            let d = read_binary(&bin);
            tb.push(t.elapsed().as_secs_f64() * 1e3);
            drop(d);
        }
        println!(
            "| {name} | {} | gzip JSON lines (today) | {} | {} | {} | {} | {} |",
            ops.len(),
            json.len(),
            raw.len(),
            sj.count_total,
            sj.bytes_total,
            stats(&mut tj)
        );
        let fc = write_binary_fc(&header, ops);
        let mut rawfc = Vec::new();
        flate2::read::GzDecoder::new(fc.as_slice())
            .read_to_end(&mut rawfc)
            .unwrap();
        println!(
            "| {name} | {} | gzip binary ops, keys front-coded (wire size only) | {} | {} | - | - | - |",
            ops.len(),
            fc.len(),
            rawfc.len()
        );
        println!(
            "| {name} | {} | gzip binary ops | {} | {} | {} | {} | {} |",
            ops.len(),
            bin.len(),
            rawb.len(),
            sb.count_total,
            sb.bytes_total,
            stats(&mut tb)
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        #[cfg(feature = "delta-bench")]
        Some("gate") => gate::run(&args[2], &args[3], args.get(4).map(String::as_str)),
        Some("pages") => {
            let sizes: Vec<usize> = args[3..].iter().map(|s| s.parse().unwrap()).collect();
            pages_cmd(&args[2], &sizes);
        }
        Some("overlay") => overlay_cmd(&args[2], &args[3]),
        Some("deltas") => deltas_cmd(&args[2], &args[3], args.get(4).map(String::as_str)),
        _ => eprintln!("usage: pages|overlay|deltas …"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_one_tries_the_last_page_count() {
        // Four maximum-size codec-1 rows overflow one page until the last row splits off.
        let row_size = RECORD_OVERHEAD + MAX_VALUE_LEN;
        let mut last = (4 * row_size).div_ceil(PAGE_PAYLOAD * 4 / 5) as u32;
        for _ in 1..65 {
            last += last / 8 + 1;
        }
        let separation = (1_u128 << 64).div_ceil(u128::from(last));
        let rows = [0, 1, 2, separation].map(|hash| (hash, row_size));
        assert_eq!(modeled_pages(rows.into_iter(), 64), None);
        assert_eq!(modeled_pages(rows.into_iter(), 65), Some(last));
    }
}
