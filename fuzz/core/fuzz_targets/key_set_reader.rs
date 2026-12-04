//! The key-set file reader (docs/decisions/0060-entry-source-and-segment-format.md): a damaged
//! file gives an error, never a panic.
//!
//! The first byte picks the input's form:
//!
//! - 0: the rest is a key-set file as it is (the committed corpus holds one written by the
//!   writer, format `PKKV0001`);
//! - any other: the rest describes records. They are written as a key-set file, which must read
//!   back record for record and pass its scrub; then the file is damaged at the places the input
//!   names (bytes changed, the end cut off) and read again.
//!
//! Reading means everything a reader asks of a key-set file: opening it, a walk from end to end,
//! seeks, point reads, the key filter, the scrub, and the decoding of each value as a key's
//! record or an address run.
#![no_main]

use std::path::Path;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use picket_core::store::fs::{Fs, FsRef, MemFs};
use picket_core::store::keys::{decode_rec, decode_run, encode_rec};
use picket_core::store::kv::{KvFile, KvKind, KvScrub, KvWriter};

const STAGING: &str = "/k/staging";
const FILE: &str = "/k/1-b.kv";
/// Records a damaged file may claim before a walk over it stops.
const MAX_READ: usize = 200_000;

type Records = Vec<(Vec<u8>, Option<Vec<u8>>)>;

fn fs() -> Option<FsRef> {
    let m = MemFs::new();
    m.create_dir_all(Path::new(STAGING)).ok()?;
    Some(Arc::new(m))
}

fn put(fs: &FsRef, bytes: &[u8]) -> Option<()> {
    let mut w = fs.create(Path::new(FILE)).ok()?;
    w.write_all(bytes).ok()?;
    w.sync().ok()
}

fn bytes_of(fs: &FsRef) -> Option<Vec<u8>> {
    let f = fs.open(Path::new(FILE)).ok()?;
    let mut buf = vec![0u8; usize::try_from(f.size().ok()?).ok()?];
    f.read_at(0, &mut buf).ok()?;
    Some(buf)
}

/// The file from end to end, while it reads.
fn walk(file: &Arc<KvFile>) -> Records {
    let mut got = Vec::new();
    let mut c = file.cursor();
    while got.len() < MAX_READ && matches!(c.advance(), Ok(true)) {
        if let Some(k) = c.key() {
            got.push((k.to_vec(), c.value().map(<[u8]>::to_vec)));
        }
    }
    got
}

/// A value as a key's record and as an address run: an error is an answer. A record that
/// decodes encodes to one that decodes the same.
fn decode(key: &[u8], value: &[u8]) {
    if let Ok(rec) = decode_rec(value) {
        let mut again = Vec::new();
        encode_rec(&rec, &mut again);
        assert_eq!(
            decode_rec(&again).expect("an encoded record decodes"),
            rec,
            "a record survives its encoding"
        );
    }
    let _ = decode_run(key, value);
}

/// Everything a reader asks of the file. An error is an answer; a panic is the finding.
fn read(fs: &FsRef, probe: &[u8]) {
    let Ok(file) = KvFile::open(fs, Path::new(FILE), None) else {
        return;
    };
    let recs = walk(&file);
    for (k, v) in recs.iter().take(256) {
        if let Some(v) = v {
            decode(k, v);
        }
    }
    for (k, _) in recs.iter().step_by(13).take(64) {
        let _ = file.get(k);
    }
    let _ = file.get(probe);
    if let Ok(filter) = file.filter() {
        let _ = filter;
    }
    let mut c = file.cursor();
    let _ = c.seek(probe);
    let _ = c.advance();
    let _ = c.seek(b"");
    if let Some((k, _)) = recs.last() {
        let _ = c.seek(k);
        let _ = c.advance();
    }
    let want = file.meta().blake3;
    let mut scrub = KvScrub::new(file.clone());
    let mut steps = 0;
    while let Ok(false) = scrub.step(4096, &want) {
        steps += 1;
        if steps > 100_000 {
            break;
        }
    }
    let _ = file.verify(&want);
}

/// The records the input describes, in key order: each is a key length (1 to 16) and its key
/// bytes, then a value length (0: a tombstone; 1 to 32, as `n - 1` bytes) and its bytes.
fn records(data: &[u8]) -> Records {
    let mut recs = std::collections::BTreeMap::new();
    let mut i = 0;
    while recs.len() < 2000 && i < data.len() {
        let klen = usize::from(data[i] % 16) + 1;
        i += 1;
        let Some(key) = data.get(i..i + klen) else { break };
        i += klen;
        let Some(&vlen) = data.get(i) else { break };
        i += 1;
        let value = match vlen % 34 {
            0 => None,
            n => {
                let n = usize::from(n) - 1;
                let Some(v) = data.get(i..i + n) else { break };
                i += n;
                Some(v.to_vec())
            }
        };
        recs.insert(key.to_vec(), value);
    }
    recs.into_iter().collect()
}

/// Writes `recs` as the file. `None` when the writer refuses them, which is its own answer.
fn write(fs: &FsRef, kind: KvKind, recs: &Records) -> Option<[u8; 32]> {
    let mut w = KvWriter::create(fs, Path::new(FILE), Path::new(STAGING), kind).ok()?;
    for (k, v) in recs {
        w.add(k, v.as_deref()).ok()?;
    }
    Some(w.finish().ok()?.blake3)
}

fn structured(data: &[u8]) -> Option<()> {
    let (&head, rest) = data.split_first()?;
    let edits = usize::from(head % 9);
    let kind = match head / 9 % 3 {
        0 => KvKind::Base,
        1 => KvKind::Delta,
        _ => KvKind::Runs,
    };
    let (damage, rest) = rest.split_at_checked(edits * 3)?;
    let recs = records(rest);
    let fs = fs()?;
    let hash = write(&fs, kind, &recs)?;

    // The file as written reads back whole.
    let file = KvFile::open(&fs, Path::new(FILE), None).expect("a written key-set file opens");
    assert_eq!(walk(&file), recs, "the records read back as written");
    for (k, v) in recs.iter().step_by(5) {
        assert_eq!(file.get(k).expect("a point read").as_ref(), Some(v));
    }
    file.verify(&hash)
        .expect("a written file is the file its hash names");
    let mut scrub = KvScrub::new(file.clone());
    while !scrub.step(4096, &hash).expect("the scrub of a written file") {}
    drop(file);

    // Then damaged where the input says.
    let mut bytes = bytes_of(&fs)?;
    for d in damage.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([d[0], d[1]]));
        match d[2] {
            0 => bytes.truncate(at.min(bytes.len())),
            x => {
                let len = bytes.len();
                if let Some(b) = bytes.get_mut(at % len.max(1)) {
                    *b ^= x;
                }
            }
        }
    }
    put(&fs, &bytes)?;
    read(&fs, rest.get(..8).unwrap_or(&[]));
    Some(())
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((0, file)) => {
            if let Some(fs) = fs()
                && put(&fs, file).is_some()
            {
                read(&fs, file.get(8..24).unwrap_or(&[]));
            }
        }
        Some((_, rest)) => {
            let _ = structured(rest);
        }
        None => {}
    }
});
