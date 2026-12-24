//! The feed store's segment reader (docs/decisions/0003-feed-storage.md, Tests): a damaged file
//! gives an error, never a panic.
//!
//! The first byte picks the input's form:
//!
//! - 0: the rest is a segment file as it is (the committed corpus holds the golden file of
//!   format `PKSEG001`);
//! - any other: the rest describes records. They are written as a segment, which must read
//!   back record for record, pass its scrub and salvage in full; then the file is damaged at
//!   the places the input names (bytes changed, the end cut off) and read again.
//!
//! Reading means everything a reader asks of a segment: opening it, each section from end to
//! end, seeks, lookups by id, the id index, the key filter, the scrub and the salvage a
//! rebuild starts from.
#![no_main]

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use picket_core::store::fs::{Fs, FsRef, MemFs};
use picket_core::store::record::{Rec, RunRef, Sect, Seen, kind_of, type_of};
use picket_core::store::segment::{Salvage, Scrub, SegWriter, Segment};

const STAGING: &str = "/f/staging";
const FILE: &str = "/f/x.seg";
/// Records a damaged file may claim before a pass over it stops.
const MAX_READ: usize = 200_000;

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

/// Every section from end to end, while it reads.
fn sections(seg: &Arc<Segment>) -> Vec<Rec> {
    let mut got = Vec::new();
    for s in Sect::ALL {
        let mut c = seg.cursor(s);
        while got.len() < MAX_READ && matches!(c.advance(), Ok(true)) {
            if let Some(r) = c.rec() {
                got.push(r.clone());
            }
        }
    }
    got
}

/// Everything a reader asks of the file. An error is an answer; a panic is the finding.
fn read(fs: &FsRef, probe: &[u8]) {
    if let Ok(seg) = Segment::open(fs, Path::new(FILE), None) {
        let recs = sections(&seg);
        let mut ids = Vec::new();
        let _ = seg.ids_after(None, 4096, &mut ids);
        for id in ids.iter().take(64) {
            let _ = seg.by_id(*id);
        }
        for r in recs.iter().take(64) {
            let _ = seg.by_id(r.id);
        }
        let mut wide = [0u8; 8];
        for (w, p) in wide.iter_mut().zip(probe) {
            *w = *p;
        }
        let _ = seg.by_id(u64::from_le_bytes(wide));
        let _ = seg.filter();
        let _ = seg.runs();
        for s in Sect::ALL {
            let mut c = seg.cursor(s);
            let _ = c.seek(probe);
            let _ = c.pop();
            let _ = c.seek_forward(probe);
            let _ = c.advance();
            if let Some(r) = recs.iter().find(|r| r.sect() == s) {
                let _ = c.seek(r.key.as_bytes());
            }
        }
        let want = seg.meta().blake3;
        let mut scrub = Scrub::new(seg.clone());
        while let Ok(false) = scrub.step(4096, &want) {}
        let _ = seg.verify(&want);
    }
    if let Ok(mut s) = Salvage::open(fs, Path::new(FILE)) {
        // The file is in memory: a read does not fail, and lost bytes are no error.
        while let Ok(false) = s.scan(4096) {}
        let mut out = Vec::new();
        while out.len() < MAX_READ && matches!(s.next_block(&mut out), Ok(true)) {}
        let _ = (s.has_runs(), s.records(), s.undecodable());
    }
}

/// An address or a range: its text, and its first and last address as a record holds them
/// (IPv4 as IPv4-mapped).
fn address(a: u8, b: u8, form: u8) -> (String, [u8; 16], [u8; 16]) {
    let v4 = |o: [u8; 4]| Ipv4Addr::from(o).to_ipv6_mapped().octets();
    match form % 3 {
        0 => {
            let one = v4([192, 0, a % 4, b]);
            (format!("192.0.{}.{b}", a % 4), one, one)
        }
        1 => (format!("10.{b}.0.0/16"), v4([10, b, 0, 0]), v4([10, b, 255, 255])),
        _ => {
            let mut first = [0u8; 16];
            first[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            first[5] = b;
            let mut last = [0xff; 16];
            last[..6].copy_from_slice(&first[..6]);
            (format!("2001:db8:{b:x}::/48"), first, last)
        }
    }
}

/// The records the input describes, six bytes each, in file order.
fn records(data: &[u8]) -> Option<Vec<Rec>> {
    // A run's time follows from its id: a file names each run once.
    let run = |n: u8| RunRef {
        id: u64::from(n % 8) + 1,
        at: (i64::from(n % 8) + 1) * 3_600_000_000,
    };
    let mut recs = Vec::new();
    for (i, c) in data.chunks(6).take(600).enumerate() {
        let b = |k: usize| c.get(k).copied().unwrap_or(0);
        // A rule of the IP type (code 1) has an address, as ingest writes them, and its key is
        // that address or range: a lookup by key parses it back.
        let addr = (b(0) % 3 == 1).then(|| address(b(2), b(3), b(4)));
        let key = match &addr {
            Some((text, ..)) => text.clone(),
            None => format!("example.k{}.h{}", b(2) % 16, b(3)),
        };
        // The line: one of the spellings a record stores as a template number, or its own text.
        let name = format!("h{}.k{}.example", b(3), b(2) % 16);
        let raw = match b(0) >> 6 {
            0 => format!("||{name}^"),
            1 => name,
            2 => format!("0.0.0.0 {name}"),
            _ => format!("{key}$third-party"),
        };
        recs.push(Rec {
            id: u64::try_from(i).ok()? * 3 + 1,
            rule_type: type_of(b(0) % 3)?,
            kind: kind_of(b(1) % 13)?,
            flags: u16::from(b(4) >> 5) << 2,
            value_json: match b(5) & 0x18 {
                0x08 => "{\"dnsrewrite\":\"1.2.3.4\"}".to_string(),
                0x10 => format!("{{\"pattern\":\"{raw}\"}}"),
                _ => "{}".to_string(),
            },
            raw,
            key,
            line_no: (b(5) & 0x20 != 0).then_some(u64::from(b(2))),
            place: (b(5) & 0x40 != 0).then_some(i64::from(b(2)) - 128),
            first_run: run(b(0) >> 2),
            first_seen: (b(5) & 0x40 != 0).then_some(i64::from(b(1)) * 86_400_000_000),
            removed: (b(5) & 0x80 != 0).then(|| run((b(0) >> 2).wrapping_add(1))),
            seen: match b(1) >> 6 {
                0 => Seen::First,
                1 => Seen::Every,
                _ => Seen::Run(run(b(3))),
            },
            dropped: (b(4) & 2 != 0).then(|| run(b(2))),
            addr: addr.map(|(_, first, last)| (first, last)),
        });
    }
    recs.sort_by(|a, b| a.sect().cmp(&b.sect()).then_with(|| a.cmp_order(b)));
    Some(recs)
}

/// Writes `recs` as the file. `None` when the writer refuses them, which is its own answer.
fn write(fs: &FsRef, recs: &[Rec]) -> Option<[u8; 32]> {
    let mut w = SegWriter::create(fs, Path::new(FILE), Path::new(STAGING)).ok()?;
    for r in recs {
        w.add(r).ok()?;
    }
    Some(w.finish().ok()?.blake3)
}

fn structured(data: &[u8]) -> Option<()> {
    let (&edits, rest) = data.split_first()?;
    let edits = usize::from(edits % 9);
    let (damage, rest) = rest.split_at_checked(edits * 3)?;
    let recs = records(rest)?;
    if recs.is_empty() {
        return None;
    }
    let fs = fs()?;
    let hash = write(&fs, &recs)?;

    // The file as written reads back whole.
    let seg = Segment::open(&fs, Path::new(FILE), None).expect("a written segment opens");
    let got = sections(&seg);
    assert_eq!(got.len(), recs.len(), "as many records as were written");
    for (g, r) in got.iter().zip(&recs) {
        assert_eq!(g, r, "a record reads back as written");
    }
    seg.verify(&hash)
        .expect("a written segment is the file its hash names");
    for r in recs.iter().step_by(7) {
        assert_eq!(seg.by_id(r.id).expect("a lookup by id").as_ref(), Some(r));
    }
    drop(seg);
    let mut s = Salvage::open(&fs, Path::new(FILE)).expect("a written segment salvages");
    while !s.scan(4096).expect("a scan of a written segment") {}
    let mut out = Vec::new();
    while s.next_block(&mut out).expect("a block of a written segment") {}
    assert_eq!(out.len(), recs.len());
    assert_eq!(s.undecodable(), 0);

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
    read(&fs, rest);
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
