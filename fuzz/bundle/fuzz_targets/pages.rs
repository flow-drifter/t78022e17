//! Page files: the header page, and record pages checked and searched. Modes: raw bytes, and
//! pages sealed with a valid checksum so the header and record parsers see the fuzz input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_bundle::page::{PAGE_SIZE, PageFileHeader, PageFileKind, seal_header_page, seal_record_page};

// Reach valid multi-page separator directories as well as arbitrary malformed index bytes.
fn separator_directory(data: &[u8], identity: u128) {
    use picket_bundle::page::MemPages;
    use picket_bundle::page::front::{Directory, Writer};
    use picket_bundle::verdict::{VerdictKind, VerdictRecord, write_base};

    let names: Vec<_> = (0..96).map(|i| format!("k{i:02}.{}", "x".repeat(100))).collect();
    let mut cold = Writer::default();
    for name in &names {
        if cold.insert(name.as_bytes(), 1).is_err() {
            return;
        }
    }
    let Ok((file, index, count)) = cold.finish(identity, 0, 0) else {
        return;
    };
    assert!(count > 1);
    let record = VerdictRecord {
        verdict: VerdictKind::Block,
        obtained_at: picket_api::time::Timestamp::UNIX_EPOCH,
        score: None,
        reason: Some("r".repeat(256)),
    };
    let rows: Vec<_> = names.iter().map(|name| (name.clone(), record.clone())).collect();
    let Ok(base) = write_base("fuzz", "0123456789abcdef", &rows) else {
        return;
    };
    let Some(header) = base.blob.bytes.get(..PAGE_SIZE) else {
        return;
    };
    let Ok(h) = PageFileHeader::parse(header) else {
        return;
    };
    // The low two bits select this mode. Use the remaining bits for a byte position and
    // an independent input byte for keys, so page-first keys and every index byte are reachable.
    let selector = usize::from(data[0] >> 2);
    let key_selector = usize::from(data.get(2).copied().unwrap_or(data[0] >> 2));
    let key = names[key_selector % names.len()].as_bytes();
    for (file, mut index, count, identity, kind) in [
        (file, index, count, identity, PageFileKind::ColdShard),
        (
            base.blob.bytes,
            base.index.bytes,
            h.page_count,
            h.identity,
            PageFileKind::VerdictSet,
        ),
    ] {
        let reader = MemPages {
            files: [("p".into(), file)].into(),
        };
        let Ok(dir) = Directory::parse(&index, count, kind) else {
            return;
        };
        match kind {
            PageFileKind::ColdShard => {
                assert!(dir.lookup(&reader, "p", identity, key).is_ok_and(|v| v.is_some()))
            }
            PageFileKind::VerdictSet => {
                assert!(dir.record(&reader, "p", identity, key).is_ok_and(|v| v.is_some()))
            }
        }
        let at = selector % index.len();
        index[at] ^= data[1];
        if let Ok(dir) = Directory::parse(index, count, kind) {
            match kind {
                PageFileKind::ColdShard => {
                    let _ = dir.lookup(&reader, "p", identity, data);
                    let _ = dir.lookup(&reader, "p", identity, key);
                }
                PageFileKind::VerdictSet => {
                    let _ = dir.record(&reader, "p", identity, data);
                    let _ = dir.record(&reader, "p", identity, key);
                }
            }
        }
    }
}

fn verdict_record_page(input: &[u8]) {
    use picket_bundle::page::{MemPages, front::Directory};
    use picket_bundle::verdict::{VerdictKind, VerdictRecord, write_base};

    let prefix = "a".repeat(130);
    let record = VerdictRecord {
        verdict: VerdictKind::Block,
        obtained_at: picket_api::time::Timestamp::UNIX_EPOCH,
        score: None,
        reason: Some("x".repeat(160)),
    };
    let rows = [
        (format!("{prefix}.a"), record.clone()),
        (format!("{prefix}.b"), record),
    ];
    let base = write_base("provider", "0123456789abcdef", &rows).unwrap();
    let mut file = base.blob.bytes;
    let header = PageFileHeader::parse(&file[..PAGE_SIZE]).unwrap();
    let directory = Directory::parse(base.index.bytes, header.page_count, header.kind).unwrap();
    let page: &mut [u8; PAGE_SIZE] = (&mut file[PAGE_SIZE..]).try_into().unwrap();
    for mutation in input.chunks_exact(3) {
        let offset = u16::from_le_bytes([mutation[0], mutation[1]]);
        page[usize::from(offset) % PAGE_SIZE] ^= mutation[2];
    }
    seal_record_page(page, 0, header.identity);
    let pages = MemPages {
        files: [(base.blob.id.clone(), file)].into(),
    };
    for (name, _) in rows {
        let _ = directory.decode_record(
            &pages,
            &base.blob.id,
            header.identity,
            name.as_bytes(),
            VerdictRecord::decode,
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let mode = data[0] % 4;
    let body = &data[1..];
    let mut page = [0u8; PAGE_SIZE];
    let n = body.len().min(PAGE_SIZE);
    page[..n].copy_from_slice(&body[..n]);
    let identity = body.get(n..).map_or(0, |t| {
        t.iter().fold(0u128, |a, &b| a.rotate_left(8) ^ u128::from(b))
    });
    let p = u32::from(data[0] >> 2);
    match mode {
        1 => seal_header_page(&mut page),
        2 => seal_record_page(&mut page, p, identity),
        3 => {
            separator_directory(data, identity);
            // Keep all directory selectors reachable when also exercising verdict row mutations.
            if data[0] & 0x80 != 0 {
                verdict_record_page(body);
            }
            use picket_bundle::page::front::{Writer, find};
            let mut w = Writer::default();
            for i in 0..17 {
                w.insert(format!("k{i:02}").as_bytes(), 1).unwrap();
            }
            let (file, _, _) = w.finish(identity, 0, 0).unwrap();
            page.copy_from_slice(&file[PAGE_SIZE..]);
            // Second row's prefix, or either restart offset. Re-seal to reach the row decoder.
            let at = [10, PAGE_SIZE - 12, PAGE_SIZE - 11, PAGE_SIZE - 10, PAGE_SIZE - 9]
                [usize::from(data[0] >> 2) % 5];
            page[at] = body[0];
            seal_record_page(&mut page, 0, identity);
            let _ = find(&page, 0, identity, b"k00", b"k15");
        }
        _ => {}
    }
    if let Ok(h) = PageFileHeader::parse(&page) {
        let _ = h.file_len();
    }
    for kind in [PageFileKind::ColdShard, PageFileKind::VerdictSet] {
        let _ = picket_bundle::page::front::Directory::parse(body, p, kind);
    }
    let first_len = usize::from(page[5]);
    let first = &page[7..7 + first_len];
    let _ = picket_bundle::page::front::find(&page, p, identity, first, body);
});
