//! Manual feed write bodies (api.md §7, docs/decisions/0010): a file as it is (`PUT
//! feeds/{id}/file`, an import sent as a file), plain and gzip-compressed, and `{lines}`, streamed
//! with the body cap. Never panic; a file is handed on whole, without one leading BOM, and only as
//! UTF-8; a line handed on never holds a line break.
#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use picket_core::feeds::body::{BOM, Capped, copy_text, parse_lines};

fuzz_target!(|data: &[u8]| {
    let mut file = Vec::new();
    let r = copy_text(Capped::new(data, 1 << 20), &mut |b| {
        file.extend_from_slice(b);
        Ok(())
    });
    if r.is_ok() {
        assert_eq!(file, data.strip_prefix(BOM).unwrap_or(data));
        assert!(std::str::from_utf8(&file).is_ok());
    }
    let _ = parse_lines(Capped::new(data, 1 << 20), 4096, &mut |l| {
        assert!(!l.contains(&b'\n') && !l.contains(&b'\r'));
        assert!(l.len() <= 4096);
        assert!(std::str::from_utf8(l).is_ok());
        Ok(())
    });
    // The same bytes as a gzip stream (truncated or garbage gzip must fail cleanly).
    let gz = flate2::read::MultiGzDecoder::new(data);
    let _ = copy_text(Capped::new(gz, 1 << 16), &mut |_| Ok(()));
    let mut sink = Vec::new();
    let _ = Capped::new(data, 7).read_to_end(&mut sink);
});
