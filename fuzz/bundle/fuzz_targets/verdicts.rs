//! Verdict records (the page-file values of a verdict set): decode, and re-encode canonically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_bundle::verdict::VerdictRecord;

fuzz_target!(|data: &[u8]| {
    use std::io::Write;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(data).unwrap();
    let wire = gz.finish().unwrap();
    for input in [data, wire.as_slice()] {
        if let Ok(delta) = picket_bundle::verdict::read_delta(input) {
            assert_eq!(delta.header.ops as usize, delta.ops.iter().count());
            for (key, value) in delta.ops.iter() {
                assert!(picket_bundle::verdict::valid_name(key));
                if let Some(record) = value {
                    assert_eq!(&record.canonical().unwrap(), record);
                }
            }
        }
    }
    if let Ok(r) = VerdictRecord::decode(data) {
        let back = r.encode().expect("a decoded record encodes");
        assert_eq!(back, data, "the encoding is canonical");
    }
});
