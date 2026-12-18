//! `bin/update-result.json` as the edge imports it.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = picket_edge::update::parse_result(&v, None);
        let _ = picket_edge::update::parse_results(&v, None);
    }
});
