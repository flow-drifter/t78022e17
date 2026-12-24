//! The Go → Rust regex translator: never panics; a translation either builds within the NFA limit
//! or fails cleanly, and the proof that it can match an address terminates.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_rules::analysis::build_regex;
use picket_rules::compile::can_match_ip_text;
use picket_rules::goregex::translate;
use picket_rules::{Flags, Rule};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if text.len() > 512 {
        return;
    }
    if let Ok(re) = translate(text) {
        if let Ok(r) = build_regex(&re) {
            let _ = r.is_match("ads.example.com");
        }
        let key = format!("/{text}/");
        if let Ok(rule) = Rule::from_stored("dns", "regex", &key, Flags::B_EXACT.bits(), "{}") {
            let _ = can_match_ip_text(&rule);
        }
    }
});
