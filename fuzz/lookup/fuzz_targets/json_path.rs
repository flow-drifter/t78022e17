//! JSONPath (`json_match`) parsing and evaluation: never panics, a parsed path keeps its text,
//! and a path within the shape bounds selects no more than a small multiple of the document's
//! values.

#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_lookup_fuzz::split;
use picket_lookup_http_json::json_match::{JsonPath, MAX_UNION_COMMAS};
use serde_json::Value;

/// The values in a document, itself included.
fn count(v: &Value) -> usize {
    1 + match v {
        Value::Array(a) => a.iter().map(count).sum(),
        Value::Object(o) => o.values().map(count).sum(),
        _ => 0,
    }
}

fuzz_target!(|data: &[u8]| {
    let (path, doc) = split(data);
    let Ok(text) = std::str::from_utf8(path) else {
        return;
    };
    let Ok(p) = JsonPath::parse(text) else {
        return;
    };
    assert_eq!(p.as_str(), text);
    let Ok(doc) = serde_json::from_slice::<Value>(doc) else {
        return;
    };
    let selected = p.select(&doc).len();
    assert!(
        selected <= count(&doc) << (MAX_UNION_COMMAS + 1),
        "{text:?} selected {selected}"
    );
});
