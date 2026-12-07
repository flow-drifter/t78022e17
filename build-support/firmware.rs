// Compile-time validation for `packaging/firmware.json`, included by `apps/picket-core/build.rs`
// and unit-tested against `picket-edge-update`'s `api::compare_versions` and
// `picket-api::update::compare_versions`.
//
// Paths are spelled out in full: the including file has its own `use` lines.

/// Parses a three-component numeric version (`X.Y.Z`) into bounded `u64` integers, matching
/// `picket-edge-update`'s `api::compare_versions` rules (exactly three non-empty ASCII-digit
/// components that each parse as `u64`, with no sign, prefix or whitespace).
fn parse_firmware_min_version(v: &str) -> std::option::Option<[u64; 3]> {
    let mut parts = v.split('.');
    let mut out = [0u64; 3];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return std::option::Option::None;
        }
        *slot = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return std::option::Option::None;
    }
    std::option::Option::Some(out)
}

/// `firmware.json`'s shape: a non-empty array of objects with exactly a non-empty `target`
/// string and a `min` version of three dot-separated `u64` integers, each target once.
fn validate_firmware(content: &str) -> std::result::Result<(), std::string::String> {
    let value: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("not valid JSON: {e}"))?;
    let entries = value.as_array().ok_or("not a JSON array")?;
    if entries.is_empty() {
        return std::result::Result::Err("the array is empty".into());
    }
    let mut targets = std::vec::Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let object = entry
            .as_object()
            .ok_or_else(|| format!("entry {i} is not an object"))?;
        if let std::option::Option::Some(key) = object.keys().find(|k| *k != "target" && *k != "min") {
            return std::result::Result::Err(format!("entry {i} has an unknown field {key:?}"));
        }
        let target = object
            .get("target")
            .and_then(serde_json::Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| format!("entry {i} has no non-empty \"target\" string"))?;
        let min = object
            .get("min")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("entry {i} has no \"min\" string"))?;
        if parse_firmware_min_version(min).is_none() {
            return std::result::Result::Err(format!(
                "entry {i}: \"min\" {min:?} must be three dot-separated u64 integers like 6.0.17"
            ));
        }
        if targets.contains(&target) {
            return std::result::Result::Err(format!("target {target:?} is listed twice"));
        }
        targets.push(target);
    }
    std::result::Result::Ok(())
}
