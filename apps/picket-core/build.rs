//! picket-core's build script:
//!
//! 1. Compiles `packaging/firmware.json` into picket-core (edge-unifi.md §1, core.md §11:
//!    `edges.min_firmware`). The build fails when the file can't be read or isn't a non-empty
//!    array of `{"target": "<model>", "min": "<x.y.z>"}` objects: there is no fallback policy.
//! 2. Compiles the release public keys from `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE` into
//!    `$OUT_DIR/release_keys.rs` (core.md §11).

#![expect(clippy::expect_used, reason = "a build script reports failure by panicking")]

use std::path::{Path, PathBuf};
use std::{env, fs};

include!("../../build-support/release_keys.rs");

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest.join("../..");

    let root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.clone());
    let src = root.join("packaging").join("firmware.json");
    println!("cargo:rerun-if-changed={}", src.display());
    let content = match fs::read_to_string(&src) {
        Ok(content) => content,
        Err(e) => fail_firmware(&src, &format!("can't read it: {e}")),
    };
    if let Err(e) = validate_firmware(&content) {
        fail_firmware(&src, &e);
    }
    fs::write(out.join("firmware.json"), content).expect("write firmware.json");

    emit_release_keys("picket-core's build.rs", &workspace_root, &out);
}

/// Stops the build with an actionable message about `packaging/firmware.json`.
fn fail_firmware(src: &Path, problem: &str) -> ! {
    eprintln!(
        "error: picket-core's build.rs: {}: {problem}\n\
         It holds the minimum UniFi OS version per edge target (edges.min_firmware), compiled into \
         picket-core and picket-edge-update, as a non-empty JSON array such as\n  \
         [{{\"target\": \"UCGF\", \"min\": \"6.0.17\"}}]",
        src.display()
    );
    std::process::exit(1);
}

/// `firmware.json`'s shape: a non-empty array of objects with exactly a non-empty `target`
/// string and a `min` version of dot-separated numbers, each target once.
fn validate_firmware(content: &str) -> Result<(), String> {
    let value: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("not valid JSON: {e}"))?;
    let entries = value.as_array().ok_or("not a JSON array")?;
    if entries.is_empty() {
        return Err("the array is empty".into());
    }
    let mut targets = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let object = entry.as_object().ok_or(format!("entry {i} is not an object"))?;
        if let Some(key) = object.keys().find(|k| *k != "target" && *k != "min") {
            return Err(format!("entry {i} has an unknown field {key:?}"));
        }
        let target = object
            .get("target")
            .and_then(serde_json::Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or(format!("entry {i} has no non-empty \"target\" string"))?;
        let min = object
            .get("min")
            .and_then(serde_json::Value::as_str)
            .ok_or(format!("entry {i} has no \"min\" string"))?;
        let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !min.split('.').all(numeric) {
            return Err(format!("entry {i}: \"min\" {min:?} is not a version like 6.0.17"));
        }
        if targets.contains(&target) {
            return Err(format!("target {target:?} is listed twice"));
        }
        targets.push(target);
    }
    Ok(())
}
