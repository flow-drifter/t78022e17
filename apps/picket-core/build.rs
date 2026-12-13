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

include!("../../build-support/firmware.rs");
include!("../../build-support/upgrade.rs");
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

    let policy = root.join("packaging/upgrade.json");
    println!("cargo:rerun-if-changed={}", policy.display());
    let floor = upgrade_floor(
        &fs::read_to_string(policy).expect("read packaging/upgrade.json"),
        env!("CARGO_PKG_VERSION"),
    )
    .expect("invalid packaging/upgrade.json");
    println!("cargo:rustc-env=PICKET_UPGRADE_FLOOR={floor}");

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
