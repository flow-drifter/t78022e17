//! picket-core's build script:
//!
//! 1. Compiles `packaging/firmware.json`, the oldest UniFi OS this release supports per device
//!    model, into picket-core. The build fails when the file can't be read or isn't a non-empty
//!    array of `{"target": "<model>", "min": "<x.y.z>"}` objects: there is no fallback policy.
//! 2. Compiles the release public keys from `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE` into
//!    `$OUT_DIR/release_keys.rs`.
//! 3. Generates `$OUT_DIR/ui_assets.rs` from `ui/dist` when present (or an empty table when
//!    absent, so core builds without a UI build).

#![expect(clippy::expect_used, reason = "a build script reports failure by panicking")]

use std::fmt::Write as _;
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
    emit_ui_assets(&root, &out);
}

/// Walks `ui/dist` (when present) and emits `$OUT_DIR/ui_assets.rs` with a sorted table of
/// `(relative_posix_path, include_bytes!(...))`. Symlinks inside `ui/dist` are refused so a
/// build never embeds a file outside the UI output directory.
///
/// When `ui/dist` is absent we intentionally avoid passing the missing directory (which Cargo
/// treats as always stale) or `ui/` (which scans `ui/node_modules`) to `cargo:rerun-if-changed`.
/// After running `npm run build` on a warm target directory, touch `build.rs` or clean-build core.
fn emit_ui_assets(root: &Path, out: &Path) {
    let ui_dir = root.join("ui");
    let dist_dir = ui_dir.join("dist");

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    match fs::symlink_metadata(&dist_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let index = ui_dir.join("index.html");
            if fs::symlink_metadata(&index).is_ok() {
                println!("cargo:rerun-if-changed={}", index.display());
            }
        }
        Err(e) => panic!("picket-core's build.rs: stat {}: {e}", dist_dir.display()),
        Ok(meta) => {
            assert!(
                meta.file_type().is_dir(),
                "picket-core's build.rs: {} must be a regular directory",
                dist_dir.display()
            );
            collect_ui_files(&dist_dir, &dist_dir, &mut files);
            files.sort_by(|a, b| a.0.cmp(&b.0));
        }
    }

    let mut code = String::from("const UI_ASSETS: &[(&str, &[u8])] = &[\n");
    for (rel, abs) in &files {
        let abs_str = abs.to_str().expect("ui/dist file path must be valid UTF-8");
        writeln!(code, "    ({rel:?}, include_bytes!({abs_str:?})),").expect("format ui asset");
    }
    code.push_str(
        "];\n\
         \n\
         fn ui_asset(path: &str) -> Option<&'static [u8]> {\n\
             UI_ASSETS\n\
                 .binary_search_by_key(&path, |&(p, _)| p)\n\
                 .ok()\n\
                 .and_then(|i| UI_ASSETS.get(i).map(|&(_, data)| data))\n\
         }\n",
    );
    fs::write(out.join("ui_assets.rs"), code).expect("write ui_assets.rs");
}

fn collect_ui_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    for entry in fs::read_dir(dir).expect("read ui/dist directory") {
        let entry = entry.expect("read ui/dist entry");
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).expect("stat ui/dist entry");
        let ft = meta.file_type();
        assert!(
            !ft.is_symlink(),
            "picket-core's build.rs: refusing symlink in ui/dist: {}",
            path.display()
        );
        if ft.is_dir() {
            collect_ui_files(root, &path, out);
        } else if ft.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            let rel = path
                .strip_prefix(root)
                .expect("ui/dist entry under root")
                .to_str()
                .expect("ui/dist relative path must be valid UTF-8")
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

/// Stops the build with an actionable message about `packaging/firmware.json`.
fn fail_firmware(src: &Path, problem: &str) -> ! {
    eprintln!(
        "error: picket-core's build.rs: {}: {problem}\n\
         It holds the minimum UniFi OS version per edge target, compiled into \
         picket-core and picket-edge-update, as a non-empty JSON array such as\n  \
         [{{\"target\": \"UCGF\", \"min\": \"6.0.17\"}}]",
        src.display()
    );
    std::process::exit(1);
}
