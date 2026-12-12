//! Core's integration tests share a binary and the helpers in `common/`. Only
//! `alloc/main.rs` links separately to isolate its global allocator.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

mod api;
mod compiler;
mod config;
mod edges;
mod feeds;
mod logs;
mod lookups;
mod metrics;
mod resolver;
mod storage;

/// A file under `tests/` that no module declares would silently never build or run: each `x.rs`
/// (and each `x/mod.rs`) is declared as `mod x;` (or `pub mod x;`) by its folder's `mod.rs`, by
/// `main.rs` at the top, or by the file `<folder>.rs` beside its folder.
#[test]
fn every_test_file_is_declared() {
    fn walk(dir: &std::path::Path, undeclared: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, undeclared);
                continue;
            }
            let mut stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            if path.extension().is_none_or(|x| x != "rs") || stem == "main" {
                continue;
            }
            let mut parent = path.parent().unwrap();
            // A folder's `mod.rs` is declared by the module above the folder.
            if stem == "mod" {
                stem = parent.file_name().unwrap().to_string_lossy().into_owned();
                parent = parent.parent().unwrap();
            }
            let declaring = if parent == std::path::Path::new(ROOT) {
                parent.join("main.rs")
            } else if parent.join("mod.rs").is_file() {
                parent.join("mod.rs")
            } else {
                parent.with_extension("rs")
            };
            let text = std::fs::read_to_string(&declaring).unwrap_or_default();
            let decl = format!("mod {stem};");
            if !text.lines().any(|l| l.trim().trim_start_matches("pub ") == decl) {
                undeclared.push(path.strip_prefix(ROOT).unwrap().display().to_string());
            }
        }
    }
    const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let mut undeclared = Vec::new();
    walk(std::path::Path::new(ROOT), &mut undeclared);
    undeclared.sort();
    assert!(
        undeclared.is_empty(),
        "declare these test files as modules: {undeclared:?}"
    );
}
