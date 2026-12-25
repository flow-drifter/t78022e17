//! picket-edge's ordinary integration tests as one binary: one link and one compile of the shared
//! test harnesses (`support`, `dnsh`, `bundlekit`, `helperkit`). Custom-allocator tests (`alloc`,
//! `fw_alloc`, `lookup_memory`, `peak`, `udp_listener`), `watchdog` (which lowers process-wide
//! `RLIMIT_NOFILE`), and `activation` (invoked directly by activation-gates CI) stay standalone
//! binaries in `Cargo.toml`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod bundlekit;
mod dnsh;
mod helperkit;
mod support;

mod bypass;
mod dns;
mod edge;
mod firewall;
mod starts;
mod unifi;
mod unifi_dns;
mod update;

/// Every top-level `.rs` file under `tests/` is either declared here or listed as a standalone
/// `[[test]]` binary in `Cargo.toml` so a new test file cannot silently be skipped.
#[test]
fn every_test_file_is_declared() {
    const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    const STANDALONE: &[&str] = &[
        "main",
        "activation",
        "alloc",
        "fw_alloc",
        "lookup_memory",
        "peak",
        "udp_listener",
        "watchdog",
    ];
    let main_src = std::fs::read_to_string(std::path::Path::new(ROOT).join("main.rs")).unwrap();
    let mut undeclared = Vec::new();
    for entry in std::fs::read_dir(ROOT).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() || path.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        if STANDALONE.contains(&stem.as_str()) {
            continue;
        }
        let decl = format!("mod {stem};");
        if !main_src
            .lines()
            .any(|l| l.trim().trim_start_matches("pub ") == decl)
        {
            undeclared.push(stem);
        }
    }
    undeclared.sort();
    assert!(
        undeclared.is_empty(),
        "declare these test files in tests/main.rs or Cargo.toml: {undeclared:?}"
    );
}
