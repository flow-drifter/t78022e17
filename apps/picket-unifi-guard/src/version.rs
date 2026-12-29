//! The version this binary reports, for `--version` and `guard_version` in its health report.

#[cfg(all(target_os = "linux", feature = "package-ci"))]
#[path = "../../../build-support/e2_package_version.rs"]
mod e2_package_version;

/// Cargo's version, or, in a package-CI build, the release version stamped into the binary's
/// `.picket_version` section (the CI package pair's next version).
pub fn release_version() -> &'static str {
    #[cfg(all(target_os = "linux", feature = "package-ci"))]
    if let Some(version) = e2_package_version::stamped_version(picket_version::is_release_version) {
        return version;
    }
    env!("CARGO_PKG_VERSION")
}
