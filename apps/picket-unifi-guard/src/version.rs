//! The version this binary reports, for `--version` and `guard_version` in its health report.

#[cfg(all(target_os = "linux", feature = "package-ci"))]
#[path = "../../../build-support/e2_package_version.rs"]
mod e2_package_version;

/// Cargo's version, or, in a package-CI build, the release version stamped into the binary's
/// `.picket_version` section (the CI package pair's next version).
pub fn release_version() -> &'static str {
    #[cfg(all(target_os = "linux", feature = "package-ci"))]
    if let Some(version) = e2_package_version::stamped_version(is_release_version) {
        return version;
    }
    env!("CARGO_PKG_VERSION")
}

/// True when `v` is `X.Y.Z` in decimal digits.
#[cfg(any(test, all(target_os = "linux", feature = "package-ci")))]
fn is_release_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_versions_are_three_decimal_parts() {
        assert!(is_release_version("0.1.0"));
        assert!(is_release_version("10.20.30"));
        for bad in ["", "0.1", "0.1.0.0", "0.1.x", "0..1", "v0.1.0", "0.1.0-rc1"] {
            assert!(!is_release_version(bad), "{bad}");
        }
        assert_eq!(release_version(), env!("CARGO_PKG_VERSION"));
    }
}
