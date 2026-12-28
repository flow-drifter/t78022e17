//! Shared protocol types and utilities between `picket-edge-helper` and `picket-api` (which
//! re-exports them for `picket-edge` and `picket-core`), keeping the privileged firewall helper
//! free of the full API dependency graph while maintaining one source of truth.

#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::disallowed_methods,
        reason = "test code may cast freely; non-test code denies lossy casts"
    )
)]

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub mod diag_relay;
pub mod helper;
pub mod names;

// Firewall enforcement mode on a protected interface (plain comment so schemars keeps the
// OpenAPI schema for FwMode unchanged).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum FwMode {
    // Lets through what a lookup or an allow opened, above UniFi's own `Block All`, which refuses
    // the rest. Without the helper's rules that block refuses everything.
    Enforce,
    #[default]
    Monitor,
    Off,
}

/// Maximum interfaces the firewall helper accepts, and so the bound on an edge's network policies
/// and on the networks it redirects (`unifi_nat`).
pub const FIREWALL_INTERFACES: usize = 64;

/// Most networks behind one redirected tunnel.
pub const TUNNEL_NETS: usize = 64;

/// The release version of every Picket binary built from this workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// True when `v` matches `^[0-9]+\.[0-9]+\.[0-9]+$`.
pub fn is_release_version(v: &str) -> bool {
    let mut parts = 0usize;
    for p in v.split('.') {
        parts += 1;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 3
}

#[cfg(all(target_os = "linux", feature = "package-ci"))]
#[path = "../../../build-support/e2_package_version.rs"]
mod e2_package_version;

/// The version reported by an installed binary.
pub fn release_version() -> &'static str {
    #[cfg(all(target_os = "linux", feature = "package-ci"))]
    if let Some(version) = e2_package_version::stamped_version(is_release_version) {
        return version;
    }
    VERSION
}

/// Formats a wall-clock time as RFC 3339 UTC in whole seconds with a `Z` suffix (for example
/// `last_repair`), matching `picket_api::time::format_secs`. Times before 1970 clamp to the epoch.
pub fn format_rfc3339_secs(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, day) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (H. Hinnant's algorithm,
/// for non-negative day counts).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// Where tests put directories that hold Unix sockets: the temporary directory, unless it is
/// too deep for a socket path (107 bytes on Linux) under a fresh temporary directory, with a
/// runtime subdirectory and a temporary bind name; then `/tmp`. Only sockets go there; other
/// test files stay in the temporary directory.
#[cfg(any(test, feature = "testkit"))]
#[doc(hidden)]
pub fn socket_test_base() -> std::path::PathBuf {
    let base = std::env::temp_dir();
    if base.as_os_str().len() <= 50 {
        base
    } else {
        std::path::PathBuf::from("/tmp")
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn rfc3339_secs_matches_utc_calendar() {
        assert_eq!(format_rfc3339_secs(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let pre_epoch = UNIX_EPOCH - Duration::from_secs(60);
        assert_eq!(format_rfc3339_secs(pre_epoch), "1970-01-01T00:00:00Z");
        let t = UNIX_EPOCH + Duration::new(1_763_034_121, 999_999_999);
        assert_eq!(format_rfc3339_secs(t), "2025-11-13T11:42:01Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(format_rfc3339_secs(leap), "2000-02-29T00:00:00Z");
        let end_2099 = UNIX_EPOCH + Duration::from_secs(4_102_444_799);
        assert_eq!(format_rfc3339_secs(end_2099), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn release_version_syntax() {
        assert!(is_release_version("1.4.0"));
        assert!(!is_release_version("1.4"));
        assert!(!is_release_version("1.4.0-rc1"));
        assert!(!is_release_version("../1.2.3"));
    }
}
