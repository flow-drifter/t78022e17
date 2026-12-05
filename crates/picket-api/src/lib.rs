//! Serde types for every Picket interface (api.md): the edge API, the WebSocket session,
//! `EdgeConfig`, log records, the bypass API, the helper socket protocol and the updater's files.
//!
//! JSON compatibility rule (README §2): types only ever gain fields, every field has a default
//! when missing, and unknown fields are ignored. Never add `deny_unknown_fields` here.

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

pub mod bypass;
pub mod duration;
pub mod edge_api;
pub mod edge_config;
pub mod edge_limits;
#[cfg(feature = "envelope")]
pub mod envelope;
pub mod helper;
pub mod histogram;
pub mod host;
pub mod ids;
pub mod logs;
pub mod names;
#[cfg(feature = "roots")]
pub mod roots;
pub mod session;
pub mod time;
pub mod update;

pub use duration::DurationStr;
pub use edge_config::EdgeConfig;
pub use histogram::Histogram;

/// The release version of every Picket binary built from this workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(all(target_os = "linux", feature = "package-ci"))]
#[path = "../../../build-support/e2_package_version.rs"]
mod e2_package_version;

/// The version reported by an installed binary.
pub fn release_version() -> &'static str {
    #[cfg(all(target_os = "linux", feature = "package-ci"))]
    if let Some(version) = e2_package_version::stamped_version(update::is_release_version) {
        return version;
    }
    VERSION
}

/// The edge port's API major version, used in paths (`/v1/...`).
pub const API_VERSION: &str = "v1";

/// True when `ip` is unspecified (`0.0.0.0`, `::`, or IPv4-mapped `::ffff:0.0.0.0`).
///
/// Canonicalises IPv4-mapped IPv6 addresses first so `::ffff:0.0.0.0` is never mistaken for a
/// specific address (see `clippy.toml` `disallowed-methods`).
pub fn is_unspecified(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn is_unspecified_covers_ipv4_mapped_wildcard() {
        assert!(is_unspecified("0.0.0.0".parse::<IpAddr>().unwrap()));
        assert!(is_unspecified("::".parse::<IpAddr>().unwrap()));
        assert!(is_unspecified("::ffff:0.0.0.0".parse::<IpAddr>().unwrap()));
        assert!(!is_unspecified("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_unspecified("::1".parse::<IpAddr>().unwrap()));
        assert!(!is_unspecified("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()));
    }
}
