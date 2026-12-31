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

pub mod answers;
pub mod bypass;
pub mod diag;
pub use picket_helper_api::diag_relay;
pub mod duration;
pub mod edge_api;
pub mod edge_config;
pub mod edge_limits;
#[cfg(feature = "envelope")]
pub mod envelope;
pub mod files;
pub use picket_helper_api::helper;
pub use picket_helper_api::names as name_reader;
pub mod histogram;
pub mod host;
pub mod ids;
#[cfg(feature = "log-format")]
pub mod log_format;
pub mod logs;
pub mod names;
pub mod reason;
#[cfg(feature = "roots")]
pub mod roots;
pub mod sensor;
pub mod session;
#[cfg(feature = "stop")]
pub mod stop;
pub mod time;
pub mod unifi;
pub mod unifi_nat;
pub mod update;

pub use duration::DurationStr;
pub use edge_config::EdgeConfig;
pub use histogram::Histogram;

pub use picket_helper_api::{VERSION, release_version};

#[cfg(feature = "testkit")]
#[doc(hidden)]
pub use picket_helper_api::socket_test_base;

pub use picket_provider_sdk::upstream::is_unspecified;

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
