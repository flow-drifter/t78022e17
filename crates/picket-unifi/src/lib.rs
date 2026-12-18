//! The UniFi Network controller's API, as Picket's programs use it.
//!
//! - [`client`]: one bounded HTTPS connection with the API key, and how the controller is trusted.
//! - [`api`]: the endpoints' paths, and the fields Picket reads of their replies.
//! - [`icons`]: which icon a client or a UniFi device shows.
//! - [`ledger`]: managed resource state ledger and alert-only orphan detection.
//! - `testkit` (feature): one fake controller for every program's tests.
//!
//! It depends on no other `picket-*` crate: picket-unifi-guard, which runs beside the edge and
//! apart from it, links it too.
#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::let_underscore_must_use,
        reason = "test code"
    )
)]

pub mod api;
pub mod client;
pub mod icons;
pub mod ledger;
#[cfg(feature = "testkit")]
pub mod testkit;

pub use client::{ApiKey, Client, Reply, Timeouts, Trust};

/// Error codes ([`Error::code`]); any other status is `http_<status>`.
pub mod code {
    pub const UNREACHABLE: &str = "unreachable";
    pub const TIMEOUT: &str = "timeout";
    /// A write went out and no reply came: the controller may have made it.
    pub const NO_REPLY: &str = "no_reply";
    pub const TLS_UNTRUSTED: &str = "tls_untrusted";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const FORBIDDEN: &str = "forbidden";
    pub const NOT_FOUND: &str = "not_found";
    /// The endpoint answered something this release can't read.
    pub const INCOMPATIBLE: &str = "incompatible";
    /// A reply over its bound, or a list shorter than it says.
    pub const TRUNCATED: &str = "truncated";
    /// The API key isn't usable.
    pub const NO_SECRET: &str = "no_secret";
    pub const INVALID: &str = "invalid";
}

/// Why a request failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// One of [`code`]'s, or `http_<status>`.
    pub code: String,
    /// Short text, never the API key.
    pub detail: String,
}

impl Error {
    pub fn new(code: impl Into<String>, detail: impl std::fmt::Display) -> Self {
        Self {
            code: code.into(),
            detail: text(&detail.to_string(), 512),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.detail, self.code)
    }
}

impl std::error::Error for Error {}

/// `s` without control characters, at most `max` bytes.
fn text(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}
