//! The contract between Picket and its download and lookup modules (providers.md §1, §2, §4),
//! and a testkit to test a module alone. A module crate depends on this crate and on no other
//! Picket crate (`deny.toml` enforces it for the built-in modules under `providers/`).
//!
//! - [`download`]: [`download::DownloadModule`], its check context [`download::Ctx`] (HTTP
//!   client, staging, cooldowns, light-lane waits) and the helpers modules share: streaming
//!   archive readers ([`download::archive`]), conditional requests, date lines, `files` globs.
//! - [`lookup`]: [`lookup::LookupModule`] and [`lookup::LookupCtx`] (HTTP client, DNS server
//!   client, per-provider state, clock).
//! - Shared: [`mod@http`] (requests, response heads and why a request failed), [`secrets`] (`${secret:name}` references), [`Clock`], [`Category`], module ids,
//!   [`cron`] schedules, [`json_match`] (JSONPath conditions), [`time`] (Picket's timestamp
//!   forms), [`upstream`] (DNS server addressing) and [`mod@user_agent`] (the `User-Agent` hosts send
//!   to outside servers).
//! - `testkit` (feature `testkit`): a scripted HTTPS server and its client, a manual clock, a
//!   temporary staging directory and mock lookup clients.
//!
//! The host gives a module everything through these types: its proxies and the values of its
//! secrets never reach the module (README.md).
#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::disallowed_methods,
        reason = "test code may cast freely and use convenience path/clock checks"
    )
)]

pub mod time;
pub mod upstream;

/// How far back a download module's `history()` looks: the last [`HISTORY_CHANGES`] change
/// times within [`HISTORY_DAYS`] days (feed-scheduling.md §6). Without the `modules` feature too,
/// for picket-schedule.
pub const HISTORY_DAYS: i64 = 60;
/// See [`HISTORY_DAYS`].
pub const HISTORY_CHANGES: usize = 20;

#[cfg(feature = "lookup")]
pub mod cron;
#[cfg(feature = "download")]
pub mod download;
#[cfg(feature = "lookup")]
pub mod http;
#[cfg(feature = "lookup")]
pub mod json_match;
#[cfg(feature = "lookup")]
pub mod lookup;
#[cfg(feature = "plugin")]
pub mod plugin;
#[cfg(feature = "lookup")]
pub mod secrets;
#[cfg(feature = "testkit")]
pub mod testkit;
#[cfg(feature = "lookup")]
pub mod user_agent;
#[cfg(feature = "lookup")]
pub use user_agent::user_agent;

#[cfg(feature = "lookup")]
pub use common::*;

/// An error as its whole text: what a host records of it.
#[cfg(feature = "lookup")]
mod error_text {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(e: &anyhow::Error, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{e:#}"))
    }
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<anyhow::Error, D::Error> {
        Ok(anyhow::Error::msg(String::deserialize(d)?))
    }
}

#[cfg(feature = "lookup")]
mod common {
    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};

    use crate::time::Timestamp;

    /// A module id goes into lane keys, pause scopes and API paths, so it is 1 to 64 characters
    /// of `a-z`, `0-9` and `_`. The host refuses to register a module with another id.
    pub fn check_module_id(id: &str) -> Result<(), String> {
        if (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            Ok(())
        } else {
            Err(format!(
                "module id {id:?} must be 1 to 64 characters of a-z, 0-9 and _"
            ))
        }
    }

    /// A module's name for people: 1 to 128 characters without control characters, and no space around it.
    pub fn check_module_name(name: &str) -> Result<(), String> {
        let fits = !name.is_empty() && name.trim() == name && name.chars().count() <= 128;
        if fits && !name.chars().any(char::is_control) {
            Ok(())
        } else {
            Err(
                "the module's name must be 1 to 128 characters without control characters or space around it"
                    .into(),
            )
        }
    }

    /// A provider's category, as for feeds (feeds.md §1); default for lookup providers:
    /// `security` (providers.md §4). Same values and JSON as core's feed category.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
    #[serde(rename_all = "lowercase")]
    pub enum Category {
        /// Threats.
        #[default]
        Security,
        /// Ads and tracking.
        Privacy,
        /// Both, or not known.
        Mixed,
    }

    impl Category {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Security => "security",
                Self::Privacy => "privacy",
                Self::Mixed => "mixed",
            }
        }
    }

    /// Wall-clock time. Durations use tokio's monotonic clock; the wall clock stamps answers,
    /// checks expiry and reads `Retry-After` dates.
    pub trait Clock: Send + Sync {
        fn now(&self) -> Timestamp;

        /// Whether this clock can stamp a provider's answer (README §2 Clocks): false while the
        /// wall clock isn't synchronised. Clocks that don't know (the system clock) count as
        /// synchronised.
        fn synced(&self) -> bool {
            true
        }
    }

    /// The system clock.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct SystemClock;

    impl Clock for SystemClock {
        fn now(&self) -> Timestamp {
            Timestamp::now()
        }
    }

    /// `scheme://host[:port]/path` of `u`: without its user info, query and fragment, which may
    /// carry a resolved secret (README §2 Secrets). For `Debug` output and logs; a secret in the
    /// host or path is left to [`crate::secrets::redact_resolved`].
    pub fn url_for_logs(u: &url::Url) -> String {
        let mut s = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
        if let Some(p) = u.port() {
            s.push(':');
            s.push_str(&p.to_string());
        }
        s.push_str(u.path());
        s
    }

    /// The names of `h`, without values (which may carry a secret).
    pub fn header_names(h: &http::HeaderMap) -> Vec<&str> {
        h.keys().map(http::HeaderName::as_str).collect()
    }

    /// Escapes control characters for logs and messages (core.md §12: control characters are
    /// shown escaped), and caps the length.
    pub fn sanitize_for_message(s: &str, max: usize) -> String {
        let mut out = String::new();
        for c in s.chars() {
            if out.len() >= max {
                out.push('…');
                break;
            }
            if c.is_control() {
                out.extend(c.escape_default());
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Parses a stored config into a module's `Config`, with `${secret:name}` references replaced
    /// by placeholders first (save-time checks never see secret values). The error names the
    /// field.
    pub fn parse_config<T: serde::de::DeserializeOwned>(cfg: &serde_json::Value) -> Result<T, String> {
        let cfg = crate::secrets::with_placeholders(cfg).map_err(|e| e.to_string())?;
        serde_json::from_value(cfg).map_err(|e| format!("invalid config: {e}"))
    }

    /// The JSON Schema of a module `Config` (the UI's form, providers.md §1).
    pub fn schema_of<T: schemars::JsonSchema>() -> schemars::Schema {
        schemars::schema_for!(T)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn module_ids() {
            for bad in [
                "",
                "Upper",
                "with-dash",
                "dot.ted",
                "sp ace",
                "ü",
                "feed:x",
                "a/b",
            ] {
                assert!(check_module_id(bad).is_err(), "{bad:?}");
            }
            assert!(check_module_id(&"a".repeat(65)).is_err());
            assert!(check_module_id(&"a".repeat(64)).is_ok());
            assert!(check_module_id("third_party_2").is_ok());
        }

        #[test]
        fn module_names() {
            for bad in ["", " ", "GitHub ", "two\nlines", &"ü".repeat(129)] {
                assert!(check_module_name(bad).is_err(), "{bad:?}");
            }
            for good in ["GitHub", "Überblick 24", &"ü".repeat(128)] {
                check_module_name(good).unwrap();
            }
        }
    }
}
