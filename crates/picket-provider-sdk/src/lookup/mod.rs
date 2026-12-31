//! Lookup modules (providers.md §4): the trait and its types, exactly as providers.md §4 writes
//! them, and what a module gets for one lookup provider ([`LookupCtx`]).

pub mod ctx;
mod describe;
pub mod name;

use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::Category;
pub use ctx::{
    Connections, DnsClientError, DnsServer, DnsServerClient, HttpClient, HttpError, HttpRequest,
    HttpResponse, LookupCtx, NoDnsClient, NoHttpClient,
};
pub use describe::{ConfigDescription, ModuleDescription};
pub use name::{check_name, judged_name};

/// An [`Answer::detail`] stays under this many bytes serialised; the `LookupClient` drops one
/// that doesn't (providers.md §4 "Detail": "under 512 bytes serialised").
pub const DETAIL_MAX: usize = 512;

/// Whether a detail of `serialised_len` bytes is small enough: under [`DETAIL_MAX`].
pub fn detail_fits(serialised_len: usize) -> bool {
    serialised_len < DETAIL_MAX
}

/// A provider's opt-in request limits. Core uses queued names immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchSettings {
    /// Maximum distinct names in one request. The host caps this at 64.
    #[schemars(range(min = 2, max = 64))]
    pub max_size: u8,
    /// Edge collection window from the first miss. Zero disables waiting.
    #[schemars(range(max = 10))]
    pub max_wait_ms: u8,
}

/// A lookup module answers whether a name is bad.
///
/// One module backs any number of lookup providers. The registry builds a `Module` when a
/// provider first needs it and shares it among the providers of that module while any holds it,
/// then drops it (#44): state in `self` is shared and lives only that long. `cfg` is the calling
/// lookup provider's `config` with secrets resolved, so `self` keeps no per-provider state
/// (per-provider state lives in [`LookupCtx::state`]).
#[async_trait::async_trait]
pub trait LookupModule: Send + Sync {
    fn id(&self) -> &str;
    /// Its name for people. Without one the console shows the id.
    fn display_name(&self) -> Option<&str> {
        None
    }
    fn config_schema(&self) -> schemars::Schema;
    /// Checks a `config` before it is saved, and again as core starts. Its secrets are replaced by
    /// placeholders, so their values can't be checked here. The administrator sees the error. The
    /// registry calls it on an instance made for the check.
    fn validate(&self, cfg: &serde_json::Value) -> Result<(), String>;
    /// One lookup. The caller enforces the deadline, caching, single-flight, rate limits, pauses
    /// and breaker.
    async fn lookup(
        &self,
        ctx: &LookupCtx,
        cfg: &serde_json::Value,
        name: &str,
    ) -> Result<Answer, LookupError>;
    /// Opt in for a configuration, with placeholders for its secrets. Called when the provider settings
    /// are loaded.
    fn batch_settings(&self, _cfg: &serde_json::Value) -> Option<BatchSettings> {
        None
    }
    /// One request for distinct canonical names. Return answers keyed by the exact input names.
    /// Omitted names fail independently. A request error applies to every name.
    /// Implement this when advertising batching. Singletons still use `lookup`.
    async fn lookup_batch(
        &self,
        _ctx: &LookupCtx,
        _cfg: &serde_json::Value,
        _names: &[&str],
    ) -> Result<std::collections::BTreeMap<String, Answer>, LookupError> {
        Err(LookupError::Other(anyhow::anyhow!("batch lookup unsupported")))
    }
    /// Optional: a name whose verdict is known, which core checks on a schedule to catch a
    /// provider that answers but no longer filters. `cfg` has placeholders for its secrets.
    fn self_test(&self, _cfg: &serde_json::Value) -> Option<SelfTest> {
        None
    }
    /// Optional: ready-made configs the UI offers when adding a lookup provider.
    fn presets(&self) -> Vec<Preset> {
        vec![]
    }
}

/// What a provider answered: the verdict, and what it said beyond it (under [`DETAIL_MAX`] bytes
/// serialised; `http_json` returns `None`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub verdict: Verdict,
    pub detail: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Verdict {
    Block { score: Option<f32>, reason: String },
    Clean,
    Unknown,
}

/// A self-test: `cron` is UTC and parsed with `croner`. Unknown keys are refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelfTest {
    pub name: String,
    pub expect: Expect,
    pub cron: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Block,
    Clean,
}

/// Turns a preset's parameters into a full `config` and, optionally, a category.
pub type PresetBuild = fn(&serde_json::Value) -> anyhow::Result<(serde_json::Value, Option<Category>)>;

/// A ready-made config the UI offers when adding a lookup provider (providers.md §4 "Presets").
#[derive(Clone, Debug)]
pub struct Preset {
    pub id: &'static str,
    pub title: &'static str,
    /// What the service is and what the preset sets up, in a sentence or two for an admin.
    pub description: &'static str,
    pub params_schema: schemars::Schema,
    pub build: PresetBuild,
}

/// Why a lookup produced no verdict.
#[derive(Debug, thiserror::Error, Serialize, Deserialize)]
pub enum LookupError {
    /// The provider refused the call under its own rate limit or quota (e.g. HTTP 429). Not a
    /// failure.
    #[error("rejected by the provider{}", fmt_retry_after(.retry_after))]
    Rejected { retry_after: Option<Duration> },
    /// The provider refused access (e.g. HTTP 403 or unmatched DNS REFUSED). Repeated refusals
    /// pause requests and probe for recovery without counting as a per-domain verdict.
    #[error("refused by the provider: {message}{}", fmt_retry_after(.retry_after))]
    Refused {
        retry_after: Option<Duration>,
        message: String,
    },
    /// Credentials were rejected or missing (e.g. HTTP 401). Distinct from throttling and
    /// transport failures; preserves cached verdicts until credentials are fixed.
    #[error("invalid credentials: {0:#}")]
    InvalidCredentials(#[serde(with = "crate::error_text")] anyhow::Error),
    /// This sender confirmed no route exists to the destination or proxy next hop. Skipped
    /// without counting as a provider failure or tripping backoff. A host says it too of a plugin that
    /// can't be asked now: no call was made either.
    #[error("route unavailable: {0}")]
    RouteUnavailable(String),
    /// A timeout, a transport error, a malformed answer or HTTP 5xx. Counts against the
    /// provider's health (the breaker).
    #[error("{0:#}")]
    Failed(#[serde(with = "crate::error_text")] anyhow::Error),
    /// Any other error (e.g. an unexpected HTTP status). Handled like `Failed`, but not counted
    /// against health.
    #[error("{0:#}")]
    Other(#[serde(with = "crate::error_text")] anyhow::Error),
}

fn fmt_retry_after(d: &Option<Duration>) -> String {
    match d {
        Some(d) => format!(" (retry after {} s)", d.as_secs()),
        None => String::new(),
    }
}
