//! Compile-time contract for download providers. The host supplies the check context,
//! transport, scheduler admission and catalogue; providers return staged files and listings.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

pub mod client;
pub mod ctx;
pub mod dates;
pub mod github;
pub mod glob;
pub mod http;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use ctx::{Ctx, StageWriter, StagedFile};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FeedFormat {
    #[default]
    Adblock,
    Hosts,
    Plain,
    MispWarninglist,
}

impl FeedFormat {
    pub const ALL: [FeedFormat; 4] = [
        FeedFormat::Adblock,
        FeedFormat::Hosts,
        FeedFormat::Plain,
        FeedFormat::MispWarninglist,
    ];

    /// The format's name in the API (`misp-warninglist`).
    pub fn as_str(self) -> &'static str {
        match self {
            FeedFormat::Adblock => "adblock",
            FeedFormat::Hosts => "hosts",
            FeedFormat::Plain => "plain",
            FeedFormat::MispWarninglist => "misp-warninglist",
        }
    }
}

/// Header names whose value may be written in clear in a provider's header map; any other
/// header takes only `${secret:…}` references. Matched without case, as written (no trimming).
pub const LITERAL_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "cache-control",
    "content-type",
    "pragma",
    "user-agent",
];

/// The module's own notion of one file's version, as its previous run left it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LastRun {
    /// chrono's default serde form, as `feed_state.last_json` has always held it (README §2).
    #[serde(with = "picket_api::time::autosi")]
    pub updated_at: Timestamp,
    pub version: String,
    #[serde(default)]
    pub state: Value,
}

/// One file a check asks about: an enabled feed's `file` and its last run (`None` on the
/// file's first check).
#[derive(Clone, Debug, PartialEq)]
pub struct FileCheck {
    pub file: String,
    pub last: Option<LastRun>,
}

/// The files a provider offers, when a check listed them. `whole: false` when the module
/// limited a costly walk to what the `select` patterns reach; such a listing still holds every
/// file `files` can select.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub files: Vec<String>,
    pub whole: bool,
}

/// What one check of a provider found (providers.md §2).
#[derive(Debug)]
pub struct ProviderCheck {
    /// The provider's own state, e.g. `github`'s listed head.
    pub state: Value,
    /// One result per file asked about.
    pub files: Vec<(String, Result<CheckOutcome, CheckError>)>,
    /// The files the provider offers, when this check listed them.
    pub listing: Option<Listing>,
}

/// When a change happened (feed-scheduling.md §3). Stored as `feed_changes` columns, never as
/// JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeTime {
    /// A known time: a git commit time, `Last-Modified`, a date line in the list header.
    Exact(Timestamp),
    /// Somewhere in `(lo, hi]`: the previous successful check and this one.
    Interval { lo: Timestamp, hi: Timestamp },
}

/// What a check found for one file.
#[derive(Debug)]
pub enum CheckOutcome {
    Unchanged {
        /// New file state to keep (a moved `github` head with the same blob).
        state: Option<Value>,
        /// Change times seen without a new file.
        observed: Vec<ChangeTime>,
        /// Full downloaded file when a transfer fetched identical bytes, so core can repair a
        /// missing or corrupted retained blob without starting a redundant ingest run.
        file: Option<StagedFile>,
        bytes: u64,
        method: &'static str,
    },
    Changed {
        updated_at: Timestamp,
        version: String,
        state: Value,
        change_times: Vec<ChangeTime>,
        file: StagedFile,
        bytes: u64,
        method: &'static str,
    },
}

/// Why a check (of the provider, or of one file) failed.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The server refused the request under its rate limit or asked for a cooldown (`github`'s
    /// rate-limit replies; `http`'s `429`/`503` with a valid `Retry-After`): no check in the
    /// provider's pause scope ([`DownloadModule::pause_scope`]) starts until `until`. The text
    /// carries `until` in the storage form (api.md §5), as a feed's own rate-limit error does.
    #[error("rate limited until {}", picket_api::time::format_micros(.until))]
    RateLimited { until: Timestamp },
    /// The provider no longer has this file.
    #[error("the provider no longer has this file")]
    Missing,
    #[error("{0:#}")]
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for CheckError {
    fn from(e: anyhow::Error) -> Self {
        Self::Failed(e)
    }
}

impl From<client::HttpError> for CheckError {
    fn from(e: client::HttpError) -> Self {
        Self::Failed(anyhow::Error::new(e))
    }
}

/// A config as it is stored, with what the UI should say about the conversion.
#[derive(Clone, Debug, PartialEq)]
pub struct Normalized {
    pub config: Value,
    /// Shown after the save.
    pub notice: Option<String>,
}

/// A download module (providers.md §2).
#[async_trait::async_trait]
pub trait DownloadModule: Send + Sync {
    fn id(&self) -> &'static str;
    /// Schema of a feed provider's `config`.
    fn config_schema(&self) -> schemars::Schema;
    /// The URL prefix all files of a provider with this config are under, so the UI can warn
    /// about two providers covering the same files.
    fn location(&self, cfg: &Value) -> String;
    /// Whether `check()` can list a provider's files, so `files` can hold globs.
    fn lists_files(&self) -> bool {
        false
    }
    /// Whether this provider configuration can discover files at check time.
    fn can_list(&self, _cfg: &Value) -> bool {
        self.lists_files()
    }
    /// Whether to retain the Files tab catalogue after this check, including when no new
    /// listing was returned. Keep it when the representation could not be confirmed. A module returning to
    /// a single representation can offer its one file for selection and clear an
    /// earlier multi-file listing in the same successful check.
    fn retain_listing(&self, _provider_state: &Value) -> bool {
        true
    }
    /// The reserved single-file identity, when applicable to this configuration.
    fn fixed_file_for(&self, _cfg: &Value) -> Option<&'static str> {
        self.fixed_file()
    }
    fn default_files_for(&self, _cfg: &Value) -> Vec<(String, Value)> {
        self.default_files()
    }

    /// Called when the provider is due, with its state from its previous check (None on its
    /// first), one entry per enabled feed, and the `match` patterns of the provider's `files`
    /// (a hint for limiting a listing).
    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError>;
    /// Optional: past change times of one file, for the scheduler's warm start
    /// (feed-scheduling.md §6).
    async fn history(&self, _ctx: &Ctx, _cfg: &Value, _file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        Ok(vec![])
    }

    // Core's additions (default methods):

    /// Checks a config at save time (secret references in place) and returns the form to store.
    /// The message names the field at fault; it never quotes a secret value (there is none yet).
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String>;
    /// Checks a feed's `file` (or a `files` entry's `match`) in the module's terms. `pattern`:
    /// a `files` entry, which may be a glob for a module that lists files.
    fn check_file(&self, _cfg: &Value, file: &str, _pattern: bool) -> Result<(), String> {
        if file.chars().any(char::is_control) || file.len() > 1024 {
            Err("a file is at most 1024 bytes, without control characters".into())
        } else {
            Ok(())
        }
    }
    /// What a config points at: an edit that changes it points the provider's feeds at other
    /// files and starts new model epochs (feeds.md §3, feed-scheduling.md §4).
    fn epoch_key(&self, cfg: &Value) -> String {
        self.location(cfg)
    }
    /// A `files` or `exclude` edit while the provider keeps a whole listing (feeds.md §3: the
    /// edit applies at once): the provider's state with any wait before listing again removed,
    /// when that listing may be out of date (a newer listing that couldn't finish waits for its
    /// retry); `None` when nothing waits. Only a module that lists files has such a wait.
    fn state_for_selection_edit(&self, _state: &Value) -> Option<Value> {
        None
    }
    /// The one file every provider of this module has, when it has exactly one with a fixed
    /// name (`http`'s `response`, `alphamountain_threat_1000`'s `community-threat-1000`): the
    /// feed reading it takes the provider's id, and by default its name (feeds.md §1).
    fn fixed_file(&self) -> Option<&'static str> {
        None
    }
    /// The `files` entries a provider with an empty `files` selects: `(match, feed template)`.
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![]
    }
    /// The formats a feed of this module may read its file as (providers.md §3): any by
    /// default; `alphamountain_threat_1000` writes a `plain` file. Validation refuses others.
    fn formats(&self) -> &'static [FeedFormat] {
        &FeedFormat::ALL
    }
    /// The feed settings a file of this module takes when it is added without any (Add as
    /// feed, a new provider's `files` entry): the module's default file's template, else
    /// `adblock` (#194).
    fn default_feed(&self) -> Value {
        self.default_files()
            .into_iter()
            .next()
            .map(|(_, t)| t)
            .unwrap_or_else(|| serde_json::json!({"format": "adblock"}))
    }
    /// The pause scope of a provider with this config (providers.md §2): the endpoint whose
    /// quota a `RateLimited` reply speaks for. After one, no check of any provider in the same
    /// scope starts until it ends, and providers in other scopes are untouched. By default the
    /// module (GitHub's API quota covers every `github` provider); `http` keys it by the URL's
    /// origin, so a cooling-down list server never pauses a list on another host.
    fn pause_scope(&self, _cfg: &Value) -> String {
        self.id().to_string()
    }
    /// The most checks through this module that run at once (its share of the feed checks'
    /// part of the light lane, core.md §3): two, so two modules can fill the feed checks' share
    /// (four slots in core) and none holds it alone.
    fn max_concurrent(&self) -> usize {
        2
    }
}

/// True when a check `method` transferred the whole file (feeds.md §5: `! Expires:` spaces full
/// downloads). Modules label full downloads `full`, `probe` (an `http` first check) or
/// `download`; a `Changed` outcome is always one.
pub fn is_full_download(method: &str) -> bool {
    matches!(method, "full" | "probe" | "download")
}

/// The download modules by id.
#[derive(Clone)]
pub struct Registry {
    modules: BTreeMap<&'static str, Arc<dyn DownloadModule>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.modules.keys()).finish()
    }
}

impl Registry {
    pub fn empty() -> Self {
        Self {
            modules: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, module: Arc<dyn DownloadModule>) -> Result<(), String> {
        let id = module.id();
        picket_lookup::registry::check_module_id(id)?;
        if self.modules.contains_key(id) {
            return Err(format!("duplicate download module {id:?}"));
        }
        self.modules.insert(id, module);
        Ok(())
    }

    pub fn normalize(&self, id: &str, cfg: &Value) -> Result<Normalized, String> {
        self.get(id)
            .ok_or_else(|| {
                format!(
                    "{id:?} is not a download module ({})",
                    self.ids().collect::<Vec<_>>().join(", ")
                )
            })?
            .normalize_config(cfg)
    }

    pub fn pause_scope(&self, id: &str, cfg: &Value) -> String {
        self.get(id).map_or_else(|| id.to_owned(), |m| m.pause_scope(cfg))
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn DownloadModule>> {
        self.modules.get(id).cloned()
    }

    /// Module ids, sorted.
    pub fn ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.modules.keys().copied()
    }
}

/// Parses a stored config into a module's `Config`, with `${secret:name}` references replaced
/// by placeholders first (save-time checks never see secret values). The error names the field.
pub fn parse_config<T: serde::de::DeserializeOwned>(cfg: &Value) -> Result<T, String> {
    let cfg = picket_lookup::secrets::with_placeholders(cfg).map_err(|e| e.to_string())?;
    serde_json::from_value(cfg).map_err(|e| format!("invalid config: {e}"))
}

/// Parses a config whose secrets are resolved (in a check).
pub fn config_of<T: serde::de::DeserializeOwned>(cfg: &Value) -> Result<T, CheckError> {
    serde_json::from_value(cfg.clone())
        .map_err(|e| CheckError::Failed(anyhow::anyhow!("invalid config: {e}")))
}

/// The JSON Schema of a module `Config` (the UI's form, providers.md §1).
pub fn schema_of<T: schemars::JsonSchema>() -> schemars::Schema {
    schemars::schema_for!(T)
}

/// True when `v` is exactly one `${secret:name}` reference (a field that takes only secrets).
pub use picket_lookup::secrets::is_secret_ref;

/// Escapes control characters for logs and messages (core.md §12: control characters are shown
/// escaped), and caps the length.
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

#[cfg(test)]
mod tests {
    use super::*;

    struct Named(&'static str);

    #[async_trait::async_trait]
    impl DownloadModule for Named {
        fn id(&self) -> &'static str {
            self.0
        }
        fn config_schema(&self) -> schemars::Schema {
            schemars::json_schema!({"type": "object"})
        }
        fn location(&self, _cfg: &Value) -> String {
            String::new()
        }
        async fn check(
            &self,
            _ctx: &Ctx,
            _cfg: &Value,
            _state: Option<&Value>,
            _feeds: &[FileCheck],
            _select: &[String],
        ) -> Result<ProviderCheck, CheckError> {
            Err(CheckError::Missing)
        }
        fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
            Ok(Normalized {
                config: cfg.clone(),
                notice: None,
            })
        }
    }

    /// A linked module's id goes into lane keys, pause scopes and API paths.
    #[test]
    fn registration_checks_the_module_id() {
        let mut r = Registry::empty();
        for bad in ["", "Example", "third-party", "a/b", "feed:x"] {
            assert!(r.register(Arc::new(Named(bad))).is_err(), "{bad:?}");
        }
        assert!(r.register(Arc::new(Named("third_party_2"))).is_ok());
        assert!(r.register(Arc::new(Named("third_party_2"))).is_err());
        assert_eq!(r.ids().collect::<Vec<_>>(), ["third_party_2"]);
    }
}
