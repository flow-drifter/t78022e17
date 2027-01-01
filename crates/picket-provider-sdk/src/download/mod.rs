//! Download modules: the trait and the types of its signatures, the check
//! context [`Ctx`], the HTTP request and response types its client sends and returns
//! ([`http`]), and the helpers the built-in modules share: archive readers ([`archive`]),
//! conditional requests ([`http`]), dates a source reports ([`dates`]) and the globs of a
//! provider's `files` ([`glob`]). A provider's own secrets and maintenance tasks are in [`store`].

pub mod archive;
mod changed;
pub mod ctx;
pub mod dates;
pub mod describe;
pub mod glob;
pub mod http;
pub mod sqs;
pub mod store;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::http::{Header, LITERAL_HEADERS};
pub use crate::secrets::is_secret_ref;
pub use crate::{parse_config, sanitize_for_message, schema_of};
pub use ctx::{
    BlobFile, CooldownGate, Ctx, LogEnd, MAX_SOURCE_BYTES, NewFiles, Scratch, SourceFile, StageWriter,
    StagedFile, SyncStageWriter, WaitSlot,
};
pub use describe::{ConfigDescription, ModuleDescription};
pub use http::{HttpClient, HttpError, OnRedirect, Req, Resp};
pub use sqs::{SqsAttribute, SqsAttributeValue, SqsBodyError, SqsDelivery, SqsMessage};

pub use crate::{HISTORY_CHANGES, HISTORY_DAYS};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FeedFormat {
    #[default]
    Adblock,
    Hosts,
    Plain,
    Suricata,
    MispWarninglist,
}

impl FeedFormat {
    pub const ALL: [FeedFormat; 5] = [
        FeedFormat::Adblock,
        FeedFormat::Hosts,
        FeedFormat::Plain,
        FeedFormat::Suricata,
        FeedFormat::MispWarninglist,
    ];

    /// The format's name in the API (`misp-warninglist`).
    pub fn as_str(self) -> &'static str {
        match self {
            FeedFormat::Adblock => "adblock",
            FeedFormat::Hosts => "hosts",
            FeedFormat::Plain => "plain",
            FeedFormat::MispWarninglist => "misp-warninglist",
            FeedFormat::Suricata => "suricata",
        }
    }
}

/// The module's own notion of one file's version, as its previous run left it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LastRun {
    /// chrono's default serde form, as `feed_state.last_json` has always held it (README §2).
    #[serde(with = "crate::time::autosi")]
    pub updated_at: Timestamp,
    pub version: String,
    #[serde(default)]
    pub state: Value,
}

/// One file a check asks about: an enabled feed's `file` and its last run (`None` on the
/// file's first check).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    /// Only some of the files: the host adds them to the listing it has.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adds: bool,
}

impl Listing {
    /// This listing after `stored`, the one the host has.
    pub fn after(mut self, stored: Option<Self>) -> Self {
        if !self.adds {
            return self;
        }
        let mut all = stored.unwrap_or_default();
        let known: std::collections::HashSet<&String> = all.files.iter().collect();
        self.files.retain(|f| !known.contains(f));
        all.files.append(&mut self.files);
        all.whole = false;
        all
    }
}

/// What one check of a provider found. A module sets what it has and leaves the rest to
/// `..Default::default()`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ProviderCheck {
    /// The provider's own state, e.g. `github`'s listed head.
    pub state: Value,
    /// One result per file asked about, then those of new files the host takes
    /// ([`Ctx::new_files`]).
    pub files: Vec<(String, Result<CheckOutcome, CheckError>)>,
    /// The files the provider offers, when this check listed them.
    pub listing: Option<Listing>,
    /// The source is one file now: the host forgets an earlier listing of several, unless this check
    /// brings a new one. Leave it off when the check could not tell.
    pub forget_listing: bool,
    /// The state to go on with once somebody edits the provider's `files` or `exclude`, when it isn't
    /// [`Self::state`]: without the wait before a listing that couldn't finish is tried again, say. The
    /// host then checks at once. Only a module that lists files has such a wait.
    #[serde(default, with = "maybe_null")]
    pub state_after_edit: Option<Value>,
}

/// When a change happened (feed-scheduling.md §3). Stored as `feed_changes` columns, never as
/// JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeTime {
    /// A known time: a git commit time, `Last-Modified`, a date line in the list header.
    Exact(#[serde(with = "crate::time::autosi")] Timestamp),
    /// Somewhere in `(lo, hi]`: the previous successful check and this one.
    Interval {
        #[serde(with = "crate::time::autosi")]
        lo: Timestamp,
        #[serde(with = "crate::time::autosi")]
        hi: Timestamp,
    },
}

/// How a check found something out. (By this name serde doesn't try to borrow it.)
pub type MethodName = &'static str;

/// What a check found for one file.
#[derive(Debug, Serialize, Deserialize)]
pub enum CheckOutcome {
    Unchanged {
        /// New file state to keep (a moved `github` head with the same blob).
        #[serde(default, with = "maybe_null")]
        state: Option<Value>,
        /// Change times seen without a new file.
        observed: Vec<ChangeTime>,
        bytes: u64,
        #[serde(deserialize_with = "method_name")]
        method: MethodName,
    },
    Changed {
        #[serde(with = "crate::time::autosi")]
        updated_at: Timestamp,
        version: String,
        state: Value,
        change_times: Vec<ChangeTime>,
        #[serde(with = "ctx::handed_over")]
        file: StagedFile,
        bytes: u64,
        #[serde(deserialize_with = "method_name")]
        method: MethodName,
    },
}

impl CheckOutcome {
    /// A file with nothing new: no state to keep and no change times seen. `bytes` is what finding out
    /// cost, and `method` how it was done: the host counts a [full download](is_full_download) by it. A
    /// file whose state moved on is a [`Self::Unchanged`] that holds the new one.
    pub fn unchanged(bytes: u64, method: &'static str) -> Self {
        Self::Unchanged {
            state: None,
            observed: vec![],
            bytes,
            method,
        }
    }

    /// A file downloaded whole. The host compares it with the one it has, so a module needn't: one
    /// with the same content is recorded as unchanged. `version` defaults to the content's hash.
    pub fn downloaded(
        file: StagedFile,
        version: Option<String>,
        updated_at: Timestamp,
        state: Value,
    ) -> Self {
        Self::Changed {
            updated_at,
            version: version.unwrap_or_else(|| file.blake3().to_owned()),
            state,
            change_times: vec![],
            bytes: file.size(),
            file,
            method: "full",
        }
    }
}

/// A state, if there is one, in a list of its own: a state can be `null` too, which isn't the same.
pub(crate) mod maybe_null {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;

    pub(crate) fn serialize<S: Serializer>(state: &Option<Value>, s: S) -> Result<S::Ok, S::Error> {
        state.as_ref().map(|state| [state]).serialize(s)
    }
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
        Ok(Option::<[Value; 1]>::deserialize(d)?.map(|[state]| state))
    }
}

/// A method's name from another process. A module has a few, which stay here for good; past a limit that
/// no module reaches, any other is "other". Those that a host judges by are always known.
fn method_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<MethodName, D::Error> {
    static NAMES: std::sync::LazyLock<std::sync::Mutex<Vec<MethodName>>> =
        std::sync::LazyLock::new(|| vec!["full", "probe", "download", "range"].into());
    let name = String::deserialize(d)?;
    let mut names = NAMES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(known) = names.iter().find(|n| **n == name) {
        return Ok(known);
    }
    if names.len() >= 256 || name.len() > 64 {
        return Ok("other");
    }
    let name: &'static str = name.leak();
    names.push(name);
    Ok(name)
}

/// The largest value of the `feeds.max_download_mib` setting.
pub const MAX_DOWNLOAD_MIB: u32 = 4096;

/// A file over the download limit, given in bytes ([`Ctx::max_download`]). Its text names the
/// setting to raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverDownloadLimit(pub u64);

impl std::fmt::Display for OverDownloadLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mib = self.0 >> 20;
        write!(f, "the list is over the {mib} MiB download limit; ")?;
        if mib < u64::from(MAX_DOWNLOAD_MIB) {
            f.write_str("raise feeds.max_download_mib")
        } else {
            f.write_str("feeds.max_download_mib is already at its maximum")
        }
    }
}

impl std::error::Error for OverDownloadLimit {}

impl OverDownloadLimit {
    /// The limit error in `e`'s chain, also inside an I/O error ([`SyncStageWriter::write`]),
    /// which doesn't give what it wraps as its source.
    fn in_chain(e: &anyhow::Error) -> Option<Self> {
        e.chain().find_map(|c| {
            c.downcast_ref::<Self>().copied().or_else(|| {
                let inner = c.downcast_ref::<std::io::Error>()?.get_ref()?;
                inner.downcast_ref::<Self>().copied()
            })
        })
    }
}

/// Why a check (of the provider, or of one file) failed.
#[derive(Debug, thiserror::Error, Serialize, Deserialize)]
pub enum CheckError {
    /// The server refused the request under its rate limit or asked for a cooldown (`github`'s
    /// rate-limit replies; `http`'s `429`/`503` with a valid `Retry-After`): no check in the
    /// provider's pause scope ([`DownloadModule::pause_scope`]) starts until `until`. The text
    /// carries `until` in the storage form (api.md §5), as a feed's own rate-limit error does.
    #[error("rate limited until {}", crate::time::format_micros(.until))]
    RateLimited {
        #[serde(with = "crate::time::autosi")]
        until: Timestamp,
    },
    /// The provider no longer has this file.
    #[error("the provider no longer has this file")]
    Missing,
    /// For a host: [`CheckOutcome::Unchanged`] of a file that it has no download of. As with `Missing`,
    /// the check itself went well.
    #[error("nothing downloaded yet: the provider has no change of this file now")]
    NothingDownloaded,
    /// Sender has no kernel route or allowed proxy path to reach this destination.
    #[error("{0}")]
    RouteUnavailable(String),
    /// The file is over the download limit: it fails again until the limit is raised or the file
    /// shrinks.
    #[error(transparent)]
    OverDownloadLimit(OverDownloadLimit),
    #[error("{0:#}")]
    Failed(#[serde(with = "crate::error_text")] anyhow::Error),
}

impl From<anyhow::Error> for CheckError {
    fn from(e: anyhow::Error) -> Self {
        match OverDownloadLimit::in_chain(&e) {
            Some(over) => Self::OverDownloadLimit(over),
            None => Self::Failed(e),
        }
    }
}

impl From<crate::http::HttpError> for CheckError {
    fn from(e: crate::http::HttpError) -> Self {
        http::HttpError::from(e).into()
    }
}

impl From<http::HttpError> for CheckError {
    fn from(e: http::HttpError) -> Self {
        match e {
            http::HttpError::Http(crate::http::HttpError::RouteUnavailable(reason)) => {
                Self::RouteUnavailable(reason)
            }
            http::HttpError::OverDownloadLimit(over) => Self::OverDownloadLimit(over),
            other => Self::Failed(anyhow::Error::new(other)),
        }
    }
}

/// A config as it is stored, with what the UI should say about the conversion.
#[derive(Clone, Debug, PartialEq)]
pub struct Normalized {
    pub config: Value,
    /// Shown after the save.
    pub notice: Option<String>,
}

/// A download module.
///
/// The methods that aren't `async` only look at the module and at the configuration they are given:
/// no network, files, clock or waiting. The host may ask them once and keep the answers
/// ([`ModuleDescription`], [`ConfigDescription`]).
#[async_trait::async_trait]
pub trait DownloadModule: Send + Sync {
    fn id(&self) -> &str;
    /// Its name for people. Without one the console shows the id.
    fn display_name(&self) -> Option<&str> {
        None
    }
    /// Schema of a feed provider's `config`.
    fn config_schema(&self) -> schemars::Schema;
    /// The URL prefix all files of a provider with this config are under, so the UI can warn
    /// about two providers covering the same files.
    fn location(&self, cfg: &Value) -> String;
    /// Whether `check()` reads SQS message payloads via [`Ctx::sqs`] / [`Ctx::sqs_messages`].
    ///
    /// False by default: hosts only track the trigger nudge and discard SQS message bodies after
    /// matching `sqs.match` conditions. Override to `true` when the module inspects SQS payloads
    /// (body, `MessageGroupId`, or `MessageAttributes`) to decide which files to redownload.
    fn receives_sqs_messages(&self) -> bool {
        false
    }

    /// Whether `check()` can list a provider's files, so `files` can hold globs.
    fn lists_files(&self) -> bool {
        false
    }
    /// Whether this provider configuration can discover files at check time.
    fn can_list(&self, _cfg: &Value) -> bool {
        self.lists_files()
    }
    /// The reserved single-file identity, when applicable to this configuration.
    fn fixed_file_for(&self, _cfg: &Value) -> Option<String> {
        self.fixed_file().map(str::to_owned)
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
    /// Runs the provider's maintenance task `task`, one a check or an earlier task scheduled
    /// through [`Ctx::store`] (renewing an access token before the next check, say). The context
    /// and config are a check's: the provider's HTTP client, proxy and trust store, its config
    /// with secrets resolved, and the store. A task runs between checks and changes neither the
    /// feeds' history nor when checks run; it may run while a check of the provider does, so
    /// write secrets with [`store::Expect::Version`].
    ///
    /// `Ok`: a one-time task is done, a repeating one runs again `every` after this run started.
    /// `Err`: the task runs again after [`store::retry_delay`]. Either way a schedule the task gave
    /// itself while it ran is kept. The error is logged with secret values redacted.
    async fn maintain(&self, _ctx: &Ctx, _cfg: &Value, task: &str) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("this module has no maintenance task {task:?}"))
    }

    // Core's additions (default methods):

    /// Checks a config at save time (secret references in place) and returns the form to store.
    /// The message names the field at fault; it never quotes a secret value (there is none yet).
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String>;
    /// Checks a feed's `file` (or a `files` entry's `match`) in the module's terms. `pattern`:
    /// a `files` entry, which may be a glob for a module that lists files.
    fn check_file(&self, _cfg: &Value, file: &str, _pattern: bool) -> Result<(), String> {
        if file.chars().any(char::is_control) || file.len() > glob::MAX_LITERAL {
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
    /// The one file every provider of this module has, when it has exactly one with a fixed
    /// name (`http`'s `response`, `alphamountain_threat_1000`'s `community-threat-1000`): the
    /// feed reading it takes the provider's id, and by default its name (feeds.md §1).
    fn fixed_file(&self) -> Option<&str> {
        None
    }
    /// The `files` entries a provider with an empty `files` selects: `(match, feed template)`.
    fn default_files(&self) -> Vec<(String, Value)> {
        vec![]
    }
    /// The formats a feed of this module may read its file as (providers.md §3): any by
    /// default; `alphamountain_threat_1000` writes a `plain` file. Validation refuses others.
    fn formats(&self) -> &[FeedFormat] {
        &FeedFormat::ALL
    }
    /// The feed settings a file of this module takes when it is added without any (Add as
    /// feed, a new provider's `files` entry): the module's default file's template. Core
    /// detects a `format` it leaves out from the file.
    fn default_feed(&self) -> Value {
        self.default_files()
            .into_iter()
            .next()
            .map(|(_, t)| t)
            .unwrap_or_else(|| serde_json::json!({}))
    }
    /// Whether the provider's state stays when its settings, proxy or trust store are edited and its
    /// [`Self::epoch_key`] doesn't change. The check after such an edit must be a full one, so only a module
    /// whose state saves no request and no download may say so: no validators, and nothing it has read or
    /// listed. The states of the files go in any case.
    ///
    /// Core asks only its built-in modules. A plugin's state always goes.
    fn keeps_state_after_edit(&self) -> bool {
        false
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
    ///
    /// A check whose file downloads slowly ([`Ctx::stage`], [`Ctx::download`]) gives its place to
    /// another one meanwhile, and waits for a place again before it goes on: more checks can be under way
    /// then, but no more of them do anything else. If memory or the server doesn't allow that, see
    /// [`Self::keeps_slot_while_downloading`].
    fn max_concurrent(&self) -> usize {
        2
    }
    /// Whether a check with a slow download still counts towards [`Self::max_concurrent`]. Checks of
    /// other modules can take its place either way.
    fn keeps_slot_while_downloading(&self) -> bool {
        false
    }
}

/// True when a check `method` transferred the whole file (feeds.md §5: `! Expires:` spaces full
/// downloads). Modules label full downloads `full`, `probe` (an `http` first check) or
/// `download`; a `Changed` outcome is always one.
pub fn is_full_download(method: &str) -> bool {
    matches!(method, "full" | "probe" | "download")
}

/// Parses a config whose secrets are resolved (in a check).
pub fn config_of<T: serde::de::DeserializeOwned>(cfg: &Value) -> Result<T, CheckError> {
    serde_json::from_value(cfg.clone())
        .map_err(|e| CheckError::Failed(anyhow::anyhow!("invalid config: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_error_names_the_setting_unless_it_is_at_its_maximum() {
        assert_eq!(
            OverDownloadLimit(256 << 20).to_string(),
            "the list is over the 256 MiB download limit; raise feeds.max_download_mib"
        );
        assert_eq!(
            OverDownloadLimit(u64::from(MAX_DOWNLOAD_MIB) << 20).to_string(),
            "the list is over the 4096 MiB download limit; feeds.max_download_mib is already at its maximum"
        );
    }
}
