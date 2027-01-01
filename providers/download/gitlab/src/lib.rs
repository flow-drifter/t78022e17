//! `gitlab`: the files of one GitLab project, on gitlab.com or a server of one's own, followed on a
//! branch (the default branch unless `branch` is set).
//!
//! - **Config:** `{base_url, project, branch?, folder?, token?}`. `base_url` is the server's address,
//!   with a path where GitLab runs under one. `project` is the whole path, subgroups included. `token`
//!   is written as `${secret:name}` and goes to the server's host only, never across a redirect.
//!   **File:** a path in `folder` (or in the repository without one); `files` holds globs.
//!   **Location:** the folder's page. **Lists files:** yes, those in `folder`.
//! - **Check:** over git alone ([`picket_git::check`]), which counts towards no limit of GitLab's API. It takes git's
//!   partial clone (`filter blob:none`) and a file by its blob id, as GitLab has allowed by default since version 13.
//!   Symlinks and submodules aren't files here, and an LFS pointer is read as it is, as in `github`.
//! - **The API** is asked for one thing: the number of the account that a preset's project belongs to ([`Known`]).
//! - `version` = the blob id; `updated_at` = the newest commit touching the path.
//! - **Rate limits:** a `429` pauses the providers on the server ([`origin_scope`]) until `Retry-After`
//!   or `RateLimit-Reset`.
//! - `history()`: the change times of one path (the warm start), without root commits: those are rewritten
//!   histories. A mirror that is one commit has none.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use picket_git::check::{Host, Repository};
use picket_git::{Known, MAX_PATH, Remote, check_branch, check_path, not_there};
use picket_provider_sdk::download::http::{Req, Resp, check_url, cooldown_of, origin_scope, url_key};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck, config_of, dates,
    glob, is_secret_ref, parse_config, schema_of,
};
use picket_provider_sdk::secrets::with_placeholders;
use picket_provider_sdk::time;

/// The largest answer of the projects API read.
const MAX_ANSWER: usize = 4 << 20;
/// The longest project path.
const MAX_PROJECT: usize = 1024;

const DEFAULT_BASE: &str = "https://gitlab.com";

fn default_base() -> String {
    DEFAULT_BASE.into()
}

/// A `gitlab` feed provider's settings.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The GitLab server's `https://` address.
    #[serde(default = "default_base")]
    pub base_url: String,
    /// The project's path with its groups, such as `group/project`.
    pub project: String,
    /// The branch to follow; left out: the project's default branch. Tags are never followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The folder whose files the provider has; `files` are paths in it. Left out: the whole repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// A GitLab access token with the scopes `read_api` and `read_repository`, as `${secret:name}`;
    /// sent to this server only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Core's, for a preset's project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub known: Option<Known>,
}

#[derive(Default)]
pub struct Module;

fn failed(msg: impl std::fmt::Display) -> CheckError {
    CheckError::Failed(anyhow::anyhow!("{msg}"))
}

/// The server's address without a slash at the end.
fn check_base(raw: &str) -> Result<String, String> {
    let u = check_url(raw)?;
    if u.query().is_some() || u.fragment().is_some() {
        return Err("base_url is the GitLab server's address, without a query or #fragment".into());
    }
    Ok(url_key(&u).trim_end_matches('/').to_owned())
}

/// A project's path: at least a namespace and a name.
fn check_project(p: &str) -> Result<(), String> {
    let part = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    if p.ends_with(".git") {
        return Err("project is the project's path, without .git".into());
    }
    if p.len() <= MAX_PROJECT && p.contains('/') && p.split('/').all(part) {
        Ok(())
    } else {
        Err("project is the project's path with its groups, such as group/project".into())
    }
}

fn checked(c: &Config) -> Result<(), String> {
    check_base(&c.base_url)?;
    check_project(&c.project)?;
    if let Some(b) = &c.branch {
        check_branch(b)?;
    }
    if let Some(f) = &c.folder {
        check_path(f).map_err(|_| format!("{f:?} isn't a folder in the repository"))?;
    }
    Ok(())
}

/// `file` as a path in the repository.
fn in_repository(folder: Option<&str>, file: &str) -> String {
    folder.map_or_else(|| file.to_owned(), |f| format!("{f}/{file}"))
}

/// When a rate-limited answer lets requests go on: `429` with `Retry-After`, `RateLimit-Reset` (seconds
/// since 1970) or neither, or a `503` with `Retry-After`.
pub fn rate_limit_until(resp: &Resp, now: Timestamp) -> Option<Timestamp> {
    if resp.status.as_u16() != 429 {
        return cooldown_of(resp, now);
    }
    let until = resp
        .header("retry-after")
        .and_then(|v| dates::retry_after(v, now))
        .or_else(|| {
            let reset = resp.header("ratelimit-reset")?.trim().parse::<i64>().ok()?;
            Timestamp::from_second(reset).ok()
        })
        .unwrap_or(now + jiff::SignedDuration::from_secs(60));
    let max = time::saturating_add(now, dates::MAX_COOLDOWN);
    Some(until.clamp(now + jiff::SignedDuration::from_secs(1), max))
}

/// A project, as far as its account goes.
#[derive(Deserialize)]
struct Project {
    namespace: Namespace,
}

#[derive(Deserialize)]
struct Namespace {
    id: u64,
}

/// A provider's project.
struct Lab {
    /// `<base>/api/v4/projects/<project>`.
    api: Url,
    token: Option<String>,
    repository: Repository,
}

impl Lab {
    fn new(c: Config) -> Result<Self, CheckError> {
        checked(&c).map_err(failed)?;
        let base = check_base(&c.base_url).map_err(failed)?;
        let mut api = Url::parse(&base).map_err(|_| failed("bad base_url"))?;
        api.path_segments_mut()
            .map_err(|()| failed("bad base_url"))?
            .pop_if_empty()
            .extend(["api", "v4", "projects", &c.project]);
        let on = if base == DEFAULT_BASE {
            String::new()
        } else {
            format!(" on {}", api.host_str().unwrap_or_default())
        };
        let token = c.token.filter(|t| !t.is_empty());
        let remote = Remote {
            url: Url::parse(&format!("{base}/{}.git", c.project)).map_err(|_| failed("bad project URL"))?,
            server: "GitLab",
            what: format!("GitLab project {}{on}", c.project),
            login: token.clone().map(|t| ("oauth2", t)),
            refused: "is invalid, expired or without the scope read_repository",
        };
        let repository = Repository {
            remote,
            branch: c.branch,
            folder: c.folder,
            known: c.known,
            cooldown: rate_limit_until,
        };
        Ok(Self {
            api,
            token,
            repository,
        })
    }
}

#[async_trait::async_trait]
impl Host for Lab {
    fn repository(&self) -> &Repository {
        &self.repository
    }

    async fn account(&self, ctx: &Ctx) -> Result<u64, CheckError> {
        let what = &self.repository.remote.what;
        let mut req = Req::get(self.api.clone());
        if let Some(t) = &self.token {
            req = req.credential("authorization", &format!("Bearer {t}"))?;
        }
        let resp = ctx.send_with(req, rate_limit_until).await?;
        let status = resp.status.as_u16();
        match status {
            200 => {}
            404 => {
                return Err(not_there(format!(
                    "{what} not found: it doesn't exist, was moved or is private"
                )));
            }
            401 | 403 if self.token.is_some() => {
                return Err(failed(format!(
                    "{what}: GitLab refused the token for its API (HTTP {status}); it needs the scopes read_api and read_repository"
                )));
            }
            _ => {
                return Err(failed(format!(
                    "{what}: whose it is can't be read, as the GitLab API answered HTTP {status}"
                )));
            }
        }
        let body = ctx.bytes_limited(resp, MAX_ANSWER).await?;
        let project: Project = serde_json::from_slice(&body)
            .map_err(|_| failed(format!("{what}: the projects API doesn't say whose it is")))?;
        Ok(project.namespace.id)
    }
}

/// The project's or folder's page.
fn location_of(base: &str, project: &str, folder: Option<&str>) -> String {
    let base = check_base(base).unwrap_or_else(|_| base.to_owned());
    let project = project.to_ascii_lowercase();
    match folder {
        Some(f) => format!("{base}/{project}/-/tree/HEAD/{f}/"),
        None => format!("{base}/{project}/"),
    }
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &str {
        "gitlab"
    }

    fn display_name(&self) -> Option<&str> {
        Some("GitLab")
    }

    fn config_schema(&self) -> schemars::Schema {
        schema_of::<Config>()
    }

    fn location(&self, cfg: &Value) -> String {
        let get = |k: &str| cfg.get(k).and_then(Value::as_str);
        location_of(
            get("base_url").unwrap_or(DEFAULT_BASE),
            get("project").unwrap_or_default(),
            get("folder").filter(|f| !f.is_empty()),
        )
    }

    fn lists_files(&self) -> bool {
        true
    }

    fn epoch_key(&self, cfg: &Value) -> String {
        // Another branch is another set of files, and the default branch is its own key: `:` is in no
        // branch name.
        match cfg.get("branch").and_then(Value::as_str) {
            Some(b) => format!("{}#branch:{b}", self.location(cfg)),
            None => format!("{}#default", self.location(cfg)),
        }
    }

    fn check_file(&self, cfg: &Value, file: &str, pattern: bool) -> Result<(), String> {
        if pattern && glob::is_glob(file) {
            return glob::check(file);
        }
        check_path(file)?;
        let folder = cfg.get("folder").and_then(Value::as_str);
        if in_repository(folder, file).len() > MAX_PATH {
            return Err(format!(
                "{file:?} is longer than {MAX_PATH} bytes with its folder"
            ));
        }
        Ok(())
    }

    fn pause_scope(&self, cfg: &Value) -> String {
        origin_scope(
            cfg.get("base_url")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_BASE),
        )
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let mut c: Config = parse_config(cfg)?;
        Known::refuse(cfg)?;
        c.base_url = check_base(&c.base_url)?;
        c.project = c.project.trim_matches('/').to_owned();
        // An empty folder is the whole repository, also where a preset names one.
        c.folder = c
            .folder
            .map(|f| f.trim_matches('/').to_owned())
            .filter(|f| !f.is_empty());
        checked(&c)?;
        if c.token.is_some()
            && !cfg
                .get("token")
                .and_then(Value::as_str)
                .is_some_and(is_secret_ref)
        {
            return Err("token takes a ${secret:name} reference".into());
        }
        let mut config = cfg.clone();
        for (k, v) in [
            ("base_url", Value::from(c.base_url)),
            ("project", c.project.into()),
            ("folder", c.folder.into()),
        ] {
            if let Some(given) = config.get_mut(k) {
                // Where it holds a reference, `v` has a placeholder in its place.
                let is_whole = with_placeholders(given).is_ok_and(|same| same == *given);
                *given = match given.as_str().filter(|_| !is_whole) {
                    Some(given) => given.trim_matches('/').into(),
                    None => v,
                };
            }
        }
        Ok(Normalized { config, notice: None })
    }

    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let lab = Lab::new(config_of(cfg)?)?;
        picket_git::check::check(ctx, &lab, state, feeds, select).await
    }

    async fn history(&self, ctx: &Ctx, cfg: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        let lab = Lab::new(config_of(cfg)?)?;
        picket_git::check::history(ctx, &lab, file).await
    }
}

#[cfg(test)]
mod tests;
