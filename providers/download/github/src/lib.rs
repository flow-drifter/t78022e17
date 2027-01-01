//! `github` (providers.md §3): the files of one GitHub repository, followed on a branch (the
//! default branch unless `branch` is set).
//!
//! - **Config:** `{owner, repo, branch?, token?}`. `token` is a read-only GitHub token
//!   (`${secret:name}`), sent with the git, REST and raw requests to GitHub's hosts only (never
//!   across a redirect). **File:** a path in the repository; `files` holds globs.
//!   **Location:** `https://github.com/<o>/<r>/`. **Lists files:** yes.
//! - **Check:** over git alone ([`picket_git::check`]), which counts towards no limit of GitHub's API: that one allows 60
//!   requests an hour for an address without a token.
//! - **The account of a preset's repository** ([`Known`]): the address of its picture at github.com has its number,
//!   and the repository's page there leads elsewhere if it belongs to another one. Neither is an API request. The API is
//!   asked only if these two don't say that it is the account expected.
//! - `version` = the blob SHA; `updated_at` = the newest commit time touching the path; file
//!   `state` = `{head, blob}`; provider `state` = `{listed_head, walk_failed, missing}`.
//! - **Rate limits:** after an HTTP 429, or a 403 with a rate-limit header, git isn't asked before `Retry-After` or
//!   `x-ratelimit-reset` ([`Module`] remembers it, for requests with and without a token). It pauses no check in Core, as
//!   the lists can be read without git meanwhile.
//! - **When git fails** for half an hour, but the repository may still be there: the lists that the provider has are read from
//!   `raw.githubusercontent.com` by the branch's name, without exact times and without new files. Not those of a preset,
//!   as nothing says whose they are then. That server keeps a file for five minutes, so it can't bring back one that is
//!   older than the last good check.
//! - `history()`: the change times of one path, for the warm start.
//! - **Adding a feed by URL** ([`parse_url`]): `raw.githubusercontent.com/<o>/<r>/<branch>/<path>`,
//!   `cdn.jsdelivr.net/gh/<o>/<r>@latest/<path>` (the default branch; jsDelivr caches for up to
//!   12 h) and a file's page on github.com. Tags are never followed; `<o>.github.io` is `http`.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

use picket_git::check::{Host, Repository};
pub use picket_git::{
    FileState, MAX_PATH, MissingAt, ProviderState, WALK_RETRY, WalkFailed, check_branch, check_path,
    git_blob_sha1, pktline,
};
use picket_git::{Known, NotThere, OtherAccount, Remote, not_there};

use jiff::{SignedDuration, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use picket_provider_sdk::download::http::{HttpClient, OnRedirect, Req, Resp};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck,
    config_of, dates, glob, is_secret_ref, parse_config, schema_of,
};
use picket_provider_sdk::time;

/// The largest answer of the repos API read.
const MAX_REPOSITORY: usize = 1 << 20;
/// How long git may fail before the lists are read without it.
const SPARE_AFTER: SignedDuration = SignedDuration::from_mins(30);

const GIT_HOST: &str = "https://github.com";
const API_HOST: &str = "https://api.github.com";
const RAW_HOST: &str = "https://raw.githubusercontent.com";

/// A `github` feed provider's settings.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The repository's owner (user or organisation).
    pub owner: String,
    /// The repository.
    pub repo: String,
    /// The branch to follow; left out: the repository's default branch. Tags are never followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// A read-only GitHub token, as `${secret:name}`; sent to GitHub only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Core's, for a preset's repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub known: Option<Known>,
}

fn check_name(what: &str, s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(format!("{what} isn't a GitHub {what} name"))
    }
}

/// A file named by a URL ([`parse_url`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlFile {
    pub owner: String,
    pub repo: String,
    /// `None`: the default branch (a jsDelivr `@latest` URL).
    pub branch: Option<String>,
    pub path: String,
    /// What the UI says about the mapping (jsDelivr's cache).
    pub notice: Option<String>,
}

/// The branch and path at the end of a raw or blob URL: `<branch>/<path>` or
/// `refs/heads/<branch>/<path>`.
fn branch_and_path(rest: &[String]) -> Option<(String, String)> {
    let (branch, path) = match rest {
        [refs, heads, branch, path @ ..] if refs == "refs" && heads == "heads" => (branch, path),
        [branch, path @ ..] => (branch, path),
        [] => return None,
    };
    (!path.is_empty()).then(|| (branch.clone(), path.join("/")))
}

/// Maps a URL to a repository file (adding a feed by URL, providers.md §3).
pub fn parse_url(url: &str) -> Result<UrlFile, String> {
    let u = Url::parse(url).map_err(|_| "the URL isn't a URL".to_string())?;
    if u.scheme() != "https" {
        return Err("the URL must be https://".into());
    }
    let segs: Vec<String> = u
        .path_segments()
        .map(|s| {
            s.map(|x| {
                percent_encoding::percent_decode_str(x)
                    .decode_utf8_lossy()
                    .into_owned()
            })
            .collect()
        })
        .unwrap_or_default();
    let fixed = |b: &str| b.len() == 40 && b.bytes().all(|c| c.is_ascii_hexdigit());
    let out = match u.host_str().map(str::to_ascii_lowercase).as_deref() {
        Some("raw.githubusercontent.com") => {
            let bad = || "a raw.githubusercontent.com URL is /<owner>/<repo>/<branch>/<path>".to_string();
            let [owner, repo, rest @ ..] = segs.as_slice() else {
                return Err(bad());
            };
            let (branch, path) = branch_and_path(rest).ok_or_else(bad)?;
            if fixed(&branch) {
                return Err("a raw URL at a fixed commit never changes; use the branch's URL".into());
            }
            UrlFile {
                owner: owner.clone(),
                repo: repo.clone(),
                branch: Some(branch),
                path,
                notice: None,
            }
        }
        Some("github.com" | "www.github.com") => {
            let bad = || "a github.com URL is /<owner>/<repo>/blob/<branch>/<path>".to_string();
            let [owner, repo, mode, rest @ ..] = segs.as_slice() else {
                return Err(bad());
            };
            if !(mode == "blob" || mode == "raw") {
                return Err(bad());
            }
            let (branch, path) = branch_and_path(rest).ok_or_else(bad)?;
            if fixed(&branch) {
                return Err("a URL at a fixed commit never changes; use the branch's URL".into());
            }
            UrlFile {
                owner: owner.clone(),
                repo: repo.clone(),
                branch: Some(branch),
                path,
                notice: None,
            }
        }
        Some("cdn.jsdelivr.net") => {
            let bad = || "a jsDelivr URL is /gh/<owner>/<repo>@latest/<path>".to_string();
            let [gh, owner, repo_ver, path @ ..] = segs.as_slice() else {
                return Err(bad());
            };
            if gh != "gh" || path.is_empty() {
                return Err(bad());
            }
            let repo = match repo_ver.split_once('@') {
                None => repo_ver.clone(),
                Some((r, "latest")) => r.to_string(),
                Some(_) => {
                    return Err(
                        "github follows branches, never tags or versions: use @latest, or the http module for a list published by tag"
                            .into(),
                    );
                }
            };
            UrlFile {
                owner: owner.clone(),
                repo,
                branch: None,
                path: path.join("/"),
                notice: Some(
                    "A jsDelivr @latest URL follows the default branch; jsDelivr caches files for up to 12 hours, GitHub doesn't, so the file is fetched from GitHub."
                        .into(),
                ),
            }
        }
        Some(h) if h.ends_with(".github.io") => {
            return Err("<owner>.github.io pages are served by the http module".into());
        }
        _ => {
            return Err(
                "the URL must be a raw.githubusercontent.com, github.com/…/blob/… or cdn.jsdelivr.net/gh URL"
                    .into(),
            );
        }
    };
    check_name("owner", &out.owner)?;
    check_name("repo", out.repo.trim_end_matches(".git"))?;
    if let Some(b) = &out.branch {
        check_branch(b)?;
    }
    check_path(&out.path)?;
    Ok(UrlFile {
        repo: out.repo.trim_end_matches(".git").to_string(),
        ..out
    })
}

fn checked(c: &Config) -> Result<(), String> {
    check_name("owner", &c.owner)?;
    check_name("repo", &c.repo)?;
    if let Some(b) = &c.branch {
        check_branch(b)?;
    }
    Ok(())
}

/// The location of a repository (providers.md §3): `https://github.com/<o>/<r>/`, lowercased
/// (GitHub names are case-insensitive).
pub fn location_of(owner: &str, repo: &str) -> String {
    format!(
        "https://github.com/{}/{}/",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    )
}

/// `RateLimited` for a GitHub rate-limit reply: 429, or 403 with a rate-limit header.
pub fn rate_limit_until(resp: &Resp, now: Timestamp) -> Option<Timestamp> {
    let status = resp.status.as_u16();
    let remaining_zero = resp.header("x-ratelimit-remaining").map(str::trim) == Some("0");
    let retry = resp.header("retry-after");
    if !(status == 429 || (status == 403 && (remaining_zero || retry.is_some()))) {
        return None;
    }
    let until = retry
        .and_then(|v| dates::retry_after(v, now))
        .or_else(|| {
            resp.header("x-ratelimit-reset")
                .and_then(|v| v.trim().parse::<i64>().ok())
                .and_then(|s| Timestamp::from_second(s).ok())
        })
        .unwrap_or(now + jiff::SignedDuration::from_secs(60));
    let max = time::saturating_add(now, dates::MAX_COOLDOWN);
    Some(until.clamp(now + jiff::SignedDuration::from_secs(1), max))
}

/// A repository, as far as its account goes.
#[derive(Deserialize)]
struct Answer {
    owner: Owner,
}

#[derive(Deserialize)]
struct Owner {
    id: u64,
}

/// The number in the address that github.com has for an account's picture.
fn account_of(picture: &str) -> Option<u64> {
    let url = Url::parse(picture).ok()?;
    let path = url.path().strip_prefix("/u/")?;
    (url.host_str() == Some("avatars.githubusercontent.com")).then(|| path.parse().ok())?
}

#[derive(Default)]
pub struct Module {
    /// Until when GitHub wants no git requests: without a token, and with one.
    held: [std::sync::Mutex<Option<Timestamp>>; 2],
}

fn token_of(c: &Config) -> Option<&str> {
    c.token.as_deref().filter(|t| !t.is_empty())
}

fn failed(msg: impl std::fmt::Display) -> CheckError {
    CheckError::Failed(anyhow::anyhow!("{msg}"))
}

/// Where git finds a repository, with the login a token needs.
fn remote(owner: &str, repo: &str, token: Option<&str>) -> Result<Remote, CheckError> {
    let url =
        Url::parse(&format!("{GIT_HOST}/{owner}/{repo}.git")).map_err(|_| failed("bad repository URL"))?;
    Ok(Remote {
        url,
        server: "GitHub",
        what: format!("GitHub repository {owner}/{repo}"),
        login: token.map(|t| ("x-access-token", t.to_owned())),
        refused: "is invalid or expired",
    })
}

/// The name of a repository's default branch (one `ls-refs` with `symrefs`): adding a feed by
/// URL maps a branch URL onto a provider that follows the default branch when they agree
/// (providers.md §3).
pub async fn default_branch(
    http: &dyn HttpClient,
    owner: &str,
    repo: &str,
    token: Option<&str>,
) -> Result<String, CheckError> {
    let remote = remote(owner, repo, token)?;
    let req = remote.request(None)?;
    let answer = remote
        .answer(async {
            let resp = http.send(req).await?;
            match rate_limit_until(&resp, Timestamp::now()) {
                Some(until) => Err(CheckError::RateLimited { until }),
                None => Ok(resp),
            }
        })
        .await?
        .bytes_limited(picket_git::MAX_LS_REFS)
        .await?;
    pktline::find_symref_branch(&answer, "HEAD")
        .map_err(|e| failed(format!("git ls-refs: {e}")))?
        .ok_or_else(|| failed("the repository's HEAD names no branch"))
}

/// A provider's repository at GitHub.
struct Hub<'a> {
    module: &'a Module,
    config: Config,
    repository: Repository,
}

impl<'a> Hub<'a> {
    fn new(module: &'a Module, config: Config) -> Result<Self, CheckError> {
        checked(&config).map_err(failed)?;
        let repository = Repository {
            remote: remote(&config.owner, &config.repo, token_of(&config))?,
            branch: config.branch.clone(),
            folder: None,
            known: config.known,
            // Core would pause every check of this module.
            cooldown: |_, _| None,
        };
        Ok(Self {
            module,
            config,
            repository,
        })
    }

    /// Until when GitHub wants no git requests with this login.
    fn hold(&self) -> std::sync::MutexGuard<'_, Option<Timestamp>> {
        let login = usize::from(token_of(&self.config).is_some());
        let held = self.module.held[login].lock();
        held.unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Where a page of github.com leads, without going there. `None`: nowhere, it is the page.
    async fn page(&self, ctx: &Ctx, path: &str) -> Result<Option<String>, CheckError> {
        let url = Url::parse(&format!("{GIT_HOST}/{path}")).map_err(failed)?;
        let req = Req::get(url).on_redirect(OnRedirect::Return);
        let resp = ctx.send_with(req, |_, _| None).await?;
        let (status, to) = (resp.status.as_u16(), resp.header("location").map(str::to_owned));
        resp.discard();
        match status {
            200 => Ok(None),
            300..=399 if to.is_some() => Ok(to),
            _ => Err(failed(format!("github.com answered HTTP {status}"))),
        }
    }

    /// Whether the account with the number has the owner's name, and the repository of that name is its own. A repository
    /// that it gave to somebody else, or that moved with a new name of its owner, leads there.
    async fn is_of(&self, ctx: &Ctx, account: u64) -> Result<bool, CheckError> {
        let Config { owner, repo, .. } = &self.config;
        let picture = self.page(ctx, &format!("{owner}.png")).await?;
        Ok(picture.as_deref().and_then(account_of) == Some(account)
            && self.page(ctx, &format!("{owner}/{repo}")).await?.is_none())
    }

    /// The lists of `feeds` as the branch's name gives them, or `None` if there is none. Those that git said are
    /// `missing` are.
    async fn by_branch(
        &self,
        ctx: &Ctx,
        feeds: &[FileCheck],
        missing: &[String],
    ) -> Option<Vec<(String, Result<CheckOutcome, CheckError>)>> {
        let mut files = Vec::new();
        for f in feeds {
            let read = if missing.contains(&f.file) {
                Err(CheckError::Missing)
            } else {
                self.file_by_branch(ctx, f).await
            };
            files.push((f.file.clone(), read));
        }
        files.iter().any(|(_, r)| r.is_ok()).then_some(files)
    }

    async fn file_by_branch(&self, ctx: &Ctx, f: &FileCheck) -> Result<CheckOutcome, CheckError> {
        let c = &self.config;
        let mut url = Url::parse(RAW_HOST).map_err(|_| failed("bad raw URL"))?;
        {
            let mut parts = url.path_segments_mut().map_err(|()| failed("bad raw URL"))?;
            parts.clear().extend([&c.owner, &c.repo]);
            match &c.branch {
                Some(b) => parts.extend(["refs", "heads"]).extend(b.split('/')),
                None => parts.push("HEAD"),
            };
            parts.extend(f.file.split('/'));
        }
        let mut req = Req::get(url);
        if let Some(token) = token_of(c) {
            req = req.credential("authorization", &format!("Bearer {token}"))?;
        }
        let resp = ctx.send_with(req, |_, _| None).await?;
        if resp.status != http::StatusCode::OK {
            let status = resp.status.as_u16();
            return Err(failed(format!(
                "raw.githubusercontent.com answered HTTP {status}"
            )));
        }
        let file = ctx.stage(resp).await?;
        let path = file.path().to_path_buf();
        let blob = tokio::task::spawn_blocking(move || git_blob_sha1(&path))
            .await
            .map_err(|e| failed(format!("hashing failed: {e}")))?
            .map_err(|e| failed(format!("cannot hash the download: {e}")))?;
        let bytes = file.size() + 4096;
        if f.last.as_ref().is_some_and(|l| l.version == blob) {
            return Ok(CheckOutcome::unchanged(bytes, BY_BRANCH));
        }
        // No commit is known, so that git looks at the file again once it works.
        let state = FileState {
            head: String::new(),
            blob: blob.clone(),
        };
        Ok(CheckOutcome::Changed {
            updated_at: ctx.now,
            version: blob,
            state: serde_json::to_value(state).unwrap_or(Value::Null),
            change_times: ctx
                .last_ok
                .map(|lo| ChangeTime::Interval { lo, hi: ctx.now })
                .into_iter()
                .collect(),
            file,
            bytes,
            method: BY_BRANCH,
        })
    }
}

/// The method of a list that was read without git: the whole file, compared by its hash.
const BY_BRANCH: &str = "full";

#[async_trait::async_trait]
impl Host for Hub<'_> {
    fn repository(&self) -> &Repository {
        &self.repository
    }

    fn held(&self, now: Timestamp) -> Option<CheckError> {
        let until = self.hold().filter(|until| *until > now)?;
        let until = time::format_secs(&until);
        Some(failed(format!("GitHub wants no more git requests until {until}")))
    }

    fn answered(&self, resp: &Resp, now: Timestamp) {
        // Requests can be under way at once, and their answers give different times.
        let mut hold = self.hold();
        *hold = (*hold).max(rate_limit_until(resp, now));
    }

    async fn account(&self, ctx: &Ctx) -> Result<u64, CheckError> {
        let c = &self.config;
        if let Some(Known { account, .. }) = c.known
            && self.is_of(ctx, account).await.unwrap_or(false)
        {
            return Ok(account);
        }
        let what = &self.repository.remote.what;
        let mut req =
            Req::get(Url::parse(&format!("{API_HOST}/repos/{}/{}", c.owner, c.repo)).map_err(failed)?)
                .header("accept", "application/vnd.github+json")?
                .header("x-github-api-version", "2022-11-28")?;
        if let Some(token) = token_of(c) {
            req = req.credential("authorization", &format!("Bearer {token}"))?;
        }
        // The API's limit is none of git's: it holds back this check alone.
        let resp = ctx.send_with(req, |_, _| None).await?;
        match resp.status.as_u16() {
            200 => {}
            404 => {
                return Err(not_there(format!(
                    "{what} not found: it doesn't exist, was moved or is private"
                )));
            }
            status => {
                return Err(failed(format!(
                    "{what}: whose it is can't be read, as the GitHub API answered HTTP {status}"
                )));
            }
        }
        let body = ctx.bytes_limited(resp, MAX_REPOSITORY).await?;
        let answer: Answer = serde_json::from_slice(&body)
            .map_err(|_| failed(format!("{what}: the repos API doesn't say whose it is")))?;
        Ok(answer.owner.id)
    }
}

/// Why git failed for the whole check, if the repository may be there all the same.
fn git_failed(outcome: &Result<ProviderCheck, CheckError>) -> Option<String> {
    let why = |e: &CheckError| match e {
        CheckError::Failed(e) if !e.is::<NotThere>() && !e.is::<OtherAccount>() => Some(format!("{e:#}")),
        _ => None,
    };
    match outcome {
        Err(e) => why(e),
        Ok(pc) if pc.files.iter().any(|(_, r)| r.is_ok()) => None,
        Ok(pc) => pc.files.iter().find_map(|(_, r)| why(r.as_ref().err()?)),
    }
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        "github"
    }

    fn display_name(&self) -> Option<&str> {
        Some("GitHub")
    }

    fn config_schema(&self) -> schemars::Schema {
        schema_of::<Config>()
    }

    fn location(&self, cfg: &Value) -> String {
        let owner = cfg.get("owner").and_then(Value::as_str).unwrap_or_default();
        let repo = cfg.get("repo").and_then(Value::as_str).unwrap_or_default();
        location_of(owner, repo.trim_end_matches(".git"))
    }

    fn lists_files(&self) -> bool {
        true
    }

    fn epoch_key(&self, cfg: &Value) -> String {
        // Another branch is another set of files (feeds.md §3 "points elsewhere"). The default
        // branch (none set) is its own key: an explicit `HEAD` is read as a branch of that name.
        // `:` never appears in a branch name (`check_branch`), so the two can't collide.
        match cfg.get("branch").and_then(Value::as_str) {
            Some(b) => format!("{}#branch:{b}", self.location(cfg)),
            None => format!("{}#default", self.location(cfg)),
        }
    }

    fn check_file(&self, _cfg: &Value, file: &str, pattern: bool) -> Result<(), String> {
        if pattern && glob::is_glob(file) {
            glob::check(file)
        } else {
            check_path(file)
        }
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let c: Config = parse_config(cfg)?;
        Known::refuse(cfg)?;
        checked(&c)?;
        if c.repo.ends_with(".git") {
            return Err("repo is the repository's name, without .git".into());
        }
        if c.token.is_some()
            && !cfg
                .get("token")
                .and_then(Value::as_str)
                .is_some_and(is_secret_ref)
        {
            return Err("token takes a ${secret:name} reference".into());
        }
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }

    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let hub = Hub::new(self, config_of(cfg)?)?;
        let outcome = picket_git::check::check(ctx, &hub, state, feeds, select).await;
        let since = ctx.last_ok.map(|ok| ctx.now.duration_since(ok));
        let spare = hub.config.known.is_none() && since.is_some_and(|t| t >= SPARE_AFTER);
        let Some(why) = git_failed(&outcome).filter(|_| spare && !ctx.cancel.is_cancelled()) else {
            return outcome;
        };
        let mut pc = outcome.unwrap_or_else(|_| ProviderCheck {
            state: state.cloned().unwrap_or(Value::Null),
            ..ProviderCheck::default()
        });
        let missing = pc
            .files
            .iter()
            .filter(|(_, r)| matches!(r, Err(CheckError::Missing)));
        let missing: Vec<String> = missing.map(|(file, _)| file.clone()).collect();
        let Some(files) = hub.by_branch(ctx, feeds, &missing).await else {
            return Err(failed(why));
        };
        tracing::warn!(provider = %ctx.provider_id, error = %why, "git can't be read: lists downloaded by the branch's name");
        ctx.listing_incomplete(format!(
            "git can't be read, so the lists were downloaded by the branch's name, without new files and exact times: {why}"
        ));
        // So that the next check over git lists the files, which ends what Core says of this.
        if let Some(state) = pc.state.as_object_mut() {
            state.remove("listed_head");
        }
        Ok(ProviderCheck { files, ..pc })
    }

    async fn history(&self, ctx: &Ctx, cfg: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        let hub = Hub::new(self, config_of(cfg)?)?;
        picket_git::check::history(ctx, &hub, file).await
    }
}

#[cfg(test)]
mod tests;
