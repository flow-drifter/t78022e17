//! `gitlab`: the files of one GitLab project, on gitlab.com or a server of one's own, followed on a
//! branch (the default branch unless `branch` is set).
//!
//! - **Config:** `{base_url, project, branch?, folder?, token?}`. `base_url` is the server's address,
//!   with a path where GitLab runs under one. `project` is the whole path, subgroups included. `token`
//!   is written as `${secret:name}` and goes to the server's host only, never across a redirect.
//!   **File:** a path in `folder` (or in the repository without one); `files` holds globs.
//!   **Location:** the folder's page. **Lists files:** yes, those in `folder`.
//! - **Check:** one git `ls-refs` (`picket_git`). A file whose own `state.head` is the head →
//!   `Unchanged`, and that is all while nobody pushes. When the head moved, the repository tree of
//!   `folder` gives the listing and every file's blob id, [`PER_PAGE`] entries a request. Files with
//!   another blob id are downloaded.
//! - **Few API requests.** gitlab.com documents 60 requests an hour for an address without a token, and
//!   git requests don't count. So [`Api::max_pages`] is low without one; a folder over it gives no
//!   listing ([`Ctx::listing_incomplete`], tried again after [`WALK_RETRY`] or when the head moves), and
//!   the files named in full are asked for one by one. A push takes the pages, one request for the commits and one for
//!   each changed file; only a repository with more than one commit takes a commits request for each
//!   changed file too.
//! - **Download:** the files API's raw address at the commit, checked against the blob id. Its headers
//!   name the blob, so a file the tree didn't show takes one request, changed or not. The project's own
//!   `/-/raw/` address isn't used: for a project it doesn't show, it leads to the sign-in page.
//!   Symlinks and submodules aren't files here, and an LFS pointer is read as it is, as in `github`.
//! - **The account of a preset's project** ([`Known`]): one request for the project before anything is read at
//!   a new head. What follows asks for the project by its number, so it can't come from whoever takes the
//!   name meanwhile.
//! - **A push during a check** can leave the head it began with unknown to the server, when the push
//!   rewrote the branch. A `404` for that head asks for the head again, and a moved one starts the check
//!   over, once: every file comes from one commit.
//! - `version` = the blob id; `updated_at` = the newest commit touching the path.
//! - **Rate limits:** a `429` pauses the providers on the server ([`origin_scope`]) until `Retry-After`
//!   or `RateLimit-Reset`.
//! - `history()` pages through the commits of one path (the warm start), without root commits: those
//!   are rewritten histories. A mirror that is one commit has none.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use picket_git::{
    FileState, Known, MAX_PATH, MissingAt, ProviderState, Remote, WALK_RETRY, WalkFailed, check_branch,
    check_path, git_blob_sha1, not_there, sha_ok,
};
use picket_provider_sdk::download::http::{Req, Resp, check_url, cooldown_of, origin_scope, url_key};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, HISTORY_CHANGES, HISTORY_DAYS,
    Listing, Normalized, ProviderCheck, StagedFile, config_of, dates, glob, is_secret_ref, parse_config,
    schema_of,
};
use picket_provider_sdk::secrets::with_placeholders;
use picket_provider_sdk::time;

/// The most entries GitLab gives in one answer.
pub const PER_PAGE: usize = 100;
/// The largest tree or commits page read.
const MAX_PAGE: usize = 4 << 20;
const HISTORY_PAGES: u32 = 10;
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

#[derive(Deserialize)]
struct TreeItem {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    mode: String,
}

/// Reads a page of the repository tree (untrusted: bounded, never panicking): each file's path and blob
/// id. Folders, submodules (`commit`), symlinks (mode `120000`) and bad paths are left out.
pub fn parse_tree(body: &[u8]) -> Result<Vec<(String, String)>, String> {
    let items: Vec<TreeItem> = serde_json::from_slice(body)
        .map_err(|_| "the repository tree API answered something that isn't a tree".to_string())?;
    // More than asked for: cut short, files would look missing.
    if items.len() > PER_PAGE {
        return Err(format!(
            "the repository tree API answered more than {PER_PAGE} entries"
        ));
    }
    Ok(items
        .into_iter()
        .filter(|e| e.kind == "blob" && e.mode != "120000" && sha_ok(&e.id) && check_path(&e.path).is_ok())
        .map(|e| (e.path, e.id.to_ascii_lowercase()))
        .collect())
}

#[derive(Deserialize)]
struct CommitItem {
    #[serde(default)]
    parent_ids: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    committed_date: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
}

/// One commit: its time and whether it is a root commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commit {
    pub time: Timestamp,
    pub root: bool,
}

/// Reads a page of commits.
pub fn parse_commits(body: &[u8]) -> Result<Vec<Commit>, String> {
    let items: Vec<CommitItem> = serde_json::from_slice(body)
        .map_err(|_| "the commits API answered something that isn't a commit list".to_string())?;
    Ok(items
        .into_iter()
        .take(PER_PAGE)
        .filter_map(|c| {
            Some(Commit {
                time: time::parse(&c.committed_date.or(c.created_at)?).ok()?,
                root: c.parent_ids.is_empty(),
            })
        })
        .collect())
}

/// A project, as far as its account goes.
#[derive(Deserialize)]
struct Project {
    id: u64,
    namespace: Namespace,
}

#[derive(Deserialize)]
struct Namespace {
    id: u64,
}

/// Where the next page is, from a `Link` header: the parameters that name it. The address itself isn't
/// followed, so an answer can't send the token elsewhere.
fn next_page(link: &str) -> Option<Vec<(String, String)>> {
    let next = link.split(',').find(|l| l.contains("rel=\"next\""))?;
    let url = next.split_once('<')?.1.split_once('>')?.0;
    let at: Vec<(String, String)> = Url::parse(url)
        .ok()?
        .query_pairs()
        .filter(|(k, _)| k == "page_token" || k == "page")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    (!at.is_empty()).then_some(at)
}

/// One provider's server and project.
struct Api<'a> {
    c: &'a Config,
    /// `<base>/api/v4/projects/<project>`.
    project: Url,
    /// The same by the project's number, once [`Self::known_account`] knows it.
    by_number: OnceLock<Url>,
    token: Option<&'a str>,
    /// The project in an error.
    what: String,
    /// An answer was 404: the head may be gone.
    not_there: AtomicBool,
}

/// Which commits [`Api::commits`] asks for.
struct Commits<'a> {
    rev: Option<&'a str>,
    path: Option<&'a str>,
    since: Option<Timestamp>,
    per_page: usize,
    page: u32,
}

impl<'a> Api<'a> {
    fn new(c: &'a Config) -> Result<Self, CheckError> {
        checked(c).map_err(failed)?;
        let base = check_base(&c.base_url).map_err(failed)?;
        let mut project = Url::parse(&base).map_err(|_| failed("bad base_url"))?;
        project
            .path_segments_mut()
            .map_err(|()| failed("bad base_url"))?
            .pop_if_empty()
            .extend(["api", "v4", "projects", &c.project]);
        let on = if base == DEFAULT_BASE {
            String::new()
        } else {
            format!(" on {}", project.host_str().unwrap_or_default())
        };
        Ok(Self {
            project,
            by_number: OnceLock::new(),
            token: c.token.as_deref().filter(|t| !t.is_empty()),
            what: format!("GitLab project {}{on}", c.project),
            not_there: AtomicBool::new(false),
            c,
        })
    }

    /// The most tree pages of one listing: the hour's requests without a token have to last for the
    /// downloads too.
    fn max_pages(&self) -> usize {
        if self.token.is_some() { 100 } else { 20 }
    }

    async fn head(&self, ctx: &Ctx) -> Result<String, CheckError> {
        let base = check_base(&self.c.base_url).map_err(failed)?;
        let url =
            Url::parse(&format!("{base}/{}.git", self.c.project)).map_err(|_| failed("bad project URL"))?;
        Remote {
            url,
            server: "GitLab",
            what: self.what.clone(),
            login: self.token.map(|t| ("oauth2", t.to_owned())),
            refused: "is invalid, expired or without the scope read_repository",
        }
        .head(ctx, self.c.branch.as_deref(), rate_limit_until)
        .await
    }

    /// Refuses a preset's project that belongs to another account, or whose account can't be read.
    async fn known_account(&self, ctx: &Ctx) -> Result<(), CheckError> {
        let Some(known) = self.c.known.filter(|_| self.by_number.get().is_none()) else {
            return Ok(());
        };
        let resp = self.send(ctx, self.project.clone()).await?.ok_or_else(|| {
            not_there(format!(
                "{} not found: it doesn't exist, was moved or is private",
                self.what
            ))
        })?;
        let body = ctx.bytes_limited(resp, MAX_PAGE).await?;
        let project: Project = serde_json::from_slice(&body)
            .map_err(|_| failed(format!("{}: the projects API doesn't say whose it is", self.what)))?;
        known.check(&self.what, project.namespace.id)?;
        let mut url = self.project.clone();
        url.path_segments_mut()
            .map_err(|()| failed("bad API URL"))?
            .pop()
            .push(&project.id.to_string());
        // Only this check asks, so nothing is there yet.
        self.by_number.get_or_init(|| url);
        Ok(())
    }

    /// A GET under the repository's address. `None` for a 404.
    async fn get(
        &self,
        ctx: &Ctx,
        tail: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Option<Resp>, CheckError> {
        let mut url = self.by_number.get().unwrap_or(&self.project).clone();
        url.path_segments_mut()
            .map_err(|()| failed("bad API URL"))?
            .push("repository")
            .extend(tail);
        url.query_pairs_mut().extend_pairs(query);
        self.send(ctx, url).await
    }

    /// A GET to the API. `None` for a 404.
    async fn send(&self, ctx: &Ctx, url: Url) -> Result<Option<Resp>, CheckError> {
        let mut req = Req::get(url);
        if let Some(t) = self.token {
            req = req.credential("authorization", &format!("Bearer {t}"))?;
        }
        let resp = ctx.send_with(req, rate_limit_until).await?;
        let status = resp.status.as_u16();
        match status {
            200 => Ok(Some(resp)),
            404 => {
                self.not_there.store(true, Ordering::Relaxed);
                Ok(None)
            }
            401 | 403 if self.token.is_some() => Err(failed(format!(
                "{}: GitLab refused the token for its API (HTTP {status}); it needs the scopes read_api and read_repository",
                self.what
            ))),
            _ => Err(failed(format!(
                "{}: the GitLab API answered HTTP {status}",
                self.what
            ))),
        }
    }

    /// The files of the folder at `head`, page by page. `None` for a 404.
    async fn tree(&self, ctx: &Ctx, head: &str) -> Result<Option<Tree>, CheckError> {
        let per_page = PER_PAGE.to_string();
        let mut out = Tree::default();
        let mut at: Vec<(String, String)> = Vec::new();
        for _ in 0..self.max_pages() {
            let mut query = vec![
                ("ref", head),
                ("recursive", "true"),
                ("per_page", per_page.as_str()),
                ("pagination", "keyset"),
            ];
            query.extend(self.c.folder.as_deref().map(|f| ("path", f)));
            query.extend(at.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            let Some(resp) = self.get(ctx, &["tree"], &query).await? else {
                return Ok(None);
            };
            let next = resp.header("link").and_then(next_page);
            let body = ctx.bytes_limited(resp, MAX_PAGE).await?;
            out.bytes += body.len() as u64;
            for (path, blob) in parse_tree(&body).map_err(failed)? {
                let file = match &self.c.folder {
                    Some(f) => path.strip_prefix(f.as_str()).and_then(|p| p.strip_prefix('/')),
                    None => Some(path.as_str()),
                };
                if let Some(file) = file {
                    out.blobs.insert(file.to_owned(), blob);
                }
            }
            match next {
                None => {
                    out.whole = true;
                    break;
                }
                // The same page again would never end.
                Some(next) if next == at => break,
                Some(next) => at = next,
            }
        }
        Ok(Some(out))
    }

    async fn commits(&self, ctx: &Ctx, q: &Commits<'_>) -> Result<Vec<Commit>, CheckError> {
        let (per_page, page) = (q.per_page.to_string(), q.page.to_string());
        let since = q.since.map(|s| time::format_secs(&s));
        let mut query = vec![("per_page", per_page.as_str()), ("page", page.as_str())];
        query.extend(q.rev.map(|r| ("ref_name", r)));
        query.extend(q.path.map(|p| ("path", p)));
        query.extend(since.as_deref().map(|s| ("since", s)));
        let resp = self
            .get(ctx, &["commits"], &query)
            .await?
            .ok_or_else(|| self.not_found("commits"))?;
        parse_commits(&ctx.bytes_limited(resp, MAX_PAGE).await?).map_err(failed)
    }

    /// A file's content at `head`, not read yet, and its blob id. `None` for a 404.
    async fn raw(&self, ctx: &Ctx, head: &str, file: &str) -> Result<Option<(Resp, String)>, CheckError> {
        let path = in_repository(self.c.folder.as_deref(), file);
        let Some(resp) = self.get(ctx, &["files", &path, "raw"], &[("ref", head)]).await? else {
            return Ok(None);
        };
        let blob = resp
            .header("x-gitlab-blob-id")
            .filter(|b| sha_ok(b))
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| failed("the files API gave no blob id"))?;
        Ok(Some((resp, blob)))
    }

    /// A `404` for a head that `ls-refs` still names.
    fn not_found(&self, api: &str) -> CheckError {
        let folder = self
            .c
            .folder
            .as_ref()
            .map(|f| format!(", or it has no folder {f:?}"))
            .unwrap_or_default();
        failed(format!(
            "the {api} API answered HTTP 404 for {}: it doesn't exist, was moved or is private{folder}",
            self.what
        ))
    }
}

/// The files of the folder that the tree pages showed.
#[derive(Default)]
struct Tree {
    blobs: HashMap<String, String>,
    /// The last page was reached.
    whole: bool,
    bytes: u64,
}

/// The files of a check: each one's outcome so far.
struct Outcomes<'a> {
    feeds: &'a [FileCheck],
    results: Vec<Option<Result<CheckOutcome, CheckError>>>,
}

impl Outcomes<'_> {
    fn into_files(self) -> Vec<(String, Result<CheckOutcome, CheckError>)> {
        self.feeds
            .iter()
            .zip(self.results)
            .map(|(f, r)| (f.file.clone(), r.unwrap_or_else(|| Err(failed("no result")))))
            .collect()
    }
}

/// The same error for another file.
fn again(e: &CheckError) -> CheckError {
    match e {
        CheckError::RateLimited { until } => CheckError::RateLimited { until: *until },
        CheckError::RouteUnavailable(why) => CheckError::RouteUnavailable(why.clone()),
        e => failed(e),
    }
}

/// The time of the only commit of the repository, once asked: every file's then.
#[derive(Default)]
struct OnlyCommit(Option<Option<Commit>>);

impl Module {
    async fn check_at(
        &self,
        ctx: &Ctx,
        api: &Api<'_>,
        head: &str,
        before: &ProviderState,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let mut state = before.clone();
        if state.missing.head != head {
            state.missing = MissingAt {
                head: head.to_owned(),
                files: BTreeSet::new(),
            };
        }
        let mut out = Outcomes {
            feeds,
            results: feeds.iter().map(|_| None).collect(),
        };
        let mut todo: Vec<(usize, Option<String>)> = Vec::new();
        for (i, f) in feeds.iter().enumerate() {
            let last: Option<FileState> = f
                .last
                .as_ref()
                .and_then(|l| serde_json::from_value(l.state.clone()).ok());
            if last.as_ref().is_some_and(|s| s.head == head) {
                out.results[i] = Some(Ok(CheckOutcome::unchanged(1024, "ls-refs")));
            } else if state.missing.files.contains(&f.file) {
                out.results[i] = Some(Err(CheckError::Missing));
            } else {
                todo.push((i, last.map(|s| s.blob)));
            }
        }
        // A folder with too many files for a listing isn't read again at once.
        let backoff = before
            .walk_failed
            .as_ref()
            .is_some_and(|w| w.head == head && ctx.now - w.at < WALK_RETRY);
        let list = before.listed_head.as_deref() != Some(head) && !backoff;
        let mut tree = Tree::default();
        let mut listing = None;
        if list || !todo.is_empty() {
            api.known_account(ctx).await?;
        }
        if list || (!todo.is_empty() && !backoff) {
            let read = api.tree(ctx, head).await;
            match read.and_then(|t| t.ok_or_else(|| api.not_found("repository tree"))) {
                Ok(t) => tree = t,
                Err(e) => {
                    for (i, _) in &todo {
                        out.results[*i] = Some(Err(again(&e)));
                    }
                    // Nothing in the check succeeded: the provider's check failed as a whole.
                    if !out.results.iter().any(|r| matches!(r, Some(Ok(_)))) {
                        return Err(e);
                    }
                    return Ok(finished(&state, out, None));
                }
            }
            if tree.whole {
                state.listed_head = Some(head.to_owned());
                state.walk_failed = None;
                let mut files: Vec<String> = tree.blobs.keys().cloned().collect();
                files.sort_unstable();
                listing = Some(Listing {
                    files,
                    whole: true,
                    adds: false,
                });
                let asked = todo.iter().map(|(i, _)| &feeds[*i].file);
                let gone = asked.filter(|f| !tree.blobs.contains_key(*f));
                state.missing.files.extend(gone.cloned());
            } else {
                ctx.listing_incomplete(format!(
                    "listing the folder takes more than {} requests of {PER_PAGE} files and folders: name a folder with fewer{}",
                    api.max_pages(),
                    if api.token.is_some() { "" } else { ", or set a token, which allows more" }
                ));
                state.walk_failed = Some(WalkFailed {
                    head: head.to_owned(),
                    at: ctx.now,
                });
            }
        }
        self.check_files(ctx, api, head, &tree, &todo, &mut out).await;
        if !tree.whole && list {
            listing = self.named(ctx, api, head, &tree, feeds, select).await;
        }
        Ok(finished(&state, out, listing))
    }

    /// The files that `select` names in full and that have no feed yet, where the folder is too large for
    /// a listing: without one, nothing else would find them.
    async fn named(
        &self,
        ctx: &Ctx,
        api: &Api<'_>,
        head: &str,
        tree: &Tree,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Option<Listing> {
        let mut files = Vec::new();
        let names = select.iter().filter_map(|p| glob::literal(p));
        for name in names.filter(|n| feeds.iter().all(|f| f.file != **n)) {
            let there = tree.blobs.contains_key(&*name)
                || match api.raw(ctx, head, &name).await {
                    Ok(found) => found.is_some(),
                    // The rest at the next listing.
                    Err(_) => break,
                };
            if there {
                files.push(name.into_owned());
            }
        }
        (!files.is_empty()).then_some(Listing {
            files,
            whole: false,
            adds: true,
        })
    }

    /// Checks the files of `todo` (each one's index and its last blob) at `head`. After a rate limit,
    /// the files left get it without a request.
    async fn check_files(
        &self,
        ctx: &Ctx,
        api: &Api<'_>,
        head: &str,
        tree: &Tree,
        todo: &[(usize, Option<String>)],
        out: &mut Outcomes<'_>,
    ) {
        let mut limited: Option<Timestamp> = None;
        let mut only = OnlyCommit::default();
        for (i, last) in todo {
            let f = &out.feeds[*i];
            let known = tree.blobs.get(&f.file);
            let same = |blob: &str| CheckOutcome::Unchanged {
                state: serde_json::to_value(FileState {
                    head: head.to_owned(),
                    blob: blob.to_owned(),
                })
                .ok(),
                observed: vec![],
                bytes: 1024 + tree.bytes / (todo.len() as u64).max(1),
                method: "tree",
            };
            let result = if let Some(until) = limited {
                Err(CheckError::RateLimited { until })
            } else if known.is_none() && tree.whole {
                Err(CheckError::Missing)
            } else if known.is_some() && known == last.as_ref() {
                Ok(same(known.map_or("", String::as_str)))
            } else {
                match api.raw(ctx, head, &f.file).await {
                    // The server no longer serves the head.
                    Ok(None) if known.is_some() => Err(api.not_found("files")),
                    Ok(None) => Err(CheckError::Missing),
                    Ok(Some((_, blob))) if known.is_some_and(|k| *k != blob) => Err(failed(
                        "the files API answered another version of the file than the repository tree names",
                    )),
                    Ok(Some((resp, blob))) if Some(&blob) == last.as_ref() => {
                        resp.discard();
                        Ok(same(&blob))
                    }
                    Ok(Some((resp, blob))) => self.changed(ctx, api, head, f, resp, blob, &mut only).await,
                    Err(e) => Err(e),
                }
            };
            if let Err(CheckError::RateLimited { until }) = &result {
                limited = Some(*until);
            }
            out.results[*i] = Some(result);
        }
    }

    /// A file with another blob: its commits, then the content behind `resp`, checked against the blob id.
    /// In that order, so that a rate limit costs no download.
    #[expect(clippy::too_many_arguments, reason = "one file's inputs")]
    async fn changed(
        &self,
        ctx: &Ctx,
        api: &Api<'_>,
        head: &str,
        f: &FileCheck,
        resp: Resp,
        blob: String,
        only: &mut OnlyCommit,
    ) -> Result<CheckOutcome, CheckError> {
        let last = f.last.as_ref().map(|l| l.updated_at);
        let commits = self.commits_of(ctx, api, head, f, last, only).await?;
        let newest = commits.iter().map(|c| c.time).max();
        if let Some(older) = Known::older(api.c.known.as_ref(), f, &blob, newest) {
            resp.discard();
            return Ok(older);
        }
        let file = verified(ctx, resp, &blob).await?;
        let mut change_times: Vec<ChangeTime> = commits
            .iter()
            .filter(|c| last.is_some_and(|l| c.time > l))
            .map(|c| ChangeTime::Exact(c.time))
            .collect();
        if change_times.is_empty()
            && last.is_some()
            && let Some(lo) = ctx.last_ok
        {
            change_times.push(ChangeTime::Interval { lo, hi: ctx.now });
        }
        Ok(CheckOutcome::Changed {
            updated_at: newest.unwrap_or(ctx.now),
            state: serde_json::to_value(FileState {
                head: head.to_owned(),
                blob: blob.clone(),
            })
            .unwrap_or(Value::Null),
            version: blob,
            change_times,
            bytes: file.size() + 4096,
            file,
            method: "download",
        })
    }

    /// The commits that touched a file since its last known change, with a day of slack for clocks; at a
    /// first check only the newest.
    async fn commits_of(
        &self,
        ctx: &Ctx,
        api: &Api<'_>,
        head: &str,
        f: &FileCheck,
        last: Option<Timestamp>,
        only: &mut OnlyCommit,
    ) -> Result<Vec<Commit>, CheckError> {
        let at_head = Commits {
            rev: Some(head),
            path: None,
            since: None,
            per_page: 2,
            page: 1,
        };
        if only.0.is_none() {
            let newest = api.commits(ctx, &at_head).await?;
            only.0 = Some(match newest.as_slice() {
                [one] => Some(*one),
                _ => None,
            });
        }
        if let Some(Some(one)) = only.0 {
            return Ok(vec![one]);
        }
        let path = in_repository(api.c.folder.as_deref(), &f.file);
        let since = last.map(|l| {
            let lo = ctx.last_ok.map_or(l, |t| t.min(l));
            time::saturating_sub(lo, jiff::SignedDuration::from_hours(24))
        });
        api.commits(
            ctx,
            &Commits {
                path: Some(&path),
                since,
                per_page: if since.is_some() { PER_PAGE } else { 1 },
                ..at_head
            },
        )
        .await
    }
}

/// The check with the files that aren't there at `head` noted: they take no request until it moves. Only
/// once `ls-refs` names the head again: a server that has forgotten it has no file of it.
fn with_missing(mut check: ProviderCheck, head: &str) -> ProviderCheck {
    let Ok(mut state) = serde_json::from_value::<ProviderState>(check.state.clone()) else {
        return check;
    };
    let gone = check
        .files
        .iter()
        .filter(|(_, r)| matches!(r, Err(CheckError::Missing)));
    state.missing.head = head.to_owned();
    state.missing.files.extend(gone.map(|(file, _)| file.clone()));
    check.state = serde_json::to_value(&state).unwrap_or(Value::Null);
    check.state_after_edit = state.after_edit();
    check
}

/// What a check found, with the provider's state after it.
fn finished(state: &ProviderState, out: Outcomes<'_>, listing: Option<Listing>) -> ProviderCheck {
    ProviderCheck {
        state: serde_json::to_value(state).unwrap_or(Value::Null),
        state_after_edit: state.after_edit(),
        files: out.into_files(),
        listing,
        ..Default::default()
    }
}

/// Stages a file's content and checks it against its blob id.
async fn verified(ctx: &Ctx, resp: Resp, blob: &str) -> Result<StagedFile, CheckError> {
    let file = ctx.stage(resp).await?;
    let path = file.path().to_path_buf();
    let got = tokio::task::spawn_blocking(move || git_blob_sha1(&path))
        .await
        .map_err(|e| failed(format!("hashing failed: {e}")))?
        .map_err(|e| failed(format!("cannot hash the download: {e}")))?;
    if blob.len() == 40 && got != blob {
        return Err(failed(format!(
            "the download doesn't match git's blob hash ({got} ≠ {blob})"
        )));
    }
    Ok(file)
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
        let c: Config = config_of(cfg)?;
        let api = Api::new(&c)?;
        let before: ProviderState = state
            .and_then(|s| serde_json::from_value(s.clone()).ok())
            .unwrap_or_default();
        let head = api.head(ctx).await?;
        let first = self.check_at(ctx, &api, &head, &before, feeds, select).await;
        if !api.not_there.load(Ordering::Relaxed) {
            return first;
        }
        // A push may have rewritten the branch since: then the whole check is done at the new head.
        let Ok(now) = api.head(ctx).await else {
            // Out of requests, say: what was found counts.
            return first;
        };
        if now == head {
            return first.map(|check| with_missing(check, &head));
        }
        drop(first);
        // Whose the project is counts for the new head too.
        let api = Api::new(&c)?;
        self.check_at(ctx, &api, &now, &before, feeds, select).await
    }

    async fn history(&self, ctx: &Ctx, cfg: &Value, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        let c: Config = serde_json::from_value(cfg.clone())?;
        check_path(file).map_err(|e| anyhow::anyhow!(e))?;
        let api = Api::new(&c)?;
        api.known_account(ctx).await?;
        let path = in_repository(c.folder.as_deref(), file);
        let since = ctx.now - jiff::SignedDuration::from_hours(24 * HISTORY_DAYS);
        let mut out = Vec::new();
        for page in 1..=HISTORY_PAGES {
            let q = Commits {
                rev: c.branch.as_deref(),
                path: Some(&path),
                since: Some(since),
                per_page: PER_PAGE,
                page,
            };
            let commits = api.commits(ctx, &q).await?;
            let n = commits.len();
            out.extend(
                commits
                    .into_iter()
                    .filter(|c| !c.root && c.time >= since)
                    .map(|c| ChangeTime::Exact(c.time)),
            );
            if out.len() >= HISTORY_CHANGES || n < PER_PAGE {
                break;
            }
        }
        out.truncate(HISTORY_CHANGES);
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
