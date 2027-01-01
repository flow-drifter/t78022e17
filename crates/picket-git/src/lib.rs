//! What the download modules for git hosts (`github`, `gitlab`) share: one git smart-HTTP protocol v2
//! `ls-refs` for a branch's head ([`Remote`]), branch and path checks, git's blob ids, and what a
//! provider and its files keep between checks. Each host's own API stays in its module.

pub mod pktline;

use std::collections::BTreeSet;
use std::time::Duration;

use base64::Engine as _;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Digest;
use url::Url;

use picket_provider_sdk::download::http::{Req, Resp};
use picket_provider_sdk::download::{CheckError, CheckOutcome, Ctx, FileCheck};
use picket_provider_sdk::time;

/// The longest one `ls-refs` exchange may take (a small answer).
const LS_REFS_DEADLINE: Duration = Duration::from_secs(60);
/// The largest `ls-refs` answer read.
pub const MAX_LS_REFS: usize = 256 * 1024;
/// The longest file path in a repository core takes ([`check_path`]; a feed's `file` must pass
/// it): a walk keeps no longer path, and doesn't descend where every path would be longer.
pub const MAX_PATH: usize = 1024;
/// How long a walk that couldn't finish at a head isn't tried again at that head (policy
/// choice); a head move tries at once.
pub const WALK_RETRY: jiff::SignedDuration = jiff::SignedDuration::from_hours(6);

fn failed(msg: impl std::fmt::Display) -> CheckError {
    CheckError::Failed(anyhow::anyhow!("{msg}"))
}

/// What a preset says of its source. Core adds it to a module's config for a check; it is no setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    /// The number of the account that the repository has to belong to.
    pub account: u64,
    /// Whether other content with an older commit than the last one's is left alone ([`OLDER`]). For the one of a
    /// preset's two sources that isn't in use: they can be a build apart.
    #[serde(default)]
    pub no_older: bool,
}

impl Known {
    /// Refuses it, a `null` too, in the config that somebody sets.
    pub fn refuse(config: &Value) -> Result<(), String> {
        config
            .get("known")
            .map_or(Ok(()), |_| Err("unknown field `known`".into()))
    }

    /// The outcome for a file with the content `blob`, if its `newest` commit is older than that of the other
    /// content last taken, or as old: it is left alone. So is one without a commit since then.
    pub fn older(
        known: Option<&Self>,
        f: &FileCheck,
        blob: &str,
        newest: Option<Timestamp>,
    ) -> Option<CheckOutcome> {
        let last = f.last.as_ref().filter(|_| known.is_some_and(|k| k.no_older))?;
        let older = last.version != blob && newest.is_none_or(|n| n <= last.updated_at);
        older.then(|| CheckOutcome::unchanged(4096, OLDER))
    }

    /// [`OtherAccount`] unless `found`, which the host gives for the repository `what`, is the account.
    pub fn check(&self, what: &str, found: u64) -> Result<(), CheckError> {
        if found == self.account {
            return Ok(());
        }
        Err(CheckError::Failed(
            OtherAccount(format!(
                "{what} belongs to account {found} now, not to {}: nothing is read from it",
                self.account
            ))
            .into(),
        ))
    }
}

/// The method of an unchanged file whose source has other content that is older ([`Known::no_older`]).
pub const OLDER: &str = "older";

/// In a check's error: the repository isn't there.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NotThere(pub String);

/// The error with [`NotThere`].
pub fn not_there(why: String) -> CheckError {
    CheckError::Failed(NotThere(why).into())
}

/// In a check's error: the repository belongs to another account than the preset's ([`Known`]).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct OtherAccount(pub String);

/// A repository that git reads over HTTPS.
pub struct Remote {
    /// `https://<host>/<path>.git`.
    pub url: Url,
    /// The host's name in an error, such as `GitHub`.
    pub server: &'static str,
    /// The repository in an error, such as `GitHub repository o/r`.
    pub what: String,
    /// The user name that goes with a token, and the token.
    pub login: Option<(&'static str, String)>,
    /// What can be wrong with a token that the host answers `401` for.
    pub refused: &'static str,
}

impl Remote {
    /// The `ls-refs` request for one branch (`None`: the default branch).
    pub fn request(&self, branch: Option<&str>) -> Result<Req, CheckError> {
        let url =
            Url::parse(&format!("{}/git-upload-pack", self.url)).map_err(|_| failed("bad repository URL"))?;
        let req = Req::post(url, bytes::Bytes::from(pktline::ls_refs_request(branch)))
            .header("git-protocol", "version=2")?
            .header("content-type", "application/x-git-upload-pack-request")?
            .header("accept", "application/x-git-upload-pack-result")?;
        let Some((user, token)) = &self.login else {
            return Ok(req);
        };
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"));
        Ok(req.credential("authorization", &format!("Basic {basic}"))?)
    }

    /// The answer to an `ls-refs` request being sent, its body not read yet. The deadline is the
    /// head's. A host answers `401` for a repository that isn't there when no token is sent, and for a
    /// token it doesn't take whatever the repository; `404` for one that the token can't see.
    pub async fn answer(
        &self,
        sent: impl Future<Output = Result<Resp, CheckError>>,
    ) -> Result<Resp, CheckError> {
        let resp = tokio::time::timeout(LS_REFS_DEADLINE, sent)
            .await
            .map_err(|_| failed("git ls-refs timed out"))??;
        let (what, server) = (&self.what, self.server);
        let status = resp.status.as_u16();
        let why = match (status, &self.login) {
            (200, _) => return Ok(resp),
            (401 | 404, None) => "not found: it doesn't exist, was moved or is private".to_owned(),
            (401, Some(_)) => format!("not read: {server} refused the token, which {}", self.refused),
            (404, Some(_)) => "not found: it doesn't exist, was moved, or the token can't read it".to_owned(),
            (403, _) => format!("not read: {server} refused access to it"),
            _ => return Err(failed(format!("git ls-refs answered HTTP {status}"))),
        };
        let error = format!("{what} {why} (git ls-refs answered HTTP {status})");
        Err(match (status, &self.login) {
            (401, None) | (404, _) => not_there(error),
            _ => failed(error),
        })
    }

    /// The head of `branch` (`None`: the default branch): one `ls-refs`. `cooldown` reads the host's
    /// rate-limit answers ([`Ctx::send_with`]).
    pub async fn head(
        &self,
        ctx: &Ctx,
        branch: Option<&str>,
        cooldown: fn(&Resp, Timestamp) -> Option<Timestamp>,
    ) -> Result<String, CheckError> {
        let sent = ctx.send_with(self.request(branch)?, cooldown);
        let answer = self.answer(sent).await?;
        let answer = ctx.bytes_limited(answer, MAX_LS_REFS).await?;
        let refname = branch.map_or_else(|| "HEAD".to_owned(), |b| format!("refs/heads/{b}"));
        pktline::find_ref(&answer, &refname)
            .map_err(|e| failed(format!("git ls-refs: {e}")))?
            .ok_or_else(|| failed(format!("the repository has no {refname}")))
    }
}

/// What a file keeps between checks.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FileState {
    pub head: String,
    pub blob: String,
}

/// What the provider keeps between checks.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderState {
    /// The head the latest listing was taken at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed_head: Option<String>,
    /// A walk of a truncated tree that couldn't finish: the head and when ([`WALK_RETRY`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub walk_failed: Option<WalkFailed>,
    #[serde(default, skip_serializing_if = "MissingAt::is_empty")]
    pub missing: MissingAt,
}

impl ProviderState {
    /// The state a selection edit goes on with: a walk that couldn't finish waits [`WALK_RETRY`] before
    /// its head is walked again, and the edit ends that wait, unless the whole listing kept is for that
    /// very head (then the edit applies to it, and nothing is out of date).
    pub fn after_edit(&self) -> Option<Value> {
        let failed = self.walk_failed.as_ref()?;
        if self.listed_head.as_deref() == Some(failed.head.as_str()) {
            return None;
        }
        let edited = Self {
            walk_failed: None,
            ..self.clone()
        };
        serde_json::to_value(edited).ok()
    }
}

/// The files asked about that a complete tree or a finished walk at `head` doesn't hold.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MissingAt {
    pub head: String,
    pub files: BTreeSet<String>,
}

impl MissingAt {
    fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Where and when a walk couldn't finish.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WalkFailed {
    pub head: String,
    /// chrono's default serde form, as stored states have always held it (README §2).
    #[serde(with = "time::autosi")]
    pub at: Timestamp,
}

/// A branch name git accepts (a safe subset of `git check-ref-format`).
pub fn check_branch(b: &str) -> Result<(), String> {
    let bad = b.is_empty()
        || b.len() > 255
        || b.starts_with(['-', '/', '.'])
        || b.ends_with(['/', '.'])
        || b.ends_with(".lock")
        || b.contains("..")
        || b.contains("//")
        || b.contains("@{")
        || b.bytes()
            .any(|c| c <= b' ' || c == 0x7f || b"~^:?*[\\".contains(&c));
    if bad {
        Err("branch isn't a valid branch name".into())
    } else {
        Ok(())
    }
}

/// A file path in a repository.
pub fn check_path(p: &str) -> Result<(), String> {
    let bad = p.is_empty()
        || p.len() > MAX_PATH
        || p.starts_with('/')
        || p.split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || p.chars().any(char::is_control);
    if bad {
        Err(format!("{p:?} isn't a file path in the repository"))
    } else {
        Ok(())
    }
}

/// Whether `sha` is a git object id (SHA-1 or SHA-256).
pub fn sha_ok(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `sha1("blob <len>\0" + body)` of a file (git's blob id), read in blocks.
pub fn git_blob_sha1(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let len = std::fs::metadata(path)?.len();
    // Git names a blob by the SHA-1 of its contents: this checks a download against the tree's
    // blob id, it doesn't protect anything.
    let mut h = sha1::Sha1::new(); // NOSONAR: git's object id, not a security hash
    h.update(format!("blob {len}\0").as_bytes());
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}
