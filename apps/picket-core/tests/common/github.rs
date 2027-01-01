//! A fake of github.com (git with its own objects), api.github.com (whose a repository is) and
//! raw.githubusercontent.com for one repository, `o/r`, whose head and files tests change. Any
//! other owner and repository answer the same (a preset's repository, say).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use picket_git::testkit::{self, Git, blob_id, plain};
use picket_provider_sdk::testkit::{Reply, ReplyBody, Seen, TestServer};
use serde_json::json;

pub const HOSTS: &[&str] = &["github.com", "api.github.com", "raw.githubusercontent.com"];

#[derive(Default)]
pub struct Repo {
    /// The name of the head ([`head`]).
    pub head: String,
    /// Each head's files: path → body.
    pub trees: BTreeMap<String, BTreeMap<String, String>>,
    /// The newest commits at any head ([`commit`]), newest first, each with a change of every file.
    pub commits: Vec<(String, bool)>,
    /// The repository has too many files and folders to be read.
    pub too_large: bool,
    /// Answers with the files' names wait this long (a check in flight).
    pub slow_trees: Option<std::time::Duration>,
    /// Hold the ls-refs response until the test finishes editing the repository providers.
    pub refs_release: Option<tokio_util::sync::CancellationToken>,
    /// Every answer is a 503 (GitHub down).
    pub down: bool,
    /// The repository's account, if it isn't that of the preset that reads it.
    pub account: Option<u64>,
}

/// The name of the n-th head here. Its commit has an id of its own ([`Repo::id`]).
pub fn head(n: u32) -> String {
    format!("{n}")
}

/// A commit's time, and whether it is the branch's first.
pub fn commit(date: &str, root: bool) -> (String, bool) {
    (date.into(), root)
}

impl Repo {
    /// Moves the head to `n` with these files.
    pub fn set(&mut self, n: u32, files: &[(&str, &str)]) {
        self.head = head(n);
        let files = files.iter().map(|(p, b)| (p.to_string(), b.to_string()));
        self.trees.insert(self.head.clone(), files.collect());
    }

    /// The repository, and the head's commit.
    fn git(&self) -> (Git, String) {
        let mut times: Vec<i64> = self.commits.iter().map(|(t, _)| testkit::seconds(t)).collect();
        if times.is_empty() {
            times.push(testkit::seconds("2026-01-01T00:00:00Z"));
        }
        let root = self.commits.last().is_none_or(|(_, root)| *root);
        let mut git = Git::default();
        git.too_large = self.too_large;
        // A push leaves the heads before it where they are.
        let (mut ids, none) = (BTreeMap::new(), BTreeMap::new());
        for (name, files) in self.trees.iter().chain([(&String::new(), &none)]) {
            let files: Vec<(&str, &str)> = files.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
            ids.insert(name.clone(), git.branch(&plain(&files), &times, root, name));
        }
        let id = ids.remove(&self.head).unwrap();
        (git, id)
    }

    /// The id of the head's commit.
    pub fn id(&self) -> String {
        self.git().1
    }

    /// The files of any head that `seen` has downloads of, in turn.
    pub fn downloads(&self, seen: &[Seen]) -> Vec<String> {
        let name = |id: &str| {
            let mut files = self.trees.values().flatten();
            files
                .find(|(_, body)| blob_id(body) == id)
                .map(|(path, _)| path.clone())
        };
        seen.iter()
            .filter_map(|s| testkit::asked(&s.body))
            .filter(|a| a.depth.is_none())
            .filter_map(|a| name(&a.want))
            .collect()
    }
}

/// Whether a request is for the names of a repository's files.
pub fn lists(s: &Seen) -> bool {
    testkit::asked(&s.body).is_some_and(|a| a.depth == Some(1))
}

fn slow(reply: Reply, delay: std::time::Duration) -> Reply {
    let ReplyBody::Bytes(chunk) = reply.body else {
        return reply;
    };
    let body = ReplyBody::Slow {
        chunk,
        count: 1,
        delay,
    };
    Reply { body, ..reply }
}

pub fn handle(r: &Repo, s: &Seen) -> Reply {
    if r.down {
        return Reply::status(503);
    }
    let mut parts = s.path.trim_start_matches('/').splitn(4, '/');
    match s.host.as_str() {
        "github.com" if s.path.ends_with(".png") => {
            let known = match s.path.as_str() {
                "/hagezi.png" => 104343908,
                "/sjhgvr.png" => 51121527,
                "/AdguardTeam.png" => 8361145,
                _ => 1,
            };
            let to = format!(
                "https://avatars.githubusercontent.com/u/{}?v=4",
                r.account.unwrap_or(known)
            );
            Reply::status(302).header("location", &to)
        }
        "github.com" => {
            let (git, head) = r.git();
            if testkit::asked(&s.body).is_some() {
                let reply = Reply::ok(git.fetch(&s.body));
                return match r.slow_trees.filter(|_| lists(s)) {
                    Some(delay) => slow(reply, delay),
                    None => reply,
                };
            }
            // `main` and `gh-pages` (a preset's branch) at the head.
            let mut reply = Reply::ok(Git::refs(&head, &["gh-pages", "main"]));
            if let Some(release) = &r.refs_release
                && let ReplyBody::Bytes(chunk) = reply.body
            {
                reply.body = ReplyBody::Gated {
                    chunk,
                    release: release.clone(),
                };
            }
            reply
        }
        // Asked only if the account isn't the one that has the name.
        "api.github.com" => Reply::ok(json!({"id": 1, "owner": {"id": r.account.unwrap_or(1)}}).to_string()),
        "raw.githubusercontent.com" => {
            let path = parts.nth(3).unwrap_or_default();
            match r.trees.get(&r.head).and_then(|t| t.get(path)) {
                Some(b) => Reply::ok(b.clone()),
                None => Reply::status(404),
            }
        }
        _ => Reply::status(404),
    }
}

/// Starts the fake.
pub async fn fake() -> (TestServer, Arc<Mutex<Repo>>) {
    let repo = Arc::new(Mutex::new(Repo::default()));
    let r = repo.clone();
    let srv = TestServer::start(HOSTS, move |s: &Seen| handle(&r.lock().unwrap(), s)).await;
    (srv, repo)
}
