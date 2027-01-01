//! A fake GitLab server with one project: git with its own objects, and the API's answer on whose the project is. For the
//! module's tests and Core's (`apps/picket-core/tests/common/mod.rs`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use picket_git::testkit::{self, Git, plain};
use picket_provider_sdk::testkit::{Reply, Seen};
use serde_json::json;

#[derive(Default)]
pub struct GitLab {
    /// Where GitLab runs on its host: empty, or a path such as `/git`.
    pub root: String,
    pub project: String,
    /// The name of the head ([`head`]).
    pub head: String,
    /// Each head's files, with their content.
    pub trees: BTreeMap<String, BTreeMap<String, String>>,
    /// The newest commits at any head, newest first, each with a change of every file: its time, and for the last of them
    /// whether it is the branch's first.
    pub commits: Vec<(String, bool)>,
    /// The token the project needs; none for a public one.
    pub token: Option<String>,
    /// Requests still answered; then 429.
    pub quota: Option<usize>,
    /// There are a million files more, in the folder `many`.
    pub bloated: bool,
    /// Every answer is a 503.
    pub down: bool,
    /// The account the project belongs to; the project's own number is [`NUMBER`].
    pub account: u64,
    /// The project has another name now: the API leads from the old one to its number.
    pub renamed: bool,
}

/// The project's number.
pub const NUMBER: u64 = 77;
/// The account of a new project.
pub const ACCOUNT: u64 = 53554079;

/// The name of the n-th head here. Its commit has an id of its own.
pub fn head(n: u32) -> String {
    format!("{n}")
}

impl GitLab {
    /// A project that is one commit without a parent, as a mirror that is rewritten at each push.
    pub fn new(project: &str, files: &[(&str, &str)]) -> Self {
        let mut g = Self {
            project: project.into(),
            account: ACCOUNT,
            commits: vec![("2026-12-31T09:17:17.000+01:00".into(), true)],
            ..Self::default()
        };
        g.commit(1, files);
        g
    }

    /// Adds a commit with these files, and moves the head to it.
    pub fn commit(&mut self, n: u32, files: &[(&str, &str)]) {
        self.head = head(n);
        let files = files.iter().map(|(p, b)| ((*p).to_owned(), (*b).to_owned()));
        self.trees.insert(self.head.clone(), files.collect());
    }

    /// The repository, and the head's commit.
    fn git(&self) -> (Git, String) {
        let times: Vec<i64> = self.commits.iter().map(|(t, _)| testkit::seconds(t)).collect();
        let first = self.commits.last().is_some_and(|(_, first)| *first);
        let mut git = Git::default();
        git.bloated = self.bloated;
        // A push leaves the heads before it where they are.
        let mut ids = BTreeMap::new();
        for (name, files) in &self.trees {
            let files: Vec<(&str, &str)> = files.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
            ids.insert(name, git.branch(&plain(&files), &times, first, name));
        }
        let id = ids.remove(&self.head).unwrap();
        (git, id)
    }

    pub fn answer(&mut self, s: &Seen) -> Reply {
        if self.down {
            return Reply::status(503);
        }
        if let Some(left) = &mut self.quota {
            if *left == 0 {
                return Reply::status(429).header("retry-after", "1800");
            }
            *left -= 1;
        }
        let given = s.header("authorization");
        if s.path == format!("{}/{}.git/git-upload-pack", self.root, self.project) {
            // `oauth2:<token>` in base64, which the module's own test reads.
            if given.is_some() != self.token.is_some() {
                return Reply::status(401);
            }
            let (git, head) = self.git();
            let answer = if testkit::asked(&s.body).is_some() {
                git.fetch(&s.body)
            } else {
                Git::refs(&head, &["main"]).into_bytes()
            };
            return Reply::ok(answer).header("content-type", "application/x-git-upload-pack-result");
        }
        if s.path.ends_with(".git/git-upload-pack") {
            return Reply::status(401);
        }
        let projects = format!("{}/api/v4/projects/", self.root);
        let Some(asked) = s.path.strip_prefix(&projects) else {
            return Reply::status(404);
        };
        let by_number = asked == NUMBER.to_string();
        if !by_number && asked != self.project.replace('/', "%2F") {
            return Reply::status(404);
        }
        if self.renamed && !by_number {
            let to = s.path.replacen(asked, &NUMBER.to_string(), 1);
            return Reply::status(301).header("location", &format!("https://{}{to}", s.host));
        }
        if given != self.token.as_ref().map(|t| format!("Bearer {t}")).as_deref() {
            return Reply::status(if given.is_some() { 401 } else { 404 });
        }
        Reply::ok(json!({"id": NUMBER, "namespace": {"id": self.account}}).to_string())
    }
}

/// The answers of `gitlab`, for [`picket_provider_sdk::testkit::TestServer::start`].
pub fn handler(gitlab: &Arc<Mutex<GitLab>>) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    let gitlab = gitlab.clone();
    move |s: &Seen| gitlab.lock().unwrap().answer(s)
}
