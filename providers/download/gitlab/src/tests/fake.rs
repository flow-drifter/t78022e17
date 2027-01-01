//! A fake GitLab server with one project: `ls-refs`, the repository tree page by page, commits and raw
//! files, for the module's tests and Core's (`apps/picket-core/tests/common/mod.rs`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use picket_provider_sdk::testkit::{Reply, Seen};
use serde_json::json;
use sha1::Digest as _;

#[derive(Default)]
pub struct GitLab {
    /// Where GitLab runs on its host: empty, or a path such as `/git`.
    pub root: String,
    pub project: String,
    pub head: String,
    /// Commit → path → what it is.
    pub trees: BTreeMap<String, BTreeMap<String, Entry>>,
    /// The commits API's answer whatever the path: time and whether it is a root commit, newest first.
    pub commits: Vec<(String, bool)>,
    /// The token the project needs; none for a public one.
    pub token: Option<String>,
    /// API requests still answered; then 429.
    pub quota: Option<usize>,
    /// The push that comes once a request's path ends in this: the new head, and whether the old one is
    /// forgotten.
    pub push: Option<(&'static str, String, bool)>,
    /// Content served in place of the file's own.
    pub tampered: Option<String>,
    /// Content served in place of the file's own, with its own blob id.
    pub other_blob: Option<String>,
    /// Every answer is a 503.
    pub down: bool,
    /// The account the project belongs to; the project's own number is [`NUMBER`].
    pub account: u64,
    /// The account that the project belongs to after [`Self::push`], if another one.
    pub pushed_by: Option<u64>,
    /// The project has another name now: the API leads from the old one to its number.
    pub renamed: bool,
}

/// The project's number.
pub const NUMBER: u64 = 77;
/// The account of a new project.
pub const ACCOUNT: u64 = 53554079;

#[derive(Clone)]
pub struct Entry {
    pub kind: &'static str,
    pub mode: &'static str,
    pub body: String,
}

pub fn blob_id(body: &str) -> String {
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {}\0", body.len()).as_bytes());
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

/// A commit id for the n-th head.
pub fn head(n: u32) -> String {
    format!("{n:040x}")
}

fn pkt(line: &str) -> String {
    format!("{:04x}{line}", line.len() + 4)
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
        let files = files.iter().map(|(path, body)| {
            let entry = Entry {
                kind: "blob",
                mode: "100644",
                body: (*body).into(),
            };
            ((*path).to_owned(), entry)
        });
        self.trees.insert(self.head.clone(), files.collect());
    }

    pub fn answer(&mut self, s: &Seen) -> Reply {
        if self.down {
            return Reply::status(503);
        }
        let reply = self.reply(s);
        if self.push.as_ref().is_some_and(|(at, ..)| s.path.ends_with(at))
            && let Some((_, new, forget)) = self.push.take()
        {
            let old = std::mem::replace(&mut self.head, new);
            self.account = self.pushed_by.unwrap_or(self.account);
            if forget {
                self.trees.remove(&old);
            }
        }
        reply
    }

    fn reply(&mut self, s: &Seen) -> Reply {
        let allowed = |given: Option<&str>, want: String| match &self.token {
            None => given.is_none(),
            Some(_) => given == Some(want.as_str()),
        };
        let token = self.token.clone().unwrap_or_default();
        let given = s.header("authorization");
        if s.path == format!("{}/{}.git/git-upload-pack", self.root, self.project) {
            // `oauth2:<token>` in base64, checked by its length alone: the module's own test reads it.
            if given.is_some() != self.token.is_some() {
                return Reply::status(401);
            }
            let refs = format!(
                "{}{}0000",
                pkt(&format!("{} HEAD symref-target:refs/heads/main\n", self.head)),
                pkt(&format!("{} refs/heads/main\n", self.head))
            );
            return Reply::ok(refs).header("content-type", "application/x-git-upload-pack-result");
        }
        if s.path.ends_with(".git/git-upload-pack") {
            return Reply::status(401);
        }
        if let Some(left) = &mut self.quota {
            if *left == 0 {
                return Reply::status(429).header("retry-after", "1800");
            }
            *left -= 1;
        }
        let projects = format!("{}/api/v4/projects/", self.root);
        let Some(asked) = s.path.strip_prefix(&projects) else {
            return Reply::status(404);
        };
        let (project, rest) = asked.split_once("/repository/").unwrap_or((asked, ""));
        let by_number = project == NUMBER.to_string();
        if !by_number && project != self.project.replace('/', "%2F") {
            return Reply::status(404);
        }
        if self.renamed && !by_number {
            let to = s.path.replacen(project, &NUMBER.to_string(), 1);
            return Reply::status(301).header("location", &format!("https://{}{to}", s.host));
        }
        if !allowed(given, format!("Bearer {token}")) {
            return Reply::status(if given.is_some() { 401 } else { 404 });
        }
        if rest.is_empty() {
            return Reply::ok(json!({"id": NUMBER, "namespace": {"id": self.account}}).to_string());
        }
        let query: BTreeMap<String, String> =
            url::form_urlencoded::parse(s.query.as_deref().unwrap_or("").as_bytes())
                .into_owned()
                .collect();
        let get = |k: &str| query.get(k).map_or("", String::as_str);
        if rest == "commits" {
            if !get("ref_name").is_empty() && !self.trees.contains_key(get("ref_name")) {
                return Reply::status(404);
            }
            let n: usize = get("per_page").parse().unwrap_or(20);
            let items: Vec<_> = self
                .commits
                .iter()
                .take(n)
                .map(|(t, root)| {
                    json!({"id": self.head, "committed_date": t, "parent_ids": if *root { vec![] } else { vec!["p"] }})
                })
                .collect();
            return Reply::ok(json!(items).to_string());
        }
        let Some(files) = self.trees.get(get("ref")) else {
            return Reply::status(404);
        };
        if rest == "tree" {
            return tree(files, get("path"), get("per_page"), get("page_token"), s);
        }
        let path = rest
            .strip_prefix("files/")
            .and_then(|r| r.strip_suffix("/raw"))
            .map(|p| p.replace("%2F", "/"));
        match path.and_then(|p| files.get(&p)) {
            None => Reply::status(404),
            Some(_) if self.other_blob.is_some() => {
                let other = self.other_blob.clone().unwrap_or_default();
                let id = blob_id(&other);
                Reply::ok(other).header("x-gitlab-blob-id", &id)
            }
            Some(e) => Reply::ok(self.tampered.clone().unwrap_or_else(|| e.body.clone()))
                .header("x-gitlab-blob-id", &blob_id(&e.body)),
        }
    }
}

/// A page of the tree under `folder`, folders included, after the entry that `token` names.
fn tree(files: &BTreeMap<String, Entry>, folder: &str, per_page: &str, token: &str, s: &Seen) -> Reply {
    let under = |p: &str| folder.is_empty() || p.starts_with(&format!("{folder}/"));
    let mut all: BTreeMap<String, (&str, &str, String)> = BTreeMap::new();
    for (path, e) in files.iter().filter(|(p, _)| under(p)) {
        all.insert(path.clone(), (e.kind, e.mode, blob_id(&e.body)));
        for (i, _) in path.match_indices('/').filter(|(i, _)| under(&path[..*i])) {
            all.insert(path[..i].to_owned(), ("tree", "040000", blob_id(&path[..i])));
        }
    }
    if all.is_empty() {
        return Reply::status(404);
    }
    let n: usize = per_page.parse().unwrap_or(20);
    let left: Vec<_> = all.iter().filter(|(p, _)| p.as_str() > token).collect();
    let page: Vec<_> = left
        .iter()
        .take(n)
        .map(|(p, (kind, mode, id))| json!({"id": id, "type": kind, "mode": mode, "path": p, "name": p}))
        .collect();
    let reply = Reply::ok(json!(page).to_string());
    if left.len() <= n {
        return reply;
    }
    // Another host: the module takes the parameters alone.
    let next = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("page_token", left[n - 1].0)
        .finish();
    let first = s.query.clone().unwrap_or_default();
    reply.header(
        "link",
        &format!("<https://elsewhere.example/tree?{next}>; rel=\"next\", <https://elsewhere.example/tree?{first}>; rel=\"first\""),
    )
}

/// The answers of `gitlab`, for [`picket_provider_sdk::testkit::TestServer::start`].
pub fn handler(gitlab: &Arc<Mutex<GitLab>>) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    let gitlab = gitlab.clone();
    move |s: &Seen| gitlab.lock().unwrap().answer(s)
}
