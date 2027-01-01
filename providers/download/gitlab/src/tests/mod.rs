//! The module against a fake GitLab server ([`fake`]). The check itself has its tests in `picket_git::check`.

mod fake;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use picket_provider_sdk::download::CheckOutcome;
use picket_provider_sdk::testkit::{ManualClock, Seen, Staging, TestServer};
use serde_json::json;

use super::*;
use fake::{ACCOUNT, GitLab, handler};

const NOW: &str = "2026-12-31T10:00:00Z";
const TIF: &str = "lists/adblock/tif.txt";

fn at(t: &str) -> Timestamp {
    t.parse().unwrap()
}

struct Case {
    gitlab: Arc<Mutex<GitLab>>,
    srv: TestServer,
    dir: Staging,
    cfg: Value,
}

impl Case {
    async fn new(gitlab: GitLab, cfg: Value) -> Self {
        let gitlab = Arc::new(Mutex::new(gitlab));
        let srv = TestServer::start(&["gitlab.com", "git.example"], handler(&gitlab)).await;
        Self {
            gitlab,
            srv,
            dir: Staging::new(),
            cfg,
        }
    }

    /// A mirror that is one commit, with a list and more in its folder.
    async fn mirror() -> Self {
        let files = [
            ("README.md", "about"),
            (TIF, "||tif.example^\n"),
            ("lists/hosts/tif.txt", "0.0.0.0 tif.example\n"),
        ];
        Self::new(
            GitLab::new("some/mirror", &files),
            json!({"project": "some/mirror", "folder": "lists"}),
        )
        .await
    }

    fn ctx(&self) -> Ctx {
        self.dir
            .ctx(&self.srv)
            .with_clock(ManualClock::new(at(NOW)))
            .with_now(at(NOW), None)
    }

    /// The content of `file`, as a first check takes it.
    async fn check(&self, file: &str) -> Result<String, CheckError> {
        let feed = FileCheck {
            file: file.into(),
            last: None,
        };
        self.srv.clear();
        let pc = Module.check(&self.ctx(), &self.cfg, None, &[feed], &[]).await?;
        match pc.files.into_iter().next().unwrap().1? {
            CheckOutcome::Changed { file, .. } => Ok(std::fs::read_to_string(file.path()).unwrap()),
            CheckOutcome::Unchanged { method, .. } => panic!("{method}"),
        }
    }
}

/// Everything comes over git, by paths in the folder. The API is asked for a preset's project only.
#[tokio::test]
async fn a_check_takes_git_alone() {
    let c = Case::mirror().await;
    assert_eq!(c.check("adblock/tif.txt").await.unwrap(), "||tif.example^\n");
    let seen = c.srv.seen();
    assert!(seen.len() == 3 && seen.iter().all(|s| s.path == "/some/mirror.git/git-upload-pack"));
    assert!(matches!(c.check(TIF).await, Err(CheckError::Missing)));
    let day = |d: &str| (format!("2026-12-{d}T09:00:00Z"), false);
    c.gitlab.lock().unwrap().commits = vec![day("31"), day("20")];
    let times = Module.history(&c.ctx(), &c.cfg, "adblock/tif.txt").await.unwrap();
    let want = ["2026-12-31T09:00:00Z", "2026-12-20T09:00:00Z"].map(|t| ChangeTime::Exact(at(t)));
    assert_eq!(times, want);
}

/// A limit of git's or of the API's ends the check until the time that the server gives.
#[tokio::test]
async fn a_rate_limit() {
    for answered in [0, 2] {
        let mut c = Case::mirror().await;
        c.cfg = known(&c.cfg);
        c.gitlab.lock().unwrap().quota = Some(answered);
        let e = c.check("adblock/tif.txt").await.unwrap_err();
        let until = at("2026-12-31T10:30:00Z");
        assert!(
            matches!(e, CheckError::RateLimited { until: u } if u == until),
            "{e:?}"
        );
    }
}

#[test]
fn the_end_of_a_rate_limit() {
    let now = at(NOW);
    let resp = |status: u16, headers: &[(&'static str, &str)]| Resp {
        head: picket_provider_sdk::http::Head {
            status: http::StatusCode::from_u16(status).unwrap(),
            headers: headers
                .iter()
                .map(|(k, v)| (http::HeaderName::from_static(k), v.parse().unwrap()))
                .collect(),
        },
        url: Url::parse("https://gitlab.com/").unwrap(),
        redirects: 0,
        body: Box::pin(futures_util::stream::empty()),
    };
    let reset = (now.as_second() + 90).to_string();
    for (r, want) in [
        (
            resp(429, &[("retry-after", "120"), ("ratelimit-reset", &reset)]),
            Some(120),
        ),
        (resp(429, &[("ratelimit-reset", &reset)]), Some(90)),
        (resp(429, &[]), Some(60)),
        (resp(503, &[("retry-after", "30")]), Some(30)),
        (resp(503, &[]), None),
        (resp(200, &[("ratelimit-remaining", "0")]), None),
    ] {
        let got = rate_limit_until(&r, now).map(|t| (t - now).as_secs());
        assert_eq!(got, want, "{r:?} {:?}", r.headers);
    }
}

/// A private project on a server of one's own, under a path: the token goes to git and the API there. The
/// errors say what to look at, and name the server.
#[tokio::test]
async fn a_token_and_a_server_of_ones_own() {
    let mut g = GitLab::new("team/sub/lists", &[("a.txt", "||a.example^")]);
    g.root = "/git".into();
    g.token = Some("glpat-good".into());
    let mut cfg =
        json!({"base_url": "https://git.example/git", "project": "team/sub/lists", "token": "glpat-good"});
    let mut c = Case::new(g, cfg.clone()).await;
    c.cfg = known(&cfg);
    assert_eq!(c.check("a.txt").await.unwrap(), "||a.example^");
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("oauth2:glpat-good")
    );
    for s in c.srv.seen() {
        assert_eq!(s.host, "git.example");
        let want = if s.path.ends_with("git-upload-pack") {
            basic.as_str()
        } else {
            "Bearer glpat-good"
        };
        assert_eq!(s.header("authorization"), Some(want), "{}", s.path);
    }

    cfg["token"] = json!("glpat-old");
    c.cfg = known(&cfg);
    let e = c.check("a.txt").await.unwrap_err().to_string();
    assert!(
        e.starts_with("GitLab project team/sub/lists on git.example: GitLab refused the token")
            && e.contains("read_api and read_repository"),
        "{e}"
    );
    cfg.as_object_mut().unwrap().remove("token");
    c.cfg = known(&cfg);
    let e = c.check("a.txt").await.unwrap_err().to_string();
    assert!(
        e.starts_with("GitLab project team/sub/lists on git.example not found: it doesn't exist, was moved or is private"),
        "{e}"
    );
}

/// What Core adds to the config of a preset's project.
fn known(cfg: &Value) -> Value {
    let mut cfg = cfg.clone();
    cfg["known"] = json!({"account": ACCOUNT, "no_older": true});
    cfg
}

/// A preset's project is asked whose it is before anything of it is used.
#[tokio::test]
async fn a_project_of_another_account_is_not_read() {
    let mut c = Case::mirror().await;
    c.cfg = known(&c.cfg);
    assert!(c.check("adblock/tif.txt").await.is_ok());
    c.gitlab.lock().unwrap().account = 1;
    let CheckError::Failed(e) = c.check("adblock/tif.txt").await.unwrap_err() else {
        panic!("another error");
    };
    assert!(e.is::<picket_git::OtherAccount>(), "{e}");
    let seen = c.srv.seen();
    assert_eq!(seen.last().unwrap().path, "/api/v4/projects/some%2Fmirror");
}

/// A project that the same account renamed is read on. The token stays with the first request.
#[tokio::test]
async fn a_renamed_project_of_the_account() {
    let mut c = Case::mirror().await;
    c.gitlab.lock().unwrap().renamed = true;
    c.cfg = known(&c.cfg);
    assert!(c.check("adblock/tif.txt").await.is_ok());

    c.cfg["token"] = json!("glpat-good");
    c.gitlab.lock().unwrap().token = Some("glpat-good".into());
    let e = c.check("adblock/tif.txt").await.unwrap_err().to_string();
    assert!(e.contains("not found"), "private without the token: {e}");
    let seen = c.srv.seen();
    assert_eq!(seen[2].path, "/api/v4/projects/some%2Fmirror");
    assert!(seen[2].header("authorization").is_some());
    let to: Vec<&Seen> = seen.iter().filter(|s| s.path.ends_with("/projects/77")).collect();
    assert!(to.len() == 1 && to[0].header("authorization").is_none());
}

#[test]
fn the_config_is_checked_and_normalised() {
    let saved = |cfg: Value| Module.normalize_config(&cfg).map(|n| n.config);
    let full = json!({"base_url": "https://git.example/git", "project": "a/b/c", "folder": "x/y", "branch": "main",
                      "token": "${secret:gitlab}"});
    assert_eq!(saved(full.clone()).unwrap(), full);
    assert_eq!(
        saved(json!({"base_url": "https://GIT.example:443/git//", "project": "/a/b/", "folder": "/x/y/"}))
            .unwrap(),
        json!({"base_url": "https://git.example/git", "project": "a/b", "folder": "x/y"})
    );
    // A reference stays one. What it stands for isn't known here.
    assert_eq!(
        saved(
            json!({"base_url": "https://git.example/${secret:a}/", "project": "/a/${secret:b}/",
                     "folder": "/${secret:c}/"})
        )
        .unwrap(),
        json!({"base_url": "https://git.example/${secret:a}", "project": "a/${secret:b}", "folder": "${secret:c}"})
    );
    for none in ["", "/"] {
        assert_eq!(
            saved(json!({"project": "a/b", "folder": none})).unwrap()["folder"],
            Value::Null
        );
    }
    for (key, bad) in [
        ("base_url", "http://git.example"),
        ("base_url", "https://user:pw@git.example"),
        ("base_url", "https://git.example/?x=1"),
        ("project", "lists"),
        ("project", "a//b"),
        ("project", "a/../b"),
        ("project", "a/b.git"),
        ("project", "https://gitlab.com/a/b"),
        ("folder", "x/../y"),
        ("folder", ".."),
        ("branch", "a..b"),
        ("token", "glpat-plain"),
    ] {
        let mut cfg = json!({"project": "a/b"});
        cfg[key] = json!(bad);
        assert!(saved(cfg).is_err(), "{key}: {bad}");
    }
    assert!(Module.check_file(&full, "a/*.txt", true).is_ok());
    assert!(Module.check_file(&full, "../a.txt", true).is_err());
    let long = "f".repeat(MAX_PATH);
    assert!(Module.check_file(&json!({}), &long, false).is_ok());
    assert!(Module.check_file(&full, &long, false).is_err());
}

#[test]
fn what_a_preset_knows_is_no_setting() {
    let cfg = known(&json!({"project": "some/mirror"}));
    assert!(Module.normalize_config(&cfg).unwrap_err().contains("known"));
    let null = json!({"project": "some/mirror", "known": null});
    assert!(Module.normalize_config(&null).is_err());
    let schema = serde_json::to_string(&Module.config_schema()).unwrap();
    assert!(!schema.contains("known"), "{schema}");
}

#[test]
fn sources_and_pauses() {
    let plain = json!({"project": "Some/Mirror"});
    let folder = json!({"base_url": "https://gitlab.com", "project": "some/mirror", "folder": "Lists"});
    assert_eq!(Module.location(&plain), "https://gitlab.com/some/mirror/");
    assert_eq!(
        Module.location(&folder),
        "https://gitlab.com/some/mirror/-/tree/HEAD/Lists/"
    );
    let mut branch = folder.clone();
    branch["branch"] = json!("main");
    let keys = [&plain, &folder, &branch].map(|c| Module.epoch_key(c));
    assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), 3, "{keys:?}");
    assert_eq!(Module.pause_scope(&folder), "http:https://gitlab.com");
    let own = json!({"base_url": "https://git.example/git", "project": "a/b"});
    assert_eq!(Module.pause_scope(&own), "http:https://git.example");
}
