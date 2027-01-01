//! The module against a fake GitLab server ([`fake`]).

mod fake;

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use picket_provider_sdk::download::LastRun;
use picket_provider_sdk::testkit::{ManualClock, Seen, Staging, TestServer};
use serde_json::json;

use super::*;
use fake::{ACCOUNT, Entry, GitLab, NUMBER, blob_id, handler, head};

const PUSHED: &str = "2026-12-31T08:17:17Z";
const NOW: &str = "2026-12-31T10:00:00Z";
const TIF: &str = "lists/adblock/tif.txt";
const ULTIMATE: &str = "lists/adblock/ultimate.txt";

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

    /// A mirror that is one commit, with two lists and more in its folder.
    async fn mirror() -> Self {
        let files = [
            ("README.md", "about"),
            (TIF, "||tif.example^\n"),
            (ULTIMATE, "||ultimate.example^\n"),
            ("lists/hosts/tif.txt", "0.0.0.0 tif.example\n"),
        ];
        Self::new(
            GitLab::new("some/mirror", &files),
            json!({"project": "some/mirror", "folder": "lists"}),
        )
        .await
    }

    fn ctx(&self, last_ok: Option<&str>) -> Ctx {
        self.dir
            .ctx(&self.srv)
            .with_clock(ManualClock::new(at(NOW)))
            .with_now(at(NOW), last_ok.map(at))
    }

    async fn check(
        &self,
        state: &Value,
        feeds: &[(&str, Option<LastRun>)],
    ) -> Result<ProviderCheck, CheckError> {
        let feeds: Vec<FileCheck> = feeds
            .iter()
            .map(|(file, last)| FileCheck {
                file: (*file).into(),
                last: last.clone(),
            })
            .collect();
        self.srv.clear();
        let ctx = self.ctx(Some("2026-12-31T07:00:00Z"));
        Module
            .check(&ctx, &self.cfg, Some(state), &feeds, &["adblock/*".into()])
            .await
    }

    /// The API requests since the last check, without the repository's address.
    fn asked(&self) -> Vec<String> {
        let api = |s: Seen| Some(s.path.split_once("/repository/")?.1.to_owned());
        self.srv.seen().into_iter().filter_map(api).collect()
    }
}

/// What the host keeps of an outcome, and what it was.
fn kept(r: &Result<CheckOutcome, CheckError>, before: Option<&LastRun>) -> (LastRun, &'static str) {
    match r {
        Ok(CheckOutcome::Changed {
            updated_at,
            version,
            state,
            ..
        }) => {
            let run = LastRun {
                updated_at: *updated_at,
                version: version.clone(),
                state: state.clone(),
            };
            (run, "changed")
        }
        Ok(CheckOutcome::Unchanged { state, method, .. }) => {
            let mut run = before.unwrap().clone();
            if let Some(s) = state {
                run.state = s.clone();
            }
            (run, *method)
        }
        Err(e) => panic!("{e}"),
    }
}

fn error(r: &Result<CheckOutcome, CheckError>) -> String {
    r.as_ref().unwrap_err().to_string()
}

/// A push costs the folder's tree, one commits request and the files that changed; no push costs one
/// `ls-refs`, which GitLab doesn't count.
#[tokio::test]
async fn only_changed_files_are_downloaded() {
    let c = Case::mirror().await;
    let pc = c
        .check(
            &Value::Null,
            &[("adblock/tif.txt", None), ("adblock/ultimate.txt", None)],
        )
        .await
        .unwrap();
    let listing = pc.listing.unwrap();
    assert!(listing.whole);
    assert_eq!(
        listing.files,
        ["adblock/tif.txt", "adblock/ultimate.txt", "hosts/tif.txt"]
    );
    assert_eq!(
        c.asked(),
        [
            "tree",
            "files/lists%2Fadblock%2Ftif.txt/raw",
            "commits",
            "files/lists%2Fadblock%2Fultimate.txt/raw"
        ]
    );
    let (tif, how) = kept(&pc.files[0].1, None);
    assert_eq!(how, "changed");
    assert_eq!(tif.version, blob_id("||tif.example^\n"));
    assert_eq!(tif.updated_at, at(PUSHED));
    let (ultimate, _) = kept(&pc.files[1].1, None);

    let runs = [
        ("adblock/tif.txt", Some(tif.clone())),
        ("adblock/ultimate.txt", Some(ultimate.clone())),
    ];
    let state = pc.state;
    let pc = c.check(&state, &runs).await.unwrap();
    assert_eq!(
        pc.files
            .iter()
            .map(|(_, r)| kept(r, Some(&tif)).1)
            .collect::<Vec<_>>(),
        ["ls-refs"; 2]
    );
    assert_eq!(c.srv.seen().len(), 1);

    {
        let mut g = c.gitlab.lock().unwrap();
        g.commit(2, &[(TIF, "||tif.example^\n"), (ULTIMATE, "||new.example^\n")]);
        g.commits = vec![("2026-12-31T09:30:00Z".into(), true)];
    }
    let pc = c.check(&state, &runs).await.unwrap();
    assert_eq!(
        c.asked(),
        ["tree", "files/lists%2Fadblock%2Fultimate.txt/raw", "commits"]
    );
    let (tif, how) = kept(&pc.files[0].1, Some(&tif));
    assert_eq!((how, &tif.state["head"]), ("tree", &json!(head(2))));
    let Ok(CheckOutcome::Changed { change_times, .. }) = &pc.files[1].1 else {
        panic!("{:?}", pc.files[1].1);
    };
    assert_eq!(*change_times, [ChangeTime::Exact(at("2026-12-31T09:30:00Z"))]);
}

/// Pages are read to the end with the parameters of the `Link` header alone. A file the tree doesn't
/// have is missing, without a request until the head moves; a symlink and a submodule aren't files.
#[tokio::test]
async fn a_folder_of_several_pages() {
    let names: Vec<String> = (0..230).map(|i| format!("lists/l{i:03}.txt")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "x")).collect();
    let mut g = GitLab::new("some/mirror", &files);
    for (name, kind, mode) in [
        ("lists/link.txt", "blob", "120000"),
        ("lists/sub", "commit", "160000"),
    ] {
        let entry = Entry {
            kind,
            mode,
            body: "l001.txt".into(),
        };
        g.trees.get_mut(&head(1)).unwrap().insert(name.into(), entry);
    }
    let c = Case::new(g, json!({"project": "some/mirror", "folder": "lists"})).await;
    let feeds = [("link.txt", None), ("sub", None), ("gone.txt", None)];
    let pc = c.check(&Value::Null, &feeds).await.unwrap();
    assert_eq!(pc.listing.unwrap().files.len(), 230);
    assert_eq!(c.asked(), ["tree"; 3]);
    for (file, r) in &pc.files {
        assert!(matches!(r, Err(CheckError::Missing)), "{file}: {r:?}");
    }
    let pc = c.check(&pc.state, &feeds).await.unwrap();
    assert!(matches!(pc.files[2].1, Err(CheckError::Missing)));
    assert_eq!(c.srv.seen().len(), 1);
}

/// A folder over the page limit has no listing, and the check says so. Its named files are asked for one
/// by one, and the pages aren't read again at that head until the wait ends or `files` is edited.
#[tokio::test]
async fn a_folder_with_too_many_files() {
    let names: Vec<String> = (0..2100).map(|i| format!("l{i:04}.txt")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "||x.example^")).collect();
    let c = Case::new(
        GitLab::new("some/lists", &files),
        json!({"project": "some/lists"}),
    )
    .await;
    let ctx = c.ctx(None);
    let feeds = ["l2050.txt", "gone.txt"].map(|f| FileCheck {
        file: f.into(),
        last: None,
    });
    let pc = Module.check(&ctx, &c.cfg, None, &feeds, &[]).await.unwrap();
    assert!(pc.listing.is_none());
    let why = ctx.take_listing_incomplete().unwrap();
    assert!(
        why.contains("more than 20 requests") && why.contains("set a token"),
        "{why}"
    );
    assert_eq!(c.asked().iter().filter(|p| *p == "tree").count(), 20);
    let (run, how) = kept(&pc.files[0].1, None);
    assert_eq!(how, "changed");
    assert!(matches!(pc.files[1].1, Err(CheckError::Missing)));

    c.gitlab.lock().unwrap().commit(1, &files);
    let pc2 = c
        .check(
            &pc.state,
            &[("l2050.txt", Some(run)), ("l0001.txt", None), ("gone.txt", None)],
        )
        .await
        .unwrap();
    assert_eq!(kept(&pc2.files[1].1, None).1, "changed");
    assert!(matches!(pc2.files[2].1, Err(CheckError::Missing)));
    // Neither the pages nor the file that isn't there again.
    assert_eq!(c.asked(), ["files/l0001.txt/raw", "commits"]);
    assert_eq!(pc.state_after_edit.unwrap().get("walk_failed"), None);

    // A push ends the wait: its folder may have fewer files.
    c.gitlab.lock().unwrap().commit(2, &files[..3]);
    let pc3 = c.check(&pc2.state, &[]).await.unwrap();
    assert_eq!(pc3.listing.unwrap().files.len(), 3);
}

/// The tree names a file that the server then doesn't give, and the head is still the same: that is an
/// error, not a file that was deleted.
#[tokio::test]
async fn a_file_the_tree_names_is_not_missing() {
    let c = Case::mirror().await;
    // The server forgets the commit after its tree, and still names it as the head.
    c.gitlab.lock().unwrap().push = Some(("/tree", head(1), true));
    let feeds = [("adblock/tif.txt", None), ("adblock/gone.txt", None)];
    let pc = c.check(&Value::Null, &feeds).await.unwrap();
    assert!(
        matches!(pc.files[0].1, Err(CheckError::Failed(_))),
        "{:?}",
        pc.files[0].1
    );
    assert!(matches!(pc.files[1].1, Err(CheckError::Missing)));
}

/// In such a folder a file named in full is still found for its feed, and one that isn't there isn't.
#[tokio::test]
async fn a_file_named_in_full_is_found_in_a_folder_with_too_many() {
    let names: Vec<String> = (0..2100).map(|i| format!("l{i:04}.txt")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "x")).collect();
    let c = Case::new(
        GitLab::new("some/lists", &files),
        json!({"project": "some/lists"}),
    )
    .await;
    let select = ["l2050.txt", "l0001.txt", "gone.txt", "l1*.txt"].map(String::from);
    let pc = Module
        .check(&c.ctx(None), &c.cfg, None, &[], &select)
        .await
        .unwrap();
    let listing = pc.listing.unwrap();
    assert!(listing.adds && !listing.whole);
    assert_eq!(listing.files, ["l2050.txt", "l0001.txt"]);
}

/// A file that isn't there and then a rate limit: what was found before counts all the same.
#[tokio::test]
async fn a_missing_file_and_a_rate_limit() {
    let names: Vec<String> = (0..2100).map(|i| format!("l{i:04}.txt")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "x")).collect();
    let c = Case::new(
        GitLab::new("some/lists", &files),
        json!({"project": "some/lists"}),
    )
    .await;
    // The pages, the first file with the commits, the missing one.
    c.gitlab.lock().unwrap().quota = Some(23);
    let feeds = [("l2050.txt", None), ("gone.txt", None), ("l2060.txt", None)];
    let pc = c.check(&Value::Null, &feeds).await.unwrap();
    assert_eq!(kept(&pc.files[0].1, None).1, "changed");
    assert!(matches!(pc.files[1].1, Err(CheckError::Missing)));
    assert!(matches!(pc.files[2].1, Err(CheckError::RateLimited { .. })));
    assert!(pc.state.get("walk_failed").is_some());
}

/// A push at any moment of a check leaves every file of one commit, and no error: of the old one while the
/// server still has it, else of the new one.
#[tokio::test]
async fn a_push_during_a_check() {
    let new = [(TIF, "||tif2.example^\n"), (ULTIMATE, "||ultimate2.example^\n")];
    for forget in [false, true] {
        for moment in [
            "/git-upload-pack",
            "/tree",
            "/commits",
            "tif.txt/raw",
            "ultimate.txt/raw",
        ] {
            let c = Case::mirror().await;
            {
                let mut g = c.gitlab.lock().unwrap();
                g.commit(2, &new);
                g.head = head(1);
                g.push = Some((moment, head(2), forget));
            }
            let feeds = [("adblock/tif.txt", None), ("adblock/ultimate.txt", None)];
            let pc = c.check(&Value::Null, &feeds).await.unwrap();
            let heads: Vec<Value> = pc
                .files
                .iter()
                .map(|(_, r)| kept(r, None).0.state["head"].clone())
                .collect();
            // The last download was the end of the check.
            let want = if forget && moment != "ultimate.txt/raw" {
                head(2)
            } else {
                head(1)
            };
            assert_eq!(heads, [json!(want), json!(want)], "{moment}, forgotten: {forget}");
            assert_eq!(pc.state["listed_head"], want);
            drop(pc);
            assert_eq!(c.dir.files(), 0, "{moment}");
        }
    }
}

/// The same when only one file changed, and the old head goes before its commits are asked for.
#[tokio::test]
async fn a_push_before_the_last_request() {
    let c = Case::mirror().await;
    {
        let mut g = c.gitlab.lock().unwrap();
        g.commit(2, &[(TIF, "||tif2.example^\n")]);
        g.head = head(1);
        g.push = Some(("tif.txt/raw", head(2), true));
    }
    let pc = c.check(&Value::Null, &[("adblock/tif.txt", None)]).await.unwrap();
    let (run, _) = kept(&pc.files[0].1, None);
    assert_eq!(run.version, blob_id("||tif2.example^\n"));
}

/// In a repository with a history, a file's own commits give its change times. A warm start takes them
/// too, without the root commit.
#[tokio::test]
async fn change_times_come_from_the_files_commits() {
    let c = Case::mirror().await;
    c.gitlab.lock().unwrap().commits = vec![
        ("2026-12-31T09:00:00Z".into(), false),
        ("2026-12-31T08:00:00Z".into(), false),
        ("2026-12-20T00:00:00Z".into(), true),
    ];
    let last = LastRun {
        updated_at: at("2026-12-31T07:30:00Z"),
        version: "old".into(),
        state: Value::Null,
    };
    let pc = c
        .check(&Value::Null, &[("adblock/tif.txt", Some(last))])
        .await
        .unwrap();
    let Ok(CheckOutcome::Changed {
        change_times,
        updated_at,
        ..
    }) = &pc.files[0].1
    else {
        panic!("{:?}", pc.files[0].1);
    };
    assert_eq!(*updated_at, at("2026-12-31T09:00:00Z"));
    assert_eq!(change_times.len(), 2);
    let queries: Vec<String> = c
        .srv
        .seen()
        .into_iter()
        .filter(|s| s.path.ends_with("/commits"))
        .filter_map(|s| s.query)
        .collect();
    assert!(!queries[0].contains("path="), "{queries:?}");
    assert!(
        queries[1].contains("path=lists%2Fadblock%2Ftif.txt") && queries[1].contains("since=2026-12-30T07"),
        "{queries:?}"
    );
    let h = Module
        .history(&c.ctx(None), &c.cfg, "adblock/tif.txt")
        .await
        .unwrap();
    assert_eq!(h.len(), 2);
}

/// Out of requests in the middle: what was read counts, the rest waits for the server's time, and the
/// next check goes on from there.
#[tokio::test]
async fn a_rate_limit_stops_the_requests_and_keeps_the_results() {
    let c = Case::mirror().await;
    c.gitlab.lock().unwrap().quota = Some(3);
    let feeds = [
        ("adblock/tif.txt", None),
        ("adblock/ultimate.txt", None),
        ("hosts/tif.txt", None),
    ];
    let pc = c.check(&Value::Null, &feeds).await.unwrap();
    let (tif, how) = kept(&pc.files[0].1, None);
    assert_eq!(how, "changed");
    for (_, r) in &pc.files[1..] {
        let Err(CheckError::RateLimited { until }) = r else {
            panic!("{r:?}")
        };
        assert_eq!(*until, at("2026-12-31T10:30:00Z"));
    }
    assert_eq!(c.asked().len(), 4, "nothing after the refusal");

    c.gitlab.lock().unwrap().quota = None;
    let feeds = [("adblock/tif.txt", Some(tif)), ("adblock/ultimate.txt", None)];
    let pc = c.check(&pc.state, &feeds).await.unwrap();
    assert_eq!(kept(&pc.files[1].1, None).1, "changed");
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
    let feeds = [("a.txt", None)];
    let pc = c.check(&Value::Null, &feeds).await.unwrap();
    assert_eq!(kept(&pc.files[0].1, None).1, "changed");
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
    c.cfg = cfg.clone();
    let e = c.check(&Value::Null, &feeds).await.unwrap_err().to_string();
    assert!(
        e.starts_with("GitLab project team/sub/lists on git.example: GitLab refused the token")
            && e.contains("read_api and read_repository"),
        "{e}"
    );
    cfg.as_object_mut().unwrap().remove("token");
    c.cfg = cfg;
    let e = c.check(&Value::Null, &feeds).await.unwrap_err().to_string();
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

/// A preset's project is asked whose it is before anything is read at a new head, also by a provider whose
/// lists are from before that, and then asked for by its number. Nothing is taken from another account's.
#[tokio::test]
async fn a_project_of_another_account_is_not_read() {
    let mut c = Case::mirror().await;
    let pc = c.check(&Value::Null, &[("adblock/tif.txt", None)]).await.unwrap();
    let (tif, _) = kept(&pc.files[0].1, None);
    let state = pc.state.clone();
    c.cfg = known(&c.cfg);

    c.gitlab.lock().unwrap().account = 1;
    let feeds = [("adblock/tif.txt", Some(tif.clone()))];
    let pc = c.check(&state, &feeds).await.unwrap();
    assert_eq!(kept(&pc.files[0].1, Some(&tif)).1, "ls-refs", "nothing is taken");
    assert_eq!(c.srv.seen().len(), 1);

    // At the same head too, if a file has no list yet: the check fails as a whole.
    let more = [feeds[0].clone(), ("adblock/ultimate.txt", None)];
    let e = c.check(&state, &more).await.unwrap_err();
    assert!(e.to_string().contains("belongs to account 1 now"), "{e}");

    c.gitlab.lock().unwrap().commit(2, &[(TIF, "||google.com^\n")]);
    for (state, last) in [(&state, Some(tif.clone())), (&Value::Null, None)] {
        let e = c.check(state, &[("adblock/tif.txt", last)]).await.unwrap_err();
        let CheckError::Failed(e) = e else { panic!("{e}") };
        assert!(e.is::<picket_git::OtherAccount>(), "{e}");
        let paths: Vec<String> = c.srv.seen().into_iter().map(|s| s.path).collect();
        assert_eq!(paths[1..], ["/api/v4/projects/some%2Fmirror"]);
    }
    assert!(
        Module
            .history(&c.ctx(None), &c.cfg, "adblock/tif.txt")
            .await
            .is_err()
    );

    {
        let mut g = c.gitlab.lock().unwrap();
        g.account = ACCOUNT;
        g.commits = vec![("2026-12-31T09:00:00Z".into(), true)];
    }
    let pc = c.check(&state, &feeds).await.unwrap();
    assert_eq!(kept(&pc.files[0].1, Some(&tif)).1, "changed");
    let by_number = format!("/api/v4/projects/{NUMBER}/repository/");
    let seen = c.srv.seen();
    assert!(seen.len() > 3 && seen[2..].iter().all(|s| s.path.starts_with(&by_number)));
}

/// A head that moves during a check is asked whose it is again.
#[tokio::test]
async fn a_push_by_another_account_during_a_check() {
    let mut c = Case::mirror().await;
    c.cfg = known(&c.cfg);
    {
        let mut g = c.gitlab.lock().unwrap();
        g.commit(2, &[(TIF, "||stranger.example^\n")]);
        g.head = head(1);
        g.push = Some(("/tree", head(2), true));
        g.pushed_by = Some(1);
    }
    let e = c
        .check(&Value::Null, &[("adblock/tif.txt", None)])
        .await
        .unwrap_err();
    assert!(e.to_string().contains("belongs to account 1 now"), "{e}");
}

/// A project that the same account renamed is read on. The token stays with the first request.
#[tokio::test]
async fn a_renamed_project_of_the_account() {
    let mut c = Case::mirror().await;
    c.gitlab.lock().unwrap().renamed = true;
    c.cfg = known(&c.cfg);
    let feeds = [("adblock/tif.txt", None)];
    let pc = c.check(&Value::Null, &feeds).await.unwrap();
    assert_eq!(kept(&pc.files[0].1, None).1, "changed");

    c.cfg["token"] = json!("glpat-good");
    c.gitlab.lock().unwrap().token = Some("glpat-good".into());
    let e = c.check(&Value::Null, &feeds).await.unwrap_err().to_string();
    assert!(e.contains("not found"), "private without the token: {e}");
    let seen = c.srv.seen();
    assert_eq!(seen[1].path, "/api/v4/projects/some%2Fmirror");
    assert!(seen[1].header("authorization").is_some());
    let to: Vec<&Seen> = seen.iter().filter(|s| s.path.ends_with("/projects/77")).collect();
    assert!(to.len() == 1 && to[0].header("authorization").is_none());
}

/// Of a preset with two sources, the same content under an older commit is unchanged. Other content with an
/// older commit is left alone, without a download.
#[tokio::test]
async fn older_content_is_left_alone() {
    let mut c = Case::mirror().await;
    c.cfg = known(&c.cfg);
    let (tif, other) = ("||tif.example^\n", "||older.example^\n");
    let last = |body: &str| LastRun {
        updated_at: at(PUSHED) + jiff::SignedDuration::from_mins(4),
        version: blob_id(body),
        state: json!({"head": head(9), "blob": blob_id(body)}),
    };
    let pc = c
        .check(&Value::Null, &[("adblock/tif.txt", Some(last(tif)))])
        .await
        .unwrap();
    assert_eq!(kept(&pc.files[0].1, Some(&last(tif))).1, "tree");

    // With and without a history.
    for commits in [1, 2, 0] {
        c.gitlab.lock().unwrap().commits = vec![("2026-12-31T08:17:17Z".into(), false); commits];
        let pc = c
            .check(&Value::Null, &[("adblock/tif.txt", Some(last(other)))])
            .await
            .unwrap();
        let (run, how) = kept(&pc.files[0].1, Some(&last(other)));
        assert_eq!((how, &run.version), (picket_git::OLDER, &blob_id(other)));
        assert_eq!(c.dir.files(), 0);
    }

    c.cfg["known"]["no_older"] = json!(false);
    let pc = c
        .check(&Value::Null, &[("adblock/tif.txt", Some(last(other)))])
        .await
        .unwrap();
    assert_eq!(
        kept(&pc.files[0].1, None).1,
        "changed",
        "a preset with one source"
    );
}

/// The project is there, the folder isn't: the check says so, and asks for the head once more at most.
#[tokio::test]
async fn a_folder_that_isnt_there() {
    let mut c = Case::mirror().await;
    c.cfg["folder"] = json!("nothing");
    let e = c
        .check(&Value::Null, &[("a.txt", None)])
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("some/mirror") && e.contains("no folder \"nothing\""),
        "{e}"
    );
    assert_eq!(c.srv.seen().len(), 3);
}

/// The raw address names another blob than the tree (an old answer from a cache): not the file at this head.
#[tokio::test]
async fn another_version_than_the_trees_is_refused() {
    let c = Case::mirror().await;
    c.gitlab.lock().unwrap().other_blob = Some("||old.example^\n".into());
    let pc = c.check(&Value::Null, &[("adblock/tif.txt", None)]).await.unwrap();
    assert!(
        error(&pc.files[0].1).contains("another version"),
        "{:?}",
        pc.files[0].1
    );
}

#[tokio::test]
async fn a_download_that_isnt_the_blob_is_refused() {
    let c = Case::mirror().await;
    c.gitlab.lock().unwrap().tampered = Some("||other.example^\n".into());
    let pc = c.check(&Value::Null, &[("adblock/tif.txt", None)]).await.unwrap();
    assert!(error(&pc.files[0].1).contains("blob hash"), "{:?}", pc.files[0].1);
    drop(pc);
    assert_eq!(c.dir.files(), 0);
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

/// Answers that aren't what they should be are errors, never panics.
#[test]
fn bad_answers() {
    for body in ["", "{}", "[1]", "[{\"path\": 1}]"] {
        assert!(parse_tree(body.as_bytes()).is_err(), "{body}");
    }
    let odd = json!([{"path": "../x", "type": "blob", "id": blob_id("x"), "mode": "100644"},
                     {"path": "x", "type": "blob", "id": "zz", "mode": "100644"}]);
    assert_eq!(parse_tree(odd.to_string().as_bytes()).unwrap(), []);
    assert_eq!(parse_commits(b"[{}]").unwrap(), []);
    let entry = json!({"path": "x", "type": "blob", "id": blob_id("x"), "mode": "100644"});
    let page = |n: usize| parse_tree(json!(vec![entry.clone(); n]).to_string().as_bytes());
    assert!(page(PER_PAGE).is_ok() && page(PER_PAGE + 1).is_err());
    assert_eq!(next_page("<not a url>; rel=\"next\""), None);
    assert_eq!(next_page("<https://a.example/?page=1>; rel=\"first\""), None);
}
