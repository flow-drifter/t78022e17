//! `github` against a local fake of github.com, api.github.com and raw.githubusercontent.com, whose git answers are
//! git's own objects ([`Git`]). The check itself has its tests in `picket_git::check`.

use std::sync::{Arc, Mutex};

use serde_json::json;

use super::*;
use picket_git::testkit::{self, Git, blob_id, plain};
use picket_provider_sdk::download::LastRun;
use picket_provider_sdk::testkit::{ManualClock, Reply, Seen, Staging, TestServer};

/// A recorded `ls-refs` answer (protocol v2) from github.com for `ref-prefix HEAD` with
/// `symrefs`, as captured; the object id is substituted.
const LS_REFS_HEAD: &str = include_str!("ls-refs-head.txt");

const ACCOUNT: u64 = 104343908;
const TIF: &str = "adblock/tif.txt";
const NOW: &str = "2026-12-31T10:00:00Z";

#[derive(Default)]
struct Repo {
    git: Git,
    head: String,
    /// What raw.githubusercontent.com has for the branch.
    raw: Option<String>,
    /// The answer of git in the place of its own.
    instead: Option<Reply>,
    /// Requests that git answers before it gives a 429 for two minutes, once.
    limit_after: Option<usize>,
    /// The account with the name, whether the repository is at that name, and the account that it belongs to.
    named: Option<u64>,
    moved: bool,
    account: u64,
    /// The API's limit is reached.
    api_limited: bool,
}

impl Repo {
    /// A branch that is one commit with the list `body`.
    fn set(&mut self, body: &str) {
        let files = plain(&[(TIF, body)]);
        self.git = Git::default();
        self.head = self
            .git
            .commit(&files, &[], at("2026-12-31T08:12:29Z").as_second(), "");
    }

    fn answer(&mut self, s: &Seen) -> Reply {
        match s.host.as_str() {
            "github.com" if s.path == "/hagezi.png" => match self.named {
                Some(n) => {
                    let to = format!("https://avatars.githubusercontent.com/u/{n}?v=4");
                    Reply::status(302).header("location", &to)
                }
                None => Reply::status(404),
            },
            "github.com" if s.path == "/hagezi/dns-blocklists" => {
                if self.moved {
                    Reply::status(301).header("location", "https://github.com/other/dns-blocklists")
                } else {
                    Reply::ok("<html>").header("content-type", "text/html")
                }
            }
            "github.com" => {
                assert_eq!(s.path, "/hagezi/dns-blocklists.git/git-upload-pack");
                assert_eq!(s.header("git-protocol"), Some("version=2"));
                if let Some(reply) = &self.instead {
                    return reply.clone();
                }
                if let Some(left) = self.limit_after.take() {
                    if left == 0 {
                        return Reply::status(429).header("retry-after", "120");
                    }
                    self.limit_after = Some(left - 1);
                }
                if testkit::asked(&s.body).is_some() {
                    return Reply::ok(self.git.fetch(&s.body));
                }
                Reply::ok(LS_REFS_HEAD.replace("{OID}", &self.head))
            }
            "api.github.com" if self.api_limited => Reply::status(403)
                .header("x-ratelimit-remaining", "0")
                .header("retry-after", "3000"),
            "api.github.com" => {
                assert_eq!(s.path, "/repos/hagezi/dns-blocklists");
                Reply::ok(json!({"id": 1, "owner": {"id": self.account}}).to_string())
            }
            _ => match &self.raw {
                Some(body) => Reply::ok(body.clone()),
                None => Reply::status(404),
            },
        }
    }
}

async fn fake() -> (TestServer, Arc<Mutex<Repo>>) {
    let repo = Arc::new(Mutex::new(Repo::default()));
    let r = repo.clone();
    let hosts = ["github.com", "api.github.com", "raw.githubusercontent.com"];
    let srv = TestServer::start(&hosts, move |s: &Seen| r.lock().unwrap().answer(s)).await;
    (srv, repo)
}

fn at(t: &str) -> Timestamp {
    t.parse().unwrap()
}

fn set(repo: &Arc<Mutex<Repo>>, head: &str, _: &[(&str, &str)]) {
    repo.lock().unwrap().head = head.into();
}

const H1: &str = "1111111111111111111111111111111111111111";

fn cfg() -> Value {
    json!({"owner": "hagezi", "repo": "dns-blocklists"})
}

/// The config as Core gives it for a preset's repository.
fn known() -> Value {
    json!({"owner": "hagezi", "repo": "dns-blocklists", "known": {"account": ACCOUNT, "no_older": false}})
}

/// The run that took `body`, at no head that is there now.
fn last(body: &str) -> LastRun {
    LastRun {
        updated_at: at("2026-12-31T08:00:00Z"),
        version: blob_id(body),
        state: json!({"head": H1, "blob": blob_id(body)}),
    }
}

struct Checked {
    outcome: Result<ProviderCheck, CheckError>,
    /// What the module said of its listing.
    incomplete: Option<String>,
    /// The pause that it asked Core for.
    cooldown: Option<Timestamp>,
    /// The hosts asked, in turn.
    hosts: Vec<String>,
    /// The list, if it was downloaded.
    text: Option<String>,
}

/// A check whose last good one was so many minutes ago.
async fn check(srv: &TestServer, cfg: &Value, last: Option<&LastRun>, last_ok: i64) -> Checked {
    let d = Staging::new();
    srv.clear();
    let ok = at(NOW) - SignedDuration::from_mins(last_ok);
    let ctx = d
        .ctx(srv)
        .with_clock(ManualClock::new(at(NOW)))
        .with_now(at(NOW), Some(ok));
    let feed = FileCheck {
        file: TIF.into(),
        last: last.cloned(),
    };
    let outcome = Module::default().check(&ctx, cfg, None, &[feed], &[]).await;
    let text = match outcome.as_ref().map(|pc| &pc.files[0].1) {
        Ok(Ok(CheckOutcome::Changed { file, .. })) => Some(std::fs::read_to_string(file.path()).unwrap()),
        _ => None,
    };
    Checked {
        incomplete: ctx.take_listing_incomplete(),
        cooldown: ctx.take_cooldown(),
        hosts: srv.seen().into_iter().map(|s| s.host).collect(),
        text,
        outcome,
    }
}

/// Everything comes over git, with a token if there is one.
#[tokio::test]
async fn a_check_takes_git_alone() {
    let (srv, repo) = fake().await;
    repo.lock().unwrap().set("||a.example^\n");
    for token in [false, true] {
        let mut cfg = cfg();
        if token {
            cfg["token"] = json!("ghp_testtoken123");
        }
        let c = check(&srv, &cfg, None, 5).await;
        assert_eq!(c.text.as_deref(), Some("||a.example^\n"));
        assert_eq!(c.hosts, ["github.com"; 3]);
        assert!(
            srv.seen()
                .iter()
                .all(|s| s.header("authorization").is_some() == token)
        );
        assert!(c.outcome.unwrap().listing.unwrap().whole);
    }
    let d = Staging::new();
    let history = Module::default()
        .history(&d.ctx(&srv), &cfg(), TIF)
        .await
        .unwrap();
    assert!(history.is_empty(), "the first commit: {history:?}");
}

/// Whose a preset's repository is takes no API request while the account has the name and the repository is there. If
/// not, the API says where GitHub leads to from there.
#[tokio::test]
async fn the_account_of_a_presets_repository() {
    let (srv, repo) = fake().await;
    repo.lock().unwrap().set("||a.example^\n");
    let other = "belongs to account 1 now";
    for (named, moved, account, api_limited, asks, want) in [
        (Some(ACCOUNT), false, ACCOUNT, true, false, Ok(())),
        // Given to somebody else.
        (Some(ACCOUNT), true, 1, false, true, Err(other)),
        // The account has another name now, and nobody has the old one, or somebody without such a repository.
        (None, true, ACCOUNT, false, true, Ok(())),
        (Some(1), true, ACCOUNT, false, true, Ok(())),
        (Some(1), false, 1, false, true, Err(other)),
        (
            None,
            false,
            ACCOUNT,
            true,
            true,
            Err("whose it is can't be read, as the GitHub API answered HTTP 403"),
        ),
    ] {
        {
            let mut r = repo.lock().unwrap();
            (r.named, r.moved, r.account, r.api_limited) = (named, moved, account, api_limited);
        }
        let mut cfg = known();
        cfg["token"] = json!("ghp_testtoken123");
        let c = check(&srv, &cfg, None, 5).await;
        assert_eq!(c.hosts.contains(&"api.github.com".to_owned()), asks);
        assert_eq!(c.cooldown, None, "the API's limit pauses nothing else");
        for s in srv.seen() {
            let page = s.path.ends_with(".png") || s.path == "/hagezi/dns-blocklists";
            assert_eq!(s.header("authorization").is_none(), page, "{}", s.path);
        }
        match want {
            Ok(()) => assert!(c.text.is_some(), "{:?}", c.outcome),
            Err(why) => {
                let Err(CheckError::Failed(e)) = &c.outcome else {
                    panic!("{:?}", c.outcome)
                };
                assert!(e.to_string().contains(why), "{e}");
                assert_eq!(e.is::<OtherAccount>(), account == 1);
            }
        }
    }
    for (picture, n) in [
        ("https://avatars.githubusercontent.com/u/12?v=4", Some(12)),
        ("https://avatars.githubusercontent.com/u/12/x", None),
        ("https://avatars.example/u/12", None),
        ("https://avatars.githubusercontent.com/in/12", None),
        ("/u/12", None),
    ] {
        assert_eq!(account_of(picture), n, "{picture}");
    }
}

/// After a limit, git isn't asked before the time that GitHub gives: with the same kind of login, by any provider. Core hears
/// of no pause, which would hold the lists without git back too.
#[tokio::test]
async fn gits_rate_limit() {
    let (srv, repo) = fake().await;
    repo.lock().unwrap().set("||a.example^\n");
    let mut token = cfg();
    token["token"] = json!("ghp_testtoken123");
    for (reply, minutes) in [
        (Reply::status(429).header("retry-after", "120"), 2),
        (Reply::status(429), 1),
        (
            Reply::status(429).header("x-ratelimit-reset", &(at(NOW).as_second() + 180).to_string()),
            3,
        ),
        (Reply::status(403).header("retry-after", "120"), 2),
        (Reply::status(403).header("x-ratelimit-remaining", "0"), 1),
        (
            Reply::status(403)
                .header("x-ratelimit-remaining", "0")
                .header("retry-after", "18000"),
            300,
        ),
    ] {
        let module = Module::default();
        let d = Staging::new();
        let run = async |cfg: &Value, minutes: i64| {
            srv.clear();
            let now = at(NOW) + SignedDuration::from_mins(minutes);
            let clock = ManualClock::new(now);
            let ctx = d.ctx(&srv).with_clock(clock).with_now(now, Some(now));
            let error = module.check(&ctx, cfg, None, &[], &[]).await.err().map(|e| {
                assert!(matches!(e, CheckError::Failed(_)), "{e:?}");
                e.to_string()
            });
            assert_eq!(ctx.take_cooldown(), None);
            (error, srv.seen().len())
        };
        repo.lock().unwrap().instead = Some(reply);
        assert!(run(&cfg(), 0).await.0.unwrap().contains("git answered HTTP 4"));
        repo.lock().unwrap().instead = None;
        let (error, asked) = run(&cfg(), minutes - 1).await;
        let until = time::format_secs(&(at(NOW) + SignedDuration::from_mins(minutes)));
        let wanted = format!("no more git requests until {until}");
        assert!(
            error.as_ref().unwrap().contains(&wanted) && asked == 0,
            "{error:?}"
        );
        let ctx = d.ctx(&srv).with_clock(ManualClock::new(at(NOW)));
        let e = module.history(&ctx, &cfg(), TIF).await.unwrap_err();
        assert!(
            matches!(e.downcast_ref(), Some(CheckError::RateLimited { .. })),
            "{e}"
        );
        assert_eq!(run(&token, 0).await.0, None, "another limit");
        assert_eq!(run(&cfg(), minutes).await.0, None);
    }
}

/// Only a 429, or a 403 that speaks of a limit, holds git back. After any other answer the next check asks again.
#[tokio::test]
async fn a_refusal_that_is_no_rate_limit() {
    let (srv, repo) = fake().await;
    repo.lock().unwrap().set("||a.example^\n");
    for reply in [
        Reply::status(403),
        Reply::status(403).header("x-ratelimit-remaining", "5"),
        Reply::status(503).header("retry-after", "120"),
    ] {
        let (module, d) = (Module::default(), Staging::new());
        let ctx = d
            .ctx(&srv)
            .with_clock(ManualClock::new(at(NOW)))
            .with_now(at(NOW), Some(at(NOW)));
        repo.lock().unwrap().instead = Some(reply);
        assert!(module.check(&ctx, &cfg(), None, &[], &[]).await.is_err());
        repo.lock().unwrap().instead = None;
        assert!(module.check(&ctx, &cfg(), None, &[], &[]).await.is_ok());
    }
}

/// A limit met in the middle of a check ends its git requests. The check after it goes on with what is missing.
#[tokio::test]
async fn a_rate_limit_within_a_check() {
    let (srv, repo) = fake().await;
    let lists: Vec<String> = (0..3).map(|n| format!("{n}.txt")).collect();
    {
        let mut r = repo.lock().unwrap();
        let files: Vec<(&str, &str)> = lists.iter().map(|f| (f.as_str(), f.as_str())).collect();
        r.head = r
            .git
            .commit(&plain(&files), &[], at("2026-12-31T08:12:29Z").as_second(), "");
        // The head, the listing and the first list.
        r.limit_after = Some(3);
    }
    let (module, d) = (Module::default(), Staging::new());
    let run = async |minutes: i64| {
        srv.clear();
        let now = at(NOW) + SignedDuration::from_mins(minutes);
        let ctx = d
            .ctx(&srv)
            .with_clock(ManualClock::new(now))
            .with_now(now, Some(now));
        let feed = |file: &String| FileCheck {
            file: file.clone(),
            last: None,
        };
        let feeds: Vec<FileCheck> = lists.iter().map(feed).collect();
        let pc = module.check(&ctx, &cfg(), None, &feeds, &[]).await;
        let good = pc.map(|pc| pc.files.iter().map(|(_, r)| r.is_ok()).collect::<Vec<_>>());
        (good.unwrap_or_default(), srv.seen().len())
    };
    assert_eq!(
        run(0).await,
        (vec![true, false, false], 4),
        "nothing after the 429"
    );
    assert_eq!(run(1).await, (vec![], 0));
    assert_eq!(run(2).await, (vec![true; 3], 5));
}

/// The lists that are there are read by the branch's name once git has failed for half an hour: whatever the
/// reason, unless the repository isn't there, and never a preset's.
#[tokio::test]
async fn lists_without_git() {
    let (srv, repo) = fake().await;
    let old = last("||a.example^\n");
    let limited = || Reply::status(429).header("retry-after", "18000");
    {
        let mut r = repo.lock().unwrap();
        r.set("||b.example^\n");
        r.raw = Some("||b.example^\n".into());
    }
    for (reply, cfg, minutes, spare) in [
        (limited(), cfg(), 30, true),
        (Reply::status(503), cfg(), 30, true),
        (Reply::status(403), cfg(), 30, true),
        (Reply::ok("nonsense"), cfg(), 30, true),
        (limited(), cfg(), 29, false),
        (limited(), known(), 90, false),
        (Reply::status(401), cfg(), 90, false),
        (Reply::status(404), cfg(), 90, false),
    ] {
        let why = format!("{} after {minutes}", reply.status);
        repo.lock().unwrap().instead = Some(reply);
        let c = check(&srv, &cfg, Some(&old), minutes).await;
        assert_eq!(
            c.hosts.contains(&"raw.githubusercontent.com".to_owned()),
            spare,
            "{why}"
        );
        if !spare {
            assert!(c.outcome.is_err(), "{why}");
            continue;
        }
        assert_eq!(c.text.as_deref(), Some("||b.example^\n"), "{why}");
        assert_eq!(c.cooldown, None, "{why}");
        assert!(c.incomplete.unwrap().contains("by the branch's name"), "{why}");
        let pc = c.outcome.unwrap();
        assert!(pc.listing.is_none() && pc.state.get("listed_head").is_none());
        let Ok(CheckOutcome::Changed {
            state,
            change_times,
            method,
            ..
        }) = &pc.files[0].1
        else {
            panic!("{why}")
        };
        assert_eq!(*method, "full");
        assert_eq!(state, &json!({"head": "", "blob": blob_id("||b.example^\n")}));
        let lo = at(NOW) - SignedDuration::from_mins(30);
        assert_eq!(change_times, &[ChangeTime::Interval { lo, hi: at(NOW) }]);
    }

    // The same content is no change. Git then looks at the file again.
    let same = last("||b.example^\n");
    repo.lock().unwrap().instead = Some(Reply::status(503));
    let c = check(&srv, &cfg(), Some(&same), 30).await;
    let pc = c.outcome.unwrap();
    assert!(matches!(
        &pc.files[0].1,
        Ok(CheckOutcome::Unchanged { method: "full", .. })
    ));
    // Without the other server too, git's error is the check's.
    repo.lock().unwrap().raw = None;
    let c = check(&srv, &cfg(), Some(&same), 30).await;
    assert_eq!(c.outcome.unwrap_err().to_string(), "git answered HTTP 503");
    let paths = |cfg: Value| {
        let (srv, old) = (&srv, &same);
        async move {
            check(srv, &cfg, Some(old), 30).await;
            srv.seen().pop().unwrap().path
        }
    };
    assert_eq!(paths(cfg()).await, "/hagezi/dns-blocklists/HEAD/adblock/tif.txt");
    let mut branch = cfg();
    branch["branch"] = json!("a/b");
    assert_eq!(
        paths(branch).await,
        "/hagezi/dns-blocklists/refs/heads/a/b/adblock/tif.txt"
    );
}

/// What git gave counts, even if it failed for another list: that one isn't read by the branch's name. If git failed for
/// each of them, they are, and what the provider keeps of its repository stays.
#[tokio::test]
async fn git_that_fails_for_some_lists() {
    let (srv, repo) = fake().await;
    let lists = ["a.txt", "b.txt"];
    let old = last("||old.example^\n");
    for (answers, spare) in [(3, false), (2, true)] {
        {
            let mut r = repo.lock().unwrap();
            *r = Repo::default();
            let files = plain(&lists.map(|f| (f, "||git.example^\n")));
            r.head = r
                .git
                .commit(&files, &[], at("2026-12-31T08:12:29Z").as_second(), "");
            r.raw = Some("||raw.example^\n".into());
            // The head and the listing, and then the first list or none.
            r.limit_after = Some(answers);
        }
        srv.clear();
        let d = Staging::new();
        let ok = at(NOW) - SignedDuration::from_mins(90);
        let clock = ManualClock::new(at(NOW));
        let ctx = d.ctx(&srv).with_clock(clock).with_now(at(NOW), Some(ok));
        let feeds = lists.map(|file| FileCheck {
            file: file.into(),
            last: Some(old.clone()),
        });
        let pc = Module::default()
            .check(&ctx, &cfg(), None, &feeds, &[])
            .await
            .unwrap();
        let texts: Vec<Option<String>> = pc
            .files
            .iter()
            .map(|(_, r)| match r {
                Ok(CheckOutcome::Changed { file, .. }) => Some(std::fs::read_to_string(file.path()).unwrap()),
                _ => None,
            })
            .collect();
        let asked = srv
            .seen()
            .iter()
            .filter(|s| s.host == "raw.githubusercontent.com")
            .count();
        if spare {
            assert_eq!(texts, [(); 2].map(|()| Some("||raw.example^\n".to_owned())));
            assert_eq!(asked, 2);
        } else {
            assert_eq!(texts, [Some("||git.example^\n".to_owned()), None]);
            assert!(matches!(pc.files[1].1, Err(CheckError::Failed(_))));
            assert_eq!(asked, 0);
        }
    }

    // Git that fails as a whole.
    repo.lock().unwrap().instead = Some(Reply::status(503));
    let d = Staging::new();
    let ok = at(NOW) - SignedDuration::from_mins(90);
    let clock = ManualClock::new(at(NOW));
    let ctx = d.ctx(&srv).with_clock(clock).with_now(at(NOW), Some(ok));
    let feed = FileCheck {
        file: "a.txt".into(),
        last: Some(old),
    };
    let missing = json!({"head": H1, "files": ["c.txt"]});
    let state = json!({"listed_head": H1, "missing": missing});
    let pc = Module::default()
        .check(&ctx, &cfg(), Some(&state), &[feed], &[])
        .await
        .unwrap();
    assert_eq!(
        pc.state,
        json!({"missing": missing}),
        "only the listing is asked for again"
    );
}

/// A repository that isn't there: `401` without a token, `404` with one that can't see it. A token that
/// GitHub doesn't take is a `401` too. The error names the repository and what to look at.
#[tokio::test]
async fn a_repository_that_is_not_found_is_named() {
    let (srv, repo) = fake().await;
    let mut token = cfg();
    token["token"] = json!("ghp_testtoken123");
    for (status, cfg, want) in [
        (401, &cfg(), "doesn't exist, was moved or is private"),
        (404, &token, "was moved, or the token can't read it"),
        (401, &token, "refused the token, which is invalid or expired"),
        (403, &cfg(), "refused access"),
    ] {
        repo.lock().unwrap().instead = Some(Reply::status(status));
        let e = check(&srv, cfg, None, 5).await.outcome.unwrap_err().to_string();
        let status = format!("HTTP {status}");
        assert!(
            e.contains("hagezi/dns-blocklists") && e.contains(want) && e.contains(&status),
            "{e}"
        );
    }
}

#[test]
fn what_a_preset_knows_is_no_setting() {
    assert!(
        Module::default()
            .normalize_config(&known())
            .unwrap_err()
            .contains("known")
    );
    let schema = serde_json::to_string(&Module::default().config_schema()).unwrap();
    assert!(!schema.contains("known"), "{schema}");
}

#[test]
fn url_forms() {
    let u =
        parse_url("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt").unwrap();
    assert_eq!(
        (
            u.owner.as_str(),
            u.repo.as_str(),
            u.branch.as_deref(),
            u.path.as_str()
        ),
        ("hagezi", "dns-blocklists", Some("main"), "adblock/tif.txt")
    );
    assert!(u.notice.is_none());
    let u = parse_url("https://raw.githubusercontent.com/o/r/refs/heads/dev/a/b.txt").unwrap();
    assert_eq!((u.branch.as_deref(), u.path.as_str()), (Some("dev"), "a/b.txt"));
    let u = parse_url("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt").unwrap();
    assert_eq!((u.branch, u.path.as_str()), (None, "adblock/tif.txt"));
    assert!(u.notice.unwrap().contains("12 hours"));
    assert!(
        parse_url("https://cdn.jsdelivr.net/gh/o/r@1.2.3/a.txt")
            .unwrap_err()
            .contains("tags")
    );
    assert!(
        parse_url("https://o.github.io/list.txt")
            .unwrap_err()
            .contains("http module")
    );
    let u = parse_url("https://github.com/o/r/blob/main/lists/a.txt").unwrap();
    assert_eq!(
        (u.branch.as_deref(), u.path.as_str()),
        (Some("main"), "lists/a.txt")
    );
    for form in ["raw", "blob"] {
        let u = parse_url(&format!("https://github.com/o/r/{form}/refs/heads/dev/a/b.txt")).unwrap();
        assert_eq!(
            (u.branch.as_deref(), u.path.as_str()),
            (Some("dev"), "a/b.txt"),
            "{form}"
        );
        assert!(
            parse_url(&format!("https://github.com/o/r/{form}/refs/heads/dev")).is_err(),
            "{form}"
        );
    }
    assert!(parse_url("https://github.com/o/r").is_err());
    assert!(parse_url("http://raw.githubusercontent.com/o/r/main/a").is_err());
    assert!(
        parse_url("https://raw.githubusercontent.com/o/r/1111111111111111111111111111111111111111/a")
            .is_err()
    );
}

#[test]
fn config_checks() {
    let m = Module::default();
    assert!(m.normalize_config(&json!({"owner": "o", "repo": "r"})).is_ok());
    assert!(
        m.normalize_config(
            &json!({"owner": "o", "repo": "r", "branch": "gh-pages", "token": "${secret:gh}"})
        )
        .is_ok()
    );
    assert!(m.normalize_config(&json!({"owner": "o"})).is_err());
    assert!(
        m.normalize_config(&json!({"owner": "o", "repo": "r", "branch": "a..b"}))
            .is_err()
    );
    assert!(
        m.normalize_config(&json!({"owner": "o", "repo": "r", "token": "ghp_literal"}))
            .is_err()
    );
    assert!(
        m.normalize_config(&json!({"owner": "o", "repo": "r", "path": "x"}))
            .is_err(),
        "files name paths, not the config"
    );
    assert_eq!(
        m.location(&json!({"owner": "HaGeZi", "repo": "DNS-Blocklists"})),
        "https://github.com/hagezi/dns-blocklists/"
    );
    assert_ne!(
        m.epoch_key(&json!({"owner": "o", "repo": "r"})),
        m.epoch_key(&json!({"owner": "o", "repo": "r", "branch": "dev"})),
        "another branch points elsewhere"
    );
    assert_ne!(
        m.epoch_key(&json!({"owner": "o", "repo": "r"})),
        m.epoch_key(&json!({"owner": "o", "repo": "r", "branch": "HEAD"})),
        "the default branch isn't a branch named HEAD"
    );
    assert!(m.lists_files());
    assert!(m.check_file(&json!({}), "adblock/*.txt", true).is_ok());
    assert!(m.check_file(&json!({}), "../x", false).is_err());
}

/// Z2 (feeds.md §3, providers.md §3): a selection edit ends the wait after a walk that couldn't
/// finish, unless the whole listing kept is for the head the walk failed at.
#[test]
fn a_selection_edit_ends_a_failed_walks_wait_unless_the_listing_is_for_that_head() {
    let at = Timestamp::now();
    let after_edit = |listed: Option<&str>, failed: Option<&str>| {
        ProviderState {
            listed_head: listed.map(str::to_string),
            walk_failed: failed.map(|h| WalkFailed { head: h.into(), at }),
            ..Default::default()
        }
        .after_edit()
    };
    let cleared = after_edit(Some("a"), Some("b")).expect("the wait ends");
    let s: ProviderState = serde_json::from_value(cleared).unwrap();
    assert_eq!(s.listed_head.as_deref(), Some("a"), "the listing's head is kept");
    assert!(s.walk_failed.is_none());
    assert!(after_edit(Some("b"), Some("b")).is_none());
    assert!(after_edit(Some("a"), None).is_none());
    assert!(after_edit(None, Some("b")).is_some());
}

/// The owner and the repository become parts of the URLs asked for.
#[test]
fn owners_and_repositories_are_single_url_parts() {
    for ok in ["a", "Some-Org_1.x", &"r".repeat(100)] {
        assert_eq!(check_name("repo", ok), Ok(()), "{ok}");
    }
    for bad in ["", ".", "..", "a/b", "a b", "a?b", "ä", &"r".repeat(101)] {
        assert!(check_name("repo", bad).is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn the_default_branch_is_resolved_with_ls_refs() {
    let (srv, repo) = fake().await;
    set(&repo, H1, &[]);
    assert_eq!(
        default_branch(&*srv.client(), "hagezi", "dns-blocklists", None)
            .await
            .unwrap(),
        "main"
    );
}
